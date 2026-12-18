#!/usr/bin/env python3
"""
Shared ABI Verifier Core for TrueMultiThreadingStellaris (Phase 1.5a).

Reuses `load_and_validate_abi` directly from `mt/tools/validate_abi.py` (zero duplicate
ABI schema parsing) and provides:
  1. Canonical target ID resolution across CLI short names and ABI target IDs:
     - "4.6.2"              <-> "win64_v462_9281"       (win64 / x86_64)
     - "3.14"               <-> "win64_v314_b9c5"       (win64 / x86_64)
     - "macos"/"macos-arm64"<-> "macos_arm64_v462_9281" (macos_arm64 / arm64)
  2. Fail-closed manifest & binary-identity loaders:
     - `load_required_target_spec(...)`
     - `parse_pe64_identity_from_spec(...)`
     - `parse_macho_identity_from_spec(...)`
  3. Shared platform hook/patch length & alignment contract validation:
     - `validate_site_length_contract(...)`
  4. Canonical serializable dataclasses (`HookPatchSiteRecord`, `LayoutFieldCheckRecord`,
     `LegacyTargetExtractionReport`) and deterministic UTF-8 LF JSON report writer
     (`write_legacy_extraction_report(...)`).

Pure Python 3 standard library only.
"""
from __future__ import annotations

import argparse
import copy
import dataclasses
import json
from pathlib import Path
import re
import shutil
import sys
import tempfile
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union

TOOLS_DIR = Path(__file__).resolve().parent
MT_ROOT = TOOLS_DIR.parent
REPO_ROOT = MT_ROOT.parent

if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

from validate_abi import (  # noqa: E402
    AbiDatabase,
    AbiValidationError,
    DEFAULT_ABI_DIR,
    DEFAULT_SRC_DIR,
    HEX32_RE,
    HEX64_RE,
    HEX_SIG12_RE,
    MACHO_UUID_RE,
    POSIX_HOME_LEAK_RE,
    WINDOWS_DRIVE_LEAK_RE,
    RecordSpec,
    TargetSpec,
    build_minimal_fixture_tree,
    is_strict_int,
    load_and_validate_abi,
)

REPORT_SCHEMA_VERSION = 1

WIN64_MIN_DETOUR_LEN = 12
WIN64_MIN_PATCH_LEN = 5

MACOS_ARM64_DETOUR_LEN = 12
MACOS_ARM64_MIN_PATCH_LEN = 4
MACOS_ARM64_INSN_ALIGN = 4

EXPECTED_PE64_MACHINE_AMD64 = 0x8664
EXPECTED_PE64_MAGIC_PE32_PLUS = 0x020B
EXPECTED_MACHO_MAGIC_64 = 0xFEEDFACF
EXPECTED_MACHO_CPU_TYPE_ARM64 = 0x0100000C

_RAW_WIN_DRIVE_PATH_RE = re.compile(r"[A-Za-z]:[\\/][^\s\"'<>|]+")
_RAW_POSIX_HOME_PATH_RE = re.compile(r"/(?:Users|home)/[A-Za-z0-9_.-]+(?:/[^\s\"'<>|]+)*")


class AbiVerificationError(Exception):
    """Fail-closed exception raised when ABI manifests, identities, or required records fail verification."""

    def __init__(self, errors: Union[str, Sequence[str]]) -> None:
        if isinstance(errors, str):
            self.errors: List[str] = [errors]
        else:
            self.errors = [str(e) for e in errors] if errors else ["unspecified ABI verification failure"]
        super().__init__("\n".join(self.errors))


@dataclasses.dataclass(frozen=True)
class CanonicalTargetDescriptor:
    target_id: str
    cli_short_name: str
    aliases: Tuple[str, ...]
    platform: str
    arch: str
    binary_format: str
    min_site_floor: int
    required_verified_records: Tuple[Tuple[str, Tuple[str, ...]], ...] = ()


CANONICAL_TARGET_LIST: Tuple[CanonicalTargetDescriptor, ...] = (
    CanonicalTargetDescriptor(
        target_id="win64_v462_9281",
        cli_short_name="4.6.2",
        aliases=("4.6.2", "win64_v462_9281"),
        platform="win64",
        arch="x86_64",
        binary_format="pe64",
        min_site_floor=205,
        required_verified_records=(("clausewitz.CPdxArrayHeader", ("opt_s6_render",)),),
    ),
    CanonicalTargetDescriptor(
        target_id="win64_v314_b9c5",
        cli_short_name="3.14",
        aliases=("3.14", "win64_v314_b9c5"),
        platform="win64",
        arch="x86_64",
        binary_format="pe64",
        min_site_floor=102,
        required_verified_records=(),
    ),
    CanonicalTargetDescriptor(
        target_id="macos_arm64_v462_9281",
        cli_short_name="macos-arm64",
        aliases=("macos", "macos-arm64", "macos_arm64_v462_9281"),
        platform="macos_arm64",
        arch="arm64",
        binary_format="macho_arm64",
        min_site_floor=75,
        required_verified_records=(),
    ),
)

CANONICAL_TARGETS: Dict[str, CanonicalTargetDescriptor] = {
    desc.target_id: desc for desc in CANONICAL_TARGET_LIST
}

TARGET_ALIAS_MAP: Dict[str, CanonicalTargetDescriptor] = {
    alias: desc for desc in CANONICAL_TARGET_LIST for alias in desc.aliases
}


def resolve_target_descriptor(target_key: str) -> CanonicalTargetDescriptor:
    if not isinstance(target_key, str) or not target_key.strip():
        raise AbiVerificationError(f"Target key must be a non-empty string, got {target_key!r}")
    key = target_key.strip()
    desc = TARGET_ALIAS_MAP.get(key)
    if desc is None:
        supported = ", ".join(sorted(TARGET_ALIAS_MAP.keys()))
        raise AbiVerificationError(f"Unknown Stellaris target '{target_key}' (supported: {supported})")
    return desc


def resolve_target_id(target_key: str) -> str:
    return resolve_target_descriptor(target_key).target_id


def resolve_cli_target_name(target_key: str) -> str:
    return resolve_target_descriptor(target_key).cli_short_name


target_id_to_cli_name = resolve_cli_target_name


@dataclasses.dataclass(frozen=True)
class Pe64BinaryIdentity:
    format: str
    machine: int
    magic: int
    time_date_stamp: int
    size_of_image: int
    image_base: int
    anchor_rva: int
    anchor_sig_hex: str
    anchor_sig_bytes: bytes
    anchor_symbol: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {
            "format": self.format,
            "machine": f"0x{self.machine:04x}",
            "magic": f"0x{self.magic:04x}",
            "time_date_stamp": f"0x{self.time_date_stamp:08x}",
            "size_of_image": f"0x{self.size_of_image:08x}",
            "image_base": f"0x{self.image_base:x}",
            "anchor_rva": f"0x{self.anchor_rva:08x}",
            "anchor_sig_hex": self.anchor_sig_hex,
        }
        if self.anchor_symbol:
            out["anchor_symbol"] = self.anchor_symbol
        return out


@dataclasses.dataclass(frozen=True)
class MachOBinaryIdentity:
    format: str
    magic: int
    cpu_type: int
    lc_uuid: str
    lc_uuid_bytes: bytes
    text_vmaddr: int
    text_rva_start: int
    text_rva_end: int

    def to_dict(self) -> Dict[str, Any]:
        return {
            "format": self.format,
            "magic": f"0x{self.magic:08x}",
            "cpu_type": f"0x{self.cpu_type:08x}",
            "lc_uuid": self.lc_uuid,
            "text_vmaddr": f"0x{self.text_vmaddr:x}",
            "text_rva_start": f"0x{self.text_rva_start:08x}",
            "text_rva_end": f"0x{self.text_rva_end:08x}",
        }


def _parse_strict_hex_field(
    ident: Dict[str, Any],
    field_name: str,
    target_id: str,
    *,
    allow_64bit: bool = False,
) -> int:
    raw = ident.get(field_name)
    pat = HEX64_RE if allow_64bit else HEX32_RE
    if not isinstance(raw, str) or not pat.fullmatch(raw):
        bits = 64 if allow_64bit else 32
        raise AbiVerificationError(
            f"Target '{target_id}' binary_identity.{field_name} must be a valid {bits}-bit hex string, got {raw!r}"
        )
    return int(raw, 16)


def parse_pe64_identity_from_spec(target_spec: TargetSpec) -> Pe64BinaryIdentity:
    if not isinstance(target_spec, TargetSpec):
        raise AbiVerificationError("parse_pe64_identity_from_spec requires a validated TargetSpec")
    tid = target_spec.target_id
    if target_spec.platform != "win64":
        raise AbiVerificationError(
            f"Target '{tid}' has platform='{target_spec.platform}', expected 'win64' for PE64 identity"
        )
    ident = target_spec.binary_identity
    if not isinstance(ident, dict) or not ident:
        raise AbiVerificationError(f"Target '{tid}' has missing or empty binary_identity")

    fmt = ident.get("format")
    if fmt != "pe64":
        raise AbiVerificationError(f"Target '{tid}' binary_identity.format must be 'pe64', got {fmt!r}")

    machine = _parse_strict_hex_field(ident, "machine", tid)
    if machine != EXPECTED_PE64_MACHINE_AMD64:
        raise AbiVerificationError(
            f"Target '{tid}' binary_identity.machine 0x{machine:04x} != 0x{EXPECTED_PE64_MACHINE_AMD64:04x}"
        )

    magic = _parse_strict_hex_field(ident, "magic", tid)
    if magic != EXPECTED_PE64_MAGIC_PE32_PLUS:
        raise AbiVerificationError(
            f"Target '{tid}' binary_identity.magic 0x{magic:04x} != 0x{EXPECTED_PE64_MAGIC_PE32_PLUS:04x}"
        )

    ts = _parse_strict_hex_field(ident, "time_date_stamp", tid)
    sz = _parse_strict_hex_field(ident, "size_of_image", tid)
    ib = _parse_strict_hex_field(ident, "image_base", tid, allow_64bit=True)
    anchor_rva = _parse_strict_hex_field(ident, "anchor_rva", tid)

    if ts <= 0:
        raise AbiVerificationError(f"Target '{tid}' binary_identity.time_date_stamp must be > 0")
    if sz <= 0x1000:
        raise AbiVerificationError(f"Target '{tid}' binary_identity.size_of_image 0x{sz:x} must be > 0x1000")
    if ib <= 0:
        raise AbiVerificationError(f"Target '{tid}' binary_identity.image_base must be > 0")
    if not (0x1000 <= anchor_rva < sz):
        raise AbiVerificationError(
            f"Target '{tid}' binary_identity.anchor_rva 0x{anchor_rva:08x} outside [0x1000, 0x{sz:08x})"
        )

    sig_raw = ident.get("anchor_sig_hex")
    if not isinstance(sig_raw, str) or not HEX_SIG12_RE.fullmatch(sig_raw):
        raise AbiVerificationError(
            f"Target '{tid}' binary_identity.anchor_sig_hex must be 24 hex chars (12 bytes), got {sig_raw!r}"
        )
    sig_hex = sig_raw.lower()
    sig_bytes = bytes.fromhex(sig_hex)

    anchor_sym = ident.get("anchor_symbol")
    if anchor_sym is not None and (not isinstance(anchor_sym, str) or not anchor_sym.strip()):
        raise AbiVerificationError(f"Target '{tid}' binary_identity.anchor_symbol must be non-empty when present")

    return Pe64BinaryIdentity(
        format="pe64",
        machine=machine,
        magic=magic,
        time_date_stamp=ts,
        size_of_image=sz,
        image_base=ib,
        anchor_rva=anchor_rva,
        anchor_sig_hex=sig_hex,
        anchor_sig_bytes=sig_bytes,
        anchor_symbol=anchor_sym.strip() if isinstance(anchor_sym, str) else None,
    )


def parse_macho_identity_from_spec(target_spec: TargetSpec) -> MachOBinaryIdentity:
    if not isinstance(target_spec, TargetSpec):
        raise AbiVerificationError("parse_macho_identity_from_spec requires a validated TargetSpec")
    tid = target_spec.target_id
    if target_spec.platform != "macos_arm64":
        raise AbiVerificationError(
            f"Target '{tid}' has platform='{target_spec.platform}', expected 'macos_arm64' for Mach-O identity"
        )
    ident = target_spec.binary_identity
    if not isinstance(ident, dict) or not ident:
        raise AbiVerificationError(f"Target '{tid}' has missing or empty binary_identity")

    fmt = ident.get("format")
    if fmt != "macho_arm64":
        raise AbiVerificationError(f"Target '{tid}' binary_identity.format must be 'macho_arm64', got {fmt!r}")

    magic = _parse_strict_hex_field(ident, "magic", tid)
    if magic != EXPECTED_MACHO_MAGIC_64:
        raise AbiVerificationError(
            f"Target '{tid}' binary_identity.magic 0x{magic:08x} != 0x{EXPECTED_MACHO_MAGIC_64:08x}"
        )

    cpu_type = _parse_strict_hex_field(ident, "cpu_type", tid)
    if cpu_type != EXPECTED_MACHO_CPU_TYPE_ARM64:
        raise AbiVerificationError(
            f"Target '{tid}' binary_identity.cpu_type 0x{cpu_type:08x} != 0x{EXPECTED_MACHO_CPU_TYPE_ARM64:08x}"
        )

    uuid_raw = ident.get("lc_uuid")
    if not isinstance(uuid_raw, str) or not MACHO_UUID_RE.fullmatch(uuid_raw):
        raise AbiVerificationError(
            f"Target '{tid}' binary_identity.lc_uuid must be a canonical Mach-O UUID string, got {uuid_raw!r}"
        )
    uuid_norm = uuid_raw.upper()
    uuid_bytes = bytes.fromhex(uuid_norm.replace("-", ""))

    text_vmaddr = _parse_strict_hex_field(ident, "text_vmaddr", tid, allow_64bit=True)
    text_rva_start = _parse_strict_hex_field(ident, "text_rva_start", tid)
    text_rva_end = _parse_strict_hex_field(ident, "text_rva_end", tid)

    if text_vmaddr <= 0:
        raise AbiVerificationError(f"Target '{tid}' binary_identity.text_vmaddr must be > 0")
    if not (0 < text_rva_start < text_rva_end):
        raise AbiVerificationError(
            f"Target '{tid}' binary_identity text RVA bounds invalid: "
            f"0x{text_rva_start:08x}..0x{text_rva_end:08x}"
        )
    if (text_rva_start % 4) != 0 or (text_rva_end % 4) != 0:
        raise AbiVerificationError(
            f"Target '{tid}' binary_identity text RVA bounds must be 4-byte aligned: "
            f"0x{text_rva_start:08x}..0x{text_rva_end:08x}"
        )

    return MachOBinaryIdentity(
        format="macho_arm64",
        magic=magic,
        cpu_type=cpu_type,
        lc_uuid=uuid_norm,
        lc_uuid_bytes=uuid_bytes,
        text_vmaddr=text_vmaddr,
        text_rva_start=text_rva_start,
        text_rva_end=text_rva_end,
    )


def load_validated_abi_database(
    abi_dir: Union[str, Path] = DEFAULT_ABI_DIR,
    src_dir: Optional[Union[str, Path]] = DEFAULT_SRC_DIR,
) -> AbiDatabase:
    abi_path = Path(abi_dir)
    src_path = Path(src_dir) if src_dir is not None else None
    if not abi_path.is_dir():
        raise AbiVerificationError(f"Required ABI manifest directory does not exist: {abi_path.name or 'abi'}")
    if src_path is not None and not src_path.is_dir():
        raise AbiVerificationError(f"Required source directory does not exist: {src_path.name or 'src'}")
    try:
        return load_and_validate_abi(abi_path, src_path)
    except AbiValidationError as exc:
        raise AbiVerificationError(exc.errors) from exc


def load_required_target_spec(
    target_key: str,
    abi_dir: Union[str, Path] = DEFAULT_ABI_DIR,
    src_dir: Optional[Union[str, Path]] = DEFAULT_SRC_DIR,
) -> TargetSpec:
    """
    Load and strictly validate `mt/abi/`, returning the requested `TargetSpec`.
    Fails closed with `AbiVerificationError` if:
      - `abi_dir` is missing or any manifest fails `load_and_validate_abi`,
      - the requested canonical `target_id` is absent,
      - platform/arch/binary_identity fail validation, or
      - required migrated records for the target are missing/unverified (specifically
        `win64_v462_9281` MUST contain verified `clausewitz.CPdxArrayHeader` consumed by `opt_s6_render`).
    """
    desc = resolve_target_descriptor(target_key)
    db = load_validated_abi_database(abi_dir=abi_dir, src_dir=src_dir)
    tspec = db.targets.get(desc.target_id)
    if tspec is None:
        raise AbiVerificationError(
            f"Requested target_id '{desc.target_id}' (from '{target_key}') is missing from ABI manifests"
        )
    if tspec.platform != desc.platform or tspec.arch != desc.arch:
        raise AbiVerificationError(
            f"Target '{desc.target_id}' platform/arch mismatch: got ({tspec.platform}, {tspec.arch}), "
            f"expected ({desc.platform}, {desc.arch})"
        )

    if desc.platform == "win64":
        parse_pe64_identity_from_spec(tspec)
    else:
        parse_macho_identity_from_spec(tspec)

    for req_sem_id, req_consumers in desc.required_verified_records:
        rec: Optional[RecordSpec] = tspec.records.get(req_sem_id)
        if rec is None:
            raise AbiVerificationError(
                f"Target '{desc.target_id}' is missing required migrated ABI record '{req_sem_id}'"
            )
        if rec.status != "verified":
            raise AbiVerificationError(
                f"Target '{desc.target_id}' required migrated ABI record '{req_sem_id}' "
                f"has status='{rec.status}' (expected 'verified')"
            )
        for req_mod in req_consumers:
            if req_mod not in rec.consumers:
                raise AbiVerificationError(
                    f"Target '{desc.target_id}' required migrated ABI record '{req_sem_id}' "
                    f"must list '{req_mod}' as an active consumer (got {list(rec.consumers)})"
                )

    return tspec


def validate_site_length_contract(
    target_id: str,
    kind: str,
    passed_len: Optional[int],
    expected_sig_len: Optional[int],
    patch_buf_len: Optional[int] = None,
    allow_patch_buf_oversize: bool = False,
    *,
    require_patch_buf: bool = False,
) -> Tuple[bool, Optional[str]]:
    """
    Validate platform-specific hook/patch signature & patch-buffer length invariants:
      - `win64_*`:
          * `detour`: `passed_len == expected_sig_len >= 12`
          * `patch`:  `passed_len == expected_sig_len >= 5`, plus `patch_buf_len` match
                      (`== expected_sig_len`, or `>= passed_len` if `allow_patch_buf_oversize`)
      - `macos_arm64_*`:
          * `detour`: `passed_len == expected_sig_len == 12`
          * `patch`:  `passed_len == expected_sig_len >= 4` and `passed_len % 4 == 0`,
                      plus `patch_buf_len` match (`== expected_sig_len`, or `>= passed_len` if `allow_patch_buf_oversize`)
    """
    desc = resolve_target_descriptor(target_id)

    if kind not in ("detour", "patch"):
        return False, f"unsupported hook/patch kind '{kind}' (expected 'detour' or 'patch')"
    if not is_strict_int(expected_sig_len) or expected_sig_len <= 0:
        return False, f"missing or non-positive expected_sig_len ({expected_sig_len!r})"
    if not is_strict_int(passed_len) or passed_len <= 0:
        return False, f"missing, zero, or negative passed_len ({passed_len!r})"

    assert isinstance(expected_sig_len, int)
    assert isinstance(passed_len, int)

    if desc.platform == "win64":
        if kind == "detour":
            if passed_len != expected_sig_len:
                return (
                    False,
                    f"Win64 detour passed_len ({passed_len}B) != expected_sig_len ({expected_sig_len}B)",
                )
            if passed_len < WIN64_MIN_DETOUR_LEN:
                return (
                    False,
                    f"Win64 detour signature length ({passed_len}B) < {WIN64_MIN_DETOUR_LEN}B minimum",
                )
            return True, None

        # Win64 patch
        if passed_len != expected_sig_len:
            return (
                False,
                f"Win64 patch passed_len ({passed_len}B) != expected_sig_len ({expected_sig_len}B)",
            )
        if passed_len < WIN64_MIN_PATCH_LEN:
            return (
                False,
                f"Win64 patch length ({passed_len}B) < {WIN64_MIN_PATCH_LEN}B minimum",
            )
        if patch_buf_len is None:
            if require_patch_buf:
                return (
                    False,
                    f"Win64 patch missing or unresolved patch_buf_len (expected {expected_sig_len}B)",
                )
            return True, None
        if not is_strict_int(patch_buf_len) or patch_buf_len <= 0:
            return False, f"Win64 patch invalid patch_buf_len ({patch_buf_len!r})"
        assert isinstance(patch_buf_len, int)
        if allow_patch_buf_oversize:
            if patch_buf_len < passed_len:
                return (
                    False,
                    f"Win64 patch scratch buffer capacity ({patch_buf_len}B) < passed_len ({passed_len}B)",
                )
        elif patch_buf_len != expected_sig_len:
            return (
                False,
                f"Win64 patch patch_buf_len ({patch_buf_len}B) != expected_sig_len ({expected_sig_len}B)",
            )
        return True, None

    # macOS arm64
    if kind == "detour":
        if passed_len != expected_sig_len:
            return (
                False,
                f"macOS arm64 detour passed_len ({passed_len}B) != expected_sig_len ({expected_sig_len}B)",
            )
        if passed_len != MACOS_ARM64_DETOUR_LEN:
            return (
                False,
                f"macOS arm64 detour signature length ({passed_len}B) != {MACOS_ARM64_DETOUR_LEN}B ARM64 requirement",
            )
        return True, None

    # macOS arm64 patch
    if passed_len != expected_sig_len:
        return (
            False,
            f"macOS arm64 patch passed_len ({passed_len}B) != expected_sig_len ({expected_sig_len}B)",
        )
    if passed_len < MACOS_ARM64_MIN_PATCH_LEN or (passed_len % MACOS_ARM64_INSN_ALIGN) != 0:
        return (
            False,
            f"macOS arm64 patch length ({passed_len}B) violates 4N-byte ARM64 alignment (>= 4B, multiple of 4)",
        )
    if patch_buf_len is None:
        if require_patch_buf:
            return (
                False,
                f"macOS arm64 patch missing or unresolved patch_buf_len (expected {expected_sig_len}B)",
            )
        return True, None
    if not is_strict_int(patch_buf_len) or patch_buf_len <= 0:
        return False, f"macOS arm64 patch invalid patch_buf_len ({patch_buf_len!r})"
    assert isinstance(patch_buf_len, int)
    if allow_patch_buf_oversize:
        if patch_buf_len < passed_len:
            return (
                False,
                f"macOS arm64 patch scratch buffer capacity ({patch_buf_len}B) < passed_len ({passed_len}B)",
            )
    elif patch_buf_len != expected_sig_len:
        return (
            False,
            f"macOS arm64 patch patch_buf_len ({patch_buf_len}B) != expected_sig_len ({expected_sig_len}B)",
        )
    return True, None


def normalize_module_name(path_or_module: Union[str, Path]) -> str:
    return Path(str(path_or_module).replace("\\", "/")).stem


def normalize_repo_rel_path(
    path: Union[str, Path],
    repo_root: Union[str, Path] = REPO_ROOT,
) -> str:
    """
    Convert `path` to a repository-relative POSIX path (`mt/src/opt_s6_render.cpp`).
    Never emits Windows drive letters or `/Users/...` / `/home/...` personal paths.
    """
    p_obj = Path(path)
    root_obj = Path(repo_root)
    try:
        rel = p_obj.resolve().relative_to(root_obj.resolve()).as_posix()
        if not WINDOWS_DRIVE_LEAK_RE.search(rel) and not POSIX_HOME_LEAK_RE.search(rel):
            return rel
    except (OSError, ValueError):
        pass

    raw_posix = str(path).replace("\\", "/")
    if not WINDOWS_DRIVE_LEAK_RE.search(raw_posix) and not POSIX_HOME_LEAK_RE.search(raw_posix):
        if not raw_posix.startswith("/"):
            return raw_posix.lstrip("./") or p_obj.name
    return f"<external>/{p_obj.name}"


def sanitize_diagnostic_paths(
    text: str,
    repo_root: Union[str, Path] = REPO_ROOT,
) -> str:
    """Strip any personal/local absolute filesystem paths from diagnostic strings."""
    if not text:
        return ""
    root_resolved = str(Path(repo_root).resolve())
    out = text
    for variant in (root_resolved, root_resolved.replace("\\", "/")):
        if variant:
            out = out.replace(variant + "\\", "").replace(variant + "/", "").replace(variant, "<repo>")

    def _redact_match(match: re.Match[str]) -> str:
        raw = match.group(0).replace("\\", "/")
        tail = raw.rsplit("/", 1)[-1]
        return f"<external>/{tail}" if tail else "<external>"

    out = _RAW_WIN_DRIVE_PATH_RE.sub(_redact_match, out)
    out = _RAW_POSIX_HOME_PATH_RE.sub(_redact_match, out)
    return out


@dataclasses.dataclass(frozen=True)
class HookPatchSiteRecord:
    target_id: str
    module: str
    file: str
    line: int
    site_name: str
    kind: str  # "detour" | "patch"
    rva: Optional[int]
    rva_hex: Optional[str]
    expected_sig_hex: Optional[str]
    expected_sig_len: Optional[int]
    evidence_basis: str = "legacy_regex"
    status: str = "verified"  # "verified" | "failed"
    diagnostic: str = ""
    passed_len: Optional[int] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "target_id": self.target_id,
            "module": self.module,
            "file": self.file,
            "line": self.line,
            "site_name": self.site_name,
            "kind": self.kind,
            "rva": self.rva,
            "rva_hex": self.rva_hex,
            "expected_sig_hex": self.expected_sig_hex,
            "expected_sig_len": self.expected_sig_len,
            "passed_len": self.passed_len,
            "evidence_basis": self.evidence_basis,
            "status": self.status,
            "diagnostic": self.diagnostic,
        }

    @classmethod
    def from_dict(cls, doc: Dict[str, Any]) -> HookPatchSiteRecord:
        return cls(
            target_id=str(doc["target_id"]),
            module=str(doc["module"]),
            file=str(doc["file"]),
            line=int(doc["line"]),
            site_name=str(doc["site_name"]),
            kind=str(doc["kind"]),
            rva=int(doc["rva"]) if doc.get("rva") is not None else None,
            rva_hex=str(doc["rva_hex"]) if doc.get("rva_hex") is not None else None,
            expected_sig_hex=str(doc["expected_sig_hex"]) if doc.get("expected_sig_hex") is not None else None,
            expected_sig_len=int(doc["expected_sig_len"]) if doc.get("expected_sig_len") is not None else None,
            evidence_basis=str(doc.get("evidence_basis", "legacy_regex")),
            status=str(doc.get("status", "verified")),
            diagnostic=str(doc.get("diagnostic", "")),
            passed_len=int(doc["passed_len"]) if doc.get("passed_len") is not None else None,
        )


@dataclasses.dataclass(frozen=True)
class LayoutFieldCheckRecord:
    target_id: str
    record_semantic_id: str
    cpp_name: str
    cpp_layout_name: str
    field_name: str
    field_semantic_id: str
    cpp_offset_const: str
    offset: int
    offset_hex: str
    type_name: str
    width: int
    access: str
    status: str
    consumers: Tuple[str, ...]
    candidate_consumers: Tuple[str, ...]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "target_id": self.target_id,
            "record_semantic_id": self.record_semantic_id,
            "cpp_name": self.cpp_name,
            "cpp_layout_name": self.cpp_layout_name,
            "field_name": self.field_name,
            "field_semantic_id": self.field_semantic_id,
            "cpp_offset_const": self.cpp_offset_const,
            "offset": self.offset,
            "offset_hex": self.offset_hex,
            "type_name": self.type_name,
            "width": self.width,
            "access": self.access,
            "status": self.status,
            "consumers": list(self.consumers),
            "candidate_consumers": list(self.candidate_consumers),
        }

    @classmethod
    def from_dict(cls, doc: Dict[str, Any]) -> LayoutFieldCheckRecord:
        return cls(
            target_id=str(doc["target_id"]),
            record_semantic_id=str(doc["record_semantic_id"]),
            cpp_name=str(doc["cpp_name"]),
            cpp_layout_name=str(doc["cpp_layout_name"]),
            field_name=str(doc["field_name"]),
            field_semantic_id=str(doc["field_semantic_id"]),
            cpp_offset_const=str(doc["cpp_offset_const"]),
            offset=int(doc["offset"]),
            offset_hex=str(doc["offset_hex"]),
            type_name=str(doc["type_name"]),
            width=int(doc["width"]),
            access=str(doc["access"]),
            status=str(doc["status"]),
            consumers=tuple(str(x) for x in doc.get("consumers", ())),
            candidate_consumers=tuple(str(x) for x in doc.get("candidate_consumers", ())),
        )


@dataclasses.dataclass(frozen=True)
class LegacyTargetExtractionReport:
    schema_version: int
    tool: str
    target_id: str
    cli_target: str
    platform: str
    arch: str
    verification_mode: str
    binary_verified: bool
    total_sites: int
    verified_sites: int
    failed_sites: int
    min_site_floor: int
    per_module_counts: Dict[str, int]
    abi_manifest_summary: Dict[str, Any]
    layout_field_checks: Tuple[LayoutFieldCheckRecord, ...]
    hook_patch_sites: Tuple[HookPatchSiteRecord, ...]
    errors: Tuple[str, ...] = ()

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "tool": self.tool,
            "target_id": self.target_id,
            "cli_target": self.cli_target,
            "platform": self.platform,
            "arch": self.arch,
            "verification_mode": self.verification_mode,
            "binary_verified": self.binary_verified,
            "total_sites": self.total_sites,
            "verified_sites": self.verified_sites,
            "failed_sites": self.failed_sites,
            "min_site_floor": self.min_site_floor,
            "per_module_counts": {k: self.per_module_counts[k] for k in sorted(self.per_module_counts.keys())},
            "abi_manifest_summary": self.abi_manifest_summary,
            "layout_field_checks": [r.to_dict() for r in self.layout_field_checks],
            "hook_patch_sites": [s.to_dict() for s in self.hook_patch_sites],
            "errors": list(self.errors),
        }

    @classmethod
    def from_dict(cls, doc: Dict[str, Any]) -> LegacyTargetExtractionReport:
        return cls(
            schema_version=int(doc["schema_version"]),
            tool=str(doc["tool"]),
            target_id=str(doc["target_id"]),
            cli_target=str(doc["cli_target"]),
            platform=str(doc["platform"]),
            arch=str(doc["arch"]),
            verification_mode=str(doc["verification_mode"]),
            binary_verified=bool(doc["binary_verified"]),
            total_sites=int(doc["total_sites"]),
            verified_sites=int(doc["verified_sites"]),
            failed_sites=int(doc["failed_sites"]),
            min_site_floor=int(doc["min_site_floor"]),
            per_module_counts={str(k): int(v) for k, v in doc.get("per_module_counts", {}).items()},
            abi_manifest_summary=dict(doc.get("abi_manifest_summary", {})),
            layout_field_checks=tuple(
                LayoutFieldCheckRecord.from_dict(x) for x in doc.get("layout_field_checks", ())
            ),
            hook_patch_sites=tuple(
                HookPatchSiteRecord.from_dict(x) for x in doc.get("hook_patch_sites", ())
            ),
            errors=tuple(str(e) for e in doc.get("errors", ())),
        )


def build_abi_manifest_summary(
    target_spec: TargetSpec,
) -> Tuple[Dict[str, Any], Tuple[LayoutFieldCheckRecord, ...]]:
    verified_records: List[str] = []
    consumers_by_record: Dict[str, List[str]] = {}
    candidate_consumers_by_record: Dict[str, List[str]] = {}
    consumer_contracts_by_record: Dict[str, Dict[str, Any]] = {}
    records_detail: Dict[str, Dict[str, Any]] = {}
    field_checks: List[LayoutFieldCheckRecord] = []

    for sem_id in sorted(target_spec.records.keys()):
        rec = target_spec.records[sem_id]
        cpp_layout_name = f"{rec.cpp_name}Layout"
        if rec.status == "verified":
            verified_records.append(sem_id)
        consumers_by_record[sem_id] = list(rec.consumers)
        candidate_consumers_by_record[sem_id] = list(rec.candidate_consumers)
        serialized_contracts = {
            c_mod: c_spec.to_dict() for c_mod, c_spec in sorted(rec.consumer_contracts.items())
        }
        if serialized_contracts:
            consumer_contracts_by_record[sem_id] = serialized_contracts

        sorted_fields = sorted(rec.fields, key=lambda f: (f.offset, f.name))
        records_detail[sem_id] = {
            "semantic_id": rec.semantic_id,
            "cpp_name": rec.cpp_name,
            "cpp_layout_name": cpp_layout_name,
            "domain": rec.domain,
            "common_contract": rec.common_contract,
            "status": rec.status,
            "min_readable_size": rec.min_readable_size,
            "known_exact_size": rec.known_exact_size,
            "alignment": rec.alignment,
            "consumers": list(rec.consumers),
            "consumer_contracts": serialized_contracts,
            "candidate_consumers": list(rec.candidate_consumers),
            "fields": [
                {
                    "name": f.name,
                    "semantic_id": f.semantic_id,
                    "cpp_offset_const": f"k{f.pascal_name}Offset",
                    "offset": f.offset,
                    "offset_hex": f"0x{f.offset:x}",
                    "type": f.type_name,
                    "width": f.width,
                    "access": f.access,
                }
                for f in sorted_fields
            ],
        }
        for f in sorted_fields:
            field_checks.append(
                LayoutFieldCheckRecord(
                    target_id=target_spec.target_id,
                    record_semantic_id=rec.semantic_id,
                    cpp_name=rec.cpp_name,
                    cpp_layout_name=cpp_layout_name,
                    field_name=f.name,
                    field_semantic_id=f.semantic_id,
                    cpp_offset_const=f"k{f.pascal_name}Offset",
                    offset=f.offset,
                    offset_hex=f"0x{f.offset:x}",
                    type_name=f.type_name,
                    width=f.width,
                    access=f.access,
                    status=rec.status,
                    consumers=rec.consumers,
                    candidate_consumers=rec.candidate_consumers,
                )
            )

    summary = {
        "target_id": target_spec.target_id,
        "platform": target_spec.platform,
        "arch": target_spec.arch,
        "display_version": target_spec.display_version,
        "build_tag": target_spec.build_tag,
        "binary_identity": {k: target_spec.binary_identity[k] for k in sorted(target_spec.binary_identity.keys())},
        "verified_layout_records": verified_records,
        "consumers_by_record": consumers_by_record,
        "consumer_contracts_by_record": consumer_contracts_by_record,
        "candidate_consumers_by_record": candidate_consumers_by_record,
        "records": records_detail,
    }
    return summary, tuple(field_checks)


def build_legacy_extraction_report(
    target_spec: TargetSpec,
    sites: Sequence[HookPatchSiteRecord],
    *,
    tool: str,
    verification_mode: str,
    binary_verified: bool,
    per_module_counts: Optional[Dict[str, int]] = None,
    errors: Sequence[str] = (),
    repo_root: Union[str, Path] = REPO_ROOT,
) -> LegacyTargetExtractionReport:
    desc = resolve_target_descriptor(target_spec.target_id)
    summary, field_checks = build_abi_manifest_summary(target_spec)

    sorted_sites = tuple(
        sorted(
            sites,
            key=lambda s: (s.module, s.file, s.line, s.site_name, s.kind, s.rva if s.rva is not None else -1),
        )
    )
    if per_module_counts is not None:
        norm_counts = {normalize_module_name(k): int(v) for k, v in sorted(per_module_counts.items())}
    else:
        norm_counts = {}
        for s in sorted_sites:
            norm_counts[s.module] = norm_counts.get(s.module, 0) + 1

    verified_count = sum(1 for s in sorted_sites if s.status == "verified")
    failed_count = len(sorted_sites) - verified_count
    clean_errors = tuple(sanitize_diagnostic_paths(str(e), repo_root=repo_root) for e in errors)

    return LegacyTargetExtractionReport(
        schema_version=REPORT_SCHEMA_VERSION,
        tool=tool,
        target_id=desc.target_id,
        cli_target=desc.cli_short_name,
        platform=desc.platform,
        arch=desc.arch,
        verification_mode=verification_mode,
        binary_verified=bool(binary_verified),
        total_sites=len(sorted_sites),
        verified_sites=verified_count,
        failed_sites=failed_count,
        min_site_floor=desc.min_site_floor,
        per_module_counts=norm_counts,
        abi_manifest_summary=summary,
        layout_field_checks=field_checks,
        hook_patch_sites=sorted_sites,
        errors=clean_errors,
    )


def _assert_no_personal_paths_in_json(node: Any, json_path: str = "$") -> None:
    if isinstance(node, dict):
        for k, v in node.items():
            _assert_no_personal_paths_in_json(k, f"{json_path}.<key:{k}>")
            _assert_no_personal_paths_in_json(v, f"{json_path}.{k}")
    elif isinstance(node, list):
        for idx, item in enumerate(node):
            _assert_no_personal_paths_in_json(item, f"{json_path}[{idx}]")
    elif isinstance(node, str):
        if WINDOWS_DRIVE_LEAK_RE.search(node) or POSIX_HOME_LEAK_RE.search(node):
            raise AbiVerificationError(
                f"Refusing to write personal/machine path leak at {json_path}: {node!r}"
            )


def write_legacy_extraction_report(
    path: Union[str, Path],
    report: Union[LegacyTargetExtractionReport, Dict[str, Any]],
) -> None:
    """Write deterministic UTF-8 (no BOM) strict-LF JSON report after checking zero path leaks."""
    payload = report.to_dict() if isinstance(report, LegacyTargetExtractionReport) else dict(report)
    _assert_no_personal_paths_in_json(payload)
    text = json.dumps(payload, indent=2, ensure_ascii=True) + "\n"
    if "\r" in text:
        raise AbiVerificationError("CR byte detected in serialized legacy extraction report")
    out_path = Path(path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(text.encode("utf-8"))


def _write_json_lf(path: Path, doc: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes((json.dumps(doc, indent=2) + "\n").encode("utf-8"))


def run_selftest() -> int:
    passed = 0

    def _check(cond: bool, msg: str) -> None:
        nonlocal passed
        if not cond:
            raise AssertionError(f"[SELFTEST FAIL] {msg}")
        passed += 1

    # 1. Canonical target mappings (positive + negative)
    expected_mappings = (
        ("4.6.2", "win64_v462_9281", "4.6.2", "win64", "x86_64", 205),
        ("win64_v462_9281", "win64_v462_9281", "4.6.2", "win64", "x86_64", 205),
        ("3.14", "win64_v314_b9c5", "3.14", "win64", "x86_64", 102),
        ("win64_v314_b9c5", "win64_v314_b9c5", "3.14", "win64", "x86_64", 102),
        ("macos", "macos_arm64_v462_9281", "macos-arm64", "macos_arm64", "arm64", 75),
        ("macos-arm64", "macos_arm64_v462_9281", "macos-arm64", "macos_arm64", "arm64", 75),
        ("macos_arm64_v462_9281", "macos_arm64_v462_9281", "macos-arm64", "macos_arm64", "arm64", 75),
    )
    for raw_key, exp_tid, exp_cli, exp_plat, exp_arch, exp_floor in expected_mappings:
        desc = resolve_target_descriptor(raw_key)
        _check(desc.target_id == exp_tid, f"resolve_target_id({raw_key!r}) != {exp_tid!r}")
        _check(resolve_target_id(raw_key) == exp_tid, f"resolve_target_id mismatch for {raw_key!r}")
        _check(resolve_cli_target_name(raw_key) == exp_cli, f"resolve_cli_target_name({raw_key!r}) != {exp_cli!r}")
        _check(desc.platform == exp_plat and desc.arch == exp_arch, f"platform/arch mismatch for {raw_key!r}")
        _check(desc.min_site_floor == exp_floor, f"min_site_floor mismatch for {raw_key!r}")

    for bad_target in ("", "   ", "4.6.1", "3.15", "linux_x64", "unknown"):
        try:
            resolve_target_descriptor(bad_target)
        except AbiVerificationError:
            passed += 1
        else:
            raise AssertionError(f"[SELFTEST FAIL] bad target {bad_target!r} unexpectedly resolved")

    # 2. Live repository `mt/abi/` target & binary-identity checks
    spec_462 = load_required_target_spec("4.6.2")
    pe_462 = parse_pe64_identity_from_spec(spec_462)
    _check(pe_462.time_date_stamp == 0x6B12A621, "v4.6.2 TimeDateStamp mismatch")
    _check(pe_462.size_of_image == 0x03A68000, "v4.6.2 SizeOfImage mismatch")
    _check(pe_462.image_base == 0x140000000, "v4.6.2 ImageBase mismatch")
    _check(pe_462.anchor_rva == 0x002EE290, "v4.6.2 anchor_rva mismatch")
    _check(pe_462.anchor_sig_hex == "48895c241055565741544155", "v4.6.2 anchor_sig_hex mismatch")
    _check(len(pe_462.anchor_sig_bytes) == 12, "v4.6.2 anchor_sig_bytes len != 12")

    spec_314 = load_required_target_spec("3.14")
    pe_314 = parse_pe64_identity_from_spec(spec_314)
    _check(pe_314.time_date_stamp == 0x67E6BAF7, "v3.14 TimeDateStamp mismatch")
    _check(pe_314.size_of_image == 0x03011000, "v3.14 SizeOfImage mismatch")
    _check(pe_314.anchor_rva == 0x00165E10, "v3.14 anchor_rva mismatch")

    spec_mac = load_required_target_spec("macos-arm64")
    macho_mac = parse_macho_identity_from_spec(spec_mac)
    _check(macho_mac.magic == 0xFEEDFACF, "macOS magic mismatch")
    _check(macho_mac.cpu_type == 0x0100000C, "macOS cpu_type mismatch")
    _check(macho_mac.lc_uuid == "7187791D-5227-3B7C-A4D1-E39760ED1DA2", "macOS LC_UUID mismatch")
    _check(macho_mac.text_vmaddr == 0x100000000, "macOS text_vmaddr mismatch")
    _check(macho_mac.text_rva_start == 0x00008490, "macOS text_rva_start mismatch")
    _check(macho_mac.text_rva_end == 0x02BDA32C, "macOS text_rva_end mismatch")

    # Cross-format mismatch MUST fail closed
    for fn_bad, sp_bad in (
        (parse_macho_identity_from_spec, spec_462),
        (parse_pe64_identity_from_spec, spec_mac),
    ):
        try:
            fn_bad(sp_bad)
        except AbiVerificationError:
            passed += 1
        else:
            raise AssertionError("[SELFTEST FAIL] cross-platform binary identity parser unexpectedly passed")

    # 3. Length & alignment contracts (Win64 & macOS arm64 positive + negative)
    pos_len_cases = (
        ("win64_v462_9281", "detour", 12, 12, None, False, False),
        ("4.6.2", "detour", 16, 16, None, False, False),
        ("3.14", "patch", 5, 5, 5, False, True),
        ("win64_v314_b9c5", "patch", 14, 14, 14, False, True),
        ("win64_v462_9281", "patch", 8, 8, 16, True, True),
        ("macos_arm64_v462_9281", "detour", 12, 12, None, False, False),
        ("macos", "patch", 4, 4, 4, False, True),
        ("macos-arm64", "patch", 8, 8, 8, False, True),
        ("macos_arm64_v462_9281", "patch", 12, 12, 24, True, True),
    )
    for tid, knd, plen, elen, pbuflen, allow_over, req_pbuf in pos_len_cases:
        ok, err = validate_site_length_contract(
            tid,
            knd,
            plen,
            elen,
            patch_buf_len=pbuflen,
            allow_patch_buf_oversize=allow_over,
            require_patch_buf=req_pbuf,
        )
        _check(ok and err is None, f"positive length case failed: {(tid, knd, plen, elen, pbuflen)} -> {err}")

    neg_len_cases = (
        ("win64_v462_9281", "detour", 11, 11, None, False, False),
        ("win64_v462_9281", "detour", 12, 16, None, False, False),
        ("win64_v462_9281", "detour", 0, 12, None, False, False),
        ("win64_v462_9281", "detour", None, 12, None, False, False),
        ("win64_v462_9281", "detour", True, 12, None, False, False),  # type: ignore[arg-type]
        ("win64_v462_9281", "patch", 4, 4, 4, False, True),
        ("win64_v462_9281", "patch", 8, 4, 8, False, True),
        ("win64_v462_9281", "patch", 8, 8, 6, False, True),
        ("win64_v462_9281", "patch", 8, 8, 16, False, True),
        ("win64_v462_9281", "patch", 8, 8, 6, True, True),
        ("win64_v462_9281", "patch", 8, 8, None, False, True),
        ("win64_v462_9281", "unknown_kind", 12, 12, None, False, False),
        ("macos_arm64_v462_9281", "detour", 16, 16, None, False, False),
        ("macos_arm64_v462_9281", "detour", 8, 8, None, False, False),
        ("macos_arm64_v462_9281", "detour", 12, 16, None, False, False),
        ("macos_arm64_v462_9281", "patch", 3, 3, 3, False, True),
        ("macos_arm64_v462_9281", "patch", 5, 5, 5, False, True),
        ("macos_arm64_v462_9281", "patch", 6, 6, 6, False, True),
        ("macos_arm64_v462_9281", "patch", 8, 4, 8, False, True),
        ("macos_arm64_v462_9281", "patch", 8, 8, 4, False, True),
        ("macos_arm64_v462_9281", "patch", 8, 8, 12, False, True),
        ("macos_arm64_v462_9281", "patch", 8, 8, 4, True, True),
        ("macos_arm64_v462_9281", "patch", 8, 8, None, False, True),
    )
    for tid, knd, plen, elen, pbuflen, allow_over, req_pbuf in neg_len_cases:
        ok, err = validate_site_length_contract(
            tid,
            knd,
            plen,
            elen,
            patch_buf_len=pbuflen,
            allow_patch_buf_oversize=allow_over,
            require_patch_buf=req_pbuf,
        )
        _check((not ok) and bool(err), f"negative length case unexpectedly passed: {(tid, knd, plen, elen, pbuflen)}")

    # 4. Hermetic fail-closed ABI manifest & report serialization self-tests
    with tempfile.TemporaryDirectory(prefix="mts_abi_common_selftest_") as tmp:
        troot = Path(tmp)

        # 4a. Missing `abi/` directory
        try:
            load_required_target_spec("4.6.2", abi_dir=troot / "nonexistent_abi", src_dir=DEFAULT_SRC_DIR)
        except AbiVerificationError as exc:
            _check("does not exist" in str(exc), f"unexpected missing abi_dir message: {exc}")
        else:
            raise AssertionError("[SELFTEST FAIL] missing abi_dir unexpectedly passed")

        # 4b. Positive fixture tree baseline
        pos_abi = troot / "pos" / "abi"
        pos_src = troot / "pos" / "src"
        docs = build_minimal_fixture_tree(pos_abi, pos_src)
        fx_462 = load_required_target_spec("4.6.2", abi_dir=pos_abi, src_dir=pos_src)
        _check("clausewitz.CPdxArrayHeader" in fx_462.records, "fixture CPdxArrayHeader missing")

        # 4c. Missing `target.json` inside `win64/v462_9281/`
        no_tjson_abi = troot / "no_tjson" / "abi"
        no_tjson_src = troot / "no_tjson" / "src"
        build_minimal_fixture_tree(no_tjson_abi, no_tjson_src)
        (no_tjson_abi / "win64" / "v462_9281" / "target.json").unlink()
        try:
            load_required_target_spec("4.6.2", abi_dir=no_tjson_abi, src_dir=no_tjson_src)
        except AbiVerificationError as exc:
            _check("target.json" in str(exc), f"expected target.json error, got: {exc}")
        else:
            raise AssertionError("[SELFTEST FAIL] missing target.json unexpectedly passed")

        # 4d. Entire requested target directory (`win64/v314_b9c5`) absent from ABI tree
        no_314_abi = troot / "no_314" / "abi"
        no_314_src = troot / "no_314" / "src"
        build_minimal_fixture_tree(no_314_abi, no_314_src)
        shutil.rmtree(no_314_abi / "win64" / "v314_b9c5")
        try:
            load_required_target_spec("3.14", abi_dir=no_314_abi, src_dir=no_314_src)
        except AbiVerificationError as exc:
            _check("win64_v314_b9c5" in str(exc), f"expected missing win64_v314_b9c5 error, got: {exc}")
        else:
            raise AssertionError("[SELFTEST FAIL] absent win64_v314_b9c5 directory unexpectedly passed")

        # 4e. `clausewitz.CPdxArrayHeader` deleted from `win64_v462_9281` (both with and without C++ include)
        no_rec_abi = troot / "no_cpdx" / "abi"
        no_rec_src = troot / "no_cpdx" / "src"
        build_minimal_fixture_tree(no_rec_abi, no_rec_src)
        empty_containers = copy.deepcopy(docs["win462_containers"])
        empty_containers["records"] = []
        _write_json_lf(no_rec_abi / "win64" / "v462_9281" / "layouts" / "containers.json", empty_containers)
        (no_rec_src / "opt_s6_render.cpp").write_bytes(b"// opt_s6_render without generated include\n")
        try:
            load_required_target_spec("4.6.2", abi_dir=no_rec_abi, src_dir=no_rec_src)
        except AbiVerificationError as exc:
            _check("clausewitz.CPdxArrayHeader" in str(exc), f"expected CPdxArrayHeader error, got: {exc}")
        else:
            raise AssertionError("[SELFTEST FAIL] deleted clausewitz.CPdxArrayHeader unexpectedly passed")

        # 4f. `clausewitz.CPdxArrayHeader` downgraded from `verified` / missing `opt_s6_render` consumer
        cand_abi = troot / "cand_cpdx" / "abi"
        cand_src = troot / "cand_cpdx" / "src"
        build_minimal_fixture_tree(cand_abi, cand_src)
        cand_containers = copy.deepcopy(docs["win462_containers"])
        cand_containers["records"][0]["status"] = "candidate"
        cand_containers["records"][0]["consumers"] = []
        cand_containers["records"][0]["candidate_consumers"] = ["opt_s6_render", "opt_s7m_colony"]
        _write_json_lf(cand_abi / "win64" / "v462_9281" / "layouts" / "containers.json", cand_containers)
        (cand_src / "opt_s6_render.cpp").write_bytes(b"// opt_s6_render pending candidate\n")
        try:
            load_required_target_spec("4.6.2", abi_dir=cand_abi, src_dir=cand_src)
        except AbiVerificationError as exc:
            _check("clausewitz.CPdxArrayHeader" in str(exc), f"expected unverified CPdxArrayHeader error, got: {exc}")
        else:
            raise AssertionError("[SELFTEST FAIL] candidate CPdxArrayHeader unexpectedly passed")

        # 4g. Report round-trip + deterministic strict-LF + personal-path leak block
        sample_site = HookPatchSiteRecord(
            target_id="win64_v462_9281",
            module="opt_s6_render",
            file="mt/src/opt_s6_render.cpp",
            line=570,
            site_name="S6R1_CollectRenderObjects",
            kind="detour",
            rva=0x01DCBCA0,
            rva_hex="0x01dcbca0",
            expected_sig_hex="48895c2408574883ec20488b",
            expected_sig_len=12,
            evidence_basis="legacy_regex",
            status="verified",
            diagnostic="",
            passed_len=12,
        )
        rep = build_legacy_extraction_report(
            spec_462,
            [sample_site],
            tool="abi_verifier_common.py",
            verification_mode="selftest",
            binary_verified=False,
        )
        rep_path = troot / "report.json"
        write_legacy_extraction_report(rep_path, rep)
        raw_bytes = rep_path.read_bytes()
        _check(not raw_bytes.startswith(b"\xef\xbb\xbf"), "UTF-8 BOM found in written report")
        _check(b"\r" not in raw_bytes, "CR byte found in written report")
        loaded_rep = LegacyTargetExtractionReport.from_dict(json.loads(raw_bytes.decode("utf-8")))
        _check(loaded_rep == rep, "LegacyTargetExtractionReport JSON round-trip mismatch")
        expected_verified_462 = sorted(
            r.semantic_id for r in spec_462.records.values() if r.status == "verified"
        )
        _check(
            "clausewitz.CPdxArrayHeader" in loaded_rep.abi_manifest_summary["verified_layout_records"]
            and loaded_rep.abi_manifest_summary["verified_layout_records"] == expected_verified_462,
            "ABI manifest summary missing verified clausewitz.CPdxArrayHeader or mismatched verified_layout_records",
        )
        expected_pdx_consumers = list(spec_462.records["clausewitz.CPdxArrayHeader"].consumers)
        _check(
            "opt_s6_render" in expected_pdx_consumers
            and loaded_rep.abi_manifest_summary["consumers_by_record"]["clausewitz.CPdxArrayHeader"]
            == expected_pdx_consumers,
            "ABI manifest summary consumers_by_record mismatch",
        )
        for v_sem_id in expected_verified_462:
            v_rec = spec_462.records[v_sem_id]
            if not v_rec.consumers:
                continue
            v_contracts = v_rec.consumer_contracts
            _check(
                set(v_contracts.keys()) == set(v_rec.consumers)
                and all(bool(c.required_fields) and bool(c.functions) for c in v_contracts.values()),
                f"Live win64_v462_9281 {v_sem_id} must define per-consumer and per-function contracts",
            )

        for synthetic_leak in (
            "C" + ":/" + "SyntheticDrive/opt_s6_render.cpp",
            "/" + "Users/synthetic_user/opt_s6_render.cpp",
        ):
            leaked_doc = rep.to_dict()
            leaked_doc["hook_patch_sites"][0]["file"] = synthetic_leak
            try:
                write_legacy_extraction_report(troot / "leaked.json", leaked_doc)
            except AbiVerificationError:
                passed += 1
            else:
                raise AssertionError(
                    f"[SELFTEST FAIL] personal path leak {synthetic_leak!r} in report unexpectedly passed"
                )

    print(f"[PASS] abi_verifier_common.py --selftest ({passed} assertions passed)")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="Shared ABI verifier core & self-test runner")
    ap.add_argument("--selftest", action="store_true", help="Run hermetic shared ABI verifier core self-tests")
    ap.add_argument(
        "--abi-dir",
        default=str(DEFAULT_ABI_DIR),
        help="Path to mt/abi manifest directory (default: mt/abi)",
    )
    ap.add_argument(
        "--target",
        default=None,
        help="Optional target key ('4.6.2', '3.14', 'macos-arm64', or canonical target_id) to validate and summarize",
    )
    args = ap.parse_args()

    if args.selftest:
        return run_selftest()

    targets_to_check = [args.target] if args.target else ["4.6.2", "3.14", "macos-arm64"]
    try:
        for tkey in targets_to_check:
            tspec = load_required_target_spec(tkey, abi_dir=args.abi_dir, src_dir=DEFAULT_SRC_DIR)
            summary, fchecks = build_abi_manifest_summary(tspec)
            print(
                f"[PASS] {tspec.target_id} ({tspec.platform}/{tspec.arch}): "
                f"{len(summary['verified_layout_records'])} verified layout record(s), "
                f"{len(fchecks)} field check(s)"
            )
    except AbiVerificationError as exc:
        for err in exc.errors:
            print(f"[FAIL] {err}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
