#!/usr/bin/env python3
"""
Strict schema, layout, alignment, isolation, and provenance validator for mt/abi manifests.

Pure Python 3 standard library only (zero third-party dependencies, zero local game binary needed).
"""
from __future__ import annotations

import argparse
import bisect
import collections
import copy
import dataclasses
import functools
import json
import os
from pathlib import Path
import posixpath
import re
import sys
import tempfile
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

TOOLS_DIR = Path(__file__).resolve().parent
MT_ROOT = TOOLS_DIR.parent
DEFAULT_ABI_DIR = MT_ROOT / "abi"
DEFAULT_SRC_DIR = MT_ROOT / "src"

EXPECTED_SCHEMA_VERSION = 1
MAX_SAFE_BYTE_SIZE = 0x7FFFFFFF

CPP_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
PASCAL_IDENT_RE = re.compile(r"^[A-Z][A-Za-z0-9]*$")
SEMANTIC_ID_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)+$")
HEX32_RE = re.compile(r"^0x[0-9a-fA-F]{1,8}$")
HEX64_RE = re.compile(r"^0x[0-9a-fA-F]{1,16}$")
HEX_SIG12_RE = re.compile(r"^[0-9a-fA-F]{24}$")
MACHO_UUID_RE = re.compile(r"^[0-9A-Fa-f]{8}-([0-9A-Fa-f]{4}-){3}[0-9A-Fa-f]{12}$")

WINDOWS_DRIVE_LEAK_RE = re.compile(r"(?i)(?:^|[\s\"'=])[A-Z]:[\\/]")
POSIX_HOME_LEAK_RE = re.compile(r"(?i)(?:^|[\s\"'=])/(?:Users|home)/[A-Za-z0-9_.-]+")

FORBIDDEN_INHERITANCE_KEYS: Set[str] = {
    "$ref",
    "inherits",
    "extends",
    "base_target",
    "parent_target",
}
FORBIDDEN_TIMESTAMP_KEYS: Set[str] = {
    "timestamp",
    "generated_at",
    "created_at",
    "updated_at",
}

CPP_KEYWORDS: Set[str] = {
    "alignas",
    "alignof",
    "and",
    "and_eq",
    "asm",
    "auto",
    "bitand",
    "bitor",
    "bool",
    "break",
    "case",
    "catch",
    "char",
    "char8_t",
    "char16_t",
    "char32_t",
    "class",
    "compl",
    "concept",
    "const",
    "consteval",
    "constexpr",
    "constinit",
    "const_cast",
    "continue",
    "co_await",
    "co_return",
    "co_yield",
    "decltype",
    "default",
    "delete",
    "do",
    "double",
    "dynamic_cast",
    "else",
    "enum",
    "explicit",
    "export",
    "extern",
    "false",
    "float",
    "for",
    "friend",
    "goto",
    "if",
    "inline",
    "int",
    "long",
    "mutable",
    "namespace",
    "new",
    "noexcept",
    "not",
    "not_eq",
    "nullptr",
    "operator",
    "or",
    "or_eq",
    "private",
    "protected",
    "public",
    "register",
    "reinterpret_cast",
    "requires",
    "return",
    "short",
    "signed",
    "sizeof",
    "static",
    "static_assert",
    "static_cast",
    "struct",
    "switch",
    "template",
    "this",
    "thread_local",
    "throw",
    "true",
    "try",
    "typedef",
    "typeid",
    "typename",
    "union",
    "unsigned",
    "using",
    "virtual",
    "void",
    "volatile",
    "wchar_t",
    "while",
    "xor",
    "xor_eq",
}

CLOSED_PLATFORMS: Dict[str, Tuple[str, str]] = {
    "win64": ("x86_64", "pe64"),
    "macos_arm64": ("arm64", "macho_arm64"),
}
CLOSED_RECORD_STATUSES: Set[str] = {"verified", "candidate", "unverified", "conflict"}
CLOSED_ACCESS_MODES: Set[str] = {"read", "write_restricted"}

# Closed primitive type table: type_name -> (width, natural_alignment, is_signed, cpp_type)
CLOSED_PRIMITIVE_TYPES: Dict[str, Tuple[int, int, bool, str]] = {
    "uint8": (1, 1, False, "std::uint8_t"),
    "int8": (1, 1, True, "std::int8_t"),
    "uint16": (2, 2, False, "std::uint16_t"),
    "int16": (2, 2, True, "std::int16_t"),
    "uint32": (4, 4, False, "std::uint32_t"),
    "int32": (4, 4, True, "std::int32_t"),
    "uint64": (8, 8, False, "std::uint64_t"),
    "int64": (8, 8, True, "std::int64_t"),
    "float32": (4, 4, True, "float"),
    "float64": (8, 8, True, "double"),
    "pointer64": (8, 8, False, "std::uintptr_t"),
}

ALLOWED_ROOT_SIBLING_JSON: Set[str] = {"census_baseline.json"}

CORE_INFRA_MODULES: Set[str] = {
    "config",
    "hook",
    "mem_diag",
    "topology",
    "target_detect",
    "probe",
    "dllmain",
    "mt_module",
    "version_info",
}
SCANNED_SOURCE_SUFFIXES: Set[str] = {".h", ".hpp", ".cpp"}
GEN_HEADER_METADATA_SYMBOLS: Set[str] = {
    "kTargetId",
    "kPeTimeDateStamp",
    "kPeSizeOfImage",
    "kMachOUuid",
}
GEN_INCLUDE_RE = re.compile(r"(?:^|/)(?P<tid>[A-Za-z_][A-Za-z0-9_]*)/layouts\.g\.h$")
GEN_TARGET_NS_RE = re.compile(r"\bgen\s*::\s*(?P<tid>[A-Za-z_][A-Za-z0-9_]*)\b")
GEN_QUALIFIED_SYM_RE = re.compile(
    r"\bgen\s*::\s*(?P<tid>[A-Za-z_][A-Za-z0-9_]*)\s*::\s*(?P<sym>[A-Za-z_][A-Za-z0-9_]*)\b"
)
GEN_PREFIX_BEFORE_SYM_RE = re.compile(r"\bgen\s*::\s*(?P<tid>[A-Za-z_][A-Za-z0-9_]*)\s*::\s*$")
IDENT_TOKEN_RE = re.compile(r"\b[A-Za-z_][A-Za-z0-9_]*\b")
_PP_DEFINE_RE = re.compile(r"^#\s*define\s+([A-Za-z_][A-Za-z0-9_]*)")
_LEADING_ATTR_SPEC_RE = re.compile(r"(?:alignas|__declspec|__attribute__|__attribute)\s*\(")
_TEMPLATE_KW_RE = re.compile(r"template\s*<")
_REQUIRES_KW_RE = re.compile(r"requires\b")
_NAMESPACE_KW_RE = re.compile(r"(?:inline\s+)?namespace\b")
_EXTERN_BLOCK_RE = re.compile(r"extern\s*\{")
_SKIP_STMT_KW_RE = re.compile(r"(?:static_assert|asm|__asm|__asm__)\b")
_USING_KW_RE = re.compile(r"using\b")
_USING_NS_RE = re.compile(r"^using\s+namespace\b")
_USING_ALIAS_RE = re.compile(r"^using\s+([A-Za-z_][A-Za-z0-9_]*)\s*=(.*)$", re.DOTALL)
_USING_DECL_TAIL_RE = re.compile(r"::\s*([A-Za-z_][A-Za-z0-9_]*)\s*$")
_TYPEDEF_KW_RE = re.compile(r"typedef\b")
_TYPEDEF_FNPTR_RE = re.compile(r"\([*\s^&A-Za-z_0-9:]*?([A-Za-z_][A-Za-z0-9_]*)\s*\)\s*\([^;]*\)\s*$", re.DOTALL)
_TYPEDEF_IDENT_TAIL_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*(?:\[[^\]]*\]\s*)*$", re.DOTALL)
_TYPEDEF_INLINE_RECORD_RE = re.compile(r"^\s*(?:struct|class|union)\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?=[:{])")
_QUAL_IDENT_RE = re.compile(r"(?:::\s*)?(?P<first>[A-Za-z_][A-Za-z0-9_]*)(?:\s*::\s*(?P<rest>[A-Za-z_][A-Za-z0-9_]*))*")
_ENUM_KW_RE = re.compile(r"enum\b")
_ENUM_SCOPED_RE = re.compile(r"^enum\s+(?:class|struct)\b")
_RECORD_KW_RE = re.compile(r"(?:struct|class|union)\b")

_SPECIFIER_IDENTS: Set[str] = {
    "__declspec",
    "__attribute__",
    "__attribute",
    "__cdecl",
    "__fastcall",
    "__stdcall",
    "__vectorcall",
    "__thiscall",
    "__forceinline",
    "__inline",
    "__restrict",
    "__ptr64",
    "__ptr32",
    "__unaligned",
    "WINAPI",
    "APIENTRY",
    "CALLBACK",
    "STDMETHODCALLTYPE",
    "final",
    "override",
}


class AbiValidationError(Exception):
    """Raised when one or more ABI validation invariants fail."""

    def __init__(self, errors: Sequence[str]):
        self.errors = list(errors)
        super().__init__("\n".join(self.errors))


@dataclasses.dataclass(frozen=True)
class FieldSpec:
    name: str
    pascal_name: str
    semantic_id: str
    offset: int
    type_name: str
    width: int
    natural_alignment: int
    is_signed: bool
    cpp_type: str
    access: str
    unaligned: bool = False
    overlap_group: Optional[str] = None
    overlap_note: Optional[str] = None


@dataclasses.dataclass(frozen=True)
class EvidenceSpec:
    rva: str
    symbol: str
    detail: str


@dataclasses.dataclass(frozen=True)
class ConsumerContractSpec:
    consumer: str
    required_fields: Tuple[str, ...]
    functions: Dict[str, Tuple[str, ...]] = dataclasses.field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {"required_fields": list(self.required_fields)}
        if self.functions:
            out["functions"] = {fn: list(flds) for fn, flds in self.functions.items()}
        return out


@dataclasses.dataclass(frozen=True)
class RecordSpec:
    semantic_id: str
    cpp_name: str
    target_id: str
    domain: str
    common_contract: Optional[str]
    status: str
    min_readable_size: int
    known_exact_size: Optional[int]
    alignment: int
    fields: Tuple[FieldSpec, ...]
    provenance: Dict[str, Any]
    evidence: Tuple[EvidenceSpec, ...]
    consumers: Tuple[str, ...]
    candidate_consumers: Tuple[str, ...]
    exclusions_note: Optional[str]
    conflict_reason: Optional[str]
    source_rel_path: str
    consumer_contracts: Dict[str, ConsumerContractSpec] = dataclasses.field(default_factory=dict)


@dataclasses.dataclass(frozen=True)
class CommonFieldRequirement:
    name: str
    semantic_id: str
    expected_types: Tuple[str, ...]
    allowed_access: Tuple[str, ...]


@dataclasses.dataclass(frozen=True)
class CommonContractSpec:
    semantic_id: str
    domain: str
    kind: str
    summary: str
    invariants: Tuple[str, ...]
    required_fields: Tuple[CommonFieldRequirement, ...]
    source_rel_path: str


@dataclasses.dataclass(frozen=True)
class TargetSpec:
    target_id: str
    platform: str
    arch: str
    display_version: str
    build_tag: str
    binary_identity: Dict[str, Any]
    records: Dict[str, RecordSpec]
    domains: Tuple[str, ...]
    source_rel_path: str


@dataclasses.dataclass(frozen=True)
class AbiDatabase:
    abi_dir: Path
    schema: Dict[str, Any]
    common_contracts: Dict[str, CommonContractSpec]
    targets: Dict[str, TargetSpec]


def is_strict_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def is_valid_cpp_identifier(ident: Any) -> bool:
    if not isinstance(ident, str):
        return False
    if not CPP_IDENT_RE.fullmatch(ident):
        return False
    if ident in CPP_KEYWORDS:
        return False
    if "__" in ident:
        return False
    return True


def snake_to_pascal(name: str) -> Optional[str]:
    if not is_valid_cpp_identifier(name):
        return None
    parts = [seg for seg in name.split("_") if seg]
    if not parts:
        return None
    pascal = "".join(seg[0].upper() + seg[1:] for seg in parts)
    if not PASCAL_IDENT_RE.fullmatch(pascal) or pascal in CPP_KEYWORDS:
        return None
    return pascal


def format_rel_path(path: Path, root: Path) -> str:
    try:
        return path.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return path.name


def load_strict_json_file(path: Path, root_for_diag: Path, errors: List[str]) -> Optional[Any]:
    rel = format_rel_path(path, root_for_diag)
    try:
        raw = path.read_bytes()
    except OSError as exc:
        errors.append(f"{rel}: unable to read file ({exc.__class__.__name__})")
        return None

    if raw.startswith(b"\xef\xbb\xbf"):
        errors.append(f"{rel}: UTF-8 BOM is forbidden; save as UTF-8 without BOM")
        return None
    if b"\r" in raw:
        errors.append(f"{rel}: CR (0x0D) line ending detected; strict LF (\\n) is required")
        return None

    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        errors.append(f"{rel}: invalid UTF-8 encoding at byte {exc.start}")
        return None

    dup_keys: List[str] = []

    def _no_dup_pairs(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
        out: Dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                dup_keys.append(k)
            out[k] = v
        return out

    try:
        doc = json.loads(text, object_pairs_hook=_no_dup_pairs)
    except json.JSONDecodeError as exc:
        errors.append(f"{rel}:{exc.lineno}:{exc.colno}: malformed JSON ({exc.msg})")
        return None

    if dup_keys:
        uniq = ", ".join(sorted(set(dup_keys)))
        errors.append(f"{rel}: duplicate JSON object key(s): {uniq}")
        return None

    _scan_hygiene(doc, rel, "$", errors)
    return doc


def _scan_hygiene(node: Any, rel: str, json_path: str, errors: List[str]) -> None:
    if isinstance(node, dict):
        for k, v in node.items():
            if k in FORBIDDEN_INHERITANCE_KEYS:
                errors.append(f"{rel} ({json_path}.{k}): cross-target inheritance key '{k}' is forbidden")
            if k in FORBIDDEN_TIMESTAMP_KEYS:
                errors.append(f"{rel} ({json_path}.{k}): non-deterministic timestamp key '{k}' is forbidden")
            _scan_hygiene(v, rel, f"{json_path}.{k}", errors)
    elif isinstance(node, list):
        for idx, item in enumerate(node):
            _scan_hygiene(item, rel, f"{json_path}[{idx}]", errors)
    elif isinstance(node, str):
        if WINDOWS_DRIVE_LEAK_RE.search(node) or POSIX_HOME_LEAK_RE.search(node):
            errors.append(f"{rel} ({json_path}): machine-local filesystem path is forbidden in ABI manifests")


def _validate_schema_doc(doc: Any, rel: str, errors: List[str]) -> Optional[Dict[str, Any]]:
    if not isinstance(doc, dict):
        errors.append(f"{rel}: root must be a JSON object")
        return None
    if doc.get("schema_version") != EXPECTED_SCHEMA_VERSION or not is_strict_int(doc.get("schema_version")):
        errors.append(f"{rel}: schema_version must be integer {EXPECTED_SCHEMA_VERSION}")

    platforms = doc.get("platforms")
    if not isinstance(platforms, dict) or set(platforms.keys()) != set(CLOSED_PLATFORMS.keys()):
        errors.append(f"{rel}: platforms must exactly equal {sorted(CLOSED_PLATFORMS.keys())}")
    else:
        for plat, (exp_arch, exp_fmt) in CLOSED_PLATFORMS.items():
            pinfo = platforms.get(plat)
            if not isinstance(pinfo, dict):
                errors.append(f"{rel}: platforms.{plat} must be an object")
                continue
            if pinfo.get("arch") != exp_arch or pinfo.get("binary_format") != exp_fmt:
                errors.append(f"{rel}: platforms.{plat} must keep arch='{exp_arch}', binary_format='{exp_fmt}'")

    statuses = doc.get("record_statuses")
    if not isinstance(statuses, list) or set(statuses) != CLOSED_RECORD_STATUSES or len(statuses) != len(CLOSED_RECORD_STATUSES):
        errors.append(f"{rel}: record_statuses must match closed set {sorted(CLOSED_RECORD_STATUSES)}")

    access_modes = doc.get("access_modes")
    if not isinstance(access_modes, list) or set(access_modes) != CLOSED_ACCESS_MODES or len(access_modes) != len(CLOSED_ACCESS_MODES):
        errors.append(f"{rel}: access_modes must match closed set {sorted(CLOSED_ACCESS_MODES)}")

    prim = doc.get("primitive_types")
    if not isinstance(prim, dict) or set(prim.keys()) != set(CLOSED_PRIMITIVE_TYPES.keys()):
        errors.append(f"{rel}: primitive_types must exactly match closed primitive type whitelist")
    else:
        for tname, (exp_w, exp_align, exp_signed, exp_cpp) in CLOSED_PRIMITIVE_TYPES.items():
            tinfo = prim.get(tname)
            if not isinstance(tinfo, dict):
                errors.append(f"{rel}: primitive_types.{tname} must be an object")
                continue
            if (
                tinfo.get("width") != exp_w
                or not is_strict_int(tinfo.get("width"))
                or tinfo.get("natural_alignment") != exp_align
                or not is_strict_int(tinfo.get("natural_alignment"))
                or tinfo.get("signed") is not exp_signed
                or tinfo.get("cpp_type") != exp_cpp
            ):
                errors.append(f"{rel}: primitive_types.{tname} metadata mismatch against closed ABI type table")

    return doc


def _validate_common_contracts(
    common_dir: Path,
    abi_dir: Path,
    errors: List[str],
) -> Dict[str, CommonContractSpec]:
    contracts: Dict[str, CommonContractSpec] = {}
    if not common_dir.is_dir():
        errors.append("common/: missing required common contract directory")
        return contracts

    json_files = sorted(p for p in common_dir.iterdir() if p.is_file() and p.suffix == ".json")
    for extra in sorted(p for p in common_dir.iterdir() if p.is_dir() or p.suffix != ".json"):
        errors.append(f"{format_rel_path(extra, abi_dir)}: unexpected entry inside common/")

    for jf in json_files:
        rel = format_rel_path(jf, abi_dir)
        doc = load_strict_json_file(jf, abi_dir, errors)
        if doc is None:
            continue
        if not isinstance(doc, dict):
            errors.append(f"{rel}: root must be a JSON object")
            continue
        if doc.get("schema_version") != EXPECTED_SCHEMA_VERSION or not is_strict_int(doc.get("schema_version")):
            errors.append(f"{rel}: schema_version must be integer {EXPECTED_SCHEMA_VERSION}")
        domain = doc.get("domain")
        if not is_valid_cpp_identifier(domain):
            errors.append(f"{rel}: domain must be a valid identifier")
            domain = jf.stem
        entries = doc.get("contracts")
        if not isinstance(entries, list) or not entries:
            errors.append(f"{rel}: contracts must be a non-empty array")
            continue

        for idx, entry in enumerate(entries):
            loc = f"{rel}:contracts[{idx}]"
            if not isinstance(entry, dict):
                errors.append(f"{loc}: contract entry must be an object")
                continue
            for req_k in ("semantic_id", "kind", "summary", "invariants", "required_fields"):
                if req_k not in entry:
                    errors.append(f"{loc}: missing required key '{req_k}'")

            sem_id = entry.get("semantic_id")
            if not isinstance(sem_id, str) or not SEMANTIC_ID_RE.fullmatch(sem_id):
                errors.append(f"{loc}: invalid semantic_id '{sem_id}'")
                continue
            if sem_id in contracts:
                errors.append(
                    f"{loc}: duplicate common contract semantic_id '{sem_id}' "
                    f"(first defined in {contracts[sem_id].source_rel_path})"
                )
                continue

            kind = entry.get("kind")
            summary = entry.get("summary")
            invariants = entry.get("invariants")
            req_fields = entry.get("required_fields")
            if not isinstance(kind, str) or not is_valid_cpp_identifier(kind):
                errors.append(f"{loc}: kind must be a valid identifier")
                continue
            if not isinstance(summary, str) or not summary.strip():
                errors.append(f"{loc}: summary must be a non-empty string")
                continue
            if not isinstance(invariants, list) or not invariants or not all(isinstance(s, str) and s.strip() for s in invariants):
                errors.append(f"{loc}: invariants must be a non-empty list of strings")
                continue
            if not isinstance(req_fields, list) or not req_fields:
                errors.append(f"{loc}: required_fields must be a non-empty list")
                continue

            parsed_reqs: List[CommonFieldRequirement] = []
            seen_fnames: Set[str] = set()
            for f_idx, rf in enumerate(req_fields):
                floc = f"{loc}.required_fields[{f_idx}]"
                if not isinstance(rf, dict):
                    errors.append(f"{floc}: required_field entry must be an object")
                    continue
                fname = rf.get("name")
                fsem = rf.get("semantic_id")
                exp_types = rf.get("expected_types")
                allow_acc = rf.get("allowed_access")
                if not is_valid_cpp_identifier(fname):
                    errors.append(f"{floc}: invalid field name '{fname}'")
                    continue
                if fname in seen_fnames:
                    errors.append(f"{floc}: duplicate required field name '{fname}'")
                    continue
                seen_fnames.add(fname)
                if not isinstance(fsem, str) or fsem != f"{sem_id}.{fname}":
                    errors.append(f"{floc}: semantic_id '{fsem}' must equal '{sem_id}.{fname}'")
                    continue
                if (
                    not isinstance(exp_types, list)
                    or not exp_types
                    or not all(isinstance(t, str) and t in CLOSED_PRIMITIVE_TYPES for t in exp_types)
                ):
                    errors.append(f"{floc}: expected_types must be a non-empty subset of closed primitive types")
                    continue
                if (
                    not isinstance(allow_acc, list)
                    or not allow_acc
                    or not all(isinstance(a, str) and a in CLOSED_ACCESS_MODES for a in allow_acc)
                ):
                    errors.append(f"{floc}: allowed_access must be a non-empty subset of {sorted(CLOSED_ACCESS_MODES)}")
                    continue
                parsed_reqs.append(
                    CommonFieldRequirement(
                        name=fname,
                        semantic_id=fsem,
                        expected_types=tuple(exp_types),
                        allowed_access=tuple(allow_acc),
                    )
                )

            contracts[sem_id] = CommonContractSpec(
                semantic_id=sem_id,
                domain=str(domain),
                kind=kind,
                summary=summary,
                invariants=tuple(invariants),
                required_fields=tuple(parsed_reqs),
                source_rel_path=rel,
            )

    return contracts


def _parse_hex_int(val: Any, pat: re.Pattern[str]) -> Optional[int]:
    if not isinstance(val, str) or not pat.fullmatch(val):
        return None
    return int(val, 16)


def validate_binary_identity(platform: str, ident: Any, loc: str, errors: List[str]) -> None:
    if not isinstance(ident, dict):
        errors.append(f"{loc}: binary_identity must be a JSON object")
        return

    if platform == "win64":
        req = (
            "format",
            "machine",
            "magic",
            "time_date_stamp",
            "size_of_image",
            "image_base",
            "anchor_rva",
            "anchor_sig_hex",
        )
        for k in req:
            if k not in ident:
                errors.append(f"{loc}: win64 binary_identity missing '{k}'")
        if ident.get("format") != "pe64":
            errors.append(f"{loc}: win64 binary_identity.format must be 'pe64'")
        machine = _parse_hex_int(ident.get("machine"), HEX32_RE)
        if machine != 0x8664:
            errors.append(f"{loc}: win64 binary_identity.machine must be '0x8664'")
        magic = _parse_hex_int(ident.get("magic"), HEX32_RE)
        if magic != 0x020B:
            errors.append(f"{loc}: win64 binary_identity.magic must be '0x020b'")
        tds = _parse_hex_int(ident.get("time_date_stamp"), HEX32_RE)
        if tds is None or tds <= 0 or tds > 0xFFFFFFFF:
            errors.append(f"{loc}: invalid win64 binary_identity.time_date_stamp")
        soi = _parse_hex_int(ident.get("size_of_image"), HEX32_RE)
        if soi is None or soi <= 0x1000 or soi > 0xFFFFFFFF:
            errors.append(f"{loc}: invalid win64 binary_identity.size_of_image")
        img_base = _parse_hex_int(ident.get("image_base"), HEX64_RE)
        if img_base is None or img_base <= 0:
            errors.append(f"{loc}: invalid win64 binary_identity.image_base")
        anchor_rva = _parse_hex_int(ident.get("anchor_rva"), HEX32_RE)
        if anchor_rva is None or anchor_rva <= 0 or (soi is not None and anchor_rva + 12 > soi):
            errors.append(f"{loc}: win64 binary_identity.anchor_rva out of bounds for size_of_image")
        sig_hex = ident.get("anchor_sig_hex")
        if not isinstance(sig_hex, str) or not HEX_SIG12_RE.fullmatch(sig_hex):
            errors.append(f"{loc}: win64 binary_identity.anchor_sig_hex must be exactly 24 hex chars (12 bytes)")
    elif platform == "macos_arm64":
        req = (
            "format",
            "magic",
            "cpu_type",
            "lc_uuid",
            "text_vmaddr",
            "text_rva_start",
            "text_rva_end",
        )
        for k in req:
            if k not in ident:
                errors.append(f"{loc}: macos_arm64 binary_identity missing '{k}'")
        if ident.get("format") != "macho_arm64":
            errors.append(f"{loc}: macos_arm64 binary_identity.format must be 'macho_arm64'")
        if _parse_hex_int(ident.get("magic"), HEX32_RE) != 0xFEEDFACF:
            errors.append(f"{loc}: macos_arm64 binary_identity.magic must be '0xfeedfacf'")
        if _parse_hex_int(ident.get("cpu_type"), HEX32_RE) != 0x0100000C:
            errors.append(f"{loc}: macos_arm64 binary_identity.cpu_type must be '0x0100000c'")
        uuid_s = ident.get("lc_uuid")
        if not isinstance(uuid_s, str) or not MACHO_UUID_RE.fullmatch(uuid_s):
            errors.append(f"{loc}: invalid macos_arm64 binary_identity.lc_uuid '{uuid_s}'")
        vmaddr = _parse_hex_int(ident.get("text_vmaddr"), HEX64_RE)
        if vmaddr is None or vmaddr <= 0:
            errors.append(f"{loc}: invalid macos_arm64 binary_identity.text_vmaddr")
        rva_s = _parse_hex_int(ident.get("text_rva_start"), HEX32_RE)
        rva_e = _parse_hex_int(ident.get("text_rva_end"), HEX32_RE)
        if rva_s is None or rva_e is None or rva_s >= rva_e:
            errors.append(f"{loc}: macos_arm64 text_rva_start must be < text_rva_end")


def _consumer_module_exists(src_dir: Path, platform: str, target_id: str, mod_name: str) -> bool:
    if mod_name in CORE_INFRA_MODULES:
        return False
    if platform == "macos_arm64":
        lane_dirs = [src_dir / "macos"]
    elif platform == "win64" and "v314" in target_id:
        lane_dirs = [src_dir / "v314"]
    elif (src_dir / target_id).is_dir():
        lane_dirs = [src_dir / target_id]
    else:
        lane_dirs = [
            src_dir,
            src_dir / "render_v2" / "bridge",
            src_dir / "render_v2" / "pipeline",
        ]

    for d in lane_dirs:
        for ext in (".cpp", ".h", ".hpp"):
            if (d / f"{mod_name}{ext}").is_file():
                return True
    return False


# Contract checks revisit the same source in multiple isolated trees. Cache only
# immutable lexical output by full text, never path, mtime or validation verdict.
@functools.lru_cache(maxsize=256)
def _strip_cpp_comments_and_strings(text: str) -> Tuple[str, Tuple[Tuple[int, str], ...]]:
    """
    Strip C/C++ line comments, block comments, string literals (including C++11 raw strings),
    and character literals (preserving C++14 digit separators like 1'000'000), replacing
    stripped text with spaces so line numbers remain 1-based exact.
    Extracts active #include "..." and #include <...> paths prior to string stripping.
    """
    norm = text.replace("\r\n", "\n").replace("\r", "\n")
    n = len(norm)
    out: List[str] = []
    includes: List[Tuple[int, str]] = []
    i = 0
    line_no = 1
    at_line_start = True

    def _skip_horiz_ws_and_inline_comments(pos: int) -> Tuple[int, bool]:
        while pos < n:
            ch_inner = norm[pos]
            if ch_inner in (" ", "\t"):
                pos += 1
            elif ch_inner == "/" and pos + 1 < n and norm[pos + 1] == "*":
                end_c = norm.find("*/", pos + 2)
                if end_c == -1:
                    return n, True
                if "\n" in norm[pos + 2 : end_c]:
                    break
                pos = end_c + 2
            else:
                break
        return pos, False

    while i < n:
        ch = norm[i]

        if ch == "\n":
            out.append("\n")
            line_no += 1
            at_line_start = True
            i += 1
            continue

        if ch in (" ", "\t", "\v", "\f"):
            out.append(" ")
            i += 1
            continue

        # Line comment // ...
        if ch == "/" and i + 1 < n and norm[i + 1] == "/":
            out.append("  ")
            i += 2
            while i < n:
                if norm[i] == "\\" and i + 1 < n and norm[i + 1] == "\n":
                    out.append(" \n")
                    line_no += 1
                    i += 2
                elif norm[i] == "\n":
                    break
                else:
                    out.append(" ")
                    i += 1
            continue

        # Block comment /* ... */
        if ch == "/" and i + 1 < n and norm[i + 1] == "*":
            out.append("  ")
            i += 2
            while i < n:
                if norm[i] == "*" and i + 1 < n and norm[i + 1] == "/":
                    out.append("  ")
                    i += 2
                    break
                if norm[i] == "\n":
                    out.append("\n")
                    line_no += 1
                    at_line_start = True
                else:
                    out.append(" ")
                i += 1
            continue

        # Preprocessor #include "..." or #include <...>
        if at_line_start and ch == "#":
            p, unterm = _skip_horiz_ws_and_inline_comments(i + 1)
            if (
                not unterm
                and norm.startswith("include", p)
                and (p + 7 == n or not (norm[p + 7].isalnum() or norm[p + 7] == "_"))
            ):
                q, unterm2 = _skip_horiz_ws_and_inline_comments(p + 7)
                if not unterm2 and q < n and norm[q] in ('"', "<"):
                    close_ch = '"' if norm[q] == '"' else ">"
                    r = q + 1
                    while r < n and norm[r] != close_ch and norm[r] != "\n":
                        r += 1
                    if r < n and norm[r] == close_ch:
                        includes.append((line_no, norm[q + 1 : r]))
                        out.append(" " * (r + 1 - i))
                        i = r + 1
                        at_line_start = False
                        continue
            at_line_start = False
            out.append("#")
            i += 1
            continue

        # C++11 raw string literal R"delim(...)delim" (with optional u8/u/U/L prefix)
        if i == 0 or not (norm[i - 1].isalnum() or norm[i - 1] == "_"):
            r_quote = -1
            if norm.startswith('R"', i):
                r_quote = i + 1
            elif norm.startswith(('uR"', 'UR"', 'LR"'), i):
                r_quote = i + 2
            elif norm.startswith('u8R"', i):
                r_quote = i + 3
            if r_quote != -1:
                open_paren = norm.find("(", r_quote + 1)
                if open_paren != -1:
                    delim = norm[r_quote + 1 : open_paren]
                    if len(delim) <= 16 and not any(
                        bad in delim for bad in (" ", "(", ")", "\\", "\t", "\v", "\f", "\n")
                    ):
                        close_seq = f"){delim}\""
                        end_raw = norm.find(close_seq, open_paren + 1)
                        stop = n if end_raw == -1 else end_raw + len(close_seq)
                        for k in range(i, stop):
                            if norm[k] == "\n":
                                out.append("\n")
                                line_no += 1
                            else:
                                out.append(" ")
                        i = stop
                        at_line_start = False
                        continue

        # Standard double-quoted string literal "..."
        if ch == '"':
            out.append(" ")
            i += 1
            at_line_start = False
            while i < n:
                c = norm[i]
                if c == "\\" and i + 1 < n:
                    if norm[i + 1] == "\n":
                        out.append(" \n")
                        line_no += 1
                    else:
                        out.append("  ")
                    i += 2
                    continue
                if c == '"':
                    out.append(" ")
                    i += 1
                    break
                if c == "\n":
                    out.append("\n")
                    line_no += 1
                    i += 1
                    break
                out.append(" ")
                i += 1
            continue

        # Single-quoted character literal '...' vs C++14 digit separator 1'000'000
        if ch == "'":
            b = i - 1
            while b >= 0 and (norm[b].isalnum() or norm[b] in ("_", "'")):
                b -= 1
            prev_tok = norm[b + 1 : i]
            if prev_tok == "" or prev_tok in ("u", "U", "L", "u8"):
                out.append(" ")
                i += 1
                at_line_start = False
                while i < n:
                    c = norm[i]
                    if c == "\\" and i + 1 < n:
                        if norm[i + 1] == "\n":
                            out.append(" \n")
                            line_no += 1
                        else:
                            out.append("  ")
                        i += 2
                        continue
                    if c == "'":
                        out.append(" ")
                        i += 1
                        break
                    if c == "\n":
                        out.append("\n")
                        line_no += 1
                        i += 1
                        break
                    out.append(" ")
                    i += 1
                continue
            at_line_start = False
            out.append("'")
            i += 1
            continue

        at_line_start = False
        out.append(ch)
        i += 1

    return "".join(out), tuple(includes)


def _classify_source_lane_and_module(
    rel_posix: str,
    known_target_ids: Set[str],
) -> Optional[Tuple[str, str]]:
    parts = rel_posix.split("/")
    if "third_party" in parts:
        return None
    filename = parts[-1]
    p_obj = Path(filename)
    if p_obj.suffix.lower() not in SCANNED_SOURCE_SUFFIXES:
        return None
    mod_stem = p_obj.stem

    if len(parts) == 1:
        if mod_stem in CORE_INFRA_MODULES:
            return "core_infra", mod_stem
        return "win64_v462_9281", mod_stem

    top_sub = parts[0]
    if top_sub == "v314":
        return "win64_v314_b9c5", mod_stem
    if top_sub == "macos":
        return "macos_arm64_v462_9281", mod_stem
    if top_sub in known_target_ids:
        return top_sub, mod_stem
    if top_sub == "render_v2" and len(parts) >= 3 and parts[1] in ("bridge", "pipeline"):
        return "win64_v462_9281", mod_stem
    return f"subdir:{top_sub}", mod_stem


@dataclasses.dataclass(frozen=True)
class _ScannedSourceFile:
    rel_posix: str
    lane: str
    mod_name: str
    code_only: str
    nl_offsets: Tuple[int, ...]
    includes: Tuple[Tuple[int, str], ...]
    direct_target_lines: Dict[str, int]


@dataclasses.dataclass(frozen=True)
class _ExtractedSymbolDef:
    file_rel: str
    name: str
    def_span: Tuple[int, int]
    rhs: str
    rhs_tokens: frozenset[str]


def _is_trackable_symbol_ident(ident: str) -> bool:
    if not CPP_IDENT_RE.fullmatch(ident):
        return False
    if ident in CPP_KEYWORDS or ident in _SPECIFIER_IDENTS:
        return False
    return True


def _find_matching_delim(text: str, open_pos: int, open_ch: str, close_ch: str, limit: int) -> int:
    depth = 1
    i = open_pos + 1
    while i < limit:
        ch = text[i]
        if ch == open_ch:
            depth += 1
        elif ch == close_ch:
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return limit


def _skip_angle_group(text: str, open_lt: int, limit: int) -> int:
    """
    Advance past a balanced '<...>' group starting at open_lt.
    Returns index one past matching '>', or open_lt + 1 if ';' is hit or unmatched.
    """
    angle_d = 1
    paren_d = 0
    brace_d = 0
    bracket_d = 0
    i = open_lt + 1
    while i < limit and angle_d > 0:
        ch = text[i]
        if ch == "(":
            paren_d += 1
        elif ch == ")":
            paren_d = max(0, paren_d - 1)
        elif ch == "[":
            bracket_d += 1
        elif ch == "]":
            bracket_d = max(0, bracket_d - 1)
        elif ch == "{":
            brace_d += 1
        elif ch == "}":
            brace_d = max(0, brace_d - 1)
        elif paren_d == 0 and bracket_d == 0 and brace_d == 0:
            if ch == ";":
                return open_lt + 1
            if ch == "<":
                angle_d += 1
            elif ch == ">" and not (i > open_lt and text[i - 1] == "-"):
                angle_d -= 1
                if angle_d == 0:
                    return i + 1
        i += 1
    return open_lt + 1


def _skip_leading_attrs(text: str, pos: int, limit: int) -> int:
    cur = pos
    while cur < limit:
        while cur < limit and text[cur].isspace():
            cur += 1
        if cur >= limit:
            break
        if text.startswith("[[", cur):
            end_outer = _find_matching_delim(text, cur, "[", "]", limit)
            cur = min(end_outer + 1, limit)
            continue
        m_spec = _LEADING_ATTR_SPEC_RE.match(text, cur, limit)
        if m_spec is not None:
            open_p = text.find("(", cur)
            close_p = _find_matching_delim(text, open_p, "(", ")", limit)
            cur = min(close_p + 1, limit)
            continue
        break
    return cur


def _skip_template_prefix(text: str, pos: int, limit: int) -> Tuple[int, str]:
    cur = pos
    found = False
    while cur < limit:
        p = _skip_leading_attrs(text, cur, limit)
        m_tpl = _TEMPLATE_KW_RE.match(text, p, limit)
        if m_tpl is None:
            break
        open_lt = text.find("<", p)
        after_gt = _skip_angle_group(text, open_lt, limit)
        if after_gt <= open_lt + 1:
            break
        cur = after_gt
        found = True

        # Optional C++20 requires-clause immediately following template<...>
        r_pos = _skip_leading_attrs(text, cur, limit)
        m_req = _REQUIRES_KW_RE.match(text, r_pos, limit)
        if m_req is not None:
            q = m_req.end()
            while q < limit:
                while q < limit and text[q].isspace():
                    q += 1
                if q < limit and text[q] == "(":
                    cp = _find_matching_delim(text, q, "(", ")", limit)
                    q = min(cp + 1, limit)
                    cur = q
                else:
                    m_qid = _QUAL_IDENT_RE.match(text, q, limit)
                    if m_qid is None or m_qid.group("first") in CPP_KEYWORDS:
                        break
                    q = m_qid.end()
                    while q < limit and text[q].isspace():
                        q += 1
                    if q < limit and text[q] == "<":
                        q = _skip_angle_group(text, q, limit)
                    cur = q
                while q < limit and text[q].isspace():
                    q += 1
                if text.startswith("&&", q) or text.startswith("||", q):
                    q += 2
                    continue
                break
    if not found:
        return pos, ""
    return cur, text[pos:cur]


def _scan_to_top_semi(text: str, pos: int, limit: int) -> int:
    paren_d = 0
    brace_d = 0
    bracket_d = 0
    i = pos
    while i < limit:
        ch = text[i]
        if ch == "(":
            paren_d += 1
        elif ch == ")":
            paren_d = max(0, paren_d - 1)
        elif ch == "[":
            bracket_d += 1
        elif ch == "]":
            bracket_d = max(0, bracket_d - 1)
        elif ch == "{":
            brace_d += 1
        elif ch == "}":
            brace_d = max(0, brace_d - 1)
        elif ch == ";" and paren_d == 0 and brace_d == 0 and bracket_d == 0:
            return i
        i += 1
    return limit


def _extract_macros_and_blank_pp(code_only: str) -> Tuple[str, List[Tuple[str, Tuple[int, int], str]]]:
    """
    Extract #define MACRO[(...)] rhs definitions and blank all remaining preprocessor
    directives (#pragma, #if/#ifdef/#else/#endif, #define, #undef) to spaces while
    preserving exact character offsets and newline positions.
    """
    n = len(code_only)
    chars = list(code_only)
    macros: List[Tuple[str, Tuple[int, int], str]] = []
    i = 0
    while i < n:
        line_start = i
        p = line_start
        while p < n and chars[p] == " ":
            p += 1
        if p < n and chars[p] == "#":
            q = p
            while q < n:
                if chars[q] == "\\" and q + 1 < n and chars[q + 1] == "\n":
                    q += 2
                elif chars[q] == "\n":
                    break
                else:
                    q += 1
            pp_slice = code_only[p:q]
            m_def = _PP_DEFINE_RE.match(pp_slice)
            if m_def is not None:
                m_name = m_def.group(1)
                m_span = (p + m_def.start(1), p + m_def.end(1))
                after_name = m_def.end(1)
                if after_name < len(pp_slice) and pp_slice[after_name] == "(":
                    cp = _find_matching_delim(pp_slice, after_name, "(", ")", len(pp_slice))
                    rhs = pp_slice[min(cp + 1, len(pp_slice)) :].replace("\\\n", "\n")
                else:
                    rhs = pp_slice[after_name:].replace("\\\n", "\n")
                if rhs.strip() and _is_trackable_symbol_ident(m_name):
                    macros.append((m_name, m_span, rhs))
            for k in range(p, q):
                if chars[k] != "\n":
                    chars[k] = " "
            i = q + 1 if q < n else n
        else:
            nl = code_only.find("\n", i)
            i = n if nl == -1 else nl + 1
    return "".join(chars), macros


def _find_ident_before_pos(text: str, start: int, end_pos: int) -> Optional[Tuple[str, Tuple[int, int]]]:
    """
    Locate an identifier immediately preceding end_pos (allowing whitespace and an optional
    trailing '<...>' specialization argument list right before end_pos).
    """
    q = end_pos
    while q > start and text[q - 1].isspace():
        q -= 1
    if q > start and text[q - 1] == ">":
        # Walk backwards across balanced '<...>' if present (e.g. fn_name<T>(...))
        angle_d = 1
        paren_d = 0
        bracket_d = 0
        k = q - 2
        while k >= start and angle_d > 0:
            ch = text[k]
            if ch == ")":
                paren_d += 1
            elif ch == "(":
                paren_d = max(0, paren_d - 1)
            elif ch == "]":
                bracket_d += 1
            elif ch == "[":
                bracket_d = max(0, bracket_d - 1)
            elif paren_d == 0 and bracket_d == 0:
                if ch == ">" and not (k > start and text[k - 1] == "-"):
                    angle_d += 1
                elif ch == "<":
                    angle_d -= 1
            k -= 1
        if angle_d == 0:
            q = k + 1
            while q > start and text[q - 1].isspace():
                q -= 1

    ident_end = q
    while q > start and (text[q - 1].isalnum() or text[q - 1] == "_"):
        q -= 1
    if q == ident_end:
        return None
    ident = text[q:ident_end]
    if not (ident[0].isalpha() or ident[0] == "_"):
        return None
    return ident, (q, ident_end)


def _find_callable_or_ctor_ident(text: str, start: int, end: int) -> Optional[Tuple[str, Tuple[int, int]]]:
    """
    Scan text[start:end] at top level for 'ident ( params )', skipping specifier/keyword
    parentheses such as alignas(...), decltype(...), noexcept(...), requires(...), __declspec(...),
    and skipping '<...>' template argument lists on return/variable types.
    """
    found: Optional[Tuple[str, Tuple[int, int]]] = None
    i = start
    while i < end:
        ch = text[i]
        if ch == "[":
            cp = _find_matching_delim(text, i, "[", "]", end)
            i = min(cp + 1, end)
            continue
        if ch == "{":
            cp = _find_matching_delim(text, i, "{", "}", end)
            i = min(cp + 1, end)
            continue
        if ch == "<":
            prev_id = _find_ident_before_pos(text, start, i)
            if prev_id is not None and prev_id[0] != "operator":
                after_gt = _skip_angle_group(text, i, end)
                if after_gt > i + 1:
                    if after_gt < end:
                        p_ws = after_gt
                        while p_ws < end and text[p_ws].isspace():
                            p_ws += 1
                        if p_ws < end and text[p_ws] == "(":
                            # Specialization call/fn e.g. my_fn<T>(...)
                            i = p_ws
                            continue
                    i = after_gt
                    continue
        if ch == "(":
            cp = _find_matching_delim(text, i, "(", ")", end)
            cand = _find_ident_before_pos(text, start, i)
            if cand is not None:
                ident, span = cand
                if _is_trackable_symbol_ident(ident):
                    found = (ident, span)
            i = min(cp + 1, end)
            continue
        i += 1
    if found is None:
        m_fp = _TYPEDEF_FNPTR_RE.search(text[start:end])
        if m_fp is not None and _is_trackable_symbol_ident(m_fp.group(1)):
            s0, s1 = m_fp.span(1)
            return m_fp.group(1), (start + s0, start + s1)
    return found


def _split_top_level_declarators(text: str, start: int, end: int) -> List[Tuple[int, int]]:
    spans: List[Tuple[int, int]] = []
    seg_start = start
    paren_d = 0
    brace_d = 0
    bracket_d = 0
    i = start
    while i < end:
        ch = text[i]
        if ch == "(":
            paren_d += 1
        elif ch == ")":
            paren_d = max(0, paren_d - 1)
        elif ch == "[":
            bracket_d += 1
        elif ch == "]":
            bracket_d = max(0, bracket_d - 1)
        elif ch == "{":
            brace_d += 1
        elif ch == "}":
            brace_d = max(0, brace_d - 1)
        elif paren_d == 0 and brace_d == 0 and bracket_d == 0:
            if ch == "<":
                prev_id = _find_ident_before_pos(text, seg_start, i)
                if prev_id is not None and prev_id[0] != "operator":
                    after_gt = _skip_angle_group(text, i, end)
                    if after_gt > i + 1:
                        i = after_gt
                        continue
            elif ch == ",":
                spans.append((seg_start, i))
                seg_start = i + 1
        i += 1
    spans.append((seg_start, end))
    return spans


def _find_top_level_assign(text: str, start: int, end: int) -> Optional[int]:
    paren_d = 0
    brace_d = 0
    bracket_d = 0
    i = start
    while i < end:
        ch = text[i]
        if ch == "(":
            paren_d += 1
        elif ch == ")":
            paren_d = max(0, paren_d - 1)
        elif ch == "[":
            bracket_d += 1
        elif ch == "]":
            bracket_d = max(0, bracket_d - 1)
        elif ch == "{":
            brace_d += 1
        elif ch == "}":
            brace_d = max(0, brace_d - 1)
        elif paren_d == 0 and brace_d == 0 and bracket_d == 0:
            if ch == "<":
                prev_id = _find_ident_before_pos(text, start, i)
                if prev_id is not None and prev_id[0] != "operator":
                    after_gt = _skip_angle_group(text, i, end)
                    if after_gt > i + 1:
                        i = after_gt
                        continue
            elif ch == "=":
                prev_ch = text[i - 1] if i > start else ""
                next_ch = text[i + 1] if i + 1 < end else ""
                if next_ch != "=" and prev_ch not in ("=", "!", "<", ">"):
                    return i
        i += 1
    return None


def _strip_trailing_arrays_and_brace_init(
    text: str,
    start: int,
    end: int,
) -> Tuple[int, Optional[Tuple[int, int]]]:
    """
    For a declarator without '=', locate any trailing '{ init }' at top-level and strip
    trailing '[N]' array dimensions to return (ident_search_end, brace_init_span).
    """
    brace_span: Optional[Tuple[int, int]] = None
    paren_d = 0
    bracket_d = 0
    i = start
    while i < end:
        ch = text[i]
        if ch == "(":
            paren_d += 1
        elif ch == ")":
            paren_d = max(0, paren_d - 1)
        elif ch == "[":
            bracket_d += 1
        elif ch == "]":
            bracket_d = max(0, bracket_d - 1)
        elif ch == "<" and paren_d == 0 and bracket_d == 0:
            prev_id = _find_ident_before_pos(text, start, i)
            if prev_id is not None and prev_id[0] != "operator":
                after_gt = _skip_angle_group(text, i, end)
                if after_gt > i + 1:
                    i = after_gt
                    continue
        elif ch == "{" and paren_d == 0 and bracket_d == 0:
            cb = _find_matching_delim(text, i, "{", "}", end)
            brace_span = (i, min(cb + 1, end))
            end = i
            break
        i += 1

    q = end
    while q > start:
        while q > start and text[q - 1].isspace():
            q -= 1
        if q > start and text[q - 1] == "]":
            k = q - 2
            b_depth = 1
            while k >= start and b_depth > 0:
                if text[k] == "]":
                    b_depth += 1
                elif text[k] == "[":
                    b_depth -= 1
                k -= 1
            if b_depth == 0:
                q = k + 1
                continue
        break
    return q, brace_span


def _extract_semi_decl_symbols(
    text: str,
    decl_start: int,
    decl_end: int,
    tpl_text: str,
    extra_type_prefix: str,
    out_defs: List[Tuple[str, Tuple[int, int], str]],
) -> None:
    parts = _split_top_level_declarators(text, decl_start, decl_end)
    shared_base_type = extra_type_prefix

    for idx, (p_start, p_end) in enumerate(parts):
        if text[p_start:p_end].strip() == "":
            continue
        eq_pos = _find_top_level_assign(text, p_start, p_end)
        if eq_pos is not None:
            lhs_end = eq_pos
            init_rhs = text[eq_pos + 1 : p_end]
            fn_cand = _find_callable_or_ctor_ident(text, p_start, lhs_end)
            if fn_cand is not None:
                sym, sym_span = fn_cand
                rhs = (
                    f"{tpl_text} {shared_base_type if idx > 0 else ''} "
                    f"{text[p_start : sym_span[0]]} {text[sym_span[1] : lhs_end]} {init_rhs}"
                )
                out_defs.append((sym, sym_span, rhs))
                continue

            ident_limit, _ = _strip_trailing_arrays_and_brace_init(text, p_start, lhs_end)
            cand = _find_ident_before_pos(text, p_start, ident_limit)
            if cand is not None and _is_trackable_symbol_ident(cand[0]):
                sym, sym_span = cand
                if idx == 0:
                    shared_base_type = f"{extra_type_prefix} {text[p_start : sym_span[0]]}"
                lhs_without_sym = f"{text[p_start : sym_span[0]]} {text[sym_span[1] : lhs_end]}"
                rhs = f"{tpl_text} {shared_base_type if idx > 0 else ''} {lhs_without_sym} {init_rhs}"
                out_defs.append((sym, sym_span, rhs))
            continue

        # No '=' at top-level: check callable prototype / constructor-init 'ident(args)'
        fn_cand = _find_callable_or_ctor_ident(text, p_start, p_end)
        if fn_cand is not None:
            sym, sym_span = fn_cand
            if idx == 0:
                shared_base_type = f"{extra_type_prefix} {text[p_start : sym_span[0]]}"
            rhs = (
                f"{tpl_text} {shared_base_type if idx > 0 else ''} "
                f"{text[p_start : sym_span[0]]} {text[sym_span[1] : p_end]}"
            )
            out_defs.append((sym, sym_span, rhs))
            continue

        # Brace-initialized variable 'Type ident{init}' or plain declaration 'Type ident'
        ident_limit, brace_span = _strip_trailing_arrays_and_brace_init(text, p_start, p_end)
        cand = _find_ident_before_pos(text, p_start, ident_limit)
        if cand is None or not _is_trackable_symbol_ident(cand[0]):
            continue
        sym, sym_span = cand
        prefix_slice = text[p_start : sym_span[0]]
        if idx == 0 and not extra_type_prefix.strip() and not prefix_slice.strip():
            # Bare single identifier statement with no type specifier
            continue
        if idx == 0:
            shared_base_type = f"{extra_type_prefix} {prefix_slice}"
        brace_rhs = text[brace_span[0] : brace_span[1]] if brace_span is not None else ""
        rhs = (
            f"{tpl_text} {shared_base_type if idx > 0 else prefix_slice} "
            f"{text[sym_span[1] : ident_limit]} {brace_rhs}"
        )
        out_defs.append((sym, sym_span, rhs))


def _walk_namespace_scope(
    text: str,
    start: int,
    end: int,
    out_defs: List[Tuple[str, Tuple[int, int], str]],
    out_ns_aliases: List[Tuple[str, Tuple[int, int], str]],
) -> None:
    pos = start
    while pos < end:
        while pos < end and (text[pos].isspace() or text[pos] == ";"):
            pos += 1
        if pos >= end:
            break
        if text[pos] == "}":
            pos += 1
            continue

        stmt_start = pos
        cur = _skip_leading_attrs(text, pos, end)
        if cur >= end:
            break

        # 1. namespace { ... } / namespace foo::bar { ... } / namespace alias = target;
        m_ns = _NAMESPACE_KW_RE.match(text, cur, end)
        if m_ns is not None:
            p = m_ns.end()
            while p < end and text[p] not in ("{", "=", ";"):
                p += 1
            if p < end and text[p] == "{":
                cb = _find_matching_delim(text, p, "{", "}", end)
                _walk_namespace_scope(text, p + 1, cb, out_defs, out_ns_aliases)
                pos = min(cb + 1, end)
                continue
            if p < end and text[p] == "=":
                semi = _scan_to_top_semi(text, p + 1, end)
                alias_cand = _find_ident_before_pos(text, m_ns.end(), p)
                if alias_cand is not None and _is_trackable_symbol_ident(alias_cand[0]):
                    out_ns_aliases.append((alias_cand[0], alias_cand[1], text[p + 1 : semi]))
                pos = min(semi + 1, end)
                continue
            pos = min(p + 1, end)
            continue

        # 2. extern "C" { ... } (after string blanking -> 'extern   {')
        m_ext = _EXTERN_BLOCK_RE.match(text, cur, end)
        if m_ext is not None:
            brace_pos = text.find("{", cur)
            cb = _find_matching_delim(text, brace_pos, "{", "}", end)
            _walk_namespace_scope(text, brace_pos + 1, cb, out_defs, out_ns_aliases)
            pos = min(cb + 1, end)
            continue

        # 3. static_assert(...) / asm(...)
        if _SKIP_STMT_KW_RE.match(text, cur, end) is not None:
            semi = _scan_to_top_semi(text, cur, end)
            pos = min(semi + 1, end)
            continue

        # Optional template <...> prefix
        after_tpl, tpl_text = _skip_template_prefix(text, cur, end)
        kw_pos = _skip_leading_attrs(text, after_tpl, end)
        if kw_pos >= end:
            break

        # 4. using Alias = ...; / template <...> using Alias = ...; / using ns::Sym;
        if _USING_KW_RE.match(text, kw_pos, end) is not None:
            semi = _scan_to_top_semi(text, kw_pos, end)
            u_slice = text[kw_pos:semi]
            if _USING_NS_RE.match(u_slice) is None:
                m_ua = _USING_ALIAS_RE.match(u_slice)
                if m_ua is not None:
                    sym = m_ua.group(1)
                    sym_span = (kw_pos + m_ua.start(1), kw_pos + m_ua.end(1))
                    if _is_trackable_symbol_ident(sym):
                        out_defs.append((sym, sym_span, f"{tpl_text} {m_ua.group(2)}"))
                elif "=" not in u_slice:
                    m_ud = _USING_DECL_TAIL_RE.search(u_slice)
                    if m_ud is not None:
                        sym = m_ud.group(1)
                        sym_span = (kw_pos + m_ud.start(1), kw_pos + m_ud.end(1))
                        if _is_trackable_symbol_ident(sym):
                            out_defs.append((sym, sym_span, u_slice[len("using") :]))
            pos = min(semi + 1, end)
            continue

        # 5. typedef ... Alias;
        m_td = _TYPEDEF_KW_RE.match(text, kw_pos, end)
        if m_td is not None:
            semi = _scan_to_top_semi(text, kw_pos, end)
            td_off = m_td.end()
            td_body = text[td_off:semi]
            m_td_rec = _TYPEDEF_INLINE_RECORD_RE.match(td_body)
            if m_td_rec is not None and _is_trackable_symbol_ident(m_td_rec.group(1)):
                ts0, ts1 = m_td_rec.span(1)
                out_defs.append(
                    (m_td_rec.group(1), (td_off + ts0, td_off + ts1), td_body[:ts0] + " " + td_body[ts1:])
                )
            m_fp = _TYPEDEF_FNPTR_RE.search(td_body)
            if m_fp is not None:
                sym = m_fp.group(1)
                s0, s1 = m_fp.span(1)
                if _is_trackable_symbol_ident(sym):
                    rhs = td_body[:s0] + " " + td_body[s1:]
                    out_defs.append((sym, (td_off + s0, td_off + s1), rhs))
            else:
                m_ti = _TYPEDEF_IDENT_TAIL_RE.search(td_body)
                if m_ti is not None:
                    sym = m_ti.group(1)
                    s0, s1 = m_ti.span(1)
                    if _is_trackable_symbol_ident(sym):
                        rhs = td_body[:s0] + " " + td_body[s1:]
                        out_defs.append((sym, (td_off + s0, td_off + s1), rhs))
            pos = min(semi + 1, end)
            continue

        # 6. enum [class|struct] [Name] [: Base] { ... } [var];
        m_en = _ENUM_KW_RE.match(text, kw_pos, end)
        if m_en is not None:
            p = m_en.end()
            while p < end and text[p] not in ("{", ";"):
                p += 1
            if p >= end or text[p] == ";":
                pos = min(p + 1, end)
                continue
            cb = _find_matching_delim(text, p, "{", "}", end)
            semi = _scan_to_top_semi(text, min(cb + 1, end), end)
            en_hdr = text[kw_pos:p]
            colon_idx = en_hdr.find(":")
            base_part = en_hdr[colon_idx + 1 :] if colon_idx != -1 else ""
            name_part_end = kw_pos + colon_idx if colon_idx != -1 else p
            is_scoped = _ENUM_SCOPED_RE.match(en_hdr) is not None
            name_cand = _find_ident_before_pos(text, kw_pos, name_part_end)
            enum_tag = ""
            if name_cand is not None and name_cand[0] not in ("enum", "class", "struct"):
                if _is_trackable_symbol_ident(name_cand[0]):
                    enum_tag = name_cand[0]
                    out_defs.append(
                        (enum_tag, name_cand[1], f"{base_part} {text[p + 1 : cb]}")
                    )
            if not is_scoped:
                for es, ee in _split_top_level_declarators(text, p + 1, cb):
                    eq = _find_top_level_assign(text, es, ee)
                    if eq is not None:
                        ec = _find_ident_before_pos(text, es, eq)
                        if ec is not None and _is_trackable_symbol_ident(ec[0]):
                            out_defs.append((ec[0], ec[1], f"{base_part} {text[eq + 1 : ee]}"))
            if cb + 1 < semi:
                _extract_semi_decl_symbols(text, cb + 1, semi, "", enum_tag or text[p + 1 : cb], out_defs)
            pos = min(semi + 1, end)
            continue

        # 7. struct / class / union definition or forward declaration
        m_rec = _RECORD_KW_RE.match(text, kw_pos, end)
        if m_rec is not None:
            p_tag = _skip_leading_attrs(text, m_rec.end(), end)
            seen_tags: List[Tuple[str, Tuple[int, int]]] = []
            q = p_tag
            while q < end:
                q = _skip_leading_attrs(text, q, end)
                m_t = IDENT_TOKEN_RE.match(text, q, end)
                if m_t is None or m_t.group(0) == "final" or not _is_trackable_symbol_ident(m_t.group(0)):
                    break
                seen_tags.append((m_t.group(0), m_t.span(0)))
                q = m_t.end()
                while q < end and text[q].isspace():
                    q += 1
                if q < end and text[q] == "<":
                    q = _skip_angle_group(text, q, end)
                    while q < end and text[q].isspace():
                        q += 1
                    break

            if seen_tags:
                tag_name, tag_span = seen_tags[-1]
                prior_tags_text = " ".join(t[0] for t in seen_tags[:-1])
                m_fin = IDENT_TOKEN_RE.match(text, q, end)
                if m_fin is not None and m_fin.group(0) == "final":
                    q = m_fin.end()
                    while q < end and text[q].isspace():
                        q += 1
                if q < end and text[q] == ";" and len(seen_tags) == 1:
                    pos = q + 1
                    continue
                if q < end and text[q] in ("{", ":"):
                    b_pos = q
                    while b_pos < end and text[b_pos] not in ("{", ";"):
                        if text[b_pos] == "(":
                            cp = _find_matching_delim(text, b_pos, "(", ")", end)
                            b_pos = min(cp + 1, end)
                        else:
                            b_pos += 1
                    if b_pos < end and text[b_pos] == "{":
                        cb = _find_matching_delim(text, b_pos, "{", "}", end)
                        base_clause = text[q:b_pos]
                        body_text = text[b_pos + 1 : cb]
                        out_defs.append(
                            (tag_name, tag_span, f"{tpl_text} {prior_tags_text} {base_clause} {body_text}")
                        )
                        semi = _scan_to_top_semi(text, min(cb + 1, end), end)
                        if cb + 1 < semi:
                            _extract_semi_decl_symbols(text, cb + 1, semi, tpl_text, tag_name, out_defs)
                        pos = min(semi + 1, end)
                        continue
            elif p_tag < end and text[p_tag] == "{":
                # Anonymous struct { ... } var_name;
                cb = _find_matching_delim(text, p_tag, "{", "}", end)
                semi = _scan_to_top_semi(text, min(cb + 1, end), end)
                if cb + 1 < semi:
                    _extract_semi_decl_symbols(
                        text, cb + 1, semi, tpl_text, text[p_tag + 1 : cb], out_defs
                    )
                pos = min(semi + 1, end)
                continue

        # 8. General function definition, function prototype, variable/constant, or concept
        paren_d = 0
        bracket_d = 0
        top_eq_pos: Optional[int] = None
        stop_pos = kw_pos
        while stop_pos < end:
            ch = text[stop_pos]
            if ch == "(":
                paren_d += 1
            elif ch == ")":
                paren_d = max(0, paren_d - 1)
            elif ch == "[":
                bracket_d += 1
            elif ch == "]":
                bracket_d = max(0, bracket_d - 1)
            elif paren_d == 0 and bracket_d == 0:
                if ch == "=" and top_eq_pos is None:
                    prev_ch = text[stop_pos - 1] if stop_pos > kw_pos else ""
                    next_ch = text[stop_pos + 1] if stop_pos + 1 < end else ""
                    if next_ch != "=" and prev_ch not in ("=", "!", "<", ">"):
                        top_eq_pos = stop_pos
                elif ch in (";", "{"):
                    break
            stop_pos += 1

        if stop_pos >= end:
            break

        if text[stop_pos] == "{" and top_eq_pos is None:
            fn_cand = _find_callable_or_ctor_ident(text, kw_pos, stop_pos)
            if fn_cand is not None:
                fn_name, fn_span = fn_cand
                cb = _find_matching_delim(text, stop_pos, "{", "}", end)
                rhs = (
                    f"{text[stmt_start : fn_span[0]]} "
                    f"{text[fn_span[1] : min(cb + 1, end)]}"
                )
                out_defs.append((fn_name, fn_span, rhs))
                pos = min(cb + 1, end)
                continue

        semi = _scan_to_top_semi(text, stop_pos, end) if text[stop_pos] == "{" else stop_pos
        _extract_semi_decl_symbols(text, kw_pos, semi, tpl_text, "", out_defs)
        pos = min(semi + 1, end)


@functools.lru_cache(maxsize=256)
def _extract_file_symbol_defs(
    file_rel: str,
    code_only: str,
) -> Tuple[Tuple[_ExtractedSymbolDef, ...], Tuple[Tuple[str, Tuple[int, int], str], ...]]:
    clean_cpp, macros = _extract_macros_and_blank_pp(code_only)
    raw_defs: List[Tuple[str, Tuple[int, int], str]] = list(macros)
    ns_aliases: List[Tuple[str, Tuple[int, int], str]] = []
    _walk_namespace_scope(clean_cpp, 0, len(clean_cpp), raw_defs, ns_aliases)
    extracted: List[_ExtractedSymbolDef] = []
    for sym_name, def_span, rhs in raw_defs:
        extracted.append(
            _ExtractedSymbolDef(
                file_rel=file_rel,
                name=sym_name,
                def_span=def_span,
                rhs=rhs,
                rhs_tokens=frozenset(IDENT_TOKEN_RE.findall(rhs)),
            )
        )
    return tuple(extracted), tuple(ns_aliases)


def reconcile_source_consumers(
    src_dir: Path,
    targets_by_id: Dict[str, TargetSpec],
    errors: List[str],
) -> None:
    """
    Bidirectionally reconcile C++ production references under src_dir against
    each ABI record's declared consumers list and enforce both direct and
    transitive (#include + type-alias/wrapper) cross-target lane isolation.
    """
    src_root = src_dir.resolve()
    known_target_ids = set(targets_by_id.keys())

    struct_to_record: Dict[str, Dict[str, RecordSpec]] = {}
    for tid, tspec in targets_by_id.items():
        struct_to_record[tid] = {
            f"{rec.cpp_name}Layout": rec for rec in tspec.records.values()
        }

    actual_refs: Dict[Tuple[str, str], Dict[str, str]] = {}

    def _record_actual_ref(tid: str, sem_id: str, mod_name: str, loc_str: str) -> None:
        bucket = actual_refs.setdefault((tid, sem_id), {})
        if mod_name not in bucket:
            bucket[mod_name] = loc_str

    source_paths: List[Path] = []
    for dirpath, dirnames, filenames in os.walk(src_root, topdown=True, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d != "third_party" and not (Path(dirpath) / d).is_symlink())
        for fn in sorted(filenames):
            fp = Path(dirpath) / fn
            if fp.is_symlink() or not fp.is_file():
                continue
            if fp.suffix.lower() in SCANNED_SOURCE_SUFFIXES:
                source_paths.append(fp)

    scanned_files: Dict[str, _ScannedSourceFile] = {}

    for fp in sorted(source_paths, key=lambda p: p.relative_to(src_root).as_posix()):
        rel_posix = fp.relative_to(src_root).as_posix()
        classified = _classify_source_lane_and_module(rel_posix, known_target_ids)
        if classified is None:
            continue
        file_lane, mod_name = classified

        try:
            raw_text = fp.read_bytes().decode("utf-8", errors="replace")
        except OSError as exc:
            errors.append(f"src/{rel_posix}: unable to read source file ({exc.__class__.__name__})")
            continue

        code_only, includes = _strip_cpp_comments_and_strings(raw_text)
        nl_offsets = tuple(m.start() for m in re.finditer("\n", code_only))

        def _offset_to_line(char_off: int, nls: Sequence[int] = nl_offsets) -> int:
            return bisect.bisect_left(nls, char_off) + 1

        file_target_lines: Dict[str, int] = {}

        for inc_line, inc_target in includes:
            norm_inc = inc_target.replace("\\", "/").strip()
            m_inc = GEN_INCLUDE_RE.search(norm_inc)
            if m_inc is not None:
                ref_tid = m_inc.group("tid")
                if ref_tid not in file_target_lines or inc_line < file_target_lines[ref_tid]:
                    file_target_lines[ref_tid] = inc_line

        for m_ns in GEN_TARGET_NS_RE.finditer(code_only):
            ref_tid = m_ns.group("tid")
            ln = _offset_to_line(m_ns.start())
            if ref_tid not in file_target_lines or ln < file_target_lines[ref_tid]:
                file_target_lines[ref_tid] = ln

        for ref_tid in sorted(file_target_lines.keys()):
            ln = file_target_lines[ref_tid]
            if ref_tid not in targets_by_id:
                errors.append(
                    f"src/{rel_posix}:{ln}: references unknown generated ABI target '{ref_tid}'"
                )
            elif file_lane != ref_tid:
                errors.append(
                    f"src/{rel_posix}:{ln}: cross-target reference violation: module '{mod_name}' "
                    f"in lane '{file_lane}' references generated ABI target '{ref_tid}'"
                )

        # Direct qualified gen::<target_id>::<Symbol> references
        for m_q in GEN_QUALIFIED_SYM_RE.finditer(code_only):
            ref_tid = m_q.group("tid")
            sym = m_q.group("sym")
            ln = _offset_to_line(m_q.start())
            if sym in GEN_HEADER_METADATA_SYMBOLS or ref_tid not in struct_to_record:
                continue
            rec_obj = struct_to_record[ref_tid].get(sym)
            if rec_obj is None:
                errors.append(
                    f"src/{rel_posix}:{ln}: references unknown generated layout '{ref_tid}::{sym}'"
                )
                continue
            if file_lane == ref_tid:
                _record_actual_ref(ref_tid, rec_obj.semantic_id, mod_name, f"src/{rel_posix}:{ln}")

        scanned_files[rel_posix] = _ScannedSourceFile(
            rel_posix=rel_posix,
            lane=file_lane,
            mod_name=mod_name,
            code_only=code_only,
            nl_offsets=nl_offsets,
            includes=tuple(includes),
            direct_target_lines=file_target_lines,
        )

    # 1. Resolve local #include graph across src_dir and compute shortest transitive include chains
    lower_rel_map: Dict[str, str] = {r.lower(): r for r in scanned_files}

    def _resolve_local_include(from_rel: str, inc_raw: str) -> Optional[str]:
        norm_inc = inc_raw.replace("\\", "/").strip()
        if not norm_inc:
            return None
        parent_dir = posixpath.dirname(from_rel)
        cand_rel = (
            posixpath.normpath(posixpath.join(parent_dir, norm_inc))
            if parent_dir
            else posixpath.normpath(norm_inc)
        )
        if cand_rel in scanned_files:
            return cand_rel
        if cand_rel.lower() in lower_rel_map:
            return lower_rel_map[cand_rel.lower()]

        cand_root = posixpath.normpath(norm_inc)
        if cand_root in scanned_files:
            return cand_root
        if cand_root.lower() in lower_rel_map:
            return lower_rel_map[cand_root.lower()]
        return None

    direct_local_includes: Dict[str, List[Tuple[int, str]]] = {}
    for rel_posix, sfile in scanned_files.items():
        edges: List[Tuple[int, str]] = []
        seen_targets: Set[str] = set()
        for inc_line, inc_raw in sfile.includes:
            resolved = _resolve_local_include(rel_posix, inc_raw)
            if resolved is not None and resolved != rel_posix and resolved not in seen_targets:
                seen_targets.add(resolved)
                edges.append((inc_line, resolved))
        direct_local_includes[rel_posix] = edges

    # reachable_headers[F] -> {H: (root_inc_line_in_F, (F, ..., H))}
    reachable_headers: Dict[str, Dict[str, Tuple[int, Tuple[str, ...]]]] = {}
    for start_rel in sorted(scanned_files.keys()):
        reached: Dict[str, Tuple[int, Tuple[str, ...]]] = {}
        queue: collections.deque[Tuple[str, int, Tuple[str, ...]]] = collections.deque()
        for root_line, nxt in direct_local_includes[start_rel]:
            if nxt not in reached:
                chain = (start_rel, nxt)
                reached[nxt] = (root_line, chain)
                queue.append((nxt, root_line, chain))
        while queue:
            cur_rel, root_line, cur_chain = queue.popleft()
            for _ln, nxt in direct_local_includes.get(cur_rel, ()):
                if nxt != start_rel and nxt not in reached:
                    nxt_chain = cur_chain + (nxt,)
                    reached[nxt] = (root_line, nxt_chain)
                    queue.append((nxt, root_line, nxt_chain))
        reachable_headers[start_rel] = reached

    # Compute visible file set (self + transitive reachable headers + sibling .h/.hpp for .cpp)
    visible_files: Dict[str, Set[str]] = {}
    for rel_posix in sorted(scanned_files.keys()):
        vis: Set[str] = {rel_posix, *reachable_headers[rel_posix].keys()}
        if rel_posix.lower().endswith(".cpp"):
            stem_posix = rel_posix[:-4]
            for h_ext in (".h", ".hpp"):
                sib = stem_posix + h_ext
                sib_actual = sib if sib in scanned_files else lower_rel_map.get(sib.lower())
                if sib_actual is not None:
                    vis.add(sib_actual)
                    vis.update(reachable_headers[sib_actual].keys())
        visible_files[rel_posix] = vis

    # 2. Enforce transitive cross-target #include isolation for target-specific lanes
    for rel_posix in sorted(scanned_files.keys()):
        sfile = scanned_files[rel_posix]
        if sfile.lane == "core_infra":
            continue
        for hdr_rel, (root_inc_line, chain) in sorted(reachable_headers[rel_posix].items()):
            hdr_file = scanned_files[hdr_rel]
            for ref_tid in sorted(hdr_file.direct_target_lines.keys()):
                if ref_tid in targets_by_id and ref_tid != sfile.lane:
                    chain_str = " -> ".join(f"src/{p}" for p in chain)
                    errors.append(
                        f"src/{rel_posix}:{root_inc_line}: cross-target transitive include violation: "
                        f"src/{rel_posix} (lane {sfile.lane}) transitively includes src/{hdr_rel} "
                        f"referencing generated ABI target '{ref_tid}' (include chain: {chain_str})"
                    )

    # Compute visible ABI targets per file (from self or reachable/sibling headers)
    visible_targets: Dict[str, Dict[str, str]] = {}
    for rel_posix in sorted(scanned_files.keys()):
        vt: Dict[str, str] = {}
        for tid in sorted(scanned_files[rel_posix].direct_target_lines.keys()):
            if tid in targets_by_id:
                vt[tid] = rel_posix
        for v_rel in sorted(visible_files[rel_posix]):
            if v_rel == rel_posix:
                continue
            for tid in sorted(scanned_files[v_rel].direct_target_lines.keys()):
                if tid in targets_by_id and tid not in vt:
                    vt[tid] = v_rel
        visible_targets[rel_posix] = vt

    # Unqualified <cpp_name>Layout references in files where <target_id> is directly or transitively visible
    struct_word_patterns: Dict[str, re.Pattern[str]] = {}
    reported_cross_errors: Set[Tuple[str, int, str, str, str]] = set()

    for rel_posix in sorted(scanned_files.keys()):
        sfile = scanned_files[rel_posix]
        vt = visible_targets[rel_posix]
        if not vt:
            continue
        for tid, src_hdr in sorted(vt.items()):
            t_structs = struct_to_record[tid]
            if not t_structs:
                continue
            for struct_name, rec_obj in sorted(t_structs.items()):
                pat = struct_word_patterns.get(struct_name)
                if pat is None:
                    pat = re.compile(rf"\b{re.escape(struct_name)}\b")
                    struct_word_patterns[struct_name] = pat
                for m_unq in pat.finditer(sfile.code_only):
                    prefix = sfile.code_only[max(0, m_unq.start() - 96) : m_unq.start()]
                    m_pref = GEN_PREFIX_BEFORE_SYM_RE.search(prefix)
                    if m_pref is not None:
                        continue
                    ln = bisect.bisect_left(sfile.nl_offsets, m_unq.start()) + 1
                    if sfile.lane == tid:
                        _record_actual_ref(
                            tid,
                            rec_obj.semantic_id,
                            sfile.mod_name,
                            f"src/{rel_posix}:{ln}",
                        )
                    elif src_hdr != rel_posix:
                        dedup_k = (rel_posix, ln, tid, struct_name, src_hdr)
                        if dedup_k not in reported_cross_errors:
                            reported_cross_errors.add(dedup_k)
                            chain_suffix = ""
                            if src_hdr in reachable_headers[rel_posix]:
                                _, ch_t = reachable_headers[rel_posix][src_hdr]
                                chain_suffix = f" (include chain: {' -> '.join(f'src/{p}' for p in ch_t)})"
                            errors.append(
                                f"src/{rel_posix}:{ln}: cross-target reference violation: "
                                f"module '{sfile.mod_name}' in lane '{sfile.lane}' indirectly references "
                                f"generated ABI layout '{tid}::{struct_name}' via symbol '{struct_name}' "
                                f"from src/{src_hdr}{chain_suffix}"
                            )
                    break

    # 3. Extract symbol definitions and run fixed-point transitive taint propagation
    all_defs_by_file: Dict[str, List[_ExtractedSymbolDef]] = {}
    def_spans_by_file_sym: Dict[Tuple[str, str], Set[Tuple[int, int]]] = {}
    taint: Dict[Tuple[str, str], Set[Tuple[str, str]]] = {}
    ns_alias_defs_by_file: Dict[str, List[Tuple[str, Tuple[int, int], str, Set[str]]]] = {}
    ns_taint: Dict[Tuple[str, str], Set[str]] = {}

    for rel_posix in sorted(scanned_files.keys()):
        sfile = scanned_files[rel_posix]
        f_defs, f_ns_aliases = _extract_file_symbol_defs(rel_posix, sfile.code_only)
        all_defs_by_file[rel_posix] = f_defs
        for sdef in f_defs:
            def_spans_by_file_sym.setdefault((rel_posix, sdef.name), set()).add(sdef.def_span)
        parsed_ns: List[Tuple[str, Tuple[int, int], str, Set[str]]] = []
        for ns_name, ns_span, ns_rhs in f_ns_aliases:
            def_spans_by_file_sym.setdefault((rel_posix, ns_name), set()).add(ns_span)
            parsed_ns.append((ns_name, ns_span, ns_rhs, set(IDENT_TOKEN_RE.findall(ns_rhs))))
        ns_alias_defs_by_file[rel_posix] = parsed_ns

    # Seed namespace aliases (e.g. namespace v462 = ::mts::sdk::gen::win64_v462_9281;)
    for rel_posix, parsed_ns in ns_alias_defs_by_file.items():
        for ns_name, _ns_span, ns_rhs, _ns_toks in parsed_ns:
            for m_ns in GEN_TARGET_NS_RE.finditer(ns_rhs):
                ref_tid = m_ns.group("tid")
                if ref_tid in targets_by_id:
                    ns_taint.setdefault((rel_posix, ns_name), set()).add(ref_tid)

    ns_changed = True
    while ns_changed:
        ns_changed = False
        for rel_posix, parsed_ns in ns_alias_defs_by_file.items():
            if not parsed_ns:
                continue
            vis_set = visible_files[rel_posix]
            for ns_name, _ns_span, _ns_rhs, ns_toks in parsed_ns:
                for v_rel in vis_set:
                    for other_ns, _sp, _r, _t in ns_alias_defs_by_file.get(v_rel, ()):
                        if other_ns not in ns_toks:
                            continue
                        src_tids = ns_taint.get((v_rel, other_ns))
                        if not src_tids:
                            continue
                        dst_set = ns_taint.setdefault((rel_posix, ns_name), set())
                        diff_tids = src_tids - dst_set
                        if diff_tids:
                            dst_set.update(diff_tids)
                            ns_changed = True

    # Seed symbol definitions from direct qualified gen::<tid>::<Struct> and unqualified <Struct>
    for rel_posix, f_defs in all_defs_by_file.items():
        vt = visible_targets[rel_posix]
        # Also include targets reachable via tainted namespace aliases visible in rel_posix
        ns_visible_tids: Set[str] = set()
        for v_rel in visible_files[rel_posix]:
            for ns_name, _sp, _r, _t in ns_alias_defs_by_file.get(v_rel, ()):
                ns_visible_tids.update(ns_taint.get((v_rel, ns_name), ()))

        candidate_unqual_tids = sorted(set(vt.keys()) | ns_visible_tids)

        for sdef in f_defs:
            seeded: Set[Tuple[str, str]] = set()
            for m_q in GEN_QUALIFIED_SYM_RE.finditer(sdef.rhs):
                ref_tid = m_q.group("tid")
                sym = m_q.group("sym")
                if ref_tid in struct_to_record and sym in struct_to_record[ref_tid]:
                    seeded.add((ref_tid, struct_to_record[ref_tid][sym].semantic_id))

            for tid in candidate_unqual_tids:
                for struct_name, rec_obj in struct_to_record[tid].items():
                    if struct_name not in sdef.rhs_tokens:
                        continue
                    pat = struct_word_patterns.get(struct_name)
                    if pat is None:
                        pat = re.compile(rf"\b{re.escape(struct_name)}\b")
                        struct_word_patterns[struct_name] = pat
                    for m_u in pat.finditer(sdef.rhs):
                        prefix = sdef.rhs[max(0, m_u.start() - 96) : m_u.start()]
                        if GEN_PREFIX_BEFORE_SYM_RE.search(prefix) is None:
                            seeded.add((tid, rec_obj.semantic_id))
                            break

            if seeded:
                taint.setdefault((rel_posix, sdef.name), set()).update(seeded)

    # Fixed-point transitive propagation across visible files
    tainted_syms_by_file: Dict[str, Set[str]] = collections.defaultdict(set)
    for f_rel, s_name in taint:
        tainted_syms_by_file[f_rel].add(s_name)

    changed = True
    while changed:
        changed = False
        for rel_posix, f_defs in all_defs_by_file.items():
            if not f_defs:
                continue
            vis_set = visible_files[rel_posix]
            for sdef in f_defs:
                if not sdef.rhs_tokens:
                    continue
                for h_def in vis_set:
                    h_syms = tainted_syms_by_file.get(h_def)
                    if not h_syms:
                        continue
                    common_syms = sdef.rhs_tokens & h_syms
                    if not common_syms:
                        continue
                    for other_sym in common_syms:
                        if h_def == rel_posix and other_sym == sdef.name:
                            continue
                        src_taint = taint[(h_def, other_sym)]
                        dst_key = (rel_posix, sdef.name)
                        dst_taint = taint.get(dst_key)
                        if dst_taint is None:
                            taint[dst_key] = set(src_taint)
                            tainted_syms_by_file[rel_posix].add(sdef.name)
                            changed = True
                        else:
                            new_items = src_taint - dst_taint
                            if new_items:
                                dst_taint.update(new_items)
                                changed = True

    # 4. Evaluate actual module consumers & cross-target indirect alias/symbol leaks
    for rel_posix in sorted(scanned_files.keys()):
        sfile = scanned_files[rel_posix]
        vis_set = visible_files[rel_posix]

        # Index identifier token spans in sfile.code_only once
        tokens_in_file: Dict[str, List[Tuple[int, int]]] = {}
        for m_tok in IDENT_TOKEN_RE.finditer(sfile.code_only):
            tokens_in_file.setdefault(m_tok.group(0), []).append(m_tok.span(0))

        # Check cross-target namespace alias usage (e.g. v462::kTargetId in core_infra/v314)
        for h_def in sorted(vis_set):
            for ns_name, _sp, _r, _t in ns_alias_defs_by_file.get(h_def, ()):
                ns_tids = ns_taint.get((h_def, ns_name))
                if not ns_tids:
                    continue
                occ = tokens_in_file.get(ns_name)
                if not occ:
                    continue
                if h_def == rel_posix:
                    own_spans = def_spans_by_file_sym.get((rel_posix, ns_name), set())
                    use_spans = [sp for sp in occ if sp not in own_spans]
                else:
                    use_spans = occ
                if not use_spans:
                    continue
                first_ln = bisect.bisect_left(sfile.nl_offsets, use_spans[0][0]) + 1
                for tid in sorted(ns_tids):
                    if sfile.lane != tid:
                        dedup_k = (rel_posix, first_ln, tid, ns_name, h_def)
                        if dedup_k not in reported_cross_errors:
                            reported_cross_errors.add(dedup_k)
                            chain_suffix = ""
                            if h_def in reachable_headers[rel_posix]:
                                _, ch_t = reachable_headers[rel_posix][h_def]
                                chain_suffix = f" (include chain: {' -> '.join(f'src/{p}' for p in ch_t)})"
                            errors.append(
                                f"src/{rel_posix}:{first_ln}: cross-target reference violation: "
                                f"module '{sfile.mod_name}' in lane '{sfile.lane}' indirectly references "
                                f"generated ABI target '{tid}' via namespace alias '{ns_name}' "
                                f"from src/{h_def}{chain_suffix}"
                            )

        # Check all visible tainted symbols (aliases, template aliases, typedefs, structs, constants, inline fns)
        for h_def in sorted(vis_set):
            h_syms = tainted_syms_by_file.get(h_def)
            if not h_syms:
                continue
            for sym_name in sorted(h_syms):
                occ = tokens_in_file.get(sym_name)
                if not occ:
                    continue
                if h_def == rel_posix:
                    own_spans = def_spans_by_file_sym.get((rel_posix, sym_name), set())
                    use_spans = [sp for sp in occ if sp not in own_spans]
                else:
                    use_spans = occ
                if not use_spans:
                    continue

                first_ln = bisect.bisect_left(sfile.nl_offsets, use_spans[0][0]) + 1
                for tid, sem_id in sorted(taint[(h_def, sym_name)]):
                    rec_obj = targets_by_id[tid].records[sem_id]
                    layout_name = f"{rec_obj.cpp_name}Layout"
                    if sfile.lane != tid:
                        dedup_k = (rel_posix, first_ln, tid, f"{layout_name}:{sym_name}", h_def)
                        if dedup_k not in reported_cross_errors:
                            reported_cross_errors.add(dedup_k)
                            chain_suffix = ""
                            if h_def in reachable_headers[rel_posix]:
                                _, ch_t = reachable_headers[rel_posix][h_def]
                                chain_suffix = f" (include chain: {' -> '.join(f'src/{p}' for p in ch_t)})"
                            errors.append(
                                f"src/{rel_posix}:{first_ln}: cross-target reference violation: "
                                f"module '{sfile.mod_name}' in lane '{sfile.lane}' indirectly references "
                                f"generated ABI layout '{tid}::{layout_name}' via alias/symbol '{sym_name}' "
                                f"from src/{h_def}{chain_suffix}"
                            )
                    else:
                        _record_actual_ref(
                            tid,
                            sem_id,
                            sfile.mod_name,
                            f"src/{rel_posix}:{first_ln} (via {sym_name})",
                        )

    # Bidirectional reconciliation per (target_id, record)
    for tid in sorted(targets_by_id.keys()):
        tspec = targets_by_id[tid]
        for sem_id in sorted(tspec.records.keys()):
            rec = tspec.records[sem_id]
            declared_set = set(rec.consumers)
            found_map = actual_refs.get((tid, sem_id), {})
            found_set = set(found_map.keys())
            loc = f"{rec.source_rel_path}:{rec.semantic_id}"
            fq_layout = f"{tid}::{rec.cpp_name}Layout"

            for missing_mod in sorted(found_set - declared_set):
                ref_where = found_map[missing_mod]
                errors.append(
                    f"{loc}: undeclared consumer '{missing_mod}' references {fq_layout} "
                    f"in {ref_where} but is missing from consumers"
                )

            for extra_mod in sorted(declared_set - found_set):
                if not _consumer_module_exists(src_root, tspec.platform, tid, extra_mod):
                    continue
                errors.append(
                    f"{loc}: redundant consumer '{extra_mod}' declared in consumers for {fq_layout} "
                    "has no production references in src; move to candidate_consumers if pending migration"
                )


def validate_layout_record(
    rec: Any,
    *,
    target_id: str,
    platform: str,
    domain: str,
    rel_path: str,
    rec_index: int,
    common_contracts: Optional[Dict[str, CommonContractSpec]],
    src_dir: Optional[Path],
    enforce_status_consumer_gate: bool,
    errors: List[str],
) -> Optional[RecordSpec]:
    loc = f"{rel_path}:records[{rec_index}]"
    if not isinstance(rec, dict):
        errors.append(f"{loc}: record must be a JSON object")
        return None

    req_keys = (
        "semantic_id",
        "cpp_name",
        "status",
        "min_readable_size",
        "alignment",
        "fields",
        "provenance",
        "evidence",
        "consumers",
        "candidate_consumers",
    )
    missing = [k for k in req_keys if k not in rec]
    if missing:
        errors.append(f"{loc}: missing required key(s): {', '.join(missing)}")
        return None

    sem_id = rec.get("semantic_id")
    if not isinstance(sem_id, str) or not SEMANTIC_ID_RE.fullmatch(sem_id):
        errors.append(f"{loc}: invalid record semantic_id '{sem_id}'")
        return None
    loc = f"{rel_path}:{sem_id}"

    cpp_name = rec.get("cpp_name")
    if not is_valid_cpp_identifier(cpp_name) or cpp_name.endswith("Layout"):
        errors.append(
            f"{loc}: cpp_name '{cpp_name}' must be a valid C++ identifier (without trailing 'Layout' suffix)"
        )
        return None

    status = rec.get("status")
    if not isinstance(status, str) or status not in CLOSED_RECORD_STATUSES:
        errors.append(f"{loc}: status '{status}' must be one of {sorted(CLOSED_RECORD_STATUSES)}")
        return None

    min_sz = rec.get("min_readable_size")
    if not is_strict_int(min_sz) or min_sz <= 0 or min_sz > MAX_SAFE_BYTE_SIZE:
        errors.append(f"{loc}: min_readable_size must be an integer in [1, {MAX_SAFE_BYTE_SIZE}]")
        return None

    exact_sz = rec.get("known_exact_size")
    if exact_sz is not None:
        if not is_strict_int(exact_sz) or exact_sz < min_sz or exact_sz > MAX_SAFE_BYTE_SIZE:
            errors.append(
                f"{loc}: known_exact_size ({exact_sz}) must be an integer >= min_readable_size ({min_sz}) "
                f"and <= {MAX_SAFE_BYTE_SIZE}"
            )
            return None

    alignment = rec.get("alignment")
    if not is_strict_int(alignment) or alignment < 1 or alignment > 4096 or (alignment & (alignment - 1)) != 0:
        errors.append(f"{loc}: alignment ({alignment}) must be a power of two in [1, 4096]")
        return None

    if exact_sz is not None and rec.get("packed") is not True and (exact_sz % alignment) != 0:
        errors.append(f"{loc}: known_exact_size ({exact_sz}) is not a multiple of alignment ({alignment})")

    raw_fields = rec.get("fields")
    if not isinstance(raw_fields, list) or not raw_fields:
        errors.append(f"{loc}: fields must be a non-empty array")
        return None

    parsed_fields: List[FieldSpec] = []
    seen_field_names: Set[str] = set()
    seen_field_pascals: Dict[str, str] = {}
    seen_field_sems: Set[str] = set()

    for f_idx, rf in enumerate(raw_fields):
        floc = f"{loc}.fields[{f_idx}]"
        if not isinstance(rf, dict):
            errors.append(f"{floc}: field must be a JSON object")
            continue
        for fk in ("name", "semantic_id", "offset", "type", "access"):
            if fk not in rf:
                errors.append(f"{floc}: missing required field key '{fk}'")

        fname = rf.get("name")
        if not is_valid_cpp_identifier(fname):
            errors.append(f"{floc}: invalid field name '{fname}'")
            continue
        pascal = snake_to_pascal(fname)
        if pascal is None:
            errors.append(f"{floc}: field name '{fname}' does not map to a valid PascalCase C++ identifier")
            continue
        if fname in seen_field_names:
            errors.append(f"{floc}: duplicate field name '{fname}'")
            continue
        if pascal in seen_field_pascals:
            errors.append(
                f"{floc}: field '{fname}' collides in PascalCase ('{pascal}') with field '{seen_field_pascals[pascal]}'"
            )
            continue
        seen_field_names.add(fname)
        seen_field_pascals[pascal] = fname

        fsem = rf.get("semantic_id")
        if not isinstance(fsem, str) or not SEMANTIC_ID_RE.fullmatch(fsem) or not fsem.startswith(f"{sem_id}."):
            errors.append(f"{floc}: field semantic_id '{fsem}' must match '{sem_id}.<field>'")
            continue
        if fsem in seen_field_sems:
            errors.append(f"{floc}: duplicate field semantic_id '{fsem}'")
            continue
        seen_field_sems.add(fsem)

        tname = rf.get("type")
        if not isinstance(tname, str) or tname not in CLOSED_PRIMITIVE_TYPES:
            errors.append(f"{floc}: unknown or unwhitelisted field type '{tname}'")
            continue
        width, nat_align, is_signed, cpp_type = CLOSED_PRIMITIVE_TYPES[tname]

        off = rf.get("offset")
        if not is_strict_int(off) or off < 0 or off > MAX_SAFE_BYTE_SIZE - width:
            errors.append(f"{floc}: field '{fname}' offset ({off}) is negative or overflows 32-bit bounds")
            continue
        if off + width > min_sz:
            errors.append(
                f"{floc}: field '{fname}' byte range [{off}, {off + width}) exceeds min_readable_size ({min_sz})"
            )
            continue

        access = rf.get("access")
        if not isinstance(access, str) or access not in CLOSED_ACCESS_MODES:
            errors.append(f"{floc}: field '{fname}' access '{access}' must be one of {sorted(CLOSED_ACCESS_MODES)}")
            continue

        unaligned = rf.get("unaligned", False)
        if not isinstance(unaligned, bool):
            errors.append(f"{floc}: unaligned must be boolean when present")
            continue
        if not unaligned:
            if (off % nat_align) != 0:
                errors.append(
                    f"{floc}: field '{fname}' at offset {off} violates natural {nat_align}-byte alignment for {tname}"
                )
            if nat_align > alignment:
                errors.append(
                    f"{floc}: field '{fname}' natural alignment ({nat_align}) exceeds record alignment ({alignment})"
                )

        ov_group = rf.get("overlap_group")
        ov_note = rf.get("overlap_note")
        if ov_group is not None:
            if not is_valid_cpp_identifier(ov_group):
                errors.append(f"{floc}: overlap_group '{ov_group}' must be a valid identifier")
                ov_group = None
            elif not isinstance(ov_note, str) or not ov_note.strip():
                errors.append(f"{floc}: overlap_group '{ov_group}' requires a non-empty overlap_note")

        parsed_fields.append(
            FieldSpec(
                name=fname,
                pascal_name=pascal,
                semantic_id=fsem,
                offset=off,
                type_name=tname,
                width=width,
                natural_alignment=nat_align,
                is_signed=is_signed,
                cpp_type=cpp_type,
                access=access,
                unaligned=unaligned,
                overlap_group=ov_group,
                overlap_note=ov_note if isinstance(ov_note, str) else None,
            )
        )

    # Check pairwise unexpected byte-range overlaps across fields
    sorted_fields = sorted(parsed_fields, key=lambda f: (f.offset, f.semantic_id, f.name))
    for i in range(len(sorted_fields)):
        fi = sorted_fields[i]
        end_i = fi.offset + fi.width
        for j in range(i + 1, len(sorted_fields)):
            fj = sorted_fields[j]
            end_j = fj.offset + fj.width
            if max(fi.offset, fj.offset) < min(end_i, end_j):
                shared_union = (
                    fi.overlap_group is not None
                    and fi.overlap_group == fj.overlap_group
                    and bool(fi.overlap_note)
                    and bool(fj.overlap_note)
                )
                if not shared_union:
                    errors.append(
                        f"{loc}: unexpected byte-range overlap between '{fi.name}' "
                        f"[{fi.offset}, {end_i}) and '{fj.name}' [{fj.offset}, {end_j})"
                    )

    # Validate common_contract reference when specified
    common_ref = rec.get("common_contract")
    if common_ref is not None:
        if not isinstance(common_ref, str) or not SEMANTIC_ID_RE.fullmatch(common_ref):
            errors.append(f"{loc}: invalid common_contract identifier '{common_ref}'")
        elif common_contracts is not None:
            c_spec = common_contracts.get(common_ref)
            if c_spec is None:
                errors.append(f"{loc}: unresolved common_contract '{common_ref}'")
            else:
                by_name = {f.name: f for f in sorted_fields}
                for req_f in c_spec.required_fields:
                    got_f = by_name.get(req_f.name)
                    if got_f is None:
                        errors.append(
                            f"{loc}: missing field '{req_f.name}' required by common_contract '{common_ref}'"
                        )
                        continue
                    if got_f.semantic_id != req_f.semantic_id:
                        errors.append(
                            f"{loc}: field '{req_f.name}' semantic_id '{got_f.semantic_id}' "
                            f"must match common_contract '{req_f.semantic_id}'"
                        )
                    if got_f.type_name not in req_f.expected_types:
                        errors.append(
                            f"{loc}: field '{req_f.name}' type '{got_f.type_name}' violates common_contract "
                            f"'{common_ref}' expected_types {list(req_f.expected_types)}"
                        )
                    if got_f.access not in req_f.allowed_access:
                        errors.append(
                            f"{loc}: field '{req_f.name}' access '{got_f.access}' violates common_contract "
                            f"'{common_ref}' allowed_access {list(req_f.allowed_access)}"
                        )

    # Provenance validation & cross-target isolation check
    prov = rec.get("provenance")
    if not isinstance(prov, dict):
        errors.append(f"{loc}: provenance must be a JSON object")
        prov = {}
    else:
        for pk in ("method", "verified_against_target", "summary"):
            pv = prov.get(pk)
            if not isinstance(pv, str) or not pv.strip():
                errors.append(f"{loc}: provenance.{pk} must be a non-empty string")
        vat = prov.get("verified_against_target")
        if isinstance(vat, str) and vat != target_id:
            errors.append(
                f"{loc}: cross-target isolation violation: provenance.verified_against_target "
                f"is '{vat}', expected '{target_id}'"
            )

    # Evidence validation
    raw_ev = rec.get("evidence")
    parsed_ev: List[EvidenceSpec] = []
    if not isinstance(raw_ev, list):
        errors.append(f"{loc}: evidence must be an array")
    else:
        if status == "verified" and len(raw_ev) == 0:
            errors.append(f"{loc}: verified record must include at least one binary disassembly evidence entry")
        for e_idx, ev in enumerate(raw_ev):
            eloc = f"{loc}.evidence[{e_idx}]"
            if not isinstance(ev, dict):
                errors.append(f"{eloc}: evidence entry must be an object")
                continue
            rva_s = ev.get("rva")
            sym_s = ev.get("symbol")
            det_s = ev.get("detail")
            if not isinstance(rva_s, str) or not HEX32_RE.fullmatch(rva_s):
                errors.append(f"{eloc}: evidence.rva '{rva_s}' must be a valid 32-bit hex RVA")
                continue
            if not isinstance(sym_s, str) or not sym_s.strip():
                errors.append(f"{eloc}: evidence.symbol must be a non-empty string")
                continue
            if not isinstance(det_s, str) or not det_s.strip():
                errors.append(f"{eloc}: evidence.detail must be a non-empty string")
                continue
            parsed_ev.append(EvidenceSpec(rva=rva_s, symbol=sym_s, detail=det_s))

    # Consumers & candidate_consumers validation
    def _parse_consumer_list(key: str) -> List[str]:
        raw_list = rec.get(key)
        if not isinstance(raw_list, list):
            errors.append(f"{loc}: {key} must be an array of module names")
            return []
        out_list: List[str] = []
        seen_mods: Set[str] = set()
        for m_idx, mod in enumerate(raw_list):
            if not is_valid_cpp_identifier(mod):
                errors.append(f"{loc}.{key}[{m_idx}]: invalid module identifier '{mod}'")
                continue
            if mod in seen_mods:
                errors.append(f"{loc}.{key}[{m_idx}]: duplicate module '{mod}'")
                continue
            seen_mods.add(mod)
            if src_dir is not None and not _consumer_module_exists(src_dir, platform, target_id, mod):
                errors.append(
                    f"{loc}.{key}: consumer module '{mod}' does not exist under source lane for target '{target_id}'"
                )
            out_list.append(mod)
        return out_list

    consumers = _parse_consumer_list("consumers")
    candidate_consumers = _parse_consumer_list("candidate_consumers")

    cand_set = set(candidate_consumers)
    for mod in consumers:
        if mod in cand_set:
            errors.append(
                f"{loc}: duplicate module '{mod}' in both consumers and candidate_consumers"
            )

    if enforce_status_consumer_gate and status != "verified" and consumers:
        errors.append(
            f"{loc}: record with status='{status}' cannot have active consumers ({', '.join(consumers)}); "
            "move pending modules to candidate_consumers until verified"
        )

    # Optional per-consumer & per-function required-field contracts validation
    parsed_consumer_contracts: Dict[str, ConsumerContractSpec] = {}
    if "consumer_contracts" in rec:
        raw_contracts = rec.get("consumer_contracts")
        if not isinstance(raw_contracts, dict):
            errors.append(f"{loc}.consumer_contracts: must be a JSON object mapping declared consumers to contracts")
        else:
            if enforce_status_consumer_gate and status != "verified":
                errors.append(
                    f"{loc}.consumer_contracts: record with status='{status}' cannot declare active consumer_contracts"
                )
            if not consumers:
                errors.append(
                    f"{loc}.consumer_contracts: requires non-empty consumers on record"
                )
            declared_cons_set = set(consumers)
            contract_keys_set = set(raw_contracts.keys())
            missing_contract_cons = sorted(declared_cons_set - contract_keys_set)
            if missing_contract_cons:
                errors.append(
                    f"{loc}.consumer_contracts: missing declared consumer(s): {', '.join(missing_contract_cons)}"
                )
            undeclared_contract_cons = sorted(contract_keys_set - declared_cons_set)
            if undeclared_contract_cons:
                errors.append(
                    f"{loc}.consumer_contracts: undeclared consumer(s) not in consumers: "
                    f"{', '.join(undeclared_contract_cons)}"
                )

            valid_field_names = {f.name for f in sorted_fields}
            union_contract_fields: Set[str] = set()
            for c_mod, c_entry in raw_contracts.items():
                cloc = f"{loc}.consumer_contracts.{c_mod}"
                if not is_valid_cpp_identifier(c_mod):
                    errors.append(f"{cloc}: consumer key '{c_mod}' must be a valid C++ identifier")
                    continue
                if not isinstance(c_entry, dict):
                    errors.append(f"{cloc}: consumer contract entry must be a JSON object")
                    continue

                unknown_ckeys = sorted(set(c_entry.keys()) - {"required_fields", "functions"})
                if unknown_ckeys:
                    errors.append(
                        f"{cloc}: unexpected key(s) in consumer contract: {', '.join(unknown_ckeys)}"
                    )

                raw_req_f = c_entry.get("required_fields")
                if not isinstance(raw_req_f, list) or not raw_req_f:
                    errors.append(f"{cloc}.required_fields: must be a non-empty array of valid field names")
                    continue

                parsed_req_f: List[str] = []
                seen_req_f: Set[str] = set()
                for rf_idx, rf_name in enumerate(raw_req_f):
                    if not isinstance(rf_name, str) or not is_valid_cpp_identifier(rf_name):
                        errors.append(f"{cloc}.required_fields[{rf_idx}]: invalid field identifier '{rf_name}'")
                        continue
                    if rf_name in seen_req_f:
                        errors.append(f"{cloc}.required_fields[{rf_idx}]: duplicate field '{rf_name}'")
                        continue
                    seen_req_f.add(rf_name)
                    if rf_name not in valid_field_names:
                        errors.append(
                            f"{cloc}.required_fields[{rf_idx}]: unknown field '{rf_name}' "
                            f"(record fields: {sorted(valid_field_names)})"
                        )
                        continue
                    parsed_req_f.append(rf_name)

                if c_mod in declared_cons_set:
                    union_contract_fields.update(parsed_req_f)

                parsed_fns: Dict[str, Tuple[str, ...]] = {}
                if "functions" in c_entry:
                    raw_fns = c_entry.get("functions")
                    if not isinstance(raw_fns, dict) or not raw_fns:
                        errors.append(
                            f"{cloc}.functions: must be a non-empty JSON object mapping C++ function names to field lists"
                        )
                    else:
                        req_f_set = set(parsed_req_f)
                        union_fn_fields: Set[str] = set()
                        for fn_name, fn_raw_fields in raw_fns.items():
                            fnloc = f"{cloc}.functions.{fn_name}"
                            if not is_valid_cpp_identifier(fn_name):
                                errors.append(f"{fnloc}: function key '{fn_name}' must be a valid C++ identifier")
                                continue
                            if not isinstance(fn_raw_fields, list) or not fn_raw_fields:
                                errors.append(
                                    f"{fnloc}: function required fields must be a non-empty array of field names"
                                )
                                continue
                            fn_parsed: List[str] = []
                            seen_fn_f: Set[str] = set()
                            for ff_idx, ff_name in enumerate(fn_raw_fields):
                                if not isinstance(ff_name, str) or not is_valid_cpp_identifier(ff_name):
                                    errors.append(f"{fnloc}[{ff_idx}]: invalid field identifier '{ff_name}'")
                                    continue
                                if ff_name in seen_fn_f:
                                    errors.append(f"{fnloc}[{ff_idx}]: duplicate field '{ff_name}'")
                                    continue
                                seen_fn_f.add(ff_name)
                                if ff_name not in valid_field_names:
                                    errors.append(
                                        f"{fnloc}[{ff_idx}]: unknown field '{ff_name}' "
                                        f"(record fields: {sorted(valid_field_names)})"
                                    )
                                    continue
                                if ff_name not in req_f_set:
                                    errors.append(
                                        f"{fnloc}[{ff_idx}]: field '{ff_name}' is not a subset of "
                                        f"consumer '{c_mod}' required_fields {parsed_req_f}"
                                    )
                                    continue
                                fn_parsed.append(ff_name)
                            union_fn_fields.update(fn_parsed)
                            parsed_fns[fn_name] = tuple(fn_parsed)

                        uncovered_by_fns = sorted(req_f_set - union_fn_fields)
                        if uncovered_by_fns:
                            errors.append(
                                f"{cloc}.functions: union across functions ({sorted(union_fn_fields)}) does not equal "
                                f"consumer '{c_mod}' required_fields {parsed_req_f} (missing: {uncovered_by_fns})"
                            )

                parsed_consumer_contracts[c_mod] = ConsumerContractSpec(
                    consumer=c_mod,
                    required_fields=tuple(parsed_req_f),
                    functions=parsed_fns,
                )

            if consumers:
                uncovered_record_fields = sorted(valid_field_names - union_contract_fields)
                if uncovered_record_fields:
                    errors.append(
                        f"{loc}.consumer_contracts: union of required_fields across declared consumers "
                        f"({sorted(union_contract_fields)}) does not cover all record fields "
                        f"{sorted(valid_field_names)} (missing: {uncovered_record_fields})"
                    )

    exclusions_note = rec.get("exclusions_note")
    if exclusions_note is not None and (not isinstance(exclusions_note, str) or not exclusions_note.strip()):
        errors.append(f"{loc}: exclusions_note must be a non-empty string when present")
        exclusions_note = None

    conflict_reason = rec.get("conflict_reason")
    if conflict_reason is not None and (not isinstance(conflict_reason, str) or not conflict_reason.strip()):
        errors.append(f"{loc}: conflict_reason must be a non-empty string when present")
        conflict_reason = None

    return RecordSpec(
        semantic_id=sem_id,
        cpp_name=cpp_name,
        target_id=target_id,
        domain=domain,
        common_contract=common_ref if isinstance(common_ref, str) else None,
        status=status,
        min_readable_size=min_sz,
        known_exact_size=exact_sz,
        alignment=alignment,
        fields=tuple(sorted_fields),
        provenance=dict(prov),
        evidence=tuple(parsed_ev),
        consumers=tuple(consumers),
        candidate_consumers=tuple(candidate_consumers),
        exclusions_note=exclusions_note,
        conflict_reason=conflict_reason,
        source_rel_path=rel_path,
        consumer_contracts=parsed_consumer_contracts,
    )


def load_single_target_dir(
    target_dir: Path,
    *,
    diag_root: Path,
    common_contracts: Optional[Dict[str, CommonContractSpec]],
    src_dir: Optional[Path],
    enforce_platform_dir_match: bool,
    enforce_status_consumer_gate: bool,
    errors: List[str],
) -> Optional[TargetSpec]:
    target_json = target_dir / "target.json"
    rel_target = format_rel_path(target_json, diag_root)
    if not target_json.is_file():
        errors.append(f"{format_rel_path(target_dir, diag_root)}: missing target.json")
        return None

    doc = load_strict_json_file(target_json, diag_root, errors)
    if doc is None:
        return None
    if not isinstance(doc, dict):
        errors.append(f"{rel_target}: root must be a JSON object")
        return None

    for req_k in (
        "schema_version",
        "target_id",
        "platform",
        "arch",
        "display_version",
        "build_tag",
        "binary_identity",
    ):
        if req_k not in doc:
            errors.append(f"{rel_target}: missing required key '{req_k}'")

    if doc.get("schema_version") != EXPECTED_SCHEMA_VERSION or not is_strict_int(doc.get("schema_version")):
        errors.append(f"{rel_target}: schema_version must be integer {EXPECTED_SCHEMA_VERSION}")

    target_id = doc.get("target_id")
    if not is_valid_cpp_identifier(target_id):
        errors.append(f"{rel_target}: invalid target_id '{target_id}'")
        return None

    platform = doc.get("platform")
    arch = doc.get("arch")
    if not isinstance(platform, str) or platform not in CLOSED_PLATFORMS:
        errors.append(f"{rel_target}: platform '{platform}' must be one of {sorted(CLOSED_PLATFORMS.keys())}")
        return None

    exp_arch, _ = CLOSED_PLATFORMS[platform]
    if arch != exp_arch:
        errors.append(f"{rel_target}: arch '{arch}' does not match platform '{platform}' (expected '{exp_arch}')")

    if enforce_platform_dir_match:
        if target_dir.parent.name != platform:
            errors.append(
                f"{rel_target}: target directory sits under '{target_dir.parent.name}/' "
                f"but declares platform='{platform}'"
            )
        if not target_id.startswith(f"{platform}_"):
            errors.append(f"{rel_target}: target_id '{target_id}' must start with '{platform}_'")

    display_version = doc.get("display_version")
    build_tag = doc.get("build_tag")
    if not isinstance(display_version, str) or not display_version.strip():
        errors.append(f"{rel_target}: display_version must be a non-empty string")
    if not isinstance(build_tag, str) or not build_tag.strip():
        errors.append(f"{rel_target}: build_tag must be a non-empty string")

    bin_ident = doc.get("binary_identity")
    validate_binary_identity(platform, bin_ident, rel_target, errors)

    for item in sorted(target_dir.iterdir()):
        if item.name == "target.json":
            continue
        if item.name == "layouts" and item.is_dir():
            continue
        errors.append(f"{format_rel_path(item, diag_root)}: unexpected entry inside target directory")

    records_by_sem: Dict[str, RecordSpec] = {}
    seen_cpp_names: Dict[str, str] = {}
    domains: List[str] = []

    layouts_dir = target_dir / "layouts"
    if layouts_dir.is_dir():
        for extra in sorted(p for p in layouts_dir.iterdir() if p.is_dir() or p.suffix != ".json"):
            errors.append(f"{format_rel_path(extra, diag_root)}: unexpected entry inside layouts/")

        for lf in sorted(p for p in layouts_dir.iterdir() if p.is_file() and p.suffix == ".json"):
            lrel = format_rel_path(lf, diag_root)
            ldoc = load_strict_json_file(lf, diag_root, errors)
            if ldoc is None:
                continue
            if not isinstance(ldoc, dict):
                errors.append(f"{lrel}: root must be a JSON object")
                continue
            if ldoc.get("schema_version") != EXPECTED_SCHEMA_VERSION or not is_strict_int(ldoc.get("schema_version")):
                errors.append(f"{lrel}: schema_version must be integer {EXPECTED_SCHEMA_VERSION}")
            if ldoc.get("target_id") != target_id:
                errors.append(
                    f"{lrel}: cross-target isolation failure: layout declares target_id='{ldoc.get('target_id')}' "
                    f"inside target '{target_id}'"
                )
            domain = ldoc.get("domain")
            if not is_valid_cpp_identifier(domain) or domain != lf.stem:
                errors.append(f"{lrel}: domain '{domain}' must be a valid identifier matching filename '{lf.stem}'")
                domain = lf.stem
            domains.append(str(domain))

            raw_records = ldoc.get("records")
            if not isinstance(raw_records, list):
                errors.append(f"{lrel}: records must be an array")
                continue

            for r_idx, raw_rec in enumerate(raw_records):
                parsed_rec = validate_layout_record(
                    raw_rec,
                    target_id=target_id,
                    platform=platform,
                    domain=str(domain),
                    rel_path=lrel,
                    rec_index=r_idx,
                    common_contracts=common_contracts,
                    src_dir=src_dir,
                    enforce_status_consumer_gate=enforce_status_consumer_gate,
                    errors=errors,
                )
                if parsed_rec is None:
                    continue
                if parsed_rec.semantic_id in records_by_sem:
                    prev = records_by_sem[parsed_rec.semantic_id]
                    errors.append(
                        f"{lrel}: duplicate record semantic_id '{parsed_rec.semantic_id}' in target '{target_id}' "
                        f"(first defined in {prev.source_rel_path})"
                    )
                    continue
                if parsed_rec.cpp_name in seen_cpp_names:
                    errors.append(
                        f"{lrel}: duplicate record cpp_name '{parsed_rec.cpp_name}' in target '{target_id}' "
                        f"(first defined in {seen_cpp_names[parsed_rec.cpp_name]})"
                    )
                    continue
                records_by_sem[parsed_rec.semantic_id] = parsed_rec
                seen_cpp_names[parsed_rec.cpp_name] = lrel

    sorted_records = {k: records_by_sem[k] for k in sorted(records_by_sem.keys())}
    return TargetSpec(
        target_id=target_id,
        platform=platform,
        arch=str(arch),
        display_version=str(display_version),
        build_tag=str(build_tag),
        binary_identity=dict(bin_ident) if isinstance(bin_ident, dict) else {},
        records=sorted_records,
        domains=tuple(sorted(set(domains))),
        source_rel_path=rel_target,
    )


def load_and_validate_abi(
    abi_dir: Path,
    src_dir: Optional[Path] = DEFAULT_SRC_DIR,
) -> AbiDatabase:
    errors: List[str] = []
    if not abi_dir.is_dir():
        raise AbiValidationError([f"ABI directory does not exist: {abi_dir.name}"])

    if src_dir is not None and not src_dir.is_dir():
        raise AbiValidationError([f"Source directory does not exist: {src_dir.name}"])

    schema_path = abi_dir / "schema" / "abi_schema.json"
    if not schema_path.is_file():
        errors.append("schema/abi_schema.json: missing required canonical ABI schema")
        schema_doc: Dict[str, Any] = {}
    else:
        loaded_schema = load_strict_json_file(schema_path, abi_dir, errors)
        validated_schema = _validate_schema_doc(loaded_schema, "schema/abi_schema.json", errors) if loaded_schema is not None else None
        schema_doc = validated_schema or {}
        schema_dir = abi_dir / "schema"
        for extra in sorted(schema_dir.iterdir()):
            if extra.name != "abi_schema.json":
                errors.append(f"{format_rel_path(extra, abi_dir)}: unexpected file inside schema/")

    common_contracts = _validate_common_contracts(abi_dir / "common", abi_dir, errors)

    allowed_top_dirs = {"schema", "common", *CLOSED_PLATFORMS.keys()}
    for entry in sorted(abi_dir.iterdir()):
        if entry.is_file() and entry.name in ALLOWED_ROOT_SIBLING_JSON:
            continue
        if entry.is_dir() and entry.name in allowed_top_dirs:
            continue
        errors.append(f"{format_rel_path(entry, abi_dir)}: unexpected entry at ABI root")

    targets_by_id: Dict[str, TargetSpec] = {}
    target_dirs: List[Path] = []
    for plat in sorted(CLOSED_PLATFORMS.keys()):
        plat_dir = abi_dir / plat
        if not plat_dir.is_dir():
            continue
        for sub in sorted(plat_dir.iterdir()):
            if not sub.is_dir():
                errors.append(f"{format_rel_path(sub, abi_dir)}: unexpected non-directory under {plat}/")
                continue
            target_dirs.append(sub)

    if not target_dirs:
        errors.append("no target directories found under ABI root")

    for tdir in target_dirs:
        tspec = load_single_target_dir(
            tdir,
            diag_root=abi_dir,
            common_contracts=common_contracts,
            src_dir=src_dir,
            enforce_platform_dir_match=True,
            enforce_status_consumer_gate=True,
            errors=errors,
        )
        if tspec is None:
            continue
        if tspec.target_id in targets_by_id:
            prev = targets_by_id[tspec.target_id]
            errors.append(
                f"{tspec.source_rel_path}: duplicate target_id '{tspec.target_id}' "
                f"(first defined in {prev.source_rel_path})"
            )
            continue
        targets_by_id[tspec.target_id] = tspec

    if src_dir is not None and targets_by_id:
        reconcile_source_consumers(src_dir, targets_by_id, errors)

    if errors:
        raise AbiValidationError(errors)

    sorted_targets = {k: targets_by_id[k] for k in sorted(targets_by_id.keys())}
    return AbiDatabase(
        abi_dir=abi_dir,
        schema=schema_doc,
        common_contracts=common_contracts,
        targets=sorted_targets,
    )


def _write_json_lf(path: Path, doc: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(doc, indent=2) + "\n"
    path.write_bytes(text.encode("utf-8"))


def build_minimal_fixture_tree(abi_root: Path, src_root: Path) -> Dict[str, Any]:
    """Build a hermetic positive ABI + src fixture tree inside a temporary directory."""
    (src_root / "v314").mkdir(parents=True, exist_ok=True)
    (src_root / "macos").mkdir(parents=True, exist_ok=True)
    (src_root / "opt_s6_render.cpp").write_bytes(
        b'#include "win64_v462_9281/layouts.g.h"\n'
        b"using FixturePdxArrayLayout = ::mts::sdk::gen::win64_v462_9281::CPdxArrayHeaderLayout;\n"
    )
    (src_root / "opt_s7m_colony.cpp").write_bytes(b"// synthetic opt_s7m_colony (pending candidate)\n")
    (src_root / "v314" / "opt_v314_render.cpp").write_bytes(b"// synthetic v314 render\n")
    (src_root / "macos" / "opt_mac_render.cpp").write_bytes(b"// synthetic mac render\n")

    schema_doc = {
        "schema_version": 1,
        "format_name": "stellaris_mt_abi_manifest",
        "platforms": {
            "win64": {"arch": "x86_64", "binary_format": "pe64"},
            "macos_arm64": {"arch": "arm64", "binary_format": "macho_arm64"},
        },
        "record_statuses": ["verified", "candidate", "unverified", "conflict"],
        "access_modes": ["read", "write_restricted"],
        "primitive_types": {
            k: {
                "width": v[0],
                "natural_alignment": v[1],
                "signed": v[2],
                "cpp_type": v[3],
            }
            for k, v in CLOSED_PRIMITIVE_TYPES.items()
        },
    }
    common_doc = {
        "schema_version": 1,
        "domain": "containers",
        "contracts": [
            {
                "semantic_id": "clausewitz.CPdxArrayHeader",
                "kind": "container_header",
                "summary": "Non-owning read-only CPdxArray header contract.",
                "invariants": ["Preserve signed int32 capacity and size verbatim."],
                "required_fields": [
                    {
                        "name": "data",
                        "semantic_id": "clausewitz.CPdxArrayHeader.data",
                        "expected_types": ["pointer64"],
                        "allowed_access": ["read"],
                    },
                    {
                        "name": "capacity",
                        "semantic_id": "clausewitz.CPdxArrayHeader.capacity",
                        "expected_types": ["int32"],
                        "allowed_access": ["read"],
                    },
                    {
                        "name": "size",
                        "semantic_id": "clausewitz.CPdxArrayHeader.size",
                        "expected_types": ["int32"],
                        "allowed_access": ["read"],
                    },
                ],
            }
        ],
    }
    win462_target = {
        "schema_version": 1,
        "target_id": "win64_v462_9281",
        "platform": "win64",
        "arch": "x86_64",
        "display_version": "4.6.2",
        "build_tag": "9281",
        "binary_identity": {
            "format": "pe64",
            "machine": "0x8664",
            "magic": "0x020b",
            "time_date_stamp": "0x6b12a621",
            "size_of_image": "0x03a68000",
            "image_base": "0x140000000",
            "anchor_rva": "0x002ee290",
            "anchor_sig_hex": "48895c241055565741544155",
        },
    }
    win314_target = {
        "schema_version": 1,
        "target_id": "win64_v314_b9c5",
        "platform": "win64",
        "arch": "x86_64",
        "display_version": "3.14.1592653",
        "build_tag": "b9c5",
        "binary_identity": {
            "format": "pe64",
            "machine": "0x8664",
            "magic": "0x020b",
            "time_date_stamp": "0x67e6baf7",
            "size_of_image": "0x03011000",
            "image_base": "0x140000000",
            "anchor_rva": "0x00165e10",
            "anchor_sig_hex": "48895c241055565741544155",
        },
    }
    mac_target = {
        "schema_version": 1,
        "target_id": "macos_arm64_v462_9281",
        "platform": "macos_arm64",
        "arch": "arm64",
        "display_version": "4.6.2",
        "build_tag": "9281",
        "binary_identity": {
            "format": "macho_arm64",
            "magic": "0xfeedfacf",
            "cpu_type": "0x0100000c",
            "lc_uuid": "7187791D-5227-3B7C-A4D1-E39760ED1DA2",
            "text_vmaddr": "0x100000000",
            "text_rva_start": "0x00008490",
            "text_rva_end": "0x02bda32c",
        },
    }
    win462_containers = {
        "schema_version": 1,
        "target_id": "win64_v462_9281",
        "domain": "containers",
        "records": [
            {
                "semantic_id": "clausewitz.CPdxArrayHeader",
                "cpp_name": "CPdxArrayHeader",
                "common_contract": "clausewitz.CPdxArrayHeader",
                "status": "verified",
                "min_readable_size": 24,
                "known_exact_size": 24,
                "alignment": 8,
                "fields": [
                    {
                        "name": "data",
                        "semantic_id": "clausewitz.CPdxArrayHeader.data",
                        "offset": 8,
                        "type": "pointer64",
                        "access": "read",
                    },
                    {
                        "name": "capacity",
                        "semantic_id": "clausewitz.CPdxArrayHeader.capacity",
                        "offset": 16,
                        "type": "int32",
                        "access": "read",
                    },
                    {
                        "name": "size",
                        "semantic_id": "clausewitz.CPdxArrayHeader.size",
                        "offset": 20,
                        "type": "int32",
                        "access": "read",
                    },
                ],
                "provenance": {
                    "method": "static_disassembly",
                    "verified_against_target": "win64_v462_9281",
                    "summary": "Verified CPdxArray header offsets.",
                },
                "evidence": [
                    {
                        "rva": "0x00297a40",
                        "symbol": "CPdxArray<void*>::PushBack",
                        "detail": "movsxd rbx,[rcx+0x14]; mov eax,[rcx+0x10]; mov rcx,[rcx+0x08]",
                    }
                ],
                "consumers": ["opt_s6_render"],
                "candidate_consumers": ["opt_s7m_colony"],
            }
        ],
    }

    _write_json_lf(abi_root / "schema" / "abi_schema.json", schema_doc)
    _write_json_lf(abi_root / "common" / "containers.json", common_doc)
    _write_json_lf(abi_root / "win64" / "v462_9281" / "target.json", win462_target)
    _write_json_lf(abi_root / "win64" / "v462_9281" / "layouts" / "containers.json", win462_containers)
    _write_json_lf(abi_root / "win64" / "v314_b9c5" / "target.json", win314_target)
    _write_json_lf(abi_root / "macos_arm64" / "v462_9281" / "target.json", mac_target)
    return {
        "win462_target": win462_target,
        "win462_containers": win462_containers,
        "win314_target": win314_target,
    }


def run_selftest() -> int:
    passed = 0

    def _expect_fail(label: str, abi_root: Path, src_root: Path, substr: str) -> None:
        nonlocal passed
        try:
            load_and_validate_abi(abi_root, src_root)
        except AbiValidationError as exc:
            joined = "\n".join(exc.errors)
            if substr not in joined:
                raise AssertionError(
                    f"[SELFTEST FAIL] {label}: failed as expected, but missing substring '{substr}' in:\n{joined}"
                ) from exc
            passed += 1
            return
        raise AssertionError(f"[SELFTEST FAIL] {label}: unexpectedly PASSED validation!")

    # A same-length edit in a reused fixture must change both code and include facts.
    for token in ("a", "b", "a"):
        src = f'#include "{token}.h"\nint {token}; // note\n'
        code, includes = _strip_cpp_comments_and_strings(src)
        if includes != ((1, f"{token}.h"),) or code.strip() != f"int {token};":
            raise AssertionError("stale source facts after edit or restore")
        expr = f"constexpr auto value = symbol_{token};"
        defs, _ = _extract_file_symbol_defs("test.cpp", expr)
        if len(defs) != 1 or defs[0].rhs_tokens != {"constexpr", "auto", f"symbol_{token}"}:
            raise AssertionError("stale symbol definition after edit or restore")
    passed += 1

    # 1. Positive baseline + allowed census_baseline.json sibling + documented overlap_group + candidate record
    with tempfile.TemporaryDirectory(prefix="mts_abi_val_pos_") as tmp:
        troot = Path(tmp)
        abi_root = troot / "abi"
        src_root = troot / "src"
        docs = build_minimal_fixture_tree(abi_root, src_root)
        _write_json_lf(abi_root / "census_baseline.json", {"schema_version": 1, "files": {}})

        ext_containers = copy.deepcopy(docs["win462_containers"])
        ext_containers["records"].append(
            {
                "semantic_id": "clausewitz.SUnionOverlaySample",
                "cpp_name": "SUnionOverlaySample",
                "status": "verified",
                "min_readable_size": 16,
                "alignment": 8,
                "fields": [
                    {
                        "name": "raw_bits",
                        "semantic_id": "clausewitz.SUnionOverlaySample.raw_bits",
                        "offset": 0,
                        "type": "uint64",
                        "access": "read",
                        "overlap_group": "payload_u",
                        "overlap_note": "64-bit integer view of tagged union payload",
                    },
                    {
                        "name": "ptr_val",
                        "semantic_id": "clausewitz.SUnionOverlaySample.ptr_val",
                        "offset": 0,
                        "type": "pointer64",
                        "access": "read",
                        "overlap_group": "payload_u",
                        "overlap_note": "Pointer view of tagged union payload",
                    },
                    {
                        "name": "tag",
                        "semantic_id": "clausewitz.SUnionOverlaySample.tag",
                        "offset": 8,
                        "type": "int32",
                        "access": "write_restricted",
                    },
                ],
                "provenance": {
                    "method": "static_disassembly",
                    "verified_against_target": "win64_v462_9281",
                    "summary": "Documented union overlap sample.",
                },
                "evidence": [{"rva": "0x00100000", "symbol": "SampleFn", "detail": "union access"}],
                "consumers": [],
                "candidate_consumers": ["opt_s6_render"],
            }
        )
        ext_containers["records"].append(
            {
                "semantic_id": "clausewitz.SCandidatePending",
                "cpp_name": "SCandidatePending",
                "status": "candidate",
                "min_readable_size": 8,
                "alignment": 4,
                "fields": [
                    {
                        "name": "count",
                        "semantic_id": "clausewitz.SCandidatePending.count",
                        "offset": 0,
                        "type": "int32",
                        "access": "read",
                    }
                ],
                "provenance": {
                    "method": "candidate_scan",
                    "verified_against_target": "win64_v462_9281",
                    "summary": "Candidate layout without active consumers.",
                },
                "evidence": [],
                "consumers": [],
                "candidate_consumers": ["opt_s7m_colony"],
            }
        )
        _write_json_lf(abi_root / "win64" / "v462_9281" / "layouts" / "containers.json", ext_containers)
        db = load_and_validate_abi(abi_root, src_root)
        assert len(db.targets) == 3
        assert len(db.targets["win64_v462_9281"].records) == 3
        passed += 1

    # Negative mutation matrix
    def _run_mutated_case(
        label: str,
        substr: str,
        mutator,
    ) -> None:
        with tempfile.TemporaryDirectory(prefix="mts_abi_val_neg_") as tmp:
            troot = Path(tmp)
            abi_root = troot / "abi"
            src_root = troot / "src"
            docs = build_minimal_fixture_tree(abi_root, src_root)
            mutator(abi_root, src_root, docs)
            _expect_fail(label, abi_root, src_root, substr)

    # 2. Duplicate target_id
    def _mut_dup_target(abi_root: Path, _src: Path, docs: Dict[str, Any]) -> None:
        dup_t = copy.deepcopy(docs["win462_target"])
        _write_json_lf(abi_root / "win64" / "v314_b9c5" / "target.json", dup_t)

    _run_mutated_case("duplicate target_id", "duplicate target_id", _mut_dup_target)

    # 3. Duplicate record semantic_id
    def _mut_dup_sem(abi_root: Path, _src: Path, docs: Dict[str, Any]) -> None:
        c = copy.deepcopy(docs["win462_containers"])
        rec2 = copy.deepcopy(c["records"][0])
        rec2["cpp_name"] = "CPdxArrayHeaderDup"
        c["records"].append(rec2)
        _write_json_lf(abi_root / "win64" / "v462_9281" / "layouts" / "containers.json", c)

    _run_mutated_case("duplicate semantic_id", "duplicate record semantic_id", _mut_dup_sem)

    # 4. Duplicate record cpp_name
    def _mut_dup_cpp(abi_root: Path, _src: Path, docs: Dict[str, Any]) -> None:
        c = copy.deepcopy(docs["win462_containers"])
        rec2 = copy.deepcopy(c["records"][0])
        rec2["semantic_id"] = "clausewitz.CPdxArrayHeaderAlt"
        rec2["common_contract"] = None
        del rec2["common_contract"]
        for f in rec2["fields"]:
            f["semantic_id"] = f["semantic_id"].replace("CPdxArrayHeader.", "CPdxArrayHeaderAlt.")
        c["records"].append(rec2)
        _write_json_lf(abi_root / "win64" / "v462_9281" / "layouts" / "containers.json", c)

    _run_mutated_case("duplicate cpp_name", "duplicate record cpp_name", _mut_dup_cpp)

    # 5. Overlapping fields without overlap_group
    def _mut_overlap(abi_root: Path, _src: Path, docs: Dict[str, Any]) -> None:
        c = copy.deepcopy(docs["win462_containers"])
        c["records"][0]["fields"][1]["offset"] = 12  # overlaps pointer64 data [8, 16)
        _write_json_lf(abi_root / "win64" / "v462_9281" / "layouts" / "containers.json", c)

    _run_mutated_case("unexpected field overlap", "unexpected byte-range overlap", _mut_overlap)

    # 6. Field offset + width > min_readable_size
    def _mut_oob(abi_root: Path, _src: Path, docs: Dict[str, Any]) -> None:
        c = copy.deepcopy(docs["win462_containers"])
        c["records"][0]["fields"][2]["offset"] = 24  # 24 + 4 = 28 > 24
        _write_json_lf(abi_root / "win64" / "v462_9281" / "layouts" / "containers.json", c)

    _run_mutated_case("out-of-bounds offset", "exceeds min_readable_size", _mut_oob)

    # 7. Arithmetic overflow on field offset
    def _mut_overflow(abi_root: Path, _src: Path, docs: Dict[str, Any]) -> None:
        c = copy.deepcopy(docs["win462_containers"])
        c["records"][0]["fields"][2]["offset"] = 0x7FFFFFFF
        _write_json_lf(abi_root / "win64" / "v462_9281" / "layouts" / "containers.json", c)

    _run_mutated_case("offset overflow", "overflows 32-bit bounds", _mut_overflow)

    # 8. min_readable_size > known_exact_size
    def _mut_exact_lt_min(abi_root: Path, _src: Path, docs: Dict[str, Any]) -> None:
        c = copy.deepcopy(docs["win462_containers"])
        c["records"][0]["known_exact_size"] = 16
        _write_json_lf(abi_root / "win64" / "v462_9281" / "layouts" / "containers.json", c)

    _run_mutated_case("known_exact_size < min_readable_size", "known_exact_size", _mut_exact_lt_min)

    # 9. Natural alignment violation
    def _mut_unaligned(abi_root: Path, _src: Path, docs: Dict[str, Any]) -> None:
        c = copy.deepcopy(docs["win462_containers"])
        c["records"][0]["fields"][0]["offset"] = 4  # pointer64 at offset 4 without unaligned=true
        _write_json_lf(abi_root / "win64" / "v462_9281" / "layouts" / "containers.json", c)

    _run_mutated_case("natural alignment violation", "natural 8-byte alignment", _mut_unaligned)

    # 10. Unverified record with active consumer
    def _mut_unverified_consumer(abi_root: Path, _src: Path, docs: Dict[str, Any]) -> None:
        c = copy.deepcopy(docs["win462_containers"])
        c["records"][0]["status"] = "unverified"
        _write_json_lf(abi_root / "win64" / "v462_9281" / "layouts" / "containers.json", c)

    _run_mutated_case("unverified record with active consumer", "cannot have active consumers", _mut_unverified_consumer)

    # 11. Unresolved common_contract
    def _mut_bad_contract(abi_root: Path, _src: Path, docs: Dict[str, Any]) -> None:
        c = copy.deepcopy(docs["win462_containers"])
        c["records"][0]["common_contract"] = "clausewitz.NonExistentContract"
        _write_json_lf(abi_root / "win64" / "v462_9281" / "layouts" / "containers.json", c)

    _run_mutated_case("unresolved common_contract", "unresolved common_contract", _mut_bad_contract)

    # 12. Common contract signedness violation (uint32 instead of required int32)
    def _mut_contract_signedness(abi_root: Path, _src: Path, docs: Dict[str, Any]) -> None:
        c = copy.deepcopy(docs["win462_containers"])
        c["records"][0]["fields"][2]["type"] = "uint32"
        _write_json_lf(abi_root / "win64" / "v462_9281" / "layouts" / "containers.json", c)

    _run_mutated_case("contract type mismatch", "violates common_contract", _mut_contract_signedness)

    # 13. Identifier C++ injection attempt
    def _mut_cpp_injection(abi_root: Path, _src: Path, docs: Dict[str, Any]) -> None:
        c = copy.deepcopy(docs["win462_containers"])
        c["records"][0]["cpp_name"] = "BadStruct {}; int injected = 1; struct Dummy"
        _write_json_lf(abi_root / "win64" / "v462_9281" / "layouts" / "containers.json", c)

    _run_mutated_case("C++ identifier injection", "must be a valid C++ identifier", _mut_cpp_injection)

    # 14. Unknown field type
    def _mut_unknown_type(abi_root: Path, _src: Path, docs: Dict[str, Any]) -> None:
        c = copy.deepcopy(docs["win462_containers"])
        c["records"][0]["fields"][2]["type"] = "size_t_raw"
        _write_json_lf(abi_root / "win64" / "v462_9281" / "layouts" / "containers.json", c)

    _run_mutated_case("unknown primitive type", "unknown or unwhitelisted field type", _mut_unknown_type)

    # 15. Cross-target copied layout violation (win64_v462_9281 layout copied into win64_v314_b9c5)
    def _mut_cross_target_copy(abi_root: Path, _src: Path, docs: Dict[str, Any]) -> None:
        copied = copy.deepcopy(docs["win462_containers"])
        _write_json_lf(abi_root / "win64" / "v314_b9c5" / "layouts" / "containers.json", copied)

    _run_mutated_case("cross-target layout copy", "cross-target isolation", _mut_cross_target_copy)

    # 16. Non-existent consumer module under src/
    def _mut_missing_consumer(abi_root: Path, _src: Path, docs: Dict[str, Any]) -> None:
        c = copy.deepcopy(docs["win462_containers"])
        c["records"][0]["consumers"] = ["opt_nonexistent_module"]
        _write_json_lf(abi_root / "win64" / "v462_9281" / "layouts" / "containers.json", c)

    _run_mutated_case("missing consumer module", "does not exist under source lane", _mut_missing_consumer)

    # 17. Duplicate raw JSON keys
    with tempfile.TemporaryDirectory(prefix="mts_abi_val_dupjson_") as tmp:
        troot = Path(tmp)
        abi_root = troot / "abi"
        src_root = troot / "src"
        build_minimal_fixture_tree(abi_root, src_root)
        bad_json = (
            '{\n  "schema_version": 1,\n  "schema_version": 1,\n  "domain": "containers",\n  "contracts": []\n}\n'
        )
        (abi_root / "common" / "containers.json").write_bytes(bad_json.encode("utf-8"))
        _expect_fail("duplicate raw JSON key", abi_root, src_root, "duplicate JSON object key")

    # 18. P2-01 missing consumer (consumers: [] while opt_s6_render.cpp references CPdxArrayHeaderLayout)
    def _mut_undeclared_consumer(abi_root: Path, _src: Path, docs: Dict[str, Any]) -> None:
        c = copy.deepcopy(docs["win462_containers"])
        c["records"][0]["consumers"] = []
        _write_json_lf(abi_root / "win64" / "v462_9281" / "layouts" / "containers.json", c)

    _run_mutated_case(
        "undeclared active consumer",
        "undeclared consumer 'opt_s6_render' references win64_v462_9281::CPdxArrayHeaderLayout",
        _mut_undeclared_consumer,
    )

    # 19. P2-01 redundant consumer (opt_s7m_colony declared in consumers with 0 production references)
    def _mut_redundant_consumer(abi_root: Path, _src: Path, docs: Dict[str, Any]) -> None:
        c = copy.deepcopy(docs["win462_containers"])
        c["records"][0]["consumers"] = ["opt_s6_render", "opt_s7m_colony"]
        c["records"][0]["candidate_consumers"] = []
        _write_json_lf(abi_root / "win64" / "v462_9281" / "layouts" / "containers.json", c)

    _run_mutated_case(
        "redundant consumer without production reference",
        "redundant consumer 'opt_s7m_colony' declared in consumers for win64_v462_9281::CPdxArrayHeaderLayout",
        _mut_redundant_consumer,
    )

    # 20. P2-01 duplicate module across consumers and candidate_consumers
    def _mut_overlap_consumers(abi_root: Path, _src: Path, docs: Dict[str, Any]) -> None:
        c = copy.deepcopy(docs["win462_containers"])
        c["records"][0]["consumers"] = ["opt_s6_render"]
        c["records"][0]["candidate_consumers"] = ["opt_s6_render"]
        _write_json_lf(abi_root / "win64" / "v462_9281" / "layouts" / "containers.json", c)

    _run_mutated_case(
        "overlap between consumers and candidate_consumers",
        "duplicate module 'opt_s6_render' in both consumers and candidate_consumers",
        _mut_overlap_consumers,
    )

    # 21. P2-01 cross-target layout reference (v314 module referencing win64_v462_9281 layout)
    def _mut_cross_target_src_ref(_abi_root: Path, src_root: Path, _docs: Dict[str, Any]) -> None:
        (src_root / "v314" / "opt_v314_render.cpp").write_bytes(
            b"using BadCrossRef = ::mts::sdk::gen::win64_v462_9281::CPdxArrayHeaderLayout;\n"
        )

    _run_mutated_case(
        "cross-target source reference from v314 lane",
        "cross-target reference violation: module 'opt_v314_render' in lane 'win64_v314_b9c5' references generated ABI target 'win64_v462_9281'",
        _mut_cross_target_src_ref,
    )

    # 22. P2-01 cross-target header #include from macOS lane & core_infra leak
    def _mut_cross_target_mac_inc(_abi_root: Path, src_root: Path, _docs: Dict[str, Any]) -> None:
        (src_root / "macos" / "opt_mac_render.cpp").write_bytes(
            b'#include "win64_v462_9281/layouts.g.h"\n'
        )

    _run_mutated_case(
        "cross-target include from macos lane",
        "cross-target reference violation: module 'opt_mac_render' in lane 'macos_arm64_v462_9281' references generated ABI target 'win64_v462_9281'",
        _mut_cross_target_mac_inc,
    )

    def _mut_core_infra_target_leak(_abi_root: Path, src_root: Path, _docs: Dict[str, Any]) -> None:
        (src_root / "hook.cpp").write_bytes(
            b"using BadCoreLeak = ::mts::sdk::gen::win64_v462_9281::CPdxArrayHeaderLayout;\n"
        )

    _run_mutated_case(
        "core_infra hardcoded target layout reference",
        "cross-target reference violation: module 'hook' in lane 'core_infra' references generated ABI target 'win64_v462_9281'",
        _mut_core_infra_target_leak,
    )

    # 23. Unqualified layout reference via sibling .h include caught when missing from consumers
    def _mut_unqualified_via_sibling_hdr(abi_root: Path, src_root: Path, docs: Dict[str, Any]) -> None:
        (src_root / "opt_s7m_colony.h").write_bytes(
            b'#include "win64_v462_9281/layouts.g.h"\n'
        )
        (src_root / "opt_s7m_colony.cpp").write_bytes(
            b'#include "opt_s7m_colony.h"\n'
            b"constexpr auto kTestOff = CPdxArrayHeaderLayout::kSizeOffset;\n"
        )
        c = copy.deepcopy(docs["win462_containers"])
        _write_json_lf(abi_root / "win64" / "v462_9281" / "layouts" / "containers.json", c)

    _run_mutated_case(
        "unqualified layout reference via sibling header",
        "undeclared consumer 'opt_s7m_colony' references win64_v462_9281::CPdxArrayHeaderLayout",
        _mut_unqualified_via_sibling_hdr,
    )

    # 24. Positive comment/string/raw-string/digit-separator hygiene + direct header attribution + candidate record
    with tempfile.TemporaryDirectory(prefix="mts_abi_val_hygiene_") as tmp:
        troot = Path(tmp)
        abi_root = troot / "abi"
        src_root = troot / "src"
        docs = build_minimal_fixture_tree(abi_root, src_root)

        # Move reference to opt_s6_render.h and have opt_s7m_colony.cpp include opt_s6_render.h + mention
        # CPdxArrayHeaderLayout only in comments and strings (plus C++14 digit separators).
        (src_root / "opt_s6_render.h").write_bytes(
            b"#pragma once\n"
            b'#include "win64_v462_9281/layouts.g.h"\n'
            b"constexpr int kSampleTicks = 1'000'000;\n"
            b"using S6ArrLayout = ::mts::sdk::gen::win64_v462_9281::CPdxArrayHeaderLayout;\n"
        )
        (src_root / "opt_s6_render.cpp").write_bytes(b'#include "opt_s6_render.h"\n')
        (src_root / "opt_s7m_colony.cpp").write_bytes(
            b'#include "opt_s6_render.h"\n'
            b'// #include "win64_v462_9281/layouts.g.h"\n'
            b"// mts::sdk::gen::win64_v462_9281::CPdxArrayHeaderLayout\n"
            b"/* mts::sdk::gen::win64_v314_b9c5::CPdxArrayHeaderLayout */\n"
            b'const char* kDoc = "mts::sdk::gen::win64_v462_9281::CPdxArrayHeaderLayout";\n'
            b'const char* kRaw = R"abi(mts::sdk::gen::win64_v462_9281::CPdxArrayHeaderLayout)abi";\n'
            b"constexpr int kSeparatorCheck = 1'000;\n"
        )

        c_cand = copy.deepcopy(docs["win462_containers"])
        c_cand["records"].append(
            {
                "semantic_id": "clausewitz.SCandidateColony",
                "cpp_name": "SCandidateColony",
                "status": "candidate",
                "min_readable_size": 8,
                "alignment": 8,
                "fields": [
                    {
                        "name": "ptr",
                        "semantic_id": "clausewitz.SCandidateColony.ptr",
                        "offset": 0,
                        "type": "pointer64",
                        "access": "read",
                    }
                ],
                "provenance": {
                    "method": "candidate_scan",
                    "verified_against_target": "win64_v462_9281",
                    "summary": "Candidate colony layout with 0 production references.",
                },
                "evidence": [],
                "consumers": [],
                "candidate_consumers": ["opt_s7m_colony"],
            }
        )
        _write_json_lf(abi_root / "win64" / "v462_9281" / "layouts" / "containers.json", c_cand)
        db_hygiene = load_and_validate_abi(abi_root, src_root)
        assert len(db_hygiene.targets["win64_v462_9281"].records) == 2
        passed += 1

        # Verify referencing a candidate layout in src with consumers: [] STILL fails!
        (src_root / "opt_s7m_colony.cpp").write_bytes(
            b"using SneakyCandRef = ::mts::sdk::gen::win64_v462_9281::SCandidateColonyLayout;\n"
        )
        _expect_fail(
            "production reference to candidate record with consumers=[]",
            abi_root,
            src_root,
            "undeclared consumer 'opt_s7m_colony' references win64_v462_9281::SCandidateColonyLayout",
        )

    # 25. P2-02 Same-lane indirect alias consumer (1-hop alias, 2-hop template alias, wrapper fn, typedef, struct, constexpr)
    #     AND non-consuming #include noise immunity (opt_s8_daily + core_infra dllmain)
    with tempfile.TemporaryDirectory(prefix="mts_abi_val_p202_indirect_") as tmp:
        troot = Path(tmp)
        abi_root = troot / "abi"
        src_root = troot / "src"
        docs = build_minimal_fixture_tree(abi_root, src_root)

        (src_root / "opt_s6_render.h").write_bytes(
            b"#pragma once\n"
            b"namespace mts {\n"
            b"template <typename T, typename LayoutT>\n"
            b"struct PdxArrayConstView {\n"
            b"    static PdxArrayConstView from_raw(const void*) { return {}; }\n"
            b"    int size() const { return 0; }\n"
            b"};\n"
            b"using S6ArrLayout = ::mts::sdk::gen::win64_v462_9281::CPdxArrayHeaderLayout;\n"
            b"template <typename T>\n"
            b"using S6ArrView = PdxArrayConstView<T, S6ArrLayout>;\n"
            b"typedef S6ArrView<void*> S6VoidArrTypedef;\n"
            b"struct S6ArrBox { static constexpr auto kSz = S6ArrLayout::kMinReadableSize; };\n"
            b"inline constexpr auto kS6ArrDataOff = S6ArrLayout::kDataOffset;\n"
            b"inline auto make_view(const void* p) {\n"
            b"    auto count = S6ArrView<void*>::from_raw(p).size();\n"
            b"    (void)count;\n"
            b"    return S6ArrView<void*>::from_raw(p);\n"
            b"}\n"
            b"void init_opt_s6_render();\n"
            b"} // namespace mts\n"
        )
        (src_root / "opt_s6_render.cpp").write_bytes(
            b'#include "opt_s6_render.h"\n'
            b"namespace mts { void init_opt_s6_render() {} }\n"
        )

        # Non-consuming #include noise immunity: opt_s8_daily.cpp and core_infra dllmain.cpp include opt_s6_render.h,
        # call init_opt_s6_render(), and even use local variable name 'count' (same as local var inside make_view!),
        # WITHOUT referencing S6ArrLayout / S6ArrView / make_view -> MUST PASS without opt_s8_daily or dllmain in consumers!
        (src_root / "opt_s8_daily.cpp").write_bytes(
            b'#include "opt_s6_render.h"\n'
            b"void run_s8() { int count = 0; (void)count; mts::init_opt_s6_render(); }\n"
        )
        (src_root / "dllmain.cpp").write_bytes(
            b'#include "opt_s6_render.h"\n'
            b"void boot_dll() { int count = 1; (void)count; mts::init_opt_s6_render(); }\n"
        )
        (src_root / "opt_s7m_colony.cpp").write_bytes(b"// clean pending candidate\n")

        load_and_validate_abi(abi_root, src_root)
        passed += 1

        # Indirect usages in opt_s7m_colony.cpp without listing "opt_s7m_colony" in consumers -> MUST FAIL!
        indirect_consumer_snippets = [
            ("1-hop using alias", "S6ArrLayout", b'#include "opt_s6_render.h"\nusing C = mts::S6ArrLayout;\n'),
            ("2-hop template alias", "S6ArrView", b'#include "opt_s6_render.h"\nvoid f() { mts::S6ArrView<int> v{}; (void)v; }\n'),
            ("3-hop inline wrapper fn", "make_view", b'#include "opt_s6_render.h"\nvoid f(void* p) { auto v = mts::make_view(p); (void)v; }\n'),
            ("typedef alias", "S6VoidArrTypedef", b'#include "opt_s6_render.h"\nvoid f() { mts::S6VoidArrTypedef v{}; (void)v; }\n'),
            ("wrapper struct", "S6ArrBox", b'#include "opt_s6_render.h"\nconstexpr auto kX = mts::S6ArrBox::kSz;\n'),
            ("constexpr constant", "kS6ArrDataOff", b'#include "opt_s6_render.h"\nconstexpr auto kY = mts::kS6ArrDataOff;\n'),
        ]
        for case_label, via_sym, snippet in indirect_consumer_snippets:
            (src_root / "opt_s7m_colony.cpp").write_bytes(snippet)
            _expect_fail(
                f"same-lane indirect consumer via {case_label}",
                abi_root,
                src_root,
                f"undeclared consumer 'opt_s7m_colony' references win64_v462_9281::CPdxArrayHeaderLayout in src/opt_s7m_colony.cpp:2 (via {via_sym})",
            )

        # Adding "opt_s7m_colony" to consumers -> MUST PASS for every indirect usage form!
        c_with_s7m = copy.deepcopy(docs["win462_containers"])
        c_with_s7m["records"][0]["consumers"] = ["opt_s6_render", "opt_s7m_colony"]
        c_with_s7m["records"][0]["candidate_consumers"] = []
        _write_json_lf(abi_root / "win64" / "v462_9281" / "layouts" / "containers.json", c_with_s7m)

        for case_label, _via_sym, snippet in indirect_consumer_snippets:
            (src_root / "opt_s7m_colony.cpp").write_bytes(snippet)
            load_and_validate_abi(abi_root, src_root)
            passed += 1

    # 26. P2-02 Astra's cross-version & core_infra indirect alias/wrapper exploit (1-hop, 2-hop, cycle-safe include chain)
    with tempfile.TemporaryDirectory(prefix="mts_abi_val_p202_cross_") as tmp:
        troot = Path(tmp)
        abi_root = troot / "abi"
        src_root = troot / "src"
        docs = build_minimal_fixture_tree(abi_root, src_root)

        # Declare "bridge" and "mid_bridge" in consumers so baseline passes before cross-lane leak is introduced
        (src_root / "bridge.h").write_bytes(
            b"#pragma once\n"
            b'#include "mid_bridge.h"\n'  # intentional mutual include cycle to verify cycle-safe BFS
            b"namespace mts::bridge {\n"
            b"using LeakedLayout = ::mts::sdk::gen::win64_v462_9281::CPdxArrayHeaderLayout;\n"
            b"typedef LeakedLayout LeakedTypedef;\n"
            b"struct LeakedWrapper { static constexpr auto kMin = LeakedLayout::kMinReadableSize; };\n"
            b"inline constexpr auto kLeakedSizeOff = LeakedLayout::kSizeOffset;\n"
            b"inline std::size_t leaked_fn() { return LeakedLayout::kMinReadableSize; }\n"
            b"template <int N> struct LeakedTrait {};\n"
            b"template <> struct LeakedTrait<0> { using Type = LeakedLayout; };\n"
            b"namespace v462_ns = ::mts::sdk::gen::win64_v462_9281;\n"
            b"} // namespace mts::bridge\n"
            b"#define MTS_LEAKED_MACRO_LAYOUT ::mts::bridge::LeakedLayout\n"
        )
        (src_root / "mid_bridge.h").write_bytes(
            b"#pragma once\n"
            b'#include "bridge.h"\n'
            b"namespace mts::mid {\n"
            b"using MidLeakedLayout = ::mts::bridge::LeakedLayout;\n"
            b"} // namespace mts::mid\n"
        )
        c_bridge = copy.deepcopy(docs["win462_containers"])
        c_bridge["records"][0]["consumers"] = ["opt_s6_render", "bridge", "mid_bridge"]
        _write_json_lf(abi_root / "win64" / "v462_9281" / "layouts" / "containers.json", c_bridge)

        # Verify cycle-safe baseline passes before v314 / macos / core_infra include or consume leaked symbols
        load_and_validate_abi(abi_root, src_root)
        passed += 1

        # 26a. v314 indirect usage via using / typedef / wrapper struct / helper fn (zero mention of win64_v462_9281 or CPdxArrayHeaderLayout)
        v314_file = src_root / "v314" / "opt_v314_render.cpp"
        v314_cases = [
            ("using alias", "LeakedLayout", b'#include "../bridge.h"\nusing V = mts::bridge::LeakedLayout;\n'),
            ("typedef", "LeakedTypedef", b'#include "../bridge.h"\nusing V = mts::bridge::LeakedTypedef;\n'),
            ("wrapper struct", "LeakedWrapper", b'#include "../bridge.h"\nconstexpr auto kM = mts::bridge::LeakedWrapper::kMin;\n'),
            ("inline helper fn", "leaked_fn", b'#include "../bridge.h"\nauto call_it() { return mts::bridge::leaked_fn(); }\n'),
        ]
        for label, sym, code_bytes in v314_cases:
            v314_file.write_bytes(code_bytes)
            _expect_fail(
                f"v314 cross-target indirect leak via {label}",
                abi_root,
                src_root,
                f"cross-target reference violation: module 'opt_v314_render' in lane 'win64_v314_b9c5' indirectly references generated ABI layout 'win64_v462_9281::CPdxArrayHeaderLayout' via alias/symbol '{sym}' from src/bridge.h (include chain: src/v314/opt_v314_render.cpp -> src/bridge.h)",
            )

        # 26b. v314 2-hop transitive include + alias leak via mid_bridge.h -> bridge.h
        v314_file.write_bytes(
            b'#include "../mid_bridge.h"\n'
            b"using V2 = mts::mid::MidLeakedLayout;\n"
        )
        _expect_fail(
            "v314 2-hop transitive include violation",
            abi_root,
            src_root,
            "cross-target transitive include violation: src/v314/opt_v314_render.cpp (lane win64_v314_b9c5) transitively includes src/bridge.h referencing generated ABI target 'win64_v462_9281' (include chain: src/v314/opt_v314_render.cpp -> src/mid_bridge.h -> src/bridge.h)",
        )
        v314_file.write_bytes(b"// restored clean v314\n")

        # 26c. macos lane transitive cross-target include violation even without symbol usage
        mac_file = src_root / "macos" / "opt_mac_render.cpp"
        mac_file.write_bytes(b'#include "../bridge.h"\n')
        _expect_fail(
            "macos cross-target transitive include violation",
            abi_root,
            src_root,
            "cross-target transitive include violation: src/macos/opt_mac_render.cpp (lane macos_arm64_v462_9281) transitively includes src/bridge.h referencing generated ABI target 'win64_v462_9281'",
        )
        mac_file.write_bytes(b"// restored clean macos\n")

        # 26d. core_infra (probe.cpp) indirect usage of LeakedLayout / MidLeakedLayout / leaked_fn -> MUST FAIL!
        probe_file = src_root / "probe.cpp"
        probe_cases = [
            (
                "1-hop LeakedLayout",
                "via alias/symbol 'LeakedLayout' from src/bridge.h (include chain: src/probe.cpp -> src/bridge.h)",
                b'#include "bridge.h"\nusing P = mts::bridge::LeakedLayout;\n',
            ),
            (
                "2-hop MidLeakedLayout",
                "via alias/symbol 'MidLeakedLayout' from src/mid_bridge.h (include chain: src/probe.cpp -> src/mid_bridge.h)",
                b'#include "mid_bridge.h"\nusing P2 = mts::mid::MidLeakedLayout;\n',
            ),
            (
                "inline helper fn",
                "via alias/symbol 'leaked_fn' from src/bridge.h",
                b'#include "bridge.h"\nauto probe_sz() { return mts::bridge::leaked_fn(); }\n',
            ),
            (
                "template specialization struct",
                "via alias/symbol 'LeakedTrait' from src/bridge.h",
                b'#include "bridge.h"\nusing PT = mts::bridge::LeakedTrait<0>::Type;\n',
            ),
            (
                "preprocessor #define macro",
                "via alias/symbol 'MTS_LEAKED_MACRO_LAYOUT' from src/bridge.h",
                b'#include "bridge.h"\nusing PM = MTS_LEAKED_MACRO_LAYOUT;\n',
            ),
        ]
        for label, expected_tail, code_bytes in probe_cases:
            probe_file.write_bytes(code_bytes)
            _expect_fail(
                f"core_infra probe.cpp cross-target leak ({label})",
                abi_root,
                src_root,
                f"cross-target reference violation: module 'probe' in lane 'core_infra' indirectly references generated ABI layout 'win64_v462_9281::CPdxArrayHeaderLayout' {expected_tail}",
            )

        # 26e. core_infra (probe.cpp) indirect usage of namespace alias v462_ns::kPeTimeDateStamp -> MUST FAIL!
        probe_file.write_bytes(
            b'#include "bridge.h"\n'
            b"constexpr auto kStamp = mts::bridge::v462_ns::kPeTimeDateStamp;\n"
        )
        _expect_fail(
            "core_infra probe.cpp cross-target namespace alias leak",
            abi_root,
            src_root,
            "cross-target reference violation: module 'probe' in lane 'core_infra' indirectly references generated ABI target 'win64_v462_9281' via namespace alias 'v462_ns' from src/bridge.h",
        )

    # 27. Phase 2A per-consumer & per-function consumer_contracts validation (positive + 14 negative invariants)
    with tempfile.TemporaryDirectory(prefix="mts_abi_val_contracts_") as tmp:
        troot = Path(tmp)
        abi_root = troot / "abi"
        src_root = troot / "src"
        docs = build_minimal_fixture_tree(abi_root, src_root)
        for mod_cpp in ("opt_micro.cpp", "opt_s4_micro.cpp"):
            (src_root / mod_cpp).write_bytes(
                b'#include "win64_v462_9281/layouts.g.h"\n'
                b"using FixtureLayout = ::mts::sdk::gen::win64_v462_9281::CPdxArrayHeaderLayout;\n"
            )

        valid_contracts_doc = copy.deepcopy(docs["win462_containers"])
        valid_contracts_doc["records"][0]["consumers"] = ["opt_micro", "opt_s4_micro", "opt_s6_render"]
        valid_contracts_doc["records"][0]["consumer_contracts"] = {
            "opt_micro": {
                "required_fields": ["data", "size"],
                "functions": {"micro_ship_serial_fast": ["data", "size"]},
            },
            "opt_s4_micro": {
                "required_fields": ["data", "size", "capacity"],
                "functions": {
                    "detour_fleet_move_mgr": ["data", "size"],
                    "micro_s4_build_ship_ptrs": ["data", "capacity"],
                    "detour_update_ship_par_top": ["data", "size"],
                },
            },
            "opt_s6_render": {
                "required_fields": ["data", "size", "capacity"],
                "functions": {
                    "s6_carray_push_fast": ["data", "size", "capacity"],
                    "detour_update_gal_icon_array": ["data", "size"],
                    "s6_gui_update_elements_entry": ["data", "size"],
                },
            },
        }
        _write_json_lf(abi_root / "win64" / "v462_9281" / "layouts" / "containers.json", valid_contracts_doc)
        db_contracts = load_and_validate_abi(abi_root, src_root)
        rec_cc = db_contracts.targets["win64_v462_9281"].records["clausewitz.CPdxArrayHeader"].consumer_contracts
        assert set(rec_cc.keys()) == {"opt_micro", "opt_s4_micro", "opt_s6_render"}
        assert rec_cc["opt_micro"].required_fields == ("data", "size")
        assert rec_cc["opt_s4_micro"].functions["micro_s4_build_ship_ptrs"] == ("data", "capacity")
        passed += 1

        def _check_contract_neg(label: str, substr: str, mut_fn) -> None:
            bad_doc = copy.deepcopy(valid_contracts_doc)
            mut_fn(bad_doc["records"][0])
            _write_json_lf(abi_root / "win64" / "v462_9281" / "layouts" / "containers.json", bad_doc)
            _expect_fail(f"consumer_contracts ({label})", abi_root, src_root, substr)

        _check_contract_neg(
            "non-object consumer_contracts",
            "consumer_contracts: must be a JSON object",
            lambda r: r.__setitem__("consumer_contracts", []),
        )
        _check_contract_neg(
            "empty consumers with consumer_contracts",
            "consumer_contracts: requires non-empty consumers",
            lambda r: (
                r.__setitem__("consumers", []),
                r.__setitem__("consumer_contracts", {}),
            ),
        )
        _check_contract_neg(
            "missing declared consumer",
            "missing declared consumer(s): opt_s6_render",
            lambda r: r["consumer_contracts"].pop("opt_s6_render"),
        )
        _check_contract_neg(
            "undeclared consumer in consumer_contracts",
            "undeclared consumer(s) not in consumers: opt_s7m_colony",
            lambda r: r["consumer_contracts"].__setitem__(
                "opt_s7m_colony", {"required_fields": ["data"]}
            ),
        )
        _check_contract_neg(
            "empty required_fields",
            "opt_micro.required_fields: must be a non-empty array",
            lambda r: r["consumer_contracts"]["opt_micro"].__setitem__("required_fields", []),
        )
        _check_contract_neg(
            "duplicate field in required_fields",
            "duplicate field 'data'",
            lambda r: r["consumer_contracts"]["opt_micro"].__setitem__("required_fields", ["data", "data"]),
        )
        _check_contract_neg(
            "unknown field in required_fields",
            "unknown field 'bogus_field'",
            lambda r: r["consumer_contracts"]["opt_micro"].__setitem__("required_fields", ["data", "bogus_field"]),
        )
        _check_contract_neg(
            "union across consumers missing record field capacity",
            "does not cover all record fields",
            lambda r: (
                r["consumer_contracts"]["opt_s4_micro"].__setitem__(
                    "required_fields", ["data", "size"]
                ),
                r["consumer_contracts"]["opt_s4_micro"]["functions"].__setitem__(
                    "micro_s4_build_ship_ptrs", ["data", "size"]
                ),
                r["consumer_contracts"]["opt_s6_render"].__setitem__(
                    "required_fields", ["data", "size"]
                ),
                r["consumer_contracts"]["opt_s6_render"]["functions"].__setitem__(
                    "s6_carray_push_fast", ["data", "size"]
                ),
            ),
        )
        _check_contract_neg(
            "invalid C++ function identifier",
            "function key '123_bad_fn' must be a valid C++ identifier",
            lambda r: r["consumer_contracts"]["opt_micro"].__setitem__(
                "functions", {"123_bad_fn": ["data", "size"]}
            ),
        )
        _check_contract_neg(
            "empty function field list",
            "function required fields must be a non-empty array",
            lambda r: r["consumer_contracts"]["opt_micro"]["functions"].__setitem__(
                "micro_ship_serial_fast", []
            ),
        )
        _check_contract_neg(
            "duplicate field in function list",
            "duplicate field 'data'",
            lambda r: r["consumer_contracts"]["opt_micro"]["functions"].__setitem__(
                "micro_ship_serial_fast", ["data", "data", "size"]
            ),
        )
        _check_contract_neg(
            "function field not subset of consumer required_fields",
            "field 'capacity' is not a subset of consumer 'opt_micro' required_fields",
            lambda r: r["consumer_contracts"]["opt_micro"]["functions"].__setitem__(
                "micro_ship_serial_fast", ["data", "size", "capacity"]
            ),
        )
        _check_contract_neg(
            "union across functions strictly smaller than consumer required_fields",
            "union across functions (['data', 'size']) does not equal consumer 'opt_s4_micro' required_fields",
            lambda r: r["consumer_contracts"]["opt_s4_micro"]["functions"].__setitem__(
                "micro_s4_build_ship_ptrs", ["data"]
            ),
        )
        _check_contract_neg(
            "unexpected extra key in consumer contract entry",
            "unexpected key(s) in consumer contract: line_count",
            lambda r: r["consumer_contracts"]["opt_micro"].__setitem__("line_count", 2),
        )

    print(f"[PASS] validate_abi.py --selftest passed ({passed} test cases)")
    return 0


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Validate TrueMultiThreadingStellaris ABI JSON manifests.")
    parser.add_argument(
        "--abi-dir",
        type=Path,
        default=DEFAULT_ABI_DIR,
        help="Path to mt/abi directory (defaults to mt/abi relative to this script).",
    )
    parser.add_argument(
        "--src-dir",
        type=Path,
        default=DEFAULT_SRC_DIR,
        help="Path to mt/src directory for consumer module existence checks.",
    )
    parser.add_argument(
        "--selftest",
        action="store_true",
        help="Run hermetic positive and negative validation self-tests.",
    )
    args = parser.parse_args(argv)

    if args.selftest:
        return run_selftest()

    try:
        db = load_and_validate_abi(args.abi_dir.resolve(), args.src_dir.resolve())
    except AbiValidationError as exc:
        for err in exc.errors:
            print(f"[FAIL] {err}", file=sys.stderr)
        print(f"[FAIL] ABI validation failed with {len(exc.errors)} error(s).", file=sys.stderr)
        return 1

    total_records = sum(len(t.records) for t in db.targets.values())
    verified_records = sum(
        sum(1 for r in t.records.values() if r.status == "verified") for t in db.targets.values()
    )
    print(
        f"[PASS] Validated {len(db.targets)} target(s), {len(db.common_contracts)} common contract(s), "
        f"{total_records} layout record(s) ({verified_records} verified)."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
