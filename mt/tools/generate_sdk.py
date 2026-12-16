#!/usr/bin/env python3
"""
Deterministic C++20 SDK layout header generator and drift checker for TrueMultiThreadingStellaris.

Pure Python 3 standard library only (zero external dependencies, zero timestamps, zero local paths).
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import tempfile
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

TOOLS_DIR = Path(__file__).resolve().parent
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

import validate_abi  # noqa: E402

MT_ROOT = TOOLS_DIR.parent
REPO_ROOT = MT_ROOT.parent
DEFAULT_ABI_DIR = MT_ROOT / "abi"
DEFAULT_SRC_DIR = MT_ROOT / "src"
DEFAULT_OUT_DIR = MT_ROOT / "sdk" / "generated"

MANIFEST_FILENAME = ".mts_generated_manifest.json"
MANIFEST_GENERATOR_ID = "mt/tools/generate_sdk.py"
MANIFEST_SCHEMA_VERSION = 1
SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")

# Closed C++20 type mapping table (defense-in-depth alongside validate_abi.CLOSED_PRIMITIVE_TYPES)
CODEGEN_CPP_TYPES: Dict[str, Tuple[str, int]] = {
    "uint8": ("std::uint8_t", 1),
    "int8": ("std::int8_t", 1),
    "uint16": ("std::uint16_t", 2),
    "int16": ("std::int16_t", 2),
    "uint32": ("std::uint32_t", 4),
    "int32": ("std::int32_t", 4),
    "uint64": ("std::uint64_t", 8),
    "int64": ("std::int64_t", 8),
    "float32": ("float", 4),
    "float64": ("double", 8),
    "pointer64": ("std::uintptr_t", 8),
}


class CodegenError(Exception):
    """Raised on any code generation invariant, unsafe output path, ownership conflict, or drift failure."""


def _norm_parts(path: Path) -> Tuple[str, ...]:
    return tuple(os.path.normcase(part) for part in path.parts)


def _paths_equal(a: Path, b: Path) -> bool:
    return _norm_parts(a) == _norm_parts(b)


def _is_subpath_or_equal(child: Path, parent: Path) -> bool:
    cp = _norm_parts(child)
    pp = _norm_parts(parent)
    return len(cp) >= len(pp) and cp[: len(pp)] == pp


def _format_diag_out_dir(path: Path) -> str:
    repo_root = REPO_ROOT.resolve()
    try:
        resolved = path.resolve()
    except OSError:
        return path.name or "<invalid>"
    if _paths_equal(resolved, repo_root):
        return "<repo_root>"
    if _is_subpath_or_equal(resolved, repo_root):
        rel_parts = resolved.parts[len(repo_root.parts) :]
        return "/".join(rel_parts)
    return path.name or "<root>"


def validate_output_dir(
    out_dir: Path,
    *,
    abi_dir: Optional[Path] = None,
    src_dir: Optional[Path] = None,
) -> Path:
    """
    Validate that out_dir is safe to inspect or populate before touching disk.

    Rejects:
      - files, non-directories, or symlinks at out_dir (or symlinks/file parents inside REPO_ROOT);
      - filesystem roots, user home root, or top-level system temp directory;
      - REPO_ROOT or any ancestor directory containing REPO_ROOT;
      - any directory inside REPO_ROOT other than mt/sdk/generated (unless TMPDIR itself is an
        isolated non-repo-overlapping scratch folder inside REPO_ROOT);
      - any directory equal to, inside, or containing abi_dir or src_dir.
    """
    raw_abs = Path(os.path.abspath(os.fspath(out_dir)))
    diag_label = _format_diag_out_dir(raw_abs)

    if out_dir.is_symlink() or raw_abs.is_symlink():
        raise CodegenError(f"Refusing unsafe --out-dir ({diag_label}): output path must not be a symlink.")

    if raw_abs.exists() and not raw_abs.is_dir():
        raise CodegenError(
            f"Refusing unsafe --out-dir ({diag_label}): target exists and is not a directory."
        )

    # Check existing ancestor components for non-directory files (and symlinks inside REPO_ROOT)
    repo_root = REPO_ROOT.resolve()
    cur = raw_abs
    ancestors: List[Path] = []
    while True:
        parent = cur.parent
        if parent == cur:
            break
        ancestors.append(parent)
        cur = parent

    for anc in reversed(ancestors):
        if _is_subpath_or_equal(anc, repo_root) and not _paths_equal(anc, repo_root) and anc.is_symlink():
            raise CodegenError(
                f"Refusing unsafe --out-dir ({diag_label}): symlink ancestor inside repository is forbidden."
            )
        if anc.exists() and not anc.is_dir():
            raise CodegenError(
                f"Refusing unsafe --out-dir ({diag_label}): parent component '{anc.name}' is not a directory."
            )

    out_root = out_dir.resolve()
    diag_label = _format_diag_out_dir(out_root)

    if out_root.exists() and not out_root.is_dir():
        raise CodegenError(
            f"Refusing unsafe --out-dir ({diag_label}): resolved target exists and is not a directory."
        )

    if out_root.parent == out_root or len(out_root.parts) <= 1:
        raise CodegenError("Refusing unsafe --out-dir: filesystem root is forbidden.")

    try:
        home_root = Path.home().resolve()
    except (RuntimeError, OSError):
        home_root = None
    if home_root is not None and _paths_equal(out_root, home_root):
        raise CodegenError("Refusing unsafe --out-dir: user home directory is forbidden.")

    tmp_root = Path(tempfile.gettempdir()).resolve()
    if _paths_equal(out_root, tmp_root):
        raise CodegenError("Refusing unsafe --out-dir: top-level system temp directory is forbidden.")

    if _is_subpath_or_equal(repo_root, out_root):
        raise CodegenError(
            f"Refusing unsafe --out-dir ({diag_label}): cannot target repository root or an ancestor of repository root."
        )

    canonical_out = DEFAULT_OUT_DIR.resolve()
    if _is_subpath_or_equal(out_root, repo_root) and not _paths_equal(out_root, canonical_out):
        # Allow only if system TMPDIR itself is configured as a non-overlapping scratch subdir inside REPO_ROOT
        protected_repo_trees = (
            repo_root / "mt",
            repo_root / ".github",
            repo_root / ".git",
            repo_root / "cmake",
            repo_root / "security",
        )
        in_isolated_repo_tmpdir = (
            _is_subpath_or_equal(tmp_root, repo_root)
            and not _paths_equal(tmp_root, repo_root)
            and _is_subpath_or_equal(out_root, tmp_root)
            and not _paths_equal(out_root, tmp_root)
            and not any(
                _is_subpath_or_equal(tmp_root, p) or _is_subpath_or_equal(p, tmp_root)
                for p in protected_repo_trees
            )
        )
        if not in_isolated_repo_tmpdir:
            raise CodegenError(
                f"Refusing unsafe --out-dir ({diag_label}): inside repository, only 'mt/sdk/generated' is allowed."
            )

    if abi_dir is not None:
        abi_res = abi_dir.resolve()
        if _is_subpath_or_equal(out_root, abi_res) or _is_subpath_or_equal(abi_res, out_root):
            raise CodegenError("Refusing unsafe --out-dir: overlaps ABI manifest directory.")

    if src_dir is not None:
        src_res = src_dir.resolve()
        if _is_subpath_or_equal(out_root, src_res) or _is_subpath_or_equal(src_res, out_root):
            raise CodegenError("Refusing unsafe --out-dir: overlaps C++ source directory.")

    return out_root


def _assert_safe_ident(ident: str, context: str) -> str:
    if not validate_abi.is_valid_cpp_identifier(ident):
        raise CodegenError(f"Unsafe C++ identifier rejected in codegen ({context}): {ident!r}")
    return ident


def _assert_safe_pascal(ident: str, context: str) -> str:
    if not validate_abi.PASCAL_IDENT_RE.fullmatch(ident) or ident in validate_abi.CPP_KEYWORDS:
        raise CodegenError(f"Unsafe PascalCase identifier rejected in codegen ({context}): {ident!r}")
    return ident


def _format_bool(flag: bool) -> str:
    return "true" if flag else "false"


def render_record_cpp(rec: validate_abi.RecordSpec) -> List[str]:
    if rec.status != "verified":
        raise CodegenError(f"Refusing to emit unverified record '{rec.semantic_id}' (status='{rec.status}')")

    cpp_base = _assert_safe_ident(rec.cpp_name, f"record {rec.semantic_id} cpp_name")
    struct_name = f"{cpp_base}Layout"

    min_sz = int(rec.min_readable_size)
    align_sz = int(rec.alignment)
    if min_sz <= 0 or align_sz <= 0:
        raise CodegenError(f"Invalid non-positive size/alignment on '{rec.semantic_id}'")

    lines: List[str] = [f"struct {struct_name} {{"]
    lines.append(f"    static constexpr std::size_t kMinReadableSize   = {min_sz}u;")
    if rec.known_exact_size is not None:
        exact_sz = int(rec.known_exact_size)
        lines.append(f"    static constexpr std::size_t kKnownExactSize    = {exact_sz}u;")
        lines.append("    static constexpr bool        kHasKnownExactSize = true;")
    else:
        lines.append("    static constexpr bool        kHasKnownExactSize = false;")
    lines.append(f"    static constexpr std::size_t kAlignment         = {align_sz}u;")

    sorted_fields = sorted(rec.fields, key=lambda f: (f.offset, f.semantic_id, f.name))
    for fld in sorted_fields:
        _assert_safe_ident(fld.name, f"{rec.semantic_id} field name")
        p_name = _assert_safe_pascal(fld.pascal_name, f"{rec.semantic_id}.{fld.name} PascalCase")
        if fld.type_name not in CODEGEN_CPP_TYPES:
            raise CodegenError(f"Closed type table rejected field type '{fld.type_name}' on {rec.semantic_id}.{fld.name}")
        cpp_t, exp_w = CODEGEN_CPP_TYPES[fld.type_name]
        if fld.width != exp_w or fld.cpp_type != cpp_t:
            raise CodegenError(f"Type width/cpp_type mismatch on {rec.semantic_id}.{fld.name}")

        if fld.access == "read":
            can_read, can_write = True, False
        elif fld.access == "write_restricted":
            can_read, can_write = True, True
        else:
            raise CodegenError(f"Unsupported access mode '{fld.access}' on {rec.semantic_id}.{fld.name}")

        lines.append("")
        lines.append(f"    static constexpr ::mts::sdk::ByteOffset k{p_name}Offset{{{int(fld.offset)}u}};")
        lines.append(f"    using {p_name}ValueType = {cpp_t};")
        lines.append(f"    static constexpr std::size_t k{p_name}Size = {int(exp_w)}u;")
        lines.append(f"    static constexpr bool k{p_name}CanRead  = {_format_bool(can_read)};")
        lines.append(f"    static constexpr bool k{p_name}CanWrite = {_format_bool(can_write)};")

    lines.append("};")
    lines.append("")

    # Compile-time static_assert invariants (size, alignment, bounds, and pairwise non-overlap)
    lines.append(
        f'static_assert({struct_name}::kMinReadableSize > 0u, "{struct_name} min_readable_size must be positive");'
    )
    lines.append(
        f"static_assert(({struct_name}::kAlignment != 0u) && "
        f"(({struct_name}::kAlignment & ({struct_name}::kAlignment - 1u)) == 0u), "
        f'"{struct_name} alignment must be power of two");'
    )
    if rec.known_exact_size is not None:
        lines.append(
            f"static_assert({struct_name}::kMinReadableSize <= {struct_name}::kKnownExactSize, "
            f'"{struct_name} min_readable_size exceeds known_exact_size");'
        )

    for fld in sorted_fields:
        p_name = fld.pascal_name
        lines.append(
            f"static_assert(sizeof({struct_name}::{p_name}ValueType) == {struct_name}::k{p_name}Size, "
            f'"{struct_name}.{fld.name} width mismatch");'
        )
        lines.append(
            f"static_assert(({struct_name}::k{p_name}Size <= {struct_name}::kMinReadableSize) && "
            f"({struct_name}::k{p_name}Offset.bytes() <= {struct_name}::kMinReadableSize - {struct_name}::k{p_name}Size), "
            f'"{struct_name}.{fld.name} exceeds min_readable_size");'
        )
        if not fld.unaligned:
            lines.append(
                f"static_assert(({struct_name}::k{p_name}Offset.bytes() % {struct_name}::k{p_name}Size) == 0u, "
                f'"{struct_name}.{fld.name} natural alignment violation");'
            )

    for i in range(len(sorted_fields)):
        fi = sorted_fields[i]
        pi = fi.pascal_name
        for j in range(i + 1, len(sorted_fields)):
            fj = sorted_fields[j]
            pj = fj.pascal_name
            if fi.overlap_group is not None and fi.overlap_group == fj.overlap_group:
                continue
            lines.append(
                f"static_assert(({struct_name}::k{pi}Offset.bytes() + {struct_name}::k{pi}Size <= "
                f"{struct_name}::k{pj}Offset.bytes()) || "
                f"({struct_name}::k{pj}Offset.bytes() + {struct_name}::k{pj}Size <= "
                f"{struct_name}::k{pi}Offset.bytes()), "
                f'"{struct_name}.{fi.name} overlaps {struct_name}.{fj.name}");'
            )

    return lines


def render_target_layouts_header(target: validate_abi.TargetSpec) -> bytes:
    target_id = _assert_safe_ident(target.target_id, "target_id")

    lines: List[str] = [
        "// Generated by mt/tools/generate_sdk.py from mt/abi manifests. DO NOT EDIT.",
        "#pragma once",
        "#include <cstddef>",
        "#include <cstdint>",
        '#include "mts_sdk/units.h"',
        "",
        f"namespace mts::sdk::gen::{target_id} {{",
        "",
        f'inline constexpr const char kTargetId[] = "{target_id}";',
    ]

    fmt = target.binary_identity.get("format")
    if fmt == "pe64":
        tds_s = target.binary_identity.get("time_date_stamp")
        soi_s = target.binary_identity.get("size_of_image")
        if not isinstance(tds_s, str) or not validate_abi.HEX32_RE.fullmatch(tds_s):
            raise CodegenError(f"Invalid PE64 time_date_stamp on {target_id}")
        if not isinstance(soi_s, str) or not validate_abi.HEX32_RE.fullmatch(soi_s):
            raise CodegenError(f"Invalid PE64 size_of_image on {target_id}")
        tds_val = int(tds_s, 16)
        soi_val = int(soi_s, 16)
        lines.append(f"inline constexpr std::uint32_t kPeTimeDateStamp = 0x{tds_val:08x}u;")
        lines.append(f"inline constexpr std::uint32_t kPeSizeOfImage   = 0x{soi_val:08x}u;")
    elif fmt == "macho_arm64":
        uuid_s = target.binary_identity.get("lc_uuid")
        if not isinstance(uuid_s, str) or not validate_abi.MACHO_UUID_RE.fullmatch(uuid_s):
            raise CodegenError(f"Invalid Mach-O lc_uuid on {target_id}")
        lines.append(f'inline constexpr const char kMachOUuid[] = "{uuid_s.upper()}";')
    else:
        raise CodegenError(f"Unsupported binary_identity.format '{fmt}' on {target_id}")

    verified_records = [
        target.records[sem_id]
        for sem_id in sorted(target.records.keys())
        if target.records[sem_id].status == "verified"
    ]
    for rec in verified_records:
        lines.append("")
        lines.extend(render_record_cpp(rec))

    lines.append("")
    lines.append(f"}} // namespace mts::sdk::gen::{target_id}")
    text = "\n".join(lines) + "\n"
    raw = text.encode("utf-8")
    if b"\r" in raw:
        raise CodegenError(f"Generated header for {target_id} unexpectedly contains CR byte")
    return raw


def build_generated_file_map(db: validate_abi.AbiDatabase) -> Dict[str, bytes]:
    file_map: Dict[str, bytes] = {}
    for target_id in sorted(db.targets.keys()):
        target = db.targets[target_id]
        rel_path = f"{target_id}/layouts.g.h"
        file_map[rel_path] = render_target_layouts_header(target)
    return file_map


def _validate_manifest_rel_path(rel: Any, out_root: Optional[Path] = None) -> Optional[str]:
    if not isinstance(rel, str) or not rel:
        return "manifest file key must be a non-empty relative path string"
    if rel == MANIFEST_FILENAME:
        return f"manifest file key must not reference '{MANIFEST_FILENAME}' itself"
    if rel.startswith("/") or "\\" in rel or ":" in rel or "\x00" in rel:
        return f"manifest path '{rel}' must be a clean POSIX relative path without drive/backslash characters"
    parts = rel.split("/")
    for seg in parts:
        if seg in ("", ".", "..") or seg == MANIFEST_FILENAME:
            return f"manifest path '{rel}' contains forbidden path segment '{seg}'"

    if out_root is not None:
        cur = out_root
        for seg in parts:
            cur = cur / seg
            if cur.is_symlink():
                return f"manifest path '{rel}' traverses or points to a symlink"
        cand_abs = Path(os.path.abspath(os.fspath(out_root / Path(*parts))))
        if not _is_subpath_or_equal(cand_abs, out_root) or _paths_equal(cand_abs, out_root):
            return f"manifest path '{rel}' escapes output directory"
        if cand_abs.exists():
            cand_res = cand_abs.resolve()
            if not _is_subpath_or_equal(cand_res, out_root) or _paths_equal(cand_res, out_root):
                return f"manifest path '{rel}' resolves outside output directory"

    return None


def render_manifest_bytes(file_map: Dict[str, bytes]) -> bytes:
    files_hashes: Dict[str, str] = {}
    for rel in sorted(file_map.keys()):
        err = _validate_manifest_rel_path(rel)
        if err is not None:
            raise CodegenError(f"Invalid generated file relative path '{rel}': {err}")
        files_hashes[rel] = hashlib.sha256(file_map[rel]).hexdigest()

    manifest_doc = {
        "files": files_hashes,
        "generator": MANIFEST_GENERATOR_ID,
        "schema_version": MANIFEST_SCHEMA_VERSION,
    }
    text = json.dumps(manifest_doc, indent=2, sort_keys=True) + "\n"
    raw = text.encode("utf-8")
    if b"\r" in raw:
        raise CodegenError("Generated ownership manifest unexpectedly contains CR byte")
    return raw


def _ancestor_rel_dirs(rel_paths: Sequence[str]) -> Set[str]:
    dirs: Set[str] = set()
    for rel in rel_paths:
        parts = rel.split("/")
        for idx in range(1, len(parts)):
            dirs.add("/".join(parts[:idx]))
    return dirs


def _scan_dir_no_follow(out_root: Path) -> Tuple[Dict[str, bytes], List[str], List[str]]:
    """
    Scan out_root without following symlinks.
    Returns (regular_files_by_rel_posix, subdirs_rel_posix, symlinks_or_special_rel_posix).
    """
    regular_files: Dict[str, bytes] = {}
    subdirs: List[str] = []
    special_entries: List[str] = []

    for dirpath, dirnames, filenames in os.walk(out_root, topdown=True, followlinks=False):
        cur_dir = Path(dirpath)
        dirnames.sort()
        filenames.sort()
        kept_dirs: List[str] = []
        for dname in dirnames:
            dp = cur_dir / dname
            rel_d = dp.relative_to(out_root).as_posix()
            if dp.is_symlink():
                special_entries.append(rel_d)
            else:
                subdirs.append(rel_d)
                kept_dirs.append(dname)
        dirnames[:] = kept_dirs

        for fname in filenames:
            fp = cur_dir / fname
            rel_f = fp.relative_to(out_root).as_posix()
            if fp.is_symlink() or not fp.is_file():
                special_entries.append(rel_f)
            else:
                regular_files[rel_f] = fp.read_bytes()

    return regular_files, subdirs, special_entries


def _parse_existing_manifest(raw: bytes, out_root: Path) -> Tuple[Optional[Dict[str, str]], List[str]]:
    errors: List[str] = []
    if raw.startswith(b"\xef\xbb\xbf"):
        return None, ["UTF-8 BOM is forbidden"]
    if b"\r" in raw:
        return None, ["CR (0x0D) line ending detected; strict LF is required"]
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        return None, [f"invalid UTF-8 at byte {exc.start}"]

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
        return None, [f"malformed JSON at line {exc.lineno}:{exc.colno} ({exc.msg})"]

    if dup_keys:
        return None, [f"duplicate JSON object key(s): {', '.join(sorted(set(dup_keys)))}"]

    if not isinstance(doc, dict):
        return None, ["root must be a JSON object"]

    expected_keys = {"files", "generator", "schema_version"}
    if set(doc.keys()) != expected_keys:
        missing = sorted(expected_keys - set(doc.keys()))
        extra = sorted(set(doc.keys()) - expected_keys)
        if missing:
            errors.append(f"missing required key(s): {', '.join(missing)}")
        if extra:
            errors.append(f"unexpected key(s): {', '.join(extra)}")
        return None, errors

    sv = doc.get("schema_version")
    if not validate_abi.is_strict_int(sv) or sv != MANIFEST_SCHEMA_VERSION:
        errors.append(f"schema_version must be integer {MANIFEST_SCHEMA_VERSION}")
    if doc.get("generator") != MANIFEST_GENERATOR_ID:
        errors.append(f"generator must equal '{MANIFEST_GENERATOR_ID}'")

    raw_files = doc.get("files")
    if not isinstance(raw_files, dict):
        errors.append("'files' must be a JSON object mapping relative paths to sha256 digests")
        return None, errors

    parsed_files: Dict[str, str] = {}
    for rel_k, sha_v in raw_files.items():
        path_err = _validate_manifest_rel_path(rel_k, out_root)
        if path_err is not None:
            errors.append(path_err)
            continue
        if not isinstance(sha_v, str) or not SHA256_HEX_RE.fullmatch(sha_v):
            errors.append(f"manifest entry '{rel_k}' must have a lowercase 64-hex sha256 digest")
            continue
        parsed_files[rel_k] = sha_v

    if errors:
        return None, errors
    return parsed_files, []


def _find_multi_hardlink_files(out_root: Path, rel_paths: Sequence[str]) -> List[Tuple[str, int]]:
    """
    Inspect os.lstat(file_path) on every existing file under out_root and return
    (rel_posix, st_nlink) for any file with st_nlink > 1.
    """
    hardlinked: List[Tuple[str, int]] = []
    for rel in sorted(rel_paths):
        fp = out_root / Path(rel)
        try:
            st = os.lstat(fp)
        except OSError as exc:
            raise CodegenError(
                f"Unable to stat existing file in output directory '{rel}' ({exc.__class__.__name__})"
            ) from exc
        if st.st_nlink > 1:
            hardlinked.append((rel, int(st.st_nlink)))
    return hardlinked


def _atomic_write_bytes(dest: Path, payload: bytes) -> None:
    """
    Atomically write payload to dest via a unique same-directory temporary file
    followed by os.replace(tmp_path, dest), never mutating an existing inode in-place.
    """
    try:
        dest.parent.mkdir(parents=True, exist_ok=True)
        tmp_f = tempfile.NamedTemporaryFile(
            mode="wb",
            dir=dest.parent,
            prefix=".tmp_mts_sdk_",
            suffix=".tmp",
            delete=False,
        )
    except OSError as exc:
        raise CodegenError(
            f"Unable to create temporary file in output directory for '{dest.name}' ({exc.__class__.__name__})"
        ) from exc

    tmp_path = Path(tmp_f.name)
    try:
        try:
            tmp_f.write(payload)
            tmp_f.flush()
            os.fsync(tmp_f.fileno())
        finally:
            tmp_f.close()
        os.replace(tmp_path, dest)
    except BaseException as exc:
        try:
            tmp_path.unlink()
        except OSError:
            pass
        if isinstance(exc, OSError):
            raise CodegenError(
                f"Atomic replace failed for '{dest.name}' ({exc.__class__.__name__})"
            ) from exc
        raise


def write_tree_to_dir(
    file_map: Dict[str, bytes],
    out_dir: Path,
    clean_stale: bool = True,
    *,
    abi_dir: Optional[Path] = None,
    src_dir: Optional[Path] = None,
) -> Tuple[int, int]:
    """
    Atomically validate output directory safety and file ownership before mutating disk,
    then prune owned unmodified stale files/subdirs and write generated headers + manifest.
    """
    out_root = validate_output_dir(out_dir, abi_dir=abi_dir, src_dir=src_dir)
    manifest_bytes = render_manifest_bytes(file_map)

    prev_files: Dict[str, str] = {}
    if out_root.exists():
        existing_files, existing_subdirs, special_entries = _scan_dir_no_follow(out_root)
        is_empty = not existing_files and not existing_subdirs and not special_entries
        if not is_empty:
            conflicts: List[str] = []
            for sp in special_entries:
                conflicts.append(f"forbidden symlink or special entry in output directory: {sp}")

            for rel_hl, nlink in _find_multi_hardlink_files(out_root, list(existing_files.keys())):
                conflicts.append(
                    f"file in output directory has multiple hard links (nlink={nlink}): {rel_hl}"
                )

            if MANIFEST_FILENAME not in existing_files:
                conflicts.append(
                    f"non-empty output directory is missing ownership manifest '{MANIFEST_FILENAME}'"
                )
                for ef in sorted(existing_files.keys()):
                    conflicts.append(f"unknown/unowned existing file: {ef}")
                if not existing_files:
                    for ed in sorted(existing_subdirs):
                        conflicts.append(f"unknown/unowned existing directory: {ed}/")
            else:
                parsed_prev, manifest_errs = _parse_existing_manifest(
                    existing_files[MANIFEST_FILENAME],
                    out_root,
                )
                if manifest_errs or parsed_prev is None:
                    for me in manifest_errs:
                        conflicts.append(f"invalid ownership manifest '{MANIFEST_FILENAME}': {me}")
                else:
                    prev_files = parsed_prev
                    prev_owned_dirs = _ancestor_rel_dirs(list(prev_files.keys()))

                    for rel in sorted(existing_files.keys()):
                        if rel == MANIFEST_FILENAME:
                            continue
                        if rel not in prev_files:
                            conflicts.append(f"unknown/unowned file in output directory: {rel}")
                            continue
                        disk_sha = hashlib.sha256(existing_files[rel]).hexdigest()
                        rec_sha = prev_files[rel]
                        if disk_sha != rec_sha:
                            conflicts.append(
                                f"hand-modified generated file in output directory: {rel} "
                                f"(manifest sha256={rec_sha[:16]}..., disk sha256={disk_sha[:16]}...)"
                            )

                    for ed in sorted(existing_subdirs):
                        if ed not in prev_owned_dirs:
                            conflicts.append(f"unknown/unowned directory in output directory: {ed}/")

            if conflicts:
                detail = "\n".join(f"  - {c}" for c in conflicts)
                raise CodegenError(
                    f"Refusing to modify '{_format_diag_out_dir(out_root)}' due to "
                    f"{len(conflicts)} ownership conflict(s):\n{detail}"
                )

    # Pre-flight validation passed with 0 conflicts: safe to mutate out_root.
    out_root.mkdir(parents=True, exist_ok=True)

    removed_count = 0
    if clean_stale and prev_files:
        expected_rel_paths = set(file_map.keys())
        stale_rels = sorted(set(prev_files.keys()) - expected_rel_paths)
        for rel in stale_rels:
            stale_p = out_root / Path(rel)
            if stale_p.is_file() and not stale_p.is_symlink():
                stale_p.unlink()
                removed_count += 1

        prev_owned_dirs = _ancestor_rel_dirs(list(prev_files.keys()))
        new_owned_dirs = _ancestor_rel_dirs(list(expected_rel_paths))
        stale_owned_dirs = sorted(
            prev_owned_dirs - new_owned_dirs,
            key=lambda d: len(d.split("/")),
            reverse=True,
        )
        for rel_d in stale_owned_dirs:
            dp = out_root / Path(rel_d)
            if dp.is_dir() and not dp.is_symlink() and not any(dp.iterdir()):
                dp.rmdir()

    written_count = 0
    for rel in sorted(file_map.keys()):
        dest = out_root / Path(rel)
        dest.parent.mkdir(parents=True, exist_ok=True)
        payload = file_map[rel]
        if not dest.is_file() or dest.read_bytes() != payload:
            _atomic_write_bytes(dest, payload)
            written_count += 1

    manifest_dest = out_root / MANIFEST_FILENAME
    if not manifest_dest.is_file() or manifest_dest.read_bytes() != manifest_bytes:
        _atomic_write_bytes(manifest_dest, manifest_bytes)

    return written_count, removed_count


def _collect_dir_snapshot(root_dir: Path) -> Tuple[Dict[str, bytes], List[str]]:
    if not root_dir.exists():
        return {}, []
    root = root_dir.resolve()
    reg_files, subdirs, _ = _scan_dir_no_follow(root)
    empty_dirs: List[str] = []
    for rel_d in sorted(subdirs):
        d = root / Path(rel_d)
        if d.is_dir() and not d.is_symlink() and not any(d.iterdir()):
            empty_dirs.append(rel_d)
    return reg_files, empty_dirs


def check_generated_tree(
    db: validate_abi.AbiDatabase,
    out_dir: Path,
    *,
    abi_dir: Optional[Path] = None,
    src_dir: Optional[Path] = None,
) -> List[str]:
    """
    Perform a 100% read-only byte-for-byte tree comparison of generated SDK headers
    and .mts_generated_manifest.json against out_dir without mutating disk.
    """
    out_root = validate_output_dir(out_dir, abi_dir=abi_dir, src_dir=src_dir)
    file_map = build_generated_file_map(db)
    manifest_bytes = render_manifest_bytes(file_map)

    exp_files: Dict[str, bytes] = dict(file_map)
    exp_files[MANIFEST_FILENAME] = manifest_bytes

    if not out_root.exists() or not out_root.is_dir():
        return [
            f"Output directory does not exist: {_format_diag_out_dir(out_root)} "
            "(run generate_sdk.py --write)"
        ]

    got_files, all_subdirs, special_entries = _scan_dir_no_follow(out_root)
    diffs: List[str] = []

    for sp in special_entries:
        diffs.append(f"forbidden symlink or non-regular entry in generated dir: {sp}")

    for rel_hl, nlink in _find_multi_hardlink_files(out_root, list(got_files.keys())):
        diffs.append(f"file in output directory has multiple hard links (nlink={nlink}): {rel_hl}")

    got_empty_dirs: List[str] = []
    for rel_d in sorted(all_subdirs):
        dp = out_root / Path(rel_d)
        if dp.is_dir() and not dp.is_symlink() and not any(dp.iterdir()):
            got_empty_dirs.append(rel_d)

    exp_keys = set(exp_files.keys())
    got_keys = set(got_files.keys())

    for missing in sorted(exp_keys - got_keys):
        diffs.append(f"missing generated file: {missing}")
    for extra in sorted(got_keys - exp_keys):
        diffs.append(f"stale/unexpected file in generated dir: {extra}")
    for empty_d in got_empty_dirs:
        diffs.append(f"stale empty directory in generated dir: {empty_d}/")
    for common in sorted(exp_keys & got_keys):
        if exp_files[common] != got_files[common]:
            exp_sha = hashlib.sha256(exp_files[common]).hexdigest()[:16]
            got_sha = hashlib.sha256(got_files[common]).hexdigest()[:16]
            diffs.append(
                f"modified/out-of-date generated file: {common} (expected sha256={exp_sha}..., got {got_sha}...)"
            )

    return diffs


def generate_sdk(
    *,
    abi_dir: Path,
    src_dir: Optional[Path],
    out_dir: Path,
    write_mode: bool,
    quiet: bool = False,
) -> int:
    try:
        validate_output_dir(out_dir, abi_dir=abi_dir, src_dir=src_dir)
    except CodegenError as exc:
        if not quiet:
            print(f"[FAIL] {exc}", file=sys.stderr)
        return 1

    try:
        db = validate_abi.load_and_validate_abi(abi_dir, src_dir)
    except validate_abi.AbiValidationError as exc:
        if not quiet:
            for err in exc.errors:
                print(f"[FAIL] {err}", file=sys.stderr)
            print(
                f"[FAIL] Refusing SDK codegen: ABI validation failed ({len(exc.errors)} error(s)).",
                file=sys.stderr,
            )
        return 1

    try:
        if write_mode:
            file_map = build_generated_file_map(db)
            written, removed = write_tree_to_dir(
                file_map,
                out_dir,
                clean_stale=True,
                abi_dir=abi_dir,
                src_dir=src_dir,
            )
            if not quiet:
                print(
                    f"[PASS] Generated {len(file_map)} header(s) ({written} updated, {removed} stale removed)."
                )
            return 0

        diffs = check_generated_tree(db, out_dir, abi_dir=abi_dir, src_dir=src_dir)
        if diffs:
            if not quiet:
                for d in diffs:
                    print(f"[FAIL] {d}", file=sys.stderr)
                print(
                    f"[FAIL] Generated SDK drift detected ({len(diffs)} issue(s)). "
                    "Re-run: python mt/tools/generate_sdk.py --write",
                    file=sys.stderr,
                )
            return 1

        if not quiet:
            print(f"[PASS] Generated SDK headers match mt/abi manifests byte-for-byte ({len(db.targets)} target(s)).")
        return 0
    except CodegenError as exc:
        if not quiet:
            print(f"[FAIL] {exc}", file=sys.stderr)
        return 1


def run_selftest() -> int:
    passed = 0

    with tempfile.TemporaryDirectory(prefix="mts_sdk_gen_selftest_") as tmp:
        troot = Path(tmp)
        abi_a = troot / "abi_a"
        src_a = troot / "src_a"
        docs = validate_abi.build_minimal_fixture_tree(abi_a, src_a)

        # Add a candidate (non-verified) record to confirm codegen omits non-verified layouts
        c_with_cand = copy.deepcopy(docs["win462_containers"])
        c_with_cand["records"].append(
            {
                "semantic_id": "clausewitz.SCandidateUnemitted",
                "cpp_name": "SCandidateUnemitted",
                "status": "candidate",
                "min_readable_size": 16,
                "alignment": 8,
                "fields": [
                    {
                        "name": "val",
                        "semantic_id": "clausewitz.SCandidateUnemitted.val",
                        "offset": 0,
                        "type": "uint64",
                        "access": "read",
                    }
                ],
                "provenance": {
                    "method": "candidate_scan",
                    "verified_against_target": "win64_v462_9281",
                    "summary": "Candidate record must not appear in generated C++ headers.",
                },
                "evidence": [],
                "consumers": [],
                "candidate_consumers": ["opt_s6_render"],
            }
        )
        validate_abi._write_json_lf(abi_a / "win64" / "v462_9281" / "layouts" / "containers.json", c_with_cand)

        out_1 = troot / "out_1"
        out_2 = troot / "out_2"

        # 1. Deterministic twin --write runs + candidate omission + ownership manifest format check
        assert generate_sdk(abi_dir=abi_a, src_dir=src_a, out_dir=out_1, write_mode=True, quiet=True) == 0
        assert generate_sdk(abi_dir=abi_a, src_dir=src_a, out_dir=out_2, write_mode=True, quiet=True) == 0
        snap_1, _ = _collect_dir_snapshot(out_1)
        snap_2, _ = _collect_dir_snapshot(out_2)
        assert snap_1 == snap_2 and len(snap_1) == 4  # 3 target headers + .mts_generated_manifest.json
        assert MANIFEST_FILENAME in snap_1
        manifest_raw = snap_1[MANIFEST_FILENAME]
        assert not manifest_raw.startswith(b"\xef\xbb\xbf") and b"\r" not in manifest_raw
        manifest_doc = json.loads(manifest_raw.decode("utf-8"))
        assert manifest_doc["schema_version"] == 1
        assert manifest_doc["generator"] == "mt/tools/generate_sdk.py"
        assert sorted(manifest_doc["files"].keys()) == [
            "macos_arm64_v462_9281/layouts.g.h",
            "win64_v314_b9c5/layouts.g.h",
            "win64_v462_9281/layouts.g.h",
        ]
        for rel_k, sha_v in manifest_doc["files"].items():
            assert sha_v == hashlib.sha256(snap_1[rel_k]).hexdigest()
        v462_text = snap_1["win64_v462_9281/layouts.g.h"].decode("utf-8")
        assert "struct CPdxArrayHeaderLayout {" in v462_text
        assert "SCandidateUnemitted" not in v462_text
        assert "\r" not in v462_text
        passed += 1

        # 2. Field/record reordering determinism test
        abi_shuffled = troot / "abi_shuffled"
        validate_abi.build_minimal_fixture_tree(abi_shuffled, src_a)
        c_shuf = copy.deepcopy(c_with_cand)
        c_shuf["records"] = list(reversed(c_shuf["records"]))
        c_shuf["records"][1]["fields"] = list(reversed(c_shuf["records"][1]["fields"]))
        validate_abi._write_json_lf(abi_shuffled / "win64" / "v462_9281" / "layouts" / "containers.json", c_shuf)
        out_shuf = troot / "out_shuf"
        assert generate_sdk(abi_dir=abi_shuffled, src_dir=src_a, out_dir=out_shuf, write_mode=True, quiet=True) == 0
        snap_shuf, _ = _collect_dir_snapshot(out_shuf)
        assert snap_shuf == snap_1
        passed += 1

        # 3. --check passes on clean tree
        assert generate_sdk(abi_dir=abi_a, src_dir=src_a, out_dir=out_1, write_mode=False, quiet=True) == 0
        passed += 1

        # 4. --check detects content drift, CRLF drift, missing manifest, and extra .txt without mutating disk
        hdr_p = out_1 / "win64_v462_9281" / "layouts.g.h"
        orig_bytes = hdr_p.read_bytes()
        drifted_bytes = orig_bytes.replace(b"kSizeOffset{20u}", b"kSizeOffset{24u}")
        assert drifted_bytes != orig_bytes
        hdr_p.write_bytes(drifted_bytes)
        assert generate_sdk(abi_dir=abi_a, src_dir=src_a, out_dir=out_1, write_mode=False, quiet=True) != 0
        assert hdr_p.read_bytes() == drifted_bytes, "--check must never mutate files on disk!"

        hdr_p.write_bytes(orig_bytes.replace(b"\n", b"\r\n"))
        assert generate_sdk(abi_dir=abi_a, src_dir=src_a, out_dir=out_1, write_mode=False, quiet=True) != 0
        hdr_p.write_bytes(orig_bytes)

        manifest_p = out_1 / MANIFEST_FILENAME
        saved_manifest = manifest_p.read_bytes()
        manifest_p.unlink()
        assert generate_sdk(abi_dir=abi_a, src_dir=src_a, out_dir=out_1, write_mode=False, quiet=True) != 0
        assert not manifest_p.exists(), "--check must not recreate missing manifest!"
        manifest_p.write_bytes(saved_manifest)

        extra_check_txt = out_1 / "notes.txt"
        extra_check_txt.write_bytes(b"keep me untouched\n")
        assert generate_sdk(abi_dir=abi_a, src_dir=src_a, out_dir=out_1, write_mode=False, quiet=True) != 0
        assert extra_check_txt.read_bytes() == b"keep me untouched\n"
        extra_check_txt.unlink()
        assert generate_sdk(abi_dir=abi_a, src_dir=src_a, out_dir=out_1, write_mode=False, quiet=True) == 0
        passed += 1

        # 5. --check detects missing generated header
        v314_hdr = out_1 / "win64_v314_b9c5" / "layouts.g.h"
        v314_saved = v314_hdr.read_bytes()
        v314_hdr.unlink()
        assert generate_sdk(abi_dir=abi_a, src_dir=src_a, out_dir=out_1, write_mode=False, quiet=True) != 0
        v314_hdr.write_bytes(v314_saved)
        passed += 1

        # 6. P1-01 reproduction: unrelated .txt in non-empty temp dir -> --write fails, .txt preserved, 0 .g.h written
        out_unowned = troot / "out_unowned_nonempty"
        out_unowned.mkdir(parents=True, exist_ok=True)
        unowned_txt = out_unowned / "important_notes.txt"
        unowned_payload = b"user file that must never be deleted\n"
        unowned_txt.write_bytes(unowned_payload)
        assert generate_sdk(abi_dir=abi_a, src_dir=src_a, out_dir=out_unowned, write_mode=True, quiet=True) != 0
        snap_unowned, _ = _collect_dir_snapshot(out_unowned)
        assert snap_unowned == {"important_notes.txt": unowned_payload}, (
            "Unowned non-empty dir must retain original file and have zero partial .g.h writes!"
        )
        passed += 1

        # 7. Unrelated .txt added alongside valid generated tree WITH pending ABI update -> --write fails, zero partial writes
        abi_updated = troot / "abi_updated"
        validate_abi.build_minimal_fixture_tree(abi_updated, src_a)
        c_upd = copy.deepcopy(c_with_cand)
        c_upd["records"][0]["fields"][2]["offset"] = 24
        c_upd["records"][0]["min_readable_size"] = 32
        c_upd["records"][0]["known_exact_size"] = 32
        validate_abi._write_json_lf(abi_updated / "win64" / "v462_9281" / "layouts" / "containers.json", c_upd)

        out_extra_conflict = troot / "out_extra_conflict"
        assert generate_sdk(abi_dir=abi_a, src_dir=src_a, out_dir=out_extra_conflict, write_mode=True, quiet=True) == 0
        extra_note = out_extra_conflict / "stray_readme.txt"
        extra_note.write_bytes(b"do not touch\n")
        before_conflict_snap, _ = _collect_dir_snapshot(out_extra_conflict)
        assert (
            generate_sdk(
                abi_dir=abi_updated,
                src_dir=src_a,
                out_dir=out_extra_conflict,
                write_mode=True,
                quiet=True,
            )
            != 0
        )
        after_conflict_snap, _ = _collect_dir_snapshot(out_extra_conflict)
        assert after_conflict_snap == before_conflict_snap, "Conflict must perform zero partial writes or deletes!"
        passed += 1

        # 8. Hand-modified active generated .g.h -> --write fails, hand-modified bytes preserved, zero partial writes
        out_mod_active = troot / "out_mod_active"
        assert generate_sdk(abi_dir=abi_a, src_dir=src_a, out_dir=out_mod_active, write_mode=True, quiet=True) == 0
        mod_active_hdr = out_mod_active / "win64_v462_9281" / "layouts.g.h"
        hand_edit_active = mod_active_hdr.read_bytes() + b"// hand-edited by developer\n"
        mod_active_hdr.write_bytes(hand_edit_active)
        before_mod_active, _ = _collect_dir_snapshot(out_mod_active)
        assert (
            generate_sdk(
                abi_dir=abi_updated,
                src_dir=src_a,
                out_dir=out_mod_active,
                write_mode=True,
                quiet=True,
            )
            != 0
        )
        after_mod_active, _ = _collect_dir_snapshot(out_mod_active)
        assert after_mod_active == before_mod_active
        assert mod_active_hdr.read_bytes() == hand_edit_active
        passed += 1

        # 9. Hand-modified STALE generated .g.h (target removed from ABI) -> --write fails, stale hand-modified file preserved!
        abi_two_targets = troot / "abi_two_targets"
        validate_abi.build_minimal_fixture_tree(abi_two_targets, src_a)
        validate_abi._write_json_lf(abi_two_targets / "win64" / "v462_9281" / "layouts" / "containers.json", c_upd)
        # Remove macos_arm64 target from abi_two_targets so macos_arm64_v462_9281/layouts.g.h becomes stale
        (abi_two_targets / "macos_arm64" / "v462_9281" / "target.json").unlink()
        (abi_two_targets / "macos_arm64" / "v462_9281").rmdir()
        (abi_two_targets / "macos_arm64").rmdir()

        out_mod_stale = troot / "out_mod_stale"
        assert generate_sdk(abi_dir=abi_a, src_dir=src_a, out_dir=out_mod_stale, write_mode=True, quiet=True) == 0
        stale_mac_hdr = out_mod_stale / "macos_arm64_v462_9281" / "layouts.g.h"
        hand_edit_stale = stale_mac_hdr.read_bytes() + b"// local note in stale header\n"
        stale_mac_hdr.write_bytes(hand_edit_stale)
        before_mod_stale, _ = _collect_dir_snapshot(out_mod_stale)
        assert (
            generate_sdk(
                abi_dir=abi_two_targets,
                src_dir=src_a,
                out_dir=out_mod_stale,
                write_mode=True,
                quiet=True,
            )
            != 0
        )
        after_mod_stale, _ = _collect_dir_snapshot(out_mod_stale)
        assert after_mod_stale == before_mod_stale
        assert stale_mac_hdr.read_bytes() == hand_edit_stale
        passed += 1

        # 10. Unmodified stale generated .g.h recorded in .mts_generated_manifest.json -> --write removes ONLY stale file & empty subdir
        out_clean_stale = troot / "out_clean_stale"
        assert generate_sdk(abi_dir=abi_a, src_dir=src_a, out_dir=out_clean_stale, write_mode=True, quiet=True) == 0
        assert (out_clean_stale / "macos_arm64_v462_9281" / "layouts.g.h").is_file()
        assert (
            generate_sdk(
                abi_dir=abi_two_targets,
                src_dir=src_a,
                out_dir=out_clean_stale,
                write_mode=True,
                quiet=True,
            )
            == 0
        )
        assert not (out_clean_stale / "macos_arm64_v462_9281").exists()
        snap_clean_stale, empty_clean_stale = _collect_dir_snapshot(out_clean_stale)
        assert empty_clean_stale == []
        assert sorted(snap_clean_stale.keys()) == [
            MANIFEST_FILENAME,
            "win64_v314_b9c5/layouts.g.h",
            "win64_v462_9281/layouts.g.h",
        ]
        assert (
            generate_sdk(
                abi_dir=abi_two_targets,
                src_dir=src_a,
                out_dir=out_clean_stale,
                write_mode=False,
                quiet=True,
            )
            == 0
        )
        passed += 1

        # 11. Path traversal / malformed .mts_generated_manifest.json rejected without touching disk
        out_bad_manifest = troot / "out_bad_manifest"
        assert generate_sdk(abi_dir=abi_a, src_dir=src_a, out_dir=out_bad_manifest, write_mode=True, quiet=True) == 0
        evil_manifest = {
            "files": {"../outside_victim.txt": "0" * 64},
            "generator": MANIFEST_GENERATOR_ID,
            "schema_version": 1,
        }
        outside_victim = troot / "outside_victim.txt"
        outside_victim.write_bytes(b"must survive\n")
        (out_bad_manifest / MANIFEST_FILENAME).write_bytes(
            (json.dumps(evil_manifest, indent=2, sort_keys=True) + "\n").encode("utf-8")
        )
        before_bad_m, _ = _collect_dir_snapshot(out_bad_manifest)
        assert generate_sdk(abi_dir=abi_a, src_dir=src_a, out_dir=out_bad_manifest, write_mode=True, quiet=True) != 0
        after_bad_m, _ = _collect_dir_snapshot(out_bad_manifest)
        assert after_bad_m == before_bad_m
        assert outside_victim.read_bytes() == b"must survive\n"
        passed += 1

        # 12. Wrong --out-dir pointing to repo root / mt/sdk / mt/sdk/include / mt/src / existing file / abi_dir / src_dir -> rejected pre-flight!
        file_as_outdir = troot / "regular_file.txt"
        file_as_outdir.write_bytes(b"not a directory\n")
        sdk_include_dir = MT_ROOT / "sdk" / "include"
        before_sdk_inc, _ = _collect_dir_snapshot(sdk_include_dir)
        unsafe_out_dirs = [
            Path(REPO_ROOT.anchor),
            REPO_ROOT,
            REPO_ROOT.parent,
            REPO_ROOT / ".github",
            MT_ROOT,
            MT_ROOT / "sdk",
            sdk_include_dir,
            MT_ROOT / "src",
            MT_ROOT / "test",
            MT_ROOT / "tools",
            MT_ROOT / "abi",
            DEFAULT_OUT_DIR / "win64_v462_9281",
            abi_a,
            src_a,
            file_as_outdir,
            Path(tempfile.gettempdir()),
        ]
        for unsafe_dir in unsafe_out_dirs:
            rc_w = generate_sdk(abi_dir=abi_a, src_dir=src_a, out_dir=unsafe_dir, write_mode=True, quiet=True)
            assert rc_w != 0, f"Unsafe --out-dir unexpectedly allowed in --write: {unsafe_dir}"
            rc_c = generate_sdk(abi_dir=abi_a, src_dir=src_a, out_dir=unsafe_dir, write_mode=False, quiet=True)
            assert rc_c != 0, f"Unsafe --out-dir unexpectedly allowed in --check: {unsafe_dir}"
        after_sdk_inc, _ = _collect_dir_snapshot(sdk_include_dir)
        assert after_sdk_inc == before_sdk_inc
        assert file_as_outdir.read_bytes() == b"not a directory\n"
        passed += 1

        # 13. C++ injection attempts rejected fail-closed with zero output files written
        injection_cases = [
            ("target_id_inj", lambda d: d["win462_target"].update({"target_id": "win64_v462_9281 {} namespace evil"})),
            ("cpp_name_inj", lambda d: d["win462_containers"]["records"][0].update({"cpp_name": "Bad; system(0);"})),
            (
                "field_name_inj",
                lambda d: d["win462_containers"]["records"][0]["fields"][0].update({"name": "data}; int x{"}),
            ),
            (
                "field_type_inj",
                lambda d: d["win462_containers"]["records"][0]["fields"][0].update({"type": "decltype(system(0))"}),
            ),
        ]
        for case_name, mut_fn in injection_cases:
            abi_bad = troot / f"abi_{case_name}"
            out_bad = troot / f"out_{case_name}"
            bad_docs = validate_abi.build_minimal_fixture_tree(abi_bad, src_a)
            mut_fn(bad_docs)
            validate_abi._write_json_lf(abi_bad / "win64" / "v462_9281" / "target.json", bad_docs["win462_target"])
            validate_abi._write_json_lf(
                abi_bad / "win64" / "v462_9281" / "layouts" / "containers.json", bad_docs["win462_containers"]
            )
            rc = generate_sdk(abi_dir=abi_bad, src_dir=src_a, out_dir=out_bad, write_mode=True, quiet=True)
            assert rc != 0, f"Injection case {case_name} unexpectedly succeeded!"
            assert not out_bad.exists() or not any(out_bad.rglob("*")), f"Injection case {case_name} wrote output files!"
            passed += 1

        # 14. P2-01 reviewer hardlink repro (active .g.h, .mts_generated_manifest.json, and stale .g.h)
        # 14a. External hardlink to active generated header win64_v462_9281/layouts.g.h
        out_hl_active = troot / "out_hl_active"
        assert generate_sdk(abi_dir=abi_a, src_dir=src_a, out_dir=out_hl_active, write_mode=True, quiet=True) == 0
        active_hdr_p = out_hl_active / "win64_v462_9281" / "layouts.g.h"
        orig_active_bytes = active_hdr_p.read_bytes()
        before_hl_active, _ = _collect_dir_snapshot(out_hl_active)
        ext_bak = troot / "external_bak.g.h"
        os.link(active_hdr_p, ext_bak)
        assert os.lstat(active_hdr_p).st_nlink == 2

        # --check must also flag st_nlink > 1
        assert generate_sdk(abi_dir=abi_a, src_dir=src_a, out_dir=out_hl_active, write_mode=False, quiet=True) != 0
        db_a = validate_abi.load_and_validate_abi(abi_a, src_a)
        hl_diffs = check_generated_tree(db_a, out_hl_active, abi_dir=abi_a, src_dir=src_a)
        assert any(
            "file in output directory has multiple hard links (nlink=2): win64_v462_9281/layouts.g.h" in d
            for d in hl_diffs
        ), f"Expected hardlink diff diagnostic, got: {hl_diffs}"

        # --write with updated ABI (offset 20 -> 24, min_readable_size 32, known_exact_size 32) must abort fail-closed
        assert (
            generate_sdk(
                abi_dir=abi_updated,
                src_dir=src_a,
                out_dir=out_hl_active,
                write_mode=True,
                quiet=True,
            )
            != 0
        )
        assert ext_bak.read_bytes() == orig_active_bytes, "External hardlink backup must be 100% untouched!"
        after_hl_active, _ = _collect_dir_snapshot(out_hl_active)
        assert after_hl_active == before_hl_active, "Hardlink pre-flight abort must perform zero partial writes!"
        ext_bak.unlink()
        assert generate_sdk(abi_dir=abi_a, src_dir=src_a, out_dir=out_hl_active, write_mode=False, quiet=True) == 0
        assert (
            generate_sdk(
                abi_dir=abi_updated,
                src_dir=src_a,
                out_dir=out_hl_active,
                write_mode=True,
                quiet=True,
            )
            == 0
        )
        assert b"kSizeOffset{24u}" in active_hdr_p.read_bytes()
        passed += 1

        # 14b. External hardlink to .mts_generated_manifest.json
        out_hl_manifest = troot / "out_hl_manifest"
        assert generate_sdk(abi_dir=abi_a, src_dir=src_a, out_dir=out_hl_manifest, write_mode=True, quiet=True) == 0
        manifest_hl_p = out_hl_manifest / MANIFEST_FILENAME
        orig_manifest_bytes = manifest_hl_p.read_bytes()
        before_hl_manifest, _ = _collect_dir_snapshot(out_hl_manifest)
        ext_manifest_bak = troot / "external_manifest_bak.json"
        os.link(manifest_hl_p, ext_manifest_bak)
        assert generate_sdk(abi_dir=abi_a, src_dir=src_a, out_dir=out_hl_manifest, write_mode=False, quiet=True) != 0
        assert (
            generate_sdk(
                abi_dir=abi_updated,
                src_dir=src_a,
                out_dir=out_hl_manifest,
                write_mode=True,
                quiet=True,
            )
            != 0
        )
        assert ext_manifest_bak.read_bytes() == orig_manifest_bytes
        after_hl_manifest, _ = _collect_dir_snapshot(out_hl_manifest)
        assert after_hl_manifest == before_hl_manifest
        ext_manifest_bak.unlink()
        passed += 1

        # 14c. External hardlink to a stale .g.h header (zero writes AND zero unlinks on abort)
        out_hl_stale = troot / "out_hl_stale"
        assert generate_sdk(abi_dir=abi_a, src_dir=src_a, out_dir=out_hl_stale, write_mode=True, quiet=True) == 0
        stale_hl_p = out_hl_stale / "macos_arm64_v462_9281" / "layouts.g.h"
        orig_stale_bytes = stale_hl_p.read_bytes()
        before_hl_stale, _ = _collect_dir_snapshot(out_hl_stale)
        ext_stale_bak = troot / "external_stale_bak.g.h"
        os.link(stale_hl_p, ext_stale_bak)
        assert generate_sdk(abi_dir=abi_a, src_dir=src_a, out_dir=out_hl_stale, write_mode=False, quiet=True) != 0
        assert (
            generate_sdk(
                abi_dir=abi_two_targets,
                src_dir=src_a,
                out_dir=out_hl_stale,
                write_mode=True,
                quiet=True,
            )
            != 0
        )
        assert stale_hl_p.is_file(), "Hardlinked stale .g.h must NOT be unlinked when pre-flight check aborts!"
        assert ext_stale_bak.read_bytes() == orig_stale_bytes
        after_hl_stale, _ = _collect_dir_snapshot(out_hl_stale)
        assert after_hl_stale == before_hl_stale
        ext_stale_bak.unlink()
        passed += 1

        # 15. Direct _atomic_write_bytes inode-isolation test (breaks hardlink sharing via os.replace)
        atom_dir = troot / "atomic_inode_isolation"
        atom_dir.mkdir(parents=True, exist_ok=True)
        file_a = atom_dir / "a.g.h"
        file_b = atom_dir / "b.g.h"
        file_a.write_bytes(b"old\n")
        os.link(file_a, file_b)
        assert os.lstat(file_a).st_nlink == 2
        _atomic_write_bytes(file_a, b"new\n")
        assert file_b.read_bytes() == b"old\n", "_atomic_write_bytes must never mutate old hardlinked inode in-place!"
        assert file_a.read_bytes() == b"new\n"
        assert os.lstat(file_a).st_nlink == 1
        assert os.lstat(file_b).st_nlink == 1
        assert sorted(p.name for p in atom_dir.iterdir()) == ["a.g.h", "b.g.h"]
        passed += 1

    print(f"[PASS] generate_sdk.py --selftest passed ({passed} test cases)")
    return 0


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Deterministic C++20 SDK header generator and drift checker for TrueMultiThreadingStellaris."
    )
    mode_group = parser.add_mutually_exclusive_group()
    mode_group.add_argument(
        "--check",
        action="store_true",
        help="Verify generated headers and ownership manifest match ABI manifests byte-for-byte (default).",
    )
    mode_group.add_argument(
        "--write",
        action="store_true",
        help="Safely write generated headers and prune owned unmodified stale files under --out-dir.",
    )
    mode_group.add_argument(
        "--selftest",
        action="store_true",
        help="Run hermetic determinism, ownership, drift, stale-file, path-guard, and injection self-tests.",
    )
    parser.add_argument(
        "--abi-dir",
        type=Path,
        default=DEFAULT_ABI_DIR,
        help="Path to mt/abi directory.",
    )
    parser.add_argument(
        "--src-dir",
        type=Path,
        default=DEFAULT_SRC_DIR,
        help="Path to mt/src directory for consumer module reconciliation checks.",
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=DEFAULT_OUT_DIR,
        help="Path to output directory (defaults to mt/sdk/generated).",
    )
    args = parser.parse_args(argv)

    if args.selftest:
        return run_selftest()

    return generate_sdk(
        abi_dir=args.abi_dir.resolve(),
        src_dir=args.src_dir.resolve(),
        out_dir=args.out_dir,
        write_mode=bool(args.write),
    )


if __name__ == "__main__":
    sys.exit(main())
