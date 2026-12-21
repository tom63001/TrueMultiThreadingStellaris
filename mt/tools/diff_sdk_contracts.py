#!/usr/bin/env python3
"""
Two-tree ABI and SDK contract diff analyzer for TrueMultiThreadingStellaris (Phase 5B-1).

Compares a base repository checkout (--base-root) against a candidate checkout (--candidate-root)
across the union of ABI targets and emits deterministic, machine- and human-readable reports
(`abi_diff.json` and `delta.md`) into `--out-dir`.

Covers:
  1. Target union enumeration (`present_in_both`, `first_time_evidence`, `target_removed`)
  2. Target identity & path consistency (`target.json`, arch/platform/binary_identity/anchors)
  3. Layout diffs (`B->B`, `B->C`, `C->C`, preserving raw `diff_abi` findings, all 7 categories,
     blocking/blocks_codegen flags, active & candidate consumers, return codes, and evidence pointers)
  4. Common contracts (`mt/abi/common/*.json`) & ABI schema (`mt/abi/schema/abi_schema.json`)
     semantic comparison (ignoring pure JSON whitespace/key-order formatting)
  5. Generated SDK headers (`mt/sdk/generated/<target_id>/*.g.h` + `.mts_generated_manifest.json`)
     diff & read-only byte-for-byte drift verification against candidate `mt/abi`
  6. Evidence & review receipts (`mt/sdk/evidence/<target_id>/*.json` and `*.md`), including
     offline SHA-256 verification against actual target, review note, and interface header files
  7. SDK interface headers (`mt/sdk/include/mts_sdk/<target_id>/*.h`, shared SDK headers) and
     consumer declarations / `mt/src` wiring (including candidate/unverified/conflict layout gating)

Exit codes:
  0: Valid input and zero blocking contract regressions.
  1: Blocking ABI/contract regression, identity drift, tampered/revoked evidence,
     unexplained breaking change, or wired unverified/candidate/conflict layout detected.
  2: Invalid input, missing required ABI root/schema/manifest, or structural JSON/ABI parse failure.

Pure Python 3 standard library only (zero external packages, zero wall-clock timestamps,
zero machine-local filesystem paths in output reports).
"""
from __future__ import annotations

import argparse
import bisect
import collections
import difflib
import hashlib
import json
import os
from pathlib import Path
import re
import sys
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

TOOLS_DIR = Path(__file__).resolve().parent
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

import diff_abi  # noqa: E402
import generate_sdk  # noqa: E402
import sdk_interface_headers  # noqa: E402
import validate_abi  # noqa: E402
import verify_sdk_interfaces  # noqa: E402

SCHEMA_VERSION = 1
TOOL_ID = "mt/tools/diff_sdk_contracts.py"
ALL_LAYOUT_CATEGORIES: Tuple[str, ...] = diff_abi.ALL_CATEGORIES

SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
BINARY_DIGEST_IN_MD_RE = re.compile(r"\b[0-9a-f]{64}\b")
INTERFACE_INCLUDE_RE = re.compile(
    r"(?:^|/)mts_sdk/(?P<tid>(?:win64|macos)_[A-Za-z0-9_]+)/(?P<mod>[A-Za-z_][A-Za-z0-9_]*)\.h$"
)
EVIDENCE_REQUIRED_KEYS: Set[str] = {
    "schema",
    "target_id",
    "module",
    "status",
    "target_sha256",
    "review_sha256",
    "header_sha256",
    "facts_sha256",
}
TARGET_REQUIRED_TOP_TYPES: Dict[str, str] = {
    "schema_version": "int",
    "target_id": "str",
    "platform": "str",
    "arch": "str",
    "display_version": "str",
    "build_tag": "str",
    "binary_identity": "dict",
}
SCANNED_INTERFACE_SRC_SUFFIXES: Set[str] = {".cpp", ".h", ".hpp", ".inc"}
MAX_DIFF_PREVIEW_LINES = 60


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _normalize_newlines(text: str) -> str:
    return text.replace("\r\n", "\n").replace("\r", "\n")


def _write_utf8_lf(path: Path, text: str) -> None:
    if "\r" in text:
        text = _normalize_newlines(text)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(text.encode("utf-8"))


def _sanitize_paths(text: str, base_root: Path, cand_root: Path) -> str:
    """Scrub machine-local filesystem roots from external exception messages."""
    out = text
    for root_p, label in ((cand_root, "<candidate>"), (base_root, "<base>")):
        variants = {
            str(root_p),
            str(root_p.resolve()),
            root_p.as_posix(),
            root_p.resolve().as_posix(),
        }
        for v in sorted(variants, key=len, reverse=True):
            if v:
                out = out.replace(v + "\\", label + "/")
                out = out.replace(v + "/", label + "/")
                out = out.replace(v, label)
    out = out.replace("\\", "/")
    return out


def _read_strict_json(
    path: Path,
    rel_label: str,
    *,
    require_lf: bool = True,
) -> Tuple[Optional[Any], Optional[str]]:
    """Read a strict UTF-8 (no BOM) JSON file rejecting duplicate keys and optional CR bytes."""
    try:
        raw = path.read_bytes()
    except OSError as exc:
        return None, f"{rel_label}: unable to read file ({exc.__class__.__name__})"

    if raw.startswith(b"\xef\xbb\xbf"):
        return None, f"{rel_label}: UTF-8 BOM is forbidden"
    if require_lf and b"\r" in raw:
        return None, f"{rel_label}: CR (0x0D) line ending detected; strict LF is required"

    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        return None, f"{rel_label}: invalid UTF-8 encoding at byte {exc.start}"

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
        return None, f"{rel_label}:{exc.lineno}:{exc.colno}: malformed JSON ({exc.msg})"

    if dup_keys:
        uniq = ", ".join(sorted(set(dup_keys)))
        return None, f"{rel_label}: duplicate JSON object key(s): {uniq}"

    return doc, None


def _strip_cpp_comments_preserve_strings(text: str) -> str:
    """
    Strip C/C++ line and block comments while preserving string/char literals
    and exact newline line-numbering. Safe for sdk_interface_headers._read_header.
    """
    norm = _normalize_newlines(text)
    n = len(norm)
    out: List[str] = []
    i = 0
    while i < n:
        ch = norm[i]
        # Line comment
        if ch == "/" and i + 1 < n and norm[i + 1] == "/":
            out.append("  ")
            i += 2
            while i < n:
                if norm[i] == "\\" and i + 1 < n and norm[i + 1] == "\n":
                    out.append(" \n")
                    i += 2
                elif norm[i] == "\n":
                    break
                else:
                    out.append(" ")
                    i += 1
            continue
        # Block comment
        if ch == "/" and i + 1 < n and norm[i + 1] == "*":
            out.append("  ")
            i += 2
            while i < n:
                if norm[i] == "*" and i + 1 < n and norm[i + 1] == "/":
                    out.append("  ")
                    i += 2
                    break
                out.append("\n" if norm[i] == "\n" else " ")
                i += 1
            continue
        # Double-quoted string literal
        if ch == '"':
            out.append(ch)
            i += 1
            while i < n:
                c = norm[i]
                out.append(c)
                if c == "\\" and i + 1 < n:
                    out.append(norm[i + 1])
                    i += 2
                    continue
                i += 1
                if c == '"':
                    break
            continue
        # Single-quoted character literal (skip C++14 digit separators like 0x1'000)
        if ch == "'" and (i == 0 or not (norm[i - 1].isalnum() or norm[i - 1] == "_")):
            out.append(ch)
            i += 1
            while i < n:
                c = norm[i]
                out.append(c)
                if c == "\\" and i + 1 < n:
                    out.append(norm[i + 1])
                    i += 2
                    continue
                i += 1
                if c == "'" or c == "\n":
                    break
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _parse_cpp_int(tok: str) -> Optional[int]:
    if not isinstance(tok, str):
        return None
    s = tok.strip().replace("'", "").rstrip("uUlL")
    if not s:
        return None
    try:
        return int(s, 0)
    except ValueError:
        return None


def _diff_json_values(
    old_val: Any,
    new_val: Any,
    path: str = "$",
) -> List[Dict[str, Any]]:
    """Deterministic recursive semantic diff for parsed JSON values (ignores object key order)."""
    diffs: List[Dict[str, Any]] = []
    if type(old_val) is not type(new_val):
        diffs.append({"path": path, "kind": "changed", "old": old_val, "new": new_val})
        return diffs

    if isinstance(old_val, dict):
        all_keys = sorted(set(old_val.keys()) | set(new_val.keys()))
        for k in all_keys:
            sub = f"{path}.{k}"
            if k not in old_val:
                diffs.append({"path": sub, "kind": "added", "old": None, "new": new_val[k]})
            elif k not in new_val:
                diffs.append({"path": sub, "kind": "removed", "old": old_val[k], "new": None})
            else:
                diffs.extend(_diff_json_values(old_val[k], new_val[k], sub))
        return diffs

    if isinstance(old_val, list):
        if old_val != new_val:
            diffs.append({"path": path, "kind": "changed", "old": old_val, "new": new_val})
        return diffs

    if old_val != new_val:
        diffs.append({"path": path, "kind": "changed", "old": old_val, "new": new_val})
    return diffs


def _unified_diff_summary(
    old_text: str,
    new_text: str,
    rel_path: str,
) -> Dict[str, Any]:
    old_lines = _normalize_newlines(old_text).splitlines(keepends=False)
    new_lines = _normalize_newlines(new_text).splitlines(keepends=False)
    raw_diff = list(
        difflib.unified_diff(
            old_lines,
            new_lines,
            fromfile=f"base/{rel_path}",
            tofile=f"candidate/{rel_path}",
            n=2,
            lineterm="",
        )
    )
    added_lines = sum(1 for ln in raw_diff if ln.startswith("+") and not ln.startswith("+++"))
    removed_lines = sum(1 for ln in raw_diff if ln.startswith("-") and not ln.startswith("---"))
    truncated = len(raw_diff) > MAX_DIFF_PREVIEW_LINES
    preview = raw_diff[:MAX_DIFF_PREVIEW_LINES]
    return {
        "added_lines": added_lines,
        "removed_lines": removed_lines,
        "truncated": truncated,
        "preview": preview,
    }


def _enumerate_target_paths(abi_dir: Path) -> Tuple[List[str], List[str]]:
    """
    Enumerate `<platform>/<subdir>` target paths under `mt/abi`.
    Returns (sorted_target_paths, unexpected_root_entries).
    """
    target_paths: List[str] = []
    unexpected: List[str] = []
    allowed_top_dirs = {"schema", "common", *validate_abi.CLOSED_PLATFORMS.keys()}

    for entry in sorted(abi_dir.iterdir(), key=lambda p: p.name):
        if entry.is_file() and entry.name in validate_abi.ALLOWED_ROOT_SIBLING_JSON:
            continue
        if entry.is_dir() and entry.name in ("schema", "common"):
            continue
        if entry.is_dir() and entry.name in validate_abi.CLOSED_PLATFORMS:
            for sub in sorted(entry.iterdir(), key=lambda p: p.name):
                if sub.is_dir():
                    target_paths.append(f"{entry.name}/{sub.name}")
                else:
                    unexpected.append(f"mt/abi/{entry.name}/{sub.name}")
            continue
        # Unexpected top-level entry under mt/abi
        unexpected.append(f"mt/abi/{entry.name}")
        if entry.is_dir() and entry.name not in allowed_top_dirs:
            # If someone placed a target directory under an unknown platform folder, still surface it
            for sub in sorted(entry.iterdir(), key=lambda p: p.name):
                if sub.is_dir() and (sub / "target.json").is_file():
                    target_paths.append(f"{entry.name}/{sub.name}")

    return sorted(set(target_paths)), sorted(set(unexpected))


def _check_type_tag(val: Any, tag: str) -> bool:
    if tag == "int":
        return validate_abi.is_strict_int(val)
    if tag == "str":
        return isinstance(val, str)
    if tag == "dict":
        return isinstance(val, dict)
    return False


def _preparse_target_dir(
    abi_dir: Path,
    target_path: str,
    side: str,
    structural_errors: List[Dict[str, Any]],
) -> Tuple[Optional[Dict[str, Any]], Dict[str, Dict[str, Any]]]:
    """
    Strictly parse target.json and layouts/*.json for structural JSON validity.
    Returns (target_doc_or_None, layout_docs_by_rel_path).
    """
    tdir = abi_dir / Path(target_path)
    tjson_path = tdir / "target.json"
    trel = f"mt/abi/{target_path}/target.json"
    if not tjson_path.is_file():
        structural_errors.append(
            {
                "side": side,
                "category": "missing_target_manifest",
                "location": trel,
                "message": f"Missing required target manifest: {trel}",
            }
        )
        return None, {}

    tdoc, terr = _read_strict_json(tjson_path, trel, require_lf=True)
    if terr is not None:
        structural_errors.append(
            {
                "side": side,
                "category": "malformed_json",
                "location": trel,
                "message": terr,
            }
        )
        return None, {}
    if not isinstance(tdoc, dict):
        structural_errors.append(
            {
                "side": side,
                "category": "invalid_structure",
                "location": trel,
                "message": f"{trel}: root must be a JSON object",
            }
        )
        return None, {}

    for k, tag in TARGET_REQUIRED_TOP_TYPES.items():
        if k not in tdoc or not _check_type_tag(tdoc[k], tag):
            structural_errors.append(
                {
                    "side": side,
                    "category": "invalid_structure",
                    "location": f"{trel}:{k}",
                    "message": f"{trel}: missing or invalid structural key '{k}' (expected {tag})",
                }
            )
            return None, {}

    layout_docs: Dict[str, Dict[str, Any]] = {}
    layouts_dir = tdir / "layouts"
    if layouts_dir.is_dir():
        for lf in sorted(p for p in layouts_dir.iterdir() if p.is_file() and p.suffix == ".json"):
            lrel = f"mt/abi/{target_path}/layouts/{lf.name}"
            ldoc, lerr = _read_strict_json(lf, lrel, require_lf=True)
            if lerr is not None:
                structural_errors.append(
                    {
                        "side": side,
                        "category": "malformed_json",
                        "location": lrel,
                        "message": lerr,
                    }
                )
                continue
            if not isinstance(ldoc, dict):
                structural_errors.append(
                    {
                        "side": side,
                        "category": "invalid_structure",
                        "location": lrel,
                        "message": f"{lrel}: root must be a JSON object",
                    }
                )
                continue
            if not isinstance(ldoc.get("records"), list):
                structural_errors.append(
                    {
                        "side": side,
                        "category": "invalid_structure",
                        "location": f"{lrel}:records",
                        "message": f"{lrel}: 'records' must be a JSON array",
                    }
                )
                continue
            layout_docs[lrel] = ldoc

    return tdoc, layout_docs


def _check_target_path_consistency(
    target_path: str,
    tdoc: Dict[str, Any],
    layout_docs: Dict[str, Dict[str, Any]],
) -> List[Dict[str, Any]]:
    """
    Verify path `<platform>/<subdir>` matches target.json platform, arch, target_id,
    binary_identity.format, and layout manifests' target_id.
    """
    issues: List[Dict[str, Any]] = []
    parts = target_path.split("/")
    if len(parts) != 2:
        issues.append(
            {
                "kind": "invalid_target_path",
                "location": f"mt/abi/{target_path}",
                "message": f"Target path '{target_path}' must have format '<platform>/<version_tag>'",
            }
        )
        return issues

    path_platform, path_subdir = parts
    trel = f"mt/abi/{target_path}/target.json"
    decl_tid = tdoc.get("target_id")
    decl_plat = tdoc.get("platform")
    decl_arch = tdoc.get("arch")
    bin_ident = tdoc.get("binary_identity") if isinstance(tdoc.get("binary_identity"), dict) else {}

    if path_platform not in validate_abi.CLOSED_PLATFORMS:
        issues.append(
            {
                "kind": "unknown_platform_dir",
                "location": trel,
                "message": (
                    f"Target directory '{target_path}' sits under unsupported platform directory "
                    f"'{path_platform}' (allowed: {sorted(validate_abi.CLOSED_PLATFORMS.keys())})"
                ),
            }
        )
    else:
        exp_arch, exp_fmt = validate_abi.CLOSED_PLATFORMS[path_platform]
        exp_tid = f"{path_platform}_{path_subdir}"
        if decl_plat != path_platform:
            issues.append(
                {
                    "kind": "platform_path_mismatch",
                    "location": f"{trel}:platform",
                    "expected": path_platform,
                    "actual": decl_plat,
                    "message": (
                        f"Same-name wrong-target: path '{target_path}' expects platform='{path_platform}', "
                        f"but target.json declares platform='{decl_plat}'"
                    ),
                }
            )
        if decl_arch != exp_arch:
            issues.append(
                {
                    "kind": "arch_mismatch",
                    "location": f"{trel}:arch",
                    "expected": exp_arch,
                    "actual": decl_arch,
                    "message": (
                        f"Same-name wrong-target: path '{target_path}' (platform '{path_platform}') "
                        f"expects arch='{exp_arch}', but target.json declares arch='{decl_arch}'"
                    ),
                }
            )
        if decl_tid != exp_tid:
            issues.append(
                {
                    "kind": "target_id_path_mismatch",
                    "location": f"{trel}:target_id",
                    "expected": exp_tid,
                    "actual": decl_tid,
                    "message": (
                        f"Same-name wrong-target: path '{target_path}' expects target_id='{exp_tid}', "
                        f"but target.json declares target_id='{decl_tid}'"
                    ),
                }
            )
        actual_fmt = bin_ident.get("format")
        if actual_fmt != exp_fmt:
            issues.append(
                {
                    "kind": "binary_format_mismatch",
                    "location": f"{trel}:binary_identity.format",
                    "expected": exp_fmt,
                    "actual": actual_fmt,
                    "message": (
                        f"Same-name wrong-target: path '{target_path}' expects binary_identity.format='{exp_fmt}', "
                        f"but target.json declares '{actual_fmt}'"
                    ),
                }
            )

    for lrel, ldoc in sorted(layout_docs.items()):
        l_tid = ldoc.get("target_id")
        if l_tid != decl_tid:
            issues.append(
                {
                    "kind": "layout_target_id_mismatch",
                    "location": f"{lrel}:target_id",
                    "expected": decl_tid,
                    "actual": l_tid,
                    "message": (
                        f"Cross-target mismatch in {lrel}: declares target_id='{l_tid}' "
                        f"inside target '{decl_tid}' ({target_path})"
                    ),
                }
            )

    return issues


def _load_common_contract_docs(
    abi_dir: Path,
    side: str,
    structural_errors: List[Dict[str, Any]],
) -> Tuple[Dict[str, Dict[str, Any]], Dict[str, Tuple[str, str, Dict[str, Any]]]]:
    """
    Load raw parsed JSON docs under `mt/abi/common/*.json`.
    Returns:
      - files_map: { "mt/abi/common/<file>.json": parsed_doc }
      - contracts_by_sem: { semantic_id: (rel_path, domain, contract_entry_dict) }
    """
    common_dir = abi_dir / "common"
    if not common_dir.is_dir():
        structural_errors.append(
            {
                "side": side,
                "category": "missing_common_dir",
                "location": "mt/abi/common",
                "message": "Missing required directory mt/abi/common",
            }
        )
        return {}, {}

    files_map: Dict[str, Dict[str, Any]] = {}
    contracts_by_sem: Dict[str, Tuple[str, str, Dict[str, Any]]] = {}

    for p in sorted(common_dir.iterdir(), key=lambda x: x.name):
        if p.is_dir() or p.suffix != ".json":
            continue
        rel = f"mt/abi/common/{p.name}"
        doc, err = _read_strict_json(p, rel, require_lf=True)
        if err is not None:
            structural_errors.append(
                {
                    "side": side,
                    "category": "malformed_json",
                    "location": rel,
                    "message": err,
                }
            )
            continue
        if not isinstance(doc, dict) or not isinstance(doc.get("contracts"), list):
            structural_errors.append(
                {
                    "side": side,
                    "category": "invalid_structure",
                    "location": rel,
                    "message": f"{rel}: root must be an object containing a 'contracts' array",
                }
            )
            continue
        files_map[rel] = doc
        domain = str(doc.get("domain", p.stem))
        for idx, entry in enumerate(doc["contracts"]):
            if not isinstance(entry, dict) or not isinstance(entry.get("semantic_id"), str):
                structural_errors.append(
                    {
                        "side": side,
                        "category": "invalid_structure",
                        "location": f"{rel}:contracts[{idx}]",
                        "message": f"{rel}:contracts[{idx}]: contract entry must be an object with string semantic_id",
                    }
                )
                continue
            contracts_by_sem[entry["semantic_id"]] = (rel, domain, entry)

    return files_map, contracts_by_sem


def _normalize_common_contract_entry(domain: str, entry: Dict[str, Any]) -> Dict[str, Any]:
    """Build a canonical semantic representation of a common contract entry (independent of formatting)."""
    norm = dict(entry)
    norm["_domain"] = domain
    req_fields = entry.get("required_fields")
    if isinstance(req_fields, list):
        by_name: Dict[str, Any] = {}
        for rf in req_fields:
            if isinstance(rf, dict) and isinstance(rf.get("name"), str):
                rf_copy = dict(rf)
                if isinstance(rf_copy.get("expected_types"), list):
                    rf_copy["expected_types"] = sorted(rf_copy["expected_types"])
                if isinstance(rf_copy.get("allowed_access"), list):
                    rf_copy["allowed_access"] = sorted(rf_copy["allowed_access"])
                by_name[rf["name"]] = rf_copy
        norm["required_fields"] = by_name
    return norm


def _compare_common_contracts(
    base_files: Dict[str, Dict[str, Any]],
    base_contracts: Dict[str, Tuple[str, str, Dict[str, Any]]],
    cand_files: Dict[str, Dict[str, Any]],
    cand_contracts: Dict[str, Tuple[str, str, Dict[str, Any]]],
    contract_usage_map: Dict[str, Dict[str, List[str]]],
    blocking_diagnostics: List[Dict[str, Any]],
) -> Dict[str, Any]:
    file_changes: List[Dict[str, Any]] = []
    all_files = sorted(set(base_files.keys()) | set(cand_files.keys()))
    for rel in all_files:
        in_b = rel in base_files
        in_c = rel in cand_files
        if in_b and not in_c:
            file_changes.append({"file": rel, "status": "removed", "blocking": True})
            blocking_diagnostics.append(
                {
                    "target_path": "<global>",
                    "target_id": None,
                    "surface": "common_contracts",
                    "category": "common_contract_file_removed",
                    "location": rel,
                    "summary": f"Common contract manifest '{rel}' was removed in candidate.",
                    "affected_consumers": [],
                    "affected_candidate_consumers": [],
                    "details": {"file": rel},
                }
            )
        elif not in_b and in_c:
            file_changes.append({"file": rel, "status": "added", "blocking": False})
        else:
            # Check non-contract top-level keys (schema_version, domain, etc.)
            b_top = {k: v for k, v in base_files[rel].items() if k != "contracts"}
            c_top = {k: v for k, v in cand_files[rel].items() if k != "contracts"}
            top_diffs = _diff_json_values(b_top, c_top, "$")
            if top_diffs:
                file_changes.append(
                    {"file": rel, "status": "metadata_changed", "blocking": True, "diffs": top_diffs}
                )
                blocking_diagnostics.append(
                    {
                        "target_path": "<global>",
                        "target_id": None,
                        "surface": "common_contracts",
                        "category": "common_contract_changed",
                        "location": rel,
                        "summary": f"Common contract manifest '{rel}' top-level metadata changed.",
                        "affected_consumers": [],
                        "affected_candidate_consumers": [],
                        "details": {"diffs": top_diffs},
                    }
                )

    contract_changes: List[Dict[str, Any]] = []
    all_sems = sorted(set(base_contracts.keys()) | set(cand_contracts.keys()))
    any_blocking = any(fc.get("blocking") for fc in file_changes)

    for sem_id in all_sems:
        b_item = base_contracts.get(sem_id)
        c_item = cand_contracts.get(sem_id)
        usage = contract_usage_map.get(sem_id, {"targets": [], "records": []})
        if b_item is not None and c_item is None:
            b_rel, _, _ = b_item
            any_blocking = True
            entry = {
                "semantic_id": sem_id,
                "category": "common_contract_removed",
                "blocking": True,
                "location": b_rel,
                "affected_targets": sorted(usage["targets"]),
                "affected_records": sorted(usage["records"]),
                "diffs": [],
            }
            contract_changes.append(entry)
            blocking_diagnostics.append(
                {
                    "target_path": "<global>",
                    "target_id": None,
                    "surface": "common_contracts",
                    "category": "common_contract_removed",
                    "location": f"{b_rel}:{sem_id}",
                    "summary": f"Common contract '{sem_id}' was removed in candidate.",
                    "affected_consumers": [],
                    "affected_candidate_consumers": [],
                    "details": entry,
                }
            )
        elif b_item is None and c_item is not None:
            c_rel, _, _ = c_item
            contract_changes.append(
                {
                    "semantic_id": sem_id,
                    "category": "common_contract_added",
                    "blocking": False,
                    "location": c_rel,
                    "affected_targets": sorted(usage["targets"]),
                    "affected_records": sorted(usage["records"]),
                    "diffs": [],
                }
            )
        else:
            assert b_item is not None and c_item is not None
            b_rel, b_dom, b_ent = b_item
            c_rel, c_dom, c_ent = c_item
            b_norm = _normalize_common_contract_entry(b_dom, b_ent)
            c_norm = _normalize_common_contract_entry(c_dom, c_ent)
            diffs = _diff_json_values(b_norm, c_norm, "$")
            if b_rel != c_rel:
                diffs.insert(0, {"path": "$._file", "kind": "changed", "old": b_rel, "new": c_rel})
            if diffs:
                any_blocking = True
                entry = {
                    "semantic_id": sem_id,
                    "category": "common_contract_changed",
                    "blocking": True,
                    "location": f"{c_rel}:{sem_id}",
                    "affected_targets": sorted(usage["targets"]),
                    "affected_records": sorted(usage["records"]),
                    "diffs": diffs,
                }
                contract_changes.append(entry)
                blocking_diagnostics.append(
                    {
                        "target_path": "<global>",
                        "target_id": None,
                        "surface": "common_contracts",
                        "category": "common_contract_changed",
                        "location": f"{c_rel}:{sem_id}",
                        "summary": (
                            f"Common contract '{sem_id}' changed semantically "
                            f"({len(diffs)} field diff(s)); affects {len(usage['targets'])} target(s)."
                        ),
                        "affected_consumers": [],
                        "affected_candidate_consumers": [],
                        "details": entry,
                    }
                )

    status = "changed" if (file_changes or contract_changes) else "unchanged"
    return {
        "status": status,
        "blocking": any_blocking,
        "base_files": sorted(base_files.keys()),
        "candidate_files": sorted(cand_files.keys()),
        "file_changes": file_changes,
        "contract_changes": contract_changes,
    }


def _scan_dir_regular_files_no_follow(root: Path) -> Tuple[Dict[str, bytes], List[str], List[str]]:
    """Read-only walk of root without following symlinks. Returns (files_map, empty_dirs, special_entries)."""
    if not root.is_dir():
        return {}, [], []
    regular: Dict[str, bytes] = {}
    subdirs: List[str] = []
    special: List[str] = []

    for dirpath, dirnames, filenames in os.walk(root, topdown=True, followlinks=False):
        cur = Path(dirpath)
        dirnames.sort()
        filenames.sort()
        kept: List[str] = []
        for dn in dirnames:
            dp = cur / dn
            rel_d = dp.relative_to(root).as_posix()
            if dp.is_symlink():
                special.append(rel_d)
            else:
                subdirs.append(rel_d)
                kept.append(dn)
        dirnames[:] = kept

        for fn in filenames:
            fp = cur / fn
            rel_f = fp.relative_to(root).as_posix()
            if fp.is_symlink() or not fp.is_file():
                special.append(rel_f)
            else:
                regular[rel_f] = fp.read_bytes()

    empty_dirs: List[str] = []
    for rel_d in sorted(subdirs):
        dp = root / Path(rel_d)
        if dp.is_dir() and not dp.is_symlink() and not any(dp.iterdir()):
            empty_dirs.append(rel_d)

    return regular, empty_dirs, special


def _check_generated_tree_readonly(
    cand_specs_by_tid: Dict[str, validate_abi.TargetSpec],
    gen_dir: Path,
) -> Tuple[Dict[str, bytes], bytes, List[str]]:
    """
    Pure read-only byte-for-byte check of `mt/sdk/generated` against expected rendered headers
    and `.mts_generated_manifest.json` without any repo-path restrictions.
    Returns (expected_file_map, expected_manifest_bytes, drift_issues).
    """
    expected_file_map: Dict[str, bytes] = {}
    diffs: List[str] = []

    for tid in sorted(cand_specs_by_tid.keys()):
        tspec = cand_specs_by_tid[tid]
        try:
            expected_file_map[f"{tid}/layouts.g.h"] = generate_sdk.render_target_layouts_header(tspec)
        except generate_sdk.CodegenError as exc:
            diffs.append(f"failed to render expected header for '{tid}': {exc}")

    try:
        expected_manifest = generate_sdk.render_manifest_bytes(expected_file_map)
    except generate_sdk.CodegenError as exc:
        expected_manifest = b""
        diffs.append(f"failed to render expected ownership manifest: {exc}")

    exp_all: Dict[str, bytes] = dict(expected_file_map)
    if expected_manifest:
        exp_all[generate_sdk.MANIFEST_FILENAME] = expected_manifest

    if not gen_dir.is_dir():
        diffs.append("missing generated SDK directory: mt/sdk/generated")
        return expected_file_map, expected_manifest, diffs

    got_files, empty_dirs, special = _scan_dir_regular_files_no_follow(gen_dir)
    for sp in special:
        diffs.append(f"forbidden symlink or special entry in mt/sdk/generated: {sp}")
    for rel_f in sorted(got_files.keys()):
        try:
            st = os.lstat(gen_dir / Path(rel_f))
            if st.st_nlink > 1:
                diffs.append(f"multiple hard links (nlink={st.st_nlink}) in mt/sdk/generated: {rel_f}")
        except OSError as exc:
            diffs.append(f"unable to stat mt/sdk/generated/{rel_f} ({exc.__class__.__name__})")

    exp_keys = set(exp_all.keys())
    got_keys = set(got_files.keys())
    for missing in sorted(exp_keys - got_keys):
        diffs.append(f"missing generated file: mt/sdk/generated/{missing}")
    for extra in sorted(got_keys - exp_keys):
        diffs.append(f"unexpected/stale file in generated dir: mt/sdk/generated/{extra}")
    for ed in empty_dirs:
        diffs.append(f"stale empty directory in generated dir: mt/sdk/generated/{ed}/")
    for common in sorted(exp_keys & got_keys):
        if exp_all[common] != got_files[common]:
            exp_sha = _sha256_bytes(exp_all[common])[:16]
            got_sha = _sha256_bytes(got_files[common])[:16]
            diffs.append(
                f"modified/out-of-date generated file: mt/sdk/generated/{common} "
                f"(expected sha256={exp_sha}..., got {got_sha}...)"
            )

    return expected_file_map, expected_manifest, diffs


def _scan_src_interface_includes(src_dir: Path) -> Dict[str, List[Dict[str, Any]]]:
    """
    Scan `mt/src` (with C++ comments and string literals stripped) for all #include directives
    referencing `mts_sdk/<target_id>/<module>.h` (both canonical and relative paths).
    Returns mapping: target_id -> sorted list of {file, line, module, include_raw, canonical_form}.
    """
    by_target: Dict[str, List[Dict[str, Any]]] = collections.defaultdict(list)
    if not src_dir.is_dir():
        return by_target

    for dirpath, dirnames, filenames in os.walk(src_dir, topdown=True, followlinks=False):
        dirnames[:] = sorted(
            d for d in dirnames if d != "third_party" and not (Path(dirpath) / d).is_symlink()
        )
        for fn in sorted(filenames):
            fp = Path(dirpath) / fn
            if fp.is_symlink() or not fp.is_file():
                continue
            if fp.suffix.lower() not in SCANNED_INTERFACE_SRC_SUFFIXES:
                continue
            rel = "mt/src/" + fp.relative_to(src_dir).as_posix()
            try:
                raw_bytes = fp.read_bytes()
            except OSError:
                continue
            if b"mts_sdk" not in raw_bytes:
                continue
            raw_text = raw_bytes.decode("utf-8-sig", errors="replace")
            _, includes = validate_abi._strip_cpp_comments_and_strings(raw_text)
            for inc_line, inc_raw in includes:
                norm_inc = inc_raw.replace("\\", "/").strip()
                m = INTERFACE_INCLUDE_RE.search(norm_inc)
                if m is None:
                    continue
                tid = m.group("tid")
                mod = m.group("mod")
                canonical = f"mts_sdk/{tid}/{mod}.h"
                by_target[tid].append(
                    {
                        "file": rel,
                        "line": inc_line,
                        "module": mod,
                        "include_raw": norm_inc,
                        "is_canonical_include": norm_inc == canonical,
                    }
                )

    for tid in list(by_target.keys()):
        by_target[tid].sort(key=lambda r: (r["file"], r["line"], r["module"], r["include_raw"]))
    return by_target


def _scan_src_non_verified_layout_refs(
    src_dir: Path,
    targets_by_id: Dict[str, validate_abi.TargetSpec],
) -> Dict[Tuple[str, str], List[Dict[str, Any]]]:
    """
    Scan `mt/src` (comments and strings stripped) for any reference to a non-verified
    (`candidate`, `unverified`, `conflict`) layout struct (`<cpp_name>Layout`).
    Returns mapping (target_id, record_semantic_id) -> sorted list of {file, line, module, kind}.
    """
    refs: Dict[Tuple[str, str], List[Dict[str, Any]]] = collections.defaultdict(list)
    if not src_dir.is_dir() or not targets_by_id:
        return refs

    known_tids = set(targets_by_id.keys())
    non_ver_by_tid: Dict[str, Dict[str, validate_abi.RecordSpec]] = {}
    for tid, tspec in targets_by_id.items():
        nv: Dict[str, validate_abi.RecordSpec] = {}
        for rec in tspec.records.values():
            if rec.status != "verified":
                nv[f"{rec.cpp_name}Layout"] = rec
        if nv:
            non_ver_by_tid[tid] = nv

    if not non_ver_by_tid:
        return refs

    non_ver_struct_bytes = tuple(
        sname.encode("utf-8") for nv_map in non_ver_by_tid.values() for sname in nv_map.keys()
    )
    struct_patterns: Dict[str, re.Pattern[str]] = {}
    for dirpath, dirnames, filenames in os.walk(src_dir, topdown=True, followlinks=False):
        dirnames[:] = sorted(
            d for d in dirnames if d != "third_party" and not (Path(dirpath) / d).is_symlink()
        )
        for fn in sorted(filenames):
            fp = Path(dirpath) / fn
            if fp.is_symlink() or not fp.is_file():
                continue
            if fp.suffix.lower() not in validate_abi.SCANNED_SOURCE_SUFFIXES:
                continue
            rel_under_src = fp.relative_to(src_dir).as_posix()
            classified = validate_abi._classify_source_lane_and_module(rel_under_src, known_tids)
            if classified is None:
                continue
            file_lane, mod_name = classified
            rel = f"mt/src/{rel_under_src}"
            try:
                raw_bytes = fp.read_bytes()
            except OSError:
                continue
            if not any(tok in raw_bytes for tok in non_ver_struct_bytes):
                continue
            raw_text = raw_bytes.decode("utf-8", errors="replace")
            code_only, includes = validate_abi._strip_cpp_comments_and_strings(raw_text)
            nl_offsets = tuple(idx for idx, ch in enumerate(code_only) if ch == "\n")

            def _line_of(pos: int, nls: Sequence[int] = nl_offsets) -> int:
                return bisect.bisect_left(nls, pos) + 1

            # 1. Direct qualified gen::<tid>::<StructLayout>
            seen_locs: Set[Tuple[str, str, int]] = set()
            for mq in validate_abi.GEN_QUALIFIED_SYM_RE.finditer(code_only):
                ref_tid = mq.group("tid")
                sym = mq.group("sym")
                rec_obj = non_ver_by_tid.get(ref_tid, {}).get(sym)
                if rec_obj is None:
                    continue
                ln = _line_of(mq.start())
                key_loc = (ref_tid, rec_obj.semantic_id, ln)
                if key_loc not in seen_locs:
                    seen_locs.add(key_loc)
                    refs[(ref_tid, rec_obj.semantic_id)].append(
                        {
                            "file": rel,
                            "line": ln,
                            "module": mod_name,
                            "lane": file_lane,
                            "kind": "qualified_gen_ref",
                        }
                    )

            # 2. Unqualified <StructLayout> in files referencing <tid> directly or in matching lane
            referenced_tids: Set[str] = set()
            for _, inc_raw in includes:
                m_inc = validate_abi.GEN_INCLUDE_RE.search(inc_raw.replace("\\", "/").strip())
                if m_inc is not None:
                    referenced_tids.add(m_inc.group("tid"))
            for m_ns in validate_abi.GEN_TARGET_NS_RE.finditer(code_only):
                referenced_tids.add(m_ns.group("tid"))
            if file_lane in non_ver_by_tid:
                referenced_tids.add(file_lane)

            for tid in sorted(referenced_tids):
                nv_map = non_ver_by_tid.get(tid)
                if not nv_map:
                    continue
                for struct_name, rec_obj in sorted(nv_map.items()):
                    pat = struct_patterns.get(struct_name)
                    if pat is None:
                        pat = re.compile(rf"\b{re.escape(struct_name)}\b")
                        struct_patterns[struct_name] = pat
                    for mu in pat.finditer(code_only):
                        prefix = code_only[max(0, mu.start() - 96) : mu.start()]
                        if validate_abi.GEN_PREFIX_BEFORE_SYM_RE.search(prefix) is not None:
                            continue
                        ln = _line_of(mu.start())
                        key_loc = (tid, rec_obj.semantic_id, ln)
                        if key_loc not in seen_locs:
                            seen_locs.add(key_loc)
                            refs[(tid, rec_obj.semantic_id)].append(
                                {
                                    "file": rel,
                                    "line": ln,
                                    "module": mod_name,
                                    "lane": file_lane,
                                    "kind": "unqualified_layout_ref",
                                }
                            )

    for k in list(refs.keys()):
        refs[k].sort(key=lambda r: (r["file"], r["line"], r["kind"]))
    return refs


def _compare_shared_sdk_headers(
    base_root: Path,
    cand_root: Path,
    blocking_diagnostics: List[Dict[str, Any]],
) -> Dict[str, Any]:
    b_dir = base_root / "mt" / "sdk" / "include" / "mts_sdk"
    c_dir = cand_root / "mt" / "sdk" / "include" / "mts_sdk"
    b_files = {p.name: p for p in sorted(b_dir.glob("*.h"))} if b_dir.is_dir() else {}
    c_files = {p.name: p for p in sorted(c_dir.glob("*.h"))} if c_dir.is_dir() else {}

    changes: List[Dict[str, Any]] = []
    any_blocking = False
    for name in sorted(set(b_files.keys()) | set(c_files.keys())):
        rel = f"mt/sdk/include/mts_sdk/{name}"
        bf = b_files.get(name)
        cf = c_files.get(name)
        if bf is not None and cf is None:
            any_blocking = True
            entry = {"file": rel, "status": "removed", "blocking": True}
            changes.append(entry)
            blocking_diagnostics.append(
                {
                    "target_path": "<global>",
                    "target_id": None,
                    "surface": "interface_headers",
                    "category": "shared_sdk_header_removed",
                    "location": rel,
                    "summary": f"Shared SDK header '{rel}' was removed in candidate.",
                    "affected_consumers": [],
                    "affected_candidate_consumers": [],
                    "details": entry,
                }
            )
        elif bf is None and cf is not None:
            c_raw = cf.read_bytes()
            changes.append(
                {
                    "file": rel,
                    "status": "added",
                    "blocking": False,
                    "candidate_sha256": _sha256_bytes(c_raw),
                }
            )
        else:
            assert bf is not None and cf is not None
            b_text = _normalize_newlines(bf.read_text(encoding="utf-8", errors="replace"))
            c_text = _normalize_newlines(cf.read_text(encoding="utf-8", errors="replace"))
            if b_text != c_text:
                b_code = _strip_cpp_comments_preserve_strings(b_text)
                c_code = _strip_cpp_comments_preserve_strings(c_text)
                # Normalize whitespace runs per line to distinguish comment-only vs code changes
                b_norm = "\n".join(" ".join(ln.split()) for ln in b_code.splitlines() if ln.strip())
                c_norm = "\n".join(" ".join(ln.split()) for ln in c_code.splitlines() if ln.strip())
                code_changed = b_norm != c_norm
                entry = {
                    "file": rel,
                    "status": "modified" if code_changed else "comment_or_whitespace_only",
                    "blocking": code_changed,
                    "base_sha256": _sha256_text(b_text),
                    "candidate_sha256": _sha256_text(c_text),
                    "diff_summary": _unified_diff_summary(b_text, c_text, rel),
                }
                changes.append(entry)
                if code_changed:
                    any_blocking = True
                    blocking_diagnostics.append(
                        {
                            "target_path": "<global>",
                            "target_id": None,
                            "surface": "interface_headers",
                            "category": "shared_sdk_header_changed",
                            "location": rel,
                            "summary": f"Shared SDK header '{rel}' changed semantically in candidate.",
                            "affected_consumers": [],
                            "affected_candidate_consumers": [],
                            "details": entry,
                        }
                    )

    return {
        "status": "changed" if changes else "unchanged",
        "blocking": any_blocking,
        "base_count": len(b_files),
        "candidate_count": len(c_files),
        "changes": changes,
    }


def _enrich_layout_findings(
    report: diff_abi.AbiDiffReport,
    base_spec: Optional[validate_abi.TargetSpec],
    cand_spec: Optional[validate_abi.TargetSpec],
    target_path: str,
) -> List[Dict[str, Any]]:
    """Attach manifest file paths and binary disassembly evidence pointers to raw diff_abi findings."""
    enriched: List[Dict[str, Any]] = []
    for f in report.findings:
        item = f.to_dict()
        b_rec = base_spec.records.get(f.record_semantic_id) if base_spec else None
        c_rec = cand_spec.records.get(f.record_semantic_id) if cand_spec else None
        item["base_location"] = (
            f"mt/abi/{target_path}/{b_rec.source_rel_path}:{b_rec.semantic_id}" if b_rec else None
        )
        item["candidate_location"] = (
            f"mt/abi/{target_path}/{c_rec.source_rel_path}:{c_rec.semantic_id}" if c_rec else None
        )
        item["base_evidence"] = (
            [{"rva": e.rva, "symbol": e.symbol, "detail": e.detail} for e in b_rec.evidence]
            if b_rec
            else []
        )
        item["candidate_evidence"] = (
            [{"rva": e.rva, "symbol": e.symbol, "detail": e.detail} for e in c_rec.evidence]
            if c_rec
            else []
        )
        enriched.append(item)
    return enriched


def _format_evidence_brief(entries: Sequence[Dict[str, str]]) -> str:
    parts = [f"{e['rva']} ({e['symbol']})" for e in entries]
    return "; ".join(parts) if parts else "none"


_SEMANTIC_EV_PROV_ERR_RE = re.compile(
    r": (?:"
    r"provenance must be a JSON object|"
    r"provenance\.(?:method|verified_against_target|summary) must be a non-empty string|"
    r"cross-target isolation violation: provenance\.verified_against_target |"
    r"verified record must include at least one binary disassembly evidence entry"
    r")"
)


def _is_semantic_ev_prov_load_error(err_msg: str) -> bool:
    lines = [ln.strip() for ln in err_msg.splitlines() if ln.strip()]
    return bool(lines) and all(_SEMANTIC_EV_PROV_ERR_RE.search(ln) is not None for ln in lines)


def _extract_ev_prov_from_spec(
    spec: validate_abi.TargetSpec,
    target_path: str,
) -> Dict[str, Dict[str, Any]]:
    out: Dict[str, Dict[str, Any]] = {}
    for rec_id, rec in spec.records.items():
        out[rec_id] = {
            "file": f"mt/abi/{target_path}/{rec.source_rel_path}",
            "provenance": dict(rec.provenance),
            "evidence": [
                {"rva": e.rva, "symbol": e.symbol, "detail": e.detail}
                for e in rec.evidence
            ],
            "consumers": tuple(rec.consumers),
            "candidate_consumers": tuple(rec.candidate_consumers),
        }
    return out


def _extract_ev_prov_from_ldocs(
    ldocs: Dict[str, Dict[str, Any]],
) -> Dict[str, Dict[str, Any]]:
    out: Dict[str, Dict[str, Any]] = {}
    for lrel, ldoc in sorted(ldocs.items()):
        for rec in ldoc.get("records", []):
            if not isinstance(rec, dict):
                continue
            rec_id = rec.get("semantic_id")
            if not isinstance(rec_id, str):
                continue
            raw_ev = rec.get("evidence")
            ev_list: List[Dict[str, str]] = []
            if isinstance(raw_ev, list):
                for ev in raw_ev:
                    if isinstance(ev, dict):
                        ev_list.append(
                            {
                                "rva": str(ev.get("rva", "")),
                                "symbol": str(ev.get("symbol", "")),
                                "detail": str(ev.get("detail", "")),
                            }
                        )
            cons = rec.get("consumers")
            cand_cons = rec.get("candidate_consumers")
            out[rec_id] = {
                "file": lrel,
                "provenance": rec.get("provenance"),
                "evidence": ev_list,
                "consumers": tuple(c for c in cons if isinstance(c, str)) if isinstance(cons, list) else (),
                "candidate_consumers": (
                    tuple(c for c in cand_cons if isinstance(c, str)) if isinstance(cand_cons, list) else ()
                ),
            }
    return out


def _compare_layout_evidence_and_provenance_maps(
    base_records: Dict[str, Dict[str, Any]],
    cand_records: Dict[str, Dict[str, Any]],
) -> Dict[str, Any]:
    """
    Independently compare parsed `records[].evidence` and `records[].provenance`
    for every record present in both base and candidate (not gated on diff_abi findings).

    Rules:
      - Any removed/missing base evidence entry (pure removal or replacement/edit) -> blocking.
      - Pure evidence addition (all base entries retained verbatim) -> non-blocking, visible.
      - provenance.summary-only string change (while method/verified_against_target intact) -> non-blocking, visible.
      - Any other provenance change (method, verified_against_target, removed/added/typed fields) -> blocking.
    """
    changes: List[Dict[str, Any]] = []
    common_rec_ids = sorted(set(base_records.keys()) & set(cand_records.keys()))

    for rec_id in common_rec_ids:
        b_rec = base_records[rec_id]
        c_rec = cand_records[rec_id]

        b_file = b_rec["file"]
        c_file = c_rec["file"]
        b_loc = f"{b_file}:{rec_id}"
        c_loc = f"{c_file}:{rec_id}"
        affected_cons = sorted(set(b_rec["consumers"]) | set(c_rec["consumers"]))
        affected_cand_cons = sorted(set(b_rec["candidate_consumers"]) | set(c_rec["candidate_consumers"]))
        cons_str = ", ".join(affected_cons) if affected_cons else "none"
        cand_cons_str = ", ".join(affected_cand_cons) if affected_cand_cons else "none"

        # 1. Multiset comparison of verbatim evidence tuples (rva, symbol, detail)
        b_ev = b_rec["evidence"]
        c_ev = c_rec["evidence"]
        b_counter = collections.Counter((e["rva"], e["symbol"], e["detail"]) for e in b_ev)
        c_counter = collections.Counter((e["rva"], e["symbol"], e["detail"]) for e in c_ev)
        removed_ev = [
            {"rva": rva, "symbol": sym, "detail": det}
            for (rva, sym, det), cnt in sorted((b_counter - c_counter).items())
            for _ in range(cnt)
        ]
        added_ev = [
            {"rva": rva, "symbol": sym, "detail": det}
            for (rva, sym, det), cnt in sorted((c_counter - b_counter).items())
            for _ in range(cnt)
        ]

        if removed_ev or added_ev:
            if removed_ev and not added_ev:
                ev_cat = "layout_evidence_revoked"
                ev_blocking = True
                ev_summary = (
                    f"Layout evidence revoked for '{rec_id}' in '{c_file}': "
                    f"removed {len(removed_ev)} entry(s) [{_format_evidence_brief(removed_ev)}] "
                    f"(consumers={cons_str}; candidate_consumers={cand_cons_str})."
                )
            elif removed_ev and added_ev:
                ev_cat = "layout_evidence_modified"
                ev_blocking = True
                ev_summary = (
                    f"Layout evidence modified/replaced for '{rec_id}' in '{c_file}': "
                    f"removed [{_format_evidence_brief(removed_ev)}] vs "
                    f"added [{_format_evidence_brief(added_ev)}] "
                    f"(consumers={cons_str}; candidate_consumers={cand_cons_str})."
                )
            else:
                ev_cat = "layout_evidence_added"
                ev_blocking = False
                ev_summary = (
                    f"Layout evidence added for '{rec_id}' in '{c_file}': "
                    f"added {len(added_ev)} entry(s) [{_format_evidence_brief(added_ev)}] "
                    f"(consumers={cons_str}; candidate_consumers={cand_cons_str})."
                )
            changes.append(
                {
                    "surface": "layout_evidence",
                    "category": ev_cat,
                    "blocking": ev_blocking,
                    "record_semantic_id": rec_id,
                    "file": c_file,
                    "base_file": b_file,
                    "location": c_loc,
                    "base_location": b_loc,
                    "candidate_location": c_loc,
                    "summary": ev_summary,
                    "affected_consumers": affected_cons,
                    "affected_candidate_consumers": affected_cand_cons,
                    "removed_evidence": removed_ev,
                    "added_evidence": added_ev,
                    "base_evidence_count": len(b_ev),
                    "candidate_evidence_count": len(c_ev),
                    "provenance_diffs": [],
                }
            )

        # 2. Semantic comparison of parsed provenance object (ignores JSON key order)
        prov_diffs = _diff_json_values(b_rec["provenance"], c_rec["provenance"], "$")
        if prov_diffs:
            is_summary_only = (
                len(prov_diffs) == 1
                and prov_diffs[0]["path"] == "$.summary"
                and prov_diffs[0]["kind"] == "changed"
                and isinstance(prov_diffs[0]["old"], str)
                and isinstance(prov_diffs[0]["new"], str)
            )
            if is_summary_only:
                p_cat = "layout_provenance_summary_changed"
                p_blocking = False
                old_s = json.dumps(prov_diffs[0]["old"], ensure_ascii=False)
                new_s = json.dumps(prov_diffs[0]["new"], ensure_ascii=False)
                p_summary = (
                    f"Layout provenance summary changed for '{rec_id}' in '{c_file}': "
                    f"{old_s} -> {new_s} "
                    f"(consumers={cons_str}; candidate_consumers={cand_cons_str})."
                )
            else:
                p_cat = "layout_provenance_changed"
                p_blocking = True
                desc_parts = [
                    (
                        f"{d['path'].removeprefix('$.')} ({d['kind']}: "
                        f"{json.dumps(d['old'], ensure_ascii=False)} -> "
                        f"{json.dumps(d['new'], ensure_ascii=False)})"
                    )
                    for d in prov_diffs
                ]
                p_summary = (
                    f"Layout provenance changed for '{rec_id}' in '{c_file}': "
                    f"{', '.join(desc_parts)} "
                    f"(consumers={cons_str}; candidate_consumers={cand_cons_str})."
                )
            changes.append(
                {
                    "surface": "layout_evidence",
                    "category": p_cat,
                    "blocking": p_blocking,
                    "record_semantic_id": rec_id,
                    "file": c_file,
                    "base_file": b_file,
                    "location": c_loc,
                    "base_location": b_loc,
                    "candidate_location": c_loc,
                    "summary": p_summary,
                    "affected_consumers": affected_cons,
                    "affected_candidate_consumers": affected_cand_cons,
                    "removed_evidence": [],
                    "added_evidence": [],
                    "base_evidence_count": len(b_ev),
                    "candidate_evidence_count": len(c_ev),
                    "provenance_diffs": prov_diffs,
                }
            )

    blocking_count = sum(1 for ch in changes if ch["blocking"])
    non_blocking_count = len(changes) - blocking_count
    if blocking_count > 0:
        status = "changed_blocking"
    elif non_blocking_count > 0:
        status = "changed_non_blocking"
    else:
        status = "unchanged"

    return {
        "status": status,
        "blocking": blocking_count > 0,
        "change_count": len(changes),
        "blocking_count": blocking_count,
        "non_blocking_count": non_blocking_count,
        "changes": changes,
    }


def _compare_layout_evidence_and_provenance(
    base_spec: validate_abi.TargetSpec,
    cand_spec: validate_abi.TargetSpec,
    target_path: str,
) -> Dict[str, Any]:
    return _compare_layout_evidence_and_provenance_maps(
        _extract_ev_prov_from_spec(base_spec, target_path),
        _extract_ev_prov_from_spec(cand_spec, target_path),
    )


def _compare_manifest_consumers(
    base_spec: validate_abi.TargetSpec,
    cand_spec: validate_abi.TargetSpec,
    target_path: str,
) -> List[Dict[str, Any]]:
    """Compare declared consumers, candidate_consumers, and consumer_contracts per record."""
    diffs: List[Dict[str, Any]] = []
    all_rec_ids = sorted(set(base_spec.records.keys()) | set(cand_spec.records.keys()))
    for rec_id in all_rec_ids:
        b_rec = base_spec.records.get(rec_id)
        c_rec = cand_spec.records.get(rec_id)
        if b_rec is None or c_rec is None:
            continue
        b_cons = sorted(b_rec.consumers)
        c_cons = sorted(c_rec.consumers)
        b_cand = sorted(b_rec.candidate_consumers)
        c_cand = sorted(c_rec.candidate_consumers)
        b_cc = {k: v.to_dict() for k, v in sorted(b_rec.consumer_contracts.items())}
        c_cc = {k: v.to_dict() for k, v in sorted(c_rec.consumer_contracts.items())}
        cc_diffs = _diff_json_values(b_cc, c_cc, "$.consumer_contracts")
        if b_cons != c_cons or b_cand != c_cand or cc_diffs:
            diffs.append(
                {
                    "record_semantic_id": rec_id,
                    "location": f"mt/abi/{target_path}/{c_rec.source_rel_path}:{rec_id}",
                    "consumers_added": sorted(set(c_cons) - set(b_cons)),
                    "consumers_removed": sorted(set(b_cons) - set(c_cons)),
                    "candidate_consumers_added": sorted(set(c_cand) - set(b_cand)),
                    "candidate_consumers_removed": sorted(set(b_cand) - set(c_cand)),
                    "consumer_contract_diffs": cc_diffs,
                }
            )
    return diffs


def _parse_interface_header_decls(
    path: Path,
    target_id: str,
    module: str,
    rel_label: str,
) -> Tuple[bool, Optional[str], Dict[str, Dict[str, Any]]]:
    ns = f"mts::sdk::{target_id}::{module}"
    try:
        raw_decls = sdk_interface_headers._read_header(
            path,
            ns,
            _strip_cpp_comments_preserve_strings,
            _parse_cpp_int,
            rel_label,
        )
    except sdk_interface_headers.InterfaceError as exc:
        return False, str(exc), {}
    parsed: Dict[str, Dict[str, Any]] = {}
    for qname, (val, accessor) in sorted(raw_decls.items()):
        parsed[qname] = {"value": val, "accessor": accessor}
    return True, None, parsed


def _analyze_target_evidence_and_interfaces(
    *,
    base_root: Path,
    cand_root: Path,
    target_path: str,
    target_id: str,
    cand_target_doc: Optional[Dict[str, Any]],
    presence: str,
    enforce_required_inventory: bool,
    structural_errors: List[Dict[str, Any]],
    target_blocking: List[Dict[str, Any]],
) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """
    Analyze `mt/sdk/evidence/<target_id>/*` and `mt/sdk/include/mts_sdk/<target_id>/*`.
    Verifies offline SHA-256 receipts (`target_sha256`, `review_sha256`, `header_sha256`),
    receipt status (`reviewed`), missing/revoked files, header syntax, and B->C diffs.
    """
    b_ev_dir = base_root / "mt" / "sdk" / "evidence" / target_id
    c_ev_dir = cand_root / "mt" / "sdk" / "evidence" / target_id
    b_hdr_dir = base_root / "mt" / "sdk" / "include" / "mts_sdk" / target_id
    c_hdr_dir = cand_root / "mt" / "sdk" / "include" / "mts_sdk" / target_id

    def _stems(d: Path, suffix: str) -> Set[str]:
        if not d.is_dir():
            return set()
        return {p.stem for p in d.iterdir() if p.is_file() and p.suffix == suffix}

    b_ev_json = _stems(b_ev_dir, ".json")
    b_ev_md = _stems(b_ev_dir, ".md")
    b_hdrs = _stems(b_hdr_dir, ".h")

    c_ev_json = _stems(c_ev_dir, ".json")
    c_ev_md = _stems(c_ev_dir, ".md")
    c_hdrs = _stems(c_hdr_dir, ".h")

    req_mods: Set[str] = set()
    if enforce_required_inventory and target_id in verify_sdk_interfaces.REQUIRED:
        req_mods = set(verify_sdk_interfaces.REQUIRED[target_id])

    all_mods = sorted(b_ev_json | b_ev_md | b_hdrs | c_ev_json | c_ev_md | c_hdrs | req_mods)

    if not all_mods:
        return (
            {"status": "none", "blocking": False, "modules": {}},
            {"status": "none", "blocking": False, "headers": {}},
        )

    cand_target_sha: Optional[str] = None
    if cand_target_doc is not None:
        cand_target_sha = _sha256_text(_canonical_json(cand_target_doc))

    ev_modules_out: Dict[str, Any] = {}
    hdr_modules_out: Dict[str, Any] = {}
    ev_any_blocking = False
    ev_any_changed = False
    hdr_any_blocking = False
    hdr_any_changed = False

    for mod in all_mods:
        ev_json_rel = f"mt/sdk/evidence/{target_id}/{mod}.json"
        ev_md_rel = f"mt/sdk/evidence/{target_id}/{mod}.md"
        hdr_rel = f"mt/sdk/include/mts_sdk/{target_id}/{mod}.h"

        b_json_p = b_ev_dir / f"{mod}.json"
        c_json_p = c_ev_dir / f"{mod}.json"
        b_md_p = b_ev_dir / f"{mod}.md"
        c_md_p = c_ev_dir / f"{mod}.md"
        b_hdr_p = b_hdr_dir / f"{mod}.h"
        c_hdr_p = c_hdr_dir / f"{mod}.h"

        in_b_any = b_json_p.is_file() or b_md_p.is_file() or b_hdr_p.is_file()
        in_req = mod in req_mods

        # --- Parse base & candidate receipt JSONs (strict parse errors -> exit 2) ---
        b_rec: Optional[Dict[str, Any]] = None
        if b_json_p.is_file():
            doc_b, err_b = _read_strict_json(b_json_p, ev_json_rel, require_lf=False)
            if err_b is not None:
                structural_errors.append(
                    {"side": "base", "category": "malformed_json", "location": ev_json_rel, "message": err_b}
                )
            elif not isinstance(doc_b, dict):
                structural_errors.append(
                    {
                        "side": "base",
                        "category": "invalid_structure",
                        "location": ev_json_rel,
                        "message": f"{ev_json_rel}: root must be a JSON object",
                    }
                )
            else:
                b_rec = doc_b

        c_rec: Optional[Dict[str, Any]] = None
        c_rec_parse_failed = False
        if c_json_p.is_file():
            doc_c, err_c = _read_strict_json(c_json_p, ev_json_rel, require_lf=False)
            if err_c is not None:
                c_rec_parse_failed = True
                structural_errors.append(
                    {"side": "candidate", "category": "malformed_json", "location": ev_json_rel, "message": err_c}
                )
            elif not isinstance(doc_c, dict):
                c_rec_parse_failed = True
                structural_errors.append(
                    {
                        "side": "candidate",
                        "category": "invalid_structure",
                        "location": ev_json_rel,
                        "message": f"{ev_json_rel}: root must be a JSON object",
                    }
                )
            else:
                c_rec = doc_c

        # --- Interface header analysis ---
        b_hdr_text = _normalize_newlines(b_hdr_p.read_text(encoding="utf-8", errors="replace")) if b_hdr_p.is_file() else None
        c_hdr_text = _normalize_newlines(c_hdr_p.read_text(encoding="utf-8", errors="replace")) if c_hdr_p.is_file() else None
        b_hdr_sha = _sha256_text(b_hdr_text) if b_hdr_text is not None else None
        c_hdr_sha = _sha256_text(c_hdr_text) if c_hdr_text is not None else None

        b_syn_ok, b_syn_err, b_decls = (
            _parse_interface_header_decls(b_hdr_p, target_id, mod, hdr_rel)
            if b_hdr_p.is_file()
            else (True, None, {})
        )
        c_syn_ok, c_syn_err, c_decls = (
            _parse_interface_header_decls(c_hdr_p, target_id, mod, hdr_rel)
            if c_hdr_p.is_file()
            else (True, None, {})
        )
        decl_diffs = _diff_json_values(b_decls, c_decls, "$") if (b_hdr_p.is_file() and c_hdr_p.is_file()) else []

        hdr_blocking = False
        if b_hdr_p.is_file() and not c_hdr_p.is_file():
            hdr_status = "removed"
            hdr_blocking = True
            hdr_any_changed = True
            target_blocking.append(
                {
                    "target_path": target_path,
                    "target_id": target_id,
                    "surface": "interface_headers",
                    "category": "interface_header_removed",
                    "location": hdr_rel,
                    "summary": f"SDK interface header '{hdr_rel}' was removed in candidate.",
                    "affected_consumers": [],
                    "affected_candidate_consumers": [],
                    "details": {"module": mod, "base_sha256": b_hdr_sha},
                }
            )
        elif not b_hdr_p.is_file() and c_hdr_p.is_file():
            hdr_status = "added"
            hdr_any_changed = True
            if not c_syn_ok:
                hdr_blocking = True
                target_blocking.append(
                    {
                        "target_path": target_path,
                        "target_id": target_id,
                        "surface": "interface_headers",
                        "category": "interface_header_invalid",
                        "location": hdr_rel,
                        "summary": f"New SDK interface header '{hdr_rel}' failed syntax check: {c_syn_err}",
                        "affected_consumers": [],
                        "affected_candidate_consumers": [],
                        "details": {"module": mod, "syntax_error": c_syn_err},
                    }
                )
        elif b_hdr_p.is_file() and c_hdr_p.is_file():
            if not c_syn_ok:
                hdr_status = "invalid"
                hdr_blocking = True
                hdr_any_changed = True
                target_blocking.append(
                    {
                        "target_path": target_path,
                        "target_id": target_id,
                        "surface": "interface_headers",
                        "category": "interface_header_invalid",
                        "location": hdr_rel,
                        "summary": f"SDK interface header '{hdr_rel}' failed syntax check: {c_syn_err}",
                        "affected_consumers": [],
                        "affected_candidate_consumers": [],
                        "details": {"module": mod, "syntax_error": c_syn_err},
                    }
                )
            elif b_hdr_sha != c_hdr_sha:
                hdr_status = "modified"
                hdr_blocking = True
                hdr_any_changed = True
                target_blocking.append(
                    {
                        "target_path": target_path,
                        "target_id": target_id,
                        "surface": "interface_headers",
                        "category": "interface_header_changed",
                        "location": hdr_rel,
                        "summary": (
                            f"SDK interface header '{hdr_rel}' changed "
                            f"(sha256 {b_hdr_sha[:12]}.. -> {c_hdr_sha[:12]}.., "
                            f"{len(decl_diffs)} declaration diff(s)); requires independent evidence & Clang review."
                        ),
                        "affected_consumers": [],
                        "affected_candidate_consumers": [],
                        "details": {
                            "module": mod,
                            "base_sha256": b_hdr_sha,
                            "candidate_sha256": c_hdr_sha,
                            "declaration_diffs": decl_diffs,
                        },
                    }
                )
            else:
                hdr_status = "unchanged"
        else:
            hdr_status = "missing"
            if in_req:
                hdr_blocking = True
                hdr_any_changed = True
                target_blocking.append(
                    {
                        "target_path": target_path,
                        "target_id": target_id,
                        "surface": "interface_headers",
                        "category": "interface_header_removed",
                        "location": hdr_rel,
                        "summary": f"Required SDK interface header '{hdr_rel}' is missing in candidate.",
                        "affected_consumers": [],
                        "affected_candidate_consumers": [],
                        "details": {"module": mod},
                    }
                )

        if hdr_blocking:
            hdr_any_blocking = True

        hdr_modules_out[mod] = {
            "rel_path": hdr_rel,
            "status": hdr_status,
            "blocking": hdr_blocking,
            "base_sha256": b_hdr_sha,
            "candidate_sha256": c_hdr_sha,
            "syntax_valid": c_syn_ok if c_hdr_p.is_file() else False,
            "syntax_error": c_syn_err,
            "base_declarations": b_decls,
            "candidate_declarations": c_decls,
            "declaration_diffs": decl_diffs,
        }

        # --- Evidence receipt & review note analysis ---
        ev_issues: List[Dict[str, Any]] = []
        sha_checks: Dict[str, Optional[bool]] = {
            "target_sha256_ok": None,
            "review_sha256_ok": None,
            "header_sha256_ok": None,
            "review_note_valid": None,
        }

        b_md_text = _normalize_newlines(b_md_p.read_text(encoding="utf-8", errors="replace")) if b_md_p.is_file() else None
        c_md_text = _normalize_newlines(c_md_p.read_text(encoding="utf-8", errors="replace")) if c_md_p.is_file() else None
        b_md_sha = _sha256_text(b_md_text) if b_md_text is not None else None
        c_md_sha = _sha256_text(c_md_text) if c_md_text is not None else None

        def _add_ev_issue(cat: str, loc: str, msg: str, extra: Optional[Dict[str, Any]] = None) -> None:
            det = {"module": mod}
            if extra:
                det.update(extra)
            ev_issues.append({"category": cat, "location": loc, "message": msg, "details": det})
            target_blocking.append(
                {
                    "target_path": target_path,
                    "target_id": target_id,
                    "surface": "evidence",
                    "category": cat,
                    "location": loc,
                    "summary": msg,
                    "affected_consumers": [],
                    "affected_candidate_consumers": [],
                    "details": det,
                }
            )

        # Missing receipt / note / header on candidate
        if presence != "target_removed":
            if not c_json_p.is_file() and (b_json_p.is_file() or in_req or c_md_p.is_file() or c_hdr_p.is_file()):
                _add_ev_issue(
                    "evidence_removed" if (b_json_p.is_file() or in_req) else "evidence_incomplete",
                    ev_json_rel,
                    f"Evidence receipt '{ev_json_rel}' is missing in candidate.",
                )
            if not c_md_p.is_file() and (b_md_p.is_file() or in_req or c_json_p.is_file() or c_hdr_p.is_file()):
                _add_ev_issue(
                    "evidence_removed" if (b_md_p.is_file() or in_req) else "evidence_incomplete",
                    ev_md_rel,
                    f"Evidence review note '{ev_md_rel}' is missing in candidate.",
                )

        # Validate review note content
        if c_md_text is not None:
            first_line = c_md_text.splitlines()[0] if c_md_text.splitlines() else ""
            has_target = target_id in first_line
            has_digest = bool(BINARY_DIGEST_IN_MD_RE.search(c_md_text))
            sha_checks["review_note_valid"] = has_target and has_digest
            if not (has_target and has_digest):
                _add_ev_issue(
                    "evidence_review_invalid",
                    ev_md_rel,
                    (
                        f"Evidence review note '{ev_md_rel}' must identify target '{target_id}' on line 1 "
                        "and include a 64-hex binary digest."
                    ),
                    {"has_target_on_line1": has_target, "has_binary_digest": has_digest},
                )

        # Validate candidate receipt schema, status, and SHA-256 digests
        if c_rec is not None:
            keys_got = set(c_rec.keys())
            missing_k = sorted(EVIDENCE_REQUIRED_KEYS - keys_got)
            extra_k = sorted(keys_got - EVIDENCE_REQUIRED_KEYS)
            if missing_k or extra_k:
                _add_ev_issue(
                    "evidence_receipt_invalid",
                    ev_json_rel,
                    (
                        f"Evidence receipt '{ev_json_rel}' has invalid keys "
                        f"(missing={missing_k}, unexpected={extra_k})."
                    ),
                    {"missing_keys": missing_k, "unexpected_keys": extra_k},
                )

            schema_val = c_rec.get("schema")
            if not validate_abi.is_strict_int(schema_val) or schema_val != 1:
                _add_ev_issue(
                    "evidence_receipt_invalid",
                    f"{ev_json_rel}:schema",
                    f"Evidence receipt '{ev_json_rel}' schema must be integer 1 (got {schema_val!r}).",
                )
            if c_rec.get("target_id") != target_id:
                _add_ev_issue(
                    "evidence_receipt_invalid",
                    f"{ev_json_rel}:target_id",
                    f"Evidence receipt '{ev_json_rel}' target_id='{c_rec.get('target_id')}' != '{target_id}'.",
                )
            if c_rec.get("module") != mod:
                _add_ev_issue(
                    "evidence_receipt_invalid",
                    f"{ev_json_rel}:module",
                    f"Evidence receipt '{ev_json_rel}' module='{c_rec.get('module')}' != '{mod}'.",
                )

            rec_status = c_rec.get("status")
            if rec_status != "reviewed":
                _add_ev_issue(
                    "evidence_status_downgraded",
                    f"{ev_json_rel}:status",
                    (
                        f"Evidence receipt '{ev_json_rel}' status is '{rec_status}' "
                        "(must be 'reviewed'; revoked or downgraded evidence blocks)."
                    ),
                    {"status": rec_status},
                )

            for hkey in ("target_sha256", "review_sha256", "header_sha256", "facts_sha256"):
                hval = c_rec.get(hkey)
                if not isinstance(hval, str) or not SHA256_HEX_RE.fullmatch(hval):
                    _add_ev_issue(
                        "evidence_receipt_invalid",
                        f"{ev_json_rel}:{hkey}",
                        f"Evidence receipt '{ev_json_rel}' field '{hkey}' must be a 64-char lowercase hex SHA-256.",
                    )

            # Offline SHA-256 verification against actual candidate files
            rec_t_sha = c_rec.get("target_sha256")
            if cand_target_sha is not None and isinstance(rec_t_sha, str) and SHA256_HEX_RE.fullmatch(rec_t_sha):
                ok_t = rec_t_sha == cand_target_sha
                sha_checks["target_sha256_ok"] = ok_t
                if not ok_t:
                    _add_ev_issue(
                        "evidence_hash_mismatch",
                        f"{ev_json_rel}:target_sha256",
                        (
                            f"Evidence receipt '{ev_json_rel}' target_sha256 mismatch against "
                            f"mt/abi/{target_path}/target.json "
                            f"(receipt={rec_t_sha[:16]}..., actual={cand_target_sha[:16]}...)."
                        ),
                        {"field": "target_sha256", "receipt": rec_t_sha, "actual": cand_target_sha},
                    )

            rec_r_sha = c_rec.get("review_sha256")
            if c_md_sha is not None and isinstance(rec_r_sha, str) and SHA256_HEX_RE.fullmatch(rec_r_sha):
                ok_r = rec_r_sha == c_md_sha
                sha_checks["review_sha256_ok"] = ok_r
                if not ok_r:
                    _add_ev_issue(
                        "evidence_hash_mismatch",
                        f"{ev_json_rel}:review_sha256",
                        (
                            f"Evidence receipt '{ev_json_rel}' review_sha256 mismatch against '{ev_md_rel}' "
                            f"(receipt={rec_r_sha[:16]}..., actual={c_md_sha[:16]}...)."
                        ),
                        {"field": "review_sha256", "receipt": rec_r_sha, "actual": c_md_sha},
                    )

            rec_h_sha = c_rec.get("header_sha256")
            if c_hdr_sha is not None and isinstance(rec_h_sha, str) and SHA256_HEX_RE.fullmatch(rec_h_sha):
                ok_h = rec_h_sha == c_hdr_sha
                sha_checks["header_sha256_ok"] = ok_h
                if not ok_h:
                    _add_ev_issue(
                        "evidence_hash_mismatch",
                        f"{ev_json_rel}:header_sha256",
                        (
                            f"Evidence receipt '{ev_json_rel}' header_sha256 mismatch against '{hdr_rel}' "
                            f"(receipt={rec_h_sha[:16]}..., actual={c_hdr_sha[:16]}...)."
                        ),
                        {"field": "header_sha256", "receipt": rec_h_sha, "actual": c_hdr_sha},
                    )

        # Base-vs-Candidate receipt semantic diff (ignores pure JSON whitespace/key-order formatting)
        rec_diffs: List[Dict[str, Any]] = []
        if b_rec is not None and c_rec is not None:
            rec_diffs = _diff_json_values(b_rec, c_rec, "$")
            if rec_diffs:
                ev_any_changed = True
                changed_fields = [d["path"].removeprefix("$.") for d in rec_diffs]
                _add_ev_issue(
                    "evidence_receipt_changed",
                    ev_json_rel,
                    (
                        f"Evidence receipt '{ev_json_rel}' changed in field(s): {', '.join(changed_fields)}; "
                        "receipt modifications cannot be accepted without independent review & Clang fact verification."
                    ),
                    {"changed_fields": changed_fields, "diffs": rec_diffs},
                )

        if b_md_sha is not None and c_md_sha is not None and b_md_sha != c_md_sha:
            ev_any_changed = True
            if not any(i["category"] == "evidence_hash_mismatch" for i in ev_issues):
                _add_ev_issue(
                    "evidence_note_changed",
                    ev_md_rel,
                    (
                        f"Evidence review note '{ev_md_rel}' changed "
                        f"(sha256 {b_md_sha[:12]}.. -> {c_md_sha[:12]}..)."
                    ),
                    {"base_sha256": b_md_sha, "candidate_sha256": c_md_sha},
                )

        if not in_b_any and (c_rec is not None or c_md_p.is_file()):
            ev_any_changed = True
            if presence != "first_time_evidence" and not ev_issues:
                # New evidence added on an existing target requires Clang facts verification (5B-2)
                _add_ev_issue(
                    "evidence_added_unverified_offline",
                    ev_json_rel,
                    (
                        f"New evidence receipt '{ev_json_rel}' added on existing target '{target_id}' "
                        "cannot verify facts_sha256 offline without Clang extractor."
                    ),
                )

        mod_blocking = bool(ev_issues) or c_rec_parse_failed
        if mod_blocking:
            ev_any_blocking = True

        if not c_json_p.is_file() and (b_json_p.is_file() or in_req):
            mod_status = "removed"
            ev_any_changed = True
        elif ev_issues or c_rec_parse_failed:
            mod_status = "invalid"
            ev_any_changed = True
        elif not in_b_any:
            mod_status = "added"
        elif rec_diffs or (b_md_sha != c_md_sha):
            mod_status = "changed"
        else:
            mod_status = "unchanged"

        ev_modules_out[mod] = {
            "receipt_path": ev_json_rel,
            "note_path": ev_md_rel,
            "status": mod_status,
            "blocking": mod_blocking,
            "issues": ev_issues,
            "base_receipt": b_rec,
            "candidate_receipt": c_rec,
            "receipt_field_diffs": rec_diffs,
            "base_note_sha256": b_md_sha,
            "candidate_note_sha256": c_md_sha,
            "candidate_sha256_checks": sha_checks,
        }

    ev_overall = (
        "tampered_or_revoked"
        if ev_any_blocking
        else ("changed" if ev_any_changed else "unchanged")
    )
    hdr_overall = (
        "invalid_or_changed"
        if hdr_any_blocking
        else ("changed" if hdr_any_changed else "unchanged")
    )
    return (
        {"status": ev_overall, "blocking": ev_any_blocking, "modules": ev_modules_out},
        {"status": hdr_overall, "blocking": hdr_any_blocking, "headers": hdr_modules_out},
    )


def analyze_sdk_contracts(base_root: Path, cand_root: Path) -> Dict[str, Any]:
    """
    Execute full two-tree ABI and SDK contract diff analysis.
    Never leaks absolute filesystem paths or wall-clock timestamps into the returned dict.
    """
    structural_errors: List[Dict[str, Any]] = []
    blocking_diagnostics: List[Dict[str, Any]] = []

    base_abi = base_root / "mt" / "abi"
    cand_abi = cand_root / "mt" / "abi"
    base_src = base_root / "mt" / "src"
    cand_src = cand_root / "mt" / "src"
    base_gen = base_root / "mt" / "sdk" / "generated"
    cand_gen = cand_root / "mt" / "sdk" / "generated"

    # 0. Root existence structural checks
    if not base_root.is_dir():
        structural_errors.append(
            {
                "side": "base",
                "category": "missing_root",
                "location": "base",
                "message": "Base root directory does not exist or is not a directory.",
            }
        )
    if not cand_root.is_dir():
        structural_errors.append(
            {
                "side": "candidate",
                "category": "missing_root",
                "location": "candidate",
                "message": "Candidate root directory does not exist or is not a directory.",
            }
        )
    if base_root.is_dir() and not base_abi.is_dir():
        structural_errors.append(
            {
                "side": "base",
                "category": "missing_abi_root",
                "location": "mt/abi",
                "message": "Base checkout is missing required directory mt/abi.",
            }
        )
    if cand_root.is_dir() and not cand_abi.is_dir():
        structural_errors.append(
            {
                "side": "candidate",
                "category": "missing_abi_root",
                "location": "mt/abi",
                "message": "Candidate checkout is missing required directory mt/abi.",
            }
        )

    if structural_errors:
        return _finalize_report(
            structural_errors=structural_errors,
            blocking_diagnostics=blocking_diagnostics,
            global_contracts={},
            targets_report={},
            target_paths_union=[],
        )

    # 1. Parse & compare ABI schema (`mt/abi/schema/abi_schema.json`)
    schema_rel = "mt/abi/schema/abi_schema.json"
    b_schema_p = base_abi / "schema" / "abi_schema.json"
    c_schema_p = cand_abi / "schema" / "abi_schema.json"
    b_schema_doc: Optional[Dict[str, Any]] = None
    c_schema_doc: Optional[Dict[str, Any]] = None

    for side_name, sp in (("base", b_schema_p), ("candidate", c_schema_p)):
        if not sp.is_file():
            structural_errors.append(
                {
                    "side": side_name,
                    "category": "missing_schema",
                    "location": schema_rel,
                    "message": f"Missing required ABI schema: {schema_rel}",
                }
            )
            continue
        sdoc, serr = _read_strict_json(sp, schema_rel, require_lf=True)
        if serr is not None:
            structural_errors.append(
                {"side": side_name, "category": "malformed_json", "location": schema_rel, "message": serr}
            )
            continue
        s_errs: List[str] = []
        validate_abi._validate_schema_doc(sdoc, schema_rel, s_errs)
        if s_errs:
            for se in s_errs:
                structural_errors.append(
                    {"side": side_name, "category": "invalid_schema", "location": schema_rel, "message": se}
                )
            continue
        if side_name == "base":
            b_schema_doc = sdoc
        else:
            c_schema_doc = sdoc

    abi_schema_report: Dict[str, Any] = {"status": "unchanged", "blocking": False, "diffs": []}
    if b_schema_doc is not None and c_schema_doc is not None:
        s_diffs = _diff_json_values(b_schema_doc, c_schema_doc, "$")
        if s_diffs:
            abi_schema_report = {"status": "changed", "blocking": True, "diffs": s_diffs}
            blocking_diagnostics.append(
                {
                    "target_path": "<global>",
                    "target_id": None,
                    "surface": "abi_schema",
                    "category": "abi_schema_changed",
                    "location": schema_rel,
                    "summary": f"Canonical ABI schema '{schema_rel}' changed semantically ({len(s_diffs)} diff(s)).",
                    "affected_consumers": [],
                    "affected_candidate_consumers": [],
                    "details": {"diffs": s_diffs},
                }
            )
    elif structural_errors:
        abi_schema_report = {"status": "parse_error", "blocking": False, "diffs": []}

    # 2. Load common contracts from both trees
    b_common_files, b_common_contracts = _load_common_contract_docs(base_abi, "base", structural_errors)
    c_common_files, c_common_contracts = _load_common_contract_docs(cand_abi, "candidate", structural_errors)

    # Also build validate_abi CommonContractSpec dict for candidate target checks
    c_common_spec_errs: List[str] = []
    c_common_specs = (
        validate_abi._validate_common_contracts(cand_abi / "common", cand_abi, c_common_spec_errs)
        if (cand_abi / "common").is_dir()
        else {}
    )
    for err_s in c_common_spec_errs:
        blocking_diagnostics.append(
            {
                "target_path": "<global>",
                "target_id": None,
                "surface": "common_contracts",
                "category": "common_contract_invalid",
                "location": "mt/abi/common",
                "summary": f"Candidate common contract validation failed: {err_s}",
                "affected_consumers": [],
                "affected_candidate_consumers": [],
                "details": {"error": err_s},
            }
        )

    # 3. Enumerate union of targets across `$B/mt/abi` and `$C/mt/abi`
    base_target_paths, base_unexpected = _enumerate_target_paths(base_abi)
    cand_target_paths, cand_unexpected = _enumerate_target_paths(cand_abi)
    if not base_target_paths:
        structural_errors.append(
            {
                "side": "base",
                "category": "no_targets_found",
                "location": "mt/abi",
                "message": "Base mt/abi contains zero target directories.",
            }
        )
    for u in cand_unexpected:
        blocking_diagnostics.append(
            {
                "target_path": "<global>",
                "target_id": None,
                "surface": "candidate_validation",
                "category": "unexpected_abi_root_entry",
                "location": u,
                "summary": f"Unexpected entry in candidate ABI tree: {u}",
                "affected_consumers": [],
                "affected_candidate_consumers": [],
                "details": {"entry": u},
            }
        )

    target_paths_union = sorted(set(base_target_paths) | set(cand_target_paths))

    # 4. Pre-parse all target.json and layouts/*.json on both sides
    base_tdocs: Dict[str, Optional[Dict[str, Any]]] = {}
    base_ldocs: Dict[str, Dict[str, Dict[str, Any]]] = {}
    cand_tdocs: Dict[str, Optional[Dict[str, Any]]] = {}
    cand_ldocs: Dict[str, Dict[str, Dict[str, Any]]] = {}

    for tpath in target_paths_union:
        if tpath in base_target_paths:
            td, lds = _preparse_target_dir(base_abi, tpath, "base", structural_errors)
            base_tdocs[tpath] = td
            base_ldocs[tpath] = lds
        if tpath in cand_target_paths:
            td, lds = _preparse_target_dir(cand_abi, tpath, "candidate", structural_errors)
            cand_tdocs[tpath] = td
            cand_ldocs[tpath] = lds

    # Build map of common_contract semantic_id -> affected targets & records
    contract_usage_map: Dict[str, Dict[str, List[str]]] = collections.defaultdict(
        lambda: {"targets": [], "records": []}
    )
    for tpath, ldocs_map in list(base_ldocs.items()) + list(cand_ldocs.items()):
        for ldoc in ldocs_map.values():
            for rec in ldoc.get("records", []):
                if isinstance(rec, dict) and isinstance(rec.get("common_contract"), str):
                    cc = rec["common_contract"]
                    if tpath not in contract_usage_map[cc]["targets"]:
                        contract_usage_map[cc]["targets"].append(tpath)
                    rsem = rec.get("semantic_id")
                    if isinstance(rsem, str):
                        label = f"{tpath}:{rsem}"
                        if label not in contract_usage_map[cc]["records"]:
                            contract_usage_map[cc]["records"].append(label)

    # Compare common contracts semantically
    common_contracts_report = _compare_common_contracts(
        b_common_files,
        b_common_contracts,
        c_common_files,
        c_common_contracts,
        contract_usage_map,
        blocking_diagnostics,
    )

    # Compare shared SDK headers
    shared_sdk_headers_report = _compare_shared_sdk_headers(base_root, cand_root, blocking_diagnostics)

    # Check duplicate target_ids across candidate target paths
    cand_tid_to_paths: Dict[str, List[str]] = collections.defaultdict(list)
    for tpath in cand_target_paths:
        td = cand_tdocs.get(tpath)
        if td is not None and isinstance(td.get("target_id"), str):
            cand_tid_to_paths[td["target_id"]].append(tpath)

    # Load diff_abi TargetSpecs for all parseable base and candidate targets
    base_specs: Dict[str, Optional[validate_abi.TargetSpec]] = {}
    base_load_errs: Dict[str, Optional[str]] = {}
    cand_specs: Dict[str, Optional[validate_abi.TargetSpec]] = {}
    cand_load_errs: Dict[str, Optional[str]] = {}
    cand_ev_prov_only_errs: Set[str] = set()
    cand_path_issues: Dict[str, List[Dict[str, Any]]] = {}

    for tpath in target_paths_union:
        if tpath in base_target_paths and base_tdocs.get(tpath) is not None:
            try:
                base_specs[tpath] = diff_abi.load_target_for_diff(base_abi / Path(tpath))
                base_load_errs[tpath] = None
            except diff_abi.AbiDiffError as exc:
                err_msg = _sanitize_paths(str(exc), base_root, cand_root)
                base_specs[tpath] = None
                base_load_errs[tpath] = err_msg
                structural_errors.append(
                    {
                        "side": "base",
                        "category": "target_parse_error",
                        "location": f"mt/abi/{tpath}",
                        "message": err_msg,
                    }
                )
        if tpath in cand_target_paths and cand_tdocs.get(tpath) is not None:
            p_issues = _check_target_path_consistency(tpath, cand_tdocs[tpath], cand_ldocs.get(tpath, {}))
            cand_path_issues[tpath] = p_issues
            try:
                cand_specs[tpath] = diff_abi.load_target_for_diff(cand_abi / Path(tpath))
                cand_load_errs[tpath] = None
            except diff_abi.AbiDiffError as exc:
                err_msg = _sanitize_paths(str(exc), base_root, cand_root)
                cand_specs[tpath] = None
                cand_load_errs[tpath] = err_msg
                # Only treat load_target_for_diff failure as a structural error (exit 2)
                # if it was NOT already caused by a path/arch/platform/target_id identity mismatch
                # or a semantic layout evidence/provenance violation (reported as exit 1)!
                if _is_semantic_ev_prov_load_error(err_msg):
                    cand_ev_prov_only_errs.add(tpath)
                elif not p_issues:
                    structural_errors.append(
                        {
                            "side": "candidate",
                            "category": "target_parse_error",
                            "location": f"mt/abi/{tpath}",
                            "message": err_msg,
                        }
                    )

    # Build candidate TargetSpecs map keyed by target_id for source scanning & codegen checks
    cand_specs_by_tid: Dict[str, validate_abi.TargetSpec] = {}
    for tpath in cand_target_paths:
        sp = cand_specs.get(tpath)
        if sp is not None and sp.target_id not in cand_specs_by_tid:
            cand_specs_by_tid[sp.target_id] = sp

    # Scan mt/src for non-verified layout references and interface includes
    cand_non_ver_src_refs = _scan_src_non_verified_layout_refs(cand_src, cand_specs_by_tid)
    cand_iface_includes = _scan_src_interface_includes(cand_src)
    if base_src.is_dir() and cand_src.is_dir() and base_src.resolve() == cand_src.resolve():
        base_iface_includes = cand_iface_includes
    else:
        base_iface_includes = _scan_src_interface_includes(base_src)

    # Run whole-tree candidate validate_abi & reconcile_source_consumers (avoid redundant double scan)
    cand_validate_abi_ok = True
    cand_validate_abi_errors: List[str] = []
    if not structural_errors:
        try:
            validate_abi.load_and_validate_abi(cand_abi, cand_src if cand_src.is_dir() else None)
        except validate_abi.AbiValidationError as exc:
            cand_validate_abi_ok = False
            cand_validate_abi_errors = [_sanitize_paths(e, base_root, cand_root) for e in exc.errors]

    cand_src_reconcile_errors: List[str] = []
    if (not cand_validate_abi_ok or structural_errors) and cand_src.is_dir() and cand_specs_by_tid:
        raw_rec_errs: List[str] = []
        validate_abi.reconcile_source_consumers(cand_src, cand_specs_by_tid, raw_rec_errs)
        cand_src_reconcile_errors = [_sanitize_paths(e, base_root, cand_root) for e in raw_rec_errs]

    # Read-only check of candidate mt/sdk/generated against candidate mt/abi
    exp_gen_map, exp_gen_manifest, cand_gen_drift_all = _check_generated_tree_readonly(
        cand_specs_by_tid, cand_gen
    )

    # Check verify_sdk_interfaces.inventory / check_consumers when evidence tree exists
    enforce_required_inventory = (base_root / "mt" / "sdk" / "evidence").is_dir() or (
        cand_root / "mt" / "sdk" / "evidence"
    ).is_dir()
    iface_inv_ok = True
    iface_inv_errors: List[str] = []
    iface_cons_ok = True
    iface_cons_errors: List[str] = []
    if enforce_required_inventory and cand_src.is_dir():
        try:
            verify_sdk_interfaces.check_consumers(cand_root)
        except (ValueError, OSError) as exc:
            iface_cons_ok = False
            iface_cons_errors.append(_sanitize_paths(str(exc), base_root, cand_root))
        try:
            verify_sdk_interfaces.inventory(cand_root)
        except (ValueError, OSError) as exc:
            iface_inv_ok = False
            iface_inv_errors.append(_sanitize_paths(str(exc), base_root, cand_root))

    # 5. Per-target comprehensive comparison
    targets_report: Dict[str, Any] = {}
    cand_valid_tids_for_gen: Set[str] = set()
    first_time_tids: Set[str] = set()
    additive_only_tids: Set[str] = set()

    for tpath in target_paths_union:
        in_b = tpath in base_target_paths
        in_c = tpath in cand_target_paths
        target_blocking: List[Dict[str, Any]] = []

        if in_b and not in_c:
            presence = "target_removed"
        elif not in_b and in_c:
            presence = "first_time_evidence"
        else:
            presence = "present_in_both"

        b_tdoc = base_tdocs.get(tpath)
        c_tdoc = cand_tdocs.get(tpath)
        b_spec = base_specs.get(tpath)
        c_spec = cand_specs.get(tpath)

        path_parts = tpath.split("/")
        canonical_tid = f"{path_parts[0]}_{path_parts[1]}" if len(path_parts) == 2 else tpath.replace("/", "_")
        b_tid = b_tdoc.get("target_id") if isinstance(b_tdoc, dict) else None
        c_tid = c_tdoc.get("target_id") if isinstance(c_tdoc, dict) else None
        effective_tid = c_tid or b_tid or canonical_tid
        if presence == "first_time_evidence" and isinstance(c_tid, str):
            first_time_tids.add(c_tid)
        if in_c and isinstance(c_tid, str):
            cand_valid_tids_for_gen.add(c_tid)

        # ---- (A) Target presence: target_removed ----
        if presence == "target_removed":
            b_consumers = sorted({m for r in (b_spec.records.values() if b_spec else ()) for m in r.consumers})
            b_cand_consumers = sorted(
                {m for r in (b_spec.records.values() if b_spec else ()) for m in r.candidate_consumers}
            )
            b_rec_ids = sorted(b_spec.records.keys()) if b_spec else []
            target_blocking.append(
                {
                    "target_path": tpath,
                    "target_id": b_tid,
                    "surface": "target_presence",
                    "category": "target_removed",
                    "location": f"mt/abi/{tpath}",
                    "summary": (
                        f"Target '{tpath}' (target_id='{b_tid}', {len(b_rec_ids)} layout record(s)) "
                        "present in base was deleted in candidate."
                    ),
                    "affected_consumers": b_consumers,
                    "affected_candidate_consumers": b_cand_consumers,
                    "details": {
                        "base_target_id": b_tid,
                        "removed_records": b_rec_ids,
                        "affected_consumers": b_consumers,
                        "affected_candidate_consumers": b_cand_consumers,
                    },
                }
            )

            # Check generated header & evidence/interface header fate for removed target
            gen_rel = f"{effective_tid}/layouts.g.h"
            b_gen_p = base_gen / Path(gen_rel)
            c_gen_p = cand_gen / Path(gen_rel)
            gen_files_info: List[Dict[str, Any]] = []
            if b_gen_p.is_file() or c_gen_p.is_file():
                b_g_sha = _sha256_bytes(b_gen_p.read_bytes()) if b_gen_p.is_file() else None
                c_g_sha = _sha256_bytes(c_gen_p.read_bytes()) if c_gen_p.is_file() else None
                gen_files_info.append(
                    {
                        "rel_path": f"mt/sdk/generated/{gen_rel}",
                        "status": "removed" if (b_gen_p.is_file() and not c_gen_p.is_file()) else "stale_present",
                        "base_sha256": b_g_sha,
                        "candidate_sha256": c_g_sha,
                        "expected_candidate_sha256": None,
                        "matches_candidate_abi": False,
                    }
                )
            ev_rep, hdr_rep = _analyze_target_evidence_and_interfaces(
                base_root=base_root,
                cand_root=cand_root,
                target_path=tpath,
                target_id=effective_tid,
                cand_target_doc=None,
                presence=presence,
                enforce_required_inventory=enforce_required_inventory,
                structural_errors=structural_errors,
                target_blocking=target_blocking,
            )

            b_to_b_dict = None
            b_to_b_rc = 2
            if b_spec is not None:
                bb_rep = diff_abi.compute_abi_diff(b_spec, b_spec)
                b_to_b_dict = bb_rep.to_dict()
                b_to_b_rc = 1 if bb_rep.blocking_count > 0 else 0

            blocking_diagnostics.extend(target_blocking)
            targets_report[tpath] = {
                "target_path": tpath,
                "presence": presence,
                "base_target_id": b_tid,
                "candidate_target_id": None,
                "blocking_count": len(target_blocking),
                "blocking_diagnostics": target_blocking,
                "target_identity": {
                    "status": "removed",
                    "blocking": True,
                    "path_consistency_errors": [],
                    "base": b_tdoc,
                    "candidate": None,
                    "field_diffs": [],
                },
                "layout_diff": {
                    "base_to_base": {
                        "return_code": b_to_b_rc,
                        "error": base_load_errs.get(tpath),
                        "raw_diff_abi": b_to_b_dict,
                    },
                    "base_to_candidate": None,
                    "candidate_self": None,
                },
                "layout_evidence_provenance": {
                    "status": "unavailable",
                    "blocking": False,
                    "change_count": 0,
                    "blocking_count": 0,
                    "non_blocking_count": 0,
                    "changes": [],
                },
                "generated_headers": {
                    "status": "removed",
                    "blocking": True,
                    "candidate_matches_abi": False,
                    "candidate_drift_issues": [f"Target '{tpath}' was removed in candidate."],
                    "files": gen_files_info,
                },
                "evidence": ev_rep,
                "interface_headers": hdr_rep,
                "consumers": {
                    "status": "target_removed",
                    "blocking": True,
                    "manifest_consumer_diffs": [],
                    "wired_unverified_records": [],
                    "layout_src_reconciliation_errors": [],
                    "interface_src_includes_base": base_iface_includes.get(effective_tid, []),
                    "interface_src_includes_candidate": cand_iface_includes.get(effective_tid, []),
                    "interface_consumer_diffs": [],
                    "affected_consumers": b_consumers,
                    "affected_candidate_consumers": b_cand_consumers,
                },
            }
            continue

        # ---- (B) Target identity & path consistency (present_in_both or first_time_evidence) ----
        p_issues = list(cand_path_issues.get(tpath, []))
        if isinstance(c_tid, str) and len(cand_tid_to_paths.get(c_tid, [])) > 1:
            p_issues.append(
                {
                    "kind": "duplicate_target_id",
                    "location": f"mt/abi/{tpath}/target.json:target_id",
                    "message": (
                        f"Same-name wrong-target: duplicate target_id '{c_tid}' declared in multiple paths: "
                        f"{sorted(cand_tid_to_paths[c_tid])}"
                    ),
                }
            )

        id_field_diffs: List[Dict[str, Any]] = []
        id_blocking = False
        if p_issues:
            id_blocking = True
            for pi in p_issues:
                target_blocking.append(
                    {
                        "target_path": tpath,
                        "target_id": c_tid,
                        "surface": "target_identity",
                        "category": "same_name_wrong_target",
                        "location": pi["location"],
                        "summary": pi["message"],
                        "affected_consumers": [],
                        "affected_candidate_consumers": [],
                        "details": pi,
                    }
                )

        if presence == "present_in_both" and b_tdoc is not None and c_tdoc is not None:
            id_field_diffs = _diff_json_values(b_tdoc, c_tdoc, "$")
            if id_field_diffs:
                id_blocking = True
                # Check if target_id / platform / arch changed (same_name_wrong_target) vs metadata/binary_identity
                core_wrong = any(
                    d["path"] in ("$.target_id", "$.platform", "$.arch", "$.binary_identity.format")
                    for d in id_field_diffs
                )
                cat = "same_name_wrong_target" if core_wrong else "target_identity_changed"
                changed_paths = [d["path"] for d in id_field_diffs]
                target_blocking.append(
                    {
                        "target_path": tpath,
                        "target_id": c_tid,
                        "surface": "target_identity",
                        "category": cat,
                        "location": f"mt/abi/{tpath}/target.json",
                        "summary": (
                            f"Target identity for '{tpath}' changed in field(s): "
                            f"{', '.join(changed_paths)}."
                        ),
                        "affected_consumers": [],
                        "affected_candidate_consumers": [],
                        "details": {
                            "base_target_id": b_tid,
                            "candidate_target_id": c_tid,
                            "field_diffs": id_field_diffs,
                        },
                    }
                )

        if c_tdoc is None:
            id_status = "parse_error"
        elif p_issues or any(
            d["path"] in ("$.target_id", "$.platform", "$.arch", "$.binary_identity.format")
            for d in id_field_diffs
        ):
            id_status = "wrong_target"
        elif presence == "first_time_evidence":
            id_status = "first_time_evidence"
        elif id_field_diffs:
            id_status = "changed"
        else:
            id_status = "unchanged"

        # ---- (C) Layout Diff: B->B, B->C, C->C, C self-validation, non-verified records ----
        b_to_b_block: Optional[Dict[str, Any]] = None
        if presence == "present_in_both":
            if b_spec is not None:
                bb_rep = diff_abi.compute_abi_diff(b_spec, b_spec)
                b_to_b_block = {
                    "return_code": 1 if bb_rep.blocking_count > 0 else 0,
                    "error": None,
                    "raw_diff_abi": bb_rep.to_dict(),
                }
            else:
                b_to_b_block = {
                    "return_code": 2,
                    "error": base_load_errs.get(tpath),
                    "raw_diff_abi": None,
                }

        b_to_c_block: Optional[Dict[str, Any]] = None
        bc_rep: Optional[diff_abi.AbiDiffReport] = None
        if presence == "present_in_both":
            if b_spec is not None and c_spec is not None:
                bc_rep = diff_abi.compute_abi_diff(b_spec, c_spec)
                bc_rc = 1 if bc_rep.blocking_count > 0 else 0
                traceable = _enrich_layout_findings(bc_rep, b_spec, c_spec, tpath)
                b_to_c_block = {
                    "return_code": bc_rc,
                    "error": None,
                    "raw_diff_abi": bc_rep.to_dict(),
                    "traceable_findings": traceable,
                }
                for tf in traceable:
                    if tf["blocking"]:
                        loc = tf["candidate_location"] or tf["base_location"] or f"mt/abi/{tpath}"
                        target_blocking.append(
                            {
                                "target_path": tpath,
                                "target_id": c_tid,
                                "surface": "layout",
                                "category": tf["category"],
                                "location": loc,
                                "summary": tf["summary"],
                                "affected_consumers": tf["consumers"],
                                "affected_candidate_consumers": tf["candidate_consumers"],
                                "details": {
                                    "scope": tf["scope"],
                                    "record_semantic_id": tf["record_semantic_id"],
                                    "semantic_id": tf["semantic_id"],
                                    "blocks_codegen": tf["blocks_codegen"],
                                    "finding_details": tf["details"],
                                    "base_location": tf["base_location"],
                                    "candidate_location": tf["candidate_location"],
                                    "base_evidence": tf["base_evidence"],
                                    "candidate_evidence": tf["candidate_evidence"],
                                },
                            }
                        )
            else:
                b_to_c_block = {
                    "return_code": 2,
                    "error": cand_load_errs.get(tpath) or base_load_errs.get(tpath),
                    "raw_diff_abi": None,
                    "traceable_findings": [],
                }

        # Independent layout records[].evidence and records[].provenance diff (not gated on diff_abi findings)
        if presence == "present_in_both":
            if b_spec is not None and c_spec is not None:
                layout_ev_prov_report = _compare_layout_evidence_and_provenance(b_spec, c_spec, tpath)
            elif b_spec is not None and tpath in cand_ev_prov_only_errs and cand_ldocs.get(tpath):
                layout_ev_prov_report = _compare_layout_evidence_and_provenance_maps(
                    _extract_ev_prov_from_spec(b_spec, tpath),
                    _extract_ev_prov_from_ldocs(cand_ldocs[tpath]),
                )
            else:
                layout_ev_prov_report = {
                    "status": "unavailable",
                    "blocking": False,
                    "change_count": 0,
                    "blocking_count": 0,
                    "non_blocking_count": 0,
                    "changes": [],
                }
            for ch in layout_ev_prov_report["changes"]:
                if ch["blocking"]:
                    target_blocking.append(
                        {
                            "target_path": tpath,
                            "target_id": c_tid,
                            "surface": "layout_evidence",
                            "category": ch["category"],
                            "location": ch["location"],
                            "summary": ch["summary"],
                            "affected_consumers": ch["affected_consumers"],
                            "affected_candidate_consumers": ch["affected_candidate_consumers"],
                            "details": ch,
                        }
                    )
        else:
            layout_ev_prov_report = {
                "status": "first_time_evidence",
                "blocking": False,
                "change_count": 0,
                "blocking_count": 0,
                "non_blocking_count": 0,
                "changes": [],
            }

        # Candidate self-status (C->C + validate_abi per-target + non-verified records)
        c_self_raw: Optional[Dict[str, Any]] = None
        c_self_rc = 2
        if c_spec is not None:
            cc_rep = diff_abi.compute_abi_diff(c_spec, c_spec)
            c_self_raw = cc_rep.to_dict()
            c_self_rc = 1 if cc_rep.blocking_count > 0 else 0

        c_target_val_errs: List[str] = []
        if c_tdoc is not None:
            validate_abi.load_single_target_dir(
                cand_abi / Path(tpath),
                diag_root=cand_abi,
                common_contracts=c_common_specs if c_common_specs else None,
                src_dir=cand_src if cand_src.is_dir() else None,
                enforce_platform_dir_match=True,
                enforce_status_consumer_gate=True,
                errors=c_target_val_errs,
            )
        c_target_val_ok = len(c_target_val_errs) == 0
        if not c_target_val_ok:
            for verr in c_target_val_errs:
                # Skip duplicating exact path errors already surfaced as same_name_wrong_target
                target_blocking.append(
                    {
                        "target_path": tpath,
                        "target_id": c_tid,
                        "surface": "candidate_validation",
                        "category": "candidate_target_validation_failed",
                        "location": f"mt/abi/{tpath}",
                        "summary": f"Candidate validate_abi failure on '{tpath}': {verr}",
                        "affected_consumers": [],
                        "affected_candidate_consumers": [],
                        "details": {"error": verr},
                    }
                )

        # Non-verified records inventory & wired-to-production check
        non_verified_records: List[Dict[str, Any]] = []
        wired_unverified_records: List[Dict[str, Any]] = []
        first_time_records: List[Dict[str, Any]] = []
        if c_spec is not None:
            for sem_id, rec in sorted(c_spec.records.items()):
                rec_loc = f"mt/abi/{tpath}/{rec.source_rel_path}:{sem_id}"
                if presence == "first_time_evidence":
                    first_time_records.append(
                        {
                            "semantic_id": sem_id,
                            "cpp_name": rec.cpp_name,
                            "status": rec.status,
                            "blocks_codegen": rec.status != "verified",
                            "min_readable_size": rec.min_readable_size,
                            "known_exact_size": rec.known_exact_size,
                            "field_count": len(rec.fields),
                            "consumers": list(rec.consumers),
                            "candidate_consumers": list(rec.candidate_consumers),
                            "evidence_count": len(rec.evidence),
                            "location": rec_loc,
                        }
                    )
                if rec.status != "verified":
                    src_refs = cand_non_ver_src_refs.get((c_spec.target_id, sem_id), [])
                    wired = bool(rec.consumers) or bool(rec.consumer_contracts) or bool(src_refs)
                    nv_entry = {
                        "semantic_id": sem_id,
                        "cpp_name": rec.cpp_name,
                        "status": rec.status,
                        "blocks_codegen": True,
                        "consumers": list(rec.consumers),
                        "candidate_consumers": list(rec.candidate_consumers),
                        "src_references": src_refs,
                        "wired_to_production": wired,
                        "location": rec_loc,
                    }
                    non_verified_records.append(nv_entry)
                    if wired:
                        wired_unverified_records.append(nv_entry)
                        src_loc_str = (
                            f"{src_refs[0]['file']}:{src_refs[0]['line']}" if src_refs else rec_loc
                        )
                        affected_mods = sorted(
                            set(rec.consumers) | {sr["module"] for sr in src_refs}
                        )
                        target_blocking.append(
                            {
                                "target_path": tpath,
                                "target_id": c_spec.target_id,
                                "surface": "consumers",
                                "category": "unverified_layout_wired",
                                "location": src_loc_str,
                                "summary": (
                                    f"Non-verified record '{sem_id}' (status='{rec.status}') on '{c_spec.target_id}' "
                                    f"is wired to production consumer(s) {affected_mods} "
                                    f"(manifest consumers={list(rec.consumers)}, src_refs={len(src_refs)})."
                                ),
                                "affected_consumers": affected_mods,
                                "affected_candidate_consumers": list(rec.candidate_consumers),
                                "details": nv_entry,
                            }
                        )

        # Determine if B->C layout changes on this target are purely additive (verified records/fields added only)
        if (
            presence == "present_in_both"
            and bc_rep is not None
            and bc_rep.blocking_count == 0
            and not layout_ev_prov_report["blocking"]
            and not id_blocking
            and c_target_val_ok
            and bc_rep.category_counts["added"] > 0
            and all(
                bc_rep.category_counts[cat] == 0
                for cat in (
                    "removed",
                    "offset_changed",
                    "type_or_width_changed",
                    "access_or_semantics_changed",
                    "evidence_conflict",
                )
            )
            and isinstance(c_tid, str)
        ):
            additive_only_tids.add(c_tid)

        # ---- (D) Generated SDK Headers (`mt/sdk/generated/<target_id>/*.g.h`) ----
        gen_rel_key = f"{effective_tid}/layouts.g.h"
        b_gen_dir_t = base_gen / effective_tid
        c_gen_dir_t = cand_gen / effective_tid
        b_gen_names = (
            {p.name for p in b_gen_dir_t.iterdir() if p.is_file()}
            if b_gen_dir_t.is_dir()
            else set()
        )
        c_gen_names = (
            {p.name for p in c_gen_dir_t.iterdir() if p.is_file()}
            if c_gen_dir_t.is_dir()
            else set()
        )
        all_gen_names = sorted(b_gen_names | c_gen_names | {"layouts.g.h"})

        t_gen_drift: List[str] = []
        gen_files_list: List[Dict[str, Any]] = []
        gen_blocking = False
        gen_changed = False

        for gname in all_gen_names:
            rel_under_gen = f"{effective_tid}/{gname}"
            full_rel = f"mt/sdk/generated/{rel_under_gen}"
            bp = b_gen_dir_t / gname
            cp = c_gen_dir_t / gname
            b_bytes = bp.read_bytes() if bp.is_file() else None
            c_bytes = cp.read_bytes() if cp.is_file() else None
            exp_bytes = exp_gen_map.get(rel_under_gen)

            matches_abi: Optional[bool] = None
            if exp_bytes is not None:
                matches_abi = c_bytes == exp_bytes
                if not matches_abi:
                    if c_bytes is None:
                        t_gen_drift.append(f"missing generated header: {full_rel}")
                    else:
                        t_gen_drift.append(
                            f"generated header '{full_rel}' does not match candidate mt/abi "
                            f"(expected sha256={_sha256_bytes(exp_bytes)[:16]}..., "
                            f"got {_sha256_bytes(c_bytes)[:16]}...)"
                        )
            elif gname != "layouts.g.h" and c_bytes is not None:
                matches_abi = False
                t_gen_drift.append(f"unexpected file in generated target dir: {full_rel}")

            if b_bytes is None and c_bytes is None:
                if gname == "layouts.g.h":
                    fstatus = "missing_in_both"
                else:
                    continue
            elif b_bytes is not None and c_bytes is None:
                fstatus = "removed"
                gen_changed = True
                gen_blocking = True
                target_blocking.append(
                    {
                        "target_path": tpath,
                        "target_id": effective_tid,
                        "surface": "generated_headers",
                        "category": "generated_header_removed",
                        "location": full_rel,
                        "summary": f"Generated SDK header '{full_rel}' was removed in candidate.",
                        "affected_consumers": [],
                        "affected_candidate_consumers": [],
                        "details": {"base_sha256": _sha256_bytes(b_bytes)},
                    }
                )
            elif b_bytes is None and c_bytes is not None:
                fstatus = "added"
                gen_changed = True
                if presence != "first_time_evidence":
                    gen_blocking = True
                    target_blocking.append(
                        {
                            "target_path": tpath,
                            "target_id": effective_tid,
                            "surface": "generated_headers",
                            "category": "generated_header_unexpected",
                            "location": full_rel,
                            "summary": f"Unexpected generated SDK header '{full_rel}' added on existing target.",
                            "affected_consumers": [],
                            "affected_candidate_consumers": [],
                            "details": {"candidate_sha256": _sha256_bytes(c_bytes)},
                        }
                    )
            else:
                assert b_bytes is not None and c_bytes is not None
                if b_bytes != c_bytes:
                    fstatus = "modified"
                    gen_changed = True
                    diff_sum = _unified_diff_summary(
                        b_bytes.decode("utf-8", errors="replace"),
                        c_bytes.decode("utf-8", errors="replace"),
                        full_rel,
                    )
                    explained_additive = (
                        effective_tid in additive_only_tids and matches_abi is True
                    )
                    if not explained_additive:
                        gen_blocking = True
                        target_blocking.append(
                            {
                                "target_path": tpath,
                                "target_id": effective_tid,
                                "surface": "generated_headers",
                                "category": (
                                    "generated_header_drift"
                                    if matches_abi is False
                                    else "generated_header_changed"
                                ),
                                "location": full_rel,
                                "summary": (
                                    f"Generated SDK header '{full_rel}' changed "
                                    f"(+{diff_sum['added_lines']}/-{diff_sum['removed_lines']} lines, "
                                    f"matches_candidate_abi={matches_abi})."
                                ),
                                "affected_consumers": (
                                    list(bc_rep.affected_consumers) if bc_rep else []
                                ),
                                "affected_candidate_consumers": (
                                    list(bc_rep.affected_candidate_consumers) if bc_rep else []
                                ),
                                "details": {
                                    "base_sha256": _sha256_bytes(b_bytes),
                                    "candidate_sha256": _sha256_bytes(c_bytes),
                                    "matches_candidate_abi": matches_abi,
                                    "diff_summary": diff_sum,
                                },
                            }
                        )
                else:
                    fstatus = "unchanged"
                    diff_sum = None

            if fstatus != "modified":
                diff_sum = None

            gen_files_list.append(
                {
                    "rel_path": full_rel,
                    "status": fstatus,
                    "base_sha256": _sha256_bytes(b_bytes) if b_bytes is not None else None,
                    "candidate_sha256": _sha256_bytes(c_bytes) if c_bytes is not None else None,
                    "expected_candidate_sha256": (
                        _sha256_bytes(exp_bytes) if exp_bytes is not None else None
                    ),
                    "matches_candidate_abi": matches_abi,
                    "diff_summary": diff_sum,
                }
            )

        if t_gen_drift:
            gen_blocking = True
            for dmsg in t_gen_drift:
                if not any(
                    d["surface"] == "generated_headers"
                    and d["category"] == "generated_header_drift"
                    and gen_rel_key in d["location"]
                    for d in target_blocking
                ):
                    target_blocking.append(
                        {
                            "target_path": tpath,
                            "target_id": effective_tid,
                            "surface": "generated_headers",
                            "category": "generated_header_drift",
                            "location": f"mt/sdk/generated/{gen_rel_key}",
                            "summary": dmsg,
                            "affected_consumers": [],
                            "affected_candidate_consumers": [],
                            "details": {"drift": dmsg},
                        }
                    )

        gen_status = (
            "drift"
            if t_gen_drift
            else (
                "added_first_time_evidence"
                if (presence == "first_time_evidence" and not gen_blocking)
                else ("changed" if gen_changed else "unchanged")
            )
        )

        # ---- (E) Evidence & Receipts + Target Interface Headers ----
        ev_rep, hdr_rep = _analyze_target_evidence_and_interfaces(
            base_root=base_root,
            cand_root=cand_root,
            target_path=tpath,
            target_id=effective_tid,
            cand_target_doc=c_tdoc,
            presence=presence,
            enforce_required_inventory=enforce_required_inventory,
            structural_errors=structural_errors,
            target_blocking=target_blocking,
        )

        # ---- (F) Consumer Declarations & mt/src Wiring ----
        manifest_cons_diffs = (
            _compare_manifest_consumers(b_spec, c_spec, tpath)
            if (presence == "present_in_both" and b_spec is not None and c_spec is not None)
            else []
        )

        # Filter reconcile_source_consumers errors belonging to this target
        t_src_rec_errs = [
            err
            for err in cand_src_reconcile_errors
            if (effective_tid in err) or (tpath in err)
        ]
        for rerr in t_src_rec_errs:
            target_blocking.append(
                {
                    "target_path": tpath,
                    "target_id": effective_tid,
                    "surface": "consumers",
                    "category": "layout_consumer_reconciliation_failed",
                    "location": f"mt/abi/{tpath}",
                    "summary": rerr,
                    "affected_consumers": [],
                    "affected_candidate_consumers": [],
                    "details": {"error": rerr},
                }
            )

        # Compare mt/src interface header includes for this target (comment-stripped!)
        b_inc = base_iface_includes.get(effective_tid, [])
        c_inc = cand_iface_includes.get(effective_tid, [])
        b_inc_counter = collections.Counter((r["file"], r["module"]) for r in b_inc)
        c_inc_counter = collections.Counter((r["file"], r["module"]) for r in c_inc)
        iface_cons_diffs: List[Dict[str, Any]] = []
        for pair in sorted(set(b_inc_counter.keys()) | set(c_inc_counter.keys())):
            bcnt = b_inc_counter[pair]
            ccnt = c_inc_counter[pair]
            if bcnt != ccnt:
                src_file, mod_name = pair
                iface_cons_diffs.append(
                    {
                        "file": src_file,
                        "module": mod_name,
                        "base_count": bcnt,
                        "candidate_count": ccnt,
                    }
                )
                target_blocking.append(
                    {
                        "target_path": tpath,
                        "target_id": effective_tid,
                        "surface": "consumers",
                        "category": "interface_consumer_drift",
                        "location": src_file,
                        "summary": (
                            f"Interface header consumer include changed for '{effective_tid}/{mod_name}' "
                            f"in '{src_file}' (count {bcnt} -> {ccnt})."
                        ),
                        "affected_consumers": [Path(src_file).stem],
                        "affected_candidate_consumers": [],
                        "details": {
                            "file": src_file,
                            "module": mod_name,
                            "base_count": bcnt,
                            "candidate_count": ccnt,
                        },
                    }
                )

        # Also flag any non-canonical relative include (e.g. ../sdk/include/mts_sdk/...) on C
        for inc_item in c_inc:
            if not inc_item["is_canonical_include"]:
                target_blocking.append(
                    {
                        "target_path": tpath,
                        "target_id": effective_tid,
                        "surface": "consumers",
                        "category": "interface_consumer_non_canonical_include",
                        "location": f"{inc_item['file']}:{inc_item['line']}",
                        "summary": (
                            f"Non-canonical interface include '{inc_item['include_raw']}' in "
                            f"{inc_item['file']}:{inc_item['line']} bypasses canonical mts_sdk/<target>/<mod>.h form."
                        ),
                        "affected_consumers": [Path(inc_item["file"]).stem],
                        "affected_candidate_consumers": [],
                        "details": inc_item,
                    }
                )

        cons_blocking = bool(wired_unverified_records) or bool(t_src_rec_errs) or bool(
            iface_cons_diffs
        ) or any(not r["is_canonical_include"] for r in c_inc)
        cons_status = (
            "violation"
            if cons_blocking
            else ("changed" if manifest_cons_diffs else "unchanged")
        )

        # Collect affected consumers for this target
        t_affected_cons: Set[str] = set()
        t_affected_cand_cons: Set[str] = set()
        if bc_rep is not None:
            t_affected_cons.update(bc_rep.affected_consumers)
            t_affected_cand_cons.update(bc_rep.affected_candidate_consumers)
        for bd in target_blocking:
            t_affected_cons.update(bd.get("affected_consumers", []))
            t_affected_cand_cons.update(bd.get("affected_candidate_consumers", []))

        blocking_diagnostics.extend(target_blocking)
        targets_report[tpath] = {
            "target_path": tpath,
            "presence": presence,
            "base_target_id": b_tid,
            "candidate_target_id": c_tid,
            "blocking_count": len(target_blocking),
            "blocking_diagnostics": target_blocking,
            "target_identity": {
                "status": id_status,
                "blocking": id_blocking,
                "path_consistency_errors": p_issues,
                "base": b_tdoc,
                "candidate": c_tdoc,
                "field_diffs": id_field_diffs,
            },
            "layout_diff": {
                "base_to_base": b_to_b_block,
                "base_to_candidate": b_to_c_block,
                "candidate_self": {
                    "return_code": c_self_rc,
                    "error": cand_load_errs.get(tpath),
                    "raw_diff_abi": c_self_raw,
                    "validate_target_ok": c_target_val_ok,
                    "validate_target_errors": c_target_val_errs,
                    "non_verified_records": non_verified_records,
                    **(
                        {"first_time_records": first_time_records}
                        if presence == "first_time_evidence"
                        else {}
                    ),
                },
            },
            "layout_evidence_provenance": layout_ev_prov_report,
            "generated_headers": {
                "status": gen_status,
                "blocking": gen_blocking,
                "candidate_matches_abi": len(t_gen_drift) == 0,
                "candidate_drift_issues": t_gen_drift,
                "files": gen_files_list,
            },
            "evidence": ev_rep,
            "interface_headers": hdr_rep,
            "consumers": {
                "status": cons_status,
                "blocking": cons_blocking,
                "manifest_consumer_diffs": manifest_cons_diffs,
                "wired_unverified_records": wired_unverified_records,
                "layout_src_reconciliation_errors": t_src_rec_errs,
                "interface_src_includes_base": b_inc,
                "interface_src_includes_candidate": c_inc,
                "interface_consumer_diffs": iface_cons_diffs,
                "affected_consumers": sorted(t_affected_cons),
                "affected_candidate_consumers": sorted(t_affected_cand_cons),
            },
        }

    # 6. Global generated manifest comparison (`.mts_generated_manifest.json`) & orphan SDK target dirs
    b_manifest_p = base_gen / generate_sdk.MANIFEST_FILENAME
    c_manifest_p = cand_gen / generate_sdk.MANIFEST_FILENAME
    b_m_files: Dict[str, str] = {}
    c_m_files: Dict[str, str] = {}
    manifest_drift_issues = list(cand_gen_drift_all)
    manifest_blocking = False

    if b_manifest_p.is_file():
        bm_parsed, bm_errs = generate_sdk._parse_existing_manifest(b_manifest_p.read_bytes(), base_gen)
        if bm_parsed is not None and not bm_errs:
            b_m_files = bm_parsed
    if c_manifest_p.is_file():
        cm_parsed, cm_errs = generate_sdk._parse_existing_manifest(c_manifest_p.read_bytes(), cand_gen)
        if cm_errs or cm_parsed is None:
            for me in cm_errs:
                structural_errors.append(
                    {
                        "side": "candidate",
                        "category": "malformed_generated_manifest",
                        "location": f"mt/sdk/generated/{generate_sdk.MANIFEST_FILENAME}",
                        "message": f"Invalid generated ownership manifest: {me}",
                    }
                )
        else:
            c_m_files = cm_parsed

    m_added = sorted(set(c_m_files.keys()) - set(b_m_files.keys()))
    m_removed = sorted(set(b_m_files.keys()) - set(c_m_files.keys()))
    m_modified = sorted(k for k in (set(b_m_files.keys()) & set(c_m_files.keys())) if b_m_files[k] != c_m_files[k])

    # Check if manifest drift exists globally
    if manifest_drift_issues:
        manifest_blocking = True
        for dmsg in manifest_drift_issues:
            # Avoid duplicate global diagnostic if already reported under a target's generated_headers
            if not any(d["surface"] == "generated_headers" and dmsg in d["summary"] for d in blocking_diagnostics):
                blocking_diagnostics.append(
                    {
                        "target_path": "<global>",
                        "target_id": None,
                        "surface": "generated_headers",
                        "category": "generated_tree_drift",
                        "location": f"mt/sdk/generated/{generate_sdk.MANIFEST_FILENAME}",
                        "summary": dmsg,
                        "affected_consumers": [],
                        "affected_candidate_consumers": [],
                        "details": {"drift": dmsg},
                    }
                )

    # Check unexplained manifest entry removals/modifications/additions
    allowed_added_keys = {f"{tid}/layouts.g.h" for tid in first_time_tids}
    allowed_modified_keys = {f"{tid}/layouts.g.h" for tid in additive_only_tids}
    unexplained_m_added = [k for k in m_added if k not in allowed_added_keys]
    unexplained_m_modified = [k for k in m_modified if k not in allowed_modified_keys]
    if (m_removed or unexplained_m_added or unexplained_m_modified) and not manifest_blocking:
        # Usually already covered per-target, but ensure global manifest tampering is never missed
        manifest_blocking = True
        if not any(d["surface"] in ("generated_headers", "target_presence", "layout", "target_identity") for d in blocking_diagnostics):
            blocking_diagnostics.append(
                {
                    "target_path": "<global>",
                    "target_id": None,
                    "surface": "generated_headers",
                    "category": "generated_manifest_changed",
                    "location": f"mt/sdk/generated/{generate_sdk.MANIFEST_FILENAME}",
                    "summary": (
                        "Generated ownership manifest changed unexpectedly "
                        f"(added={unexplained_m_added}, removed={m_removed}, modified={unexplained_m_modified})."
                    ),
                    "affected_consumers": [],
                    "affected_candidate_consumers": [],
                    "details": {
                        "added": m_added,
                        "removed": m_removed,
                        "modified": m_modified,
                    },
                }
            )

    # Check orphan target directories under candidate mt/sdk/{generated,evidence,include/mts_sdk}
    orphan_dirs: List[str] = []
    for base_sub, prefix_label in (
        (cand_gen, "mt/sdk/generated"),
        (cand_root / "mt" / "sdk" / "evidence", "mt/sdk/evidence"),
        (cand_root / "mt" / "sdk" / "include" / "mts_sdk", "mt/sdk/include/mts_sdk"),
    ):
        if not base_sub.is_dir():
            continue
        for entry in sorted(base_sub.iterdir(), key=lambda p: p.name):
            if entry.is_dir() and entry.name.startswith(("win64_", "macos_")):
                if entry.name not in cand_valid_tids_for_gen:
                    orphan_rel = f"{prefix_label}/{entry.name}"
                    orphan_dirs.append(orphan_rel)
                    blocking_diagnostics.append(
                        {
                            "target_path": "<global>",
                            "target_id": entry.name,
                            "surface": "candidate_validation",
                            "category": "orphan_sdk_target_dir",
                            "location": orphan_rel,
                            "summary": (
                                f"Orphan SDK target directory '{orphan_rel}' has no matching target in candidate mt/abi."
                            ),
                            "affected_consumers": [],
                            "affected_candidate_consumers": [],
                            "details": {"orphan_dir": orphan_rel},
                        }
                    )

    # Surface any unattributed whole-tree candidate validate_abi / reconcile / interface consumer errors
    if not cand_validate_abi_ok and not blocking_diagnostics and not structural_errors:
        for err in cand_validate_abi_errors:
            blocking_diagnostics.append(
                {
                    "target_path": "<global>",
                    "target_id": None,
                    "surface": "candidate_validation",
                    "category": "candidate_validate_abi_failed",
                    "location": "mt/abi",
                    "summary": err,
                    "affected_consumers": [],
                    "affected_candidate_consumers": [],
                    "details": {"error": err},
                }
            )
    if not iface_cons_ok:
        for err in iface_cons_errors:
            if not any(d["surface"] == "consumers" and d["category"] == "interface_consumer_drift" for d in blocking_diagnostics):
                blocking_diagnostics.append(
                    {
                        "target_path": "<global>",
                        "target_id": None,
                        "surface": "consumers",
                        "category": "interface_consumer_drift",
                        "location": "mt/src",
                        "summary": f"verify_sdk_interfaces.check_consumers failed: {err}",
                        "affected_consumers": [],
                        "affected_candidate_consumers": [],
                        "details": {"error": err},
                    }
                )
    if not iface_inv_ok and not any(
        d["surface"] in ("evidence", "interface_headers", "consumers") for d in blocking_diagnostics
    ):
        for err in iface_inv_errors:
            blocking_diagnostics.append(
                {
                    "target_path": "<global>",
                    "target_id": None,
                    "surface": "evidence",
                    "category": "interface_inventory_failed",
                    "location": "mt/sdk",
                    "summary": f"verify_sdk_interfaces.inventory failed: {err}",
                    "affected_consumers": [],
                    "affected_candidate_consumers": [],
                    "details": {"error": err},
                }
            )

    global_contracts = {
        "abi_schema": abi_schema_report,
        "common_contracts": common_contracts_report,
        "shared_sdk_headers": shared_sdk_headers_report,
        "generated_manifest": {
            "base_exists": b_manifest_p.is_file(),
            "candidate_exists": c_manifest_p.is_file(),
            "candidate_matches_abi": len(manifest_drift_issues) == 0,
            "drift_issues": manifest_drift_issues,
            "diff": {
                "added": m_added,
                "removed": m_removed,
                "modified": m_modified,
            },
            "blocking": manifest_blocking,
        },
        "orphan_sdk_target_dirs": orphan_dirs,
        "candidate_tree_validation": {
            "validate_abi_ok": cand_validate_abi_ok,
            "validate_abi_errors": cand_validate_abi_errors,
            "generate_sdk_ok": len(cand_gen_drift_all) == 0,
            "generate_sdk_diffs": cand_gen_drift_all,
            "interface_inventory_ok": iface_inv_ok,
            "interface_inventory_errors": iface_inv_errors,
            "interface_consumers_ok": iface_cons_ok,
            "interface_consumers_errors": iface_cons_errors,
        },
    }

    return _finalize_report(
        structural_errors=structural_errors,
        blocking_diagnostics=blocking_diagnostics,
        global_contracts=global_contracts,
        targets_report=targets_report,
        target_paths_union=target_paths_union,
    )


def _finalize_report(
    *,
    structural_errors: List[Dict[str, Any]],
    blocking_diagnostics: List[Dict[str, Any]],
    global_contracts: Dict[str, Any],
    targets_report: Dict[str, Any],
    target_paths_union: List[str],
) -> Dict[str, Any]:
    # Deterministic ordering for diagnostics
    blocking_diagnostics_sorted = sorted(
        blocking_diagnostics,
        key=lambda d: (
            d.get("target_path", ""),
            d.get("surface", ""),
            d.get("category", ""),
            d.get("location", ""),
            d.get("summary", ""),
        ),
    )
    structural_errors_sorted = sorted(
        structural_errors,
        key=lambda e: (e.get("side", ""), e.get("category", ""), e.get("location", ""), e.get("message", "")),
    )

    if structural_errors_sorted:
        exit_code = 2
        status = "invalid_input"
    elif blocking_diagnostics_sorted:
        exit_code = 1
        status = "blocked"
    else:
        exit_code = 0
        status = "pass"

    cat_totals = {cat: 0 for cat in ALL_LAYOUT_CATEGORIES}
    non_blocking_layout_count = 0
    layout_ev_prov_changes = 0
    layout_ev_prov_non_blocking = 0
    all_affected_cons: Set[str] = set()
    all_affected_cand_cons: Set[str] = set()
    n_both = 0
    n_first = 0
    n_removed = 0

    for tdata in targets_report.values():
        pres = tdata.get("presence")
        if pres == "present_in_both":
            n_both += 1
        elif pres == "first_time_evidence":
            n_first += 1
        elif pres == "target_removed":
            n_removed += 1

        bc_block = (tdata.get("layout_diff") or {}).get("base_to_candidate")
        if bc_block and bc_block.get("raw_diff_abi"):
            raw = bc_block["raw_diff_abi"]
            for cat in ALL_LAYOUT_CATEGORIES:
                cat_totals[cat] += int(raw.get("category_counts", {}).get(cat, 0))
            for f in raw.get("findings", []):
                if not f.get("blocking"):
                    non_blocking_layout_count += 1
            all_affected_cons.update(raw.get("affected_consumers", []))
            all_affected_cand_cons.update(raw.get("affected_candidate_consumers", []))

        lep = tdata.get("layout_evidence_provenance") or {}
        for ch in lep.get("changes", []):
            layout_ev_prov_changes += 1
            if not ch.get("blocking"):
                layout_ev_prov_non_blocking += 1
            all_affected_cons.update(ch.get("affected_consumers", []))
            all_affected_cand_cons.update(ch.get("affected_candidate_consumers", []))

        cons_sec = tdata.get("consumers") or {}
        all_affected_cons.update(cons_sec.get("affected_consumers", []))
        all_affected_cand_cons.update(cons_sec.get("affected_candidate_consumers", []))

    for bd in blocking_diagnostics_sorted:
        all_affected_cons.update(bd.get("affected_consumers", []))
        all_affected_cand_cons.update(bd.get("affected_candidate_consumers", []))

    return {
        "schema_version": SCHEMA_VERSION,
        "tool": TOOL_ID,
        "exit_code": exit_code,
        "status": status,
        "summary": {
            "target_paths_union": list(target_paths_union),
            "targets_present_in_both": n_both,
            "targets_first_time_evidence": n_first,
            "targets_removed": n_removed,
            "structural_error_count": len(structural_errors_sorted),
            "blocking_count": len(blocking_diagnostics_sorted),
            "non_blocking_layout_findings": non_blocking_layout_count,
            "layout_evidence_provenance_changes": layout_ev_prov_changes,
            "non_blocking_layout_evidence_provenance_changes": layout_ev_prov_non_blocking,
            "layout_category_counts_b_to_c": cat_totals,
            "affected_consumers": sorted(all_affected_cons),
            "affected_candidate_consumers": sorted(all_affected_cand_cons),
        },
        "structural_errors": structural_errors_sorted,
        "blocking_diagnostics": blocking_diagnostics_sorted,
        "global_contracts": global_contracts,
        "targets": {k: targets_report[k] for k in sorted(targets_report.keys())},
    }


def format_json_report(report: Dict[str, Any]) -> str:
    return json.dumps(report, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def _md_escape(text: Any) -> str:
    return str(text).replace("|", "\\|").replace("\n", " ")


def format_markdown_report(report: Dict[str, Any]) -> str:
    summary = report["summary"]
    lines: List[str] = [
        "# Two-Tree ABI & SDK Contract Diff Report",
        "",
        f"- **Tool**: `{report['tool']}` (schema v{report['schema_version']})",
        f"- **Status**: `{report['status'].upper()}` (exit code `{report['exit_code']}`)",
        f"- **Target union**: `{len(summary['target_paths_union'])}` "
        f"(present_in_both=`{summary['targets_present_in_both']}`, "
        f"first_time_evidence=`{summary['targets_first_time_evidence']}`, "
        f"target_removed=`{summary['targets_removed']}`)",
        f"- **Structural errors**: `{summary['structural_error_count']}`",
        f"- **Blocking diagnostics**: `{summary['blocking_count']}`",
        f"- **Non-blocking layout findings (B->C)**: `{summary['non_blocking_layout_findings']}`",
        f"- **Layout evidence/provenance changes (B->C)**: "
        f"`{summary.get('layout_evidence_provenance_changes', 0)}` "
        f"(non-blocking=`{summary.get('non_blocking_layout_evidence_provenance_changes', 0)}`)",
        f"- **Affected active consumers**: "
        f"`{', '.join(summary['affected_consumers']) if summary['affected_consumers'] else 'none'}`",
        f"- **Affected candidate consumers**: "
        f"`{', '.join(summary['affected_candidate_consumers']) if summary['affected_candidate_consumers'] else 'none'}`",
        "",
    ]

    # Structural errors section
    if report["structural_errors"]:
        lines.extend(
            [
                "## Structural Errors (Exit 2)",
                "",
                "| Side | Category | Location | Message |",
                "|---|---|---|---|",
            ]
        )
        for se in report["structural_errors"]:
            lines.append(
                f"| `{_md_escape(se['side'])}` | `{_md_escape(se['category'])}` | "
                f"`{_md_escape(se['location'])}` | {_md_escape(se['message'])} |"
            )
        lines.append("")

    # Target summary table
    lines.extend(
        [
            "## Target Summary",
            "",
            "| Target Path | Presence | Base ID | Candidate ID | B->B Findings | B->C Findings (Blk) | C Non-Verified | Blocking Diags | Verdict |",
            "|---|---|---|---|---:|---|---:|---:|---|",
        ]
    )
    if not report["targets"]:
        lines.append("| *(none)* | - | - | - | 0 | 0 (0) | 0 | 0 | - |")
    else:
        for tpath, tdata in sorted(report["targets"].items()):
            ld = tdata.get("layout_diff") or {}
            bb_raw = (ld.get("base_to_base") or {}).get("raw_diff_abi")
            bc_raw = (ld.get("base_to_candidate") or {}).get("raw_diff_abi")
            c_self = ld.get("candidate_self") or {}
            bb_n = bb_raw["total_findings"] if bb_raw else "-"
            bc_str = (
                f"{bc_raw['total_findings']} ({bc_raw['blocking_findings']})"
                if bc_raw
                else ("n/a" if tdata["presence"] != "present_in_both" else "err")
            )
            nv_n = len(c_self.get("non_verified_records", [])) if c_self else "-"
            blk_n = tdata["blocking_count"]
            verdict = "BLOCKED" if blk_n > 0 else ("FIRST_TIME" if tdata["presence"] == "first_time_evidence" else "PASS")
            lines.append(
                f"| `{tpath}` | `{tdata['presence']}` | "
                f"`{tdata.get('base_target_id') or '-'}` | `{tdata.get('candidate_target_id') or '-'}` | "
                f"{bb_n} | {bc_str} | {nv_n} | {blk_n} | **{verdict}** |"
            )
    lines.append("")

    # Blocking diagnostics table
    if report["blocking_diagnostics"]:
        lines.extend(
            [
                "## Blocking Diagnostics",
                "",
                "| Target | Surface | Category | Location | Consumers | Summary |",
                "|---|---|---|---|---|---|",
            ]
        )
        for bd in report["blocking_diagnostics"]:
            cons = ", ".join(bd.get("affected_consumers") or []) or "-"
            lines.append(
                f"| `{_md_escape(bd['target_path'])}` | `{_md_escape(bd['surface'])}` | "
                f"`{_md_escape(bd['category'])}` | `{_md_escape(bd['location'])}` | "
                f"{_md_escape(cons)} | {_md_escape(bd['summary'])} |"
            )
        lines.append("")

    # Global contracts section
    gc = report.get("global_contracts") or {}
    if gc:
        lines.extend(["## Global Contracts", ""])
        abi_sc = gc.get("abi_schema") or {}
        cc = gc.get("common_contracts") or {}
        sh = gc.get("shared_sdk_headers") or {}
        gm = gc.get("generated_manifest") or {}
        cv = gc.get("candidate_tree_validation") or {}
        lines.extend(
            [
                f"- **ABI Schema (`mt/abi/schema/abi_schema.json`)**: `{abi_sc.get('status', '-')}` (blocking=`{abi_sc.get('blocking', False)}`)",
                f"- **Common Contracts (`mt/abi/common/*.json`)**: `{cc.get('status', '-')}` "
                f"(blocking=`{cc.get('blocking', False)}`, contract_changes=`{len(cc.get('contract_changes', []))}`)",
                f"- **Shared SDK Headers (`mt/sdk/include/mts_sdk/*.h`)**: `{sh.get('status', '-')}` "
                f"(blocking=`{sh.get('blocking', False)}`, changes=`{len(sh.get('changes', []))}`)",
                f"- **Generated Ownership Manifest**: matches_abi=`{gm.get('candidate_matches_abi', False)}`, "
                f"drift_issues=`{len(gm.get('drift_issues', []))}`, "
                f"diff=`+{len((gm.get('diff') or {}).get('added', []))} "
                f"-{len((gm.get('diff') or {}).get('removed', []))} "
                f"~{len((gm.get('diff') or {}).get('modified', []))}`",
                f"- **Candidate Tree Checks**: validate_abi=`{cv.get('validate_abi_ok')}`, "
                f"generate_sdk=`{cv.get('generate_sdk_ok')}`, "
                f"interface_inventory=`{cv.get('interface_inventory_ok')}`, "
                f"interface_consumers=`{cv.get('interface_consumers_ok')}`",
                "",
            ]
        )

    # Detailed per-target sections
    for tpath, tdata in sorted(report["targets"].items()):
        lines.extend(
            [
                f"## Target: `{tpath}` (`{tdata['presence']}`)",
                "",
                f"- **Base target_id**: `{tdata.get('base_target_id') or 'none'}`",
                f"- **Candidate target_id**: `{tdata.get('candidate_target_id') or 'none'}`",
                f"- **Blocking diagnostics**: `{tdata['blocking_count']}`",
                "",
            ]
        )

        # Target identity
        tid_sec = tdata.get("target_identity") or {}
        lines.append(
            f"### 1. Target Identity (`{tid_sec.get('status')}`, blocking=`{tid_sec.get('blocking')}`)"
        )
        lines.append("")
        if tid_sec.get("path_consistency_errors"):
            for pe in tid_sec["path_consistency_errors"]:
                lines.append(f"- [BLOCKING] `{pe['location']}`: {pe['message']}")
        if tid_sec.get("field_diffs"):
            lines.append("| JSON Path | Kind | Base | Candidate |")
            lines.append("|---|---|---|---|")
            for fd in tid_sec["field_diffs"]:
                lines.append(
                    f"| `{_md_escape(fd['path'])}` | `{fd['kind']}` | "
                    f"`{_md_escape(fd['old'])}` | `{_md_escape(fd['new'])}` |"
                )
        elif not tid_sec.get("path_consistency_errors"):
            lines.append("No target identity differences.")
        lines.append("")

        # Layout diff
        ld = tdata.get("layout_diff") or {}
        lines.append("### 2. Layout Diff (`B->B`, `B->C`, `C` Self-Status)")
        lines.append("")
        bb = ld.get("base_to_base")
        if bb and bb.get("raw_diff_abi"):
            braw = bb["raw_diff_abi"]
            lines.append(
                f"- **B->B Calibration**: rc=`{bb['return_code']}`, "
                f"total=`{braw['total_findings']}`, blocking=`{braw['blocking_findings']}`"
            )
        bc = ld.get("base_to_candidate")
        if bc is not None:
            if bc.get("raw_diff_abi"):
                raw = bc["raw_diff_abi"]
                lines.append(
                    f"- **B->C Delta**: rc=`{bc['return_code']}`, "
                    f"total=`{raw['total_findings']}`, blocking=`{raw['blocking_findings']}`"
                )
                lines.append("")
                lines.append("| Category | Count |")
                lines.append("|---|---:|")
                for cat in ALL_LAYOUT_CATEGORIES:
                    lines.append(f"| `{cat}` | {raw['category_counts'].get(cat, 0)} |")
                lines.append("")
                t_findings = bc.get("traceable_findings") or []
                if t_findings:
                    lines.append(
                        "| Category | Scope | Semantic ID | Blocking | Blocks Codegen | Consumers | Candidate Consumers | Location | Summary |"
                    )
                    lines.append("|---|---|---|---|---|---|---|---|---|")
                    for f in t_findings:
                        cons_s = ", ".join(f["consumers"]) or "-"
                        cand_s = ", ".join(f["candidate_consumers"]) or "-"
                        loc = f.get("candidate_location") or f.get("base_location") or "-"
                        lines.append(
                            f"| `{f['category']}` | `{f['scope']}` | `{f['semantic_id']}` | "
                            f"{'YES' if f['blocking'] else 'no'} | "
                            f"{'YES' if f['blocks_codegen'] else 'no'} | "
                            f"{_md_escape(cons_s)} | {_md_escape(cand_s)} | "
                            f"`{_md_escape(loc)}` | {_md_escape(f['summary'])} |"
                        )
                    lines.append("")
            elif bc.get("error"):
                lines.append(f"- **B->C Delta Error** (rc=`{bc['return_code']}`): `{_md_escape(bc['error'])}`")
                lines.append("")
        elif tdata["presence"] == "first_time_evidence":
            lines.append("- **B->C Delta**: `first_time_evidence` (target absent in base; evaluated on candidate).")
            lines.append("")

        c_self = ld.get("candidate_self")
        if c_self:
            lines.append(
                f"- **C Self-Status**: validate_target_ok=`{c_self['validate_target_ok']}`, "
                f"C->C rc=`{c_self['return_code']}`, "
                f"non_verified_records=`{len(c_self.get('non_verified_records', []))}`"
            )
            if c_self.get("non_verified_records"):
                lines.append("")
                lines.append("| Record | Status | Blocks Codegen | Manifest Consumers | Candidate Consumers | Src Refs | Wired |")
                lines.append("|---|---|---|---|---|---:|---|")
                for nv in c_self["non_verified_records"]:
                    lines.append(
                        f"| `{nv['semantic_id']}` | `{nv['status']}` | YES | "
                        f"{_md_escape(', '.join(nv['consumers']) or '-')} | "
                        f"{_md_escape(', '.join(nv['candidate_consumers']) or '-')} | "
                        f"{len(nv['src_references'])} | "
                        f"{'YES (BLOCKING)' if nv['wired_to_production'] else 'no'} |"
                    )
            if c_self.get("first_time_records"):
                lines.append("")
                lines.append("| First-Time Record | Status | Fields | Consumers | Candidate Consumers |")
                lines.append("|---|---|---:|---|---|")
                for ftr in c_self["first_time_records"]:
                    lines.append(
                        f"| `{ftr['semantic_id']}` | `{ftr['status']}` | {ftr['field_count']} | "
                        f"{_md_escape(', '.join(ftr['consumers']) or '-')} | "
                        f"{_md_escape(', '.join(ftr['candidate_consumers']) or '-')} |"
                    )
            lines.append("")

        # Layout evidence & provenance diff (independent of diff_abi findings)
        lep = tdata.get("layout_evidence_provenance") or {}
        lines.append(
            f"### 2b. Layout Evidence & Provenance Diff (`{lep.get('status', 'unavailable')}`, "
            f"blocking=`{lep.get('blocking', False)}`, changes=`{lep.get('change_count', 0)}`)"
        )
        lines.append("")
        lep_changes = lep.get("changes") or []
        if lep_changes:
            lines.append(
                "| Category | Blocking | Record | File | Consumers | Candidate Consumers | Summary |"
            )
            lines.append("|---|---|---|---|---|---|---|")
            for ch in lep_changes:
                cons_s = ", ".join(ch.get("affected_consumers") or []) or "-"
                cand_s = ", ".join(ch.get("affected_candidate_consumers") or []) or "-"
                lines.append(
                    f"| `{_md_escape(ch['category'])}` | {'YES' if ch['blocking'] else 'no'} | "
                    f"`{_md_escape(ch['record_semantic_id'])}` | `{_md_escape(ch['file'])}` | "
                    f"{_md_escape(cons_s)} | {_md_escape(cand_s)} | {_md_escape(ch['summary'])} |"
                )
            lines.append("")
            for ch in lep_changes:
                cons_s = ", ".join(ch.get("affected_consumers") or []) or "none"
                cand_s = ", ".join(ch.get("affected_candidate_consumers") or []) or "none"
                lines.append(
                    f"- **`{ch['category']}`** (`{'BLOCKING' if ch['blocking'] else 'non-blocking'}`) "
                    f"— file=`{ch['file']}`, record=`{ch['record_semantic_id']}`, "
                    f"consumers=`{cons_s}`, candidate_consumers=`{cand_s}`"
                )
                for ev in ch.get("removed_evidence") or []:
                    lines.append(
                        f"  - removed evidence: `rva={ev['rva']}` | symbol=`{_md_escape(ev['symbol'])}` | "
                        f"detail=`{_md_escape(ev['detail'])}`"
                    )
                for ev in ch.get("added_evidence") or []:
                    lines.append(
                        f"  - added evidence: `rva={ev['rva']}` | symbol=`{_md_escape(ev['symbol'])}` | "
                        f"detail=`{_md_escape(ev['detail'])}`"
                    )
                for pd in ch.get("provenance_diffs") or []:
                    old_j = json.dumps(pd["old"], ensure_ascii=False)
                    new_j = json.dumps(pd["new"], ensure_ascii=False)
                    lines.append(
                        f"  - provenance `{pd['path']}` (`{pd['kind']}`): "
                        f"old=`{_md_escape(old_j)}` -> new=`{_md_escape(new_j)}`"
                    )
            lines.append("")
        else:
            lines.append("No layout evidence or provenance differences.")
            lines.append("")

        # Generated SDK headers
        gh = tdata.get("generated_headers") or {}
        lines.append(
            f"### 3. Generated SDK Headers (`{gh.get('status')}`, matches_abi=`{gh.get('candidate_matches_abi')}`, blocking=`{gh.get('blocking')}`)"
        )
        lines.append("")
        if gh.get("files"):
            lines.append("| File | Status | Matches ABI | Base SHA-256 | Candidate SHA-256 |")
            lines.append("|---|---|---|---|---|")
            for gf in gh["files"]:
                b_s = (gf.get("base_sha256") or "-")[:16]
                c_s = (gf.get("candidate_sha256") or "-")[:16]
                lines.append(
                    f"| `{gf['rel_path']}` | `{gf['status']}` | `{gf.get('matches_candidate_abi')}` | "
                    f"`{b_s}` | `{c_s}` |"
                )
        lines.append("")

        # Evidence & Receipts
        ev = tdata.get("evidence") or {}
        lines.append(f"### 4. Evidence & Receipts (`{ev.get('status')}`, blocking=`{ev.get('blocking')}`)")
        lines.append("")
        ev_mods = ev.get("modules") or {}
        if ev_mods:
            lines.append("| Module | Status | Blocking | target_sha256 | review_sha256 | header_sha256 | Issues |")
            lines.append("|---|---|---|---|---|---|---:|")
            for mod, mdata in sorted(ev_mods.items()):
                sc = mdata.get("candidate_sha256_checks") or {}
                lines.append(
                    f"| `{mod}` | `{mdata['status']}` | {'YES' if mdata['blocking'] else 'no'} | "
                    f"`{sc.get('target_sha256_ok')}` | `{sc.get('review_sha256_ok')}` | "
                    f"`{sc.get('header_sha256_ok')}` | {len(mdata.get('issues', []))} |"
                )
        else:
            lines.append("No target-specific evidence receipts.")
        lines.append("")

        # Interface headers
        ih = tdata.get("interface_headers") or {}
        lines.append(f"### 5. SDK Interface Headers (`{ih.get('status')}`, blocking=`{ih.get('blocking')}`)")
        lines.append("")
        ih_mods = ih.get("headers") or {}
        if ih_mods:
            lines.append("| Module | Status | Syntax Valid | Decl Diffs | Base SHA-256 | Candidate SHA-256 |")
            lines.append("|---|---|---|---:|---|---|")
            for mod, hdata in sorted(ih_mods.items()):
                b_s = (hdata.get("base_sha256") or "-")[:16]
                c_s = (hdata.get("candidate_sha256") or "-")[:16]
                lines.append(
                    f"| `{mod}` | `{hdata['status']}` | `{hdata.get('syntax_valid')}` | "
                    f"{len(hdata.get('declaration_diffs', []))} | `{b_s}` | `{c_s}` |"
                )
        else:
            lines.append("No target-specific SDK interface headers.")
        lines.append("")

        # Consumers
        cs = tdata.get("consumers") or {}
        lines.append(f"### 6. Consumers & Source Wiring (`{cs.get('status')}`, blocking=`{cs.get('blocking')}`)")
        lines.append("")
        lines.append(
            f"- **Manifest consumer diffs**: `{len(cs.get('manifest_consumer_diffs', []))}`"
        )
        lines.append(
            f"- **Wired non-verified records**: `{len(cs.get('wired_unverified_records', []))}`"
        )
        lines.append(
            f"- **Layout src reconciliation errors**: `{len(cs.get('layout_src_reconciliation_errors', []))}`"
        )
        lines.append(
            f"- **Interface src includes**: base=`{len(cs.get('interface_src_includes_base', []))}`, "
            f"candidate=`{len(cs.get('interface_src_includes_candidate', []))}`, "
            f"diffs=`{len(cs.get('interface_consumer_diffs', []))}`"
        )
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"


def run_cli(base_root: Path, cand_root: Path, out_dir: Path, *, quiet: bool = False) -> int:
    report = analyze_sdk_contracts(base_root, cand_root)
    json_text = format_json_report(report)
    md_text = format_markdown_report(report)

    try:
        if out_dir.exists() and not out_dir.is_dir():
            if not quiet:
                print(f"[FAIL] --out-dir exists and is not a directory: {out_dir.name}", file=sys.stderr)
            return 2
        out_dir.mkdir(parents=True, exist_ok=True)
        _write_utf8_lf(out_dir / "abi_diff.json", json_text)
        _write_utf8_lf(out_dir / "delta.md", md_text)
    except OSError as exc:
        if not quiet:
            print(f"[FAIL] Unable to write reports into --out-dir ({exc.__class__.__name__})", file=sys.stderr)
        return 2

    rc = int(report["exit_code"])
    if not quiet:
        summary = report["summary"]
        if rc == 0:
            print(
                f"[PASS] Two-tree ABI & SDK contract diff clean: "
                f"{len(summary['target_paths_union'])} target(s) "
                f"(both={summary['targets_present_in_both']}, "
                f"first_time={summary['targets_first_time_evidence']}), "
                f"0 blocking, {summary['non_blocking_layout_findings']} non-blocking layout finding(s)."
            )
        elif rc == 1:
            print(
                f"[FAIL] Blocking ABI/SDK contract regressions detected: "
                f"{summary['blocking_count']} blocking diagnostic(s) across "
                f"{len(summary['target_paths_union'])} target(s). See abi_diff.json and delta.md.",
                file=sys.stderr,
            )
        else:
            print(
                f"[FAIL] Invalid input / structural parse failure: "
                f"{summary['structural_error_count']} structural error(s). See abi_diff.json and delta.md.",
                file=sys.stderr,
            )
    return rc


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "True two-tree ABI & SDK contract diff analyzer for TrueMultiThreadingStellaris "
            "(writes deterministic abi_diff.json and delta.md into --out-dir)."
        )
    )
    parser.add_argument(
        "--base-root",
        type=Path,
        required=True,
        help="Path to base repository root directory.",
    )
    parser.add_argument(
        "--candidate-root",
        type=Path,
        required=True,
        help="Path to candidate repository root directory.",
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        required=True,
        help="Output directory where abi_diff.json and delta.md will be written.",
    )
    args = parser.parse_args(argv)
    return run_cli(
        base_root=args.base_root.resolve(),
        cand_root=args.candidate_root.resolve(),
        out_dir=args.out_dir,
    )


if __name__ == "__main__":
    sys.exit(main())
