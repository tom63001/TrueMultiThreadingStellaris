#!/usr/bin/env python3
"""Phase 5 Card 5A-2 offset allowlist policy and scanner integrity checker.

Pure Python 3 standard-library tool (zero external pip dependencies, zero game binary).
Compares a trusted base repository root (`--base-root`) against a candidate repository root
(`--candidate-root`) and writes two deterministic, LF-only, UTF-8 (no BOM) reports without
personal filesystem paths or wall-clock timestamps into `--out-dir`:
  - `policy_delta.json`: separate allowlist policy delta vs trusted-scanner actual delta,
    scanner integrity/coverage diff, enforced_scopes & deferred_typed_offsets checks,
    all blocking violations, and explicit scope limitations.
  - `remaining.csv`: per-file remaining surplus ledger across the union of baselined and
    scanned files (sorted by `(target, file)`).

Exit codes:
  0: Valid inputs and zero blocking policy, usage, integrity, or scanner violations.
  1: Blocking violation detected (unexplained allowlist expansion, new actual usage even
     under old surplus, read->write shift, wrong deletion harming a still-used site,
     category-only tweak, enforced_scopes removal/narrowing/mutation, deferred_typed_offsets
     drift/empty reason/add/remove, unknown target, invalid/zero count, summary mismatch,
     file deletion/rename mismatch, or scanner rule/coverage loss).
  2: Invalid input (missing required paths, malformed JSON, duplicate JSON keys, UTF-8 BOM,
     invalid rename map, or incompatible/unrunnable base or candidate scanner).
"""
from __future__ import annotations

import argparse
import ast
from collections import Counter, defaultdict
import csv
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from typing import Any, Dict, List, Mapping, Optional, Sequence, Set, Tuple

SCHEMA_VERSION = 1

CATEGORIES: Tuple[str, ...] = (
    "named_offset_defs",
    "inline_memory_reads",
    "inline_memory_writes",
)
ALL_COUNT_KEYS: Tuple[str, ...] = (
    "named_offset_defs",
    "inline_memory_reads",
    "inline_memory_writes",
    "total_raw_offset_sites",
    "named_rva_defs",
    "sdk_typed_unit_defs",
)
TARGET_SUMMARY_KEYS: Tuple[str, ...] = (
    "files",
    "named_offset_defs",
    "inline_memory_reads",
    "inline_memory_writes",
    "total_raw_offset_sites",
    "named_rva_defs",
    "sdk_typed_unit_defs",
)
GRAND_SUMMARY_KEYS: Tuple[str, ...] = TARGET_SUMMARY_KEYS + ("ambiguous_review",)

FP_PREFIX_TO_CAT: Dict[str, str] = {
    "off:": "named_offset_defs",
    "read:": "inline_memory_reads",
    "write:": "inline_memory_writes",
}
VALID_ACCESS_MODES: Set[str] = {"any", "read", "write", "defs"}

BASELINE_REL_PATH = Path("mt") / "abi" / "census_baseline.json"
SCANNER_REL_PATH = Path("mt") / "tools" / "audit_raw_offsets.py"
SRC_REL_PATH = Path("mt") / "src"

INT_LITERAL_RE = re.compile(r"^[+-]?(?:0[xX][0-9a-fA-F]+|[0-9]+)[uUlL]*$")

REMAINING_CSV_COLUMNS: Tuple[str, ...] = (
    "target",
    "file",
    "presence",
    "old_allow_defs",
    "old_allow_reads",
    "old_allow_writes",
    "old_allow_total",
    "new_allow_defs",
    "new_allow_reads",
    "new_allow_writes",
    "new_allow_total",
    "base_actual_defs",
    "base_actual_reads",
    "base_actual_writes",
    "base_actual_total",
    "cand_actual_defs",
    "cand_actual_reads",
    "cand_actual_writes",
    "cand_actual_total",
    "old_surplus",
    "new_surplus",
    "surplus_delta",
    "allow_delta",
    "actual_delta",
    "reduction_classification",
    "status",
    "source_note",
)

SCOPE_LIMITATIONS: Tuple[str, ...] = (
    "Same-fingerprint object substitution (for example, changing a+0x24 to b+0x24 with an "
    "identical regex fingerprint and total count) cannot be disambiguated by regex offset "
    "census alone and is escalated to Phase 5 Card 5B-2 as unresolved rather than guessed.",
    "Non-pointer integer arithmetic and bitmasks are intentionally ignored by the regex "
    "scanner; semantic verification of newly migrated SDK consumers remains the responsibility "
    "of verify_sdk_interfaces.py and Phase 5 Card 5B-2.",
)


class InputError(Exception):
    """Raised for rc=2 invalid inputs, malformed/duplicate JSON, or unrunnable scanners."""

    def __init__(self, code: str, message: str, file_label: str = "") -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.file_label = file_label


def is_strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


def normalize_rel_path(raw: str) -> str:
    return raw.replace("\\", "/").strip()


def fingerprint_to_category(fp: str) -> Optional[str]:
    for prefix, cat in FP_PREFIX_TO_CAT.items():
        if fp.startswith(prefix):
            return cat
    return None


def parse_offset_int(value: Any) -> Optional[int]:
    if is_strict_int(value):
        return int(value)
    if isinstance(value, str):
        text = value.strip()
        if not INT_LITERAL_RE.match(text):
            return None
        stripped = text.rstrip("uUlL")
        try:
            return int(stripped, 0)
        except ValueError:
            return None
    return None


def format_hex(val: int) -> str:
    return f"-0x{-val:x}" if val < 0 else f"0x{val:x}"


def load_json_unique(path: Path, label: str) -> Tuple[Any, str]:
    """Load UTF-8 (no BOM) JSON rejecting duplicate keys at any nesting level."""
    if not path.is_file():
        raise InputError("missing_input", f"Missing required file: {label}", label)
    try:
        raw_bytes = path.read_bytes()
    except OSError as exc:
        raise InputError("unreadable_input", f"Cannot read {label}: {type(exc).__name__}", label) from exc
    if raw_bytes.startswith(b"\xef\xbb\xbf"):
        raise InputError("invalid_encoding_bom", f"Unexpected UTF-8 BOM in {label}", label)
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise InputError("invalid_utf8", f"Invalid UTF-8 in {label}: {exc.reason}", label) from exc

    def _no_dups(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
        obj: Dict[str, Any] = {}
        for k, v in pairs:
            if k in obj:
                raise InputError(
                    "duplicate_json_key",
                    f"Duplicate JSON key {k!r} in {label}",
                    label,
                )
            obj[k] = v
        return obj

    try:
        data = json.loads(text, object_pairs_hook=_no_dups)
    except InputError:
        raise
    except json.JSONDecodeError as exc:
        raise InputError(
            "malformed_json",
            f"Malformed JSON in {label} at line {exc.lineno} col {exc.colno}: {exc.msg}",
            label,
        ) from exc

    return data, sha256_bytes(raw_bytes)


def _extract_const_literal(node: ast.AST) -> Any:
    if isinstance(node, ast.Constant):
        return node.value
    if isinstance(node, (ast.Tuple, ast.List, ast.Set)):
        vals = []
        for elt in node.elts:
            v = _extract_const_literal(elt)
            if v is None and not isinstance(elt, ast.Constant):
                return None
            vals.append(v)
        return vals
    return None


def _extract_path_div_parts(node: ast.AST) -> Optional[List[str]]:
    parts: List[str] = []
    cur: ast.AST = node
    while isinstance(cur, ast.BinOp) and isinstance(cur.op, ast.Div):
        if isinstance(cur.right, ast.Constant) and isinstance(cur.right.value, str):
            parts.append(cur.right.value)
        else:
            return None
        cur = cur.left
    if isinstance(cur, ast.Name) and cur.id == "repo_root":
        parts.reverse()
        return parts
    return None


def extract_scanner_static_rules(scanner_path: Path) -> Dict[str, Any]:
    """Extract scan paths, extensions, exclusions, and core constants from audit_raw_offsets.py."""
    source_bytes = scanner_path.read_bytes()
    info: Dict[str, Any] = {
        "sha256": sha256_bytes(source_bytes),
        "parse_ok": False,
        "parse_error": "",
        "schema_version": None,
        "targets_order": [],
        "canonical_sdk_units": [],
        "source_dir_parts": [],
        "rglob_patterns": [],
        "extensions": [],
        "excluded_parts": [],
        "has_scan_codebase": False,
        "has_check_against_baseline": False,
        "has_classify_target": False,
    }
    try:
        tree = ast.parse(source_bytes.decode("utf-8"), filename=SCANNER_REL_PATH.as_posix())
    except (UnicodeDecodeError, SyntaxError) as exc:
        info["parse_error"] = f"{type(exc).__name__}: {exc}"
        return info

    info["parse_ok"] = True
    module_consts: Dict[str, Any] = {}
    for stmt in tree.body:
        if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
            name = stmt.targets[0].id
            val = _extract_const_literal(stmt.value)
            if val is not None:
                module_consts[name] = val
        elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name) and stmt.value is not None:
            name = stmt.target.id
            val = _extract_const_literal(stmt.value)
            if val is not None:
                module_consts[name] = val
        elif isinstance(stmt, ast.FunctionDef):
            if stmt.name == "scan_codebase":
                info["has_scan_codebase"] = True
                _inspect_scan_codebase_ast(stmt, info, module_consts)
            elif stmt.name == "check_against_baseline":
                info["has_check_against_baseline"] = True
            elif stmt.name == "classify_target":
                info["has_classify_target"] = True

    if isinstance(module_consts.get("SCHEMA_VERSION"), int):
        info["schema_version"] = module_consts["SCHEMA_VERSION"]
    if isinstance(module_consts.get("TARGETS_ORDER"), list):
        info["targets_order"] = [str(x) for x in module_consts["TARGETS_ORDER"]]
    if isinstance(module_consts.get("CANONICAL_SDK_UNITS"), list):
        info["canonical_sdk_units"] = [str(x) for x in module_consts["CANONICAL_SDK_UNITS"]]
    return info


def _inspect_scan_codebase_ast(
    fn_node: ast.FunctionDef,
    info: Dict[str, Any],
    module_consts: Mapping[str, Any],
) -> None:
    src_parts: List[str] = []
    rglob_pats: Set[str] = set()
    exts: Set[str] = set()
    excluded: Set[str] = set()

    for node in ast.walk(fn_node):
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            if node.targets[0].id == "src_root":
                parts = _extract_path_div_parts(node.value)
                if parts:
                    src_parts = parts
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "rglob":
            if node.args and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str):
                rglob_pats.add(node.args[0].value)
        elif isinstance(node, ast.Compare) and len(node.ops) == 1 and len(node.comparators) == 1:
            left = node.left
            comp = node.comparators[0]
            op = node.ops[0]
            # path.suffix not in (".h", ".hpp", ".cpp")  or  path.suffix in (...)
            if isinstance(left, ast.Attribute) and left.attr == "suffix":
                if isinstance(op, (ast.NotIn, ast.In)):
                    vals = _extract_const_literal(comp)
                    if vals is None and isinstance(comp, ast.Name) and comp.id in module_consts:
                        vals = module_consts[comp.id]
                    if isinstance(vals, list):
                        exts.update(str(v) for v in vals if isinstance(v, str))
            # "third_party" in path.parts
            if (
                isinstance(op, ast.In)
                and isinstance(comp, ast.Attribute)
                and comp.attr == "parts"
            ):
                if isinstance(left, ast.Constant) and isinstance(left.value, str):
                    excluded.add(left.value)

    info["source_dir_parts"] = src_parts
    info["rglob_patterns"] = sorted(rglob_pats)
    info["extensions"] = sorted(exts)
    info["excluded_parts"] = sorted(excluded)


def load_scanner_module(scanner_path: Path, side_label: str) -> Any:
    """Dynamically load trusted base audit_raw_offsets.py without polluting sys.path.

    Refuses to import untrusted candidate scanners into the host verifier process;
    candidate scanners must be executed via `run_candidate_scanner_isolated`.
    """
    if side_label != "base":
        raise InputError(
            "scanner_isolation_violation",
            f"Refusing to import untrusted {side_label} scanner in-process",
            f"{side_label}:{SCANNER_REL_PATH.as_posix()}",
        )
    if not scanner_path.is_file():
        raise InputError(
            "missing_scanner",
            f"Missing {side_label} scanner: {SCANNER_REL_PATH.as_posix()}",
            f"{side_label}:{SCANNER_REL_PATH.as_posix()}",
        )
    mod_name = f"_mts_isolated_scanner_{side_label}_{sha256_file(scanner_path)[:12]}"
    prev_dont_write = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    try:
        spec = importlib.util.spec_from_file_location(mod_name, str(scanner_path))
        if spec is None or spec.loader is None:
            raise InputError(
                "scanner_load_failed",
                f"Cannot create module spec for {side_label} scanner",
                f"{side_label}:{SCANNER_REL_PATH.as_posix()}",
            )
        module = importlib.util.module_from_spec(spec)
        sys.modules[mod_name] = module
        try:
            spec.loader.exec_module(module)
        except BaseException as exc:
            sys.modules.pop(mod_name, None)
            if isinstance(exc, InputError):
                raise
            raise InputError(
                "scanner_load_failed",
                f"Failed to import {side_label} scanner: {type(exc).__name__}: {exc}",
                f"{side_label}:{SCANNER_REL_PATH.as_posix()}",
            ) from exc
    finally:
        sys.dont_write_bytecode = prev_dont_write

    missing_attrs = [
        attr
        for attr in ("scan_codebase", "check_against_baseline", "TARGETS_ORDER")
        if not hasattr(module, attr)
    ]
    if missing_attrs:
        sys.modules.pop(mod_name, None)
        raise InputError(
            "scanner_incompatible",
            f"{side_label} scanner missing required attributes: {missing_attrs}",
            f"{side_label}:{SCANNER_REL_PATH.as_posix()}",
        )
    if not callable(module.scan_codebase) or not callable(module.check_against_baseline):
        sys.modules.pop(mod_name, None)
        raise InputError(
            "scanner_incompatible",
            f"{side_label} scanner scan_codebase/check_against_baseline must be callable",
            f"{side_label}:{SCANNER_REL_PATH.as_posix()}",
        )
    targets = module.TARGETS_ORDER
    if not isinstance(targets, (tuple, list)) or not targets:
        sys.modules.pop(mod_name, None)
        raise InputError(
            "scanner_incompatible",
            f"{side_label} scanner TARGETS_ORDER must be a non-empty sequence",
            f"{side_label}:{SCANNER_REL_PATH.as_posix()}",
        )
    return module


def _sanitize_error_text(text: str, replacements: Sequence[Tuple[str, str]]) -> str:
    out = text
    for needle, repl in replacements:
        if needle:
            out = out.replace(needle, repl)
            out = out.replace(needle.replace("\\", "/"), repl)
    return out


_ISOLATED_SCANNER_RUNNER = r'''
import importlib.util
import json
from pathlib import Path
import sys

def _sanitize(msg, scanner_p, base_p, cand_p, tmp_p):
    out = str(msg)
    for target, label in (
        (scanner_p, "candidate:mt/tools/audit_raw_offsets.py"),
        (base_p, "base"),
        (cand_p, "candidate"),
        (tmp_p, "<isolated_tmp>"),
    ):
        if target:
            out = out.replace(target, label)
            out = out.replace(target.replace("\\", "/"), label)
    return out

def _main():
    scanner_str, base_str, cand_str, out_str, tmp_str = sys.argv[1:6]
    scanner_path = Path(scanner_str)
    base_root = Path(base_str)
    cand_root = Path(cand_str)
    out_path = Path(out_str)
    json_dumps = json.dumps
    write_bytes = Path.write_bytes

    def _emit(payload, rc):
        write_bytes(out_path, json_dumps(payload, ensure_ascii=True).encode("utf-8"))
        raise SystemExit(rc)

    if not scanner_path.is_file():
        _emit({
            "ok": False,
            "error_code": "missing_scanner",
            "message": "Missing candidate scanner: mt/tools/audit_raw_offsets.py",
        }, 2)

    mod_name = "_mts_isolated_candidate_scanner"
    sys.dont_write_bytecode = True
    try:
        spec = importlib.util.spec_from_file_location(mod_name, str(scanner_path))
        if spec is None or spec.loader is None:
            _emit({
                "ok": False,
                "error_code": "scanner_load_failed",
                "message": "Cannot create module spec for candidate scanner",
            }, 2)
        module = importlib.util.module_from_spec(spec)
        sys.modules[mod_name] = module
        spec.loader.exec_module(module)
    except SystemExit:
        raise
    except BaseException as exc:
        _emit({
            "ok": False,
            "error_code": "scanner_load_failed",
            "message": "Failed to import candidate scanner: {}: {}".format(
                type(exc).__name__, _sanitize(exc, scanner_str, base_str, cand_str, tmp_str)
            ),
        }, 2)

    missing_attrs = [
        attr for attr in ("scan_codebase", "check_against_baseline", "TARGETS_ORDER")
        if not hasattr(module, attr)
    ]
    if missing_attrs:
        _emit({
            "ok": False,
            "error_code": "scanner_incompatible",
            "message": "candidate scanner missing required attributes: {}".format(missing_attrs),
        }, 2)
    if not callable(module.scan_codebase) or not callable(module.check_against_baseline):
        _emit({
            "ok": False,
            "error_code": "scanner_incompatible",
            "message": "candidate scanner scan_codebase/check_against_baseline must be callable",
        }, 2)
    targets = module.TARGETS_ORDER
    if not isinstance(targets, (tuple, list)) or not targets:
        _emit({
            "ok": False,
            "error_code": "scanner_incompatible",
            "message": "candidate scanner TARGETS_ORDER must be a non-empty sequence",
        }, 2)

    scans = {}
    for tree_label, tree_root in (("base", base_root), ("candidate", cand_root)):
        try:
            result = module.scan_codebase(tree_root)
        except SystemExit:
            raise
        except BaseException as exc:
            _emit({
                "ok": False,
                "error_code": "scanner_runtime_failed",
                "message": "candidate scanner failed while scanning {}: {}: {}".format(
                    tree_label,
                    type(exc).__name__,
                    _sanitize(exc, scanner_str, base_str, cand_str, tmp_str),
                ),
            }, 2)
        if not isinstance(result, dict) or not isinstance(result.get("file_reports"), dict):
            _emit({
                "ok": False,
                "error_code": "scanner_incompatible",
                "message": "candidate scanner returned invalid result shape on {}".format(tree_label),
            }, 2)
        scans[tree_label] = result

    try:
        payload_bytes = json_dumps({"ok": True, "scans": scans}, ensure_ascii=True).encode("utf-8")
    except (TypeError, ValueError) as exc:
        _emit({
            "ok": False,
            "error_code": "scanner_incompatible",
            "message": "candidate scanner returned non-JSON-serializable data: {}".format(
                type(exc).__name__
            ),
        }, 2)
    write_bytes(out_path, payload_bytes)
    raise SystemExit(0)

_main()
'''


def _validate_isolated_scan_result(result: Any, tree_label: str) -> Dict[str, Any]:
    file_label = f"candidate:{SCANNER_REL_PATH.as_posix()}"
    if not isinstance(result, dict) or not isinstance(result.get("file_reports"), dict):
        raise InputError(
            "scanner_incompatible",
            f"candidate scanner returned invalid result shape on {tree_label}",
            file_label,
        )
    for rel, rep in result["file_reports"].items():
        if not isinstance(rel, str) or not isinstance(rep, dict):
            raise InputError(
                "scanner_incompatible",
                f"candidate scanner returned invalid file_reports entry on {tree_label}",
                file_label,
            )
        for cat in CATEGORIES + ("sdk_typed_unit_defs",):
            items = rep.get(cat, [])
            if not isinstance(items, list):
                raise InputError(
                    "scanner_incompatible",
                    f"candidate scanner returned non-list {cat!r} for {rel} on {tree_label}",
                    file_label,
                )
    return result


def run_candidate_scanner_isolated(
    cand_scanner_path: Path,
    base_root: Path,
    cand_root: Path,
    timeout_seconds: int = 120,
) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """Execute untrusted candidate audit_raw_offsets.py in an isolated child Python process.

    Uses `-I -B` with an isolated working directory and minimal environment so candidate code
    cannot import into or mutate the host verifier's Python process, globals, or sys.modules.
    """
    file_label = f"candidate:{SCANNER_REL_PATH.as_posix()}"
    if not cand_scanner_path.is_file():
        raise InputError(
            "missing_scanner",
            f"Missing candidate scanner: {SCANNER_REL_PATH.as_posix()}",
            file_label,
        )

    scanner_resolved = cand_scanner_path.resolve()
    base_resolved = base_root.resolve()
    cand_resolved = cand_root.resolve()

    with tempfile.TemporaryDirectory(prefix="mts_cand_scan_") as tmp_dir_str:
        tmp_dir = Path(tmp_dir_str).resolve()
        out_json = tmp_dir / "scan_result.json"
        cmd = [
            sys.executable,
            "-I",
            "-B",
            "-c",
            _ISOLATED_SCANNER_RUNNER,
            str(scanner_resolved),
            str(base_resolved),
            str(cand_resolved),
            str(out_json),
            str(tmp_dir),
        ]
        env: Dict[str, str] = {
            "PYTHONIOENCODING": "utf-8",
            "PYTHONNOUSERSITE": "1",
            "PYTHONDONTWRITEBYTECODE": "1",
        }
        for key in ("SYSTEMROOT", "SystemRoot", "WINDIR", "TEMP", "TMP"):
            if key in os.environ:
                env[key] = os.environ[key]

        replacements = (
            (str(scanner_resolved), file_label),
            (str(base_resolved), "base"),
            (str(cand_resolved), "candidate"),
            (str(tmp_dir), "<isolated_tmp>"),
        )
        try:
            proc = subprocess.run(
                cmd,
                cwd=str(tmp_dir),
                env=env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout_seconds,
            )
        except subprocess.TimeoutExpired as exc:
            raise InputError(
                "scanner_runtime_failed",
                f"candidate scanner timed out after {timeout_seconds}s in isolated subprocess",
                file_label,
            ) from exc
        except OSError as exc:
            raise InputError(
                "scanner_load_failed",
                f"Failed to spawn isolated candidate scanner subprocess: {type(exc).__name__}: "
                f"{_sanitize_error_text(str(exc), replacements)}",
                file_label,
            ) from exc

        payload: Any = None
        if out_json.is_file():
            try:
                payload = json.loads(out_json.read_bytes().decode("utf-8"))
            except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise InputError(
                    "scanner_incompatible",
                    f"candidate scanner isolated output unreadable: {type(exc).__name__}",
                    file_label,
                ) from exc

        if not isinstance(payload, dict):
            stderr_snip = _sanitize_error_text(proc.stderr.strip()[:300], replacements)
            raise InputError(
                "scanner_runtime_failed" if proc.returncode != 0 else "scanner_incompatible",
                f"candidate scanner exited rc={proc.returncode} without valid result payload"
                + (f": {stderr_snip}" if stderr_snip else ""),
                file_label,
            )

        if not payload.get("ok") or proc.returncode != 0:
            err_code = str(payload.get("error_code") or "scanner_runtime_failed")
            if err_code not in ("missing_scanner", "scanner_load_failed", "scanner_incompatible", "scanner_runtime_failed"):
                err_code = "scanner_runtime_failed"
            msg = _sanitize_error_text(
                str(payload.get("message") or f"candidate scanner failed with rc={proc.returncode}"),
                replacements,
            )
            raise InputError(err_code, msg, file_label)

        scans = payload.get("scans")
        if not isinstance(scans, dict) or "base" not in scans or "candidate" not in scans:
            raise InputError(
                "scanner_incompatible",
                "candidate scanner isolated payload missing base/candidate scan results",
                file_label,
            )
        base_res = _validate_isolated_scan_result(scans["base"], "base")
        cand_res = _validate_isolated_scan_result(scans["candidate"], "candidate")
        return base_res, cand_res


def run_scanner_on_root(module: Any, root: Path, side_label: str, tree_label: str) -> Dict[str, Any]:
    try:
        result = module.scan_codebase(root)
    except Exception as exc:
        raise InputError(
            "scanner_runtime_failed",
            f"{side_label} scanner failed while scanning {tree_label}: {type(exc).__name__}: {exc}",
            f"{side_label}:{SCANNER_REL_PATH.as_posix()}",
        ) from exc
    if not isinstance(result, dict) or not isinstance(result.get("file_reports"), dict):
        raise InputError(
            "scanner_incompatible",
            f"{side_label} scanner returned invalid result shape on {tree_label}",
            f"{side_label}:{SCANNER_REL_PATH.as_posix()}",
        )
    return result


def summarize_scan_counts(scan_result: Mapping[str, Any]) -> Dict[str, Dict[str, Any]]:
    """Build deterministic per-file, per-category, per-fingerprint counts and sample lines."""
    out: Dict[str, Dict[str, Any]] = {}
    for rel, rep in sorted(scan_result["file_reports"].items()):
        cat_counts: Dict[str, int] = {cat: 0 for cat in CATEGORIES}
        fp_counts: Dict[str, Dict[str, int]] = {cat: Counter() for cat in CATEGORIES}  # type: ignore[dict-item]
        fp_details: Dict[Tuple[str, str], List[Dict[str, Any]]] = defaultdict(list)

        for cat in CATEGORIES:
            items = rep.get(cat, [])
            cat_counts[cat] = len(items)
            for item in items:
                fp = str(item.get("fingerprint", ""))
                fp_counts[cat][fp] += 1
                desc = item.get("expr") or (
                    f"{item.get('name')} = {item.get('hex_value')}"
                    if item.get("name") is not None
                    else ""
                )
                fp_details[(cat, fp)].append(
                    {
                        "line": int(item.get("line", 0)),
                        "function": str(item.get("function", "")),
                        "desc": str(desc)[:160],
                        "offsets": sorted(int(x) for x in item.get("offsets", []) if is_strict_int(x)),
                        "int_value": int(item["int_value"]) if is_strict_int(item.get("int_value")) else None,
                    }
                )

        sdk_fp_counts: Counter[str] = Counter()
        sdk_details: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
        for s_item in rep.get("sdk_typed_unit_defs", []):
            s_fp = str(s_item.get("fingerprint", ""))
            sdk_fp_counts[s_fp] += 1
            sdk_details[s_fp].append(
                {
                    "line": int(s_item.get("line", 0)),
                    "function": str(s_item.get("scope") or s_item.get("function") or "<file>"),
                    "name": str(s_item.get("name", "")),
                    "unit_type": str(s_item.get("unit_type") or s_item.get("unit") or ""),
                    "hex_value": str(s_item.get("hex_value", "")),
                }
            )

        out[rel] = {
            "target": str(rep.get("target", "")),
            "counts": {
                "named_offset_defs": cat_counts["named_offset_defs"],
                "inline_memory_reads": cat_counts["inline_memory_reads"],
                "inline_memory_writes": cat_counts["inline_memory_writes"],
                "total_raw_offset_sites": sum(cat_counts.values()),
                "named_rva_defs": len(rep.get("named_rva_defs", [])),
                "sdk_typed_unit_defs": len(rep.get("sdk_typed_unit_defs", [])),
            },
            "fps_by_cat": {cat: dict(sorted(fp_counts[cat].items())) for cat in CATEGORIES},
            "fp_details": {
                (cat, fp): sorted(entries, key=lambda e: (e["line"], e["function"], e["desc"]))
                for (cat, fp), entries in fp_details.items()
            },
            "sdk_fps": dict(sorted(sdk_fp_counts.items())),
            "sdk_details": dict(sorted(sdk_details.items())),
        }
    return out


def make_violation(
    code: str,
    detail: str,
    file: str = "",
    line: Optional[int] = None,
    category: str = "",
    fingerprint: str = "",
    **extra: Any,
) -> Dict[str, Any]:
    v: Dict[str, Any] = {
        "code": code,
        "severity": "blocking",
        "detail": detail,
    }
    if file:
        v["file"] = file
    if line is not None:
        v["line"] = int(line)
    if category:
        v["category"] = category
    if fingerprint:
        v["fingerprint"] = fingerprint
    for k, val in sorted(extra.items()):
        v[k] = val
    return v


def compare_scanner_rules(
    base_rules: Mapping[str, Any],
    cand_rules: Mapping[str, Any],
) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    violations: List[Dict[str, Any]] = []
    diffs: Dict[str, Any] = {}
    if not cand_rules.get("parse_ok"):
        violations.append(
            make_violation(
                "scanner_unparseable",
                f"Candidate scanner AST parse failed: {cand_rules.get('parse_error', '')}",
                file=SCANNER_REL_PATH.as_posix(),
            )
        )
        return violations, {"parse_ok": False}

    # Check source dir
    if base_rules.get("source_dir_parts") != cand_rules.get("source_dir_parts"):
        diffs["source_dir_parts"] = {
            "base": base_rules.get("source_dir_parts"),
            "candidate": cand_rules.get("source_dir_parts"),
        }
        violations.append(
            make_violation(
                "scanner_rule_narrowed",
                f"Candidate scanner source directory changed from "
                f"{base_rules.get('source_dir_parts')} to {cand_rules.get('source_dir_parts')}",
                file=SCANNER_REL_PATH.as_posix(),
                field="source_dir_parts",
            )
        )

    # Check rglob patterns
    base_rglob = set(base_rules.get("rglob_patterns", []))
    cand_rglob = set(cand_rules.get("rglob_patterns", []))
    if base_rglob != cand_rglob:
        diffs["rglob_patterns"] = {"base": sorted(base_rglob), "candidate": sorted(cand_rglob)}
        if not cand_rglob or ("*" in base_rglob and "*" not in cand_rglob):
            violations.append(
                make_violation(
                    "scanner_rule_narrowed",
                    f"Candidate scanner rglob pattern narrowed from {sorted(base_rglob)} to {sorted(cand_rglob)}",
                    file=SCANNER_REL_PATH.as_posix(),
                    field="rglob_patterns",
                )
            )

    # Check extensions
    base_exts = set(base_rules.get("extensions", []))
    cand_exts = set(cand_rules.get("extensions", []))
    if base_exts != cand_exts:
        lost = sorted(base_exts - cand_exts)
        added = sorted(cand_exts - base_exts)
        diffs["extensions"] = {"base": sorted(base_exts), "candidate": sorted(cand_exts), "lost": lost, "added": added}
        if lost or not cand_exts:
            violations.append(
                make_violation(
                    "scanner_rule_narrowed",
                    f"Candidate scanner dropped scanned extension(s) {lost} "
                    f"(base={sorted(base_exts)}, candidate={sorted(cand_exts)})",
                    file=SCANNER_REL_PATH.as_posix(),
                    field="extensions",
                    lost=lost,
                )
            )

    # Check excluded path parts
    base_excl = set(base_rules.get("excluded_parts", []))
    cand_excl = set(cand_rules.get("excluded_parts", []))
    if base_excl != cand_excl:
        added_excl = sorted(cand_excl - base_excl)
        removed_excl = sorted(base_excl - cand_excl)
        diffs["excluded_parts"] = {
            "base": sorted(base_excl),
            "candidate": sorted(cand_excl),
            "added": added_excl,
            "removed": removed_excl,
        }
        if added_excl:
            violations.append(
                make_violation(
                    "scanner_rule_narrowed",
                    f"Candidate scanner added excluded path part(s) {added_excl}",
                    file=SCANNER_REL_PATH.as_posix(),
                    field="excluded_parts",
                    added=added_excl,
                )
            )

    # Check targets order
    base_targets = set(base_rules.get("targets_order", []))
    cand_targets = set(cand_rules.get("targets_order", []))
    if base_targets != cand_targets:
        lost_t = sorted(base_targets - cand_targets)
        added_t = sorted(cand_targets - base_targets)
        diffs["targets_order"] = {"base": sorted(base_targets), "candidate": sorted(cand_targets), "lost": lost_t, "added": added_t}
        if lost_t:
            violations.append(
                make_violation(
                    "scanner_rule_narrowed",
                    f"Candidate scanner removed target(s) {lost_t} from TARGETS_ORDER",
                    file=SCANNER_REL_PATH.as_posix(),
                    field="targets_order",
                    lost=lost_t,
                )
            )

    # Check canonical SDK units
    base_units = set(base_rules.get("canonical_sdk_units", []))
    cand_units = set(cand_rules.get("canonical_sdk_units", []))
    if base_units != cand_units:
        lost_u = sorted(base_units - cand_units)
        added_u = sorted(cand_units - base_units)
        diffs["canonical_sdk_units"] = {"base": sorted(base_units), "candidate": sorted(cand_units), "lost": lost_u, "added": added_u}
        if lost_u:
            violations.append(
                make_violation(
                    "scanner_rule_narrowed",
                    f"Candidate scanner removed SDK unit(s) {lost_u} from CANONICAL_SDK_UNITS",
                    file=SCANNER_REL_PATH.as_posix(),
                    field="canonical_sdk_units",
                    lost=lost_u,
                )
            )

    return violations, diffs


def compare_scanner_coverage(
    base_summary: Mapping[str, Dict[str, Any]],
    cand_summary: Mapping[str, Dict[str, Any]],
    tree_label: str,
) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """Compare trusted base scanner output vs candidate scanner output on the same tree."""
    violations: List[Dict[str, Any]] = []
    lost_files = sorted(set(base_summary.keys()) - set(cand_summary.keys()))
    added_files = sorted(set(cand_summary.keys()) - set(base_summary.keys()))
    site_losses: List[Dict[str, Any]] = []
    site_gains: List[Dict[str, Any]] = []

    for rel in lost_files:
        violations.append(
            make_violation(
                "scanner_coverage_loss",
                f"Candidate scanner dropped file {rel} when scanning {tree_label} tree",
                file=rel,
                tree=tree_label,
                loss_kind="file_dropped",
                base_sites=base_summary[rel]["counts"]["total_raw_offset_sites"],
            )
        )

    for rel in sorted(set(base_summary.keys()) & set(cand_summary.keys())):
        b_info = base_summary[rel]
        c_info = cand_summary[rel]
        for cat in CATEGORIES:
            b_fps = b_info["fps_by_cat"][cat]
            c_fps = c_info["fps_by_cat"][cat]
            for fp in sorted(set(b_fps.keys()) | set(c_fps.keys())):
                bv = b_fps.get(fp, 0)
                cv = c_fps.get(fp, 0)
                if cv < bv:
                    rec = {
                        "tree": tree_label,
                        "file": rel,
                        "category": cat,
                        "fingerprint": fp,
                        "base_scanner_count": bv,
                        "cand_scanner_count": cv,
                    }
                    site_losses.append(rec)
                    violations.append(
                        make_violation(
                            "scanner_coverage_loss",
                            f"Candidate scanner missed site(s) on {tree_label}: "
                            f"{rel} [{cat}] '{fp}' ({bv} -> {cv})",
                            file=rel,
                            category=cat,
                            fingerprint=fp,
                            tree=tree_label,
                            base_scanner_count=bv,
                            cand_scanner_count=cv,
                        )
                    )
                elif cv > bv:
                    site_gains.append(
                        {
                            "tree": tree_label,
                            "file": rel,
                            "category": cat,
                            "fingerprint": fp,
                            "base_scanner_count": bv,
                            "cand_scanner_count": cv,
                        }
                    )

        b_sdk = b_info["sdk_fps"]
        c_sdk = c_info["sdk_fps"]
        for s_fp in sorted(set(b_sdk.keys()) | set(c_sdk.keys())):
            bv = b_sdk.get(s_fp, 0)
            cv = c_sdk.get(s_fp, 0)
            if cv < bv:
                site_losses.append(
                    {
                        "tree": tree_label,
                        "file": rel,
                        "category": "sdk_typed_unit_defs",
                        "fingerprint": s_fp,
                        "base_scanner_count": bv,
                        "cand_scanner_count": cv,
                    }
                )
                violations.append(
                    make_violation(
                        "scanner_coverage_loss",
                        f"Candidate scanner missed SDK typed unit on {tree_label}: "
                        f"{rel} '{s_fp}' ({bv} -> {cv})",
                        file=rel,
                        category="sdk_typed_unit_defs",
                        fingerprint=s_fp,
                        tree=tree_label,
                        base_scanner_count=bv,
                        cand_scanner_count=cv,
                    )
                )
            elif cv > bv:
                site_gains.append(
                    {
                        "tree": tree_label,
                        "file": rel,
                        "category": "sdk_typed_unit_defs",
                        "fingerprint": s_fp,
                        "base_scanner_count": bv,
                        "cand_scanner_count": cv,
                    }
                )

    summary = {
        "tree": tree_label,
        "lost_files": lost_files,
        "added_files": added_files,
        "site_loss_count": len(site_losses),
        "site_gain_count": len(site_gains),
        "site_losses": site_losses,
        "site_gains": site_gains,
    }
    return violations, summary


def validate_baseline_structure(
    doc: Any,
    side: str,
    known_targets: Set[str],
    classify_target_fn: Any,
) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """Validate baseline schema, counts, fingerprint categories, targets, and hierarchy sums."""
    violations: List[Dict[str, Any]] = []
    if not isinstance(doc, dict):
        raise InputError("invalid_baseline_shape", f"{side} baseline JSON root must be an object", f"{side}:{BASELINE_REL_PATH.as_posix()}")

    files_map = doc.get("files")
    summary = doc.get("summary")
    if not isinstance(files_map, dict):
        raise InputError("invalid_baseline_shape", f"{side} baseline missing 'files' object", f"{side}:{BASELINE_REL_PATH.as_posix()}")
    if not isinstance(summary, dict):
        raise InputError("invalid_baseline_shape", f"{side} baseline missing 'summary' object", f"{side}:{BASELINE_REL_PATH.as_posix()}")
    by_target = summary.get("by_target")
    grand = summary.get("grand_totals")
    if not isinstance(by_target, dict) or not isinstance(grand, dict):
        raise InputError(
            "invalid_baseline_shape",
            f"{side} baseline summary must contain 'by_target' and 'grand_totals' objects",
            f"{side}:{BASELINE_REL_PATH.as_posix()}",
        )

    enforced = doc.get("enforced_scopes")
    if not isinstance(enforced, list):
        violations.append(
            make_violation(
                "invalid_enforced_scopes",
                f"{side} baseline 'enforced_scopes' must be a list",
                file=BASELINE_REL_PATH.as_posix(),
                side=side,
            )
        )
    deferred = doc.get("deferred_typed_offsets")
    if not isinstance(deferred, list):
        violations.append(
            make_violation(
                "invalid_deferred_typed_offsets",
                f"{side} baseline 'deferred_typed_offsets' must be a list",
                file=BASELINE_REL_PATH.as_posix(),
                side=side,
            )
        )

    schema_ver = doc.get("schema_version")
    if not is_strict_int(schema_ver) or schema_ver < 1:
        violations.append(
            make_violation(
                "invalid_schema_version",
                f"{side} baseline schema_version must be integer >= 1, got {schema_ver!r}",
                file=BASELINE_REL_PATH.as_posix(),
                side=side,
            )
        )

    target_accum: Dict[str, Counter[str]] = defaultdict(Counter)
    parsed_files: Dict[str, Dict[str, Any]] = {}

    for rel, entry in sorted(files_map.items()):
        if not isinstance(entry, dict):
            violations.append(
                make_violation(
                    "invalid_file_entry",
                    f"{side} baseline files[{rel!r}] is not an object",
                    file=str(rel),
                    side=side,
                )
            )
            continue
        norm_rel = normalize_rel_path(str(rel))
        if norm_rel != rel or norm_rel.startswith("/") or ".." in Path(norm_rel).parts:
            violations.append(
                make_violation(
                    "invalid_file_path",
                    f"{side} baseline has non-canonical file path key {rel!r}",
                    file=str(rel),
                    side=side,
                )
            )
        target = entry.get("target")
        if not isinstance(target, str) or target not in known_targets:
            violations.append(
                make_violation(
                    "unknown_target",
                    f"{side} baseline {rel} declares unknown target {target!r}",
                    file=str(rel),
                    side=side,
                    target=target,
                )
            )
        elif callable(classify_target_fn):
            expected_target = classify_target_fn(norm_rel)
            if target != expected_target:
                violations.append(
                    make_violation(
                        "target_mismatch",
                        f"{side} baseline {rel} declares target {target!r}, expected {expected_target!r}",
                        file=str(rel),
                        side=side,
                        declared_target=target,
                        expected_target=expected_target,
                    )
                )

        counts = entry.get("counts")
        if not isinstance(counts, dict):
            violations.append(
                make_violation(
                    "invalid_counts",
                    f"{side} baseline {rel} missing 'counts' object",
                    file=str(rel),
                    side=side,
                )
            )
            continue

        clean_counts: Dict[str, int] = {}
        for k in ALL_COUNT_KEYS:
            v = counts.get(k, 0)
            if not is_strict_int(v) or v < 0:
                violations.append(
                    make_violation(
                        "invalid_count",
                        f"{side} baseline {rel} counts.{k} must be non-negative integer, got {v!r}",
                        file=str(rel),
                        side=side,
                        field=f"counts.{k}",
                    )
                )
                clean_counts[k] = 0
            else:
                clean_counts[k] = int(v)

        fps = entry.get("raw_offset_fingerprints")
        if not isinstance(fps, dict):
            violations.append(
                make_violation(
                    "invalid_fingerprints",
                    f"{side} baseline {rel} missing 'raw_offset_fingerprints' object",
                    file=str(rel),
                    side=side,
                )
            )
            fps = {}

        fps_by_cat: Dict[str, Dict[str, int]] = {cat: {} for cat in CATEGORIES}
        fp_cat_sums: Counter[str] = Counter()
        total_fp_sum = 0
        for fp, fv in sorted(fps.items()):
            if not isinstance(fp, str) or not fp:
                violations.append(
                    make_violation(
                        "invalid_fingerprint",
                        f"{side} baseline {rel} contains empty/non-string fingerprint key {fp!r}",
                        file=str(rel),
                        side=side,
                    )
                )
                continue
            if not is_strict_int(fv):
                violations.append(
                    make_violation(
                        "invalid_count",
                        f"{side} baseline {rel} fingerprint '{fp}' count must be integer, got {fv!r}",
                        file=str(rel),
                        fingerprint=fp,
                        side=side,
                    )
                )
                continue
            if fv == 0:
                violations.append(
                    make_violation(
                        "zero_count_fingerprint",
                        f"{side} baseline {rel} retains zero-count fingerprint '{fp}'",
                        file=str(rel),
                        fingerprint=fp,
                        side=side,
                    )
                )
                continue
            if fv < 0:
                violations.append(
                    make_violation(
                        "invalid_count",
                        f"{side} baseline {rel} fingerprint '{fp}' has negative count {fv}",
                        file=str(rel),
                        fingerprint=fp,
                        side=side,
                    )
                )
                continue
            cat = fingerprint_to_category(fp)
            if cat is None:
                violations.append(
                    make_violation(
                        "unknown_fingerprint_prefix",
                        f"{side} baseline {rel} fingerprint '{fp}' has unrecognized category prefix",
                        file=str(rel),
                        fingerprint=fp,
                        side=side,
                    )
                )
            else:
                fps_by_cat[cat][fp] = int(fv)
                fp_cat_sums[cat] += int(fv)
            total_fp_sum += int(fv)

        for cat in CATEGORIES:
            if fp_cat_sums[cat] != clean_counts[cat]:
                violations.append(
                    make_violation(
                        "category_fingerprint_mismatch",
                        f"{side} baseline {rel} {cat} count ({clean_counts[cat]}) "
                        f"!= sum of '{cat}' fingerprints ({fp_cat_sums[cat]})",
                        file=str(rel),
                        category=cat,
                        side=side,
                        declared_count=clean_counts[cat],
                        fingerprint_sum=fp_cat_sums[cat],
                    )
                )

        cat_total = sum(clean_counts[c] for c in CATEGORIES)
        if cat_total != clean_counts["total_raw_offset_sites"]:
            violations.append(
                make_violation(
                    "summary_mismatch",
                    f"{side} baseline {rel} category sum ({cat_total}) "
                    f"!= total_raw_offset_sites ({clean_counts['total_raw_offset_sites']})",
                    file=str(rel),
                    side=side,
                    category_sum=cat_total,
                    total_raw_offset_sites=clean_counts["total_raw_offset_sites"],
                )
            )
        if total_fp_sum != clean_counts["total_raw_offset_sites"]:
            violations.append(
                make_violation(
                    "summary_mismatch",
                    f"{side} baseline {rel} raw_offset_fingerprints sum ({total_fp_sum}) "
                    f"!= total_raw_offset_sites ({clean_counts['total_raw_offset_sites']})",
                    file=str(rel),
                    side=side,
                    fingerprint_sum=total_fp_sum,
                    total_raw_offset_sites=clean_counts["total_raw_offset_sites"],
                )
            )

        sdk_fps_raw = entry.get("sdk_typed_unit_fingerprints", {})
        clean_sdk_fps: Dict[str, int] = {}
        if not isinstance(sdk_fps_raw, dict):
            violations.append(
                make_violation(
                    "invalid_fingerprints",
                    f"{side} baseline {rel} 'sdk_typed_unit_fingerprints' must be an object",
                    file=str(rel),
                    side=side,
                )
            )
        else:
            sdk_sum = 0
            for sfp, sfv in sorted(sdk_fps_raw.items()):
                if not is_strict_int(sfv) or sfv <= 0:
                    code = "zero_count_fingerprint" if sfv == 0 else "invalid_count"
                    violations.append(
                        make_violation(
                            code,
                            f"{side} baseline {rel} sdk_typed_unit_fingerprints['{sfp}'] invalid value {sfv!r}",
                            file=str(rel),
                            category="sdk_typed_unit_defs",
                            fingerprint=str(sfp),
                            side=side,
                        )
                    )
                    continue
                clean_sdk_fps[str(sfp)] = int(sfv)
                sdk_sum += int(sfv)
            if sdk_sum != clean_counts["sdk_typed_unit_defs"]:
                violations.append(
                    make_violation(
                        "summary_mismatch",
                        f"{side} baseline {rel} sdk_typed_unit_fingerprints sum ({sdk_sum}) "
                        f"!= counts.sdk_typed_unit_defs ({clean_counts['sdk_typed_unit_defs']})",
                        file=str(rel),
                        category="sdk_typed_unit_defs",
                        side=side,
                    )
                )

        if isinstance(target, str):
            acc = target_accum[target]
            acc["files"] += 1
            for k in ALL_COUNT_KEYS:
                acc[k] += clean_counts[k]

        parsed_files[str(rel)] = {
            "target": str(target) if isinstance(target, str) else "unknown",
            "counts": clean_counts,
            "fps_by_cat": fps_by_cat,
            "sdk_fps": clean_sdk_fps,
        }

    # Check summary.by_target
    for t, tsum in sorted(by_target.items()):
        if t not in known_targets:
            violations.append(
                make_violation(
                    "unknown_target",
                    f"{side} baseline summary.by_target contains unknown target {t!r}",
                    file=BASELINE_REL_PATH.as_posix(),
                    side=side,
                    target=t,
                )
            )
            continue
        if not isinstance(tsum, dict):
            violations.append(
                make_violation(
                    "summary_mismatch",
                    f"{side} baseline summary.by_target.{t} is not an object",
                    file=BASELINE_REL_PATH.as_posix(),
                    side=side,
                    target=t,
                )
            )
            continue
        acc = target_accum.get(t, Counter())
        for k in TARGET_SUMMARY_KEYS:
            val = tsum.get(k)
            if not is_strict_int(val) or val < 0:
                violations.append(
                    make_violation(
                        "invalid_count",
                        f"{side} baseline summary.by_target.{t}.{k} must be non-negative integer, got {val!r}",
                        file=BASELINE_REL_PATH.as_posix(),
                        side=side,
                        target=t,
                        field=k,
                    )
                )
            elif acc[k] != val:
                violations.append(
                    make_violation(
                        "summary_mismatch",
                        f"{side} baseline summary.by_target.{t}.{k}: sum(files)={acc[k]} != summary={val}",
                        file=BASELINE_REL_PATH.as_posix(),
                        side=side,
                        target=t,
                        field=k,
                        computed=acc[k],
                        declared=val,
                    )
                )

    # Check summary.grand_totals
    for k in GRAND_SUMMARY_KEYS:
        gval = grand.get(k)
        if not is_strict_int(gval) or gval < 0:
            violations.append(
                make_violation(
                    "invalid_count",
                    f"{side} baseline summary.grand_totals.{k} must be non-negative integer, got {gval!r}",
                    file=BASELINE_REL_PATH.as_posix(),
                    side=side,
                    field=k,
                )
            )
            continue
        t_sum = 0
        for tsum in by_target.values():
            if isinstance(tsum, dict) and is_strict_int(tsum.get(k, 0)):
                t_sum += int(tsum.get(k, 0))
        if t_sum != gval:
            violations.append(
                make_violation(
                    "summary_mismatch",
                    f"{side} baseline summary.grand_totals.{k}: sum(by_target)={t_sum} != grand_totals={gval}",
                    file=BASELINE_REL_PATH.as_posix(),
                    side=side,
                    field=k,
                    computed=t_sum,
                    declared=gval,
                )
            )

    return violations, {"files": parsed_files, "enforced_scopes": enforced or [], "deferred_typed_offsets": deferred or []}


def _normalize_enforced_scope(rule: Any, side: str, idx: int) -> Tuple[Optional[Dict[str, Any]], List[Dict[str, Any]]]:
    violations: List[Dict[str, Any]] = []
    if not isinstance(rule, dict):
        violations.append(
            make_violation(
                "invalid_enforced_scope",
                f"{side} baseline enforced_scopes[{idx}] is not an object",
                file=BASELINE_REL_PATH.as_posix(),
                side=side,
            )
        )
        return None, violations

    r_file = normalize_rel_path(str(rule.get("file", "")))
    if not r_file:
        violations.append(
            make_violation(
                "invalid_enforced_scope",
                f"{side} baseline enforced_scopes[{idx}] missing 'file'",
                file=BASELINE_REL_PATH.as_posix(),
                side=side,
            )
        )
        return None, violations

    fn_raw = rule.get("function")
    r_fn = str(fn_raw).strip() if fn_raw not in (None, "", "*") else "*"
    access = str(rule.get("access", "any")).strip().lower()
    if access not in VALID_ACCESS_MODES:
        violations.append(
            make_violation(
                "invalid_enforced_scope",
                f"{side} baseline enforced_scopes[{idx}] ({r_file}::{r_fn}) invalid access mode {access!r}",
                file=r_file,
                side=side,
            )
        )

    forbid_offsets: Set[int] = set()
    for field_name in ("forbid_raw_offsets", "forbid_hex", "forbid_displacements"):
        raw_vals = rule.get(field_name)
        if raw_vals is None:
            continue
        if not isinstance(raw_vals, list):
            violations.append(
                make_violation(
                    "invalid_enforced_scope",
                    f"{side} baseline enforced_scopes[{idx}] ({r_file}::{r_fn}) {field_name} must be a list",
                    file=r_file,
                    side=side,
                )
            )
            continue
        for val in raw_vals:
            parsed = parse_offset_int(val)
            if parsed is None:
                violations.append(
                    make_violation(
                        "invalid_enforced_scope",
                        f"{side} baseline enforced_scopes[{idx}] ({r_file}::{r_fn}) invalid offset {val!r} in {field_name}",
                        file=r_file,
                        side=side,
                    )
                )
            else:
                forbid_offsets.add(parsed)

    raw_pats = rule.get("forbid_patterns")
    forbid_patterns: Set[str] = set()
    if raw_pats is not None:
        if not isinstance(raw_pats, list):
            violations.append(
                make_violation(
                    "invalid_enforced_scope",
                    f"{side} baseline enforced_scopes[{idx}] ({r_file}::{r_fn}) forbid_patterns must be a list",
                    file=r_file,
                    side=side,
                )
            )
        else:
            for pat in raw_pats:
                if not isinstance(pat, str) or not pat:
                    violations.append(
                        make_violation(
                            "invalid_enforced_scope",
                            f"{side} baseline enforced_scopes[{idx}] ({r_file}::{r_fn}) invalid pattern {pat!r}",
                            file=r_file,
                            side=side,
                        )
                    )
                else:
                    try:
                        re.compile(pat)
                    except re.error as exc:
                        violations.append(
                            make_violation(
                                "invalid_enforced_scope",
                                f"{side} baseline enforced_scopes[{idx}] ({r_file}::{r_fn}) bad regex {pat!r}: {exc}",
                                file=r_file,
                                side=side,
                            )
                        )
                    forbid_patterns.add(pat)

    forbid_all = bool(rule.get("forbid_all_raw_offsets", False)) or (
        not forbid_offsets and not forbid_patterns
    )
    reason = str(rule.get("reason", "")).strip()
    if not reason:
        violations.append(
            make_violation(
                "enforced_scope_empty_reason",
                f"{side} baseline enforced_scopes[{idx}] ({r_file}::{r_fn}) has empty 'reason'",
                file=r_file,
                side=side,
                scope_function=r_fn,
            )
        )

    return {
        "key": (r_file, r_fn, access),
        "file": r_file,
        "function": r_fn,
        "access": access,
        "forbid_all": forbid_all,
        "forbid_offsets": forbid_offsets,
        "forbid_patterns": forbid_patterns,
        "reason": reason,
    }, violations


def compare_enforced_scopes(
    base_list: Sequence[Any],
    cand_list: Sequence[Any],
    cand_scan_files: Set[str],
) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    violations: List[Dict[str, Any]] = []
    base_map: Dict[Tuple[str, str, str], Dict[str, Any]] = {}
    cand_map: Dict[Tuple[str, str, str], Dict[str, Any]] = {}
    cand_by_file_fn: Dict[Tuple[str, str], List[Dict[str, Any]]] = defaultdict(list)

    for idx, rule in enumerate(base_list):
        norm, errs = _normalize_enforced_scope(rule, "base", idx)
        violations.extend(errs)
        if norm is not None:
            k = norm["key"]
            if k in base_map:
                violations.append(
                    make_violation(
                        "enforced_scope_duplicate",
                        f"base baseline has duplicate enforced_scopes key {k}",
                        file=norm["file"],
                        side="base",
                    )
                )
            base_map[k] = norm

    for idx, rule in enumerate(cand_list):
        norm, errs = _normalize_enforced_scope(rule, "candidate", idx)
        violations.extend(errs)
        if norm is not None:
            k = norm["key"]
            if k in cand_map:
                violations.append(
                    make_violation(
                        "enforced_scope_duplicate",
                        f"candidate baseline has duplicate enforced_scopes key {k}",
                        file=norm["file"],
                        side="candidate",
                    )
                )
            cand_map[k] = norm
            cand_by_file_fn[(norm["file"], norm["function"])].append(norm)

    removed: List[Dict[str, Any]] = []
    narrowed: List[Dict[str, Any]] = []
    mutated: List[Dict[str, Any]] = []
    tightened: List[Dict[str, Any]] = []
    added: List[Dict[str, Any]] = []

    for k in sorted(base_map.keys()):
        b = base_map[k]
        if k not in cand_map:
            alts = cand_by_file_fn.get((b["file"], b["function"]), [])
            if alts:
                alt_accesses = sorted({a["access"] for a in alts})
                narrowed.append(
                    {
                        "file": b["file"],
                        "function": b["function"],
                        "base_access": b["access"],
                        "cand_accesses": alt_accesses,
                        "kind": "access_changed_or_narrowed",
                    }
                )
                violations.append(
                    make_violation(
                        "enforced_scope_narrowed",
                        f"enforced_scopes access narrowed/mutated for {b['file']}::{b['function']}: "
                        f"'{b['access']}' -> {alt_accesses}",
                        file=b["file"],
                        scope_function=b["function"],
                        base_access=b["access"],
                        cand_accesses=alt_accesses,
                    )
                )
            else:
                removed.append({"file": b["file"], "function": b["function"], "access": b["access"]})
                violations.append(
                    make_violation(
                        "enforced_scope_removed",
                        f"enforced_scopes rule removed: {b['file']}::{b['function']} (access={b['access']})",
                        file=b["file"],
                        scope_function=b["function"],
                        access=b["access"],
                    )
                )
            continue

        c = cand_map[k]
        rule_narrowed = False
        if b["forbid_all"] and not c["forbid_all"]:
            rule_narrowed = True
            narrowed.append(
                {
                    "file": b["file"],
                    "function": b["function"],
                    "access": b["access"],
                    "kind": "forbid_all_disabled",
                }
            )
            violations.append(
                make_violation(
                    "enforced_scope_narrowed",
                    f"enforced_scopes rule {b['file']}::{b['function']} disabled forbid_all_raw_offsets",
                    file=b["file"],
                    scope_function=b["function"],
                    access=b["access"],
                )
            )

        missing_offs = sorted(b["forbid_offsets"] - c["forbid_offsets"])
        if missing_offs:
            rule_narrowed = True
            narrowed.append(
                {
                    "file": b["file"],
                    "function": b["function"],
                    "access": b["access"],
                    "kind": "forbid_offsets_removed",
                    "removed_offsets": missing_offs,
                }
            )
            violations.append(
                make_violation(
                    "enforced_scope_narrowed",
                    f"enforced_scopes rule {b['file']}::{b['function']} removed forbidden offset(s): {missing_offs}",
                    file=b["file"],
                    scope_function=b["function"],
                    access=b["access"],
                    removed_offsets=missing_offs,
                )
            )

        missing_pats = sorted(b["forbid_patterns"] - c["forbid_patterns"])
        if missing_pats:
            rule_narrowed = True
            narrowed.append(
                {
                    "file": b["file"],
                    "function": b["function"],
                    "access": b["access"],
                    "kind": "forbid_patterns_removed",
                    "removed_patterns": missing_pats,
                }
            )
            violations.append(
                make_violation(
                    "enforced_scope_narrowed",
                    f"enforced_scopes rule {b['file']}::{b['function']} removed forbidden pattern(s): {missing_pats}",
                    file=b["file"],
                    scope_function=b["function"],
                    access=b["access"],
                    removed_patterns=missing_pats,
                )
            )

        if b["reason"] != c["reason"]:
            mutated.append(
                {
                    "file": b["file"],
                    "function": b["function"],
                    "access": b["access"],
                    "kind": "reason_drift",
                    "base_reason": b["reason"],
                    "cand_reason": c["reason"],
                }
            )
            if c["reason"]:
                violations.append(
                    make_violation(
                        "enforced_scope_reason_drift",
                        f"enforced_scopes rule {b['file']}::{b['function']} reason drifted",
                        file=b["file"],
                        scope_function=b["function"],
                        access=b["access"],
                        base_reason=b["reason"],
                        cand_reason=c["reason"],
                    )
                )

        added_offs = sorted(c["forbid_offsets"] - b["forbid_offsets"])
        added_pats = sorted(c["forbid_patterns"] - b["forbid_patterns"])
        if not rule_narrowed and ((c["forbid_all"] and not b["forbid_all"]) or added_offs or added_pats):
            tightened.append(
                {
                    "file": b["file"],
                    "function": b["function"],
                    "access": b["access"],
                    "added_offsets": added_offs,
                    "added_patterns": added_pats,
                }
            )

    for k in sorted(set(cand_map.keys()) - set(base_map.keys())):
        c = cand_map[k]
        added.append({"file": c["file"], "function": c["function"], "access": c["access"], "reason": c["reason"]})
        if c["file"] not in cand_scan_files:
            violations.append(
                make_violation(
                    "enforced_scope_missing_file",
                    f"Added enforced_scopes rule targets missing file {c['file']}",
                    file=c["file"],
                    scope_function=c["function"],
                    access=c["access"],
                )
            )

    return violations, {
        "base_count": len(base_map),
        "cand_count": len(cand_map),
        "removed": removed,
        "narrowed": narrowed,
        "mutated": mutated,
        "tightened": tightened,
        "added": added,
    }


def _normalize_deferred_entry(item: Any, side: str, idx: int) -> Tuple[Optional[Dict[str, Any]], List[Dict[str, Any]]]:
    violations: List[Dict[str, Any]] = []
    if not isinstance(item, dict):
        violations.append(
            make_violation(
                "invalid_deferred_typed_offset",
                f"{side} baseline deferred_typed_offsets[{idx}] is not an object",
                file=BASELINE_REL_PATH.as_posix(),
                side=side,
            )
        )
        return None, violations

    d_file = normalize_rel_path(str(item.get("file", "")))
    d_fn = str(item.get("function") or "<file>").strip()
    d_unit = str(item.get("unit_type") or item.get("unit") or "").strip()
    d_name = str(item.get("name", "")).strip()
    d_int = item.get("int_value")
    d_hex = str(item.get("hex_value", "")).strip()
    d_reason = str(item.get("reason", "")).strip()

    if not d_file or not d_unit or not d_name or not is_strict_int(d_int):
        violations.append(
            make_violation(
                "invalid_deferred_typed_offset",
                f"{side} baseline deferred_typed_offsets[{idx}] missing required fields "
                f"(file={d_file!r}, unit_type={d_unit!r}, name={d_name!r}, int_value={d_int!r})",
                file=d_file or BASELINE_REL_PATH.as_posix(),
                side=side,
            )
        )
        return None, violations

    expected_hex = format_hex(int(d_int))
    expected_fp = f"sdk_unit:{d_fn}:{d_unit}:{d_name}={expected_hex}"
    d_fp = str(item.get("fingerprint") or "").strip()
    if d_fp != expected_fp:
        violations.append(
            make_violation(
                "deferred_typed_offset_mutated",
                f"{side} baseline deferred_typed_offsets[{idx}] fingerprint '{d_fp}' != expected '{expected_fp}'",
                file=d_file,
                fingerprint=d_fp,
                side=side,
            )
        )
    if d_hex and d_hex.lower() != expected_hex.lower():
        violations.append(
            make_violation(
                "deferred_typed_offset_mutated",
                f"{side} baseline deferred_typed_offsets[{idx}] hex_value '{d_hex}' != expected '{expected_hex}'",
                file=d_file,
                fingerprint=expected_fp,
                side=side,
            )
        )
    if not d_reason:
        violations.append(
            make_violation(
                "deferred_typed_offset_empty_reason",
                f"{side} baseline deferred_typed_offsets '{d_name}' ({d_unit}) in {d_file}::{d_fn} has empty 'reason'",
                file=d_file,
                fingerprint=expected_fp,
                side=side,
            )
        )

    return {
        "key": (d_file, d_fn, d_unit, d_name),
        "file": d_file,
        "function": d_fn,
        "unit_type": d_unit,
        "name": d_name,
        "int_value": int(d_int),
        "hex_value": d_hex,
        "fingerprint": d_fp or expected_fp,
        "reason": d_reason,
    }, violations


def compare_deferred_typed_offsets(
    base_list: Sequence[Any],
    cand_list: Sequence[Any],
    cand_scan_summary: Mapping[str, Dict[str, Any]],
) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    violations: List[Dict[str, Any]] = []
    base_map: Dict[Tuple[str, str, str, str], Dict[str, Any]] = {}
    cand_map: Dict[Tuple[str, str, str, str], Dict[str, Any]] = {}

    for idx, item in enumerate(base_list):
        norm, errs = _normalize_deferred_entry(item, "base", idx)
        violations.extend(errs)
        if norm is not None:
            k = norm["key"]
            if k in base_map:
                violations.append(
                    make_violation(
                        "deferred_typed_offset_duplicate",
                        f"base baseline has duplicate deferred_typed_offsets key {k}",
                        file=norm["file"],
                        side="base",
                    )
                )
            base_map[k] = norm

    for idx, item in enumerate(cand_list):
        norm, errs = _normalize_deferred_entry(item, "candidate", idx)
        violations.extend(errs)
        if norm is not None:
            k = norm["key"]
            if k in cand_map:
                violations.append(
                    make_violation(
                        "deferred_typed_offset_duplicate",
                        f"candidate baseline has duplicate deferred_typed_offsets key {k}",
                        file=norm["file"],
                        side="candidate",
                    )
                )
            cand_map[k] = norm

    added: List[Dict[str, Any]] = []
    removed: List[Dict[str, Any]] = []
    mutated: List[Dict[str, Any]] = []

    for k in sorted(set(cand_map.keys()) - set(base_map.keys())):
        c = cand_map[k]
        added.append(
            {
                "file": c["file"],
                "function": c["function"],
                "unit_type": c["unit_type"],
                "name": c["name"],
                "fingerprint": c["fingerprint"],
                "reason": c["reason"],
            }
        )
        violations.append(
            make_violation(
                "deferred_typed_offset_added",
                f"Unapproved deferred_typed_offsets entry added: {c['file']}::{c['function']} {c['unit_type']} {c['name']}={c['hex_value']}",
                file=c["file"],
                fingerprint=c["fingerprint"],
            )
        )

    for k in sorted(set(base_map.keys()) - set(cand_map.keys())):
        b = base_map[k]
        live_sdk_fps = cand_scan_summary.get(b["file"], {}).get("sdk_fps", {})
        still_used = live_sdk_fps.get(b["fingerprint"], 0) > 0
        removed.append(
            {
                "file": b["file"],
                "function": b["function"],
                "unit_type": b["unit_type"],
                "name": b["name"],
                "fingerprint": b["fingerprint"],
                "still_used_in_candidate": still_used,
            }
        )
        code = "deferred_typed_offset_removed_while_used" if still_used else "deferred_typed_offset_removed"
        violations.append(
            make_violation(
                code,
                f"deferred_typed_offsets entry removed ({'still referenced in candidate!' if still_used else 'unexplained removal'}): "
                f"{b['file']}::{b['function']} {b['unit_type']} {b['name']}",
                file=b["file"],
                fingerprint=b["fingerprint"],
                still_used_in_candidate=still_used,
            )
        )

    for k in sorted(set(base_map.keys()) & set(cand_map.keys())):
        b = base_map[k]
        c = cand_map[k]
        if (
            b["int_value"] != c["int_value"]
            or b["hex_value"] != c["hex_value"]
            or b["fingerprint"] != c["fingerprint"]
            or b["unit_type"] != c["unit_type"]
        ):
            mutated.append(
                {
                    "file": b["file"],
                    "function": b["function"],
                    "name": b["name"],
                    "kind": "value_or_unit_changed",
                    "base_fp": b["fingerprint"],
                    "cand_fp": c["fingerprint"],
                }
            )
            violations.append(
                make_violation(
                    "deferred_typed_offset_mutated",
                    f"deferred_typed_offsets entry mutated: {b['file']}::{b['function']} {b['name']} "
                    f"({b['fingerprint']} -> {c['fingerprint']})",
                    file=b["file"],
                    fingerprint=c["fingerprint"],
                    base_fingerprint=b["fingerprint"],
                )
            )
        if b["reason"] != c["reason"]:
            mutated.append(
                {
                    "file": b["file"],
                    "function": b["function"],
                    "name": b["name"],
                    "kind": "reason_drift",
                    "base_reason": b["reason"],
                    "cand_reason": c["reason"],
                }
            )
            if c["reason"]:
                violations.append(
                    make_violation(
                        "deferred_typed_offset_reason_drift",
                        f"deferred_typed_offsets reason drifted for {b['file']}::{b['function']} {b['name']}",
                        file=b["file"],
                        fingerprint=b["fingerprint"],
                        base_reason=b["reason"],
                        cand_reason=c["reason"],
                    )
                )

    return violations, {
        "base_count": len(base_map),
        "cand_count": len(cand_map),
        "added": added,
        "removed": removed,
        "mutated": mutated,
    }


def _zero_file_policy() -> Dict[str, Any]:
    return {
        "target": "",
        "counts": {k: 0 for k in ALL_COUNT_KEYS},
        "fps_by_cat": {cat: {} for cat in CATEGORIES},
        "sdk_fps": {},
    }


def _zero_file_scan() -> Dict[str, Any]:
    return {
        "target": "",
        "counts": {k: 0 for k in ALL_COUNT_KEYS},
        "fps_by_cat": {cat: {} for cat in CATEGORIES},
        "fp_details": {},
        "sdk_fps": {},
        "sdk_details": {},
    }


def _detect_read_write_shifts(
    base_file_scan: Mapping[str, Any],
    cand_file_scan: Mapping[str, Any],
    rel: str,
) -> List[Dict[str, Any]]:
    """Detect sites in the same file/function/offset moving from read to write."""
    shifts: List[Dict[str, Any]] = []
    b_reads = base_file_scan["fps_by_cat"]["inline_memory_reads"]
    c_reads = cand_file_scan["fps_by_cat"]["inline_memory_reads"]
    b_writes = base_file_scan["fps_by_cat"]["inline_memory_writes"]
    c_writes = cand_file_scan["fps_by_cat"]["inline_memory_writes"]

    dec_reads: Dict[Tuple[str, Tuple[int, ...]], List[str]] = defaultdict(list)
    for fp, bv in b_reads.items():
        cv = c_reads.get(fp, 0)
        if cv < bv:
            dets = base_file_scan["fp_details"].get(("inline_memory_reads", fp), [])
            fn = dets[0]["function"] if dets else ""
            offs = tuple(dets[0]["offsets"]) if dets else ()
            if offs:
                dec_reads[(fn, offs)].append(fp)

    for fp, cv in sorted(c_writes.items()):
        bv = b_writes.get(fp, 0)
        if cv > bv:
            dets = cand_file_scan["fp_details"].get(("inline_memory_writes", fp), [])
            fn = dets[0]["function"] if dets else ""
            offs = tuple(dets[0]["offsets"]) if dets else ()
            if offs and (fn, offs) in dec_reads:
                shifts.append(
                    {
                        "file": rel,
                        "function": fn,
                        "offsets": list(offs),
                        "from_read_fps": sorted(dec_reads[(fn, offs)]),
                        "to_write_fp": fp,
                        "line": dets[0]["line"] if dets else None,
                    }
                )
    return shifts


def _inspect_endpoint_disk(root: Optional[Path], rel: str) -> str:
    """Inspect a rename endpoint on disk without following escaping symlinks.

    Returns one of: 'file', 'missing', 'broken_symlink', 'not_regular_file',
    'escapes_root', or 'unknown' (when root is not provided).
    """
    if root is None:
        return "unknown"
    rel_path = Path(rel)
    if rel_path.is_absolute() or ".." in rel_path.parts or rel_path.drive:
        return "escapes_root"
    candidate = root / rel_path
    try:
        resolved_root = root.resolve()
        if candidate.is_symlink():
            if not candidate.exists():
                return "broken_symlink"
            if not candidate.is_file():
                return "not_regular_file"
        elif not candidate.exists():
            return "missing"
        elif not candidate.is_file():
            return "not_regular_file"
        resolved_cand = candidate.resolve()
        if not resolved_cand.is_relative_to(resolved_root):
            return "escapes_root"
    except OSError:
        return "missing"
    return "file"


def _exact_case_entry_exists(root: Optional[Path], rel: str) -> bool:
    """Return True if `rel` exists on disk under `root` with matching path-component casing."""
    if root is None:
        return False
    cur = root
    parts = [p for p in rel.split("/") if p]
    if not parts:
        return False
    try:
        for part in parts:
            entries = os.listdir(cur)
            if part not in entries:
                return False
            cur = cur / part
    except OSError:
        return False
    return True


def _classify_endpoint_coverage(in_scan: bool, disk_state: str, actual_sites: int) -> str:
    """Explicitly distinguish scanned-with-sites, scanned-zero-sites, unscanned-on-disk, and missing."""
    if in_scan:
        return "scanned_zero_sites" if actual_sites == 0 else "scanned_with_sites"
    if disk_state == "file":
        return "exists_unscanned"
    if disk_state == "broken_symlink":
        return "broken_symlink"
    if disk_state == "not_regular_file":
        return "not_regular_file"
    if disk_state == "escapes_root":
        return "escapes_root"
    if disk_state == "missing":
        return "missing_on_disk"
    return "not_in_scan"


def load_rename_map(rename_map_path: Optional[Path]) -> Dict[str, str]:
    if rename_map_path is None:
        return {}
    data, _sha = load_json_unique(rename_map_path, rename_map_path.name)
    if not isinstance(data, dict):
        raise InputError("invalid_rename_map", "Rename map JSON must be an object mapping old_path -> new_path", rename_map_path.name)
    out: Dict[str, str] = {}
    seen_dest: Set[str] = set()
    for src, dst in sorted(data.items()):
        if not isinstance(src, str) or not isinstance(dst, str) or not src.strip() or not dst.strip():
            raise InputError("invalid_rename_map", f"Rename map entry must be non-empty strings: {src!r} -> {dst!r}", rename_map_path.name)
        ns = normalize_rel_path(src)
        nd = normalize_rel_path(dst)
        for label, rp in (("source", ns), ("destination", nd)):
            p = Path(rp)
            if p.is_absolute() or p.drive or rp.startswith("/") or ".." in p.parts:
                raise InputError(
                    "invalid_rename_map",
                    f"Rename map {label} path must be repository-relative without traversal: {rp!r}",
                    rename_map_path.name,
                )
        if ns == nd:
            raise InputError("invalid_rename_map", f"Rename map entry maps file to itself: {ns}", rename_map_path.name)
        if nd in seen_dest:
            raise InputError("invalid_rename_map", f"Rename map destination duplicated (must be 1-to-1): {nd}", rename_map_path.name)
        seen_dest.add(nd)
        out[ns] = nd
    return out


def compare_policy_and_actual(
    base_policy: Mapping[str, Any],
    cand_policy: Mapping[str, Any],
    base_scan: Mapping[str, Dict[str, Any]],
    cand_scan: Mapping[str, Dict[str, Any]],
    classify_target_fn: Any,
    rename_map: Mapping[str, str],
    base_root: Optional[Path] = None,
    cand_root: Optional[Path] = None,
) -> Tuple[List[Dict[str, Any]], Dict[str, Any], Dict[str, Any], Dict[str, Any], List[Dict[str, Any]], Dict[str, Any]]:
    violations: List[Dict[str, Any]] = []
    b_files = base_policy["files"]
    c_files = cand_policy["files"]

    # Validate explicit 1-to-1 rename map strictly against BOTH trusted scan results AND disk.
    # A baseline JSON key alone is NEVER accepted as proof that a file exists or was scanned.
    verified_renames: Dict[str, str] = {}
    rename_dest_to_src: Dict[str, str] = {}
    rename_meta: Dict[str, Dict[str, Any]] = {}
    failed_rename_records: Dict[str, Dict[str, Any]] = {}
    failed_rename_reasons_by_file: Dict[str, List[str]] = defaultdict(list)

    all_map_srcs = set(rename_map.keys())
    all_map_dsts = set(rename_map.values())
    chained_paths = all_map_srcs & all_map_dsts

    for old_rel, new_rel in sorted(rename_map.items()):
        ok = True
        reasons: List[str] = []

        src_in_bp = old_rel in b_files
        src_in_bs = old_rel in base_scan
        src_in_cp = old_rel in c_files
        src_in_cs = old_rel in cand_scan
        dst_in_bp = new_rel in b_files
        dst_in_bs = new_rel in base_scan
        dst_in_cp = new_rel in c_files
        dst_in_cs = new_rel in cand_scan

        src_disk = _inspect_endpoint_disk(base_root, old_rel)
        dst_disk = _inspect_endpoint_disk(cand_root, new_rel)
        src_cand_disk = _inspect_endpoint_disk(cand_root, old_rel)
        dst_base_disk = _inspect_endpoint_disk(base_root, new_rel)

        src_actual_sites = base_scan[old_rel]["counts"]["total_raw_offset_sites"] if src_in_bs else 0
        dst_actual_sites = cand_scan[new_rel]["counts"]["total_raw_offset_sites"] if dst_in_cs else 0
        src_coverage = _classify_endpoint_coverage(src_in_bs, src_disk, src_actual_sites)
        dst_coverage = _classify_endpoint_coverage(dst_in_cs, dst_disk, dst_actual_sites)

        # Bijection checks: chained mapping is disallowed in 1-to-1 rename maps
        if old_rel in chained_paths or new_rel in chained_paths:
            ok = False
            reasons.append("rename_mismatch")
            violations.append(
                make_violation(
                    "rename_mismatch",
                    f"Rename mapping {old_rel} -> {new_rel} participates in a chained mapping (must be 1-to-1)",
                    file=new_rel,
                    old_file=old_rel,
                )
            )

        # Source endpoint checks: must exist as a regular file on disk AND enter trusted base scan
        if not src_in_bs:
            ok = False
            if src_disk in ("missing", "broken_symlink", "not_regular_file", "escapes_root"):
                reason_code = "rename_source_missing"
                reasons.append(reason_code)
                violations.append(
                    make_violation(
                        reason_code,
                        f"Rename source {old_rel} -> {new_rel} is not a valid file on disk in base "
                        f"(disk_state={src_disk}, in_base_baseline={src_in_bp}, in_base_scan=False)",
                        file=old_rel,
                        new_file=new_rel,
                        reason=reason_code,
                        src_disk_state=src_disk,
                        src_coverage=src_coverage,
                    )
                )
            else:
                reason_code = "rename_source_not_scanned"
                reasons.append(reason_code)
                violations.append(
                    make_violation(
                        reason_code,
                        f"Rename source {old_rel} -> {new_rel} was not covered by trusted base scanner "
                        f"(disk_state={src_disk}, in_base_baseline={src_in_bp}, in_base_scan=False)",
                        file=old_rel,
                        new_file=new_rel,
                        reason=reason_code,
                        loss_kind="scanner_coverage_loss",
                        src_disk_state=src_disk,
                        src_coverage=src_coverage,
                    )
                )
        elif src_disk not in ("file", "unknown"):
            ok = False
            reasons.append("rename_source_missing")
            violations.append(
                make_violation(
                    "rename_source_missing",
                    f"Rename source {old_rel} -> {new_rel} disk state invalid in base ({src_disk})",
                    file=old_rel,
                    new_file=new_rel,
                    reason="rename_source_missing",
                    src_disk_state=src_disk,
                    src_coverage=src_coverage,
                )
            )

        # Destination endpoint checks: must exist as a regular file on disk AND enter trusted candidate scan
        if not dst_in_cs:
            ok = False
            if dst_disk in ("missing", "broken_symlink", "not_regular_file", "escapes_root"):
                reason_code = "rename_target_missing"
                reasons.append(reason_code)
                violations.append(
                    make_violation(
                        reason_code,
                        f"Rename target {new_rel} (from {old_rel}) is missing or not a regular file in candidate "
                        f"(disk_state={dst_disk}, in_cand_baseline={dst_in_cp}, in_cand_scan=False, "
                        f"lost_actual_sites={src_actual_sites})",
                        file=new_rel,
                        old_file=old_rel,
                        reason=reason_code,
                        dst_disk_state=dst_disk,
                        dst_coverage=dst_coverage,
                        src_coverage=src_coverage,
                        lost_actual_sites=src_actual_sites,
                    )
                )
            else:
                reason_code = "rename_target_not_scanned"
                reasons.append(reason_code)
                violations.append(
                    make_violation(
                        reason_code,
                        f"Rename target {new_rel} (from {old_rel}) exists outside trusted candidate scanner coverage "
                        f"(disk_state={dst_disk}, in_cand_baseline={dst_in_cp}, in_cand_scan=False, "
                        f"lost_actual_sites={src_actual_sites})",
                        file=new_rel,
                        old_file=old_rel,
                        reason=reason_code,
                        loss_kind="scanner_coverage_loss",
                        dst_disk_state=dst_disk,
                        dst_coverage=dst_coverage,
                        src_coverage=src_coverage,
                        lost_actual_sites=src_actual_sites,
                    )
                )
        elif dst_disk not in ("file", "unknown"):
            ok = False
            reasons.append("rename_target_missing")
            violations.append(
                make_violation(
                    "rename_target_missing",
                    f"Rename target {new_rel} (from {old_rel}) disk state invalid in candidate ({dst_disk}, "
                    f"lost_actual_sites={src_actual_sites})",
                    file=new_rel,
                    old_file=old_rel,
                    reason="rename_target_missing",
                    dst_disk_state=dst_disk,
                    dst_coverage=dst_coverage,
                    src_coverage=src_coverage,
                    lost_actual_sites=src_actual_sites,
                )
            )

        # Leftover stale source in candidate (baseline, scan, or exact-case file on disk)
        src_left_on_disk = (
            cand_root is not None
            and src_cand_disk != "missing"
            and (
                old_rel.lower() != new_rel.lower()
                or _exact_case_entry_exists(cand_root, old_rel)
            )
        )
        if src_in_cp or src_in_cs or src_left_on_disk:
            ok = False
            reasons.append("rename_mismatch")
            violations.append(
                make_violation(
                    "rename_mismatch",
                    f"Rename source {old_rel} still exists in candidate "
                    f"(in_cand_baseline={src_in_cp}, in_cand_scan={src_in_cs}, disk_state={src_cand_disk})",
                    file=old_rel,
                    new_file=new_rel,
                )
            )

        # Pre-existing unrelated destination in base (baseline, scan, or exact-case file on disk)
        dst_existed_on_disk = (
            base_root is not None
            and dst_base_disk != "missing"
            and (
                old_rel.lower() != new_rel.lower()
                or _exact_case_entry_exists(base_root, new_rel)
            )
        )
        if dst_in_bp or dst_in_bs or dst_existed_on_disk:
            ok = False
            reasons.append("rename_mismatch")
            violations.append(
                make_violation(
                    "rename_mismatch",
                    f"Rename destination {new_rel} already exists in base "
                    f"(in_base_baseline={dst_in_bp}, in_base_scan={dst_in_bs}, disk_state={dst_base_disk})",
                    file=new_rel,
                    old_file=old_rel,
                )
            )

        src_sha256: Optional[str] = None
        dst_sha256: Optional[str] = None
        content_match: Optional[bool] = None
        if base_root is not None and src_disk == "file":
            try:
                src_sha256 = sha256_file(base_root / old_rel)
            except OSError:
                src_sha256 = None
        if cand_root is not None and dst_disk == "file":
            try:
                dst_sha256 = sha256_file(cand_root / new_rel)
            except OSError:
                dst_sha256 = None
        if src_sha256 is not None and dst_sha256 is not None:
            content_match = src_sha256 == dst_sha256

        meta = {
            "from": old_rel,
            "to": new_rel,
            "src_coverage": src_coverage,
            "dst_coverage": dst_coverage,
            "src_disk_state": src_disk,
            "dst_disk_state": dst_disk,
            "src_in_base_scan": src_in_bs,
            "dst_in_cand_scan": dst_in_cs,
            "src_in_base_baseline": src_in_bp,
            "dst_in_cand_baseline": dst_in_cp,
            "src_actual_sites": src_actual_sites,
            "dst_actual_sites": dst_actual_sites,
            "content_sha256_match": content_match,
        }
        if src_sha256 is not None:
            meta["src_sha256"] = src_sha256
        if dst_sha256 is not None:
            meta["dst_sha256"] = dst_sha256
        rename_meta[old_rel] = meta

        if ok:
            verified_renames[old_rel] = new_rel
            rename_dest_to_src[new_rel] = old_rel
        else:
            rec = dict(meta)
            rec["status"] = "violation"
            rec["reason"] = reasons[0] if reasons else "rename_mismatch"
            rec["reasons"] = sorted(set(reasons))
            if not dst_in_cs:
                rec["lost_actual_sites"] = src_actual_sites
            failed_rename_records[old_rel] = rec
            failed_rename_reasons_by_file[old_rel].extend(rec["reasons"])
            failed_rename_reasons_by_file[new_rel].extend(rec["reasons"])

    all_files = sorted(set(b_files.keys()) | set(c_files.keys()) | set(base_scan.keys()) | set(cand_scan.keys()))

    policy_expanded: List[Dict[str, Any]] = []
    policy_reduced: List[Dict[str, Any]] = []
    policy_cat_changes: List[Dict[str, Any]] = []
    actual_increased: List[Dict[str, Any]] = []
    actual_decreased: List[Dict[str, Any]] = []
    actual_rw_shifts: List[Dict[str, Any]] = []
    sdk_increased: List[Dict[str, Any]] = []
    sdk_decreased: List[Dict[str, Any]] = []
    reduction_counter: Counter[str] = Counter()

    remaining_rows: List[Dict[str, Any]] = []

    policy_files_added = sorted(set(c_files.keys()) - set(b_files.keys()))
    policy_files_removed = sorted(set(b_files.keys()) - set(c_files.keys()))
    scan_files_added = sorted(set(cand_scan.keys()) - set(base_scan.keys()))
    scan_files_removed = sorted(set(base_scan.keys()) - set(cand_scan.keys()))

    totals = {
        "union_files": len(all_files),
        "base_baseline_files": len(b_files),
        "cand_baseline_files": len(c_files),
        "base_scanned_files": len(base_scan),
        "cand_scanned_files": len(cand_scan),
        "old_allow": {k: 0 for k in ("named_offset_defs", "inline_memory_reads", "inline_memory_writes", "total", "sdk_typed_unit_defs")},
        "new_allow": {k: 0 for k in ("named_offset_defs", "inline_memory_reads", "inline_memory_writes", "total", "sdk_typed_unit_defs")},
        "base_actual": {k: 0 for k in ("named_offset_defs", "inline_memory_reads", "inline_memory_writes", "total", "sdk_typed_unit_defs")},
        "cand_actual": {k: 0 for k in ("named_offset_defs", "inline_memory_reads", "inline_memory_writes", "total", "sdk_typed_unit_defs")},
        "old_surplus": 0,
        "new_surplus": 0,
        "surplus_delta": 0,
        "files_with_surplus_old": 0,
        "files_with_surplus_new": 0,
    }

    for rel in all_files:
        in_bp = rel in b_files
        in_cp = rel in c_files
        in_bs = rel in base_scan
        in_cs = rel in cand_scan

        bp = b_files.get(rel, _zero_file_policy())
        cp = c_files.get(rel, _zero_file_policy())
        bs = base_scan.get(rel, _zero_file_scan())
        cs = cand_scan.get(rel, _zero_file_scan())

        target = (
            cp["target"]
            or bp["target"]
            or cs["target"]
            or bs["target"]
            or (classify_target_fn(rel) if callable(classify_target_fn) else "unknown")
        )

        # Accumulate global totals
        for k in CATEGORIES:
            totals["old_allow"][k] += bp["counts"][k]
            totals["new_allow"][k] += cp["counts"][k]
            totals["base_actual"][k] += bs["counts"][k]
            totals["cand_actual"][k] += cs["counts"][k]
        totals["old_allow"]["total"] += bp["counts"]["total_raw_offset_sites"]
        totals["new_allow"]["total"] += cp["counts"]["total_raw_offset_sites"]
        totals["base_actual"]["total"] += bs["counts"]["total_raw_offset_sites"]
        totals["cand_actual"]["total"] += cs["counts"]["total_raw_offset_sites"]
        totals["old_allow"]["sdk_typed_unit_defs"] += bp["counts"]["sdk_typed_unit_defs"]
        totals["new_allow"]["sdk_typed_unit_defs"] += cp["counts"]["sdk_typed_unit_defs"]
        totals["base_actual"]["sdk_typed_unit_defs"] += bs["counts"]["sdk_typed_unit_defs"]
        totals["cand_actual"]["sdk_typed_unit_defs"] += cs["counts"]["sdk_typed_unit_defs"]

        old_surplus = bp["counts"]["total_raw_offset_sites"] - bs["counts"]["total_raw_offset_sites"]
        new_surplus = cp["counts"]["total_raw_offset_sites"] - cs["counts"]["total_raw_offset_sites"]
        if old_surplus > 0:
            totals["files_with_surplus_old"] += 1
        if new_surplus > 0:
            totals["files_with_surplus_new"] += 1

        file_has_violation = False
        file_reduction_kinds: Counter[str] = Counter()
        file_cat_red_notes: List[str] = []

        # Skip duplicate per-file expansion/deletion errors only when handled by verified rename below.
        is_rename_src = rel in verified_renames
        is_rename_dst = rel in rename_dest_to_src

        if not is_rename_src and not is_rename_dst:
            # 1. File deletion & removal checks
            if in_bp and not in_cp:
                if cs["counts"]["total_raw_offset_sites"] > 0:
                    file_has_violation = True
                    violations.append(
                        make_violation(
                            "file_deleted_from_baseline_with_live_sites",
                            f"File {rel} removed from candidate baseline while still containing "
                            f"{cs['counts']['total_raw_offset_sites']} live raw offset site(s)",
                            file=rel,
                            live_sites=cs["counts"]["total_raw_offset_sites"],
                        )
                    )
                elif bp["counts"]["total_raw_offset_sites"] > 0:
                    file_has_violation = True
                    violations.append(
                        make_violation(
                            "unexplained_file_deletion",
                            f"File {rel} removed from baseline (had {bp['counts']['total_raw_offset_sites']} "
                            f"allowlist sites) without verified rename or retirement record",
                            file=rel,
                            old_allow_total=bp["counts"]["total_raw_offset_sites"],
                        )
                    )
            if in_bs and not in_cs:
                if cp["counts"]["total_raw_offset_sites"] > 0:
                    file_has_violation = True
                    violations.append(
                        make_violation(
                            "leftover_allowlist_for_deleted_file",
                            f"Source file {rel} deleted from candidate but baseline retains "
                            f"{cp['counts']['total_raw_offset_sites']} allowlist site(s)",
                            file=rel,
                            new_allow_total=cp["counts"]["total_raw_offset_sites"],
                        )
                    )
                elif bs["counts"]["total_raw_offset_sites"] > 0 and not (in_bp and not in_cp):
                    file_has_violation = True
                    violations.append(
                        make_violation(
                            "unexplained_file_deletion",
                            f"Source file {rel} deleted (had {bs['counts']['total_raw_offset_sites']} "
                            f"live sites) without verified rename",
                            file=rel,
                            base_actual_total=bs["counts"]["total_raw_offset_sites"],
                        )
                    )

            # 2. Detect read -> write shifts in this file
            rw_shifts = _detect_read_write_shifts(bs, cs, rel)
            actual_rw_shifts.extend(rw_shifts)
            shifted_write_fps = {s["to_write_fp"] for s in rw_shifts}

            # 3. Separate ACTUAL scan delta (base scanner on B vs base scanner on C)
            for cat in CATEGORIES:
                b_cat_fps = bs["fps_by_cat"][cat]
                c_cat_fps = cs["fps_by_cat"][cat]
                old_allow_cat = bp["fps_by_cat"][cat]
                new_allow_cat = cp["fps_by_cat"][cat]

                for fp in sorted(set(b_cat_fps.keys()) | set(c_cat_fps.keys())):
                    bv = b_cat_fps.get(fp, 0)
                    cv = c_cat_fps.get(fp, 0)
                    oa = old_allow_cat.get(fp, 0)
                    na = new_allow_cat.get(fp, 0)
                    if cv > bv:
                        dets = cs["fp_details"].get((cat, fp), [])
                        first_line = dets[0]["line"] if dets else 1
                        all_lines = [d["line"] for d in dets]
                        first_desc = dets[0]["desc"] if dets else ""
                        is_under_old_surplus = cv <= oa
                        is_rw_shift = fp in shifted_write_fps
                        actual_increased.append(
                            {
                                "file": rel,
                                "line": first_line,
                                "lines": all_lines,
                                "category": cat,
                                "fingerprint": fp,
                                "expr": first_desc,
                                "base_actual": bv,
                                "cand_actual": cv,
                                "old_allow": oa,
                                "new_allow": na,
                                "under_old_surplus": is_under_old_surplus,
                                "read_to_write_shift": is_rw_shift,
                            }
                        )
                        file_has_violation = True
                        detail_prefix = "Read->write shift" if is_rw_shift else "New actual raw offset usage"
                        surplus_note = " (old surplus does NOT authorize new usage)" if is_under_old_surplus else ""
                        violations.append(
                            make_violation(
                                "read_to_write_shift" if is_rw_shift else "new_actual_usage",
                                f"{detail_prefix} in {rel}:{first_line} [{cat}] '{fp}': "
                                f"actual {bv} -> {cv} (old_allow={oa}, new_allow={na}){surplus_note}: {first_desc}",
                                file=rel,
                                line=first_line,
                                category=cat,
                                fingerprint=fp,
                                expr=first_desc,
                                base_actual=bv,
                                cand_actual=cv,
                                old_allow=oa,
                                new_allow=na,
                                under_old_surplus=is_under_old_surplus,
                            )
                        )
                    elif cv < bv:
                        actual_decreased.append(
                            {
                                "file": rel,
                                "category": cat,
                                "fingerprint": fp,
                                "base_actual": bv,
                                "cand_actual": cv,
                            }
                        )

                # 4. Separate POLICY delta (old baseline vs new baseline)
                fp_delta_sum = 0
                for fp in sorted(set(old_allow_cat.keys()) | set(new_allow_cat.keys())):
                    oa = old_allow_cat.get(fp, 0)
                    na = new_allow_cat.get(fp, 0)
                    bv = b_cat_fps.get(fp, 0)
                    cv = c_cat_fps.get(fp, 0)
                    fp_delta_sum += na - oa

                    if na > oa:
                        code = "new_file_with_allowlist" if not in_bp else "allowlist_expansion"
                        policy_expanded.append(
                            {
                                "file": rel,
                                "category": cat,
                                "fingerprint": fp,
                                "old_allow": oa,
                                "new_allow": na,
                                "base_actual": bv,
                                "cand_actual": cv,
                                "kind": code,
                            }
                        )
                        file_has_violation = True
                        violations.append(
                            make_violation(
                                code,
                                f"Allowlist expansion in {rel} [{cat}] '{fp}': {oa} -> {na} "
                                f"(actual {bv} -> {cv})",
                                file=rel,
                                category=cat,
                                fingerprint=fp,
                                old_allow=oa,
                                new_allow=na,
                                base_actual=bv,
                                cand_actual=cv,
                            )
                        )
                    elif na < oa:
                        if na < cv:
                            file_has_violation = True
                            dets = cs["fp_details"].get((cat, fp), [])
                            first_line = dets[0]["line"] if dets else 1
                            violations.append(
                                make_violation(
                                    "wrong_deletion_harms_used_site",
                                    f"Allowlist reduction harms still-used site in {rel}:{first_line} [{cat}] '{fp}': "
                                    f"allow {oa} -> {na} < candidate actual {cv}",
                                    file=rel,
                                    line=first_line,
                                    category=cat,
                                    fingerprint=fp,
                                    old_allow=oa,
                                    new_allow=na,
                                    cand_actual=cv,
                                )
                            )
                            classification = "wrong_deletion_harms_used_site"
                        elif bv > cv:
                            classification = "same_diff_removal"
                        elif bv == 0 and cv == 0:
                            classification = "migrated_surplus_retirement"
                        else:
                            classification = "unused_surplus_tightening"

                        retired_count = oa - na
                        reduction_counter[classification] += retired_count
                        file_reduction_kinds[classification] += retired_count
                        policy_reduced.append(
                            {
                                "file": rel,
                                "category": cat,
                                "fingerprint": fp,
                                "old_allow": oa,
                                "new_allow": na,
                                "retired": retired_count,
                                "base_actual": bv,
                                "cand_actual": cv,
                                "classification": classification,
                            }
                        )
                    elif cv > na:
                        # Unchanged allowlist but candidate actual exceeds it (already caught if cv > bv,
                        # or catches pre-existing deficit in candidate baseline).
                        if cv <= bv:
                            file_has_violation = True
                            dets = cs["fp_details"].get((cat, fp), [])
                            first_line = dets[0]["line"] if dets else 1
                            violations.append(
                                make_violation(
                                    "actual_exceeds_allowlist",
                                    f"Candidate actual exceeds allowlist in {rel}:{first_line} [{cat}] '{fp}': "
                                    f"actual={cv} > allow={na}",
                                    file=rel,
                                    line=first_line,
                                    category=cat,
                                    fingerprint=fp,
                                    cand_actual=cv,
                                    new_allow=na,
                                )
                            )

                # Category ceiling consistency checks
                old_cat_n = bp["counts"][cat]
                new_cat_n = cp["counts"][cat]
                cat_delta = new_cat_n - old_cat_n
                if cat_delta != 0:
                    policy_cat_changes.append(
                        {
                            "file": rel,
                            "category": cat,
                            "old_allow": old_cat_n,
                            "new_allow": new_cat_n,
                            "delta": cat_delta,
                            "fp_delta_sum": fp_delta_sum,
                        }
                    )
                    short_cat = cat.replace("named_offset_", "").replace("inline_memory_", "")
                    file_cat_red_notes.append(f"{short_cat}:{cat_delta:+d}")
                if new_cat_n > old_cat_n:
                    file_has_violation = True
                    violations.append(
                        make_violation(
                            "allowlist_category_expansion",
                            f"Allowlist category ceiling increased in {rel} [{cat}]: {old_cat_n} -> {new_cat_n}",
                            file=rel,
                            category=cat,
                            old_allow=old_cat_n,
                            new_allow=new_cat_n,
                        )
                    )
                if cat_delta != fp_delta_sum:
                    file_has_violation = True
                    violations.append(
                        make_violation(
                            "category_only_tweak",
                            f"Category ceiling delta ({cat_delta:+d}) does not match fingerprint delta ({fp_delta_sum:+d}) "
                            f"in {rel} [{cat}]",
                            file=rel,
                            category=cat,
                            category_delta=cat_delta,
                            fingerprint_delta=fp_delta_sum,
                        )
                    )
                if cs["counts"][cat] > new_cat_n:
                    file_has_violation = True
                    if new_cat_n < old_cat_n:
                        violations.append(
                            make_violation(
                                "wrong_deletion_harms_used_site",
                                f"Category ceiling reduced below candidate actual in {rel} [{cat}]: "
                                f"allow {old_cat_n} -> {new_cat_n} < cand_actual {cs['counts'][cat]}",
                                file=rel,
                                category=cat,
                                old_allow=old_cat_n,
                                new_allow=new_cat_n,
                                cand_actual=cs["counts"][cat],
                            )
                        )

            # 5. SDK typed unit actual & allowlist deltas
            for s_fp in sorted(set(bs["sdk_fps"].keys()) | set(cs["sdk_fps"].keys())):
                bv = bs["sdk_fps"].get(s_fp, 0)
                cv = cs["sdk_fps"].get(s_fp, 0)
                if cv > bv:
                    dets = cs["sdk_details"].get(s_fp, [])
                    ln = dets[0]["line"] if dets else 1
                    sdk_increased.append({"file": rel, "line": ln, "fingerprint": s_fp, "base_actual": bv, "cand_actual": cv})
                    file_has_violation = True
                    violations.append(
                        make_violation(
                            "new_actual_sdk_typed_unit",
                            f"New handwritten SDK typed unit in {rel}:{ln} '{s_fp}': {bv} -> {cv}",
                            file=rel,
                            line=ln,
                            category="sdk_typed_unit_defs",
                            fingerprint=s_fp,
                        )
                    )
                elif cv < bv:
                    sdk_decreased.append({"file": rel, "fingerprint": s_fp, "base_actual": bv, "cand_actual": cv})

            for s_fp in sorted(set(bp["sdk_fps"].keys()) | set(cp["sdk_fps"].keys())):
                oa = bp["sdk_fps"].get(s_fp, 0)
                na = cp["sdk_fps"].get(s_fp, 0)
                cv = cs["sdk_fps"].get(s_fp, 0)
                if na > oa:
                    file_has_violation = True
                    violations.append(
                        make_violation(
                            "sdk_allowlist_expansion",
                            f"SDK typed unit allowlist expanded in {rel} '{s_fp}': {oa} -> {na}",
                            file=rel,
                            category="sdk_typed_unit_defs",
                            fingerprint=s_fp,
                        )
                    )
                elif na < cv:
                    file_has_violation = True
                    violations.append(
                        make_violation(
                            "wrong_deletion_harms_used_site",
                            f"SDK typed unit allowlist reduced below live count in {rel} '{s_fp}': "
                            f"allow {oa} -> {na} < cand_actual {cv}",
                            file=rel,
                            category="sdk_typed_unit_defs",
                            fingerprint=s_fp,
                        )
                    )

        # Build remaining.csv row
        if (in_bp or in_bs) and (in_cp or in_cs):
            presence = "both"
        elif in_bp or in_bs:
            presence = "base_only"
        elif in_cp or in_cs:
            presence = "cand_only"
        else:
            presence = "unknown"
        if not in_bp and not in_cp and (in_bs or in_cs):
            presence = "scan_only"

        if file_reduction_kinds:
            red_cls = ",".join(f"{k}:{file_reduction_kinds[k]}" for k in sorted(file_reduction_kinds.keys()))
        else:
            red_cls = "none"

        if file_has_violation or rel in failed_rename_reasons_by_file:
            row_status = "violation"
        elif presence == "scan_only" and cs["counts"]["total_raw_offset_sites"] == 0:
            row_status = "zero_site_unbaselined"
        else:
            row_status = "ok"

        if is_rename_src:
            source_note = f"renamed_to:{verified_renames[rel]}"
        elif is_rename_dst:
            source_note = f"renamed_from:{rename_dest_to_src[rel]}"
        elif rel in failed_rename_reasons_by_file:
            fail_rs = ",".join(sorted(set(failed_rename_reasons_by_file[rel])))
            source_note = f"rename_violation:{fail_rs}"
        elif file_has_violation:
            source_note = "blocking_violation_see_policy_delta_json"
        elif file_reduction_kinds:
            cats_txt = ",".join(file_cat_red_notes) if file_cat_red_notes else "none"
            source_note = f"policy_reduced({cats_txt});{red_cls}"
        elif presence == "scan_only" and cs["counts"]["total_raw_offset_sites"] == 0:
            source_note = "zero_site_header_not_in_baseline"
        elif new_surplus > 0:
            source_note = "unchanged_legacy_surplus"
        else:
            source_note = "tight_or_zero"

        remaining_rows.append(
            {
                "target": target,
                "file": rel,
                "presence": presence,
                "old_allow_defs": bp["counts"]["named_offset_defs"],
                "old_allow_reads": bp["counts"]["inline_memory_reads"],
                "old_allow_writes": bp["counts"]["inline_memory_writes"],
                "old_allow_total": bp["counts"]["total_raw_offset_sites"],
                "new_allow_defs": cp["counts"]["named_offset_defs"],
                "new_allow_reads": cp["counts"]["inline_memory_reads"],
                "new_allow_writes": cp["counts"]["inline_memory_writes"],
                "new_allow_total": cp["counts"]["total_raw_offset_sites"],
                "base_actual_defs": bs["counts"]["named_offset_defs"],
                "base_actual_reads": bs["counts"]["inline_memory_reads"],
                "base_actual_writes": bs["counts"]["inline_memory_writes"],
                "base_actual_total": bs["counts"]["total_raw_offset_sites"],
                "cand_actual_defs": cs["counts"]["named_offset_defs"],
                "cand_actual_reads": cs["counts"]["inline_memory_reads"],
                "cand_actual_writes": cs["counts"]["inline_memory_writes"],
                "cand_actual_total": cs["counts"]["total_raw_offset_sites"],
                "old_surplus": old_surplus,
                "new_surplus": new_surplus,
                "surplus_delta": new_surplus - old_surplus,
                "allow_delta": cp["counts"]["total_raw_offset_sites"] - bp["counts"]["total_raw_offset_sites"],
                "actual_delta": cs["counts"]["total_raw_offset_sites"] - bs["counts"]["total_raw_offset_sites"],
                "reduction_classification": red_cls,
                "status": row_status,
                "source_note": source_note,
            }
        )

    # Validate ALL explicit 1-to-1 renames end-to-end (including failed endpoint checks)
    rename_records: List[Dict[str, Any]] = []
    remaining_by_file: Dict[str, Dict[str, Any]] = {r["file"]: r for r in remaining_rows}
    for old_rel, new_rel in sorted(rename_map.items()):
        if old_rel in failed_rename_records:
            rename_records.append(failed_rename_records[old_rel])
            continue
        bp = b_files.get(old_rel, _zero_file_policy())
        cp = c_files.get(new_rel, _zero_file_policy())
        bs = base_scan[old_rel]
        cs = cand_scan[new_rel]
        ok_pair = True
        pair_reasons: List[str] = []

        # Verify target classification consistency across policy, trusted scan, and path classifier.
        classified_src = classify_target_fn(old_rel) if callable(classify_target_fn) else ""
        classified_dst = classify_target_fn(new_rel) if callable(classify_target_fn) else ""
        target_pairs = (
            ("base_policy", bp["target"], "cand_policy", cp["target"]),
            ("base_scan", bs["target"], "cand_scan", cs["target"]),
            ("base_policy", bp["target"], "base_scan", bs["target"]),
            ("cand_policy", cp["target"], "cand_scan", cs["target"]),
            ("base_policy", bp["target"], "classified_src", classified_src),
            ("cand_policy", cp["target"], "classified_dst", classified_dst),
            ("cand_scan", cs["target"], "classified_dst", classified_dst),
        )
        for la, va, lb, vb in target_pairs:
            if va and vb and va != vb:
                ok_pair = False
                pair_reasons.append("rename_target_mismatch")
                violations.append(
                    make_violation(
                        "rename_target_mismatch",
                        f"Renamed file {old_rel} -> {new_rel} target mismatch ({la}={va} != {lb}={vb})",
                        file=new_rel,
                        old_file=old_rel,
                        reason="rename_target_mismatch",
                        **{f"{la}_target": va, f"{lb}_target": vb},
                    )
                )
                break

        # Also catch read -> write shifts across the rename.
        rw_shifts = _detect_read_write_shifts(bs, cs, new_rel)
        actual_rw_shifts.extend(rw_shifts)
        shifted_write_fps = {s["to_write_fp"] for s in rw_shifts}

        for cat in CATEGORIES:
            b_afps = bp["fps_by_cat"][cat]
            c_afps = cp["fps_by_cat"][cat]
            b_sfps = bs["fps_by_cat"][cat]
            c_sfps = cs["fps_by_cat"][cat]
            for fp in sorted(set(b_afps) | set(c_afps)):
                oa, na = b_afps.get(fp, 0), c_afps.get(fp, 0)
                if na > oa:
                    ok_pair = False
                    pair_reasons.append("allowlist_expansion")
                    violations.append(
                        make_violation(
                            "allowlist_expansion",
                            f"Rename {old_rel} -> {new_rel} expanded allowlist [{cat}] '{fp}': {oa} -> {na}",
                            file=new_rel,
                            old_file=old_rel,
                            category=cat,
                            fingerprint=fp,
                        )
                    )
            for fp in sorted(set(b_sfps) | set(c_sfps)):
                bv, cv = b_sfps.get(fp, 0), c_sfps.get(fp, 0)
                if cv > bv:
                    ok_pair = False
                    code = "read_to_write_shift" if fp in shifted_write_fps else "new_actual_usage"
                    pair_reasons.append(code)
                    violations.append(
                        make_violation(
                            code,
                            f"Rename {old_rel} -> {new_rel} added actual usage [{cat}] '{fp}': {bv} -> {cv}",
                            file=new_rel,
                            old_file=old_rel,
                            category=cat,
                            fingerprint=fp,
                        )
                    )
                if cv > c_afps.get(fp, 0):
                    ok_pair = False
                    pair_reasons.append("wrong_deletion_harms_used_site")
                    violations.append(
                        make_violation(
                            "wrong_deletion_harms_used_site",
                            f"Rename {old_rel} -> {new_rel} harmed used site [{cat}] '{fp}': allow={c_afps.get(fp, 0)} < actual={cv}",
                            file=new_rel,
                            old_file=old_rel,
                            category=cat,
                            fingerprint=fp,
                        )
                    )
            # Category ceiling consistency across rename
            if cp["counts"][cat] > bp["counts"][cat]:
                ok_pair = False
                pair_reasons.append("allowlist_category_expansion")
                violations.append(
                    make_violation(
                        "allowlist_category_expansion",
                        f"Rename {old_rel} -> {new_rel} expanded category ceiling [{cat}]: "
                        f"{bp['counts'][cat]} -> {cp['counts'][cat]}",
                        file=new_rel,
                        old_file=old_rel,
                        category=cat,
                    )
                )
            if cs["counts"][cat] > cp["counts"][cat]:
                ok_pair = False
                pair_reasons.append("wrong_deletion_harms_used_site")
                violations.append(
                    make_violation(
                        "wrong_deletion_harms_used_site",
                        f"Rename {old_rel} -> {new_rel} category ceiling [{cat}] below live count: "
                        f"allow={cp['counts'][cat]} < actual={cs['counts'][cat]}",
                        file=new_rel,
                        old_file=old_rel,
                        category=cat,
                    )
                )

        # SDK typed unit checks across rename
        for s_fp in sorted(set(bp["sdk_fps"]) | set(cp["sdk_fps"])):
            oa, na = bp["sdk_fps"].get(s_fp, 0), cp["sdk_fps"].get(s_fp, 0)
            if na > oa:
                ok_pair = False
                pair_reasons.append("sdk_allowlist_expansion")
                violations.append(
                    make_violation(
                        "sdk_allowlist_expansion",
                        f"Rename {old_rel} -> {new_rel} expanded SDK typed unit allowlist '{s_fp}': {oa} -> {na}",
                        file=new_rel,
                        old_file=old_rel,
                        category="sdk_typed_unit_defs",
                        fingerprint=s_fp,
                    )
                )
        for s_fp in sorted(set(bs["sdk_fps"]) | set(cs["sdk_fps"])):
            bv, cv = bs["sdk_fps"].get(s_fp, 0), cs["sdk_fps"].get(s_fp, 0)
            if cv > bv:
                ok_pair = False
                pair_reasons.append("new_actual_sdk_typed_unit")
                violations.append(
                    make_violation(
                        "new_actual_sdk_typed_unit",
                        f"Rename {old_rel} -> {new_rel} added handwritten SDK typed unit '{s_fp}': {bv} -> {cv}",
                        file=new_rel,
                        old_file=old_rel,
                        category="sdk_typed_unit_defs",
                        fingerprint=s_fp,
                    )
                )
            if cv > cp["sdk_fps"].get(s_fp, 0):
                ok_pair = False
                pair_reasons.append("wrong_deletion_harms_used_site")
                violations.append(
                    make_violation(
                        "wrong_deletion_harms_used_site",
                        f"Rename {old_rel} -> {new_rel} harmed SDK typed unit '{s_fp}': "
                        f"allow={cp['sdk_fps'].get(s_fp, 0)} < actual={cv}",
                        file=new_rel,
                        old_file=old_rel,
                        category="sdk_typed_unit_defs",
                        fingerprint=s_fp,
                    )
                )

        # Ensure remaining.csv reflects post-pair violations (never leaves status="ok" on failure).
        if not ok_pair:
            fail_rs = ",".join(sorted(set(pair_reasons)))
            for rel_key in (old_rel, new_rel):
                if rel_key in remaining_by_file:
                    remaining_by_file[rel_key]["status"] = "violation"
                    remaining_by_file[rel_key]["source_note"] = f"rename_violation:{fail_rs}"

        rec = dict(rename_meta[old_rel])
        rec["status"] = "ok" if ok_pair else "violation"
        if not ok_pair:
            rec["reason"] = pair_reasons[0]
            rec["reasons"] = sorted(set(pair_reasons))
        rename_records.append(rec)

    totals["old_surplus"] = totals["old_allow"]["total"] - totals["base_actual"]["total"]
    totals["new_surplus"] = totals["new_allow"]["total"] - totals["cand_actual"]["total"]
    totals["surplus_delta"] = totals["new_surplus"] - totals["old_surplus"]

    remaining_rows.sort(key=lambda r: (r["target"], r["file"]))

    policy_delta = {
        "expanded": policy_expanded,
        "reduced": policy_reduced,
        "reduction_summary": {
            "migrated_surplus_retirement": reduction_counter["migrated_surplus_retirement"],
            "same_diff_removal": reduction_counter["same_diff_removal"],
            "unused_surplus_tightening": reduction_counter["unused_surplus_tightening"],
            "wrong_deletion_harms_used_site": reduction_counter["wrong_deletion_harms_used_site"],
        },
        "category_changes": policy_cat_changes,
        "files_added": policy_files_added,
        "files_removed": policy_files_removed,
    }
    actual_delta = {
        "increased": actual_increased,
        "decreased": actual_decreased,
        "read_to_write_shifts": actual_rw_shifts,
        "files_added": scan_files_added,
        "files_removed": scan_files_removed,
        "sdk_typed_units_increased": sdk_increased,
        "sdk_typed_units_decreased": sdk_decreased,
    }
    renames_doc = {
        "explicit_map_provided": bool(rename_map),
        "verified": rename_records,
        "ok_count": sum(1 for r in rename_records if r["status"] == "ok"),
        "violation_count": sum(1 for r in rename_records if r["status"] != "ok"),
    }
    return violations, totals, policy_delta, actual_delta, remaining_rows, renames_doc


def write_deterministic_json(path: Path, doc: Mapping[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(doc, indent=2, sort_keys=True, ensure_ascii=True) + "\n"
    path.write_bytes(text.encode("utf-8"))


def write_remaining_csv(path: Path, rows: Sequence[Mapping[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=list(REMAINING_CSV_COLUMNS), lineterminator="\n")
    writer.writeheader()
    for row in rows:
        writer.writerow({col: row.get(col, "") for col in REMAINING_CSV_COLUMNS})
    path.write_bytes(buf.getvalue().encode("utf-8"))


def evaluate_policy(
    base_root: Path,
    cand_root: Path,
    rename_map_path: Optional[Path] = None,
) -> Tuple[int, Dict[str, Any], List[Dict[str, Any]]]:
    """Run full 5A-2 offset policy check and return (exit_code, policy_delta_doc, remaining_rows)."""
    violations: List[Dict[str, Any]] = []
    remaining_rows: List[Dict[str, Any]] = []

    if not base_root.is_dir():
        raise InputError("missing_input", "Base root directory does not exist", "base")
    if not cand_root.is_dir():
        raise InputError("missing_input", "Candidate root directory does not exist", "candidate")
    if not (base_root / SRC_REL_PATH).is_dir():
        raise InputError("missing_input", "Base root missing mt/src directory", f"base:{SRC_REL_PATH.as_posix()}")
    if not (cand_root / SRC_REL_PATH).is_dir():
        raise InputError("missing_input", "Candidate root missing mt/src directory", f"candidate:{SRC_REL_PATH.as_posix()}")

    rename_map = load_rename_map(rename_map_path)

    base_baseline_raw, base_baseline_sha = load_json_unique(
        base_root / BASELINE_REL_PATH, f"base:{BASELINE_REL_PATH.as_posix()}"
    )
    cand_baseline_raw, cand_baseline_sha = load_json_unique(
        cand_root / BASELINE_REL_PATH, f"candidate:{BASELINE_REL_PATH.as_posix()}"
    )

    base_scanner_path = base_root / SCANNER_REL_PATH
    cand_scanner_path = cand_root / SCANNER_REL_PATH
    if not base_scanner_path.is_file():
        raise InputError("missing_scanner", "Base root missing audit_raw_offsets.py", f"base:{SCANNER_REL_PATH.as_posix()}")
    if not cand_scanner_path.is_file():
        raise InputError("missing_scanner", "Candidate root missing audit_raw_offsets.py", f"candidate:{SCANNER_REL_PATH.as_posix()}")

    base_scanner_rules = extract_scanner_static_rules(base_scanner_path)
    cand_scanner_rules = extract_scanner_static_rules(cand_scanner_path)
    scanners_identical = base_scanner_rules["sha256"] == cand_scanner_rules["sha256"]

    # Always load trusted base scanner and replay BOTH trees with it.
    base_scanner_mod = load_scanner_module(base_scanner_path, "base")
    known_targets: Set[str] = {str(t) for t in base_scanner_mod.TARGETS_ORDER}
    classify_target_fn = getattr(base_scanner_mod, "classify_target", None)

    base_scan_raw = run_scanner_on_root(base_scanner_mod, base_root, "base", "base")
    cand_scan_raw = run_scanner_on_root(base_scanner_mod, cand_root, "base", "candidate")
    base_scan_sum = summarize_scan_counts(base_scan_raw)
    cand_scan_sum = summarize_scan_counts(cand_scan_raw)

    scanner_comparison: Dict[str, Any] = {
        "base_sha256": base_scanner_rules["sha256"],
        "candidate_sha256": cand_scanner_rules["sha256"],
        "identical_bytes": scanners_identical,
        "replayed_with": "base",
        "candidate_execution_mode": "skipped_identical_bytes" if scanners_identical else "isolated_subprocess",
        "static_rule_diffs": {},
        "candidate_diff_from_base": [],
    }

    # If candidate scanner changed, inspect rules statically via AST and execute it ONLY inside
    # an isolated child subprocess so untrusted candidate code never runs in the verifier process.
    if not scanners_identical:
        rule_violations, rule_diffs = compare_scanner_rules(base_scanner_rules, cand_scanner_rules)
        violations.extend(rule_violations)
        scanner_comparison["static_rule_diffs"] = rule_diffs

        cs_on_base_raw, cs_on_cand_raw = run_candidate_scanner_isolated(
            cand_scanner_path, base_root, cand_root
        )
        cs_on_base_sum = summarize_scan_counts(cs_on_base_raw)
        cs_on_cand_sum = summarize_scan_counts(cs_on_cand_raw)

        cov_v_b, cov_sum_b = compare_scanner_coverage(base_scan_sum, cs_on_base_sum, "base")
        cov_v_c, cov_sum_c = compare_scanner_coverage(cand_scan_sum, cs_on_cand_sum, "candidate")
        violations.extend(cov_v_b)
        violations.extend(cov_v_c)
        scanner_comparison["candidate_diff_from_base"] = [cov_sum_b, cov_sum_c]

    # Validate baseline structures on both sides
    bv_struct, base_policy = validate_baseline_structure(
        base_baseline_raw, "base", known_targets, classify_target_fn
    )
    cv_struct, cand_policy = validate_baseline_structure(
        cand_baseline_raw, "candidate", known_targets, classify_target_fn
    )
    violations.extend(bv_struct)
    violations.extend(cv_struct)

    # Compare enforced_scopes & deferred_typed_offsets
    scope_violations, scope_delta = compare_enforced_scopes(
        base_policy["enforced_scopes"],
        cand_policy["enforced_scopes"],
        set(cand_scan_sum.keys()),
    )
    violations.extend(scope_violations)

    deferred_violations, deferred_delta = compare_deferred_typed_offsets(
        base_policy["deferred_typed_offsets"],
        cand_policy["deferred_typed_offsets"],
        cand_scan_sum,
    )
    violations.extend(deferred_violations)

    # Separate policy delta vs actual scan delta across union of files
    cmp_violations, totals, policy_delta, actual_delta, remaining_rows, renames_doc = compare_policy_and_actual(
        base_policy,
        cand_policy,
        base_scan_sum,
        cand_scan_sum,
        classify_target_fn,
        rename_map,
        base_root=base_root,
        cand_root=cand_root,
    )
    violations.extend(cmp_violations)

    totals["enforced_scopes_base"] = scope_delta["base_count"]
    totals["enforced_scopes_cand"] = scope_delta["cand_count"]
    totals["deferred_typed_offsets_base"] = deferred_delta["base_count"]
    totals["deferred_typed_offsets_cand"] = deferred_delta["cand_count"]

    exit_code = 1 if violations else 0
    doc: Dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "status": "fail" if exit_code else "pass",
        "exit_code": exit_code,
        "base_baseline_sha256": base_baseline_sha,
        "cand_baseline_sha256": cand_baseline_sha,
        "scanner_comparison": scanner_comparison,
        "totals": totals,
        "policy_delta": policy_delta,
        "actual_scan_delta": actual_delta,
        "enforced_scopes_delta": scope_delta,
        "deferred_typed_offsets_delta": deferred_delta,
        "renames": renames_doc,
        "violation_count": len(violations),
        "violations": violations,
        "scope_limitations": list(SCOPE_LIMITATIONS),
    }
    return exit_code, doc, remaining_rows


def _build_error_doc(err: InputError) -> Dict[str, Any]:
    return {
        "schema_version": SCHEMA_VERSION,
        "status": "error",
        "exit_code": 2,
        "violation_count": 1,
        "violations": [
            {
                "code": err.code,
                "severity": "input_error",
                "file": err.file_label,
                "detail": err.message,
            }
        ],
        "scope_limitations": list(SCOPE_LIMITATIONS),
    }


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(
        description="Phase 5 Card 5A-2 offset policy & scanner integrity checker."
    )
    ap.add_argument("--base-root", required=True, help="Trusted base repository root")
    ap.add_argument("--candidate-root", required=True, help="Candidate repository root")
    ap.add_argument("--out-dir", required=True, help="Output directory for policy_delta.json and remaining.csv")
    ap.add_argument(
        "--rename-map",
        default=None,
        help="Optional JSON file mapping explicit 1-to-1 old_rel_path -> new_rel_path renames",
    )
    args = ap.parse_args(argv)

    base_root = Path(args.base_root).resolve()
    cand_root = Path(args.candidate_root).resolve()
    out_dir = Path(args.out_dir).resolve()
    rename_map_path = Path(args.rename_map).resolve() if args.rename_map else None

    try:
        exit_code, doc, remaining_rows = evaluate_policy(base_root, cand_root, rename_map_path)
    except InputError as exc:
        doc = _build_error_doc(exc)
        try:
            write_deterministic_json(out_dir / "policy_delta.json", doc)
            write_remaining_csv(out_dir / "remaining.csv", [])
        except OSError:
            pass
        print(f"[ERROR] {exc.code}: {exc.message}", file=sys.stderr)
        return 2

    write_deterministic_json(out_dir / "policy_delta.json", doc)
    write_remaining_csv(out_dir / "remaining.csv", remaining_rows)

    totals = doc["totals"]
    if exit_code == 0:
        print(
            f"[PASS] Offset policy check passed "
            f"(union={totals['union_files']} files, "
            f"allow={totals['old_allow']['total']}->{totals['new_allow']['total']}, "
            f"actual={totals['base_actual']['total']}->{totals['cand_actual']['total']}, "
            f"surplus={totals['old_surplus']}->{totals['new_surplus']}, "
            f"enforced={totals['enforced_scopes_cand']}, "
            f"deferred={totals['deferred_typed_offsets_cand']})"
        )
    else:
        print(
            f"[FAIL] Offset policy check blocked with {len(doc['violations'])} violation(s):",
            file=sys.stderr,
        )
        for v in doc["violations"]:
            loc = f"{v['file']}:{v['line']}" if v.get("file") and v.get("line") else v.get("file", "")
            prefix = f"{loc}: " if loc else ""
            print(f"  [FAIL] [{v['code']}] {prefix}{v['detail']}", file=sys.stderr)
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
