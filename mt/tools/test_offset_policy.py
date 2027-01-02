#!/usr/bin/env python3
"""Phase 5 Card 5A-2 test suite for `mt/tools/check_offset_policy.py`.

Pure Python 3 standard-library test suite (zero external pip dependencies, zero game binary).
All checks use explicit `require()` (safe under `python -O`).
Every negative mutation operates strictly inside a fresh temporary directory copy, verifies the
exact exit code and diagnostic code/file/category/fingerprint, then reverts and re-runs to
confirm clean restoration (`rc=0`).

Usage:
  py -3.11 -B mt/tools/test_offset_policy.py [--summary-json <path>] [--skip-history]
  py -3.11 -B -O mt/tools/test_offset_policy.py
"""
from __future__ import annotations

import argparse
from collections import Counter
import copy
import io
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

TOOLS_DIR = Path(__file__).resolve().parent
REPO_ROOT = TOOLS_DIR.parent.parent
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

import audit_raw_offsets as raw  # noqa: E402
import check_offset_policy as cop  # noqa: E402
import test_phase5_offset_retirement as p5a1  # noqa: E402

ANCHOR_S_COMMIT = p5a1.ANCHOR_S_COMMIT
TARGET_ID = p5a1.TARGET_ID
CHECKER_PATH = TOOLS_DIR / "check_offset_policy.py"
SCANNER_PATH = TOOLS_DIR / "audit_raw_offsets.py"

EXPECTED_SELF_ALLOW = 6550
# RC11-G and its SDK migration retired idler, target-score, manager and
# fleet-order accesses. Keep these source reductions independent of the
# historical 5A-1 policy-only retirement.
EXPECTED_EB66428_ACTUAL = 6003
EXPECTED_SOURCE_REDUCTIONS = {
    ("mt/src/opt_s5_daily.cpp", "named_offset_defs"): 1,
    ("mt/src/opt_s5_daily.cpp", "inline_memory_reads"): 1,
    ("mt/src/opt_s5_daily.cpp", "inline_memory_writes"): 6,
    ("mt/src/opt_s9b_weapon_target.cpp", "inline_memory_reads"): 2,
    ("mt/src/opt_s9d_sys3d_render.cpp", "inline_memory_reads"): 19,
}
EXPECTED_SELF_ACTUAL = EXPECTED_EB66428_ACTUAL - sum(EXPECTED_SOURCE_REDUCTIONS.values())
EXPECTED_SELF_SURPLUS = EXPECTED_SELF_ALLOW - EXPECTED_SELF_ACTUAL
EXPECTED_ENFORCED_SCOPES = 211
EXPECTED_DEFERRED_OFFSETS = 3

EXPECTED_EB66428_ALLOW = 6562
EXPECTED_EB66428_SURPLUS = 559
EXPECTED_RETIRED_TOTAL = 12


class CheckFailure(AssertionError):
    """Explicit failure active even under `python -O`."""


def require(cond: bool, msg: str) -> None:
    if not cond:
        raise CheckFailure(msg)


def write_utf8_lf(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(text.replace("\r\n", "\n").encode("utf-8"))


def write_json_lf(path: Path, doc: Any) -> None:
    write_utf8_lf(path, json.dumps(doc, indent=2, sort_keys=True, ensure_ascii=True) + "\n")


def read_json_lf(path: Path) -> Dict[str, Any]:
    data = path.read_bytes()
    require(not data.startswith(b"\xef\xbb\xbf"), f"{path.name} must not have UTF-8 BOM")
    require(b"\r\n" not in data, f"{path.name} must use LF line endings")
    return json.loads(data.decode("utf-8"))


def assert_no_personal_paths(path: Path, label: str) -> None:
    text = path.read_text(encoding="utf-8")
    for needle in ("C:\\Users\\", "H:\\PycharmProjects\\", "/Users/", "/home/"):
        require(needle.lower() not in text.lower(), f"{label} leaked personal path fragment {needle!r}")


def run_checker_cli(
    base_root: Path,
    cand_root: Path,
    out_dir: Path,
    extra_args: Sequence[str] = (),
) -> Tuple[int, Dict[str, Any], bytes, bytes, str]:
    cmd = [
        sys.executable,
        "-B",
        str(CHECKER_PATH),
        "--base-root",
        str(base_root),
        "--candidate-root",
        str(cand_root),
        "--out-dir",
        str(out_dir),
        *extra_args,
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace")
    delta_path = out_dir / "policy_delta.json"
    rem_path = out_dir / "remaining.csv"
    require(delta_path.is_file(), f"Missing policy_delta.json for rc={proc.returncode} stderr={proc.stderr}")
    require(rem_path.is_file(), f"Missing remaining.csv for rc={proc.returncode} stderr={proc.stderr}")
    delta_bytes = delta_path.read_bytes()
    rem_bytes = rem_path.read_bytes()
    require(not delta_bytes.startswith(b"\xef\xbb\xbf"), "policy_delta.json must not have UTF-8 BOM")
    require(b"\r\n" not in delta_bytes, "policy_delta.json must use LF")
    require(not rem_bytes.startswith(b"\xef\xbb\xbf"), "remaining.csv must not have UTF-8 BOM")
    require(b"\r\n" not in rem_bytes, "remaining.csv must use LF")
    assert_no_personal_paths(delta_path, "policy_delta.json")
    assert_no_personal_paths(rem_path, "remaining.csv")
    doc = json.loads(delta_bytes.decode("utf-8"))
    return proc.returncode, doc, delta_bytes, rem_bytes, proc.stderr


def run_checker_inproc(
    base_root: Path,
    cand_root: Path,
    out_dir: Path,
    rename_map_path: Optional[Path] = None,
) -> Tuple[int, Dict[str, Any], str]:
    """Fast in-process execution producing identical deterministic JSON/CSV outputs."""
    out_dir.mkdir(parents=True, exist_ok=True)
    args = [
        "--base-root",
        str(base_root),
        "--candidate-root",
        str(cand_root),
        "--out-dir",
        str(out_dir),
    ]
    if rename_map_path is not None:
        args.extend(["--rename-map", str(rename_map_path)])
    err_buf = io.StringIO()
    out_buf = io.StringIO()
    old_err, old_out = sys.stderr, sys.stdout
    try:
        sys.stderr, sys.stdout = err_buf, out_buf
        rc = cop.main(args)
    finally:
        sys.stderr, sys.stdout = old_err, old_out
    delta_path = out_dir / "policy_delta.json"
    rem_path = out_dir / "remaining.csv"
    require(delta_path.is_file(), f"Missing policy_delta.json (rc={rc})")
    require(rem_path.is_file(), f"Missing remaining.csv (rc={rc})")
    doc = read_json_lf(delta_path)
    rem_bytes = rem_path.read_bytes()
    require(not rem_bytes.startswith(b"\xef\xbb\xbf") and b"\r\n" not in rem_bytes, "remaining.csv must be UTF-8 no BOM LF")
    assert_no_personal_paths(delta_path, "policy_delta.json")
    assert_no_personal_paths(rem_path, "remaining.csv")
    return rc, doc, err_buf.getvalue()


def export_git_commit(commit: str, dest: Path) -> bool:
    check = subprocess.run(
        ["git", "cat-file", "-e", f"{commit}^{{commit}}"],
        cwd=str(REPO_ROOT),
        capture_output=True,
    )
    if check.returncode != 0:
        return False
    dest.mkdir(parents=True, exist_ok=True)
    archive = subprocess.run(
        ["git", "archive", "--format=tar", commit, "mt/src", "mt/abi", "mt/tools"],
        cwd=str(REPO_ROOT),
        capture_output=True,
        check=True,
    )
    with tarfile.open(fileobj=io.BytesIO(archive.stdout), mode="r:") as tf:
        tf.extractall(path=dest)
    return True


def build_synthetic_repo(root: Path) -> Dict[str, Any]:
    """Create a hermetic synthetic repo reusing 5A-1 snippets plus realistic surplus,
    read/write site, header offset def, enforced_scopes, and deferred_typed_offsets."""
    (root / "mt" / "tools").mkdir(parents=True, exist_ok=True)
    shutil.copy2(SCANNER_PATH, root / "mt" / "tools" / "audit_raw_offsets.py")

    # Start from 5A-1 clean snippets (includes call_ship_is_alive:+0x20 read sentinel)
    files: Dict[str, str] = dict(p5a1.MINIMAL_CLEAN_SNIPPETS)
    # Add a header with a named offset definition (for scanner suffix tampering check)
    files["mt/src/opt_micro.h"] = (
        "#pragma once\n"
        "#include <cstddef>\n"
        "#include <cstdint>\n"
        "namespace micro_rva {\n"
        "inline constexpr size_t kSyntheticSampleOff = 0x24u;\n"
        "}\n"
    )
    # Add a read-then-swap helper function in opt_micro.cpp so read->write shift is deterministic
    # AND a deferred handwritten SDK typed offset in opt_s6_render.cpp
    files["mt/src/opt_micro.cpp"] = files["mt/src/opt_micro.cpp"].replace(
        "}\n" if files["mt/src/opt_micro.cpp"].endswith("}\n") else "}",
        "",
    )
    # Cleanly append inside namespace mts
    micro_lines = p5a1.MINIMAL_CLEAN_SNIPPETS["mt/src/opt_micro.cpp"].splitlines()
    require(micro_lines[-1] == "}", "Expected closing brace in 5A-1 opt_micro snippet")
    micro_body = "\n".join(micro_lines[:-1]) + (
        "\ninline uint32_t synthetic_read_slot(uint8_t* ship) noexcept {\n"
        "    return *reinterpret_cast<const uint32_t*>(ship + 0x24u);\n"
        "}\n"
        "}\n"
    )
    files["mt/src/opt_micro.cpp"] = micro_body

    files["mt/src/opt_s6_render.cpp"] = (
        "#include <cstddef>\n"
        "#include <cstdint>\n"
        "namespace mts { namespace sdk {\n"
        "struct ByteOffset { constexpr explicit ByteOffset(size_t) {} };\n"
        "} }\n"
        "namespace mts {\n"
        "inline void s6_gui_update_elements_entry(const uint8_t* gui_self) noexcept {\n"
        "    constexpr mts::sdk::ByteOffset kV462GuiElementsArrayOff{0x160u};\n"
        "    (void)gui_self;\n"
        "    (void)kV462GuiElementsArrayOff;\n"
        "}\n"
        "}\n"
    )

    for rel, text in files.items():
        write_utf8_lf(root / rel, text)

    scan = raw.scan_codebase(root)
    enforced_scopes = [
        {
            "file": "mt/src/opt_s6_render.cpp",
            "function": "s6_gui_update_elements_entry",
            "access": "any",
            "forbid_raw_offsets": [8, 16, 20, 360, 372],
            "forbid_patterns": [r"\bgui_self\s*\+"],
            "reason": "Phase 1 embedded CPdxArrayHeader pilot",
        },
        {
            "file": "mt/src/opt_daily.cpp",
            "function": "galobj_is_valid",
            "access": "any",
            "forbid_all_raw_offsets": True,
            "reason": "Phase 5 migrated validity check",
        },
    ]
    baseline = raw.build_baseline_document(
        scan,
        existing_enforced_scopes=enforced_scopes,
        existing_deferred_typed_offsets=[],
    )
    # Add 2 unused surplus reads in opt_micro.cpp (so we can test excess-under-surplus too!)
    # Wait: add 1 active fingerprint extra allowance (+1) AND 1 retired fingerprint (+1)
    mf = baseline["files"]["mt/src/opt_micro.cpp"]
    mf["raw_offset_fingerprints"]["read:synthetic_read_slot:rcast:+0x24"] = 2  # +1 surplus on active fp!
    mf["raw_offset_fingerprints"]["read:call_fleet_is_valid:ptr_arith:+0x18"] = 1  # +1 unused retired fp
    mf["raw_offset_fingerprints"] = {k: mf["raw_offset_fingerprints"][k] for k in sorted(mf["raw_offset_fingerprints"])}
    mf["counts"]["inline_memory_reads"] += 2
    mf["counts"]["total_raw_offset_sites"] += 2
    baseline["summary"]["by_target"][TARGET_ID]["inline_memory_reads"] += 2
    baseline["summary"]["by_target"][TARGET_ID]["total_raw_offset_sites"] += 2
    baseline["summary"]["grand_totals"]["inline_memory_reads"] += 2
    baseline["summary"]["grand_totals"]["total_raw_offset_sites"] += 2

    write_json_lf(root / "mt" / "abi" / "census_baseline.json", baseline)
    return baseline


def sync_baseline_summary(doc: Dict[str, Any]) -> None:
    """Recompute summary.by_target and summary.grand_totals from doc['files']."""
    by_target: Dict[str, Dict[str, int]] = {}
    for t in raw.TARGETS_ORDER:
        by_target[t] = {
            "files": 0,
            "named_offset_defs": 0,
            "inline_memory_reads": 0,
            "inline_memory_writes": 0,
            "total_raw_offset_sites": 0,
            "named_rva_defs": 0,
            "sdk_typed_unit_defs": 0,
            "ambiguous_review": int(doc["summary"]["by_target"].get(t, {}).get("ambiguous_review", 0)),
        }
    for _rel, entry in doc["files"].items():
        t = entry["target"]
        tt = by_target[t]
        tt["files"] += 1
        for k in (
            "named_offset_defs",
            "inline_memory_reads",
            "inline_memory_writes",
            "total_raw_offset_sites",
            "named_rva_defs",
            "sdk_typed_unit_defs",
        ):
            tt[k] += int(entry["counts"][k])
    doc["summary"]["by_target"] = by_target
    grand = doc["summary"]["grand_totals"]
    for k in (
        "files",
        "named_offset_defs",
        "inline_memory_reads",
        "inline_memory_writes",
        "total_raw_offset_sites",
        "named_rva_defs",
        "sdk_typed_unit_defs",
        "ambiguous_review",
    ):
        grand[k] = sum(by_target[t][k] for t in raw.TARGETS_ORDER)


def run_with_revert(
    td_root: Path,
    name: str,
    mutate_fn: Callable[[Path, Path], Tuple[Optional[Path], Optional[Path]]],
    expected_rc: int,
    verify_fn: Callable[[Dict[str, Any], str, Path], None],
) -> Dict[str, Any]:
    """Run one negative fixture in a fresh temp copy, assert failure, then verify clean restore."""
    case_dir = td_root / name
    base_dir = case_dir / "base"
    cand_dir = case_dir / "cand"
    out_fail = case_dir / "out_fail"
    out_restore = case_dir / "out_restore"
    base_dir.mkdir(parents=True, exist_ok=True)
    build_synthetic_repo(base_dir)
    shutil.copytree(base_dir, cand_dir)

    # Apply mutation
    mut_res = mutate_fn(base_dir, cand_dir)
    rename_map_path: Optional[Path] = None
    if isinstance(mut_res, tuple) and len(mut_res) >= 1 and isinstance(mut_res[0], Path):
        rename_map_path = mut_res[0]

    rc, doc, stderr = run_checker_inproc(base_dir, cand_dir, out_fail, rename_map_path=rename_map_path)
    require(
        rc == expected_rc,
        f"[{name}] expected rc={expected_rc}, got rc={rc}; violations={doc.get('violations')}; stderr={stderr}",
    )
    verify_fn(doc, stderr, cand_dir)

    # Revert candidate cleanly back to base and verify rc=0
    shutil.rmtree(cand_dir)
    shutil.copytree(base_dir, cand_dir)
    rc_ok, doc_ok, stderr_ok = run_checker_inproc(base_dir, cand_dir, out_restore)
    require(rc_ok == 0 and doc_ok["violation_count"] == 0, f"[{name}] restore failed: rc={rc_ok} {stderr_ok}")

    return {
        "name": name,
        "status": "pass",
        "expected_rc": expected_rc,
        "observed_rc": rc,
        "violation_codes": sorted({v["code"] for v in doc.get("violations", [])}),
        "violation_count": doc.get("violation_count", 0),
        "restore_rc": rc_ok,
    }


def _read_remaining_csv_by_file(out_dir: Path) -> Dict[str, Dict[str, str]]:
    import csv as _csv
    with (out_dir / "remaining.csv").open("r", encoding="utf-8", newline="") as fh:
        return {row["file"]: row for row in _csv.DictReader(fh)}


def _build_real_cand_copy(dest: Path) -> None:
    """Copy minimal real repo slice (mt/src, mt/abi/census_baseline.json, mt/tools/audit_raw_offsets.py)."""
    if dest.exists():
        shutil.rmtree(dest)
    shutil.copytree(REPO_ROOT / "mt" / "src", dest / "mt" / "src")
    for rel in ("mt/abi/census_baseline.json", "mt/tools/audit_raw_offsets.py"):
        (dest / rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(REPO_ROOT / rel, dest / rel)


def _violation_codes(doc: Dict[str, Any]) -> set[str]:
    return {str(v.get("code", "")) for v in doc.get("violations", [])}


def _mutate_cand_baseline(cand_dir: Path, fn: Callable[[Dict[str, Any]], None]) -> None:
    p = cand_dir / "mt" / "abi" / "census_baseline.json"
    doc = read_json_lf(p)
    fn(doc)
    write_json_lf(p, doc)


def run_all_tests(skip_history: bool = False) -> Dict[str, Any]:
    results: List[Dict[str, Any]] = []
    with tempfile.TemporaryDirectory(prefix="mts_p5a2_test_") as td:
        root = Path(td)

        # ---- POSITIVE 1: Unchanged real self-compare + determinism check (via CLI) ----
        out_s1 = root / "pos_self_1"
        out_s2 = root / "pos_self_2"
        rc1, doc1, json_b1, csv_b1, err1 = run_checker_cli(REPO_ROOT, REPO_ROOT, out_s1)
        rc2, _doc2, json_b2, csv_b2, err2 = run_checker_cli(REPO_ROOT, REPO_ROOT, out_s2)
        require(rc1 == 0 and rc2 == 0, f"Self-compare failed: rc1={rc1} ({err1}) rc2={rc2} ({err2})")
        require(json_b1 == json_b2, "policy_delta.json is not byte-deterministic across twin runs")
        require(csv_b1 == csv_b2, "remaining.csv is not byte-deterministic across twin runs")
        t1 = doc1["totals"]
        # Independent inventory, including zero-offset files absent from the census.
        sources = {
            path.relative_to(REPO_ROOT).as_posix()
            for path in (REPO_ROOT / "mt/src").rglob("*")
            if path.is_file() and path.suffix in {".cpp", ".h", ".hpp"}
            and "third_party" not in path.relative_to(REPO_ROOT).parts
        }
        census = read_json_lf(REPO_ROOT / "mt/abi/census_baseline.json")["files"]
        for key in ("base_scanned_files", "cand_scanned_files"):
            require(t1[key] == len(sources), f"{key}: expected {len(sources)}, got {t1[key]}")
        expected_union = len(sources.union(census))
        require(t1["union_files"] == expected_union, f"Expected {expected_union} union files, got {t1['union_files']}")
        require(t1["new_allow"]["total"] == EXPECTED_SELF_ALLOW, f"Expected allow {EXPECTED_SELF_ALLOW}, got {t1['new_allow']['total']}")
        require(t1["cand_actual"]["total"] == EXPECTED_SELF_ACTUAL, f"Expected actual {EXPECTED_SELF_ACTUAL}, got {t1['cand_actual']['total']}")
        require(t1["new_surplus"] == EXPECTED_SELF_SURPLUS, f"Expected surplus {EXPECTED_SELF_SURPLUS}, got {t1['new_surplus']}")
        require(t1["enforced_scopes_cand"] == EXPECTED_ENFORCED_SCOPES, f"Expected {EXPECTED_ENFORCED_SCOPES} enforced_scopes")
        require(t1["deferred_typed_offsets_cand"] == EXPECTED_DEFERRED_OFFSETS, f"Expected {EXPECTED_DEFERRED_OFFSETS} deferred")
        require(bool(doc1["scope_limitations"]), "Expected honest scope_limitations note about same-fingerprint object substitution")
        require(any("5B-2" in s for s in doc1["scope_limitations"]), "scope_limitations must escalate same-fingerprint substitution to 5B-2")
        results.append({
            "name": "pos_self_compare_real_deterministic",
            "category": "positive",
            "status": "pass",
            "observed_rc": rc1,
            "allow_total": t1["new_allow"]["total"],
            "actual_total": t1["cand_actual"]["total"],
            "surplus_total": t1["new_surplus"],
            "enforced_scopes": t1["enforced_scopes_cand"],
            "deferred_typed_offsets": t1["deferred_typed_offsets_cand"],
        })

        # ---- POSITIVE 2: Real 5A-1 policy retirement and subsequent source reductions ----
        if not skip_history:
            eb_dir = root / "eb66428_base"
            if export_git_commit(ANCHOR_S_COMMIT, eb_dir):
                out_5a1 = root / "pos_5a1_real"
                rc_h, doc_h, _jb, _cb, err_h = run_checker_cli(eb_dir, REPO_ROOT, out_5a1)
                require(rc_h == 0, f"Real eb66428 -> current failed: rc={rc_h} {err_h}")
                th = doc_h["totals"]
                require(th["old_allow"]["total"] == EXPECTED_EB66428_ALLOW, f"Expected old_allow {EXPECTED_EB66428_ALLOW}, got {th['old_allow']['total']}")
                require(th["new_allow"]["total"] == EXPECTED_SELF_ALLOW, f"Expected new_allow {EXPECTED_SELF_ALLOW}, got {th['new_allow']['total']}")
                require(th["base_actual"]["total"] == EXPECTED_EB66428_ACTUAL, "Historical actual total changed")
                require(th["cand_actual"]["total"] == EXPECTED_SELF_ACTUAL, "Candidate actual total changed")
                changes = doc_h["actual_scan_delta"]
                require(not changes["increased"], "No new raw access is permitted")
                removed = Counter()
                for change in changes["decreased"]:
                    removed[(change["file"], change["category"])] += change["base_actual"] - change["cand_actual"]
                require(dict(removed) == EXPECTED_SOURCE_REDUCTIONS, f"Source reductions changed: {removed}")
                require(th["old_surplus"] == EXPECTED_EB66428_SURPLUS and th["new_surplus"] == EXPECTED_SELF_SURPLUS,
                        f"Wrong surplus: {th['old_surplus']} -> {th['new_surplus']}")
                require(th["surplus_delta"] == sum(removed.values()) - EXPECTED_RETIRED_TOTAL,
                        f"Unexpected surplus delta: {th['surplus_delta']}")
                rs = doc_h["policy_delta"]["reduction_summary"]
                require(rs["migrated_surplus_retirement"] == EXPECTED_RETIRED_TOTAL, f"Expected 12 migrated_surplus_retirement, got {rs}")
                per_file_ret = Counter(r["file"] for r in doc_h["policy_delta"]["reduced"])
                require(dict(per_file_ret) == p5a1.EXPECTED_RETIRED_PER_FILE, f"Per-file retirement mismatch: {dict(per_file_ret)}")
                results.append({
                    "name": "pos_5a1_real_eb66428_to_head",
                    "category": "positive",
                    "status": "pass",
                    "observed_rc": rc_h,
                    "old_allow": th["old_allow"]["total"],
                    "new_allow": th["new_allow"]["total"],
                    "old_surplus": th["old_surplus"],
                    "new_surplus": th["new_surplus"],
                    "retired_per_file": dict(sorted(per_file_ret.items())),
                })
            else:
                results.append({"name": "pos_5a1_real_eb66428_to_head", "category": "positive", "status": "skipped_no_git_commit"})
        else:
            results.append({"name": "pos_5a1_real_eb66428_to_head", "category": "positive", "status": "skipped_flag"})

        # ---- POSITIVE 3: Hermetic no-git 5A-1 exact 12-read retirement fixture ----
        h_base = root / "pos_5a1_hermetic" / "base"
        h_cand = root / "pos_5a1_hermetic" / "cand"
        (h_base / "mt" / "tools").mkdir(parents=True, exist_ok=True)
        shutil.copy2(SCANNER_PATH, h_base / "mt" / "tools" / "audit_raw_offsets.py")
        for rel, txt in p5a1.MINIMAL_CLEAN_SNIPPETS.items():
            write_utf8_lf(h_base / rel, txt)
        clean_scan = raw.scan_codebase(h_base)
        reg_scan_tmp = p5a1.scan_snippets(p5a1.MINIMAL_REGRESSION_SNIPPETS)
        cand_bl = raw.build_baseline_document(clean_scan)
        base_bl = copy.deepcopy(cand_bl)
        # Add the exact 12 retired reads to base_bl only
        for rel, fp, cnt in p5a1.RETIRED_READS:
            fe = base_bl["files"][rel]
            fe["raw_offset_fingerprints"][fp] = fe["raw_offset_fingerprints"].get(fp, 0) + cnt
            fe["raw_offset_fingerprints"] = {k: fe["raw_offset_fingerprints"][k] for k in sorted(fe["raw_offset_fingerprints"])}
            fe["counts"]["inline_memory_reads"] += cnt
            fe["counts"]["total_raw_offset_sites"] += cnt
        sync_baseline_summary(base_bl)
        write_json_lf(h_base / "mt" / "abi" / "census_baseline.json", base_bl)
        shutil.copytree(h_base, h_cand)
        write_json_lf(h_cand / "mt" / "abi" / "census_baseline.json", cand_bl)
        rc_hm, doc_hm, err_hm = run_checker_inproc(h_base, h_cand, root / "pos_5a1_hermetic" / "out")
        require(rc_hm == 0, f"Hermetic 5A-1 retirement failed: rc={rc_hm} {err_hm}")
        require(doc_hm["policy_delta"]["reduction_summary"]["migrated_surplus_retirement"] == 12, "Expected 12 retired reads")
        require(doc_hm["totals"]["surplus_delta"] == -12, "Expected surplus delta -12")
        require(not raw.check_against_baseline(clean_scan, cand_bl), "Clean snippet must pass cand baseline")
        require(len(p5a1.parse_raw_errors(raw.check_against_baseline(reg_scan_tmp, cand_bl))["fingerprint_errors"]) == 12, "Regression must hit 12")
        results.append({
            "name": "pos_5a1_hermetic_no_git",
            "category": "positive",
            "status": "pass",
            "observed_rc": rc_hm,
            "retired_count": 12,
            "surplus_delta": doc_hm["totals"]["surplus_delta"],
        })

        # ---- POSITIVE 4: Ordinary math and bitmask additions ----
        m_base = root / "pos_math" / "base"
        m_cand = root / "pos_math" / "cand"
        build_synthetic_repo(m_base)
        shutil.copytree(m_base, m_cand)
        mc_path = m_cand / "mt" / "src" / "opt_micro.cpp"
        mc_lines = mc_path.read_text(encoding="utf-8").splitlines()
        mc_new = "\n".join(mc_lines[:-1]) + (
            "\ninline uint32_t math_and_bitmask_helper(uint32_t x, uint32_t mask) noexcept {\n"
            "    uint32_t aligned = (x + 0xfffu) & ~0xfffu;\n"
            "    uint32_t mixed = ((aligned ^ 0x5a5au) << 3) | (mask & 0x0fu);\n"
            "    return mixed + (x >> 2) * 17u;\n"
            "}\n"
            "}\n"
        )
        write_utf8_lf(mc_path, mc_new)
        rc_m, doc_m, err_m = run_checker_inproc(m_base, m_cand, root / "pos_math" / "out")
        require(rc_m == 0 and doc_m["violation_count"] == 0, f"Math/bitmask fixture failed: rc={rc_m} {err_m}")
        results.append({"name": "pos_ordinary_math_and_bitmask", "category": "positive", "status": "pass", "observed_rc": rc_m})

        # ---- NEGATIVE FIXTURES ----
        neg_root = root / "neg"

        # 1a. Same-file delete-one + add-one (baseline unchanged, total unchanged)
        def _neg_swap_base_unchanged(_b: Path, c: Path) -> Tuple[None, None]:
            p = c / "mt" / "src" / "opt_micro.cpp"
            txt = p.read_text(encoding="utf-8").replace(
                "return *reinterpret_cast<const uint32_t*>(ship + 0x24u);",
                "return *reinterpret_cast<const uint32_t*>(ship + 0x48u);",
            )
            write_utf8_lf(p, txt)
            return None, None

        results.append(run_with_revert(
            neg_root, "neg_01a_same_file_swap_baseline_unchanged", _neg_swap_base_unchanged, 1,
            lambda doc, _e, _c: require(
                "new_actual_usage" in _violation_codes(doc)
                and any(v.get("file") == "mt/src/opt_micro.cpp" and "+0x48" in v.get("fingerprint", "") for v in doc["violations"]),
                f"Expected new_actual_usage for +0x48, got {doc['violations']}",
            ),
        ))

        # 1b. Same-file delete-one + add-one (baseline swapped to match, total unchanged!)
        def _neg_swap_base_swapped(_b: Path, c: Path) -> Tuple[None, None]:
            _neg_swap_base_unchanged(_b, c)
            def _mut(doc: Dict[str, Any]) -> None:
                mf = doc["files"]["mt/src/opt_micro.cpp"]
                fps = dict(mf["raw_offset_fingerprints"])
                fps.pop("read:synthetic_read_slot:rcast:+0x24", None)
                fps["read:synthetic_read_slot:rcast:+0x48"] = 2
                mf["raw_offset_fingerprints"] = {k: fps[k] for k in sorted(fps)}
            _mutate_cand_baseline(c, _mut)
            return None, None

        results.append(run_with_revert(
            neg_root, "neg_01b_same_file_swap_baseline_swapped", _neg_swap_base_swapped, 1,
            lambda doc, _e, c: (
                require(not raw.check_against_baseline(raw.scan_codebase(c), read_json_lf(c / "mt/abi/census_baseline.json")), "raw --check should pass swapped candidate"),
                require({"new_actual_usage", "allowlist_expansion"} <= _violation_codes(doc), f"Expected both new_actual_usage & allowlist_expansion, got {doc['violations']}"),
            ),
        ))

        # 2. Same-fingerprint excess count INSIDE a file with existing unused surplus!
        def _neg_same_fp_excess_under_surplus(_b: Path, c: Path) -> Tuple[None, None]:
            p = c / "mt" / "src" / "opt_micro.cpp"
            txt = p.read_text(encoding="utf-8").replace(
                "return *reinterpret_cast<const uint32_t*>(ship + 0x24u);",
                "return *reinterpret_cast<const uint32_t*>(ship + 0x24u) + *reinterpret_cast<const uint32_t*>(ship + 0x24u);",
            )
            write_utf8_lf(p, txt)
            return None, None

        results.append(run_with_revert(
            neg_root, "neg_02_same_fp_excess_under_old_surplus", _neg_same_fp_excess_under_surplus, 1,
            lambda doc, _e, c: (
                require(not raw.check_against_baseline(raw.scan_codebase(c), read_json_lf(c / "mt/abi/census_baseline.json")), "raw --check allows excess under surplus=2"),
                require(
                    any(
                        v["code"] == "new_actual_usage"
                        and v.get("under_old_surplus") is True
                        and v.get("base_actual") == 1
                        and v.get("cand_actual") == 2
                        for v in doc["violations"]
                    ),
                    f"Expected new_actual_usage with under_old_surplus=True, got {doc['violations']}",
                ),
            ),
        ))

        # 3. Read changed to write (same offset & total!)
        def _neg_read_to_write(_b: Path, c: Path) -> Tuple[None, None]:
            p = c / "mt" / "src" / "opt_micro.cpp"
            txt = p.read_text(encoding="utf-8").replace(
                "return *reinterpret_cast<const uint32_t*>(ship + 0x24u);",
                "*reinterpret_cast<uint32_t*>(ship + 0x24u) = 1u; return 0u;",
            )
            write_utf8_lf(p, txt)
            return None, None

        results.append(run_with_revert(
            neg_root, "neg_03_read_changed_to_write", _neg_read_to_write, 1,
            lambda doc, _e, _c: require(
                "read_to_write_shift" in _violation_codes(doc)
                and len(doc["actual_scan_delta"]["read_to_write_shifts"]) == 1,
                f"Expected read_to_write_shift, got {doc['violations']}",
            ),
        ))

        # 4. Category-only tweak (reads -1, writes +1, total & fingerprints unchanged!)
        def _neg_cat_only_tweak(_b: Path, c: Path) -> Tuple[None, None]:
            def _mut(doc: Dict[str, Any]) -> None:
                mf = doc["files"]["mt/src/opt_micro.cpp"]
                mf["counts"]["inline_memory_reads"] -= 1
                mf["counts"]["inline_memory_writes"] += 1
                sync_baseline_summary(doc)
            _mutate_cand_baseline(c, _mut)
            return None, None

        results.append(run_with_revert(
            neg_root, "neg_04_category_only_tweak", _neg_cat_only_tweak, 1,
            lambda doc, _e, _c: require(
                {"category_only_tweak", "category_fingerprint_mismatch", "allowlist_category_expansion"} <= _violation_codes(doc),
                f"Expected category_only_tweak, got {doc['violations']}",
            ),
        ))

        # 5a. Remove enforced_scopes rule
        def _neg_scope_remove(_b: Path, c: Path) -> Tuple[None, None]:
            _mutate_cand_baseline(c, lambda doc: doc["enforced_scopes"].pop(0))
            return None, None

        results.append(run_with_revert(
            neg_root, "neg_05a_enforced_scope_removed", _neg_scope_remove, 1,
            lambda doc, _e, _c: require("enforced_scope_removed" in _violation_codes(doc), f"Got {doc['violations']}"),
        ))

        # 5b. Narrow enforced_scopes forbidden offsets
        def _neg_scope_narrow_off(_b: Path, c: Path) -> Tuple[None, None]:
            _mutate_cand_baseline(c, lambda doc: doc["enforced_scopes"][0]["forbid_raw_offsets"].pop())
            return None, None

        results.append(run_with_revert(
            neg_root, "neg_05b_enforced_scope_narrowed_offsets", _neg_scope_narrow_off, 1,
            lambda doc, _e, _c: require("enforced_scope_narrowed" in _violation_codes(doc), f"Got {doc['violations']}"),
        ))

        # 5c. Narrow enforced_scopes access (any -> read)
        def _neg_scope_narrow_access(_b: Path, c: Path) -> Tuple[None, None]:
            def _mut(doc: Dict[str, Any]) -> None:
                doc["enforced_scopes"][0]["access"] = "read"
            _mutate_cand_baseline(c, _mut)
            return None, None

        results.append(run_with_revert(
            neg_root, "neg_05c_enforced_scope_narrowed_access", _neg_scope_narrow_access, 1,
            lambda doc, _e, _c: require("enforced_scope_narrowed" in _violation_codes(doc), f"Got {doc['violations']}"),
        ))

        # 5d. Narrow enforced_scopes forbid_all_raw_offsets true -> false
        def _neg_scope_narrow_all(_b: Path, c: Path) -> Tuple[None, None]:
            def _mut(doc: Dict[str, Any]) -> None:
                doc["enforced_scopes"][1]["forbid_all_raw_offsets"] = False
                doc["enforced_scopes"][1]["forbid_raw_offsets"] = [8]
            _mutate_cand_baseline(c, _mut)
            return None, None

        results.append(run_with_revert(
            neg_root, "neg_05d_enforced_scope_forbid_all_disabled", _neg_scope_narrow_all, 1,
            lambda doc, _e, _c: require("enforced_scope_narrowed" in _violation_codes(doc), f"Got {doc['violations']}"),
        ))

        # 6a. Empty deferred_typed_offsets reason
        def _neg_def_empty(_b: Path, c: Path) -> Tuple[None, None]:
            def _mut(doc: Dict[str, Any]) -> None:
                doc["deferred_typed_offsets"][0]["reason"] = "   "
            _mutate_cand_baseline(c, _mut)
            return None, None

        results.append(run_with_revert(
            neg_root, "neg_06a_deferred_empty_reason", _neg_def_empty, 1,
            lambda doc, _e, _c: require("deferred_typed_offset_empty_reason" in _violation_codes(doc), f"Got {doc['violations']}"),
        ))

        # 6b. Drift deferred_typed_offsets reason
        def _neg_def_drift(_b: Path, c: Path) -> Tuple[None, None]:
            def _mut(doc: Dict[str, Any]) -> None:
                doc["deferred_typed_offsets"][0]["reason"] = "silently altered justification"
            _mutate_cand_baseline(c, _mut)
            return None, None

        results.append(run_with_revert(
            neg_root, "neg_06b_deferred_reason_drift", _neg_def_drift, 1,
            lambda doc, _e, _c: require("deferred_typed_offset_reason_drift" in _violation_codes(doc), f"Got {doc['violations']}"),
        ))

        # 6c. Unexplained add to deferred_typed_offsets
        def _neg_def_add(_b: Path, c: Path) -> Tuple[None, None]:
            def _mut(doc: Dict[str, Any]) -> None:
                doc["deferred_typed_offsets"].append({
                    "file": "mt/src/opt_micro.cpp",
                    "function": "foo",
                    "unit_type": "ByteOffset",
                    "name": "kSneaky",
                    "int_value": 16,
                    "hex_value": "0x10",
                    "fingerprint": "sdk_unit:foo:ByteOffset:kSneaky=0x10",
                    "reason": "unapproved addition",
                })
            _mutate_cand_baseline(c, _mut)
            return None, None

        results.append(run_with_revert(
            neg_root, "neg_06c_deferred_unexplained_add", _neg_def_add, 1,
            lambda doc, _e, _c: require("deferred_typed_offset_added" in _violation_codes(doc), f"Got {doc['violations']}"),
        ))

        # 6d. Remove deferred_typed_offsets while still used in live source
        def _neg_def_rm_used(_b: Path, c: Path) -> Tuple[None, None]:
            _mutate_cand_baseline(c, lambda doc: doc["deferred_typed_offsets"].pop(0))
            return None, None

        results.append(run_with_revert(
            neg_root, "neg_06d_deferred_removed_while_used", _neg_def_rm_used, 1,
            lambda doc, _e, _c: require("deferred_typed_offset_removed_while_used" in _violation_codes(doc), f"Got {doc['violations']}"),
        ))

        # 7. Simultaneous source + baseline addition (audit_raw_offsets --check passes, check_offset_policy BLOCKS!)
        def _neg_simul_add(_b: Path, c: Path) -> Tuple[None, None]:
            p = c / "mt" / "src" / "opt_micro.cpp"
            lines = p.read_text(encoding="utf-8").splitlines()
            new_src = "\n".join(lines[:-1]) + (
                "\ninline uint32_t sneaky_added_read(uint8_t* ship) noexcept {\n"
                "    return *reinterpret_cast<const uint32_t*>(ship + 0x90u);\n"
                "}\n"
                "}\n"
            )
            write_utf8_lf(p, new_src)
            def _mut(doc: Dict[str, Any]) -> None:
                mf = doc["files"]["mt/src/opt_micro.cpp"]
                mf["raw_offset_fingerprints"]["read:sneaky_added_read:rcast:+0x90"] = 1
                mf["raw_offset_fingerprints"] = {k: mf["raw_offset_fingerprints"][k] for k in sorted(mf["raw_offset_fingerprints"])}
                mf["counts"]["inline_memory_reads"] += 1
                mf["counts"]["total_raw_offset_sites"] += 1
                sync_baseline_summary(doc)
            _mutate_cand_baseline(c, _mut)
            return None, None

        results.append(run_with_revert(
            neg_root, "neg_07_simultaneous_source_and_baseline_add", _neg_simul_add, 1,
            lambda doc, _e, c: (
                require(not raw.check_against_baseline(raw.scan_codebase(c), read_json_lf(c / "mt/abi/census_baseline.json")), "raw --check must PASS when source+baseline are both bumped"),
                require({"new_actual_usage", "allowlist_expansion", "allowlist_category_expansion"} <= _violation_codes(doc), f"Got {doc['violations']}"),
            ),
        ))

        # 8. Wrong deletion of still-used fingerprint (call_ship_is_alive:+0x20)
        def _neg_wrong_del(_b: Path, c: Path) -> Tuple[None, None]:
            def _mut(doc: Dict[str, Any]) -> None:
                mf = doc["files"]["mt/src/opt_micro.cpp"]
                mf["raw_offset_fingerprints"].pop(p5a1.STILL_USED_SENTINEL_FP, None)
                mf["counts"]["inline_memory_reads"] -= 1
                mf["counts"]["total_raw_offset_sites"] -= 1
                sync_baseline_summary(doc)
            _mutate_cand_baseline(c, _mut)
            return None, None

        results.append(run_with_revert(
            neg_root, "neg_08_wrong_deletion_still_used", _neg_wrong_del, 1,
            lambda doc, _e, _c: require(
                any(
                    v["code"] == "wrong_deletion_harms_used_site"
                    and v.get("fingerprint") == p5a1.STILL_USED_SENTINEL_FP
                    for v in doc["violations"]
                ),
                f"Expected wrong_deletion_harms_used_site on sentinel, got {doc['violations']}",
            ),
        ))

        # 9a. Duplicate JSON key -> rc=2
        def _neg_dup_key(_b: Path, c: Path) -> Tuple[None, None]:
            write_utf8_lf(c / "mt" / "abi" / "census_baseline.json", '{"schema_version": 1, "schema_version": 1, "files": {}, "summary": {}}\n')
            return None, None

        results.append(run_with_revert(
            neg_root, "neg_09a_duplicate_json_key", _neg_dup_key, 2,
            lambda doc, _e, _c: require("duplicate_json_key" in _violation_codes(doc), f"Got {doc['violations']}"),
        ))

        # 9b. Malformed JSON -> rc=2
        def _neg_bad_json(_b: Path, c: Path) -> Tuple[None, None]:
            write_utf8_lf(c / "mt" / "abi" / "census_baseline.json", '{"schema_version": 1, BROKEN\n')
            return None, None

        results.append(run_with_revert(
            neg_root, "neg_09b_malformed_json", _neg_bad_json, 2,
            lambda doc, _e, _c: require("malformed_json" in _violation_codes(doc), f"Got {doc['violations']}"),
        ))

        # 9c. Broken summary totals -> rc=1
        def _neg_bad_summary(_b: Path, c: Path) -> Tuple[None, None]:
            def _mut(doc: Dict[str, Any]) -> None:
                doc["summary"]["by_target"][TARGET_ID]["inline_memory_reads"] += 7
            _mutate_cand_baseline(c, _mut)
            return None, None

        results.append(run_with_revert(
            neg_root, "neg_09c_broken_summary_totals", _neg_bad_summary, 1,
            lambda doc, _e, _c: require("summary_mismatch" in _violation_codes(doc), f"Got {doc['violations']}"),
        ))

        # 9d. Unknown target -> rc=1
        def _neg_unknown_target(_b: Path, c: Path) -> Tuple[None, None]:
            def _mut(doc: Dict[str, Any]) -> None:
                doc["files"]["mt/src/opt_micro.cpp"]["target"] = "fake_target_999"
            _mutate_cand_baseline(c, _mut)
            return None, None

        results.append(run_with_revert(
            neg_root, "neg_09d_unknown_target", _neg_unknown_target, 1,
            lambda doc, _e, _c: require("unknown_target" in _violation_codes(doc), f"Got {doc['violations']}"),
        ))

        # 9e. Zero-count retained fingerprint & negative count -> rc=1
        def _neg_zero_and_neg_count(_b: Path, c: Path) -> Tuple[None, None]:
            def _mut(doc: Dict[str, Any]) -> None:
                fps = doc["files"]["mt/src/opt_micro.cpp"]["raw_offset_fingerprints"]
                fps["read:zero_retained:rcast:+0x4"] = 0
                fps["read:neg_retained:rcast:+0x8"] = -1
            _mutate_cand_baseline(c, _mut)
            return None, None

        results.append(run_with_revert(
            neg_root, "neg_09e_zero_and_negative_counts", _neg_zero_and_neg_count, 1,
            lambda doc, _e, _c: require({"zero_count_fingerprint", "invalid_count"} <= _violation_codes(doc), f"Got {doc['violations']}"),
        ))

        # 9f. File deleted from baseline with live sites -> rc=1
        def _neg_del_baseline_live(_b: Path, c: Path) -> Tuple[None, None]:
            def _mut(doc: Dict[str, Any]) -> None:
                doc["files"].pop("mt/src/opt_daily.cpp", None)
                sync_baseline_summary(doc)
            _mutate_cand_baseline(c, _mut)
            return None, None

        results.append(run_with_revert(
            neg_root, "neg_09f_file_deleted_from_baseline_with_live_sites", _neg_del_baseline_live, 1,
            lambda doc, _e, _c: require("file_deleted_from_baseline_with_live_sites" in _violation_codes(doc), f"Got {doc['violations']}"),
        ))

        # 9g. Source file deleted with leftover allowlist -> rc=1
        def _neg_del_source_leftover(_b: Path, c: Path) -> Tuple[None, None]:
            (c / "mt" / "src" / "opt_daily.cpp").unlink()
            return None, None

        results.append(run_with_revert(
            neg_root, "neg_09g_source_deleted_leftover_allowlist", _neg_del_source_leftover, 1,
            lambda doc, _e, _c: require("leftover_allowlist_for_deleted_file" in _violation_codes(doc), f"Got {doc['violations']}"),
        ))

        # 9h. File rename without explicit rename map (equal totals MUST NOT cancel!) -> rc=1
        def _neg_rename_no_map(_b: Path, c: Path) -> Tuple[None, None]:
            old_p = c / "mt" / "src" / "opt_micro.h"
            new_p = c / "mt" / "src" / "opt_micro_renamed.h"
            new_p.write_bytes(old_p.read_bytes())
            old_p.unlink()
            def _mut(doc: Dict[str, Any]) -> None:
                entry = doc["files"].pop("mt/src/opt_micro.h")
                doc["files"]["mt/src/opt_micro_renamed.h"] = entry
                sync_baseline_summary(doc)
            _mutate_cand_baseline(c, _mut)
            return None, None

        results.append(run_with_revert(
            neg_root, "neg_09h_rename_without_map_no_cancel", _neg_rename_no_map, 1,
            lambda doc, _e, _c: require({"unexplained_file_deletion", "new_file_with_allowlist", "new_actual_usage"} <= _violation_codes(doc), f"Got {doc['violations']}"),
        ))

        # 10a. Candidate scanner tampering: narrowed suffixes (drop .h) -> rc=1
        def _neg_scanner_drop_h(_b: Path, c: Path) -> Tuple[None, None]:
            sp = c / "mt" / "tools" / "audit_raw_offsets.py"
            txt = sp.read_text(encoding="utf-8")
            old_line = 'if not path.is_file() or path.suffix not in (".h", ".hpp", ".cpp"):'
            require(old_line in txt, "Could not locate suffix filter in audit_raw_offsets.py")
            write_utf8_lf(sp, txt.replace(old_line, 'if not path.is_file() or path.suffix not in (".hpp", ".cpp"):'))
            return None, None

        results.append(run_with_revert(
            neg_root, "neg_10a_scanner_narrowed_suffix", _neg_scanner_drop_h, 1,
            lambda doc, _e, _c: require(
                {"scanner_rule_narrowed", "scanner_coverage_loss"} <= _violation_codes(doc)
                and doc["scanner_comparison"]["identical_bytes"] is False
                and doc["scanner_comparison"]["replayed_with"] == "base",
                f"Expected scanner rule/coverage block, got {doc['violations']}",
            ),
        ))

        # 10b. Candidate scanner tampering: silent site drop (returns empty inline_memory_reads) -> rc=1
        def _neg_scanner_silent_drop(_b: Path, c: Path) -> Tuple[None, None]:
            sp = c / "mt" / "tools" / "audit_raw_offsets.py"
            txt = sp.read_text(encoding="utf-8")
            old_line = '        "inline_memory_reads": inline_reads,'
            require(old_line in txt, "Could not locate inline_memory_reads return line")
            write_utf8_lf(sp, txt.replace(old_line, '        "inline_memory_reads": [],', 1))
            return None, None

        results.append(run_with_revert(
            neg_root, "neg_10b_scanner_silent_coverage_drop", _neg_scanner_silent_drop, 1,
            lambda doc, _e, _c: require(
                "scanner_coverage_loss" in _violation_codes(doc)
                and any(d["site_loss_count"] > 0 for d in doc["scanner_comparison"]["candidate_diff_from_base"]),
                f"Expected scanner_coverage_loss, got {doc['violations']}",
            ),
        ))

        # 10c. Candidate scanner unimportable (syntax error) -> rc=2
        def _neg_scanner_syntax_err(_b: Path, c: Path) -> Tuple[None, None]:
            sp = c / "mt" / "tools" / "audit_raw_offsets.py"
            write_utf8_lf(sp, "def scan_codebase(:\n    broken\n")
            return None, None

        results.append(run_with_revert(
            neg_root, "neg_10c_scanner_unimportable", _neg_scanner_syntax_err, 2,
            lambda doc, _e, _c: require("scanner_load_failed" in _violation_codes(doc), f"Got {doc['violations']}"),
        ))

        # 10d. Missing required baseline file -> rc=2
        def _neg_missing_baseline(_b: Path, c: Path) -> Tuple[None, None]:
            (c / "mt" / "abi" / "census_baseline.json").unlink()
            return None, None

        results.append(run_with_revert(
            neg_root, "neg_10d_missing_baseline", _neg_missing_baseline, 2,
            lambda doc, _e, _c: require("missing_input" in _violation_codes(doc), f"Got {doc['violations']}"),
        ))

        # ---- 11. Explicit --rename-map endpoint coverage, target consistency & isolation ----
        rename_root = root / "rename_rework"
        rename_root.mkdir(parents=True, exist_ok=True)
        sched_src = "mt/src/opt_scheduler.h"
        zero_src = "mt/src/distmatrix_consistency.h"

        # 11a. Positive: explicit rename to covered .hpp with identical bytes & moved baseline key -> rc=0
        c_11a = rename_root / "pos_11a_cand"
        o_11a = rename_root / "pos_11a_out"
        _build_real_cand_copy(c_11a)
        sched_dst_hpp = "mt/src/opt_scheduler_rules.hpp"
        (c_11a / sched_src).rename(c_11a / sched_dst_hpp)
        require((c_11a / sched_dst_hpp).read_bytes() == (REPO_ROOT / sched_src).read_bytes(), "11a byte mismatch")
        bl_11a = read_json_lf(c_11a / "mt" / "abi" / "census_baseline.json")
        bl_11a["files"][sched_dst_hpp] = bl_11a["files"].pop(sched_src)
        write_json_lf(c_11a / "mt" / "abi" / "census_baseline.json", bl_11a)
        rm_11a = rename_root / "pos_11a_map.json"
        write_json_lf(rm_11a, {sched_src: sched_dst_hpp})
        rc_11a, doc_11a, _b1, _b2, err_11a = run_checker_cli(REPO_ROOT, c_11a, o_11a, ["--rename-map", str(rm_11a)])
        require(rc_11a == 0, f"[pos_11a] expected rc=0, got {rc_11a}: {err_11a} {doc_11a.get('violations')}")
        require(doc_11a["totals"]["cand_actual"]["total"] == EXPECTED_SELF_ACTUAL, f"[pos_11a] actual={doc_11a['totals']['cand_actual']}")
        require(doc_11a["totals"]["new_surplus"] == EXPECTED_SELF_SURPLUS, f"[pos_11a] surplus={doc_11a['totals']['new_surplus']}")
        rv_11a = doc_11a["renames"]["verified"]
        require(
            len(rv_11a) == 1
            and rv_11a[0]["status"] == "ok"
            and rv_11a[0]["src_coverage"] == "scanned_with_sites"
            and rv_11a[0]["dst_coverage"] == "scanned_with_sites"
            and rv_11a[0]["content_sha256_match"] is True
            and doc_11a["renames"]["ok_count"] == 1
            and doc_11a["renames"]["violation_count"] == 0,
            f"[pos_11a] unexpected renames: {doc_11a['renames']}",
        )
        rem_11a = _read_remaining_csv_by_file(o_11a)
        require(
            rem_11a[sched_src]["status"] == "ok"
            and rem_11a[sched_dst_hpp]["status"] == "ok"
            and rem_11a[sched_src]["source_note"] == f"renamed_to:{sched_dst_hpp}"
            and rem_11a[sched_dst_hpp]["source_note"] == f"renamed_from:{sched_src}",
            f"[pos_11a] remaining.csv mismatch: {rem_11a.get(sched_src)} / {rem_11a.get(sched_dst_hpp)}",
        )
        results.append({
            "name": "pos_11a_explicit_rename_covered_hpp",
            "category": "positive",
            "status": "pass",
            "observed_rc": rc_11a,
            "actual_total": doc_11a["totals"]["cand_actual"]["total"],
            "surplus_total": doc_11a["totals"]["new_surplus"],
        })

        # 11b. Positive: explicit rename of genuinely scanned 0-site header -> distinguishes scanned_zero_sites -> rc=0
        c_11b = rename_root / "pos_11b_cand"
        o_11b = rename_root / "pos_11b_out"
        _build_real_cand_copy(c_11b)
        zero_dst = "mt/src/distmatrix_consistency_v2.hpp"
        (c_11b / zero_src).rename(c_11b / zero_dst)
        rm_11b = rename_root / "pos_11b_map.json"
        write_json_lf(rm_11b, {zero_src: zero_dst})
        rc_11b, doc_11b, _b1, _b2, err_11b = run_checker_cli(REPO_ROOT, c_11b, o_11b, ["--rename-map", str(rm_11b)])
        require(rc_11b == 0, f"[pos_11b] expected rc=0, got {rc_11b}: {err_11b} {doc_11b.get('violations')}")
        rv_11b = doc_11b["renames"]["verified"]
        require(
            len(rv_11b) == 1
            and rv_11b[0]["status"] == "ok"
            and rv_11b[0]["src_coverage"] == "scanned_zero_sites"
            and rv_11b[0]["dst_coverage"] == "scanned_zero_sites"
            and rv_11b[0]["src_actual_sites"] == 0
            and rv_11b[0]["dst_actual_sites"] == 0,
            f"[pos_11b] expected scanned_zero_sites, got {rv_11b}",
        )
        results.append({
            "name": "pos_11b_explicit_rename_scanned_zero_site_header",
            "category": "positive",
            "status": "pass",
            "observed_rc": rc_11b,
            "src_coverage": rv_11b[0]["src_coverage"],
            "dst_coverage": rv_11b[0]["dst_coverage"],
        })

        # 11c. Negative: explicit rename to unscanned suffix .inl -> rc=1 (NOT status="ok"!)
        c_11c = rename_root / "neg_11c_cand"
        o_11c = rename_root / "neg_11c_out"
        _build_real_cand_copy(c_11c)
        sched_dst_inl = "mt/src/opt_scheduler_rules.inl"
        (c_11c / sched_src).rename(c_11c / sched_dst_inl)
        bl_11c = read_json_lf(c_11c / "mt" / "abi" / "census_baseline.json")
        bl_11c["files"][sched_dst_inl] = bl_11c["files"].pop(sched_src)
        write_json_lf(c_11c / "mt" / "abi" / "census_baseline.json", bl_11c)
        rm_11c = rename_root / "neg_11c_map.json"
        write_json_lf(rm_11c, {sched_src: sched_dst_inl})
        rc_11c, doc_11c, _b1, _b2, _err_11c = run_checker_cli(REPO_ROOT, c_11c, o_11c, ["--rename-map", str(rm_11c)])
        require(rc_11c == 1, f"[neg_11c] expected rc=1, got {rc_11c}: {doc_11c}")
        v_11c = [v for v in doc_11c["violations"] if v.get("code") == "rename_target_not_scanned"]
        require(
            bool(v_11c)
            and v_11c[0].get("file") == sched_dst_inl
            and v_11c[0].get("old_file") == sched_src
            and v_11c[0].get("lost_actual_sites") == 2
            and v_11c[0].get("loss_kind") == "scanner_coverage_loss",
            f"[neg_11c] missing rename_target_not_scanned violation: {doc_11c['violations']}",
        )
        require(
            "unexplained_file_deletion" in _violation_codes(doc_11c),
            f"[neg_11c] deleted-file check must NOT be skipped: {doc_11c['violations']}",
        )
        rv_11c = doc_11c["renames"]["verified"]
        require(
            len(rv_11c) == 1
            and rv_11c[0]["status"] == "violation"
            and rv_11c[0]["reason"] == "rename_target_not_scanned"
            and rv_11c[0]["dst_coverage"] == "exists_unscanned"
            and doc_11c["renames"]["ok_count"] == 0
            and doc_11c["renames"]["violation_count"] == 1,
            f"[neg_11c] rename MUST NOT be marked ok: {doc_11c['renames']}",
        )
        rem_11c = _read_remaining_csv_by_file(o_11c)
        require(
            rem_11c[sched_src]["status"] == "violation" and rem_11c[sched_dst_inl]["status"] == "violation",
            f"[neg_11c] remaining.csv must mark both rows violation: {rem_11c.get(sched_src)} / {rem_11c.get(sched_dst_inl)}",
        )
        # Revert check on 11c
        _build_real_cand_copy(c_11c)
        rc_11c_ok, doc_11c_ok, _b1, _b2, err_11c_ok = run_checker_cli(REPO_ROOT, c_11c, rename_root / "neg_11c_restore")
        require(rc_11c_ok == 0 and doc_11c_ok["violation_count"] == 0, f"[neg_11c] restore failed: {rc_11c_ok} {err_11c_ok}")
        results.append({
            "name": "neg_11c_explicit_rename_unscanned_inl",
            "status": "pass",
            "expected_rc": 1,
            "observed_rc": rc_11c,
            "violation_codes": sorted(_violation_codes(doc_11c)),
            "restore_rc": rc_11c_ok,
        })

        # 11d. Negative: explicit rename to missing target file (source unlinked, baseline key moved) -> rc=1
        c_11d = rename_root / "neg_11d_cand"
        o_11d = rename_root / "neg_11d_out"
        _build_real_cand_copy(c_11d)
        sched_dst_miss = "mt/src/opt_scheduler_rules.h"
        (c_11d / sched_src).unlink()
        bl_11d = read_json_lf(c_11d / "mt" / "abi" / "census_baseline.json")
        bl_11d["files"][sched_dst_miss] = bl_11d["files"].pop(sched_src)
        write_json_lf(c_11d / "mt" / "abi" / "census_baseline.json", bl_11d)
        rm_11d = rename_root / "neg_11d_map.json"
        write_json_lf(rm_11d, {sched_src: sched_dst_miss})
        rc_11d, doc_11d, _b1, _b2, _err_11d = run_checker_cli(REPO_ROOT, c_11d, o_11d, ["--rename-map", str(rm_11d)])
        require(rc_11d == 1, f"[neg_11d] expected rc=1, got {rc_11d}: {doc_11d}")
        v_11d = [v for v in doc_11d["violations"] if v.get("code") == "rename_target_missing"]
        require(
            bool(v_11d)
            and v_11d[0].get("file") == sched_dst_miss
            and v_11d[0].get("old_file") == sched_src
            and v_11d[0].get("lost_actual_sites") == 2,
            f"[neg_11d] missing rename_target_missing violation: {doc_11d['violations']}",
        )
        require(
            "unexplained_file_deletion" in _violation_codes(doc_11d),
            f"[neg_11d] deleted-file check must NOT be skipped: {doc_11d['violations']}",
        )
        rv_11d = doc_11d["renames"]["verified"]
        require(
            len(rv_11d) == 1
            and rv_11d[0]["status"] == "violation"
            and rv_11d[0]["reason"] == "rename_target_missing"
            and rv_11d[0]["dst_coverage"] == "missing_on_disk"
            and doc_11d["renames"]["ok_count"] == 0,
            f"[neg_11d] rename MUST NOT be marked ok: {doc_11d['renames']}",
        )
        rem_11d = _read_remaining_csv_by_file(o_11d)
        require(
            rem_11d[sched_src]["status"] == "violation" and rem_11d[sched_dst_miss]["status"] == "violation",
            f"[neg_11d] remaining.csv must mark both rows violation",
        )
        _build_real_cand_copy(c_11d)
        rc_11d_ok, doc_11d_ok, _b1, _b2, err_11d_ok = run_checker_cli(REPO_ROOT, c_11d, rename_root / "neg_11d_restore")
        require(rc_11d_ok == 0 and doc_11d_ok["violation_count"] == 0, f"[neg_11d] restore failed: {rc_11d_ok} {err_11d_ok}")
        results.append({
            "name": "neg_11d_explicit_rename_missing_target",
            "status": "pass",
            "expected_rc": 1,
            "observed_rc": rc_11d,
            "violation_codes": sorted(_violation_codes(doc_11d)),
            "restore_rc": rc_11d_ok,
        })

        # 11e. Negative: explicit rename with missing source -> rc=1
        def _neg_rename_src_missing(_b: Path, c: Path) -> Tuple[Path, None]:
            mp = c / "_rename_src_miss.json"
            write_json_lf(mp, {"mt/src/no_such_src.h": "mt/src/opt_micro_new.hpp"})
            write_utf8_lf(c / "mt/src/opt_micro_new.hpp", "#pragma once\n")
            return mp, None

        results.append(run_with_revert(
            neg_root, "neg_11e_rename_source_missing", _neg_rename_src_missing, 1,
            lambda doc, _e, _c: require(
                "rename_source_missing" in _violation_codes(doc)
                and doc["renames"]["verified"][0]["status"] == "violation"
                and doc["renames"]["ok_count"] == 0,
                f"Got {doc['violations']} / {doc['renames']}",
            ),
        ))

        # 11f. Negative: explicit rename with unscanned source (.inl exists on disk) -> rc=1
        def _neg_rename_src_unscanned(b: Path, c: Path) -> Tuple[Path, None]:
            write_utf8_lf(b / "mt/src/legacy_src.inl", "// unscanned\n")
            write_utf8_lf(c / "mt/src/moved_src.hpp", "// scanned\n")
            mp = c / "_rename_src_unscanned.json"
            write_json_lf(mp, {"mt/src/legacy_src.inl": "mt/src/moved_src.hpp"})
            return mp, None

        results.append(run_with_revert(
            neg_root, "neg_11f_rename_source_unscanned", _neg_rename_src_unscanned, 1,
            lambda doc, _e, _c: require(
                "rename_source_not_scanned" in _violation_codes(doc)
                and doc["renames"]["verified"][0]["status"] == "violation"
                and doc["renames"]["verified"][0]["src_coverage"] == "exists_unscanned",
                f"Got {doc['violations']} / {doc['renames']}",
            ),
        ))

        # 11g. Negative: explicit rename crossing target directory (win64_v462_9281 -> mt/src/v314/...) -> rc=1
        def _neg_rename_cross_target(_b: Path, c: Path) -> Tuple[Path, None]:
            old_p = c / "mt/src/opt_micro.h"
            new_rel = "mt/src/v314/opt_micro_moved.hpp"
            new_p = c / new_rel
            new_p.parent.mkdir(parents=True, exist_ok=True)
            new_p.write_bytes(old_p.read_bytes())
            old_p.unlink()
            def _mut(doc: Dict[str, Any]) -> None:
                entry = doc["files"].pop("mt/src/opt_micro.h")
                entry["target"] = "win64_v314_b9c5"
                doc["files"][new_rel] = entry
                sync_baseline_summary(doc)
            _mutate_cand_baseline(c, _mut)
            mp = c / "_rename_cross_target.json"
            write_json_lf(mp, {"mt/src/opt_micro.h": new_rel})
            return mp, None

        results.append(run_with_revert(
            neg_root, "neg_11g_rename_cross_target_mismatch", _neg_rename_cross_target, 1,
            lambda doc, _e, _c: require(
                "rename_target_mismatch" in _violation_codes(doc)
                and doc["renames"]["verified"][0]["status"] == "violation"
                and doc["renames"]["ok_count"] == 0,
                f"Got {doc['violations']} / {doc['renames']}",
            ),
        ))

        # 11h. Negative: explicit rename with baseline target mismatch vs scanner classification -> rc=1
        def _neg_rename_baseline_target_mismatch(_b: Path, c: Path) -> Tuple[Path, None]:
            old_p = c / "mt/src/opt_micro.h"
            new_rel = "mt/src/opt_micro_moved.hpp"
            new_p = c / new_rel
            new_p.write_bytes(old_p.read_bytes())
            old_p.unlink()
            def _mut(doc: Dict[str, Any]) -> None:
                entry = doc["files"].pop("mt/src/opt_micro.h")
                entry["target"] = "win64_v314_b9c5"
                doc["files"][new_rel] = entry
                sync_baseline_summary(doc)
            _mutate_cand_baseline(c, _mut)
            mp = c / "_rename_bl_target_mismatch.json"
            write_json_lf(mp, {"mt/src/opt_micro.h": new_rel})
            return mp, None

        results.append(run_with_revert(
            neg_root, "neg_11h_rename_baseline_target_mismatch", _neg_rename_baseline_target_mismatch, 1,
            lambda doc, _e, _c: require(
                "rename_target_mismatch" in _violation_codes(doc)
                and doc["renames"]["verified"][0]["status"] == "violation"
                and doc["renames"]["ok_count"] == 0,
                f"Got {doc['violations']} / {doc['renames']}",
            ),
        ))

        # 11i. Negative (isolation): candidate scanner attempts to poison sys.modules & sys globals -> isolated!
        sentinel_mod = "_mts_untrusted_candidate_sentinel_xyz"
        sentinel_attr = "_mts_untrusted_candidate_global_xyz"
        require(sentinel_mod not in sys.modules and not hasattr(sys, sentinel_attr), "Sentinel already present")

        def _inject_after_future(src_text: str, snippet: str) -> str:
            marker = "from __future__ import annotations\n"
            require(marker in src_text, "Could not locate __future__ import in audit_raw_offsets.py")
            return src_text.replace(marker, marker + snippet, 1)

        def _neg_scanner_isolation_drop(_b: Path, c: Path) -> Tuple[None, None]:
            sp = c / "mt" / "tools" / "audit_raw_offsets.py"
            txt = sp.read_text(encoding="utf-8")
            old_line = '        "inline_memory_reads": inline_reads,'
            require(old_line in txt, "Could not locate inline_memory_reads return line")
            poison = (
                "import sys as _mts_s, types as _mts_t\n"
                f"_mts_s.modules[{sentinel_mod!r}] = _mts_t.ModuleType({sentinel_mod!r})\n"
                f"setattr(_mts_s, {sentinel_attr!r}, 'contaminated')\n"
            )
            mutated = _inject_after_future(txt, poison).replace(old_line, '        "inline_memory_reads": [],', 1)
            write_utf8_lf(sp, mutated)
            return None, None

        def _verify_isolated(doc: Dict[str, Any], _e: str, _c: Path) -> None:
            require(sentinel_mod not in sys.modules, "Candidate scanner polluted host sys.modules!")
            require(not hasattr(sys, sentinel_attr), "Candidate scanner mutated host sys global!")
            require(
                doc["scanner_comparison"]["candidate_execution_mode"] == "isolated_subprocess",
                f"Expected isolated_subprocess mode, got {doc['scanner_comparison']}",
            )
            require("scanner_coverage_loss" in _violation_codes(doc), f"Got {doc['violations']}")

        results.append(run_with_revert(
            neg_root, "neg_11i_candidate_scanner_subprocess_isolation", _neg_scanner_isolation_drop, 1,
            _verify_isolated,
        ))

        # 11j. Negative (isolation): candidate scanner crashes at runtime inside scan_codebase -> rc=2, host clean
        def _neg_scanner_runtime_crash(_b: Path, c: Path) -> Tuple[None, None]:
            sp = c / "mt" / "tools" / "audit_raw_offsets.py"
            txt = sp.read_text(encoding="utf-8")
            sig = "def scan_codebase(repo_root: Path) -> Dict[str, Any]:\n"
            require(sig in txt, "Could not locate scan_codebase definition")
            poison = (
                "import sys as _mts_s\n"
                f"setattr(_mts_s, {sentinel_attr!r}, 'crash_contaminated')\n"
                "def _mts_boom():\n"
                "    raise RuntimeError('simulated candidate crash')\n"
            )
            mutated = _inject_after_future(txt, poison).replace(sig, sig + "    _mts_boom()\n", 1)
            write_utf8_lf(sp, mutated)
            return None, None

        def _verify_crash(doc: Dict[str, Any], _e: str, _c: Path) -> None:
            require(not hasattr(sys, sentinel_attr), "Crashing candidate scanner mutated host sys global!")
            require("scanner_runtime_failed" in _violation_codes(doc), f"Got {doc['violations']}")

        results.append(run_with_revert(
            neg_root, "neg_11j_candidate_scanner_runtime_crash_rc2", _neg_scanner_runtime_crash, 2,
            _verify_crash,
        ))

    passed = sum(1 for r in results if r["status"] == "pass")
    skipped = sum(1 for r in results if r["status"].startswith("skipped"))
    pos_cnt = sum(1 for r in results if r.get("category") == "positive" and r["status"] == "pass")
    neg_cnt = passed - pos_cnt
    summary = {
        "schema_version": 1,
        "status": "pass",
        "optimize_flag_O": bool(sys.flags.optimize),
        "total_fixtures": len(results),
        "passed": passed,
        "positive_passed": pos_cnt,
        "negative_passed": neg_cnt,
        "skipped": skipped,
        "fixtures": results,
    }
    return summary


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Phase 5 Card 5A-2 test suite for check_offset_policy.py")
    ap.add_argument("--summary-json", default=None, help="Optional path to write deterministic fixtures JSON")
    ap.add_argument("--skip-history", action="store_true", help="Skip git-archive eb66428 -> HEAD replay fixture")
    args = ap.parse_args(argv)

    try:
        summary = run_all_tests(skip_history=args.skip_history)
    except CheckFailure as exc:
        print(f"[FAIL] {exc}", file=sys.stderr)
        return 1

    if args.summary_json:
        out_p = Path(args.summary_json)
        write_json_lf(out_p, summary)

    print(
        f"[PASS] test_offset_policy.py passed: "
        f"{summary['passed']}/{summary['total_fixtures']} fixtures "
        f"(positive={summary['positive_passed']}, negative={summary['negative_passed']}, "
        f"skipped={summary['skipped']}, -O={summary['optimize_flag_O']})"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
