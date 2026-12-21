#!/usr/bin/env python3
"""
Hermetic positive and negative fixture test suite for mt/tools/diff_sdk_contracts.py (Phase 5B-1).

Directly runnable:
    py -3.11 -B mt/tools/test_diff_sdk_contracts.py
Optional machine-readable fixture summary:
    py -3.11 -B mt/tools/test_diff_sdk_contracts.py --summary-json <path>

Pure Python 3 standard library only. Uses explicit runtime checks (_require) rather than
Python assert statements so all checks remain enforced even under `python -O`. Every mutation
occurs exclusively inside isolated temporary copies of mt/abi, mt/sdk, and mt/src, and every
negative mutation is reverted and re-verified to pass (exit 0) before the fixture completes.
"""
from __future__ import annotations

import argparse
import copy
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

TOOLS_DIR = Path(__file__).resolve().parent
MT_ROOT = TOOLS_DIR.parent
REPO_ROOT = MT_ROOT.parent
ANALYZER_SCRIPT = TOOLS_DIR / "diff_sdk_contracts.py"
VALIDATE_ABI_SCRIPT = TOOLS_DIR / "validate_abi.py"
GENERATE_SDK_SCRIPT = TOOLS_DIR / "generate_sdk.py"
AUDIT_RAW_OFFSETS_SCRIPT = TOOLS_DIR / "audit_raw_offsets.py"

if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

import diff_sdk_contracts  # noqa: E402
import generate_sdk  # noqa: E402

WINDOWS_DRIVE_LEAK_RE = re.compile(r"(?i)(?:^|[\s\"'=])[A-Z]:[\\/]")
POSIX_HOME_LEAK_RE = re.compile(r"(?i)(?:^|[\s\"'=])/(?:Users|home)/[A-Za-z0-9_.-]+")


def _require(cond: Any, message: str) -> None:
    if not cond:
        raise AssertionError(message)


def _write_lf(path: Path, text: str) -> None:
    norm = text.replace("\r\n", "\n").replace("\r", "\n")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(norm.encode("utf-8"))


def _write_json_lf(path: Path, doc: Any, *, indent: int = 2, sort_keys: bool = False) -> None:
    text = json.dumps(doc, indent=indent, sort_keys=sort_keys, ensure_ascii=False) + "\n"
    _write_lf(path, text)


def _reverse_dict_keys(node: Any) -> Any:
    if isinstance(node, dict):
        return {k: _reverse_dict_keys(node[k]) for k in reversed(list(node.keys()))}
    if isinstance(node, list):
        return [_reverse_dict_keys(item) for item in node]
    return node


def _copy_contract_tree(dest_root: Path) -> Path:
    """Copy real repository mt/abi, mt/sdk, and mt/src into an isolated temporary checkout root."""
    for rel in ("mt/abi", "mt/sdk", "mt/src"):
        src = REPO_ROOT / rel
        dst = dest_root / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copytree(src, dst)
    return dest_root


def _regenerate_candidate_sdk(cand_root: Path) -> None:
    """Synchronously regenerate mt/sdk/generated inside a temp candidate root via generate_sdk."""
    rc = generate_sdk.generate_sdk(
        abi_dir=cand_root / "mt" / "abi",
        src_dir=cand_root / "mt" / "src",
        out_dir=cand_root / "mt" / "sdk" / "generated",
        write_mode=True,
        quiet=True,
    )
    _require(rc == 0, f"generate_sdk --write unexpectedly failed on temp candidate (rc={rc})")


def _assert_candidate_individually_valid(cand_root: Path) -> None:
    """Verify candidate passes both validate_abi.py and generate_sdk.py --check individually."""
    val_proc = subprocess.run(
        [
            sys.executable,
            "-B",
            str(VALIDATE_ABI_SCRIPT),
            "--abi-dir",
            str(cand_root / "mt" / "abi"),
            "--src-dir",
            str(cand_root / "mt" / "src"),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    _require(
        val_proc.returncode == 0,
        f"Expected candidate validate_abi.py to pass, got rc={val_proc.returncode}:\n"
        f"{val_proc.stdout}\n{val_proc.stderr}",
    )
    gen_proc = subprocess.run(
        [
            sys.executable,
            "-B",
            str(GENERATE_SDK_SCRIPT),
            "--check",
            "--abi-dir",
            str(cand_root / "mt" / "abi"),
            "--src-dir",
            str(cand_root / "mt" / "src"),
            "--out-dir",
            str(cand_root / "mt" / "sdk" / "generated"),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    _require(
        gen_proc.returncode == 0,
        f"Expected candidate generate_sdk.py --check to pass, got rc={gen_proc.returncode}:\n"
        f"{gen_proc.stdout}\n{gen_proc.stderr}",
    )


def _assert_candidate_raw_offsets_valid(cand_root: Path) -> None:
    """Verify candidate passes audit_raw_offsets.py --check individually."""
    raw_proc = subprocess.run(
        [
            sys.executable,
            "-B",
            str(AUDIT_RAW_OFFSETS_SCRIPT),
            "--check",
            "--repo-root",
            str(cand_root),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    _require(
        raw_proc.returncode == 0,
        f"Expected candidate audit_raw_offsets.py --check to pass, got rc={raw_proc.returncode}:\n"
        f"{raw_proc.stdout}\n{raw_proc.stderr}",
    )


def _assert_report_hygiene(out_dir: Path) -> Tuple[Dict[str, Any], str]:
    json_path = out_dir / "abi_diff.json"
    md_path = out_dir / "delta.md"
    _require(json_path.is_file(), f"Missing abi_diff.json in {out_dir}")
    _require(md_path.is_file(), f"Missing delta.md in {out_dir}")

    for p in (json_path, md_path):
        raw = p.read_bytes()
        _require(not raw.startswith(b"\xef\xbb\xbf"), f"{p.name} must not have UTF-8 BOM")
        _require(b"\r" not in raw, f"{p.name} must use strict LF line endings")
        txt = raw.decode("utf-8")
        win_leaks = WINDOWS_DRIVE_LEAK_RE.findall(txt)
        pos_leaks = POSIX_HOME_LEAK_RE.findall(txt)
        _require(not win_leaks, f"{p.name} leaked Windows path(s): {win_leaks[:3]}")
        _require(not pos_leaks, f"{p.name} leaked POSIX home path(s): {pos_leaks[:3]}")

    doc = json.loads(json_path.read_text(encoding="utf-8"))
    md = md_path.read_text(encoding="utf-8")
    return doc, md


def _run_analyzer(
    base_root: Path,
    cand_root: Path,
    out_dir: Path,
    *,
    via_subprocess: bool = False,
) -> Tuple[int, Dict[str, Any], str]:
    if via_subprocess:
        proc = subprocess.run(
            [
                sys.executable,
                "-B",
                str(ANALYZER_SCRIPT),
                "--base-root",
                str(base_root),
                "--candidate-root",
                str(cand_root),
                "--out-dir",
                str(out_dir),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        rc = proc.returncode
    else:
        rc = diff_sdk_contracts.run_cli(
            base_root=base_root.resolve(),
            cand_root=cand_root.resolve(),
            out_dir=out_dir,
            quiet=True,
        )
    doc, md = _assert_report_hygiene(out_dir)
    _require(doc["exit_code"] == rc, f"Report exit_code ({doc['exit_code']}) != CLI rc ({rc})")
    return rc, doc, md


def _has_blocking_diag(
    doc: Dict[str, Any],
    *,
    target_path: Optional[str] = None,
    surface: Optional[str] = None,
    category: Optional[str] = None,
    location_contains: Optional[str] = None,
) -> Optional[Dict[str, Any]]:
    for bd in doc.get("blocking_diagnostics", []):
        if target_path is not None and bd.get("target_path") != target_path:
            continue
        if surface is not None and bd.get("surface") != surface:
            continue
        if category is not None and bd.get("category") != category:
            continue
        if location_contains is not None and location_contains not in str(bd.get("location", "")):
            continue
        return bd
    return None


def _has_structural_err(
    doc: Dict[str, Any],
    *,
    side: Optional[str] = None,
    category: Optional[str] = None,
    location_contains: Optional[str] = None,
) -> Optional[Dict[str, Any]]:
    for se in doc.get("structural_errors", []):
        if side is not None and se.get("side") != side:
            continue
        if category is not None and se.get("category") != category:
            continue
        if location_contains is not None and location_contains not in str(se.get("location", "")):
            continue
        return se
    return None


# ============================================================================
# Positive Fixtures
# ============================================================================


def fixture_pos_01_self_comparison(tmp: Path) -> Dict[str, Any]:
    out1 = tmp / "pos01_run1"
    out2 = tmp / "pos01_run2"
    rc1, doc1, md1 = _run_analyzer(REPO_ROOT, REPO_ROOT, out1, via_subprocess=True)
    rc2, doc2, _ = _run_analyzer(REPO_ROOT, REPO_ROOT, out2, via_subprocess=True)

    _require(rc1 == 0 and rc2 == 0, f"Expected self-comparison rc=0, got {rc1}, {rc2}")
    _require(
        (out1 / "abi_diff.json").read_bytes() == (out2 / "abi_diff.json").read_bytes(),
        "abi_diff.json must be byte-for-byte deterministic across runs",
    )
    _require(
        (out1 / "delta.md").read_bytes() == (out2 / "delta.md").read_bytes(),
        "delta.md must be byte-for-byte deterministic across runs",
    )
    _require(doc1 == doc2, "Parsed reports must match identically across runs")

    _require(doc1["status"] == "pass", f"Expected status='pass', got {doc1['status']!r}")
    _require(doc1["summary"]["blocking_count"] == 0, "Expected 0 blocking_count on self-comparison")
    _require(doc1["summary"]["structural_error_count"] == 0, "Expected 0 structural_error_count")
    _require(
        doc1["summary"]["target_paths_union"]
        == ["macos_arm64/v462_9281", "win64/v314_b9c5", "win64/v462_9281"],
        f"Unexpected target_paths_union: {doc1['summary']['target_paths_union']}",
    )
    _require(doc1["summary"]["targets_present_in_both"] == 3, "Expected 3 targets present in both")
    _require(doc1["summary"]["targets_first_time_evidence"] == 0, "Expected 0 first_time_evidence")
    _require(doc1["summary"]["targets_removed"] == 0, "Expected 0 targets_removed")

    for wt in ("win64/v462_9281", "win64/v314_b9c5"):
        t = doc1["targets"][wt]
        _require(t["presence"] == "present_in_both", f"Unexpected presence on {wt}")
        _require(t["blocking_count"] == 0, f"Unexpected blocking on {wt}")
        _require(
            t["layout_diff"]["base_to_base"]["raw_diff_abi"]["total_findings"] == 0,
            f"Expected 0 B->B findings on {wt}",
        )
        _require(
            t["layout_diff"]["base_to_candidate"]["raw_diff_abi"]["total_findings"] == 0,
            f"Expected 0 B->C findings on {wt}",
        )

    mac = doc1["targets"]["macos_arm64/v462_9281"]
    _require(mac["blocking_count"] == 0, "Expected 0 blocking on Mac self-comparison")
    mac_bc = mac["layout_diff"]["base_to_candidate"]["raw_diff_abi"]
    _require(mac_bc["total_findings"] == 2, f"Expected 2 Mac raw findings, got {mac_bc['total_findings']}")
    _require(mac_bc["blocking_findings"] == 0, "Expected 0 Mac blocking layout findings")
    _require(mac_bc["category_counts"]["unverified_or_missing"] == 2, "Expected 2 unverified_or_missing on Mac")
    mac_ids = {f["semantic_id"]: f for f in mac_bc["findings"]}
    _require(
        set(mac_ids.keys()) == {"stellaris.CShip", "stellaris.CStarbase"},
        f"Unexpected Mac non-verified records: {sorted(mac_ids.keys())}",
    )
    for sid in ("stellaris.CShip", "stellaris.CStarbase"):
        _require(mac_ids[sid]["category"] == "unverified_or_missing", f"{sid}: wrong category")
        _require(mac_ids[sid]["blocking"] is False, f"{sid}: expected blocking=False")
        _require(mac_ids[sid]["blocks_codegen"] is True, f"{sid}: expected blocks_codegen=True")
        _require(mac_ids[sid]["consumers"] == [], f"{sid}: expected consumers=[]")

    nv_recs = {r["semantic_id"]: r for r in mac["layout_diff"]["candidate_self"]["non_verified_records"]}
    _require(set(nv_recs.keys()) == {"stellaris.CShip", "stellaris.CStarbase"}, "Missing Mac non_verified_records")
    _require(all(not r["wired_to_production"] for r in nv_recs.values()), "Mac candidate records must not be wired")
    _require("stellaris.CShip" in md1 and "stellaris.CStarbase" in md1, "delta.md must list Mac candidate records")

    return {
        "name": "pos_01_self_comparison_real_repo",
        "kind": "positive",
        "expected_rc": 0,
        "observed_rc": rc1,
        "blocking_count": doc1["summary"]["blocking_count"],
        "deterministic_twin_run": True,
        "mac_preserved_non_blocking": sorted(mac_ids.keys()),
    }


def fixture_pos_02_formatting_and_comments(tmp: Path) -> Dict[str, Any]:
    cand = _copy_contract_tree(tmp / "pos02_cand")

    json_targets = [
        cand / "mt/abi/schema/abi_schema.json",
        cand / "mt/abi/common/containers.json",
        cand / "mt/abi/win64/v462_9281/target.json",
        cand / "mt/abi/win64/v462_9281/layouts/containers.json",
        cand / "mt/sdk/evidence/win64_v462_9281/daily.json",
    ]
    for jp in json_targets:
        parsed = json.loads(jp.read_text(encoding="utf-8"))
        reversed_doc = _reverse_dict_keys(parsed)
        _write_json_lf(jp, reversed_doc, indent=4, sort_keys=False)

    daily_cpp = cand / "mt/src/opt_daily.cpp"
    daily_cpp.write_bytes(
        daily_cpp.read_bytes()
        + b"\n// Unrelated comment for Phase 5B-1 formatting invariance test.\n"
        + b"/* Decoy commented include: #include <mts_sdk/win64_v462_9281/scheduler.h> */\n"
    )
    mac_cpp = cand / "mt/src/macos/opt_mac_daily_micro.cpp"
    mac_cpp.write_bytes(
        mac_cpp.read_bytes()
        + b"\n// Unrelated comment mentioning CShipLayout and CStarbaseLayout must not trigger wiring.\n"
    )

    _assert_candidate_individually_valid(cand)
    rc, doc, _ = _run_analyzer(REPO_ROOT, cand, tmp / "pos02_out")
    _require(rc == 0, f"Pure formatting & comments should pass, got blocking: {doc['blocking_diagnostics']}")
    _require(doc["summary"]["blocking_count"] == 0, "Expected 0 blocking on pure formatting change")
    _require(doc["global_contracts"]["abi_schema"]["status"] == "unchanged", "Expected abi_schema unchanged")
    _require(doc["global_contracts"]["common_contracts"]["status"] == "unchanged", "Expected common unchanged")
    _require(doc["targets"]["win64/v462_9281"]["target_identity"]["status"] == "unchanged", "Expected identity unchanged")
    _require(doc["targets"]["win64/v462_9281"]["evidence"]["status"] == "unchanged", "Expected evidence unchanged")
    _require(
        doc["targets"]["macos_arm64/v462_9281"]["consumers"]["wired_unverified_records"] == [],
        "Decoy comment must not trigger wired_unverified_records",
    )

    return {
        "name": "pos_02_formatting_and_unrelated_comments",
        "kind": "positive",
        "expected_rc": 0,
        "observed_rc": rc,
        "blocking_count": doc["summary"]["blocking_count"],
        "reformatted_json_files": len(json_targets),
    }


def fixture_pos_03_new_target_first_time_evidence(tmp: Path) -> Dict[str, Any]:
    cand = _copy_contract_tree(tmp / "pos03_cand")
    new_tdir = cand / "mt/abi/win64/v470_new1"
    new_target_doc = {
        "schema_version": 1,
        "target_id": "win64_v470_new1",
        "platform": "win64",
        "arch": "x86_64",
        "display_version": "4.7.0",
        "release_name": "Fixture Target",
        "build_tag": "new1",
        "binary_identity": {
            "format": "pe64",
            "machine": "0x8664",
            "magic": "0x020b",
            "time_date_stamp": "0x6c000001",
            "size_of_image": "0x03b00000",
            "image_base": "0x140000000",
            "anchor_symbol": "CGameApplication::AdvanceTick",
            "anchor_rva": "0x002f0000",
            "anchor_sig_hex": "48895c241055565741544155",
        },
    }
    new_containers_doc = {
        "schema_version": 1,
        "target_id": "win64_v470_new1",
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
                    "verified_against_target": "win64_v470_new1",
                    "summary": "Fixture first-time evidence target for Phase 5B-1.",
                },
                "evidence": [
                    {
                        "rva": "0x00297a40",
                        "symbol": "CPdxArray<void*>::PushBack",
                        "detail": "Fixture disassembly evidence.",
                    }
                ],
                "consumers": [],
                "candidate_consumers": [],
            }
        ],
    }
    _write_json_lf(new_tdir / "target.json", new_target_doc)
    _write_json_lf(new_tdir / "layouts" / "containers.json", new_containers_doc)
    _regenerate_candidate_sdk(cand)
    _assert_candidate_individually_valid(cand)

    rc, doc, md = _run_analyzer(REPO_ROOT, cand, tmp / "pos03_out")
    _require(rc == 0, f"Valid new target first_time_evidence should pass, got: {doc['blocking_diagnostics']}")
    _require(doc["summary"]["targets_first_time_evidence"] == 1, "Expected targets_first_time_evidence == 1")
    _require("win64/v470_new1" in doc["targets"], "New target must appear in targets report")
    nt = doc["targets"]["win64/v470_new1"]
    _require(nt["presence"] == "first_time_evidence", f"Expected first_time_evidence, got {nt['presence']}")
    _require(nt["target_identity"]["status"] == "first_time_evidence", "Expected identity status first_time_evidence")
    _require(nt["layout_diff"]["base_to_candidate"] is None, "New target has no base_to_candidate diff")
    _require(nt["layout_diff"]["candidate_self"]["validate_target_ok"] is True, "New target must validate cleanly")
    ft_recs = nt["layout_diff"]["candidate_self"]["first_time_records"]
    _require([r["semantic_id"] for r in ft_recs] == ["clausewitz.CPdxArrayHeader"], "Missing first_time_records")
    _require(nt["generated_headers"]["status"] == "added_first_time_evidence", "Unexpected generated header status")
    _require(nt["generated_headers"]["candidate_matches_abi"] is True, "New target header must match ABI")
    _require("first_time_evidence" in md and "win64/v470_new1" in md, "delta.md must report first_time_evidence")

    return {
        "name": "pos_03_new_target_first_time_evidence",
        "kind": "positive",
        "expected_rc": 0,
        "observed_rc": rc,
        "blocking_count": doc["summary"]["blocking_count"],
        "new_target_presence": nt["presence"],
    }


def fixture_pos_04_layout_formatting_byte_identical(tmp: Path) -> Dict[str, Any]:
    cand = _copy_contract_tree(tmp / "pos04_cand")
    ent_path = cand / "mt/abi/win64/v462_9281/layouts/entities.json"
    orig_bytes = ent_path.read_bytes()

    # Re-indent entities.json (indent=4) and reverse object keys without changing parsed values
    doc_ent = json.loads(orig_bytes.decode("utf-8"))
    reversed_ent = _reverse_dict_keys(doc_ent)
    _write_json_lf(ent_path, reversed_ent, indent=4, sort_keys=False)
    _assert_candidate_individually_valid(cand)
    _assert_candidate_raw_offsets_valid(cand)

    out_fmt = tmp / "pos04_fmt"
    rc_fmt, doc_fmt, _ = _run_analyzer(REPO_ROOT, cand, out_fmt)
    _require(rc_fmt == 0, f"Pure layout JSON formatting should pass, got rc={rc_fmt}")
    _require(doc_fmt["summary"]["blocking_count"] == 0, "Expected 0 blocking on pure layout formatting")
    _require(
        doc_fmt["targets"]["win64/v462_9281"]["layout_evidence_provenance"]["changes"] == [],
        "Pure layout formatting must produce zero evidence/provenance changes",
    )

    ent_path.write_bytes(orig_bytes)
    _require(ent_path.read_bytes() == orig_bytes, "Failed to restore entities.json")
    out_restored = tmp / "pos04_restored"
    rc_rev, _, _ = _run_analyzer(REPO_ROOT, cand, out_restored)
    _require(rc_rev == 0, f"Restored baseline should pass, got rc={rc_rev}")
    _require(
        (out_fmt / "abi_diff.json").read_bytes() == (out_restored / "abi_diff.json").read_bytes(),
        "Pure JSON formatting must yield byte-for-byte identical abi_diff.json",
    )
    _require(
        (out_fmt / "delta.md").read_bytes() == (out_restored / "delta.md").read_bytes(),
        "Pure JSON formatting must yield byte-for-byte identical delta.md",
    )

    return {
        "name": "pos_04_layout_formatting_byte_identical",
        "kind": "positive",
        "expected_rc": 0,
        "observed_rc": rc_fmt,
        "reverted_rc": rc_rev,
        "blocking_count": doc_fmt["summary"]["blocking_count"],
        "byte_identical_json_and_md": True,
    }


def fixture_pos_05_layout_evidence_addition(tmp: Path) -> Dict[str, Any]:
    cand = _copy_contract_tree(tmp / "pos05_cand")
    ent_path = cand / "mt/abi/win64/v462_9281/layouts/entities.json"
    orig_bytes = ent_path.read_bytes()

    doc_ent = json.loads(orig_bytes.decode("utf-8"))
    gal_rec = next(r for r in doc_ent["records"] if r["semantic_id"] == "stellaris.CGalacticObject")
    _require(len(gal_rec["evidence"]) == 2, "Expected 2 baseline evidence entries on CGalacticObject")
    added_entry = {
        "rva": "0x00824100",
        "symbol": "CGalacticObject::FixtureExtraEvidence",
        "detail": "Fixture third corroborating read of uint32 handle at +0x08.",
    }
    gal_rec["evidence"].append(added_entry)
    _write_json_lf(ent_path, doc_ent, indent=2)
    _assert_candidate_individually_valid(cand)
    _assert_candidate_raw_offsets_valid(cand)

    out_add = tmp / "pos05_added"
    rc_add, doc_add, md_add = _run_analyzer(REPO_ROOT, cand, out_add)
    _require(rc_add == 0, f"Pure evidence addition should be non-blocking rc=0, got rc={rc_add}")
    _require(doc_add["summary"]["blocking_count"] == 0, "Pure evidence addition must have 0 blocking")
    lep = doc_add["targets"]["win64/v462_9281"]["layout_evidence_provenance"]
    _require(lep["status"] == "changed_non_blocking", f"Unexpected status: {lep['status']}")
    _require(lep["non_blocking_count"] == 1 and lep["blocking_count"] == 0, "Expected 1 non-blocking change")
    ch = lep["changes"][0]
    _require(ch["category"] == "layout_evidence_added", f"Unexpected category: {ch['category']}")
    _require(ch["blocking"] is False, "Pure evidence addition must have blocking=False")
    _require(ch["file"] == "mt/abi/win64/v462_9281/layouts/entities.json", f"Unexpected file: {ch['file']}")
    _require(ch["record_semantic_id"] == "stellaris.CGalacticObject", "Unexpected record_semantic_id")
    _require(ch["added_evidence"] == [added_entry], f"Unexpected added_evidence: {ch['added_evidence']}")
    _require("opt_daily" in ch["affected_consumers"], "Expected opt_daily in affected_consumers")

    for needle in (
        "layout_evidence_added",
        "mt/abi/win64/v462_9281/layouts/entities.json",
        "stellaris.CGalacticObject",
        "0x00824100",
        "CGalacticObject::FixtureExtraEvidence",
        "opt_daily",
    ):
        _require(needle in md_add, f"delta.md missing {needle!r} for layout_evidence_added")

    ent_path.write_bytes(orig_bytes)
    _require(ent_path.read_bytes() == orig_bytes, "Failed to restore entities.json")
    out_restored = tmp / "pos05_restored"
    rc_rev, _, _ = _run_analyzer(REPO_ROOT, cand, out_restored)
    _require(rc_rev == 0, f"Restored baseline should pass, got rc={rc_rev}")
    _require(
        (out_add / "abi_diff.json").read_bytes() != (out_restored / "abi_diff.json").read_bytes(),
        "abi_diff.json must reflect pure evidence addition",
    )
    _require(
        (out_add / "delta.md").read_bytes() != (out_restored / "delta.md").read_bytes(),
        "delta.md must reflect pure evidence addition",
    )

    return {
        "name": "pos_05_layout_evidence_addition",
        "kind": "positive",
        "expected_rc": 0,
        "observed_rc": rc_add,
        "reverted_rc": rc_rev,
        "category": ch["category"],
        "location": ch["location"],
    }


# ============================================================================
# Negative Fixtures
# ============================================================================


def fixture_neg_01_offset_moved_synced_regen(tmp: Path) -> Dict[str, Any]:
    cand = _copy_contract_tree(tmp / "neg01_cand")
    ent_path = cand / "mt/abi/win64/v462_9281/layouts/entities.json"
    orig_bytes = ent_path.read_bytes()

    doc_ent = json.loads(orig_bytes.decode("utf-8"))
    fleet_rec = next(r for r in doc_ent["records"] if r["semantic_id"] == "stellaris.CFleet")
    _require(fleet_rec["fields"][0]["offset"] == 48, "Expected CFleet.handle offset 48 in baseline")
    fleet_rec["fields"][0]["offset"] = 44
    _write_json_lf(ent_path, doc_ent)
    _regenerate_candidate_sdk(cand)
    _assert_candidate_individually_valid(cand)

    rc, rep, _ = _run_analyzer(REPO_ROOT, cand, tmp / "neg01_out", via_subprocess=True)
    _require(rc == 1, f"Expected exit 1 on moved offset with synced regen, got rc={rc}")
    _require(rep["global_contracts"]["candidate_tree_validation"]["validate_abi_ok"] is True, "C must pass validate_abi")
    _require(rep["global_contracts"]["candidate_tree_validation"]["generate_sdk_ok"] is True, "C must pass generate_sdk")
    diag = _has_blocking_diag(
        rep,
        target_path="win64/v462_9281",
        surface="layout",
        category="offset_changed",
        location_contains="mt/abi/win64/v462_9281/layouts/entities.json:stellaris.CFleet",
    )
    _require(diag is not None, f"Missing offset_changed diagnostic: {rep['blocking_diagnostics']}")
    _require("opt_daily" in diag["affected_consumers"], "Expected opt_daily in affected_consumers")
    _require(diag["details"]["finding_details"]["old_offset"] == 48, "Expected old_offset=48")
    _require(diag["details"]["finding_details"]["new_offset"] == 44, "Expected new_offset=44")
    _require(
        rep["targets"]["win64/v462_9281"]["generated_headers"]["files"][0]["status"] == "modified",
        "Expected layouts.g.h marked modified",
    )

    ent_path.write_bytes(orig_bytes)
    _regenerate_candidate_sdk(cand)
    rc_rev, rep_rev, _ = _run_analyzer(REPO_ROOT, cand, tmp / "neg01_reverted")
    _require(rc_rev == 0 and rep_rev["summary"]["blocking_count"] == 0, "Revert must pass cleanly")

    return {
        "name": "neg_01_offset_moved_with_synced_regen",
        "kind": "negative",
        "expected_rc": 1,
        "observed_rc": rc,
        "reverted_rc": rc_rev,
        "target": "win64/v462_9281",
        "category": "offset_changed",
        "location": diag["location"],
        "candidate_individually_valid": True,
    }


def fixture_neg_02_type_or_width_changed(tmp: Path) -> Dict[str, Any]:
    cand = _copy_contract_tree(tmp / "neg02_cand")
    ent_path = cand / "mt/abi/win64/v462_9281/layouts/entities.json"
    orig_bytes = ent_path.read_bytes()

    # 2a: width + type change (uint32 4B -> uint16 2B)
    doc_ent = json.loads(orig_bytes.decode("utf-8"))
    gal_rec = next(r for r in doc_ent["records"] if r["semantic_id"] == "stellaris.CGalacticObject")
    _require(gal_rec["fields"][0]["type"] == "uint32", "Expected CGalacticObject.handle uint32")
    gal_rec["fields"][0]["type"] = "uint16"
    _write_json_lf(ent_path, doc_ent)
    _regenerate_candidate_sdk(cand)
    _assert_candidate_individually_valid(cand)

    rc_a, rep_a, _ = _run_analyzer(REPO_ROOT, cand, tmp / "neg02a_out")
    _require(rc_a == 1, f"Expected exit 1 on width change, got {rc_a}")
    diag_a = _has_blocking_diag(
        rep_a,
        target_path="win64/v462_9281",
        surface="layout",
        category="type_or_width_changed",
        location_contains="entities.json:stellaris.CGalacticObject",
    )
    _require(diag_a is not None, "Missing type_or_width_changed diagnostic (2a)")
    _require(diag_a["details"]["finding_details"]["old_width"] == 4, "Expected old_width=4")
    _require(diag_a["details"]["finding_details"]["new_width"] == 2, "Expected new_width=2")

    # 2b: signedness-only type change (uint32 -> int32)
    doc_ent2 = json.loads(orig_bytes.decode("utf-8"))
    gal_rec2 = next(r for r in doc_ent2["records"] if r["semantic_id"] == "stellaris.CGalacticObject")
    gal_rec2["fields"][0]["type"] = "int32"
    _write_json_lf(ent_path, doc_ent2)
    _regenerate_candidate_sdk(cand)
    _assert_candidate_individually_valid(cand)

    rc_b, rep_b, _ = _run_analyzer(REPO_ROOT, cand, tmp / "neg02b_out")
    _require(rc_b == 1, f"Expected exit 1 on signedness change, got {rc_b}")
    diag_b = _has_blocking_diag(
        rep_b,
        target_path="win64/v462_9281",
        surface="layout",
        category="type_or_width_changed",
        location_contains="entities.json:stellaris.CGalacticObject",
    )
    _require(diag_b is not None, "Missing type_or_width_changed diagnostic (2b)")
    _require(diag_b["details"]["finding_details"]["old_type"] == "uint32", "Expected old_type=uint32")
    _require(diag_b["details"]["finding_details"]["new_type"] == "int32", "Expected new_type=int32")

    ent_path.write_bytes(orig_bytes)
    _regenerate_candidate_sdk(cand)
    rc_rev, rep_rev, _ = _run_analyzer(REPO_ROOT, cand, tmp / "neg02_reverted")
    _require(rc_rev == 0 and rep_rev["summary"]["blocking_count"] == 0, "Revert must pass cleanly")

    return {
        "name": "neg_02_type_or_width_changed_only",
        "kind": "negative",
        "expected_rc": 1,
        "observed_rc": [rc_a, rc_b],
        "reverted_rc": rc_rev,
        "target": "win64/v462_9281",
        "category": "type_or_width_changed",
        "location": diag_a["location"],
    }


def fixture_neg_03_access_or_semantics_changed(tmp: Path) -> Dict[str, Any]:
    cand = _copy_contract_tree(tmp / "neg03_cand")
    ent_path = cand / "mt/abi/win64/v462_9281/layouts/entities.json"
    orig_bytes = ent_path.read_bytes()

    doc_ent = json.loads(orig_bytes.decode("utf-8"))
    fleet_rec = next(r for r in doc_ent["records"] if r["semantic_id"] == "stellaris.CFleet")
    _require(fleet_rec["fields"][0]["access"] == "read", "Expected CFleet.handle access='read'")
    fleet_rec["fields"][0]["access"] = "write_restricted"
    _write_json_lf(ent_path, doc_ent)
    _regenerate_candidate_sdk(cand)
    _assert_candidate_individually_valid(cand)

    rc, rep, _ = _run_analyzer(REPO_ROOT, cand, tmp / "neg03_out")
    _require(rc == 1, f"Expected exit 1 on access change, got {rc}")
    diag = _has_blocking_diag(
        rep,
        target_path="win64/v462_9281",
        surface="layout",
        category="access_or_semantics_changed",
        location_contains="entities.json:stellaris.CFleet",
    )
    _require(diag is not None, "Missing access_or_semantics_changed diagnostic")
    _require(diag["details"]["finding_details"]["old_access"] == "read", "Expected old_access='read'")
    _require(
        diag["details"]["finding_details"]["new_access"] == "write_restricted",
        "Expected new_access='write_restricted'",
    )

    ent_path.write_bytes(orig_bytes)
    _regenerate_candidate_sdk(cand)
    rc_rev, rep_rev, _ = _run_analyzer(REPO_ROOT, cand, tmp / "neg03_reverted")
    _require(rc_rev == 0 and rep_rev["summary"]["blocking_count"] == 0, "Revert must pass cleanly")

    return {
        "name": "neg_03_access_or_semantics_changed_only",
        "kind": "negative",
        "expected_rc": 1,
        "observed_rc": rc,
        "reverted_rc": rc_rev,
        "target": "win64/v462_9281",
        "category": "access_or_semantics_changed",
        "location": diag["location"],
    }


def fixture_neg_04_same_name_wrong_target(tmp: Path) -> Dict[str, Any]:
    cand = _copy_contract_tree(tmp / "neg04_cand")
    tjson_path = cand / "mt/abi/win64/v462_9281/target.json"
    orig_bytes = tjson_path.read_bytes()
    orig_doc = json.loads(orig_bytes.decode("utf-8"))

    # 4a: target_id mismatch under win64/v462_9281
    mut_a = copy.deepcopy(orig_doc)
    mut_a["target_id"] = "win64_v314_b9c5"
    _write_json_lf(tjson_path, mut_a)
    rc_a, rep_a, _ = _run_analyzer(REPO_ROOT, cand, tmp / "neg04a_out")
    _require(rc_a == 1, f"Expected exit 1 on target_id mismatch, got rc={rc_a}")
    diag_a = _has_blocking_diag(
        rep_a,
        target_path="win64/v462_9281",
        surface="target_identity",
        category="same_name_wrong_target",
        location_contains="mt/abi/win64/v462_9281/target.json",
    )
    _require(diag_a is not None, "Missing same_name_wrong_target diagnostic (4a)")

    # 4b: arch mismatch under win64/v462_9281
    mut_b = copy.deepcopy(orig_doc)
    mut_b["arch"] = "arm64"
    _write_json_lf(tjson_path, mut_b)
    rc_b, rep_b, _ = _run_analyzer(REPO_ROOT, cand, tmp / "neg04b_out")
    _require(rc_b == 1, f"Expected exit 1 on arch mismatch, got rc={rc_b}")
    diag_b = _has_blocking_diag(
        rep_b,
        target_path="win64/v462_9281",
        surface="target_identity",
        category="same_name_wrong_target",
        location_contains="mt/abi/win64/v462_9281/target.json:arch",
    )
    _require(diag_b is not None, "Missing same_name_wrong_target diagnostic (4b)")

    # 4c: binary_identity timestamp drifted
    mut_c = copy.deepcopy(orig_doc)
    mut_c["binary_identity"]["time_date_stamp"] = "0x67e6baf7"
    _write_json_lf(tjson_path, mut_c)
    rc_c, rep_c, _ = _run_analyzer(REPO_ROOT, cand, tmp / "neg04c_out")
    _require(rc_c == 1, f"Expected exit 1 on binary_identity mismatch, got rc={rc_c}")
    diag_c = _has_blocking_diag(
        rep_c,
        target_path="win64/v462_9281",
        surface="target_identity",
        category="target_identity_changed",
        location_contains="mt/abi/win64/v462_9281/target.json",
    )
    _require(diag_c is not None, "Missing target_identity_changed diagnostic (4c)")

    tjson_path.write_bytes(orig_bytes)
    rc_rev, rep_rev, _ = _run_analyzer(REPO_ROOT, cand, tmp / "neg04_reverted")
    _require(rc_rev == 0 and rep_rev["summary"]["blocking_count"] == 0, "Revert must pass cleanly")

    return {
        "name": "neg_04_same_name_wrong_target",
        "kind": "negative",
        "expected_rc": 1,
        "observed_rc": [rc_a, rc_b, rc_c],
        "reverted_rc": rc_rev,
        "target": "win64/v462_9281",
        "categories": ["same_name_wrong_target", "same_name_wrong_target", "target_identity_changed"],
        "locations": [diag_a["location"], diag_b["location"], diag_c["location"]],
    }


def fixture_neg_05_target_directory_deleted(tmp: Path) -> Dict[str, Any]:
    cand = _copy_contract_tree(tmp / "neg05_cand")
    victim_dir = cand / "mt/abi/win64/v314_b9c5"
    backup_dir = tmp / "neg05_backup_v314"
    shutil.copytree(victim_dir, backup_dir)
    shutil.rmtree(victim_dir)

    rc, rep, md = _run_analyzer(REPO_ROOT, cand, tmp / "neg05_out")
    _require(rc == 1, f"Expected exit 1 on target deletion, got {rc}")
    _require(rep["summary"]["targets_removed"] == 1, "Expected targets_removed == 1")
    _require(rep["targets"]["win64/v314_b9c5"]["presence"] == "target_removed", "Expected presence=target_removed")
    diag = _has_blocking_diag(
        rep,
        target_path="win64/v314_b9c5",
        surface="target_presence",
        category="target_removed",
        location_contains="mt/abi/win64/v314_b9c5",
    )
    _require(diag is not None, "Missing target_removed diagnostic")
    _require("opt_v314_daily" in diag["affected_consumers"], "Expected opt_v314_daily in affected_consumers")
    _require("target_removed" in md, "delta.md must include target_removed")

    shutil.copytree(backup_dir, victim_dir)
    rc_rev, rep_rev, _ = _run_analyzer(REPO_ROOT, cand, tmp / "neg05_reverted")
    _require(rc_rev == 0 and rep_rev["summary"]["blocking_count"] == 0, "Restore must pass cleanly")

    return {
        "name": "neg_05_target_directory_deleted",
        "kind": "negative",
        "expected_rc": 1,
        "observed_rc": rc,
        "reverted_rc": rc_rev,
        "target": "win64/v314_b9c5",
        "category": "target_removed",
        "location": diag["location"],
    }


def fixture_neg_06_candidate_layout_wired(tmp: Path) -> Dict[str, Any]:
    cand = _copy_contract_tree(tmp / "neg06_cand")
    mac_ent = cand / "mt/abi/macos_arm64/v462_9281/layouts/entities.json"
    mac_cpp = cand / "mt/src/macos/opt_mac_daily_micro.cpp"
    orig_ent = mac_ent.read_bytes()
    orig_cpp = mac_cpp.read_bytes()

    # 6a: Wire candidate stellaris.CShip in manifest consumers ONLY
    doc_ent = json.loads(orig_ent.decode("utf-8"))
    cship = next(r for r in doc_ent["records"] if r["semantic_id"] == "stellaris.CShip")
    _require(cship["status"] == "candidate" and cship["consumers"] == [], "Expected Mac CShip candidate/unwired")
    cship["consumers"] = ["opt_mac_daily_micro"]
    cship["candidate_consumers"] = []
    _write_json_lf(mac_ent, doc_ent)

    rc_a, rep_a, _ = _run_analyzer(REPO_ROOT, cand, tmp / "neg06a_out")
    _require(rc_a == 1, f"Expected exit 1 on manifest candidate wiring, got {rc_a}")
    diag_a_lay = _has_blocking_diag(
        rep_a,
        target_path="macos_arm64/v462_9281",
        surface="layout",
        category="unverified_or_missing",
    )
    diag_a_wire = _has_blocking_diag(
        rep_a,
        target_path="macos_arm64/v462_9281",
        surface="consumers",
        category="unverified_layout_wired",
        location_contains="entities.json:stellaris.CShip",
    )
    _require(diag_a_lay is not None and diag_a_wire is not None, "Expected layout + consumer blocking diagnostics (6a)")
    _require("opt_mac_daily_micro" in diag_a_wire["affected_consumers"], "Expected opt_mac_daily_micro")

    # 6b: Wire stellaris.CShip in mt/src ONLY (manifest consumers=[])
    mac_ent.write_bytes(orig_ent)
    mac_cpp.write_bytes(
        orig_cpp
        + b"\nusing ForbiddenCandidateShipRef = ::mts::sdk::gen::macos_arm64_v462_9281::CShipLayout;\n"
    )
    rc_b, rep_b, _ = _run_analyzer(REPO_ROOT, cand, tmp / "neg06b_out")
    _require(rc_b == 1, f"Expected exit 1 on mt/src candidate wiring, got {rc_b}")
    diag_b = _has_blocking_diag(
        rep_b,
        target_path="macos_arm64/v462_9281",
        surface="consumers",
        category="unverified_layout_wired",
        location_contains="mt/src/macos/opt_mac_daily_micro.cpp:",
    )
    _require(diag_b is not None, "Missing unverified_layout_wired diagnostic (6b)")
    _require(len(diag_b["details"]["src_references"]) >= 1, "Expected src_references recorded (6b)")

    # 6c: Wire in BOTH manifest consumers AND mt/src
    _write_json_lf(mac_ent, doc_ent)
    rc_c, rep_c, _ = _run_analyzer(REPO_ROOT, cand, tmp / "neg06c_out")
    _require(rc_c == 1, f"Expected exit 1 on dual candidate wiring, got {rc_c}")
    diag_c = _has_blocking_diag(
        rep_c,
        target_path="macos_arm64/v462_9281",
        surface="consumers",
        category="unverified_layout_wired",
    )
    _require(diag_c is not None, "Missing unverified_layout_wired diagnostic (6c)")
    _require(diag_c["details"]["consumers"] == ["opt_mac_daily_micro"], "Expected manifest consumer (6c)")
    _require(len(diag_c["details"]["src_references"]) >= 1, "Expected src_references (6c)")

    mac_ent.write_bytes(orig_ent)
    mac_cpp.write_bytes(orig_cpp)
    rc_rev, rep_rev, _ = _run_analyzer(REPO_ROOT, cand, tmp / "neg06_reverted")
    _require(rc_rev == 0 and rep_rev["summary"]["blocking_count"] == 0, "Revert must pass cleanly")

    return {
        "name": "neg_06_candidate_layout_wired_to_production",
        "kind": "negative",
        "expected_rc": 1,
        "observed_rc": [rc_a, rc_b, rc_c],
        "reverted_rc": rc_rev,
        "target": "macos_arm64/v462_9281",
        "category": "unverified_layout_wired",
        "locations": [diag_a_wire["location"], diag_b["location"], diag_c["location"]],
    }


def fixture_neg_07_evidence_revoked_deleted_tampered(tmp: Path) -> Dict[str, Any]:
    cand = _copy_contract_tree(tmp / "neg07_cand")
    ev_json = cand / "mt/sdk/evidence/win64_v462_9281/daily.json"
    hdr_h = cand / "mt/sdk/include/mts_sdk/win64_v462_9281/daily.h"
    orig_ev = ev_json.read_bytes()
    orig_hdr = hdr_h.read_bytes()
    orig_doc = json.loads(orig_ev.decode("utf-8"))

    # 7a: daily.json removed
    ev_json.unlink()
    rc_a, rep_a, _ = _run_analyzer(REPO_ROOT, cand, tmp / "neg07a_out")
    _require(rc_a == 1, f"Expected exit 1 on daily.json deletion, got {rc_a}")
    diag_a = _has_blocking_diag(
        rep_a,
        target_path="win64/v462_9281",
        surface="evidence",
        category="evidence_removed",
        location_contains="mt/sdk/evidence/win64_v462_9281/daily.json",
    )
    _require(diag_a is not None, "Missing evidence_removed diagnostic (7a)")

    # 7b: status downgraded from reviewed -> revoked
    mut_b = copy.deepcopy(orig_doc)
    mut_b["status"] = "revoked"
    _write_json_lf(ev_json, mut_b)
    rc_b, rep_b, _ = _run_analyzer(REPO_ROOT, cand, tmp / "neg07b_out")
    _require(rc_b == 1, f"Expected exit 1 on evidence status downgrade, got {rc_b}")
    diag_b = _has_blocking_diag(
        rep_b,
        target_path="win64/v462_9281",
        surface="evidence",
        category="evidence_status_downgraded",
        location_contains="mt/sdk/evidence/win64_v462_9281/daily.json:status",
    )
    _require(diag_b is not None, "Missing evidence_status_downgraded diagnostic (7b)")

    # 7c: header_sha256 corrupted
    mut_c = copy.deepcopy(orig_doc)
    mut_c["header_sha256"] = "0" * 64
    _write_json_lf(ev_json, mut_c)
    rc_c, rep_c, _ = _run_analyzer(REPO_ROOT, cand, tmp / "neg07c_out")
    _require(rc_c == 1, f"Expected exit 1 on header_sha256 corruption, got {rc_c}")
    diag_c = _has_blocking_diag(
        rep_c,
        target_path="win64/v462_9281",
        surface="evidence",
        category="evidence_hash_mismatch",
        location_contains="mt/sdk/evidence/win64_v462_9281/daily.json:header_sha256",
    )
    _require(diag_c is not None, "Missing evidence_hash_mismatch diagnostic (7c)")
    _require(
        rep_c["targets"]["win64/v462_9281"]["evidence"]["modules"]["daily"]["candidate_sha256_checks"][
            "header_sha256_ok"
        ]
        is False,
        "Expected header_sha256_ok is False",
    )

    # 7d: interface header modified while receipt untouched
    ev_json.write_bytes(orig_ev)
    hdr_h.write_bytes(orig_hdr.replace(b"kFleetValidSlot{4u}", b"kFleetValidSlot{5u}"))
    rc_d, rep_d, _ = _run_analyzer(REPO_ROOT, cand, tmp / "neg07d_out")
    _require(rc_d == 1, f"Expected exit 1 on daily.h edit, got {rc_d}")
    diag_d_hdr = _has_blocking_diag(
        rep_d,
        target_path="win64/v462_9281",
        surface="interface_headers",
        category="interface_header_changed",
        location_contains="mt/sdk/include/mts_sdk/win64_v462_9281/daily.h",
    )
    diag_d_sha = _has_blocking_diag(
        rep_d,
        target_path="win64/v462_9281",
        surface="evidence",
        category="evidence_hash_mismatch",
        location_contains="daily.json:header_sha256",
    )
    _require(diag_d_hdr is not None and diag_d_sha is not None, "Expected header + hash diagnostics (7d)")

    hdr_h.write_bytes(orig_hdr)
    ev_json.write_bytes(orig_ev)
    rc_rev, rep_rev, _ = _run_analyzer(REPO_ROOT, cand, tmp / "neg07_reverted")
    _require(rc_rev == 0 and rep_rev["summary"]["blocking_count"] == 0, "Revert must pass cleanly")

    return {
        "name": "neg_07_evidence_revoked_deleted_tampered",
        "kind": "negative",
        "expected_rc": 1,
        "observed_rc": [rc_a, rc_b, rc_c, rc_d],
        "reverted_rc": rc_rev,
        "target": "win64/v462_9281",
        "categories": [
            "evidence_removed",
            "evidence_status_downgraded",
            "evidence_hash_mismatch",
            "interface_header_changed",
        ],
        "locations": [diag_a["location"], diag_b["location"], diag_c["location"], diag_d_hdr["location"]],
    }


def fixture_neg_08_common_contract_and_generated_drift(tmp: Path) -> Dict[str, Any]:
    cand = _copy_contract_tree(tmp / "neg08_cand")
    common_p = cand / "mt/abi/common/containers.json"
    gen_hdr_p = cand / "mt/sdk/generated/win64_v462_9281/layouts.g.h"
    ai_cpp_p = cand / "mt/src/opt_ai.cpp"
    orig_common = common_p.read_bytes()
    orig_gen = gen_hdr_p.read_bytes()
    orig_ai = ai_cpp_p.read_bytes()

    # 8a: Semantic common contract change (C remains individually valid!)
    c_doc = json.loads(orig_common.decode("utf-8"))
    arr_c = next(c for c in c_doc["contracts"] if c["semantic_id"] == "clausewitz.CPdxArrayHeader")
    size_f = next(f for f in arr_c["required_fields"] if f["name"] == "size")
    size_f["expected_types"] = ["int32", "uint32"]
    _write_json_lf(common_p, c_doc)
    _assert_candidate_individually_valid(cand)

    rc_a, rep_a, _ = _run_analyzer(REPO_ROOT, cand, tmp / "neg08a_out")
    _require(rc_a == 1, f"Expected exit 1 on common contract change, got {rc_a}")
    diag_a = _has_blocking_diag(
        rep_a,
        target_path="<global>",
        surface="common_contracts",
        category="common_contract_changed",
        location_contains="mt/abi/common/containers.json:clausewitz.CPdxArrayHeader",
    )
    _require(diag_a is not None, "Missing common_contract_changed diagnostic (8a)")

    # 8b: Hand-edited generated header mismatch
    common_p.write_bytes(orig_common)
    drifted_hdr = orig_gen.replace(b"kSizeOffset{20u}", b"kSizeOffset{24u}")
    _require(drifted_hdr != orig_gen, "Expected replacement to modify layouts.g.h")
    gen_hdr_p.write_bytes(drifted_hdr)

    rc_b, rep_b, _ = _run_analyzer(REPO_ROOT, cand, tmp / "neg08b_out")
    _require(rc_b == 1, f"Expected exit 1 on generated header drift, got {rc_b}")
    diag_b = _has_blocking_diag(
        rep_b,
        target_path="win64/v462_9281",
        surface="generated_headers",
        category="generated_header_drift",
        location_contains="mt/sdk/generated/win64_v462_9281/layouts.g.h",
    )
    _require(diag_b is not None, "Missing generated_header_drift diagnostic (8b)")
    _require(
        rep_b["targets"]["win64/v462_9281"]["generated_headers"]["candidate_matches_abi"] is False,
        "Expected candidate_matches_abi=False",
    )

    # 8c: Unregistered relative interface include in mt/src
    gen_hdr_p.write_bytes(orig_gen)
    ai_cpp_p.write_bytes(b'#include "../sdk/include/mts_sdk/win64_v462_9281/daily.h"\n' + orig_ai)
    rc_c, rep_c, _ = _run_analyzer(REPO_ROOT, cand, tmp / "neg08c_out")
    _require(rc_c == 1, f"Expected exit 1 on relative interface consumer include, got {rc_c}")
    diag_c = _has_blocking_diag(
        rep_c,
        target_path="win64/v462_9281",
        surface="consumers",
        category="interface_consumer_non_canonical_include",
        location_contains="mt/src/opt_ai.cpp:1",
    )
    _require(diag_c is not None, "Missing interface_consumer_non_canonical_include diagnostic (8c)")

    ai_cpp_p.write_bytes(orig_ai)
    rc_rev, rep_rev, _ = _run_analyzer(REPO_ROOT, cand, tmp / "neg08_reverted")
    _require(rc_rev == 0 and rep_rev["summary"]["blocking_count"] == 0, "Revert must pass cleanly")

    return {
        "name": "neg_08_common_contract_and_generated_header_drift",
        "kind": "negative",
        "expected_rc": 1,
        "observed_rc": [rc_a, rc_b, rc_c],
        "reverted_rc": rc_rev,
        "categories": [
            "common_contract_changed",
            "generated_header_drift",
            "interface_consumer_non_canonical_include",
        ],
        "locations": [diag_a["location"], diag_b["location"], diag_c["location"]],
    }


def fixture_neg_09_invalid_malformed_json(tmp: Path) -> Dict[str, Any]:
    cand = _copy_contract_tree(tmp / "neg09_cand")
    cont_p = cand / "mt/abi/win64/v462_9281/layouts/containers.json"
    tjson_p = cand / "mt/abi/win64/v462_9281/target.json"
    orig_cont = cont_p.read_bytes()
    orig_tjson = tjson_p.read_bytes()

    # 9a: Syntactically malformed JSON in layouts/containers.json -> exit 2 + reports written
    cont_p.write_bytes(b'{"schema_version": 1, "broken": [\n')
    rc_a, rep_a, md_a = _run_analyzer(REPO_ROOT, cand, tmp / "neg09a_out", via_subprocess=True)
    _require(rc_a == 2, f"Expected exit 2 on malformed JSON, got rc={rc_a}")
    _require(rep_a["status"] == "invalid_input", f"Expected status='invalid_input', got {rep_a['status']!r}")
    se_a = _has_structural_err(
        rep_a,
        side="candidate",
        category="malformed_json",
        location_contains="mt/abi/win64/v462_9281/layouts/containers.json",
    )
    _require(se_a is not None, "Missing malformed_json structural error (9a)")
    _require("Structural Errors (Exit 2)" in md_a, "delta.md must include Structural Errors section")

    # 9b: Duplicate JSON key in target.json -> exit 2 + reports written
    cont_p.write_bytes(orig_cont)
    dup_text = orig_tjson.decode("utf-8").replace(
        '"target_id": "win64_v462_9281",',
        '"target_id": "win64_v462_9281",\n  "target_id": "win64_v462_9281",',
        1,
    )
    _write_lf(tjson_p, dup_text)
    rc_b, rep_b, _ = _run_analyzer(REPO_ROOT, cand, tmp / "neg09b_out")
    _require(rc_b == 2, f"Expected exit 2 on duplicate JSON key, got {rc_b}")
    se_b = _has_structural_err(
        rep_b,
        side="candidate",
        category="malformed_json",
        location_contains="mt/abi/win64/v462_9281/target.json",
    )
    _require(se_b is not None, "Missing duplicate-key structural error (9b)")

    tjson_p.write_bytes(orig_tjson)
    rc_rev, rep_rev, _ = _run_analyzer(REPO_ROOT, cand, tmp / "neg09_reverted")
    _require(rc_rev == 0 and rep_rev["summary"]["blocking_count"] == 0, "Revert must pass cleanly")

    # 9c: Missing mt/abi root in candidate -> exit 2 + reports written
    empty_cand = tmp / "neg09c_missing_abi"
    empty_cand.mkdir(parents=True, exist_ok=True)
    rc_c, rep_c, _ = _run_analyzer(REPO_ROOT, empty_cand, tmp / "neg09c_out")
    _require(rc_c == 2, f"Expected exit 2 on missing mt/abi, got {rc_c}")
    se_c = _has_structural_err(rep_c, side="candidate", category="missing_abi_root")
    _require(se_c is not None, "Missing missing_abi_root structural error (9c)")

    return {
        "name": "neg_09_invalid_malformed_json_exit2",
        "kind": "negative",
        "expected_rc": 2,
        "observed_rc": [rc_a, rc_b, rc_c],
        "reverted_rc": rc_rev,
        "categories": ["malformed_json", "malformed_json", "missing_abi_root"],
        "locations": [se_a["location"], se_b["location"], se_c["location"]],
    }


def fixture_neg_10_layout_evidence_revoked(tmp: Path) -> Dict[str, Any]:
    cand = _copy_contract_tree(tmp / "neg10_cand")
    ent_path = cand / "mt/abi/win64/v462_9281/layouts/entities.json"
    orig_bytes = ent_path.read_bytes()

    doc_ent = json.loads(orig_bytes.decode("utf-8"))
    gal_rec = next(r for r in doc_ent["records"] if r["semantic_id"] == "stellaris.CGalacticObject")
    _require(len(gal_rec["evidence"]) == 2 and gal_rec["evidence"][1]["rva"] == "0x00823c60",
             "Expected CGalacticObject 2nd evidence RVA 0x00823c60 in baseline")
    dropped = gal_rec["evidence"].pop()
    _write_json_lf(ent_path, doc_ent, indent=2)

    # Candidate must pass all individual single-tree checks (validate, generate, raw)
    _assert_candidate_individually_valid(cand)
    _assert_candidate_raw_offsets_valid(cand)

    out_drop = tmp / "neg10_dropped"
    rc_drop, rep_drop, md_drop = _run_analyzer(REPO_ROOT, cand, out_drop, via_subprocess=True)
    _require(rc_drop == 1, f"Expected exit 1 on revoked layout evidence, got rc={rc_drop}")
    diag = _has_blocking_diag(
        rep_drop,
        target_path="win64/v462_9281",
        surface="layout_evidence",
        category="layout_evidence_revoked",
        location_contains="mt/abi/win64/v462_9281/layouts/entities.json:stellaris.CGalacticObject",
    )
    _require(diag is not None, f"Missing layout_evidence_revoked diagnostic: {rep_drop['blocking_diagnostics']}")
    _require(diag["details"]["removed_evidence"] == [dropped], "Removed evidence entry mismatch")
    for cons in ("opt_ai", "opt_daily", "opt_distmatrix", "opt_micro"):
        _require(cons in diag["affected_consumers"], f"Missing consumer {cons} in diag")

    json_drop_raw = (out_drop / "abi_diff.json").read_text(encoding="utf-8")
    for needle in (
        "mt/abi/win64/v462_9281/layouts/entities.json",
        "stellaris.CGalacticObject",
        "0x00823c60",
        dropped["symbol"],
        dropped["detail"],
        "opt_daily",
    ):
        _require(needle in json_drop_raw, f"abi_diff.json missing {needle!r}")
        _require(needle in md_drop, f"delta.md missing {needle!r}")

    ent_path.write_bytes(orig_bytes)
    _require(ent_path.read_bytes() == orig_bytes, "Failed to restore entities.json")
    out_restored = tmp / "neg10_restored"
    rc_rev, rep_rev, _ = _run_analyzer(REPO_ROOT, cand, out_restored, via_subprocess=True)
    _require(rc_rev == 0 and rep_rev["summary"]["blocking_count"] == 0, "Restored baseline must pass cleanly")
    _require(
        (out_drop / "abi_diff.json").read_bytes() != (out_restored / "abi_diff.json").read_bytes(),
        "abi_diff.json must differ between dropped and restored",
    )
    _require(
        (out_drop / "delta.md").read_bytes() != (out_restored / "delta.md").read_bytes(),
        "delta.md must differ between dropped and restored",
    )

    return {
        "name": "neg_10_layout_evidence_revoked",
        "kind": "negative",
        "expected_rc": 1,
        "observed_rc": rc_drop,
        "reverted_rc": rc_rev,
        "target": "win64/v462_9281",
        "category": "layout_evidence_revoked",
        "location": diag["location"],
        "candidate_individually_valid": True,
    }


def fixture_neg_11_layout_evidence_rva_replaced(tmp: Path) -> Dict[str, Any]:
    cand = _copy_contract_tree(tmp / "neg11_cand")
    ent_path = cand / "mt/abi/win64/v462_9281/layouts/entities.json"
    orig_bytes = ent_path.read_bytes()

    # 11a: RVA mutated 0x00a5c30b -> 0x00a5c30c (matches host_review extra.py)
    doc_a = json.loads(orig_bytes.decode("utf-8"))
    rec_a = next(r for r in doc_a["records"] if r["semantic_id"] == "stellaris.CGalacticObject")
    _require(rec_a["evidence"][0]["rva"] == "0x00a5c30b", "Expected baseline RVA 0x00a5c30b")
    rec_a["evidence"][0]["rva"] = "0x00a5c30c"
    _write_json_lf(ent_path, doc_a, indent=2)
    _assert_candidate_individually_valid(cand)
    _assert_candidate_raw_offsets_valid(cand)

    out_a = tmp / "neg11a_out"
    rc_a, rep_a, md_a = _run_analyzer(REPO_ROOT, cand, out_a)
    _require(rc_a == 1, f"Expected exit 1 on evidence RVA replacement, got rc={rc_a}")
    diag_a = _has_blocking_diag(
        rep_a,
        target_path="win64/v462_9281",
        surface="layout_evidence",
        category="layout_evidence_modified",
        location_contains="mt/abi/win64/v462_9281/layouts/entities.json:stellaris.CGalacticObject",
    )
    _require(diag_a is not None, f"Missing layout_evidence_modified diagnostic (11a): {rep_a['blocking_diagnostics']}")
    _require(diag_a["details"]["removed_evidence"][0]["rva"] == "0x00a5c30b", "Expected old RVA 0x00a5c30b")
    _require(diag_a["details"]["added_evidence"][0]["rva"] == "0x00a5c30c", "Expected new RVA 0x00a5c30c")
    json_a_raw = (out_a / "abi_diff.json").read_text(encoding="utf-8")
    for needle in ("entities.json", "stellaris.CGalacticObject", "0x00a5c30b", "0x00a5c30c", "opt_daily"):
        _require(needle in json_a_raw, f"abi_diff.json missing {needle!r} (11a)")
        _require(needle in md_a, f"delta.md missing {needle!r} (11a)")

    # 11b: Evidence symbol modified
    doc_b = json.loads(orig_bytes.decode("utf-8"))
    rec_b = next(r for r in doc_b["records"] if r["semantic_id"] == "stellaris.CGalacticObject")
    rec_b["evidence"][0]["symbol"] = "UnverifiedReplacementSymbol"
    _write_json_lf(ent_path, doc_b, indent=2)
    _assert_candidate_individually_valid(cand)
    _assert_candidate_raw_offsets_valid(cand)
    rc_b, rep_b, md_b = _run_analyzer(REPO_ROOT, cand, tmp / "neg11b_out")
    _require(rc_b == 1, f"Expected exit 1 on evidence symbol modification, got rc={rc_b}")
    diag_b = _has_blocking_diag(
        rep_b,
        target_path="win64/v462_9281",
        surface="layout_evidence",
        category="layout_evidence_modified",
    )
    _require(diag_b is not None, "Missing layout_evidence_modified diagnostic (11b)")
    _require("UnverifiedReplacementSymbol" in md_b, "delta.md missing replacement symbol (11b)")

    # 11c: Evidence detail modified
    doc_c = json.loads(orig_bytes.decode("utf-8"))
    rec_c = next(r for r in doc_c["records"] if r["semantic_id"] == "stellaris.CGalacticObject")
    rec_c["evidence"][0]["detail"] = "Altered disassembly detail"
    _write_json_lf(ent_path, doc_c, indent=2)
    _assert_candidate_individually_valid(cand)
    _assert_candidate_raw_offsets_valid(cand)
    rc_c, rep_c, md_c = _run_analyzer(REPO_ROOT, cand, tmp / "neg11c_out")
    _require(rc_c == 1, f"Expected exit 1 on evidence detail modification, got rc={rc_c}")
    diag_c = _has_blocking_diag(
        rep_c,
        target_path="win64/v462_9281",
        surface="layout_evidence",
        category="layout_evidence_modified",
    )
    _require(diag_c is not None, "Missing layout_evidence_modified diagnostic (11c)")
    _require("Altered disassembly detail" in md_c, "delta.md missing altered detail (11c)")

    ent_path.write_bytes(orig_bytes)
    _require(ent_path.read_bytes() == orig_bytes, "Failed to restore entities.json")
    out_rev = tmp / "neg11_restored"
    rc_rev, rep_rev, _ = _run_analyzer(REPO_ROOT, cand, out_rev)
    _require(rc_rev == 0 and rep_rev["summary"]["blocking_count"] == 0, "Revert must pass cleanly")
    _require(
        (out_a / "abi_diff.json").read_bytes() != (out_rev / "abi_diff.json").read_bytes()
        and (out_a / "delta.md").read_bytes() != (out_rev / "delta.md").read_bytes(),
        "Reports must differ from restored baseline",
    )

    return {
        "name": "neg_11_layout_evidence_rva_symbol_detail_modified",
        "kind": "negative",
        "expected_rc": 1,
        "observed_rc": [rc_a, rc_b, rc_c],
        "reverted_rc": rc_rev,
        "target": "win64/v462_9281",
        "category": "layout_evidence_modified",
        "location": diag_a["location"],
    }


def fixture_neg_12_layout_provenance_changes(tmp: Path) -> Dict[str, Any]:
    cand = _copy_contract_tree(tmp / "neg12_cand")
    ent_path = cand / "mt/abi/win64/v462_9281/layouts/entities.json"
    orig_bytes = ent_path.read_bytes()
    orig_doc = json.loads(orig_bytes.decode("utf-8"))
    orig_summary = orig_doc["records"][0]["provenance"]["summary"]

    # 12a: provenance.summary-only change -> non-blocking (rc=0), visibly reported in BOTH JSON & MD
    doc_a = copy.deepcopy(orig_doc)
    doc_a["records"][0]["provenance"]["summary"] = "Review pending"
    _write_json_lf(ent_path, doc_a, indent=2)
    _assert_candidate_individually_valid(cand)
    _assert_candidate_raw_offsets_valid(cand)

    out_a = tmp / "neg12a_summary_only"
    rc_a, rep_a, md_a = _run_analyzer(REPO_ROOT, cand, out_a)
    _require(rc_a == 0, f"Expected rc=0 for provenance.summary-only change, got rc={rc_a}")
    _require(rep_a["summary"]["blocking_count"] == 0, "Summary-only change must have 0 blocking")
    lep_a = rep_a["targets"]["win64/v462_9281"]["layout_evidence_provenance"]
    _require(lep_a["status"] == "changed_non_blocking", f"Unexpected status: {lep_a['status']}")
    _require(lep_a["non_blocking_count"] == 1 and lep_a["blocking_count"] == 0, "Expected 1 non-blocking change")
    ch_a = lep_a["changes"][0]
    _require(ch_a["category"] == "layout_provenance_summary_changed", f"Unexpected category: {ch_a['category']}")
    _require(ch_a["blocking"] is False, "Summary-only change must be non-blocking")
    _require("opt_daily" in ch_a["affected_consumers"], "Expected opt_daily in affected_consumers")
    json_a_raw = (out_a / "abi_diff.json").read_text(encoding="utf-8")
    for needle in (
        "mt/abi/win64/v462_9281/layouts/entities.json",
        "stellaris.CGalacticObject",
        orig_summary,
        "Review pending",
        "opt_daily",
    ):
        _require(needle in json_a_raw, f"abi_diff.json missing {needle!r} (12a)")
        _require(needle in md_a, f"delta.md missing {needle!r} (12a)")

    # 12b: provenance.method changed (C individually valid) -> blocking (rc=1)
    doc_b = copy.deepcopy(orig_doc)
    old_method = doc_b["records"][0]["provenance"]["method"]
    doc_b["records"][0]["provenance"]["method"] = "manual_guess"
    _write_json_lf(ent_path, doc_b, indent=2)
    _assert_candidate_individually_valid(cand)
    _assert_candidate_raw_offsets_valid(cand)
    out_b = tmp / "neg12b_method"
    rc_b, rep_b, md_b = _run_analyzer(REPO_ROOT, cand, out_b)
    _require(rc_b == 1, f"Expected rc=1 on provenance.method change, got rc={rc_b}")
    diag_b = _has_blocking_diag(
        rep_b,
        target_path="win64/v462_9281",
        surface="layout_evidence",
        category="layout_provenance_changed",
    )
    _require(diag_b is not None, "Missing layout_provenance_changed diagnostic (12b)")
    for needle in ("entities.json", "stellaris.CGalacticObject", old_method, "manual_guess", "opt_daily"):
        _require(needle in md_b, f"delta.md missing {needle!r} (12b)")

    # 12c: provenance.verified_against_target changed -> blocking (rc=1)
    doc_c = copy.deepcopy(orig_doc)
    doc_c["records"][0]["provenance"]["verified_against_target"] = "win64_v314_b9c5"
    _write_json_lf(ent_path, doc_c, indent=2)
    out_c = tmp / "neg12c_verified_target"
    rc_c, rep_c, md_c = _run_analyzer(REPO_ROOT, cand, out_c)
    _require(rc_c == 1, f"Expected rc=1 on verified_against_target change, got rc={rc_c}")
    diag_c = _has_blocking_diag(
        rep_c,
        target_path="win64/v462_9281",
        surface="layout_evidence",
        category="layout_provenance_changed",
    )
    _require(diag_c is not None, "Missing layout_provenance_changed diagnostic (12c)")
    _require("win64_v314_b9c5" in md_c, "delta.md missing mismatched verified_against_target (12c)")

    # 12d: provenance.summary removed -> blocking (rc=1)
    doc_d = copy.deepcopy(orig_doc)
    del doc_d["records"][0]["provenance"]["summary"]
    _write_json_lf(ent_path, doc_d, indent=2)
    out_d = tmp / "neg12d_summary_removed"
    rc_d, rep_d, _ = _run_analyzer(REPO_ROOT, cand, out_d)
    _require(rc_d == 1, f"Expected rc=1 on removed provenance.summary, got rc={rc_d}")
    diag_d = _has_blocking_diag(
        rep_d,
        target_path="win64/v462_9281",
        surface="layout_evidence",
        category="layout_provenance_changed",
    )
    _require(diag_d is not None, "Missing layout_provenance_changed diagnostic (12d)")

    ent_path.write_bytes(orig_bytes)
    _require(ent_path.read_bytes() == orig_bytes, "Failed to restore entities.json")
    out_rev = tmp / "neg12_restored"
    rc_rev, rep_rev, _ = _run_analyzer(REPO_ROOT, cand, out_rev)
    _require(rc_rev == 0 and rep_rev["summary"]["blocking_count"] == 0, "Revert must pass cleanly")
    _require(
        (out_a / "abi_diff.json").read_bytes() != (out_rev / "abi_diff.json").read_bytes(),
        "Summary-only abi_diff.json must differ from restored baseline",
    )
    _require(
        (out_a / "delta.md").read_bytes() != (out_rev / "delta.md").read_bytes(),
        "Summary-only delta.md must differ from restored baseline",
    )

    return {
        "name": "neg_12_layout_provenance_summary_and_blocking_changes",
        "kind": "negative",
        "expected_rc": [0, 1, 1, 1],
        "observed_rc": [rc_a, rc_b, rc_c, rc_d],
        "reverted_rc": rc_rev,
        "target": "win64/v462_9281",
        "categories": [
            "layout_provenance_summary_changed",
            "layout_provenance_changed",
            "layout_provenance_changed",
            "layout_provenance_changed",
        ],
        "location": ch_a["location"],
    }


def fixture_neg_13_layout_structural_bad_record_and_consumers(tmp: Path) -> Dict[str, Any]:
    cand = _copy_contract_tree(tmp / "neg13_cand")
    ent_path = cand / "mt/abi/win64/v462_9281/layouts/entities.json"
    orig_bytes = ent_path.read_bytes()

    # 13a: records[0] = None (bad_record) -> exit 2 + structural reports written
    doc_a = json.loads(orig_bytes.decode("utf-8"))
    doc_a["records"][0] = None
    _write_json_lf(ent_path, doc_a, indent=2)
    rc_a, rep_a, md_a = _run_analyzer(REPO_ROOT, cand, tmp / "neg13a_out", via_subprocess=True)
    _require(rc_a == 2, f"Expected exit 2 on bad_record, got rc={rc_a}")
    _require(rep_a["status"] == "invalid_input", "Expected invalid_input status (13a)")
    _require(rep_a["summary"]["structural_error_count"] >= 1, "Expected structural error(s) (13a)")
    _require("Structural Errors (Exit 2)" in md_a, "delta.md missing Structural Errors section (13a)")

    # 13b: consumers = [[]] (bad_consumers) -> exit 2 + structural reports written
    doc_b = json.loads(orig_bytes.decode("utf-8"))
    doc_b["records"][0]["consumers"] = [[]]
    _write_json_lf(ent_path, doc_b, indent=2)
    rc_b, rep_b, md_b = _run_analyzer(REPO_ROOT, cand, tmp / "neg13b_out", via_subprocess=True)
    _require(rc_b == 2, f"Expected exit 2 on bad_consumers, got rc={rc_b}")
    _require(rep_b["status"] == "invalid_input", "Expected invalid_input status (13b)")
    _require(rep_b["summary"]["structural_error_count"] >= 1, "Expected structural error(s) (13b)")
    _require("Structural Errors (Exit 2)" in md_b, "delta.md missing Structural Errors section (13b)")

    ent_path.write_bytes(orig_bytes)
    _require(ent_path.read_bytes() == orig_bytes, "Failed to restore entities.json")
    rc_rev, rep_rev, _ = _run_analyzer(REPO_ROOT, cand, tmp / "neg13_restored")
    _require(rc_rev == 0 and rep_rev["summary"]["blocking_count"] == 0, "Revert must pass cleanly")

    return {
        "name": "neg_13_layout_structural_bad_record_and_consumers",
        "kind": "negative",
        "expected_rc": 2,
        "observed_rc": [rc_a, rc_b],
        "reverted_rc": rc_rev,
        "target": "win64/v462_9281",
        "categories": ["target_parse_error", "target_parse_error"],
    }


ALL_FIXTURES: Sequence[Callable[[Path], Dict[str, Any]]] = (
    fixture_pos_01_self_comparison,
    fixture_pos_02_formatting_and_comments,
    fixture_pos_03_new_target_first_time_evidence,
    fixture_pos_04_layout_formatting_byte_identical,
    fixture_pos_05_layout_evidence_addition,
    fixture_neg_01_offset_moved_synced_regen,
    fixture_neg_02_type_or_width_changed,
    fixture_neg_03_access_or_semantics_changed,
    fixture_neg_04_same_name_wrong_target,
    fixture_neg_05_target_directory_deleted,
    fixture_neg_06_candidate_layout_wired,
    fixture_neg_07_evidence_revoked_deleted_tampered,
    fixture_neg_08_common_contract_and_generated_drift,
    fixture_neg_09_invalid_malformed_json,
    fixture_neg_10_layout_evidence_revoked,
    fixture_neg_11_layout_evidence_rva_replaced,
    fixture_neg_12_layout_provenance_changes,
    fixture_neg_13_layout_structural_bad_record_and_consumers,
)


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run hermetic positive and negative fixture tests for mt/tools/diff_sdk_contracts.py."
    )
    parser.add_argument(
        "--summary-json",
        type=Path,
        default=None,
        help="Optional path to write a deterministic JSON summary of all fixture results.",
    )
    args = parser.parse_args(argv)

    results: List[Dict[str, Any]] = []
    with tempfile.TemporaryDirectory(prefix="mts_diff_sdk_contracts_test_") as tmp_s:
        tmp = Path(tmp_s)
        for fn in ALL_FIXTURES:
            res = fn(tmp)
            results.append(res)
            print(f"[PASS] {res['name']} (kind={res['kind']}, rc={res['observed_rc']})")

    pos_count = sum(1 for r in results if r["kind"] == "positive")
    neg_count = sum(1 for r in results if r["kind"] == "negative")
    summary_doc = {
        "schema_version": 1,
        "suite": "mt/tools/test_diff_sdk_contracts.py",
        "total_fixtures": len(results),
        "positive_fixtures": pos_count,
        "negative_fixtures": neg_count,
        "passed": len(results),
        "failed": 0,
        "fixtures": results,
    }
    if args.summary_json is not None:
        _write_json_lf(args.summary_json, summary_doc, indent=2, sort_keys=True)

    print(
        f"[PASS] test_diff_sdk_contracts.py passed "
        f"({len(results)} fixtures: {pos_count} positive, {neg_count} negative; all mutations reverted & verified)"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
