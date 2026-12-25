#!/usr/bin/env python3
"""
Phase 5B-2 hermetic test suite for `mt/tools/check_sdk_uses.py`.

Runs the REAL pinned Clang LibTooling extractor (`--clang-extractor`) against hermetic
temporary C++20 projects with real `compile_commands.json` databases (no fake mocks!).
Every negative mutation is applied in a temporary copy only, checked for the exact
blocking diagnostic and return code, and reverted & re-verified clean (`rc=0`).

Usage:
  py -3.11 -B mt/tools/test_sdk_uses.py --clang-extractor <path> [--summary-json <path>]

Pure Python 3 standard library only, `-O` safe (uses unittest assertions, never bare assert).
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from typing import Any, Dict, List, Optional, Tuple
import unittest

TOOLS_DIR = Path(__file__).resolve().parent
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

import audit_raw_offsets  # type: ignore  # noqa: E402
import check_sdk_uses  # type: ignore  # noqa: E402

UNITS_H = """\
#pragma once
namespace mts::sdk {
struct FuncRva { unsigned n; constexpr unsigned rva() const { return n; } };
struct ByteOffset { unsigned n; constexpr unsigned bytes() const { return n; } };
struct VtableSlot { unsigned n; constexpr unsigned slot() const { return n; } };
}
"""

DAILY_H = """\
#pragma once
#include <mts_sdk/units.h>

namespace mts::sdk::win64_v462_9281::daily {

using GalObjValidFn = unsigned char (*)(void*);
inline constexpr ByteOffset kGalObjValidReceiver{0u};
inline constexpr VtableSlot kGalObjValidSlot{1u};

using FleetValidFn = unsigned char (*)(void*);
inline constexpr ByteOffset kFleetValidReceiver{0x18u};
inline constexpr VtableSlot kFleetValidSlot{4u};

} // namespace mts::sdk::win64_v462_9281::daily
"""

OPT_DAILY_CPP = """\
#include "mts_sdk/win64_v462_9281/daily.h"

namespace mts {

inline bool galobj_is_valid(void* sys) noexcept {
    void* sub = static_cast<char*>(sys) + mts::sdk::win64_v462_9281::daily::kGalObjValidReceiver.bytes();
    void** vt = *reinterpret_cast<void***>(sub);
    unsigned char a = reinterpret_cast<mts::sdk::win64_v462_9281::daily::GalObjValidFn>(vt[mts::sdk::win64_v462_9281::daily::kGalObjValidSlot.slot()])(sub); unsigned char b = reinterpret_cast<mts::sdk::win64_v462_9281::daily::GalObjValidFn>(vt[mts::sdk::win64_v462_9281::daily::kGalObjValidSlot.slot()])(sub);
    return (a & b) != 0u;
}

inline bool fleet_is_valid(void* fleet) noexcept {
    void* iface = static_cast<char*>(fleet) + mts::sdk::win64_v462_9281::daily::kFleetValidReceiver.bytes();
    void** vt = *reinterpret_cast<void***>(iface);
    return reinterpret_cast<mts::sdk::win64_v462_9281::daily::FleetValidFn>(
        vt[mts::sdk::win64_v462_9281::daily::kFleetValidSlot.slot()])(iface) != 0u;
}

int detour_country_sys_access(void* sys, void* fleet, char* a, char* b) {
    int ok = 0;
    ok += galobj_is_valid(sys) ? 1 : 0; ok += galobj_is_valid(sys) ? 1 : 0;
    ok += fleet_is_valid(fleet) ? 1 : 0;
    int x = *reinterpret_cast<int*>(a + 0x24);
    (void)b;
    return ok + x;
}

} // namespace mts
"""

WORKER_CPP = """\
namespace mts {
int helper_read_raw(char* a, char* b) {
    int x = *reinterpret_cast<int*>(a + 0x24);
    (void)b;
    return x;
}

void escape_sink(void* p);

int historical_unresolved(char* base_obj) {
    escape_sink(base_obj + 0x10);
    unsigned char bytes[160] = {};
    void* p = bytes + 0x88u;
    return p != nullptr ? 1 : 0;
}
} // namespace mts
"""

EXTRA_CONSUMER_BODY = """\
#include "{include_expr}"
namespace mts {{
bool extra_galobj_valid(void* sys) noexcept {{
    void* sub = static_cast<char*>(sys) + mts::sdk::win64_v462_9281::daily::kGalObjValidReceiver.bytes();
    void** vt = *reinterpret_cast<void***>(sub);
    return reinterpret_cast<mts::sdk::win64_v462_9281::daily::GalObjValidFn>(
        vt[mts::sdk::win64_v462_9281::daily::kGalObjValidSlot.slot()])(sub) != 0u;
}}
}}
"""

TARGET_MANIFEST = {
    "schema_version": 1,
    "target_id": "win64_v462_9281",
    "platform": "win64",
    "arch": "x86_64",
}

DAILY_MD = (
    "# Daily interface win64_v462_9281\n"
    "\n"
    "Binary SHA-256: 0000000000000000000000000000000000000000000000000000000000000000\n"
)


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _write_lf(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(text.replace("\r\n", "\n").encode("utf-8"))


def _write_compile_db(root: Path, files: List[Path], inc_dir: Path) -> Path:
    entries = []
    for f in sorted(files):
        entries.append(
            {
                "directory": str(root),
                "file": str(f),
                "arguments": [
                    "clang++",
                    "-target",
                    "x86_64-pc-windows-msvc",
                    "-std=c++20",
                    "-nostdinc",
                    "-I",
                    str(inc_dir),
                    "-c",
                    str(f),
                ],
            }
        )
    db = root / "compile_commands.json"
    _write_lf(db, json.dumps(entries, indent=2) + "\n")
    return db


def _compute_daily_receipt(extractor: Path, root: Path, db: Path) -> Dict[str, Any]:
    with tempfile.TemporaryDirectory() as td:
        out = Path(td) / "facts.json"
        subprocess.run(
            [
                str(extractor),
                "--compile-commands",
                str(db),
                "--repo-root",
                str(root),
                "--source",
                "mt/src/opt_daily.cpp",
                "--target-filter",
                "win64_v462_9281",
                "--sdk-interface",
                "daily",
                "--json-out",
                str(out),
            ],
            check=True,
            capture_output=True,
            cwd=str(root),
            timeout=60,
        )
        rep = json.loads(out.read_bytes().decode("utf-8"))
    facts = rep["sdk_interface_facts"]
    facts_sha = _sha256_text(_canonical_json(sorted(_canonical_json(f) for f in facts)))
    hdr_text = (root / "mt/sdk/include/mts_sdk/win64_v462_9281/daily.h").read_text(encoding="utf-8")
    md_text = (root / "mt/sdk/evidence/win64_v462_9281/daily.md").read_text(encoding="utf-8")
    t_manifest = json.loads((root / "mt/abi/win64/v462_9281/target.json").read_text(encoding="utf-8"))
    return {
        "schema": 1,
        "target_id": "win64_v462_9281",
        "module": "daily",
        "status": "reviewed",
        "target_sha256": _sha256_text(_canonical_json(t_manifest)),
        "review_sha256": _sha256_text(md_text),
        "header_sha256": _sha256_text(hdr_text),
        "facts_sha256": facts_sha,
    }


def _build_fixture_tree(extractor: Path, root: Path) -> Tuple[Path, List[Path]]:
    inc = root / "mt/sdk/include"
    _write_lf(inc / "mts_sdk/units.h", UNITS_H)
    _write_lf(inc / "mts_sdk/win64_v462_9281/daily.h", DAILY_H)
    _write_lf(root / "mt/abi/win64/v462_9281/target.json", json.dumps(TARGET_MANIFEST, indent=2) + "\n")
    _write_lf(root / "mt/sdk/evidence/win64_v462_9281/daily.md", DAILY_MD)
    opt_daily = root / "mt/src/opt_daily.cpp"
    worker = root / "mt/src/opt_worker.cpp"
    _write_lf(opt_daily, OPT_DAILY_CPP)
    _write_lf(worker, WORKER_CPP)
    files = [opt_daily, worker]
    db = _write_compile_db(root, files, inc)
    # Build initial census_baseline.json for the rebuilt-baseline negative test
    scan = audit_raw_offsets.scan_codebase(root)
    baseline = audit_raw_offsets.build_baseline_document(scan)
    _write_lf(root / "mt/abi/census_baseline.json", json.dumps(baseline, indent=2, sort_keys=True) + "\n")
    # Write matching signed evidence receipt
    receipt = _compute_daily_receipt(extractor, root, db)
    _write_lf(root / "mt/sdk/evidence/win64_v462_9281/daily.json", json.dumps(receipt, indent=2) + "\n")
    return db, files


def _read_outputs(out_dir: Path) -> Tuple[Dict[str, Any], List[Dict[str, str]], Dict[str, Any]]:
    uses_p = out_dir / "uses_delta.json"
    csv_p = out_dir / "unresolved.csv"
    exc_p = out_dir / "exceptions_delta.json"
    uses_raw = uses_p.read_bytes()
    csv_raw = csv_p.read_bytes()
    exc_raw = exc_p.read_bytes()
    for name, raw in (("uses_delta.json", uses_raw), ("unresolved.csv", csv_raw), ("exceptions_delta.json", exc_raw)):
        if raw.startswith(b"\xef\xbb\xbf") or b"\r" in raw:
            raise AssertionError(f"{name}: must be UTF-8 no BOM with LF line endings")
    uses_doc = json.loads(uses_raw.decode("utf-8"))
    exc_doc = json.loads(exc_raw.decode("utf-8"))
    with csv_p.open("r", encoding="utf-8", newline="") as fh:
        rows = list(csv.DictReader(fh))
    return uses_doc, rows, exc_doc


class SdkUsesTestSuite(unittest.TestCase):
    extractor: Path
    recorded_results: List[Dict[str, Any]] = []

    def _run_checker(
        self,
        base_root: Path,
        cand_root: Path,
        base_db: Path,
        cand_db: Path,
        *,
        abi_diff: Optional[Path] = None,
        exceptions_file: Optional[Path] = None,
    ) -> Tuple[int, Dict[str, Any], List[Dict[str, str]], Dict[str, Any], str]:
        out_dir = Path(tempfile.mkdtemp(prefix="p5b2_out_"))
        self.addCleanup(shutil.rmtree, out_dir, True)
        cmd = [
            sys.executable,
            "-B",
            str(TOOLS_DIR / "check_sdk_uses.py"),
            "--base-root",
            str(base_root),
            "--candidate-root",
            str(cand_root),
            "--base-db",
            str(base_db),
            "--candidate-db",
            str(cand_db),
            "--clang-extractor",
            str(self.extractor),
            "--out-dir",
            str(out_dir),
            "--target",
            "win64_v462_9281",
            "--module",
            "daily",
        ]
        if abi_diff is not None:
            cmd.extend(["--abi-diff", str(abi_diff)])
        if exceptions_file is not None:
            cmd.extend(["--exceptions-file", str(exceptions_file)])
        proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=120)
        uses_doc, csv_rows, exc_doc = _read_outputs(out_dir)
        # Ensure zero machine-local temp root leaks
        for label, blob in (("uses_delta.json", json.dumps(uses_doc)), ("exceptions_delta.json", json.dumps(exc_doc))):
            self.assertNotIn(str(base_root), blob, f"base_root leaked in {label}")
            self.assertNotIn(str(cand_root), blob, f"cand_root leaked in {label}")
        return proc.returncode, uses_doc, csv_rows, exc_doc, proc.stderr

    def _make_pair(self) -> Tuple[Path, Path, Path, Path]:
        td = Path(tempfile.mkdtemp(prefix="p5b2_fix_")).resolve()
        self.addCleanup(shutil.rmtree, td, True)
        base_root = td / "base"
        cand_root = td / "cand"
        base_db, _ = _build_fixture_tree(self.extractor, base_root)
        shutil.copytree(base_root, cand_root)
        cand_db = _write_compile_db(
            cand_root,
            sorted(cand_root.glob("mt/src/*.cpp")),
            cand_root / "mt/sdk/include",
        )
        return base_root, cand_root, base_db, cand_db

    def _record(self, case_id: str, expected_rc: int, actual_rc: int, detail: Dict[str, Any]) -> None:
        self.__class__.recorded_results.append(
            {
                "case_id": case_id,
                "expected_rc": expected_rc,
                "actual_rc": actual_rc,
                "passed": expected_rc == actual_rc,
                **detail,
            }
        )

    def _verify_revert_clean(self, base_root: Path, cand_root: Path, base_db: Path, orig_snapshot: Path) -> None:
        shutil.rmtree(cand_root)
        shutil.copytree(orig_snapshot, cand_root)
        cand_db = _write_compile_db(
            cand_root,
            sorted(cand_root.glob("mt/src/*.cpp")),
            cand_root / "mt/sdk/include",
        )
        rc, uses_doc, _, _, stderr = self._run_checker(base_root, cand_root, base_db, cand_db)
        self.assertEqual(rc, 0, f"revert to clean failed: rc={rc}, stderr={stderr}, diags={uses_doc.get('blocking_diagnostics')}")

    def test_review_layout_contract(self) -> None:
        target = "win64_v462_9281"
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            layouts = root / "mt/abi/win64/v462_9281/layouts"
            layouts.mkdir(parents=True)
            record = dict(cpp_name="Thing", consumers=["worker"], status="verified",
                          evidence=["disassembly"], fields=[dict(name="some_id", offset=8, access="read")])
            (layouts / "entities.json").write_text(json.dumps(dict(target_id=target, records=[record])))
            header = root / "mt/sdk/generated" / target / "layouts.g.h"
            header.parent.mkdir(parents=True)
            header.write_text("struct ThingLayout {\n"
                              "static constexpr ::mts::sdk::ByteOffset kSomeIdOffset{8u};\n"
                              "static constexpr bool kSomeIdCanRead = true;\n};\n")
            fact = dict(target_id=target, layout_target_id=target, layout_cpp_name="Thing",
                        layout_struct="ThingLayout", semantic_id="clausewitz.Thing",
                        member_name="kSomeIdOffset", field_name="someid", via="sdk_view_call",
                        module="worker", int_value=8)
            check = check_sdk_uses._layout_contract
            self.assertTrue(check(root, fact))
            for change in (dict(module="other"), dict(int_value=16), dict(layout_target_id="other"),
                           dict(field_name="other"), dict(member_name="kOtherOffset")):
                self.assertFalse(check(root, dict(fact, **change)))
            header.write_text(header.read_text().replace("true", "false"))
            self.assertFalse(check(root, fact))
            self._record("review_layout_contract", 0, 0, {})

    def test_review_requires_exact_base_evidence(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base, cand = Path(td) / "base", Path(td) / "cand"
            for root in (base, cand):
                for rel in ("mt/tools", "mt/src", "mt/abi", "mt/sdk"):
                    (root / rel).mkdir(parents=True)
                for rel in ("mt/verify_all.py", "mt/build.bat", "mt/CMakeLists.txt", "CMakeLists.txt"):
                    (root / rel).touch()
            facts = {
                "layout": [],
                "buffer": [dict(status="verified", access="read", base_expr="storage", line=3)],
                "hook": [dict(status="verified", kind="detour", target_id="win64_v462_9281",
                              rva=1234, expected_sig_len=12, passed_len=12, expected_sig_hex="ab"*12)],
            }
            doc = dict(inputs=check_sdk_uses._review_inputs(cand), facts=facts,
                       evidence=dict(buffer={"storage": "local copy"}, hook="verified in test PE",
                                     pe_sha256={"win64_v462_9281": "a"*64}))
            review = check_sdk_uses._REVIEW
            abi = dict(exit_code=0, blocking_diagnostics_count=0)
            check = check_sdk_uses._review_additions
            draft = check_sdk_uses._review_draft(cand, facts)
            (base / review).write_text(json.dumps(draft))
            shutil.copyfile(base / review, cand / review)
            self.assertFalse(check(base, cand, abi, facts))
            (cand / review).write_text(json.dumps(doc))
            self.assertFalse(check(base, cand, abi, facts))
            shutil.copyfile(cand / review, base / review)
            self.assertTrue(check(base, cand, abi, facts))
            self.assertFalse(check(base, cand, None, facts))
            for key, field, new in (("hook", "rva", 1235), ("hook", "expected_sig_hex", "bc"*12),
                                    ("buffer", "base_expr", "other"), ("buffer", "access", "escape")):
                changed = json.loads(json.dumps(facts))
                changed[key][0][field] = new
                self.assertFalse(check(base, cand, abi, changed))
            self.assertFalse(check(base, cand, abi, dict(facts, buffer=facts["buffer"] * 2)))
            (cand / "mt/src/caller.cpp").touch()
            self.assertFalse(check(base, cand, abi, facts))
            self._record("review_requires_exact_base_evidence", 0, 0, {})

    def test_pos_01_clean_and_separate_historical_unresolved(self) -> None:
        b, c, bdb, cdb = self._make_pair()
        rc, uses_doc, csv_rows, exc_doc, stderr = self._run_checker(b, c, bdb, cdb)
        self.assertEqual(rc, 0, stderr)
        self.assertEqual(uses_doc["sdk_interfaces"]["win64_v462_9281/daily"]["cand_facts_count"], 14)
        tracks = exc_doc["tracks"]
        esc = tracks["clang_address_escape_unknown"]
        amb = tracks["legacy_ambiguous_review"]
        self.assertEqual(esc["base_count"], 4)
        self.assertEqual(esc["cand_count"], 4)
        self.assertEqual(esc["historical_unchanged"], 4)
        self.assertEqual(esc["new_or_changed"], 0)
        # Note: audit_raw_offsets flags the two daily slot calls AND `bytes + 0x88u` = 3 ambiguous items
        self.assertGreaterEqual(amb["cand_count"], 1)
        self.assertEqual(amb["base_count"], amb["cand_count"])
        self.assertEqual(amb["new_or_changed"], 0)
        csv_tracks = {r["track"] for r in csv_rows}
        self.assertEqual(csv_tracks, {"clang_address_escape_unknown", "legacy_ambiguous_review"})
        self.assertTrue(all(r["delta_status"] == "historical_unchanged" and r["blocking"] == "false" for r in csv_rows))
        self.assertNotIn("merged_total", json.dumps(tracks))
        self._record(
            "pos_01_clean_and_separate_unresolved",
            0,
            rc,
            {"clang_escape": esc["cand_count"], "legacy_ambiguous": amb["cand_count"]},
        )

    def test_pos_02_unrelated_addition_and_abi_diff_ingest(self) -> None:
        b, c, bdb, cdb = self._make_pair()
        worker = c / "mt/src/opt_worker.cpp"
        worker.write_text(
            worker.read_text(encoding="utf-8") + "\nint pure_math_add(int u, int v) { return u + v; }\n",
            encoding="utf-8",
        )
        abi_stub = c.parent / "abi_diff.json"
        _write_lf(
            abi_stub,
            json.dumps({"schema_version": 1, "exit_code": 0, "summary": {"blocking_count": 0}, "targets": {"win64/v462_9281": {}}, "blocking_diagnostics": []}),
        )
        rc, uses_doc, _, _, stderr = self._run_checker(b, c, bdb, cdb, abi_diff=abi_stub)
        self.assertEqual(rc, 0, stderr)
        self.assertTrue(uses_doc["abi_diff_reference"]["ingested"])
        self.assertEqual(uses_doc["abi_diff_reference"]["targets_present"], ["win64/v462_9281"])
        self._record("pos_02_unrelated_addition_and_abi_diff", 0, rc, {"abi_diff_ingested": True})

    def test_pos_03_blank_line_reformat_line_shift_repaired(self) -> None:
        b, c, bdb, cdb = self._make_pair()
        opt = c / "mt/src/opt_daily.cpp"
        opt.write_text("\n\n\n" + opt.read_text(encoding="utf-8"), encoding="utf-8")
        rc, uses_doc, _, _, stderr = self._run_checker(b, c, bdb, cdb)
        self.assertEqual(rc, 0, stderr)
        daily_diff = uses_doc["sdk_interfaces"]["win64_v462_9281/daily"]["facts_diff"]
        self.assertGreater(len(daily_diff["line_shifts"]), 0)
        self.assertEqual(daily_diff["removed"], [])
        self.assertEqual(daily_diff["added"], [])
        self.assertGreater(uses_doc["raw_offset_accesses_diff"]["line_shifts_count"], 0)
        self._record(
            "pos_03_pure_line_shift_repaired",
            0,
            rc,
            {
                "iface_line_shifts": len(daily_diff["line_shifts"]),
                "raw_line_shifts": uses_doc["raw_offset_accesses_diff"]["line_shifts_count"],
            },
        )

    def test_neg_01_offset_change_with_rebuilt_baseline(self) -> None:
        b, c, bdb, cdb = self._make_pair()
        snap = c.parent / "orig_snap"
        shutil.copytree(c, snap)
        worker = c / "mt/src/opt_worker.cpp"
        worker.write_text(worker.read_text(encoding="utf-8").replace("a + 0x24", "a + 0x28"), encoding="utf-8")
        # Rebuild candidate census_baseline.json synchronously (old raw check would pass!)
        cand_scan = audit_raw_offsets.scan_codebase(c)
        rebuilt = audit_raw_offsets.build_baseline_document(cand_scan)
        _write_lf(c / "mt/abi/census_baseline.json", json.dumps(rebuilt, indent=2, sort_keys=True) + "\n")
        # Confirm rebuilt single-tree baseline check passes with 0 errors
        self.assertEqual(audit_raw_offsets.check_against_baseline(cand_scan, rebuilt), [])
        rc, uses_doc, _, _, _ = self._run_checker(b, c, bdb, cdb)
        self.assertEqual(rc, 1)
        cats = [d["category"] for d in uses_doc["blocking_diagnostics"]]
        self.assertIn("raw_offset_use_changed", cats)
        hit = next(d for d in uses_doc["blocking_diagnostics"] if d["category"] == "raw_offset_use_changed")
        self.assertEqual((hit["old_offset"], hit["new_offset"], hit["base_expr"]), ("0x24", "0x28", "a"))
        self._verify_revert_clean(b, c, bdb, snap)
        self._record("neg_01_a24_to_a28_rebuilt_baseline", 1, rc, {"diagnostic": hit["message"], "reverted_rc": 0})

    def test_neg_02_object_source_change_same_fingerprint(self) -> None:
        b, c, bdb, cdb = self._make_pair()
        snap = c.parent / "orig_snap"
        shutil.copytree(c, snap)
        worker = c / "mt/src/opt_worker.cpp"
        worker.write_text(worker.read_text(encoding="utf-8").replace("a + 0x24", "b + 0x24"), encoding="utf-8")
        # Verify old regex-based raw check passes silently!
        cand_scan = audit_raw_offsets.scan_codebase(c)
        base_doc = json.loads((c / "mt/abi/census_baseline.json").read_text(encoding="utf-8"))
        self.assertEqual(audit_raw_offsets.check_against_baseline(cand_scan, base_doc), [])
        rc, uses_doc, _, _, _ = self._run_checker(b, c, bdb, cdb)
        self.assertEqual(rc, 1)
        cats = [d["category"] for d in uses_doc["blocking_diagnostics"]]
        self.assertIn("object_source_changed", cats)
        hit = next(d for d in uses_doc["blocking_diagnostics"] if d["category"] == "object_source_changed")
        self.assertEqual((hit["old_base_expr"], hit["new_base_expr"], hit["offset"]), ("a", "b", "0x24"))
        self._verify_revert_clean(b, c, bdb, snap)
        self._record("neg_02_a24_to_b24_object_source", 1, rc, {"diagnostic": hit["message"], "reverted_rc": 0})

    def test_neg_03_extra_consumer_three_include_styles(self) -> None:
        cases = [
            ("neg_03a_extra_consumer_canonical", "mts_sdk/win64_v462_9281/daily.h", "canonical", None),
            ("neg_03b_extra_consumer_relative", "../sdk/include/mts_sdk/win64_v462_9281/daily.h", "relative", None),
            ("neg_03c_extra_consumer_forwarding", "fwd_daily.h", "forwarding", '#include "mts_sdk/win64_v462_9281/daily.h"\n'),
        ]
        for case_id, inc_expr, exp_style, fwd_content in cases:
            with self.subTest(case_id=case_id):
                b, c, bdb, _ = self._make_pair()
                snap = c.parent / "orig_snap"
                shutil.copytree(c, snap)
                if fwd_content is not None:
                    _write_lf(c / "mt/src/fwd_daily.h", fwd_content)
                extra = c / "mt/src/extra.cpp"
                _write_lf(extra, EXTRA_CONSUMER_BODY.format(include_expr=inc_expr))
                cdb = _write_compile_db(c, sorted(c.glob("mt/src/*.cpp")), c / "mt/sdk/include")
                rc, uses_doc, _, _, _ = self._run_checker(b, c, bdb, cdb)
                self.assertEqual(rc, 1)
                unreg = uses_doc["dependency_discovery"]["unregistered_consumers"]
                self.assertTrue(unreg, f"expected unregistered consumer for {case_id}")
                hit = unreg[0]
                self.assertEqual(hit["tu"], "mt/src/extra.cpp")
                self.assertEqual(hit["canonical_header"], "mt/sdk/include/mts_sdk/win64_v462_9281/daily.h")
                self.assertEqual(hit["include_style"], exp_style)
                self.assertEqual(hit["include_chain"][-1], "mt/sdk/include/mts_sdk/win64_v462_9281/daily.h")
                # Confirm legacy check_consumers misses relative & forwarding!
                legacy_files = {x["file"] for x in uses_doc["dependency_discovery"]["legacy_check_consumers_spellings"]}
                if exp_style == "canonical":
                    self.assertIn("mt/src/extra.cpp", legacy_files)
                else:
                    self.assertNotIn("mt/src/extra.cpp", legacy_files)
                self._verify_revert_clean(b, c, bdb, snap)
                self._record(
                    case_id,
                    1,
                    rc,
                    {
                        "tu": hit["tu"],
                        "include_style": hit["include_style"],
                        "include_chain": hit["include_chain"],
                        "legacy_spotted": "mt/src/extra.cpp" in legacy_files,
                        "reverted_rc": 0,
                    },
                )

    def test_neg_04_same_type_wrong_binding(self) -> None:
        b, c, bdb, cdb = self._make_pair()
        snap = c.parent / "orig_snap"
        shutil.copytree(c, snap)
        opt = c / "mt/src/opt_daily.cpp"
        text = opt.read_text(encoding="utf-8")
        # Swap kGalObjValidSlot <-> kFleetValidSlot (same prototype signature!)
        text = (
            text.replace("kGalObjValidSlot", "__TMP_SLOT__")
            .replace("kFleetValidSlot", "kGalObjValidSlot")
            .replace("__TMP_SLOT__", "kFleetValidSlot")
        )
        opt.write_text(text, encoding="utf-8")
        rc, uses_doc, _, _, _ = self._run_checker(b, c, bdb, cdb)
        self.assertEqual(rc, 1)
        cats = [d["category"] for d in uses_doc["blocking_diagnostics"]]
        self.assertIn("interface_binding_or_slot_changed", cats)
        self._verify_revert_clean(b, c, bdb, snap)
        self._record("neg_04_same_type_wrong_binding", 1, rc, {"categories": sorted(set(cats)), "reverted_rc": 0})

    def test_neg_05_dropped_call_same_line(self) -> None:
        b, c, bdb, cdb = self._make_pair()
        snap = c.parent / "orig_snap"
        shutil.copytree(c, snap)
        opt = c / "mt/src/opt_daily.cpp"
        text = opt.read_text(encoding="utf-8")
        old_line = (
            "    unsigned char a = reinterpret_cast<mts::sdk::win64_v462_9281::daily::GalObjValidFn>"
            "(vt[mts::sdk::win64_v462_9281::daily::kGalObjValidSlot.slot()])(sub); "
            "unsigned char b = reinterpret_cast<mts::sdk::win64_v462_9281::daily::GalObjValidFn>"
            "(vt[mts::sdk::win64_v462_9281::daily::kGalObjValidSlot.slot()])(sub);"
        )
        new_line = (
            "    unsigned char a = reinterpret_cast<mts::sdk::win64_v462_9281::daily::GalObjValidFn>"
            "(vt[mts::sdk::win64_v462_9281::daily::kGalObjValidSlot.slot()])(sub); "
            "unsigned char b = a;"
        )
        self.assertIn(old_line, text)
        opt.write_text(text.replace(old_line, new_line, 1), encoding="utf-8")
        rc, uses_doc, _, _, _ = self._run_checker(b, c, bdb, cdb)
        self.assertEqual(rc, 1)
        cats = [d["category"] for d in uses_doc["blocking_diagnostics"]]
        self.assertIn("call_multiplicity_changed", cats)
        self._verify_revert_clean(b, c, bdb, snap)
        self._record("neg_05_dropped_call_same_line", 1, rc, {"categories": sorted(set(cats)), "reverted_rc": 0})

    def test_neg_06_prototype_and_receipt_modified_together(self) -> None:
        b, c, bdb, cdb = self._make_pair()
        snap = c.parent / "orig_snap"
        shutil.copytree(c, snap)
        hdr = c / "mt/sdk/include/mts_sdk/win64_v462_9281/daily.h"
        hdr.write_text(hdr.read_text(encoding="utf-8").replace("kFleetValidSlot{4u}", "kFleetValidSlot{5u}"), encoding="utf-8")
        # Re-sign candidate receipt so a single-tree verifier would accept it!
        new_receipt = _compute_daily_receipt(self.extractor, c, cdb)
        _write_lf(c / "mt/sdk/evidence/win64_v462_9281/daily.json", json.dumps(new_receipt, indent=2) + "\n")
        rc, uses_doc, _, _, _ = self._run_checker(b, c, bdb, cdb)
        self.assertEqual(rc, 1)
        cats = [d["category"] for d in uses_doc["blocking_diagnostics"]]
        self.assertIn("interface_contract_and_receipt_changed", cats)
        self._verify_revert_clean(b, c, bdb, snap)
        self._record("neg_06_prototype_and_receipt_resigned", 1, rc, {"categories": sorted(set(cats)), "reverted_rc": 0})

    def test_neg_07_unregistered_local_vcall_added(self) -> None:
        b, c, bdb, cdb = self._make_pair()
        snap = c.parent / "orig_snap"
        shutil.copytree(c, snap)
        worker = c / "mt/src/opt_worker.cpp"
        worker.write_text(
            worker.read_text(encoding="utf-8")
            + "\nint extra_vcall(void* obj) {\n"
            + "    void** vt = *reinterpret_cast<void***>(obj);\n"
            + "    using LocalFn = int (*)(void*);\n"
            + "    return reinterpret_cast<LocalFn>(vt[2])(obj);\n"
            + "}\n",
            encoding="utf-8",
        )
        rc, uses_doc, _, _, _ = self._run_checker(b, c, bdb, cdb)
        self.assertEqual(rc, 1)
        cats = [d["category"] for d in uses_doc["blocking_diagnostics"]]
        self.assertIn("unregistered_local_vcall_added", cats)
        self._verify_revert_clean(b, c, bdb, snap)
        self._record("neg_07_unregistered_local_vcall_added", 1, rc, {"categories": sorted(set(cats)), "reverted_rc": 0})

    def test_neg_08_unregistered_tls_write_added(self) -> None:
        b, c, bdb, cdb = self._make_pair()
        snap = c.parent / "orig_snap"
        shutil.copytree(c, snap)
        worker = c / "mt/src/opt_worker.cpp"
        worker.write_text(
            worker.read_text(encoding="utf-8")
            + "\nextern \"C\" int TlsSetValue(unsigned long idx, void* val);\n"
            + "void extra_tls_write(unsigned long idx, void* val) { TlsSetValue(idx, val); }\n",
            encoding="utf-8",
        )
        rc, uses_doc, _, _, _ = self._run_checker(b, c, bdb, cdb)
        self.assertEqual(rc, 1)
        cats = [d["category"] for d in uses_doc["blocking_diagnostics"]]
        self.assertIn("unregistered_tls_write_added", cats)
        self._verify_revert_clean(b, c, bdb, snap)
        self._record("neg_08_unregistered_tls_write_added", 1, rc, {"categories": sorted(set(cats)), "reverted_rc": 0})

    def test_neg_09_deleted_production_tu(self) -> None:
        b, c, bdb, _ = self._make_pair()
        snap = c.parent / "orig_snap"
        shutil.copytree(c, snap)
        (c / "mt/src/opt_worker.cpp").unlink()
        cdb = _write_compile_db(c, sorted(c.glob("mt/src/*.cpp")), c / "mt/sdk/include")
        rc, uses_doc, _, _, _ = self._run_checker(b, c, bdb, cdb)
        self.assertEqual(rc, 1)
        cats = [d["category"] for d in uses_doc["blocking_diagnostics"]]
        self.assertIn("production_tu_deleted", cats)
        self.assertIn("mt/src/opt_worker.cpp", uses_doc["tu_completeness"]["deleted_tus"])
        self._verify_revert_clean(b, c, bdb, snap)
        self._record("neg_09_deleted_production_tu", 1, rc, {"deleted_tus": uses_doc["tu_completeness"]["deleted_tus"], "reverted_rc": 0})

    def test_neg_10_new_unresolved_separate_tracks(self) -> None:
        b, c, bdb, cdb = self._make_pair()
        snap = c.parent / "orig_snap"
        shutil.copytree(c, snap)
        worker = c / "mt/src/opt_worker.cpp"
        worker.write_text(
            worker.read_text(encoding="utf-8")
            + "\nvoid new_unresolved_fn(char* q, unsigned long long dyn_off) {\n"
            + "    escape_sink(q + 0x30);\n"
            + "    unsigned long long z = dyn_off + 0x90u;\n"
            + "    (void)z;\n"
            + "}\n",
            encoding="utf-8",
        )
        rc, uses_doc, csv_rows, exc_doc, _ = self._run_checker(b, c, bdb, cdb)
        self.assertEqual(rc, 1)
        esc = exc_doc["tracks"]["clang_address_escape_unknown"]
        amb = exc_doc["tracks"]["legacy_ambiguous_review"]
        self.assertEqual(esc["new_or_changed"], 1)
        self.assertEqual(amb["new_or_changed"], 1)
        self.assertEqual(esc["cand_count"], esc["base_count"] + 1)
        self.assertEqual(amb["cand_count"], amb["base_count"] + 1)
        new_rows = [r for r in csv_rows if r["delta_status"] == "new_or_changed"]
        self.assertEqual({r["track"] for r in new_rows}, {"clang_address_escape_unknown", "legacy_ambiguous_review"})
        self.assertTrue(all(r["blocking"] == "true" for r in new_rows))
        self._verify_revert_clean(b, c, bdb, snap)
        self._record(
            "neg_10_new_unresolved_separate_tracks",
            1,
            rc,
            {"esc_new": esc["new_or_changed"], "amb_new": amb["new_or_changed"], "reverted_rc": 0},
        )

    def test_neg_11_invalid_input_missing_db(self) -> None:
        b, c, bdb, _ = self._make_pair()
        missing_db = c / "does_not_exist.json"
        rc, uses_doc, _, exc_doc, _ = self._run_checker(b, c, bdb, missing_db)
        self.assertEqual(rc, 2)
        self.assertEqual(uses_doc["status"], "input_or_tool_error")
        self.assertEqual(exc_doc["status"], "input_or_tool_error")
        self._record("neg_11_missing_compile_db", 2, rc, {"status": uses_doc["status"]})

    def test_neg_12_macro_header_and_value_use_consumers(self) -> None:
        hdr = "mts_sdk/win64_v462_9281/daily.h"
        cases = [
            ("neg_12a_value_direct", "value", "direct"),
            ("neg_12b_value_macro_local", "value", "local"),
            ("neg_12c_value_macro_header", "value", "header"),
            ("neg_12d_call_macro_header", "call", "header"),
        ]
        for case_id, usage_kind, inc_mode in cases:
            with self.subTest(case_id=case_id):
                b, c, bdb, cdb = self._make_pair()
                snap = c.parent / "orig_snap"
                shutil.copytree(c, snap)
                worker = c / "mt/src/opt_worker.cpp"
                old = worker.read_text(encoding="utf-8")
                if usage_kind == "value":
                    body = (
                        f'#include "{hdr}"\n'
                        "unsigned receiver_bytes() { "
                        "return mts::sdk::win64_v462_9281::daily::kFleetValidReceiver.bytes(); }\n"
                    )
                else:
                    body = EXTRA_CONSUMER_BODY.format(include_expr=hdr)
                if inc_mode != "direct":
                    define = f"#define MY_DAILY <{hdr}>\n"
                    if inc_mode == "header":
                        _write_lf(c / "mt/src/headers.h", define)
                        pre = '#include "headers.h"\n'
                    else:
                        pre = define
                    body = pre + body.replace(f'#include "{hdr}"', "#include MY_DAILY")
                _write_lf(worker, old + "\n" + body)
                rc, uses_doc, _, _, _ = self._run_checker(b, c, bdb, cdb)
                self.assertEqual(rc, 1, f"{case_id} should block")
                unreg = uses_doc["dependency_discovery"]["unregistered_consumers"]
                self.assertGreaterEqual(len(unreg), 1, f"{case_id} missing unregistered_consumers")
                hit = unreg[0]
                self.assertEqual(hit["tu"], "mt/src/opt_worker.cpp")
                self.assertEqual(hit["canonical_header"], f"mt/sdk/include/{hdr}")
                if inc_mode != "direct":
                    self.assertEqual(hit["include_style"], "macro")
                if usage_kind == "value":
                    self.assertGreaterEqual(hit["clang_interface_facts_count"], 1)
                self._verify_revert_clean(b, c, bdb, snap)
                self._record(
                    case_id,
                    1,
                    rc,
                    {
                        "include_style": hit["include_style"],
                        "n_extra": len(unreg),
                        "clang_facts": hit["clang_interface_facts_count"],
                        "reverted_rc": 0,
                    },
                )

    def test_pos_04_inactive_if0_sdk_include_and_tls_write(self) -> None:
        hdr = "mts_sdk/win64_v462_9281/daily.h"
        b, c, bdb, cdb = self._make_pair()
        worker = c / "mt/src/opt_worker.cpp"
        old = worker.read_text(encoding="utf-8")
        dead_block = (
            "\n#if 0\n"
            f"#include <{hdr}>\n"
            'extern "C" int TlsSetValue(unsigned long, void*);\n'
            "inline void dead_tls_write(void* v) { TlsSetValue(1, v); }\n"
            "#endif\n"
        )
        _write_lf(worker, old + dead_block)
        rc, uses_doc, _, _, stderr = self._run_checker(b, c, bdb, cdb)
        self.assertEqual(rc, 0, f"inactive #if 0 should pass: stderr={stderr}, diags={uses_doc.get('blocking_diagnostics')}")
        self.assertEqual(len(uses_doc["dependency_discovery"]["unregistered_consumers"]), 0)
        self.assertEqual(uses_doc["blocking_count"], 0)
        self._record("pos_04_inactive_if0_include_and_tls", 0, rc, {"n_extra": 0, "blocking_count": 0})

    def test_neg_13_non_h_included_tls_write_dependency_driven(self) -> None:
        helpers = [
            ("neg_13a_tls_write_inl", "helper.inl"),
            ("neg_13b_tls_write_ipp", "helper.ipp"),
            ("neg_13c_tls_write_extensionless", "helper_tls"),
        ]
        for case_id, helper_name in helpers:
            with self.subTest(case_id=case_id):
                b, c, bdb, cdb = self._make_pair()
                snap = c.parent / "orig_snap"
                shutil.copytree(c, snap)
                helper = c / "mt/src" / helper_name
                _write_lf(
                    helper,
                    'extern "C" int TlsSetValue(unsigned long, void*);\n'
                    "inline void save_value(unsigned long k, void* v) { TlsSetValue(k, v); }\n",
                )
                worker = c / "mt/src/opt_worker.cpp"
                old = worker.read_text(encoding="utf-8")
                _write_lf(
                    worker,
                    old + f'\n#include "{helper_name}"\nvoid use_value(void* v) {{ save_value(1, v); }}\n',
                )
                rc, uses_doc, _, _, _ = self._run_checker(b, c, bdb, cdb)
                self.assertEqual(rc, 1, f"{case_id} should block")
                cats = [d["category"] for d in uses_doc["blocking_diagnostics"]]
                self.assertIn("unregistered_tls_write_added", cats)
                self._verify_revert_clean(b, c, bdb, snap)
                self._record(case_id, 1, rc, {"helper": helper_name, "reverted_rc": 0})

    def test_neg_14_exception_scoping_budget_and_evidence(self) -> None:
        def _sample(symbol: str, occ: int = 1) -> str:
            stmts = "".join(f"    unsigned long long z{i} = dyn_off + 0x90u;\n    acc += z{i};\n" for i in range(occ))
            return f"\nunsigned long long {symbol}(unsigned long long dyn_off) {{\n    unsigned long long acc = 0;\n{stmts}    return acc;\n}}\n"

        b, c, bdb, cdb = self._make_pair()
        snap = c.parent / "orig_snap"
        shutil.copytree(c, snap)
        worker = c / "mt/src/opt_worker.cpp"
        original = worker.read_text(encoding="utf-8")
        proof = c / "scope.md"
        exc_file = c.parent / "exc.json"

        def _make_exc(row: Dict[str, str], evidence_text: str) -> Dict[str, Any]:
            return {
                "track": row["track"],
                "target": row["target_id"],
                "file": row["file"],
                "symbol": row["function"],
                "count": 1,
                "object_and_operation": row["expr"],
                "reason": "Integer increment only",
                "risk": "May need review if a pointer is used",
                "owner": "fixture",
                "review_trigger": "Symbol or evidence changes",
                "expiry_handling": "Block",
                "existing_review_ref": "scope.md",
                "evidence_and_digest": evidence_text,
            }

        # 1. no_exception -> rc=1
        _write_lf(worker, original + _sample("price_a"))
        rc, _, rows, _, _ = self._run_checker(b, c, bdb, cdb)
        self.assertEqual(rc, 1)
        new_rows = [r for r in rows if r["delta_status"] != "historical_unchanged"]
        self.assertEqual(len(new_rows), 1)
        base_row = new_rows[0]
        self._record("neg_14a_exc_no_exception", 1, rc, {"blocking_rows": len(new_rows)})

        # 2. matched valid exception -> rc=0
        _write_lf(proof, "Only price_a at this location. Re-review changes to caller or expression.\n")
        good_sha = hashlib.sha256(proof.read_bytes()).hexdigest()
        good_exc = _make_exc(base_row, f"scope.md sha256={good_sha}")
        _write_lf(exc_file, json.dumps([good_exc], indent=2) + "\n")
        rc, uses_doc, rows, exc_doc, stderr = self._run_checker(b, c, bdb, cdb, exceptions_file=exc_file)
        self.assertEqual(rc, 0, f"matched exception should pass: {stderr}, {uses_doc.get('blocking_diagnostics')}")
        self.assertEqual(exc_doc["exception_verification"]["verified_count"], 1)
        self.assertEqual(exc_doc["exception_verification"]["rejected_count"], 0)
        self._record("pos_05_exc_matched_valid", 0, rc, {"verified": 1})

        # 3. different_function (price_b with price_a exception) -> rc=1
        _write_lf(worker, original + _sample("price_b"))
        rc, _, rows, _, _ = self._run_checker(b, c, bdb, cdb, exceptions_file=exc_file)
        self.assertEqual(rc, 1)
        pb_rows = [r for r in rows if r["delta_status"] != "historical_unchanged"]
        self.assertEqual([(r["function"], r["blocking"]) for r in pb_rows], [("price_b", "true")])
        self._record("neg_14b_exc_different_function", 1, rc, {"rows": [(r["function"], r["blocking"]) for r in pb_rows]})

        # 4. two_functions (price_a + price_b with count=1 exception) -> rc=1
        _write_lf(worker, original + _sample("price_a") + _sample("price_b"))
        rc, _, rows, _, _ = self._run_checker(b, c, bdb, cdb, exceptions_file=exc_file)
        self.assertEqual(rc, 1)
        two_rows = [(r["function"], r["blocking"]) for r in rows if r["delta_status"] != "historical_unchanged"]
        self.assertIn(("price_a", "false"), two_rows)
        self.assertIn(("price_b", "true"), two_rows)
        self._record("neg_14c_exc_two_functions", 1, rc, {"rows": two_rows})

        # 5. same_function_over_budget (2 occurrences in price_a with count=1 exception) -> rc=1
        _write_lf(worker, original + _sample("price_a", occ=2))
        rc, uses_doc, rows, _, _ = self._run_checker(b, c, bdb, cdb, exceptions_file=exc_file)
        self.assertEqual(rc, 1)
        dup_rows = [r["blocking"] for r in rows if r["delta_status"] != "historical_unchanged"]
        self.assertEqual(sorted(dup_rows), ["false", "true"])
        self.assertTrue(any(d.get("exception_budget_exhausted") for d in uses_doc["blocking_diagnostics"]))
        self._record("neg_14d_exc_same_function_over_budget", 1, rc, {"blocking_flags": sorted(dup_rows)})

        # 6. changed_evidence (scope.md modified after digest recorded) -> rc=1
        _write_lf(worker, original + _sample("price_a"))
        _write_lf(proof, "Review withdrawn.\n")
        rc, uses_doc, rows, exc_doc, _ = self._run_checker(b, c, bdb, cdb, exceptions_file=exc_file)
        self.assertEqual(rc, 1)
        cats = [d["category"] for d in uses_doc["blocking_diagnostics"]]
        self.assertIn("exception_evidence_digest_mismatch", cats)
        self.assertEqual(exc_doc["exception_verification"]["rejected_count"], 1)
        pa_rows = [(r["function"], r["blocking"]) for r in rows if r["delta_status"] != "historical_unchanged"]
        self.assertEqual(pa_rows, [("price_a", "true")])
        self._record("neg_14e_exc_changed_evidence", 1, rc, {"categories": sorted(set(cats))})

        # 7. missing_evidence_file -> rc=1
        proof.unlink()
        rc, uses_doc, rows, _, _ = self._run_checker(b, c, bdb, cdb, exceptions_file=exc_file)
        self.assertEqual(rc, 1)
        self.assertIn("exception_evidence_missing", [d["category"] for d in uses_doc["blocking_diagnostics"]])
        self._record("neg_14f_exc_missing_evidence", 1, rc, {"category": "exception_evidence_missing"})

        # 8. unverifiable_evidence_format -> rc=1
        bad_exc = _make_exc(base_row, "manual-note-without-sha256")
        _write_lf(exc_file, json.dumps([bad_exc], indent=2) + "\n")
        rc, uses_doc, rows, _, _ = self._run_checker(b, c, bdb, cdb, exceptions_file=exc_file)
        self.assertEqual(rc, 1)
        self.assertIn("exception_evidence_unverifiable", [d["category"] for d in uses_doc["blocking_diagnostics"]])
        pa_rows = [(r["function"], r["blocking"]) for r in rows if r["delta_status"] != "historical_unchanged"]
        self.assertEqual(pa_rows, [("price_a", "true")])
        self._record("neg_14g_exc_unverifiable_evidence", 1, rc, {"category": "exception_evidence_unverifiable"})

        # 9. restored -> rc=0
        self._verify_revert_clean(b, c, bdb, snap)
        self._record("pos_06_exc_restored", 0, 0, {"reverted_rc": 0})

    def test_neg_15_msvc_predefined_mt_and_macro_aliased_tls(self) -> None:
        """
        Verify real-preprocessor parity & fallback parity for:
        - MSVC `/MT` predefined macro `_MT` (`#if defined(_MT)` active vs `#if !defined(_MT)` inactive)
        - Object-like macro alias for TLS write (`#define DO_STORE TlsSetValue` in `env.inc` -> `store.inl`)
        - Active vs inactive `#if !defined(_MT)` SDK daily header macro includes
        Force fallback with an absent compiler, then exercise each available real driver.
        """
        modes = ["fallback_mt"]
        if shutil.which("clang++"):
            modes.append("real_clang_mt")
        if shutil.which("cl.exe"):
            modes.append("real_cl_mt")

        hdr = "mts_sdk/win64_v462_9281/daily.h"
        for mode_tag in modes:
            fallback = mode_tag == "fallback_mt"
            expected_pp = {"unavailable" if fallback else "ok": 2}
            with self.subTest(mode=mode_tag):
                b, c, bdb, cdb = self._make_pair()
                if mode_tag == "real_cl_mt":
                    for root_p, db_p in ((b, bdb), (c, cdb)):
                        entries = json.loads(db_p.read_bytes())
                        for e in entries:
                            e["arguments"] = [
                                "cl.exe", "/nologo", "/X", "/MT", "/EHsc", "/std:c++20",
                                "/I" + str(root_p / "mt/sdk/include"), "/c", e["file"],
                            ]
                        _write_lf(db_p, json.dumps(entries, indent=2) + "\n")
                else:
                    for db_p in (bdb, cdb):
                        entries = json.loads(db_p.read_bytes())
                        for e in entries:
                            args = e["arguments"]
                            if fallback:
                                args[0] = str(b.parent / "absent" / "clang++")
                            args.insert(-2, "-MT" if fallback else "-D_MT=1")
                        _write_lf(db_p, json.dumps(entries, indent=2) + "\n")

                # Pre-seed TlsSetValue declaration in BOTH base and candidate (matches Astra/Codex control)
                decl = '\nextern "C" int TlsSetValue(unsigned long, void*);\n'
                for root_p in (b, c):
                    w = root_p / "mt/src/opt_worker.cpp"
                    _write_lf(w, w.read_text(encoding="utf-8") + decl)

                snap = c.parent / f"orig_snap_{mode_tag}"
                shutil.copytree(c, snap)
                worker = c / "mt/src/opt_worker.cpp"
                common = worker.read_text(encoding="utf-8")

                env_inc = c / "mt/src/env.inc"
                _write_lf(env_inc, f"#define FETCH_DAILY <{hdr}>\n#define DO_STORE TlsSetValue\n")

                call_code = "unsigned receiver_bytes(){return mts::sdk::win64_v462_9281::daily::kFleetValidReceiver.bytes();}\n"
                daily_src = '#include "env.inc"\n#include FETCH_DAILY\n' + call_code

                # 1. nested_daily & active_daily -> rc=1, n_extra=1
                for sub_name, snippet in (
                    ("nested_daily", daily_src),
                    ("active_daily", "#if defined(_MT)\n" + daily_src + "#endif\n"),
                ):
                    _write_lf(worker, common + snippet)
                    rc, uses_doc, _, _, _ = self._run_checker(b, c, bdb, cdb)
                    self.assertEqual(rc, 1, f"{mode_tag}/{sub_name} should block")
                    self.assertGreaterEqual(len(uses_doc["dependency_discovery"]["unregistered_consumers"]), 1)
                    self.assertEqual(uses_doc["dependency_discovery"]["real_pp_status_counts"], expected_pp)

                # 2. inactive_daily (#if !defined(_MT)) -> rc=0, n_extra=0
                _write_lf(worker, common + "#if !defined(_MT)\n" + daily_src + "#endif\n")
                rc, uses_doc, _, _, _ = self._run_checker(b, c, bdb, cdb)
                self.assertEqual(rc, 0, f"{mode_tag}/inactive_daily should pass: {uses_doc.get('blocking_diagnostics')}")
                self.assertEqual(len(uses_doc["dependency_discovery"]["unregistered_consumers"]), 0)
                self.assertEqual(uses_doc["dependency_discovery"]["real_pp_status_counts"], expected_pp)

                # 3. TLS in store.inl: direct, if_mt, aliased -> rc=1; if_not_mt -> rc=0
                tls_call = "    TlsSetValue(7, p);\n"
                for sub_name, body_txt, exp_rc in (
                    ("direct", tls_call, 1),
                    ("if_mt", "#if defined(_MT)\n" + tls_call + "#endif\n", 1),
                    ("if_not_mt", "#if !defined(_MT)\n" + tls_call + "#endif\n", 0),
                    ("aliased", '#include "env.inc"\n' + tls_call.replace("TlsSetValue", "DO_STORE"), 1),
                ):
                    _write_lf(c / "mt/src/store.inl", "inline void save(void* p){\n" + body_txt + "}\n")
                    _write_lf(worker, common + '#include "store.inl"\nvoid exercise(void* p){save(p);}\n')
                    rc, uses_doc, _, _, _ = self._run_checker(b, c, bdb, cdb)
                    self.assertEqual(rc, exp_rc, f"{mode_tag}/{sub_name} expected {exp_rc}, got {rc}: {uses_doc.get('blocking_diagnostics')}")
                    cats = [d["category"] for d in uses_doc["blocking_diagnostics"]]
                    if exp_rc == 1:
                        self.assertIn("unregistered_tls_write_added", cats, f"{mode_tag}/{sub_name} missing TLS diag")
                    else:
                        self.assertEqual(cats, [])
                    self.assertEqual(uses_doc["dependency_discovery"]["real_pp_status_counts"], expected_pp)

                # 4. Revert clean
                self._verify_revert_clean(b, c, bdb, snap)
                self._record(f"neg_15_mt_and_aliased_tls_{mode_tag}", 0, 0, {"mode": mode_tag, "reverted_rc": 0})

    def test_neg_16_qualified_scope_and_duplicate_exception(self) -> None:
        """
        Verify strict qualified namespace scope binding (`shop::apply` vs `foreign::apply`),
        rejection of ambiguous unqualified short names (`apply`) on scoped functions, and
        rejection of duplicate exception entries (`[exc, exc]`) so budgets cannot be stacked.
        """
        b, c, bdb, cdb = self._make_pair()
        snap = c.parent / "orig_snap"
        shutil.copytree(c, snap)
        worker = c / "mt/src/opt_worker.cpp"
        common = worker.read_text(encoding="utf-8")
        proof = c / "scope.md"
        _write_lf(proof, "Approved delta only in shop::apply\n")
        proof_sha = hashlib.sha256(proof.read_bytes()).hexdigest()
        exc_file = c.parent / "exc_scoped.json"

        price_shop = (
            "\nnamespace shop {\n"
            "unsigned long long apply(unsigned long long dyn_off) {\n"
            "    unsigned long long z = dyn_off + 0x90u;\n"
            "    return z;\n"
            "}\n"
            "}\n"
        )
        price_foreign = price_shop.replace("namespace shop", "namespace foreign")
        same_shop_two = (
            "\nnamespace shop {\n"
            "unsigned long long apply(unsigned long long dyn_off) {\n"
            "    unsigned long long z = dyn_off + 0x90u;\n"
            "    unsigned long long y = dyn_off + 0x90u;\n"
            "    return y + z;\n"
            "}\n"
            "}\n"
        )

        def _make_scoped_exc(sym: str, **overrides: Any) -> Dict[str, Any]:
            rec: Dict[str, Any] = {
                "target": "win64_v462_9281",
                "track": "legacy_ambiguous_review",
                "file": "mt/src/opt_worker.cpp",
                "symbol": sym,
                "count": 1,
                "object_and_operation": "dyn_off + 0x90u",
                "reason": "integer only",
                "risk": "address change",
                "owner": "fixture",
                "review_trigger": "scope change",
                "expiry_handling": "stop",
                "existing_review_ref": "scope.md",
                "evidence_and_digest": f"scope.md sha256={proof_sha}",
            }
            rec.update(overrides)
            return rec

        exc_qual = _make_scoped_exc("shop::apply")
        exc_short = _make_scoped_exc("apply")

        # 1. Qualified positive `shop::apply` -> rc=0
        _write_lf(worker, common + price_shop)
        _write_lf(exc_file, json.dumps([exc_qual], indent=2) + "\n")
        rc, uses_doc, rows, _, stderr = self._run_checker(b, c, bdb, cdb, exceptions_file=exc_file)
        self.assertEqual(rc, 0, f"qualified shop::apply should pass: {stderr}, {uses_doc.get('blocking_diagnostics')}")
        new_rows = [(r["function"], r["blocking"]) for r in rows if r["delta_status"] != "historical_unchanged"]
        self.assertEqual(new_rows, [("shop::apply", "false")])
        self._record("pos_07_exc_qualified_shop_apply", 0, rc, {"rows": new_rows})

        # 2. Unqualified short name `apply` on scoped `shop::apply` -> rc=1 (`exception_ambiguous_unqualified_symbol`)
        _write_lf(exc_file, json.dumps([exc_short], indent=2) + "\n")
        rc, uses_doc, rows, _, _ = self._run_checker(b, c, bdb, cdb, exceptions_file=exc_file)
        self.assertEqual(rc, 1)
        cats = [d["category"] for d in uses_doc["blocking_diagnostics"]]
        self.assertIn("exception_ambiguous_unqualified_symbol", cats)
        new_rows = [(r["function"], r["blocking"]) for r in rows if r["delta_status"] != "historical_unchanged"]
        self.assertEqual(new_rows, [("shop::apply", "true")])
        self._record("neg_16a_exc_unqualified_short_name_rejected", 1, rc, {"categories": sorted(set(cats))})

        # 3. Changed namespace `foreign::apply` with `shop::apply` exception -> rc=1
        _write_lf(worker, common + price_foreign)
        _write_lf(exc_file, json.dumps([exc_qual], indent=2) + "\n")
        rc, _, rows, _, _ = self._run_checker(b, c, bdb, cdb, exceptions_file=exc_file)
        self.assertEqual(rc, 1)
        new_rows = [(r["function"], r["blocking"]) for r in rows if r["delta_status"] != "historical_unchanged"]
        self.assertEqual(new_rows, [("foreign::apply", "true")])
        self._record("neg_16b_exc_changed_namespace_blocked", 1, rc, {"rows": new_rows})

        # 4. Over-budget (2 hits in `shop::apply`, count=1) -> rc=1 (1st covered, 2nd blocked)
        _write_lf(worker, common + same_shop_two)
        _write_lf(exc_file, json.dumps([exc_qual], indent=2) + "\n")
        rc, _, rows, _, _ = self._run_checker(b, c, bdb, cdb, exceptions_file=exc_file)
        self.assertEqual(rc, 1)
        flags = sorted(r["blocking"] for r in rows if r["delta_status"] != "historical_unchanged")
        self.assertEqual(flags, ["false", "true"])
        self._record("neg_16c_exc_qualified_over_budget", 1, rc, {"blocking_flags": flags})

        # 5. Duplicate entry `[exc_qual, exc_qual]` -> rc=1 (`exception_duplicate_entry` + 2nd hit still blocked!)
        _write_lf(exc_file, json.dumps([exc_qual, exc_qual], indent=2) + "\n")
        rc, uses_doc, rows, _, _ = self._run_checker(b, c, bdb, cdb, exceptions_file=exc_file)
        self.assertEqual(rc, 1)
        cats = [d["category"] for d in uses_doc["blocking_diagnostics"]]
        self.assertIn("exception_duplicate_entry", cats)
        flags = sorted(r["blocking"] for r in rows if r["delta_status"] != "historical_unchanged")
        self.assertEqual(flags, ["false", "true"])
        self._record("neg_16d_exc_duplicate_entry_no_stack", 1, rc, {"categories": sorted(set(cats)), "blocking_flags": flags})

        # 6. Wrong track, wrong expression, wrong digest -> all rc=1
        _write_lf(worker, common + price_shop)
        _write_lf(exc_file, json.dumps([_make_scoped_exc("shop::apply", track="clang_address_escape_unknown")], indent=2) + "\n")
        rc_t, _, _, _, _ = self._run_checker(b, c, bdb, cdb, exceptions_file=exc_file)
        self.assertEqual(rc_t, 1)

        _write_lf(worker, common + price_shop.replace("0x90u", "0x98u"))
        _write_lf(exc_file, json.dumps([exc_qual], indent=2) + "\n")
        rc_e, _, _, _, _ = self._run_checker(b, c, bdb, cdb, exceptions_file=exc_file)
        self.assertEqual(rc_e, 1)

        _write_lf(worker, common + price_shop)
        _write_lf(exc_file, json.dumps([_make_scoped_exc("shop::apply", evidence_and_digest="scope.md sha256=" + "0" * 64)], indent=2) + "\n")
        rc_d, uses_doc, _, _, _ = self._run_checker(b, c, bdb, cdb, exceptions_file=exc_file)
        self.assertEqual(rc_d, 1)
        self.assertIn("exception_evidence_digest_mismatch", [d["category"] for d in uses_doc["blocking_diagnostics"]])
        self._record("neg_16e_exc_wrong_track_expr_digest", 1, 1, {"rcs": [rc_t, rc_e, rc_d]})

        # 7. Restore clean
        self._verify_revert_clean(b, c, bdb, snap)
        self._record("pos_08_exc_qualified_restored", 0, 0, {"reverted_rc": 0})

    def test_pos_05_in_tree_and_out_of_tree_build_dir_pseudo_markers(self) -> None:
        """Verify Clang/GCC pseudo-filename line markers are ignored for both in-tree and out-of-tree build dirs,
        real missing repo headers remain blocked, and POSIX source paths do not pollute compile switches."""
        from unittest.mock import patch
        import io

        b, c, bdb, _ = self._make_pair()
        in_tree_dir = c / "build/cmake/macos-arm64-release"
        in_tree_dir.mkdir(parents=True, exist_ok=True)
        out_tree_dir = c.parent / "out_of_tree_build"
        out_tree_dir.mkdir(parents=True, exist_ok=True)

        # 1. Both in-tree (base=out-of-tree, cand=in-tree) end-to-end check passes rc=0
        c_entries = json.loads((c / "compile_commands.json").read_text(encoding="utf-8"))
        for ent in c_entries:
            ent["directory"] = str(in_tree_dir)
        cdb_in_tree = in_tree_dir / "compile_commands.json"
        _write_lf(cdb_in_tree, json.dumps(c_entries, indent=2) + "\n")

        b_entries = json.loads(bdb.read_text(encoding="utf-8"))
        for ent in b_entries:
            ent["directory"] = str(out_tree_dir)
        bdb_out_tree = out_tree_dir / "compile_commands.json"
        _write_lf(bdb_out_tree, json.dumps(b_entries, indent=2) + "\n")

        rc, uses_doc, _, _, stderr = self._run_checker(b, c, bdb_out_tree, cdb_in_tree)
        self.assertEqual(rc, 0, f"in-tree vs out-of-tree DB must pass: {stderr} {uses_doc.get('blocking_diagnostics')}")

        # 2. Direct GCC/Clang -E line-marker check: pseudo-files excluded, real missing repo header kept & blocked
        fake_stdout_text = (
            '# 1 "<built-in>" 1\n'
            "int __builtin_probe = 1;\n"
            '# 1 "<command line>" 1\n'
            "int __cmdline_probe = 1;\n"
            '# 1 "<command-line>" 1\n'
            '# 1 "<stdin>" 1\n'
            f'# 1 "{(c / "mt/src/opt_worker.cpp").as_posix()}" 1\n'
            "int ok_real = 1;\n"
            f'# 1 "{(c / "mt/src/missing_real_header.h").as_posix()}" 1\n'
            "int from_missing = 1;\n"
        )

        class _FakeProc:
            def __init__(self, out_s: str) -> None:
                self.stdout = io.StringIO(out_s)
                self.stderr = io.StringIO("")

            def wait(self, timeout: Optional[int] = None) -> int:
                return 0

        for label, build_dir in (("in_tree", in_tree_dir), ("out_of_tree", out_tree_dir)):
            tu_rec = {
                "directory": build_dir,
                "compiler_exe": "clang++",
                "arguments": ["clang++", "-std=c++20", "-c", str(c / "mt/src/opt_worker.cpp")],
            }
            with patch.object(check_sdk_uses, "_resolve_compiler_exe", return_value=(Path("/usr/bin/clang++"), "gnu")), \
                 patch.object(check_sdk_uses.subprocess, "Popen", return_value=_FakeProc(fake_stdout_text)):
                res = check_sdk_uses._run_real_preprocessor(tu_rec, c)
            self.assertEqual(res["status"], "ok", f"{label}: {res}")
            files_seen = res["active_repo_files"]
            for pseudo in ("<built-in>", "<command line>", "<command-line>", "<stdin>"):
                self.assertFalse(any(pseudo in f for f in files_seen), f"{label}: pseudo file leaked into active_repo_files: {files_seen}")
            self.assertIn("mt/src/opt_worker.cpp", files_seen)
            self.assertIn("mt/src/missing_real_header.h", files_seen, f"{label}: real missing header must stay tracked for uncovered_dependency blocking")

        # 3. POSIX absolute source paths & -isysroot must not pollute compile switch deltas, while real flags stay
        fl_a = check_sdk_uses._extract_flags_from_args(
            ["clang++", "-O3", "-std=c++20", "-isysroot", "/Library/Developer/SDKs/MacOSX.sdk", "-c", "/tmp/base/mt/src/macos/mac_config.cpp"],
            out_tree_dir,
        )
        fl_b = check_sdk_uses._extract_flags_from_args(
            ["clang++", "-O3", "-std=c++20", "-isysroot", "/Library/Developer/SDKs/MacOSX.sdk", "-c", "/tmp/cand/mt/src/macos/mac_config.cpp"],
            in_tree_dir,
        )
        self.assertEqual(fl_a["switches"], fl_b["switches"])
        self.assertNotIn("/tmp/base/mt/src/macos/mac_config.cpp", fl_a["switches"])
        self.assertIn("-O3", fl_a["switches"])
        fl_win = check_sdk_uses._extract_flags_from_args(["cl.exe", "/O2", "/MT", "/DNDEBUG", "/c", "foo.cpp"], in_tree_dir)
        self.assertIn("/O2", fl_win["switches"])
        self.assertIn("/MT", fl_win["switches"])

        self._record("pos_05_in_tree_out_of_tree_pseudo_markers", 0, 0, {"verified_dirs": ["in_tree", "out_of_tree"]})


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--clang-extractor", type=Path, required=True)
    parser.add_argument("--summary-json", type=Path)
    args = parser.parse_args()
    SdkUsesTestSuite.extractor = args.clang_extractor.resolve(strict=True)
    SdkUsesTestSuite.recorded_results = []
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(SdkUsesTestSuite)
    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite)
    if args.summary_json is not None:
        summary = {
            "schema_version": 1,
            "tool": "mt/tools/test_sdk_uses.py",
            "tests_run": result.testsRun,
            "failures": len(result.failures),
            "errors": len(result.errors),
            "passed": result.wasSuccessful(),
            "cases": sorted(SdkUsesTestSuite.recorded_results, key=lambda r: r["case_id"]),
        }
        args.summary_json.parent.mkdir(parents=True, exist_ok=True)
        args.summary_json.write_bytes((json.dumps(summary, indent=2, sort_keys=True) + "\n").encode("utf-8"))
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    sys.exit(main())
