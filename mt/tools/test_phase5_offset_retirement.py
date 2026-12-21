#!/usr/bin/env python3
"""Phase 5 Card 5A-1 regression guard for Win64 v4.6.2 (9281) three-file offset retirement.

Pure Python 3 standard-library test suite (zero external pip dependencies, zero game binary).
- Default mode (`py -3.11 -B mt/tools/test_phase5_offset_retirement.py`):
    Requires NO git history. Audits `mt/abi/census_baseline.json` against the 12 independently
    fixed retired fingerprints, exact per-file/target/grand totals, hierarchy sums, 211
    `enforced_scopes`, and 3 `deferred_typed_offsets`; runs hermetic C++ fixture scans via
    `audit_raw_offsets.scan_codebase` + `check_against_baseline`; and executes 3 in-memory
    negative mutation tests with clean restoration verification.
- History replay mode (`py -3.11 -B mt/tools/test_phase5_offset_retirement.py --replay-history`):
    Reads fixed anchor commits `eb66428...` (S + old baseline) and `9adac6b...` (3 files for R)
    from local git object storage and tests them against the working directory's
    `mt/abi/census_baseline.json` (does NOT require `HEAD == eb66428`). Runs the 4-cell matrix
    `(S/R x old/new)`, per-file single-restoration checks (4, 3, 5), independent
    `verify_sdk_interfaces.check_consumers` (recorded separately, never substituting for raw
    failure), exact `R - S` / `S - R` multiset verification, surgical baseline diff audit, and
    the 3 negative mutation tests with clean restore. Supports `--out-json <path>`.
"""
from __future__ import annotations

import argparse
from collections import Counter
import copy
import hashlib
import io
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

TOOLS_DIR = Path(__file__).resolve().parent
DEFAULT_REPO_ROOT = TOOLS_DIR.parent.parent
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

import audit_raw_offsets as raw  # noqa: E402
import verify_sdk_interfaces as sdk  # noqa: E402

ANCHOR_S_COMMIT = "eb66428af5c3c915b2dbc541212a8110687cf387db953a51191362ace9f5fee0"
PARENT_R_COMMIT = "9adac6b1a043738cffaca57c54935bc0ffbd30f4aea65c2134925d5859fdb361"
TARGET_ID = "win64_v462_9281"
CATEGORIES: Tuple[str, ...] = (
    "named_offset_defs",
    "inline_memory_reads",
    "inline_memory_writes",
)
TARGET_FILES: Tuple[str, ...] = (
    "mt/src/opt_micro.cpp",
    "mt/src/opt_daily.cpp",
    "mt/src/opt_s5_daily.cpp",
)

# Independently fixed expectations for the 12 retired inline_memory_reads (5A-1).
# Format: (repo_relative_file, fingerprint, retired_count)
RETIRED_READS: Tuple[Tuple[str, str, int], ...] = (
    ("mt/src/opt_micro.cpp", "read:call_fleet_is_valid:ptr_arith:+0x18", 1),
    ("mt/src/opt_micro.cpp", "read:call_fleet_is_valid:vtable_index:[4]", 1),
    ("mt/src/opt_micro.cpp", "read:call_ship_is_valid:vtable_index:[4]", 1),
    ("mt/src/opt_micro.cpp", "read:call_gal_obj_is_valid:vtable_index:[1]", 1),
    ("mt/src/opt_daily.cpp", "read:galobj_is_valid:vtable_index:[1]", 1),
    ("mt/src/opt_daily.cpp", "read:fleet_is_valid:ptr_arith:+0x18", 1),
    ("mt/src/opt_daily.cpp", "read:fleet_is_valid:vtable_index:[4]", 1),
    ("mt/src/opt_s5_daily.cpp", "read:galobj_is_valid:vtable_index:[1]", 1),
    ("mt/src/opt_s5_daily.cpp", "read:fleet_is_valid:ptr_arith:+0x18", 1),
    ("mt/src/opt_s5_daily.cpp", "read:fleet_is_valid:vtable_index:[4]", 1),
    ("mt/src/opt_s5_daily.cpp", "read:country_is_valid:ptr_arith:+0x18", 1),
    ("mt/src/opt_s5_daily.cpp", "read:country_is_valid:vtable_index:[1]", 1),
)

EXPECTED_RETIRED_PER_FILE: Dict[str, int] = {
    "mt/src/opt_micro.cpp": 4,
    "mt/src/opt_daily.cpp": 3,
    "mt/src/opt_s5_daily.cpp": 5,
}

EXPECTED_FILE_COUNTS: Dict[str, Dict[str, int]] = {
    "mt/src/opt_micro.cpp": {
        "named_offset_defs": 1,
        "inline_memory_reads": 188,
        "inline_memory_writes": 51,
        "total_raw_offset_sites": 240,
        "named_rva_defs": 0,
        "sdk_typed_unit_defs": 0,
    },
    "mt/src/opt_daily.cpp": {
        "named_offset_defs": 0,
        "inline_memory_reads": 113,
        "inline_memory_writes": 19,
        "total_raw_offset_sites": 132,
        "named_rva_defs": 0,
        "sdk_typed_unit_defs": 0,
    },
    "mt/src/opt_s5_daily.cpp": {
        "named_offset_defs": 2,
        "inline_memory_reads": 305,
        "inline_memory_writes": 36,
        "total_raw_offset_sites": 343,
        "named_rva_defs": 3,
        "sdk_typed_unit_defs": 0,
    },
}

EXPECTED_TARGET_SUMMARY: Dict[str, int] = {
    "files": 56,
    "named_offset_defs": 837,
    "inline_memory_reads": 3001,
    "inline_memory_writes": 442,
    "total_raw_offset_sites": 4280,
    "named_rva_defs": 978,
    "sdk_typed_unit_defs": 1,
    "ambiguous_review": 10,
}

EXPECTED_GRAND_TOTALS: Dict[str, int] = {
    "files": 111,
    "named_offset_defs": 1431,
    "inline_memory_reads": 4455,
    "inline_memory_writes": 664,
    "total_raw_offset_sites": 6550,
    "named_rva_defs": 1516,
    "sdk_typed_unit_defs": 3,
    "duplicate_offset_symbol_count": 188,
    "ambiguous_review": 10,
}

EXPECTED_ENFORCED_SCOPES_COUNT = 211
EXPECTED_DEFERRED_TYPED_OFFSETS_COUNT = 3
EXPECTED_REMAINING_SURPLUS_3FILES: Dict[str, int] = {
    "mt/src/opt_micro.cpp": 25,
    "mt/src/opt_daily.cpp": 31,
    "mt/src/opt_s5_daily.cpp": 43,
}

# Active still-used fingerprints that MUST remain authorized (used for negative mutation (b)).
# Includes blocked_unchanged chain 4A #85 / uses 5279 (opt_micro::call_ship_is_alive).
STILL_USED_SENTINEL_FILE = "mt/src/opt_micro.cpp"
STILL_USED_SENTINEL_FP = "read:call_ship_is_alive:ptr_arith:+0x20"
UNTOUCHED_BLOCKED_FINGERPRINTS: Tuple[Tuple[str, str, int], ...] = (
    ("mt/src/opt_micro.cpp", "read:call_ship_is_alive:ptr_arith:+0x20", 1),
    ("mt/src/opt_micro.cpp", "read:call_ship_is_alive:vtable_index:[14]", 1),
)

# Minimal scannable C++ fixtures (reusable by downstream Phase 5 cards such as 5A-2).
# Clean fixtures mirror the migrated SDK call shape plus one still-used raw site per file
# whose fingerprint is genuinely authorized in `mt/abi/census_baseline.json`.
MINIMAL_CLEAN_SNIPPETS: Dict[str, str] = {
    "mt/src/opt_micro.cpp": (
        "#include <cstdint>\n"
        "#include \"mts_sdk/win64_v462_9281/micro.h\"\n"
        "namespace mts {\n"
        "using VtableBoolFn = uint8_t (__fastcall*)(void*);\n"
        "inline bool call_fleet_is_valid(uint8_t* fleet) {\n"
        "    void* sub = fleet + mts::sdk::win64_v462_9281::micro::kFleetValidReceiver.bytes();\n"
        "    auto* vtbl = *reinterpret_cast<void***>(sub);\n"
        "    return reinterpret_cast<mts::sdk::win64_v462_9281::micro::FleetValidFn>(\n"
        "        vtbl[mts::sdk::win64_v462_9281::micro::kFleetValidSlot.slot()])(sub) != 0;\n"
        "}\n"
        "inline bool call_ship_is_valid(uint8_t* ship) {\n"
        "    void* sub = ship + mts::sdk::win64_v462_9281::micro::kShipValidReceiver.bytes();\n"
        "    auto* vtbl = *reinterpret_cast<void***>(sub);\n"
        "    return reinterpret_cast<mts::sdk::win64_v462_9281::micro::ShipValidFn>(\n"
        "        vtbl[mts::sdk::win64_v462_9281::micro::kShipValidSlot.slot()])(sub) != 0;\n"
        "}\n"
        "inline bool call_ship_is_alive(uint8_t* ship) {\n"
        "    void* sub = ship + 0x20;\n"
        "    auto* vtbl = *reinterpret_cast<void***>(sub);\n"
        "    return reinterpret_cast<VtableBoolFn>(vtbl[14])(sub) != 0;\n"
        "}\n"
        "inline bool call_gal_obj_is_valid(uint8_t* gal) {\n"
        "    void* sub = gal + mts::sdk::win64_v462_9281::micro::kGalObjValidReceiver.bytes();\n"
        "    auto* vtbl = *reinterpret_cast<void***>(sub);\n"
        "    return reinterpret_cast<mts::sdk::win64_v462_9281::micro::GalObjValidFn>(\n"
        "        vtbl[mts::sdk::win64_v462_9281::micro::kGalObjValidSlot.slot()])(sub) != 0;\n"
        "}\n"
        "}\n"
    ),
    "mt/src/opt_daily.cpp": (
        "#include <cstdint>\n"
        "#include \"mts_sdk/win64_v462_9281/daily.h\"\n"
        "namespace mts {\n"
        "using BoolVfn0Fn = uint8_t (__fastcall*)(void*);\n"
        "inline bool focus_eval_worker_fn(void* obj) noexcept {\n"
        "    void** vt = *reinterpret_cast<void***>(obj);\n"
        "    return reinterpret_cast<BoolVfn0Fn>(vt[3])(obj) != 0u;\n"
        "}\n"
        "inline bool galobj_is_valid(void* sys) noexcept {\n"
        "    void* sub = static_cast<uint8_t*>(sys) + mts::sdk::win64_v462_9281::daily::kGalObjValidReceiver.bytes();\n"
        "    void** vt = *reinterpret_cast<void***>(sub);\n"
        "    return reinterpret_cast<mts::sdk::win64_v462_9281::daily::GalObjValidFn>(\n"
        "        vt[mts::sdk::win64_v462_9281::daily::kGalObjValidSlot.slot()])(sub) != 0u;\n"
        "}\n"
        "inline bool fleet_is_valid(void* fleet) noexcept {\n"
        "    void* iface = static_cast<uint8_t*>(fleet) + mts::sdk::win64_v462_9281::daily::kFleetValidReceiver.bytes();\n"
        "    void** vt = *reinterpret_cast<void***>(iface);\n"
        "    return reinterpret_cast<mts::sdk::win64_v462_9281::daily::FleetValidFn>(\n"
        "        vt[mts::sdk::win64_v462_9281::daily::kFleetValidSlot.slot()])(iface) != 0u;\n"
        "}\n"
        "}\n"
    ),
    "mt/src/opt_s5_daily.cpp": (
        "#include <cstdint>\n"
        "#include \"mts_sdk/win64_v462_9281/s5_daily.h\"\n"
        "namespace mts {\n"
        "inline uint8_t detour_cloak_comp_update(const uint8_t* comp) noexcept {\n"
        "    return comp[0x8];\n"
        "}\n"
        "inline bool galobj_is_valid(void* sys) noexcept {\n"
        "    uint8_t* iface = static_cast<uint8_t*>(sys) + mts::sdk::win64_v462_9281::s5_daily::kGalObjValidReceiver.bytes();\n"
        "    void** vt = *reinterpret_cast<void***>(iface);\n"
        "    return reinterpret_cast<mts::sdk::win64_v462_9281::s5_daily::GalObjValidFn>(\n"
        "        vt[mts::sdk::win64_v462_9281::s5_daily::kGalObjValidSlot.slot()])(iface) != 0u;\n"
        "}\n"
        "inline bool fleet_is_valid(void* fleet) noexcept {\n"
        "    uint8_t* iface = static_cast<uint8_t*>(fleet) + mts::sdk::win64_v462_9281::s5_daily::kFleetValidReceiver.bytes();\n"
        "    void** vt = *reinterpret_cast<void***>(iface);\n"
        "    return reinterpret_cast<mts::sdk::win64_v462_9281::s5_daily::FleetValidFn>(\n"
        "        vt[mts::sdk::win64_v462_9281::s5_daily::kFleetValidSlot.slot()])(iface) != 0u;\n"
        "}\n"
        "inline bool country_is_valid(void* country) noexcept {\n"
        "    uint8_t* iface = static_cast<uint8_t*>(country) + mts::sdk::win64_v462_9281::s5_daily::kCountryValidReceiver.bytes();\n"
        "    void** vt = *reinterpret_cast<void***>(iface);\n"
        "    return reinterpret_cast<mts::sdk::win64_v462_9281::s5_daily::CountryValidFn>(\n"
        "        vt[mts::sdk::win64_v462_9281::s5_daily::kCountryValidSlot.slot()])(iface) != 0u;\n"
        "}\n"
        "}\n"
    ),
}

# Minimal scannable C++ regression snippets reproducing the exact 12 retired raw reads (4 + 3 + 5).
MINIMAL_REGRESSION_SNIPPETS: Dict[str, str] = {
    "mt/src/opt_micro.cpp": (
        "#include <cstdint>\n"
        "namespace mts {\n"
        "using VtableBoolFn = uint8_t (__fastcall*)(void*);\n"
        "inline bool call_fleet_is_valid(uint8_t* fleet) {\n"
        "    void* sub = fleet + 0x18;\n"
        "    auto* vtbl = *reinterpret_cast<void***>(sub);\n"
        "    return reinterpret_cast<VtableBoolFn>(vtbl[4])(sub) != 0;\n"
        "}\n"
        "inline bool call_ship_is_valid(uint8_t* ship) {\n"
        "    auto* vtbl = *reinterpret_cast<void***>(ship);\n"
        "    return reinterpret_cast<VtableBoolFn>(vtbl[4])(ship) != 0;\n"
        "}\n"
        "inline bool call_ship_is_alive(uint8_t* ship) {\n"
        "    void* sub = ship + 0x20;\n"
        "    auto* vtbl = *reinterpret_cast<void***>(sub);\n"
        "    return reinterpret_cast<VtableBoolFn>(vtbl[14])(sub) != 0;\n"
        "}\n"
        "inline bool call_gal_obj_is_valid(uint8_t* gal) {\n"
        "    auto* vtbl = *reinterpret_cast<void***>(gal);\n"
        "    return reinterpret_cast<VtableBoolFn>(vtbl[1])(gal) != 0;\n"
        "}\n"
        "}\n"
    ),
    "mt/src/opt_daily.cpp": (
        "#include <cstdint>\n"
        "namespace mts {\n"
        "using BoolVfn0Fn = uint8_t (__fastcall*)(void*);\n"
        "using GalObjIsValidFn = uint8_t (__fastcall*)(void*);\n"
        "using FleetIsValidFn = uint8_t (__fastcall*)(void*);\n"
        "inline bool focus_eval_worker_fn(void* obj) noexcept {\n"
        "    void** vt = *reinterpret_cast<void***>(obj);\n"
        "    return reinterpret_cast<BoolVfn0Fn>(vt[3])(obj) != 0u;\n"
        "}\n"
        "inline bool galobj_is_valid(void* sys) noexcept {\n"
        "    void** vt = *reinterpret_cast<void***>(sys);\n"
        "    return reinterpret_cast<GalObjIsValidFn>(vt[1])(sys) != 0u;\n"
        "}\n"
        "inline bool fleet_is_valid(void* fleet) noexcept {\n"
        "    uint8_t* iface = static_cast<uint8_t*>(fleet) + 0x18u;\n"
        "    void** vt = *reinterpret_cast<void***>(iface);\n"
        "    return reinterpret_cast<FleetIsValidFn>(vt[4])(iface) != 0u;\n"
        "}\n"
        "}\n"
    ),
    "mt/src/opt_s5_daily.cpp": (
        "#include <cstdint>\n"
        "namespace mts {\n"
        "using BoolVfn0Fn = uint8_t (__fastcall*)(void*);\n"
        "inline uint8_t detour_cloak_comp_update(const uint8_t* comp) noexcept {\n"
        "    return comp[0x8];\n"
        "}\n"
        "inline bool galobj_is_valid(void* sys) noexcept {\n"
        "    void** vt = *reinterpret_cast<void***>(sys);\n"
        "    return reinterpret_cast<BoolVfn0Fn>(vt[1])(sys) != 0u;\n"
        "}\n"
        "inline bool fleet_is_valid(void* fleet) noexcept {\n"
        "    uint8_t* iface = static_cast<uint8_t*>(fleet) + 0x18u;\n"
        "    void** vt = *reinterpret_cast<void***>(iface);\n"
        "    return reinterpret_cast<BoolVfn0Fn>(vt[4])(iface) != 0u;\n"
        "}\n"
        "inline bool country_is_valid(void* country) noexcept {\n"
        "    uint8_t* iface = static_cast<uint8_t*>(country) + 0x18u;\n"
        "    void** vt = *reinterpret_cast<void***>(iface);\n"
        "    return reinterpret_cast<BoolVfn0Fn>(vt[1])(iface) != 0u;\n"
        "}\n"
        "}\n"
    ),
}

FP_ERROR_RE = re.compile(
    r"^(?P<file>[^:]+):(?P<line>\d+): new or excess raw offset site in (?P<category>\w+) "
    r"\(fingerprint '(?P<fingerprint>[^']+)' count (?P<seen>\d+) > baseline (?P<allowed>\d+)\): (?P<desc>.*)$"
)
CAT_ERROR_RE = re.compile(
    r"^(?P<file>[^:]+):(?P<line>\d+): (?P<category>named_offset_defs|inline_memory_reads|inline_memory_writes) "
    r"count increased from baseline (?P<allowed>\d+) to (?P<seen>\d+)$"
)


class CheckFailure(AssertionError):
    """Explicit test failure that remains active even under `python -O`."""


def require(condition: bool, message: str) -> None:
    if not condition:
        raise CheckFailure(message)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


def load_json_unique(raw_bytes: bytes) -> Dict[str, Any]:
    def _unique_pairs(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
        obj: Dict[str, Any] = {}
        for k, v in pairs:
            if k in obj:
                raise CheckFailure(f"Duplicate JSON key detected: {k!r}")
            obj[k] = v
        return obj

    return json.loads(raw_bytes.decode("utf-8"), object_pairs_hook=_unique_pairs)


def expected_retired_multiset(files_filter: Optional[Sequence[str]] = None) -> Counter[Tuple[str, str]]:
    allowed = set(files_filter) if files_filter is not None else None
    out: Counter[Tuple[str, str]] = Counter()
    for rel, fp, cnt in RETIRED_READS:
        if allowed is None or rel in allowed:
            out[(rel, fp)] += cnt
    return out


def parse_raw_errors(errors: Sequence[str]) -> Dict[str, Any]:
    """Separate per-fingerprint rejections, category-excess diagnostics, and other errors."""
    fingerprint_errors: List[Dict[str, Any]] = []
    category_excess_errors: List[Dict[str, Any]] = []
    other_errors: List[str] = []

    for err in errors:
        m_fp = FP_ERROR_RE.match(err)
        if m_fp:
            fingerprint_errors.append(
                {
                    "file": m_fp.group("file"),
                    "line": int(m_fp.group("line")),
                    "category": m_fp.group("category"),
                    "fingerprint": m_fp.group("fingerprint"),
                    "seen": int(m_fp.group("seen")),
                    "allowed": int(m_fp.group("allowed")),
                    "desc": m_fp.group("desc"),
                    "raw": err,
                }
            )
            continue
        m_cat = CAT_ERROR_RE.match(err)
        if m_cat:
            category_excess_errors.append(
                {
                    "file": m_cat.group("file"),
                    "line": int(m_cat.group("line")),
                    "category": m_cat.group("category"),
                    "allowed": int(m_cat.group("allowed")),
                    "seen": int(m_cat.group("seen")),
                    "raw": err,
                }
            )
            continue
        other_errors.append(err)

    fp_multiset: Counter[Tuple[str, str]] = Counter(
        (item["file"], item["fingerprint"]) for item in fingerprint_errors
    )
    fp_by_file: Dict[str, int] = {}
    for item in fingerprint_errors:
        fp_by_file[item["file"]] = fp_by_file.get(item["file"], 0) + 1

    return {
        "total_error_count": len(errors),
        "fingerprint_error_count": len(fingerprint_errors),
        "fingerprint_errors_by_file": dict(sorted(fp_by_file.items())),
        "fingerprint_multiset": fp_multiset,
        "fingerprint_errors": fingerprint_errors,
        "category_excess_count": len(category_excess_errors),
        "category_excess_errors": category_excess_errors,
        "other_error_count": len(other_errors),
        "other_errors": other_errors,
    }


def validate_baseline_policy(baseline_doc: Mapping[str, Any]) -> List[str]:
    """Validate 5A-1 policy invariants on a baseline document; returns list of violations."""
    violations: List[str] = []
    files_map = baseline_doc.get("files")
    summary = baseline_doc.get("summary")
    if not isinstance(files_map, Mapping) or not isinstance(summary, Mapping):
        return ["Baseline missing top-level 'files' or 'summary' mapping"]

    # 1. None of the 12 retired fingerprints may be re-authorized.
    for rel, fp, _cnt in RETIRED_READS:
        entry = files_map.get(rel)
        if not isinstance(entry, Mapping):
            violations.append(f"Missing baseline file entry: {rel}")
            continue
        fps = entry.get("raw_offset_fingerprints", {})
        if fp in fps:
            violations.append(
                f"Retired fingerprint re-authorized in {rel}: {fp!r} = {fps[fp]}"
            )

    # 2. Untouched blocked chain (4A #85 / uses 5279) must remain authorized.
    for rel, fp, expected_cnt in UNTOUCHED_BLOCKED_FINGERPRINTS:
        entry = files_map.get(rel, {})
        actual = entry.get("raw_offset_fingerprints", {}).get(fp, 0)
        if actual != expected_cnt:
            violations.append(
                f"Untouched blocked fingerprint drift in {rel}: {fp!r} expected {expected_cnt}, got {actual}"
            )

    # 3. Exact per-file counts for the three Win 9281 files.
    for rel, exp_counts in EXPECTED_FILE_COUNTS.items():
        entry = files_map.get(rel)
        if not isinstance(entry, Mapping):
            continue
        counts = entry.get("counts", {})
        for k, exp_v in exp_counts.items():
            got_v = counts.get(k)
            if got_v != exp_v:
                violations.append(f"{rel} counts.{k}: expected {exp_v}, got {got_v}")

    # 4. Exact summary counts for win64_v462_9281 and grand_totals.
    by_target = summary.get("by_target", {})
    win_sum = by_target.get(TARGET_ID, {})
    for k, exp_v in EXPECTED_TARGET_SUMMARY.items():
        got_v = win_sum.get(k)
        if got_v != exp_v:
            violations.append(f"summary.by_target.{TARGET_ID}.{k}: expected {exp_v}, got {got_v}")

    grand = summary.get("grand_totals", {})
    for k, exp_v in EXPECTED_GRAND_TOTALS.items():
        got_v = grand.get(k)
        if got_v != exp_v:
            violations.append(f"summary.grand_totals.{k}: expected {exp_v}, got {got_v}")

    # 5. Full hierarchy consistency across ALL files -> by_target -> grand_totals.
    target_accum: Dict[str, Counter[str]] = {}
    for rel, entry in files_map.items():
        if not isinstance(entry, Mapping):
            violations.append(f"Malformed files[{rel}] entry")
            continue
        t = entry.get("target")
        counts = entry.get("counts", {})
        fps = entry.get("raw_offset_fingerprints", {})
        cat_sum = (
            int(counts.get("named_offset_defs", 0))
            + int(counts.get("inline_memory_reads", 0))
            + int(counts.get("inline_memory_writes", 0))
        )
        total_raw = int(counts.get("total_raw_offset_sites", -1))
        if cat_sum != total_raw:
            violations.append(
                f"{rel}: category sum ({cat_sum}) != total_raw_offset_sites ({total_raw})"
            )
        fp_sum = sum(int(v) for v in fps.values())
        if fp_sum != total_raw:
            violations.append(
                f"{rel}: raw_offset_fingerprints sum ({fp_sum}) != total_raw_offset_sites ({total_raw})"
            )
        acc = target_accum.setdefault(str(t), Counter())
        acc["files"] += 1
        for k in (
            "named_offset_defs",
            "inline_memory_reads",
            "inline_memory_writes",
            "total_raw_offset_sites",
            "named_rva_defs",
            "sdk_typed_unit_defs",
        ):
            acc[k] += int(counts.get(k, 0))

    for t, tsum in by_target.items():
        acc = target_accum.get(t, Counter())
        for k in (
            "files",
            "named_offset_defs",
            "inline_memory_reads",
            "inline_memory_writes",
            "total_raw_offset_sites",
            "named_rva_defs",
            "sdk_typed_unit_defs",
        ):
            if acc[k] != tsum.get(k):
                violations.append(
                    f"Hierarchy mismatch in summary.by_target.{t}.{k}: "
                    f"sum(files)={acc[k]} != summary={tsum.get(k)}"
                )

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
        sum_targets = sum(int(tsum.get(k, 0)) for tsum in by_target.values())
        if sum_targets != grand.get(k):
            violations.append(
                f"Hierarchy mismatch in summary.grand_totals.{k}: "
                f"sum(by_target)={sum_targets} != grand_totals={grand.get(k)}"
            )

    # 6. Preserved enforced_scopes (211) and deferred_typed_offsets (3 with reasons).
    scopes = baseline_doc.get("enforced_scopes", [])
    if len(scopes) != EXPECTED_ENFORCED_SCOPES_COUNT:
        violations.append(
            f"enforced_scopes count: expected {EXPECTED_ENFORCED_SCOPES_COUNT}, got {len(scopes)}"
        )
    deferred = baseline_doc.get("deferred_typed_offsets", [])
    if len(deferred) != EXPECTED_DEFERRED_TYPED_OFFSETS_COUNT:
        violations.append(
            f"deferred_typed_offsets count: expected {EXPECTED_DEFERRED_TYPED_OFFSETS_COUNT}, got {len(deferred)}"
        )
    else:
        for idx, item in enumerate(deferred):
            if not isinstance(item, Mapping) or not str(item.get("reason", "")).strip():
                violations.append(f"deferred_typed_offsets[{idx}] missing non-empty reason")

    return violations


def assert_exact_fingerprint_alignment(
    parsed: Mapping[str, Any],
    expected: Counter[Tuple[str, str]],
    context: str,
) -> None:
    actual: Counter[Tuple[str, str]] = parsed["fingerprint_multiset"]
    missing = expected - actual
    extra = actual - expected
    require(
        not missing and not extra,
        f"{context}: fingerprint alignment mismatch: missing={dict(missing)}, unexpected={dict(extra)}",
    )
    require(
        parsed["other_error_count"] == 0,
        f"{context}: unexpected non-fingerprint/non-category errors: {parsed['other_errors']}",
    )
    for item in parsed["fingerprint_errors"]:
        require(
            item["category"] == "inline_memory_reads" and item["allowed"] == 0 and item["seen"] == 1,
            f"{context}: unexpected fingerprint error details: {item}",
        )


def make_projected_real_baseline(baseline_doc: Mapping[str, Any]) -> Dict[str, Any]:
    """Project real baseline rules for the 3 files onto a 3-file hermetic fixture root."""
    return {
        "schema_version": baseline_doc.get("schema_version", 1),
        "deferred_typed_offsets": [],
        "enforced_scopes": [],
        "summary": copy.deepcopy(baseline_doc["summary"]),
        "duplicate_offset_symbols": {},
        "ambiguous_review": [],
        "files": {rel: copy.deepcopy(baseline_doc["files"][rel]) for rel in TARGET_FILES},
    }


def write_fixture_sources(root: Path, snippets: Mapping[str, str]) -> None:
    for rel, text in snippets.items():
        dest = root / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(text.encode("utf-8"))


def scan_snippets(snippets: Mapping[str, str]) -> Dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="mts_p5a1_fixture_") as td:
        tmp = Path(td)
        write_fixture_sources(tmp, snippets)
        return raw.scan_codebase(tmp)


def mutate_reallow_one_retired(baseline_doc: Mapping[str, Any]) -> Dict[str, Any]:
    """Mutation (a): re-allow 1 retired fingerprint while keeping all counts/summaries synced."""
    mut = copy.deepcopy(dict(baseline_doc))
    rel, fp, _ = RETIRED_READS[0]
    f_entry = mut["files"][rel]
    fps = dict(f_entry["raw_offset_fingerprints"])
    fps[fp] = fps.get(fp, 0) + 1
    f_entry["raw_offset_fingerprints"] = {k: fps[k] for k in sorted(fps)}
    f_entry["counts"]["inline_memory_reads"] += 1
    f_entry["counts"]["total_raw_offset_sites"] += 1
    mut["summary"]["by_target"][TARGET_ID]["inline_memory_reads"] += 1
    mut["summary"]["by_target"][TARGET_ID]["total_raw_offset_sites"] += 1
    mut["summary"]["grand_totals"]["inline_memory_reads"] += 1
    mut["summary"]["grand_totals"]["total_raw_offset_sites"] += 1
    return mut


def mutate_deduct_still_used(baseline_doc: Mapping[str, Any]) -> Dict[str, Any]:
    """Mutation (b): mistakenly deduct an active still-used fingerprint (counts synced)."""
    mut = copy.deepcopy(dict(baseline_doc))
    f_entry = mut["files"][STILL_USED_SENTINEL_FILE]
    fps = dict(f_entry["raw_offset_fingerprints"])
    old_val = fps.get(STILL_USED_SENTINEL_FP, 0)
    require(old_val >= 1, f"Expected sentinel {STILL_USED_SENTINEL_FP} >= 1 in baseline")
    if old_val == 1:
        del fps[STILL_USED_SENTINEL_FP]
    else:
        fps[STILL_USED_SENTINEL_FP] = old_val - 1
    f_entry["raw_offset_fingerprints"] = {k: fps[k] for k in sorted(fps)}
    f_entry["counts"]["inline_memory_reads"] -= 1
    f_entry["counts"]["total_raw_offset_sites"] -= 1
    mut["summary"]["by_target"][TARGET_ID]["inline_memory_reads"] -= 1
    mut["summary"]["by_target"][TARGET_ID]["total_raw_offset_sites"] -= 1
    mut["summary"]["grand_totals"]["inline_memory_reads"] -= 1
    mut["summary"]["grand_totals"]["total_raw_offset_sites"] -= 1
    return mut


def mutate_break_summary(baseline_doc: Mapping[str, Any]) -> Dict[str, Any]:
    """Mutation (c): corrupt summary totals without touching `files`."""
    mut = copy.deepcopy(dict(baseline_doc))
    mut["summary"]["by_target"][TARGET_ID]["inline_memory_reads"] += 1
    mut["summary"]["grand_totals"]["total_raw_offset_sites"] += 1
    return mut


def run_negative_mutations(
    baseline_doc: Mapping[str, Any],
    clean_scan: Dict[str, Any],
    regression_scan: Dict[str, Any],
    project_for_raw: bool,
) -> Dict[str, Any]:
    """Run the 3 required in-memory negative mutations and verify clean revert."""
    results: Dict[str, Any] = {}

    def _raw_base(doc: Mapping[str, Any]) -> Dict[str, Any]:
        return make_projected_real_baseline(doc) if project_for_raw else copy.deepcopy(dict(doc))

    # (a) Re-allow 1 retired fingerprint
    mut_a = mutate_reallow_one_retired(baseline_doc)
    pol_a = validate_baseline_policy(mut_a)
    parsed_a = parse_raw_errors(raw.check_against_baseline(regression_scan, _raw_base(mut_a)))
    missing_a = expected_retired_multiset() - parsed_a["fingerprint_multiset"]
    require(
        any("Retired fingerprint re-authorized" in v for v in pol_a),
        f"Mutation (a) must fail policy check on retired fingerprint re-authorization, got: {pol_a}",
    )
    require(
        parsed_a["fingerprint_error_count"] == 11
        and missing_a == Counter({(RETIRED_READS[0][0], RETIRED_READS[0][1]): 1}),
        f"Mutation (a) must leak exactly the 1 re-allowed fingerprint (11/12), got count={parsed_a['fingerprint_error_count']}, missing={dict(missing_a)}",
    )
    results["a_reallow_one_retired"] = {
        "status": "expected_fail_observed",
        "mutated_file": RETIRED_READS[0][0],
        "mutated_fingerprint": RETIRED_READS[0][1],
        "policy_violations": pol_a,
        "regression_fingerprint_rejections": parsed_a["fingerprint_error_count"],
        "leaked_fingerprints": [f"{f}::{fp}" for (f, fp) in sorted(missing_a)],
    }

    # (b) Mistakenly deduct a still-used fingerprint
    mut_b = mutate_deduct_still_used(baseline_doc)
    pol_b = validate_baseline_policy(mut_b)
    parsed_b_clean = parse_raw_errors(raw.check_against_baseline(clean_scan, _raw_base(mut_b)))
    require(
        parsed_b_clean["fingerprint_multiset"]
        == Counter({(STILL_USED_SENTINEL_FILE, STILL_USED_SENTINEL_FP): 1}),
        f"Mutation (b) must fail clean scan on still-used sentinel, got: {parsed_b_clean['fingerprint_errors']}",
    )
    require(
        bool(pol_b),
        "Mutation (b) must also fail baseline policy validation",
    )
    results["b_deduct_still_used"] = {
        "status": "expected_fail_observed",
        "mutated_file": STILL_USED_SENTINEL_FILE,
        "mutated_fingerprint": STILL_USED_SENTINEL_FP,
        "clean_scan_rejections": [e["raw"] for e in parsed_b_clean["fingerprint_errors"]],
        "policy_violations": pol_b,
    }

    # (c) Break summary totals
    mut_c = mutate_break_summary(baseline_doc)
    pol_c = validate_baseline_policy(mut_c)
    require(
        any("Hierarchy mismatch" in v for v in pol_c),
        f"Mutation (c) must fail hierarchy summary check, got: {pol_c}",
    )
    results["c_break_summary_totals"] = {
        "status": "expected_fail_observed",
        "policy_violations": pol_c,
    }

    # Revert / clean restoration check (using unmodified baseline_doc)
    pol_ok = validate_baseline_policy(baseline_doc)
    require(not pol_ok, f"Restored baseline failed policy check: {pol_ok}")
    clean_ok = raw.check_against_baseline(clean_scan, _raw_base(baseline_doc))
    require(not clean_ok, f"Restored baseline failed clean scan: {clean_ok}")
    reg_ok = parse_raw_errors(raw.check_against_baseline(regression_scan, _raw_base(baseline_doc)))
    assert_exact_fingerprint_alignment(reg_ok, expected_retired_multiset(), "restored regression check")
    results["restore_after_mutations"] = {
        "status": "pass",
        "policy_violations": 0,
        "clean_scan_errors": 0,
        "regression_fingerprint_rejections": reg_ok["fingerprint_error_count"],
        "regression_category_excess_errors": reg_ok["category_excess_count"],
    }
    return results


def run_default_suite(repo_root: Path, baseline_path: Path) -> Dict[str, Any]:
    """Run hermetic + real-baseline tests without touching git history."""
    before_bytes = baseline_path.read_bytes()
    before_sha = sha256_bytes(before_bytes)
    require(not before_bytes.startswith(b"\xef\xbb\xbf"), "census_baseline.json must not have UTF-8 BOM")
    require(b"\r\n" not in before_bytes, "census_baseline.json must use LF line endings")

    baseline_doc = load_json_unique(before_bytes)
    pol_violations = validate_baseline_policy(baseline_doc)
    require(
        not pol_violations,
        "Real census_baseline.json failed 5A-1 policy validation:\n  - " + "\n  - ".join(pol_violations),
    )

    # Verify live working tree passes raw check and has 0 occurrences of all 12 retired fingerprints.
    live_scan = raw.scan_codebase(repo_root)
    live_errors = raw.check_against_baseline(live_scan, baseline_doc)
    require(not live_errors, f"Live mt/src failed check_against_baseline: {live_errors}")
    for rel, fp, _ in RETIRED_READS:
        rep = live_scan["file_reports"][rel]
        live_hits = sum(
            1 for cat in CATEGORIES for item in rep[cat] if item["fingerprint"] == fp
        )
        require(live_hits == 0, f"Live {rel} still contains retired fingerprint {fp!r} ({live_hits} hits)")

    # Hermetic fixture tests (clean, full 12-read regression, per-file 4/3/5 regressions).
    clean_scan = scan_snippets(MINIMAL_CLEAN_SNIPPETS)
    reg_scan = scan_snippets(MINIMAL_REGRESSION_SNIPPETS)

    projected_real = make_projected_real_baseline(baseline_doc)
    tight_fixture = raw.build_baseline_document(clean_scan)

    # Clean fixture passes both projected real baseline and tight fixture baseline.
    clean_real_errs = raw.check_against_baseline(clean_scan, projected_real)
    require(not clean_real_errs, f"Clean fixture failed projected real baseline: {clean_real_errs}")
    clean_tight_errs = raw.check_against_baseline(clean_scan, tight_fixture)
    require(not clean_tight_errs, f"Clean fixture failed tight fixture baseline: {clean_tight_errs}")

    # Full 12-read regression against projected real baseline.
    reg_real_parsed = parse_raw_errors(raw.check_against_baseline(reg_scan, projected_real))
    assert_exact_fingerprint_alignment(
        reg_real_parsed, expected_retired_multiset(), "fixture regression vs projected real baseline"
    )
    require(
        reg_real_parsed["fingerprint_errors_by_file"] == EXPECTED_RETIRED_PER_FILE,
        f"Expected per-file counts {EXPECTED_RETIRED_PER_FILE}, got {reg_real_parsed['fingerprint_errors_by_file']}",
    )
    require(
        reg_real_parsed["category_excess_count"] == 0,
        f"Projected real baseline retains 99 surplus so category_excess must be 0, got: {reg_real_parsed['category_excess_errors']}",
    )

    # Full 12-read regression against tight hermetic fixture baseline (also records 3 category-excess diagnostics separately).
    reg_tight_parsed = parse_raw_errors(raw.check_against_baseline(reg_scan, tight_fixture))
    assert_exact_fingerprint_alignment(
        reg_tight_parsed, expected_retired_multiset(), "fixture regression vs tight baseline"
    )
    require(
        reg_tight_parsed["category_excess_count"] == 3,
        f"Tight fixture baseline must separately report 3 category-excess errors (1 per file), got: {reg_tight_parsed['category_excess_errors']}",
    )
    cat_by_file = {e["file"]: (e["allowed"], e["seen"]) for e in reg_tight_parsed["category_excess_errors"]}
    require(
        cat_by_file == {
            "mt/src/opt_micro.cpp": (2, 6),
            "mt/src/opt_daily.cpp": (1, 4),
            "mt/src/opt_s5_daily.cpp": (1, 6),
        },
        f"Unexpected tight fixture category-excess deltas: {cat_by_file}",
    )

    # Per-file isolated regressions (4, 3, 5).
    per_file_fixture: Dict[str, Any] = {}
    for rel in TARGET_FILES:
        mixed = dict(MINIMAL_CLEAN_SNIPPETS)
        mixed[rel] = MINIMAL_REGRESSION_SNIPPETS[rel]
        mixed_scan = scan_snippets(mixed)
        p_real = parse_raw_errors(raw.check_against_baseline(mixed_scan, projected_real))
        assert_exact_fingerprint_alignment(
            p_real, expected_retired_multiset([rel]), f"single-file fixture {rel} vs projected real baseline"
        )
        require(
            p_real["fingerprint_error_count"] == EXPECTED_RETIRED_PER_FILE[rel],
            f"Single-file fixture {rel}: expected {EXPECTED_RETIRED_PER_FILE[rel]}, got {p_real['fingerprint_error_count']}",
        )
        p_tight = parse_raw_errors(raw.check_against_baseline(mixed_scan, tight_fixture))
        assert_exact_fingerprint_alignment(
            p_tight, expected_retired_multiset([rel]), f"single-file fixture {rel} vs tight baseline"
        )
        require(
            p_tight["category_excess_count"] == 1 and p_tight["category_excess_errors"][0]["file"] == rel,
            f"Single-file tight fixture {rel} must report 1 category-excess error for {rel}",
        )
        per_file_fixture[rel] = {
            "fingerprint_rejections": p_real["fingerprint_error_count"],
            "real_baseline_category_excess": p_real["category_excess_count"],
            "tight_baseline_category_excess": p_tight["category_excess_count"],
        }

    # 3 Negative mutations (in-memory only) + restore check.
    mut_results = run_negative_mutations(
        baseline_doc=baseline_doc,
        clean_scan=clean_scan,
        regression_scan=reg_scan,
        project_for_raw=True,
    )

    # Also verify mutation (b) directly against full live working-tree scan.
    mut_b_live = parse_raw_errors(
        raw.check_against_baseline(live_scan, mutate_deduct_still_used(baseline_doc))
    )
    require(
        mut_b_live["fingerprint_multiset"]
        == Counter({(STILL_USED_SENTINEL_FILE, STILL_USED_SENTINEL_FP): 1}),
        f"Mutation (b) against live mt/src must reject sentinel, got: {mut_b_live['fingerprint_errors']}",
    )

    after_sha = sha256_file(baseline_path)
    require(after_sha == before_sha, "On-disk census_baseline.json SHA-256 changed during test run!")

    return {
        "mode": "default_no_git",
        "baseline_sha256": before_sha,
        "baseline_unchanged_after_run": True,
        "real_baseline_policy_check": "pass",
        "live_working_tree_check": {
            "status": "pass",
            "errors": 0,
            "retired_fingerprint_live_hits": 0,
        },
        "hermetic_fixture": {
            "clean_vs_projected_real": "pass",
            "clean_vs_tight_fixture": "pass",
            "regression_vs_projected_real": {
                "fingerprint_rejections": reg_real_parsed["fingerprint_error_count"],
                "by_file": reg_real_parsed["fingerprint_errors_by_file"],
                "category_excess_count": reg_real_parsed["category_excess_count"],
                "other_error_count": reg_real_parsed["other_error_count"],
            },
            "regression_vs_tight_fixture": {
                "fingerprint_rejections": reg_tight_parsed["fingerprint_error_count"],
                "by_file": reg_tight_parsed["fingerprint_errors_by_file"],
                "category_excess_count": reg_tight_parsed["category_excess_count"],
                "category_excess_errors": [e["raw"] for e in reg_tight_parsed["category_excess_errors"]],
                "other_error_count": reg_tight_parsed["other_error_count"],
            },
            "per_file_isolated": per_file_fixture,
        },
        "negative_mutations": mut_results,
    }


def _git_bytes(repo_root: Path, args: Sequence[str]) -> bytes:
    proc = subprocess.run(
        ["git", *args],
        cwd=repo_root,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    if proc.returncode != 0:
        stderr = proc.stderr.decode("utf-8", errors="replace").strip()
        raise CheckFailure(
            f"git {' '.join(args)} failed (rc={proc.returncode}): {stderr}"
        )
    return proc.stdout


def _extract_git_tree_subdir(repo_root: Path, commit: str, subdir: str, dest_root: Path) -> None:
    tar_bytes = _git_bytes(repo_root, ["archive", "--format=tar", commit, subdir])
    with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:") as tf:
        for member in tf.getmembers():
            if not member.isfile():
                continue
            rel = Path(member.name)
            require(
                not rel.is_absolute() and ".." not in rel.parts,
                f"Unsafe path in git archive: {member.name}",
            )
            out_path = dest_root / rel
            out_path.parent.mkdir(parents=True, exist_ok=True)
            handle = tf.extractfile(member)
            require(handle is not None, f"Could not extract {member.name}")
            out_path.write_bytes(handle.read())


def _run_independent_consumer_check(tree_root: Path) -> Dict[str, Any]:
    """Run verify_sdk_interfaces.check_consumers separately (never substituting for raw errors)."""
    try:
        sdk.check_consumers(tree_root)
    except ValueError as exc:
        return {"status": "rejected", "error": str(exc)}
    return {"status": "pass", "error": None}


def _audit_surgical_baseline_diff(
    old_doc: Mapping[str, Any],
    new_doc: Mapping[str, Any],
    scan_s: Mapping[str, Any],
) -> Dict[str, Any]:
    """Verify old -> new baseline diff touches ONLY the 12 retired fingerprints and synced totals."""
    for key in set(old_doc) | set(new_doc):
        if key not in ("files", "summary"):
            require(
                old_doc.get(key) == new_doc.get(key),
                f"Unrelated top-level baseline key modified: {key!r}",
            )

    old_files = old_doc["files"]
    new_files = new_doc["files"]
    require(set(old_files) == set(new_files), "Baseline file set changed unexpectedly")

    changed_files = sorted(f for f in old_files if old_files[f] != new_files[f])
    require(
        set(changed_files) == set(TARGET_FILES),
        f"Baseline modified files outside the 3 target files: {changed_files}",
    )

    removed_multiset: Counter[Tuple[str, str]] = Counter()
    remaining_surplus: Dict[str, int] = {}
    for rel in TARGET_FILES:
        o_ent = old_files[rel]
        n_ent = new_files[rel]
        require(o_ent["target"] == n_ent["target"] == TARGET_ID, f"Target changed for {rel}")
        require(
            o_ent.get("sdk_typed_unit_fingerprints") == n_ent.get("sdk_typed_unit_fingerprints"),
            f"sdk_typed_unit_fingerprints changed for {rel}",
        )
        o_fps = Counter(o_ent["raw_offset_fingerprints"])
        n_fps = Counter(n_ent["raw_offset_fingerprints"])
        added = n_fps - o_fps
        removed = o_fps - n_fps
        require(not added, f"Baseline added fingerprints in {rel}: {dict(added)}")
        for fp, cnt in removed.items():
            require(fp not in n_ent["raw_offset_fingerprints"], f"Zero-count key retained: {rel}:{fp}")
            removed_multiset[(rel, fp)] += cnt

        o_cnt = o_ent["counts"]
        n_cnt = n_ent["counts"]
        for unchanged_k in ("named_offset_defs", "inline_memory_writes", "named_rva_defs", "sdk_typed_unit_defs"):
            require(o_cnt[unchanged_k] == n_cnt[unchanged_k], f"{rel} counts.{unchanged_k} changed")
        ret_n = EXPECTED_RETIRED_PER_FILE[rel]
        require(
            o_cnt["inline_memory_reads"] - n_cnt["inline_memory_reads"] == ret_n
            and o_cnt["total_raw_offset_sites"] - n_cnt["total_raw_offset_sites"] == ret_n,
            f"{rel} count reduction did not match {ret_n}",
        )

        rep_s = scan_s["file_reports"][rel]
        s_total = sum(len(rep_s[c]) for c in CATEGORIES)
        rem_surplus = n_cnt["total_raw_offset_sites"] - s_total
        require(
            rem_surplus == EXPECTED_REMAINING_SURPLUS_3FILES[rel],
            f"{rel} remaining surplus expected {EXPECTED_REMAINING_SURPLUS_3FILES[rel]}, got {rem_surplus}",
        )
        remaining_surplus[rel] = rem_surplus

    require(
        removed_multiset == expected_retired_multiset(),
        f"Baseline removed fingerprints mismatch: {dict(removed_multiset)}",
    )

    # Verify summary diff touched ONLY win64_v462_9281 and grand_totals (same 2 fields).
    require(
        old_doc["summary"]["kPoolSlotsOff_highlight"] == new_doc["summary"]["kPoolSlotsOff_highlight"],
        "summary.kPoolSlotsOff_highlight changed",
    )
    for t in set(old_doc["summary"]["by_target"]) | set(new_doc["summary"]["by_target"]):
        if t != TARGET_ID:
            require(
                old_doc["summary"]["by_target"][t] == new_doc["summary"]["by_target"][t],
                f"Unrelated target summary changed: {t}",
            )
    for k in old_doc["summary"]["by_target"][TARGET_ID]:
        if k not in ("inline_memory_reads", "total_raw_offset_sites"):
            require(
                old_doc["summary"]["by_target"][TARGET_ID][k]
                == new_doc["summary"]["by_target"][TARGET_ID][k],
                f"Unrelated win64_v462_9281 summary key changed: {k}",
            )
    for k in old_doc["summary"]["grand_totals"]:
        if k not in ("inline_memory_reads", "total_raw_offset_sites"):
            require(
                old_doc["summary"]["grand_totals"][k] == new_doc["summary"]["grand_totals"][k],
                f"Unrelated grand_totals key changed: {k}",
            )

    return {
        "changed_files": changed_files,
        "retired_fingerprints_removed": sum(removed_multiset.values()),
        "remaining_surplus_by_file": remaining_surplus,
        "remaining_surplus_total_3files": sum(remaining_surplus.values()),
        "enforced_scopes_identical": True,
        "deferred_typed_offsets_identical": True,
    }


def _strip_counters_for_json(parsed: Mapping[str, Any]) -> Dict[str, Any]:
    return {
        "total_error_count": parsed["total_error_count"],
        "fingerprint_error_count": parsed["fingerprint_error_count"],
        "fingerprint_errors_by_file": parsed["fingerprint_errors_by_file"],
        "fingerprint_errors": parsed["fingerprint_errors"],
        "category_excess_count": parsed["category_excess_count"],
        "category_excess_errors": parsed["category_excess_errors"],
        "other_error_count": parsed["other_error_count"],
        "other_errors": parsed["other_errors"],
    }


def run_history_replay(repo_root: Path, baseline_path: Path) -> Dict[str, Any]:
    """Replay fixed historical commits S (eb66428) and R (3 files from 9adac6b) against old/new baselines."""
    # Verify both fixed commits exist locally (do NOT assert candidate HEAD == eb66428).
    for commit, label in ((ANCHOR_S_COMMIT, "anchor S"), (PARENT_R_COMMIT, "parent R")):
        resolved = _git_bytes(repo_root, ["rev-parse", "--verify", f"{commit}^{{commit}}"]).decode().strip()
        require(resolved == commit, f"Missing required {label} commit {commit} in local git history")

    candidate_head = _git_bytes(repo_root, ["rev-parse", "HEAD"]).decode().strip()

    new_baseline_bytes = baseline_path.read_bytes()
    new_baseline_sha = sha256_bytes(new_baseline_bytes)
    require(not new_baseline_bytes.startswith(b"\xef\xbb\xbf"), "census_baseline.json must not have UTF-8 BOM")
    require(b"\r\n" not in new_baseline_bytes, "census_baseline.json must use LF line endings")
    new_baseline = load_json_unique(new_baseline_bytes)

    old_baseline_bytes = _git_bytes(repo_root, ["show", f"{ANCHOR_S_COMMIT}:mt/abi/census_baseline.json"])
    old_baseline_sha = sha256_bytes(old_baseline_bytes)
    old_baseline = load_json_unique(old_baseline_bytes)

    pol_violations = validate_baseline_policy(new_baseline)
    require(
        not pol_violations,
        "Working-tree census_baseline.json failed 5A-1 policy validation:\n  - " + "\n  - ".join(pol_violations),
    )

    parent_blobs = {
        rel: _git_bytes(repo_root, ["show", f"{PARENT_R_COMMIT}:{rel}"])
        for rel in TARGET_FILES
    }

    with tempfile.TemporaryDirectory(prefix="mts_p5a1_replay_") as td:
        tmp = Path(td)
        dir_s = tmp / "tree_S"
        dir_r = tmp / "tree_R"
        _extract_git_tree_subdir(repo_root, ANCHOR_S_COMMIT, "mt/src", dir_s)
        shutil.copytree(dir_s / "mt/src", dir_r / "mt/src")
        for rel, blob in parent_blobs.items():
            (dir_r / rel).write_bytes(blob)

        scan_s = raw.scan_codebase(dir_s)
        scan_r = raw.scan_codebase(dir_r)

        # Verify exact R - S and S - R multisets across all scanned files.
        r_minus_s: Counter[Tuple[str, str, str]] = Counter()
        s_minus_r: Counter[Tuple[str, str, str]] = Counter()
        all_files = sorted(set(scan_s["file_reports"]) | set(scan_r["file_reports"]))
        for rel in all_files:
            rep_s = scan_s["file_reports"][rel]
            rep_r = scan_r["file_reports"][rel]
            for cat in CATEGORIES:
                cs = Counter(item["fingerprint"] for item in rep_s[cat])
                cr = Counter(item["fingerprint"] for item in rep_r[cat])
                for fp, cnt in (cr - cs).items():
                    r_minus_s[(rel, cat, fp)] += cnt
                for fp, cnt in (cs - cr).items():
                    s_minus_r[(rel, cat, fp)] += cnt

        require(not s_minus_r, f"Replay S - R must be empty, got: {dict(s_minus_r)}")
        expected_rs_3tuple = Counter({(f, "inline_memory_reads", fp): c for f, fp, c in RETIRED_READS})
        require(
            r_minus_s == expected_rs_3tuple,
            f"Replay R - S mismatch: expected {dict(expected_rs_3tuple)}, got {dict(r_minus_s)}",
        )

        # Surgical diff verification between old_baseline (eb66428) and new_baseline (working dir).
        diff_audit = _audit_surgical_baseline_diff(old_baseline, new_baseline, scan_s)

        # 4-cell matrix: (S, old), (S, new), (R, old), (R, new).
        cell_s_old = parse_raw_errors(raw.check_against_baseline(scan_s, old_baseline))
        cell_s_new = parse_raw_errors(raw.check_against_baseline(scan_s, new_baseline))
        cell_r_old = parse_raw_errors(raw.check_against_baseline(scan_r, old_baseline))
        cell_r_new = parse_raw_errors(raw.check_against_baseline(scan_r, new_baseline))

        require(cell_s_old["total_error_count"] == 0, f"(S, old) must PASS, got: {cell_s_old}")
        require(cell_s_new["total_error_count"] == 0, f"(S, new) must PASS, got: {cell_s_new}")
        require(cell_r_old["total_error_count"] == 0, f"(R, old) must PASS (0 raw errors), got: {cell_r_old}")
        assert_exact_fingerprint_alignment(cell_r_new, expected_retired_multiset(), "(R, new)")
        require(
            cell_r_new["fingerprint_errors_by_file"] == EXPECTED_RETIRED_PER_FILE,
            f"(R, new) per-file counts mismatch: {cell_r_new['fingerprint_errors_by_file']}",
        )
        require(
            cell_r_new["category_excess_count"] == 0,
            f"(R, new) expected 0 category-excess (99 surplus retained), got: {cell_r_new['category_excess_errors']}",
        )

        # Independent consumer check recorded separately (NEVER substituting for raw check).
        consumer_s = _run_independent_consumer_check(dir_s)
        consumer_r = _run_independent_consumer_check(dir_r)
        require(consumer_s["status"] == "pass", f"Consumer check on S must pass: {consumer_s}")
        require(consumer_r["status"] == "rejected", f"Consumer check on R must reject: {consumer_r}")

        # Single-file restoration checks (4, 3, 5).
        single_file_results: Dict[str, Any] = {}
        for rel in TARGET_FILES:
            dir_one = tmp / f"tree_one_{Path(rel).stem}"
            shutil.copytree(dir_s / "mt/src", dir_one / "mt/src")
            (dir_one / rel).write_bytes(parent_blobs[rel])
            scan_one = raw.scan_codebase(dir_one)
            one_old = parse_raw_errors(raw.check_against_baseline(scan_one, old_baseline))
            one_new = parse_raw_errors(raw.check_against_baseline(scan_one, new_baseline))
            one_consumer = _run_independent_consumer_check(dir_one)

            require(one_old["total_error_count"] == 0, f"Single-file ({rel}, old) must PASS: {one_old}")
            assert_exact_fingerprint_alignment(
                one_new, expected_retired_multiset([rel]), f"single-file ({rel}, new)"
            )
            require(
                one_new["fingerprint_error_count"] == EXPECTED_RETIRED_PER_FILE[rel],
                f"Single-file ({rel}, new) expected {EXPECTED_RETIRED_PER_FILE[rel]}, got {one_new['fingerprint_error_count']}",
            )
            require(
                one_new["category_excess_count"] == 0,
                f"Single-file ({rel}, new) expected 0 category-excess, got {one_new['category_excess_errors']}",
            )
            require(
                one_consumer["status"] == "rejected",
                f"Single-file ({rel}) independent consumer check expected rejection: {one_consumer}",
            )
            single_file_results[rel] = {
                "expected_rejections": EXPECTED_RETIRED_PER_FILE[rel],
                "vs_old_baseline": {"status": "pass", **_strip_counters_for_json(one_old)},
                "vs_new_baseline": {"status": "fail_as_expected", **_strip_counters_for_json(one_new)},
                "independent_consumer_check": one_consumer,
            }

        # 3 Negative mutations against replay (in-memory deep copies of new_baseline) + restore.
        neg_results = run_negative_mutations(
            baseline_doc=new_baseline,
            clean_scan=scan_s,
            regression_scan=scan_r,
            project_for_raw=False,
        )

    after_sha = sha256_file(baseline_path)
    require(after_sha == new_baseline_sha, "On-disk census_baseline.json SHA-256 changed during replay!")

    return {
        "schema_version": 1,
        "card": "5A-1",
        "mode": "replay_history",
        "target_id": TARGET_ID,
        "anchor_S_commit": ANCHOR_S_COMMIT,
        "parent_R_commit": PARENT_R_COMMIT,
        "candidate_head_observed": candidate_head,
        "candidate_head_required_eq_anchor": False,
        "inputs_sha256": {
            "mt/tools/audit_raw_offsets.py": sha256_file(repo_root / "mt/tools/audit_raw_offsets.py"),
            "mt/tools/verify_sdk_interfaces.py": sha256_file(repo_root / "mt/tools/verify_sdk_interfaces.py"),
            "old_baseline@eb66428": old_baseline_sha,
            "new_baseline@working_tree": new_baseline_sha,
        },
        "baseline_unchanged_after_run": True,
        "multiset_verification": {
            "r_minus_s_total": sum(r_minus_s.values()),
            "s_minus_r_total": sum(s_minus_r.values()),
            "r_minus_s_by_file": {
                rel: sum(cnt for (f, _cat, _fp), cnt in r_minus_s.items() if f == rel)
                for rel in TARGET_FILES
            },
        },
        "surgical_baseline_diff_audit": diff_audit,
        "four_cell_matrix": {
            "S_vs_old": {"status": "pass", **_strip_counters_for_json(cell_s_old)},
            "S_vs_new": {"status": "pass", **_strip_counters_for_json(cell_s_new)},
            "R_vs_old": {"status": "pass", **_strip_counters_for_json(cell_r_old)},
            "R_vs_new": {"status": "fail_as_expected", **_strip_counters_for_json(cell_r_new)},
        },
        "single_file_restorations": single_file_results,
        "independent_consumer_check": {
            "note": "Recorded separately for audit transparency; NEVER substitutes for raw-offset baseline rejection.",
            "S": consumer_s,
            "R": consumer_r,
        },
        "negative_mutations": neg_results,
    }


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Phase 5 Card 5A-1 three-file raw-offset retirement regression guard."
    )
    parser.add_argument(
        "--replay-history",
        action="store_true",
        help="Replay fixed git commits eb66428 (S + old baseline) and 9adac6b (3 files for R) against working baseline.",
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=DEFAULT_REPO_ROOT,
        help="Repository root path (defaults to repo containing this script).",
    )
    parser.add_argument(
        "--baseline",
        type=Path,
        default=None,
        help="Path to candidate census_baseline.json (defaults to <repo-root>/mt/abi/census_baseline.json).",
    )
    parser.add_argument(
        "--out-json",
        type=Path,
        default=None,
        help="Optional path to emit structured JSON results.",
    )
    args = parser.parse_args(argv)

    repo_root = args.repo_root.resolve()
    baseline_path = (
        args.baseline.resolve()
        if args.baseline is not None
        else (repo_root / "mt/abi/census_baseline.json")
    )

    try:
        if args.replay_history:
            report = run_history_replay(repo_root, baseline_path)
            print(
                "[PASS] 5A-1 history replay verified: "
                "(S,old)=PASS, (S,new)=PASS, (R,old)=PASS(0 raw), "
                "(R,new)=FAIL(12/12 exact fingerprints; 0 category-excess); "
                "single-file=(4,3,5); independent consumer check S=PASS / R=REJECTED (separate); "
                "3 negative mutations failed as expected and restored cleanly."
            )
        else:
            report = run_default_suite(repo_root, baseline_path)
            print(
                "[PASS] 5A-1 standalone regression guard verified (no git): "
                "real baseline policy OK (188/240, 113/132, 305/343; win64_v462_9281=3001/4280; "
                "grand=4455/6550; 211 enforced_scopes; 3 deferred_typed_offsets); "
                "hermetic fixtures clean=PASS, full=12/12 exact (4,3,5), tight category-excess=3 (separate); "
                "3 negative mutations failed as expected and restored cleanly."
            )
        if args.out_json is not None:
            out_path = args.out_json.resolve()
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_bytes((json.dumps(report, indent=2, ensure_ascii=False) + "\n").encode("utf-8"))
        return 0
    except (CheckFailure, OSError, ValueError, KeyError) as exc:
        print(f"[FAIL] {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
