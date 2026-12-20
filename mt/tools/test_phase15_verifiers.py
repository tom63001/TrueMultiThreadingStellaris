#!/usr/bin/env python3
"""
End-to-end automated regression test suite for Phase 1.5 Dual-Track Verifiers
(`mt/tools/test_phase15_verifiers.py`).

Exercises `mts_clang_extractor` (Clang LibTooling AST + `clang::CFG` dataflow) AND
`reconcile_verifiers.py` inside hermetic `tempfile.TemporaryDirectory()` workspaces
using freestanding C++20 headers (100% self-contained across Windows x64 & macOS arm64,
NEVER mutating repository files):

  1. P1-01 Same-Name Local Constants (Paired + Order-Swapped `[A, B]` and `[B, A]`)
  2. P1-02 Table Item Modified Before Call (3-Way Paired `const&`, unmodified copy,
     mutated `expected_sig` / `sig_len`, unknown `external_mutate(&s)` -> `needs_review`
     blocking `--enforce-mandatory`, plus macOS 5-arg range-for copy mutation)
  3. P2-01 Loop Coverage (4-Way Paired on 2-Row Table: full loop, stride-2, short upper
     bound, and unknown dynamic upper bound)
  4. P2-02 Type-Cast & Alias Offsets on S6 Embedded Array Entry (`s6_gui_update_elements_entry`:
     `named_decl`, `auto_decl`, `temporary_ctor`, `static_cast`, and cross-header `using` alias
     at both `0x160u` valid and `0x168u` invalid, plus `CPdxArrayHeaderLayout` generated usages)
  5. P2-03 Indirect Writes & Unknown Address Escape (`opt_mac_scheduler.cpp:649` pattern compiled
     with `-target arm64-apple-macosx14.0.0`: `load()` + `store()` on `kWaitSlotStateOff = 0x80`,
     `cb.mtx_lock(slot + kWaitSlotMutexOff)` -> `address_escape_unknown` / `needs_review`,
     and pure read-only control)
  6. Failure-Path Gates (missing `compile_commands.json`, missing `--clang-extractor` binary,
     syntax-broken C++ TU naming the broken TU, and empty mandatory hook/patch record set)
  7. Round-1 & Round-2 Selftest Chaining (`validate_abi.py`, `generate_sdk.py`, `diff_abi.py`,
     `audit_raw_offsets.py`, `reconcile_verifiers.py`, and `abi_verifier_common.py` when present)
  8. P1-02b & P2-01 macOS Helper Local-Variable Forwarding (4 Modules, copy-only positive control,
     exact Clang backend/site/category/line rejection attribution, and failure report persistence)
  9. Phase 1.5 Recheck Matrix (PopMod 3-site helper `normal`/`late`/`param`/`alias`/`ptr`/`base`
     matrix, indirect ref & pointer field mutation on struct copy, Windows `opt_distmatrix` ref &
     pointer target mutation, and non-destructive protected `--out-dir` rejection)
  10. Phase 1.5 Support-Boundary Closure (Full 27-Scenario `18` bad / `9` good matrix including
     `bind_ref`/`bind_copy`, `pm`/`read_ptr`, `return_ref`/`read_ref`, `holder`/`other`, paired
     Windows `MtContext` & `HookSpec` variants, and non-gating `llvm_probes` EMA verification)
  11. Phase 2A Per-Consumer & Per-Function Required Field Contracts (5-case `CPdxArrayHeader`
     deletion & intra-module function-masking replay via `unittest.mock.patch` wrapping
     `reconcile_verifiers.run_clang_extractor`, authentic C++ function-drop control, unknown field /
     premature candidate / undeclared consumer checks, and multi-record generalization)
"""
from __future__ import annotations

import argparse
import contextlib
import copy
import hashlib
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from typing import Any, Callable, Dict, List, Optional, Sequence, Set, Tuple
from unittest import mock

TOOLS_DIR = Path(__file__).resolve().parent
MT_DIR = TOOLS_DIR.parent
REPO_ROOT = MT_DIR.parent

if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))
if str(MT_DIR) not in sys.path:
    sys.path.insert(0, str(MT_DIR))

import audit_raw_offsets  # type: ignore  # noqa: E402
import reconcile_verifiers  # type: ignore  # noqa: E402
import validate_abi  # type: ignore  # noqa: E402


FREESTANDING_STDINT_PRELUDE = """\
#pragma once
#if __has_include(<stdint.h>) && __has_include(<stddef.h>)
#include <stdint.h>
#include <stddef.h>
#else
using uint8_t   = unsigned char;
using int8_t    = signed char;
using uint16_t  = unsigned short;
using int16_t   = signed short;
using uint32_t  = unsigned int;
using int32_t   = signed int;
using uint64_t  = unsigned long long;
using int64_t   = signed long long;
using size_t    = decltype(sizeof(0));
using uintptr_t = decltype(sizeof(0));
using intptr_t  = decltype(static_cast<char*>(nullptr) - static_cast<char*>(nullptr));
#endif
"""

MOCK_SDK_UNITS_H = """\
#pragma once
#include "mts_freestanding.h"

namespace mts::sdk {

class ByteOffset {
public:
    constexpr ByteOffset() noexcept = default;
    explicit constexpr ByteOffset(size_t v) noexcept : value_(v) {}
    [[nodiscard]] constexpr size_t bytes() const noexcept { return value_; }
    [[nodiscard]] constexpr ByteOffset operator+(ByteOffset rhs) const noexcept {
        return ByteOffset{value_ + rhs.value_};
    }
private:
    size_t value_ = 0u;
};

class StrideBytes {
public:
    constexpr StrideBytes() noexcept = default;
    explicit constexpr StrideBytes(size_t v) noexcept : value_(v) {}
    [[nodiscard]] constexpr size_t bytes() const noexcept { return value_; }
private:
    size_t value_ = 0u;
};

class FuncRva {
public:
    constexpr FuncRva() noexcept = default;
    explicit constexpr FuncRva(uint32_t v) noexcept : value_(v) {}
    [[nodiscard]] constexpr uint32_t rva() const noexcept { return value_; }
private:
    uint32_t value_ = 0u;
};

class VtableSlot {
public:
    constexpr VtableSlot() noexcept = default;
    explicit constexpr VtableSlot(uint32_t v) noexcept : value_(v) {}
    [[nodiscard]] constexpr uint32_t slot() const noexcept { return value_; }
private:
    uint32_t value_ = 0u;
};

template <typename T>
[[nodiscard]] inline T read_field(const void* base, ByteOffset off) noexcept {
    T out{};
    __builtin_memcpy(&out, static_cast<const uint8_t*>(base) + off.bytes(), sizeof(T));
    return out;
}

} // namespace mts::sdk
"""

MOCK_SDK_ARRAY_VIEW_H = """\
#pragma once
#include "mts_sdk/units.h"

namespace mts::sdk {

template <typename ElemT, typename LayoutT>
class PdxArrayConstView {
public:
    constexpr PdxArrayConstView() noexcept = default;

    [[nodiscard]] static constexpr PdxArrayConstView from_raw(const void* array_base) noexcept {
        if (array_base == nullptr) {
            return PdxArrayConstView{nullptr};
        }
        return PdxArrayConstView{static_cast<const uint8_t*>(array_base)};
    }

    [[nodiscard]] static constexpr PdxArrayConstView from_embedded(
        const void* owner_base,
        ByteOffset  member_offset) noexcept
    {
        if (owner_base == nullptr) {
            return PdxArrayConstView{nullptr};
        }
        return PdxArrayConstView{static_cast<const uint8_t*>(owner_base) + member_offset.bytes()};
    }

    [[nodiscard]] ElemT* data() const noexcept {
        static_assert(LayoutT::kDataCanRead, "data must be readable");
        const auto raw_ptr = read_field<typename LayoutT::DataValueType>(base_, LayoutT::kDataOffset);
        return reinterpret_cast<ElemT*>(raw_ptr);
    }

    [[nodiscard]] int32_t capacity() const noexcept {
        static_assert(LayoutT::kCapacityCanRead, "capacity must be readable");
        return read_field<int32_t>(base_, LayoutT::kCapacityOffset);
    }

    [[nodiscard]] int32_t size() const noexcept {
        static_assert(LayoutT::kSizeCanRead, "size must be readable");
        return read_field<int32_t>(base_, LayoutT::kSizeOffset);
    }

private:
    explicit constexpr PdxArrayConstView(const uint8_t* base) noexcept : base_(base) {}
    const uint8_t* base_ = nullptr;
};

} // namespace mts::sdk
"""

MOCK_GENERATED_V462_LAYOUTS_H = """\
// Generated by mt/tools/generate_sdk.py from mt/abi manifests. DO NOT EDIT.
#pragma once
#include "mts_sdk/units.h"

namespace mts::sdk::gen::win64_v462_9281 {

inline constexpr const char kTargetId[] = "win64_v462_9281";
inline constexpr uint32_t kPeTimeDateStamp = 0x6b12a621u;
inline constexpr uint32_t kPeSizeOfImage   = 0x03a68000u;

struct CPdxArrayHeaderLayout {
    static constexpr size_t kMinReadableSize   = 24u;
    static constexpr size_t kKnownExactSize    = 24u;
    static constexpr bool   kHasKnownExactSize = true;
    static constexpr size_t kAlignment         = 8u;

    static constexpr ::mts::sdk::ByteOffset kDataOffset{8u};
    using DataValueType = uintptr_t;
    static constexpr size_t kDataSize = 8u;
    static constexpr bool kDataCanRead  = true;
    static constexpr bool kDataCanWrite = false;

    static constexpr ::mts::sdk::ByteOffset kCapacityOffset{16u};
    using CapacityValueType = int32_t;
    static constexpr size_t kCapacitySize = 4u;
    static constexpr bool kCapacityCanRead  = true;
    static constexpr bool kCapacityCanWrite = false;

    static constexpr ::mts::sdk::ByteOffset kSizeOffset{20u};
    using SizeValueType = int32_t;
    static constexpr size_t kSizeSize = 4u;
    static constexpr bool kSizeCanRead  = true;
    static constexpr bool kSizeCanWrite = false;
};

} // namespace mts::sdk::gen::win64_v462_9281
"""

MOCK_MT_HOOK_DECLS_H = """\
#pragma once
#include "mts_freestanding.h"

namespace mts {

bool mts_install_detour(
    const char*    name,
    uintptr_t      target,
    void*          detour_fn,
    void**         out_orig_trampoline,
    const uint8_t* expected_sig,
    size_t         sig_len);

bool mts_apply_code_patch(
    const char*    name,
    uintptr_t      target,
    const uint8_t* expected_bytes,
    const uint8_t* patch_bytes,
    size_t         len);

} // namespace mts

using mts::mts_install_detour;
using mts::mts_apply_code_patch;
"""

MOCK_MAC_HOOK_DECLS_H = """\
#pragma once
#include "mts_freestanding.h"

namespace mts::mac {

using MacInstallDetourFn = bool (*)(
    const char* name,
    uintptr_t target_addr,
    const uint8_t expected_sig[12],
    void* detour_fn,
    void** out_orig_trampoline);

using MacApplyPatchFn = bool (*)(
    const char* name,
    uintptr_t target_addr,
    const uint8_t* expected_bytes,
    const uint8_t* patch_bytes,
    size_t byte_len);

struct MacContext {
    uintptr_t          exe_base;
    MacInstallDetourFn install_detour;
    MacApplyPatchFn    apply_patch;
};

} // namespace mts::mac
"""

DEFAULT_VALID_S6_CONTROL_CPP = """\
#include "mt_hook_mock.h"
#include "mts_sdk/array_view.h"
#include "win64_v462_9281/layouts.g.h"

namespace s6_fixture_ns {
using V462PdxArrayLayout = ::mts::sdk::gen::win64_v462_9281::CPdxArrayHeaderLayout;
template <typename ElemT>
using V462PdxArrayConstView = ::mts::sdk::PdxArrayConstView<ElemT, V462PdxArrayLayout>;

constexpr uint8_t kSigCollect12[12] = {
    0x48, 0x89, 0x5c, 0x24, 0x08, 0x57, 0x48, 0x83, 0xec, 0x20, 0x48, 0x8b
};
} // namespace s6_fixture_ns

int32_t s6_carray_probe(const void* arr_ptr) {
    const auto view = s6_fixture_ns::V462PdxArrayConstView<void*>::from_raw(arr_ptr);
    if (view.data() == nullptr || view.capacity() <= 0) {
        return 0;
    }
    return view.size();
}

void init_s6_control(uintptr_t exe_base, void* detour_fn, void** out_orig) {
    mts_install_detour(
        "S6Control_CollectRenderObjects",
        exe_base + 0x01dcbca0u,
        detour_fn,
        out_orig,
        s6_fixture_ns::kSigCollect12,
        sizeof(s6_fixture_ns::kSigCollect12));
}
"""


class Phase15TestFailure(AssertionError):
    pass


def fail(msg: str) -> None:
    raise Phase15TestFailure(msg)


def find_marker_line(source_text: str, marker: str) -> int:
    pat = re.compile(rf"(?<![A-Za-z0-9_]){re.escape(marker)}(?![A-Za-z0-9_])")
    for idx, ln in enumerate(source_text.splitlines(), start=1):
        if pat.search(ln):
            return idx
    fail(f"Marker '{marker}' not found in synthetic C++ fixture source")
    return -1


def write_lf(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    normalized = content.replace("\r\n", "\n").replace("\r", "\n")
    if not normalized.endswith("\n"):
        normalized += "\n"
    path.write_bytes(normalized.encode("utf-8"))


class HermeticWorkspace:
    """Self-contained temporary repo + compile_commands.json builder."""

    def __init__(
        self,
        root: Path,
        extractor_exe: Path,
        resource_dir: Optional[Path] = None,
    ) -> None:
        self.root = root
        self.extractor_exe = extractor_exe
        self.resource_dir = resource_dir
        self.abi_dir = root / "mt" / "abi"
        self.src_dir = root / "mt" / "src"
        self.sdk_inc_dir = root / "mt" / "sdk" / "include"
        self.sdk_gen_dir = root / "mt" / "sdk" / "generated"

        validate_abi.build_minimal_fixture_tree(self.abi_dir, self.src_dir)
        # Remove placeholder .cpp files from build_minimal_fixture_tree that individual tests manage,
        # keeping opt_s7m_colony.h as a header stub so candidate_consumers validation passes cleanly.
        for rel_cleanup in ("v314/opt_v314_render.cpp", "macos/opt_mac_render.cpp", "opt_s7m_colony.cpp"):
            p = self.src_dir / rel_cleanup
            if p.is_file():
                p.unlink()
        write_lf(self.src_dir / "opt_s7m_colony.h", "#pragma once\n// synthetic pending candidate consumer\n")

        write_lf(self.sdk_inc_dir / "mts_freestanding.h", FREESTANDING_STDINT_PRELUDE)
        write_lf(self.sdk_inc_dir / "mts_sdk" / "units.h", MOCK_SDK_UNITS_H)
        write_lf(self.sdk_inc_dir / "mts_sdk" / "array_view.h", MOCK_SDK_ARRAY_VIEW_H)
        write_lf(self.sdk_gen_dir / "win64_v462_9281" / "layouts.g.h", MOCK_GENERATED_V462_LAYOUTS_H)
        write_lf(self.src_dir / "mt_hook_mock.h", MOCK_MT_HOOK_DECLS_H)
        write_lf(self.src_dir / "macos" / "mac_hook_mock.h", MOCK_MAC_HOOK_DECLS_H)
        write_lf(self.src_dir / "opt_s6_render.cpp", DEFAULT_VALID_S6_CONTROL_CPP)

    def write_source(self, rel_under_src: str, content: str) -> Path:
        p = self.src_dir / rel_under_src
        write_lf(p, content)
        return p

    def write_census_baseline(
        self,
        enforced_scopes: Optional[List[Dict[str, Any]]] = None,
        deferred_typed_offsets: Optional[List[Dict[str, Any]]] = None,
    ) -> Path:
        scan_res = audit_raw_offsets.scan_codebase(self.root)
        doc = audit_raw_offsets.build_baseline_document(
            scan_res,
            existing_enforced_scopes=enforced_scopes or [],
            existing_deferred_typed_offsets=deferred_typed_offsets or [],
        )
        if deferred_typed_offsets is not None:
            doc["deferred_typed_offsets"] = deferred_typed_offsets
            # Sync per-file sdk_typed_unit_fingerprints to the approved deferred list!
            for f_rel, f_entry in doc.get("files", {}).items():
                approved_fps: Dict[str, int] = {}
                for d_it in deferred_typed_offsets:
                    if d_it.get("file") == f_rel:
                        fp = str(d_it.get("fingerprint") or "")
                        if fp:
                            approved_fps[fp] = approved_fps.get(fp, 0) + 1
                f_entry["sdk_typed_unit_fingerprints"] = approved_fps
                f_entry["counts"]["sdk_typed_unit_defs"] = sum(approved_fps.values())
        baseline_p = self.abi_dir / "census_baseline.json"
        write_lf(baseline_p, json.dumps(doc, indent=2, sort_keys=True))
        return baseline_p

    def write_compile_commands(
        self,
        cpp_files: Sequence[Path],
        target_triple: str = "x86_64-pc-windows-msvc",
    ) -> Path:
        entries: List[Dict[str, Any]] = []
        for cpp in cpp_files:
            args = [
                "clang++",
                "-std=c++20",
                "-O2",
                "-nostdlibinc",
                "-target",
                target_triple,
                f"-I{self.sdk_inc_dir.as_posix()}",
                f"-I{self.sdk_gen_dir.as_posix()}",
                f"-I{self.src_dir.as_posix()}",
                f"-I{(self.src_dir / 'macos').as_posix()}",
                "-c",
                cpp.as_posix(),
            ]
            entries.append(
                {
                    "directory": self.root.as_posix(),
                    "file": cpp.as_posix(),
                    "arguments": args,
                }
            )
        cc_path = self.root / "build_cc" / "compile_commands.json"
        write_lf(cc_path, json.dumps(entries, indent=2))
        return cc_path

    def run_extractor(self, cc_path: Path, json_out: Path) -> Tuple[subprocess.CompletedProcess[str], Dict[str, Any]]:
        cmd = [
            str(self.extractor_exe),
            "--compile-commands",
            str(cc_path),
            "--repo-root",
            str(self.root),
            "--json-out",
            str(json_out),
        ]
        if self.resource_dir is not None:
            cmd.extend(["--resource-dir", str(self.resource_dir)])
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
        doc: Dict[str, Any] = {}
        if json_out.is_file():
            try:
                doc = json.loads(json_out.read_text(encoding="utf-8"))
            except json.JSONDecodeError:
                doc = {}
        return proc, doc

    def run_reconciler(
        self,
        cc_path: Path,
        out_dir: Path,
        platform: str = "win64",
        targets: str = "win64_v462_9281",
        min_site_floor: int = 1,
        enforce_mandatory: bool = True,
    ) -> Tuple[subprocess.CompletedProcess[str], Dict[str, Any]]:
        cmd = [
            sys.executable,
            "-B",
            str(TOOLS_DIR / "reconcile_verifiers.py"),
            "--repo-root",
            str(self.root),
            "--platform",
            platform,
            "--targets",
            targets,
            "--min-site-floor",
            str(min_site_floor),
            "--compile-commands",
            str(cc_path),
            "--clang-extractor",
            str(self.extractor_exe),
            "--out-dir",
            str(out_dir),
        ]
        if self.resource_dir is not None:
            cmd.extend(["--resource-dir", str(self.resource_dir)])
        if enforce_mandatory:
            cmd.append("--enforce-mandatory")
        else:
            cmd.append("--no-enforce-mandatory")
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
        diff_doc: Dict[str, Any] = {}
        diff_p = out_dir / "reconciliation_diff.json"
        if diff_p.is_file():
            try:
                diff_doc = json.loads(diff_p.read_text(encoding="utf-8"))
            except json.JSONDecodeError:
                diff_doc = {}
        return proc, diff_doc


def _get_site(doc: Dict[str, Any], site_name: str) -> Dict[str, Any]:
    sites = doc.get("hook_patch_sites") or []
    for s in sites:
        if (s.get("site_name") or s.get("name")) == site_name:
            return s
    fail(f"Expected hook/patch site '{site_name}' not found in Clang AST report: {json.dumps(sites, indent=2)}")
    return {}


def _site_int_field(site: Dict[str, Any], field_name: str, site_name: str) -> int:
    v = site.get(field_name)
    if not isinstance(v, int) or isinstance(v, bool) or v <= 0:
        fail(
            f"Site '{site_name}' missing positive integer '{field_name}' "
            f"(got {v!r}): {site}"
        )
        return -1
    return v


def _read_clang_report(out_dir: Path) -> Dict[str, Any]:
    report_p = out_dir / "clang_ast_report.json"
    if not report_p.is_file():
        fail(f"Expected clang_ast_report.json in '{out_dir}', file missing!")
    try:
        doc = json.loads(report_p.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        fail(f"Unable to parse clang_ast_report.json in '{out_dir}': {exc}")
        return {}
    if not isinstance(doc, dict):
        fail(f"clang_ast_report.json root is not an object: {type(doc)}")
        return {}
    return doc


def _assert_clean_tu_parse(clang_doc: Dict[str, Any], diff_doc: Dict[str, Any], label: str) -> None:
    c_failed = int(clang_doc.get("compile_database", {}).get("failed_tus") or 0)
    d_failed = int(diff_doc.get("compile_database_audit", {}).get("failed_tus") or 0)
    if c_failed != 0 or d_failed != 0:
        fail(
            f"{label}: synthetic C++ TU had compile/parse errors (clang failed_tus={c_failed}, "
            f"reconciler failed_tus={d_failed}): {clang_doc.get('compile_database')}"
        )


def _assert_clang_site_rejected(
    clang_doc: Dict[str, Any],
    diff_doc: Dict[str, Any],
    site_name: str,
    *,
    expected_call_line: int,
    expected_diag_lines: Sequence[int],
    expected_reason_any: Sequence[str],
    require_failed: bool = False,
    expected_status: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Confirm that Clang AST/CFG ITSELF rejected `site_name` (never relying on
    legacy regex returning 0 sites), strictly separating `call_line` from
    `diagnostic_line` (never allowing `call_line` to satisfy a mutation/error
    line check or vice versa), verifying the diagnostic reason text, and
    confirming `reconciliation_diff.json` attributes the failure to
    `clang_ast_cfg` at `<file>:<diagnostic_line>` with matching explanation.
    """
    if not isinstance(expected_call_line, int) or isinstance(expected_call_line, bool) or expected_call_line <= 0:
        fail(f"_assert_clang_site_rejected requires expected_call_line > 0 for '{site_name}', got {expected_call_line!r}")

    exp_diag_set = {
        int(x)
        for x in expected_diag_lines
        if isinstance(x, int) and not isinstance(x, bool) and int(x) > 0
    }
    if not exp_diag_set:
        fail(f"_assert_clang_site_rejected called with empty expected_diag_lines for '{site_name}'")

    reason_tokens = [str(tok).strip().lower() for tok in expected_reason_any if str(tok).strip()]
    if not reason_tokens:
        fail(f"_assert_clang_site_rejected called with empty expected_reason_any for '{site_name}'")

    matching_sites = [
        s
        for s in (clang_doc.get("hook_patch_sites") or [])
        if isinstance(s, dict) and (s.get("site_name") or s.get("name")) == site_name
    ]
    if not matching_sites:
        fail(
            f"Expected site '{site_name}' in clang_ast_report.json hook_patch_sites, "
            f"found none: {json.dumps(clang_doc.get('hook_patch_sites') or [], indent=2)}"
        )

    if expected_status is not None:
        norm_exp_st = expected_status.strip().lower()
        if norm_exp_st not in ("failed", "needs_review"):
            fail(f"Invalid expected_status={expected_status!r} for '{site_name}'")
        allowed_statuses: Tuple[str, ...] = (norm_exp_st,)
    else:
        allowed_statuses = ("failed",) if require_failed else ("failed", "needs_review")

    discs = diff_doc.get("hook_patch_reconciliation", {}).get("discrepancies") or []

    for site in matching_sites:
        st = str(site.get("status") or "").strip().lower()
        if st == "verified":
            fail(f"Site '{site_name}' was unexpectedly marked 'verified' by Clang AST/CFG: {site}")
        if st not in allowed_statuses:
            fail(
                f"Site '{site_name}' expected Clang status in {allowed_statuses}, "
                f"got '{st}': {site}"
            )

        actual_call_line = _site_int_field(site, "call_line", site_name)
        if actual_call_line != expected_call_line:
            fail(
                f"Site '{site_name}' call_line={actual_call_line} != expected_call_line={expected_call_line}: {site}"
            )
        raw_line = site.get("line")
        if raw_line is not None and (
            not isinstance(raw_line, int) or isinstance(raw_line, bool) or raw_line != expected_call_line
        ):
            fail(
                f"Site '{site_name}' line={raw_line!r} != expected_call_line={expected_call_line}: {site}"
            )

        actual_diag_line = _site_int_field(site, "diagnostic_line", site_name)
        if actual_diag_line not in exp_diag_set:
            fail(
                f"Site '{site_name}' diagnostic_line={actual_diag_line} did not match "
                f"expected_diag_lines={sorted(exp_diag_set)} (call_line={actual_call_line}): {site}"
            )

        diag_text = str(site.get("diagnostic") or "").strip()
        if not diag_text:
            fail(f"Site '{site_name}' missing non-empty diagnostic message: {site}")
        if f":{actual_diag_line}:" not in diag_text:
            fail(
                f"Site '{site_name}' diagnostic string does not carry ':{actual_diag_line}:': {diag_text!r}"
            )
        diag_lower = diag_text.lower()
        if not any(tok in diag_lower for tok in reason_tokens):
            fail(
                f"Site '{site_name}' diagnostic {diag_text!r} did not match any expected reason in "
                f"{list(expected_reason_any)}"
            )

        expected_disc_cat = "clang_failed" if st == "failed" else "clang_needs_review"
        matching_discs = [
            d
            for d in discs
            if isinstance(d, dict)
            and d.get("site_name") == site_name
            and d.get("category") == expected_disc_cat
            and d.get("evidence_basis") == "clang_ast_cfg"
            and str(d.get("location") or "").endswith(f":{actual_diag_line}")
            and any(tok in str(d.get("explanation") or "").lower() for tok in reason_tokens)
        ]
        if not matching_discs:
            fail(
                f"reconciliation_diff.json missing '{expected_disc_cat}' discrepancy with "
                f"evidence_basis='clang_ast_cfg', location ending ':{actual_diag_line}', and reason in "
                f"{list(expected_reason_any)} for site '{site_name}': {json.dumps(discs, indent=2)}"
            )
    return matching_sites[0]


def _sha256_bytes_of_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            chunk = f.read(1 << 16)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _snapshot_tree_recursive(root_dir: Path) -> Tuple[Set[str], Dict[str, str]]:
    dirs: Set[str] = set()
    files_sha: Dict[str, str] = {}
    for p in sorted(root_dir.rglob("*")):
        rel = p.relative_to(root_dir).as_posix()
        if p.is_dir():
            dirs.add(rel)
        elif p.is_file():
            files_sha[rel] = _sha256_bytes_of_file(p)
    return dirs, files_sha


# ============================================================================
# 1. P1-01 Same-Name Local Constants (Paired + Order-Swapped)
# ============================================================================

def test_p1_01_same_name_local_constants(extractor_exe: Path, resource_dir: Optional[Path]) -> None:
    print("=== [1/10] P1-01: Same-Name Local Constants (Paired + Order-Swapped [A,B] & [B,A]) ===")
    fn_bad_a = (
        "void install_func_a_bad(uintptr_t exe_base, void* fn, void** orig) {\n"
        "    constexpr size_t kLen = 5u; // MARK:A_LEN\n"
        '    mts_install_detour("P101_BadSiteA", exe_base + 0x002ee290u, fn, orig, kSigP101, kLen); // MARK:A_CALL\n'
        "}\n"
    )
    fn_good_b = (
        "void install_func_b_good(uintptr_t exe_base, void* fn, void** orig) {\n"
        "    constexpr size_t kLen = 12u; // MARK:B_LEN\n"
        '    mts_install_detour("P101_GoodSiteB", exe_base + 0x002ee320u, fn, orig, kSigP101, kLen); // MARK:B_CALL\n'
        "}\n"
    )
    fn_good_a_ctrl = (
        "void install_func_a_good(uintptr_t exe_base, void* fn, void** orig) {\n"
        "    constexpr size_t kLen = 12u; // MARK:ACTRL_LEN\n"
        '    mts_install_detour("P101_GoodSiteA", exe_base + 0x002ee290u, fn, orig, kSigP101, kLen); // MARK:ACTRL_CALL\n'
        "}\n"
    )
    header_part = (
        '#include "mt_hook_mock.h"\n'
        "namespace {\n"
        "constexpr uint8_t kSigP101[12] = {\n"
        "    0x48, 0x89, 0x5c, 0x24, 0x10, 0x55, 0x56, 0x57, 0x41, 0x54, 0x41, 0x55\n"
        "};\n"
        "} // namespace\n\n"
    )

    for order_label, body_text in (
        ("order_A_then_B", header_part + fn_bad_a + "\n" + fn_good_b),
        ("order_B_then_A", header_part + fn_good_b + "\n" + fn_bad_a),
    ):
        with tempfile.TemporaryDirectory(prefix=f"mts_p101_{order_label}_") as tmp:
            ws = HermeticWorkspace(Path(tmp), extractor_exe, resource_dir)
            s6_cpp = ws.src_dir / "opt_s6_render.cpp"
            fix_cpp = ws.write_source("opt_p101_fixture.cpp", body_text)
            ws.write_census_baseline()
            cc = ws.write_compile_commands([s6_cpp, fix_cpp])

            proc, doc = ws.run_extractor(cc, Path(tmp) / "clang_out.json")
            if proc.returncode != 0:
                fail(f"P1-01 ({order_label}) extractor unexpectedly failed TU parse (rc={proc.returncode}): {proc.stderr}")
            if int(doc.get("compile_database", {}).get("failed_tus") or 0) != 0:
                fail(f"P1-01 ({order_label}) had unexpected failed_tus != 0: {doc.get('compile_database')}")

            ln_a_len = find_marker_line(body_text, "MARK:A_LEN")
            ln_a_call = find_marker_line(body_text, "MARK:A_CALL")
            ln_b_call = find_marker_line(body_text, "MARK:B_CALL")

            site_b = _get_site(doc, "P101_GoodSiteB")
            site_a = _get_site(doc, "P101_BadSiteA")

            if site_b.get("status") != "verified":
                fail(f"P1-01 ({order_label}): GoodSiteB should be 'verified', got {site_b}")
            b_call = _site_int_field(site_b, "call_line", "P101_GoodSiteB")
            b_diag = _site_int_field(site_b, "diagnostic_line", "P101_GoodSiteB")
            if b_call != ln_b_call or b_diag != ln_b_call:
                fail(
                    f"P1-01 ({order_label}): GoodSiteB expected call_line==diagnostic_line=={ln_b_call}, "
                    f"got call_line={b_call}, diagnostic_line={b_diag}"
                )
            if str(site_b.get("diagnostic") or "").strip():
                fail(f"P1-01 ({order_label}): verified GoodSiteB had unexpected diagnostic: {site_b}")

            if site_a.get("status") != "failed":
                fail(f"P1-01 ({order_label}): BadSiteA (kLen=5) should be 'failed', got {site_a}")
            a_call = _site_int_field(site_a, "call_line", "P101_BadSiteA")
            a_diag = _site_int_field(site_a, "diagnostic_line", "P101_BadSiteA")
            if a_call != ln_a_call:
                fail(
                    f"P1-01 ({order_label}): BadSiteA expected call_line={ln_a_call}, got {a_call}"
                )
            if a_diag not in (ln_a_call, ln_a_len):
                fail(
                    f"P1-01 ({order_label}): BadSiteA diagnostic_line={a_diag} did not match "
                    f"A's length/call lines ({ln_a_len}, {ln_a_call})"
                )
            if ln_b_call in (a_call, a_diag):
                fail(f"P1-01 ({order_label}): BadSiteA collided with Function B's line {ln_b_call}!")
            a_diag_msg = str(site_a.get("diagnostic") or "").lower()
            if "passed length 5 != expected signature array length 12b" not in a_diag_msg:
                fail(
                    f"P1-01 ({order_label}): BadSiteA diagnostic missing exact length-mismatch reason: {site_a}"
                )

            rec_proc, diff_doc = ws.run_reconciler(cc, Path(tmp) / "reports", min_site_floor=2)
            if rec_proc.returncode == 0:
                fail(f"P1-01 ({order_label}): reconcile_verifiers.py --enforce-mandatory unexpectedly passed!")
            if diff_doc.get("overall_status") != "failed":
                fail(f"P1-01 ({order_label}): reconciliation_diff.json should report overall_status='failed'")

    # Positive paired control: both functions declare `constexpr size_t kLen = 12u;` -> MUST PASS
    with tempfile.TemporaryDirectory(prefix="mts_p101_positive_") as tmp:
        ws = HermeticWorkspace(Path(tmp), extractor_exe, resource_dir)
        s6_cpp = ws.src_dir / "opt_s6_render.cpp"
        pos_src = header_part + fn_good_a_ctrl + "\n" + fn_good_b
        fix_cpp = ws.write_source("opt_p101_fixture.cpp", pos_src)
        ws.write_census_baseline()
        cc = ws.write_compile_commands([s6_cpp, fix_cpp])
        rec_proc, diff_doc = ws.run_reconciler(cc, Path(tmp) / "reports", min_site_floor=3)
        if rec_proc.returncode != 0 or diff_doc.get("overall_status") != "passed":
            fail(
                f"P1-01 positive paired control unexpectedly failed (rc={rec_proc.returncode}):\n"
                f"{rec_proc.stdout}\n{rec_proc.stderr}"
            )

    print("  [PASS] P1-01 verified in [A, B], swapped [B, A], and positive control with exact line numbers.")


# ============================================================================
# 2. P1-02 Table Item Modified Before Call (3-Way Paired + macOS 5-arg range-for)
# ============================================================================

def test_p1_02_table_item_modified_before_call(extractor_exe: Path, resource_dir: Optional[Path]) -> None:
    print("=== [2/10] P1-02: Table Item Modified Before Call (3-Way Paired + macOS Range-For Copy) ===")
    common_prefix = (
        '#include "mt_hook_mock.h"\n'
        "struct RefSpec {\n"
        "    const char*    name;\n"
        "    uint32_t       rva;\n"
        "    const uint8_t* expected_sig;\n"
        "    size_t         sig_len;\n"
        "};\n"
        "constexpr uint8_t kGoodSig12[12] = {\n"
        "    0x48, 0x89, 0x5c, 0x24, 0x08, 0x57, 0x48, 0x83, 0xec, 0x20, 0x48, 0x8b\n"
        "};\n"
        "constexpr uint8_t kWrongSig12[12] = {\n"
        "    0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90\n"
        "};\n"
        "static constexpr RefSpec kTable[1] = {\n"
        '    {"P102_TableSite", 0x002ee400u, kGoodSig12, sizeof(kGoodSig12)},\n'
        "};\n"
        "extern void external_mutate(RefSpec* s);\n\n"
    )

    cases: List[Tuple[str, str, str, bool, Optional[str], str]] = [
        (
            "pair1_const_ref",
            common_prefix
            + "void install_p102(uintptr_t exe_base, void* fn, void** orig) {\n"
            + "    const RefSpec& s = kTable[0];\n"
            + "    mts_install_detour(s.name, exe_base + s.rva, fn, orig, s.expected_sig, s.sig_len); // MARK:CALL\n"
            + "}\n",
            "verified",
            True,
            None,
            "",
        ),
        (
            "pair2_unmodified_copy",
            common_prefix
            + "void install_p102(uintptr_t exe_base, void* fn, void** orig) {\n"
            + "    RefSpec s = kTable[0];\n"
            + "    mts_install_detour(s.name, exe_base + s.rva, fn, orig, s.expected_sig, s.sig_len); // MARK:CALL\n"
            + "}\n",
            "verified",
            True,
            None,
            "",
        ),
        (
            "pair3a_mutated_sig_and_len",
            common_prefix
            + "void install_p102(uintptr_t exe_base, void* fn, void** orig) {\n"
            + "    RefSpec s = kTable[0];\n"
            + "    s.expected_sig = kWrongSig12; // MARK:MUT_SIG\n"
            + "    s.sig_len = 5u; // MARK:MUT_LEN\n"
            + "    mts_install_detour(s.name, exe_base + s.rva, fn, orig, s.expected_sig, s.sig_len); // MARK:CALL\n"
            + "}\n",
            "failed",
            False,
            "MARK:MUT_SIG",
            "mutated expected_sig before call",
        ),
        (
            "pair3a_mutated_sig_only",
            common_prefix
            + "void install_p102(uintptr_t exe_base, void* fn, void** orig) {\n"
            + "    RefSpec s = kTable[0];\n"
            + "    s.expected_sig = kWrongSig12; // MARK:MUT_SIG\n"
            + "    mts_install_detour(s.name, exe_base + s.rva, fn, orig, s.expected_sig, s.sig_len); // MARK:CALL\n"
            + "}\n",
            "failed",
            False,
            "MARK:MUT_SIG",
            "mutated expected_sig before call",
        ),
        (
            "pair3b_unknown_external_mutate",
            common_prefix
            + "void install_p102(uintptr_t exe_base, void* fn, void** orig) {\n"
            + "    RefSpec s = kTable[0];\n"
            + "    external_mutate(&s); // MARK:MUT_EXT\n"
            + "    mts_install_detour(s.name, exe_base + s.rva, fn, orig, s.expected_sig, s.sig_len); // MARK:CALL\n"
            + "}\n",
            "needs_review",
            False,
            "MARK:MUT_EXT",
            "may be mutated or escaped before detour call",
        ),
    ]

    for label, src_code, exp_status, exp_reconcile_pass, diag_marker, exp_reason in cases:
        with tempfile.TemporaryDirectory(prefix=f"mts_p102_{label}_") as tmp:
            ws = HermeticWorkspace(Path(tmp), extractor_exe, resource_dir)
            s6_cpp = ws.src_dir / "opt_s6_render.cpp"
            fix_cpp = ws.write_source("opt_p102_fixture.cpp", src_code)
            ws.write_census_baseline()
            cc = ws.write_compile_commands([s6_cpp, fix_cpp])

            proc, doc = ws.run_extractor(cc, Path(tmp) / "clang_out.json")
            if proc.returncode != 0 or int(doc.get("compile_database", {}).get("failed_tus") or 0) != 0:
                fail(f"P1-02 ({label}): C++ TU failed to parse cleanly (rc={proc.returncode}): {proc.stderr}")

            site = _get_site(doc, "P102_TableSite")
            if site.get("status") != exp_status:
                fail(f"P1-02 ({label}): expected status '{exp_status}', got {site}")

            ln_call = find_marker_line(src_code, "MARK:CALL")
            got_call = _site_int_field(site, "call_line", "P102_TableSite")
            got_diag = _site_int_field(site, "diagnostic_line", "P102_TableSite")
            if got_call != ln_call:
                fail(f"P1-02 ({label}): call_line={got_call} != MARK:CALL={ln_call}: {site}")
            exp_diag_ln = find_marker_line(src_code, diag_marker) if diag_marker is not None else ln_call
            if got_diag != exp_diag_ln:
                fail(f"P1-02 ({label}): diagnostic_line={got_diag} != expected {exp_diag_ln}: {site}")

            rec_proc, diff_doc = ws.run_reconciler(cc, Path(tmp) / "reports", min_site_floor=2)
            if exp_reconcile_pass:
                if rec_proc.returncode != 0:
                    fail(f"P1-02 ({label}): reconciler unexpectedly failed: {rec_proc.stdout}\n{rec_proc.stderr}")
            else:
                if rec_proc.returncode == 0:
                    fail(
                        f"P1-02 ({label}): reconciler --enforce-mandatory unexpectedly PASSED on status='{exp_status}'!"
                    )
                _assert_clang_site_rejected(
                    doc,
                    diff_doc,
                    "P102_TableSite",
                    expected_call_line=ln_call,
                    expected_diag_lines=[exp_diag_ln],
                    expected_reason_any=(exp_reason,),
                    expected_status=exp_status,
                )

    # macOS 5-arg range-for copy mutation (`opt_mac_popmod.cpp` pattern)
    mac_prefix = (
        '#include "mac_hook_mock.h"\n'
        "namespace mts::mac {\n"
        "constexpr uintptr_t kRvaReader0 = 0x002c5120u;\n"
        "constexpr uint8_t kGoodArmSig12[12] = {\n"
        "    0xFF, 0x83, 0x02, 0xD1, 0xFA, 0x67, 0x05, 0xA9, 0xF8, 0x5F, 0x06, 0xA9\n"
        "};\n"
        "constexpr uint8_t kWrongArmSig12[12] = {\n"
        "    0x1F, 0x20, 0x03, 0xD5, 0x1F, 0x20, 0x03, 0xD5, 0x1F, 0x20, 0x03, 0xD5\n"
        "};\n"
        "struct ReaderSpec {\n"
        "    const char*    name;\n"
        "    uintptr_t      rva;\n"
        "    const uint8_t* sig;\n"
        "};\n"
        "static constexpr ReaderSpec kReaders[1] = {\n"
        '    {"MacPopMod_TooltipReader0", kRvaReader0, kGoodArmSig12},\n'
        "};\n"
    )
    for mac_label, loop_body, exp_mac_status, exp_mac_pass in (
        (
            "mac_range_for_const_ref_ok",
            "void init_mac_popmod(const MacContext& ctx, void* fn, void** orig) {\n"
            "    for (const ReaderSpec& rs : kReaders) {\n"
            "        ctx.install_detour(rs.name, ctx.exe_base + rs.rva, rs.sig, fn, orig); // MARK:MAC_CALL\n"
            "    }\n"
            "}\n}\n",
            "verified",
            True,
        ),
        (
            "mac_range_for_copy_mutated",
            "void init_mac_popmod(const MacContext& ctx, void* fn, void** orig) {\n"
            "    for (ReaderSpec rs : kReaders) {\n"
            "        rs.sig = kWrongArmSig12; // MARK:MAC_MUT\n"
            "        ctx.install_detour(rs.name, ctx.exe_base + rs.rva, rs.sig, fn, orig); // MARK:MAC_CALL\n"
            "    }\n"
            "}\n}\n",
            "failed",
            False,
        ),
    ):
        with tempfile.TemporaryDirectory(prefix=f"mts_p102_{mac_label}_") as tmp:
            ws = HermeticWorkspace(Path(tmp), extractor_exe, resource_dir)
            full_mac_src = mac_prefix + loop_body
            mac_cpp = ws.write_source("macos/opt_mac_popmod.cpp", full_mac_src)
            ws.write_census_baseline()
            cc = ws.write_compile_commands([mac_cpp], target_triple="arm64-apple-macosx14.0.0")

            proc, doc = ws.run_extractor(cc, Path(tmp) / "clang_mac.json")
            if proc.returncode != 0 or int(doc.get("compile_database", {}).get("failed_tus") or 0) != 0:
                fail(f"P1-02 ({mac_label}) failed arm64 AST parse (rc={proc.returncode}): {proc.stderr}")

            site = _get_site(doc, "MacPopMod_TooltipReader0")
            if site.get("status") != exp_mac_status:
                fail(f"P1-02 ({mac_label}): expected '{exp_mac_status}', got {site}")

            rec_proc, mac_diff = ws.run_reconciler(
                cc,
                Path(tmp) / "reports_mac",
                platform="macos-arm64",
                targets="macos_arm64_v462_9281",
                min_site_floor=1,
            )
            ln_mac_call = find_marker_line(full_mac_src, "MARK:MAC_CALL")
            if exp_mac_pass:
                if rec_proc.returncode != 0:
                    fail(f"P1-02 ({mac_label}) reconciler unexpectedly failed: {rec_proc.stderr}")
                if _site_int_field(site, "call_line", "MacPopMod_TooltipReader0") != ln_mac_call:
                    fail(f"P1-02 ({mac_label}) unexpected call_line: {site}")
            else:
                if rec_proc.returncode == 0:
                    fail(f"P1-02 ({mac_label}) reconciler unexpectedly passed on mutated range-for copy!")
                ln_mac_mut = find_marker_line(full_mac_src, "MARK:MAC_MUT")
                _assert_clang_site_rejected(
                    doc,
                    mac_diff,
                    "MacPopMod_TooltipReader0",
                    expected_call_line=ln_mac_call,
                    expected_diag_lines=[ln_mac_mut],
                    expected_reason_any=("mutated expected_sig before call",),
                    require_failed=True,
                )

    print("  [PASS] P1-02 verified across all 3 Win64 pairs (const&, copy, mutated/escaped) + macOS range-for copy.")


# ============================================================================
# 3. P2-01 Loop Coverage (4-Way Paired on 2-Row Table)
# ============================================================================

def test_p2_01_loop_coverage(extractor_exe: Path, resource_dir: Optional[Path]) -> None:
    print("=== [3/10] P2-01: Loop Coverage (4-Way Paired on 2-Row Table) ===")
    tbl_prefix = (
        '#include "mt_hook_mock.h"\n'
        "struct LoopSpec {\n"
        "    const char*    name;\n"
        "    uint32_t       rva;\n"
        "    const uint8_t* sig;\n"
        "    size_t         len;\n"
        "};\n"
        "constexpr uint8_t kLoopSigA[12] = {\n"
        "    0x48, 0x89, 0x5c, 0x24, 0x08, 0x57, 0x48, 0x83, 0xec, 0x20, 0x48, 0x8b\n"
        "};\n"
        "constexpr uint8_t kLoopSigB[12] = {\n"
        "    0x40, 0x53, 0x48, 0x83, 0xec, 0x20, 0x48, 0x8b, 0xd9, 0x48, 0x83, 0xf9\n"
        "};\n"
        "static constexpr LoopSpec kTwoRowTable[2] = {\n"
        '    {"P201_Row0", 0x002ee500u, kLoopSigA, 12u}, // MARK:ROW0\n'
        '    {"P201_Row1", 0x002ee540u, kLoopSigB, 12u}, // MARK:ROW1\n'
        "};\n"
        "extern size_t get_dynamic_limit();\n\n"
    )

    loop_cases = [
        (
            "full_loop",
            "for (size_t i = 0; i < 2; ++i)",
            [0, 1],
            [],
            "verified",
            True,
        ),
        (
            "stride_2_loop",
            "for (size_t i = 0; i < 2; i += 2)",
            [0],
            [1],
            "failed",
            False,
        ),
        (
            "short_upper_bound",
            "for (size_t i = 0; i < 1; ++i)",
            [0],
            [1],
            "failed",
            False,
        ),
        (
            "unknown_dynamic_bound",
            "const size_t dynamic_limit = get_dynamic_limit();\n    for (size_t i = 0; i < dynamic_limit; ++i)",
            [],
            [0, 1],
            "needs_review",
            False,
        ),
    ]

    for label, for_hdr, exp_covered, exp_uncovered, exp_tbl_status, exp_pass in loop_cases:
        src_code = (
            tbl_prefix
            + "void install_p201(uintptr_t exe_base, void* fn, void** orig) {\n"
            + f"    {for_hdr} {{\n"
            + "        const LoopSpec& s = kTwoRowTable[i];\n"
            + "        mts_install_detour(s.name, exe_base + s.rva, fn, orig, s.sig, s.len); // MARK:LOOP_CALL\n"
            + "    }\n"
            + "}\n"
        )
        with tempfile.TemporaryDirectory(prefix=f"mts_p201_{label}_") as tmp:
            ws = HermeticWorkspace(Path(tmp), extractor_exe, resource_dir)
            s6_cpp = ws.src_dir / "opt_s6_render.cpp"
            fix_cpp = ws.write_source("opt_p201_fixture.cpp", src_code)
            ws.write_census_baseline()
            cc = ws.write_compile_commands([s6_cpp, fix_cpp])

            proc, doc = ws.run_extractor(cc, Path(tmp) / "clang_p201.json")
            if proc.returncode != 0 or int(doc.get("compile_database", {}).get("failed_tus") or 0) != 0:
                fail(f"P2-01 ({label}) failed AST parse (rc={proc.returncode}): {proc.stderr}")

            tables = [
                t
                for t in (doc.get("table_declarations") or [])
                if (t.get("table_name") or t.get("name")) == "kTwoRowTable"
            ]
            if len(tables) != 1:
                fail(f"P2-01 ({label}): expected kTwoRowTable in table_declarations, got {doc.get('table_declarations')}")
            tbl = tables[0]
            got_cov = sorted(int(x) for x in (tbl.get("covered_rows") or []))
            raw_uncov = tbl.get("uncovered_rows") or []
            got_uncov = sorted(
                int(x.get("row_index", x.get("index"))) if isinstance(x, dict) else int(x)
                for x in raw_uncov
            )

            if got_cov != exp_covered:
                fail(f"P2-01 ({label}): expected covered_rows={exp_covered}, got {got_cov} (table={tbl})")
            if got_uncov != exp_uncovered:
                fail(f"P2-01 ({label}): expected uncovered_rows={exp_uncovered}, got {got_uncov} (table={tbl})")
            if label == "unknown_dynamic_bound" and tbl.get("status") != "needs_review":
                fail(f"P2-01 ({label}): dynamic bound must have status='needs_review', got {tbl}")

            row1_line = find_marker_line(src_code, "MARK:ROW1")
            if 1 in exp_uncovered and label in ("stride_2_loop", "short_upper_bound"):
                # Verify row 1's exact declaration line is carried in table metadata or uncovered diagnostic
                found_row1_line = False
                for u_item in raw_uncov:
                    if isinstance(u_item, dict) and int(u_item.get("line") or 0) == row1_line:
                        found_row1_line = True
                for r_item in (tbl.get("rows") or []):
                    if isinstance(r_item, dict) and int(r_item.get("row_index", r_item.get("index", -1))) == 1:
                        if int(r_item.get("line") or 0) == row1_line:
                            found_row1_line = True
                for s_item in (doc.get("hook_patch_sites") or []):
                    if (s_item.get("site_name") or s_item.get("name")) == "P201_Row1" and int(s_item.get("line") or 0) == row1_line:
                        found_row1_line = True
                if f":{row1_line}" in str(tbl.get("diagnostic") or ""):
                    found_row1_line = True
                if not found_row1_line:
                    fail(
                        f"P2-01 ({label}): missing exact row 1 line {row1_line} in table/site diagnostics: "
                        f"table={tbl}, sites={doc.get('hook_patch_sites')}"
                    )

            rec_proc, diff_doc = ws.run_reconciler(cc, Path(tmp) / "reports", min_site_floor=2)
            if exp_pass and rec_proc.returncode != 0:
                fail(f"P2-01 ({label}): full loop reconciler unexpectedly failed: {rec_proc.stderr}")
            if not exp_pass:
                if rec_proc.returncode == 0:
                    fail(f"P2-01 ({label}): reconciler --enforce-mandatory unexpectedly passed!")
                if label in ("stride_2_loop", "short_upper_bound"):
                    diff_text = json.dumps(diff_doc)
                    if f"opt_p201_fixture.cpp:{row1_line}" not in diff_text:
                        fail(
                            f"P2-01 ({label}): expected opt_p201_fixture.cpp:{row1_line} in reconciliation_diff.json, "
                            f"got {diff_doc.get('hook_patch_reconciliation', {}).get('discrepancies')}"
                        )

    print("  [PASS] P2-01 verified across full loop, stride-2, short upper bound, and dynamic upper bound.")


# ============================================================================
# 4. P2-02 Type-Cast & Alias Offsets on S6 Embedded Array Entry
# ============================================================================

def test_p2_02_typed_offsets_and_aliases(extractor_exe: Path, resource_dir: Optional[Path]) -> None:
    print("=== [4/10] P2-02: Type-Cast & Alias Offsets on S6 Embedded Array Entry (0x160 vs 0x168) ===")
    alias_hdr = (
        "#pragma once\n"
        '#include "mts_sdk/units.h"\n'
        "namespace s6_alias_ns {\n"
        "using MyByteOff = ::mts::sdk::ByteOffset;\n"
        "} // namespace s6_alias_ns\n"
    )

    def _build_s6_source(offset_stmt_lines: str) -> str:
        return (
            '#include "mt_hook_mock.h"\n'
            '#include "mts_sdk/array_view.h"\n'
            '#include "win64_v462_9281/layouts.g.h"\n'
            '#include "s6_alias.h"\n\n'
            "namespace {\n"
            "using V462PdxArrayLayout = ::mts::sdk::gen::win64_v462_9281::CPdxArrayHeaderLayout;\n"
            "template <typename ElemT>\n"
            "using V462PdxArrayConstView = ::mts::sdk::PdxArrayConstView<ElemT, V462PdxArrayLayout>;\n"
            "constexpr uint8_t kSigS6Gui12[12] = {\n"
            "    0x48, 0x89, 0x5c, 0x24, 0x08, 0x57, 0x48, 0x83, 0xec, 0x20, 0x48, 0x8b\n"
            "};\n"
            "} // namespace\n\n"
            "int32_t s6_carray_push_fast(const void* arr_ptr) {\n"
            "    const auto arr_view = V462PdxArrayConstView<void*>::from_raw(arr_ptr);\n"
            "    if (arr_view.size() < arr_view.capacity() && arr_view.data() != nullptr) {\n"
            "        return arr_view.size();\n"
            "    }\n"
            "    return 0;\n"
            "}\n\n"
            'extern "C" void* s6_gui_update_elements_entry(void* gui_self) {\n'
            "    if (!gui_self) return nullptr;\n"
            f"{offset_stmt_lines}\n"
            "    auto* const* const elems = elems_view.data();\n"
            "    const int32_t count = elems_view.size();\n"
            "    const int32_t cap = elems_view.capacity();\n"
            "    if (!elems || count <= 0 || cap <= 0) return nullptr;\n"
            "    return const_cast<uint8_t*>(elems[0]);\n"
            "}\n\n"
            "void init_opt_s6_render(uintptr_t exe_base, void* fn, void** orig) {\n"
            '    mts_install_detour("S6R3b_GuiUpdateElements", exe_base + 0x01dcf98eu, fn, orig, kSigS6Gui12, 12u);\n'
            "}\n"
        )

    forms_templates = [
        (
            "named_decl",
            "    constexpr ::mts::sdk::ByteOffset kOff{{{HEX}u}}; // MARK:OFF_LINE\n"
            "    const auto elems_view = V462PdxArrayConstView<uint8_t* const>::from_embedded(gui_self, kOff);",
        ),
        (
            "auto_decl",
            "    constexpr auto kOff = ::mts::sdk::ByteOffset{{{HEX}u}}; // MARK:OFF_LINE\n"
            "    const auto elems_view = V462PdxArrayConstView<uint8_t* const>::from_embedded(gui_self, kOff);",
        ),
        (
            "temporary_ctor",
            "    const auto elems_view = V462PdxArrayConstView<uint8_t* const>::from_embedded(\n"
            "        gui_self, ::mts::sdk::ByteOffset{{{HEX}u}}); // MARK:OFF_LINE",
        ),
        (
            "static_cast",
            "    const auto elems_view = V462PdxArrayConstView<uint8_t* const>::from_embedded(\n"
            "        gui_self, static_cast<::mts::sdk::ByteOffset>({HEX}u)); // MARK:OFF_LINE",
        ),
        (
            "cross_header_alias",
            "    constexpr s6_alias_ns::MyByteOff kOff{{{HEX}u}}; // MARK:OFF_LINE\n"
            "    const auto elems_view = V462PdxArrayConstView<uint8_t* const>::from_embedded(\n"
            "        gui_self, kOff);",
        ),
        (
            "cross_header_alias_static_cast",
            "    const auto elems_view = V462PdxArrayConstView<uint8_t* const>::from_embedded(\n"
            "        gui_self, static_cast<s6_alias_ns::MyByteOff>({HEX}u)); // MARK:OFF_LINE",
        ),
    ]

    approved_deferred = [
        {
            "file": "mt/src/opt_s6_render.cpp",
            "fingerprint": "sdk_unit:s6_gui_update_elements_entry:ByteOffset:kV462GuiElementsArrayOff=0x160",
            "function": "s6_gui_update_elements_entry",
            "hex_value": "0x160",
            "int_value": 352,
            "name": "kV462GuiElementsArrayOff",
            "reason": "Deferred CGui.m_Elements embedded array member offset pending Phase 3 CGuiLayout migration",
            "unit_type": "ByteOffset",
        }
    ]
    enforced_s6 = [
        {
            "access": "any",
            "file": "mt/src/opt_s6_render.cpp",
            "forbid_raw_offsets": [8, 16, 20, 360, 372],
            "function": "s6_gui_update_elements_entry",
            "reason": "Phase 1 embedded CPdxArrayHeader read-only pilot (from_embedded +0x160)",
        }
    ]

    for hex_str, exp_int, expect_pass in (("0x160", 352, True), ("0x168", 360, False)):
        for form_name, tpl in forms_templates:
            stmt = tpl.format(HEX=hex_str)
            s6_src = _build_s6_source(stmt)
            off_line = find_marker_line(s6_src, "MARK:OFF_LINE")

            with tempfile.TemporaryDirectory(prefix=f"mts_p202_{form_name}_{hex_str}_") as tmp:
                ws = HermeticWorkspace(Path(tmp), extractor_exe, resource_dir)
                ws.write_source("s6_alias.h", alias_hdr)
                s6_cpp = ws.write_source("opt_s6_render.cpp", s6_src)
                colony_cpp = ws.write_source(
                    "opt_s7m_colony.cpp",
                    '#include "mt_hook_mock.h"\n'
                    "constexpr uint8_t kColSig[12] = {0x48,0x89,0x5c,0x24,0x08,0x57,0x48,0x83,0xec,0x20,0x48,0x8b};\n"
                    "void init_col(uintptr_t b, void* f, void** o) {\n"
                    '    mts_install_detour("S7M_ColonyControl", b + 0x006a2570u, f, o, kColSig, 12u);\n'
                    "}\n",
                )
                ws.write_census_baseline(
                    enforced_scopes=enforced_s6,
                    deferred_typed_offsets=approved_deferred,
                )
                cc = ws.write_compile_commands([s6_cpp, colony_cpp])

                proc, doc = ws.run_extractor(cc, Path(tmp) / "clang_p202.json")
                if proc.returncode != 0 or int(doc.get("compile_database", {}).get("failed_tus") or 0) != 0:
                    fail(f"P2-02 ({form_name}, {hex_str}) failed AST parse: {proc.stderr}")

                hw_list = doc.get("handwritten_sdk_offsets") or []
                if len(hw_list) != 1:
                    fail(
                        f"P2-02 ({form_name}, {hex_str}): expected exactly 1 handwritten_sdk_offsets entry "
                        f"(0 from CPdxArrayHeaderLayout), got {len(hw_list)}: {hw_list}"
                    )
                hw = hw_list[0]
                if (hw.get("unit_type") or hw.get("unit")) != "ByteOffset":
                    fail(f"P2-02 ({form_name}, {hex_str}): expected unit_type='ByteOffset', got {hw}")
                if hw.get("int_value") != exp_int or str(hw.get("hex_value") or "").lower() != hex_str:
                    fail(f"P2-02 ({form_name}, {hex_str}): expected {exp_int} ({hex_str}), got {hw}")
                if int(hw.get("line") or 0) != off_line:
                    fail(f"P2-02 ({form_name}, {hex_str}): expected line {off_line}, got {hw.get('line')} ({hw})")

                # Generated CPdxArrayHeaderLayout constants must appear in sdk_layout_usages, NEVER handwritten!
                usages = doc.get("sdk_layout_usages") or []
                usages_blob = json.dumps(usages)
                for req_k in ("Data", "Capacity", "Size"):
                    if req_k.lower() not in usages_blob.lower():
                        fail(
                            f"P2-02 ({form_name}, {hex_str}): missing CPdxArrayHeaderLayout::{req_k} in "
                            f"sdk_layout_usages: {usages}"
                        )

                rec_proc, diff_doc = ws.run_reconciler(cc, Path(tmp) / "reports", min_site_floor=2)
                if expect_pass:
                    if rec_proc.returncode != 0 or diff_doc.get("overall_status") != "passed":
                        fail(
                            f"P2-02 ({form_name}, {hex_str}) unexpectedly failed reconciliation:\n"
                            f"{rec_proc.stdout}\n{rec_proc.stderr}"
                        )
                else:
                    if rec_proc.returncode == 0 or diff_doc.get("overall_status") != "failed":
                        fail(f"P2-02 ({form_name}, {hex_str}) wrong offset 0x168 unexpectedly PASSED reconciliation!")
                    abi_discs = diff_doc.get("abi_and_sdk_offset_reconciliation", {}).get("discrepancies") or []
                    expected_loc = f"mt/src/opt_s6_render.cpp:{off_line}"
                    if not any(d.get("location") == expected_loc and str(d.get("disposition", "")).startswith("blocking_") for d in abi_discs):
                        fail(
                            f"P2-02 ({form_name}, {hex_str}): expected blocking diagnostic at {expected_loc}, "
                            f"got {abi_discs}"
                        )

    print("  [PASS] P2-02 verified across all 4 C++ forms + cross-header alias at 0x160 (pass) and 0x168 (fail).")


# ============================================================================
# 5. P2-03 Indirect Writes & Unknown Address Escape (macOS arm64)
# ============================================================================

def test_p2_03_indirect_writes_and_address_escape(extractor_exe: Path, resource_dir: Optional[Path]) -> None:
    print("=== [5/10] P2-03: Indirect Writes & Unknown Address Escape (-target arm64-apple-macosx14.0.0) ===")
    mac_sched_src = (
        '#include "mac_hook_mock.h"\n'
        "namespace mts::mac {\n"
        "struct MockAtomicU8 {\n"
        "    uint8_t val;\n"
        "    uint8_t load(int order = 0) const noexcept { (void)order; return val; }\n"
        "    void store(uint8_t v, int order = 0) noexcept { (void)order; val = v; }\n"
        "};\n"
        "struct MacWakeSyncCallbacks {\n"
        "    void (*mtx_lock)(void*);\n"
        "    void (*mtx_unlock)(void*);\n"
        "};\n"
        "namespace mac_sched_off {\n"
        "inline constexpr size_t kWaitSlotMutexOff    = 0x40u;\n"
        "inline constexpr size_t kWaitSlotStateOff    = 0x80u;\n"
        "inline constexpr size_t kReadOnlyControlOff  = 0xc0u;\n"
        "} // namespace mac_sched_off\n\n"
        "constexpr uint8_t kSchedSig12[12] = {\n"
        "    0xFF, 0x83, 0x02, 0xD1, 0xFA, 0x67, 0x05, 0xA9, 0xF8, 0x5F, 0x06, 0xA9\n"
        "};\n\n"
        "bool wake_slot_repro(uint8_t* slot, const MacWakeSyncCallbacks& cb) noexcept {\n"
        "    cb.mtx_lock(slot + mac_sched_off::kWaitSlotMutexOff); // MARK:ESCAPE_LOCK\n"
        "    auto* state_ptr = reinterpret_cast<MockAtomicU8*>(slot + mac_sched_off::kWaitSlotStateOff); // MARK:STATE_DECL\n"
        "    const uint8_t prev = state_ptr->load(); // MARK:STATE_LOAD\n"
        "    state_ptr->store(2u); // MARK:STATE_STORE\n"
        "    return prev == 1u;\n"
        "}\n\n"
        "uint8_t read_only_control(const uint8_t* slot) noexcept {\n"
        "    const auto* ro = reinterpret_cast<const MockAtomicU8*>(slot + mac_sched_off::kReadOnlyControlOff); // MARK:RO_DECL\n"
        "    return ro->load(); // MARK:RO_LOAD\n"
        "}\n\n"
        "void init_opt_mac_scheduler(const MacContext& ctx, void* fn, void** orig) {\n"
        '    ctx.install_detour("MacSched_WakeWorker", ctx.exe_base + 0x001a4000u, kSchedSig12, fn, orig);\n'
        "}\n"
        "} // namespace mts::mac\n"
    )

    ln_escape = find_marker_line(mac_sched_src, "MARK:ESCAPE_LOCK")
    ln_load = find_marker_line(mac_sched_src, "MARK:STATE_LOAD")
    ln_store = find_marker_line(mac_sched_src, "MARK:STATE_STORE")
    ln_ro_load = find_marker_line(mac_sched_src, "MARK:RO_LOAD")

    with tempfile.TemporaryDirectory(prefix="mts_p203_mac_sched_") as tmp:
        ws = HermeticWorkspace(Path(tmp), extractor_exe, resource_dir)
        mac_cpp = ws.write_source("macos/opt_mac_scheduler.cpp", mac_sched_src)
        ws.write_census_baseline()
        cc = ws.write_compile_commands([mac_cpp], target_triple="arm64-apple-macosx14.0.0")

        proc, doc = ws.run_extractor(cc, Path(tmp) / "clang_p203.json")
        if proc.returncode != 0 or int(doc.get("compile_database", {}).get("failed_tus") or 0) != 0:
            fail(f"P2-03 failed arm64 AST parse (rc={proc.returncode}): {proc.stderr}")

        accesses = doc.get("raw_offset_accesses") or []

        def _match_offset(items: Sequence[Dict[str, Any]], val: int, sym_sub: str) -> List[Dict[str, Any]]:
            out = []
            for it in items:
                iv = it.get("int_value") if it.get("int_value") is not None else it.get("offset")
                joined = json.dumps(it)
                if iv == val or sym_sub in joined:
                    out.append(it)
            return out

        state_accs = _match_offset(accesses, 0x80, "kWaitSlotStateOff")
        state_reads = [a for a in state_accs if a.get("access") == "read"]
        state_writes = [a for a in state_accs if a.get("access") == "write"]
        if not state_reads or not state_writes:
            fail(
                f"P2-03: kWaitSlotStateOff (0x80) must record BOTH 'read' and 'write', got: {state_accs}"
            )
        read_lines = [int(a.get("use_line") or a.get("line") or 0) for a in state_reads]
        write_lines = [int(a.get("use_line") or a.get("line") or 0) for a in state_writes]
        if ln_load not in read_lines:
            fail(f"P2-03: expected kWaitSlotStateOff 'read' at line {ln_load}, got {read_lines} ({state_reads})")
        if ln_store not in write_lines:
            fail(f"P2-03: expected kWaitSlotStateOff 'write' at line {ln_store}, got {write_lines} ({state_writes})")

        mutex_accs = _match_offset(accesses, 0x40, "kWaitSlotMutexOff")
        if not mutex_accs:
            fail(f"P2-03: kWaitSlotMutexOff (0x40) missing from raw_offset_accesses: {accesses}")
        if any(a.get("access") == "read" for a in mutex_accs):
            fail(f"P2-03: kWaitSlotMutexOff passed to void* callback was misclassified as 'read': {mutex_accs}")
        escape_hits = [
            a
            for a in mutex_accs
            if a.get("access") == "address_escape_unknown"
            and str(a.get("status") or "").lower() == "needs_review"
            and int(a.get("use_line") or a.get("line") or 0) == ln_escape
        ]
        if not escape_hits:
            fail(
                f"P2-03: expected kWaitSlotMutexOff 'address_escape_unknown' + status='needs_review' "
                f"at line {ln_escape}, got {mutex_accs}"
            )

        ro_accs = _match_offset(accesses, 0xC0, "kReadOnlyControlOff")
        ro_kinds = {a.get("access") for a in ro_accs}
        if ro_kinds != {"read"}:
            fail(f"P2-03: pure read-only control should register ONLY {{'read'}}, got {ro_kinds} ({ro_accs})")
        ro_lines = [int(a.get("use_line") or a.get("line") or 0) for a in ro_accs]
        if ln_ro_load not in ro_lines:
            fail(f"P2-03: expected read-only control 'read' at line {ln_ro_load}, got {ro_lines}")

        # Verify that if wake_slot_repro is placed inside `enforced_scopes`, `address_escape_unknown` blocks mandatory gate
        ws.write_census_baseline(
            enforced_scopes=[
                {
                    "access": "any",
                    "file": "mt/src/macos/opt_mac_scheduler.cpp",
                    "forbid_raw_offsets": [64],
                    "function": "wake_slot_repro",
                    "reason": "Test enforced scope blocking on unknown pointer escape",
                }
            ]
        )
        rec_proc, _ = ws.run_reconciler(
            cc,
            Path(tmp) / "reports_mac_enforced",
            platform="macos-arm64",
            targets="macos_arm64_v462_9281",
            min_site_floor=1,
        )
        if rec_proc.returncode == 0:
            fail("P2-03: unknown address escape inside enforced_scopes unexpectedly passed reconciler!")

    check_multi_argument_offsets(extractor_exe, resource_dir)
    print("  [PASS] P2-03 verified: state_ptr read+write lines, mtx_lock address_escape_unknown, RO control and multi-argument offsets.")


def check_multi_argument_offsets(extractor_exe: Path, resource_dir: Optional[Path]) -> None:
    source = """\
void compare(const void*, const void*);
void memcpy(void*, const void*, unsigned);
using Callback = void (*)(void*, void*, void*);
#define TWICE(ptr) compare(ptr, ptr)
void probe(unsigned char* a, unsigned char* b, Callback callback) {
    compare(a + 12, b + 12);
    compare(a + 12, a + 12);
    callback(a + 80, b + 80, a + 336);
    memcpy(a + 24,
           b + 24, 4);
    compare(a, b + 32);
    compare(a, b);
    TWICE(a + 48);
}
"""
    # Each tuple pins line, column, base, value, and access. A single offset
    # keeps the legacy call anchor. The macro has two equal expansion sites.
    escape = "address_escape_unknown"
    expected = [
        (6, 13, "a", 12, "read"), (6, 21, "b", 12, "read"),
        (7, 13, "a", 12, "read"), (7, 21, "a", 12, "read"),
        (8, 14, "a", 80, escape), (8, 22, "b", 80, escape), (8, 30, "a", 336, escape),
        (9, 12, "a", 24, "write"), (10, 12, "b", 24, "read"),
        (11, 5, "b", 32, "read"),
        (13, 5, "a", 48, "read"), (13, 5, "a", 48, "read"),
    ]
    with tempfile.TemporaryDirectory(prefix="mts_p203_args_") as tmp:
        ws = HermeticWorkspace(Path(tmp), extractor_exe, resource_dir)
        cc = ws.write_compile_commands([ws.write_source("opt_s6_render.cpp", source)])
        for run in range(2):
            proc, doc = ws.run_extractor(cc, Path(tmp) / f"args_{run}.json")
            if proc.returncode or doc.get("compile_database", {}).get("analyzed_ok_tus") != 1:
                fail(f"P2-03 multi-argument parse failed: {proc.stderr}")
            rows = doc["raw_offset_accesses"]
            actual = [(r["line"], r["col"], r["base_expr"], r["int_value"], r["access"]) for r in rows]
            if actual != expected:
                fail(f"P2-03 multi-argument offsets: expected {expected}, got {actual}")
            for row in rows:
                status = "needs_review" if row["access"] == escape else "verified"
                if row["status"] != status or row["use_line"] != row["line"]:
                    fail(f"P2-03 multi-argument access misclassified: {row}")


# ============================================================================
# 6. Failure-Path Gates (Checklist Item 4)
# ============================================================================

def test_failure_path_gates(extractor_exe: Path, resource_dir: Optional[Path]) -> None:
    print("=== [6/10] Failure-Path Gates: Missing CC, Missing Tool, Broken C++ TU, Empty Set & Mandatory needs_review ===")
    reconciler_py = TOOLS_DIR / "reconcile_verifiers.py"

    with tempfile.TemporaryDirectory(prefix="mts_failgates_") as tmp:
        tmp_p = Path(tmp)
        ws = HermeticWorkspace(tmp_p / "ws", extractor_exe, resource_dir)
        ws.write_census_baseline()
        valid_cc = ws.write_compile_commands([ws.src_dir / "opt_s6_render.cpp"])

        # Gate 6a: Missing compile_commands.json -> non-zero exit
        missing_cc = tmp_p / "does_not_exist_compile_commands.json"
        r_missing_cc = subprocess.run(
            [
                sys.executable,
                "-B",
                str(reconciler_py),
                "--repo-root",
                str(ws.root),
                "--platform",
                "win64",
                "--compile-commands",
                str(missing_cc),
                "--clang-extractor",
                str(extractor_exe),
                "--out-dir",
                str(tmp_p / "out_6a"),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        if r_missing_cc.returncode == 0:
            fail("Gate 6a: missing compile_commands.json unexpectedly returned exit code 0!")

        # Gate 6b: Missing --clang-extractor binary -> non-zero exit
        missing_tool = tmp_p / "nonexistent_mts_clang_extractor.exe"
        r_missing_tool = subprocess.run(
            [
                sys.executable,
                "-B",
                str(reconciler_py),
                "--repo-root",
                str(ws.root),
                "--platform",
                "win64",
                "--compile-commands",
                str(valid_cc),
                "--clang-extractor",
                str(missing_tool),
                "--out-dir",
                str(tmp_p / "out_6b"),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        if r_missing_tool.returncode == 0:
            fail("Gate 6b: missing --clang-extractor binary unexpectedly returned exit code 0!")

        # Gate 6c: Syntax-broken C++ TU -> non-zero exit naming the broken TU
        ws_broken = HermeticWorkspace(tmp_p / "ws_broken", extractor_exe, resource_dir)
        broken_cpp = ws_broken.write_source(
            "opt_syntax_broken.cpp",
            '#include "mt_hook_mock.h"\n'
            "void broken_fn() {\n"
            "    undeclared_identifier_xyz = 123 + ;\n"
            "}\n",
        )
        ws_broken.write_census_baseline()
        broken_cc = ws_broken.write_compile_commands([ws_broken.src_dir / "opt_s6_render.cpp", broken_cpp])
        ext_proc, _ = ws_broken.run_extractor(broken_cc, tmp_p / "broken_ext.json")
        if ext_proc.returncode == 0:
            fail("Gate 6c: mts_clang_extractor unexpectedly returned 0 on syntax-broken C++ TU!")
        rec_broken_proc, diff_broken = ws_broken.run_reconciler(broken_cc, tmp_p / "out_6c", min_site_floor=1)
        if rec_broken_proc.returncode == 0:
            fail("Gate 6c: reconcile_verifiers.py unexpectedly returned 0 on syntax-broken C++ TU!")
        combined_broken_out = (
            rec_broken_proc.stdout
            + "\n"
            + rec_broken_proc.stderr
            + "\n"
            + json.dumps(diff_broken)
        )
        if "opt_syntax_broken.cpp" not in combined_broken_out:
            fail(f"Gate 6c: broken TU name 'opt_syntax_broken.cpp' missing from failure output:\n{combined_broken_out}")

        # Gate 6d: Empty mandatory hook/patch record set -> non-zero exit
        ws_empty = HermeticWorkspace(tmp_p / "ws_empty", extractor_exe, resource_dir)
        empty_s6 = ws_empty.write_source(
            "opt_s6_render.cpp",
            '#include "mts_sdk/array_view.h"\n'
            '#include "win64_v462_9281/layouts.g.h"\n'
            "using V462PdxArrayLayout = ::mts::sdk::gen::win64_v462_9281::CPdxArrayHeaderLayout;\n"
            "int no_hooks_installed_at_all() { return 0; }\n",
        )
        ws_empty.write_census_baseline()
        empty_cc = ws_empty.write_compile_commands([empty_s6])
        rec_empty_proc, _ = ws_empty.run_reconciler(empty_cc, tmp_p / "out_6d", min_site_floor=1)
        if rec_empty_proc.returncode == 0:
            fail("Gate 6d: empty mandatory hook/patch record set (0 sites) unexpectedly returned 0!")

        # Gate 6e: Mandatory hook/patch site in `needs_review` (0 `failed` sites) -> non-zero exit + persisted reports
        ws_nr = HermeticWorkspace(tmp_p / "ws_needs_review", extractor_exe, resource_dir)
        nr_s6 = ws_nr.write_source(
            "opt_s6_render.cpp",
            '#include "mt_hook_mock.h"\n'
            '#include "mts_sdk/array_view.h"\n'
            '#include "win64_v462_9281/layouts.g.h"\n'
            "using V462PdxArrayLayout = ::mts::sdk::gen::win64_v462_9281::CPdxArrayHeaderLayout;\n"
            "struct S6NrSpec { const char* name; uint32_t rva; uint8_t expected_sig[12]; size_t sig_len; };\n"
            "extern void external_unknown_touch(S6NrSpec* s);\n"
            "static constexpr S6NrSpec kS6NrSpecs[1] = {{\n"
            '    "S6Nr_CollectRenderObjects",\n'
            "    0x01dcbca0u,\n"
            "    {0x48, 0x89, 0x5c, 0x24, 0x08, 0x57, 0x48, 0x83, 0xec, 0x20, 0x48, 0x8b},\n"
            "    12u\n"
            "}};\n"
            "void init_s6_nr(uintptr_t exe_base, void* fn, void** orig) {\n"
            "    S6NrSpec copy = kS6NrSpecs[0];\n"
            "    external_unknown_touch(&copy);\n"
            "    mts_install_detour(copy.name, exe_base + copy.rva, fn, orig, copy.expected_sig, copy.sig_len);\n"
            "}\n",
        )
        ws_nr.write_census_baseline()
        nr_cc = ws_nr.write_compile_commands([nr_s6])
        out_6e = tmp_p / "out_6e"
        rec_nr_proc, diff_nr = ws_nr.run_reconciler(nr_cc, out_6e, min_site_floor=1)
        if rec_nr_proc.returncode == 0 or diff_nr.get("overall_status") != "failed":
            fail("Gate 6e: mandatory `needs_review` site unexpectedly passed `--enforce-mandatory`!")
        t_nr = diff_nr["hook_patch_reconciliation"]["per_target"]["win64_v462_9281"]
        if int(t_nr.get("clang_needs_review_count") or 0) < 1 or int(t_nr.get("clang_verified") or 0) != 0:
            fail(f"Gate 6e: expected clang_needs_review_count >= 1 and clang_verified == 0, got: {t_nr}")
        for req_name in (
            "legacy_report.json",
            "clang_ast_report.json",
            "reconciliation_diff.json",
            "binary_verification.json",
            "reconciliation_summary.md",
        ):
            if not (out_6e / req_name).is_file():
                fail(f"Gate 6e: failed `needs_review` run did not persist diagnostic file '{req_name}'!")

    print(
        "  [PASS] All 5 fail-closed gates (missing CC, missing tool, broken TU, empty mandatory sites, mandatory needs_review) verified."
    )


# ============================================================================
# 7. Round-1 & Round-2 Selftest Chaining
# ============================================================================

def test_round1_and_round2_selftests() -> None:
    print("=== [7/10] Chaining Round-1 & Round-2 ABI / SDK / Offset / Reconciler Selftests ===")
    scripts = [
        "validate_abi.py",
        "generate_sdk.py",
        "diff_abi.py",
        "audit_raw_offsets.py",
        "reconcile_verifiers.py",
    ]
    if (TOOLS_DIR / "abi_verifier_common.py").is_file():
        scripts.append("abi_verifier_common.py")

    for script_name in scripts:
        script_path = TOOLS_DIR / script_name
        proc = subprocess.run(
            [sys.executable, "-B", str(script_path), "--selftest"],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            fail(
                f"{script_name} --selftest failed (rc={proc.returncode}):\n"
                f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
            )
        print(f"  [PASS] {script_name} --selftest (rc=0)")


# ============================================================================
# 8. P1-02b macOS Helper Local-Variable Forwarding & Failure Report Persistence
# ============================================================================

def test_p1_02b_macos_helper_local_vars_and_report_persistence(
    extractor_exe: Path,
    resource_dir: Optional[Path],
) -> None:
    print("=== [8/10] P1-02b & P2-01: macOS Helper Local-Variable Idioms (4 Modules) & Report Persistence ===")

    arm_sigs_hdr = (
        '#include "mac_hook_mock.h"\n'
        "namespace mts::mac {\n"
        "constexpr uint8_t kArmSigA[12] = {\n"
        "    0xFF, 0x83, 0x02, 0xD1, 0xFA, 0x67, 0x05, 0xA9, 0xF8, 0x5F, 0x06, 0xA9\n"
        "};\n"
        "constexpr uint8_t kArmSigB[12] = {\n"
        "    0xFD, 0x7B, 0xBF, 0xA9, 0xFD, 0x03, 0x00, 0x91, 0xF3, 0x53, 0x01, 0xA9\n"
        "};\n"
        "constexpr uint8_t kArmSigWrong[12] = {\n"
        "    0x1F, 0x20, 0x03, 0xD5, 0x1F, 0x20, 0x03, 0xD5, 0x1F, 0x20, 0x03, 0xD5\n"
        "};\n"
    )

    # Positive multi-module macOS workspace covering ALL 4 production helper patterns simultaneously:
    #   1) opt_mac_ai.cpp: lambda(const Spec& spec) + `const uintptr_t target = ctx.exe_base + spec.rva;`
    #   2) opt_mac_daily_micro.cpp: lambda(size_t idx) + `const Spec& spec = kSpecs[idx]; const uintptr_t target = b + spec.rva;`
    #   3) opt_mac_popmod.cpp: lambda(name, rva, sig, ...) + `const uintptr_t target = ctx.exe_base + rva;`
    #      called BOTH directly with literals AND via `for (const ReaderSpec& rs : kReaders)`
    #   4) opt_mac_scheduler.cpp: helper function + `const uintptr_t target_addr = g_sched.exe_base + rva;`
    #      cross-reconciled against `kVerifyTable` including mutually-exclusive if/else branch calls
    mac_ai_src = (
        arm_sigs_hdr
        + "struct MacAiHookSpec { const char* name; uintptr_t rva; const uint8_t* expected_sig; };\n"
        + "static constexpr MacAiHookSpec kMacAiHookSpecs[2] = {\n"
        + '    {"MacAi_BypassWeighted", 0x00110000u, kArmSigA},\n'
        + '    {"MacAi_BypassHops",     0x00110400u, kArmSigB},\n'
        + "};\n"
        + "void init_mac_ai(const MacContext& ctx, void* fn1, void* fn2, void** o1, void** o2) {\n"
        + "    auto install = [&](const MacAiHookSpec& spec, void* detour, void** orig) {\n"
        + "        const uintptr_t target = ctx.exe_base + spec.rva;\n"
        + "        if (ctx.install_detour) {\n"
        + "            ctx.install_detour(spec.name, target, spec.expected_sig, detour, orig);\n"
        + "        }\n"
        + "    };\n"
        + "    install(kMacAiHookSpecs[0], fn1, o1); // MARK:AI_CALL0\n"
        + "    install(kMacAiHookSpecs[1], fn2, o2); // MARK:AI_CALL1\n"
        + "}\n}\n"
    )

    mac_dm_src = (
        arm_sigs_hdr
        + "struct MacDmHookSpec { const char* name; uintptr_t rva; const uint8_t* expected_sig; };\n"
        + "static constexpr MacDmHookSpec kMacDmSpecs[2] = {\n"
        + '    {"MacDm_HasExplored", 0x00220000u, kArmSigA},\n'
        + '    {"MacDm_AddExplored", 0x00220400u, kArmSigB},\n'
        + "};\n"
        + "void init_mac_dm(const MacContext& ctx, void* fn1, void* fn2, void** o1, void** o2) {\n"
        + "    const uintptr_t b = ctx.exe_base;\n"
        + "    auto try_hook = [&](size_t spec_idx, void* detour_fn, void** out_orig) -> bool {\n"
        + "        const MacDmHookSpec& spec = kMacDmSpecs[spec_idx];\n"
        + "        const uintptr_t target = b + spec.rva;\n"
        + "        return ctx.install_detour(spec.name, target, spec.expected_sig, detour_fn, out_orig);\n"
        + "    };\n"
        + "    if (try_hook(1u, fn2, o2)) {\n"
        + "        try_hook(0u, fn1, o1);\n"
        + "    }\n"
        + "}\n}\n"
    )

    mac_pm_src = (
        arm_sigs_hdr
        + "constexpr uintptr_t kRvaDirectLookup = 0x00330000u;\n"
        + "constexpr uintptr_t kRvaReader0      = 0x00330400u;\n"
        + "constexpr uintptr_t kRvaReader1      = 0x00330800u;\n"
        + "struct ReaderSpec { const char* name; uintptr_t rva; const uint8_t* sig; };\n"
        + "void init_mac_pm(const MacContext& ctx, void* fn, void** orig) {\n"
        + "    auto try_hook = [&](const char* hname, uintptr_t rva, const uint8_t sig[12], void* detour, void** out_orig) {\n"
        + "        const uintptr_t target = ctx.exe_base + rva;\n"
        + "        return ctx.install_detour(hname, target, sig, detour, out_orig);\n"
        + "    };\n"
        + '    try_hook("MacPm_DirectLookup", kRvaDirectLookup, kArmSigA, fn, orig); // MARK:PM_DIRECT_CALL\n'
        + "    const ReaderSpec kReaders[2] = {\n"
        + '        {"MacPm_Reader0", kRvaReader0, kArmSigA},\n'
        + '        {"MacPm_Reader1", kRvaReader1, kArmSigB},\n'
        + "    };\n"
        + "    for (const ReaderSpec& rs : kReaders) {\n"
        + "        try_hook(rs.name, rs.rva, rs.sig, fn, orig); // MARK:PM_LOOP_CALL\n"
        + "    }\n"
        + "}\n}\n"
    )

    mac_sched_src = (
        arm_sigs_hdr
        + "constexpr uintptr_t kRvaSchedCpu  = 0x00440000u;\n"
        + "constexpr uintptr_t kRvaSchedSpin = 0x00440400u;\n"
        + "struct MacSchedVerifyEntry { const char* name; uintptr_t rva; const uint8_t expected[12]; };\n"
        + "static constexpr MacSchedVerifyEntry kVerifyTable[2] = {\n"
        + '    {"MacSched_GetCpuCount",  kRvaSchedCpu,  {0xFF,0x83,0x02,0xD1,0xFA,0x67,0x05,0xA9,0xF8,0x5F,0x06,0xA9}},\n'
        + '    {"MacSched_SpinWaitTask", kRvaSchedSpin, {0xFD,0x7B,0xBF,0xA9,0xFD,0x03,0x00,0x91,0xF3,0x53,0x01,0xA9}},\n'
        + "};\n"
        + "struct SchedGlobal { uintptr_t exe_base; MacInstallDetourFn install_detour; } g_sched;\n"
        + "bool install_mac_sched_detour(const char* name, uintptr_t rva, const uint8_t expected_sig[12], void* fn, void** orig) {\n"
        + "    const uintptr_t target_addr = g_sched.exe_base + rva;\n"
        + "    return g_sched.install_detour(name, target_addr, expected_sig, fn, orig);\n"
        + "}\n"
        + "void init_mac_sched(bool real_macho, void* fn, void** orig) {\n"
        + '    install_mac_sched_detour("MacSched_GetCpuCount", kRvaSchedCpu, kArmSigA, fn, orig);\n'
        + "    if (real_macho) {\n"
        + '        install_mac_sched_detour("MacSched_SpinWaitTask", kRvaSchedSpin, kArmSigB, fn, orig);\n'
        + "    } else {\n"
        + '        install_mac_sched_detour("MacSched_SpinWaitTask", kRvaSchedSpin, kArmSigB, fn, orig);\n'
        + "    }\n"
        + "}\n}\n"
    )

    with tempfile.TemporaryDirectory(prefix="mts_p102b_mac_helpers_") as tmp:
        tmp_p = Path(tmp)
        ws = HermeticWorkspace(tmp_p / "ws_pos", extractor_exe, resource_dir)
        f_ai = ws.write_source("macos/opt_mac_ai.cpp", mac_ai_src)
        f_dm = ws.write_source("macos/opt_mac_daily_micro.cpp", mac_dm_src)
        f_pm = ws.write_source("macos/opt_mac_popmod.cpp", mac_pm_src)
        f_sc = ws.write_source("macos/opt_mac_scheduler.cpp", mac_sched_src)
        ws.write_census_baseline()
        cc = ws.write_compile_commands([f_ai, f_dm, f_pm, f_sc], target_triple="arm64-apple-macosx14.0.0")

        rec_proc, diff_doc = ws.run_reconciler(
            cc,
            tmp_p / "out_pos",
            platform="macos-arm64",
            targets="macos_arm64_v462_9281",
            min_site_floor=9,
        )
        if rec_proc.returncode != 0 or diff_doc.get("overall_status") != "passed":
            fail(
                f"P1-02b positive 4-module macOS helper reconciliation failed (rc={rec_proc.returncode}):\n"
                f"STDOUT:\n{rec_proc.stdout}\nSTDERR:\n{rec_proc.stderr}\nDIFF:\n{json.dumps(diff_doc, indent=2)}"
            )
        t_rec = diff_doc["hook_patch_reconciliation"]["per_target"]["macos_arm64_v462_9281"]
        if t_rec.get("matched_count") != 9 or t_rec.get("legacy_verified") != 9 or t_rec.get("clang_verified") != 9:
            fail(f"P1-02b expected 9/9 matched macOS sites across 4 helper idioms, got: {t_rec}")

        # Paired Copy-Only Positive Control: `MacAiHookSpec copy = spec;` WITH NO MUTATION
        # Must be verified by Clang AST/CFG at exact RVAs 0x00110000 & 0x00110400 (isolating Clang from legacy regex!)
        ws_copy_ctrl = HermeticWorkspace(tmp_p / "ws_copy_ctrl", extractor_exe, resource_dir)
        copy_only_ai_src = mac_ai_src.replace(
            "const uintptr_t target = ctx.exe_base + spec.rva;\n"
            "        if (ctx.install_detour) {\n"
            "            ctx.install_detour(spec.name, target, spec.expected_sig, detour, orig);\n"
            "        }",
            "MacAiHookSpec copy = spec;\n"
            "        const uintptr_t target = ctx.exe_base + copy.rva;\n"
            "        if (ctx.install_detour) {\n"
            "            ctx.install_detour(copy.name, target, copy.expected_sig, detour, orig);\n"
            "        }",
        )
        f_copy_ai = ws_copy_ctrl.write_source("macos/opt_mac_ai.cpp", copy_only_ai_src)
        cc_copy = ws_copy_ctrl.write_compile_commands([f_copy_ai], target_triple="arm64-apple-macosx14.0.0")
        copy_ext_proc, copy_clang_doc = ws_copy_ctrl.run_extractor(cc_copy, tmp_p / "clang_copy_only.json")
        if copy_ext_proc.returncode != 0 or int(copy_clang_doc.get("compile_database", {}).get("failed_tus") or 0) != 0:
            fail(
                f"P1-02b copy-only positive control failed arm64 AST parse (rc={copy_ext_proc.returncode}): "
                f"{copy_ext_proc.stderr}"
            )
        for exp_name, exp_rva, exp_hex in (
            ("MacAi_BypassWeighted", 0x00110000, "0x00110000"),
            ("MacAi_BypassHops", 0x00110400, "0x00110400"),
        ):
            s_copy = _get_site(copy_clang_doc, exp_name)
            if (
                s_copy.get("status") != "verified"
                or s_copy.get("rva") != exp_rva
                or str(s_copy.get("rva_hex") or "").lower() != exp_hex
            ):
                fail(
                    f"P1-02b copy-only positive control expected '{exp_name}' verified @ {exp_hex}, got: {s_copy}"
                )

        # Paired Negative 1: Helper mutates local `target += 4u;` before install_detour -> MUST FAIL CLOSED
        # by Clang AST/CFG (`clang_verified == 0`) on exact marker lines AND persist all 5 diagnostic report files (P2-01)!
        ws_neg1 = HermeticWorkspace(tmp_p / "ws_neg1", extractor_exe, resource_dir)
        bad_pm_src = mac_pm_src.replace(
            "const uintptr_t target = ctx.exe_base + rva;",
            "uintptr_t target = ctx.exe_base + rva;\n        target += 4u; // MARK:BAD_TARGET_MUT",
        )
        f_bad_pm = ws_neg1.write_source("macos/opt_mac_popmod.cpp", bad_pm_src)
        ws_neg1.write_census_baseline()
        cc_neg1 = ws_neg1.write_compile_commands([f_bad_pm], target_triple="arm64-apple-macosx14.0.0")
        out_neg1 = tmp_p / "out_neg1"
        neg1_proc, neg1_diff = ws_neg1.run_reconciler(
            cc_neg1,
            out_neg1,
            platform="macos-arm64",
            targets="macos_arm64_v462_9281",
            min_site_floor=3,
        )
        if neg1_proc.returncode == 0 or neg1_diff.get("overall_status") != "failed":
            fail("P1-02b negative 1: mutated helper-local `target += 4u` unexpectedly passed!")
        for req_report in (
            "legacy_report.json",
            "clang_ast_report.json",
            "reconciliation_diff.json",
            "binary_verification.json",
            "reconciliation_summary.md",
        ):
            if not (out_neg1 / req_report).is_file():
                fail(f"P2-01: failed reconciliation did not persist diagnostic artifact '{req_report}'!")

        neg1_clang_doc = _read_clang_report(out_neg1)
        _assert_clean_tu_parse(neg1_clang_doc, neg1_diff, "P1-02b neg1")
        neg1_t_rec = neg1_diff["hook_patch_reconciliation"]["per_target"]["macos_arm64_v462_9281"]
        if neg1_t_rec.get("clang_verified") != 0:
            fail(f"P1-02b negative 1: expected clang_verified == 0, got: {neg1_t_rec}")
        ln_neg1_mut = find_marker_line(bad_pm_src, "MARK:BAD_TARGET_MUT")
        ln_neg1_direct = find_marker_line(bad_pm_src, "MARK:PM_DIRECT_CALL")
        ln_neg1_loop = find_marker_line(bad_pm_src, "MARK:PM_LOOP_CALL")
        for s_nm1, c_ln1 in (
            ("MacPm_DirectLookup", ln_neg1_direct),
            ("MacPm_Reader0", ln_neg1_loop),
            ("MacPm_Reader1", ln_neg1_loop),
        ):
            _assert_clang_site_rejected(
                neg1_clang_doc,
                neg1_diff,
                s_nm1,
                expected_call_line=c_ln1,
                expected_diag_lines=[ln_neg1_mut],
                expected_reason_any=("target/rva variable mutated before install call",),
                require_failed=True,
            )

        # Paired Negative 2: Helper copies struct parameter and mutates `copy.expected_sig = kArmSigWrong;`
        # MUST be rejected by Clang AST/CFG ITSELF (`clang_verified == 0`, `status == "failed"`) on exact marker lines!
        ws_neg2 = HermeticWorkspace(tmp_p / "ws_neg2", extractor_exe, resource_dir)
        bad_ai_src = mac_ai_src.replace(
            "const uintptr_t target = ctx.exe_base + spec.rva;\n"
            "        if (ctx.install_detour) {\n"
            "            ctx.install_detour(spec.name, target, spec.expected_sig, detour, orig);\n"
            "        }",
            "MacAiHookSpec copy = spec;\n"
            "        copy.expected_sig = kArmSigWrong; // MARK:BAD_SIG_MUT\n"
            "        const uintptr_t target = ctx.exe_base + copy.rva;\n"
            "        if (ctx.install_detour) {\n"
            "            ctx.install_detour(copy.name, target, copy.expected_sig, detour, orig);\n"
            "        }",
        )
        f_bad_ai = ws_neg2.write_source("macos/opt_mac_ai.cpp", bad_ai_src)
        ws_neg2.write_census_baseline()
        cc_neg2 = ws_neg2.write_compile_commands([f_bad_ai], target_triple="arm64-apple-macosx14.0.0")
        out_neg2 = tmp_p / "out_neg2"
        neg2_proc, neg2_diff = ws_neg2.run_reconciler(
            cc_neg2,
            out_neg2,
            platform="macos-arm64",
            targets="macos_arm64_v462_9281",
            min_site_floor=2,
        )
        if neg2_proc.returncode == 0 or neg2_diff.get("overall_status") != "failed":
            fail("P1-02b negative 2: helper-local struct copy mutation `copy.expected_sig = kArmSigWrong` unexpectedly passed!")
        neg2_clang_doc = _read_clang_report(out_neg2)
        _assert_clean_tu_parse(neg2_clang_doc, neg2_diff, "P1-02b neg2")
        neg2_t_rec = neg2_diff["hook_patch_reconciliation"]["per_target"]["macos_arm64_v462_9281"]
        if neg2_t_rec.get("clang_verified") != 0:
            fail(f"P1-02b negative 2: expected clang_verified == 0, got: {neg2_t_rec}")
        ln_neg2_mut = find_marker_line(bad_ai_src, "MARK:BAD_SIG_MUT")
        ln_neg2_call0 = find_marker_line(bad_ai_src, "MARK:AI_CALL0")
        ln_neg2_call1 = find_marker_line(bad_ai_src, "MARK:AI_CALL1")
        _assert_clang_site_rejected(
            neg2_clang_doc,
            neg2_diff,
            "MacAi_BypassWeighted",
            expected_call_line=ln_neg2_call0,
            expected_diag_lines=[ln_neg2_mut],
            expected_reason_any=("mutated expected_sig before call",),
            require_failed=True,
        )
        _assert_clang_site_rejected(
            neg2_clang_doc,
            neg2_diff,
            "MacAi_BypassHops",
            expected_call_line=ln_neg2_call1,
            expected_diag_lines=[ln_neg2_mut],
            expected_reason_any=("mutated expected_sig before call",),
            require_failed=True,
        )

        # Paired Negative 3 (P2-01): Early fatal error (missing compile_commands.json) STILL writes summary/diff to SAFE --out-dir!
        out_fatal = tmp_p / "out_fatal"
        fatal_proc = subprocess.run(
            [
                sys.executable,
                "-B",
                str(TOOLS_DIR / "reconcile_verifiers.py"),
                "--repo-root",
                str(REPO_ROOT),
                "--platform",
                "macos-arm64",
                "--compile-commands",
                str(tmp_p / "missing_compile_commands.json"),
                "--clang-extractor",
                str(extractor_exe),
                "--out-dir",
                str(out_fatal),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        if fatal_proc.returncode == 0:
            fail("P2-01 fatal error check unexpectedly returned 0!")
        if not (out_fatal / "reconciliation_diff.json").is_file() or not (out_fatal / "reconciliation_summary.md").is_file():
            fail("P2-01: fatal precondition failure did not write diagnostic reconciliation_diff.json / reconciliation_summary.md!")

    print(
        "  [PASS] All 4 macOS helper idioms (9/9), copy-only control, Clang-attributed negative mutations, and report persistence verified."
    )


# ============================================================================
# 9. Phase 1.5 Recheck Matrix: Address Param/Alias/Ptr/Base, Indirect Struct
#    Field Mutation, Win64 opt_distmatrix Ref/Ptr & Protected --out-dir Guard
# ============================================================================

def test_p15_recheck_address_alias_base_and_protected_dirs(
    extractor_exe: Path,
    resource_dir: Optional[Path],
) -> None:
    print("=== [9/10] Phase 1.5 Recheck: PopMod Address Matrix, Indirect Copy Mut, Win64 Ref/Ptr & Protected Out-Dirs ===")

    arm_sigs_hdr = (
        '#include "mac_hook_mock.h"\n'
        "namespace mts::mac {\n"
        "constexpr uint8_t kArmSigA[12] = {\n"
        "    0xFF, 0x83, 0x02, 0xD1, 0xFA, 0x67, 0x05, 0xA9, 0xF8, 0x5F, 0x06, 0xA9\n"
        "};\n"
        "constexpr uint8_t kArmSigB[12] = {\n"
        "    0xFD, 0x7B, 0xBF, 0xA9, 0xFD, 0x03, 0x00, 0x91, 0xF3, 0x53, 0x01, 0xA9\n"
        "};\n"
        "constexpr uint8_t kArmSigWrong[12] = {\n"
        "    0x1F, 0x20, 0x03, 0xD5, 0x1F, 0x20, 0x03, 0xD5, 0x1F, 0x20, 0x03, 0xD5\n"
        "};\n"
    )

    def _build_popmod_src(helper_stmts: str) -> str:
        return (
            arm_sigs_hdr
            + "constexpr uintptr_t kRvaDirectLookup = 0x00330000u;\n"
            + "constexpr uintptr_t kRvaReader0      = 0x00330400u;\n"
            + "constexpr uintptr_t kRvaReader1      = 0x00330800u;\n"
            + "struct ReaderSpec { const char* name; uintptr_t rva; const uint8_t* sig; };\n"
            + "void init_mac_pm(const MacContext& ctx, void* fn, void** orig) {\n"
            + "    auto try_hook = [&](const char* hname, uintptr_t rva, const uint8_t sig[12], void* detour, void** out_orig) {\n"
            + f"{helper_stmts}\n"
            + "        return ctx.install_detour(hname, target, sig, detour, out_orig);\n"
            + "    };\n"
            + '    try_hook("MacPm_DirectLookup", kRvaDirectLookup, kArmSigA, fn, orig); // MARK:PM_DIRECT\n'
            + "    const ReaderSpec kReaders[2] = {\n"
            + '        {"MacPm_Reader0", kRvaReader0, kArmSigA},\n'
            + '        {"MacPm_Reader1", kRvaReader1, kArmSigB},\n'
            + "    };\n"
            + "    for (const ReaderSpec& rs : kReaders) {\n"
            + "        try_hook(rs.name, rs.rva, rs.sig, fn, orig); // MARK:PM_LOOP\n"
            + "    }\n"
            + "}\n}\n"
        )

    # ------------------------------------------------------------------------
    # 9.1 PopMod 3-Site Helper Matrix (Paired Positive `normal` + `late` &
    #     All 3 Address Error Classes: `param`, `alias`, `ptr`, `base`)
    # ------------------------------------------------------------------------
    popmod_positive_cases: List[Tuple[str, str]] = [
        (
            "pm_pos_normal",
            "        const uintptr_t target = ctx.exe_base + rva;",
        ),
        (
            "pm_pos_late_param_write",
            "        const uintptr_t target = ctx.exe_base + rva;\n"
            "        rva += 4u; // MARK:LATE_WRITE",
        ),
    ]

    with tempfile.TemporaryDirectory(prefix="mts_p15_recheck_") as tmp:
        tmp_p = Path(tmp)

        for pos_label, pos_stmts in popmod_positive_cases:
            ws_pm_pos = HermeticWorkspace(tmp_p / pos_label, extractor_exe, resource_dir)
            pm_src = _build_popmod_src(pos_stmts)
            f_pm = ws_pm_pos.write_source("macos/opt_mac_popmod.cpp", pm_src)
            ws_pm_pos.write_census_baseline()
            cc_pm = ws_pm_pos.write_compile_commands([f_pm], target_triple="arm64-apple-macosx14.0.0")
            out_pm = tmp_p / f"out_{pos_label}"
            proc_pm, diff_pm = ws_pm_pos.run_reconciler(
                cc_pm,
                out_pm,
                platform="macos-arm64",
                targets="macos_arm64_v462_9281",
                min_site_floor=3,
            )
            clang_pm = _read_clang_report(out_pm)
            _assert_clean_tu_parse(clang_pm, diff_pm, pos_label)
            if proc_pm.returncode != 0 or diff_pm.get("overall_status") != "passed":
                fail(
                    f"Suite 9 ({pos_label}) expected 3/3 pass, failed (rc={proc_pm.returncode}):\n"
                    f"{proc_pm.stdout}\n{proc_pm.stderr}\n{json.dumps(diff_pm, indent=2)}"
                )
            t_pm = diff_pm["hook_patch_reconciliation"]["per_target"]["macos_arm64_v462_9281"]
            if t_pm.get("matched_count") != 3 or t_pm.get("clang_verified") != 3 or t_pm.get("legacy_verified") != 3:
                fail(f"Suite 9 ({pos_label}) expected 3/3 matched & verified sites, got: {t_pm}")

        popmod_negative_cases: List[Tuple[str, str, Tuple[str, ...], str]] = [
            (
                "pm_neg_param_compound",
                "        rva += 4u; // MARK:MUT\n"
                "        const uintptr_t target = ctx.exe_base + rva;",
                ("MARK:MUT",),
                "target/rva parameter mutated before address computation",
            ),
            (
                "pm_neg_param_assign",
                "        rva = rva + 4u; // MARK:MUT\n"
                "        const uintptr_t target = ctx.exe_base + rva;",
                ("MARK:MUT",),
                "target/rva parameter mutated before address computation",
            ),
            (
                "pm_neg_alias_compound",
                "        uintptr_t target = ctx.exe_base + rva;\n"
                "        uintptr_t& ref = target;\n"
                "        ref += 4u; // MARK:MUT",
                ("MARK:MUT",),
                "mutated through reference alias",
            ),
            (
                "pm_neg_alias_assign",
                "        uintptr_t target = ctx.exe_base + rva;\n"
                "        uintptr_t& ref = target;\n"
                "        ref = target + 4u; // MARK:MUT",
                ("MARK:MUT",),
                "mutated through reference alias",
            ),
            (
                "pm_neg_ptr_compound",
                "        uintptr_t target = ctx.exe_base + rva;\n"
                "        uintptr_t* p = &target;\n"
                "        *p += 4u; // MARK:MUT",
                ("MARK:MUT",),
                "mutated through pointer dereference",
            ),
            (
                "pm_neg_ptr_assign",
                "        uintptr_t target = ctx.exe_base + rva;\n"
                "        uintptr_t* p = &target;\n"
                "        *p = target + 4u; // MARK:MUT",
                ("MARK:MUT",),
                "mutated through pointer dereference",
            ),
            (
                "pm_neg_base_lhs_disp",
                "        const uintptr_t target = (ctx.exe_base + 4u) + rva; // MARK:MUT",
                ("MARK:MUT",),
                "extra displacement or out-of-range offset added to module base",
            ),
            (
                "pm_neg_base_rhs_disp",
                "        const uintptr_t target = ctx.exe_base + (4u + rva); // MARK:MUT",
                ("MARK:MUT",),
                "extra displacement added to target, module base, or rva",
            ),
            (
                "pm_neg_base_local_disp",
                "        const uintptr_t b = ctx.exe_base + 4u; // MARK:MUT_B\n"
                "        const uintptr_t target = b + rva;",
                ("MARK:MUT_B",),
                "extra displacement or out-of-range offset added to module base",
            ),
        ]

        for neg_label, neg_stmts, mut_markers, exp_reason in popmod_negative_cases:
            ws_pm_neg = HermeticWorkspace(tmp_p / neg_label, extractor_exe, resource_dir)
            pm_neg_src = _build_popmod_src(neg_stmts)
            f_pm_neg = ws_pm_neg.write_source("macos/opt_mac_popmod.cpp", pm_neg_src)
            ws_pm_neg.write_census_baseline()
            cc_pm_neg = ws_pm_neg.write_compile_commands([f_pm_neg], target_triple="arm64-apple-macosx14.0.0")
            out_pm_neg = tmp_p / f"out_{neg_label}"
            proc_pm_neg, diff_pm_neg = ws_pm_neg.run_reconciler(
                cc_pm_neg,
                out_pm_neg,
                platform="macos-arm64",
                targets="macos_arm64_v462_9281",
                min_site_floor=3,
            )
            clang_pm_neg = _read_clang_report(out_pm_neg)
            _assert_clean_tu_parse(clang_pm_neg, diff_pm_neg, neg_label)
            if proc_pm_neg.returncode == 0 or diff_pm_neg.get("overall_status") != "failed":
                fail(f"Suite 9 ({neg_label}) unexpectedly passed reconciler!")
            t_pm_neg = diff_pm_neg["hook_patch_reconciliation"]["per_target"]["macos_arm64_v462_9281"]
            if t_pm_neg.get("clang_verified") != 0:
                fail(f"Suite 9 ({neg_label}) expected clang_verified == 0, got: {t_pm_neg}")

            mut_lines = [find_marker_line(pm_neg_src, m) for m in mut_markers]
            ln_pm_direct = find_marker_line(pm_neg_src, "MARK:PM_DIRECT")
            ln_pm_loop = find_marker_line(pm_neg_src, "MARK:PM_LOOP")
            for pm_sname, pm_cln in (
                ("MacPm_DirectLookup", ln_pm_direct),
                ("MacPm_Reader0", ln_pm_loop),
                ("MacPm_Reader1", ln_pm_loop),
            ):
                _assert_clang_site_rejected(
                    clang_pm_neg,
                    diff_pm_neg,
                    pm_sname,
                    expected_call_line=pm_cln,
                    expected_diag_lines=mut_lines,
                    expected_reason_any=(exp_reason,),
                    require_failed=True,
                )

        # --------------------------------------------------------------------
        # 9.2 Indirect Reference & Pointer Field Mutation on Struct Copy (`mac_ai_src`)
        # --------------------------------------------------------------------
        def _build_mac_ai_indirect_src(mut_block: str) -> str:
            return (
                arm_sigs_hdr
                + "struct MacAiHookSpec { const char* name; uintptr_t rva; const uint8_t* expected_sig; };\n"
                + "static constexpr MacAiHookSpec kMacAiHookSpecs[2] = {\n"
                + '    {"MacAi_BypassWeighted", 0x00110000u, kArmSigA},\n'
                + '    {"MacAi_BypassHops",     0x00110400u, kArmSigB},\n'
                + "};\n"
                + "void init_mac_ai(const MacContext& ctx, void* fn1, void* fn2, void** o1, void** o2) {\n"
                + "    auto install = [&](const MacAiHookSpec& spec, void* detour, void** orig) {\n"
                + "        MacAiHookSpec copy = spec;\n"
                + f"{mut_block}\n"
                + "        const uintptr_t target = ctx.exe_base + copy.rva;\n"
                + "        if (ctx.install_detour) {\n"
                + "            ctx.install_detour(copy.name, target, copy.expected_sig, detour, orig);\n"
                + "        }\n"
                + "    };\n"
                + "    install(kMacAiHookSpecs[0], fn1, o1); // MARK:AI_CALL0\n"
                + "    install(kMacAiHookSpecs[1], fn2, o2); // MARK:AI_CALL1\n"
                + "}\n}\n"
            )

        for ai_label, ai_mut_lines in (
            (
                "ai_copy_ref_field_mut",
                "        MacAiHookSpec& r = copy;\n"
                "        r.expected_sig = kArmSigWrong; // MARK:AI_IND_MUT",
            ),
            (
                "ai_copy_ptr_field_mut",
                "        MacAiHookSpec* p = &copy;\n"
                "        p->expected_sig = kArmSigWrong; // MARK:AI_IND_MUT",
            ),
        ):
            ws_ai = HermeticWorkspace(tmp_p / ai_label, extractor_exe, resource_dir)
            ai_src = _build_mac_ai_indirect_src(ai_mut_lines)
            f_ai = ws_ai.write_source("macos/opt_mac_ai.cpp", ai_src)
            ws_ai.write_census_baseline()
            cc_ai = ws_ai.write_compile_commands([f_ai], target_triple="arm64-apple-macosx14.0.0")
            out_ai = tmp_p / f"out_{ai_label}"
            proc_ai, diff_ai = ws_ai.run_reconciler(
                cc_ai,
                out_ai,
                platform="macos-arm64",
                targets="macos_arm64_v462_9281",
                min_site_floor=2,
            )
            clang_ai = _read_clang_report(out_ai)
            _assert_clean_tu_parse(clang_ai, diff_ai, ai_label)
            if proc_ai.returncode == 0 or diff_ai.get("overall_status") != "failed":
                fail(f"Suite 9 ({ai_label}) unexpectedly passed reconciler!")
            t_ai = diff_ai["hook_patch_reconciliation"]["per_target"]["macos_arm64_v462_9281"]
            if t_ai.get("clang_verified") != 0:
                fail(f"Suite 9 ({ai_label}) expected clang_verified == 0, got: {t_ai}")
            ln_ai_mut = find_marker_line(ai_src, "MARK:AI_IND_MUT")
            ln_ai_c0 = find_marker_line(ai_src, "MARK:AI_CALL0")
            ln_ai_c1 = find_marker_line(ai_src, "MARK:AI_CALL1")
            _assert_clang_site_rejected(
                clang_ai,
                diff_ai,
                "MacAi_BypassWeighted",
                expected_call_line=ln_ai_c0,
                expected_diag_lines=[ln_ai_mut],
                expected_reason_any=("mutated expected_sig before call",),
                require_failed=True,
            )
            _assert_clang_site_rejected(
                clang_ai,
                diff_ai,
                "MacAi_BypassHops",
                expected_call_line=ln_ai_c1,
                expected_diag_lines=[ln_ai_mut],
                expected_reason_any=("mutated expected_sig before call",),
                require_failed=True,
            )

        # --------------------------------------------------------------------
        # 9.3 Windows `opt_distmatrix`-Style Reference & Pointer Target Mutation
        # --------------------------------------------------------------------
        s6_layout_only_cpp = (
            '#include "mts_sdk/array_view.h"\n'
            '#include "win64_v462_9281/layouts.g.h"\n'
            "namespace s6_layout_only {\n"
            "using V462PdxArrayLayout = ::mts::sdk::gen::win64_v462_9281::CPdxArrayHeaderLayout;\n"
            "template <typename ElemT>\n"
            "using V462PdxArrayConstView = ::mts::sdk::PdxArrayConstView<ElemT, V462PdxArrayLayout>;\n"
            "} // namespace s6_layout_only\n"
            "int32_t s6_carray_probe(const void* arr_ptr) {\n"
            "    const auto view = s6_layout_only::V462PdxArrayConstView<void*>::from_raw(arr_ptr);\n"
            "    if (view.data() == nullptr || view.capacity() <= 0) return 0;\n"
            "    return view.size();\n"
            "}\n"
        )

        def _build_distmatrix_src(extra_mut: str = "") -> str:
            mid = f"{extra_mut}\n" if extra_mut else ""
            return (
                '#include "mt_hook_mock.h"\n'
                "struct DistMatrixHookSpec {\n"
                "    const char* name;\n"
                "    uint32_t    rva;\n"
                "    uint8_t     expected_sig[12];\n"
                "    size_t      sig_len;\n"
                "};\n"
                "static constexpr DistMatrixHookSpec kDmSpecs[1] = {\n"
                "    {\n"
                '        "RecalcGalacticDistanceMatrix",\n'
                "        0x00b4fc70u,\n"
                "        {0x48, 0x89, 0x4C, 0x24, 0x08, 0x55, 0x41, 0x54, 0x41, 0x55, 0x41, 0x56},\n"
                "        12u\n"
                "    },\n"
                "};\n"
                "void init_opt_distmatrix(uintptr_t exe_base, void* fn, void** orig) {\n"
                "    const auto& spec = kDmSpecs[0];\n"
                "    uintptr_t target_addr = exe_base + spec.rva;\n"
                f"{mid}"
                "    mts_install_detour(spec.name, target_addr, fn, orig, spec.expected_sig, spec.sig_len); // MARK:DM_CALL\n"
                "}\n"
            )

        ws_dm_pos = HermeticWorkspace(tmp_p / "dm_pos", extractor_exe, resource_dir)
        f_s6_lo = ws_dm_pos.write_source("opt_s6_render.cpp", s6_layout_only_cpp)
        f_dm_pos = ws_dm_pos.write_source("opt_distmatrix.cpp", _build_distmatrix_src())
        ws_dm_pos.write_census_baseline()
        cc_dm_pos = ws_dm_pos.write_compile_commands([f_s6_lo, f_dm_pos])
        out_dm_pos = tmp_p / "out_dm_pos"
        proc_dm_pos, diff_dm_pos = ws_dm_pos.run_reconciler(cc_dm_pos, out_dm_pos, min_site_floor=1)
        clang_dm_pos = _read_clang_report(out_dm_pos)
        _assert_clean_tu_parse(clang_dm_pos, diff_dm_pos, "dm_pos")
        if proc_dm_pos.returncode != 0 or diff_dm_pos.get("overall_status") != "passed":
            fail(
                f"Suite 9 (dm_pos) positive control failed (rc={proc_dm_pos.returncode}):\n"
                f"{proc_dm_pos.stdout}\n{proc_dm_pos.stderr}\n{json.dumps(diff_dm_pos, indent=2)}"
            )
        t_dm_pos = diff_dm_pos["hook_patch_reconciliation"]["per_target"]["win64_v462_9281"]
        if t_dm_pos.get("matched_count") != 1 or t_dm_pos.get("clang_verified") != 1:
            fail(f"Suite 9 (dm_pos) expected 1/1 matched RecalcGalacticDistanceMatrix, got: {t_dm_pos}")

        for dm_neg_label, dm_mut, dm_exp_reason in (
            (
                "dm_neg_ref_compound",
                "    uintptr_t& alias = target_addr;\n"
                "    alias += 4u; // MARK:DM_MUT",
                "mutated through reference alias",
            ),
            (
                "dm_neg_ref_assign",
                "    uintptr_t& alias = target_addr;\n"
                "    alias = target_addr + 4u; // MARK:DM_MUT",
                "mutated through reference alias",
            ),
            (
                "dm_neg_ptr_compound",
                "    uintptr_t* p = &target_addr;\n"
                "    *p += 4u; // MARK:DM_MUT",
                "mutated through pointer dereference",
            ),
            (
                "dm_neg_ptr_assign",
                "    uintptr_t* p = &target_addr;\n"
                "    *p = target_addr + 4u; // MARK:DM_MUT",
                "mutated through pointer dereference",
            ),
        ):
            ws_dm_neg = HermeticWorkspace(tmp_p / dm_neg_label, extractor_exe, resource_dir)
            f_s6_neg = ws_dm_neg.write_source("opt_s6_render.cpp", s6_layout_only_cpp)
            dm_neg_src = _build_distmatrix_src(dm_mut)
            f_dm_neg = ws_dm_neg.write_source("opt_distmatrix.cpp", dm_neg_src)
            ws_dm_neg.write_census_baseline()
            cc_dm_neg = ws_dm_neg.write_compile_commands([f_s6_neg, f_dm_neg])
            out_dm_neg = tmp_p / f"out_{dm_neg_label}"
            proc_dm_neg, diff_dm_neg = ws_dm_neg.run_reconciler(cc_dm_neg, out_dm_neg, min_site_floor=1)
            clang_dm_neg = _read_clang_report(out_dm_neg)
            _assert_clean_tu_parse(clang_dm_neg, diff_dm_neg, dm_neg_label)
            if proc_dm_neg.returncode == 0 or diff_dm_neg.get("overall_status") != "failed":
                fail(f"Suite 9 ({dm_neg_label}) unexpectedly passed reconciler!")
            t_dm_neg = diff_dm_neg["hook_patch_reconciliation"]["per_target"]["win64_v462_9281"]
            if t_dm_neg.get("clang_verified") != 0:
                fail(f"Suite 9 ({dm_neg_label}) expected clang_verified == 0, got: {t_dm_neg}")
            ln_dm_mut = find_marker_line(dm_neg_src, "MARK:DM_MUT")
            ln_dm_call = find_marker_line(dm_neg_src, "MARK:DM_CALL")
            _assert_clang_site_rejected(
                clang_dm_neg,
                diff_dm_neg,
                "RecalcGalacticDistanceMatrix",
                expected_call_line=ln_dm_call,
                expected_diag_lines=[ln_dm_mut],
                expected_reason_any=(dm_exp_reason,),
                require_failed=True,
            )

        # --------------------------------------------------------------------
        # 9.4 Protected Output Directory Non-Destructive Rejection (`src`, `sdk`, `abi`, `repo_root`)
        # --------------------------------------------------------------------
        ws_prot = HermeticWorkspace(tmp_p / "ws_protected_dirs", extractor_exe, resource_dir)
        ws_prot.write_census_baseline()
        valid_prot_cc = ws_prot.write_compile_commands([ws_prot.src_dir / "opt_s6_render.cpp"])
        missing_prot_cc = tmp_p / "nonexistent_protected_cc.json"

        protected_cases: List[Tuple[str, Path]] = [
            ("src", ws_prot.src_dir),
            ("sdk", ws_prot.root / "mt" / "sdk"),
            ("abi", ws_prot.abi_dir),
            ("repo_root", ws_prot.root),
        ]
        for p_label, p_dir in protected_cases:
            write_lf(
                p_dir / "reconciliation_diff.json",
                json.dumps({"sentinel_dir": p_label, "protected": True}, sort_keys=True),
            )
            write_lf(
                p_dir / "reconciliation_summary.md",
                f"# Protected Sentinel ({p_label}) — MUST REMAIN BYTE-IDENTICAL\n",
            )

        dirs_snap_before, sha_snap_before = _snapshot_tree_recursive(ws_prot.root)
        reconciler_script = TOOLS_DIR / "reconcile_verifiers.py"

        all_protected_targets: List[Tuple[str, Path]] = [
            *protected_cases,
            ("src_nonexistent_child", ws_prot.src_dir / "child_must_never_be_created"),
            ("mt_root", ws_prot.root / "mt"),
            ("existing_cpp_file", ws_prot.src_dir / "opt_s6_render.cpp"),
        ]
        for cc_mode, cc_arg in (("valid_cc", valid_prot_cc), ("missing_cc", missing_prot_cc)):
            for p_label, p_target in all_protected_targets:
                cmd = [
                    sys.executable,
                    "-B",
                    str(reconciler_script),
                    "--repo-root",
                    str(ws_prot.root),
                    "--platform",
                    "win64",
                    "--targets",
                    "win64_v462_9281",
                    "--min-site-floor",
                    "1",
                    "--compile-commands",
                    str(cc_arg),
                    "--clang-extractor",
                    str(extractor_exe),
                    "--out-dir",
                    str(p_target),
                ]
                if resource_dir is not None:
                    cmd.extend(["--resource-dir", str(resource_dir)])
                p_proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
                if p_proc.returncode != 2:
                    fail(
                        f"Suite 9.4 ({p_label}, {cc_mode}): expected exit code 2 for protected --out-dir, "
                        f"got {p_proc.returncode}:\nSTDOUT:\n{p_proc.stdout}\nSTDERR:\n{p_proc.stderr}"
                    )
                dirs_snap_after, sha_snap_after = _snapshot_tree_recursive(ws_prot.root)
                if dirs_snap_after != dirs_snap_before:
                    fail(
                        f"Suite 9.4 ({p_label}, {cc_mode}): protected --out-dir altered directory set: "
                        f"{dirs_snap_after ^ dirs_snap_before}"
                    )
                if sha_snap_after != sha_snap_before:
                    changed = {
                        k: (sha_snap_before.get(k), sha_snap_after.get(k))
                        for k in sorted(set(sha_snap_before) | set(sha_snap_after))
                        if sha_snap_before.get(k) != sha_snap_after.get(k)
                    }
                    fail(
                        f"Suite 9.4 ({p_label}, {cc_mode}): protected --out-dir overwrote or created files: {changed}"
                    )

        # --------------------------------------------------------------------
        # 9.5 Base-Field Reference, Pointer, Lambda, Helper-Param, Struct-Copy
        #     & Aggregate-Init Poisoning Matrix (+ Positive Controls)
        # --------------------------------------------------------------------
        def _build_popmod_ctx_variant_src(
            helper_stmts: str,
            outer_setup: str = "",
            extra_file_decls: str = "",
            use_helper_fn: bool = False,
        ) -> str:
            file_blk = f"{extra_file_decls}\n" if extra_file_decls else ""
            outer_blk = f"{outer_setup}\n" if outer_setup else ""
            if use_helper_fn:
                return (
                    arm_sigs_hdr
                    + "constexpr uintptr_t kRvaDirectLookup = 0x00330000u;\n"
                    + "constexpr uintptr_t kRvaReader0      = 0x00330400u;\n"
                    + "constexpr uintptr_t kRvaReader1      = 0x00330800u;\n"
                    + "struct ReaderSpec { const char* name; uintptr_t rva; const uint8_t* sig; };\n"
                    + file_blk
                    + "static bool install_with_const_ctx(\n"
                    + "    const MacContext& c, const char* hname, uintptr_t rva,\n"
                    + "    const uint8_t sig[12], void* detour, void** out_orig) {\n"
                    + f"{helper_stmts}\n"
                    + "    return c.install_detour(hname, target, sig, detour, out_orig);\n"
                    + "}\n"
                    + "void init_mac_pm(const MacContext& ctx, void* fn, void** orig) {\n"
                    + outer_blk
                    + '    install_with_const_ctx(bad_ctx, "MacPm_DirectLookup", kRvaDirectLookup, kArmSigA, fn, orig); // MARK:PM_DIRECT\n'
                    + "    const ReaderSpec kReaders[2] = {\n"
                    + '        {"MacPm_Reader0", kRvaReader0, kArmSigA},\n'
                    + '        {"MacPm_Reader1", kRvaReader1, kArmSigB},\n'
                    + "    };\n"
                    + "    for (const ReaderSpec& rs : kReaders) {\n"
                    + "        install_with_const_ctx(bad_ctx, rs.name, rs.rva, rs.sig, fn, orig); // MARK:PM_LOOP\n"
                    + "    }\n"
                    + "}\n}\n"
                )
            return (
                arm_sigs_hdr
                + "constexpr uintptr_t kRvaDirectLookup = 0x00330000u;\n"
                + "constexpr uintptr_t kRvaReader0      = 0x00330400u;\n"
                + "constexpr uintptr_t kRvaReader1      = 0x00330800u;\n"
                + "struct ReaderSpec { const char* name; uintptr_t rva; const uint8_t* sig; };\n"
                + file_blk
                + "void init_mac_pm(const MacContext& ctx, void* fn, void** orig) {\n"
                + outer_blk
                + "    auto try_hook = [&](const char* hname, uintptr_t rva, const uint8_t sig[12], void* detour, void** out_orig) {\n"
                + f"{helper_stmts}\n"
                + "        return ctx.install_detour(hname, target, sig, detour, out_orig);\n"
                + "    };\n"
                + '    try_hook("MacPm_DirectLookup", kRvaDirectLookup, kArmSigA, fn, orig); // MARK:PM_DIRECT\n'
                + "    const ReaderSpec kReaders[2] = {\n"
                + '        {"MacPm_Reader0", kRvaReader0, kArmSigA},\n'
                + '        {"MacPm_Reader1", kRvaReader1, kArmSigB},\n'
                + "    };\n"
                + "    for (const ReaderSpec& rs : kReaders) {\n"
                + "        try_hook(rs.name, rs.rva, rs.sig, fn, orig); // MARK:PM_LOOP\n"
                + "    }\n"
                + "}\n}\n"
            )

        base_ref_positive_cases: List[Tuple[str, str, str, str]] = [
            (
                "pm_base_pos_local_ctx_unmodified",
                "        MacContext local_ctx = ctx;\n"
                "        const uintptr_t target = local_ctx.exe_base + rva;",
                "",
                "",
            ),
            (
                "pm_base_pos_const_ref_to_base_field",
                "        const uintptr_t target = clean_bref + rva;",
                "    MacContext local_ctx = ctx;\n"
                "    const uintptr_t& clean_bref = local_ctx.exe_base;",
                "",
            ),
            (
                "pm_base_pos_nonbase_field_escape",
                "        const uintptr_t target = g_aux.exe_base + rva;",
                "    g_aux.exe_base = ctx.exe_base;\n"
                "    void*& r_orig = g_aux.orig_slot;\n"
                "    r_orig = orig;\n"
                "    reset_orig_slot(&g_aux.orig_slot);",
                "struct PmAuxGlobal { uintptr_t exe_base; void* orig_slot; } g_aux;\n"
                "static inline void reset_orig_slot(void** p) { if (p) *p = nullptr; }",
            ),
        ]

        for bpos_label, bpos_helper, bpos_outer, bpos_decls in base_ref_positive_cases:
            ws_bpos = HermeticWorkspace(tmp_p / bpos_label, extractor_exe, resource_dir)
            bpos_src = _build_popmod_ctx_variant_src(bpos_helper, bpos_outer, bpos_decls)
            f_bpos = ws_bpos.write_source("macos/opt_mac_popmod.cpp", bpos_src)
            ws_bpos.write_census_baseline()
            cc_bpos = ws_bpos.write_compile_commands([f_bpos], target_triple="arm64-apple-macosx14.0.0")
            out_bpos = tmp_p / f"out_{bpos_label}"
            proc_bpos, diff_bpos = ws_bpos.run_reconciler(
                cc_bpos,
                out_bpos,
                platform="macos-arm64",
                targets="macos_arm64_v462_9281",
                min_site_floor=3,
            )
            clang_bpos = _read_clang_report(out_bpos)
            _assert_clean_tu_parse(clang_bpos, diff_bpos, bpos_label)
            if proc_bpos.returncode != 0 or diff_bpos.get("overall_status") != "passed":
                fail(
                    f"Suite 9.5 ({bpos_label}) positive control expected 3/3 pass, failed (rc={proc_bpos.returncode}):\n"
                    f"{proc_bpos.stdout}\n{proc_bpos.stderr}\n{json.dumps(diff_bpos, indent=2)}"
                )
            t_bpos = diff_bpos["hook_patch_reconciliation"]["per_target"]["macos_arm64_v462_9281"]
            if t_bpos.get("matched_count") != 3 or t_bpos.get("clang_verified") != 3:
                fail(f"Suite 9.5 ({bpos_label}) expected 3/3 matched & clang_verified, got: {t_bpos}")

        # Negative matrix covering all 6 base-field reference/pointer/lambda/helper-param/copy/aggregate-init classes:
        #   (label, helper_stmts, outer_setup, extra_file_decls, use_helper_fn)
        base_ref_negative_cases: List[Tuple[str, str, str, str, bool]] = [
            # Variant 1: Direct & chained reference to base field + reading back via base_ref
            (
                "pm_base_neg_v1a_ref_field_compound",
                "        MacContext local_ctx = ctx;\n"
                "        uintptr_t& rb = local_ctx.exe_base;\n"
                "        rb += 4u; // MARK:BASE_MUT\n"
                "        const uintptr_t target = local_ctx.exe_base + rva;",
                "",
                "",
                False,
            ),
            (
                "pm_base_neg_v1b_chained_ctx_ref_field",
                "        MacContext local_ctx = ctx;\n"
                "        auto& rc = local_ctx;\n"
                "        uintptr_t& rb = rc.exe_base;\n"
                "        rb = rc.exe_base + 4u; // MARK:BASE_MUT\n"
                "        const uintptr_t target = local_ctx.exe_base + rva;",
                "",
                "",
                False,
            ),
            (
                "pm_base_neg_v1c_read_via_base_ref_after_mut",
                "        MacContext local_ctx = ctx;\n"
                "        uintptr_t& base_ref = local_ctx.exe_base;\n"
                "        local_ctx.exe_base += 4u; // MARK:BASE_MUT\n"
                "        const uintptr_t target = base_ref + rva;",
                "",
                "",
                False,
            ),
            # Variant 2: Pointer to base field & non-const call escapes (field ptr + whole ctx ref)
            (
                "pm_base_neg_v2a_ptr_field_compound",
                "        MacContext local_ctx = ctx;\n"
                "        uintptr_t* pb = &local_ctx.exe_base;\n"
                "        *pb += 4u; // MARK:BASE_MUT\n"
                "        const uintptr_t target = local_ctx.exe_base + rva;",
                "",
                "",
                False,
            ),
            (
                "pm_base_neg_v2b_escape_base_field_ptr",
                "        MacContext local_ctx = ctx;\n"
                "        ext_tweak_base_ptr(&local_ctx.exe_base); // MARK:BASE_MUT\n"
                "        const uintptr_t target = local_ctx.exe_base + rva;",
                "",
                "extern void ext_tweak_base_ptr(uintptr_t* p);",
                False,
            ),
            (
                "pm_base_neg_v2c_escape_whole_ctx_ref",
                "        MacContext local_ctx = ctx;\n"
                "        ext_mutate_ctx(local_ctx); // MARK:BASE_MUT\n"
                "        const uintptr_t target = local_ctx.exe_base + rva;",
                "",
                "extern void ext_mutate_ctx(MacContext& c);",
                False,
            ),
            # Variant 3: Enclosing-scope reference/pointer mutated outside & read inside inner `[&]` lambda
            (
                "pm_base_neg_v3a_outer_ctx_ref_in_lambda",
                "        const uintptr_t target = ref_ctx.exe_base + rva;",
                "    MacContext local_ctx = ctx;\n"
                "    MacContext& ref_ctx = local_ctx;\n"
                "    uintptr_t& rb = ref_ctx.exe_base;\n"
                "    rb += 4u; // MARK:BASE_MUT",
                "",
                False,
            ),
            (
                "pm_base_neg_v3b_outer_base_ref_in_lambda",
                "        const uintptr_t target = outer_bref + rva;",
                "    MacContext local_ctx = ctx;\n"
                "    uintptr_t& outer_bref = local_ctx.exe_base;\n"
                "    outer_bref += 4u; // MARK:BASE_MUT",
                "",
                False,
            ),
            # Variant 4: 0-arg `[&]` capturing lambda & immediately-invoked `[&](){...}()` mutating base field
            (
                "pm_base_neg_v4a_iife_lambda_mut",
                "        MacContext local_ctx = ctx;\n"
                "        [&]() { local_ctx.exe_base += 4u; }(); // MARK:BASE_MUT\n"
                "        const uintptr_t target = local_ctx.exe_base + rva;",
                "",
                "",
                False,
            ),
            (
                "pm_base_neg_v4b_named_lambda_via_ref",
                "        MacContext local_ctx = ctx;\n"
                "        uintptr_t& rb = local_ctx.exe_base;\n"
                "        auto tweak = [&]() {\n"
                "            rb += 4u; // MARK:BASE_MUT\n"
                "        };\n"
                "        tweak();\n"
                "        const uintptr_t target = local_ctx.exe_base + rva;",
                "",
                "",
                False,
            ),
            # Variant 5: Struct copy constructor & copy assignment propagation of PoisonedBaseObjs
            (
                "pm_base_neg_v5a_struct_copy_poison",
                "        MacContext c1 = ctx;\n"
                "        uintptr_t& rb = c1.exe_base;\n"
                "        rb += 4u; // MARK:BASE_MUT\n"
                "        MacContext c2 = c1;\n"
                "        const uintptr_t target = c2.exe_base + rva;",
                "",
                "",
                False,
            ),
            (
                "pm_base_neg_v5b_struct_assign_poison",
                "        MacContext c1 = ctx;\n"
                "        uintptr_t& rb = c1.exe_base;\n"
                "        rb += 4u;\n"
                "        MacContext c2 = ctx;\n"
                "        c2 = c1; // MARK:BASE_MUT\n"
                "        const uintptr_t target = c2.exe_base + rva;",
                "",
                "",
                False,
            ),
            # Variant 6: Aggregate init with displaced base & helper receiving poisoned `const MacContext&`
            (
                "pm_base_neg_v6a_aggregate_init_disp",
                "        MacContext c2{ ctx.exe_base + 4u, ctx.install_detour, ctx.apply_patch }; // MARK:BASE_MUT\n"
                "        const uintptr_t target = c2.exe_base + rva;",
                "",
                "",
                False,
            ),
            (
                "pm_base_neg_v6b_helper_const_ref_poisoned_arg",
                "    const uintptr_t target = c.exe_base + rva;",
                "    MacContext bad_ctx = ctx;\n"
                "    uintptr_t& rb = bad_ctx.exe_base;\n"
                "    rb += 4u; // MARK:BASE_MUT",
                "",
                True,
            ),
        ]

        for bneg_label, bneg_helper, bneg_outer, bneg_decls, bneg_use_fn in base_ref_negative_cases:
            ws_bneg = HermeticWorkspace(tmp_p / bneg_label, extractor_exe, resource_dir)
            bneg_src = _build_popmod_ctx_variant_src(
                bneg_helper, bneg_outer, bneg_decls, use_helper_fn=bneg_use_fn
            )
            f_bneg = ws_bneg.write_source("macos/opt_mac_popmod.cpp", bneg_src)
            ws_bneg.write_census_baseline()
            cc_bneg = ws_bneg.write_compile_commands([f_bneg], target_triple="arm64-apple-macosx14.0.0")
            out_bneg = tmp_p / f"out_{bneg_label}"
            proc_bneg, diff_bneg = ws_bneg.run_reconciler(
                cc_bneg,
                out_bneg,
                platform="macos-arm64",
                targets="macos_arm64_v462_9281",
                min_site_floor=3,
            )
            clang_bneg = _read_clang_report(out_bneg)
            _assert_clean_tu_parse(clang_bneg, diff_bneg, bneg_label)
            if proc_bneg.returncode == 0 or diff_bneg.get("overall_status") != "failed":
                fail(f"Suite 9.5 ({bneg_label}) unexpectedly passed reconciler!")
            t_bneg = diff_bneg["hook_patch_reconciliation"]["per_target"]["macos_arm64_v462_9281"]
            if t_bneg.get("clang_verified") != 0:
                fail(f"Suite 9.5 ({bneg_label}) expected clang_verified == 0, got: {t_bneg}")

            ln_bmut = find_marker_line(bneg_src, "MARK:BASE_MUT")
            ln_bdirect = find_marker_line(bneg_src, "MARK:PM_DIRECT")
            ln_bloop = find_marker_line(bneg_src, "MARK:PM_LOOP")
            for sname, call_ln in (
                ("MacPm_DirectLookup", ln_bdirect),
                ("MacPm_Reader0", ln_bloop),
                ("MacPm_Reader1", ln_bloop),
            ):
                _assert_clang_site_rejected(
                    clang_bneg,
                    diff_bneg,
                    sname,
                    expected_call_line=call_ln,
                    expected_diag_lines=[ln_bmut],
                    expected_reason_any=("module base field mutated to non-base value",),
                    require_failed=True,
                )

    print(
        "  [PASS] PopMod 3-site matrix (11 cases), indirect copy ref/ptr mutations, Win64 opt_distmatrix ref/ptr, protected --out-dir guard, and 17 base-field ref/ptr/lambda/copy/init cases verified."
    )


# ============================================================================
# 10. Phase 1.5 Support-Boundary Closure: Full 27-Scenario Matrix (18 Bad / 9 Good)
#     + Paired Windows `MtContext` / `HookSpec` Variants + Observational EMA Probe
# ============================================================================

def test_p15_27_scenario_support_boundary_and_controls(
    extractor_exe: Path,
    resource_dir: Optional[Path],
) -> None:
    print("=== [10/10] Phase 1.5 Support-Boundary Closure: 27-Scenario Matrix (18 Bad / 9 Good) + Win64 Variants ===")

    arm_sigs_hdr = (
        '#include "mac_hook_mock.h"\n'
        "namespace mts::mac {\n"
        "constexpr uint8_t kArmSigA[12] = {\n"
        "    0xFF, 0x83, 0x02, 0xD1, 0xFA, 0x67, 0x05, 0xA9, 0xF8, 0x5F, 0x06, 0xA9\n"
        "};\n"
        "constexpr uint8_t kArmSigB[12] = {\n"
        "    0xFD, 0x7B, 0xBF, 0xA9, 0xFD, 0x03, 0x00, 0x91, 0xF3, 0x53, 0x01, 0xA9\n"
        "};\n"
        "constexpr uint8_t kArmSigWrong[12] = {\n"
        "    0x1F, 0x20, 0x03, 0xD5, 0x1F, 0x20, 0x03, 0xD5, 0x1F, 0x20, 0x03, 0xD5\n"
        "};\n"
        "using U = uintptr_t;\n"
        "using Ctx = MacContext;\n"
        "inline void bump(U& x) { x += 4u; }\n"
    )

    def _build_popmod_27_src(body_stmts: str) -> str:
        return (
            arm_sigs_hdr
            + "constexpr uintptr_t kRvaDirectLookup = 0x00330000u;\n"
            + "constexpr uintptr_t kRvaReader0      = 0x00330400u;\n"
            + "constexpr uintptr_t kRvaReader1      = 0x00330800u;\n"
            + "struct ReaderSpec { const char* name; uintptr_t rva; const uint8_t* sig; };\n"
            + "void init_mac_pm(const MacContext& ctx, void* fn, void** orig) {\n"
            + "    auto try_hook = [&](const char* hname, uintptr_t rva, const uint8_t sig[12], void* detour, void** out_orig) {\n"
            + f"{body_stmts}\n"
            + "        return ctx.install_detour(hname, target, sig, detour, out_orig);\n"
            + "    };\n"
            + '    try_hook("MacPm_DirectLookup", kRvaDirectLookup, kArmSigA, fn, orig); // MARK:PM_DIRECT\n'
            + "    const ReaderSpec kReaders[2] = {\n"
            + '        {"MacPm_Reader0", kRvaReader0, kArmSigA},\n'
            + '        {"MacPm_Reader1", kRvaReader1, kArmSigB},\n'
            + "    };\n"
            + "    for (const ReaderSpec& rs : kReaders) {\n"
            + "        try_hook(rs.name, rs.rva, rs.sig, fn, orig); // MARK:PM_LOOP\n"
            + "    }\n"
            + "}\n}\n"
        )

    # Exact 27-scenario matrix (9 good controls `is_bad=False` + 18 bad mutations `is_bad=True`):
    scenarios_27: List[Tuple[str, bool, str, Tuple[str, ...]]] = [
        (
            "normal",
            False,
            "        auto local = ctx;\n"
            "        U target = local.exe_base + rva;",
            (),
        ),
        (
            "read_ref",
            False,
            "        auto local = ctx;\n"
            "        auto& ref = local.exe_base; (void)ref;\n"
            "        U target = local.exe_base + rva;",
            (),
        ),
        (
            "read_ptr",
            False,
            "        auto local = ctx;\n"
            "        auto* p = &local.exe_base; (void)p;\n"
            "        U target = local.exe_base + rva;",
            (),
        ),
        (
            "direct",
            True,
            "        auto local = ctx;\n"
            "        local.exe_base += 4u; // MARK:S27_MUT\n"
            "        U target = local.exe_base + rva;",
            ("MARK:S27_MUT",),
        ),
        (
            "assign",
            True,
            "        auto local = ctx;\n"
            "        local.exe_base = ctx.exe_base + 4u; // MARK:S27_MUT\n"
            "        U target = local.exe_base + rva;",
            ("MARK:S27_MUT",),
        ),
        (
            "alias",
            True,
            "        auto local = ctx;\n"
            "        auto& ref = local.exe_base;\n"
            "        ref += 4u; // MARK:S27_MUT\n"
            "        U target = local.exe_base + rva;",
            ("MARK:S27_MUT",),
        ),
        (
            "ptr",
            True,
            "        auto local = ctx;\n"
            "        auto* p = &local.exe_base;\n"
            "        *p += 4u; // MARK:S27_MUT\n"
            "        U target = local.exe_base + rva;",
            ("MARK:S27_MUT",),
        ),
        (
            "bind_ref",
            True,
            "        auto local = ctx;\n"
            "        auto& [base, install, patch, other] = local;\n"
            "        base += 4u; // MARK:S27_MUT\n"
            "        U target = local.exe_base + rva;",
            ("MARK:S27_MUT",),
        ),
        (
            "bind_copy",
            False,
            "        auto local = ctx;\n"
            "        auto [base, install, patch, other] = local;\n"
            "        base += 4u;\n"
            "        U target = local.exe_base + rva;",
            (),
        ),
        (
            "pm",
            True,
            "        auto local = ctx;\n"
            "        auto pm = &Ctx::exe_base;\n"
            "        local.*pm += 4u; // MARK:S27_MUT\n"
            "        U target = local.exe_base + rva;",
            ("MARK:S27_MUT",),
        ),
        (
            "return_ref",
            True,
            "        auto local = ctx;\n"
            "        auto field = [&]() -> U& { return local.exe_base; };\n"
            "        field() += 4u; // MARK:S27_MUT\n"
            "        U target = local.exe_base + rva;",
            ("MARK:S27_MUT",),
        ),
        (
            "holder",
            True,
            "        auto local = ctx;\n"
            "        struct H { U& x; };\n"
            "        H h{local.exe_base};\n"
            "        h.x += 4u; // MARK:S27_MUT\n"
            "        U target = local.exe_base + rva;",
            ("MARK:S27_MUT",),
        ),
        (
            "lambda",
            True,
            "        auto local = ctx;\n"
            "        [&]() { local.exe_base += 4u; }(); // MARK:S27_MUT\n"
            "        U target = local.exe_base + rva;",
            ("MARK:S27_MUT",),
        ),
        (
            "helper",
            True,
            "        auto local = ctx;\n"
            "        bump(local.exe_base); // MARK:S27_MUT\n"
            "        U target = local.exe_base + rva;",
            ("MARK:S27_MUT",),
        ),
        (
            "other",
            False,
            "        auto local = ctx;\n"
            "        local.other += 4u;\n"
            "        U target = local.exe_base + rva;",
            (),
        ),
        (
            "late",
            False,
            "        auto local = ctx;\n"
            "        U target = local.exe_base + rva;\n"
            "        local.exe_base += 4u;",
            (),
        ),
        (
            "late_ref",
            False,
            "        auto local = ctx;\n"
            "        U target = local.exe_base + rva;\n"
            "        auto& ref = local.exe_base;\n"
            "        ref += 4u;",
            (),
        ),
        (
            "early_rva",
            True,
            "        auto local = ctx;\n"
            "        rva += 4u; // MARK:S27_MUT\n"
            "        U target = local.exe_base + rva;",
            ("MARK:S27_MUT",),
        ),
        (
            "late_rva",
            False,
            "        auto local = ctx;\n"
            "        U target = local.exe_base + rva;\n"
            "        rva += 4u;",
            (),
        ),
        (
            "target_ref",
            True,
            "        auto local = ctx;\n"
            "        U target = local.exe_base + rva;\n"
            "        auto& ref = target;\n"
            "        ref += 4u; // MARK:S27_MUT",
            ("MARK:S27_MUT",),
        ),
        (
            "target_ptr",
            True,
            "        auto local = ctx;\n"
            "        U target = local.exe_base + rva;\n"
            "        auto* p = &target;\n"
            "        *p += 4u; // MARK:S27_MUT",
            ("MARK:S27_MUT",),
        ),
        (
            "target_direct",
            True,
            "        auto local = ctx;\n"
            "        U target = local.exe_base + rva;\n"
            "        target += 4u; // MARK:S27_MUT",
            ("MARK:S27_MUT",),
        ),
        (
            "target_lambda",
            True,
            "        auto local = ctx;\n"
            "        U target = local.exe_base + rva;\n"
            "        [&]() { target += 4u; }(); // MARK:S27_MUT",
            ("MARK:S27_MUT",),
        ),
        (
            "branch",
            True,
            "        auto local = ctx;\n"
            "        if (fn) local.exe_base += 4u; // MARK:S27_MUT\n"
            "        U target = local.exe_base + rva;",
            ("MARK:S27_MUT",),
        ),
        (
            "restored",
            False,
            "        auto local = ctx;\n"
            "        local.exe_base += 4u;\n"
            "        local.exe_base = ctx.exe_base;\n"
            "        U target = local.exe_base + rva;",
            (),
        ),
        (
            "aggregate",
            True,
            "        Ctx local{ctx.exe_base + 4u, ctx.install_detour, ctx.apply_patch, ctx.other}; // MARK:S27_MUT\n"
            "        U target = local.exe_base + rva;",
            ("MARK:S27_MUT",),
        ),
        (
            "displaced",
            True,
            "        auto local = ctx;\n"
            "        U target = (local.exe_base + 4u) + rva; // MARK:S27_MUT",
            ("MARK:S27_MUT",),
        ),
    ]

    if len(scenarios_27) != 27:
        fail(f"Expected 27 scenarios, got {len(scenarios_27)}")
    if sum(1 for _, bad, _, _ in scenarios_27 if bad) != 18:
        fail("Expected exactly 18 bad scenarios in 27-scenario matrix")
    if sum(1 for _, bad, _, _ in scenarios_27 if not bad) != 9:
        fail("Expected exactly 9 good controls in 27-scenario matrix")

    # Cases where LLVM ExprMutationAnalyzer genuinely reports a mutation on
    # `local`, `rva`, `target`, `exe_base`, `p`, `ref`, or `<decomposition>`
    # (exact 22/27 ground truth vs 5/27 with 0 relevant EMA mutations:
    # `normal`, `read_ref`, `bind_copy`, `aggregate`, `displaced`).
    ema_expect_relevant_hit: Set[str] = {
        "read_ptr",
        "direct",
        "assign",
        "alias",
        "ptr",
        "bind_ref",
        "pm",
        "return_ref",
        "holder",
        "lambda",
        "helper",
        "other",
        "late",
        "late_ref",
        "early_rva",
        "late_rva",
        "target_ref",
        "target_ptr",
        "target_direct",
        "target_lambda",
        "branch",
        "restored",
    }
    tracked_ema_symbols: Set[str] = {
        "local",
        "rva",
        "target",
        "target_addr",
        "exe_base",
    }

    def _assert_authentic_ema_probes(
        c_doc: Dict[str, Any],
        d_doc: Dict[str, Any],
        ctx_label: str,
        expect_hit: Optional[bool] = None,
    ) -> None:
        probes = c_doc.get("llvm_probes")
        obs = d_doc.get("llvm_probes_observational")
        if (
            not isinstance(probes, dict)
            or probes.get("present") is not True
            or probes.get("gating") is not False
            or probes.get("mode") != "observational"
        ):
            fail(f"Suite 10 ({ctx_label}): missing or invalid raw llvm_probes section: {probes}")
        if (
            not isinstance(obs, dict)
            or obs.get("present") is not True
            or obs.get("gating") is not False
            or obs.get("mode") != "observational"
        ):
            fail(f"Suite 10 ({ctx_label}): missing or invalid diff llvm_probes_observational section: {obs}")
        analyzed_fns_raw = probes.get("ema_analyzed_functions")
        if (
            not isinstance(analyzed_fns_raw, int)
            or isinstance(analyzed_fns_raw, bool)
            or analyzed_fns_raw < 1
            or obs.get("ema_analyzed_functions") != analyzed_fns_raw
        ):
            fail(f"Suite 10 ({ctx_label}): expected int ema_analyzed_functions >= 1, got probes={probes}, obs={obs}")
        hints = probes.get("ema_mutation_hints")
        raw_hint_cnt = probes.get("ema_mutation_hint_count")
        if (
            not isinstance(hints, list)
            or not isinstance(raw_hint_cnt, int)
            or isinstance(raw_hint_cnt, bool)
            or raw_hint_cnt < 0
            or len(hints) != raw_hint_cnt
        ):
            fail(f"Suite 10 ({ctx_label}): malformed ema_mutation_hints list/count in {probes}")
        if obs.get("ema_mutation_hint_count") != len(hints):
            fail(f"Suite 10 ({ctx_label}): diff hint count mismatch ({obs} vs {len(hints)})")
        for h in hints:
            if (
                not isinstance(h, dict)
                or int(h.get("mutation_line") or 0) <= 0
                or not str(h.get("mutation_stmt_class") or "").strip()
                or not str(h.get("symbol") or "").strip()
            ):
                fail(f"Suite 10 ({ctx_label}): invalid EMA hint entry: {h}")
        if expect_hit is not None:
            rel_hits = [h for h in hints if h.get("symbol") in tracked_ema_symbols]
            if expect_hit and not rel_hits:
                fail(
                    f"Suite 10 ({ctx_label}): expected authentic EMA mutation hint on {sorted(tracked_ema_symbols)}, "
                    f"got hints={hints}"
                )
            if not expect_hit and rel_hits:
                fail(
                    f"Suite 10 ({ctx_label}): expected 0 EMA mutation hints on {sorted(tracked_ema_symbols)}, "
                    f"got rel_hits={rel_hits}"
                )

    with tempfile.TemporaryDirectory(prefix="mts_p15_s27_") as tmp:
        tmp_p = Path(tmp)
        bad_blocked = 0
        good_passed = 0

        s27_expected_reasons: Dict[str, str] = {
            "direct": "module base field mutated to non-base value",
            "assign": "module base field mutated to non-base value",
            "alias": "module base field mutated to non-base value",
            "ptr": "module base field mutated to non-base value",
            "bind_ref": "module base field mutated to non-base value",
            "pm": "module base field mutated to non-base value",
            "return_ref": "module base field mutated to non-base value",
            "holder": "module base field mutated to non-base value",
            "lambda": "module base field mutated to non-base value",
            "helper": "module base field mutated to non-base value",
            "early_rva": "target/rva parameter mutated before address computation",
            "target_ref": "mutated through reference alias",
            "target_ptr": "mutated through pointer dereference",
            "target_direct": "target/rva variable mutated before install call",
            "target_lambda": "target/rva variable mutated before install call",
            "branch": "module base field mutated to non-base value",
            "aggregate": "module base field mutated to non-base value",
            "displaced": "extra displacement or out-of-range offset added to module base",
        }

        for case_name, is_bad, body_stmts, markers in scenarios_27:
            ws = HermeticWorkspace(tmp_p / f"s27_{case_name}", extractor_exe, resource_dir)
            src = _build_popmod_27_src(body_stmts.replace("U target =", "uintptr_t target ="))
            f_pm = ws.write_source("macos/opt_mac_popmod.cpp", src)
            hdr = f_pm.with_name("mac_hook_mock.h")
            hdr_txt = hdr.read_text(encoding="utf-8")
            write_lf(hdr, hdr_txt.replace("    apply_patch;", "    apply_patch;\n    uintptr_t other;"))
            ws.write_census_baseline()
            cc = ws.write_compile_commands([f_pm], target_triple="arm64-apple-macosx14.0.0")
            out_dir = tmp_p / f"out_s27_{case_name}"
            proc, diff_doc = ws.run_reconciler(
                cc,
                out_dir,
                platform="macos-arm64",
                targets="macos_arm64_v462_9281",
                min_site_floor=3,
            )
            clang_doc = _read_clang_report(out_dir)
            _assert_clean_tu_parse(clang_doc, diff_doc, f"s27:{case_name}")
            _assert_authentic_ema_probes(
                clang_doc,
                diff_doc,
                f"s27:{case_name}",
                expect_hit=(case_name in ema_expect_relevant_hit),
            )

            t_rec = diff_doc["hook_patch_reconciliation"]["per_target"]["macos_arm64_v462_9281"]
            if not is_bad:
                if proc.returncode != 0 or diff_doc.get("overall_status") != "passed":
                    fail(
                        f"Suite 10 positive control '{case_name}' falsely rejected (rc={proc.returncode}):\n"
                        f"{json.dumps(diff_doc, indent=2)}"
                    )
                if t_rec.get("matched_count") != 3 or t_rec.get("clang_verified") != 3:
                    fail(f"Suite 10 positive control '{case_name}' expected 3/3 clang_verified, got: {t_rec}")
                good_passed += 1
            else:
                if proc.returncode == 0 or diff_doc.get("overall_status") != "failed":
                    fail(f"Suite 10 negative scenario '{case_name}' slipped through reconciler (rc=0)!")
                if t_rec.get("clang_verified") != 0:
                    fail(
                        f"Suite 10 negative scenario '{case_name}' was NOT blocked by Clang backend "
                        f"(clang_verified={t_rec.get('clang_verified')}): {t_rec}"
                    )
                mut_lines = [find_marker_line(src, m) for m in markers]
                ln_direct = find_marker_line(src, "MARK:PM_DIRECT")
                ln_loop = find_marker_line(src, "MARK:PM_LOOP")
                exp_s27_reason = s27_expected_reasons[case_name]
                for site_name, call_ln in (
                    ("MacPm_DirectLookup", ln_direct),
                    ("MacPm_Reader0", ln_loop),
                    ("MacPm_Reader1", ln_loop),
                ):
                    _assert_clang_site_rejected(
                        clang_doc,
                        diff_doc,
                        site_name,
                        expected_call_line=call_ln,
                        expected_diag_lines=mut_lines,
                        expected_reason_any=(exp_s27_reason,),
                        require_failed=True,
                    )
                bad_blocked += 1

        if bad_blocked != 18 or good_passed != 9:
            fail(f"Suite 10 27-scenario tally mismatch: bad_blocked={bad_blocked}/18, good_passed={good_passed}/9")

        # --------------------------------------------------------------------
        # 10.2 P1 Callee-Internal Local Reference Return & P2 Field-Sensitive
        #      Member-Pointer Matrix on 3-Site PopMod Fixture
        # --------------------------------------------------------------------
        def _build_popmod_ext_src(body_stmts: str, extra_ns_decls: str = "") -> str:
            ns_blk = f"{extra_ns_decls}\n" if extra_ns_decls else ""
            return (
                arm_sigs_hdr
                + "constexpr uintptr_t kRvaDirectLookup = 0x00330000u;\n"
                + "constexpr uintptr_t kRvaReader0      = 0x00330400u;\n"
                + "constexpr uintptr_t kRvaReader1      = 0x00330800u;\n"
                + "struct ReaderSpec { const char* name; uintptr_t rva; const uint8_t* sig; };\n"
                + ns_blk
                + "void init_mac_pm(const MacContext& ctx, void* fn, void** orig) {\n"
                + "    auto try_hook = [&](const char* hname, uintptr_t rva, const uint8_t sig[12], void* detour, void** out_orig) {\n"
                + f"{body_stmts}\n"
                + "        return ctx.install_detour(hname, target, sig, detour, out_orig);\n"
                + "    };\n"
                + '    try_hook("MacPm_DirectLookup", kRvaDirectLookup, kArmSigA, fn, orig); // MARK:PM_DIRECT\n'
                + "    const ReaderSpec kReaders[2] = {\n"
                + '        {"MacPm_Reader0", kRvaReader0, kArmSigA},\n'
                + '        {"MacPm_Reader1", kRvaReader1, kArmSigB},\n'
                + "    };\n"
                + "    for (const ReaderSpec& rs : kReaders) {\n"
                + "        try_hook(rs.name, rs.rva, rs.sig, fn, orig); // MARK:PM_LOOP\n"
                + "    }\n"
                + "}\n}\n"
            )

        popmod_followup_cases: List[Tuple[str, bool, str, str]] = [
            (
                "pm3_return_local_ref_bad",
                True,
                "        auto local = ctx;\n"
                "        auto field = [&]() -> U& {\n"
                "            U& r = local.exe_base;\n"
                "            return r;\n"
                "        };\n"
                "        field() += 4u; // MARK:PM3_MUT\n"
                "        uintptr_t target = local.exe_base + rva;",
                "",
            ),
            (
                "pm3_return_chained_local_ref_bad",
                True,
                "        auto local = ctx;\n"
                "        auto field = [&]() -> U& {\n"
                "            U& r1 = local.exe_base;\n"
                "            U& r2 = r1;\n"
                "            return r2;\n"
                "        };\n"
                "        field() += 4u; // MARK:PM3_MUT\n"
                "        uintptr_t target = local.exe_base + rva;",
                "",
            ),
            (
                "pm3_return_local_ptr_deref_bad",
                True,
                "        auto local = ctx;\n"
                "        auto field = [&]() -> U& {\n"
                "            U* p = nullptr;\n"
                "            p = &local.exe_base;\n"
                "            return *p;\n"
                "        };\n"
                "        field() += 4u; // MARK:PM3_MUT\n"
                "        uintptr_t target = local.exe_base + rva;",
                "",
            ),
            (
                "pm3_return_local_bind_ref_bad",
                True,
                "        auto local = ctx;\n"
                "        auto field = [&]() -> U& {\n"
                "            auto& [b, i, p, o] = local;\n"
                "            return b;\n"
                "        };\n"
                "        field() += 4u; // MARK:PM3_MUT\n"
                "        uintptr_t target = local.exe_base + rva;",
                "",
            ),
            (
                "pm3_return_local_holder_bad",
                True,
                "        auto local = ctx;\n"
                "        auto field = [&]() -> U& {\n"
                "            struct H { U& x; };\n"
                "            H h{local.exe_base};\n"
                "            return h.x;\n"
                "        };\n"
                "        field() += 4u; // MARK:PM3_MUT\n"
                "        uintptr_t target = local.exe_base + rva;",
                "",
            ),
            (
                "pm3_return_member_method_local_ref_bad",
                True,
                "        auto local = ctx;\n"
                "        struct Getter {\n"
                "            Ctx& c;\n"
                "            U& get() const { U& r = c.exe_base; return r; }\n"
                "        };\n"
                "        Getter g{local};\n"
                "        g.get() += 4u; // MARK:PM3_MUT\n"
                "        uintptr_t target = local.exe_base + rva;",
                "",
            ),
            (
                "pm3_return_opaque_local_ref_bad",
                True,
                "        auto local = ctx;\n"
                "        auto field = [&]() -> U& {\n"
                "            U& r = ext_opaque_pick(local.exe_base, local.other); // MARK:PM3_MUT\n"
                "            return r;\n"
                "        };\n"
                "        field() += 4u;\n"
                "        uintptr_t target = local.exe_base + rva;",
                "extern U& ext_opaque_pick(U&, U&);",
            ),
            (
                "pm3_return_local_ref_other_good",
                False,
                "        auto local = ctx;\n"
                "        auto field = [&]() -> U& {\n"
                "            U& r = local.other;\n"
                "            return r;\n"
                "        };\n"
                "        field() += 4u;\n"
                "        uintptr_t target = local.exe_base + rva;",
                "",
            ),
            (
                "pm3_return_local_ref_readonly_good",
                False,
                "        auto local = ctx;\n"
                "        auto field = [&]() -> U& {\n"
                "            U& r = local.exe_base;\n"
                "            return r;\n"
                "        };\n"
                "        const U& ro = field(); (void)ro;\n"
                "        uintptr_t target = local.exe_base + rva;",
                "",
            ),
            (
                "pm3_memptr_other_field_good",
                False,
                "        auto local = ctx;\n"
                "        auto pm = &Ctx::other;\n"
                "        local.*pm += 4u;\n"
                "        uintptr_t target = local.exe_base + rva;",
                "",
            ),
            (
                "pm3_memptr_reassigned_to_other_good",
                False,
                "        auto local = ctx;\n"
                "        auto pm = &Ctx::exe_base;\n"
                "        pm = &Ctx::other;\n"
                "        local.*pm += 4u;\n"
                "        uintptr_t target = local.exe_base + rva;",
                "",
            ),
            (
                "pm3_memptr_reassigned_to_base_bad",
                True,
                "        auto local = ctx;\n"
                "        auto pm = &Ctx::other;\n"
                "        pm = &Ctx::exe_base;\n"
                "        local.*pm += 4u; // MARK:PM3_MUT\n"
                "        uintptr_t target = local.exe_base + rva;",
                "",
            ),
            # Unconfirmed indirect pointer & member-pointer redirections -> MUST mark `needs_review`
            (
                "pm3_indirect_ptr_via_ptrptr_nr",
                True,
                "        auto local = ctx;\n"
                "        auto field = [&]() -> U& {\n"
                "            U* p = &local.other;\n"
                "            U** pp = &p;\n"
                "            *pp = &local.exe_base;\n"
                "            return *p;\n"
                "        };\n"
                "        field() += 4u; // MARK:PM3_MUT\n"
                "        uintptr_t target = local.exe_base + rva;",
                "",
            ),
            (
                "pm3_indirect_ptr_via_refptr_nr",
                True,
                "        auto local = ctx;\n"
                "        auto field = [&]() -> U& {\n"
                "            U* p = &local.other;\n"
                "            U*& rp = p;\n"
                "            rp = &local.exe_base;\n"
                "            return *p;\n"
                "        };\n"
                "        field() += 4u; // MARK:PM3_MUT\n"
                "        uintptr_t target = local.exe_base + rva;",
                "",
            ),
            (
                "pm3_indirect_ptr_via_body_call_bad",
                True,
                "        auto local = ctx;\n"
                "        auto field = [&]() -> U& {\n"
                "            U* p = &local.other;\n"
                "            retarget_from_const_ctx(&p, local); // MARK:PM3_MUT\n"
                "            return *p;\n"
                "        };\n"
                "        field() += 4u;\n"
                "        uintptr_t target = local.exe_base + rva;",
                "static inline void retarget_from_const_ctx(U** pp, const Ctx& c) { *pp = const_cast<U*>(&c.exe_base); }",
            ),
            (
                "pm3_indirect_ptr_via_ext_call_nr",
                True,
                "        auto local = ctx;\n"
                "        auto field = [&]() -> U& {\n"
                "            U* p = &local.other;\n"
                "            ext_retarget_from_const_ctx(&p, local);\n"
                "            return *p;\n"
                "        };\n"
                "        field() += 4u; // MARK:PM3_MUT\n"
                "        uintptr_t target = local.exe_base + rva;",
                "extern void ext_retarget_from_const_ctx(U** pp, const Ctx& c);",
            ),
            (
                "pm3_memptr_ret_reassigned_nr",
                True,
                "        auto local = ctx;\n"
                "        auto get_pm = []() {\n"
                "            auto pm = &Ctx::other;\n"
                "            pm = &Ctx::exe_base;\n"
                "            return pm;\n"
                "        };\n"
                "        local.*(get_pm()) += 4u; // MARK:PM3_MUT\n"
                "        uintptr_t target = local.exe_base + rva;",
                "",
            ),
            (
                "pm3_memptr_indirect_ptr_nr",
                True,
                "        auto local = ctx;\n"
                "        auto pm = &Ctx::other;\n"
                "        auto* ppm = &pm;\n"
                "        *ppm = &Ctx::exe_base;\n"
                "        local.*pm += 4u; // MARK:PM3_MUT\n"
                "        uintptr_t target = local.exe_base + rva;",
                "",
            ),
            (
                "pm3_memptr_indirect_ref_nr",
                True,
                "        auto local = ctx;\n"
                "        auto pm = &Ctx::other;\n"
                "        auto& rpm = pm;\n"
                "        rpm = &Ctx::exe_base;\n"
                "        local.*pm += 4u; // MARK:PM3_MUT\n"
                "        uintptr_t target = local.exe_base + rva;",
                "",
            ),
        ]

        for pm3_name, pm3_bad, pm3_body, pm3_decls in popmod_followup_cases:
            ws_pm3 = HermeticWorkspace(tmp_p / pm3_name, extractor_exe, resource_dir)
            src_pm3 = _build_popmod_ext_src(pm3_body, pm3_decls)
            f_pm3 = ws_pm3.write_source("macos/opt_mac_popmod.cpp", src_pm3)
            hdr_pm3 = f_pm3.with_name("mac_hook_mock.h")
            write_lf(
                hdr_pm3,
                hdr_pm3.read_text(encoding="utf-8").replace("    apply_patch;", "    apply_patch;\n    uintptr_t other;"),
            )
            ws_pm3.write_census_baseline()
            cc_pm3 = ws_pm3.write_compile_commands([f_pm3], target_triple="arm64-apple-macosx14.0.0")
            out_pm3 = tmp_p / f"out_{pm3_name}"
            proc_pm3, diff_pm3 = ws_pm3.run_reconciler(
                cc_pm3,
                out_pm3,
                platform="macos-arm64",
                targets="macos_arm64_v462_9281",
                min_site_floor=3,
            )
            clang_pm3 = _read_clang_report(out_pm3)
            _assert_clean_tu_parse(clang_pm3, diff_pm3, pm3_name)
            t_pm3 = diff_pm3["hook_patch_reconciliation"]["per_target"]["macos_arm64_v462_9281"]
            if not pm3_bad:
                if proc_pm3.returncode != 0 or diff_pm3.get("overall_status") != "passed" or t_pm3.get("clang_verified") != 3:
                    fail(
                        f"Suite 10.2 positive control '{pm3_name}' falsely rejected (rc={proc_pm3.returncode}):\n"
                        f"{json.dumps(diff_pm3, indent=2)}"
                    )
            else:
                if proc_pm3.returncode == 0 or diff_pm3.get("overall_status") != "failed" or t_pm3.get("clang_verified") != 0:
                    fail(f"Suite 10.2 negative case '{pm3_name}' slipped through (t_rec={t_pm3})!")
                ln_mut3 = find_marker_line(src_pm3, "MARK:PM3_MUT")
                ln_dir3 = find_marker_line(src_pm3, "MARK:PM_DIRECT")
                ln_lp3 = find_marker_line(src_pm3, "MARK:PM_LOOP")
                exp_pm3_nr = pm3_name.endswith("_nr") or pm3_name == "pm3_return_local_ptr_deref_bad"
                exp_pm3_status = "needs_review" if exp_pm3_nr else "failed"
                exp_pm3_reason = (
                    "unconfirmed indirect pointer/member-pointer redirection may affect module base"
                    if exp_pm3_nr
                    else "module base field mutated to non-base value"
                )
                for s_nm, c_ln in (
                    ("MacPm_DirectLookup", ln_dir3),
                    ("MacPm_Reader0", ln_lp3),
                    ("MacPm_Reader1", ln_lp3),
                ):
                    _assert_clang_site_rejected(
                        clang_pm3,
                        diff_pm3,
                        s_nm,
                        expected_call_line=c_ln,
                        expected_diag_lines=[ln_mut3],
                        expected_reason_any=(exp_pm3_reason,),
                        expected_status=exp_pm3_status,
                    )

        # Paired Windows `MtContext` + `HookSpec` production-replica matrix for the 4 newly closed idioms & extensions
        s6_layout_only_cpp = (
            '#include "mts_sdk/array_view.h"\n'
            '#include "win64_v462_9281/layouts.g.h"\n'
            "namespace s6_s10 {\n"
            "using V462PdxArrayLayout = ::mts::sdk::gen::win64_v462_9281::CPdxArrayHeaderLayout;\n"
            "template <typename ElemT>\n"
            "using V462PdxArrayConstView = ::mts::sdk::PdxArrayConstView<ElemT, V462PdxArrayLayout>;\n"
            "} // namespace s6_s10\n"
            "int32_t s6_s10_probe(const void* arr_ptr) {\n"
            "    const auto view = s6_s10::V462PdxArrayConstView<void*>::from_raw(arr_ptr);\n"
            "    if (view.data() == nullptr || view.capacity() <= 0) return 0;\n"
            "    return view.size();\n"
            "}\n"
        )

        def _build_win_dm_variant(fn_body: str, extra_decls: str = "") -> str:
            decl_blk = f"{extra_decls}\n" if extra_decls else ""
            return (
                '#include "mt_hook_mock.h"\n'
                "struct WinMtContext {\n"
                "    uintptr_t exe_base;\n"
                "    uint32_t  physical_cores;\n"
                "    uint32_t  logical_processors;\n"
                "    uint64_t  vcache_ccd_mask;\n"
                "};\n"
                "struct DistMatrixHookSpec {\n"
                "    const char* name;\n"
                "    uint32_t    rva;\n"
                "    uint8_t     expected_sig[12];\n"
                "    size_t      sig_len;\n"
                "};\n"
                "static constexpr DistMatrixHookSpec kDmSpecs[1] = {{\n"
                '    "RecalcGalacticDistanceMatrix",\n'
                "    0x00b4fc70u,\n"
                "    {0x48, 0x89, 0x4C, 0x24, 0x08, 0x55, 0x41, 0x54, 0x41, 0x55, 0x41, 0x56},\n"
                "    12u\n"
                "}};\n"
                + decl_blk
                + "void init_opt_distmatrix(const WinMtContext& ctx, void* fn, void** orig) {\n"
                + f"{fn_body}\n"
                + "}\n"
            )

        win_cases: List[Tuple[str, bool, str, str]] = [
            (
                "win_bind_copy_good",
                False,
                "    const auto& spec = kDmSpecs[0];\n"
                "    auto local = ctx;\n"
                "    auto [b, pc, lp_cnt, vm] = local;\n"
                "    b += 4u;\n"
                "    const uintptr_t target_addr = local.exe_base + spec.rva;\n"
                "    mts_install_detour(spec.name, target_addr, fn, orig, spec.expected_sig, spec.sig_len); // MARK:WIN_CALL",
                "",
            ),
            (
                "win_bind_ref_bad",
                True,
                "    const auto& spec = kDmSpecs[0];\n"
                "    auto local = ctx;\n"
                "    auto& [b, pc, lp_cnt, vm] = local;\n"
                "    b += 4u; // MARK:WIN_MUT\n"
                "    const uintptr_t target_addr = local.exe_base + spec.rva;\n"
                "    mts_install_detour(spec.name, target_addr, fn, orig, spec.expected_sig, spec.sig_len); // MARK:WIN_CALL",
                "",
            ),
            (
                "win_read_ptr_good",
                False,
                "    const auto& spec = kDmSpecs[0];\n"
                "    auto local = ctx;\n"
                "    auto* p = &local.exe_base; (void)p;\n"
                "    const uintptr_t target_addr = local.exe_base + spec.rva;\n"
                "    mts_install_detour(spec.name, target_addr, fn, orig, spec.expected_sig, spec.sig_len); // MARK:WIN_CALL",
                "",
            ),
            (
                "win_pm_logical_processors_good",
                False,
                "    const auto& spec = kDmSpecs[0];\n"
                "    auto local = ctx;\n"
                "    auto pm = &WinMtContext::logical_processors;\n"
                "    local.*pm += 4u;\n"
                "    const uintptr_t target_addr = local.exe_base + spec.rva;\n"
                "    mts_install_detour(spec.name, target_addr, fn, orig, spec.expected_sig, spec.sig_len); // MARK:WIN_CALL",
                "",
            ),
            (
                "win_pm_arrow_logical_processors_good",
                False,
                "    const auto& spec = kDmSpecs[0];\n"
                "    auto local = ctx;\n"
                "    auto* lp = &local;\n"
                "    auto pm = &WinMtContext::logical_processors;\n"
                "    lp->*pm += 4u;\n"
                "    const uintptr_t target_addr = local.exe_base + spec.rva;\n"
                "    mts_install_detour(spec.name, target_addr, fn, orig, spec.expected_sig, spec.sig_len); // MARK:WIN_CALL",
                "",
            ),
            (
                "win_pm_ext_u32_nr",
                True,
                "    const auto& spec = kDmSpecs[0];\n"
                "    auto local = ctx;\n"
                "    local.*(ext_u32_pm()) += 4u; // MARK:WIN_MUT\n"
                "    const uintptr_t target_addr = local.exe_base + spec.rva;\n"
                "    mts_install_detour(spec.name, target_addr, fn, orig, spec.expected_sig, spec.sig_len); // MARK:WIN_CALL",
                "extern uint32_t WinMtContext::* ext_u32_pm();",
            ),
            (
                "win_pm_ext_uptr_bad",
                True,
                "    const auto& spec = kDmSpecs[0];\n"
                "    auto local = ctx;\n"
                "    local.*(ext_uptr_pm()) += 4u; // MARK:WIN_MUT\n"
                "    const uintptr_t target_addr = local.exe_base + spec.rva;\n"
                "    mts_install_detour(spec.name, target_addr, fn, orig, spec.expected_sig, spec.sig_len); // MARK:WIN_CALL",
                "extern uintptr_t WinMtContext::* ext_uptr_pm();",
            ),
            (
                "win_pm_dot_bad",
                True,
                "    const auto& spec = kDmSpecs[0];\n"
                "    auto local = ctx;\n"
                "    auto pm = &WinMtContext::exe_base;\n"
                "    local.*pm += 4u; // MARK:WIN_MUT\n"
                "    const uintptr_t target_addr = local.exe_base + spec.rva;\n"
                "    mts_install_detour(spec.name, target_addr, fn, orig, spec.expected_sig, spec.sig_len); // MARK:WIN_CALL",
                "",
            ),
            (
                "win_pm_arrow_bad",
                True,
                "    const auto& spec = kDmSpecs[0];\n"
                "    auto local = ctx;\n"
                "    auto* lp = &local;\n"
                "    auto pm = &WinMtContext::exe_base;\n"
                "    lp->*pm += 4u; // MARK:WIN_MUT\n"
                "    const uintptr_t target_addr = local.exe_base + spec.rva;\n"
                "    mts_install_detour(spec.name, target_addr, fn, orig, spec.expected_sig, spec.sig_len); // MARK:WIN_CALL",
                "",
            ),
            (
                "win_read_ref_lambda_good",
                False,
                "    const auto& spec = kDmSpecs[0];\n"
                "    auto local = ctx;\n"
                "    auto field = [&]() -> uintptr_t& { return local.exe_base; };\n"
                "    const uintptr_t& ro = field(); (void)ro;\n"
                "    const uintptr_t target_addr = local.exe_base + spec.rva;\n"
                "    mts_install_detour(spec.name, target_addr, fn, orig, spec.expected_sig, spec.sig_len); // MARK:WIN_CALL",
                "",
            ),
            (
                "win_return_ref_lambda_bad",
                True,
                "    const auto& spec = kDmSpecs[0];\n"
                "    auto local = ctx;\n"
                "    auto field = [&]() -> uintptr_t& { return local.exe_base; };\n"
                "    field() += 4u; // MARK:WIN_MUT\n"
                "    const uintptr_t target_addr = local.exe_base + spec.rva;\n"
                "    mts_install_detour(spec.name, target_addr, fn, orig, spec.expected_sig, spec.sig_len); // MARK:WIN_CALL",
                "",
            ),
            (
                "win_return_local_ref_lambda_bad",
                True,
                "    const auto& spec = kDmSpecs[0];\n"
                "    auto local = ctx;\n"
                "    auto field = [&]() -> uintptr_t& {\n"
                "        uintptr_t& r = local.exe_base;\n"
                "        return r;\n"
                "    };\n"
                "    field() += 4u; // MARK:WIN_MUT\n"
                "    const uintptr_t target_addr = local.exe_base + spec.rva;\n"
                "    mts_install_detour(spec.name, target_addr, fn, orig, spec.expected_sig, spec.sig_len); // MARK:WIN_CALL",
                "",
            ),
            (
                "win_return_const_cast_helper_local_ref_bad",
                True,
                "    const auto& spec = kDmSpecs[0];\n"
                "    auto local = ctx;\n"
                "    sneaky_base_ref(local) += 4u; // MARK:WIN_MUT\n"
                "    const uintptr_t target_addr = local.exe_base + spec.rva;\n"
                "    mts_install_detour(spec.name, target_addr, fn, orig, spec.expected_sig, spec.sig_len); // MARK:WIN_CALL",
                "static inline uintptr_t& sneaky_base_ref(const WinMtContext& c) {\n"
                "    uintptr_t& r = const_cast<uintptr_t&>(c.exe_base);\n"
                "    return r;\n"
                "}",
            ),
            (
                "win_return_ref_helper_bad",
                True,
                "    const auto& spec = kDmSpecs[0];\n"
                "    auto local = ctx;\n"
                "    get_base_ref(local) += 4u; // MARK:WIN_MUT\n"
                "    const uintptr_t target_addr = local.exe_base + spec.rva;\n"
                "    mts_install_detour(spec.name, target_addr, fn, orig, spec.expected_sig, spec.sig_len); // MARK:WIN_CALL",
                "static inline uintptr_t& get_base_ref(WinMtContext& c) { return c.exe_base; }",
            ),
            (
                "win_holder_other_good",
                False,
                "    const auto& spec = kDmSpecs[0];\n"
                "    auto local = ctx;\n"
                "    struct H32 { uint32_t& x; };\n"
                "    H32 h{local.physical_cores};\n"
                "    h.x += 2u;\n"
                "    const uintptr_t target_addr = local.exe_base + spec.rva;\n"
                "    mts_install_detour(spec.name, target_addr, fn, orig, spec.expected_sig, spec.sig_len); // MARK:WIN_CALL",
                "",
            ),
            (
                "win_holder_bad",
                True,
                "    const auto& spec = kDmSpecs[0];\n"
                "    auto local = ctx;\n"
                "    struct H { uintptr_t& x; };\n"
                "    H h{local.exe_base};\n"
                "    h.x += 4u; // MARK:WIN_MUT\n"
                "    const uintptr_t target_addr = local.exe_base + spec.rva;\n"
                "    mts_install_detour(spec.name, target_addr, fn, orig, spec.expected_sig, spec.sig_len); // MARK:WIN_CALL",
                "",
            ),
            (
                "win_temp_holder_bad",
                True,
                "    const auto& spec = kDmSpecs[0];\n"
                "    auto local = ctx;\n"
                "    struct H { uintptr_t& x; };\n"
                "    H{local.exe_base}.x += 4u; // MARK:WIN_MUT\n"
                "    const uintptr_t target_addr = local.exe_base + spec.rva;\n"
                "    mts_install_detour(spec.name, target_addr, fn, orig, spec.expected_sig, spec.sig_len); // MARK:WIN_CALL",
                "",
            ),
            (
                "win_spec_bind_ref_len_bad",
                True,
                "    auto copy = kDmSpecs[0];\n"
                "    auto& [n, r, sig, len] = copy;\n"
                "    len = 8u; // MARK:WIN_MUT\n"
                "    const uintptr_t target_addr = ctx.exe_base + copy.rva;\n"
                "    mts_install_detour(copy.name, target_addr, fn, orig, copy.expected_sig, copy.sig_len); // MARK:WIN_CALL",
                "",
            ),
            (
                "win_spec_pm_rva_bad",
                True,
                "    auto copy = kDmSpecs[0];\n"
                "    auto pm = &DistMatrixHookSpec::rva;\n"
                "    copy.*pm += 4u; // MARK:WIN_MUT\n"
                "    const uintptr_t target_addr = ctx.exe_base + copy.rva;\n"
                "    mts_install_detour(copy.name, target_addr, fn, orig, copy.expected_sig, copy.sig_len); // MARK:WIN_CALL",
                "",
            ),
        ]

        sample_selftest_tuple: Optional[Tuple[Dict[str, Any], Dict[str, Any], int, int]] = None
        for w_name, w_bad, w_body, w_decls in win_cases:
            ws_w = HermeticWorkspace(tmp_p / w_name, extractor_exe, resource_dir)
            f_s6 = ws_w.write_source("opt_s6_render.cpp", s6_layout_only_cpp)
            w_src = _build_win_dm_variant(w_body, w_decls)
            f_dm = ws_w.write_source("opt_distmatrix.cpp", w_src)
            ws_w.write_census_baseline()
            cc_w = ws_w.write_compile_commands([f_s6, f_dm])
            out_w = tmp_p / f"out_{w_name}"
            proc_w, diff_w = ws_w.run_reconciler(cc_w, out_w, min_site_floor=1)
            clang_w = _read_clang_report(out_w)
            _assert_clean_tu_parse(clang_w, diff_w, w_name)
            t_w = diff_w["hook_patch_reconciliation"]["per_target"]["win64_v462_9281"]
            if not w_bad:
                if proc_w.returncode != 0 or diff_w.get("overall_status") != "passed" or t_w.get("clang_verified") != 1:
                    fail(
                        f"Suite 10 Win64 positive control '{w_name}' failed (rc={proc_w.returncode}):\n"
                        f"{json.dumps(diff_w, indent=2)}"
                    )
            else:
                if proc_w.returncode == 0 or diff_w.get("overall_status") != "failed" or t_w.get("clang_verified") != 0:
                    fail(f"Suite 10 Win64 negative case '{w_name}' unexpectedly passed: {t_w}")
                ln_w_mut = find_marker_line(w_src, "MARK:WIN_MUT")
                ln_w_call = find_marker_line(w_src, "MARK:WIN_CALL")
                if w_name in ("win_pm_ext_u32_nr", "win_pm_ext_uptr_bad"):
                    exp_w_status = "needs_review"
                    exp_w_reason = "unconfirmed indirect pointer/member-pointer redirection may affect module base"
                elif w_name == "win_spec_bind_ref_len_bad":
                    exp_w_status = "failed"
                    exp_w_reason = "passed length 8 != expected signature array length 12b"
                elif w_name == "win_spec_pm_rva_bad":
                    exp_w_status = "failed"
                    exp_w_reason = "struct row rva field mutated to invalid/displaced value"
                else:
                    exp_w_status = "failed"
                    exp_w_reason = "module base field mutated to non-base value"
                _assert_clang_site_rejected(
                    clang_w,
                    diff_w,
                    "RecalcGalacticDistanceMatrix",
                    expected_call_line=ln_w_call,
                    expected_diag_lines=[ln_w_mut],
                    expected_reason_any=(exp_w_reason,),
                    expected_status=exp_w_status,
                )
                if w_name == "win_bind_ref_bad":
                    sample_selftest_tuple = (clang_w, diff_w, ln_w_mut, ln_w_call)

        # Verify valid zero EMA mutation count (`ema_mutation_hint_count == 0`, `ema_mutation_hints == []`)
        # passes `_assert_authentic_ema_probes(..., expect_hit=False)` cleanly!
        ws_zero_ema = HermeticWorkspace(tmp_p / "win_zero_ema_ctrl", extractor_exe, resource_dir)
        f_z_s6 = ws_zero_ema.write_source("opt_s6_render.cpp", s6_layout_only_cpp)
        f_z_dm = ws_zero_ema.write_source(
            "opt_distmatrix.cpp",
            '#include "mt_hook_mock.h"\n'
            "static constexpr uint8_t kZeroEmaExp[8] = {0x48, 0x89, 0x4C, 0x24, 0x08, 0x55, 0x41, 0x54};\n"
            "static constexpr uint8_t kZeroEmaPat[8] = {0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90};\n"
            "void init_opt_distmatrix(const uintptr_t exe_base) {\n"
            '    mts_apply_code_patch("ZeroEmaPatchSite", exe_base + 0x00b4fc70u, kZeroEmaExp, kZeroEmaPat, sizeof(kZeroEmaExp));\n'
            "}\n",
        )
        ws_zero_ema.write_census_baseline()
        cc_z = ws_zero_ema.write_compile_commands([f_z_s6, f_z_dm])
        out_z = tmp_p / "out_win_zero_ema_ctrl"
        proc_z, diff_z = ws_zero_ema.run_reconciler(cc_z, out_z, min_site_floor=1)
        clang_z = _read_clang_report(out_z)
        if proc_z.returncode != 0 or diff_z.get("overall_status") != "passed":
            fail(f"Suite 10.4 zero-EMA positive control failed: {diff_z}")
        if int(clang_z.get("llvm_probes", {}).get("ema_mutation_hint_count", -1)) != 0:
            fail(f"Suite 10.4 expected 0 EMA hints on pure const distmatrix install, got: {clang_z.get('llvm_probes')}")
        _assert_authentic_ema_probes(clang_z, diff_z, "win_zero_ema_ctrl", expect_hit=False)

        # --------------------------------------------------------------------
        # 10.4 Negative EMA Tamper & Malformed-Count Resilience Verification
        # --------------------------------------------------------------------
        shim_py = tmp_p / "ema_strip_shim.py"
        write_lf(
            shim_py,
            "import json, os, subprocess, sys\n"
            f"real_ext = {str(extractor_exe)!r}\n"
            "args = sys.argv[1:]\n"
            "rc = subprocess.call([real_ext, *args])\n"
            "if '--json-out' in args:\n"
            "    idx = args.index('--json-out')\n"
            "    if idx + 1 < len(args) and os.path.isfile(args[idx + 1]):\n"
            "        p = args[idx + 1]\n"
            "        doc = json.loads(open(p, 'r', encoding='utf-8').read())\n"
            "        mode = os.environ.get('MTS_TEST_STRIP_EMA_MODE', 'delete')\n"
            "        if mode == 'delete':\n"
            "            doc.pop('llvm_probes', None)\n"
            "        elif mode == 'empty':\n"
            "            if isinstance(doc.get('llvm_probes'), dict):\n"
            "                doc['llvm_probes']['ema_mutation_hints'] = []\n"
            "                doc['llvm_probes']['ema_mutation_hint_count'] = 0\n"
            "        elif mode == 'malformed_count':\n"
            "            if isinstance(doc.get('llvm_probes'), dict):\n"
            "                doc['llvm_probes']['ema_analyzed_functions'] = 'corrupt_non_int'\n"
            "                doc['llvm_probes']['ema_mutation_hint_count'] = {'bad': True}\n"
            "        open(p, 'w', encoding='utf-8', newline='\\n').write(json.dumps(doc, indent=2) + '\\n')\n"
            "sys.exit(rc)\n",
        )
        if os.name == "nt":
            shim_Launcher = tmp_p / "ema_strip_shim.cmd"
            shim_Launcher.write_bytes(
                f'@"{sys.executable}" -B "{shim_py}" %*\r\n'.encode("utf-8")
            )
        else:
            shim_Launcher = tmp_p / "ema_strip_shim.sh"
            write_lf(shim_Launcher, f'#!/bin/sh\nexec "{sys.executable}" -B "{shim_py}" "$@"\n')
            shim_Launcher.chmod(0o755)

        ws_ema_neg = HermeticWorkspace(tmp_p / "ws_ema_strip", shim_Launcher, resource_dir)
        f_ema_s6 = ws_ema_neg.write_source("opt_s6_render.cpp", s6_layout_only_cpp)
        f_ema_dm = ws_ema_neg.write_source(
            "opt_distmatrix.cpp",
            _build_win_dm_variant(
                "    const auto& spec = kDmSpecs[0];\n"
                "    auto local = ctx;\n"
                "    local.logical_processors += 2u;\n"
                "    const uintptr_t target_addr = local.exe_base + spec.rva;\n"
                "    mts_install_detour(spec.name, target_addr, fn, orig, spec.expected_sig, spec.sig_len);"
            ),
        )
        ws_ema_neg.write_census_baseline()
        cc_ema_neg = ws_ema_neg.write_compile_commands([f_ema_s6, f_ema_dm])

        prev_strip_mode = os.environ.get("MTS_TEST_STRIP_EMA_MODE")
        try:
            # Mode 1: Raw `llvm_probes` deleted -> reconciler MUST NOT synthesize fake observational defaults
            os.environ["MTS_TEST_STRIP_EMA_MODE"] = "delete"
            out_del = tmp_p / "out_ema_deleted"
            _, diff_del = ws_ema_neg.run_reconciler(cc_ema_neg, out_del, min_site_floor=1)
            clang_del = _read_clang_report(out_del)
            if clang_del.get("llvm_probes") is not None or diff_del.get("llvm_probes_observational") is not None:
                fail(
                    f"Suite 10.4: reconcile_verifiers.py synthesized fake llvm_probes when raw EMA output was deleted: "
                    f"clang={clang_del.get('llvm_probes')}, diff={diff_del.get('llvm_probes_observational')}"
                )
            caught_del = False
            try:
                _assert_authentic_ema_probes(clang_del, diff_del, "ema_deleted_neg", expect_hit=True)
            except Phase15TestFailure:
                caught_del = True
            if not caught_del:
                fail("Suite 10.4: _assert_authentic_ema_probes failed to reject missing raw EMA output!")

            # Mode 2: Raw `ema_mutation_hints` emptied -> authentic hint assertion MUST reject missing mutation record
            os.environ["MTS_TEST_STRIP_EMA_MODE"] = "empty"
            out_emp = tmp_p / "out_ema_emptied"
            _, diff_emp = ws_ema_neg.run_reconciler(cc_ema_neg, out_emp, min_site_floor=1)
            clang_emp = _read_clang_report(out_emp)
            caught_emp = False
            try:
                _assert_authentic_ema_probes(clang_emp, diff_emp, "ema_emptied_neg", expect_hit=True)
            except Phase15TestFailure:
                caught_emp = True
            if not caught_emp:
                fail("Suite 10.4: _assert_authentic_ema_probes failed to reject emptied raw EMA mutation hints!")

            # Mode 3: Malformed non-int EMA counts MUST NOT crash formal reconciliation (probe is non-gating!)
            os.environ["MTS_TEST_STRIP_EMA_MODE"] = "malformed_count"
            out_mal = tmp_p / "out_ema_malformed"
            proc_mal, diff_mal = ws_ema_neg.run_reconciler(cc_ema_neg, out_mal, min_site_floor=1)
            clang_mal = _read_clang_report(out_mal)
            if proc_mal.returncode != 0 or diff_mal.get("overall_status") != "passed":
                fail(
                    f"Suite 10.4: malformed non-gating EMA count crashed or failed formal reconciliation "
                    f"(rc={proc_mal.returncode}):\nSTDOUT:\n{proc_mal.stdout}\nSTDERR:\n{proc_mal.stderr}"
                )
            if clang_mal.get("llvm_probes") is not None or diff_mal.get("llvm_probes_observational") is not None:
                fail(f"Suite 10.4: malformed EMA count was not sanitized to None: {clang_mal.get('llvm_probes')}")
        finally:
            if prev_strip_mode is None:
                os.environ.pop("MTS_TEST_STRIP_EMA_MODE", None)
            else:
                os.environ["MTS_TEST_STRIP_EMA_MODE"] = prev_strip_mode

        # --------------------------------------------------------------------
        # 10.5 Negative Self-Tests for `_assert_clang_site_rejected`
        #      (Call-Line vs Diagnostic-Line Separation & Reason Matching)
        # --------------------------------------------------------------------
        if sample_selftest_tuple is None:
            fail("Suite 10.5: missing sample_selftest_tuple from win_bind_ref_bad!")
        st_clang, st_diff, st_mut_ln, st_call_ln = sample_selftest_tuple
        if st_mut_ln == st_call_ln:
            fail(f"Suite 10.5: expected distinct mut_ln != call_ln, got {st_mut_ln}")

        # (a) Swapping `diagnostic_line` to `call_line` MUST fail even though `call_line` matches!
        c_bad_diag = copy.deepcopy(st_clang)
        d_bad_diag = copy.deepcopy(st_diff)
        for s_obj in c_bad_diag["hook_patch_sites"]:
            if s_obj.get("site_name") == "RecalcGalacticDistanceMatrix":
                s_obj["diagnostic_line"] = st_call_ln
                s_obj["diagnostic"] = str(s_obj["diagnostic"]).replace(f":{st_mut_ln}:", f":{st_call_ln}:")
        for d_obj in d_bad_diag["hook_patch_reconciliation"]["discrepancies"]:
            if d_obj.get("site_name") == "RecalcGalacticDistanceMatrix":
                d_obj["location"] = str(d_obj["location"]).replace(f":{st_mut_ln}", f":{st_call_ln}")
        caught_diag_as_call = False
        try:
            _assert_clang_site_rejected(
                c_bad_diag,
                d_bad_diag,
                "RecalcGalacticDistanceMatrix",
                expected_call_line=st_call_ln,
                expected_diag_lines=[st_mut_ln],
                expected_reason_any=("module base field mutated to non-base value",),
                expected_status="failed",
            )
        except Phase15TestFailure:
            caught_diag_as_call = True
        if not caught_diag_as_call:
            fail(
                "Suite 10.5a: _assert_clang_site_rejected falsely passed when diagnostic_line fell back to call_line!"
            )

        # (b) Corrupting `call_line` to `diagnostic_line` MUST fail even though `diagnostic_line` matches!
        c_bad_call = copy.deepcopy(st_clang)
        for s_obj in c_bad_call["hook_patch_sites"]:
            if s_obj.get("site_name") == "RecalcGalacticDistanceMatrix":
                s_obj["call_line"] = st_mut_ln
                s_obj["line"] = st_mut_ln
        caught_call_as_diag = False
        try:
            _assert_clang_site_rejected(
                c_bad_call,
                st_diff,
                "RecalcGalacticDistanceMatrix",
                expected_call_line=st_call_ln,
                expected_diag_lines=[st_mut_ln],
                expected_reason_any=("module base field mutated to non-base value",),
                expected_status="failed",
            )
        except Phase15TestFailure:
            caught_call_as_diag = True
        if not caught_call_as_diag:
            fail(
                "Suite 10.5b: _assert_clang_site_rejected falsely passed when call_line was corrupted to diagnostic_line!"
            )

        # (c) Unrelated diagnostic reason on the exact right lines MUST fail!
        c_bad_reason = copy.deepcopy(st_clang)
        d_bad_reason = copy.deepcopy(st_diff)
        wrong_msg = (
            f"mt/src/opt_distmatrix.cpp:{st_mut_ln}: detour 'RecalcGalacticDistanceMatrix' "
            "passed length 5 != expected signature array length 12B"
        )
        for s_obj in c_bad_reason["hook_patch_sites"]:
            if s_obj.get("site_name") == "RecalcGalacticDistanceMatrix":
                s_obj["diagnostic"] = wrong_msg
        for d_obj in d_bad_reason["hook_patch_reconciliation"]["discrepancies"]:
            if d_obj.get("site_name") == "RecalcGalacticDistanceMatrix":
                d_obj["explanation"] = wrong_msg
                if isinstance(d_obj.get("actual_value"), dict):
                    d_obj["actual_value"]["diagnostic"] = wrong_msg
        caught_wrong_reason = False
        try:
            _assert_clang_site_rejected(
                c_bad_reason,
                d_bad_reason,
                "RecalcGalacticDistanceMatrix",
                expected_call_line=st_call_ln,
                expected_diag_lines=[st_mut_ln],
                expected_reason_any=("module base field mutated to non-base value",),
                expected_status="failed",
            )
        except Phase15TestFailure:
            caught_wrong_reason = True
        if not caught_wrong_reason:
            fail(
                "Suite 10.5c: _assert_clang_site_rejected falsely passed on an unrelated diagnostic failure reason!"
            )

        # (d) Mismatched `reconciliation_diff.json` discrepancy location line MUST fail!
        d_bad_loc = copy.deepcopy(st_diff)
        for d_obj in d_bad_loc["hook_patch_reconciliation"]["discrepancies"]:
            if d_obj.get("site_name") == "RecalcGalacticDistanceMatrix":
                d_obj["location"] = str(d_obj["location"]).replace(f":{st_mut_ln}", f":{st_call_ln}")
        caught_bad_diff_loc = False
        try:
            _assert_clang_site_rejected(
                st_clang,
                d_bad_loc,
                "RecalcGalacticDistanceMatrix",
                expected_call_line=st_call_ln,
                expected_diag_lines=[st_mut_ln],
                expected_reason_any=("module base field mutated to non-base value",),
                expected_status="failed",
            )
        except Phase15TestFailure:
            caught_bad_diff_loc = True
        if not caught_bad_diff_loc:
            fail(
                "Suite 10.5d: _assert_clang_site_rejected falsely passed when reconciliation_diff location dropped diagnostic_line!"
            )

    print(
        "  [PASS] Full 27-scenario matrix (18/18 bad, 9/9 good, 27/27 authentic EMA), 19 PopMod local-ref/memptr cases, 19 Win64 variants, negative EMA-strip checks, and 4 strict line/reason self-tests verified."
    )


# ============================================================================
# 11. Phase 2A Per-Consumer & Per-Function Required Field Contracts
# ============================================================================

def test_p2a_consumer_and_function_field_contracts(
    extractor_exe: Path,
    resource_dir: Optional[Path],
) -> None:
    print("=== [11/11] Phase 2A: Per-Consumer & Per-Function SDK Layout Field Contracts (5-Case Replay + Multi-Record) ===")

    p2a_contracts = {
        "opt_micro": {
            "required_fields": ["data", "size"],
            "functions": {
                "micro_ship_serial_fast": ["data", "size"],
            },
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

    micro_src = (
        '#include "mt_hook_mock.h"\n'
        '#include "mts_sdk/array_view.h"\n'
        '#include "win64_v462_9281/layouts.g.h"\n\n'
        "namespace {\n"
        "using V462PdxArrayLayout = ::mts::sdk::gen::win64_v462_9281::CPdxArrayHeaderLayout;\n"
        "template <typename ElemT>\n"
        "using V462PdxArrayConstView = ::mts::sdk::PdxArrayConstView<ElemT, V462PdxArrayLayout>;\n"
        "constexpr uint8_t kSigMicro12[12] = {\n"
        "    0x48, 0x89, 0x5c, 0x24, 0x10, 0x55, 0x56, 0x57, 0x41, 0x54, 0x41, 0x55\n"
        "};\n"
        "} // namespace\n\n"
        'extern "C" int32_t micro_ship_serial_fast(const void* arr_ptr, int32_t req_cnt) {\n'
        "    if (req_cnt <= 0) return 0;\n"
        "    const auto ship_arr = V462PdxArrayConstView<uint8_t*>::from_raw(arr_ptr);\n"
        "    uint8_t** const ships = ship_arr.data();\n"
        "    const int32_t arr_sz = ship_arr.size();\n"
        "    if (!ships || arr_sz <= 0) return 0;\n"
        "    return (arr_sz < req_cnt) ? arr_sz : req_cnt;\n"
        "}\n\n"
        "void init_opt_micro(uintptr_t exe_base, void* fn, void** orig) {\n"
        '    mts_install_detour("Micro_M1_ShipSerial", exe_base + 0x002f00ccu, fn, orig, kSigMicro12, 12u);\n'
        "}\n"
    )

    def _build_s4_src(include_m4_data: bool = True) -> str:
        m4_data_stmt = (
            "    uint8_t** const ships = ship_arr.data();\n"
            "    return ships ? n : 0;\n"
            if include_m4_data
            else "    return n;\n"
        )
        return (
            '#include "mt_hook_mock.h"\n'
            '#include "mts_sdk/array_view.h"\n'
            '#include "win64_v462_9281/layouts.g.h"\n\n'
            "namespace {\n"
            "using V462PdxArrayLayout = ::mts::sdk::gen::win64_v462_9281::CPdxArrayHeaderLayout;\n"
            "template <typename ElemT>\n"
            "using V462PdxArrayConstView = ::mts::sdk::PdxArrayConstView<ElemT, V462PdxArrayLayout>;\n"
            "constexpr uint8_t kSigS412[12] = {\n"
            "    0x40, 0x55, 0x53, 0x56, 0x57, 0x41, 0x54, 0x41, 0x55, 0x41, 0x56, 0x41\n"
            "};\n"
            "} // namespace\n\n"
            "int32_t detour_fleet_move_mgr(const void* arr_ptr) {\n"
            "    const auto ship_arr = V462PdxArrayConstView<uint8_t*>::from_raw(arr_ptr);\n"
            "    const int32_t n_ships = ship_arr.size();\n"
            "    uint8_t** const ships = (n_ships > 0) ? ship_arr.data() : nullptr;\n"
            "    return ships ? n_ships : 0;\n"
            "}\n\n"
            "int32_t micro_s4_build_ship_ptrs(const void* arr_ptr, int32_t count) {\n"
            "    const auto ship_arr = V462PdxArrayConstView<uint8_t*>::from_raw(arr_ptr);\n"
            "    uint8_t** const dst = ship_arr.data();\n"
            "    if (!dst || ship_arr.capacity() < count) return 0;\n"
            "    return count;\n"
            "}\n\n"
            "int32_t detour_update_ship_par_top(const void* arr_ptr) {\n"
            "    const auto ship_arr = V462PdxArrayConstView<uint8_t*>::from_raw(arr_ptr);\n"
            "    const int32_t n = ship_arr.size();\n"
            "    if (n <= 0) return 0;\n"
            f"{m4_data_stmt}"
            "}\n\n"
            "void init_opt_s4_micro(uintptr_t exe_base, void* fn, void** orig) {\n"
            '    mts_install_detour("S4_M4_UpdateShipPar", exe_base + 0x002ef450u, fn, orig, kSigS412, 12u);\n'
            "}\n"
        )

    s6_src = (
        '#include "mt_hook_mock.h"\n'
        '#include "mts_sdk/array_view.h"\n'
        '#include "win64_v462_9281/layouts.g.h"\n\n'
        "namespace {\n"
        "using V462PdxArrayLayout = ::mts::sdk::gen::win64_v462_9281::CPdxArrayHeaderLayout;\n"
        "template <typename ElemT>\n"
        "using V462PdxArrayConstView = ::mts::sdk::PdxArrayConstView<ElemT, V462PdxArrayLayout>;\n"
        "constexpr uint8_t kSigS612[12] = {\n"
        "    0x48, 0x89, 0x5c, 0x24, 0x08, 0x57, 0x48, 0x83, 0xec, 0x20, 0x48, 0x8b\n"
        "};\n"
        "} // namespace\n\n"
        "int32_t s6_carray_push_fast(const void* arr_ptr) {\n"
        "    const auto arr_view = V462PdxArrayConstView<void*>::from_raw(arr_ptr);\n"
        "    const int32_t sz = arr_view.size();\n"
        "    const int32_t cap = arr_view.capacity();\n"
        "    if (sz < cap) {\n"
        "        auto* const* const data = arr_view.data();\n"
        "        return data ? (sz + 1) : 0;\n"
        "    }\n"
        "    return sz;\n"
        "}\n\n"
        "int32_t detour_update_gal_icon_array(const void* a, const void* b, const void* c) {\n"
        "    const auto va = V462PdxArrayConstView<void*>::from_raw(a);\n"
        "    const auto vb = V462PdxArrayConstView<void*>::from_raw(b);\n"
        "    const auto vc = V462PdxArrayConstView<void*>::from_raw(c);\n"
        "    int32_t acc = va.size();\n"
        "    if (va.data() != nullptr) acc += va.size();\n"
        "    acc += vb.size();\n"
        "    if (vb.data() != nullptr) acc += vc.size();\n"
        "    if (vc.size() > 0 && vc.data() != nullptr) acc += 1;\n"
        "    return acc;\n"
        "}\n\n"
        'extern "C" const void* s6_gui_update_elements_entry(const void* gui_arr) {\n'
        "    const auto elems_view = V462PdxArrayConstView<void*>::from_raw(gui_arr);\n"
        "    auto* const* const elems = elems_view.data();\n"
        "    const int32_t count = elems_view.size();\n"
        "    return (elems && count > 0) ? elems[0] : nullptr;\n"
        "}\n\n"
        "void init_opt_s6_render(uintptr_t exe_base, void* fn, void** orig) {\n"
        '    mts_install_detour("S6_CollectRenderObjects", exe_base + 0x01dcbca0u, fn, orig, kSigS612, 12u);\n'
        "}\n"
    )

    colony_src = (
        '#include "mt_hook_mock.h"\n'
        "constexpr uint8_t kSigCol12[12] = {\n"
        "    0x48, 0x89, 0x5c, 0x24, 0x08, 0x57, 0x48, 0x83, 0xec, 0x20, 0x48, 0x8b\n"
        "};\n"
        "void init_opt_s7m_colony(uintptr_t exe_base, void* fn, void** orig) {\n"
        '    mts_install_detour("S7M_ColonyControl", exe_base + 0x006a2570u, fn, orig, kSigCol12, 12u);\n'
        "}\n"
    )

    with tempfile.TemporaryDirectory(prefix="mts_p2a_contracts_") as tmp:
        tmp_p = Path(tmp)
        ws = HermeticWorkspace(tmp_p / "ws", extractor_exe, resource_dir)
        micro_cpp = ws.write_source("opt_micro.cpp", micro_src)
        s4_cpp = ws.write_source("opt_s4_micro.cpp", _build_s4_src(include_m4_data=True))
        s6_cpp = ws.write_source("opt_s6_render.cpp", s6_src)
        col_cpp = ws.write_source("opt_s7m_colony.cpp", colony_src)

        containers_p = ws.abi_dir / "win64" / "v462_9281" / "layouts" / "containers.json"
        containers_doc = json.loads(containers_p.read_text(encoding="utf-8"))
        containers_doc["records"][0]["consumers"] = ["opt_micro", "opt_s4_micro", "opt_s6_render"]
        containers_doc["records"][0]["consumer_contracts"] = p2a_contracts
        containers_doc["records"][0]["candidate_consumers"] = ["opt_s7m_colony"]
        write_lf(containers_p, json.dumps(containers_doc, indent=2))

        ws.write_census_baseline()
        cc_path = ws.write_compile_commands([micro_cpp, s4_cpp, s6_cpp, col_cpp])

        orig_run_extractor = reconcile_verifiers.run_clang_extractor

        def _run_mocked_replay_case(
            case_id: str,
            keep_pred: Callable[[Dict[str, Any]], bool],
            mutate_doc: Optional[Callable[[Dict[str, Any]], None]] = None,
        ) -> Tuple[int, Dict[str, Any], Dict[str, Any], str]:
            case_out = tmp_p / f"replay_{case_id}"
            cli_argv = [
                "--repo-root",
                str(ws.root),
                "--platform",
                "win64",
                "--targets",
                "win64_v462_9281",
                "--min-site-floor",
                "4",
                "--compile-commands",
                str(cc_path),
                "--clang-extractor",
                str(extractor_exe),
                "--out-dir",
                str(case_out),
                "--enforce-mandatory",
            ]
            if resource_dir is not None:
                cli_argv.extend(["--resource-dir", str(resource_dir)])

            def _wrapped_extractor(*args: Any, **kwargs: Any) -> Tuple[int, Dict[str, Any], str, str]:
                rc_ext, raw_doc, out_s, err_s = orig_run_extractor(*args, **kwargs)
                cloned = copy.deepcopy(raw_doc)
                orig_usages = cloned.get("sdk_layout_usages")
                if isinstance(orig_usages, list):
                    filtered: List[Any] = []
                    for item in orig_usages:
                        if isinstance(item, dict) and item.get("semantic_id") == "clausewitz.CPdxArrayHeader":
                            if not keep_pred(item):
                                continue
                        filtered.append(item)
                    cloned["sdk_layout_usages"] = filtered
                if mutate_doc is not None:
                    mutate_doc(cloned)
                return rc_ext, cloned, out_s, err_s

            out_buf = io.StringIO()
            err_buf = io.StringIO()
            with (
                mock.patch.object(reconcile_verifiers, "run_clang_extractor", side_effect=_wrapped_extractor),
                contextlib.redirect_stdout(out_buf),
                contextlib.redirect_stderr(err_buf),
            ):
                rc = reconcile_verifiers.main(cli_argv)

            clang_rep = _read_clang_report(case_out)
            diff_rep = json.loads((case_out / "reconciliation_diff.json").read_text(encoding="utf-8"))
            summary_md = (case_out / "reconciliation_summary.md").read_text(encoding="utf-8")
            _assert_clean_tu_parse(clang_rep, diff_rep, f"Phase 2A {case_id}")
            t_stats = diff_rep["hook_patch_reconciliation"]["per_target"]["win64_v462_9281"]
            if t_stats["matched_count"] != 4 or t_stats["clang_verified"] != 4 or t_stats["legacy_verified"] != 4:
                fail(f"Phase 2A ({case_id}): expected 4/4 matched verified hook sites, got {t_stats}")
            return rc, clang_rep, diff_rep, summary_md

        # 11.1 Unmodified replay (21 records) -> exit 0, 0 blocking
        rc1, c1, d1, md1 = _run_mocked_replay_case("1_unmodified", lambda _u: True)
        u1 = [u for u in (c1.get("sdk_layout_usages") or []) if u.get("semantic_id") == "clausewitz.CPdxArrayHeader"]
        if len(u1) != 21 or rc1 != 0 or d1["overall_status"] != "passed" or d1["blocking_issue_count"] != 0:
            fail(f"Phase 2A 11.1: expected 21 usages & rc=0/blocking=0, got len={len(u1)}, rc={rc1}, diff={d1}")
        if "- **Blocking Issues**: `0`" not in md1:
            fail(f"Phase 2A 11.1: reconciliation_summary.md did not report 0 blocking issues:\n{md1}")

        # 11.2 Delete all `size` of `opt_s6_render` (14 records) -> exit 1, opt_s6_render missing `size`
        rc2, c2, d2, md2 = _run_mocked_replay_case(
            "2_drop_s6_size",
            lambda u: not (u.get("module") == "opt_s6_render" and u.get("field_name") == "size"),
        )
        u2 = [u for u in (c2.get("sdk_layout_usages") or []) if u.get("semantic_id") == "clausewitz.CPdxArrayHeader"]
        discs2 = d2["abi_and_sdk_offset_reconciliation"]["discrepancies"]
        if len(u2) != 14 or rc2 != 1 or d2["overall_status"] != "failed" or d2["blocking_issue_count"] < 1:
            fail(f"Phase 2A 11.2: expected 14 usages & rc=1, got len={len(u2)}, rc={rc2}, discs={discs2}")
        if not discs2 or not all(
            d.get("category") == "abi_consumer_field_mismatch"
            and d.get("disposition") == "blocking_failure"
            and d.get("module") == "opt_s6_render"
            and d.get("actual_value", {}).get("missing_fields") == ["size"]
            for d in discs2
        ):
            fail(f"Phase 2A 11.2: expected exclusively opt_s6_render missing ['size'], got {discs2}")
        if "opt_s6_render" not in md2 or "abi_consumer_field_mismatch" not in md2:
            fail(f"Phase 2A 11.2: summary markdown missing opt_s6_render / abi_consumer_field_mismatch:\n{md2}")

        # 11.3 opt_micro keep only `data`, opt_s4_micro keep only `size`, opt_s6_render keep only `capacity` (4 records)
        keep_map_3 = {
            "opt_micro": "data",
            "opt_s4_micro": "size",
            "opt_s6_render": "capacity",
        }
        rc3, c3, d3, _md3 = _run_mocked_replay_case(
            "3_single_field_each",
            lambda u: u.get("field_name") == keep_map_3.get(str(u.get("module") or "")),
        )
        u3 = [u for u in (c3.get("sdk_layout_usages") or []) if u.get("semantic_id") == "clausewitz.CPdxArrayHeader"]
        discs3 = d3["abi_and_sdk_offset_reconciliation"]["discrepancies"]
        if len(u3) != 4 or rc3 != 1 or d3["overall_status"] != "failed":
            fail(f"Phase 2A 11.3: expected 4 usages & rc=1, got len={len(u3)}, rc={rc3}, discs={discs3}")
        mod_lvl_3 = {
            d["module"]: d["actual_value"]["missing_fields"]
            for d in discs3
            if d.get("category") == "abi_consumer_field_mismatch" and d.get("kind") == "abi_layout"
        }
        expected_mod_3 = {
            "opt_micro": ["size"],
            "opt_s4_micro": ["capacity", "data"],
            "opt_s6_render": ["data", "size"],
        }
        if mod_lvl_3 != expected_mod_3:
            fail(f"Phase 2A 11.3: expected module missing fields {expected_mod_3}, got {mod_lvl_3} (all={discs3})")

        # 11.4 Delete `capacity` from all modules (19 records) -> blocks on opt_s4_micro & opt_s6_render (NOT opt_micro)
        rc4, c4, d4, _md4 = _run_mocked_replay_case(
            "4_drop_all_capacity",
            lambda u: u.get("field_name") != "capacity",
        )
        u4 = [u for u in (c4.get("sdk_layout_usages") or []) if u.get("semantic_id") == "clausewitz.CPdxArrayHeader"]
        discs4 = d4["abi_and_sdk_offset_reconciliation"]["discrepancies"]
        if len(u4) != 19 or rc4 != 1 or d4["overall_status"] != "failed":
            fail(f"Phase 2A 11.4: expected 19 usages & rc=1, got len={len(u4)}, rc={rc4}, discs={discs4}")
        mods4 = {d.get("module") for d in discs4}
        if mods4 != {"opt_s4_micro", "opt_s6_render"}:
            fail(
                f"Phase 2A 11.4: expected ONLY opt_s4_micro and opt_s6_render (never opt_micro), "
                f"got modules={mods4}, discs={discs4}"
            )
        if not all(
            d.get("category") == "abi_consumer_field_mismatch"
            and d.get("actual_value", {}).get("missing_fields") == ["capacity"]
            for d in discs4
        ):
            fail(f"Phase 2A 11.4: expected all discrepancies to pinpoint missing ['capacity'], got {discs4}")

        # 11.5 Intra-module function masking: delete `data` ONLY from `detour_update_ship_par_top` (20 records)
        rc5, c5, d5, _md5 = _run_mocked_replay_case(
            "5_drop_s4_m4_data",
            lambda u: not (
                u.get("module") == "opt_s4_micro"
                and u.get("function") == "detour_update_ship_par_top"
                and u.get("field_name") == "data"
            ),
        )
        u5 = [u for u in (c5.get("sdk_layout_usages") or []) if u.get("semantic_id") == "clausewitz.CPdxArrayHeader"]
        discs5 = d5["abi_and_sdk_offset_reconciliation"]["discrepancies"]
        if len(u5) != 20 or rc5 != 1 or d5["overall_status"] != "failed":
            fail(f"Phase 2A 11.5: expected 20 usages & rc=1, got len={len(u5)}, rc={rc5}, discs={discs5}")
        if len(discs5) != 1:
            fail(f"Phase 2A 11.5: expected exactly 1 per-function discrepancy, got {discs5}")
        only_d5 = discs5[0]
        if (
            only_d5.get("category") != "abi_consumer_field_mismatch"
            or only_d5.get("disposition") != "blocking_failure"
            or only_d5.get("module") != "opt_s4_micro"
            or only_d5.get("function") != "detour_update_ship_par_top"
            or only_d5.get("actual_value", {}).get("missing_fields") != ["data"]
        ):
            fail(f"Phase 2A 11.5: unexpected per-function discrepancy payload: {only_d5}")

        # 11.6 Authentic C++ source edit + full subprocess reconciler check (no mock)
        ws.write_source("opt_s4_micro.cpp", _build_s4_src(include_m4_data=False))
        ws.write_census_baseline()
        sub_proc6, sub_diff6 = ws.run_reconciler(cc_path, tmp_p / "sub_drop_m4_data", min_site_floor=4)
        sub_clang6 = _read_clang_report(tmp_p / "sub_drop_m4_data")
        _assert_clean_tu_parse(sub_clang6, sub_diff6, "Phase 2A 11.6 C++ source edit")
        sub_discs6 = sub_diff6["abi_and_sdk_offset_reconciliation"]["discrepancies"]
        if sub_proc6.returncode != 1 or len(sub_discs6) != 1:
            fail(
                f"Phase 2A 11.6: expected subprocess rc=1 & 1 function discrepancy, "
                f"got rc={sub_proc6.returncode}, discs={sub_discs6}"
            )
        if (
            sub_discs6[0].get("category") != "abi_consumer_field_mismatch"
            or sub_discs6[0].get("module") != "opt_s4_micro"
            or sub_discs6[0].get("function") != "detour_update_ship_par_top"
            or sub_discs6[0].get("actual_value", {}).get("missing_fields") != ["data"]
        ):
            fail(f"Phase 2A 11.6: unexpected subprocess discrepancy: {sub_discs6[0]}")

        # Restore valid opt_s4_micro.cpp for remaining checks
        ws.write_source("opt_s4_micro.cpp", _build_s4_src(include_m4_data=True))
        ws.write_census_baseline()

        # 11.7 Unknown field, premature candidate_consumers consumption, and undeclared consumer
        def _inject_unknown_field(doc_mut: Dict[str, Any]) -> None:
            doc_mut["sdk_layout_usages"].append(
                {
                    "target_id": "win64_v462_9281",
                    "layout_target_id": "win64_v462_9281",
                    "module": "opt_micro",
                    "file": "mt/src/opt_micro.cpp",
                    "line": 15,
                    "function": "micro_ship_serial_fast",
                    "layout_struct": "CPdxArrayHeaderLayout",
                    "layout_cpp_name": "CPdxArrayHeader",
                    "semantic_id": "clausewitz.CPdxArrayHeader",
                    "member_name": "kDataOffset",
                    "field_name": "bogus_stride",
                }
            )

        rc7a, _c7a, d7a, _ = _run_mocked_replay_case("7a_unknown_field", lambda _u: True, _inject_unknown_field)
        discs7a = d7a["abi_and_sdk_offset_reconciliation"]["discrepancies"]
        if rc7a != 1 or not any(
            d.get("category") == "abi_consumer_field_mismatch"
            and d.get("module") == "opt_micro"
            and d.get("actual_value", {}).get("unknown_fields") == ["bogus_stride"]
            for d in discs7a
        ):
            fail(f"Phase 2A 11.7a: expected unknown_fields=['bogus_stride'] block, got rc={rc7a}, discs={discs7a}")

        def _inject_premature_cand(doc_mut: Dict[str, Any]) -> None:
            doc_mut["sdk_layout_usages"].append(
                {
                    "target_id": "win64_v462_9281",
                    "layout_target_id": "win64_v462_9281",
                    "module": "opt_s7m_colony",
                    "file": "mt/src/opt_s7m_colony.cpp",
                    "line": 5,
                    "function": "init_opt_s7m_colony",
                    "layout_struct": "CPdxArrayHeaderLayout",
                    "layout_cpp_name": "CPdxArrayHeader",
                    "semantic_id": "clausewitz.CPdxArrayHeader",
                    "member_name": "kSizeOffset",
                    "field_name": "size",
                }
            )

        rc7b, _c7b, d7b, _ = _run_mocked_replay_case("7b_premature_candidate", lambda _u: True, _inject_premature_cand)
        discs7b = d7b["abi_and_sdk_offset_reconciliation"]["discrepancies"]
        if rc7b != 1 or not any(
            d.get("category") == "abi_candidate_premature_consumption"
            and d.get("module") == "opt_s7m_colony"
            for d in discs7b
        ):
            fail(f"Phase 2A 11.7b: expected abi_candidate_premature_consumption, got rc={rc7b}, discs={discs7b}")

        def _inject_undeclared_mod(doc_mut: Dict[str, Any]) -> None:
            doc_mut["sdk_layout_usages"].append(
                {
                    "target_id": "win64_v462_9281",
                    "layout_target_id": "win64_v462_9281",
                    "module": "opt_rogue",
                    "file": "mt/src/opt_rogue.cpp",
                    "line": 5,
                    "function": "rogue_fn",
                    "layout_struct": "CPdxArrayHeaderLayout",
                    "layout_cpp_name": "CPdxArrayHeader",
                    "semantic_id": "clausewitz.CPdxArrayHeader",
                    "member_name": "kDataOffset",
                    "field_name": "data",
                }
            )

        rc7c, _c7c, d7c, _ = _run_mocked_replay_case("7c_undeclared_consumer", lambda _u: True, _inject_undeclared_mod)
        discs7c = d7c["abi_and_sdk_offset_reconciliation"]["discrepancies"]
        if rc7c != 1 or not any(
            d.get("category") == "abi_undeclared_consumer"
            and d.get("module") == "opt_rogue"
            for d in discs7c
        ):
            fail(f"Phase 2A 11.7c: expected abi_undeclared_consumer for opt_rogue, got rc={rc7c}, discs={discs7c}")

        # 11.8 Multi-record generalization across verified records (including snake_case multi-word fields)
        gen_layouts_p = ws.sdk_gen_dir / "win64_v462_9281" / "layouts.g.h"
        base_gen_text = MOCK_GENERATED_V462_LAYOUTS_H
        pool_layout_cpp = (
            "\nstruct SSyntheticPoolHeaderLayout {\n"
            "    static constexpr size_t kMinReadableSize   = 16u;\n"
            "    static constexpr size_t kKnownExactSize    = 16u;\n"
            "    static constexpr bool   kHasKnownExactSize = true;\n"
            "    static constexpr size_t kAlignment         = 8u;\n"
            "    static constexpr ::mts::sdk::ByteOffset kSlotDataOffset{0u};\n"
            "    using SlotDataValueType = uintptr_t;\n"
            "    static constexpr size_t kSlotDataSize = 8u;\n"
            "    static constexpr bool kSlotDataCanRead  = true;\n"
            "    static constexpr bool kSlotDataCanWrite = false;\n"
            "    static constexpr ::mts::sdk::ByteOffset kMaxSlotsOffset{8u};\n"
            "    using MaxSlotsValueType = int32_t;\n"
            "    static constexpr size_t kMaxSlotsSize = 4u;\n"
            "    static constexpr bool kMaxSlotsCanRead  = true;\n"
            "    static constexpr bool kMaxSlotsCanWrite = false;\n"
            "};\n\n"
            "} // namespace mts::sdk::gen::win64_v462_9281\n"
        )
        write_lf(
            gen_layouts_p,
            base_gen_text.replace("} // namespace mts::sdk::gen::win64_v462_9281", pool_layout_cpp),
        )
        containers_doc2 = copy.deepcopy(containers_doc)
        containers_doc2["records"].append(
            {
                "semantic_id": "clausewitz.SSyntheticPoolHeader",
                "cpp_name": "SSyntheticPoolHeader",
                "status": "verified",
                "min_readable_size": 16,
                "known_exact_size": 16,
                "alignment": 8,
                "fields": [
                    {
                        "name": "slot_data",
                        "semantic_id": "clausewitz.SSyntheticPoolHeader.slot_data",
                        "offset": 0,
                        "type": "pointer64",
                        "access": "read",
                    },
                    {
                        "name": "max_slots",
                        "semantic_id": "clausewitz.SSyntheticPoolHeader.max_slots",
                        "offset": 8,
                        "type": "int32",
                        "access": "read",
                    },
                ],
                "provenance": {
                    "method": "static_disassembly",
                    "verified_against_target": "win64_v462_9281",
                    "summary": "Synthetic second verified record with snake_case field names.",
                },
                "evidence": [{"rva": "0x00100000", "symbol": "PoolProbe", "detail": "synthetic"}],
                "consumers": ["opt_micro"],
                "consumer_contracts": {
                    "opt_micro": {
                        "required_fields": ["slot_data", "max_slots"],
                        "functions": {"micro_pool_probe": ["slot_data", "max_slots"]},
                    }
                },
                "candidate_consumers": [],
            }
        )
        write_lf(containers_p, json.dumps(containers_doc2, indent=2))

        micro_with_both_pool_fields = (
            micro_src
            + "\nint32_t micro_pool_probe(const void* pool_base) {\n"
            + "    using PoolLay = ::mts::sdk::gen::win64_v462_9281::SSyntheticPoolHeaderLayout;\n"
            + "    const auto p = ::mts::sdk::read_field<uintptr_t>(pool_base, PoolLay::kSlotDataOffset);\n"
            + "    const auto m = ::mts::sdk::read_field<int32_t>(pool_base, PoolLay::kMaxSlotsOffset);\n"
            + "    return p != 0u ? m : 0;\n"
            + "}\n"
        )
        ws.write_source("opt_micro.cpp", micro_with_both_pool_fields)
        ws.write_census_baseline()
        proc8_ok, diff8_ok = ws.run_reconciler(cc_path, tmp_p / "multi_rec_ok", min_site_floor=4)
        if proc8_ok.returncode != 0 or diff8_ok.get("overall_status") != "passed":
            fail(f"Phase 2A 11.8 (both snake_case fields present) unexpectedly failed: {proc8_ok.stderr}")

        micro_missing_max_slots = (
            micro_src
            + "\nint32_t micro_pool_probe(const void* pool_base) {\n"
            + "    using PoolLay = ::mts::sdk::gen::win64_v462_9281::SSyntheticPoolHeaderLayout;\n"
            + "    const auto p = ::mts::sdk::read_field<uintptr_t>(pool_base, PoolLay::kSlotDataOffset);\n"
            + "    return p != 0u ? 1 : 0;\n"
            + "}\n"
        )
        ws.write_source("opt_micro.cpp", micro_missing_max_slots)
        ws.write_census_baseline()
        proc8_bad, diff8_bad = ws.run_reconciler(cc_path, tmp_p / "multi_rec_bad", min_site_floor=4)
        discs8_bad = diff8_bad["abi_and_sdk_offset_reconciliation"]["discrepancies"]
        if proc8_bad.returncode != 1 or not any(
            d.get("category") == "abi_consumer_field_mismatch"
            and d.get("module") == "opt_micro"
            and d.get("function") == "micro_pool_probe"
            and d.get("actual_value", {}).get("missing_fields") == ["max_slots"]
            for d in discs8_bad
        ):
            fail(
                f"Phase 2A 11.8 (missing max_slots on second verified record) did not block as expected: "
                f"rc={proc8_bad.returncode}, discs={discs8_bad}"
            )

    print(
        "  [PASS] Phase 2A 5-case replay (21/14/4/19/20), authentic C++ intra-module drop, unknown/candidate/undeclared gates, and multi-record snake_case generalization verified."
    )


def resolve_extractor_and_resource_dir(
    cli_extractor: Optional[str],
    cli_resource_dir: Optional[str],
) -> Tuple[Path, Optional[Path]]:
    raw_ext = cli_extractor or os.environ.get("MTS_CLANG_EXTRACTOR", "").strip()
    if not raw_ext:
        raise Phase15TestFailure(
            "Missing required --clang-extractor <exe> (or MTS_CLANG_EXTRACTOR environment variable). "
            "Failing closed."
        )
    ext_path = Path(raw_ext).resolve()
    if not ext_path.is_file():
        raise Phase15TestFailure(f"--clang-extractor binary not found: {ext_path}")

    probe = subprocess.run([str(ext_path), "--print-version"], capture_output=True, text=True, check=False)
    if probe.returncode != 0:
        raise Phase15TestFailure(
            f"--clang-extractor '{ext_path.name} --print-version' failed (rc={probe.returncode}): {probe.stderr}"
        )

    raw_res = cli_resource_dir or os.environ.get("MTS_CLANG_RESOURCE_DIR", "").strip()
    if raw_res:
        res_p = Path(raw_res).resolve()
        if not res_p.is_dir():
            raise Phase15TestFailure(f"--resource-dir directory does not exist: {res_p}")
        return ext_path, res_p

    llvm_env = os.environ.get("MTS_LLVM_DIR", "").strip()
    if llvm_env:
        cand = Path(llvm_env) / "lib" / "clang"
        if cand.is_dir():
            subdirs = sorted(p for p in cand.iterdir() if p.is_dir())
            if subdirs:
                return ext_path, subdirs[-1].resolve()

    return ext_path, None


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(
        description="End-to-end Phase 1.5 regression suite for mts_clang_extractor & reconcile_verifiers.py"
    )
    ap.add_argument(
        "--clang-extractor",
        default=None,
        help="Path to mts_clang_extractor executable (or set MTS_CLANG_EXTRACTOR; fails closed if missing)",
    )
    ap.add_argument(
        "--resource-dir",
        default=None,
        help="Optional Clang builtin resource-dir override (or set MTS_CLANG_RESOURCE_DIR)",
    )
    args = ap.parse_args(argv)

    try:
        extractor_exe, resource_dir = resolve_extractor_and_resource_dir(
            args.clang_extractor, args.resource_dir
        )
        test_p1_01_same_name_local_constants(extractor_exe, resource_dir)
        test_p1_02_table_item_modified_before_call(extractor_exe, resource_dir)
        test_p2_01_loop_coverage(extractor_exe, resource_dir)
        test_p2_02_typed_offsets_and_aliases(extractor_exe, resource_dir)
        test_p2_03_indirect_writes_and_address_escape(extractor_exe, resource_dir)
        test_failure_path_gates(extractor_exe, resource_dir)
        test_round1_and_round2_selftests()
        test_p1_02b_macos_helper_local_vars_and_report_persistence(extractor_exe, resource_dir)
        test_p15_recheck_address_alias_base_and_protected_dirs(extractor_exe, resource_dir)
        test_p15_27_scenario_support_boundary_and_controls(extractor_exe, resource_dir)
        test_p2a_consumer_and_function_field_contracts(extractor_exe, resource_dir)
        print("\n=== ALL 11 PHASE 1.5 / 2A DUAL-TRACK VERIFIER REGRESSION SUITES PASSED (0 failures) ===")
        return 0
    except Phase15TestFailure as exc:
        print(f"\n[PHASE 1.5 SUITE FAILED] {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
