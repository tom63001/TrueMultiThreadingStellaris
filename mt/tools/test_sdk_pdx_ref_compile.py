#!/usr/bin/env python3
"""
Phase 2B Positive & Negative C++20 Compile Test Harness for `mts::sdk::PdxRef<T>`.

Pure Python 3 standard-library tool (zero external pip dependencies, zero game binary required).
Locates the host C++20 compiler (`cl.exe` via `PATH` or `vswhere.exe` / `vcvars64.bat` on Windows,
plus `clang++` if available) and compiles isolated temporary C++20 translation units against
`mt/sdk/include` to prove:
  - 2 positive controls (`PdxRef<CShip>` and `PdxRef<CCountry>`) compile cleanly with zero warnings
    and emit object files;
  - 8 negative compile cases (cross-entity argument passing, copy-init, assignment, `static_cast`,
    `operator==`, `std::vector<PdxRef<CShip>>::push_back(PdxRef<CCountry>)`, and implicit
    `uint32_t` / contextual `bool` conversions) are rejected by the C++20 type system with genuine
    type-conversion / overload-resolution diagnostics rather than missing-header or syntax errors.
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
from typing import Any, Dict, List, Optional, Sequence, Tuple

TOOLS_DIR = Path(__file__).resolve().parent
MT_DIR = TOOLS_DIR.parent
REPO_ROOT = MT_DIR.parent
DEFAULT_SDK_INCLUDE = MT_DIR / "sdk" / "include"


@dataclass(frozen=True)
class CompilerDriver:
    kind: str  # "msvc" | "clangxx" | "gxx"
    executable: str
    env: Dict[str, str]
    label: str


@dataclass(frozen=True)
class CompileSnippet:
    snippet_id: str
    expect_success: bool
    description: str
    source: str


@dataclass(frozen=True)
class CaseGroup:
    case_id: str
    expect_success: bool
    description: str
    snippets: Tuple[CompileSnippet, ...]


FORBIDDEN_DIAG_RE = re.compile(
    r"(?:"
    r"\bC1083\b|"
    r"\bC2059\b|"
    r"\bC2143\b|"
    r"cannot open include file|"
    r"file not found|"
    r"no such file or directory|"
    r"syntax error|"
    r"expected ';'"
    r")",
    re.IGNORECASE,
)

MSVC_TYPE_ERR_RE = re.compile(r"\b(?:C2440|C2451|C2664|C2665|C2676|C2678|C2679)\b")

GNU_CLANG_TYPE_ERR_RE = re.compile(
    r"(?:"
    r"no matching function|"
    r"no matching member function|"
    r"no viable conversion|"
    r"no viable overloaded|"
    r"invalid operands to binary expression|"
    r"no match for 'operator|"
    r"cannot convert|"
    r"could not convert|"
    r"value of type .+ is not contextually convertible to 'bool'"
    r")",
    re.IGNORECASE,
)


def build_test_cases() -> Tuple[CaseGroup, ...]:
    common_preamble = (
        "#include <cstdint>\n"
        "#include <cstring>\n"
        "#include <vector>\n"
        '#include "mts_sdk/pdx_ref.h"\n\n'
        "namespace {\n"
        "using ShipRef = ::mts::sdk::PdxRef<::mts::sdk::CShip>;\n"
        "using CountryRef = ::mts::sdk::PdxRef<::mts::sdk::CCountry>;\n"
        "[[maybe_unused]] std::uint32_t accept_ship(ShipRef r) noexcept { return r.raw(); }\n"
        "[[maybe_unused]] std::uint32_t accept_country(CountryRef r) noexcept { return r.raw(); }\n"
        "} // namespace\n\n"
    )

    pos_1 = CompileSnippet(
        snippet_id="pos_01_ship_ref_valid",
        expect_success=True,
        description="Valid PdxRef<CShip> construction, raw round-trip, equality, vector & memcpy",
        source=common_preamble
        + (
            "int test_entry() {\n"
            "    constexpr ShipRef kZero{};\n"
            "    constexpr ShipRef kMsb = ShipRef::from_raw(0x80000005u);\n"
            "    constexpr ShipRef kFf{0xFFFFFFFFu};\n"
            "    static_assert(kZero.raw() == 0u);\n"
            "    static_assert(kMsb.raw() == 0x80000005u);\n"
            "    static_assert(kFf.raw() == 0xFFFFFFFFu);\n"
            "    static_assert(kMsb != kFf);\n"
            "    std::vector<ShipRef> q;\n"
            "    q.push_back(kZero);\n"
            "    q.push_back(kMsb);\n"
            "    q.push_back(kFf);\n"
            "    ShipRef copy{};\n"
            "    std::memcpy(&copy, &q[1], sizeof(ShipRef));\n"
            "    return (copy == kMsb && accept_ship(q[2]) == 0xFFFFFFFFu) ? 0 : 1;\n"
            "}\n"
        ),
    )

    pos_2 = CompileSnippet(
        snippet_id="pos_02_country_ref_valid",
        expect_success=True,
        description="Valid PdxRef<CCountry> construction, raw round-trip, equality, vector & memcpy",
        source=common_preamble
        + (
            "int test_entry() {\n"
            "    constexpr CountryRef kC0{};\n"
            "    constexpr CountryRef kC1 = CountryRef::from_raw(0x0100002Au);\n"
            "    constexpr CountryRef kC2{0x0200002Au};\n"
            "    static_assert(kC0.raw() == 0u);\n"
            "    static_assert(kC1 != kC2);\n"
            "    std::vector<CountryRef> countries;\n"
            "    countries.push_back(kC1);\n"
            "    CountryRef copy{};\n"
            "    std::memcpy(&copy, &countries[0], sizeof(CountryRef));\n"
            "    return (copy == kC1 && accept_country(copy) == 0x0100002Au) ? 0 : 1;\n"
            "}\n"
        ),
    )

    neg_1 = CompileSnippet(
        snippet_id="neg_01_accept_ship_with_country",
        expect_success=False,
        description="accept_ship(country_ref) rejects PdxRef<CCountry> -> PdxRef<CShip>",
        source=common_preamble
        + (
            "std::uint32_t bad_call(CountryRef country_ref) {\n"
            "    return accept_ship(country_ref);\n"
            "}\n"
        ),
    )

    neg_2 = CompileSnippet(
        snippet_id="neg_02_accept_country_with_ship",
        expect_success=False,
        description="accept_country(ship_ref) rejects PdxRef<CShip> -> PdxRef<CCountry>",
        source=common_preamble
        + (
            "std::uint32_t bad_call(ShipRef ship_ref) {\n"
            "    return accept_country(ship_ref);\n"
            "}\n"
        ),
    )

    neg_3 = CompileSnippet(
        snippet_id="neg_03_copy_init_ship_from_country",
        expect_success=False,
        description="PdxRef<CShip> s = country_ref rejects cross-entity copy initialization",
        source=common_preamble
        + (
            "ShipRef bad_copy_init(CountryRef country_ref) {\n"
            "    ShipRef s = country_ref;\n"
            "    return s;\n"
            "}\n"
        ),
    )

    neg_4 = CompileSnippet(
        snippet_id="neg_04_assign_country_to_ship",
        expect_success=False,
        description="ship_ref = country_ref rejects cross-entity assignment",
        source=common_preamble
        + (
            "void bad_assign(ShipRef& ship_ref, CountryRef country_ref) {\n"
            "    ship_ref = country_ref;\n"
            "}\n"
        ),
    )

    neg_5 = CompileSnippet(
        snippet_id="neg_05_static_cast_country_to_ship",
        expect_success=False,
        description="static_cast<PdxRef<CShip>>(country_ref) rejects explicit cross-entity cast",
        source=common_preamble
        + (
            "ShipRef bad_static_cast(CountryRef country_ref) {\n"
            "    return static_cast<ShipRef>(country_ref);\n"
            "}\n"
        ),
    )

    neg_6 = CompileSnippet(
        snippet_id="neg_06_cross_entity_equality",
        expect_success=False,
        description="(void)(ship_ref == country_ref) rejects cross-entity equality comparison",
        source=common_preamble
        + (
            "void bad_eq(ShipRef ship_ref, CountryRef country_ref) {\n"
            "    (void)(ship_ref == country_ref);\n"
            "}\n"
        ),
    )

    neg_7 = CompileSnippet(
        snippet_id="neg_07_ship_vec_push_country",
        expect_success=False,
        description="std::vector<PdxRef<CShip>>::push_back rejects PdxRef<CCountry>",
        source=common_preamble
        + (
            "void bad_vec_push(std::vector<ShipRef>& ship_vec, CountryRef country_ref) {\n"
            "    ship_vec.push_back(country_ref);\n"
            "}\n"
        ),
    )

    neg_8a = CompileSnippet(
        snippet_id="neg_08a_implicit_u32_to_ship",
        expect_success=False,
        description="Implicit uint32_t -> PdxRef<CShip> conversion is rejected",
        source=common_preamble
        + (
            "ShipRef bad_from_u32(std::uint32_t raw_h) {\n"
            "    ShipRef s = raw_h;\n"
            "    return s;\n"
            "}\n"
        ),
    )
    neg_8b = CompileSnippet(
        snippet_id="neg_08b_implicit_ship_to_u32",
        expect_success=False,
        description="Implicit PdxRef<CShip> -> uint32_t conversion is rejected",
        source=common_preamble
        + (
            "std::uint32_t bad_to_u32(ShipRef ship_ref) {\n"
            "    std::uint32_t raw_h = ship_ref;\n"
            "    return raw_h;\n"
            "}\n"
        ),
    )
    neg_8c = CompileSnippet(
        snippet_id="neg_08c_contextual_bool_if_ship_ref",
        expect_success=False,
        description="Contextual bool conversion `if (ship_ref)` is rejected (no operator bool)",
        source=common_preamble
        + (
            "int bad_if_bool(ShipRef ship_ref) {\n"
            "    if (ship_ref) {\n"
            "        return 1;\n"
            "    }\n"
            "    return 0;\n"
            "}\n"
        ),
    )

    return (
        CaseGroup("pos_01", True, pos_1.description, (pos_1,)),
        CaseGroup("pos_02", True, pos_2.description, (pos_2,)),
        CaseGroup("neg_01", False, neg_1.description, (neg_1,)),
        CaseGroup("neg_02", False, neg_2.description, (neg_2,)),
        CaseGroup("neg_03", False, neg_3.description, (neg_3,)),
        CaseGroup("neg_04", False, neg_4.description, (neg_4,)),
        CaseGroup("neg_05", False, neg_5.description, (neg_5,)),
        CaseGroup("neg_06", False, neg_6.description, (neg_6,)),
        CaseGroup("neg_07", False, neg_7.description, (neg_7,)),
        CaseGroup(
            "neg_08",
            False,
            "Implicit uint32_t <-> PdxRef<CShip> and contextual `if (ship_ref)` bool conversions are rejected",
            (neg_8a, neg_8b, neg_8c),
        ),
    )


def _find_vcvars64(explicit_vcvars: Optional[str]) -> Optional[Path]:
    if explicit_vcvars:
        cand = Path(explicit_vcvars)
        if cand.is_file():
            return cand
        raise RuntimeError(f"Explicit --vcvars path does not exist: {explicit_vcvars}")

    for env_key in ("VCINSTALLDIR", "VSINSTALLDIR"):
        env_val = os.environ.get(env_key, "").strip()
        if env_val:
            base = Path(env_val)
            for rel in ("Auxiliary/Build/vcvars64.bat", "VC/Auxiliary/Build/vcvars64.bat"):
                cand = base / rel
                if cand.is_file():
                    return cand

    pf86 = os.environ.get("ProgramFiles(x86)", "").strip()
    if pf86:
        vswhere = Path(pf86) / "Microsoft Visual Studio" / "Installer" / "vswhere.exe"
        if vswhere.is_file():
            proc = subprocess.run(
                [
                    str(vswhere),
                    "-latest",
                    "-products",
                    "*",
                    "-requires",
                    "Microsoft.VisualStudio.Component.VC.Tools.x86.x64",
                    "-property",
                    "installationPath",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            if proc.returncode == 0:
                for line in proc.stdout.splitlines():
                    inst = line.strip()
                    if inst:
                        cand = Path(inst) / "VC" / "Auxiliary" / "Build" / "vcvars64.bat"
                        if cand.is_file():
                            return cand

    for pf_key in ("ProgramFiles", "ProgramFiles(x86)"):
        pf_dir = os.environ.get(pf_key, "").strip()
        if not pf_dir:
            continue
        vs_root = Path(pf_dir) / "Microsoft Visual Studio"
        if vs_root.is_dir():
            hits = sorted(vs_root.glob("*/*/VC/Auxiliary/Build/vcvars64.bat"), reverse=True)
            if hits:
                return hits[0]

    return None


def _capture_vcvars_env(vcvars_bat: Path) -> Dict[str, str]:
    sentinel = "__MTS_VCVARS_ENV_START__"
    with tempfile.TemporaryDirectory(prefix="mts_vcvars_probe_") as tmp_s:
        bat_path = Path(tmp_s) / "_probe_vcvars.bat"
        bat_lines = [
            "@echo off",
            f'call "{vcvars_bat}" >nul',
            "if errorlevel 1 exit /b 1",
            f"echo {sentinel}",
            "set",
            "exit /b 0",
        ]
        bat_path.write_bytes(("\r\n".join(bat_lines) + "\r\n").encode("utf-8"))
        proc = subprocess.run(
            ["cmd.exe", "/d", "/c", str(bat_path)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
    if proc.returncode != 0:
        raise RuntimeError(
            f"Failed to initialize MSVC environment via vcvars64.bat (rc={proc.returncode}): "
            f"{proc.stderr.strip()}"
        )

    env_out: Dict[str, str] = {}
    capturing = False
    for line in proc.stdout.splitlines():
        if not capturing:
            if line.strip() == sentinel:
                capturing = True
            continue
        eq = line.find("=")
        if eq > 0:
            env_out[line[:eq]] = line[eq + 1 :]

    if not env_out:
        raise RuntimeError("vcvars64.bat succeeded but emitted an empty environment.")
    return env_out


def _which_in_env(exe_name: str, env: Dict[str, str]) -> Optional[str]:
    path_val = env.get("PATH") or env.get("Path") or env.get("path") or ""
    return shutil.which(exe_name, path=path_val)


def discover_compilers(
    explicit_cl: Optional[str] = None,
    explicit_vcvars: Optional[str] = None,
    explicit_clangxx: Optional[str] = None,
) -> List[CompilerDriver]:
    drivers: List[CompilerDriver] = []
    base_env = dict(os.environ)

    if os.name == "nt":
        cl_exe = explicit_cl or _which_in_env("cl.exe", base_env)
        cl_env = base_env
        if not cl_exe or not (cl_env.get("INCLUDE") or cl_env.get("Include")):
            vcvars = _find_vcvars64(explicit_vcvars)
            if vcvars is not None:
                cl_env = _capture_vcvars_env(vcvars)
                cl_exe = explicit_cl or _which_in_env("cl.exe", cl_env)
        if cl_exe:
            drivers.append(CompilerDriver("msvc", cl_exe, cl_env, "MSVC cl.exe (/std:c++20 /W4 /WX)"))

        clangxx = explicit_clangxx or _which_in_env("clang++.exe", cl_env) or _which_in_env("clang++", base_env)
        if clangxx:
            drivers.append(CompilerDriver("clangxx", clangxx, cl_env, "clang++ (-std=c++20 -Wall -Wextra -Werror)"))
    else:
        clangxx = explicit_clangxx or shutil.which("clang++")
        if clangxx:
            drivers.append(CompilerDriver("clangxx", clangxx, base_env, "clang++ (-std=c++20 -Wall -Wextra -Werror)"))
        else:
            gxx = shutil.which("g++")
            if gxx:
                drivers.append(CompilerDriver("gxx", gxx, base_env, "g++ (-std=c++20 -Wall -Wextra -Werror)"))

    if not drivers:
        raise RuntimeError("No C++20 compiler (`cl.exe`, `clang++`, or `g++`) found on host.")
    return drivers


def validate_compile_outcome(
    *,
    compiler_kind: str,
    expect_success: bool,
    returncode: int,
    obj_exists: bool,
    diag_text: str,
) -> Tuple[bool, str]:
    if expect_success:
        if returncode != 0:
            return False, f"expected rc == 0, got rc == {returncode}: {diag_text.strip()}"
        if not obj_exists:
            return False, "expected non-empty compiled object file, but none was emitted"
        return True, "compiled cleanly (rc=0, object emitted)"

    if returncode == 0:
        return False, "negative test unexpectedly COMPILED with rc == 0!"
    if obj_exists:
        return False, "negative test failed but unexpectedly produced an object file"

    bad_m = FORBIDDEN_DIAG_RE.search(diag_text)
    if bad_m:
        return (
            False,
            f"negative test failed due to header/syntax error ({bad_m.group(0)!r}) instead of type check: "
            f"{diag_text.strip()}",
        )

    if compiler_kind == "msvc":
        m = MSVC_TYPE_ERR_RE.search(diag_text)
        if not m:
            return (
                False,
                f"MSVC failed (rc={returncode}) without an expected type-error code "
                f"(C2440/C2451/C2664/C2665/C2676/C2678/C2679): {diag_text.strip()}",
            )
        return True, f"rejected as expected ({m.group(0)})"

    m_gc = GNU_CLANG_TYPE_ERR_RE.search(diag_text)
    if not m_gc:
        return (
            False,
            f"{compiler_kind} failed (rc={returncode}) without an expected type-conversion diagnostic: "
            f"{diag_text.strip()}",
        )
    return True, f"rejected as expected ({m_gc.group(0)})"


def compile_single_snippet(
    driver: CompilerDriver,
    sdk_include: Path,
    scratch_dir: Path,
    snippet: CompileSnippet,
) -> Tuple[bool, Dict[str, Any]]:
    src_path = scratch_dir / f"{driver.kind}_{snippet.snippet_id}.cpp"
    obj_ext = ".obj" if driver.kind == "msvc" else ".o"
    obj_path = scratch_dir / f"{driver.kind}_{snippet.snippet_id}{obj_ext}"
    src_path.write_text(snippet.source, encoding="utf-8", newline="\n")

    if driver.kind == "msvc":
        cmd = [
            driver.executable,
            "/nologo",
            "/c",
            "/std:c++20",
            "/EHsc",
            "/W4",
            "/WX",
            f"/I{sdk_include}",
            f"/Fo{obj_path}",
            str(src_path),
        ]
    else:
        cmd = [
            driver.executable,
            "-c",
            "-std=c++20",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-I",
            str(sdk_include),
            "-o",
            str(obj_path),
            str(src_path),
        ]

    proc = subprocess.run(
        cmd,
        cwd=str(scratch_dir),
        env=driver.env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    combined_diag = "\n".join(
        part.strip() for part in (proc.stdout, proc.stderr) if part and part.strip()
    )
    obj_ok = obj_path.is_file() and obj_path.stat().st_size > 0
    ok, reason = validate_compile_outcome(
        compiler_kind=driver.kind,
        expect_success=snippet.expect_success,
        returncode=proc.returncode,
        obj_exists=obj_ok,
        diag_text=combined_diag,
    )
    first_err_line = ""
    for ln in combined_diag.splitlines():
        s = ln.strip()
        if s and not s.endswith(".cpp"):
            first_err_line = s
            break

    return ok, {
        "snippet_id": snippet.snippet_id,
        "expect_success": snippet.expect_success,
        "returncode": proc.returncode,
        "object_emitted": obj_ok,
        "passed": ok,
        "summary": reason,
        "first_diagnostic": first_err_line[:240],
    }


def run_validator_selftest() -> None:
    ok_pos, _ = validate_compile_outcome(
        compiler_kind="msvc",
        expect_success=True,
        returncode=0,
        obj_exists=True,
        diag_text="",
    )
    assert ok_pos, "selftest: valid positive compile must pass"

    bad_pos, _ = validate_compile_outcome(
        compiler_kind="msvc",
        expect_success=True,
        returncode=0,
        obj_exists=False,
        diag_text="",
    )
    assert not bad_pos, "selftest: missing object file on positive compile must fail"

    bad_neg_zero, _ = validate_compile_outcome(
        compiler_kind="msvc",
        expect_success=False,
        returncode=0,
        obj_exists=True,
        diag_text="",
    )
    assert not bad_neg_zero, "selftest: unexpectedly compiling negative test must fail"

    bad_neg_hdr, _ = validate_compile_outcome(
        compiler_kind="msvc",
        expect_success=False,
        returncode=2,
        obj_exists=False,
        diag_text="fatal error C1083: Cannot open include file: 'mts_sdk/pdx_ref.h': No such file or directory",
    )
    assert not bad_neg_hdr, "selftest: missing-header C1083 on negative test must be rejected"

    bad_neg_syn, _ = validate_compile_outcome(
        compiler_kind="clangxx",
        expect_success=False,
        returncode=1,
        obj_exists=False,
        diag_text="error: expected ';' after expression",
    )
    assert not bad_neg_syn, "selftest: syntax error on negative test must be rejected"

    good_neg_msvc, _ = validate_compile_outcome(
        compiler_kind="msvc",
        expect_success=False,
        returncode=2,
        obj_exists=False,
        diag_text="error C2664: 'uint32_t accept_ship(ShipRef)': cannot convert argument 1 from 'CountryRef' to 'ShipRef'",
    )
    assert good_neg_msvc, "selftest: C2664 type mismatch must pass"

    good_neg_clang, _ = validate_compile_outcome(
        compiler_kind="clangxx",
        expect_success=False,
        returncode=1,
        obj_exists=False,
        diag_text="error: no matching function for call to 'accept_ship'",
    )
    assert good_neg_clang, "selftest: clang no matching function must pass"


def run_compile_matrix(
    *,
    sdk_include: Path,
    drivers: Sequence[CompilerDriver],
) -> Tuple[bool, Dict[str, Any]]:
    pdx_ref_hdr = sdk_include / "mts_sdk" / "pdx_ref.h"
    if not pdx_ref_hdr.is_file():
        raise RuntimeError(f"Missing required header: {pdx_ref_hdr}")

    cases = build_test_cases()
    overall_ok = True
    driver_reports: List[Dict[str, Any]] = []

    for drv in drivers:
        print(f"=== Running Phase 2B PdxRef<T> Compile Matrix [{drv.label}] ===")
        pos_pass = 0
        pos_total = 0
        neg_pass = 0
        neg_total = 0
        case_records: List[Dict[str, Any]] = []

        with tempfile.TemporaryDirectory(prefix="mts_pdx_ref_compile_") as tmp_s:
            tmp_dir = Path(tmp_s)
            for cg in cases:
                if cg.expect_success:
                    pos_total += 1
                else:
                    neg_total += 1

                sub_results: List[Dict[str, Any]] = []
                cg_ok = True
                for snip in cg.snippets:
                    s_ok, s_rec = compile_single_snippet(drv, sdk_include, tmp_dir, snip)
                    sub_results.append(s_rec)
                    if not s_ok:
                        cg_ok = False

                if cg_ok:
                    if cg.expect_success:
                        pos_pass += 1
                    else:
                        neg_pass += 1
                else:
                    overall_ok = False

                status_str = "PASS" if cg_ok else "FAIL"
                summaries = ", ".join(f"{r['snippet_id']}: {r['summary']}" for r in sub_results)
                print(f"  [{status_str}] {cg.case_id} ({cg.description}) -> {summaries}")
                case_records.append(
                    {
                        "case_id": cg.case_id,
                        "expect_success": cg.expect_success,
                        "description": cg.description,
                        "passed": cg_ok,
                        "snippets": sub_results,
                    }
                )

        print(
            f"  Summary [{drv.kind}]: positive {pos_pass}/{pos_total}, "
            f"negative {neg_pass}/{neg_total}\n"
        )
        driver_reports.append(
            {
                "compiler_kind": drv.kind,
                "label": drv.label,
                "positive_passed": pos_pass,
                "positive_total": pos_total,
                "negative_passed": neg_pass,
                "negative_total": neg_total,
                "cases": case_records,
            }
        )

    return overall_ok, {
        "schema_version": 1,
        "overall_passed": overall_ok,
        "compilers": driver_reports,
    }


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Phase 2B positive & negative C++20 compile tests for mts::sdk::PdxRef<T>."
    )
    parser.add_argument(
        "--sdk-include",
        default=str(DEFAULT_SDK_INCLUDE),
        help="Path to mt/sdk/include directory (default: repo mt/sdk/include).",
    )
    parser.add_argument("--cl", default=None, help="Optional explicit path to MSVC cl.exe.")
    parser.add_argument("--vcvars", default=None, help="Optional explicit path to vcvars64.bat.")
    parser.add_argument("--clangxx", default=None, help="Optional explicit path to clang++.")
    parser.add_argument("--json-out", default=None, help="Optional output path for JSON report.")
    parser.add_argument(
        "--selftest",
        action="store_true",
        help="Run internal diagnostic-validator self-tests in addition to the 2+8 compile matrix.",
    )
    args = parser.parse_args(argv)

    if args.selftest:
        run_validator_selftest()
        print("[OK] Diagnostic validator self-tests passed (7/7).")

    drivers = discover_compilers(
        explicit_cl=args.cl,
        explicit_vcvars=args.vcvars,
        explicit_clangxx=args.clangxx,
    )
    ok, report = run_compile_matrix(
        sdk_include=Path(args.sdk_include).resolve(),
        drivers=drivers,
    )

    if args.json_out:
        out_p = Path(args.json_out)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8", newline="\n")

    if ok:
        print("[OK] All Phase 2B PdxRef<T> positive (2/2) and negative (8/8) compile tests PASSED.")
        return 0
    print("[FAIL] Phase 2B PdxRef<T> compile test matrix FAILED.", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
