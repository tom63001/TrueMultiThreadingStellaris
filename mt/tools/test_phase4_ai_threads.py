"""Run the real AI consumers with synthetic thread state on Windows.

python mt/tools/test_phase4_ai_threads.py [--negative] [--target 9281|b9c5|mac-host]

Requires the isolated MSVC test toolchain. All source edits, including deliberate
faults, occur in a private temporary copy. No game install or real TEB edits.
The portable Mac check covers control flow only. Native arm64 tests remain required.
"""
import argparse
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[2]
BUILD = Path(".github/Scripts/build_isolated_test.ps1")
SOURCES = {
    "test_phase4_9281": ["opt_ai.cpp"],
    "test_phase4_b9c5": ["v314/opt_v314_ai.cpp", "v314/opt_v314_distmatrix.cpp"],
    "test_mac_tlv": ["macos/opt_mac_ai.cpp", "macos/opt_mac_distmatrix.cpp"],
}


def replace(source, old, new, count=1):
    if source.count(old) != count:
        raise ValueError(f"fixture anchor drift: {old}")
    return source.replace(old, new)


def run(work, suite, negative=None):
    sources = ",".join(f"'mt/src/{src}'" for src in SOURCES[suite])
    command = f"& '{BUILD.as_posix()}' -Test {suite} -ExtraSources @({sources})"
    env = os.environ.copy()
    env["MTS_OPT_AI"] = env["MTS_OPT_AI_OPINIONTLS"] = "1"
    result = subprocess.run(["powershell.exe", "-NoProfile", "-Command", command + "; exit $LASTEXITCODE"],
                            cwd=work, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=240)
    output = result.stdout.decode(errors="replace")
    if negative == "4D chunk ABI":
        ok = (result.returncode != 0 and "Compilation failed" in output and
              "C2338" in output and negative in output)
    elif negative:
        ok = result.returncode == 1 and negative in output and "FAILED (exit=1)" in output
    else:
        ok = result.returncode == 0 and "PASSED (exit=0)" in output
    if not ok:
        raise RuntimeError(output)
    print(suite, "detected " + negative if negative else "PASS", flush=True)


def chunk_alias(source):
    aliases = re.findall(r"using DiploParallelChunkFn\s*=\s*[^;]+;", source)
    if len(aliases) != 1:
        raise ValueError(f"expected one DiploParallelChunkFn declaration, found {len(aliases)}")
    return aliases[0]


def exercise(work, suite, module, source, cases):
    mac = suite == "test_mac_tlv"
    expected = "void(*)(void*)" if mac else "void(__fastcall*)(void*, void*)"
    own = chunk_alias(source)
    source = replace(source, own, own + "\n" +
                     f'static_assert(std::is_same_v<DiploParallelChunkFn, {expected}>, "4D chunk ABI");')
    source = "#include <type_traits>\n" + source
    if cases:
        other = ROOT / "mt/src" / ("opt_ai.cpp" if mac else "macos/opt_mac_ai.cpp")
        cases.append(("foreign chunk ABI", own, chunk_alias(other.read_text(encoding="utf-8")),
                      "4D chunk ABI"))
    module.write_text(source, encoding="utf-8")
    run(work, suite)
    for name, old, new, failure in cases:
        print(name, end=": ", flush=True)
        module.write_text(replace(source, old, new), encoding="utf-8")
        run(work, suite, failure)
    if cases:
        module.write_text(source, encoding="utf-8")
        run(work, suite)


def win(work, modern, negative):
    suite = "test_phase4_9281" if modern else "test_phase4_b9c5"
    test = work / "mt/test" / (suite + ".cpp")
    module = work / "mt/src" / ("opt_ai.cpp" if modern else "v314/opt_v314_ai.cpp")
    src = module.read_text(encoding="utf-8")
    src = replace(src, "#include <intrin.h>",
                  "#include <intrin.h>\n#include <exception>\nstatic thread_local const uintptr_t* fixture_slots = nullptr;")
    src = replace(src, "__readgsqword(0x58)", "fixture_slots", 2 if modern else 1)
    if modern:
        src += "\n#define MTS_4D_V462\n"
    src += "\n" + (ROOT / "mt/test/fixtures/phase4_ai_threads.h").read_text(encoding="utf-8")
    test.write_text("namespace tls_fixture { int exercise(); }\n"
                    "int main() { return tls_fixture::exercise() ? 1 : 0; }\n", encoding="utf-8")
    main = "[FAIL] 4D main thread read"
    restore = "[FAIL] 4D persistent initialization"
    cases = []
    if modern:
        cases.extend([
            ("wide status", "return *reinterpret_cast<const uint8_t*>(tls_block + ",
             "return *reinterpret_cast<const uint32_t*>(tls_block + ", main),
            ("wrong bit", "(init_flag & 1u)", "(init_flag & 2u)", main),
            ("narrow PE index", "const uint32_t*>(exe_base + ai_rva::kExeTlsIndex)",
             "const uint8_t*>(exe_base + ai_rva::kExeTlsIndex)", main),
            ("main slot zero", "tls_array[exe_tls_idx];\n    if (!tls_block) {\n        return false;",
             "tls_array[0];\n    if (!tls_block) {\n        return false;", main),
            ("cache pointer as switch", "tls_block + ai_rva::kTlsOpinionUseGlobal",
             "tls_block + 0x10628", "[FAIL] 4D binding visible"),
        ])
    cases.extend([
        ("missing fallback", "if (!global_cache) {\n        g_ai.orig_diplo_chunk(ctx, range);",
         "if (!global_cache) {", "[FAIL] 4D exact original count"),
        ("chunk slot zero", "tls_array[exe_tls_idx];\n    if (!tls_block) {\n        g_ai.",
         "tls_array[0];\n    if (!tls_block) {\n        g_ai.", "[FAIL] 4D binding visible"),
        ("restore init bit", "if (tc) ++tc->diplo_tls_propagated;",
         "if (tc) ++tc->diplo_tls_propagated; *init_flags &= ~1u;", restore),
        ("missing restore", "~ResetOpinionSwitch() noexcept { flag = 0u; }",
         "~ResetOpinionSwitch() noexcept {}", restore),
        ("normal return only", "~ResetOpinionSwitch() noexcept { flag = 0u; }",
         "~ResetOpinionSwitch() noexcept { if (!std::uncaught_exceptions()) flag = 0u; }",
         "[FAIL] 4D unwind restore"),
    ])
    exercise(work, suite, module, src, cases if negative else [])


def mac_host(work, negative):
    # MSVC runs only the portable consumer and mock. No ARM instructions or pthreads.
    test = work / "mt/test/test_mac_tlv.cpp"
    test.write_text('''#define main mac_suite_main
#include "macos/test_mac_dist_ai.cpp"
#undef main
int main() {
    std::vector<uint8_t> image(0x3800000);
    auto* base = image.data();
    mock_engine::g_fake_exe = base;
    size_t count = 0;
    auto* specs = get_mac_ai_hook_specs(&count);
    for (size_t i = 0; i < count; ++i)
        std::memcpy(base + specs[i].rva, specs[i].expected_sig, 12);
    *reinterpret_cast<void**>(base + mac_ai_rva::kGlobalAiOpinionCache) = base;
    auto* desc = reinterpret_cast<MacTlvDescriptor*>(base + mac_ai_rva::kTlvOpinionUseGlobalDesc);
    desc->thunk = &mock_engine::mock_tlv_thunk;
    MacContext ctx{};
    ctx.exe_base = reinterpret_cast<uintptr_t>(base);
    ctx.install_detour = &mock_engine::mock_install_detour;
    CHECK(init_opt_mac_ai(ctx).installed);
    mock_engine::test_diplo_tlv(base);
    shutdown_opt_mac_ai();
    return g_failed ? 1 : 0;
}
''', encoding="utf-8")
    module = work / "mt/src/macos/opt_mac_ai.cpp"
    cases = [
        ("shared TLV pointer", "auto* use_global = static_cast<uint8_t*>(tlv_desc->thunk(tlv_desc));",
         "static auto* use_global = static_cast<uint8_t*>(tlv_desc->thunk(tlv_desc));",
         "g_diplo.resolutions == 1u && g_diplo.calls == 1u"),
        ("missing TLV restore", "*use_global = prev;", "(void)prev;", "g_tlv_byte == before"),
    ]
    exercise(work, "test_mac_tlv", module, module.read_text(encoding="utf-8"), cases if negative else [])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--negative", action="store_true", help="inject one fault at a time and verify rejection")
    parser.add_argument("--target", choices=("9281", "b9c5", "mac-host", "all"), default="all")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="mts_4d_") as folder:
        work = Path(folder)
        for name in ["mt/src", "mt/sdk/include", "mt/sdk/generated"]:
            shutil.copytree(ROOT / name, work / name)
        for name in [BUILD, Path("mt/test/macos/test_mac_dist_ai.cpp")]:
            (work / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / name, work / name)
        if args.target in ("all", "9281"):
            win(work, True, args.negative)
        if args.target in ("all", "b9c5"):
            win(work, False, args.negative)
        if args.target in ("all", "mac-host"):
            mac_host(work, args.negative)
