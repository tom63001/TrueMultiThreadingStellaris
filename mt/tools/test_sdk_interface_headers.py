"""Source-only SDK include tests. No game, git, compiler or local_docs required."""
from pathlib import Path
import shutil
import sys
import tempfile
import unittest

MT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(MT), str(MT / "tools")]
import reconcile_verifiers as dual
import verify_all as win
import verify_macos as mac


TARGETS = {
    "win64_v462_9281": "src/opt_sdk.cpp",
    "win64_v314_b9c5": "src/v314/opt_v314_sdk.cpp",
    "macos_arm64_v462_9281": "src/macos/opt_mac_sdk.cpp",
}
DECL = "inline constexpr uint32_t kCpu = 0x002c5120u;"
UNIT = "inline constexpr mts::sdk::FuncRva kCpu{0x002c5120u};"
HEADER = """#pragma once
#include <cstdint>
#include <mts_sdk/units.h>
namespace NS {
DECL
using CpuFn = uint32_t(*)();
}
"""
MODULE = """INCLUDE
namespace mts {
NS::CpuFn orig_cpu = nullptr;
constexpr uint8_t sig[12] = {1,2,3,4,5,6,7,8,9,10,11,12};
struct Row { const char* name; uint32_t rva; const uint8_t* expected_sig; size_t sig_len; };
static const Row kSpecs[] = {
    { "Cpu", RVA, sig, sizeof(sig) }
};
void init(uintptr_t base, void* fn, void** orig) {
    mts_install_detour("Cpu", base + RVA, fn, orig, sig, sizeof(sig));
}
}
"""


class InterfaceTests(unittest.TestCase):
    def check_target(self, target, mt):
        cpp = mt / TARGETS[target]
        cpp.parent.mkdir(parents=True, exist_ok=True)
        ns = f"mts::sdk::{target}::scheduler"
        use = ns + "::kCpu"
        rel = f"mts_sdk/{target}/scheduler.h"
        include = f"#include <{rel}>"
        sdk = mt / "sdk/include" / rel
        sdk.parent.mkdir(parents=True, exist_ok=True)
        header = HEADER.replace("NS", ns).replace("DECL", DECL)
        code = MODULE.replace("INCLUDE", include).replace("NS", ns).replace("RVA", use)
        sibling = f'#include "{cpp.stem}.h"'
        other = next(t for t in TARGETS if t != target)
        wrong = mt / "sdk/include" / rel.replace(target, other)
        wrong.parent.mkdir(parents=True, exist_ok=True)
        wrong.write_text(header.replace(target, other).replace("5120", "5180"), encoding="utf-8")

        def verify(case, src=code, h=header, local="", error="", expected=0x002c5120):
            with self.subTest(target=target, case=case):
                cpp.write_text(src, encoding="utf-8")
                cpp.with_suffix(".h").write_text(local, encoding="utf-8")
                sdk.write_text(h, encoding="utf-8")
                # Exercise both actual entry points. A one-module fixture cannot
                # pass production-wide floors. Inspect individual records here.
                if target.startswith("win"):
                    direct = win.collect_win64_target_hook_records(target, mt_root=str(mt))[0]
                    records = dual.extract_legacy_win64_target(mt.parent, target, None)[0]
                else:
                    files = [str(cpp), str(cpp.with_suffix(".h"))]
                    direct = mac.collect_macos_hook_records(files, repo_root=str(mt.parent))[0]
                    records = dual.extract_legacy_macos_target(mt.parent, None)[0]
                for rows in ([r.to_dict() for r in direct], records):
                    if error:
                        self.assertTrue(any(r["status"] == "failed" and error in r["diagnostic"]
                                            for r in rows), rows)
                    else:
                        self.assertEqual([(r["status"], r["site_name"], r["rva"], r["expected_sig_len"])
                                          for r in rows], [("verified", "Cpu", expected, 12)], rows)

        verify("direct")
        verify("sibling", code.replace(include, sibling), local=include.replace("<", '"').replace(">", '"'))
        verify("strong", code.replace(use, "::" + use + ".rva()"), header.replace(DECL, UNIT))
        # Both headers visible, same short names. Reversing order must not
        # change the selected declaration, even on the macOS global-map path.
        second = sdk.with_name("second.h")
        second.write_text(header.replace("scheduler", "second").replace("5120", "5180"), encoding="utf-8")
        second_inc = include.replace("scheduler", "second")
        verify("two domains", second_inc + "\n" + code)
        verify("two domains reversed", code.replace(include, include + "\n" + second_inc))
        verify("other domain", second_inc + "\n" + code.replace(use, use.replace("scheduler", "second")),
               expected=0x002c5180)
        quoted = include.replace("<", '"').replace(">", '"')
        local_shadow = cpp.parent / rel
        local_shadow.parent.mkdir(parents=True)
        local_shadow.write_text(header, encoding="utf-8")
        verify("quoted shadow", code.replace(include, quoted), error="local file shadows")
        verify("not included by cpp", code.replace(include, ""), local=include, error=".cpp:3:")
        verify("file absent", code.replace("scheduler.h", "absent.h"), error="cannot read")
        verify("inside namespace", code.replace(include, "namespace mts {\n" + include + "\n}"), error=".cpp:2:")
        verify("comment", code.replace(include, "// " + include), error=".cpp:3:")
        verify("raw string", code.replace(include, 'const char* s=R"(\n' + include + '\n)";'), error=".cpp:5:")
        verify("conditional", code.replace(include, "#if 0\n" + include + "\n#endif"), error=".cpp:2:")
        for component in (target, "scheduler"):
            verify("macro rewrites " + component, f"#define {component} redirected\n" + code,
                   error="shadowed SDK namespace")
        verify("function-like macro", "#define scheduler(x) (x)\n" + code)
        verify("unrelated macro", "#define scheduler_count 2\n" + code)
        verify("late", code.replace(include, "") + include, error=".cpp:3:")
        verify("foreign header", code.replace(target, other), error=".cpp:1:")
        verify("wrong namespace", h=header.replace(target, other), error="scheduler.h:4:")
        verify("missing alias", h=header.replace("CpuFn", "OtherFn"), error=".cpp:3:")
        verify("duplicate", h=header.replace(DECL, DECL + "\n" + DECL), error="scheduler.h:6:")
        verify("nonliteral", h=header.replace("0x002c5120u", "pick()"), error="scheduler.h:5:")
        verify("retained old declaration", local=DECL, error=".h:1:")
        verify("short-name shadow", code.replace(use, "kCpu"), local=DECL, error=".cpp:7:")
        verify("missing accessor", h=header.replace(DECL, UNIT), error=".cpp:7:")
        verify("wrong accessor", code.replace(use, use + ".rva()"), error=".cpp:7:")
        for typ, method in (("ByteOffset", "bytes"), ("VtableSlot", "slot")):
            unit = header.replace(DECL, UNIT.replace("FuncRva", typ))
            verify("wrong unit " + typ, code.replace(use, use + "." + method + "()"), unit, error=".cpp:7:")
        verify("missing table name", code.replace(use, use + "Bad", 1), error=".cpp:7:")
        verify("missing binding name", code.replace("base + " + use, "base + " + use + "Bad"), error=".cpp:10:")
        verify("substituted binding", code.replace("base + " + use, "base + 0x002c5190u"), error=".cpp:10:")
        verify("substituted table", code.replace(use, "0x002c5190u", 1), error=".cpp:10:")
        # Both consumers changed together: require the new value to surface in
        # both reports. Evidence/baseline comparison, not syntax, rejects drift.
        verify("replaced literal", h=header.replace("5120", "5190"), expected=0x002c5190)
        verify("restored")

    def test_target_headers(self):
        for target in TARGETS:
            with tempfile.TemporaryDirectory(prefix="mts_sdk_headers_") as tmp:
                mt = Path(tmp) / "mt"
                units = Path("sdk/include/mts_sdk/units.h")
                (mt / units.parent).mkdir(parents=True)
                shutil.copyfile(MT / units, mt / units)
                self.check_target(target, mt)


if __name__ == "__main__":
    unittest.main()
