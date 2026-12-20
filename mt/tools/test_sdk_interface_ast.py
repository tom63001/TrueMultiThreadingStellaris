#!/usr/bin/env python3
"""Freestanding C++20 interface fixtures for the pinned LibTooling extractor."""
from __future__ import annotations

import argparse
from collections import Counter
import json
from pathlib import Path
import subprocess
import tempfile
import unittest


WIN = "win64_v462_9281"
OLD = "win64_v314_b9c5"
MAC = "macos_arm64_v462_9281"
HEADER = """\
#pragma once
namespace mts::sdk::TARGET::scheduler {
inline constexpr unsigned kCompute = 0x2030u;
using ComputeFn = unsigned (*)(int, double);
}
"""
SOURCE = """\
#include <mts_sdk/TARGET/scheduler.h>
#ifndef FROM_CDB
#error Missing compile command
#endif
struct State { mts::sdk::TARGET::scheduler::ComputeFn original; };
State state{};
unsigned replacement(int, double);
void bind(unsigned, void *, void **);
void consume(unsigned, unsigned);
void run() {
  bind(mts::sdk::TARGET::scheduler::kCompute, (void *)&replacement, (void **)&state.original);
  consume(mts::sdk::TARGET::scheduler::kCompute, mts::sdk::TARGET::scheduler::kCompute);
  state.original(1, 2.0); state.original(3, 4.0);
  auto invoke = [](auto &s) { return s.original(5, 6.0); };
  invoke(state);
}
"""
UNITS = """\
namespace mts::sdk {
struct FuncRva { unsigned n; constexpr unsigned rva() const { return n; } };
struct ByteOffset { unsigned n; constexpr unsigned bytes() const { return n; } };
struct VtableSlot { unsigned n; constexpr unsigned slot() const { return n; } };
}
"""
SLOT_HEADER = UNITS + """\
namespace mts::sdk::TARGET::scheduler {
using ValidFn = unsigned char (*)(void *);
inline constexpr ByteOffset kReceiver{0};
inline constexpr VtableSlot kSlot{4};
}
"""
SLOT_SOURCE = """\
#include <mts_sdk/TARGET/scheduler.h>
bool valid(char *obj) {
  void *sub = obj + mts::sdk::TARGET::scheduler::kReceiver.bytes();
  auto *table = *reinterpret_cast<void ***>(sub);
  return reinterpret_cast<mts::sdk::TARGET::scheduler::ValidFn>(
      table[mts::sdk::TARGET::scheduler::kSlot.slot()])(sub) != 0;
}
"""


class InterfaceAst(unittest.TestCase):
    extractor: Path

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()

    def run_fixture(self, source=SOURCE, header=HEADER, *, target=WIN,
                    failure=False, legacy=False):
        directory = {WIN: "", OLD: "v314", MAC: "macos"}[target]
        src = self.root / "mt/src" / directory / "opt_fixture.cpp"
        inc = self.root / "mt/sdk/include"
        src.parent.mkdir(parents=True, exist_ok=True)
        src.write_text(source.replace("TARGET", target), encoding="utf-8")
        for name in (WIN, OLD, MAC):
            path = inc / "mts_sdk" / name / "scheduler.h"
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(header.replace("TARGET", name), encoding="utf-8")
        triple = "arm64-apple-macosx14.0.0" if target == MAC else "x86_64-pc-windows-msvc"
        cdb = self.root / "compile_commands.json"
        cdb.write_text(json.dumps([{
            "directory": str(self.root), "file": str(src),
            "arguments": ["clang++", "-target", triple, "-std=c++20", "-nostdinc",
                          "-DFROM_CDB", "-I", str(inc), "-c", str(src)],
        }]), encoding="utf-8")
        out = self.root / "result.json"
        out.unlink(missing_ok=True)
        args = [str(self.extractor), "--compile-commands", str(cdb),
                "--repo-root", str(self.root), "--json-out", str(out),
                "--source", str(src), "--target-filter", target]
        if not legacy:
            args.extend(["--sdk-interface", "scheduler"])
        proc = subprocess.run(args, capture_output=True, timeout=30)
        self.assertTrue(out.exists(), (proc.returncode, proc.stderr))
        report = json.loads(out.read_text(encoding="utf-8"))
        self.assertEqual(proc.returncode, 2 if failure else 0, report)
        if legacy:
            self.assertNotIn("sdk_interface_facts", report)
            self.assertNotIn("sdk_interface_errors", report)
            return report
        if failure:
            return report
        self.assertEqual(report["sdk_interface_errors"], [])
        facts = report["sdk_interface_facts"]
        self.assertTrue(facts)
        for fact in facts:
            self.assertEqual(fact["target_id"], target)
            self.assertEqual(fact["tu"], src.relative_to(self.root).as_posix())
            self.assertTrue(fact["qualified_name"].startswith(f"mts::sdk::{target}::scheduler::"))
            self.assertGreater(fact["line"], 0)
            self.assertGreater(fact["col"], 0)
        return facts

    def test_provenance_and_multiplicity(self):
        for target in (WIN, OLD, MAC):
            with self.subTest(target=target):
                facts = self.run_fixture(target=target)
                self.assertEqual(Counter(f["kind"] for f in facts),
                                 dict(prototype=1, rva=1, instance=1, rva_use=3,
                                      binding=1, call=3))
                by_kind = {f["kind"]: f for f in facts}
                proto = by_kind["prototype"]
                self.assertEqual(proto["file"], f"mt/sdk/include/mts_sdk/{target}/scheduler.h")
                self.assertEqual(proto["return_type"], "unsigned int")
                self.assertEqual(proto["parameter_types"], ["int", "double"])
                self.assertEqual(proto["calling_convention"], "cdecl")
                self.assertEqual(by_kind["rva"]["int_value"], 0x2030)
                binding = by_kind["binding"]
                self.assertEqual(binding["instance"], "State::original")
                self.assertEqual(binding["rva_name"], by_kind["rva"]["qualified_name"])
                self.assertEqual(binding["qualified_name"], proto["qualified_name"])
                self.assertEqual(binding["callee"], "bind")
                self.assertEqual(binding["arguments"][1]["canonical_type"], proto["canonical_type"])
                self.assertEqual(binding["arguments"][1]["converted_type"], "void *")
                self.assertEqual([a["index"] for a in binding["arguments"]], [0, 1, 2])
                self.assertEqual(len({a["col"] for a in binding["arguments"]}), 3)
                calls = [f for f in facts if f["kind"] == "call"]
                self.assertEqual([f["line"] for f in calls], [13, 13, 14])
                self.assertEqual([a["expression"] for f in calls for a in f["arguments"]],
                                 ["1", "2.0", "3", "4.0", "5", "6.0"])
                uses = [f for f in facts if f["kind"] == "rva_use"]
                self.assertEqual([f["line"] for f in uses], [11, 12, 12])
                self.assertNotEqual(uses[1]["col"], uses[2]["col"])

    def test_deleted_call_changes_multiset(self):
        def calls(source):
            return Counter((f["file"], f["line"], f["col"], f["instance"])
                           for f in self.run_fixture(source) if f["kind"] == "call")
        before = calls(SOURCE)
        after = calls(SOURCE.replace(" state.original(3, 4.0);", ""))
        self.assertEqual(sum((before - after).values()), 1)
        self.assertEqual(sum((after - before).values()), 0)

    def test_strong_rva_accessor(self):
        header = UNITS + HEADER.replace("unsigned kCompute = 0x2030u",
                                        "FuncRva kCompute{0x2030u}")
        facts = self.run_fixture(SOURCE.replace("kCompute", "kCompute.rva()"), header)
        binding, = [f for f in facts if f["kind"] == "binding"]
        value, = [f for f in facts if f["kind"] == "rva"]
        self.assertEqual(value["int_value"], 0x2030)
        self.assertEqual(binding["rva_name"], value["qualified_name"])
        self.assertEqual(sum(f["kind"] == "rva_use" for f in facts), 3)

    def test_erasure_preserves_mismatched_hook_type(self):
        for change in ("unsigned replacement(int, float)",
                       "unsigned long long replacement(int, double)",
                       "unsigned replacement(int, double, unsigned *)"):
            with self.subTest(change=change):
                facts = self.run_fixture(SOURCE.replace("unsigned replacement(int, double)", change))
                binding, = [f for f in facts if f["kind"] == "binding"]
                hook = binding["arguments"][1]
                self.assertEqual(hook["converted_type"], "void *")
                self.assertNotEqual(hook["canonical_type"], binding["canonical_type"])

    def test_explicit_output_is_distinct_from_aggregate_return(self):
        # The two declarations can both pass through a void* binder. A caller
        # supplying an explicit output pointer must retain that first argument.
        header = HEADER.replace("unsigned (*)(int, double)", "long long *(*)(long long *, void *)")
        src = SOURCE.split("  state.original")[0] + """
  long long value;
  state.original(&value, nullptr);
}
"""
        src = src.replace("unsigned replacement(int, double);", """
struct Result { long long words[3]; };
long long *replacement(long long *, void *);
""")
        changed = src.replace("long long *replacement(long long *, void *)", "Result replacement(void *)")
        for candidate, matches in ((src, True), (changed, False), (src, True)):
            facts = self.run_fixture(candidate, header)
            proto, = (f for f in facts if f["kind"] == "prototype")
            binding, = (f for f in facts if f["kind"] == "binding")
            self.assertEqual(len(proto["parameter_types"]), 2)
            func = binding["arguments"][1]
            self.assertEqual(func["converted_type"], "void *")
            self.assertEqual(func["canonical_type"] == proto["canonical_type"], matches)

    def test_positioned_failures(self):
        cases = [
            (SOURCE.split("  state.original")[0] + "}", "missing call"),
            (SOURCE.replace("TARGET", OLD), "another target"),
            (SOURCE.replace("invoke(state);", ""), "unresolved dependent"),
            (SOURCE.replace("bind(mts::", "// bind(mts::"), "missing binding"),
            (SOURCE.replace("bind(mts::sdk::TARGET::scheduler::kCompute,", "bind(0x2030,"),
             "unresolved or ambiguous"),
        ]
        for source, reason in cases:
            with self.subTest(reason=reason):
                errors = self.run_fixture(source, failure=True)["sdk_interface_errors"]
                self.assertTrue(any(reason in e["message"] and e["file"] and
                                    e["line"] > 0 and e["col"] > 0 for e in errors), errors)

    def test_slot_receiver_and_units(self):
        facts = self.run_fixture(SLOT_SOURCE, SLOT_HEADER)
        by_kind = {f["kind"]: f for f in facts}
        self.assertEqual(by_kind["slot"]["int_value"], 4)
        self.assertEqual(by_kind["byte_offset"]["int_value"], 0)
        call = by_kind["slot_call"]
        self.assertEqual(call["slot_name"], by_kind["slot"]["qualified_name"])
        self.assertEqual(call["receiver_name"], by_kind["byte_offset"]["qualified_name"])
        self.assertEqual(call["receiver_base"], "obj")
        self.assertEqual(call["pointer_bytes"], 8)
        for bad in [SLOT_SOURCE.replace("])(sub)", "])(obj)"),
                    SLOT_SOURCE.replace("kSlot.slot()", "kReceiver.bytes()")]:
            errors = self.run_fixture(bad, SLOT_HEADER, failure=True)["sdk_interface_errors"]
            self.assertTrue(any("unresolved slot" in e["message"] for e in errors))

    def test_byte_offset_without_rva_or_prototype(self):
        header = UNITS + """\
namespace mts::sdk::TARGET::scheduler {
inline constexpr ByteOffset kFlag{123};
}
"""
        source = """\
#include <mts_sdk/TARGET/scheduler.h>
char flag(char *block) { return block[mts::sdk::TARGET::scheduler::kFlag.bytes()]; }
"""
        facts = self.run_fixture(source, header)
        self.assertEqual([f["kind"] for f in facts], ["byte_offset", "byte_offset_use"])
        self.assertEqual(facts[0]["int_value"], 123)
        bad = source.replace("mts::sdk::TARGET::scheduler::kFlag.bytes()", "123")
        errors = self.run_fixture(bad, header, failure=True)["sdk_interface_errors"]
        self.assertIn("unconsumed", errors[0]["message"])

    def test_compile_error_is_not_an_empty_success(self):
        report = self.run_fixture(SOURCE.replace("state.original(1,", "state.missing(1,"),
                                  failure=True)
        tu, = report["compile_database"]["tu_results"]
        self.assertEqual(tu["status"], "failed")
        self.assertIn("opt_fixture.cpp:13:", str(tu["diagnostics"]))

    def test_optional_schema(self):
        self.assertEqual(self.run_fixture(legacy=True)["schema_version"], 1)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--clang-extractor", type=Path, required=True)
    InterfaceAst.extractor = parser.parse_args().clang_extractor.resolve(strict=True)
    unittest.main(argv=[__file__], verbosity=2)
