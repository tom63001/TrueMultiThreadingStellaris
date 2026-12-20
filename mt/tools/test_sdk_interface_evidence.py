"""Mutations against the fresh Clang reports emitted by verify_sdk_interfaces.py."""
import argparse
import copy
import json
from pathlib import Path
import tempfile
import unittest

import verify_sdk_interfaces as audit


class EvidenceTests(unittest.TestCase):
    target = "win64_v462_9281"

    def setUp(self):
        self.module = "scheduler"
        self.record = json.loads((audit.ROOT / f"mt/sdk/evidence/{self.target}/scheduler.json").read_bytes())
        self.report = self.read(self.module)
        self.facts = self.report["sdk_interface_facts"]
        audit.compare(self.record, self.snapshot())

    def read(self, module):
        return json.loads((self.reports / f"{self.target}_{module}.json").read_bytes())

    def snapshot(self):
        return audit.snapshot(audit.ROOT, self.target, self.module, self.report)

    def reject(self, change):
        original = copy.deepcopy(self.report)
        change()
        with self.assertRaises(ValueError):
            audit.compare(self.record, self.snapshot())
        self.report = original
        self.facts = original["sdk_interface_facts"]
        audit.compare(self.record, self.snapshot())

    def one(self, kind):
        item, = [f for f in self.facts if f["kind"] == kind]
        return item

    def test_metadata(self):
        for field in self.record:
            bad = dict(self.record)
            del bad[field]
            with self.assertRaises(ValueError):
                audit.compare(bad, self.snapshot())
        for patch in ({"schema": True}, {"target_id": "win64_v314_b9c5"}, {"status": "candidate"},
                      {"review_sha256": "0"*64}, {"header_sha256": "0"*64}, {"target_sha256": "0"*64},
                      {"rva": 1}, {"prototype": "int()"}, {"tls": 0}, {"slot": 4}):
            with self.assertRaises(ValueError):
                audit.compare({**self.record, **patch}, self.snapshot())
        with self.assertRaises(ValueError):
            json.loads('{"module":"x","module":"x"}', object_pairs_hook=audit.unique)

    def test_multiplicity(self):
        self.facts.reverse()
        audit.compare(self.record, self.snapshot())
        self.reject(lambda: self.facts.remove(self.one("call")))
        self.reject(lambda: self.facts.append(self.one("call")))
        self.reject(lambda: self.facts.append(self.one("prototype")))
        def duplicate_use():
            first, second = [i for i, r in enumerate(self.facts) if r["kind"] == "use"]
            self.facts[first] = self.facts[second]
        self.reject(duplicate_use)

    def test_unreviewed_consumer(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for target, modules in audit.REQUIRED.items():
                for module in modules:
                    p = root / audit.source(target, module)
                    p.parent.mkdir(exist_ok=True, parents=True)
                    p.write_text(f"#include <mts_sdk/{target}/{module}.h>\n", encoding="utf-8")
            audit.check_consumers(root)
            extra = root / "mt/src/opt_extra.cpp"
            extra.write_bytes(p.read_bytes())
            with self.assertRaisesRegex(ValueError, "opt_extra.cpp"):
                audit.check_consumers(root)
            extra.write_text("", encoding="utf-8")
            audit.check_consumers(root)

    def test_coupled_drift(self):
        def change_type():
            for fact in self.facts:
                if fact["qualified_name"] == self.one("prototype")["qualified_name"]:
                    fact["canonical_type"] = "unsigned long long (*)(void)"
            self.one("prototype")["return_type"] = "unsigned long long"
        def change_value():
            rva = self.one("rva")
            for site in self.report["hook_patch_sites"]:
                if site["rva"] == rva["int_value"]:
                    site["rva"] += 4
            rva["int_value"] += 4
        self.reject(change_type)
        self.reject(change_value)
        self.reject(lambda: self.one("prototype").update(parameter_types=["int"]))
        self.reject(lambda: self.one("binding")["arguments"].reverse())
        self.reject(lambda: self.one("instance").update(target_id="win64_v314_b9c5"))
        self.reject(lambda: self.report["compile_database"].update(failed_tus=1))

    def test_same_slot_wrong_receiver(self):
        data = self.read("s4_micro")
        baseline = audit.check_facts(data, self.target, "s4_micro")
        a, b = [r for r in data["sdk_interface_facts"] if r["kind"] == "slot_call"]
        self.assertNotEqual(a["receiver_name"], b["receiver_name"])
        a["receiver_name"], b["receiver_name"] = b["receiver_name"], a["receiver_name"]
        self.assertNotEqual(audit.check_facts(data, self.target, "s4_micro"), baseline)

    def test_distmatrix_coordinate_slot_is_versioned(self):
        for target, slot in (("win64_v462_9281", 1), ("win64_v314_b9c5", 0)):
            with self.subTest(target=target):
                data = json.loads((self.reports / f"{target}_distmatrix.json").read_bytes())
                facts = data["sdk_interface_facts"]
                call, = (f for f in facts if f["kind"] == "slot_call")
                index, = (f for f in facts if f["kind"] == "slot")
                self.assertEqual(call["slot_name"], index["qualified_name"])
                self.assertEqual(index["int_value"], slot)
                record = json.loads((audit.ROOT / f"mt/sdk/evidence/{target}/distmatrix.json").read_bytes())
                audit.compare(record, audit.snapshot(audit.ROOT, target, "distmatrix", data))
                index["int_value"] = 1 - slot
                with self.assertRaises(ValueError):
                    audit.compare(record, audit.snapshot(audit.ROOT, target, "distmatrix", data))

    def test_offset_units(self):
        data = self.read("ai")
        first = next(f for f in data["sdk_interface_facts"] if f["kind"] == "byte_offset_use")
        first["kind"] = "slot_use"
        with self.assertRaisesRegex(ValueError, "wrong units"):
            audit.check_facts(data, self.target, "ai")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out-dir", type=Path, required=True)
    EvidenceTests.reports = parser.parse_args().out_dir
    unittest.main(argv=[__file__], verbosity=2)
