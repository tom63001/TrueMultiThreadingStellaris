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

    def _check_distmatrix_interface(self, target, facts, spec):
        prefix = f"mts::sdk::{target}::distmatrix::"
        proto_name = prefix + spec["proto"]
        slot_name = prefix + spec["slot_name"]
        recv_name = prefix + spec["receiver_name"]

        proto, = (f for f in facts if f["kind"] == "prototype" and f["qualified_name"] == proto_name)
        slot, = (f for f in facts if f["kind"] == "slot" and f["qualified_name"] == slot_name)
        recv, = (f for f in facts if f["kind"] == "byte_offset" and f["qualified_name"] == recv_name)
        call, = (f for f in facts if f["kind"] == "slot_call" and f["qualified_name"] == proto_name)

        self.assertEqual(proto["canonical_type"], spec["canonical_type"])
        self.assertEqual(proto["return_type"], spec["return_type"])
        self.assertEqual(proto["parameter_types"], spec["parameter_types"])
        self.assertEqual(proto["calling_convention"], spec["calling_convention"])
        self.assertFalse(proto["variadic"])

        self.assertEqual(slot["int_value"], spec["slot_value"])
        self.assertEqual(recv["int_value"], spec["receiver_bytes"])

        self.assertEqual(call["slot_name"], slot_name)
        self.assertEqual(call["receiver_name"], recv_name)
        self.assertEqual(call["receiver_base"], spec["receiver_base"])
        self.assertEqual(call["pointer_bytes"], 8)
        self.assertEqual(call["canonical_type"], spec["canonical_type"])

        args = call["arguments"]
        self.assertEqual(len(args), 1)
        self.assertEqual(args[0]["index"], 0)
        self.assertEqual(args[0]["expression"], spec["arg_expr"])
        self.assertEqual(args[0]["canonical_type"], spec["arg_canonical_type"])
        self.assertEqual(args[0]["converted_type"], spec["arg_converted_type"])
        return proto, slot, recv, call

    def _distmatrix_specs(self, target):
        coord_slot = 1 if target == "win64_v462_9281" else 0
        coord = {
            "proto": "GetCoordinateFn",
            "slot_name": "kCoordinateSlot",
            "slot_value": coord_slot,
            "receiver_name": "kCoordinateReceiver",
            "receiver_bytes": 40,
            "receiver_base": "star",
            "canonical_type": "const unsigned char *(*)(const void *)",
            "return_type": "const unsigned char *",
            "parameter_types": ["const void *"],
            "calling_convention": "cdecl",
            "arg_expr": "sub",
            "arg_canonical_type": "const void *",
            "arg_converted_type": "const void *",
        }
        validity = {
            "proto": "IsValidFn" if target == "win64_v462_9281" else "GalacticObjectIsValidFn",
            "slot_name": "kValiditySlot",
            "slot_value": 1,
            "receiver_name": "kValidityReceiver",
            "receiver_bytes": 0,
            "receiver_base": "static_cast<const uint8_t*>(obj)",
            "canonical_type": "_Bool (*)(const void *)",
            "return_type": "_Bool",
            "parameter_types": ["const void *"],
            "calling_convention": "cdecl",
            "arg_expr": "sub",
            "arg_canonical_type": "const unsigned char *" if target == "win64_v462_9281" else "const void *",
            "arg_converted_type": "const void *",
        }
        return coord, validity

    def test_distmatrix_coordinate_slot_is_versioned(self):
        for target in ("win64_v462_9281", "win64_v314_b9c5"):
            with self.subTest(target=target):
                data = json.loads((self.reports / f"{target}_distmatrix.json").read_bytes())
                facts = data["sdk_interface_facts"]
                prefix = f"mts::sdk::{target}::distmatrix::"
                coord_spec, validity_spec = self._distmatrix_specs(target)
                record = json.loads((audit.ROOT / f"mt/sdk/evidence/{target}/distmatrix.json").read_bytes())
                baseline = audit.check_facts(data, target, "distmatrix")
                audit.compare(record, audit.snapshot(audit.ROOT, target, "distmatrix", data))

                call_names = [f["qualified_name"] for f in facts if f["kind"] == "slot_call"]
                coord_name = prefix + coord_spec["proto"]
                validity_name = prefix + validity_spec["proto"]
                has_validity = validity_name in call_names
                expected_calls = {coord_name, validity_name} if has_validity else {coord_name}
                self.assertEqual(len(call_names), len(expected_calls))
                self.assertEqual(set(call_names), expected_calls)

                # Always enforce exact coordinate interface contract (migrated or unmigrated).
                self._check_distmatrix_interface(target, facts, coord_spec)

                # Coordinate slot-swap negative (1 <-> 0) must fail on both unmigrated and migrated targets.
                bad_coord_slot = copy.deepcopy(data)
                coord_slot_fact, = (
                    f for f in bad_coord_slot["sdk_interface_facts"]
                    if f["kind"] == "slot" and f["qualified_name"] == prefix + "kCoordinateSlot"
                )
                coord_slot_fact["int_value"] = 1 - coord_spec["slot_value"]
                self.assertNotEqual(audit.check_facts(bad_coord_slot, target, "distmatrix"), baseline)
                with self.assertRaises(ValueError):
                    audit.compare(record, audit.snapshot(audit.ROOT, target, "distmatrix", bad_coord_slot))

                if has_validity:
                    self.assertEqual(len(facts), 18)
                    self._check_distmatrix_interface(target, facts, validity_spec)

                    # Negative: drop one virtual call (validity).
                    dropped = copy.deepcopy(data)
                    dropped_call, = (
                        f for f in dropped["sdk_interface_facts"]
                        if f["kind"] == "slot_call" and f["qualified_name"] == validity_name
                    )
                    dropped["sdk_interface_facts"].remove(dropped_call)
                    with self.assertRaisesRegex(ValueError, "orphan declaration"):
                        audit.check_facts(dropped, target, "distmatrix")
                    with self.assertRaisesRegex(ValueError, "orphan declaration"):
                        audit.compare(record, audit.snapshot(audit.ROOT, target, "distmatrix", dropped))

                    if target == "win64_v462_9281":
                        # 9281 same-slot wrong-receiver negative: both use slot 1; swap receivers.
                        swapped = copy.deepcopy(data)
                        s_facts = swapped["sdk_interface_facts"]
                        c_call, = (f for f in s_facts if f["kind"] == "slot_call" and f["qualified_name"] == coord_name)
                        v_call, = (f for f in s_facts if f["kind"] == "slot_call" and f["qualified_name"] == validity_name)
                        c_slot, = (f for f in s_facts if f["kind"] == "slot" and f["qualified_name"] == c_call["slot_name"])
                        v_slot, = (f for f in s_facts if f["kind"] == "slot" and f["qualified_name"] == v_call["slot_name"])
                        self.assertEqual(c_slot["int_value"], 1)
                        self.assertEqual(v_slot["int_value"], 1)
                        self.assertNotEqual(c_call["receiver_name"], v_call["receiver_name"])
                        c_call["receiver_name"], v_call["receiver_name"] = v_call["receiver_name"], c_call["receiver_name"]
                        self.assertNotEqual(audit.check_facts(swapped, target, "distmatrix"), baseline)
                        with self.assertRaises(ValueError):
                            audit.compare(record, audit.snapshot(audit.ROOT, target, "distmatrix", swapped))
                    else:
                        # b9c5 primary/secondary table swap negative: swap (+0x00, slot 1) and (+0x28, slot 0).
                        swapped = copy.deepcopy(data)
                        s_facts = swapped["sdk_interface_facts"]
                        c_call, = (f for f in s_facts if f["kind"] == "slot_call" and f["qualified_name"] == coord_name)
                        v_call, = (f for f in s_facts if f["kind"] == "slot_call" and f["qualified_name"] == validity_name)
                        c_call["receiver_name"], v_call["receiver_name"] = v_call["receiver_name"], c_call["receiver_name"]
                        c_call["slot_name"], v_call["slot_name"] = v_call["slot_name"], c_call["slot_name"]
                        self.assertNotEqual(audit.check_facts(swapped, target, "distmatrix"), baseline)
                        with self.assertRaises(ValueError):
                            audit.compare(record, audit.snapshot(audit.ROOT, target, "distmatrix", swapped))
                else:
                    self.assertEqual(len(facts), 11)
                    decl_names = {f["qualified_name"] for f in facts if f["kind"] in audit.DECLARATIONS}
                    self.assertNotIn(validity_name, decl_names)
                    self.assertNotIn(prefix + "kValidityReceiver", decl_names)
                    self.assertNotIn(prefix + "kValiditySlot", decl_names)

    def test_offset_units(self):
        data = self.read("ai")
        first = next(f for f in data["sdk_interface_facts"] if f["kind"] == "byte_offset_use")
        first["kind"] = "slot_use"
        with self.assertRaisesRegex(ValueError, "wrong units"):
            audit.check_facts(data, self.target, "ai")

    def _check_validity_interface(self, module, facts, spec):
        prefix = f"mts::sdk::{self.target}::{module}::"
        proto_name = prefix + spec["proto"]
        slot_name = prefix + spec["slot_name"]
        recv_name = prefix + spec["receiver_name"]

        proto, = (f for f in facts if f["kind"] == "prototype" and f["qualified_name"] == proto_name)
        slot, = (f for f in facts if f["kind"] == "slot" and f["qualified_name"] == slot_name)
        recv, = (f for f in facts if f["kind"] == "byte_offset" and f["qualified_name"] == recv_name)
        slot_use, = (f for f in facts if f["kind"] == "slot_use" and f["qualified_name"] == slot_name)
        recv_use, = (f for f in facts if f["kind"] == "byte_offset_use" and f["qualified_name"] == recv_name)
        call, = (f for f in facts if f["kind"] == "slot_call" and f["qualified_name"] == proto_name)

        self.assertEqual(proto["canonical_type"], "unsigned char (*)(void *)")
        self.assertEqual(proto["return_type"], "unsigned char")
        self.assertEqual(proto["parameter_types"], ["void *"])
        self.assertEqual(proto["calling_convention"], "cdecl")
        self.assertFalse(proto["variadic"])

        self.assertEqual(slot["int_value"], spec["slot_value"])
        self.assertEqual(recv["int_value"], spec["receiver_bytes"])
        self.assertEqual(slot_use["canonical_type"], "const class mts::sdk::VtableSlot")
        self.assertEqual(recv_use["canonical_type"], "const class mts::sdk::ByteOffset")

        self.assertEqual(call["slot_name"], slot_name)
        self.assertEqual(call["receiver_name"], recv_name)
        self.assertEqual(call["receiver_base"], spec["receiver_base"])
        self.assertEqual(call["pointer_bytes"], 8)
        self.assertEqual(call["canonical_type"], "unsigned char (*)(void *)")

        args = call["arguments"]
        self.assertEqual(len(args), 1)
        self.assertEqual(args[0]["index"], 0)
        self.assertEqual(args[0]["expression"], spec["arg_expr"])
        self.assertEqual(args[0]["canonical_type"], spec["arg_canonical_type"])
        self.assertEqual(args[0]["converted_type"], "void *")
        return proto, slot, recv, call

    def _swap_call_field(self, data, module, record, baseline, proto_a, proto_b, field):
        prefix = f"mts::sdk::{self.target}::{module}::"
        mutated = copy.deepcopy(data)
        facts = mutated["sdk_interface_facts"]
        call_a, = (f for f in facts if f["kind"] == "slot_call" and f["qualified_name"] == prefix + proto_a)
        call_b, = (f for f in facts if f["kind"] == "slot_call" and f["qualified_name"] == prefix + proto_b)
        self.assertNotEqual(call_a[field], call_b[field])
        call_a[field], call_b[field] = call_b[field], call_a[field]
        self.assertNotEqual(audit.check_facts(mutated, self.target, module), baseline)
        with self.assertRaises(ValueError):
            audit.compare(record, audit.snapshot(audit.ROOT, self.target, module, mutated))

    def test_batch2_micro_interfaces(self):
        data = self.read("micro")
        facts = data["sdk_interface_facts"]
        record = json.loads((audit.ROOT / f"mt/sdk/evidence/{self.target}/micro.json").read_bytes())
        baseline = audit.check_facts(data, self.target, "micro")
        audit.compare(record, audit.snapshot(audit.ROOT, self.target, "micro", data))
        self.assertEqual(len(facts), 18)

        specs = [
            {"proto": "FleetValidFn", "slot_name": "kFleetValidSlot", "slot_value": 4,
             "receiver_name": "kFleetValidReceiver", "receiver_bytes": 24,
             "receiver_base": "fleet", "arg_expr": "sub", "arg_canonical_type": "void *"},
            {"proto": "ShipValidFn", "slot_name": "kShipValidSlot", "slot_value": 4,
             "receiver_name": "kShipValidReceiver", "receiver_bytes": 0,
             "receiver_base": "ship", "arg_expr": "sub", "arg_canonical_type": "void *"},
            {"proto": "GalObjValidFn", "slot_name": "kGalObjValidSlot", "slot_value": 1,
             "receiver_name": "kGalObjValidReceiver", "receiver_bytes": 0,
             "receiver_base": "gal", "arg_expr": "sub", "arg_canonical_type": "void *"},
        ]
        call_names = [f["qualified_name"] for f in facts if f["kind"] == "slot_call"]
        self.assertEqual(set(call_names), {f"mts::sdk::{self.target}::micro::{s['proto']}" for s in specs})
        self.assertEqual(len(call_names), 3)
        for spec in specs:
            self._check_validity_interface("micro", facts, spec)

        # Same-slot wrong-receiver: FleetValidFn (+0x18, slot 4) <-> ShipValidFn (+0x00, slot 4).
        self._swap_call_field(data, "micro", record, baseline, "FleetValidFn", "ShipValidFn", "receiver_name")
        # Same-offset wrong-slot: ShipValidFn (+0x00, slot 4) <-> GalObjValidFn (+0x00, slot 1).
        self._swap_call_field(data, "micro", record, baseline, "ShipValidFn", "GalObjValidFn", "slot_name")

    def test_batch2_daily_interfaces(self):
        data = self.read("daily")
        facts = data["sdk_interface_facts"]
        record = json.loads((audit.ROOT / f"mt/sdk/evidence/{self.target}/daily.json").read_bytes())
        baseline = audit.check_facts(data, self.target, "daily")
        audit.compare(record, audit.snapshot(audit.ROOT, self.target, "daily", data))
        self.assertEqual(len(facts), 12)

        specs = [
            {"proto": "GalObjValidFn", "slot_name": "kGalObjValidSlot", "slot_value": 1,
             "receiver_name": "kGalObjValidReceiver", "receiver_bytes": 0,
             "receiver_base": "static_cast<uint8_t*>(sys)", "arg_expr": "sub", "arg_canonical_type": "void *"},
            {"proto": "FleetValidFn", "slot_name": "kFleetValidSlot", "slot_value": 4,
             "receiver_name": "kFleetValidReceiver", "receiver_bytes": 24,
             "receiver_base": "static_cast<uint8_t*>(fleet)", "arg_expr": "iface", "arg_canonical_type": "void *"},
        ]
        call_names = [f["qualified_name"] for f in facts if f["kind"] == "slot_call"]
        self.assertEqual(set(call_names), {f"mts::sdk::{self.target}::daily::{s['proto']}" for s in specs})
        self.assertEqual(len(call_names), 2)
        for spec in specs:
            self._check_validity_interface("daily", facts, spec)

        # Receiver swap and slot swap negatives.
        self._swap_call_field(data, "daily", record, baseline, "GalObjValidFn", "FleetValidFn", "receiver_name")
        self._swap_call_field(data, "daily", record, baseline, "GalObjValidFn", "FleetValidFn", "slot_name")

        # Drop-one-call negative must trigger orphan declaration.
        dropped = copy.deepcopy(data)
        target_name = f"mts::sdk::{self.target}::daily::FleetValidFn"
        dropped_call, = (
            f for f in dropped["sdk_interface_facts"]
            if f["kind"] == "slot_call" and f["qualified_name"] == target_name
        )
        dropped["sdk_interface_facts"].remove(dropped_call)
        with self.assertRaisesRegex(ValueError, "orphan declaration"):
            audit.check_facts(dropped, self.target, "daily")
        with self.assertRaisesRegex(ValueError, "orphan declaration"):
            audit.compare(record, audit.snapshot(audit.ROOT, self.target, "daily", dropped))

    def test_batch2_s5_daily_interfaces(self):
        data = self.read("s5_daily")
        facts = data["sdk_interface_facts"]
        record = json.loads((audit.ROOT / f"mt/sdk/evidence/{self.target}/s5_daily.json").read_bytes())
        baseline = audit.check_facts(data, self.target, "s5_daily")
        audit.compare(record, audit.snapshot(audit.ROOT, self.target, "s5_daily", data))
        self.assertEqual(len(facts), 18)

        specs = [
            {"proto": "GalObjValidFn", "slot_name": "kGalObjValidSlot", "slot_value": 1,
             "receiver_name": "kGalObjValidReceiver", "receiver_bytes": 0,
             "receiver_base": "static_cast<uint8_t*>(sys)", "arg_expr": "iface",
             "arg_canonical_type": "unsigned char *"},
            {"proto": "FleetValidFn", "slot_name": "kFleetValidSlot", "slot_value": 4,
             "receiver_name": "kFleetValidReceiver", "receiver_bytes": 24,
             "receiver_base": "static_cast<uint8_t*>(fleet)", "arg_expr": "iface",
             "arg_canonical_type": "unsigned char *"},
            {"proto": "CountryValidFn", "slot_name": "kCountryValidSlot", "slot_value": 1,
             "receiver_name": "kCountryValidReceiver", "receiver_bytes": 24,
             "receiver_base": "static_cast<uint8_t*>(country)", "arg_expr": "iface",
             "arg_canonical_type": "unsigned char *"},
        ]
        call_names = [f["qualified_name"] for f in facts if f["kind"] == "slot_call"]
        self.assertEqual(set(call_names), {f"mts::sdk::{self.target}::s5_daily::{s['proto']}" for s in specs})
        self.assertEqual(len(call_names), 3)
        for spec in specs:
            self._check_validity_interface("s5_daily", facts, spec)

        # Same-offset wrong-slot: FleetValidFn (+0x18, slot 4) <-> CountryValidFn (+0x18, slot 1).
        self._swap_call_field(data, "s5_daily", record, baseline, "FleetValidFn", "CountryValidFn", "slot_name")
        # Same-slot wrong-receiver: GalObjValidFn (+0x00, slot 1) <-> CountryValidFn (+0x18, slot 1).
        self._swap_call_field(data, "s5_daily", record, baseline, "GalObjValidFn", "CountryValidFn", "receiver_name")

    def test_inventory_rejects_removed_domain_with_receipt(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for target, modules in audit.REQUIRED.items():
                for module in modules:
                    for rel in (
                        f"mt/sdk/include/mts_sdk/{target}/{module}.h",
                        f"mt/sdk/evidence/{target}/{module}.md",
                        f"mt/sdk/evidence/{target}/{module}.json",
                    ):
                        p = root / rel
                        p.parent.mkdir(exist_ok=True, parents=True)
                        p.write_text("", encoding="utf-8")
                    src = root / audit.source(target, module)
                    src.parent.mkdir(exist_ok=True, parents=True)
                    src.write_text(f"#include <mts_sdk/{target}/{module}.h>\n", encoding="utf-8")
            audit.inventory(root)

            for module in ("micro", "daily", "s5_daily"):
                removed = []
                for rel in (
                    f"mt/sdk/include/mts_sdk/{self.target}/{module}.h",
                    f"mt/sdk/evidence/{self.target}/{module}.md",
                    f"mt/sdk/evidence/{self.target}/{module}.json",
                ):
                    p = root / rel
                    p.unlink()
                    removed.append(p)
                with self.assertRaisesRegex(ValueError, f"{self.target}/{module}"):
                    audit.inventory(root)
                for p in removed:
                    p.write_text("", encoding="utf-8")
            audit.inventory(root)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out-dir", type=Path, required=True)
    EvidenceTests.reports = parser.parse_args().out_dir
    unittest.main(argv=[__file__], verbosity=2)
