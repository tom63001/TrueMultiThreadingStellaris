"""Check reviewed SDK evidence against fresh single-TU Clang facts.

No binary is required on CI. The evidence review is manual. A digest only
pins what was reviewed, including the multiplicity of each use.
"""
from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
# Deleting a header together with its evidence must not silently drop a check.
REQUIRED = {
    "win64_v462_9281": {"scheduler", "s4_micro", "ai", "distmatrix", "micro", "daily", "s5_daily"},
    "win64_v314_b9c5": {"scheduler", "distmatrix"},
}
DECLARATIONS = {"prototype", "rva", "byte_offset", "slot"}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def unique(pairs):
    obj = dict(pairs)
    require(len(obj) == len(pairs), "duplicate JSON key")
    return obj


def digest(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def encode(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def source(target, module):
    prefix = "mt/src/v314/opt_v314_" if target == "win64_v314_b9c5" else "mt/src/opt_"
    return prefix + module + ".cpp"


def inventory(root):
    headers = root / "mt/sdk/include/mts_sdk"
    evidence = root / "mt/sdk/evidence"
    expected = {f"{target}/{m}" for target, modules in REQUIRED.items() for m in modules}
    for base, suffix in ((headers, ".h"), (evidence, ".md"), (evidence, ".json")):
        found = {p.relative_to(base).with_suffix("").as_posix()
                 for p in base.glob("*/*" + suffix) if p.is_file()
                 and p.parent.name.startswith(("win64_", "macos_"))}
        require(found == expected, f"{base} {suffix}: missing {sorted(expected-found)}, "
                                   f"unexpected {sorted(found-expected)}")
    # The extractor only sees the selected TU. A second production consumer
    # needs its own coverage before it can reuse an adopted declaration.
    check_consumers(root)


def check_consumers(root):
    include = re.compile(r'^\s*#\s*include\s*[<"]mts_sdk/((?:win64|macos)_\w+/\w+)\.h[>"]')
    expected = Counter((source(t, m), f"{t}/{m}") for t, modules in REQUIRED.items() for m in modules)
    found = Counter()
    for path in (root / "mt/src").rglob("*"):
        if path.suffix not in {".cpp", ".h", ".hpp", ".inc"}:
            continue
        for line in path.read_text(encoding="utf-8-sig").splitlines():
            match = include.match(line.replace("\\", "/"))
            if match:
                found[path.relative_to(root).as_posix(), match[1]] += 1
    require(found == expected, f"consumer drift: missing {expected-found}, unexpected {found-expected}")


def check_facts(report, target, module):
    tu = source(target, module)
    header = f"mt/sdk/include/mts_sdk/{target}/{module}.h"
    prefix = f"mts::sdk::{target}::{module}::"
    db = report["compile_database"]
    require(db["analyzed_ok_tus"] == db["selected_production_tus"] == 1
            and db["failed_tus"] == 0, "expected one complete production translation unit")
    require(report["sdk_interface_errors"] == [], "extractor reported interface errors")
    facts = report["sdk_interface_facts"]
    require(isinstance(facts, list) and facts, "empty interface facts")
    declarations = {}
    uses = Counter()
    for fact in facts:
        kind, name = fact["kind"], fact["qualified_name"]
        loc = f"{fact['file']}:{fact['line']}:{fact['col']}"
        require((fact["target_id"], fact["module"], fact["tu"]) == (target, module, tu)
                and name.startswith(prefix), f"{loc}: foreign target or declaration {name}")
        require(fact["file"] == (header if kind in DECLARATIONS else tu)
                and fact["line"] > 0 and fact["col"] > 0 and fact["canonical_type"],
                f"{loc}: inconsistent source or type")
        if kind in DECLARATIONS:
            require(name not in declarations, f"{loc}: repeated {name}")
            declarations[name] = fact
        else:
            uses[name] += 1
    require(set(declarations) == set(uses), "orphan declaration or reference")
    instances = {(f["qualified_name"], f["instance"]) for f in facts if f["kind"] == "instance"}
    for f in facts:
        name, kind = f["qualified_name"], f["kind"]
        d = declarations[name]
        require(d["canonical_type"] == f["canonical_type"], f"{name}: inconsistent type")
        if kind in {"instance", "binding", "use", "call"}:
            require((name, f["instance"]) in instances and d["kind"] == "prototype",
                    f"{name}: missing instance")
        elif kind.endswith("_use"):
            require(d["kind"] + "_use" == kind, f"{name}: wrong units")
        elif kind == "slot_call":
            require(d["kind"] == "prototype" and f["pointer_bytes"] == 8
                    and declarations[f["slot_name"]]["kind"] == "slot"
                    and declarations[f["receiver_name"]]["kind"] == "byte_offset",
                    f"{name}: invalid virtual call")
        else:
            require(kind in DECLARATIONS, f"{name}: unknown fact {kind}")
        if kind == "binding":
            addr = declarations[f["rva_name"]]
            require(addr["kind"] == "rva" and f["instance_index"] != f["rva_index"],
                    f"{name}: ambiguous binding")
            candidates = [s for s in report["hook_patch_sites"]
                          if s["target_id"] == target and s["file"] == tu
                          and s.get("call_line") == f["line"] and s["rva"] == addr["int_value"]
                          and s["status"] == "verified" and s["kind"] == "detour"]
            require(len(candidates) == 1, f"{tu}:{f['line']}: missing unique verified binding")
    for key in instances:
        for kind in ("call", "binding"):
            require(any(f["kind"] == kind and (f["qualified_name"], f["instance"]) == key
                        for f in facts), f"{key}: missing {kind}")
    # Sorting preserves duplicates and argument order. Never collapse by short name.
    return digest(encode(sorted(encode(f) for f in facts)))


def snapshot(root, target, module, report):
    identity = root / "mt/abi/win64" / target.removeprefix("win64_") / "target.json"
    manifest = json.loads(identity.read_text(encoding="utf-8"), object_pairs_hook=unique)
    require(manifest["target_id"] == target, "wrong identity manifest")
    note = (root / f"mt/sdk/evidence/{target}/{module}.md").read_text(encoding="utf-8")
    require(target in note.splitlines()[0] and re.search(r"\b[0-9a-f]{64}\b", note),
            "review must identify the target and the binary digest")
    header = root / f"mt/sdk/include/mts_sdk/{target}/{module}.h"
    return {"schema": 1, "target_id": target, "module": module, "status": "reviewed",
            "target_sha256": digest(encode(manifest)), "review_sha256": digest(note),
            "header_sha256": digest(header.read_text(encoding="utf-8")),
            "facts_sha256": check_facts(report, target, module)}


def compare(record, expected):
    if encode(record) != encode(expected):
        keys = set(record) | set(expected)
        diff = sorted(k for k in keys if k not in record or k not in expected
                      or encode(record[k]) != encode(expected[k]))
        raise ValueError("missing, unreviewed or stale fields: " + ", ".join(diff))


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--clang-extractor", type=Path, required=True)
    ap.add_argument("--compile-commands", type=Path, required=True)
    ap.add_argument("--out-dir", type=Path, required=True)
    ap.add_argument("--resource-dir", type=Path)
    args = ap.parse_args()
    inventory(ROOT)
    args.out_dir.mkdir(parents=True, exist_ok=True)
    for target, modules in REQUIRED.items():
        for mod in sorted(modules):
            label = f"{target}/{mod}"
            try:
                with tempfile.TemporaryDirectory(dir=args.out_dir) as tmp:
                    out = Path(tmp).resolve() / "facts.json"
                    cmd = [str(args.clang_extractor.resolve()), "--repo-root", str(ROOT),
                           "--compile-commands", str(args.compile_commands.resolve()),
                           "--source", source(target, mod), "--target-filter", target,
                           "--sdk-interface", mod, "--json-out", str(out)]
                    if args.resource_dir:
                        cmd.extend(["--resource-dir", str(args.resource_dir.resolve())])
                    subprocess.run(cmd, check=True, cwd=ROOT)
                    facts = json.loads(out.read_bytes(), object_pairs_hook=unique)
                    out.replace(args.out_dir / f"{target}_{mod}.json")
                record = json.loads((ROOT / f"mt/sdk/evidence/{label}.json").read_bytes(),
                                    object_pairs_hook=unique)
                compare(record, snapshot(ROOT, target, mod, facts))
                print(f"[PASS] {label}: {len(facts['sdk_interface_facts'])} facts")
            except (KeyError, TypeError, ValueError, OSError, subprocess.CalledProcessError) as e:
                raise ValueError(f"{label}: {e}") from e


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError) as error:
        sys.exit(f"[FAIL] {error}")
