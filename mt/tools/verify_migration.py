#!/usr/bin/env python3
"""Run a fixed Win64 SDK migration batch. Both modes are offline checks.

Use a trusted copy of this script and batch outside the candidate worktree.
An in-tree batch requires an independently supplied SHA-256. Like the build
itself, this runs candidate C++ code and is not a sandbox.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time


ROOT = Path(__file__).resolve().parents[2]
BATCHES = ROOT / "mt/tools/migration_batches"
SOURCES = {"win64_v462_9281": "mt/src", "win64_v314_b9c5": "mt/src/v314"}
# Exceptions to opt_X -> test_X in .github/Scripts/build_isolated_test.ps1.
SUITE_OVERRIDES = {
    "opt_s9_combat": "test_s9_umbrella",
    "opt_v314_allocator": "test_v314_alloc_math",
    "opt_v314_fastmath": "test_v314_alloc_math",
    "opt_v314_distmatrix": "test_v314_graph_ai",
    "opt_v314_ai": "test_v314_graph_ai",
    "opt_v314_daily": "test_v314_daily_micro",
    "opt_v314_micro": "test_v314_daily_micro",
}
STATIC = {
    "validate_abi": "[PASS] Validated ",
    "generate_sdk": "[PASS] Generated SDK headers match ",
    "audit_raw_offsets": "[PASS] Raw offset census check passed ",
}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def unique_keys(items):
    obj = dict(items)
    require(len(obj) == len(items), "duplicate JSON key")
    return obj


def load_batch(args, report):
    name = args.batch
    path = BATCHES / f"{name}.json" if re.fullmatch(r"[\w-]+", name) else Path(name)
    path = Path(os.path.abspath(path))
    raw = path.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    report.update(batch_path=str(path), batch_sha256=digest)
    if args.batch_sha256:
        require(digest == args.batch_sha256.lower(), "batch SHA-256 does not match trusted digest")
    # The digest must come from the maintainer, outside the candidate diff.
    if path.is_relative_to(args.repo_root) or path.resolve().is_relative_to(args.repo_root):
        require(args.batch_sha256, "in-tree batch needs --batch-sha256 from the maintainer")
        require(path.resolve() == path and path.parent == args.repo_root / "mt/tools/migration_batches"
                and path.suffix == ".json", "unexpected in-tree batch path")
    batch = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_keys)
    fields = {"baseline", "target", "modules", "allowed_paths", "tests", "required_reads"}
    require(isinstance(batch, dict) and set(batch) == fields, f"expected batch keys {sorted(fields)}")
    require(isinstance(batch["baseline"], str) and re.fullmatch(r"[0-9a-f]{40}(?:[0-9a-f]{24})?", batch["baseline"]),
            "baseline must be a full Git commit ID")
    target = batch["target"]
    require(isinstance(target, str) and target in SOURCES, "unsupported Win64 target")
    for field, pattern in (("modules", r"opt_[a-z0-9_]+"), ("tests", r"test_[a-z0-9_]+"),
                           ("allowed_paths", r"[a-zA-Z0-9_./-]+")):
        values = batch[field]
        require(isinstance(values, list) and values
                and all(isinstance(v, str) and re.fullmatch(pattern, v) for v in values)
                and len(values) == len(set(values)), f"invalid, empty or duplicate {field}")
    reads = batch["required_reads"]
    require(isinstance(reads, list) and all(
        isinstance(row, list) and len(row) == 4 and
        all(isinstance(s, str) and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", s) for s in row)
        for row in reads), "required_reads must list [module, function, layout, member] rows")
    require({row[0] for row in reads} == set(batch["modules"]) and
            len(set(map(tuple, reads))) == len(reads),
            "required_reads must cover exactly the declared modules without duplicate rows")
    for module in batch["modules"]:
        suite = SUITE_OVERRIDES.get(module, "test_" + module.removeprefix("opt_"))
        require(suite in batch["tests"], f"missing isolated test for {module}: {suite}")
    sources = {f"{SOURCES[target]}/{module}" for module in batch["modules"]}
    allowed = {f"{src}.{ext}" for src in sources for ext in ("cpp", "h")}
    allowed.update(f"mt/test/{test}.cpp" for test in batch["tests"])
    allowed.update({"mt/sdk/generated/.mts_generated_manifest.json",
                    f"mt/sdk/generated/{target}/layouts.g.h"})
    layouts = f"mt/abi/win64/{target.removeprefix('win64_')}/layouts"
    for rel in batch["allowed_paths"]:
        require(rel in allowed or re.fullmatch(r"mt/sdk/include/mts_sdk/\w+\.h", rel)
                or re.fullmatch(rf"{layouts}/\w+\.json", rel), f"protected or invalid path: {rel}")
    report.update(batch)
    return path


def git(root, *args):
    p = subprocess.run(["git", "--no-replace-objects", *args], cwd=root, capture_output=True, timeout=60)
    require(p.returncode == 0, f"git {' '.join(args)} failed ({p.returncode}) "
            + p.stderr.decode("utf-8", "replace").strip())
    return p.stdout


def snapshot(root, batch, path, state):
    """Inspect each layer independently so a later edit cannot mask a scope violation."""
    top = git(root, "rev-parse", "--show-toplevel").decode().rstrip("\r\n")
    require(Path(top).resolve() == root, "--repo-root must be the Git root")
    base = batch["baseline"]
    head = git(root, "rev-parse", "HEAD").decode().strip()
    state["head"] = head
    require(git(root, "rev-parse", "--verify", base + "^{commit}").decode().strip() == base,
            "baseline is not a commit in this repository")
    git(root, "merge-base", "--is-ancestor", base, head)
    index = git(root, "ls-files", "-v", "-z", "--stage")
    require(all(line.startswith(b"H ") for line in index.split(b"\0") if line),
            "unmerged, skip-worktree or assume-unchanged index entries")
    state["index_sha256"] = hashlib.sha256(index).hexdigest()

    def names(*args):
        return sorted(set(git(root, *args, "--").decode().split("\0")) - {""})

    diff = ("diff", "-z", "--name-only", "--no-renames", "--no-ext-diff", "--ignore-submodules=none")
    changes = state["changes"] = {
        "committed": names(*diff, base, head),
        "staged": names(*diff, "--cached", head),
        "unstaged": names(*diff),
        "untracked": names("ls-files", "-z", "--others", "--exclude-standard"),
    }
    touched = set().union(*changes.values())
    effective = set(names(*diff, base)) | set(changes["untracked"])
    if path.is_relative_to(root):
        manifest = path.relative_to(root).as_posix()
        for layer, ref in (("committed", head), ("staged", "")):
            if manifest in changes[layer]:
                content = git(root, "show", f"{ref}:{manifest}")
                require(hashlib.sha256(content).hexdigest() == batch["batch_sha256"],
                        f"{layer} batch differs from trusted digest")
        touched.discard(manifest)
        effective.discard(manifest)
    state["changed_paths"] = sorted(effective)
    unexpected = sorted((touched | effective) - set(batch["allowed_paths"]))
    require(not unexpected, f"outside batch scope: {unexpected}")
    require(effective, "empty candidate diff")
    hashes = state["file_sha256"] = {}
    for rel in sorted(touched | effective):
        p = root / rel
        require(p.is_file() and p.resolve() == p, f"missing, deleted or redirected file: {rel}")
        hashes[rel] = hashlib.sha256(p.read_bytes()).hexdigest()
    for module in batch["modules"]:
        rel = f"{SOURCES[batch['target']]}/{module}.cpp"
        require(rel in effective and (root / rel).read_bytes().replace(b"\r\n", b"\n")
                != git(root, "show", f"{base}:{rel}").replace(b"\r\n", b"\n"),
                f"no effective source change for {module}")
    require(hashlib.sha256(path.read_bytes()).hexdigest() == batch["batch_sha256"], "batch changed during run")


def commands(args, batch, out):
    root = args.repo_root
    if args.integration:
        require(args.compile_commands and args.clang_extractor,
                "--integration requires --compile-commands and --clang-extractor")
        for p in (args.compile_commands, args.clang_extractor):
            require(p.is_file(), f"missing integration input: {p}")
        if args.resource_dir:
            require(args.resource_dir.is_dir(), f"missing resource directory: {args.resource_dir}")
    else:
        require(not (args.compile_commands or args.clang_extractor or args.resource_dir),
                "reconciliation options require --integration")
    for name in STATIC:
        yield name, [sys.executable, "-B", f"mt/tools/{name}.py"] + ([] if name == "validate_abi" else ["--check"])
    for test in batch["tests"]:
        require((root / f"mt/test/{test}.cpp").is_file(), f"missing test source: {test}")
        yield test, ["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                     "-File", ".github/Scripts/build_isolated_test.ps1", "-Test", test]
    if args.integration:
        cmd = [sys.executable, "-B", "mt/tools/reconcile_verifiers.py", "--platform", "win64",
               "--enforce-mandatory", "--compile-commands", str(args.compile_commands.resolve()),
               "--clang-extractor", str(args.clang_extractor.resolve()), "--out-dir", str(out / "reconcile")]
        if args.resource_dir:
            cmd += ["--resource-dir", str(args.resource_dir.resolve())]
        yield "reconcile_verifiers", cmd


def reconciliation(path, batch):
    data = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique_keys)
    require(data["platform"] == "win64" and data["enforce_mandatory"] is True
            and data["overall_status"] == "passed"
            and type(data["blocking_issue_count"]) is int and data["blocking_issue_count"] == 0
            and set(data["active_targets"]) == set(SOURCES), "incomplete or failed mandatory reconciliation")
    abi = data["abi_and_sdk_offset_reconciliation"]
    require(abi["abi_validation_status"] == "passed", "ABI reconciliation failed")
    for module in batch["modules"]:
        prefix = f"{batch['target']}:{module}:"
        require(any(s.startswith(prefix) and len(s) > len(prefix) for s in abi["verified_layout_consumers"]),
                f"no verified layout usage for {prefix}")
    counts = []
    for target in SOURCES:
        sites = data["hook_patch_reconciliation"]["per_target"][target]
        n = sites["matched_count"]
        require(all(type(sites[key]) is int for key in ("matched_count", "legacy_total", "clang_total", "floor"))
                and n == sites["legacy_total"] == sites["clang_total"] and n >= sites["floor"] > 0,
                f"incomplete site coverage for {target}")
        counts.append(f"{target}={n}/{n}")
    # Existing SDK users already appear in verified_layout_consumers before
    # migration. Match the new access sites against the frozen task as well.
    ast = json.loads(path.with_name("clang_ast_report.json").read_text(encoding="utf-8"),
                     object_pairs_hook=unique_keys)
    target = batch["target"]
    actual = {
        (u["module"], u["function"], u["layout_cpp_name"], u["member_name"])
        for u in ast["sdk_layout_usages"]
        if u.get("via") == "sdk_view_call" and u.get("layout_target_id") == target
        and u.get("target_id") == target and u.get("file") == f"{SOURCES[target]}/{u['module']}.cpp"
    }
    expected = set(map(tuple, batch["required_reads"]))
    missing = sorted(expected - actual)
    require(not missing, "missing SDK view reads: " + ", ".join(".".join(row) for row in missing))
    return "blocking=0 " + " ".join(counts) + f" required_reads={len(expected)}/{len(expected)}"


def read_log(log):
    raw = log.read_bytes()
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):  # Windows PowerShell redirect
        return raw.decode("utf-16", errors="replace")
    try:
        return raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        return raw.decode("mbcs" if os.name == "nt" else "utf-8", errors="replace")


def evidence(step, log, batch):
    name = step["name"]
    text = read_log(log)
    skips = [s.strip() for s in text.splitlines() if "[SKIP]" in s]
    if skips:
        step["skipped"] = skips
        require(name.startswith("test_") and all(re.search(r"Stellaris.*(not present|TimeDateStamp)", s, re.I)
                                                 for s in skips), "required check skipped")
    require("[FAIL]" not in text, "failure diagnostic despite zero exit")
    if name in STATIC:
        summary = next((s for s in text.splitlines() if s.startswith(STATIC[name])), "")
        require(summary, f"missing {name} success diagnostic")
        return summary
    if name == "reconcile_verifiers":
        return reconciliation(log.parent / "reconcile/reconciliation_diff.json", batch)
    require(f"=== [OK] {name} PASSED (exit=0) ===" in text, "missing isolated run completion")
    counts = re.findall(r"(\d+)(?:/\d+ checks)? pass(?:ed)?, (\d+) fail(?:ed)?\b", text, re.I)
    counts += re.findall(r"Passed: (\d+) \| Failed: (\d+)", text, re.I)
    require(len(counts) == 1 and int(counts[0][0]) > 0 and int(counts[0][1]) == 0,
            "missing, empty or failed test summary")
    return f"{counts[0][0]} passed, 0 failed"


def run_command(argv, root, log, timeout):
    with log.open("wb") as stream, subprocess.Popen(
            argv, cwd=root, stdin=subprocess.DEVNULL, stdout=stream, stderr=subprocess.STDOUT) as proc:
        try:
            return proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            try:
                if os.name == "nt":
                    subprocess.run(["taskkill.exe", "/F", "/T", "/PID", str(proc.pid)],
                                   stdout=stream, stderr=subprocess.STDOUT, timeout=15)
            finally:
                proc.kill()
            raise


def concise(text, limit=300):
    text = re.sub(r"\x1b\[[0-?]*[ -/]*[@-~]", "", text)
    clean = "".join(c if c.isprintable() else " " for c in text).strip()
    return clean if len(clean) <= limit else clean[:limit - 3] + "..."


def failure_line(log):
    if not log.is_file():
        return ""
    for number, line in enumerate(read_log(log).splitlines(), 1):
        if re.search(r"\[(FAIL|BLOCKING)\]|\berror\b|(?:Exception|Error):|\b(?:C[12]|LNK1)\d{3}\b", line, re.I):
            return f"{log.name}:{number} {concise(line)}"
    return ""


def verify(args, out):
    started = time.monotonic()
    report = {"schema_version": 1, "mode": "integration" if args.integration else "quick",
              "status": "failed", "live_game": "not_run", "repo_root": str(args.repo_root),
              "timeout_seconds": args.timeout, "candidate": {}, "steps": []}
    stage = "preflight"
    try:
        require(args.timeout > 0, "--timeout must be positive")
        path = load_batch(args, report)
        stage = "scope"
        snapshot(args.repo_root, report, path, report["candidate"])
        stage = "inputs"
        report["steps"] = [{"name": name, "argv": cmd, "log": name + ".log", "status": "not_run"}
                           for name, cmd in commands(args, report, out)]
        for step in report["steps"]:
            stage = step["name"]
            log = out / step["log"]
            step["status"] = "failed"
            start = time.monotonic()
            try:
                step["exit_code"] = run_command(step["argv"], args.repo_root, log, args.timeout)
                require(step["exit_code"] == 0, f"exit {step['exit_code']}")
                step["summary"] = evidence(step, log, report)
                step["status"] = "passed"
            finally:
                step["seconds"] = round(time.monotonic() - start, 3)
                if step["status"] == "failed":
                    step["diagnostic"] = failure_line(log)
        stage = "recheck"
        final = {}
        snapshot(args.repo_root, report, path, final)
        require(final == report["candidate"], "candidate changed during run")
        report["status"] = "passed"
    except (OSError, ValueError, KeyError, TypeError, AttributeError, subprocess.SubprocessError) as exc:
        report.update(failed_step=stage, error=str(exc))
    report["seconds"] = round(time.monotonic() - started, 3)
    (out / "result.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--batch", required=True, help="batch name or JSON path")
    parser.add_argument("--batch-sha256", help="maintainer-pinned SHA-256 for an in-tree batch")
    parser.add_argument("--repo-root", type=Path, default=ROOT, help="candidate Git worktree root")
    parser.add_argument("--out-dir", type=Path, help="new evidence directory outside candidate (default: temp)")
    parser.add_argument("--timeout", type=int, default=600, help="seconds per check (default: 600)")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--quick", action="store_true", help="scope, ABI, generated SDK, census and isolated tests")
    mode.add_argument("--integration", action="store_true", help="quick plus mandatory Win64 reconciliation and required SDK view reads")
    parser.add_argument("--compile-commands", type=Path, help="candidate compile_commands.json (integration)")
    parser.add_argument("--clang-extractor", type=Path, help="mts_clang_extractor executable (integration)")
    parser.add_argument("--resource-dir", type=Path, help="optional Clang builtin resource directory")
    args = parser.parse_args(argv)
    try:
        args.repo_root = args.repo_root.resolve()
        if args.out_dir:
            out = args.out_dir.resolve()
            require(not out.is_relative_to(args.repo_root), "--out-dir must be outside candidate")
            out.mkdir(parents=True)
        else:
            out = Path(tempfile.mkdtemp(prefix="mts_migration_")).resolve()
        report = verify(args, out)
    except (ValueError, OSError) as exc:
        print(f"[FAIL] {exc}", file=sys.stderr)
        return 2
    ok = report["status"] == "passed"
    print(f"[{'PASS' if ok else 'FAIL'}] offline {report['mode']} ({report['seconds']}s) | "
          "live game not run | no release approval")
    if report["candidate"].get("head"):
        print(f"{report['target']} {report['baseline'][:12]} -> {report['candidate']['head'][:12]} "
              f"| {', '.join(report['modules'])}")
    for step in report["steps"]:
        if step["status"] == "passed":
            print(f"  {step['name']} ({step['seconds']}s) {concise(step['summary'])}")
        if step.get("skipped"):
            print(f"  [SKIP] {len(step['skipped'])} checks in {step['log']}")
        if step["status"] == "failed":
            if step.get("diagnostic"):
                print(f"  {step['diagnostic']}")
            print(f"  log: {out / step['log']}")
    if not ok:
        print(f"  {report['failed_step']}: {concise(report['error'], 500)}")
    print(f"result: {out / 'result.json'}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
