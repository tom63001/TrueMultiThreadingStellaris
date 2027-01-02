"""Offline migration-runner regression tests. Uses real temporary Git repos, no compiler or game."""
from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
import hashlib
import io
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import verify_migration as runner


SOURCE = "mt/src/opt_example.cpp"
HEADER = "mt/src/opt_example.h"
TEST = "mt/test/test_example.cpp"
VIEW = "mt/sdk/include/mts_sdk/example_view.h"
CENSUS = "mt/abi/census_baseline.json"
RESULT = "=== Result: 5 passed, 0 failed ===\n=== [OK] test_example PASSED (exit=0) ===\n"


class MigrationTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.top = Path(temp.name)
        self.root = self.top / "candidate repo"
        self.root.mkdir()
        fmt = "sha256" if self._testMethodName == "test_sha256_integration" else "sha1"
        self.git("init", "-q", f"--object-format={fmt}")
        self.git("config", "core.autocrlf", "false")
        for rel in (SOURCE, HEADER, TEST, CENSUS, ".github/Scripts/build_isolated_test.ps1",
                    *(f"mt/tools/{tool}.py" for tool in (*runner.STATIC, "reconcile_verifiers"))):
            self.write(rel, "baseline\n")
        self.commit()
        self.path = self.top / "batch.json"
        self.batch = dict(baseline=self.git("rev-parse", "HEAD"), target="win64_v462_9281",
                          modules=["opt_example"], allowed_paths=[SOURCE, HEADER, TEST, VIEW],
                          required_reads=[["opt_example", "lookup", "CExample", "kCountOffset"]],
                          tests=["test_example"])
        self.usage = dict(module="opt_example", function="lookup", layout_cpp_name="CExample",
                          member_name="kCountOffset", file=SOURCE, via="sdk_view_call",
                          target_id=self.batch["target"], layout_target_id=self.batch["target"])
        self.write(SOURCE, "migrated\n")
        self.sequence = 0
        self.test_output = RESULT
        self.reconcile = {
            "platform": "win64", "enforce_mandatory": True, "overall_status": "passed",
            "blocking_issue_count": 0, "active_targets": list(runner.SOURCES),
            "abi_and_sdk_offset_reconciliation": {
                "abi_validation_status": "passed",
                "verified_layout_consumers": ["win64_v462_9281:opt_example:CExample"],
            },
            "hook_patch_reconciliation": {
                "per_target": {t: dict(matched_count=5, legacy_total=5, clang_total=5, floor=5)
                               for t in runner.SOURCES},
            },
        }

    def git(self, *args):
        return subprocess.check_output(["git", *args], cwd=self.root).decode().strip()

    def commit(self):
        self.git("add", ".")
        self.git("-c", "user.email=test@example.invalid", "-c", "user.name=Test",
                 "-c", "commit.gpgsign=false", "commit", "-qm", "fixture")

    def write(self, rel, text):
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(text.encode())

    def simulate(self, argv, root, log, timeout):
        self.assertEqual(root, self.root)
        if log.stem in runner.STATIC:
            self.assertEqual(argv[1:3], ["-B", f"mt/tools/{log.stem}.py"])
            self.assertEqual(argv[3:], [] if log.stem == "validate_abi" else ["--check"])
            text = runner.STATIC[log.stem] + "ok"
        elif log.stem == "test_example":
            self.assertEqual(argv[-3:], [".github/Scripts/build_isolated_test.ps1", "-Test", log.stem])
            text = self.test_output
        else:
            self.assertEqual(log.stem, "reconcile_verifiers")
            self.assertIn("--enforce-mandatory", argv)
            out = Path(argv[argv.index("--out-dir") + 1])
            out.mkdir()
            (out / "reconciliation_diff.json").write_text(json.dumps(self.reconcile))
            (out / "clang_ast_report.json").write_text(json.dumps({"sdk_layout_usages": [self.usage]}))
            text = "reconciled"
        log.write_text(text, encoding="utf-8")
        return 0

    def check(self, *extra, ok=False, run=None, mode="--quick"):
        self.sequence += 1
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_bytes(json.dumps(self.batch).encode())
        self.out = self.top / f"evidence {self.sequence}"
        argv = [mode, "--repo-root", str(self.root), "--out-dir", str(self.out),
                "--batch", str(self.path), *extra]
        output = io.StringIO()
        with redirect_stdout(output), redirect_stderr(output), patch.object(
                runner, "run_command", side_effect=run or self.simulate) as self.mock_run:
            rc = runner.main(argv)
        self.output = output.getvalue()
        self.assertEqual(rc, 0 if ok else 1, output.getvalue())
        result = json.loads((self.out / "result.json").read_text(encoding="utf-8"))
        self.assertEqual(result["live_game"], "not_run")
        self.assertEqual(result["status"], "passed" if ok else "failed")
        if not ok:
            self.assertIn("error", result)
        return result

    def test_combined_diff_and_optional_binary_skip(self):
        self.commit()
        self.write(HEADER, "staged\n")
        self.git("add", HEADER)
        self.write(TEST, "unstaged\n")
        self.write(VIEW, "untracked\n")
        self.test_output = "[SKIP] Local Stellaris binary not present.\n" + RESULT
        result = self.check(ok=True)
        self.assertEqual(result["candidate"]["changes"], {
            "committed": [SOURCE], "staged": [HEADER], "unstaged": [TEST], "untracked": [VIEW],
        })
        self.assertEqual(len(result["candidate"]["file_sha256"]), 4)
        self.assertEqual(len(result["steps"]), 4)
        self.assertIn("skipped", result["steps"][-1])
        for step in result["steps"]:
            self.assertTrue((self.out / step["log"]).is_file())

    def test_masked_committed_and_staged_violations(self):
        self.write(CENSUS, "modified\n")
        self.commit()
        self.write(CENSUS, "baseline\n")
        self.git("add", CENSUS)
        self.assertIn(CENSUS, self.check()["error"])
        self.mock_run.assert_not_called()

    def test_untracked_and_unstaged_violations(self):
        self.write(CENSUS, "changed\n")
        self.write("unexpected.txt", "outside\n")
        error = self.check()["error"]
        self.assertIn(CENSUS, error)
        self.assertIn("unexpected.txt", error)
        self.mock_run.assert_not_called()

    def test_no_effective_module_change(self):
        self.git("add", SOURCE)
        self.write(SOURCE, "baseline\n")
        self.assertIn("empty candidate", self.check()["error"])
        self.write(TEST, "new tests only\n")
        self.assertIn("no effective source change", self.check()["error"])

    def test_non_ancestor_baseline(self):
        previous = self.batch["baseline"]
        self.commit()
        self.batch["baseline"] = self.git("rev-parse", "HEAD")
        self.git("checkout", "-q", "--detach", previous)
        self.write(SOURCE, "other candidate\n")
        self.assertIn("--is-ancestor", self.check()["error"])
        self.mock_run.assert_not_called()

    def test_missing_test_and_deleted_source(self):
        self.batch["tests"].append("test_missing")
        self.assertIn("missing test source", self.check()["error"])
        (self.root / SOURCE).unlink()
        self.assertIn("deleted", self.check()["error"])
        self.mock_run.assert_not_called()

    def test_invalid_manifest(self):
        original = self.batch
        for fields in (dict(tests=[]), dict(modules=[]), dict(baseline="HEAD"), dict(tests=["test_x;cmd"]),
                       dict(required_reads=[]), dict(required_reads=[["opt_example", "lookup"]]),
                       dict(required_reads=original["required_reads"] * 2),
                       dict(required_reads=[["opt_other", "lookup", "CExample", "kCountOffset"]]),
                       dict(tests=["test_unrelated"], allowed_paths=[SOURCE]),
                       dict(command="echo ok"), dict(allowed_paths=[CENSUS]), dict(allowed_paths=["../x"]),
                       dict(allowed_paths=["mt/src/*.cpp"]), dict(allowed_paths=["mt/tools/validate_abi.py"])):
            with self.subTest(fields=fields):
                self.batch = {**original, **fields}
                self.assertEqual(self.check()["failed_step"], "preflight")
                self.mock_run.assert_not_called()

    def test_in_tree_batch_must_be_pinned(self):
        self.path = self.root / "mt/tools/migration_batches/example.json"
        with patch.object(runner, "BATCHES", self.path.parent):
            self.assertIn("--batch-sha256", self.check("--batch", "example")["error"])
            digest = hashlib.sha256(self.path.read_bytes()).hexdigest()
            self.check("--batch", "example", "--batch-sha256", digest, ok=True)
            self.path.write_bytes(b"{}")
            self.git("add", str(self.path))
            self.assertIn("staged batch", self.check("--batch-sha256", digest)["error"])
            self.batch["allowed_paths"].remove(VIEW)
            self.assertIn("digest", self.check("--batch-sha256", digest)["error"])

    def test_zero_exit_missing_required_evidence(self):
        for text in ("", "=== [OK] test_example PASSED (exit=0) ===",
                     RESULT.replace("5 passed", "0 passed"), "[SKIP] contract\n" + RESULT):
            with self.subTest(text=text):
                self.test_output = text
                self.assertEqual(self.check()["failed_step"], "test_example")

    def test_failed_or_timed_out_command(self):
        for failure in (FileNotFoundError("missing tool"), subprocess.TimeoutExpired("check", 1), lambda *args: 9):
            result = self.check(run=failure)
            self.assertEqual(result["failed_step"], "validate_abi")
            self.assertEqual(result["steps"][1]["status"], "not_run")
            self.mock_run.assert_called_once()

    def test_first_failure_in_summary_and_full_log(self):
        log_text = "Run (timeout=180s)\n\x1b[31m[FAIL]\x1b[0m contract \x00" + "x" * 650 + "\n"

        def fail(argv, root, log, timeout):
            log.write_text(log_text, encoding="utf-8")
            return 7

        first = self.check(run=fail)["steps"][0]
        self.assertEqual(first["exit_code"], 7)
        self.assertIn("validate_abi.log:2 [FAIL] contract", self.output)
        self.assertLess(len(first["diagnostic"]), 350)
        self.assertTrue(first["diagnostic"].isprintable())
        self.assertEqual((self.out / first["log"]).read_text(encoding="utf-8"), log_text)

    def test_candidate_changed_mid_run(self):
        def modify(*args):
            self.write(SOURCE, "changed again\n")
            return self.simulate(*args)
        self.assertEqual(self.check(run=modify)["failed_step"], "recheck")

    def test_reconciliation_requires_unambiguous_reports(self):
        path = self.top / "reconciliation_diff.json"
        ast = path.with_name("clang_ast_report.json")
        report = json.dumps(self.reconcile)
        usage = json.dumps({"sdk_layout_usages": [self.usage]})
        for key, value in (("blocking_issue_count", "false"), ("matched_count", "5.0"),
                           ("floor", "true"), ("legacy_total", "5.0"), ("clang_total", "5.0")):
            with self.subTest(key=key):
                old = 0 if key == "blocking_issue_count" else 5
                path.write_text(report.replace(f'"{key}": {old}', f'"{key}": {value}', 1))
                ast.write_text(usage)
                with self.assertRaises(ValueError):
                    runner.reconciliation(path, self.batch)

        for file, key in ((path, "blocking_issue_count"), (ast, "sdk_layout_usages")):
            with self.subTest(file=file):
                path.write_text(report)
                ast.write_text(usage)
                file.write_text('{"' + key + '": null, ' + file.read_text()[1:])
                with self.assertRaisesRegex(ValueError, "duplicate JSON key"):
                    runner.reconciliation(path, self.batch)

    def test_integration_rejects_wrong_site_despite_existing_consumer(self):
        flags = ["--compile-commands", str(self.path), "--clang-extractor", str(self.path)]
        correct = self.usage
        for wrong in (dict(function="other"), dict(member_name="kOtherOffset"),
                      dict(layout_cpp_name="CUnrelated"), dict(layout_target_id="win64_v314_b9c5"),
                      dict(file="mt/test/test_example.cpp"), dict(via="other")):
            with self.subTest(wrong=wrong):
                self.usage = {**correct, **wrong}
                result = self.check(*flags, mode="--integration")
                self.assertEqual(result["failed_step"], "reconcile_verifiers")
                self.assertIn("opt_example.lookup.CExample.kCountOffset", result["error"])

    def test_sha256_integration(self):
        self.assertIn("--compile-commands", self.check(mode="--integration")["error"])
        self.mock_run.assert_not_called()
        flags = ["--compile-commands", str(self.path), "--clang-extractor", str(self.path)]
        result = self.check(*flags, mode="--integration", ok=True)
        self.assertEqual(len(result["baseline"]), 64)
        self.assertEqual(len(result["steps"]), 5)
        self.assertIn("required_reads=1/1", result["steps"][-1]["summary"])
        self.reconcile["abi_and_sdk_offset_reconciliation"]["verified_layout_consumers"] = []
        self.assertIn("no verified layout usage", self.check(*flags, mode="--integration")["error"])
        self.reconcile["enforce_mandatory"] = False
        self.assertIn("mandatory", self.check(*flags, mode="--integration")["error"])


if __name__ == "__main__":
    unittest.main()
