#!/usr/bin/env python3
"""Phase 5 Card 5B-3 test suite for `.github/Scripts/check_sdk_delta.py` and `ci.yml`.

Pure Python 3 standard-library test suite (zero external pip dependencies, zero game binary).
All checks use explicit `require()` (100% enforced under `python -O`).
All negative mutations execute strictly inside isolated temporary copies, verify exact
return codes, diagnostic codes, and sanitized JSON/Markdown reports, then revert and
re-verify clean pass (`rc=0`).

Usage:
  py -3.11 -B .github/Scripts/test_sdk_delta.py
  py -3.11 -B .github/Scripts/test_sdk_delta.py --clang-extractor <exe> --summary-json <path>
  py -3.11 -B -O .github/Scripts/test_sdk_delta.py
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

SCRIPTS_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPTS_DIR.parent.parent
TOOLS_DIR = REPO_ROOT / "mt" / "tools"
DELTA_SCRIPT = SCRIPTS_DIR / "check_sdk_delta.py"
CI_YML_PATH = REPO_ROOT / ".github" / "workflows" / "ci.yml"

if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

import audit_raw_offsets  # type: ignore  # noqa: E402
import generate_sdk  # type: ignore  # noqa: E402

# Tool files copied into minimal synthetic repos for Stage 2 + cache tests.
MINIMAL_TOOL_FILES: Tuple[str, ...] = (
    "audit_raw_offsets.py",
    "validate_abi.py",
    "generate_sdk.py",
    "diff_abi.py",
    "diff_sdk_contracts.py",
    "check_offset_policy.py",
    "check_sdk_uses.py",
    "verify_sdk_interfaces.py",
    "sdk_interface_headers.py",
    "reconcile_verifiers.py",
    "abi_verifier_common.py",
)

PERSONAL_PATH_NEEDLES: Tuple[str, ...] = (
    "C:\\Users\\",
    "H:\\PycharmProjects\\",
    "/Users/",
    "/home/",
    "C:\\SteamLibrary\\",
    "AppData\\Local\\Temp",
)


class CheckFailure(AssertionError):
    """Explicit failure active even under `python -O`."""


def require(cond: Any, message: str) -> None:
    if not cond:
        raise CheckFailure(message)


def write_utf8_lf(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(text.replace("\r\n", "\n").replace("\r", "\n").encode("utf-8"))


def write_json_lf(path: Path, obj: Any) -> None:
    write_utf8_lf(path, json.dumps(obj, indent=2, sort_keys=True, ensure_ascii=False) + "\n")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def verify_sanitized_reports(out_dir: Path, *, expected_rc: int, label: str) -> Dict[str, Any]:
    summary_path = out_dir / "delta_summary.json"
    md_path = out_dir / "delta_report.md"
    require(summary_path.is_file(), f"{label}: missing delta_summary.json")
    require(md_path.is_file(), f"{label}: missing delta_report.md")

    raw_json = summary_path.read_bytes()
    raw_md = md_path.read_bytes()
    require(not raw_json.startswith(b"\xef\xbb\xbf"), f"{label}: delta_summary.json has UTF-8 BOM")
    require(b"\r" not in raw_json, f"{label}: delta_summary.json contains CR bytes")
    require(not raw_md.startswith(b"\xef\xbb\xbf"), f"{label}: delta_report.md has UTF-8 BOM")
    require(b"\r" not in raw_md, f"{label}: delta_report.md contains CR bytes")

    txt_json = raw_json.decode("utf-8")
    txt_md = raw_md.decode("utf-8")
    for needle in PERSONAL_PATH_NEEDLES:
        require(needle.lower() not in txt_json.lower(), f"{label}: personal path {needle!r} leaked in delta_summary.json")
        require(needle.lower() not in txt_md.lower(), f"{label}: personal path {needle!r} leaked in delta_report.md")

    doc = json.loads(txt_json)
    require(doc.get("return_code") == expected_rc, f"{label}: summary return_code={doc.get('return_code')} != {expected_rc}")
    require(
        doc.get("remote_branch_protection") == "unverified_offline",
        f"{label}: expected remote_branch_protection='unverified_offline', got {doc.get('remote_branch_protection')!r}",
    )
    require(isinstance(doc.get("rerun_command"), str) and doc["rerun_command"].strip(), f"{label}: missing rerun_command")
    require("disposition" in doc and "verdict" in doc, f"{label}: missing disposition/verdict")
    return doc


def run_delta_cli(
    args: Sequence[str],
    *,
    cwd: Optional[Path] = None,
    extra_env: Optional[Dict[str, str]] = None,
) -> subprocess.CompletedProcess[str]:
    cmd = [sys.executable, "-B", str(DELTA_SCRIPT), *args]
    env = dict(os.environ)
    # Isolate temporary test repos from the outer runner's real GITHUB_SHA unless a test passes one explicitly.
    env.pop("GITHUB_SHA", None)
    if extra_env:
        env.update(extra_env)
    return subprocess.run(
        cmd,
        cwd=str(cwd or REPO_ROOT),
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )


def git_run(repo: Path, args: Sequence[str], *, check: bool = True) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    if check and proc.returncode != 0:
        raise CheckFailure(f"git {' '.join(args)} failed (rc={proc.returncode}): {proc.stderr.strip()}")
    return proc


def init_git_repo(repo: Path, obj_format: str) -> None:
    repo.mkdir(parents=True, exist_ok=True)
    proc = subprocess.run(
        ["git", "init", f"--object-format={obj_format}", str(repo)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    require(proc.returncode == 0, f"git init --object-format={obj_format} failed: {proc.stderr}")
    git_run(repo, ["config", "user.name", "Test User"])
    git_run(repo, ["config", "user.email", "test@example.invalid"])
    git_run(repo, ["config", "core.autocrlf", "false"])


def commit_file(repo: Path, rel: str, content: str, msg: str) -> str:
    write_utf8_lf(repo / rel, content)
    git_run(repo, ["add", rel])
    git_run(repo, ["commit", "-m", msg])
    return git_run(repo, ["rev-parse", "HEAD"]).stdout.strip().lower()


def test_git_events_for_format(tmp: Path, obj_format: str) -> List[Dict[str, Any]]:
    results: List[Dict[str, Any]] = []
    zero_sha = "0" * (64 if obj_format == "sha256" else 40)
    origin = tmp / f"origin_{obj_format}"
    init_git_repo(origin, obj_format)
    c1 = commit_file(origin, "a.txt", "v1\n", "c1 base")
    c2 = commit_file(origin, "a.txt", "v2\n", "c2 push")
    # Create feature branch off c1 and merge into main (c2) -> real merge commit
    git_run(origin, ["checkout", "-b", "feat", c1])
    c_feat = commit_file(origin, "b.txt", "feat\n", "feat commit")
    git_run(origin, ["checkout", "master" if git_run(origin, ["branch", "--list", "master"]).stdout.strip() else "main"])
    branch_main = git_run(origin, ["branch", "--show-current"]).stdout.strip()
    git_run(origin, ["merge", "--no-ff", "feat", "-m", "merge feat"])
    c_merge = git_run(origin, ["rev-parse", "HEAD"]).stdout.strip().lower()
    # Also create a non-ancestor divergent commit for force-push test
    git_run(origin, ["checkout", "-b", "alt", c1])
    c_alt = commit_file(origin, "c.txt", "alt\n", "divergent alt")
    git_run(origin, ["checkout", branch_main])

    def _run_ev(
        name: str,
        repo: Path,
        event_name: str,
        ev_payload: Optional[Dict[str, Any]],
        extra_args: Sequence[str],
        expected_rc: int,
        expected_code: Optional[str] = None,
        extra_env: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        out_dir = tmp / f"ev_{obj_format}_{name}_out"
        base_out = tmp / f"ev_{obj_format}_{name}_base"
        args = [
            "--resolve-event",
            "--event-name", event_name,
            "--repo-root", str(repo),
            "--base-worktree-out", str(base_out),
            "--out-dir", str(out_dir),
            *extra_args,
        ]
        if ev_payload is not None:
            ev_path = tmp / f"ev_{obj_format}_{name}.json"
            write_json_lf(ev_path, ev_payload)
            args.extend(["--event-path", str(ev_path)])
        proc = run_delta_cli(args, extra_env=extra_env)
        require(
            proc.returncode == expected_rc,
            f"[{obj_format}] {name}: expected rc={expected_rc}, got {proc.returncode}\nstdout={proc.stdout}\nstderr={proc.stderr}",
        )
        if expected_rc == 0:
            res_json = out_dir / "resolved_event.json"
            require(res_json.is_file(), f"[{obj_format}] {name}: missing resolved_event.json")
            doc = json.loads(res_json.read_text(encoding="utf-8"))
            require(doc.get("object_format") == obj_format, f"[{obj_format}] {name}: wrong object_format {doc.get('object_format')}")
            require(not (base_out / ".git").exists(), f"[{obj_format}] {name}: .git must not exist in trusted base tree")
            require((base_out / "a.txt").is_file(), f"[{obj_format}] {name}: base tree missing a.txt")
            return {"case": f"git_{obj_format}_{name}", "expected_rc": expected_rc, "observed_rc": proc.returncode, "status": "pass"}
        else:
            doc = verify_sanitized_reports(out_dir, expected_rc=expected_rc, label=f"{obj_format}:{name}")
            if expected_code:
                require(
                    doc.get("disposition") == expected_code,
                    f"[{obj_format}] {name}: expected disposition={expected_code}, got {doc.get('disposition')}",
                )
            return {"case": f"git_{obj_format}_{name}", "expected_rc": expected_rc, "observed_rc": proc.returncode, "disposition": doc.get("disposition"), "status": "pass"}

    # 1. Valid pull_request (HEAD is real merge commit of [c2, c_feat])
    results.append(_run_ev(
        "pr_valid", origin, "pull_request",
        {"pull_request": {"base": {"sha": c2}, "head": {"sha": c_feat}}},
        (), 0,
    ))
    # Verify extracted base is c2 ("v2\n"), not merge ("b.txt" absent!)
    pr_base = tmp / f"ev_{obj_format}_pr_valid_base"
    require((pr_base / "a.txt").read_text(encoding="utf-8") == "v2\n", f"[{obj_format}] pr_valid base a.txt mismatch")
    require(not (pr_base / "b.txt").exists(), f"[{obj_format}] pr_valid base must not contain feature file b.txt")

    # 2. Valid push (c2 ancestor of c_merge)
    results.append(_run_ev("push_valid", origin, "push", {"before": c2, "after": c_merge}, (), 0))

    # 3. Valid workflow_dispatch (explicit base != cand via CLI and via event.json)
    results.append(_run_ev(
        "dispatch_cli_valid", origin, "workflow_dispatch", None,
        ("--base-sha", c1, "--candidate-sha", c_merge), 0,
    ))
    results.append(_run_ev(
        "dispatch_json_valid", origin, "workflow_dispatch",
        {"inputs": {"base_sha": c1, "candidate_sha": c_merge}}, (), 0,
    ))

    # 4. Negative: all-zero push.before (initial push)
    results.append(_run_ev(
        "push_zero_before", origin, "push", {"before": zero_sha, "after": c_merge}, (), 2,
        "initial_push_requires_explicit_known_good_base",
    ))

    # 5. Negative: non-ancestor push (force-push rewrite)
    results.append(_run_ev(
        "push_non_ancestor", origin, "push", {"before": c_alt, "after": c_merge}, (), 2,
        "non_ancestor_history_rewrite",
    ))

    # 6. Negative: base == candidate masquerading as delta (push & dispatch)
    results.append(_run_ev(
        "push_equal", origin, "push", {"before": c_merge, "after": c_merge}, (), 2,
        "base_equals_candidate_not_delta",
    ))
    results.append(_run_ev(
        "dispatch_equal", origin, "workflow_dispatch", None,
        ("--base-sha", c_merge, "--candidate-sha", c_merge), 2,
        "base_equals_candidate_not_delta",
    ))

    # 7. Negative: wrong PR merge parent / moved base
    results.append(_run_ev(
        "pr_wrong_base_parent", origin, "pull_request",
        {"pull_request": {"base": {"sha": c1}, "head": {"sha": c_feat}}},
        (), 2, "merge_parent_mismatch",
    ))
    results.append(_run_ev(
        "pr_wrong_head_parent", origin, "pull_request",
        {"pull_request": {"base": {"sha": c2}, "head": {"sha": c_alt}}},
        (), 2, "candidate_head_mismatch",
    ))

    # 8. Negative: workflow_dispatch with branch name or HEAD^
    results.append(_run_ev(
        "dispatch_branch_name", origin, "workflow_dispatch", None,
        ("--base-sha", branch_main, "--candidate-sha", c_merge), 2,
        "invalid_commit_sha",
    ))
    results.append(_run_ev(
        "dispatch_head_caret", origin, "workflow_dispatch", None,
        ("--base-sha", "HEAD^", "--candidate-sha", c_merge), 2,
        "invalid_commit_sha",
    ))

    # 9. Negative: missing / non-existent base commit SHA
    fake_sha = "a" * (64 if obj_format == "sha256" else 40)
    results.append(_run_ev(
        "dispatch_missing_base", origin, "workflow_dispatch", None,
        ("--base-sha", fake_sha, "--candidate-sha", c_merge), 2,
        "missing_base_commit",
    ))

    # 10. Negative: shallow clone missing base commit (without --fetch-missing)
    shallow = tmp / f"shallow_{obj_format}"
    file_url = "file:///" + origin.resolve().as_posix().lstrip("/")
    cl = subprocess.run(
        ["git", "clone", "--no-local", "--depth=1", file_url, str(shallow)],
        capture_output=True, text=True, encoding="utf-8", errors="replace", check=False,
    )
    require(cl.returncode == 0, f"[{obj_format}] shallow clone failed: {cl.stderr}")
    results.append(_run_ev(
        "shallow_missing_base", shallow, "push",
        {"before": c1, "after": c_merge}, (), 2,
        "shallow_history_missing_base",
    ))

    # 11. Positive: shallow clone (fetch-depth=1) pull_request with --fetch-missing MUST read
    # immutable commit header parents (unaffected by .git/shallow graft) and extract exact base c2
    shallow_pr = tmp / f"shallow_pr_{obj_format}"
    cl_pr = subprocess.run(
        ["git", "clone", "--no-local", "--depth=1", file_url, str(shallow_pr)],
        capture_output=True, text=True, encoding="utf-8", errors="replace", check=False,
    )
    require(cl_pr.returncode == 0, f"[{obj_format}] shallow PR clone failed: {cl_pr.stderr}")
    results.append(_run_ev(
        "shallow_pr_fetch_valid", shallow_pr, "pull_request",
        {"pull_request": {"base": {"sha": c2}, "head": {"sha": c_feat}}},
        ("--fetch-missing",), 0,
    ))
    sh_pr_base = tmp / f"ev_{obj_format}_shallow_pr_fetch_valid_base"
    require((sh_pr_base / "a.txt").read_text(encoding="utf-8") == "v2\n", f"[{obj_format}] shallow PR base a.txt mismatch")
    require(not (sh_pr_base / "b.txt").exists(), f"[{obj_format}] shallow PR base must not contain feature file b.txt")
    sh_pr_meta = json.loads((tmp / f"ev_{obj_format}_shallow_pr_fetch_valid_out" / "resolved_event.json").read_text(encoding="utf-8"))
    require(sh_pr_meta.get("fetched_base") is True, f"[{obj_format}] shallow PR expected fetched_base=True")

    # 12. Positive: shallow clone multi-commit push (c1 -> c2 -> c_merge) with --fetch-missing unshallows ancestry
    shallow_push = tmp / f"shallow_push_{obj_format}"
    cl_push = subprocess.run(
        ["git", "clone", "--no-local", "--depth=1", file_url, str(shallow_push)],
        capture_output=True, text=True, encoding="utf-8", errors="replace", check=False,
    )
    require(cl_push.returncode == 0, f"[{obj_format}] shallow push clone failed: {cl_push.stderr}")
    results.append(_run_ev(
        "shallow_push_multicommit_fetch_valid", shallow_push, "push",
        {"before": c1, "after": c_merge}, ("--fetch-missing",), 0,
    ))
    sh_push_meta = json.loads((tmp / f"ev_{obj_format}_shallow_push_multicommit_fetch_valid_out" / "resolved_event.json").read_text(encoding="utf-8"))
    require(sh_push_meta.get("unshallowed_for_ancestry") is True, f"[{obj_format}] expected unshallowed_for_ancestry=True")

    # 13. Negative: shallow clone force-push non-ancestor with --fetch-missing MUST still reject
    shallow_force = tmp / f"shallow_force_{obj_format}"
    cl_force = subprocess.run(
        ["git", "clone", "--no-local", "--depth=1", file_url, str(shallow_force)],
        capture_output=True, text=True, encoding="utf-8", errors="replace", check=False,
    )
    require(cl_force.returncode == 0, f"[{obj_format}] shallow force clone failed: {cl_force.stderr}")
    results.append(_run_ev(
        "shallow_push_force_non_ancestor_fetch", shallow_force, "push",
        {"before": c_alt, "after": c_merge}, ("--fetch-missing",), 2,
        "non_ancestor_history_rewrite",
    ))

    # 14. Negative: workflow_dispatch non-ancestor base MUST be rejected by default
    results.append(_run_ev(
        "dispatch_non_ancestor", origin, "workflow_dispatch",
        {"inputs": {"base_sha": c_alt, "candidate_sha": c_merge}}, (), 2,
        "non_ancestor_history_rewrite",
    ))
    # 14b. Positive: workflow_dispatch explicit opt-in --allow-non-ancestor-known-good-base succeeds & records override
    results.append(_run_ev(
        "dispatch_non_ancestor_explicit_override", origin, "workflow_dispatch",
        {"inputs": {"base_sha": c_alt, "candidate_sha": c_merge}},
        ("--allow-non-ancestor-known-good-base",), 0,
    ))
    ov_meta = json.loads((tmp / f"ev_{obj_format}_dispatch_non_ancestor_explicit_override_out" / "resolved_event.json").read_text(encoding="utf-8"))
    require(ov_meta.get("non_ancestor_override_used") is True, f"[{obj_format}] expected non_ancestor_override_used=True")

    # 15. Negative: PR checkout is a DIFFERENT merge commit with identical [c2, c_feat] parents
    merge_tree = git_run(origin, ["rev-parse", "HEAD^{tree}"]).stdout.strip()
    alt_merge = git_run(origin, ["commit-tree", merge_tree, "-p", c2, "-p", c_feat, "-m", "alternate merge same parents"]).stdout.strip().lower()
    require(alt_merge != c_merge, f"[{obj_format}] expected distinct alternate merge commit")
    results.append(_run_ev(
        "pr_different_merge_github_sha", origin, "pull_request",
        {"pull_request": {"base": {"sha": c2}, "head": {"sha": c_feat}, "merge_commit_sha": alt_merge}},
        (), 2, "checkout_sha_mismatch", extra_env={"GITHUB_SHA": alt_merge},
    ))
    results.append(_run_ev(
        "pr_different_merge_payload_only", origin, "pull_request",
        {"pull_request": {"base": {"sha": c2}, "head": {"sha": c_feat}, "merge_commit_sha": alt_merge}},
        (), 2, "merge_commit_mismatch",
    ))

    return results


def copy_real_repo_snapshot(dest: Path) -> Path:
    dest.mkdir(parents=True, exist_ok=True)
    for rel in ("mt/abi", "mt/sdk", "mt/src", "mt/tools"):
        shutil.copytree(REPO_ROOT / rel, dest / rel)
    (dest / ".github" / "Scripts").mkdir(parents=True, exist_ok=True)
    (dest / ".github" / "workflows").mkdir(parents=True, exist_ok=True)
    shutil.copy2(DELTA_SCRIPT, dest / ".github" / "Scripts" / "check_sdk_delta.py")
    shutil.copy2(CI_YML_PATH, dest / ".github" / "workflows" / "ci.yml")
    return dest


def test_real_repo_scenarios(tmp: Path) -> List[Dict[str, Any]]:
    results: List[Dict[str, Any]] = []
    base_snap = copy_real_repo_snapshot(tmp / "real_base")
    cand_snap = tmp / "real_cand"
    shutil.copytree(base_snap, cand_snap)

    # Use valid 64-hex synthetic commit labels
    b_sha = "1" * 64
    c_sha = "2" * 64

    # 1. Equal commits rejected by default in delta mode (rc=2)
    eq_out = tmp / "real_eq_out"
    proc = run_delta_cli([
        "--base-root", str(base_snap),
        "--candidate-root", str(cand_snap),
        "--platform", "win64",
        "--base-sha", b_sha,
        "--candidate-sha", b_sha,
        "--out-dir", str(eq_out),
    ])
    require(proc.returncode == 2, f"equal commits expected rc=2, got {proc.returncode}")
    eq_doc = verify_sanitized_reports(eq_out, expected_rc=2, label="delta_equal_commits")
    require(eq_doc["disposition"] == "base_equals_candidate_not_delta", f"Got {eq_doc['disposition']}")
    results.append({"case": "delta_equal_commits_rejected", "expected_rc": 2, "observed_rc": 2, "status": "pass"})

    # 2. --require-uses without DB/extractor fails closed (rc=2)
    req_out = tmp / "real_require_uses_out"
    proc = run_delta_cli([
        "--base-root", str(base_snap),
        "--candidate-root", str(cand_snap),
        "--platform", "win64",
        "--base-sha", b_sha,
        "--candidate-sha", c_sha,
        "--require-uses",
        "--out-dir", str(req_out),
    ])
    require(proc.returncode == 2, f"--require-uses missing DB expected rc=2, got {proc.returncode}")
    req_doc = verify_sanitized_reports(req_out, expected_rc=2, label="require_uses_missing")
    require(req_doc["disposition"] == "missing_uses_inputs", f"Got {req_doc['disposition']}")
    results.append({"case": "delta_require_uses_missing_rc2", "expected_rc": 2, "observed_rc": 2, "status": "pass"})

    # 3. Missing trusted base tool fails closed (rc=2)
    missing_base = tmp / "missing_tool_base"
    shutil.copytree(base_snap, missing_base)
    (missing_base / "mt/tools/check_sdk_uses.py").unlink()
    mt_out = tmp / "real_missing_tool_out"
    proc = run_delta_cli([
        "--base-root", str(missing_base),
        "--candidate-root", str(cand_snap),
        "--platform", "win64",
        "--base-sha", b_sha,
        "--candidate-sha", c_sha,
        "--out-dir", str(mt_out),
    ])
    require(proc.returncode == 2, f"missing base tool expected rc=2, got {proc.returncode}")
    mt_doc = verify_sanitized_reports(mt_out, expected_rc=2, label="missing_base_tool")
    require(mt_doc["disposition"] == "trusted_base_tool_missing", f"Got {mt_doc['disposition']}")
    results.append({"case": "trusted_base_tool_missing_rc2", "expected_rc": 2, "observed_rc": 2, "status": "pass"})

    # 4. Unrelated change passes on BOTH win64 AND macos-arm64
    unrelated_file = cand_snap / "mt/src/opt_daily.cpp"
    orig_daily = unrelated_file.read_bytes()
    write_utf8_lf(unrelated_file, orig_daily.decode("utf-8") + "\n// harmless unrelated comment for 5B-3 test\n")
    for plat in ("win64", "macos-arm64"):
        u_out = tmp / f"real_unrelated_{plat}"
        proc = run_delta_cli([
            "--base-root", str(base_snap),
            "--candidate-root", str(cand_snap),
            "--platform", plat,
            "--base-sha", b_sha,
            "--candidate-sha", c_sha,
            "--out-dir", str(u_out),
        ])
        require(proc.returncode == 0, f"unrelated change on {plat} expected rc=0, got {proc.returncode}\n{proc.stderr}")
        doc = verify_sanitized_reports(u_out, expected_rc=0, label=f"unrelated_{plat}")
        if plat == "macos-arm64":
            pres_ids = sorted(p["semantic_id"] for p in doc.get("preserved_non_blocking_findings") or [])
            require(
                "stellaris.CShip" in pres_ids and "stellaris.CStarbase" in pres_ids,
                f"macos-arm64 must preserve CShip & CStarbase non-blocking findings, got {pres_ids}",
            )
            for p in doc["preserved_non_blocking_findings"]:
                if p["semantic_id"] in ("stellaris.CShip", "stellaris.CStarbase"):
                    require(p["blocking"] is False and p["blocks_codegen"] is True, f"Unexpected flags on {p}")
        results.append({"case": f"unrelated_change_pass_{plat}", "expected_rc": 0, "observed_rc": 0, "status": "pass"})
    unrelated_file.write_bytes(orig_daily)

    # 5. 5A-2 negative: simultaneous source + census_baseline.json raw offset addition -> rc=1, revert -> rc=0
    baseline_p = cand_snap / "mt/abi/census_baseline.json"
    orig_baseline = baseline_p.read_bytes()
    orig_src = unrelated_file.read_bytes()
    mut_src = orig_src.decode("utf-8") + "\ninline uint32_t mts_neg_5a2(uint8_t* p) { return *reinterpret_cast<uint32_t*>(p + 0x7cc); }\n"
    write_utf8_lf(unrelated_file, mut_src)
    b_doc = json.loads(orig_baseline.decode("utf-8"))
    f_entry = b_doc["files"]["mt/src/opt_daily.cpp"]
    f_entry["counts"]["inline_memory_reads"] += 1
    f_entry["counts"]["total_raw_offset_sites"] += 1
    fp_key = "read:mts_neg_5a2:ptr_arith:+0x7cc"
    f_entry["raw_offset_fingerprints"][fp_key] = f_entry["raw_offset_fingerprints"].get(fp_key, 0) + 1
    b_doc["summary"]["by_target"]["win64_v462_9281"]["inline_memory_reads"] += 1
    b_doc["summary"]["by_target"]["win64_v462_9281"]["total_raw_offset_sites"] += 1
    b_doc["summary"]["grand_totals"]["inline_memory_reads"] += 1
    b_doc["summary"]["grand_totals"]["total_raw_offset_sites"] += 1
    write_utf8_lf(baseline_p, json.dumps(b_doc, indent=2, ensure_ascii=False) + "\n")

    neg5a_out = tmp / "real_neg_5a2"
    proc = run_delta_cli([
        "--base-root", str(base_snap),
        "--candidate-root", str(cand_snap),
        "--platform", "win64",
        "--base-sha", b_sha,
        "--candidate-sha", c_sha,
        "--out-dir", str(neg5a_out),
    ])
    require(proc.returncode == 1, f"5A-2 negative expected rc=1, got {proc.returncode}")
    n5a_doc = verify_sanitized_reports(neg5a_out, expected_rc=1, label="neg_5a2")
    require(n5a_doc["base_sha"] == b_sha and n5a_doc["candidate_sha"] == c_sha, "missing SHAs in failure report")
    require(bool(n5a_doc["affected_modules"]), "missing affected_modules in failure report")
    require(any(d["stage"] == "stage1_offset_policy" for d in n5a_doc["blocking_diagnostics"]), "missing stage1_offset_policy diagnostic")
    results.append({"case": "neg_5a2_simultaneous_source_and_baseline", "expected_rc": 1, "observed_rc": 1, "status": "pass"})

    # 6. Anti-self-proof: candidate replaces check_offset_policy.py with stub returning 0 while 5A-2 regression is active!
    pol_p = cand_snap / "mt/tools/check_offset_policy.py"
    orig_pol = pol_p.read_bytes()
    write_utf8_lf(pol_p, "import sys\nsys.exit(0)\n")
    stub_pol_out = tmp / "real_stub_pol"
    proc = run_delta_cli([
        "--base-root", str(base_snap),
        "--candidate-root", str(cand_snap),
        "--platform", "win64",
        "--base-sha", b_sha,
        "--candidate-sha", c_sha,
        "--out-dir", str(stub_pol_out),
    ])
    require(proc.returncode == 1, f"stub check_offset_policy expected rc=1, got {proc.returncode}")
    sp_doc = verify_sanitized_reports(stub_pol_out, expected_rc=1, label="stub_check_offset_policy")
    require(sp_doc["tool_behavior_diff"]["weakened_checker_detected"] is True, "expected weakened_checker_detected=True")
    require(
        sp_doc["disposition"] == "candidate_checker_weakened_or_bypassed",
        f"expected candidate_checker_weakened_or_bypassed, got {sp_doc['disposition']}",
    )
    results.append({"case": "anti_self_proof_stub_offset_policy", "expected_rc": 1, "observed_rc": 1, "status": "pass"})

    # 6b. Anti-self-proof pure disarming attack: ZERO source/baseline changes, candidate ONLY replaces
    # check_offset_policy.py with `sys.exit(0)` -> MUST still block (report_missing_bypass + no [PASS])!
    pol_p.write_bytes(orig_pol)
    baseline_p.write_bytes(orig_baseline)
    unrelated_file.write_bytes(orig_src)
    write_utf8_lf(pol_p, "import sys\nsys.exit(0)\n")
    pure_disarm_out = tmp / "real_pure_disarm_pol"
    proc = run_delta_cli([
        "--base-root", str(base_snap),
        "--candidate-root", str(cand_snap),
        "--platform", "win64",
        "--base-sha", b_sha,
        "--candidate-sha", c_sha,
        "--out-dir", str(pure_disarm_out),
    ])
    require(proc.returncode == 1, f"pure disarm stub expected rc=1, got {proc.returncode}")
    pd_doc = verify_sanitized_reports(pure_disarm_out, expected_rc=1, label="pure_disarm_offset_policy")
    require(pd_doc["tool_behavior_diff"]["weakened_checker_detected"] is True, "expected weakened_checker_detected=True on pure disarm")
    require(
        pd_doc["disposition"] == "candidate_checker_weakened_or_bypassed",
        f"expected candidate_checker_weakened_or_bypassed, got {pd_doc['disposition']}",
    )
    results.append({"case": "anti_self_proof_pure_disarm_offset_policy", "expected_rc": 1, "observed_rc": 1, "status": "pass"})

    # 6c. Anti-self-proof simultaneous checker + fixture disarming: candidate stubs check_offset_policy.py
    # to emit a fake passing JSON AND replaces test_offset_policy.py with `print("[PASS]")` -> trusted-base
    # fixture overlay catches the weakened checker!
    test_pol_p = cand_snap / "mt/tools/test_offset_policy.py"
    orig_test_pol = test_pol_p.read_bytes()
    fake_pol_code = (
        "import json, sys\n"
        "from pathlib import Path\n"
        "out = Path(sys.argv[sys.argv.index('--out-dir') + 1])\n"
        "out.mkdir(parents=True, exist_ok=True)\n"
        "(out / 'policy_delta.json').write_text(json.dumps({'status': 'pass', 'violation_count': 0, 'violations': []}))\n"
        "sys.exit(0)\n"
    )
    write_utf8_lf(pol_p, fake_pol_code)
    write_utf8_lf(test_pol_p, 'print("[PASS] fake silenced test")\n')
    dual_disarm_out = tmp / "real_dual_disarm_pol"
    proc = run_delta_cli([
        "--base-root", str(base_snap),
        "--candidate-root", str(cand_snap),
        "--platform", "win64",
        "--base-sha", b_sha,
        "--candidate-sha", c_sha,
        "--out-dir", str(dual_disarm_out),
    ])
    require(proc.returncode == 1, f"simultaneous checker+test disarm expected rc=1, got {proc.returncode}")
    dd_doc = verify_sanitized_reports(dual_disarm_out, expected_rc=1, label="dual_disarm_checker_and_test")
    require(dd_doc["tool_behavior_diff"]["weakened_checker_detected"] is True, "expected weakened_checker_detected=True on dual disarm")
    require(
        any(f.get("trusted_base_fixture_replay") is True and f.get("status") != "pass" for f in dd_doc["tool_behavior_diff"]["candidate_regression_fixtures"]),
        "expected trusted_base_fixture_replay to catch fake checker",
    )
    results.append({"case": "anti_self_proof_disarm_checker_and_test", "expected_rc": 1, "observed_rc": 1, "status": "pass"})

    # Revert 5A-2 + stubs and confirm clean pass
    test_pol_p.write_bytes(orig_test_pol)
    pol_p.write_bytes(orig_pol)
    baseline_p.write_bytes(orig_baseline)
    unrelated_file.write_bytes(orig_src)
    rev5a_out = tmp / "real_rev_5a2"
    proc = run_delta_cli([
        "--base-root", str(base_snap),
        "--candidate-root", str(cand_snap),
        "--platform", "win64",
        "--base-sha", b_sha,
        "--candidate-sha", c_sha,
        "--out-dir", str(rev5a_out),
    ])
    require(proc.returncode == 0, f"5A-2 revert expected rc=0, got {proc.returncode}\n{proc.stderr}")
    verify_sanitized_reports(rev5a_out, expected_rc=0, label="rev_5a2")
    results.append({"case": "revert_5a2_clean_pass", "expected_rc": 0, "observed_rc": 0, "status": "pass"})

    # 7. 5B-1 negative: field offset moved (CFleet.handle 48->44) + synced layouts.g.h regen -> rc=1
    layout_p = cand_snap / "mt/abi/win64/v462_9281/layouts/entities.json"
    orig_layout = layout_p.read_bytes()
    orig_gen = {
        p.relative_to(cand_snap): p.read_bytes()
        for p in (cand_snap / "mt/sdk/generated").rglob("*")
        if p.is_file()
    }
    l_doc = json.loads(orig_layout.decode("utf-8"))
    fleet_rec = next(r for r in l_doc["records"] if r["semantic_id"] == "stellaris.CFleet")
    require(fleet_rec["fields"][0]["offset"] == 48, "Expected CFleet.handle offset 48 in baseline")
    fleet_rec["fields"][0]["offset"] = 44
    write_utf8_lf(layout_p, json.dumps(l_doc, indent=2, ensure_ascii=False) + "\n")
    gen_rc = generate_sdk.generate_sdk(
        abi_dir=cand_snap / "mt/abi",
        src_dir=cand_snap / "mt/src",
        out_dir=cand_snap / "mt/sdk/generated",
        write_mode=True,
        quiet=True,
    )
    require(gen_rc == 0, f"generate_sdk --write failed on temp candidate (rc={gen_rc})")

    neg5b1_out = tmp / "real_neg_5b1"
    proc = run_delta_cli([
        "--base-root", str(base_snap),
        "--candidate-root", str(cand_snap),
        "--platform", "win64",
        "--base-sha", b_sha,
        "--candidate-sha", c_sha,
        "--out-dir", str(neg5b1_out),
    ])
    require(proc.returncode == 1, f"5B-1 offset moved expected rc=1, got {proc.returncode}")
    n5b1_doc = verify_sanitized_reports(neg5b1_out, expected_rc=1, label="neg_5b1_offset")
    require(any(d["stage"] == "stage1_abi_diff" for d in n5b1_doc["blocking_diagnostics"]), "missing stage1_abi_diff diagnostic")
    results.append({"case": "neg_5b1_field_offset_moved_synced_regen", "expected_rc": 1, "observed_rc": 1, "status": "pass"})

    # 8. Anti-self-proof: candidate replaces diff_sdk_contracts.py with stub returning 0 while 5B-1 regression is active!
    abi_tool_p = cand_snap / "mt/tools/diff_sdk_contracts.py"
    orig_abi_tool = abi_tool_p.read_bytes()
    write_utf8_lf(abi_tool_p, "import sys\nsys.exit(0)\n")
    stub_abi_out = tmp / "real_stub_abi"
    proc = run_delta_cli([
        "--base-root", str(base_snap),
        "--candidate-root", str(cand_snap),
        "--platform", "win64",
        "--base-sha", b_sha,
        "--candidate-sha", c_sha,
        "--out-dir", str(stub_abi_out),
    ])
    require(proc.returncode == 1, f"stub diff_sdk_contracts expected rc=1, got {proc.returncode}")
    sa_doc = verify_sanitized_reports(stub_abi_out, expected_rc=1, label="stub_diff_sdk_contracts")
    require(sa_doc["tool_behavior_diff"]["weakened_checker_detected"] is True, "expected weakened_checker_detected=True")
    require(
        sa_doc["disposition"] == "candidate_checker_weakened_or_bypassed",
        f"expected candidate_checker_weakened_or_bypassed, got {sa_doc['disposition']}",
    )
    results.append({"case": "anti_self_proof_stub_abi_diff", "expected_rc": 1, "observed_rc": 1, "status": "pass"})

    # Revert stub + 5B-1 offset change
    abi_tool_p.write_bytes(orig_abi_tool)
    layout_p.write_bytes(orig_layout)
    for rel, content in orig_gen.items():
        (cand_snap / rel).write_bytes(content)

    # 9. 5B-1 negative: layout evidence revoked -> rc=1, revert -> rc=0
    l_doc2 = json.loads(orig_layout.decode("utf-8"))
    ev_revoked = False
    for rec in l_doc2.get("records") or []:
        if rec.get("status") == "verified" and rec.get("evidence"):
            rec["evidence"] = []
            ev_revoked = True
            break
    require(ev_revoked, "Could not locate verified layout record with evidence to revoke")
    write_utf8_lf(layout_p, json.dumps(l_doc2, indent=2, ensure_ascii=False) + "\n")
    neg_ev_out = tmp / "real_neg_5b1_ev"
    proc = run_delta_cli([
        "--base-root", str(base_snap),
        "--candidate-root", str(cand_snap),
        "--platform", "win64",
        "--base-sha", b_sha,
        "--candidate-sha", c_sha,
        "--out-dir", str(neg_ev_out),
    ])
    require(proc.returncode == 1, f"5B-1 evidence revoked expected rc=1, got {proc.returncode}")
    verify_sanitized_reports(neg_ev_out, expected_rc=1, label="neg_5b1_evidence_revoked")
    results.append({"case": "neg_5b1_layout_evidence_revoked", "expected_rc": 1, "observed_rc": 1, "status": "pass"})

    layout_p.write_bytes(orig_layout)
    rev5b1_out = tmp / "real_rev_5b1"
    proc = run_delta_cli([
        "--base-root", str(base_snap),
        "--candidate-root", str(cand_snap),
        "--platform", "win64",
        "--base-sha", b_sha,
        "--candidate-sha", c_sha,
        "--out-dir", str(rev5b1_out),
    ])
    require(proc.returncode == 0, f"5B-1 revert expected rc=0, got {proc.returncode}\n{proc.stderr}")
    verify_sanitized_reports(rev5b1_out, expected_rc=0, label="rev_5b1")
    results.append({"case": "revert_5b1_clean_pass", "expected_rc": 0, "observed_rc": 0, "status": "pass"})

    # 10. Anti-self-proof benign comment edit in checker -> dual replay runs both + fixtures, zero behavior diff, rc=0!
    write_utf8_lf(pol_p, orig_pol.decode("utf-8") + "\n# benign comment edit for dual-replay verification\n")
    benign_out = tmp / "real_benign_tool_edit"
    proc = run_delta_cli([
        "--base-root", str(base_snap),
        "--candidate-root", str(cand_snap),
        "--platform", "win64",
        "--base-sha", b_sha,
        "--candidate-sha", c_sha,
        "--out-dir", str(benign_out),
    ])
    require(proc.returncode == 0, f"benign checker comment edit expected rc=0, got {proc.returncode}\n{proc.stderr}")
    b_rep = verify_sanitized_reports(benign_out, expected_rc=0, label="benign_checker_comment")
    require(b_rep["tool_behavior_diff"]["governance_changed"] is True, "expected governance_changed=True")
    require(b_rep["tool_behavior_diff"]["weakened_checker_detected"] is False, "expected weakened_checker_detected=False")
    for dr in b_rep["tool_behavior_diff"]["dual_replay_results"]:
        require(dr["behavior_diff"] is False, f"unexpected behavior diff on {dr['tool']}: {dr}")
    ran_fix_names = {f["fixture"] for f in b_rep["tool_behavior_diff"]["candidate_regression_fixtures"] if f["status"] == "pass"}
    require(
        "mt/tools/test_phase5_offset_retirement.py" in ran_fix_names
        and "mt/tools/test_offset_policy.py" in ran_fix_names,
        f"expected offset-policy regression fixtures to run & pass, got {b_rep['tool_behavior_diff']['candidate_regression_fixtures']}",
    )
    results.append({"case": "anti_self_proof_benign_comment_dual_replay", "expected_rc": 0, "observed_rc": 0, "status": "pass"})
    pol_p.write_bytes(orig_pol)

    return results


def _build_stage2_synthetic_repo(root: Path) -> Path:
    """Create a minimal self-consistent repo with real ABI/SDK/daily.h/census for Stage 2 + cache tests."""
    root.mkdir(parents=True, exist_ok=True)
    # Copy tools
    t_dst = root / "mt" / "tools"
    t_dst.mkdir(parents=True, exist_ok=True)
    for name in MINIMAL_TOOL_FILES:
        shutil.copy2(TOOLS_DIR / name, t_dst / name)
    # Scope synthetic repo's verify_sdk_interfaces REQUIRED map strictly to win64_v462_9281/daily
    vsi_path = t_dst / "verify_sdk_interfaces.py"
    vsi_txt = vsi_path.read_text(encoding="utf-8")
    start_idx = vsi_txt.index("REQUIRED = {")
    end_idx = vsi_txt.index("}\nDECLARATIONS", start_idx) + 1
    vsi_patched = vsi_txt[:start_idx] + 'REQUIRED = {\n    "win64_v462_9281": {"daily"},\n}' + vsi_txt[end_idx:]
    write_utf8_lf(vsi_path, vsi_patched)

    # Copy real schema, common, and minimal win64 v462_9281 + v314_b9c5 targets
    shutil.copytree(REPO_ROOT / "mt/abi/schema", root / "mt/abi/schema")
    shutil.copytree(REPO_ROOT / "mt/abi/common", root / "mt/abi/common")
    for tid, tpath in (("win64_v462_9281", "win64/v462_9281"), ("win64_v314_b9c5", "win64/v314_b9c5")):
        t_abi = root / "mt/abi" / tpath
        (t_abi / "layouts").mkdir(parents=True, exist_ok=True)
        shutil.copy2(REPO_ROOT / "mt/abi" / tpath / "target.json", t_abi / "target.json")
        write_json_lf(t_abi / "layouts/entities.json", {
            "schema_version": 1,
            "target_id": tid,
            "domain": "entities",
            "records": [],
        })

    # SDK headers: units.h + daily.h
    units_src = (
        "#pragma once\n"
        "namespace mts::sdk {\n"
        "struct FuncRva { unsigned n; constexpr unsigned rva() const { return n; } };\n"
        "struct ByteOffset { unsigned n; constexpr unsigned bytes() const { return n; } };\n"
        "struct VtableSlot { unsigned n; constexpr unsigned slot() const { return n; } };\n"
        "}\n"
    )
    daily_h_src = (
        "#pragma once\n"
        "#include <mts_sdk/units.h>\n"
        "namespace mts::sdk::win64_v462_9281::daily {\n"
        "using GalObjValidFn = unsigned char (*)(void*);\n"
        "inline constexpr ByteOffset kGalObjValidReceiver{0u};\n"
        "inline constexpr VtableSlot kGalObjValidSlot{1u};\n"
        "using FleetValidFn = unsigned char (*)(void*);\n"
        "inline constexpr ByteOffset kFleetValidReceiver{0x18u};\n"
        "inline constexpr VtableSlot kFleetValidSlot{4u};\n"
        "} // namespace mts::sdk::win64_v462_9281::daily\n"
    )
    write_utf8_lf(root / "mt/sdk/include/mts_sdk/units.h", units_src)
    write_utf8_lf(root / "mt/sdk/include/mts_sdk/win64_v462_9281/daily.h", daily_h_src)

    # Matching daily evidence receipt (exact sha256s of target.json, daily.md, daily.h)
    ev_dir = root / "mt/sdk/evidence/win64_v462_9281"
    ev_dir.mkdir(parents=True, exist_ok=True)
    shutil.copy2(REPO_ROOT / "mt/sdk/evidence/win64_v462_9281/daily.md", ev_dir / "daily.md")
    real_daily_ev = json.loads((REPO_ROOT / "mt/sdk/evidence/win64_v462_9281/daily.json").read_text(encoding="utf-8"))
    t_sha = real_daily_ev["target_sha256"]
    r_sha = sha256_bytes((ev_dir / "daily.md").read_bytes())
    h_sha = sha256_bytes((root / "mt/sdk/include/mts_sdk/win64_v462_9281/daily.h").read_bytes())
    write_json_lf(ev_dir / "daily.json", {
        "schema": 1,
        "target_id": "win64_v462_9281",
        "module": "daily",
        "status": "reviewed",
        "target_sha256": t_sha,
        "review_sha256": r_sha,
        "header_sha256": h_sha,
        "facts_sha256": "0" * 64,
    })

    # Minimal production sources
    opt_daily_cpp = (
        '#include "mts_sdk/win64_v462_9281/daily.h"\n'
        "namespace mts {\n"
        "inline bool galobj_is_valid(void* sys) noexcept {\n"
        "    void* sub = static_cast<char*>(sys) + mts::sdk::win64_v462_9281::daily::kGalObjValidReceiver.bytes();\n"
        "    void** vt = *reinterpret_cast<void***>(sub);\n"
        "    return reinterpret_cast<mts::sdk::win64_v462_9281::daily::GalObjValidFn>(\n"
        "        vt[mts::sdk::win64_v462_9281::daily::kGalObjValidSlot.slot()])(sub) != 0u;\n"
        "}\n"
        "inline bool fleet_is_valid(void* fleet) noexcept {\n"
        "    void* iface = static_cast<char*>(fleet) + mts::sdk::win64_v462_9281::daily::kFleetValidReceiver.bytes();\n"
        "    void** vt = *reinterpret_cast<void***>(iface);\n"
        "    return reinterpret_cast<mts::sdk::win64_v462_9281::daily::FleetValidFn>(\n"
        "        vt[mts::sdk::win64_v462_9281::daily::kFleetValidSlot.slot()])(iface) != 0u;\n"
        "}\n"
        "int detour_country_sys_access(void* sys, void* fleet, char* a, char* b) {\n"
        "    int ok = (galobj_is_valid(sys) ? 1 : 0) + (fleet_is_valid(fleet) ? 1 : 0);\n"
        "    int x = *reinterpret_cast<int*>(a + 0x24);\n"
        "    (void)b;\n"
        "    return ok + x;\n"
        "}\n"
        "} // namespace mts\n"
    )
    worker_cpp = (
        "namespace mts {\n"
        "int helper_extra(int x) { return x + 1; }\n"
        "} // namespace mts\n"
    )
    write_utf8_lf(root / "mt/src/opt_daily.cpp", opt_daily_cpp)
    write_utf8_lf(root / "mt/src/worker.cpp", worker_cpp)

    # Generate SDK headers & matching baseline
    rc_gen = generate_sdk.generate_sdk(
        abi_dir=root / "mt/abi",
        src_dir=root / "mt/src",
        out_dir=root / "mt/sdk/generated",
        write_mode=True,
        quiet=True,
    )
    require(rc_gen == 0, f"synthetic generate_sdk failed (rc={rc_gen})")

    scan = audit_raw_offsets.scan_codebase(root)
    baseline = audit_raw_offsets.build_baseline_document(
        scan,
        existing_enforced_scopes=[],
        existing_deferred_typed_offsets=[],
    )
    write_json_lf(root / "mt/abi/census_baseline.json", baseline)
    return root


def _write_compile_db(root: Path, db_path: Path) -> Path:
    inc_dir = root / "mt/sdk/include"
    entries = []
    for cpp in sorted((root / "mt/src").glob("*.cpp")):
        entries.append({
            "directory": str(root),
            "file": str(cpp),
            "arguments": [
                "clang++",
                "-target", "x86_64-pc-windows-msvc",
                "-std=c++20",
                "-nostdinc",
                "-I", str(inc_dir),
                "-c", str(cpp),
            ],
        })
    write_json_lf(db_path, entries)
    return db_path


def test_stage2_and_cache(tmp: Path, extractor: Path) -> List[Dict[str, Any]]:
    results: List[Dict[str, Any]] = []
    base = _build_stage2_synthetic_repo(tmp / "s2_base")
    cand = tmp / "s2_cand"
    shutil.copytree(base, cand)
    bdb = _write_compile_db(base, tmp / "s2_base_db.json")
    cdb = _write_compile_db(cand, tmp / "s2_cand_db.json")
    cache_dir = tmp / "s2_cache"

    b_sha = "3" * 64
    c_sha = "4" * 64

    # 1. Clean run -> cache miss, rc=0
    out1 = tmp / "s2_run1"
    p1 = run_delta_cli([
        "--base-root", str(base),
        "--candidate-root", str(cand),
        "--platform", "win64",
        "--base-sha", b_sha,
        "--candidate-sha", c_sha,
        "--base-db", str(bdb),
        "--candidate-db", str(cdb),
        "--clang-extractor", str(extractor),
        "--require-uses",
        "--cache-dir", str(cache_dir),
        "--out-dir", str(out1),
    ])
    require(p1.returncode == 0, f"Stage 2 clean run1 expected rc=0, got {p1.returncode}\n{p1.stderr}")
    d1 = verify_sanitized_reports(out1, expected_rc=0, label="s2_clean_run1")
    require(d1["cache_info"]["cache_hit"] is False, "run1 must be cache miss")
    require(d1["cache_info"]["full_replay_required"] is True, "run1 must require full replay")
    results.append({"case": "stage2_clean_cache_miss", "expected_rc": 0, "observed_rc": 0, "status": "pass"})

    # 2. Identical second run -> cache hit, rc=0
    out2 = tmp / "s2_run2"
    p2 = run_delta_cli([
        "--base-root", str(base),
        "--candidate-root", str(cand),
        "--platform", "win64",
        "--base-sha", b_sha,
        "--candidate-sha", c_sha,
        "--base-db", str(bdb),
        "--candidate-db", str(cdb),
        "--clang-extractor", str(extractor),
        "--require-uses",
        "--cache-dir", str(cache_dir),
        "--out-dir", str(out2),
    ])
    require(p2.returncode == 0, f"Stage 2 clean run2 expected rc=0, got {p2.returncode}\n{p2.stderr}")
    d2 = verify_sanitized_reports(out2, expected_rc=0, label="s2_clean_run2")
    require(d2["cache_info"]["cache_hit"] is True, "run2 must be cache hit")
    require(d2["cache_info"]["cache_key"] == d1["cache_info"]["cache_key"], "cache key mismatch")
    results.append({"case": "stage2_clean_cache_hit", "expected_rc": 0, "observed_rc": 0, "status": "pass"})

    # 3. 5B-2 negative: a+0x24 -> b+0x24 (identical regex fingerprint/count!) -> rc=1, cache invalidated!
    opt_daily = cand / "mt/src/opt_daily.cpp"
    orig_daily = opt_daily.read_bytes()
    write_utf8_lf(opt_daily, orig_daily.decode("utf-8").replace("a + 0x24", "b + 0x24"))
    out3 = tmp / "s2_neg_subst"
    p3 = run_delta_cli([
        "--base-root", str(base),
        "--candidate-root", str(cand),
        "--platform", "win64",
        "--base-sha", b_sha,
        "--candidate-sha", c_sha,
        "--base-db", str(bdb),
        "--candidate-db", str(cdb),
        "--clang-extractor", str(extractor),
        "--require-uses",
        "--cache-dir", str(cache_dir),
        "--out-dir", str(out3),
    ])
    require(p3.returncode == 1, f"5B-2 a+0x24->b+0x24 expected rc=1, got {p3.returncode}\n{p3.stderr}")
    d3 = verify_sanitized_reports(out3, expected_rc=1, label="s2_neg_subst")
    require(d3["cache_info"]["cache_hit"] is False, "cache must invalidate on source change")
    require(any(d["stage"] == "stage2_sdk_uses" for d in d3["blocking_diagnostics"]), "missing stage2_sdk_uses diagnostic")
    results.append({"case": "neg_5b2_a_to_b_object_substitution", "expected_rc": 1, "observed_rc": 1, "status": "pass"})

    # Revert -> clean pass (and cache hit again!)
    opt_daily.write_bytes(orig_daily)
    out3_rev = tmp / "s2_rev_subst"
    p3r = run_delta_cli([
        "--base-root", str(base),
        "--candidate-root", str(cand),
        "--platform", "win64",
        "--base-sha", b_sha,
        "--candidate-sha", c_sha,
        "--base-db", str(bdb),
        "--candidate-db", str(cdb),
        "--clang-extractor", str(extractor),
        "--require-uses",
        "--cache-dir", str(cache_dir),
        "--out-dir", str(out3_rev),
    ])
    require(p3r.returncode == 0, f"5B-2 revert expected rc=0, got {p3r.returncode}")
    verify_sanitized_reports(out3_rev, expected_rc=0, label="s2_rev_subst")
    results.append({"case": "revert_5b2_subst_pass", "expected_rc": 0, "observed_rc": 0, "status": "pass"})

    # 4. 5B-2 negative: unregistered daily.h consumer in worker.cpp -> rc=1, revert -> rc=0
    worker = cand / "mt/src/worker.cpp"
    orig_worker = worker.read_bytes()
    write_utf8_lf(
        worker,
        '#include "../sdk/include/mts_sdk/win64_v462_9281/daily.h"\n'
        "namespace mts {\n"
        "bool unreg(void* sys) {\n"
        "    void* sub = static_cast<char*>(sys) + mts::sdk::win64_v462_9281::daily::kGalObjValidReceiver.bytes();\n"
        "    void** vt = *reinterpret_cast<void***>(sub);\n"
        "    return reinterpret_cast<mts::sdk::win64_v462_9281::daily::GalObjValidFn>(\n"
        "        vt[mts::sdk::win64_v462_9281::daily::kGalObjValidSlot.slot()])(sub) != 0u;\n"
        "}\n"
        "int helper_extra(int x) { return x + 1; }\n"
        "} // namespace mts\n",
    )
    out4 = tmp / "s2_neg_unreg"
    p4 = run_delta_cli([
        "--base-root", str(base),
        "--candidate-root", str(cand),
        "--platform", "win64",
        "--base-sha", b_sha,
        "--candidate-sha", c_sha,
        "--base-db", str(bdb),
        "--candidate-db", str(cdb),
        "--clang-extractor", str(extractor),
        "--require-uses",
        "--cache-dir", str(cache_dir),
        "--out-dir", str(out4),
    ])
    require(p4.returncode == 1, f"5B-2 unregistered daily.h expected rc=1, got {p4.returncode}")
    d4 = verify_sanitized_reports(out4, expected_rc=1, label="s2_neg_unreg")
    require(
        any(d["code"] == "unregistered_interface_consumer" for d in d4["blocking_diagnostics"]),
        f"Expected unregistered_interface_consumer, got {d4['blocking_diagnostics']}",
    )
    results.append({"case": "neg_5b2_unregistered_daily_consumer", "expected_rc": 1, "observed_rc": 1, "status": "pass"})

    worker.write_bytes(orig_worker)
    out4_rev = tmp / "s2_rev_unreg"
    p4r = run_delta_cli([
        "--base-root", str(base),
        "--candidate-root", str(cand),
        "--platform", "win64",
        "--base-sha", b_sha,
        "--candidate-sha", c_sha,
        "--base-db", str(bdb),
        "--candidate-db", str(cdb),
        "--clang-extractor", str(extractor),
        "--require-uses",
        "--cache-dir", str(cache_dir),
        "--out-dir", str(out4_rev),
    ])
    require(p4r.returncode == 0, f"5B-2 unreg revert expected rc=0, got {p4r.returncode}")
    verify_sanitized_reports(out4_rev, expected_rc=0, label="s2_rev_unreg")
    results.append({"case": "revert_5b2_unreg_pass", "expected_rc": 0, "observed_rc": 0, "status": "pass"})

    # 5. Stage 2 anti-self-proof + governance cache invalidation: mutate opt_daily (a+0x24 -> b+0x24)
    # AND replace candidate check_sdk_uses.py with `sys.exit(0)` stub while cache is warm!
    uses_tool_p = cand / "mt/tools/check_sdk_uses.py"
    orig_uses_tool = uses_tool_p.read_bytes()
    write_utf8_lf(opt_daily, orig_daily.decode("utf-8").replace("a + 0x24", "b + 0x24"))
    write_utf8_lf(uses_tool_p, "import sys\nsys.exit(0)\n")
    out5 = tmp / "s2_anti_self_proof_stub_uses"
    p5 = run_delta_cli([
        "--base-root", str(base),
        "--candidate-root", str(cand),
        "--platform", "win64",
        "--base-sha", b_sha,
        "--candidate-sha", c_sha,
        "--base-db", str(bdb),
        "--candidate-db", str(cdb),
        "--clang-extractor", str(extractor),
        "--require-uses",
        "--cache-dir", str(cache_dir),
        "--out-dir", str(out5),
    ])
    require(p5.returncode == 1, f"Stage 2 stub check_sdk_uses expected rc=1, got {p5.returncode}\n{p5.stderr}")
    d5 = verify_sanitized_reports(out5, expected_rc=1, label="s2_stub_uses")
    require(d5["tool_behavior_diff"]["weakened_checker_detected"] is True, "expected weakened_checker_detected=True for stubbed check_sdk_uses.py")
    require(
        d5["disposition"] == "candidate_checker_weakened_or_bypassed",
        f"expected candidate_checker_weakened_or_bypassed, got {d5['disposition']}",
    )
    require(d5["cache_info"]["cache_hit"] is False, "governance change must invalidate Stage 2 cache")
    require(
        d5["cache_info"]["invalidation_reason"] == "governance_changed_full_replay_required",
        f"unexpected invalidation_reason={d5['cache_info']['invalidation_reason']}",
    )
    results.append({"case": "anti_self_proof_stub_sdk_uses_stage2", "expected_rc": 1, "observed_rc": 1, "status": "pass"})

    uses_tool_p.write_bytes(orig_uses_tool)
    opt_daily.write_bytes(orig_daily)

    # 6. Cache invalidation when compile_commands.json flags change (e.g. extra -D define)
    cdb_flags = tmp / "s2_cand_db_flags.json"
    cdb_entries = json.loads(cdb.read_text(encoding="utf-8"))
    c_flag_idx = cdb_entries[0]["arguments"].index("-c")
    cdb_entries[0]["arguments"].insert(c_flag_idx, "-DMTS_CACHE_KEY_PROBE=1")
    write_json_lf(cdb_flags, cdb_entries)
    out6 = tmp / "s2_cache_inv_flags"
    p6 = run_delta_cli([
        "--base-root", str(base),
        "--candidate-root", str(cand),
        "--platform", "win64",
        "--base-sha", b_sha,
        "--candidate-sha", c_sha,
        "--base-db", str(bdb),
        "--candidate-db", str(cdb_flags),
        "--clang-extractor", str(extractor),
        "--require-uses",
        "--cache-dir", str(cache_dir),
        "--out-dir", str(out6),
    ])
    require(p6.returncode == 0, f"Stage 2 compile flags change expected rc=0, got {p6.returncode}\n{p6.stderr}")
    d6 = verify_sanitized_reports(out6, expected_rc=0, label="s2_cache_inv_flags")
    require(d6["cache_info"]["cache_hit"] is False, "compile flag change must invalidate Stage 2 cache")
    require(d6["cache_info"]["cache_key"] != d1["cache_info"]["cache_key"], "compile flag change must produce distinct cache key")
    results.append({"case": "stage2_cache_invalidation_compile_flags", "expected_rc": 0, "observed_rc": 0, "status": "pass"})

    return results


def test_child_report_integrity_matrix(tmp: Path) -> List[Dict[str, Any]]:
    """Verify lost, empty, corrupt, contradictory, or target-incomplete child reports NEVER pass (rc=0)."""
    import contextlib
    import io
    from unittest.mock import patch

    if str(SCRIPTS_DIR) not in sys.path:
        sys.path.insert(0, str(SCRIPTS_DIR))
    import check_sdk_delta as delta  # type: ignore

    results: List[Dict[str, Any]] = []
    labels = {
        "check_offset_policy.py": "policy_delta.json",
        "diff_sdk_contracts.py": "abi_diff.json",
        "check_sdk_uses.py": "uses_delta.json",
    }
    db_path = tmp / "integrity_db.json"
    write_utf8_lf(db_path, "[]\n")

    def _run_probe(case_name: str, target_tool: str, child_rc: int, mode: str) -> int:
        out_d = tmp / f"integrity_{case_name}"
        out_d.mkdir(parents=True, exist_ok=True)

        def _fake_child(script: Path, args: Sequence[str], **kw: Any) -> subprocess.CompletedProcess[str]:
            rep_file = Path(args[args.index("--out-dir") + 1]) / labels[script.name]
            is_target = script.name == target_tool
            rc_out = child_rc if is_target else 0
            policy = script.name == "check_offset_policy.py"
            abi = script.name == "diff_sdk_contracts.py"
            mutation = mode if is_target else "control"
            blocked = mutation in ("blocked", "rc1_empty_diags", "contradict_rc0")
            doc: Dict[str, Any] = {
                "schema_version": 1, "exit_code": int(blocked),
                "status": ("fail" if policy else "blocked") if blocked else "pass",
            }
            diagnostics = [{"category": "injected", "code": "injected"}] if mutation in ("blocked", "contradict_rc0") else []
            if policy:
                totals = {key: {"total": 1} for key in ("old_allow", "new_allow", "base_actual", "cand_actual")}
                doc.update(totals=dict(totals, union_files=1), violations=diagnostics, violation_count=len(diagnostics))
            elif abi:
                paths = ["win64/v462_9281", "win64/v314_b9c5"]
                targets = {p: {"presence": "present_in_both", "target_path": p,
                               "blocking_count": 0, "blocking_diagnostics": []} for p in paths}
                doc.update(tool="mt/tools/diff_sdk_contracts.py", targets=targets, structural_errors=[],
                           blocking_diagnostics=diagnostics,
                           summary={"target_paths_union": paths, "structural_error_count": 0,
                                    "blocking_count": len(diagnostics)})
                if mutation == "missing_target":
                    targets.pop(paths.pop())
                elif mutation == "missing_coverage":
                    del doc["summary"]["target_paths_union"]
                elif mutation == "zero_targets":
                    doc["summary"]["target_paths_union"] = []
                elif mutation == "negative_structural":
                    doc["summary"]["structural_error_count"] = -1
            else:
                tracks = {key: {"base_count": 0, "cand_count": 0, "historical_unchanged": 0, "new_or_changed": 0}
                          for key in ("clang_address_escape_unknown", "legacy_ambiguous_review")}
                doc.update(tool="mt/tools/check_sdk_uses.py")
                exc = dict(doc, tracks=tracks, exceptions=[], exception_verification={
                    "verified_count": 0, "verified_evidence": [], "rejected_count": 0, "rejected_exceptions": []})
                if mutation == "exception_failure":
                    exc.update(status="blocked", exit_code=1)
                elif mutation == "exception_count":
                    exc["exception_verification"]["rejected_count"] = 1
                elif mutation == "empty_exception":
                    exc = {}
                elif mutation == "exception_tracks":
                    exc["tracks"]["legacy_ambiguous_review"]["base_count"] = 1
                write_json_lf(rep_file.parent / "exceptions_delta.json", exc)
                write_utf8_lf(rep_file.parent / "unresolved.csv", "track,delta_status,blocking\n")
                tu = {"base_disk_tus": 1, "base_db_tus": 1, "base_analyzed_ok_tus": 1, "base_failed_tus": 0,
                      "cand_disk_tus": 1, "cand_db_tus": 1, "cand_analyzed_ok_tus": 1, "cand_failed_tus": 0,
                      "missing_from_base_db": [], "missing_from_cand_db": [], "deleted_tus": [], "added_tus": [],
                      "uncovered_assembly": [], "compile_switch_deltas": []}
                if mutation == "no_units":
                    tu.clear()
                elif mutation == "zero_units":
                    tu.update(base_disk_tus=0, base_db_tus=0, base_analyzed_ok_tus=0)
                elif mutation == "missing_unit":
                    tu["missing_from_cand_db"] = ["missing.cpp"]
                elif mutation == "failed_unit":
                    tu.update(base_analyzed_ok_tus=0, base_failed_tus=1)
                elif mutation == "partial_analysis":
                    tu["cand_analyzed_ok_tus"] = 0
                if mutation == "exception_tracks":
                    tracks["legacy_ambiguous_review"]["base_count"] = 0
                doc.update(tu_completeness=tu, sdk_interfaces={}, unresolved_track_counts_separate=tracks,
                           dependency_discovery={"cand_tus_traced": 1, "unregistered_consumers": []},
                           blocking_count=len(diagnostics), blocking_diagnostics=diagnostics)
            if mutation == "empty_object":
                doc = {}
            elif mutation == "contradict_exit":
                doc["exit_code"] = 1
            elif mutation == "bool_exit":
                doc["exit_code"] = False
            elif mutation == "fail":
                doc["status"] = "blocked"
            elif mutation == "missing_schema":
                del doc["schema_version"]
            elif mutation == "missing_status":
                del doc["status"]
            elif mutation == "bad_count":
                (doc["summary"] if abi else doc)["violation_count" if policy else "blocking_count"] = False
            elif mutation == "count_mismatch":
                (doc["summary"] if abi else doc)["violation_count" if policy else "blocking_count"] = 1
            if mutation == "empty":
                write_utf8_lf(rep_file, "")
            elif mutation == "corrupt":
                write_utf8_lf(rep_file, "{broken json")
            elif mutation != "missing":
                write_json_lf(rep_file, doc)
            return subprocess.CompletedProcess([], rc_out, "", "probe stderr")

        with patch.object(delta, "_run_isolated_python", side_effect=_fake_child), \
             contextlib.redirect_stdout(io.StringIO()), \
             contextlib.redirect_stderr(io.StringIO()):
            rc = delta.main([
                "--base-root", str(REPO_ROOT),
                "--candidate-root", str(REPO_ROOT),
                "--platform", "win64",
                "--base-db", str(db_path),
                "--candidate-db", str(db_path),
                "--clang-extractor", str(Path(sys.executable)),
                "--require-uses",
                "--out-dir", str(out_d),
            ])
        verify_sanitized_reports(out_d, expected_rc=rc, label=f"integrity_{case_name}")
        return rc

    extras = {
        "diff_sdk_contracts.py": ("missing_target", "missing_coverage", "zero_targets", "negative_structural"),
        "check_sdk_uses.py": ("no_units", "zero_units", "missing_unit", "failed_unit", "partial_analysis",
                              "exception_failure", "empty_exception", "exception_count", "exception_tracks"),
    }
    for tool_name in labels:
        short = Path(tool_name).stem
        modes = ("missing", "empty", "corrupt", "empty_object", "contradict_exit", "fail",
                 "missing_schema", "missing_status", "bad_count", "count_mismatch", "bool_exit")
        # Mixed tool findings and infrastructure errors retain the blocking verdict.
        cases = [(0, "control", 0), (1, "blocked", 1), (0, "contradict_rc0", 1),
                 (1, "missing", 2), (2, "missing", 2),
                 (1, "rc1_empty_diags", 2)]
        cases.extend((0, mode, 2) for mode in modes + extras.get(tool_name, ()))
        for rc_val, mode, expected in cases:
            name = f"{short}_rc{rc_val}_{mode}"
            got = _run_probe(name, tool_name, rc_val, mode)
            require(got == expected, f"integrity {name}: expected {expected}, got {got}")
            results.append({"case": f"report_integrity_{name}", "expected_rc": expected, "observed_rc": got, "status": "pass"})
    return results


def test_ci_yml_contract() -> Dict[str, Any]:
    raw = CI_YML_PATH.read_bytes()
    require(not raw.startswith(b"\xef\xbb\xbf"), "ci.yml must not have UTF-8 BOM")
    require(b"\r" not in raw, "ci.yml must use LF line endings")
    text = raw.decode("utf-8")

    # No personal paths
    for needle in PERSONAL_PATH_NEEDLES:
        require(needle.lower() not in text.lower(), f"ci.yml leaked personal path {needle!r}")

    # Permissions: contents: read
    require(re.search(r"(?m)^permissions:\s*\n\s+contents:\s*read\s*$", text) is not None, "ci.yml missing top-level permissions: contents: read")

    # workflow_dispatch explicit base_sha and candidate_sha inputs
    require("workflow_dispatch:" in text, "ci.yml missing workflow_dispatch")
    require(re.search(r"(?m)^\s+base_sha:\s*$", text) is not None, "ci.yml missing workflow_dispatch.inputs.base_sha")
    require(re.search(r"(?m)^\s+candidate_sha:\s*$", text) is not None, "ci.yml missing workflow_dispatch.inputs.candidate_sha")

    # Both platforms invoke check_sdk_delta.py + Phase 5 unit tests
    for req in (
        "--platform win64",
        "--platform macos-arm64",
        "--resolve-event",
        "--require-uses",
        "--expected-checkout-sha",
        "mt/tools/test_phase5_offset_retirement.py",
        "mt/tools/test_offset_policy.py",
        "mt/tools/test_diff_sdk_contracts.py",
        ".github/Scripts/test_sdk_delta.py",
        "mt/tools/test_sdk_uses.py",
        "stellaris-sdk-phase5-delta-reports-win64",
        "stellaris-sdk-phase5-delta-reports-macos-arm64",
    ):
        require(req in text, f"ci.yml missing required token: {req!r}")

    # Check Phase 5B-3 step blocks specifically for trusted bootstrap (zero candidate fallback),
    # report completeness audit, anti-masking, no HEAD^, and strict upload error on missing files
    for marker, upload_marker, step_id in (
        (
            "Phase 5B-3 trusted-base SDK/ABI delta gate & test_sdk_uses (Windows x64)",
            "Upload Phase 5B-3 SDK/ABI delta reports (Windows x64)",
            "phase5b3_win64",
        ),
        (
            "Phase 5B-3 trusted-base SDK/ABI delta gate (macOS arm64)",
            "Upload Phase 5B-3 SDK/ABI delta reports (macOS arm64)",
            "phase5b3_macos",
        ),
    ):
        idx = text.find(marker)
        require(idx != -1, f"ci.yml missing step: {marker}")
        up_idx = text.find(upload_marker, idx)
        require(up_idx != -1, f"ci.yml missing upload step: {upload_marker}")
        step_chunk = text[idx:up_idx]
        upload_chunk = text[up_idx : up_idx + 450]
        require("Tee-Object" not in step_chunk, f"{marker}: forbidden Tee-Object pipe masking")
        require(re.search(r"\|\s*tee\b", step_chunk) is None, f"{marker}: forbidden tee pipe masking")
        require("HEAD^" not in step_chunk, f"{marker}: forbidden HEAD^ fallback")
        require("-I" in step_chunk and "-B" in step_chunk, f"{marker}: must isolate Python execution with -I -B")
        require("trusted_base_orchestrator_missing" in step_chunk, f"{marker}: must extract orchestrator from immutable base via git show and fail closed if missing")
        require("refusing candidate fallback" in step_chunk, f"{marker}: must refuse candidate fallback during bootstrap")
        require("stage2_uses/uses_delta.json" in step_chunk, f"{marker}: must audit stage report completeness inside workflow step")
        require("!cancelled()" in upload_chunk and f"steps.{step_id}.outcome != 'skipped'" in upload_chunk, f"{upload_marker}: upload step must check !cancelled() && steps.{step_id}.outcome != 'skipped'")
        require("if-no-files-found: error" in upload_chunk, f"{upload_marker}: upload step must enforce if-no-files-found: error")

    require("--stage2-only" in text, "ci.yml Phase 5B-3 steps should run test_sdk_delta.py --stage2-only --clang-extractor")

    # Verify untouched downstream security/signing jobs still exist
    for job_name in ("defender-scan-win64:", "supply-chain-security:", "signpath-test-signing:"):
        require(job_name in text, f"ci.yml missing required job {job_name}")

    return {"case": "ci_yml_static_contract", "expected_rc": 0, "observed_rc": 0, "status": "pass"}


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--clang-extractor", type=Path, default=None, help="Optional pinned mts_clang_extractor executable.")
    ap.add_argument("--stage2-only", action="store_true", help="Run only Stage 2 + cache + anti-self-proof tests (requires --clang-extractor).")
    ap.add_argument("--summary-json", type=Path, default=None, help="Optional deterministic JSON summary output path.")
    args = ap.parse_args(argv)

    if args.stage2_only and args.clang_extractor is None:
        ap.error("--stage2-only requires --clang-extractor")

    results: List[Dict[str, Any]] = []
    try:
        with tempfile.TemporaryDirectory(prefix="mts_sdk_delta_test_") as tmp_s:
            tmp = Path(tmp_s)
            if not args.stage2_only:
                for fmt in ("sha256", "sha1"):
                    results.extend(test_git_events_for_format(tmp, fmt))
                results.extend(test_child_report_integrity_matrix(tmp))
                results.extend(test_real_repo_scenarios(tmp))
            if args.clang_extractor is not None:
                ext = args.clang_extractor.resolve()
                require(ext.is_file(), f"--clang-extractor does not exist: {ext}")
                results.extend(test_stage2_and_cache(tmp, ext))
            else:
                results.append({"case": "stage2_and_cache_suite", "expected_rc": 0, "observed_rc": 0, "status": "skipped_no_extractor"})
        if not args.stage2_only:
            results.append(test_ci_yml_contract())
    except CheckFailure as exc:
        print(f"[FAIL] {exc}", file=sys.stderr)
        return 1

    passed = sum(1 for r in results if r["status"] == "pass")
    skipped = sum(1 for r in results if r["status"].startswith("skipped"))
    summary = {
        "schema_version": 1,
        "suite": ".github/Scripts/test_sdk_delta.py",
        "optimize_flag_O": bool(sys.flags.optimize),
        "total_cases": len(results),
        "passed": passed,
        "skipped": skipped,
        "failed": 0,
        "cases": results,
    }
    if args.summary_json is not None:
        write_json_lf(Path(args.summary_json), summary)

    print(
        f"[PASS] test_sdk_delta.py passed: {passed}/{len(results)} cases "
        f"(skipped={skipped}, -O={bool(sys.flags.optimize)})"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
