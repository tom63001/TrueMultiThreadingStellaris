#!/usr/bin/env python3
"""Phase 5 Card 5B-3: Trusted-base SDK/ABI delta orchestrator & Git event resolver.

Pure Python 3 standard-library tool (zero external pip dependencies, zero game binary,
cross-platform Windows + macOS, compatible with Git SHA-256 and SHA-1 repositories).

Two modes:
  1. Unified delta check (primary CLI):
       check_sdk_delta.py --base-root <B> --candidate-root <C>
                          --platform <win64|macos-arm64> --out-dir <O>
                          [--base-sha <hex>] [--candidate-sha <hex>] [--head-sha <hex>]
                          [--event-name <str>] [--base-db <compile_commands.json>]
                          [--candidate-db <compile_commands.json>]
                          [--clang-extractor <exe>] [--resource-dir <dir>]
                          [--require-uses] [--cache-dir <dir>]
                          [--exceptions-file <path>] [--allow-equal-commits]
                          [--target <id>] [--module <mod>]

  2. Git event & trusted-base resolution (--resolve-event):
       check_sdk_delta.py --resolve-event
                          --event-name <pull_request|push|workflow_dispatch>
                          --event-path <json> --repo-root <dir>
                          --base-worktree-out <dir> --out-dir <dir>
                          [--fetch-missing] [--remote <name>]
                          [--base-sha <hex>] [--candidate-sha <hex>]
                          [--allow-equal-commits]

Invariants:
  - Always executes check_offset_policy.py, diff_sdk_contracts.py, and check_sdk_uses.py
    FROM THE TRUSTED BASE TREE (--base-root) in isolated `python -I -B` subprocesses with
    sanitized environment (PYTHONPATH removed, PYTHONNOUSERSITE=1).
  - If --base-root lacks any required Phase 5 tool, fails closed (rc=2,
    `trusted_base_tool_missing`); never runs candidate's script as sole judge.
  - When any governed tool, policy, receipt, or workflow file differs between base and
    candidate, performs dual replay (base checkers + isolated candidate checkers +
    candidate regression fixtures) and fails closed (rc=1,
    `candidate_checker_weakened_or_bypassed`) if a base checker fails while candidate
    checker passes.
  - Always writes sanitized, deterministic (no wall-clock timestamps, no personal paths,
    UTF-8 no BOM, LF) `delta_summary.json` and `delta_report.md` into `--out-dir`,
    including on rc=1 and rc=2 failures.
  - Explicitly records `remote_branch_protection: "unverified_offline"`.

Exit codes:
  0: Pass (zero blocking regressions or weakened checkers).
  1: Blocking regression, policy/contract/use violation, weakened checker, or failed
     candidate regression fixture.
  2: Invalid input, Git event/ref verification failure, missing trusted base tool,
     missing required DB/extractor, or tool execution error.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
from typing import Any, Dict, List, Mapping, Optional, Sequence, Set, Tuple

SCHEMA_VERSION = 1
TOOL_ID = ".github/Scripts/check_sdk_delta.py"

VALID_PLATFORMS: Tuple[str, ...] = ("win64", "macos-arm64")
VALID_EVENTS: Tuple[str, ...] = ("pull_request", "push", "workflow_dispatch")

PLATFORM_TARGETS: Dict[str, List[str]] = {
    "win64": ["win64/v462_9281", "win64/v314_b9c5"],
    "macos-arm64": ["macos_arm64/v462_9281"],
}

# Required Phase 5 checker scripts that MUST exist in the trusted base tree ($B).
REQUIRED_BASE_TOOLS: Tuple[str, ...] = (
    "mt/tools/check_offset_policy.py",
    "mt/tools/diff_sdk_contracts.py",
    "mt/tools/check_sdk_uses.py",
)

# Governance, tool, policy, workflow, regression-test, and baseline files monitored for dual replay.
# `mt/sdk/evidence/**` is also hashed dynamically across the union of both trees.
GOVERNED_FILES: Tuple[str, ...] = (
    "mt/tools/audit_raw_offsets.py",
    "mt/tools/validate_abi.py",
    "mt/tools/generate_sdk.py",
    "mt/tools/diff_abi.py",
    "mt/tools/diff_sdk_contracts.py",
    "mt/tools/check_offset_policy.py",
    "mt/tools/check_sdk_uses.py",
    "mt/tools/sdk_use_reviews.json",
    "mt/tools/verify_sdk_interfaces.py",
    "mt/tools/sdk_interface_headers.py",
    "mt/tools/reconcile_verifiers.py",
    "mt/tools/test_phase5_offset_retirement.py",
    "mt/tools/test_offset_policy.py",
    "mt/tools/test_diff_sdk_contracts.py",
    "mt/tools/test_sdk_uses.py",
    ".github/Scripts/check_sdk_delta.py",
    ".github/Scripts/test_sdk_delta.py",
    ".github/workflows/ci.yml",
    "mt/abi/census_baseline.json",
)

# Candidate regression fixtures grouped by affected governance domain.
# Note: Dual replay of ALL base vs candidate checkers ALWAYS runs whenever any governed file
# changes; scoping regression fixtures by affected domain prevents redundant 3-minute replays
# of unrelated suites while still testing every changed checker/policy/workflow domain.
FIXTURE_OFFSET_RETIREMENT: Tuple[str, Tuple[str, ...], bool] = ("mt/tools/test_phase5_offset_retirement.py", (), False)
FIXTURE_OFFSET_POLICY: Tuple[str, Tuple[str, ...], bool] = ("mt/tools/test_offset_policy.py", ("--skip-history",), False)
FIXTURE_ABI_CONTRACTS: Tuple[str, Tuple[str, ...], bool] = ("mt/tools/test_diff_sdk_contracts.py", (), False)
FIXTURE_SDK_USES: Tuple[str, Tuple[str, ...], bool] = ("mt/tools/test_sdk_uses.py", (), True)

CANDIDATE_REGRESSION_FIXTURES: Tuple[Tuple[str, Tuple[str, ...], bool], ...] = (
    FIXTURE_OFFSET_RETIREMENT,
    FIXTURE_OFFSET_POLICY,
    FIXTURE_ABI_CONTRACTS,
    FIXTURE_SDK_USES,
)

OFFSET_POLICY_GOV_FILES: Set[str] = {
    "mt/tools/audit_raw_offsets.py",
    "mt/tools/check_offset_policy.py",
    "mt/tools/test_phase5_offset_retirement.py",
    "mt/tools/test_offset_policy.py",
    "mt/abi/census_baseline.json",
}
ABI_CONTRACT_GOV_FILES: Set[str] = {
    "mt/tools/validate_abi.py",
    "mt/tools/generate_sdk.py",
    "mt/tools/diff_abi.py",
    "mt/tools/diff_sdk_contracts.py",
    "mt/tools/verify_sdk_interfaces.py",
    "mt/tools/sdk_interface_headers.py",
    "mt/tools/reconcile_verifiers.py",
    "mt/tools/test_diff_sdk_contracts.py",
}
SDK_USES_GOV_FILES: Set[str] = {
    "mt/tools/sdk_use_reviews.json",
    "mt/tools/check_sdk_uses.py",
    "mt/tools/test_sdk_uses.py",
}
ORCHESTRATOR_GOV_FILES: Set[str] = {
    ".github/Scripts/check_sdk_delta.py",
    ".github/Scripts/test_sdk_delta.py",
    ".github/workflows/ci.yml",
}


def _select_candidate_regression_fixtures(
    changed_gov: Sequence[str],
) -> List[Tuple[str, Tuple[str, ...], bool]]:
    """Select candidate regression fixtures matching the changed governance domain(s)."""
    selected: List[Tuple[str, Tuple[str, ...], bool]] = []
    seen: Set[str] = set()

    def _add(item: Tuple[str, Tuple[str, ...], bool]) -> None:
        if item[0] not in seen:
            seen.add(item[0])
            selected.append(item)

    changed_set = set(changed_gov)
    if changed_set & ORCHESTRATOR_GOV_FILES:
        for item in CANDIDATE_REGRESSION_FIXTURES:
            _add(item)
        return selected

    if changed_set & OFFSET_POLICY_GOV_FILES:
        _add(FIXTURE_OFFSET_RETIREMENT)
        _add(FIXTURE_OFFSET_POLICY)
    if (changed_set & ABI_CONTRACT_GOV_FILES) or any(
        rel.startswith("mt/sdk/evidence/") for rel in changed_set
    ):
        _add(FIXTURE_ABI_CONTRACTS)
    if changed_set & SDK_USES_GOV_FILES:
        _add(FIXTURE_SDK_USES)

    # Safety fallback: if an unrecognized governed path changed, run all fixtures.
    if not selected and changed_set:
        for item in CANDIDATE_REGRESSION_FIXTURES:
            _add(item)
    return selected

SHA_HEX_RE = re.compile(r"^(?:[0-9a-fA-F]{40}|[0-9a-fA-F]{64})$")
SHA1_HEX_RE = re.compile(r"^[0-9a-fA-F]{40}$")
SHA256_HEX_RE = re.compile(r"^[0-9a-fA-F]{64}$")

SENSITIVE_PATH_PATTERNS: Tuple[re.Pattern[str], ...] = (
    re.compile(r"(?i)[A-Za-z]:\\[Uu]sers\\[^\\\"\s']+"),
    re.compile(r"(?i)[A-Za-z]:/[Uu]sers/[^/\"\s']+"),
    re.compile(r"(?i)/Users/[^/\"\s']+"),
    re.compile(r"(?i)/home/[^/\"\s']+"),
    re.compile(r"(?i)[A-Za-z]:\\PycharmProjects\\[^\\\"\s']*"),
    re.compile(r"(?i)[A-Za-z]:/PycharmProjects/[^/\"\s']*"),
    re.compile(r"(?i)[A-Za-z]:\\SteamLibrary\\[^\\\"\s']*"),
    re.compile(r"(?i)[A-Za-z]:/SteamLibrary/[^/\"\s']*"),
    re.compile(r"(?i)[A-Za-z]:\\Users\\[^\\\"\s']*"),
    re.compile(r"(?i)[A-Za-z]:\\AppData\\[^\\\"\s']*"),
    re.compile(r"(?i)[A-Za-z]:/AppData/[^/\"\s']*"),
)

ABS_DRIVE_RE = re.compile(r"(?i)(?<![A-Za-z0-9_])[A-Za-z]:[\\/][^\s\"'<>|]+")
SOURCE_TREE_DIRS: Tuple[str, ...] = ("mt/src", "mt/sdk", "mt/abi")
CACHE_OUTPUT_FILES: Tuple[str, ...] = ("uses_delta.json", "unresolved.csv", "exceptions_delta.json")


class DeltaInputError(RuntimeError):
    """Fail-closed exit code 2 condition with structured diagnostic code."""

    def __init__(self, code: str, message: str, *, stage: str = "input", file_label: str = "") -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.stage = stage
        self.file_label = file_label


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_text(text: str) -> str:
    return _sha256_bytes(text.encode("utf-8"))


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            chunk = f.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _format_json(obj: Any) -> str:
    return json.dumps(obj, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def _write_utf8_lf(path: Path, text: str) -> None:
    norm = text.replace("\r\n", "\n").replace("\r", "\n")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(norm.encode("utf-8"))


def _write_atomic_text(path: Path, text: str) -> None:
    norm = text.replace("\r\n", "\n").replace("\r", "\n")
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_suffix(path.suffix + ".tmp")
    tmp_path.write_bytes(norm.encode("utf-8"))
    os.replace(tmp_path, path)


def _read_json_strict(path: Path, label: str) -> Any:
    if not path.is_file():
        raise DeltaInputError("missing_input", f"Missing required JSON file: {label}", file_label=label)
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise DeltaInputError("unreadable_input", f"Cannot read {label}: {type(exc).__name__}", file_label=label) from exc
    if raw.startswith(b"\xef\xbb\xbf"):
        raise DeltaInputError("invalid_encoding_bom", f"Unexpected UTF-8 BOM in {label}", file_label=label)
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise DeltaInputError("invalid_utf8", f"Invalid UTF-8 in {label}: {exc.reason}", file_label=label) from exc
    try:
        return json.loads(text)
    except json.JSONDecodeError as exc:
        raise DeltaInputError(
            "malformed_json",
            f"Malformed JSON in {label} at line {exc.lineno} col {exc.colno}: {exc.msg}",
            file_label=label,
        ) from exc


def _validate_child_contract(label: str, doc: Dict[str, Any]) -> None:
    """Check schema v1 before diagnostics and summary fields are dereferenced."""
    policy = label == "policy_delta.json"
    abi = label == "abi_diff.json"
    if not (policy or abi or label in ("uses_delta.json", "exceptions_delta.json")):
        return  # Regression summaries have their own validators.

    def require(ok: bool, field: str) -> None:
        if not ok:
            raise ValueError(field)

    def field(obj: dict, name: str, kind: type) -> Any:
        value = obj.get(name)
        require(type(value) is kind, name)
        return value

    def count(obj: dict, name: str) -> int:
        n = field(obj, name, int)
        require(n >= 0, name)
        return n

    def records(obj: dict, name: str, counts: dict, counter: str) -> list:
        rows = field(obj, name, list)
        require(all(isinstance(row, dict) for row in rows), name)
        require(count(counts, counter) == len(rows), counter)
        return rows

    require(count(doc, "schema_version") == 1, "schema_version")
    rc = count(doc, "exit_code")
    require(rc in (0, 1), "exit_code")
    failure = "fail" if policy else "blocked"
    require(doc.get("status") == (failure if rc else "pass"), "status/exit_code")
    if policy:
        violations = records(doc, "violations", doc, "violation_count")
        require(bool(violations) == bool(rc), "violations/exit_code")
        totals = field(doc, "totals", dict)
        count(totals, "union_files")
        for key in ("old_allow", "new_allow", "base_actual", "cand_actual"):
            count(field(totals, key, dict), "total")
        return

    tool = "diff_sdk_contracts" if abi else "check_sdk_uses"
    require(doc.get("tool") == f"mt/tools/{tool}.py", "tool")
    if label != "exceptions_delta.json":
        summary = field(doc, "summary", dict) if abi else doc
        blocking = records(doc, "blocking_diagnostics", summary, "blocking_count")
        require(bool(blocking) == bool(rc), "blocking_diagnostics/exit_code")
    if abi:
        require(not records(doc, "structural_errors", summary, "structural_error_count"), "structural_errors")
        paths = field(summary, "target_paths_union", list)
        targets = field(doc, "targets", dict)
        require(sorted(targets) == sorted(p for p in paths if isinstance(p, str))
                and len(paths) == len(targets), "target_paths_union/targets")
        for path, target in targets.items():
            require(isinstance(target, dict) and target.get("target_path") == path, "target_path")
            require(target.get("presence") in ("present_in_both", "first_time_evidence", "target_removed"), "presence")
            diagnostics = records(target, "blocking_diagnostics", target, "blocking_count")
            require(not diagnostics or bool(rc), f"{path}.blocking_count")
        return

    uses = label == "uses_delta.json"
    tracks = field(doc, "unresolved_track_counts_separate" if uses else "tracks", dict)
    require(set(tracks) == {"clang_address_escape_unknown", "legacy_ambiguous_review"}, "tracks")
    for key in tracks:
        track = field(tracks, key, dict)
        if uses:
            require(set(track) == {"base_count", "cand_count", "historical_unchanged", "new_or_changed"}, key)
        historical = count(track, "historical_unchanged")
        require(historical <= count(track, "base_count")
                and historical + count(track, "new_or_changed") == count(track, "cand_count"), key)
    if not uses:
        verification = field(doc, "exception_verification", dict)
        verified = records(verification, "verified_evidence", verification, "verified_count")
        rejected = records(verification, "rejected_exceptions", verification, "rejected_count")
        require(not rejected or bool(rc), "rejected_count")
        consumed = {key: 0 for key in tracks}
        for row in field(doc, "exceptions", list):
            require(isinstance(row, dict) and field(row, "track", str) in tracks, "exceptions.track")
            budget = count(row, "count")
            require(budget > 0, "exceptions.count")
            if field(row, "blocking", bool):
                require(bool(rc) and row.get("delta_status") == "new_or_changed", "exceptions.blocking")
                used = budget
            else:
                used = count(row, "consumed_count")
                require(bool(verified) and 0 < used <= budget and
                        row.get("delta_status") == "new_or_changed_covered_by_exception", "exceptions.consumed_count")
            consumed[row["track"]] += used
        for key, total in consumed.items():
            require(total == tracks[key]["new_or_changed"], f"{key}.new_or_changed")
        return

    field(doc, "sdk_interfaces", dict)  # macOS can have no handwritten interfaces.
    tu = field(doc, "tu_completeness", dict)
    for side in ("base", "cand"):
        disk = count(tu, side + "_disk_tus")
        db = count(tu, side + "_db_tus")
        ok = count(tu, side + "_analyzed_ok_tus")
        failed = count(tu, side + "_failed_tus")
        missing = field(tu, f"missing_from_{side}_db", list)
        require(ok + failed == db, f"{side}_analyzed_ok_tus/failed_tus")
        if not rc:
            require(disk == db == ok > 0 and not missing, f"{side} TU coverage")
    for name in ("deleted_tus", "added_tus", "uncovered_assembly", "compile_switch_deltas"):
        field(tu, name, list)
    require(not tu["deleted_tus"] or bool(rc), "deleted_tus")
    dep = field(doc, "dependency_discovery", dict)
    require(count(dep, "cand_tus_traced") == tu["cand_db_tus"], "cand_tus_traced")
    require(not field(dep, "unregistered_consumers", list) or bool(rc), "unregistered_consumers")


def _read_child_report_strict(path: Path, label: str) -> Tuple[Optional[Dict[str, Any]], Optional[str], str]:
    """Strictly read a required JSON report produced by a child checker subprocess."""
    if not path.is_file():
        return None, "missing_stage_report", f"Required stage report {label} is missing."
    try:
        raw = path.read_bytes()
    except OSError as exc:
        return None, "corrupt_stage_report", f"Cannot read stage report {label}: {type(exc).__name__}."
    if not raw or not raw.strip():
        return None, "empty_stage_report", f"Required stage report {label} is empty."
    if raw.startswith(b"\xef\xbb\xbf"):
        raw = raw[3:]
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        return None, "corrupt_stage_report", f"Stage report {label} is not valid UTF-8: {exc.reason}."
    try:
        doc = json.loads(text)
    except json.JSONDecodeError as exc:
        return None, "corrupt_stage_report", f"Stage report {label} is malformed JSON (line {exc.lineno} col {exc.colno})."
    if not isinstance(doc, dict):
        return None, "corrupt_stage_report", f"Stage report {label} must be a JSON object."
    try:
        _validate_child_contract(label, doc)
    except ValueError as exc:
        return None, "contradictory_stage_report", f"Stage report {label} has missing or inconsistent {exc}."
    return doc, None, ""


def _read_json_optional(path: Path) -> Optional[Any]:
    if not path.is_file():
        return None
    try:
        raw = path.read_bytes()
        if raw.startswith(b"\xef\xbb\xbf"):
            raw = raw[3:]
        return json.loads(raw.decode("utf-8", errors="replace"))
    except (OSError, json.JSONDecodeError):
        return None


def _sanitize_text(text: Any, path_replacements: Sequence[Tuple[Path, str]] = ()) -> str:
    out = str(text)
    for root_p, label in path_replacements:
        variants: Set[str] = set()
        for cand in (root_p,):
            s = str(cand)
            if s:
                variants.add(s)
                variants.add(cand.as_posix())
            try:
                res = cand.resolve()
                variants.add(str(res))
                variants.add(res.as_posix())
            except OSError:
                pass
        # Handle macOS /private/tmp <-> /tmp and /private/var <-> /var symlink aliases
        extra_aliases: Set[str] = set()
        for v in list(variants):
            vp = v.replace("\\", "/")
            if vp.startswith("/private/tmp/"):
                extra_aliases.add("/tmp/" + vp[len("/private/tmp/") :])
            elif vp.startswith("/tmp/"):
                extra_aliases.add("/private/tmp/" + vp[len("/tmp/") :])
            elif vp.startswith("/private/var/"):
                extra_aliases.add("/var/" + vp[len("/private/var/") :])
            elif vp.startswith("/var/"):
                extra_aliases.add("/private/var/" + vp[len("/var/") :])
        variants.update(extra_aliases)
        for v in sorted(variants, key=len, reverse=True):
            if v:
                out = out.replace(v + "\\", label + "/")
                out = out.replace(v + "/", label + "/")
                out = out.replace(v, label)
    out = out.replace("\\", "/")
    for pat in SENSITIVE_PATH_PATTERNS:
        out = pat.sub("<external_path>", out)
    # Catch remaining absolute Windows paths (e.g., temp dirs outside Users/PycharmProjects)
    def _scrub_drive(match: re.Match[str]) -> str:
        tok = match.group(0)
        if tok.startswith(("<", "http:", "https:")):
            return tok
        return "<external_path>"

    out = ABS_DRIVE_RE.sub(_scrub_drive, out)
    return out


def _sanitize_obj(obj: Any, path_replacements: Sequence[Tuple[Path, str]] = ()) -> Any:
    if isinstance(obj, str):
        return _sanitize_text(obj, path_replacements)
    if isinstance(obj, dict):
        return {str(k): _sanitize_obj(v, path_replacements) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_sanitize_obj(x, path_replacements) for x in obj]
    if isinstance(obj, tuple):
        return [_sanitize_obj(x, path_replacements) for x in obj]
    return obj


def _sanitized_env() -> Dict[str, str]:
    """Build a minimal isolated environment for subprocess checker execution."""
    env: Dict[str, str] = {}
    for k, v in os.environ.items():
        if k.upper() in ("PYTHONPATH", "PYTHONSTARTUP", "PYTHONHOME", "PYTHONUSERBASE"):
            continue
        env[k] = v
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["PYTHONNOUSERSITE"] = "1"
    env["PYTHONUTF8"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    return env


def _run_isolated_python(
    script_path: Path,
    args: Sequence[str],
    *,
    cwd: Path,
    timeout_sec: int = 300,
) -> subprocess.CompletedProcess[str]:
    cmd = [sys.executable, "-I", "-B", str(script_path), *args]
    return subprocess.run(
        cmd,
        cwd=str(cwd),
        env=_sanitized_env(),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout_sec,
        check=False,
    )


def _run_git(repo_root: Path, args: Sequence[str], *, check: bool = False) -> subprocess.CompletedProcess[str]:
    cmd = ["git", "-C", str(repo_root), *args]
    proc = subprocess.run(
        cmd,
        env=_sanitized_env(),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    if check and proc.returncode != 0:
        raise DeltaInputError(
            "git_command_failed",
            f"git {' '.join(args)} failed (rc={proc.returncode}): {proc.stderr.strip()[:400]}",
            stage="git_event",
        )
    return proc


def _detect_object_format(repo_root: Path) -> str:
    proc = _run_git(repo_root, ["rev-parse", "--show-object-format"])
    if proc.returncode == 0:
        fmt = proc.stdout.strip().lower()
        if fmt in ("sha1", "sha256"):
            return fmt
    # Fallback: infer from HEAD length if present
    head_p = _run_git(repo_root, ["rev-parse", "--verify", "HEAD"])
    if head_p.returncode == 0:
        h = head_p.stdout.strip()
        if SHA256_HEX_RE.match(h):
            return "sha256"
        if SHA1_HEX_RE.match(h):
            return "sha1"
    return "sha256"


def _expected_sha_len(obj_format: str) -> int:
    return 64 if obj_format == "sha256" else 40


def _validate_explicit_sha(
    raw_sha: Any,
    *,
    label: str,
    obj_format: Optional[str] = None,
    allow_zero_code: Optional[str] = None,
) -> str:
    if not isinstance(raw_sha, str) or not raw_sha.strip():
        code = allow_zero_code if allow_zero_code else "invalid_commit_sha"
        raise DeltaInputError(
            code,
            f"Missing or empty {label}; an explicit hex commit SHA is required (moving branches and HEAD^ are forbidden).",
            stage="git_event",
        )
    sha = raw_sha.strip().lower()
    if not SHA_HEX_RE.match(sha):
        raise DeltaInputError(
            "invalid_commit_sha",
            f"Invalid {label} {sha!r}: must be a 40-hex (SHA-1) or 64-hex (SHA-256) commit SHA (no branch names or HEAD^).",
            stage="git_event",
        )
    if obj_format is not None:
        exp_len = _expected_sha_len(obj_format)
        if len(sha) != exp_len:
            raise DeltaInputError(
                "commit_sha_format_mismatch",
                f"{label} length {len(sha)} does not match repository object format {obj_format} (expected {exp_len} hex chars).",
                stage="git_event",
            )
    if set(sha) == {"0"}:
        code = allow_zero_code if allow_zero_code else "zero_commit_sha"
        raise DeltaInputError(
            code,
            f"{label} is all-zero ({sha}); cannot derive a trusted delta base.",
            stage="git_event",
        )
    return sha


def _read_commit_header_parents(repo_root: Path, rev: str) -> Tuple[str, List[str]]:
    """Resolve commit SHA and read its true parent SHAs directly from the immutable commit object.

    Unlike `git rev-list --parents`, `git cat-file -p <sha>` ignores `.git/shallow` grafts so
    merge-commit parent verification remains exact on shallow (`fetch-depth: 1`) CI checkouts.
    """
    rev_proc = _run_git(repo_root, ["rev-parse", "--verify", f"{rev}^{{commit}}"], check=True)
    commit_sha = rev_proc.stdout.strip().lower()
    if not SHA_HEX_RE.match(commit_sha):
        raise DeltaInputError("missing_head_commit", f"Unable to resolve commit {rev!r}.", stage="git_event")
    cat_proc = _run_git(repo_root, ["cat-file", "-p", commit_sha], check=True)
    parents: List[str] = []
    for line in cat_proc.stdout.splitlines():
        if line == "":
            break
        if line.startswith("parent "):
            p_sha = line[len("parent ") :].strip().lower()
            if SHA_HEX_RE.match(p_sha):
                parents.append(p_sha)
    return commit_sha, parents


def _is_shallow_repo(repo_root: Path) -> bool:
    proc = _run_git(repo_root, ["rev-parse", "--is-shallow-repository"])
    return proc.returncode == 0 and proc.stdout.strip().lower() == "true"


def _commit_exists(repo_root: Path, sha: str) -> bool:
    proc = _run_git(repo_root, ["cat-file", "-e", f"{sha}^{{commit}}"])
    return proc.returncode == 0


def _ensure_commit_present(
    repo_root: Path,
    sha: str,
    *,
    role: str,
    fetch_missing: bool,
    remote: str,
) -> bool:
    """Return True if fetched from remote, False if already present locally."""
    if _commit_exists(repo_root, sha):
        return False
    if fetch_missing:
        _run_git(repo_root, ["fetch", "--no-tags", "--depth=1", remote, sha])
        if _commit_exists(repo_root, sha):
            return True
    shallow = _is_shallow_repo(repo_root)
    if role == "base":
        code = "shallow_history_missing_base" if shallow else "missing_base_commit"
    else:
        code = "shallow_history_missing_candidate" if shallow else "missing_candidate_commit"
    raise DeltaInputError(
        code,
        f"{role.capitalize()} commit {sha} is not present locally (shallow={shallow}, fetch_missing={fetch_missing}).",
        stage="git_event",
    )


def _safe_extract_tar_bytes(tar_bytes: bytes, dest_dir: Path) -> None:
    """Extract a `git archive` tar stream safely, rejecting traversal and escaping links."""
    dest_root = dest_dir.resolve()
    with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:") as tf:
        deferred_links: List[Tuple[tarfile.TarInfo, Path]] = []
        for member in tf.getmembers():
            raw_name = member.name
            if not raw_name or "\x00" in raw_name:
                raise DeltaInputError("unsafe_archive_member", f"Invalid tar member name: {raw_name!r}", stage="git_event")
            norm = raw_name.replace("\\", "/")
            if norm.startswith("/") or (len(norm) >= 2 and norm[1] == ":"):
                raise DeltaInputError("unsafe_archive_member", f"Absolute tar member path: {raw_name!r}", stage="git_event")
            parts = [p for p in norm.split("/") if p not in ("", ".")]
            if any(p == ".." for p in parts):
                raise DeltaInputError("unsafe_archive_member", f"Traversal tar member path: {raw_name!r}", stage="git_event")
            if member.ischr() or member.isblk() or member.isfifo():
                raise DeltaInputError("unsafe_archive_member", f"Device/FIFO tar member forbidden: {raw_name!r}", stage="git_event")
            target_path = (dest_root / Path(*parts)).resolve() if parts else dest_root
            if target_path != dest_root and dest_root not in target_path.parents:
                raise DeltaInputError("unsafe_archive_member", f"Escaping tar member path: {raw_name!r}", stage="git_event")
            if member.issym() or member.islnk():
                link_raw = (member.linkname or "").replace("\\", "/")
                if not link_raw or "\x00" in link_raw or link_raw.startswith("/") or (len(link_raw) >= 2 and link_raw[1] == ":"):
                    raise DeltaInputError("unsafe_archive_member", f"Unsafe tar link target: {raw_name!r}", stage="git_event")
                base_dir = target_path.parent if member.issym() else dest_root
                link_target = (base_dir / Path(*link_raw.split("/"))).resolve()
                if link_target != dest_root and dest_root not in link_target.parents:
                    raise DeltaInputError("unsafe_archive_member", f"Escaping tar link target: {raw_name!r}", stage="git_event")
                deferred_links.append((member, target_path))
                continue
            if target_path == dest_root:
                continue
            if member.isdir():
                target_path.mkdir(parents=True, exist_ok=True)
            elif member.isfile():
                target_path.parent.mkdir(parents=True, exist_ok=True)
                src = tf.extractfile(member)
                if src is None:
                    raise DeltaInputError("archive_extract_failed", f"Failed to read tar member: {raw_name}", stage="git_event")
                with src, target_path.open("wb") as out_f:
                    shutil.copyfileobj(src, out_f, length=256 * 1024)
                if os.name != "nt" and (member.mode & 0o111):
                    os.chmod(target_path, 0o755)
        for member, target_path in deferred_links:
            target_path.parent.mkdir(parents=True, exist_ok=True)
            if target_path.exists() or target_path.is_symlink():
                target_path.unlink()
            link_raw = member.linkname.replace("\\", "/")
            if member.issym():
                try:
                    os.symlink(link_raw, target_path)
                except OSError:
                    src = (target_path.parent / Path(*link_raw.split("/"))).resolve()
                    if src.is_file():
                        shutil.copy2(src, target_path)
            else:
                src = (dest_root / Path(*link_raw.split("/"))).resolve()
                if src.is_file():
                    shutil.copy2(src, target_path)


def _extract_commit_tree(repo_root: Path, sha: str, dest_dir: Path) -> None:
    repo_res = repo_root.resolve()
    dest_res = dest_dir.resolve()
    if dest_res == repo_res or dest_res in repo_res.parents or repo_res in dest_res.parents:
        raise DeltaInputError(
            "unsafe_base_worktree_out",
            "--base-worktree-out must be strictly disjoint from --repo-root.",
            stage="git_event",
        )
    if dest_res.exists():
        shutil.rmtree(dest_res)
    dest_res.mkdir(parents=True, exist_ok=True)

    proc = subprocess.run(
        ["git", "-C", str(repo_res), "archive", "--format=tar", sha],
        env=_sanitized_env(),
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        err = proc.stderr.decode("utf-8", errors="replace").strip()[:400]
        raise DeltaInputError(
            "git_archive_failed",
            f"git archive {sha} failed (rc={proc.returncode}): {err}",
            stage="git_event",
        )
    _safe_extract_tar_bytes(proc.stdout, dest_res)


def _build_rerun_command(
    *,
    platform: str,
    base_sha: str,
    candidate_sha: str,
    event_name: str,
    require_uses: bool,
    target: Optional[str],
    module: Optional[str],
    has_uses_inputs: bool,
    allow_equal_commits: bool = False,
) -> str:
    parts = [
        "py -3.11 -B .github/Scripts/check_sdk_delta.py",
        "--base-root <base-root>",
        "--candidate-root <candidate-root>",
        f"--platform {platform}",
        "--out-dir <out-dir>",
    ]
    if base_sha:
        parts.append(f"--base-sha {base_sha}")
    if candidate_sha:
        parts.append(f"--candidate-sha {candidate_sha}")
    if event_name:
        parts.append(f"--event-name {event_name}")
    if has_uses_inputs:
        parts.extend([
            "--base-db <base-compile-commands.json>",
            "--candidate-db <candidate-compile-commands.json>",
            "--clang-extractor <mts_clang_extractor>",
        ])
    if require_uses:
        parts.append("--require-uses")
    if allow_equal_commits:
        parts.append("--allow-equal-commits")
    if target:
        parts.append(f"--target {target}")
    if module:
        parts.append(f"--module {module}")
    return " ".join(parts)


def _render_markdown_report(summary: Dict[str, Any]) -> str:
    lines: List[str] = [
        "# SDK/ABI Delta Check Report (Phase 5B-3)",
        "",
        f"- **Verdict**: `{summary['verdict'].upper()}` (return code `{summary['return_code']}`)",
        f"- **Disposition**: `{summary['disposition']}`",
        f"- **Event**: `{summary.get('event_name') or 'manual'}` | **Platform**: `{summary.get('platform') or 'n/a'}`",
        f"- **Targets**: `{', '.join(summary.get('targets') or []) or 'none'}`",
        f"- **Base SHA**: `{summary.get('base_sha') or 'unspecified'}`",
        f"- **Candidate SHA**: `{summary.get('candidate_sha') or 'unspecified'}`",
        f"- **Head SHA**: `{summary.get('head_sha') or 'unspecified'}`",
        f"- **Remote Branch Protection**: `{summary.get('remote_branch_protection', 'unverified_offline')}`",
        "",
    ]

    counts = summary.get("counts") or {}
    if counts:
        lines.extend([
            "## Summary Counts (Old -> New)",
            "",
            "| Metric | Base / Old | Candidate / New | Delta / Note |",
            "|---|---:|---:|---|",
        ])
        op = counts.get("offset_policy") or {}
        if op:
            lines.append(
                f"| Offset Allowlist Total | {op.get('old_allow_total', '-')} | "
                f"{op.get('new_allow_total', '-')} | violations={op.get('violation_count', 0)} |"
            )
            lines.append(
                f"| Offset Actual Total | {op.get('base_actual_total', '-')} | "
                f"{op.get('cand_actual_total', '-')} | surplus={op.get('old_surplus', '-')} -> {op.get('new_surplus', '-')} |"
            )
        ad = counts.get("abi_diff") or {}
        if ad:
            lines.append(
                f"| ABI Contract Blocking Diagnostics | - | {ad.get('blocking_count', '-')} | "
                f"non_blocking_layout={ad.get('non_blocking_layout_findings', 0)} |"
            )
        su = counts.get("sdk_uses") or {}
        if su and su.get("status") != "skipped_not_provided":
            lines.append(
                f"| SDK Uses Blocking Diagnostics | - | {su.get('blocking_count', '-')} | "
                f"unregistered={su.get('unregistered_consumers_count', 0)} |"
            )
            iface_cnt = su.get("sdk_interfaces_checked_count")
            if isinstance(iface_cnt, int):
                iface_note = (
                    f"domains={', '.join(su.get('sdk_interfaces_checked') or [])}"
                    if iface_cnt > 0
                    else "0 handwritten SDK interface domains checked (TU completeness does not imply handwritten SDK interface coverage)"
                )
                lines.append(
                    f"| SDK Handwritten Interface Domains Checked | - | {iface_cnt} | {iface_note} |"
                )
            esc = su.get("clang_address_escape_unknown") or {}
            amb = su.get("legacy_ambiguous_review") or {}
            lines.append(
                f"| Unresolved Track: `clang_address_escape_unknown` | {esc.get('base_count', '-')} | "
                f"{esc.get('cand_count', '-')} | new_or_changed={esc.get('new_or_changed', 0)} (separate) |"
            )
            lines.append(
                f"| Unresolved Track: `legacy_ambiguous_review` | {amb.get('base_count', '-')} | "
                f"{amb.get('cand_count', '-')} | new_or_changed={amb.get('new_or_changed', 0)} (separate) |"
            )
        lines.append("")

    stages = summary.get("stages") or {}
    if stages:
        lines.extend([
            "## Stage Execution",
            "",
            "| Stage | Status | Return Code | Notes |",
            "|---|---|---:|---|",
        ])
        for sname, sdata in sorted(stages.items()):
            note = str(sdata.get("note", "")).replace("|", "\\|").replace("\n", " ")
            lines.append(f"| `{sname}` | `{sdata.get('status', '-')}` | {sdata.get('return_code', '-')} | {note} |")
        lines.append("")

    affected_mods = summary.get("affected_modules") or []
    lines.append(f"## Affected Modules: `{', '.join(affected_mods) if affected_mods else 'none'}`")
    lines.append("")

    bdiags = summary.get("blocking_diagnostics") or []
    if bdiags:
        lines.extend([
            "## Blocking Diagnostics",
            "",
            "| Stage | Code | Target | Location | Module | Message |",
            "|---|---|---|---|---|---|",
        ])
        for d in bdiags:
            loc = d.get("file") or "-"
            if d.get("line"):
                loc = f"{loc}:{d['line']}"
                if d.get("col"):
                    loc = f"{loc}:{d['col']}"
            msg = str(d.get("message", "")).replace("|", "\\|").replace("\n", " ")
            lines.append(
                f"| `{d.get('stage', '-')}` | `{d.get('code', '-')}` | `{d.get('target') or '-'}` | "
                f"`{loc}` | `{d.get('affected_module') or '-'}` | {msg} |"
            )
        lines.append("")

    preserved = summary.get("preserved_non_blocking_findings") or []
    if preserved:
        lines.extend([
            "## Preserved Non-Blocking Findings",
            "",
            "| Target | Semantic ID | Category | Blocking | Blocks Codegen |",
            "|---|---|---|---|---|",
        ])
        for p in preserved:
            lines.append(
                f"| `{p.get('target_path', '-')}` | `{p.get('semantic_id', '-')}` | "
                f"`{p.get('category', '-')}` | `{p.get('blocking', False)}` | `{p.get('blocks_codegen', False)}` |"
            )
        lines.append("")

    tbd = summary.get("tool_behavior_diff") or {}
    if tbd:
        lines.extend([
            "## Anti-Self-Proof & Dual Replay",
            "",
            f"- **Governance Changed**: `{tbd.get('governance_changed', False)}`",
            f"- **Weakened Checker Detected**: `{tbd.get('weakened_checker_detected', False)}`",
            f"- **Changed Governed Files**: `{', '.join(tbd.get('changed_files') or []) or 'none'}`",
        ])
        dr = tbd.get("dual_replay_results") or []
        if dr:
            lines.extend([
                "",
                "| Tool | Base RC | Candidate RC | Behavior Diff | Weakened |",
                "|---|---:|---:|---|---|",
            ])
            for r in dr:
                lines.append(
                    f"| `{r['tool']}` | {r['base_rc']} | {r['candidate_rc']} | "
                    f"`{r['behavior_diff']}` | `{r['weakened']}` |"
                )
        fx = tbd.get("candidate_regression_fixtures") or []
        if fx:
            lines.extend([
                "",
                "| Candidate Regression Fixture | RC | Status |",
                "|---|---:|---|",
            ])
            for f in fx:
                lines.append(f"| `{f['fixture']}` | {f['return_code']} | `{f['status']}` |")
        lines.append("")

    ci = summary.get("cache_info") or {}
    if ci:
        lines.extend([
            "## Stage 2 Cache Info",
            "",
            f"- **Enabled**: `{ci.get('enabled', False)}` | **Cache Hit**: `{ci.get('cache_hit', False)}` | "
            f"**Full Replay Required**: `{ci.get('full_replay_required', True)}`",
            f"- **Cache Key**: `{ci.get('cache_key') or 'none'}`",
            f"- **Invalidation Reason**: `{ci.get('invalidation_reason') or 'none'}`",
            "",
        ])

    ev = summary.get("evidence") or {}
    if ev:
        lines.extend([
            "## Evidence Scope",
            "",
            f"- **Offline Source/Policy/ABI**: `{ev.get('offline_delta', 'unknown')}`",
            f"- **Hosted GitHub Actions Runner**: `{ev.get('hosted_ci', 'unverified_offline')}`",
            f"- **Live Game Verification**: `{ev.get('live_game', 'not_run')}`",
            f"- **Remote Branch Protection**: `{summary.get('remote_branch_protection', 'unverified_offline')}`",
            "",
        ])

    lines.extend([
        "## Rerun Command",
        "",
        "```text",
        summary.get("rerun_command") or "",
        "```",
        "",
    ])
    return "\n".join(lines)


def _write_reports(
    out_dir: Path,
    summary: Dict[str, Any],
    path_replacements: Sequence[Tuple[Path, str]],
) -> None:
    sanitized = _sanitize_obj(summary, path_replacements)
    md_text = _sanitize_text(_render_markdown_report(sanitized), path_replacements)
    out_dir.mkdir(parents=True, exist_ok=True)
    _write_utf8_lf(out_dir / "delta_summary.json", _format_json(sanitized))
    _write_utf8_lf(out_dir / "delta_report.md", md_text)


def _hash_tree_files(root: Path, subdirs: Sequence[str]) -> Tuple[str, Dict[str, str]]:
    h = hashlib.sha256()
    file_hashes: Dict[str, str] = {}
    for sub in sorted(subdirs):
        base = root / sub
        if not base.exists():
            continue
        for p in sorted(base.rglob("*"), key=lambda x: x.as_posix()):
            if not p.is_file():
                continue
            rel = p.relative_to(root).as_posix()
            # Skip generated scratch/cache dirs if ever present
            if "/__pycache__/" in rel or rel.endswith(".pyc"):
                continue
            digest = _sha256_file(p)
            file_hashes[rel] = digest
            h.update(f"{rel}:{digest}\n".encode("utf-8"))
    return h.hexdigest(), file_hashes


def _collect_governed_digests(base_root: Path, cand_root: Path) -> Tuple[List[str], Dict[str, Dict[str, Optional[str]]]]:
    governed: Set[str] = set(GOVERNED_FILES)
    for root in (base_root, cand_root):
        ev_dir = root / "mt" / "sdk" / "evidence"
        if ev_dir.is_dir():
            for p in ev_dir.rglob("*"):
                if p.is_file():
                    governed.add(p.relative_to(root).as_posix())

    digests: Dict[str, Dict[str, Optional[str]]] = {}
    changed: List[str] = []
    for rel in sorted(governed):
        bp = base_root / rel
        cp = cand_root / rel
        bd = _sha256_file(bp) if bp.is_file() else None
        cd = _sha256_file(cp) if cp.is_file() else None
        digests[rel] = {"base_sha256": bd, "candidate_sha256": cd}
        if bd != cd:
            changed.append(rel)
    return changed, digests


def _compute_compile_flags_digest(db_path: Path) -> str:
    data = _read_json_strict(db_path, db_path.name)
    if not isinstance(data, list):
        raise DeltaInputError("invalid_compile_db", f"compile_commands.json must be a JSON array: {db_path.name}")
    norm_entries: List[str] = []
    for e in data:
        if not isinstance(e, dict):
            continue
        f_val = str(e.get("file", "")).replace("\\", "/")
        # Normalize to repo-relative suffix from mt/ onward for determinism across temp checkouts
        idx = f_val.lower().find("/mt/")
        rel_f = f_val[idx + 1 :] if idx >= 0 else Path(f_val).name
        if isinstance(e.get("arguments"), list):
            cmd_str = " ".join(str(x) for x in e["arguments"])
        else:
            cmd_str = str(e.get("command", ""))
        # Strip concrete checkout path prefixes (Windows & POSIX) while keeping flags & defines intact
        cmd_norm = re.sub(r"[A-Za-z]:[\\/][^\s\"']+", "<path>", cmd_str)
        cmd_norm = re.sub(r"/(?:Users|home|tmp|var/folders|private/var)/[^\s\"']+", "<path>", cmd_norm)
        cmd_norm = cmd_norm.replace("\\", "/")
        norm_entries.append(f"{rel_f}::{cmd_norm}")
    norm_entries.sort()
    return _sha256_text("\n".join(norm_entries))


def _derive_module(file_path: str) -> str:
    norm = file_path.replace("\\", "/")
    if norm.startswith("mt/src/"):
        return Path(norm).stem
    if "/mts_sdk/" in norm:
        return Path(norm).stem
    if norm.startswith("mt/abi/"):
        return "abi"
    if norm.startswith("mt/tools/"):
        return "tools"
    if norm.startswith(".github/"):
        return "ci"
    return ""


def _parse_policy_diagnostics(doc: Optional[Dict[str, Any]]) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    diags: List[Dict[str, Any]] = []
    counts: Dict[str, Any] = {}
    if not isinstance(doc, dict):
        return diags, counts
    totals = doc.get("totals") or {}
    counts = {
        "status": doc.get("status", "unknown"),
        "union_files": totals.get("union_files"),
        "old_allow_total": (totals.get("old_allow") or {}).get("total"),
        "new_allow_total": (totals.get("new_allow") or {}).get("total"),
        "base_actual_total": (totals.get("base_actual") or {}).get("total"),
        "cand_actual_total": (totals.get("cand_actual") or {}).get("total"),
        "old_surplus": totals.get("old_surplus"),
        "new_surplus": totals.get("new_surplus"),
        "violation_count": doc.get("violation_count", 0),
    }
    for v in doc.get("violations") or []:
        if not isinstance(v, dict):
            continue
        f_str = str(v.get("file") or "")
        line_val = v.get("line") if isinstance(v.get("line"), int) else None
        col_val = v.get("col") if isinstance(v.get("col"), int) else None
        diags.append({
            "stage": "stage1_offset_policy",
            "code": str(v.get("code") or "policy_violation"),
            "target": str(v.get("target") or ""),
            "file": f_str,
            "line": line_val,
            "col": col_val,
            "affected_module": _derive_module(f_str),
            "message": str(v.get("detail") or ""),
        })
    return diags, counts


def _split_location(loc: str) -> Tuple[str, Optional[int], Optional[int]]:
    if not loc:
        return "", None, None
    s = loc.replace("\\", "/")
    m = re.match(r"^(.*?):(\d+):(\d+)$", s)
    if m:
        return m.group(1), int(m.group(2)), int(m.group(3))
    m2 = re.match(r"^(.*?):(\d+)$", s)
    if m2:
        return m2.group(1), int(m2.group(2)), None
    return s, None, None


def _parse_abi_diff(doc: Optional[Dict[str, Any]], platform: str) -> Tuple[List[Dict[str, Any]], Dict[str, Any], List[Dict[str, Any]]]:
    diags: List[Dict[str, Any]] = []
    counts: Dict[str, Any] = {}
    preserved: List[Dict[str, Any]] = []
    if not isinstance(doc, dict):
        return diags, counts, preserved

    summary = doc.get("summary") or {}
    counts = {
        "status": doc.get("status", "unknown"),
        "targets_union": summary.get("target_paths_union") or [],
        "blocking_count": summary.get("blocking_count", 0),
        "structural_error_count": summary.get("structural_error_count", 0),
        "non_blocking_layout_findings": summary.get("non_blocking_layout_findings", 0),
        "affected_consumers": summary.get("affected_consumers") or [],
    }
    for se in doc.get("structural_errors") or []:
        f_str, ln, col = _split_location(str(se.get("location") or ""))
        diags.append({
            "stage": "stage1_abi_diff",
            "code": str(se.get("category") or "structural_error"),
            "target": "",
            "file": f_str,
            "line": ln,
            "col": col,
            "affected_module": _derive_module(f_str),
            "message": str(se.get("message") or ""),
        })
    for bd in doc.get("blocking_diagnostics") or []:
        f_str, ln, col = _split_location(str(bd.get("location") or ""))
        cons = bd.get("affected_consumers") or []
        mod = _derive_module(f_str) or (_derive_module(cons[0]) if cons else "")
        diags.append({
            "stage": "stage1_abi_diff",
            "code": str(bd.get("category") or "abi_blocking"),
            "target": str(bd.get("target_path") or ""),
            "file": f_str,
            "line": ln,
            "col": col,
            "affected_module": mod,
            "message": str(bd.get("summary") or ""),
        })

    # Collect preserved non-blocking findings (e.g. macOS CShip / CStarbase unverified_or_missing)
    targets_map = doc.get("targets") or {}
    for tpath, tdata in sorted(targets_map.items()):
        bc = ((tdata.get("layout_diff") or {}).get("base_to_candidate") or {}).get("raw_diff_abi") or {}
        for f in bc.get("findings") or []:
            if not f.get("blocking"):
                preserved.append({
                    "target_path": tpath,
                    "semantic_id": str(f.get("semantic_id") or ""),
                    "category": str(f.get("category") or ""),
                    "blocking": False,
                    "blocks_codegen": bool(f.get("blocks_codegen", False)),
                })
        if platform == "macos-arm64" and tpath == "macos_arm64/v462_9281":
            # Ensure non-verified records from candidate_self are visible if B->C raw findings absent
            if not bc.get("findings"):
                c_self = (tdata.get("layout_diff") or {}).get("candidate_self") or {}
                for nv in c_self.get("non_verified_records") or []:
                    preserved.append({
                        "target_path": tpath,
                        "semantic_id": str(nv.get("semantic_id") or ""),
                        "category": str(nv.get("status") or "unverified_or_missing"),
                        "blocking": False,
                        "blocks_codegen": True,
                    })
    return diags, counts, preserved


def _parse_uses_delta(doc: Optional[Dict[str, Any]]) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    diags: List[Dict[str, Any]] = []
    counts: Dict[str, Any] = {}
    if not isinstance(doc, dict):
        return diags, counts

    tracks = doc.get("unresolved_track_counts_separate") or {}
    dep = doc.get("dependency_discovery") or {}
    ifaces_map = doc.get("sdk_interfaces") if isinstance(doc.get("sdk_interfaces"), dict) else {}
    iface_names = sorted(str(k) for k in ifaces_map.keys())
    counts = {
        "status": doc.get("status", "unknown"),
        "blocking_count": doc.get("blocking_count", 0),
        "unregistered_consumers_count": len(dep.get("unregistered_consumers") or []),
        "sdk_interfaces_checked_count": len(iface_names),
        "sdk_interfaces_checked": iface_names,
        "clang_address_escape_unknown": tracks.get("clang_address_escape_unknown") or {},
        "legacy_ambiguous_review": tracks.get("legacy_ambiguous_review") or {},
        "tu_completeness": doc.get("tu_completeness") or {},
    }
    for d in doc.get("blocking_diagnostics") or []:
        if not isinstance(d, dict):
            continue
        f_str = str(d.get("file") or d.get("tu") or "")
        ln = d.get("line") if isinstance(d.get("line"), int) else (d.get("new_line") if isinstance(d.get("new_line"), int) else None)
        col = d.get("col") if isinstance(d.get("col"), int) else (d.get("new_col") if isinstance(d.get("new_col"), int) else None)
        mod = str(d.get("module") or "") or _derive_module(f_str)
        diags.append({
            "stage": "stage2_sdk_uses",
            "code": str(d.get("category") or "uses_blocking"),
            "target": str(d.get("target_id") or ""),
            "file": f_str,
            "line": ln,
            "col": col,
            "affected_module": mod,
            "message": str(d.get("message") or ""),
        })
    return diags, counts


STAGE_INFRA_ERROR_CODES: Set[str] = {
    "offset_policy_error",
    "abi_diff_error",
    "sdk_uses_error",
    "missing_stage_report",
    "empty_stage_report",
    "corrupt_stage_report",
    "contradictory_stage_report",
    "missing_platform_target_coverage",
    "candidate_checker_error",
}


def _normalize_target_id_to_path(target_id: str) -> str:
    tid = target_id.strip()
    if "/" in tid:
        return tid
    if tid.startswith("win64_"):
        return "win64/" + tid[len("win64_") :]
    if tid.startswith("macos_arm64_"):
        return "macos_arm64/" + tid[len("macos_arm64_") :]
    return tid


def _verify_stage_integrity(
    *,
    stage_name: str,
    tool_rel: str,
    child_rc: int,
    doc: Optional[Dict[str, Any]],
    err_code: Optional[str],
    err_msg: str,
    parsed_diags: Sequence[Dict[str, Any]],
    stderr_text: str,
    replacements: Sequence[Tuple[Path, str]],
    platform: str,
    target_filter: Optional[str] = None,
    stage_dir: Optional[Path] = None,
) -> Tuple[str, List[Dict[str, Any]], bool]:
    """Enforce fail-closed child exit-code, report completeness, target coverage, and consistency."""
    extra_diags: List[Dict[str, Any]] = []
    infra_error = False

    def _add(code: str, msg: str, *, file_rel: str = tool_rel, is_infra: bool = True) -> None:
        nonlocal infra_error
        if is_infra:
            infra_error = True
        extra_diags.append({
            "stage": stage_name,
            "code": code,
            "target": "",
            "file": file_rel,
            "line": None,
            "col": None,
            "affected_module": "tools",
            "message": _sanitize_text(msg, replacements),
        })

    if doc is None:
        _add(err_code or "missing_stage_report", err_msg or f"Stage {stage_name} failed to produce its JSON report (rc={child_rc}).")
    else:
        if doc["exit_code"] != child_rc:
            _add("contradictory_stage_report", f"{stage_name} exit_code differs from process rc={child_rc}.")
        if stage_name == "stage1_abi_diff":
            required = ([_normalize_target_id_to_path(target_filter)] if target_filter
                        else PLATFORM_TARGETS[platform])
            missing = sorted(set(required) - set(doc["summary"]["target_paths_union"]))
            if missing:
                _add("missing_platform_target_coverage", f"Missing {platform} target(s): {missing}.")
        if stage_name == "stage2_sdk_uses" and stage_dir is not None:
            exc, code, msg = _read_child_report_strict(stage_dir / "exceptions_delta.json", "exceptions_delta.json")
            if exc is None:
                _add(code or "missing_stage_report", msg, file_rel="stage2_uses/exceptions_delta.json")
            else:
                tracks = doc["unresolved_track_counts_separate"]
                if exc["exit_code"] != child_rc or any(
                    exc["tracks"][name][key] != value
                    for name, track in tracks.items() for key, value in track.items()
                ):
                    _add("contradictory_stage_report", "exceptions_delta.json disagrees with uses_delta.json on exit_code or tracks.",
                         file_rel="stage2_uses/exceptions_delta.json")
            csv_p = stage_dir / "unresolved.csv"
            if not csv_p.is_file() or not csv_p.stat().st_size:
                _add("missing_stage_report" if not csv_p.is_file() else "empty_stage_report",
                     "Stage 2 sibling artifact unresolved.csv is missing or empty.", file_rel="stage2_uses/unresolved.csv")
            else:
                expected = {(name, key): track[key] for name, track in doc["unresolved_track_counts_separate"].items()
                            for key in ("historical_unchanged", "new_or_changed")}
                try:
                    with csv_p.open(encoding="utf-8", newline="") as stream:
                        reader = csv.DictReader(stream, strict=True)
                        if not {"track", "delta_status", "blocking"}.issubset(reader.fieldnames or []):
                            raise ValueError("header")
                        for row in reader:
                            expected[row["track"], row["delta_status"]] -= 1
                            if row["blocking"] not in ("true", "false") or (not child_rc and row["blocking"] == "true"):
                                raise ValueError("blocking")
                    if any(expected.values()):
                        raise ValueError("counts")
                except (OSError, KeyError, ValueError, csv.Error):
                    _add("contradictory_stage_report", "Invalid unresolved.csv or inconsistent track counts.",
                         file_rel="stage2_uses/unresolved.csv")

    if child_rc not in (0, 1):
        err_key = {
            "stage1_offset_policy": "offset_policy_error",
            "stage1_abi_diff": "abi_diff_error",
            "stage2_sdk_uses": "sdk_uses_error",
        }.get(stage_name, f"{stage_name}_error")
        _add(err_key, stderr_text.strip()[:400] or f"{tool_rel} exited rc={child_rc}")
    elif child_rc == 1 and not parsed_diags and not extra_diags:
        _add(
            "stage_nonzero_without_diagnostics",
            f"{tool_rel} exited rc=1 without emitting any blocking diagnostics in its report.",
            is_infra=False,
        )

    if infra_error:
        status = "error"
    elif child_rc == 1 or parsed_diags or extra_diags:
        status = "blocked"
    else:
        status = "pass"
    return status, extra_diags, infra_error


def _fixture_summary_flag(rel_fix: str) -> str:
    if rel_fix == "mt/tools/test_phase5_offset_retirement.py":
        return "--out-json"
    return "--summary-json"


def _verify_fixture_structured_summary(
    rel_fix: str,
    summary_path: Path,
) -> Tuple[bool, str, Dict[str, Any]]:
    """Validate structured JSON summary produced by an official Phase 5 regression suite.

    Replaces brittle stdout `[PASS]` substring matching (which falsely rejected unittest-based
    `test_sdk_uses.py` while still defeating top-level `sys.exit(0)` stubs, silenced/empty suites,
    and skipped-out runs).
    """
    doc, err_code, err_msg = _read_child_report_strict(summary_path, f"{Path(rel_fix).stem}_summary.json")
    if doc is None:
        return False, f"fixture_summary_invalid:{err_code or 'missing'} ({err_msg})", {}

    if rel_fix == "mt/tools/test_phase5_offset_retirement.py":
        live_ok = isinstance(doc.get("live_working_tree_check"), dict) and doc["live_working_tree_check"].get("status") == "pass" and doc["live_working_tree_check"].get("errors") == 0
        pol_ok = doc.get("real_baseline_policy_check") == "pass"
        neg_muts = doc.get("negative_mutations")
        neg_cnt = len(neg_muts) if isinstance(neg_muts, (list, dict)) else 0
        ok = doc.get("mode") == "default_no_git" and pol_ok and live_ok and neg_cnt >= 3
        meta = {"mode": doc.get("mode"), "policy": doc.get("real_baseline_policy_check"), "negative_mutations": neg_cnt}
        return ok, ("ok" if ok else f"unexpected 5A-1 summary: {meta}"), meta

    if rel_fix == "mt/tools/test_offset_policy.py":
        total = doc.get("total_fixtures")
        passed = doc.get("passed")
        skipped = doc.get("skipped", 0)
        fixtures = doc.get("fixtures")
        ok = (
            doc.get("status") == "pass"
            and isinstance(total, int)
            and isinstance(passed, int)
            and isinstance(skipped, int)
            and total >= 35
            and passed >= 35
            and skipped <= 1
            and (passed + skipped) == total
            and isinstance(fixtures, list)
            and len(fixtures) == total
        )
        meta = {"total": total, "passed": passed, "skipped": skipped, "status": doc.get("status")}
        return ok, ("ok" if ok else f"unexpected 5A-2 summary: {meta}"), meta

    if rel_fix == "mt/tools/test_diff_sdk_contracts.py":
        total = doc.get("total_fixtures")
        passed = doc.get("passed")
        failed = doc.get("failed")
        fixtures = doc.get("fixtures")
        ok = (
            doc.get("suite") == "mt/tools/test_diff_sdk_contracts.py"
            and isinstance(total, int)
            and total >= 15
            and passed == total
            and failed == 0
            and isinstance(fixtures, list)
            and len(fixtures) == total
        )
        meta = {"total": total, "passed": passed, "failed": failed}
        return ok, ("ok" if ok else f"unexpected 5B-1 summary: {meta}"), meta

    if rel_fix == "mt/tools/test_sdk_uses.py":
        tests_run = doc.get("tests_run")
        failures = doc.get("failures")
        errors = doc.get("errors")
        cases = doc.get("cases")
        ok = (
            doc.get("tool") == "mt/tools/test_sdk_uses.py"
            and doc.get("passed") is True
            and isinstance(tests_run, int)
            and tests_run >= 15
            and failures == 0
            and errors == 0
            and isinstance(cases, list)
            and len(cases) >= 15
        )
        meta = {"tests_run": tests_run, "failures": failures, "errors": errors, "cases": len(cases) if isinstance(cases, list) else 0}
        return ok, ("ok" if ok else f"unexpected 5B-2 summary: {meta}"), meta

    return False, f"unrecognized_fixture_schema:{rel_fix}", {}


def _summarize_tool_output(tool_name: str, doc: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    if not isinstance(doc, dict):
        return {"report_present": False}
    if tool_name == "check_offset_policy.py":
        return {
            "report_present": True,
            "status": doc.get("status"),
            "violation_count": doc.get("violation_count"),
            "violation_codes": sorted({str(v.get("code", "")) for v in (doc.get("violations") or []) if isinstance(v, dict)}),
        }
    if tool_name == "diff_sdk_contracts.py":
        s = doc.get("summary") or {}
        return {
            "report_present": True,
            "status": doc.get("status"),
            "blocking_count": s.get("blocking_count"),
            "structural_error_count": s.get("structural_error_count"),
            "non_blocking_layout_findings": s.get("non_blocking_layout_findings"),
        }
    if tool_name == "check_sdk_uses.py":
        return {
            "report_present": True,
            "status": doc.get("status"),
            "blocking_count": doc.get("blocking_count"),
            "blocking_categories": sorted({str(d.get("category", "")) for d in (doc.get("blocking_diagnostics") or []) if isinstance(d, dict)}),
        }
    return {"report_present": True}


def _check_cache(
    cache_dir: Path,
    cache_key: str,
    dest_dir: Path,
) -> Tuple[bool, str]:
    entry_dir = cache_dir / cache_key
    meta_path = entry_dir / "meta.json"
    if not meta_path.is_file():
        return False, "cache_miss"
    try:
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return False, "cache_corrupt_meta"
    if meta.get("cache_key") != cache_key:
        return False, "cache_key_mismatch"
    file_shas = meta.get("output_sha256")
    if not isinstance(file_shas, dict):
        return False, "cache_missing_file_digests"
    for fname in CACHE_OUTPUT_FILES:
        src = entry_dir / fname
        expected_sha = file_shas.get(fname)
        if not src.is_file() or not expected_sha or _sha256_file(src) != expected_sha:
            return False, f"cache_digest_mismatch:{fname}"
    dest_dir.mkdir(parents=True, exist_ok=True)
    for fname in CACHE_OUTPUT_FILES:
        shutil.copy2(entry_dir / fname, dest_dir / fname)
    return True, "none"


def _store_cache(
    cache_dir: Path,
    cache_key: str,
    key_components: Dict[str, Any],
    src_dir: Path,
) -> None:
    if not all((src_dir / fname).is_file() for fname in CACHE_OUTPUT_FILES):
        return
    entry_dir = cache_dir / cache_key
    tmp_dir = cache_dir / f".tmp_{cache_key}_{os.getpid()}"
    if tmp_dir.exists():
        shutil.rmtree(tmp_dir)
    tmp_dir.mkdir(parents=True, exist_ok=True)
    file_shas: Dict[str, str] = {}
    for fname in CACHE_OUTPUT_FILES:
        dst = tmp_dir / fname
        shutil.copy2(src_dir / fname, dst)
        file_shas[fname] = _sha256_file(dst)
    meta = {
        "schema_version": SCHEMA_VERSION,
        "cache_key": cache_key,
        "key_components": key_components,
        "output_sha256": file_shas,
    }
    _write_utf8_lf(tmp_dir / "meta.json", _format_json(meta))
    if entry_dir.exists():
        shutil.rmtree(entry_dir)
    os.replace(tmp_dir, entry_dir)


def run_resolve_event(args: argparse.Namespace) -> int:
    out_dir = Path(args.out_dir).resolve()
    repo_root = Path(args.repo_root).resolve()
    base_out = Path(args.base_worktree_out).resolve()
    event_name = str(args.event_name or "").strip()
    replacements: List[Tuple[Path, str]] = [
        (repo_root, "<repo>"),
        (base_out, "<base-worktree>"),
        (out_dir, "<out-dir>"),
    ]
    base_sha = ""
    cand_sha = ""
    head_sha = ""
    fetched_base = False
    fetched_cand = False
    unshallowed_for_ancestry = False

    try:
        if event_name not in VALID_EVENTS:
            raise DeltaInputError(
                "unsupported_event",
                f"Unsupported event name {event_name!r}; expected one of {VALID_EVENTS}.",
                stage="git_event",
            )
        if not repo_root.is_dir():
            raise DeltaInputError("missing_repo_root", "Repository root does not exist.", stage="git_event")

        obj_format = _detect_object_format(repo_root)
        event_data: Dict[str, Any] = {}
        if args.event_path:
            raw_ev = _read_json_strict(Path(args.event_path).resolve(), "event.json")
            if not isinstance(raw_ev, dict):
                raise DeltaInputError("invalid_event_json", "GitHub event payload must be a JSON object.", stage="git_event")
            event_data = raw_ev

        checkout_head, checkout_parents = _read_commit_header_parents(repo_root, "HEAD")
        head_sha = checkout_head
        non_ancestor_override_used = False

        # Bind actual checkout HEAD strictly to expected event checkout SHA (--expected-checkout-sha
        # or GITHUB_SHA from runner environment) when provided.
        raw_expected_checkout = (
            args.expected_checkout_sha
            if (getattr(args, "expected_checkout_sha", None) and str(args.expected_checkout_sha).strip())
            else os.environ.get("GITHUB_SHA", "")
        )
        expected_checkout_sha = ""
        if isinstance(raw_expected_checkout, str) and raw_expected_checkout.strip():
            expected_checkout_sha = _validate_explicit_sha(
                raw_expected_checkout, label="GITHUB_SHA/expected_checkout_sha", obj_format=obj_format
            )
            if checkout_head != expected_checkout_sha:
                raise DeltaInputError(
                    "checkout_sha_mismatch",
                    f"Checkout HEAD {checkout_head} does not match expected event SHA {expected_checkout_sha}.",
                    stage="git_event",
                )

        def _verify_ancestry(anc_base: str, anc_cand: str, label_prefix: str) -> None:
            nonlocal unshallowed_for_ancestry
            anc = _run_git(repo_root, ["merge-base", "--is-ancestor", anc_base, anc_cand])
            if anc.returncode != 0 and _is_shallow_repo(repo_root):
                if args.fetch_missing:
                    # A shallow `--depth=1` fetch grafts `base_sha` and `cand_sha` separately,
                    # disconnecting multi-commit ancestry. Unshallow to verify true lineage.
                    unsh = _run_git(repo_root, ["fetch", "--no-tags", "--unshallow", args.remote])
                    if unsh.returncode == 0:
                        unshallowed_for_ancestry = True
                        anc = _run_git(repo_root, ["merge-base", "--is-ancestor", anc_base, anc_cand])
                if anc.returncode != 0 and _is_shallow_repo(repo_root):
                    raise DeltaInputError(
                        "shallow_history_missing_base",
                        f"Shallow clone cannot verify ancestry between {label_prefix} base {anc_base} and candidate {anc_cand}.",
                        stage="git_event",
                    )
            if anc.returncode != 0:
                raise DeltaInputError(
                    "non_ancestor_history_rewrite",
                    f"{label_prefix} base {anc_base} is not an ancestor of candidate {anc_cand} (force-push / rewritten or unrelated history).",
                    stage="git_event",
                )

        if event_name == "pull_request":
            pr = event_data.get("pull_request")
            if not isinstance(pr, dict):
                raise DeltaInputError("missing_pr_payload", "pull_request event missing 'pull_request' object.", stage="git_event")
            base_obj = pr.get("base") if isinstance(pr.get("base"), dict) else {}
            head_obj = pr.get("head") if isinstance(pr.get("head"), dict) else {}
            base_sha = _validate_explicit_sha(base_obj.get("sha"), label="pull_request.base.sha", obj_format=obj_format)
            pr_head_sha = _validate_explicit_sha(head_obj.get("sha"), label="pull_request.head.sha", obj_format=obj_format)
            head_sha = pr_head_sha
            cand_sha = checkout_head

            raw_merge_sha = pr.get("merge_commit_sha")
            if isinstance(raw_merge_sha, str) and raw_merge_sha.strip():
                event_merge_sha = _validate_explicit_sha(
                    raw_merge_sha, label="pull_request.merge_commit_sha", obj_format=obj_format
                )
                if checkout_head != event_merge_sha:
                    raise DeltaInputError(
                        "merge_commit_mismatch",
                        f"Checkout HEAD {checkout_head} does not match pull_request.merge_commit_sha {event_merge_sha}.",
                        stage="git_event",
                    )

            if base_sha == pr_head_sha and not args.allow_equal_commits:
                raise DeltaInputError(
                    "base_equals_candidate_not_delta",
                    f"pull_request base.sha equals head.sha ({base_sha}); refusing to treat equal commits as delta.",
                    stage="git_event",
                )
            if len(checkout_parents) < 2:
                raise DeltaInputError(
                    "merge_parent_mismatch",
                    f"pull_request checkout HEAD {checkout_head} is not a merge commit (parents={checkout_parents}).",
                    stage="git_event",
                )
            if base_sha not in checkout_parents:
                raise DeltaInputError(
                    "merge_parent_mismatch",
                    f"pull_request merge commit {checkout_head} parents {checkout_parents} do not contain event base.sha {base_sha} (base may have moved).",
                    stage="git_event",
                )
            if pr_head_sha not in checkout_parents:
                raise DeltaInputError(
                    "candidate_head_mismatch",
                    f"pull_request merge commit {checkout_head} parents {checkout_parents} do not contain event head.sha {pr_head_sha}.",
                    stage="git_event",
                )
            fetched_base = _ensure_commit_present(
                repo_root, base_sha, role="base", fetch_missing=bool(args.fetch_missing), remote=args.remote
            )

        elif event_name == "push":
            base_sha = _validate_explicit_sha(
                event_data.get("before"),
                label="push.before",
                obj_format=obj_format,
                allow_zero_code="initial_push_requires_explicit_known_good_base",
            )
            after_sha = _validate_explicit_sha(event_data.get("after"), label="push.after", obj_format=obj_format)
            cand_sha = after_sha
            head_sha = after_sha

            if base_sha == after_sha and not args.allow_equal_commits:
                raise DeltaInputError(
                    "base_equals_candidate_not_delta",
                    f"push before equals after ({base_sha}); refusing to treat equal commits as delta.",
                    stage="git_event",
                )
            if checkout_head != after_sha:
                raise DeltaInputError(
                    "candidate_head_mismatch",
                    f"Checkout HEAD {checkout_head} does not match push.after {after_sha}.",
                    stage="git_event",
                )
            fetched_base = _ensure_commit_present(
                repo_root, base_sha, role="base", fetch_missing=bool(args.fetch_missing), remote=args.remote
            )
            fetched_cand = _ensure_commit_present(
                repo_root, after_sha, role="candidate", fetch_missing=bool(args.fetch_missing), remote=args.remote
            )
            _verify_ancestry(base_sha, after_sha, "push")

        else:  # workflow_dispatch
            inputs = event_data.get("inputs") if isinstance(event_data.get("inputs"), dict) else {}
            raw_base = args.base_sha if (args.base_sha is not None and str(args.base_sha).strip()) else inputs.get("base_sha")
            raw_cand = args.candidate_sha if (args.candidate_sha is not None and str(args.candidate_sha).strip()) else inputs.get("candidate_sha")
            base_sha = _validate_explicit_sha(raw_base, label="workflow_dispatch.base_sha", obj_format=obj_format)
            cand_sha = _validate_explicit_sha(raw_cand, label="workflow_dispatch.candidate_sha", obj_format=obj_format)
            head_sha = cand_sha

            if base_sha == cand_sha and not args.allow_equal_commits:
                raise DeltaInputError(
                    "base_equals_candidate_not_delta",
                    f"workflow_dispatch base_sha equals candidate_sha ({base_sha}); refusing to treat equal commits as delta.",
                    stage="git_event",
                )
            fetched_base = _ensure_commit_present(
                repo_root, base_sha, role="base", fetch_missing=bool(args.fetch_missing), remote=args.remote
            )
            fetched_cand = _ensure_commit_present(
                repo_root, cand_sha, role="candidate", fetch_missing=bool(args.fetch_missing), remote=args.remote
            )
            if checkout_head != cand_sha:
                raise DeltaInputError(
                    "candidate_head_mismatch",
                    f"Checkout HEAD {checkout_head} does not match workflow_dispatch candidate_sha {cand_sha}.",
                    stage="git_event",
                )
            if getattr(args, "allow_non_ancestor_known_good_base", False):
                non_ancestor_override_used = True
            else:
                _verify_ancestry(base_sha, cand_sha, "workflow_dispatch")

        # Extract trusted base tree without .git
        _extract_commit_tree(repo_root, base_sha, base_out)

        resolved_doc = {
            "schema_version": SCHEMA_VERSION,
            "tool": TOOL_ID,
            "status": "resolved",
            "return_code": 0,
            "object_format": obj_format,
            "event_name": event_name,
            "base_sha": base_sha,
            "candidate_sha": cand_sha,
            "head_sha": head_sha,
            "checkout_head": checkout_head,
            "expected_checkout_sha": expected_checkout_sha,
            "checkout_parents": checkout_parents,
            "fetched_base": fetched_base,
            "fetched_candidate": fetched_cand,
            "unshallowed_for_ancestry": unshallowed_for_ancestry,
            "non_ancestor_override_used": non_ancestor_override_used,
            "remote_branch_protection": "unverified_offline",
        }
        out_dir.mkdir(parents=True, exist_ok=True)
        _write_utf8_lf(out_dir / "resolved_event.json", _format_json(_sanitize_obj(resolved_doc, replacements)))
        print(f"[PASS] Resolved {event_name} ({obj_format}): base={base_sha} candidate={cand_sha}")
        return 0

    except DeltaInputError as exc:
        err_summary: Dict[str, Any] = {
            "schema_version": SCHEMA_VERSION,
            "tool": TOOL_ID,
            "base_sha": base_sha,
            "candidate_sha": cand_sha,
            "head_sha": head_sha,
            "event_name": event_name,
            "platform": "",
            "targets": [],
            "return_code": 2,
            "verdict": "error",
            "disposition": exc.code,
            "remote_branch_protection": "unverified_offline",
            "counts": {},
            "stages": {
                "git_event": {"status": "error", "return_code": 2, "note": exc.code},
            },
            "affected_modules": [],
            "blocking_diagnostics": [
                {
                    "stage": exc.stage,
                    "code": exc.code,
                    "target": "",
                    "file": exc.file_label,
                    "line": None,
                    "col": None,
                    "affected_module": "",
                    "message": exc.message,
                }
            ],
            "preserved_non_blocking_findings": [],
            "tool_behavior_diff": {},
            "cache_info": {"enabled": False, "cache_hit": False, "full_replay_required": True, "cache_key": "", "invalidation_reason": "event_resolution_failed"},
            "evidence": {"offline_delta": "not_run_event_error", "hosted_ci": "unverified_offline", "live_game": "not_run"},
            "rerun_command": f"py -3.11 -B .github/Scripts/check_sdk_delta.py --resolve-event --event-name {event_name} --event-path <event.json> --repo-root <repo> --base-worktree-out <base-dir> --out-dir <out-dir>",
        }
        _write_reports(out_dir, err_summary, replacements)
        print(f"[ERROR] {exc.code}: {_sanitize_text(exc.message, replacements)}", file=sys.stderr)
        return 2


def run_delta_check(args: argparse.Namespace) -> int:
    base_root = Path(args.base_root).resolve()
    cand_root = Path(args.candidate_root).resolve()
    out_dir = Path(args.out_dir).resolve()
    platform = str(args.platform)
    base_sha = str(args.base_sha or "").strip().lower()
    cand_sha = str(args.candidate_sha or "").strip().lower()
    head_sha = str(args.head_sha or cand_sha).strip().lower()
    event_name = str(args.event_name or "").strip()
    targets = list(PLATFORM_TARGETS[platform])

    base_db = Path(args.base_db).resolve() if args.base_db else None
    cand_db = Path(args.candidate_db).resolve() if args.candidate_db else None
    extractor = Path(args.clang_extractor).resolve() if args.clang_extractor else None
    resource_dir = Path(args.resource_dir).resolve() if args.resource_dir else None
    cache_dir = Path(args.cache_dir).resolve() if args.cache_dir else None
    exceptions_file = Path(args.exceptions_file).resolve() if args.exceptions_file else None
    has_uses_inputs = bool(base_db and cand_db and extractor)

    replacements: List[Tuple[Path, str]] = [
        (base_root, "<base-root>"),
        (cand_root, "<candidate-root>"),
        (out_dir, "<out-dir>"),
    ]
    if base_db:
        replacements.append((base_db, "<base-db>"))
    if cand_db:
        replacements.append((cand_db, "<candidate-db>"))
    if extractor:
        replacements.append((extractor, "<clang-extractor>"))
    if resource_dir:
        replacements.append((resource_dir, "<resource-dir>"))
    if cache_dir:
        replacements.append((cache_dir, "<cache-dir>"))
    if exceptions_file:
        replacements.append((exceptions_file, "<exceptions-file>"))

    rerun_cmd = _build_rerun_command(
        platform=platform,
        base_sha=base_sha,
        candidate_sha=cand_sha,
        event_name=event_name,
        require_uses=bool(args.require_uses),
        target=args.target,
        module=args.module,
        has_uses_inputs=has_uses_inputs or bool(args.require_uses),
        allow_equal_commits=bool(args.allow_equal_commits),
    )

    blocking_diags: List[Dict[str, Any]] = []
    stages: Dict[str, Dict[str, Any]] = {}
    counts: Dict[str, Any] = {}
    preserved: List[Dict[str, Any]] = []
    tool_behavior_diff: Dict[str, Any] = {
        "governance_changed": False,
        "changed_files": [],
        "file_digests": {},
        "dual_replay_results": [],
        "candidate_regression_fixtures": [],
        "weakened_checker_detected": False,
    }
    cache_info: Dict[str, Any] = {
        "enabled": cache_dir is not None,
        "cache_hit": False,
        "cache_key": "",
        "full_replay_required": True,
        "invalidation_reason": "not_evaluated",
        "key_components": {},
    }

    try:
        # 1. Validate roots & commit-equality guard
        if not base_root.is_dir():
            raise DeltaInputError("missing_base_root", "Base root directory does not exist.", file_label="<base-root>")
        if not cand_root.is_dir():
            raise DeltaInputError("missing_candidate_root", "Candidate root directory does not exist.", file_label="<candidate-root>")
        if base_sha and cand_sha:
            if not SHA_HEX_RE.match(base_sha):
                raise DeltaInputError("invalid_commit_sha", f"Invalid --base-sha {base_sha!r}.")
            if not SHA_HEX_RE.match(cand_sha):
                raise DeltaInputError("invalid_commit_sha", f"Invalid --candidate-sha {cand_sha!r}.")
            if set(base_sha) == {"0"} or set(cand_sha) == {"0"}:
                raise DeltaInputError("zero_commit_sha", "All-zero commit SHA is forbidden.")
            if base_sha == cand_sha and not args.allow_equal_commits:
                raise DeltaInputError(
                    "base_equals_candidate_not_delta",
                    f"base_sha equals candidate_sha ({base_sha}); refusing to treat equal commits as delta.",
                )

        # 2. Enforce trusted-base checker presence (anti-self-proof)
        missing_base_tools = [rel for rel in REQUIRED_BASE_TOOLS if not (base_root / rel).is_file()]
        if missing_base_tools:
            raise DeltaInputError(
                "trusted_base_tool_missing",
                f"Trusted base tree is missing required Phase 5 checker(s): {', '.join(missing_base_tools)}. "
                "Refusing to execute candidate scripts as sole judge.",
                stage="anti_self_proof",
                file_label=missing_base_tools[0],
            )

        # 3. Validate Stage 2 inputs if --require-uses or partially provided
        any_uses_arg = any(x is not None for x in (base_db, cand_db, extractor))
        if args.require_uses or any_uses_arg:
            missing_uses: List[str] = []
            if base_db is None or not base_db.is_file():
                missing_uses.append("--base-db")
            if cand_db is None or not cand_db.is_file():
                missing_uses.append("--candidate-db")
            if extractor is None or not extractor.is_file():
                missing_uses.append("--clang-extractor")
            if missing_uses:
                raise DeltaInputError(
                    "missing_uses_inputs",
                    f"Stage 2 check_sdk_uses requires existing file(s) for: {', '.join(missing_uses)}.",
                    stage="stage2_sdk_uses",
                )
            has_uses_inputs = True

        # 4. Compute governance / tool / policy / evidence / workflow digests
        changed_gov, gov_digests = _collect_governed_digests(base_root, cand_root)
        gov_changed = bool(changed_gov)
        tool_behavior_diff["governance_changed"] = gov_changed
        tool_behavior_diff["changed_files"] = changed_gov
        tool_behavior_diff["file_digests"] = gov_digests

        out_dir.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="mts_sdk_delta_work_") as iso_tmp_s:
            iso_cwd = Path(iso_tmp_s)

            # 5. Stage 1a: Trusted-base check_offset_policy.py
            s1_pol_dir = out_dir / "stage1_offset_policy"
            s1_pol_dir.mkdir(parents=True, exist_ok=True)
            base_pol_script = base_root / "mt/tools/check_offset_policy.py"
            pol_proc = _run_isolated_python(
                base_pol_script,
                [
                    "--base-root", str(base_root),
                    "--candidate-root", str(cand_root),
                    "--out-dir", str(s1_pol_dir),
                ],
                cwd=iso_cwd,
            )
            pol_doc, pol_err_code, pol_err_msg = _read_child_report_strict(s1_pol_dir / "policy_delta.json", "policy_delta.json")
            pol_diags, pol_counts = _parse_policy_diagnostics(pol_doc)
            pol_status, pol_extra_diags, _ = _verify_stage_integrity(
                stage_name="stage1_offset_policy",
                tool_rel="mt/tools/check_offset_policy.py",
                child_rc=pol_proc.returncode,
                doc=pol_doc,
                err_code=pol_err_code,
                err_msg=pol_err_msg,
                parsed_diags=pol_diags,
                stderr_text=pol_proc.stderr,
                replacements=replacements,
                platform=platform,
                stage_dir=s1_pol_dir,
            )
            blocking_diags.extend(pol_diags)
            blocking_diags.extend(pol_extra_diags)
            counts["offset_policy"] = pol_counts
            stages["stage1_offset_policy"] = {
                "status": pol_status,
                "return_code": pol_proc.returncode,
                "report_present": pol_doc is not None,
                "note": f"replayed_with=trusted_base; violations={pol_counts.get('violation_count', 0)}",
            }

            # 6. Stage 1b: Trusted-base diff_sdk_contracts.py
            s1_abi_dir = out_dir / "stage1_abi_diff"
            s1_abi_dir.mkdir(parents=True, exist_ok=True)
            base_abi_script = base_root / "mt/tools/diff_sdk_contracts.py"
            abi_proc = _run_isolated_python(
                base_abi_script,
                [
                    "--base-root", str(base_root),
                    "--candidate-root", str(cand_root),
                    "--out-dir", str(s1_abi_dir),
                ],
                cwd=iso_cwd,
            )
            abi_json_path = s1_abi_dir / "abi_diff.json"
            abi_doc, abi_err_code, abi_err_msg = _read_child_report_strict(abi_json_path, "abi_diff.json")
            abi_diags, abi_counts, abi_preserved = _parse_abi_diff(abi_doc, platform)
            abi_status, abi_extra_diags, _ = _verify_stage_integrity(
                stage_name="stage1_abi_diff",
                tool_rel="mt/tools/diff_sdk_contracts.py",
                child_rc=abi_proc.returncode,
                doc=abi_doc,
                err_code=abi_err_code,
                err_msg=abi_err_msg,
                parsed_diags=abi_diags,
                stderr_text=abi_proc.stderr,
                replacements=replacements,
                platform=platform,
                target_filter=args.target,
                stage_dir=s1_abi_dir,
            )
            blocking_diags.extend(abi_diags)
            blocking_diags.extend(abi_extra_diags)
            preserved.extend(abi_preserved)
            counts["abi_diff"] = abi_counts
            stages["stage1_abi_diff"] = {
                "status": abi_status,
                "return_code": abi_proc.returncode,
                "report_present": abi_doc is not None,
                "note": (
                    f"replayed_with=trusted_base; blocking={abi_counts.get('blocking_count', 0)}; "
                    f"non_blocking_layout={abi_counts.get('non_blocking_layout_findings', 0)}"
                ),
            }

            # 7. Stage 2: Trusted-base check_sdk_uses.py (with content-addressed caching)
            uses_proc_rc: Optional[int] = None
            uses_doc: Optional[Dict[str, Any]] = None
            s2_dir = out_dir / "stage2_uses"
            if has_uses_inputs and base_db and cand_db and extractor:
                s2_dir.mkdir(parents=True, exist_ok=True)
                base_tree_sha, _ = _hash_tree_files(base_root, SOURCE_TREE_DIRS)
                cand_tree_sha, _ = _hash_tree_files(cand_root, SOURCE_TREE_DIRS)
                extractor_sha = _sha256_file(extractor)
                base_db_sha = _sha256_file(base_db)
                cand_db_sha = _sha256_file(cand_db)
                base_flags_sha = _compute_compile_flags_digest(base_db)
                cand_flags_sha = _compute_compile_flags_digest(cand_db)
                exc_sha = _sha256_file(exceptions_file) if (exceptions_file and exceptions_file.is_file()) else "none"
                abi_diff_sha = _sha256_file(abi_json_path) if abi_json_path.is_file() else "none"
                rules_payload = {
                    "schema_version": SCHEMA_VERSION,
                    "gov_digests": gov_digests,
                    "abi_diff_sha256": abi_diff_sha,
                    "exceptions_sha256": exc_sha,
                    "target": args.target or "",
                    "module": args.module or "",
                }
                rules_sha = _sha256_text(_canonical_json(rules_payload))
                key_components = {
                    "base_sha": base_sha or f"tree:{base_tree_sha}",
                    "candidate_sha": cand_sha or f"tree:{cand_tree_sha}",
                    "platform": platform,
                    "extractor_sha256": extractor_sha,
                    "base_db_sha256": base_db_sha,
                    "candidate_db_sha256": cand_db_sha,
                    "base_source_tree_sha256": base_tree_sha,
                    "candidate_source_tree_sha256": cand_tree_sha,
                    "compile_flags_digest": _sha256_text(f"{base_flags_sha}:{cand_flags_sha}"),
                    "rules_sha256": rules_sha,
                }
                cache_key = _sha256_text(_canonical_json(key_components))
                cache_info["cache_key"] = cache_key
                cache_info["key_components"] = key_components

                cache_hit = False
                inv_reason = "cache_disabled"
                if gov_changed:
                    inv_reason = "governance_changed_full_replay_required"
                elif cache_dir is not None:
                    cache_hit, inv_reason = _check_cache(cache_dir, cache_key, s2_dir)
                    if cache_hit:
                        c_doc, c_err, _ = _read_child_report_strict(s2_dir / "uses_delta.json", "uses_delta.json")
                        if c_doc is None or not isinstance(c_doc.get("exit_code"), int):
                            cache_hit = False
                            inv_reason = f"cache_corrupt_report:{c_err or 'missing_exit_code'}"

                cache_info["cache_hit"] = cache_hit
                cache_info["full_replay_required"] = not cache_hit
                cache_info["invalidation_reason"] = inv_reason

                if cache_hit:
                    uses_doc, uses_err_code, uses_err_msg = _read_child_report_strict(s2_dir / "uses_delta.json", "uses_delta.json")
                    uses_proc_rc = int((uses_doc or {}).get("exit_code", 2))
                    uses_diags, uses_counts = _parse_uses_delta(uses_doc)
                    uses_status, uses_extra_diags, _ = _verify_stage_integrity(
                        stage_name="stage2_sdk_uses",
                        tool_rel="mt/tools/check_sdk_uses.py",
                        child_rc=uses_proc_rc,
                        doc=uses_doc,
                        err_code=uses_err_code,
                        err_msg=uses_err_msg,
                        parsed_diags=uses_diags,
                        stderr_text="",
                        replacements=replacements,
                        platform=platform,
                        stage_dir=s2_dir,
                    )
                    blocking_diags.extend(uses_diags)
                    blocking_diags.extend(uses_extra_diags)
                    counts["sdk_uses"] = uses_counts
                    stages["stage2_sdk_uses"] = {
                        "status": uses_status,
                        "return_code": uses_proc_rc,
                        "report_present": uses_doc is not None,
                        "note": f"cache_hit=true; cache_key={cache_key[:16]}",
                    }
                else:
                    base_uses_script = base_root / "mt/tools/check_sdk_uses.py"
                    uses_args = [
                        "--base-root", str(base_root),
                        "--candidate-root", str(cand_root),
                        "--base-db", str(base_db),
                        "--candidate-db", str(cand_db),
                        "--clang-extractor", str(extractor),
                        "--out-dir", str(s2_dir),
                    ]
                    if resource_dir is not None:
                        uses_args.extend(["--resource-dir", str(resource_dir)])
                    if abi_json_path.is_file():
                        uses_args.extend(["--abi-diff", str(abi_json_path)])
                    if exceptions_file is not None:
                        uses_args.extend(["--exceptions-file", str(exceptions_file)])
                    if args.target:
                        uses_args.extend(["--target", str(args.target)])
                    if args.module:
                        uses_args.extend(["--module", str(args.module)])

                    uses_proc = _run_isolated_python(base_uses_script, uses_args, cwd=iso_cwd, timeout_sec=600)
                    uses_proc_rc = uses_proc.returncode
                    uses_doc, uses_err_code, uses_err_msg = _read_child_report_strict(s2_dir / "uses_delta.json", "uses_delta.json")
                    uses_diags, uses_counts = _parse_uses_delta(uses_doc)
                    uses_status, uses_extra_diags, uses_infra_err = _verify_stage_integrity(
                        stage_name="stage2_sdk_uses",
                        tool_rel="mt/tools/check_sdk_uses.py",
                        child_rc=uses_proc_rc,
                        doc=uses_doc,
                        err_code=uses_err_code,
                        err_msg=uses_err_msg,
                        parsed_diags=uses_diags,
                        stderr_text=uses_proc.stderr,
                        replacements=replacements,
                        platform=platform,
                        stage_dir=s2_dir,
                    )
                    blocking_diags.extend(uses_diags)
                    blocking_diags.extend(uses_extra_diags)
                    counts["sdk_uses"] = uses_counts
                    stages["stage2_sdk_uses"] = {
                        "status": uses_status,
                        "return_code": uses_proc_rc,
                        "report_present": uses_doc is not None,
                        "note": f"cache_hit=false; reason={inv_reason}; replayed_with=trusted_base",
                    }
                    if not uses_infra_err and uses_proc_rc in (0, 1) and cache_dir is not None and not gov_changed:
                        _store_cache(cache_dir, cache_key, key_components, s2_dir)
            else:
                counts["sdk_uses"] = {"status": "skipped_not_provided"}
                cache_info["invalidation_reason"] = "uses_inputs_not_provided"
                stages["stage2_sdk_uses"] = {
                    "status": "skipped_not_provided",
                    "return_code": 0,
                    "note": "Stage 2 DB/extractor not provided and --require-uses not set",
                }

            # 8. Dual Replay when ANY governed file changed between $B and $C
            if gov_changed:
                dual_specs: List[Tuple[str, int, Optional[Dict[str, Any]], List[str], str]] = [
                    (
                        "mt/tools/check_offset_policy.py",
                        pol_proc.returncode,
                        pol_doc,
                        [
                            "--base-root", str(base_root),
                            "--candidate-root", str(cand_root),
                            "--out-dir", str(iso_cwd / "cand_pol"),
                        ],
                        "policy_delta.json",
                    ),
                    (
                        "mt/tools/diff_sdk_contracts.py",
                        abi_proc.returncode,
                        abi_doc,
                        [
                            "--base-root", str(base_root),
                            "--candidate-root", str(cand_root),
                            "--out-dir", str(iso_cwd / "cand_abi"),
                        ],
                        "abi_diff.json",
                    ),
                ]
                if has_uses_inputs and uses_proc_rc is not None and base_db and cand_db and extractor:
                    c_uses_args = [
                        "--base-root", str(base_root),
                        "--candidate-root", str(cand_root),
                        "--base-db", str(base_db),
                        "--candidate-db", str(cand_db),
                        "--clang-extractor", str(extractor),
                        "--out-dir", str(iso_cwd / "cand_uses"),
                    ]
                    if resource_dir is not None:
                        c_uses_args.extend(["--resource-dir", str(resource_dir)])
                    if abi_json_path.is_file():
                        c_uses_args.extend(["--abi-diff", str(abi_json_path)])
                    if exceptions_file is not None:
                        c_uses_args.extend(["--exceptions-file", str(exceptions_file)])
                    if args.target:
                        c_uses_args.extend(["--target", str(args.target)])
                    if args.module:
                        c_uses_args.extend(["--module", str(args.module)])
                    dual_specs.append((
                        "mt/tools/check_sdk_uses.py",
                        uses_proc_rc,
                        uses_doc,
                        c_uses_args,
                        "uses_delta.json",
                    ))

                for rel_tool, base_rc, base_doc, cand_args, rep_name in dual_specs:
                    cand_tool_path = cand_root / rel_tool
                    tool_base_name = Path(rel_tool).name
                    out_sub = Path(cand_args[cand_args.index("--out-dir") + 1])
                    out_sub.mkdir(parents=True, exist_ok=True)
                    if not cand_tool_path.is_file():
                        weakened = base_rc != 0
                        tool_behavior_diff["dual_replay_results"].append({
                            "tool": rel_tool,
                            "base_rc": base_rc,
                            "candidate_rc": 2,
                            "behavior_diff": True,
                            "weakened": weakened,
                            "note": "candidate_tool_deleted",
                        })
                        if weakened:
                            tool_behavior_diff["weakened_checker_detected"] = True
                        blocking_diags.append({
                            "stage": "dual_replay",
                            "code": "candidate_checker_weakened_or_bypassed" if weakened else "candidate_tool_deleted",
                            "target": "",
                            "file": rel_tool,
                            "line": None,
                            "col": None,
                            "affected_module": "tools",
                            "message": f"Candidate removed governed checker {rel_tool} (base_rc={base_rc}).",
                        })
                        continue

                    cand_proc = _run_isolated_python(cand_tool_path, cand_args, cwd=iso_cwd, timeout_sec=600)
                    cand_doc = _read_json_optional(out_sub / rep_name)
                    base_sum = _summarize_tool_output(tool_base_name, base_doc)
                    cand_sum = _summarize_tool_output(tool_base_name, cand_doc)
                    report_missing_bypass = bool(base_sum.get("report_present")) and not bool(cand_sum.get("report_present"))
                    behavior_diff = (base_rc != cand_proc.returncode) or (base_sum != cand_sum)
                    weakened = (base_rc != 0 and cand_proc.returncode == 0) or (
                        cand_proc.returncode == 0 and report_missing_bypass
                    )
                    entry = {
                        "tool": rel_tool,
                        "base_rc": base_rc,
                        "candidate_rc": cand_proc.returncode,
                        "base_summary": base_sum,
                        "candidate_summary": cand_sum,
                        "behavior_diff": behavior_diff,
                        "report_missing_bypass": report_missing_bypass,
                        "weakened": weakened,
                    }
                    tool_behavior_diff["dual_replay_results"].append(entry)
                    if weakened:
                        tool_behavior_diff["weakened_checker_detected"] = True
                        reason_detail = (
                            f"Candidate checker {rel_tool} returned rc=0 without emitting required report {rep_name} (possible stub/bypass)."
                            if (base_rc == 0 and report_missing_bypass)
                            else f"Candidate checker {rel_tool} returned rc=0 while trusted base checker returned rc={base_rc}."
                        )
                        blocking_diags.append({
                            "stage": "dual_replay",
                            "code": "candidate_checker_weakened_or_bypassed",
                            "target": "",
                            "file": rel_tool,
                            "line": None,
                            "col": None,
                            "affected_module": "tools",
                            "message": reason_detail,
                        })
                    elif cand_proc.returncode not in (0, 1):
                        blocking_diags.append({
                            "stage": "dual_replay",
                            "code": "candidate_checker_error",
                            "target": "",
                            "file": rel_tool,
                            "line": None,
                            "col": None,
                            "affected_module": "tools",
                            "message": f"Candidate checker {rel_tool} errored with rc={cand_proc.returncode}.",
                        })

                # Run domain-scoped independent regression fixtures when governance changed.
                # Each suite emits a structured JSON summary (`--out-json` / `--summary-json`)
                # verified for non-zero executed case counts, zero failures/errors, and allowed
                # skip bounds — supporting unittest-based suites (`test_sdk_uses.py`) while still
                # blocking top-level `sys.exit(0)` stubs, empty runs, or missing summaries.
                # If a fixture file itself was modified or deleted in candidate, also replay
                # trusted base's unmodified fixture against candidate's checker inside an
                # isolated overlay so a PR cannot disarm both checker and fixture simultaneously.
                selected_fixtures = _select_candidate_regression_fixtures(changed_gov)
                trusted_overlay_root: Optional[Path] = None
                fix_summary_dir = iso_cwd / "fixture_summaries"
                fix_summary_dir.mkdir(parents=True, exist_ok=True)

                def _ensure_trusted_overlay() -> Path:
                    nonlocal trusted_overlay_root
                    if trusted_overlay_root is not None:
                        return trusted_overlay_root
                    ov = iso_cwd / "trusted_fixture_overlay"
                    ov.mkdir(parents=True, exist_ok=True)
                    for sub in ("mt/abi", "mt/sdk", "mt/src", "mt/tools"):
                        src_sub = cand_root / sub
                        if src_sub.is_dir():
                            shutil.copytree(src_sub, ov / sub)
                    trusted_overlay_root = ov
                    return ov

                for fix_idx, (rel_fix, fix_args, needs_ext) in enumerate(selected_fixtures):
                    cand_fix_path = cand_root / rel_fix
                    base_fix_path = base_root / rel_fix
                    if not cand_fix_path.is_file() and not base_fix_path.is_file():
                        continue
                    if needs_ext and extractor is None:
                        tool_behavior_diff["candidate_regression_fixtures"].append({
                            "fixture": rel_fix,
                            "return_code": 0,
                            "status": "skipped_no_extractor",
                        })
                        continue
                    base_cmd_args = list(fix_args)
                    if needs_ext and extractor is not None:
                        base_cmd_args.extend(["--clang-extractor", str(extractor)])
                    sum_flag = _fixture_summary_flag(rel_fix)

                    fix_changed_or_deleted = (
                        base_fix_path.is_file()
                        and (
                            not cand_fix_path.is_file()
                            or _sha256_file(base_fix_path) != _sha256_file(cand_fix_path)
                        )
                    )

                    # 1. If candidate kept the fixture, run it and validate its structured JSON summary
                    if cand_fix_path.is_file():
                        cand_sum_path = fix_summary_dir / f"cand_{fix_idx}_{Path(rel_fix).stem}.json"
                        if cand_sum_path.exists():
                            cand_sum_path.unlink()
                        f_proc = _run_isolated_python(
                            cand_fix_path,
                            [*base_cmd_args, sum_flag, str(cand_sum_path)],
                            cwd=cand_root,
                            timeout_sec=600,
                        )
                        sum_ok, sum_detail, sum_meta = _verify_fixture_structured_summary(rel_fix, cand_sum_path)
                        if f_proc.returncode == 0 and sum_ok:
                            f_status = "pass"
                        elif f_proc.returncode == 0 and not sum_ok:
                            f_status = "weakened_invalid_or_missing_summary"
                        else:
                            f_status = "fail"
                        tool_behavior_diff["candidate_regression_fixtures"].append({
                            "fixture": rel_fix,
                            "args": list(fix_args),
                            "return_code": f_proc.returncode,
                            "summary_verified": sum_ok,
                            "summary_meta": sum_meta,
                            "status": f_status,
                        })
                        if f_status == "weakened_invalid_or_missing_summary":
                            tool_behavior_diff["weakened_checker_detected"] = True
                            blocking_diags.append({
                                "stage": "dual_replay_fixtures",
                                "code": "candidate_checker_weakened_or_bypassed",
                                "target": "",
                                "file": rel_fix,
                                "line": None,
                                "col": None,
                                "affected_module": "tools",
                                "message": (
                                    f"Candidate regression fixture {rel_fix} exited rc=0 without producing a valid structured summary "
                                    f"({sum_detail}); possible top-level sys.exit(0) stub or silenced/empty test."
                                ),
                            })
                        elif f_proc.returncode != 0:
                            blocking_diags.append({
                                "stage": "dual_replay_fixtures",
                                "code": "candidate_regression_fixture_failed",
                                "target": "",
                                "file": rel_fix,
                                "line": None,
                                "col": None,
                                "affected_module": "tools",
                                "message": f"Candidate regression fixture {rel_fix} failed (rc={f_proc.returncode}).",
                            })

                    # 2. If candidate modified or deleted the fixture itself, replay trusted base's
                    # unmodified fixture against candidate's checker in an isolated overlay.
                    if fix_changed_or_deleted:
                        ov = _ensure_trusted_overlay()
                        ov_fix = ov / rel_fix
                        ov_fix.parent.mkdir(parents=True, exist_ok=True)
                        shutil.copy2(base_fix_path, ov_fix)
                        base_sum_path = fix_summary_dir / f"trusted_{fix_idx}_{Path(rel_fix).stem}.json"
                        if base_sum_path.exists():
                            base_sum_path.unlink()
                        tf_proc = _run_isolated_python(
                            ov_fix,
                            [*base_cmd_args, sum_flag, str(base_sum_path)],
                            cwd=ov,
                            timeout_sec=600,
                        )
                        tf_sum_ok, tf_sum_detail, tf_sum_meta = _verify_fixture_structured_summary(rel_fix, base_sum_path)
                        if tf_proc.returncode == 0 and tf_sum_ok:
                            tf_status = "pass"
                        elif tf_proc.returncode == 0 and not tf_sum_ok:
                            tf_status = "weakened_invalid_or_missing_summary"
                        else:
                            tf_status = "fail"
                        tool_behavior_diff["candidate_regression_fixtures"].append({
                            "fixture": rel_fix,
                            "args": list(fix_args),
                            "trusted_base_fixture_replay": True,
                            "return_code": tf_proc.returncode,
                            "summary_verified": tf_sum_ok,
                            "summary_meta": tf_sum_meta,
                            "status": tf_status,
                        })
                        if tf_status != "pass":
                            tool_behavior_diff["weakened_checker_detected"] = True
                            blocking_diags.append({
                                "stage": "dual_replay_fixtures",
                                "code": "candidate_checker_weakened_or_bypassed",
                                "target": "",
                                "file": rel_fix,
                                "line": None,
                                "col": None,
                                "affected_module": "tools",
                                "message": (
                                    f"Trusted-base fixture {rel_fix} rejected candidate checker "
                                    f"(rc={tf_proc.returncode}, summary_verified={tf_sum_ok}, detail={tf_sum_detail}) "
                                    "after candidate modified/deleted fixture."
                                ),
                            })

        # 9. Compute overall return code & disposition (HARD INVARIANT: non-zero stage or missing/invalid report NEVER passes)
        any_stage_nonzero = any(
            s.get("return_code", 0) != 0 and s.get("status") != "skipped_not_provided"
            for s in stages.values()
        )
        any_stage_error = any(
            s.get("status") == "error"
            for s in stages.values()
        )
        if any_stage_nonzero and not blocking_diags:
            blocking_diags.append({
                "stage": "aggregate",
                "code": "stage_nonzero_without_diagnostics",
                "target": "",
                "file": TOOL_ID,
                "line": None,
                "col": None,
                "affected_module": "ci",
                "message": "One or more required stages exited non-zero without structured diagnostics.",
            })
        if blocking_diags or any_stage_nonzero or any_stage_error:
            if any_stage_error and not tool_behavior_diff["weakened_checker_detected"] and all(
                d["code"] in STAGE_INFRA_ERROR_CODES for d in blocking_diags
            ):
                overall_rc = 2
                verdict = "error"
                uniq_codes = {d["code"] for d in blocking_diags}
                disposition = next(iter(uniq_codes)) if len(uniq_codes) == 1 else "stage_execution_error"
            else:
                overall_rc = 1
                verdict = "blocked"
                if tool_behavior_diff["weakened_checker_detected"]:
                    disposition = "candidate_checker_weakened_or_bypassed"
                else:
                    disposition = blocking_diags[0]["code"]
        else:
            overall_rc = 0
            verdict = "pass"
            disposition = "clean_delta"

        affected_modules = sorted({d["affected_module"] for d in blocking_diags if d.get("affected_module")})
        summary: Dict[str, Any] = {
            "schema_version": SCHEMA_VERSION,
            "tool": TOOL_ID,
            "base_sha": base_sha,
            "candidate_sha": cand_sha,
            "head_sha": head_sha,
            "event_name": event_name,
            "platform": platform,
            "targets": targets,
            "return_code": overall_rc,
            "verdict": verdict,
            "disposition": disposition,
            "remote_branch_protection": "unverified_offline",
            "counts": counts,
            "stages": stages,
            "affected_modules": affected_modules,
            "blocking_diagnostics": blocking_diags,
            "preserved_non_blocking_findings": preserved,
            "tool_behavior_diff": tool_behavior_diff,
            "cache_info": cache_info,
            "evidence": {
                "offline_delta": "evaluated_trusted_base_replay",
                "hosted_ci": "unverified_offline",
                "live_game": "not_run",
            },
            "rerun_command": rerun_cmd,
        }
        _write_reports(out_dir, summary, replacements)

        if overall_rc == 0:
            print(f"[PASS] check_sdk_delta ({platform}): clean delta (gov_changed={gov_changed}, cache_hit={cache_info['cache_hit']})")
        else:
            print(
                f"[FAIL] check_sdk_delta ({platform}): rc={overall_rc} disposition={disposition} "
                f"diagnostics={len(blocking_diags)}",
                file=sys.stderr,
            )
        return overall_rc

    except DeltaInputError as exc:
        err_summary = {
            "schema_version": SCHEMA_VERSION,
            "tool": TOOL_ID,
            "base_sha": base_sha,
            "candidate_sha": cand_sha,
            "head_sha": head_sha,
            "event_name": event_name,
            "platform": platform,
            "targets": targets,
            "return_code": 2,
            "verdict": "error",
            "disposition": exc.code,
            "remote_branch_protection": "unverified_offline",
            "counts": counts,
            "stages": stages,
            "affected_modules": [m for m in [_derive_module(exc.file_label)] if m],
            "blocking_diagnostics": [
                {
                    "stage": exc.stage,
                    "code": exc.code,
                    "target": "",
                    "file": exc.file_label,
                    "line": None,
                    "col": None,
                    "affected_module": _derive_module(exc.file_label),
                    "message": exc.message,
                }
            ],
            "preserved_non_blocking_findings": preserved,
            "tool_behavior_diff": tool_behavior_diff,
            "cache_info": cache_info,
            "evidence": {
                "offline_delta": "not_run_input_error",
                "hosted_ci": "unverified_offline",
                "live_game": "not_run",
            },
            "rerun_command": rerun_cmd,
        }
        _write_reports(out_dir, err_summary, replacements)
        print(f"[ERROR] {exc.code}: {_sanitize_text(exc.message, replacements)}", file=sys.stderr)
        return 2


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--resolve-event", action="store_true", help="Run Git event & trusted-base resolution mode.")
    # Delta mode options
    ap.add_argument("--base-root", type=Path, help="Trusted base repository root.")
    ap.add_argument("--candidate-root", type=Path, help="Candidate repository root.")
    ap.add_argument("--platform", choices=VALID_PLATFORMS, help="Platform mode (win64 or macos-arm64).")
    ap.add_argument("--out-dir", type=Path, required=True, help="Output directory for delta_summary.json & delta_report.md.")
    ap.add_argument("--base-sha", type=str, default=None, help="Explicit base commit SHA (40 or 64 hex).")
    ap.add_argument("--candidate-sha", type=str, default=None, help="Explicit candidate commit SHA (40 or 64 hex).")
    ap.add_argument("--head-sha", type=str, default=None, help="Optional PR head commit SHA (40 or 64 hex).")
    ap.add_argument("--event-name", type=str, default=None, help="GitHub event name (pull_request, push, workflow_dispatch).")
    ap.add_argument("--base-db", type=Path, default=None, help="Base Release compile_commands.json.")
    ap.add_argument("--candidate-db", type=Path, default=None, help="Candidate Release compile_commands.json.")
    ap.add_argument("--clang-extractor", type=Path, default=None, help="Pinned mts_clang_extractor binary.")
    ap.add_argument("--resource-dir", type=Path, default=None, help="Optional Clang resource dir.")
    ap.add_argument("--require-uses", action="store_true", help="Fail closed (rc=2) if Stage 2 DBs or extractor are missing.")
    ap.add_argument("--cache-dir", type=Path, default=None, help="Optional content-addressed cache directory for Stage 2.")
    ap.add_argument("--exceptions-file", type=Path, default=None, help="Optional read-only exceptions JSON file.")
    ap.add_argument("--allow-equal-commits", action="store_true", help="Allow base_sha == candidate_sha (disabled by default).")
    ap.add_argument("--target", type=str, default=None, help="Optional target_id filter passed to check_sdk_uses.py.")
    ap.add_argument("--module", type=str, default=None, help="Optional module filter passed to check_sdk_uses.py.")
    # Resolve-event options
    ap.add_argument("--event-path", type=Path, default=None, help="Path to GitHub event JSON payload.")
    ap.add_argument("--repo-root", type=Path, default=None, help="Git repository root for --resolve-event.")
    ap.add_argument("--base-worktree-out", type=Path, default=None, help="Isolated output directory for trusted base tree.")
    ap.add_argument("--fetch-missing", action="store_true", help="Fetch missing exact commit SHA from remote.")
    ap.add_argument("--remote", type=str, default="origin", help="Git remote name for --fetch-missing (default: origin).")
    ap.add_argument("--expected-checkout-sha", type=str, default=None, help="Explicit expected checkout SHA (falls back to GITHUB_SHA env if set).")
    ap.add_argument(
        "--allow-non-ancestor-known-good-base",
        action="store_true",
        help="Explicit opt-in for workflow_dispatch history-rewrite recovery against an independent known-good snapshot (disabled by default).",
    )
    return ap


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = build_parser()
    args = ap.parse_args(argv)
    if args.resolve_event:
        missing = [
            flag for flag, val in (
                ("--event-name", args.event_name),
                ("--repo-root", args.repo_root),
                ("--base-worktree-out", args.base_worktree_out),
            ) if not val
        ]
        if missing:
            ap.error(f"--resolve-event requires: {', '.join(missing)}")
        return run_resolve_event(args)

    missing = [
        flag for flag, val in (
            ("--base-root", args.base_root),
            ("--candidate-root", args.candidate_root),
            ("--platform", args.platform),
        ) if not val
    ]
    if missing:
        ap.error(f"delta mode requires: {', '.join(missing)}")
    return run_delta_check(args)


if __name__ == "__main__":
    sys.exit(main())
