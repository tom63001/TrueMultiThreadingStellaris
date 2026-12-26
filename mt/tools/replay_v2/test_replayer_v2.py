#!/usr/bin/env python3
"""Hermetic unit tests, schema check, valid-eval denominator tests, E11 allocation
audit tests, and 14/14 deliberate counterexample CLI tests for `replayer_v2.py`.

Zero external dependencies, zero hardcoded repository or save-game paths, and
zero writes outside temporary directories (unless `--out` is explicitly passed).

Counterexamples 1..12 verify stream structural, monotonic, digest, interval,
schema-version, and anonymization safeguards;
Counterexample 13 verifies `[ADDRESS_REUSE_IDENTITY_COLLISION]` (reused output slot `a1`
with changing `a2` scope identity or changing `*(uint16_t*)a1` dereferenced ID);
Counterexample 14 verifies `[UNSEVERED_STREAM_GAP]` (silent/unannounced drop or seq gap
without `stream_gap` / `FLAG_SAMPLED_DROP_BEFORE` severance, plus positive verification
that every `stream_gap` 100% severs prior comparable intervals).
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
import replayer_v2 as rv2  # noqa: E402


def require(cond: bool, msg: str) -> None:
    if not cond:
        raise AssertionError(msg)


def _verify_companion_schema() -> None:
    schema_path = HERE / "schema_v2.json"
    require(schema_path.is_file(), f"Missing companion schema file: {schema_path}")
    doc = json.loads(schema_path.read_text(encoding="utf-8"))
    require(doc.get("schema_name") == "mts.replay.v2", "schema_name mismatch")
    require(doc.get("schema_version") == rv2.SCHEMA_VERSION_V2, "schema_version mismatch")
    pol = doc.get("anonymization_policy", {})
    require(frozenset(pol.get("forbidden_keys", ())) == rv2.FORBIDDEN_KEYS, "forbidden_keys drift vs replayer_v2.py")
    require(
        frozenset(pol.get("allowed_data_record_types", ())) == rv2.ALLOWED_DATA_STRINGS,
        "allowed_data_record_types drift vs replayer_v2.py",
    )


def _make_eval_header(source_id: str = "unit_test_v2") -> Dict[str, Any]:
    return {
        "stream_type": rv2.EVAL_STREAM_TYPE_V2,
        "qpc_frequency_hz": 10_000_000,
        "key_fields": list(rv2.DEFAULT_KEY_FIELDS),
        "source_run_id": source_id,
        "source_hashes": {"synthetic": "0" * 64},
    }


def _make_interval_header(source_id: str = "unit_test_int_v2") -> Dict[str, Any]:
    return {
        "stream_type": rv2.INTERVAL_STREAM_TYPE_V2,
        "qpc_frequency_hz": 10_000_000,
        "window_start_qpc": 0,
        "window_end_qpc": 1000,
        "tag_map": {"1": "MonthlyUpdate", "2": "MidTickRender", "3": "Wait", "4": "Modifier"},
        "source_run_id": source_id,
        "source_hashes": {"synthetic": "0" * 64},
    }


def _valid_eval_v2_records() -> List[Dict[str, Any]]:
    """Hand-crafted 13-record stream (10 valid evals + 2 barriers + 1 stream_gap)
    covering cold miss, comparable match, barrier invalidation, version invalidation,
    stream_gap severance, impure exclusion, reused a1 slot across distinct a2 scopes,
    and E11 thread-local heap allocation closure.
    """
    return [
        # seq 0 (eval #0): species 100, slot a1=9001, prefix 32B -> 35B heap alloc (1 alloc, 1 free, 48B), ID=42
        {"record_type": "eval", "seq": 0, "expr_id": 10, "scope_id": 100, "target_gen": 257, "params_hash": 777,
         "caller_scope_id": 5001, "out_slot_token": 9001, "base_len": 32, "suffix_len": 3, "formatted_len": 35,
         "heap_allocs": 1, "heap_reallocs": 0, "heap_frees": 1, "heap_bytes": 48,
         "state_version": 1, "write_barrier": 0, "result": 42, "duration_qpc": 500, "flags": 0},
        # seq 1 (eval #1): SAME slot a1=9001, SAME expr/params, DIFFERENT a2 species 200 -> ID=65535 (0xFFFF)!
        # Demonstrates address reuse illusion: legacy slot key repeats, but full key is a cold miss!
        {"record_type": "eval", "seq": 1, "expr_id": 10, "scope_id": 200, "target_gen": 258, "params_hash": 777,
         "caller_scope_id": 5002, "out_slot_token": 9001, "base_len": 32, "suffix_len": 3, "formatted_len": 35,
         "heap_allocs": 1, "heap_reallocs": 0, "heap_frees": 1, "heap_bytes": 48,
         "state_version": 1, "write_barrier": 0, "result": 65535, "duration_qpc": 420, "flags": 0},
        # seq 2 (eval #2): true repeat of species 100 (same key, same barrier=0) -> comparable_match (dup_qpc += 400)
        {"record_type": "eval", "seq": 2, "expr_id": 10, "scope_id": 100, "target_gen": 257, "params_hash": 777,
         "caller_scope_id": 5001, "out_slot_token": 9001, "base_len": 32, "suffix_len": 3, "formatted_len": 35,
         "heap_allocs": 1, "heap_reallocs": 0, "heap_frees": 1, "heap_bytes": 48,
         "state_version": 1, "write_barrier": 0, "result": 42, "duration_qpc": 400, "flags": 0},
        # seq 3 (barrier): explicit write barrier advancing wb 0 -> 1
        {"record_type": "barrier", "seq": 3, "state_version": 1, "write_barrier": 1,
         "barrier_kind": 1, "affected_scope_id": 100},
        # seq 4 (eval #3): species 100 after barrier -> invalidated_by_barrier (result legally flips 42 -> 65535)
        {"record_type": "eval", "seq": 4, "expr_id": 10, "scope_id": 100, "target_gen": 257, "params_hash": 777,
         "caller_scope_id": 5001, "out_slot_token": 9001, "base_len": 32, "suffix_len": 3, "formatted_len": 35,
         "heap_allocs": 1, "heap_reallocs": 0, "heap_frees": 1, "heap_bytes": 48,
         "state_version": 1, "write_barrier": 1, "result": 65535, "duration_qpc": 450, "flags": 0},
        # seq 5 (eval #4): species 200 with wb bumped 0 -> 1 -> invalidated_by_barrier
        {"record_type": "eval", "seq": 5, "expr_id": 10, "scope_id": 200, "target_gen": 258, "params_hash": 777,
         "caller_scope_id": 5002, "out_slot_token": 9001, "base_len": 32, "suffix_len": 3, "formatted_len": 35,
         "heap_allocs": 1, "heap_reallocs": 0, "heap_frees": 1, "heap_bytes": 48,
         "state_version": 1, "write_barrier": 1, "result": 65535, "duration_qpc": 250, "flags": 0},
        # seq 6 (eval #5): species 200 after flag_db intern bumped state_version 1 -> 2 -> invalidated_by_version (65535 -> 88)
        {"record_type": "eval", "seq": 6, "expr_id": 10, "scope_id": 200, "target_gen": 258, "params_hash": 777,
         "caller_scope_id": 5002, "out_slot_token": 9001, "base_len": 32, "suffix_len": 3, "formatted_len": 35,
         "heap_allocs": 1, "heap_reallocs": 0, "heap_frees": 1, "heap_bytes": 48,
         "state_version": 2, "write_barrier": 1, "result": 88, "duration_qpc": 260, "flags": 0},
        # seq 7 (stream_gap): ring buffer dropped 500 intermediate evaluations! MUST sever all prior keys!
        {"record_type": "stream_gap", "seq": 7, "dropped_records": 500,
         "state_version": 2, "write_barrier": 1, "gap_kind": 1},
        # seq 8 (eval #6): species 200 with SAME state_version=2 and SAME write_barrier=1 right after stream_gap!
        # MUST be classified as invalidated_by_stream_gap (0 duplicate_qpc, NEVER comparable_match!)
        {"record_type": "eval", "seq": 8, "expr_id": 10, "scope_id": 200, "target_gen": 258, "params_hash": 777,
         "caller_scope_id": 5002, "out_slot_token": 9001, "base_len": 32, "suffix_len": 3, "formatted_len": 35,
         "heap_allocs": 1, "heap_reallocs": 0, "heap_frees": 1, "heap_bytes": 48,
         "state_version": 2, "write_barrier": 1, "result": 88, "duration_qpc": 310, "flags": 0},
        # seq 9 (eval #7): species 200 AFTER seq 8 re-established post-gap anchor -> NOW a legal comparable_match (dup_qpc += 200)
        {"record_type": "eval", "seq": 9, "expr_id": 10, "scope_id": 200, "target_gen": 258, "params_hash": 777,
         "caller_scope_id": 5002, "out_slot_token": 9001, "base_len": 32, "suffix_len": 3, "formatted_len": 35,
         "heap_allocs": 1, "heap_reallocs": 0, "heap_frees": 1, "heap_bytes": 48,
         "state_version": 2, "write_barrier": 1, "result": 88, "duration_qpc": 200, "flags": 0},
        # seq 10 (eval #8): short SSO flag (base_len=4, formatted_len=6 <= 15, 0 heap allocs), impure side-effect log
        {"record_type": "eval", "seq": 10, "expr_id": 20, "scope_id": 300, "target_gen": 1, "params_hash": 12,
         "caller_scope_id": 5003, "out_slot_token": 9002, "base_len": 4, "suffix_len": 2, "formatted_len": 6,
         "heap_allocs": 0, "heap_reallocs": 0, "heap_frees": 0, "heap_bytes": 0,
         "state_version": 2, "write_barrier": 1, "result": 65535, "duration_qpc": 100,
         "flags": rv2.FLAG_POSSIBLE_SIDE_EFFECT},
        # seq 11 (eval #9): repeat of impure side-effect expr -> excluded_impure
        {"record_type": "eval", "seq": 11, "expr_id": 20, "scope_id": 300, "target_gen": 1, "params_hash": 12,
         "caller_scope_id": 5003, "out_slot_token": 9002, "base_len": 4, "suffix_len": 2, "formatted_len": 6,
         "heap_allocs": 0, "heap_reallocs": 0, "heap_frees": 0, "heap_bytes": 0,
         "state_version": 2, "write_barrier": 1, "result": 65535, "duration_qpc": 110,
         "flags": rv2.FLAG_POSSIBLE_SIDE_EFFECT},
        # seq 12 (barrier): trailing phase boundary barrier (must NOT inflate valid_eval_records!)
        {"record_type": "barrier", "seq": 12, "state_version": 3, "write_barrier": 2,
         "barrier_kind": 3, "affected_scope_id": None},
    ]


def _run_cli(args: List[str], cwd: Optional[Path] = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-I", "-B", str(HERE / "replayer_v2.py")] + args,
        capture_output=True,
        text=True,
        cwd=str(cwd) if cwd is not None else None,
        check=False,
    )


def run_positive_v2_tests(tmp: Path) -> Dict[str, Any]:
    _verify_companion_schema()

    p = tmp / "valid_v2.jsonl"
    recs = _valid_eval_v2_records()
    hdr = _make_eval_header("unit_pos_v2")
    # 10 valid evals + 500 dropped in stream_gap = 510 total_observed_evals
    hdr["total_observed_evals"] = 510
    ftr = rv2.write_stream_v2(p, hdr, recs)
    require(ftr["record_count"] == 13, "expected 13 total records")
    require(ftr["valid_eval_count"] == 10, "expected 10 valid evals")
    require(ftr["barrier_count"] == 2, "expected 2 barriers")
    require(ftr["stream_gap_count"] == 1, "expected 1 stream_gap")
    require(ftr["dropped_eval_count"] == 500, "expected 500 dropped evals")

    proc = _run_cli(["verify-eval", str(p)], cwd=tmp)
    require(proc.returncode == 0, f"CLI failed on valid v2 stream: {proc.stderr}")
    out = json.loads(proc.stdout)

    # 1. Verify denominator is strictly valid_eval_records == 10 (NOT 13!)
    ss = out["stream_structure"]
    require(ss["total_stream_lines_excl_hdr_ftr"] == 13, "stream line count mismatch")
    require(ss["valid_eval_records"] == 10, "valid_eval_records mismatch")
    require(ss["barrier_records_excluded_from_denom"] == 2, "barrier count mismatch")
    require(ss["stream_gap_records_excluded_from_denom"] == 1, "stream_gap count mismatch")
    require(ss["in_stream_dropped_evals"] == 500, "dropped count mismatch")
    require(ss["total_observed_evals"] == 510, "total_observed_evals mismatch")

    # 2. Verify classifications & stream_gap severance
    cnt = out["counts"]
    require(cnt["cold_miss"] == 3, "cold_miss mismatch")
    require(cnt["comparable_match"] == 2, "comparable_match mismatch")
    require(cnt["invalidated_by_barrier"] == 2, "invalidated_by_barrier mismatch")
    require(cnt["invalidated_by_version"] == 1, "invalidated_by_version mismatch")
    require(cnt["invalidated_by_stream_gap"] == 1, "invalidated_by_stream_gap mismatch")
    require(cnt["excluded_impure"] == 1, "excluded_impure mismatch")
    require(cnt["result_conflict"] == 0, "result_conflict mismatch")
    require(out["rates_pct_of_valid_evals"]["comparable_match_pct"] == 20.0, "comparable_match_pct mismatch")
    require(out["rates_pct_of_valid_evals"]["invalidated_by_stream_gap_pct"] == 10.0, "gap_pct mismatch")
    require(out["timing"]["duplicate_duration_qpc"] == 600, "duplicate_duration_qpc mismatch")

    # 3. Verify address-reuse illusion detector caught seq 0 -> seq 1 slot reuse with different species & ID!
    ar = out["address_reuse_audit"]
    require(ar["illusion_confirmed"] is True, "address reuse illusion must be confirmed")
    require(ar["legacy_slot_repeats_with_different_a2_scope"] >= 1, "expected diff a2 scope witness")
    require(ar["legacy_slot_repeats_with_different_u16_result"] >= 1, "expected diff u16 result witness")

    # 4. Verify E11 allocation & length audit
    ea = out["e11_allocation_and_length_audit"]
    require(ea["evals_with_heap_alloc"] == 8, "evals_with_heap_alloc mismatch")
    require(ea["heap_alloc_eval_pct_of_valid_evals"] == 80.0, "heap_alloc_eval_pct mismatch")
    require(ea["lifetime_100pct_closed_in_call"] is True, "lifetime_100pct_closed_in_call mismatch")
    require(ea["net_unpaired_alloc_minus_free"] == 0, "net_unpaired_alloc_minus_free mismatch")
    require(ea["formatted_len_1_to_15_sso"] == 2, "sso count mismatch")
    require(ea["formatted_len_16_to_255_stack256_fastpath"] == 8, "stack256 count mismatch")

    # 5. Also verify stratified deterministic naive mode (forcing naive_limit=4 on 10 valid evals)
    proc_strat = _run_cli(["verify-eval", str(p), "--naive-limit", "4"], cwd=tmp)
    require(proc_strat.returncode == 0, f"Stratified CLI failed: {proc_strat.stderr}")
    out_strat = json.loads(proc_strat.stdout)
    require(out_strat["naive_oracle_verification"]["naive_vs_indexed_exact_match"] is True, "stratified mismatch")

    # 6. Verify interval v2 dual algorithm round-trip
    int_recs = [
        {"record_type": "interval", "seq": 0, "start_qpc": 100, "end_qpc": 900, "tag_id": 1, "thread_slot": 0},
        {"record_type": "interval", "seq": 1, "start_qpc": 150, "end_qpc": 200, "tag_id": 2, "thread_slot": 0},
        {"record_type": "interval", "seq": 2, "start_qpc": 600, "end_qpc": 650, "tag_id": 2, "thread_slot": 0},
    ]
    p_int = tmp / "valid_int_v2.jsonl"
    rv2.write_stream_v2(p_int, _make_interval_header(), int_recs)
    proc_int = _run_cli(
        ["verify-interval", str(p_int), "--window-tag", "MonthlyUpdate", "--gap-tag", "MidTickRender"],
        cwd=tmp,
    )
    require(proc_int.returncode == 0, proc_int.stderr)

    return {
        "passed": True,
        "companion_schema_verified": True,
        "valid_eval_denominator_verified": True,
        "stream_gap_severance_verified": True,
        "address_reuse_illusion_audit_verified": True,
        "e11_alloc_closure_audit_verified": True,
    }


def check_envelope_types(tmp: Path) -> None:
    path = tmp / "envelope.jsonl"
    rv2.write_stream_v2(path, _make_eval_header(), _valid_eval_v2_records()[:1])
    original = path.read_text(encoding="utf-8").splitlines()
    for index, field, value, code in (
        (0, "allow_seq_gaps", "false", "INVALID_HEADER"),
        (0, "allow_seq_gaps", 1, "INVALID_HEADER"),
        (-1, "record_count", True, "TRUNCATED_OR_EXTRA_RECORDS"),
        (-1, "record_count", 1.0, "TRUNCATED_OR_EXTRA_RECORDS"),
        (-1, "valid_eval_count", True, "FOOTER_COUNT_MISMATCH"),
        (-1, "barrier_count", False, "FOOTER_COUNT_MISMATCH"),
        (-1, "stream_gap_count", None, "FOOTER_COUNT_MISMATCH"),
        (-1, "first_seq", False, "FOOTER_SEQ_MISMATCH"),
        (-1, "last_seq", 0.0, "FOOTER_SEQ_MISMATCH"),
    ):
        lines = original.copy()
        obj = json.loads(lines[index])
        if value is None:
            del obj[field]
        else:
            obj[field] = value
        lines[index] = json.dumps(obj)
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        try:
            rv2.load_stream(path)
        except rv2.ReplayValidationError as exc:
            require(exc.code == code, f"unexpected error for {field}: {exc}")
        else:
            raise AssertionError(f"accepted {field}={value!r}")

    rv2.write_stream_v2(path, _make_interval_header(), [])
    rv2.load_stream(path)  # Empty streams use null for both sequence bounds.
    lines = path.read_text(encoding="utf-8").splitlines()
    footer = json.loads(lines[-1])
    del footer["first_seq"]
    lines[-1] = json.dumps(footer)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    try:
        rv2.load_stream(path)
    except rv2.ReplayValidationError as exc:
        require(exc.code == "FOOTER_SEQ_MISMATCH", str(exc))
    else:
        raise AssertionError("accepted missing first_seq on empty stream")


def run_14_counterexamples(tmp: Path) -> List[Dict[str, Any]]:
    """All 14 deliberate counterexamples MUST exit with code 2 and exact error code."""
    results: List[Dict[str, Any]] = []

    def expect_cli_fail(idx: int, name: str, cli_args: List[str], expected_code: str) -> None:
        proc = _run_cli(cli_args, cwd=tmp)
        require(
            proc.returncode == 2,
            f"CE#{idx} '{name}' expected exit code 2, got {proc.returncode} (stderr={proc.stderr!r})",
        )
        require(
            f"[{expected_code}]" in proc.stderr,
            f"CE#{idx} '{name}' wrong error code: expected [{expected_code}], got {proc.stderr!r}",
        )
        results.append({
            "id": idx,
            "counterexample": name,
            "expected_code": expected_code,
            "cli_exit_code": proc.returncode,
            "diagnostic": proc.stderr.strip(),
            "passed_loud_failure": True,
        })

    # CE 1: Mutated result on comparable full-key repeat (re-signed SHA-256)
    recs1 = _valid_eval_v2_records()
    recs1[2] = dict(recs1[2], result=999)
    p1 = tmp / "ce01_result_conflict.jsonl"
    rv2.write_stream_v2(p1, _make_eval_header("ce01"), recs1)
    expect_cli_fail(1, "mutated_result_comparable_conflict", ["verify-eval", str(p1)], "RESULT_CONFLICT")

    # CE 2: Tampered field without updating footer SHA-256
    p2 = tmp / "ce02_checksum.jsonl"
    rv2.write_stream_v2(p2, _make_eval_header("ce02"), _valid_eval_v2_records())
    p2.write_text(
        p2.read_text(encoding="utf-8").replace('"duration_qpc":500', '"duration_qpc":999', 1),
        encoding="utf-8",
    )
    expect_cli_fail(2, "mutated_value_checksum_tamper", ["verify-eval", str(p2)], "CHECKSUM_MISMATCH")

    # CE 3: Non-contiguous seq when allow_seq_gaps=False
    recs3 = _valid_eval_v2_records()
    recs3[1], recs3[2] = recs3[2], recs3[1]
    p3 = tmp / "ce03_non_contiguous_seq.jsonl"
    rv2.write_stream_v2(p3, _make_eval_header("ce03"), recs3)
    expect_cli_fail(3, "non_contiguous_seq", ["verify-eval", str(p3)], "NON_CONTIGUOUS_SEQ")

    # CE 4: Backward out-of-order seq even with allow_seq_gaps=True
    recs4 = _valid_eval_v2_records()
    recs4[0], recs4[1] = recs4[1], recs4[0]
    hdr4 = _make_eval_header("ce04")
    hdr4["allow_seq_gaps"] = True
    p4 = tmp / "ce04_out_of_order_seq.jsonl"
    rv2.write_stream_v2(p4, hdr4, recs4)
    expect_cli_fail(4, "backward_out_of_order_seq", ["verify-eval", str(p4)], "OUT_OF_ORDER_SEQ")

    # CE 5: Duplicate seq
    recs5 = _valid_eval_v2_records()
    recs5[2] = dict(recs5[2], seq=1)
    p5 = tmp / "ce05_duplicate_seq.jsonl"
    rv2.write_stream_v2(p5, _make_eval_header("ce05"), recs5)
    expect_cli_fail(5, "duplicate_seq", ["verify-eval", str(p5)], "DUPLICATE_SEQ")

    # CE 6: Monotonic write_barrier regression
    recs6 = _valid_eval_v2_records()
    recs6[5] = dict(recs6[5], write_barrier=0)
    p6 = tmp / "ce06_monotonic_regression.jsonl"
    rv2.write_stream_v2(p6, _make_eval_header("ce06"), recs6)
    expect_cli_fail(6, "write_barrier_monotonic_regression", ["verify-eval", str(p6)], "MONOTONIC_REGRESSION")

    # CE 7: Truncated stream (missing footer)
    p7 = tmp / "ce07_missing_footer.jsonl"
    rv2.write_stream_v2(p7, _make_eval_header("ce07"), _valid_eval_v2_records())
    lines7 = p7.read_text(encoding="utf-8").splitlines()
    p7.write_text("\n".join(lines7[:-1]) + "\n", encoding="utf-8")
    expect_cli_fail(7, "truncated_missing_footer", ["verify-eval", str(p7)], "TRUNCATED_STREAM")

    # CE 8: Dropped middle line (record count mismatch)
    p8 = tmp / "ce08_missing_middle_record.jsonl"
    rv2.write_stream_v2(p8, _make_eval_header("ce08"), _valid_eval_v2_records())
    lines8 = p8.read_text(encoding="utf-8").splitlines()
    del lines8[3]
    p8.write_text("\n".join(lines8) + "\n", encoding="utf-8")
    expect_cli_fail(8, "truncated_record_count_mismatch", ["verify-eval", str(p8)], "TRUNCATED_OR_EXTRA_RECORDS")

    # CE 9: Byte-truncated half JSON line
    p9 = tmp / "ce09_malformed_json.jsonl"
    rv2.write_stream_v2(p9, _make_eval_header("ce09"), _valid_eval_v2_records())
    raw9 = p9.read_text(encoding="utf-8")
    p9.write_text(raw9[: len(raw9) // 2], encoding="utf-8")
    expect_cli_fail(9, "truncated_mid_json_line", ["verify-eval", str(p9)], "MALFORMED_JSON")

    # CE 10: Inverted interval (end_qpc < start_qpc)
    p10 = tmp / "ce10_inverted_interval.jsonl"
    rv2.write_stream_v2(
        p10,
        _make_interval_header("ce10"),
        [{"record_type": "interval", "seq": 0, "start_qpc": 800, "end_qpc": 300, "tag_id": 1, "thread_slot": 0}],
    )
    expect_cli_fail(10, "inverted_interval_end_lt_start", ["verify-interval", str(p10)], "INVERTED_INTERVAL")

    # CE 11: Schema version mismatch
    p11 = tmp / "ce11_schema_mismatch.jsonl"
    rv2.write_stream_v2(p11, _make_eval_header("ce11"), _valid_eval_v2_records())
    p11.write_text(
        p11.read_text(encoding="utf-8").replace('"schema_version":"2.0"', '"schema_version":"9.9"', 1),
        encoding="utf-8",
    )
    expect_cli_fail(11, "schema_version_mismatch", ["verify-eval", str(p11)], "SCHEMA_VERSION_MISMATCH")

    # CE 12: Anonymization policy violation (forbidden `script_text` injected)
    p12 = tmp / "ce12_anonymization_violation.jsonl"
    bad_rec12 = dict(_valid_eval_v2_records()[0], script_text="has_species_flag = assimilation@prev")
    hdr12 = _make_eval_header("ce12")
    hdr12.update({"record_type": "header", "schema_version": "2.0", "expected_records": 1, "anonymized": True})
    rec12_line = json.dumps(bad_rec12, sort_keys=True, separators=(",", ":"))
    ftr12 = {
        "record_type": "footer",
        "record_count": 1,
        "valid_eval_count": 1,
        "barrier_count": 0,
        "stream_gap_count": 0,
        "dropped_eval_count": 0,
        "first_seq": 0,
        "last_seq": 0,
        "records_sha256": rv2.compute_records_sha256([rec12_line]),
    }
    p12.write_text("\n".join([json.dumps(hdr12), rec12_line, json.dumps(ftr12)]) + "\n", encoding="utf-8")
    expect_cli_fail(12, "anonymization_forbidden_script_text", ["verify-eval", str(p12)], "ANONYMIZATION_VIOLATION")

    # CE 13: Output slot address `a1` (`out_slot_token`) reused across distinct `a2` scopes /
    # distinct `*(uint16_t*)a1` values, while caller attempts narrow key `(expr_id, params_hash, out_slot_token)`!
    p13 = tmp / "ce13_address_reuse_identity_collision.jsonl"
    hdr13 = _make_eval_header("ce13")
    hdr13["key_fields"] = ["expr_id", "params_hash", "out_slot_token"]
    rv2.write_stream_v2(p13, hdr13, _valid_eval_v2_records())
    expect_cli_fail(
        13,
        "output_slot_a1_reuse_with_different_a2_or_u16_id",
        ["verify-eval", str(p13)],
        "ADDRESS_REUSE_IDENTITY_COLLISION",
    )

    # CE 14: Stream drop / gap (`seq` jump or `total_observed_evals` drop) WITHOUT `stream_gap`
    # severance, attempting to silently splice comparable reuse across dropped evaluations!
    p14a = tmp / "ce14a_unsevered_seq_gap.jsonl"
    hdr14a = _make_eval_header("ce14a")
    hdr14a["allow_seq_gaps"] = True
    recs14a = [
        {"record_type": "eval", "seq": 0, "expr_id": 10, "scope_id": 200, "target_gen": 258, "params_hash": 777,
         "state_version": 2, "write_barrier": 1, "result": 88, "duration_qpc": 260, "flags": 0},
        {"record_type": "eval", "seq": 501, "expr_id": 10, "scope_id": 200, "target_gen": 258, "params_hash": 777,
         "state_version": 2, "write_barrier": 1, "result": 88, "duration_qpc": 310, "flags": 0},
    ]
    rv2.write_stream_v2(p14a, hdr14a, recs14a)
    expect_cli_fail(
        14,
        "unsevered_stream_gap_silent_drop_across_evals",
        ["verify-eval", str(p14a)],
        "UNSEVERED_STREAM_GAP",
    )

    # Also verify CE 14b: `total_observed_evals` > `valid_eval_count + dropped_eval_count` (silent tail drop)
    p14b = tmp / "ce14b_unaccounted_observed_drop.jsonl"
    hdr14b = _make_eval_header("ce14b")
    hdr14b["total_observed_evals"] = 9999
    rv2.write_stream_v2(p14b, hdr14b, _valid_eval_v2_records())
    proc14b = _run_cli(["verify-eval", str(p14b)], cwd=tmp)
    require(
        proc14b.returncode == 2 and "[UNSEVERED_STREAM_GAP]" in proc14b.stderr,
        f"CE#14b expected [UNSEVERED_STREAM_GAP], got rc={proc14b.returncode} stderr={proc14b.stderr!r}",
    )

    return results


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Hermetic 14-counterexample test suite for replayer_v2.py")
    ap.add_argument("--out", type=Path, default=None, help="Optional JSON output path (defaults to stdout only)")
    args = ap.parse_args(argv)

    with tempfile.TemporaryDirectory(prefix="mts_replay_v2_test_") as td:
        tmp = Path(td)
        pos = run_positive_v2_tests(tmp)
        check_envelope_types(tmp)
        ces = run_14_counterexamples(tmp)

        require(len(ces) == 14, f"expected 14 counterexamples, got {len(ces)}")
        require(all(c["passed_loud_failure"] for c in ces), "all 14 counterexamples must pass loud failure")
        report = {
            "suite": "mt/tools/replay_v2 Offline Replayer v2 & 14-Counterexample Test Suite",
            "schema_version": "2.0",
            "status": "ALL_PASS",
            "positive_tests": pos,
            "counterexamples_total": len(ces),
            "counterexamples_passed": sum(1 for c in ces if c["passed_loud_failure"]),
            "counterexamples": ces,
        }
        rendered = json.dumps(report, indent=2, ensure_ascii=False) + "\n"
        # Exercise file serialization inside scratch without polluting the source tree
        (tmp / "test_replayer_v2_results.json").write_text(rendered, encoding="utf-8")

    if args.out is not None:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(rendered, encoding="utf-8")
    sys.stdout.write(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
