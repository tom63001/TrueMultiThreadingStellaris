#!/usr/bin/env python3
"""Standalone offline replay, address-reuse & E11 allocation verifier (schema v2.0).

Pure Python 3 standard-library developer verification tool (zero external pip
dependencies, zero hardcoded repository or save-game paths, zero resident code
in player `version.dll`):
  1. Strict separation of `eval`, `barrier`, and `stream_gap` records:
     - 100% of evaluation percentages, duplicate rates, allocation hit rates, and
       naive-scan coverage percentages use `valid_eval_records` as sole denominator.
  2. Deterministic seedless Naive O(N^2) vs Indexed O(N) cross-check:
     - Full 100% backward scan when `len(records) <= naive_full_limit`
       (or `--naive-limit 0` for unconditional 100% full scan);
     - Deterministic stratified audit (prefix + suffix + all conflicts +
       first 16 evals after every `stream_gap` + top 100 duration matches +
       evenly strided checkpoints) on multi-million-record streams.
  3. Explicit `stream_gap` severance & anti-silent-drop enforcement (#14):
     - Every `stream_gap` (`dropped_records > 0`) or `FLAG_SAMPLED_DROP_BEFORE`
       acts as an uncrossable global invalidation barrier (`invalidated_by_stream_gap`).
     - Any unannounced drop (`total_observed_evals` mismatch or `seq` gap without
       `stream_gap` / `FLAG_SAMPLED_DROP_BEFORE`) fails loudly with `[UNSEVERED_STREAM_GAP]`.
  4. Output-slot address `a1` reuse vs `a2` scope identity guard & illusion audit (#13):
     - Rejects narrow keys omitting `scope_id`/`target_gen` or abusing `out_slot_token`
       with `[ADDRESS_REUSE_IDENTITY_COLLISION]`;
     - Quantifies legacy `(expr_id, params_hash, out_slot_token)` adjacent-repeat illusion
       vs true full-identity `(expr_id, scope_id, target_gen, params_hash)` + `*(uint16_t*)a1`
       reuse and `caller_scope_id` reuse on the same stream.
  5. Integrated E11 thread-local heap-allocation & `char[256]` stack eligibility audit:
     - Tallies `heap_allocs`, `heap_reallocs`, `heap_frees`, `heap_bytes`, single vs multi
       alloc per call (`saved_event_targets > 4` detection), lifetime closure (`allocs == frees`),
       and `<=15B` SSO vs `16..255B` stack-256 fast-path vs `>=256B` fallback shares.
"""

from __future__ import annotations

import argparse
import collections
import hashlib
import json
import sys
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

SCHEMA_VERSION_V2 = "2.0"
SCHEMA_VERSION_V1 = "1.0"

EVAL_STREAM_TYPE_V2 = "mts.replay.eval_stream.v2"
EVAL_STREAM_TYPE_V1 = "mts.replay.eval_stream.v1"
INTERVAL_STREAM_TYPE_V2 = "mts.replay.interval_stream.v2"
INTERVAL_STREAM_TYPE_V1 = "mts.replay.interval_stream.v1"

FLAG_RNG_CONSUMED = 1 << 0
FLAG_SHORT_CIRCUITED = 1 << 1
FLAG_POSSIBLE_SIDE_EFFECT = 1 << 2
FLAG_SAMPLED_DROP_BEFORE = 1 << 3

DEFAULT_KEY_FIELDS = ("expr_id", "scope_id", "target_gen", "params_hash")
REQUIRED_SCOPE_IDENTITY_FIELDS = ("scope_id", "target_gen")

FORBIDDEN_KEYS = frozenset({
    "script",
    "script_text",
    "source",
    "source_text",
    "trigger_name",
    "event_name",
    "effect_name",
    "species_name",
    "country_name",
    "planet_name",
    "flag_name",
    "object_memory",
    "raw_mem",
    "memory",
    "raw_bytes",
    "ptr",
    "pointer",
    "address",
    "save_data",
    "gamestate",
    "asset",
})

ALLOWED_DATA_STRINGS = frozenset({"eval", "barrier", "stream_gap", "interval"})

OPTIONAL_EVAL_NONNEG_INT_FIELDS = (
    "caller_id",
    "caller_scope_id",
    "out_slot_token",
    "base_len",
    "suffix_len",
    "formatted_len",
    "heap_allocs",
    "heap_reallocs",
    "heap_frees",
    "heap_bytes",
    "month_idx",
)


class ReplayValidationError(Exception):
    """Fail-fast validation or counterexample detection error."""

    def __init__(self, code: str, message: str):
        super().__init__(f"[{code}] {message}")
        self.code = code
        self.message = message


def _is_strict_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def _canonical_json(obj: Dict[str, Any]) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def compute_records_sha256(raw_record_lines: Sequence[str]) -> str:
    payload = "\n".join(raw_record_lines).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def check_anonymization(record: Dict[str, Any], line_no: int) -> None:
    """Enforce strict anonymization: anonymized ints only, zero script/raw memory/pointers."""
    for k, v in record.items():
        kl = k.lower()
        if kl in FORBIDDEN_KEYS or any(bad in kl for bad in ("script", "raw_mem", "gamestate", "save_data")):
            raise ReplayValidationError(
                "ANONYMIZATION_VIOLATION",
                f"line {line_no}: forbidden key '{k}' violates strict anonymization policy",
            )
        if isinstance(v, str):
            if k != "record_type" or v not in ALLOWED_DATA_STRINGS:
                raise ReplayValidationError(
                    "ANONYMIZATION_VIOLATION",
                    f"line {line_no}: unexpected string value in data field '{k}' (only anonymized ints allowed)",
                )
        elif isinstance(v, (dict, list)):
            raise ReplayValidationError(
                "ANONYMIZATION_VIOLATION",
                f"line {line_no}: nested container in data field '{k}' is forbidden in v2 records",
            )


def write_stream_v2(
    path: Path,
    header: Dict[str, Any],
    records: Sequence[Dict[str, Any]],
) -> Dict[str, Any]:
    """Write a canonical v2.0 NDJSON stream with separated eval/barrier/gap footer counts."""
    hdr = dict(header)
    hdr["record_type"] = "header"
    hdr["schema_version"] = SCHEMA_VERSION_V2
    hdr["expected_records"] = len(records)
    hdr["anonymized"] = True

    rec_lines: List[str] = []
    valid_eval_count = 0
    barrier_count = 0
    stream_gap_count = 0
    dropped_eval_count = 0

    for idx, rec in enumerate(records, start=2):
        check_anonymization(rec, idx)
        rt = rec.get("record_type")
        if rt == "eval":
            valid_eval_count += 1
        elif rt == "barrier":
            barrier_count += 1
        elif rt == "stream_gap":
            stream_gap_count += 1
            dropped_eval_count += int(rec.get("dropped_records", 0))
        rec_lines.append(_canonical_json(rec))

    footer: Dict[str, Any] = {
        "record_type": "footer",
        "record_count": len(records),
        "first_seq": records[0]["seq"] if records else None,
        "last_seq": records[-1]["seq"] if records else None,
        "records_sha256": compute_records_sha256(rec_lines),
    }
    if hdr.get("stream_type") == EVAL_STREAM_TYPE_V2:
        footer["valid_eval_count"] = valid_eval_count
        footer["barrier_count"] = barrier_count
        footer["stream_gap_count"] = stream_gap_count
        footer["dropped_eval_count"] = dropped_eval_count

    lines = [_canonical_json(hdr)] + rec_lines + [_canonical_json(footer)]
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return footer


def _validate_key_fields_policy(header: Dict[str, Any], records: Sequence[Dict[str, Any]]) -> Tuple[str, ...]:
    raw_kf = header.get("key_fields", list(DEFAULT_KEY_FIELDS))
    if not isinstance(raw_kf, list) or not raw_kf or not all(isinstance(x, str) for x in raw_kf):
        raise ReplayValidationError("INVALID_HEADER", "header.key_fields must be non-empty list of strings")

    key_fields = tuple(raw_kf)

    # Counterexample #13 guard: `out_slot_token` (RCX = a1 stack output slot address) MUST NEVER
    # be used as cache identity, and `scope_id`/`target_gen` (RDX = a2 scope identity) MUST NOT be omitted!
    uses_slot_token = "out_slot_token" in key_fields
    has_scope_identity = ("scope_id" in key_fields and "target_gen" in key_fields) or ("caller_scope_id" in key_fields)
    if uses_slot_token or not has_scope_identity:
        seen_narrow: Dict[Tuple[Any, ...], Dict[str, Any]] = {}
        witness_msg = ""
        for rec in records:
            if rec.get("record_type") != "eval":
                continue
            if any(f not in rec for f in key_fields):
                continue
            nk = tuple(rec[f] for f in key_fields)
            prev = seen_narrow.get(nk)
            if prev is not None:
                if (prev.get("scope_id") != rec.get("scope_id")
                        or prev.get("target_gen") != rec.get("target_gen")
                        or prev.get("result") != rec.get("result")):
                    witness_msg = (
                        f" (concrete collision witness: seq={rec['seq']} vs prior_seq={prev['seq']} "
                        f"reused narrow key {dict(zip(key_fields, nk))} across scope=({prev.get('scope_id')},{prev.get('target_gen')})"
                        f"->({rec.get('scope_id')},{rec.get('target_gen')}), "
                        f"result={prev.get('result')}->{rec.get('result')})"
                    )
                    break
            seen_narrow[nk] = rec
        raise ReplayValidationError(
            "ADDRESS_REUSE_IDENTITY_COLLISION",
            f"Unsafe narrow/slot-address key_fields={list(key_fields)} omits full a2 scope/generation identity "
            f"or includes out_slot_token (a1){witness_msg}",
        )

    return key_fields


def load_stream(
    path: Path,
    expected_kind: Optional[str] = None,  # 'eval' or 'interval'
    verify_digest: bool = True,
    accept_v1: bool = False,
) -> Tuple[Dict[str, Any], List[Dict[str, Any]], Dict[str, Any]]:
    """Read and strictly validate a v2.0 (or optional legacy v1.0) NDJSON stream."""
    if not path.exists():
        raise ReplayValidationError("FILE_NOT_FOUND", f"Stream file does not exist: {path}")

    header: Optional[Dict[str, Any]] = None
    pending_last: Optional[Tuple[int, str, Dict[str, Any]]] = None
    data_entries: List[Tuple[int, str, Dict[str, Any]]] = []
    hasher = hashlib.sha256()
    non_empty_count = 0

    with path.open("r", encoding="utf-8") as f:
        for raw_line in f:
            line = raw_line.rstrip("\r\n")
            if line.strip() == "":
                continue
            non_empty_count += 1
            idx = non_empty_count
            try:
                obj = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ReplayValidationError(
                    "MALFORMED_JSON",
                    f"line {idx}: JSON decode error (possible truncation/corruption): {exc}",
                ) from exc
            if not isinstance(obj, dict):
                raise ReplayValidationError("MALFORMED_RECORD", f"line {idx}: JSON record must be an object")

            if header is None:
                header = obj
            else:
                if pending_last is not None:
                    prev_idx, prev_line, prev_obj = pending_last
                    if verify_digest:
                        if data_entries:
                            hasher.update(b"\n")
                        hasher.update(prev_line.encode("utf-8"))
                    data_entries.append((prev_idx, "", prev_obj))
                pending_last = (idx, line, obj)

    if non_empty_count < 2 or header is None or pending_last is None:
        raise ReplayValidationError(
            "TRUNCATED_STREAM",
            f"Stream has only {non_empty_count} non-empty line(s); requires header + footer",
        )

    footer_line_no, _, footer = pending_last
    if header.get("record_type") != "header":
        raise ReplayValidationError("MISSING_HEADER", "line 1: record_type must be 'header'")

    sver = header.get("schema_version")
    allowed_vers = (SCHEMA_VERSION_V2, SCHEMA_VERSION_V1) if accept_v1 else (SCHEMA_VERSION_V2,)
    if sver not in allowed_vers:
        raise ReplayValidationError(
            "SCHEMA_VERSION_MISMATCH",
            f"Unsupported schema_version={sver!r}, expected {allowed_vers}",
        )

    if header.get("anonymized") is not True:
        raise ReplayValidationError("ANONYMIZATION_VIOLATION", "header.anonymized must be true")

    stream_type = header.get("stream_type")
    if sver == SCHEMA_VERSION_V2:
        valid_eval_types = (EVAL_STREAM_TYPE_V2,)
        valid_int_types = (INTERVAL_STREAM_TYPE_V2,)
    else:
        valid_eval_types = (EVAL_STREAM_TYPE_V1,)
        valid_int_types = (INTERVAL_STREAM_TYPE_V1,)

    if stream_type in valid_eval_types:
        actual_kind = "eval"
    elif stream_type in valid_int_types:
        actual_kind = "interval"
    else:
        raise ReplayValidationError("UNKNOWN_STREAM_TYPE", f"Unknown stream_type={stream_type!r} for v{sver}")

    if expected_kind is not None and actual_kind != expected_kind:
        raise ReplayValidationError(
            "STREAM_TYPE_MISMATCH",
            f"Expected {expected_kind} stream, got stream_type={stream_type!r}",
        )

    qpc_hz = header.get("qpc_frequency_hz")
    if not _is_strict_int(qpc_hz) or qpc_hz <= 0:
        raise ReplayValidationError("INVALID_HEADER", f"qpc_frequency_hz must be positive int, got {qpc_hz!r}")
    expected_records = header.get("expected_records")
    if not _is_strict_int(expected_records) or expected_records < 0:
        raise ReplayValidationError("INVALID_HEADER", "expected_records must be non-negative int")

    if footer.get("record_type") != "footer":
        raise ReplayValidationError(
            "TRUNCATED_STREAM",
            f"Final line {footer_line_no} has record_type={footer.get('record_type')!r}, expected 'footer'",
        )

    actual_count = len(data_entries)
    count = footer.get("record_count")
    if not _is_strict_int(count) or count != actual_count or expected_records != actual_count:
        raise ReplayValidationError(
            "TRUNCATED_OR_EXTRA_RECORDS",
            f"Record count mismatch: header.expected_records={expected_records}, "
            f"footer.record_count={footer.get('record_count')}, actual={actual_count}",
        )

    if verify_digest:
        actual_sha = hasher.hexdigest()
        expected_sha = footer.get("records_sha256")
        if actual_sha != expected_sha:
            raise ReplayValidationError(
                "CHECKSUM_MISMATCH",
                f"Data records SHA-256 mismatch: expected={expected_sha}, actual={actual_sha}",
            )

    allow_seq_gaps = header.get("allow_seq_gaps", False)
    if not isinstance(allow_seq_gaps, bool):
        raise ReplayValidationError("INVALID_HEADER", "allow_seq_gaps must be a boolean")
    records: List[Dict[str, Any]] = []

    if actual_kind == "eval":
        _validate_eval_records_v2(header, footer, data_entries, allow_seq_gaps, sver == SCHEMA_VERSION_V2, records)
        _validate_key_fields_policy(header, records)
    else:
        tag_map = header.get("tag_map")
        if not isinstance(tag_map, dict) or not tag_map:
            raise ReplayValidationError("INVALID_HEADER", "interval_stream requires non-empty header.tag_map")
        _validate_interval_records(data_entries, allow_seq_gaps, tag_map, records)

    expected_first = records[0]["seq"] if records else None
    expected_last = records[-1]["seq"] if records else None
    first, last = footer.get("first_seq"), footer.get("last_seq")
    if ((sver == SCHEMA_VERSION_V2 and not {"first_seq", "last_seq"} <= footer.keys())
            or first != expected_first or last != expected_last
            or (records and not (_is_strict_int(first) and _is_strict_int(last)))):
        raise ReplayValidationError(
            "FOOTER_SEQ_MISMATCH",
            f"Footer seq bounds mismatch: expected ({expected_first}, {expected_last}), "
            f"got ({footer.get('first_seq')}, {footer.get('last_seq')})",
        )

    return header, records, footer


def _validate_eval_records_v2(
    header: Dict[str, Any],
    footer: Dict[str, Any],
    data_entries: Sequence[Tuple[int, str, Dict[str, Any]]],
    allow_seq_gaps: bool,
    is_v2: bool,
    out_records: List[Dict[str, Any]],
) -> None:
    prev_seq: Optional[int] = None
    prev_wb: Optional[int] = None
    prev_sv: Optional[int] = None
    prev_was_stream_gap = False

    valid_eval_count = 0
    barrier_count = 0
    stream_gap_count = 0
    dropped_eval_sum = 0

    for line_no, _, rec in data_entries:
        check_anonymization(rec, line_no)
        rtype = rec.get("record_type")
        allowed_rtypes = ("eval", "barrier", "stream_gap") if is_v2 else ("eval", "barrier")
        if rtype not in allowed_rtypes:
            raise ReplayValidationError(
                "INVALID_RECORD_TYPE",
                f"line {line_no}: expected one of {allowed_rtypes}, got {rtype!r}",
            )

        seq = rec.get("seq")
        if not _is_strict_int(seq) or seq < 0:
            raise ReplayValidationError("INVALID_SEQ", f"line {line_no}: seq must be non-negative int")

        seq_jumped = False
        if prev_seq is not None:
            if seq == prev_seq:
                raise ReplayValidationError("DUPLICATE_SEQ", f"line {line_no}: duplicate seq={seq}")
            if seq < prev_seq:
                raise ReplayValidationError(
                    "OUT_OF_ORDER_SEQ",
                    f"line {line_no}: out-of-order seq={seq} after prev_seq={prev_seq}",
                )
            if seq != prev_seq + 1:
                if not allow_seq_gaps:
                    raise ReplayValidationError(
                        "NON_CONTIGUOUS_SEQ",
                        f"line {line_no}: non-contiguous seq={seq} after prev_seq={prev_seq} (allow_seq_gaps=false)",
                    )
                seq_jumped = True
        elif not allow_seq_gaps and seq != 0:
            raise ReplayValidationError(
                "NON_CONTIGUOUS_SEQ",
                f"line {line_no}: first seq={seq}, expected 0 (allow_seq_gaps=false)",
            )

        # Counterexample #14 invariant: even when allow_seq_gaps=True, any jump in seq means records
        # were omitted between prev_seq and seq, so the gap MUST be explicitly severed by a `stream_gap`
        # record or `FLAG_SAMPLED_DROP_BEFORE` on the resuming eval!
        if seq_jumped:
            has_drop_flag = (rtype == "eval") and bool(rec.get("flags", 0) & FLAG_SAMPLED_DROP_BEFORE)
            if rtype != "stream_gap" and not prev_was_stream_gap and not has_drop_flag:
                raise ReplayValidationError(
                    "UNSEVERED_STREAM_GAP",
                    f"line {line_no}: seq jumped from {prev_seq} to {seq} without explicit stream_gap record "
                    f"or FLAG_SAMPLED_DROP_BEFORE severance",
                )

        prev_seq = seq

        sv = rec.get("state_version")
        wb = rec.get("write_barrier")
        if not _is_strict_int(sv) or sv < 0:
            raise ReplayValidationError("INVALID_FIELD", f"line {line_no}: state_version must be non-negative int")
        if not _is_strict_int(wb) or wb < 0:
            raise ReplayValidationError("INVALID_FIELD", f"line {line_no}: write_barrier must be non-negative int")
        if prev_sv is not None and sv < prev_sv:
            raise ReplayValidationError(
                "MONOTONIC_REGRESSION",
                f"line {line_no}: state_version regressed from {prev_sv} to {sv}",
            )
        if prev_wb is not None and wb < prev_wb:
            raise ReplayValidationError(
                "MONOTONIC_REGRESSION",
                f"line {line_no}: write_barrier regressed from {prev_wb} to {wb}",
            )

        if rtype == "eval":
            valid_eval_count += 1
            for fld in ("expr_id", "scope_id", "target_gen", "params_hash", "duration_qpc"):
                val = rec.get(fld)
                if not _is_strict_int(val) or val < 0:
                    raise ReplayValidationError(
                        "INVALID_FIELD",
                        f"line {line_no}: eval.{fld} must be non-negative int, got {val!r}",
                    )
            if not _is_strict_int(rec.get("result")):
                raise ReplayValidationError(
                    "INVALID_FIELD",
                    f"line {line_no}: eval.result must be int, got {rec.get('result')!r}",
                )
            flags = rec.get("flags", 0)
            if not _is_strict_int(flags) or flags < 0:
                raise ReplayValidationError("INVALID_FIELD", f"line {line_no}: eval.flags must be non-negative int")
            for opt_fld in OPTIONAL_EVAL_NONNEG_INT_FIELDS:
                if opt_fld in rec:
                    ov = rec[opt_fld]
                    if not _is_strict_int(ov) or ov < 0:
                        raise ReplayValidationError(
                            "INVALID_FIELD",
                            f"line {line_no}: eval.{opt_fld} must be non-negative int, got {ov!r}",
                        )
            if "qpc_start" in rec or "qpc_end" in rec:
                qs = rec.get("qpc_start")
                qe = rec.get("qpc_end")
                if not (_is_strict_int(qs) and _is_strict_int(qe) and 0 <= qs <= qe):
                    raise ReplayValidationError(
                        "INVERTED_TIMESTAMP",
                        f"line {line_no}: invalid qpc_start={qs!r}, qpc_end={qe!r}",
                    )
            prev_was_stream_gap = False

        elif rtype == "barrier":
            barrier_count += 1
            if prev_wb is not None and wb <= prev_wb:
                raise ReplayValidationError(
                    "BARRIER_NOT_ADVANCING",
                    f"line {line_no}: barrier.write_barrier={wb} must strictly exceed prev={prev_wb}",
                )
            bkind = rec.get("barrier_kind")
            if not _is_strict_int(bkind) or bkind not in (1, 2, 3, 4, 5):
                raise ReplayValidationError("INVALID_FIELD", f"line {line_no}: invalid barrier_kind={bkind!r}")
            aff = rec.get("affected_scope_id")
            if aff is not None and (not _is_strict_int(aff) or aff < 0):
                raise ReplayValidationError("INVALID_FIELD", f"line {line_no}: invalid affected_scope_id={aff!r}")
            prev_was_stream_gap = False

        else:  # stream_gap
            stream_gap_count += 1
            dropped = rec.get("dropped_records")
            if not _is_strict_int(dropped) or dropped <= 0:
                raise ReplayValidationError(
                    "INVALID_FIELD",
                    f"line {line_no}: stream_gap.dropped_records must be positive int, got {dropped!r}",
                )
            gkind = rec.get("gap_kind")
            if not _is_strict_int(gkind) or gkind not in (1, 2, 3):
                raise ReplayValidationError("INVALID_FIELD", f"line {line_no}: invalid stream_gap.gap_kind={gkind!r}")
            dropped_eval_sum += dropped
            prev_was_stream_gap = True

        prev_sv = sv
        prev_wb = wb
        out_records.append(rec)

    if is_v2:
        for fk, expected_v in (
            ("valid_eval_count", valid_eval_count),
            ("barrier_count", barrier_count),
            ("stream_gap_count", stream_gap_count),
            ("dropped_eval_count", dropped_eval_sum),
        ):
            if not _is_strict_int(footer.get(fk)) or footer[fk] != expected_v:
                raise ReplayValidationError(
                    "FOOTER_COUNT_MISMATCH",
                    f"footer.{fk}={footer.get(fk)} != actual {expected_v}",
                )

    if "total_observed_evals" in header:
        obs = header["total_observed_evals"]
        if not _is_strict_int(obs) or obs < valid_eval_count:
            raise ReplayValidationError(
                "INVALID_HEADER",
                f"header.total_observed_evals={obs!r} invalid (valid_eval_count={valid_eval_count})",
            )
        if obs != valid_eval_count + dropped_eval_sum:
            raise ReplayValidationError(
                "UNSEVERED_STREAM_GAP",
                f"Unaccounted dropped evaluations: header.total_observed_evals={obs} != "
                f"valid_eval_count({valid_eval_count}) + stream_gap.dropped_records({dropped_eval_sum}); "
                f"silent drops without stream_gap severance are forbidden",
            )


def _validate_interval_records(
    data_entries: Sequence[Tuple[int, str, Dict[str, Any]]],
    allow_seq_gaps: bool,
    tag_map: Dict[str, Any],
    out_records: List[Dict[str, Any]],
) -> None:
    prev_seq: Optional[int] = None
    for line_no, _, rec in data_entries:
        check_anonymization(rec, line_no)
        if rec.get("record_type") != "interval":
            raise ReplayValidationError(
                "INVALID_RECORD_TYPE",
                f"line {line_no}: expected 'interval', got {rec.get('record_type')!r}",
            )
        seq = rec.get("seq")
        if not _is_strict_int(seq) or seq < 0:
            raise ReplayValidationError("INVALID_SEQ", f"line {line_no}: seq must be non-negative int")
        if prev_seq is not None:
            if seq == prev_seq:
                raise ReplayValidationError("DUPLICATE_SEQ", f"line {line_no}: duplicate seq={seq}")
            if seq < prev_seq:
                raise ReplayValidationError(
                    "OUT_OF_ORDER_SEQ",
                    f"line {line_no}: out-of-order seq={seq} after prev_seq={prev_seq}",
                )
            if not allow_seq_gaps and seq != prev_seq + 1:
                raise ReplayValidationError(
                    "NON_CONTIGUOUS_SEQ",
                    f"line {line_no}: non-contiguous seq={seq} after prev_seq={prev_seq}",
                )
        elif not allow_seq_gaps and seq != 0:
            raise ReplayValidationError("NON_CONTIGUOUS_SEQ", f"line {line_no}: first seq={seq}, expected 0")
        prev_seq = seq

        sq = rec.get("start_qpc")
        eq = rec.get("end_qpc")
        if not (_is_strict_int(sq) and _is_strict_int(eq)) or sq < 0 or eq < 0:
            raise ReplayValidationError("INVALID_TIMESTAMP", f"line {line_no}: start_qpc/end_qpc must be non-negative")
        if eq < sq:
            raise ReplayValidationError("INVERTED_INTERVAL", f"line {line_no}: end_qpc={eq} < start_qpc={sq}")
        tag_id = rec.get("tag_id")
        if not _is_strict_int(tag_id) or str(tag_id) not in tag_map:
            raise ReplayValidationError("UNKNOWN_TAG_ID", f"line {line_no}: tag_id={tag_id!r} not in header.tag_map")
        tslot = rec.get("thread_slot")
        if not _is_strict_int(tslot) or tslot < 0:
            raise ReplayValidationError("INVALID_FIELD", f"line {line_no}: thread_slot must be non-negative int")

        out_records.append(rec)


# =============================================================================
# Track 1: Eval Stream v2 Replay (Naive Sequential Scan vs Indexed Lookup)
# =============================================================================

EvalDecision = Tuple[int, str, Optional[int], bool, int]
# (seq, classification, prior_seq, is_conflict_or_diff, duplicate_qpc)


def _eval_key(rec: Dict[str, Any], key_fields: Sequence[str]) -> Tuple[int, ...]:
    return tuple(rec[f] for f in key_fields)


def replay_eval_naive_at(
    records: Sequence[Dict[str, Any]],
    i: int,
    key_fields: Sequence[str] = DEFAULT_KEY_FIELDS,
) -> EvalDecision:
    """Zero-index O(N) backward sequential scan oracle for eval record at index i."""
    cur = records[i]
    cur_key = _eval_key(cur, key_fields)
    cur_scope = cur["scope_id"]
    cur_wb = cur["write_barrier"]
    cur_sv = cur["state_version"]
    cur_flags = cur.get("flags", 0)
    cur_res = cur["result"]
    cur_dur = cur["duration_qpc"]

    saw_barrier = False
    saw_gap = bool(cur_flags & FLAG_SAMPLED_DROP_BEFORE)
    prior: Optional[Dict[str, Any]] = None

    for j in range(i - 1, -1, -1):
        prev = records[j]
        prt = prev["record_type"]
        if prt == "stream_gap":
            saw_gap = True
            continue
        if prt == "barrier":
            aff = prev["affected_scope_id"]
            if aff is None or aff == cur_scope:
                saw_barrier = True
            continue
        if _eval_key(prev, key_fields) == cur_key:
            prior = prev
            break
        if prev.get("flags", 0) & FLAG_SAMPLED_DROP_BEFORE:
            saw_gap = True

    if prior is None:
        return (cur["seq"], "cold_miss", None, False, 0)

    prior_seq = prior["seq"]
    # Stream gap severance takes top precedence over barrier/version when a drop intervened!
    if saw_gap:
        return (cur["seq"], "invalidated_by_stream_gap", prior_seq, False, 0)
    if saw_barrier or prior["write_barrier"] != cur_wb:
        return (cur["seq"], "invalidated_by_barrier", prior_seq, False, 0)
    if prior["state_version"] != cur_sv:
        return (cur["seq"], "invalidated_by_version", prior_seq, False, 0)
    if (cur_flags & (FLAG_RNG_CONSUMED | FLAG_POSSIBLE_SIDE_EFFECT)) or (
        prior.get("flags", 0) & (FLAG_RNG_CONSUMED | FLAG_POSSIBLE_SIDE_EFFECT)
    ):
        is_diff = prior["result"] != cur_res
        return (cur["seq"], "excluded_impure", prior_seq, is_diff, 0)
    if prior["result"] != cur_res:
        return (cur["seq"], "result_conflict", prior_seq, True, 0)
    return (cur["seq"], "comparable_match", prior_seq, False, cur_dur)


def replay_eval_naive(
    records: Sequence[Dict[str, Any]],
    key_fields: Sequence[str] = DEFAULT_KEY_FIELDS,
) -> List[EvalDecision]:
    return [
        replay_eval_naive_at(records, i, key_fields)
        for i, cur in enumerate(records)
        if cur["record_type"] == "eval"
    ]


def replay_eval_indexed(
    records: Sequence[Dict[str, Any]],
    key_fields: Sequence[str] = DEFAULT_KEY_FIELDS,
) -> List[EvalDecision]:
    """O(N) hash-indexed lookup implementation matching naive stream_gap & barrier semantics."""
    decisions: List[EvalDecision] = []
    last_seen: Dict[Tuple[int, ...], Tuple[int, int, int, int, int, int]] = {}
    last_global_barrier_idx = -1
    last_scoped_barrier_idx: Dict[int, int] = {}
    last_gap_idx = -1

    for i, cur in enumerate(records):
        rt = cur["record_type"]
        if rt == "stream_gap":
            last_gap_idx = i
            continue
        if rt == "barrier":
            aff = cur["affected_scope_id"]
            if aff is None:
                last_global_barrier_idx = i
            else:
                last_scoped_barrier_idx[aff] = i
            continue

        cur_flags = cur.get("flags", 0)
        if cur_flags & FLAG_SAMPLED_DROP_BEFORE:
            last_gap_idx = i

        cur_key = _eval_key(cur, key_fields)
        cur_scope = cur["scope_id"]
        cur_wb = cur["write_barrier"]
        cur_sv = cur["state_version"]
        cur_res = cur["result"]
        cur_dur = cur["duration_qpc"]

        prev = last_seen.get(cur_key)
        if prev is None:
            decisions.append((cur["seq"], "cold_miss", None, False, 0))
        else:
            p_idx, p_seq, p_wb, p_sv, p_res, p_flags = prev
            scoped_b = last_scoped_barrier_idx.get(cur_scope, -1)
            saw_gap = last_gap_idx > p_idx
            saw_barrier = (last_global_barrier_idx > p_idx) or (scoped_b > p_idx) or (p_wb != cur_wb)

            if saw_gap:
                decisions.append((cur["seq"], "invalidated_by_stream_gap", p_seq, False, 0))
            elif saw_barrier:
                decisions.append((cur["seq"], "invalidated_by_barrier", p_seq, False, 0))
            elif p_sv != cur_sv:
                decisions.append((cur["seq"], "invalidated_by_version", p_seq, False, 0))
            elif (cur_flags & (FLAG_RNG_CONSUMED | FLAG_POSSIBLE_SIDE_EFFECT)) or (
                p_flags & (FLAG_RNG_CONSUMED | FLAG_POSSIBLE_SIDE_EFFECT)
            ):
                decisions.append((cur["seq"], "excluded_impure", p_seq, p_res != cur_res, 0))
            elif p_res != cur_res:
                decisions.append((cur["seq"], "result_conflict", p_seq, True, 0))
            else:
                decisions.append((cur["seq"], "comparable_match", p_seq, False, cur_dur))

        last_seen[cur_key] = (i, cur["seq"], cur_wb, cur_sv, cur_res, cur_flags)
    return decisions


def audit_address_reuse_and_e11_allocs(
    records: Sequence[Dict[str, Any]],
    valid_eval_count: int,
) -> Dict[str, Any]:
    """Audit (1) RCX=a1 output-slot reuse illusion vs true identity, and (2) E11 real heap allocations."""
    has_slot_tok = False
    has_caller_scope = False
    has_alloc_telemetry = False

    adj_comparable_pairs = 0
    adj_legacy_slot_repeats = 0
    adj_legacy_slot_diff_scope = 0
    adj_legacy_slot_diff_result = 0
    prev_eval: Optional[Dict[str, Any]] = None
    saw_intervening_gap_or_barrier = False

    caller_scope_evals = 0

    alloc_eval_calls = 0
    single_alloc_evals = 0
    multi_alloc_evals = 0
    total_heap_allocs = 0
    total_heap_reallocs = 0
    total_heap_frees = 0
    total_heap_bytes = 0
    unpaired_eval_calls = 0

    fmt_zero_invalid = 0
    fmt_sso_1_to_15 = 0
    fmt_stack256_16_to_255 = 0
    fmt_overlong_ge_256 = 0
    base_len_ge_6_evals = 0

    for rec in records:
        rt = rec["record_type"]
        if rt in ("barrier", "stream_gap"):
            saw_intervening_gap_or_barrier = True
            continue

        if rec.get("flags", 0) & FLAG_SAMPLED_DROP_BEFORE:
            saw_intervening_gap_or_barrier = True

        if "out_slot_token" in rec:
            has_slot_tok = True
            if prev_eval is not None and not saw_intervening_gap_or_barrier:
                adj_comparable_pairs += 1
                same_legacy = (
                    prev_eval["expr_id"] == rec["expr_id"]
                    and prev_eval["params_hash"] == rec["params_hash"]
                    and prev_eval.get("out_slot_token") == rec.get("out_slot_token")
                    and prev_eval["write_barrier"] == rec["write_barrier"]
                )
                if same_legacy:
                    adj_legacy_slot_repeats += 1
                    if (prev_eval["scope_id"] != rec["scope_id"]
                            or prev_eval["target_gen"] != rec["target_gen"]):
                        adj_legacy_slot_diff_scope += 1
                    if prev_eval["result"] != rec["result"]:
                        adj_legacy_slot_diff_result += 1

        if "caller_scope_id" in rec:
            has_caller_scope = True
            caller_scope_evals += 1

        if "heap_allocs" in rec or "heap_frees" in rec or "heap_bytes" in rec:
            has_alloc_telemetry = True
            ha = rec.get("heap_allocs", 0)
            hr = rec.get("heap_reallocs", 0)
            hf = rec.get("heap_frees", 0)
            hb = rec.get("heap_bytes", 0)
            total_heap_allocs += ha
            total_heap_reallocs += hr
            total_heap_frees += hf
            total_heap_bytes += hb
            if ha != hf:
                unpaired_eval_calls += 1
            if ha >= 1:
                alloc_eval_calls += 1
                if ha == 1:
                    single_alloc_evals += 1
                else:
                    multi_alloc_evals += 1

        if "base_len" in rec and rec["base_len"] >= 6:
            base_len_ge_6_evals += 1

        if "formatted_len" in rec:
            fl = rec["formatted_len"]
            if fl == 0:
                fmt_zero_invalid += 1
            elif fl <= 15:
                fmt_sso_1_to_15 += 1
            elif fl <= 255:
                fmt_stack256_16_to_255 += 1
            else:
                fmt_overlong_ge_256 += 1

        prev_eval = rec
        saw_intervening_gap_or_barrier = False

    denom = valid_eval_count if valid_eval_count > 0 else 1

    out: Dict[str, Any] = {}
    if has_slot_tok:
        out["address_reuse_audit"] = {
            "adjacent_same_barrier_pairs": adj_comparable_pairs,
            "legacy_slot_adjacent_repeats": adj_legacy_slot_repeats,
            "legacy_slot_adjacent_repeat_pct_of_valid_evals": (
                round(100.0 * adj_legacy_slot_repeats / denom, 4) if valid_eval_count else 0.0
            ),
            "legacy_slot_repeats_with_different_a2_scope": adj_legacy_slot_diff_scope,
            "legacy_slot_repeats_with_different_u16_result": adj_legacy_slot_diff_result,
            "illusion_confirmed": (adj_legacy_slot_diff_scope > 0 or adj_legacy_slot_diff_result > 0),
        }

    if has_caller_scope and caller_scope_evals == valid_eval_count:
        cs_decisions = replay_eval_indexed(
            records, ("expr_id", "caller_scope_id", "params_hash")
        )
        cs_matches = sum(1 for d in cs_decisions if d[1] == "comparable_match")
        cs_conflicts = sum(1 for d in cs_decisions if d[1] == "result_conflict")
        out["caller_full_scope_key_audit"] = {
            "key_fields": ["expr_id", "caller_scope_id", "params_hash"],
            "comparable_matches": cs_matches,
            "comparable_match_pct_of_valid_evals": (
                round(100.0 * cs_matches / denom, 4) if valid_eval_count else 0.0
            ),
            "result_conflicts": cs_conflicts,
        }

    if has_alloc_telemetry or ("formatted_len" in (prev_eval or {})):
        out["e11_allocation_and_length_audit"] = {
            "has_thread_local_alloc_counters": has_alloc_telemetry,
            "evals_with_heap_alloc": alloc_eval_calls,
            "heap_alloc_eval_pct_of_valid_evals": (
                round(100.0 * alloc_eval_calls / denom, 4) if valid_eval_count else 0.0
            ),
            "single_alloc_evals": single_alloc_evals,
            "multi_alloc_evals_ce_m6": multi_alloc_evals,
            "total_heap_allocs": total_heap_allocs,
            "total_heap_reallocs": total_heap_reallocs,
            "total_heap_frees": total_heap_frees,
            "total_heap_bytes": total_heap_bytes,
            "net_unpaired_alloc_minus_free": total_heap_allocs - total_heap_frees,
            "unpaired_eval_calls": unpaired_eval_calls,
            "lifetime_100pct_closed_in_call": (
                has_alloc_telemetry and (total_heap_allocs == total_heap_frees) and (unpaired_eval_calls == 0)
            ),
            "base_len_ge_6_evals": base_len_ge_6_evals,
            "formatted_len_0_invalid_target": fmt_zero_invalid,
            "formatted_len_1_to_15_sso": fmt_sso_1_to_15,
            "formatted_len_16_to_255_stack256_fastpath": fmt_stack256_16_to_255,
            "formatted_len_ge_256_heap_fallback": fmt_overlong_ge_256,
        }
    return out


def _select_deterministic_audit_eval_positions(
    records: Sequence[Dict[str, Any]],
    eval_indices: Sequence[int],
    indexed: Sequence[EvalDecision],
) -> List[int]:
    """Deterministic seedless stratified sample of eval positions (0..len(indexed)-1)."""
    n_eval = len(indexed)
    is_huge = len(records) > 500_000
    prefix_n = 1000 if is_huge else 2000
    suffix_n = 64 if is_huge else 500
    stride_pts = 64 if is_huge else 250

    selected = set(range(min(prefix_n, n_eval)))
    if n_eval > suffix_n:
        selected.update(range(max(0, n_eval - suffix_n), n_eval))

    # 100% of result conflicts (up to 200)
    conflict_added = 0
    for k, d in enumerate(indexed):
        if d[1] == "result_conflict":
            selected.add(k)
            conflict_added += 1
            if conflict_added >= 200:
                break

    # First 16 valid evals immediately after EVERY stream_gap or DROP_BEFORE
    pending_post_gap = 0
    eval_ord = 0
    for rec in records:
        rt = rec["record_type"]
        if rt == "stream_gap":
            pending_post_gap = 16
        elif rt == "eval":
            if rec.get("flags", 0) & FLAG_SAMPLED_DROP_BEFORE:
                pending_post_gap = max(pending_post_gap, 16)
            if pending_post_gap > 0:
                selected.add(eval_ord)
                pending_post_gap -= 1
            eval_ord += 1

    # Top-100 highest-duration comparable matches (tie-broken deterministically by eval index)
    match_pos = sorted(
        (k for k, d in enumerate(indexed) if d[1] == "comparable_match"),
        key=lambda k: (-indexed[k][4], k),
    )[:100]
    selected.update(match_pos)

    # Evenly strided checkpoints across all valid evaluations
    if n_eval > 0:
        step = max(1, n_eval // stride_pts)
        selected.update(range(0, n_eval, step))
        selected.add(n_eval - 1)

    return sorted(selected)


def verify_eval_stream(
    header: Dict[str, Any],
    records: Sequence[Dict[str, Any]],
    fail_on_conflict: bool = True,
    max_conflict_witnesses: int = 20,
    naive_full_limit: int = 16_384,
    external_unrecorded_tail_drops: int = 0,
) -> Dict[str, Any]:
    """Run deterministic naive vs indexed eval replay, score strictly by valid_eval_records."""
    key_fields = _validate_key_fields_policy(header, records)
    qpc_hz = header["qpc_frequency_hz"]
    scale_ms = 1000.0 / qpc_hz

    indexed = replay_eval_indexed(records, key_fields)
    eval_indices = [i for i, r in enumerate(records) if r["record_type"] == "eval"]
    valid_eval_count = len(indexed)
    assert len(eval_indices) == valid_eval_count

    run_full_naive = (naive_full_limit <= 0) or (len(records) <= naive_full_limit)
    if run_full_naive:
        naive = replay_eval_naive(records, key_fields)
        if len(naive) != valid_eval_count:
            raise ReplayValidationError(
                "ENGINE_DISAGREEMENT",
                f"Naive ({len(naive)}) vs Indexed ({valid_eval_count}) decision count mismatch",
            )
        for k, (dn, di) in enumerate(zip(naive, indexed)):
            if dn != di:
                raise ReplayValidationError(
                    "ENGINE_DISAGREEMENT",
                    f"Naive vs Indexed disagreed at valid_eval #{k}: naive={dn}, indexed={di}",
                )
        naive_mode = "deterministic_full_100pct"
        naive_checked = valid_eval_count
    else:
        audit_positions = _select_deterministic_audit_eval_positions(records, eval_indices, indexed)
        for k in audit_positions:
            rec_idx = eval_indices[k]
            dn = replay_eval_naive_at(records, rec_idx, key_fields)
            di = indexed[k]
            if dn != di:
                raise ReplayValidationError(
                    "ENGINE_DISAGREEMENT",
                    f"Naive vs Indexed disagreed at valid_eval #{k} (rec_idx={rec_idx}): naive={dn}, indexed={di}",
                )
        naive_mode = "deterministic_stratified_prefix_suffix_postgap_conflict_peak_stride"
        naive_checked = len(audit_positions)

    eval_by_seq = {r["seq"]: r for r in records if r["record_type"] == "eval"}
    counts: Dict[str, int] = collections.Counter()
    total_dur_qpc = 0
    dup_dur_qpc = 0
    conflict_dur_qpc = 0
    impure_diff_count = 0
    conflicts: List[Dict[str, Any]] = []

    for seq, cls, prior_seq, is_conflict, dup_qpc in indexed:
        rec = eval_by_seq[seq]
        counts[cls] += 1
        total_dur_qpc += rec["duration_qpc"]
        dup_dur_qpc += dup_qpc
        if cls == "result_conflict":
            conflict_dur_qpc += rec["duration_qpc"]
            if len(conflicts) < max_conflict_witnesses:
                prior_rec = eval_by_seq[prior_seq]
                conflicts.append({
                    "seq": seq,
                    "prior_seq": prior_seq,
                    "key": {f: rec[f] for f in key_fields},
                    "state_version": rec["state_version"],
                    "write_barrier": rec["write_barrier"],
                    "prior_result": prior_rec["result"],
                    "current_result": rec["result"],
                })
        elif cls == "excluded_impure" and is_conflict:
            impure_diff_count += 1

    barrier_records = sum(1 for r in records if r["record_type"] == "barrier")
    stream_gap_records = sum(1 for r in records if r["record_type"] == "stream_gap")
    in_stream_dropped_evals = sum(
        r["dropped_records"] for r in records if r["record_type"] == "stream_gap"
    )
    total_dropped_evals = in_stream_dropped_evals + max(0, external_unrecorded_tail_drops)
    total_observed_evals = valid_eval_count + total_dropped_evals

    def pct_of_valid(n: int) -> float:
        return round(100.0 * n / valid_eval_count, 4) if valid_eval_count > 0 else 0.0

    extra_audits = audit_address_reuse_and_e11_allocs(records, valid_eval_count)

    summary: Dict[str, Any] = {
        "stream_type": header["stream_type"],
        "schema_version": header["schema_version"],
        "verifier_version": SCHEMA_VERSION_V2,
        "source_run_id": header.get("source_run_id"),
        "key_fields": list(key_fields),
        "scoring_denominator": "valid_eval_records",
        "stream_structure": {
            "total_stream_lines_excl_hdr_ftr": len(records),
            "valid_eval_records": valid_eval_count,
            "barrier_records_excluded_from_denom": barrier_records,
            "stream_gap_records_excluded_from_denom": stream_gap_records,
            "in_stream_dropped_evals": in_stream_dropped_evals,
            "external_tail_dropped_evals": max(0, external_unrecorded_tail_drops),
            "total_observed_evals": total_observed_evals,
            "valid_eval_capture_coverage_pct": (
                round(100.0 * valid_eval_count / total_observed_evals, 4)
                if total_observed_evals > 0 else 100.0
            ),
            "has_any_stream_gap_or_tail_drop": (
                stream_gap_records > 0
                or total_dropped_evals > 0
                or counts["invalidated_by_stream_gap"] > 0
            ),
        },
        "naive_oracle_verification": {
            "naive_vs_indexed_exact_match": True,
            "naive_coverage_mode": naive_mode,
            "naive_checked_valid_evals": naive_checked,
            "naive_checked_pct_of_valid_evals": pct_of_valid(naive_checked),
        },
        "counts": {
            "cold_miss": counts["cold_miss"],
            "comparable_match": counts["comparable_match"],
            "result_conflict": counts["result_conflict"],
            "invalidated_by_barrier": counts["invalidated_by_barrier"],
            "invalidated_by_version": counts["invalidated_by_version"],
            "invalidated_by_stream_gap": counts["invalidated_by_stream_gap"],
            "excluded_impure": counts["excluded_impure"],
            "excluded_impure_result_diff": impure_diff_count,
        },
        "rates_pct_of_valid_evals": {
            "cold_miss_pct": pct_of_valid(counts["cold_miss"]),
            "comparable_match_pct": pct_of_valid(counts["comparable_match"]),
            "result_conflict_pct": pct_of_valid(counts["result_conflict"]),
            "invalidated_by_barrier_pct": pct_of_valid(counts["invalidated_by_barrier"]),
            "invalidated_by_version_pct": pct_of_valid(counts["invalidated_by_version"]),
            "invalidated_by_stream_gap_pct": pct_of_valid(counts["invalidated_by_stream_gap"]),
            "excluded_impure_pct": pct_of_valid(counts["excluded_impure"]),
        },
        "timing": {
            "qpc_frequency_hz": qpc_hz,
            "total_valid_eval_duration_qpc": total_dur_qpc,
            "total_valid_eval_duration_ms": round(total_dur_qpc * scale_ms, 6),
            "duplicate_duration_qpc": dup_dur_qpc,
            "duplicate_duration_ms": round(dup_dur_qpc * scale_ms, 6),
            "duplicate_share_of_valid_eval_time_pct": (
                round(100.0 * dup_dur_qpc / total_dur_qpc, 4) if total_dur_qpc else 0.0
            ),
            "conflict_duration_qpc": conflict_dur_qpc,
            "conflict_duration_ms": round(conflict_dur_qpc * scale_ms, 6),
        },
        "conflict_witnesses": conflicts,
    }
    summary.update(extra_audits)

    if fail_on_conflict and counts["result_conflict"] > 0:
        first = conflicts[0]
        raise ReplayValidationError(
            "RESULT_CONFLICT",
            f"Detected {counts['result_conflict']} comparable result conflict(s); "
            f"first at seq={first['seq']} vs prior_seq={first['prior_seq']} "
            f"(prior={first['prior_result']}, cur={first['current_result']})",
        )

    return summary


# =============================================================================
# Track 2: Interval Stream Verifier (Sort-and-Merge vs Endpoint Event Sweep)
# =============================================================================

Interval = Tuple[int, int]


def merge_intervals_clipped(spans: Iterable[Interval], lo: int, hi: int) -> List[Interval]:
    if hi <= lo:
        return []
    clipped: List[Interval] = []
    for a, b in spans:
        if b < a:
            raise ReplayValidationError("INVERTED_INTERVAL", f"Inverted span ({a}, {b})")
        ca = lo if a < lo else a
        cb = hi if b > hi else b
        if cb > ca:
            clipped.append((ca, cb))
    clipped.sort()
    merged: List[Interval] = []
    for a, b in clipped:
        if merged and merged[-1][1] >= a:
            if b > merged[-1][1]:
                merged[-1] = (merged[-1][0], b)
        else:
            merged.append((a, b))
    return merged


def interval_stats_sort_merge(spans: Sequence[Interval], lo: int, hi: int) -> Dict[str, Any]:
    if hi < lo:
        raise ReplayValidationError("INVALID_WINDOW", f"Window hi={hi} < lo={lo}")
    clipped: List[Interval] = []
    zero_len = 0
    for a, b in spans:
        if b < a:
            raise ReplayValidationError("INVERTED_INTERVAL", f"Inverted span ({a}, {b})")
        ca = lo if a < lo else a
        cb = hi if b > hi else b
        if cb > ca:
            clipped.append((ca, cb))
        elif lo <= a == b <= hi:
            zero_len += 1

    raw_sum = sum(b - a for a, b in clipped)
    merged = merge_intervals_clipped(clipped, lo, hi)
    union_len = sum(b - a for a, b in merged)
    nesting_excess = raw_sum - union_len

    clipped_sorted = sorted(clipped)
    overlap_pieces: List[Interval] = []
    max_end = lo
    for a, b in clipped_sorted:
        if max_end > a:
            overlap_pieces.append((a, min(b, max_end)))
        if b > max_end:
            max_end = b
    overlap_merged = merge_intervals_clipped(overlap_pieces, lo, hi)
    overlap_len = sum(b - a for a, b in overlap_merged)

    gaps: List[Interval] = []
    cur = lo
    for a, b in merged:
        if a > cur:
            gaps.append((cur, a))
        cur = b
    if hi > cur:
        gaps.append((cur, hi))

    max_gap = max((b - a for a, b in gaps), default=0)
    max_gap_span = max(gaps, key=lambda g: g[1] - g[0]) if gaps else None

    return {
        "window_len": hi - lo,
        "clipped_count": len(clipped),
        "zero_len_count": zero_len,
        "raw_sum": raw_sum,
        "union_len": union_len,
        "overlap_len": overlap_len,
        "nesting_excess": nesting_excess,
        "merged_segments": len(merged),
        "gap_count": len(gaps),
        "total_gap_len": (hi - lo) - union_len,
        "max_gap_len": max_gap,
        "max_gap_span": max_gap_span,
    }


def interval_stats_endpoint_sweep(spans: Sequence[Interval], lo: int, hi: int) -> Dict[str, Any]:
    if hi < lo:
        raise ReplayValidationError("INVALID_WINDOW", f"Window hi={hi} < lo={lo}")

    deltas: Dict[int, int] = collections.defaultdict(int)
    clipped_count = 0
    zero_len = 0
    raw_sum = 0
    for a, b in spans:
        if b < a:
            raise ReplayValidationError("INVERTED_INTERVAL", f"Inverted span ({a}, {b})")
        ca = lo if a < lo else a
        cb = hi if b > hi else b
        if cb > ca:
            clipped_count += 1
            raw_sum += cb - ca
            deltas[ca] += 1
            deltas[cb] -= 1
        elif lo <= a == b <= hi:
            zero_len += 1

    coords = sorted(deltas.keys())
    depth = 0
    prev = lo
    union_len = 0
    overlap_len = 0
    nesting_excess = 0
    merged_segments = 0
    in_merged = False
    gaps: List[Interval] = []

    for x in coords:
        dx = x - prev
        if dx > 0:
            if depth > 0:
                union_len += dx
                if depth > 1:
                    overlap_len += dx
                    nesting_excess += dx * (depth - 1)
            else:
                if gaps and gaps[-1][1] == prev:
                    gaps[-1] = (gaps[-1][0], x)
                else:
                    gaps.append((prev, x))
        depth += deltas[x]
        if depth < 0:
            raise ReplayValidationError("SWEEP_INVARIANT", f"Negative depth={depth} at coord={x}")
        if depth > 0 and not in_merged:
            merged_segments += 1
            in_merged = True
        elif depth == 0 and in_merged:
            in_merged = False
        prev = x

    if hi > prev:
        if depth != 0:
            raise ReplayValidationError("SWEEP_INVARIANT", f"Non-zero residual depth={depth} at window end {hi}")
        if gaps and gaps[-1][1] == prev:
            gaps[-1] = (gaps[-1][0], hi)
        else:
            gaps.append((prev, hi))

    max_gap = max((b - a for a, b in gaps), default=0)
    max_gap_span = max(gaps, key=lambda g: g[1] - g[0]) if gaps else None

    return {
        "window_len": hi - lo,
        "clipped_count": clipped_count,
        "zero_len_count": zero_len,
        "raw_sum": raw_sum,
        "union_len": union_len,
        "overlap_len": overlap_len,
        "nesting_excess": nesting_excess,
        "merged_segments": merged_segments,
        "gap_count": len(gaps),
        "total_gap_len": (hi - lo) - union_len,
        "max_gap_len": max_gap,
        "max_gap_span": max_gap_span,
    }


def verify_interval_stats_dual(spans: Sequence[Interval], lo: int, hi: int) -> Dict[str, Any]:
    sm = interval_stats_sort_merge(spans, lo, hi)
    sw = interval_stats_endpoint_sweep(spans, lo, hi)
    if sm != sw:
        raise ReplayValidationError(
            "ENGINE_DISAGREEMENT",
            f"Sort-and-Merge vs Endpoint Sweep disagreed on [{lo}, {hi}]: sm={sm}, sw={sw}",
        )
    return sw


def verify_interval_stream(
    header: Dict[str, Any],
    records: Sequence[Dict[str, Any]],
    window_tag: Optional[str] = None,
    gap_tag: Optional[str] = None,
) -> Dict[str, Any]:
    qpc_hz = header["qpc_frequency_hz"]
    scale_ms = 1000.0 / qpc_hz
    tag_map: Dict[str, str] = {str(k): str(v) for k, v in header["tag_map"].items()}

    by_name: Dict[str, List[Interval]] = collections.defaultdict(list)
    all_spans: List[Interval] = []
    threads = set()
    min_qpc: Optional[int] = None
    max_qpc: Optional[int] = None

    for rec in records:
        a, b = rec["start_qpc"], rec["end_qpc"]
        name = tag_map[str(rec["tag_id"])]
        by_name[name].append((a, b))
        all_spans.append((a, b))
        threads.add(rec["thread_slot"])
        if min_qpc is None or a < min_qpc:
            min_qpc = a
        if max_qpc is None or b > max_qpc:
            max_qpc = b

    lo = header.get("window_start_qpc", min_qpc if min_qpc is not None else 0)
    hi = header.get("window_end_qpc", max_qpc if max_qpc is not None else 0)

    overall_all = verify_interval_stats_dual(all_spans, lo, hi)
    by_tag_stats: Dict[str, Any] = {}
    for name, spans in sorted(by_name.items()):
        st = verify_interval_stats_dual(spans, lo, hi)
        by_tag_stats[name] = {
            "count": len(spans),
            "raw_ms": round(st["raw_sum"] * scale_ms, 4),
            "union_ms": round(st["union_len"] * scale_ms, 4),
            "overlap_ms": round(st["overlap_len"] * scale_ms, 4),
            "nesting_excess_ms": round(st["nesting_excess"] * scale_ms, 4),
            "max_gap_ms": round(st["max_gap_len"] * scale_ms, 4),
        }

    windows_report: List[Dict[str, Any]] = []
    if window_tag and window_tag in by_name:
        for idx, (w_lo, w_hi) in enumerate(sorted(by_name[window_tag]), start=1):
            w_all = verify_interval_stats_dual(
                [p for n, seq in by_name.items() if n != window_tag for p in seq],
                w_lo,
                w_hi,
            )
            w_entry: Dict[str, Any] = {
                "window_index": idx,
                "start_qpc": w_lo,
                "end_qpc": w_hi,
                "wall_ms": round((w_hi - w_lo) * scale_ms, 4),
                "labelled_union_ms": round(w_all["union_len"] * scale_ms, 4),
                "unlabelled_ms": round(w_all["total_gap_len"] * scale_ms, 4),
                "by_tag": {},
            }
            for name, spans in sorted(by_name.items()):
                if name == window_tag:
                    continue
                st = verify_interval_stats_dual(spans, w_lo, w_hi)
                if st["clipped_count"] > 0:
                    w_entry["by_tag"][name] = {
                        "clipped_count": st["clipped_count"],
                        "union_ms": round(st["union_len"] * scale_ms, 4),
                        "overlap_ms": round(st["overlap_len"] * scale_ms, 4),
                        "max_gap_ms": round(st["max_gap_len"] * scale_ms, 4),
                    }
            if gap_tag and gap_tag in by_name:
                gst = verify_interval_stats_dual(by_name[gap_tag], w_lo, w_hi)
                w_entry["gap_tag"] = gap_tag
                w_entry["gap_tag_count"] = gst["clipped_count"]
                w_entry["max_uninterrupted_gap_ms"] = round(gst["max_gap_len"] * scale_ms, 4)
            windows_report.append(w_entry)

    return {
        "stream_type": header["stream_type"],
        "schema_version": header["schema_version"],
        "verifier_version": SCHEMA_VERSION_V2,
        "source_run_id": header.get("source_run_id"),
        "sort_merge_vs_endpoint_sweep_exact_match": True,
        "total_records": len(records),
        "thread_slots": sorted(threads),
        "window_qpc": [lo, hi],
        "window_ms": round((hi - lo) * scale_ms, 4),
        "overall_all_tags": {
            "raw_ms": round(overall_all["raw_sum"] * scale_ms, 4),
            "union_ms": round(overall_all["union_len"] * scale_ms, 4),
            "overlap_ms": round(overall_all["overlap_len"] * scale_ms, 4),
            "nesting_excess_ms": round(overall_all["nesting_excess"] * scale_ms, 4),
            "max_gap_ms": round(overall_all["max_gap_len"] * scale_ms, 4),
        },
        "by_tag": by_tag_stats,
        "windows": windows_report,
    }


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Standalone offline replay, address-reuse & E11 allocation verifier (schema v2.0)"
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_eval = sub.add_parser("verify-eval", help="Verify an mts.replay.eval_stream.v2 (or --accept-v1) NDJSON file")
    p_eval.add_argument("input", type=Path)
    p_eval.add_argument("--accept-v1", action="store_true", help="Allow legacy v1.0 streams for re-audit")
    p_eval.add_argument("--allow-conflicts", action="store_true", help="Report conflicts without exiting non-zero")
    p_eval.add_argument("--skip-digest", action="store_true", help="Skip footer SHA-256 verification")
    p_eval.add_argument("--naive-limit", type=int, default=16_384, help="0 = force 100%% full O(N^2) naive scan")
    p_eval.add_argument("--external-tail-drops", type=int, default=0, help="Known tail drops from legacy v1 summary")
    p_eval.add_argument("--out", type=Path, default=None)

    p_int = sub.add_parser("verify-interval", help="Verify an mts.replay.interval_stream.v2 (or --accept-v1) file")
    p_int.add_argument("input", type=Path)
    p_int.add_argument("--accept-v1", action="store_true")
    p_int.add_argument("--window-tag", type=str, default=None)
    p_int.add_argument("--gap-tag", type=str, default=None)
    p_int.add_argument("--out", type=Path, default=None)

    args = parser.parse_args(argv)
    try:
        if args.cmd == "verify-eval":
            header, records, _ = load_stream(
                args.input,
                expected_kind="eval",
                verify_digest=not args.skip_digest,
                accept_v1=args.accept_v1,
            )
            result = verify_eval_stream(
                header,
                records,
                fail_on_conflict=not args.allow_conflicts,
                naive_full_limit=args.naive_limit,
                external_unrecorded_tail_drops=args.external_tail_drops,
            )
        else:
            header, records, _ = load_stream(
                args.input,
                expected_kind="interval",
                verify_digest=True,
                accept_v1=args.accept_v1,
            )
            result = verify_interval_stream(
                header,
                records,
                window_tag=args.window_tag,
                gap_tag=args.gap_tag,
            )
    except ReplayValidationError as exc:
        print(f"[FAIL] {exc}", file=sys.stderr)
        return 2

    text = json.dumps(result, indent=2, ensure_ascii=False) + "\n"
    if args.out is not None:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
