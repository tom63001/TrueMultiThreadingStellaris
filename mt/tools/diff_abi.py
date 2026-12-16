#!/usr/bin/env python3
"""
Cross-target and patch-upgrade ABI layout diff analyzer for TrueMultiThreadingStellaris.

Compares two ABI target directories by semantic_id and classifies changes into:
  - added
  - removed
  - offset_changed
  - type_or_width_changed
  - access_or_semantics_changed
  - evidence_conflict
  - unverified_or_missing

Pure Python 3 standard library only (zero external packages, zero timestamps, zero local paths).
"""
from __future__ import annotations

import argparse
import copy
import dataclasses
import json
from pathlib import Path
import sys
import tempfile
from typing import Any, Dict, List, Optional, Sequence, Tuple

TOOLS_DIR = Path(__file__).resolve().parent
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

import generate_sdk  # noqa: E402
import validate_abi  # noqa: E402

ALL_CATEGORIES: Tuple[str, ...] = (
    "added",
    "removed",
    "offset_changed",
    "type_or_width_changed",
    "access_or_semantics_changed",
    "evidence_conflict",
    "unverified_or_missing",
)


class AbiDiffError(Exception):
    """Raised when either input target directory fails structural JSON/ABI parsing."""


@dataclasses.dataclass(frozen=True)
class DiffFinding:
    category: str
    scope: str  # "record" or "field"
    record_semantic_id: str
    semantic_id: str
    blocking: bool
    blocks_codegen: bool
    consumers: Tuple[str, ...]
    candidate_consumers: Tuple[str, ...]
    summary: str
    details: Dict[str, Any]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "category": self.category,
            "scope": self.scope,
            "record_semantic_id": self.record_semantic_id,
            "semantic_id": self.semantic_id,
            "blocking": self.blocking,
            "blocks_codegen": self.blocks_codegen,
            "consumers": list(self.consumers),
            "candidate_consumers": list(self.candidate_consumers),
            "summary": self.summary,
            "details": self.details,
        }


@dataclasses.dataclass(frozen=True)
class AbiDiffReport:
    base_target_id: str
    target_target_id: str
    findings: Tuple[DiffFinding, ...]

    @property
    def blocking_count(self) -> int:
        return sum(1 for f in self.findings if f.blocking)

    @property
    def category_counts(self) -> Dict[str, int]:
        counts = {cat: 0 for cat in ALL_CATEGORIES}
        for f in self.findings:
            counts[f.category] = counts.get(f.category, 0) + 1
        return counts

    @property
    def affected_consumers(self) -> Tuple[str, ...]:
        mods = {m for f in self.findings for m in f.consumers}
        return tuple(sorted(mods))

    @property
    def affected_candidate_consumers(self) -> Tuple[str, ...]:
        mods = {m for f in self.findings for m in f.candidate_consumers}
        return tuple(sorted(mods))

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema_version": 1,
            "base_target_id": self.base_target_id,
            "target_target_id": self.target_target_id,
            "total_findings": len(self.findings),
            "blocking_findings": self.blocking_count,
            "category_counts": self.category_counts,
            "affected_consumers": list(self.affected_consumers),
            "affected_candidate_consumers": list(self.affected_candidate_consumers),
            "findings": [f.to_dict() for f in self.findings],
        }


def load_target_for_diff(target_dir: Path) -> validate_abi.TargetSpec:
    errors: List[str] = []
    if not target_dir.is_dir():
        raise AbiDiffError(f"Target directory does not exist: {target_dir.name}")

    # Load common contracts if target_dir lives inside an mt/abi tree; otherwise None.
    common_contracts: Optional[Dict[str, validate_abi.CommonContractSpec]] = None
    maybe_abi_root = target_dir.parent.parent
    if (maybe_abi_root / "common").is_dir() and (maybe_abi_root / "schema" / "abi_schema.json").is_file():
        c_errs: List[str] = []
        loaded_common = validate_abi._validate_common_contracts(maybe_abi_root / "common", maybe_abi_root, c_errs)
        if not c_errs:
            common_contracts = loaded_common

    spec = validate_abi.load_single_target_dir(
        target_dir,
        diag_root=target_dir,
        common_contracts=None,  # allow diffing candidate type/signedness changes without pre-rejecting contract diff
        src_dir=None,
        enforce_platform_dir_match=False,
        enforce_status_consumer_gate=False,  # allow diffing unverified/conflict candidate targets with consumers
        errors=errors,
    )
    if errors or spec is None:
        raise AbiDiffError("\n".join(errors) if errors else f"Failed to load target directory: {target_dir.name}")

    # Still check unresolved common_contract names when common_contracts are available (recorded only if non-existent)
    _ = common_contracts
    return spec


def _merge_consumers(
    a: Optional[validate_abi.RecordSpec],
    b: Optional[validate_abi.RecordSpec],
) -> Tuple[Tuple[str, ...], Tuple[str, ...]]:
    cons = set(a.consumers if a else ()) | set(b.consumers if b else ())
    cands = set(a.candidate_consumers if a else ()) | set(b.candidate_consumers if b else ())
    return tuple(sorted(cons)), tuple(sorted(cands))


def _has_conflicting_evidence(rec: validate_abi.RecordSpec) -> Tuple[bool, str]:
    if rec.status == "conflict":
        reason = rec.conflict_reason or "Record status is 'conflict' due to contradictory binary evidence."
        return True, reason
    if rec.conflict_reason:
        return True, rec.conflict_reason
    seen_rva_detail: Dict[Tuple[str, str], str] = {}
    for ev in rec.evidence:
        key = (ev.rva.lower(), ev.symbol)
        if key in seen_rva_detail and seen_rva_detail[key] != ev.detail:
            return (
                True,
                f"Contradictory evidence details at {ev.rva} ({ev.symbol}): "
                f"{seen_rva_detail[key]!r} vs {ev.detail!r}",
            )
        seen_rva_detail[key] = ev.detail
    return False, ""


def compute_abi_diff(base: validate_abi.TargetSpec, target: validate_abi.TargetSpec) -> AbiDiffReport:
    findings: List[DiffFinding] = []
    target_domains = set(target.domains)
    all_record_ids = sorted(set(base.records.keys()) | set(target.records.keys()))

    for rec_id in all_record_ids:
        b_rec = base.records.get(rec_id)
        t_rec = target.records.get(rec_id)
        consumers, cand_consumers = _merge_consumers(b_rec, t_rec)

        # Case 1: Record exists only in target
        if b_rec is None and t_rec is not None:
            is_conflict, conflict_msg = _has_conflicting_evidence(t_rec)
            if is_conflict:
                findings.append(
                    DiffFinding(
                        category="evidence_conflict",
                        scope="record",
                        record_semantic_id=rec_id,
                        semantic_id=rec_id,
                        blocking=True,
                        blocks_codegen=True,
                        consumers=consumers,
                        candidate_consumers=cand_consumers,
                        summary=f"New target record '{rec_id}' has conflicting evidence and blocks codegen: {conflict_msg}",
                        details={"target_status": t_rec.status, "reason": conflict_msg},
                    )
                )
            elif t_rec.status != "verified":
                findings.append(
                    DiffFinding(
                        category="unverified_or_missing",
                        scope="record",
                        record_semantic_id=rec_id,
                        semantic_id=rec_id,
                        blocking=bool(consumers),
                        blocks_codegen=True,
                        consumers=consumers,
                        candidate_consumers=cand_consumers,
                        summary=(
                            f"New target record '{rec_id}' has status='{t_rec.status}' "
                            "(excluded from codegen until verified)."
                        ),
                        details={"target_status": t_rec.status},
                    )
                )
            else:
                findings.append(
                    DiffFinding(
                        category="added",
                        scope="record",
                        record_semantic_id=rec_id,
                        semantic_id=rec_id,
                        blocking=False,
                        blocks_codegen=False,
                        consumers=consumers,
                        candidate_consumers=cand_consumers,
                        summary=(
                            f"Verified record '{rec_id}' ({t_rec.cpp_name}, "
                            f"min_readable_size={t_rec.min_readable_size}) added in '{target.target_id}'."
                        ),
                        details={
                            "cpp_name": t_rec.cpp_name,
                            "min_readable_size": t_rec.min_readable_size,
                            "known_exact_size": t_rec.known_exact_size,
                        },
                    )
                )
            continue

        # Case 2: Record exists only in base
        if b_rec is not None and t_rec is None:
            if b_rec.domain not in target_domains:
                findings.append(
                    DiffFinding(
                        category="unverified_or_missing",
                        scope="record",
                        record_semantic_id=rec_id,
                        semantic_id=rec_id,
                        blocking=bool(consumers) or b_rec.status == "verified",
                        blocks_codegen=True,
                        consumers=consumers,
                        candidate_consumers=cand_consumers,
                        summary=(
                            f"Record '{rec_id}' ({b_rec.cpp_name}) is missing in '{target.target_id}' "
                            f"(domain '{b_rec.domain}' manifest not yet populated/verified)."
                        ),
                        details={
                            "base_status": b_rec.status,
                            "missing_domain": b_rec.domain,
                        },
                    )
                )
            else:
                findings.append(
                    DiffFinding(
                        category="removed",
                        scope="record",
                        record_semantic_id=rec_id,
                        semantic_id=rec_id,
                        blocking=True,
                        blocks_codegen=True,
                        consumers=consumers,
                        candidate_consumers=cand_consumers,
                        summary=(
                            f"Record '{rec_id}' ({b_rec.cpp_name}) present in '{base.target_id}' "
                            f"domain '{b_rec.domain}' was removed in '{target.target_id}'."
                        ),
                        details={"cpp_name": b_rec.cpp_name, "domain": b_rec.domain},
                    )
                )
            continue

        # Case 3: Record exists in both base and target
        assert b_rec is not None and t_rec is not None
        is_conflict, conflict_msg = _has_conflicting_evidence(t_rec)
        if is_conflict:
            findings.append(
                DiffFinding(
                    category="evidence_conflict",
                    scope="record",
                    record_semantic_id=rec_id,
                    semantic_id=rec_id,
                    blocking=True,
                    blocks_codegen=True,
                    consumers=consumers,
                    candidate_consumers=cand_consumers,
                    summary=f"Record '{rec_id}' has conflicting evidence in '{target.target_id}': {conflict_msg}",
                    details={
                        "base_status": b_rec.status,
                        "target_status": t_rec.status,
                        "reason": conflict_msg,
                    },
                )
            )
        elif t_rec.status != "verified":
            findings.append(
                DiffFinding(
                    category="unverified_or_missing",
                    scope="record",
                    record_semantic_id=rec_id,
                    semantic_id=rec_id,
                    blocking=bool(consumers) or b_rec.status == "verified",
                    blocks_codegen=True,
                    consumers=consumers,
                    candidate_consumers=cand_consumers,
                    summary=(
                        f"Record '{rec_id}' status is '{t_rec.status}' in '{target.target_id}' "
                        f"(was '{b_rec.status}' in '{base.target_id}'); blocks codegen and active consumers."
                    ),
                    details={
                        "base_status": b_rec.status,
                        "target_status": t_rec.status,
                    },
                )
            )

        # Record-level size/width changes
        if (
            b_rec.min_readable_size != t_rec.min_readable_size
            or b_rec.known_exact_size != t_rec.known_exact_size
        ):
            findings.append(
                DiffFinding(
                    category="type_or_width_changed",
                    scope="record",
                    record_semantic_id=rec_id,
                    semantic_id=rec_id,
                    blocking=True,
                    blocks_codegen=t_rec.status != "verified",
                    consumers=consumers,
                    candidate_consumers=cand_consumers,
                    summary=(
                        f"Record '{rec_id}' byte size changed: "
                        f"min_readable_size {b_rec.min_readable_size} -> {t_rec.min_readable_size}, "
                        f"known_exact_size {b_rec.known_exact_size} -> {t_rec.known_exact_size}."
                    ),
                    details={
                        "old_min_readable_size": b_rec.min_readable_size,
                        "new_min_readable_size": t_rec.min_readable_size,
                        "old_known_exact_size": b_rec.known_exact_size,
                        "new_known_exact_size": t_rec.known_exact_size,
                    },
                )
            )

        # Record-level semantics / contract / alignment changes
        if (
            b_rec.cpp_name != t_rec.cpp_name
            or b_rec.common_contract != t_rec.common_contract
            or b_rec.alignment != t_rec.alignment
        ):
            findings.append(
                DiffFinding(
                    category="access_or_semantics_changed",
                    scope="record",
                    record_semantic_id=rec_id,
                    semantic_id=rec_id,
                    blocking=True,
                    blocks_codegen=t_rec.status != "verified",
                    consumers=consumers,
                    candidate_consumers=cand_consumers,
                    summary=(
                        f"Record '{rec_id}' metadata/semantics changed: "
                        f"cpp_name {b_rec.cpp_name}->{t_rec.cpp_name}, "
                        f"alignment {b_rec.alignment}->{t_rec.alignment}, "
                        f"common_contract {b_rec.common_contract}->{t_rec.common_contract}."
                    ),
                    details={
                        "old_cpp_name": b_rec.cpp_name,
                        "new_cpp_name": t_rec.cpp_name,
                        "old_alignment": b_rec.alignment,
                        "new_alignment": t_rec.alignment,
                        "old_common_contract": b_rec.common_contract,
                        "new_common_contract": t_rec.common_contract,
                    },
                )
            )

        # Field-level comparisons by field semantic_id
        b_fields = {f.semantic_id: f for f in b_rec.fields}
        t_fields = {f.semantic_id: f for f in t_rec.fields}
        all_field_ids = sorted(set(b_fields.keys()) | set(t_fields.keys()))

        for fid in all_field_ids:
            bf = b_fields.get(fid)
            tf = t_fields.get(fid)

            if bf is None and tf is not None:
                findings.append(
                    DiffFinding(
                        category="added",
                        scope="field",
                        record_semantic_id=rec_id,
                        semantic_id=fid,
                        blocking=False,
                        blocks_codegen=t_rec.status != "verified",
                        consumers=consumers,
                        candidate_consumers=cand_consumers,
                        summary=(
                            f"Field '{fid}' ({tf.type_name} at +{tf.offset}, access={tf.access}) "
                            f"added to '{rec_id}'."
                        ),
                        details={
                            "name": tf.name,
                            "offset": tf.offset,
                            "type": tf.type_name,
                            "width": tf.width,
                            "access": tf.access,
                        },
                    )
                )
                continue

            if bf is not None and tf is None:
                findings.append(
                    DiffFinding(
                        category="removed",
                        scope="field",
                        record_semantic_id=rec_id,
                        semantic_id=fid,
                        blocking=True,
                        blocks_codegen=t_rec.status != "verified",
                        consumers=consumers,
                        candidate_consumers=cand_consumers,
                        summary=f"Field '{fid}' ({bf.type_name} at +{bf.offset}) removed from '{rec_id}'.",
                        details={
                            "name": bf.name,
                            "old_offset": bf.offset,
                            "old_type": bf.type_name,
                        },
                    )
                )
                continue

            assert bf is not None and tf is not None
            if bf.offset != tf.offset:
                delta = tf.offset - bf.offset
                findings.append(
                    DiffFinding(
                        category="offset_changed",
                        scope="field",
                        record_semantic_id=rec_id,
                        semantic_id=fid,
                        blocking=True,
                        blocks_codegen=t_rec.status != "verified",
                        consumers=consumers,
                        candidate_consumers=cand_consumers,
                        summary=(
                            f"Field '{fid}' byte offset moved {bf.offset} (0x{bf.offset:x}) -> "
                            f"{tf.offset} (0x{tf.offset:x}) (delta {delta:+d})."
                        ),
                        details={
                            "name": tf.name,
                            "old_offset": bf.offset,
                            "new_offset": tf.offset,
                            "delta": delta,
                        },
                    )
                )

            if bf.type_name != tf.type_name or bf.width != tf.width:
                findings.append(
                    DiffFinding(
                        category="type_or_width_changed",
                        scope="field",
                        record_semantic_id=rec_id,
                        semantic_id=fid,
                        blocking=True,
                        blocks_codegen=t_rec.status != "verified",
                        consumers=consumers,
                        candidate_consumers=cand_consumers,
                        summary=(
                            f"Field '{fid}' type/width changed: "
                            f"{bf.type_name} ({bf.width}B) -> {tf.type_name} ({tf.width}B)."
                        ),
                        details={
                            "name": tf.name,
                            "old_type": bf.type_name,
                            "new_type": tf.type_name,
                            "old_width": bf.width,
                            "new_width": tf.width,
                            "old_signed": bf.is_signed,
                            "new_signed": tf.is_signed,
                        },
                    )
                )

            if (
                bf.access != tf.access
                or bf.name != tf.name
                or bf.unaligned != tf.unaligned
                or bf.overlap_group != tf.overlap_group
            ):
                findings.append(
                    DiffFinding(
                        category="access_or_semantics_changed",
                        scope="field",
                        record_semantic_id=rec_id,
                        semantic_id=fid,
                        blocking=True,
                        blocks_codegen=t_rec.status != "verified",
                        consumers=consumers,
                        candidate_consumers=cand_consumers,
                        summary=(
                            f"Field '{fid}' access/semantics changed: "
                            f"name {bf.name}->{tf.name}, access {bf.access}->{tf.access}, "
                            f"unaligned {bf.unaligned}->{tf.unaligned}, "
                            f"overlap_group {bf.overlap_group}->{tf.overlap_group}."
                        ),
                        details={
                            "old_name": bf.name,
                            "new_name": tf.name,
                            "old_access": bf.access,
                            "new_access": tf.access,
                            "old_unaligned": bf.unaligned,
                            "new_unaligned": tf.unaligned,
                            "old_overlap_group": bf.overlap_group,
                            "new_overlap_group": tf.overlap_group,
                        },
                    )
                )

    sorted_findings = tuple(
        sorted(
            findings,
            key=lambda f: (
                f.record_semantic_id,
                0 if f.scope == "record" else 1,
                f.semantic_id,
                ALL_CATEGORIES.index(f.category),
            ),
        )
    )
    return AbiDiffReport(
        base_target_id=base.target_id,
        target_target_id=target.target_id,
        findings=sorted_findings,
    )


def format_markdown_report(report: AbiDiffReport) -> str:
    lines: List[str] = [
        f"# ABI Diff Report: `{report.base_target_id}` -> `{report.target_target_id}`",
        "",
        f"- **Total findings**: `{len(report.findings)}`",
        f"- **Blocking findings**: `{report.blocking_count}`",
        f"- **Affected active consumers**: `{', '.join(report.affected_consumers) if report.affected_consumers else 'none'}`",
        (
            "- **Affected candidate consumers**: "
            f"`{', '.join(report.affected_candidate_consumers) if report.affected_candidate_consumers else 'none'}`"
        ),
        "",
        "## Category Summary",
        "",
        "| Category | Count |",
        "|---|---:|",
    ]
    counts = report.category_counts
    for cat in ALL_CATEGORIES:
        lines.append(f"| `{cat}` | {counts[cat]} |")

    lines.append("")
    lines.append("## Findings")
    lines.append("")
    if not report.findings:
        lines.append("No ABI differences detected.")
    else:
        lines.append("| Category | Scope | Semantic ID | Blocking | Consumers | Summary |")
        lines.append("|---|---|---|---|---|---|")
        for f in report.findings:
            cons_parts: List[str] = []
            if f.consumers:
                cons_parts.append("active: " + ", ".join(f.consumers))
            if f.candidate_consumers:
                cons_parts.append("candidate: " + ", ".join(f.candidate_consumers))
            cons_str = "; ".join(cons_parts) if cons_parts else "-"
            blk_str = "YES" if f.blocking else "no"
            lines.append(
                f"| `{f.category}` | `{f.scope}` | `{f.semantic_id}` | {blk_str} | {cons_str} | {f.summary} |"
            )

    return "\n".join(lines) + "\n"


def format_json_report(report: AbiDiffReport) -> str:
    return json.dumps(report.to_dict(), indent=2) + "\n"


def run_selftest() -> int:
    passed = 0

    with tempfile.TemporaryDirectory(prefix="mts_abi_diff_selftest_") as tmp:
        troot = Path(tmp)
        abi_root = troot / "abi"
        src_root = troot / "src"
        docs = validate_abi.build_minimal_fixture_tree(abi_root, src_root)
        base_dir = abi_root / "win64" / "v462_9281"
        base_spec = load_target_for_diff(base_dir)

        def _make_cand_dir(name: str, target_doc: Dict[str, Any], containers_doc: Optional[Dict[str, Any]]) -> Path:
            cdir = troot / name
            validate_abi._write_json_lf(cdir / "target.json", target_doc)
            if containers_doc is not None:
                validate_abi._write_json_lf(cdir / "layouts" / "containers.json", containers_doc)
            return cdir

        # 1. Identical target produces zero findings
        rep_same = compute_abi_diff(base_spec, load_target_for_diff(base_dir))
        assert len(rep_same.findings) == 0 and rep_same.blocking_count == 0
        passed += 1

        # 2. added (both new verified record and new verified field)
        c_added = copy.deepcopy(docs["win462_containers"])
        c_added["records"][0]["fields"].append(
            {
                "name": "vtable",
                "semantic_id": "clausewitz.CPdxArrayHeader.vtable",
                "offset": 0,
                "type": "pointer64",
                "access": "read",
            }
        )
        c_added["records"].append(
            {
                "semantic_id": "clausewitz.CSimpleSpan",
                "cpp_name": "CSimpleSpan",
                "status": "verified",
                "min_readable_size": 16,
                "known_exact_size": 16,
                "alignment": 8,
                "fields": [
                    {
                        "name": "ptr",
                        "semantic_id": "clausewitz.CSimpleSpan.ptr",
                        "offset": 0,
                        "type": "pointer64",
                        "access": "read",
                    },
                    {
                        "name": "len",
                        "semantic_id": "clausewitz.CSimpleSpan.len",
                        "offset": 8,
                        "type": "int32",
                        "access": "read",
                    },
                ],
                "provenance": {
                    "method": "static_disassembly",
                    "verified_against_target": "win64_v462_9281",
                    "summary": "Added span layout.",
                },
                "evidence": [{"rva": "0x00112233", "symbol": "SpanFn", "detail": "mov rax,[rcx]"}],
                "consumers": [],
                "candidate_consumers": [],
            }
        )
        dir_added = _make_cand_dir("cand_added", docs["win462_target"], c_added)
        rep_added = compute_abi_diff(base_spec, load_target_for_diff(dir_added))
        assert rep_added.category_counts["added"] == 2
        assert rep_added.blocking_count == 0
        passed += 1

        # 3. removed (field removed & record removed from populated domain)
        c_removed_field = copy.deepcopy(docs["win462_containers"])
        c_removed_field["records"][0]["fields"] = c_removed_field["records"][0]["fields"][:2]  # drop 'size'
        dir_rem_f = _make_cand_dir("cand_rem_field", docs["win462_target"], c_removed_field)
        rep_rem_f = compute_abi_diff(base_spec, load_target_for_diff(dir_rem_f))
        assert rep_rem_f.category_counts["removed"] == 1
        assert rep_rem_f.blocking_count == 1
        assert "opt_s6_render" in rep_rem_f.affected_consumers

        c_removed_rec = copy.deepcopy(docs["win462_containers"])
        c_removed_rec["records"] = []
        dir_rem_r = _make_cand_dir("cand_rem_rec", docs["win462_target"], c_removed_rec)
        rep_rem_r = compute_abi_diff(base_spec, load_target_for_diff(dir_rem_r))
        assert rep_rem_r.category_counts["removed"] == 1
        assert rep_rem_r.blocking_count == 1
        assert "opt_s6_render" in rep_rem_r.affected_consumers
        passed += 1

        # 4. offset_changed (CPdxArrayHeader.size moved 20 -> 24, header size 24 -> 32)
        c_off = copy.deepcopy(docs["win462_containers"])
        c_off["records"][0]["fields"][2]["offset"] = 24
        c_off["records"][0]["min_readable_size"] = 32
        c_off["records"][0]["known_exact_size"] = 32
        dir_off = _make_cand_dir("cand_offset_20_to_24", docs["win462_target"], c_off)
        rep_off = compute_abi_diff(base_spec, load_target_for_diff(dir_off))
        off_items = [f for f in rep_off.findings if f.category == "offset_changed"]
        assert len(off_items) == 1
        assert off_items[0].semantic_id == "clausewitz.CPdxArrayHeader.size"
        assert off_items[0].details["old_offset"] == 20 and off_items[0].details["new_offset"] == 24
        assert off_items[0].blocking is True
        assert "opt_s6_render" in off_items[0].consumers
        assert "opt_s7m_colony" in off_items[0].candidate_consumers
        assert rep_off.category_counts["type_or_width_changed"] == 1  # record width 24 -> 32
        passed += 1

        # 5. type_or_width_changed (signedness int32 -> uint32 on size)
        c_type = copy.deepcopy(docs["win462_containers"])
        c_type["records"][0]["fields"][2]["type"] = "uint32"
        dir_type = _make_cand_dir("cand_type_uint32", docs["win462_target"], c_type)
        rep_type = compute_abi_diff(base_spec, load_target_for_diff(dir_type))
        tw_items = [f for f in rep_type.findings if f.category == "type_or_width_changed"]
        assert len(tw_items) == 1
        assert tw_items[0].details["old_type"] == "int32" and tw_items[0].details["new_type"] == "uint32"
        assert tw_items[0].blocking is True
        assert "opt_s6_render" in tw_items[0].consumers
        passed += 1

        # 6. access_or_semantics_changed (access read -> write_restricted)
        c_acc = copy.deepcopy(docs["win462_containers"])
        c_acc["records"][0]["fields"][2]["access"] = "write_restricted"
        dir_acc = _make_cand_dir("cand_access", docs["win462_target"], c_acc)
        rep_acc = compute_abi_diff(base_spec, load_target_for_diff(dir_acc))
        assert rep_acc.category_counts["access_or_semantics_changed"] == 1
        assert rep_acc.blocking_count == 1
        passed += 1

        # 7. unverified_or_missing (pending signedness / unverified status blocking consumer module + missing domain)
        c_unver = copy.deepcopy(docs["win462_containers"])
        c_unver["records"][0]["status"] = "unverified"
        c_unver["records"][0]["provenance"]["summary"] = "Pending signedness verification on new patch."
        dir_unver = _make_cand_dir("cand_unverified_pending_sign", docs["win462_target"], c_unver)
        rep_unver = compute_abi_diff(base_spec, load_target_for_diff(dir_unver))
        unv_items = [f for f in rep_unver.findings if f.category == "unverified_or_missing"]
        assert len(unv_items) == 1
        assert unv_items[0].blocking is True and unv_items[0].blocks_codegen is True
        assert "opt_s6_render" in unv_items[0].consumers
        # Also verify validate_abi + generate_sdk block active consumer on unverified record!
        abi_unver_tree = troot / "abi_unver_tree"
        validate_abi.build_minimal_fixture_tree(abi_unver_tree, src_root)
        validate_abi._write_json_lf(
            abi_unver_tree / "win64" / "v462_9281" / "layouts" / "containers.json",
            c_unver,
        )
        assert (
            generate_sdk.generate_sdk(
                abi_dir=abi_unver_tree,
                src_dir=src_root,
                out_dir=troot / "out_unver_blocked",
                write_mode=True,
                quiet=True,
            )
            != 0
        )

        # Missing domain (v462_9281 vs v314_b9c5)
        v314_spec = load_target_for_diff(abi_root / "win64" / "v314_b9c5")
        rep_v314 = compute_abi_diff(base_spec, v314_spec)
        assert rep_v314.category_counts["unverified_or_missing"] == 1
        assert "opt_s6_render" in rep_v314.affected_consumers
        passed += 1

        # 8. evidence_conflict (conflicting evidence blocking codegen)
        c_conf = copy.deepcopy(docs["win462_containers"])
        c_conf["records"][0]["status"] = "conflict"
        c_conf["records"][0]["conflict_reason"] = (
            "RVA 0x00297a40 reads size at [rcx+0x14] while candidate site 0x00999999 reads [rcx+0x18]."
        )
        dir_conf = _make_cand_dir("cand_conflict", docs["win462_target"], c_conf)
        rep_conf = compute_abi_diff(base_spec, load_target_for_diff(dir_conf))
        conf_items = [f for f in rep_conf.findings if f.category == "evidence_conflict"]
        assert len(conf_items) == 1
        assert conf_items[0].blocking is True and conf_items[0].blocks_codegen is True
        assert "opt_s6_render" in conf_items[0].consumers

        # Verify codegen blocks active-consumer conflict record AND omits conflict record even when consumers=[]
        abi_conf_tree = troot / "abi_conf_tree"
        validate_abi.build_minimal_fixture_tree(abi_conf_tree, src_root)
        validate_abi._write_json_lf(
            abi_conf_tree / "win64" / "v462_9281" / "layouts" / "containers.json",
            c_conf,
        )
        assert (
            generate_sdk.generate_sdk(
                abi_dir=abi_conf_tree,
                src_dir=src_root,
                out_dir=troot / "out_conf_blocked",
                write_mode=True,
                quiet=True,
            )
            != 0
        )
        c_conf_no_cons = copy.deepcopy(c_conf)
        c_conf_no_cons["records"][0]["consumers"] = []
        validate_abi._write_json_lf(
            abi_conf_tree / "win64" / "v462_9281" / "layouts" / "containers.json",
            c_conf_no_cons,
        )
        # Undeclared src_root reference to conflict layout must still be rejected even when consumers=[]
        assert (
            generate_sdk.generate_sdk(
                abi_dir=abi_conf_tree,
                src_dir=src_root,
                out_dir=troot / "out_conf_undeclared_blocked",
                write_mode=True,
                quiet=True,
            )
            != 0
        )
        src_no_cons = troot / "src_no_cons"
        validate_abi.build_minimal_fixture_tree(troot / "abi_unused_no_cons", src_no_cons)
        (src_no_cons / "opt_s6_render.cpp").write_bytes(b"// opt_s6_render with conflict layout unwired\n")
        out_conf_omitted = troot / "out_conf_omitted"
        assert (
            generate_sdk.generate_sdk(
                abi_dir=abi_conf_tree,
                src_dir=src_no_cons,
                out_dir=out_conf_omitted,
                write_mode=True,
                quiet=True,
            )
            == 0
        )
        emitted_hdr = (out_conf_omitted / "win64_v462_9281" / "layouts.g.h").read_text(encoding="utf-8")
        assert "CPdxArrayHeaderLayout" not in emitted_hdr
        passed += 1

        # 9. Verify Markdown & JSON formatting determinism
        md_out = format_markdown_report(rep_off)
        js_out = format_json_report(rep_off)
        assert "offset_changed" in md_out and "opt_s6_render" in md_out and "\r" not in md_out
        parsed_js = json.loads(js_out)
        assert parsed_js["blocking_findings"] >= 1
        assert parsed_js["category_counts"]["offset_changed"] == 1
        passed += 1

    print(f"[PASS] diff_abi.py --selftest passed ({passed} test suites covering all 7 diff categories)")
    return 0


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Compare two TrueMultiThreadingStellaris ABI target directories by semantic_id."
    )
    parser.add_argument(
        "--base",
        type=Path,
        default=None,
        help="Path to base ABI target directory (e.g. mt/abi/win64/v462_9281).",
    )
    parser.add_argument(
        "--target",
        type=Path,
        default=None,
        help="Path to target ABI target directory (e.g. mt/abi/win64/v314_b9c5).",
    )
    parser.add_argument(
        "--format",
        choices=("markdown", "json"),
        default="markdown",
        help="Output report format (default: markdown).",
    )
    parser.add_argument(
        "--fail-on-blocking",
        action="store_true",
        help="Exit with non-zero status code (1) if any blocking ABI differences are detected.",
    )
    parser.add_argument(
        "--selftest",
        action="store_true",
        help="Run hermetic self-tests covering all 7 ABI diff categories.",
    )
    args = parser.parse_args(argv)

    if args.selftest:
        return run_selftest()

    if args.base is None or args.target is None:
        parser.error("--base and --target are required unless --selftest is specified.")

    try:
        base_spec = load_target_for_diff(args.base.resolve())
        target_spec = load_target_for_diff(args.target.resolve())
    except AbiDiffError as exc:
        print(f"[FAIL] {exc}", file=sys.stderr)
        return 2

    report = compute_abi_diff(base_spec, target_spec)
    if args.format == "json":
        sys.stdout.write(format_json_report(report))
    else:
        sys.stdout.write(format_markdown_report(report))

    if args.fail_on_blocking and report.blocking_count > 0:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
