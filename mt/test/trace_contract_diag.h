#pragma once

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <string>
#include <vector>

namespace mts::test_trace {

struct TraceContractVerdict {
    bool        ok = false;
    std::string reason;
};

template <typename EventT>
inline std::string format_rw_trace(const std::vector<EventT>& trace) {
    std::string out = "[";
    char buf[32];
    for (std::size_t i = 0; i < trace.size(); ++i) {
        if (i > 0u) {
            out += ", ";
        }
        std::snprintf(buf, sizeof(buf), "%c:+0x%02x",
                      trace[i].op, static_cast<unsigned>(trace[i].offset));
        out += buf;
    }
    out += "]";
    return out;
}

// Evaluates a single-phase hardware PAGE_GUARD trace over two independent,
// non-overlapping, non-volatile fields (`off_a`, `off_b`) on an already-validated
// non-null base struct.
//
// Enforces strictly:
//   1. Zero writes (`op == 'R'` only; any `'W'` or other op fails immediately).
//   2. Zero forbidden field offsets (only `off_a` and `off_b` allowed; e.g. `+0x10`
//      or `+0x28` capacity touches fail immediately).
//   3. Non-empty trace unless `allow_empty_for_cse` is explicitly set by a multi-phase
//      parent validator (and even then only when neither field is required).
//   4. At most one read per field within a single guard phase (rejects redundant reloads).
//   5. Required data reads (`require_a`, `require_b`) cannot be elided; unused non-volatile
//      reads may be elided or reordered relative to the other field.
template <typename EventT>
inline TraceContractVerdict eval_two_field_nonvolatile_read_span(
    const EventT* begin,
    std::size_t   len,
    std::uint32_t off_a,
    const char*   name_a,
    bool          require_a,
    std::uint32_t off_b,
    const char*   name_b,
    bool          require_b,
    bool          allow_empty_for_cse = false)
{
    char buf[160];
    for (std::size_t i = 0; i < len; ++i) {
        if (begin[i].op != 'R') {
            std::snprintf(buf, sizeof(buf),
                          "unexpected non-read access at event #%zu (%c:+0x%02x)",
                          i, begin[i].op, static_cast<unsigned>(begin[i].offset));
            return { false, buf };
        }
    }
    for (std::size_t i = 0; i < len; ++i) {
        if (begin[i].offset != off_a && begin[i].offset != off_b) {
            std::snprintf(buf, sizeof(buf),
                          "forbidden field read at event #%zu (+0x%02x; allowed only +0x%02x, +0x%02x)",
                          i, static_cast<unsigned>(begin[i].offset),
                          static_cast<unsigned>(off_a), static_cast<unsigned>(off_b));
            return { false, buf };
        }
    }
    if (len == 0u) {
        if (!allow_empty_for_cse) {
            return { false, "empty trace (at least one guard field read is required)" };
        }
        if (require_a || require_b) {
            return { false, "empty phase missing required guard field read" };
        }
        return { true, "elided via same-stage CSE" };
    }

    std::size_t cnt_a = 0u;
    std::size_t cnt_b = 0u;
    for (std::size_t i = 0; i < len; ++i) {
        if (begin[i].offset == off_a) {
            ++cnt_a;
        } else if (begin[i].offset == off_b) {
            ++cnt_b;
        }
    }
    if (cnt_a > 1u || cnt_b > 1u) {
        std::snprintf(buf, sizeof(buf),
                      "duplicate read in single guard phase (%s=%zu, %s=%zu)",
                      name_a, cnt_a, name_b, cnt_b);
        return { false, buf };
    }
    if (require_a && cnt_a == 0u) {
        std::snprintf(buf, sizeof(buf), "missing required read of %s", name_a);
        return { false, buf };
    }
    if (require_b && cnt_b == 0u) {
        std::snprintf(buf, sizeof(buf), "missing required read of %s", name_b);
        return { false, buf };
    }

    if (cnt_a == 1u && cnt_b == 1u) {
        std::snprintf(buf, sizeof(buf), "both non-volatile fields read (first=+0x%02x)",
                      static_cast<unsigned>(begin[0].offset));
        return { true, buf };
    }
    if (cnt_a == 1u) {
        std::snprintf(buf, sizeof(buf), "read %s and elided unused %s", name_a, name_b);
        return { true, buf };
    }
    std::snprintf(buf, sizeof(buf), "read %s and elided unused %s", name_b, name_a);
    return { true, buf };
}

template <typename EventT>
inline TraceContractVerdict eval_two_field_nonvolatile_read_phase(
    const std::vector<EventT>& trace,
    std::uint32_t              off_a,
    const char*                name_a,
    bool                       require_a,
    std::uint32_t              off_b,
    const char*                name_b,
    bool                       require_b)
{
    return eval_two_field_nonvolatile_read_span(
        trace.data(), trace.size(),
        off_a, name_a, require_a,
        off_b, name_b, require_b,
        false);
}

// Evaluates the 3-phase `CColonyManager::MonthlyUpdate` trace for `pop_groups_count == 0`
// with `pop_groups_data == nullptr` across:
//   Phase 1: Stage-1 `compute_colony_occ_fingerprint` (MUST read `cnt_off`, MAY read unused `data_off`)
//   Phase 2: Stage-1 `stage1_worker_fn` prewarm guard `pg_cnt <= 0 || !pg_handles`
//            (reads `cnt_off` and/or `data_off`, or elided only if CSE'd with Phase 1)
//   Phase 3: Stage-2 `compute_colony_occ_fingerprint` across opaque `orig_colony_mgr_monthly`
//            callback (MUST read `cnt_off`, MAY read unused `data_off`)
template <typename EventT>
inline TraceContractVerdict eval_colony_zero_count_null_data_three_phase_trace(
    const std::vector<EventT>& trace,
    std::uint32_t              data_off,
    const char*                data_name,
    std::uint32_t              cnt_off,
    const char*                cnt_name)
{
    char buf[192];
    for (std::size_t i = 0; i < trace.size(); ++i) {
        if (trace[i].op != 'R') {
            std::snprintf(buf, sizeof(buf),
                          "unexpected non-read access at event #%zu (%c:+0x%02x)",
                          i, trace[i].op, static_cast<unsigned>(trace[i].offset));
            return { false, buf };
        }
    }
    for (std::size_t i = 0; i < trace.size(); ++i) {
        if (trace[i].offset != data_off && trace[i].offset != cnt_off) {
            std::snprintf(buf, sizeof(buf),
                          "forbidden field read at event #%zu (+0x%02x; allowed only +0x%02x, +0x%02x)",
                          i, static_cast<unsigned>(trace[i].offset),
                          static_cast<unsigned>(data_off), static_cast<unsigned>(cnt_off));
            return { false, buf };
        }
    }
    if (trace.empty()) {
        return { false, "empty trace (Stage-1 and Stage-2 OCC fingerprint reads required)" };
    }
    if (trace.size() > 6u) {
        std::snprintf(buf, sizeof(buf),
                      "excessive reads (%zu > 6 max across 3 phases)", trace.size());
        return { false, buf };
    }

    std::size_t total_cnt_reads  = 0u;
    std::size_t total_data_reads = 0u;
    for (const auto& ev : trace) {
        if (ev.offset == cnt_off)  ++total_cnt_reads;
        if (ev.offset == data_off) ++total_data_reads;
    }
    if (total_cnt_reads < 2u) {
        std::snprintf(buf, sizeof(buf),
                      "missing required Stage-1/Stage-2 %s reads (observed %zu, need >= 2)",
                      cnt_name, total_cnt_reads);
        return { false, buf };
    }

    const std::size_t n = trace.size();
    for (std::size_t i = 1u; i < n; ++i) {
        const auto p1 = eval_two_field_nonvolatile_read_span(
            trace.data(), i,
            data_off, data_name, false,
            cnt_off,  cnt_name,  true,
            false);
        if (!p1.ok) continue;

        for (std::size_t j = i; j < n; ++j) {
            const auto p2 = eval_two_field_nonvolatile_read_span(
                trace.data() + i, j - i,
                data_off, data_name, false,
                cnt_off,  cnt_name,  false,
                true);
            if (!p2.ok) continue;

            const auto p3 = eval_two_field_nonvolatile_read_span(
                trace.data() + j, n - j,
                data_off, data_name, false,
                cnt_off,  cnt_name,  true,
                false);
            if (p3.ok) {
                std::snprintf(buf, sizeof(buf),
                              "valid 3-phase trace (cnt_reads=%zu, unused_data_reads=%zu)",
                              total_cnt_reads, total_data_reads);
                return { true, buf };
            }
        }
    }

    return { false, "trace cannot be partitioned into valid Stage-1 FP + Stage-1 prewarm + Stage-2 FP phases" };
}

template <typename EventT>
inline void report_trace_contract_observation(
    const char*                case_tag,
    const char*                input_desc,
    const std::vector<EventT>& actual,
    const std::vector<EventT>& legacy_strict,
    const TraceContractVerdict& verdict,
    bool                       emit_stdout = true)
{
    if (!emit_stdout) {
        return;
    }
    if (!verdict.ok) {
        const std::string act_s = format_rw_trace(actual);
        const std::string leg_s = format_rw_trace(legacy_strict);
        std::printf("  [TRACE-FAIL] %s | input={%s} | actual=%s | legacy_14_33=%s | reason=%s\n",
                    case_tag, input_desc, act_s.c_str(), leg_s.c_str(), verdict.reason.c_str());
    } else if (!(actual == legacy_strict)) {
        const std::string act_s = format_rw_trace(actual);
        const std::string leg_s = format_rw_trace(legacy_strict);
        std::printf("  [TRACE-DIAG] %s | input={%s} | actual=%s != legacy_14_33=%s | portable-contract PASS (%s)\n",
                    case_tag, input_desc, act_s.c_str(), leg_s.c_str(), verdict.reason.c_str());
    }
}

} // namespace mts::test_trace
