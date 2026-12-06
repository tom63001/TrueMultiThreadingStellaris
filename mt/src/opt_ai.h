#pragma once

#include "mt_module.h"

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <vector>

namespace mts {

// ============================================================================
// Audited Stellaris Corona Borealis v4.6.1 (25d2) AI Simulation RVAs
// (ImageBase 0x140000000; every prologue & struct offset machine-code verified)
// ============================================================================
// Live 200 Hz X-Ray profile on mega_5000star_2700.sav proved ~89.2% of ALL
// non-idle worker compute inside UpdateAI (~18 s/mo, ~50% of the entire game!)
// sits inside CCountry::GetSystemDistanceWeightedWithBypasses (0x00838d70 ->
// 0x0083e140), plus sibling hop-count queries (0x00839060 -> 0x0083ec10) and
// MonthlyUpdate's 47.3% hotspot (0x00839640 -> 0x00840170).
//
// Complete machine-code proof (0x0084a3e0, 0x0084a700, 0x00850490):
//   - Hyperlanes are UNCONDITIONALLY allowed for every country (0 border/sensor
//     checks) with identical strictly-positive edge cost:
//       Weighted (0x00850490): ([0x03389728] + 100000) + FixedDiv(len, [0x03389710])
//       Hops (0x0083ec10 / 0x00840170): +100000 per edge
//   - Only bypass edges depend on country->usable_bypasses ([country+0x3930],
//     size [+0x3944]), with strictly-positive cost:
//       Weighted (0x0085063e): (bp_dst->type->[+0x640] + [+0x644] + 1) * 100000
//       Hops: +100000 per bypass edge
//   - Tie-breaking: lexicographic minimum (int64_t dist, uint16_t hops).
//   - Exact Portal-Decomposition Theorem:
//       D_country(u, v) = min( H(u, v), min_{i,j} ( H(u, p_i) + D_P[i][j] + H(p_j, v) ) )
//     where H is the global pure-hyperlane APSP (built once per galaxy topology
//     change in ~150 ms) and D_P is the tiny k x k (k <= ~89 on 5,000 stars!)
//     directed portal-to-portal shortest-path matrix for `country`.
namespace ai_rva {

// 7 Verified Hook Targets (all pdata=True, 5B stolen, 0 short branches, 0 collisions)
inline constexpr uint32_t kGetBypassDistWeighted = 0x00838d70u; // CCountry::GetSystemDistanceWeightedWithBypasses
inline constexpr uint32_t kGetBypassDistHops     = 0x00839060u; // CCountry::GetSystemDistanceHopsWithBypasses
inline constexpr uint32_t kGetBypassDistAlwaysBp = 0x00839640u; // CCountry::GetSystemDistanceAlwaysBypassHops (47% Monthly!)
inline constexpr uint32_t kComputeNearestBypass  = 0x00b4b370u; // Topology epoch invalidation hook (end of 0x00b4af80)
inline constexpr uint32_t kAiParallelDispatchTptN = 0x00c938b0u; // CAICountry::UpdateParallel ParallelFor (tpt != 1)
inline constexpr uint32_t kAiParallelDispatchTpt1 = 0x00c93990u; // CAICountry::UpdateParallel ParallelFor (tpt == 1)
inline constexpr uint32_t kDiploParallelChunk     = 0x00c99800u; // DiplomacyActionParallelChunk (TLS 0x10624 propagation)

// Verified Stellaris globals
inline constexpr uint32_t kGalacticObjectPoolPtr = 0x0334d190u; // CEntityPool<CGalacticObject>*
inline constexpr uint32_t kNullGalacticObjectPtr = 0x0334c978u; // CGalacticObject* null sentinel
inline constexpr uint32_t kBypassPoolPtr         = 0x0334d028u; // CEntityPool<CBypass>*
inline constexpr uint32_t kNullBypassPtr         = 0x0334be48u; // CBypass* null sentinel
inline constexpr uint32_t kCountryPoolPtr        = 0x0334cfc8u; // CEntityPool<CCountry>*
inline constexpr uint32_t kNullCountryPtr        = 0x0334af20u; // CCountry* null sentinel
inline constexpr uint32_t kGameStatePtr          = 0x0334c990u; // CGameState*
inline constexpr uint32_t kGlobalDistMatrix      = 0x02a709b8u; // CTriangularMatrix<int64_t>
inline constexpr uint32_t kHyperlaneBaseCostPtr  = 0x03389728u; // int64_t base jump cost
inline constexpr uint32_t kHyperlaneBaseSpeedPtr = 0x03389710u; // int64_t base speed divisor
inline constexpr uint32_t kGlobalAiOpinionCache  = 0x0338ce00u; // SAiOpinionCache* (non-null during UpdateAI)
inline constexpr uint32_t kExeTlsIndex           = 0x03342420u; // PE .tls index

// Verified PE .tls offsets (from 0x00a7a4b0, 0x00d51508, 0x00c9ef51)
inline constexpr uint32_t kTlsOpinionInitFlag    = 0x10620u;    // uint32_t bit 0 = initialized
inline constexpr uint32_t kTlsOpinionUseGlobal   = 0x10624u;    // uint8_t  1 = use g_AiCache_0338ce00

// Verified CEntityPool offsets
inline constexpr size_t   kPoolSlotsOffset       = 0x18u;       // SlotEntry* (stride 16, ptr at +8)
inline constexpr size_t   kPoolCapacityOffset    = 0x20u;       // uint32_t
inline constexpr size_t   kPoolMaxIdOffset       = 0x24u;       // int32_t

// Verified CGalacticObject offsets
inline constexpr size_t   kGalObjHandleOffset    = 0x08u;       // uint32_t
inline constexpr size_t   kGalObjHyperDataOffset = 0x650u;      // SHyperlane* (stride 0x20)
inline constexpr size_t   kGalObjHyperCntOffset  = 0x65cu;      // int32_t
inline constexpr size_t   kHyperlaneStride       = 0x20u;
inline constexpr size_t   kHyperlaneTargetOffset = 0x08u;       // uint32_t target system handle
inline constexpr size_t   kHyperlaneWeightOffset = 0x10u;       // int64_t raw length
inline constexpr size_t   kGalObjBpDataOffset    = 0x670u;      // uint32_t* bypass handles
inline constexpr size_t   kGalObjBpCntOffset     = 0x67cu;      // int32_t

// Verified CBypass & CBypassType offsets (from 0x0084a4de, 0x0085063e, 0x0084a810)
inline constexpr size_t   kBypassHandleOffset    = 0x08u;       // uint32_t
inline constexpr size_t   kBypassConnDataOffset  = 0x40u;       // uint32_t* connected bypass handles (CPdxArray at +0x38)
inline constexpr size_t   kBypassConnCntOffset   = 0x4cu;       // int32_t
inline constexpr size_t   kBypassTypePtrOffset   = 0x50u;       // CBypassType*
inline constexpr size_t   kBypassSystemOffset    = 0x78u;       // uint32_t system handle
inline constexpr size_t   kBpTypeWindupOffset    = 0x640u;      // int32_t
inline constexpr size_t   kBpTypeWinddownOffset  = 0x644u;      // int32_t
inline constexpr size_t   kBpTypeAlwaysFlagOff   = 0x666u;      // uint8_t (0x0084a814)

// Verified CGameState offsets (from 0x00826bc3)
inline constexpr size_t   kGameStateAllBpDataOff = 0x578u;      // uint32_t* all galaxy bypass handles
inline constexpr size_t   kGameStateAllBpCntOff  = 0x584u;      // int32_t

// Verified CCountry & CAICountry offsets (from 0x00c7b1be, 0x00cc3671, 0x00c7b32d, 0x00d131b1, 0x00838d9c)
inline constexpr size_t   kAiCountryHandleOffset = 0x3a0u;      // uint32_t country handle in CAICountry
inline constexpr size_t   kCountryHandleOffset   = 0x20u;       // uint32_t handle in CCountry
inline constexpr size_t   kCountryColoniesCntOff = 0x2b4cu;     // int32_t owned planets count (CPdxArray at +0x2b38)
inline constexpr size_t   kCountryWarsCntOffset  = 0x303cu;     // int32_t active wars count
inline constexpr size_t   kCountryFleetsCntOff   = 0x312cu;     // int32_t owned fleets count (CPdxArray at +0x3118)
inline constexpr size_t   kCountryUsableBpData   = 0x3938u;     // uint32_t* sorted usable bypass handles (CPdxArray at +0x3930)
inline constexpr size_t   kCountryUsableBpCnt    = 0x3944u;     // int32_t

// Verified sentinels
inline constexpr int64_t  kUnreachableDist       = -100000LL;   // 0xfffffffffffe7960
inline constexpr uint16_t kUnreachableHops       = 0xFFFFu;
inline constexpr int64_t  kFixedOne              = 100000LL;    // 0x186a0
inline constexpr int64_t  kInfDist               = (1LL << 60);

} // namespace ai_rva

// Exact 16-byte Stellaris SDistResult layout returned by 0x00838d70 / 0x00839060 / 0x00839640
struct AiDistResult {
    int64_t  dist;
    uint16_t hops;
    uint16_t pad0;
    uint32_t pad1;
};
static_assert(sizeof(AiDistResult) == 16, "AiDistResult must be 16 bytes");

struct AiHookVerifyEntry {
    const char*    name;
    uint32_t       rva;
    const uint8_t* expected_bytes;
    size_t         len;
    bool           is_code_patch;
};

struct AiStatsSnapshot {
    bool     enabled                 = false;
    bool     installed               = false;
    bool     bypass_dist_on          = false;
    bool     lpt_on                  = false;
    bool     opinion_tls_on          = false;
    uint32_t hooks_ok                = 0;
    uint32_t hooks_failed            = 0;

    // A1: Portal-Decomposition Bypass Distance telemetry
    uint64_t graph_builds            = 0;
    double   graph_build_total_ms    = 0.0;
    uint32_t last_num_nodes          = 0;
    uint32_t last_num_global_portals = 0;
    uint64_t country_matrix_builds   = 0;
    uint64_t queries_weighted_fast   = 0;
    uint64_t queries_hops_fast       = 0;
    uint64_t queries_alwaysbp_fast   = 0;
    uint64_t queries_zero_bypasses   = 0;
    uint64_t queries_fallback        = 0;
    uint64_t dst_cache_hits          = 0;
    uint64_t dst_cache_misses        = 0;

    // A2: LPT Scheduling telemetry
    uint64_t lpt_dispatches          = 0;
    uint64_t lpt_countries_sorted    = 0;

    // A3: Opinion-cache TLS propagation telemetry
    uint64_t diplo_chunks_total      = 0;
    uint64_t diplo_tls_propagated    = 0;

    // Shadow verification telemetry (MTS_AI_VERIFY)
    uint64_t verify_limit            = 0;
    uint64_t verify_checked          = 0;
    uint64_t verify_mismatches       = 0;
};

// ============================================================================
// Pure, Unit-Testable Core Components (Shared by Production & test_ai.cpp)
// ============================================================================

inline constexpr uint32_t kAiMaxPortalSystems = 512u;
inline constexpr int32_t  kAiMaxApspNodes     = 16384;

// Bit-exact match to 0x00850490..0x008505c6 hyperlane travel cost calculation.
int64_t ai_calc_hyperlane_travel_cost(int64_t raw_weight, int64_t base_cost_global, int64_t base_speed_global);

// Bit-exact match to 0x0085063e..0x00850659 bypass traversal cost calculation.
inline int64_t ai_calc_bypass_travel_cost(int32_t windup, int32_t winddown) {
    const int32_t sum = windup + winddown;
    return (static_cast<int64_t>(sum) + 1LL) * ai_rva::kFixedOne;
}

struct AiCsrEdge {
    int64_t  cost;
    uint32_t to;
    uint32_t pad;
};
static_assert(sizeof(AiCsrEdge) == 16, "AiCsrEdge must be 16 bytes");

struct AiHyperlaneGraphInput {
    int32_t                num_nodes = 0;
    std::vector<uint32_t>  row_ptr;           // size num_nodes + 1
    std::vector<AiCsrEdge> edges;             // deduplicated min-cost positive edges, no self-loops
    std::vector<int32_t>   global_portal_sys; // sorted unique system indices with >= 1 bypass
    bool                   is_symmetric = false;
};

struct AiPortalDist {
    int64_t  dist;
    uint32_t hops;
    uint32_t pad;
};
static_assert(sizeof(AiPortalDist) == 16, "AiPortalDist must be 16 bytes");

// Immutable base galaxy hyperlane APSP + L3-resident SysToPortal tables.
struct GalaxyPortalGraph {
    uint64_t                  epoch              = 0;
    const void*               dist_mat_data      = nullptr;
    int32_t                   dist_mat_size      = 0;
    int64_t                   base_cost_global   = 0;
    int64_t                   base_speed_global  = 0;
    int32_t                   num_nodes          = 0;
    uint32_t                  num_global_portals = 0;

    std::vector<uint32_t>     row_offsets;          // size max(0, num_nodes - 1)
    std::vector<int64_t>      h_time_dist;          // upper-tri size M, kInfDist if unreachable
    std::vector<uint16_t>     h_time_hops;          // upper-tri size M, 0xFFFF if unreachable
    std::vector<uint16_t>     h_hop_dist;           // upper-tri size M, unweighted min hops (0xFFFF if unreachable)

    std::vector<int32_t>      sys_to_global_portal; // size num_nodes, -1 if non-portal else 0..G-1
    std::vector<int32_t>      global_portal_to_sys; // size G

    // Row-major [sys * G + g] contiguous L3-resident portal distance tables
    std::vector<AiPortalDist> sys_to_portal_time;   // size N * G
    std::vector<uint16_t>     sys_to_portal_hop;    // size N * G

    inline AiPortalDist hyperlane_time(int32_t u, int32_t v) const {
        if (u == v) {
            return { 0LL, 0u, 0u };
        }
        const int32_t lo = (u < v) ? u : v;
        const int32_t hi = (u < v) ? v : u;
        const size_t idx = static_cast<size_t>(row_offsets[static_cast<size_t>(lo)]) +
                           static_cast<size_t>(hi - lo - 1);
        return { h_time_dist[idx], static_cast<uint32_t>(h_time_hops[idx]), 0u };
    }

    inline uint16_t hyperlane_hop(int32_t u, int32_t v) const {
        if (u == v) {
            return 0u;
        }
        const int32_t lo = (u < v) ? u : v;
        const int32_t hi = (u < v) ? v : u;
        const size_t idx = static_cast<size_t>(row_offsets[static_cast<size_t>(lo)]) +
                           static_cast<size_t>(hi - lo - 1);
        return h_hop_dist[idx];
    }
};

struct AiDirectedBypassEdge {
    int32_t src_sys;
    int32_t dst_sys;
    int64_t weighted_cost;
};

// Immutable per-country k x k portal-to-portal shortest-path matrix.
struct CountryPortalSnapshot {
    uint64_t                  graph_epoch  = 0;
    uint64_t                  bypass_hash  = 0;
    std::atomic<uint64_t>     ai_tick_gen  { 0u };
    uint32_t                  k            = 0; // active portal systems for this country (<= kAiMaxPortalSystems)
    bool                      has_time     = false;

    std::vector<int32_t>      portal_sys;       // size k: system index in [0, N)
    std::vector<int32_t>      portal_gidx;      // size k: index in [0, G), or -1 if added post-load
    std::vector<AiPortalDist> dp_time;          // size k * k (when has_time == true)
    std::vector<uint16_t>     dp_hop;           // size k * k (unweighted min hops, 0xFFFF if unreachable)
};

// Per-thread L1/L2-resident cache of `to_dst[0..k-1]` vectors (zero locking!).
#pragma warning(push)
#pragma warning(disable: 4324)
struct alignas(64) AiDstCacheSlot {
    const CountryPortalSnapshot* snap = nullptr;
    uint64_t                     gen  = 0;
    int32_t                      dst  = -1;
    uint32_t                     k    = 0;
    uint8_t                      mode = 0; // 0 = weighted time, 1 = unweighted hops
    int64_t                      dist[kAiMaxPortalSystems];
    uint16_t                     hops[kAiMaxPortalSystems];
};

struct alignas(64) AiThreadCache {
    static constexpr size_t kSlots = 4u;
    AiDstCacheSlot slots[kSlots];
    uint32_t       next_evict = 0;
    uint64_t       queries_weighted_fast = 0;
    uint64_t       queries_hops_fast     = 0;
    uint64_t       queries_alwaysbp_fast = 0;
    uint64_t       queries_zero_bypasses = 0;
    uint64_t       queries_fallback      = 0;
    uint64_t       dst_cache_hits        = 0;
    uint64_t       dst_cache_misses      = 0;
    uint64_t       diplo_chunks_total    = 0;
    uint64_t       diplo_tls_propagated  = 0;
};
#pragma warning(pop)

// Build base GalaxyPortalGraph (all-pairs H_time + H_hop + SysToPortal) in parallel.
bool build_galaxy_portal_graph(
    const AiHyperlaneGraphInput& input,
    uint32_t                     requested_threads,
    GalaxyPortalGraph*           out_graph);

// Build per-country k x k portal shortest-path snapshot via exact lexicographic Floyd-Warshall.
bool build_country_portal_snapshot(
    const GalaxyPortalGraph&                 graph,
    const std::vector<AiDirectedBypassEdge>& bypass_edges,
    bool                                     build_weighted,
    CountryPortalSnapshot*                   out_snap);

// Exact O(k) warm / O(k^2) cold weighted travel-time query (matches 0x00838d70 -> 0x0083e140).
AiDistResult query_portal_weighted(
    const GalaxyPortalGraph&     graph,
    const CountryPortalSnapshot& snap,
    int32_t                      src_sys,
    int32_t                      dst_sys,
    AiThreadCache*               tls_cache,
    uint64_t                     tls_cache_gen);

// Exact O(k) warm / O(k^2) cold unweighted hop query (matches 0x00839060 / 0x00839640).
AiDistResult query_portal_hops(
    const GalaxyPortalGraph&     graph,
    const CountryPortalSnapshot& snap,
    int32_t                      src_sys,
    int32_t                      dst_sys,
    AiThreadCache*               tls_cache,
    uint64_t                     tls_cache_gen);

// Compute LPT descending-work permutation of indices [0..count-1] (deterministic tie-break).
void compute_lpt_order(
    const uint64_t* weights,
    int32_t         count,
    int32_t*        out_order);

// Parse MTS_AI_VERIFY environment value:
//   unset / "" / "0" / "false" / "off" -> 0
//   "1" / "true" / "on"                -> 256
//   "all"                              -> UINT64_MAX
//   positive integer N                 -> N
uint64_t parse_ai_verify_limit(const wchar_t* value);

// Expose verified hook table for verify_all.py and test_ai.cpp.
size_t get_ai_verify_table(const AiHookVerifyEntry** out_entries);

// Thread-safe telemetry snapshot.
AiStatsSnapshot get_opt_ai_stats();

// ============================================================================
// Stage 3B Optimization Module Entry Points (MtModuleContext contract)
// ============================================================================
OptModuleResult init_opt_ai(const MtContext& ctx);
void            shutdown_opt_ai(bool process_terminating);
void            append_opt_ai_json(char* buf, size_t buf_cap, size_t* pos);

} // namespace mts
