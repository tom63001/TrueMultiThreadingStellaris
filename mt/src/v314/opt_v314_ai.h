#pragma once

#include "../mt_module.h"

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <vector>

namespace mts::v314 {

// ============================================================================
// Audited Stellaris Circinus v3.14.1592653 (b9c5) Combined AI Optimization RVAs
// (Stage 3B L2 Sparse CSR + Bidirectional/Resumable Bypass Dijkstra + LPT + /GA TLS
//  AND Stage 4 Resumable Pathfinding + SumCountry Zero-Skip + 990-Vtable CTrigger)
// ============================================================================
// Audited against D:\SteamLibrary\steamapps\common\Stellaris\stellaris.exe
// (ImageBase 0x140000000, TimeDateStamp 0x67e6baf7, SizeOfImage 0x03011000).
//
// Live 200 Hz X-Ray Ground Truth on v314_huge_1000star_2450.sav (#143):
//   - 0x0057a5b0 -> 0x00580ac0 (GetBypassDistWeighted):      35.5% of UpdateAI W-incl
//   - 0x0057add0 -> 0x00582260 (GetBypassDistNoRelayHops):    3.48% All-Thread Self!
//   - 0x0057a9c0 -> 0x005816e0 (GetBypassDistHops) &
//     0x0057b1e0 -> 0x00582e20 (GetBypassDistAlwaysBp)
//   - 0x0091acc0 -> 0x0091af60 / 0x0091b270 (CAICountry::UpdateParallel): 89.8% AI Main-self
//   - 0x001ea540 / 0x001ec450 (990-vtable CTrigger AST):     18.1% AI / 17.3% Daily W-incl
//   - 0x00b77f10 / 0x00b78b20 (FleetFindPathStd/Alt) &
//     0x00936ab0 / 0x0044b110 (AiFindSafePath + BypassCanUse): 19.2% UpdateAI W-incl
//   - 0x01309ab0 / 0x01309b10 / 0x0132c7e0 / 0x0132c820:     CEconomicUnit::SumCountry LOCK XADD
//
// Why S4A1, S4A4, and S4A5a/b are omitted in v3.14:
//   - S4A1 (WorkerPopOrWait [sq+0xc0]): 4.0-only (v3.14 dual-mutex CPdxTaskPool is handled by opt_v314_scheduler).
//   - S4A4 (AiFleetSort): v3.14 (0x009f3910) already precomputes (int64_t dist, CFleet*) 16B pairs before sorting.
//   - S4A5a/b (NPlanetJobs): 4.0-only cohort system (v3.14 CPop/CJobType is handled by opt_v314_pops_trade).
namespace ai_rva {

// --- Stage 3B Detour Targets (8 sites, all .pdata=True, >=5B stolen, 0 short branches) ---
inline constexpr uint32_t kGetBypassDistWeighted    = 0x0057a5b0u; // CCountry::GetSystemDistanceWeightedWithBypasses
inline constexpr uint32_t kGetBypassDistHops        = 0x0057a9c0u; // CCountry::GetSystemDistanceHopsWithBypasses
inline constexpr uint32_t kGetBypassDistNoRelayHops = 0x0057add0u; // CCountry::GetSystemDistanceHopsWithoutHyperRelays (3.48% All-Self!)
inline constexpr uint32_t kGetBypassDistAlwaysBp    = 0x0057b1e0u; // CCountry::GetSystemDistanceAlwaysBypassHops
inline constexpr uint32_t kComputeNearestBypass     = 0x008463d0u; // Topology epoch invalidation hook (end of 0x00845ee0)
inline constexpr uint32_t kAiParallelDispatchTptN   = 0x0091acc0u; // CAICountry::UpdateParallel outer ParallelFor (8-arg)
inline constexpr uint32_t kAiParallelDispatchTpt1   = 0x0091b270u; // CAICountry::UpdateParallel task builder (3-arg)
inline constexpr uint32_t kDiploParallelChunk       = 0x0090fcd0u; // DiplomacyActionParallelChunk (/GA slot-0 TLS +0x178/+0x17c)

// --- Stage 4 Detour & Code-Patch Targets (9 detours + 4 patches = 13 sites) ---
inline constexpr uint32_t kAiFindSafePath           = 0x00936ab0u; // S4A2a detour
inline constexpr uint32_t kBypassCanCountryUse      = 0x0044b110u; // S4A2b detour (4-arg in v3.14!)
inline constexpr uint32_t kFleetFindPathStd         = 0x00b77f10u; // S4A3a detour
inline constexpr uint32_t kFleetFindPathAlt         = 0x00b78b20u; // S4A3b detour
inline constexpr uint32_t kSumCountryLoopAPatch     = 0x01309ab0u; // S4A5c 28B patch inside 0x01309870
inline constexpr uint32_t kSumCountryLoopBPatch     = 0x01309b10u; // S4A5c 29B patch inside 0x01309870
inline constexpr uint32_t kSumCountryParLoopAPatch  = 0x0132c7e0u; // S4A5c 28B patch inside 0x0132c700
inline constexpr uint32_t kSumCountryParLoopBPatch  = 0x0132c820u; // S4A5c 28B patch inside 0x0132c700
inline constexpr uint32_t kTriggerEvaluate          = 0x001ea540u; // S4A6a detour (989 + 1 = 990 vtables)
inline constexpr uint32_t kAndTriggerEvalImpl       = 0x001ec450u; // S4A6b detour
inline constexpr uint32_t kOrTriggerEvalImpl        = 0x0158de30u; // S4A6c detour
inline constexpr uint32_t kNorTriggerEvalImpl       = 0x0158e5c0u; // S4A6d detour (NOT / NOR trigger)
inline constexpr uint32_t kNandTriggerEvalImpl      = 0x0158ed80u; // S4A6e detour (NAND trigger)

// --- Audited Internal Stellaris v3.14 Helpers (called directly, NEVER hooked) ---
inline constexpr uint32_t kCountryCanEnterSys       = 0x0056a880u;
inline constexpr uint32_t kAiSafePathPassPred       = 0x009354a0u;
inline constexpr uint32_t kAiSafePathEdgeCost       = 0x00935510u;
inline constexpr uint32_t kPdxPtrArrayInsert        = 0x00199960u;

inline constexpr uint32_t kFleetHyperlaneAllowed    = 0x00b75c50u;
inline constexpr uint32_t kFleetPassPredStd         = 0x00b7db90u;
inline constexpr uint32_t kFleetPassPredAlt         = 0x00b7dc40u;
inline constexpr uint32_t kFleetEdgeCost            = 0x00b7dad0u;
inline constexpr uint32_t kFleetPathEmitList        = 0x00b7d690u;
inline constexpr uint32_t kCountryHazardCheck       = 0x0056a770u;

inline constexpr uint32_t kTriggerCheckScope        = 0x001eac80u;
inline constexpr uint32_t kScriptedTriggerEvalImpl  = 0x015947c0u;

// --- Audited Stellaris v3.14 Globals ---
inline constexpr uint32_t kGalacticObjectPoolPtr    = 0x02c11860u; // CEntityPool<CGalacticObject>*
inline constexpr uint32_t kNullGalacticObjectPtr    = 0x02af1f30u; // CGalacticObject* null sentinel
inline constexpr uint32_t kBypassPoolPtr            = 0x02c11910u; // CEntityPool<CBypass>*
inline constexpr uint32_t kNullBypassPtr            = 0x02af2d18u; // CBypass* null sentinel
inline constexpr uint32_t kCountryPoolPtr           = 0x02c11880u; // CEntityPool<CCountry>*
inline constexpr uint32_t kNullCountryPtr           = 0x02af1f48u; // CCountry* null sentinel
inline constexpr uint32_t kStarbasePoolPtr          = 0x02c11850u; // CEntityPool<CStarbase>*
inline constexpr uint32_t kNullStarbasePtr          = 0x02af3308u; // CStarbase* null sentinel
inline constexpr uint32_t kGameStatePtr             = 0x02c11998u; // CGameState*
inline constexpr uint32_t kBypassDefinesPtr         = 0x02af1ac8u; // +0x70 -> CBypassType* excluded by 0x00582260 (hyper_relay)
inline constexpr uint32_t kGlobalDistMatrix         = 0x0229c1d8u; // CTriangularMatrix<int64_t>
inline constexpr uint32_t kHyperlaneBaseCostPtr     = 0x02c12008u; // int64_t base jump cost
inline constexpr uint32_t kHyperlaneBaseSpeedPtr    = 0x02c11ff0u; // int64_t base speed divisor
inline constexpr uint32_t kFleetStarbaseCostGlobal  = 0x02c12338u; // int64_t starbase travel cost bonus
inline constexpr uint32_t kInParallelUpdateAiFlag   = 0x02284928u; // uint8_t non-zero during parallel UpdateAI
inline constexpr uint32_t kGlobalAiOpinionCache     = 0x02c16e28u; // SAiOpinionCache*
inline constexpr uint32_t kAiGenCounter             = 0x02c170c8u; // uint32_t UpdateAI generation counter
inline constexpr uint32_t kScriptProfilerFlag       = 0x02c17fdbu; // uint8_t script profiler active flag
inline constexpr uint32_t kExeTlsIndex              = 0x02aefd20u; // PE .tls index (0 under /GA)

// --- Verified v3.14 /GA Slot-0 PE .tls Offsets (504B template) ---
inline constexpr uint32_t kTlsOpinionInitFlag       = 0x0178u;     // uint32_t bit 0 = initialized
inline constexpr uint32_t kTlsOpinionUseGlobal      = 0x017cu;     // uint8_t  1 = use g_AiCache_02c16e28

// --- Verified CEntityPool Offsets ---
inline constexpr size_t   kPoolSlotsOffset          = 0x0018u;     // SlotEntry* (stride 16, ptr at +8)
inline constexpr size_t   kPoolCapacityOffset       = 0x0020u;     // uint32_t
inline constexpr size_t   kPoolMaxIdOffset          = 0x0024u;     // int32_t

// --- Verified CGalacticObject Offsets (v3.14) ---
inline constexpr size_t   kGalObjHandleOffset       = 0x0008u;     // uint32_t
inline constexpr size_t   kGalObjHyperDataOffset    = 0x0338u;     // SHyperlane* (stride 0x20)
inline constexpr size_t   kGalObjHyperCntOffset     = 0x0344u;     // int32_t
inline constexpr size_t   kHyperlaneStride          = 0x0020u;
inline constexpr size_t   kHyperlaneTargetOffset    = 0x0008u;     // uint32_t target system handle
inline constexpr size_t   kHyperlaneWeightOffset    = 0x0010u;     // int64_t raw length
inline constexpr size_t   kGalObjBpDataOffset       = 0x0358u;     // uint32_t* bypass handles
inline constexpr size_t   kGalObjBpCntOffset        = 0x0364u;     // int32_t
inline constexpr size_t   kGalObjStarbaseHandleOff  = 0x09d8u;     // uint32_t starbase handle

// --- Verified CBypass & CBypassType Offsets (v3.14) ---
inline constexpr size_t   kBypassHandleOffset       = 0x0008u;     // uint32_t
inline constexpr size_t   kBypassConnDataOffset     = 0x0040u;     // uint32_t* connected bypass handles (CPdxArray at +0x38)
inline constexpr size_t   kBypassConnCntOffset      = 0x004cu;     // int32_t
inline constexpr size_t   kBypassTypePtrOffset      = 0x0050u;     // CBypassType*
inline constexpr size_t   kBypassSystemOffset       = 0x0078u;     // uint32_t system handle
inline constexpr size_t   kBpTypeIdOffset           = 0x0010u;     // int32_t type ID (checked by 0x00582260)
inline constexpr size_t   kBpTypeWindupOffset       = 0x04c8u;     // int32_t
inline constexpr size_t   kBpTypeWinddownOffset     = 0x04ccu;     // int32_t
inline constexpr size_t   kBpTypeActiveFlagOff      = 0x04ecu;     // uint8_t (checked before 0x0044b110!)
inline constexpr size_t   kBpTypeAlwaysFlagOff      = 0x04eeu;     // uint8_t

// --- Verified CGameState Offsets (v3.14) ---
inline constexpr size_t   kGameStateDateTicksOff    = 0x00a8u;     // int32_t date ticks
inline constexpr size_t   kGameStateSystemsCntOff   = 0x0544u;     // int32_t systems count
inline constexpr size_t   kGameStateAllBpDataOff    = 0x0708u;     // uint32_t* all galaxy bypass handles
inline constexpr size_t   kGameStateAllBpCntOff     = 0x0714u;     // int32_t

// --- Verified CCountry, CAICountry & CStarbase Offsets (v3.14) ---
inline constexpr size_t   kAiCountryHandleOffset    = 0x0308u;     // uint32_t country handle in CAICountry
inline constexpr size_t   kCountryHandleOffset      = 0x0010u;     // uint32_t handle in CCountry (v3.14: +0x10!)
inline constexpr size_t   kCountryBpCacheDataOff    = 0x0188u;     // uint8_t* per-bypass usability cache
inline constexpr size_t   kCountryBpCacheCntOff     = 0x0194u;     // int32_t
inline constexpr size_t   kCountryFleetsCntOff      = 0x2224u;     // int32_t owned fleets count
inline constexpr size_t   kCountrySystemsCntOff     = 0x2884u;     // int32_t owned systems count
inline constexpr size_t   kCountryWarsCntOffset     = 0x2a94u;     // int32_t active wars count
inline constexpr size_t   kCountryUsableBpData      = 0x2d90u;     // uint32_t* sorted usable bypass handles (CPdxArray at +0x2d88)
inline constexpr size_t   kCountryUsableBpCnt       = 0x2d9cu;     // int32_t

inline constexpr size_t   kStarbaseValidIfaceOff    = 0x0008u;     // CStarbase valid sub-interface (+0x08 in v3.14!)
inline constexpr size_t   kStarbaseHandleOff        = 0x0010u;     // uint32_t handle in CStarbase (+0x10 in v3.14!)

// --- Verified CTrigger & CEventScope Offsets (v3.14) ---
inline constexpr size_t   kTrigFlagByteOff          = 0x0008u;
inline constexpr size_t   kTrigExtraScopeOff        = 0x0030u;
inline constexpr size_t   kTrigChildrenDataOff      = 0x0070u;     // shifted -0x10 vs v4.6.2!
inline constexpr size_t   kTrigChildrenCntOff       = 0x007cu;     // shifted -0x10 vs v4.6.2!
inline constexpr size_t   kTrigScriptedExpectOff    = 0x01e8u;     // uint8_t expected bool (always boolean compare in v3.14!)
inline constexpr size_t   kTrigScriptedInnerOff     = 0x0230u;     // CTrigger* inner trigger
inline constexpr size_t   kScopeTypeMaskOff         = 0x0008u;     // uint64_t scope bitmask

// --- Verified Sentinels ---
inline constexpr int64_t  kUnreachableDist          = -100000LL;   // 0xfffffffffffe7960
inline constexpr uint16_t kUnreachableHops          = 0xFFFFu;
inline constexpr int64_t  kFixedOne                 = 100000LL;    // 0x186a0
inline constexpr int64_t  kInfDist                  = (1LL << 60);

} // namespace ai_rva

// Exact 16-byte Stellaris SDistResult layout returned by 0x0057a5b0 / 0x0057a9c0 / 0x0057add0 / 0x0057b1e0
struct AiDistResult {
    int64_t  dist;
    uint16_t hops;
    uint16_t pad0;
    uint32_t pad1;
};
static_assert(sizeof(AiDistResult) == 16, "AiDistResult must be 16 bytes");

// Exact 32-byte path node layout directly compatible with Stellaris v3.14 0x00b7d690
struct S4AiPathNode32 {
    void*           sys_ptr;    // +0x00 CGalacticObject*
    S4AiPathNode32* parent;     // +0x08 parent node in path tree
    int64_t         g_cost;     // +0x10 accumulated path cost
    int32_t         is_bypass;  // +0x18 0 = hyperlane/start, 1 = bypass
    uint32_t        hops;       // +0x1c O(1) hop count for exact tie-break (unread by 0x00b7d690)
};
static_assert(sizeof(S4AiPathNode32) == 32, "S4AiPathNode32 must be 32 bytes");

struct S4AiHeapEntry {
    int64_t cost;
    int32_t idx;
    int32_t pad;
};
static_assert(sizeof(S4AiHeapEntry) == 16, "S4AiHeapEntry must be 16 bytes");

struct AiHookVerifyEntry {
    const char*    name;
    uint32_t       rva;
    const uint8_t* expected_bytes;
    size_t         len;
    bool           is_code_patch;
};

struct AiStatsSnapshot {
    bool     enabled                   = false;
    bool     installed                 = false;
    bool     bypass_dist_on            = false;
    bool     lpt_on                    = false;
    bool     opinion_tls_on            = false;
    bool     s4_safepath_on            = false;
    bool     s4_fleetpath_on           = false;
    bool     s4_monthly_on             = false;
    bool     s4_trigger_on             = false;
    uint32_t hooks_ok                  = 0;
    uint32_t hooks_failed              = 0;

    // Stage 3B A1: Sparse CSR + Hybrid Bidirectional/Resumable Bypass Distance telemetry
    uint64_t graph_builds               = 0;
    double   graph_build_total_ms       = 0.0;
    uint32_t last_num_nodes             = 0;
    uint32_t last_num_global_portals    = 0;
    uint64_t country_matrix_builds      = 0;
    uint64_t country_snap_dedup_hits    = 0;
    uint64_t country_snap_unsupported   = 0;
    uint64_t queries_weighted_fast      = 0;
    uint64_t queries_hops_fast          = 0;
    uint64_t queries_norelay_fast       = 0;
    uint64_t queries_alwaysbp_fast      = 0;
    uint64_t queries_zero_bypasses      = 0;
    uint64_t queries_fallback           = 0;
    uint64_t dst_cache_hits             = 0; // Resumable 8-slot cache hits
    uint64_t dst_cache_misses           = 0; // Cold Bidir + 2nd-touch promotions
    uint64_t queries_bidir_cold         = 0;
    uint64_t queries_resumable_promoted = 0;

    // Stage 3B A2: LPT Scheduling telemetry
    uint64_t lpt_dispatches            = 0;
    uint64_t lpt_countries_sorted      = 0;

    // Stage 3B A3: Opinion-cache /GA slot-0 TLS propagation telemetry
    uint64_t diplo_chunks_total        = 0;
    uint64_t diplo_tls_propagated      = 0;

    // Stage 3B Shadow verification telemetry (MTS_AI_VERIFY)
    uint64_t verify_limit              = 0;
    uint64_t verify_checked            = 0;
    uint64_t verify_mismatches         = 0;

    // Stage 4 S4A2: AI Safe Path + 4-Arg Bypass Cache
    uint64_t safepath_calls            = 0;
    uint64_t safepath_cache_hits       = 0;
    uint64_t safepath_resumed          = 0;
    uint64_t safepath_fresh            = 0;
    uint64_t safepath_fallbacks        = 0;
    uint64_t bypass_canuse_calls       = 0;
    uint64_t bypass_canuse_hits        = 0;

    // Stage 4 S4A3: Fleet Pathfinding (Std + Alt)
    uint64_t fleetpath_calls           = 0;
    uint64_t fleetpath_cache_hits      = 0;
    uint64_t fleetpath_resumed         = 0;
    uint64_t fleetpath_fresh           = 0;
    uint64_t fleetpath_fallbacks       = 0;

    // Stage 4 S4A6: 990-Vtable CTrigger Iterative AST Devirtualizer
    uint32_t trig_vtables_indexed      = 0;
    uint32_t trig_vtables_and          = 0;
    uint32_t trig_vtables_or           = 0;
    uint32_t trig_vtables_nor          = 0;
    uint32_t trig_vtables_nand         = 0;
    uint32_t trig_vtables_scripted     = 0;
    uint32_t trig_vtables_leaf         = 0;
    uint64_t trig_eval_calls           = 0;
    uint64_t trig_and_calls            = 0;
    uint64_t trig_or_calls             = 0;
    uint64_t trig_nor_calls            = 0;
    uint64_t trig_nand_calls           = 0;
    uint64_t trig_nodes_fast           = 0;
    uint64_t trig_table_misses         = 0;
    uint64_t trig_scope_fallbacks      = 0;

    // Stage 4 Shadow verification telemetry (MTS_S4_AI_VERIFY)
    uint32_t s4_verify_every           = 0;
    uint64_t s4_verify_checks          = 0;
    uint64_t s4_verify_mismatches      = 0;
};

// ============================================================================
// Pure, Unit-Testable Core Components (Shared by Production & test_v314_graph_ai.cpp)
// ============================================================================

inline constexpr int32_t kAiMaxApspNodes = 16384;

// Bit-exact match to v3.14 0x0058f880..0x0058f930 hyperlane travel cost calculation.
int64_t ai_calc_hyperlane_travel_cost(int64_t raw_weight, int64_t base_cost_global, int64_t base_speed_global) noexcept;

// Bit-exact match to v3.14 bypass traversal cost calculation.
inline int64_t ai_calc_bypass_travel_cost(int32_t windup, int32_t winddown) noexcept {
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
    std::vector<int32_t>   global_portal_sys; // sorted unique system indices with >= 1 bypass (no 512 cap!)
    bool                   is_symmetric = false;
};

// Compact immutable base galaxy hyperlane CSR (< 50 KB for 1k stars, < 250 KB for 5k stars).
// Built in < 0.2 ms with zero O(N^2) allocations.
struct GalaxyHyperlaneGraph {
    uint64_t              epoch              = 0;
    uint64_t              topology_tag       = 0;
    const void*           dist_mat_data      = nullptr;
    int32_t               dist_mat_size      = 0;
    int64_t               base_cost_global   = 0;
    int64_t               base_speed_global  = 0;
    int32_t               num_nodes          = 0;
    uint32_t              num_global_portals = 0;
    bool                  is_symmetric       = false;

    // Forward sparse CSR (SoA: 12 bytes/edge, 0 padding waste)
    std::vector<uint32_t> row_ptr;           // size num_nodes + 1
    std::vector<uint32_t> edge_to;           // size E, sorted ascending within each row
    std::vector<int64_t>  edge_cost;         // size E, strictly positive

    // Reverse sparse CSR (populated only when !is_symmetric; when symmetric, rev == fwd)
    std::vector<uint32_t> rev_row_ptr;
    std::vector<uint32_t> rev_edge_from;
    std::vector<int64_t>  rev_edge_cost;

    inline size_t memory_bytes() const noexcept {
        return sizeof(*this) +
               row_ptr.capacity() * sizeof(uint32_t) +
               edge_to.capacity() * sizeof(uint32_t) +
               edge_cost.capacity() * sizeof(int64_t) +
               rev_row_ptr.capacity() * sizeof(uint32_t) +
               rev_edge_from.capacity() * sizeof(uint32_t) +
               rev_edge_cost.capacity() * sizeof(int64_t);
    }
};

using GalaxyPortalGraph = GalaxyHyperlaneGraph;

struct AiDirectedBypassEdge {
    int32_t src_sys;
    int32_t dst_sys;
    int64_t weighted_cost;
};

// Immutable merged Forward + Reverse CSR snapshot for a country's usable bypasses
// (< 110 KB for 1,000 stars + 920 hyper-relays + gateways; shared across open-border empires!).
struct CountryBypassSnapshot {
    uint64_t              snap_uid     = 0;
    uint64_t              graph_epoch  = 0;
    uint64_t              bypass_hash  = 0;
    int32_t               num_nodes    = 0;
    uint32_t              k            = 0;     // unique active portal systems (unbounded up to num_nodes!)
    bool                  has_time     = false; // true when fwd_cost/rev_cost populated for Weighted queries
    bool                  unsupported  = false; // true for cached negative sentinel (malformed data -> 0 relocks!)

    // Forward merged CSR: row_ptr[N+1] + fwd_to[E] + fwd_cost[E] (when has_time)
    std::vector<uint32_t> fwd_row_ptr;
    std::vector<uint32_t> fwd_to;
    std::vector<int64_t>  fwd_cost;

    // Reverse merged CSR: rev_row_ptr[N+1] + rev_from[E] + rev_cost[E] (when has_time)
    std::vector<uint32_t> rev_row_ptr;
    std::vector<uint32_t> rev_from;
    std::vector<int64_t>  rev_cost;

    inline size_t memory_bytes() const noexcept {
        return sizeof(*this) +
               fwd_row_ptr.capacity() * sizeof(uint32_t) +
               fwd_to.capacity() * sizeof(uint32_t) +
               fwd_cost.capacity() * sizeof(int64_t) +
               rev_row_ptr.capacity() * sizeof(uint32_t) +
               rev_from.capacity() * sizeof(uint32_t) +
               rev_cost.capacity() * sizeof(int64_t);
    }
};

using CountryPortalSnapshot = CountryBypassSnapshot;

// Opaque lazily-allocated per-thread L2 query scratch (8-slot Resumable + Bidirectional buffers).
struct AiQueryScratch;

struct AiRecentAnchorTag {
    uint64_t snap_uid = 0;
    uint64_t tls_gen  = 0;
    uint64_t last_seq = 0;
    int32_t  anchor   = -1;
    uint8_t  mode     = 0; // 0 = weighted, 1 = hops
    uint8_t  dir      = 0; // 0 = forward from src, 1 = reverse from dst
    uint16_t pad      = 0;
};

struct AiResumableSlotMeta {
    const CountryBypassSnapshot* snap     = nullptr;
    uint64_t                     snap_uid = 0;
    uint64_t                     tls_gen  = 0;
    uint64_t                     lru_tick = 0;
    int32_t                      anchor   = -1;
    uint8_t                      mode     = 0; // 0 = weighted, 1 = hops
    uint8_t                      dir      = 0; // 0 = forward from src, 1 = reverse from dst
    uint16_t                     pad      = 0;
};

// Per-thread L1/L2-resident query cache & telemetry (zero locks!).
#pragma warning(push)
#pragma warning(disable: 4324)
struct alignas(64) AiThreadCache {
    static constexpr size_t kResumableSlots = 8u;
    static constexpr size_t kTagSets        = 8u;
    static constexpr size_t kTagWays        = 4u; // 8 x 4 = 32-entry recent-anchor tag filter per direction

    AiResumableSlotMeta slots[kResumableSlots]{};
    AiRecentAnchorTag   recent_src[kTagSets][kTagWays]{};
    AiRecentAnchorTag   recent_dst[kTagSets][kTagWays]{};
    uint8_t             recent_src_hand[kTagSets]{};
    uint8_t             recent_dst_hand[kTagSets]{};
    uint64_t            lru_clock   = 0;
    uint64_t            query_clock = 0;
    AiQueryScratch*     scratch     = nullptr;

    uint64_t            queries_weighted_fast      = 0;
    uint64_t            queries_hops_fast          = 0;
    uint64_t            queries_norelay_fast       = 0;
    uint64_t            queries_alwaysbp_fast      = 0;
    uint64_t            queries_zero_bypasses      = 0;
    uint64_t            queries_fallback           = 0;
    uint64_t            dst_cache_hits             = 0;
    uint64_t            dst_cache_misses           = 0;
    uint64_t            queries_bidir_cold         = 0;
    uint64_t            queries_resumable_promoted = 0;
    uint64_t            diplo_chunks_total         = 0;
    uint64_t            diplo_tls_propagated       = 0;

    AiThreadCache() noexcept = default;
    ~AiThreadCache() noexcept;
    AiThreadCache(const AiThreadCache&) = delete;
    AiThreadCache& operator=(const AiThreadCache&) = delete;
};
#pragma warning(pop)

// Release lazily-allocated scratch buffers inside an AiThreadCache (safe on VirtualAlloc'd instances).
void release_ai_thread_cache_scratch(AiThreadCache* tc) noexcept;

// Build compact sparse GalaxyHyperlaneGraph (< 0.2 ms, zero O(N^2) allocations).
bool build_galaxy_hyperlane_graph(
    const AiHyperlaneGraphInput& input,
    uint32_t                     requested_threads,
    GalaxyHyperlaneGraph*        out_graph);

inline bool build_galaxy_portal_graph(
    const AiHyperlaneGraphInput& input,
    uint32_t                     requested_threads,
    GalaxyPortalGraph*           out_graph)
{
    return build_galaxy_hyperlane_graph(input, requested_threads, out_graph);
}

// Build merged Forward + Reverse CSR snapshot for a country's directed bypass edges in O(N + E).
bool build_country_bypass_snapshot(
    const GalaxyHyperlaneGraph&              graph,
    const std::vector<AiDirectedBypassEdge>& bypass_edges,
    bool                                     build_weighted,
    CountryBypassSnapshot*                   out_snap);

inline bool build_country_portal_snapshot(
    const GalaxyPortalGraph&                 graph,
    const std::vector<AiDirectedBypassEdge>& bypass_edges,
    bool                                     build_weighted,
    CountryPortalSnapshot*                   out_snap)
{
    return build_country_bypass_snapshot(graph, bypass_edges, build_weighted, out_snap);
}

// Exact Hybrid Bidirectional 4-ary Heap Dijkstra + 2nd-touch Resumable Single-Source Dijkstra
// (matches 0x0057a5b0 -> 0x00580ac0 lexicographic (dist, hops) bit-for-bit).
AiDistResult query_portal_weighted(
    const GalaxyHyperlaneGraph&  graph,
    const CountryBypassSnapshot& snap,
    int32_t                      src_sys,
    int32_t                      dst_sys,
    AiThreadCache*               tls_cache,
    uint64_t                     tls_cache_gen);

// Exact Hybrid Bidirectional Level-BFS + 2nd-touch Resumable Single-Source BFS
// (matches 0x0057a9c0 / 0x0057add0 / 0x0057b1e0 unweighted hop count bit-for-bit).
AiDistResult query_portal_hops(
    const GalaxyHyperlaneGraph&  graph,
    const CountryBypassSnapshot& snap,
    int32_t                      src_sys,
    int32_t                      dst_sys,
    AiThreadCache*               tls_cache,
    uint64_t                     tls_cache_gen);

// Compute LPT descending-work permutation of indices [0..count-1] (deterministic tie-break).
void compute_lpt_order(
    const uint64_t* weights,
    int32_t         count,
    int32_t*        out_order);

// Parse MTS_AI_VERIFY environment value.
uint64_t parse_ai_verify_limit(const wchar_t* value);

// Stage 4 S4A2/S4A3: Exact vanilla binary min-heap operations (matching 0x00936f50..0x009375c0).
struct S4AiMinHeap {
    S4AiHeapEntry* data    = nullptr;
    int16_t*       pos_map = nullptr; // indexed by node_idx
    int32_t        size    = 0;
    int32_t        cap     = 0;

    void    push(int32_t node_idx, int64_t cost) noexcept;
    void    decrease_key(int32_t node_idx, int64_t new_cost) noexcept;
    int32_t pop_min() noexcept;
};

struct S4AiTestGraph {
    struct Edge {
        int32_t to;
        int64_t cost;
        bool    is_bypass;
        bool    edge_allowed;
    };
    int32_t            num_nodes  = 0;
    const Edge* const* adj        = nullptr;
    const int32_t*     deg        = nullptr;
    const uint8_t*     impassable = nullptr;
};

struct S4AiTestDijkstraResult {
    int64_t cost       = ai_rva::kUnreachableDist;
    int32_t path_len   = 0;
    int32_t path[64]   = {};
    uint8_t bypass[64] = {};
};

bool s4_ai_run_resumable_dijkstra_selftest(uint32_t seed, uint32_t trials);

// Stage 4 S4A6: Machine-code decoder for CTrigger::GetAllowedScopeMask (vt[14] / +0x70) constant stubs.
bool s4_ai_decode_scope_mask_stub(const uint8_t* code, size_t max_len, uint64_t* out_mask) noexcept;

// Stage 4 S4A6: Offline self-test of iterative trigger AST evaluator (AND, OR, NOR, NAND, Scripted, ScopeTrigger).
bool s4_ai_run_trigger_dispatch_selftest();

// Stage 4 S4A6: Pure PE64 .rdata CTrigger vtable scanner for unit tests against read-only stellaris.exe.
struct TriggerVtableScanSummary {
    uint32_t total_base_eval_vtables = 0; // vt[2] == 0x001ea540 && vt[23] == 0x001eac80 (989 in v3.14)
    uint32_t scope_override_vtables  = 0; // vt[2] != 0x001ea540 && vt[23] == 0x001eac80 (1 CScopeTrigger = 990 total)
    uint32_t indexed_vtables         = 0; // decodable constant GetAllowedScopeMask stubs (981 in v3.14)
    uint32_t and_vtables             = 0;
    uint32_t or_vtables              = 0;
    uint32_t nor_vtables             = 0;
    uint32_t nand_vtables            = 0;
    uint32_t scripted_vtables        = 0;
    uint32_t leaf_vtables            = 0;
};
bool scan_trigger_vtables_in_pe_buffer(
    const uint8_t*            pe_file_bytes,
    size_t                    pe_file_size,
    TriggerVtableScanSummary* out_summary) noexcept;

// Stage 4 S4A5c: Inspect the 4 zero-delta SumCountry code patches.
struct SumCountryPatchSpec {
    const char*    name;
    uint32_t       rva;
    const uint8_t* expected;
    const uint8_t* patched;
    size_t         len;
};
size_t get_sum_country_patches(const SumCountryPatchSpec** out_patches) noexcept;

// Expose verified hook/patch table (21 sites: 17 detours + 4 patches) for verify_all.py and tests.
size_t get_ai_verify_table(const AiHookVerifyEntry** out_entries);

// Thread-safe telemetry snapshot.
AiStatsSnapshot get_opt_ai_stats();

// Standard v3.14 module entry points (contract with mts::v314::v314_dispatch).
OptModuleResult init_opt_ai(const MtContext& ctx);
void            shutdown_opt_ai(bool process_terminating);
void            append_opt_ai_json(char* buf, size_t buf_cap, size_t* pos);

} // namespace mts::v314
