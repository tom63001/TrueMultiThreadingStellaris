#pragma once

#include "mt_module.h"

#include <cstddef>
#include <cstdint>

namespace mts {

// ============================================================================
// Stage 4 Module: UpdateAI + MonthlyUpdate + Cross-Phase Optimization
//                 (MTS_OPT_S4_AI)
// ============================================================================
// Audited against stellaris.exe Corona Borealis v4.6.1 (25d2), ImageBase 0x140000000.
// Driven by Post-Stage-3B 200 Hz X-Ray profile on mega_5000star_2700.sav where:
//   - UpdateAI      (0x00300820) = 21.96 s/yr (16.4% of remaining sim)
//   - MonthlyUpdate (0x002fd760) =  9.52 s/yr ( 7.1% of remaining sim)
//   - Cross-phase   CTrigger     = ~6.0+ s/yr & WorkerPopOrWait = 54.4% worker samples!
//
// Six surgical, 100.000% bit-exact optimizations (12 detours + 1 code patch = 13 sites,
// ZERO collisions with all 78 Stage 3A+3B sites, all 12 opt_s4_daily sites, and all 7
// opt_s4_micro sites):
//
//   S4A1 [~4-6 s/yr] Clausewitz Worker Sentinel Spin-Backoff Fix (0x01cfc500)
//        - Eliminates 54.4% cross-CCD LOCK XADD livelock on [sq+0xc0] in WorkerPopOrWait
//          when the sole sentinel worker loops while [sq+0x80] > 0. Holds the sentinel
//          token across adaptive Zen 3 _mm_pause() + SwitchToThread() polling of read-only
//          ring indices, preserving exact sleep/wakeup/shutdown state machine.
//
//   S4A2 [~4.5-6 s/yr] Resumable Dijkstra + Bypass/Passability Cache for AI Safe Path
//        - 0x00cb6680 (AiFindSafePath) + 0x006ef480 (CBypass::CanCountryUse):
//        - Eliminates 258 KB _alloca + 168 KB zeroing + TLS+0x378 O(K^2) bypass setup
//          per call via per-thread generation-stamped scratch, O(1) hop-count tie-break,
//          exact binary min-heap permutation, per-UpdateAI-epoch bypass/passability/cost
//          caches, and incremental resumable Dijkstra across consecutive destinations
//          from the same (src_sys, ctx).
//
//   S4A3 [~2-3.5 s/yr] Generation-Stamped & Resumable Fleet Pathfinding (0x00f7cb60, 0x00f7d620)
//        - Replaces 258 KB stack _alloca + 168 KB clear + O(K^2) TLS+0x378 bypass scans in
//          both FleetFindPath variants with per-thread generation-stamped Dijkstra, O(1)
//          hop-count tie-break, direct bypass enumeration + exact cost math matching
//          0x00f83090/0x00850490, and resumable cache when (epoch, src, ctx, extra) match.
//
//   S4A4 [~1.5-2.5 s/yr] O(N) Distance-Key Precompute for AI Fleet Sort (0x00d38a70, 0x00d38970)
//        - Replaces O(N log N) / O(N^2) repeated 0x007670a0 calls inside std::stable_sort
//          comparator 0x00d17b20 with O(unique_systems) precompute + exact stable sort.
//
//   S4A5 [~2-3 s/yr] MonthlyUpdate Planet-Job Modifier Hash Cache + Zero-Skip Economic Sum
//        - 0x00c3e020 (NPlanetJobs_AvailPass) + 0x00efcc90 (CPlanet::GetAvailableJobSlots):
//          builds a tiny per-thread open-addressed hash table of planet+0x170 modifiers once
//          per planet during NPlanetJobs availability passes (O(1) lookup for all ~60 jobs
//          instead of ~180 linear scans), plus single-pass 3-ID AVX2/scalar scan outside.
//        - 0x017cb4f0 (29B code patch inside CEconomicUnit::SumCountry 0x017ca630):
//          skips LOCK ADD when resource delta == 0 (~90%+ of slots), eliminating cross-core
//          false-sharing cache-line ping-pong on country economy accumulators.
//
//   S4A6 [~3-4.5 s/yr] Cross-Phase CTrigger Devirtualizer & Iterative AST Evaluator
//        - 0x003dbbc0 (CTrigger::Evaluate) + 0x003dda40 (CAndTrigger::EvalImpl) +
//          0x01af3a20 (COrTrigger::EvalImpl):
//        - Scans .rdata once at init for all CTrigger vtables (vt[2]==0x003dbbc0 &&
//          vt[23]==0x003dc300) into an immutable read-only hash table caching (scope_mask,
//          eval_impl_fn, kind). Evaluates AND/OR/Scripted/Leaf trees iteratively with lazy
//          per-scope IsValid caching, zero shared hot-path writes (100% safe concurrently
//          with Stellaris workers and opt_s4_daily S4D1 CreateThread workers!).
//
// Env toggles:
//   MTS_OPT_S4_AI=1             (master switch, default 0 -> zero overhead when off)
//   MTS_OPT_S4_AI_SENTINEL=1    (S4A1, default 1 when master on)
//   MTS_OPT_S4_AI_SAFEPATH=1    (S4A2, default 1 when master on)
//   MTS_OPT_S4_AI_FLEETPATH=1   (S4A3, default 1 when master on)
//   MTS_OPT_S4_AI_FLEETSORT=1   (S4A4, default 1 when master on)
//   MTS_OPT_S4_AI_MONTHLY=1     (S4A5, default 1 when master on)
//   MTS_OPT_S4_AI_TRIGGER=1     (S4A6, default 1 when master on)
//   MTS_S4_AI_VERIFY=0|1|N      (live shadow-verify: 0=off, 1=all, N=every Nth call)
// ============================================================================

namespace s4_ai_rva {

// 12 Hook targets + 1 verified mid-function code patch (13 sites total, 0 collisions)
inline constexpr uint32_t kWorkerPopOrWait         = 0x01cfc500u; // S4A1 detour
inline constexpr uint32_t kAiFindSafePath          = 0x00cb6680u; // S4A2a detour
inline constexpr uint32_t kBypassCanCountryUse     = 0x006ef480u; // S4A2b detour
inline constexpr uint32_t kFleetFindPathStd        = 0x00f7cb60u; // S4A3a detour
inline constexpr uint32_t kFleetFindPathAlt        = 0x00f7d620u; // S4A3b detour
inline constexpr uint32_t kAiFleetStableSort       = 0x00d38a70u; // S4A4a detour
inline constexpr uint32_t kAiFleetInsertSort       = 0x00d38970u; // S4A4b detour
inline constexpr uint32_t kPlanetGetAvailJobSlots  = 0x00efcc90u; // S4A5a detour
inline constexpr uint32_t kNPlanetJobsAvailPass    = 0x00c3e020u; // S4A5b detour
inline constexpr uint32_t kSumCountryLoopPatch     = 0x017cb4f0u; // S4A5c 29B patch inside 0x017ca630
inline constexpr uint32_t kTriggerEvaluate         = 0x003dbbc0u; // S4A6a detour
inline constexpr uint32_t kAndTriggerEvalImpl      = 0x003dda40u; // S4A6b detour
inline constexpr uint32_t kOrTriggerEvalImpl       = 0x01af3a20u; // S4A6c detour

// Audited internal Stellaris helpers (called directly, NEVER hooked)
inline constexpr uint32_t kPrivRingPop             = 0x01cfd2c0u;
inline constexpr uint32_t kSharedRingPop           = 0x0016dc10u;
inline constexpr uint32_t kWakeWorkers             = 0x01cfd500u;
inline constexpr uint32_t kSleepSlotWait           = 0x01cfd440u;
inline constexpr uint32_t kTimerSampleNow          = 0x00172920u;
inline constexpr uint32_t kTimerAccumDestroy       = 0x01cfb5a0u;

inline constexpr uint32_t kCountryCanEnterSys      = 0x008208f0u;
inline constexpr uint32_t kAiSafePathPassPred      = 0x00cb3ef0u;
inline constexpr uint32_t kAiSafePathEdgeCost      = 0x00cb3f60u;
inline constexpr uint32_t kPdxPtrArrayInsert       = 0x00297c80u;

inline constexpr uint32_t kFleetHyperlaneAllowed   = 0x00f7a7d0u;
inline constexpr uint32_t kFleetPassPredStd        = 0x00f831e0u;
inline constexpr uint32_t kFleetPassPredAlt        = 0x00f83290u;
inline constexpr uint32_t kFleetEdgeCost           = 0x00f83090u;
inline constexpr uint32_t kFleetPathEmitList       = 0x00f825b0u;
inline constexpr uint32_t kCountryHazardCheck      = 0x008207e0u;

inline constexpr uint32_t kCalcSystemDistance      = 0x007670a0u;

inline constexpr uint32_t kTriggerCheckScope       = 0x003dc300u;
inline constexpr uint32_t kScriptedTriggerEvalImpl = 0x01af9bf0u;

// Audited Stellaris globals
inline constexpr uint32_t kGameStatePtr            = 0x0334c990u;
inline constexpr uint32_t kGalObjPoolPtr           = 0x0334d190u;
inline constexpr uint32_t kNullGalObjPtr           = 0x0334c978u;
inline constexpr uint32_t kBypassPoolPtr           = 0x0334d028u;
inline constexpr uint32_t kNullBypassPtr           = 0x0334be48u;
inline constexpr uint32_t kStarbasePoolPtr         = 0x0334d138u;
inline constexpr uint32_t kNullStarbasePtr         = 0x0334ad08u;
inline constexpr uint32_t kModDefsTablePtr         = 0x02a35d20u;
inline constexpr uint32_t kInParallelUpdateAiFlag  = 0x02a289b8u;
inline constexpr uint32_t kGlobalAiOpinionCache    = 0x0338ce00u;
inline constexpr uint32_t kAiGenCounter            = 0x0338d31cu;
inline constexpr uint32_t kFleetStarbaseCostGlobal = 0x03389c60u;
inline constexpr uint32_t kScriptProfilerFlag      = 0x0338e1e3u;

// Audited struct offsets
inline constexpr size_t   kGameStateDateTicksOff   = 0x00c0u;

inline constexpr size_t   kPoolSlotsOff            = 0x0018u;
inline constexpr size_t   kPoolCapOff              = 0x0020u;
inline constexpr size_t   kPoolMaxIdOff            = 0x0024u;

inline constexpr size_t   kWorkerPoolPtrOff        = 0x0000u;
inline constexpr size_t   kWorkerStateByteOff      = 0x0013u;
inline constexpr size_t   kWorkerSleepFlagOff      = 0x0015u;
inline constexpr size_t   kWorkerIndexOff          = 0x0048u;
inline constexpr size_t   kWorkerPrioOff           = 0x004cu;
inline constexpr size_t   kWorkerTimerCtrOff       = 0x0058u;
inline constexpr size_t   kWorkerPrivRingOff       = 0x0100u;
inline constexpr size_t   kRingWriteIdxOff         = 0x0000u;
inline constexpr size_t   kRingReadIdxOff          = 0x0040u;

inline constexpr size_t   kSqSleepSlotsPtrOff      = 0x0000u;
inline constexpr size_t   kSqSleepSlotStride       = 0x00a0u;
inline constexpr size_t   kSqPendingGroupsOff      = 0x0080u;
inline constexpr size_t   kSqActiveSearchersOff    = 0x00c0u;
inline constexpr size_t   kSqSharedContPtrOff      = 0x02d8u;
inline constexpr size_t   kSharedContRingOff       = 0x0080u;

inline constexpr size_t   kGalObjHandleOff         = 0x0008u;
inline constexpr size_t   kGalObjHyperDataOff      = 0x0650u;
inline constexpr size_t   kGalObjHyperCntOff       = 0x065cu;
inline constexpr size_t   kGalObjBpDataOff         = 0x0670u;
inline constexpr size_t   kGalObjBpCntOff          = 0x067cu;
inline constexpr size_t   kGalObjStarbaseHandleOff = 0x12f8u;
inline constexpr size_t   kHyperlaneStride         = 0x0020u;
inline constexpr size_t   kHyperlaneTargetOff      = 0x0008u;

inline constexpr size_t   kBypassHandleOff         = 0x0008u;
inline constexpr size_t   kBypassConnDataOff       = 0x0040u;
inline constexpr size_t   kBypassConnCntOff        = 0x004cu;
inline constexpr size_t   kBypassTypePtrOff        = 0x0050u;
inline constexpr size_t   kBypassSystemOff         = 0x0078u;
inline constexpr size_t   kBpTypeWindupOff         = 0x0640u;
inline constexpr size_t   kBpTypeWinddownOff       = 0x0644u;

inline constexpr size_t   kCountryBpCacheDataOff   = 0x01d0u;
inline constexpr size_t   kCountryBpCacheCntOff    = 0x01dcu;

inline constexpr size_t   kStarbaseHandleOff       = 0x0020u;
inline constexpr size_t   kStarbaseValidIfaceOff   = 0x0018u;

inline constexpr size_t   kFleetCoordStateOff      = 0x0690u;
inline constexpr size_t   kFleetSysHandleNormOff   = 0x05a8u;
inline constexpr size_t   kFleetSysHandleAltOff    = 0x05e0u;

inline constexpr size_t   kPlanetModContOff        = 0x0170u;
inline constexpr size_t   kPlanetPopScaleIntOff    = 0x1148u;
inline constexpr size_t   kPlanetPopScaleFixOff    = 0x1140u;
inline constexpr size_t   kJobModId2Off            = 0x0080u;
inline constexpr size_t   kJobModId0Off            = 0x0084u;
inline constexpr size_t   kJobModId1Off            = 0x0088u;
inline constexpr size_t   kJobActiveFlagOff        = 0x0960u;

inline constexpr size_t   kModIdsPtrOff            = 0x0010u;
inline constexpr size_t   kModCountOff             = 0x001cu;
inline constexpr size_t   kModValsPtrOff           = 0x0038u;
inline constexpr size_t   kModDefStride            = 0x00b0u;
inline constexpr size_t   kModDefFlagsOff          = 0x00a8u;

inline constexpr size_t   kTrigFlagByteOff         = 0x0008u;
inline constexpr size_t   kTrigExtraScopeOff       = 0x0030u;
inline constexpr size_t   kTrigChildrenDataOff     = 0x0080u;
inline constexpr size_t   kTrigChildrenCntOff      = 0x008cu;
inline constexpr size_t   kTrigScriptedInnerOff    = 0x00d0u;
inline constexpr size_t   kTrigScriptedExpectOff   = 0x00e0u;
inline constexpr size_t   kTrigScriptedModeOff     = 0x00e8u;
inline constexpr size_t   kScopeTypeMaskOff        = 0x0008u;

inline constexpr int64_t  kFixedPointOne           = 100000LL;  // 0x186a0
inline constexpr int64_t  kUnreachableCost         = -100000LL; // 0xfffffffffffe7960

} // namespace s4_ai_rva

// Exact 32-byte path node layout directly compatible with Stellaris 0x00f825b0
struct S4AiPathNode32 {
    void*           sys_ptr;    // +0x00 CGalacticObject*
    S4AiPathNode32* parent;     // +0x08 parent node in path tree
    int64_t         g_cost;     // +0x10 accumulated path cost
    int32_t         is_bypass;  // +0x18 0 = hyperlane/start, 1 = bypass
    uint32_t        hops;       // +0x1c O(1) hop count for exact tie-break (unread by 0x00f825b0)
};
static_assert(sizeof(S4AiPathNode32) == 32, "S4AiPathNode32 must be 32 bytes");

struct S4AiHeapEntry {
    int64_t cost;
    int32_t idx;
    int32_t pad;
};
static_assert(sizeof(S4AiHeapEntry) == 16, "S4AiHeapEntry must be 16 bytes");

struct S4AiVerifyEntry {
    const char*    name;
    uint32_t       rva;
    const uint8_t* expected_bytes;
    size_t         len;
    bool           is_code_patch;
};

struct S4AiStatsSnapshot {
    bool     enabled                   = false;
    bool     installed                 = false;
    bool     has_avx2                  = false;
    uint32_t verify_every              = 0;
    uint32_t hooks_ok                  = 0;
    uint32_t hooks_failed              = 0;
    uint32_t trig_vtables_indexed      = 0;
    uint32_t trig_vtables_and          = 0;
    uint32_t trig_vtables_or           = 0;
    uint32_t trig_vtables_scripted     = 0;
    uint32_t trig_vtables_leaf         = 0;

    // S4A1: WorkerPopOrWait Sentinel Spin-Backoff
    uint64_t sentinel_calls            = 0;
    uint64_t sentinel_fast_pops        = 0;
    uint64_t sentinel_spin_waits       = 0;
    uint64_t sentinel_spin_catches     = 0;
    uint64_t sentinel_sleeps           = 0;

    // S4A2: AI Safe Path + Bypass Cache
    uint64_t safepath_calls            = 0;
    uint64_t safepath_cache_hits       = 0;
    uint64_t safepath_resumed          = 0;
    uint64_t safepath_fresh            = 0;
    uint64_t safepath_fallbacks        = 0;
    uint64_t bypass_canuse_calls       = 0;
    uint64_t bypass_canuse_hits        = 0;

    // S4A3: Fleet Pathfinding (Std + Alt)
    uint64_t fleetpath_calls           = 0;
    uint64_t fleetpath_cache_hits      = 0;
    uint64_t fleetpath_resumed         = 0;
    uint64_t fleetpath_fresh           = 0;
    uint64_t fleetpath_fallbacks       = 0;

    // S4A4: AI Fleet Sort Precompute
    uint64_t fleetsort_calls           = 0;
    uint64_t fleetsort_items           = 0;
    uint64_t fleetsort_dist_evals      = 0;
    uint64_t fleetsort_dist_deduped    = 0;

    // S4A5: Planet Available Job Slots + SumCountry Zero-Skip
    uint64_t jobslots_calls            = 0;
    uint64_t jobslots_hash_hits        = 0;
    uint64_t jobslots_hash_builds      = 0;
    uint64_t jobslots_scan_fast        = 0;
    uint64_t jobslots_invalid          = 0;
    uint64_t avail_passes              = 0;

    // S4A6: CTrigger Devirtualizer
    uint64_t trig_eval_calls           = 0;
    uint64_t trig_and_calls            = 0;
    uint64_t trig_or_calls             = 0;
    uint64_t trig_nodes_fast           = 0;
    uint64_t trig_table_misses         = 0;
    uint64_t trig_scope_fallbacks      = 0;

    // Live Shadow Verifier (MTS_S4_AI_VERIFY)
    uint64_t verify_checks             = 0;
    uint64_t verify_mismatches         = 0;
};

// ============================================================================
// Pure, Unit-Testable Core Algorithms (shared directly with test_s4_ai.cpp)
// ============================================================================

bool s4_ai_cpu_supports_avx2() noexcept;

// S4A5: Exact Stellaris CFixedPoint multiply matching 0x00efcd17..0x00efce74 bit-for-bit.
int64_t s4_ai_fixed_mul_exact(int64_t a, int64_t b) noexcept;

// S4A5: Single-pass 3-ID AVX2/scalar modifier lookup (exact match to 3x 0x002d3f00).
void s4_ai_mod_lookup_3id(
    const int32_t* ids,
    const int64_t* vals_stride16_qwords,
    int32_t        count,
    int32_t        id0,
    int32_t        id1,
    int32_t        id2,
    int64_t        out_vals[3],
    const uint8_t* mod_defs_base,
    bool           use_avx2) noexcept;

// S4A5: Per-planet open-addressed modifier cache (power-of-2 size, open addressing).
struct S4AiPlanetModCache {
    static constexpr uint32_t kTableSize = 1024u;
    static constexpr uint32_t kTableMask = kTableSize - 1u;
    static constexpr int32_t  kEmptyKey  = INT32_MIN;

    uint64_t       pass_gen  = 0;
    const void*    planet    = nullptr;
    const int32_t* ids_ptr   = nullptr;
    int32_t        ids_count = 0;
    bool           overflow  = false;
    int32_t        keys[kTableSize];
    int64_t        vals[kTableSize];

    void build(uint64_t gen, const void* planet_ptr,
               const int32_t* ids, const int64_t* vals_stride16_qwords,
               int32_t count, const uint8_t* mod_defs_base) noexcept;
    int64_t lookup(int32_t mod_id) const noexcept;
};

// S4A2/S4A3: Exact vanilla binary min-heap operations (matching 0x00cb6990..0x00cb6a85
// and 0x00cb6d20..0x00cb6d75 down to equal-cost child tie choice!).
struct S4AiMinHeap {
    S4AiHeapEntry* data     = nullptr;
    int16_t*       pos_map  = nullptr; // indexed by node_idx
    int32_t        size     = 0;
    int32_t        cap      = 0;

    void    push(int32_t node_idx, int64_t cost) noexcept;
    void    decrease_key(int32_t node_idx, int64_t new_cost) noexcept;
    int32_t pop_min() noexcept;
};

// S4A2/S4A3: Pure synthetic resumable Dijkstra harness for bit-exact unit testing
// (verifies fresh vs resumable with zero-cost bypasses, impassable nodes, and hop tie-breaks).
struct S4AiTestGraph {
    struct Edge {
        int32_t to;
        int64_t cost;
        bool    is_bypass;
        bool    edge_allowed;
    };
    int32_t              num_nodes = 0;
    const Edge* const*   adj       = nullptr;
    const int32_t*       deg       = nullptr;
    const uint8_t*       impassable = nullptr; // 1 => vertex predicate returns 2
};

struct S4AiTestDijkstraResult {
    int64_t cost      = s4_ai_rva::kUnreachableCost;
    int32_t path_len  = 0;
    int32_t path[64]  = {};
    uint8_t bypass[64] = {};
};

bool s4_ai_run_resumable_dijkstra_selftest(uint32_t seed, uint32_t trials);

// S4A4: Exact distance-key precompute + stable sort matching 0x00d38a70 / 0x00d38970.
using S4AiDistKeyFn = int64_t (*)(void* item, void* user_ctx);
void s4_ai_stable_sort_by_key(
    void**        first,
    void**        last,
    S4AiDistKeyFn key_fn,
    void*         user_ctx);

// S4A6: Pure machine-code decoder for CTrigger::GetAllowedScopeMask (vt[+0x70]) constant stubs.
bool s4_ai_decode_scope_mask_stub(const uint8_t* code, size_t max_len, uint64_t* out_mask) noexcept;

// S4A6: Direct self-test of iterative trigger AST evaluator including CScopeTrigger
// non-virtual base-class calls (0x01af7430 -> 0x003dbbc0), AND/OR short-circuit, Scripted bool.
bool s4_ai_run_trigger_dispatch_selftest();

// S4A5c: Expose exact 29-byte expected & patched sequences for PE64 verification tests.
void s4_ai_get_sum_country_patch(
    const uint8_t** out_expected,
    const uint8_t** out_patch,
    size_t*         out_len) noexcept;

// Verify-table & stats accessors
size_t            get_s4_ai_verify_table(const S4AiVerifyEntry** out_entries);
S4AiStatsSnapshot get_opt_s4_ai_stats();

// Standard Stage 4 MtModule Entry Points (pre-wired in mt_module.h / dllmain.cpp)
OptModuleResult init_opt_s4_ai(const MtContext& ctx);
void            shutdown_opt_s4_ai(bool process_terminating);
void            append_opt_s4_ai_json(char* buf, size_t buf_cap, size_t* pos);

} // namespace mts
