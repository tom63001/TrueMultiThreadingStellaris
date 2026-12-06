#pragma once

#include "mt_module.h"

#include <cstddef>
#include <cstdint>

namespace mts {

// ============================================================================
// Stage 4 Module: Deep DailyUpdate Optimization & Parallelization (MTS_OPT_S4_DAILY)
// ============================================================================
// Audited against stellaris.exe Corona Borealis v4.6.1 (25d2), ImageBase 0x140000000.
// Driven by Post-Stage-3B 200 Hz X-Ray profile on mega_5000star_2700.sav where
// DailyUpdate (0x002f8e00) remained the #1 bottleneck at 75.45 s/yr (56.5% of sim).
//
// Six surgical, 100.000% bit-exact optimizations (10 detours + 2 mid-fn patches = 12 sites,
// ZERO collisions with all 78 Stage 3A+3B sites and sibling Stage 4 modules):
//
//   S4D1 [~11-14 s/yr] Parallel CAnyRelationTrigger::Evaluate (0x01a00ec0)
//        - Fans out pure read-only `any_relation` scans (~180 relations/country) across
//          a persistent CCD0-pinned CreateThread pool (PE TLS initialized) with atomic
//          early-exit, per-worker CEventScope (0x0042c180/0x002cf380), and per-worker
//          NativeOpinionCache bound to exe PE TLS+0x10628.
//
//   S4D2 [~6-8 s/yr] CModifierNodeManager::CollectDirtyNodesForType (0x00343600)
//        - Fixes vanilla's empty-table scan bug: both per-thread dirty Robin-Hood sets
//          and the merged main dirty set linearly scanned all `mask+max_psl` empty 8B
//          buckets even when `count == 0`. Adds O(1) count==0 skip + AVX2 4-bucket scan
//          with `seen == count` early-exit and single-pass clear.
//
//   S4D3 [~5-7 s/yr] Sensor & Visibility Pipeline Overhaul
//        - S4D3a/b: 0x00348dd0 + 0x00641650 (CGameRuleManager::SystemBlocksSensors):
//          0x00641650 takes ZERO country parameter — caches per-system boolean once
//          across all 188 countries per DailyUpdate sensor pass (~188x fewer calls).
//        - S4D3c: 0x007e45b0 (CCountry::CanSeeFleet): skips 0x00f94030 + 0x00bfb320
//          (GetCloakDetection) whenever fleet is non-cloaked (`bit 13 == 0`, 99%+ of fleets)
//          and inlines non-hyperjump system-visibility fast check.
//        - S4D3d/e: 0x007bba80 + 0x007bc2ea (mid-fn patch inside 0x007bc250):
//          replaces O(N^2) linear scan over [country->0x2c88+0x50] explored systems
//          with a per-thread O(1) generation-stamped lookup table (~500x faster).
//
//   S4D4 [~4-6 s/yr] CFleet::DailyUpdateSerial & CPlanetTimedEvent Fast Paths
//        - S4D4a: 0x00d77b70 (8B mid-fn patch inside 0x00d77b40): checks the 2-ns
//          origin-validity predicate BEFORE the 53,680-ship 0x00d909b0 scan, eliminating
//          99.9999% of redundant ship-array walks.
//        - S4D4b: 0x00b9b0a0 (CPlanetTimedEvent::CheckTriggerList): inlines the
//          `script_profiler==0 && (trig==null || trig->count_0x8c==0)` fast-reject of
//          0x009f9a60 with software prefetching (eliminating 0xE0 frame + TLS overhead).
//
//   S4D5 [~4-5 s/yr] Sector Multi-Destination Bounded BFS Cache
//        - 0x00a535c0 (CSectorManager::UpdateCountrySectors) +
//          0x00a53e20 (CSectorManager::FindBestSectorForSystem):
//          caches bounded multi-destination BFS reachability per sector capital for the
//          duration of 0x00a535c0 (invalidated immediately if any system is assigned),
//          rejecting unreachable frontier systems in O(1) (~100x fewer BFS runs).
//
//   S4D6 [~3-5 s/yr] CShip::CalcRegenStats Single-Pass Multi-ID AVX2 (0x00dcc860)
//        - Replaces 6 separate modifier scans (4x 0x00e427f0 + 2x 0x002d3f00) and
//          duplicate fleet-pool lookups with a single-pass AVX2 multi-ID scan over
//          [ship+0x40] + exact fixed-point math matching 0x00dcc860 bit-for-bit.
//
// Env toggles:
//   MTS_OPT_S4_DAILY=1            (master switch, default 0 -> zero overhead when off)
//   MTS_OPT_S4_DAILY_ANYREL=1     (S4D1, default 1 when master on)
//   MTS_OPT_S4_DAILY_MODNODE=1    (S4D2, default 1 when master on)
//   MTS_OPT_S4_DAILY_SENSOR=1     (S4D3, default 1 when master on)
//   MTS_OPT_S4_DAILY_FLEET=1      (S4D4, default 1 when master on)
//   MTS_OPT_S4_DAILY_SECTOR=1     (S4D5, default 1 when master on)
//   MTS_OPT_S4_DAILY_SHIPREGEN=1  (S4D6, default 1 when master on)
//   MTS_OPT_S4_DAILY_THREADS=N    (0 = auto: min(CCD0/phys, 8))
//   MTS_S4_DAILY_VERIFY=1         (live shadow-verify against vanilla; default 0)
// ============================================================================

namespace s4_daily_rva {

// 10 Hook targets + 2 mid-function patch targets (12 sites total, 0 collisions)
inline constexpr uint32_t kAnyRelationTrigger         = 0x01a00ec0u; // S4D1 detour
inline constexpr uint32_t kModNodeCollectDirty        = 0x00343600u; // S4D2 detour
inline constexpr uint32_t kSensorPassWrapper          = 0x00348dd0u; // S4D3a detour
inline constexpr uint32_t kSysBlocksSensors           = 0x00641650u; // S4D3b detour
inline constexpr uint32_t kCountryCanSeeFleet         = 0x007e45b0u; // S4D3c detour
inline constexpr uint32_t kSensorVisOuter             = 0x007bba80u; // S4D3d detour
inline constexpr uint32_t kSensorVisExploredPatch     = 0x007bc2eau; // S4D3e patch inside 0x007bc250
inline constexpr uint32_t kSensorVisExploredResume    = 0x007bc32fu; // S4D3e resume target
inline constexpr uint32_t kFleetOriginReorderPatch    = 0x00d77b70u; // S4D4a patch inside 0x00d77b40
inline constexpr uint32_t kTimedModLoop               = 0x00b9b0a0u; // S4D4b detour
inline constexpr uint32_t kSectorUpdateCountry        = 0x00a535c0u; // S4D5a detour
inline constexpr uint32_t kSectorFindBest             = 0x00a53e20u; // S4D5b detour
inline constexpr uint32_t kShipCalcRegenStats         = 0x00dcc860u; // S4D6 detour

// Audited internal Stellaris helpers (called directly, NEVER hooked)
inline constexpr uint32_t kScopeGetCountry            = 0x00426730u;
inline constexpr uint32_t kFillRelationsHandles       = 0x01997ba0u;
inline constexpr uint32_t kScopeCopyTargets           = 0x0042c180u;
inline constexpr uint32_t kScopeValidateCountry       = 0x004280f0u;
inline constexpr uint32_t kScopeVecDestroy            = 0x002cf380u;
inline constexpr uint32_t kScopeGetEmptyData          = 0x002cecb0u;
inline constexpr uint32_t kScopeMapClear              = 0x002cebf0u;
inline constexpr uint32_t kCrtFree                    = 0x021e2a9cu;
inline constexpr uint32_t kModDirtySetInsert          = 0x002d27f0u;
inline constexpr uint32_t kCountryRelFlags            = 0x007a46c0u;
inline constexpr uint32_t kCountryCanSeeFleetSys      = 0x007e4780u;
inline constexpr uint32_t kCountryGetSysVis           = 0x007e42e0u;
inline constexpr uint32_t kFleetGetSystemHandle       = 0x00f94030u;
inline constexpr uint32_t kCountryGetCloakDetect      = 0x00bfb320u;
inline constexpr uint32_t kFleetIsCloakedWithDetect   = 0x00d98360u;
inline constexpr uint32_t kFleetHasSpecialShip        = 0x00d909b0u;
inline constexpr uint32_t kOriginIsValid              = 0x003e10f0u;
inline constexpr uint32_t kTimedModEvalTrigger        = 0x009f9a60u;
inline constexpr uint32_t kTimedModPushPending        = 0x0043b270u;
inline constexpr uint32_t kTimedModSwapErase          = 0x00b9b380u;
inline constexpr uint32_t kPlanetGetCoordObj          = 0x00de4470u;
inline constexpr uint32_t kMapShipSizeModId           = 0x00e44be0u;
inline constexpr uint32_t kShipRegenCombineHelper     = 0x00dcce10u;

// Audited globals
inline constexpr uint32_t kGalObjPoolPtr              = 0x0334d190u;
inline constexpr uint32_t kNullGalObjPtr              = 0x0334c978u;
inline constexpr uint32_t kCountryPoolPtr             = 0x0334cfc8u;
inline constexpr uint32_t kNullCountryPtr             = 0x0334af20u;
inline constexpr uint32_t kFleetPoolPtr               = 0x0334a9a0u;
inline constexpr uint32_t kNullFleetPtr               = 0x0334af28u;
inline constexpr uint32_t kPlanetPoolPtr              = 0x0334d180u;
inline constexpr uint32_t kNullPlanetPtr              = 0x0334c980u;
inline constexpr uint32_t kModDefsTablePtr            = 0x02a35d20u;
inline constexpr uint32_t kGlobalAiOpinionCache       = 0x0338ce00u;
inline constexpr uint32_t kScriptProfilerFlag         = 0x0338e1e3u;
inline constexpr uint32_t kShipRegenClampMinGlobal    = 0x0338b9b8u;
inline constexpr uint32_t kPeTlsIndex                 = 0x03342420u;
inline constexpr uint32_t kScopeVtable                = 0x02552978u;
inline constexpr uint32_t kScopeVecVtable             = 0x0251e188u;
inline constexpr uint32_t kScopeMapVtable             = 0x0251e168u;
inline constexpr uint32_t kScopeEmptyStrData          = 0x0334a968u;
inline constexpr uint32_t kModNodeVecGrowthFloat      = 0x027973f8u;

// Verified struct field offsets
inline constexpr size_t   kPoolSlotsOff               = 0x18u;
inline constexpr size_t   kPoolCapOff                 = 0x20u;
inline constexpr size_t   kPoolMaxIdOff               = 0x24u;

inline constexpr size_t   kGalObjHandleOff            = 0x08u;
inline constexpr size_t   kGalObjSectorOff            = 0x644u;
inline constexpr size_t   kGalObjHyperlanesDataOff    = 0x650u;
inline constexpr size_t   kGalObjHyperlanesCountOff   = 0x65cu;
inline constexpr size_t   kGalObjOwnerHandleOff       = 0x1598u;
inline constexpr size_t   kHyperlaneStride            = 0x20u;
inline constexpr size_t   kHyperlaneTargetOff         = 0x08u;

inline constexpr size_t   kCountryHandleOff           = 0x20u;
inline constexpr size_t   kCountryCloakDetectOff      = 0x1768u;
inline constexpr size_t   kCountryRevealSetOff        = 0x1f50u;
inline constexpr size_t   kCountryIntelMgrPtrOff      = 0x2c88u;
inline constexpr size_t   kCountryTypePtrOff          = 0x2ee8u;
inline constexpr size_t   kCountryRelCountOff         = 0x3024u;
inline constexpr size_t   kCountryModIdsPtrOff        = 0x3640u;
inline constexpr size_t   kCountryModCountOff         = 0x364cu;
inline constexpr size_t   kCountryModValsPtrOff       = 0x3668u;

inline constexpr size_t   kFleetHandleOff             = 0x30u;
inline constexpr size_t   kFleetShipCountOff          = 0x32cu;
inline constexpr size_t   kFleetOwnerHandleOff        = 0x448u;
inline constexpr size_t   kFleetSysHandleOff          = 0x5a8u;
inline constexpr size_t   kFleetStateOriginCntOff     = 0x61cu;
inline constexpr size_t   kFleetStateEnumOff          = 0x690u;
inline constexpr size_t   kFleetCombatFlagOff         = 0x7b4u;
inline constexpr size_t   kFleetCombatObjPtrOff       = 0x810u;
inline constexpr size_t   kFleetFlagsOff              = 0x1268u;
inline constexpr size_t   kFleetDisabledCountOff      = 0x1340u;

inline constexpr size_t   kShipDesignSizeIdxOff       = 0xa44u;
inline constexpr size_t   kShipFleetHandleOff         = 0xa58u;

inline constexpr size_t   kModIdsPtrOff               = 0x10u;
inline constexpr size_t   kModCountOff                = 0x1cu;
inline constexpr size_t   kModValsPtrOff              = 0x38u;
inline constexpr size_t   kModDefStride               = 0xb0u;
inline constexpr size_t   kModDefFlagsOff             = 0xa8u;

inline constexpr size_t   kPeTlsOpinionInitOff        = 0x10620u;
inline constexpr size_t   kPeTlsOpinionUseGlobOff     = 0x10624u;
inline constexpr size_t   kPeTlsOpinionCachePtrOff    = 0x10628u;

inline constexpr int64_t  kFixedPointOne              = 100000LL;
inline constexpr uint16_t kUnreachableHops            = 0xFFFFu;

} // namespace s4_daily_rva

struct S4DailyVerifyEntry {
    const char*    name;
    uint32_t       rva;
    const uint8_t* expected_bytes;
    size_t         len;
    bool           is_code_patch;
};

struct S4DailyStatsSnapshot {
    bool     enabled                   = false;
    bool     installed                 = false;
    uint32_t hooks_ok                  = 0;
    uint32_t hooks_failed              = 0;
    uint32_t worker_threads            = 0;
    bool     has_avx2                  = false;
    bool     verify_enabled            = false;

    // S4D1: Parallel any_relation
    uint64_t anyrel_calls              = 0;
    uint64_t anyrel_parallel           = 0;
    uint64_t anyrel_inline             = 0;
    uint64_t anyrel_rels_eval          = 0;
    uint64_t anyrel_early_hits         = 0;

    // S4D2: CModifierNodeManager::CollectDirtyNodesForType
    uint64_t modnode_calls             = 0;
    uint64_t modnode_empty_tls_skips   = 0;
    uint64_t modnode_empty_main_skips  = 0;
    uint64_t modnode_nodes_collected   = 0;

    // S4D3: Sensor & Visibility Pipeline
    uint64_t sensor_pass_batches       = 0;
    uint64_t sys_blocks_cache_hits     = 0;
    uint64_t sys_blocks_cache_misses   = 0;
    uint64_t cansee_calls              = 0;
    uint64_t cansee_noncloak_fast      = 0;
    uint64_t cansee_cloak_slow         = 0;
    uint64_t explored_o1_hits          = 0;
    uint64_t explored_fallback         = 0;

    // S4D4: Fleet Serial + TimedMod
    uint64_t fleet_origin_fast_skips   = 0;
    uint64_t fleet_origin_slow_checks  = 0;
    uint64_t timed_mod_loops           = 0;
    uint64_t timed_mod_fast_skips      = 0;
    uint64_t timed_mod_eval_calls      = 0;

    // S4D5: Sector Multi-Dest BFS Cache
    uint64_t sector_country_passes     = 0;
    uint64_t sector_find_calls         = 0;
    uint64_t sector_cache_rejects      = 0;
    uint64_t sector_cache_fallbacks    = 0;
    uint64_t sector_cache_builds       = 0;
    uint64_t sector_cache_invalidates  = 0;

    // S4D6: Ship CalcRegenStats Single-Pass AVX2
    uint64_t ship_regen_calls          = 0;
    uint64_t ship_regen_fast           = 0;
    uint64_t ship_regen_fallback       = 0;

    // Shadow verification (MTS_S4_DAILY_VERIFY=1)
    uint64_t verify_checks             = 0;
    uint64_t verify_mismatches         = 0;
};

// ============================================================================
// Pure Core Algorithms (shared directly with mt/test/test_s4_daily.cpp)
// ============================================================================

bool s4_daily_cpu_supports_avx2();

// S4D2: Pure Robin-Hood 8-byte bucket scan & clear (extracts all keys with psl!=0,
// zeroes psl bytes, sets count=0). Returns exact number of extracted keys.
// Layout matches Stellaris RobinHoodSetU32: bucket[i] = {uint8_t psl, pad[3], uint32_t key}.
size_t s4_robinhood_drain_u32(
    uint8_t*  buckets,
    int32_t*  count_ptr,
    uint32_t  mask,
    uint8_t   max_psl,
    uint32_t* out_keys,
    size_t    out_cap,
    bool      use_avx2);

// S4D2: Exact FNV-1a 32-bit hash matching 0x0034369c..0x003436e4 & 0x007e468d..0x007e46c8.
inline uint32_t s4_fnv1a_u32(uint32_t key) noexcept {
    uint32_t h = 0x811c9dc5u;
    h = (h ^ (key & 0xFFu)) * 0x01000193u;
    h = (h ^ ((key >> 8) & 0xFFu)) * 0x01000193u;
    h = (h ^ ((key >> 16) & 0xFFu)) * 0x01000193u;
    h = (h ^ ((key >> 24) & 0xFFu)) * 0x01000193u;
    return h;
}

// S4D3c: Exact Robin-Hood u32 set membership matching 0x007e4680..0x007e470d.
bool s4_robinhood_contains_u32(
    const uint8_t* buckets,
    uint32_t       mask,
    uint8_t        max_psl,
    uint32_t       key) noexcept;

// S4D6: Exact Stellaris CFixedPoint multiply matching 0x00dcc93b..0x00dcc9d9 bit-for-bit.
int64_t s4_fixed_mul_exact(int64_t a, int64_t b) noexcept;

// S4D6: Single-pass AVX2 / scalar multi-ID modifier lookup (up to 10 target IDs in 1 scan).
// out_vals[k] receives the clamped modifier value for target_ids[k] (or 0 if absent / target_ids[k] < 0).
void s4_mod_lookup_multi_avx2(
    const int32_t* ids,
    const int64_t* vals_stride16_qwords,
    int32_t        count,
    const int32_t* target_ids,
    int64_t*       out_vals,
    size_t         num_targets,
    const uint8_t* mod_defs_base,
    bool           use_avx2) noexcept;

// S4D5: Pure bounded multi-destination sector BFS (computes all systems reachable from
// `capital` within `max_jumps` hops where every intermediate & target system satisfies
// `owner == country_id && (sector == sector_id || sector == 0xFFFFFFFF)`).
// Marks `reach_gen[sys_idx] = gen` for every reachable system (including capital).
struct S4SectorEnv {
    const uint8_t* gal_pool;
    const void*    null_gal;
};

size_t s4_sector_build_reach_set(
    const S4SectorEnv& env,
    const void*        capital,
    uint32_t           country_id,
    uint32_t           sector_id,
    uint16_t           max_jumps,
    uint32_t*          reach_gen,
    int32_t            num_sys,
    uint32_t           gen);

// Pure S4D1 worker-pool stress & early-exit self-test.
bool run_s4_daily_pool_selftest(uint32_t num_threads, uint32_t num_batches, uint32_t items_per_batch);

// Verify-table & stats accessors
size_t               get_s4_daily_verify_table(const S4DailyVerifyEntry** out_entries);
S4DailyStatsSnapshot get_opt_s4_daily_stats();

// Standard Stage 4 MtModule Entry Points (pre-wired in mt_module.h / dllmain.cpp)
OptModuleResult init_opt_s4_daily(const MtContext& ctx);
void            shutdown_opt_s4_daily(bool process_terminating);
void            append_opt_s4_daily_json(char* buf, size_t buf_cap, size_t* pos);

} // namespace mts
