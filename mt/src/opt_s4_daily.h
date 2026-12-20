#pragma once

#include "mt_module.h"

#include <cstddef>
#include <cstdint>

namespace mts {

// ============================================================================
// Stage 4 Module: Deep DailyUpdate Optimization & Parallelization (MTS_OPT_S4_DAILY)
// ============================================================================
// Audited against stellaris.exe Corona Borealis v4.6.2 (9281), ImageBase 0x140000000.
// Driven by Post-Stage-3B 200 Hz X-Ray profile on mega_5000star_2700.sav where
// DailyUpdate (0x002f9ac0) remained the #1 bottleneck at 75.45 s/yr (56.5% of sim).
//
// Six surgical, 100.000% bit-exact optimizations (10 detours + 2 mid-fn patches = 12 sites,
// ZERO collisions with all 78 Stage 3A+3B sites and sibling Stage 4 modules):
//
//   S4D1 [~11-14 s/yr] Parallel CAnyRelationTrigger::Evaluate (0x01a092f0)
//        - Fans out pure read-only `any_relation` scans (~180 relations/country) across
//          a persistent CCD0-pinned CreateThread pool (PE TLS initialized) with atomic
//          early-exit, per-worker CEventScope (0x0042d000/0x002d0040), and per-worker
//          NativeOpinionCache bound to exe PE TLS+0x10628.
//
//   S4D2 [~6-8 s/yr] CModifierNodeManager::CollectDirtyNodesForType (0x003445b0)
//        - Fixes vanilla's empty-table scan bug: both per-thread dirty Robin-Hood sets
//          and the merged main dirty set linearly scanned all `mask+max_psl` empty 8B
//          buckets even when `count == 0`. Adds O(1) count==0 skip + AVX2 4-bucket scan
//          with `seen == count` early-exit and single-pass clear.
//
//   S4D3 [~5-7 s/yr] Sensor & Visibility Pipeline Overhaul
//        - S4D3a/b: 0x00349d80 + 0x00642ad0 (CGameRuleManager::SystemBlocksSensors):
//          0x00642ad0 takes ZERO country parameter — caches per-system boolean once
//          across all 188 countries per DailyUpdate sensor pass (~188x fewer calls).
//        - S4D3c: 0x007e71c0 (CCountry::CanSeeFleet): skips 0x00f9b1c0 + 0x00c01e70
//          (GetCloakDetection) whenever fleet is non-cloaked (`bit 13 == 0`, 99%+ of fleets)
//          and inlines non-hyperjump system-visibility fast check.
//        - S4D3d/e: 0x007be690 + 0x007beefa (mid-fn patch inside 0x007bee60):
//          replaces O(N^2) linear scan over [country->0x2cc8+0x50] explored systems
//          with a per-thread O(1) generation-stamped lookup table (~500x faster).
//
//   S4D4 [~4-6 s/yr] CFleet::DailyUpdateSerial & CPlanetTimedEvent Fast Paths
//        - S4D4a: 0x00d7f180 (8B mid-fn patch inside 0x00d7f150): checks the 2-ns
//          origin-validity predicate BEFORE the 53,680-ship 0x00d97fd0 scan, eliminating
//          99.9999% of redundant ship-array walks.
//        - S4D4b: 0x00ba0da0 (CPlanetTimedEvent::CheckTriggerList): inlines the
//          `script_profiler==0 && (trig==null || trig->count_0x8c==0)` fast-reject of
//          0x009fe410 with software prefetching (eliminating 0xE0 frame + TLS overhead).
//
//   S4D5 [~4-5 s/yr] Sector Multi-Destination Bounded BFS Cache
//        - 0x00a583b0 (CSectorManager::UpdateCountrySectors) +
//          0x00a58c10 (CSectorManager::FindBestSectorForSystem):
//          caches bounded multi-destination BFS reachability per sector capital for the
//          duration of 0x00a583b0 (invalidated immediately if any system is assigned),
//          rejecting unreachable frontier systems in O(1) (~100x fewer BFS runs).
//
//   S4D6 [~3-5 s/yr] CShip::CalcRegenStats Single-Pass Multi-ID AVX2 (0x00dd3e80)
//        - Replaces 6 separate modifier scans (4x 0x00e49a80 + 2x 0x002d4bc0) and
//          duplicate fleet-pool lookups with a single-pass AVX2 multi-ID scan over
//          [ship+0x40] + exact fixed-point math matching 0x00dd3e80 bit-for-bit.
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
inline constexpr uint32_t kAnyRelationTrigger         = 0x01a092f0u; // S4D1 detour
inline constexpr uint32_t kModNodeCollectDirty        = 0x003445b0u; // S4D2 detour
inline constexpr uint32_t kSensorPassWrapper          = 0x00349d80u; // S4D3a detour
inline constexpr uint32_t kSysBlocksSensors           = 0x00642ad0u; // S4D3b detour
inline constexpr uint32_t kCountryCanSeeFleet         = 0x007e71c0u; // S4D3c detour
inline constexpr uint32_t kSensorVisOuter             = 0x007be690u; // S4D3d detour
inline constexpr uint32_t kSensorVisExploredPatch     = 0x007beefau; // S4D3e patch inside 0x007bee60
inline constexpr uint32_t kSensorVisExploredResume    = 0x007bef3fu; // S4D3e resume target
inline constexpr uint32_t kFleetOriginReorderPatch    = 0x00d7f180u; // S4D4a patch inside 0x00d7f150
inline constexpr uint32_t kTimedModLoop               = 0x00ba0da0u; // S4D4b detour
inline constexpr uint32_t kSectorUpdateCountry        = 0x00a583b0u; // S4D5a detour
inline constexpr uint32_t kSectorFindBest             = 0x00a58c10u; // S4D5b detour
inline constexpr uint32_t kShipCalcRegenStats         = 0x00dd3e80u; // S4D6 detour

// Audited internal Stellaris helpers (called directly, NEVER hooked)
inline constexpr uint32_t kScopeGetCountry            = 0x004275b0u;
inline constexpr uint32_t kFillRelationsHandles       = 0x0199ffd0u;
inline constexpr uint32_t kScopeCopyTargets           = 0x0042d000u;
inline constexpr uint32_t kScopeValidateCountry       = 0x00428f70u;
inline constexpr uint32_t kScopeVecDestroy            = 0x002d0040u;
inline constexpr uint32_t kScopeGetEmptyData          = 0x002cf970u;
inline constexpr uint32_t kScopeMapClear              = 0x002cf8b0u;
inline constexpr uint32_t kCrtFree                    = 0x021ecddcu;
inline constexpr uint32_t kModDirtySetInsert          = 0x002d34b0u;
inline constexpr uint32_t kCountryRelFlags            = 0x007a7250u;
inline constexpr uint32_t kCountryCanSeeFleetSys      = 0x007e7390u;
inline constexpr uint32_t kCountryGetSysVis           = 0x007e6ef0u;
inline constexpr uint32_t kFleetGetSystemHandle       = 0x00f9b1c0u;
inline constexpr uint32_t kCountryGetCloakDetect      = 0x00c01e70u;
inline constexpr uint32_t kFleetIsCloakedWithDetect   = 0x00d9f980u;
inline constexpr uint32_t kFleetHasSpecialShip        = 0x00d97fd0u;
inline constexpr uint32_t kOriginIsValid              = 0x003e1dd0u;
inline constexpr uint32_t kTimedModEvalTrigger        = 0x009fe410u;
inline constexpr uint32_t kTimedModPushPending        = 0x0043c0f0u;
inline constexpr uint32_t kTimedModSwapErase          = 0x00ba1080u;
inline constexpr uint32_t kPlanetGetCoordObj          = 0x00deb860u;
inline constexpr uint32_t kMapShipSizeModId           = 0x00e4be70u;
inline constexpr uint32_t kShipRegenCombineHelper     = 0x00dd4430u;

// Audited globals
inline constexpr uint32_t kGalObjPoolPtr              = 0x0335a398u;
inline constexpr uint32_t kNullGalObjPtr              = 0x03359b80u;
inline constexpr uint32_t kCountryPoolPtr             = 0x0335a1e8u;
inline constexpr uint32_t kNullCountryPtr             = 0x03358118u;
inline constexpr uint32_t kFleetPoolPtr               = 0x03357ba0u;
inline constexpr uint32_t kNullFleetPtr               = 0x03358130u;
inline constexpr uint32_t kPlanetPoolPtr              = 0x0335a388u;
inline constexpr uint32_t kNullPlanetPtr              = 0x03359b88u;
inline constexpr uint32_t kModDefsTablePtr            = 0x02a42d50u;
inline constexpr uint32_t kGlobalAiOpinionCache       = 0x0339a030u;
inline constexpr uint32_t kScriptProfilerFlag         = 0x0339b42bu;
inline constexpr uint32_t kShipRegenClampMinGlobal    = 0x03398bf0u;
inline constexpr uint32_t kPeTlsIndex                 = 0x0334f560u;
inline constexpr uint32_t kScopeVtable                = 0x0255ddb8u;
inline constexpr uint32_t kScopeVecVtable             = 0x025294c8u;
inline constexpr uint32_t kScopeMapVtable             = 0x025294a8u;
inline constexpr uint32_t kScopeEmptyStrData          = 0x03357b68u;
inline constexpr uint32_t kModNodeVecGrowthFloat      = 0x027a3270u;

// Verified struct field offsets
inline constexpr size_t   kGalObjSectorOff            = 0x644u;
inline constexpr size_t   kGalObjHyperlanesDataOff    = 0x650u;
inline constexpr size_t   kGalObjHyperlanesCountOff   = 0x65cu;
inline constexpr size_t   kGalObjOwnerHandleOff       = 0x1598u;
inline constexpr size_t   kHyperlaneStride            = 0x20u;
inline constexpr size_t   kHyperlaneTargetOff         = 0x08u;

inline constexpr size_t   kCountryCloakDetectOff      = 0x1768u;
inline constexpr size_t   kCountryRevealSetOff        = 0x1f50u;
inline constexpr size_t   kCountryIntelMgrPtrOff      = 0x2cc8u;
inline constexpr size_t   kCountryTypePtrOff          = 0x2f28u;
inline constexpr size_t   kCountryRelCountOff         = 0x3064u;
inline constexpr size_t   kCountryModIdsPtrOff        = 0x3680u;
inline constexpr size_t   kCountryModCountOff         = 0x368cu;
inline constexpr size_t   kCountryModValsPtrOff       = 0x36a8u;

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

// S4D2: Exact FNV-1a 32-bit hash matching 0x0034464c..0x00344694 & 0x007e729d..0x007e72d8.
inline uint32_t s4_fnv1a_u32(uint32_t key) noexcept {
    uint32_t h = 0x811c9dc5u;
    h = (h ^ (key & 0xFFu)) * 0x01000193u;
    h = (h ^ ((key >> 8) & 0xFFu)) * 0x01000193u;
    h = (h ^ ((key >> 16) & 0xFFu)) * 0x01000193u;
    h = (h ^ ((key >> 24) & 0xFFu)) * 0x01000193u;
    return h;
}

// S4D3c: Exact Robin-Hood u32 set membership matching 0x007e7290..0x007e731d.
bool s4_robinhood_contains_u32(
    const uint8_t* buckets,
    uint32_t       mask,
    uint8_t        max_psl,
    uint32_t       key) noexcept;

// S4D6: Exact Stellaris CFixedPoint multiply matching 0x00dd3f5b..0x00dd3ff9 bit-for-bit.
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

// Phase 2D-1b unit-test entry points for typed PdxRefDatabaseView resolvers & max_id() consumers
void* s4_daily_test_resolve_galobj(const uint8_t* pool, void* null_obj, uint32_t handle) noexcept;
void* s4_daily_test_resolve_country(const uint8_t* pool, void* null_obj, uint32_t handle) noexcept;
void* s4_daily_test_resolve_fleet(const uint8_t* pool, void* null_obj, uint32_t handle) noexcept;
void* s4_daily_test_resolve_colony(const uint8_t* pool, void* null_obj, uint32_t handle) noexcept;
uint32_t s4_daily_test_probe_sensor_pass_cap(uintptr_t mock_exe_base, void (__fastcall* dummy_orig)(void*, uint32_t, uint32_t, uint32_t));

struct S4CanSeeFleetTestEnv {
    uintptr_t mock_exe_base = 0;
    uint8_t   (__fastcall* orig_cansee_fleet)(void*, void*, uint8_t) = nullptr;
    uint32_t* (__fastcall* fn_rel_flags)(void*, uint32_t*, void*)    = nullptr;
    uint8_t   (__fastcall* fn_cansee_sys)(void*, void*, uint8_t)     = nullptr;
    uint8_t   (__fastcall* fn_get_sys_vis)(void*, void*)             = nullptr;
};
uint8_t s4_daily_test_invoke_can_see_fleet(
    const S4CanSeeFleetTestEnv& env,
    void*                       country,
    void*                       fleet,
    uint8_t                     flag) noexcept;

struct S4SysBlocksTestEnv {
    uintptr_t mock_exe_base = 0;
    uint8_t   (__fastcall* orig_sys_blocks)(void*, void*) = nullptr;
    void      (__fastcall* pass_body)(void*, uint32_t, uint32_t, uint32_t) = nullptr;
};
void    s4_daily_test_run_sensor_pass(const S4SysBlocksTestEnv& env);
uint8_t s4_daily_test_invoke_sys_blocks_sensors(
    void*                                        rule_mgr,
    void*                                        sys,
    uint8_t (__fastcall* fallback_orig)(void*, void*) = nullptr) noexcept;

struct S4SectorFindTestEnv {
    uintptr_t mock_exe_base = 0;
    bool      cache_active  = true;
    bool      reset_cache   = false;
    uint8_t   (__fastcall* orig_sector_find)(void*, void*) = nullptr;
    void*     (__fastcall* fn_planet_coord)(void*)         = nullptr;
};
uint8_t s4_daily_test_invoke_sector_find_best(
    const S4SectorFindTestEnv& env,
    void*                      sector_list_ptr,
    void*                      dst_sys) noexcept;

// Verify-table & stats accessors
size_t               get_s4_daily_verify_table(const S4DailyVerifyEntry** out_entries);
S4DailyStatsSnapshot get_opt_s4_daily_stats();

// Standard Stage 4 MtModule Entry Points (pre-wired in mt_module.h / dllmain.cpp)
OptModuleResult init_opt_s4_daily(const MtContext& ctx);
void            shutdown_opt_s4_daily(bool process_terminating);
void            append_opt_s4_daily_json(char* buf, size_t buf_cap, size_t* pos);

} // namespace mts
