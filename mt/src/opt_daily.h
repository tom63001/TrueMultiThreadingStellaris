#pragma once

#include "mt_module.h"
#include "mts_sdk/pdx_ref.h"

#include <cstddef>
#include <cstdint>

namespace mts {

// ============================================================================
// Stage 3B Module: DailyUpdate Optimization & Parallelization (MTS_OPT_DAILY)
// ============================================================================
// Audited against stellaris.exe Corona Borealis v4.6.2 (9281), ImageBase 0x140000000.
// Driven by live 200 Hz X-Ray stack-walk profile on mega_5000star_2700.sav:
//   DailyUpdate (0x002f9ac0) = 10.99 s / 30d (67.6% 100% serial 0W on main thread)
//
// Five surgical, 100% bit-exact optimizations (10 clean RVAs, 0 collisions with
// existing 52 probe/Stage-3A sites, all pdata=True with clean 5B stolen prologues):
//
//   D1 [~20.5% DailyUpdate] Sector Hop-Distance O(1) Reject + Generation-Stamped BFS
//      - 0x00a5be60 (AllowUnassigned sector -1) & 0x00a5b4c0 (StrictSector)
//      - Replaces O(V=4965) 159 KB stack _alloca/zeroing + unpruned A* with:
//        5 ns O(1) global hop lower-bound reject ([0x02a7dac8]) + O(visited) BFS.
//
//   D2 [23.10% DailyUpdate] Parallel CShip::RecalculateStats Batch
//      - 0x0034b040 (enter ship-loop defer window, 1 caller @ 0x002fc3cc)
//      - 0x00dd9060 (CShip::RecalculateStats, defer safe non-repairing fleets @ 0x00db8b85)
//      - 0x00345760 (parallel flush ONLY at _ReturnAddress == exe_base + 0x002fc4f5)
//      - Runs orig 0x00dd9060(ship, false) across persistent CCD0-pinned CreateThread
//        workers (PE TLS initialized via LdrpCallTlsInitializers) with _mm_prefetch.
//
//   D3 [~12.2% Main + 4.89% Worker] AVX2 Dual-ID Modifier Scan + Hull-Regen Early-Out
//      - 0x00e49a80 (ShipModDualLookup): single-pass 8-wide AVX2 dual-ID search
//      - 0x002d4bc0 (ModifierValueLookup): 8-wide AVX2 search
//      - 0x00dd3c80 (ShipCanRegenHull): pure-read early-out on CShip hull fields
//
//   D4 [7.67% Main + 29.15% Worker] CCountry::UpdateSystemAccessCache Memoization
//      - 0x00823bc0: caches 6x 0x007ef7c0(this, 0..5, owner, nullptr) per owner pointer
//        (~50x fewer calls), O(1) bitsets for [country+0x2c10] & [country+0xe0],
//        and _mm_prefetch on 5,592B CGalacticObject.
//
//   D5 [8.13% DailyUpdate] Parallel Country Focus Card Trigger Eval + NativeOpinionCache
//      - 0x00a7c560 (CCountryFocusManager::DailyUpdate): parallel read-only trigger eval
//        with per-worker NativeOpinionCache bound to exe PE TLS+0x10628; falls back to
//        vanilla on main thread whenever any card finishes or dismiss list is non-empty.
//
// Env toggles:
//   MTS_OPT_DAILY=1            (master switch, default 0 -> zero overhead when off)
//   MTS_OPT_DAILY_SECTOR=1     (D1, default 1 when master on)
//   MTS_OPT_DAILY_SHIP=1       (D2, default 1 when master on)
//   MTS_OPT_DAILY_MODAVX2=1    (D3, default 1 when master on)
//   MTS_OPT_DAILY_ACCESS=1     (D4, default 1 when master on)
//   MTS_OPT_DAILY_FOCUS=1      (D5, default 1 when master on)
//   MTS_OPT_DAILY_THREADS=N    (0 = auto: min(physical_cores, 8) / CCD0 cores)
//   MTS_DAILY_VERIFY=1         (shadow-verify D1/D3/D4 against vanilla; default 0)
// ============================================================================

namespace daily_rva {

// 10 Hook targets (0 collisions with existing 52 sites; all pdata=True, 5B clean prologues)
inline constexpr uint32_t kSectorHopAllowUnassigned = 0x00a5be60u;
inline constexpr uint32_t kSectorHopStrictSector    = 0x00a5b4c0u;
inline constexpr uint32_t kShipDailyPForPreHook     = 0x0034b040u;
inline constexpr uint32_t kShipRecalcStats          = 0x00dd9060u;
inline constexpr uint32_t kShipDailyPostLoopFlush   = 0x00345760u;
inline constexpr uint32_t kShipModDualLookup        = 0x00e49a80u;
inline constexpr uint32_t kModifierValueLookup      = 0x002d4bc0u;
inline constexpr uint32_t kShipCanRegenHull         = 0x00dd3c80u;
inline constexpr uint32_t kCountrySystemAccessCache = 0x00823bc0u;
inline constexpr uint32_t kCountryFocusDailyUpdate  = 0x00a7c560u;

// Audited exact return addresses for D2 ship-loop bracketing
inline constexpr uint32_t kRetAddrShipDailyRecalc   = 0x00db8b85u; // call 0x00dd9060 @ 0x00db8b80
inline constexpr uint32_t kRetAddrShipLoopEnd       = 0x002fc4f5u; // call 0x00345760 @ 0x002fc4f0

// Audited internal game helpers called directly by D3 / D4 / D5
inline constexpr uint32_t kMapShipSizeModId         = 0x00e4be70u;
inline constexpr uint32_t kReserveUint16Array       = 0x0083e950u;
inline constexpr uint32_t kCountryGetSysVis         = 0x007e6ef0u;
inline constexpr uint32_t kCountryGetCloakDetect    = 0x00c01e70u;
inline constexpr uint32_t kFleetIsCloakedTo         = 0x00d9f9d0u;
inline constexpr uint32_t kCountryIsHostileTo       = 0x008246d0u;
inline constexpr uint32_t kCountryCheckAllyHelper   = 0x00824640u;
inline constexpr uint32_t kCountryGetRelationType   = 0x007d4400u;
inline constexpr uint32_t kGalObjGetOwner           = 0x00970d20u;
inline constexpr uint32_t kCountryGetIntelEntry     = 0x007e7470u;
inline constexpr uint32_t kCountryHasAccessTo       = 0x007ef7c0u;
inline constexpr uint32_t kScopeVecDestroy          = 0x002d0040u;
inline constexpr uint32_t kScopeGetEmptyData        = 0x002cf970u;
inline constexpr uint32_t kScopeMapClear            = 0x002cf8b0u;
inline constexpr uint32_t kCrtFree                  = 0x021ecddcu;

// Audited globals
inline constexpr uint32_t kGameStatePtr             = 0x03359b98u;
inline constexpr uint32_t kGalObjPoolPtr            = 0x0335a398u;
inline constexpr uint32_t kNullGalObjPtr            = 0x03359b80u;
inline constexpr uint32_t kFleetPoolPtr             = 0x03357ba0u;
inline constexpr uint32_t kNullFleetPtr             = 0x03358130u;
inline constexpr uint32_t kShipPoolPtr              = 0x0335a1c8u;
inline constexpr uint32_t kNullShipPtr              = 0x033587a8u;
inline constexpr uint32_t kCountryPoolPtr           = 0x0335a1e8u;
inline constexpr uint32_t kNullCountryPtr           = 0x03358118u;
inline constexpr uint32_t kStarbasePoolPtr          = 0x0335a338u;
inline constexpr uint32_t kNullStarbasePtr          = 0x03357f10u;
inline constexpr uint32_t kFocusCardPoolPtr         = 0x0335a180u;
inline constexpr uint32_t kNullFocusCardPtr         = 0x03359858u;
inline constexpr uint32_t kModDefsTablePtr          = 0x02a42d50u;
inline constexpr uint32_t kGlobalHopValuesPtr       = 0x02a7dad0u;
inline constexpr uint32_t kGlobalHopRowOffPtr       = 0x02a7dae8u;
inline constexpr uint32_t kGlobalHopRowOffSize      = 0x02a7daf4u;
inline constexpr uint32_t kGlobalFowFlag            = 0x0335acdcu;
inline constexpr uint32_t kGlobalAiObserveFlag      = 0x02a431f3u;
inline constexpr uint32_t kScriptProfilerFlag       = 0x0339b42bu;
inline constexpr uint32_t kGlobalOpinionCachePtr    = 0x0339a030u;
inline constexpr uint32_t kPeTlsIndex               = 0x0334f560u;
inline constexpr uint32_t kScopeVtable              = 0x0255ddb8u;
inline constexpr uint32_t kScopeVecVtable           = 0x025294c8u;
inline constexpr uint32_t kScopeMapVtable           = 0x025294a8u;

// Verified struct field offsets
inline constexpr size_t   kPoolSlotsOff             = 0x18u;
inline constexpr size_t   kPoolCapOff               = 0x20u;
inline constexpr size_t   kPoolMaxIdOff             = 0x24u;

inline constexpr size_t   kGalObjHandleOff          = 0x08u;
inline constexpr size_t   kGalObjSectorOff          = 0x644u;
inline constexpr size_t   kGalObjHyperlanesDataOff  = 0x650u;
inline constexpr size_t   kGalObjHyperlanesCountOff = 0x65cu;
inline constexpr size_t   kGalObjFleetsDataOff      = 0x1268u;
inline constexpr size_t   kGalObjFleetsCountOff     = 0x1274u;
inline constexpr size_t   kGalObjStarbaseHandleOff  = 0x12f8u;
inline constexpr size_t   kGalObjOwnerHandleOff     = 0x1598u;
inline constexpr size_t   kHyperlaneStride          = 0x20u;
inline constexpr size_t   kHyperlaneTargetOff       = 0x08u;

inline constexpr size_t   kShipCurHullOff           = 0xb00u;
inline constexpr size_t   kShipFleetHandleOff       = 0xa58u;
inline constexpr size_t   kShipHandleOff            = 0x18u;
inline constexpr size_t   kShipMaxHullOff           = 0xfb8u;
inline constexpr size_t   kShipHullRegenOff         = 0x1028u;
inline constexpr size_t   kShipDirtyFlagOff         = 0x132au;

inline constexpr size_t   kFleetHandleOff           = 0x30u;
inline constexpr size_t   kFleetPowerOff            = 0x308u;
inline constexpr size_t   kFleetShipCountOff        = 0x32cu;
inline constexpr size_t   kFleetOwnerHandleOff      = 0x448u;
inline constexpr size_t   kFleetFlagsOff            = 0x1268u;
inline constexpr size_t   kFleetStateByteOff        = 0x1280u;
inline constexpr size_t   kFleetCloakPtrOff         = 0x12b8u;
inline constexpr size_t   kFleetDisabledCountOff    = 0x1340u;
inline constexpr size_t   kFleetMiaCountOff         = 0x134cu;

inline constexpr size_t   kCountryHandleOff         = 0x20u;
inline constexpr size_t   kCountrySensorCountOff    = 0x6cu;
inline constexpr size_t   kCountryRestrictDataOff   = 0xe0u;
inline constexpr size_t   kCountryRestrictCountOff  = 0xecu;
inline constexpr size_t   kCountrySysAccessArrOff   = 0x1f8u;
inline constexpr size_t   kCountryCloakDetectOff    = 0x1768u;
inline constexpr size_t   kCountryBlockedDataOff    = 0x2c10u;
inline constexpr size_t   kCountryBlockedCountOff   = 0x2c1cu;
inline constexpr size_t   kCountryPlayerCountOff    = 0x361cu;

inline constexpr size_t   kModIdsPtrOff             = 0x10u;
inline constexpr size_t   kModCountOff              = 0x1cu;
inline constexpr size_t   kModValsPtrOff            = 0x38u;
inline constexpr size_t   kModDefStride             = 0xb0u;
inline constexpr size_t   kModDefFlagsOff           = 0xa8u;

inline constexpr size_t   kFocusMgrCountryPtrOff    = 0x08u;
inline constexpr size_t   kFocusMgrActiveDataOff    = 0x18u;
inline constexpr size_t   kFocusMgrActiveCountOff   = 0x24u;
inline constexpr size_t   kFocusMgrDismissCountOff  = 0x3cu;
inline constexpr size_t   kFocusCardHandleOff       = 0x10u;
inline constexpr size_t   kFocusCardTypePtrOff      = 0x18u;
inline constexpr size_t   kFocusCardCompletedOff    = 0x20u;
inline constexpr size_t   kFocusCardTypeTriggerOff  = 0x190u;

inline constexpr size_t   kPeTlsOpinionInitOff      = 0x10620u;
inline constexpr size_t   kPeTlsOpinionUseGlobOff   = 0x10624u;
inline constexpr size_t   kPeTlsOpinionCachePtrOff  = 0x10628u;

inline constexpr int64_t  kFixedPointOne            = 100000LL; // 0x186a0
inline constexpr uint16_t kUnreachableHops          = 0xFFFFu;

} // namespace daily_rva

struct DailyHookSpec {
    const char* name;
    uint32_t    rva;
    uint8_t     expected_sig[12];
    size_t      sig_len;
};

struct DailyStatsSnapshot {
    bool     enabled          = false;
    bool     installed        = false;
    uint32_t hooks_ok         = 0;
    uint32_t hooks_failed     = 0;
    uint32_t worker_threads   = 0;
    bool     has_avx2         = false;
    bool     verify_enabled   = false;

    // D1: Sector Hop BFS
    uint64_t sector_calls             = 0;
    uint64_t sector_self_hits         = 0;
    uint64_t sector_pred_rejects      = 0;
    uint64_t sector_hop_lb_rejects    = 0;
    uint64_t sector_bfs_runs          = 0;
    uint64_t sector_bfs_nodes_visited = 0;

    // D2: Parallel CShip::RecalculateStats
    uint64_t ship_batches             = 0;
    uint64_t ship_deferred            = 0;
    uint64_t ship_inline_repairing    = 0;
    uint64_t ship_parallel_us         = 0;

    // D3: AVX2 Modifier Scans + Hull Regen Early-Out
    uint64_t mod_dual_calls           = 0;
    uint64_t mod_single_calls         = 0;
    uint64_t hull_regen_calls         = 0;
    uint64_t hull_regen_early_false   = 0;

    // D4: CCountry::UpdateSystemAccessCache
    uint64_t access_calls             = 0;
    uint64_t access_owner_cache_hits  = 0;
    uint64_t access_owner_cache_miss  = 0;

    // D5: Parallel Country Focus Card Evaluation
    uint64_t focus_calls              = 0;
    uint64_t focus_parallel_fast      = 0;
    uint64_t focus_fallback_finished  = 0;
    uint64_t focus_cards_evaluated    = 0;

    // Shadow verification (MTS_DAILY_VERIFY=1)
    uint64_t verify_checks            = 0;
    uint64_t verify_mismatches        = 0;
};

// ============================================================================
// Pure Core Algorithms (exposed for standalone unit testing in test_daily.cpp)
// ============================================================================

// D1: Pure generation-stamped sector hop BFS operating on exact Stellaris
// CEntityPool / CGalacticObject / triangular hop matrix layouts.
struct SectorBfsEnv {
    const uint8_t*  gal_pool;
    const void*     null_gal;
    const uint16_t* hop_values;
    const uint32_t* hop_row_offsets;
    int32_t         hop_row_offsets_size;
};

uint16_t sector_hop_bfs_core(
    const SectorBfsEnv& env,
    const void*         src,
    const void*         dst,
    uint16_t*           out_err,
    uint32_t            country_id,
    uint32_t            allowed_sector_id,
    uint16_t            max_jumps,
    bool                allow_unassigned,
    uint64_t*           stat_self_hit     = nullptr,
    uint64_t*           stat_pred_reject  = nullptr,
    uint64_t*           stat_lb_reject    = nullptr,
    uint64_t*           stat_bfs_run      = nullptr,
    uint64_t*           stat_nodes_vis    = nullptr);

// D3: Pure AVX2 / scalar modifier lookups matching 0x002d4bc0 and 0x00e49a80 verbatim.
bool daily_cpu_supports_avx2();

int64_t mod_lookup_single_avx2(
    const int32_t* ids,
    const int64_t* vals_stride16_qwords,
    int32_t        count,
    int32_t        target_id,
    const uint8_t* mod_defs_base,
    bool           use_avx2);

int64_t mod_lookup_dual_avx2(
    const int32_t* ids,
    const int64_t* vals_stride16_qwords,
    int32_t        count,
    int32_t        id1,
    int32_t        id2,
    const uint8_t* mod_defs_base,
    bool           use_avx2);

// D3: Pure early-out check matching 0x00dd3e0f..0x00dd3e72.
// Returns false iff hull regen is guaranteed impossible regardless of modifiers/system.
inline bool ship_can_regen_hull_quick_check(int64_t regen_rate, int64_t max_hull, int64_t cur_hull) noexcept {
    if (regen_rate == 0 || max_hull == 0) return false;
    if (regen_rate > 0) return cur_hull < max_hull;
    return cur_hull > daily_rva::kFixedPointOne;
}

// Pure worker-pool stress self-test (verifies exact-once execution across threads,
// spin->CV sleep->wake transitions, and clean shutdown).
bool run_daily_worker_pool_selftest(uint32_t num_threads, uint32_t num_batches, uint32_t items_per_batch);

// ============================================================================
// Standard MtModule Entry Points (invoked by dllmain.cpp)
// ============================================================================
OptModuleResult    init_opt_daily(const MtContext& ctx);
void               shutdown_opt_daily(bool process_terminating);
void               append_opt_daily_json(char* buf, size_t buf_cap, size_t* pos);

const DailyHookSpec* get_stellaris_daily_hook_specs(size_t* out_count);
DailyStatsSnapshot   get_opt_daily_stats();

// Hermetic unit-test entry points for Phase 2B D2 deferred ship queue (`mt/test/test_daily.cpp`).
using DailyShipPForPreTestFn       = void (__fastcall*)(void* ctx, uint32_t edx_val, uint32_t count, uint32_t r9_val);
using DailyShipRecalcStatsTestFn   = void (__fastcall*)(void* ship, uint8_t autogen_design);
using DailyShipPostLoopFlushTestFn = void (__fastcall*)(void* arr);

void configure_opt_daily_d2_for_test(
    uintptr_t                    mock_exe_base,
    DailyShipPForPreTestFn       orig_ship_pfor_pre,
    DailyShipRecalcStatsTestFn   orig_ship_recalc,
    DailyShipPostLoopFlushTestFn orig_ship_post_flush,
    uint32_t                     worker_threads) noexcept;

struct DailyD2DispatchSnapshotForTest {
    uint64_t ship_batches             = 0;
    uint64_t d2_inline_flushes        = 0;
    uint64_t d2_parallel_flushes      = 0;
    uint32_t pool_configured_threads  = 0;
    uint32_t pool_active_threads      = 0;
    uint32_t last_pool_active_workers = 0;
    bool     pool_started             = false;
    bool     last_job_was_ship_recalc = false;
};

void                           invoke_opt_daily_ship_pfor_pre_for_test(void* ctx, uint32_t edx_val, uint32_t count, uint32_t r9_val) noexcept;
DailyShipRecalcStatsTestFn     get_opt_daily_ship_recalc_detour_for_test() noexcept;
DailyShipPostLoopFlushTestFn   get_opt_daily_ship_post_flush_detour_for_test() noexcept;
void                           flush_opt_daily_deferred_ships_for_test() noexcept;
bool                           is_opt_daily_ship_defer_active_for_test() noexcept;
size_t                         copy_opt_daily_deferred_ship_handles_for_test(::mts::sdk::PdxRef<::mts::sdk::CShip>* out_buf, size_t max_out) noexcept;
DailyD2DispatchSnapshotForTest get_opt_daily_d2_dispatch_for_test() noexcept;
void                           reset_opt_daily_d2_for_test() noexcept;

// Hermetic unit-test entry points for Phase 2C D1/D4/D5 pool views (`mt/test/test_daily.cpp`).
using DailySectorHopTestFn = uint16_t (__fastcall*)(
    void* src, void* dst, uint16_t* out_err,
    const uint32_t* p_country_id, void* const* pp_sector, const uint16_t* p_max_jumps);

struct DailyD4TestCallbacks {
    void     (__fastcall* orig_country_access)(void* country)                                                    = nullptr;
    void     (__fastcall* fn_reserve_u16)(void* arr, int32_t new_cap)                                            = nullptr;
    uint8_t  (__fastcall* fn_country_vis)(void* country, void* sys)                                              = nullptr;
    int32_t  (__fastcall* fn_country_cloak_det)(void* cloak_mgr, uint32_t sys_handle)                            = nullptr;
    uint8_t  (__fastcall* fn_fleet_cloaked)(void* fleet, void* country)                                          = nullptr;
    uint8_t  (__fastcall* fn_country_hostile)(void* country_a, void* country_b)                                  = nullptr;
    uint8_t  (__fastcall* fn_country_ally)(void* country_a, void* country_b)                                     = nullptr;
    int32_t  (__fastcall* fn_country_rel_type)(void* country_a, void* country_b)                                 = nullptr;
    void*    (__fastcall* fn_galobj_owner)(void* sys)                                                            = nullptr;
    void*    (__fastcall* fn_country_intel)(void* country, void* sys)                                            = nullptr;
    uint8_t  (__fastcall* fn_country_has_access)(void* country, int32_t access_type, void* owner, void* out_rsn) = nullptr;
};

struct DailyD5TestCallbacks {
    void  (__fastcall* orig_focus_daily)(void* focus_mgr) = nullptr;
    void  (__fastcall* fn_scope_vec_dtor)(void* vec)      = nullptr;
    void* (__fastcall* fn_scope_empty_data)()             = nullptr;
    void  (__fastcall* fn_scope_map_clear)(void* map)     = nullptr;
    void  (__fastcall* fn_crt_free)(void* ptr)            = nullptr;
};

void configure_opt_daily_d1_for_test(
    uintptr_t            mock_exe_base,
    DailySectorHopTestFn orig_sector_allow,
    DailySectorHopTestFn orig_sector_strict) noexcept;
uint16_t invoke_opt_daily_sector_hop_allow_for_test(
    void* src, void* dst, uint16_t* out_err,
    const uint32_t* p_country_id, void* const* pp_sector, const uint16_t* p_max_jumps) noexcept;
uint16_t invoke_opt_daily_sector_hop_strict_for_test(
    void* src, void* dst, uint16_t* out_err,
    const uint32_t* p_country_id, void* const* pp_sector, const uint16_t* p_max_jumps) noexcept;

void configure_opt_daily_d4_for_test(
    uintptr_t                   mock_exe_base,
    const DailyD4TestCallbacks& cb) noexcept;
void invoke_opt_daily_country_sys_access_for_test(void* country) noexcept;

void configure_opt_daily_d5_for_test(
    uintptr_t                   mock_exe_base,
    const DailyD5TestCallbacks& cb,
    uint32_t                    worker_threads) noexcept;
void invoke_opt_daily_focus_daily_for_test(void* focus_mgr) noexcept;
void reset_opt_daily_phase2c_for_test() noexcept;

} // namespace mts
