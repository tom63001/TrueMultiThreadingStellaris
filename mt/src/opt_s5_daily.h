#pragma once

#include "mt_module.h"

#include <cstddef>
#include <cstdint>
#include <vector>

namespace mts {

// ============================================================================
// Stage 5 Module: Deep DailyUpdate Overhaul (MTS_OPT_S5_DAILY)
// ============================================================================
// Audited against stellaris.exe Corona Borealis v4.6.1 (25d2), ImageBase 0x140000000.
// Driven by Post-Stage-4 200 Hz RIP X-Ray on mega_5000star_2700.sav where
// DailyUpdate (0x002f8e00) remained the #1 bottleneck at 172.9 ms/day (54.5% of sim,
// 52.8% strictly serial 0W) and mega_5000star_2200.sav early-game O(Countries*Systems)
// sensor/cloak/access sweeps.
//
// Five surgical, 100.000% bit-exact optimization groups (28 verified sites total:
// 27 detours + 1 2B dead-code patch, ZERO collisions with all 110 Stage 3A+3B+4 sites):
//
//   S5A (MTS_OPT_S5_DAILY_SERIAL) — Serial Planet / Fleet / Ship Fast-Skips & Dead Code:
//     - S5A1 (0x00b9ac90): CDelayedEvents::DailyUpdate O(1) empty fast-skip (~99.9% empty)
//     - S5A2 (0x00d7e220): DeadCode_ShipArr immediate return (pure stack VLA dead code)
//     - S5A3 (0x00d77cf9): 2B patch (eb 5a) skipping 92B dead GetLeader+IsValid block
//     - S5A4 (0x00d9f3a0): CFleet::SetShipsCloakVisible read-before-write + prefetch
//     - S5A5 (0x00fb34d0): CCloakDetectComp::Update non-starbase non-detector fast-return
//     - S5A6 (0x00db36a0): CShip::DailyRegen healthy/non-repairing/non-starving fast-skip
//     - S5A7 (0x00a3fb80): ShouldRenderMidTick fast RDTSC gate (kills 3,204 QPC vcalls/d)
//
//   S5B (MTS_OPT_S5_DAILY_SHIPSTATS) — Fused Ship Regen & Power/MaxHP Carry-Over:
//     - S5B1 (0x00dd1a70): CShip::CalcRegenAll 3-in-1 fused single-pass + ShipSize cache
//     - S5B2 (0x00baeba0): CShip::CalcPower single-pass Hull/Shield/Armor + TLS carry-over
//     - S5B3 (0x00bb63a0): CShipDesign::CalcMaxHull instant ~3ns carry-over hit
//     - S5B4 (0x00bb6c20): CShipDesign::CalcMaxShield instant ~3ns carry-over hit
//     - S5B5 (0x00bb7610): CShipDesign::CalcMaxArmor instant ~3ns carry-over hit
//
//   S5C (MTS_OPT_S5_DAILY_FLEETPAR) — Fleet Parallel LPT + Duplicate Recalc Dedup:
//     - S5C1 (0x0033c5a0): CModifierNodeManager::Update epoch tracker
//     - S5C2 (0x0034a300): CFleet::DailyParWrapper LPT-bucketed CCD0 pool + main-thread
//                          participation + exact TLS orig_idx preservation
//     - S5C3 (0x00d83ee0): CFleet::UpdateShipStats epoch-guarded skip of redundant 2nd
//                          CShip::RecalculateStats(ship, 0) immediately after D2 flush
//
//   S5D (MTS_OPT_S5_DAILY_MODIFIER) — Zero-RFO CModifier Merge/Clone + Leaf MarkDirty:
//     - S5D1 (0x002c93b0): CModifier::AddModifier AVX2 + zero-RFO bit 29 + no std::rotate
//     - S5D2 (0x002c8f30): CModifier::AddEntryUnscaled AVX2 + zero-RFO + direct append
//     - S5D3 (0x002c9170): CModifier::AddEntryScaled AVX2 + zero-RFO + direct append
//     - S5D4 (0x002d72a0): CModifier::CopyScaled single Reserve + branch-hoisted copy
//     - S5D5 (0x002d7a10): CModifier::CloneChildren single Reserve + direct write
//     - S5D6 (0x002d3380): CModifierNode::MarkDirtyEntry leaf fast-path (children == 0)
//
//   S5E (MTS_OPT_S5_DAILY_SENSOR) — Sensor / Cloak / Access Galaxy-Once Overhaul:
//     - S5E1a-d (0x00348d00, 0x00bfaa30, 0x00bfb480, 0x00bfbc90):
//         CCloakDetection dirty-tracked O(1) unchanged skip + sparse non-zero merge
//     - S5E2a-b (0x00361c80, 0x007e3180):
//         Pass2 exact-once parallel 0x00641650 (zero thundering herd) + single-pass
//         galaxy fleet CSR + AVX2 vis>=3 scan
//     - S5E3 (0x00361e50):
//         Pass4 160 KB L2-resident SysSnap[] + SnapFleet[] + lazy cloak-detect
//
// Env toggles:
//   MTS_OPT_S5_DAILY=1            (master switch, default 0 -> zero overhead when off)
//   MTS_OPT_S5_DAILY_SERIAL=1     (S5A, default 1 when master on)
//   MTS_OPT_S5_DAILY_SHIPSTATS=1  (S5B, default 1 when master on)
//   MTS_OPT_S5_DAILY_FLEETPAR=1   (S5C, default 1 when master on)
//   MTS_OPT_S5_DAILY_MODIFIER=1   (S5D, default 1 when master on)
//   MTS_OPT_S5_DAILY_SENSOR=1     (S5E, default 1 when master on)
//   MTS_OPT_S5_DAILY_THREADS=N    (0 = auto: min(CCD0/phys, 8))
//   MTS_S5_DAILY_VERIFY=1         (live shadow-verify against vanilla; default 0)
// ============================================================================

namespace s5_daily_rva {

// 27 Detour targets + 1 mid-function code patch (28 sites total, 0 collisions w/ 110 prior sites)
// S5A: Serial Fast-Skips & Dead Code
inline constexpr uint32_t kDelayedEventsDaily         = 0x00b9ac90u; // S5A1 detour
inline constexpr uint32_t kDeadCodeShipArr            = 0x00d7e220u; // S5A2 detour
inline constexpr uint32_t kDeadCodeGetLeaderPatch     = 0x00d77cf9u; // S5A3 2B patch (eb 5a -> 0x00d77d55)
inline constexpr uint32_t kFleetSetShipsCloakVis      = 0x00d9f3a0u; // S5A4 detour
inline constexpr uint32_t kCloakDetectCompUpdate      = 0x00fb34d0u; // S5A5 detour
inline constexpr uint32_t kShipDailyRegen             = 0x00db36a0u; // S5A6 detour
inline constexpr uint32_t kShouldRenderMidTickQpc     = 0x00a3fb80u; // S5A7 detour

// S5B: Fused Ship Regen & Power/MaxHP
inline constexpr uint32_t kShipCalcRegenAll           = 0x00dd1a70u; // S5B1 detour
inline constexpr uint32_t kShipCalcPower              = 0x00baeba0u; // S5B2 detour
inline constexpr uint32_t kShipDesignCalcMaxHull      = 0x00bb63a0u; // S5B3 detour
inline constexpr uint32_t kShipDesignCalcMaxShield    = 0x00bb6c20u; // S5B4 detour
inline constexpr uint32_t kShipDesignCalcMaxArmor     = 0x00bb7610u; // S5B5 detour

// S5C: Fleet Parallel LPT + Duplicate Recalc Dedup
inline constexpr uint32_t kModNodeMgrUpdate           = 0x0033c5a0u; // S5C1 detour
inline constexpr uint32_t kFleetDailyParWrapper       = 0x0034a300u; // S5C2 detour
inline constexpr uint32_t kFleetUpdateShipStats       = 0x00d83ee0u; // S5C3 detour

// S5D: Zero-RFO CModifier + Leaf MarkDirty
inline constexpr uint32_t kModAddModifier             = 0x002c93b0u; // S5D1 detour
inline constexpr uint32_t kModAddEntryUnscaled        = 0x002c8f30u; // S5D2 detour
inline constexpr uint32_t kModAddEntryScaled          = 0x002c9170u; // S5D3 detour
inline constexpr uint32_t kModCopyScaled              = 0x002d72a0u; // S5D4 detour
inline constexpr uint32_t kModCloneChildren           = 0x002d7a10u; // S5D5 detour
inline constexpr uint32_t kModNodeMarkDirtyEntry      = 0x002d3380u; // S5D6 detour

// S5E: Sensor / Cloak / Access Galaxy-Once Overhaul
inline constexpr uint32_t kPass1Wrapper               = 0x00348d00u; // S5E1a detour
inline constexpr uint32_t kCloakDetectUpdate          = 0x00bfaa30u; // S5E1b detour
inline constexpr uint32_t kCloakDetectInitOwn         = 0x00bfb480u; // S5E1c detour
inline constexpr uint32_t kCloakDetectUpdateOwnBFS    = 0x00bfbc90u; // S5E1d detour
inline constexpr uint32_t kPass2Dispatch              = 0x00361c80u; // S5E2a detour
inline constexpr uint32_t kCountryUpdateVisibleFleets = 0x007e3180u; // S5E2b detour
inline constexpr uint32_t kPass4Dispatch              = 0x00361e50u; // S5E3 detour

// Audited internal Stellaris helpers (called directly, NEVER hooked by S5)
inline constexpr uint32_t kLoggerSingletonGetter      = 0x01d02bb0u;
inline constexpr uint32_t kTlsSlotGetter              = 0x01d01d90u;
inline constexpr uint32_t kCrtFree                    = 0x021e2a9cu;
inline constexpr uint32_t kShipRecalcStats            = 0x00dd1bf0u; // hooked by D2
inline constexpr uint32_t kShipRecalcCalcPowerRet     = 0x00dd1c3cu; // return addr in 0x00dd1bf0 after call 0x00baeba0
inline constexpr uint32_t kFleetDailyUpdateParallel   = 0x00d77830u;
inline constexpr uint32_t kShipDesignGetSize          = 0x003af400u;
inline constexpr uint32_t kFleetGetHomeDist           = 0x00d7e330u;
inline constexpr uint32_t kShipCalcDps                = 0x00bb96b0u;
inline constexpr uint32_t kShipSizePowerFlag          = 0x00e89100u;
inline constexpr uint32_t kShipCombinePower           = 0x00bade10u;
inline constexpr uint32_t kMapShipSizeModId           = 0x00e44be0u;
inline constexpr uint32_t kShipRegenCombineHelper     = 0x00dcce10u;
inline constexpr uint32_t kModReserveIds              = 0x0028cb40u;
inline constexpr uint32_t kModReserveVals             = 0x00294ba0u;
inline constexpr uint32_t kModReserveChildren         = 0x002d7670u;
inline constexpr uint32_t kModInsertChild             = 0x002d7830u;
inline constexpr uint32_t kModNodeMarkDirty           = 0x002d2070u;
inline constexpr uint32_t kModNodeRegisterDirty       = 0x002d3300u;
inline constexpr uint32_t kCountryGetSensorAllies     = 0x007e3ea0u;
inline constexpr uint32_t kCloakEffInsertOrGet        = 0x00bfd2f0u;
inline constexpr uint32_t kSysBlocksSensors           = 0x00641650u; // hooked by S4D3b
inline constexpr uint32_t kRevealSysInsert            = 0x008419a0u;
inline constexpr uint32_t kPdxArrayU32Insert          = 0x003580c0u;
inline constexpr uint32_t kCountryRelFlags            = 0x007a46c0u;
inline constexpr uint32_t kCountryCanSeeFleetSys      = 0x007e4780u;
inline constexpr uint32_t kFleetGetSystemHandle       = 0x00f94030u;
inline constexpr uint32_t kCountryGetCloakDetect      = 0x00bfb320u;
inline constexpr uint32_t kFleetIsCloakedWithDetect   = 0x00d98360u;
inline constexpr uint32_t kFleetIsCloakedForCountry   = 0x00d983b0u;
inline constexpr uint32_t kCountryReserveU16          = 0x0083ada0u;
inline constexpr uint32_t kCountryGetSysVis           = 0x007e42e0u;
inline constexpr uint32_t kCountryIsHostileTo         = 0x00820c40u;
inline constexpr uint32_t kCountryIsAllyOf            = 0x00820bb0u;
inline constexpr uint32_t kCountryGetRelationType     = 0x007d17f0u;
inline constexpr uint32_t kCountryGetSysIntel         = 0x007e4860u;
inline constexpr uint32_t kCountryHasAccessTo         = 0x007ec0b0u;
inline constexpr uint32_t kCountrySysAccess           = 0x00820130u; // hooked by D4
inline constexpr uint32_t kCountryBypassAccess        = 0x0081ff90u;

// Audited globals
inline constexpr uint32_t kGameStatePtr               = 0x0334c990u;
inline constexpr uint32_t kGameRuleManagerPtr         = 0x0334a800u;
inline constexpr uint32_t kGalObjPoolPtr              = 0x0334d190u;
inline constexpr uint32_t kNullGalObjPtr              = 0x0334c978u;
inline constexpr uint32_t kCountryPoolPtr             = 0x0334cfc8u;
inline constexpr uint32_t kNullCountryPtr             = 0x0334af20u;
inline constexpr uint32_t kFleetPoolPtr               = 0x0334a9a0u;
inline constexpr uint32_t kNullFleetPtr               = 0x0334af28u;
inline constexpr uint32_t kShipPoolPtr                = 0x0334cfd0u;
inline constexpr uint32_t kNullShipPtr                = 0x0334b5a8u;
inline constexpr uint32_t kStarbasePoolPtr            = 0x0334d138u;
inline constexpr uint32_t kNullStarbasePtr            = 0x0334ad08u;
inline constexpr uint32_t kModDefsTablePtr            = 0x02a35d20u;
inline constexpr uint32_t kModNodeManagerPtr          = 0x0334c970u; // verified via 0x002d33c3+7+0x30795a6 = 0x0334c970
inline constexpr uint32_t kParallelForGuardFlag       = 0x02a35688u; // 0x0034a333+7+0x26eb34e
inline constexpr uint32_t kTaskNumThreads             = 0x02a28844u; // actually g_TicksPerTurn (0x017615b5); kept as alias
inline constexpr uint32_t kPdxTaskPoolPtr             = 0x0383c4b0u; // CPdxTaskPool* (worker count at +0x6c8, verified 0x003555d9)
inline constexpr uint32_t kPdxTaskPoolWorkersOff      = 0x6c8u;      // int32_t worker threads (>0 => parallel enabled)
inline constexpr uint32_t kLoggerSingletonObj         = 0x02acf0f0u; // 0x01d02bd0+7+0xdcc519
inline constexpr uint32_t kEmptyStrObj                = 0x02a287b0u; // 0x002d7a53+7+0x2750d56
inline constexpr uint32_t kGlobalFowOffFlag           = 0x02a361ccu; // non-zero disables fog of war
inline constexpr uint32_t kGlobalFowModeInt           = 0x0334dad4u; // == 1 in Pass4
inline constexpr uint32_t kGlobalAiObserveFlag        = 0x02a361c3u;
inline constexpr uint32_t kShipRegenClampMinGlobal    = 0x0338b9b8u;
inline constexpr uint32_t kShipHullRegenOocMult       = 0x03389750u;
inline constexpr uint32_t kShipShieldRegenOocMult     = 0x03389760u;
inline constexpr uint32_t kShipArmorRegenOocMult      = 0x03389768u;
inline constexpr uint32_t kShipHullTier0Global        = 0x03389610u;
inline constexpr uint32_t kShipHullTier1Global        = 0x033895f8u;
inline constexpr uint32_t kShipHullTier2Global        = 0x033895f0u;
inline constexpr uint32_t kShipHullTier3Global        = 0x03389600u;
inline constexpr uint32_t kRoleHullModTable           = 0x02a37cd4u;
inline constexpr uint32_t kRoleArmorModTable          = 0x02a37d10u;
inline constexpr uint32_t kRoleShieldModTable         = 0x02a37d4cu;
inline constexpr uint32_t kCloakAlliesArrVtable       = 0x02578148u; // 0x00bfaa9c+7+0x197d6a5

// Audited struct offsets
inline constexpr size_t   kPoolSlotsOff               = 0x18u;
inline constexpr size_t   kPoolCapOff                 = 0x20u;
inline constexpr size_t   kPoolMaxIdOff               = 0x24u;

inline constexpr size_t   kGalObjHandleOff            = 0x08u;
inline constexpr size_t   kGalObjFleetsDataOff        = 0x1268u;
inline constexpr size_t   kGalObjFleetsCountOff       = 0x1274u;
inline constexpr size_t   kGalObjStarbaseHandleOff    = 0x12f8u;
inline constexpr size_t   kGalObjOwnerHandleOff       = 0x1598u;

inline constexpr size_t   kCountryHandleOff           = 0x20u;
inline constexpr size_t   kCountryVisDataOff          = 0x60u;
inline constexpr size_t   kCountryVisLenOff           = 0x6cu;
inline constexpr size_t   kCountryRestrictDataOff     = 0xe0u;
inline constexpr size_t   kCountryRestrictCountOff    = 0xecu;
inline constexpr size_t   kCountrySysAccessArrOff     = 0x1f8u;
inline constexpr size_t   kCountryCloakDetectOff      = 0x1768u;
inline constexpr size_t   kCountryRevealSetOff        = 0x1f50u;
inline constexpr size_t   kCountryVisFleetsOff        = 0x1f70u;
inline constexpr size_t   kCountryBlockedDataOff      = 0x2bd0u;
inline constexpr size_t   kCountryBlockedCountOff     = 0x2bdcu;
inline constexpr size_t   kCountryTypePtrOff          = 0x2ee8u;
inline constexpr size_t   kCountryRelDataOff          = 0x3018u;
inline constexpr size_t   kCountryRelCountOff         = 0x3024u;
inline constexpr size_t   kCountryPlayerCountOff      = 0x35dcu;
inline constexpr size_t   kCountryNewlyVisFleetsOff   = 0x3748u;
inline constexpr size_t   kCountryExtraVis1DataOff    = 0x3a28u;
inline constexpr size_t   kCountryExtraVis1CountOff   = 0x3a34u;

inline constexpr size_t   kFleetHandleOff             = 0x30u;
inline constexpr size_t   kFleetModDirtyFlagsOff      = 0x2a0u;
inline constexpr size_t   kFleetPowerOff              = 0x308u;
inline constexpr size_t   kFleetShipDataOff           = 0x320u;
inline constexpr size_t   kFleetShipCountOff          = 0x32cu;
inline constexpr size_t   kFleetOwnerHandleOff        = 0x448u;
inline constexpr size_t   kFleetSysHandleOff          = 0x5a8u;
inline constexpr size_t   kFleetStateEnumOff          = 0x690u;
inline constexpr size_t   kFleetCombatFlagOff         = 0x7b4u;
inline constexpr size_t   kFleetCombatObjPtrOff       = 0x810u;
inline constexpr size_t   kFleetFlagsOff              = 0x1268u;
inline constexpr size_t   kFleetStateByteOff          = 0x1280u;
inline constexpr size_t   kFleetCloakPtrOff           = 0x12b8u;
inline constexpr size_t   kFleetDisabledCountOff      = 0x1340u;
inline constexpr size_t   kFleetMiaCountOff           = 0x134cu;

inline constexpr size_t   kShipHandleOff              = 0x18u;
inline constexpr size_t   kShipFlagsOff               = 0x510u;
inline constexpr size_t   kShipDesignOff              = 0x518u;
inline constexpr size_t   kShipDesignSizeIdxOff       = 0xa44u;
inline constexpr size_t   kShipFleetHandleOff         = 0xa58u;
inline constexpr size_t   kShipCurHullOff             = 0xb00u;
inline constexpr size_t   kShipCurShieldOff           = 0xb08u;
inline constexpr size_t   kShipCurArmorOff            = 0xb10u;
inline constexpr size_t   kShipShieldDelayOff         = 0xb1cu;
inline constexpr size_t   kShipModNodeDirtyOff        = 0xc40u;
inline constexpr size_t   kShipRepairTimerOff         = 0xd98u;
inline constexpr size_t   kShipMaxHullOff             = 0xfb8u;
inline constexpr size_t   kShipMaxShieldOff           = 0xfc0u;
inline constexpr size_t   kShipMaxArmorOff            = 0xfc8u;
inline constexpr size_t   kShipArmorCapRatioOff       = 0xfd8u;
inline constexpr size_t   kShipHullRegenOff           = 0x1028u;
inline constexpr size_t   kShipArmorRegenOff          = 0x1030u;
inline constexpr size_t   kShipShieldRegenOff         = 0x1038u;
inline constexpr size_t   kShipStatsDirtyOff          = 0x132au;

inline constexpr size_t   kModDefStride               = 0xb0u;
inline constexpr size_t   kModDefCatOff               = 0x9cu;
inline constexpr size_t   kModDefFlagsOff             = 0xa8u;

inline constexpr int64_t  kFixedPointOne              = 100000LL;

} // namespace s5_daily_rva

struct S5DailyVerifyEntry {
    const char*    name;
    uint32_t       rva;
    const uint8_t* expected_bytes;
    size_t         len;
    bool           is_code_patch;
};

struct S5DailyStatsSnapshot {
    bool     enabled                   = false;
    bool     installed                 = false;
    uint32_t hooks_ok                  = 0;
    uint32_t hooks_failed              = 0;
    uint32_t worker_threads            = 0;
    bool     has_avx2                  = false;
    bool     verify_enabled            = false;

    // S5A: Serial Fast-Skips & Dead Code
    uint64_t delayed_ev_fast_skips     = 0;
    uint64_t delayed_ev_slow_runs      = 0;
    uint64_t dead_ship_arr_skips       = 0;
    uint64_t cloak_vis_writes_skipped  = 0;
    uint64_t cloak_vis_writes_done     = 0;
    uint64_t cloak_comp_fast_skips     = 0;
    uint64_t ship_regen_idle_skips     = 0;
    uint64_t ship_regen_active_runs    = 0;
    uint64_t qpc_render_skips          = 0;
    uint64_t qpc_render_calls          = 0;

    // S5B: Fused Ship Regen & Power/MaxHP
    uint64_t regen_all_fast            = 0;
    uint64_t regen_all_fallback        = 0;
    uint64_t calc_power_fast           = 0;
    uint64_t calc_power_fallback       = 0;
    uint64_t hsa_carry_hits            = 0;
    uint64_t hsa_carry_misses          = 0;

    // S5C: Fleet Parallel LPT + RecalcStats Dedup
    uint64_t fleet_par_lpt_batches     = 0;
    uint64_t fleet_par_fleets_run      = 0;
    uint64_t ship_recalc_dedup_skips   = 0;
    uint64_t ship_recalc_dedup_runs    = 0;

    // S5D: Zero-RFO CModifier + Leaf MarkDirty
    uint64_t mod_add_calls             = 0;
    uint64_t mod_entry_calls           = 0;
    uint64_t mod_copy_scaled_calls     = 0;
    uint64_t mod_clone_children_calls  = 0;
    uint64_t mod_mark_dirty_leaf_skips = 0;
    uint64_t mod_mark_dirty_full_runs  = 0;

    // S5E: Sensor / Cloak / Access Overhaul
    uint64_t cloak_upd_unchanged_skips = 0;
    uint64_t cloak_upd_sparse_merges   = 0;
    uint64_t cloak_upd_fallbacks       = 0;
    uint64_t pass2_batches             = 0;
    uint64_t pass2_vis_fleets_fast     = 0;
    uint64_t pass4_batches             = 0;
    uint64_t pass4_countries_fast      = 0;
    uint64_t pass4_cloak_probes_saved  = 0;

    // Shadow verification (MTS_S5_DAILY_VERIFY=1)
    uint64_t verify_checks             = 0;
    uint64_t verify_mismatches         = 0;
};

// ============================================================================
// Pure Core Algorithms (shared directly with mt/test/test_s5_daily.cpp)
// ============================================================================

bool    s5_daily_cpu_supports_avx2();
int64_t s5_fixed_mul_exact(int64_t a, int64_t b) noexcept;
int64_t s5_to_q7_exact(int64_t v) noexcept;
int32_t s5_mod_find_id_avx2(const int32_t* ids, int32_t count, int32_t target, bool use_avx2) noexcept;

// Pure 3-bucket LPT ordering: returns indices sorted heavy -> medium -> light.
void s5_build_lpt_bucket_order(
    const uint32_t* weights,
    int32_t         begin,
    int32_t         end,
    uint32_t        heavy_thresh,
    uint32_t        med_thresh,
    std::vector<int32_t>& out_order,
    size_t*         out_heavy_count);

// Pure sparse cloak detection merge: merges self + ally sparse (sys_h, strength) lists
// into deduplicated max-per-system output.
struct S5CloakEntry {
    uint32_t sys_h;
    int32_t  strength;
};

void s5_cloak_sparse_merge_pure(
    const std::vector<const std::vector<S5CloakEntry>*>& sources,
    std::vector<uint32_t>& stamp,
    std::vector<int32_t>&  best_val,
    std::vector<uint32_t>& best_handle,
    uint32_t&              cur_gen,
    std::vector<S5CloakEntry>& out_merged);

// Pure S5DailyWorkerPool stress self-test (including alternating worker widths).
bool run_s5_daily_pool_selftest(uint32_t num_threads, uint32_t num_batches, uint32_t items_per_batch);

// Verify-table & stats accessors
size_t               get_s5_daily_verify_table(const S5DailyVerifyEntry** out_entries);
S5DailyStatsSnapshot get_opt_s5_daily_stats();

// Standard Stage 5 MtModule Entry Points
OptModuleResult init_opt_s5_daily(const MtContext& ctx);
void            shutdown_opt_s5_daily(bool process_terminating);
void            append_opt_s5_daily_json(char* buf, size_t buf_cap, size_t* pos);

} // namespace mts
