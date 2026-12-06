#pragma once

#include "mt_module.h"

#include <cstddef>
#include <cstdint>

namespace mts {

// ============================================================================
// Audited Stellaris Corona Borealis v4.6.1 (25d2) Stage 4 MicroUpdate RVAs
// (ImageBase 0x140000000; 0 collisions across all 78 Stage-3A/3B +
//  12 opt_s4_daily + 13 opt_s4_ai sites = 110 total sites)
// ============================================================================
namespace s4_micro_rva {

// --- 7 Reserved Hook / Patch Targets ---
// S4M1: Persistent 8T CCD0 CFleetMoveManager::MicroUpdate + Zero-Write Stationary + Compact CopyBack
inline constexpr uint32_t kFleetMoveMgrMicro        = 0x00f4ea20u; // 5B detour, pdata=True (1 caller: 0x002ef3fd)

// S4M2: Parallel CShipAuraManager::MicroUpdate + Fused Murmur3 Diff + Zero Full-Array Clear
inline constexpr uint32_t kShipAuraMgrMicro         = 0x00eac510u; // 5B detour, pdata=True (2 callers: 0x002ef402, 0x002f4484)

// S4M3: Parallel Prefetched Ship Pointer Table Build (replaces 0x002ef37b..0x002ef3fb serial std::rotate loop)
inline constexpr uint32_t kMicroPhase5ShipPtrPatch  = 0x002ef37bu; // 23B mid-fn patch -> resumes at 0x002ef3fd
inline constexpr uint32_t kMicroPhase5ShipPtrResume = 0x002ef3fdu;

// S4M4: O(1) Stateless Counter-PRNG UpdateShipParallel (replaces 215KB stack alloc + 53k RNG loop + WaitGroup)
inline constexpr uint32_t kUpdateShipParallelTop    = 0x002ee790u; // 5B detour, pdata=True (1 caller: 0x002ef407)

// S4M5: Fast Parallel CCombat::UpdateParallel + Early-Out CCombatSerial Loop
inline constexpr uint32_t kCombatParDispatch        = 0x003476f0u; // 5B detour, pdata=True (1 caller: 0x002eebfb)
inline constexpr uint32_t kMicroPhase3CombatPatch   = 0x002eecbfu; // 9B mid-fn patch -> resumes at 0x002eed65
inline constexpr uint32_t kMicroPhase3CombatResume  = 0x002eed65u;

// S4M6: Single-Pass AVX2 3-ID CHangar::MicroUpdate
inline constexpr uint32_t kHangarMicroUpdate        = 0x0072e280u; // 5B detour, pdata=True

// --- Audited Internal Stellaris Helpers (called directly, NEVER hooked by opt_s4_micro) ---
inline constexpr uint32_t kFleetMoveP1Body          = 0x00f51390u; // CFleetMove::UpdateParallelPhase1(CFleetMove*)
inline constexpr uint32_t kFleetMoveP2Body          = 0x00f52280u; // CFleetMove::UpdateParallelPhase2(CFleetMove*)
inline constexpr uint32_t kFleetMoveSerialPost      = 0x00f51000u; // CFleetMove::SerialPost(CFleetMove*) [Stage 3B M5]
inline constexpr uint32_t kFleetHasArrivedOrbit     = 0x00f4c5c0u; // CFleetMove::HasArrivedAtOrbit(CFleetMove*)
inline constexpr uint32_t kDefaultMoveTempCtor      = 0x00f4dcb0u; // SMoveTemp::SMoveTemp(void*)
inline constexpr uint32_t kAssignMoveTemp           = 0x00f511f0u; // SMoveTemp::operator=(dst*, src*)
inline constexpr uint32_t kShipCombatMove           = 0x00db6870u; // CShip::UpdateCombatMove(ship*, pos*, ang*, dir*, spd*, extra*)
inline constexpr uint32_t kFleetCheckCombat1        = 0x00d82250u; // CFleet::HasBlockingFormationOrder(CFleet*)
inline constexpr uint32_t kFleetCheckCombat2        = 0x00d820d0u; // CFleet::HasOrderType(CFleet*, uint32_t, pred*)
inline constexpr uint32_t kShipMicroParallelBody    = 0x00db53a0u; // CShip::MicroUpdateParallel(CShip*, uint32_t rng, const cache*)
inline constexpr uint32_t kCombatParBody            = 0x00e8ed70u; // CCombat::UpdateParallel(CCombat*)
inline constexpr uint32_t kCombatSerialBody         = 0x00e905c0u; // CCombat::UpdateSerial(CCombat*)
inline constexpr uint32_t kAuraBufResize            = 0x00eae430u; // g_AuraData.Resize(dummy, new_size)
inline constexpr uint32_t kShipAuraPhase2Body       = 0x00dd2f20u; // CShip::ApplyAuras(ship*, arr0*, arr2*, arr1*, sum)
inline constexpr uint32_t kPdxArrayU32Insert        = 0x003581f0u; // CPdxArray<uint32_t>::Insert(arr*, idx, val*)
inline constexpr uint32_t kPdxArrayPtrGrowPush      = 0x00296d90u; // CPdxArray<void*>::PushBack(arr*, ptr*)
inline constexpr uint32_t kShipGetOwner             = 0x00dbcc60u; // CShip::GetOwner(CShip*)
inline constexpr uint32_t kCountryIsHostileTo       = 0x007d1850u; // CCountry::IsHostileTo(c1*, c2*)
inline constexpr uint32_t kCountryIsAlliedOrFriendly = 0x007e7110u; // CCountry::IsFriendlyTo(c1*, c2*, bool)
inline constexpr uint32_t kCoordGetGalacticObject   = 0x003e1060u; // CCoordinate::GetGalacticObject(coord*)
inline constexpr uint32_t kCoordUpdateZ             = 0x003e14b0u; // CCoordinate::UpdateZ(coord*)
inline constexpr uint32_t kFixedAtan2               = 0x01d06cc0u; // CFixedPoint::Atan2(out*, y*, x*)
inline constexpr uint32_t kGetDebugTracker          = 0x01d02bb0u; // CPdxDebugTracker::Get()
inline constexpr uint32_t kGetDebugThreadSlot       = 0x01d01d90u; // CPdxDebugTracker::GetThreadSlot(tracker*)
inline constexpr uint32_t kFlushDebugTracker        = 0x01d02390u; // CPdxDebugTracker::Flush(tracker*)
inline constexpr uint32_t kDbgTrackerLog            = 0x01d02da0u; // CPdxDebugTracker::Log(file, line, fmt, ...)
inline constexpr uint32_t kMurmur3Hash              = 0x01cfdab0u; // CPdxHash::Murmur3(seed, data, len)
inline constexpr uint32_t kCRandomGenerateBatch     = 0x01c358b0u; // CRandom::GenerateBatch(file, line, out, count)
inline constexpr uint32_t kHangarMaxCountHelper     = 0x00bbdf40u; // HangarCalcMaxCount(base_count, ship_mods*)

// --- Audited Globals & Vtables ---
inline constexpr uint32_t kGameStatePtrGlobal       = 0x0334c990u; // CGameState*
inline constexpr uint32_t kFleetPoolPtr             = 0x0334a9a0u; // CEntityPool<CFleet>*
inline constexpr uint32_t kNullFleetPtr             = 0x0334af28u; // CFleet* null sentinel
inline constexpr uint32_t kShipPoolPtr              = 0x0334cfd0u; // CEntityPool<CShip>*
inline constexpr uint32_t kNullShipPtr              = 0x0334b5a8u; // CShip* null sentinel
inline constexpr uint32_t kCountryPoolPtr           = 0x0334cfc8u; // CEntityPool<CCountry>*
inline constexpr uint32_t kNullCountryPtr           = 0x0334af20u; // CCountry* null sentinel
inline constexpr uint32_t kGalObjPoolPtr            = 0x0334d190u; // CEntityPool<CGalacticObject>*
inline constexpr uint32_t kNullGalObjPtr            = 0x0334c978u; // CGalacticObject* null sentinel
inline constexpr uint32_t kStaticFleetHandleArr     = 0x02a28828u; // CPdxArray<uint32_t> (+0x08 data, +0x10 cap, +0x14 size)
inline constexpr uint32_t kStaticShipPtrArr         = 0x02a287f8u; // CPdxArray<CShip*>   (+0x08 data, +0x10 cap, +0x14 size)
inline constexpr uint32_t kFleetCombatBuffMap       = 0x03738e90u; // Robin-Hood hash map
inline constexpr uint32_t kAuraDirtyShipsArr        = 0x02a29ae8u; // CPdxArray<CShip*>   (+0x08 data @ 0x02a29af0, +0x10 cap @ 0x02a29af8, +0x14 size @ 0x02a29afc)
inline constexpr uint32_t kAuraFleetPtrsArr         = 0x02a29b00u; // CPdxArray<CFleet*>  (+0x08 data @ 0x02a29b08, +0x10 cap @ 0x02a29b10, +0x14 size @ 0x02a29b14)
inline constexpr uint32_t kAuraDataArr              = 0x02a29b18u; // CPdxArray<SAuraEntry> (+0x08 data @ 0x02a29b20, +0x10 cap @ 0x02a29b28, +0x14 size @ 0x02a29b2c)
inline constexpr uint32_t kInParallelFlagGlobal     = 0x02a35688u; // uint8_t g_bInParallelBlock
inline constexpr uint32_t kParallelPhaseMaskGlobal  = 0x02a3568cu; // uint32_t g_ParallelPhaseMask
inline constexpr uint32_t kDisableParallelFlagGlobal = 0x02a35708u; // uint8_t g_bDisableParallelShipPar
inline constexpr uint32_t kFixedTwoPiGlobal         = 0x0335a058u; // int64_t 2*pi fixed point
inline constexpr uint32_t kTurnRateDivisorGlobal    = 0x0338abe8u; // int64_t turn smooth divisor
inline constexpr uint32_t kThrusterGlowStepGlobal   = 0x03389620u; // int64_t thruster glow step per micro-tick
inline constexpr uint32_t kInstantSnapFlagGlobal    = 0x02a361d7u; // uint8_t instant ship snap debug flag
inline constexpr uint32_t kRngCounterGlobal         = 0x03359fb8u; // uint32_t g_rng_counter
inline constexpr uint32_t kRngSeedGlobal            = 0x03359fbcu; // uint32_t g_rng_seed
inline constexpr uint32_t kRngCounterShadowGlobal   = 0x0338dd50u; // uint32_t g_rng_counter_shadow
inline constexpr uint32_t kInGameStateUpdateGlobal  = 0x0338de21u; // uint8_t g_bInGameStateUpdate
inline constexpr uint32_t kRecordRngHistoryGlobal   = 0x0338de22u; // uint8_t g_bRecordRandomHistory
inline constexpr uint32_t kLogRngGlobal             = 0x0338de23u; // uint8_t g_bLogRandom
inline constexpr uint32_t kLogRngCallsGlobal        = 0x0338e1b8u; // uint8_t g_bLogRngCalls (checked @ 0x01c3590f)
inline constexpr uint32_t kS4M4LogFileStr           = 0x0252d4f8u; // "C:\\mnt\\gsg\\stellaris\\...\\gamestate.cpp"
inline constexpr uint32_t kS4M4LogFmtStr            = 0x0252da90u; // "UpdateShipParallel, created %d random values, last one is %d"
inline constexpr uint32_t kModifierDbPtrGlobal      = 0x02a35d20u; // CModifierDatabase*
inline constexpr uint32_t kPredVtable3391           = 0x025b9a38u; // vtable for order predicate passed to 0x00d820d0
inline constexpr uint32_t kVtablePdxArrayU32        = 0x024dd310u; // CPdxArray<uint32_t> vtable
inline constexpr uint32_t kVtablePdxArrayTarget1    = 0x0252cbe8u; // CPdxArray<STargetInfo64> vtable
inline constexpr uint32_t kVtablePdxArrayTarget2    = 0x0252cbc8u; // CPdxArray<STargetAttr64> vtable

} // namespace s4_micro_rva

// ============================================================================
// Verification Descriptor Table (for mt/verify_all.py & test_s4_micro.cpp)
// ============================================================================
struct S4MicroHookVerifyEntry {
    const char*    name;
    uint32_t       rva;
    const uint8_t* expected_bytes;
    size_t         len;
    bool           is_code_patch;
};

size_t get_s4_micro_verify_table(const S4MicroHookVerifyEntry** out_entries);

// ============================================================================
// Pure Mathematical & Core Building Blocks (exposed for exact unit tests)
// ============================================================================

inline constexpr int64_t kS4FixedScale      = 100000LL;
inline constexpr int64_t kS4FixedPiHalfMax  = 157080LL; // 0x26598
inline constexpr int64_t kS4FixedTwoPiMod   = 628319LL; // 0x9965f
inline constexpr int64_t kS4FixedPiFold     = 314159LL; // 0x4cb2f
inline constexpr int64_t kS4FixedPiWrap     = 314200LL; // 0x4cb58
inline constexpr size_t  kS4SinLutSize      = 157081u;

// Exact Stellaris stateless counter-PRNG matching 0x01c358b0 bit-for-bit.
uint32_t s4_crandom_eval_exact(uint32_t seed, uint32_t counter);

// Exact Stellaris MurmurHash3_x86_32 (seed=0) over uint32_t array matching 0x01cfdab0 bit-for-bit.
uint32_t s4_murmur3_u32_exact(const uint32_t* data, int32_t count);

// Exact fixed-point multiply, divide, isqrt, sin/cos LUT, angle step, FNV-1a & Robin-Hood probe.
int64_t  s4m_fixed_mul_exact(int64_t a, int64_t b);
int64_t  s4_fixed_div_exact(int64_t num, int64_t den);
int64_t  s4_sin_quarter_taylor_exact(int64_t x);
void     s4_build_sin_quarter_lut(int32_t* out_lut);
int64_t  s4_fixed_sin_lut(int64_t angle, const int32_t* lut);
int64_t  s4_fixed_cos_lut(int64_t angle, const int32_t* lut);
int64_t  s4_isqrt64_exact(int64_t n);
int64_t  s4_compute_angle_step_exact(int64_t target_angle, int64_t cur_angle, int64_t max_turn,
                                     int64_t two_pi, int64_t turn_divisor);
uint32_t s4m_fnv1a_u32(uint32_t key);
const uint8_t* s4_probe_fleet_combat_map(const uint8_t* map_hdr, uint32_t fleet_id);

// Single-pass AVX2 (with scalar fallback) scan for hangar modifier IDs 0x1bf, 0x1c0, 0x1c1.
// `vals_stride16` points to `[mods + 0x38]` where entry k's int64 value is at byte offset k * 16.
struct S4HangarModResult {
    int64_t val_1bf   = 0;
    int64_t val_1c0   = 0;
    int64_t val_1c1   = 0;
    bool    found_1bf = false;
    bool    found_1c0 = false;
    bool    found_1c1 = false;
};

S4HangarModResult s4_scan_hangar_mods_avx2(const uint32_t* ids, const uint8_t* vals_stride16, int32_t count);
S4HangarModResult s4_scan_hangar_mods_scalar(const uint32_t* ids, const uint8_t* vals_stride16, int32_t count);

// Exact non-combat CHangar::MicroUpdate arithmetic matching 0x0072e280 + 0x00bbdf40 bit-for-bit.
struct S4HangarUpdateParams {
    int32_t base_count        = 0;     // [tmpl + 0x1170]
    int64_t base_regen        = 0;     // [tmpl + 0x1178]
    int64_t max_cooldown      = 0;     // [tmpl + 0x1180]
    int64_t min_count_mult    = 0;     // [mod_db + 0x13550]
    bool    clamp_1bf         = false; // ([mod_db + 0x133f8] >> 5) & 1
    bool    clamp_1c0         = false; // ([mod_db + 0x134a8] >> 5) & 1
    bool    clamp_1c1         = false; // ([mod_db + 0x13558] >> 5) & 1
    int64_t cur_craft         = 0;     // [hangar + 0x20]
    int64_t cur_cooldown      = 0;     // [hangar + 0x28]
};

void s4_compute_hangar_update_exact(const S4HangarUpdateParams& p,
                                    const S4HangarModResult& mods,
                                    int64_t* out_craft,
                                    int64_t* out_cooldown);

// ============================================================================
// Telemetry Snapshot (aggregated from zero-contention 128B-padded per-thread slots)
// ============================================================================
struct S4MicroStatsSnapshot {
    bool     enabled                  = false;
    bool     installed                = false;
    uint32_t hooks_ok                 = 0;
    uint32_t hooks_failed             = 0;
    uint32_t worker_threads           = 0;
    bool     has_avx2                 = false;
    bool     feat_fleetmove           = false;
    bool     feat_aura                = false;
    bool     feat_shipptr             = false;
    bool     feat_shippar             = false;
    bool     feat_combat              = false;
    bool     feat_hangar              = false;
    // S4M1: FleetMoveMgr
    uint64_t m1_calls                 = 0;
    uint64_t m1_f1_fast_idle          = 0;
    uint64_t m1_f1_fallback_order     = 0;
    uint64_t m1_f2_fast_skip          = 0;
    uint64_t m1_f2_active             = 0;
    uint64_t m1_f3_skipped_idle       = 0;
    uint64_t m1_f3_ran                = 0;
    uint64_t m1_f4_stationary_zerowr  = 0;
    uint64_t m1_f4_moving             = 0;
    uint64_t m1_f4_combat             = 0;
    uint64_t m1_f5_dirty_copyback     = 0;
    // S4M2: ShipAuraMgr
    uint64_t m2_calls                 = 0;
    uint64_t m2_fleets_hashed         = 0;
    uint64_t m2_fleets_changed        = 0;
    uint64_t m2_p2_skipped_empty      = 0;
    uint64_t m2_p2_ships_applied      = 0;
    // S4M3: Parallel ShipPtr Build
    uint64_t m3_calls                 = 0;
    uint64_t m3_ships_resolved        = 0;
    // S4M4: O(1) Counter-PRNG UpdateShipParallel
    uint64_t m4_calls                 = 0;
    uint64_t m4_rng_o1_skipped        = 0;
    uint64_t m4_ships_combat_ran      = 0;
    uint64_t m4_fallbacks             = 0;
    // S4M5: CombatPar + Early-Out CombatSerial
    uint64_t m5_par_calls             = 0;
    uint64_t m5_par_skipped_inactive  = 0;
    uint64_t m5_par_ran               = 0;
    uint64_t m5_serial_calls          = 0;
    uint64_t m5_serial_skipped_noop   = 0;
    uint64_t m5_serial_ran            = 0;
    // S4M6: AVX2 Hangar
    uint64_t m6_hangar_fast           = 0;
    uint64_t m6_hangar_unchanged      = 0;
    uint64_t m6_hangar_combat_fb      = 0;
    // Live shadow verification counters
    uint64_t verify_checked           = 0;
    uint64_t verify_mismatches        = 0;
};

S4MicroStatsSnapshot get_opt_s4_micro_stats();

// ============================================================================
// Stage 4 Module Entry Points (matches mt/src/mt_module.h)
// ============================================================================
OptModuleResult init_opt_s4_micro(const MtContext& ctx);
void            shutdown_opt_s4_micro(bool process_terminating);
void            append_opt_s4_micro_json(char* buf, size_t buf_cap, size_t* pos);

} // namespace mts
