#pragma once

#include "mt_module.h"

#include <cstddef>
#include <cstdint>

namespace mts {

// ============================================================================
// Audited Stellaris Corona Borealis v4.6.1 (25d2) MicroUpdate RVAs
// (ImageBase 0x140000000; 0 collisions with 52 Stage-3A + 10 opt_daily + 6 opt_ai sites)
// ============================================================================
namespace micro_rva {

// --- 9 Reserved Hook / Patch Targets ---
// M1: Parallel + Prefetched ShipMicroSerial loop inside CGameState::MicroUpdate
inline constexpr uint32_t kMicroShipSerialPatch      = 0x002ef40cu; // 15B mid-fn patch -> resumes at 0x002ef4f7
inline constexpr uint32_t kMicroShipSerialResume     = 0x002ef4f7u;

// M2: CFixedPoint::Sin_QuarterTurn LUT + hardware sqrtsd MoveTowardsFormationPosition + CopyBack
inline constexpr uint32_t kSinQuarterTurn            = 0x01d03ec0u; // 5B detour, pdata=True
inline constexpr uint32_t kMoveTowardsFormationPos   = 0x00db9140u; // 5B detour, pdata=True (1 caller: 0x00db9b4f)
inline constexpr uint32_t kFleetMoveShipCopyBack     = 0x00f4e900u; // 5B detour, pdata=True

// M3: Zero-Copy + In-Combat Pre-Filter UpdateShipParallel_Range
inline constexpr uint32_t kUpdateShipParallelRange   = 0x002ee140u; // 5B detour, pdata=True

// M4: Sparse g_FleetCombatBuffMap (Phase 4) + Zero-Copy Missile/StrikeCraft Loop (Phase 9)
inline constexpr uint32_t kMicroPhase4Patch          = 0x002eef13u; // 24B mid-fn patch -> resumes at 0x002ef1ea
inline constexpr uint32_t kMicroPhase4Resume         = 0x002ef1eau;
inline constexpr uint32_t kMicroPhase9Patch          = 0x002ef50au; // 17B mid-fn patch -> resumes at 0x002efa37
inline constexpr uint32_t kMicroPhase9Resume         = 0x002efa37u;

// M5: Fast FleetMove_SerialPost + Fast ShipAura_Phase1_Body
inline constexpr uint32_t kFleetMoveSerialPost       = 0x00f51000u; // 5B detour, pdata=True
inline constexpr uint32_t kShipAuraPhase1Body        = 0x00ead670u; // 5B detour, pdata=True

// --- Audited Internal Stellaris Helpers (called directly, NEVER hooked) ---
inline constexpr uint32_t kShipMicroSerial           = 0x00db5700u; // CShip::MicroUpdateSerial(CShip*)
inline constexpr uint32_t kShipMicroParallelBody     = 0x00db53a0u; // CShip::MicroUpdateParallel(CShip*, uint32_t rng, const SCombatTargetCache*)
inline constexpr uint32_t kHangarMicroUpdate         = 0x0072e280u; // CHangar::MicroUpdate(CHangar*, const SHangarCtx*)
inline constexpr uint32_t kBuildCombatTargetCache    = 0x00bb01b0u; // BuildCombatTargetCache(SCombatTargetCache* out, CFleet*)
inline constexpr uint32_t kFleetMicroCombatOrders    = 0x00d774e0u; // CFleet::MicroUpdateCombatAndOrders(CFleet*, const SCombatTargetCache*)
inline constexpr uint32_t kCombatMapInsert           = 0x00363850u; // g_FleetCombatBuffMap::Insert(dummy, out, hash, key*, val*)
inline constexpr uint32_t kCombatCacheMoveAssign     = 0x0034ea00u; // SCombatTargetCache::operator=(SCombatTargetCache&&)
inline constexpr uint32_t kCombatCacheDtor           = 0x002ee690u; // SCombatTargetCache::~SCombatTargetCache()
inline constexpr uint32_t kStrikeCraftMicroUpdate    = 0x0091d070u; // CStrikeCraftManager::MicroUpdate(mgr*)
inline constexpr uint32_t kMissileMicroUpdateSerial  = 0x008e7e20u; // CMissileManager::MicroUpdateSerial(mgr*, const SCombatTargetCache*)
inline constexpr uint32_t kGetDebugTracker           = 0x01d02bb0u; // CPdxDebugTracker::Get()
inline constexpr uint32_t kGetDebugThreadSlot        = 0x01d01d90u; // CPdxDebugTracker::GetThreadSlot(tracker*)
inline constexpr uint32_t kCoordGetGalacticObject    = 0x003e1060u; // CCoordinate::GetGalacticObject(coord*)
inline constexpr uint32_t kCoordUpdateZ              = 0x003e14b0u; // CCoordinate::UpdateZ(coord*)
inline constexpr uint32_t kFixedAtan2                = 0x01d06cc0u; // CFixedPoint::Atan2(out*, y*, x*)
inline constexpr uint32_t kFleetIsInactive           = 0x00d90aa0u; // CFleet::IsInactiveOrDead(CFleet*)
inline constexpr uint32_t kFleetHasArrivedOrbit      = 0x00f4c5c0u; // CFleetMove::HasArrivedAtOrbit(CFleetMove*)
inline constexpr uint32_t kDefaultMoveTempCtor       = 0x00f4dcb0u; // SMoveTemp::SMoveTemp(void*)
inline constexpr uint32_t kAssignMoveTemp            = 0x00f511f0u; // SMoveTemp::operator=(dst*, src*)
inline constexpr uint32_t kPdxArrayU32Insert         = 0x003581f0u; // CPdxArray<uint32_t>::Insert(arr*, idx, val*)
inline constexpr uint32_t kShipGetOwner              = 0x00dbcc60u; // CShip::GetOwner(CShip*)
inline constexpr uint32_t kCountryIsHostileTo        = 0x007d1850u; // CCountry::IsHostileTo(c1*, c2*)
inline constexpr uint32_t kCountryIsAlliedOrFriendly = 0x007e7110u; // CCountry::IsFriendlyTo(c1*, c2*, bool)

// --- Audited Globals & Vtables ---
inline constexpr uint32_t kFleetPoolPtr              = 0x0334a9a0u; // CEntityPool<CFleet>*
inline constexpr uint32_t kNullFleetPtr              = 0x0334af28u; // CFleet* null sentinel
inline constexpr uint32_t kShipPoolPtr               = 0x0334cfd0u; // CEntityPool<CShip>*
inline constexpr uint32_t kNullShipPtr               = 0x0334b5a8u; // CShip* null sentinel
inline constexpr uint32_t kCountryPoolPtr            = 0x0334cfc8u; // CEntityPool<CCountry>*
inline constexpr uint32_t kNullCountryPtr            = 0x0334af20u; // CCountry* null sentinel
inline constexpr uint32_t kGalObjPoolPtr             = 0x0334d190u; // CEntityPool<CGalacticObject>*
inline constexpr uint32_t kNullGalObjPtr             = 0x0334c978u; // CGalacticObject* null sentinel
inline constexpr uint32_t kStaticFleetHandleArr      = 0x02a28828u; // CPdxArray<uint32_t> (+0x08 data @ 0x02a28830, +0x14 size @ 0x02a2883c)
inline constexpr uint32_t kStaticShipPtrArr          = 0x02a287f8u; // CPdxArray<CShip*>   (+0x08 data @ 0x02a28800, +0x14 size @ 0x02a2880c)
inline constexpr uint32_t kFleetCombatBuffMap        = 0x03738e90u; // Robin-Hood hash map (+0x08 buckets @ 0x03738e98, +0x10 count @ 0x03738ea0, +0x14 mask @ 0x03738ea4, +0x18 max_psl @ 0x03738ea8)
inline constexpr uint32_t kFixedTwoPiGlobal          = 0x0335a058u; // int64_t 2*pi fixed point
inline constexpr uint32_t kTurnRateDivisorGlobal     = 0x0338abe8u; // int64_t turn smooth divisor
inline constexpr uint32_t kInstantSnapFlagGlobal     = 0x02a361d7u; // uint8_t instant ship snap debug flag
inline constexpr uint32_t kVtablePdxArrayU32         = 0x024dd310u; // CPdxArray<uint32_t> vtable
inline constexpr uint32_t kVtablePdxArrayTarget1     = 0x0252cbe8u; // CPdxArray<STargetInfo64> vtable
inline constexpr uint32_t kVtablePdxArrayTarget2     = 0x0252cbc8u; // CPdxArray<STargetAttr64> vtable

} // namespace micro_rva

// ============================================================================
// Verification Descriptor Table (for mt/verify_all.py & test_micro.cpp)
// ============================================================================
struct MicroHookVerifyEntry {
    const char*    name;
    uint32_t       rva;
    const uint8_t* expected_bytes;
    size_t         len;
    bool           is_code_patch;
};

size_t get_micro_verify_table(const MicroHookVerifyEntry** out_entries);

// ============================================================================
// Pure Mathematical & Core Building Blocks (exposed for exact unit tests)
// ============================================================================

inline constexpr int64_t  kFixedScale         = 100000LL;
inline constexpr int64_t  kFixedPiHalfMax     = 157080LL; // 0x26598
inline constexpr int64_t  kFixedTwoPiMod      = 628319LL; // 0x9965f
inline constexpr int64_t  kFixedPiFold        = 314159LL; // 0x4cb2f
inline constexpr int64_t  kFixedPiWrap        = 314200LL; // 0x4cb58
inline constexpr size_t   kSinLutSize         = 157081u;

// Exact Stellaris CFixedPoint multiply (identical to 0x01d03f3f / 0x003e1540, including overflow split).
int64_t fixed_mul_exact(int64_t a, int64_t b);

// Exact Stellaris CFixedPoint divide (identical to 0x003e1705 / 0x003a9820, including 0xFFFFFFFF div-by-0 & overflow split).
int64_t fixed_div_exact(int64_t num, int64_t den);

// Exact 3-term fixed-point Taylor series matching Stellaris 0x01d03ec0 bit-for-bit.
int64_t sin_quarter_taylor_exact(int64_t x);

// Populate the 157,081-entry quarter-turn sine LUT (0..157080).
void build_sin_quarter_lut(int32_t* out_lut);

// O(1) exact Sin/Cos matching Stellaris 0x01d04090 / 0x01d04140 bit-for-bit using `lut[0..157080]`.
int64_t fixed_sin_lut(int64_t angle, const int32_t* lut);
int64_t fixed_cos_lut(int64_t angle, const int32_t* lut);

// Exact O(1) integer square root matching Stellaris's Newton-Raphson idiv loop bit-for-bit
// (returns n for n <= 1; returns floor(sqrt(n)) for all n >= 2).
int64_t isqrt64_exact(int64_t n);

// Exact angle delta matching Stellaris 0x00db8f20 bit-for-bit.
int64_t compute_angle_step_exact(int64_t target_angle, int64_t cur_angle, int64_t max_turn,
                                 int64_t two_pi, int64_t turn_divisor);

// Exact FNV-1a 32-bit hash matching Stellaris 0x002ef07d / 0x003516c0.
uint32_t fnv1a_u32(uint32_t key);

// Robin-Hood hash map probe matching Stellaris 0x002ee1e3 / 0x003516c0.
// Returns pointer to value (bucket + 0x10) on hit, or nullptr on miss.
const uint8_t* probe_fleet_combat_map(const uint8_t* map_hdr, uint32_t fleet_id);

// Exact Stellaris CCombatTargetCache raw layout (0xB0 bytes).
struct alignas(8) CombatTargetCacheRaw {
    uint8_t raw[0xB0];
};
static_assert(sizeof(CombatTargetCacheRaw) == 0xB0, "CombatTargetCacheRaw must be 0xB0 bytes");

// ============================================================================
// Telemetry Snapshot
// ============================================================================
struct MicroStatsSnapshot {
    bool     enabled                  = false;
    bool     installed                = false;
    uint32_t hooks_ok                 = 0;
    uint32_t hooks_failed             = 0;
    uint32_t worker_threads           = 0;
    bool     feat_shipserial          = false;
    bool     feat_move                = false;
    bool     feat_shippar             = false;
    bool     feat_map                 = false;
    bool     feat_aura                = false;
    uint64_t m1_calls                 = 0;
    uint64_t m1_ships_parallel        = 0;
    uint64_t m1_ships_serial          = 0;
    uint64_t m1_hangars_parallel      = 0;
    uint64_t m2_sin_lut_hits          = 0;
    uint64_t m2_sin_fallbacks         = 0;
    uint64_t m2_move_calls            = 0;
    uint64_t m2_move_stationary_clean = 0;
    uint64_t m2_move_near             = 0;
    uint64_t m2_move_far              = 0;
    uint64_t m2_copyback_calls        = 0;
    uint64_t m3_shippar_ranges        = 0;
    uint64_t m3_ships_skipped_ooc     = 0;
    uint64_t m3_ships_combat_zerocopy = 0;
    uint64_t m4_phase4_calls          = 0;
    uint64_t m4_phase4_noncombat_skip = 0;
    uint64_t m4_phase4_combat_insert  = 0;
    uint64_t m4_phase9_calls          = 0;
    uint64_t m4_phase9_missiles_run   = 0;
    uint64_t m4_phase9_strikecraft    = 0;
    uint64_t m5_post_calls            = 0;
    uint64_t m5_post_fast_idle        = 0;
    uint64_t m5_post_fast_steady      = 0;
    uint64_t m5_post_fallback         = 0;
    uint64_t m5_aura_calls            = 0;
    uint64_t verify_sin_mismatches    = 0;
    uint64_t verify_move_checked      = 0;
    uint64_t verify_move_mismatches   = 0;
};

MicroStatsSnapshot get_opt_micro_stats();

// ============================================================================
// Stage 3B Module Entry Points (for dllmain.cpp / mt_module.h)
// ============================================================================
OptModuleResult init_opt_micro(const MtContext& ctx);
void            shutdown_opt_micro(bool process_terminating);
void            append_opt_micro_json(char* buf, size_t buf_cap, size_t* pos);

} // namespace mts
