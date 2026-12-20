#pragma once

#include "mt_module.h"

#include <cstddef>
#include <cstdint>

namespace mts {

// ============================================================================
// Audited Stellaris Corona Borealis v4.6.2 (9281) MicroUpdate RVAs
// (ImageBase 0x140000000; 0 collisions with 52 Stage-3A + 10 opt_daily + 6 opt_ai sites)
// ============================================================================
namespace micro_rva {

// --- 9 Reserved Hook / Patch Targets ---
// M1: Parallel + Prefetched ShipMicroSerial loop inside CGameState::MicroUpdate
inline constexpr uint32_t kMicroShipSerialPatch      = 0x002f00ccu; // 15B mid-fn patch -> resumes at 0x002f01b7
inline constexpr uint32_t kMicroShipSerialResume     = 0x002f01b7u;

// M2: CFixedPoint::Sin_QuarterTurn LUT + hardware sqrtsd MoveTowardsFormationPosition + CopyBack
inline constexpr uint32_t kSinQuarterTurn            = 0x01d0cbf0u; // 5B detour, pdata=True
inline constexpr uint32_t kMoveTowardsFormationPos   = 0x00dc0740u; // 5B detour, pdata=True (1 caller: 0x00dc114f)
inline constexpr uint32_t kFleetMoveShipCopyBack     = 0x00f55a90u; // 5B detour, pdata=True

// M3: Zero-Copy + In-Combat Pre-Filter UpdateShipParallel_Range
inline constexpr uint32_t kUpdateShipParallelRange   = 0x002eee00u; // 5B detour, pdata=True

// M4: Sparse g_FleetCombatBuffMap (Phase 4) + Zero-Copy Missile/StrikeCraft Loop (Phase 9)
inline constexpr uint32_t kMicroPhase4Patch          = 0x002efbd3u; // 24B mid-fn patch -> resumes at 0x002efeaa
inline constexpr uint32_t kMicroPhase4Resume         = 0x002efeaau;
inline constexpr uint32_t kMicroPhase9Patch          = 0x002f01cau; // 17B mid-fn patch -> resumes at 0x002f06f7
inline constexpr uint32_t kMicroPhase9Resume         = 0x002f06f7u;

// M5: Fast FleetMove_SerialPost + Fast ShipAura_Phase1_Body
inline constexpr uint32_t kFleetMoveSerialPost       = 0x00f58190u; // 5B detour, pdata=True
inline constexpr uint32_t kShipAuraPhase1Body        = 0x00eb4910u; // 5B detour, pdata=True

// --- Audited Internal Stellaris Helpers (called directly, NEVER hooked) ---
inline constexpr uint32_t kShipMicroSerial           = 0x00dbcd00u; // CShip::MicroUpdateSerial(CShip*)
inline constexpr uint32_t kShipMicroParallelBody     = 0x00dbc9a0u; // CShip::MicroUpdateParallel(CShip*, uint32_t rng, const SCombatTargetCache*)
inline constexpr uint32_t kHangarMicroUpdate         = 0x0072ffd0u; // CHangar::MicroUpdate(CHangar*, const SHangarCtx*)
inline constexpr uint32_t kBuildCombatTargetCache    = 0x00bb60b0u; // BuildCombatTargetCache(SCombatTargetCache* out, CFleet*)
inline constexpr uint32_t kFleetMicroCombatOrders    = 0x00d7eaf0u; // CFleet::MicroUpdateCombatAndOrders(CFleet*, const SCombatTargetCache*)
inline constexpr uint32_t kCombatMapInsert           = 0x00364800u; // g_FleetCombatBuffMap::Insert(dummy, out, hash, key*, val*)
inline constexpr uint32_t kCombatCacheMoveAssign     = 0x0034f9b0u; // SCombatTargetCache::operator=(SCombatTargetCache&&)
inline constexpr uint32_t kCombatCacheDtor           = 0x002ef350u; // SCombatTargetCache::~SCombatTargetCache()
inline constexpr uint32_t kStrikeCraftMicroUpdate    = 0x00921120u; // CStrikeCraftManager::MicroUpdate(mgr*)
inline constexpr uint32_t kMissileMicroUpdateSerial  = 0x008ebb90u; // CMissileManager::MicroUpdateSerial(mgr*, const SCombatTargetCache*)
inline constexpr uint32_t kGetDebugTracker           = 0x01d0b8e0u; // CPdxDebugTracker::Get()
inline constexpr uint32_t kGetDebugThreadSlot        = 0x01d0aac0u; // CPdxDebugTracker::GetThreadSlot(tracker*)
inline constexpr uint32_t kCoordGetGalacticObject    = 0x003e1d40u; // CCoordinate::GetGalacticObject(coord*)
inline constexpr uint32_t kCoordUpdateZ              = 0x003e2190u; // CCoordinate::UpdateZ(coord*)
inline constexpr uint32_t kFixedAtan2                = 0x01d0fd00u; // CFixedPoint::Atan2(out*, y*, x*)
inline constexpr uint32_t kFleetIsInactive           = 0x00d980c0u; // CFleet::IsInactiveOrDead(CFleet*)
inline constexpr uint32_t kFleetHasArrivedOrbit      = 0x00f53750u; // CFleetMove::HasArrivedAtOrbit(CFleetMove*)
inline constexpr uint32_t kDefaultMoveTempCtor       = 0x00f54e40u; // SMoveTemp::SMoveTemp(void*)
inline constexpr uint32_t kAssignMoveTemp            = 0x00f58380u; // SMoveTemp::operator=(dst*, src*)
inline constexpr uint32_t kPdxArrayU32Insert         = 0x003591a0u; // CPdxArray<uint32_t>::Insert(arr*, idx, val*)
inline constexpr uint32_t kShipGetOwner              = 0x00dc4260u; // CShip::GetOwner(CShip*)
inline constexpr uint32_t kCountryIsHostileTo        = 0x007d4460u; // CCountry::IsHostileTo(c1*, c2*)
inline constexpr uint32_t kCountryIsAlliedOrFriendly = 0x007e9d20u; // CCountry::IsFriendlyTo(c1*, c2*, bool)

// --- Audited Globals & Vtables ---
inline constexpr uint32_t kFleetPoolPtr              = 0x03357ba0u; // CEntityPool<CFleet>*
inline constexpr uint32_t kNullFleetPtr              = 0x03358130u; // CFleet* null sentinel
inline constexpr uint32_t kShipPoolPtr               = 0x0335a1c8u; // CEntityPool<CShip>*
inline constexpr uint32_t kNullShipPtr               = 0x033587a8u; // CShip* null sentinel
inline constexpr uint32_t kCountryPoolPtr            = 0x0335a1e8u; // CEntityPool<CCountry>*
inline constexpr uint32_t kNullCountryPtr            = 0x03358118u; // CCountry* null sentinel
inline constexpr uint32_t kGalObjPoolPtr             = 0x0335a398u; // CEntityPool<CGalacticObject>*
inline constexpr uint32_t kNullGalObjPtr             = 0x03359b80u; // CGalacticObject* null sentinel
inline constexpr uint32_t kStaticFleetHandleArr      = 0x02a35828u; // CPdxArray<uint32_t> (+0x08 data @ 0x02a35830, +0x14 size @ 0x02a3583c)
inline constexpr uint32_t kStaticShipPtrArr          = 0x02a357f8u; // CPdxArray<CShip*, int> (vtable 0x024e82c8, 24B; read via mts::sdk::PdxArrayConstView)
inline constexpr uint32_t kFleetCombatBuffMap        = 0x03747140u; // Robin-Hood hash map (+0x08 buckets @ 0x03747148, +0x10 count @ 0x03747150, +0x14 mask @ 0x03747154, +0x18 max_psl @ 0x03747158)
inline constexpr uint32_t kFixedTwoPiGlobal          = 0x03367260u; // int64_t 2*pi fixed point
inline constexpr uint32_t kTurnRateDivisorGlobal     = 0x03397e08u; // int64_t turn smooth divisor
inline constexpr uint32_t kInstantSnapFlagGlobal     = 0x02a43207u; // uint8_t instant ship snap debug flag
inline constexpr uint32_t kVtablePdxArrayU32         = 0x024e8370u; // CPdxArray<uint32_t> vtable
inline constexpr uint32_t kVtablePdxArrayTarget1     = 0x02537f10u; // CPdxArray<STargetInfo64> vtable
inline constexpr uint32_t kVtablePdxArrayTarget2     = 0x02537ef0u; // CPdxArray<STargetAttr64> vtable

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

// Exact Stellaris CFixedPoint multiply (identical to 0x01d0cc6f / 0x003e2220, including overflow split).
int64_t fixed_mul_exact(int64_t a, int64_t b);

// Exact Stellaris CFixedPoint divide (identical to 0x003e23e5 / 0x003aa710, including 0xFFFFFFFF div-by-0 & overflow split).
int64_t fixed_div_exact(int64_t num, int64_t den);

// Exact 3-term fixed-point Taylor series matching Stellaris 0x01d0cbf0 bit-for-bit.
int64_t sin_quarter_taylor_exact(int64_t x);

// Populate the 157,081-entry quarter-turn sine LUT (0..157080).
void build_sin_quarter_lut(int32_t* out_lut);

// O(1) exact Sin/Cos matching Stellaris 0x01d0cdc0 / 0x01d0ce70 bit-for-bit using `lut[0..157080]`.
int64_t fixed_sin_lut(int64_t angle, const int32_t* lut);
int64_t fixed_cos_lut(int64_t angle, const int32_t* lut);

// Exact O(1) integer square root matching Stellaris's Newton-Raphson idiv loop bit-for-bit
// (returns n for n <= 1; returns floor(sqrt(n)) for all n >= 2).
int64_t isqrt64_exact(int64_t n);

// Exact angle delta matching Stellaris 0x00dc0520 bit-for-bit.
int64_t compute_angle_step_exact(int64_t target_angle, int64_t cur_angle, int64_t max_turn,
                                 int64_t two_pi, int64_t turn_divisor);

// Exact FNV-1a 32-bit hash matching Stellaris 0x002efd3d / 0x00352670.
uint32_t fnv1a_u32(uint32_t key);

// Robin-Hood hash map probe matching Stellaris 0x002eeea3 / 0x00352670.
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

// Hermetic unit-test entry points for Phase 3H entity handle views (`mt/test/test_micro.cpp`).
struct MicroPhase3HTestEnv {
    uintptr_t      exe_base               = 0;
    const int32_t* sin_lut                = nullptr;
    void*          (__fastcall* fn_get_debug_tracker)()                                                                                                  = nullptr;
    uint8_t*       (__fastcall* fn_get_debug_slot)(void* tracker)                                                                                        = nullptr;
    uint8_t*       (__fastcall* fn_coord_get_gal_obj)(const uint8_t* coord)                                                                              = nullptr;
    void           (__fastcall* fn_coord_update_z)(uint8_t* coord)                                                                                       = nullptr;
    int64_t*       (__fastcall* fn_fixed_atan2)(int64_t* out, const int64_t* y, const int64_t* x)                                                        = nullptr;
    void           (__fastcall* fn_ship_micro_par_body)(uint8_t* ship, uint32_t rng, const CombatTargetCacheRaw* cache)                                  = nullptr;
    CombatTargetCacheRaw* (__fastcall* fn_build_target_cache)(CombatTargetCacheRaw* out, uint8_t* fleet)                                                 = nullptr;
    void           (__fastcall* fn_fleet_micro_combat)(uint8_t* fleet, const CombatTargetCacheRaw* cache)                                                = nullptr;
    void*          (__fastcall* fn_combat_map_insert)(void* dummy, void* out_iter, uint32_t hash, const uint32_t* key, const CombatTargetCacheRaw* val)  = nullptr;
    void*          (__fastcall* fn_combat_cache_move)(void* dst, void* src)                                                                              = nullptr;
    void           (__fastcall* fn_combat_cache_dtor)(void* cache)                                                                                       = nullptr;
    void           (__fastcall* fn_strikecraft_micro)(uint8_t* sc_mgr)                                                                                   = nullptr;
    void           (__fastcall* fn_missile_micro)(uint8_t* missile_mgr, const CombatTargetCacheRaw* cache)                                               = nullptr;
};

void                        micro_test_configure_phase3h_env(const MicroPhase3HTestEnv* env) noexcept;
uint8_t*                    micro_test_resolve_fleet(uint32_t handle) noexcept;
uint8_t*                    micro_test_resolve_ship(uint32_t handle) noexcept;
uint8_t*                    micro_test_resolve_country(uint32_t handle) noexcept;
uint8_t*                    micro_test_resolve_gal_obj(uint32_t handle) noexcept;
void                        micro_test_move_towards_formation_core(uint8_t* ship, uint8_t* pos, int64_t* angle_ptr,
                                                                   int64_t* dir_ptr, int64_t* speed_ptr) noexcept;
void                        micro_test_update_ship_parallel_range(void* ctx, const int32_t* range) noexcept;
void                        micro_test_ship_aura_phase1(uint8_t* fleet, uint8_t* out) noexcept;
void                        micro_test_phase4_fast(int64_t fleet_count) noexcept;
void                        micro_test_phase9_fast(int64_t fleet_count) noexcept;
const CombatTargetCacheRaw* micro_test_get_empty_cache() noexcept;

} // namespace mts
