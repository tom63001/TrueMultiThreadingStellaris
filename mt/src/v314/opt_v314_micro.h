#pragma once

#include "../mt_module.h"

#include <cstddef>
#include <cstdint>

namespace mts::v314 {

// ============================================================================
// Stellaris Circinus v3.14.1592653 (b9c5) Unified MicroUpdate Module
// (ImageBase 0x140000000, TimeDateStamp 0x67e6baf7, SizeOfImage 0x03011000)
// ============================================================================
// Unifies all verified bit-exact Stage 3B (MTS_OPT_MICRO) and Stage 4
// (MTS_OPT_S4_MICRO) MicroUpdate optimizations for v3.14 (`0x001671a0`):
//
//   Stage 3B (MTS_OPT_MICRO):
//     - M1:  CShip::MicroUpdateSerial (0x00a5f260) single-pass fleet handle
//            resolution (eliminates duplicate pool lookup at 0x00a5f2eb) +
//            zero-write fast-skip when section_count <= 0, shield_delay <= 0,
//            and (flags & 4) == 0.
//     - M2a: CShip::MoveTowardsFormationPosition (0x00a5e9c0) O(1) zero-idiv
//            snap-to-formation fast path for dist_sq < 100,000,000 (10000^2),
//            eliminating vanilla's redundant 15-iteration 64-bit idiv Newton
//            isqrt loop on every in-formation ship in the galaxy.
//     - M5a: CFleetMove::SerialPost (0x00b520c0) pre-built const empty target +
//            zero-write skip on idle non-moving fleets (((flags >> 9) & 1) == 0),
//            eliminating per-fleet 256B stack memset + 0x00b4eea0 + 256B dirty RFO.
//
//   Stage 4 (MTS_OPT_S4_MICRO):
//     - S4M1: Persistent CCD0-pinned 8T CFleetMoveManager::MicroUpdate (0x00b4fc80)
//             across all 5 stages (eliminating 4x CPdxTaskPool mutex/WaitGroup
//             barriers + stack _alloca per sub-tick), zero-write stationary ship
//             fast-skip in Stage 4, and compact dirty-only Stage 5 CopyBack across
//             the exact 11 non-contiguous CShip kinematics fields.
//     - S4M2: Persistent CCD0-pinned 8T CShipAuraManager::MicroUpdate (0x00b3c0b0)
//             eliminating per-sub-tick stack VLA + std::rotate heap churn +
//             CPdxTaskPool barrier contention, plus empty-fleet fast-skip.
//     - S4M6: CShipSection::MicroUpdate (0x004c65b0) fast non-combat ([ctx+0x10]==0)
//             no-hangar early-out + zero-write skip when hangars are already at max
//             strike craft (base_count * 100000) and max cooldown ([tmpl + 0xda0]).
//
//   Shadow Verification:
//     - MTS_MICRO_VERIFY=1 and MTS_S4_MICRO_VERIFY=1 compare optimized outputs live
//       against the original trampolines.
// ============================================================================

namespace micro_rva {

// --- 6 Hook Targets (all pdata=True, >=5B clean stolen prologues, 0 collisions) ---
inline constexpr uint32_t kShipMicroUpdateSerial    = 0x00a5f260u; // M1
inline constexpr uint32_t kShipMoveTowardsFormation = 0x00a5e9c0u; // M2a
inline constexpr uint32_t kFleetMoveSerialPost      = 0x00b520c0u; // M5a
inline constexpr uint32_t kFleetMoveMgrMicroUpdate  = 0x00b4fc80u; // S4M1
inline constexpr uint32_t kShipAuraMgrMicroUpdate   = 0x00b3c0b0u; // S4M2
inline constexpr uint32_t kShipSectionMicroUpdate   = 0x004c65b0u; // S4M6

// --- Audited Internal Game Helpers (called directly, NEVER hooked) ---
inline constexpr uint32_t kFleetMoveStage1Body      = 0x00b523e0u; // CFleetMove::MicroStage1(fm)
inline constexpr uint32_t kFleetMoveStage2Body      = 0x00b532e0u; // CFleetMove::MicroStage2(fm)
inline constexpr uint32_t kFleetMoveTargetInitEmpty = 0x00b4eea0u; // SFleetMoveTarget::InitEmpty(tgt)
inline constexpr uint32_t kFleetMoveTargetAssign    = 0x00b52230u; // SFleetMoveTarget::operator=(dst, src)
inline constexpr uint32_t kShipCombatMoveUpdate     = 0x00a5cda0u; // CShip::MoveCombat(...)
inline constexpr uint32_t kComputeAngleStep         = 0x00a5e8d0u; // ComputeAngleStep(&out, &tgt, &cur, &max_turn)
inline constexpr uint32_t kShipAuraUpdateFleet      = 0x00b3d4b0u; // CShipAuraManager::UpdateFleetAuras(fleet)
inline constexpr uint32_t kGetDebugTracker          = 0x01777280u; // CPdxDebugTracker::Get()
inline constexpr uint32_t kGetDebugThreadSlot       = 0x017762f0u; // CPdxDebugTracker::GetThreadSlot(tracker)
inline constexpr uint32_t kFlushDebugTracker        = 0x017768c0u; // CPdxDebugTracker::Flush(tracker)
inline constexpr uint32_t kDbgTrackerLog            = 0x01777470u; // CPdxDebugTracker::Log(file, line, fmt)

// --- Audited v3.14 Globals ---
inline constexpr uint32_t kSingleThreadFlagGlobal   = 0x02284760u; // int32_t (== 1 forces serial)
inline constexpr uint32_t kStaticShipPtrArr         = 0x022847d8u; // CPdxArray<CShip*> (+0x08 data, +0x14 size @ 0x022847ec)
inline constexpr uint32_t kActiveFleetMoveHandles   = 0x022847f0u; // CPdxArray<uint32_t> (+0x08 data, +0x14 size @ 0x02284804)
inline constexpr uint32_t kInParallelFlagGlobal     = 0x0228fa64u; // uint8_t
inline constexpr uint32_t kParallelPhaseMaskGlobal  = 0x0228fa68u; // uint32_t
inline constexpr uint32_t kInstantFormationSnapByte = 0x02290447u; // uint8_t checked at 0x00a5e9d7
inline constexpr uint32_t kFixedTwoPiGlobal         = 0x02b0c1c8u; // int64_t 2*pi fixed point
inline constexpr uint32_t kGameStatePtr             = 0x02c11998u;
inline constexpr uint32_t kSuppressAuraDbgLogByte   = 0x02c11994u;
inline constexpr uint32_t kAuraDbgFileStr           = 0x01e8a740u;
inline constexpr uint32_t kAuraDbgFmtStr            = 0x01e8a788u;
inline constexpr uint32_t kShipWarpFadeStepGlobal   = 0x02c11f00u; // int64_t warp fade step
inline constexpr uint32_t kHangarRegenMultGlobal    = 0x02c12060u; // int64_t combat hangar regen mult
inline constexpr uint32_t kFleetPoolPtr             = 0x02c11868u;
inline constexpr uint32_t kNullFleetPtr             = 0x02af24e8u;
inline constexpr uint32_t kShipDesignPoolPtr        = 0x02c11898u;
inline constexpr uint32_t kNullShipDesignPtr        = 0x02af23a0u;

// --- Verified v3.14 Struct Offsets ---
inline constexpr size_t   kGameStateActFleetsData   = 0x4a8u;
inline constexpr size_t   kGameStateActFleetsCount  = 0x4b4u;

inline constexpr size_t   kFleetHandleOff           = 0x20u;
inline constexpr size_t   kFleetShipCountOff        = 0x234u;
inline constexpr size_t   kFleetMoveSubObjOff       = 0x3e0u; // CFleetMove embedded at fleet + 0x3e0
inline constexpr size_t   kFleetCombatStateIntOff   = 0x684u;
inline constexpr size_t   kFleetCombatPtrOff        = 0x6f8u;
inline constexpr size_t   kFleetFlagsOff            = 0x1018u;

inline constexpr size_t   kFleetMoveFleetPtrOff     = 0x08u;
inline constexpr size_t   kFleetMovePendingTgtOff   = 0x188u; // 0x100B SFleetMoveTarget

inline constexpr size_t   kShipFlagsOff             = 0x48u;
inline constexpr size_t   kShipDesignHandleOff      = 0x4cu;
inline constexpr size_t   kShipFleetHandleOff       = 0xa8u;
inline constexpr size_t   kShipSectionsDataOff      = 0xc0u;
inline constexpr size_t   kShipSectionsCountOff     = 0xccu;
inline constexpr size_t   kShipFormTargetXOff       = 0xd8u;
inline constexpr size_t   kShipFormTargetYOff       = 0xe0u;
inline constexpr size_t   kShipFormTargetSysOff     = 0xe8u;
inline constexpr size_t   kShipFormTargetB0Off      = 0xecu;
inline constexpr size_t   kShipFormTargetB1Off      = 0xedu;
inline constexpr size_t   kShipFormTargetFltOff     = 0xf0u;

// Primary CShip kinematics block (+0x100..+0x140)
inline constexpr size_t   kShipPosXOff              = 0x100u;
inline constexpr size_t   kShipPosYOff              = 0x108u;
inline constexpr size_t   kShipPosSysOff            = 0x110u;
inline constexpr size_t   kShipPosB0Off             = 0x114u;
inline constexpr size_t   kShipPosB1Off             = 0x115u;
inline constexpr size_t   kShipPosFltOff            = 0x118u;
inline constexpr size_t   kShipSpeedOff             = 0x120u;
inline constexpr size_t   kShipVelXOff              = 0x128u;
inline constexpr size_t   kShipVelYOff              = 0x130u;
inline constexpr size_t   kShipHeadingOff           = 0x138u;
inline constexpr size_t   kShipCombatMoveStateOff   = 0x140u;
inline constexpr size_t   kShipFormTargetAngleOff   = 0x148u;
inline constexpr size_t   kShipShieldDelayOff       = 0x16cu;
inline constexpr size_t   kShipWarpStateOff         = 0x698u;

// Double-buffered CShip kinematics block (+0x988..+0x9c8) — note non-contiguous mapping!
inline constexpr size_t   kShipNextBaseOff          = 0x980u; // passed as rdx to 0x00a5e9c0 / 0x00a5cda0
inline constexpr size_t   kShipNextPosXOff          = 0x988u; // <-> +0x100
inline constexpr size_t   kShipNextPosYOff          = 0x990u; // <-> +0x108
inline constexpr size_t   kShipNextPosSysOff        = 0x998u; // <-> +0x110
inline constexpr size_t   kShipNextPosB0Off         = 0x99cu; // <-> +0x114
inline constexpr size_t   kShipNextPosB1Off         = 0x99du; // <-> +0x115
inline constexpr size_t   kShipNextPosFltOff        = 0x9a0u; // <-> +0x118
inline constexpr size_t   kShipNextSpeedOff         = 0x9a8u; // <-> +0x120
inline constexpr size_t   kShipNextHeadingOff       = 0x9b0u; // <-> +0x138 (!)
inline constexpr size_t   kShipNextVelXOff          = 0x9b8u; // <-> +0x128 (!)
inline constexpr size_t   kShipNextVelYOff          = 0x9c0u; // <-> +0x130 (!)
inline constexpr size_t   kShipNextCombatStateOff   = 0x9c8u; // <-> +0x140
inline constexpr size_t   kShipWarpFadeOff          = 0x9d0u;

inline constexpr size_t   kShipDesignHandleFieldOff = 0x10u;
inline constexpr size_t   kShipDesignSizeSubPtrOff  = 0x138u;
inline constexpr size_t   kShipDesignMaxTurnOff     = 0x500u;
inline constexpr size_t   kShipSizeImmobileByteOff  = 0x98u;

inline constexpr size_t   kSectionWeaponsDataOff    = 0x48u;
inline constexpr size_t   kSectionWeaponsCountOff   = 0x54u;
inline constexpr size_t   kSectionHangarsDataOff    = 0x60u;
inline constexpr size_t   kSectionHangarsCountOff   = 0x6cu;
inline constexpr size_t   kHangarTemplatePtrOff     = 0x08u;
inline constexpr size_t   kHangarCurCraftOff        = 0x20u;
inline constexpr size_t   kHangarCurCooldownOff     = 0x28u;
inline constexpr size_t   kHangarTmplBaseCountOff   = 0xd90u;
inline constexpr size_t   kHangarTmplBaseRegenOff   = 0xd98u;
inline constexpr size_t   kHangarTmplMaxCooldownOff = 0xda0u;

inline constexpr int64_t  kFixedPointOne            = 100000LL;    // 0x186a0
inline constexpr int64_t  kFixedPiWrap              = 314200LL;    // 0x4cb58
inline constexpr int64_t  kSnapDistSqThreshold      = 100000000LL; // 0x5f5e100 == 10000^2

} // namespace micro_rva

// ============================================================================
// Verification Table & Pure Standalone Building Blocks (for test_v314_daily_micro)
// ============================================================================

struct MicroHookVerifyEntry {
    const char*    name;
    uint32_t       rva;
    const uint8_t* expected_bytes;
    size_t         len;
    bool           is_code_patch;
};

size_t get_v314_micro_verify_table(const MicroHookVerifyEntry** out_entries) noexcept;

// Exact Stage 4 / Stage 5 11-field non-contiguous CShip kinematics copy helpers
// (exposed for unit testing exact field-by-field parity including +0x138 <-> +0x9b0).
void copy_ship_kinematics_forward_v314(uint8_t* ship_bytes) noexcept;
void copy_ship_kinematics_backward_v314(uint8_t* ship_bytes) noexcept;
bool is_ship_kinematics_synced_v314(const uint8_t* ship_bytes) noexcept;

// Exact non-combat hangar regeneration math matching 0x004c66a8..0x004c67ad bit-for-bit.
void step_noncombat_hangar_regen_v314(
    int32_t  base_count,
    int64_t  base_regen,
    int64_t  max_cooldown,
    int64_t* inout_cur_craft,
    int64_t* inout_cur_cooldown) noexcept;

struct MicroV314StatsSnapshot {
    bool     enabled                       = false;
    bool     installed                     = false;
    bool     s3b_enabled                   = false;
    bool     s4_enabled                    = false;
    uint32_t hooks_ok                      = 0;
    uint32_t hooks_failed                  = 0;
    uint32_t worker_threads                = 0;

    uint64_t m1_calls                      = 0;
    uint64_t m1_noop_skips                 = 0;

    uint64_t m2a_calls                     = 0;
    uint64_t m2a_snap_fast                 = 0;

    uint64_t m5a_calls                     = 0;
    uint64_t m5a_zero_write_skips          = 0;

    uint64_t s4m1_ticks                    = 0;
    uint64_t s4m1_fleets_processed         = 0;
    uint64_t s4m1_ships_stationary_skipped = 0;
    uint64_t s4m1_ships_dirty_copied       = 0;

    uint64_t s4m2_ticks                    = 0;
    uint64_t s4m2_fleets_dispatched        = 0;
    uint64_t s4m2_empty_fleets_skipped     = 0;

    uint64_t s4m6_calls                    = 0;
    uint64_t s4m6_no_hangar_fast           = 0;
    uint64_t s4m6_full_hangar_zero_write   = 0;

    uint64_t verify_checks                 = 0;
    uint64_t verify_mismatches             = 0;
};

MicroV314StatsSnapshot get_v314_micro_stats() noexcept;

// Phase 2D-2 unit-test entry points for typed win64_v314_b9c5 PdxRefDatabaseView resolvers
void* v314_micro_test_resolve_fleet(const uint8_t* pool, void* null_obj, uint32_t handle) noexcept;
void* v314_micro_test_resolve_ship_design(const uint8_t* pool, void* null_obj, uint32_t handle) noexcept;

// ============================================================================
// Exact Required Module Entry Points (namespace mts::v314)
// ============================================================================
OptModuleResult init_opt_micro(const MtContext& ctx);
void            shutdown_opt_micro(bool process_terminating);
void            append_opt_micro_json(char* buf, size_t buf_cap, size_t* pos);

} // namespace mts::v314
