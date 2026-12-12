#pragma once

#include "../mt_module.h"

#include <cstddef>
#include <cstdint>

namespace mts::v314 {

// ============================================================================
// Audited Stellaris Circinus v3.14.1592653 (b9c5) FastMath & ShipPar RVAs
// (ImageBase 0x140000000, TimeDateStamp 0x67e6baf7, SizeOfImage 0x03011000)
// ============================================================================
namespace fastmath_rva {

// --- 4 Hook Targets (all pdata=True, clean 5B stolen, 0 short branches/rets) ---
inline constexpr uint32_t kSinQuarterTurn           = 0x0177cc60u; // CFixedPoint::Sin_QuarterTurn(out*, in*)
inline constexpr uint32_t kSin                      = 0x0177cd90u; // CFixedPoint::Sin(in*, out*)
inline constexpr uint32_t kCos                      = 0x0177ce40u; // CFixedPoint::Cos(in*, out*)
inline constexpr uint32_t kUpdateShipParallel       = 0x00166f20u; // CGameState::UpdateShipParallel(gs*, chunks)

// --- Audited Internal Helpers (called directly, NEVER hooked) ---
inline constexpr uint32_t kShipMicroParallelBody    = 0x00a5bba0u; // CShip::MicroUpdateParallel(CShip*, uint32_t rng)
inline constexpr uint32_t kGetDebugTracker          = 0x01777280u; // CPdxDebugTracker::Get()
inline constexpr uint32_t kFlushDebugTracker        = 0x017768c0u; // CPdxDebugTracker::Flush(tracker*)
inline constexpr uint32_t kDbgTrackerLog            = 0x01777470u; // CPdxDebugTracker::Log(file, line, fmt, ...)
inline constexpr uint32_t kCRandomGenerateBatch     = 0x0166f5a0u; // CRandom::GenerateBatch(file, line, out, count)
inline constexpr uint32_t kComputeAngleStep         = 0x00a5e8d0u; // ComputeAngleStep(out*, tgt*, cur*, max_turn*) [leaf]
inline constexpr uint32_t kFixedSqrtApprox          = 0x0177ca60u; // CFixedPoint::Sqrt(in*, out*) [1% rel tol Newton, NOT hooked]

// --- Audited Globals ---
inline constexpr uint32_t kFleetPoolPtr             = 0x02c11868u; // CEntityPool<CFleet>* (stride=16, handle @ +0x20)
inline constexpr uint32_t kNullFleetPtr             = 0x02af24e8u; // CFleet* null sentinel
inline constexpr uint32_t kStaticShipPtrArr         = 0x022847d8u; // CPdxArray<CShip*> (+0x08 data @ 0x022847e0, +0x14 size @ 0x022847ec)
inline constexpr uint32_t kSingleThreadFlagGlobal   = 0x02284760u; // int32_t g_nThreadOverride (==1 forces serial)
inline constexpr uint32_t kInParallelFlagGlobal     = 0x0228fa64u; // uint8_t g_bInParallelBlock
inline constexpr uint32_t kRngCounterGlobal         = 0x02b0c098u; // uint32_t g_rng_counter
inline constexpr uint32_t kRngSeedGlobal            = 0x02b0c09cu; // uint32_t g_rng_seed
inline constexpr uint32_t kRngCounterShadowGlobal   = 0x02c17bb4u; // uint32_t g_rng_counter_shadow
inline constexpr uint32_t kRecordRngHistoryGlobal   = 0x02c17c40u; // uint8_t g_bRecordRandomHistory
inline constexpr uint32_t kLogRngGlobal             = 0x02c17c41u; // uint8_t g_bLogRandom
inline constexpr uint32_t kLogRngCallsGlobal        = 0x02c17c42u; // uint8_t g_bSuppressMainThreadWarning
inline constexpr uint32_t kFixedTwoPiGlobal         = 0x02b0c1c8u; // int64_t 2*pi fixed point
inline constexpr uint32_t kTurnRateDivisorGlobal    = 0x02c131c8u; // int64_t turn smooth divisor
inline constexpr uint32_t kS4M4LogFileStr           = 0x01e904b8u; // "C:\\mnt\\gsg\\stellaris\\augustus\\augustus\\source\\gamestate.cpp"
inline constexpr uint32_t kS4M4LogFmtStr            = 0x01e91110u; // "UpdateShipParallel, created %d random values, last one is %d" (line 0xd3f)

} // namespace fastmath_rva

// ============================================================================
// Verification Descriptor Table (for mt/verify_all.py & test_v314_alloc_math.cpp)
// ============================================================================
struct FastmathHookVerifyEntry {
    const char*    name;
    uint32_t       rva;
    const uint8_t* expected_bytes;
    size_t         len;
    bool           is_code_patch;
};

size_t get_fastmath_verify_table(const FastmathHookVerifyEntry** out_entries);

// ============================================================================
// Pure Mathematical & PRNG Building Blocks (exposed for exact unit tests)
// ============================================================================
inline constexpr int64_t kFixedScale     = 100000LL;
inline constexpr int64_t kFixedPiHalfMax = 157080LL; // 0x26598
inline constexpr int64_t kFixedTwoPiMod  = 628319LL; // 0x9965f
inline constexpr int64_t kFixedPiFold    = 314159LL; // 0x4cb2f
inline constexpr int64_t kFixedPiWrap    = 314200LL; // 0x4cb58
inline constexpr size_t  kSinLutSize     = 157081u;

// Exact Stellaris v3.14 stateless counter-PRNG matching CRandom::GenerateBatch (0x0166f5a0) bit-for-bit.
uint32_t crandom_eval_exact(uint32_t seed, uint32_t counter);

// Exact 64-bit fixed-point multiply & divide (matching v3.14 inline & v4.6.2 safe overflow splits).
int64_t fixed_mul_exact(int64_t a, int64_t b);
int64_t fixed_div_exact(int64_t num, int64_t den);

// Exact 3-term fixed-point Taylor series matching Stellaris v3.14 0x0177cc60 bit-for-bit.
int64_t sin_quarter_taylor_exact(int64_t x);

// Populate the 157,081-entry quarter-turn sine LUT (0..157080).
void build_sin_quarter_lut(int32_t* out_lut);

// O(1) exact Sin/Cos matching Stellaris v3.14 0x0177cd90 / 0x0177ce40 bit-for-bit using `lut[0..157080]`.
int64_t fixed_sin_lut(int64_t angle, const int32_t* lut);
int64_t fixed_cos_lut(int64_t angle, const int32_t* lut);

// Exact O(1) integer square root matching Stellaris's Newton-Raphson idiv loop bit-for-bit
// (returns n for n <= 1; returns floor(sqrt(n)) for all n >= 2).
int64_t isqrt64_exact(int64_t n);

// Exact angle delta matching Stellaris v3.14 0x00a5e8d0 bit-for-bit.
int64_t compute_angle_step_exact(int64_t target_angle, int64_t cur_angle, int64_t max_turn,
                                 int64_t two_pi, int64_t turn_divisor);

// ============================================================================
// Telemetry Snapshot
// ============================================================================
struct FastmathStatsSnapshot {
    bool     enabled                  = false;
    bool     installed                = false;
    uint32_t hooks_ok                 = 0;
    uint32_t hooks_failed             = 0;
    uint32_t worker_threads           = 0;
    bool     feat_trig                = false;
    bool     feat_shippar             = false;
    uint64_t sin_quarter_lut_hits     = 0;
    uint64_t sin_quarter_fallbacks    = 0;
    uint64_t sin_lut_hits             = 0;
    uint64_t cos_lut_hits             = 0;
    uint64_t shippar_calls            = 0;
    uint64_t shippar_rng_o1_skipped   = 0;
    uint64_t shippar_ships_combat_ran = 0;
    uint64_t shippar_ships_ooc_skip   = 0;
    uint64_t shippar_fallbacks        = 0;
    uint64_t verify_sin_mismatches    = 0;
    uint64_t verify_rng_checked       = 0;
    uint64_t verify_rng_mismatches    = 0;
};

FastmathStatsSnapshot get_opt_fastmath_stats();

// ============================================================================
// Standard v3.14 Module Entry Points (contract with mts::v314::v314_dispatch)
// ============================================================================
OptModuleResult init_opt_fastmath(const MtContext& ctx);
void            shutdown_opt_fastmath(bool process_terminating);
void            append_opt_fastmath_json(char* buf, size_t buf_cap, size_t* pos);

} // namespace mts::v314
