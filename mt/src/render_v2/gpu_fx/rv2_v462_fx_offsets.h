#pragma once

// ============================================================================
// Render Pipeline V2 — Verified Stellaris v4.6.2 (9281) Particle & Curve Constants
// Path: mt/src/render_v2/gpu_fx/rv2_v462_fx_offsets.h
//
// All struct byte offsets and exact strides are canonically defined in
// `mt/abi/win64/v462_9281/layouts/entities.json` -> `win64_v462_9281/layouts.g.h`
// and accessed via `mts_sdk/particle_fx_view.h` & `mts_sdk/render_pacing_view.h`.
// Only target code RVAs and domain/pass enumeration constants live here.
// ============================================================================

#include <cstddef>
#include <cstdint>

namespace mts::rv2::v462_fx {

// Verified curve virtual function RVAs (InitCurve @ 0x01d23439..0x01d2349b)
inline constexpr uint32_t kRvaCurveOverLifeNoop   = 0x001726a0u; // Single-byte `ret` (constant at birth value)
inline constexpr uint32_t kRvaCurveOverLifeActive = 0x01d23f50u; // OverLifeCurveEval -> CombineModifiers (0x01d24b20)

// Curve modifier domain & combine operator bounds (0x01d24b20..0x01d24f03)
inline constexpr int32_t kCurveDomainNormParticleLife = 3; // `time = "life"` (age_s / lifetime_s)
inline constexpr int32_t kCurveModMaxSupportedOp      = 2; // 0=Add, 1=Multiply, 2=Set/Overwrite

// Verified 3D particle pass topology (0x00a3bbe0 & 0x01c4b6fc)
inline constexpr std::size_t kScene3dPassCount      = 5u; // 0x00a3bbe0 renders 3D passes 0..4 (pass 6 = portraits)
inline constexpr int32_t     kPrimary3dParticlePass = 1;  // Main 3D ships/coronas/lasers pass in 0x00a3bbe0

// Verified CBeamGraphicsMgr hard instance cap (0x0152b221)
inline constexpr int32_t kBeamMgrMaxBeams = 2048; // 0x800 hard cap at 0x0152b221

} // namespace mts::rv2::v462_fx
