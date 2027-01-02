#pragma once

// ============================================================================
// Production Module: Particle Update Pipeline (`opt_particle_update`)
// Track B — Windows x64 Stellaris v4.6.2 "Corona Borealis" (9281)
//
// Phase 1 (`MTS_OPT_PARTICLE_UPDATE=1`, default OFF):
//   1. `ParticlePhase1Dispatch`     (0x01e98690): shrinks coarse chunk size
//      (`~851` -> default `64`, shrink-only) to eliminate straggler tail wait.
//   2. `ParticlePhase2Dispatch`     (0x01e98850): batches hardcoded `chunk=1`
//      -> `min(64, max(1, N/(T*4)))` (~98.4% fewer `lock xadd`s).
//   3. `SortParticlesByCameraDepth` (0x01e90ca0): inline zero-FMA exact IEEE-754
//      sort replacing non-inlined compare calls & scalar dword swaps.
//
// Phase 2 (`MTS_OPT_PARTICLE_UPDATE_V2=1`, default OFF, independent):
//   4. `ApplyForces`                (0x01e8b3f0): bypasses 5.5 KiB `__chkstk`,
//      10 XMM spills, and 18 debug Vector3 calls/particle on all `force_count==0`
//      emitters (61.0% of all 5,125 Stellaris 4.6.2 particle subsystems).
//   5. `SortParticlesByCameraDepth` mode-1 key-caching (`MTS_OPT_PARTICLE_SORT_KEYCACHE=1`):
//      precomputes exact 4-wide IEEE-754 SSE dot keys ONCE per active particle
//      (covering 100% of live sorted emitters: 6,576,438/6,576,438 mode 1 in BDE),
//      specializing `gap == 1` (50% of all frames) and avoiding `p40` reads on
//      non-swapping Phase B pairs.
//
// NON-NEGOTIABLE INVARIANTS:
//   - Both `MTS_OPT_PARTICLE_UPDATE` and `MTS_OPT_PARTICLE_UPDATE_V2` default OFF.
//   - Strict PE identity gate (`v4.6.2`, ts=0x6b12a621, sz=0x03a68000) + 12B sigs.
//   - Safe pass-through (0 hooks) on v3.14.1592653 (b9c5) & unknown binaries.
//   - Bit-exact semantics: identical per-system RNG `[sys+0x20]`, survival order,
//     `{1,4,1,16,1,64}` gapped sort schedule, strict `comiss+seta` tie-breaking,
//     zero FMA, zero particle skipping, zero quality reduction.
//   - Zero global thread pool / scheduler / VB / D3D / GUI / Present changes.
//   - Zero external DLL imports beyond KERNEL32.dll; lazy TLS only when needed.
// ============================================================================

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif

#include <windows.h>
#include <cstddef>
#include <cstdint>

#include "mt_module.h"
#include "win64_v462_9281/layouts.g.h"

namespace mts::particle_update {

namespace v462_rva {

// 5 particle-update-exclusive hook sites (0 overlap with any other module)
inline constexpr uint32_t kParticlePhase1Dispatch     = 0x01e98690u;
inline constexpr uint32_t kParticlePhase2Dispatch     = 0x01e98850u;
inline constexpr uint32_t kSortParticlesByCameraDepth = 0x01e90ca0u;
inline constexpr uint32_t kApplyForces                = 0x01e8b3f0u;

// Verified 12-byte prologue signatures (extracted via inspect_rva.py --target 4.6.2)
inline constexpr uint8_t kSigPhase1Dispatch[12] = {
    0x48, 0x89, 0x5c, 0x24, 0x08, 0x48, 0x89, 0x74, 0x24, 0x10, 0x4c, 0x89
};
inline constexpr uint8_t kSigPhase2Dispatch[12] = {
    0x48, 0x89, 0x5c, 0x24, 0x08, 0x48, 0x89, 0x74, 0x24, 0x10, 0x4c, 0x89
};
inline constexpr uint8_t kSigSortParticles[12] = {
    0x48, 0x8b, 0xc4, 0x4c, 0x89, 0x40, 0x18, 0x48, 0x89, 0x50, 0x10, 0x48
};
inline constexpr uint8_t kSigApplyForces[12] = {
    0x4c, 0x89, 0x4c, 0x24, 0x20, 0x48, 0x89, 0x54, 0x24, 0x10, 0x48, 0x89
};
} // namespace v462_rva

inline constexpr int32_t kDefaultP1Chunk   = 64;
inline constexpr int32_t kDefaultP2Chunk   = 64;
inline constexpr int32_t kMinChunkConfig   = 1;
inline constexpr int32_t kMaxChunkConfig   = 1024;
inline constexpr int32_t kVerifyMaxAlive   = 4096;
inline constexpr int32_t kMaxSubEmitDepth  = 16;
inline constexpr int32_t kStackKeyCap      = 512;

inline constexpr int32_t kP1ExpectedPriority = 1;
inline constexpr int32_t kP2ExpectedPriority = 3;

inline constexpr size_t kParticleSlotBytes  = mts::sdk::gen::win64_v462_9281::CPdxParticleSlotLayout::kKnownExactSize;
inline constexpr size_t kRenderSlotBytes    = mts::sdk::gen::win64_v462_9281::CPdxParticleRenderSlotLayout::kKnownExactSize;
inline constexpr size_t kSubDefStrideBytes  = mts::sdk::gen::win64_v462_9281::CPdxParticleEmitterDefLayout::kKnownExactSize;
inline constexpr size_t kSubEmStrideBytes   = mts::sdk::gen::win64_v462_9281::CPdxParticleEmitterLayout::kKnownExactSize;

inline constexpr int32_t kSortGaps[6] = { 1, 4, 1, 16, 1, 64 };

using PfnPhaseDispatch = void (*)(
    void*    wait_group,
    int32_t  num_tasks,
    uint64_t unused_r8,
    uint64_t unused_r9,
    void*    task_pool,
    int32_t  priority);

using PfnSortParticles = void (*)(
    const void* sort_ctx,
    const void* emitter_def,
    void*       emitter);

using PfnApplyForces = void (*)(
    const void* local_xform,
    const void* sys,
    const void* emitter_def,
    uint8_t*    p92_base,
    uint8_t*    p40_base,
    int32_t     num_alive,
    const void* forces_ptr,
    int32_t     force_count,
    int32_t     grid_cells,
    float       dt,
    float       emitter_age,
    const void* sys_pos_ptr);


struct ParticleUpdateConfig {
    bool    collect_probe_stats = false;
    bool    enabled           = false;
    int32_t p1_chunk          = kDefaultP1Chunk; // 0 disables Phase 1 chunk override
    int32_t p2_chunk          = kDefaultP2Chunk; // 0 disables Phase 2 chunk override
    bool    fast_sort         = true;
    bool    verify_enabled    = false;

    // Phase 2 (independent default-off switch MTS_OPT_PARTICLE_UPDATE_V2)
    bool    v2_enabled        = false;
    bool    fast_apply_forces = true;
    bool    sort_keycache     = true;
    bool    v2_verify_enabled = false;
};

struct ParticleUpdateStats {
    bool     active                 = false;
    bool     fast_sort_active       = false;
    bool     verify_enabled         = false;
    bool     v2_active              = false;
    bool     fast_af_active         = false;
    bool     sort_keycache_active   = false;
    bool     v2_verify_enabled      = false;
    bool     circuit_broken         = false;
    int32_t  p1_target_chunk        = 0;
    int32_t  p2_target_chunk        = 0;

    uint64_t p1_dispatches          = 0u;
    uint64_t p1_shrunk              = 0u;
    uint64_t p1_fb_bad_state        = 0u;
    uint64_t p1_orig_chunk_sum      = 0u;
    uint64_t p1_new_chunk_sum       = 0u;
    uint64_t p1_orig_est_tasks      = 0u;
    uint64_t p1_new_est_tasks       = 0u;
    uint32_t p1_orig_chunk_max      = 0u;
    uint32_t p1_new_chunk_min       = 0u;

    uint64_t p2_dispatches          = 0u;
    uint64_t p2_batched             = 0u;
    uint64_t p2_fb_bad_state        = 0u;
    uint64_t p2_orig_est_tasks      = 0u;
    uint64_t p2_new_est_tasks       = 0u;
    uint32_t p2_new_chunk_max       = 0u;

    uint64_t sort_calls             = 0u;
    uint64_t sort_fast_handled      = 0u;
    uint64_t sort_early_empty       = 0u;
    uint64_t sort_early_unsorted    = 0u;
    uint64_t sort_early_small_gap   = 0u;
    uint64_t sort_mode1_runs        = 0u;
    uint64_t sort_mode1_keycache    = 0u;
    uint64_t sort_mode1_gap1        = 0u;
    uint64_t sort_mode2_runs        = 0u;
    uint64_t sort_mode3_runs        = 0u;
    uint64_t sort_sub_emitters      = 0u;
    uint64_t sort_fallbacks         = 0u;

    uint64_t af_calls               = 0u;
    uint64_t af_no_force            = 0u;
    uint64_t af_no_force_empty      = 0u;
    uint64_t af_with_forces         = 0u;
    uint64_t af_particles_fast      = 0u;
    uint64_t af_fallbacks           = 0u;


    uint64_t verify_p1_ok           = 0u;
    uint64_t verify_p1_mismatch     = 0u;
    uint64_t verify_p2_ok           = 0u;
    uint64_t verify_p2_mismatch     = 0u;
    uint64_t verify_sort_ok         = 0u;
    uint64_t verify_sort_mismatch   = 0u;
    uint64_t verify_sort_skipped    = 0u;
    uint64_t verify_af_ok           = 0u;
    uint64_t verify_af_mismatch     = 0u;
    uint64_t verify_af_skipped      = 0u;
};

// Standard pluggable module lifecycle API
OptModuleResult     init_opt_particle_update(const MtContext& ctx) noexcept;
void                shutdown_opt_particle_update(bool process_terminating) noexcept;
void                append_opt_particle_update_json(char* buf, size_t buf_cap, size_t* pos) noexcept;
ParticleUpdateStats get_opt_particle_update_stats() noexcept;

// Unit-test harness (no PE exports; zero production impact)
void test_configure(
    const ParticleUpdateConfig& cfg,
    PfnPhaseDispatch            orig_p1,
    PfnPhaseDispatch            orig_p2,
    PfnSortParticles            orig_sort,
    PfnApplyForces              orig_af = nullptr) noexcept;
void test_reset_stats() noexcept;
void test_invoke_p1_dispatch(
    void*    wait_group,
    int32_t  num_tasks,
    uint64_t unused_r8,
    uint64_t unused_r9,
    void*    task_pool,
    int32_t  priority) noexcept;
void test_invoke_p2_dispatch(
    void*    wait_group,
    int32_t  num_tasks,
    uint64_t unused_r8,
    uint64_t unused_r9,
    void*    task_pool,
    int32_t  priority) noexcept;
void test_invoke_sort(
    const void* sort_ctx,
    const void* emitter_def,
    void*       emitter) noexcept;
void test_invoke_apply_forces(
    const void* local_xform,
    const void* sys,
    const void* emitter_def,
    uint8_t*    p92_base,
    uint8_t*    p40_base,
    int32_t     num_alive,
    const void* forces_ptr,
    int32_t     force_count,
    int32_t     grid_cells,
    float       dt,
    float       emitter_age,
    const void* sys_pos_ptr) noexcept;

// Exposed pure functions for direct parity & microbenchmark testing
bool sort_single_emitter_core(
    const void* sort_ctx,
    const void* emitter_def,
    void*       emitter,
    int32_t*    out_mode,
    int32_t*    out_early_reason) noexcept;
bool sort_single_emitter_core_v2(
    const void* sort_ctx,
    const void* emitter_def,
    void*       emitter,
    bool        use_keycache,
    int32_t*    out_mode,
    int32_t*    out_early_reason,
    bool*       out_used_keycache,
    bool*       out_used_gap1) noexcept;
void apply_forces_zero_core(
    const void* sys,
    const void* emitter_def,
    const uint8_t* p92_base,
    uint8_t*    p40_base,
    int32_t     num_alive,
    float       dt) noexcept;

// Optional zero-RVA-overlap Render Pipeline V2 GPUFX hook registered by `rv2_fx_bridge`.
struct ParticleUpdateRv2FxHooks {
    bool (*is_emitter_gpu_owned)(const void* emitter) noexcept = nullptr;
    bool (*should_skip_p2_dispatch)() noexcept                 = nullptr;
};
void set_particle_update_rv2_fx_hooks(const ParticleUpdateRv2FxHooks* hooks) noexcept;

// Optional zero-RVA-overlap Render Pipeline V2 MidTick light skip callback registered by
// `rv2_pipeline_bridge` (skips ParticlePhase1Dispatch on lightweight MidTick frames while
// preserving ParticleMgrUpdate's `double [mgr+0x00] += dt`).
using ParticleUpdateRv2SkipP1Fn = bool (*)() noexcept;
void set_particle_update_rv2_pipeline_skip_p1_cb(ParticleUpdateRv2SkipP1Fn cb) noexcept;

// V2.1 `dt`-conserving ParticleP1 sub-step filter fallback (used if `0x01e93d20` is not directly hooked):
//   - Returns true on lightweight frames (accumulating `*io_sub_dt`).
//   - Returns false on full frames (adding accumulated particle `dt` onto `*io_sub_dt` in `wait_group`).
using ParticleUpdateRv2FilterP1DtFn = bool (*)(float* io_sub_dt) noexcept;
void set_particle_update_rv2_pipeline_dt_filter_p1_cb(ParticleUpdateRv2FilterP1DtFn cb) noexcept;

} // namespace mts::particle_update
