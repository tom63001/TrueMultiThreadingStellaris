#pragma once

// ============================================================================
// Render Pipeline V2 — Upstream Particle & Trail GPUFX Cutover Bridge
// Path: mt/src/render_v2/bridge/rv2_fx_bridge.h
//
// STRICT INVARIANTS:
//   - Windows x64 Stellaris v4.6.2 "Corona Borealis" (9281) SINGLE-PLAYER ONLY.
//   - v3.14 (b9c5), unknown binaries, multiplayer, or MTS_RV2_ENABLE=0 /
//     MTS_RV2_GPUFX=0 install ZERO hooks and run zero V2 FX code.
//   - ZERO graphics headers (<d3d11*.h>/<dxgi*.h>/<d3dcompiler*.h>/wrl) and
//     ZERO static linkage to d3d11.lib / dxgi.lib.
//   - ZERO raw struct offsets (100% generated win64_v462_9281 SDK layouts).
//   - ZERO RVA overlaps with existing optimization modules or stage_probe.dll:
//       * Installs exclusive verified detours ONLY on:
//           - 0x01e8fc00 (UpdateSingleEmitter)
//           - 0x01e96300 (CollectEmitterForRender)
//       * Collaborates in-process with:
//           - opt_particle_update    (0x01e90ca0 SortParticlesByCameraDepth)
//           - opt_particle_vb_stream (0x01c4b4d0 CPdxParticleRenderer::RenderParticles)
//           - opt_trail_vb           (0x01083330 CGraphicalMap::RenderShipTrails)
// ============================================================================

#include "mt_module.h"
#include "render_v2/schema/rv2_gpu_abi.h"

#include <cstddef>
#include <cstdint>

namespace mts::rv2::bridge {

OptModuleResult init_rv2_fx_bridge(const MtContext& ctx) noexcept;
void            shutdown_rv2_fx_bridge(bool process_terminating) noexcept;
void            append_rv2_fx_bridge_json(char* buf, size_t buf_cap, size_t* pos) noexcept;

// Fast lock-free check (single atomic load when disabled)
bool is_rv2_fx_bridge_active() noexcept;

// Lock-free O(1) checks called by opt_particle_update (0x01e90ca0 / 0x01e98850)
bool is_emitter_gpu_owned(const void* emitter) noexcept;
bool should_skip_p2_dispatch() noexcept;

// Called by opt_particle_vb_stream (0x01c4b4d0) right before / after orig_render_particles
// at top-level render_depth == 0. Returns true if orig_render_particles can be skipped completely.
bool on_render_particles_begin(void* renderer, const void* camera, int32_t pass_idx) noexcept;
void on_render_particles_end(void* renderer, const void* camera, int32_t pass_idx) noexcept;

// Called by opt_trail_vb (0x01083330) to frustum-cull and submit all ship trails in
// 1..2 UpdateSubresource batched GPUFX draw calls (zero Map(WRITE_DISCARD)).
// Returns true if trails (and exact tail call) were fully rendered; false falls back to opt_trail_vb.
struct Rv2TrailBatchInput {
    void*       graphical_map    = nullptr;
    const void* cam              = nullptr;
    void*       gfx_ctx          = nullptr;
    void*       d3d_dev          = nullptr;
    void*       d3d_ctx          = nullptr;
    void*       ship_mgr         = nullptr;
    void*       idler            = nullptr;
    const void* gal_obj_pool     = nullptr;
    const void* null_gal_obj     = nullptr;
    void*       tex_obj0         = nullptr;
    void*       tex_obj1         = nullptr;
    void*       sampler_obj      = nullptr;
    float       base_width0      = 0.0f;
    float       base_width1      = 0.0f;
    uint8_t     gamma_flag       = 0u;
    bool        has_tail_call    = false;
    void*       tail_arg1        = nullptr;
    float       tail_param_f32   = 0.0f;
    void*     (*ship_gfx_get_entity)(void*)                = nullptr;
    void      (*trail_tail_fn)(void*, void*, float)        = nullptr;
};

bool try_render_trails_batched(const Rv2TrailBatchInput& in) noexcept;

// Optional callback registered by `rv2_pipeline_bridge` to mirror drained particle spawn
// batches into `Rv2PipelineController`'s reliable SPSC spawn channel.
using Rv2FxSpawnForwardFn = void (*)(const ::mts::rv2::Rv2ParticleSpawnEvent* events, size_t count) noexcept;
void set_rv2_fx_spawn_forward_cb(Rv2FxSpawnForwardFn cb) noexcept;

// Synchronously clears GPUFX emitter table, TLS scratch queues, tex bucket cache,
// and GPU particle pool on system leave / switch / exit / save-load reset.
// Must be called on TR_0_MAIN outside parallel P1 execution.
void rv2_fx_on_scene_switch(uint64_t new_scene_gen, int32_t new_viewed_sys = -1) noexcept;

} // namespace mts::rv2::bridge
