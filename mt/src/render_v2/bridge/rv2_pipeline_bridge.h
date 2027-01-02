#pragma once

// ============================================================================
// Render Pipeline V2 — Triple-Buffered TR_RENDER & MidTick Interpolation Bridge
// Path: mt/src/render_v2/bridge/rv2_pipeline_bridge.h
//
// STRICT INVARIANTS:
//   - Windows x64 Stellaris v4.6.2 "Corona Borealis" (9281) SINGLE-PLAYER ONLY.
//   - v3.14 (b9c5), unknown binaries, multiplayer, or MTS_RV2_ENABLE=0 /
//     MTS_RV2_PIPELINE=0 install ZERO hooks, spawn ZERO worker threads, and
//     incur ZERO runtime overhead.
//   - ZERO graphics headers (<d3d11*.h>/<dxgi*.h>/<d3dcompiler*.h>/wrl) and
//     ZERO static linkage to d3d11.lib / dxgi.lib.
//   - ZERO raw struct member offsets (100% generated win64_v462_9281 SDK layouts).
//   - ZERO RVA overlaps with existing optimization modules:
//       * Installs verified exclusive detours ONLY on:
//           - 0x010c3100 (CPdxEntityWorld::UpdateAndCullQuadtree)
//           - 0x01c43080 (CPdxMeshObject::~CPdxMeshObject)
//           - 0x01c491d0 (CPdxParticleSysObj::~CPdxParticleSysObj)
//           - 0x01c4c390 (CPdxSpriteSysObj::~CPdxSpriteSysObj)
//           - 0x01e93d20 (CPdxParticleMgr::Update — strict `dt` conservation)
//           - 0x002ee290 (CGameState::AdvanceTick — auto-skipped if probe-hooked)
//       * Collaborates in-process (zero duplicate detours) with:
//           - opt_s6_render       (0x01c0e8c0, 0x01dcf320, 0x00a3b140, 0x00a44a00)
//           - opt_s9d_sys3d_render(0x010b5e80)
//           - opt_particle_update (0x01e98690)
//           - rv2_scene_bridge    (snapshot publish, GPU scene renderer & CL exec)
//           - rv2_fx_bridge       (reliable spawn event stream forwarding)
// ============================================================================

#include "mt_module.h"
#include "render_v2/gpu_scene/rv2_gpu_scene.h"
#include "render_v2/pipeline/rv2_midtick_scheduler.h"
#include "render_v2/schema/rv2_d3d11_com.h"
#include "render_v2/schema/rv2_snapshot.h"

#include <cstddef>
#include <cstdint>

namespace mts::rv2::bridge {

OptModuleResult init_rv2_pipeline_bridge(const MtContext& ctx) noexcept;
void            shutdown_rv2_pipeline_bridge(bool process_terminating) noexcept;
void            append_rv2_pipeline_bridge_json(char* buf, size_t buf_cap, size_t* pos) noexcept;

// Fast lock-free checks (single atomic load when disabled)
bool                 is_rv2_pipeline_bridge_active() noexcept;
bool                 is_current_frame_midtick_light() noexcept;
bool                 native_quadtree_rendered_ships() noexcept;
Rv2InterpolationStep current_interpolation_step() noexcept;

// Called by rv2_scene_bridge when Rv2GpuSceneRenderer initializes or resets its D3D11 device
void notify_scene_renderer_ready(
    com::Rv2ID3D11Device*           dev,
    gpu_scene::Rv2GpuSceneRenderer* renderer,
    uint64_t                        device_gen) noexcept;
void notify_scene_renderer_reset() noexcept;
// Main-thread native ship update supersedes all replay data for the old pose.
// All cross-bridge mutations & queries synchronize uniformly on `fb_cache_lock`.
void begin_native_hull_poses_locked(uint64_t sequence, bool continuous) noexcept;
void reset_native_hull_poses_locked() noexcept;
void start_native_hull_sampling_locked() noexcept;
bool is_native_hull_sampling() noexcept;
void sample_native_hull_pose_locked(uint32_t handle, uintptr_t root, const float* target) noexcept;
void finish_native_hull_sampling_locked() noexcept;
void track_native_hull_pose_locked(
    uint32_t         handle,
    uintptr_t        root,
    const float*     target,
    const uintptr_t* mesh_keys,
    size_t           count) noexcept;
void notify_native_ship_frame() noexcept;

// Called by rv2_scene_bridge at the end of a full-frame snapshot capture
void publish_scene_snapshot_for_overlap(const Rv2SceneSnapshot& snap) noexcept;

// Called by rv2_scene_bridge on ship create/destroy & by rv2_fx_bridge on particle spawn drain
void push_ship_lifecycle_event(
    bool     is_create,
    uint32_t entity_handle,
    uint32_t empire_id = 0u,
    uint32_t bucket_id = 0u) noexcept;
void push_particle_spawn_batch(const Rv2ParticleSpawnEvent* events, size_t count) noexcept;

// Called by rv2_scene_bridge inside rv2_on_post_opaque_draw_batch (pass==1, is_trans==0).
// Captures/verifies live ImmediateContext RTV/DSV/Viewport & inherited engine CB/SRV/Sampler
// handles against the TR_RENDER-recorded ID3D11CommandList. Returns true and fills `out_cl`
// when an exact-match pre-recorded CommandList is ready for immediate ExecuteCommandList!
bool try_acquire_opaque_command_list(
    com::Rv2ID3D11DeviceContext*              live_imm_ctx,
    uint64_t                                  scene_gen,
    uint64_t                                  device_gen,
    uint64_t                                  binding_version,
    bool                                      is_paused,
    com::Rv2ComPtr<com::Rv2ID3D11CommandList>& out_cl) noexcept;

// Synchronously drains TR_RENDER, invalidates pre-recorded CommandLists, triple buffers,
// and all 3 fallback mesh queue caches on system leave / switch / exit / save-load reset.
uint64_t rv2_pipeline_on_scene_switch(uint64_t new_scene_gen, int32_t new_viewed_sys = -1) noexcept;

} // namespace mts::rv2::bridge
