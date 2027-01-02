#pragma once

// ============================================================================
// Render Pipeline V2 — Upstream Ship / Quadtree Cutover & Cross-Empire Bridge
// Path: mt/src/render_v2/bridge/rv2_scene_bridge.h
//
// STRICT INVARIANTS:
//   - Windows x64 Stellaris v4.6.2 "Corona Borealis" (9281) SINGLE-PLAYER ONLY.
//   - v3.14 (b9c5), unknown binaries, multiplayer, or MTS_RV2_ENABLE=0 /
//     MTS_RV2_GPUSCENE=0 install ZERO hooks and run zero V2 code.
//   - ZERO graphics headers (<d3d11*.h>/<dxgi*.h>/<d3dcompiler*.h>/wrl) and
//     ZERO static linkage to d3d11.lib / dxgi.lib.
//   - ZERO raw struct offsets (100% generated win64_v462_9281 SDK layouts).
//   - ZERO RVA overlaps with existing optimization modules or stage_probe.dll:
//       * Collaborates in-process with opt_s9d_sys3d_render (0x010b5e80)
//       * Collaborates in-process with opt_mesh_dyn_cb (0x01c45740)
//       * Collaborates in-process with opt_mesh_instance (0x01eb6aa0/c70/540)
//       * Installs exclusive verified detours only on 0x010c1b50 (UpdateRecursive),
//         0x010c1210 (EnqueueVisibleEntityRecursive), 0x010c7d30 (SetLocalTransform),
//         0x010cae30 (SetVisibleRecursive), 0x0152d0a0 (GetMuzzlePos),
//         0x0152db30 (UpdateSectionTurrets), 0x0150a0f0 (CBeamGraphicsMgr::AddBeam),
//         and 0x010caca0 (CPdxEntity::GetLocatorWorldMatrix).
// ============================================================================

#include "mt_module.h"

#include <cstddef>
#include <cstdint>

namespace mts::rv2::bridge {

OptModuleResult init_rv2_scene_bridge(const MtContext& ctx) noexcept;
void            shutdown_rv2_scene_bridge(bool process_terminating) noexcept;
void            append_rv2_scene_bridge_json(char* buf, size_t buf_cap, size_t* pos) noexcept;

// Fast lock-free check used by opt_s9d_sys3d_render.cpp (single atomic load when off)
bool is_rv2_scene_bridge_active() noexcept;

// Called by opt_s9d_sys3d_render.cpp at the start of Phase 4 in CShipGraphicsManager::Update
// (only when in_sys_view, viewed_sys >= 0, single-player, not exiting).
void on_ship_mgr_begin_frame(
    void*       mgr,
    float       dt_real,
    float       dt_sim,
    const void* game_state,
    const void* idler,
    int32_t     viewed_sys_h,
    bool        game_paused) noexcept;

// Called by opt_s9d_sys3d_render.cpp inside CShipGraphics transform/update for a live or
// death-fading ship. When it returns true:
//   - Bridge computed/cached shader uniforms, extracted compact Rv2GpuPoseInput nodes for
//     the root + all rigid child sections/turrets, advanced entity clock/anim times, and
//     registered the ship root for quadtree skip / mesh enqueue suppression.
//   - Caller MUST SKIP `fn_copy_color_uniforms` and `fn_apply_shader (0x010afb60)`!
// When it returns false:
//   - Ship falls back cleanly to vanilla CPU ApplyShader + Quadtree + DrawBatch.
bool try_ship_gpu_cutover(
    void*       ship_gfx,
    void*       ship,
    void*       fleet,
    void*       root_pdx_ent,
    float       dt_eff,
    float       dt_real,
    bool        is_death_fading) noexcept;

// Called by opt_s9d_sys3d_render.cpp at the end of Phase 4 in CShipGraphicsManager::Update.
// Stamps GPU-owned emitter-free ship roots with next world frame_stamp and finalizes snapshot.
void on_ship_mgr_end_frame() noexcept;

// Unified scene leave / system switch / exit / save-load reset barrier across
// rv2_pipeline_bridge, rv2_scene_bridge, and rv2_fx_bridge.
void rv2_on_leave_or_switch_system(int32_t new_viewed_sys = -1) noexcept;
// Same live system, changing only its rendering path.
void rv2_restore_for_native_draw(const void* world, int32_t sys, int32_t date) noexcept;

// Fast check whether rv2_scene_bridge currently holds any live 3D system state/caches.
bool has_rv2_scene_live_state() noexcept;

// Single-ship destruction eviction (called before RemoveShipGraphicsAt / DestroyGraphics).
void on_ship_destroyed(void* ship_gfx, void* root_pdx_ent) noexcept;

// Single CPdxMeshObject destruction eviction (called from ~CPdxMeshObject 0x01c43080).
void on_mesh_object_destroyed(void* mesh_obj) noexcept;

} // namespace mts::rv2::bridge
