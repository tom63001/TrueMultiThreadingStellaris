// ============================================================================
// Render Pipeline V2 — Triple-Buffered TR_RENDER & MidTick Interpolation Bridge
// Path: mt/src/render_v2/bridge/rv2_pipeline_bridge.cpp
//
// Implements CUTOVERLAP (`CUTOVER_OFFSETS.md` §0, §3, §4):
//   1. `MTS_RV2_MIDTICK_LIGHT=1`: decouples MidTickRender (0x002e8420) from
//      heavy synchronous CPU scene/quadtree/particle recomputation while
//      enforcing all 4 mandatory state guards:
//        - Guard 1: Single-player, true MidTickRender, 3D system view,
//                   non-exiting, valid matching snapshot; paused forces
//                   alpha=1.0f & dt_sim=0.0f.
//        - Guard 2: Captures & replays fallback 80B `SGfxMeshQueueItem`
//                   entries across all 3 mesh queue arrays (0x02ad9bc0 opaque,
//                   0x02ad9c70 transparent, 0x02ad9d20 extra) cleared by
//                   `0x003cfd90` (`CGameIdler::Idle`) so zero fallback meshes
//                   flicker.
//        - Guard 3: `Issue #3` `CGui::HandleInput` hover/focus safety guard.
//        - Guard 4: `S6R5b` 4Hz minimized / 2Hz `fast_hz==0` mandatory drain
//                   floor flushing `Rv2SpscRing` queues cleanly.
//   2. `MTS_RV2_PIPELINE=1`: true `TR_0_MAIN || TR_RENDER` triple-buffered
//      cross-thread pipeline pinned to CCD1/offload cores (0 Clausewitz TLS,
//      0 engine mutable pointers), recording pure-COM `ID3D11DeferredContext`
//      -> `ID3D11CommandList` concurrently with `AdvanceTick` (`UpdateTickSpeed`)
//      and measuring exact QPC `render_worker_ms` & `sim_render_overlap_ms`.
// ============================================================================

#include "render_v2/bridge/rv2_pipeline_bridge.h"

#include "hook.h"
#include "opt_daily.h"
#include "mts_sdk/combat_target_view.h"
#include "mts_sdk/particle_fx_view.h"
#include "mts_sdk/ref_database_view.h"
#include "mts_sdk/render_pacing_view.h"
#include "mts_sdk/units.h"
#include "opt_particle_update.h"
#include "opt_particle_vb_stream.h"
#include "opt_s6_render.h"
#include "opt_s9d_sys3d_render.h"
#include "render_v2/bridge/rv2_fx_bridge.h"
#include "render_v2/bridge/rv2_scene_bridge.h"
#include "render_v2/gpu_fx/rv2_v462_fx_offsets.h"
#include "render_v2/pipeline/rv2_pipeline_controller.h"
#include "win64_v462_9281/layouts.g.h"

#include <algorithm>
#include <atomic>
#include <cmath>
#include <cstddef>
#include <cstdio>
#include <cstring>
#include <memory>
#include <vector>

namespace mts::rv2::bridge {

namespace v462 = ::mts::sdk::gen::win64_v462_9281;

namespace {

// Verified Windows x64 Stellaris v4.6.2 (9281) PE identity
inline constexpr uint32_t kPeTimeDateStamp = kV462TimeDateStamp; // 0x6b12a621
inline constexpr uint32_t kPeSizeOfImage   = kV462SizeOfImage;   // 0x03a68000

// Verified v4.6.2 (9281) global addresses & exclusive detour sites (CUTOVER_OFFSETS.md §0, §2, §3)
inline constexpr uint32_t kRvaAdvanceTick            = 0x002ee290u; // ENTRY, 5B stolen (CGameState::AdvanceTick)
inline constexpr uint32_t kRvaUpdateAndCullQuadtree  = 0x010c3100u; // ENTRY, 7B stolen
inline constexpr uint32_t kRvaPdxMeshObjectDtor      = 0x01c43080u; // ENTRY, 5B stolen (CPdxMeshObject deleting dtor)
inline constexpr uint32_t kRvaPdxParticleSysObjDtor  = 0x01c491d0u; // ENTRY, 5B stolen (CPdxParticleSysObj deleting dtor)
inline constexpr uint32_t kRvaPdxSpriteSysObjDtor       = 0x01c4c390u; // ENTRY, 5B stolen (CPdxSpriteSysObj deleting dtor)
inline constexpr uint32_t kRvaParticleMgrUpdate         = 0x01e93d20u; // ENTRY, verified read-only target (left unpatched for stage_probe.dll!)
inline constexpr uint32_t kRvaParticleMgrUpdateCallSite = 0x01c1015cu; // Sole caller in UpdateEngineSubsystems (+0x0b = E8 call 0x01e93d20)
struct ParticleMgrCallWindow {
    uint8_t prefix[11];
    uint8_t call_opcode;
    uint8_t rel32_le[sizeof(int32_t)];
};
constexpr uint32_t kRvaParticleMgrUpdateCallInsn =
    kRvaParticleMgrUpdateCallSite + offsetof(ParticleMgrCallWindow, call_opcode);
constexpr uint32_t kRvaParticleMgrUpdateCallNext =
    kRvaParticleMgrUpdateCallSite + sizeof(ParticleMgrCallWindow);
inline constexpr uint32_t kRvaGameStatePtr              = 0x03359b98u; // CGameState*
inline constexpr uint32_t kRvaInGameIdlerPtr         = 0x0335a3d8u; // CInGameIdler*
inline constexpr uint32_t kRvaMidTickFlagA           = 0x02a35848u; // uint8_t
inline constexpr uint32_t kRvaMidTickFlagB           = 0x02a359c0u; // uint8_t
inline constexpr uint32_t kRvaInParallelBlockByte    = 0x02a42688u; // uint8_t
inline constexpr uint32_t kRvaOpaqueMeshQueues       = 0x02ad9bc0u; // 6x SGfxMeshQueue (stride 0x18, 80B items)
inline constexpr uint32_t kRvaTransMeshQueues        = 0x02ad9c70u; // 6x SGfxMeshQueue (stride 0x18, 80B items)
inline constexpr uint32_t kRvaExtraMeshQueues        = 0x02ad9d20u; // 6x SGfxMeshQueue (stride 0x18, 80B items)
inline constexpr uint32_t kRvaParticlePassGroupsHdr  = 0x02ad9dd0u; // 6x CPdxArray<CPdxParticlePassGroup> (+0x08=0x02ad9dd8, +0x14=0x02ad9de4)
inline constexpr uint32_t kRvaParticlePassListHdr    = 0x02ad9e80u; // 6x CPdxArray<int16_t> (+0x08=0x02ad9e88, +0x14=0x02ad9e94)
inline constexpr uint32_t kRvaSpritePassGroupsHdr    = 0x02ad9f60u; // 6x CPdxArray<CPdxSpritePassGroup> (+0x08=0x02ad9f68, +0x14=0x02ad9f74)

inline constexpr uint8_t kSigAdvanceTick[12] = {
    0x48, 0x89, 0x5c, 0x24, 0x10, 0x55, 0x56, 0x57, 0x41, 0x54, 0x41, 0x55
};
inline constexpr uint8_t kSigUpdateAndCullQuadtree[12] = {
    0x48, 0x8b, 0xc4, 0x4c, 0x89, 0x40, 0x18, 0x89, 0x50, 0x10, 0x89, 0x48
};
inline constexpr uint8_t kSigPdxMeshObjectDtor[12] = {
    0x48, 0x89, 0x5c, 0x24, 0x10, 0x48, 0x89, 0x74, 0x24, 0x20, 0x57, 0x48
};
inline constexpr uint8_t kSigPdxParticleSysObjDtor[12] = {
    0x48, 0x89, 0x5c, 0x24, 0x08, 0x57, 0x48, 0x83, 0xec, 0x20, 0x48, 0x8d
};
inline constexpr uint8_t kSigPdxSpriteSysObjDtor[12] = {
    0x48, 0x89, 0x5c, 0x24, 0x08, 0x57, 0x48, 0x83, 0xec, 0x20, 0x48, 0x8b
};
inline constexpr uint8_t kSigParticleMgrUpdate[12] = {
    0x48, 0x8b, 0xc4, 0x4c, 0x89, 0x48, 0x20, 0x4c, 0x89, 0x40, 0x18, 0x55
};
inline constexpr uint8_t kSigParticleMgrUpdateCallSite[16] = {
    0x4c, 0x8d, 0x4d, 0x0c, // lea    r9, [rbp + 0xc]
    0x0f, 0x28, 0xce,       // movaps xmm1, xmm6
    0x4c, 0x8d, 0x45, 0x00, // lea    r8, [rbp + 0x0]
    0xe8, 0xb4, 0x3b, 0x28, 0x00 // call   0x01e93d20
};

using FnAdvanceTick           = void(__fastcall*)(void* game_state, uint64_t a2, uint64_t a3, uint64_t a4);
using FnPdxMeshObjectDtor     = void*(__fastcall*)(void* mesh_obj, uint32_t flags);
using FnPdxParticleSysObjDtor = void*(__fastcall*)(void* sys_obj, uint32_t flags);
using FnPdxSpriteSysObjDtor   = void*(__fastcall*)(void* sprite_obj, uint32_t flags);
using FnParticleMgrUpdate     = void(__fastcall*)(void* mgr, double dt, const float* cam_pos, const float* cam_dir);

// Pure COM ID3D11Buffer::GetDesc (vtable slot 10)
struct Rv2BufferGetDescVtbl {
    void* base_slots[10];
    void (STDMETHODCALLTYPE* GetDesc)(void*, com::Rv2BufferDesc*);
};

inline uint32_t query_buffer_byte_width(com::Rv2ID3D11Buffer* buf) noexcept {
    if (!buf) return 0u;
    const auto* vt = *reinterpret_cast<const Rv2BufferGetDescVtbl* const*>(buf);
    com::Rv2BufferDesc desc{};
    vt->GetDesc(buf, &desc);
    return desc.ByteWidth;
}

inline constexpr uint32_t kShadowCbCapacityBytes = 4096u;

inline bool create_shadow_default_cb(
    com::Rv2ID3D11Device*                dev,
    uint32_t                             byte_width,
    com::Rv2ComPtr<com::Rv2ID3D11Buffer>& out) noexcept
{
    out.reset();
    if (!dev || byte_width == 0u) return false;
    com::Rv2BufferDesc desc{};
    desc.ByteWidth      = (byte_width + 15u) & ~15u;
    desc.Usage          = com::d3d::kUsageDefault;
    desc.BindFlags      = com::d3d::kBindConstantBuffer;
    desc.CPUAccessFlags = 0u;
    return SUCCEEDED(dev->lpVtbl->CreateBuffer(dev, &desc, nullptr, out.put()));
}

inline void copy_cb_to_shadow(
    com::Rv2ID3D11DeviceContext* imm_ctx,
    com::Rv2ID3D11Buffer*        dst_shadow,
    com::Rv2ID3D11Buffer*        src_live) noexcept
{
    if (!imm_ctx || !dst_shadow || !src_live) return;
    const uint32_t src_w = query_buffer_byte_width(src_live);
    if (src_w == 0u) return;
    const uint32_t copy_w = (src_w <= kShadowCbCapacityBytes) ? src_w : kShadowCbCapacityBytes;
    const com::Rv2Box box{ 0u, 0u, 0u, copy_w, 1u, 1u };
    imm_ctx->lpVtbl->CopySubresourceRegion(imm_ctx, dst_shadow, 0u, 0u, 0u, 0u, src_live, 0u, &box);
}

using FnUpdateAndCullQuadtree = void(__fastcall*)(
    int32_t  node_idx,
    int32_t  level,
    void*    node_ptr,
    uint8_t  b_cull,
    void*    world,
    double   dt,
    void*    cam,
    int32_t  pass_idx,
    uint32_t frame_stamp);

bool read_pe_identity(uintptr_t base, uint32_t* out_ts, uint32_t* out_sz) noexcept {
    if (!base) return false;
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return false;
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(base + static_cast<uintptr_t>(dos->e_lfanew));
    if (nt->Signature != IMAGE_NT_SIGNATURE) return false;
    if (out_ts) *out_ts = nt->FileHeader.TimeDateStamp;
    if (out_sz) *out_sz = nt->OptionalHeader.SizeOfImage;
    return true;
}

bool env_var_is_set(const char* name) noexcept {
    char buf[8]{};
    return ::GetEnvironmentVariableA(name, buf, static_cast<DWORD>(sizeof(buf))) > 0u;
}

// Holds COM references to the live ImmediateContext render target + inherited engine
// CB0 / CB2..4 / PS SRVs 3..9 / PS Samplers 3..9 so TR_RENDER's DeferredContext records
// 100% identical state for Stellaris's custom ship shaders.
// Slot b1 is intentionally excluded because per-mesh dynamic CBs change per draw and
// every bucket binds its own `custom_cb1` inside `record_bucket_draws_to_deferred_ctx`.
struct OwnedPassTarget {
    com::Rv2ComPtr<com::Rv2ID3D11RenderTargetView>   rtv{};
    com::Rv2ComPtr<com::Rv2ID3D11DepthStencilView>   dsv{};
    com::Rv2Viewport                                 viewport{};
    com::Rv2ComPtr<com::Rv2ID3D11Buffer>             vs_cb0{};
    com::Rv2ComPtr<com::Rv2ID3D11Buffer>             vs_cbs_2_4[3]{};
    com::Rv2ComPtr<com::Rv2ID3D11Buffer>             ps_cb0{};
    com::Rv2ComPtr<com::Rv2ID3D11Buffer>             ps_cbs_2_4[3]{};
    com::Rv2ComPtr<com::Rv2ID3D11ShaderResourceView> ps_srvs_3_9[7]{};
    com::Rv2ComPtr<com::Rv2ID3D11SamplerState>       ps_smps_3_9[7]{};
    uint64_t                                         scene_gen       = 0u;
    uint64_t                                         device_gen      = 0u;
    uint64_t                                         binding_version = 0u;
    bool                                             valid           = false;

    void reset(bool detach_only) noexcept {
        if (detach_only) {
            (void)rtv.detach();
            (void)dsv.detach();
            (void)vs_cb0.detach();
            (void)ps_cb0.detach();
            for (auto& p : vs_cbs_2_4) (void)p.detach();
            for (auto& p : ps_cbs_2_4) (void)p.detach();
            for (auto& p : ps_srvs_3_9) (void)p.detach();
            for (auto& p : ps_smps_3_9) (void)p.detach();
        } else {
            rtv.reset();
            dsv.reset();
            vs_cb0.reset();
            ps_cb0.reset();
            for (auto& p : vs_cbs_2_4) p.reset();
            for (auto& p : ps_cbs_2_4) p.reset();
            for (auto& p : ps_srvs_3_9) p.reset();
            for (auto& p : ps_smps_3_9) p.reset();
        }
        viewport        = {};
        scene_gen       = 0u;
        device_gen      = 0u;
        binding_version = 0u;
        valid           = false;
    }

    [[nodiscard]] gpu_scene::Rv2GpuSceneRenderer::PassTarget to_raw() const noexcept {
        gpu_scene::Rv2GpuSceneRenderer::PassTarget t{};
        t.rtv          = rtv.get();
        t.dsv          = dsv.get();
        t.viewport     = viewport;
        t.bind_targets = (rtv.get() != nullptr || dsv.get() != nullptr);
        t.bind_vp      = (viewport.Width > 0.0f && viewport.Height > 0.0f);
        t.vs_cb0       = vs_cb0.get();
        t.ps_cb0       = ps_cb0.get();
        for (size_t i = 0u; i < 3u; ++i) {
            t.vs_cbs_2_4[i] = vs_cbs_2_4[i].get();
            t.ps_cbs_2_4[i] = ps_cbs_2_4[i].get();
        }
        for (size_t i = 0u; i < 7u; ++i) {
            t.ps_srvs_3_9[i] = ps_srvs_3_9[i].get();
            t.ps_smps_3_9[i] = ps_smps_3_9[i].get();
        }
        return t;
    }

    // Compare only stable per-frame/per-scene handles (rtv, dsv, viewport, scene_gen,
    // device_gen, ps_srvs_3_9, ps_smps_3_9). Check the acquired list's own pass
    // version against the current target and bucket bindings so CommandLists freshly
    // re-recorded on TR_RENDER during `UpdateEngineSubsystems` after a mid-frame bucket
    // discovery hit on the very same frame! Dynamic rotating CBs (b0 Common, b2..b4) are
    // mirrored into persistent 4 KiB shadow CBs via GPU-to-GPU CopySubresourceRegion.
    [[nodiscard]] uint32_t diff_mask_stable(const OwnedPassTarget& o) const noexcept {
        uint32_t m = 0u;
        if (!valid || !o.valid) m |= 0x001u;
        if (rtv.get() != o.rtv.get()) m |= 0x002u;
        if (dsv.get() != o.dsv.get()) m |= 0x004u;
        if (std::memcmp(&viewport, &o.viewport, sizeof(viewport)) != 0) m |= 0x008u;
        if (scene_gen != o.scene_gen) m |= 0x010u;
        if (device_gen != o.device_gen) m |= 0x020u;
        for (size_t i = 0u; i < 7u; ++i) {
            if (ps_srvs_3_9[i].get() != o.ps_srvs_3_9[i].get()) {
                m |= 0x200u;
                break;
            }
        }
        for (size_t i = 0u; i < 7u; ++i) {
            if (ps_smps_3_9[i].get() != o.ps_smps_3_9[i].get()) {
                m |= 0x400u;
                break;
            }
        }
        return m;
    }
};

void capture_live_pass_target(
    com::Rv2ID3D11DeviceContext* imm_ctx,
    uint64_t                     scene_gen,
    uint64_t                     device_gen,
    uint64_t                     binding_version,
    OwnedPassTarget&             out) noexcept
{
    out.reset(false);
    if (!imm_ctx) return;
    const auto* vt = imm_ctx->lpVtbl;

    com::Rv2ID3D11RenderTargetView* raw_rtv = nullptr;
    com::Rv2ID3D11DepthStencilView* raw_dsv = nullptr;
    vt->OMGetRenderTargets(imm_ctx, 1u, &raw_rtv, &raw_dsv);
    out.rtv.reset(raw_rtv);
    out.dsv.reset(raw_dsv);

    uint32_t num_vp = 1u;
    vt->RSGetViewports(imm_ctx, &num_vp, &out.viewport);

    com::Rv2ID3D11Buffer* raw_vs_cb0 = nullptr;
    com::Rv2ID3D11Buffer* raw_ps_cb0 = nullptr;
    com::Rv2ID3D11Buffer* raw_vs_2_4[3]{};
    com::Rv2ID3D11Buffer* raw_ps_2_4[3]{};
    vt->VSGetConstantBuffers(imm_ctx, 0u, 1u, &raw_vs_cb0);
    vt->PSGetConstantBuffers(imm_ctx, 0u, 1u, &raw_ps_cb0);
    vt->VSGetConstantBuffers(imm_ctx, 2u, 3u, raw_vs_2_4);
    vt->PSGetConstantBuffers(imm_ctx, 2u, 3u, raw_ps_2_4);
    out.vs_cb0.reset(raw_vs_cb0);
    out.ps_cb0.reset(raw_ps_cb0);
    for (size_t i = 0u; i < 3u; ++i) {
        out.vs_cbs_2_4[i].reset(raw_vs_2_4[i]);
        out.ps_cbs_2_4[i].reset(raw_ps_2_4[i]);
    }

    com::Rv2ID3D11ShaderResourceView* raw_ps_srvs[7]{};
    com::Rv2ID3D11SamplerState*       raw_ps_smps[7]{};
    vt->PSGetShaderResources(imm_ctx, 3u, 7u, raw_ps_srvs);
    vt->PSGetSamplers(imm_ctx, 3u, 7u, raw_ps_smps);
    for (size_t i = 0u; i < 7u; ++i) {
        out.ps_srvs_3_9[i].reset(raw_ps_srvs[i]);
        out.ps_smps_3_9[i].reset(raw_ps_smps[i]);
    }

    out.scene_gen       = scene_gen;
    out.device_gen      = device_gen;
    out.binding_version = binding_version;
    out.valid           = (out.rtv.get() != nullptr && num_vp >= 1u &&
                           out.viewport.Width > 0.0f && out.viewport.Height > 0.0f &&
                           out.vs_cb0.get() != nullptr);
}

struct SavedFrameScope {
    bool                 in_frame                     = false;
    bool                 frame_evaluated              = false;
    bool                 frame_counted                = false;
    uint8_t              cur_b_outer_loop             = 0u;
    bool                 cur_in_midtick               = false;
    bool                 cur_is_paused                = false;
    bool                 midtick_light_frame          = false;
    bool                 defer_for_sim                = false;
    bool                 qt_replayed_this_frame       = false;
    bool                 qt_captured_this_frame       = false;
    bool                 particles_skipped_this_frame = false;
    uint64_t             qt_replay_evict_epoch        = 0u;
    bool                 native_opaque_pass           = false;
    int64_t              frame_begin_qpc              = 0;
    int64_t              cur_frame_render_qpc         = 0;
    Rv2InterpolationStep cur_step{};
};

struct Rv2PipelineBridgeRuntime {
    std::atomic<bool>              active{false};
    bool                           installed              = false;
    bool                           hooks_installed        = false;
    uintptr_t                      exe_base               = 0u;
    MtLogFn                        log_fn                 = nullptr;
    Rv2Config                      cfg{};
    FnAdvanceTick                  orig_advance_tick      = nullptr;
    FnUpdateAndCullQuadtree        orig_quadtree          = nullptr;
    FnPdxMeshObjectDtor            orig_mesh_obj_dtor     = nullptr;
    FnPdxParticleSysObjDtor        orig_particle_obj_dtor = nullptr;
    FnPdxSpriteSysObjDtor          orig_sprite_obj_dtor   = nullptr;
    FnParticleMgrUpdate            orig_particle_mgr_upd  = nullptr;
    bool                           advance_tick_hooked    = false;
    bool                           particle_mgr_hooked    = false;

    std::unique_ptr<Rv2PipelineController> controller{};

    // Persistent 4 KiB GPU-side shadow CBs bound into TR_RENDER CommandLists so rotating
    // engine b0 (Common) / b2..b4 dynamic CBs mirror via 0.5-us GPU CopySubresourceRegion!
    com::Rv2ComPtr<com::Rv2ID3D11Buffer> shadow_vs_cb0{};
    com::Rv2ComPtr<com::Rv2ID3D11Buffer> shadow_ps_cb0{};
    com::Rv2ComPtr<com::Rv2ID3D11Buffer> shadow_vs_2_4[3]{};
    com::Rv2ComPtr<com::Rv2ID3D11Buffer> shadow_ps_2_4[3]{};
    bool                                 shadow_cbs_ready = false;

    // Attached GPU scene renderer & captured pass target (synchronized via target_lock_)
    SRWLOCK                        target_lock           = SRWLOCK_INIT;
    gpu_scene::Rv2GpuSceneRenderer* scene_renderer       = nullptr;
    com::Rv2ID3D11Device*          attached_dev          = nullptr;
    uint64_t                       attached_device_gen   = 0u;
    OwnedPassTarget                captured_target{};
    uint64_t                       target_version        = 0u; // written only under exclusive target_lock

    // Cached latest full-frame bucket metadata for publishing at AdvanceTick / UpdateSubsystems
    // (`TR_0_MAIN` only — `nodes` is intentionally kept empty to eliminate 2 x 5.4 MiB/frame copies!)
    Rv2SceneSnapshot               cached_full_snap{};
    bool                           has_cached_full_snap  = false;
    bool                           cl_prewarm_pending    = false;
    uint64_t                       last_prewarm_bver     = 0u;
    uint64_t                       last_prewarm_sgen     = 0u;
    uint64_t                       last_published_seq    = 0u;
    uint64_t                       last_full_snap_seq    = 0u;
    int64_t                        last_full_publish_qpc = 0;
    int32_t                        last_full_date_ticks  = -1;
    int32_t                        last_full_subtick     = -1;
    // Main-thread observations. The absolute handle belongs to one save.
    const void*                    gate_world            = nullptr;
    int32_t                        gate_sys              = -1;
    int32_t                        gate_date             = -1;
    int32_t                        gate_ships            = -1;
    uint64_t                       gate_on_samples       = 0;
    uint64_t                       gate_off_samples      = 0;
    uint64_t                       gate_changes          = 0;
    uint64_t                       gate_drains           = 0;
    uint64_t                       gate_repaid           = 0;
    uint64_t                       gate_discarded        = 0;
    bool                           gate_draining         = false;
    uint32_t                       cl_miss_log_count     = 0u;

    // Re-entrancy stack for nested MidTickRender inside outer UpdateOneFrame
    static constexpr uint32_t      kMaxFrameStackDepth   = 4u;
    SavedFrameScope                frame_stack[kMaxFrameStackDepth]{};
    uint32_t                       frame_depth           = 0u;

    // Guard 2 + 2b: 3 fallback mesh queue caches (`0x02ad9bc0/c70/d20`) +
    // particle/laser pass cache (`0x02ad9dd0` + `0x02ad9e80`) + sprite pass cache (`0x02ad9f60`)
    SRWLOCK                        fb_cache_lock          = SRWLOCK_INIT;
    Rv2FallbackMeshQueueCache      fb_opaque_cache{};
    Rv2FallbackMeshQueueCache      fb_trans_cache{};
    Rv2FallbackMeshQueueCache      fb_extra_cache{};
    Rv2FallbackParticlePassCache   fb_particle_cache{};
    Rv2FallbackParticlePassCache   fb_sprite_cache{};
    Rv2FallbackReplayToken         fb_opaque_tok{};
    Rv2FallbackReplayToken         fb_trans_tok{};
    Rv2FallbackReplayToken         fb_extra_tok{};
    Rv2FallbackReplayToken         fb_particle_tok{};
    Rv2FallbackReplayToken         fb_sprite_tok{};
    std::atomic<bool>              fb_caches_ready{false};
    uint64_t                       fb_evictions                 = 0u;
    uint64_t                       fb_particle_evictions        = 0u;
    uint64_t                       fb_sprite_evictions          = 0u;
    bool                           qt_seen_first_pass           = false;
    bool                           qt_replayed_this_frame       = false;
    bool                           qt_captured_this_frame       = false;
    bool                           particles_skipped_this_frame = false;
    bool                           has_flushed_particles_in_scene = false;
    uint64_t                       qt_replay_evict_epoch        = 0u;
    std::atomic<DWORD>             main_tid{0u};
    std::atomic<bool>              native_hulls_nonempty{false};
    std::atomic<bool>              native_hulls_sampling{false};
    std::atomic<bool>              native_opaque_pass{false};

    // Guard 2c: 72-byte POD weapon laser beam array cache (`CSystemGraphics + 0x80` -> `CBeamGraphicsMgr + 0x08`)
    // Cleared to 0 every frame by `CSystemGraphics::Update_Pre (0x010823b4)` right before `CShipGraphicsManager::Update`.
    std::vector<uint8_t>           fb_beam_bytes{};
    int32_t                        fb_beam_count          = 0;
    uint64_t                       fb_beam_scene_gen      = 0u;
    int32_t                        fb_beam_sys            = -1;
    bool                           fb_beam_valid          = false;
    uint64_t                       fb_beam_replays        = 0u;

    // Per-frame & simulation-slice state (`TR_0_MAIN` only)
    bool                           mp_blocked             = false;
    bool                           in_sim_tick            = false;
    bool                           in_subsys_slice        = false;
    bool                           midtick_light_frame    = false;
    bool                           defer_for_sim          = false;
    // Tick and render timestamps follow chronological order even for frames
    // nested in the enclosing Idle call. Only the frame decision is restored.
    unsigned                       deferred_in_tick       = 0u;
    int64_t                        last_render_end_qpc    = 0;
    int64_t                        last_full_prep_qpc     = 0;
    Rv2LightPrepBudget             prep_budget{};
    uint64_t                       cost_samples           = 0u;
    uint64_t                       cost_backoffs          = 0u;
    uint64_t                       cost_recoveries        = 0u;
    uint64_t                       cost_resets            = 0u;
    uint64_t                       cost_native_checks     = 0u;
    bool                           in_frame               = false;
    bool                           frame_evaluated        = false;
    bool                           frame_counted          = false;
    uint8_t                        cur_b_outer_loop       = 0u;
    bool                           cur_in_midtick         = false;
    bool                           cur_is_paused          = false;
    int32_t                        last_viewed_sys        = -2;
    const void*                    last_game_state        = nullptr;
    Rv2InterpolationStep           cur_step{};
    int64_t                        frame_begin_qpc        = 0;

    // Telemetry counters
    uint64_t                       total_frames           = 0u;
    uint64_t                       midtick_light_frames   = 0u;
    uint64_t                       outer_dedup_frames     = 0u;
    uint64_t                       full_frames            = 0u;
    uint64_t                       ship_mgr_skips         = 0u;
    uint64_t                       quadtree_skips         = 0u;
    uint64_t                       particle_p1_skips      = 0u;
    uint64_t                       gui_guard_skips        = 0u;
    uint64_t                       mandatory_drains       = 0u;
    uint64_t                       fb_replay_ok           = 0u;
    uint64_t                       fb_replay_reject       = 0u;
    uint64_t                       fb_captures            = 0u;
    uint64_t                       qt_diag_calls          = 0u;
    uint64_t                       qt_diag_top            = 0u;
    std::atomic<uint64_t>          qt_diag_offthread_calls{0u};
    std::atomic<uint64_t>          qt_diag_tid_mis{0u};
    uint64_t                       qt_diag_reent          = 0u;
    uint64_t                       qt_diag_par            = 0u;
    uint64_t                       qt_diag_bc0            = 0u;
    uint64_t                       qt_diag_nosnap         = 0u;
    uint64_t                       qt_diag_cap_ok         = 0u;
    uint64_t                       cl_executed            = 0u;
    uint64_t                       cl_fallback_direct     = 0u;
    uint64_t                       sim_slices_tracked     = 0u;
    int64_t                        full_qt_qpc_sum        = 0;
    uint64_t                       full_qt_frames         = 0u;
    int64_t                        full_prep_qpc_sum      = 0;
    uint64_t                       full_prep_frames       = 0u;
    int64_t                        light_prep_qpc_sum     = 0;
    uint64_t                       light_prep_frames      = 0u;
    int64_t                        cur_frame_render_qpc   = 0;
    char                           frames_csv_path[512]{};
    char                           slices_csv_path[512]{};

    // The particle renderer may retain immutable draw data only between
    // successful replays of the exact same native particle pass.
    std::atomic<uint64_t> particle_epoch{1u};
    std::atomic<uint64_t> particle_evict_epoch{0u};

    // Distinguish observed recovery from a reset that discarded the old
    // scene. Every backoff is either recovered, reset, or still in force.
    void reset_prep_budget() noexcept {
        if (prep_budget.native_pacing) ++cost_resets;
        prep_budget.reset();
    }

    void invalidate_fallback_caches() noexcept {
        AcquireSRWLockExclusive(&fb_cache_lock);
        particle_epoch.fetch_add(1u, std::memory_order_release);
        has_flushed_particles_in_scene = false;
        fb_caches_ready.store(false, std::memory_order_release);
        fb_opaque_cache.invalidate();
        fb_trans_cache.invalidate();
        fb_extra_cache.invalidate();
        fb_particle_cache.invalidate();
        fb_sprite_cache.invalidate();
        fb_opaque_tok   = {};
        fb_trans_tok    = {};
        fb_extra_tok    = {};
        fb_particle_tok = {};
        fb_sprite_tok   = {};
        fb_beam_count     = 0;
        fb_beam_scene_gen = 0u;
        fb_beam_sys       = -1;
        fb_beam_valid     = false;
        ReleaseSRWLockExclusive(&fb_cache_lock);
    }
};

static Rv2PipelineBridgeRuntime g_pb{};

static Rv2NativeHullPoses s_native_hulls{};
static Rv2FleetIconPoses s_fleet_icons{};

static thread_local bool t_in_orig_qt_call = false;

struct ScopedThreadBoolGuard {
    bool& flag;
    bool  prev;
    explicit ScopedThreadBoolGuard(bool& f) noexcept : flag(f), prev(f) { flag = true; }
    ~ScopedThreadBoolGuard() noexcept { flag = prev; }
};

inline bool gate_monitor_installed() noexcept {
    return g_pb.active.load(std::memory_order_acquire);
}

inline bool pipeline_work_enabled() noexcept {
    return fleet_scene_enabled() && gate_monitor_installed();
}

inline bool is_on_main_thread() noexcept {
    const DWORD mtid = g_pb.main_tid.load(std::memory_order_relaxed);
    return mtid == 0u || ::GetCurrentThreadId() == mtid;
}

inline void bind_authoritative_main_tid() noexcept {
    const DWORD cur = ::GetCurrentThreadId();
    if (g_pb.main_tid.load(std::memory_order_relaxed) != cur) {
        g_pb.main_tid.store(cur, std::memory_order_relaxed);
    }
}

// The caller holds fb_cache_lock. Always derive translations from the original
// raw queue copies, never from the last adjusted draw or a simulation object.
static void present_native_hulls(void* opaque, void* transparent, void* extra) noexcept {
    const auto seq = g_pb.last_full_snap_seq;
    if (s_native_hulls.advance(seq, g_pb.cur_step.alpha) >= 1.0f) return;
    g_pb.fb_opaque_cache.interpolate_hulls(opaque, seq, s_native_hulls);
    g_pb.fb_trans_cache.interpolate_hulls(transparent, seq, s_native_hulls);
    g_pb.fb_extra_cache.interpolate_hulls(extra, seq, s_native_hulls);
}

uint64_t particle_reuse_epoch() noexcept {
    if (!pipeline_work_enabled() || !g_pb.controller || !is_on_main_thread() ||
        !g_pb.cfg.midtick_light || g_pb.cfg.gpu_fx || !g_pb.particle_mgr_hooked ||
        !g_pb.in_frame || g_pb.mp_blocked || g_pb.cur_is_paused ||
        !g_pb.has_cached_full_snap || !g_pb.fb_caches_ready.load(std::memory_order_acquire) ||
        g_pb.controller->fallback_latch().is_tripped()) return 0u;
    if (g_pb.midtick_light_frame && !g_pb.qt_replayed_this_frame) return 0u;
    if ((g_pb.qt_replayed_this_frame || g_pb.qt_captured_this_frame) &&
        g_pb.particle_evict_epoch.load(std::memory_order_acquire) != g_pb.qt_replay_evict_epoch) {
        return 0u;
    }
    const uint64_t epoch = g_pb.particle_epoch.load(std::memory_order_acquire) & ~(1ull << 63);
    if (epoch == 0u) return 0u;
    return g_pb.particles_skipped_this_frame ? (epoch | (1ull << 63)) : epoch;
}

inline void ensure_worker_started() noexcept {
    if (g_pb.controller && !g_pb.controller->is_worker_running() &&
        pipeline_work_enabled() && !g_pb.mp_blocked) {
        (void)g_pb.controller->start_worker();
    }
}

inline bool in_engine_parallel_block() noexcept {
    return g_pb.exe_base != 0u &&
        *reinterpret_cast<const uint8_t*>(g_pb.exe_base + kRvaInParallelBlockByte) != 0u;
}

// Helper: read current engine session globals via generated SDK layouts (0 raw offsets!)
struct LiveEngineProbe {
    const void* game_state     = nullptr;
    const void* idler          = nullptr;
    int32_t     num_players    = 1;
    int32_t     viewed_sys     = -1;
    int32_t     date_ticks     = 0;
    int32_t     subtick        = 0;
    uint8_t     is_paused      = 0u;
    uint8_t     exiting        = 0u;
    uint8_t     midtick_flag_a = 0u;
    uint8_t     midtick_flag_b = 0u;
    bool        is_minimized   = false;
};

LiveEngineProbe read_live_engine_probe() noexcept {
    LiveEngineProbe p{};
    if (!g_pb.exe_base) return p;
    p.game_state = *reinterpret_cast<const void* const*>(g_pb.exe_base + kRvaGameStatePtr);
    p.idler      = *reinterpret_cast<const void* const*>(g_pb.exe_base + kRvaInGameIdlerPtr);
    p.midtick_flag_a = *reinterpret_cast<const uint8_t*>(g_pb.exe_base + kRvaMidTickFlagA);
    p.midtick_flag_b = *reinterpret_cast<const uint8_t*>(g_pb.exe_base + kRvaMidTickFlagB);
    p.is_minimized   = !mts::s9::s9d_is_window_active();
    if (p.game_state) {
        p.num_players = ::mts::sdk::read_field<int32_t>(p.game_state, v462::CGameStateLayout::kPlayerCountOffset);
        p.date_ticks  = ::mts::sdk::read_field<int32_t>(p.game_state, v462::CGameStateLayout::kDateTicksOffset);
        p.subtick     = ::mts::sdk::read_field<int32_t>(p.game_state, v462::CGameStateLayout::kSubtickOffset);
    }
    if (p.idler) {
        p.viewed_sys = ::mts::sdk::read_field<int32_t>(p.idler, v462::CInGameIdlerLayout::kViewedSystemHandleOffset);
        p.is_paused  = ::mts::sdk::read_field<uint8_t>(p.idler, v462::CInGameIdlerLayout::kIsPausedOffset);
        p.exiting    = ::mts::sdk::read_field<uint8_t>(p.idler, v462::CInGameIdlerLayout::kExitingOffset);
    }
    return p;
}

// Use the same 9281 generation-checked pools and local fleet list as
// DailyUpdate. The graphics manager includes dying objects and the global
// ship list includes ships in other systems. Neither is a fleet count.
int32_t viewed_ship_count(int32_t system) noexcept {
    using namespace ::mts::sdk;
    using SystemDb = PdxRefDatabaseLayout<v462::CPdxRefDatabaseHeaderLayout,
        v462::CPdxRefDatabaseSlotLayout, v462::CGalacticObjectLayout>;
    using FleetDb = PdxRefDatabaseLayout<v462::CPdxRefDatabaseHeaderLayout,
        v462::CPdxRefDatabaseSlotLayout, v462::CFleetLayout>;
    const auto global = [](uint32_t rva) {
        return *reinterpret_cast<const uint8_t* const*>(g_pb.exe_base + rva);
    };
    const auto* const obj_pool = global(daily_rva::kGalObjPoolPtr);
    const auto* const flt_pool = global(daily_rva::kFleetPoolPtr);
    if (!obj_pool || !flt_pool) return -1;
    const auto* const obj = static_cast<const uint8_t*>(
        PdxRefDatabaseView<CGalacticObject,SystemDb>::from_raw(obj_pool).resolve_or_null_object(
            PdxRef<CGalacticObject>::from_raw(static_cast<uint32_t>(system)), nullptr));
    if (!obj) return -1;
    const auto gal_fleets = ::mts::sdk::GalacticObjectFleetsConstView<v462::CGalacticObjectLayout>::from_raw(obj);
    const uint32_t* const fleets = gal_fleets.fleets_data();
    const int32_t n = gal_fleets.fleets_count();
    const auto slots = PdxRefDatabaseView<CFleet,FleetDb>::from_raw(flt_pool).slots_view();
    return rv2_system_ship_count(fleets, n, [&](uint32_t handle) noexcept -> int32_t {
        const auto* const fleet = static_cast<const uint8_t*>(
            slots.resolve_or_null_object(PdxRef<CFleet>::from_raw(handle), nullptr));
        return fleet ? ::mts::sdk::FleetShipsConstView<v462::CFleetLayout>::from_raw(fleet).ship_count() : -1;
    });
}

bool gate_has_time(const Rv2DtConservationTracker& clock) noexcept {
    return clock.accum_ship_dt_real() > 0.0 || clock.accum_ship_dt_sim() > 0.0 ||
           clock.accum_particle_dt() > 0.0 || clock.ship_repay_due();
}

void finish_gate_drain() noexcept {
    if (g_pb.gate_draining && !gate_has_time(g_pb.controller->midtick_scheduler().dt_tracker())) {
        g_pb.gate_draining = false;
        ++g_pb.gate_repaid;
    }
}

// Run only between simulation work and draw preparation. A nested render
// must never walk live fleet arrays in an engine parallel block.
void refresh_fleet_gate() noexcept {
    const uint32_t cutoff = g_pb.cfg.fleet_cutoff;
    if (!cutoff || !gate_monitor_installed() || !g_pb.controller || g_pb.in_sim_tick ||
        g_pb.main_tid.load(std::memory_order_relaxed) == 0u || !is_on_main_thread()) return;
    const auto p = read_live_engine_probe();
    const bool valid = p.game_state && p.idler && p.num_players >= 0 && p.num_players <= 1 &&
        p.viewed_sys >= 0 && !p.exiting && p.date_ticks > 0;
    const bool same = valid && p.game_state == g_pb.gate_world && p.viewed_sys == g_pb.gate_sys &&
        p.date_ticks >= g_pb.gate_date;
    const bool blocked = in_engine_parallel_block();
    if (blocked && same) return;
    const int32_t count = valid && !blocked ? viewed_ship_count(p.viewed_sys) : -1;
    const bool previous = fleet_scene_enabled();
    auto& clock = g_pb.controller->midtick_scheduler().dt_tracker();
    if (g_pb.gate_draining && !same) {
        // An interrupted handoff must not charge the replacement world.
        ++g_pb.gate_discarded;
        clock.reset_accumulators();
        g_pb.gate_draining = false;
    }
    bool enable = !g_pb.gate_draining && rv2_above_cutoff(count, cutoff);
    if (previous && (!enable || !same)) {
        // On a size change inside the same system keep only the clocks.
        // Drop all cached resources and hand deferred time to the next
        // native update before allowing any new lightweight frame.
        const auto old_clock = clock;
        if (same) rv2_restore_for_native_draw(p.game_state, p.viewed_sys, p.date_ticks);
        rv2_on_leave_or_switch_system(-1);
        active_interpolation_lead_us.store(0u, std::memory_order_relaxed);
        active_midtick_target_period_us.store(0u, std::memory_order_relaxed);
        if (!enable) g_pb.controller->set_enabled(false, 250u);
        if (same && gate_has_time(old_clock)) {
            clock = old_clock;
            ++g_pb.gate_drains;
            g_pb.gate_draining = true;
        }
    }
    if (previous != enable) {
        if (enable) {
            g_pb.mp_blocked = false;
            g_pb.controller->set_enabled(true, 250u);
            enable = g_pb.controller->is_enabled();
        }
        fleet_scene_allowed.store(enable, std::memory_order_release);
        if (previous != enable) ++g_pb.gate_changes;
    }
    if (valid && (previous != enable || !same || g_pb.gate_ships < 0 ||
        (count != g_pb.gate_ships && count == static_cast<int32_t>(cutoff))) &&
        g_pb.log_fn && g_pb.gate_changes < 128u && count >= 0) {
        g_pb.log_fn("RV2 FLEET sys=%d ships=%d cutoff=%u active=%u date=%d sub=%d",
            p.viewed_sys, count, cutoff, enable ? 1u : 0u, p.date_ticks, p.subtick);
    }
    if (valid && count >= 0) {
        if (enable) ++g_pb.gate_on_samples;
        else ++g_pb.gate_off_samples;
    }
    g_pb.gate_world = p.game_state;
    g_pb.gate_sys = valid ? p.viewed_sys : -1;
    g_pb.gate_date = p.date_ticks;
    g_pb.gate_ships = count;
}

// Resets all 6 per-pass counts of the 3 mesh queues + particle pass list/groups + sprite groups
// back to 0 (matching `0x003cfd90..0x003cfe2b`) if a partial lightweight replay ever rolls back
// to `orig_quadtree`, ensuring ZERO duplicate items can ever be appended.
void clear_all_raw_render_queues_on_rollback() noexcept {
    if (!g_pb.exe_base) return;
    Rv2FallbackMeshQueueCache::clear_raw_queues(reinterpret_cast<void*>(g_pb.exe_base + kRvaOpaqueMeshQueues));
    Rv2FallbackMeshQueueCache::clear_raw_queues(reinterpret_cast<void*>(g_pb.exe_base + kRvaTransMeshQueues));
    Rv2FallbackMeshQueueCache::clear_raw_queues(reinterpret_cast<void*>(g_pb.exe_base + kRvaExtraMeshQueues));
    Rv2FallbackParticlePassCache::clear_raw_passes(
        reinterpret_cast<void*>(g_pb.exe_base + kRvaParticlePassGroupsHdr),
        reinterpret_cast<void*>(g_pb.exe_base + kRvaParticlePassListHdr));
    Rv2FallbackParticlePassCache::clear_raw_passes(
        reinterpret_cast<void*>(g_pb.exe_base + kRvaSpritePassGroupsHdr),
        nullptr);
}

void trigger_async_worker_prep_for_overlap() noexcept;

inline void close_subsys_overlap_slice(int64_t now_qpc) noexcept {
    if (g_pb.in_subsys_slice) {
        g_pb.in_subsys_slice = false;
        if (g_pb.controller) {
            g_pb.controller->end_sim_slice(now_qpc);
        }
    }
}

// Evaluates current frame's scene validity, lightweight MidTick / same-subtick `b_outer_loop == 1`
// gate, and monotonic C0 `alpha` step ONCE per frame in strict chronological QPC order:
//   - Immediately on `MidTickRender` (`b_outer_loop == 0`, where `UpdateTickSpeed` never runs).
//   - Deferred until post-`UpdateTickSpeed` on outer frames (`b_outer_loop == 1`), so nested
//     `MidTickRender` frames inside `UpdateTickSpeed` keep monotonic QPC order AND even-subtick
//     outer frames see the freshly completed `pos0` snapshot (`same_subtick_or_paused == true`)!
void ensure_current_frame_evaluated(bool force_mandatory_drain = false) noexcept {
    if (!g_pb.in_frame || g_pb.frame_evaluated) {
        return;
    }
    g_pb.frame_evaluated = true;

    if (!pipeline_work_enabled() || !g_pb.controller) {
        g_pb.midtick_light_frame = false;
        g_pb.cur_step            = {};
        g_pb.cur_step.alpha      = 1.0f;
        return;
    }

    const int64_t now_qpc = rv2_qpc_now();
    // On `b_outer_loop != 0` frames, `ensure_current_frame_evaluated()` runs right after
    // `UpdateTickSpeed` (`AdvanceTick`) completes; reset `frame_begin_qpc` so `light_prep_avg` /
    // `full_prep_avg` measure pure 3D frame preparation without counting `AdvanceTick` sim time!
    if (g_pb.cur_b_outer_loop != 0u) {
        g_pb.frame_begin_qpc = now_qpc;
    }
    const LiveEngineProbe probe = read_live_engine_probe();
    g_pb.cur_is_paused = (probe.is_paused != 0u);

    if (g_pb.cfg.fleet_cutoff && (probe.game_state != g_pb.gate_world ||
        probe.viewed_sys != g_pb.gate_sys || probe.exiting || probe.num_players > 1)) {
        // A camera change can arrive during a nested render. Invalidate
        // before drawing and wait for the next safe membership read.
        rv2_on_leave_or_switch_system(-1);
        fleet_scene_allowed.store(false, std::memory_order_release);
        ++g_pb.gate_changes;
        g_pb.gate_sys = -1;
        g_pb.midtick_light_frame = false;
        g_pb.cur_step = {};
        g_pb.cur_step.alpha = 1.0f;
        return;
    }
    const bool is_mp      = (probe.num_players > 1);
    const bool is_exiting = (probe.exiting != 0u);
    const bool save_or_world_changed =
        (g_pb.last_game_state != nullptr && probe.game_state != g_pb.last_game_state) ||
        (g_pb.last_full_date_ticks > 0 && probe.date_ticks > 0 && probe.date_ticks < g_pb.last_full_date_ticks);
    g_pb.last_game_state = probe.game_state;

    if (is_mp != g_pb.mp_blocked) {
        g_pb.mp_blocked = is_mp;
        g_pb.controller->set_enabled(!is_mp, 250u);
        if (is_mp) {
            rv2_on_leave_or_switch_system(-1);
        }
    }

    const bool sys_changed = (probe.viewed_sys != g_pb.last_viewed_sys);
    const bool leaving_sys =
        (probe.viewed_sys < 0) &&
        (g_pb.last_viewed_sys >= 0 || g_pb.has_cached_full_snap ||
         g_pb.fb_caches_ready.load(std::memory_order_acquire) || has_rv2_scene_live_state());

    if (is_exiting || save_or_world_changed || leaving_sys ||
        (sys_changed && g_pb.last_viewed_sys != -2)) {
        rv2_on_leave_or_switch_system((is_exiting || is_mp) ? -1 : probe.viewed_sys);
    } else if (sys_changed) {
        g_pb.last_viewed_sys      = probe.viewed_sys;
        g_pb.has_cached_full_snap = false;
        g_pb.deferred_in_tick = 0u;
        g_pb.defer_for_sim = false;
        g_pb.last_full_prep_qpc = 0;
        g_pb.reset_prep_budget();
        g_pb.last_full_date_ticks = -1;
        g_pb.last_full_subtick    = -1;
        g_pb.invalidate_fallback_caches();
        g_pb.controller->midtick_scheduler().dt_tracker().reset_accumulators();
    }

    if (g_pb.mp_blocked || !g_pb.controller->is_enabled()) {
        g_pb.controller->midtick_scheduler().dt_tracker().reset_accumulators();
        g_pb.midtick_light_frame = false;
        g_pb.cur_step            = {};
        g_pb.cur_step.alpha      = 1.0f;
        g_pb.frame_counted       = true;
        ++g_pb.full_frames;
        return;
    }

    const bool same_subtick_or_paused =
        (probe.is_paused != 0u) ||
        (g_pb.has_cached_full_snap &&
         g_pb.last_full_date_ticks == probe.date_ticks &&
         g_pb.last_full_subtick == probe.subtick);
    const bool is_mandatory_drain = force_mandatory_drain || probe.is_minimized;

    Rv2MidTickGateInput gate{};
    gate.rv2_enable             = g_pb.cfg.enable;
    gate.rv2_pipeline           = g_pb.cfg.pipeline;
    // The age limit is a request. Protected simulation work can postpone
    // refresh past the deadline. Service outstanding ship time only outside it.
    const auto& debt = g_pb.controller->midtick_scheduler().dt_tracker();
    const bool in_parallel_blk = in_engine_parallel_block();
    const double qpc_hz = static_cast<double>(rv2_qpc_freq());
    const double pose_age_s =
        (g_pb.has_cached_full_snap && g_pb.last_full_publish_qpc > 0 &&
         now_qpc > g_pb.last_full_publish_qpc && qpc_hz > 0.0)
            ? (static_cast<double>(now_qpc - g_pb.last_full_publish_qpc) / qpc_hz)
            : debt.accum_ship_dt_sim();
    const double est_sub_s = (qpc_hz > 0.0)
        ? (static_cast<double>(g_pb.controller->midtick_scheduler().estimated_subtick_qpc()) / qpc_hz)
        : 0.200;
    const double ship_pose_cap_s = (probe.game_state != nullptr && probe.subtick == 9)
        ? std::clamp(est_sub_s * 0.50, 0.095, 0.125)
        : 0.175;
    const bool refresh = !probe.is_paused && !in_parallel_blk &&
        (pose_age_s >= ship_pose_cap_s || debt.needs_ship_refresh());
    const double since_render = g_pb.last_render_end_qpc && qpc_hz > 0 ?
        double(now_qpc - g_pb.last_render_end_qpc) / qpc_hz : 0.0;
    const bool adjacent = (g_pb.last_full_date_ticks == probe.date_ticks &&
        g_pb.last_full_subtick + 1 == probe.subtick) ||
        (g_pb.last_full_subtick == 9 && probe.subtick == 0 && g_pb.last_full_date_ticks > 0 &&
         int64_t(probe.date_ticks) - g_pb.last_full_date_ticks == 24);
    // Avoid stacking the entire scene build on two already costly
    // simulation intervals. Only bridge immediately adjacent subticks and
    // drain at the next safe opportunity. The normal gate below still
    // enforces scene identity, single-player, pause, and cache validity.
    const bool slow_prep = qpc_hz > 0.0 && g_pb.last_full_prep_qpc >= qpc_hz * 0.010;
    g_pb.defer_for_sim = slow_prep && g_pb.cur_in_midtick && g_pb.in_sim_tick && !g_pb.cur_is_paused &&
        g_pb.cfg.native_hits && g_pb.cfg.particle_step_ms && !sys_changed &&
        // Long AI slices are precisely where a stacked refresh costs
        // the most. Cover gaps up to one native time step. A stall or
        // an existing repayment still takes the original safe path.
        since_render >= 0.010 && since_render < 0.100 && g_pb.deferred_in_tick < 2 &&
        !debt.needs_ship_refresh() && pose_age_s < 0.375 && debt.accum_ship_dt_sim() < 0.355 &&
        g_pb.has_cached_full_snap && (same_subtick_or_paused || adjacent);
    const bool finish_at_safe_point = in_parallel_blk && adjacent && g_pb.deferred_in_tick != 0 &&
        g_pb.cur_in_midtick && g_pb.in_sim_tick && g_pb.cfg.native_hits && !sys_changed;
    // A full pose at the end of the previous tick can leave particles
    // due immediately after the two simulation-heavy frames. Use the
    // next light pass for particles, then refresh the pose. This slot
    // does not set defer_for_sim: the native particle pass must run.
    const bool particles_first = slow_prep && g_pb.cur_in_midtick && g_pb.in_sim_tick &&
        adjacent && !sys_changed && !g_pb.cur_is_paused && !in_parallel_blk &&
        g_pb.deferred_in_tick == 2 && g_pb.cfg.native_hits && g_pb.cfg.particle_step_ms &&
        g_pb.particle_mgr_hooked && pose_age_s < 0.300 && debt.needs_particle_slot();
    gate.rv2_midtick_light = g_pb.cfg.midtick_light &&
        ((same_subtick_or_paused && !refresh) || g_pb.defer_for_sim || finish_at_safe_point || particles_first);
    gate.fallback_tripped       = g_pb.controller->fallback_latch().is_tripped();
    gate.num_players            = probe.num_players;
    gate.midtick_flag_a         = probe.midtick_flag_a;
    gate.midtick_flag_b         = probe.midtick_flag_b;
    gate.b_outer_loop           = g_pb.cur_b_outer_loop;
    gate.viewed_system_id       = probe.viewed_sys;
    gate.idler_exiting          = probe.exiting;
    gate.is_paused              = probe.is_paused;
    gate.has_completed_snap     = g_pb.has_cached_full_snap &&
                                  (!g_pb.cfg.midtick_light || g_pb.fb_caches_ready.load(std::memory_order_acquire)) &&
                                  (g_pb.scene_renderer != nullptr && g_pb.scene_renderer->is_initialized());
    gate.current_scene_gen      = g_pb.controller->current_scene_gen();
    gate.snapshot_scene_gen     = g_pb.has_cached_full_snap ? g_pb.cached_full_snap.gen.scene_gen : 0u;
    gate.snapshot_viewed_sys    = g_pb.has_cached_full_snap ? g_pb.cached_full_snap.viewed_system_id : -1;
    gate.same_subtick_or_paused = same_subtick_or_paused;
    gate.is_day_boundary        = (probe.game_state != nullptr && probe.subtick == 0);
    gate.is_ai_subtick          = (probe.game_state != nullptr && probe.subtick == 4);
    gate.is_mandatory_drain     = is_mandatory_drain;
    gate.ease_late_pose         = g_pb.cfg.interpolation_lead_us != 0u;
    gate.staggered_refresh      = adjacent && g_pb.deferred_in_tick && !in_parallel_blk && gate.ease_late_pose;

    g_pb.cur_step = g_pb.controller->midtick_scheduler().compute_frame_step(
        gate, now_qpc, g_pb.last_full_snap_seq, g_pb.last_full_publish_qpc, 0u);
    g_pb.midtick_light_frame = g_pb.cur_step.use_midtick_light;
    g_pb.defer_for_sim = g_pb.defer_for_sim && g_pb.midtick_light_frame;
    if (!g_pb.midtick_light_frame) g_pb.deferred_in_tick = 0;
    else if (g_pb.defer_for_sim || particles_first) ++g_pb.deferred_in_tick;
    else if (!finish_at_safe_point) g_pb.deferred_in_tick = 0;
    g_pb.frame_counted       = true;

    if (g_pb.midtick_light_frame) {
        ++g_pb.midtick_light_frames;
        if (g_pb.cur_b_outer_loop != 0u) {
            ++g_pb.outer_dedup_frames;
        }
    } else {
        ++g_pb.full_frames;
    }
}

// Publishes lightweight bucket + camera metadata (`0` `Rv2GpuPoseInput` node copies, saving
// 10.7 MiB/frame!) to `Rv2PipelineController` so `TR_RENDER` records the ~93-bucket
// `ID3D11CommandList` concurrently on CCD1 while `TR_0_MAIN` runs `UpdateEngineSubsystems`
// or `AdvanceTick`!
void trigger_async_worker_prep_for_overlap() noexcept {
    if (!pipeline_work_enabled() || !g_pb.controller ||
        !g_pb.has_cached_full_snap || g_pb.mp_blocked) {
        return;
    }
    ensure_worker_started();
    if (!g_pb.controller->is_enabled()) {
        return;
    }
    const uint64_t cur_sgen = g_pb.controller->current_scene_gen();
    uint64_t       cur_bver = 0u;
    bool           have_target = false;
    {
        AcquireSRWLockShared(&g_pb.target_lock);
        have_target = (g_pb.scene_renderer != nullptr &&
                       g_pb.scene_renderer->is_initialized() &&
                       g_pb.captured_target.valid &&
                       g_pb.captured_target.scene_gen == cur_sgen);
        if (g_pb.scene_renderer != nullptr) {
            cur_bver = g_pb.scene_renderer->binding_version();
        }
        // Reuse the binding version captured with these buckets, even for prewarm.
        g_pb.cached_full_snap.opaque_pass.target = have_target ? g_pb.target_version : 0u;
        ReleaseSRWLockShared(&g_pb.target_lock);
    }

    const int64_t now_qpc = rv2_qpc_now();
    (void)g_pb.controller->publish_bucket_metadata_for_overlap(
        g_pb.cached_full_snap,
        g_pb.cur_step.alpha,
        g_pb.cur_is_paused,
        g_pb.midtick_light_frame,
        now_qpc);
    g_pb.last_published_seq = g_pb.last_full_snap_seq;

    if (have_target) {
        g_pb.cl_prewarm_pending = true;
        g_pb.last_prewarm_sgen  = cur_sgen;
        g_pb.last_prewarm_bver  = cur_bver;
    } else {
        g_pb.cl_prewarm_pending = false;
    }
}

// Callback invoked ON `TR_RENDER` background thread inside `Rv2PipelineController::worker_pack_and_record`
// to record all cross-empire opaque ship bucket draws into `ID3D11DeferredContext -> ID3D11CommandList`!
HRESULT rv2_worker_record_opaque_pass(
    void*                        /*user_ctx*/,
    com::Rv2ID3D11DeviceContext* dctx,
    const Rv2PreparedFrame&      frame,
    uint32_t*                    io_draw_count) noexcept
{
    if (!dctx || frame.packed_buckets.empty()) {
        return S_OK;
    }

    AcquireSRWLockShared(&g_pb.target_lock);
    gpu_scene::Rv2GpuSceneRenderer* renderer = g_pb.scene_renderer;
    const bool ok_target =
        (pipeline_work_enabled() && g_pb.captured_target.valid &&
         g_pb.captured_target.scene_gen == frame.gen.scene_gen && renderer != nullptr &&
         frame.opaque_pass.matches(g_pb.target_version, renderer->binding_version()) &&
         renderer->is_initialized());
    if (!ok_target) {
        ReleaseSRWLockShared(&g_pb.target_lock);
        return S_OK;
    }

    const gpu_scene::Rv2GpuSceneRenderer::PassTarget raw_target = [&]() noexcept {
        gpu_scene::Rv2GpuSceneRenderer::PassTarget t = g_pb.captured_target.to_raw();
        if (g_pb.shadow_cbs_ready) {
            t.vs_cb0 = g_pb.shadow_vs_cb0.get();
            t.ps_cb0 = g_pb.shadow_ps_cb0.get();
            for (size_t i = 0u; i < 3u; ++i) {
                t.vs_cbs_2_4[i] = g_pb.captured_target.vs_cbs_2_4[i] ? g_pb.shadow_vs_2_4[i].get() : nullptr;
                t.ps_cbs_2_4[i] = g_pb.captured_target.ps_cbs_2_4[i] ? g_pb.shadow_ps_2_4[i].get() : nullptr;
            }
        }
        return t;
    }();
    const uint64_t bver_before = frame.opaque_pass.bindings;

    uint32_t draws = 0u;
    const HRESULT hr = renderer->record_bucket_draws_to_deferred_ctx(
        dctx,
        raw_target,
        frame.packed_buckets.data(),
        frame.packed_buckets.size(),
        &draws);
    const uint64_t bver_after = renderer->binding_version();
    if (SUCCEEDED(hr) && draws > 0u && bver_before == bver_after) {
        if (io_draw_count) *io_draw_count += draws;
    }
    ReleaseSRWLockShared(&g_pb.target_lock);
    return hr;
}

// ============================================================================
// Exclusive Detour: CGameState::AdvanceTick (0x002ee290)
// Brackets the ACTUAL multi-millisecond simulation tick so TR_RENDER overlaps
// directly with AdvanceTick on the shared 10 MHz QPC timeline!
// ============================================================================
void cb_on_sim_tick_begin() noexcept;
void cb_on_sim_tick_end(uint8_t ran) noexcept;

void __fastcall hk_AdvanceTick(void* game_state, uint64_t a2, uint64_t a3, uint64_t a4) {
    cb_on_sim_tick_begin();
    g_pb.orig_advance_tick(game_state, a2, a3, a4);
    cb_on_sim_tick_end(1u);
}

// ============================================================================
// Exclusive Detour: CPdxMeshObject::~CPdxMeshObject (0x01c43080)
// Guarantees 0 dangling CPdxMeshObject* pointers in Guard 2 fallback caches!
// ============================================================================
void* __fastcall hk_PdxMeshObjectDtor(void* mesh_obj, uint32_t flags) {
    if (mesh_obj != nullptr) {
        const uintptr_t p = reinterpret_cast<uintptr_t>(mesh_obj);
        if (g_pb.fb_caches_ready.load(std::memory_order_acquire) ||
            g_pb.native_hulls_nonempty.load(std::memory_order_acquire)) {
            AcquireSRWLockExclusive(&g_pb.fb_cache_lock);
            s_native_hulls.evict_mesh(p);
            if (g_pb.fb_caches_ready.load(std::memory_order_relaxed)) {
                const uint32_t ev =
                    g_pb.fb_opaque_cache.evict_mesh_object(p) +
                    g_pb.fb_trans_cache.evict_mesh_object(p) +
                    g_pb.fb_extra_cache.evict_mesh_object(p);
                g_pb.fb_evictions += ev;
            }
            ReleaseSRWLockExclusive(&g_pb.fb_cache_lock);
        }
        on_mesh_object_destroyed(mesh_obj);
    }
    return g_pb.orig_mesh_obj_dtor(mesh_obj, flags);
}

// ============================================================================
// Exclusive Detours: ~CPdxParticleSysObj (0x01c491d0) & ~CPdxSpriteSysObj (0x01c4c390)
// Guarantees 0 dangling particle/ribbon/sprite pointers in Guard 2b pass caches!
// ============================================================================
void* __fastcall hk_PdxParticleSysObjDtor(void* sys_obj, uint32_t flags) {
    if (sys_obj != nullptr && g_pb.fb_caches_ready.load(std::memory_order_acquire)) {
        const uintptr_t p = reinterpret_cast<uintptr_t>(sys_obj);
        AcquireSRWLockExclusive(&g_pb.fb_cache_lock);
        if (g_pb.fb_caches_ready.load(std::memory_order_relaxed)) {
            const auto evicted = g_pb.fb_particle_cache.evict_object(p);
            g_pb.fb_particle_evictions += evicted;
            if (evicted) g_pb.particle_evict_epoch.fetch_add(1u, std::memory_order_release);
        }
        ReleaseSRWLockExclusive(&g_pb.fb_cache_lock);
    }
    return g_pb.orig_particle_obj_dtor(sys_obj, flags);
}

void* __fastcall hk_PdxSpriteSysObjDtor(void* sprite_obj, uint32_t flags) {
    if (sprite_obj != nullptr && g_pb.fb_caches_ready.load(std::memory_order_acquire)) {
        const uintptr_t p = reinterpret_cast<uintptr_t>(sprite_obj);
        AcquireSRWLockExclusive(&g_pb.fb_cache_lock);
        if (g_pb.fb_caches_ready.load(std::memory_order_relaxed)) {
            g_pb.fb_sprite_evictions += g_pb.fb_sprite_cache.evict_object(p);
        }
        ReleaseSRWLockExclusive(&g_pb.fb_cache_lock);
    }
    return g_pb.orig_sprite_obj_dtor(sprite_obj, flags);
}

// ============================================================================
// Exclusive Detour: CPdxParticleMgr::Update (0x01e93d20)
// Skips CPU ParticleP1 & ParticleP2 on lightweight & staggered `pos0` frames while
// strictly conserving `double dt` (`0` spawn/ribbon time loss!).
// ============================================================================
void __fastcall hk_ParticleMgrUpdate(
    void*        mgr,
    double       dt,
    const float* cam_pos,
    const float* cam_dir)
{
    if (!is_on_main_thread()) {
        g_pb.orig_particle_mgr_upd(mgr, dt, cam_pos, cam_dir);
        return;
    }
    g_pb.particles_skipped_this_frame = false;
    if (!fleet_scene_enabled()) {
        if (g_pb.gate_draining && g_pb.controller) {
            // Repay the captured clock only on the original manager thread.
            auto& clock = g_pb.controller->midtick_scheduler().dt_tracker();
            if (clock.accum_particle_dt() > 0.0) {
                (void)clock.filter_particle_mgr_dt(false, false, &dt);
                finish_gate_drain();
            }
        }
        g_pb.orig_particle_mgr_upd(mgr, dt, cam_pos, cam_dir);
        return;
    }
    if (g_pb.cfg.midtick_light &&
        pipeline_work_enabled() && g_pb.controller && !g_pb.mp_blocked) {
        ensure_current_frame_evaluated();
        auto& tracker = g_pb.controller->midtick_scheduler().dt_tracker();
        const bool allow_pos0_stagger =
            !g_pb.cur_is_paused &&
            g_pb.last_viewed_sys >= 0 &&
            g_pb.has_cached_full_snap &&
            g_pb.fb_caches_ready.load(std::memory_order_acquire) &&
            g_pb.has_flushed_particles_in_scene &&
            !g_pb.native_opaque_pass.load(std::memory_order_acquire);
        bool skip = tracker.defer_particles(
            g_pb.midtick_light_frame, g_pb.cur_is_paused,
            dt, g_pb.cfg.particle_step_ms, allow_pos0_stagger);
        if (g_pb.midtick_light_frame && allow_pos0_stagger && g_pb.cfg.particle_step_ms) {
            const double due = dt + tracker.accum_particle_dt();
            // Reserve the front of the tick for simulation. The next
            // available light updates process native 100 ms slices in
            // sequence, retaining any remainder in the tracker.
            if (g_pb.defer_for_sim && due < 0.215) skip = true;
            else if (due >= 0.068) skip = false;
        }
        const bool pay = allow_pos0_stagger && g_pb.cfg.particle_step_ms && g_pb.midtick_light_frame;
        const bool skip_update = tracker.filter_particle_mgr_dt(skip, g_pb.cur_is_paused, &dt, pay);
        if (skip_update) {
            g_pb.particles_skipped_this_frame = true;
            ++g_pb.particle_p1_skips;
            return;
        }
    }
    if (g_pb.last_viewed_sys >= 0) {
        g_pb.has_flushed_particles_in_scene = true;
    }
    g_pb.particle_epoch.fetch_add(1u, std::memory_order_release);
    g_pb.orig_particle_mgr_upd(mgr, dt, cam_pos, cam_dir);
}

// ============================================================================
// Exclusive Detour: CPdxEntityWorld::UpdateAndCullQuadtree (0x010c3100)
// ============================================================================
void __fastcall hk_UpdateAndCullQuadtree(
    int32_t  node_idx,
    int32_t  level,
    void*    node_ptr,
    uint8_t  b_cull,
    void*    world,
    double   dt,
    void*    cam,
    int32_t  pass_idx,
    uint32_t frame_stamp)
{
    const bool active = pipeline_work_enabled();
    if (!active) {
        g_pb.orig_quadtree(node_idx, level, node_ptr, b_cull, world, dt, cam, pass_idx, frame_stamp);
        return;
    }
    const bool is_top_level = (node_idx == 0 && level == 0);
    const DWORD mtid = g_pb.main_tid.load(std::memory_order_relaxed);
    const bool on_main_tid = (mtid == 0u || ::GetCurrentThreadId() == mtid);
    if (!on_main_tid) {
        if (active) {
            g_pb.qt_diag_offthread_calls.fetch_add(1u, std::memory_order_relaxed);
            if (is_top_level) {
                g_pb.qt_diag_tid_mis.fetch_add(1u, std::memory_order_relaxed);
            }
        }
        g_pb.orig_quadtree(node_idx, level, node_ptr, b_cull, world, dt, cam, pass_idx, frame_stamp);
        return;
    }

    if (active) {
        ++g_pb.qt_diag_calls;
        if (is_top_level) {
            ++g_pb.qt_diag_top;
            if (t_in_orig_qt_call) {
                ++g_pb.qt_diag_reent;
            }
        }
    }

    const bool is_main_top_level = is_top_level && !t_in_orig_qt_call;
    const bool in_parallel =
        (g_pb.exe_base != 0u) &&
        (*reinterpret_cast<const uint8_t*>(g_pb.exe_base + kRvaInParallelBlockByte) != 0u);

    if (active && g_pb.controller && is_main_top_level) {
        ensure_current_frame_evaluated();
    }

    // Lightweight MidTick / same-subtick outer-dedup fast path (ONLY active when `cfg.midtick_light`):
    // Replays cached fallback 80B mesh queues + `CPdxParticlePassList`/`PassGroups` + sprite groups!
    // Safe even while `*kRvaInParallelBlockByte != 0u` because all 5 caches are protected by
    // `fb_cache_lock`, read only our cached copies, and write exclusively to main-thread render queues!
    if (g_pb.cfg.midtick_light &&
        active && g_pb.controller && is_main_top_level && g_pb.midtick_light_frame) {
        if (!g_pb.qt_replayed_this_frame) {
            const uint64_t cur_sgen = g_pb.controller->current_scene_gen();
            const int32_t  cur_sys  = g_pb.last_viewed_sys;
            void* const q_opaque    = reinterpret_cast<void*>(g_pb.exe_base + kRvaOpaqueMeshQueues);
            void* const q_trans     = reinterpret_cast<void*>(g_pb.exe_base + kRvaTransMeshQueues);
            void* const q_extra     = reinterpret_cast<void*>(g_pb.exe_base + kRvaExtraMeshQueues);
            void* const p_groups    = reinterpret_cast<void*>(g_pb.exe_base + kRvaParticlePassGroupsHdr);
            void* const p_list      = reinterpret_cast<void*>(g_pb.exe_base + kRvaParticlePassListHdr);
            void* const s_groups    = reinterpret_cast<void*>(g_pb.exe_base + kRvaSpritePassGroupsHdr);

            // Only replay if queues are clean (not double-populating) and all 5 caches match!
            uint64_t replay_ev_ep = 0u;
            AcquireSRWLockShared(&g_pb.fb_cache_lock);
            const bool ok_op = g_pb.fb_opaque_cache.replay_into_raw_queues(
                q_opaque, g_pb.fb_opaque_tok, cur_sgen, cur_sys);
            const bool ok_tr = ok_op && g_pb.fb_trans_cache.replay_into_raw_queues(
                q_trans, g_pb.fb_trans_tok, cur_sgen, cur_sys);
            const bool ok_ex = ok_tr && g_pb.fb_extra_cache.replay_into_raw_queues(
                q_extra, g_pb.fb_extra_tok, cur_sgen, cur_sys);
            const bool ok_pt = ok_ex && g_pb.fb_particle_cache.replay_into_raw_passes(
                p_groups, p_list, g_pb.fb_particle_tok, cur_sgen, cur_sys);
            if (ok_pt) {
                replay_ev_ep = g_pb.particle_evict_epoch.load(std::memory_order_acquire);
            }
            const bool ok_sp = ok_pt && g_pb.fb_sprite_cache.replay_into_raw_passes(
                s_groups, nullptr, g_pb.fb_sprite_tok, cur_sgen, cur_sys);
            ReleaseSRWLockShared(&g_pb.fb_cache_lock);

            if (ok_op && ok_tr && ok_ex && ok_pt && ok_sp) {
                g_pb.qt_replayed_this_frame = true;
                g_pb.qt_replay_evict_epoch  = replay_ev_ep;
                ++g_pb.fb_replay_ok;
                ++g_pb.quadtree_skips;
                return;
            }
            // Any mismatch or capacity check failure: roll back any partial queue writes and
            // fall back cleanly to full quadtree + full ParticleMgrUpdate for this frame!
            clear_all_raw_render_queues_on_rollback();
            ++g_pb.fb_replay_reject;
            if (g_pb.frame_counted && g_pb.midtick_light_frame) {
                if (g_pb.midtick_light_frames > 0u) --g_pb.midtick_light_frames;
                if (g_pb.cur_b_outer_loop != 0u && g_pb.outer_dedup_frames > 0u) --g_pb.outer_dedup_frames;
                ++g_pb.full_frames;
            }
            g_pb.midtick_light_frame = false;
            g_pb.invalidate_fallback_caches();
        } else {
            ++g_pb.quadtree_skips;
            return;
        }
    }

    // A full, unguarded traversal is about to replace all five lists.
    // Retire them under the same lock that excludes destructors. This also
    // prevents O(N) ordered erases for an outgoing pass during scene culling.
    if (active && is_main_top_level && !in_parallel && !g_pb.midtick_light_frame &&
        g_pb.cfg.midtick_light && g_pb.controller && !g_pb.mp_blocked &&
        !g_pb.qt_captured_this_frame && g_pb.fb_caches_ready.load(std::memory_order_acquire)) {
        AcquireSRWLockExclusive(&g_pb.fb_cache_lock);
        g_pb.fb_caches_ready.store(false, std::memory_order_release);
        g_pb.fb_opaque_cache.invalidate();
        g_pb.fb_trans_cache.invalidate();
        g_pb.fb_extra_cache.invalidate();
        g_pb.fb_particle_cache.invalidate();
        g_pb.fb_sprite_cache.invalidate();
        ReleaseSRWLockExclusive(&g_pb.fb_cache_lock);
    }

    const int64_t qt_qpc0 = (active && is_main_top_level && !in_parallel) ? rv2_qpc_now() : 0;
    if (is_main_top_level) {
        const ScopedThreadBoolGuard qt_guard(t_in_orig_qt_call);
        g_pb.orig_quadtree(node_idx, level, node_ptr, b_cull, world, dt, cam, pass_idx, frame_stamp);
    } else {
        g_pb.orig_quadtree(node_idx, level, node_ptr, b_cull, world, dt, cam, pass_idx, frame_stamp);
    }

    // A guarded traversal cannot use the replay queues. On a light frame
    // there is no pending extraction to suppress native ship meshes either.
    if (active && is_main_top_level && in_parallel) {
        ++g_pb.qt_diag_par;
        if (b_cull == 0u) {
            g_pb.native_opaque_pass.store(true, std::memory_order_release);
        }
    }

    if (active && is_main_top_level && !in_parallel) {
        g_pb.full_qt_qpc_sum += (rv2_qpc_now() - qt_qpc0);

        if (b_cull == 0u) {
            ++g_pb.qt_diag_bc0;
            const bool can_cap_frame =
                g_pb.controller && !g_pb.midtick_light_frame && !g_pb.mp_blocked &&
                g_pb.last_viewed_sys >= 0 && g_pb.has_cached_full_snap;
            if (can_cap_frame) {
                // Capture all 3 fallback 80B SGfxMeshQueue arrays PLUS `CPdxParticlePassList`/`PassGroups`
                // PLUS `CPdxSpritePassGroups` ONLY when `cfg.midtick_light == true`!
                // In V2.2 Uniform Every-Frame Mode (`!cfg.midtick_light`), every frame runs native
                // `UpdateAndCullQuadtree`, so skipping these 5 deep-copy + hash-rebuild captures saves
                // multi-millisecond CPU & destructor SRWLock overhead on every single frame!
                if (g_pb.cfg.midtick_light &&
                    g_pb.controller->midtick_scheduler().should_capture_fallback_queues()) {
                    const uint64_t cur_sgen = g_pb.controller->current_scene_gen();
                    const uint64_t snap_seq = g_pb.last_full_snap_seq;
                    const int32_t  cur_sys  = g_pb.last_viewed_sys;
                    void* const q_opaque = reinterpret_cast<void*>(g_pb.exe_base + kRvaOpaqueMeshQueues);
                    void* const q_trans  = reinterpret_cast<void*>(g_pb.exe_base + kRvaTransMeshQueues);
                    void* const q_extra  = reinterpret_cast<void*>(g_pb.exe_base + kRvaExtraMeshQueues);
                    const void* const p_groups = reinterpret_cast<const void*>(g_pb.exe_base + kRvaParticlePassGroupsHdr);
                    const void* const p_list   = reinterpret_cast<const void*>(g_pb.exe_base + kRvaParticlePassListHdr);
                    const void* const s_groups = reinterpret_cast<const void*>(g_pb.exe_base + kRvaSpritePassGroupsHdr);

                    AcquireSRWLockExclusive(&g_pb.fb_cache_lock);
                    if (!g_pb.particle_mgr_hooked && !g_pb.particles_skipped_this_frame) {
                        g_pb.particle_epoch.fetch_add(1u, std::memory_order_release);
                    }
                    g_pb.fb_opaque_tok   = g_pb.fb_opaque_cache.capture_from_raw_queues(q_opaque, cur_sgen, snap_seq, cur_sys);
                    g_pb.fb_trans_tok    = g_pb.fb_trans_cache.capture_from_raw_queues(q_trans, cur_sgen, snap_seq, cur_sys);
                    g_pb.fb_extra_tok    = g_pb.fb_extra_cache.capture_from_raw_queues(q_extra, cur_sgen, snap_seq, cur_sys);
                    g_pb.fb_particle_tok = g_pb.fb_particle_cache.capture_from_raw_passes(p_groups, p_list, cur_sgen, snap_seq, cur_sys);
                    g_pb.fb_sprite_tok   = g_pb.fb_sprite_cache.capture_from_raw_passes(s_groups, nullptr, cur_sgen, snap_seq, cur_sys);
                    const bool caches_ok =
                        g_pb.fb_opaque_tok.valid && g_pb.fb_trans_tok.valid && g_pb.fb_extra_tok.valid &&
                        g_pb.fb_particle_tok.valid && g_pb.fb_sprite_tok.valid;
                    g_pb.fb_caches_ready.store(caches_ok, std::memory_order_release);
                    if (caches_ok) {
                        g_pb.qt_captured_this_frame = true;
                        g_pb.qt_replay_evict_epoch  = g_pb.particle_evict_epoch.load(std::memory_order_acquire);
                        ++g_pb.qt_diag_cap_ok;
                    }
                    ReleaseSRWLockExclusive(&g_pb.fb_cache_lock);
                    ++g_pb.fb_captures;
                } else {
                    ++g_pb.qt_diag_nosnap;
                }
                ++g_pb.full_qt_frames;
            } else {
                ++g_pb.qt_diag_nosnap;
            }
        }
    }
}

// ============================================================================
// In-Process Callbacks Registered into opt_s6_render / opt_s9d / opt_particle_update
// ============================================================================

inline void refresh_active_midtick_pacing(bool allow_arm, bool is_tick_begin = false) noexcept {
    bool    live_paused = g_pb.cur_is_paused;
    int32_t live_sys    = g_pb.last_viewed_sys;
    if (allow_arm && is_tick_begin && g_pb.exe_base != 0u) {
        const LiveEngineProbe p = read_live_engine_probe();
        live_paused = (p.is_paused != 0u);
        if (p.idler != nullptr) {
            live_sys = p.viewed_sys;
        }
    }
    Rv2ActiveMidTickPacingInput in{};
    in.allow_arm            = allow_arm;
    in.is_tick_begin        = is_tick_begin;
    in.waiting_for_pose     = g_pb.defer_for_sim;
    in.native_pacing        = g_pb.prep_budget.native_pacing;
    if (allow_arm && in.native_pacing) ++g_pb.cost_native_checks;
    in.in_sim_tick          = g_pb.in_sim_tick;
    in.midtick_light_cfg    = g_pb.cfg.midtick_light;
    in.mp_blocked           = g_pb.mp_blocked;
    in.is_paused            = live_paused;
    in.viewed_system_id     = live_sys;
    in.has_cached_full_snap = g_pb.has_cached_full_snap;
    in.fb_caches_ready      = g_pb.fb_caches_ready.load(std::memory_order_acquire);
    in.has_controller       = (g_pb.controller != nullptr);
    in.fallback_tripped     = (g_pb.controller != nullptr) && g_pb.controller->fallback_latch().is_tripped();
    in.window_active        = allow_arm ? mts::s9::s9d_is_window_active() : false;
    in.current_alpha        = g_pb.cur_step.alpha;
    in.cfg_lead_us          = g_pb.cfg.interpolation_lead_us;
    in.cfg_target_period_us = g_pb.cfg.midtick_target_us;

    const Rv2ActiveMidTickPacingDecision dec = eval_active_midtick_pacing(in);
    active_interpolation_lead_us.store(dec.lead_us, std::memory_order_relaxed);
    active_midtick_target_period_us.store(dec.target_period_us, std::memory_order_relaxed);
}

void cb_on_sim_tick_begin() noexcept {
    if (!pipeline_work_enabled() || !g_pb.controller || g_pb.mp_blocked ||
        !is_on_main_thread()) return;
    g_pb.deferred_in_tick = 0;
    g_pb.defer_for_sim = false;
    ensure_worker_started();
    const int64_t now_qpc = rv2_qpc_now();
    close_subsys_overlap_slice(now_qpc);
    g_pb.in_sim_tick = true;
    ++g_pb.sim_slices_tracked;
    g_pb.controller->begin_sim_slice(now_qpc);

    // Start TR_RENDER as TR_0_MAIN enters AdvanceTick and consider the first
    // early draw even if the previous pose finished, subject to the preparation budget.
    trigger_async_worker_prep_for_overlap();
    refresh_active_midtick_pacing(/*allow_arm=*/true, /*is_tick_begin=*/true);
}

void cb_on_sim_tick_end(uint8_t /*ran*/) noexcept {
    if (!is_on_main_thread()) return;
    if (g_pb.in_sim_tick) {
        refresh_active_midtick_pacing(/*allow_arm=*/false);
        g_pb.in_sim_tick = false;
        if (pipeline_work_enabled() && g_pb.controller)
            g_pb.controller->end_sim_slice(rv2_qpc_now());
    }
    // Changes due to combat, reinforcements or a camera switch are visible
    // before evaluating the outer draw. Always keep the monitor running.
    refresh_fleet_gate();
}

// The native fleet icon vfunc at 0x0178dc10 obtains the fleet's current
// graphical position. Feed its projection the same continuous anchor used by
// hull drawing. Never write CFleet, CShip or the original graphics objects.
void cb_on_map_icons(uintptr_t base, uint8_t* const* icons, int32_t count) noexcept {
    if (!pipeline_work_enabled() || !g_pb.controller ||
        !g_pb.cfg.midtick_light || !is_on_main_thread()) return;
    s_fleet_icons.begin_pass();
    if (!g_pb.in_frame || g_pb.mp_blocked || !g_pb.frame_evaluated ||
        !g_pb.has_cached_full_snap || !g_pb.controller->is_enabled() ||
        g_pb.controller->fallback_latch().is_tripped() ||
        count <= 0 || !icons || !base || g_pb.last_viewed_sys < 0) return;
    const auto scene = g_pb.controller->current_scene_gen();
    if (scene != g_pb.cached_full_snap.gen.scene_gen ||
        g_pb.last_viewed_sys != g_pb.cached_full_snap.viewed_system_id) return;
    // 9281 CFleetMapIcon::UpdatePosition runs before CullIcons. The engine
    // does its normal projection, clustering and picking with the new anchor.
    using Icon = v462::CFleetMapIconLayout;
    static_assert(Icon::kWorldYOffset.bytes() == Icon::kWorldXOffset.bytes() + sizeof(float));
    static_assert(Icon::kWorldZOffset.bytes() == Icon::kWorldYOffset.bytes() + sizeof(float));
    const float alpha = g_pb.controller->midtick_scheduler().icon_alpha_at(
        rv2_qpc_now(), g_pb.cur_is_paused);
    constexpr uintptr_t kFleetIconVtable = 0x0266c7f8u;
    for (int32_t i = 0; i < count; ++i) {
        uint8_t* p = icons[i];
        if (!p || ::mts::sdk::read_field<uintptr_t>(p, Icon::kVtableOffset) != base + kFleetIconVtable ||
            !::mts::sdk::read_field<uint8_t>(p, Icon::kActiveOffset)) continue;
        const auto id = ::mts::sdk::read_field<uint32_t>(p, Icon::kFleetHandleOffset);
        float pos[3];
        std::memcpy(pos, p + Icon::kWorldXOffset.bytes(), sizeof(pos));
        if (s_fleet_icons.project(scene, g_pb.last_full_snap_seq, reinterpret_cast<uintptr_t>(p),
                                  id, alpha, g_pb.cur_is_paused, pos)) {
            std::memcpy(p + Icon::kWorldXOffset.bytes(), pos, sizeof(pos));
        }
    }
}

void cb_on_update_frame_begin(void* /*app*/, uint8_t b_outer_loop, bool in_midtick) noexcept {
    if (!gate_monitor_installed() || !g_pb.controller) return;
    // `CApplication::Run` (`0x01c0ef03`) passes `b_outer_loop = 1` exclusively on `TR_0_MAIN`,
    // whereas Clausewitz's startup loading-screen task (`0x0029e669`, vtable `0x02523450`)
    // tail-jumps to `UpdateOneFrame(app, 0)` on a `CPdxTaskPool` worker thread (`!in_midtick`).
    // Bind `main_tid` ONLY from authoritative `TR_0_MAIN` entry points and isolate off-thread pumps!
    if (b_outer_loop != 0u) {
        bind_authoritative_main_tid();
        if (!g_pb.frame_depth) refresh_fleet_gate();
    } else if (!is_on_main_thread()) {
        return;
    }
    ensure_worker_started();

    const int64_t now_qpc = rv2_qpc_now();
    close_subsys_overlap_slice(now_qpc);

    // Push current frame scope onto re-entrancy stack so nested MidTickRender inside
    // outer UpdateOneFrame(1) never clobbers the enclosing outer frame's state!
    if (g_pb.frame_depth < Rv2PipelineBridgeRuntime::kMaxFrameStackDepth) {
        SavedFrameScope& sc             = g_pb.frame_stack[g_pb.frame_depth++];
        sc.in_frame                     = g_pb.in_frame;
        sc.frame_evaluated              = g_pb.frame_evaluated;
        sc.frame_counted                = g_pb.frame_counted;
        sc.cur_b_outer_loop             = g_pb.cur_b_outer_loop;
        sc.cur_in_midtick               = g_pb.cur_in_midtick;
        sc.cur_is_paused                = g_pb.cur_is_paused;
        sc.midtick_light_frame          = g_pb.midtick_light_frame;
        sc.defer_for_sim                = g_pb.defer_for_sim;
        sc.qt_replayed_this_frame       = g_pb.qt_replayed_this_frame;
        sc.qt_captured_this_frame       = g_pb.qt_captured_this_frame;
        sc.particles_skipped_this_frame = g_pb.particles_skipped_this_frame;
        sc.qt_replay_evict_epoch        = g_pb.qt_replay_evict_epoch;
        sc.native_opaque_pass           = g_pb.native_opaque_pass.load(std::memory_order_acquire);
        sc.frame_begin_qpc              = g_pb.frame_begin_qpc;
        sc.cur_frame_render_qpc         = g_pb.cur_frame_render_qpc;
        sc.cur_step                     = g_pb.cur_step;
    }

    // If MidTickRender interrupted an active AdvanceTick slice, close the preceding sim slice cleanly!
    if (g_pb.in_sim_tick && in_midtick) {
        g_pb.controller->end_sim_slice(now_qpc);
    }

    g_pb.qt_seen_first_pass           = false;
    g_pb.qt_replayed_this_frame       = false;
    g_pb.qt_captured_this_frame       = false;
    g_pb.particles_skipped_this_frame = false;
    g_pb.qt_replay_evict_epoch        = 0u;
    g_pb.native_opaque_pass.store(false, std::memory_order_release);
    g_pb.midtick_light_frame    = false;
    g_pb.defer_for_sim          = false;
    g_pb.frame_evaluated        = false;
    g_pb.frame_counted          = false;
    g_pb.cur_b_outer_loop       = b_outer_loop;
    g_pb.cur_in_midtick         = in_midtick;
    g_pb.cur_frame_render_qpc   = 0;
    g_pb.frame_begin_qpc        = now_qpc;
    g_pb.in_frame               = true;
    ++g_pb.total_frames;

    // On MidTickRender (`b_outer_loop == 0`), `UpdateTickSpeed` never runs inside `CGameIdler::Idle(0)`,
    // so evaluate immediately. On outer frames (`b_outer_loop != 0`), defer `ensure_current_frame_evaluated()`
    // until after `UpdateTickSpeed` (`0x003cfbdb`) finishes so nested `MidTickRender` frames keep exact
    // chronological QPC order and same-subtick `b_outer_loop == 1` frames deduplicate cleanly!
    if (b_outer_loop == 0u) {
        ensure_current_frame_evaluated(false);
    }
}

void cb_on_update_frame_end(void* /*app*/, uint8_t /*b_outer_loop*/, bool in_midtick) noexcept {
    if (!is_on_main_thread()) return;
    if (!g_pb.in_frame && g_pb.frame_depth == 0u) return;

    close_subsys_overlap_slice(rv2_qpc_now());

    if (!g_pb.frame_counted) {
        ++g_pb.full_frames;
        g_pb.frame_counted = true;
    }

    const bool was_light = g_pb.midtick_light_frame;
    if (g_pb.cur_frame_render_qpc > g_pb.frame_begin_qpc && g_pb.frame_begin_qpc > 0) {
        const int64_t prep_qpc = g_pb.cur_frame_render_qpc - g_pb.frame_begin_qpc;
        if (was_light) {
            g_pb.light_prep_qpc_sum += prep_qpc;
            ++g_pb.light_prep_frames;
            if (in_midtick && g_pb.in_sim_tick && !g_pb.mp_blocked && !g_pb.cur_is_paused &&
                g_pb.last_viewed_sys >= 0 && g_pb.has_cached_full_snap &&
                (g_pb.cfg.interpolation_lead_us != 0u || g_pb.cfg.midtick_target_us != 0u)) {
                const bool before = g_pb.prep_budget.native_pacing;
                g_pb.prep_budget.observe(prep_qpc, rv2_qpc_freq(), g_pb.cfg.midtick_target_us);
                ++g_pb.cost_samples;
                if (!before && g_pb.prep_budget.native_pacing) ++g_pb.cost_backoffs;
                if (before && !g_pb.prep_budget.native_pacing) ++g_pb.cost_recoveries;
            }
        } else if (g_pb.last_viewed_sys >= 0 && g_pb.has_cached_full_snap) {
            g_pb.last_full_prep_qpc = prep_qpc;
            g_pb.full_prep_qpc_sum += prep_qpc;
            ++g_pb.full_prep_frames;
        }
    }

    if (in_midtick && g_pb.in_sim_tick) {
        refresh_active_midtick_pacing(/*allow_arm=*/true, /*is_tick_begin=*/false);
    }

    // Pop enclosing frame scope cleanly
    if (g_pb.frame_depth > 0u) {
        const SavedFrameScope& sc = g_pb.frame_stack[--g_pb.frame_depth];
        g_pb.in_frame                     = sc.in_frame;
        g_pb.frame_evaluated              = sc.frame_evaluated;
        g_pb.frame_counted                = sc.frame_counted;
        g_pb.cur_b_outer_loop             = sc.cur_b_outer_loop;
        g_pb.cur_in_midtick               = sc.cur_in_midtick;
        g_pb.cur_is_paused                = sc.cur_is_paused;
        g_pb.midtick_light_frame          = sc.midtick_light_frame;
        g_pb.defer_for_sim                = sc.defer_for_sim;
        g_pb.qt_replayed_this_frame       = sc.qt_replayed_this_frame;
        g_pb.qt_captured_this_frame       = sc.qt_captured_this_frame;
        g_pb.particles_skipped_this_frame = sc.particles_skipped_this_frame;
        g_pb.qt_replay_evict_epoch        = sc.qt_replay_evict_epoch;
        g_pb.native_opaque_pass.store(sc.native_opaque_pass, std::memory_order_release);
        g_pb.frame_begin_qpc              = sc.frame_begin_qpc;
        g_pb.cur_frame_render_qpc         = sc.cur_frame_render_qpc;
        g_pb.cur_step                     = sc.cur_step;
    } else {
        g_pb.in_frame                     = false;
        g_pb.frame_evaluated              = false;
        g_pb.frame_counted                = false;
        g_pb.cur_b_outer_loop             = 0u;
        g_pb.cur_in_midtick               = false;
        g_pb.midtick_light_frame          = false;
        g_pb.defer_for_sim                = false;
        g_pb.qt_replayed_this_frame       = false;
        g_pb.qt_captured_this_frame       = false;
        g_pb.particles_skipped_this_frame = false;
        g_pb.qt_replay_evict_epoch        = 0u;
    }

    // Resume simulation slice tracking if we are returning from MidTickRender back into AdvanceTick!
    if (in_midtick && g_pb.in_sim_tick && g_pb.controller &&
        pipeline_work_enabled() && !g_pb.mp_blocked) {
        const int64_t now_qpc = rv2_qpc_now();
        g_pb.controller->begin_sim_slice(now_qpc);
        if (g_pb.has_cached_full_snap) {
            // Prepare next MidTick CommandList concurrently with the continuing AdvanceTick slice!
            trigger_async_worker_prep_for_overlap();
        }
    }
}

bool cb_on_gui_handle_input_guard(void* gui, bool window_visible, uint32_t evt_count) noexcept {
    if (!pipeline_work_enabled() || g_pb.mp_blocked || !is_on_main_thread()) return false;
    // V2.1 invariant: NEVER skip `CGui::HandleInput` on outer-loop frames (`b_outer_loop == 1` /
    // `!cur_in_midtick`) when visible, preserving 100% mouse hover/click responsiveness!
    if (window_visible && !g_pb.cur_in_midtick) {
        return false;
    }
    const bool skipped = apply_gui_handle_input_guard(
        gui, window_visible, g_pb.cur_in_midtick && g_pb.midtick_light_frame, evt_count);
    if (skipped) {
        ++g_pb.gui_guard_skips;
    }
    return skipped;
}

void cb_on_idler_render_begin(void* /*idler*/, bool /*is_minimized*/, bool is_mandatory_drain) noexcept {
    if (!pipeline_work_enabled() || !g_pb.controller) return;
    bind_authoritative_main_tid();
    ensure_current_frame_evaluated(is_mandatory_drain);
    const int64_t now_qpc = rv2_qpc_now();
    close_subsys_overlap_slice(now_qpc);
    if (g_pb.cur_frame_render_qpc == 0) {
        if (g_pb.cfg.midtick_light && g_pb.last_viewed_sys >= 0 && !g_pb.mp_blocked) {
            if (g_pb.has_cached_full_snap) {
                g_pb.cur_step.alpha = g_pb.controller->midtick_scheduler().refresh_alpha_at_render_begin(
                    now_qpc, g_pb.cur_is_paused);
                g_pb.cached_full_snap.clock.interp_alpha = g_pb.cur_step.alpha;
            } else {
                g_pb.controller->midtick_scheduler().notify_render_begin_qpc(now_qpc);
            }

            if (g_pb.exe_base != 0u) {
                void* const q_opaque = reinterpret_cast<void*>(g_pb.exe_base + kRvaOpaqueMeshQueues);
                void* const q_trans  = reinterpret_cast<void*>(g_pb.exe_base + kRvaTransMeshQueues);
                void* const q_extra  = reinterpret_cast<void*>(g_pb.exe_base + kRvaExtraMeshQueues);

                if ((g_pb.qt_replayed_this_frame || g_pb.qt_captured_this_frame) &&
                    g_pb.fb_caches_ready.load(std::memory_order_acquire)) {
                    AcquireSRWLockExclusive(&g_pb.fb_cache_lock);
                    if (g_pb.fb_caches_ready.load(std::memory_order_relaxed)) {
                        present_native_hulls(q_opaque, q_trans, q_extra);
                    }
                    ReleaseSRWLockExclusive(&g_pb.fb_cache_lock);
                } else if (!g_pb.qt_replayed_this_frame &&
                           g_pb.native_opaque_pass.load(std::memory_order_acquire)) {
                    AcquireSRWLockExclusive(&g_pb.fb_cache_lock);
                    if (g_pb.midtick_light_frame) {
                        // A guarded light pass draws the live mesh at the same C0 phase as
                        // cached fallback meshes. Never submit the GPU ship layer twice.
                        s_native_hulls.advance(g_pb.last_full_snap_seq, g_pb.cur_step.alpha);
                        s_native_hulls.draw_native(q_opaque);
                        s_native_hulls.draw_native(q_trans);
                        s_native_hulls.draw_native(q_extra);
                    } else if (s_native_hulls.native()) {
                        // Guarded full frame: keep 1.0f parity with native-drawn GPU ships
                        // (no hardcoded 0.25f rollback) and record progress = 1.0f for C0 recovery.
                        s_native_hulls.advance(g_pb.last_full_snap_seq, 1.0f);
                    }
                    ReleaseSRWLockExclusive(&g_pb.fb_cache_lock);
                }
            }
        }
        g_pb.cur_frame_render_qpc = now_qpc;
    }
    if (is_mandatory_drain) {
        // Guard 4: S6R5b 4Hz minimized / 2Hz fast_hz==0 mandatory drain — wake TR_RENDER to flush SPSC rings!
        ++g_pb.mandatory_drains;
        g_pb.controller->request_async_drain();
    }
}

void cb_on_idler_render_end(void* /*idler*/) noexcept {
    if (!is_on_main_thread() || !fleet_scene_enabled()) return;
    g_pb.last_render_end_qpc = rv2_qpc_now();
    // Periodic telemetry log every 240 frames
    if (g_pb.log_fn && g_pb.controller && g_pb.total_frames > 0u && (g_pb.total_frames % 240u) == 0u &&
        pipeline_work_enabled()) {
        const auto st  = g_pb.controller->stats();
        const auto ov  = g_pb.controller->compute_timeline_overlap_summary();
        const double wrk_ms = rv2_qpc_to_ms(ov.total_worker_qpc);
        const double ov_ms  = rv2_qpc_to_ms(ov.per_frame_overlap_qpc);
        const double avg_full_prep = (g_pb.full_prep_frames > 0u)
            ? rv2_qpc_to_ms(g_pb.full_prep_qpc_sum) / static_cast<double>(g_pb.full_prep_frames)
            : 0.0;
        const double avg_light_prep = (g_pb.light_prep_frames > 0u)
            ? rv2_qpc_to_ms(g_pb.light_prep_qpc_sum) / static_cast<double>(g_pb.light_prep_frames)
            : 0.0;
        const double saved_ms = (avg_full_prep > avg_light_prep)
            ? (avg_full_prep - avg_light_prep) * static_cast<double>(g_pb.light_prep_frames)
            : 0.0;
        g_pb.log_fn(
            "RV2 PIPELINE f=%llu light=%llu/%llu full_prep=%.2fms light_prep=%.2fms saved=%.1fms "
            "skips(ship=%llu qt=%llu p1=%llu) fb_rep=%llu/%llu cl(rec=%llu exec=%llu dir=%llu) "
            "wrk=%.2fms ov=%.2fms(%.1f%% merged=%.1f%%)",
            static_cast<unsigned long long>(g_pb.total_frames),
            static_cast<unsigned long long>(g_pb.midtick_light_frames),
            static_cast<unsigned long long>(g_pb.total_frames),
            avg_full_prep,
            avg_light_prep,
            saved_ms,
            static_cast<unsigned long long>(g_pb.ship_mgr_skips),
            static_cast<unsigned long long>(g_pb.quadtree_skips),
            static_cast<unsigned long long>(g_pb.particle_p1_skips),
            static_cast<unsigned long long>(g_pb.fb_replay_ok),
            static_cast<unsigned long long>(g_pb.fb_replay_reject),
            static_cast<unsigned long long>(st.deferred_cl_recorded),
            static_cast<unsigned long long>(g_pb.cl_executed),
            static_cast<unsigned long long>(g_pb.cl_fallback_direct),
            wrk_ms,
            ov_ms,
            ov.per_frame_overlap_pct,
            ov.merged_timeline_overlap_pct);
    }
}

bool cb_filter_ship_mgr_dt(void* mgr, float* io_dt_real, float* io_dt_sim, void* /*view_ctx*/,
                           bool* out_native_hits) noexcept {
    if (!fleet_scene_enabled()) {
        if (is_on_main_thread() && g_pb.gate_draining && g_pb.controller) {
            auto& clock = g_pb.controller->midtick_scheduler().dt_tracker();
            if (clock.accum_ship_dt_real() > 0.0 || clock.accum_ship_dt_sim() > 0.0 ||
                clock.ship_repay_due()) {
                if (out_native_hits) *out_native_hits = g_pb.cfg.native_hits;
                (void)clock.filter_ship_mgr_dt(false, false, io_dt_real, io_dt_sim);
                finish_gate_drain();
            }
        }
        return false;
    }
    if (!pipeline_work_enabled() || !g_pb.controller || g_pb.mp_blocked || !is_on_main_thread()) {
        return false;
    }
    ensure_current_frame_evaluated();
    if (!fleet_scene_enabled() || !g_pb.cfg.midtick_light) {
        return false;
    }
    // Paused renders also regenerate the current beams with the engine's
    // frozen delta so an expired beam cannot reappear from a pre-pause cache.
    const bool native_hits = g_pb.cfg.native_hits && out_native_hits;
    if (out_native_hits) *out_native_hits = native_hits;
    auto& scheduler = g_pb.controller->midtick_scheduler();
    const float input = io_dt_sim ? *io_dt_sim : 0.0f;
    const bool skip = scheduler.dt_tracker().filter_ship_mgr_dt(
        g_pb.midtick_light_frame, g_pb.cur_is_paused, io_dt_real, io_dt_sim,
        g_pb.midtick_light_frame && in_engine_parallel_block() && mts::s9::s9d_is_window_active());
    if (g_pb.last_game_state && g_pb.last_viewed_sys >= 0 && !g_pb.cur_is_paused && io_dt_sim) {
        using State = v462::CGameStateLayout;
        scheduler.pose_clock().observe(
            ::mts::sdk::read_field<int32_t>(g_pb.last_game_state, State::kDateTicksOffset),
            ::mts::sdk::read_field<int32_t>(g_pb.last_game_state, State::kSubtickOffset),
            input, skip ? 0.0f : *io_dt_sim);
    }
    if (skip) {
        if (native_hits) {
            // The native hit evaluator will submit the live beams. Replaying the
            // previous list as well would double the same volley.
            ++g_pb.ship_mgr_skips;
            return true;
        }
        // `CSystemGraphics::Update_Pre (0x010823b4)` cleared `beam_mgr->count (+0x1c) = 0`
        // immediately before calling `CShipGraphicsManager::Update (0x0108243f)`. Replay the
        // pure 72-byte POD ship weapon laser beams captured at the end of the latest `pos0` frame
        // so `CBeamGraphicsMgr::Render (0x01509990)` renders continuous laser volleys on every light frame!
        if (g_pb.exe_base != 0u) {
            const uint64_t cur_sgen = g_pb.controller->current_scene_gen();
            const int32_t  cur_sys  = g_pb.last_viewed_sys;
            AcquireSRWLockShared(&g_pb.fb_cache_lock);
            if (g_pb.fb_beam_valid &&
                g_pb.fb_beam_scene_gen == cur_sgen &&
                g_pb.fb_beam_sys == cur_sys &&
                cur_sys >= 0) {
                const void* const idler = *reinterpret_cast<const void* const*>(g_pb.exe_base + kRvaInGameIdlerPtr);
                if (idler != nullptr) {
                    const uintptr_t sys_gfx = ::mts::sdk::InGameIdlerView<v462::CInGameIdlerLayout>::from_const_raw(idler).system_gfx_va();
                    if (sys_gfx != 0u &&
                        mts_is_readable_range(sys_gfx, v462::CGraphicalMapLayout::kBeamGfxMgrOffset.bytes() + sizeof(uintptr_t))) {
                        const auto sg_v = ::mts::sdk::GraphicalMapConstView<v462::CGraphicalMapLayout>::from_raw(
                            reinterpret_cast<const void*>(sys_gfx));
                        const uintptr_t live_ship_mgr = sg_v.ship_gfx_mgr_va();
                        const uintptr_t beam_mgr = sg_v.beam_gfx_mgr_va();
                        if (live_ship_mgr == reinterpret_cast<uintptr_t>(mgr) &&
                            beam_mgr != 0u &&
                            mts_is_readable_range(beam_mgr, v462::CBeamGraphicsMgrLayout::kMinReadableSize)) {
                            const auto bm_v = ::mts::sdk::BeamGraphicsMgrView<v462::CBeamGraphicsMgrLayout>::from_raw(
                                reinterpret_cast<void*>(beam_mgr));
                            const uintptr_t items = bm_v.items_va();
                            const int32_t cap = bm_v.capacity();
                            const int32_t cur_cnt = bm_v.count();
                            const int32_t want_cnt = g_pb.fb_beam_count;
                            if (cur_cnt == 0 && want_cnt >= 0 && want_cnt <= cap) {
                                if (want_cnt > 0 && items != 0u) {
                                    const size_t copy_bytes =
                                        static_cast<size_t>(want_cnt) * v462::SBeamRenderInstanceLayout::kKnownExactSize;
                                    if (g_pb.fb_beam_bytes.size() >= copy_bytes &&
                                        mts_is_readable_range(items, copy_bytes)) {
                                        std::memcpy(
                                            reinterpret_cast<uint8_t*>(items) + v462::SBeamRenderInstanceLayout::kPayload0Offset.bytes(),
                                            g_pb.fb_beam_bytes.data(),
                                            copy_bytes);
                                        bm_v.set_count(want_cnt);
                                        ++g_pb.fb_beam_replays;
                                    }
                                } else if (want_cnt == 0) {
                                    ++g_pb.fb_beam_replays;
                                }
                            }
                        }
                    }
                }
            }
            ReleaseSRWLockShared(&g_pb.fb_cache_lock);
        }
        ++g_pb.ship_mgr_skips;
        return true;
    }
    return false;
}

bool cb_filter_particle_p1_sub_dt(float* io_sub_dt) noexcept {
    if (!fleet_scene_enabled()) {
        if (is_on_main_thread() && g_pb.gate_draining && g_pb.controller) {
            auto& clock = g_pb.controller->midtick_scheduler().dt_tracker();
            if (clock.accum_particle_dt() > 0.0) {
                (void)clock.filter_particle_p1_sub_dt(false, false, io_sub_dt);
                finish_gate_drain();
            }
        }
        return false;
    }
    if (!g_pb.cfg.midtick_light || !is_on_main_thread() ||
        !pipeline_work_enabled() || !g_pb.controller || g_pb.mp_blocked) {
        return false;
    }
    ensure_current_frame_evaluated();
    if (g_pb.controller->midtick_scheduler().dt_tracker().filter_particle_p1_sub_dt(
            g_pb.midtick_light_frame, g_pb.cur_is_paused, io_sub_dt)) {
        ++g_pb.particle_p1_skips;
        return true;
    }
    return false;
}

} // namespace

// ============================================================================
// Public Bridge Entry Points
// ============================================================================

void begin_native_hull_poses_locked(uint64_t sequence, bool continuous) noexcept {
    AcquireSRWLockExclusive(&g_pb.fb_cache_lock);
    s_native_hulls.begin(sequence, continuous);
    g_pb.native_hulls_nonempty.store(!s_native_hulls.empty(), std::memory_order_release);
    g_pb.native_hulls_sampling.store(false, std::memory_order_release);
    ReleaseSRWLockExclusive(&g_pb.fb_cache_lock);
}

void reset_native_hull_poses_locked() noexcept {
    begin_native_hull_poses_locked(0u, false);
}

void start_native_hull_sampling_locked() noexcept {
    AcquireSRWLockExclusive(&g_pb.fb_cache_lock);
    s_native_hulls.start_native();
    g_pb.native_hulls_sampling.store(s_native_hulls.sampling(), std::memory_order_release);
    ReleaseSRWLockExclusive(&g_pb.fb_cache_lock);
}

bool is_native_hull_sampling() noexcept {
    return g_pb.native_hulls_sampling.load(std::memory_order_acquire);
}

void sample_native_hull_pose_locked(uint32_t handle, uintptr_t root, const float* target) noexcept {
    AcquireSRWLockExclusive(&g_pb.fb_cache_lock);
    s_native_hulls.sample(handle, root, target);
    ReleaseSRWLockExclusive(&g_pb.fb_cache_lock);
}

void finish_native_hull_sampling_locked() noexcept {
    if (!g_pb.native_hulls_sampling.load(std::memory_order_acquire)) return;
    AcquireSRWLockExclusive(&g_pb.fb_cache_lock);
    s_native_hulls.finish_native();
    g_pb.native_hulls_sampling.store(false, std::memory_order_release);
    ReleaseSRWLockExclusive(&g_pb.fb_cache_lock);
}

void track_native_hull_pose_locked(
    uint32_t         handle,
    uintptr_t        root,
    const float*     target,
    const uintptr_t* mesh_keys,
    size_t           count) noexcept
{
    AcquireSRWLockExclusive(&g_pb.fb_cache_lock);
    s_native_hulls.track(handle, root, target, mesh_keys, count);
    g_pb.native_hulls_nonempty.store(!s_native_hulls.empty(), std::memory_order_release);
    ReleaseSRWLockExclusive(&g_pb.fb_cache_lock);
}

bool is_rv2_pipeline_bridge_active() noexcept {
    return pipeline_work_enabled() && !g_pb.mp_blocked;
}

bool is_current_frame_midtick_light() noexcept {
    if (!pipeline_work_enabled() || g_pb.mp_blocked || !is_on_main_thread()) {
        return false;
    }
    ensure_current_frame_evaluated();
    return g_pb.midtick_light_frame;
}

bool native_quadtree_rendered_ships() noexcept {
    return is_on_main_thread() && g_pb.in_frame && g_pb.midtick_light_frame &&
           !g_pb.qt_replayed_this_frame && g_pb.native_opaque_pass.load(std::memory_order_acquire);
}

Rv2InterpolationStep current_interpolation_step() noexcept {
    if (!is_on_main_thread()) {
        return {};
    }
    if (pipeline_work_enabled() && !g_pb.mp_blocked) {
        ensure_current_frame_evaluated();
    }
    return g_pb.cur_step;
}

void notify_scene_renderer_ready(
    com::Rv2ID3D11Device*           dev,
    gpu_scene::Rv2GpuSceneRenderer* renderer,
    uint64_t                        device_gen) noexcept
{
    if (!g_pb.installed || !g_pb.controller) return;
    ensure_worker_started();

    // The exclusive target lock below protects renderer references. Attach the device
    // only after the controller confirms ownership of all prepared slots.
    if (dev && !g_pb.controller->attach_device(dev, /*force_disable_driver_command_lists=*/false)) {
        if (g_pb.log_fn) g_pb.log_fn("RV2 PIPELINE attach_device=0");
        return;
    }
    {
        AcquireSRWLockExclusive(&g_pb.target_lock);
        g_pb.captured_target.reset(false);
        g_pb.shadow_vs_cb0.reset();
        g_pb.shadow_ps_cb0.reset();
        for (auto& p : g_pb.shadow_vs_2_4) p.reset();
        for (auto& p : g_pb.shadow_ps_2_4) p.reset();
        g_pb.shadow_cbs_ready = false;
        if (dev) {
            bool s_ok =
                create_shadow_default_cb(dev, kShadowCbCapacityBytes, g_pb.shadow_vs_cb0) &&
                create_shadow_default_cb(dev, kShadowCbCapacityBytes, g_pb.shadow_ps_cb0);
            for (size_t i = 0u; s_ok && i < 3u; ++i) {
                s_ok = create_shadow_default_cb(dev, kShadowCbCapacityBytes, g_pb.shadow_vs_2_4[i]) &&
                       create_shadow_default_cb(dev, kShadowCbCapacityBytes, g_pb.shadow_ps_2_4[i]);
            }
            g_pb.shadow_cbs_ready = s_ok;
        }
        g_pb.scene_renderer      = renderer;
        g_pb.attached_dev        = dev;
        g_pb.attached_device_gen = device_gen;
        ++g_pb.target_version;
        g_pb.cl_prewarm_pending  = false;
        g_pb.last_prewarm_bver   = 0u;
        g_pb.last_prewarm_sgen   = 0u;
        ReleaseSRWLockExclusive(&g_pb.target_lock);
    }

    if (dev && g_pb.log_fn) {
        const auto caps = g_pb.controller->threading_caps();
        const auto st   = g_pb.controller->stats();
        const auto topo = g_pb.controller->worker_topology();
        g_pb.log_fn(
            "RV2 PIPELINE attach_device=1 dev=%p dc_cc=%d dc_cl=%d mode=%u worker_tid=%lu mask=0x%llx",
            static_cast<void*>(dev),
            static_cast<int>(caps.DriverConcurrentCreates),
            static_cast<int>(caps.DriverCommandLists),
            static_cast<unsigned>(st.active_record_mode),
            static_cast<unsigned long>(st.worker_thread_id),
            static_cast<unsigned long long>(topo.chosen_worker_mask));
    }
}

void notify_native_ship_frame() noexcept {
    if (!pipeline_work_enabled() || g_pb.mp_blocked) return;
    // The parallel-block guard prevents both scene extraction and quadtree
    // capture. Keep the device, animation clocks and accumulated dt intact.
    g_pb.has_cached_full_snap = false;
    g_pb.deferred_in_tick = 0u;
    g_pb.defer_for_sim = false;
    g_pb.last_full_prep_qpc = 0;
    g_pb.reset_prep_budget();
    g_pb.cl_prewarm_pending = false;
    g_pb.invalidate_fallback_caches();
    active_interpolation_lead_us.store(0u, std::memory_order_relaxed);
    active_midtick_target_period_us.store(0u, std::memory_order_relaxed);
    // Returning from a nested Idle must not restore a stale skip decision.
    for (uint32_t i = 0; i < g_pb.frame_depth; ++i) {
        auto& scope = g_pb.frame_stack[i];
        scope.midtick_light_frame = false;
        scope.defer_for_sim = false;
        scope.cur_step.use_midtick_light = false;
        scope.qt_replayed_this_frame = false;
        scope.qt_captured_this_frame = false;
        scope.particles_skipped_this_frame = false;
    }
}

void notify_scene_renderer_reset() noexcept {
    active_interpolation_lead_us.store(0u, std::memory_order_relaxed);
    active_midtick_target_period_us.store(0u, std::memory_order_relaxed);
    reset_native_hull_poses_locked();
    if (!g_pb.installed || !g_pb.controller) return;
    close_subsys_overlap_slice(rv2_qpc_now());
    g_pb.has_cached_full_snap = false;
    g_pb.deferred_in_tick = 0u;
    g_pb.defer_for_sim = false;
    g_pb.last_full_prep_qpc = 0;
    g_pb.reset_prep_budget();
    g_pb.cl_prewarm_pending   = false;
    g_pb.last_prewarm_bver    = 0u;
    g_pb.last_prewarm_sgen    = 0u;
    g_pb.invalidate_fallback_caches();
    (void)g_pb.controller->notify_device_reset(nullptr, false, 500u);
    AcquireSRWLockExclusive(&g_pb.target_lock);
    g_pb.captured_target.reset(false);
    g_pb.shadow_vs_cb0.reset();
    g_pb.shadow_ps_cb0.reset();
    for (auto& p : g_pb.shadow_vs_2_4) p.reset();
    for (auto& p : g_pb.shadow_ps_2_4) p.reset();
    g_pb.shadow_cbs_ready    = false;
    g_pb.scene_renderer      = nullptr;
    g_pb.attached_dev        = nullptr;
    g_pb.attached_device_gen = 0u;
    ++g_pb.target_version;
    ReleaseSRWLockExclusive(&g_pb.target_lock);
}

void publish_scene_snapshot_for_overlap(const Rv2SceneSnapshot& snap) noexcept {
    if (!pipeline_work_enabled() || !g_pb.controller || g_pb.mp_blocked) return;
    if (snap.nodes.empty() || snap.buckets.empty() || snap.viewed_system_id < 0) return;
    bind_authoritative_main_tid();

    bool has_valid_prewarm = false;
    try {
        ensure_current_frame_evaluated();
        const uint64_t cur_sgen = g_pb.controller->current_scene_gen();
        const bool buckets_changed =
            !g_pb.has_cached_full_snap ||
            g_pb.cached_full_snap.gen.scene_gen != cur_sgen ||
            g_pb.cached_full_snap.buckets.size() != snap.buckets.size() ||
            (std::memcmp(
                 g_pb.cached_full_snap.buckets.data(),
                 snap.buckets.data(),
                 snap.buckets.size() * sizeof(Rv2GpuBucketDesc)) != 0);

        // Store ONLY lightweight metadata + `buckets` + `emitters` (`0` bytes of 42,000+ `nodes` copied!).
        g_pb.cached_full_snap.gen               = snap.gen;
        g_pb.cached_full_snap.gen.scene_gen     = cur_sgen;
        g_pb.cached_full_snap.clock             = snap.clock;
        g_pb.cached_full_snap.camera            = snap.camera;
        g_pb.cached_full_snap.camera.node_count = static_cast<uint32_t>(snap.nodes.size());
        g_pb.cached_full_snap.viewed_system_id  = snap.viewed_system_id;
        g_pb.cached_full_snap.zoom_step         = snap.zoom_step;
        g_pb.cached_full_snap.root_node_count   = snap.root_node_count;
        g_pb.cached_full_snap.fallback_count    = snap.fallback_count;
        g_pb.cached_full_snap.buckets           = snap.buckets;
        g_pb.cached_full_snap.emitters          = snap.emitters;
        g_pb.cached_full_snap.nodes.clear();

        g_pb.has_cached_full_snap   = true;
        g_pb.last_full_snap_seq     = snap.gen.snapshot_seq;
        g_pb.last_full_date_ticks   = snap.clock.date_ticks;
        g_pb.last_full_subtick      = snap.clock.subtick;
        g_pb.last_full_publish_qpc  = rv2_qpc_now();

        // Capture pure 72-byte POD ship weapon laser beams (`CBeamGraphicsMgr` at `[system_gfx + 0x80]`)
        // ONLY when `cfg.midtick_light == true` (in Uniform Every-Frame Mode every frame generates fresh beams!).
        if (g_pb.cfg.midtick_light && g_pb.exe_base != 0u) {
            const void* const idler = *reinterpret_cast<const void* const*>(g_pb.exe_base + kRvaInGameIdlerPtr);
            const auto copy_exact = [](void* dst, uintptr_t src, size_t n) noexcept {
                SIZE_T got = 0;
                return n == 0u || (src && dst && src <= UINTPTR_MAX - n &&
                    ReadProcessMemory(GetCurrentProcess(), reinterpret_cast<const void*>(src),
                                      dst, n, &got) && got == n);
            };
            // A bounded read checks the bytes we actually consume without
            // walking the remainder of the engine's large allocator region.
            uint8_t sys[v462::CGraphicalMapLayout::kBeamGfxMgrOffset.bytes() + sizeof(uintptr_t)]{};
            uint8_t header[v462::CBeamGraphicsMgrLayout::kMinReadableSize]{};
            const uintptr_t gfx = idler ?
                ::mts::sdk::InGameIdlerView<v462::CInGameIdlerLayout>::from_const_raw(idler).system_gfx_va() : 0u;
            const uintptr_t mgr = copy_exact(sys, gfx, sizeof(sys)) ?
                ::mts::sdk::GraphicalMapConstView<v462::CGraphicalMapLayout>::from_raw(sys).beam_gfx_mgr_va() : 0u;
            const bool have_header = copy_exact(header, mgr, sizeof(header));
            const auto bm_hdr = ::mts::sdk::BeamGraphicsMgrView<v462::CBeamGraphicsMgrLayout>::from_raw(header);
            const uintptr_t items = bm_hdr.items_va();
            const int32_t cap = bm_hdr.capacity();
            const int32_t cnt = bm_hdr.count();
            AcquireSRWLockExclusive(&g_pb.fb_cache_lock);
            g_pb.fb_beam_valid = false;
            if (have_header && cnt >= 0 && cnt <= cap && cnt <= v462_fx::kBeamMgrMaxBeams) {
                const size_t n = static_cast<size_t>(cnt) * v462::SBeamRenderInstanceLayout::kKnownExactSize;
                if (n <= g_pb.fb_beam_bytes.capacity()) {
                    g_pb.fb_beam_bytes.resize(n);
                    if (copy_exact(g_pb.fb_beam_bytes.data(), items + v462::SBeamRenderInstanceLayout::kPayload0Offset.bytes(), n)) {
                        g_pb.fb_beam_count = cnt;
                        g_pb.fb_beam_scene_gen = cur_sgen;
                        g_pb.fb_beam_sys = snap.viewed_system_id;
                        g_pb.fb_beam_valid = true;
                    }
                }
            }
            ReleaseSRWLockExclusive(&g_pb.fb_cache_lock);
        }

        // In V2.2 Uniform Every-Frame Mode (`!cfg.midtick_light`), `notify_pos0_snapshot_published`
        // returns exact `1.0f` (`0` phase lag); in `cfg.midtick_light` mode it anchors C0 subtick lead.
        const float pos0_alpha = g_pb.controller->midtick_scheduler().notify_pos0_snapshot_published(
            g_pb.last_full_snap_seq,
            g_pb.last_full_publish_qpc,
            (snap.clock.subtick == 0),
            (snap.clock.subtick == 4));
        if (!g_pb.cfg.midtick_light) {
            g_pb.cur_step.alpha = 1.0f;
        } else if (!g_pb.cur_is_paused) {
            g_pb.cur_step.alpha = pos0_alpha;
        }
        g_pb.cached_full_snap.clock.interp_alpha = g_pb.cur_step.alpha;
        g_pb.cached_full_snap.clock.is_paused    = g_pb.cur_is_paused ? 1u : 0u;

        uint64_t cur_bver    = 0u;
        bool     have_target = false;
        {
            AcquireSRWLockShared(&g_pb.target_lock);
            have_target = (g_pb.scene_renderer != nullptr &&
                           g_pb.scene_renderer->is_initialized() &&
                           g_pb.captured_target.valid &&
                           g_pb.captured_target.scene_gen == cur_sgen);
            if (g_pb.scene_renderer != nullptr) {
                cur_bver = g_pb.scene_renderer->binding_version();
            }
            ReleaseSRWLockShared(&g_pb.target_lock);
        }
        g_pb.cached_full_snap.opaque_pass.bindings = cur_bver;
        has_valid_prewarm =
            have_target &&
            g_pb.cl_prewarm_pending &&
            !buckets_changed &&
            g_pb.last_prewarm_sgen == cur_sgen &&
            g_pb.last_prewarm_bver == cur_bver &&
            g_pb.controller->pending_mandatory_events_approx() == 0u;
    } catch (...) {
        g_pb.has_cached_full_snap = false;
        g_pb.deferred_in_tick = 0u;
        g_pb.defer_for_sim = false;
        g_pb.last_full_prep_qpc = 0;
        g_pb.reset_prep_budget();
        return;
    }

    // Whenever no matching AdvanceTick-prewarmed CommandList is already ready (including
    // MidTickRender / outer frames discovering new buckets, post-warmup frame, paused frames,
    // or pending mandatory events), wake TR_RENDER immediately on CCD1 so CommandList recording
    // (~0.5 ms) overlaps directly with `UpdateEngineSubsystems` (Quadtree + ParticleMgrUpdate, ~5 ms)!
    if (!has_valid_prewarm) {
        close_subsys_overlap_slice(g_pb.last_full_publish_qpc);
        g_pb.in_subsys_slice = true;
        g_pb.controller->begin_sim_slice(g_pb.last_full_publish_qpc, Rv2SliceKind::Subsystems);
        trigger_async_worker_prep_for_overlap();
    }
}

void push_ship_lifecycle_event(
    bool     is_create,
    uint32_t entity_handle,
    uint32_t empire_id,
    uint32_t bucket_id) noexcept
{
    if (!pipeline_work_enabled() || !g_pb.controller || g_pb.mp_blocked) return;
    try {
        if (is_create) {
            g_pb.controller->push_ship_create(entity_handle, empire_id, bucket_id);
        } else {
            g_pb.controller->push_ship_destroy(entity_handle);
        }
    } catch (...) {
    }
}

void push_particle_spawn_batch(const Rv2ParticleSpawnEvent* events, size_t count) noexcept {
    if (!pipeline_work_enabled() || !g_pb.controller || g_pb.mp_blocked || !events || count == 0u) {
        return;
    }
    try {
        g_pb.controller->push_particle_spawns(events, count);
    } catch (...) {
    }
}

bool try_acquire_opaque_command_list(
    com::Rv2ID3D11DeviceContext*               live_imm_ctx,
    uint64_t                                   /*scene_gen*/,
    uint64_t                                   device_gen,
    uint64_t                                   binding_version,
    bool                                       is_paused,
    com::Rv2ComPtr<com::Rv2ID3D11CommandList>& out_cl) noexcept
{
    out_cl.reset();
    if (!pipeline_work_enabled() || !g_pb.controller || g_pb.mp_blocked || !live_imm_ctx) {
        return false;
    }

    close_subsys_overlap_slice(rv2_qpc_now());
    g_pb.cl_prewarm_pending = false;
    const uint64_t ctrl_sgen = g_pb.controller->current_scene_gen();

    // ALWAYS acquire latest prepared slot so mandatory events retire and QPC overlap
    // telemetry (`render_worker_ms`, `sim_render_overlap_ms`) is recorded on every frame!
    Rv2PipelineController::AcquiredOpaqueCommandList acq{};
    const bool acquired = g_pb.controller->acquire_prepared_opaque_cl(
        g_pb.midtick_light_frame, is_paused, &acq, nullptr);

    // Capture live RTV/DSV/Viewport & inherited engine CB0/CB2..4/SRV3..9/Sampler3..9 handles
    OwnedPassTarget live_target{};
    capture_live_pass_target(live_imm_ctx, ctrl_sgen, device_gen, binding_version, live_target);
    if (!live_target.valid) {
        ++g_pb.cl_fallback_direct;
        return false;
    }

    uint32_t dmask = 0u;
    bool rec_meta_ok = false;
    bool have_shadow = false;
    {
        AcquireSRWLockShared(&g_pb.target_lock);
        dmask = g_pb.captured_target.diff_mask_stable(live_target);
        rec_meta_ok = acq.opaque_pass.matches(g_pb.target_version, binding_version);
        have_shadow = g_pb.shadow_cbs_ready;
        ReleaseSRWLockShared(&g_pb.target_lock);
    }

    if (dmask != 0u || !rec_meta_ok || !have_shadow) {
        if (g_pb.log_fn && g_pb.cl_miss_log_count < 6u) {
            ++g_pb.cl_miss_log_count;
            g_pb.log_fn(
                "RV2 PIPELINE cl_miss#%u dmask=0x%03x rec_ok=%d sh=%d acq=%d cl=%d draws=%u bver=%llu/%llu",
                g_pb.cl_miss_log_count,
                dmask,
                rec_meta_ok ? 1 : 0,
                have_shadow ? 1 : 0,
                acquired ? 1 : 0,
                acq.cmd_list ? 1 : 0,
                acq.recorded_draws,
                static_cast<unsigned long long>(acq.opaque_pass.bindings),
                static_cast<unsigned long long>(binding_version));
        }
        // Refresh CapturedPassTarget under exclusive lock so TR_RENDER records a matching CL next pass
        AcquireSRWLockExclusive(&g_pb.target_lock);
        if (dmask != 0u) ++g_pb.target_version;
        g_pb.captured_target = std::move(live_target);
        ReleaseSRWLockExclusive(&g_pb.target_lock);
        if (!g_pb.in_sim_tick && g_pb.has_cached_full_snap) {
            trigger_async_worker_prep_for_overlap();
        }
        ++g_pb.cl_fallback_direct;
        return false;
    }

    if (!acquired || !acq.cmd_list || acq.scene_gen != ctrl_sgen || acq.recorded_draws == 0u) {
        ++g_pb.cl_fallback_direct;
        return false;
    }

    // Mirror current live engine b0 (Common) & b2..b4 into the persistent shadow CBs bound
    // inside TR_RENDER's pre-recorded ID3D11CommandList (~0.5 us GPU-to-GPU copy!).
    copy_cb_to_shadow(live_imm_ctx, g_pb.shadow_vs_cb0.get(), live_target.vs_cb0.get());
    copy_cb_to_shadow(live_imm_ctx, g_pb.shadow_ps_cb0.get(), live_target.ps_cb0.get());
    for (size_t i = 0u; i < 3u; ++i) {
        if (live_target.vs_cbs_2_4[i]) {
            copy_cb_to_shadow(live_imm_ctx, g_pb.shadow_vs_2_4[i].get(), live_target.vs_cbs_2_4[i].get());
        }
        if (live_target.ps_cbs_2_4[i]) {
            copy_cb_to_shadow(live_imm_ctx, g_pb.shadow_ps_2_4[i].get(), live_target.ps_cbs_2_4[i].get());
        }
    }

    out_cl = std::move(acq.cmd_list);
    ++g_pb.cl_executed;

    // In `cfg.midtick_light` mode, keep TR_RENDER pre-recording a fresh CommandList for
    // subsequent paused or outer-loop lightweight frames (in Uniform Every-Frame Mode,
    // `on_ship_mgr_end_frame` / `AdvanceTick` already pre-records 1:1 per frame!).
    if (g_pb.cfg.midtick_light && !g_pb.in_sim_tick && g_pb.has_cached_full_snap) {
        trigger_async_worker_prep_for_overlap();
    }
    return true;
}

uint64_t rv2_pipeline_on_scene_switch(uint64_t new_scene_gen, int32_t new_viewed_sys) noexcept {
    active_interpolation_lead_us.store(0u, std::memory_order_relaxed);
    active_midtick_target_period_us.store(0u, std::memory_order_relaxed);
    close_subsys_overlap_slice(rv2_qpc_now());
    g_pb.midtick_light_frame          = false;
    g_pb.qt_replayed_this_frame       = false;
    g_pb.qt_captured_this_frame       = false;
    g_pb.particles_skipped_this_frame = false;
    g_pb.has_cached_full_snap         = false;
    g_pb.cl_prewarm_pending           = false;
    g_pb.last_prewarm_bver            = 0u;
    g_pb.last_prewarm_sgen            = 0u;
    g_pb.cached_full_snap.clear_payload();
    g_pb.last_full_date_ticks         = -1;
    g_pb.last_full_subtick            = -1;
    g_pb.defer_for_sim                = false;
    g_pb.deferred_in_tick             = 0u;
    g_pb.last_render_end_qpc          = 0;
    g_pb.last_full_prep_qpc           = 0;
    g_pb.reset_prep_budget();
    g_pb.last_viewed_sys              = new_viewed_sys;
    reset_native_hull_poses_locked();
    g_pb.invalidate_fallback_caches();

    uint64_t out_gen = new_scene_gen;
    if (g_pb.installed && g_pb.controller) {
        out_gen = g_pb.controller->flush_scene_switch(new_viewed_sys, 500u);
    }

    AcquireSRWLockExclusive(&g_pb.target_lock);
    g_pb.captured_target.reset(false);
    ++g_pb.target_version;
    ReleaseSRWLockExclusive(&g_pb.target_lock);

    return (out_gen > new_scene_gen) ? out_gen : new_scene_gen;
}

OptModuleResult init_rv2_pipeline_bridge(const MtContext& ctx) noexcept {
    OptModuleResult out{};
    out.name = "rv2_pipeline";

    active_interpolation_lead_us.store(0u, std::memory_order_relaxed);
    active_midtick_target_period_us.store(0u, std::memory_order_relaxed);
    g_pb.active.store(false, std::memory_order_release);
    g_pb.installed       = false;
    g_pb.hooks_installed = false;
    g_pb.exe_base        = ctx.exe_base;
    g_pb.log_fn          = ctx.log_fn;
    g_pb.main_tid.store(::GetCurrentThreadId(), std::memory_order_relaxed);
    t_in_orig_qt_call    = false;
    g_pb.qt_diag_calls   = 0u;
    g_pb.qt_diag_top     = 0u;
    g_pb.qt_diag_offthread_calls.store(0u, std::memory_order_relaxed);
    g_pb.qt_diag_tid_mis.store(0u, std::memory_order_relaxed);
    g_pb.qt_diag_reent   = 0u;
    g_pb.qt_diag_par     = 0u;
    g_pb.qt_diag_bc0     = 0u;
    g_pb.qt_diag_nosnap  = 0u;
    g_pb.qt_diag_cap_ok  = 0u;

    uint32_t ts = 0u, img_sz = 0u;
    const bool is_v462 = read_pe_identity(ctx.exe_base, &ts, &img_sz) &&
                         (ts == kPeTimeDateStamp) && (img_sz == kPeSizeOfImage);

    g_pb.cfg = load_rv2_config(is_v462, false);
    // Keep the other RV2 entry points closed if installation stops
    // before a main-thread fleet monitor becomes available.
    fleet_scene_allowed.store(g_pb.cfg.fleet_cutoff == 0u, std::memory_order_release);
    g_pb.gate_world = nullptr;
    g_pb.gate_sys = g_pb.gate_date = g_pb.gate_ships = -1;
    g_pb.gate_on_samples = g_pb.gate_off_samples = g_pb.gate_changes = 0;
    g_pb.gate_drains = g_pb.gate_repaid = g_pb.gate_discarded = 0;
    g_pb.gate_draining = false;
    if (!g_pb.cfg.enable || !g_pb.cfg.pipeline) {
        std::snprintf(
            out.summary, sizeof(out.summary),
            "disabled (MTS_RV2_ENABLE=%d PIPELINE=%d MIDTICK_LIGHT=%d)",
            g_pb.cfg.enable ? 1 : 0,
            g_pb.cfg.pipeline ? 1 : 0,
            g_pb.cfg.midtick_light ? 1 : 0);
        return out;
    }
    out.enabled = true;

    if (!is_v462) {
        std::snprintf(out.summary, sizeof(out.summary), "passthrough (non-v462 ts=0x%08x sz=0x%08x)", ts, img_sz);
        return out;
    }

    // Auto-enable native ID3D11DeferredContext when MTS_RV2_PIPELINE=1 and MTS_RV2_DEFERRED_CTX
    // is not explicitly disabled (Rv2PipelineController still auto-falls back if DriverCommandLists==0).
    if (!env_var_is_set("MTS_RV2_DEFERRED_CTX")) {
        g_pb.cfg.deferred_ctx = true;
    }

    g_pb.frames_csv_path[0] = '\0';
    const DWORD frames_len = ::GetEnvironmentVariableA(
        "MTS_RV2_FRAMES_CSV", g_pb.frames_csv_path, static_cast<DWORD>(sizeof(g_pb.frames_csv_path)));
    if (!frames_len || frames_len >= sizeof(g_pb.frames_csv_path)) g_pb.frames_csv_path[0] = '\0';
    const DWORD slices_len = ::GetEnvironmentVariableA(
        "MTS_RV2_SLICES_CSV", g_pb.slices_csv_path, static_cast<DWORD>(sizeof(g_pb.slices_csv_path)));
    if (!slices_len || slices_len >= sizeof(g_pb.slices_csv_path)) g_pb.slices_csv_path[0] = '\0';

    // NEVER call CreateThread inside DllMain(DLL_PROCESS_ATTACH) loader lock!
    // Allocate controller lazily and start the persistent TR_RENDER thread on first frame.
    try {
        g_pb.controller = std::make_unique<Rv2PipelineController>();
    } catch (...) {
        out.hooks_failed = 1u;
        std::snprintf(out.summary, sizeof(out.summary), "controller alloc failed");
        return out;
    }

    if (!g_pb.controller->initialize(g_pb.cfg, /*start_worker_immediately=*/false,
                                     g_pb.slices_csv_path[0] != '\0')) {
        g_pb.controller.reset();
        out.hooks_failed = 1u;
        std::snprintf(out.summary, sizeof(out.summary), "controller initialize failed");
        return out;
    }

    Rv2RenderBackendCallbacks backend_cbs{};
    backend_cbs.user_ctx           = nullptr;
    backend_cbs.record_opaque_pass = &rv2_worker_record_opaque_pass;
    backend_cbs.record_fx_pass     = nullptr;
    g_pb.controller->set_render_backend_callbacks(backend_cbs);
    if (g_pb.cfg.midtick_light) {
        g_pb.fb_beam_bytes.reserve(
            static_cast<size_t>(v462_fx::kBeamMgrMaxBeams) * v462::SBeamRenderInstanceLayout::kKnownExactSize);
    }

    // Install exclusive verified detours:
    //   1. 0x010c3100 (UpdateAndCullQuadtree) — Guard 2+2b fallback mesh & particle/sprite queue capture/replay
    //   2. 0x01c43080 (CPdxMeshObject::~CPdxMeshObject) — O(1) eviction preventing dangling mesh replay
    //   3. 0x01c491d0 (CPdxParticleSysObj::~CPdxParticleSysObj) — O(1) eviction preventing dangling particle/ribbon replay
    //   4. 0x01c4c390 (CPdxSpriteSysObj::~CPdxSpriteSysObj) — O(1) eviction preventing dangling sprite/flare replay
    //   5. 0x01e93d20 (CPdxParticleMgr::Update) — strict `double dt` conservation across lightweight skips
    //   6. 0x002ee290 (CGameState::AdvanceTick) — true Sim || TR_RENDER QPC overlap bracket
    //      (skipped automatically if probe already detoured AdvanceTick)
    const HookTxMark tx = mts_hook_tx_begin();
    uint32_t hooks_ok = 0u;
    if (mts_install_detour(
            "Rv2Pipe_UpdateAndCullQuadtree",
            ctx.exe_base + kRvaUpdateAndCullQuadtree,
            reinterpret_cast<void*>(&hk_UpdateAndCullQuadtree),
            reinterpret_cast<void**>(&g_pb.orig_quadtree),
            kSigUpdateAndCullQuadtree,
            sizeof(kSigUpdateAndCullQuadtree))) {
        ++hooks_ok;
    }
    if (hooks_ok == 1u && mts_install_detour(
            "Rv2Pipe_PdxMeshObjectDtor",
            ctx.exe_base + kRvaPdxMeshObjectDtor,
            reinterpret_cast<void*>(&hk_PdxMeshObjectDtor),
            reinterpret_cast<void**>(&g_pb.orig_mesh_obj_dtor),
            kSigPdxMeshObjectDtor,
            sizeof(kSigPdxMeshObjectDtor))) {
        ++hooks_ok;
    }
    if (hooks_ok == 2u && mts_install_detour(
            "Rv2Pipe_PdxParticleSysObjDtor",
            ctx.exe_base + kRvaPdxParticleSysObjDtor,
            reinterpret_cast<void*>(&hk_PdxParticleSysObjDtor),
            reinterpret_cast<void**>(&g_pb.orig_particle_obj_dtor),
            kSigPdxParticleSysObjDtor,
            sizeof(kSigPdxParticleSysObjDtor))) {
        ++hooks_ok;
    }
    if (hooks_ok == 3u && mts_install_detour(
            "Rv2Pipe_PdxSpriteSysObjDtor",
            ctx.exe_base + kRvaPdxSpriteSysObjDtor,
            reinterpret_cast<void*>(&hk_PdxSpriteSysObjDtor),
            reinterpret_cast<void**>(&g_pb.orig_sprite_obj_dtor),
            kSigPdxSpriteSysObjDtor,
            sizeof(kSigPdxSpriteSysObjDtor))) {
        ++hooks_ok;
    }
    if (hooks_ok != 4u) {
        mts_hook_tx_rollback(tx);
        g_pb.controller->shutdown(false, 500u);
        g_pb.controller.reset();
        out.hooks_failed = 4u - hooks_ok;
        std::snprintf(out.summary, sizeof(out.summary), "failed to install rv2_pipeline detours (%u/4)", hooks_ok);
        return out;
    }
    // Redirect the sole caller of `0x01e93d20 (CPdxParticleMgr::Update)` at `0x01c1015c..0x01c1016c`
    // via a 14B near-exec relay instead of patching `0x01e93d20`'s entry prologue. This preserves
    // 100% vanilla prologue bytes at `0x01e93d20` so `stage_probe.dll` installs all 15/15 mandatory
    // hooks cleanly (zero RVA collision) and accurately measures `particle_cpu_ms` on full frames!
    g_pb.particle_mgr_hooked = false;
    {
        const uintptr_t pmgr_entry_va = ctx.exe_base + kRvaParticleMgrUpdate;
        const uintptr_t call_win_va   = ctx.exe_base + kRvaParticleMgrUpdateCallSite;
        const uintptr_t call_insn_va  = ctx.exe_base + kRvaParticleMgrUpdateCallInsn;
        const uintptr_t call_next_va  = ctx.exe_base + kRvaParticleMgrUpdateCallNext;
        const bool entry_ok =
            mts_is_readable_range(pmgr_entry_va, sizeof(kSigParticleMgrUpdate)) &&
            (std::memcmp(reinterpret_cast<const void*>(pmgr_entry_va),
                         kSigParticleMgrUpdate,
                         sizeof(kSigParticleMgrUpdate)) == 0 ||
             mts_is_target_detoured(pmgr_entry_va));
        if (entry_ok && !mts_is_target_detoured(pmgr_entry_va)) {
            auto* relay = static_cast<uint8_t*>(mts_alloc_near_exec(call_insn_va, 16u));
            if (relay != nullptr) {
                const int64_t rel64 =
                    static_cast<int64_t>(reinterpret_cast<uintptr_t>(relay)) -
                    static_cast<int64_t>(call_next_va);
                if (rel64 >= INT32_MIN && rel64 <= INT32_MAX) {
                    const uintptr_t dst_fn = reinterpret_cast<uintptr_t>(&hk_ParticleMgrUpdate);
                    relay[0] = 0xFFu;
                    relay[1] = 0x25u;
                    const uint32_t zero32 = 0u;
                    std::memcpy(relay + 2u, &zero32, sizeof(zero32));
                    std::memcpy(relay + 6u, &dst_fn, sizeof(dst_fn));
                    ::FlushInstructionCache(::GetCurrentProcess(), relay, 14u);

                    ParticleMgrCallWindow window{};
                    static_assert(sizeof(window) == sizeof(kSigParticleMgrUpdateCallSite));
                    static_assert(kSigParticleMgrUpdateCallSite[offsetof(ParticleMgrCallWindow, call_opcode)] == 0xE8u);
                    std::memcpy(&window, kSigParticleMgrUpdateCallSite, sizeof(window));
                    const int32_t rel32 = static_cast<int32_t>(rel64);
                    std::memcpy(window.rel32_le, &rel32, sizeof(rel32));

                    // The verifier requires an explicit byte span at the patch call.
                    uint8_t call_patch[16] = {};
                    static_assert(sizeof(call_patch) == sizeof(window));
                    std::memcpy(call_patch, &window, sizeof(window));

                    if (mts_apply_code_patch(
                            "Rv2Pipe_ParticleMgrUpdateCall",
                            call_win_va,
                            kSigParticleMgrUpdateCallSite,
                            call_patch,
                            sizeof(call_patch))) {
                        g_pb.orig_particle_mgr_upd = reinterpret_cast<FnParticleMgrUpdate>(pmgr_entry_va);
                        g_pb.particle_mgr_hooked   = true;
                        ++hooks_ok;
                    }
                }
            }
        }
    }
    g_pb.advance_tick_hooked = false;
    if (!mts_is_target_detoured(ctx.exe_base + kRvaAdvanceTick)) {
        if (mts_install_detour(
                "Rv2Pipe_AdvanceTick",
                ctx.exe_base + kRvaAdvanceTick,
                reinterpret_cast<void*>(&hk_AdvanceTick),
                reinterpret_cast<void**>(&g_pb.orig_advance_tick),
                kSigAdvanceTick,
                sizeof(kSigAdvanceTick))) {
            g_pb.advance_tick_hooked = true;
            ++hooks_ok;
        }
    }

    // Register zero-RVA-overlap in-process collaboration hooks
    const mts::S6Rv2PipelineHooks s6_hooks{
        &cb_on_update_frame_begin,
        &cb_on_update_frame_end,
        &cb_on_gui_handle_input_guard,
        &cb_on_idler_render_begin,
        &cb_on_idler_render_end,
        g_pb.advance_tick_hooked ? nullptr : &cb_on_sim_tick_begin,
        g_pb.advance_tick_hooked ? nullptr : &cb_on_sim_tick_end,
        g_pb.cfg.midtick_light ? &cb_on_map_icons : nullptr,
    };
    mts::set_s6_rv2_pipeline_hooks(&s6_hooks);
    mts::s9::set_s9d_rv2_pipeline_skip_cb(nullptr);
    mts::s9::set_s9d_rv2_pipeline_dt_filter_cb(&cb_filter_ship_mgr_dt);
    mts::particle_vb::set_particle_vb_rv2_reuse_epoch(&particle_reuse_epoch);
    if (g_pb.cfg.midtick_light) mts::particle_vb::set_particle_gather_dispatch(&mts::s9::dispatch_s9d_upload);
    mts::particle_update::set_particle_update_rv2_pipeline_skip_p1_cb(nullptr);
    mts::particle_update::set_particle_update_rv2_pipeline_dt_filter_p1_cb(
        (g_pb.cfg.midtick_light && !g_pb.particle_mgr_hooked) ? &cb_filter_particle_p1_sub_dt : nullptr);
    set_rv2_fx_spawn_forward_cb(&push_particle_spawn_batch);

    g_pb.hooks_installed = true;
    g_pb.installed       = true;
    g_pb.active.store(true, std::memory_order_release);

    const auto topo = g_pb.controller->worker_topology();
    out.installed    = true;
    out.hooks_ok     = hooks_ok;
    out.hooks_failed = 0u;
    std::snprintf(
        out.summary, sizeof(out.summary),
        "pipeline=1 midtick_light=%d deferred_ctx=%d worker=lazy mask=0x%llx asym=%d hooks=%u",
        g_pb.cfg.midtick_light ? 1 : 0,
        g_pb.cfg.deferred_ctx ? 1 : 0,
        static_cast<unsigned long long>(topo.chosen_worker_mask),
        topo.is_asymmetric_l3 ? 1 : 0,
        hooks_ok);
    return out;
}

void shutdown_rv2_pipeline_bridge(bool process_terminating) noexcept {
    if (!g_pb.installed) return;
    active_interpolation_lead_us.store(0u, std::memory_order_relaxed);
    active_midtick_target_period_us.store(0u, std::memory_order_relaxed);
    g_pb.active.store(false, std::memory_order_release);

    if (g_pb.log_fn) {
        g_pb.log_fn("RV2 FLEET END cutoff=%u on=%llu off=%llu changes=%llu drains=%llu paid=%llu pending=%u last=%d switched=%llu",
            g_pb.cfg.fleet_cutoff, g_pb.gate_on_samples, g_pb.gate_off_samples, g_pb.gate_changes,
            g_pb.gate_drains, g_pb.gate_repaid, g_pb.gate_draining ? 1u : 0u, g_pb.gate_ships, g_pb.gate_discarded);
    }

    // Unregister all in-process collaboration hooks first
    mts::set_s6_rv2_pipeline_hooks(nullptr);
    mts::s9::set_s9d_rv2_pipeline_skip_cb(nullptr);
    mts::s9::set_s9d_rv2_pipeline_dt_filter_cb(nullptr);
    mts::particle_vb::set_particle_gather_dispatch(nullptr);
    mts::particle_vb::set_particle_vb_rv2_reuse_epoch(nullptr);
    mts::particle_update::set_particle_update_rv2_pipeline_skip_p1_cb(nullptr);
    mts::particle_update::set_particle_update_rv2_pipeline_dt_filter_p1_cb(nullptr);
    set_rv2_fx_spawn_forward_cb(nullptr);

    if (g_pb.controller) {
        close_subsys_overlap_slice(rv2_qpc_now());
        if (g_pb.in_sim_tick) {
            g_pb.in_sim_tick = false;
            g_pb.controller->end_sim_slice(rv2_qpc_now());
        }

        const auto st = g_pb.controller->stats();
        const auto ov = g_pb.controller->compute_timeline_overlap_summary();
        const double wrk_ms        = rv2_qpc_to_ms(ov.total_worker_qpc);
        const double ov_ms         = rv2_qpc_to_ms(ov.per_frame_overlap_qpc);
        const double merged_ov_ms  = rv2_qpc_to_ms(ov.merged_overlap_qpc);
        const double avg_full_prep = (g_pb.full_prep_frames > 0u)
            ? rv2_qpc_to_ms(g_pb.full_prep_qpc_sum) / static_cast<double>(g_pb.full_prep_frames)
            : 0.0;
        const double avg_light_prep = (g_pb.light_prep_frames > 0u)
            ? rv2_qpc_to_ms(g_pb.light_prep_qpc_sum) / static_cast<double>(g_pb.light_prep_frames)
            : 0.0;
        const double midtick_saved_ms = (avg_full_prep > avg_light_prep)
            ? (avg_full_prep - avg_light_prep) * static_cast<double>(g_pb.light_prep_frames)
            : 0.0;
        const double avg_wrk_ms = (ov.frame_count > 0u) ? (wrk_ms / static_cast<double>(ov.frame_count)) : 0.0;
        const double avg_ov_ms  = (ov.frame_count > 0u) ? (ov_ms / static_cast<double>(ov.frame_count)) : 0.0;

        if (g_pb.frames_csv_path[0] != '\0') {
            (void)g_pb.controller->telemetry_ring().write_frames_csv(g_pb.frames_csv_path, "cutoverlap");
        }
        if (g_pb.slices_csv_path[0] != '\0') {
            const auto* trace = g_pb.controller->slice_trace();
            const bool ok = trace && trace->write_csv(g_pb.slices_csv_path);
            if (g_pb.log_fn) g_pb.log_fn("RV2 QPC slices exported=%u", unsigned(ok));
        }

        if (g_pb.log_fn) {
            const auto& dtt = g_pb.controller->midtick_scheduler().dt_tracker();
            const auto& dt = dtt.ship_time();
            g_pb.log_fn(
                "RV2 SHIP_TIME split=%llu completed=%llu cancelled=%llu pending=%u "
                "carried_s=(%.9f,%.9f) lost_s=(%.9f,%.9f) clips(real=%llu sim=%llu particle=%llu)",
                static_cast<unsigned long long>(dt.split_steps),
                static_cast<unsigned long long>(dt.completed),
                static_cast<unsigned long long>(dt.cancelled), unsigned(dtt.ship_repay_due()),
                dt.carried_real, dt.carried_sim, dt.lost_real, dt.lost_sim,
                static_cast<unsigned long long>(dt.real_clips),
                static_cast<unsigned long long>(dt.sim_clips),
                static_cast<unsigned long long>(dtt.clamp_events() - dt.real_clips - dt.sim_clips));
            g_pb.log_fn("RV2 LIGHT PREP samples=%llu backoffs=%llu recoveries=%llu resets=%llu held=%u native_pacing_checks=%llu",
                        static_cast<unsigned long long>(g_pb.cost_samples),
                        static_cast<unsigned long long>(g_pb.cost_backoffs),
                        static_cast<unsigned long long>(g_pb.cost_recoveries),
                        static_cast<unsigned long long>(g_pb.cost_resets),
                        g_pb.prep_budget.native_pacing ? 1u : 0u,
                        static_cast<unsigned long long>(g_pb.cost_native_checks));
            const uint64_t off_calls = g_pb.qt_diag_offthread_calls.load(std::memory_order_relaxed);
            const uint64_t tid_mis   = g_pb.qt_diag_tid_mis.load(std::memory_order_relaxed);
            g_pb.log_fn(
                "RV2 PIPELINE SHUTDOWN frames=%llu midtick_light=%llu(outer_dedup=%llu) full=%llu "
                "full_prep_avg=%.2fms light_prep_avg=%.2fms midtick_saved_ms=%.2f "
                "skips(ship=%llu qt=%llu p1=%llu gui=%llu) drains=%llu "
                "dt_cons(ship_fl=%llu part_fl=%llu clamps=%llu resets=%llu) "
                "fb_replay(cap=%llu ok=%llu rej=%llu beam=%llu evict_mesh=%llu evict_part=%llu evict_spr=%llu) "
                "qt_diag(calls=%llu top=%llu tid_mis=%llu reent=%llu par=%llu bc0=%llu nosnap=%llu cap_ok=%llu) "
                "cl(rec=%llu exec=%llu direct=%llu bkt_pub=%llu mode=%u deg=%llu) "
                "worker_ms_tot=%.2f worker_ms_avg=%.3f overlap_ms_tot=%.2f overlap_ms_avg=%.3f "
                "merged_overlap_ms=%.2f overlap_pct=%.1f%% merged_overlap_pct=%.1f%% "
                "events(lc=%llu/%llu sp=%llu/%llu drops=%llu) sim_slices=%llu",
                static_cast<unsigned long long>(g_pb.total_frames),
                static_cast<unsigned long long>(g_pb.midtick_light_frames),
                static_cast<unsigned long long>(g_pb.outer_dedup_frames),
                static_cast<unsigned long long>(g_pb.full_frames),
                avg_full_prep,
                avg_light_prep,
                midtick_saved_ms,
                static_cast<unsigned long long>(g_pb.ship_mgr_skips),
                static_cast<unsigned long long>(g_pb.quadtree_skips),
                static_cast<unsigned long long>(g_pb.particle_p1_skips),
                static_cast<unsigned long long>(g_pb.gui_guard_skips),
                static_cast<unsigned long long>(g_pb.mandatory_drains),
                static_cast<unsigned long long>(dtt.ship_flushes()),
                static_cast<unsigned long long>(dtt.particle_flushes()),
                static_cast<unsigned long long>(dtt.clamp_events()),
                static_cast<unsigned long long>(dtt.reset_events()),
                static_cast<unsigned long long>(g_pb.fb_captures),
                static_cast<unsigned long long>(g_pb.fb_replay_ok),
                static_cast<unsigned long long>(g_pb.fb_replay_reject),
                static_cast<unsigned long long>(g_pb.fb_beam_replays),
                static_cast<unsigned long long>(g_pb.fb_evictions),
                static_cast<unsigned long long>(g_pb.fb_particle_evictions),
                static_cast<unsigned long long>(g_pb.fb_sprite_evictions),
                static_cast<unsigned long long>(g_pb.qt_diag_calls + off_calls),
                static_cast<unsigned long long>(g_pb.qt_diag_top + tid_mis),
                static_cast<unsigned long long>(tid_mis),
                static_cast<unsigned long long>(g_pb.qt_diag_reent),
                static_cast<unsigned long long>(g_pb.qt_diag_par),
                static_cast<unsigned long long>(g_pb.qt_diag_bc0),
                static_cast<unsigned long long>(g_pb.qt_diag_nosnap),
                static_cast<unsigned long long>(g_pb.qt_diag_cap_ok),
                static_cast<unsigned long long>(st.deferred_cl_recorded),
                static_cast<unsigned long long>(g_pb.cl_executed),
                static_cast<unsigned long long>(g_pb.cl_fallback_direct),
                static_cast<unsigned long long>(st.bucket_only_publishes),
                static_cast<unsigned>(st.active_record_mode),
                static_cast<unsigned long long>(st.deferred_ctx_degradations),
                wrk_ms,
                avg_wrk_ms,
                ov_ms,
                avg_ov_ms,
                merged_ov_ms,
                ov.per_frame_overlap_pct,
                ov.merged_timeline_overlap_pct,
                static_cast<unsigned long long>(st.lifecycle_pushed),
                static_cast<unsigned long long>(st.lifecycle_retired_submit),
                static_cast<unsigned long long>(st.spawns_pushed),
                static_cast<unsigned long long>(st.spawns_retired_submit),
                static_cast<unsigned long long>(st.ring_overflow_drops),
                static_cast<unsigned long long>(g_pb.sim_slices_tracked));
        }

        if (g_pb.log_fn) {
            g_pb.log_fn("RV2 RESET timed_out=%u lc_applied=%llu lc_invalidated=%llu sp_applied=%llu sp_invalidated=%llu",
                        static_cast<unsigned>(st.reset_failed),
                        static_cast<unsigned long long>(st.lifecycle_applied_worker),
                        static_cast<unsigned long long>(st.lifecycle_invalidated),
                        static_cast<unsigned long long>(st.spawns_processed_worker),
                        static_cast<unsigned long long>(st.spawns_invalidated));
        }

        // Never invoke the controller destructor here with a live worker under loader lock.
        const bool released = g_pb.controller->shutdown(process_terminating, 2000u);
        if (released && !process_terminating) {
            g_pb.controller.reset();
        } else {
            (void)g_pb.controller.release();
        }
    }

    // Windows has already terminated sibling threads on process exit. Never wait for
    // an SRW lock that may have been held by one of those threads.
    if (!process_terminating) AcquireSRWLockExclusive(&g_pb.target_lock);
    g_pb.captured_target.reset(process_terminating);
    if (process_terminating) {
        (void)g_pb.shadow_vs_cb0.detach();
        (void)g_pb.shadow_ps_cb0.detach();
        for (auto& p : g_pb.shadow_vs_2_4) (void)p.detach();
        for (auto& p : g_pb.shadow_ps_2_4) (void)p.detach();
    } else {
        g_pb.shadow_vs_cb0.reset();
        g_pb.shadow_ps_cb0.reset();
        for (auto& p : g_pb.shadow_vs_2_4) p.reset();
        for (auto& p : g_pb.shadow_ps_2_4) p.reset();
    }
    g_pb.shadow_cbs_ready = false;
    g_pb.scene_renderer   = nullptr;
    g_pb.attached_dev     = nullptr;
    if (!process_terminating) {
        ReleaseSRWLockExclusive(&g_pb.target_lock);
        reset_native_hull_poses_locked();
        g_pb.invalidate_fallback_caches();
    }
    g_pb.has_cached_full_snap = false;
    g_pb.deferred_in_tick = 0u;
    g_pb.defer_for_sim = false;
    g_pb.last_full_prep_qpc = 0;
    g_pb.reset_prep_budget();
    g_pb.installed            = false;
}

void append_rv2_pipeline_bridge_json(char* buf, size_t buf_cap, size_t* pos) noexcept {
    Rv2PipelineStats st{};
    Rv2OverlapSummary ov{};
    if (g_pb.controller) {
        st = g_pb.controller->stats();
        ov = g_pb.controller->compute_timeline_overlap_summary();
    }
    const double wrk_ms = rv2_qpc_to_ms(ov.total_worker_qpc);
    const double ov_ms  = rv2_qpc_to_ms(ov.per_frame_overlap_qpc);
    const double avg_full_prep = (g_pb.full_prep_frames > 0u)
        ? rv2_qpc_to_ms(g_pb.full_prep_qpc_sum) / static_cast<double>(g_pb.full_prep_frames)
        : 0.0;
    const double avg_light_prep = (g_pb.light_prep_frames > 0u)
        ? rv2_qpc_to_ms(g_pb.light_prep_qpc_sum) / static_cast<double>(g_pb.light_prep_frames)
        : 0.0;
    const double midtick_saved_ms = (avg_full_prep > avg_light_prep)
        ? (avg_full_prep - avg_light_prep) * static_cast<double>(g_pb.light_prep_frames)
        : 0.0;

    mts::mts_json_appendf(
        buf, buf_cap, pos,
        "{\"enabled\": %s, \"installed\": %s, \"midtick_light_frames\": %llu, "
        "\"full_frames\": %llu, \"midtick_saved_ms\": %.2f, \"render_worker_ms\": %.2f, "
        "\"sim_render_overlap_ms\": %.2f, \"overlap_pct\": %.1f, "
        "\"deferred_cl_recorded\": %llu, \"deferred_cl_executed\": %llu, "
        "\"fallback_replays\": %llu, \"ring_drops\": %llu}",
        g_pb.cfg.pipeline ? "true" : "false",
        g_pb.installed ? "true" : "false",
        static_cast<unsigned long long>(g_pb.midtick_light_frames),
        static_cast<unsigned long long>(g_pb.full_frames),
        midtick_saved_ms,
        wrk_ms,
        ov_ms,
        ov.per_frame_overlap_pct,
        static_cast<unsigned long long>(st.deferred_cl_recorded),
        static_cast<unsigned long long>(g_pb.cl_executed),
        static_cast<unsigned long long>(g_pb.fb_replay_ok),
        static_cast<unsigned long long>(st.ring_overflow_drops));
}

} // namespace mts::rv2::bridge
