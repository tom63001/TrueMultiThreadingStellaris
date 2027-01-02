#pragma once

// ============================================================================
// Render Pipeline V2 — Cross-Empire GPU Scene Renderer (`GPUSCENE`)
// Path: mt/src/render_v2/gpu_scene/rv2_gpu_scene.h
//
// STRICT PE & HEADER HYGIENE:
//   - ZERO #include <d3d11*.h>, <dxgi*.h>, <d3dcompiler*.h>, <wrl*.h>.
//   - ZERO static linkage to d3d11.lib, dxgi.lib, d3dcompiler.lib, dxguid.lib.
//   - 100% pure COM Win64 vtable dispatch via `render_v2/schema/rv2_d3d11_com.h`
//     and embedded precompiled SM5.0 DXBC shaders (`rv2_gpu_scene_shaders.h`).
//
// CORE CAPABILITIES:
//   1. GPU CS pose lerp/slerp + parent-child hierarchy composition (zero CPU
//      3-pass matrix cascade) -> 128-byte `Rv2GpuSceneInstance`.
//   2. 100% logic-quadtree-independent GPU 6-plane bounding-sphere frustum cull
//      + deterministic stable per-bucket prefix-sum compaction + 20-byte
//      `DrawIndexedInstancedIndirect` argument generation across 6+ empires.
//   3. Cross-empire `SV_InstanceID` instanced submission on ImmediateContext or
//      DeferredContext (`ID3D11CommandList`), full D3D11 + Clausewitz
//      `SGfxContext` state save/restore, skinned/special-shader fallback hooks,
//      and zero-leak COM cleanup on capacity overflow, `scene_gen` switch, or
//      device reset/removal.
// ============================================================================

#include <cstddef>
#include <cstdint>
#include <vector>

#include "mts_sdk/gfx_cache_view.h"
#include "render_v2/gpu_scene/rv2_gpu_scene_math.h"
#include "render_v2/schema/rv2_config.h"
#include "render_v2/schema/rv2_d3d11_com.h"
#include "render_v2/schema/rv2_gpu_abi.h"
#include "render_v2/schema/rv2_snapshot.h"
#include "render_v2/schema/rv2_telemetry.h"

namespace mts::rv2::gpu_scene {

// Standard 32-byte mesh vertex consumed by the built-in instanced VS
struct Rv2SceneVertex {
    float pos[3]{};
    float normal[3]{};
    float uv[2]{};
};
static_assert(sizeof(Rv2SceneVertex) == 32);

// Per-bucket mesh & optional custom engine shader/material binding descriptor.
// Any null custom shader/state falls back cleanly to Rv2GpuSceneRenderer's
// built-in cross-empire instanced SM5.0 pipeline.
struct Rv2SceneBucketBinding {
    com::Rv2ID3D11Buffer*             vertex_buffer      = nullptr;
    uint32_t                          vertex_stride      = sizeof(Rv2SceneVertex);
    uint32_t                          vertex_offset      = 0u;
    com::Rv2ID3D11Buffer*             index_buffer       = nullptr;
    uint32_t                          index_format       = com::d3d::kFmtR32Uint;
    uint32_t                          index_offset       = 0u;

    // Optional engine overrides (for live CUTSCENE integration with derived VS/PS)
    com::Rv2ID3D11VertexShader*       custom_vs          = nullptr;
    com::Rv2ID3D11PixelShader*        custom_ps          = nullptr;
    com::Rv2ID3D11InputLayout*        custom_layout      = nullptr;
    com::Rv2ID3D11RasterizerState*    custom_rs          = nullptr;
    com::Rv2ID3D11DepthStencilState*  custom_dss         = nullptr;
    com::Rv2ID3D11BlendState*         custom_bs          = nullptr;
    com::Rv2ID3D11Buffer*             custom_cb1         = nullptr; // Shared 88B SShipLightData tail
    com::Rv2ID3D11ShaderResourceView* ps_srvs_0_2[3]{};             // Diffuse, Specular, Normal
    com::Rv2ID3D11ShaderResourceView* ps_srvs_10_11[2]{};           // CustomTex (t10), DissolveTex (t11)
    com::Rv2ID3D11SamplerState*       ps_samplers_0_2[3]{};
    com::Rv2ID3D11SamplerState*       ps_samplers_10_11[2]{};       // CustomTex (s10), DissolveTex (s11)
};

// Optional callback invoked after full D3D11/SGfxContext state restoration for
// every node flagged with `kRv2NodeFlagFallback` (skinned/transparent/special).
using Rv2FallbackDrawCallback = void (*)(
    void*                      user_ctx,
    com::Rv2ID3D11DeviceContext* ctx,
    uint32_t                   node_index,
    const Rv2GpuPoseInput&     pose_input,
    const Rv2GpuSceneInstance& evaluated_cpu_instance);

struct Rv2SceneSubmitResult {
    bool              ok                    = false;
    Rv2FallbackReason fallback_reason       = Rv2FallbackReason::None;
    uint32_t          total_nodes           = 0u;
    uint32_t          eligible_nodes        = 0u;
    uint32_t          fallback_nodes        = 0u;
    uint32_t          active_buckets        = 0u;
    uint32_t          bucket_draws_emitted  = 0u;
    uint32_t          missing_binding_skips = 0u;
    int64_t           cpu_upload_qpc        = 0;
    int64_t           cpu_cs_dispatch_qpc   = 0;
    int64_t           cpu_draw_submit_qpc   = 0;
    int64_t           cpu_total_qpc         = 0;
};

struct Rv2SceneCumulativeStats {
    uint64_t frames_submitted       = 0u;
    uint64_t total_nodes_processed  = 0u;
    uint64_t total_bucket_draws     = 0u;
    uint64_t total_fallback_nodes   = 0u;
    uint64_t scene_gen_switches     = 0u;
    uint64_t device_resets          = 0u;
    uint64_t capacity_overflows     = 0u;
    uint64_t map_failures           = 0u;
};

// Host graphics shadow-cache synchronization callback (e.g. Clausewitz `SGfxContext`)
using Rv2HostStateCacheSyncFn = void (*)(void* host_gfx_context, uint32_t restored_ia_topology) noexcept;

using ::mts::sdk::rv2_invalidate_sgfx_cache_t;

// Extended context state guard covering OM RTV[0..3]/DSV, RS Viewports[0..3]/Scissors[0..3],
// VS/PS SRV[0..15], CB[0..7], VS Samplers[0..3], PS Samplers[0..15], IA VB[0..1],
// full CS unbind, and optional host graphics shadow-cache synchronization.
struct Rv2SceneExtendedContextGuard {
    static constexpr uint32_t kHighSrvStart    = 8u;
    static constexpr uint32_t kHighSrvCount    = 8u;  // Slots 8..15 (includes t10..t11 and t13..t15)
    static constexpr uint32_t kSavedSamplers   = 16u; // Slots 0..15 (includes s0..s2 and s10..s11)
    static constexpr uint32_t kSavedVsSamplers = 4u;  // Slots 0..3 (includes VS s0 WPOTexture)

    com::Rv2SavedContextState                        base{};
    com::Rv2ComPtr<com::Rv2ID3D11ShaderResourceView> vs_high_srvs[kHighSrvCount]{};
    com::Rv2ComPtr<com::Rv2ID3D11ShaderResourceView> ps_high_srvs[kHighSrvCount]{};
    com::Rv2ComPtr<com::Rv2ID3D11SamplerState>       vs_samplers[kSavedVsSamplers]{};
    com::Rv2ComPtr<com::Rv2ID3D11SamplerState>       ps_samplers[kSavedSamplers]{};
    bool                                             ext_captured = false;

    void capture(com::Rv2ID3D11DeviceContext* ctx) noexcept;
    void restore(
        com::Rv2ID3D11DeviceContext* ctx,
        void*                        host_gfx_context = nullptr,
        Rv2HostStateCacheSyncFn      host_sync_fn     = nullptr) noexcept;
};

class Rv2GpuSceneRenderer {
public:
    static constexpr uint32_t kTileSize          = 256u;
    static constexpr uint32_t kBucketIdChunkSize = 256u; // 256 * 256B = 64 KiB per immutable CB chunk
    static constexpr uint32_t kBucketDrawCbSlot  = 5u;   // register(b5)
    static constexpr uint32_t kDrawCameraCbSlot  = 6u;   // register(b6)
    static constexpr uint32_t kSrvSlotBucketBase = 13u;  // register(t13)
    static constexpr uint32_t kSrvSlotBuckets    = 14u;  // register(t14)
    static constexpr uint32_t kSrvSlotInstances  = 15u;  // register(t15)

    Rv2GpuSceneRenderer() = default;
    ~Rv2GpuSceneRenderer() noexcept { shutdown(); }

    Rv2GpuSceneRenderer(const Rv2GpuSceneRenderer&)            = delete;
    Rv2GpuSceneRenderer& operator=(const Rv2GpuSceneRenderer&) = delete;

    // Allocates all persistent GPU compute/indirect buffers, precompiled SM5.0 shaders,
    // default pipeline states, and immutable bucket-ID CB chunks for `device`.
    [[nodiscard]] bool initialize(
        com::Rv2ID3D11Device* device,
        const Rv2Config&      cfg,
        Rv2FallbackLatch*     latch = nullptr) noexcept;

    // Releases 100% of owned COM objects and resets capacities cleanly (zero leaks).
    void shutdown() noexcept;

    [[nodiscard]] bool is_initialized() const noexcept { return initialized_; }
    [[nodiscard]] com::Rv2ID3D11Device* device() const noexcept { return device_.get(); }
    [[nodiscard]] const Rv2Config& config() const noexcept { return cfg_; }
    [[nodiscard]] const Rv2SceneCumulativeStats& cumulative_stats() const noexcept { return stats_; }

    // Registers or updates the mesh/material D3D11 resource binding for `bucket_id`.
    // Retains COM references safely via `Rv2ComPtr` until overwritten, cleared, or shut down.
    [[nodiscard]] bool set_bucket_binding(
        uint32_t bucket_id, const Rv2SceneBucketBinding& binding) noexcept;

    void clear_bucket_bindings() noexcept;

    // Optional per-node static attachment / locator local 3x4 affine matrices (`row[0..2]`).
    // When empty or unset (default), zero attachment matrix lookups occur in CS.
    [[nodiscard]] bool set_attachment_matrices(
        const Rv2Float4x4* matrices, uint32_t count) noexcept;

    void clear_attachment_matrices() noexcept;

    // Optional host shadow-cache synchronizer (e.g. `&rv2_invalidate_sgfx_cache_t<SGfxContextLayout>`)
    void set_host_state_cache_sync(Rv2HostStateCacheSyncFn sync_fn) noexcept {
        host_sync_fn_ = sync_fn;
    }

    // Explicit scene transition / device loss handlers
    void on_scene_switch(uint64_t new_scene_gen, bool clear_bindings = false) noexcept;
    void on_device_lost_or_reset() noexcept;

    // Monotonic version incremented whenever bucket bindings or device resources change.
    [[nodiscard]] uint64_t binding_version() const noexcept {
        return binding_version_.load(std::memory_order_acquire);
    }

    // Target RTV/DSV/Viewport + inherited engine CB0/CB2..4/PS SRVs 3..9/Samplers 3..9
    // passed to `record_bucket_draws_to_deferred_ctx` (since DeferredContext starts null).
    // Slot b1 is intentionally omitted because every bucket binds its own `custom_cb1`.
    struct PassTarget {
        com::Rv2ID3D11RenderTargetView*   rtv             = nullptr;
        com::Rv2ID3D11DepthStencilView*   dsv             = nullptr;
        com::Rv2Viewport                  viewport{};
        com::Rv2ID3D11Buffer*             vs_cb0          = nullptr; // b0 (Common)
        com::Rv2ID3D11Buffer*             vs_cbs_2_4[3]{};           // b2..b4
        com::Rv2ID3D11Buffer*             ps_cb0          = nullptr; // b0 (Common)
        com::Rv2ID3D11Buffer*             ps_cbs_2_4[3]{};           // b2..b4
        com::Rv2ID3D11ShaderResourceView* ps_srvs_3_9[7]{};          // Shadow map, env cubemap, etc.
        com::Rv2ID3D11SamplerState*       ps_smps_3_9[7]{};          // Shadow & env samplers
        bool                              bind_targets    = false;
        bool                              bind_vp         = false;
    };

    // Thread-safe (`TR_RENDER` worker) pure-COM DeferredContext draw pass recorder.
    // Records OM targets, shared SRVs/CB6, per-bucket shaders/states/textures/CB5, and
    // `DrawIndexedInstancedIndirect` calls referencing existing VRAM buffers without
    // mutating any main-thread staging vectors or uploading multi-MB pose buffers.
    [[nodiscard]] HRESULT record_bucket_draws_to_deferred_ctx(
        com::Rv2ID3D11DeviceContext*        dctx,
        const PassTarget&                   target,
        const Rv2GpuBucketDesc*             buckets,
        size_t                              bucket_count,
        uint32_t*                           out_draws = nullptr) const noexcept;

    // Executes the complete GPU CS pose + hierarchy + 6-plane frustum cull + stable
    // per-bucket prefix-sum compaction + indirect args pipeline and submits per-bucket
    // `DrawIndexedInstancedIndirect` calls on `ctx` (ImmediateContext OR DeferredContext).
    // Preserves and restores D3D11 context state + optional host `SGfxContext`.
    // When `reuse_uploaded_scene_buffers` is true (lightweight MidTick interpolation),
    // skips re-uploading unchanged `pose_input_buf_`/`buckets_buf_`/`attach_buf_` and
    // updates only the 256B `camera_cb_` + 32B `dispatch_cb_`.
    // When `pre_recorded_draw_cl` is non-null, executes that `ID3D11CommandList` in place
    // of the main-thread per-bucket draw loop.
    [[nodiscard]] Rv2SceneSubmitResult submit_snapshot(
        com::Rv2ID3D11DeviceContext* ctx,
        const Rv2SceneSnapshot&      snapshot,
        void*                        host_gfx_context             = nullptr,
        Rv2FallbackDrawCallback      fallback_cb                  = nullptr,
        void*                        fallback_user                = nullptr,
        bool                         reuse_uploaded_scene_buffers = false,
        com::Rv2ID3D11CommandList*   pre_recorded_draw_cl         = nullptr) noexcept;

    // Replays a recorded `ID3D11CommandList` on `imm_ctx` while saving & restoring
    // `ImmediateContext` pipeline state and synchronizing optional `host_gfx_context`.
    static void execute_command_list_with_restore(
        com::Rv2ID3D11DeviceContext* imm_ctx,
        com::Rv2ID3D11CommandList*   cmd_list,
        void*                        host_gfx_context = nullptr,
        Rv2HostStateCacheSyncFn      host_sync_fn     = nullptr) noexcept;

    // Fallback node indices collected during the most recent `submit_snapshot`
    [[nodiscard]] const std::vector<uint32_t>& last_fallback_nodes() const noexcept {
        return fallback_nodes_;
    }

    // Read-only GPU buffer/SRV accessors for `MTS_RV2_VERIFY` & unit test inspection
    [[nodiscard]] com::Rv2ID3D11Buffer* evaluated_instances_buffer() const noexcept {
        return eval_inst_buf_.get();
    }
    [[nodiscard]] com::Rv2ID3D11Buffer* compacted_instances_buffer() const noexcept {
        return compact_inst_buf_.get();
    }
    [[nodiscard]] com::Rv2ID3D11ShaderResourceView* compacted_instances_srv() const noexcept {
        return compact_inst_srv_.get();
    }
    [[nodiscard]] com::Rv2ID3D11Buffer* bucket_base_offsets_buffer() const noexcept {
        return base_offsets_buf_.get();
    }
    [[nodiscard]] com::Rv2ID3D11ShaderResourceView* bucket_base_offsets_srv() const noexcept {
        return base_offsets_srv_.get();
    }
    [[nodiscard]] com::Rv2ID3D11Buffer* bucket_visible_counts_buffer() const noexcept {
        return vis_counts_buf_.get();
    }
    [[nodiscard]] com::Rv2ID3D11Buffer* indirect_args_buffer() const noexcept {
        return indirect_args_buf_.get();
    }

private:
    struct OwnedBucketBinding {
        bool                                           bound         = false;
        com::Rv2ComPtr<com::Rv2ID3D11Buffer>             vb{};
        uint32_t                                       vb_stride     = sizeof(Rv2SceneVertex);
        uint32_t                                       vb_offset     = 0u;
        com::Rv2ComPtr<com::Rv2ID3D11Buffer>             ib{};
        uint32_t                                       ib_format     = com::d3d::kFmtR32Uint;
        uint32_t                                       ib_offset     = 0u;
        com::Rv2ComPtr<com::Rv2ID3D11VertexShader>       custom_vs{};
        com::Rv2ComPtr<com::Rv2ID3D11PixelShader>        custom_ps{};
        com::Rv2ComPtr<com::Rv2ID3D11InputLayout>        custom_layout{};
        com::Rv2ComPtr<com::Rv2ID3D11RasterizerState>    custom_rs{};
        com::Rv2ComPtr<com::Rv2ID3D11DepthStencilState>  custom_dss{};
        com::Rv2ComPtr<com::Rv2ID3D11BlendState>         custom_bs{};
        com::Rv2ComPtr<com::Rv2ID3D11Buffer>             custom_cb1{};
        com::Rv2ComPtr<com::Rv2ID3D11ShaderResourceView> ps_srvs_0_2[3]{};
        com::Rv2ComPtr<com::Rv2ID3D11ShaderResourceView> ps_srvs_10_11[2]{};
        com::Rv2ComPtr<com::Rv2ID3D11SamplerState>       ps_samplers_0_2[3]{};
        com::Rv2ComPtr<com::Rv2ID3D11SamplerState>       ps_samplers_10_11[2]{};
    };

    struct alignas(16) DispatchConstants {
        uint32_t num_tiles           = 0u;
        uint32_t attach_count        = 0u;
        uint32_t max_instances       = 0u;
        uint32_t explicit_bucket_cap = 0u;
        uint32_t total_hist_elems    = 0u;
        uint32_t reserved0           = 0u;
        uint32_t reserved1           = 0u;
        uint32_t reserved2           = 0u;
    };
    static_assert(sizeof(DispatchConstants) == 32);

    struct BucketOrderEntry {
        uint32_t sort_key  = 0u;
        uint32_t bucket_id = 0u;
    };

    [[nodiscard]] bool ensure_tile_hist_capacity(uint32_t required_elems) noexcept;
    [[nodiscard]] com::Rv2ID3D11Buffer* get_or_create_single_bucket_cb(uint32_t bucket_id) noexcept;
    void trip_fallback(Rv2FallbackReason reason) noexcept;
    [[nodiscard]] bool check_device_healthy() noexcept;

    com::Rv2ComPtr<com::Rv2ID3D11Device> device_{};
    Rv2Config                            cfg_{};
    Rv2FallbackLatch*                    latch_                = nullptr;
    Rv2HostStateCacheSyncFn              host_sync_fn_         = nullptr;
    bool                                 initialized_          = false;
    bool                                 supports_cb_offset_   = false;
    uint64_t                             active_scene_gen_     = 0u;
    uint64_t                             active_device_gen_    = 0u;
    bool                                 has_seen_snapshot_    = false;
    uint32_t                             tile_hist_capacity_   = 0u;
    uint32_t                             attach_count_         = 0u;
    bool                                 attach_dirty_         = false;
    Rv2SceneCumulativeStats              stats_{};

    // Precompiled SM5.0 Shaders & Built-in States
    com::Rv2ComPtr<com::Rv2ID3D11ComputeShader>     cs_clear_hist_{};
    com::Rv2ComPtr<com::Rv2ID3D11ComputeShader>     cs_pose_cull_{};
    com::Rv2ComPtr<com::Rv2ID3D11ComputeShader>     cs_bucket_scan_{};
    com::Rv2ComPtr<com::Rv2ID3D11ComputeShader>     cs_finalize_args_{};
    com::Rv2ComPtr<com::Rv2ID3D11ComputeShader>     cs_scatter_{};
    com::Rv2ComPtr<com::Rv2ID3D11VertexShader>      vs_instanced_{};
    com::Rv2ComPtr<com::Rv2ID3D11PixelShader>       ps_instanced_{};
    com::Rv2ComPtr<com::Rv2ID3D11InputLayout>       input_layout_{};
    com::Rv2ComPtr<com::Rv2ID3D11RasterizerState>   rs_cull_back_{};
    com::Rv2ComPtr<com::Rv2ID3D11RasterizerState>   rs_cull_none_{};
    com::Rv2ComPtr<com::Rv2ID3D11DepthStencilState> dss_opaque_{};
    com::Rv2ComPtr<com::Rv2ID3D11BlendState>        bs_opaque_{};

    // Dynamic CPU->GPU Upload Buffers
    com::Rv2ComPtr<com::Rv2ID3D11Buffer>             camera_cb_{};
    com::Rv2ComPtr<com::Rv2ID3D11Buffer>             dispatch_cb_{};
    com::Rv2ComPtr<com::Rv2ID3D11Buffer>             pose_input_buf_{};
    com::Rv2ComPtr<com::Rv2ID3D11ShaderResourceView> pose_input_srv_{};
    com::Rv2ComPtr<com::Rv2ID3D11Buffer>             buckets_buf_{};
    com::Rv2ComPtr<com::Rv2ID3D11ShaderResourceView> buckets_srv_{};
    com::Rv2ComPtr<com::Rv2ID3D11Buffer>             attach_buf_{};
    com::Rv2ComPtr<com::Rv2ID3D11ShaderResourceView> attach_srv_{};
    com::Rv2ComPtr<com::Rv2ID3D11Buffer>             dummy_attach_buf_{};
    com::Rv2ComPtr<com::Rv2ID3D11ShaderResourceView> dummy_attach_srv_{};

    // VRAM-Resident GPU Compute & Indirect Draw Buffers
    com::Rv2ComPtr<com::Rv2ID3D11Buffer>               tile_hist_buf_{};
    com::Rv2ComPtr<com::Rv2ID3D11ShaderResourceView>   tile_hist_srv_{};
    com::Rv2ComPtr<com::Rv2ID3D11UnorderedAccessView>  tile_hist_uav_{};

    com::Rv2ComPtr<com::Rv2ID3D11Buffer>               tile_offsets_buf_{};
    com::Rv2ComPtr<com::Rv2ID3D11ShaderResourceView>   tile_offsets_srv_{};
    com::Rv2ComPtr<com::Rv2ID3D11UnorderedAccessView>  tile_offsets_uav_{};

    com::Rv2ComPtr<com::Rv2ID3D11Buffer>               eval_inst_buf_{};
    com::Rv2ComPtr<com::Rv2ID3D11ShaderResourceView>   eval_inst_srv_{};
    com::Rv2ComPtr<com::Rv2ID3D11UnorderedAccessView>  eval_inst_uav_{};

    com::Rv2ComPtr<com::Rv2ID3D11Buffer>               node_vis_rank_buf_{};
    com::Rv2ComPtr<com::Rv2ID3D11ShaderResourceView>   node_vis_rank_srv_{};
    com::Rv2ComPtr<com::Rv2ID3D11UnorderedAccessView>  node_vis_rank_uav_{};

    com::Rv2ComPtr<com::Rv2ID3D11Buffer>               vis_counts_buf_{};
    com::Rv2ComPtr<com::Rv2ID3D11ShaderResourceView>   vis_counts_srv_{};
    com::Rv2ComPtr<com::Rv2ID3D11UnorderedAccessView>  vis_counts_uav_{};

    com::Rv2ComPtr<com::Rv2ID3D11Buffer>               base_offsets_buf_{};
    com::Rv2ComPtr<com::Rv2ID3D11ShaderResourceView>   base_offsets_srv_{};
    com::Rv2ComPtr<com::Rv2ID3D11UnorderedAccessView>  base_offsets_uav_{};

    com::Rv2ComPtr<com::Rv2ID3D11Buffer>               capacities_buf_{};
    com::Rv2ComPtr<com::Rv2ID3D11ShaderResourceView>   capacities_srv_{};
    com::Rv2ComPtr<com::Rv2ID3D11UnorderedAccessView>  capacities_uav_{};

    com::Rv2ComPtr<com::Rv2ID3D11Buffer>               compact_inst_buf_{};
    com::Rv2ComPtr<com::Rv2ID3D11ShaderResourceView>   compact_inst_srv_{};
    com::Rv2ComPtr<com::Rv2ID3D11UnorderedAccessView>  compact_inst_uav_{};

    com::Rv2ComPtr<com::Rv2ID3D11Buffer>               indirect_args_buf_{};
    com::Rv2ComPtr<com::Rv2ID3D11UnorderedAccessView>  indirect_args_uav_{};

    // Immutable 64 KiB (256 buckets * 256B) constant buffer chunks for D3D11.1 CB offsetting
    std::vector<com::Rv2ComPtr<com::Rv2ID3D11Buffer>>  bucket_id_cb_chunks_{};
    // Lazy fallback 16B immutable CBs for contexts without D3D11.1 ConstantBufferOffsetting
    std::vector<com::Rv2ComPtr<com::Rv2ID3D11Buffer>>  single_bucket_cbs_{};

    // Pre-reserved host staging & metadata tables (zero steady-state heap allocations)
    mutable SRWLOCK                                    binding_lock_     = SRWLOCK_INIT;
    std::atomic<uint64_t>                              binding_version_{1u};
    std::vector<OwnedBucketBinding>                    bucket_bindings_{};
    std::vector<Rv2Float4x4>                           cpu_attach_matrices_{};
    std::vector<Rv2GpuBucketDesc>                      dense_buckets_{};
    std::vector<uint8_t>                               bucket_present_{};
    std::vector<BucketOrderEntry>                      draw_order_{};
    std::vector<uint32_t>                              fallback_nodes_{};
};

} // namespace mts::rv2::gpu_scene
