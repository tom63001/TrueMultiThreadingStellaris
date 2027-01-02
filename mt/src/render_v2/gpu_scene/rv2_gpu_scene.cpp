// ============================================================================
// Render Pipeline V2 — Cross-Empire GPU Scene Renderer Implementation
// Path: mt/src/render_v2/gpu_scene/rv2_gpu_scene.cpp
//
// STRICT PE & HEADER HYGIENE:
//   - ZERO #include <d3d11*.h>, <dxgi*.h>, <d3dcompiler*.h>, <wrl*.h>.
//   - ZERO graphics library imports (pure COM vtable calls + embedded DXBC).
// ============================================================================

#include "render_v2/gpu_scene/rv2_gpu_scene.h"
#include "render_v2/gpu_scene/rv2_gpu_scene_shaders.h"

#include <algorithm>
#include <cstring>
#include <new>

namespace mts::rv2::gpu_scene {

namespace {

using PfnSetConstantBuffers1 = void (STDMETHODCALLTYPE*)(
    void*                       self,
    uint32_t                    start_slot,
    uint32_t                    num_buffers,
    com::Rv2ID3D11Buffer* const* pp_constant_buffers,
    const uint32_t*             p_first_constant,
    const uint32_t*             p_num_constants);

[[nodiscard]] constexpr bool is_device_lost_hresult(HRESULT hr) noexcept {
    return hr == com::d3d::kHrDeviceRemoved ||
           hr == com::d3d::kHrDeviceHung    ||
           hr == com::d3d::kHrDeviceReset;
}

[[nodiscard]] bool create_dynamic_cb(
    com::Rv2ID3D11Device*                dev,
    uint32_t                             byte_width,
    com::Rv2ComPtr<com::Rv2ID3D11Buffer>& out_buf) noexcept
{
    com::Rv2BufferDesc desc{};
    desc.ByteWidth      = (byte_width + 15u) & ~15u;
    desc.Usage          = com::d3d::kUsageDynamic;
    desc.BindFlags      = com::d3d::kBindConstantBuffer;
    desc.CPUAccessFlags = com::d3d::kCpuAccessWrite;
    return SUCCEEDED(dev->lpVtbl->CreateBuffer(dev, &desc, nullptr, out_buf.put()));
}

[[nodiscard]] bool create_default_structured_srv(
    com::Rv2ID3D11Device*                            dev,
    uint32_t                                         elem_count,
    uint32_t                                         elem_stride,
    com::Rv2ComPtr<com::Rv2ID3D11Buffer>&             out_buf,
    com::Rv2ComPtr<com::Rv2ID3D11ShaderResourceView>& out_srv) noexcept
{
    if (elem_count == 0u || elem_stride == 0u) return false;
    com::Rv2BufferDesc bdesc{};
    bdesc.ByteWidth           = elem_count * elem_stride;
    bdesc.Usage               = com::d3d::kUsageDefault;
    bdesc.BindFlags           = com::d3d::kBindShaderResource;
    bdesc.CPUAccessFlags      = 0u;
    bdesc.MiscFlags           = com::d3d::kMiscBufferStructured;
    bdesc.StructureByteStride = elem_stride;
    if (FAILED(dev->lpVtbl->CreateBuffer(dev, &bdesc, nullptr, out_buf.put()))) {
        return false;
    }

    com::Rv2SrvDesc sdesc{};
    sdesc.Format              = com::d3d::kFmtUnknown;
    sdesc.ViewDimension       = com::d3d::kSrvDimBuffer;
    sdesc.Buffer.FirstElement = 0u;
    sdesc.Buffer.NumElements  = elem_count;
    return SUCCEEDED(dev->lpVtbl->CreateShaderResourceView(
        dev, out_buf.get(), &sdesc, out_srv.put()));
}

inline void upload_subresource_range(
    com::Rv2ID3D11DeviceContext* ctx,
    com::Rv2ID3D11Buffer*        buf,
    const void*                  src,
    uint32_t                     byte_count) noexcept
{
    if (!ctx || !buf || !src || byte_count == 0u) return;
    com::Rv2Box box{};
    box.left   = 0u;
    box.top    = 0u;
    box.front  = 0u;
    box.right  = byte_count;
    box.bottom = 1u;
    box.back   = 1u;
    ctx->lpVtbl->UpdateSubresource(ctx, buf, 0u, &box, src, byte_count, 0u);
}

[[nodiscard]] bool create_gpu_structured_srv_uav(
    com::Rv2ID3D11Device*                             dev,
    uint32_t                                          elem_count,
    uint32_t                                          elem_stride,
    com::Rv2ComPtr<com::Rv2ID3D11Buffer>&              out_buf,
    com::Rv2ComPtr<com::Rv2ID3D11ShaderResourceView>&  out_srv,
    com::Rv2ComPtr<com::Rv2ID3D11UnorderedAccessView>& out_uav) noexcept
{
    if (elem_count == 0u || elem_stride == 0u) return false;
    com::Rv2BufferDesc bdesc{};
    bdesc.ByteWidth           = elem_count * elem_stride;
    bdesc.Usage               = com::d3d::kUsageDefault;
    bdesc.BindFlags           = com::d3d::kBindShaderResource | com::d3d::kBindUnorderedAccess;
    bdesc.MiscFlags           = com::d3d::kMiscBufferStructured;
    bdesc.StructureByteStride = elem_stride;
    if (FAILED(dev->lpVtbl->CreateBuffer(dev, &bdesc, nullptr, out_buf.put()))) {
        return false;
    }

    com::Rv2SrvDesc sdesc{};
    sdesc.Format              = com::d3d::kFmtUnknown;
    sdesc.ViewDimension       = com::d3d::kSrvDimBuffer;
    sdesc.Buffer.FirstElement = 0u;
    sdesc.Buffer.NumElements  = elem_count;
    if (FAILED(dev->lpVtbl->CreateShaderResourceView(
            dev, out_buf.get(), &sdesc, out_srv.put()))) {
        return false;
    }

    com::Rv2UavDesc udesc{};
    udesc.Format              = com::d3d::kFmtUnknown;
    udesc.ViewDimension       = com::d3d::kUavDimBuffer;
    udesc.Buffer.FirstElement = 0u;
    udesc.Buffer.NumElements  = elem_count;
    udesc.Buffer.Flags        = 0u;
    return SUCCEEDED(dev->lpVtbl->CreateUnorderedAccessView(
        dev, out_buf.get(), &udesc, out_uav.put()));
}

[[nodiscard]] bool create_indirect_args_uav(
    com::Rv2ID3D11Device*                             dev,
    uint32_t                                          max_buckets,
    com::Rv2ComPtr<com::Rv2ID3D11Buffer>&              out_buf,
    com::Rv2ComPtr<com::Rv2ID3D11UnorderedAccessView>& out_uav) noexcept
{
    if (max_buckets == 0u) return false;
    const uint32_t byte_width = max_buckets * static_cast<uint32_t>(sizeof(Rv2DrawIndexedInstancedArgs));
    com::Rv2BufferDesc bdesc{};
    bdesc.ByteWidth = byte_width;
    bdesc.Usage     = com::d3d::kUsageDefault;
    bdesc.BindFlags = com::d3d::kBindUnorderedAccess;
    bdesc.MiscFlags = com::d3d::kMiscDrawIndirectArgs | com::d3d::kMiscBufferAllowRawViews;
    if (FAILED(dev->lpVtbl->CreateBuffer(dev, &bdesc, nullptr, out_buf.put()))) {
        return false;
    }

    com::Rv2UavDesc udesc{};
    udesc.Format              = com::d3d::kFmtR32Typeless;
    udesc.ViewDimension       = com::d3d::kUavDimBuffer;
    udesc.Buffer.FirstElement = 0u;
    udesc.Buffer.NumElements  = byte_width / 4u;
    udesc.Buffer.Flags        = com::d3d::kBufferUavFlagRaw;
    return SUCCEEDED(dev->lpVtbl->CreateUnorderedAccessView(
        dev, out_buf.get(), &udesc, out_uav.put()));
}

[[nodiscard]] bool map_upload_discard(
    com::Rv2ID3D11DeviceContext* ctx,
    com::Rv2ID3D11Buffer*        buf,
    const void*                  src,
    size_t                       byte_count,
    HRESULT*                     out_hr = nullptr) noexcept
{
    com::Rv2MappedSubresource mapped{};
    const HRESULT hr = ctx->lpVtbl->Map(
        ctx, buf, 0u, com::d3d::kMapWriteDiscard, 0u, &mapped);
    if (out_hr) *out_hr = hr;
    if (FAILED(hr) || mapped.pData == nullptr) {
        return false;
    }
    if (src != nullptr && byte_count > 0u) {
        std::memcpy(mapped.pData, src, byte_count);
    }
    ctx->lpVtbl->Unmap(ctx, buf, 0u);
    return true;
}

} // namespace

// ============================================================================
// Extended D3D11 & Clausewitz `SGfxContext` State Save / Restore
// ============================================================================

void Rv2SceneExtendedContextGuard::capture(com::Rv2ID3D11DeviceContext* ctx) noexcept {
    if (!ctx) return;
    base.capture(ctx);
    const auto* vt = ctx->lpVtbl;

    com::Rv2ID3D11ShaderResourceView* raw_srvs[kHighSrvCount]{};
    vt->VSGetShaderResources(ctx, kHighSrvStart, kHighSrvCount, raw_srvs);
    for (uint32_t i = 0u; i < kHighSrvCount; ++i) {
        vs_high_srvs[i].reset(raw_srvs[i]);
        raw_srvs[i] = nullptr;
    }
    vt->PSGetShaderResources(ctx, kHighSrvStart, kHighSrvCount, raw_srvs);
    for (uint32_t i = 0u; i < kHighSrvCount; ++i) {
        ps_high_srvs[i].reset(raw_srvs[i]);
    }

    com::Rv2ID3D11SamplerState* raw_vs_smps[kSavedVsSamplers]{};
    vt->VSGetSamplers(ctx, 0u, kSavedVsSamplers, raw_vs_smps);
    for (uint32_t i = 0u; i < kSavedVsSamplers; ++i) {
        vs_samplers[i].reset(raw_vs_smps[i]);
    }

    com::Rv2ID3D11SamplerState* raw_smps[kSavedSamplers]{};
    vt->PSGetSamplers(ctx, 0u, kSavedSamplers, raw_smps);
    for (uint32_t i = 0u; i < kSavedSamplers; ++i) {
        ps_samplers[i].reset(raw_smps[i]);
    }
    ext_captured = true;
}

void Rv2SceneExtendedContextGuard::restore(
    com::Rv2ID3D11DeviceContext* ctx,
    void*                        host_gfx_context,
    Rv2HostStateCacheSyncFn      host_sync_fn) noexcept
{
    if (!ctx || !ext_captured) return;
    const auto* vt = ctx->lpVtbl;

    // Unbind extended CS SRVs (slots 8..9) and CS CBs (slots 0..1) before base.restore()
    com::Rv2ID3D11ShaderResourceView* null_cs_srvs[10]{};
    com::Rv2ID3D11Buffer*             null_cs_cbs[2]{};
    vt->CSSetShaderResources(ctx, 0u, 10u, null_cs_srvs);
    vt->CSSetConstantBuffers(ctx, 0u, 2u, null_cs_cbs);

    base.restore(ctx);

    com::Rv2ID3D11ShaderResourceView* raw_srvs[kHighSrvCount]{};
    for (uint32_t i = 0u; i < kHighSrvCount; ++i) raw_srvs[i] = vs_high_srvs[i].get();
    vt->VSSetShaderResources(ctx, kHighSrvStart, kHighSrvCount, raw_srvs);
    for (uint32_t i = 0u; i < kHighSrvCount; ++i) raw_srvs[i] = ps_high_srvs[i].get();
    vt->PSSetShaderResources(ctx, kHighSrvStart, kHighSrvCount, raw_srvs);

    com::Rv2ID3D11SamplerState* raw_vs_smps[kSavedVsSamplers]{};
    for (uint32_t i = 0u; i < kSavedVsSamplers; ++i) raw_vs_smps[i] = vs_samplers[i].get();
    vt->VSSetSamplers(ctx, 0u, kSavedVsSamplers, raw_vs_smps);

    com::Rv2ID3D11SamplerState* raw_smps[kSavedSamplers]{};
    for (uint32_t i = 0u; i < kSavedSamplers; ++i) raw_smps[i] = ps_samplers[i].get();
    vt->PSSetSamplers(ctx, 0u, kSavedSamplers, raw_smps);

    if (host_gfx_context && host_sync_fn) {
        const uint32_t restored_topo = base.captured ? base.ia_topo : 0xFFFFFFFFu;
        host_sync_fn(host_gfx_context, restored_topo);
    }
}

// ============================================================================
// Rv2GpuSceneRenderer Lifecycle & Resource Management
// ============================================================================

void Rv2GpuSceneRenderer::trip_fallback(Rv2FallbackReason reason) noexcept {
    if (latch_ && reason != Rv2FallbackReason::None) {
        latch_->trip(reason);
    }
}

bool Rv2GpuSceneRenderer::check_device_healthy() noexcept {
    if (!device_) return false;
    const HRESULT reason = device_->lpVtbl->GetDeviceRemovedReason(device_.get());
    if (FAILED(reason)) {
        ++stats_.device_resets;
        trip_fallback(Rv2FallbackReason::DeviceLostOrReset);
        shutdown();
        return false;
    }
    return true;
}

void Rv2GpuSceneRenderer::shutdown() noexcept {
    AcquireSRWLockExclusive(&binding_lock_);
    binding_version_.fetch_add(1u, std::memory_order_acq_rel);
    initialized_ = false;
    bucket_bindings_.clear();
    single_bucket_cbs_.clear();
    bucket_id_cb_chunks_.clear();

    indirect_args_uav_.reset();
    indirect_args_buf_.reset();

    compact_inst_uav_.reset();
    compact_inst_srv_.reset();
    compact_inst_buf_.reset();

    capacities_uav_.reset();
    capacities_srv_.reset();
    capacities_buf_.reset();

    base_offsets_uav_.reset();
    base_offsets_srv_.reset();
    base_offsets_buf_.reset();

    vis_counts_uav_.reset();
    vis_counts_srv_.reset();
    vis_counts_buf_.reset();

    node_vis_rank_uav_.reset();
    node_vis_rank_srv_.reset();
    node_vis_rank_buf_.reset();

    eval_inst_uav_.reset();
    eval_inst_srv_.reset();
    eval_inst_buf_.reset();

    tile_offsets_uav_.reset();
    tile_offsets_srv_.reset();
    tile_offsets_buf_.reset();

    tile_hist_uav_.reset();
    tile_hist_srv_.reset();
    tile_hist_buf_.reset();

    dummy_attach_srv_.reset();
    dummy_attach_buf_.reset();
    attach_srv_.reset();
    attach_buf_.reset();

    buckets_srv_.reset();
    buckets_buf_.reset();
    pose_input_srv_.reset();
    pose_input_buf_.reset();
    dispatch_cb_.reset();
    camera_cb_.reset();

    bs_opaque_.reset();
    dss_opaque_.reset();
    rs_cull_none_.reset();
    rs_cull_back_.reset();
    input_layout_.reset();
    ps_instanced_.reset();
    vs_instanced_.reset();
    cs_scatter_.reset();
    cs_finalize_args_.reset();
    cs_bucket_scan_.reset();
    cs_pose_cull_.reset();
    cs_clear_hist_.reset();

    device_.reset();

    cpu_attach_matrices_.clear();
    dense_buckets_.clear();
    bucket_present_.clear();
    draw_order_.clear();
    fallback_nodes_.clear();

    initialized_        = false;
    supports_cb_offset_ = false;
    has_seen_snapshot_  = false;
    tile_hist_capacity_ = 0u;
    attach_count_       = 0u;
    attach_dirty_       = false;
    ReleaseSRWLockExclusive(&binding_lock_);
}

bool Rv2GpuSceneRenderer::ensure_tile_hist_capacity(uint32_t required_elems) noexcept {
    if (required_elems == 0u) required_elems = 1u;
    if (required_elems <= tile_hist_capacity_ && tile_hist_buf_ && tile_offsets_buf_) {
        return true;
    }
    if (!device_) return false;

    uint32_t new_cap = (tile_hist_capacity_ > 0u) ? tile_hist_capacity_ : 65536u;
    while (new_cap < required_elems) {
        if (new_cap > 0x3FFFFFFFu) {
            new_cap = required_elems;
            break;
        }
        new_cap *= 2u;
    }

    com::Rv2ComPtr<com::Rv2ID3D11Buffer>              h_buf, o_buf;
    com::Rv2ComPtr<com::Rv2ID3D11ShaderResourceView>  h_srv, o_srv;
    com::Rv2ComPtr<com::Rv2ID3D11UnorderedAccessView> h_uav, o_uav;

    if (!create_gpu_structured_srv_uav(device_.get(), new_cap, sizeof(uint32_t), h_buf, h_srv, h_uav) ||
        !create_gpu_structured_srv_uav(device_.get(), new_cap, sizeof(uint32_t), o_buf, o_srv, o_uav)) {
        trip_fallback(Rv2FallbackReason::ResourceAllocFailed);
        return false;
    }

    tile_hist_buf_      = static_cast<com::Rv2ComPtr<com::Rv2ID3D11Buffer>&&>(h_buf);
    tile_hist_srv_      = static_cast<com::Rv2ComPtr<com::Rv2ID3D11ShaderResourceView>&&>(h_srv);
    tile_hist_uav_      = static_cast<com::Rv2ComPtr<com::Rv2ID3D11UnorderedAccessView>&&>(h_uav);
    tile_offsets_buf_   = static_cast<com::Rv2ComPtr<com::Rv2ID3D11Buffer>&&>(o_buf);
    tile_offsets_srv_   = static_cast<com::Rv2ComPtr<com::Rv2ID3D11ShaderResourceView>&&>(o_srv);
    tile_offsets_uav_   = static_cast<com::Rv2ComPtr<com::Rv2ID3D11UnorderedAccessView>&&>(o_uav);
    tile_hist_capacity_ = new_cap;
    return true;
}

com::Rv2ID3D11Buffer* Rv2GpuSceneRenderer::get_or_create_single_bucket_cb(
    uint32_t bucket_id) noexcept
{
    if (!device_ || bucket_id >= single_bucket_cbs_.size()) return nullptr;
    if (single_bucket_cbs_[bucket_id]) {
        return single_bucket_cbs_[bucket_id].get();
    }
    const uint32_t data[4]{bucket_id, 0u, 0u, 0u};
    com::Rv2BufferDesc desc{};
    desc.ByteWidth = 16u;
    desc.Usage     = com::d3d::kUsageImmutable;
    desc.BindFlags = com::d3d::kBindConstantBuffer;
    com::Rv2SubresourceData init{data, 0u, 0u};
    if (FAILED(device_->lpVtbl->CreateBuffer(
            device_.get(), &desc, &init, single_bucket_cbs_[bucket_id].put()))) {
        return nullptr;
    }
    return single_bucket_cbs_[bucket_id].get();
}

bool Rv2GpuSceneRenderer::initialize(
    com::Rv2ID3D11Device* device,
    const Rv2Config&      cfg,
    Rv2FallbackLatch*     latch) noexcept
{
    shutdown();
    latch_ = latch;

    if (!device || cfg.max_scene_nodes == 0u || cfg.max_scene_buckets == 0u) {
        trip_fallback(Rv2FallbackReason::ResourceAllocFailed);
        return false;
    }
    if (device->lpVtbl->GetFeatureLevel(device) < com::d3d::kFeatureLevel11_0) {
        trip_fallback(Rv2FallbackReason::UnsupportedShader);
        return false;
    }
    if (FAILED(device->lpVtbl->GetDeviceRemovedReason(device))) {
        ++stats_.device_resets;
        trip_fallback(Rv2FallbackReason::DeviceLostOrReset);
        return false;
    }

    device_.add_ref_from(device);
    cfg_ = cfg;

    com::Rv2FeatureDataD3d11Options opts{};
    if (SUCCEEDED(device->lpVtbl->CheckFeatureSupport(
            device, com::d3d::kFeatureD3d11Options, &opts, static_cast<uint32_t>(sizeof(opts))))) {
        supports_cb_offset_ = (opts.ConstantBufferOffsetting != 0);
    }

    // 1. Create precompiled SM5.0 Compute, Vertex, and Pixel shaders from embedded DXBC
    if (FAILED(com::create_compute_shader(device, shaders::cs_clear_tile_hist_blob(), cs_clear_hist_)) ||
        FAILED(com::create_compute_shader(device, shaders::cs_pose_hierarchy_cull_blob(), cs_pose_cull_)) ||
        FAILED(com::create_compute_shader(device, shaders::cs_bucket_scan_blob(), cs_bucket_scan_)) ||
        FAILED(com::create_compute_shader(device, shaders::cs_finalize_indirect_args_blob(), cs_finalize_args_)) ||
        FAILED(com::create_compute_shader(device, shaders::cs_scatter_instances_blob(), cs_scatter_)) ||
        FAILED(com::create_vertex_shader(device, shaders::vs_scene_instanced_blob(), vs_instanced_)) ||
        FAILED(com::create_pixel_shader(device, shaders::ps_scene_instanced_blob(), ps_instanced_))) {
        trip_fallback(Rv2FallbackReason::UnsupportedShader);
        shutdown();
        return false;
    }

    // 2. Create standard 32B Rv2SceneVertex InputLayout + default RS / DSS / BS states
    const com::Rv2InputElementDesc elems[3]{
        {"POSITION", 0u, com::d3d::kFmtR32G32B32Float, 0u, 0u,  com::d3d::kInputPerVertexData, 0u},
        {"NORMAL",   0u, com::d3d::kFmtR32G32B32Float, 0u, 12u, com::d3d::kInputPerVertexData, 0u},
        {"TEXCOORD", 0u, com::d3d::kFmtR32G32Float,    0u, 24u, com::d3d::kInputPerVertexData, 0u}
    };
    const auto vs_blob = shaders::vs_scene_instanced_blob();
    if (FAILED(device->lpVtbl->CreateInputLayout(
            device, elems, 3u, vs_blob.bytes, vs_blob.size, input_layout_.put()))) {
        trip_fallback(Rv2FallbackReason::ResourceAllocFailed);
        shutdown();
        return false;
    }

    com::Rv2RasterizerDesc rs_desc{};
    rs_desc.FillMode          = 3u; // SOLID
    rs_desc.CullMode          = 3u; // BACK
    rs_desc.DepthClipEnable   = 1;
    rs_desc.MultisampleEnable = 1;
    if (FAILED(device->lpVtbl->CreateRasterizerState(device, &rs_desc, rs_cull_back_.put()))) {
        trip_fallback(Rv2FallbackReason::ResourceAllocFailed);
        shutdown();
        return false;
    }
    rs_desc.CullMode = 1u; // NONE (double-sided material flag)
    if (FAILED(device->lpVtbl->CreateRasterizerState(device, &rs_desc, rs_cull_none_.put()))) {
        trip_fallback(Rv2FallbackReason::ResourceAllocFailed);
        shutdown();
        return false;
    }

    com::Rv2DepthStencilDesc ds_desc{};
    ds_desc.DepthEnable    = 1;
    ds_desc.DepthWriteMask = com::d3d::kDepthWriteAll;
    ds_desc.DepthFunc      = com::d3d::kCompLess;
    if (FAILED(device->lpVtbl->CreateDepthStencilState(device, &ds_desc, dss_opaque_.put()))) {
        trip_fallback(Rv2FallbackReason::ResourceAllocFailed);
        shutdown();
        return false;
    }

    com::Rv2BlendDesc bs_desc{};
    bs_desc.RenderTarget[0].BlendEnable           = 0;
    bs_desc.RenderTarget[0].RenderTargetWriteMask = static_cast<uint8_t>(com::d3d::kColorWriteAll);
    if (FAILED(device->lpVtbl->CreateBlendState(device, &bs_desc, bs_opaque_.put()))) {
        trip_fallback(Rv2FallbackReason::ResourceAllocFailed);
        shutdown();
        return false;
    }

    // 3. Allocate persistent upload & compute buffers
    const uint32_t max_nodes   = cfg_.max_scene_nodes;
    const uint32_t max_buckets = cfg_.max_scene_buckets;

    if (!create_dynamic_cb(device, sizeof(Rv2GpuCameraCB), camera_cb_) ||
        !create_dynamic_cb(device, sizeof(DispatchConstants), dispatch_cb_) ||
        !create_default_structured_srv(device, max_nodes, sizeof(Rv2GpuPoseInput), pose_input_buf_, pose_input_srv_) ||
        !create_default_structured_srv(device, max_buckets, sizeof(Rv2GpuBucketDesc), buckets_buf_, buckets_srv_) ||
        !create_default_structured_srv(device, max_nodes, sizeof(Rv2Float4x4), attach_buf_, attach_srv_)) {
        trip_fallback(Rv2FallbackReason::ResourceAllocFailed);
        shutdown();
        return false;
    }

    // 1-element identity attachment buffer bound when attach_count == 0
    {
        const Rv2Float4x4 ident{
            {{1.0f, 0.0f, 0.0f, 0.0f},
             {0.0f, 1.0f, 0.0f, 0.0f},
             {0.0f, 0.0f, 1.0f, 0.0f},
             {0.0f, 0.0f, 0.0f, 1.0f}}
        };
        com::Rv2BufferDesc ddesc{};
        ddesc.ByteWidth           = sizeof(Rv2Float4x4);
        ddesc.Usage               = com::d3d::kUsageImmutable;
        ddesc.BindFlags           = com::d3d::kBindShaderResource;
        ddesc.MiscFlags           = com::d3d::kMiscBufferStructured;
        ddesc.StructureByteStride = sizeof(Rv2Float4x4);
        com::Rv2SubresourceData dinit{&ident, 0u, 0u};
        if (FAILED(device->lpVtbl->CreateBuffer(device, &ddesc, &dinit, dummy_attach_buf_.put()))) {
            trip_fallback(Rv2FallbackReason::ResourceAllocFailed);
            shutdown();
            return false;
        }
        com::Rv2SrvDesc sdesc{};
        sdesc.Format              = com::d3d::kFmtUnknown;
        sdesc.ViewDimension       = com::d3d::kSrvDimBuffer;
        sdesc.Buffer.FirstElement = 0u;
        sdesc.Buffer.NumElements  = 1u;
        if (FAILED(device->lpVtbl->CreateShaderResourceView(
                device, dummy_attach_buf_.get(), &sdesc, dummy_attach_srv_.put()))) {
            trip_fallback(Rv2FallbackReason::ResourceAllocFailed);
            shutdown();
            return false;
        }
    }

    if (!create_gpu_structured_srv_uav(device, max_nodes, sizeof(Rv2GpuSceneInstance), eval_inst_buf_, eval_inst_srv_, eval_inst_uav_) ||
        !create_gpu_structured_srv_uav(device, max_nodes, sizeof(uint32_t), node_vis_rank_buf_, node_vis_rank_srv_, node_vis_rank_uav_) ||
        !create_gpu_structured_srv_uav(device, max_buckets, sizeof(uint32_t), vis_counts_buf_, vis_counts_srv_, vis_counts_uav_) ||
        !create_gpu_structured_srv_uav(device, max_buckets, sizeof(uint32_t), base_offsets_buf_, base_offsets_srv_, base_offsets_uav_) ||
        !create_gpu_structured_srv_uav(device, max_buckets, sizeof(uint32_t), capacities_buf_, capacities_srv_, capacities_uav_) ||
        !create_gpu_structured_srv_uav(device, max_nodes, sizeof(Rv2GpuSceneInstance), compact_inst_buf_, compact_inst_srv_, compact_inst_uav_) ||
        !create_indirect_args_uav(device, max_buckets, indirect_args_buf_, indirect_args_uav_)) {
        trip_fallback(Rv2FallbackReason::ResourceAllocFailed);
        shutdown();
        return false;
    }

    // Initial tile-histogram buffer sized for up to 512 active buckets across max_tiles (grows on demand if more)
    const uint32_t max_tiles = (max_nodes + kTileSize - 1u) / kTileSize;
    const uint32_t init_buckets = (max_buckets < 512u) ? max_buckets : 512u;
    if (!ensure_tile_hist_capacity(max_tiles * init_buckets)) {
        shutdown();
        return false;
    }

    // 4. Pre-build immutable 64 KiB (256 buckets * 256B) constant buffer chunks for zero-Map bucket ID selection
    try {
        const uint32_t num_chunks = (max_buckets + kBucketIdChunkSize - 1u) / kBucketIdChunkSize;
        bucket_id_cb_chunks_.resize(num_chunks);
        single_bucket_cbs_.resize(max_buckets);
        bucket_bindings_.resize(max_buckets);
        dense_buckets_.reserve(max_buckets);
        bucket_present_.reserve(max_buckets);
        draw_order_.reserve(max_buckets);
        fallback_nodes_.reserve(256u);

        alignas(16) uint32_t chunk_words[kBucketIdChunkSize * 64u]{}; // 256 * 256B = 65,536 B
        for (uint32_t c = 0u; c < num_chunks; ++c) {
            std::memset(chunk_words, 0, sizeof(chunk_words));
            for (uint32_t s = 0u; s < kBucketIdChunkSize; ++s) {
                chunk_words[s * 64u] = c * kBucketIdChunkSize + s;
            }
            com::Rv2BufferDesc cdesc{};
            cdesc.ByteWidth = sizeof(chunk_words);
            cdesc.Usage     = com::d3d::kUsageImmutable;
            cdesc.BindFlags = com::d3d::kBindConstantBuffer;
            com::Rv2SubresourceData cinit{chunk_words, 0u, 0u};
            if (FAILED(device->lpVtbl->CreateBuffer(
                    device, &cdesc, &cinit, bucket_id_cb_chunks_[c].put()))) {
                trip_fallback(Rv2FallbackReason::ResourceAllocFailed);
                shutdown();
                return false;
            }
        }
    } catch (...) {
        trip_fallback(Rv2FallbackReason::ResourceAllocFailed);
        shutdown();
        return false;
    }

    initialized_ = true;
    return true;
}

bool Rv2GpuSceneRenderer::set_bucket_binding(
    uint32_t bucket_id, const Rv2SceneBucketBinding& binding) noexcept
{
    if (!initialized_ || bucket_id >= bucket_bindings_.size()) {
        return false;
    }
    if (!binding.vertex_buffer || !binding.index_buffer || binding.vertex_stride == 0u) {
        return false;
    }
    AcquireSRWLockExclusive(&binding_lock_);
    auto& dst = bucket_bindings_[bucket_id];
    dst.bound     = true;
    dst.vb.add_ref_from(binding.vertex_buffer);
    dst.vb_stride = binding.vertex_stride;
    dst.vb_offset = binding.vertex_offset;
    dst.ib.add_ref_from(binding.index_buffer);
    dst.ib_format = binding.index_format;
    dst.ib_offset = binding.index_offset;

    dst.custom_vs.add_ref_from(binding.custom_vs);
    dst.custom_ps.add_ref_from(binding.custom_ps);
    dst.custom_layout.add_ref_from(binding.custom_layout);
    dst.custom_rs.add_ref_from(binding.custom_rs);
    dst.custom_dss.add_ref_from(binding.custom_dss);
    dst.custom_bs.add_ref_from(binding.custom_bs);
    dst.custom_cb1.add_ref_from(binding.custom_cb1);

    for (uint32_t i = 0u; i < 3u; ++i) {
        dst.ps_srvs_0_2[i].add_ref_from(binding.ps_srvs_0_2[i]);
        dst.ps_samplers_0_2[i].add_ref_from(binding.ps_samplers_0_2[i]);
    }
    for (uint32_t i = 0u; i < 2u; ++i) {
        dst.ps_srvs_10_11[i].add_ref_from(binding.ps_srvs_10_11[i]);
        dst.ps_samplers_10_11[i].add_ref_from(binding.ps_samplers_10_11[i]);
    }
    binding_version_.fetch_add(1u, std::memory_order_acq_rel);
    ReleaseSRWLockExclusive(&binding_lock_);
    return true;
}

void Rv2GpuSceneRenderer::clear_bucket_bindings() noexcept {
    AcquireSRWLockExclusive(&binding_lock_);
    for (auto& b : bucket_bindings_) {
        b = OwnedBucketBinding{};
    }
    binding_version_.fetch_add(1u, std::memory_order_acq_rel);
    ReleaseSRWLockExclusive(&binding_lock_);
}

bool Rv2GpuSceneRenderer::set_attachment_matrices(
    const Rv2Float4x4* matrices, uint32_t count) noexcept
{
    if (!initialized_) return false;
    if (count == 0u || matrices == nullptr) {
        clear_attachment_matrices();
        return true;
    }
    if (count > cfg_.max_scene_nodes) {
        ++stats_.capacity_overflows;
        trip_fallback(Rv2FallbackReason::CapacityExceeded);
        return false;
    }
    try {
        cpu_attach_matrices_.assign(matrices, matrices + count);
    } catch (...) {
        trip_fallback(Rv2FallbackReason::ResourceAllocFailed);
        return false;
    }
    attach_count_ = count;
    attach_dirty_ = true;
    return true;
}

void Rv2GpuSceneRenderer::clear_attachment_matrices() noexcept {
    cpu_attach_matrices_.clear();
    attach_count_ = 0u;
    attach_dirty_ = false;
}

void Rv2GpuSceneRenderer::on_scene_switch(
    uint64_t new_scene_gen, bool clear_bindings) noexcept
{
    active_scene_gen_ = new_scene_gen;
    ++stats_.scene_gen_switches;
    fallback_nodes_.clear();
    if (clear_bindings) {
        clear_bucket_bindings();
        clear_attachment_matrices();
    }
}

void Rv2GpuSceneRenderer::on_device_lost_or_reset() noexcept {
    ++stats_.device_resets;
    trip_fallback(Rv2FallbackReason::DeviceLostOrReset);
    shutdown();
}

void Rv2GpuSceneRenderer::execute_command_list_with_restore(
    com::Rv2ID3D11DeviceContext* imm_ctx,
    com::Rv2ID3D11CommandList*   cmd_list,
    void*                        host_gfx_context,
    Rv2HostStateCacheSyncFn      host_sync_fn) noexcept
{
    if (!imm_ctx || !cmd_list) return;
    Rv2SceneExtendedContextGuard guard{};
    guard.capture(imm_ctx);
    imm_ctx->lpVtbl->ExecuteCommandList(imm_ctx, cmd_list, 0);
    guard.restore(imm_ctx, host_gfx_context, host_sync_fn);
}

HRESULT Rv2GpuSceneRenderer::record_bucket_draws_to_deferred_ctx(
    com::Rv2ID3D11DeviceContext* dctx,
    const PassTarget&            target,
    const Rv2GpuBucketDesc*      buckets,
    size_t                       bucket_count,
    uint32_t*                    out_draws) const noexcept
{
    if (out_draws) *out_draws = 0u;
    if (!dctx || !buckets || bucket_count == 0u) return E_INVALIDARG;

    AcquireSRWLockShared(&binding_lock_);
    if (!initialized_ || !device_ || !supports_cb_offset_ || bucket_id_cb_chunks_.empty()) {
        ReleaseSRWLockShared(&binding_lock_);
        return E_NOTIMPL;
    }

    const auto* vt = dctx->lpVtbl;
    com::Rv2ComPtr<com::Rv2IUnknown> ctx1{};
    PfnSetConstantBuffers1 fn_vs_set_cb1 = nullptr;
    PfnSetConstantBuffers1 fn_ps_set_cb1 = nullptr;
    {
        void* raw_ctx1 = nullptr;
        if (SUCCEEDED(vt->QueryInterface(dctx, &com::kIID_ID3D11DeviceContext1, &raw_ctx1)) &&
            raw_ctx1 != nullptr) {
            ctx1.reset(static_cast<com::Rv2IUnknown*>(raw_ctx1));
            void* const* vtbl1 = *reinterpret_cast<void* const* const*>(raw_ctx1);
            fn_vs_set_cb1 = reinterpret_cast<PfnSetConstantBuffers1>(
                vtbl1[com::d3d::kVtCtx1VSSetConstantBuffers1]);
            fn_ps_set_cb1 = reinterpret_cast<PfnSetConstantBuffers1>(
                vtbl1[com::d3d::kVtCtx1PSSetConstantBuffers1]);
        }
    }
    if (!fn_vs_set_cb1 || !fn_ps_set_cb1) {
        ReleaseSRWLockShared(&binding_lock_);
        return E_NOTIMPL;
    }

    if (target.bind_targets) {
        com::Rv2ID3D11RenderTargetView* rtv = target.rtv;
        vt->OMSetRenderTargets(dctx, rtv ? 1u : 0u, rtv ? &rtv : nullptr, target.dsv);
    }
    if (target.bind_vp) {
        vt->RSSetViewports(dctx, 1u, &target.viewport);
    }

    // Bind inherited engine state (b0 Common, b2..b4, PS SRV t3..t9, PS Samplers s3..s9)
    // because ID3D11DeferredContext begins completely cleared and does not inherit ImmediateContext.
    com::Rv2ID3D11Buffer* raw_vs_cb0 = target.vs_cb0;
    com::Rv2ID3D11Buffer* raw_ps_cb0 = target.ps_cb0;
    vt->VSSetConstantBuffers(dctx, 0u, 1u, &raw_vs_cb0);
    vt->VSSetConstantBuffers(dctx, 2u, 3u, target.vs_cbs_2_4);
    vt->PSSetConstantBuffers(dctx, 0u, 1u, &raw_ps_cb0);
    vt->PSSetConstantBuffers(dctx, 2u, 3u, target.ps_cbs_2_4);
    vt->PSSetShaderResources(dctx, 3u, 7u, target.ps_srvs_3_9);
    vt->PSSetSamplers(dctx, 3u, 7u, target.ps_smps_3_9);

    // Bind shared frame SRVs (t13..t15) & Camera CB (b6)
    com::Rv2ID3D11ShaderResourceView* draw_srvs[3]{
        base_offsets_srv_.get(),
        buckets_srv_.get(),
        compact_inst_srv_.get()
    };
    vt->VSSetShaderResources(dctx, kSrvSlotBucketBase, 3u, draw_srvs);
    vt->PSSetShaderResources(dctx, kSrvSlotBucketBase, 3u, draw_srvs);

    com::Rv2ID3D11Buffer* cam_cb_ptr = camera_cb_.get();
    vt->VSSetConstantBuffers(dctx, kDrawCameraCbSlot, 1u, &cam_cb_ptr);
    vt->PSSetConstantBuffers(dctx, kDrawCameraCbSlot, 1u, &cam_cb_ptr);
    vt->IASetPrimitiveTopology(dctx, com::d3d::kTopoTriangleList);

    com::Rv2ID3D11VertexShader*      cur_vs     = nullptr;
    com::Rv2ID3D11PixelShader*       cur_ps     = nullptr;
    com::Rv2ID3D11InputLayout*       cur_il     = nullptr;
    com::Rv2ID3D11RasterizerState*   cur_rs     = nullptr;
    com::Rv2ID3D11DepthStencilState* cur_dss    = nullptr;
    com::Rv2ID3D11BlendState*        cur_bs     = nullptr;
    com::Rv2ID3D11Buffer*            cur_vb     = nullptr;
    uint32_t                         cur_stride = 0u;
    uint32_t                         cur_vboff  = 0u;
    com::Rv2ID3D11Buffer*            cur_ib     = nullptr;
    uint32_t                         cur_ibfmt  = 0u;
    uint32_t                         cur_iboff  = 0u;
    com::Rv2ID3D11Buffer*            cur_cb1    = nullptr;
    bool                             had_srvs02   = false;
    bool                             had_srvs1011 = false;
    bool                             had_smps02   = false;
    bool                             had_smps1011 = false;
    bool                             first_draw   = true;
    uint32_t                         draws        = 0u;
    const float                      blend_factor[4]{1.0f, 1.0f, 1.0f, 1.0f};

    for (size_t k = 0u; k < bucket_count; ++k) {
        const auto& desc = buckets[k];
        const uint32_t bid = desc.bucket_id;
        if (desc.index_count == 0u || bid >= bucket_bindings_.size() || !bucket_bindings_[bid].bound) {
            continue;
        }
        const uint32_t chunk_idx = bid / kBucketIdChunkSize;
        if (chunk_idx >= bucket_id_cb_chunks_.size() || !bucket_id_cb_chunks_[chunk_idx]) {
            continue;
        }
        const auto& bind = bucket_bindings_[bid];

        com::Rv2ID3D11VertexShader* want_vs =
            bind.custom_vs ? bind.custom_vs.get() : vs_instanced_.get();
        com::Rv2ID3D11PixelShader* want_ps =
            bind.custom_ps ? bind.custom_ps.get() : ps_instanced_.get();
        com::Rv2ID3D11InputLayout* want_il =
            bind.custom_layout ? bind.custom_layout.get() : input_layout_.get();
        com::Rv2ID3D11RasterizerState* want_rs = bind.custom_rs
            ? bind.custom_rs.get()
            : (((desc.material_flags & kRv2MatFlagDoubleSided) != 0u)
                   ? rs_cull_none_.get()
                   : rs_cull_back_.get());
        com::Rv2ID3D11DepthStencilState* want_dss =
            bind.custom_dss ? bind.custom_dss.get() : dss_opaque_.get();
        com::Rv2ID3D11BlendState* want_bs =
            bind.custom_bs ? bind.custom_bs.get() : bs_opaque_.get();

        if (first_draw || want_vs != cur_vs) {
            vt->VSSetShader(dctx, want_vs, nullptr, 0u);
            cur_vs = want_vs;
        }
        if (first_draw || want_ps != cur_ps) {
            vt->PSSetShader(dctx, want_ps, nullptr, 0u);
            cur_ps = want_ps;
        }
        if (first_draw || want_il != cur_il) {
            vt->IASetInputLayout(dctx, want_il);
            cur_il = want_il;
        }
        if (first_draw || want_rs != cur_rs) {
            vt->RSSetState(dctx, want_rs);
            cur_rs = want_rs;
        }
        if (first_draw || want_dss != cur_dss) {
            vt->OMSetDepthStencilState(dctx, want_dss, 0u);
            cur_dss = want_dss;
        }
        if (first_draw || want_bs != cur_bs) {
            vt->OMSetBlendState(dctx, want_bs, blend_factor, 0xFFFFFFFFu);
            cur_bs = want_bs;
        }

        if (first_draw ||
            bind.vb.get() != cur_vb ||
            bind.vb_stride != cur_stride ||
            bind.vb_offset != cur_vboff) {
            com::Rv2ID3D11Buffer* vb_raw = bind.vb.get();
            vt->IASetVertexBuffers(dctx, 0u, 1u, &vb_raw, &bind.vb_stride, &bind.vb_offset);
            cur_vb     = vb_raw;
            cur_stride = bind.vb_stride;
            cur_vboff  = bind.vb_offset;
        }
        if (first_draw ||
            bind.ib.get() != cur_ib ||
            bind.ib_format != cur_ibfmt ||
            bind.ib_offset != cur_iboff) {
            vt->IASetIndexBuffer(dctx, bind.ib.get(), bind.ib_format, bind.ib_offset);
            cur_ib    = bind.ib.get();
            cur_ibfmt = bind.ib_format;
            cur_iboff = bind.ib_offset;
        }

        if (bind.custom_cb1.get() != nullptr && bind.custom_cb1.get() != cur_cb1) {
            com::Rv2ID3D11Buffer* cb1_raw = bind.custom_cb1.get();
            vt->VSSetConstantBuffers(dctx, 1u, 1u, &cb1_raw);
            vt->PSSetConstantBuffers(dctx, 1u, 1u, &cb1_raw);
            cur_cb1 = cb1_raw;
        }

        const bool has_srvs02 =
            (bind.ps_srvs_0_2[0] || bind.ps_srvs_0_2[1] || bind.ps_srvs_0_2[2]);
        if (has_srvs02 || had_srvs02) {
            com::Rv2ID3D11ShaderResourceView* srvs02[3]{
                bind.ps_srvs_0_2[0].get(),
                bind.ps_srvs_0_2[1].get(),
                bind.ps_srvs_0_2[2].get()
            };
            vt->PSSetShaderResources(dctx, 0u, 3u, srvs02);
            had_srvs02 = has_srvs02;
        }
        const bool has_srvs1011 =
            (bind.ps_srvs_10_11[0] || bind.ps_srvs_10_11[1]);
        if (has_srvs1011 || had_srvs1011) {
            com::Rv2ID3D11ShaderResourceView* srvs1011[2]{
                bind.ps_srvs_10_11[0].get(),
                bind.ps_srvs_10_11[1].get()
            };
            vt->PSSetShaderResources(dctx, 10u, 2u, srvs1011);
            had_srvs1011 = has_srvs1011;
        }
        const bool has_smps02 =
            (bind.ps_samplers_0_2[0] || bind.ps_samplers_0_2[1] || bind.ps_samplers_0_2[2]);
        if (has_smps02 || had_smps02) {
            com::Rv2ID3D11SamplerState* smps02[3]{
                bind.ps_samplers_0_2[0].get(),
                bind.ps_samplers_0_2[1].get(),
                bind.ps_samplers_0_2[2].get()
            };
            vt->PSSetSamplers(dctx, 0u, 3u, smps02);
            had_smps02 = has_smps02;
        }
        const bool has_smps1011 =
            (bind.ps_samplers_10_11[0] || bind.ps_samplers_10_11[1]);
        if (has_smps1011 || had_smps1011) {
            com::Rv2ID3D11SamplerState* smps1011[2]{
                bind.ps_samplers_10_11[0].get(),
                bind.ps_samplers_10_11[1].get()
            };
            vt->PSSetSamplers(dctx, 10u, 2u, smps1011);
            had_smps1011 = has_smps1011;
        }

        const uint32_t first_const = (bid % kBucketIdChunkSize) * 16u;
        const uint32_t num_consts  = 16u;
        com::Rv2ID3D11Buffer* chunk_cb = bucket_id_cb_chunks_[chunk_idx].get();
        fn_vs_set_cb1(ctx1.get(), kBucketDrawCbSlot, 1u, &chunk_cb, &first_const, &num_consts);
        fn_ps_set_cb1(ctx1.get(), kBucketDrawCbSlot, 1u, &chunk_cb, &first_const, &num_consts);

        vt->DrawIndexedInstancedIndirect(
            dctx,
            indirect_args_buf_.get(),
            bid * static_cast<uint32_t>(sizeof(Rv2DrawIndexedInstancedArgs)));

        first_draw = false;
        ++draws;
    }

    ReleaseSRWLockShared(&binding_lock_);
    if (out_draws) *out_draws = draws;
    return S_OK;
}

// ============================================================================
// Frame Snapshot Upload + CS Cull/PrefixSum/Compaction + Indirect Draw Submit
// ============================================================================

Rv2SceneSubmitResult Rv2GpuSceneRenderer::submit_snapshot(
    com::Rv2ID3D11DeviceContext* ctx,
    const Rv2SceneSnapshot&      snapshot,
    void*                        host_gfx_context,
    Rv2FallbackDrawCallback      fallback_cb,
    void*                        fallback_user,
    bool                         reuse_uploaded_scene_buffers,
    com::Rv2ID3D11CommandList*   pre_recorded_draw_cl) noexcept
{
    Rv2SceneSubmitResult res{};
    const int64_t qpc_total_start = rv2_qpc_now();

    if (!initialized_ || !ctx || !device_) {
        res.fallback_reason = Rv2FallbackReason::ConfigDisabled;
        return res;
    }

    // Verify context belongs to the initialized device & device has not been removed
    if (!check_device_healthy()) {
        res.fallback_reason = Rv2FallbackReason::DeviceLostOrReset;
        return res;
    }
    {
        com::Rv2ComPtr<com::Rv2ID3D11Device> ctx_dev{};
        ctx->lpVtbl->GetDevice(ctx, ctx_dev.put());
        if (ctx_dev.get() != device_.get()) {
            on_device_lost_or_reset();
            res.fallback_reason = Rv2FallbackReason::DeviceLostOrReset;
            return res;
        }
    }

    if (has_seen_snapshot_) {
        if (snapshot.gen.device_gen != active_device_gen_ && snapshot.gen.device_gen != 0u) {
            on_device_lost_or_reset();
            res.fallback_reason = Rv2FallbackReason::DeviceLostOrReset;
            return res;
        }
        if (snapshot.gen.scene_gen != active_scene_gen_) {
            on_scene_switch(snapshot.gen.scene_gen, false);
        }
    } else {
        active_scene_gen_  = snapshot.gen.scene_gen;
        active_device_gen_ = snapshot.gen.device_gen;
        has_seen_snapshot_ = true;
    }

    const size_t node_count_sz   = snapshot.nodes.size();
    const size_t bucket_count_sz = snapshot.buckets.size();
    if (node_count_sz > cfg_.max_scene_nodes || bucket_count_sz > cfg_.max_scene_buckets) {
        ++stats_.capacity_overflows;
        trip_fallback(Rv2FallbackReason::CapacityExceeded);
        res.fallback_reason = Rv2FallbackReason::CapacityExceeded;
        return res;
    }

    const uint32_t node_count = static_cast<uint32_t>(node_count_sz);
    res.total_nodes = node_count;

    // Collect fallback nodes & verify bucket bounds before touching the D3D11 context
    try {
        fallback_nodes_.clear();
    } catch (...) {
        res.fallback_reason = Rv2FallbackReason::ResourceAllocFailed;
        return res;
    }
    uint32_t max_bucket_id = 0u;
    for (size_t k = 0u; k < bucket_count_sz; ++k) {
        const uint32_t bid = snapshot.buckets[k].bucket_id;
        if (bid >= cfg_.max_scene_buckets) {
            ++stats_.capacity_overflows;
            trip_fallback(Rv2FallbackReason::CapacityExceeded);
            res.fallback_reason = Rv2FallbackReason::CapacityExceeded;
            return res;
        }
        if (bid > max_bucket_id) {
            max_bucket_id = bid;
        }
    }

    const uint32_t gpu_bucket_span = (bucket_count_sz > 0u) ? (max_bucket_id + 1u) : 0u;

    uint32_t eligible_count = 0u;
    try {
        for (uint32_t i = 0u; i < node_count; ++i) {
            const auto& n = snapshot.nodes[i];
            if ((n.flags & kRv2NodeFlagFallback) != 0u) {
                fallback_nodes_.push_back(i);
                continue;
            }
            if ((n.flags & kRv2NodeFlagVisible) != 0u) {
                if (n.bucket_id >= cfg_.max_scene_buckets) {
                    ++stats_.capacity_overflows;
                    trip_fallback(Rv2FallbackReason::CapacityExceeded);
                    res.fallback_reason = Rv2FallbackReason::CapacityExceeded;
                    return res;
                }
                if (n.bucket_id < gpu_bucket_span) {
                    ++eligible_count;
                }
            }
        }
    } catch (...) {
        trip_fallback(Rv2FallbackReason::ResourceAllocFailed);
        res.fallback_reason = Rv2FallbackReason::ResourceAllocFailed;
        return res;
    }
    res.eligible_nodes = eligible_count;
    res.fallback_nodes = static_cast<uint32_t>(fallback_nodes_.size());
    res.active_buckets = static_cast<uint32_t>(bucket_count_sz);

    // Empty scene fast path (zero GPU dispatches, invoke fallback callback if any)
    if (node_count == 0u || gpu_bucket_span == 0u || eligible_count == 0u) {
        if (fallback_cb && !fallback_nodes_.empty()) {
            const float alpha = (snapshot.clock.is_paused != 0u) ? 1.0f : snapshot.clock.interp_alpha;
            const uint32_t cflags = snapshot.camera.flags |
                                    ((snapshot.clock.is_paused != 0u) ? kRv2CamFlagPaused : 0u);
            for (uint32_t idx : fallback_nodes_) {
                const Rv2GpuSceneInstance inst = rv2_eval_node_instance_cpu(
                    snapshot.nodes.data(),
                    node_count,
                    idx,
                    alpha,
                    cflags,
                    attach_count_ > 0u ? cpu_attach_matrices_.data() : nullptr,
                    attach_count_);
                fallback_cb(fallback_user, ctx, idx, snapshot.nodes[idx], inst);
            }
        }
        ++stats_.frames_submitted;
        stats_.total_nodes_processed += node_count;
        stats_.total_fallback_nodes  += res.fallback_nodes;
        res.cpu_total_qpc = rv2_qpc_now() - qpc_total_start;
        res.ok = true;
        return res;
    }

    const uint32_t num_tiles        = (node_count + kTileSize - 1u) / kTileSize;
    const uint32_t total_hist_elems = gpu_bucket_span * num_tiles;
    if (!ensure_tile_hist_capacity(total_hist_elems)) {
        res.fallback_reason = Rv2FallbackReason::ResourceAllocFailed;
        return res;
    }

    // Build dense GPU bucket table & deterministic (sort_key, bucket_id) draw schedule
    try {
        dense_buckets_.assign(gpu_bucket_span, Rv2GpuBucketDesc{});
        bucket_present_.assign(gpu_bucket_span, 0u);
        draw_order_.clear();
    } catch (...) {
        trip_fallback(Rv2FallbackReason::ResourceAllocFailed);
        res.fallback_reason = Rv2FallbackReason::ResourceAllocFailed;
        return res;
    }

    bool all_have_explicit_cap = true;
    bool any_nonzero_base      = false;
    for (size_t k = 0u; k < bucket_count_sz; ++k) {
        const auto& b = snapshot.buckets[k];
        if (bucket_present_[b.bucket_id] != 0u) {
            // Duplicate bucket_id in snapshot: keep latest descriptor without duplicating draw call
            dense_buckets_[b.bucket_id] = b;
            continue;
        }
        bucket_present_[b.bucket_id] = 1u;
        dense_buckets_[b.bucket_id]  = b;
        draw_order_.push_back({b.sort_key, b.bucket_id});
        if (b.instance_capacity == 0u ||
            b.instance_base_offset >= cfg_.max_scene_nodes ||
            b.instance_capacity > (cfg_.max_scene_nodes - b.instance_base_offset)) {
            all_have_explicit_cap = false;
        }
        if (b.instance_base_offset > 0u) {
            any_nonzero_base = true;
        }
    }
    if (draw_order_.size() > 1u && !any_nonzero_base) {
        all_have_explicit_cap = false;
    }

    std::sort(
        draw_order_.begin(),
        draw_order_.end(),
        [](const BucketOrderEntry& a, const BucketOrderEntry& b) noexcept {
            return (a.sort_key != b.sort_key) ? (a.sort_key < b.sort_key) : (a.bucket_id < b.bucket_id);
        });

    // Prepare camera CB (syncing node_count, bucket_count, alpha, and paused flag)
    Rv2GpuCameraCB cam_cb = snapshot.camera;
    cam_cb.node_count   = node_count;
    cam_cb.bucket_count = gpu_bucket_span;
    if (snapshot.clock.is_paused != 0u) {
        cam_cb.flags |= kRv2CamFlagPaused;
        cam_cb.cam_up_alpha.w = 1.0f;
    }

    // If caller left all 6 frustum planes zeroed, auto-extract normalized planes from view_proj
    bool planes_populated = false;
    for (int p = 0; p < 6; ++p) {
        const auto& pl = cam_cb.frustum_planes[p];
        if (pl.x != 0.0f || pl.y != 0.0f || pl.z != 0.0f) {
            planes_populated = true;
            break;
        }
    }
    if (!planes_populated) {
        rv2_extract_frustum_planes(cam_cb.view_proj, cam_cb.frustum_planes);
    }

    const bool is_deferred_ctx =
        (ctx->lpVtbl->GetType(ctx) == com::d3d::kContextDeferred);

    DispatchConstants disp_cb{};
    disp_cb.num_tiles           = num_tiles;
    disp_cb.attach_count        = attach_count_;
    disp_cb.max_instances       = cfg_.max_scene_nodes;
    disp_cb.explicit_bucket_cap = all_have_explicit_cap ? 1u : 0u;
    disp_cb.total_hist_elems    = total_hist_elems;

    // ========================================================================
    // Phase 1: Upload Small Dynamic CBs + Exact-Range UpdateSubresource on
    //          D3D11_USAGE_DEFAULT Multi-MB StructuredBuffers (Zero WDDM Stall)
    // ========================================================================
    const int64_t qpc_upload_start = rv2_qpc_now();
    HRESULT map_hr = S_OK;
    bool upload_ok =
        map_upload_discard(ctx, camera_cb_.get(), &cam_cb, sizeof(cam_cb), &map_hr) &&
        map_upload_discard(ctx, dispatch_cb_.get(), &disp_cb, sizeof(disp_cb), &map_hr);

    if (upload_ok && !reuse_uploaded_scene_buffers) {
        upload_subresource_range(
            ctx,
            pose_input_buf_.get(),
            snapshot.nodes.data(),
            node_count * static_cast<uint32_t>(sizeof(Rv2GpuPoseInput)));
        upload_subresource_range(
            ctx,
            buckets_buf_.get(),
            dense_buckets_.data(),
            gpu_bucket_span * static_cast<uint32_t>(sizeof(Rv2GpuBucketDesc)));
        if (attach_count_ > 0u && (attach_dirty_ || is_deferred_ctx)) {
            upload_subresource_range(
                ctx,
                attach_buf_.get(),
                cpu_attach_matrices_.data(),
                attach_count_ * static_cast<uint32_t>(sizeof(Rv2Float4x4)));
            if (!is_deferred_ctx) {
                attach_dirty_ = false;
            }
        }
    }
    res.cpu_upload_qpc = rv2_qpc_now() - qpc_upload_start;

    if (!upload_ok) {
        ++stats_.map_failures;
        if (is_device_lost_hresult(map_hr) || !check_device_healthy()) {
            on_device_lost_or_reset();
            res.fallback_reason = Rv2FallbackReason::DeviceLostOrReset;
        } else {
            trip_fallback(Rv2FallbackReason::ResourceAllocFailed);
            res.fallback_reason = Rv2FallbackReason::ResourceAllocFailed;
        }
        return res;
    }

    // Save complete D3D11 pipeline state before binding CS or VS/PS resources
    Rv2SceneExtendedContextGuard state_guard{};
    state_guard.capture(ctx);
    const auto* vt = ctx->lpVtbl;

    // Unbind VS/PS SRVs t13..t15 before CS writes UAVs on those buffers
    {
        com::Rv2ID3D11ShaderResourceView* null3[3]{};
        vt->VSSetShaderResources(ctx, kSrvSlotBucketBase, 3u, null3);
        vt->PSSetShaderResources(ctx, kSrvSlotBucketBase, 3u, null3);
    }

    // ========================================================================
    // Phase 2: 5-Kernel GPU Compute Pipeline (Strict UAV->SRV Hazard Discipline)
    // ========================================================================
    const int64_t qpc_cs_start = rv2_qpc_now();
    {
        com::Rv2ID3D11Buffer* cs_cbs[2]{camera_cb_.get(), dispatch_cb_.get()};
        vt->CSSetConstantBuffers(ctx, 0u, 2u, cs_cbs);

        com::Rv2ID3D11UnorderedAccessView* null_uavs[8]{};
        com::Rv2ID3D11ShaderResourceView*  null_srvs[10]{};
        vt->CSSetShaderResources(ctx, 0u, 10u, null_srvs);
        vt->CSSetUnorderedAccessViews(ctx, 0u, 8u, null_uavs, nullptr);

        // Kernel 0: Clear active tile histogram
        com::Rv2ID3D11UnorderedAccessView* u0_hist = tile_hist_uav_.get();
        vt->CSSetUnorderedAccessViews(ctx, 0u, 1u, &u0_hist, nullptr);
        vt->CSSetShader(ctx, cs_clear_hist_.get(), nullptr, 0u);
        vt->Dispatch(ctx, (total_hist_elems + kTileSize - 1u) / kTileSize, 1u, 1u);

        // Kernel 1: Pose lerp/slerp + Parent-Child composition + 6-plane Frustum Cull + Intra-tile rank
        com::Rv2ID3D11ShaderResourceView* k1_srvs[2]{
            pose_input_srv_.get(),
            (attach_count_ > 0u) ? attach_srv_.get() : dummy_attach_srv_.get()
        };
        com::Rv2ID3D11UnorderedAccessView* k1_uavs[3]{
            tile_hist_uav_.get(),
            eval_inst_uav_.get(),
            node_vis_rank_uav_.get()
        };
        vt->CSSetShaderResources(ctx, 0u, 2u, k1_srvs);
        vt->CSSetUnorderedAccessViews(ctx, 0u, 3u, k1_uavs, nullptr);
        vt->CSSetShader(ctx, cs_pose_cull_.get(), nullptr, 0u);
        vt->Dispatch(ctx, num_tiles, 1u, 1u);

        // Unbind Kernel 1 UAVs before binding tile_hist as SRV in Kernel 2
        vt->CSSetUnorderedAccessViews(ctx, 0u, 3u, null_uavs, nullptr);

        // Kernel 2: Per-bucket tile prefix sum
        com::Rv2ID3D11ShaderResourceView*  k2_srv = tile_hist_srv_.get();
        com::Rv2ID3D11UnorderedAccessView* k2_uavs[2]{
            tile_offsets_uav_.get(),
            vis_counts_uav_.get()
        };
        vt->CSSetShaderResources(ctx, 3u, 1u, &k2_srv);
        vt->CSSetUnorderedAccessViews(ctx, 3u, 2u, k2_uavs, nullptr);
        vt->CSSetShader(ctx, cs_bucket_scan_.get(), nullptr, 0u);
        vt->Dispatch(ctx, gpu_bucket_span, 1u, 1u);

        // Unbind Kernel 2 UAVs before binding vis_counts as SRV in Kernel 3
        vt->CSSetUnorderedAccessViews(ctx, 3u, 2u, null_uavs, nullptr);

        // Kernel 3: Cross-bucket prefix sum & 20B DrawIndexedInstancedIndirect argument output
        com::Rv2ID3D11ShaderResourceView* k3_srv_b = buckets_srv_.get();
        com::Rv2ID3D11ShaderResourceView* k3_srv_v = vis_counts_srv_.get();
        com::Rv2ID3D11UnorderedAccessView* k3_uavs[3]{
            base_offsets_uav_.get(),
            capacities_uav_.get(),
            indirect_args_uav_.get()
        };
        vt->CSSetShaderResources(ctx, 2u, 1u, &k3_srv_b);
        vt->CSSetShaderResources(ctx, 4u, 1u, &k3_srv_v);
        vt->CSSetUnorderedAccessViews(ctx, 5u, 3u, k3_uavs, nullptr);
        vt->CSSetShader(ctx, cs_finalize_args_.get(), nullptr, 0u);
        vt->Dispatch(ctx, 1u, 1u, 1u);

        // Unbind Kernel 3 UAVs before binding base_offsets & capacities as SRVs in Kernel 4
        vt->CSSetUnorderedAccessViews(ctx, 5u, 3u, null_uavs, nullptr);

        // Kernel 4: Deterministic stable scatter into compacted Rv2GpuSceneInstance runs
        com::Rv2ID3D11ShaderResourceView* k4_srvs[5]{
            node_vis_rank_srv_.get(),
            tile_offsets_srv_.get(),
            base_offsets_srv_.get(),
            capacities_srv_.get(),
            eval_inst_srv_.get()
        };
        com::Rv2ID3D11UnorderedAccessView* k4_uav = compact_inst_uav_.get();
        vt->CSSetShaderResources(ctx, 5u, 5u, k4_srvs);
        vt->CSSetUnorderedAccessViews(ctx, 0u, 1u, &k4_uav, nullptr);
        vt->CSSetShader(ctx, cs_scatter_.get(), nullptr, 0u);
        vt->Dispatch(ctx, num_tiles, 1u, 1u);

        // Full CS unbind before entering graphics pipeline
        vt->CSSetUnorderedAccessViews(ctx, 0u, 8u, null_uavs, nullptr);
        vt->CSSetShaderResources(ctx, 0u, 10u, null_srvs);
        vt->CSSetShader(ctx, nullptr, nullptr, 0u);
    }
    res.cpu_cs_dispatch_qpc = rv2_qpc_now() - qpc_cs_start;

    // ========================================================================
    // Phase 3: Cross-Empire Material Bucket DrawIndexedInstancedIndirect Loop
    //          (or Pre-Recorded TR_RENDER ID3D11CommandList Fast Execution!)
    // ========================================================================
    const int64_t qpc_draw_start = rv2_qpc_now();
    if (pre_recorded_draw_cl != nullptr && !is_deferred_ctx) {
        vt->ExecuteCommandList(ctx, pre_recorded_draw_cl, 0);
        res.bucket_draws_emitted = static_cast<uint32_t>(draw_order_.size());
    } else {
        AcquireSRWLockShared(&binding_lock_);
        // Query ID3D11DeviceContext1 locally on stack (never cached across frames; auto-released)
        com::Rv2ComPtr<com::Rv2IUnknown> ctx1{};
        PfnSetConstantBuffers1 fn_vs_set_cb1 = nullptr;
        PfnSetConstantBuffers1 fn_ps_set_cb1 = nullptr;
        if (supports_cb_offset_) {
            void* raw_ctx1 = nullptr;
            if (SUCCEEDED(vt->QueryInterface(ctx, &com::kIID_ID3D11DeviceContext1, &raw_ctx1)) &&
                raw_ctx1 != nullptr) {
                ctx1.reset(static_cast<com::Rv2IUnknown*>(raw_ctx1));
                void* const* vtbl1 = *reinterpret_cast<void* const* const*>(raw_ctx1);
                fn_vs_set_cb1 = reinterpret_cast<PfnSetConstantBuffers1>(
                    vtbl1[com::d3d::kVtCtx1VSSetConstantBuffers1]);
                fn_ps_set_cb1 = reinterpret_cast<PfnSetConstantBuffers1>(
                    vtbl1[com::d3d::kVtCtx1PSSetConstantBuffers1]);
            }
        }

        // Bind shared frame SRVs (t13..t15) & Camera CB (b6)
        com::Rv2ID3D11ShaderResourceView* draw_srvs[3]{
            base_offsets_srv_.get(),
            buckets_srv_.get(),
            compact_inst_srv_.get()
        };
        vt->VSSetShaderResources(ctx, kSrvSlotBucketBase, 3u, draw_srvs);
        vt->PSSetShaderResources(ctx, kSrvSlotBucketBase, 3u, draw_srvs);

        com::Rv2ID3D11Buffer* cam_cb_ptr = camera_cb_.get();
        vt->VSSetConstantBuffers(ctx, kDrawCameraCbSlot, 1u, &cam_cb_ptr);
        vt->PSSetConstantBuffers(ctx, kDrawCameraCbSlot, 1u, &cam_cb_ptr);
        vt->IASetPrimitiveTopology(ctx, com::d3d::kTopoTriangleList);

        // Track bound pipeline state across sorted buckets to suppress redundant state switches
        com::Rv2ID3D11VertexShader*      cur_vs     = nullptr;
        com::Rv2ID3D11PixelShader*       cur_ps     = nullptr;
        com::Rv2ID3D11InputLayout*       cur_il     = nullptr;
        com::Rv2ID3D11RasterizerState*   cur_rs     = nullptr;
        com::Rv2ID3D11DepthStencilState* cur_dss    = nullptr;
        com::Rv2ID3D11BlendState*        cur_bs     = nullptr;
        com::Rv2ID3D11Buffer*            cur_vb     = nullptr;
        uint32_t                         cur_stride = 0u;
        uint32_t                         cur_vboff  = 0u;
        com::Rv2ID3D11Buffer*            cur_ib     = nullptr;
        uint32_t                         cur_ibfmt  = 0u;
        uint32_t                         cur_iboff  = 0u;
        com::Rv2ID3D11Buffer*            cur_cb1    = nullptr;
        bool                             had_srvs02   = false;
        bool                             had_srvs1011 = false;
        bool                             had_smps02   = false;
        bool                             had_smps1011 = false;
        bool                             first_draw   = true;

        const float blend_factor[4]{1.0f, 1.0f, 1.0f, 1.0f};

        for (const auto& entry : draw_order_) {
            const uint32_t bid = entry.bucket_id;
            if (bid >= bucket_bindings_.size() || !bucket_bindings_[bid].bound) {
                ++res.missing_binding_skips;
                continue;
            }
            const auto& bind = bucket_bindings_[bid];
            const auto& desc = dense_buckets_[bid];
            if (desc.index_count == 0u) {
                continue;
            }

            com::Rv2ID3D11VertexShader* want_vs =
                bind.custom_vs ? bind.custom_vs.get() : vs_instanced_.get();
            com::Rv2ID3D11PixelShader* want_ps =
                bind.custom_ps ? bind.custom_ps.get() : ps_instanced_.get();
            com::Rv2ID3D11InputLayout* want_il =
                bind.custom_layout ? bind.custom_layout.get() : input_layout_.get();
            com::Rv2ID3D11RasterizerState* want_rs = bind.custom_rs
                ? bind.custom_rs.get()
                : (((desc.material_flags & kRv2MatFlagDoubleSided) != 0u)
                       ? rs_cull_none_.get()
                       : rs_cull_back_.get());
            com::Rv2ID3D11DepthStencilState* want_dss =
                bind.custom_dss ? bind.custom_dss.get() : dss_opaque_.get();
            com::Rv2ID3D11BlendState* want_bs =
                bind.custom_bs ? bind.custom_bs.get() : bs_opaque_.get();

            if (first_draw || want_vs != cur_vs) {
                vt->VSSetShader(ctx, want_vs, nullptr, 0u);
                cur_vs = want_vs;
            }
            if (first_draw || want_ps != cur_ps) {
                vt->PSSetShader(ctx, want_ps, nullptr, 0u);
                cur_ps = want_ps;
            }
            if (first_draw || want_il != cur_il) {
                vt->IASetInputLayout(ctx, want_il);
                cur_il = want_il;
            }
            if (first_draw || want_rs != cur_rs) {
                vt->RSSetState(ctx, want_rs);
                cur_rs = want_rs;
            }
            if (first_draw || want_dss != cur_dss) {
                vt->OMSetDepthStencilState(ctx, want_dss, 0u);
                cur_dss = want_dss;
            }
            if (first_draw || want_bs != cur_bs) {
                vt->OMSetBlendState(ctx, want_bs, blend_factor, 0xFFFFFFFFu);
                cur_bs = want_bs;
            }

            if (first_draw ||
                bind.vb.get() != cur_vb ||
                bind.vb_stride != cur_stride ||
                bind.vb_offset != cur_vboff) {
                com::Rv2ID3D11Buffer* vb_raw = bind.vb.get();
                vt->IASetVertexBuffers(ctx, 0u, 1u, &vb_raw, &bind.vb_stride, &bind.vb_offset);
                cur_vb     = vb_raw;
                cur_stride = bind.vb_stride;
                cur_vboff  = bind.vb_offset;
            }
            if (first_draw ||
                bind.ib.get() != cur_ib ||
                bind.ib_format != cur_ibfmt ||
                bind.ib_offset != cur_iboff) {
                vt->IASetIndexBuffer(ctx, bind.ib.get(), bind.ib_format, bind.ib_offset);
                cur_ib    = bind.ib.get();
                cur_ibfmt = bind.ib_format;
                cur_iboff = bind.ib_offset;
            }

            if (bind.custom_cb1.get() != nullptr && bind.custom_cb1.get() != cur_cb1) {
                com::Rv2ID3D11Buffer* cb1_raw = bind.custom_cb1.get();
                vt->VSSetConstantBuffers(ctx, 1u, 1u, &cb1_raw);
                vt->PSSetConstantBuffers(ctx, 1u, 1u, &cb1_raw);
                cur_cb1 = cb1_raw;
            }

            const bool has_srvs02 =
                (bind.ps_srvs_0_2[0] || bind.ps_srvs_0_2[1] || bind.ps_srvs_0_2[2]);
            if (has_srvs02 || had_srvs02) {
                com::Rv2ID3D11ShaderResourceView* srvs02[3]{
                    bind.ps_srvs_0_2[0].get(),
                    bind.ps_srvs_0_2[1].get(),
                    bind.ps_srvs_0_2[2].get()
                };
                vt->PSSetShaderResources(ctx, 0u, 3u, srvs02);
                had_srvs02 = has_srvs02;
            }
            const bool has_srvs1011 =
                (bind.ps_srvs_10_11[0] || bind.ps_srvs_10_11[1]);
            if (has_srvs1011 || had_srvs1011) {
                com::Rv2ID3D11ShaderResourceView* srvs1011[2]{
                    bind.ps_srvs_10_11[0].get(),
                    bind.ps_srvs_10_11[1].get()
                };
                vt->PSSetShaderResources(ctx, 10u, 2u, srvs1011);
                had_srvs1011 = has_srvs1011;
            }
            const bool has_smps02 =
                (bind.ps_samplers_0_2[0] || bind.ps_samplers_0_2[1] || bind.ps_samplers_0_2[2]);
            if (has_smps02 || had_smps02) {
                com::Rv2ID3D11SamplerState* smps02[3]{
                    bind.ps_samplers_0_2[0].get(),
                    bind.ps_samplers_0_2[1].get(),
                    bind.ps_samplers_0_2[2].get()
                };
                vt->PSSetSamplers(ctx, 0u, 3u, smps02);
                had_smps02 = has_smps02;
            }
            const bool has_smps1011 =
                (bind.ps_samplers_10_11[0] || bind.ps_samplers_10_11[1]);
            if (has_smps1011 || had_smps1011) {
                com::Rv2ID3D11SamplerState* smps1011[2]{
                    bind.ps_samplers_10_11[0].get(),
                    bind.ps_samplers_10_11[1].get()
                };
                vt->PSSetSamplers(ctx, 10u, 2u, smps1011);
                had_smps1011 = has_smps1011;
            }

            // Select bucket_id constant slice at register(b5) with zero runtime Map()
            if (fn_vs_set_cb1 && fn_ps_set_cb1) {
                const uint32_t chunk_idx   = bid / kBucketIdChunkSize;
                const uint32_t first_const = (bid % kBucketIdChunkSize) * 16u;
                const uint32_t num_consts  = 16u;
                com::Rv2ID3D11Buffer* chunk_cb = bucket_id_cb_chunks_[chunk_idx].get();
                fn_vs_set_cb1(ctx1.get(), kBucketDrawCbSlot, 1u, &chunk_cb, &first_const, &num_consts);
                fn_ps_set_cb1(ctx1.get(), kBucketDrawCbSlot, 1u, &chunk_cb, &first_const, &num_consts);
            } else {
                com::Rv2ID3D11Buffer* single_cb = get_or_create_single_bucket_cb(bid);
                if (!single_cb) {
                    continue;
                }
                vt->VSSetConstantBuffers(ctx, kBucketDrawCbSlot, 1u, &single_cb);
                vt->PSSetConstantBuffers(ctx, kBucketDrawCbSlot, 1u, &single_cb);
            }

            vt->DrawIndexedInstancedIndirect(
                ctx,
                indirect_args_buf_.get(),
                bid * static_cast<uint32_t>(sizeof(Rv2DrawIndexedInstancedArgs)));

            first_draw = false;
            ++res.bucket_draws_emitted;
        }
        ReleaseSRWLockShared(&binding_lock_);
    }
    res.cpu_draw_submit_qpc = rv2_qpc_now() - qpc_draw_start;

    // ========================================================================
    // Phase 4: Full D3D11 + Host GfxContext Restoration & Skinned/Special Fallback
    // ========================================================================
    state_guard.restore(ctx, host_gfx_context, host_sync_fn_);

    if (fallback_cb && !fallback_nodes_.empty()) {
        for (uint32_t idx : fallback_nodes_) {
            const Rv2GpuSceneInstance inst = rv2_eval_node_instance_cpu(
                snapshot.nodes.data(),
                node_count,
                idx,
                cam_cb.cam_up_alpha.w,
                cam_cb.flags,
                attach_count_ > 0u ? cpu_attach_matrices_.data() : nullptr,
                attach_count_);
            fallback_cb(fallback_user, ctx, idx, snapshot.nodes[idx], inst);
        }
    }

    ++stats_.frames_submitted;
    stats_.total_nodes_processed += node_count;
    stats_.total_bucket_draws    += res.bucket_draws_emitted;
    stats_.total_fallback_nodes  += res.fallback_nodes;

    res.cpu_total_qpc = rv2_qpc_now() - qpc_total_start;
    res.ok = true;
    return res;
}

} // namespace mts::rv2::gpu_scene
