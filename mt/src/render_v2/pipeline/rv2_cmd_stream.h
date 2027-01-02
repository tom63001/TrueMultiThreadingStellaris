#pragma once

// ============================================================================
// Render Pipeline V2 — Pure-COM D3D11 Deferred CommandList & Fallback Stream
// Path: mt/src/render_v2/pipeline/rv2_cmd_stream.h
//
// INVARIANTS:
//   - STRICT ZERO graphics headers (<d3d11*.h>/<dxgi*.h>/<d3dcompiler*.h>/wrl).
//   - All D3D11 calls dispatch exclusively via `rv2_d3d11_com.h` pure COM vtables.
//   - Unifies native `ID3D11DeferredContext -> ID3D11CommandList` recording on
//     `TR_RENDER` with automatic fallback pre-packaged command stream replay on
//     `TR_0_MAIN` when `DriverCommandLists == 0` or `MTS_RV2_DEFERRED_CTX=0`.
// ============================================================================

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <vector>

#include "../schema/rv2_d3d11_com.h"
#include "../schema/rv2_gpu_abi.h"

namespace mts::rv2 {

struct Rv2ID3D11DeviceContext1Vtbl : com::Rv2ID3D11DeviceContextVtbl {
    void* reserved_115_118[4]; // 115..118
    void (STDMETHODCALLTYPE* VSSetConstantBuffers1)(
        void*, uint32_t, uint32_t, com::Rv2ID3D11Buffer* const*, const uint32_t*, const uint32_t*); // 119
    void* reserved_120_122[3]; // 120..122
    void (STDMETHODCALLTYPE* PSSetConstantBuffers1)(
        void*, uint32_t, uint32_t, com::Rv2ID3D11Buffer* const*, const uint32_t*, const uint32_t*); // 123
};
static_assert(offsetof(Rv2ID3D11DeviceContext1Vtbl, VSSetConstantBuffers1) ==
              com::d3d::kVtCtx1VSSetConstantBuffers1 * sizeof(void*));

struct Rv2ID3D11DeviceContext1 {
    const Rv2ID3D11DeviceContext1Vtbl* lpVtbl;
};

inline bool query_cb_offsetting_support(com::Rv2ID3D11Device* dev) noexcept {
    if (!dev) return false;
    com::Rv2FeatureDataD3d11Options opts{};
    if (FAILED(dev->lpVtbl->CheckFeatureSupport(
            dev, com::d3d::kFeatureD3d11Options, &opts, static_cast<uint32_t>(sizeof(opts))))) {
        return false;
    }
    return opts.ConstantBufferOffsetting != 0;
}

inline com::Rv2ComPtr<Rv2ID3D11DeviceContext1> query_context1(com::Rv2ID3D11DeviceContext* ctx) noexcept {
    com::Rv2ComPtr<Rv2ID3D11DeviceContext1> out;
    if (!ctx) return out;
    void* raw = nullptr;
    if (SUCCEEDED(ctx->lpVtbl->QueryInterface(ctx, &com::kIID_ID3D11DeviceContext1, &raw)) && raw) {
        out.reset(static_cast<Rv2ID3D11DeviceContext1*>(raw));
    }
    return out;
}

enum class Rv2RenderPass : uint32_t {
    Opaque         = 0u, // 0x00a3b2ef pass=0: Cross-empire rigid hulls/turrets
    TransParticles = 1u, // 0x00a3b315 pass=1: VRAM-resident GPU particles
    Count          = 2u,
};

enum class Rv2RecordMode : uint32_t {
    Inactive                = 0u,
    DeferredCommandList     = 1u, // Native TR_RENDER ID3D11DeferredContext -> FinishCommandList
    PrepackagedPacketStream = 2u, // Fallback TR_RENDER packet stream -> Main ImmediateContext replay
};

// Per-bucket pure-COM D3D11 binding table entry (populated by GPUSCENE / integrator or unit tests).
// Holds non-owning raw COM pointers whose lifetimes are governed by `resource_gen` / `device_gen`,
// or optional per-bucket constant buffer slice (`b1`) encoding `instance_base_offset`.
struct Rv2BucketDrawBinding {
    uint32_t                        bucket_id    = 0u;
    com::Rv2ID3D11VertexShader*     vs           = nullptr;
    com::Rv2ID3D11PixelShader*      ps           = nullptr;
    com::Rv2ID3D11InputLayout*      input_layout = nullptr;
    com::Rv2ID3D11Buffer*           vb0          = nullptr;
    uint32_t                        vb0_stride   = 0u;
    uint32_t                        vb0_offset   = 0u;
    com::Rv2ID3D11Buffer*           ib           = nullptr;
    uint32_t                        ib_format    = com::d3d::kFmtR32Uint;
    uint32_t                        ib_offset    = 0u;
    uint32_t                        topology     = com::d3d::kTopoTriangleList;
    com::Rv2ID3D11BlendState*       blend_state  = nullptr;
    com::Rv2ID3D11DepthStencilState* ds_state    = nullptr;
    uint32_t                        stencil_ref  = 0u;
    com::Rv2ID3D11RasterizerState*  rs_state     = nullptr;
    com::Rv2ID3D11ShaderResourceView* ps_srv0    = nullptr;
    com::Rv2ID3D11ShaderResourceView* ps_srv1    = nullptr;
};

// Optional render target / viewport override used when recording a self-contained pass
// (on DeferredContext, OM render targets & viewport must be bound inside the CommandList).
struct Rv2PassTargetBinding {
    com::Rv2ID3D11RenderTargetView* rtv          = nullptr;
    com::Rv2ID3D11DepthStencilView* dsv          = nullptr;
    com::Rv2Viewport                viewport{};
    bool                            bind_targets = false;
    bool                            bind_vp      = false;
};

enum class Rv2CmdOp : uint32_t {
    BindPassTargets           = 1u,
    UploadDynamicBuffer       = 2u, // Map(WRITE_DISCARD) + memcpy + Unmap
    UpdateDefaultBuffer       = 3u, // UpdateSubresource(..., nullptr, data, 0, 0)
    BindCameraAndInstanceSrv  = 4u, // VS/PS CB b0 + VS SRV t_slot
    DrawBucketIndexedIndirect = 5u, // Bind bucket state + CB b1 base + DrawIndexedInstancedIndirect
    DrawInstancedIndirect     = 6u, // DrawInstancedIndirect(args_buf, byte_offset)
    DispatchCompute           = 7u, // Bind CS + CB b0 + SRV + UAV + Dispatch(gx, gy, gz)
};

struct Rv2CommandPacket {
    Rv2CmdOp                          op             = Rv2CmdOp::DrawBucketIndexedIndirect;
    uint32_t                          payload_offset = 0u;
    uint32_t                          payload_bytes  = 0u;
    uint32_t                          u0             = 0u; // slot / byte_offset / group_x
    uint32_t                          u1             = 0u; // instance_base / group_y
    uint32_t                          u2             = 0u; // binding_idx / group_z
    com::Rv2ID3D11Resource*           dst_resource   = nullptr;
    com::Rv2ID3D11Buffer*             cb_or_args_buf = nullptr;
    com::Rv2ID3D11Buffer*             aux_cb_buf     = nullptr;
    com::Rv2ID3D11ShaderResourceView* srv0           = nullptr;
    com::Rv2ID3D11UnorderedAccessView* uav0          = nullptr;
    com::Rv2ID3D11ComputeShader*      cs             = nullptr;
};

// Pre-packaged pure-COM D3D11 command stream built on `TR_RENDER`.
// Executed onto `ID3D11DeferredContext` on `TR_RENDER` (producing an `ID3D11CommandList`),
// OR replayed directly onto `ID3D11ImmediateContext` on `TR_0_MAIN` in fallback mode.
class Rv2CommandPacketStream {
    std::vector<Rv2CommandPacket>     packets_;
    std::vector<uint8_t>              blob_;
    std::vector<Rv2BucketDrawBinding> bindings_;
    Rv2PassTargetBinding              target_{};

public:
    void clear() noexcept {
        packets_.clear();
        blob_.clear();
        bindings_.clear();
        target_ = {};
    }

    void reserve(size_t max_packets, size_t max_blob_bytes, size_t max_bindings = 64u) {
        packets_.reserve(max_packets);
        blob_.reserve(max_blob_bytes);
        bindings_.reserve(max_bindings);
    }

    [[nodiscard]] bool empty() const noexcept { return packets_.empty(); }
    [[nodiscard]] size_t packet_count() const noexcept { return packets_.size(); }
    [[nodiscard]] size_t blob_bytes() const noexcept { return blob_.size(); }

    void set_pass_targets(const Rv2PassTargetBinding& t) {
        target_ = t;
        if (t.bind_targets || t.bind_vp) {
            Rv2CommandPacket pkt{};
            pkt.op = Rv2CmdOp::BindPassTargets;
            packets_.push_back(pkt);
        }
    }

    uint32_t add_bucket_binding(const Rv2BucketDrawBinding& b) {
        const auto idx = static_cast<uint32_t>(bindings_.size());
        bindings_.push_back(b);
        return idx;
    }

    void push_upload_dynamic(com::Rv2ID3D11Buffer* dst, const void* src, uint32_t bytes) {
        if (!dst || !src || bytes == 0u) return;
        const auto off = static_cast<uint32_t>(blob_.size());
        blob_.resize(blob_.size() + bytes);
        std::memcpy(blob_.data() + off, src, bytes);

        Rv2CommandPacket pkt{};
        pkt.op             = Rv2CmdOp::UploadDynamicBuffer;
        pkt.payload_offset = off;
        pkt.payload_bytes  = bytes;
        pkt.dst_resource   = dst;
        packets_.push_back(pkt);
    }

    void push_update_default_box(com::Rv2ID3D11Buffer* dst, const void* src, uint32_t bytes) {
        if (!dst || !src || bytes == 0u) return;
        const auto off = static_cast<uint32_t>(blob_.size());
        blob_.resize(blob_.size() + bytes);
        std::memcpy(blob_.data() + off, src, bytes);

        Rv2CommandPacket pkt{};
        pkt.op             = Rv2CmdOp::UpdateDefaultBuffer;
        pkt.payload_offset = off;
        pkt.payload_bytes  = bytes;
        pkt.u0             = 1u; // u0 == 1 => use partial Rv2Box{0, 0, 0, bytes, 1, 1}
        pkt.dst_resource   = dst;
        packets_.push_back(pkt);
    }

    void push_update_default(com::Rv2ID3D11Buffer* dst, const void* src, uint32_t bytes) {
        if (!dst || !src || bytes == 0u) return;
        const auto off = static_cast<uint32_t>(blob_.size());
        blob_.resize(blob_.size() + bytes);
        std::memcpy(blob_.data() + off, src, bytes);

        Rv2CommandPacket pkt{};
        pkt.op             = Rv2CmdOp::UpdateDefaultBuffer;
        pkt.payload_offset = off;
        pkt.payload_bytes  = bytes;
        pkt.dst_resource   = dst;
        packets_.push_back(pkt);
    }

    void push_bind_camera_and_instances(
        com::Rv2ID3D11Buffer*             camera_cb_b0,
        com::Rv2ID3D11ShaderResourceView* instance_srv,
        uint32_t                          vs_srv_slot = 0u) {
        Rv2CommandPacket pkt{};
        pkt.op             = Rv2CmdOp::BindCameraAndInstanceSrv;
        pkt.cb_or_args_buf = camera_cb_b0;
        pkt.srv0           = instance_srv;
        pkt.u0             = vs_srv_slot;
        packets_.push_back(pkt);
    }

    void push_draw_bucket_indexed_indirect(
        uint32_t              binding_index,
        com::Rv2ID3D11Buffer* indirect_args_buf,
        uint32_t              args_byte_offset,
        com::Rv2ID3D11Buffer* bucket_offset_cb_b1,
        uint32_t              instance_base_offset,
        uint32_t              cb1_first_constant_16 = 0xFFFFFFFFu) {
        if (!indirect_args_buf) return;
        Rv2CommandPacket pkt{};
        pkt.op             = Rv2CmdOp::DrawBucketIndexedIndirect;
        pkt.cb_or_args_buf = indirect_args_buf;
        pkt.aux_cb_buf     = bucket_offset_cb_b1;
        pkt.u0             = args_byte_offset;
        pkt.u1             = instance_base_offset;
        pkt.u2             = binding_index;
        pkt.payload_offset = cb1_first_constant_16; // != 0xFFFFFFFFu => pre-packed 256B slice via VSSetConstantBuffers1
        packets_.push_back(pkt);
    }

    void push_draw_instanced_indirect(com::Rv2ID3D11Buffer* indirect_args_buf, uint32_t args_byte_offset) {
        if (!indirect_args_buf) return;
        Rv2CommandPacket pkt{};
        pkt.op             = Rv2CmdOp::DrawInstancedIndirect;
        pkt.cb_or_args_buf = indirect_args_buf;
        pkt.u0             = args_byte_offset;
        packets_.push_back(pkt);
    }

    void push_dispatch_compute(
        com::Rv2ID3D11ComputeShader*       cs,
        com::Rv2ID3D11Buffer*              cb0,
        com::Rv2ID3D11ShaderResourceView*  srv0,
        com::Rv2ID3D11UnorderedAccessView* uav0,
        uint32_t                           gx,
        uint32_t                           gy = 1u,
        uint32_t                           gz = 1u) {
        if (!cs || gx == 0u || gy == 0u || gz == 0u) return;
        Rv2CommandPacket pkt{};
        pkt.op             = Rv2CmdOp::DispatchCompute;
        pkt.cs             = cs;
        pkt.cb_or_args_buf = cb0;
        pkt.srv0           = srv0;
        pkt.uav0           = uav0;
        pkt.u0             = gx;
        pkt.u1             = gy;
        pkt.u2             = gz;
        packets_.push_back(pkt);
    }

    // Executes all encoded packets onto `ctx` (either `ID3D11DeferredContext` on `TR_RENDER`
    // or `ID3D11ImmediateContext` on `TR_0_MAIN`). Returns first failing HRESULT or S_OK.
    HRESULT execute_on_context(com::Rv2ID3D11DeviceContext* ctx, uint32_t* out_draws = nullptr) const noexcept {
        if (!ctx) return E_INVALIDARG;
        const auto* vt = ctx->lpVtbl;
        com::Rv2ComPtr<Rv2ID3D11DeviceContext1> ctx1 = query_context1(ctx);
        uint32_t draws = 0u;
        const float default_blend_factor[4] = { 1.0f, 1.0f, 1.0f, 1.0f };

        for (const auto& pkt : packets_) {
            switch (pkt.op) {
                case Rv2CmdOp::BindPassTargets: {
                    if (target_.bind_targets) {
                        com::Rv2ID3D11RenderTargetView* rtv = target_.rtv;
                        vt->OMSetRenderTargets(ctx, rtv ? 1u : 0u, rtv ? &rtv : nullptr, target_.dsv);
                    }
                    if (target_.bind_vp) {
                        vt->RSSetViewports(ctx, 1u, &target_.viewport);
                    }
                    break;
                }
                case Rv2CmdOp::UploadDynamicBuffer: {
                    if (pkt.dst_resource && pkt.payload_bytes > 0u &&
                        (static_cast<size_t>(pkt.payload_offset) + pkt.payload_bytes) <= blob_.size()) {
                        com::Rv2MappedSubresource mapped{};
                        const HRESULT hr = vt->Map(
                            ctx, pkt.dst_resource, 0u, com::d3d::kMapWriteDiscard, 0u, &mapped);
                        if (FAILED(hr)) return hr;
                        if (mapped.pData) {
                            std::memcpy(mapped.pData, blob_.data() + pkt.payload_offset, pkt.payload_bytes);
                        }
                        vt->Unmap(ctx, pkt.dst_resource, 0u);
                    }
                    break;
                }
                case Rv2CmdOp::UpdateDefaultBuffer: {
                    if (pkt.dst_resource && pkt.payload_bytes > 0u &&
                        (static_cast<size_t>(pkt.payload_offset) + pkt.payload_bytes) <= blob_.size()) {
                        if (pkt.u0 != 0u) {
                            const com::Rv2Box box{ 0u, 0u, 0u, pkt.payload_bytes, 1u, 1u };
                            vt->UpdateSubresource(
                                ctx, pkt.dst_resource, 0u, &box, blob_.data() + pkt.payload_offset, 0u, 0u);
                        } else {
                            vt->UpdateSubresource(
                                ctx, pkt.dst_resource, 0u, nullptr, blob_.data() + pkt.payload_offset, 0u, 0u);
                        }
                    }
                    break;
                }
                case Rv2CmdOp::BindCameraAndInstanceSrv: {
                    if (pkt.cb_or_args_buf) {
                        com::Rv2ID3D11Buffer* cb0 = pkt.cb_or_args_buf;
                        vt->VSSetConstantBuffers(ctx, 0u, 1u, &cb0);
                        vt->PSSetConstantBuffers(ctx, 0u, 1u, &cb0);
                    }
                    if (pkt.srv0) {
                        com::Rv2ID3D11ShaderResourceView* srv = pkt.srv0;
                        vt->VSSetShaderResources(ctx, pkt.u0, 1u, &srv);
                    }
                    break;
                }
                case Rv2CmdOp::DrawBucketIndexedIndirect: {
                    if (pkt.u2 < bindings_.size()) {
                        const auto& b = bindings_[pkt.u2];
                        if (b.input_layout) vt->IASetInputLayout(ctx, b.input_layout);
                        if (b.vb0) {
                            com::Rv2ID3D11Buffer* vb = b.vb0;
                            vt->IASetVertexBuffers(ctx, 0u, 1u, &vb, &b.vb0_stride, &b.vb0_offset);
                        }
                        if (b.ib) vt->IASetIndexBuffer(ctx, b.ib, b.ib_format, b.ib_offset);
                        vt->IASetPrimitiveTopology(ctx, b.topology);
                        if (b.vs) vt->VSSetShader(ctx, b.vs, nullptr, 0u);
                        if (b.ps) vt->PSSetShader(ctx, b.ps, nullptr, 0u);
                        if (b.blend_state) vt->OMSetBlendState(ctx, b.blend_state, default_blend_factor, 0xFFFFFFFFu);
                        if (b.ds_state) vt->OMSetDepthStencilState(ctx, b.ds_state, b.stencil_ref);
                        if (b.rs_state) vt->RSSetState(ctx, b.rs_state);
                        if (b.ps_srv0 || b.ps_srv1) {
                            com::Rv2ID3D11ShaderResourceView* srvs[2] = { b.ps_srv0, b.ps_srv1 };
                            vt->PSSetShaderResources(ctx, 0u, 2u, srvs);
                        }
                    }
                    if (pkt.aux_cb_buf) {
                        if (pkt.payload_offset != 0xFFFFFFFFu && ctx1) {
                            com::Rv2ID3D11Buffer* cb1 = pkt.aux_cb_buf;
                            const uint32_t first_c    = pkt.payload_offset;
                            const uint32_t num_c      = 16u; // 256 bytes = 16 float4 constants
                            ctx1->lpVtbl->VSSetConstantBuffers1(ctx1.get(), 1u, 1u, &cb1, &first_c, &num_c);
                        } else {
                            const uint32_t cb_data[4] = { pkt.u1, 0u, 0u, 0u };
                            vt->UpdateSubresource(ctx, pkt.aux_cb_buf, 0u, nullptr, cb_data, 0u, 0u);
                            com::Rv2ID3D11Buffer* cb1 = pkt.aux_cb_buf;
                            vt->VSSetConstantBuffers(ctx, 1u, 1u, &cb1);
                        }
                    }
                    vt->DrawIndexedInstancedIndirect(ctx, pkt.cb_or_args_buf, pkt.u0);
                    ++draws;
                    break;
                }
                case Rv2CmdOp::DrawInstancedIndirect: {
                    vt->DrawInstancedIndirect(ctx, pkt.cb_or_args_buf, pkt.u0);
                    ++draws;
                    break;
                }
                case Rv2CmdOp::DispatchCompute: {
                    vt->CSSetShader(ctx, pkt.cs, nullptr, 0u);
                    if (pkt.cb_or_args_buf) {
                        com::Rv2ID3D11Buffer* cb0 = pkt.cb_or_args_buf;
                        vt->CSSetConstantBuffers(ctx, 0u, 1u, &cb0);
                    }
                    com::Rv2ID3D11ShaderResourceView* srv = pkt.srv0;
                    vt->CSSetShaderResources(ctx, 0u, 1u, &srv);
                    com::Rv2ID3D11UnorderedAccessView* uav = pkt.uav0;
                    vt->CSSetUnorderedAccessViews(ctx, 0u, 1u, &uav, nullptr);
                    vt->Dispatch(ctx, pkt.u0, pkt.u1, pkt.u2);
                    com::Rv2ID3D11UnorderedAccessView* null_uav = nullptr;
                    com::Rv2ID3D11ShaderResourceView*  null_srv = nullptr;
                    vt->CSSetUnorderedAccessViews(ctx, 0u, 1u, &null_uav, nullptr);
                    vt->CSSetShaderResources(ctx, 0u, 1u, &null_srv);
                    vt->CSSetShader(ctx, nullptr, nullptr, 0u);
                    break;
                }
            }
        }
        if (out_draws) *out_draws = draws;
        return S_OK;
    }
};

[[nodiscard]] inline bool is_dxgi_device_lost_hr(HRESULT hr) noexcept {
    return hr == com::d3d::kHrDeviceRemoved ||
           hr == com::d3d::kHrDeviceHung    ||
           hr == com::d3d::kHrDeviceReset;
}

} // namespace mts::rv2
