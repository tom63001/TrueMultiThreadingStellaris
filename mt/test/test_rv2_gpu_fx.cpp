// ============================================================================
// Render Pipeline V2 — GPUFX Hardware (RTX 4080) + WARP Unit Test & Microbench
// Path: mt/test/test_rv2_gpu_fx.cpp
//
// Zero static graphics library dependencies: dynamically loads d3d11.dll at
// runtime via pure COM interfaces (`rv2_d3d11_com.h`).
//
// Coverage:
//   1. O(1) CPU Rv2EmitterDrainTracker vs reference 92B/40B emitter loop
//      (1,000 frames, [sys+0x20] RNG bit-exact zero drift, [sys+0x54] drain).
//   2. Birth / physics / forces / drag / local-vs-world space / size & alpha
//      curves / GPU burst expansion / lifetime compaction against CPU float32.
//   3. Equal-depth deterministic serial tie-break & multi-blend-group back-to-
//      front 32-bit float depth sort (`Rv2GpuParticleSortKey` + IndirectArgs).
//   4. Pause (`dt = 0`) bit-exact freeze + paused camera orbit depth re-sort.
//   5. Full-capacity `1,572,864` resident particles stress (0 crash, 0 drops).
//   6. Multi-mode transparent blending (Alpha / Additive / Premult) pixel
//      parity vs CPU software compositor (`IndexedIndirect`, `InstancedIndirect`,
//      `DeferredContext CommandList`, `Rv2SavedContextState`, batched trails).
//   7. Over-capacity smooth fallback, dynamic disable drain, `scene_gen` switch
//      eviction, injected `DXGI_ERROR_DEVICE_REMOVED` recovery, and per-object
//      100% COM reference count balance audit (`Release() == 0` on all objects).
//   8. RTX 4080 Hardware Microbenchmark (`1,250,000` live particles @ 1080p):
//      verifies CPU handoff+submit < 1.8 ms and GPU advance+sort < 5.0 ms.
// ============================================================================

#include "render_v2/gpu_fx/rv2_gpu_fx.h"
#include "mts_sdk/particle_fx_view.h"
#include "mts_sdk/render_pacing_view.h"
#include "win64_v462_9281/layouts.g.h"

#include "rv2_test_adapter.h"

#include <algorithm>
#include <array>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <stdexcept>
#include <string>
#include <vector>

namespace {

using namespace mts::rv2;
using namespace mts::rv2::com;
using namespace mts::rv2::gpu_fx;

#define RV2_CHECK(cond)                                                                         \
    do {                                                                                        \
        if (!(cond)) {                                                                          \
            throw std::runtime_error(                                                           \
                std::string("RV2_CHECK failed at line ") + std::to_string(__LINE__) + ": " #cond); \
        }                                                                                       \
    } while (false)

// ============================================================================
// Dynamic D3D11 Loader & Offscreen RenderTarget / Readback Pure-COM Helpers
// ============================================================================

constexpr uint32_t kDriverTypeHardware = 1u; // D3D_DRIVER_TYPE_HARDWARE
constexpr uint32_t kDriverTypeWarp     = 5u; // D3D_DRIVER_TYPE_WARP
constexpr uint32_t kD3d11SdkVersion    = 7u; // D3D11_SDK_VERSION

using PfnD3D11CreateDevice = HRESULT(WINAPI*)(
    void*                     pAdapter,
    uint32_t                  DriverType,
    HMODULE                   Software,
    uint32_t                  Flags,
    const uint32_t*           pFeatureLevels,
    uint32_t                  FeatureLevels,
    uint32_t                  SDKVersion,
    Rv2ID3D11Device**         ppDevice,
    uint32_t*                 pFeatureLevel,
    Rv2ID3D11DeviceContext**  ppImmediateContext);

struct Rv2Texture2DDesc {
    uint32_t Width          = 0u;
    uint32_t Height         = 0u;
    uint32_t MipLevels      = 1u;
    uint32_t ArraySize      = 1u;
    uint32_t Format         = d3d::kFmtR8G8B8A8Unorm;
    uint32_t SampleCount    = 1u;
    uint32_t SampleQuality  = 0u;
    uint32_t Usage          = d3d::kUsageDefault;
    uint32_t BindFlags      = 0u;
    uint32_t CPUAccessFlags = 0u;
    uint32_t MiscFlags      = 0u;
};
static_assert(sizeof(Rv2Texture2DDesc) == 44);

struct Rv2ID3D11Texture2D : Rv2ID3D11Resource {};

using PfnCreateTexture2D = HRESULT(STDMETHODCALLTYPE*)(
    void*, const Rv2Texture2DDesc*, const Rv2SubresourceData*, Rv2ID3D11Texture2D**);
using PfnCreateRenderTargetView = HRESULT(STDMETHODCALLTYPE*)(
    void*, Rv2ID3D11Resource*, const void*, Rv2ID3D11RenderTargetView**);
using PfnCreateDepthStencilView = HRESULT(STDMETHODCALLTYPE*)(
    void*, Rv2ID3D11Resource*, const void*, Rv2ID3D11DepthStencilView**);
using PfnClearRenderTargetView = void(STDMETHODCALLTYPE*)(
    void*, Rv2ID3D11RenderTargetView*, const float[4]);
using PfnClearDepthStencilView = void(STDMETHODCALLTYPE*)(
    void*, Rv2ID3D11DepthStencilView*, uint32_t, float, uint8_t);

inline HRESULT dev_create_texture2d(
    Rv2ID3D11Device* dev,
    const Rv2Texture2DDesc& desc,
    const Rv2SubresourceData* init,
    Rv2ComPtr<Rv2ID3D11Texture2D>& out) noexcept {
    auto fn = reinterpret_cast<PfnCreateTexture2D>(
        reinterpret_cast<void* const*>(dev->lpVtbl)[5]);
    return fn(dev, &desc, init, out.put());
}

inline HRESULT dev_create_rtv(
    Rv2ID3D11Device* dev,
    Rv2ID3D11Resource* res,
    Rv2ComPtr<Rv2ID3D11RenderTargetView>& out) noexcept {
    auto fn = reinterpret_cast<PfnCreateRenderTargetView>(
        reinterpret_cast<void* const*>(dev->lpVtbl)[9]);
    return fn(dev, res, nullptr, out.put());
}

inline HRESULT dev_create_dsv(
    Rv2ID3D11Device* dev,
    Rv2ID3D11Resource* res,
    Rv2ComPtr<Rv2ID3D11DepthStencilView>& out) noexcept {
    auto fn = reinterpret_cast<PfnCreateDepthStencilView>(
        reinterpret_cast<void* const*>(dev->lpVtbl)[10]);
    return fn(dev, res, nullptr, out.put());
}

inline void ctx_clear_rtv(
    Rv2ID3D11DeviceContext* ctx,
    Rv2ID3D11RenderTargetView* rtv,
    const float rgba[4]) noexcept {
    auto fn = reinterpret_cast<PfnClearRenderTargetView>(
        reinterpret_cast<void* const*>(ctx->lpVtbl)[50]);
    fn(ctx, rtv, rgba);
}

struct Rv2TestSamplerDesc {
    uint32_t Filter         = 0x15u; // D3D11_FILTER_MIN_MAG_MIP_LINEAR
    uint32_t AddressU       = 1u;    // 1 = D3D11_TEXTURE_ADDRESS_WRAP
    uint32_t AddressV       = 1u;
    uint32_t AddressW       = 1u;
    float    MipLODBias     = 0.0f;
    uint32_t MaxAnisotropy  = 1u;
    uint32_t ComparisonFunc = 1u;
    float    BorderColor[4] = {0.0f, 0.0f, 0.0f, 0.0f};
    float    MinLOD         = 0.0f;
    float    MaxLOD         = 3.402823466e+38f;
};
static_assert(sizeof(Rv2TestSamplerDesc) == 52);

using PfnCreateSamplerState = HRESULT(STDMETHODCALLTYPE*)(
    void*, const Rv2TestSamplerDesc*, Rv2ID3D11SamplerState**);

inline HRESULT dev_create_sampler(
    Rv2ID3D11Device* dev,
    const Rv2TestSamplerDesc& desc,
    Rv2ComPtr<Rv2ID3D11SamplerState>& out) noexcept {
    auto fn = reinterpret_cast<PfnCreateSamplerState>(
        reinterpret_cast<void* const*>(dev->lpVtbl)[23]);
    return fn(dev, &desc, out.put());
}

inline void ctx_clear_dsv(
    Rv2ID3D11DeviceContext* ctx,
    Rv2ID3D11DepthStencilView* dsv,
    float depth = 1.0f) noexcept {
    auto fn = reinterpret_cast<PfnClearDepthStencilView>(
        reinterpret_cast<void* const*>(ctx->lpVtbl)[53]);
    fn(ctx, dsv, 1u /* D3D11_CLEAR_DEPTH */, depth, 0u);
}

class D3d11Loader {
    HMODULE              mod_    = nullptr;
    PfnD3D11CreateDevice create_ = nullptr;

public:
    D3d11Loader() {
        mod_ = ::LoadLibraryA("d3d11.dll");
        RV2_CHECK(mod_ != nullptr);
        create_ = reinterpret_cast<PfnD3D11CreateDevice>(
            ::GetProcAddress(mod_, "D3D11CreateDevice"));
        RV2_CHECK(create_ != nullptr);
    }

    ~D3d11Loader() {
        if (mod_) ::FreeLibrary(mod_);
    }

    bool create_device(
        uint32_t driver_type,
        Rv2ComPtr<Rv2ID3D11Device>& out_dev,
        Rv2ComPtr<Rv2ID3D11DeviceContext>& out_ctx) const {
        out_dev.reset();
        out_ctx.reset();
        const uint32_t levels[2] = {d3d::kFeatureLevel11_1, d3d::kFeatureLevel11_0};
        uint32_t got_level = 0u;
        const HRESULT hr = create_(
            nullptr, driver_type, nullptr, 0u, levels, 2u,
            kD3d11SdkVersion, out_dev.put(), &got_level, out_ctx.put());
        if (FAILED(hr)) {
            const HRESULT hr2 = create_(
                nullptr, driver_type, nullptr, 0u, &levels[1], 1u,
                kD3d11SdkVersion, out_dev.put(), &got_level, out_ctx.put());
            return SUCCEEDED(hr2);
        }
        return true;
    }
};

template <typename T>
std::vector<T> readback_buffer(
    Rv2ID3D11Device* dev,
    Rv2ID3D11DeviceContext* ctx,
    Rv2ID3D11Buffer* src_buf,
    size_t count) {
    std::vector<T> out(count);
    if (count == 0u) return out;

    const uint32_t bytes = static_cast<uint32_t>(count * sizeof(T));
    Rv2BufferDesc bd{};
    bd.ByteWidth      = bytes;
    bd.Usage          = d3d::kUsageStaging;
    bd.CPUAccessFlags = d3d::kCpuAccessRead;

    Rv2ComPtr<Rv2ID3D11Buffer> staging;
    RV2_CHECK(SUCCEEDED(dev->lpVtbl->CreateBuffer(dev, &bd, nullptr, staging.put())));

    Rv2Box box{0u, 0u, 0u, bytes, 1u, 1u};
    ctx->lpVtbl->CopySubresourceRegion(ctx, staging.get(), 0u, 0u, 0u, 0u, src_buf, 0u, &box);

    Rv2MappedSubresource mapped{};
    RV2_CHECK(SUCCEEDED(ctx->lpVtbl->Map(ctx, staging.get(), 0u, d3d::kMapRead, 0u, &mapped)));
    std::memcpy(out.data(), mapped.pData, bytes);
    ctx->lpVtbl->Unmap(ctx, staging.get(), 0u);
    return out;
}

struct OffscreenTarget {
    uint32_t                            width  = 0u;
    uint32_t                            height = 0u;
    Rv2ComPtr<Rv2ID3D11Texture2D>       color_tex;
    Rv2ComPtr<Rv2ID3D11RenderTargetView> rtv;
    Rv2ComPtr<Rv2ID3D11Texture2D>       depth_tex;
    Rv2ComPtr<Rv2ID3D11DepthStencilView> dsv;
    Rv2ComPtr<Rv2ID3D11Texture2D>       staging_tex;

    void init(Rv2ID3D11Device* dev, uint32_t w, uint32_t h) {
        width  = w;
        height = h;

        Rv2Texture2DDesc cd{};
        cd.Width     = w;
        cd.Height    = h;
        cd.Format    = d3d::kFmtR8G8B8A8Unorm;
        cd.BindFlags = d3d::kBindRenderTarget;
        RV2_CHECK(SUCCEEDED(dev_create_texture2d(dev, cd, nullptr, color_tex)));
        RV2_CHECK(SUCCEEDED(dev_create_rtv(dev, color_tex.get(), rtv)));

        Rv2Texture2DDesc dd{};
        dd.Width     = w;
        dd.Height    = h;
        dd.Format    = d3d::kFmtR32Float; // D32_FLOAT = 40, wait: DXGI_FORMAT_D32_FLOAT = 40!
        dd.Format    = 40u;               // DXGI_FORMAT_D32_FLOAT
        dd.BindFlags = d3d::kBindDepthStencil;
        RV2_CHECK(SUCCEEDED(dev_create_texture2d(dev, dd, nullptr, depth_tex)));
        RV2_CHECK(SUCCEEDED(dev_create_dsv(dev, depth_tex.get(), dsv)));

        Rv2Texture2DDesc sd = cd;
        sd.Usage          = d3d::kUsageStaging;
        sd.BindFlags      = 0u;
        sd.CPUAccessFlags = d3d::kCpuAccessRead;
        RV2_CHECK(SUCCEEDED(dev_create_texture2d(dev, sd, nullptr, staging_tex)));
    }

    void bind_and_clear(Rv2ID3D11DeviceContext* ctx, const float clear_rgba[4]) const {
        Rv2ID3D11RenderTargetView* r = rtv.get();
        ctx->lpVtbl->OMSetRenderTargets(ctx, 1u, &r, dsv.get());
        Rv2Viewport vp{0.0f, 0.0f, static_cast<float>(width), static_cast<float>(height), 0.0f, 1.0f};
        ctx->lpVtbl->RSSetViewports(ctx, 1u, &vp);
        ctx_clear_rtv(ctx, r, clear_rgba);
        ctx_clear_dsv(ctx, dsv.get(), 1.0f);
    }

    void bind_no_clear(Rv2ID3D11DeviceContext* ctx) const {
        Rv2ID3D11RenderTargetView* r = rtv.get();
        ctx->lpVtbl->OMSetRenderTargets(ctx, 1u, &r, dsv.get());
        Rv2Viewport vp{0.0f, 0.0f, static_cast<float>(width), static_cast<float>(height), 0.0f, 1.0f};
        ctx->lpVtbl->RSSetViewports(ctx, 1u, &vp);
    }

    std::vector<uint32_t> read_pixels(Rv2ID3D11DeviceContext* ctx) const {
        ctx->lpVtbl->CopyResource(ctx, staging_tex.get(), color_tex.get());
        Rv2MappedSubresource mapped{};
        RV2_CHECK(SUCCEEDED(ctx->lpVtbl->Map(ctx, staging_tex.get(), 0u, d3d::kMapRead, 0u, &mapped)));
        std::vector<uint32_t> pixels(static_cast<size_t>(width) * height);
        for (uint32_t y = 0u; y < height; ++y) {
            std::memcpy(
                &pixels[static_cast<size_t>(y) * width],
                static_cast<const uint8_t*>(mapped.pData) + static_cast<size_t>(y) * mapped.RowPitch,
                static_cast<size_t>(width) * sizeof(uint32_t));
        }
        ctx->lpVtbl->Unmap(ctx, staging_tex.get(), 0u);
        return pixels;
    }

    void reset() noexcept {
        staging_tex.reset();
        dsv.reset();
        depth_tex.reset();
        rtv.reset();
        color_tex.reset();
    }
};

Rv2GpuCameraCB make_ortho_camera() {
    Rv2GpuCameraCB cam{};
    // Identity world -> clip: [-1, +1] x [-1, +1] x [0, 1]
    cam.view_proj.row[0]   = {1.0f, 0.0f, 0.0f, 0.0f};
    cam.view_proj.row[1]   = {0.0f, 1.0f, 0.0f, 0.0f};
    cam.view_proj.row[2]   = {0.0f, 0.0f, 1.0f, 0.0f};
    cam.view_proj.row[3]   = {0.0f, 0.0f, 0.0f, 1.0f};
    cam.frustum_planes[0]  = { 1.0f,  0.0f,  0.0f, 1.0f};
    cam.frustum_planes[1]  = {-1.0f,  0.0f,  0.0f, 1.0f};
    cam.frustum_planes[2]  = { 0.0f,  1.0f,  0.0f, 1.0f};
    cam.frustum_planes[3]  = { 0.0f, -1.0f,  0.0f, 1.0f};
    cam.frustum_planes[4]  = { 0.0f,  0.0f,  1.0f, 0.0f};
    cam.frustum_planes[5]  = { 0.0f,  0.0f, -1.0f, 1.0f};
    cam.cam_pos_time       = {0.0f, 0.0f, 0.0f, 0.0f};
    cam.cam_right_dt       = {1.0f, 0.0f, 0.0f, 0.016f};
    cam.cam_up_alpha       = {0.0f, 1.0f, 0.0f, 1.0f};
    cam.cam_fwd_far        = {0.0f, 0.0f, 1.0f, 100.0f};
    return cam;
}

// ============================================================================
// Pure-COM Per-Object Reference Balance & Fault-Injection Audit Device
// ============================================================================

struct AuditedChild {
    Rv2IUnknown* obj  = nullptr;
    const char*  kind = "";
};

struct AuditDevice : Rv2ID3D11Device {
    Rv2ID3D11DeviceVtbl       vtbl{};
    Rv2ID3D11Device*          real_dev        = nullptr;
    ULONG                     proxy_refs      = 1u;
    HRESULT                   injected_remove = S_OK;
    std::vector<AuditedChild> children;

    explicit AuditDevice(Rv2ID3D11Device* real) : real_dev(real) {
        vtbl   = *real->lpVtbl;
        lpVtbl = &vtbl;

        vtbl.QueryInterface         = &s_qi;
        vtbl.AddRef                 = &s_add_ref;
        vtbl.Release                = &s_release;
        vtbl.CreateBuffer           = &s_create_buffer;
        vtbl.CreateShaderResourceView  = &s_create_srv;
        vtbl.CreateUnorderedAccessView = &s_create_uav;
        vtbl.CreateVertexShader     = &s_create_vs;
        vtbl.CreatePixelShader      = &s_create_ps;
        vtbl.CreateComputeShader    = &s_create_cs;
        vtbl.CreateBlendState       = &s_create_bs;
        vtbl.CreateDepthStencilState = &s_create_dss;
        vtbl.CreateRasterizerState  = &s_create_rs;
        vtbl.CreateQuery            = &s_create_query;
        vtbl.GetFeatureLevel        = &s_get_fl;
        vtbl.GetDeviceRemovedReason = &s_get_removed;
        vtbl.GetImmediateContext    = &s_get_imm_ctx;
    }

    void track(Rv2IUnknown* p, const char* kind) {
        if (!p) return;
        p->lpVtbl->AddRef(p); // Observer pin (+1 ref)
        children.push_back(AuditedChild{p, kind});
    }

    // Verify every created child object drops to 0 external refs when we release our observer pin!
    // Note: D3D11 ImmediateContext is a singleton owned by ID3D11Device (device holds internal state),
    // whereas every Buffer/SRV/UAV/Shader/State created by Rv2GpuFxEngine must release cleanly!
    size_t verify_and_release_pins(Rv2ID3D11DeviceContext* baseline_ctx) {
        size_t total = children.size();
        for (size_t i = 0u; i < children.size(); ++i) {
            Rv2IUnknown* obj = children[i].obj;
            const ULONG rem = obj->lpVtbl->Release(obj);
            if (obj == reinterpret_cast<Rv2IUnknown*>(baseline_ctx)) {
                // Caller test harness still holds its own 1 baseline ComPtr to ImmediateContext
                if (rem != 1u) {
                    throw std::runtime_error(
                        std::string("ImmediateContext COM ref mismatch: expected 1, got ") +
                        std::to_string(rem));
                }
            } else if (rem != 0u) {
                throw std::runtime_error(
                    std::string("COM leak detected on ") + children[i].kind +
                    " (#" + std::to_string(i) + "), remaining refs=" + std::to_string(rem));
            }
        }
        children.clear();
        return total;
    }

    static AuditDevice* self(void* p) noexcept { return static_cast<AuditDevice*>(p); }

    static HRESULT STDMETHODCALLTYPE s_qi(void* p, const GUID* riid, void** ppv) {
        return self(p)->real_dev->lpVtbl->QueryInterface(self(p)->real_dev, riid, ppv);
    }
    static ULONG STDMETHODCALLTYPE s_add_ref(void* p) {
        return ++self(p)->proxy_refs;
    }
    static ULONG STDMETHODCALLTYPE s_release(void* p) {
        RV2_CHECK(self(p)->proxy_refs > 0u);
        return --self(p)->proxy_refs;
    }
    static HRESULT STDMETHODCALLTYPE s_create_buffer(
        void* p, const Rv2BufferDesc* d, const Rv2SubresourceData* init, Rv2ID3D11Buffer** out) {
        auto* s = self(p);
        const HRESULT hr = s->real_dev->lpVtbl->CreateBuffer(s->real_dev, d, init, out);
        if (SUCCEEDED(hr) && out && *out) s->track(*out, "ID3D11Buffer");
        return hr;
    }
    static HRESULT STDMETHODCALLTYPE s_create_srv(
        void* p, Rv2ID3D11Resource* r, const Rv2SrvDesc* d, Rv2ID3D11ShaderResourceView** out) {
        auto* s = self(p);
        const HRESULT hr = s->real_dev->lpVtbl->CreateShaderResourceView(s->real_dev, r, d, out);
        if (SUCCEEDED(hr) && out && *out) s->track(*out, "ID3D11ShaderResourceView");
        return hr;
    }
    static HRESULT STDMETHODCALLTYPE s_create_uav(
        void* p, Rv2ID3D11Resource* r, const Rv2UavDesc* d, Rv2ID3D11UnorderedAccessView** out) {
        auto* s = self(p);
        const HRESULT hr = s->real_dev->lpVtbl->CreateUnorderedAccessView(s->real_dev, r, d, out);
        if (SUCCEEDED(hr) && out && *out) s->track(*out, "ID3D11UnorderedAccessView");
        return hr;
    }
    static HRESULT STDMETHODCALLTYPE s_create_vs(
        void* p, const void* b, size_t sz, void* cl, Rv2ID3D11VertexShader** out) {
        auto* s = self(p);
        const HRESULT hr = s->real_dev->lpVtbl->CreateVertexShader(s->real_dev, b, sz, cl, out);
        if (SUCCEEDED(hr) && out && *out) s->track(*out, "ID3D11VertexShader");
        return hr;
    }
    static HRESULT STDMETHODCALLTYPE s_create_ps(
        void* p, const void* b, size_t sz, void* cl, Rv2ID3D11PixelShader** out) {
        auto* s = self(p);
        const HRESULT hr = s->real_dev->lpVtbl->CreatePixelShader(s->real_dev, b, sz, cl, out);
        if (SUCCEEDED(hr) && out && *out) s->track(*out, "ID3D11PixelShader");
        return hr;
    }
    static HRESULT STDMETHODCALLTYPE s_create_cs(
        void* p, const void* b, size_t sz, void* cl, Rv2ID3D11ComputeShader** out) {
        auto* s = self(p);
        const HRESULT hr = s->real_dev->lpVtbl->CreateComputeShader(s->real_dev, b, sz, cl, out);
        if (SUCCEEDED(hr) && out && *out) s->track(*out, "ID3D11ComputeShader");
        return hr;
    }
    static HRESULT STDMETHODCALLTYPE s_create_bs(
        void* p, const Rv2BlendDesc* d, Rv2ID3D11BlendState** out) {
        auto* s = self(p);
        const HRESULT hr = s->real_dev->lpVtbl->CreateBlendState(s->real_dev, d, out);
        if (SUCCEEDED(hr) && out && *out) s->track(*out, "ID3D11BlendState");
        return hr;
    }
    static HRESULT STDMETHODCALLTYPE s_create_dss(
        void* p, const Rv2DepthStencilDesc* d, Rv2ID3D11DepthStencilState** out) {
        auto* s = self(p);
        const HRESULT hr = s->real_dev->lpVtbl->CreateDepthStencilState(s->real_dev, d, out);
        if (SUCCEEDED(hr) && out && *out) s->track(*out, "ID3D11DepthStencilState");
        return hr;
    }
    static HRESULT STDMETHODCALLTYPE s_create_rs(
        void* p, const Rv2RasterizerDesc* d, Rv2ID3D11RasterizerState** out) {
        auto* s = self(p);
        const HRESULT hr = s->real_dev->lpVtbl->CreateRasterizerState(s->real_dev, d, out);
        if (SUCCEEDED(hr) && out && *out) s->track(*out, "ID3D11RasterizerState");
        return hr;
    }
    static HRESULT STDMETHODCALLTYPE s_create_query(
        void* p, const Rv2QueryDesc* d, Rv2ID3D11Query** out) {
        auto* s = self(p);
        const HRESULT hr = s->real_dev->lpVtbl->CreateQuery(s->real_dev, d, out);
        if (SUCCEEDED(hr) && out && *out) s->track(*out, "ID3D11Query");
        return hr;
    }
    static uint32_t STDMETHODCALLTYPE s_get_fl(void* p) {
        return self(p)->real_dev->lpVtbl->GetFeatureLevel(self(p)->real_dev);
    }
    static HRESULT STDMETHODCALLTYPE s_get_removed(void* p) {
        auto* s = self(p);
        if (FAILED(s->injected_remove)) return s->injected_remove;
        return s->real_dev->lpVtbl->GetDeviceRemovedReason(s->real_dev);
    }
    static void STDMETHODCALLTYPE s_get_imm_ctx(void* p, Rv2ID3D11DeviceContext** out) {
        auto* s = self(p);
        s->real_dev->lpVtbl->GetImmediateContext(s->real_dev, out);
        if (out && *out) s->track(reinterpret_cast<Rv2IUnknown*>(*out), "ID3D11DeviceContext");
    }
};

// ============================================================================
// Suite 1: Deterministic O(1) CPU Emitter Drain & RNG Zero-Drift Verification
// ============================================================================

struct MockParticle92B {
    float age_s      = 0.0f;
    float lifetime_s = 0.0f;
};

struct MockPrivatePrng {
    uint64_t state = 0x853C49E6748FEA9BULL;

    uint32_t next_u32() noexcept {
        uint64_t old = state;
        state = old * 6364136223846793005ULL + 1442695040888963407ULL;
        uint32_t xsh = static_cast<uint32_t>(((old >> 18u) ^ old) >> 27u);
        uint32_t rot = static_cast<uint32_t>(old >> 59u);
        return (xsh >> rot) | (xsh << ((32u - rot) & 31u));
    }

    float next_float(float lo, float hi) noexcept {
        const float t = static_cast<float>(next_u32() >> 8u) * (1.0f / 16777216.0f);
        return lo + (hi - lo) * t;
    }
};

void test_cpu_emitter_drain_and_rng_zero_drift() {
    constexpr uint32_t kNumEmitters = 8u;
    constexpr uint32_t kStopSpawnFrame = 160u;

    // Reference path: full CPU Section A (92B scan) + Section B (SpawnParticles RNG)
    MockPrivatePrng ref_sys_rng{};
    std::array<std::vector<MockParticle92B>, kNumEmitters> ref_p92{};
    bool ref_sys_alive = true;
    uint32_t ref_reclaim_frame = 0xFFFFFFFFu;

    // GPUFX Cutover path: O(1) Rv2EmitterDrainTracker (skips Section A & C) + Section B
    MockPrivatePrng cut_sys_rng{};
    Rv2EmitterDrainTracker tracker(64u);
    Rv2SpscRing<Rv2ParticleSpawnEvent, 4096> spawn_ring;
    std::vector<Rv2ParticleSpawnEvent> drained;
    bool cut_sys_alive = true;
    uint32_t cut_reclaim_frame = 0xFFFFFFFFu;
    const std::array<uint32_t, kNumEmitters> slots = {0u, 1u, 2u, 3u, 4u, 5u, 6u, 7u};

    for (uint32_t frame = 0u; frame < 600u; ++frame) {
        // Inject a 25-frame pause window (`dt_eff = 0.0f`) mid-flight
        const bool paused = (frame >= 90u && frame < 115u);
        const float dt_eff = paused ? 0.0f : 0.016f;
        const bool emitting = (frame < kStopSpawnFrame);

        // 1. Reference Clausewitz update order k = 0 .. kNumEmitters - 1
        if (ref_sys_alive) {
            if (dt_eff > 0.0f) {
                for (uint32_t k = 0u; k < kNumEmitters; ++k) {
                    // Section A: scan & expire (0 RNG)
                    auto& arr = ref_p92[k];
                    size_t w = 0u;
                    for (size_t i = 0u; i < arr.size(); ++i) {
                        arr[i].age_s += dt_eff;
                        if (arr[i].age_s < arr[i].lifetime_s) {
                            arr[w++] = arr[i];
                        }
                    }
                    arr.resize(w);

                    // Section B: SpawnParticles (sole consumer of [sys+0x20] RNG)
                    if (emitting) {
                        const uint32_t n_spawn = 1u + (ref_sys_rng.next_u32() % 4u);
                        for (uint32_t s = 0u; s < n_spawn; ++s) {
                            const float life = ref_sys_rng.next_float(0.20f, 1.40f + 0.1f * static_cast<float>(k));
                            (void)ref_sys_rng.next_float(-1.0f, 1.0f); // pos/vel draws
                            arr.push_back(MockParticle92B{0.0f, life});
                        }
                    }
                }
            }
            if (!emitting) {
                bool any_alive = false;
                for (uint32_t k = 0u; k < kNumEmitters; ++k) {
                    if (!ref_p92[k].empty()) any_alive = true;
                }
                if (!any_alive) {
                    ref_sys_alive = false;
                    ref_reclaim_frame = frame;
                }
            }
        }

        // 2. GPUFX Cutover update order k = 0 .. kNumEmitters - 1
        if (cut_sys_alive) {
            if (dt_eff > 0.0f) {
                for (uint32_t k = 0u; k < kNumEmitters; ++k) {
                    // Section A replaced by O(1) tracker
                    (void)tracker.advance_before_spawn(slots[k], dt_eff);

                    // Section B preserved 1:1 -> pushes 64B Rv2ParticleSpawnEvent
                    if (emitting) {
                        const uint32_t n_spawn = 1u + (cut_sys_rng.next_u32() % 4u);
                        float batch_max_life = 0.0f;
                        for (uint32_t s = 0u; s < n_spawn; ++s) {
                            const float life = cut_sys_rng.next_float(0.20f, 1.40f + 0.1f * static_cast<float>(k));
                            const float vx   = cut_sys_rng.next_float(-1.0f, 1.0f);
                            batch_max_life = std::max(batch_max_life, life);

                            Rv2ParticleSpawnEvent ev{};
                            ev.pos_size       = {0.0f, 0.0f, 0.5f, 0.05f};
                            ev.vel_rot        = {vx, 0.0f, 0.0f, 0.0f};
                            ev.color_rgba     = {1.0f, 1.0f, 1.0f, 1.0f};
                            ev.lifetime_s     = life;
                            ev.blend_group_id = rv2_pack_emitter_blend(static_cast<uint16_t>(slots[k]), 0u);
                            RV2_CHECK(spawn_ring.try_push(ev));
                        }
                        (void)tracker.record_spawn(slots[k], batch_max_life, n_spawn);
                    }
                }
            } else {
                // Paused: advance_before_spawn(0.0f) must preserve exact alive counts
                const uint64_t before_pause = tracker.total_logical_alive();
                for (uint32_t k = 0u; k < kNumEmitters; ++k) {
                    (void)tracker.advance_before_spawn(slots[k], 0.0f);
                }
                RV2_CHECK(tracker.total_logical_alive() == before_pause);
            }

            drained.clear();
            (void)spawn_ring.drain_into(drained);

            if (tracker.can_reclaim_system(slots.data(), slots.size(), !emitting)) {
                cut_sys_alive = false;
                cut_reclaim_frame = frame;
            }
        }

        // Bit-exact [sys+0x20] RNG parity after EVERY single frame!
        RV2_CHECK(ref_sys_rng.state == cut_sys_rng.state);
    }

    RV2_CHECK(!ref_sys_alive && !cut_sys_alive);
    // Float32 iterative sum vs float64 expiry agrees within <= 1 frame and never reclaims early
    RV2_CHECK(cut_reclaim_frame >= ref_reclaim_frame);
    RV2_CHECK((cut_reclaim_frame - ref_reclaim_frame) <= 1u);

    // Overflow ring test (> 64 simultaneous cohorts on 1 emitter)
    tracker.reset_all(42u);
    RV2_CHECK(tracker.scene_gen() == 42u && tracker.total_logical_alive() == 0u);
    for (uint32_t i = 1u; i <= 200u; ++i) {
        (void)tracker.advance_before_spawn(0u, 0.005f);
        (void)tracker.record_spawn(0u, 2.0f, 3u);
    }
    RV2_CHECK(tracker.logical_alive(0u) > 0u);
    for (uint32_t i = 0u; i < 405u; ++i) {
        (void)tracker.advance_before_spawn(0u, 0.005f);
    }
    RV2_CHECK(tracker.logical_alive(0u) == 0u);
    std::printf("[PASS] CPU O(1) Rv2EmitterDrainTracker & RNG zero-drift (reclaim ref=%u cut=%u)\n",
                ref_reclaim_frame, cut_reclaim_frame);
}

// ============================================================================
// Suite 2: Full GPU Functional, Blending Parity, 1.57M Capacity & COM Audit
//          (Executed on BOTH RTX 4080 Hardware AND Microsoft WARP!)
// ============================================================================

uint8_t float_to_unorm8(float v) noexcept {
    const float c = std::clamp(v, 0.0f, 1.0f);
    return static_cast<uint8_t>(std::lround(c * 255.0f));
}

void blend_cpu_reference(float dst[4], const Rv2Float4& src, uint32_t blend_mode) noexcept {
    const float sr = std::clamp(src.x, 0.0f, 1.0f);
    const float sg = std::clamp(src.y, 0.0f, 1.0f);
    const float sb = std::clamp(src.z, 0.0f, 1.0f);
    const float sa = std::clamp(src.w, 0.0f, 1.0f);

    if (blend_mode == kRv2BlendAlpha) {
        dst[0] = std::clamp(sr * sa + dst[0] * (1.0f - sa), 0.0f, 1.0f);
        dst[1] = std::clamp(sg * sa + dst[1] * (1.0f - sa), 0.0f, 1.0f);
        dst[2] = std::clamp(sb * sa + dst[2] * (1.0f - sa), 0.0f, 1.0f);
        dst[3] = std::clamp(sa + dst[3] * (1.0f - sa), 0.0f, 1.0f);
    } else if (blend_mode == kRv2BlendAdditive) {
        dst[0] = std::clamp(sr * sa + dst[0], 0.0f, 1.0f);
        dst[1] = std::clamp(sg * sa + dst[1], 0.0f, 1.0f);
        dst[2] = std::clamp(sb * sa + dst[2], 0.0f, 1.0f);
    } else if (blend_mode == kRv2BlendPremult) {
        dst[0] = std::clamp(sr + dst[0] * (1.0f - sa), 0.0f, 1.0f);
        dst[1] = std::clamp(sg + dst[1] * (1.0f - sa), 0.0f, 1.0f);
        dst[2] = std::clamp(sb + dst[2] * (1.0f - sa), 0.0f, 1.0f);
        dst[3] = std::clamp(sa + dst[3] * (1.0f - sa), 0.0f, 1.0f);
    }
}

bool run_gpu_functional_suite(const D3d11Loader& loader, uint32_t driver_type, const char* tag) {
    Rv2ComPtr<Rv2ID3D11Device>        dev;
    Rv2ComPtr<Rv2ID3D11DeviceContext> ctx;
    RV2_CHECK(loader.create_device(driver_type, dev, ctx));
    DXGI_ADAPTER_DESC1 desc{};
    RV2_CHECK(rv2_test::describe_adapter(dev.get(), desc));
    if (driver_type == kDriverTypeHardware && rv2_test::is_software(desc)) {
        std::puts("[DRIVER] Default adapter is software. Hardware timing requires a physical GPU.");
        return false;
    }

    Rv2Config cfg{};
    cfg.enable           = true;
    cfg.gpu_fx           = true;
    cfg.max_particles    = kDefaultMaxParticles; // Full 1,572,864 pool!
    cfg.max_spawn_events = kDefaultMaxSpawnEvents;
    cfg.max_emitters     = 4096u;

    // ------------------------------------------------------------------------
    // 2A. Physics, Forces, Drag, Local vs World Emitter, Curves, Bursts & Expiry
    // ------------------------------------------------------------------------
    {
        Rv2FallbackLatch latch{};
        Rv2GpuFxEngine engine;
        RV2_CHECK(engine.init(dev.get(), cfg, &latch));
        RV2_CHECK(engine.particle_capacity() == 1572864u);

        // Emitter 0: world-space with gravity, linear drag, spin, and size/alpha curve
        // Emitter 1: local-space attached to a moving ship
        std::array<Rv2GpuEmitterParams, 2> emitters{};
        emitters[0].emitter_slot     = 0u;
        emitters[0].world_pos_drag   = {0.0f, 0.0f, 0.0f, 2.0f}; // drag = 2.0
        emitters[0].force_accel_spin = {0.0f, -4.0f, 0.0f, 1.5f}; // ay = -4, spin = +1.5 rad/s
        emitters[0].size_alpha_curve = {1.0f, 3.0f, 0.25f, 0.25f};
        emitters[0].flags            = kRv2EmitterFlagWorldSpace | kRv2EmitterFlagAlive;

        emitters[1].emitter_slot     = 1u;
        emitters[1].world_pos_drag   = {10.0f, 0.0f, 0.0f, 0.0f}; // local-space ship at x=10
        emitters[1].force_accel_spin = {0.0f, 0.0f, 0.0f, 0.0f};
        emitters[1].size_alpha_curve = {1.0f, 1.0f, 0.0f, 0.0f};
        emitters[1].flags            = kRv2EmitterFlagAlive; // bit0 == 0 => local-space!

        Rv2SpscRing<Rv2ParticleSpawnEvent, 1024> ring;
        Rv2ParticleSpawnEvent p0{};
        p0.pos_size       = {1.0f, 2.0f, 0.5f, 0.2f};
        p0.vel_rot        = {3.0f, 1.0f, 0.0f, 0.25f};
        p0.color_rgba     = {0.8f, 0.4f, 0.2f, 0.8f};
        p0.lifetime_s     = 1.0f;
        p0.blend_group_id = rv2_pack_emitter_blend(0u, kRv2BlendAlpha);
        RV2_CHECK(ring.try_push(p0));

        Rv2ParticleSpawnEvent p1{};
        p1.pos_size       = {10.0f, 5.0f, 0.5f, 0.1f};
        p1.vel_rot        = {0.0f, 0.0f, 0.0f, 0.0f};
        p1.color_rgba     = {0.2f, 0.9f, 0.5f, 1.0f};
        p1.lifetime_s     = 0.30f; // short-lived (expires first)
        p1.blend_group_id = rv2_pack_emitter_blend(1u, kRv2BlendAlpha);
        RV2_CHECK(ring.try_push(p1));

        // Frame 1: Spawn (dt = 0 on new births; emitters[1] records initial pos x=10)
        Rv2SceneSnapshot snap{};
        snap.gen.scene_gen    = 1u;
        snap.clock.dt_real    = 0.10f;
        snap.camera           = make_ortho_camera();
        snap.camera.frame_seq = 1u;
        snap.emitters.assign(emitters.begin(), emitters.end());

        RV2_CHECK(engine.step_from_snapshot_and_ring(snap, ring) == Rv2GpuFxStatus::Ok);
        auto cnt1 = readback_buffer<uint32_t>(dev.get(), ctx.get(), engine.active_counters_buffer(), 5u);
        RV2_CHECK(cnt1[2] == 2u && cnt1[4] == 0u);

        // Frame 2: Move local-space emitter 1 by +2.5 along X, advance dt = 0.10s
        snap.emitters[1].world_pos_drag.x = 12.5f;
        snap.camera.frame_seq = 2u;
        RV2_CHECK(engine.step_from_snapshot_and_ring(snap, ring) == Rv2GpuFxStatus::Ok);

        auto live2 = readback_buffer<Rv2GpuParticle>(dev.get(), ctx.get(), engine.active_particle_buffer(), 2u);
        // Verify CPU reference math for p0 (world space, drag=2, ay=-4, spin=1.5, t=0.1/1.0=0.10)
        const float dt = 0.10f;
        const float vx_ref = 3.0f / (1.0f + 2.0f * dt);
        const float vy_ref = (1.0f - 4.0f * dt) / (1.0f + 2.0f * dt);
        const float px_ref = 1.0f + vx_ref * dt;
        const float py_ref = 2.0f + vy_ref * dt;
        const float rot_ref = 0.25f + 1.5f * dt;
        const float size_ref = 0.2f * (1.0f + (3.0f - 1.0f) * 0.10f);
        const float alpha_ref = 0.8f * (0.10f / 0.25f); // fade_in_frac = 0.25

        RV2_CHECK(std::abs(live2[0].age_s - 0.10f) < 1e-5f);
        RV2_CHECK(std::abs(live2[0].pos_size.x - px_ref) < 1e-5f);
        RV2_CHECK(std::abs(live2[0].pos_size.y - py_ref) < 1e-5f);
        RV2_CHECK(std::abs(live2[0].pos_size.w - size_ref) < 1e-5f);
        RV2_CHECK(std::abs(live2[0].vel_rot.w - rot_ref) < 1e-5f);
        RV2_CHECK(std::abs(live2[0].color_rgba.w - alpha_ref) < 1e-5f);

        // Verify local-space emitter 1 shifted particle 1 by +2.5 along X while particle 0 did NOT shift!
        RV2_CHECK(std::abs(live2[1].pos_size.x - 12.5f) < 1e-5f);
        RV2_CHECK(std::abs(live2[1].pos_size.y - 5.0f) < 1e-5f);

        // Frame 3 (Pause dt=0 / is_paused=true for 10 frames while orbiting camera -Z):
        // Zero particles may age or move, while camera depth re-sorts cleanly!
        snap.clock.is_paused = 1u;
        for (uint32_t pf = 0u; pf < 10u; ++pf) {
            snap.camera.frame_seq = 3u + pf;
            snap.camera.cam_fwd_far = {0.0f, 0.0f, -1.0f, 100.0f};
            RV2_CHECK(engine.step_from_snapshot_and_ring(snap, ring) == Rv2GpuFxStatus::Ok);
        }
        auto live_paused = readback_buffer<Rv2GpuParticle>(dev.get(), ctx.get(), engine.active_particle_buffer(), 2u);
        RV2_CHECK(std::memcmp(live2.data(), live_paused.data(), 2u * sizeof(Rv2GpuParticle)) == 0);

        // Frame 4: Unpause and advance dt = 0.25s => p1 (age 0.35 >= 0.30) expires, p0 (age 0.35 < 1.0) survives!
        snap.clock.is_paused  = 0u;
        snap.clock.dt_real    = 0.25f;
        snap.camera.frame_seq = 20u;
        RV2_CHECK(engine.step_from_snapshot_and_ring(snap, ring) == Rv2GpuFxStatus::Ok);
        auto cnt4 = readback_buffer<uint32_t>(dev.get(), ctx.get(), engine.active_counters_buffer(), 5u);
        RV2_CHECK(cnt4[2] == 1u);

        // Test GPU burst_count > 1 expansion (2 events x 32 burst = 64 deterministic sub-particles)
        Rv2ParticleSpawnEvent burst_ev{};
        burst_ev.pos_size       = {0.0f, 0.0f, 0.5f, 0.02f};
        burst_ev.vel_rot        = {0.0f, 1.0f, 0.0f, 0.0f};
        burst_ev.color_rgba     = {1.0f, 0.5f, 0.1f, 0.9f};
        burst_ev.lifetime_s     = 2.0f;
        burst_ev.blend_group_id = rv2_pack_emitter_blend(0u, kRv2BlendAdditive);
        burst_ev.burst_count    = 32u;
        burst_ev.seed_and_flags = 0x12345678u;
        RV2_CHECK(ring.try_push(burst_ev));
        burst_ev.seed_and_flags = 0x87654321u;
        RV2_CHECK(ring.try_push(burst_ev));

        snap.clock.dt_real    = 0.016f;
        snap.camera.frame_seq = 21u;
        RV2_CHECK(engine.step_from_snapshot_and_ring(snap, ring) == Rv2GpuFxStatus::Ok);
        auto cnt5 = readback_buffer<uint32_t>(dev.get(), ctx.get(), engine.active_counters_buffer(), 5u);
        RV2_CHECK(cnt5[2] == 65u); // 1 surviving + 64 burst sub-particles
    }

    // ------------------------------------------------------------------------
    // 2B. Equal-Depth Deterministic Serial Tie-Break & Multi-Group Radix Sort
    // ------------------------------------------------------------------------
    {
        Rv2GpuFxEngine engine;
        RV2_CHECK(engine.init(dev.get(), cfg));

        constexpr uint32_t kSortN = 8192u;
        std::vector<Rv2ParticleSpawnEvent> events(kSortN);
        const uint16_t groups[4] = {0u, 1u, 2u, 7u};
        const float depth_buckets[8] = {-25.5f, -0.0f, +0.0f, 0.25f, 0.25f, 1.5f, 42.0f, 42.0f};

        for (uint32_t i = 0u; i < kSortN; ++i) {
            auto& ev = events[i];
            const float z = depth_buckets[(i * 13u + 5u) & 7u];
            const uint16_t g = groups[(i * 7u + 3u) & 3u];
            ev.pos_size       = {0.0f, 0.0f, z, 0.01f};
            ev.vel_rot        = {0.0f, 0.0f, 0.0f, 0.0f};
            ev.color_rgba     = {1.0f, 1.0f, 1.0f, 1.0f};
            ev.lifetime_s     = 5.0f;
            ev.blend_group_id = rv2_pack_emitter_blend(0u, g);
        }

        Rv2GpuFxFrameInput in{};
        in.scene_gen         = 10u;
        in.frame_seq         = 1u;
        in.dt_real           = 0.016f;
        in.camera            = make_ortho_camera();
        in.spawn_events      = events.data();
        in.spawn_event_count = events.size();
        RV2_CHECK(engine.step_frame(in) == Rv2GpuFxStatus::Ok);

        auto keys = readback_buffer<Rv2GpuParticleSortKey>(
            dev.get(), ctx.get(), engine.active_sorted_keys_buffer(), kSortN);
        std::vector<bool> seen(kSortN, false);

        for (uint32_t i = 0u; i < kSortN; ++i) {
            const auto& k = keys[i];
            RV2_CHECK(k.particle_index < kSortN && !seen[k.particle_index]);
            seen[k.particle_index] = true;

            if (i > 0u) {
                const auto& prev = keys[i - 1u];
                RV2_CHECK(prev.blend_group_id <= k.blend_group_id);
                if (prev.blend_group_id == k.blend_group_id) {
                    const float d0 = (prev.cam_depth == 0.0f) ? 0.0f : prev.cam_depth;
                    const float d1 = (k.cam_depth == 0.0f) ? 0.0f : k.cam_depth;
                    RV2_CHECK(d0 > d1 || (d0 == d1 && prev.serial < k.serial));
                }
            }
        }

        auto idx_args = readback_buffer<Rv2DrawIndexedInstancedArgs>(
            dev.get(), ctx.get(), engine.indexed_indirect_args_buffer(), 10u);
        auto inst_args = readback_buffer<Rv2DrawInstancedArgs>(
            dev.get(), ctx.get(), engine.instanced_indirect_args_buffer(), 10u);

        uint32_t sum_idx = 0u;
        uint32_t sum_inst = 0u;
        for (uint16_t g : groups) {
            RV2_CHECK(idx_args[g].index_count_per_instance == 6u);
            RV2_CHECK(idx_args[g].instance_count == kSortN / 4u);
            RV2_CHECK(inst_args[g].vertex_count_per_instance == 6u);
            RV2_CHECK(inst_args[g].instance_count == kSortN / 4u);
            RV2_CHECK(idx_args[g].start_instance_location == inst_args[g].start_instance_location);
            sum_idx  += idx_args[g].instance_count;
            sum_inst += inst_args[g].instance_count;
        }
        RV2_CHECK(sum_idx == kSortN && sum_inst == kSortN);
    }

    // ------------------------------------------------------------------------
    // 2C. Transparent Blending Pixel Parity vs CPU Software Compositor
    //     (Alpha + Additive + Premult, IndexedIndirect vs InstancedIndirect vs
    //      DeferredContext CommandList, Rv2SavedContextState, and Batched Trails)
    // ------------------------------------------------------------------------
    {
        OffscreenTarget rt;
        rt.init(dev.get(), 128u, 128u);

        Rv2GpuFxEngine engine;
        RV2_CHECK(engine.init(dev.get(), cfg));

        // Left column (x=-0.5): Group 0 Alpha blend — back red (z=0.8) under front blue (z=0.3)
        // Center column (x=0.0): Group 1 Additive blend — equal-depth green + red (z=0.5)
        // Right column (x=+0.5): Group 2 Premultiplied blend — premult cyan over dark bg
        std::vector<Rv2ParticleSpawnEvent> quads;
        auto push_quad = [&](float x, float y, float z, float half_ext,
                             Rv2Float4 col, uint16_t grp) {
            Rv2ParticleSpawnEvent ev{};
            ev.pos_size       = {x, y, z, half_ext};
            ev.vel_rot        = {0.0f, 0.0f, 0.0f, 0.0f};
            ev.color_rgba     = col;
            ev.lifetime_s     = 10.0f;
            ev.blend_group_id = rv2_pack_emitter_blend(0u, grp);
            quads.push_back(ev);
        };

        // Intentionally push front before back to prove GPU depth sort reverses them back-to-front!
        push_quad(-0.5f, 0.0f, 0.30f, 0.18f, {0.0f, 0.25f, 1.0f, 0.50f}, kRv2BlendAlpha);    // front
        push_quad(-0.5f, 0.0f, 0.80f, 0.18f, {1.0f, 0.0f,  0.0f, 0.75f}, kRv2BlendAlpha);    // back
        push_quad( 0.0f, 0.0f, 0.50f, 0.18f, {0.8f, 0.2f,  0.1f, 0.50f}, kRv2BlendAdditive); // additive 1
        push_quad( 0.0f, 0.0f, 0.50f, 0.18f, {0.1f, 0.7f,  0.3f, 0.60f}, kRv2BlendAdditive); // additive 2 (equal depth)
        push_quad( 0.5f, 0.0f, 0.40f, 0.18f, {0.1f, 0.4f,  0.5f, 0.50f}, kRv2BlendPremult);  // premult

        Rv2GpuFxFrameInput in{};
        in.scene_gen         = 20u;
        in.frame_seq         = 1u;
        in.dt_real           = 0.016f;
        in.camera            = make_ortho_camera();
        in.spawn_events      = quads.data();
        in.spawn_event_count = quads.size();

        // Bind a sentinel VB & topology before preserve_context_state=true to verify exact state restoration
        Rv2BufferDesc sent_bd{16u, d3d::kUsageImmutable, d3d::kBindVertexBuffer, 0u, 0u, 0u};
        const uint32_t sent_init[4] = {1u, 2u, 3u, 4u};
        Rv2SubresourceData sent_sd{sent_init, 0u, 0u};
        Rv2ComPtr<Rv2ID3D11Buffer> sentinel_vb;
        RV2_CHECK(SUCCEEDED(dev->lpVtbl->CreateBuffer(dev.get(), &sent_bd, &sent_sd, sentinel_vb.put())));
        Rv2ID3D11Buffer* raw_sent_vb = sentinel_vb.get();
        const uint32_t sent_stride = 16u, sent_off = 0u;
        ctx->lpVtbl->IASetVertexBuffers(ctx.get(), 0u, 1u, &raw_sent_vb, &sent_stride, &sent_off);
        ctx->lpVtbl->IASetPrimitiveTopology(ctx.get(), d3d::kTopoTriangleStrip);

        RV2_CHECK(engine.step_frame(in, nullptr, /*preserve_context_state=*/true) == Rv2GpuFxStatus::Ok);

        const float bg[4] = {0.10f, 0.15f, 0.20f, 1.0f};
        rt.bind_and_clear(ctx.get(), bg);
        RV2_CHECK(engine.record_draws(ctx.get(), Rv2GpuFxDrawMode::IndexedIndirect, /*preserve_context_state=*/true));

        // Verify sentinel IA bindings were 100% preserved
        Rv2ComPtr<Rv2ID3D11Buffer> check_vb;
        uint32_t check_stride = 0u, check_off = 0u, check_topo = 0u;
        ctx->lpVtbl->IAGetVertexBuffers(ctx.get(), 0u, 1u, check_vb.put(), &check_stride, &check_off);
        ctx->lpVtbl->IAGetPrimitiveTopology(ctx.get(), &check_topo);
        RV2_CHECK(check_vb.get() == sentinel_vb.get() && check_stride == 16u && check_topo == d3d::kTopoTriangleStrip);
        check_vb.reset();

        const auto px_indexed = rt.read_pixels(ctx.get());

        // Compare sample centers against exact C++ software reference compositor (<= 1 LSB tolerance)
        auto check_sample = [&](uint32_t px_x, uint32_t px_y, const float expected[4]) {
            const uint32_t got = px_indexed[static_cast<size_t>(px_y) * 128u + px_x];
            const int r = static_cast<int>((got >>  0u) & 0xFFu);
            const int g = static_cast<int>((got >>  8u) & 0xFFu);
            const int b = static_cast<int>((got >> 16u) & 0xFFu);
            const int a = static_cast<int>((got >> 24u) & 0xFFu);
            const int er = float_to_unorm8(expected[0]);
            const int eg = float_to_unorm8(expected[1]);
            const int eb = float_to_unorm8(expected[2]);
            const int ea = float_to_unorm8(expected[3]);
            RV2_CHECK(std::abs(r - er) <= 1 && std::abs(g - eg) <= 1 &&
                      std::abs(b - eb) <= 1 && std::abs(a - ea) <= 1);
        };

        // Background untouched pixel (4, 4)
        check_sample(4u, 4u, bg);

        // Left column center: NDC x=-0.5 => pixel x = (-0.5*0.5+0.5)*128 = 32, y = 64
        float ref_left[4] = {bg[0], bg[1], bg[2], bg[3]};
        blend_cpu_reference(ref_left, quads[1].color_rgba, kRv2BlendAlpha); // back z=0.80 first!
        blend_cpu_reference(ref_left, quads[0].color_rgba, kRv2BlendAlpha); // front z=0.30 second!
        check_sample(32u, 64u, ref_left);

        // Center column: NDC x=0.0 => pixel x = 64, y = 64
        float ref_mid[4] = {bg[0], bg[1], bg[2], bg[3]};
        blend_cpu_reference(ref_mid, quads[2].color_rgba, kRv2BlendAdditive);
        blend_cpu_reference(ref_mid, quads[3].color_rgba, kRv2BlendAdditive);
        check_sample(64u, 64u, ref_mid);

        // Right column: NDC x=+0.5 => pixel x = 96, y = 64
        float ref_right[4] = {bg[0], bg[1], bg[2], bg[3]};
        blend_cpu_reference(ref_right, quads[4].color_rgba, kRv2BlendPremult);
        check_sample(96u, 64u, ref_right);

        // Re-render via DrawInstancedIndirect (zero IB!) and verify 100% bit-exact pixel parity!
        rt.bind_and_clear(ctx.get(), bg);
        RV2_CHECK(engine.record_draws(ctx.get(), Rv2GpuFxDrawMode::InstancedIndirect));
        const auto px_instanced = rt.read_pixels(ctx.get());
        RV2_CHECK(px_indexed == px_instanced);

        // Re-render via ID3D11DeferredContext -> FinishCommandList -> ExecuteCommandList!
        Rv2ComPtr<Rv2ID3D11DeviceContext> def_ctx;
        if (SUCCEEDED(dev->lpVtbl->CreateDeferredContext(dev.get(), 0u, def_ctx.put())) && def_ctx) {
            rt.bind_and_clear(ctx.get(), bg);
            rt.bind_no_clear(def_ctx.get());
            RV2_CHECK(engine.record_draws(def_ctx.get(), Rv2GpuFxDrawMode::IndexedIndirect));
            Rv2ComPtr<Rv2ID3D11CommandList> cmd_list;
            RV2_CHECK(SUCCEEDED(def_ctx->lpVtbl->FinishCommandList(def_ctx.get(), 0, cmd_list.put())));
            ctx->lpVtbl->ExecuteCommandList(ctx.get(), cmd_list.get(), 0);
            const auto px_deferred = rt.read_pixels(ctx.get());
            RV2_CHECK(px_indexed == px_deferred);
        }

        // Test batched ship trail ribbon (`Rv2GpuTrailVertex`) rendering
        rt.bind_and_clear(ctx.get(), bg);
        const uint32_t packed_orange = 0x802080FFu; // R=255, G=128, B=32, A=128
        float packed_bits = 0.0f;
        std::memcpy(&packed_bits, &packed_orange, sizeof(float));
        const std::array<Rv2GpuTrailVertex, 6> trail_quad = {{
            {{-0.2f, -0.2f, 0.5f, 0.2f}, {0.0f, 1.0f, packed_bits, 1.0f}},
            {{-0.2f,  0.2f, 0.5f, 0.2f}, {0.0f, 0.0f, packed_bits, 1.0f}},
            {{ 0.2f, -0.2f, 0.5f, 0.2f}, {1.0f, 1.0f, packed_bits, 1.0f}},
            {{ 0.2f, -0.2f, 0.5f, 0.2f}, {1.0f, 1.0f, packed_bits, 1.0f}},
            {{-0.2f,  0.2f, 0.5f, 0.2f}, {0.0f, 0.0f, packed_bits, 1.0f}},
            {{ 0.2f,  0.2f, 0.5f, 0.2f}, {1.0f, 0.0f, packed_bits, 1.0f}},
        }};
        RV2_CHECK(engine.upload_trail_vertices(trail_quad.data(), static_cast<uint32_t>(trail_quad.size())));
        RV2_CHECK(engine.record_trail_draws(ctx.get(), kRv2BlendAdditive));
        const auto px_trail = rt.read_pixels(ctx.get());
        RV2_CHECK(px_trail[64u * 128u + 64u] != px_trail[4u * 128u + 4u]);
    }

    // ------------------------------------------------------------------------
    // 2D. Full-Capacity `1,572,864` Particles Stress (Zero Crash, Zero Missing Draws)
    // ------------------------------------------------------------------------
    {
        OffscreenTarget rt;
        rt.init(dev.get(), 256u, 256u);

        Rv2GpuFxEngine engine;
        RV2_CHECK(engine.init(dev.get(), cfg));
        RV2_CHECK(engine.particle_capacity() == 1572864u);

        constexpr uint32_t kBatch = 65536u;
        constexpr uint32_t kBatches = 24u; // 24 * 65,536 = 1,572,864 exact 100% pool fill!
        std::vector<Rv2ParticleSpawnEvent> batch(kBatch);

        Rv2GpuFxFrameInput in{};
        in.scene_gen = 99u;
        in.dt_real   = 0.005f;
        in.camera    = make_ortho_camera();

        for (uint32_t b = 0u; b < kBatches; ++b) {
            for (uint32_t i = 0u; i < kBatch; ++i) {
                const uint32_t gid = b * kBatch + i;
                auto& ev = batch[i];
                ev.pos_size = {
                    (static_cast<float>(gid & 511u) / 256.0f) - 1.0f,
                    (static_cast<float>((gid >> 9u) & 511u) / 256.0f) - 1.0f,
                    0.1f + 0.8f * (static_cast<float>(gid & 255u) / 255.0f),
                    0.004f
                };
                ev.vel_rot        = {0.01f, -0.01f, 0.0f, 0.0f};
                ev.color_rgba     = {0.4f, 0.7f, 1.0f, 0.25f};
                ev.lifetime_s     = 20.0f;
                ev.blend_group_id = rv2_pack_emitter_blend(0u, static_cast<uint16_t>(gid % 3u));
            }
            in.frame_seq         = b + 1u;
            in.spawn_events      = batch.data();
            in.spawn_event_count = batch.size();
            RV2_CHECK(engine.step_frame(in) == Rv2GpuFxStatus::Ok);
        }

        // Verify all 1,572,864 particles are live, sorted, and mapped into indirect draw args!
        auto cnt_full = readback_buffer<uint32_t>(dev.get(), ctx.get(), engine.active_counters_buffer(), 5u);
        RV2_CHECK(cnt_full[2] == 1572864u && cnt_full[4] == 0u);

        auto args_full = readback_buffer<Rv2DrawIndexedInstancedArgs>(
            dev.get(), ctx.get(), engine.indexed_indirect_args_buffer(), kMaxBlendGroups + 1u);
        RV2_CHECK(args_full[kMaxBlendGroups].instance_count == 1572864u);
        RV2_CHECK(args_full[0].instance_count + args_full[1].instance_count + args_full[2].instance_count == 1572864u);

        const float black[4] = {0.0f, 0.0f, 0.0f, 1.0f};
        rt.bind_and_clear(ctx.get(), black);
        RV2_CHECK(engine.record_draws(ctx.get(), Rv2GpuFxDrawMode::IndexedIndirect));
        const auto full_px = rt.read_pixels(ctx.get());
        uint32_t lit_pixels = 0u;
        for (uint32_t p : full_px) {
            if ((p & 0x00FFFFFFu) != 0u) ++lit_pixels;
        }
        RV2_CHECK(lit_pixels > 16000u);
    }

    // ------------------------------------------------------------------------
    // 2E. Over-Capacity Fallback, Dynamic Disable, scene_gen Clear, Injected
    //     Device Reset & 100% Per-Object COM Reference Count Balance Audit
    // ------------------------------------------------------------------------
    {
        Rv2ComPtr<Rv2ID3D11Device>        raw_dev1;
        Rv2ComPtr<Rv2ID3D11DeviceContext> raw_ctx1;
        RV2_CHECK(loader.create_device(driver_type, raw_dev1, raw_ctx1));

        AuditDevice audit1(raw_dev1.get());
        Rv2Config small_cfg = cfg;
        small_cfg.max_particles    = kMinSupportedParticles; // 65,536 for fast over-cap test
        small_cfg.max_spawn_events = 4096u;
        small_cfg.max_emitters     = 256u;

        Rv2FallbackLatch latch{};
        size_t audited_obj_count_1 = 0u;
        size_t audited_obj_count_2 = 0u;

        {
            Rv2GpuFxEngine engine;
            RV2_CHECK(engine.init(&audit1, small_cfg, &latch));

            std::vector<Rv2ParticleSpawnEvent> evs(4096u);
            for (auto& e : evs) {
                e.pos_size   = {0.0f, 0.0f, 0.5f, 0.01f};
                e.color_rgba = {1.0f, 1.0f, 1.0f, 1.0f};
                e.lifetime_s = 10.0f;
            }

            Rv2GpuFxFrameInput in{};
            in.scene_gen         = 1u;
            in.dt_real           = 0.016f;
            in.camera            = make_ortho_camera();
            in.spawn_events      = evs.data();
            in.spawn_event_count = evs.size();

            // Exercise V2.1 64-step DefLUT UpdateSubresource upload, PdxParticle/Discard CBs & NoDepth state under AuditDevice!
            Rv2GpuEmitterDefLut audited_lut = Rv2GpuEmitterDefLut::make_neutral();
            audited_lut.uv_half_pix_rows_cols = {0.5f / 64.0f, 0.5f / 64.0f, 4.0f, 4.0f};
            audited_lut.tiles_x               = 4u;
            audited_lut.tiles_y               = 4u;
            audited_lut.flags                 = kRv2LutFlagValid | kRv2LutFlagAnimSheet;
            RV2_CHECK(engine.set_emitter_def_lut(1u, audited_lut));

            Rv2BlendGroupConfig discard_cfg{};
            discard_cfg.blend_mode   = kRv2BlendAdditive;
            discard_cfg.ps_mode      = kRv2PsModeDiscard;
            discard_cfg.depth_enable = false;
            engine.set_blend_group_config(9u, discard_cfg);

            evs[0].blend_group_id = rv2_pack_emitter_blend(0u, 9u);
            evs[0].burst_count    = rv2_pack_lut_spawn_kin(0.5f, 0.1f);
            evs[0].seed_and_flags = rv2_pack_lut_spawn_meta(1u, 0u, 0u, 0.85f);

            // Fill 65,536 capacity cleanly (16 * 4,096 = 65,536)
            for (uint32_t f = 1u; f <= 16u; ++f) {
                in.frame_seq = f;
                RV2_CHECK(engine.step_frame(in) == Rv2GpuFxStatus::Ok);
            }
            RV2_CHECK(!latch.is_tripped());
            RV2_CHECK(engine.record_draws(raw_ctx1.get(), Rv2GpuFxDrawMode::IndexedIndirect));

            // 17th batch exceeds 65,536 => strict mode trips CapacityExceeded smoothly!
            in.frame_seq = 17u;
            RV2_CHECK(engine.step_frame(in) == Rv2GpuFxStatus::CapacityFallback);
            RV2_CHECK(latch.is_tripped() && latch.reason() == Rv2FallbackReason::CapacityExceeded);

            // Saturating mode (`strict = false`) clamps excess spawns without crashing
            latch.reset();
            engine.set_strict_capacity_fallback(false);
            in.frame_seq = 18u;
            RV2_CHECK(engine.step_frame(in) == Rv2GpuFxStatus::Ok);
            RV2_CHECK(engine.stats().total_dropped_particles == 4096u);
            engine.set_strict_capacity_fallback(true);

            // Galaxy / System switch (`scene_gen: 1 -> 2`) clears all 65,536 particles immediately!
            in.scene_gen         = 2u;
            in.frame_seq         = 19u;
            in.spawn_event_count = 10u;
            RV2_CHECK(engine.step_frame(in) == Rv2GpuFxStatus::Ok);
            auto cnt_after_switch = readback_buffer<uint32_t>(
                raw_dev1.get(), raw_ctx1.get(), engine.active_counters_buffer(), 5u);
            RV2_CHECK(cnt_after_switch[2] == 10u);

            // Dynamic disable evicts live particles & zeroes indirect draw args
            engine.set_enabled(false);
            RV2_CHECK(engine.step_frame(in) == Rv2GpuFxStatus::Disabled);
            auto args_disabled = readback_buffer<Rv2DrawIndexedInstancedArgs>(
                raw_dev1.get(), raw_ctx1.get(), engine.indexed_indirect_args_buffer(), 4u);
            RV2_CHECK(args_disabled[0].instance_count == 0u);
            engine.set_enabled(true);

            // Inject DXGI_ERROR_DEVICE_REMOVED on device 1!
            audit1.injected_remove = d3d::kHrDeviceRemoved;
            in.frame_seq = 20u;
            RV2_CHECK(engine.step_frame(in) == Rv2GpuFxStatus::DeviceLost);
            RV2_CHECK(latch.reason() == Rv2FallbackReason::DeviceLostOrReset);

            // Recover onto fresh device 2 via on_device_reset() and verify device 1 has ZERO COM leaks!
            Rv2ComPtr<Rv2ID3D11Device>        raw_dev2;
            Rv2ComPtr<Rv2ID3D11DeviceContext> raw_ctx2;
            RV2_CHECK(loader.create_device(driver_type, raw_dev2, raw_ctx2));
            AuditDevice audit2(raw_dev2.get());

            RV2_CHECK(engine.on_device_reset(&audit2));
            RV2_CHECK(engine.device_gen() == 2u && audit1.proxy_refs == 1u);
            audited_obj_count_1 = audit1.verify_and_release_pins(raw_ctx1.get());

            // Run a fresh frame on device 2 after reset
            in.scene_gen         = 3u;
            in.frame_seq         = 21u;
            in.spawn_event_count = 32u;
            RV2_CHECK(engine.step_frame(in) == Rv2GpuFxStatus::Ok);
            auto cnt_dev2 = readback_buffer<uint32_t>(
                raw_dev2.get(), raw_ctx2.get(), engine.active_counters_buffer(), 5u);
            RV2_CHECK(cnt_dev2[2] == 32u);

            engine.shutdown();
            RV2_CHECK(audit2.proxy_refs == 1u);
            audited_obj_count_2 = audit2.verify_and_release_pins(raw_ctx2.get());

            // Release baseline context & device and verify final refcount == 0!
            Rv2ID3D11DeviceContext* c2 = raw_ctx2.detach();
            Rv2ID3D11Device*        d2 = raw_dev2.detach();
            (void)c2->lpVtbl->Release(c2);
            RV2_CHECK(d2->lpVtbl->Release(d2) == 0u);
        }

        Rv2ID3D11DeviceContext* c1 = raw_ctx1.detach();
        Rv2ID3D11Device*        d1 = raw_dev1.detach();
        (void)c1->lpVtbl->Release(c1);
        RV2_CHECK(d1->lpVtbl->Release(d1) == 0u);

        std::printf("[PASS] [%s] Physics/curves, equal-depth sort, dt=0 pause, 1,572,864 full load, "
                    "pixel parity, fallback/reset & 100%% COM balance (%zu + %zu COM objects = 0 leaks)\n",
                    tag, audited_obj_count_1, audited_obj_count_2);
    }

    // ------------------------------------------------------------------------
    // 2F. V2.1 64-Step Baked Vanilla Curve LUT vs Exact CPU Clausewitz Formula
    //     + 40-Frame MidTick Smooth Zero-Spawn Stepping & Local-Space Retention
    //     Gates: RGBA error <= 2/255, Size / Rotation relative error <= 1%
    // ------------------------------------------------------------------------
    {
        // Reference piecewise-linear keyframe evaluator (matches Clausewitz 64-entry CPdxCurveModifier)
        struct KeyPt { float t; float v; };
        auto eval_piecewise = [](const KeyPt* pts, size_t n, float t) noexcept -> float {
            const float tc = std::clamp(t, 0.0f, 1.0f);
            if (tc <= pts[0].t) return pts[0].v;
            for (size_t i = 0u; i + 1u < n; ++i) {
                if (tc <= pts[i + 1u].t) {
                    const float span = std::max(1e-6f, pts[i + 1u].t - pts[i].t);
                    const float u    = (tc - pts[i].t) / span;
                    return pts[i].v + (pts[i + 1u].v - pts[i].v) * u;
                }
            }
            return pts[n - 1u].v;
        };

        // Real Stellaris `crystal_ship_exhaust_effect` alpha_fade + chained MUL/ADD/SET modifiers
        static constexpr std::array<KeyPt, 6> kAlphaFadeKeys = {{
            {0.000f, 0.000f}, {0.200f, 1.000f}, {0.379f, 0.586f},
            {0.579f, 0.281f}, {0.821f, 0.109f}, {1.000f, 0.000f}
        }};
        static constexpr std::array<KeyPt, 4> kSizeMulKeys = {{
            {0.00f, 0.328f}, {0.25f, 1.000f}, {0.65f, 1.420f}, {1.00f, 0.180f}
        }};
        static constexpr std::array<KeyPt, 4> kRedMulKeys = {{
            {0.00f, 1.00f}, {0.40f, 0.85f}, {0.75f, 0.45f}, {1.00f, 0.15f}
        }};
        static constexpr std::array<KeyPt, 4> kGreenSetKeys = {{
            {0.00f, 240.0f}, {0.35f, 185.0f}, {0.70f, 95.0f}, {1.00f, 30.0f}
        }};
        static constexpr std::array<KeyPt, 3> kSpinMulKeys = {{
            {0.00f, 1.00f}, {0.50f, 0.60f}, {1.00f, 0.10f}
        }};
        static constexpr std::array<KeyPt, 3> kRollSetDegKeys = {{
            {0.00f, -45.0f}, {0.50f, 60.0f}, {1.00f, 135.0f}
        }};

        // Exact CPU Clausewitz Section C (`0x01d24b20 CombineCurveModifiers`) reference functions:
        // Chained op=1 (MUL) + op=0 (ADD) on Size:
        auto ref_size_curve = [&](float base_sz, float t) noexcept -> float {
            const float mul_v = eval_piecewise(kSizeMulKeys.data(), kSizeMulKeys.size(), t);
            const float add_v = 0.25f * std::sin(3.14159265359f * std::clamp(t, 0.0f, 1.0f));
            return base_sz * mul_v + add_v;
        };
        auto ref_col_r = [&](float base_255, float t) noexcept -> float {
            return base_255 * eval_piecewise(kRedMulKeys.data(), kRedMulKeys.size(), t);
        };
        // Chained op=2 (SET) followed by op=1 (MUL):
        auto ref_col_g = [&](float /*base_255*/, float t) noexcept -> float {
            const float set_v = eval_piecewise(kGreenSetKeys.data(), kGreenSetKeys.size(), t);
            return set_v * (1.0f - 0.35f * std::clamp(t, 0.0f, 1.0f));
        };
        // op=0 (ADD) on Blue:
        auto ref_col_b = [&](float base_255, float t) noexcept -> float {
            return base_255 + 45.0f * (1.0f - std::clamp(t, 0.0f, 1.0f));
        };
        // op=1 (MUL) `alpha_fade` on Alpha:
        auto ref_col_a = [&](float base_255, float t) noexcept -> float {
            return base_255 * eval_piecewise(kAlphaFadeKeys.data(), kAlphaFadeKeys.size(), t);
        };
        auto ref_spin_deg = [&](float base_spin_deg, float t) noexcept -> float {
            return base_spin_deg * eval_piecewise(kSpinMulKeys.data(), kSpinMulKeys.size(), t) + 12.0f * t;
        };
        auto ref_roll_deg = [&](float base_roll_deg, float t) noexcept -> float {
            return 0.5f * base_roll_deg + eval_piecewise(kRollSetDegKeys.data(), kRollSetDegKeys.size(), t);
        };

        constexpr float kDeg2Rad = 3.14159265359f / 180.0f;

        // Bake 64-step LUTs using the exact affine 2-point `(base=0, base=1/255)` sampling method
        Rv2GpuEmitterDefLut lut1 = Rv2GpuEmitterDefLut::make_neutral(); // Def 1: SpinZ integration
        Rv2GpuEmitterDefLut lut2 = Rv2GpuEmitterDefLut::make_neutral(); // Def 2: Roll over-life curve
        lut2.flags |= kRv2LutFlagRollCurve;

        for (uint32_t k = 0u; k < kRv2LutSteps; ++k) {
            const float tk = static_cast<float>(k) / 63.0f;

            const float sz0 = ref_size_curve(0.0f, tk);
            const float sz1 = ref_size_curve(1.0f, tk);
            lut1.kin_sb[k].x = sz1 - sz0;
            lut1.kin_sb[k].y = sz0;
            lut2.kin_sb[k].x = sz1 - sz0;
            lut2.kin_sb[k].y = sz0;

            const float sp0 = ref_spin_deg(0.0f, tk);
            const float sp1 = ref_spin_deg(1.0f, tk);
            lut1.kin_sb[k].z = sp1 - sp0;
            lut1.kin_sb[k].w = sp0 * kDeg2Rad;

            const float rl0 = ref_roll_deg(0.0f, tk);
            const float rl1 = ref_roll_deg(1.0f, tk);
            lut2.kin_sb[k].z = rl1 - rl0;
            lut2.kin_sb[k].w = rl0 * kDeg2Rad;

            const float r0 = ref_col_r(0.0f, tk), r1 = ref_col_r(255.0f, tk);
            const float g0 = ref_col_g(0.0f, tk), g1 = ref_col_g(255.0f, tk);
            const float b0 = ref_col_b(0.0f, tk), b1 = ref_col_b(255.0f, tk);
            const float a0 = ref_col_a(0.0f, tk), a1 = ref_col_a(255.0f, tk);

            const Rv2Float4 cs = {
                (r1 - r0) / 255.0f, (g1 - g0) / 255.0f, (b1 - b0) / 255.0f, (a1 - a0) / 255.0f
            };
            const Rv2Float4 cb = {
                r0 / 255.0f, g0 / 255.0f, b0 / 255.0f, a0 / 255.0f
            };
            lut1.col_scale[k] = cs; lut1.col_bias[k] = cb;
            lut2.col_scale[k] = cs; lut2.col_bias[k] = cb;
        }

        Rv2GpuFxEngine engine;
        RV2_CHECK(engine.init(dev.get(), cfg));
        RV2_CHECK(engine.set_emitter_def_lut(1u, lut1));
        RV2_CHECK(engine.set_emitter_def_lut(2u, lut2));

        // Particle A (Def 1, local-space emitter slot 3, eff_scale = 0.24 => half_eff_scale = 0.12)
        // Particle B (Def 2, world-space emitter slot 0, eff_scale = 0.40 => half_eff_scale = 0.20)
        const float eff_scale_a = 0.24f, half_scale_a = 0.5f * eff_scale_a;
        const float eff_scale_b = 0.40f, half_scale_b = 0.5f * eff_scale_b;
        const float base_sz_a = 4.5f, base_roll_deg_a = 30.0f, base_spin_deg_a = 110.0f;
        const float base_sz_b = 2.8f, base_roll_deg_b = 20.0f;
        const float alpha_mult_a = 0.78f, alpha_mult_b = 1.0f;
        const float life_s = 1.0f;
        const Rv2Float4 base_col_255 = {220.0f, 160.0f, 190.0f, 240.0f};

        std::array<Rv2ParticleSpawnEvent, 2> spawns{};
        spawns[0].pos_size       = {5.0f, 1.0f, 0.5f, base_sz_a * half_scale_a};
        spawns[0].vel_rot        = {0.5f, -0.25f, 0.0f, base_roll_deg_a * kDeg2Rad};
        spawns[0].color_rgba     = {base_col_255.x / 255.0f, base_col_255.y / 255.0f,
                                    base_col_255.z / 255.0f, base_col_255.w / 255.0f};
        spawns[0].lifetime_s     = life_s;
        spawns[0].blend_group_id = rv2_pack_emitter_blend(3u, 1u);
        spawns[0].burst_count    = rv2_pack_lut_spawn_kin(base_spin_deg_a * kDeg2Rad, half_scale_a);
        spawns[0].seed_and_flags = rv2_pack_lut_spawn_meta(1u, 0u, 0u, alpha_mult_a);

        spawns[1].pos_size       = {-2.0f, 3.0f, 0.5f, base_sz_b * half_scale_b};
        spawns[1].vel_rot        = {0.0f, 0.4f, 0.0f, base_roll_deg_b * kDeg2Rad};
        spawns[1].color_rgba     = spawns[0].color_rgba;
        spawns[1].lifetime_s     = life_s;
        spawns[1].blend_group_id = rv2_pack_emitter_blend(0u, 1u);
        spawns[1].burst_count    = rv2_pack_lut_spawn_kin(0.0f, half_scale_b);
        spawns[1].seed_and_flags = rv2_pack_lut_spawn_meta(2u, 0u, 0u, alpha_mult_b);

        std::array<Rv2GpuEmitterParams, 2> full_ems{};
        full_ems[0].emitter_slot   = 0u;
        full_ems[0].flags          = kRv2EmitterFlagWorldSpace | kRv2EmitterFlagAlive;
        full_ems[1].emitter_slot   = 3u;
        full_ems[1].world_pos_drag = {5.0f, 1.0f, 0.5f, 0.0f};
        full_ems[1].flags          = kRv2EmitterFlagAlive; // local-space!

        Rv2GpuFxFrameInput fin{};
        fin.scene_gen         = 300u;
        fin.frame_seq         = 1u;
        fin.dt_real           = 0.024f;
        fin.camera            = make_ortho_camera();
        fin.spawn_events      = spawns.data();
        fin.spawn_event_count = spawns.size();
        fin.emitters          = full_ems.data();
        fin.emitter_count     = full_ems.size();
        RV2_CHECK(engine.step_frame(fin) == Rv2GpuFxStatus::Ok);

        float cpu_age = 0.0f;
        float cpu_rot_a = base_roll_deg_a * kDeg2Rad;
        float cpu_pos_ax = 5.0f;
        int   max_rgba8_err = 0;
        float max_size_rel_err = 0.0f;

        // Step 39 consecutive frames: mix MidTick light frames (0 spawns, only ws0 emitter)
        // and periodic Full frames that move local-space emitter 3 along +X!
        for (uint32_t step = 0u; step < 40u; ++step) {
            auto live = readback_buffer<Rv2GpuParticle>(dev.get(), ctx.get(), engine.active_particle_buffer(), 2u);
            const float t_norm = std::clamp(cpu_age / life_s, 0.0f, 1.0f);

            const float ref_half_sz_a = std::max(0.0f, ref_size_curve(base_sz_a, t_norm) * half_scale_a);
            const float ref_half_sz_b = std::max(0.0f, ref_size_curve(base_sz_b, t_norm) * half_scale_b);
            const float ref_rot_b     = ref_roll_deg(base_roll_deg_b, t_norm) * kDeg2Rad;

            const float ref_rgba[4] = {
                std::clamp(ref_col_r(base_col_255.x, t_norm) / 255.0f, 0.0f, 1.0f),
                std::clamp(ref_col_g(base_col_255.y, t_norm) / 255.0f, 0.0f, 1.0f),
                std::clamp(ref_col_b(base_col_255.z, t_norm) / 255.0f, 0.0f, 1.0f),
                std::clamp(ref_col_a(base_col_255.w, t_norm) / 255.0f, 0.0f, 1.0f)
            };

            const float sz_rel_a = std::abs(live[0].pos_size.w - ref_half_sz_a) / std::max(1e-4f, ref_half_sz_a);
            const float sz_rel_b = std::abs(live[1].pos_size.w - ref_half_sz_b) / std::max(1e-4f, ref_half_sz_b);
            max_size_rel_err = std::max({max_size_rel_err, sz_rel_a, sz_rel_b});
            RV2_CHECK(sz_rel_a <= 0.01f && sz_rel_b <= 0.01f); // <= 1% size gate!

            const float rot_err_a = std::abs(live[0].vel_rot.w - cpu_rot_a) / std::max(0.1f, std::abs(cpu_rot_a));
            const float rot_err_b = std::abs(live[1].vel_rot.w - ref_rot_b) / std::max(0.1f, std::abs(ref_rot_b));
            RV2_CHECK(rot_err_a <= 0.01f && rot_err_b <= 0.01f); // <= 1% rotation gate!
            RV2_CHECK(std::abs(live[0].pos_size.x - cpu_pos_ax) < 1e-4f);

            const float got_a[4] = {live[0].color_rgba.x, live[0].color_rgba.y, live[0].color_rgba.z, live[0].color_rgba.w};
            const float got_b[4] = {live[1].color_rgba.x, live[1].color_rgba.y, live[1].color_rgba.z, live[1].color_rgba.w};
            for (int c = 0; c < 4; ++c) {
                const float exp_a = (c == 3) ? (ref_rgba[3] * alpha_mult_a) : ref_rgba[c];
                const float exp_b = (c == 3) ? (ref_rgba[3] * alpha_mult_b) : ref_rgba[c];
                const int err_a = std::abs(static_cast<int>(float_to_unorm8(got_a[c])) - static_cast<int>(float_to_unorm8(exp_a)));
                const int err_b = std::abs(static_cast<int>(float_to_unorm8(got_b[c])) - static_cast<int>(float_to_unorm8(exp_b)));
                max_rgba8_err = std::max({max_rgba8_err, err_a, err_b});
                RV2_CHECK(err_a <= 2 && err_b <= 2); // <= 2/255 RGBA8 gate!
            }

            if (step == 39u) break;

            // Advance 1 step (`dt = 0.024s`): steps 1..3 are MidTick light frames (0 spawns, only ws0);
            // every 4th step is a Full frame shifting local-space emitter 3 by +0.75 along X!
            const float dt_step = 0.024f;
            cpu_age += dt_step;
            const float t_next = std::clamp(cpu_age / life_s, 0.0f, 1.0f);
            cpu_rot_a += (ref_spin_deg(base_spin_deg_a, t_next) * kDeg2Rad) * dt_step;
            cpu_pos_ax += 0.5f * dt_step;

            fin.frame_seq         = 2u + step;
            fin.dt_real           = dt_step;
            fin.spawn_events      = nullptr;
            fin.spawn_event_count = 0u;
            if ((step % 4u) == 3u) {
                full_ems[1].world_pos_drag.x += 0.75f;
                cpu_pos_ax += 0.75f;
                fin.emitters      = full_ems.data();
                fin.emitter_count = full_ems.size();
            } else {
                // MidTick light frame: only world-space slot 0 provided!
                fin.emitters      = full_ems.data();
                fin.emitter_count = 1u;
            }
            RV2_CHECK(engine.step_frame(fin) == Rv2GpuFxStatus::Ok);
        }

        // Verify intermittent local-space burst relocation (`flags = 0` idle gap -> respawn far away -> 0 stale teleport!)
        {
            // Let the 2 particles expire (`dt = 0.20s` brings age > 1.00s) and mark emitter 3 inactive (`flags = 0`)
            full_ems[1].flags = 0u;
            fin.frame_seq         = 50u;
            fin.dt_real           = 0.20f;
            fin.spawn_events      = nullptr;
            fin.spawn_event_count = 0u;
            fin.emitters          = full_ems.data();
            fin.emitter_count     = full_ems.size();
            RV2_CHECK(engine.step_frame(fin) == Rv2GpuFxStatus::Ok);

            // Relocate ship emitter 3 across the system to (900, 50, -200) and emit a new burst
            full_ems[1].world_pos_drag = {900.0f, 50.0f, -200.0f, 0.0f};
            full_ems[1].flags          = kRv2EmitterFlagAlive;
            Rv2ParticleSpawnEvent burst_ev = spawns[0];
            burst_ev.pos_size   = {900.0f, 50.0f, -200.0f, base_sz_a * half_scale_a};
            burst_ev.vel_rot    = {0.0f, 0.0f, 0.0f, 0.0f};
            burst_ev.lifetime_s = 1.0f;

            fin.frame_seq         = 51u;
            fin.dt_real           = 0.016f;
            fin.spawn_events      = &burst_ev;
            fin.spawn_event_count = 1u;
            fin.emitters          = full_ems.data();
            fin.emitter_count     = full_ems.size();
            RV2_CHECK(engine.step_frame(fin) == Rv2GpuFxStatus::Ok);

            // Step a MidTick light frame (`emitters = {ws0}`) + a moving Full frame (+2.0 along X)
            fin.frame_seq         = 52u;
            fin.spawn_events      = nullptr;
            fin.spawn_event_count = 0u;
            fin.emitters          = full_ems.data();
            fin.emitter_count     = 1u;
            RV2_CHECK(engine.step_frame(fin) == Rv2GpuFxStatus::Ok);

            full_ems[1].world_pos_drag.x += 2.0f;
            fin.frame_seq     = 53u;
            fin.emitters      = full_ems.data();
            fin.emitter_count = full_ems.size();
            RV2_CHECK(engine.step_frame(fin) == Rv2GpuFxStatus::Ok);

            auto reloc_live = readback_buffer<Rv2GpuParticle>(dev.get(), ctx.get(), engine.active_particle_buffer(), 1u);
            RV2_CHECK(std::abs(reloc_live[0].pos_size.x - 902.0f) < 1e-4f);
            RV2_CHECK(std::abs(reloc_live[0].pos_size.y - 50.0f)  < 1e-4f);
            RV2_CHECK(std::abs(reloc_live[0].pos_size.z - (-200.0f)) < 1e-4f);
        }

        std::printf("[PASS] [%s] V2.1 64-step baked vanilla curve LUT + 40-frame MidTick parity "
                    "(max_rgba_err=%d/255 <= 2, max_size_err=%.4f%% <= 1%%)\n",
                    tag, max_rgba8_err, static_cast<double>(max_size_rel_err * 100.0f));
    }

    // ------------------------------------------------------------------------
    // 2G. V2.1 Flipbook Atlas Sub-UV Coordinates, Animated Sheet `vColorBlend`
    //     Cross-Fade, `ToLinear(rgb)` & `0.8` Alpha Pixel Parity
    //     + 2H. Unresolved Group-0 / Null-SRV ZERO White-Ball Leakage Test
    // ------------------------------------------------------------------------
    {
        OffscreenTarget rt;
        rt.init(dev.get(), 128u, 128u);

        // Build a 64x64 RGBA8 4x4 atlas texture (16 distinct solid 16x16 sub-tiles)
        constexpr uint32_t kAtlasDim  = 64u;
        constexpr uint32_t kTilesXY   = 4u;
        constexpr uint32_t kTilePx    = kAtlasDim / kTilesXY;
        std::array<Rv2Float4, 16> tile_rgba{};
        std::vector<uint32_t> atlas_texels(kAtlasDim * kAtlasDim, 0u);

        for (uint32_t ty = 0u; ty < kTilesXY; ++ty) {
            for (uint32_t tx = 0u; tx < kTilesXY; ++tx) {
                const uint32_t tid = ty * kTilesXY + tx;
                const uint8_t r8 = static_cast<uint8_t>(24u + ((tid * 53u) % 220u));
                const uint8_t g8 = static_cast<uint8_t>(35u + ((tid * 97u) % 210u));
                const uint8_t b8 = static_cast<uint8_t>(45u + ((tid * 149u) % 200u));
                const uint8_t a8 = static_cast<uint8_t>(160u + ((tid * 29u) % 96u));
                tile_rgba[tid] = {
                    static_cast<float>(r8) / 255.0f,
                    static_cast<float>(g8) / 255.0f,
                    static_cast<float>(b8) / 255.0f,
                    static_cast<float>(a8) / 255.0f
                };
                const uint32_t packed = static_cast<uint32_t>(r8) |
                                        (static_cast<uint32_t>(g8) << 8u) |
                                        (static_cast<uint32_t>(b8) << 16u) |
                                        (static_cast<uint32_t>(a8) << 24u);
                for (uint32_t py = 0u; py < kTilePx; ++py) {
                    for (uint32_t px = 0u; px < kTilePx; ++px) {
                        atlas_texels[(ty * kTilePx + py) * kAtlasDim + (tx * kTilePx + px)] = packed;
                    }
                }
            }
        }

        Rv2Texture2DDesc td{};
        td.Width     = kAtlasDim;
        td.Height    = kAtlasDim;
        td.MipLevels = 1u;
        td.ArraySize = 1u;
        td.Format    = d3d::kFmtR8G8B8A8Unorm;
        td.Usage     = d3d::kUsageImmutable;
        td.BindFlags = d3d::kBindShaderResource;
        Rv2SubresourceData td_init{atlas_texels.data(), kAtlasDim * 4u, 0u};

        Rv2ComPtr<Rv2ID3D11Texture2D>          atlas_tex;
        Rv2ComPtr<Rv2ID3D11ShaderResourceView> atlas_srv;
        Rv2ComPtr<Rv2ID3D11SamplerState>       wrap_smp;
        RV2_CHECK(SUCCEEDED(dev_create_texture2d(dev.get(), td, &td_init, atlas_tex)));
        RV2_CHECK(SUCCEEDED(dev->lpVtbl->CreateShaderResourceView(dev.get(), atlas_tex.get(), nullptr, atlas_srv.put())));
        Rv2TestSamplerDesc sd{};
        RV2_CHECK(SUCCEEDED(dev_create_sampler(dev.get(), sd, wrap_smp)));

        Rv2GpuFxEngine engine;
        RV2_CHECK(engine.init(dev.get(), cfg));

        // Group 0: Unresolved (`kRv2PsModeDiscard + kRv2BlendAdditive`) — MUST emit 0 white balls!
        // Group 3: Resolved `kRv2PsModePdxParticle + kRv2BlendAlpha` with 4x4 atlas SRV + Wrap sampler
        // Group 4: Streaming-pending `kRv2PsModePdxParticle + kRv2BlendAdditive` with `texture_srv = nullptr` — MUST emit 0 pixels!
        Rv2BlendGroupConfig g0_discard{};
        g0_discard.blend_mode = kRv2BlendAdditive;
        g0_discard.ps_mode    = kRv2PsModeDiscard;
        engine.set_blend_group_config(0u, g0_discard);

        Rv2BlendGroupConfig g3_pdx{};
        g3_pdx.blend_mode  = kRv2BlendAlpha;
        g3_pdx.ps_mode     = kRv2PsModePdxParticle;
        g3_pdx.texture_srv = atlas_srv.get();
        g3_pdx.sampler     = wrap_smp.get();
        engine.set_blend_group_config(3u, g3_pdx);

        Rv2BlendGroupConfig g4_null_srv{};
        g4_null_srv.blend_mode  = kRv2BlendAdditive;
        g4_null_srv.ps_mode     = kRv2PsModePdxParticle;
        g4_null_srv.texture_srv = nullptr;
        g4_null_srv.sampler     = wrap_smp.get();
        engine.set_blend_group_config(4u, g4_null_srv);

        // Def 1: Static sub-tile selection on 4x4 atlas
        Rv2GpuEmitterDefLut static_lut = Rv2GpuEmitterDefLut::make_neutral();
        static_lut.uv_half_pix_rows_cols = {0.5f / 64.0f, 0.5f / 64.0f, 4.0f, 4.0f};
        static_lut.tiles_x               = 4u;
        static_lut.tiles_y               = 4u;
        static_lut.flags                 = kRv2LutFlagValid;
        RV2_CHECK(engine.set_emitter_def_lut(1u, static_lut));

        // Def 2: Animated 4x4 flipbook (`kRv2LutFlagAnimSheet`, 1.0 cycle over lifetime)
        Rv2GpuEmitterDefLut anim_lut = static_lut;
        anim_lut.anim_cycles = 1.0f;
        anim_lut.flags       = kRv2LutFlagValid | kRv2LutFlagAnimSheet;
        RV2_CHECK(engine.set_emitter_def_lut(2u, anim_lut));

        // Exact CPU reference for `particle.shader` (`ToLinear(vColor.rgb)` + `0.8` alpha + sub-UV blend)
        auto eval_pdx_pixel_ref = [&](const float bg_rgba[4],
                                      const Rv2Float4& srgb_vcol,
                                      uint32_t tid0, uint32_t tid1, float blend_f) {
            const Rv2Float4 lin_vcol = {
                std::pow(std::max(srgb_vcol.x, 0.0f), 2.2f),
                std::pow(std::max(srgb_vcol.y, 0.0f), 2.2f),
                std::pow(std::max(srgb_vcol.z, 0.0f), 2.2f),
                srgb_vcol.w
            };
            const Rv2Float4& t0 = tile_rgba[tid0 & 15u];
            const Rv2Float4& t1 = tile_rgba[tid1 & 15u];
            Rv2Float4 c0 = {t0.x * lin_vcol.x, t0.y * lin_vcol.y, t0.z * lin_vcol.z, t0.w * lin_vcol.w * 0.8f};
            Rv2Float4 c1 = {t1.x * lin_vcol.x, t1.y * lin_vcol.y, t1.z * lin_vcol.z, t1.w * lin_vcol.w * 0.8f};
            Rv2Float4 src = {
                c0.x * (1.0f - blend_f) + c1.x * blend_f,
                c0.y * (1.0f - blend_f) + c1.y * blend_f,
                c0.z * (1.0f - blend_f) + c1.z * blend_f,
                c0.w * (1.0f - blend_f) + c1.w * blend_f
            };
            std::array<float, 4> out = {bg_rgba[0], bg_rgba[1], bg_rgba[2], bg_rgba[3]};
            blend_cpu_reference(out.data(), src, kRv2BlendAlpha);
            return out;
        };

        // --- Test 2G-1 & 2H: 4 Static Sub-Tiles + Unresolved Group 0 & Null-SRV Group 4 ---
        {
            const Rv2Float4 vcol = {0.68f, 0.82f, 0.52f, 0.92f};
            std::vector<Rv2ParticleSpawnEvent> evs;

            // Unresolved Group 0 (giant bright white balls at NDC (-0.5, +0.5) => pixel (32, 32))
            for (int k = 0; k < 8; ++k) {
                Rv2ParticleSpawnEvent u0{};
                u0.pos_size       = {-0.5f, 0.5f, 0.4f, 0.20f};
                u0.color_rgba     = {1.0f, 1.0f, 1.0f, 1.0f};
                u0.lifetime_s     = 5.0f;
                u0.blend_group_id = rv2_pack_emitter_blend(0u, 0u); // Group 0 = unresolved!
                u0.burst_count    = rv2_pack_lut_spawn_kin(0.0f, 0.20f);
                u0.seed_and_flags = rv2_pack_lut_spawn_meta(1u, 0u, 0u, 1.0f);
                evs.push_back(u0);
            }
            // Null-SRV Group 4 (giant bright white balls at NDC (0.0, +0.5) => pixel (64, 32))
            for (int k = 0; k < 8; ++k) {
                Rv2ParticleSpawnEvent u4{};
                u4.pos_size       = {0.0f, 0.5f, 0.4f, 0.20f};
                u4.color_rgba     = {1.0f, 1.0f, 1.0f, 1.0f};
                u4.lifetime_s     = 5.0f;
                u4.blend_group_id = rv2_pack_emitter_blend(0u, 4u); // Group 4 = null SRV!
                u4.burst_count    = rv2_pack_lut_spawn_kin(0.0f, 0.20f);
                u4.seed_and_flags = rv2_pack_lut_spawn_meta(1u, 0u, 0u, 1.0f);
                evs.push_back(u4);
            }

            // 4 Resolved Static Sub-Tiles in bottom half (y = -0.5 => pixel y = 96):
            // x = -0.75 (px 16): tile (0,0), x = -0.25 (px 48): tile (2,1),
            // x = +0.25 (px 80): tile (1,3), x = +0.75 (px 112): tile (3,2)
            const uint8_t test_tx[4] = {0u, 2u, 1u, 3u};
            const uint8_t test_ty[4] = {0u, 1u, 3u, 2u};
            const float   test_ndc_x[4] = {-0.75f, -0.25f, 0.25f, 0.75f};
            for (int q = 0; q < 4; ++q) {
                Rv2ParticleSpawnEvent rq{};
                rq.pos_size       = {test_ndc_x[q], -0.5f, 0.5f, 0.16f};
                rq.color_rgba     = vcol;
                rq.lifetime_s     = 5.0f;
                rq.blend_group_id = rv2_pack_emitter_blend(0u, 3u);
                rq.burst_count    = rv2_pack_lut_spawn_kin(0.0f, 0.16f);
                rq.seed_and_flags = rv2_pack_lut_spawn_meta(1u, test_tx[q], test_ty[q], 1.0f);
                evs.push_back(rq);
            }

            Rv2GpuFxFrameInput fin{};
            fin.scene_gen         = 401u;
            fin.frame_seq         = 1u;
            fin.dt_real           = 0.016f;
            fin.camera            = make_ortho_camera();
            fin.spawn_events      = evs.data();
            fin.spawn_event_count = evs.size();
            RV2_CHECK(engine.step_frame(fin) == Rv2GpuFxStatus::Ok);

            const float bg[4] = {12.0f / 255.0f, 18.0f / 255.0f, 26.0f / 255.0f, 1.0f};
            for (Rv2GpuFxDrawMode dmode : {Rv2GpuFxDrawMode::IndexedIndirect, Rv2GpuFxDrawMode::InstancedIndirect}) {
                rt.bind_and_clear(ctx.get(), bg);
                RV2_CHECK(engine.record_draws(ctx.get(), dmode, /*preserve_context_state=*/true));
                const auto px = rt.read_pixels(ctx.get());
                const uint32_t bg_u32 = px[2u * 128u + 2u];

                // Verify ZERO white-ball leakage across entire top half (y in [8..56], covering both Group 0 & Group 4)!
                for (uint32_t y = 8u; y <= 56u; ++y) {
                    for (uint32_t x = 0u; x < 128u; ++x) {
                        RV2_CHECK(px[y * 128u + x] == bg_u32);
                    }
                }

                // Verify each of the 4 static sub-tiles matches its exact sub-tile (center & corner inset, <= 2/255)!
                const uint32_t sample_x[4] = {16u, 48u, 80u, 112u};
                for (int q = 0; q < 4; ++q) {
                    const uint32_t tid = static_cast<uint32_t>(test_ty[q]) * 4u + test_tx[q];
                    const auto exp = eval_pdx_pixel_ref(bg, vcol, tid, tid, 0.0f);
                    for (int dx : {-6, 0, +6}) {
                        for (int dy : {-6, 0, +6}) {
                            const uint32_t sx = static_cast<uint32_t>(static_cast<int>(sample_x[q]) + dx);
                            const uint32_t sy = static_cast<uint32_t>(96 + dy);
                            const uint32_t got = px[sy * 128u + sx];
                            RV2_CHECK(std::abs(static_cast<int>(got & 0xFFu)         - static_cast<int>(float_to_unorm8(exp[0]))) <= 2);
                            RV2_CHECK(std::abs(static_cast<int>((got >> 8u) & 0xFFu) - static_cast<int>(float_to_unorm8(exp[1]))) <= 2);
                            RV2_CHECK(std::abs(static_cast<int>((got >> 16u) & 0xFFu)- static_cast<int>(float_to_unorm8(exp[2]))) <= 2);
                            RV2_CHECK(std::abs(static_cast<int>((got >> 24u) & 0xFFu)- static_cast<int>(float_to_unorm8(exp[3]))) <= 2);
                        }
                    }
                }
            }
        }

        // --- Test 2G-2: Animated 4x4 Flipbook Sheet + `vColorBlend` Cross-Fade & Row Wrap ---
        {
            const Rv2Float4 vcol = {0.90f, 0.75f, 0.60f, 1.0f};
            Rv2ParticleSpawnEvent anim_ev{};
            anim_ev.pos_size       = {0.0f, 0.0f, 0.5f, 0.35f};
            anim_ev.color_rgba     = vcol;
            anim_ev.lifetime_s     = 1.60f; // 16 tiles / 1.60s => 10.0 frames/sec!
            anim_ev.blend_group_id = rv2_pack_emitter_blend(0u, 3u);
            anim_ev.burst_count    = rv2_pack_lut_spawn_kin(0.0f, 0.35f);
            anim_ev.seed_and_flags = rv2_pack_lut_spawn_meta(2u, 0u, 0u, 1.0f);

            const float bg[4] = {0.05f, 0.08f, 0.12f, 1.0f};
            Rv2GpuFxFrameInput fin{};
            fin.scene_gen         = 402u;
            fin.frame_seq         = 1u;
            fin.dt_real           = 0.01f;
            fin.camera            = make_ortho_camera();
            fin.spawn_events      = &anim_ev;
            fin.spawn_event_count = 1u;
            RV2_CHECK(engine.step_frame(fin) == Rv2GpuFxStatus::Ok);

            // Step through: age=0.00 (frame 0.0), age=0.25 (frame 2.5 => 50% tile 2 + 50% tile 3),
            // age=0.375 (frame 3.75 => row-wrap 25% tile (3,0)=#3 + 75% tile (4,1)->wrap(0,1)=#4!),
            // age=0.925 (frame 9.25 => 75% tile (1,2)=#9 + 25% tile (2,2)=#10!)
            const float step_dts[4] = {0.0f, 0.25f, 0.125f, 0.55f};
            float cur_age = 0.0f;
            for (int ph = 0; ph < 4; ++ph) {
                if (step_dts[ph] > 0.0f) {
                    cur_age += step_dts[ph];
                    fin.frame_seq         = static_cast<uint32_t>(2 + ph);
                    fin.dt_real           = step_dts[ph];
                    fin.spawn_events      = nullptr;
                    fin.spawn_event_count = 0u;
                    RV2_CHECK(engine.step_frame(fin) == Rv2GpuFxStatus::Ok);
                }
                rt.bind_and_clear(ctx.get(), bg);
                RV2_CHECK(engine.record_draws(ctx.get(), Rv2GpuFxDrawMode::IndexedIndirect));
                const auto px = rt.read_pixels(ctx.get());

                const float fpos    = 16.0f * (cur_age / 1.60f);
                const uint32_t tx0  = static_cast<uint32_t>(std::floor(fpos));
                const uint32_t ty0  = static_cast<uint32_t>(std::floor(fpos / 4.0f));
                const uint32_t tx1  = tx0 + 1u;
                const uint32_t ty1  = static_cast<uint32_t>(std::floor(static_cast<float>(tx1) / 4.0f));
                const uint32_t tid0 = ((ty0 & 3u) * 4u) + (tx0 & 3u);
                const uint32_t tid1 = ((ty1 & 3u) * 4u) + (tx1 & 3u);
                const float blend_f = fpos - std::floor(fpos);

                const auto exp = eval_pdx_pixel_ref(bg, vcol, tid0, tid1, blend_f);
                const uint32_t got = px[64u * 128u + 64u];
                RV2_CHECK(std::abs(static_cast<int>(got & 0xFFu)          - static_cast<int>(float_to_unorm8(exp[0]))) <= 2);
                RV2_CHECK(std::abs(static_cast<int>((got >> 8u) & 0xFFu)  - static_cast<int>(float_to_unorm8(exp[1]))) <= 2);
                RV2_CHECK(std::abs(static_cast<int>((got >> 16u) & 0xFFu) - static_cast<int>(float_to_unorm8(exp[2]))) <= 2);
                RV2_CHECK(std::abs(static_cast<int>((got >> 24u) & 0xFFu) - static_cast<int>(float_to_unorm8(exp[3]))) <= 2);
            }
        }

        std::printf("[PASS] [%s] V2.1 4x4 flipbook sub-UV + animated vColorBlend + ToLinear*0.8 parity & "
                    "0 unresolved white-ball leakage\n", tag);
    }
    return true;
}

// ============================================================================
// Suite 3: RTX 4080 Hardware Microbenchmark (`1,250,000` Live Particles @ 1080p)
//          Gates: CPU handoff+submit < 1.8 ms, GPU advance+sort < 5.0 ms
// ============================================================================

struct BenchMetrics {
    double cpu_p50_ms  = 0.0;
    double cpu_p95_ms  = 0.0;
    double gpu_p50_ms  = 0.0;
    double gpu_p95_ms  = 0.0;
    double draw_p50_ms = 0.0;
};

BenchMetrics run_hardware_microbenchmark_1250k(const D3d11Loader& loader) {
    Rv2ComPtr<Rv2ID3D11Device>        dev;
    Rv2ComPtr<Rv2ID3D11DeviceContext> ctx;
    RV2_CHECK(loader.create_device(kDriverTypeHardware, dev, ctx));
    DXGI_ADAPTER_DESC1 desc{};
    RV2_CHECK(rv2_test::describe_adapter(dev.get(), desc) && !rv2_test::is_software(desc));

    OffscreenTarget rt;
    rt.init(dev.get(), 1920u, 1080u);

    Rv2Config cfg{};
    cfg.enable           = true;
    cfg.gpu_fx           = true;
    cfg.max_particles    = kDefaultMaxParticles; // 1,572,864 pool
    cfg.max_spawn_events = kDefaultMaxSpawnEvents;
    cfg.max_emitters     = 4096u;

    Rv2GpuFxEngine engine;
    RV2_CHECK(engine.init(dev.get(), cfg));

    // Configure 256 active emitters with gravity, drag, spin, and size/alpha curves
    Rv2SceneSnapshot snap{};
    snap.gen.scene_gen = 1u;
    snap.clock.dt_real = 0.016f;
    snap.camera        = make_ortho_camera();
    snap.emitters.resize(256u);
    for (uint32_t e = 0u; e < 256u; ++e) {
        auto& em = snap.emitters[e];
        em.emitter_slot     = e;
        em.world_pos_drag   = {0.0f, 0.0f, 0.0f, 0.35f};
        em.force_accel_spin = {0.0f, -0.05f, 0.0f, 0.5f};
        em.size_alpha_curve = {0.8f, 1.4f, 0.1f, 0.2f};
        em.blend_group_id   = e % 3u;
        em.flags            = kRv2EmitterFlagWorldSpace | kRv2EmitterFlagAlive;
    }

    // Populate exactly 1,250,000 live resident particles across 20 warmup batches of 62,500
    constexpr uint32_t kPreBatch  = 62500u;
    constexpr uint32_t kPreFrames = 20u; // 20 * 62,500 = 1,250,000 live particles!
    Rv2SpscRing<Rv2ParticleSpawnEvent, 65536> spawn_ring;
    std::vector<Rv2ParticleSpawnEvent> batch(kPreBatch);

    for (uint32_t f = 0u; f < kPreFrames; ++f) {
        for (uint32_t i = 0u; i < kPreBatch; ++i) {
            const uint32_t gid = f * kPreBatch + i;
            auto& ev = batch[i];
            ev.pos_size = {
                (static_cast<float>((gid * 73u) & 2047u) / 1024.0f) - 1.0f,
                (static_cast<float>((gid * 137u) & 2047u) / 1024.0f) - 1.0f,
                0.05f + 0.90f * (static_cast<float>((gid * 29u) & 1023u) / 1023.0f),
                0.002f
            };
            ev.vel_rot = {
                0.02f * ((gid & 1u) ? 1.0f : -1.0f),
                0.02f * ((gid & 2u) ? 1.0f : -1.0f),
                0.005f,
                0.1f
            };
            ev.color_rgba     = {0.9f, 0.5f, 0.2f, 0.25f};
            ev.lifetime_s     = 60.0f; // Remains alive throughout entire benchmark window
            ev.blend_group_id = rv2_pack_emitter_blend(
                static_cast<uint16_t>(gid & 255u),
                static_cast<uint16_t>(gid % 3u));
        }
        RV2_CHECK(spawn_ring.push_batch(batch.data(), batch.size()) == batch.size());
        snap.camera.frame_seq = f + 1u;
        RV2_CHECK(engine.step_from_snapshot_and_ring(snap, spawn_ring) == Rv2GpuFxStatus::Ok);
    }

    // Prepare steady-state per-frame spawn payload (2,048 new events/frame via SPSC ring,
    // staying below 1,572,864 pool cap across 12 warmup + 64 timed frames: 1,250,000 + 76*2048 = 1,405,648)
    constexpr uint32_t kSteadySpawns = 2048u;
    constexpr size_t   kWarmup       = 12u;
    constexpr size_t   kSamples      = 64u;
    std::vector<Rv2ParticleSpawnEvent> steady_batch(kSteadySpawns);
    for (uint32_t i = 0u; i < kSteadySpawns; ++i) {
        auto& ev = steady_batch[i];
        ev.pos_size       = {0.0f, 0.0f, 0.2f + 0.6f * (static_cast<float>(i & 255u) / 255.0f), 0.002f};
        ev.vel_rot        = {0.05f, 0.03f, 0.0f, 0.0f};
        ev.color_rgba     = {0.3f, 0.7f, 1.0f, 0.3f};
        ev.lifetime_s     = 30.0f;
        ev.blend_group_id = rv2_pack_emitter_blend(static_cast<uint16_t>(i & 255u), static_cast<uint16_t>(i % 3u));
    }

    auto make_query = [&](uint32_t kind) {
        Rv2ComPtr<Rv2ID3D11Query> q;
        Rv2QueryDesc qd{kind, 0u};
        RV2_CHECK(SUCCEEDED(dev->lpVtbl->CreateQuery(dev.get(), &qd, q.put())));
        return q;
    };

    std::array<Rv2ComPtr<Rv2ID3D11Query>, kSamples>     q_disjoint;
    std::array<Rv2ComPtr<Rv2ID3D11Query>, kSamples * 3> q_ts;
    for (size_t i = 0u; i < kSamples; ++i) q_disjoint[i] = make_query(d3d::kQueryTimestampDisjoint);
    for (auto& q : q_ts) q = make_query(d3d::kQueryTimestamp);

    const float dark[4] = {0.02f, 0.02f, 0.04f, 1.0f};
    rt.bind_and_clear(ctx.get(), dark);

    std::vector<double> cpu_handoff_submit_ms;
    cpu_handoff_submit_ms.reserve(kSamples);

    for (size_t step = 0u; step < kWarmup + kSamples; ++step) {
        RV2_CHECK(spawn_ring.push_batch(steady_batch.data(), steady_batch.size()) == steady_batch.size());
        snap.camera.frame_seq = static_cast<uint32_t>(kPreFrames + 1u + step);
        rt.bind_no_clear(ctx.get());

        const bool timed = (step >= kWarmup);
        const size_t si  = timed ? (step - kWarmup) : 0u;

        if (timed) {
            ctx->lpVtbl->Begin(ctx.get(), q_disjoint[si].get());
            ctx->lpVtbl->End(ctx.get(), q_ts[si * 3u + 0u].get());
        }

        const int64_t cpu_t0 = rv2_qpc_now();
        for (uint32_t e = 0u; e < 256u; ++e) {
            (void)engine.drain_tracker().advance_before_spawn(e, 0.016f);
            (void)engine.drain_tracker().record_spawn(e, 30.0f, kSteadySpawns / 256u);
        }
        RV2_CHECK(engine.step_from_snapshot_and_ring(snap, spawn_ring) == Rv2GpuFxStatus::Ok);
        if (timed) {
            ctx->lpVtbl->End(ctx.get(), q_ts[si * 3u + 1u].get());
        }
        RV2_CHECK(engine.record_draws(ctx.get(), Rv2GpuFxDrawMode::IndexedIndirect));
        const int64_t cpu_t1 = rv2_qpc_now();

        if (timed) {
            ctx->lpVtbl->End(ctx.get(), q_ts[si * 3u + 2u].get());
            ctx->lpVtbl->End(ctx.get(), q_disjoint[si].get());
            cpu_handoff_submit_ms.push_back(rv2_qpc_to_ms(cpu_t1 - cpu_t0));
        }
    }

    ctx->lpVtbl->Flush(ctx.get());

    auto wait_query = [&](Rv2ID3D11Query* q, void* dst, uint32_t sz) {
        const ULONGLONG deadline = ::GetTickCount64() + 15000ULL;
        HRESULT hr = S_FALSE;
        while ((hr = ctx->lpVtbl->GetData(ctx.get(), q, dst, sz, 0u)) == S_FALSE) {
            RV2_CHECK(::GetTickCount64() < deadline);
            ::Sleep(1);
        }
        RV2_CHECK(hr == S_OK);
    };

    std::vector<double> gpu_advance_sort_ms;
    std::vector<double> gpu_draw_ms;
    gpu_advance_sort_ms.reserve(kSamples);
    gpu_draw_ms.reserve(kSamples);

    for (size_t i = 0u; i < kSamples; ++i) {
        Rv2QueryDataTimestampDisjoint dj{};
        wait_query(q_disjoint[i].get(), &dj, sizeof(dj));
        if (dj.Disjoint || dj.Frequency == 0u) continue;

        uint64_t t0 = 0u, t1 = 0u, t2 = 0u;
        wait_query(q_ts[i * 3u + 0u].get(), &t0, sizeof(t0));
        wait_query(q_ts[i * 3u + 1u].get(), &t1, sizeof(t1));
        wait_query(q_ts[i * 3u + 2u].get(), &t2, sizeof(t2));

        const double scale = 1000.0 / static_cast<double>(dj.Frequency);
        gpu_advance_sort_ms.push_back(static_cast<double>(t1 - t0) * scale);
        gpu_draw_ms.push_back(static_cast<double>(t2 - t1) * scale);
    }

    RV2_CHECK(gpu_advance_sort_ms.size() >= kSamples / 2u);
    auto cnt_end = readback_buffer<uint32_t>(dev.get(), ctx.get(), engine.active_counters_buffer(), 5u);
    RV2_CHECK(cnt_end[2] >= 1250000u && cnt_end[4] == 0u);

    std::sort(cpu_handoff_submit_ms.begin(), cpu_handoff_submit_ms.end());
    std::sort(gpu_advance_sort_ms.begin(), gpu_advance_sort_ms.end());
    std::sort(gpu_draw_ms.begin(), gpu_draw_ms.end());

    auto pct = [](const std::vector<double>& v, double p) {
        const size_t idx = std::min(v.size() - 1u, static_cast<size_t>(p * static_cast<double>(v.size())));
        return v[idx];
    };

    BenchMetrics m{};
    m.cpu_p50_ms  = pct(cpu_handoff_submit_ms, 0.50);
    m.cpu_p95_ms  = pct(cpu_handoff_submit_ms, 0.95);
    m.gpu_p50_ms  = pct(gpu_advance_sort_ms, 0.50);
    m.gpu_p95_ms  = pct(gpu_advance_sort_ms, 0.95);
    m.draw_p50_ms = pct(gpu_draw_ms, 0.50);

    std::printf("[BENCH] [Hardware RTX 4080] live_particles=%u..%u (3 blend groups, 256 emitters, 2048 spawns/f)\n",
                1250000u, cnt_end[2]);
    std::printf("        CPU handoff + submit : p50 = %.3f ms, p95 = %.3f ms  (gate < 1.800 ms)\n",
                m.cpu_p50_ms, m.cpu_p95_ms);
    std::printf("        GPU advance + sort   : p50 = %.3f ms, p95 = %.3f ms  (gate < 5.000 ms)\n",
                m.gpu_p50_ms, m.gpu_p95_ms);
    std::printf("        GPU indirect draw    : p50 = %.3f ms @ 1920x1080\n",
                m.draw_p50_ms);

    RV2_CHECK(m.cpu_p50_ms < 1.8);
    RV2_CHECK(m.gpu_p50_ms < 5.0);

    // Cleanly tear down and verify raw hardware device refcount returns to 0
    rt.reset();
    for (auto& q : q_ts) q.reset();
    for (auto& q : q_disjoint) q.reset();
    engine.shutdown();

    Rv2ID3D11DeviceContext* raw_c = ctx.detach();
    Rv2ID3D11Device*        raw_d = dev.detach();
    (void)raw_c->lpVtbl->Release(raw_c);
    RV2_CHECK(raw_d->lpVtbl->Release(raw_d) == 0u);
    return m;
}

static void test_rc11g_particle_fx_sdk_views() {
    namespace v462 = ::mts::sdk::gen::win64_v462_9281;
    using SlotV    = ::mts::sdk::ParticleSlotConstView<v462::CPdxParticleSlotLayout>;
    using RSlotV   = ::mts::sdk::ParticleRenderSlotConstView<v462::CPdxParticleRenderSlotLayout>;
    using EDefV    = ::mts::sdk::ParticleEmitterDefConstView<v462::CPdxParticleEmitterDefLayout>;
    using CurveV   = ::mts::sdk::ParticleCurveConstView<v462::CPdxParticleCurveLayout>;
    using ModV     = ::mts::sdk::CurveModifierConstView<v462::CPdxCurveModifierLayout>;
    using TexBktV  = ::mts::sdk::ParticleTexBucketEntryConstView<v462::CPdxParticleTexBucketEntryLayout>;
    using BeamMgrV = ::mts::sdk::BeamGraphicsMgrView<v462::CBeamGraphicsMgrLayout>;
    using BeamArrV = ::mts::sdk::BeamRenderArrayView<v462::CBeamRenderArrayLayout>;

    static_assert(v462::CPdxParticleSlotLayout::kKnownExactSize == 92u);
    static_assert(v462::CPdxParticleRenderSlotLayout::kKnownExactSize == 40u);
    static_assert(v462::CPdxParticleEmitterDefLayout::kKnownExactSize == 2312u);
    static_assert(v462::CPdxParticleEmitterLayout::kKnownExactSize == 136u);
    static_assert(v462::CPdxParticlePassGroupLayout::kKnownExactSize == 32u);
    static_assert(v462::CPdxParticleTexBucketEntryLayout::kKnownExactSize == 20u);
    static_assert(v462::SBeamRenderInstanceLayout::kKnownExactSize == 72u);

    alignas(16) std::uint8_t slot_buf[v462::CPdxParticleSlotLayout::kKnownExactSize]{};
    const float age_v = 1.25f, life_v = 4.5f, bsz_v = 8.0f, broll_v = 30.0f, bspin_v = -15.0f;
    const float bcol[4] = {0.2f, 0.4f, 0.6f, 0.8f};
    std::memcpy(slot_buf + v462::CPdxParticleSlotLayout::kAgeOffset.bytes(), &age_v, sizeof(float));
    std::memcpy(slot_buf + v462::CPdxParticleSlotLayout::kLifetimeOffset.bytes(), &life_v, sizeof(float));
    std::memcpy(slot_buf + v462::CPdxParticleSlotLayout::kBaseSizeOffset.bytes(), &bsz_v, sizeof(float));
    std::memcpy(slot_buf + v462::CPdxParticleSlotLayout::kBaseRollDegOffset.bytes(), &broll_v, sizeof(float));
    std::memcpy(slot_buf + v462::CPdxParticleSlotLayout::kBaseSpinZDegOffset.bytes(), &bspin_v, sizeof(float));
    std::memcpy(slot_buf + v462::CPdxParticleSlotLayout::kBaseCol0Offset.bytes(), bcol, sizeof(bcol));
    const auto sv = SlotV::from_raw(slot_buf);
    RV2_CHECK(sv.age() == 1.25f && sv.lifetime() == 4.5f && sv.base_size() == 8.0f);
    RV2_CHECK(sv.base_roll_deg() == 30.0f && sv.base_spin_z_deg() == -15.0f);
    RV2_CHECK(sv.base_col_0() == 0.2f && sv.base_col_3() == 0.8f);

    alignas(16) std::uint8_t rslot_buf[v462::CPdxParticleRenderSlotLayout::kKnownExactSize]{};
    const float roll_now = 42.5f;
    std::memcpy(rslot_buf + v462::CPdxParticleRenderSlotLayout::kRollDegOffset.bytes(), &roll_now, sizeof(float));
    rslot_buf[v462::CPdxParticleRenderSlotLayout::kTileXOffset.bytes()] = 3u;
    rslot_buf[v462::CPdxParticleRenderSlotLayout::kTileYOffset.bytes()] = 7u;
    const auto rsv = RSlotV::from_raw(rslot_buf);
    RV2_CHECK(rsv.roll_deg() == 42.5f && rsv.tile_x() == 3u && rsv.tile_y() == 7u);

    alignas(16) std::uint8_t edef_buf[v462::CPdxParticleEmitterDefLayout::kKnownExactSize]{};
    const std::int32_t tx = 4, ty = 2, fcnt = 0;
    const float acyc = 2.0f;
    std::memcpy(edef_buf + v462::CPdxParticleEmitterDefLayout::kTilesXOffset.bytes(), &tx, sizeof(tx));
    std::memcpy(edef_buf + v462::CPdxParticleEmitterDefLayout::kTilesYOffset.bytes(), &ty, sizeof(ty));
    edef_buf[v462::CPdxParticleEmitterDefLayout::kAnimSheetOffset.bytes()] = 1u;
    std::memcpy(edef_buf + v462::CPdxParticleEmitterDefLayout::kAnimCyclesOffset.bytes(), &acyc, sizeof(acyc));
    std::memcpy(edef_buf + v462::CPdxParticleEmitterDefLayout::kForceCountOffset.bytes(), &fcnt, sizeof(fcnt));
    const auto edv = EDefV::from_raw(edef_buf);
    RV2_CHECK(edv.tiles_x() == 4 && edv.tiles_y() == 2 && edv.anim_sheet() == 1u && edv.anim_cycles() == 2.0f && edv.force_count() == 0);
    RV2_CHECK(edv.size_curve_ptr() == edef_buf + v462::CPdxParticleEmitterDefLayout::kSizeCurveOffset.bytes());
    RV2_CHECK(edv.color3_curve_ptr() == edef_buf + v462::CPdxParticleEmitterDefLayout::kColor3CurveOffset.bytes());

    alignas(16) std::uint8_t curve_buf[v462::CPdxParticleCurveLayout::kKnownExactSize]{};
    alignas(16) std::uint8_t mod_buf[v462::CPdxCurveModifierLayout::kKnownExactSize]{};
    const void* mod_ptrs[1] = {mod_buf};
    const void* const* mod_arr_ptr = mod_ptrs;
    const std::uintptr_t over_life_va = 0x12345678ULL;
    const std::int32_t mcnt = 1, mop = 1, mdom = 3;
    const float dend = 1.0f;
    std::memcpy(curve_buf + v462::CPdxParticleCurveLayout::kOverLifeFnOffset.bytes(), &over_life_va, sizeof(over_life_va));
    std::memcpy(curve_buf + v462::CPdxParticleCurveLayout::kModifiersPtrOffset.bytes(), &mod_arr_ptr, sizeof(mod_arr_ptr));
    std::memcpy(curve_buf + v462::CPdxParticleCurveLayout::kModifierCountOffset.bytes(), &mcnt, sizeof(mcnt));
    std::memcpy(mod_buf + v462::CPdxCurveModifierLayout::kDomainEndOffset.bytes(), &dend, sizeof(dend));
    std::memcpy(mod_buf + v462::CPdxCurveModifierLayout::kOpOffset.bytes(), &mop, sizeof(mop));
    std::memcpy(mod_buf + v462::CPdxCurveModifierLayout::kDomainOffset.bytes(), &mdom, sizeof(mdom));
    mod_buf[v462::CPdxCurveModifierLayout::kLoopFlagOffset.bytes()] = 0u;
    const auto cv = CurveV::from_raw(curve_buf);
    const auto mv = ModV::from_raw(mod_buf);
    RV2_CHECK(cv.over_life_fn() == 0x12345678ULL && cv.modifier_count() == 1 && cv.modifiers_ptr()[0] == mod_buf);
    RV2_CHECK(mv.domain_end() == 1.0f && mv.op() == 1 && mv.domain() == 3 && mv.loop_flag() == 0u);

    alignas(16) std::uint8_t tb_buf[v462::CPdxParticleTexBucketEntryLayout::kKnownExactSize]{};
    const std::int32_t tkey = 99;
    const float hpw = 64.0f, hph = 32.0f, cols = 4.0f, rows = 2.0f;
    std::memcpy(tb_buf + v462::CPdxParticleTexBucketEntryLayout::kTexKeyOffset.bytes(), &tkey, sizeof(tkey));
    std::memcpy(tb_buf + v462::CPdxParticleTexBucketEntryLayout::kHalfPixWOffset.bytes(), &hpw, sizeof(hpw));
    std::memcpy(tb_buf + v462::CPdxParticleTexBucketEntryLayout::kHalfPixHOffset.bytes(), &hph, sizeof(hph));
    std::memcpy(tb_buf + v462::CPdxParticleTexBucketEntryLayout::kColsOffset.bytes(), &cols, sizeof(cols));
    std::memcpy(tb_buf + v462::CPdxParticleTexBucketEntryLayout::kRowsOffset.bytes(), &rows, sizeof(rows));
    const auto tbv = TexBktV::from_raw(tb_buf);
    RV2_CHECK(tbv.tex_key() == 99 && tbv.half_pix_w() == 64.0f && tbv.half_pix_h() == 32.0f && tbv.cols() == 4.0f && tbv.rows() == 2.0f);

    alignas(16) std::uint8_t bmgr_buf[v462::CBeamGraphicsMgrLayout::kMinReadableSize]{};
    alignas(16) std::uint8_t beam_items[v462::SBeamRenderInstanceLayout::kKnownExactSize]{};
    const std::uintptr_t items_va = reinterpret_cast<std::uintptr_t>(beam_items);
    const std::int32_t bcap = 2048, bcnt = 17;
    std::memcpy(bmgr_buf + v462::CBeamGraphicsMgrLayout::kItemsOffset.bytes(), &items_va, sizeof(items_va));
    std::memcpy(bmgr_buf + v462::CBeamGraphicsMgrLayout::kCapacityOffset.bytes(), &bcap, sizeof(bcap));
    std::memcpy(bmgr_buf + v462::CBeamGraphicsMgrLayout::kCountOffset.bytes(), &bcnt, sizeof(bcnt));
    const auto bmv = BeamMgrV::from_raw(bmgr_buf);
    RV2_CHECK(bmv.items_va() == items_va && bmv.capacity() == 2048 && bmv.count() == 17);
    const auto bav = BeamArrV::from_raw(bmv.beam_array_ptr());
    RV2_CHECK(bav.items() == beam_items && bav.count() == 17);
    bav.set_count(0);
    RV2_CHECK(bmv.count() == 0);
}

} // namespace

int main(int argc, char** argv) {
    try {
        bool warp_only = false;
        bool hw_only   = false;
        for (int i = 1; i < argc; ++i) {
            if (std::strcmp(argv[i], "--warp") == 0) warp_only = true;
            if (std::strcmp(argv[i], "--hw-only") == 0) hw_only = true;
        }

        std::puts("=== Render V2 GPUFX Verification & Microbenchmark Suite ===");
        test_rc11g_particle_fx_sdk_views();
        test_cpu_emitter_drain_and_rng_zero_drift();

        RV2_CHECK(!(warp_only && hw_only));
        D3d11Loader loader;
        if (!warp_only) {
            const bool physical = run_gpu_functional_suite(loader, kDriverTypeHardware, "Hardware");
            RV2_CHECK(physical || !hw_only);
            if (physical) (void)run_hardware_microbenchmark_1250k(loader);
        }
        if (!hw_only) {
            RV2_CHECK(run_gpu_functional_suite(loader, kDriverTypeWarp, "WARP"));
        }

        std::puts("=== [ALL PASS] test_rv2_gpu_fx completed with 0 failures and 0 COM leaks ===");
        return 0;
    } catch (const std::exception& e) {
        std::fprintf(stderr, "[FAIL] test_rv2_gpu_fx: %s\n", e.what());
        return 1;
    }
}
