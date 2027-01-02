#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif

#include <windows.h>
#include <d3d11_1.h>

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <limits>
#include <string>
#include <thread>
#include <vector>

#include "opt_trail_vb.h"

// ============================================================================
// Compile-time cross-check of pure COM ABI structs/constants vs <d3d11_1.h>
// ============================================================================
static_assert(sizeof(mts::trail_vb::TrailComBufferDesc)        == sizeof(D3D11_BUFFER_DESC));
static_assert(sizeof(mts::trail_vb::TrailComSubresourceData)   == sizeof(D3D11_SUBRESOURCE_DATA));
static_assert(sizeof(mts::trail_vb::TrailComMappedSubresource) == sizeof(D3D11_MAPPED_SUBRESOURCE));
static_assert(sizeof(mts::trail_vb::TrailComBox)               == sizeof(D3D11_BOX));
static_assert(sizeof(mts::trail_vb::detail_com::TrailFeatureDataD3d11Options) == sizeof(D3D11_FEATURE_DATA_D3D11_OPTIONS));
static_assert(mts::trail_vb::d3d_const::kUsageDefault          == D3D11_USAGE_DEFAULT);
static_assert(mts::trail_vb::d3d_const::kUsageDynamic          == D3D11_USAGE_DYNAMIC);
static_assert(mts::trail_vb::d3d_const::kUsageStaging          == D3D11_USAGE_STAGING);
static_assert(mts::trail_vb::d3d_const::kBindVertexBuffer      == D3D11_BIND_VERTEX_BUFFER);
static_assert(mts::trail_vb::d3d_const::kBindConstantBuffer    == D3D11_BIND_CONSTANT_BUFFER);
static_assert(mts::trail_vb::d3d_const::kCpuAccessWrite        == D3D11_CPU_ACCESS_WRITE);
static_assert(mts::trail_vb::d3d_const::kCpuAccessRead         == D3D11_CPU_ACCESS_READ);
static_assert(mts::trail_vb::d3d_const::kMapRead               == D3D11_MAP_READ);
static_assert(mts::trail_vb::d3d_const::kMapWriteDiscard       == D3D11_MAP_WRITE_DISCARD);
static_assert(mts::trail_vb::d3d_const::kContextImmediate      == D3D11_DEVICE_CONTEXT_IMMEDIATE);
static_assert(mts::trail_vb::d3d_const::kFeatureD3d11Options   == D3D11_FEATURE_D3D11_OPTIONS);
static_assert(mts::trail_vb::d3d_const::kDxgiErrorDeviceRemoved == DXGI_ERROR_DEVICE_REMOVED);
static_assert(mts::trail_vb::d3d_const::kDxgiErrorDeviceHung    == DXGI_ERROR_DEVICE_HUNG);
static_assert(mts::trail_vb::d3d_const::kDxgiErrorDeviceReset   == DXGI_ERROR_DEVICE_RESET);
static_assert(offsetof(mts::trail_vb::detail_com::ComDeviceVtbl, CheckFeatureSupport) == 33u * sizeof(void*));
static_assert(offsetof(mts::trail_vb::detail_com::ComDeviceContextVtbl, VSSetConstantBuffers) == 7u * sizeof(void*));
static_assert(offsetof(mts::trail_vb::detail_com::ComDeviceContextVtbl, PSSetConstantBuffers) == 16u * sizeof(void*));
static_assert(offsetof(mts::trail_vb::detail_com::ComDeviceContextVtbl, VSGetConstantBuffers) == 72u * sizeof(void*));
static_assert(offsetof(mts::trail_vb::detail_com::ComDeviceContextVtbl, PSGetConstantBuffers) == 77u * sizeof(void*));
static_assert(offsetof(mts::trail_vb::detail_com::ComDeviceContext1Vtbl, VSSetConstantBuffers1) == 119u * sizeof(void*));
static_assert(offsetof(mts::trail_vb::detail_com::ComDeviceContext1Vtbl, PSSetConstantBuffers1) == 123u * sizeof(void*));
static_assert(offsetof(mts::trail_vb::detail_com::ComDeviceContext1Vtbl, VSGetConstantBuffers1) == 125u * sizeof(void*));
static_assert(offsetof(mts::trail_vb::detail_com::ComDeviceContext1Vtbl, PSGetConstantBuffers1) == 129u * sizeof(void*));

namespace {

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(expr)                                                                         \
    do {                                                                                    \
        if (!(expr)) {                                                                      \
            std::printf("[FAIL] %s:%d: %s\n", __FILE__, __LINE__, #expr);                   \
            ++g_fail;                                                                       \
        } else {                                                                            \
            ++g_pass;                                                                       \
        }                                                                                   \
    } while (0)

using mts::trail_vb::TrailVertex;

// ============================================================================
// Mock D3D11 COM Objects inheriting real <d3d11_1.h> interfaces
// (exercises real MSVC x64 COM vtable slot indices end-to-end!)
// ============================================================================

struct MockBuffer final : public ID3D11Buffer {
    LONG                 ref_count = 1;
    D3D11_BUFFER_DESC    desc{};
    std::vector<uint8_t> data;
    std::vector<uint8_t> staging_data;

    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID, void**) override { return E_NOINTERFACE; }
    ULONG   STDMETHODCALLTYPE AddRef() override { return static_cast<ULONG>(InterlockedIncrement(&ref_count)); }
    ULONG   STDMETHODCALLTYPE Release() override {
        LONG r = InterlockedDecrement(&ref_count);
        if (r == 0) {
            delete this;
        }
        return static_cast<ULONG>(r);
    }
    void STDMETHODCALLTYPE GetDevice(ID3D11Device**) override {}
    HRESULT STDMETHODCALLTYPE GetPrivateData(REFGUID, UINT*, void*) override { return E_FAIL; }
    HRESULT STDMETHODCALLTYPE SetPrivateData(REFGUID, UINT, const void*) override { return E_FAIL; }
    HRESULT STDMETHODCALLTYPE SetPrivateDataInterface(REFGUID, const IUnknown*) override { return E_FAIL; }
    void STDMETHODCALLTYPE GetType(D3D11_RESOURCE_DIMENSION* pDim) override { if (pDim) *pDim = D3D11_RESOURCE_DIMENSION_BUFFER; }
    void STDMETHODCALLTYPE SetEvictionPriority(UINT) override {}
    UINT STDMETHODCALLTYPE GetEvictionPriority() override { return 0; }
    void STDMETHODCALLTYPE GetDesc(D3D11_BUFFER_DESC* pDesc) override { *pDesc = desc; }
};

struct RecordedDraw {
    uint32_t                 vert_count = 0;
    uint32_t                 start_vert = 0;
    std::vector<TrailVertex> verts;
    float                    cb80[20]{};
    void*                    tex        = nullptr;
};

struct MockState {
    HRESULT removed_reason      = S_OK;
    HRESULT map_fail_hr = E_OUTOFMEMORY;
    int     fail_map_at_call    = -1; // 1-based call index to fail Map(DISCARD)
    int     map_discard_calls   = 0;
    int     cb_map_discard_calls = 0;
    int     map_read_calls      = 0;
    int     buffers_created     = 0;
    bool    corrupt_next_staging = false;
    bool    corrupt_cb_staging   = false;
    bool    cb_offsetting        = true;
    bool    qi_ctx1_ok           = true;
    bool    fail_cb_map          = false;
    D3D11_DEVICE_CONTEXT_TYPE ctx_type = D3D11_DEVICE_CONTEXT_IMMEDIATE;

    ID3D11Buffer* bound_vb     = nullptr;
    uint32_t      bound_stride = 0;
    uint32_t      bound_offset = 0;
    bool          is_mapped    = false;
    bool          cb_is_mapped = false;

    ID3D11Buffer* vs_cb0       = nullptr;
    UINT          vs_cb0_fc    = 0;
    UINT          vs_cb0_nc    = 0;
    ID3D11Buffer* ps_cb0       = nullptr;
    UINT          ps_cb0_fc    = 0;
    UINT          ps_cb0_nc    = 0;
    int           direct_draw_calls = 0;
    int           ensure_ctx_calls  = 0;

    std::vector<RecordedDraw> draws;
    float                     last_cb80[20]{};
    void*                     last_tex = nullptr;
    int                       orig_render_calls = 0;
    int                       orig_trail_calls  = 0;
    std::vector<void*>        orig_trails_seen;
    int                       tail_calls        = 0;
    void*                     last_tail_obj     = nullptr;
    const void*               last_tail_arg1    = nullptr;
    float                     last_tail_param   = 0.0f;
    int                       cb_updates        = 0;
    int                       cb_binds          = 0;
    int                       tex_binds         = 0;
    int                       state_binds       = 0;
    int                       topo_binds        = 0;
};

struct MockDevice final : public ID3D11Device {
    LONG       ref_count = 1;
    MockState* state     = nullptr;
    std::vector<MockBuffer*> live_check_list;

    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID, void**) override { return E_NOINTERFACE; }
    ULONG   STDMETHODCALLTYPE AddRef() override { return static_cast<ULONG>(InterlockedIncrement(&ref_count)); }
    ULONG   STDMETHODCALLTYPE Release() override { return static_cast<ULONG>(InterlockedDecrement(&ref_count)); }
    HRESULT STDMETHODCALLTYPE CreateBuffer(const D3D11_BUFFER_DESC* pDesc, const D3D11_SUBRESOURCE_DATA* pInit, ID3D11Buffer** ppBuf) override {
        if (!pDesc || !ppBuf) return E_INVALIDARG;
        auto* b = new MockBuffer();
        b->desc = *pDesc;
        b->data.assign(pDesc->ByteWidth, 0u);
        if (pInit && pInit->pSysMem) {
            std::memcpy(b->data.data(), pInit->pSysMem, pDesc->ByteWidth);
        }
        *ppBuf = b;
        if (state) ++state->buffers_created;
        return S_OK;
    }
    HRESULT STDMETHODCALLTYPE CreateTexture1D(const D3D11_TEXTURE1D_DESC*, const D3D11_SUBRESOURCE_DATA*, ID3D11Texture1D**) override { return E_NOTIMPL; }
    HRESULT STDMETHODCALLTYPE CreateTexture2D(const D3D11_TEXTURE2D_DESC*, const D3D11_SUBRESOURCE_DATA*, ID3D11Texture2D**) override { return E_NOTIMPL; }
    HRESULT STDMETHODCALLTYPE CreateTexture3D(const D3D11_TEXTURE3D_DESC*, const D3D11_SUBRESOURCE_DATA*, ID3D11Texture3D**) override { return E_NOTIMPL; }
    HRESULT STDMETHODCALLTYPE CreateShaderResourceView(ID3D11Resource*, const D3D11_SHADER_RESOURCE_VIEW_DESC*, ID3D11ShaderResourceView**) override { return E_NOTIMPL; }
    HRESULT STDMETHODCALLTYPE CreateUnorderedAccessView(ID3D11Resource*, const D3D11_UNORDERED_ACCESS_VIEW_DESC*, ID3D11UnorderedAccessView**) override { return E_NOTIMPL; }
    HRESULT STDMETHODCALLTYPE CreateRenderTargetView(ID3D11Resource*, const D3D11_RENDER_TARGET_VIEW_DESC*, ID3D11RenderTargetView**) override { return E_NOTIMPL; }
    HRESULT STDMETHODCALLTYPE CreateDepthStencilView(ID3D11Resource*, const D3D11_DEPTH_STENCIL_VIEW_DESC*, ID3D11DepthStencilView**) override { return E_NOTIMPL; }
    HRESULT STDMETHODCALLTYPE CreateInputLayout(const D3D11_INPUT_ELEMENT_DESC*, UINT, const void*, SIZE_T, ID3D11InputLayout**) override { return E_NOTIMPL; }
    HRESULT STDMETHODCALLTYPE CreateVertexShader(const void*, SIZE_T, ID3D11ClassLinkage*, ID3D11VertexShader**) override { return E_NOTIMPL; }
    HRESULT STDMETHODCALLTYPE CreateGeometryShader(const void*, SIZE_T, ID3D11ClassLinkage*, ID3D11GeometryShader**) override { return E_NOTIMPL; }
    HRESULT STDMETHODCALLTYPE CreateGeometryShaderWithStreamOutput(const void*, SIZE_T, const D3D11_SO_DECLARATION_ENTRY*, UINT, const UINT*, UINT, UINT, ID3D11ClassLinkage*, ID3D11GeometryShader**) override { return E_NOTIMPL; }
    HRESULT STDMETHODCALLTYPE CreatePixelShader(const void*, SIZE_T, ID3D11ClassLinkage*, ID3D11PixelShader**) override { return E_NOTIMPL; }
    HRESULT STDMETHODCALLTYPE CreateHullShader(const void*, SIZE_T, ID3D11ClassLinkage*, ID3D11HullShader**) override { return E_NOTIMPL; }
    HRESULT STDMETHODCALLTYPE CreateDomainShader(const void*, SIZE_T, ID3D11ClassLinkage*, ID3D11DomainShader**) override { return E_NOTIMPL; }
    HRESULT STDMETHODCALLTYPE CreateComputeShader(const void*, SIZE_T, ID3D11ClassLinkage*, ID3D11ComputeShader**) override { return E_NOTIMPL; }
    HRESULT STDMETHODCALLTYPE CreateClassLinkage(ID3D11ClassLinkage**) override { return E_NOTIMPL; }
    HRESULT STDMETHODCALLTYPE CreateBlendState(const D3D11_BLEND_DESC*, ID3D11BlendState**) override { return E_NOTIMPL; }
    HRESULT STDMETHODCALLTYPE CreateDepthStencilState(const D3D11_DEPTH_STENCIL_DESC*, ID3D11DepthStencilState**) override { return E_NOTIMPL; }
    HRESULT STDMETHODCALLTYPE CreateRasterizerState(const D3D11_RASTERIZER_DESC*, ID3D11RasterizerState**) override { return E_NOTIMPL; }
    HRESULT STDMETHODCALLTYPE CreateSamplerState(const D3D11_SAMPLER_DESC*, ID3D11SamplerState**) override { return E_NOTIMPL; }
    HRESULT STDMETHODCALLTYPE CreateQuery(const D3D11_QUERY_DESC*, ID3D11Query**) override { return E_NOTIMPL; }
    HRESULT STDMETHODCALLTYPE CreatePredicate(const D3D11_QUERY_DESC*, ID3D11Predicate**) override { return E_NOTIMPL; }
    HRESULT STDMETHODCALLTYPE CreateCounter(const D3D11_COUNTER_DESC*, ID3D11Counter**) override { return E_NOTIMPL; }
    HRESULT STDMETHODCALLTYPE CreateDeferredContext(UINT, ID3D11DeviceContext**) override { return E_NOTIMPL; }
    HRESULT STDMETHODCALLTYPE OpenSharedResource(HANDLE, REFIID, void**) override { return E_NOTIMPL; }
    HRESULT STDMETHODCALLTYPE CheckFormatSupport(DXGI_FORMAT, UINT*) override { return E_NOTIMPL; }
    HRESULT STDMETHODCALLTYPE CheckMultisampleQualityLevels(DXGI_FORMAT, UINT, UINT*) override { return E_NOTIMPL; }
    void    STDMETHODCALLTYPE CheckCounterInfo(D3D11_COUNTER_INFO*) override {}
    HRESULT STDMETHODCALLTYPE CheckCounter(const D3D11_COUNTER_DESC*, D3D11_COUNTER_TYPE*, UINT*, LPSTR, UINT*, LPSTR, UINT*, LPSTR, UINT*) override { return E_NOTIMPL; }
    HRESULT STDMETHODCALLTYPE CheckFeatureSupport(D3D11_FEATURE Feature, void* pFeatureSupportData, UINT FeatureSupportDataSize) override {
        if (Feature == D3D11_FEATURE_D3D11_OPTIONS && pFeatureSupportData != nullptr &&
            FeatureSupportDataSize == sizeof(D3D11_FEATURE_DATA_D3D11_OPTIONS)) {
            auto* opts = static_cast<D3D11_FEATURE_DATA_D3D11_OPTIONS*>(pFeatureSupportData);
            std::memset(opts, 0, sizeof(*opts));
            opts->ConstantBufferOffsetting = (state && state->cb_offsetting) ? TRUE : FALSE;
            return S_OK;
        }
        return E_NOTIMPL;
    }
    HRESULT STDMETHODCALLTYPE GetPrivateData(REFGUID, UINT*, void*) override { return E_FAIL; }
    HRESULT STDMETHODCALLTYPE SetPrivateData(REFGUID, UINT, const void*) override { return E_FAIL; }
    HRESULT STDMETHODCALLTYPE SetPrivateDataInterface(REFGUID, const IUnknown*) override { return E_FAIL; }
    D3D_FEATURE_LEVEL STDMETHODCALLTYPE GetFeatureLevel() override { return D3D_FEATURE_LEVEL_11_1; }
    UINT    STDMETHODCALLTYPE GetCreationFlags() override { return 0; }
    HRESULT STDMETHODCALLTYPE GetDeviceRemovedReason() override { return state ? state->removed_reason : S_OK; }
    void    STDMETHODCALLTYPE GetImmediateContext(ID3D11DeviceContext**) override {}
    HRESULT STDMETHODCALLTYPE SetExceptionMode(UINT) override { return S_OK; }
    UINT    STDMETHODCALLTYPE GetExceptionMode() override { return 0; }
};

struct MockContext final : public ID3D11DeviceContext1 {
    LONG        ref_count = 1;
    MockDevice* dev       = nullptr;
    MockState*  state     = nullptr;

    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void** ppv) override {
        if (state && state->qi_ctx1_ok && ppv != nullptr &&
            std::memcmp(&riid, &mts::trail_vb::kIID_ID3D11DeviceContext1, sizeof(GUID)) == 0) {
            *ppv = static_cast<ID3D11DeviceContext1*>(this);
            AddRef();
            return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG   STDMETHODCALLTYPE AddRef() override { return static_cast<ULONG>(InterlockedIncrement(&ref_count)); }
    ULONG   STDMETHODCALLTYPE Release() override { return static_cast<ULONG>(InterlockedDecrement(&ref_count)); }
    void    STDMETHODCALLTYPE GetDevice(ID3D11Device** ppDev) override { *ppDev = dev; if (dev) dev->AddRef(); }
    HRESULT STDMETHODCALLTYPE GetPrivateData(REFGUID, UINT*, void*) override { return E_FAIL; }
    HRESULT STDMETHODCALLTYPE SetPrivateData(REFGUID, UINT, const void*) override { return E_FAIL; }
    HRESULT STDMETHODCALLTYPE SetPrivateDataInterface(REFGUID, const IUnknown*) override { return E_FAIL; }
    void STDMETHODCALLTYPE VSSetConstantBuffers(UINT StartSlot, UINT NumBuffers, ID3D11Buffer* const* ppCB) override {
        if (StartSlot == 0u && NumBuffers >= 1u && state != nullptr) {
            ID3D11Buffer* next = ppCB ? ppCB[0] : nullptr;
            if (next) next->AddRef();
            if (state->vs_cb0) state->vs_cb0->Release();
            state->vs_cb0 = next;
            state->vs_cb0_fc = 0u;
            state->vs_cb0_nc = 0u;
        }
    }
    void STDMETHODCALLTYPE PSSetShaderResources(UINT, UINT, ID3D11ShaderResourceView* const*) override {}
    void STDMETHODCALLTYPE PSSetShader(ID3D11PixelShader*, ID3D11ClassInstance* const*, UINT) override {}
    void STDMETHODCALLTYPE PSSetSamplers(UINT, UINT, ID3D11SamplerState* const*) override {}
    void STDMETHODCALLTYPE VSSetShader(ID3D11VertexShader*, ID3D11ClassInstance* const*, UINT) override {}
    void STDMETHODCALLTYPE DrawIndexed(UINT, UINT, INT) override {}
    void STDMETHODCALLTYPE Draw(UINT VertexCount, UINT StartVertexLocation) override {
        CHECK(state != nullptr && !state->is_mapped && !state->cb_is_mapped);
        CHECK(state->bound_vb != nullptr && state->bound_stride == 20u && state->bound_offset == 0u);
        ++state->direct_draw_calls;
        auto* buf = static_cast<MockBuffer*>(state->bound_vb);
        RecordedDraw d{};
        d.vert_count = VertexCount;
        d.start_vert = StartVertexLocation;
        d.verts.resize(VertexCount);
        const size_t byte_off = static_cast<size_t>(StartVertexLocation) * 20u;
        const size_t nbytes   = static_cast<size_t>(VertexCount) * 20u;
        CHECK(byte_off + nbytes <= buf->data.size());
        if (byte_off + nbytes <= buf->data.size()) {
            std::memcpy(d.verts.data(), buf->data.data() + byte_off, nbytes);
        }
        if (state->vs_cb0 != nullptr && (static_cast<MockBuffer*>(state->vs_cb0)->desc.BindFlags & D3D11_BIND_CONSTANT_BUFFER) != 0u) {
            auto* cb = static_cast<MockBuffer*>(state->vs_cb0);
            const size_t cb_off = static_cast<size_t>(state->vs_cb0_fc) * 16u;
            if (cb_off + 80u <= cb->data.size()) {
                std::memcpy(d.cb80, cb->data.data() + cb_off, 80u);
            } else {
                std::memcpy(d.cb80, state->last_cb80, sizeof(d.cb80));
            }
        } else {
            std::memcpy(d.cb80, state->last_cb80, sizeof(d.cb80));
        }
        d.tex = state->last_tex;
        state->draws.push_back(std::move(d));
    }
    HRESULT STDMETHODCALLTYPE Map(ID3D11Resource* pRes, UINT, D3D11_MAP MapType, UINT, D3D11_MAPPED_SUBRESOURCE* pMapped) override {
        if (!pRes || !pMapped) return E_INVALIDARG;
        auto* buf = static_cast<MockBuffer*>(pRes);
        if (MapType == D3D11_MAP_WRITE_DISCARD) {
            if ((buf->desc.BindFlags & D3D11_BIND_CONSTANT_BUFFER) != 0u) {
                ++state->cb_map_discard_calls;
                if (state->fail_cb_map) return E_OUTOFMEMORY;
                std::fill(buf->data.begin(), buf->data.end(), uint8_t{0xBB});
                pMapped->pData = buf->data.data();
                pMapped->RowPitch = buf->desc.ByteWidth;
                pMapped->DepthPitch = buf->desc.ByteWidth;
                state->cb_is_mapped = true;
                return S_OK;
            }
            ++state->map_discard_calls;
            if (state->fail_map_at_call > 0 && state->map_discard_calls == state->fail_map_at_call) {
                return state->map_fail_hr;
            }
            std::fill(buf->data.begin(), buf->data.end(), uint8_t{0xAA});
            pMapped->pData = buf->data.data();
            pMapped->RowPitch = buf->desc.ByteWidth;
            pMapped->DepthPitch = buf->desc.ByteWidth;
            state->is_mapped = true;
            return S_OK;
        }
        if (MapType == D3D11_MAP_READ) {
            ++state->map_read_calls;
            if (state->corrupt_next_staging && buf->desc.ByteWidth > 256u && !buf->data.empty()) {
                state->corrupt_next_staging = false;
                buf->data[0] ^= 0xFFu;
            }
            if (state->corrupt_cb_staging && buf->desc.ByteWidth == 256u && !buf->data.empty()) {
                state->corrupt_cb_staging = false;
                buf->data[128] ^= 0xFFu; // corrupt zero-padded tail!
            }
            pMapped->pData = buf->data.data();
            pMapped->RowPitch = buf->desc.ByteWidth;
            pMapped->DepthPitch = buf->desc.ByteWidth;
            return S_OK;
        }
        return E_NOTIMPL;
    }
    void STDMETHODCALLTYPE Unmap(ID3D11Resource* pRes, UINT) override {
        auto* buf = static_cast<MockBuffer*>(pRes);
        if (buf->desc.Usage == D3D11_USAGE_DYNAMIC) {
            if ((buf->desc.BindFlags & D3D11_BIND_CONSTANT_BUFFER) != 0u) {
                state->cb_is_mapped = false;
            } else {
                state->is_mapped = false;
            }
        }
    }
    void STDMETHODCALLTYPE PSSetConstantBuffers(UINT StartSlot, UINT NumBuffers, ID3D11Buffer* const* ppCB) override {
        if (StartSlot == 0u && NumBuffers >= 1u && state != nullptr) {
            ID3D11Buffer* next = ppCB ? ppCB[0] : nullptr;
            if (next) next->AddRef();
            if (state->ps_cb0) state->ps_cb0->Release();
            state->ps_cb0 = next;
            state->ps_cb0_fc = 0u;
            state->ps_cb0_nc = 0u;
        }
    }
    void STDMETHODCALLTYPE IASetInputLayout(ID3D11InputLayout*) override {}
    void STDMETHODCALLTYPE IASetVertexBuffers(UINT StartSlot, UINT NumBuffers, ID3D11Buffer* const* ppVertexBuffers, const UINT* pStrides, const UINT* pOffsets) override {
        if (StartSlot == 0u && NumBuffers >= 1u) {
            state->bound_vb     = ppVertexBuffers ? ppVertexBuffers[0] : nullptr;
            state->bound_stride = pStrides ? pStrides[0] : 0u;
            state->bound_offset = pOffsets ? pOffsets[0] : 0u;
        }
    }
    void STDMETHODCALLTYPE IASetIndexBuffer(ID3D11Buffer*, DXGI_FORMAT, UINT) override {}
    void STDMETHODCALLTYPE DrawIndexedInstanced(UINT, UINT, UINT, INT, UINT) override {}
    void STDMETHODCALLTYPE DrawInstanced(UINT, UINT, UINT, UINT) override {}
    void STDMETHODCALLTYPE GSSetConstantBuffers(UINT, UINT, ID3D11Buffer* const*) override {}
    void STDMETHODCALLTYPE GSSetShader(ID3D11GeometryShader*, ID3D11ClassInstance* const*, UINT) override {}
    void STDMETHODCALLTYPE IASetPrimitiveTopology(D3D11_PRIMITIVE_TOPOLOGY) override {}
    void STDMETHODCALLTYPE VSSetShaderResources(UINT, UINT, ID3D11ShaderResourceView* const*) override {}
    void STDMETHODCALLTYPE VSSetSamplers(UINT, UINT, ID3D11SamplerState* const*) override {}
    void STDMETHODCALLTYPE Begin(ID3D11Asynchronous*) override {}
    void STDMETHODCALLTYPE End(ID3D11Asynchronous*) override {}
    HRESULT STDMETHODCALLTYPE GetData(ID3D11Asynchronous*, void*, UINT, UINT) override { return E_NOTIMPL; }
    void STDMETHODCALLTYPE SetPredication(ID3D11Predicate*, BOOL) override {}
    void STDMETHODCALLTYPE GSSetShaderResources(UINT, UINT, ID3D11ShaderResourceView* const*) override {}
    void STDMETHODCALLTYPE GSSetSamplers(UINT, UINT, ID3D11SamplerState* const*) override {}
    void STDMETHODCALLTYPE OMSetRenderTargets(UINT, ID3D11RenderTargetView* const*, ID3D11DepthStencilView*) override {}
    void STDMETHODCALLTYPE OMSetRenderTargetsAndUnorderedAccessViews(UINT, ID3D11RenderTargetView* const*, ID3D11DepthStencilView*, UINT, UINT, ID3D11UnorderedAccessView* const*, const UINT*) override {}
    void STDMETHODCALLTYPE OMSetBlendState(ID3D11BlendState*, const FLOAT[4], UINT) override {}
    void STDMETHODCALLTYPE OMSetDepthStencilState(ID3D11DepthStencilState*, UINT) override {}
    void STDMETHODCALLTYPE SOSetTargets(UINT, ID3D11Buffer* const*, const UINT*) override {}
    void STDMETHODCALLTYPE DrawAuto() override {}
    void STDMETHODCALLTYPE DrawIndexedInstancedIndirect(ID3D11Buffer*, UINT) override {}
    void STDMETHODCALLTYPE DrawInstancedIndirect(ID3D11Buffer*, UINT) override {}
    void STDMETHODCALLTYPE Dispatch(UINT, UINT, UINT) override {}
    void STDMETHODCALLTYPE DispatchIndirect(ID3D11Buffer*, UINT) override {}
    void STDMETHODCALLTYPE RSSetState(ID3D11RasterizerState*) override {}
    void STDMETHODCALLTYPE RSSetViewports(UINT, const D3D11_VIEWPORT*) override {}
    void STDMETHODCALLTYPE RSSetScissorRects(UINT, const D3D11_RECT*) override {}
    void STDMETHODCALLTYPE CopySubresourceRegion(ID3D11Resource* pDst, UINT, UINT DstX, UINT, UINT, ID3D11Resource* pSrc, UINT, const D3D11_BOX* pSrcBox) override {
        auto* dst = static_cast<MockBuffer*>(pDst);
        auto* src = static_cast<MockBuffer*>(pSrc);
        if (!dst || !src || !pSrcBox) return;
        const size_t nbytes = static_cast<size_t>(pSrcBox->right - pSrcBox->left);
        if (DstX + nbytes <= dst->data.size() && pSrcBox->right <= src->data.size()) {
            std::memcpy(dst->data.data() + DstX, src->data.data() + pSrcBox->left, nbytes);
        }
    }
    void STDMETHODCALLTYPE CopyResource(ID3D11Resource*, ID3D11Resource*) override {}
    void STDMETHODCALLTYPE UpdateSubresource(ID3D11Resource*, UINT, const D3D11_BOX*, const void*, UINT, UINT) override {}
    void STDMETHODCALLTYPE CopyStructureCount(ID3D11Buffer*, UINT, ID3D11UnorderedAccessView*) override {}
    void STDMETHODCALLTYPE ClearRenderTargetView(ID3D11RenderTargetView*, const FLOAT[4]) override {}
    void STDMETHODCALLTYPE ClearUnorderedAccessViewUint(ID3D11UnorderedAccessView*, const UINT[4]) override {}
    void STDMETHODCALLTYPE ClearUnorderedAccessViewFloat(ID3D11UnorderedAccessView*, const FLOAT[4]) override {}
    void STDMETHODCALLTYPE ClearDepthStencilView(ID3D11DepthStencilView*, UINT, FLOAT, UINT8) override {}
    void STDMETHODCALLTYPE GenerateMips(ID3D11ShaderResourceView*) override {}
    void STDMETHODCALLTYPE SetResourceMinLOD(ID3D11Resource*, FLOAT) override {}
    FLOAT STDMETHODCALLTYPE GetResourceMinLOD(ID3D11Resource*) override { return 0.0f; }
    void STDMETHODCALLTYPE ResolveSubresource(ID3D11Resource*, UINT, ID3D11Resource*, UINT, DXGI_FORMAT) override {}
    void STDMETHODCALLTYPE ExecuteCommandList(ID3D11CommandList*, BOOL) override {}
    void STDMETHODCALLTYPE HSSetShaderResources(UINT, UINT, ID3D11ShaderResourceView* const*) override {}
    void STDMETHODCALLTYPE HSSetShader(ID3D11HullShader*, ID3D11ClassInstance* const*, UINT) override {}
    void STDMETHODCALLTYPE HSSetSamplers(UINT, UINT, ID3D11SamplerState* const*) override {}
    void STDMETHODCALLTYPE HSSetConstantBuffers(UINT, UINT, ID3D11Buffer* const*) override {}
    void STDMETHODCALLTYPE DSSetShaderResources(UINT, UINT, ID3D11ShaderResourceView* const*) override {}
    void STDMETHODCALLTYPE DSSetShader(ID3D11DomainShader*, ID3D11ClassInstance* const*, UINT) override {}
    void STDMETHODCALLTYPE DSSetSamplers(UINT, UINT, ID3D11SamplerState* const*) override {}
    void STDMETHODCALLTYPE DSSetConstantBuffers(UINT, UINT, ID3D11Buffer* const*) override {}
    void STDMETHODCALLTYPE CSSetShaderResources(UINT, UINT, ID3D11ShaderResourceView* const*) override {}
    void STDMETHODCALLTYPE CSSetUnorderedAccessViews(UINT, UINT, ID3D11UnorderedAccessView* const*, const UINT*) override {}
    void STDMETHODCALLTYPE CSSetShader(ID3D11ComputeShader*, ID3D11ClassInstance* const*, UINT) override {}
    void STDMETHODCALLTYPE CSSetSamplers(UINT, UINT, ID3D11SamplerState* const*) override {}
    void STDMETHODCALLTYPE CSSetConstantBuffers(UINT, UINT, ID3D11Buffer* const*) override {}
    void STDMETHODCALLTYPE VSGetConstantBuffers(UINT StartSlot, UINT NumBuffers, ID3D11Buffer** ppCB) override {
        if (StartSlot == 0u && NumBuffers >= 1u && ppCB != nullptr && state != nullptr) {
            ppCB[0] = state->vs_cb0;
            if (ppCB[0]) ppCB[0]->AddRef();
        }
    }
    void STDMETHODCALLTYPE PSGetShaderResources(UINT, UINT, ID3D11ShaderResourceView**) override {}
    void STDMETHODCALLTYPE PSGetShader(ID3D11PixelShader**, ID3D11ClassInstance**, UINT*) override {}
    void STDMETHODCALLTYPE PSGetSamplers(UINT, UINT, ID3D11SamplerState**) override {}
    void STDMETHODCALLTYPE VSGetShader(ID3D11VertexShader**, ID3D11ClassInstance**, UINT*) override {}
    void STDMETHODCALLTYPE PSGetConstantBuffers(UINT StartSlot, UINT NumBuffers, ID3D11Buffer** ppCB) override {
        if (StartSlot == 0u && NumBuffers >= 1u && ppCB != nullptr && state != nullptr) {
            ppCB[0] = state->ps_cb0;
            if (ppCB[0]) ppCB[0]->AddRef();
        }
    }
    void STDMETHODCALLTYPE IAGetInputLayout(ID3D11InputLayout**) override {}
    void STDMETHODCALLTYPE IAGetVertexBuffers(UINT StartSlot, UINT NumBuffers, ID3D11Buffer** ppVertexBuffers, UINT* pStrides, UINT* pOffsets) override {
        if (StartSlot == 0u && NumBuffers >= 1u) {
            if (ppVertexBuffers) {
                ppVertexBuffers[0] = state->bound_vb;
                if (state->bound_vb) state->bound_vb->AddRef();
            }
            if (pStrides) pStrides[0] = state->bound_stride;
            if (pOffsets) pOffsets[0] = state->bound_offset;
        }
    }
    void STDMETHODCALLTYPE IAGetIndexBuffer(ID3D11Buffer**, DXGI_FORMAT*, UINT*) override {}
    void STDMETHODCALLTYPE GSGetConstantBuffers(UINT, UINT, ID3D11Buffer**) override {}
    void STDMETHODCALLTYPE GSGetShader(ID3D11GeometryShader**, ID3D11ClassInstance**, UINT*) override {}
    void STDMETHODCALLTYPE IAGetPrimitiveTopology(D3D11_PRIMITIVE_TOPOLOGY*) override {}
    void STDMETHODCALLTYPE VSGetShaderResources(UINT, UINT, ID3D11ShaderResourceView**) override {}
    void STDMETHODCALLTYPE VSGetSamplers(UINT, UINT, ID3D11SamplerState**) override {}
    void STDMETHODCALLTYPE GetPredication(ID3D11Predicate**, BOOL*) override {}
    void STDMETHODCALLTYPE GSGetShaderResources(UINT, UINT, ID3D11ShaderResourceView**) override {}
    void STDMETHODCALLTYPE GSGetSamplers(UINT, UINT, ID3D11SamplerState**) override {}
    void STDMETHODCALLTYPE OMGetRenderTargets(UINT, ID3D11RenderTargetView**, ID3D11DepthStencilView**) override {}
    void STDMETHODCALLTYPE OMGetRenderTargetsAndUnorderedAccessViews(UINT, ID3D11RenderTargetView**, ID3D11DepthStencilView**, UINT, UINT, ID3D11UnorderedAccessView**) override {}
    void STDMETHODCALLTYPE OMGetBlendState(ID3D11BlendState**, FLOAT[4], UINT*) override {}
    void STDMETHODCALLTYPE OMGetDepthStencilState(ID3D11DepthStencilState**, UINT*) override {}
    void STDMETHODCALLTYPE SOGetTargets(UINT, ID3D11Buffer**) override {}
    void STDMETHODCALLTYPE RSGetState(ID3D11RasterizerState**) override {}
    void STDMETHODCALLTYPE RSGetViewports(UINT*, D3D11_VIEWPORT*) override {}
    void STDMETHODCALLTYPE RSGetScissorRects(UINT*, D3D11_RECT*) override {}
    void STDMETHODCALLTYPE HSGetShaderResources(UINT, UINT, ID3D11ShaderResourceView**) override {}
    void STDMETHODCALLTYPE HSGetShader(ID3D11HullShader**, ID3D11ClassInstance**, UINT*) override {}
    void STDMETHODCALLTYPE HSGetSamplers(UINT, UINT, ID3D11SamplerState**) override {}
    void STDMETHODCALLTYPE HSGetConstantBuffers(UINT, UINT, ID3D11Buffer**) override {}
    void STDMETHODCALLTYPE DSGetShaderResources(UINT, UINT, ID3D11ShaderResourceView**) override {}
    void STDMETHODCALLTYPE DSGetShader(ID3D11DomainShader**, ID3D11ClassInstance**, UINT*) override {}
    void STDMETHODCALLTYPE DSGetSamplers(UINT, UINT, ID3D11SamplerState**) override {}
    void STDMETHODCALLTYPE DSGetConstantBuffers(UINT, UINT, ID3D11Buffer**) override {}
    void STDMETHODCALLTYPE CSGetShaderResources(UINT, UINT, ID3D11ShaderResourceView**) override {}
    void STDMETHODCALLTYPE CSGetUnorderedAccessViews(UINT, UINT, ID3D11UnorderedAccessView**) override {}
    void STDMETHODCALLTYPE CSGetShader(ID3D11ComputeShader**, ID3D11ClassInstance**, UINT*) override {}
    void STDMETHODCALLTYPE CSGetSamplers(UINT, UINT, ID3D11SamplerState**) override {}
    void STDMETHODCALLTYPE CSGetConstantBuffers(UINT, UINT, ID3D11Buffer**) override {}
    void STDMETHODCALLTYPE ClearState() override {}
    void STDMETHODCALLTYPE Flush() override {}
    D3D11_DEVICE_CONTEXT_TYPE STDMETHODCALLTYPE GetType() override { return state ? state->ctx_type : D3D11_DEVICE_CONTEXT_IMMEDIATE; }
    UINT STDMETHODCALLTYPE GetContextFlags() override { return 0; }
    HRESULT STDMETHODCALLTYPE FinishCommandList(BOOL, ID3D11CommandList**) override { return E_NOTIMPL; }

    // ID3D11DeviceContext1 methods
    void STDMETHODCALLTYPE CopySubresourceRegion1(ID3D11Resource*, UINT, UINT, UINT, UINT, ID3D11Resource*, UINT, const D3D11_BOX*, UINT) override {}
    void STDMETHODCALLTYPE UpdateSubresource1(ID3D11Resource*, UINT, const D3D11_BOX*, const void*, UINT, UINT, UINT) override {}
    void STDMETHODCALLTYPE DiscardResource(ID3D11Resource*) override {}
    void STDMETHODCALLTYPE DiscardView(ID3D11View*) override {}
    void STDMETHODCALLTYPE VSSetConstantBuffers1(UINT StartSlot, UINT NumBuffers, ID3D11Buffer* const* ppCB, const UINT* pFC, const UINT* pNC) override {
        if (StartSlot == 0u && NumBuffers >= 1u && state != nullptr) {
            ID3D11Buffer* next = ppCB ? ppCB[0] : nullptr;
            if (next) next->AddRef();
            if (state->vs_cb0) state->vs_cb0->Release();
            state->vs_cb0 = next;
            state->vs_cb0_fc = pFC ? pFC[0] : 0u;
            state->vs_cb0_nc = pNC ? pNC[0] : 0u;
        }
    }
    void STDMETHODCALLTYPE HSSetConstantBuffers1(UINT, UINT, ID3D11Buffer* const*, const UINT*, const UINT*) override {}
    void STDMETHODCALLTYPE DSSetConstantBuffers1(UINT, UINT, ID3D11Buffer* const*, const UINT*, const UINT*) override {}
    void STDMETHODCALLTYPE GSSetConstantBuffers1(UINT, UINT, ID3D11Buffer* const*, const UINT*, const UINT*) override {}
    void STDMETHODCALLTYPE PSSetConstantBuffers1(UINT StartSlot, UINT NumBuffers, ID3D11Buffer* const* ppCB, const UINT* pFC, const UINT* pNC) override {
        if (StartSlot == 0u && NumBuffers >= 1u && state != nullptr) {
            ID3D11Buffer* next = ppCB ? ppCB[0] : nullptr;
            if (next) next->AddRef();
            if (state->ps_cb0) state->ps_cb0->Release();
            state->ps_cb0 = next;
            state->ps_cb0_fc = pFC ? pFC[0] : 0u;
            state->ps_cb0_nc = pNC ? pNC[0] : 0u;
        }
    }
    void STDMETHODCALLTYPE CSSetConstantBuffers1(UINT, UINT, ID3D11Buffer* const*, const UINT*, const UINT*) override {}
    void STDMETHODCALLTYPE VSGetConstantBuffers1(UINT StartSlot, UINT NumBuffers, ID3D11Buffer** ppCB, UINT* pFC, UINT* pNC) override {
        if (StartSlot == 0u && NumBuffers >= 1u && state != nullptr) {
            if (ppCB) { ppCB[0] = state->vs_cb0; if (ppCB[0]) ppCB[0]->AddRef(); }
            if (pFC) pFC[0] = state->vs_cb0_fc;
            if (pNC) pNC[0] = state->vs_cb0_nc;
        }
    }
    void STDMETHODCALLTYPE HSGetConstantBuffers1(UINT, UINT, ID3D11Buffer**, UINT*, UINT*) override {}
    void STDMETHODCALLTYPE DSGetConstantBuffers1(UINT, UINT, ID3D11Buffer**, UINT*, UINT*) override {}
    void STDMETHODCALLTYPE GSGetConstantBuffers1(UINT, UINT, ID3D11Buffer**, UINT*, UINT*) override {}
    void STDMETHODCALLTYPE PSGetConstantBuffers1(UINT StartSlot, UINT NumBuffers, ID3D11Buffer** ppCB, UINT* pFC, UINT* pNC) override {
        if (StartSlot == 0u && NumBuffers >= 1u && state != nullptr) {
            if (ppCB) { ppCB[0] = state->ps_cb0; if (ppCB[0]) ppCB[0]->AddRef(); }
            if (pFC) pFC[0] = state->ps_cb0_fc;
            if (pNC) pNC[0] = state->ps_cb0_nc;
        }
    }
    void STDMETHODCALLTYPE CSGetConstantBuffers1(UINT, UINT, ID3D11Buffer**, UINT*, UINT*) override {}
    void STDMETHODCALLTYPE SwapDeviceContextState(ID3DDeviceContextState*, ID3DDeviceContextState**) override {}
    void STDMETHODCALLTYPE ClearView(ID3D11View*, const FLOAT[4], const D3D11_RECT*, UINT) override {}
    void STDMETHODCALLTYPE DiscardView1(ID3D11View*, const D3D11_RECT*, UINT) override {}
};

// ============================================================================
// Synthetic v4.6.2 Engine Structs (exact offsets from audited disassembly)
// ============================================================================
struct FakeTrail {
    uint8_t bytes[0xe50]{};
    void set_pos(uint32_t slot, float x, float y, float z) {
        float v[3] = { x, y, z };
        std::memcpy(bytes + 0x000 + (slot & 0x7fu) * 12u, v, 12);
    }
    void set_binormal(uint32_t slot, float x, float y, float z) {
        float v[3] = { x, y, z };
        std::memcpy(bytes + 0x600 + (slot & 0x7fu) * 12u, v, 12);
    }
    void set_alpha(uint32_t slot, float a) {
        std::memcpy(bytes + 0xc00 + (slot & 0x7fu) * 4u, &a, 4);
    }
    void set_head_tail(int32_t head, int32_t tail) {
        std::memcpy(bytes + 0xe14, &head, 4);
        std::memcpy(bytes + 0xe18, &tail, 4);
    }
    void set_variant(uint8_t v) { bytes[0xe1c] = v; }
    void set_width_scale(float w) { std::memcpy(bytes + 0xe20, &w, 4); }
    void set_live_tip(float x, float y, float z) {
        float v[3] = { x, y, z };
        std::memcpy(bytes + 0xe24, v, 12);
    }
    void set_sys_handle(uint32_t h) { std::memcpy(bytes + 0xe30, &h, 4); }
    void set_rgba(float r, float g, float b, float a) {
        float v[4] = { r, g, b, a };
        std::memcpy(bytes + 0xe34, v, 16);
    }
    void set_owner(void* owner) { std::memcpy(bytes + 0xe48, &owner, 8); }
};

struct FakeEntity {
    uint8_t bytes[0x160]{};
    void set_visible(uint8_t v) { bytes[0x158] = v; }
};

struct FakeShipGfx {
    uint8_t bytes[0x2e0]{};
};

// Independent reference vertex builder mirroring 0x0151c6a0 + 0x0151c96c..0x0151cbe8
std::vector<TrailVertex> ref_build_trail(const FakeTrail& t, float base_width) {
    int32_t head = 0, tail = 0;
    std::memcpy(&head, t.bytes + 0xe14, 4);
    std::memcpy(&tail, t.bytes + 0xe18, 4);
    if (head - tail <= 2 || head - tail > 128) return {};
    float wscale = 0.0f;
    std::memcpy(&wscale, t.bytes + 0xe20, 4);
    const float w = base_width * wscale;

    std::vector<TrailVertex> out;
    auto push_pair = [&](const float* p, const float* b, uint16_t idx, float alpha) {
        const float bx = w * b[0];
        const float by = w * b[1];
        const float bz = w * b[2];
        out.push_back(TrailVertex{ p[0] - bx, p[1] - by, p[2] - bz, idx, 1u, alpha });
        out.push_back(TrailVertex{ p[0] + bx, p[1] + by, p[2] + bz, idx, 0u, alpha });
    };
    auto pos_at = [&](uint32_t s) -> const float* {
        return reinterpret_cast<const float*>(t.bytes + 0x000 + (s & 0x7fu) * 12u);
    };
    auto bin_at = [&](uint32_t s) -> const float* {
        return reinterpret_cast<const float*>(t.bytes + 0x600 + (s & 0x7fu) * 12u);
    };
    auto alp_at = [&](uint32_t s) -> float {
        float a = 0.0f;
        std::memcpy(&a, t.bytes + 0xc00 + (s & 0x7fu) * 4u, 4);
        return a;
    };

    uint32_t prev = static_cast<uint32_t>(tail);
    uint32_t cur  = prev + 1u;
    uint16_t idx  = 0u;
    bool first = true;
    while (cur != static_cast<uint32_t>(head)) {
        const float a = first ? 0.0f : alp_at(prev);
        push_pair(pos_at(prev), bin_at(cur), idx++, a);
        prev = cur++;
        first = false;
    }
    const uint32_t last = static_cast<uint32_t>(head - 1);
    push_pair(pos_at(last), bin_at(last), idx++, alp_at(last));
    const auto* tip = reinterpret_cast<const float*>(t.bytes + 0xe24);
    push_pair(tip, bin_at(last), idx++, 0.0f);
    return out;
}

static MockState* g_mock = nullptr;
static void* g_fake_entity_override = nullptr;
static std::vector<FakeEntity*> g_ship_entities;
static FakeShipGfx* g_ships_base_ptr = nullptr;
static void* g_alt_gfx_ctx = nullptr;
static void* g_main_gfx_ctx = nullptr;
static void* g_main_mdev = nullptr;

static void __fastcall cb_orig_render(void*, void*) { if (g_mock) ++g_mock->orig_render_calls; }
static void __fastcall cb_orig_trail(void* trail, void*) {
    if (g_mock) {
        ++g_mock->orig_trail_calls;
        g_mock->orig_trails_seen.push_back(trail);
    }
}
static void __fastcall cb_tail(void* obj, const void* arg1, float p) {
    if (g_mock) {
        ++g_mock->tail_calls;
        g_mock->last_tail_obj = obj;
        g_mock->last_tail_arg1 = arg1;
        g_mock->last_tail_param = p;
    }
}
static void* __fastcall cb_get_ctx(void* mdev) { return (mdev == g_main_mdev) ? g_main_gfx_ctx : g_alt_gfx_ctx; }
static void* __fastcall cb_ensure_ctx_ready(void* gfx_ctx) {
    if (g_mock) ++g_mock->ensure_ctx_calls;
    static_cast<uint8_t*>(gfx_ctx)[0x298] = 1u;
    void* d3d = nullptr;
    std::memcpy(&d3d, static_cast<uint8_t*>(gfx_ctx) + 0x2a0, sizeof(d3d));
    return d3d;
}
static void  __fastcall cb_bind_state(void*, void*) { if (g_mock) ++g_mock->state_binds; }
static void  __fastcall cb_set_topo(void*, int32_t topo) {
    CHECK(topo == 4);
    if (g_mock) ++g_mock->topo_binds;
}
static void __fastcall cb_update_cb(void*, void*, const void* data, int32_t n) {
    CHECK(n == -1);
    if (g_mock) {
        ++g_mock->cb_updates;
        std::memcpy(g_mock->last_cb80, data, 80);
    }
}
static void __fastcall cb_set_cb(void*, void*, uint32_t mask, uint32_t slot, int32_t off, int32_t n) {
    CHECK(mask == 3u && slot == 0u && off == 0 && n == -1);
    if (g_mock) ++g_mock->cb_binds;
}
static void __fastcall cb_set_tex(void*, uint32_t count, void* const* texs, uint32_t mask, uint32_t slot, uint64_t) {
    CHECK(count == 1u && mask == 1u && slot == 0u && texs != nullptr);
    if (g_mock) {
        ++g_mock->tex_binds;
        g_mock->last_tex = texs[0];
    }
}
static void* __fastcall cb_get_entity(void* ship_gfx) {
    if (g_fake_entity_override != nullptr) return g_fake_entity_override;
    const size_t idx = static_cast<size_t>(static_cast<uint8_t*>(ship_gfx) - reinterpret_cast<uint8_t*>(g_ships_base_ptr)) / 0x2e0u;
    return idx < g_ship_entities.size() ? g_ship_entities[idx] : nullptr;
}

struct TestFixture {
    MockState   ms;
    MockDevice  dev;
    MockContext ctx;
    MockBuffer  prev_vb;

    uint8_t gmap[0x260]{};
    uint8_t mgr[0x60]{};
    uint8_t idler[0x4a0]{};
    uint8_t gal_pool[0x40]{};
    uint8_t gal_slots[0x40]{};
    uint8_t gal_obj[0x20]{};
    uint8_t null_gal_obj[0x20]{};
    uint8_t gfx_ctx[0x2b0]{};
    uint8_t master_dev[0x100]{};
    uint8_t cam[0x200]{};
    uint8_t ctx_owner[0x20]{};
    uint8_t alt_owner[0x20]{};
    void*   state_block[4]{};
    uint8_t tail_obj[0x10]{};
    uint8_t tail_arg1[0x10]{};
    uint8_t tex0_obj[8]{};
    uint8_t tex1_obj[8]{};
    uint8_t cb_obj[0x68]{};

    std::vector<FakeShipGfx> ships;
    std::vector<FakeEntity>  entities;
    std::vector<FakeTrail>   active_trails;
    std::vector<FakeTrail>   dying_trails;

    static constexpr uint32_t kSysHandle = 0x01000001u;

    TestFixture() {
        dev.state = &ms;
        ctx.dev = &dev;
        ctx.state = &ms;
        prev_vb.desc.ByteWidth = 64;
        prev_vb.ref_count = 1;
        ms.bound_vb = &prev_vb;
        ms.bound_stride = 32;
        ms.bound_offset = 16;

        void* p_mgr = mgr;
        void* p_tail = tail_obj;
        std::memcpy(gmap + 0x78, &p_mgr, 8);
        std::memcpy(gmap + 0x248, &p_tail, 8);

        int32_t sys_h = static_cast<int32_t>(kSysHandle);
        std::memcpy(idler + 0x48c, &sys_h, 4);

        std::memcpy(gal_obj + 0x08, &kSysHandle, 4);
        uint32_t zero_h = 0u;
        std::memcpy(null_gal_obj + 0x08, &zero_h, 4);
        void* p_gal_obj = gal_obj;
        std::memcpy(gal_slots + 16u + 8u, &p_gal_obj, 8); // idx = 1, stride = 16
        void* p_slots = gal_slots;
        uint32_t cap = 4u;
        std::memcpy(gal_pool + 0x18, &p_slots, 8);
        std::memcpy(gal_pool + 0x20, &cap, 4);

        void* p_d3d_ctx = &ctx;
        uint32_t s0 = 44u;
        std::memcpy(gfx_ctx + 0x08, &s0, 4);
        std::memcpy(gfx_ctx + 0x2a0, &p_d3d_ctx, 8);

        void* p_d3d_dev = &dev;
        std::memcpy(master_dev + 0x00, &p_d3d_ctx, 8);
        std::memcpy(master_dev + 0x70, &p_d3d_dev, 8);

        void* p_mdev = master_dev;
        std::memcpy(ctx_owner + 0x10, &p_mdev, 8);
        void* p_alt = reinterpret_cast<void*>(static_cast<uintptr_t>(0xDEADBEEFu));
        std::memcpy(alt_owner + 0x10, &p_alt, 8);

        float vp[16];
        for (int i = 0; i < 16; ++i) vp[i] = static_cast<float>(i + 1) * 0.25f;
        std::memcpy(cam + 0x80, vp, 64);

        g_mock = &ms;
        g_main_mdev = master_dev;
        g_main_gfx_ctx = gfx_ctx;
        g_alt_gfx_ctx = reinterpret_cast<void*>(static_cast<uintptr_t>(0xBAD00001u));
        g_fake_entity_override = nullptr;
    }

    void bind_arrays() {
        void* p_ships = ships.empty() ? nullptr : ships.data();
        void* p_trails = active_trails.empty() ? nullptr : active_trails.data();
        void* p_dying = dying_trails.empty() ? nullptr : dying_trails.data();
        int32_t ac = static_cast<int32_t>(active_trails.size());
        int32_t dc = static_cast<int32_t>(dying_trails.size());
        std::memcpy(mgr + 0x08, &p_ships, 8);
        std::memcpy(mgr + 0x20, &p_trails, 8);
        std::memcpy(mgr + 0x2c, &ac, 4);
        std::memcpy(mgr + 0x38, &p_dying, 8);
        std::memcpy(mgr + 0x44, &dc, 4);

        g_ships_base_ptr = ships.data();
        g_ship_entities.clear();
        for (auto& e : entities) g_ship_entities.push_back(&e);
    }

    mts::trail_vb::TrailVbCallbacks make_cbs() {
        mts::trail_vb::TrailVbCallbacks cbs{};
        cbs.orig_render_ship_trails = &cb_orig_render;
        cbs.orig_trail_render       = &cb_orig_trail;
        cbs.trail_tail_fn           = &cb_tail;
        cbs.draw = [](void* gfx, uint32_t count, uint32_t start) {
            ID3D11DeviceContext* ctx = nullptr;
            uint32_t cached_count = 0;
            std::memcpy(&ctx, static_cast<uint8_t*>(gfx) + 0x2a0, sizeof(ctx));
            std::memcpy(&cached_count, static_cast<uint8_t*>(gfx) + 8, 4);
            CHECK(cached_count == count);
            ctx->Draw(count, start);
        };
        cbs.gfx_get_ctx             = &cb_get_ctx;
        cbs.ensure_ctx_ready        = &cb_ensure_ctx_ready;
        cbs.bind_state0             = &cb_bind_state;
        cbs.bind_state1             = &cb_bind_state;
        cbs.bind_state2             = &cb_bind_state;
        cbs.bind_state3             = &cb_bind_state;
        cbs.set_prim_topo           = &cb_set_topo;
        cbs.update_cb               = &cb_update_cb;
        cbs.set_cb                  = &cb_set_cb;
        cbs.set_texture             = &cb_set_tex;
        cbs.ship_gfx_get_entity     = &cb_get_entity;
        return cbs;
    }

    mts::trail_vb::TrailFrameInputs make_inputs() {
        mts::trail_vb::TrailFrameInputs in{};
        in.graphical_map    = gmap;
        in.cam              = cam;
        in.idler            = idler;
        in.gal_obj_pool     = gal_pool;
        in.null_gal_obj     = null_gal_obj;
        in.trails_enabled   = 1u;
        in.state_idx        = 0;
        in.gamma_flag       = 1u;
        in.gamma_exp        = 2.2f;
        in.state_block      = state_block;
        in.tex_slot_desc    = 0x1234u;
        in.trail_cb_obj     = cb_obj;
        in.tex0             = tex0_obj;
        in.tex1             = tex1_obj;
        in.base_width0      = 1.5f;
        in.base_width1      = 2.5f;
        in.dx11_dispatch_ok = true;
        in.master_dev       = master_dev;
        in.gfx_ctx          = gfx_ctx;
        in.d3d_dev          = &dev;
        in.d3d_ctx          = &ctx;
        in.tail_arg1        = tail_arg1;
        in.tail_param_f32   = 0.75f;
        in.has_tail_call    = true;
        return in;
    }

    FakeTrail make_trail(int32_t tail, int32_t nodes, uint32_t sys_h, uint8_t var, float r, float g, float b, float a, void* owner) {
        FakeTrail t{};
        t.set_head_tail(tail + nodes, tail);
        t.set_sys_handle(sys_h);
        t.set_variant(var);
        t.set_width_scale(0.5f + static_cast<float>(var) * 0.25f);
        t.set_rgba(r, g, b, a);
        t.set_owner(owner);
        t.set_live_tip(100.25f, 200.5f, -50.125f);
        for (int32_t k = 0; k < nodes; ++k) {
            const uint32_t s = static_cast<uint32_t>(tail + k) & 0x7fu;
            t.set_pos(s, static_cast<float>(k) * 1.25f, static_cast<float>(tail) * 0.1f, static_cast<float>(s) * -0.5f);
            t.set_binormal(s, 0.2f, 0.4f, 0.8f);
            t.set_alpha(s, static_cast<float>(k + 1) / static_cast<float>(nodes + 1));
        }
        return t;
    }
};

// ============================================================================
// Tests
// ============================================================================

static void test_vertex_builder_and_powf_parity() {
    std::printf("  [1] Vertex builder ring-wrap & bit-exact powf cache parity...\n");
    TestFixture fx;
    FakeTrail t = fx.make_trail(125, 10, TestFixture::kSysHandle, 0, 0.3f, 0.6f, 0.9f, 0.8f, fx.ctx_owner); // wraps 127->0!
    std::vector<TrailVertex> got(258);
    const uint32_t n = mts::trail_vb::build_trail_vertices(t.bytes, 1.5f, got.data(), 258u);
    const auto ref = ref_build_trail(t, 1.5f);
    CHECK(n == 22u && n == ref.size());
    CHECK(std::memcmp(got.data(), ref.data(), n * sizeof(TrailVertex)) == 0);

    // Native sub/cmp/jbe uses 32-bit modular subtraction across the sign bit.
    auto wrapped = t;
    wrapped.set_head_tail(INT32_MIN + 2, INT32_MAX - 1);
    CHECK(mts::trail_vb::build_trail_vertices(wrapped.bytes, 1.5f, got.data(), 258u) == 10u);
    // Short / invalid / overflow checks
    FakeTrail t2 = fx.make_trail(0, 2, TestFixture::kSysHandle, 0, 1, 1, 1, 1, fx.ctx_owner);
    CHECK(mts::trail_vb::build_trail_vertices(t2.bytes, 1.5f, got.data(), 258u) == 0u);
    FakeTrail t129 = fx.make_trail(0, 129, TestFixture::kSysHandle, 0, 1, 1, 1, 1, fx.ctx_owner);
    CHECK(mts::trail_vb::build_trail_vertices(t129.bytes, 1.5f, got.data(), 258u) == 0u);
    CHECK(mts::trail_vb::build_trail_vertices(t.bytes, 1.5f, got.data(), 10u) == 0u);

    mts::trail_vb::BitExactPowfCache cache;
    cache.clear();
    uint64_t hits = 0, misses = 0;
    const float vals[] = { 0.0f, 0.1f, 0.25f, 0.5f, 0.75f, 1.0f, 0.3333333f };
    for (int round = 0; round < 3; ++round) {
        for (float v : vals) {
            const float r = cache.eval(v, 2.2f, &hits, &misses);
            const float e = std::powf(v, 2.2f);
            CHECK(std::memcmp(&r, &e, 4) == 0);
        }
    }
    CHECK(misses == 7u && hits == 14u);
}

static void test_6215_ship_single_discard_equivalence() {
    std::printf("  [2] 6,215-trail single dynamic VB streaming parity & refcount check...\n");
    TestFixture fx;
    constexpr int kActive = 6215;
    constexpr int kDying  = 50;
    fx.ships.resize(kActive);
    fx.entities.resize(kActive);
    fx.active_trails.resize(kActive);
    fx.dying_trails.resize(kDying);

    std::vector<std::vector<TrailVertex>> expected_verts;
    std::vector<void*> expected_tex;
    expected_verts.reserve(kActive + kDying);
    int skipped_hidden = 0, skipped_short = 0, skipped_sys = 0;

    for (int i = 0; i < kActive; ++i) {
        const bool hidden = (i % 137 == 0);
        const bool short_t = !hidden && (i % 97 == 0);
        const bool other_sys = !hidden && !short_t && (i % 211 == 0);
        fx.entities[i].set_visible(hidden ? 0u : 1u);
        const int32_t nodes = short_t ? 2 : (3 + (i % 15));
        const uint32_t sys = other_sys ? 0x02000002u : TestFixture::kSysHandle;
        const uint8_t var = static_cast<uint8_t>(i & 1);
        fx.active_trails[i] = fx.make_trail(i % 128, nodes, sys, var, 0.2f + 0.1f * (i % 5), 0.5f, 0.8f, 0.9f, fx.ctx_owner);
        if (hidden) { ++skipped_hidden; continue; }
        if (short_t) { ++skipped_short; continue; }
        if (other_sys) { ++skipped_sys; continue; }
        expected_verts.push_back(ref_build_trail(fx.active_trails[i], var ? 2.5f : 1.5f));
        expected_tex.push_back(var ? static_cast<void*>(fx.tex1_obj) : static_cast<void*>(fx.tex0_obj));
    }
    for (int j = 0; j < kDying; ++j) {
        const uint8_t var = static_cast<uint8_t>(j & 1);
        fx.dying_trails[j] = fx.make_trail(j * 3, 6, TestFixture::kSysHandle, var, 0.9f, 0.3f, 0.1f, 0.7f, fx.ctx_owner);
        expected_verts.push_back(ref_build_trail(fx.dying_trails[j], var ? 2.5f : 1.5f));
        expected_tex.push_back(var ? static_cast<void*>(fx.tex1_obj) : static_cast<void*>(fx.tex0_obj));
    }
    fx.bind_arrays();

    mts::trail_vb::TrailVbCore core;
    mts::trail_vb::TrailVbConfig cfg{};
    cfg.enabled = true;
    cfg.verify_mode = true;
    cfg.vb_capacity_bytes = 8u * 1024u * 1024u;
    cfg.verify_gpu_readback_stride = 256u;
    core.configure(cfg, fx.make_cbs(), GetCurrentThreadId());

    core.render_ship_trails(GetCurrentThreadId(), fx.make_inputs());

    const auto st = core.stats();
    CHECK(st.frames_processed == 1u);
    CHECK(st.map_discard_cnt == 1u);       // 6,215 DISCARDs reduced to 1!
    CHECK(st.ia_bind_cnt == 1u);
    CHECK(st.vbs_created == 1u);
    CHECK(st.chunks_flushed == 1u);
    CHECK(st.trails_drawn == expected_verts.size());
    CHECK(st.trails_skipped_hidden == static_cast<uint64_t>(skipped_hidden));
    CHECK(st.trails_skipped_short == static_cast<uint64_t>(skipped_short));
    CHECK(st.trails_skipped_sys == static_cast<uint64_t>(skipped_sys));
    CHECK(st.powf_cache_hits > st.powf_cache_misses * 100u);
    CHECK(st.verify_mismatches == 0u);
    CHECK(st.verify_gpu_readbacks > 0u);
    CHECK(st.verify_powf_checks == st.trails_drawn);
    CHECK(st.verify_ia_slot_checks == 1u);
    CHECK(!st.circuit_breaker_tripped);

    // Byte-exact vertex & draw order & texture check
    CHECK(fx.ms.draws.size() == expected_verts.size());
    bool all_exact = true;
    for (size_t i = 0; i < expected_verts.size() && i < fx.ms.draws.size(); ++i) {
        const auto& ev = expected_verts[i];
        const auto& gd = fx.ms.draws[i];
        if (gd.vert_count != ev.size() || gd.tex != expected_tex[i] ||
            std::memcmp(gd.verts.data(), ev.data(), ev.size() * sizeof(TrailVertex)) != 0) {
            all_exact = false;
            std::printf("[FAIL] draw %zu mismatch!\n", i);
            break;
        }
    }
    CHECK(all_exact);

    // Exact IA slot-0 & stride & refcount restoration
    CHECK(fx.ms.bound_vb == &fx.prev_vb);
    CHECK(fx.ms.bound_stride == 32u);
    CHECK(fx.ms.bound_offset == 16u);
    CHECK(fx.prev_vb.ref_count == 1);
    uint32_t restored_ctx_stride = 0;
    std::memcpy(&restored_ctx_stride, fx.gfx_ctx + 0x08, 4);
    CHECK(restored_ctx_stride == 44u);

    // Tail call invoked verbatim
    CHECK(fx.ms.tail_calls == 1);
    CHECK(fx.ms.last_tail_obj == fx.tail_obj);
    CHECK(fx.ms.last_tail_arg1 == fx.tail_arg1);
    CHECK(fx.ms.last_tail_param == 0.75f);

    core.shutdown(false);
    CHECK(core.active_vb() == nullptr);
}

static void test_chunk_overflow_and_fallbacks() {
    std::printf("  [3] Chunk overflow auto-flush, abnormal nodes, ctx mismatch & mid-batch Map fail...\n");
    // 3a. Tiny VB forces multi-chunk auto-flush
    {
        TestFixture fx;
        fx.ships.resize(40);
        fx.entities.resize(40);
        fx.active_trails.resize(40);
        for (int i = 0; i < 40; ++i) {
            fx.entities[i].set_visible(1u);
            fx.active_trails[i] = fx.make_trail(i, 10, TestFixture::kSysHandle, 0, 0.5f, 0.5f, 0.5f, 1.0f, fx.ctx_owner);
        }
        fx.bind_arrays();

        mts::trail_vb::TrailVbCore core;
        mts::trail_vb::TrailVbConfig cfg{};
        cfg.enabled = true;
        cfg.vb_capacity_bytes = 5160u; // min capacity: 258 verts = ~11 trails of 22 verts per chunk
        core.configure(cfg, fx.make_cbs(), GetCurrentThreadId());
        core.render_ship_trails(GetCurrentThreadId(), fx.make_inputs());
        const auto st = core.stats();
        CHECK(st.trails_drawn == 40u);
        CHECK(st.chunks_flushed >= 4u);
        CHECK(st.map_discard_cnt == st.chunks_flushed);
        CHECK(fx.ms.bound_vb == &fx.prev_vb);
        core.shutdown(false);
    }

    // 3b. Abnormal node count (>128) & context owner mismatch fall back per-trail cleanly
    {
        TestFixture fx;
        fx.ships.resize(4);
        fx.entities.resize(4);
        fx.active_trails.resize(4);
        for (int i = 0; i < 4; ++i) fx.entities[i].set_visible(1u);
        fx.active_trails[0] = fx.make_trail(0, 5, TestFixture::kSysHandle, 0, 0.5f, 0.5f, 0.5f, 1.0f, fx.ctx_owner);
        fx.active_trails[1] = fx.make_trail(0, 129, TestFixture::kSysHandle, 0, 0.5f, 0.5f, 0.5f, 1.0f, fx.ctx_owner);
        fx.active_trails[2] = fx.make_trail(0, 5, TestFixture::kSysHandle, 0, 0.5f, 0.5f, 0.5f, 1.0f, fx.alt_owner);
        fx.active_trails[3] = fx.make_trail(0, 5, TestFixture::kSysHandle, 0, 0.5f, 0.5f, 0.5f, 1.0f, fx.ctx_owner);
        fx.bind_arrays();

        mts::trail_vb::TrailVbCore core;
        mts::trail_vb::TrailVbConfig cfg{};
        cfg.enabled = true;
        core.configure(cfg, fx.make_cbs(), GetCurrentThreadId());
        core.render_ship_trails(GetCurrentThreadId(), fx.make_inputs());
        const auto st = core.stats();
        CHECK(st.trails_drawn == 2u);
        CHECK(st.fallback_trails_overflow == 1u);
        CHECK(st.fallback_trails_ctx_mismatch == 1u);
        CHECK(fx.ms.orig_trail_calls == 2);
        core.shutdown(false);
    }

    // 3c. Mid-batch Map(WRITE_DISCARD) failure never double-draws already-drawn trails
    {
        TestFixture fx;
        fx.ships.resize(30);
        fx.entities.resize(30);
        fx.active_trails.resize(30);
        for (int i = 0; i < 30; ++i) {
            fx.entities[i].set_visible(1u);
            fx.active_trails[i] = fx.make_trail(i, 10, TestFixture::kSysHandle, 0, 0.5f, 0.5f, 0.5f, 1.0f, fx.ctx_owner);
        }
        fx.bind_arrays();
        fx.ms.fail_map_at_call = 2; // chunk 1 succeeds, chunk 2 Map fails

        mts::trail_vb::TrailVbCore core;
        mts::trail_vb::TrailVbConfig cfg{};
        cfg.enabled = true;
        cfg.vb_capacity_bytes = 5160u;
        core.configure(cfg, fx.make_cbs(), GetCurrentThreadId());
        core.render_ship_trails(GetCurrentThreadId(), fx.make_inputs());
        const auto st = core.stats();
        CHECK(st.trails_drawn + static_cast<uint64_t>(fx.ms.orig_trail_calls) == 30u);
        CHECK(st.trails_drawn > 0u);
        CHECK(fx.ms.orig_trail_calls > 0);
        CHECK(fx.ms.orig_render_calls == 0);
        CHECK(fx.ms.tail_calls == 1);
        core.shutdown(false);
    }
    // Removed devices must receive no more draws on a rollover failure.
    {
        TestFixture fx;
        fx.ships.resize(30);
        fx.entities.resize(30);
        fx.active_trails.resize(30);
        for (int i = 0; i < 30; ++i) {
            fx.entities[i].set_visible(1u);
            fx.active_trails[i] = fx.make_trail(i, 10, TestFixture::kSysHandle, 0, 0.5f, 0.5f, 0.5f, 1.0f, fx.ctx_owner);
        }
        fx.bind_arrays();
        fx.ms.map_fail_hr = DXGI_ERROR_DEVICE_REMOVED;
        fx.ms.fail_map_at_call = 2; // chunk 1 succeeds, chunk 2 Map fails

        mts::trail_vb::TrailVbCore core;
        mts::trail_vb::TrailVbConfig cfg{};
        cfg.enabled = true;
        cfg.vb_capacity_bytes = 5160u;
        core.configure(cfg, fx.make_cbs(), GetCurrentThreadId());
        core.render_ship_trails(GetCurrentThreadId(), fx.make_inputs());
        const auto st = core.stats();
        CHECK(st.passthrough_device_lost == 1u);
        CHECK(st.trails_drawn > 0u);
        CHECK(fx.ms.orig_trail_calls == 0);
        CHECK(fx.ms.orig_render_calls == 0);
        CHECK(fx.ms.tail_calls == 0);
        core.shutdown(false);
    }
}

static void test_passthrough_and_circuit_breaker() {
    std::printf("  [4] Passthrough gates, device recreation & VERIFY=1 fault circuit breaker...\n");
    TestFixture fx;
    fx.ships.resize(2);
    fx.entities.resize(2);
    fx.active_trails.resize(2);
    for (int i = 0; i < 2; ++i) {
        fx.entities[i].set_visible(1u);
        fx.active_trails[i] = fx.make_trail(0, 5, TestFixture::kSysHandle, 0, 0.4f, 0.5f, 0.6f, 1.0f, fx.ctx_owner);
    }
    fx.bind_arrays();

    mts::trail_vb::TrailVbCore core;
    mts::trail_vb::TrailVbConfig cfg{};
    cfg.enabled = true;
    core.configure(cfg, fx.make_cbs(), GetCurrentThreadId());

    // Off-thread
    std::thread([&]() { core.render_ship_trails(GetCurrentThreadId(), fx.make_inputs()); }).join();
    CHECK(core.stats().passthrough_off_thread == 1u);

    // Dispatch mismatch (non-DX11 or foreign hijack)
    auto bad_disp = fx.make_inputs(); bad_disp.dx11_dispatch_ok = false;
    core.render_ship_trails(GetCurrentThreadId(), bad_disp);
    CHECK(core.stats().passthrough_dispatch_mismatch == 1u);

    // Deferred context
    fx.ms.ctx_type = D3D11_DEVICE_CONTEXT_DEFERRED;
    core.render_ship_trails(GetCurrentThreadId(), fx.make_inputs());
    CHECK(core.stats().passthrough_deferred_ctx == 1u);
    fx.ms.ctx_type = D3D11_DEVICE_CONTEXT_IMMEDIATE;

    // Galaxy view (-1)
    int32_t neg1 = -1;
    std::memcpy(fx.idler + 0x48c, &neg1, 4);
    core.render_ship_trails(GetCurrentThreadId(), fx.make_inputs());
    CHECK(core.stats().passthrough_null_input == 1u);
    int32_t sys_h = static_cast<int32_t>(TestFixture::kSysHandle);
    std::memcpy(fx.idler + 0x48c, &sys_h, 4);

    // Device lost
    fx.ms.removed_reason = DXGI_ERROR_DEVICE_REMOVED;
    core.render_ship_trails(GetCurrentThreadId(), fx.make_inputs());
    CHECK(core.stats().passthrough_device_lost == 1u);
    fx.ms.removed_reason = S_OK;

    // Device recreation
    core.render_ship_trails(GetCurrentThreadId(), fx.make_inputs());
    CHECK(core.stats().vbs_created == 1u);
    MockDevice dev2; dev2.state = &fx.ms;
    MockContext ctx2; ctx2.dev = &dev2; ctx2.state = &fx.ms;
    auto in2 = fx.make_inputs(); in2.d3d_dev = &dev2; in2.d3d_ctx = &ctx2;
    core.render_ship_trails(GetCurrentThreadId(), in2);
    CHECK(core.stats().device_recreations == 1u);
    CHECK(core.stats().vbs_created == 2u);

    // Disabled
    core.set_enabled(false);
    core.render_ship_trails(GetCurrentThreadId(), fx.make_inputs());
    CHECK(core.stats().passthrough_disabled == 1u);
    CHECK(core.active_vb() == nullptr);

    // VERIFY=1 fault injection trips circuit breaker
    cfg.verify_mode = true;
    cfg.verify_gpu_readback_stride = 1;
    core.configure(cfg, fx.make_cbs(), GetCurrentThreadId());
    fx.ms.corrupt_next_staging = true;
    core.render_ship_trails(GetCurrentThreadId(), fx.make_inputs());
    CHECK(core.stats().verify_mismatches == 1u);
    CHECK(core.stats().circuit_breaker_tripped);
    CHECK(core.stats().first_mismatch_reason[0] != '\0');
    const int before_orig = fx.ms.orig_render_calls;
    core.render_ship_trails(GetCurrentThreadId(), fx.make_inputs());
    CHECK(fx.ms.orig_render_calls == before_orig + 1);

    core.shutdown(false);
}

static void test_target_gate_and_live_sigs() {
    std::printf("  [5] Target gate (v3.14 / unknown / default off) & PE signature check...\n");
    std::vector<uint8_t> fake_pe(4096, 0u);
    auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(fake_pe.data());
    dos->e_magic = IMAGE_DOS_SIGNATURE;
    dos->e_lfanew = 0x80;
    auto* nt = reinterpret_cast<IMAGE_NT_HEADERS64*>(fake_pe.data() + 0x80);
    nt->Signature = IMAGE_NT_SIGNATURE;

    mts::MtContext ctx{};
    ctx.exe_base = reinterpret_cast<uintptr_t>(fake_pe.data());

    // Default OFF (env unset)
    SetEnvironmentVariableW(L"MTS_OPT_TRAIL_VB", nullptr);
    auto r0 = mts::trail_vb::init_opt_trail_vb(ctx);
    CHECK(!r0.enabled && !r0.installed && r0.hooks_ok == 0u);

    // Explicitly ON on v3.14 header -> 0-hook passthrough
    SetEnvironmentVariableW(L"MTS_OPT_TRAIL_VB", L"1");
    nt->FileHeader.TimeDateStamp = 0x674734d5u; // v3.14 b9c5
    nt->OptionalHeader.SizeOfImage = 0x03110000u;
    auto r314 = mts::trail_vb::init_opt_trail_vb(ctx);
    CHECK(!r314.enabled && !r314.installed && r314.hooks_ok == 0u);

    // Explicitly ON on unknown header -> 0-hook passthrough
    nt->FileHeader.TimeDateStamp = 0x12345678u;
    nt->OptionalHeader.SizeOfImage = 0x01000000u;
    auto runk = mts::trail_vb::init_opt_trail_vb(ctx);
    CHECK(!runk.enabled && !runk.installed && runk.hooks_ok == 0u);
    SetEnvironmentVariableW(L"MTS_OPT_TRAIL_VB", nullptr);

    // JSON serialization check
    char jbuf[4096]{};
    size_t pos = 0;
    mts::trail_vb::append_opt_trail_vb_json(jbuf, sizeof(jbuf), &pos);
    CHECK(pos > 50 && std::strstr(jbuf, "\"map_discard_cnt\"") != nullptr);

    // Optional live v4.6.2 binary signature verification (skipped gracefully in CI)
    const char* exe_path = "D:\\SteamLibrary\\steamapps\\common\\Stellaris_4.6.2\\stellaris.exe";
    std::ifstream ifs(exe_path, std::ios::binary);
    if (ifs) {
        std::printf("  [5b] Checking 12-byte signatures against local v4.6.2 PE image...\n");
        std::vector<uint8_t> pe((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
        auto* fdos = reinterpret_cast<const IMAGE_DOS_HEADER*>(pe.data());
        auto* fnt  = reinterpret_cast<const IMAGE_NT_HEADERS64*>(pe.data() + fdos->e_lfanew);
        CHECK(fnt->FileHeader.TimeDateStamp == mts::trail_vb::v462_rva::kExpectedTimeDateStamp);
        CHECK(fnt->OptionalHeader.SizeOfImage == mts::trail_vb::v462_rva::kExpectedSizeOfImage);
        const auto* sec = IMAGE_FIRST_SECTION(fnt);
        auto rva_to_off = [&](uint32_t rva) -> size_t {
            for (WORD i = 0; i < fnt->FileHeader.NumberOfSections; ++i) {
                if (rva >= sec[i].VirtualAddress && rva < sec[i].VirtualAddress + sec[i].SizeOfRawData) {
                    return static_cast<size_t>(sec[i].PointerToRawData) + (rva - sec[i].VirtualAddress);
                }
            }
            return static_cast<size_t>(-1);
        };
        auto check_sig = [&](uint32_t rva, const uint8_t sig[12]) {
            const size_t off = rva_to_off(rva);
            CHECK(off != static_cast<size_t>(-1) && off + 12 <= pe.size());
            if (off != static_cast<size_t>(-1) && off + 12 <= pe.size()) {
                CHECK(std::memcmp(pe.data() + off, sig, 12) == 0);
            }
        };
        check_sig(mts::trail_vb::v462_rva::kRenderShipTrails, mts::trail_vb::v462_rva::kSigRenderShipTrails);
        check_sig(mts::trail_vb::v462_rva::kTrailRender, mts::trail_vb::v462_rva::kSigTrailRender);
        check_sig(mts::trail_vb::v462_rva::kTrailTailFn, mts::trail_vb::v462_rva::kSigTrailTailFn);
        check_sig(mts::trail_vb::v462_rva::kGfxEnsureCtxReady, mts::trail_vb::v462_rva::kSigEnsureCtxReady);
    }
}

} // namespace

static int g_stale_stub_invocations = 0;
static void  __fastcall cb_stale_bind_state(void*, void*) { ++g_stale_stub_invocations; }
static void  __fastcall cb_stale_set_topo(void*, int32_t) { ++g_stale_stub_invocations; }
static void  __fastcall cb_stale_update_cb(void*, void*, const void*, int32_t) { ++g_stale_stub_invocations; }
static void  __fastcall cb_stale_set_cb(void*, void*, uint32_t, uint32_t, int32_t, int32_t) { ++g_stale_stub_invocations; }
static void  __fastcall cb_stale_set_tex(void*, uint32_t, void* const*, uint32_t, uint32_t, uint64_t) { ++g_stale_stub_invocations; }
static void* __fastcall cb_stale_get_ctx(void*) { ++g_stale_stub_invocations; return nullptr; }

static void test_live_dispatch_late_init_and_stale_stub_rejection() {
    std::printf("  [6] Late DX11 dispatch table init & stale DllMain stub rejection (fix1 regression)...\n");
    using namespace mts::trail_vb::v462_rva;

    // Reserve virtual range [0 .. 0x02b00000) and commit only the page holding 0x02a42970..0x02a42b38
    constexpr size_t kReserveBytes = 0x02b00000u;
    void* base_mem = VirtualAlloc(nullptr, kReserveBytes, MEM_RESERVE, PAGE_NOACCESS);
    CHECK(base_mem != nullptr);
    if (!base_mem) return;
    const uintptr_t base = reinterpret_cast<uintptr_t>(base_mem);
    void* committed = VirtualAlloc(reinterpret_cast<void*>(base + 0x02a42000u), 0x1000u, MEM_COMMIT, PAGE_READWRITE);
    CHECK(committed != nullptr);
    if (!committed) {
        VirtualFree(base_mem, 0, MEM_RELEASE);
        return;
    }

    auto write_slot = [base](uint32_t slot_rva, uintptr_t val) {
        std::memcpy(reinterpret_cast<void*>(base + slot_rva), &val, sizeof(val));
    };

    // Populate all 13 slots with exact pre-DX11 static PE OpenGL/stub RVAs
    // DX11 installer at 0x01e9fbed replaces the pre-init getter at 0x002a0270.
    struct SlotInit { uint32_t slot; uint32_t stale; uint32_t dx11; };
    const SlotInit table[] = {
        { kDispGetMasterDevice, kStaleGetMasterDev, kExpectedGetMasterDev },
        { kDispGetCtx,          kStaleGetCtx,       0x00296e50u },
        { kDispUpdateVB,        kStaleUpdateVB,     kExpectedUpdateVB },
        { kDispSetVB,           kStaleSetVB,        kExpectedSetVB },
        { kDispDraw,            kStaleDraw,         kExpectedDraw },
        { kDispSetState0,       kStaleSetState0,    kExpectedSetState0 },
        { kDispSetState1,       kStaleSetState1,    kExpectedSetState1 },
        { kDispSetState2,       kStaleSetState2,    kExpectedSetState2 },
        { kDispSetState3,       kStaleSetState3,    kExpectedSetState3 },
        { kDispSetPrimTopology, kStaleSetPrimTopo,  kExpectedSetPrimTopo },
        { kDispSetTexture,      kStaleSetTexture,   kExpectedSetTexture },
        { kDispUpdateCB,        kStaleUpdateCB,     0x01eb7e70u },
        { kDispSetCB,           kStaleSetCB,        0x01eb7fe0u },
    };
    for (const auto& s : table) {
        write_slot(s.slot, base + s.stale);
    }

    mts::trail_vb::TrailVbCallbacks out{};
    uint32_t bad_slot = 0u;
    bool was_stale = false;

    // 1. All stale -> rejected with stale=true
    CHECK(!mts::trail_vb::resolve_live_dx11_callbacks(base, &out, &bad_slot, &was_stale));
    CHECK(bad_slot == kDispGetMasterDevice && was_stale);

    // 2. Flip slots one by one; must stay rejected until ALL 13 are initialized
    for (size_t i = 0; i < sizeof(table) / sizeof(table[0]); ++i) {
        write_slot(table[i].slot, base + table[i].dx11);
        const bool ok = mts::trail_vb::resolve_live_dx11_callbacks(base, &out, &bad_slot, &was_stale);
        if (i + 1 < sizeof(table) / sizeof(table[0])) {
            CHECK(!ok);
            CHECK(bad_slot == table[i + 1].slot);
            CHECK(was_stale);
        } else {
            CHECK(ok);
            CHECK(bad_slot == 0u && !was_stale);
        }
    }

    // 3. opt_mesh_dyn_cb live hook pointer in kDispSetCB is accepted and returned verbatim
    const uintptr_t mock_mcb_set_cb = 0x00007FF712345678ull;
    write_slot(kDispSetCB, mock_mcb_set_cb);
    CHECK(mts::trail_vb::resolve_live_dx11_callbacks(base, &out, &bad_slot, &was_stale));
    CHECK(reinterpret_cast<uintptr_t>(out.set_cb) == mock_mcb_set_cb);
    CHECK(reinterpret_cast<uintptr_t>(out.bind_state0) == base + kExpectedSetState0);
    CHECK(reinterpret_cast<uintptr_t>(out.set_prim_topo) == base + kExpectedSetPrimTopo);
    CHECK(reinterpret_cast<uintptr_t>(out.set_texture) == base + kExpectedSetTexture);

    // 4. Null or stale CB slots are strictly rejected
    write_slot(kDispSetCB, 0u);
    CHECK(!mts::trail_vb::resolve_live_dx11_callbacks(base, &out, &bad_slot, &was_stale));
    CHECK(bad_slot == kDispSetCB && !was_stale);
    write_slot(kDispSetCB, base + kStaleSetCB);
    CHECK(!mts::trail_vb::resolve_live_dx11_callbacks(base, &out, &bad_slot, &was_stale));
    CHECK(bad_slot == kDispSetCB && was_stale);
    write_slot(kDispSetCB, mock_mcb_set_cb);

    write_slot(kDispUpdateCB, base + kStaleUpdateCB);
    CHECK(!mts::trail_vb::resolve_live_dx11_callbacks(base, &out, &bad_slot, &was_stale));
    CHECK(bad_slot == kDispUpdateCB && was_stale);

    // 5. Poisoned DllMain-cached callbacks MUST NEVER be called when live_cbs_override is passed
    TestFixture fx;
    fx.ships.resize(4);
    fx.entities.resize(4);
    fx.active_trails.resize(4);
    for (int i = 0; i < 4; ++i) {
        fx.entities[i].set_visible(1u);
        fx.active_trails[i] = fx.make_trail(i, 5, TestFixture::kSysHandle, static_cast<uint8_t>(i & 1), 0.3f, 0.5f, 0.7f, 1.0f, fx.ctx_owner);
    }
    fx.bind_arrays();

    mts::trail_vb::TrailVbCallbacks stale_cbs{};
    stale_cbs.orig_render_ship_trails = &cb_orig_render;
    stale_cbs.orig_trail_render       = &cb_orig_trail;
    stale_cbs.trail_tail_fn           = &cb_tail;
    stale_cbs.gfx_get_ctx             = &cb_stale_get_ctx;
    stale_cbs.bind_state0             = &cb_stale_bind_state;
    stale_cbs.bind_state1             = &cb_stale_bind_state;
    stale_cbs.bind_state2             = &cb_stale_bind_state;
    stale_cbs.bind_state3             = &cb_stale_bind_state;
    stale_cbs.set_prim_topo           = &cb_stale_set_topo;
    stale_cbs.update_cb               = &cb_stale_update_cb;
    stale_cbs.set_cb                  = &cb_stale_set_cb;
    stale_cbs.set_texture             = &cb_stale_set_tex;

    g_stale_stub_invocations = 0;
    mts::trail_vb::TrailVbCore core;
    mts::trail_vb::TrailVbConfig cfg{};
    cfg.enabled = true;
    cfg.verify_mode = false;
    core.configure(cfg, stale_cbs, GetCurrentThreadId());

    auto live_cbs = fx.make_cbs();
    core.render_ship_trails(GetCurrentThreadId(), fx.make_inputs(), &live_cbs);
    CHECK(g_stale_stub_invocations == 0);
    CHECK(core.stats().trails_drawn == 4u);
    CHECK(core.stats().last_stage == static_cast<uint32_t>(mts::trail_vb::TrailStage::Done));
    CHECK(fx.ms.state_binds == 4 && fx.ms.topo_binds == 1 && fx.ms.cb_updates == 4 && fx.ms.cb_binds == 4 && fx.ms.tex_binds == 4);
    core.shutdown(false);

    VirtualFree(base_mem, 0, MEM_RELEASE);
}

static void test_non_verify_production_path_parity() {
    std::printf("  [7] Non-VERIFY (production) path parity, zero staging alloc & stage diagnostics...\n");
    TestFixture fx;
    constexpr int kActive = 256;
    constexpr int kDying  = 16;
    fx.ships.resize(kActive);
    fx.entities.resize(kActive);
    fx.active_trails.resize(kActive);
    fx.dying_trails.resize(kDying);
    std::vector<std::vector<TrailVertex>> expected;
    expected.reserve(kActive + kDying);

    for (int i = 0; i < kActive; ++i) {
        const bool hidden = (i % 29 == 0);
        fx.entities[i].set_visible(hidden ? 0u : 1u);
        const uint8_t var = static_cast<uint8_t>(i & 1);
        fx.active_trails[i] = fx.make_trail((i * 7) % 128, 3 + (i % 12), TestFixture::kSysHandle, var, 0.2f + 0.1f * (i % 4), 0.6f, 0.9f, 0.85f, fx.ctx_owner);
        if (!hidden) expected.push_back(ref_build_trail(fx.active_trails[i], var ? 2.5f : 1.5f));
    }
    for (int j = 0; j < kDying; ++j) {
        const uint8_t var = static_cast<uint8_t>(j & 1);
        fx.dying_trails[j] = fx.make_trail(120 + (j % 8), 8, TestFixture::kSysHandle, var, 0.8f, 0.4f, 0.2f, 0.7f, fx.ctx_owner);
        expected.push_back(ref_build_trail(fx.dying_trails[j], var ? 2.5f : 1.5f));
    }
    fx.bind_arrays();

    mts::trail_vb::TrailVbCore core;
    mts::trail_vb::TrailVbConfig cfg{};
    cfg.enabled = true;
    cfg.verify_mode = false;
    core.configure(cfg, fx.make_cbs(), GetCurrentThreadId());

    core.render_ship_trails(GetCurrentThreadId(), fx.make_inputs());
    const auto st = core.stats();
    CHECK(!st.verify_mode);
    CHECK(st.vbs_created == 1u);
    CHECK(fx.ms.buffers_created == 1);     // ZERO staging_vb_ allocated in non-VERIFY mode
    CHECK(fx.ms.map_read_calls == 0);
    CHECK(st.verify_gpu_readbacks == 0u);
    CHECK(st.verify_ia_slot_checks == 0u);
    CHECK(st.verify_powf_checks == 0u);
    CHECK(st.map_discard_cnt == 1u);
    CHECK(st.ia_bind_cnt == 1u);
    CHECK(st.chunks_flushed == 1u);
    CHECK(st.trails_drawn == expected.size());
    CHECK(st.last_stage == static_cast<uint32_t>(mts::trail_vb::TrailStage::Done));
    CHECK(std::strcmp(mts::trail_vb::trail_stage_name(static_cast<mts::trail_vb::TrailStage>(st.last_stage)), "done") == 0);

    CHECK(fx.ms.draws.size() == expected.size());
    bool exact = true;
    for (size_t i = 0; i < expected.size() && i < fx.ms.draws.size(); ++i) {
        if (fx.ms.draws[i].vert_count != expected[i].size() ||
            std::memcmp(fx.ms.draws[i].verts.data(), expected[i].data(), expected[i].size() * sizeof(TrailVertex)) != 0) {
            exact = false;
            break;
        }
    }
    CHECK(exact);
    CHECK(fx.ms.bound_vb == &fx.prev_vb && fx.prev_vb.ref_count == 1);
    CHECK(fx.ms.tail_calls == 1);
    core.shutdown(false);

    // JSON diagnostic fields check
    char jbuf[4096]{};
    size_t pos = 0;
    mts::trail_vb::append_opt_trail_vb_json(jbuf, sizeof(jbuf), &pos);
    CHECK(std::strstr(jbuf, "\"last_stage_name\"") != nullptr);
    CHECK(std::strstr(jbuf, "\"last_bad_dispatch_slot\"") != nullptr);
    CHECK(std::strstr(jbuf, "\"stale_dispatch_rejects\"") != nullptr);
    CHECK(std::strstr(jbuf, "\"live_dispatch_resolves\"") != nullptr);
}

static void test_segmented_cb_merge_and_rollover() {
    std::printf("  [8] Segmented CB ring, redundant bind suppression, degenerate-strip merge & rollover...\n");
    // 8a. Adjacent identical (variant, rgba) merge + CB ring + restore VS/PS slot 0
    {
        TestFixture fx;
        MockBuffer sentinel_vs{}; sentinel_vs.ref_count = 1;
        MockBuffer sentinel_ps{}; sentinel_ps.ref_count = 1;
        fx.ms.vs_cb0 = &sentinel_vs; sentinel_vs.AddRef();
        fx.ms.ps_cb0 = &sentinel_ps; sentinel_ps.AddRef();

        // 12 active + 4 dying: groups of identical (variant, rgba) separated by transitions
        fx.ships.resize(12);
        fx.entities.resize(12);
        fx.active_trails.resize(12);
        fx.dying_trails.resize(4);

        struct ExpTrail { std::vector<TrailVertex> verts; float rgba[4]; uint8_t var; };
        std::vector<ExpTrail> exp_all;
        for (int i = 0; i < 12; ++i) {
            fx.entities[i].set_visible(1u);
            const uint8_t var = (i < 6) ? 0u : 1u;
            const float r = (i < 4) ? 0.2f : (i < 6 ? 0.8f : 0.3f);
            fx.active_trails[i] = fx.make_trail(i * 5, 4 + (i % 5), TestFixture::kSysHandle, var, r, 0.5f, 0.9f, 1.0f, fx.ctx_owner);
            ExpTrail et{ ref_build_trail(fx.active_trails[i], var ? 2.5f : 1.5f), { r, 0.5f, 0.9f, 1.0f }, var };
            exp_all.push_back(std::move(et));
        }
        for (int j = 0; j < 4; ++j) {
            fx.dying_trails[j] = fx.make_trail(120 + j, 5, TestFixture::kSysHandle, 1u, 0.3f, 0.5f, 0.9f, 1.0f, fx.ctx_owner);
            ExpTrail et{ ref_build_trail(fx.dying_trails[j], 2.5f), { 0.3f, 0.5f, 0.9f, 1.0f }, 1u };
            exp_all.push_back(std::move(et));
        }
        fx.bind_arrays();

        mts::trail_vb::TrailVbCore core;
        mts::trail_vb::TrailVbConfig cfg{};
        cfg.enabled = true;
        cfg.verify_mode = true;
        cfg.seg_submit_enabled = true;
        cfg.seg_verify_enabled = true;
        cfg.cb_ring_capacity_bytes = 1u * 1024u * 1024u;
        core.configure(cfg, fx.make_cbs(), GetCurrentThreadId());

        core.render_ship_trails(GetCurrentThreadId(), fx.make_inputs());
        const auto st = core.stats();

        // Expected 3 merged runs:
        //   run 0: active 0..3 (var=0, r=0.2) -> 4 trails merged (3 merges)
        //   run 1: active 4..5 (var=0, r=0.8) -> 2 trails merged (1 merge)
        //   run 2: active 6..11 + dying 0..3 (var=1, r=0.3) -> 10 trails merged (9 merges)
        CHECK(st.trails_drawn == 16u);
        CHECK(st.seg_direct_draws == 3u);
        CHECK(st.seg_trails_merged == 13u);
        CHECK(st.seg_degen_verts_inserted == 26u);
        CHECK(st.seg_cb_map_discard == 1u && st.seg_cb_unmap == 1u);
        CHECK(fx.ms.cb_updates == 0 && fx.ms.cb_binds == 0);
        CHECK(fx.ms.ensure_ctx_calls == 1);
        CHECK(st.seg_tex_binds == 2u && st.seg_tex_binds_skipped == 1u);
        CHECK(st.seg_verify_ok > 0u && st.seg_verify_mismatch == 0u);
        CHECK(st.verify_mismatches == 0u);
        CHECK(!st.circuit_breaker_tripped);

        // Verify caller VS/PS CB slot 0 restored with exact refcounts
        CHECK(fx.ms.vs_cb0 == &sentinel_vs && fx.ms.ps_cb0 == &sentinel_ps);
        CHECK(sentinel_vs.ref_count == 2 && sentinel_ps.ref_count == 2);

        // Unpack merged runs and verify exact degenerate connectors + byte-identical vertices!
        CHECK(fx.ms.draws.size() == 3u);
        auto check_run = [&](size_t run_idx, size_t first_e, size_t last_e) {
            const auto& d = fx.ms.draws[run_idx];
            size_t cursor = 0u;
            for (size_t e = first_e; e < last_e; ++e) {
                const auto& ev = exp_all[e].verts;
                if (e > first_e) {
                    CHECK(cursor >= 1u && cursor + 2u < d.vert_count);
                    const auto& prev_last = d.verts[cursor - 1u];
                    const auto& conn0     = d.verts[cursor];
                    const auto& conn1     = d.verts[cursor + 1u];
                    const auto& cur_first = d.verts[cursor + 2u];
                    CHECK(std::memcmp(&conn0, &prev_last, sizeof(TrailVertex)) == 0);
                    CHECK(std::memcmp(&conn1, &cur_first, sizeof(TrailVertex)) == 0);
                    cursor += 2u;
                }
                CHECK(cursor + ev.size() <= d.vert_count);
                CHECK(std::memcmp(d.verts.data() + cursor, ev.data(), ev.size() * sizeof(TrailVertex)) == 0);
                cursor += ev.size();
            }
            CHECK(cursor == d.vert_count);
            // Verify CB80 linear RGBA matches std::powf(c, 2.2f)
            const float exp_r = std::powf(exp_all[first_e].rgba[0], 2.2f);
            CHECK(std::memcmp(&d.cb80[16], &exp_r, 4) == 0);
            CHECK(d.tex == (exp_all[first_e].var ? static_cast<void*>(fx.tex1_obj) : static_cast<void*>(fx.tex0_obj)));
        };
        check_run(0, 0, 4);
        check_run(1, 4, 6);
        check_run(2, 6, 16);

        sentinel_vs.Release(); fx.ms.vs_cb0 = nullptr;
        sentinel_ps.Release(); fx.ms.ps_cb0 = nullptr;
        core.shutdown(false);
    }

    // 8b. Sub-segment CB ring rollover (4,500 distinct colors > 1 MiB CB ring)
    {
        TestFixture fx;
        constexpr int kCount = 4500;
        fx.ships.resize(kCount);
        fx.entities.resize(kCount);
        fx.active_trails.resize(kCount);
        for (int i = 0; i < kCount; ++i) {
            fx.entities[i].set_visible(1u);
            const float r = static_cast<float>(i + 1) / static_cast<float>(kCount + 2);
            fx.active_trails[i] = fx.make_trail(i & 127, 3, TestFixture::kSysHandle, 0u, r, 0.25f, 0.5f, 1.0f, fx.ctx_owner);
        }
        fx.bind_arrays();

        mts::trail_vb::TrailVbCore core;
        mts::trail_vb::TrailVbConfig cfg{};
        cfg.enabled = true;
        cfg.seg_submit_enabled = true;
        cfg.cb_ring_capacity_bytes = 1u * 1024u * 1024u; // 4,096 x 256 B slices -> forces 2 sub-segments!
        core.configure(cfg, fx.make_cbs(), GetCurrentThreadId());

        core.render_ship_trails(GetCurrentThreadId(), fx.make_inputs());
        const auto st = core.stats();
        CHECK(st.trails_drawn == static_cast<uint64_t>(kCount));
        CHECK(st.seg_cb_subsegments == 2u);
        CHECK(st.seg_cb_map_discard == 2u && st.seg_cb_unmap == 2u);
        CHECK(st.seg_trails_merged == 0u);
        CHECK(fx.ms.cb_updates == 0);
        // Spot-check first and last drawn trail CB80
        const float exp_first = std::powf(1.0f / static_cast<float>(kCount + 2), 2.2f);
        const float exp_last  = std::powf(static_cast<float>(kCount) / static_cast<float>(kCount + 2), 2.2f);
        CHECK(std::memcmp(&fx.ms.draws.front().cb80[16], &exp_first, 4) == 0);
        CHECK(std::memcmp(&fx.ms.draws.back().cb80[16], &exp_last, 4) == 0);
        core.shutdown(false);
    }

    // 8c. Abnormal >128-node trail breaks merge run cleanly + fallbacks (no CB offsetting, CB Map fail, CB verify corrupt)
    {
        TestFixture fx;
        fx.ships.resize(3); fx.entities.resize(3); fx.active_trails.resize(3);
        for (int i = 0; i < 3; ++i) fx.entities[i].set_visible(1u);
        fx.active_trails[0] = fx.make_trail(0, 4, TestFixture::kSysHandle, 0u, 0.5f, 0.5f, 0.5f, 1.0f, fx.ctx_owner);
        fx.active_trails[1] = fx.make_trail(0, 129, TestFixture::kSysHandle, 0u, 0.5f, 0.5f, 0.5f, 1.0f, fx.ctx_owner);
        fx.active_trails[2] = fx.make_trail(0, 4, TestFixture::kSysHandle, 0u, 0.5f, 0.5f, 0.5f, 1.0f, fx.ctx_owner);
        fx.bind_arrays();

        mts::trail_vb::TrailVbCore core;
        mts::trail_vb::TrailVbConfig cfg{};
        cfg.enabled = true;
        cfg.seg_submit_enabled = true;
        core.configure(cfg, fx.make_cbs(), GetCurrentThreadId());
        core.render_ship_trails(GetCurrentThreadId(), fx.make_inputs());
        const auto st = core.stats();
        CHECK(st.trails_drawn == 2u && st.seg_direct_draws == 2u && st.seg_trails_merged == 0u);
        CHECK(fx.ms.orig_trail_calls == 1);
        core.shutdown(false);
    }
    {
        TestFixture fx;
        fx.ships.resize(2); fx.entities.resize(2); fx.active_trails.resize(2);
        for (int i = 0; i < 2; ++i) {
            fx.entities[i].set_visible(1u);
            fx.active_trails[i] = fx.make_trail(0, 4, TestFixture::kSysHandle, 0u, 0.4f, 0.5f, 0.6f, 1.0f, fx.ctx_owner);
        }
        fx.bind_arrays();
        fx.ms.cb_offsetting = false;
        mts::trail_vb::TrailVbCore core;
        mts::trail_vb::TrailVbConfig cfg{};
        cfg.enabled = true;
        cfg.seg_submit_enabled = true;
        core.configure(cfg, fx.make_cbs(), GetCurrentThreadId());
        core.render_ship_trails(GetCurrentThreadId(), fx.make_inputs());
        CHECK(core.stats().seg_fb_no_cb_offsetting == 1u && core.stats().trails_drawn == 2u && fx.ms.cb_updates == 1);
        core.shutdown(false);
    }
    {
        TestFixture fx;
        fx.ships.resize(2); fx.entities.resize(2); fx.active_trails.resize(2);
        for (int i = 0; i < 2; ++i) {
            fx.entities[i].set_visible(1u);
            fx.active_trails[i] = fx.make_trail(0, 4, TestFixture::kSysHandle, 0u, 0.4f, 0.5f, 0.6f, 1.0f, fx.ctx_owner);
        }
        fx.bind_arrays();
        fx.ms.fail_cb_map = true;
        mts::trail_vb::TrailVbCore core;
        mts::trail_vb::TrailVbConfig cfg{};
        cfg.enabled = true;
        cfg.seg_submit_enabled = true;
        core.configure(cfg, fx.make_cbs(), GetCurrentThreadId());
        core.render_ship_trails(GetCurrentThreadId(), fx.make_inputs());
        CHECK(core.stats().seg_fb_cb_map_failed == 1u && core.stats().trails_drawn == 2u && fx.ms.cb_updates == 1);
        core.shutdown(false);
    }
    {
        TestFixture fx;
        fx.ships.resize(2); fx.entities.resize(2); fx.active_trails.resize(2);
        for (int i = 0; i < 2; ++i) {
            fx.entities[i].set_visible(1u);
            fx.active_trails[i] = fx.make_trail(0, 4, TestFixture::kSysHandle, 0u, 0.4f, 0.5f, 0.6f, 1.0f, fx.ctx_owner);
        }
        fx.bind_arrays();
        fx.ms.corrupt_cb_staging = true;
        mts::trail_vb::TrailVbCore core;
        mts::trail_vb::TrailVbConfig cfg{};
        cfg.enabled = true;
        cfg.seg_submit_enabled = true;
        cfg.seg_verify_enabled = true;
        core.configure(cfg, fx.make_cbs(), GetCurrentThreadId());
        core.render_ship_trails(GetCurrentThreadId(), fx.make_inputs());
        CHECK(core.stats().seg_verify_mismatch == 1u && core.stats().circuit_breaker_tripped);
        core.shutdown(false);
    }
}

static void test_frustum_cull_and_ce_e1_immunity() {
    std::printf("  [9] Conservative 4-plane frustum culling & CE-E1 crossing-trail immunity...\n");
    TestFixture fx;
    // Box [-50, +50] in X and Z (4 outward-pointing planes matching TestCameraFrustum 0x01c13000)
    const float planes[16] = {
         1.0f,  0.0f,  0.0f, -50.0f, // x > +50 is outside
        -1.0f,  0.0f,  0.0f, -50.0f, // x < -50 is outside
         0.0f,  0.0f,  1.0f, -50.0f, // z > +50 is outside
         0.0f,  0.0f, -1.0f, -50.0f, // z < -50 is outside
    };
    std::memcpy(fx.cam + 0x1b8, planes, sizeof(planes));

    auto make_placed_trail = [&](float cx, float cz, float tip_x, float tip_z) -> FakeTrail {
        FakeTrail t{};
        t.set_head_tail(4, 0);
        t.set_sys_handle(TestFixture::kSysHandle);
        t.set_variant(0u);
        t.set_width_scale(1.0f);
        t.set_rgba(0.5f, 0.5f, 0.5f, 1.0f);
        t.set_owner(fx.ctx_owner);
        t.set_live_tip(tip_x, 0.0f, tip_z);
        for (int k = 0; k < 4; ++k) {
            t.set_pos(static_cast<uint32_t>(k), cx + static_cast<float>(k), 0.0f, cz);
            t.set_binormal(static_cast<uint32_t>(k), 0.0f, 1.0f, 0.0f);
            t.set_alpha(static_cast<uint32_t>(k), 0.5f);
        }
        return t;
    };

    fx.ships.resize(6); fx.entities.resize(6); fx.active_trails.resize(6);
    for (int i = 0; i < 6; ++i) fx.entities[i].set_visible(1u);
    fx.active_trails[0] = make_placed_trail(0.0f, 0.0f, 5.0f, 0.0f);       // strictly inside
    fx.active_trails[1] = make_placed_trail(100.0f, 0.0f, 110.0f, 0.0f);   // outside +X
    fx.active_trails[2] = make_placed_trail(-110.0f, 0.0f, -100.0f, 0.0f); // outside -X
    fx.active_trails[3] = make_placed_trail(0.0f, 100.0f, 0.0f, 110.0f);   // outside +Z
    fx.active_trails[4] = make_placed_trail(0.0f, -110.0f, 0.0f, -100.0f); // outside -Z
    fx.active_trails[5] = make_placed_trail(40.0f, 0.0f, 90.0f, 0.0f);     // CE-E1: ship head outside, tail inside!
    fx.bind_arrays();

    mts::trail_vb::TrailVbCore core;
    mts::trail_vb::TrailVbConfig cfg{};
    cfg.enabled = true;
    cfg.seg_submit_enabled = true;
    cfg.seg_verify_enabled = true;
    cfg.frustum_cull_enabled = true;
    core.configure(cfg, fx.make_cbs(), GetCurrentThreadId());
    core.render_ship_trails(GetCurrentThreadId(), fx.make_inputs());

    const auto st = core.stats();
    CHECK(st.seg_trails_culled == 4u);
    CHECK(st.seg_cull_false_positives == 0u);
    CHECK(st.trails_drawn == 2u); // inside + CE-E1 crossing trail!
    CHECK(st.seg_verify_mismatch == 0u);
    core.shutdown(false);

    // Invalid NaN plane MUST NOT cull any trail
    float nan_planes[16]{};
    std::memcpy(nan_planes, planes, sizeof(planes));
    nan_planes[0] = std::numeric_limits<float>::quiet_NaN();
    CHECK(!mts::trail_vb::trail_is_frustum_culled(fx.active_trails[1].bytes, 1.5f, nan_planes));

    // Verify segmented JSON fields exist
    char jbuf[4096]{};
    size_t pos = 0;
    mts::trail_vb::append_opt_trail_vb_json(jbuf, sizeof(jbuf), &pos);
    CHECK(std::strstr(jbuf, "\"seg_submit_enabled\"") != nullptr);
    CHECK(std::strstr(jbuf, "\"seg_trails_merged\"") != nullptr);
    CHECK(std::strstr(jbuf, "\"seg_trails_culled\"") != nullptr);
    CHECK(std::strstr(jbuf, "\"seg_cb_map_discard\"") != nullptr);
    CHECK(std::strstr(jbuf, "\"seg_verify_mismatch\"") != nullptr);
}

int main() {
    std::printf("=== test_trail_vb ===\n");
    test_vertex_builder_and_powf_parity();
    test_6215_ship_single_discard_equivalence();
    test_chunk_overflow_and_fallbacks();
    test_passthrough_and_circuit_breaker();
    test_target_gate_and_live_sigs();
    test_live_dispatch_late_init_and_stale_stub_rejection();
    test_non_verify_production_path_parity();
    test_segmented_cb_merge_and_rollover();
    test_frustum_cull_and_ce_e1_immunity();
    std::printf("=== test_trail_vb summary: %d passed, %d failed ===\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
