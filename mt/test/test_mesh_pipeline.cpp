// ============================================================================
// Unit & Integration Test Suite: Opaque Mesh Pipeline (`test_mesh_pipeline`)
// Zero static d3d11.lib linkage; <d3d11_1.h> used ONLY for compile-time ABI
// static_assert verification of pure-COM structs & vtable indices.
// ============================================================================

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif

#include <windows.h>
#include <d3d11_1.h>

#include <algorithm>
#include <cassert>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <vector>

#include "opt_mesh_pipeline.h"
#include "mts_sdk/units.h"
#include "win64_v462_9281/layouts.g.h"

namespace {

using namespace mts::mesh_pipe;
using namespace mts::sdk::gen::win64_v462_9281;

template <typename T>
inline void write_field_t(void* base, mts::sdk::ByteOffset off, T val) noexcept {
    static_assert(std::is_trivially_copyable_v<T>);
    std::memcpy(static_cast<uint8_t*>(base) + off.bytes(), &val, sizeof(T));
}

// ============================================================================
// 1. Compile-Time <d3d11_1.h> ABI & Vtable Slot Verification
// ============================================================================
static_assert(sizeof(ComRenderTargetBlendDesc) == sizeof(D3D11_RENDER_TARGET_BLEND_DESC));
static_assert(sizeof(ComBlendDesc) == sizeof(D3D11_BLEND_DESC));
static_assert(offsetof(ComBlendDesc, RenderTarget) == offsetof(D3D11_BLEND_DESC, RenderTarget));
static_assert(offsetof(ComBlendDesc, IndependentBlendEnable) == offsetof(D3D11_BLEND_DESC, IndependentBlendEnable));
static_assert(sizeof(ComDepthStencilOpDesc) == sizeof(D3D11_DEPTH_STENCILOP_DESC));
static_assert(sizeof(ComDepthStencilDesc) == sizeof(D3D11_DEPTH_STENCIL_DESC));
static_assert(offsetof(ComDepthStencilDesc, DepthEnable) == offsetof(D3D11_DEPTH_STENCIL_DESC, DepthEnable));
static_assert(offsetof(ComDepthStencilDesc, DepthWriteMask) == offsetof(D3D11_DEPTH_STENCIL_DESC, DepthWriteMask));
static_assert(offsetof(ComDepthStencilDesc, DepthFunc) == offsetof(D3D11_DEPTH_STENCIL_DESC, DepthFunc));
static_assert(offsetof(ComDepthStencilDesc, StencilEnable) == offsetof(D3D11_DEPTH_STENCIL_DESC, StencilEnable));
static_assert(d3d_const::kDxgiFormatR16Uint == DXGI_FORMAT_R16_UINT);
static_assert(d3d_const::kTopologyTriangleList == D3D11_PRIMITIVE_TOPOLOGY_TRIANGLELIST);
static_assert(d3d_const::kDepthWriteMaskAll == D3D11_DEPTH_WRITE_MASK_ALL);
static_assert(d3d_const::kCmpLess == D3D11_COMPARISON_LESS);
static_assert(d3d_const::kCmpLessEqual == D3D11_COMPARISON_LESS_EQUAL);
static_assert(d3d_const::kCmpGreater == D3D11_COMPARISON_GREATER);
static_assert(d3d_const::kCmpGreaterEqual == D3D11_COMPARISON_GREATER_EQUAL);

// Verify IID matches SDK IID_ID3D11DeviceContext1
static_assert(mts::mesh_cb::kIID_ID3D11DeviceContext1.Data1 == 0xbb2c6faau);
static_assert(mts::mesh_cb::kIID_ID3D11DeviceContext1.Data2 == 0xb5fbu);
static_assert(mts::mesh_cb::kIID_ID3D11DeviceContext1.Data3 == 0x4082u);

// Ensure test harness verifies exact vtable offsets via MSVC single-inheritance layout checks
struct CheckBlendVtbl {
    void* qi, *ar, *rel, *gd, *gpd, *spd, *spdi, *gdesc;
};
static_assert(offsetof(CheckBlendVtbl, gdesc) == d3d_const::kVtStateGetDesc * sizeof(void*));
static_assert(offsetof(detail_com::ComBlendStateVtbl, GetDesc) == d3d_const::kVtStateGetDesc * sizeof(void*));
static_assert(offsetof(detail_com::ComDepthStencilStateVtbl, GetDesc) == d3d_const::kVtStateGetDesc * sizeof(void*));
static_assert(offsetof(detail_com::ComMeshContextVtbl, PSSetShaderResources) == d3d_const::kVtCtxPSSetShaderResources * sizeof(void*));
static_assert(offsetof(detail_com::ComMeshContextVtbl, PSSetShader) == d3d_const::kVtCtxPSSetShader * sizeof(void*));
static_assert(offsetof(detail_com::ComMeshContextVtbl, PSSetSamplers) == d3d_const::kVtCtxPSSetSamplers * sizeof(void*));
static_assert(offsetof(detail_com::ComMeshContextVtbl, VSSetShader) == d3d_const::kVtCtxVSSetShader * sizeof(void*));
static_assert(offsetof(detail_com::ComMeshContextVtbl, DrawIndexed) == mts::mesh_cb::d3d_const::kVtCtxDrawIndexed * sizeof(void*));
static_assert(offsetof(detail_com::ComMeshContextVtbl, Map) == mts::mesh_cb::d3d_const::kVtCtxMap * sizeof(void*));
static_assert(offsetof(detail_com::ComMeshContextVtbl, Unmap) == mts::mesh_cb::d3d_const::kVtCtxUnmap * sizeof(void*));
static_assert(offsetof(detail_com::ComMeshContextVtbl, IASetInputLayout) == d3d_const::kVtCtxIASetInputLayout * sizeof(void*));
static_assert(offsetof(detail_com::ComMeshContextVtbl, IASetVertexBuffers) == d3d_const::kVtCtxIASetVertexBuffers * sizeof(void*));
static_assert(offsetof(detail_com::ComMeshContextVtbl, IASetIndexBuffer) == d3d_const::kVtCtxIASetIndexBuffer * sizeof(void*));
static_assert(offsetof(detail_com::ComMeshContextVtbl, IASetPrimitiveTopology) == d3d_const::kVtCtxIASetPrimitiveTopology * sizeof(void*));
static_assert(offsetof(detail_com::ComMeshContextVtbl, VSSetShaderResources) == d3d_const::kVtCtxVSSetShaderResources * sizeof(void*));
static_assert(offsetof(detail_com::ComMeshContextVtbl, VSSetSamplers) == d3d_const::kVtCtxVSSetSamplers * sizeof(void*));
static_assert(offsetof(detail_com::ComMeshContextVtbl, OMSetBlendState) == d3d_const::kVtCtxOMSetBlendState * sizeof(void*));
static_assert(offsetof(detail_com::ComMeshContextVtbl, OMSetDepthStencilState) == d3d_const::kVtCtxOMSetDepthStencilState * sizeof(void*));
static_assert(offsetof(detail_com::ComMeshContextVtbl, RSSetState) == d3d_const::kVtCtxRSSetState * sizeof(void*));
static_assert(offsetof(detail_com::ComMeshContextVtbl, GetType) == mts::mesh_cb::d3d_const::kVtCtxGetType * sizeof(void*));
static_assert(offsetof(detail_com::ComMeshContextVtbl, CopySubresourceRegion1) == mts::mesh_cb::d3d_const::kVtCtx1CopySubresourceRegion1 * sizeof(void*));
static_assert(offsetof(detail_com::ComMeshContextVtbl, VSSetConstantBuffers1) == mts::mesh_cb::d3d_const::kVtCtx1VSSetConstantBuffers1 * sizeof(void*));
static_assert(offsetof(detail_com::ComMeshContextVtbl, PSSetConstantBuffers1) == mts::mesh_cb::d3d_const::kVtCtx1PSSetConstantBuffers1 * sizeof(void*));
static_assert(offsetof(detail_com::ComMeshContextVtbl, VSGetConstantBuffers1) == mts::mesh_cb::d3d_const::kVtCtx1VSGetConstantBuffers1 * sizeof(void*));
static_assert(offsetof(detail_com::ComMeshContextVtbl, PSGetConstantBuffers1) == mts::mesh_cb::d3d_const::kVtCtx1PSGetConstantBuffers1 * sizeof(void*));

int g_checks = 0;
int g_fails  = 0;

void check_cond(bool cond, const char* expr, int line) {
    ++g_checks;
    if (!cond) {
        std::fprintf(stderr, "[FAIL] line %d: %s\n", line, expr);
        ++g_fails;
    }
}
#define CHECK(expr) check_cond((expr), #expr, __LINE__)

// ============================================================================
// Pure-COM Fake D3D11.1 Device & Context for Exact State/Order/Payload Audits
// ============================================================================

struct DrawTrace {
    bool     is_barrier  = false;
    uint32_t obj_id      = 0u;
    uint32_t index_count = 0u;
    void*    vb0         = nullptr;
    void*    ib          = nullptr;
    void*    vs          = nullptr;
    void*    ps          = nullptr;
    void*    bs          = nullptr;
    void*    ds          = nullptr;
    void*    rs          = nullptr;
    void*    srv0        = nullptr;
    void*    srv1        = nullptr;
    void*    srv2        = nullptr;
    void*    srv6        = nullptr;
    void*    vs_srv0     = nullptr;
    void*    vs_smp0     = nullptr;
    void*    ps_smp0     = nullptr;
    uint32_t vs_fc       = 0xFFFFFFFFu;
    uint32_t ps_fc       = 0xFFFFFFFFu;
    uint8_t  b1_224[224]{};
    uint8_t  b1_tail[32]{};
};

struct FakeBuffer {
    const void* vtbl = nullptr;
    int32_t     refs = 1;
    uint32_t    bytes = 0u;
    uint32_t    usage = 0u;
    std::vector<uint8_t> mem;
};

struct FakeBlendState {
    const detail_com::ComBlendStateVtbl* vtbl = nullptr;
    ComBlendDesc desc{};
};

struct FakeDepthState {
    const detail_com::ComDepthStencilStateVtbl* vtbl = nullptr;
    ComDepthStencilDesc desc{};
};

struct FakeDevice;
struct FakeContext {
    const detail_com::ComMeshContextVtbl* vtbl = nullptr;
    int32_t     refs          = 1;
    FakeDevice* dev           = nullptr;
    uint32_t    ctx_type      = d3d_const::kContextImmediate;
    bool        fault_vs_get  = false;
    bool        fault_map     = false;

    void*    cur_il    = nullptr;
    void*    cur_vs    = nullptr;
    void*    cur_ps    = nullptr;
    void*    cur_bs    = nullptr;
    void*    cur_ds    = nullptr;
    void*    cur_rs    = nullptr;
    void*    cur_vb0   = nullptr;
    void*    cur_ib    = nullptr;
    void*    ps_srv[16]{};
    void*    ps_smp[16]{};
    void*    vs_srv[16]{};
    void*    vs_smp[16]{};

    FakeBuffer* vs_cb1 = nullptr;
    uint32_t    vs_fc  = 0u;
    uint32_t    vs_nc  = 0u;
    FakeBuffer* ps_cb1 = nullptr;
    uint32_t    ps_fc  = 0u;
    uint32_t    ps_nc  = 0u;

    uint32_t map_discard_calls     = 0u;
    uint32_t map_no_overwrite_calls = 0u;
    uint32_t unmap_calls           = 0u;
    uint32_t draw_calls            = 0u;
    uint32_t vb_ib_switches        = 0u;
    uint32_t srv_switches          = 0u;
    uint32_t bs_ds_rs_calls        = 0u;
    void*    last_rs_set           = nullptr;
    void*    last_ds_set           = nullptr;
    std::vector<DrawTrace> traces;
};

struct FakeDevice {
    const mts::mesh_cb::detail_com::ComDeviceVtbl* vtbl = nullptr;
    int32_t refs        = 1;
    bool    device_lost = false;
    bool    support_cb1 = true;
    int32_t live_bufs   = 0;
};

HRESULT STDMETHODCALLTYPE fake_buf_qi(void*, const GUID&, void**) { return E_NOINTERFACE; }
ULONG   STDMETHODCALLTYPE fake_buf_addref(void* p) { return static_cast<ULONG>(++static_cast<FakeBuffer*>(p)->refs); }
ULONG   STDMETHODCALLTYPE fake_buf_release(void* p) {
    auto* b = static_cast<FakeBuffer*>(p);
    int32_t r = --b->refs;
    if (r == 0) delete b;
    return static_cast<ULONG>(r);
}
static const mts::mesh_cb::detail_com::ComUnknownVtbl kFakeBufVtbl = { fake_buf_qi, fake_buf_addref, fake_buf_release };

void STDMETHODCALLTYPE fake_bs_get_desc(void* p, ComBlendDesc* out) { *out = static_cast<FakeBlendState*>(p)->desc; }
static const detail_com::ComBlendStateVtbl kFakeBsVtbl = { {nullptr,nullptr,nullptr,nullptr,nullptr,nullptr,nullptr}, fake_bs_get_desc };

void STDMETHODCALLTYPE fake_ds_get_desc(void* p, ComDepthStencilDesc* out) { *out = static_cast<FakeDepthState*>(p)->desc; }
static const detail_com::ComDepthStencilStateVtbl kFakeDsVtbl = { {nullptr,nullptr,nullptr,nullptr,nullptr,nullptr,nullptr}, fake_ds_get_desc };

HRESULT STDMETHODCALLTYPE fake_dev_qi(void*, const GUID&, void**) { return E_NOINTERFACE; }
ULONG   STDMETHODCALLTYPE fake_dev_addref(void* p) { return static_cast<ULONG>(++static_cast<FakeDevice*>(p)->refs); }
ULONG   STDMETHODCALLTYPE fake_dev_release(void* p) { return static_cast<ULONG>(--static_cast<FakeDevice*>(p)->refs); }
HRESULT STDMETHODCALLTYPE fake_dev_create_buffer(void* p, const mts::mesh_cb::ComBufferDesc* desc, const mts::mesh_cb::ComSubresourceData*, void** out) {
    auto* d = static_cast<FakeDevice*>(p);
    auto* b = new FakeBuffer();
    b->vtbl  = &kFakeBufVtbl;
    b->bytes = desc->ByteWidth;
    b->usage = desc->Usage;
    b->mem.assign(desc->ByteWidth, 0xCCu);
    ++d->live_bufs;
    *out = b;
    return S_OK;
}
HRESULT STDMETHODCALLTYPE fake_dev_check_feat(void* p, uint32_t feat, void* data, uint32_t sz) {
    if (feat != d3d_const::kFeatureD3d11Options || sz != sizeof(mts::mesh_cb::ComFeatureDataD3d11Options)) return E_INVALIDARG;
    auto* d = static_cast<FakeDevice*>(p);
    auto* o = static_cast<mts::mesh_cb::ComFeatureDataD3d11Options*>(data);
    o->ConstantBufferOffsetting             = d->support_cb1 ? 1 : 0;
    o->MapNoOverwriteOnDynamicConstantBuffer = d->support_cb1 ? 1 : 0;
    o->ConstantBufferPartialUpdate           = d->support_cb1 ? 1 : 0;
    return S_OK;
}
HRESULT STDMETHODCALLTYPE fake_dev_removed(void* p) {
    return static_cast<FakeDevice*>(p)->device_lost ? d3d_const::kDxgiErrorDeviceRemoved : S_OK;
}

static mts::mesh_cb::detail_com::ComDeviceVtbl make_fake_dev_vtbl() {
    mts::mesh_cb::detail_com::ComDeviceVtbl v{};
    v.QueryInterface         = fake_dev_qi;
    v.AddRef                 = fake_dev_addref;
    v.Release                = fake_dev_release;
    v.CreateBuffer           = fake_dev_create_buffer;
    v.CheckFeatureSupport    = fake_dev_check_feat;
    v.GetDeviceRemovedReason = fake_dev_removed;
    return v;
}
static const mts::mesh_cb::detail_com::ComDeviceVtbl kFakeDevVtbl = make_fake_dev_vtbl();

HRESULT STDMETHODCALLTYPE fake_ctx_qi(void* p, const GUID& iid, void** out) {
    if (std::memcmp(&iid, &mts::mesh_cb::kIID_ID3D11DeviceContext1, sizeof(GUID)) == 0) {
        ++static_cast<FakeContext*>(p)->refs;
        *out = p;
        return S_OK;
    }
    return E_NOINTERFACE;
}
ULONG STDMETHODCALLTYPE fake_ctx_addref(void* p) { return static_cast<ULONG>(++static_cast<FakeContext*>(p)->refs); }
ULONG STDMETHODCALLTYPE fake_ctx_release(void* p) { return static_cast<ULONG>(--static_cast<FakeContext*>(p)->refs); }
void  STDMETHODCALLTYPE fake_ctx_get_dev(void* p, void** out) {
    auto* c = static_cast<FakeContext*>(p);
    ++c->dev->refs;
    *out = c->dev;
}
uint32_t STDMETHODCALLTYPE fake_ctx_get_type(void* p) { return static_cast<FakeContext*>(p)->ctx_type; }
void STDMETHODCALLTYPE fake_ctx_ps_srvs(void* p, uint32_t slot, uint32_t count, void* const* arr) {
    auto* c = static_cast<FakeContext*>(p);
    for (uint32_t i = 0; i < count && slot + i < 16; ++i) c->ps_srv[slot + i] = arr ? arr[i] : nullptr;
    ++c->srv_switches;
}
void STDMETHODCALLTYPE fake_ctx_ps_smps(void* p, uint32_t slot, uint32_t count, void* const* arr) {
    auto* c = static_cast<FakeContext*>(p);
    for (uint32_t i = 0; i < count && slot + i < 16; ++i) c->ps_smp[slot + i] = arr ? arr[i] : nullptr;
}
void STDMETHODCALLTYPE fake_ctx_vs_srvs(void* p, uint32_t slot, uint32_t count, void* const* arr) {
    auto* c = static_cast<FakeContext*>(p);
    for (uint32_t i = 0; i < count && slot + i < 16; ++i) c->vs_srv[slot + i] = arr ? arr[i] : nullptr;
}
void STDMETHODCALLTYPE fake_ctx_vs_smps(void* p, uint32_t slot, uint32_t count, void* const* arr) {
    auto* c = static_cast<FakeContext*>(p);
    for (uint32_t i = 0; i < count && slot + i < 16; ++i) c->vs_smp[slot + i] = arr ? arr[i] : nullptr;
}
void STDMETHODCALLTYPE fake_ctx_ps_sh(void* p, void* sh, void* const*, uint32_t) { static_cast<FakeContext*>(p)->cur_ps = sh; }
void STDMETHODCALLTYPE fake_ctx_vs_sh(void* p, void* sh, void* const*, uint32_t) { static_cast<FakeContext*>(p)->cur_vs = sh; }
void STDMETHODCALLTYPE fake_ctx_il(void* p, void* il) { static_cast<FakeContext*>(p)->cur_il = il; }
void STDMETHODCALLTYPE fake_ctx_vb(void* p, uint32_t, uint32_t, void* const* bufs, const uint32_t*, const uint32_t*) {
    auto* c = static_cast<FakeContext*>(p);
    c->cur_vb0 = bufs ? bufs[0] : nullptr;
    ++c->vb_ib_switches;
}
void STDMETHODCALLTYPE fake_ctx_ib(void* p, void* ib, uint32_t, uint32_t) { static_cast<FakeContext*>(p)->cur_ib = ib; }
void STDMETHODCALLTYPE fake_ctx_topo(void*, uint32_t) {}
void STDMETHODCALLTYPE fake_ctx_bs(void* p, void* bs, const float*, uint32_t) { auto* c = static_cast<FakeContext*>(p); c->cur_bs = bs; ++c->bs_ds_rs_calls; }
void STDMETHODCALLTYPE fake_ctx_ds(void* p, void* ds, uint32_t) { auto* c = static_cast<FakeContext*>(p); c->cur_ds = ds; c->last_ds_set = ds; ++c->bs_ds_rs_calls; }
void STDMETHODCALLTYPE fake_ctx_rs(void* p, void* rs) { auto* c = static_cast<FakeContext*>(p); c->cur_rs = rs; c->last_rs_set = rs; ++c->bs_ds_rs_calls; }
HRESULT STDMETHODCALLTYPE fake_ctx_map(void* p, void* res, uint32_t, uint32_t map_type, uint32_t, mts::mesh_cb::ComMappedSubresource* out) {
    auto* c = static_cast<FakeContext*>(p);
    if (c->fault_map && map_type != d3d_const::kMapRead) return d3d_const::kDxgiErrorDeviceRemoved;
    auto* b = static_cast<FakeBuffer*>(res);
    if (map_type == d3d_const::kMapWriteDiscard) {
        ++c->map_discard_calls;
        std::memset(b->mem.data(), 0xDD, b->mem.size());
    } else if (map_type == d3d_const::kMapWriteNoOverwrite) {
        ++c->map_no_overwrite_calls;
    }
    out->pData      = b->mem.data();
    out->RowPitch   = b->bytes;
    out->DepthPitch = b->bytes;
    return S_OK;
}
void STDMETHODCALLTYPE fake_ctx_unmap(void* p, void*, uint32_t) { ++static_cast<FakeContext*>(p)->unmap_calls; }
void STDMETHODCALLTYPE fake_ctx_vs_cb1(void* p, uint32_t slot, uint32_t, void* const* bufs, const uint32_t* fc, const uint32_t* nc) {
    if (slot != 1u) return;
    auto* c = static_cast<FakeContext*>(p);
    c->vs_cb1 = bufs ? static_cast<FakeBuffer*>(bufs[0]) : nullptr;
    c->vs_fc  = fc ? fc[0] : 0u;
    c->vs_nc  = nc ? nc[0] : 0u;
}
void STDMETHODCALLTYPE fake_ctx_ps_cb1(void* p, uint32_t slot, uint32_t, void* const* bufs, const uint32_t* fc, const uint32_t* nc) {
    if (slot != 1u) return;
    auto* c = static_cast<FakeContext*>(p);
    c->ps_cb1 = bufs ? static_cast<FakeBuffer*>(bufs[0]) : nullptr;
    c->ps_fc  = fc ? fc[0] : 0u;
    c->ps_nc  = nc ? nc[0] : 0u;
}
void STDMETHODCALLTYPE fake_ctx_vs_get_cb1(void* p, uint32_t slot, uint32_t, void** bufs, uint32_t* fc, uint32_t* nc) {
    auto* c = static_cast<FakeContext*>(p);
    if (slot == 1u && c->vs_cb1 != nullptr) {
        ++c->vs_cb1->refs;
        bufs[0] = c->vs_cb1;
        fc[0]   = c->fault_vs_get ? (c->vs_fc + 16u) : c->vs_fc;
        nc[0]   = c->vs_nc;
    } else {
        bufs[0] = nullptr; fc[0] = 0; nc[0] = 0;
    }
}
void STDMETHODCALLTYPE fake_ctx_ps_get_cb1(void* p, uint32_t slot, uint32_t, void** bufs, uint32_t* fc, uint32_t* nc) {
    auto* c = static_cast<FakeContext*>(p);
    if (slot == 1u && c->ps_cb1 != nullptr) {
        ++c->ps_cb1->refs;
        bufs[0] = c->ps_cb1;
        fc[0]   = c->ps_fc;
        nc[0]   = c->ps_nc;
    } else {
        bufs[0] = nullptr; fc[0] = 0; nc[0] = 0;
    }
}
void STDMETHODCALLTYPE fake_ctx_copy_sub1(void*, void* dst, uint32_t, uint32_t dx, uint32_t, uint32_t, void* src, uint32_t, const mts::mesh_cb::ComBox* box, uint32_t) {
    auto* d = static_cast<FakeBuffer*>(dst);
    auto* s = static_cast<FakeBuffer*>(src);
    const uint32_t len = box->right - box->left;
    std::memcpy(d->mem.data() + dx, s->mem.data() + box->left, len);
}
void STDMETHODCALLTYPE fake_ctx_draw_indexed(void* p, uint32_t icnt, uint32_t, int32_t) {
    auto* c = static_cast<FakeContext*>(p);
    ++c->draw_calls;
    DrawTrace t{};
    t.is_barrier  = false;
    t.index_count = icnt;
    t.vb0         = c->cur_vb0;
    t.ib          = c->cur_ib;
    t.vs          = c->cur_vs;
    t.ps          = c->cur_ps;
    t.bs          = c->cur_bs;
    t.ds          = c->cur_ds;
    t.rs          = c->cur_rs;
    t.srv0        = c->ps_srv[0];
    t.srv1        = c->ps_srv[1];
    t.srv2        = c->ps_srv[2];
    t.srv6        = c->ps_srv[6];
    t.vs_srv0     = c->vs_srv[0];
    t.vs_smp0     = c->vs_smp[0];
    t.ps_smp0     = c->ps_smp[0];
    t.vs_fc       = c->vs_fc;
    t.ps_fc       = c->ps_fc;
    if (c->vs_cb1 != nullptr) {
        const size_t off = static_cast<size_t>(c->vs_fc) * 16u;
        if (off + 256u <= c->vs_cb1->mem.size()) {
            std::memcpy(t.b1_224, c->vs_cb1->mem.data() + off, 224u);
            std::memcpy(t.b1_tail, c->vs_cb1->mem.data() + off + 224u, 32u);
            float idf = 0.0f;
            std::memcpy(&idf, t.b1_224, 4u);
            t.obj_id = static_cast<uint32_t>(idf);
        }
    }
    if (c->traces.capacity() > 0u || c->traces.size() < 4096u) {
        c->traces.push_back(t);
    }
}

static detail_com::ComMeshContextVtbl make_fake_ctx_vtbl() {
    detail_com::ComMeshContextVtbl v{};
    v.QueryInterface         = fake_ctx_qi;
    v.AddRef                 = fake_ctx_addref;
    v.Release                = fake_ctx_release;
    v.GetDevice              = fake_ctx_get_dev;
    v.PSSetShaderResources   = fake_ctx_ps_srvs;
    v.PSSetShader            = fake_ctx_ps_sh;
    v.PSSetSamplers          = fake_ctx_ps_smps;
    v.VSSetShader            = fake_ctx_vs_sh;
    v.DrawIndexed            = fake_ctx_draw_indexed;
    v.Map                    = fake_ctx_map;
    v.Unmap                  = fake_ctx_unmap;
    v.IASetInputLayout       = fake_ctx_il;
    v.IASetVertexBuffers     = fake_ctx_vb;
    v.IASetIndexBuffer       = fake_ctx_ib;
    v.IASetPrimitiveTopology = fake_ctx_topo;
    v.VSSetShaderResources   = fake_ctx_vs_srvs;
    v.VSSetSamplers          = fake_ctx_vs_smps;
    v.OMSetBlendState        = fake_ctx_bs;
    v.OMSetDepthStencilState = fake_ctx_ds;
    v.RSSetState             = fake_ctx_rs;
    v.GetType                = fake_ctx_get_type;
    v.CopySubresourceRegion1 = fake_ctx_copy_sub1;
    v.VSSetConstantBuffers1  = fake_ctx_vs_cb1;
    v.PSSetConstantBuffers1  = fake_ctx_ps_cb1;
    v.VSGetConstantBuffers1  = fake_ctx_vs_get_cb1;
    v.PSGetConstantBuffers1  = fake_ctx_ps_get_cb1;
    return v;
}
static const detail_com::ComMeshContextVtbl kFakeCtxVtbl = make_fake_ctx_vtbl();

// ============================================================================
// Synthetic Engine Scene Graph Builder (strictly using generated SDK offsets)
// ============================================================================

struct SyntheticFixture {
    FakeDevice  dev{ &kFakeDevVtbl };
    FakeContext ctx{ &kFakeCtxVtbl, 1, &dev };

    uint8_t gfx_ctx[768]{};
    uint8_t renderer[128]{};
    uint8_t tex_mgr[64]{};
    uint8_t tex_entries[16 * 144]{};
    uint8_t tex_objs[16][32]{};
    uint8_t effect_mgr[0x1020 + 16 * 104]{};
    uint8_t default_effect[104]{};
    uint8_t b1_cb[128]{};
    uint8_t b2_cb[128]{};

    FakeBlendState bs_opaque{ &kFakeBsVtbl };
    FakeBlendState bs_blend{ &kFakeBsVtbl };
    FakeBlendState bs_blend_rt3{ &kFakeBsVtbl };
    FakeBlendState bs_a2c{ &kFakeBsVtbl };
    FakeDepthState ds_less{ &kFakeDsVtbl };
    FakeDepthState ds_lequal{ &kFakeDsVtbl };
    FakeDepthState ds_nozwrite{ &kFakeDsVtbl };
    FakeDepthState ds_stencil{ &kFakeDsVtbl };
    FakeDepthState ds_nodepth{ &kFakeDsVtbl };
    FakeDepthState ds_equal{ &kFakeDsVtbl };

    void* state_wrap_bs_opaque[2]{ &bs_opaque };
    void* state_wrap_bs_blend[2]{ &bs_blend };
    void* state_wrap_bs_blend_rt3[2]{ &bs_blend_rt3 };
    void* state_wrap_bs_a2c[2]{ &bs_a2c };
    void* state_wrap_ds_less[2]{ &ds_less };
    void* state_wrap_ds_lequal[2]{ &ds_lequal };
    void* state_wrap_ds_nozwrite[2]{ &ds_nozwrite };
    void* state_wrap_ds_stencil[2]{ &ds_stencil };
    void* state_wrap_ds_nodepth[2]{ &ds_nodepth };
    void* state_wrap_ds_equal[2]{ &ds_equal };
    void* state_wrap_rs_main[2]{ reinterpret_cast<void*>(0x1001) };
    void* state_wrap_rs_restore[2]{ reinterpret_cast<void*>(0x1002) };
    void* state_wrap_ds_restore[2]{ &ds_less };

    uint8_t prog_a[48]{};
    uint8_t prog_b[48]{};
    uint8_t smp_wrappers[16][16]{};
    void*   smp_table[16]{};
    // Exact v4.6.2 ABI: effect+0x40 (kWpoSamplerOffset) is SGfxSamplerState** (array pointer),
    // matching effect+0x28! Poison element [1] with the exact mesh3verify crash value
    // 0x000001af22168f78 so any double-indirection regression fails immediately!
    void*   wpo_smp_table[2]{};
    void*   wpo_smp_table_null_elem[2]{ nullptr, reinterpret_cast<void*>(0x000001af22168f78ULL) };

    uint8_t vb_pool[8][96]{};
    uint8_t ib_pool[8][96]{};

    static inline std::vector<DrawTrace>* s_barrier_log = nullptr;
    static inline FakeContext* s_ctx_for_cb = nullptr;
    static inline uint32_t s_last_barrier_id = 0u;
    static inline uint32_t s_b2_updates = 0u;

    SyntheticFixture() {
        bs_opaque.desc.AlphaToCoverageEnable = 0;
        bs_blend.desc.RenderTarget[0].BlendEnable = 1;
        bs_blend_rt3.desc.IndependentBlendEnable = 1;
        bs_blend_rt3.desc.RenderTarget[3].BlendEnable = 1;
        bs_a2c.desc.AlphaToCoverageEnable = 1;

        ds_less.desc.DepthEnable = 1; ds_less.desc.DepthWriteMask = 1; ds_less.desc.DepthFunc = d3d_const::kCmpLess;
        ds_lequal.desc.DepthEnable = 1; ds_lequal.desc.DepthWriteMask = 1; ds_lequal.desc.DepthFunc = d3d_const::kCmpLessEqual;
        ds_nozwrite.desc.DepthEnable = 1; ds_nozwrite.desc.DepthWriteMask = 0; ds_nozwrite.desc.DepthFunc = d3d_const::kCmpLess;
        ds_stencil.desc.DepthEnable = 1; ds_stencil.desc.DepthWriteMask = 1; ds_stencil.desc.DepthFunc = d3d_const::kCmpLess; ds_stencil.desc.StencilEnable = 1;
        ds_nodepth.desc.DepthEnable = 0; ds_nodepth.desc.DepthWriteMask = 1; ds_nodepth.desc.DepthFunc = d3d_const::kCmpLess;
        ds_equal.desc.DepthEnable = 1; ds_equal.desc.DepthWriteMask = 1; ds_equal.desc.DepthFunc = 3u;

        write_field_t<uintptr_t>(prog_a, SGfxShaderProgramLayout::kD3dInputLayoutOffset, 0x2001);
        write_field_t<uintptr_t>(prog_a, SGfxShaderProgramLayout::kD3dVertexShaderOffset, 0x2002);
        write_field_t<uintptr_t>(prog_a, SGfxShaderProgramLayout::kD3dPixelShaderOffset, 0x2003);
        write_field_t<uintptr_t>(prog_b, SGfxShaderProgramLayout::kD3dInputLayoutOffset, 0x2011);
        write_field_t<uintptr_t>(prog_b, SGfxShaderProgramLayout::kD3dVertexShaderOffset, 0x2012);
        write_field_t<uintptr_t>(prog_b, SGfxShaderProgramLayout::kD3dPixelShaderOffset, 0x2013);

        for (uint32_t s = 0; s < 16; ++s) {
            write_field_t<uintptr_t>(smp_wrappers[s], SGfxSamplerStateLayout::kD3dSamplerOffset, 0x3000 + s);
            write_field_t<uint32_t>(smp_wrappers[s], SGfxSamplerStateLayout::kSlotIdxOffset, s);
            smp_table[s] = smp_wrappers[s];
        }
        wpo_smp_table[0] = smp_wrappers[0];
        wpo_smp_table[1] = reinterpret_cast<void*>(0x000001af22168f78ULL); // crash poison sentinel!

        // Textures 0..10 loaded; texture 11 deliberately unresolved!
        for (uint32_t t = 0; t < 16; ++t) {
            write_field_t<uintptr_t>(tex_objs[t], SGfxTextureObjectLayout::kD3dSrvOffset, 0x4000 + t);
            uint8_t* ent = tex_entries + t * 144;
            if (t < 11) {
                write_field_t<uintptr_t>(ent, SGfxTextureEntryLayout::kGfxTexOffset, reinterpret_cast<uintptr_t>(tex_objs[t]));
                write_field_t<uint8_t>(ent, SGfxTextureEntryLayout::kLoadedFlagOffset, 1u);
            }
        }
        // Redirect test: tex 9 redirects to tex 10
        write_field_t<uintptr_t>(tex_objs[9], SGfxTextureObjectLayout::kRedirectTexOffset, reinterpret_cast<uintptr_t>(tex_objs[10]));

        write_field_t<uintptr_t>(tex_mgr, SGfxTextureManagerLayout::kEntriesOffset, reinterpret_cast<uintptr_t>(tex_entries));
        write_field_t<int32_t>(tex_mgr, SGfxTextureManagerLayout::kCountOffset, 16);

        for (uint32_t i = 0; i < 8; ++i) {
            write_field_t<uintptr_t>(vb_pool[i], SGfxBufferCommonLayout::kD3dBufferOffset, 0x5000 + i);
            write_field_t<uint32_t>(vb_pool[i], SGfxBufferCommonLayout::kStrideOrIndexCountOffset, 32u);
            write_field_t<uint32_t>(vb_pool[i], SGfxBufferCommonLayout::kVertexCountOffset, 100u + i);
            write_field_t<uintptr_t>(ib_pool[i], SGfxBufferCommonLayout::kD3dBufferOffset, 0x6000 + i);
            write_field_t<uint32_t>(ib_pool[i], SGfxBufferCommonLayout::kStrideOrIndexCountOffset, 300u + i * 3u);
        }

        // Populate effects 0..9
        init_effect(0, prog_a, state_wrap_bs_opaque, state_wrap_ds_less, 1, 0);
        init_effect(1, prog_b, state_wrap_bs_opaque, state_wrap_ds_less, 1, 0);
        init_effect(2, prog_a, state_wrap_bs_blend, state_wrap_ds_less, 1, 0);
        init_effect(3, prog_a, state_wrap_bs_blend_rt3, state_wrap_ds_less, 1, 0);
        init_effect(4, prog_a, state_wrap_bs_a2c, state_wrap_ds_less, 1, 0);
        init_effect(5, prog_a, state_wrap_bs_opaque, state_wrap_ds_nozwrite, 1, 0);
        init_effect(6, prog_a, state_wrap_bs_opaque, state_wrap_ds_stencil, 1, 0);
        init_effect(7, prog_a, state_wrap_bs_opaque, state_wrap_ds_nodepth, 1, 0);
        init_effect(8, prog_a, state_wrap_bs_opaque, state_wrap_ds_equal, 1, 0);
        init_effect(9, prog_a, state_wrap_bs_opaque, state_wrap_ds_lequal, 1, 0);
        init_effect(10, prog_a, state_wrap_bs_opaque, state_wrap_ds_less, 1, 1); // WPO!
        init_effect(11, prog_a, state_wrap_bs_opaque, state_wrap_ds_less, 0, 0); // has_std_tex=0

        write_field_t<uintptr_t>(gfx_ctx, SGfxContextLayout::kD3dDeviceContextOffset, reinterpret_cast<uintptr_t>(&ctx));
        write_field_t<uintptr_t>(renderer, SGfxMeshRendererLayout::kTextureManagerOffset, reinterpret_cast<uintptr_t>(tex_mgr));
        write_field_t<uintptr_t>(renderer, SGfxMeshRendererLayout::kEffectManagerOffset, reinterpret_cast<uintptr_t>(effect_mgr));
        write_field_t<uintptr_t>(renderer, SGfxMeshRendererLayout::kRestoreRasterizerStateOffset, reinterpret_cast<uintptr_t>(state_wrap_rs_restore));
        write_field_t<uintptr_t>(renderer, SGfxMeshRendererLayout::kRestoreDepthStencilStateOffset, reinterpret_cast<uintptr_t>(state_wrap_ds_restore));
    }

    void init_effect(int idx, void* prog, void* bs, void* ds, int32_t has_std, int32_t has_wpo) {
        uint8_t* e = effect_mgr + 0x1020 + idx * 104;
        write_field_t<uintptr_t>(e, CPdxMeshEffectLayout::kShaderProgOffset, reinterpret_cast<uintptr_t>(prog));
        write_field_t<uintptr_t>(e, CPdxMeshEffectLayout::kBlendStateOffset, reinterpret_cast<uintptr_t>(bs));
        write_field_t<uintptr_t>(e, CPdxMeshEffectLayout::kDepthStencilStateOffset, reinterpret_cast<uintptr_t>(ds));
        write_field_t<uintptr_t>(e, CPdxMeshEffectLayout::kRasterizerStateOffset, reinterpret_cast<uintptr_t>(state_wrap_rs_main));
        write_field_t<uintptr_t>(e, CPdxMeshEffectLayout::kSrvSamplerTableOffset, reinterpret_cast<uintptr_t>(smp_table));
        write_field_t<int32_t>(e, CPdxMeshEffectLayout::kHasStdTexOffset, has_std);
        // Exact v4.6.2 ABI: store SGfxSamplerState** array pointer at +0x40!
        write_field_t<uintptr_t>(e, CPdxMeshEffectLayout::kWpoSamplerOffset, reinterpret_cast<uintptr_t>(wpo_smp_table));
        write_field_t<int32_t>(e, CPdxMeshEffectLayout::kHasWpoTexOffset, has_wpo);
    }

    static inline void* s_b2_cb_ptr = nullptr;
    static void __fastcall cb_update(void*, void* cb, const void* data, int32_t) {
        if (cb == nullptr || data == nullptr) return;
        float idf = 0.0f;
        std::memcpy(&idf, data, 4u);
        s_last_barrier_id = static_cast<uint32_t>(idf);
        if (s_b2_cb_ptr != nullptr && cb == s_b2_cb_ptr) {
            ++s_b2_updates;
        }
    }
    static void __fastcall cb_set(void*, void*, uint32_t, uint32_t, int32_t, int32_t) {}
    static void __fastcall cb_draw(void*, int32_t, int32_t, int32_t) {
        if (s_barrier_log) {
            DrawTrace t{};
            t.is_barrier = true;
            t.obj_id     = s_last_barrier_id;
            s_barrier_log->push_back(t);
        }
    }
    static void __fastcall cb_rs(void*, void* rs) {
        if (s_ctx_for_cb) s_ctx_for_cb->last_rs_set = rs ? *static_cast<void**>(rs) : nullptr;
    }
    static void __fastcall cb_ds(void*, void* ds) {
        if (s_ctx_for_cb) s_ctx_for_cb->last_ds_set = ds ? *static_cast<void**>(ds) : nullptr;
    }
    static void __fastcall cb_bs(void*, void*) {}
    static void __fastcall cb_prog(void*, void*) {}
    static inline uint32_t s_set_srv_calls = 0u;
    static inline uint32_t s_set_srv_bad_slot = 0u;
    static inline void*    s_last_barrier_vs_smp0 = nullptr;
    static inline void*    s_last_barrier_vs_srv0 = nullptr;
    // Emulates real GfxSetSRV (0x01eb98d0..0x01eb9acf) instruction-for-instruction!
    static void __fastcall cb_srv(void* gfx_ctx, uint32_t count, void* const* tex_arr, uint32_t stage_mask, uint32_t start_slot, void* const* sampler_arr) {
        ++s_set_srv_calls;
        if ((stage_mask & 1u) != 0u) {
            for (uint32_t i = 0u; i < count; ++i) {
                uint32_t slot = start_slot + i;
                if (sampler_arr != nullptr && sampler_arr[i] != nullptr) {
                    const uint32_t sidx = mts::sdk::read_field<uint32_t>(sampler_arr[i], SGfxSamplerStateLayout::kSlotIdxOffset);
                    if (sidx >= 16u) { ++s_set_srv_bad_slot; return; }
                    slot = sidx;
                    const auto v = reinterpret_cast<uintptr_t>(sampler_arr[i]);
                    std::memcpy(static_cast<uint8_t*>(gfx_ctx) + SGfxContextLayout::kPsSamplerCacheBaseOffset.bytes() + slot * 8u, &v, 8u);
                }
            }
        }
        if ((stage_mask & 2u) != 0u) {
            for (uint32_t i = 0u; i < count; ++i) {
                uint32_t slot = start_slot + i;
                void* smp = nullptr;
                if (sampler_arr != nullptr && sampler_arr[i] != nullptr) {
                    smp = sampler_arr[i];
                    const uint32_t sidx = mts::sdk::read_field<uint32_t>(smp, SGfxSamplerStateLayout::kSlotIdxOffset);
                    // Matches 0x01eb9a36 crash check: out-of-range slot_idx triggers immediate test failure!
                    if (sidx >= 16u) { ++s_set_srv_bad_slot; return; }
                    slot = sidx;
                }
                const auto smp_v = reinterpret_cast<uintptr_t>(smp);
                std::memcpy(static_cast<uint8_t*>(gfx_ctx) + SGfxContextLayout::kVsSamplerCacheBaseOffset.bytes() + slot * 8u, &smp_v, 8u);
                if (slot == 0u) {
                    s_last_barrier_vs_smp0 = smp ? reinterpret_cast<void*>(mts::sdk::read_field<uintptr_t>(smp, SGfxSamplerStateLayout::kD3dSamplerOffset)) : nullptr;
                }
                void* tex = tex_arr ? tex_arr[i] : nullptr;
                if (tex != nullptr) {
                    void* redir = reinterpret_cast<void*>(mts::sdk::read_field<uintptr_t>(tex, SGfxTextureObjectLayout::kRedirectTexOffset));
                    if (redir != nullptr) tex = redir;
                }
                const auto tex_v = reinterpret_cast<uintptr_t>(tex);
                std::memcpy(static_cast<uint8_t*>(gfx_ctx) + SGfxContextLayout::kVsSrvCacheBaseOffset.bytes() + slot * 8u, &tex_v, 8u);
                if (slot == 0u) {
                    s_last_barrier_vs_srv0 = tex ? reinterpret_cast<void*>(mts::sdk::read_field<uintptr_t>(tex, SGfxTextureObjectLayout::kD3dSrvOffset)) : nullptr;
                }
            }
        }
    }
    static void __fastcall cb_vb(void*, uint32_t, void* const*, uint32_t, const uint32_t*, const uint32_t*) {}
    static void __fastcall cb_ib(void*, void*) {}
    static void __fastcall cb_bind_std(void*, void*, const void*, const void*, void*) {}
    static inline uint8_t (*s_tex_objs_ptr)[32] = nullptr;
    static void* __fastcall cb_get_tex(void*, int32_t tid) {
        if (s_tex_objs_ptr != nullptr && tid >= 0 && tid < 11) {
            return s_tex_objs_ptr[tid];
        }
        return nullptr;
    }

    MeshPipelineCallbacks make_cbs() {
        MeshPipelineCallbacks cbs{};
        cbs.orig_update_cb    = cb_update;
        cbs.orig_set_cb       = cb_set;
        cbs.orig_draw_indexed = cb_draw;
        cbs.set_rs_state      = cb_rs;
        cbs.set_ds_state      = cb_ds;
        cbs.set_blend_state   = cb_bs;
        cbs.set_shader_prog   = cb_prog;
        cbs.set_srv           = cb_srv;
        cbs.set_vb            = cb_vb;
        cbs.set_ib            = cb_ib;
        cbs.bind_std_tex      = cb_bind_std;
        cbs.get_tex_obj       = cb_get_tex;
        return cbs;
    }

    MeshPipelineBatchContext make_bc(const void* qitems, int32_t qcount) {
        MeshPipelineBatchContext bc{};
        bc.renderer       = renderer;
        bc.gfx_ctx        = gfx_ctx;
        bc.live_imm_ctx   = &ctx;
        bc.live_dev       = &dev;
        bc.b1_cb          = b1_cb;
        bc.b2_cb          = b2_cb;
        bc.default_effect = default_effect;
        bc.queue_items    = qitems;
        bc.queue_count    = qcount;
        bc.pass           = 1;
        bc.is_trans       = 0u;
        bc.b0_already_set = true;
        return bc;
    }
};

struct ObjectArena {
    std::vector<std::vector<uint8_t>> bufs;
    uint8_t* alloc(size_t sz) {
        bufs.emplace_back(sz, static_cast<uint8_t>(0u));
        return bufs.back().data();
    }
};

uint8_t* add_mesh_item(
    SyntheticFixture& fx,
    ObjectArena&      arena,
    std::vector<uint8_t>& queue,
    uint32_t          obj_id,
    int32_t           submesh_cnt,
    const int32_t*    vb_indices,
    const int32_t*    eff_indices,
    const int32_t*    tex_ids,
    uint8_t           obj_trans = 0u,
    uint8_t           sm_flags = 0u,
    bool              active_skin = false,
    bool              second_vb = false,
    const float*      obj_vars = nullptr,
    const void*       custom_b1 = nullptr,
    int32_t           custom_b1_len = 0,
    void*             custom_srv0 = nullptr,
    int32_t           custom_srv_base = 6,
    int32_t           wpo_tex_id = 0)
{
    uint8_t* obj     = arena.alloc(320);
    uint8_t* model   = arena.alloc(128);
    uint8_t* sm_grp  = arena.alloc(24);
    uint8_t* mat_grp = arena.alloc(24);
    uint8_t* sms     = arena.alloc(static_cast<size_t>(submesh_cnt) * 384);
    uint8_t* mats    = arena.alloc(static_cast<size_t>(submesh_cnt) * 56);

    write_field_t<uintptr_t>(obj, CPdxMeshObjectLayout::kModelOffset, reinterpret_cast<uintptr_t>(model));
    write_field_t<uint8_t>(obj, CPdxMeshObjectLayout::kIsTransparentOffset, obj_trans);
    write_field_t<uintptr_t>(obj, CPdxMeshObjectLayout::kMatGroupArrayOffset, reinterpret_cast<uintptr_t>(mat_grp));
    write_field_t<int32_t>(obj, CPdxMeshObjectLayout::kMatGroupCountOffset, 1);
    write_field_t<int32_t>(obj, CPdxMeshObjectLayout::kCustomSrvBaseSlotOffset, custom_srv_base);
    if (custom_srv0) {
        write_field_t<uintptr_t>(obj, CPdxMeshObjectLayout::kCustomSrv0Offset, reinterpret_cast<uintptr_t>(custom_srv0));
    }
    if (obj_vars) {
        std::memcpy(obj + CPdxMeshObjectLayout::kObjVarsXOffset.bytes(), obj_vars, 16u);
    }
    if (custom_b1) {
        write_field_t<uintptr_t>(obj, CPdxMeshObjectLayout::kCustomB1DataOffset, reinterpret_cast<uintptr_t>(custom_b1));
        write_field_t<int32_t>(obj, CPdxMeshObjectLayout::kCustomB1BytesOffset, custom_b1_len);
    }
    if (active_skin) {
        uint8_t* bone = arena.alloc(192);
        auto* cnt_p = reinterpret_cast<int32_t*>(arena.alloc(4));
        *cnt_p = 2;
        uint8_t* mats_p = arena.alloc(128);
        write_field_t<uintptr_t>(bone, SGfxBoneDataLayout::kBoneCountPtrOffset, reinterpret_cast<uintptr_t>(cnt_p));
        write_field_t<uintptr_t>(bone, SGfxBoneDataLayout::kBoneMatricesPtrOffset, reinterpret_cast<uintptr_t>(mats_p));
        write_field_t<int32_t>(bone, SGfxBoneDataLayout::kActiveCountOffset, 2);
        write_field_t<uintptr_t>(obj, CPdxMeshObjectLayout::kBoneDataOffset, reinterpret_cast<uintptr_t>(bone));
    }

    write_field_t<uintptr_t>(model, CPdxMeshModelLayout::kSubmeshGroupArrayOffset, reinterpret_cast<uintptr_t>(sm_grp));
    write_field_t<uintptr_t>(sm_grp, CPdxMeshGroupSliceLayout::kItemsOffset, reinterpret_cast<uintptr_t>(sms));
    write_field_t<int32_t>(sm_grp, CPdxMeshGroupSliceLayout::kCountOffset, submesh_cnt);
    write_field_t<uintptr_t>(mat_grp, CPdxMeshGroupSliceLayout::kItemsOffset, reinterpret_cast<uintptr_t>(mats));
    write_field_t<int32_t>(mat_grp, CPdxMeshGroupSliceLayout::kCountOffset, submesh_cnt);

    for (int32_t i = 0; i < submesh_cnt; ++i) {
        uint8_t* sm  = sms + i * 384;
        uint8_t* mat = mats + i * 56;
        const int32_t vi = vb_indices ? vb_indices[i] : 0;
        if (vi >= 0) {
            write_field_t<uintptr_t>(sm, CPdxMeshSubmeshLayout::kVb0Offset, reinterpret_cast<uintptr_t>(fx.vb_pool[vi]));
            write_field_t<uintptr_t>(sm, CPdxMeshSubmeshLayout::kIbOffset, reinterpret_cast<uintptr_t>(fx.ib_pool[vi]));
        }
        if (second_vb) {
            write_field_t<uintptr_t>(sm, CPdxMeshSubmeshLayout::kVb1Offset, reinterpret_cast<uintptr_t>(fx.vb_pool[0]));
        }
        write_field_t<uint8_t>(sm, CPdxMeshSubmeshLayout::kFlagsOffset, sm_flags);

        const int32_t ti = tex_ids ? tex_ids[i] : 0;
        write_field_t<int32_t>(mat, CPdxMeshMatEntryLayout::kTexDiffuseOffset, ti);
        write_field_t<int32_t>(mat, CPdxMeshMatEntryLayout::kTexNormalOffset, ti >= 0 ? (ti % 4) : -1);
        write_field_t<int32_t>(mat, CPdxMeshMatEntryLayout::kTexSpecularOffset, ti >= 0 ? ((ti + 1) % 4) : -1);
        write_field_t<int32_t>(mat, CPdxMeshMatEntryLayout::kTexWpoOffset, wpo_tex_id);
        const int32_t ei = eff_indices ? eff_indices[i] : 0;
        write_field_t<int32_t>(mat, CPdxMeshMatEntryLayout::kEffectIdxPass0Offset + mts::sdk::ByteOffset{4u}, ei);
    }

    const size_t off = queue.size();
    queue.resize(off + 80, 0u);
    uint8_t* qi = queue.data() + off;
    write_field_t<int32_t>(qi, SGfxMeshQueueItemLayout::kMeshIdxOffset, 0);
    write_field_t<uintptr_t>(qi, SGfxMeshQueueItemLayout::kMeshObjOffset, reinterpret_cast<uintptr_t>(obj));
    float mat16[16]{};
    mat16[0] = static_cast<float>(obj_id);
    for (int k = 1; k < 16; ++k) mat16[k] = static_cast<float>(obj_id) + 0.01f * k;
    std::memcpy(qi + SGfxMeshQueueItemLayout::kWorldM00Offset.bytes(), mat16, 64u);
    return obj;
}

// ============================================================================
// Tests
// ============================================================================

void test_init_gates_and_passthrough() {
    mts::mesh_pipe::set_opt_mesh_pipeline_runtime_enabled(true);
    CHECK(!mts::mesh_pipe::is_opt_mesh_pipeline_runtime_enabled());
    SetEnvironmentVariableW(L"MTS_OPT_MESH_PIPELINE", nullptr);
    mts::MtContext ctx{};
    auto r = init_opt_mesh_pipeline(ctx);
    CHECK(!r.enabled && !r.installed && r.hooks_ok == 0 && r.hooks_failed == 0);

    // Fake v3.14 (b9c5) PE header -> 0 hooks even when enabled!
    std::vector<uint8_t> fake_pe(0x1000, 0u);
    auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(fake_pe.data());
    dos->e_magic  = IMAGE_DOS_SIGNATURE;
    dos->e_lfanew = 0x100;
    auto* nt = reinterpret_cast<IMAGE_NT_HEADERS64*>(fake_pe.data() + 0x100);
    nt->Signature = IMAGE_NT_SIGNATURE;
    nt->OptionalHeader.Magic       = IMAGE_NT_OPTIONAL_HDR64_MAGIC;
    nt->FileHeader.TimeDateStamp   = 0x67190000u; // non-v4.6.2 (v3.14/unknown)
    nt->OptionalHeader.SizeOfImage = 0x03000000u;

    SetEnvironmentVariableW(L"MTS_OPT_MESH_PIPELINE", L"1");
    ctx.exe_base = reinterpret_cast<uintptr_t>(fake_pe.data());
    r = init_opt_mesh_pipeline(ctx);
    CHECK(r.enabled && !r.installed && r.hooks_ok == 0 && r.hooks_failed == 0);
    SetEnvironmentVariableW(L"MTS_OPT_MESH_PIPELINE", nullptr);
}

void test_inorder_and_slice_reuse() {
    SyntheticFixture fx;
    ObjectArena arena;
    std::vector<uint8_t> queue;
    const int32_t vbs[3] = { 0, 1, 2 };
    const int32_t effs[3] = { 0, 0, 0 };
    const int32_t texs[3] = { 0, 1, 2 };
    const float vars_hi[4] = { 0.0f, 0.5f, 0.0f, 0.0f };
    for (uint32_t i = 0; i < 20; ++i) {
        add_mesh_item(fx, arena, queue, i + 1, 3, vbs, effs, texs, 0, 0, false, false, (i & 1) ? vars_hi : nullptr);
    }

    MeshPipelineConfig cfg{};
    cfg.enabled               = true;
    cfg.allow_z_equal_reorder = false; // forces InOrder!
    cfg.requested_mode        = MeshPipelineMode::Segmented;
    cfg.verify_mode           = true;

    MeshPipelineCore core;
    core.configure(cfg, fx.make_cbs());
    SyntheticFixture::s_ctx_for_cb = &fx.ctx;
    CHECK(core.execute_opaque_batch(fx.make_bc(queue.data(), 20)));
    SyntheticFixture::s_ctx_for_cb = nullptr;

    const auto s = core.stats();
    CHECK(s.effective_mode == MeshPipelineMode::InOrder);
    CHECK(s.eligible_draws_emitted == 60u);
    CHECK(s.barrier_draws_emitted == 0u);
    CHECK(s.b1_slices_allocated == 20u);
    CHECK(s.b1_slices_reused_multi_submesh == 40u);
    CHECK(s.batched_map_discard == 1u);
    CHECK(s.batched_map_no_overwrite == 0u);
    CHECK(fx.ctx.map_discard_calls == 1u && fx.ctx.unmap_calls == 1u + s.verify_gpu_staging_readbacks);
    CHECK(s.verify_mismatches == 0u && s.verify_conservation_checks == 1u);
    CHECK(s.verify_gpu_staging_readbacks > 0u);
    CHECK(fx.ctx.last_rs_set == fx.state_wrap_rs_restore[0]);
    CHECK(fx.ctx.last_ds_set == fx.state_wrap_ds_restore[0]);

    // Check exact FIFO order & 224B payload + 32B trailing zeros
    CHECK(fx.ctx.traces.size() == 60u);
    for (uint32_t i = 0; i < 20; ++i) {
        for (uint32_t sub = 0; sub < 3; ++sub) {
            const auto& t = fx.ctx.traces[i * 3 + sub];
            CHECK(t.obj_id == i + 1);
            for (int z = 0; z < 32; ++z) CHECK(t.b1_tail[z] == 0u);
        }
    }
    core.shutdown(false);
}

void test_reorder_switch_elimination_and_stability() {
    auto run_mode = [](MeshPipelineMode mode, uint64_t* out_vb, uint64_t* out_srv, std::vector<uint32_t>* out_ids) {
        SyntheticFixture fx;
        ObjectArena arena;
        std::vector<uint8_t> queue;
        for (uint32_t i = 0; i < 300; ++i) {
            const int32_t vb = static_cast<int32_t>(i % 4);
            const int32_t eff = static_cast<int32_t>(i % 2);
            const int32_t tex = static_cast<int32_t>(i % 4);
            add_mesh_item(fx, arena, queue, i + 1, 1, &vb, &eff, &tex);
        }
        MeshPipelineConfig cfg{};
        cfg.enabled               = true;
        cfg.allow_z_equal_reorder = (mode != MeshPipelineMode::InOrder);
        cfg.requested_mode        = mode;
        MeshPipelineCore core;
        core.configure(cfg, fx.make_cbs());
        CHECK(core.execute_opaque_batch(fx.make_bc(queue.data(), 300)));
        const auto s = core.stats();
        CHECK(s.eligible_draws_emitted == 300u);
        *out_vb  = s.d3d_vb_ib_switches;
        *out_srv = s.d3d_srv_switches;
        out_ids->clear();
        for (const auto& t : fx.ctx.traces) out_ids->push_back(t.obj_id);
        core.shutdown(false);
    };

    uint64_t vb_in = 0, srv_in = 0, vb_w64 = 0, srv_w64 = 0, vb_seg = 0, srv_seg = 0, vb_ch = 0, srv_ch = 0;
    std::vector<uint32_t> id_in, id_w64, id_seg, id_ch;
    run_mode(MeshPipelineMode::InOrder,   &vb_in,  &srv_in,  &id_in);
    run_mode(MeshPipelineMode::Window64,  &vb_w64, &srv_w64, &id_w64);
    run_mode(MeshPipelineMode::Segmented, &vb_seg, &srv_seg, &id_seg);
    run_mode(MeshPipelineMode::Channel,   &vb_ch,  &srv_ch,  &id_ch);

    CHECK(vb_in == 300u);
    CHECK(vb_w64 < vb_in / 4u);
    CHECK(vb_seg == 4u); // only 4 unique (effect, vb, tex) keys!
    CHECK(vb_ch == 4u);
    CHECK(srv_seg < srv_in / 10u);

    // Check FIFO stability within identical keys in Segmented mode
    uint32_t prev_k0 = 0;
    for (uint32_t id : id_seg) {
        if ((id - 1) % 4 == 0) {
            CHECK(id > prev_k0);
            prev_k0 = id;
        }
    }
    // Check exact permutation conservation
    std::sort(id_seg.begin(), id_seg.end());
    CHECK(id_seg == id_in);
}

void test_all_commutativity_barriers() {
    SyntheticFixture fx;
    ObjectArena arena;
    std::vector<uint8_t> queue;
    const int32_t vb0 = 0, e0 = 0, t0 = 0;
    const int32_t e_blend = 2, e_brt3 = 3, e_a2c = 4, e_noz = 5, e_st = 6, e_nod = 7, e_eq = 8, e_leq = 9, e_wpo = 10, e_nostd = 11;
    const int32_t vb_bad = -1, t_unres = 11, t_redir = 9;
    const uint8_t custom_big[160]{};

    add_mesh_item(fx, arena, queue, 1, 1, &vb0, &e0, &t0);                                             // eligible
    add_mesh_item(fx, arena, queue, 2, 1, &vb0, &e0, &t0, 1u);                                         // skip trans obj
    add_mesh_item(fx, arena, queue, 3, 1, &vb0, &e0, &t0, 0u, 2u);                                     // skip trans submesh
    add_mesh_item(fx, arena, queue, 4, 1, &vb0, &e0, &t0, 0u, 0u, true);                               // active skin
    add_mesh_item(fx, arena, queue, 5, 1, &vb0, &e0, &t0, 0u, 0u, false, true);                        // second VB
    add_mesh_item(fx, arena, queue, 6, 1, &vb0, &e_blend, &t0);                                        // blend RT0
    add_mesh_item(fx, arena, queue, 7, 1, &vb0, &e_brt3, &t0);                                         // blend RT3
    add_mesh_item(fx, arena, queue, 8, 1, &vb0, &e_a2c, &t0);                                          // A2C
    add_mesh_item(fx, arena, queue, 9, 1, &vb0, &e_noz, &t0);                                          // !zwrite
    add_mesh_item(fx, arena, queue, 10, 1, &vb0, &e_st, &t0);                                          // stencil
    add_mesh_item(fx, arena, queue, 11, 1, &vb0, &e_nod, &t0);                                         // !depth
    add_mesh_item(fx, arena, queue, 12, 1, &vb0, &e_eq, &t0);                                          // EQUAL depth
    add_mesh_item(fx, arena, queue, 13, 1, &vb0, &e_wpo, &t0);                                         // WPO
    add_mesh_item(fx, arena, queue, 14, 1, &vb0, &e_nostd, &t0);                                       // no std tex w/ tex
    add_mesh_item(fx, arena, queue, 15, 1, &vb0, &e0, &t_unres);                                       // unresolved tex
    add_mesh_item(fx, arena, queue, 16, 1, &vb_bad, &e0, &t0);                                         // invalid VB/IB
    add_mesh_item(fx, arena, queue, 17, 1, &vb0, &e0, &t0, 0, 0, false, false, nullptr, custom_big, 160); // custom_b1 > 144
    add_mesh_item(fx, arena, queue, 18, 1, &vb0, &e0, &t0, 0, 0, false, false, nullptr, nullptr, 0, fx.tex_objs[1], 16); // custom SRV OOB
    add_mesh_item(fx, arena, queue, 19, 1, &vb0, &e0, &t_redir);                                       // eligible w/ redirect!
    add_mesh_item(fx, arena, queue, 20, 1, &vb0, &e_leq, &t0);                                         // DepthFunc change -> flush!

    std::vector<DrawTrace> b_log;
    SyntheticFixture::s_barrier_log = &b_log;
    SyntheticFixture::s_b2_cb_ptr   = fx.b2_cb;
    SyntheticFixture::s_b2_updates  = 0;

    MeshPipelineConfig cfg{};
    cfg.enabled               = true;
    cfg.allow_z_equal_reorder = true;
    cfg.requested_mode        = MeshPipelineMode::Segmented;
    cfg.verify_mode           = true;

    MeshPipelineCore core;
    core.configure(cfg, fx.make_cbs());
    CHECK(core.execute_opaque_batch(fx.make_bc(queue.data(), 20)));
    SyntheticFixture::s_barrier_log = nullptr;

    const auto s = core.stats();
    CHECK(s.submesh_slots_seen == 20u);
    CHECK(s.skipped_wrong_queue == 2u);
    CHECK(s.eligible_draws_emitted == 4u); // ids 1, 13 (wpo_id=0 loaded!), 19, 20
    CHECK(s.barrier_draws_emitted == 14u);
    CHECK(s.reject_active_skin == 1u);
    CHECK(s.reject_second_vb == 1u);
    CHECK(s.reject_blend_or_a2c == 3u);
    CHECK(s.reject_depth_stencil == 4u);
    CHECK(s.reject_wpo_tex == 0u);
    CHECK(s.wpo_tex_id_pos_eligible == 1u);
    CHECK(s.reject_no_std_tex_with_tex == 1u);
    CHECK(s.reject_tex_unresolved == 1u);
    CHECK(s.reject_vb_or_ib_invalid == 1u);
    CHECK(s.reject_custom_b1_bounds == 1u);
    CHECK(s.reject_custom_srv_slot_oob == 1u);
    CHECK(s.reject_depth_func_mismatch == 1u);
    CHECK(SyntheticFixture::s_b2_updates == 1u);
    CHECK(s.verify_mismatches == 0u);
    // Verify texture 13 bound real WPO d3d_srv (0x4000) & real d3d_sampler (0x3000)!
    CHECK(fx.ctx.traces[1].obj_id == 13u && fx.ctx.traces[1].vs_srv0 == reinterpret_cast<void*>(0x4000u));
    CHECK(fx.ctx.traces[1].vs_smp0 == reinterpret_cast<void*>(0x3000u));
    CHECK(fx.ctx.traces[1].ps_smp0 == reinterpret_cast<void*>(0x3000u));
    // Verify texture 9 redirected to texture 10's d3d_srv (0x400a)!
    CHECK(fx.ctx.traces[2].srv0 == reinterpret_cast<void*>(0x400au));
    core.shutdown(false);
}

void test_wpo_dynamic_tex_exact_replay_and_grouping() {
    // 1. Strict InOrder replay: wpo_id = 3 -> -1 (unbind!) -> 9 (redirect->10) -> 11 (unresolved barrier) -> 4 -> 3
    {
        SyntheticFixture fx;
        ObjectArena arena;
        std::vector<uint8_t> queue;
        const int32_t vb0 = 0, e_wpo = 10, t0 = 0;
        add_mesh_item(fx, arena, queue, 1, 1, &vb0, &e_wpo, &t0, 0, 0, false, false, nullptr, nullptr, 0, nullptr, 6, 3);
        add_mesh_item(fx, arena, queue, 2, 1, &vb0, &e_wpo, &t0, 0, 0, false, false, nullptr, nullptr, 0, nullptr, 6, -1);
        add_mesh_item(fx, arena, queue, 3, 1, &vb0, &e_wpo, &t0, 0, 0, false, false, nullptr, nullptr, 0, nullptr, 6, 9);
        add_mesh_item(fx, arena, queue, 4, 1, &vb0, &e_wpo, &t0, 0, 0, false, false, nullptr, nullptr, 0, nullptr, 6, 11);
        add_mesh_item(fx, arena, queue, 5, 1, &vb0, &e_wpo, &t0, 0, 0, false, false, nullptr, nullptr, 0, nullptr, 6, 4);
        add_mesh_item(fx, arena, queue, 6, 1, &vb0, &e_wpo, &t0, 0, 0, false, false, nullptr, nullptr, 0, nullptr, 6, 3);
        add_mesh_item(fx, arena, queue, 7, 1, &vb0, &e_wpo, &t0, 0, 0, false, false, nullptr, nullptr, 0, nullptr, 6, -1);
        add_mesh_item(fx, arena, queue, 8, 1, &vb0, &e_wpo, &t0, 0, 0, false, false, nullptr, nullptr, 0, nullptr, 6, 3);

        MeshPipelineConfig cfg{};
        cfg.enabled               = true;
        cfg.allow_z_equal_reorder = false; // strict InOrder!
        cfg.requested_mode        = MeshPipelineMode::InOrder;
        cfg.verify_mode           = true;

        MeshPipelineCore core;
        core.configure(cfg, fx.make_cbs());
        CHECK(core.execute_opaque_batch(fx.make_bc(queue.data(), 8)));
        const auto s = core.stats();
        CHECK(s.eligible_draws_emitted == 7u);
        CHECK(s.barrier_draws_emitted == 1u);
        CHECK(s.reject_wpo_tex_unresolved == 1u);
        CHECK(s.wpo_tex_id_pos_eligible == 5u);
        CHECK(s.wpo_tex_id_neg_eligible == 2u);
        CHECK(s.verify_mismatches == 0u);

        CHECK(fx.ctx.traces.size() == 7u);
        CHECK(fx.ctx.traces[0].obj_id == 1u && fx.ctx.traces[0].vs_srv0 == reinterpret_cast<void*>(0x4003u));
        CHECK(fx.ctx.traces[1].obj_id == 2u && fx.ctx.traces[1].vs_srv0 == nullptr); // unbound back to null!
        CHECK(fx.ctx.traces[2].obj_id == 3u && fx.ctx.traces[2].vs_srv0 == reinterpret_cast<void*>(0x400au)); // redirected 9->10!
        CHECK(fx.ctx.traces[3].obj_id == 5u && fx.ctx.traces[3].vs_srv0 == reinterpret_cast<void*>(0x4004u));
        CHECK(fx.ctx.traces[4].obj_id == 6u && fx.ctx.traces[4].vs_srv0 == reinterpret_cast<void*>(0x4003u));
        CHECK(fx.ctx.traces[5].obj_id == 7u && fx.ctx.traces[5].vs_srv0 == nullptr);
        CHECK(fx.ctx.traces[6].obj_id == 8u && fx.ctx.traces[6].vs_srv0 == reinterpret_cast<void*>(0x4003u));
        // Confirm real ID3D11SamplerState* (not SGfxSamplerState*!) was bound
        CHECK(fx.ctx.traces[0].vs_smp0 == reinterpret_cast<void*>(0x3000u));
        CHECK(fx.ctx.traces[0].ps_smp0 == reinterpret_cast<void*>(0x3000u));
        // Confirm SGfxContext VS cache mirrors final draw
        CHECK(mts::sdk::read_field<uintptr_t>(fx.gfx_ctx, SGfxContextLayout::kVsSrvCacheBaseOffset) == reinterpret_cast<uintptr_t>(fx.tex_objs[3]));
        CHECK(mts::sdk::read_field<uintptr_t>(fx.gfx_ctx, SGfxContextLayout::kVsSamplerCacheBaseOffset) == reinterpret_cast<uintptr_t>(fx.smp_wrappers[0]));
        core.shutdown(false);
    }

    // 2. Segmented WPO grouping keeps distinct wpo_id separate & collapses switches
    {
        SyntheticFixture fx;
        ObjectArena arena;
        std::vector<uint8_t> queue;
        const int32_t vb0 = 0, e_wpo = 10, t0 = 0;
        for (uint32_t i = 0; i < 200; ++i) {
            const int32_t wid = (i % 4 == 0) ? -1 : static_cast<int32_t>(i % 4);
            add_mesh_item(fx, arena, queue, i + 1, 1, &vb0, &e_wpo, &t0, 0, 0, false, false, nullptr, nullptr, 0, nullptr, 6, wid);
        }
        MeshPipelineConfig cfg{};
        cfg.enabled               = true;
        cfg.allow_z_equal_reorder = true;
        cfg.requested_mode        = MeshPipelineMode::Segmented;
        MeshPipelineCore core;
        core.configure(cfg, fx.make_cbs());
        CHECK(core.execute_opaque_batch(fx.make_bc(queue.data(), 200)));
        const auto s = core.stats();
        CHECK(s.eligible_draws_emitted == 200u);
        // Bucket order: i=0 (skip), wid=1 (null->1), wid=2 (1->2), wid=3 (2->3), i=4,8.. (3->null unbind)
        CHECK(s.d3d_vs_srv_switches == 4u);
        CHECK(s.d3d_vs_sampler_switches == 1u);
        core.shutdown(false);
    }

    // 3. Real 99% wpo_tex + 1% active_skin mix (mirrors mesh2verify 4.5M distribution!)
    {
        SyntheticFixture fx;
        ObjectArena arena;
        std::vector<uint8_t> queue;
        const int32_t vb0 = 0, e_wpo = 10, t0 = 0;
        for (uint32_t i = 0; i < 1000; ++i) {
            const bool is_skin = (i % 100 == 50);
            const int32_t wid = (i % 2 == 0) ? -1 : 3;
            add_mesh_item(fx, arena, queue, i + 1, 1, &vb0, &e_wpo, &t0, 0, 0, is_skin, false, nullptr, nullptr, 0, nullptr, 6, wid);
        }
        MeshPipelineConfig cfg{};
        cfg.enabled               = true;
        cfg.allow_z_equal_reorder = false; // strict InOrder!
        cfg.requested_mode        = MeshPipelineMode::InOrder;
        cfg.verify_mode           = true;
        MeshPipelineCore core;
        core.configure(cfg, fx.make_cbs());
        CHECK(core.execute_opaque_batch(fx.make_bc(queue.data(), 1000)));
        const auto s = core.stats();
        CHECK(s.eligible_draws_emitted == 990u);
        CHECK(s.barrier_draws_emitted == 10u);
        CHECK(s.reject_active_skin == 10u);
        CHECK(s.reject_wpo_tex == 0u);
        CHECK(s.verify_conservation_checks == 1u && s.verify_mismatches == 0u);
        core.shutdown(false);
    }

    // 5. Regression test for mesh3verify crash (0x01eb9a36):
    //    Barrier item with has_wpo_tex=1 + active_skin=1 (and wpo_smp_table[1] poisoned with 0x1af22168f78!)
    //    MUST pass wpo_smp_table directly (NEVER &wpo_smp_table) to GfxSetSRV!
    //    Also test wpo_smp_table==nullptr and wpo_smp_table[0]==nullptr!
    {
        SyntheticFixture fx;
        ObjectArena arena;
        std::vector<uint8_t> queue;
        const int32_t vb0 = 0, e_wpo = 10, t0 = 0;
        fx.init_effect(12, fx.prog_a, fx.state_wrap_bs_opaque, fx.state_wrap_ds_less, 1, 1);
        write_field_t<uintptr_t>(fx.effect_mgr + 0x1020 + 12 * 104, CPdxMeshEffectLayout::kWpoSamplerOffset, 0u);
        fx.init_effect(13, fx.prog_a, fx.state_wrap_bs_opaque, fx.state_wrap_ds_less, 1, 1);
        write_field_t<uintptr_t>(fx.effect_mgr + 0x1020 + 13 * 104, CPdxMeshEffectLayout::kWpoSamplerOffset, reinterpret_cast<uintptr_t>(fx.wpo_smp_table_null_elem));

        const int32_t e_null_tbl = 12, e_null_elem = 13;
        add_mesh_item(fx, arena, queue, 1, 1, &vb0, &e_wpo, &t0, 0, 0, true, false, nullptr, nullptr, 0, nullptr, 6, 3);
        add_mesh_item(fx, arena, queue, 2, 1, &vb0, &e_wpo, &t0, 0, 0, true, false, nullptr, nullptr, 0, nullptr, 6, -1);
        add_mesh_item(fx, arena, queue, 3, 1, &vb0, &e_null_tbl, &t0, 0, 0, false, false, nullptr, nullptr, 0, nullptr, 6, 3);
        add_mesh_item(fx, arena, queue, 4, 1, &vb0, &e_null_elem, &t0, 0, 0, false, false, nullptr, nullptr, 0, nullptr, 6, 4);
        add_mesh_item(fx, arena, queue, 5, 1, &vb0, &e_null_tbl, &t0, 0, 0, true, false, nullptr, nullptr, 0, nullptr, 6, 3);
        add_mesh_item(fx, arena, queue, 6, 1, &vb0, &e_null_elem, &t0, 0, 0, true, false, nullptr, nullptr, 0, nullptr, 6, -1);
        add_mesh_item(fx, arena, queue, 7, 1, &vb0, &e_wpo, &t0, 0, 0, false, false, nullptr, nullptr, 0, nullptr, 6, 5);
        add_mesh_item(fx, arena, queue, 8, 1, &vb0, &e_wpo, &t0, 0, 0, false, false, nullptr, nullptr, 0, nullptr, 6, -1);

        SyntheticFixture::s_set_srv_calls = 0u;
        SyntheticFixture::s_set_srv_bad_slot = 0u;
        SyntheticFixture::s_last_barrier_vs_smp0 = nullptr;
        SyntheticFixture::s_last_barrier_vs_srv0 = nullptr;
        SyntheticFixture::s_tex_objs_ptr = fx.tex_objs;

        MeshPipelineConfig cfg{};
        cfg.enabled               = true;
        cfg.allow_z_equal_reorder = false;
        cfg.requested_mode        = MeshPipelineMode::InOrder;
        cfg.verify_mode           = true;

        MeshPipelineCore core;
        core.configure(cfg, fx.make_cbs());
        CHECK(core.execute_opaque_batch(fx.make_bc(queue.data(), 8)));
        const auto s = core.stats();
        SyntheticFixture::s_tex_objs_ptr = nullptr;
        CHECK(SyntheticFixture::s_set_srv_bad_slot == 0u);
        CHECK(SyntheticFixture::s_set_srv_calls == 4u);
        CHECK(SyntheticFixture::s_last_barrier_vs_srv0 == nullptr);
        CHECK(SyntheticFixture::s_last_barrier_vs_smp0 == nullptr);
        CHECK(s.eligible_draws_emitted == 4u);
        CHECK(s.barrier_draws_emitted == 4u);
        CHECK(s.verify_conservation_checks == 1u && s.verify_mismatches == 0u);
        CHECK(fx.ctx.traces.size() == 4u);
        CHECK(fx.ctx.traces[0].vs_srv0 == reinterpret_cast<void*>(0x4003u) && fx.ctx.traces[0].vs_smp0 == nullptr);
        CHECK(fx.ctx.traces[1].vs_srv0 == reinterpret_cast<void*>(0x4004u) && fx.ctx.traces[1].vs_smp0 == nullptr);
        CHECK(fx.ctx.traces[2].vs_srv0 == reinterpret_cast<void*>(0x4005u) && fx.ctx.traces[2].vs_smp0 == reinterpret_cast<void*>(0x3000u));
        CHECK(fx.ctx.traces[3].vs_srv0 == nullptr && fx.ctx.traces[3].vs_smp0 == reinterpret_cast<void*>(0x3000u));
        core.shutdown(false);
    }

    // 4. Live device/context swap releases old ring and re-binds cleanly on new context
    {
        SyntheticFixture fx1, fx2;
        ObjectArena arena;
        std::vector<uint8_t> queue;
        const int32_t vb0 = 0, e_wpo = 10, t0 = 0;
        for (uint32_t i = 0; i < 16; ++i) {
            add_mesh_item(fx1, arena, queue, i + 1, 1, &vb0, &e_wpo, &t0, 0, 0, false, false, nullptr, nullptr, 0, nullptr, 6, -1);
        }
        MeshPipelineConfig cfg{};
        cfg.enabled = true;
        MeshPipelineCore core;
        core.configure(cfg, fx1.make_cbs());
        CHECK(core.execute_opaque_batch(fx1.make_bc(queue.data(), 16)));
        CHECK(core.stats().device_recreations == 0u);
        // Second batch on new device/context (fx2)
        CHECK(core.execute_opaque_batch(fx2.make_bc(queue.data(), 16)));
        CHECK(core.stats().device_recreations == 1u);
        CHECK(core.stats().eligible_draws_emitted == 32u);
        core.shutdown(false);
    }
}

void test_ring_wrap_chunking_and_verify_fault() {
    SyntheticFixture fx;
    ObjectArena arena;
    std::vector<uint8_t> queue;
    const int32_t vb0 = 0, e0 = 0, t0 = 0;
    for (uint32_t i = 0; i < 600; ++i) {
        add_mesh_item(fx, arena, queue, i + 1, 1, &vb0, &e0, &t0);
    }

    // Smallest ring = 64 KiB = 256 slices -> 600 draws force 3 chunked DISCARDs!
    MeshPipelineConfig cfg{};
    cfg.enabled                = true;
    cfg.allow_z_equal_reorder  = true;
    cfg.requested_mode         = MeshPipelineMode::Channel;
    cfg.preferred_ring_bytes   = 64u * 1024u;
    cfg.min_ring_bytes         = 64u * 1024u;
    cfg.max_discards_per_frame = 8u;
    cfg.verify_mode            = true;

    MeshPipelineCore core;
    core.configure(cfg, fx.make_cbs());
    CHECK(core.execute_opaque_batch(fx.make_bc(queue.data(), 600)));
    auto s = core.stats();
    CHECK(s.eligible_draws_emitted == 600u);
    CHECK(s.batched_map_discard == 3u);
    if (s.batched_map_discard != 3u) std::fprintf(stderr, "  actual batched_map_discard=%llu no_overwrite=%llu cap_slots=%u\n", (unsigned long long)s.batched_map_discard, (unsigned long long)s.batched_map_no_overwrite, s.ring_capacity_slots);
    CHECK(s.verify_mismatches == 0u);

    // Fault injection: corrupt VSGetConstantBuffers1 -> circuit breaker trips!
    fx.ctx.fault_vs_get = true;
    CHECK(core.execute_opaque_batch(fx.make_bc(queue.data(), 16)));
    s = core.stats();
    CHECK(s.circuit_breaker_tripped && s.verify_mismatches >= 1u);
    // Subsequent batch cleanly falls back (returns false)!
    CHECK(!core.execute_opaque_batch(fx.make_bc(queue.data(), 16)));
    core.shutdown(false);
}

void test_small_batch_and_deferred_and_device_lost() {
    SyntheticFixture fx;
    ObjectArena arena;
    std::vector<uint8_t> queue;
    const int32_t vb0 = 0, e0 = 0, t0 = 0;
    for (uint32_t i = 0; i < 4; ++i) add_mesh_item(fx, arena, queue, i + 1, 1, &vb0, &e0, &t0);

    MeshPipelineConfig cfg{};
    cfg.enabled = true;
    cfg.min_batch_items = 8u;
    MeshPipelineCore core;
    core.configure(cfg, fx.make_cbs());
    CHECK(!core.execute_opaque_batch(fx.make_bc(queue.data(), 4)));
    CHECK(core.stats().batches_fallback_small == 1u);

    // Deferred context rejected
    for (uint32_t i = 4; i < 12; ++i) add_mesh_item(fx, arena, queue, i + 1, 1, &vb0, &e0, &t0);
    fx.ctx.ctx_type = d3d_const::kContextDeferred;
    CHECK(!core.execute_opaque_batch(fx.make_bc(queue.data(), 12)));
    CHECK(core.stats().batches_fallback_cap_or_device == 1u);

    // Device lost rejected
    fx.ctx.ctx_type = d3d_const::kContextImmediate;
    fx.dev.device_lost = true;
    CHECK(!core.execute_opaque_batch(fx.make_bc(queue.data(), 12)));
    CHECK(core.stats().device_lost_events == 1u);
    core.shutdown(false);
}

void test_dyn_cb_bridge_coexistence() {
    uint8_t bytes[160]{};
    auto* p = bytes;
    auto* stub = bytes + 64;
    auto* tramp = stub + 32;
    const uintptr_t handler = reinterpret_cast<uintptr_t>(bytes + 144);
    const uintptr_t addr = reinterpret_cast<uintptr_t>(stub);
    const auto& sig = mts::mesh_cb::v462_rva::kSigMeshDrawBatch;
    auto valid = [&]() { return mts::mesh_cb::verify_mesh_bridge_bytes(
        reinterpret_cast<uintptr_t>(p), reinterpret_cast<uintptr_t>(tramp), handler, sig); };
    std::memcpy(p, sig, 12);
    std::memcpy(tramp, sig, 12);
    stub[0]=0xff; stub[1]=0x25; std::memcpy(stub+6, &handler, 8);
    p[0]=0xe9; int32_t delta=59; std::memcpy(p+1, &delta, 4);
    CHECK(valid());
    p[11]^=1; CHECK(!valid()); p[11]^=1;
    tramp[0]^=1; CHECK(!valid()); tramp[0]^=1;
    stub[6]^=1; CHECK(!valid()); stub[6]^=1;
    p[1]^=1; CHECK(!valid()); p[1]^=1;
    std::memcpy(p, stub, 6); std::memcpy(p+6, &addr, 8);
    CHECK(valid());
    tramp[11]^=1; CHECK(!valid());
    CHECK(!mts::mesh_cb::verify_owned_mesh_draw_batch(0, sig));
    // Ensure setting/clearing interceptor does not crash or leave dangling pointer
    bool called = false;
    (void)called;
    mts::mesh_cb::set_mesh_draw_batch_interceptor(nullptr);
    mts::mesh_cb::MeshDynCbCore cb_core;
    cb_core.configure(mts::mesh_cb::MeshDynCbConfig{ false }, mts::mesh_cb::MeshDynCbCallbacks{}, GetCurrentThreadId());
    cb_core.on_exit_mesh_draw_batch_after_interceptor(GetCurrentThreadId());
    CHECK(true);
}

void bench_36k_draws_switches() {
    auto bench_mode = [](MeshPipelineMode mode, const char* name) {
        SyntheticFixture fx;
        ObjectArena arena;
        std::vector<uint8_t> queue;
        const uint32_t n = 12000;
        queue.reserve(n * 80);
        for (uint32_t i = 0; i < n; ++i) {
            const int32_t vb[3] = { static_cast<int32_t>(i % 6), static_cast<int32_t>((i + 1) % 6), static_cast<int32_t>((i + 2) % 6) };
            const int32_t ef[3] = { 0, 0, static_cast<int32_t>(i % 2) };
            const int32_t tx[3] = { static_cast<int32_t>(i % 8), static_cast<int32_t>((i + 2) % 8), static_cast<int32_t>((i + 3) % 8) };
            add_mesh_item(fx, arena, queue, i + 1, 3, vb, ef, tx);
        }
        MeshPipelineConfig cfg{};
        cfg.enabled               = true;
        cfg.allow_z_equal_reorder = (mode != MeshPipelineMode::InOrder);
        cfg.requested_mode        = mode;
        cfg.preferred_ring_bytes  = 32u * 1024u * 1024u;
        MeshPipelineCore core;
        core.configure(cfg, fx.make_cbs());
        const auto t0 = std::chrono::steady_clock::now();
        CHECK(core.execute_opaque_batch(fx.make_bc(queue.data(), static_cast<int32_t>(n))));
        const auto t1 = std::chrono::steady_clock::now();
        const double us = std::chrono::duration<double, std::micro>(t1 - t0).count();
        const auto s = core.stats();
        std::printf("[BENCH] %-10s draws=%llu vb_ib=%llu srv=%llu prog=%llu maps=%llu cpu=%.1f us\n",
            name,
            static_cast<unsigned long long>(s.eligible_draws_emitted),
            static_cast<unsigned long long>(s.d3d_vb_ib_switches),
            static_cast<unsigned long long>(s.d3d_srv_switches),
            static_cast<unsigned long long>(s.d3d_prog_switches),
            static_cast<unsigned long long>(s.batched_map_discard + s.batched_map_no_overwrite),
            us);
        CHECK(s.eligible_draws_emitted == 36000u);
        core.shutdown(false);
    };
    bench_mode(MeshPipelineMode::InOrder,   "InOrder");
    bench_mode(MeshPipelineMode::Window64,  "Window64");
    bench_mode(MeshPipelineMode::Segmented, "Segmented");
    bench_mode(MeshPipelineMode::Channel,   "Channel");
}

void test_real_windows_d3d11_live_smoke() {
    HMODULE h_d3d = LoadLibraryW(L"d3d11.dll");
    if (!h_d3d) {
        std::printf("[SKIP] real D3D11 smoke (d3d11.dll unavailable)\n");
        return;
    }
    using PfnCreateDev = HRESULT (WINAPI*)(IDXGIAdapter*, D3D_DRIVER_TYPE, HMODULE, UINT, const D3D_FEATURE_LEVEL*, UINT, UINT, ID3D11Device**, D3D_FEATURE_LEVEL*, ID3D11DeviceContext**);
    auto fn_create = reinterpret_cast<PfnCreateDev>(GetProcAddress(h_d3d, "D3D11CreateDevice"));
    if (!fn_create) {
        FreeLibrary(h_d3d);
        return;
    }

    ID3D11Device* dev = nullptr;
    ID3D11DeviceContext* ctx = nullptr;
    D3D_FEATURE_LEVEL fl = D3D_FEATURE_LEVEL_11_0;
    const D3D_FEATURE_LEVEL req[] = { D3D_FEATURE_LEVEL_11_1, D3D_FEATURE_LEVEL_11_0 };
    HRESULT hr = fn_create(nullptr, D3D_DRIVER_TYPE_HARDWARE, nullptr, 0, req, 2, D3D11_SDK_VERSION, &dev, &fl, &ctx);
    if (FAILED(hr)) {
        hr = fn_create(nullptr, D3D_DRIVER_TYPE_WARP, nullptr, 0, req, 2, D3D11_SDK_VERSION, &dev, &fl, &ctx);
    }
    if (FAILED(hr) || !dev || !ctx) {
        std::printf("[SKIP] real D3D11 smoke (no adapter hr=0x%08lx)\n", static_cast<unsigned long>(hr));
        if (ctx) ctx->Release();
        if (dev) dev->Release();
        FreeLibrary(h_d3d);
        return;
    }

    // Create real D3D11 BlendStates (opaque + alpha blend) & DepthStencilStates (LESS + stencil)
    D3D11_BLEND_DESC bd_op{};
    bd_op.RenderTarget[0].SrcBlend              = D3D11_BLEND_ONE;
    bd_op.RenderTarget[0].DestBlend             = D3D11_BLEND_ZERO;
    bd_op.RenderTarget[0].BlendOp               = D3D11_BLEND_OP_ADD;
    bd_op.RenderTarget[0].SrcBlendAlpha         = D3D11_BLEND_ONE;
    bd_op.RenderTarget[0].DestBlendAlpha        = D3D11_BLEND_ZERO;
    bd_op.RenderTarget[0].BlendOpAlpha          = D3D11_BLEND_OP_ADD;
    bd_op.RenderTarget[0].RenderTargetWriteMask = D3D11_COLOR_WRITE_ENABLE_ALL;
    D3D11_BLEND_DESC bd_bl = bd_op;
    bd_bl.RenderTarget[0].BlendEnable = TRUE;
    bd_bl.RenderTarget[0].SrcBlend    = D3D11_BLEND_SRC_ALPHA;
    bd_bl.RenderTarget[0].DestBlend   = D3D11_BLEND_INV_SRC_ALPHA;
    ID3D11BlendState* bs_op = nullptr; ID3D11BlendState* bs_bl = nullptr;
    CHECK(SUCCEEDED(dev->CreateBlendState(&bd_op, &bs_op)));
    CHECK(SUCCEEDED(dev->CreateBlendState(&bd_bl, &bs_bl)));

    D3D11_DEPTH_STENCIL_DESC dd_ok{};
    dd_ok.DepthEnable      = TRUE;
    dd_ok.DepthWriteMask   = D3D11_DEPTH_WRITE_MASK_ALL;
    dd_ok.DepthFunc        = D3D11_COMPARISON_LESS;
    dd_ok.StencilReadMask  = D3D11_DEFAULT_STENCIL_READ_MASK;
    dd_ok.StencilWriteMask = D3D11_DEFAULT_STENCIL_WRITE_MASK;
    dd_ok.FrontFace        = { D3D11_STENCIL_OP_KEEP, D3D11_STENCIL_OP_KEEP, D3D11_STENCIL_OP_KEEP, D3D11_COMPARISON_ALWAYS };
    dd_ok.BackFace         = dd_ok.FrontFace;
    D3D11_DEPTH_STENCIL_DESC dd_st = dd_ok;
    dd_st.StencilEnable = TRUE;
    ID3D11DepthStencilState* ds_ok = nullptr; ID3D11DepthStencilState* ds_st = nullptr;
    CHECK(SUCCEEDED(dev->CreateDepthStencilState(&dd_ok, &ds_ok)));
    CHECK(SUCCEEDED(dev->CreateDepthStencilState(&dd_st, &ds_st)));

    // Verify real D3D11 BlendState/DepthStencilState GetDesc calls through our exact pure-COM vtable!
    ComBlendDesc got_bd{};
    if (bs_op) {
        (*static_cast<const detail_com::ComBlendStateVtbl* const*>(static_cast<void*>(bs_op)))->GetDesc(bs_op, &got_bd);
        CHECK(got_bd.RenderTarget[0].BlendEnable == 0 && got_bd.AlphaToCoverageEnable == 0);
    }
    if (bs_bl) {
        (*static_cast<const detail_com::ComBlendStateVtbl* const*>(static_cast<void*>(bs_bl)))->GetDesc(bs_bl, &got_bd);
        CHECK(got_bd.RenderTarget[0].BlendEnable != 0);
    }

    ComDepthStencilDesc got_dd{};
    if (ds_ok) {
        (*static_cast<const detail_com::ComDepthStencilStateVtbl* const*>(static_cast<void*>(ds_ok)))->GetDesc(ds_ok, &got_dd);
        CHECK(got_dd.DepthEnable != 0 && got_dd.DepthWriteMask == 1u && got_dd.DepthFunc == d3d_const::kCmpLess && got_dd.StencilEnable == 0);
    }
    if (ds_st) {
        (*static_cast<const detail_com::ComDepthStencilStateVtbl* const*>(static_cast<void*>(ds_st)))->GetDesc(ds_st, &got_dd);
        CHECK(got_dd.StencilEnable != 0);
    }

    // Check real ID3D11DeviceContext1 dynamic ring buffer Map/Unmap + CopySubresourceRegion1 STAGING readback
    ID3D11DeviceContext1* ctx1 = nullptr;
    if (SUCCEEDED(ctx->QueryInterface(mts::mesh_cb::kIID_ID3D11DeviceContext1, reinterpret_cast<void**>(&ctx1))) && ctx1) {
        D3D11_BUFFER_DESC rdesc{};
        rdesc.ByteWidth = 65536u;
        rdesc.Usage = D3D11_USAGE_DYNAMIC;
        rdesc.BindFlags = D3D11_BIND_CONSTANT_BUFFER;
        rdesc.CPUAccessFlags = D3D11_CPU_ACCESS_WRITE;
        ID3D11Buffer* ring = nullptr;
        CHECK(SUCCEEDED(dev->CreateBuffer(&rdesc, nullptr, &ring)));
        D3D11_MAPPED_SUBRESOURCE m{};
        CHECK(SUCCEEDED(ctx->Map(ring, 0, D3D11_MAP_WRITE_DISCARD, 0, &m)));
        std::memset(m.pData, 0, 256);
        auto* fp = static_cast<float*>(m.pData);
        fp[0] = 42.5f; fp[55] = 99.25f;
        ctx->Unmap(ring, 0);
        const UINT fc = 0u, nc = 16u;
        ctx1->VSSetConstantBuffers1(1, 1, &ring, &fc, &nc);
        ID3D11Buffer* got_b = nullptr; UINT gfc = 99, gnc = 99;
        ctx1->VSGetConstantBuffers1(1, 1, &got_b, &gfc, &gnc);
        CHECK(got_b == ring && gfc == 0u && gnc == 16u);
        if (got_b) got_b->Release();
        if (ring) ring->Release();
        ctx1->Release();
    }

    if (ds_st) ds_st->Release();
    if (ds_ok) ds_ok->Release();
    if (bs_bl) bs_bl->Release();
    if (bs_op) bs_op->Release();
    ctx->Release();
    dev->Release();
    FreeLibrary(h_d3d);
    std::printf("[PASS] real Windows D3D11 GetDesc + CB1 ring smoke (FL=0x%x)\n", static_cast<unsigned>(fl));
}

void test_fix4_barrier_cb_refresh_wpo_and_diag_switches() {
    // 1. Live trampoline refresh: core MUST stop calling initial detoured orig_update_cb
    //    and switch to refreshed trampoline orig_update_cb/orig_set_cb on barrier draws!
    {
        static int s_bad_detour_hits = 0;
        static int s_good_upd_hits   = 0;
        static int s_good_set_hits   = 0;
        static int s_good_b1_upd     = 0;
        static int s_good_b1_set     = 0;
        static void* s_expected_b1   = nullptr;
        s_bad_detour_hits = s_good_upd_hits = s_good_set_hits = s_good_b1_upd = s_good_b1_set = 0;

        SyntheticFixture fx;
        ObjectArena arena;
        std::vector<uint8_t> queue;
        const int32_t vb0 = 0, e_wpo = 10, t0 = 0;
        add_mesh_item(fx, arena, queue, 1, 1, &vb0, &e_wpo, &t0, 0, 0, false, false, nullptr, nullptr, 0, nullptr, 6, -1);
        add_mesh_item(fx, arena, queue, 2, 1, &vb0, &e_wpo, &t0, 0, 0, true,  false, nullptr, nullptr, 0, nullptr, 6, -1);
        add_mesh_item(fx, arena, queue, 3, 1, &vb0, &e_wpo, &t0, 0, 0, false, false, nullptr, nullptr, 0, nullptr, 6, -1);
        s_expected_b1 = fx.b1_cb;

        MeshPipelineCallbacks cbs = fx.make_cbs();
        cbs.orig_update_cb = [](void*, void*, const void*, int32_t) noexcept {
            ++s_bad_detour_hits;
        };
        cbs.orig_set_cb = [](void*, void*, uint32_t, uint32_t, int32_t, int32_t) noexcept {
            ++s_bad_detour_hits;
        };

        MeshPipelineConfig cfg{};
        cfg.enabled        = true;
        cfg.requested_mode = MeshPipelineMode::InOrder;
        cfg.verify_mode    = true;
        cfg.min_batch_items = 1u;

        MeshPipelineCore core;
        core.configure(cfg, cbs);
        core.set_runtime_cb_helpers(
            [](void*, void* cb, const void*, int32_t) noexcept {
                ++s_good_upd_hits;
                if (cb == s_expected_b1) ++s_good_b1_upd;
            },
            [](void*, void* cb, uint32_t, uint32_t, int32_t, int32_t) noexcept {
                ++s_good_set_hits;
                if (cb == s_expected_b1) ++s_good_b1_set;
            },
            cbs.ensure_ctx_ready);

        CHECK(core.execute_opaque_batch(fx.make_bc(queue.data(), 3)));
        const auto s = core.stats();
        CHECK(s_bad_detour_hits == 0);
        CHECK(s_good_b1_upd == 1 && s_good_b1_set == 1);
        CHECK(s_good_upd_hits >= 1 && s_good_set_hits >= 1);
        CHECK(s.stale_cb_callback_refreshes == 1u);
        CHECK(s.barrier_b1_updates == 1u);
        CHECK(s.barrier_b2_updates == 1u);
        CHECK(s.barrier_wpo_neg_skips == 1u);
        CHECK(s.barrier_wpo_binds == 0u);
        CHECK(s.fast_wpo_neg_skips == 2u);
        CHECK(s.d3d_vs_sampler_switches == 0u);
        CHECK(s.d3d_vs_srv_switches == 0u);
        CHECK(s.verify_mismatches == 0u);
        core.shutdown(false);
    }

    // 2. Vanilla-exact wpo_id < 0 skip vs diag_skip_wpo_neg = false
    {
        SyntheticFixture fx;
        ObjectArena arena;
        std::vector<uint8_t> queue;
        const int32_t vb0 = 0, e_wpo = 10, t0 = 0;
        add_mesh_item(fx, arena, queue, 1, 1, &vb0, &e_wpo, &t0, 0, 0, false, false, nullptr, nullptr, 0, nullptr, 6, -1);
        add_mesh_item(fx, arena, queue, 2, 1, &vb0, &e_wpo, &t0, 0, 0, false, false, nullptr, nullptr, 0, nullptr, 6, -1);
        add_mesh_item(fx, arena, queue, 3, 1, &vb0, &e_wpo, &t0, 0, 0, false, false, nullptr, nullptr, 0, nullptr, 6, 3);
        add_mesh_item(fx, arena, queue, 4, 1, &vb0, &e_wpo, &t0, 0, 0, false, false, nullptr, nullptr, 0, nullptr, 6, -1);

        // With default skip=true: items 1,2 skip; item 3 binds tex 3 + smp; item 4 unbinds to null!
        MeshPipelineConfig cfg{};
        cfg.enabled = true;
        cfg.min_batch_items = 1u;
        cfg.diag_skip_wpo_neg = true;
        MeshPipelineCore core;
        core.configure(cfg, fx.make_cbs());
        CHECK(core.execute_opaque_batch(fx.make_bc(queue.data(), 4)));
        auto s = core.stats();
        CHECK(s.fast_wpo_neg_skips == 2u);
        CHECK(s.d3d_vs_sampler_switches == 1u);
        CHECK(fx.ctx.traces[0].vs_smp0 == nullptr && fx.ctx.traces[0].vs_srv0 == nullptr);
        CHECK(fx.ctx.traces[1].vs_smp0 == nullptr && fx.ctx.traces[1].vs_srv0 == nullptr);
        CHECK(fx.ctx.traces[2].vs_smp0 == reinterpret_cast<void*>(0x3000u) && fx.ctx.traces[2].vs_srv0 == reinterpret_cast<void*>(0x4003u));
        CHECK(fx.ctx.traces[3].vs_smp0 == reinterpret_cast<void*>(0x3000u) && fx.ctx.traces[3].vs_srv0 == nullptr);
        core.shutdown(false);

        // With skip=false: item 1 immediately binds wpo_smp0
        SyntheticFixture fx2;
        cfg.diag_skip_wpo_neg = false;
        core.configure(cfg, fx2.make_cbs());
        CHECK(core.execute_opaque_batch(fx2.make_bc(queue.data(), 4)));
        s = core.stats();
        CHECK(s.fast_wpo_neg_skips == 0u);
        CHECK(fx2.ctx.traces[0].vs_smp0 == reinterpret_cast<void*>(0x3000u));
        core.shutdown(false);
    }

    // 3. Split VS/PS b1 generation tracking across barrier -> stage_mask=2 -> stage_mask=3
    //    (with ring_wrap or same fc): PS MUST be rebound to ring_buf_, never stuck on b1_cb!
    {
        SyntheticFixture fx;
        ObjectArena arena;
        std::vector<uint8_t> queue;
        const int32_t vb0 = 0, e0 = 0, t0 = 0;
        uint8_t custom16[16]{};
        custom16[0] = 0x55u;
        // item 1: stage_mask=3 (has custom b1), fc=0
        add_mesh_item(fx, arena, queue, 1, 1, &vb0, &e0, &t0, 0, 0, false, false, nullptr, custom16, 16, nullptr, 6, -1);
        // item 2: barrier (active_skin) -> binds b1_cb to VS/PS
        add_mesh_item(fx, arena, queue, 2, 1, &vb0, &e0, &t0, 0, 0, true,  false, nullptr, nullptr, 0, nullptr, 6, -1);
        // item 3: stage_mask=2 (VS only) -> MUST NOT clear PS invalidation!
        add_mesh_item(fx, arena, queue, 3, 1, &vb0, &e0, &t0, 0, 0, false, false, nullptr, nullptr, 0, nullptr, 6, -1);
        // item 4: stage_mask=3 -> PS MUST bind ring_buf_!
        add_mesh_item(fx, arena, queue, 4, 1, &vb0, &e0, &t0, 0, 0, false, false, nullptr, custom16, 16, nullptr, 6, -1);

        MeshPipelineConfig cfg{};
        cfg.enabled = true;
        cfg.min_batch_items = 1u;
        cfg.verify_mode = true;
        MeshPipelineCore core;
        core.configure(cfg, fx.make_cbs());
        CHECK(core.execute_opaque_batch(fx.make_bc(queue.data(), 4)));
        const auto s = core.stats();
        CHECK(s.b1_stage_mask_2_draws == 1u);
        CHECK(s.b1_stage_mask_3_draws == 2u);
        CHECK(s.d3d_cb1_ps_binds == 2u);
        CHECK(s.d3d_cb1_vs_binds == 3u);
        CHECK(s.verify_mismatches == 0u);
        core.shutdown(false);
    }

    // 4. Diagnostic isolation switches: barrier_bypass_all, force_state_bind, no_b1_reuse,
    //    no_b1_stage_skip, bind_neg_std_tex=false, flush_after_n=1, and custom_srv OOB guard
    {
        SyntheticFixture fx;
        ObjectArena arena;
        std::vector<uint8_t> queue_mixed, queue_rigid;
        // add_mesh_item reads one entry per submesh, including the second rigid submesh.
        const int32_t vbs[2] = {0, 0}, effects[2] = {0, 0}, textures[2] = {-1, -1};
        add_mesh_item(fx, arena, queue_mixed, 1, 2, vbs, effects, textures, 0, 0, false, false, nullptr, nullptr, 0, nullptr, 6, -1);
        add_mesh_item(fx, arena, queue_mixed, 2, 1, vbs, effects, textures, 0, 0, true,  false, nullptr, nullptr, 0, nullptr, 6, -1);

        add_mesh_item(fx, arena, queue_rigid, 1, 2, vbs, effects, textures, 0, 0, false, false, nullptr, nullptr, 0, nullptr, 6, -1);
        add_mesh_item(fx, arena, queue_rigid, 2, 2, vbs, effects, textures, 0, 0, false, false, nullptr, nullptr, 0, nullptr, 6, -1);

        // 4a. barrier_bypass_all rejects mixed batch with 0 draws, passes pure rigid batch
        {
            MeshPipelineConfig cfg{};
            cfg.enabled = true;
            cfg.min_batch_items = 1u;
            cfg.diag_barrier_bypass_all = true;
            MeshPipelineCore core;
            core.configure(cfg, fx.make_cbs());
            CHECK(!core.execute_opaque_batch(fx.make_bc(queue_mixed.data(), 2)));
            CHECK(core.stats().batches_fallback_barrier_mixed == 1u);
            CHECK(core.stats().eligible_draws_emitted == 0u);
            CHECK(core.execute_opaque_batch(fx.make_bc(queue_rigid.data(), 2)));
            CHECK(core.stats().eligible_draws_emitted == 4u);
            core.shutdown(false);
        }

        // 4b. force_state_bind + no_b1_reuse + no_b1_stage_skip + bind_neg_std_tex=false + flush_after_n=1
        {
            SyntheticFixture fx2;
            ObjectArena arena2;
            std::vector<uint8_t> q;
            const int32_t vbs2[2] = { 0, 0 }, es2[2] = { 0, 0 }, ts2[2] = { -1, -1 };
            add_mesh_item(fx2, arena2, q, 1, 2, vbs2, es2, ts2, 0, 0, false, false, nullptr, nullptr, 0, nullptr, 6, -1);
            add_mesh_item(fx2, arena2, q, 2, 2, vbs2, es2, ts2, 0, 0, false, false, nullptr, nullptr, 0, nullptr, 6, -1);
            MeshPipelineConfig cfg{};
            cfg.enabled = true;
            cfg.min_batch_items = 1u;
            cfg.diag_force_state_bind = true;
            cfg.diag_no_b1_reuse = true;
            cfg.diag_no_b1_stage_skip = true;
            cfg.diag_bind_neg_std_tex = false;
            cfg.diag_flush_after_n = 1u;
            MeshPipelineCore core;
            core.configure(cfg, fx2.make_cbs());
            CHECK(core.execute_opaque_batch(fx2.make_bc(q.data(), 2)));
            const auto s = core.stats();
            CHECK(s.eligible_draws_emitted == 4u);
            CHECK(s.segments_flushed == 4u);
            CHECK(s.b1_slices_reused_multi_submesh == 0u);
            CHECK(s.b1_slices_allocated == 4u);
            CHECK(s.d3d_prog_switches == 4u);
            CHECK(s.d3d_cb1_ps_binds == 4u && s.d3d_cb1_vs_binds == 4u);
            CHECK(s.fast_std_tex_neg_skips >= 4u);
            core.shutdown(false);
        }

        // 4c. custom_srv d3d_slot >= has_std cleanly rejected to barrier (no OOB read on smp_tbl!)
        {
            SyntheticFixture fx3;
            ObjectArena arena3;
            std::vector<uint8_t> q;
            // has_std = 3, custom_srv_base_slot = 5 -> slot 5 >= 3!
            fx3.init_effect(14, fx3.prog_a, fx3.state_wrap_bs_opaque, fx3.state_wrap_ds_less, 3, 0);
            const int32_t e_small_std = 14;
            add_mesh_item(fx3, arena3, q, 1, 1, vbs, &e_small_std, textures, 0, 0, false, false, nullptr, nullptr, 0, fx3.tex_objs[2], 5, -1);
            MeshPipelineConfig cfg{};
            cfg.enabled = true;
            cfg.min_batch_items = 1u;
            cfg.verify_mode = true;
            MeshPipelineCore core;
            core.configure(cfg, fx3.make_cbs());
            CHECK(core.execute_opaque_batch(fx3.make_bc(q.data(), 1)));
            const auto s = core.stats();
            CHECK(s.reject_custom_srv_slot_oob == 1u);
            CHECK(s.barrier_draws_emitted == 1u);
            CHECK(s.verify_mismatches == 0u);
            core.shutdown(false);
        }
    }

    // 5. JSON telemetry output sanity check (non-truncated, contains new fix4 fields)
    {
        char jbuf[4096]{};
        size_t jpos = 0u;
        append_opt_mesh_pipeline_json(jbuf, sizeof(jbuf), &jpos);
        CHECK(jpos > 200u && jpos < sizeof(jbuf) - 1u);
        CHECK(std::strstr(jbuf, "\"stale_cb_callback_refreshes\"") != nullptr);
        CHECK(std::strstr(jbuf, "\"barrier_b1_updates\"") != nullptr);
        CHECK(std::strstr(jbuf, "\"batches_fallback_barrier_mixed\"") != nullptr);
        CHECK(std::strstr(jbuf, "\"diag_barrier_bypass_all\"") != nullptr);
        CHECK(jbuf[0] == '{' && jbuf[jpos - 1u] == '}');
    }
}

} // namespace

int main() {
    test_init_gates_and_passthrough();
    test_inorder_and_slice_reuse();
    test_reorder_switch_elimination_and_stability();
    test_all_commutativity_barriers();
    test_wpo_dynamic_tex_exact_replay_and_grouping();
    test_ring_wrap_chunking_and_verify_fault();
    test_small_batch_and_deferred_and_device_lost();
    test_dyn_cb_bridge_coexistence();
    test_real_windows_d3d11_live_smoke();
    test_fix4_barrier_cb_refresh_wpo_and_diag_switches();
    bench_36k_draws_switches();

    if (g_fails != 0) {
        std::fprintf(stderr, "test_mesh_pipeline FAILED: %d/%d checks failed\n", g_fails, g_checks);
        return 1;
    }
    std::printf("test_mesh_pipeline PASSED: %d checks, 0 failures\n", g_checks);
    return 0;
}
