#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif

#include <windows.h>

#if __has_include(<d3d11_1.h>)
#include <d3d11_1.h>
#define MTS_HAVE_D3D11_1_HEADER 1
#elif __has_include(<d3d11.h>)
#include <d3d11.h>
#define MTS_HAVE_D3D11_HEADER 1
#endif

#include <cassert>
#include <cmath>
#include <cstdarg>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <string>
#include <thread>
#include <vector>

#include "hook.h"
#include "opt_particle_vb_stream.h"
#include "win64_v462_9281/layouts.g.h"

#if defined(MTS_HAVE_D3D11_HEADER) || defined(MTS_HAVE_D3D11_1_HEADER)
static_assert(mts::particle_vb::d3d_const::kUsageDynamic == D3D11_USAGE_DYNAMIC);
static_assert(mts::particle_vb::d3d_const::kUsageStaging == D3D11_USAGE_STAGING);
static_assert(mts::particle_vb::d3d_const::kBindVertexBuffer == D3D11_BIND_VERTEX_BUFFER);
static_assert(mts::particle_vb::d3d_const::kBindConstantBuffer == D3D11_BIND_CONSTANT_BUFFER);
static_assert(mts::particle_vb::d3d_const::kCpuAccessWrite == D3D11_CPU_ACCESS_WRITE);
static_assert(mts::particle_vb::d3d_const::kCpuAccessRead == D3D11_CPU_ACCESS_READ);
static_assert(mts::particle_vb::d3d_const::kMapRead == D3D11_MAP_READ);
static_assert(mts::particle_vb::d3d_const::kMapWriteDiscard == D3D11_MAP_WRITE_DISCARD);
static_assert(mts::particle_vb::d3d_const::kContextImmediate == D3D11_DEVICE_CONTEXT_IMMEDIATE);
static_assert(sizeof(mts::particle_vb::ComBufferDesc) == sizeof(D3D11_BUFFER_DESC));
static_assert(sizeof(mts::particle_vb::ComSubresourceData) == sizeof(D3D11_SUBRESOURCE_DATA));
static_assert(sizeof(mts::particle_vb::ComMappedSubresource) == sizeof(D3D11_MAPPED_SUBRESOURCE));
static_assert(sizeof(mts::particle_vb::ComBox) == sizeof(D3D11_BOX));
static_assert(sizeof(mts::particle_vb::ComFeatureDataD3d11Options) == sizeof(D3D11_FEATURE_DATA_D3D11_OPTIONS));
static_assert(offsetof(mts::particle_vb::detail_com::ComDeviceVtbl, CreateBuffer) == 3u * sizeof(void*));
static_assert(offsetof(mts::particle_vb::detail_com::ComDeviceVtbl, CheckFeatureSupport) == 33u * sizeof(void*));
static_assert(offsetof(mts::particle_vb::detail_com::ComDeviceContextVtbl, VSSetConstantBuffers) == 7u * sizeof(void*));
static_assert(offsetof(mts::particle_vb::detail_com::ComDeviceContextVtbl, Map) == 14u * sizeof(void*));
static_assert(offsetof(mts::particle_vb::detail_com::ComDeviceContextVtbl, Unmap) == 15u * sizeof(void*));
static_assert(offsetof(mts::particle_vb::detail_com::ComDeviceContextVtbl, IASetVertexBuffers) == 18u * sizeof(void*));
static_assert(offsetof(mts::particle_vb::detail_com::ComDeviceContextVtbl, DrawIndexedInstanced) == 20u * sizeof(void*));
static_assert(offsetof(mts::particle_vb::detail_com::ComDeviceContextVtbl, CopySubresourceRegion) == 46u * sizeof(void*));
static_assert(offsetof(mts::particle_vb::detail_com::ComDeviceContextVtbl, VSGetConstantBuffers) == 72u * sizeof(void*));
static_assert(offsetof(mts::particle_vb::detail_com::ComDeviceContextVtbl, GetType) == 112u * sizeof(void*));
#endif
#ifdef MTS_HAVE_D3D11_1_HEADER
static_assert(offsetof(mts::particle_vb::detail_com::ComDeviceContext1Vtbl, VSSetConstantBuffers1) == 119u * sizeof(void*));
static_assert(offsetof(mts::particle_vb::detail_com::ComDeviceContext1Vtbl, VSGetConstantBuffers1) == 125u * sizeof(void*));
static_assert(mts::particle_vb::d3d_const::kFeatureD3d11Options == D3D11_FEATURE_D3D11_OPTIONS);
#endif

namespace {

int g_pass = 0;
int g_fail = 0;

void check(bool cond, const char* name) {
    if (cond) {
        ++g_pass;
    } else {
        ++g_fail;
        std::fprintf(stderr, "[FAIL] %s\n", name);
    }
}

using namespace mts::particle_vb;
using namespace mts::sdk::gen::win64_v462_9281;

// ============================================================================
// Mock COM D3D11 Objects
// ============================================================================

struct MockBuffer {
    const detail_com::ComUnknownVtbl* vtbl = nullptr;
    ULONG                 ref_count = 1u;
    ComBufferDesc         desc{};
    std::vector<uint8_t>  bytes;
    bool                  mapped = false;
    bool                  corrupt_on_read = false;
    uint32_t              map_discard_count = 0u;
};

struct MockDevice {
    const detail_com::ComDeviceVtbl* vtbl = nullptr;
    ULONG ref_count = 1u;
    bool  fail_create_buffer = false;
    bool  cb_offsetting = true;
    uint32_t create_calls = 0u;
    uint32_t release_calls = 0u;
};

struct MockContext {
    const detail_com::ComDeviceContext1Vtbl* vtbl = nullptr;
    ULONG    ref_count = 1u;
    uint32_t ctx_type = d3d_const::kContextImmediate;
    bool     qi_ctx1_ok = true;
    bool     fail_map = false;
    bool     fail_cb_map = false;
    uint32_t map_discard_calls = 0u;
    uint32_t cb_map_discard_calls = 0u;
    uint32_t map_read_calls = 0u;
    uint32_t unmap_calls = 0u;
    uint32_t copy_calls = 0u;
    bool     any_buf_mapped = false;
    bool     cb_buf_mapped = false;
    void*    vs_cb_buf[8] = {};
    uint32_t vs_cb_fc[8]  = {};
    uint32_t vs_cb_nc[8]  = {};
    void*    ia_vb[4]     = {};
    uint32_t ia_off[4]    = {};
    uint32_t ia_str[4]    = {};
    uint32_t direct_draw_calls = 0u;
    uint32_t direct_set_vb_calls = 0u;
    uint32_t direct_set_cb1_calls = 0u;
};

static MockDevice*  g_active_mock_dev = nullptr;
static MockContext* g_active_mock_ctx = nullptr;
static std::vector<MockBuffer*> g_live_buffers;

static HRESULT STDMETHODCALLTYPE mock_qi(void*, const GUID&, void**) { return E_NOINTERFACE; }
static ULONG STDMETHODCALLTYPE mock_addref(void*) { return 2u; }
static ULONG STDMETHODCALLTYPE mock_buf_addref(void* self) {
    auto* b = static_cast<MockBuffer*>(self);
    return ++b->ref_count;
}

static ULONG STDMETHODCALLTYPE mock_buf_release(void* self) {
    auto* b = static_cast<MockBuffer*>(self);
    if (g_active_mock_dev != nullptr) {
        ++g_active_mock_dev->release_calls;
    }
    if (--b->ref_count == 0u) {
        for (size_t i = 0; i < g_live_buffers.size(); ++i) {
            if (g_live_buffers[i] == b) {
                g_live_buffers.erase(g_live_buffers.begin() + static_cast<ptrdiff_t>(i));
                break;
            }
        }
        delete b;
        return 0u;
    }
    return b->ref_count;
}

static detail_com::ComUnknownVtbl kMockBufVtbl = { mock_qi, mock_buf_addref, mock_buf_release };

static HRESULT STDMETHODCALLTYPE mock_dev_create_buffer(
    void*                     self,
    const ComBufferDesc*      desc,
    const ComSubresourceData* /*init*/,
    void**                    out_buf)
{
    auto* d = static_cast<MockDevice*>(self);
    ++d->create_calls;
    if (d->fail_create_buffer || desc == nullptr || out_buf == nullptr) {
        return E_OUTOFMEMORY;
    }
    auto* b = new MockBuffer();
    b->vtbl = &kMockBufVtbl;
    b->desc = *desc;
    b->bytes.assign(desc->ByteWidth, 0u);
    g_live_buffers.push_back(b);
    *out_buf = b;
    return S_OK;
}

static ULONG STDMETHODCALLTYPE mock_dev_release(void* self) {
    auto* d = static_cast<MockDevice*>(self);
    return d->ref_count;
}

static HRESULT STDMETHODCALLTYPE mock_dev_check_feature(
    void* self, uint32_t feature, void* data, uint32_t data_size)
{
    auto* d = static_cast<MockDevice*>(self);
    if (feature == d3d_const::kFeatureD3d11Options && data != nullptr &&
        data_size == sizeof(ComFeatureDataD3d11Options)) {
        auto* opts = static_cast<ComFeatureDataD3d11Options*>(data);
        opts->ConstantBufferOffsetting = d->cb_offsetting ? 1 : 0;
        return S_OK;
    }
    return E_NOTIMPL;
}

static detail_com::ComDeviceVtbl kMockDevVtbl = {};

static HRESULT STDMETHODCALLTYPE mock_ctx_map(
    void*                 self,
    void*                 res,
    uint32_t              /*subres*/,
    uint32_t              map_type,
    uint32_t              /*flags*/,
    ComMappedSubresource* out_mapped)
{
    auto* c = static_cast<MockContext*>(self);
    auto* b = static_cast<MockBuffer*>(res);
    if (c->fail_map && map_type == d3d_const::kMapWriteDiscard) {
        return E_FAIL;
    }
    if (c->fail_cb_map && map_type == d3d_const::kMapWriteDiscard &&
        (b->desc.BindFlags & d3d_const::kBindConstantBuffer) != 0u) {
        return E_FAIL;
    }
    if (b->mapped) {
        return E_UNEXPECTED;
    }
    if (map_type == d3d_const::kMapWriteDiscard) {
        ++b->map_discard_count;
        if ((b->desc.BindFlags & d3d_const::kBindConstantBuffer) != 0u) {
            ++c->cb_map_discard_calls;
            c->cb_buf_mapped = true;
        } else {
            ++c->map_discard_calls;
            c->any_buf_mapped = true;
        }
        std::memset(b->bytes.data(), 0xCC, b->bytes.size());
    } else if (map_type == d3d_const::kMapRead) {
        ++c->map_read_calls;
    }
    b->mapped = true;
    out_mapped->pData = b->bytes.data();
    out_mapped->RowPitch = static_cast<uint32_t>(b->bytes.size());
    out_mapped->DepthPitch = static_cast<uint32_t>(b->bytes.size());
    return S_OK;
}

static void STDMETHODCALLTYPE mock_ctx_unmap(void* self, void* res, uint32_t /*subres*/) {
    auto* c = static_cast<MockContext*>(self);
    auto* b = static_cast<MockBuffer*>(res);
    ++c->unmap_calls;
    b->mapped = false;
    if ((b->desc.BindFlags & d3d_const::kBindConstantBuffer) != 0u) {
        c->cb_buf_mapped = false;
    } else if (b->desc.Usage == d3d_const::kUsageDynamic) {
        c->any_buf_mapped = false;
    }
}

static void STDMETHODCALLTYPE mock_ctx_copy_subres(
    void*         self,
    void*         dst,
    uint32_t      /*dst_sub*/,
    uint32_t      dst_x,
    uint32_t      /*dst_y*/,
    uint32_t      /*dst_z*/,
    void*         src,
    uint32_t      /*src_sub*/,
    const ComBox* src_box)
{
    auto* c = static_cast<MockContext*>(self);
    auto* d = static_cast<MockBuffer*>(dst);
    auto* s = static_cast<MockBuffer*>(src);
    ++c->copy_calls;
    if (src_box != nullptr && src_box->right > src_box->left) {
        const size_t len = src_box->right - src_box->left;
        if (dst_x + len <= d->bytes.size() && src_box->right <= s->bytes.size()) {
            std::memcpy(d->bytes.data() + dst_x, s->bytes.data() + src_box->left, len);
            if (s->corrupt_on_read && len > 0u) {
                d->bytes[dst_x] ^= 0xFFu;
            }
        }
    }
}

static uint32_t STDMETHODCALLTYPE mock_ctx_get_type(void* self) {
    return static_cast<MockContext*>(self)->ctx_type;
}

static detail_com::ComDeviceContext1Vtbl kMockCtxVtbl = {};

static HRESULT STDMETHODCALLTYPE mock_ctx_qi(void* self, const GUID& iid, void** out_obj) {
    auto* c = static_cast<MockContext*>(self);
    if (c->qi_ctx1_ok && std::memcmp(&iid, &kIID_ID3D11DeviceContext1, sizeof(GUID)) == 0 && out_obj != nullptr) {
        *out_obj = self;
        ++c->ref_count;
        return S_OK;
    }
    return E_NOINTERFACE;
}

static ULONG STDMETHODCALLTYPE mock_ctx_addref(void* self) {
    return ++static_cast<MockContext*>(self)->ref_count;
}

static ULONG STDMETHODCALLTYPE mock_ctx_release(void* self) {
    return --static_cast<MockContext*>(self)->ref_count;
}

static void STDMETHODCALLTYPE mock_ctx_vs_set_cb(void* self, uint32_t start, uint32_t count, void* const* bufs) {
    auto* c = static_cast<MockContext*>(self);
    for (uint32_t i = 0u; i < count && (start + i) < 8u; ++i) {
        void* next = bufs ? bufs[i] : nullptr;
        if (next != nullptr) mock_buf_addref(next);
        if (c->vs_cb_buf[start + i] != nullptr) mock_buf_release(c->vs_cb_buf[start + i]);
        c->vs_cb_buf[start + i] = next;
        c->vs_cb_fc[start + i]  = 0u;
        c->vs_cb_nc[start + i]  = 0u;
    }
}

static void STDMETHODCALLTYPE mock_ctx_vs_get_cb(void* self, uint32_t start, uint32_t count, void** out_bufs) {
    auto* c = static_cast<MockContext*>(self);
    for (uint32_t i = 0u; i < count && (start + i) < 8u; ++i) {
        out_bufs[i] = c->vs_cb_buf[start + i];
        if (out_bufs[i] != nullptr) mock_buf_addref(out_bufs[i]);
    }
}

static void STDMETHODCALLTYPE mock_ctx1_vs_set_cb1(
    void* self, uint32_t start, uint32_t count, void* const* bufs, const uint32_t* fc, const uint32_t* nc)
{
    auto* c = static_cast<MockContext*>(self);
    ++c->direct_set_cb1_calls;
    for (uint32_t i = 0u; i < count && (start + i) < 8u; ++i) {
        void* next = bufs ? bufs[i] : nullptr;
        if (next != nullptr) mock_buf_addref(next);
        if (c->vs_cb_buf[start + i] != nullptr) mock_buf_release(c->vs_cb_buf[start + i]);
        c->vs_cb_buf[start + i] = next;
        c->vs_cb_fc[start + i]  = fc ? fc[i] : 0u;
        c->vs_cb_nc[start + i]  = nc ? nc[i] : 0u;
    }
}

static void STDMETHODCALLTYPE mock_ctx1_vs_get_cb1(
    void* self, uint32_t start, uint32_t count, void** out_bufs, uint32_t* out_fc, uint32_t* out_nc)
{
    auto* c = static_cast<MockContext*>(self);
    for (uint32_t i = 0u; i < count && (start + i) < 8u; ++i) {
        out_bufs[i] = c->vs_cb_buf[start + i];
        if (out_bufs[i] != nullptr) mock_buf_addref(out_bufs[i]);
        if (out_fc) out_fc[i] = c->vs_cb_fc[start + i];
        if (out_nc) out_nc[i] = c->vs_cb_nc[start + i];
    }
}

static void STDMETHODCALLTYPE mock_ctx_ia_set_vb(
    void* self, uint32_t start, uint32_t count, void* const* bufs, const uint32_t* strides, const uint32_t* offsets)
{
    auto* c = static_cast<MockContext*>(self);
    ++c->direct_set_vb_calls;
    for (uint32_t i = 0u; i < count && (start + i) < 4u; ++i) {
        c->ia_vb[start + i]  = bufs ? bufs[i] : nullptr;
        c->ia_str[start + i] = strides ? strides[i] : 0u;
        c->ia_off[start + i] = offsets ? offsets[i] : 0u;
    }
}

static void STDMETHODCALLTYPE mock_ctx_draw_idx_inst(
    void* self, uint32_t index_count, uint32_t inst_count, uint32_t, int32_t, uint32_t);

void init_mock_vtbl() {
    kMockDevVtbl.QueryInterface        = mock_qi;
    kMockDevVtbl.AddRef                = mock_addref;
    kMockDevVtbl.Release               = mock_dev_release;
    kMockDevVtbl.CreateBuffer          = mock_dev_create_buffer;
    kMockDevVtbl.CheckFeatureSupport   = mock_dev_check_feature;

    kMockCtxVtbl.base.QueryInterface        = mock_ctx_qi;
    kMockCtxVtbl.base.AddRef                = mock_ctx_addref;
    kMockCtxVtbl.base.Release               = mock_ctx_release;
    kMockCtxVtbl.base.VSSetConstantBuffers  = mock_ctx_vs_set_cb;
    kMockCtxVtbl.base.Map                   = mock_ctx_map;
    kMockCtxVtbl.base.Unmap                 = mock_ctx_unmap;
    kMockCtxVtbl.base.IASetVertexBuffers    = mock_ctx_ia_set_vb;
    kMockCtxVtbl.base.DrawIndexedInstanced  = mock_ctx_draw_idx_inst;
    kMockCtxVtbl.base.CopySubresourceRegion = mock_ctx_copy_subres;
    kMockCtxVtbl.base.VSGetConstantBuffers  = mock_ctx_vs_get_cb;
    kMockCtxVtbl.base.GetType               = mock_ctx_get_type;
    kMockCtxVtbl.VSSetConstantBuffers1      = mock_ctx1_vs_set_cb1;
    kMockCtxVtbl.VSGetConstantBuffers1      = mock_ctx1_vs_get_cb1;
}

// ============================================================================
// Mock Engine State & Event Log
// ============================================================================

enum class EventKind {
    DrawInst,
    OrigFlush,
    OrigDirect,
    OrigRibbon,
    SetState0,
    SetState1,
    SetState2,
    SetState3,
    SetTopo,
    SetTex
};

struct ReplayEvent {
    EventKind            kind;
    uint32_t             inst_count = 0u;
    uint32_t             vb_offset  = 0u;
    uint32_t             vb_stride  = 0u;
    std::vector<uint8_t> vb_snapshot;
    std::vector<float>   wm_snapshot;
    float                params[6] = {};
    int32_t              tex_key   = 0;
    bool                 was_mapped_at_call = false;
    void*                state_ptr = nullptr;
    void*                bound_vb    = nullptr;
    void*                bound_wm_cb = nullptr;
    void*                bound_pm_cb = nullptr;
};

struct MockEngine {
    MockDevice  dev{};
    MockContext ctx{};
    uint8_t master_dev[256] = {};
    uint8_t gfx_ctx[688] = {};
    uint8_t vanilla_vb[96] = {};
    uint8_t quad_vb[96] = {};
    uint8_t cb_world[104] = {};
    uint8_t cb_params[104] = {};

    void* p_master_dev = nullptr;
    void* p_instance_vb = nullptr;
    void* p_quad_vb = nullptr;
    void* p_cb_world = nullptr;
    void* p_cb_params = nullptr;

    void* slot_update_vb = nullptr;
    void* slot_set_vb = nullptr;
    void* slot_draw = nullptr;

    uint8_t buckets[3 * CPdxParticleBucketLayout::kKnownExactSize] = {};
    std::vector<uint8_t> bucket_data[3];
    uint8_t* p_buckets = nullptr;
    int32_t  bucket_count = 3;

    float    world_mats[50 * 16] = {};
    float*   p_world_mats = nullptr;
    uint32_t world_mats_cap = 50u;
    uint32_t world_mats_count = 0u;

    uint8_t default_mat[CPdxParticleMatEntryLayout::kKnownExactSize] = {};
    uint8_t mat_base_buf[CPdxParticleMatTableLayout::kFirstEntryOffset.bytes() + 4u * CPdxParticleMatEntryLayout::kKnownExactSize] = {};
    uint8_t renderer[96] = {};
    uint8_t tex_group[128] = {};
    int32_t  mat_indices[3] = { 0, -1, 1 };
    uint8_t  tex_entries[3 * d3d_const::kTexEntryBytes] = {};

    uint8_t batch_state[64] = {};

    std::vector<float>   cur_wm;
    float                cur_params[6] = {};
    void*                cur_vb = nullptr;
    uint32_t             cur_vb_off = 0u;
    uint32_t             cur_vb_stride = 0u;
    int32_t              cur_tex_key = 0;
    std::vector<ReplayEvent> events;
    uint32_t             orig_flush_calls = 0u;
    uint32_t             orig_direct_calls = 0u;
    uint32_t             orig_ribbon_calls = 0u;
    uint32_t             ensure_ctx_calls = 0u;
    uint32_t             legacy_update_cb_calls = 0u;
    uint32_t             legacy_set_cb_calls = 0u;
    uint32_t             legacy_set_vb1_calls = 0u;
    uint32_t             get_tex_calls = 0u;
    uint32_t             set_tex_calls = 0u;
};

static MockEngine* g_eng = nullptr;

static void* mock_get_gfx_master() { return g_eng->gfx_ctx; }
static void* mock_get_gfx_context(void* m) { return m; }
static void* mock_ensure_ctx_ready(void* gfx_ctx) {
    ++g_eng->ensure_ctx_calls;
    uint8_t flag = 1u;
    std::memcpy(static_cast<uint8_t*>(gfx_ctx) + SGfxContextLayout::kLazyFlushFlagOffset.bytes(), &flag, 1u);
    return &g_eng->ctx;
}
static void* mock_get_tex_by_key(void*, int32_t key) {
    ++g_eng->get_tex_calls;
    g_eng->cur_tex_key = key;
    return reinterpret_cast<void*>(static_cast<uintptr_t>(0x10000u + static_cast<uint32_t>(key)));
}
static void mock_set_topology(void*, uint32_t) {
    ReplayEvent e{};
    e.kind = EventKind::SetTopo;
    e.was_mapped_at_call = g_eng->ctx.any_buf_mapped;
    g_eng->events.push_back(e);
}
static void mock_set_vb(void*, uint32_t, void** vbs, uint32_t slot, const uint32_t* offsets, const uint32_t* strides) {
    if (slot == 1u && vbs != nullptr && vbs[0] != nullptr) {
        ++g_eng->legacy_set_vb1_calls;
        const uintptr_t raw = mts::sdk::read_field<SGfxVertexBufferLayout::CurrentBufValueType>(
            vbs[0], SGfxVertexBufferLayout::kCurrentBufOffset);
        g_eng->cur_vb = reinterpret_cast<void*>(raw);
        g_eng->cur_vb_off = offsets ? offsets[0] : 0u;
        g_eng->cur_vb_stride = strides ? strides[0] : 0u;
    }
}
static void mock_set_s0(void*, void* p) { g_eng->events.push_back({ EventKind::SetState0, 0, 0, 0, {}, {}, {}, 0, g_eng->ctx.any_buf_mapped, p }); }
static void mock_set_s1(void*, void* p) { g_eng->events.push_back({ EventKind::SetState1, 0, 0, 0, {}, {}, {}, 0, g_eng->ctx.any_buf_mapped, p }); }
static void mock_set_s2(void*, void* p) { g_eng->events.push_back({ EventKind::SetState2, 0, 0, 0, {}, {}, {}, 0, g_eng->ctx.any_buf_mapped, p }); }
static void mock_set_s3(void*, void* p) { g_eng->events.push_back({ EventKind::SetState3, 0, 0, 0, {}, {}, {}, 0, g_eng->ctx.any_buf_mapped, p }); }
static void mock_set_tex(void*, uint32_t count, void* const* texs, uint32_t, uint32_t, void*) {
    ++g_eng->set_tex_calls;
    if (count > 0u && texs != nullptr && texs[0] != nullptr) {
        const uintptr_t raw = reinterpret_cast<uintptr_t>(texs[0]);
        if (raw >= 0x10000u) {
            g_eng->cur_tex_key = static_cast<int32_t>(raw - 0x10000u);
        }
    }
    ReplayEvent e{};
    e.kind = EventKind::SetTex;
    e.tex_key = g_eng->cur_tex_key;
    e.was_mapped_at_call = g_eng->ctx.any_buf_mapped;
    g_eng->events.push_back(e);
}
static void mock_update_cb(void*, void* cb, const void* data, int32_t num_floats) {
    ++g_eng->legacy_update_cb_calls;
    if (cb == g_eng->cb_world && num_floats > 0) {
        g_eng->cur_wm.assign(static_cast<const float*>(data), static_cast<const float*>(data) + num_floats);
    } else if (cb == g_eng->cb_params) {
        std::memcpy(g_eng->cur_params, data, 6u * sizeof(float));
    }
}
static void mock_set_cb(void*, void*, uint32_t, uint32_t, uint32_t, int32_t) {
    ++g_eng->legacy_set_cb_calls;
}
static void STDMETHODCALLTYPE mock_ctx_draw_idx_inst(
    void* self, uint32_t index_count, uint32_t inst_count, uint32_t, int32_t, uint32_t)
{
    auto* c = static_cast<MockContext*>(self);
    ++c->direct_draw_calls;
    check(index_count == 6u, "direct DrawIndexedInstanced index_count == 6");
    check(!c->any_buf_mapped && !c->cb_buf_mapped, "VB and CB ring unmapped before direct draw");
    ReplayEvent e{};
    e.kind = EventKind::DrawInst;
    e.inst_count = inst_count;
    e.vb_offset = c->ia_off[1];
    e.vb_stride = c->ia_str[1];
    e.tex_key = g_eng->cur_tex_key;
    e.was_mapped_at_call = c->any_buf_mapped || c->cb_buf_mapped;
    e.bound_vb    = c->ia_vb[1];
    e.bound_wm_cb = c->vs_cb_buf[d3d_const::kCbSlotWorldMats];
    e.bound_pm_cb = c->vs_cb_buf[d3d_const::kCbSlotParams];
    auto* mb = static_cast<MockBuffer*>(c->ia_vb[1]);
    if (mb != nullptr) {
        const size_t nbytes = static_cast<size_t>(inst_count) * e.vb_stride;
        if (e.vb_offset + nbytes <= mb->bytes.size()) {
            e.vb_snapshot.assign(mb->bytes.begin() + e.vb_offset, mb->bytes.begin() + e.vb_offset + nbytes);
        }
    }
    auto* wm_cb = static_cast<MockBuffer*>(c->vs_cb_buf[d3d_const::kCbSlotWorldMats]);
    if (wm_cb != nullptr) {
        const size_t byte_off = static_cast<size_t>(c->vs_cb_fc[d3d_const::kCbSlotWorldMats]) * 16u;
        const size_t byte_len = static_cast<size_t>(c->vs_cb_nc[d3d_const::kCbSlotWorldMats]) * 16u;
        if (byte_off + byte_len <= wm_cb->bytes.size()) {
            e.wm_snapshot.resize(byte_len / sizeof(float));
            std::memcpy(e.wm_snapshot.data(), wm_cb->bytes.data() + byte_off, byte_len);
        }
    }
    auto* pm_cb = static_cast<MockBuffer*>(c->vs_cb_buf[d3d_const::kCbSlotParams]);
    if (pm_cb != nullptr) {
        const size_t byte_off = static_cast<size_t>(c->vs_cb_fc[d3d_const::kCbSlotParams]) * 16u;
        if (byte_off + d3d_const::kParamBytes <= pm_cb->bytes.size()) {
            std::memcpy(e.params, pm_cb->bytes.data() + byte_off, d3d_const::kParamBytes);
        }
    }
    g_eng->events.push_back(std::move(e));
}
static void mock_draw_inst(void*, uint32_t, uint32_t inst_count) {
    ReplayEvent e{};
    e.kind = EventKind::DrawInst;
    e.inst_count = inst_count;
    e.vb_offset = g_eng->cur_vb_off;
    e.vb_stride = g_eng->cur_vb_stride;
    e.tex_key = g_eng->cur_tex_key;
    e.wm_snapshot = g_eng->cur_wm;
    std::memcpy(e.params, g_eng->cur_params, sizeof(e.params));
    e.was_mapped_at_call = g_eng->ctx.any_buf_mapped;
    auto* mb = static_cast<MockBuffer*>(g_eng->cur_vb);
    if (mb != nullptr) {
        const size_t nbytes = static_cast<size_t>(inst_count) * e.vb_stride;
        if (e.vb_offset + nbytes <= mb->bytes.size()) {
            e.vb_snapshot.assign(mb->bytes.begin() + e.vb_offset, mb->bytes.begin() + e.vb_offset + nbytes);
        }
    }
    g_eng->events.push_back(std::move(e));
}
static void mock_orig_flush(void*, void*, const void*) {
    ++g_eng->orig_flush_calls;
    ReplayEvent e{};
    e.kind = EventKind::OrigFlush;
    e.was_mapped_at_call = g_eng->ctx.any_buf_mapped;
    g_eng->events.push_back(e);
}
static void mock_orig_direct(void*, void*, const void*, const void*, int32_t) {
    ++g_eng->orig_direct_calls;
    ReplayEvent e{};
    e.kind = EventKind::OrigDirect;
    e.was_mapped_at_call = g_eng->ctx.any_buf_mapped;
    g_eng->events.push_back(e);
}
static void mock_orig_ribbon(void*, void*, const void*, const void*, const void*, int32_t) {
    ++g_eng->orig_ribbon_calls;
    ReplayEvent e{};
    e.kind = EventKind::OrigRibbon;
    e.was_mapped_at_call = g_eng->ctx.any_buf_mapped;
    g_eng->events.push_back(e);
}

template <typename T>
void put_field(void* base, mts::sdk::ByteOffset off, T val) {
    std::memcpy(static_cast<uint8_t*>(base) + off.bytes(), &val, sizeof(T));
}

ParticleEngineBindings setup_mock_engine(MockEngine& eng) {
    eng.dev.vtbl = &kMockDevVtbl;
    eng.ctx.vtbl = &kMockCtxVtbl;
    g_active_mock_dev = &eng.dev;
    g_active_mock_ctx = &eng.ctx;
    g_eng = &eng;

    put_field<uintptr_t>(eng.master_dev, SGfxMasterDeviceLayout::kD3dDeviceOffset, reinterpret_cast<uintptr_t>(&eng.dev));
    put_field<uintptr_t>(eng.gfx_ctx, SGfxContextLayout::kD3dDeviceContextOffset, reinterpret_cast<uintptr_t>(&eng.ctx));
    put_field<uint32_t>(eng.gfx_ctx, SGfxContextLayout::kDefaultIndexCountOffset, 6u);
    put_field<uint8_t>(eng.gfx_ctx, SGfxContextLayout::kLazyFlushFlagOffset, 0u);
    put_field<uintptr_t>(eng.vanilla_vb, SGfxVertexBufferLayout::kCurrentBufOffset, 0xBEEF0000u);
    put_field<uint32_t>(eng.vanilla_vb, SGfxVertexBufferLayout::kStrideOffset, 1u);
    put_field<uint32_t>(eng.vanilla_vb, SGfxVertexBufferLayout::kCountOffset, 524288u);
    put_field<uint8_t>(eng.vanilla_vb, SGfxVertexBufferLayout::kIsDynamicOffset, 1u);

    eng.p_master_dev  = eng.master_dev;
    eng.p_instance_vb = eng.vanilla_vb;
    eng.p_quad_vb     = eng.quad_vb;
    eng.p_cb_world    = eng.cb_world;
    eng.p_cb_params   = eng.cb_params;
    eng.p_buckets     = eng.buckets;
    eng.p_world_mats  = eng.world_mats;

    eng.slot_update_vb = reinterpret_cast<void*>(0x1111u);
    eng.slot_set_vb    = reinterpret_cast<void*>(0x2222u);
    eng.slot_draw      = reinterpret_cast<void*>(0x3333u);

    for (int i = 0; i < 3; ++i) {
        eng.bucket_data[i].reserve(4096u);
        uint8_t* ent = eng.tex_entries + static_cast<size_t>(i) * d3d_const::kTexEntryBytes;
        const int32_t key = 10 + i;
        std::memcpy(ent, &key, sizeof(key));
        const float pf[4] = { 1.0f + i, 2.0f + i, 3.0f + i, 4.0f + i };
        std::memcpy(ent + 4, pf, sizeof(pf));
    }
    auto fill_mat = [](uint8_t* m, uintptr_t tag) {
        put_field<uintptr_t>(m, CPdxParticleMatEntryLayout::kState0Offset, tag + 0);
        put_field<uintptr_t>(m, CPdxParticleMatEntryLayout::kState1Offset, tag + 1);
        put_field<uintptr_t>(m, CPdxParticleMatEntryLayout::kState2Offset, tag + 2);
        put_field<uintptr_t>(m, CPdxParticleMatEntryLayout::kState3Offset, tag + 3);
        put_field<uintptr_t>(m, CPdxParticleMatEntryLayout::kSamplerOffset, tag + 4);
    };
    fill_mat(eng.default_mat, 0xD000u);
    fill_mat(eng.mat_base_buf + CPdxParticleMatTableLayout::kFirstEntryOffset.bytes() + 0 * CPdxParticleMatEntryLayout::kKnownExactSize, 0xA000u);
    fill_mat(eng.mat_base_buf + CPdxParticleMatTableLayout::kFirstEntryOffset.bytes() + 1 * CPdxParticleMatEntryLayout::kKnownExactSize, 0xB000u);

    put_field<uintptr_t>(eng.renderer, CPdxParticleRendererLayout::kTexMgrOffset, 0x7777u);
    put_field<uintptr_t>(eng.renderer, CPdxParticleRendererLayout::kMatBaseOffset, reinterpret_cast<uintptr_t>(eng.mat_base_buf));
    put_field<uintptr_t>(eng.tex_group, CPdxParticleTexGroupLayout::kMatIndicesOffset, reinterpret_cast<uintptr_t>(eng.mat_indices));
    put_field<uintptr_t>(eng.tex_group, CPdxParticleTexGroupLayout::kTexEntriesOffset, reinterpret_cast<uintptr_t>(eng.tex_entries));

    put_field<int32_t>(eng.batch_state, CPdxParticleBatchStateLayout::kQuadDirtyOffset, -1);
    put_field<uint32_t>(eng.batch_state, CPdxParticleBatchStateLayout::kVbOffsetOffset, 128u);
    put_field<uintptr_t>(eng.batch_state, CPdxParticleBatchStateLayout::kLastMatEntryOffset, 0u);
    put_field<float>(eng.batch_state, CPdxParticleBatchStateLayout::kScaleXOffset, 1.5f);
    put_field<float>(eng.batch_state, CPdxParticleBatchStateLayout::kScaleYOffset, 2.5f);
    put_field<uint8_t>(eng.batch_state, CPdxParticleBatchStateLayout::kCanNoOverwriteOffset, 1u);

    ParticleEngineBindings b{};
    b.exe_base              = 0u;
    b.get_gfx_master        = mock_get_gfx_master;
    b.get_gfx_context       = mock_get_gfx_context;
    b.ensure_ctx_ready      = mock_ensure_ctx_ready;
    b.get_tex_by_key        = mock_get_tex_by_key;
    b.set_topology          = mock_set_topology;
    b.set_vb                = mock_set_vb;
    b.set_state0            = mock_set_s0;
    b.set_state1            = mock_set_s1;
    b.set_state2            = mock_set_s2;
    b.set_state3            = mock_set_s3;
    b.set_texture           = mock_set_tex;
    b.update_cb             = mock_update_cb;
    b.set_cb                = mock_set_cb;
    b.draw_indexed_inst     = mock_draw_inst;
    b.fn_update_vb_expected = reinterpret_cast<void*>(0x1111u);
    b.fn_set_vb_expected    = reinterpret_cast<void*>(0x2222u);
    b.fn_draw_expected      = reinterpret_cast<void*>(0x3333u);
    b.slot_update_vb        = &eng.slot_update_vb;
    b.slot_set_vb           = &eng.slot_set_vb;
    b.slot_draw             = &eng.slot_draw;
    b.slot_set_cb           = nullptr;
    b.p_buckets_ptr         = &eng.p_buckets;
    b.p_bucket_count        = &eng.bucket_count;
    b.p_world_mats_ptr      = &eng.p_world_mats;
    b.p_world_mats_cap      = &eng.world_mats_cap;
    b.p_world_mats_count    = &eng.world_mats_count;
    b.p_default_mat_entry   = eng.default_mat;
    b.p_world_mats_cb       = &eng.p_cb_world;
    b.p_quad_vb             = &eng.p_quad_vb;
    b.p_instance_vb         = &eng.p_instance_vb;
    b.p_params_cb           = &eng.p_cb_params;
    b.p_master_device       = &eng.p_master_dev;
    b.ignore_dispatch_check = false;
    return b;
}

void populate_flush(MockEngine& eng, uint32_t seed, uint32_t stride = 40u, uint32_t inst_per_bkt = 5u, uint32_t wm_cnt = 2u) {
    eng.world_mats_count = wm_cnt;
    for (uint32_t i = 0; i < wm_cnt * 16u; ++i) {
        eng.world_mats[i] = static_cast<float>(seed * 100u + i);
    }
    for (int i = 0; i < 3; ++i) {
        const uint32_t nbytes = stride * inst_per_bkt;
        eng.bucket_data[i].resize(nbytes);
        for (uint32_t k = 0; k < nbytes; ++k) {
            eng.bucket_data[i][k] = static_cast<uint8_t>((seed * 31u + i * 7u + k * 13u) & 0xFFu);
        }
        uint8_t* bkt = eng.buckets + static_cast<size_t>(i) * CPdxParticleBucketLayout::kKnownExactSize;
        put_field<uintptr_t>(bkt, CPdxParticleBucketLayout::kStagingPtrOffset, reinterpret_cast<uintptr_t>(eng.bucket_data[i].data()));
        put_field<uint32_t>(bkt, CPdxParticleBucketLayout::kByteLenOffset, nbytes);
        put_field<uint32_t>(bkt, CPdxParticleBucketLayout::kVertexStrideOffset, stride);
        put_field<uint32_t>(bkt, CPdxParticleBucketLayout::kInstanceCountOffset, inst_per_bkt);
    }
}

// ============================================================================
// Tests
// ============================================================================

void test_default_off_and_target_gates() {
    SetEnvironmentVariableW(L"MTS_OPT_PARTICLE_VB_STREAM", nullptr);
    alignas(16) uint8_t fake_pe[0x1000] = {};
    auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(fake_pe);
    dos->e_magic  = IMAGE_DOS_SIGNATURE;
    dos->e_lfanew = 0x80;
    auto* nt = reinterpret_cast<IMAGE_NT_HEADERS64*>(fake_pe + 0x80);
    nt->Signature                   = IMAGE_NT_SIGNATURE;
    nt->FileHeader.Machine          = IMAGE_FILE_MACHINE_AMD64;
    nt->OptionalHeader.Magic        = IMAGE_NT_OPTIONAL_HDR64_MAGIC;
    nt->FileHeader.TimeDateStamp    = mts::sdk::gen::win64_v462_9281::kPeTimeDateStamp;
    nt->OptionalHeader.SizeOfImage  = mts::sdk::gen::win64_v462_9281::kPeSizeOfImage;

    mts::MtContext ctx{};
    ctx.exe_base = reinterpret_cast<uintptr_t>(fake_pe);
    const auto r_off = init_opt_particle_vb_stream(ctx);
    check(!r_off.enabled && !r_off.installed && r_off.hooks_ok == 0u, "default OFF when env unset");

    SetEnvironmentVariableW(L"MTS_OPT_PARTICLE_VB_STREAM", L"1");
    // v3.14 (b9c5) exact PE header -> 0 hooks passthrough
    nt->FileHeader.TimeDateStamp   = 0x67e6baf7u;
    nt->OptionalHeader.SizeOfImage = 0x03011000u;
    const auto r_314 = init_opt_particle_vb_stream(ctx);
    check(r_314.enabled && !r_314.installed && r_314.hooks_ok == 0u && r_314.hooks_failed == 0u, "v3.14 0-hook passthrough");

    // Unknown binary synthetic PE header -> 0 hooks passthrough
    nt->FileHeader.TimeDateStamp   = 0x12345678u;
    nt->OptionalHeader.SizeOfImage = 0x02000000u;
    const auto r_unk = init_opt_particle_vb_stream(ctx);
    check(r_unk.enabled && !r_unk.installed && r_unk.hooks_ok == 0u && r_unk.hooks_failed == 0u, "unknown binary 0-hook passthrough");
    SetEnvironmentVariableW(L"MTS_OPT_PARTICLE_VB_STREAM", nullptr);
}

void test_batch_merge_and_byte_parity() {
    MockEngine eng;
    auto b = setup_mock_engine(eng);
    test_reset_state(true);
    test_configure(b, true, 4u * 1024u * 1024u, true, mock_orig_flush, mock_orig_direct, mock_orig_ribbon);

    constexpr uint32_t kFlushes = 200u;
    test_enter_render_particles();
    for (uint32_t f = 0; f < kFlushes; ++f) {
        populate_flush(eng, f, 40u, 5u, 2u);
        test_invoke_flush_particle_batch(eng.batch_state, eng.renderer, eng.tex_group);
        // Immediate reset invariant matching vanilla FlushParticleBatch
        for (int i = 0; i < 3; ++i) {
            uint8_t* bkt = eng.buckets + static_cast<size_t>(i) * CPdxParticleBucketLayout::kKnownExactSize;
            check(mts::sdk::read_field<uint32_t>(bkt, CPdxParticleBucketLayout::kByteLenOffset) == 0u, "bucket byte_len zeroed on record");
            check(mts::sdk::read_field<uint32_t>(bkt, CPdxParticleBucketLayout::kVertexStrideOffset) == 0u, "bucket stride zeroed on record");
            check(mts::sdk::read_field<uint32_t>(bkt, CPdxParticleBucketLayout::kInstanceCountOffset) == 0u, "bucket inst_count zeroed on record");
        }
        check(eng.world_mats_count == 0u, "world_mats_count zeroed on record");
    }
    // Before scope exit, nothing drawn yet and still mapped
    check(eng.orig_flush_calls == 0u, "no fallback orig_flush during valid batch");
    check(eng.ctx.map_discard_calls == 1u, "single Map(DISCARD) across 200 flushes / 600 buckets");
    test_exit_render_particles();

    const auto s = get_opt_particle_vb_stream_stats();
    check(s.flushes_streamed == kFlushes, "all 200 flushes streamed");
    check(s.draws_recorded == kFlushes * 3u && s.draws_replayed == kFlushes * 3u, "600 draws recorded == replayed");
    check(s.map_discard_calls == 1u && s.unmap_calls == 1u, "1 Map(DISCARD) + 1 Unmap total");
    check(s.verify_ok == kFlushes * 3u && s.verify_mismatch == 0u, "GPU readback verify 600/600 exact");
    check(s.bytes_streamed == kFlushes * 3u * 200u, "exact byte total streamed");
    // On ScopeExit, orig_render_particles has returned so batch_state MUST NOT be modified!
    check(mts::sdk::read_field<uint32_t>(eng.batch_state, CPdxParticleBatchStateLayout::kVbOffsetOffset) == 128u, "vb_offset untouched on ScopeExit");
    check(mts::sdk::read_field<int32_t>(eng.batch_state, CPdxParticleBatchStateLayout::kQuadDirtyOffset) == -1, "quad_dirty untouched on ScopeExit");

    // Verify exact byte-for-byte vertex data, world matrices, params, state order, and unmapped state at Draw
    size_t draw_idx = 0u;
    bool state_order_ok = true;
    for (size_t ei = 0; ei < eng.events.size(); ++ei) {
        const auto& e = eng.events[ei];
        if (e.kind == EventKind::SetState3) {
            if (ei + 1 >= eng.events.size() || eng.events[ei + 1].kind != EventKind::SetState2) {
                state_order_ok = false;
            }
        }
        if (e.kind != EventKind::DrawInst) continue;
        check(!e.was_mapped_at_call, "VB unmapped before DrawIndexedInstanced");
        const uint32_t f = static_cast<uint32_t>(draw_idx / 3u);
        const int i = static_cast<int>(draw_idx % 3u);
        check(e.inst_count == 5u && e.vb_stride == 40u, "draw inst_count/stride exact");
        check(e.tex_key == 10 + i, "draw tex_key exact");
        check(e.wm_snapshot.size() == 32u && e.wm_snapshot[0] == static_cast<float>(f * 100u), "world_mats exact per flush");
        check(e.params[0] == 1.0f + i && e.params[4] == 1.5f && e.params[5] == 2.5f, "params exact per bucket");
        bool bytes_ok = (e.vb_snapshot.size() == 200u);
        for (uint32_t k = 0; bytes_ok && k < 200u; ++k) {
            if (e.vb_snapshot[k] != static_cast<uint8_t>((f * 31u + i * 7u + k * 13u) & 0xFFu)) {
                bytes_ok = false;
            }
        }
        check(bytes_ok, "vertex bytes bit-exact");
        ++draw_idx;
    }
    check(draw_idx == kFlushes * 3u, "exact 600 DrawInst events");
    check(state_order_ok, "exact vanilla state3-before-state2 setter ordering");
    test_reset_state(true);
    check(g_live_buffers.empty(), "all COM buffers released cleanly");
}

void test_order_barriers_direct_and_ribbon() {
    MockEngine eng;
    auto b = setup_mock_engine(eng);
    test_reset_state(true);
    test_configure(b, true, 4u * 1024u * 1024u, false, mock_orig_flush, mock_orig_direct, mock_orig_ribbon);

    test_enter_render_particles();
    populate_flush(eng, 1u);
    test_invoke_flush_particle_batch(eng.batch_state, eng.renderer, eng.tex_group);
    // count == 0 must NOT flush!
    test_invoke_draw_direct(eng.batch_state, eng.renderer, eng.tex_group, nullptr, 0);
    test_invoke_draw_ribbons(eng.batch_state, eng.renderer, eng.tex_group, nullptr, nullptr, 0);
    check(eng.ctx.unmap_calls == 0u, "zero-count direct/ribbon do not trigger spurious flush");

    // count > 0 MUST flush strictly BEFORE direct (while batch_state frame is still live)!
    test_invoke_draw_direct(eng.batch_state, eng.renderer, eng.tex_group, nullptr, 4);
    check(mts::sdk::read_field<uint32_t>(eng.batch_state, CPdxParticleBatchStateLayout::kVbOffsetOffset) == 0u, "vb_offset reset to 0 during live BarrierDirect replay");
    check(mts::sdk::read_field<int32_t>(eng.batch_state, CPdxParticleBatchStateLayout::kQuadDirtyOffset) == 0, "quad_dirty cleared during live BarrierDirect replay");
    populate_flush(eng, 2u);
    test_invoke_flush_particle_batch(eng.batch_state, eng.renderer, eng.tex_group);
    test_invoke_draw_ribbons(eng.batch_state, eng.renderer, eng.tex_group, nullptr, nullptr, 2);
    test_exit_render_particles();

    std::vector<EventKind> seq;
    for (const auto& e : eng.events) {
        if (e.kind == EventKind::DrawInst || e.kind == EventKind::OrigDirect || e.kind == EventKind::OrigRibbon) {
            seq.push_back(e.kind);
        }
    }
    const bool exact_seq = (seq.size() == 10u) &&
        seq[0] == EventKind::OrigDirect && seq[1] == EventKind::OrigRibbon &&
        seq[2] == EventKind::DrawInst && seq[3] == EventKind::DrawInst && seq[4] == EventKind::DrawInst &&
        seq[5] == EventKind::OrigDirect &&
        seq[6] == EventKind::DrawInst && seq[7] == EventKind::DrawInst && seq[8] == EventKind::DrawInst &&
        seq[9] == EventKind::OrigRibbon;
    check(exact_seq, "strict draw order across Direct/Ribbon barriers");

    const auto s = get_opt_particle_vb_stream_stats();
    check(s.barrier_direct_flushes == 1u && s.barrier_ribbon_flushes == 1u, "barrier flush counters exact");
    test_reset_state(true);
}

void test_ring_rollover() {
    MockEngine eng;
    auto b = setup_mock_engine(eng);
    test_reset_state(true);
    // Tiny ring: 1024 bytes; each flush is 3 * align16(200) = 624 bytes -> fits 1 flush per segment!
    test_configure(b, true, 1024u, true, mock_orig_flush, mock_orig_direct, mock_orig_ribbon);

    test_enter_render_particles();
    for (uint32_t f = 0; f < 5u; ++f) {
        populate_flush(eng, f, 40u, 5u, 1u);
        test_invoke_flush_particle_batch(eng.batch_state, eng.renderer, eng.tex_group);
    }
    test_exit_render_particles();

    const auto s = get_opt_particle_vb_stream_stats();
    check(s.rollover_flushes == 4u && s.scope_exit_flushes == 1u, "ring rolled over cleanly 4 times + exit flush");
    check(s.map_discard_calls == 5u && s.unmap_calls == 5u, "balanced Map/Unmap on rollover");
    check(s.draws_replayed == 15u && s.verify_ok == 15u && s.verify_mismatch == 0u, "rollover preserves all 15 draws and bytes");
    test_reset_state(true);
}

void test_failure_and_fallback_paths() {
    // 1. Outside scope
    {
        MockEngine eng;
        auto b = setup_mock_engine(eng);
        test_reset_state(true);
        test_configure(b, true, 1024u * 1024u, false, mock_orig_flush, mock_orig_direct, mock_orig_ribbon);
        populate_flush(eng, 1u);
        test_invoke_flush_particle_batch(eng.batch_state, eng.renderer, eng.tex_group);
        check(eng.orig_flush_calls == 1u && get_opt_particle_vb_stream_stats().fallback_outside_scope == 1u, "fallback: outside scope");
    }
    // 2. can_no_overwrite == 0
    {
        MockEngine eng;
        auto b = setup_mock_engine(eng);
        put_field<uint8_t>(eng.batch_state, CPdxParticleBatchStateLayout::kCanNoOverwriteOffset, 0u);
        test_reset_state(true);
        test_configure(b, true, 1024u * 1024u, false, mock_orig_flush, mock_orig_direct, mock_orig_ribbon);
        test_enter_render_particles();
        populate_flush(eng, 1u);
        test_invoke_flush_particle_batch(eng.batch_state, eng.renderer, eng.tex_group);
        test_exit_render_particles();
        check(eng.orig_flush_calls == 1u && get_opt_particle_vb_stream_stats().fallback_bad_state == 1u, "fallback: can_no_overwrite=0");
    }
    // 3. Foreign dispatch pointer
    {
        MockEngine eng;
        auto b = setup_mock_engine(eng);
        eng.slot_update_vb = reinterpret_cast<void*>(0xDEADu);
        test_reset_state(true);
        test_configure(b, true, 1024u * 1024u, false, mock_orig_flush, mock_orig_direct, mock_orig_ribbon);
        test_enter_render_particles();
        populate_flush(eng, 1u);
        test_invoke_flush_particle_batch(eng.batch_state, eng.renderer, eng.tex_group);
        test_exit_render_particles();
        check(eng.orig_flush_calls == 1u && get_opt_particle_vb_stream_stats().fallback_foreign_dispatch == 1u, "fallback: foreign dispatch");
    }
    // 4. Deferred context (non-immediate)
    {
        MockEngine eng;
        auto b = setup_mock_engine(eng);
        eng.ctx.ctx_type = 1u;
        test_reset_state(true);
        test_configure(b, true, 1024u * 1024u, false, mock_orig_flush, mock_orig_direct, mock_orig_ribbon);
        test_enter_render_particles();
        populate_flush(eng, 1u);
        test_invoke_flush_particle_batch(eng.batch_state, eng.renderer, eng.tex_group);
        test_exit_render_particles();
        check(eng.orig_flush_calls == 1u && get_opt_particle_vb_stream_stats().fallback_non_dx11 == 1u, "fallback: deferred context");
    }
    // 5. Bad VB stride (!= 1)
    {
        MockEngine eng;
        auto b = setup_mock_engine(eng);
        put_field<uint32_t>(eng.vanilla_vb, SGfxVertexBufferLayout::kStrideOffset, 40u);
        test_reset_state(true);
        test_configure(b, true, 1024u * 1024u, false, mock_orig_flush, mock_orig_direct, mock_orig_ribbon);
        test_enter_render_particles();
        populate_flush(eng, 1u);
        test_invoke_flush_particle_batch(eng.batch_state, eng.renderer, eng.tex_group);
        test_exit_render_particles();
        check(eng.orig_flush_calls == 1u && get_opt_particle_vb_stream_stats().fallback_bad_vb == 1u, "fallback: bad VB stride");
    }
    // 6. Bad world_mats_count (> 50 and == 0)
    {
        MockEngine eng;
        auto b = setup_mock_engine(eng);
        test_reset_state(true);
        test_configure(b, true, 1024u * 1024u, false, mock_orig_flush, mock_orig_direct, mock_orig_ribbon);
        test_enter_render_particles();
        populate_flush(eng, 1u, 40u, 5u, 0u);
        test_invoke_flush_particle_batch(eng.batch_state, eng.renderer, eng.tex_group);
        populate_flush(eng, 2u, 40u, 5u, 51u);
        test_invoke_flush_particle_batch(eng.batch_state, eng.renderer, eng.tex_group);
        test_exit_render_particles();
        check(eng.orig_flush_calls == 2u && get_opt_particle_vb_stream_stats().fallback_bad_wm == 2u, "fallback: wm_count 0 and >50");
    }
    // 7. Oversized flush (> ring capacity)
    {
        MockEngine eng;
        auto b = setup_mock_engine(eng);
        test_reset_state(true);
        test_configure(b, true, 256u, false, mock_orig_flush, mock_orig_direct, mock_orig_ribbon);
        test_enter_render_particles();
        populate_flush(eng, 1u, 40u, 5u, 1u); // 3 * 208 = 624 > 256
        test_invoke_flush_particle_batch(eng.batch_state, eng.renderer, eng.tex_group);
        test_exit_render_particles();
        check(eng.orig_flush_calls == 1u && get_opt_particle_vb_stream_stats().fallback_oversized == 1u, "fallback: oversized flush");
    }
    // 8. CreateBuffer failure
    {
        MockEngine eng;
        auto b = setup_mock_engine(eng);
        eng.dev.fail_create_buffer = true;
        test_reset_state(true);
        test_configure(b, true, 1024u * 1024u, false, mock_orig_flush, mock_orig_direct, mock_orig_ribbon);
        test_enter_render_particles();
        populate_flush(eng, 1u);
        test_invoke_flush_particle_batch(eng.batch_state, eng.renderer, eng.tex_group);
        test_exit_render_particles();
        check(eng.orig_flush_calls == 1u && get_opt_particle_vb_stream_stats().fallback_create_failed == 1u, "fallback: CreateBuffer failed");
    }
    // 9. Map(DISCARD) failure
    {
        MockEngine eng;
        auto b = setup_mock_engine(eng);
        eng.ctx.fail_map = true;
        test_reset_state(true);
        test_configure(b, true, 1024u * 1024u, false, mock_orig_flush, mock_orig_direct, mock_orig_ribbon);
        test_enter_render_particles();
        populate_flush(eng, 1u);
        test_invoke_flush_particle_batch(eng.batch_state, eng.renderer, eng.tex_group);
        test_exit_render_particles();
        check(eng.orig_flush_calls == 1u && get_opt_particle_vb_stream_stats().fallback_map_failed == 1u, "fallback: Map(DISCARD) failed");
        check(g_live_buffers.empty(), "ring released after Map failure");
    }
    // 10. Device reset (new ID3D11Device pointer)
    {
        MockEngine eng;
        auto b = setup_mock_engine(eng);
        MockDevice dev2{};
        dev2.vtbl = &kMockDevVtbl;
        test_reset_state(true);
        test_configure(b, true, 1024u * 1024u, false, mock_orig_flush, mock_orig_direct, mock_orig_ribbon);
        test_enter_render_particles();
        populate_flush(eng, 1u);
        test_invoke_flush_particle_batch(eng.batch_state, eng.renderer, eng.tex_group);
        test_exit_render_particles();
        put_field<uintptr_t>(eng.master_dev, SGfxMasterDeviceLayout::kD3dDeviceOffset, reinterpret_cast<uintptr_t>(&dev2));
        test_enter_render_particles();
        populate_flush(eng, 2u);
        test_invoke_flush_particle_batch(eng.batch_state, eng.renderer, eng.tex_group);
        test_exit_render_particles();
        check(get_opt_particle_vb_stream_stats().device_resets == 1u && dev2.create_calls == 1u, "device reset recreates ring cleanly");
        test_reset_state(true);
        check(g_live_buffers.empty(), "device reset leaves zero leaked buffers");
    }
    // 11. Wrong thread fallback
    {
        MockEngine eng;
        auto b = setup_mock_engine(eng);
        test_reset_state(true);
        test_configure(b, true, 1024u * 1024u, false, mock_orig_flush, mock_orig_direct, mock_orig_ribbon);
        test_enter_render_particles();
        populate_flush(eng, 1u);
        std::thread([&]() {
            test_invoke_flush_particle_batch(eng.batch_state, eng.renderer, eng.tex_group);
        }).join();
        test_exit_render_particles();
        check(eng.orig_flush_calls == 1u && get_opt_particle_vb_stream_stats().fallback_wrong_thread == 1u, "fallback: wrong thread");
        test_reset_state(true);
    }
    // 12. Verify mismatch detection
    {
        MockEngine eng;
        auto b = setup_mock_engine(eng);
        test_reset_state(true);
        test_configure(b, true, 1024u * 1024u, true, mock_orig_flush, mock_orig_direct, mock_orig_ribbon);
        test_enter_render_particles();
        populate_flush(eng, 1u);
        test_invoke_flush_particle_batch(eng.batch_state, eng.renderer, eng.tex_group);
        check(!g_live_buffers.empty(), "ring created for corrupt-read test");
        for (MockBuffer* mb : g_live_buffers) {
            if (mb->desc.Usage == d3d_const::kUsageDynamic) {
                mb->corrupt_on_read = true;
            }
        }
        test_exit_render_particles();
        check(get_opt_particle_vb_stream_stats().verify_mismatch == 3u, "verify catches GPU readback corruption");
        test_reset_state(true);
    }
    // 13. Strict JSON parser regression test (standalone + nested inside probe.json wrapper)
    {
        auto parse_ws = [](const std::string& s, size_t& i) {
            while (i < s.size() && (s[i] == ' ' || s[i] == '\t' || s[i] == '\r' || s[i] == '\n')) ++i;
        };
        auto parse_str = [&](const std::string& s, size_t& i) -> bool {
            if (i >= s.size() || s[i] != '"') return false;
            ++i;
            while (i < s.size()) {
                char c = s[i++];
                if (c == '\\') { if (i >= s.size()) return false; ++i; }
                else if (c == '"') return true;
            }
            return false;
        };
        struct JsonParser {
            const std::string& s;
            size_t i = 0u;
            std::function<bool(size_t&)> str_fn;
            void ws() { while (i < s.size() && (s[i] == ' ' || s[i] == '\t' || s[i] == '\r' || s[i] == '\n')) ++i; }
            bool parse_val() {
                ws();
                if (i >= s.size()) return false;
                char c = s[i];
                if (c == '{') return parse_obj();
                if (c == '"') return str_fn(i);
                if (s.compare(i, 4, "true") == 0) { i += 4; return true; }
                if (s.compare(i, 5, "false") == 0) { i += 5; return true; }
                if (s.compare(i, 4, "null") == 0) { i += 4; return true; }
                if (c == '-' || (c >= '0' && c <= '9')) {
                    if (c == '-') ++i;
                    size_t start = i;
                    while (i < s.size() && s[i] >= '0' && s[i] <= '9') ++i;
                    return i > start;
                }
                return false;
            }
            bool parse_obj() {
                ws();
                if (i >= s.size() || s[i] != '{') return false;
                ++i;
                ws();
                if (i < s.size() && s[i] == '}') { ++i; return true; }
                while (true) {
                    ws();
                    if (!str_fn(i)) return false;
                    ws();
                    if (i >= s.size() || s[i] != ':') return false;
                    ++i;
                    if (!parse_val()) return false;
                    ws();
                    if (i >= s.size()) return false;
                    if (s[i] == '}') { ++i; return true; }
                    if (s[i] != ',') return false;
                    ++i;
                }
            }
        };

        char jbuf[4096] = {};
        size_t jpos = 0u;
        append_opt_particle_vb_stream_json(jbuf, sizeof(jbuf), &jpos);
        const std::string js(jbuf, jpos);
        check(!js.empty() && js.front() == '{' && js.back() == '}', "JSON output wrapped in { ... }");
        JsonParser p1{ js, 0u, [&](size_t& idx) { return parse_str(js, idx); } };
        const bool ok1 = p1.parse_obj();
        p1.ws();
        check(ok1 && p1.i == js.size(), "JSON standalone object parses strictly");

        const std::string wrapped = std::string("{\"opt_modules\": {\"particle_vb_stream\": ") + js + "}}";
        JsonParser p2{ wrapped, 0u, [&](size_t& idx) { return parse_str(wrapped, idx); } };
        const bool ok2 = p2.parse_obj();
        p2.ws();
        check(ok2 && p2.i == wrapped.size(), "JSON nested inside probe.json wrapper parses strictly");

        check(js.find("\"flushes_streamed\"") != std::string::npos &&
              js.find("\"verify_mismatch\"") != std::string::npos &&
              js.find("\"replay_aborted_segments\"") != std::string::npos &&
              js.find("\"replay_dropped_draws\"") != std::string::npos &&
              js.find("\"circuit_broken\"") != std::string::npos,
              "JSON telemetry contains hit/fallback/verify/circuit fields");

        // Truncated buffer guard
        char tiny[2] = {};
        size_t tpos = 1u;
        append_opt_particle_vb_stream_json(tiny, sizeof(tiny), &tpos);
        check(tpos == 1u, "JSON full-buffer guard is safe no-op");
    }
    // 14. ScopeExit dangling batch_state regression (PAGE_NOACCESS page proves zero touch!)
    {
        MockEngine eng;
        auto b = setup_mock_engine(eng);
        test_reset_state(true);
        test_configure(b, true, 1024u * 1024u, true, mock_orig_flush, mock_orig_direct, mock_orig_ribbon);

        void* page = VirtualAlloc(nullptr, 4096u, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        check(page != nullptr, "VirtualAlloc batch_state page succeeded");
        if (page != nullptr) {
            std::memcpy(page, eng.batch_state, 64u);
            test_enter_render_particles();
            populate_flush(eng, 7u, 40u, 5u, 2u);
            test_invoke_flush_particle_batch(page, eng.renderer, eng.tex_group);
            // Simulate stack frame return: make batch_state PAGE_NOACCESS before ScopeExit replay!
            DWORD old_prot = 0u;
            check(VirtualProtect(page, 4096u, PAGE_NOACCESS, &old_prot) != FALSE, "protect batch_state PAGE_NOACCESS");
            test_exit_render_particles();
            const auto s = get_opt_particle_vb_stream_stats();
            check(s.draws_recorded == 3u && s.draws_replayed == 3u && s.verify_ok == 3u && s.verify_mismatch == 0u,
                  "ScopeExit replay completes with zero access to dangling batch_state");
            VirtualFree(page, 0u, MEM_RELEASE);
        }
        test_reset_state(true);
    }
    // 15. Pre-record replay prerequisite check prevents silent draw drop & drains prior pending draws!
    {
        MockEngine eng;
        auto b = setup_mock_engine(eng);
        test_reset_state(true);
        test_configure(b, true, 1024u * 1024u, false, mock_orig_flush, mock_orig_direct, mock_orig_ribbon);
        test_enter_render_particles();
        // Flush 1 succeeds and stays queued
        populate_flush(eng, 1u);
        test_invoke_flush_particle_batch(eng.batch_state, eng.renderer, eng.tex_group);
        // Null out cb_world before flush 2 -> MUST drain flush 1 first, then fallback flush 2 to orig_flush!
        eng.p_cb_world = nullptr;
        populate_flush(eng, 2u);
        test_invoke_flush_particle_batch(eng.batch_state, eng.renderer, eng.tex_group);
        // Restore cb_world and test p_quad_vb == nullptr
        eng.p_cb_world = eng.cb_world;
        populate_flush(eng, 3u);
        test_invoke_flush_particle_batch(eng.batch_state, eng.renderer, eng.tex_group);
        eng.p_quad_vb = nullptr;
        populate_flush(eng, 4u);
        test_invoke_flush_particle_batch(eng.batch_state, eng.renderer, eng.tex_group);
        test_exit_render_particles();

        const auto s = get_opt_particle_vb_stream_stats();
        check(s.draws_recorded == 6u && s.draws_replayed == 6u && s.replay_dropped_draws == 0u,
              "no draws dropped when replay prerequisites become null");
        check(eng.orig_flush_calls == 2u && s.fallback_bad_state == 2u,
              "missing cb_world/quad_vb cleanly falls back to orig_flush");
        std::vector<EventKind> seq;
        for (const auto& e : eng.events) {
            if (e.kind == EventKind::DrawInst || e.kind == EventKind::OrigFlush) seq.push_back(e.kind);
        }
        const bool order_ok = (seq.size() == 8u) &&
            seq[0] == EventKind::DrawInst && seq[1] == EventKind::DrawInst && seq[2] == EventKind::DrawInst &&
            seq[3] == EventKind::OrigFlush &&
            seq[4] == EventKind::DrawInst && seq[5] == EventKind::DrawInst && seq[6] == EventKind::DrawInst &&
            seq[7] == EventKind::OrigFlush;
        check(order_ok, "fallback drain preserves exact order relative to orig_flush");
        test_reset_state(true);
    }
    // 16. Mid-scope fallback drain on foreign dispatch & bad world_mats
    {
        MockEngine eng;
        auto b = setup_mock_engine(eng);
        test_reset_state(true);
        test_configure(b, true, 1024u * 1024u, false, mock_orig_flush, mock_orig_direct, mock_orig_ribbon);
        test_enter_render_particles();
        populate_flush(eng, 1u);
        test_invoke_flush_particle_batch(eng.batch_state, eng.renderer, eng.tex_group);
        eng.slot_draw = reinterpret_cast<void*>(0xBAD0u);
        populate_flush(eng, 2u);
        test_invoke_flush_particle_batch(eng.batch_state, eng.renderer, eng.tex_group);
        test_exit_render_particles();
        const auto s = get_opt_particle_vb_stream_stats();
        check(s.draws_replayed == 3u && eng.orig_flush_calls == 1u && s.fallback_foreign_dispatch == 1u,
              "foreign dispatch mid-scope drains pending draws before fallback");
        test_reset_state(true);
    }
}

void test_real_v462_signatures() {
    const wchar_t* candidates[] = {
        L"D:\\SteamLibrary\\steamapps\\common\\Stellaris_4.6.2\\stellaris.exe",
        L"C:\\Program Files (x86)\\Steam\\steamapps\\common\\Stellaris\\stellaris.exe",
    };
    HANDLE fh = INVALID_HANDLE_VALUE;
    for (const wchar_t* p : candidates) {
        fh = CreateFileW(p, GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (fh != INVALID_HANDLE_VALUE) break;
    }
    if (fh == INVALID_HANDLE_VALUE) {
        std::printf("[SKIP] real v4.6.2 binary not present\n");
        return;
    }
    LARGE_INTEGER fsz{};
    GetFileSizeEx(fh, &fsz);
    std::vector<uint8_t> img(static_cast<size_t>(fsz.QuadPart));
    DWORD got = 0u;
    ReadFile(fh, img.data(), static_cast<DWORD>(img.size()), &got, nullptr);
    CloseHandle(fh);

    auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(img.data());
    auto* nt  = reinterpret_cast<const IMAGE_NT_HEADERS64*>(img.data() + dos->e_lfanew);
    if (nt->FileHeader.TimeDateStamp != 0x6b12a621u || nt->OptionalHeader.SizeOfImage != 0x03a68000u) {
        std::printf("[SKIP] binary header mismatch\n");
        return;
    }
    auto rva_to_ptr = [&](uint32_t rva) -> const uint8_t* {
        const auto* sec = IMAGE_FIRST_SECTION(nt);
        for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
            if (rva >= sec[i].VirtualAddress && rva < sec[i].VirtualAddress + sec[i].SizeOfRawData) {
                return img.data() + sec[i].PointerToRawData + (rva - sec[i].VirtualAddress);
            }
        }
        return nullptr;
    };
    struct SigCheck { const char* name; uint32_t rva; const uint8_t* sig; };
    const SigCheck checks[] = {
        { "RenderParticles",         v462_rva::kRenderParticles,         v462_rva::kSigRenderParticles },
        { "FlushParticleBatch",      v462_rva::kFlushParticleBatch,      v462_rva::kSigFlushParticleBatch },
        { "DrawParticleDirect",      v462_rva::kDrawParticleDirect,      v462_rva::kSigDrawParticleDirect },
        { "DrawParticleRibbons",     v462_rva::kDrawParticleRibbons,     v462_rva::kSigDrawParticleRibbons },
        { "AppendToBatch",           v462_rva::kAppendToBatch,           v462_rva::kSigAppendToBatch },
        { "GfxEnsureCtxReady",       v462_rva::kGfxEnsureCtxReady,       v462_rva::kSigEnsureCtxReady },
        { "BuildParticleQuads",      v462_rva::kBuildParticleQuads,      v462_rva::kSigBuildParticleQuads },
        { "UsesParticleObjScale",    v462_rva::kUsesParticleObjScale,    v462_rva::kSigUsesParticleObjScale },
        { "CheckParticleBatchFlush", v462_rva::kCheckParticleBatchFlush, v462_rva::kSigCheckParticleBatchFlush },
    };
    for (const auto& c : checks) {
        const uint8_t* ptr = rva_to_ptr(c.rva);
        check(ptr != nullptr && std::memcmp(ptr, c.sig, 12u) == 0, c.name);
    }
    const uint8_t* batch_cfg = rva_to_ptr(v462_rva::kGlobalCanNoOverwrite);
    check(batch_cfg != nullptr && batch_cfg[0] == 1u && batch_cfg[1] == 1u,
          "v4.6.2 batching globals (0x02a42690..0x02a42691) default to 1");
    // Verify DX11 table2 DrawIndexedInstanced store (0x01e9fc79: lea rax, [rip+disp] -> 0x01eb58f0)
    const uint8_t* lea_ptr = rva_to_ptr(0x01e9fc79u);
    check(lea_ptr != nullptr && lea_ptr[0] == 0x48 && lea_ptr[1] == 0x8d && lea_ptr[2] == 0x05, "table2 lea rax opcode");
    if (lea_ptr != nullptr) {
        int32_t disp = 0;
        std::memcpy(&disp, lea_ptr + 3, sizeof(disp));
        const uint32_t target = static_cast<uint32_t>(0x01e9fc79u + 7u + disp);
        check(target == v462_rva::kGfxDrawIndexedInst, "kGfxDrawIndexedInst matches DX11 table2 (0x01eb58f0)");
    }
}

void test_segmented_cb_ring_and_coalescing() {
    // A new immediate-context proxy for the same device must own the next CB range.
    {
        MockEngine eng;
        auto b = setup_mock_engine(eng);
        MockContext proxy{};
        proxy.vtbl = &kMockCtxVtbl;
        test_reset_state(true);
        test_configure(b, true, 4u * 1024u * 1024u, false, mock_orig_flush, mock_orig_direct, mock_orig_ribbon);
        test_configure_seg(true, 2u * 1024u * 1024u, false);
        auto run_frame = [&]() {
            test_enter_render_particles();
            populate_flush(eng, 0u, 40u, 5u, 2u);
            test_invoke_flush_particle_batch(eng.batch_state, eng.renderer, eng.tex_group);
            test_exit_render_particles();
        };
        run_frame();
        check(eng.ctx.ref_count == 2u, "first context owns queried interface");
        put_field<uintptr_t>(eng.gfx_ctx, SGfxContextLayout::kD3dDeviceContextOffset, reinterpret_cast<uintptr_t>(&proxy));
        run_frame();
        check(eng.ctx.ref_count == 1u && proxy.ref_count == 2u, "same-device context switch must refresh QI");
        check(proxy.cb_map_discard_calls > 0u, "new context receives CB upload");
        test_reset_state(true);
        check(proxy.ref_count == 1u, "proxy reference released");
    }
    // 1. Segmented CB ring eliminates per-draw GfxUpdateCB/GfxSetCB/GfxSetVB1 & preserves exact bytes/order
    {
        MockEngine eng;
        auto b = setup_mock_engine(eng);
        MockBuffer sentinel_pm{}; sentinel_pm.vtbl = &kMockBufVtbl;
        MockBuffer sentinel_wm{}; sentinel_wm.vtbl = &kMockBufVtbl;
        eng.ctx.vs_cb_buf[d3d_const::kCbSlotParams]    = &sentinel_pm; mock_buf_addref(&sentinel_pm);
        eng.ctx.vs_cb_buf[d3d_const::kCbSlotWorldMats] = &sentinel_wm; mock_buf_addref(&sentinel_wm);

        test_reset_state(true);
        test_configure(b, true, 4u * 1024u * 1024u, true, mock_orig_flush, mock_orig_direct, mock_orig_ribbon);
        test_configure_seg(true, 2u * 1024u * 1024u, true);

        constexpr uint32_t kFlushes = 80u;
        test_enter_render_particles();
        for (uint32_t f = 0u; f < kFlushes; ++f) {
            populate_flush(eng, f, 40u, 5u, 2u);
            test_invoke_flush_particle_batch(eng.batch_state, eng.renderer, eng.tex_group);
        }
        test_exit_render_particles();

        const auto s = get_opt_particle_vb_stream_stats();
        check(s.seg_submit_enabled && s.seg_verify_enabled, "seg submit + verify enabled");
        check(s.draws_recorded == kFlushes * 3u && s.draws_replayed == kFlushes * 3u, "seg distinct draws 1:1");
        check(s.instances_recorded == kFlushes * 15u && s.instances_replayed == kFlushes * 15u, "seg instances conserved");
        check(s.seg_cb_map_discard == 1u && s.seg_cb_unmap == 1u, "single CB ring Map(DISCARD) + Unmap for 240 draws");
        check(eng.legacy_update_cb_calls == 0u && eng.legacy_set_cb_calls == 0u, "zero legacy GfxUpdateCB / GfxSetCB calls");
        check(eng.legacy_set_vb1_calls == 0u, "zero legacy GfxSetVB(slot 1) calls");
        check(eng.ensure_ctx_calls == 1u, "GfxEnsureContextReady called exactly once when lazy_flush_flag==0");
        check(s.seg_direct_draws == kFlushes * 3u, "all draws issued via direct COM DrawIndexedInstanced");
        check(s.seg_verify_ok > 0u && s.seg_verify_mismatch == 0u, "seg CB readback & slot verify 0 mismatches");
        check(s.verify_ok == kFlushes * 3u && s.verify_mismatch == 0u, "VB readback verify 0 mismatches");
        // VS slots 2 & 3 restored cleanly with balanced refcounts
        check(eng.ctx.vs_cb_buf[d3d_const::kCbSlotParams] == &sentinel_pm, "VS slot 2 restored");
        check(eng.ctx.vs_cb_buf[d3d_const::kCbSlotWorldMats] == &sentinel_wm, "VS slot 3 restored");
        check(sentinel_pm.ref_count == 2u && sentinel_wm.ref_count == 2u, "VS CB slot refcount balanced");

        // Verify byte-exact vertex, world matrix, zero-padded tail, and param payloads
        size_t draw_idx = 0u;
        for (const auto& e : eng.events) {
            if (e.kind != EventKind::DrawInst) continue;
            const uint32_t f = static_cast<uint32_t>(draw_idx / 3u);
            const int i = static_cast<int>(draw_idx % 3u);
            check(e.inst_count == 5u && e.vb_stride == 40u, "seg draw inst_count/stride exact");
            check(e.wm_snapshot.size() >= 32u && e.wm_snapshot[0] == static_cast<float>(f * 100u), "seg wm payload exact");
            check(e.params[0] == 1.0f + i && e.params[4] == 1.5f && e.params[5] == 2.5f, "seg params payload exact");
            bool bytes_ok = (e.vb_snapshot.size() == 200u);
            for (uint32_t k = 0u; bytes_ok && k < 200u; ++k) {
                if (e.vb_snapshot[k] != static_cast<uint8_t>((f * 31u + i * 7u + k * 13u) & 0xFFu)) {
                    bytes_ok = false;
                }
            }
            check(bytes_ok, "seg vertex bytes bit-exact");
            ++draw_idx;
        }
        check(draw_idx == kFlushes * 3u, "seg exact draw event count");
        // Release sentinel refs cleanly
        mock_buf_release(&sentinel_pm);
        mock_buf_release(&sentinel_wm);
        eng.ctx.vs_cb_buf[d3d_const::kCbSlotParams] = nullptr;
        eng.ctx.vs_cb_buf[d3d_const::kCbSlotWorldMats] = nullptr;
        test_reset_state(true);
        check(g_live_buffers.empty(), "seg ring + staging released cleanly");
    }

    // 2. Exact contiguous same-state coalescing + wm dedup across flushes
    {
        MockEngine eng;
        auto b = setup_mock_engine(eng);
        // Make all 3 buckets share identical mat_idx=0, tex_key=10, params={1,2,3,4}
        eng.mat_indices[0] = 0; eng.mat_indices[1] = 0; eng.mat_indices[2] = 0;
        for (int i = 0; i < 3; ++i) {
            uint8_t* ent = eng.tex_entries + static_cast<size_t>(i) * d3d_const::kTexEntryBytes;
            const int32_t key = 10;
            std::memcpy(ent, &key, sizeof(key));
            const float pf[4] = { 1.0f, 2.0f, 3.0f, 4.0f };
            std::memcpy(ent + 4, pf, sizeof(pf));
        }
        test_reset_state(true);
        test_configure(b, true, 4u * 1024u * 1024u, true, mock_orig_flush, mock_orig_direct, mock_orig_ribbon);
        test_configure_seg(true, 1024u * 1024u, true);

        test_enter_render_particles();
        for (uint32_t f = 0u; f < 4u; ++f) {
            populate_flush(eng, 42u, 40u, 5u, 2u); // identical world_mats across 4 flushes!
            test_invoke_flush_particle_batch(eng.batch_state, eng.renderer, eng.tex_group);
        }
        test_exit_render_particles();

        const auto s = get_opt_particle_vb_stream_stats();
        check(s.draws_recorded == 12u, "coalesce recorded 12 buckets");
        check(s.draws_replayed == 1u && s.seg_draws_coalesced == 11u, "12 identical contiguous buckets coalesced to 1 draw");
        check(s.instances_recorded == 60u && s.instances_replayed == 60u, "coalesced instance count conserved (60==60)");
        check(s.verify_ok == 1u && s.verify_mismatch == 0u, "coalesced incremental FNV-1a VB readback matches");
        check(s.seg_cb_wm_slices == 1u && s.seg_cb_param_slices == 1u, "only 1 wm + 1 param CB slice uploaded");
        check(eng.get_tex_calls == 1u && eng.set_tex_calls == 1u, "only 1 tex lookup and 1 set_texture call");
        test_reset_state(true);
    }

    // 3. Sub-segment CB ring rollover with zero dropped draws
    {
        MockEngine eng;
        auto b = setup_mock_engine(eng);
        test_reset_state(true);
        test_configure(b, true, 4u * 1024u * 1024u, false, mock_orig_flush, mock_orig_direct, mock_orig_ribbon);
        test_configure_seg(true, 2048u, false); // fits ~4 unique (wm+param) pairs per sub-segment!

        test_enter_render_particles();
        for (uint32_t f = 0u; f < 10u; ++f) {
            populate_flush(eng, f, 40u, 5u, 2u);
            test_invoke_flush_particle_batch(eng.batch_state, eng.renderer, eng.tex_group);
        }
        test_exit_render_particles();

        const auto s = get_opt_particle_vb_stream_stats();
        check(s.seg_cb_subsegments >= 4u, "tiny CB ring splits cleanly into multiple sub-segments");
        check(s.seg_cb_map_discard == s.seg_cb_subsegments && s.seg_cb_unmap == s.seg_cb_subsegments, "balanced CB ring Map/Unmap");
        check(s.draws_replayed == 30u && s.instances_replayed == 150u, "zero dropped draws/instances across CB rollovers");
        test_reset_state(true);
    }

    // 4. Fallback paths: ConstantBufferOffsetting==0, zero index_count, CB Map fail, QI fail
    {
        MockEngine eng;
        auto b = setup_mock_engine(eng);
        eng.dev.cb_offsetting = false;
        test_reset_state(true);
        test_configure(b, true, 1024u * 1024u, false, mock_orig_flush, mock_orig_direct, mock_orig_ribbon);
        test_configure_seg(true, 1024u * 1024u, false);
        test_enter_render_particles();
        populate_flush(eng, 1u);
        test_invoke_flush_particle_batch(eng.batch_state, eng.renderer, eng.tex_group);
        test_exit_render_particles();
        const auto s = get_opt_particle_vb_stream_stats();
        check(s.seg_fb_no_cb_offsetting == 1u && s.draws_replayed == 3u && eng.legacy_update_cb_calls > 0u,
              "no CB offsetting cleanly falls back to RC path");
        test_reset_state(true);
    }
    {
        MockEngine eng;
        auto b = setup_mock_engine(eng);
        eng.ctx.qi_ctx1_ok = false;
        test_reset_state(true);
        test_configure(b, true, 1024u * 1024u, false, mock_orig_flush, mock_orig_direct, mock_orig_ribbon);
        test_configure_seg(true, 1024u * 1024u, false);
        test_enter_render_particles();
        populate_flush(eng, 1u);
        test_invoke_flush_particle_batch(eng.batch_state, eng.renderer, eng.tex_group);
        test_exit_render_particles();
        const auto s = get_opt_particle_vb_stream_stats();
        check(s.seg_fb_no_cb_offsetting == 1u && s.draws_replayed == 3u, "QI(Context1) fail cleanly falls back");
        test_reset_state(true);
    }
    {
        MockEngine eng;
        auto b = setup_mock_engine(eng);
        put_field<uint32_t>(eng.gfx_ctx, SGfxContextLayout::kDefaultIndexCountOffset, 0u);
        test_reset_state(true);
        test_configure(b, true, 1024u * 1024u, false, mock_orig_flush, mock_orig_direct, mock_orig_ribbon);
        test_configure_seg(true, 1024u * 1024u, false);
        test_enter_render_particles();
        populate_flush(eng, 1u);
        test_invoke_flush_particle_batch(eng.batch_state, eng.renderer, eng.tex_group);
        test_exit_render_particles();
        const auto s = get_opt_particle_vb_stream_stats();
        check(s.seg_fb_zero_index_count == 1u && s.seg_direct_draws == 0u && s.draws_replayed == 3u,
              "zero default_index_count falls back to snap.draw_indexed_inst");
        test_reset_state(true);
    }
    {
        MockEngine eng;
        auto b = setup_mock_engine(eng);
        eng.ctx.fail_cb_map = true;
        test_reset_state(true);
        test_configure(b, true, 1024u * 1024u, false, mock_orig_flush, mock_orig_direct, mock_orig_ribbon);
        test_configure_seg(true, 1024u * 1024u, false);
        test_enter_render_particles();
        populate_flush(eng, 1u);
        test_invoke_flush_particle_batch(eng.batch_state, eng.renderer, eng.tex_group);
        test_exit_render_particles();
        const auto s = get_opt_particle_vb_stream_stats();
        check(s.seg_fb_cb_map_failed == 1u && s.draws_replayed == 3u && s.instances_replayed == 15u,
              "CB ring Map fail cleanly drains via legacy tail");
        test_reset_state(true);
    }
    // 5. Segmented JSON keys check
    {
        char jbuf[4096] = {};
        size_t jpos = 0u;
        append_opt_particle_vb_stream_json(jbuf, sizeof(jbuf), &jpos);
        const std::string js(jbuf, jpos);
        check(js.find("\"seg_submit\"") != std::string::npos &&
              js.find("\"seg_cb_map_discard\"") != std::string::npos &&
              js.find("\"seg_draws_coalesced\"") != std::string::npos &&
              js.find("\"instances_recorded\"") != std::string::npos &&
              js.find("\"seg_verify_mismatch\"") != std::string::npos,
              "JSON contains segmented telemetry fields");
    }
}

static uint32_t g_orig_append_calls = 0u;
static int32_t  g_orig_append_last_count = 0;
static const void* g_orig_append_last_ptr = nullptr;
static void mock_orig_append(const void* entries, int32_t count) {
    ++g_orig_append_calls;
    g_orig_append_last_ptr   = entries;
    g_orig_append_last_count = count;
}

void test_phase2_fast_prep_and_fast_append() {
    // 1. Fast-Prep: direct-to-CB-ring, CompactDraw 48B, cycling wm/pm/tex cache hits, scope resolve == 1
    {
        MockEngine eng;
        auto b = setup_mock_engine(eng);
        MockBuffer sentinel_pm{}; sentinel_pm.vtbl = &kMockBufVtbl;
        MockBuffer sentinel_wm{}; sentinel_wm.vtbl = &kMockBufVtbl;
        eng.ctx.vs_cb_buf[d3d_const::kCbSlotParams]    = &sentinel_pm; mock_buf_addref(&sentinel_pm);
        eng.ctx.vs_cb_buf[d3d_const::kCbSlotWorldMats] = &sentinel_wm; mock_buf_addref(&sentinel_wm);

        test_reset_state(true);
        test_configure(b, true, 4u * 1024u * 1024u, true, mock_orig_flush, mock_orig_direct, mock_orig_ribbon);
        test_configure_seg(true, 1024u * 1024u, true);
        test_configure_phase2(true, false, false, nullptr);

        constexpr uint32_t kFlushes = 60u;
        test_enter_render_particles();
        for (uint32_t f = 0u; f < kFlushes; ++f) {
            // Cycle 4 distinct world-matrix sets (A, B, C, D) -> 16-slot cache hits after first 4!
            populate_flush(eng, f & 3u, 40u, 5u, 2u);
            test_invoke_flush_particle_batch(eng.batch_state, eng.renderer, eng.tex_group);
        }
        test_exit_render_particles();

        const auto s = get_opt_particle_vb_stream_stats();
        check(s.fast_prep_enabled && s.fp_compact_draws == kFlushes * 3u, "fast_prep recorded & replayed CompactDraws");
        check(s.fp_scope_resolves == 1u, "fast_prep resolves dispatch/handles once per scope");
        check(s.fp_ctx_switches == 0u, "no spurious context switch on stable context");
        check(s.fp_cb_direct_maps == 1u && s.fp_cb_direct_unmaps == 1u, "single direct CB ring Map/Unmap");
        check(s.fp_wm_cache_misses == 4u && s.fp_wm_cache_hits == kFlushes - 4u, "16-slot wm cache hits cycling A/B/C/D");
        check(s.fp_pm_cache_misses == 3u && s.fp_pm_cache_hits == (kFlushes * 3u) - 3u, "64-slot pm cache hits cycling 3 buckets");
        check(s.fp_tex_cache_misses == 3u && s.fp_tex_cache_hits == (kFlushes * 3u) - 3u, "64-slot tex cache hits cycling 3 buckets");
        check(eng.get_tex_calls == 3u, "only 3 actual get_tex_by_key calls for 180 draws");
        check(eng.legacy_update_cb_calls == 0u && eng.legacy_set_cb_calls == 0u && eng.legacy_set_vb1_calls == 0u,
              "zero legacy CB/VB1 calls in fast_prep");
        check(s.instances_recorded == kFlushes * 15u && s.instances_replayed == kFlushes * 15u, "fast_prep instance conservation");
        check(s.verify_ok == kFlushes * 3u && s.verify_mismatch == 0u, "fast_prep VB readback exact");
        check(s.seg_verify_ok > 0u && s.seg_verify_mismatch == 0u, "fast_prep VS slot verify exact");
        check(eng.ctx.vs_cb_buf[d3d_const::kCbSlotParams] == &sentinel_pm && sentinel_pm.ref_count == 2u, "fast_prep VS slot 2 restored");
        check(eng.ctx.vs_cb_buf[d3d_const::kCbSlotWorldMats] == &sentinel_wm && sentinel_wm.ref_count == 2u, "fast_prep VS slot 3 restored");

        // Check exact byte/wm/param payloads on every draw
        size_t di = 0u;
        for (const auto& e : eng.events) {
            if (e.kind != EventKind::DrawInst) continue;
            const uint32_t f = static_cast<uint32_t>(di / 3u);
            const int i = static_cast<int>(di % 3u);
            check(e.wm_snapshot.size() >= 32u && e.wm_snapshot[0] == static_cast<float>((f & 3u) * 100u), "fast_prep wm exact");
            check(e.params[0] == 1.0f + i && e.params[4] == 1.5f && e.params[5] == 2.5f, "fast_prep params exact");
            ++di;
        }
        check(di == kFlushes * 3u, "fast_prep exact draw event count");

        mock_buf_release(&sentinel_pm);
        mock_buf_release(&sentinel_wm);
        eng.ctx.vs_cb_buf[d3d_const::kCbSlotParams] = nullptr;
        eng.ctx.vs_cb_buf[d3d_const::kCbSlotWorldMats] = nullptr;
        test_reset_state(true);
        check(g_live_buffers.empty(), "fast_prep zero leaked COM buffers");
    }

    // 2. Fast-Prep mid-scope same-device immediate-context proxy switch safety!
    {
        MockEngine eng;
        auto b = setup_mock_engine(eng);
        MockContext proxy{};
        proxy.vtbl = &kMockCtxVtbl;
        test_reset_state(true);
        test_configure(b, true, 4u * 1024u * 1024u, false, mock_orig_flush, mock_orig_direct, mock_orig_ribbon);
        test_configure_seg(true, 1024u * 1024u, true);
        test_configure_phase2(true, false, false, nullptr);

        test_enter_render_particles();
        populate_flush(eng, 1u);
        test_invoke_flush_particle_batch(eng.batch_state, eng.renderer, eng.tex_group);
        // Switch SGfxContext::d3d_device_context mid-scope to same-device proxy!
        put_field<uintptr_t>(eng.gfx_ctx, SGfxContextLayout::kD3dDeviceContextOffset, reinterpret_cast<uintptr_t>(&proxy));
        populate_flush(eng, 2u);
        test_invoke_flush_particle_batch(eng.batch_state, eng.renderer, eng.tex_group);
        test_exit_render_particles();

        const auto s = get_opt_particle_vb_stream_stats();
        check(s.fp_ctx_switches == 1u && s.fp_scope_resolves == 2u, "fast_prep detects mid-scope proxy switch");
        check(eng.ctx.ref_count == 1u && proxy.ref_count == 2u, "fast_prep releases old QI and acquires proxy QI");
        check(eng.ctx.direct_draw_calls == 3u && proxy.direct_draw_calls == 3u, "old draws drained on old ctx, new draws on proxy");
        check(proxy.cb_map_discard_calls == 1u, "proxy receives new CB ring upload");
        check(s.seg_verify_mismatch == 0u, "proxy switch seg verify 0 mismatches");
        test_reset_state(true);
        check(proxy.ref_count == 1u, "proxy ref released cleanly");
    }

    // 3. Fast-Prep CB ring rollover + contiguous integer-ID coalescing + CB Map fail fallback
    {
        MockEngine eng;
        auto b = setup_mock_engine(eng);
        test_reset_state(true);
        test_configure(b, true, 4u * 1024u * 1024u, false, mock_orig_flush, mock_orig_direct, mock_orig_ribbon);
        test_configure_seg(true, 2048u, false); // tiny CB ring -> triggers rollovers
        test_configure_phase2(true, false, false, nullptr);

        test_enter_render_particles();
        for (uint32_t f = 0u; f < 10u; ++f) {
            populate_flush(eng, f, 40u, 5u, 2u);
            test_invoke_flush_particle_batch(eng.batch_state, eng.renderer, eng.tex_group);
        }
        test_exit_render_particles();
        const auto s = get_opt_particle_vb_stream_stats();
        check(s.fp_cb_rollovers >= 2u && s.draws_replayed == 30u && s.instances_replayed == 150u,
              "fast_prep CB rollover preserves all 30 draws / 150 instances");
        test_reset_state(true);
    }
    {
        MockEngine eng;
        auto b = setup_mock_engine(eng);
        eng.mat_indices[0] = 0; eng.mat_indices[1] = 0; eng.mat_indices[2] = 0;
        for (int i = 0; i < 3; ++i) {
            uint8_t* ent = eng.tex_entries + static_cast<size_t>(i) * d3d_const::kTexEntryBytes;
            const int32_t key = 10;
            std::memcpy(ent, &key, sizeof(key));
            const float pf[4] = { 1.0f, 2.0f, 3.0f, 4.0f };
            std::memcpy(ent + 4, pf, sizeof(pf));
        }
        test_reset_state(true);
        test_configure(b, true, 4u * 1024u * 1024u, true, mock_orig_flush, mock_orig_direct, mock_orig_ribbon);
        test_configure_seg(true, 1024u * 1024u, true);
        test_configure_phase2(true, false, false, nullptr);
        test_enter_render_particles();
        for (uint32_t f = 0u; f < 4u; ++f) {
            populate_flush(eng, 9u, 40u, 5u, 2u);
            test_invoke_flush_particle_batch(eng.batch_state, eng.renderer, eng.tex_group);
        }
        test_exit_render_particles();
        const auto s = get_opt_particle_vb_stream_stats();
        check(s.draws_recorded == 12u && s.draws_replayed == 1u && s.seg_draws_coalesced == 11u &&
              s.instances_recorded == 60u && s.instances_replayed == 60u && s.verify_ok == 1u && s.verify_mismatch == 0u,
              "fast_prep integer-ID coalescing 12->1 with exact FNV-1a verify");
        test_reset_state(true);
    }
    {
        MockEngine eng;
        auto b = setup_mock_engine(eng);
        eng.ctx.fail_cb_map = true;
        test_reset_state(true);
        test_configure(b, true, 1024u * 1024u, false, mock_orig_flush, mock_orig_direct, mock_orig_ribbon);
        test_configure_seg(true, 1024u * 1024u, false);
        test_configure_phase2(true, false, false, nullptr);
        test_enter_render_particles();
        populate_flush(eng, 1u);
        test_invoke_flush_particle_batch(eng.batch_state, eng.renderer, eng.tex_group);
        test_exit_render_particles();
        const auto s = get_opt_particle_vb_stream_stats();
        check(s.fp_fb_cb_map_failed == 1u && s.draws_replayed == 3u && s.instances_replayed == 15u,
              "fast_prep CB Map fail cleanly falls back with zero dropped draws");
        test_reset_state(true);
    }

    // 4. SSE2 IEEE-754 mat4_eq & single-pass copy+stamp across all strides
    {
        float a[16] = {}, bmat[16] = {};
        for (int i = 0; i < 16; ++i) { a[i] = bmat[i] = static_cast<float>(i) * 0.5f; }
        check(test_sse2_mat4_eq(a, bmat), "sse2_mat4_eq equal");
        bmat[0] = -0.0f; a[0] = 0.0f;
        check(test_sse2_mat4_eq(a, bmat), "sse2_mat4_eq +0.0 == -0.0");
        for (int i = 0; i < 16; ++i) {
            float t[16]; std::memcpy(t, a, sizeof(t));
            t[i] += 1.0f;
            check(!test_sse2_mat4_eq(a, t), "sse2_mat4_eq detects single lane diff");
        }
        float n[16]; std::memcpy(n, a, sizeof(n));
        n[7] = std::numeric_limits<float>::quiet_NaN();
        check(!test_sse2_mat4_eq(n, n), "sse2_mat4_eq NaN != NaN");

        const uint32_t strides[] = { 32u, 36u, 40u, 44u, 48u, 52u, 56u, 60u, 64u, 72u };
        for (uint32_t st : strides) {
            std::vector<uint8_t> src(7u * st), got(7u * st, 0xCCu), exp(7u * st, 0xDDu);
            for (size_t k = 0; k < src.size(); ++k) src[k] = static_cast<uint8_t>((k * 37u + st) & 0xFFu);
            const uint8_t wm = static_cast<uint8_t>((st + 3u) & 0x3Fu);
            test_copy_and_stamp_wm(got.data(), src.data(), 7u, st, wm);
            std::memcpy(exp.data(), src.data(), src.size());
            for (uint32_t p = 0u; p < 7u; ++p) exp[p * st + 0x1eu] = wm;
            check(std::memcmp(got.data(), exp.data(), src.size()) == 0, "sse2_copy_and_stamp_wm byte-exact");
            // Cover an odd tail and a paired copy at different misalignments.
            for (uint32_t instances : {1u, 2u, 7u}) {
                std::vector<uint8_t> in(instances * st + 5u, 0x6du);
                std::vector<uint8_t> out(instances * st + 9u, 0xceu);
                auto expected = out;
                std::memcpy(in.data() + 1, src.data(), instances * st);
                std::memcpy(expected.data() + 3, src.data(), instances * st);
                for (uint32_t i = 0; i < instances; ++i) expected[3u + i * st + 0x1eu] = wm;
                test_copy_and_stamp_wm(out.data() + 3, in.data() + 1, instances, st, wm);
                check(out == expected, "unaligned instance copy preserves guard bytes and attributes");
            }
        }
    }

    // 5. Full fast_append_to_batch path + wm reuse/push + growth tail fallback + verify
    {
        MockEngine eng;
        auto b = setup_mock_engine(eng);
        std::vector<uint8_t> bkt_buf[3];
        for (int i = 0; i < 3; ++i) {
            bkt_buf[i].assign(0x20000u, 0u);
            uint8_t* bkt = eng.buckets + static_cast<size_t>(i) * CPdxParticleBucketLayout::kKnownExactSize;
            put_field<uintptr_t>(bkt, CPdxParticleBucketLayout::kStagingPtrOffset, reinterpret_cast<uintptr_t>(bkt_buf[i].data()));
            put_field<uint32_t>(bkt, CPdxParticleBucketLayout::kByteLenOffset, 0u);
            put_field<uint32_t>(bkt, CPdxParticleBucketLayout::kVertexStrideOffset, 0u);
            put_field<uint32_t>(bkt, CPdxParticleBucketLayout::kInstanceCountOffset, 0u);
        }
        eng.world_mats_count = 0u;
        eng.world_mats_cap   = 2u; // only room for 2 matrices -> 3rd distinct matrix must delegate tail!
        g_orig_append_calls = 0u; g_orig_append_last_count = 0; g_orig_append_last_ptr = nullptr;

        std::vector<uint8_t> q0(4u * 40u), q1(3u * 40u), q2(2u * 48u), q3(5u * 40u);
        for (size_t k = 0; k < q0.size(); ++k) q0[k] = static_cast<uint8_t>(k + 1u);
        for (size_t k = 0; k < q1.size(); ++k) q1[k] = static_cast<uint8_t>(k + 50u);
        for (size_t k = 0; k < q2.size(); ++k) q2[k] = static_cast<uint8_t>(k + 90u);
        for (size_t k = 0; k < q3.size(); ++k) q3[k] = static_cast<uint8_t>(k + 130u);

        ParticleAppendEntry entries[4]{};
        for (int m = 0; m < 16; ++m) { entries[0].world_mat[m] = 1.0f + m; entries[1].world_mat[m] = 1.0f + m; entries[2].world_mat[m] = 2.0f + m; entries[3].world_mat[m] = 3.0f + m; }
        entries[0].inst_count = 4u; entries[0].src_quads = q0.data(); entries[0].vert_stride = 40u; entries[0].bucket_idx = 0u;
        entries[1].inst_count = 3u; entries[1].src_quads = q1.data(); entries[1].vert_stride = 40u; entries[1].bucket_idx = 0u; // reuses wm 0!
        entries[2].inst_count = 2u; entries[2].src_quads = q2.data(); entries[2].vert_stride = 48u; entries[2].bucket_idx = 1u; // pushes wm 1!
        entries[3].inst_count = 5u; entries[3].src_quads = q3.data(); entries[3].vert_stride = 40u; entries[3].bucket_idx = 2u; // wm_count==cap -> fallback tail!

        test_reset_state(true);
        test_configure(b, true, 1024u * 1024u, false, mock_orig_flush, mock_orig_direct, mock_orig_ribbon);
        test_configure_phase2(false, true, true, mock_orig_append);
        test_enter_render_particles();
        test_invoke_append_to_batch(entries, 4);
        test_exit_render_particles();

        const auto s = get_opt_particle_vb_stream_stats();
        check(s.fa_fast_entries == 3u && s.fa_wm_pushed == 2u && s.fa_wm_reused == 1u, "fast_append pushed 2 wm, reused 1");
        check(s.fa_instances_stamped == 9u && s.fa_verify_mismatch == 0u, "fast_append stamped 9 instances with 0 verify mismatch");
        check(g_orig_append_calls == 1u && g_orig_append_last_ptr == &entries[3] && g_orig_append_last_count == 1,
              "fast_append delegates exact remaining tail on wm growth");
        // Verify bucket 0 byte_len == 7*40 = 280 and byte[0x1e] == 0 for all 7 instances
        const uint8_t* bkt0 = eng.buckets;
        check(mts::sdk::read_field<uint32_t>(bkt0, CPdxParticleBucketLayout::kByteLenOffset) == 280u &&
              mts::sdk::read_field<uint32_t>(bkt0, CPdxParticleBucketLayout::kInstanceCountOffset) == 7u &&
              mts::sdk::read_field<uint32_t>(bkt0, CPdxParticleBucketLayout::kVertexStrideOffset) == 40u,
              "bucket 0 header updated cleanly");
        for (uint32_t p = 0u; p < 7u; ++p) {
            check(bkt_buf[0][p * 40u + 0x1eu] == 0u, "bucket 0 wm_byte == 0");
        }
        // Verify bucket 1 wm_byte == 1
        for (uint32_t p = 0u; p < 2u; ++p) {
            check(bkt_buf[1][p * 48u + 0x1eu] == 1u, "bucket 1 wm_byte == 1");
        }
        test_reset_state(true);
    }

    // 6. Phase 2 JSON keys check
    {
        char jbuf[4096] = {};
        size_t jpos = 0u;
        append_opt_particle_vb_stream_json(jbuf, sizeof(jbuf), &jpos);
        const std::string js(jbuf, jpos);
        check(js.find("\"fast_prep\"") != std::string::npos &&
              js.find("\"fast_append\"") != std::string::npos &&
              js.find("\"fp_wm_cache_hits\"") != std::string::npos &&
              js.find("\"fp_tex_cache_hits\"") != std::string::npos &&
              js.find("\"fa_instances_stamped\"") != std::string::npos &&
              js.find("\"fa_verify_mismatch\"") != std::string::npos,
              "JSON contains Phase 2 fast_prep/fast_append telemetry fields");
    }
}

static uint64_t s_reuse_epoch;
static unsigned s_empty_scopes, s_native_scopes;
static bool s_barrier, s_change_vb;
static uint64_t mock_reuse_epoch() noexcept { return s_reuse_epoch; }

static void mock_native_pass(void*, const void*, int32_t pass) {
    if (pass != 1) {
        ++s_empty_scopes;
        return;
    }
    ++s_native_scopes;
    populate_flush(*g_eng, 7u);
    if (s_change_vb) g_eng->bucket_data[1][1] ^= 1u;
    test_invoke_flush_particle_batch(g_eng->batch_state, g_eng->renderer, g_eng->tex_group);
    if (s_barrier) test_invoke_draw_ribbons(g_eng->batch_state, g_eng->renderer, g_eng->tex_group,
                                            nullptr, nullptr, 1);
}

void test_retained_particle_pass() {
    using Header = SGfxMeshQueueLayout;
    constexpr uint64_t light = 1ull << 63;
    for (bool verify : {false, true}) {
        test_reset_state(true);
        MockEngine eng;
        const auto b = setup_mock_engine(eng);
        test_configure(b, true, 1024u * 1024u, false, mock_orig_flush, mock_orig_direct, mock_orig_ribbon);
        test_configure_seg(true, 1024u * 1024u, false);
        test_configure_phase2(true, false, false, nullptr);
        uint8_t camera[512]{};
        uint8_t lists[6 * Header::kKnownExactSize]{};
        uint8_t groups[6 * Header::kKnownExactSize]{};
        uint8_t group[CPdxParticlePassGroupLayout::kKnownExactSize]{};
        uint8_t obj[CPdxParticleSysObjLayout::kMinReadableSize]{};
        uint8_t inst[96]{};
        float world[16]{};
        int16_t order[1] = {0};
        const void* objects[1] = {obj};
        auto init = [](uint8_t* dst, const void* data) {
            put_field<uintptr_t>(dst, Header::kItemsOffset, reinterpret_cast<uintptr_t>(data));
            put_field<int32_t>(dst, Header::kCountOffset, 1);
            put_field<int32_t>(dst, Header::kCapacityOffset, 1);
        };
        init(lists + Header::kKnownExactSize, order);
        init(groups + Header::kKnownExactSize, group);
        init(group + sizeof(uintptr_t), objects);
        put_field<uintptr_t>(group, CPdxParticlePassGroupLayout::kTexGroupOffset, reinterpret_cast<uintptr_t>(eng.tex_group));
        put_field<uint8_t>(obj, CPdxParticleSysObjLayout::kFlagsOffset, 1u);
        put_field<uintptr_t>(obj, CPdxParticleSysObjLayout::kSysInstOffset, reinterpret_cast<uintptr_t>(inst));
        put_field<uintptr_t>(inst, mts::sdk::ByteOffset{0x40u}, reinterpret_cast<uintptr_t>(world));
        test_configure_particle_reuse(mock_native_pass, camera, lists, groups, verify);
        set_particle_vb_rv2_reuse_epoch(mock_reuse_epoch);
        s_native_scopes = s_empty_scopes = 0;
        s_change_vb = s_barrier = false;
        auto submit = [&]() {
            eng.events.clear();
            test_render_particle_pass(eng.renderer, camera, 1);
            std::vector<ReplayEvent> draws;
            for (const auto& ev : eng.events) {
                if (ev.kind == EventKind::DrawInst) draws.push_back(ev);
            }
            check(draws.size() == 3, "retained scope preserves all three draws");
            return draws;
        };

        s_reuse_epoch = 17;
        const auto baseline = submit();
        const auto maps = get_opt_particle_vb_stream_stats().map_discard_calls;
        s_reuse_epoch |= light;
        const auto replay = submit();
        for (size_t i = 0; i < baseline.size() && i < replay.size(); ++i) {
            check(baseline[i].vb_snapshot == replay[i].vb_snapshot &&
                  baseline[i].wm_snapshot == replay[i].wm_snapshot &&
                  !std::memcmp(baseline[i].params, replay[i].params, sizeof(baseline[i].params)) &&
                  baseline[i].tex_key == replay[i].tex_key && !replay[i].was_mapped_at_call,
                  "retained draw order, instances, matrix and constants identical");
        }
        if (verify) {
            check(s_native_scopes == 2 && !s_empty_scopes && !test_particle_reuse_mismatches(),
                  "shadow submits fresh native draws with identical bytes");
            s_change_vb = true;
            submit();
            check(test_particle_reuse_mismatches() == 1u, "one changed instance byte breaks reuse");
            submit();
            check(s_native_scopes == 4 && test_particle_reuse_mismatches() == 1u, "mismatch stays disabled");
        } else {
            check(s_native_scopes == 1 && s_empty_scopes == 1 &&
                  get_opt_particle_vb_stream_stats().map_discard_calls == maps,
                  "light pass performs native header only and no VB upload");
            world[12] = 42.f;
            submit();
            check(s_native_scopes == 2, "emitter transform change invalidates the retained pass");
            eng.tex_entries[4] ^= 1u;
            submit();
            check(s_native_scopes == 3, "changed texture parameters force a fresh native draw");
            camera[SCameraLayout::kViewMat0Offset.bytes()] ^= 1u;
            submit();
            check(s_native_scopes == 4, "camera movement forces native draw");
            s_reuse_epoch = light | 18u;
            s_barrier = true;
            submit();
            s_barrier = false;
            put_field<int32_t>(eng.batch_state, CPdxParticleBatchStateLayout::kQuadDirtyOffset, -1);
            put_field<uintptr_t>(eng.batch_state, CPdxParticleBatchStateLayout::kLastMatEntryOffset, 0u);
            submit();
            check(s_native_scopes == 6 && eng.orig_ribbon_calls == 1, "generation and ribbon barrier invalidate");
            s_reuse_epoch = 0;
            submit();
            check(s_native_scopes == 7, "zero token always runs native");
        }
        set_particle_vb_rv2_reuse_epoch(nullptr);
        test_reset_state(true);
        check(g_live_buffers.empty(), "both retained and active rings released");
    }
}

// ============================================================================
// Multi-Group & Per-Group Partial Reuse Test Suite (Modes 1, 2, 3 + Verify)
// ============================================================================

struct MockEmitterSpec {
    uint32_t             bucket_idx   = 0u;
    uint32_t             inst_count   = 0u;
    uint32_t             vert_stride  = 40u;
    bool                 local_space  = false;
    std::vector<uint8_t> quad_bytes{};
};

struct MockParticleObject {
    uint8_t                      obj_buf[CPdxParticleSysObjLayout::kMinReadableSize]{};
    uint8_t                      inst_buf[CPdxParticleSystemInstanceLayout::kMinReadableSize]{};
    uint8_t                      def_buf[32]{};
    float                        world[16]{};
    bool                         uses_obj_scale = false;
    int32_t                      ribbon_count   = 0;
    std::vector<MockEmitterSpec> emitters{};

    void sync_fields(uint8_t flags, float obj_scale, float sys_scale, float sys_alpha) {
        put_field<uint8_t>(obj_buf, CPdxParticleSysObjLayout::kFlagsOffset, flags);
        put_field<uintptr_t>(obj_buf, CPdxParticleSysObjLayout::kSysInstOffset, reinterpret_cast<uintptr_t>(inst_buf));
        put_field<float>(obj_buf, CPdxParticleSysObjLayout::kObjectScaleOffset, obj_scale);
        put_field<uintptr_t>(inst_buf, CPdxParticleSystemInstanceLayout::kSysDefOffset, reinterpret_cast<uintptr_t>(def_buf));
        put_field<uintptr_t>(inst_buf, CPdxParticleSystemInstanceLayout::kWorldMatPtrOffset, reinterpret_cast<uintptr_t>(world));
        put_field<float>(inst_buf, CPdxParticleSystemInstanceLayout::kScaleOffset, sys_scale);
        put_field<float>(inst_buf, CPdxParticleSystemInstanceLayout::kAlphaMultOffset, sys_alpha);
    }

    void set_rng_state0(uint32_t rng0) {
        put_field<uint32_t>(inst_buf, CPdxParticleSystemInstanceLayout::kRngState0Offset, rng0);
    }
};

struct MockTexGroupBlock {
    uint8_t tex_group[128]{};
    int32_t mat_indices[3] = { 0, -1, 1 };
    uint8_t tex_entries[3 * d3d_const::kTexEntryBytes]{};

    void init(float group_scale, int32_t base_tex_key, int32_t m0 = 0, int32_t m1 = -1, int32_t m2 = 1) {
        mat_indices[0] = m0;
        mat_indices[1] = m1;
        mat_indices[2] = m2;
        for (int i = 0; i < 3; ++i) {
            uint8_t* ent = tex_entries + static_cast<size_t>(i) * d3d_const::kTexEntryBytes;
            const int32_t key = base_tex_key + i;
            std::memcpy(ent, &key, sizeof(key));
            const float pf[4] = {
                0.25f * static_cast<float>(base_tex_key + i),
                1.0f + static_cast<float>(i),
                2.0f + static_cast<float>(i),
                3.0f + static_cast<float>(i)
            };
            std::memcpy(ent + 4, pf, sizeof(pf));
        }
        put_field<float>(tex_group, CPdxParticleTexGroupLayout::kGroupScaleOffset, group_scale);
        put_field<uintptr_t>(tex_group, CPdxParticleTexGroupLayout::kMatIndicesOffset, reinterpret_cast<uintptr_t>(mat_indices));
        put_field<uintptr_t>(tex_group, CPdxParticleTexGroupLayout::kTexEntriesOffset, reinterpret_cast<uintptr_t>(tex_entries));
    }
};

static std::vector<MockParticleObject*>* g_mock_all_objs = nullptr;
static const uint8_t*                    g_mock_pass_lists = nullptr;
static const uint8_t*                    g_mock_pass_groups = nullptr;
static bool                              s_corrupt_partial_native_vb = false;

static const MockParticleObject* find_mock_obj_by_inst(const void* sys_inst) {
    if (!g_mock_all_objs) return nullptr;
    for (const MockParticleObject* o : *g_mock_all_objs) {
        if (o && static_cast<const void*>(o->inst_buf) == sys_inst) {
            return o;
        }
    }
    return nullptr;
}

static void mock_partial_build_quads(
    const void* sys_inst,
    void*       quad_scratch,
    int32_t*    out_quad_count,
    void*       /*ribbon_scratch*/,
    int32_t*    out_ribbon_count,
    int32_t     max_entries)
{
    *out_quad_count   = 0;
    *out_ribbon_count = 0;
    const MockParticleObject* o = find_mock_obj_by_inst(sys_inst);
    if (!o) return;
    auto* dst = static_cast<ParticleAppendEntry*>(quad_scratch);
    const float alpha = mts::sdk::read_field<float>(
        o->inst_buf, CPdxParticleSystemInstanceLayout::kAlphaMultOffset);
    int32_t n = 0;
    for (size_t i = 0; i < o->emitters.size() && n < max_entries; ++i) {
        ParticleAppendEntry& e = dst[n++];
        std::memset(&e, 0, sizeof(e));
        const MockEmitterSpec& sp = o->emitters[i];
        if (sp.local_space) {
            std::memcpy(e.world_mat, o->world, sizeof(e.world_mat));
        } else {
            e.world_mat[0] = 1.0f;
            e.world_mat[5] = 1.0f;
            e.world_mat[10] = 1.0f;
            e.world_mat[15] = 1.0f;
            // Encode alpha into world_mat[14] when mutated in mock tests so instance changes propagate visibly
            e.world_mat[14] = alpha;
        }
        e.inst_count  = sp.inst_count;
        e.src_quads   = sp.quad_bytes.empty() ? nullptr : sp.quad_bytes.data();
        e.vert_stride = sp.vert_stride;
        e.bucket_idx  = sp.bucket_idx;
    }
    *out_quad_count = n;
    if (o->ribbon_count > 0 && n < max_entries) {
        *out_ribbon_count = (o->ribbon_count <= (max_entries - n)) ? o->ribbon_count : (max_entries - n);
    }
}

static bool mock_partial_uses_obj_scale(const void* sys_inst) {
    const MockParticleObject* o = find_mock_obj_by_inst(sys_inst);
    return o ? o->uses_obj_scale : false;
}

// Exact software mirror of CheckBatchFlush (0x01c4b120)
static void mock_partial_check_batch_flush(
    const void* quad_entries,
    int32_t     quad_count,
    uint8_t*    inout_need_flush,
    uint8_t*    out_draw_direct)
{
    if (quad_count <= 0) return;
    const auto* entries = static_cast<const ParticleAppendEntry*>(quad_entries);
    int32_t rem_wm = 50 - static_cast<int32_t>(g_eng->world_mats_count);
    const float* prev_wm = nullptr;
    for (int32_t i = 0; i < quad_count; ++i) {
        const ParticleAppendEntry& e = entries[i];
        if (e.inst_count == 0u) continue;
        if (e.bucket_idx >= static_cast<uint32_t>(g_eng->bucket_count)) {
            *out_draw_direct  = 1u;
            *inout_need_flush = 1u;
            return;
        }
        const uint32_t bytes = e.inst_count * e.vert_stride;
        if (bytes > 0x20000u) {
            *out_draw_direct  = 1u;
            *inout_need_flush = 1u;
            return;
        }
        if (*inout_need_flush != 0u) continue;
        const uint8_t* bkt = g_eng->buckets + static_cast<size_t>(e.bucket_idx) * CPdxParticleBucketLayout::kKnownExactSize;
        const uint32_t bkt_len = mts::sdk::read_field<uint32_t>(bkt, CPdxParticleBucketLayout::kByteLenOffset);
        if (bkt_len + bytes > 0x20000u) {
            *inout_need_flush = 1u;
            return;
        }
        if (!prev_wm || !test_sse2_mat4_eq(prev_wm, e.world_mat)) {
            prev_wm = e.world_mat;
            --rem_wm;
        }
        if (rem_wm < 0) {
            *inout_need_flush = 1u;
        }
    }
}

// Simulates real CPdxParticleRenderer::RenderParticles (0x01c4b4d0) across all groups in pass_idx!
static void mock_multi_group_render_particles(void* renderer, const void* camera, int32_t pass_idx) {
    using Header = SGfxMeshQueueLayout;
    using Group  = CPdxParticlePassGroupLayout;
    using Batch  = CPdxParticleBatchStateLayout;

    // Prologue: zero buckets and world_mats_count just like 0x01c4b669..0x01c4b6b9
    for (int32_t b = 0; b < g_eng->bucket_count; ++b) {
        uint8_t* bkt = g_eng->buckets + static_cast<size_t>(b) * CPdxParticleBucketLayout::kKnownExactSize;
        put_field<uint32_t>(bkt, CPdxParticleBucketLayout::kByteLenOffset, 0u);
        put_field<uint32_t>(bkt, CPdxParticleBucketLayout::kVertexStrideOffset, 0u);
        put_field<uint32_t>(bkt, CPdxParticleBucketLayout::kInstanceCountOffset, 0u);
    }
    g_eng->world_mats_count = 0u;

    const auto* list_hdr  = g_mock_pass_lists  + static_cast<size_t>(pass_idx) * Header::kKnownExactSize;
    const auto* group_hdr = g_mock_pass_groups + static_cast<size_t>(pass_idx) * Header::kKnownExactSize;
    const int32_t list_count = mts::sdk::read_field<int32_t>(list_hdr, Header::kCountOffset);
    if (list_count <= 0) {
        ++s_empty_scopes;
        return;
    }
    ++s_native_scopes;

    const auto* ids = reinterpret_cast<const int16_t*>(mts::sdk::read_field<uintptr_t>(list_hdr, Header::kItemsOffset));
    const auto* groups_base = reinterpret_cast<const uint8_t*>(mts::sdk::read_field<uintptr_t>(group_hdr, Header::kItemsOffset));

    alignas(8) uint8_t batch_state[32]{};
    put_field<int32_t>(batch_state, Batch::kQuadDirtyOffset, -1);
    put_field<uint32_t>(batch_state, Batch::kVbOffsetOffset, 0u);
    put_field<uintptr_t>(batch_state, Batch::kLastMatEntryOffset, 0u);
    put_field<float>(batch_state, Batch::kScaleXOffset, -1.0f);
    put_field<float>(batch_state, Batch::kScaleYOffset, -1.0f);
    put_field<uint8_t>(batch_state, Batch::kCanNoOverwriteOffset, 1u);

    ParticleAppendEntry quad_scratch[32]{};
    ParticleAppendEntry ribbon_scratch[32]{};

    for (int32_t j = 0; j < list_count; ++j) {
        const int32_t idx = ids[j];
        const uint8_t* grp = groups_base + static_cast<size_t>(idx) * Group::kKnownExactSize;
        const void* tex_group = reinterpret_cast<const void*>(mts::sdk::read_field<uintptr_t>(grp, Group::kTexGroupOffset));
        const auto* objs = reinterpret_cast<const void* const*>(mts::sdk::read_field<uintptr_t>(grp, Group::kObjectsPtrOffset));
        const int32_t obj_cnt = mts::sdk::read_field<int32_t>(grp, Group::kObjectCountOffset);
        const float tex_scale = mts::sdk::read_field<float>(tex_group, CPdxParticleTexGroupLayout::kGroupScaleOffset);

        for (int32_t k = 0; k < obj_cnt; ++k) {
            const void* obj = objs[k];
            if (!obj) continue;
            const uint8_t flags = mts::sdk::read_field<uint8_t>(obj, CPdxParticleSysObjLayout::kFlagsOffset);
            if ((flags & 1u) == 0u) continue;
            const void* sys_inst = reinterpret_cast<const void*>(mts::sdk::read_field<uintptr_t>(obj, CPdxParticleSysObjLayout::kSysInstOffset));
            if (!sys_inst) continue;

            int32_t qcnt = 0, rcnt = 0;
            mock_partial_build_quads(sys_inst, quad_scratch, &qcnt, ribbon_scratch, &rcnt, 32);

            float sx = tex_scale;
            float sy = 1.0f;
            if (mock_partial_uses_obj_scale(sys_inst)) {
                sx *= mts::sdk::read_field<float>(obj, CPdxParticleSysObjLayout::kObjectScaleOffset);
                sy = sx;
            }
            const float cur_sx = mts::sdk::read_field<float>(batch_state, Batch::kScaleXOffset);
            const float cur_sy = mts::sdk::read_field<float>(batch_state, Batch::kScaleYOffset);
            uint8_t need_flush = (!(sx == cur_sx && sy == cur_sy)) ? 1u : 0u;
            uint8_t draw_direct = 0u;
            mock_partial_check_batch_flush(quad_scratch, qcnt, &need_flush, &draw_direct);
            if (need_flush != 0u) {
                test_invoke_flush_particle_batch(batch_state, renderer, tex_group);
                put_field<float>(batch_state, Batch::kScaleXOffset, sx);
                put_field<float>(batch_state, Batch::kScaleYOffset, sy);
            }
            if (draw_direct == 0u) {
                test_invoke_append_to_batch(quad_scratch, qcnt);
            } else if (qcnt > 0) {
                test_invoke_draw_direct(batch_state, renderer, tex_group, quad_scratch, qcnt);
            }
            put_field<float>(batch_state, Batch::kScaleXOffset, sx);
            put_field<float>(batch_state, Batch::kScaleYOffset, sy);
            if (rcnt > 0) {
                test_invoke_draw_ribbons(
                    batch_state, renderer, tex_group,
                    static_cast<const uint8_t*>(camera) + 0x180u, ribbon_scratch, rcnt);
            }
        }
        if (s_corrupt_partial_native_vb && j == 0) {
            uint8_t* bkt0 = g_eng->buckets;
            uint8_t* stg = reinterpret_cast<uint8_t*>(
                mts::sdk::read_field<uintptr_t>(bkt0, CPdxParticleBucketLayout::kStagingPtrOffset));
            if (stg != nullptr) stg[0] ^= 0x5Au;
        }
        test_invoke_flush_particle_batch(batch_state, renderer, tex_group);
    }
}

static bool draws_bit_equal(const std::vector<ReplayEvent>& a, const std::vector<ReplayEvent>& b) {
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); ++i) {
        if (a[i].inst_count != b[i].inst_count ||
            a[i].vb_stride != b[i].vb_stride ||
            a[i].tex_key != b[i].tex_key ||
            a[i].was_mapped_at_call != b[i].was_mapped_at_call ||
            a[i].vb_snapshot != b[i].vb_snapshot ||
            a[i].wm_snapshot != b[i].wm_snapshot ||
            std::memcmp(a[i].params, b[i].params, sizeof(a[i].params)) != 0) {
            return false;
        }
    }
    return true;
}

static std::string g_last_reuse_shutdown_log;
static void mock_capture_reuse_log(const char* fmt, ...) {
    char buf[1024]{};
    va_list ap;
    va_start(ap, fmt);
    std::vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    g_last_reuse_shutdown_log = buf;
}

void test_partial_particle_reuse(bool gather) {
    using Header = SGfxMeshQueueLayout;
    using Group  = CPdxParticlePassGroupLayout;
    constexpr uint64_t kLightBit = 1ull << 63;

    auto make_obj = [](uint32_t seed, uint32_t bkt, uint32_t insts, bool local_sp, bool obj_sc,
                       uint8_t flags = 1u, float o_scale = 1.5f, float alpha = 1.0f) {
        auto* o = new MockParticleObject();
        for (int m = 0; m < 16; ++m) o->world[m] = 0.0f;
        o->world[0] = 1.0f; o->world[5] = 1.0f; o->world[10] = 1.0f; o->world[15] = 1.0f;
        o->world[12] = static_cast<float>(seed) * 10.0f;
        o->world[13] = static_cast<float>(seed) * -3.0f;
        o->uses_obj_scale = obj_sc;
        o->sync_fields(flags, o_scale, 1.0f, alpha);
        MockEmitterSpec em{};
        em.bucket_idx  = bkt;
        em.inst_count  = insts;
        em.vert_stride = 40u;
        em.local_space = local_sp;
        if (insts > 0u) {
            em.quad_bytes.resize(insts * 40u);
            for (size_t k = 0; k < em.quad_bytes.size(); ++k) {
                em.quad_bytes[k] = static_cast<uint8_t>((seed * 53u + k * 17u + bkt * 9u) & 0xFFu);
            }
        }
        o->emitters.push_back(std::move(em));
        return o;
    };

    for (bool verify : {false, true}) {
        test_reset_state(true);
        MockEngine eng;
        const auto b = setup_mock_engine(eng);

        // Allocate real 128 KiB staging buffers for all 3 vanilla buckets so fast_append_to_batch runs end-to-end!
        std::vector<uint8_t> bkt_staging[3];
        for (int i = 0; i < 3; ++i) {
            bkt_staging[i].assign(0x20000u, 0u);
            uint8_t* bkt = eng.buckets + static_cast<size_t>(i) * CPdxParticleBucketLayout::kKnownExactSize;
            put_field<uintptr_t>(bkt, CPdxParticleBucketLayout::kStagingPtrOffset, reinterpret_cast<uintptr_t>(bkt_staging[i].data()));
            put_field<uint32_t>(bkt, CPdxParticleBucketLayout::kByteLenOffset, 0u);
            put_field<uint32_t>(bkt, CPdxParticleBucketLayout::kVertexStrideOffset, 0u);
            put_field<uint32_t>(bkt, CPdxParticleBucketLayout::kInstanceCountOffset, 0u);
        }

        test_configure(b, true, 1024u * 1024u, false, mock_orig_flush, mock_orig_direct, mock_orig_ribbon);
        test_configure_seg(true, 1024u * 1024u, false);
        test_configure_phase2(true, true, false, mock_orig_append);

        // 6 distinct texture groups (G0..G4 + G5_added)
        // Note: G0 and G1 intentionally share base_tex_key=100, mat_indices={0,-1,1}, scale=1.0f and world-space emitters
        // to prove cross-group coalescing is prevented so per-group [draw_begin, draw_end) slices never bleed!
        MockTexGroupBlock tg[6]{};
        tg[0].init(1.0f, 100);
        tg[1].init(1.0f, 100); // zero-draw initially (inactive obj), shares tex_key=100 with tg[0]!
        tg[2].init(2.0f, 200); // shield-hit group (dirty target)
        tg[3].init(1.5f, 250); // zero-draw group (0 alive particles)
        tg[4].init(1.0f, 300); // clean tail group
        tg[5].init(2.5f, 400); // dynamically added group

        std::vector<MockParticleObject*> all_objs;
        // G0 (clean_0): 4 active objects (buckets 0, 1, 0, 2) -> 3 draws (tex_keys 100, 101, 102)
        MockParticleObject* g0_o0 = make_obj(1u, 0u, 3u, false, false);
        MockParticleObject* g0_o1 = make_obj(2u, 1u, 2u, true,  false);
        MockParticleObject* g0_o2 = make_obj(3u, 0u, 4u, false, false);
        MockParticleObject* g0_o3 = make_obj(4u, 2u, 2u, true,  false);
        // G1_zero: 1 inactive object (flags = 0 -> 0 draws, draw_begin == draw_end!)
        MockParticleObject* g1_o0 = make_obj(5u, 0u, 3u, false, false, /*flags=*/0u);
        // G2 (dirty_1): 2 active shield-hit objects (uses_obj_scale=true, buckets 0, 1) + 1 spare for addition
        MockParticleObject* g2_o0 = make_obj(6u, 0u, 3u, true,  true,  1u, 1.25f, 1.0f);
        MockParticleObject* g2_o1 = make_obj(7u, 1u, 4u, true,  true,  1u, 1.25f, 1.0f);
        MockParticleObject* g2_o2_extra = make_obj(8u, 2u, 2u, true, true, 1u, 1.75f, 0.8f);
        // G3_zero: 1 active object with 0 alive instances (inst_count = 0 -> 0 draws, draw_begin == draw_end!)
        MockParticleObject* g3_o0 = make_obj(9u, 0u, 0u, false, false, 1u);
        // G4 (clean_2): 4 active objects across 2 separate flushes (g4_o0 uses_obj_scale=true -> mid-group flush!) -> 3 draws (300, 301, 302)
        MockParticleObject* g4_o0 = make_obj(10u, 0u, 2u, true,  true,  1u, 2.25f, 1.0f);
        MockParticleObject* g4_o1 = make_obj(11u, 1u, 3u, false, false);
        MockParticleObject* g4_o2 = make_obj(12u, 2u, 5u, true,  false);
        MockParticleObject* g4_o3 = make_obj(13u, 1u, 2u, false, false);
        // G5_new: 1 active object for newly added group test
        MockParticleObject* g5_o0 = make_obj(14u, 0u, 3u, true,  true,  1u, 2.0f, 0.9f);

        all_objs = {
            g0_o0, g0_o1, g0_o2, g0_o3,
            g1_o0,
            g2_o0, g2_o1, g2_o2_extra,
            g3_o0,
            g4_o0, g4_o1, g4_o2, g4_o3,
            g5_o0
        };
        g_mock_all_objs = &all_objs;

        const void* g0_list[4] = { g0_o0->obj_buf, g0_o1->obj_buf, g0_o2->obj_buf, g0_o3->obj_buf };
        const void* g1_list[1] = { g1_o0->obj_buf };
        const void* g2_list[4] = { g2_o0->obj_buf, g2_o1->obj_buf, nullptr, nullptr };
        const void* g3_list[1] = { g3_o0->obj_buf };
        const void* g4_list[4] = { g4_o0->obj_buf, g4_o1->obj_buf, g4_o2->obj_buf, g4_o3->obj_buf };
        const void* g5_list[1] = { g5_o0->obj_buf };

        uint8_t camera[512]{};
        uint8_t lists[6 * Header::kKnownExactSize]{};
        uint8_t group_hdrs[6 * Header::kKnownExactSize]{};
        uint8_t pass_groups[6 * Group::kKnownExactSize]{};
        int16_t pass_order[6] = { 0, 1, 2, 3, 4, 5 };

        auto set_group = [&](int idx, MockTexGroupBlock& tgb, const void** obj_arr, int32_t cnt, int32_t cap) {
            uint8_t* g = pass_groups + static_cast<size_t>(idx) * Group::kKnownExactSize;
            put_field<uintptr_t>(g, Group::kTexGroupOffset, reinterpret_cast<uintptr_t>(tgb.tex_group));
            put_field<uintptr_t>(g + sizeof(uintptr_t), Header::kItemsOffset, reinterpret_cast<uintptr_t>(obj_arr));
            put_field<int32_t>(g + sizeof(uintptr_t), Header::kCapacityOffset, cap);
            put_field<int32_t>(g, Group::kObjectCountOffset, cnt);
        };
        auto set_order = [&](std::initializer_list<int16_t> ids) {
            int32_t n = 0;
            for (int16_t v : ids) pass_order[n++] = v;
            uint8_t* l1 = lists + Header::kKnownExactSize;
            put_field<uintptr_t>(l1, Header::kItemsOffset, reinterpret_cast<uintptr_t>(pass_order));
            put_field<int32_t>(l1, Header::kCountOffset, n);
            put_field<int32_t>(l1, Header::kCapacityOffset, 6);
        };

        set_group(0, tg[0], g0_list, 4, 4);
        set_group(1, tg[1], g1_list, 1, 1);
        set_group(2, tg[2], g2_list, 2, 4);
        set_group(3, tg[3], g3_list, 1, 1);
        set_group(4, tg[4], g4_list, 4, 4);
        set_group(5, tg[5], g5_list, 1, 1);
        set_order({ 0, 1, 2, 3, 4 });

        uint8_t* gh1 = group_hdrs + Header::kKnownExactSize;
        put_field<uintptr_t>(gh1, Header::kItemsOffset, reinterpret_cast<uintptr_t>(pass_groups));
        put_field<int32_t>(gh1, Header::kCountOffset, 6);
        put_field<int32_t>(gh1, Header::kCapacityOffset, 6);

        g_mock_pass_lists  = lists;
        g_mock_pass_groups = group_hdrs;

        ParticlePartialReuseTestBindings partial_cfg{};
        partial_cfg.build_quads       = mock_partial_build_quads;
        partial_cfg.uses_obj_scale    = mock_partial_uses_obj_scale;
        partial_cfg.check_batch_flush = mock_partial_check_batch_flush;
        partial_cfg.max_entries       = 32;
        partial_cfg.batching_enabled  = true;
        partial_cfg.can_no_overwrite  = true;

        test_configure_particle_reuse(mock_multi_group_render_particles, camera, lists, group_hdrs, verify);
        test_configure_particle_partial_reuse(&partial_cfg);
        set_particle_vb_rv2_reuse_epoch(mock_reuse_epoch);

        s_native_scopes = s_empty_scopes = 0;

        auto submit = [&]() {
            eng.events.clear();
            test_render_particle_pass(eng.renderer, camera, 1);
            std::vector<ReplayEvent> draws;
            for (const auto& ev : eng.events) {
                if (ev.kind == EventKind::DrawInst) draws.push_back(ev);
            }
            return draws;
        };

        // Run an uncached reference pass (epoch=0 disables reuse/capture? Wait: epoch=0 clears bank.epoch!
        // Instead, compute reference draws by running test_enter_render_particles + mock_multi_group_render_particles
        // on a separate scratch MockEngine so `eng`'s retained Bank is completely untouched!)
        auto compute_oracle = [&]() {
            MockEngine ref_eng;
            MockEngine* saved_eng = g_eng;
            MockDevice* saved_dev = g_active_mock_dev;
            MockContext* saved_ctx = g_active_mock_ctx;
            std::vector<MockParticleObject*> objs_copy = all_objs;
            (void)objs_copy;

            // Evaluate exact expected draws per live group directly from live scene state:
            // Actually we can verify exact tex_key sequence, instance counts, world matrices, params, and vertex bytes!
            g_eng = saved_eng;
            g_active_mock_dev = saved_dev;
            g_active_mock_ctx = saved_ctx;
            (void)ref_eng;
        };
        (void)compute_oracle;

        // --------------------------------------------------------------------
        // 1. Initial Capture (epoch = 21) with zero-draw groups G1_zero & G3_zero
        // --------------------------------------------------------------------
        if (gather) {
            // Exercise the gather with real P40 source buffers. A small
            // list must be materialized on this thread without a pool.
            set_particle_gather_dispatch([](int32_t, void (*)(void*, int32_t, int32_t) noexcept, void*) noexcept {
                check(false, "small batch should never be sent to workers");
                return false;
            });
        }
        s_reuse_epoch = 21u;
        const auto baseline = submit();
        // Expected draws: G0 -> 3 draws (100,101,102), G1_zero -> 0, G2 -> 2 draws (200,201), G3_zero -> 0, G4 -> 3 draws (300,301,302) = 8 draws!
        check(baseline.size() == 8u, "capture with zero-draw groups produces exact 8 draws");
        if (baseline.size() == 8u) {
            check(baseline[0].tex_key == 100 && baseline[1].tex_key == 101 && baseline[2].tex_key == 102 &&
                  baseline[3].tex_key == 200 && baseline[4].tex_key == 201 &&
                  baseline[5].tex_key == 300 && baseline[6].tex_key == 301 && baseline[7].tex_key == 302,
                  "zero-draw groups G1 & G3 do not shift G2 or G4 draw slices");
        }
        check(test_get_particle_reuse_stats().captured == 1u, "initial multi-group bank captured");
        const auto gathered = test_get_particle_reuse_stats();
        check(gathered.gathered_quads == gather, "only fully gathered quads can use a changed view");
        check(gathered.gather_calls == (gather ? 1u : 0u), "one complete copy per captured pass");
        check(gathered.gather_verified == (verify && gather ? 1u : 0u) && !gathered.gather_mismatches,
              "retained and native instance bytes match");
        if (gather) camera[SCameraLayout::kViewMat0Offset.bytes()] ^= 1u;

        // --------------------------------------------------------------------
        // 2. Mode 1: Full Clean Replay (0 dirty groups)
        // --------------------------------------------------------------------
        const uint64_t maps_after_cap = get_opt_particle_vb_stream_stats().map_discard_calls;
        s_reuse_epoch = kLightBit | 21u;
        const auto clean_full = submit();
        check(draws_bit_equal(baseline, clean_full), "Mode 1 full clean replay bit-identical to capture");
        void* bank_vb = clean_full.empty() ? nullptr : clean_full[0].bound_vb;
        void* bank_cb = clean_full.empty() ? nullptr : clean_full[0].bound_wm_cb;
        if (!verify) {
            check(bank_vb != nullptr && bank_cb != nullptr, "Mode 1 binds non-null bank VB & CB");
            check(get_opt_particle_vb_stream_stats().map_discard_calls == maps_after_cap,
                  "Mode 1 full clean replay performs zero Map(WRITE_DISCARD)");
            for (const auto& d : clean_full) {
                check(d.bound_vb == bank_vb && d.bound_wm_cb == bank_cb && d.bound_pm_cb == bank_cb,
                      "Mode 1 binds bank.vb and bank.cb on every draw");
            }
        }
        check(test_get_particle_reuse_stats().replayed == (verify ? 0u : 1u) &&
              test_get_particle_reuse_stats().partial_replays == 0u &&
              test_particle_reuse_mismatches() == 0u,
              "Mode 1 telemetry & zero mismatches");

        // --------------------------------------------------------------------
        // 3. Mode 1: Empty/Expired Group Pruning ({0, 4} -> G1, G2, G3 pruned, 0 dirty groups!)
        // --------------------------------------------------------------------
        set_order({ 0, 4 });
        const uint64_t maps_before_prune = get_opt_particle_vb_stream_stats().map_discard_calls;
        const auto pruned_draws = submit();
        check(pruned_draws.size() == 6u, "pruned pass {G0, G4} omits G2 and keeps 6 surviving draws");
        if (pruned_draws.size() == 6u && baseline.size() == 8u) {
            std::vector<ReplayEvent> exp_pruned = {
                baseline[0], baseline[1], baseline[2],
                baseline[5], baseline[6], baseline[7]
            };
            check(draws_bit_equal(exp_pruned, pruned_draws),
                  "pruned clean replay matches exact surviving G0 + G4 slices");
        }
        if (!verify) {
            check(get_opt_particle_vb_stream_stats().map_discard_calls == maps_before_prune,
                  "empty-group pruning stays in pure zero-Map Mode 1 bank replay");
            for (const auto& d : pruned_draws) {
                check(d.bound_vb == bank_vb && d.bound_wm_cb == bank_cb && d.bound_pm_cb == bank_cb,
                      "pruned Mode 1 binds bank.vb/cb exclusively");
            }
        }
        check(test_get_particle_reuse_stats().partial_replays == 0u &&
              test_get_particle_reuse_stats().captured == 1u &&
              test_particle_reuse_mismatches() == 0u,
              "pruned Mode 1 keeps bank intact with 0 mismatches");

        // --------------------------------------------------------------------
        // 4. Mode 2: Partial Reuse — 1 dirty group (object mutated in G2), interleaving [G0, dirty_G2, G4]
        // --------------------------------------------------------------------
        set_order({ 0, 1, 2, 3, 4 });
        g2_o0->world[12] = 777.5f;
        g2_o0->sync_fields(1u, 3.0f, 1.0f, 0.5f); // object_scale mutated 1.25 -> 3.0 (scale_x = 2.0 * 3.0 = 6.0!)
        const auto partial_mut = submit();
        // Because g2_o0 now has scale=6.0 (bucket 0) while g2_o1 still has scale=2.5 (bucket 1), G2 still emits 2 draws (200, 201)!
        check(partial_mut.size() == 8u, "Mode 2 mutated object preserves exact 8 draws [G0, dirty_G2, G4]");
        if (partial_mut.size() == 8u && baseline.size() == 8u) {
            check(draws_bit_equal({ baseline[0], baseline[1], baseline[2] },
                                  { partial_mut[0], partial_mut[1], partial_mut[2] }),
                  "Mode 2 clean_0 prefix bit-identical to bank");
            check(draws_bit_equal({ baseline[5], baseline[6], baseline[7] },
                                  { partial_mut[5], partial_mut[6], partial_mut[7] }),
                  "Mode 2 clean_2 suffix bit-identical to bank");
            check(partial_mut[3].tex_key == 200 &&
                  partial_mut[3].wm_snapshot[12] == 777.5f &&
                  partial_mut[3].params[4] == 6.0f && partial_mut[3].params[5] == 6.0f,
                  "Mode 2 dirty_1 draw reflects mutated world_mat and UsesObjScale params");
            check(partial_mut[4].tex_key == 201 &&
                  partial_mut[4].params[4] == 2.5f && partial_mut[4].params[5] == 2.5f,
                  "Mode 2 dirty_1 untouched sibling object in same group rendered cleanly");
            if (!verify) {
                void* stream_vb = partial_mut[3].bound_vb;
                void* stream_cb = partial_mut[3].bound_wm_cb;
                check(stream_vb != nullptr && stream_cb != nullptr &&
                      stream_vb != bank_vb && stream_cb != bank_cb,
                      "Mode 2 dirty group streams into distinct VB/CB ring (never overwriting bank.vb/cb)");
                check(partial_mut[0].bound_vb == bank_vb && partial_mut[2].bound_vb == bank_vb &&
                      partial_mut[0].bound_wm_cb == bank_cb && partial_mut[2].bound_pm_cb == bank_cb &&
                      partial_mut[3].bound_vb == stream_vb && partial_mut[4].bound_vb == stream_vb &&
                      partial_mut[3].bound_wm_cb == stream_cb && partial_mut[4].bound_pm_cb == stream_cb &&
                      partial_mut[5].bound_vb == bank_vb && partial_mut[7].bound_vb == bank_vb &&
                      partial_mut[5].bound_wm_cb == bank_cb && partial_mut[7].bound_pm_cb == bank_cb,
                      "Mode 2 switches D3D11 VB/CB bindings cleanly bank -> stream -> bank");
            }
        }
        {
            const auto rs = test_get_particle_reuse_stats();
            check(rs.partial_replays == 1u && rs.partial_dirty_groups == 1u && rs.partial_dirty_objs == 2u &&
                  rs.captured == 1u && rs.mismatches == 0u,
                  "Mode 2 mutated telemetry exact (partial_replays=1, dirty_groups=1, dirty_objs=2, captured=1)");
        }

        // --------------------------------------------------------------------
        // 5. Mode 2 Consecutive Frame #2: Object Evicted from G2 (count 2 -> 1)
        // --------------------------------------------------------------------
        set_group(2, tg[2], g2_list, 1, 4); // g2_o1 evicted; only g2_o0 remains!
        const auto partial_evict = submit();
        check(partial_evict.size() == 7u, "Mode 2 evicted object emits 7 draws (3 + 1 + 3)");
        if (partial_evict.size() == 7u && baseline.size() == 8u) {
            check(partial_evict[2].tex_key == 102 &&
                  partial_evict[3].tex_key == 200 && partial_evict[3].inst_count == 3u &&
                  partial_evict[4].tex_key == 300,
                  "Mode 2 evicted draw order [G0, surviving G2, G4] exact");
            check(draws_bit_equal({ baseline[5], baseline[6], baseline[7] },
                                  { partial_evict[4], partial_evict[5], partial_evict[6] }),
                  "Mode 2 after eviction keeps G4 clean suffix bit-exact");
        }
        check(test_get_particle_reuse_stats().partial_replays == 2u &&
              test_get_particle_reuse_stats().captured == 1u &&
              test_particle_reuse_mismatches() == 0u,
              "Mode 2 consecutive eviction frame keeps bank intact");

        // --------------------------------------------------------------------
        // 6. Mode 2 Consecutive Frame #3: Object Added to G2 (count -> 3) + Zero-Draw Group G1 Activated + New Group G5!
        //    First test object added to G2 (count=3) + zero-draw group G1 activated (dirty_objs = 1 + 3 = 4 <= 13/3 = 4)
        // --------------------------------------------------------------------
        g2_list[2] = g2_o2_extra->obj_buf;
        set_group(2, tg[2], g2_list, 3, 4);
        g1_o0->sync_fields(/*flags=*/1u, 1.5f, 1.0f, 1.0f); // G1_zero becomes active!
        const auto partial_add = submit();
        // G0 (3 draws: 100,101,102) + G1_now_active (1 draw: 100) + G2 (3 draws: 200,201,202) + G4 (3 draws: 300,301,302) = 10 draws!
        check(partial_add.size() == 10u, "Mode 2 object added + activated zero-draw group emits exact 10 draws");
        if (partial_add.size() == 10u) {
            check(partial_add[0].tex_key == 100 && partial_add[2].tex_key == 102 &&
                  partial_add[3].tex_key == 100 && partial_add[3].inst_count == 3u &&
                  partial_add[4].tex_key == 200 && partial_add[5].tex_key == 201 && partial_add[6].tex_key == 202 &&
                  partial_add[7].tex_key == 300 && partial_add[9].tex_key == 302,
                  "Mode 2 interleaves [G0, newly-active G1, expanded G2, G4] in exact draw order");
        }
        check(test_get_particle_reuse_stats().partial_replays == 3u &&
              test_get_particle_reuse_stats().captured == 1u &&
              test_particle_reuse_mismatches() == 0u,
              "Mode 2 consecutive addition frame keeps bank intact");

        // Also test newly added unmatched group G5 appended to pass.ids ({0, 1, 2, 3, 4, 5}) with G1 & G2 restored clean!
        g1_o0->sync_fields(/*flags=*/0u, 1.5f, 1.0f, 1.0f);
        g2_o0->world[12] = 60.0f;
        g2_o0->sync_fields(1u, 1.25f, 1.0f, 1.0f);
        set_group(2, tg[2], g2_list, 2, 4);
        set_order({ 0, 1, 2, 3, 4, 5 }); // G5 is brand-new unmatched group (1 obj <= 13/3 = 4)!
        const auto partial_new_grp = submit();
        check(partial_new_grp.size() == 9u && partial_new_grp.back().tex_key == 400,
              "Mode 2 handles newly added unmatched PassGroup G5 cleanly");

        // --------------------------------------------------------------------
        // 7. Zero Bank Corruption Proof: Revert scene to Frame 0 -> pure zero-Map Mode 1 clean hit!
        // --------------------------------------------------------------------
        set_order({ 0, 1, 2, 3, 4 });
        const uint64_t maps_before_revert = get_opt_particle_vb_stream_stats().map_discard_calls;
        const auto reverted_clean = submit();
        check(draws_bit_equal(baseline, reverted_clean),
              "Bank stayed 100% uncorrupted across 4 consecutive partial-reuse & pruned frames");
        if (!verify) {
            check(get_opt_particle_vb_stream_stats().map_discard_calls == maps_before_revert,
                  "reverted clean frame hits zero-Map Mode 1 from original Bank");
        }
        check(test_get_particle_reuse_stats().captured == 1u && test_particle_reuse_mismatches() == 0u,
              "still on original captured==1 Bank with 0 mismatches");

        // --------------------------------------------------------------------
        // 8. Mode 3 Fallback when dirty_objects > pass.objects / 3
        // --------------------------------------------------------------------
        // Mutate 1 obj in G0 (4 objs) + 1 obj in G2 (2 objs) -> dirty_objs = 6 > 12 / 3 (4)!
        g0_o0->world[12] = 999.0f;
        g2_o0->world[12] = 888.0f;
        const uint64_t stale_before = test_get_particle_reuse_stats().stale;
        const auto mode3_draws = submit();
        check(mode3_draws.size() == 8u, "Mode 3 fallback renders all 8 draws");
        check(test_get_particle_reuse_stats().stale == stale_before + 1u &&
              test_get_particle_reuse_stats().captured == 2u,
              "dirty_objects > pass.objects/3 falls back to Mode 3 and captures fresh Bank");

        // Immediately next light frame hits Mode 1 against the freshly captured Bank!
        const uint64_t replayed_before = test_get_particle_reuse_stats().replayed;
        const auto post_recap_clean = submit();
        check(draws_bit_equal(mode3_draws, post_recap_clean), "freshly recaptured Bank replays cleanly");
        if (!verify) {
            check(test_get_particle_reuse_stats().replayed == replayed_before + 1u,
                  "Mode 1 resumes immediately after Mode 3 recapture");
        }

        // --------------------------------------------------------------------
        // 9. Mode 3 Fallback when epoch changes OR when partial helpers are unavailable
        // --------------------------------------------------------------------
        s_reuse_epoch = kLightBit | 22u; // new epoch 22!
        const uint64_t misses_before = test_get_particle_reuse_stats().misses;
        (void)submit();
        check(test_get_particle_reuse_stats().misses == misses_before + 1u &&
              test_get_particle_reuse_stats().captured == 3u,
              "epoch change forces Mode 3 native pass and fresh Bank capture");

        // Disable mock partial helpers -> 1 dirty object must fall back to Mode 3 instead of Mode 2!
        test_configure_particle_partial_reuse(nullptr);
        g2_o0->world[12] = 555.0f;
        const uint64_t partial_before_off = test_get_particle_reuse_stats().partial_replays;
        (void)submit();
        check(test_get_particle_reuse_stats().partial_replays == partial_before_off &&
              test_get_particle_reuse_stats().captured == 4u,
              "missing partial helpers cleanly fall back to Mode 3");

        check(test_particle_reuse_mismatches() == 0u, "zero shadow-verifier mismatches across entire suite");

        if (verify) {
            // Re-enable partial helpers and inject a 1-byte discrepancy during a Mode 2 partial-verify frame
            // to prove partial_checking catches single-byte mismatches and trips broken=true!
            test_configure_particle_partial_reuse(&partial_cfg);
            g2_o0->world[12] = 321.0f;
            s_corrupt_partial_native_vb = true;
            (void)submit();
            s_corrupt_partial_native_vb = false;
            check(test_particle_reuse_mismatches() == 1u && test_get_particle_reuse_stats().broken,
                  "Mode 2 partial shadow-verifier catches 1-byte VB discrepancy and trips circuit breaker");
            set_particle_vb_rv2_reuse_epoch(nullptr);
            test_reset_state(true);
        } else {
            g_last_reuse_shutdown_log.clear();
            test_set_particle_reuse_log(&mock_capture_reuse_log);
            shutdown_opt_particle_vb_stream(false);
            check(g_last_reuse_shutdown_log.find("RV2 PARTICLE_REUSE SHUTDOWN") != std::string::npos &&
                  g_last_reuse_shutdown_log.find("partial_replays=4") != std::string::npos &&
                  g_last_reuse_shutdown_log.find("partial_maps=4") != std::string::npos &&
                  g_last_reuse_shutdown_log.find("partial_dirty_groups=5") != std::string::npos &&
                  g_last_reuse_shutdown_log.find("partial_dirty_objs=8") != std::string::npos &&
                  g_last_reuse_shutdown_log.find("vb_map_discard=") != std::string::npos,
                  "RV2 PARTICLE_REUSE SHUTDOWN log reports exact partial_replays/partial_maps/dirty_groups/dirty_objs/vb_map_discard");
        }
        check(g_live_buffers.empty(), "all COM buffers released cleanly after multi-group partial suite");

        for (MockParticleObject* o : all_objs) delete o;
        g_mock_all_objs = nullptr;
    }
}

// ============================================================================
// [MAJOR-01 / MINOR-02 / MINOR-03] Single-Map Multi-Non-Adjacent-Dirty-Groups
// & Pre-Pack Barrier/Rollover Abort & LIFO ABA & Pre-Check Test Suite
// ============================================================================

void test_multi_non_adjacent_dirty_single_map() {
    using Header = SGfxMeshQueueLayout;
    using Group  = CPdxParticlePassGroupLayout;
    constexpr uint64_t kLightBit = 1ull << 63;

    auto make_obj = [](uint32_t seed, uint32_t bkt, uint32_t insts, bool local_sp, bool obj_sc,
                       uint32_t rng0, float o_scale = 1.5f, float alpha = 1.0f) {
        auto* o = new MockParticleObject();
        for (int m = 0; m < 16; ++m) o->world[m] = 0.0f;
        o->world[0] = 1.0f; o->world[5] = 1.0f; o->world[10] = 1.0f; o->world[15] = 1.0f;
        o->world[12] = static_cast<float>(seed) * 12.0f;
        o->world[13] = static_cast<float>(seed) * -4.0f;
        o->uses_obj_scale = obj_sc;
        o->sync_fields(1u, o_scale, 1.0f, alpha);
        o->set_rng_state0(rng0);
        MockEmitterSpec em{};
        em.bucket_idx  = bkt;
        em.inst_count  = insts;
        em.vert_stride = 40u;
        em.local_space = local_sp;
        if (insts > 0u) {
            em.quad_bytes.resize(insts * 40u);
            for (size_t k = 0; k < em.quad_bytes.size(); ++k) {
                em.quad_bytes[k] = static_cast<uint8_t>((seed * 61u + k * 19u + bkt * 11u) & 0xFFu);
            }
        }
        o->emitters.push_back(std::move(em));
        return o;
    };

    for (bool verify : {false, true}) {
        test_reset_state(true);
        MockEngine eng;
        const auto b = setup_mock_engine(eng);

        std::vector<uint8_t> bkt_staging[3];
        for (int i = 0; i < 3; ++i) {
            bkt_staging[i].assign(0x20000u, 0u);
            uint8_t* bkt = eng.buckets + static_cast<size_t>(i) * CPdxParticleBucketLayout::kKnownExactSize;
            put_field<uintptr_t>(bkt, CPdxParticleBucketLayout::kStagingPtrOffset, reinterpret_cast<uintptr_t>(bkt_staging[i].data()));
            put_field<uint32_t>(bkt, CPdxParticleBucketLayout::kByteLenOffset, 0u);
            put_field<uint32_t>(bkt, CPdxParticleBucketLayout::kVertexStrideOffset, 0u);
            put_field<uint32_t>(bkt, CPdxParticleBucketLayout::kInstanceCountOffset, 0u);
        }

        const uint32_t ring_bytes = verify ? (1024u * 1024u) : 2048u;
        test_configure(b, true, ring_bytes, false, mock_orig_flush, mock_orig_direct, mock_orig_ribbon);
        test_configure_seg(true, 1024u * 1024u, false);
        test_configure_phase2(true, true, false, mock_orig_append);

        // 5 PassGroups: [Clean_0, Dirty_1, Clean_2, Dirty_3, Clean_4]
        MockTexGroupBlock tg[5]{};
        tg[0].init(1.0f,  100); // Clean_0 (3 draws: 100, 101, 102)
        tg[1].init(2.0f,  200); // Dirty_1 (2 draws: 200, 201)
        tg[2].init(1.25f, 300); // Clean_2 (3 draws: 300, 301, 302)
        tg[3].init(1.75f, 400); // Dirty_3 (2 draws: 400, 401)
        tg[4].init(1.5f,  500); // Clean_4 (2 draws: 500, 502)

        // Total 18 objects -> max_dirty_objs = 18 / 3 = 6; Dirty_1 (2) + Dirty_3 (2) = 4 <= 6!
        MockParticleObject* g0_o0 = make_obj(101u, 0u, 3u, false, false, 0x11110001u);
        MockParticleObject* g0_o1 = make_obj(102u, 1u, 2u, true,  false, 0x11110002u);
        MockParticleObject* g0_o2 = make_obj(103u, 0u, 2u, false, false, 0x11110003u);
        MockParticleObject* g0_o3 = make_obj(104u, 2u, 4u, true,  false, 0x11110004u);
        MockParticleObject* g0_o4 = make_obj(105u, 1u, 2u, false, false, 0x11110005u);

        MockParticleObject* g1_o0 = make_obj(201u, 0u, 3u, true,  true,  0x22220001u, 1.5f, 1.0f);
        MockParticleObject* g1_o1 = make_obj(202u, 1u, 4u, false, true,  0x22220002u, 1.5f, 1.0f);

        MockParticleObject* g2_o0 = make_obj(301u, 0u, 2u, true,  false, 0x33330001u);
        MockParticleObject* g2_o1 = make_obj(302u, 1u, 3u, false, false, 0x33330002u);
        MockParticleObject* g2_o2 = make_obj(303u, 2u, 2u, true,  false, 0x33330003u);
        MockParticleObject* g2_o3 = make_obj(304u, 0u, 3u, false, false, 0x33330004u);
        MockParticleObject* g2_o4 = make_obj(305u, 2u, 2u, false, false, 0x33330005u);

        MockParticleObject* g3_o0 = make_obj(401u, 0u, 3u, true,  true,  0x44440001u, 2.0f, 1.0f);
        MockParticleObject* g3_o1 = make_obj(402u, 1u, 2u, false, true,  0x44440002u, 2.0f, 1.0f);

        MockParticleObject* g4_o0 = make_obj(501u, 0u, 3u, true,  false, 0x55550001u);
        MockParticleObject* g4_o1 = make_obj(502u, 2u, 2u, false, false, 0x55550002u);
        MockParticleObject* g4_o2 = make_obj(503u, 0u, 2u, false, false, 0x55550003u);
        MockParticleObject* g4_o3 = make_obj(504u, 2u, 3u, true,  false, 0x55550004u);

        std::vector<MockParticleObject*> all_objs = {
            g0_o0, g0_o1, g0_o2, g0_o3, g0_o4,
            g1_o0, g1_o1,
            g2_o0, g2_o1, g2_o2, g2_o3, g2_o4,
            g3_o0, g3_o1,
            g4_o0, g4_o1, g4_o2, g4_o3
        };
        g_mock_all_objs = &all_objs;

        const void* g0_list[5] = { g0_o0->obj_buf, g0_o1->obj_buf, g0_o2->obj_buf, g0_o3->obj_buf, g0_o4->obj_buf };
        const void* g1_list[2] = { g1_o0->obj_buf, g1_o1->obj_buf };
        const void* g2_list[5] = { g2_o0->obj_buf, g2_o1->obj_buf, g2_o2->obj_buf, g2_o3->obj_buf, g2_o4->obj_buf };
        const void* g3_list[2] = { g3_o0->obj_buf, g3_o1->obj_buf };
        const void* g4_list[4] = { g4_o0->obj_buf, g4_o1->obj_buf, g4_o2->obj_buf, g4_o3->obj_buf };

        uint8_t camera[512]{};
        uint8_t lists[6 * Header::kKnownExactSize]{};
        uint8_t group_hdrs[6 * Header::kKnownExactSize]{};
        uint8_t pass_groups[5 * Group::kKnownExactSize]{};
        int16_t pass_order[5] = { 0, 1, 2, 3, 4 };

        auto set_group = [&](int idx, MockTexGroupBlock& tgb, const void** obj_arr, int32_t cnt) {
            uint8_t* g = pass_groups + static_cast<size_t>(idx) * Group::kKnownExactSize;
            put_field<uintptr_t>(g, Group::kTexGroupOffset, reinterpret_cast<uintptr_t>(tgb.tex_group));
            put_field<uintptr_t>(g + sizeof(uintptr_t), Header::kItemsOffset, reinterpret_cast<uintptr_t>(obj_arr));
            put_field<int32_t>(g + sizeof(uintptr_t), Header::kCapacityOffset, cnt);
            put_field<int32_t>(g, Group::kObjectCountOffset, cnt);
        };
        set_group(0, tg[0], g0_list, 5);
        set_group(1, tg[1], g1_list, 2);
        set_group(2, tg[2], g2_list, 5);
        set_group(3, tg[3], g3_list, 2);
        set_group(4, tg[4], g4_list, 4);

        uint8_t* l1 = lists + Header::kKnownExactSize;
        put_field<uintptr_t>(l1, Header::kItemsOffset, reinterpret_cast<uintptr_t>(pass_order));
        put_field<int32_t>(l1, Header::kCountOffset, 5);
        put_field<int32_t>(l1, Header::kCapacityOffset, 5);

        uint8_t* gh1 = group_hdrs + Header::kKnownExactSize;
        put_field<uintptr_t>(gh1, Header::kItemsOffset, reinterpret_cast<uintptr_t>(pass_groups));
        put_field<int32_t>(gh1, Header::kCountOffset, 5);
        put_field<int32_t>(gh1, Header::kCapacityOffset, 5);

        g_mock_pass_lists  = lists;
        g_mock_pass_groups = group_hdrs;

        ParticlePartialReuseTestBindings partial_cfg{};
        partial_cfg.build_quads       = mock_partial_build_quads;
        partial_cfg.uses_obj_scale    = mock_partial_uses_obj_scale;
        partial_cfg.check_batch_flush = mock_partial_check_batch_flush;
        partial_cfg.max_entries       = 32;
        partial_cfg.batching_enabled  = true;
        partial_cfg.can_no_overwrite  = true;

        test_configure_particle_reuse(mock_multi_group_render_particles, camera, lists, group_hdrs, verify);
        test_configure_particle_partial_reuse(&partial_cfg);
        set_particle_vb_rv2_reuse_epoch(mock_reuse_epoch);
        s_native_scopes = s_empty_scopes = 0;

        auto submit = [&]() {
            eng.events.clear();
            test_render_particle_pass(eng.renderer, camera, 1);
            std::vector<ReplayEvent> draws;
            for (const auto& ev : eng.events) {
                if (ev.kind == EventKind::DrawInst) draws.push_back(ev);
            }
            return draws;
        };

        // 1. Capture initial 5-group Bank (epoch = 31) + Mode 1 baseline verify
        s_reuse_epoch = 31u;
        const auto baseline = submit();
        check(baseline.size() == 12u, "5-group initial capture emits exact 12 draws");
        s_reuse_epoch = kLightBit | 31u;
        const auto mode1_clean = submit();
        check(draws_bit_equal(baseline, mode1_clean), "5-group Mode 1 clean replay bit-identical");

        MockBuffer* bank_vb_buf = (!verify && !mode1_clean.empty())
            ? static_cast<MockBuffer*>(mode1_clean[0].bound_vb) : nullptr;
        MockBuffer* bank_cb_buf = (!verify && !mode1_clean.empty())
            ? static_cast<MockBuffer*>(mode1_clean[0].bound_wm_cb) : nullptr;
        const uint32_t bank_vb_discards_init = bank_vb_buf ? bank_vb_buf->map_discard_count : 0u;
        const uint32_t bank_cb_discards_init = bank_cb_buf ? bank_cb_buf->map_discard_count : 0u;
        const std::vector<uint8_t> saved_g3_quads = g3_o0->emitters[0].quad_bytes;
        const float saved_g1_w12 = g1_o0->world[12];

        // 2. [MAJOR-01 + MINOR-02] Two non-adjacent dirty groups [Clean_0, Dirty_1, Clean_2, Dirty_3, Clean_4]
        //    - Dirty_1 mutates world[12] + object_scale
        //    - Dirty_3 mutates ONLY Sys::kRngState0Offset (inst + 0x20) + fresh emitter quad bytes
        //      (proving same-frame LIFO ABA with identical pointers/flags/scale/alpha/world[16] is caught!)
        g1_o0->world[12] = 912.5f;
        g1_o0->sync_fields(1u, 4.0f, 1.0f, 1.0f); // scale_x = 2.0 * 4.0 = 8.0
        g3_o0->set_rng_state0(0xDEADBEEFu);        // ONLY rng_state_0 changed in QueueInput!
        for (uint8_t& qb : g3_o0->emitters[0].quad_bytes) qb ^= 0x3Cu;

        const uint32_t vb_maps_before = eng.ctx.map_discard_calls;
        const uint32_t cb_maps_before = eng.ctx.cb_map_discard_calls;
        const uint32_t unmaps_before  = eng.ctx.unmap_calls;
        const uint64_t stats_maps_before = get_opt_particle_vb_stream_stats().map_discard_calls;

        const auto interleaved = submit();
        check(interleaved.size() == 12u,
              "[Clean_0, Dirty_1, Clean_2, Dirty_3, Clean_4] emits exact 12 interleaved draws");
        if (interleaved.size() == 12u && baseline.size() == 12u) {
            check(interleaved[0].tex_key == 100 && interleaved[1].tex_key == 101 && interleaved[2].tex_key == 102 &&
                  interleaved[3].tex_key == 200 && interleaved[4].tex_key == 201 &&
                  interleaved[5].tex_key == 300 && interleaved[6].tex_key == 301 && interleaved[7].tex_key == 302 &&
                  interleaved[8].tex_key == 400 && interleaved[9].tex_key == 401 &&
                  interleaved[10].tex_key == 500 && interleaved[11].tex_key == 502,
                  "multi-dirty interleaved tex_key order [100..102, 200..201, 300..302, 400..401, 500..502] exact");
            check(draws_bit_equal({ baseline[0], baseline[1], baseline[2] },
                                  { interleaved[0], interleaved[1], interleaved[2] }) &&
                  draws_bit_equal({ baseline[5], baseline[6], baseline[7] },
                                  { interleaved[5], interleaved[6], interleaved[7] }) &&
                  draws_bit_equal({ baseline[10], baseline[11] },
                                  { interleaved[10], interleaved[11] }),
                  "Clean_0, Clean_2, Clean_4 slices remain 100% bit-identical to retained Bank");
            check(interleaved[3].wm_snapshot[12] == 912.5f &&
                  interleaved[3].params[4] == 8.0f && interleaved[3].params[5] == 8.0f,
                  "Dirty_1 mutated transform and scale reflected accurately");
            check(interleaved[8].vb_snapshot != baseline[8].vb_snapshot,
                  "[MINOR-02] Dirty_3 LIFO ABA rng_state_0 mutation detected and re-streamed");

            if (!verify) {
                const uint32_t vb_map_delta = eng.ctx.map_discard_calls - vb_maps_before;
                const uint32_t cb_map_delta = eng.ctx.cb_map_discard_calls - cb_maps_before;
                const uint32_t unmap_delta  = eng.ctx.unmap_calls - unmaps_before;
                const uint64_t stats_map_delta = get_opt_particle_vb_stream_stats().map_discard_calls - stats_maps_before;
                check(vb_map_delta == 1u && stats_map_delta == 1u,
                      "[MAJOR-01] EXACT map_discard == 1 on VB across 2 non-adjacent dirty groups");
                check(cb_map_delta == 1u,
                      "[MAJOR-01] EXACT map_discard == 1 on CB across 2 non-adjacent dirty groups");
                check(unmap_delta == 2u && !eng.ctx.any_buf_mapped && !eng.ctx.cb_buf_mapped,
                      "[MAJOR-01] single VB+CB Unmap pair with balanced unmapped state");
                check(bank_vb_buf != nullptr && bank_cb_buf != nullptr &&
                      bank_vb_buf->map_discard_count == bank_vb_discards_init &&
                      bank_cb_buf->map_discard_count == bank_cb_discards_init,
                      "[MAJOR-01] ZERO Map(WRITE_DISCARD) on bank.vb and bank.cb");

                void* stream_vb = interleaved[3].bound_vb;
                void* stream_cb = interleaved[3].bound_wm_cb;
                check(stream_vb != nullptr && stream_cb != nullptr &&
                      stream_vb != bank_vb_buf && stream_cb != bank_cb_buf,
                      "Dirty_1 & Dirty_3 share streaming_d3d_vb/cb_ring_buf distinct from Bank");
                check(interleaved[0].bound_vb == bank_vb_buf && interleaved[2].bound_wm_cb == bank_cb_buf &&
                      interleaved[3].bound_vb == stream_vb   && interleaved[4].bound_pm_cb == stream_cb &&
                      interleaved[5].bound_vb == bank_vb_buf && interleaved[7].bound_pm_cb == bank_cb_buf &&
                      interleaved[8].bound_vb == stream_vb   && interleaved[9].bound_wm_cb == stream_cb &&
                      interleaved[10].bound_vb == bank_vb_buf && interleaved[11].bound_pm_cb == bank_cb_buf &&
                      interleaved[8].vb_offset >= interleaved[4].vb_offset + interleaved[4].inst_count * interleaved[4].vb_stride,
                      "Phase 2 rebinds VB/CB cleanly bank->stream->bank->stream->bank at non-overlapping offsets");
            }
        }
        {
            const auto rs = test_get_particle_reuse_stats();
            check(rs.partial_replays == 1u &&
                  rs.partial_dirty_groups == 2u &&
                  rs.partial_dirty_objs == 4u &&
                  rs.mismatches == 0u &&
                  (!verify ? (rs.partial_maps == 1u) : (rs.partial_maps == 0u)),
                  "multi-dirty telemetry exact (partial_replays=1, partial_maps=1, dirty_groups=2, 0 mismatches)");
        }

        // 3. Second multi-dirty frame with shared world-space CB matrix across Dirty_1 & Dirty_3
        g1_o1->sync_fields(1u, 1.5f, 1.0f, 0.75f);
        g3_o1->sync_fields(1u, 2.0f, 1.0f, 0.75f); // g1_o1 & g3_o1 share identical world-space wm across Clean_2!
        const uint32_t vb_maps_f2 = eng.ctx.map_discard_calls;
        const uint32_t cb_maps_f2 = eng.ctx.cb_map_discard_calls;
        const auto interleaved_f2 = submit();
        check(interleaved_f2.size() == 12u && test_particle_reuse_mismatches() == 0u,
              "cross-dirty-group CB cache sharing frame emits 12 draws with 0 mismatches");
        if (!verify) {
            check((eng.ctx.map_discard_calls - vb_maps_f2) == 1u &&
                  (eng.ctx.cb_map_discard_calls - cb_maps_f2) == 1u &&
                  test_get_particle_reuse_stats().partial_maps == 2u &&
                  test_get_particle_reuse_stats().partial_replays == 2u,
                  "second multi-dirty frame also performs exact 1 VB + 1 CB Map(WRITE_DISCARD)");
        }

        // 4a. Phase 1 Ribbon Barrier Abort on Dirty_3 (after Dirty_1 already pre-packed into streaming VB/CB!)
        g3_o0->ribbon_count = 1;
        const uint32_t orig_ribbons_before = eng.orig_ribbon_calls;
        const auto barrier_fallback = submit();
        g3_o0->ribbon_count = 0;
        check(barrier_fallback.size() == 12u &&
              eng.orig_ribbon_calls == orig_ribbons_before + 1u &&
              !eng.ctx.any_buf_mapped && !eng.ctx.cb_buf_mapped,
              "Phase 1 ribbon barrier on Dirty_3 cleanly aborts pre-pack without double-drawing Dirty_1 or leaking Map");
        if (!verify) {
            check(bank_vb_buf->map_discard_count == bank_vb_discards_init &&
                  bank_cb_buf->map_discard_count == bank_cb_discards_init &&
                  test_get_particle_reuse_stats().captured == 1u,
                  "Phase 1 ribbon barrier abort leaves bank.vb/cb 100% untouched (captured == 1)");
        }

        // 4b. Phase 1 Direct Barrier Abort on Dirty_3 (after Dirty_1 already pre-packed!)
        g3_o0->emitters[0].bucket_idx = 99u; // forces CheckBatchFlush -> draw_direct = 1!
        const uint32_t orig_direct_before = eng.orig_direct_calls;
        const auto direct_fallback = submit();
        g3_o0->emitters[0].bucket_idx = 0u;
        check(direct_fallback.size() == 11u &&
              eng.orig_direct_calls == orig_direct_before + 1u &&
              !eng.ctx.any_buf_mapped && !eng.ctx.cb_buf_mapped,
              "Phase 1 direct barrier on Dirty_3 cleanly aborts pre-pack without double-drawing Dirty_1 or leaking Map");
        if (!verify) {
            check(bank_vb_buf->map_discard_count == bank_vb_discards_init &&
                  bank_cb_buf->map_discard_count == bank_cb_discards_init &&
                  test_get_particle_reuse_stats().captured == 1u,
                  "Phase 1 direct barrier abort leaves bank.vb/cb 100% untouched (captured == 1)");

            // 4c. Phase 1 VB Ring Rollover Abort on Dirty_3 (280 B + 1,808 B = 2,088 B > 2,048 B ring!)
            g3_o0->emitters[0].inst_count = 45u;
            g3_o0->emitters[0].quad_bytes.assign(45u * 40u, 0xA5u);
            const uint64_t rollovers_before = get_opt_particle_vb_stream_stats().rollover_flushes;
            const auto rollover_fallback = submit();
            g3_o0->emitters[0].inst_count = 3u;
            g3_o0->emitters[0].quad_bytes = saved_g3_quads;
            for (uint8_t& qb : g3_o0->emitters[0].quad_bytes) qb ^= 0x3Cu;
            check(rollover_fallback.size() == 12u &&
                  get_opt_particle_vb_stream_stats().rollover_flushes > rollovers_before &&
                  !eng.ctx.any_buf_mapped && !eng.ctx.cb_buf_mapped &&
                  bank_vb_buf->map_discard_count == bank_vb_discards_init &&
                  bank_cb_buf->map_discard_count == bank_cb_discards_init &&
                  test_get_particle_reuse_stats().captured == 1u,
                  "Phase 1 VB ring rollover on Dirty_3 cleanly aborts pre-pack, falls back in exact order, and preserves Bank");
        }

        // 5. Revert Dirty_1 & Dirty_3 to initial capture values -> proves Bank survived completely intact!
        g1_o0->world[12] = saved_g1_w12;
        g1_o0->sync_fields(1u, 1.5f, 1.0f, 1.0f);
        g1_o1->sync_fields(1u, 1.5f, 1.0f, 1.0f);
        g3_o0->set_rng_state0(0x44440001u);
        g3_o0->emitters[0].quad_bytes = saved_g3_quads;
        g3_o1->sync_fields(1u, 2.0f, 1.0f, 1.0f);

        const uint32_t vb_maps_rev = eng.ctx.map_discard_calls;
        const auto reverted = submit();
        check(draws_bit_equal(baseline, reverted),
              "Bank stayed 100% bit-intact after multi-dirty single-Map frames and Phase 1 barrier abort");
        if (!verify) {
            check(eng.ctx.map_discard_calls == vb_maps_rev,
                  "reverted frame hits pure 0-Map Mode 1 from original Bank");
        }

        // 6. [MINOR-03] Pre-check max_entries > 16384 and can_no_overwrite == false inside partial_helpers_ready()
        g1_o0->world[12] = 555.0f;
        partial_cfg.max_entries = 16385; // exceeds 16384 limit!
        test_configure_particle_partial_reuse(&partial_cfg);
        const unsigned empty_before_max = s_empty_scopes;
        const auto fb_max_draws = submit();
        check(fb_max_draws.size() == 12u && s_empty_scopes == empty_before_max,
              "[MINOR-03] max_entries > 16384 rejected upfront in prepare() with zero wasted empty pass");

        // Re-dirty after Mode 3 recapture and test can_no_overwrite == false
        g1_o0->world[12] = 666.0f;
        partial_cfg.max_entries      = 32;
        partial_cfg.can_no_overwrite = false;
        test_configure_particle_partial_reuse(&partial_cfg);
        const unsigned empty_before_cno = s_empty_scopes;
        const auto fb_cno_draws = submit();
        check(fb_cno_draws.size() == 12u && s_empty_scopes == empty_before_cno,
              "[MINOR-03] can_no_overwrite == 0 rejected upfront in prepare() with zero wasted empty pass");

        check(test_particle_reuse_mismatches() == 0u,
              "zero mismatches across entire multi-non-adjacent-dirty-groups test suite");

        if (!verify) {
            const auto rs = test_get_particle_reuse_stats();
            check(rs.partial_maps <= rs.partial_replays && rs.partial_maps == 2u && rs.partial_replays == 2u,
                  "partial_maps <= partial_replays invariant holds");
            g_last_reuse_shutdown_log.clear();
            test_set_particle_reuse_log(&mock_capture_reuse_log);
            shutdown_opt_particle_vb_stream(false);
            check(g_last_reuse_shutdown_log.find("partial_replays=2 partial_maps=2") != std::string::npos &&
                  g_last_reuse_shutdown_log.find("vb_map_discard=") != std::string::npos,
                  "shutdown log records exact partial_replays=2 partial_maps=2 and vb_map_discard");
        } else {
            set_particle_vb_rv2_reuse_epoch(nullptr);
            test_reset_state(true);
        }
        check(g_live_buffers.empty(), "all COM buffers released cleanly after multi-non-adjacent-dirty suite");

        for (MockParticleObject* o : all_objs) delete o;
        g_mock_all_objs = nullptr;
    }
}

} // namespace

int main() {
    init_mock_vtbl();
    test_default_off_and_target_gates();
    test_batch_merge_and_byte_parity();
    test_order_barriers_direct_and_ribbon();
    test_ring_rollover();
    test_failure_and_fallback_paths();
    test_segmented_cb_ring_and_coalescing();
    test_phase2_fast_prep_and_fast_append();
    test_retained_particle_pass();
    test_partial_particle_reuse(false);
    test_partial_particle_reuse(true);
    test_multi_non_adjacent_dirty_single_map();
    test_real_v462_signatures();

    std::printf("test_particle_vb_stream: %d passed, %d failed\n", g_pass, g_fail);
    return (g_fail == 0) ? 0 : 1;
}
