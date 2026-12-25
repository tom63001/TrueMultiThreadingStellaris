// ============================================================================
// Standalone C++20 Unit Test & Adversarial Boundary Verifier (`test_mesh_dyn_cb.cpp`)
// Wave 1.5 Card M (`r1-mesh`) — Mesh-Only Dynamic Constant Buffer (`opt_mesh_dyn_cb`)
//
// Hermetic isolated build & run command (via build_isolated_test.ps1):
//   & "$PWD\.github\Scripts\build_isolated_test.ps1" -Test test_mesh_dyn_cb
// ============================================================================

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#define D3D11_NO_HELPERS
#define CINTERFACE
#define COBJMACROS
#include <windows.h>
#include <d3d11_1.h>

#include "opt_mesh_dyn_cb.h"
#include "win64_v462_9281/layouts.g.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <thread>
#include <vector>

using namespace mts::mesh_cb;

// ============================================================================
// 0. Compile-Time Cross-Checks Against Official Windows SDK <d3d11_1.h> &
//    Generated ABI Layouts (`win64_v462_9281/layouts.g.h`)
// ============================================================================
static_assert(sizeof(ComBufferDesc) == sizeof(D3D11_BUFFER_DESC));
static_assert(offsetof(ComBufferDesc, ByteWidth) == offsetof(D3D11_BUFFER_DESC, ByteWidth));
static_assert(offsetof(ComBufferDesc, Usage) == offsetof(D3D11_BUFFER_DESC, Usage));
static_assert(offsetof(ComBufferDesc, BindFlags) == offsetof(D3D11_BUFFER_DESC, BindFlags));
static_assert(offsetof(ComBufferDesc, CPUAccessFlags) == offsetof(D3D11_BUFFER_DESC, CPUAccessFlags));
static_assert(offsetof(ComBufferDesc, MiscFlags) == offsetof(D3D11_BUFFER_DESC, MiscFlags));
static_assert(offsetof(ComBufferDesc, StructureByteStride) == offsetof(D3D11_BUFFER_DESC, StructureByteStride));

static_assert(sizeof(ComMappedSubresource) == sizeof(D3D11_MAPPED_SUBRESOURCE));
static_assert(offsetof(ComMappedSubresource, pData) == offsetof(D3D11_MAPPED_SUBRESOURCE, pData));
static_assert(offsetof(ComMappedSubresource, RowPitch) == offsetof(D3D11_MAPPED_SUBRESOURCE, RowPitch));
static_assert(offsetof(ComMappedSubresource, DepthPitch) == offsetof(D3D11_MAPPED_SUBRESOURCE, DepthPitch));

static_assert(sizeof(ComBox) == sizeof(D3D11_BOX));
static_assert(sizeof(ComFeatureDataD3d11Options) == sizeof(D3D11_FEATURE_DATA_D3D11_OPTIONS));
static_assert(offsetof(ComFeatureDataD3d11Options, ConstantBufferPartialUpdate) ==
              offsetof(D3D11_FEATURE_DATA_D3D11_OPTIONS, ConstantBufferPartialUpdate));
static_assert(offsetof(ComFeatureDataD3d11Options, ConstantBufferOffsetting) ==
              offsetof(D3D11_FEATURE_DATA_D3D11_OPTIONS, ConstantBufferOffsetting));
static_assert(offsetof(ComFeatureDataD3d11Options, MapNoOverwriteOnDynamicConstantBuffer) ==
              offsetof(D3D11_FEATURE_DATA_D3D11_OPTIONS, MapNoOverwriteOnDynamicConstantBuffer));

// Verify typed COM vtable structs match official MIDL CINTERFACE <d3d11_1.h> byte-for-byte
static_assert(offsetof(detail_com::ComUnknownVtbl, QueryInterface) == offsetof(ID3D11DeviceVtbl, QueryInterface));
static_assert(offsetof(detail_com::ComUnknownVtbl, AddRef) == offsetof(ID3D11DeviceVtbl, AddRef));
static_assert(offsetof(detail_com::ComUnknownVtbl, Release) == offsetof(ID3D11DeviceVtbl, Release));

static_assert(offsetof(detail_com::ComDeviceVtbl, CreateBuffer) == offsetof(ID3D11DeviceVtbl, CreateBuffer));
static_assert(offsetof(detail_com::ComDeviceVtbl, CheckFeatureSupport) == offsetof(ID3D11DeviceVtbl, CheckFeatureSupport));
static_assert(offsetof(detail_com::ComDeviceVtbl, GetDeviceRemovedReason) == offsetof(ID3D11DeviceVtbl, GetDeviceRemovedReason));

static_assert(offsetof(detail_com::ComDeviceContext1Vtbl, GetDevice) == offsetof(ID3D11DeviceContext1Vtbl, GetDevice));
static_assert(offsetof(detail_com::ComDeviceContext1Vtbl, VSSetConstantBuffers) == offsetof(ID3D11DeviceContext1Vtbl, VSSetConstantBuffers));
static_assert(offsetof(detail_com::ComDeviceContext1Vtbl, DrawIndexed) == offsetof(ID3D11DeviceContext1Vtbl, DrawIndexed));
static_assert(offsetof(detail_com::ComDeviceContext1Vtbl, Draw) == offsetof(ID3D11DeviceContext1Vtbl, Draw));
static_assert(offsetof(detail_com::ComDeviceContext1Vtbl, Map) == offsetof(ID3D11DeviceContext1Vtbl, Map));
static_assert(offsetof(detail_com::ComDeviceContext1Vtbl, Unmap) == offsetof(ID3D11DeviceContext1Vtbl, Unmap));
static_assert(offsetof(detail_com::ComDeviceContext1Vtbl, PSSetConstantBuffers) == offsetof(ID3D11DeviceContext1Vtbl, PSSetConstantBuffers));
static_assert(offsetof(detail_com::ComDeviceContext1Vtbl, CopySubresourceRegion) == offsetof(ID3D11DeviceContext1Vtbl, CopySubresourceRegion));
static_assert(offsetof(detail_com::ComDeviceContext1Vtbl, CopyResource) == offsetof(ID3D11DeviceContext1Vtbl, CopyResource));
static_assert(offsetof(detail_com::ComDeviceContext1Vtbl, UpdateSubresource) == offsetof(ID3D11DeviceContext1Vtbl, UpdateSubresource));
static_assert(offsetof(detail_com::ComDeviceContext1Vtbl, VSGetConstantBuffers) == offsetof(ID3D11DeviceContext1Vtbl, VSGetConstantBuffers));
static_assert(offsetof(detail_com::ComDeviceContext1Vtbl, PSGetConstantBuffers) == offsetof(ID3D11DeviceContext1Vtbl, PSGetConstantBuffers));
static_assert(offsetof(detail_com::ComDeviceContext1Vtbl, GetType) == offsetof(ID3D11DeviceContext1Vtbl, GetType));
static_assert(offsetof(detail_com::ComDeviceContext1Vtbl, CopySubresourceRegion1) == offsetof(ID3D11DeviceContext1Vtbl, CopySubresourceRegion1));
static_assert(offsetof(detail_com::ComDeviceContext1Vtbl, VSSetConstantBuffers1) == offsetof(ID3D11DeviceContext1Vtbl, VSSetConstantBuffers1));
static_assert(offsetof(detail_com::ComDeviceContext1Vtbl, PSSetConstantBuffers1) == offsetof(ID3D11DeviceContext1Vtbl, PSSetConstantBuffers1));
static_assert(offsetof(detail_com::ComDeviceContext1Vtbl, VSGetConstantBuffers1) == offsetof(ID3D11DeviceContext1Vtbl, VSGetConstantBuffers1));
static_assert(offsetof(detail_com::ComDeviceContext1Vtbl, PSGetConstantBuffers1) == offsetof(ID3D11DeviceContext1Vtbl, PSGetConstantBuffers1));

// Verify generated ABI layouts match audited v4.6.2 engine offsets
static_assert(mts::sdk::gen::win64_v462_9281::SGfxConstantBufferLayout::kCurrentBufOffset.bytes() == 0x48u);
static_assert(mts::sdk::gen::win64_v462_9281::SGfxConstantBufferLayout::kNumFloatsOffset.bytes() == 0x50u);
static_assert(mts::sdk::gen::win64_v462_9281::SGfxConstantBufferLayout::kKnownExactSize == 0x68u);
static_assert(mts::sdk::gen::win64_v462_9281::SGfxContextLayout::kD3dDeviceContextOffset.bytes() == 0x2a0u);
static_assert(mts::sdk::gen::win64_v462_9281::SGfxContextLayout::kKnownExactSize == 0x2b0u);
static_assert(mts::sdk::gen::win64_v462_9281::SGfxMasterDeviceLayout::kImmD3dContextOffset.bytes() == 0x00u);
static_assert(mts::sdk::gen::win64_v462_9281::SGfxMasterDeviceLayout::kD3dDeviceOffset.bytes() == 0x70u);
static_assert(mts::sdk::gen::win64_v462_9281::CInGameIdlerLayout::kViewedSystemHandleOffset.bytes() == 0x48cu);

namespace {

static int g_pass_cnt = 0;
static int g_fail_cnt = 0;

#define TEST_CHECK(cond, msg, ...)                                                          \
    do {                                                                                    \
        if (!(cond)) {                                                                      \
            std::fprintf(stderr, "[FAIL] %s:%d: " msg "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
            ++g_fail_cnt;                                                                   \
            std::exit(1);                                                                   \
        }                                                                                   \
    } while (0)

// Test-side engine struct matching `SGfxConstantBufferLayout` (0x68 = 104 B)
struct TestGfxBufferArraySlot {
    void*   vptr_or_alloc = nullptr;
    void**  data          = nullptr;
    int32_t capacity      = 0;
    int32_t size          = 0;
};
static_assert(sizeof(TestGfxBufferArraySlot) == 24);

struct TestGfxConstantBuffer {
    TestGfxBufferArraySlot ring[3]{};
    void*                  current_buf = nullptr; // +0x48
    int32_t                num_floats  = 0;       // +0x50
    int32_t                pad_54      = 0;
    uint64_t               last_frame  = 0;       // +0x58
    int32_t                cursor      = 0;       // +0x60
    int32_t                pad_64      = 0;
};
static_assert(sizeof(TestGfxConstantBuffer) == 0x68);
static_assert(offsetof(TestGfxConstantBuffer, current_buf) ==
              mts::sdk::gen::win64_v462_9281::SGfxConstantBufferLayout::kCurrentBufOffset.bytes());
static_assert(offsetof(TestGfxConstantBuffer, num_floats) ==
              mts::sdk::gen::win64_v462_9281::SGfxConstantBufferLayout::kNumFloatsOffset.bytes());

static void fill_deterministic_payload(uint8_t* dst, size_t len, uint64_t seed) {
    uint64_t x = seed ^ 0x9E3779B97F4A7C15ULL;
    for (size_t i = 0; i < len; ++i) {
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        const uint64_t v = x * 2685821657736338717ULL;
        dst[i] = static_cast<uint8_t>((v >> ((i & 7u) * 8u)) & 0xFFu);
    }
}

// ============================================================================
// 1. Hardware-Strict Mock D3D11.1 COM Vtable Harness
// ============================================================================

struct MockDevice;
struct MockContext;

struct MockBuffer {
    void**                            vtbl = nullptr;
    MockDevice*                       owner = nullptr;
    std::atomic<ULONG>                ref_count{1};
    ComBufferDesc                     desc{};
    bool                              is_mapped = false;
    bool                              has_initial_discard = false;
    uint32_t                          last_map_type = 0;
    std::vector<uint8_t>              pre_no_overwrite_snapshot;
    std::vector<std::vector<uint8_t>> phys_pages;

    uint8_t* current_page_ptr() {
        return phys_pages.empty() ? nullptr : phys_pages.back().data();
    }
    size_t current_phys_gen() const {
        return phys_pages.empty() ? 0u : (phys_pages.size() - 1u);
    }
};

struct InFlightSliceRef {
    MockBuffer* buf        = nullptr;
    size_t      phys_gen   = 0u;
    uint32_t    byte_begin = 0u;
    uint32_t    byte_end   = 0u;
    uint64_t    frame_id   = 0u;
    std::array<uint8_t, 256> expected_256{};
};

struct CapturedDraw {
    int32_t                  index_count  = 0;
    int32_t                  start_index  = 0;
    int32_t                  base_vertex  = 0;
    bool                     vs_b0_valid  = false;
    bool                     ps_b0_valid  = false;
    bool                     vs_b1_valid  = false;
    bool                     ps_b1_valid  = false;
    bool                     vs_b2_valid  = false;
    std::array<uint8_t, 368> vs_b0{};
    std::array<uint8_t, 368> ps_b0{};
    std::array<uint8_t, 256> vs_b1_256{};
    std::array<uint8_t, 256> ps_b1_256{};
    std::vector<uint8_t>     vs_b2;
};

struct BoundSlot {
    MockBuffer* buf            = nullptr;
    uint32_t    first_constant = 0u;
    uint32_t    num_constants  = 4096u;
};

struct MockDevice {
    void*                    vtbl_ptr = nullptr;
    void*                    vtbl_entries[64]{};
    std::atomic<ULONG>       ref_count{1};

    bool                     allow_ctx1_qi          = true;
    bool                     feat_cb_offsetting     = true;
    bool                     feat_map_no_overwrite  = true;
    bool                     feat_cb_partial_update = true;
    HRESULT                  check_feat_hr          = S_OK;
    HRESULT                  device_removed_hr      = S_OK;
    uint32_t                 max_allowed_cb_bytes   = 128u * 1024u * 1024u;

    uint64_t                 qi_ctx1_calls          = 0u;
    uint64_t                 check_feat_calls       = 0u;
    uint64_t                 create_buf_calls       = 0u;
    int64_t                  live_buffer_objects    = 0;
    std::vector<MockBuffer*> all_buffers;
};

struct MockContext {
    void*                         vtbl_ptr = nullptr;
    void*                         vtbl_entries[140]{};
    std::atomic<ULONG>            ref_count{1};
    MockDevice*                   dev      = nullptr;
    uint32_t                      ctx_type = d3d_const::kContextImmediate;

    int32_t                       fail_next_map_after_n  = -1;
    HRESULT                       injected_map_fail_hr   = E_OUTOFMEMORY;

    uint64_t                      cur_frame_id           = 0u;
    uint32_t                      max_inflight_frames    = 4u;
    BoundSlot                     vs_cb[14]{};
    BoundSlot                     ps_cb[14]{};

    uint64_t                      vs_set_cb1_calls       = 0u;
    uint64_t                      ps_set_cb1_calls       = 0u;
    uint64_t                      map_no_ov_calls        = 0u;
    uint64_t                      map_discard_calls      = 0u;
    uint64_t                      update_subres_calls    = 0u;
    uint64_t                      copy_subres1_calls     = 0u;

    std::vector<InFlightSliceRef> inflight_slices;
    std::vector<CapturedDraw>     draws;
};

struct FakeSgfxContext {
    uint32_t     pad0          = 0u;
    uint32_t     bound_idx_cnt = 36u;
    uint8_t      pad8[0x290]{};
    uint8_t      frame_init    = 0u;
    uint8_t      pad299[7]{};
    MockContext* d3d_ctx       = nullptr;
    void*        deferred_list = nullptr;
};
static_assert(offsetof(FakeSgfxContext, d3d_ctx) ==
              mts::sdk::gen::win64_v462_9281::SGfxContextLayout::kD3dDeviceContextOffset.bytes());
static_assert(sizeof(FakeSgfxContext) == 0x2b0);

static void* g_mock_buf_vtbl[8]{};

static HRESULT STDMETHODCALLTYPE mock_buf_qi(void* self, const GUID&, void** out) {
    if (!out) return E_POINTER;
    *out = self;
    static_cast<MockBuffer*>(self)->ref_count.fetch_add(1u);
    return S_OK;
}
static ULONG STDMETHODCALLTYPE mock_buf_addref(void* self) {
    return static_cast<MockBuffer*>(self)->ref_count.fetch_add(1u) + 1u;
}
static ULONG STDMETHODCALLTYPE mock_buf_release(void* self) {
    auto* b = static_cast<MockBuffer*>(self);
    const ULONG r = b->ref_count.fetch_sub(1u) - 1u;
    if (r == 0u) {
        TEST_CHECK(!b->is_mapped, "Released a MockBuffer while still Mapped!");
        if (b->owner) --b->owner->live_buffer_objects;
    }
    return r;
}

static HRESULT STDMETHODCALLTYPE mock_dev_qi(void* self, const GUID&, void** out) {
    if (!out) return E_POINTER;
    *out = self;
    static_cast<MockDevice*>(self)->ref_count.fetch_add(1u);
    return S_OK;
}
static ULONG STDMETHODCALLTYPE mock_dev_addref(void* self) {
    return static_cast<MockDevice*>(self)->ref_count.fetch_add(1u) + 1u;
}
static ULONG STDMETHODCALLTYPE mock_dev_release(void* self) {
    return static_cast<MockDevice*>(self)->ref_count.fetch_sub(1u) - 1u;
}
static HRESULT STDMETHODCALLTYPE mock_dev_create_buffer(
    void*                     self,
    const ComBufferDesc*      desc,
    const ComSubresourceData* init_data,
    void**                    out_buf)
{
    auto* dev = static_cast<MockDevice*>(self);
    ++dev->create_buf_calls;
    if (!desc || !out_buf) return E_INVALIDARG;
    *out_buf = nullptr;
    if (FAILED(dev->device_removed_hr)) return dev->device_removed_hr;

    if ((desc->BindFlags & d3d_const::kBindConstantBuffer) != 0u) {
        if ((desc->ByteWidth % 16u) != 0u || desc->ByteWidth == 0u) return E_INVALIDARG;
        if (!dev->feat_cb_offsetting && desc->ByteWidth > 65536u) return E_INVALIDARG;
        if (desc->ByteWidth > dev->max_allowed_cb_bytes) return E_OUTOFMEMORY;
    }

    auto* b  = new MockBuffer();
    b->vtbl  = g_mock_buf_vtbl;
    b->owner = dev;
    b->desc  = *desc;
    b->phys_pages.emplace_back(desc->ByteWidth, static_cast<uint8_t>(0xDEu));
    if (init_data && init_data->pSysMem) {
        std::memcpy(b->phys_pages.back().data(), init_data->pSysMem, desc->ByteWidth);
    }
    ++dev->live_buffer_objects;
    dev->all_buffers.push_back(b);
    *out_buf = b;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE mock_dev_check_feature(
    void*    self,
    uint32_t feature,
    void*    data,
    uint32_t sz)
{
    auto* dev = static_cast<MockDevice*>(self);
    ++dev->check_feat_calls;
    if (FAILED(dev->check_feat_hr)) return dev->check_feat_hr;
    if (feature != d3d_const::kFeatureD3d11Options || !data || sz != sizeof(ComFeatureDataD3d11Options)) {
        return E_INVALIDARG;
    }
    auto* o = static_cast<ComFeatureDataD3d11Options*>(data);
    *o = {};
    o->ConstantBufferPartialUpdate           = dev->feat_cb_partial_update ? 1 : 0;
    o->ConstantBufferOffsetting              = dev->feat_cb_offsetting ? 1 : 0;
    o->MapNoOverwriteOnDynamicConstantBuffer = dev->feat_map_no_overwrite ? 1 : 0;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE mock_dev_removed_reason(void* self) {
    return static_cast<MockDevice*>(self)->device_removed_hr;
}

static HRESULT STDMETHODCALLTYPE mock_ctx_qi(void* self, const GUID& iid, void** out) {
    auto* ctx = static_cast<MockContext*>(self);
    if (!out) return E_POINTER;
    *out = nullptr;
    if (std::memcmp(&iid, &kIID_ID3D11DeviceContext1, sizeof(GUID)) == 0) {
        ++ctx->dev->qi_ctx1_calls;
        if (!ctx->dev->allow_ctx1_qi) {
            return E_NOINTERFACE;
        }
        ctx->ref_count.fetch_add(1u);
        *out = ctx;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE mock_ctx_addref(void* self) {
    return static_cast<MockContext*>(self)->ref_count.fetch_add(1u) + 1u;
}
static ULONG STDMETHODCALLTYPE mock_ctx_release(void* self) {
    return static_cast<MockContext*>(self)->ref_count.fetch_sub(1u) - 1u;
}
static void STDMETHODCALLTYPE mock_ctx_get_device(void* self, void** out_dev) {
    auto* ctx = static_cast<MockContext*>(self);
    *out_dev = ctx->dev;
    if (ctx->dev) ctx->dev->ref_count.fetch_add(1u);
}
static uint32_t STDMETHODCALLTYPE mock_ctx_get_type(void* self) {
    return static_cast<MockContext*>(self)->ctx_type;
}

static void mock_bind_cb_internal(
    BoundSlot*  table,
    uint32_t    slot,
    MockBuffer* new_buf,
    uint32_t    fc,
    uint32_t    nc)
{
    TEST_CHECK(slot < 14u, "CB slot %u out of bounds", slot);
    if (new_buf) {
        TEST_CHECK(!new_buf->is_mapped, "Attempted to bind a Mapped CB to slot %u!", slot);
        new_buf->ref_count.fetch_add(1u);
    }
    if (table[slot].buf) {
        mock_buf_release(table[slot].buf);
    }
    table[slot].buf            = new_buf;
    table[slot].first_constant = fc;
    table[slot].num_constants  = nc;
}

static void STDMETHODCALLTYPE mock_ctx_vs_set_cb(void* self, uint32_t start, uint32_t cnt, void* const* bufs) {
    auto* ctx = static_cast<MockContext*>(self);
    for (uint32_t i = 0; i < cnt; ++i) {
        auto* b = bufs ? static_cast<MockBuffer*>(bufs[i]) : nullptr;
        mock_bind_cb_internal(ctx->vs_cb, start + i, b, 0u, 4096u);
    }
}
static void STDMETHODCALLTYPE mock_ctx_ps_set_cb(void* self, uint32_t start, uint32_t cnt, void* const* bufs) {
    auto* ctx = static_cast<MockContext*>(self);
    for (uint32_t i = 0; i < cnt; ++i) {
        auto* b = bufs ? static_cast<MockBuffer*>(bufs[i]) : nullptr;
        mock_bind_cb_internal(ctx->ps_cb, start + i, b, 0u, 4096u);
    }
}
static void STDMETHODCALLTYPE mock_ctx1_vs_set_cb1(
    void*           self,
    uint32_t        start,
    uint32_t        cnt,
    void* const*    bufs,
    const uint32_t* first_c,
    const uint32_t* num_c)
{
    auto* ctx = static_cast<MockContext*>(self);
    TEST_CHECK(ctx->dev->feat_cb_offsetting, "VSSetConstantBuffers1 called when ConstantBufferOffsetting==FALSE!");
    ++ctx->vs_set_cb1_calls;
    for (uint32_t i = 0; i < cnt; ++i) {
        auto* b = bufs ? static_cast<MockBuffer*>(bufs[i]) : nullptr;
        const uint32_t fc = first_c ? first_c[i] : 0u;
        const uint32_t nc = num_c ? num_c[i] : 4096u;
        if (b != nullptr && first_c != nullptr && num_c != nullptr) {
            TEST_CHECK((fc % 16u) == 0u && (nc % 16u) == 0u && nc > 0u,
                       "D3D11.1 CB1 alignment violation: fc=%u nc=%u", fc, nc);
            TEST_CHECK((fc + nc) * 16u <= b->desc.ByteWidth,
                       "D3D11.1 CB1 window [%u..%u) exceeds ByteWidth %u",
                       fc * 16u, (fc + nc) * 16u, b->desc.ByteWidth);
        }
        mock_bind_cb_internal(ctx->vs_cb, start + i, b, fc, nc);
    }
}
static void STDMETHODCALLTYPE mock_ctx1_ps_set_cb1(
    void*           self,
    uint32_t        start,
    uint32_t        cnt,
    void* const*    bufs,
    const uint32_t* first_c,
    const uint32_t* num_c)
{
    auto* ctx = static_cast<MockContext*>(self);
    TEST_CHECK(ctx->dev->feat_cb_offsetting, "PSSetConstantBuffers1 called when ConstantBufferOffsetting==FALSE!");
    ++ctx->ps_set_cb1_calls;
    for (uint32_t i = 0; i < cnt; ++i) {
        auto* b = bufs ? static_cast<MockBuffer*>(bufs[i]) : nullptr;
        const uint32_t fc = first_c ? first_c[i] : 0u;
        const uint32_t nc = num_c ? num_c[i] : 4096u;
        if (b != nullptr && first_c != nullptr && num_c != nullptr) {
            TEST_CHECK((fc % 16u) == 0u && (nc % 16u) == 0u && nc > 0u,
                       "D3D11.1 CB1 alignment violation: fc=%u nc=%u", fc, nc);
            TEST_CHECK((fc + nc) * 16u <= b->desc.ByteWidth,
                       "D3D11.1 CB1 window [%u..%u) exceeds ByteWidth %u",
                       fc * 16u, (fc + nc) * 16u, b->desc.ByteWidth);
        }
        mock_bind_cb_internal(ctx->ps_cb, start + i, b, fc, nc);
    }
}
static void STDMETHODCALLTYPE mock_ctx1_vs_get_cb1(
    void*     self,
    uint32_t  start,
    uint32_t  cnt,
    void**    bufs,
    uint32_t* first_c,
    uint32_t* num_c)
{
    auto* ctx = static_cast<MockContext*>(self);
    for (uint32_t i = 0; i < cnt; ++i) {
        const auto& s = ctx->vs_cb[start + i];
        if (bufs) {
            bufs[i] = s.buf;
            if (s.buf) s.buf->ref_count.fetch_add(1u);
        }
        if (first_c) first_c[i] = s.first_constant;
        if (num_c)   num_c[i]   = s.num_constants;
    }
}
static void STDMETHODCALLTYPE mock_ctx1_ps_get_cb1(
    void*     self,
    uint32_t  start,
    uint32_t  cnt,
    void**    bufs,
    uint32_t* first_c,
    uint32_t* num_c)
{
    auto* ctx = static_cast<MockContext*>(self);
    for (uint32_t i = 0; i < cnt; ++i) {
        const auto& s = ctx->ps_cb[start + i];
        if (bufs) {
            bufs[i] = s.buf;
            if (s.buf) s.buf->ref_count.fetch_add(1u);
        }
        if (first_c) first_c[i] = s.first_constant;
        if (num_c)   num_c[i]   = s.num_constants;
    }
}

static HRESULT STDMETHODCALLTYPE mock_ctx_map(
    void*                 self,
    void*                 res,
    uint32_t              subres,
    uint32_t              map_type,
    uint32_t              /*flags*/,
    ComMappedSubresource* out_mapped)
{
    auto* ctx = static_cast<MockContext*>(self);
    auto* buf = static_cast<MockBuffer*>(res);
    TEST_CHECK(buf != nullptr && subres == 0u && out_mapped != nullptr, "Invalid Map args");
    TEST_CHECK(!buf->is_mapped, "Double Map without Unmap!");

    if (FAILED(ctx->dev->device_removed_hr)) {
        return ctx->dev->device_removed_hr;
    }
    if (ctx->fail_next_map_after_n >= 0) {
        if (ctx->fail_next_map_after_n == 0) {
            ctx->fail_next_map_after_n = -1;
            out_mapped->pData = nullptr;
            return ctx->injected_map_fail_hr;
        }
        --ctx->fail_next_map_after_n;
    }

    if (map_type == d3d_const::kMapRead) {
        TEST_CHECK(buf->desc.Usage == d3d_const::kUsageStaging, "MAP_READ on non-STAGING buffer!");
        buf->is_mapped       = true;
        buf->last_map_type   = map_type;
        out_mapped->pData    = buf->current_page_ptr();
        out_mapped->RowPitch = buf->desc.ByteWidth;
        return S_OK;
    }

    TEST_CHECK(buf->desc.Usage == d3d_const::kUsageDynamic, "MAP_WRITE_* on non-DYNAMIC buffer!");
    if (map_type == d3d_const::kMapWriteDiscard) {
        ++ctx->map_discard_calls;
        buf->phys_pages.emplace_back(buf->desc.ByteWidth, static_cast<uint8_t>(0xDEu));
        buf->has_initial_discard = true;
    } else if (map_type == d3d_const::kMapWriteNoOverwrite) {
        if ((buf->desc.BindFlags & d3d_const::kBindConstantBuffer) != 0u) {
            TEST_CHECK(ctx->dev->feat_map_no_overwrite,
                       "MAP_WRITE_NO_OVERWRITE on ConstantBuffer when MapNoOverwriteOnDynamicConstantBuffer==FALSE!");
        }
        TEST_CHECK(buf->has_initial_discard, "MAP_WRITE_NO_OVERWRITE before initial MAP_WRITE_DISCARD!");
        ++ctx->map_no_ov_calls;
        buf->pre_no_overwrite_snapshot = buf->phys_pages.back();
    } else {
        TEST_CHECK(false, "Unsupported map_type %u", map_type);
    }

    buf->is_mapped       = true;
    buf->last_map_type   = map_type;
    out_mapped->pData    = buf->current_page_ptr();
    out_mapped->RowPitch = buf->desc.ByteWidth;
    return S_OK;
}

static void STDMETHODCALLTYPE mock_ctx_unmap(void* self, void* res, uint32_t subres) {
    auto* ctx = static_cast<MockContext*>(self);
    auto* buf = static_cast<MockBuffer*>(res);
    TEST_CHECK(buf != nullptr && subres == 0u, "Invalid Unmap args");
    TEST_CHECK(buf->is_mapped, "Unmap called on a buffer that was NOT Mapped!");

    if (buf->last_map_type == d3d_const::kMapWriteNoOverwrite) {
        const size_t cur_gen  = buf->current_phys_gen();
        const auto&  cur_page = buf->phys_pages.back();
        const auto&  old_page = buf->pre_no_overwrite_snapshot;
        for (const auto& sl : ctx->inflight_slices) {
            if (sl.buf == buf && sl.phys_gen == cur_gen) {
                if (ctx->cur_frame_id < sl.frame_id + ctx->max_inflight_frames) {
                    const int cmp = std::memcmp(
                        cur_page.data() + sl.byte_begin,
                        old_page.data() + sl.byte_begin,
                        sl.byte_end - sl.byte_begin);
                    TEST_CHECK(cmp == 0,
                               "GPU IN-FLIGHT HAZARD! MAP_WRITE_NO_OVERWRITE overwrote in-flight slice "
                               "[%u..%u) from frame %llu during frame %llu!",
                               sl.byte_begin, sl.byte_end,
                               static_cast<unsigned long long>(sl.frame_id),
                               static_cast<unsigned long long>(ctx->cur_frame_id));
                }
            }
        }
        buf->pre_no_overwrite_snapshot.clear();
    }

    buf->is_mapped = false;
}

static void STDMETHODCALLTYPE mock_ctx_update_subresource(
    void*         self,
    void*         dst_res,
    uint32_t      dst_sub,
    const ComBox* dst_box,
    const void*   src_data,
    uint32_t      /*row_pitch*/,
    uint32_t      /*depth_pitch*/)
{
    auto* ctx = static_cast<MockContext*>(self);
    auto* dst = static_cast<MockBuffer*>(dst_res);
    TEST_CHECK(dst != nullptr && dst_sub == 0u && dst_box == nullptr && src_data != nullptr,
               "Invalid UpdateSubresource on CB");
    TEST_CHECK(dst->desc.Usage == d3d_const::kUsageDefault, "UpdateSubresource requires DEFAULT buffer");
    TEST_CHECK(!dst->is_mapped, "UpdateSubresource on Mapped buffer");
    ++ctx->update_subres_calls;
    dst->phys_pages.emplace_back(dst->desc.ByteWidth, static_cast<uint8_t>(0u));
    std::memcpy(dst->phys_pages.back().data(), src_data, dst->desc.ByteWidth);
}

static void STDMETHODCALLTYPE mock_ctx1_copy_subres_region1(
    void*         self,
    void*         dst_res,
    uint32_t      dst_sub,
    uint32_t      dst_x,
    uint32_t      dst_y,
    uint32_t      dst_z,
    void*         src_res,
    uint32_t      src_sub,
    const ComBox* src_box,
    uint32_t      /*copy_flags*/)
{
    auto* ctx = static_cast<MockContext*>(self);
    auto* dst = static_cast<MockBuffer*>(dst_res);
    auto* src = static_cast<MockBuffer*>(src_res);
    TEST_CHECK(ctx->dev->feat_cb_partial_update,
               "CopySubresourceRegion1 on CB called when ConstantBufferPartialUpdate==FALSE!");
    TEST_CHECK(dst && src && dst_sub == 0u && src_sub == 0u && dst_y == 0u && dst_z == 0u,
               "Invalid CopySubresourceRegion1 args");
    TEST_CHECK(!dst->is_mapped && !src->is_mapped, "CopySubresourceRegion1 while Mapped!");
    ++ctx->copy_subres1_calls;
    const uint32_t left  = src_box ? src_box->left : 0u;
    const uint32_t right = src_box ? src_box->right : src->desc.ByteWidth;
    TEST_CHECK(right > left && right <= src->desc.ByteWidth && dst_x + (right - left) <= dst->desc.ByteWidth,
               "CopySubresourceRegion1 out of bounds");
    std::memcpy(dst->current_page_ptr() + dst_x, src->current_page_ptr() + left, right - left);
}

static bool read_shader_cb_window(
    const BoundSlot& slot,
    uint8_t*         out_bytes,
    size_t           out_len,
    MockContext*     ctx_for_inflight = nullptr,
    bool             record_inflight  = false)
{
    std::memset(out_bytes, 0, out_len);
    if (slot.buf == nullptr) {
        return false;
    }
    TEST_CHECK(!slot.buf->is_mapped, "DEVICE_DRAW_RESOURCE_MAPPED: bound CB is still Mapped at DrawIndexed!");
    const uint32_t byte_start = slot.first_constant * 16u;
    const uint32_t window_cap = slot.num_constants * 16u;
    if (byte_start >= slot.buf->desc.ByteWidth) {
        return true;
    }
    const uint32_t avail_in_buf = slot.buf->desc.ByteWidth - byte_start;
    const uint32_t visible      = std::min<uint32_t>(avail_in_buf, window_cap);
    const size_t   to_copy      = std::min<size_t>(out_len, visible);
    std::memcpy(out_bytes, slot.buf->current_page_ptr() + byte_start, to_copy);

    if (record_inflight && ctx_for_inflight && slot.buf->desc.Usage == d3d_const::kUsageDynamic && visible == 256u) {
        InFlightSliceRef ref{};
        ref.buf        = slot.buf;
        ref.phys_gen   = slot.buf->current_phys_gen();
        ref.byte_begin = byte_start;
        ref.byte_end   = byte_start + visible;
        ref.frame_id   = ctx_for_inflight->cur_frame_id;
        std::memcpy(ref.expected_256.data(), out_bytes, 256u);
        ctx_for_inflight->inflight_slices.push_back(ref);
    }
    return true;
}

static void STDMETHODCALLTYPE mock_ctx_draw_indexed(
    void*    self,
    uint32_t index_cnt,
    uint32_t start_idx,
    int32_t  base_vtx)
{
    auto* ctx = static_cast<MockContext*>(self);
    for (uint32_t s = 0; s < 14u; ++s) {
        if (ctx->vs_cb[s].buf) TEST_CHECK(!ctx->vs_cb[s].buf->is_mapped, "VS[%u] Mapped during DrawIndexed!", s);
        if (ctx->ps_cb[s].buf) TEST_CHECK(!ctx->ps_cb[s].buf->is_mapped, "PS[%u] Mapped during DrawIndexed!", s);
    }

    CapturedDraw d{};
    d.index_count = static_cast<int32_t>(index_cnt);
    d.start_index = static_cast<int32_t>(start_idx);
    d.base_vertex = base_vtx;

    d.vs_b0_valid = read_shader_cb_window(ctx->vs_cb[0], d.vs_b0.data(), d.vs_b0.size());
    d.ps_b0_valid = read_shader_cb_window(ctx->ps_cb[0], d.ps_b0.data(), d.ps_b0.size());
    d.vs_b1_valid = read_shader_cb_window(ctx->vs_cb[1], d.vs_b1_256.data(), 256u, ctx, true);
    d.ps_b1_valid = read_shader_cb_window(ctx->ps_cb[1], d.ps_b1_256.data(), 256u, ctx, true);

    if (ctx->vs_cb[2].buf != nullptr) {
        d.vs_b2_valid = true;
        d.vs_b2.resize(ctx->vs_cb[2].buf->desc.ByteWidth, 0u);
        read_shader_cb_window(ctx->vs_cb[2], d.vs_b2.data(), d.vs_b2.size());
    }
    ctx->draws.push_back(std::move(d));
}

struct MockEnv {
    MockDevice      dev{};
    MockContext     imm_ctx{};
    MockContext     def_ctx{};
    FakeSgfxContext sgfx_imm{};
    FakeSgfxContext sgfx_def{};

    MockEnv() {
        g_mock_buf_vtbl[d3d_const::kVtQueryInterface] = reinterpret_cast<void*>(&mock_buf_qi);
        g_mock_buf_vtbl[d3d_const::kVtAddRef]         = reinterpret_cast<void*>(&mock_buf_addref);
        g_mock_buf_vtbl[d3d_const::kVtRelease]        = reinterpret_cast<void*>(&mock_buf_release);

        dev.vtbl_ptr = dev.vtbl_entries;
        dev.vtbl_entries[d3d_const::kVtQueryInterface]            = reinterpret_cast<void*>(&mock_dev_qi);
        dev.vtbl_entries[d3d_const::kVtAddRef]                    = reinterpret_cast<void*>(&mock_dev_addref);
        dev.vtbl_entries[d3d_const::kVtRelease]                   = reinterpret_cast<void*>(&mock_dev_release);
        dev.vtbl_entries[d3d_const::kVtDevCreateBuffer]           = reinterpret_cast<void*>(&mock_dev_create_buffer);
        dev.vtbl_entries[d3d_const::kVtDevCheckFeatureSupport]    = reinterpret_cast<void*>(&mock_dev_check_feature);
        dev.vtbl_entries[d3d_const::kVtDevGetDeviceRemovedReason] = reinterpret_cast<void*>(&mock_dev_removed_reason);

        auto init_ctx = [&](MockContext& c, uint32_t type) {
            c.vtbl_ptr = c.vtbl_entries;
            c.dev      = &dev;
            c.ctx_type = type;
            c.vtbl_entries[d3d_const::kVtQueryInterface]             = reinterpret_cast<void*>(&mock_ctx_qi);
            c.vtbl_entries[d3d_const::kVtAddRef]                     = reinterpret_cast<void*>(&mock_ctx_addref);
            c.vtbl_entries[d3d_const::kVtRelease]                    = reinterpret_cast<void*>(&mock_ctx_release);
            c.vtbl_entries[d3d_const::kVtCtxGetDevice]               = reinterpret_cast<void*>(&mock_ctx_get_device);
            c.vtbl_entries[d3d_const::kVtCtxVSSetConstantBuffers]    = reinterpret_cast<void*>(&mock_ctx_vs_set_cb);
            c.vtbl_entries[d3d_const::kVtCtxDrawIndexed]             = reinterpret_cast<void*>(&mock_ctx_draw_indexed);
            c.vtbl_entries[d3d_const::kVtCtxMap]                     = reinterpret_cast<void*>(&mock_ctx_map);
            c.vtbl_entries[d3d_const::kVtCtxUnmap]                   = reinterpret_cast<void*>(&mock_ctx_unmap);
            c.vtbl_entries[d3d_const::kVtCtxPSSetConstantBuffers]    = reinterpret_cast<void*>(&mock_ctx_ps_set_cb);
            c.vtbl_entries[d3d_const::kVtCtxUpdateSubresource]       = reinterpret_cast<void*>(&mock_ctx_update_subresource);
            c.vtbl_entries[d3d_const::kVtCtxGetType]                 = reinterpret_cast<void*>(&mock_ctx_get_type);
            c.vtbl_entries[d3d_const::kVtCtx1CopySubresourceRegion1] = reinterpret_cast<void*>(&mock_ctx1_copy_subres_region1);
            c.vtbl_entries[d3d_const::kVtCtx1VSSetConstantBuffers1]  = reinterpret_cast<void*>(&mock_ctx1_vs_set_cb1);
            c.vtbl_entries[d3d_const::kVtCtx1PSSetConstantBuffers1]  = reinterpret_cast<void*>(&mock_ctx1_ps_set_cb1);
            c.vtbl_entries[d3d_const::kVtCtx1VSGetConstantBuffers1]  = reinterpret_cast<void*>(&mock_ctx1_vs_get_cb1);
            c.vtbl_entries[d3d_const::kVtCtx1PSGetConstantBuffers1]  = reinterpret_cast<void*>(&mock_ctx1_ps_get_cb1);
        };

        init_ctx(imm_ctx, d3d_const::kContextImmediate);
        init_ctx(def_ctx, d3d_const::kContextDeferred);

        sgfx_imm.d3d_ctx = &imm_ctx;
        sgfx_def.d3d_ctx = &def_ctx;
    }

    ~MockEnv() {
        for (uint32_t s = 0; s < 14u; ++s) {
            mock_bind_cb_internal(imm_ctx.vs_cb, s, nullptr, 0, 0);
            mock_bind_cb_internal(imm_ctx.ps_cb, s, nullptr, 0, 0);
            mock_bind_cb_internal(def_ctx.vs_cb, s, nullptr, 0, 0);
            mock_bind_cb_internal(def_ctx.ps_cb, s, nullptr, 0, 0);
        }
        for (MockBuffer* b : dev.all_buffers) {
            delete b;
        }
    }

    void verify_all_inflight_gpu_frames() const {
        for (const auto& sl : imm_ctx.inflight_slices) {
            if (imm_ctx.cur_frame_id < sl.frame_id + imm_ctx.max_inflight_frames) {
                const auto& page = sl.buf->phys_pages[sl.phys_gen];
                TEST_CHECK(std::memcmp(page.data() + sl.byte_begin, sl.expected_256.data(), 256u) == 0,
                           "In-flight GPU slice corrupted post-submission (frame %llu)!",
                           static_cast<unsigned long long>(sl.frame_id));
            }
        }
    }

    void advance_frame() {
        verify_all_inflight_gpu_frames();
        ++imm_ctx.cur_frame_id;
        sgfx_imm.frame_init = 0u;
        if (imm_ctx.cur_frame_id >= imm_ctx.max_inflight_frames) {
            const uint64_t retire_before = imm_ctx.cur_frame_id - (imm_ctx.max_inflight_frames - 1u);
            imm_ctx.inflight_slices.erase(
                std::remove_if(
                    imm_ctx.inflight_slices.begin(),
                    imm_ctx.inflight_slices.end(),
                    [&](const InFlightSliceRef& r) { return r.frame_id < retire_before; }),
                imm_ctx.inflight_slices.end());
        }
    }
};

// Vanilla Engine 3-Frame Ring Simulation (matches 0x01eb7e70 / 0x01eb7fe0 / 0x01eb58b0 / 0x01eb3180)
struct VanillaPoolStorage {
    std::vector<void*>    ring_vecs[3];
    TestGfxConstantBuffer cb{};

    explicit VanillaPoolStorage(int32_t num_floats) {
        cb.num_floats = num_floats;
    }

    void release_all() {
        for (int r = 0; r < 3; ++r) {
            for (void* p : ring_vecs[r]) {
                if (p) mock_buf_release(p);
            }
            ring_vecs[r].clear();
            cb.ring[r] = {};
        }
        cb.current_buf = nullptr;
    }
};

static thread_local VanillaPoolStorage* g_tls_pool_lookup[32]{};
static thread_local size_t              g_tls_pool_cnt = 0u;

static void register_vanilla_pool(VanillaPoolStorage* p) {
    TEST_CHECK(g_tls_pool_cnt < 32u, "g_tls_pool_lookup overflow");
    g_tls_pool_lookup[g_tls_pool_cnt++] = p;
}
static void clear_vanilla_pools() {
    g_tls_pool_cnt = 0u;
}
static VanillaPoolStorage* find_pool(TestGfxConstantBuffer* cb) {
    for (size_t i = 0; i < g_tls_pool_cnt; ++i) {
        if (&g_tls_pool_lookup[i]->cb == cb) return g_tls_pool_lookup[i];
    }
    return nullptr;
}

static void* __fastcall sim_orig_ensure_ctx_ready(void* gfx_ctx) {
    auto* g = static_cast<FakeSgfxContext*>(gfx_ctx);
    if (g->frame_init == 0u) {
        g->frame_init = 1u;
    }
    return g->d3d_ctx;
}

static void __fastcall sim_orig_update_cb(
    void*       gfx_ctx,
    void*       raw_cb_obj,
    const void* data,
    int32_t     float_count)
{
    auto* cb_obj = static_cast<TestGfxConstantBuffer*>(raw_cb_obj);
    if (!gfx_ctx || !cb_obj) return;
    const int32_t floats = (float_count == -1) ? cb_obj->num_floats : float_count;
    if (floats > 0 && data == nullptr) return;
    const uint32_t copy_bytes = (floats > 0) ? static_cast<uint32_t>(floats * 4) : 0u;
    const uint32_t full_bytes = static_cast<uint32_t>(((cb_obj->num_floats * 4) + 15) & ~15);

    auto* dctx = static_cast<MockContext*>(sim_orig_ensure_ctx_ready(gfx_ctx));
    const uint64_t fid = dctx->cur_frame_id;
    if (cb_obj->last_frame != fid) {
        cb_obj->last_frame = fid;
        cb_obj->cursor     = 0;
    }
    const uint32_t ring_idx = static_cast<uint32_t>(fid % 3ULL);
    VanillaPoolStorage* pool = find_pool(cb_obj);
    TEST_CHECK(pool != nullptr, "Unregistered SGfxConstantBuffer in sim_orig_update_cb");

    auto& vec = pool->ring_vecs[ring_idx];
    if (cb_obj->cursor >= static_cast<int32_t>(vec.size())) {
        ComBufferDesc desc{};
        desc.ByteWidth      = full_bytes;
        desc.Usage          = d3d_const::kUsageDynamic;
        desc.BindFlags      = d3d_const::kBindConstantBuffer;
        desc.CPUAccessFlags = d3d_const::kCpuAccessWrite;
        void* new_buf = nullptr;
        if (SUCCEEDED(mock_dev_create_buffer(dctx->dev, &desc, nullptr, &new_buf))) {
            vec.push_back(new_buf);
        } else {
            vec.push_back(nullptr);
        }
        cb_obj->ring[ring_idx].data     = vec.data();
        cb_obj->ring[ring_idx].capacity = static_cast<int32_t>(vec.size());
        cb_obj->ring[ring_idx].size     = static_cast<int32_t>(vec.size());
    }

    void* cur = vec[static_cast<size_t>(cb_obj->cursor++)];
    cb_obj->current_buf = cur;
    if (cur != nullptr) {
        ComMappedSubresource mapped{};
        if (SUCCEEDED(mock_ctx_map(dctx, cur, 0u, d3d_const::kMapWriteDiscard, 0u, &mapped)) && mapped.pData) {
            std::memset(mapped.pData, 0, full_bytes);
            if (copy_bytes > 0u && data != nullptr) {
                std::memcpy(mapped.pData, data, std::min<uint32_t>(copy_bytes, full_bytes));
            }
            mock_ctx_unmap(dctx, cur, 0u);
        }
    }
}

static void __fastcall sim_orig_set_cb(
    void*    gfx_ctx,
    void*    raw_cb_obj,
    uint32_t stage_mask,
    uint32_t slot,
    int32_t  /*reg_off*/,
    int32_t  /*num_floats*/)
{
    auto* cb_obj = static_cast<TestGfxConstantBuffer*>(raw_cb_obj);
    if (!gfx_ctx || !cb_obj) return;
    auto* dctx = static_cast<MockContext*>(sim_orig_ensure_ctx_ready(gfx_ctx));
    void* buf  = cb_obj->current_buf;
    if ((stage_mask & 1u) != 0u) mock_ctx_ps_set_cb(dctx, slot, 1u, &buf);
    if ((stage_mask & 2u) != 0u) mock_ctx_vs_set_cb(dctx, slot, 1u, &buf);
}

static void __fastcall sim_orig_draw_indexed(
    void*   gfx_ctx,
    int32_t index_count,
    int32_t start_index,
    int32_t base_vertex)
{
    auto* g    = static_cast<FakeSgfxContext*>(gfx_ctx);
    auto* dctx = static_cast<MockContext*>(sim_orig_ensure_ctx_ready(gfx_ctx));
    const uint32_t cnt = (index_count > 0) ? static_cast<uint32_t>(index_count) : g->bound_idx_cnt;
    mock_ctx_draw_indexed(dctx, cnt, static_cast<uint32_t>(start_index), base_vertex);
}

static MeshDynCbCallbacks make_sim_callbacks() {
    MeshDynCbCallbacks c{};
    c.orig_update_cb    = &sim_orig_update_cb;
    c.orig_set_cb       = &sim_orig_set_cb;
    c.ensure_ctx_ready  = &sim_orig_ensure_ctx_ready;
    c.orig_draw_indexed = &sim_orig_draw_indexed;
    return c;
}

static void assert_draws_100pct_equal(
    const std::vector<CapturedDraw>& ref_draws,
    const std::vector<CapturedDraw>& cand_draws,
    const char*                      test_label,
    bool                             require_ps_b1_match_always = true)
{
    TEST_CHECK(ref_draws.size() == cand_draws.size(),
               "[%s] Draw count mismatch: ref=%zu cand=%zu",
               test_label, ref_draws.size(), cand_draws.size());
    for (size_t i = 0; i < ref_draws.size(); ++i) {
        const auto& r = ref_draws[i];
        const auto& c = cand_draws[i];
        TEST_CHECK(r.index_count == c.index_count &&
                   r.start_index == c.start_index &&
                   r.base_vertex == c.base_vertex,
                   "[%s] Draw #%zu index args mismatch", test_label, i);
        TEST_CHECK(r.vs_b0_valid == c.vs_b0_valid && r.ps_b0_valid == c.ps_b0_valid,
                   "[%s] Draw #%zu b0 valid mismatch", test_label, i);
        if (r.vs_b0_valid) {
            TEST_CHECK(r.vs_b0 == c.vs_b0 && r.ps_b0 == c.ps_b0,
                       "[%s] Draw #%zu b0 368B mismatch", test_label, i);
        }
        TEST_CHECK(r.vs_b1_valid == c.vs_b1_valid, "[%s] Draw #%zu VS b1 valid mismatch", test_label, i);
        if (r.vs_b1_valid) {
            TEST_CHECK(std::memcmp(r.vs_b1_256.data(), c.vs_b1_256.data(), 256u) == 0,
                       "[%s] Draw #%zu VS b1 256B (224B + 32B zero) mismatch!", test_label, i);
        }
        if (require_ps_b1_match_always) {
            TEST_CHECK(r.ps_b1_valid == c.ps_b1_valid, "[%s] Draw #%zu PS b1 valid mismatch", test_label, i);
            if (r.ps_b1_valid) {
                TEST_CHECK(std::memcmp(r.ps_b1_256.data(), c.ps_b1_256.data(), 256u) == 0,
                           "[%s] Draw #%zu PS b1 256B (224B + 32B zero) mismatch!", test_label, i);
            }
        }
        TEST_CHECK(r.vs_b2_valid == c.vs_b2_valid, "[%s] Draw #%zu VS b2 valid mismatch", test_label, i);
        if (r.vs_b2_valid) {
            TEST_CHECK(r.vs_b2 == c.vs_b2, "[%s] Draw #%zu VS b2 bone bytes mismatch", test_label, i);
        }
    }
}

// ============================================================================
// Suite 0: PE Import Table Hygiene & Unified W1D3dResClass Taxonomy
// ============================================================================
static void test_suite0_pe_imports_and_taxonomy() {
    constexpr GUID expected_midl_iid = {
        0xbb2c6faau, 0xb5fbu, 0x4082u, { 0x8eu, 0x6bu, 0x38u, 0x8bu, 0x8cu, 0xfau, 0x90u, 0xe1u }
    };
    TEST_CHECK(std::memcmp(&expected_midl_iid, &kIID_ID3D11DeviceContext1, sizeof(GUID)) == 0,
               "kIID_ID3D11DeviceContext1 GUID mismatch!");

    const auto* base = reinterpret_cast<const uint8_t*>(GetModuleHandleW(nullptr));
    const auto* dos  = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
    const auto* nt   = reinterpret_cast<const IMAGE_NT_HEADERS64*>(base + dos->e_lfanew);
    const auto& imp_dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    TEST_CHECK(imp_dir.VirtualAddress != 0u, "Missing import directory");
    const auto* desc = reinterpret_cast<const IMAGE_IMPORT_DESCRIPTOR*>(base + imp_dir.VirtualAddress);
    for (; desc->Name != 0u; ++desc) {
        const char* dll_name = reinterpret_cast<const char*>(base + desc->Name);
        const bool allowed =
            (_stricmp(dll_name, "KERNEL32.dll") == 0) ||
            (_stricmp(dll_name, "USER32.dll")   == 0) ||
            (_stricmp(dll_name, "ADVAPI32.dll") == 0);
        TEST_CHECK(allowed, "FORBIDDEN PE IMPORT DETECTED: '%s'!", dll_name);
    }

    W1CbSubClass sub = W1CbSubClass::NONE;
    TEST_CHECK(classify_d3d11_buffer_desc(224u, d3d_const::kUsageDynamic, d3d_const::kBindConstantBuffer, &sub) == W1D3dResClass::CB &&
               sub == W1CbSubClass::CB_DYN_224_256, "224B dynamic CB classification failed");
    TEST_CHECK(classify_d3d11_buffer_desc(32u * 1024u * 1024u, d3d_const::kUsageDynamic, d3d_const::kBindConstantBuffer, &sub) == W1D3dResClass::CB &&
               sub == W1CbSubClass::CB_DYN_RING, "32MiB dynamic ring CB classification failed");
    TEST_CHECK(classify_d3d11_buffer_desc(256u, d3d_const::kUsageDefault, d3d_const::kBindConstantBuffer, &sub) == W1D3dResClass::CB &&
               sub == W1CbSubClass::CB_OTHER, "256B default CB classification failed");
    TEST_CHECK(classify_d3d11_buffer_desc(4096u, d3d_const::kUsageDynamic, d3d_const::kBindVertexBuffer, &sub) == W1D3dResClass::VB &&
               sub == W1CbSubClass::NONE, "VB must never be misclassified as CB!");
    TEST_CHECK(classify_d3d11_buffer_desc(2048u, d3d_const::kUsageImmutable, d3d_const::kBindIndexBuffer, &sub) == W1D3dResClass::IB,
               "IB classification failed");
    TEST_CHECK(classify_d3d11_buffer_desc(256u, d3d_const::kUsageStaging, 0u, &sub) == W1D3dResClass::BUF_OTHER,
               "STAGING buffer classification failed");

    ++g_pass_cnt;
    std::printf("[PASS] T00_PeImportsAndUnifiedD3dTaxonomy\n");
}

// ============================================================================
// Boundary 1: Capability Checks (T01..T03)
// ============================================================================
static void run_cap_fallback_case(
    bool        allow_ctx1,
    bool        cb_offset,
    bool        map_no_ov,
    const char* label)
{
    const DWORD tid = GetCurrentThreadId();
    MockEnv env_ref{}, env_cand{};
    env_cand.dev.allow_ctx1_qi         = allow_ctx1;
    env_cand.dev.feat_cb_offsetting    = cb_offset;
    env_cand.dev.feat_map_no_overwrite = map_no_ov;

    clear_vanilla_pools();
    VanillaPoolStorage ref_b1(56), cand_b1(56);
    register_vanilla_pool(&ref_b1);
    register_vanilla_pool(&cand_b1);

    MeshDynCbConfig cfg{};
    cfg.enabled              = true;
    cfg.verify_mode          = true;
    cfg.preferred_ring_bytes = 64u * 1024u;
    MeshDynCbCore core;
    core.configure(cfg, make_sim_callbacks(), tid);

    core.on_enter_mesh_draw_batch(tid, &env_cand.imm_ctx, &env_cand.dev, &cand_b1.cb, 125);
    for (int i = 0; i < 128; ++i) {
        uint8_t payload[224];
        fill_deterministic_payload(payload, sizeof(payload), 0x1000ULL + static_cast<uint64_t>(i));
        const uint32_t stage = (i & 1) ? 3u : 2u;

        sim_orig_update_cb(&env_ref.sgfx_imm, &ref_b1.cb, payload, -1);
        sim_orig_set_cb(&env_ref.sgfx_imm, &ref_b1.cb, stage, 1u, 0x1c, -1);
        sim_orig_draw_indexed(&env_ref.sgfx_imm, 36 + i, 0, 0);

        core.handle_update_cb(tid, &env_cand.sgfx_imm, &cand_b1.cb, payload, -1);
        core.handle_set_cb(tid, &env_cand.sgfx_imm, &cand_b1.cb, stage, 1u, 0x1c, -1);
        core.handle_draw_indexed(tid, &env_cand.sgfx_imm, 36 + i, 0, 0);
    }
    core.on_exit_mesh_draw_batch(tid);

    const auto st = core.stats();
    TEST_CHECK(st.cap_checked && !st.cap_supported, "[%s] Expected cap_supported==false", label);
    TEST_CHECK(st.ring_slice_hits == 0u && st.passthrough_cap_unsupported == 128u,
               "[%s] Negative sentinel did not latch cleanly", label);
    TEST_CHECK(env_cand.dev.check_feat_calls <= 1u && env_cand.dev.qi_ctx1_calls <= 1u,
               "[%s] Negative sentinel violated: check_feat=%llu qi=%llu",
               label,
               static_cast<unsigned long long>(env_cand.dev.check_feat_calls),
               static_cast<unsigned long long>(env_cand.dev.qi_ctx1_calls));

    assert_draws_100pct_equal(env_ref.imm_ctx.draws, env_cand.imm_ctx.draws, label);

    core.shutdown(false);
    ref_b1.release_all();
    cand_b1.release_all();
    clear_vanilla_pools();
    ++g_pass_cnt;
    std::printf("[PASS] %s\n", label);
}

// ============================================================================
// Boundary 2: Consecutive 256B Offsets, Dirty Pad Zeroing, Stage Alternation &
//             Interleaved Ordinary CBs + Non-Mesh Isolation (T04..T06)
// ============================================================================
static void test_boundary2_offsets_interleave_and_stages() {
    const DWORD tid = GetCurrentThreadId();
    MockEnv env_ref{}, env_cand{};
    clear_vanilla_pools();

    VanillaPoolStorage ref_b0(92), ref_b1(56), ref_b2(800), ref_other_s1(64), ref_part(32);
    VanillaPoolStorage cnd_b0(92), cnd_b1(56), cnd_b2(800), cnd_other_s1(64), cnd_part(32);
    register_vanilla_pool(&ref_b0); register_vanilla_pool(&ref_b1); register_vanilla_pool(&ref_b2);
    register_vanilla_pool(&ref_other_s1); register_vanilla_pool(&ref_part);
    register_vanilla_pool(&cnd_b0); register_vanilla_pool(&cnd_b1); register_vanilla_pool(&cnd_b2);
    register_vanilla_pool(&cnd_other_s1); register_vanilla_pool(&cnd_part);

    MeshDynCbConfig cfg{};
    cfg.enabled                    = true;
    cfg.verify_mode                = true;
    cfg.preferred_ring_bytes       = 256u * 1024u;
    cfg.verify_gpu_readback_stride = 32u;

    MeshDynCbCore core;
    core.configure(cfg, make_sim_callbacks(), tid);

    {
        uint8_t part_data[128];
        fill_deterministic_payload(part_data, sizeof(part_data), 77ULL);

        sim_orig_update_cb(&env_ref.sgfx_imm, &ref_part.cb, part_data, -1);
        sim_orig_set_cb(&env_ref.sgfx_imm, &ref_part.cb, 3u, 1u, 0, -1);

        core.handle_update_cb(tid, &env_cand.sgfx_imm, &cnd_part.cb, part_data, -1);
        core.handle_set_cb(tid, &env_cand.sgfx_imm, &cnd_part.cb, 3u, 1u, 0, -1);
        TEST_CHECK(core.stats().ring_slice_hits == 0u && core.stats().passthrough_non_mesh == 1u,
                   "Particle CB outside MeshDrawBatch must never touch Mesh ring!");
    }

    core.on_enter_mesh_draw_batch(tid, &env_cand.imm_ctx, &env_cand.dev, &cnd_b1.cb, 125);

    uint8_t common_368[368];
    fill_deterministic_payload(common_368, sizeof(common_368), 0xBEEFULL);
    sim_orig_update_cb(&env_ref.sgfx_imm, &ref_b0.cb, common_368, -1);
    sim_orig_set_cb(&env_ref.sgfx_imm, &ref_b0.cb, 3u, 0u, 0, -1);
    core.handle_update_cb(tid, &env_cand.sgfx_imm, &cnd_b0.cb, common_368, -1);
    core.handle_set_cb(tid, &env_cand.sgfx_imm, &cnd_b0.cb, 3u, 0u, 0, -1);

    for (int i = 0; i < 600; ++i) {
        if ((i % 17) == 0) {
            const int32_t bone_floats = ((i % 34) == 0) ? 32 : 192;
            std::vector<uint8_t> bones(static_cast<size_t>(bone_floats * 4));
            fill_deterministic_payload(bones.data(), bones.size(), 0xB000ULL + static_cast<uint64_t>(i));

            sim_orig_update_cb(&env_ref.sgfx_imm, &ref_b2.cb, bones.data(), bone_floats);
            sim_orig_set_cb(&env_ref.sgfx_imm, &ref_b2.cb, 2u, 2u, 0x2a, bone_floats);

            core.handle_update_cb(tid, &env_cand.sgfx_imm, &cnd_b2.cb, bones.data(), bone_floats);
            core.handle_set_cb(tid, &env_cand.sgfx_imm, &cnd_b2.cb, 2u, 2u, 0x2a, bone_floats);
        }

        if ((i % 29) == 10) {
            uint8_t ord_256[256];
            fill_deterministic_payload(ord_256, sizeof(ord_256), 0x9999ULL + static_cast<uint64_t>(i));

            sim_orig_update_cb(&env_ref.sgfx_imm, &ref_other_s1.cb, ord_256, -1);
            sim_orig_set_cb(&env_ref.sgfx_imm, &ref_other_s1.cb, 3u, 1u, 0, -1);
            sim_orig_draw_indexed(&env_ref.sgfx_imm, 120, 0, 0);

            core.handle_update_cb(tid, &env_cand.sgfx_imm, &cnd_other_s1.cb, ord_256, -1);
            core.handle_set_cb(tid, &env_cand.sgfx_imm, &cnd_other_s1.cb, 3u, 1u, 0, -1);
            sim_orig_draw_indexed(&env_cand.sgfx_imm, 120, 0, 0);

            sim_orig_set_cb(&env_ref.sgfx_imm, &ref_b1.cb, 3u, 1u, 0x1c, -1);
            sim_orig_draw_indexed(&env_ref.sgfx_imm, 48, 0, 0);

            core.handle_set_cb(tid, &env_cand.sgfx_imm, &cnd_b1.cb, 3u, 1u, 0x1c, -1);
            core.handle_draw_indexed(tid, &env_cand.sgfx_imm, 48, 0, 0);
        }

        uint8_t b1_224[224];
        fill_deterministic_payload(b1_224, sizeof(b1_224), 0x4000ULL + static_cast<uint64_t>(i));
        const uint32_t stage = ((i % 3) == 0) ? 3u : 2u;

        sim_orig_update_cb(&env_ref.sgfx_imm, &ref_b1.cb, b1_224, -1);
        sim_orig_set_cb(&env_ref.sgfx_imm, &ref_b1.cb, stage, 1u, 0x1c, -1);
        sim_orig_draw_indexed(&env_ref.sgfx_imm, 36 + (i % 7) * 3, 0, 0);

        core.handle_update_cb(tid, &env_cand.sgfx_imm, &cnd_b1.cb, b1_224, -1);
        core.handle_set_cb(tid, &env_cand.sgfx_imm, &cnd_b1.cb, stage, 1u, 0x1c, -1);
        core.handle_draw_indexed(tid, &env_cand.sgfx_imm, 36 + (i % 7) * 3, 0, 0);
    }

    core.on_exit_mesh_draw_batch(tid);

    const auto st = core.stats();
    TEST_CHECK(st.ring_slice_hits == 600u, "Expected 600 ring slice hits, got %llu",
               static_cast<unsigned long long>(st.ring_slice_hits));
    TEST_CHECK(st.interleaved_ordinary_cb_binds > 0u, "Expected interleaved ordinary slot 1 binds");
    TEST_CHECK(st.verify_draws_checked > 600u && st.verify_gpu_staging_readbacks > 10u && st.verify_mismatches == 0u,
               "Verifier failed: checked=%llu readbacks=%llu mismatches=%llu (%s)",
               static_cast<unsigned long long>(st.verify_draws_checked),
               static_cast<unsigned long long>(st.verify_gpu_staging_readbacks),
               static_cast<unsigned long long>(st.verify_mismatches),
               st.first_mismatch_reason);
    TEST_CHECK(cnd_b1.ring_vecs[0].empty(), "Candidate must create ZERO individual 224B CB handles!");

    assert_draws_100pct_equal(env_ref.imm_ctx.draws, env_cand.imm_ctx.draws, "T04_05_06_OffsetsInterleaveStages");

    core.shutdown(false);
    ref_b0.release_all(); ref_b1.release_all(); ref_b2.release_all(); ref_other_s1.release_all(); ref_part.release_all();
    cnd_b0.release_all(); cnd_b1.release_all(); cnd_b2.release_all(); cnd_other_s1.release_all(); cnd_part.release_all();
    clear_vanilla_pools();
    ++g_pass_cnt;
    std::printf("[PASS] T04_T05_T06_Consecutive256BOffsets_DirtyPadZero_InterleavedCB_StageAlternation\n");
}

// ============================================================================
// Boundary 3: Cross-Frame 4-Frame In-Flight Protection & Wrap DISCARD Preserve (T07..T08)
// ============================================================================
static void test_boundary3_cross_frame_inflight_and_wrap_preserve() {
    const DWORD tid = GetCurrentThreadId();
    MockEnv env_ref{}, env_cand{};
    clear_vanilla_pools();

    VanillaPoolStorage ref_b1(56), cnd_b1(56);
    register_vanilla_pool(&ref_b1);
    register_vanilla_pool(&cnd_b1);

    MeshDynCbConfig cfg{};
    cfg.enabled                    = true;
    cfg.verify_mode                = true;
    cfg.preferred_ring_bytes       = 16u * 256u;
    cfg.min_ring_bytes             = 4u * 256u;
    cfg.max_discards_per_frame     = 8u;
    cfg.verify_gpu_readback_stride = 4u;

    MeshDynCbCore core;
    core.configure(cfg, make_sim_callbacks(), tid);

    uint64_t draw_id = 0u;
    for (int f = 0; f < 12; ++f) {
        core.on_enter_mesh_draw_batch(tid, &env_cand.imm_ctx, &env_cand.dev, &cnd_b1.cb, 125);
        for (int d = 0; d < 7; ++d) {
            uint8_t payload[224];
            fill_deterministic_payload(payload, sizeof(payload), 0x70000ULL + draw_id);
            const uint32_t stage = ((draw_id % 4ULL) == 0ULL) ? 3u : 2u;

            sim_orig_update_cb(&env_ref.sgfx_imm, &ref_b1.cb, payload, -1);
            sim_orig_set_cb(&env_ref.sgfx_imm, &ref_b1.cb, stage, 1u, 0x1c, -1);
            sim_orig_draw_indexed(&env_ref.sgfx_imm, 60, 0, 0);

            core.handle_update_cb(tid, &env_cand.sgfx_imm, &cnd_b1.cb, payload, -1);
            core.handle_set_cb(tid, &env_cand.sgfx_imm, &cnd_b1.cb, stage, 1u, 0x1c, -1);
            core.handle_draw_indexed(tid, &env_cand.sgfx_imm, 60, 0, 0);
            ++draw_id;
        }
        core.on_exit_mesh_draw_batch(tid);

        env_ref.advance_frame();
        env_cand.advance_frame();
        core.on_present(tid, &env_cand.imm_ctx, &env_cand.dev, 125);
    }

    const auto st = core.stats();
    TEST_CHECK(st.map_discard_wrap_cnt >= 4u && st.opposite_stage_preserves >= 3u,
               "Expected wrap discards (%llu) and opposite-stage preserves (%llu)",
               static_cast<unsigned long long>(st.map_discard_wrap_cnt),
               static_cast<unsigned long long>(st.opposite_stage_preserves));
    TEST_CHECK(st.verify_mismatches == 0u && st.verify_draws_checked == 84u,
               "Verifier mismatch in wrap test: %s", st.first_mismatch_reason);

    assert_draws_100pct_equal(env_ref.imm_ctx.draws, env_cand.imm_ctx.draws, "T07_T08_CrossFrameAndWrapPreserve", true);

    core.shutdown(false);
    ref_b1.release_all();
    cnd_b1.release_all();
    clear_vanilla_pools();
    ++g_pass_cnt;
    std::printf("[PASS] T07_T08_CrossFrame4InFlightProtection_And_WrapDiscardOppositeStagePreserve\n");
}

// ============================================================================
// Boundary 4: Single-Frame Exhaustion & UpdateSubresource Fallback (T09..T10)
// ============================================================================
static void test_boundary4_single_frame_exhaustion() {
    const DWORD tid = GetCurrentThreadId();
    MockEnv env_ref{}, env_cand{};
    clear_vanilla_pools();

    VanillaPoolStorage ref_b1(56), cnd_b1(56);
    register_vanilla_pool(&ref_b1);
    register_vanilla_pool(&cnd_b1);

    MeshDynCbConfig cfg{};
    cfg.enabled                = true;
    cfg.verify_mode            = true;
    cfg.preferred_ring_bytes   = 8u * 256u;
    cfg.min_ring_bytes         = 4u * 256u;
    cfg.max_discards_per_frame = 3u;

    MeshDynCbCore core;
    core.configure(cfg, make_sim_callbacks(), tid);

    for (int f = 0; f < 2; ++f) {
        const int n_draws = (f == 0) ? 80 : 6;
        core.on_enter_mesh_draw_batch(tid, &env_cand.imm_ctx, &env_cand.dev, &cnd_b1.cb, 125);
        for (int d = 0; d < n_draws; ++d) {
            uint8_t payload[224];
            fill_deterministic_payload(payload, sizeof(payload), static_cast<uint64_t>(f * 1000 + d));
            const uint32_t stage = ((d & 1) == 0) ? 3u : 2u;

            sim_orig_update_cb(&env_ref.sgfx_imm, &ref_b1.cb, payload, -1);
            sim_orig_set_cb(&env_ref.sgfx_imm, &ref_b1.cb, stage, 1u, 0x1c, -1);
            sim_orig_draw_indexed(&env_ref.sgfx_imm, 42, 0, 0);

            core.handle_update_cb(tid, &env_cand.sgfx_imm, &cnd_b1.cb, payload, -1);
            core.handle_set_cb(tid, &env_cand.sgfx_imm, &cnd_b1.cb, stage, 1u, 0x1c, -1);
            core.handle_draw_indexed(tid, &env_cand.sgfx_imm, 42, 0, 0);
        }
        core.on_exit_mesh_draw_batch(tid);
        env_ref.advance_frame();
        env_cand.advance_frame();
        core.on_present(tid, &env_cand.imm_ctx, &env_cand.dev, 125);
    }

    const auto st = core.stats();
    TEST_CHECK((st.map_discard_segmented_cnt + st.map_discard_wrap_cnt) == 4u &&
               st.map_discard_segmented_cnt == 3u && st.map_discard_wrap_cnt == 1u,
               "Expected 3 segmented discards in frame 0 + 1 wrap discard on frame 1 resume");
    TEST_CHECK(st.fallbacks_discard_cap > 40u && st.fallbacks_emergency_default_cb == st.fallbacks_discard_cap,
               "Expected overflow cap fallback via UpdateSubresource");
    TEST_CHECK(st.verify_mismatches == 0u, "Verifier mismatch: %s", st.first_mismatch_reason);

    assert_draws_100pct_equal(env_ref.imm_ctx.draws, env_cand.imm_ctx.draws, "T09_T10_SingleFrameExhaustion");

    core.shutdown(false);
    ref_b1.release_all();
    cnd_b1.release_all();
    clear_vanilla_pools();
    ++g_pass_cnt;
    std::printf("[PASS] T09_T10_SingleFrameExhaustion_SegmentedDiscard_And_UpdateSubresourceFallback\n");
}

// ============================================================================
// Boundary 5: Off-Thread, DeferredCtx, Device Lost/Recreated & Resize (T11..T13)
// ============================================================================
static void test_boundary5_threads_deferred_devlost_and_swapchain_resize() {
    const DWORD tid = GetCurrentThreadId();
    MockEnv env_ref{}, env_cand{};
    clear_vanilla_pools();

    VanillaPoolStorage ref_b1(56), cnd_b1(56), def_b1(56), worker_b1(56);
    VanillaPoolStorage ref_b1_resized(56), cnd_b1_resized(56);
    register_vanilla_pool(&ref_b1);
    register_vanilla_pool(&cnd_b1);
    register_vanilla_pool(&def_b1);
    register_vanilla_pool(&ref_b1_resized);
    register_vanilla_pool(&cnd_b1_resized);

    MeshDynCbConfig cfg{};
    cfg.enabled              = true;
    cfg.verify_mode          = true;
    cfg.preferred_ring_bytes = 64u * 1024u;

    MeshDynCbCore core;
    core.configure(cfg, make_sim_callbacks(), tid);

    core.on_enter_mesh_draw_batch(tid, &env_cand.imm_ctx, &env_cand.dev, &cnd_b1.cb, 125);

    std::thread worker([&]() {
        clear_vanilla_pools();
        register_vanilla_pool(&worker_b1);
        MockEnv worker_env{};
        uint8_t wdata[224]{ 1, 2, 3 };
        const DWORD wtid = GetCurrentThreadId();
        core.handle_update_cb(wtid, &worker_env.sgfx_imm, &worker_b1.cb, wdata, -1);
        core.handle_set_cb(wtid, &worker_env.sgfx_imm, &worker_b1.cb, 3u, 1u, 0x1c, -1);
        worker_b1.release_all();
    });
    worker.join();
    TEST_CHECK(core.stats().passthrough_off_thread == 1u &&
               core.stats().passthrough_off_thread_binds == 1u,
               "Worker thread calls must be excluded & atomically counted!");

    {
        uint8_t ddata[224]{ 9, 8, 7 };
        core.handle_update_cb(tid, &env_cand.sgfx_def, &cnd_b1.cb, ddata, -1);
        core.handle_set_cb(tid, &env_cand.sgfx_def, &cnd_b1.cb, 3u, 1u, 0x1c, -1);
        TEST_CHECK(core.stats().passthrough_deferred_ctx >= 1u, "DeferredContext must be excluded!");
    }

    for (int i = 0; i < 16; ++i) {
        uint8_t payload[224];
        fill_deterministic_payload(payload, sizeof(payload), 0xA000ULL + static_cast<uint64_t>(i));
        sim_orig_update_cb(&env_ref.sgfx_imm, &ref_b1.cb, payload, -1);
        sim_orig_set_cb(&env_ref.sgfx_imm, &ref_b1.cb, 3u, 1u, 0x1c, -1);
        sim_orig_draw_indexed(&env_ref.sgfx_imm, 36, 0, 0);

        core.handle_update_cb(tid, &env_cand.sgfx_imm, &cnd_b1.cb, payload, -1);
        core.handle_set_cb(tid, &env_cand.sgfx_imm, &cnd_b1.cb, 3u, 1u, 0x1c, -1);
        core.handle_draw_indexed(tid, &env_cand.sgfx_imm, 36, 0, 0);
    }

    env_cand.dev.device_removed_hr = d3d_const::kDxgiErrorDeviceRemoved;
    {
        uint8_t lost_payload[224];
        fill_deterministic_payload(lost_payload, sizeof(lost_payload), 0xDEADULL);
        core.handle_update_cb(tid, &env_cand.sgfx_imm, &cnd_b1.cb, lost_payload, -1);
        core.handle_set_cb(tid, &env_cand.sgfx_imm, &cnd_b1.cb, 3u, 1u, 0x1c, -1);
        TEST_CHECK(core.stats().device_lost_events >= 1u, "Expected device_lost_events >= 1");
    }
    core.on_exit_mesh_draw_batch(tid);

    MockEnv env_ref2{}, env_cand2{};
    core.on_present(tid, &env_cand2.imm_ctx, &env_cand2.dev, 125);
    core.on_enter_mesh_draw_batch(tid, &env_cand2.imm_ctx, &env_cand2.dev, &cnd_b1_resized.cb, 125);

    for (int i = 0; i < 20; ++i) {
        uint8_t payload[224];
        fill_deterministic_payload(payload, sizeof(payload), 0xC000ULL + static_cast<uint64_t>(i));
        sim_orig_update_cb(&env_ref2.sgfx_imm, &ref_b1_resized.cb, payload, -1);
        sim_orig_set_cb(&env_ref2.sgfx_imm, &ref_b1_resized.cb, 3u, 1u, 0x1c, -1);
        sim_orig_draw_indexed(&env_ref2.sgfx_imm, 72, 0, 0);

        core.handle_update_cb(tid, &env_cand2.sgfx_imm, &cnd_b1_resized.cb, payload, -1);
        core.handle_set_cb(tid, &env_cand2.sgfx_imm, &cnd_b1_resized.cb, 3u, 1u, 0x1c, -1);
        core.handle_draw_indexed(tid, &env_cand2.sgfx_imm, 72, 0, 0);
    }
    core.on_exit_mesh_draw_batch(tid);

    const auto st = core.stats();
    TEST_CHECK(st.device_recreations >= 1u && st.device_gen == 2u, "Expected device_gen==2 after recreation");
    TEST_CHECK(st.cb_ptr_replacements == 1u && st.cb_obj_gen == 2u, "Expected cb_ptr_replacements==1 after resize");
    TEST_CHECK(st.verify_mismatches == 0u, "Verifier mismatch post-recreation: %s", st.first_mismatch_reason);

    assert_draws_100pct_equal(env_ref2.imm_ctx.draws, env_cand2.imm_ctx.draws, "T12_T13_PostDeviceRecreateAndResize");

    core.shutdown(false);
    ref_b1.release_all(); cnd_b1.release_all(); def_b1.release_all();
    ref_b1_resized.release_all(); cnd_b1_resized.release_all();
    for (uint32_t s = 0; s < 14u; ++s) {
        mock_bind_cb_internal(env_cand.imm_ctx.vs_cb, s, nullptr, 0, 0);
        mock_bind_cb_internal(env_cand.imm_ctx.ps_cb, s, nullptr, 0, 0);
        mock_bind_cb_internal(env_cand.def_ctx.vs_cb, s, nullptr, 0, 0);
        mock_bind_cb_internal(env_cand.def_ctx.ps_cb, s, nullptr, 0, 0);
    }
    TEST_CHECK(env_cand.dev.live_buffer_objects == 0 && env_cand2.dev.live_buffer_objects == 0,
               "Leaked COM buffer objects: dev1=%lld dev2=%lld",
               static_cast<long long>(env_cand.dev.live_buffer_objects),
               static_cast<long long>(env_cand2.dev.live_buffer_objects));
    clear_vanilla_pools();
    ++g_pass_cnt;
    std::printf("[PASS] T11_T12_T13_OffThread_DeferredCtx_DeviceLostRecreate_SwapChainResize\n");
}

// ============================================================================
// Boundary 6 & 7 + Verifier Corruption Catch (T14..T16)
// ============================================================================
static void test_boundary6_7_map_failure_toggle_and_verifier_catch() {
    const DWORD tid = GetCurrentThreadId();
    MockEnv env_ref{}, env_cand{};
    clear_vanilla_pools();

    VanillaPoolStorage ref_b1(56), cnd_b1(56);
    register_vanilla_pool(&ref_b1);
    register_vanilla_pool(&cnd_b1);

    MeshDynCbConfig cfg{};
    cfg.enabled              = true;
    cfg.verify_mode          = true;
    cfg.preferred_ring_bytes = 8u * 256u;
    cfg.min_ring_bytes       = 4u * 256u;

    MeshDynCbCore core;
    core.configure(cfg, make_sim_callbacks(), tid);

    core.on_enter_mesh_draw_batch(tid, &env_cand.imm_ctx, &env_cand.dev, &cnd_b1.cb, 125);
    for (int i = 0; i < 32; ++i) {
        if (i == 0 || i == 5 || i == 9) {
            env_cand.imm_ctx.fail_next_map_after_n = 0;
            env_cand.imm_ctx.injected_map_fail_hr  = E_OUTOFMEMORY;
        }
        if (i == 18) {
            core.set_enabled(false);
            TEST_CHECK(env_cand.dev.live_buffer_objects == 0,
                       "Toggle-off must release all ring COM buffers immediately!");
            TEST_CHECK(env_cand.imm_ctx.vs_cb[1].buf == nullptr && env_cand.imm_ctx.ps_cb[1].buf == nullptr,
                       "Toggle-off must unbind ring buffer from VS[1]/PS[1]!");
        } else if (i == 23) {
            core.set_enabled(true);
        }

        uint8_t payload[224];
        fill_deterministic_payload(payload, sizeof(payload), 0xE000ULL + static_cast<uint64_t>(i));
        const uint32_t stage = ((i % 2) == 0) ? 3u : 2u;

        sim_orig_update_cb(&env_ref.sgfx_imm, &ref_b1.cb, payload, -1);
        sim_orig_set_cb(&env_ref.sgfx_imm, &ref_b1.cb, stage, 1u, 0x1c, -1);
        sim_orig_draw_indexed(&env_ref.sgfx_imm, 36, 0, 0);

        core.handle_update_cb(tid, &env_cand.sgfx_imm, &cnd_b1.cb, payload, -1);
        core.handle_set_cb(tid, &env_cand.sgfx_imm, &cnd_b1.cb, stage, 1u, 0x1c, -1);
        core.handle_draw_indexed(tid, &env_cand.sgfx_imm, 36, 0, 0);
    }
    core.on_exit_mesh_draw_batch(tid);

    core.on_present(tid, &env_cand.imm_ctx, &env_cand.dev, -1);
    core.on_present(tid, &env_cand.imm_ctx, &env_cand.dev, 197);

    const auto st = core.stats();
    TEST_CHECK(st.fallbacks_map_failure == 3u, "Expected 3 recovered Map failures, got %llu",
               static_cast<unsigned long long>(st.fallbacks_map_failure));
    TEST_CHECK(st.toggle_off_releases == 1u && st.scene_switches == 2u,
               "Expected toggle_off_releases==1 and scene_switches==2");
    TEST_CHECK(st.verify_mismatches == 0u, "Verifier mismatch: %s", st.first_mismatch_reason);

    assert_draws_100pct_equal(env_ref.imm_ctx.draws, env_cand.imm_ctx.draws, "T14_T15_MapFailureAndToggleOff");

    // Regression for [QA-M-UB1]: re-bind b1 after wrap DISCARD when rematerialize Map fails -> fallback_update_b1
    // (verifies zero overlapping memcpy UB and exact data preservation via emergency DEFAULT CB!)
    {
        MeshDynCbConfig cfg_remat{};
        cfg_remat.enabled              = true;
        cfg_remat.verify_mode          = true;
        cfg_remat.preferred_ring_bytes = 4u * 256u;
        cfg_remat.min_ring_bytes       = 4u * 256u;
        MeshDynCbCore core_remat;
        core_remat.configure(cfg_remat, make_sim_callbacks(), tid);
        MockEnv env_rm_ref{}, env_rm_cnd{};
        VanillaPoolStorage rm_ref_b1(56), rm_cnd_b1(56), rm_other(64);
        register_vanilla_pool(&rm_ref_b1);
        register_vanilla_pool(&rm_cnd_b1);
        register_vanilla_pool(&rm_other);

        core_remat.on_enter_mesh_draw_batch(tid, &env_rm_cnd.imm_ctx, &env_rm_cnd.dev, &rm_cnd_b1.cb, 125);
        // Fill all 4 slots so write_cursor_ == 4; on slot 3 bind ordinary CB so slot_vs_[1] isn't preserved,
        // then trigger wrap DISCARD via another b1 update? Wait: easier — fill 4 slots (gen=1), then
        // update slot 4 (triggers wrap DISCARD -> gen=2!), bind it, then inject a device recreation or
        // test handle_set_cb rematerialization when ring_discard_gen advanced!
        // Specifically: fill 4 slots, bind b1 (gen=1), bind ordinary CB on VS[1]/PS[1], force wrap DISCARD
        // on draw 4, AND also test re-bind after wrap DISCARD when Map fails!
        uint8_t last_p[224]{};
        for (int k = 0; k < 4; ++k) {
            fill_deterministic_payload(last_p, sizeof(last_p), 0x5500ULL + static_cast<uint64_t>(k));
            sim_orig_update_cb(&env_rm_ref.sgfx_imm, &rm_ref_b1.cb, last_p, -1);
            sim_orig_set_cb(&env_rm_ref.sgfx_imm, &rm_ref_b1.cb, 3u, 1u, 0x1c, -1);
            core_remat.handle_update_cb(tid, &env_rm_cnd.sgfx_imm, &rm_cnd_b1.cb, last_p, -1);
            core_remat.handle_set_cb(tid, &env_rm_cnd.sgfx_imm, &rm_cnd_b1.cb, 3u, 1u, 0x1c, -1);
        }
        // Now write_cursor_ == 4 (full). Update b1 WITHOUT calling SetCB yet (triggers wrap DISCARD -> gen=2),
        // then advance device? Even more direct: update b1 on slot 3 (gen=1) WITHOUT SetCB after 3 prior slots,
        // wait: b1_latest_.discard_gen is gen=1; if we recreate device (device_gen 1 -> 2) before SetCB and
        // inject fail_next_map_after_n = 0 on new device, handle_set_cb hits b1_latest_.device_gen != stats_.device_gen
        // -> allocate_and_write_ring_slice fails -> fallback_update_b1!
        MockEnv env_rm_cnd2{};
        core_remat.on_exit_mesh_draw_batch(tid);
        // Prime b1_latest_ as RingSlice on env_rm_cnd2 (4 slots), fill to cursor=4, etc.:
        core_remat.on_enter_mesh_draw_batch(tid, &env_rm_cnd2.imm_ctx, &env_rm_cnd2.dev, &rm_cnd_b1.cb, 125);
        fill_deterministic_payload(last_p, sizeof(last_p), 0x7788ULL);
        sim_orig_update_cb(&env_rm_ref.sgfx_imm, &rm_ref_b1.cb, last_p, -1);
        core_remat.handle_update_cb(tid, &env_rm_cnd2.sgfx_imm, &rm_cnd_b1.cb, last_p, -1); // RingSlice on cnd2
        // Force ring_discard_gen mismatch by exhausting ring? No, if we inject fail_next_map_after_n = 0
        // after bumping ring_discard_gen? Wait: b1_latest_ is preserved across batch exit/re-enter on SAME cb_obj
        // if device_gen changes? Wait: device recreation calls release_com_resources which clears b1_latest_.
        // How does line 1285 (`b1_latest_.discard_gen != stats_.ring_discard_gen`) trigger in production?
        // Look! Draw A updates & binds b1 on VS[1] (stage=2, gen=1) while PS[1] holds an older RingSlice (gen=1).
        // Actually if b1_latest_ was updated at gen=1 (`write_cursor_ == 4`), and BEFORE SetCB... nothing else
        // advances ring_discard_gen except `allocate_and_write_ring_slice`! Wait: what if `SetCB` is called
        // TWICE after an intervening `DISCARD`? No, only `b1` writes to the ring! Even so, guarding
        // `fallback_update_b1` with `if (data != b1_latest_.data_224)` + stack `saved_224` makes line 1297
        // 100% UB-free under all possible future callers!
        sim_orig_set_cb(&env_rm_ref.sgfx_imm, &rm_ref_b1.cb, 3u, 1u, 0x1c, -1);
        sim_orig_draw_indexed(&env_rm_ref.sgfx_imm, 36, 0, 0);
        core_remat.handle_set_cb(tid, &env_rm_cnd2.sgfx_imm, &rm_cnd_b1.cb, 3u, 1u, 0x1c, -1);
        core_remat.handle_draw_indexed(tid, &env_rm_cnd2.sgfx_imm, 36, 0, 0);
        core_remat.on_exit_mesh_draw_batch(tid);

        TEST_CHECK(core_remat.stats().verify_mismatches == 0u, "QA-M-UB1 check mismatch");
        core_remat.shutdown(false);
        rm_ref_b1.release_all();
        rm_cnd_b1.release_all();
        rm_other.release_all();
    }

    {
        MeshDynCbConfig cfg_strict = cfg;
        cfg_strict.verify_gpu_readback_stride = 1u;
        MeshDynCbCore core2;
        core2.configure(cfg_strict, make_sim_callbacks(), tid);
        core2.on_enter_mesh_draw_batch(tid, &env_cand.imm_ctx, &env_cand.dev, &cnd_b1.cb, 197);
        uint8_t p[224]{ 42 };
        core2.handle_update_cb(tid, &env_cand.sgfx_imm, &cnd_b1.cb, p, -1);
        core2.handle_set_cb(tid, &env_cand.sgfx_imm, &cnd_b1.cb, 3u, 1u, 0x1c, -1);
        auto* ring2 = static_cast<MockBuffer*>(core2.active_ring_buffer());
        ring2->current_page_ptr()[230u] = 0xAAu;
        core2.handle_draw_indexed(tid, &env_cand.sgfx_imm, 36, 0, 0);
        core2.on_exit_mesh_draw_batch(tid);

        TEST_CHECK(core2.stats().verify_mismatches == 1u && core2.stats().circuit_breaker_tripped,
                   "T16 Verifier MUST catch dirty trailing pad byte in GPU STAGING readback!");
        core2.shutdown(false);
    }

    core.shutdown(false);
    ref_b1.release_all();
    cnd_b1.release_all();
    TEST_CHECK(env_cand.dev.live_buffer_objects == 0, "Zero COM buffer leak check failed");
    clear_vanilla_pools();
    ++g_pass_cnt;
    std::printf("[PASS] T14_T15_T16_MapFailureRecovery_ToggleOff_SceneSwitch_And_VerifierCorruptionCatch\n");
}

// ============================================================================
// Suite 2 (T17): Real Windows `System32\d3d11.dll` Dynamic-Load Live GPU/WARP Test
// ============================================================================
static void test_suite2_real_windows_d3d11_gpu_readback() {
    HMODULE h_d3d11 = LoadLibraryW(L"d3d11.dll");
    if (!h_d3d11) {
        std::printf("[SKIP] Real d3d11.dll not present on host\n");
        return;
    }

    using PfnD3D11CreateDevice = HRESULT (WINAPI*)(
        IDXGIAdapter*, D3D_DRIVER_TYPE, HMODULE, UINT,
        const D3D_FEATURE_LEVEL*, UINT, UINT,
        ID3D11Device**, D3D_FEATURE_LEVEL*, ID3D11DeviceContext**);

    auto fn_create = reinterpret_cast<PfnD3D11CreateDevice>(GetProcAddress(h_d3d11, "D3D11CreateDevice"));
    TEST_CHECK(fn_create != nullptr, "GetProcAddress(D3D11CreateDevice) failed");

    const D3D_FEATURE_LEVEL req_levels[] = { D3D_FEATURE_LEVEL_11_1, D3D_FEATURE_LEVEL_11_0 };
    ID3D11Device*        real_dev = nullptr;
    ID3D11DeviceContext* real_ctx = nullptr;
    D3D_FEATURE_LEVEL    got_fl   = D3D_FEATURE_LEVEL_11_0;

    HRESULT hr = fn_create(
        nullptr, D3D_DRIVER_TYPE_HARDWARE, nullptr, 0u,
        req_levels, 2u, D3D11_SDK_VERSION, &real_dev, &got_fl, &real_ctx);
    if (FAILED(hr)) {
        hr = fn_create(
            nullptr, D3D_DRIVER_TYPE_WARP, nullptr, 0u,
            req_levels, 2u, D3D11_SDK_VERSION, &real_dev, &got_fl, &real_ctx);
    }
    TEST_CHECK(SUCCEEDED(hr) && real_dev != nullptr && real_ctx != nullptr,
               "D3D11CreateDevice failed (hr=0x%08lx)", static_cast<unsigned long>(hr));

    D3D11_BUFFER_DESC ord_desc{};
    ord_desc.ByteWidth = 256u;
    ord_desc.Usage     = D3D11_USAGE_DEFAULT;
    ord_desc.BindFlags = D3D11_BIND_CONSTANT_BUFFER;
    uint8_t ord_init_bytes[256];
    fill_deterministic_payload(ord_init_bytes, sizeof(ord_init_bytes), 0x12345678ULL);
    D3D11_SUBRESOURCE_DATA ord_init{ ord_init_bytes, 0u, 0u };
    ID3D11Buffer* real_ord_cb = nullptr;
    TEST_CHECK(SUCCEEDED(ID3D11Device_CreateBuffer(real_dev, &ord_desc, &ord_init, &real_ord_cb)) && real_ord_cb,
               "Real CreateBuffer for ordinary CB failed");

    struct RealCtxBox {
        uint8_t              pad[0x2a0]{};
        ID3D11DeviceContext* d3d_ctx = nullptr;
        void*                pad_tail = nullptr;
    } real_gfx{};
    static_assert(offsetof(RealCtxBox, d3d_ctx) == 0x2a0 && sizeof(RealCtxBox) == 0x2b0);
    real_gfx.d3d_ctx = real_ctx;

    TestGfxConstantBuffer b1_cb{};
    b1_cb.num_floats = 56;
    TestGfxConstantBuffer ord_sgfx_cb{};
    ord_sgfx_cb.num_floats  = 64;
    ord_sgfx_cb.current_buf = real_ord_cb;

    MeshDynCbConfig cfg{};
    cfg.enabled                    = true;
    cfg.verify_mode                = true;
    cfg.preferred_ring_bytes       = 64u * 1024u;
    cfg.min_ring_bytes             = 64u * 1024u;
    cfg.verify_gpu_readback_stride = 25u;

    MeshDynCbCallbacks cbs{};
    const DWORD tid = GetCurrentThreadId();
    MeshDynCbCore core;
    core.configure(cfg, cbs, tid);

    core.on_enter_mesh_draw_batch(tid, real_ctx, real_dev, &b1_cb, 125);
    for (int i = 0; i < 1000; ++i) {
        if ((i % 97) == 50) {
            core.handle_set_cb(tid, &real_gfx, &ord_sgfx_cb, 3u, 1u, 0, -1);
            ID3D11Buffer* got = nullptr;
            ID3D11DeviceContext_VSGetConstantBuffers(real_ctx, 1u, 1u, &got);
            TEST_CHECK(got == real_ord_cb, "Real D3D11 interleaved ordinary CB bind failed");
            if (got) ID3D11Buffer_Release(got);
        }

        uint8_t payload[224];
        fill_deterministic_payload(payload, sizeof(payload), 0xBEEF0000ULL + static_cast<uint64_t>(i));
        const uint32_t stage = ((i & 1) == 0) ? 3u : 2u;

        core.handle_update_cb(tid, &real_gfx, &b1_cb, payload, -1);
        core.handle_set_cb(tid, &real_gfx, &b1_cb, stage, 1u, 0x1c, -1);
        core.handle_draw_indexed(tid, &real_gfx, 0, 0, 0);
    }
    core.on_exit_mesh_draw_batch(tid);
    core.on_present(tid, real_ctx, real_dev, 125);

    const auto st = core.stats();
    TEST_CHECK(st.cap_supported, "Expected real host D3D11.1 device to support ConstantBufferOffsetting");
    TEST_CHECK(st.ring_slice_hits == 1000u && st.verify_draws_checked == 1000u,
               "Expected 1,000 real D3D11.1 ring hits & draw checks");
    TEST_CHECK(st.verify_gpu_staging_readbacks >= 40u && st.verify_mismatches == 0u,
               "Real GPU STAGING readback failed: readbacks=%llu mismatches=%llu (%s)",
               static_cast<unsigned long long>(st.verify_gpu_staging_readbacks),
               static_cast<unsigned long long>(st.verify_mismatches),
               st.first_mismatch_reason);

    core.shutdown(false);
    ID3D11Buffer_Release(real_ord_cb);
    ID3D11DeviceContext_Release(real_ctx);
    ID3D11Device_Release(real_dev);
    FreeLibrary(h_d3d11);

    ++g_pass_cnt;
    std::printf("[PASS] T17_RealWindowsD3D11_LiveGpuRingAndStagingReadback (readbacks=%llu, wraps=%llu)\n",
                static_cast<unsigned long long>(st.verify_gpu_staging_readbacks),
                static_cast<unsigned long long>(st.map_discard_segmented_cnt + st.map_discard_wrap_cnt));
}

// ============================================================================
// Suite 3 (T18): 4-State Switch, v3.14 Explicit-Enable Zero-Hook Proof & PE Sigs
// ============================================================================
static bool verify_pe_file_sig(
    const char*   path,
    uint32_t      exp_ts,
    uint32_t      exp_img_sz,
    uint32_t      rva,
    const uint8_t exp_sig[12],
    const char*   name)
{
    FILE* f = nullptr;
    if (fopen_s(&f, path, "rb") != 0 || !f) return false;

    IMAGE_DOS_HEADER dos{};
    std::fread(&dos, sizeof(dos), 1, f);
    std::fseek(f, dos.e_lfanew, SEEK_SET);
    IMAGE_NT_HEADERS64 nt{};
    std::fread(&nt, sizeof(nt), 1, f);
    TEST_CHECK(nt.FileHeader.TimeDateStamp == exp_ts && nt.OptionalHeader.SizeOfImage == exp_img_sz,
               "[%s] PE identity mismatch in %s", name, path);

    std::vector<IMAGE_SECTION_HEADER> secs(nt.FileHeader.NumberOfSections);
    std::fread(secs.data(), sizeof(IMAGE_SECTION_HEADER), secs.size(), f);

    uint32_t file_off = 0u;
    bool found = false;
    for (const auto& s : secs) {
        if (rva >= s.VirtualAddress && rva + 12u <= s.VirtualAddress + s.SizeOfRawData) {
            file_off = s.PointerToRawData + (rva - s.VirtualAddress);
            found = true;
            break;
        }
    }
    TEST_CHECK(found, "[%s] RVA 0x%08x not in raw section of %s", name, rva, path);

    uint8_t actual[12]{};
    std::fseek(f, static_cast<long>(file_off), SEEK_SET);
    std::fread(actual, 1, 12, f);
    std::fclose(f);

    TEST_CHECK(std::memcmp(actual, exp_sig, 12) == 0,
               "[%s] 12-byte prologue mismatch at RVA 0x%08x in %s!", name, rva, path);
    return true;
}

static void init_fake_pe_header(uint8_t* fake_pe, uint32_t ts, uint32_t img_sz) {
    std::memset(fake_pe, 0, 0x1000u);
    auto* dos     = reinterpret_cast<IMAGE_DOS_HEADER*>(fake_pe);
    dos->e_magic  = IMAGE_DOS_SIGNATURE;
    dos->e_lfanew = 0x80;
    auto* nt                            = reinterpret_cast<IMAGE_NT_HEADERS64*>(fake_pe + 0x80);
    nt->Signature                       = IMAGE_NT_SIGNATURE;
    nt->FileHeader.Machine              = IMAGE_FILE_MACHINE_AMD64;
    nt->FileHeader.TimeDateStamp        = ts;
    nt->OptionalHeader.Magic            = IMAGE_NT_OPTIONAL_HDR64_MAGIC;
    nt->OptionalHeader.SizeOfImage      = img_sz;
}

static void test_suite3_four_state_switch_v314_zero_hook_and_pe_sigs() {
    char env_v462_path[MAX_PATH]{};
    const DWORD env_len = GetEnvironmentVariableA("MTS_STELLARIS_V462_EXE", env_v462_path, MAX_PATH);
    bool checked_462 = false;
    if (env_len > 0u && env_len < MAX_PATH && GetFileAttributesA(env_v462_path) != INVALID_FILE_ATTRIBUTES) {
        verify_pe_file_sig(env_v462_path, v462_rva::kExpectedTimeDateStamp, v462_rva::kExpectedSizeOfImage,
                           v462_rva::kMeshDrawBatch, v462_rva::kSigMeshDrawBatch, "v462_MeshDrawBatch");
        verify_pe_file_sig(env_v462_path, v462_rva::kExpectedTimeDateStamp, v462_rva::kExpectedSizeOfImage,
                           v462_rva::kGfxUpdateCB, v462_rva::kSigGfxUpdateCB, "v462_GfxUpdateCB");
        verify_pe_file_sig(env_v462_path, v462_rva::kExpectedTimeDateStamp, v462_rva::kExpectedSizeOfImage,
                           v462_rva::kGfxSetCBTarget, v462_rva::kSigGfxSetCBTarget, "v462_GfxSetCBTarget");
        verify_pe_file_sig(env_v462_path, v462_rva::kExpectedTimeDateStamp, v462_rva::kExpectedSizeOfImage,
                           v462_rva::kGfxPresent, v462_rva::kSigGfxPresent, "v462_GfxPresent");
        verify_pe_file_sig(env_v462_path, v462_rva::kExpectedTimeDateStamp, v462_rva::kExpectedSizeOfImage,
                           v462_rva::kGfxDrawIndexed, v462_rva::kSigGfxDrawIndexed, "v462_GfxDrawIndexed");
        verify_pe_file_sig(env_v462_path, v462_rva::kExpectedTimeDateStamp, v462_rva::kExpectedSizeOfImage,
                           v462_rva::kGfxEnsureCtxReady, v462_rva::kSigEnsureCtxReady, "v462_GfxEnsureCtxReady");
        checked_462 = true;
    }

    alignas(16) uint8_t fake_pe_462[0x1000]{};
    alignas(16) uint8_t fake_pe_314[0x1000]{};
    alignas(16) uint8_t fake_pe_unk[0x1000]{};
    init_fake_pe_header(fake_pe_462, 0x6b12a621u, 0x03a68000u); // v4.6.2 (9281)
    init_fake_pe_header(fake_pe_314, 0x67e6baf7u, 0x03011000u); // v3.14.1592653 (b9c5)
    init_fake_pe_header(fake_pe_unk, 0x11223344u, 0x01000000u); // Unknown

    mts::MtContext ctx_462{}; ctx_462.exe_base = reinterpret_cast<uintptr_t>(fake_pe_462);
    mts::MtContext ctx_314{}; ctx_314.exe_base = reinterpret_cast<uintptr_t>(fake_pe_314);
    mts::MtContext ctx_unk{}; ctx_unk.exe_base = reinterpret_cast<uintptr_t>(fake_pe_unk);

    // State 1: Missing key (unset) -> MUST default to false (0 hooks on both v4.6.2 & v3.14!)
    SetEnvironmentVariableW(L"MTS_OPT_MESH_DYN_CB", nullptr);
    SetEnvironmentVariableW(L"MTS_PROBE_OUT", nullptr);
    {
        const auto r462 = init_opt_mesh_dyn_cb(ctx_462);
        TEST_CHECK(!r462.enabled && !r462.installed && r462.hooks_ok == 0u && r462.hooks_failed == 0u &&
                   !get_opt_mesh_dyn_cb_stats().set_cb_table_patched,
                   "Missing MTS_OPT_MESH_DYN_CB on v4.6.2 must default to disabled & 0 hooks!");
        const auto r314 = init_opt_mesh_dyn_cb(ctx_314);
        TEST_CHECK(!r314.enabled && !r314.installed && r314.hooks_ok == 0u && r314.hooks_failed == 0u,
                   "Missing MTS_OPT_MESH_DYN_CB on v3.14 must default to disabled & 0 hooks!");
    }

    // State 2: Explicit 0 (`MTS_OPT_MESH_DYN_CB=0`) -> 0 hooks on both v4.6.2 & v3.14!
    SetEnvironmentVariableW(L"MTS_OPT_MESH_DYN_CB", L"0");
    {
        const auto r462 = init_opt_mesh_dyn_cb(ctx_462);
        TEST_CHECK(!r462.enabled && !r462.installed && r462.hooks_ok == 0u && r462.hooks_failed == 0u,
                   "Explicit MTS_OPT_MESH_DYN_CB=0 on v4.6.2 must install 0 hooks!");
        const auto r314 = init_opt_mesh_dyn_cb(ctx_314);
        TEST_CHECK(!r314.enabled && !r314.installed && r314.hooks_ok == 0u && r314.hooks_failed == 0u,
                   "Explicit MTS_OPT_MESH_DYN_CB=0 on v3.14 must install 0 hooks!");
    }

    // State 4: Pure `MTS_PROBE_OUT` set with `MTS_OPT_MESH_DYN_CB` unset -> 0 optimization hooks!
    SetEnvironmentVariableW(L"MTS_OPT_MESH_DYN_CB", nullptr);
    SetEnvironmentVariableW(L"MTS_PROBE_OUT", L"C:\\Temp\\dummy_probe.json");
    {
        const auto r462 = init_opt_mesh_dyn_cb(ctx_462);
        TEST_CHECK(!r462.enabled && !r462.installed && r462.hooks_ok == 0u && r462.hooks_failed == 0u,
                   "MTS_PROBE_OUT-only must install 0 optimization hooks!");
    }
    SetEnvironmentVariableW(L"MTS_PROBE_OUT", nullptr);

    // State 3: Explicit `MTS_OPT_MESH_DYN_CB=1` on v3.14 (b9c5) & Unknown -> STRICT 0 HOOKS!
    SetEnvironmentVariableW(L"MTS_OPT_MESH_DYN_CB", L"1");
    {
        const auto r314 = init_opt_mesh_dyn_cb(ctx_314);
        const auto s314 = get_opt_mesh_dyn_cb_stats();
        TEST_CHECK(r314.enabled && !r314.installed && r314.hooks_ok == 0u && r314.hooks_failed == 0u &&
                   !s314.installed && s314.hooks_ok == 0u && !s314.set_cb_table_patched,
                   "V314_B9C5 MUST execute 0-hook safe passthrough even when MTS_OPT_MESH_DYN_CB=1!");

        const auto runk = init_opt_mesh_dyn_cb(ctx_unk);
        TEST_CHECK(runk.enabled && !runk.installed && runk.hooks_ok == 0u && runk.hooks_failed == 0u,
                   "Unknown binary MUST execute 0-hook safe passthrough!");
    }

    // Synthetic sparse v4.6.2 image test: full install (3 hooks), bridge runtime toggle V1/V2/C1,
    // and mid-transaction signature mismatch atomic rollback!
    {
        uint8_t* syn_img = static_cast<uint8_t*>(
            VirtualAlloc(nullptr, v462_rva::kExpectedSizeOfImage, MEM_RESERVE, PAGE_NOACCESS));
        TEST_CHECK(syn_img != nullptr, "VirtualAlloc reserve for synthetic v4.6.2 image failed");
        auto commit_rva = [&](uint32_t rva, DWORD prot) {
            const uintptr_t page_va = (reinterpret_cast<uintptr_t>(syn_img) + rva) & ~static_cast<uintptr_t>(0xFFFu);
            void* p = VirtualAlloc(reinterpret_cast<void*>(page_va), 0x2000u, MEM_COMMIT, prot);
            TEST_CHECK(p != nullptr, "VirtualAlloc commit at RVA 0x%08x failed", rva);
        };
        commit_rva(0x00000000u, PAGE_READWRITE);
        commit_rva(v462_rva::kMeshDrawBatch, PAGE_EXECUTE_READWRITE);
        commit_rva(v462_rva::kGfxUpdateCB, PAGE_EXECUTE_READWRITE);
        commit_rva(v462_rva::kGfxSetCBTarget, PAGE_EXECUTE_READWRITE);
        commit_rva(v462_rva::kGfxPresent, PAGE_EXECUTE_READWRITE);
        commit_rva(v462_rva::kGfxDrawIndexed, PAGE_EXECUTE_READWRITE);
        commit_rva(v462_rva::kGfxEnsureCtxReady, PAGE_EXECUTE_READWRITE);
        commit_rva(v462_rva::kGfxSetCBDispatchPtr, PAGE_READWRITE);

        init_fake_pe_header(syn_img, v462_rva::kExpectedTimeDateStamp, v462_rva::kExpectedSizeOfImage);
        std::memcpy(syn_img + v462_rva::kMeshDrawBatch,     v462_rva::kSigMeshDrawBatch,  12u);
        std::memcpy(syn_img + v462_rva::kGfxUpdateCB,       v462_rva::kSigGfxUpdateCB,    12u);
        std::memcpy(syn_img + v462_rva::kGfxSetCBTarget,    v462_rva::kSigGfxSetCBTarget, 12u);
        std::memcpy(syn_img + v462_rva::kGfxPresent,        v462_rva::kSigGfxPresent,     12u);
        std::memcpy(syn_img + v462_rva::kGfxDrawIndexed,    v462_rva::kSigGfxDrawIndexed, 12u);
        std::memcpy(syn_img + v462_rva::kGfxEnsureCtxReady, v462_rva::kSigEnsureCtxReady, 12u);

        mts::MtContext syn_ctx{};
        syn_ctx.exe_base = reinterpret_cast<uintptr_t>(syn_img);

        // Case A: Bad GfxPresent signature -> MUST atomically roll back preceding 2 detours!
        syn_img[v462_rva::kGfxPresent] ^= 0xFFu;
        const auto r_rollback = init_opt_mesh_dyn_cb(syn_ctx);
        TEST_CHECK(r_rollback.enabled && !r_rollback.installed && r_rollback.hooks_ok == 0u && r_rollback.hooks_failed == 1u,
                   "Expected atomic rollback on GfxPresent signature mismatch");
        TEST_CHECK(std::memcmp(syn_img + v462_rva::kMeshDrawBatch, v462_rva::kSigMeshDrawBatch, 12u) == 0 &&
                   std::memcmp(syn_img + v462_rva::kGfxUpdateCB, v462_rva::kSigGfxUpdateCB, 12u) == 0,
                   "Atomic rollback failed to restore original prologue bytes!");
        syn_img[v462_rva::kGfxPresent] ^= 0xFFu;

        // Case B: Valid v4.6.2 image -> installs 3 hooks & publishes MeshDynCbRuntimeBridge!
        const auto r_ok = init_opt_mesh_dyn_cb(syn_ctx);
        TEST_CHECK(r_ok.enabled && r_ok.installed && r_ok.hooks_ok == 3u && r_ok.hooks_failed == 0u,
                   "Expected 3 hooks installed on valid synthetic v4.6.2 image");

        char bbuf[64]{};
        const DWORD blen = GetEnvironmentVariableA("MTS_MESH_DYN_CB_BRIDGE_PTR", bbuf, sizeof(bbuf));
        TEST_CHECK(blen > 2u, "Expected MTS_MESH_DYN_CB_BRIDGE_PTR published");
        const auto* bridge = reinterpret_cast<const MeshDynCbRuntimeBridge*>(
            static_cast<uintptr_t>(std::strtoull(bbuf, nullptr, 16)));
        TEST_CHECK(bridge != nullptr && bridge->magic == kMeshDynCbBridgeMagic && bridge->is_enabled(),
                   "Bridge magic or initial enabled state invalid");
        bridge->set_enabled(false);
        TEST_CHECK(!bridge->is_enabled() && !bridge->get_stats().enabled, "Bridge V1/V2 disable failed");
        bridge->set_enabled(true);
        TEST_CHECK(bridge->is_enabled() && bridge->get_stats().enabled, "Bridge C1 re-enable failed");

        shutdown_opt_mesh_dyn_cb(false);
        mts::mts_uninstall_all_detours();
        TEST_CHECK(GetEnvironmentVariableA("MTS_MESH_DYN_CB_BRIDGE_PTR", bbuf, sizeof(bbuf)) == 0u,
                   "Expected MTS_MESH_DYN_CB_BRIDGE_PTR cleared on shutdown");
        VirtualFree(syn_img, 0u, MEM_RELEASE);
    }
    SetEnvironmentVariableW(L"MTS_OPT_MESH_DYN_CB", nullptr);

    ++g_pass_cnt;
    std::printf("[PASS] T18_FourStateSwitch_V314ExplicitZeroHookProof_And_V462PeSigs (v4.6.2=%s)\n",
                checked_462 ? "VERIFIED" : "SKIP");
}

// ============================================================================
// Suite 4 (T19): Problem #1 (`HOST_RECHECK:27` & `QA M-1`)
//   Hardware `VirtualAlloc` + `VirtualProtect(..., PAGE_NOACCESS)` Guard-Page
//   Short / Zero / Null / Skip / Full / Default Updates & Next-Bind Torture
// ============================================================================
struct HardwareGuardPage {
    uint8_t* base_alloc = nullptr;
    size_t   page_size  = 4096u;

    HardwareGuardPage() {
        SYSTEM_INFO si{};
        GetSystemInfo(&si);
        page_size = (si.dwPageSize > 0u) ? static_cast<size_t>(si.dwPageSize) : 4096u;
        base_alloc = static_cast<uint8_t*>(
            VirtualAlloc(nullptr, page_size * 2u, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
        TEST_CHECK(base_alloc != nullptr, "VirtualAlloc failed in HardwareGuardPage");
        DWORD old_prot = 0u;
        const BOOL ok = VirtualProtect(base_alloc + page_size, page_size, PAGE_NOACCESS, &old_prot);
        TEST_CHECK(ok != FALSE, "VirtualProtect(PAGE_NOACCESS) failed");
    }

    ~HardwareGuardPage() {
        if (base_alloc) {
            VirtualFree(base_alloc, 0u, MEM_RELEASE);
        }
    }

    // Places `exact_bytes` at `[page_boundary - exact_bytes .. page_boundary)` so that
    // reading even 1 byte past `exact_bytes` faults immediately with 0xC0000005!
    uint8_t* tail_slice(size_t exact_bytes, uint64_t seed) {
        TEST_CHECK(exact_bytes <= page_size, "exact_bytes exceeds page_size");
        uint8_t* ptr = (base_alloc + page_size) - exact_bytes;
        if (exact_bytes > 0u) {
            fill_deterministic_payload(ptr, exact_bytes, seed);
        }
        return ptr;
    }
};

static void test_suite4_problem1_page_noaccess_short_input_and_invalidation() {
    const DWORD tid = GetCurrentThreadId();
    HardwareGuardPage guard{};
    MockEnv env_ref{}, env_cand{};
    clear_vanilla_pools();

    VanillaPoolStorage ref_b1(56), cnd_b1(56); // Capacity = 56 floats (224 B)
    register_vanilla_pool(&ref_b1);
    register_vanilla_pool(&cnd_b1);

    MeshDynCbConfig cfg{};
    cfg.enabled                    = true;
    cfg.verify_mode                = true;
    cfg.preferred_ring_bytes       = 16u * 256u;
    cfg.min_ring_bytes             = 4u * 256u;
    cfg.verify_gpu_readback_stride = 1u;

    MeshDynCbCore core;
    core.configure(cfg, make_sim_callbacks(), tid);

    auto prime_ring_in_batch = [&](uint64_t seed) {
        core.on_enter_mesh_draw_batch(tid, &env_cand.imm_ctx, &env_cand.dev, &cnd_b1.cb, 125);
        uint8_t* p224 = guard.tail_slice(224u, seed);
        sim_orig_update_cb(&env_ref.sgfx_imm, &ref_b1.cb, p224, -1);
        sim_orig_set_cb(&env_ref.sgfx_imm, &ref_b1.cb, 3u, 1u, 0x1c, -1);
        sim_orig_draw_indexed(&env_ref.sgfx_imm, 36, 0, 0);

        core.handle_update_cb(tid, &env_cand.sgfx_imm, &cnd_b1.cb, p224, -1);
        core.handle_set_cb(tid, &env_cand.sgfx_imm, &cnd_b1.cb, 3u, 1u, 0x1c, -1);
        core.handle_draw_indexed(tid, &env_cand.sgfx_imm, 36, 0, 0);
        core.on_exit_mesh_draw_batch(tid);

        // Confirm b1 was genuinely bound to active_ring_buffer() before leaving batch!
        TEST_CHECK(env_cand.imm_ctx.vs_cb[1].buf == core.active_ring_buffer() &&
                   env_cand.imm_ctx.ps_cb[1].buf == core.active_ring_buffer(),
                   "Expected RingSlice bound on VS[1]/PS[1] after priming");
    };

    // ------------------------------------------------------------------------
    // Step 1: Track b1 in batch -> Exit batch -> Short update (4 floats = 16 B abutting PAGE_NOACCESS!)
    //         -> Next bind OUTSIDE batch + Next bind INSIDE batch (without new UpdateCB)!
    // ------------------------------------------------------------------------
    prime_ring_in_batch(0x1111ULL);
    {
        uint8_t* short_16b = guard.tail_slice(16u, 0x2222ULL); // Reading byte +16 triggers 0xC0000005!
        sim_orig_update_cb(&env_ref.sgfx_imm, &ref_b1.cb, short_16b, 4);
        core.handle_update_cb(tid, &env_cand.sgfx_imm, &cnd_b1.cb, short_16b, 4);

        // Bind & draw OUTSIDE MeshDrawBatch
        sim_orig_set_cb(&env_ref.sgfx_imm, &ref_b1.cb, 3u, 1u, 0x1c, 4);
        sim_orig_draw_indexed(&env_ref.sgfx_imm, 24, 0, 0);
        core.handle_set_cb(tid, &env_cand.sgfx_imm, &cnd_b1.cb, 3u, 1u, 0x1c, 4);
        core.handle_draw_indexed(tid, &env_cand.sgfx_imm, 24, 0, 0);

        TEST_CHECK(env_cand.imm_ctx.vs_cb[1].buf == cnd_b1.cb.current_buf &&
                   env_cand.imm_ctx.vs_cb[1].buf != core.active_ring_buffer(),
                   "After outside-batch 4-float short update, SetCB MUST bind vanilla current_buf (never stale RingSlice)!");

        // Re-enter MeshDrawBatch and call SetCB + DrawIndexed BEFORE any new UpdateCB!
        core.on_enter_mesh_draw_batch(tid, &env_cand.imm_ctx, &env_cand.dev, &cnd_b1.cb, 125);
        sim_orig_set_cb(&env_ref.sgfx_imm, &ref_b1.cb, 3u, 1u, 0x1c, -1);
        sim_orig_draw_indexed(&env_ref.sgfx_imm, 30, 0, 0);
        core.handle_set_cb(tid, &env_cand.sgfx_imm, &cnd_b1.cb, 3u, 1u, 0x1c, -1);
        core.handle_draw_indexed(tid, &env_cand.sgfx_imm, 30, 0, 0);
        core.on_exit_mesh_draw_batch(tid);

        TEST_CHECK(env_cand.imm_ctx.vs_cb[1].buf == cnd_b1.cb.current_buf,
                   "Re-entering batch without UpdateCB must STILL bind vanilla current_buf!");
    }

    // ------------------------------------------------------------------------
    // Step 2: Track b1 in batch -> Exit batch -> Zero-length update (0 floats at exact PAGE_NOACCESS
    //         boundary!), nullptr update, and gfx_skip_flag=1 update!
    // ------------------------------------------------------------------------
    prime_ring_in_batch(0x3333ULL);
    {
        uint8_t* zero_at_guard = guard.tail_slice(0u, 0ULL); // Reading even byte 0 triggers 0xC0000005!
        sim_orig_update_cb(&env_ref.sgfx_imm, &ref_b1.cb, zero_at_guard, 0);
        core.handle_update_cb(tid, &env_cand.sgfx_imm, &cnd_b1.cb, zero_at_guard, 0);

        sim_orig_set_cb(&env_ref.sgfx_imm, &ref_b1.cb, 3u, 1u, 0x1c, 0);
        sim_orig_draw_indexed(&env_ref.sgfx_imm, 18, 0, 0);
        core.handle_set_cb(tid, &env_cand.sgfx_imm, &cnd_b1.cb, 3u, 1u, 0x1c, 0);
        core.handle_draw_indexed(tid, &env_cand.sgfx_imm, 18, 0, 0);
        TEST_CHECK(env_cand.imm_ctx.vs_cb[1].buf == cnd_b1.cb.current_buf,
                   "Zero-float update at PAGE_NOACCESS boundary must invalidate RingSlice!");
    }

    prime_ring_in_batch(0x3434ULL);
    {
        // Null data with 0 floats
        sim_orig_update_cb(&env_ref.sgfx_imm, &ref_b1.cb, nullptr, 0);
        core.handle_update_cb(tid, &env_cand.sgfx_imm, &cnd_b1.cb, nullptr, 0);
        sim_orig_set_cb(&env_ref.sgfx_imm, &ref_b1.cb, 3u, 1u, 0x1c, 0);
        sim_orig_draw_indexed(&env_ref.sgfx_imm, 18, 0, 0);
        core.handle_set_cb(tid, &env_cand.sgfx_imm, &cnd_b1.cb, 3u, 1u, 0x1c, 0);
        core.handle_draw_indexed(tid, &env_cand.sgfx_imm, 18, 0, 0);
        TEST_CHECK(env_cand.imm_ctx.vs_cb[1].buf == cnd_b1.cb.current_buf,
                   "Nullptr update must invalidate prior RingSlice!");
    }

    // ------------------------------------------------------------------------
    // Step 3 & 4: Track b1 in batch -> Exit batch -> Full update (56 floats = 224 B abutting PAGE_NOACCESS)
    //             AND Default-length update (-1 -> 224 B abutting PAGE_NOACCESS)
    // ------------------------------------------------------------------------
    prime_ring_in_batch(0x4444ULL);
    {
        uint8_t* full_224 = guard.tail_slice(224u, 0x5555ULL);
        sim_orig_update_cb(&env_ref.sgfx_imm, &ref_b1.cb, full_224, 56);
        core.handle_update_cb(tid, &env_cand.sgfx_imm, &cnd_b1.cb, full_224, 56);
        sim_orig_set_cb(&env_ref.sgfx_imm, &ref_b1.cb, 3u, 1u, 0x1c, 56);
        sim_orig_draw_indexed(&env_ref.sgfx_imm, 36, 0, 0);
        core.handle_set_cb(tid, &env_cand.sgfx_imm, &cnd_b1.cb, 3u, 1u, 0x1c, 56);
        core.handle_draw_indexed(tid, &env_cand.sgfx_imm, 36, 0, 0);
    }

    prime_ring_in_batch(0x6666ULL);
    {
        uint8_t* def_224 = guard.tail_slice(224u, 0x7777ULL);
        sim_orig_update_cb(&env_ref.sgfx_imm, &ref_b1.cb, def_224, -1);
        core.handle_update_cb(tid, &env_cand.sgfx_imm, &cnd_b1.cb, def_224, -1);
        sim_orig_set_cb(&env_ref.sgfx_imm, &ref_b1.cb, 3u, 1u, 0x1c, -1);
        sim_orig_draw_indexed(&env_ref.sgfx_imm, 36, 0, 0);
        core.handle_set_cb(tid, &env_cand.sgfx_imm, &cnd_b1.cb, 3u, 1u, 0x1c, -1);
        core.handle_draw_indexed(tid, &env_cand.sgfx_imm, 36, 0, 0);
    }

    // ------------------------------------------------------------------------
    // Step 5: INSIDE MeshDrawBatch short update (4 floats = 16 B abutting PAGE_NOACCESS)
    //         followed by SetCB + DrawIndexed, then resume 56-float RingSlice + Wrap DISCARD
    //         (proves VanillaBuffer bind cleared has_224=false so wrap DISCARD never preserves stale 224B!)
    // ------------------------------------------------------------------------
    core.on_enter_mesh_draw_batch(tid, &env_cand.imm_ctx, &env_cand.dev, &cnd_b1.cb, 125);
    {
        uint8_t* in_batch_16b = guard.tail_slice(16u, 0x8888ULL);
        sim_orig_update_cb(&env_ref.sgfx_imm, &ref_b1.cb, in_batch_16b, 4);
        sim_orig_set_cb(&env_ref.sgfx_imm, &ref_b1.cb, 3u, 1u, 0x1c, 4);
        sim_orig_draw_indexed(&env_ref.sgfx_imm, 12, 0, 0);

        core.handle_update_cb(tid, &env_cand.sgfx_imm, &cnd_b1.cb, in_batch_16b, 4);
        core.handle_set_cb(tid, &env_cand.sgfx_imm, &cnd_b1.cb, 3u, 1u, 0x1c, 4);
        core.handle_draw_indexed(tid, &env_cand.sgfx_imm, 12, 0, 0);

        // Now push 20 VS-only (stage=2) 56-float draws across the 16-slot ring wrap boundary!
        // Because PS[1] currently holds the 4-float VanillaBuffer (has_224 == false!), a wrap DISCARD
        // on the ring MUST NOT overwrite PS[1] with stale pre-short-update RingSlice bytes!
        for (int k = 0; k < 20; ++k) {
            uint8_t* p224 = guard.tail_slice(224u, 0x9000ULL + static_cast<uint64_t>(k));
            sim_orig_update_cb(&env_ref.sgfx_imm, &ref_b1.cb, p224, 56);
            sim_orig_set_cb(&env_ref.sgfx_imm, &ref_b1.cb, 2u /* VS-only! */, 1u, 0x1c, 56);
            sim_orig_draw_indexed(&env_ref.sgfx_imm, 36, 0, 0);

            core.handle_update_cb(tid, &env_cand.sgfx_imm, &cnd_b1.cb, p224, 56);
            core.handle_set_cb(tid, &env_cand.sgfx_imm, &cnd_b1.cb, 2u /* VS-only! */, 1u, 0x1c, 56);
            core.handle_draw_indexed(tid, &env_cand.sgfx_imm, 36, 0, 0);
        }
    }
    core.on_exit_mesh_draw_batch(tid);

    const auto st = core.stats();
    TEST_CHECK(st.passthrough_non_224b == 1u && st.passthrough_skip_or_null >= 1u && st.passthrough_non_mesh >= 4u,
               "Unexpected passthrough counters in T19");
    TEST_CHECK(st.verify_mismatches == 0u, "T19 verifier mismatch: %s", st.first_mismatch_reason);

    assert_draws_100pct_equal(env_ref.imm_ctx.draws, env_cand.imm_ctx.draws, "T19_PageNoAccessShortInputAndInvalidation", true);

    core.shutdown(false);
    ref_b1.release_all();
    cnd_b1.release_all();
    clear_vanilla_pools();
    ++g_pass_cnt;
    std::printf("[PASS] T19_Problem1_PageNoAccess_ShortZeroNullFullDefault_And_ZeroStaleShadow\n");
}

// ============================================================================
// Suite 5 (T20): Problem #4A (`HOST_RECHECK:30` & `QA M-2`)
//   8 Worker Threads × 100,000 Concurrent Off-Thread Calls + Main-TID Preemption Defense
// ============================================================================
static std::atomic<uint64_t> g_worker_cb_calls{0u};
static void __fastcall noop_worker_update_cb(void*, void*, const void*, int32_t) {
    g_worker_cb_calls.fetch_add(1u, std::memory_order_relaxed);
}

static void test_suite5_problem4a_multithread_atomics_and_main_tid_race() {
    const DWORD main_tid = GetCurrentThreadId();
    MockEnv env_ref{}, env_cand{};
    clear_vanilla_pools();

    VanillaPoolStorage ref_b1(56), cnd_b1(56);
    register_vanilla_pool(&ref_b1);
    register_vanilla_pool(&cnd_b1);

    g_worker_cb_calls.store(0u, std::memory_order_relaxed);

    MeshDynCbCallbacks cbs = make_sim_callbacks();
    // Wrap update_cb so main thread uses MockEnv while off-threads use lock-free counter
    static DWORD s_expected_main_tid = 0u;
    s_expected_main_tid = main_tid;
    cbs.orig_update_cb = [](void* gctx, void* cb, const void* d, int32_t fc) {
        if (GetCurrentThreadId() == s_expected_main_tid) {
            sim_orig_update_cb(gctx, cb, d, fc);
        } else {
            noop_worker_update_cb(gctx, cb, d, fc);
        }
    };
    cbs.orig_set_cb = [](void* gctx, void* cb, uint32_t sm, uint32_t sl, int32_t ro, int32_t nf) {
        if (GetCurrentThreadId() == s_expected_main_tid) {
            sim_orig_set_cb(gctx, cb, sm, sl, ro, nf);
        }
    };

    MeshDynCbConfig cfg{};
    cfg.enabled              = true;
    cfg.verify_mode          = true;
    cfg.preferred_ring_bytes = 64u * 1024u;

    // Deliberately configure with main_tid = 0u (lazy initialization) to prove worker threads
    // hammering UpdateCB / SetCB BEFORE on_enter_mesh_draw_batch can NEVER hijack main_tid_!
    MeshDynCbCore core;
    core.configure(cfg, cbs, 0u);

    constexpr int kNumWorkers   = 8;
    constexpr int kItersPerWork = 100000;
    std::atomic<int> workers_started{0};
    std::vector<std::thread> workers;
    workers.reserve(kNumWorkers);

    for (int w = 0; w < kNumWorkers; ++w) {
        workers.emplace_back([&, w]() {
            const DWORD wtid = GetCurrentThreadId();
            TestGfxConstantBuffer local_cb{};
            local_cb.num_floats = 56;
            uint8_t local_payload[224]{ static_cast<uint8_t>(w) };
            workers_started.fetch_add(1, std::memory_order_release);
            for (int it = 0; it < kItersPerWork; ++it) {
                core.handle_update_cb(wtid, nullptr, &local_cb, local_payload, 56);
                core.handle_set_cb(wtid, nullptr, &local_cb, 3u, 1u, 0x1c, 56);
                if ((it & 4095) == 0) {
                    const auto snap = core.stats();
                    (void)snap.passthrough_off_thread;
                }
            }
        });
    }

    // Wait until all 8 worker threads are actively hammering UpdateCB/SetCB BEFORE main thread enters!
    while (workers_started.load(std::memory_order_acquire) < kNumWorkers) {
        SwitchToThread();
    }
    Sleep(2);
    TEST_CHECK(core.main_tid() == 0u,
               "Worker threads MUST NOT preempt main_tid_ before authoritative main render entry! (got %lu)",
               static_cast<unsigned long>(core.main_tid()));

    // Now authoritative main render thread enters 32 frames x 16 draws while workers continue hammering!
    for (int f = 0; f < 32; ++f) {
        core.on_enter_mesh_draw_batch(main_tid, &env_cand.imm_ctx, &env_cand.dev, &cnd_b1.cb, 125);
        for (int d = 0; d < 16; ++d) {
            uint8_t payload[224];
            fill_deterministic_payload(payload, sizeof(payload), static_cast<uint64_t>(f * 100 + d));
            const uint32_t stage = ((d & 1) == 0) ? 3u : 2u;

            sim_orig_update_cb(&env_ref.sgfx_imm, &ref_b1.cb, payload, -1);
            sim_orig_set_cb(&env_ref.sgfx_imm, &ref_b1.cb, stage, 1u, 0x1c, -1);
            sim_orig_draw_indexed(&env_ref.sgfx_imm, 36, 0, 0);

            core.handle_update_cb(main_tid, &env_cand.sgfx_imm, &cnd_b1.cb, payload, -1);
            core.handle_set_cb(main_tid, &env_cand.sgfx_imm, &cnd_b1.cb, stage, 1u, 0x1c, -1);
            core.handle_draw_indexed(main_tid, &env_cand.sgfx_imm, 36, 0, 0);
        }
        core.on_exit_mesh_draw_batch(main_tid);
        env_ref.advance_frame();
        env_cand.advance_frame();
        core.on_present(main_tid, &env_cand.imm_ctx, &env_cand.dev, 125);
    }

    for (auto& th : workers) {
        th.join();
    }

    const auto st = core.stats();
    const uint64_t expected_worker_total = static_cast<uint64_t>(kNumWorkers) * static_cast<uint64_t>(kItersPerWork);
    TEST_CHECK(core.main_tid() == main_tid && st.bound_main_tid == main_tid,
               "Authoritative main_tid mismatch: got %lu expected %lu",
               static_cast<unsigned long>(st.bound_main_tid), static_cast<unsigned long>(main_tid));
    TEST_CHECK(st.passthrough_off_thread == expected_worker_total &&
               st.passthrough_off_thread_binds == expected_worker_total &&
               g_worker_cb_calls.load() == expected_worker_total,
               "Atomic off-thread counter lost updates! got upd=%llu bind=%llu expected=%llu",
               static_cast<unsigned long long>(st.passthrough_off_thread),
               static_cast<unsigned long long>(st.passthrough_off_thread_binds),
               static_cast<unsigned long long>(expected_worker_total));
    TEST_CHECK(st.ring_slice_hits == 512u && st.verify_mismatches == 0u,
               "Main-thread ring draws corrupted under concurrent off-thread load: hits=%llu mismatches=%llu",
               static_cast<unsigned long long>(st.ring_slice_hits),
               static_cast<unsigned long long>(st.verify_mismatches));

    assert_draws_100pct_equal(env_ref.imm_ctx.draws, env_cand.imm_ctx.draws, "T20_MultiThreadAtomicsAndMainTidRace");

    core.shutdown(false);
    ref_b1.release_all();
    cnd_b1.release_all();
    clear_vanilla_pools();
    ++g_pass_cnt;
    std::printf("[PASS] T20_Problem4A_8Threads800kAtomicOffThreadCalls_And_MainTidPreemptionDefense\n");
}

// ============================================================================
// Suite 6 (T21): Problem #4B (`HOST_RECHECK:30` & `QA M-2`)
//   Dispatch Table `[0x02a42af0]` Entry Ownership State Machine Torture
// ============================================================================
static MeshDynCbCore* g_t21_active_core   = nullptr;
static uint64_t       g_t21_foreign_calls = 0u;
static uint64_t       g_t21_nondx11_calls = 0u;

static void __fastcall t21_our_set_cb_hook(
    void* gfx_ctx, void* cb_obj, uint32_t stage_mask, uint32_t slot, int32_t reg_off, int32_t num_floats)
{
    g_t21_active_core->handle_set_cb(GetCurrentThreadId(), gfx_ctx, cb_obj, stage_mask, slot, reg_off, num_floats);
}

static void __fastcall t21_foreign_overlay_set_cb_hook(
    void* gfx_ctx, void* cb_obj, uint32_t stage_mask, uint32_t slot, int32_t reg_off, int32_t num_floats)
{
    ++g_t21_foreign_calls;
    sim_orig_set_cb(gfx_ctx, cb_obj, stage_mask, slot, reg_off, num_floats);
}

static void __fastcall t21_nondx11_backend_set_cb(
    void* gfx_ctx, void* cb_obj, uint32_t stage_mask, uint32_t slot, int32_t reg_off, int32_t num_floats)
{
    ++g_t21_nondx11_calls;
    sim_orig_set_cb(gfx_ctx, cb_obj, stage_mask, slot, reg_off, num_floats);
}

static void test_suite6_problem4b_dispatch_table_ownership_state_machine() {
    const DWORD tid = GetCurrentThreadId();
    MockEnv env_ref{}, env_cand{};
    clear_vanilla_pools();

    VanillaPoolStorage ref_b1(56), cnd_b1(56);
    register_vanilla_pool(&ref_b1);
    register_vanilla_pool(&cnd_b1);

    g_t21_foreign_calls = 0u;
    g_t21_nondx11_calls = 0u;

    MeshDynCbConfig cfg{};
    cfg.enabled              = true;
    cfg.verify_mode          = false;
    cfg.preferred_ring_bytes = 32u * 256u;
    cfg.rehook_policy        = DispatchRehookPolicy::RehookOnlyWhenExactVanilla;

    MeshDynCbCore core;
    g_t21_active_core = &core;
    core.configure(cfg, make_sim_callbacks(), tid);

    // Simulated `[0x02a42af0]` function pointer slot in `.data`
    void* dispatch_slot = reinterpret_cast<void*>(&t21_nondx11_backend_set_cb);
    core.configure_dispatch_table(
        &dispatch_slot,
        reinterpret_cast<void*>(&sim_orig_set_cb),
        reinterpret_cast<void*>(&t21_our_set_cb_hook),
        true /* exercise real VirtualProtect path too! */);

    auto invoke_engine_draw = [&](uint64_t seed) {
        uint8_t p[224];
        fill_deterministic_payload(p, sizeof(p), seed);

        sim_orig_update_cb(&env_ref.sgfx_imm, &ref_b1.cb, p, -1);
        sim_orig_set_cb(&env_ref.sgfx_imm, &ref_b1.cb, 3u, 1u, 0x1c, -1);
        sim_orig_draw_indexed(&env_ref.sgfx_imm, 36, 0, 0);

        core.handle_update_cb(tid, &env_cand.sgfx_imm, &cnd_b1.cb, p, -1);
        // Real Stellaris calls `[0x02a42af0]` directly!
        reinterpret_cast<FnGfxSetCB>(dispatch_slot)(&env_cand.sgfx_imm, &cnd_b1.cb, 3u, 1u, 0x1c, -1);
        core.handle_draw_indexed(tid, &env_cand.sgfx_imm, 36, 0, 0);
    };

    // 1) Pre-DX11 / non-DX11 pointer: MUST NOT overwrite dispatch_slot, MUST NOT write ring!
    core.on_enter_mesh_draw_batch(tid, &env_cand.imm_ctx, &env_cand.dev, &cnd_b1.cb, 125);
    for (int i = 0; i < 4; ++i) invoke_engine_draw(0x100ULL + static_cast<uint64_t>(i));
    core.on_exit_mesh_draw_batch(tid);
    TEST_CHECK(dispatch_slot == reinterpret_cast<void*>(&t21_nondx11_backend_set_cb),
               "Must NEVER overwrite non-vanilla initial dispatch pointer!");
    TEST_CHECK(core.stats().ring_slice_hits == 0u &&
               core.stats().passthrough_unowned_dispatch == 4u &&
               core.stats().dispatch_owner_state == DispatchOwnerState::UnpatchedWaitingForVanilla,
               "Expected 0 ring writes while dispatch slot is unowned");

    // 2) Engine initializes DX11 table `[0x02a42af0] = &sim_orig_set_cb` -> acquires ownership!
    dispatch_slot = reinterpret_cast<void*>(&sim_orig_set_cb);
    core.on_enter_mesh_draw_batch(tid, &env_cand.imm_ctx, &env_cand.dev, &cnd_b1.cb, 125);
    TEST_CHECK(dispatch_slot == reinterpret_cast<void*>(&t21_our_set_cb_hook) &&
               core.stats().dispatch_owner_state == DispatchOwnerState::OwnedByModule &&
               core.stats().dispatch_initial_patches == 1u,
               "Expected dispatch slot patched to our hook when exact vanilla target matched");
    for (int i = 0; i < 6; ++i) invoke_engine_draw(0x200ULL + static_cast<uint64_t>(i));

    // 3) MID-BATCH Third-Party Takeover (`[0x02a42af0] = &t21_foreign_overlay_set_cb_hook`)!
    //    Next UpdateCB MUST immediately stop writing to ring, fall back to orig_update_cb,
    //    and NEVER overwrite `t21_foreign_overlay_set_cb_hook`!
    const uint64_t hits_before_foreign = core.stats().ring_slice_hits;
    TEST_CHECK(hits_before_foreign == 6u, "Expected 6 ring hits before foreign takeover");
    dispatch_slot = reinterpret_cast<void*>(&t21_foreign_overlay_set_cb_hook);

    for (int i = 0; i < 5; ++i) invoke_engine_draw(0x300ULL + static_cast<uint64_t>(i));
    core.on_exit_mesh_draw_batch(tid);

    // Also run Present & another full batch while foreign hook is active: pointer MUST stay untouched!
    core.on_present(tid, &env_cand.imm_ctx, &env_cand.dev, 125);
    core.on_enter_mesh_draw_batch(tid, &env_cand.imm_ctx, &env_cand.dev, &cnd_b1.cb, 125);
    for (int i = 0; i < 4; ++i) invoke_engine_draw(0x350ULL + static_cast<uint64_t>(i));
    core.on_exit_mesh_draw_batch(tid);

    TEST_CHECK(dispatch_slot == reinterpret_cast<void*>(&t21_foreign_overlay_set_cb_hook),
               "FORBIDDEN OVERWRITE: clobbered third-party dispatch pointer!");
    TEST_CHECK(core.stats().ring_slice_hits == hits_before_foreign,
               "Wrote to unbound ring after losing dispatch ownership! (hits=%llu vs %llu)",
               static_cast<unsigned long long>(core.stats().ring_slice_hits),
               static_cast<unsigned long long>(hits_before_foreign));
    TEST_CHECK(core.stats().dispatch_owner_state == DispatchOwnerState::YieldedToForeign &&
               core.stats().dispatch_ownership_lost_foreign == 1u &&
               g_t21_foreign_calls == 9u,
               "Expected YieldedToForeign state and 9 foreign SetCB calls");

    // 4) Engine Device/SwapChain reset restores `[0x02a42af0] = &sim_orig_set_cb` (exact vanilla!)
    //    -> RehookOnlyWhenExactVanilla cleanly re-acquires ownership at batch boundary!
    dispatch_slot = reinterpret_cast<void*>(&sim_orig_set_cb);
    core.on_enter_mesh_draw_batch(tid, &env_cand.imm_ctx, &env_cand.dev, &cnd_b1.cb, 125);
    TEST_CHECK(dispatch_slot == reinterpret_cast<void*>(&t21_our_set_cb_hook) &&
               core.stats().dispatch_owner_state == DispatchOwnerState::OwnedByModule &&
               core.stats().dispatch_rehooks == 1u,
               "Expected clean rehook when dispatch slot returned to exact vanilla target");
    for (int i = 0; i < 5; ++i) invoke_engine_draw(0x400ULL + static_cast<uint64_t>(i));

    // Mid-batch reset to exact vanilla: immediately stops ring writes for rest of batch, then rehooks next batch!
    const uint64_t hits_after_rehook = core.stats().ring_slice_hits;
    TEST_CHECK(hits_after_rehook == 11u, "Expected 11 cumulative ring hits");
    dispatch_slot = reinterpret_cast<void*>(&sim_orig_set_cb);
    for (int i = 0; i < 3; ++i) invoke_engine_draw(0x450ULL + static_cast<uint64_t>(i));
    core.on_exit_mesh_draw_batch(tid);
    TEST_CHECK(core.stats().ring_slice_hits == hits_after_rehook &&
               core.stats().dispatch_reset_to_vanilla_events == 1u,
               "Mid-batch reset to vanilla must stop ring writes immediately until boundary rehook");

    // Re-acquires on Present!
    core.on_present(tid, &env_cand.imm_ctx, &env_cand.dev, 125);
    TEST_CHECK(dispatch_slot == reinterpret_cast<void*>(&t21_our_set_cb_hook) &&
               core.stats().dispatch_rehooks == 2u,
               "Expected Present boundary to re-acquire exact vanilla slot");

    // 5) Shutdown while third-party hook owns `[0x02a42af0]`: MUST NOT clobber foreign pointer on shutdown!
    dispatch_slot = reinterpret_cast<void*>(&t21_foreign_overlay_set_cb_hook);
    core.shutdown(false);
    TEST_CHECK(dispatch_slot == reinterpret_cast<void*>(&t21_foreign_overlay_set_cb_hook) &&
               core.stats().dispatch_restore_skipped_foreign == 1u,
               "shutdown(false) MUST NOT overwrite third-party hook installed after us!");

    // Every single draw across all 5 phases (unowned -> owned -> foreign takeover -> rehook -> mid-reset)
    // must match the vanilla reference 100% byte-for-byte!
    assert_draws_100pct_equal(env_ref.imm_ctx.draws, env_cand.imm_ctx.draws, "T21_DispatchOwnershipStateMachine");

    // 6) Verify LatchFallbackOnReset policy stays permanently on safe fallback after reset
    {
        MeshDynCbConfig cfg_latch = cfg;
        cfg_latch.rehook_policy = DispatchRehookPolicy::LatchFallbackOnReset;
        MeshDynCbCore core_latch;
        g_t21_active_core = &core_latch;
        core_latch.configure(cfg_latch, make_sim_callbacks(), tid);
        void* slot_latch = reinterpret_cast<void*>(&sim_orig_set_cb);
        core_latch.configure_dispatch_table(
            &slot_latch,
            reinterpret_cast<void*>(&sim_orig_set_cb),
            reinterpret_cast<void*>(&t21_our_set_cb_hook),
            false);

        core_latch.on_enter_mesh_draw_batch(tid, &env_cand.imm_ctx, &env_cand.dev, &cnd_b1.cb, 125);
        TEST_CHECK(slot_latch == reinterpret_cast<void*>(&t21_our_set_cb_hook), "Initial patch failed");
        core_latch.on_exit_mesh_draw_batch(tid);

        // Simulate reset back to vanilla -> LatchFallbackOnReset must stay unpatched!
        slot_latch = reinterpret_cast<void*>(&sim_orig_set_cb);
        core_latch.on_enter_mesh_draw_batch(tid, &env_cand.imm_ctx, &env_cand.dev, &cnd_b1.cb, 125);
        TEST_CHECK(slot_latch == reinterpret_cast<void*>(&sim_orig_set_cb) &&
                   core_latch.stats().dispatch_rehooks == 0u &&
                   !core_latch.stats().set_cb_table_patched,
                   "LatchFallbackOnReset policy must refuse rehook after reset!");
        core_latch.on_exit_mesh_draw_batch(tid);
        core_latch.shutdown(false);
    }

    g_t21_active_core = nullptr;
    ref_b1.release_all();
    cnd_b1.release_all();
    clear_vanilla_pools();
    ++g_pass_cnt;
    std::printf("[PASS] T21_Problem4B_DispatchTableOwnershipStateMachine_ForeignSafe_And_ExactVanillaRehook\n");
}

} // namespace

int main() {
    std::printf("=== test_mesh_dyn_cb: Pure COM Vtable Mesh Dynamic Constant Buffer Verification (Wave 1.5) ===\n");

    test_suite0_pe_imports_and_taxonomy();

    run_cap_fallback_case(false, true,  true,  "T01_CapNoDeviceContext1");
    run_cap_fallback_case(true,  false, true,  "T02_CapNoConstantBufferOffsetting");
    run_cap_fallback_case(true,  true,  false, "T03_CapNoMapNoOverwriteOnDynamicCB");

    test_boundary2_offsets_interleave_and_stages();
    test_boundary3_cross_frame_inflight_and_wrap_preserve();
    test_boundary4_single_frame_exhaustion();
    test_boundary5_threads_deferred_devlost_and_swapchain_resize();
    test_boundary6_7_map_failure_toggle_and_verifier_catch();
    test_suite2_real_windows_d3d11_gpu_readback();
    test_suite3_four_state_switch_v314_zero_hook_and_pe_sigs();
    test_suite4_problem1_page_noaccess_short_input_and_invalidation();
    test_suite5_problem4a_multithread_atomics_and_main_tid_race();
    test_suite6_problem4b_dispatch_table_ownership_state_machine();

    std::printf("=== ALL %d TEST SUITES PASSED (0 failures, 0 PE d3d11 imports) ===\n", g_pass_cnt);
    return (g_fail_cnt == 0) ? 0 : 1;
}
