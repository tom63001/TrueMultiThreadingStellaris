#include "opt_particle_vb_stream.h"
#include "render_v2/schema/rv2_config.h"

#include <algorithm>
#include <atomic>
#include <cstdio>
#include <cstring>
#include <emmintrin.h>
#include <span>
#include <vector>

#include "mts_sdk/render_pacing_view.h"
#include "win64_v462_9281/layouts.g.h"

namespace mts::particle_vb {

namespace {

// ============================================================================
// Pure COM Typed Vtable Dispatch Helpers (ZERO d3d11.lib / dxgi.lib imports)
// ============================================================================

inline const detail_com::ComUnknownVtbl* com_unk_vtbl(void* obj) noexcept {
    return *static_cast<const detail_com::ComUnknownVtbl* const*>(obj);
}

inline const detail_com::ComDeviceVtbl* com_dev_vtbl(void* obj) noexcept {
    return *static_cast<const detail_com::ComDeviceVtbl* const*>(obj);
}

inline const detail_com::ComDeviceContextVtbl* com_ctx_vtbl(void* obj) noexcept {
    return *static_cast<const detail_com::ComDeviceContextVtbl* const*>(obj);
}

inline const detail_com::ComDeviceContext1Vtbl* com_ctx1_vtbl(void* obj) noexcept {
    return *static_cast<const detail_com::ComDeviceContext1Vtbl* const*>(obj);
}

inline void com_safe_release(void*& obj) noexcept {
    if (obj != nullptr) {
        void* p = obj;
        obj = nullptr;
        com_unk_vtbl(p)->Release(p);
    }
}

inline HRESULT com_dev_create_buffer(
    void*                     dev,
    const ComBufferDesc*      desc,
    const ComSubresourceData* init_data,
    void**                    out_buf) noexcept
{
    return com_dev_vtbl(dev)->CreateBuffer(dev, desc, init_data, out_buf);
}

inline HRESULT com_dev_check_feature_support(
    void*    dev,
    uint32_t feature,
    void*    data,
    uint32_t data_size) noexcept
{
    return com_dev_vtbl(dev)->CheckFeatureSupport(dev, feature, data, data_size);
}

inline HRESULT com_ctx_qi(void* ctx, const GUID& iid, void** out_obj) noexcept {
    return com_unk_vtbl(ctx)->QueryInterface(ctx, iid, out_obj);
}

inline void com_ctx_vs_set_cb(
    void*       ctx,
    uint32_t    start_slot,
    uint32_t    num_buffers,
    void* const* bufs) noexcept
{
    com_ctx_vtbl(ctx)->VSSetConstantBuffers(ctx, start_slot, num_buffers, bufs);
}

inline void com_ctx_vs_get_cb(
    void*    ctx,
    uint32_t start_slot,
    uint32_t num_buffers,
    void**   out_bufs) noexcept
{
    com_ctx_vtbl(ctx)->VSGetConstantBuffers(ctx, start_slot, num_buffers, out_bufs);
}

inline void com_ctx_ia_set_vb(
    void*           ctx,
    uint32_t        start_slot,
    uint32_t        num_buffers,
    void* const*    bufs,
    const uint32_t* strides,
    const uint32_t* offsets) noexcept
{
    com_ctx_vtbl(ctx)->IASetVertexBuffers(ctx, start_slot, num_buffers, bufs, strides, offsets);
}

inline void com_ctx_draw_idx_inst(
    void*    ctx,
    uint32_t index_count_per_inst,
    uint32_t instance_count,
    uint32_t start_index,
    int32_t  base_vertex,
    uint32_t start_instance) noexcept
{
    com_ctx_vtbl(ctx)->DrawIndexedInstanced(
        ctx, index_count_per_inst, instance_count, start_index, base_vertex, start_instance);
}

inline void com_ctx1_vs_set_cb1(
    void*           ctx1,
    uint32_t        start_slot,
    uint32_t        num_buffers,
    void* const*    bufs,
    const uint32_t* first_consts,
    const uint32_t* num_consts) noexcept
{
    com_ctx1_vtbl(ctx1)->VSSetConstantBuffers1(
        ctx1, start_slot, num_buffers, bufs, first_consts, num_consts);
}

inline void com_ctx1_vs_get_cb1(
    void*     ctx1,
    uint32_t  start_slot,
    uint32_t  num_buffers,
    void**    out_bufs,
    uint32_t* out_first_consts,
    uint32_t* out_num_consts) noexcept
{
    com_ctx1_vtbl(ctx1)->VSGetConstantBuffers1(
        ctx1, start_slot, num_buffers, out_bufs, out_first_consts, out_num_consts);
}

inline HRESULT com_ctx_map(
    void*                 ctx,
    void*                 res,
    uint32_t              subres,
    uint32_t              map_type,
    uint32_t              map_flags,
    ComMappedSubresource* out_mapped) noexcept
{
    return com_ctx_vtbl(ctx)->Map(ctx, res, subres, map_type, map_flags, out_mapped);
}

inline void com_ctx_unmap(void* ctx, void* res, uint32_t subres) noexcept {
    com_ctx_vtbl(ctx)->Unmap(ctx, res, subres);
}

inline void com_ctx_copy_subres_region(
    void*         ctx,
    void*         dst,
    uint32_t      dst_subres,
    uint32_t      dst_x,
    uint32_t      dst_y,
    uint32_t      dst_z,
    void*         src,
    uint32_t      src_subres,
    const ComBox* src_box) noexcept
{
    com_ctx_vtbl(ctx)->CopySubresourceRegion(
        ctx, dst, dst_subres, dst_x, dst_y, dst_z, src, src_subres, src_box);
}

inline uint32_t com_ctx_get_type(void* ctx) noexcept {
    return com_ctx_vtbl(ctx)->GetType(ctx);
}

// ============================================================================
// Typed ABI Field Helpers (zero raw offsets; all offsets from generated SDK)
// ============================================================================

template <typename T>
inline void write_field_at(void* base, mts::sdk::ByteOffset offset, T val) noexcept {
    std::memcpy(static_cast<uint8_t*>(base) + offset.bytes(), &val, sizeof(T));
}

inline bool read_pe_identity(uintptr_t base, uint32_t* out_ts, uint32_t* out_img_sz) noexcept {
    if (base == 0u || !mts_is_readable_range(base, sizeof(IMAGE_DOS_HEADER))) {
        return false;
    }
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0 || dos->e_lfanew > 0x10000) {
        return false;
    }
    const uintptr_t nt_addr = base + static_cast<uintptr_t>(dos->e_lfanew);
    if (!mts_is_readable_range(nt_addr, sizeof(IMAGE_NT_HEADERS64))) {
        return false;
    }
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(nt_addr);
    if (nt->Signature != IMAGE_NT_SIGNATURE ||
        nt->FileHeader.Machine != IMAGE_FILE_MACHINE_AMD64 ||
        nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        return false;
    }
    *out_ts     = nt->FileHeader.TimeDateStamp;
    *out_img_sz = nt->OptionalHeader.SizeOfImage;
    return true;
}

inline void* ptr_from_uptr(std::uintptr_t v) noexcept {
    return reinterpret_cast<void*>(v);
}

inline bool validate_particle_vb(const void* vb_obj) noexcept {
    if (vb_obj == nullptr) {
        return false;
    }
    using Layout = mts::sdk::gen::win64_v462_9281::SGfxVertexBufferLayout;
    const std::uintptr_t cur_buf = mts::sdk::read_field<Layout::CurrentBufValueType>(
        vb_obj, Layout::kCurrentBufOffset);
    const uint32_t stride = mts::sdk::read_field<Layout::StrideValueType>(
        vb_obj, Layout::kStrideOffset);
    const uint32_t count = mts::sdk::read_field<Layout::CountValueType>(
        vb_obj, Layout::kCountOffset);
    const uint8_t is_dyn = mts::sdk::read_field<Layout::IsDynamicValueType>(
        vb_obj, Layout::kIsDynamicOffset);
    return (cur_buf != 0u) && (stride == 1u) && (count > 0u) && (is_dyn != 0u);
}

inline void init_streaming_vb_wrapper(
    uint8_t* wrapper_buf,
    void*    d3d_vb,
    uint32_t capacity_bytes) noexcept
{
    using Layout = mts::sdk::gen::win64_v462_9281::SGfxVertexBufferLayout;
    std::memset(wrapper_buf, 0, Layout::kMinReadableSize);
    write_field_at<std::uintptr_t>(
        wrapper_buf, Layout::kCurrentBufOffset, reinterpret_cast<std::uintptr_t>(d3d_vb));
    write_field_at<uint32_t>(wrapper_buf, Layout::kStrideOffset, 1u);
    write_field_at<uint32_t>(wrapper_buf, Layout::kCountOffset, capacity_bytes);
    write_field_at<uint8_t>(wrapper_buf, Layout::kIsDynamicOffset, 1u);
}

inline uint64_t fnv1a_64_continue(uint64_t h, const void* data, size_t len) noexcept {
    const auto* p = static_cast<const uint8_t*>(data);
    for (size_t i = 0; i < len; ++i) {
        h ^= static_cast<uint64_t>(p[i]);
        h *= 1099511628211ULL;
    }
    return h;
}

inline uint64_t fnv1a_64(const void* data, size_t len) noexcept {
    return fnv1a_64_continue(14695981039346656037ULL, data, len);
}

inline uint32_t read_gfx_default_index_count(const void* gfx_ctx) noexcept {
    using CtxLayout = mts::sdk::gen::win64_v462_9281::SGfxContextLayout;
    static_assert(CtxLayout::kDefaultIndexCountCanRead);
    return mts::sdk::read_field<CtxLayout::DefaultIndexCountValueType>(
        gfx_ctx, CtxLayout::kDefaultIndexCountOffset);
}

inline uint8_t read_gfx_lazy_flush_flag(const void* gfx_ctx) noexcept {
    using CtxLayout = mts::sdk::gen::win64_v462_9281::SGfxContextLayout;
    static_assert(CtxLayout::kLazyFlushFlagCanRead);
    return mts::sdk::read_field<CtxLayout::LazyFlushFlagValueType>(
        gfx_ctx, CtxLayout::kLazyFlushFlagOffset);
}

inline uint32_t align_up_u32(uint32_t v, uint32_t align) noexcept {
    const uint32_t rem = v % align;
    return (rem == 0u) ? v : (v + (align - rem));
}

inline bool is_all_zero(const uint8_t* ptr, size_t len) noexcept {
    for (size_t i = 0; i < len; ++i) {
        if (ptr[i] != 0u) {
            return false;
        }
    }
    return true;
}

// Branchless SSE2 exact IEEE-754 4x4 matrix equality matching 0x010d33d0
// (NaN != NaN, -0.0f == +0.0f, all 16 float lanes checked).
struct Mat4f {
    float r0[4];
    float r1[4];
    float r2[4];
    float r3[4];
};

inline bool sse2_mat4_eq(const float* a, const float* b) noexcept {
    const auto* ma = reinterpret_cast<const Mat4f*>(a);
    const auto* mb = reinterpret_cast<const Mat4f*>(b);
    const __m128 m0  = _mm_cmpeq_ps(_mm_loadu_ps(ma->r0), _mm_loadu_ps(mb->r0));
    const __m128 m1  = _mm_cmpeq_ps(_mm_loadu_ps(ma->r1), _mm_loadu_ps(mb->r1));
    const __m128 m2  = _mm_cmpeq_ps(_mm_loadu_ps(ma->r2), _mm_loadu_ps(mb->r2));
    const __m128 m3  = _mm_cmpeq_ps(_mm_loadu_ps(ma->r3), _mm_loadu_ps(mb->r3));
    const __m128 all = _mm_and_ps(_mm_and_ps(m0, m1), _mm_and_ps(m2, m3));
    return _mm_movemask_ps(all) == 0xF;
}

inline void sse2_copy_mat4(float* dst, const float* src) noexcept {
    auto*       md = reinterpret_cast<Mat4f*>(dst);
    const auto* ms = reinterpret_cast<const Mat4f*>(src);
    _mm_storeu_ps(md->r0, _mm_loadu_ps(ms->r0));
    _mm_storeu_ps(md->r1, _mm_loadu_ps(ms->r1));
    _mm_storeu_ps(md->r2, _mm_loadu_ps(ms->r2));
    _mm_storeu_ps(md->r3, _mm_loadu_ps(ms->r3));
}

struct ParticleChunk8  { uint8_t b[8]; };
struct ParticleChunk16 { uint8_t b[16]; };
struct ParticleChunk32 { ParticleChunk16 c0, c1; };
struct ParticleChunk40 { ParticleChunk16 c0, c1; ParticleChunk8 tail; };
struct ParticleChunk48 { ParticleChunk16 c0, c1, c2; };
struct ParticleChunk56 { ParticleChunk16 c0, c1, c2; ParticleChunk8 tail; };
struct ParticleChunk64 { ParticleChunk16 c0, c1, c2, c3; };
struct ParticleChunk80 { ParticleChunk16 c0, c1, c2, c3, c4; };

// Single-pass SSE2 instance copy + in-register byte[+0x1e] = wm_byte stamp.
// Eliminates the second pass, per-instance imul, and L1 RMW of vanilla 0x01c4b43b..0x01c4b480.
inline void sse2_copy_and_stamp_wm(
    uint8_t*       dst,
    const uint8_t* src,
    uint32_t       inst_count,
    uint32_t       stride,
    uint8_t        wm_byte) noexcept
{
    constexpr size_t kMinInstBytes = sizeof(ParticleChunk32);
    if (stride < kMinInstBytes || inst_count == 0u) {
        return;
    }
    const __m128i mask = _mm_set_epi8(0, -1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    const __m128i fill = _mm_set1_epi8(static_cast<char>(wm_byte));
    const __m128i masked_fill = _mm_and_si128(mask, fill);
    const uint32_t tail_bytes = stride - static_cast<uint32_t>(kMinInstBytes);

    auto load16  = [](const ParticleChunk16& c) noexcept { return _mm_loadu_si128(reinterpret_cast<const __m128i*>(&c)); };
    auto store16 = [](ParticleChunk16& c, __m128i v) noexcept { _mm_storeu_si128(reinterpret_cast<__m128i*>(&c), v); };

    // P40 is copied as opaque lanes. Size ends lane 0, rotation starts
    // lane 1 and the packed colour must be preserved through the last byte.
    using Slot = ::mts::sdk::gen::win64_v462_9281::CPdxParticleRenderSlotLayout;
    constexpr auto first_lane = Slot::kSizeOffset.bytes() + Slot::kSizeSize;
    constexpr auto slot_bytes = Slot::kColorRgba8Offset.bytes() + Slot::kColorRgba8Size;
    static_assert(first_lane == sizeof(ParticleChunk16) && Slot::kRotOffset.bytes() == first_lane);
    static_assert(slot_bytes == Slot::kKnownExactSize && slot_bytes == sizeof(ParticleChunk40));
    static_assert(2u * slot_bytes == sizeof(ParticleChunk80));
    static_assert(alignof(ParticleChunk40) == 1u && alignof(ParticleChunk56) == 1u);
    if (stride == slot_bytes) {
        // Two adjacent P40 entries cover exactly five lanes. Their stamp
        // bytes are at offsets 30 and 70, or lanes 1:14 and 4:6.
        const __m128i mask6 = _mm_srli_si128(mask, 8);
        const __m128i fill6 = _mm_srli_si128(masked_fill, 8);
        while (inst_count >= 2u) {
            const auto* sp = reinterpret_cast<const ParticleChunk80*>(src);
            auto*       dp = reinterpret_cast<ParticleChunk80*>(dst);
            const __m128i a = load16(sp->c0);
            const __m128i b = load16(sp->c1);
            const __m128i c = load16(sp->c2);
            const __m128i d = load16(sp->c3);
            const __m128i e = load16(sp->c4);
            store16(dp->c0, a);
            store16(dp->c1, _mm_or_si128(_mm_andnot_si128(mask, b), masked_fill));
            store16(dp->c2, c);
            store16(dp->c3, d);
            store16(dp->c4, _mm_or_si128(_mm_andnot_si128(mask6, e), fill6));
            inst_count -= 2u;
            src += sizeof(ParticleChunk80);
            dst += sizeof(ParticleChunk80);
        }
        if (inst_count) {
            const auto* s = reinterpret_cast<const ParticleChunk40*>(src);
            auto*       d = reinterpret_cast<ParticleChunk40*>(dst);
            const __m128i v0  = load16(s->c0);
            const __m128i v1  = load16(s->c1);
            const auto t      = s->tail;
            const __m128i v1s = _mm_or_si128(_mm_andnot_si128(mask, v1), masked_fill);
            store16(d->c0, v0);
            store16(d->c1, v1s);
            d->tail = t;
        }
    } else if (stride == sizeof(ParticleChunk48)) {
        for (uint32_t p = 0u; p < inst_count; ++p) {
            const auto* s = reinterpret_cast<const ParticleChunk48*>(src);
            auto*       d = reinterpret_cast<ParticleChunk48*>(dst);
            const __m128i v0  = load16(s->c0);
            const __m128i v1  = load16(s->c1);
            const __m128i v2  = load16(s->c2);
            const __m128i v1s = _mm_or_si128(_mm_andnot_si128(mask, v1), masked_fill);
            store16(d->c0, v0);
            store16(d->c1, v1s);
            store16(d->c2, v2);
            src += stride;
            dst += stride;
        }
    } else if (stride == sizeof(ParticleChunk56)) {
        for (uint32_t p = 0u; p < inst_count; ++p) {
            const auto* s = reinterpret_cast<const ParticleChunk56*>(src);
            auto*       d = reinterpret_cast<ParticleChunk56*>(dst);
            const __m128i v0  = load16(s->c0);
            const __m128i v1  = load16(s->c1);
            const __m128i v2  = load16(s->c2);
            const auto t      = s->tail;
            const __m128i v1s = _mm_or_si128(_mm_andnot_si128(mask, v1), masked_fill);
            store16(d->c0, v0);
            store16(d->c1, v1s);
            store16(d->c2, v2);
            d->tail = t;
            src += stride;
            dst += stride;
        }
    } else if (stride == sizeof(ParticleChunk64)) {
        for (uint32_t p = 0u; p < inst_count; ++p) {
            const auto* s = reinterpret_cast<const ParticleChunk64*>(src);
            auto*       d = reinterpret_cast<ParticleChunk64*>(dst);
            const __m128i v0  = load16(s->c0);
            const __m128i v1  = load16(s->c1);
            const __m128i v2  = load16(s->c2);
            const __m128i v3  = load16(s->c3);
            const __m128i v1s = _mm_or_si128(_mm_andnot_si128(mask, v1), masked_fill);
            store16(d->c0, v0);
            store16(d->c1, v1s);
            store16(d->c2, v2);
            store16(d->c3, v3);
            src += stride;
            dst += stride;
        }
    } else {
        for (uint32_t p = 0u; p < inst_count; ++p) {
            const auto* s = reinterpret_cast<const ParticleChunk32*>(src);
            auto*       d = reinterpret_cast<ParticleChunk32*>(dst);
            const __m128i v0  = load16(s->c0);
            const __m128i v1  = load16(s->c1);
            const __m128i v1s = _mm_or_si128(_mm_andnot_si128(mask, v1), masked_fill);
            store16(d->c0, v0);
            store16(d->c1, v1s);
            if (tail_bytes > 0u) {
                const auto tail = std::span<const uint8_t>(src, stride).subspan(kMinInstBytes);
                auto out = std::span<uint8_t>(dst, stride).subspan(kMinInstBytes);
                std::memcpy(out.data(), tail.data(), tail.size());
            }
            src += stride;
            dst += stride;
        }
    }
}

inline uint64_t hash_u64_mix(uint64_t h) noexcept {
    h ^= h >> 30;
    h *= 0xbf58476d1ce4e5b9ULL;
    h ^= h >> 27;
    h *= 0x94d049bb133111ebULL;
    h ^= h >> 31;
    return h;
}

// ============================================================================
// Deferred Segment Data Structures
// ============================================================================

struct RecordedDraw {
    void*    batch_state   = nullptr;
    void*    renderer      = nullptr;
    void*    tex_mgr       = nullptr;
    void*    mat_entry     = nullptr;
    uint32_t wm_offset     = 0u;     // index in wm_arena_ (in floats)
    uint32_t wm_count      = 0u;     // 0 in legacy mode means reuse preceding draw's wm
    uint32_t wm_own_count  = 0u;     // always full wm_count for self-contained sub-segment CB replay
    uint32_t vb_offset     = 0u;
    uint32_t byte_len      = 0u;
    uint32_t vert_stride   = 0u;
    uint32_t inst_count    = 0u;
    int32_t  tex_key       = 0;
    float    params[6]     = {};
    uint64_t src_hash      = 0u;     // populated only when verify_enabled_ == true
};

struct CbSlicePlan {
    uint32_t wm_byte_off   = 0u;
    uint32_t wm_first_c    = 0u;
    uint32_t wm_num_c      = 0u;
    uint32_t wm_payload_b  = 0u;
    uint32_t wm_aligned_b  = 0u;
    bool     wm_new        = false;
    uint32_t pm_byte_off   = 0u;
    uint32_t pm_first_c    = 0u;
    bool     pm_new        = false;
};

// Compact 48-byte draw record for Phase 2 Fast-Prep direct-to-CB-ring mode
// (vs ~104B RecordedDraw + 32B CbSlicePlan = 2.83x smaller hot footprint).
struct CompactDraw {
    void*    mat_entry   = nullptr; // 8B
    void*    tex_mgr     = nullptr; // 8B
    uint32_t wm_first_c  = 0u;      // 4B
    uint32_t wm_num_c    = 0u;      // 4B
    uint32_t pm_first_c  = 0u;      // 4B
    uint32_t vb_offset   = 0u;      // 4B
    uint32_t inst_count  = 0u;      // 4B
    uint32_t vert_stride = 0u;      // 4B
    uint32_t byte_len    = 0u;      // 4B
    int32_t  tex_key     = 0;       // 4B
};
static_assert(sizeof(CompactDraw) == 48u, "CompactDraw must be exactly 48 bytes");

struct WmCacheEntry {
    uint64_t hash     = 0u;
    uint32_t wm_count = 0u;
    uint32_t first_c  = 0u;
    uint32_t num_c    = 0u;
    uint32_t payload_b = 0u;
    bool     valid    = false;
    float    mats[d3d_const::kMaxWorldMats * d3d_const::kMatFloats];
};

struct PmCacheEntry {
    uint64_t hash    = 0u;
    uint32_t first_c = 0u;
    bool     valid   = false;
    float    params[6]{};
};

struct TexCacheEntry {
    void*   tex_mgr = nullptr;
    int32_t tex_key = 0;
    void*   tex_ptr = nullptr;
    bool    valid   = false;
};

inline constexpr size_t kWmCacheSlots  = 16u;
inline constexpr size_t kPmCacheSlots  = 64u;
inline constexpr size_t kTexCacheSlots = 64u;
inline constexpr uint32_t kMaxVanillaBucketBytes = 0x20000u; // CheckBatchFlush @ 0x01c4b178

// ============================================================================
// Native Dispatch Function Types
// ============================================================================

using PfnGetGfxMaster     = void* (*)();
using PfnGetGfxContext    = void* (*)(void* master);
using PfnEnsureCtxReady   = void* (*)(void* gfx_ctx);
using PfnGetTextureByKey  = void* (*)(void* tex_mgr, int32_t key);
using PfnSetTopology      = void  (*)(void* ctx, uint32_t topo);
using PfnSetVB            = void  (*)(void* ctx, uint32_t count, void** vbs, uint32_t slot, const uint32_t* offsets, const uint32_t* strides);
using PfnSetSingleState   = void  (*)(void* ctx, void* state_ptr);
using PfnSetTexture       = void  (*)(void* ctx, uint32_t count, void* const* texs, uint32_t slot, uint32_t flags, void* sampler);
using PfnUpdateCB         = void  (*)(void* ctx, void* cb, const void* data, int32_t num_floats);
using PfnSetCB            = void  (*)(void* ctx, void* cb, uint32_t stage_mask, uint32_t slot, uint32_t reg_base, int32_t num_floats);
using PfnDrawIndexedInst  = void  (*)(void* ctx, uint32_t start_index, uint32_t instance_count);

// ============================================================================
// Module Global State (single main render thread + atomic stats)
// ============================================================================

struct ModuleState {
    bool                   initialized           = false;
    bool                   enabled               = false;
    bool                   verify_enabled        = false;
    bool                   seg_submit_enabled    = false;
    bool                   seg_verify_enabled    = false;
    bool                   fast_prep_enabled     = false;
    bool                   fast_append_enabled   = false;
    bool                   fast_append_verify    = false;
    uint32_t               ring_capacity_bytes   = d3d_const::kDefaultRingMB * 1024u * 1024u;
    uint32_t               cb_ring_cap_bytes     = d3d_const::kDefaultCbRingMB * 1024u * 1024u;
    uintptr_t              exe_base              = 0u;
    ParticleEngineBindings bindings              = {};
    PfnEnsureCtxReady      live_ensure_ctx_ready = nullptr;

    PfnRenderParticles     orig_render_particles = nullptr;
    PfnFlushParticleBatch  orig_flush_batch      = nullptr;
    PfnDrawParticleDirect  orig_draw_direct      = nullptr;
    PfnDrawParticleRibbons orig_draw_ribbons     = nullptr;
    PfnAppendToBatch       orig_append_batch     = nullptr;

    std::atomic<DWORD>     main_tid{0};
    int32_t                render_depth          = 0;
    bool                   in_replay             = false;
    bool                   circuit_broken        = false;

    void*                  bound_d3d_device      = nullptr;
    void*                  bound_d3d_ctx         = nullptr;
    void*                  bound_gfx_ctx         = nullptr;
    void*                  streaming_d3d_vb      = nullptr;
    void*                  verify_staging_buf    = nullptr;
    void*                  ctx1_                 = nullptr;
    bool                   cb_offsetting_checked = false;
    bool                   cb_offsetting_ok      = false;
    void*                  cb_ring_buf           = nullptr;
    void*                  seg_verify_staging    = nullptr;
    bool                   is_mapped             = false;
    uint8_t*               mapped_ptr            = nullptr;
    uint32_t               write_cursor          = 0u;
    bool                   cb_is_mapped          = false;
    uint8_t*               cb_mapped_ptr         = nullptr;
    uint32_t               cb_write_cursor       = 0u;
    bool                   fp_active_in_seg      = false;
    bool                   fp_scope_valid        = false;
    void*                  fp_scope_gfx_ctx      = nullptr;
    void*                  fp_scope_d3d_dev      = nullptr;
    void*                  fp_scope_d3d_ctx      = nullptr;
    const void*            fp_last_tex_group     = nullptr;
    void*                  active_batch_state    = nullptr;
    void*                  compact_batch_state   = nullptr;
    uint32_t               last_wm_arena_off     = 0u;
    uint32_t               last_wm_arena_count   = 0u;
    bool                   last_wm_arena_valid   = false;

    // Shadow batch state seeded while orig_render_particles stack frame is live.
    // Prevents any read/write of dangling stack-local batch_state during ScopeExit replay.
    bool                   shadow_state_valid    = false;
    int32_t                shadow_quad_dirty     = -1;
    void*                  shadow_last_mat_entry = nullptr;

    // Validated replay dispatch/resource snapshot captured at record time.
    struct ReplaySnapshot {
        bool               valid             = false;
        void*              gfx_ctx           = nullptr;
        void*              cb_world          = nullptr;
        void*              cb_param          = nullptr;
        void*              quad_vb           = nullptr;
        PfnSetTopology     set_topology      = nullptr;
        PfnSetVB           set_vb            = nullptr;
        PfnSetSingleState  set_state0        = nullptr;
        PfnSetSingleState  set_state1        = nullptr;
        PfnSetSingleState  set_state2        = nullptr;
        PfnSetSingleState  set_state3        = nullptr;
        PfnSetTexture      set_texture       = nullptr;
        PfnUpdateCB        update_cb         = nullptr;
        PfnSetCB           set_cb            = nullptr;
        PfnDrawIndexedInst draw_indexed_inst = nullptr;
        PfnGetTextureByKey get_tex_by_key    = nullptr;
        PfnEnsureCtxReady  ensure_ctx_ready  = nullptr;
    };
    ReplaySnapshot         replay_snap{};

    uint8_t                streaming_vb_wrapper[mts::sdk::gen::win64_v462_9281::SGfxVertexBufferLayout::kMinReadableSize] = {};

    std::vector<RecordedDraw> pending_draws;
    std::vector<float>        wm_arena;
    std::vector<CbSlicePlan>  cb_plans;
    std::vector<CompactDraw>  compact_draws;
    std::vector<uint64_t>     compact_verify_hashes;
    std::vector<WmCacheEntry> wm_cache;
    PmCacheEntry              pm_cache[kPmCacheSlots]{};
    TexCacheEntry             tex_cache[kTexCacheSlots]{};

    // Single-threaded hot-path counters flushed into atomics once per segment/scope exit
    // (eliminates per-bucket lock xadd overhead on TR_0_MAIN).
    struct LocalHotStats {
        uint64_t scope_entries       = 0u;
        uint64_t flushes_intercepted = 0u;
        uint64_t flushes_streamed    = 0u;
        uint64_t draws_recorded      = 0u;
        uint64_t draws_replayed      = 0u;
        uint64_t bytes_streamed      = 0u;
        uint64_t verify_ok           = 0u;
        uint64_t verify_mismatch     = 0u;
        uint64_t seg_cb_map_discard      = 0u;
        uint64_t seg_cb_unmap            = 0u;
        uint64_t seg_cb_subsegments      = 0u;
        uint64_t seg_cb_wm_slices        = 0u;
        uint64_t seg_cb_wm_reused        = 0u;
        uint64_t seg_cb_param_slices     = 0u;
        uint64_t seg_cb_param_reused     = 0u;
        uint64_t seg_cb_wm_binds         = 0u;
        uint64_t seg_cb_param_binds      = 0u;
        uint64_t seg_vb_binds            = 0u;
        uint64_t seg_vb_binds_skipped    = 0u;
        uint64_t seg_tex_lookups         = 0u;
        uint64_t seg_tex_lookups_skipped = 0u;
        uint64_t seg_tex_binds           = 0u;
        uint64_t seg_tex_binds_skipped   = 0u;
        uint64_t seg_direct_draws        = 0u;
        uint64_t seg_draws_coalesced     = 0u;
        uint64_t instances_recorded      = 0u;
        uint64_t instances_replayed      = 0u;
        uint64_t seg_verify_ok           = 0u;
        uint64_t seg_verify_mismatch     = 0u;
        uint64_t fp_scope_resolves       = 0u;
        uint64_t fp_ctx_switches         = 0u;
        uint64_t fp_cb_direct_maps       = 0u;
        uint64_t fp_cb_direct_unmaps     = 0u;
        uint64_t fp_cb_rollovers         = 0u;
        uint64_t fp_wm_cache_hits        = 0u;
        uint64_t fp_wm_cache_misses      = 0u;
        uint64_t fp_pm_cache_hits        = 0u;
        uint64_t fp_pm_cache_misses      = 0u;
        uint64_t fp_tex_cache_hits       = 0u;
        uint64_t fp_tex_cache_misses     = 0u;
        uint64_t fp_compact_draws        = 0u;
        uint64_t fa_calls                = 0u;
        uint64_t fa_fast_entries         = 0u;
        uint64_t fa_fallback_calls       = 0u;
        uint64_t fa_wm_reused            = 0u;
        uint64_t fa_wm_pushed            = 0u;
        uint64_t fa_instances_stamped    = 0u;
        uint64_t fa_verify_ok            = 0u;
        uint64_t fa_verify_mismatch      = 0u;
    };
    LocalHotStats          hot{};

    // Lock-free telemetry snapshot counters
    std::atomic<uint64_t> scope_entries{0};
    std::atomic<uint64_t> flushes_intercepted{0};
    std::atomic<uint64_t> flushes_streamed{0};
    std::atomic<uint64_t> draws_recorded{0};
    std::atomic<uint64_t> draws_replayed{0};
    std::atomic<uint64_t> bytes_streamed{0};
    std::atomic<uint64_t> map_discard_calls{0};
    std::atomic<uint64_t> unmap_calls{0};
    std::atomic<uint64_t> segment_flushes{0};
    std::atomic<uint64_t> rollover_flushes{0};
    std::atomic<uint64_t> barrier_direct_flushes{0};
    std::atomic<uint64_t> barrier_ribbon_flushes{0};
    std::atomic<uint64_t> scope_exit_flushes{0};
    std::atomic<uint64_t> device_resets{0};
    std::atomic<uint64_t> fallback_disabled{0};
    std::atomic<uint64_t> fallback_outside_scope{0};
    std::atomic<uint64_t> fallback_wrong_thread{0};
    std::atomic<uint64_t> fallback_reentrant{0};
    std::atomic<uint64_t> fallback_bad_state{0};
    std::atomic<uint64_t> fallback_foreign_dispatch{0};
    std::atomic<uint64_t> fallback_non_dx11{0};
    std::atomic<uint64_t> fallback_bad_vb{0};
    std::atomic<uint64_t> fallback_bad_wm{0};
    std::atomic<uint64_t> fallback_oversized{0};
    std::atomic<uint64_t> fallback_create_failed{0};
    std::atomic<uint64_t> fallback_map_failed{0};
    std::atomic<uint64_t> verify_ok{0};
    std::atomic<uint64_t> verify_mismatch{0};
    std::atomic<uint64_t> replay_aborted_segments{0};
    std::atomic<uint64_t> replay_dropped_draws{0};
    std::atomic<bool>     circuit_broken_atomic{false};

    std::atomic<uint64_t> seg_cb_map_discard{0};
    std::atomic<uint64_t> seg_cb_unmap{0};
    std::atomic<uint64_t> seg_cb_subsegments{0};
    std::atomic<uint64_t> seg_cb_wm_slices{0};
    std::atomic<uint64_t> seg_cb_wm_reused{0};
    std::atomic<uint64_t> seg_cb_param_slices{0};
    std::atomic<uint64_t> seg_cb_param_reused{0};
    std::atomic<uint64_t> seg_cb_wm_binds{0};
    std::atomic<uint64_t> seg_cb_param_binds{0};
    std::atomic<uint64_t> seg_vb_binds{0};
    std::atomic<uint64_t> seg_vb_binds_skipped{0};
    std::atomic<uint64_t> seg_tex_lookups{0};
    std::atomic<uint64_t> seg_tex_lookups_skipped{0};
    std::atomic<uint64_t> seg_tex_binds{0};
    std::atomic<uint64_t> seg_tex_binds_skipped{0};
    std::atomic<uint64_t> seg_direct_draws{0};
    std::atomic<uint64_t> seg_draws_coalesced{0};
    std::atomic<uint64_t> instances_recorded{0};
    std::atomic<uint64_t> instances_replayed{0};
    std::atomic<uint64_t> seg_fb_no_cb_offsetting{0};
    std::atomic<uint64_t> seg_fb_cb_create_failed{0};
    std::atomic<uint64_t> seg_fb_cb_map_failed{0};
    std::atomic<uint64_t> seg_fb_zero_index_count{0};
    std::atomic<uint64_t> seg_verify_ok{0};
    std::atomic<uint64_t> seg_verify_mismatch{0};

    std::atomic<uint64_t> fp_scope_resolves{0};
    std::atomic<uint64_t> fp_ctx_switches{0};
    std::atomic<uint64_t> fp_cb_direct_maps{0};
    std::atomic<uint64_t> fp_cb_direct_unmaps{0};
    std::atomic<uint64_t> fp_cb_rollovers{0};
    std::atomic<uint64_t> fp_wm_cache_hits{0};
    std::atomic<uint64_t> fp_wm_cache_misses{0};
    std::atomic<uint64_t> fp_pm_cache_hits{0};
    std::atomic<uint64_t> fp_pm_cache_misses{0};
    std::atomic<uint64_t> fp_tex_cache_hits{0};
    std::atomic<uint64_t> fp_tex_cache_misses{0};
    std::atomic<uint64_t> fp_compact_draws{0};
    std::atomic<uint64_t> fp_fb_cb_map_failed{0};
    std::atomic<uint64_t> fa_calls{0};
    std::atomic<uint64_t> fa_fast_entries{0};
    std::atomic<uint64_t> fa_fallback_calls{0};
    std::atomic<uint64_t> fa_wm_reused{0};
    std::atomic<uint64_t> fa_wm_pushed{0};
    std::atomic<uint64_t> fa_instances_stamped{0};
    std::atomic<uint64_t> fa_verify_ok{0};
    std::atomic<uint64_t> fa_verify_mismatch{0};
};

ModuleState g_state;
ParticleVbRv2FxHooks g_rv2_fx_hooks{};

// One retained, self-contained 3D pass. The bridge owns the particle epoch.
// No pointers into the native queues, particle slots or stack-local batch are
// retained. A dynamic D3D buffer belongs to exactly one bank: AddRef alone
// would not protect its contents from the next WRITE_DISCARD.
namespace reuse {
namespace abi = ::mts::sdk::gen::win64_v462_9281;
using Header = abi::SGfxMeshQueueLayout;
using Group = abi::CPdxParticlePassGroupLayout;
using Tex = abi::CPdxParticleTexGroupLayout;
using Render = abi::CPdxParticleRendererLayout;
using Obj = abi::CPdxParticleSysObjLayout;
using Sys = abi::CPdxParticleSystemInstanceLayout;
constexpr uint64_t kLight = 1ull << 63u;
constexpr uint32_t kListHdr = 0x02ad9e80u;
constexpr uint32_t kGroupHdr = 0x02ad9dd0u;
constexpr uint32_t kIdler = 0x0335a3d8u;
constexpr int kPasses = 5;

// The original at 01c4b770 tests active bit 0, then dereferences the
// instance. BuildQuads at 01e96682 uses its matrix, independent of camera.
// Including rng_state_0 (inst + 0x20) closes any same-frame LIFO ABA window
// when staggered pos0 skips CPdxParticleMgr::Update.
struct QueueInput {
    uint64_t object, instance, definition;
    uint32_t flags, scale, system_scale, system_alpha, rng_state_0;
    float world[16];
    bool operator==(const QueueInput& other) const noexcept {
        return object == other.object && instance == other.instance && definition == other.definition &&
            flags == other.flags && scale == other.scale &&
            system_scale == other.system_scale && system_alpha == other.system_alpha &&
            rng_state_0 == other.rng_state_0 &&
            std::memcmp(world, other.world, sizeof(world)) == 0;
    }
};
struct GroupInput {
    uint64_t key;
    int32_t index, count;
    uint32_t scale;
    bool operator==(const GroupInput&) const = default;
};
struct GroupSlice {
    uint32_t obj_begin  = 0u;
    uint32_t obj_end    = 0u;
    uint32_t draw_begin = 0u;
    uint32_t draw_end   = 0u;
};
enum class PlanMode : uint8_t {
    None = 0,
    FullClean,
    Partial
};
struct LiveGroupPlan {
    const void*        tex_group        = nullptr;
    const void* const* objects          = nullptr;
    int32_t            object_count     = 0;
    int32_t            matched_bg       = -1;
    uint32_t           draw_begin       = 0u;
    uint32_t           draw_end         = 0u;
    uint32_t           dirty_draw_begin = 0u;
    uint32_t           dirty_draw_end   = 0u;
    bool               is_clean         = false;
};
struct alignas(16) ScratchEntry96 {
    uint8_t bytes[96];
};
static_assert(sizeof(ScratchEntry96) == 0x60u, "ScratchEntry96 must be 96 B");
struct VerifyDrawDigest {
    void*    mat_entry   = nullptr;
    void*    tex_mgr     = nullptr;
    int32_t  tex_key     = 0;
    uint32_t inst_count  = 0u;
    uint32_t vert_stride = 0u;
    uint32_t byte_len    = 0u;
    uint32_t wm_num_c    = 0u;
    uint64_t vb_hash     = 0u;
    uint64_t wm_hash     = 0u;
    float    params[6]   = {};
    bool     pm_tail_ok  = true;
};
struct Binding {
    uint32_t group;
    int32_t bucket, material;
    uint8_t texture[d3d_const::kTexEntryBytes];
};
struct Bank {
    void* vb = nullptr;
    void* cb = nullptr;
    uint64_t epoch = 0;
    uint64_t renderer_id = 0, camera_id = 0, tex_id = 0, mat_id = 0;
    uint64_t quad_id = 0, instance_id = 0;
    uint64_t gfx_id = 0, dev_id = 0, ctx_id = 0;
    uint8_t camera_view[128]{};
    bool view_independent_quads = false;
    int32_t pass = -1;
    int32_t bucket_count = 0;
    std::vector<GroupInput> groups;
    std::vector<GroupSlice> group_slices;
    std::vector<QueueInput> inputs;
    std::vector<Binding> bindings;
    std::vector<CompactDraw> draws; // pointer fields always null
    std::vector<uint8_t> vb_proof, cb_proof;
};
using PfnGetGfxApiType = int32_t (*)();
struct State {
    Bank bank;
    std::vector<CompactDraw> live_draws;
    std::vector<LiveGroupPlan> plan_groups;
    std::vector< uint64_t > key_scratch;
    std::vector<ScratchEntry96> quad_scratch;
    std::vector<ScratchEntry96> ribbon_scratch;
    std::vector<uint8_t> scratch_vb_proof;
    std::vector<uint8_t> scratch_cb_proof;
    std::vector<VerifyDrawDigest> expected_digests;
    ModuleState::ReplaySnapshot live_snap{};
    bool enabled = false, verify = false, broken = false;
    bool recording = false, checking = false, partial_checking = false, rejected = false;
    bool dry_capturing = false, dry_aborted = false;
    bool partial_packing = false, partial_aborted = false;
    PlanMode plan_mode = PlanMode::None;
    bool plan_any_pruned = false;
    uint32_t plan_dirty_groups = 0u;
    size_t plan_dirty_objs = 0u;
    uint64_t epoch = 0;
    int32_t pass = -1;
    uint32_t group = 0;
    uint64_t captured = 0, replayed = 0, partial_replays = 0, partial_maps = 0, rejected_segments = 0, verified = 0;
    uint64_t partial_dirty_groups = 0, partial_dirty_objs = 0;
    uint64_t mismatches = 0, bad_draw = 0, bad_cb = 0, bad_vb = 0;
    uint64_t wrong_cb = 0, wrong_vb = 0;
    uint64_t stale = 0, barriers = 0, spills = 0, no_empty = 0, misses = 0;
    uint64_t replay_instances = 0, replay_draws = 0;
    uint32_t cb_bytes = 0, vb_bytes = 0;
    MtLogFn log = nullptr;

    // Live Mode 2 partial-reuse inner-loop bindings (12B signatures verified at init)
    bool                       live_partial_ok         = false;
    PfnBuildParticleQuads      live_build_quads        = nullptr;
    PfnUsesParticleObjScale    live_uses_obj_scale     = nullptr;
    PfnCheckParticleBatchFlush live_check_batch_flush  = nullptr;
    PfnAppendToBatch           live_append_batch       = nullptr;
    const uint8_t*             p_can_no_overwrite_cfg  = nullptr;
    const uint8_t*             p_batching_enabled      = nullptr;
    const void*                slot_get_api_type       = nullptr;
    const int32_t*             p_max_emitter_entries   = nullptr;

    // Isolated unit-test bindings
    const void* test_camera = nullptr;
    const uint8_t* test_lists = nullptr;
    const uint8_t* test_groups = nullptr;
    bool test_partial_enabled = false;
    ParticlePartialReuseTestBindings test_partial{};
};
State state;
std::atomic<ParticleReuseEpochFn> get_epoch{nullptr};
inline uint64_t id(const void* p) noexcept {
    return hash_u64_mix(reinterpret_cast<uintptr_t>(p));
}
inline void discard(bool release) noexcept {
    Bank& bank = state.bank;
    if (release) {
        com_safe_release(bank.vb);
        com_safe_release(bank.cb);
    }
    bank.vb = bank.cb = nullptr;
    bank.epoch = 0;
    if (state.recording) state.rejected = true;
}
inline void reject() noexcept {
    if (state.recording) state.rejected = true;
    if (state.dry_capturing) state.dry_aborted = true;
    if (state.partial_packing) state.partial_aborted = true;
}

// In shadow mode the native renderer still runs and submits its own work.
// Compare each written byte at its final offset, including zeroed CB padding,
// without ever reading from write-combined mapped GPU memory.
inline void proof(bool cb, uint32_t off, const void* source, uint32_t len, uint32_t span) noexcept {
    if (state.dry_capturing) {
        if (!state.verify || state.dry_aborted) return;
        auto& bytes = cb ? state.scratch_cb_proof : state.scratch_vb_proof;
        auto& used = cb ? state.cb_bytes : state.vb_bytes;
        if (used != off || span < len || span > UINT32_MAX - off) {
            state.dry_aborted = true;
            return;
        }
        used = off + span;
        try {
            bytes.resize(used);
            std::memcpy(bytes.data() + off, source, len);
            if (span != len) std::memset(bytes.data() + off + len, 0, span - len);
        } catch (...) {
            state.dry_aborted = true;
        }
        return;
    }
    if (!state.recording || !state.verify || state.rejected) return;
    if (state.checking && state.partial_checking) {
        auto& bytes = cb ? state.scratch_cb_proof : state.scratch_vb_proof;
        auto& used = cb ? state.cb_bytes : state.vb_bytes;
        if (used != off || span < len || span > UINT32_MAX - off) {
            state.rejected = true;
            return;
        }
        used = off + span;
        try {
            bytes.resize(used);
            std::memcpy(bytes.data() + off, source, len);
            if (span != len) std::memset(bytes.data() + off + len, 0, span - len);
        } catch (...) {
            state.rejected = true;
        }
        return;
    }
    auto& bytes = cb ? state.bank.cb_proof : state.bank.vb_proof;
    auto& used = cb ? state.cb_bytes : state.vb_bytes;
    if (used != off || span < len || span > UINT32_MAX - off) {
        state.rejected = true;
        return;
    }
    used = off + span;
    if (state.checking) {
        if (used > bytes.size() || std::memcmp(bytes.data() + off, source, len) != 0 ||
            !is_all_zero(bytes.data() + off + len, span - len)) {
            if (cb) ++state.wrong_cb;
            else ++state.wrong_vb;
        }
    } else {
        try {
            bytes.resize(used);
            std::memcpy(bytes.data() + off, source, len);
            if (span != len) std::memset(bytes.data() + off + len, 0, span - len);
        } catch (...) {
            state.rejected = true;
        }
    }
}

inline void record_binding(const void* tex, int32_t bucket, int32_t mat, const void* entry) noexcept {
    if (!state.recording || state.rejected || state.checking) return;
    auto& bank = state.bank;
    const uint64_t key = id(tex);
    while (state.group < bank.groups.size() && bank.groups[state.group].key != key) ++state.group;
    if (state.group >= bank.groups.size()) {
        state.rejected = true;
        return;
    }
    Binding binding{state.group, bucket, mat, {}};
    std::memcpy(binding.texture, entry, sizeof(binding.texture));
    try { bank.bindings.push_back(binding); } catch (...) { state.rejected = true; }
}
} // namespace reuse

#include "render_v2/bridge/rv2_particle_gather.inl"

inline void publish_hot_stats() noexcept {
    ModuleState::LocalHotStats& h = g_state.hot;
    if (h.scope_entries != 0u) {
        g_state.scope_entries.fetch_add(h.scope_entries, std::memory_order_relaxed);
        h.scope_entries = 0u;
    }
    if (h.flushes_intercepted != 0u) {
        g_state.flushes_intercepted.fetch_add(h.flushes_intercepted, std::memory_order_relaxed);
        h.flushes_intercepted = 0u;
    }
    if (h.flushes_streamed != 0u) {
        g_state.flushes_streamed.fetch_add(h.flushes_streamed, std::memory_order_relaxed);
        h.flushes_streamed = 0u;
    }
    if (h.draws_recorded != 0u) {
        g_state.draws_recorded.fetch_add(h.draws_recorded, std::memory_order_relaxed);
        h.draws_recorded = 0u;
    }
    if (h.draws_replayed != 0u) {
        g_state.draws_replayed.fetch_add(h.draws_replayed, std::memory_order_relaxed);
        h.draws_replayed = 0u;
    }
    if (h.bytes_streamed != 0u) {
        g_state.bytes_streamed.fetch_add(h.bytes_streamed, std::memory_order_relaxed);
        h.bytes_streamed = 0u;
    }
    if (h.verify_ok != 0u) {
        g_state.verify_ok.fetch_add(h.verify_ok, std::memory_order_relaxed);
        h.verify_ok = 0u;
    }
    if (h.verify_mismatch != 0u) {
        g_state.verify_mismatch.fetch_add(h.verify_mismatch, std::memory_order_relaxed);
        h.verify_mismatch = 0u;
    }
    auto flush_u64 = [](std::atomic<uint64_t>& dst, uint64_t& src) noexcept {
        if (src != 0u) { dst.fetch_add(src, std::memory_order_relaxed); src = 0u; }
    };
    flush_u64(g_state.seg_cb_map_discard,      h.seg_cb_map_discard);
    flush_u64(g_state.seg_cb_unmap,            h.seg_cb_unmap);
    flush_u64(g_state.seg_cb_subsegments,      h.seg_cb_subsegments);
    flush_u64(g_state.seg_cb_wm_slices,        h.seg_cb_wm_slices);
    flush_u64(g_state.seg_cb_wm_reused,        h.seg_cb_wm_reused);
    flush_u64(g_state.seg_cb_param_slices,     h.seg_cb_param_slices);
    flush_u64(g_state.seg_cb_param_reused,     h.seg_cb_param_reused);
    flush_u64(g_state.seg_cb_wm_binds,         h.seg_cb_wm_binds);
    flush_u64(g_state.seg_cb_param_binds,      h.seg_cb_param_binds);
    flush_u64(g_state.seg_vb_binds,            h.seg_vb_binds);
    flush_u64(g_state.seg_vb_binds_skipped,    h.seg_vb_binds_skipped);
    flush_u64(g_state.seg_tex_lookups,         h.seg_tex_lookups);
    flush_u64(g_state.seg_tex_lookups_skipped, h.seg_tex_lookups_skipped);
    flush_u64(g_state.seg_tex_binds,           h.seg_tex_binds);
    flush_u64(g_state.seg_tex_binds_skipped,   h.seg_tex_binds_skipped);
    flush_u64(g_state.seg_direct_draws,        h.seg_direct_draws);
    flush_u64(g_state.seg_draws_coalesced,     h.seg_draws_coalesced);
    flush_u64(g_state.instances_recorded,      h.instances_recorded);
    flush_u64(g_state.instances_replayed,      h.instances_replayed);
    flush_u64(g_state.seg_verify_ok,           h.seg_verify_ok);
    flush_u64(g_state.seg_verify_mismatch,     h.seg_verify_mismatch);
    flush_u64(g_state.fp_scope_resolves,       h.fp_scope_resolves);
    flush_u64(g_state.fp_ctx_switches,         h.fp_ctx_switches);
    flush_u64(g_state.fp_cb_direct_maps,       h.fp_cb_direct_maps);
    flush_u64(g_state.fp_cb_direct_unmaps,     h.fp_cb_direct_unmaps);
    flush_u64(g_state.fp_cb_rollovers,         h.fp_cb_rollovers);
    flush_u64(g_state.fp_wm_cache_hits,        h.fp_wm_cache_hits);
    flush_u64(g_state.fp_wm_cache_misses,      h.fp_wm_cache_misses);
    flush_u64(g_state.fp_pm_cache_hits,        h.fp_pm_cache_hits);
    flush_u64(g_state.fp_pm_cache_misses,      h.fp_pm_cache_misses);
    flush_u64(g_state.fp_tex_cache_hits,       h.fp_tex_cache_hits);
    flush_u64(g_state.fp_tex_cache_misses,     h.fp_tex_cache_misses);
    flush_u64(g_state.fp_compact_draws,        h.fp_compact_draws);
    flush_u64(g_state.fa_calls,                h.fa_calls);
    flush_u64(g_state.fa_fast_entries,         h.fa_fast_entries);
    flush_u64(g_state.fa_fallback_calls,       h.fa_fallback_calls);
    flush_u64(g_state.fa_wm_reused,            h.fa_wm_reused);
    flush_u64(g_state.fa_wm_pushed,            h.fa_wm_pushed);
    flush_u64(g_state.fa_instances_stamped,    h.fa_instances_stamped);
    flush_u64(g_state.fa_verify_ok,            h.fa_verify_ok);
    flush_u64(g_state.fa_verify_mismatch,      h.fa_verify_mismatch);
}

// ============================================================================
// Live Engine Binding Helpers
// ============================================================================

inline void* load_slot_ptr(const void* slot_addr) noexcept {
    if (slot_addr == nullptr) {
        return nullptr;
    }
    return *static_cast<void* const*>(slot_addr);
}

void init_live_bindings(uintptr_t exe_base) noexcept {
    ParticleEngineBindings b{};
    b.exe_base              = exe_base;
    b.ensure_ctx_ready      = g_state.live_ensure_ctx_ready;
    b.get_tex_by_key        = reinterpret_cast<PfnGetTextureByKey>(exe_base + v462_rva::kGetTextureByKey);
    b.fn_update_vb_expected = reinterpret_cast<void*>(exe_base + v462_rva::kGfxUpdateVBD3D11);
    b.fn_set_vb_expected    = reinterpret_cast<void*>(exe_base + v462_rva::kGfxSetVBD3D11);
    b.fn_draw_expected      = reinterpret_cast<void*>(exe_base + v462_rva::kGfxDrawIndexedInst);
    b.slot_update_vb        = reinterpret_cast<void*>(exe_base + v462_rva::kSlotUpdateVB);
    b.slot_set_vb           = reinterpret_cast<void*>(exe_base + v462_rva::kSlotSetVB);
    b.slot_draw             = reinterpret_cast<void*>(exe_base + v462_rva::kSlotDrawIndexedInst);
    b.slot_set_cb           = reinterpret_cast<void*>(exe_base + v462_rva::kSlotSetCB);
    b.p_buckets_ptr         = reinterpret_cast<void*>(exe_base + v462_rva::kGlobalBucketsPtr);
    b.p_bucket_count        = reinterpret_cast<void*>(exe_base + v462_rva::kGlobalBucketCount);
    b.p_world_mats_ptr      = reinterpret_cast<void*>(exe_base + v462_rva::kGlobalWorldMatsPtr);
    b.p_world_mats_cap      = reinterpret_cast<void*>(exe_base + v462_rva::kGlobalWorldMatsCap);
    b.p_world_mats_count    = reinterpret_cast<void*>(exe_base + v462_rva::kGlobalWorldMatsCount);
    b.p_default_mat_entry   = reinterpret_cast<void*>(exe_base + v462_rva::kGlobalDefaultMatEntry);
    b.p_world_mats_cb       = reinterpret_cast<void*>(exe_base + v462_rva::kGlobalWorldMatsCB);
    b.p_quad_vb             = reinterpret_cast<void*>(exe_base + v462_rva::kGlobalQuadVB);
    b.p_instance_vb         = reinterpret_cast<void*>(exe_base + v462_rva::kGlobalInstanceVB);
    b.p_params_cb           = reinterpret_cast<void*>(exe_base + v462_rva::kGlobalParamsCB);
    b.p_master_device       = reinterpret_cast<void*>(exe_base + v462_rva::kGlobalMasterDevice);
    b.ignore_dispatch_check = false;
    g_state.bindings        = b;
}

inline void resolve_live_dispatch(ParticleEngineBindings& b) noexcept {
    if (b.exe_base == 0u || b.ignore_dispatch_check) {
        return;
    }
    const uintptr_t base = b.exe_base;
    b.get_gfx_master     = reinterpret_cast<PfnGetGfxMaster>(load_slot_ptr(reinterpret_cast<const void*>(base + v462_rva::kSlotGetGfxMaster)));
    b.get_gfx_context    = reinterpret_cast<PfnGetGfxContext>(load_slot_ptr(reinterpret_cast<const void*>(base + v462_rva::kSlotGetGfxContext)));
    b.set_topology       = reinterpret_cast<PfnSetTopology>(load_slot_ptr(reinterpret_cast<const void*>(base + v462_rva::kSlotSetTopology)));
    b.set_vb             = reinterpret_cast<PfnSetVB>(load_slot_ptr(reinterpret_cast<const void*>(base + v462_rva::kSlotSetVB)));
    b.set_state0         = reinterpret_cast<PfnSetSingleState>(load_slot_ptr(reinterpret_cast<const void*>(base + v462_rva::kSlotSetState0)));
    b.set_state1         = reinterpret_cast<PfnSetSingleState>(load_slot_ptr(reinterpret_cast<const void*>(base + v462_rva::kSlotSetState1)));
    b.set_state2         = reinterpret_cast<PfnSetSingleState>(load_slot_ptr(reinterpret_cast<const void*>(base + v462_rva::kSlotSetState2)));
    b.set_state3         = reinterpret_cast<PfnSetSingleState>(load_slot_ptr(reinterpret_cast<const void*>(base + v462_rva::kSlotSetState3)));
    b.set_texture        = reinterpret_cast<PfnSetTexture>(load_slot_ptr(reinterpret_cast<const void*>(base + v462_rva::kSlotSetTexture)));
    b.update_cb          = reinterpret_cast<PfnUpdateCB>(load_slot_ptr(reinterpret_cast<const void*>(base + v462_rva::kSlotUpdateCB)));
    // Read SetCB live so opt_mesh_dyn_cb composes transparently when both are enabled.
    b.set_cb             = reinterpret_cast<PfnSetCB>(load_slot_ptr(b.slot_set_cb));
    b.draw_indexed_inst  = reinterpret_cast<PfnDrawIndexedInst>(load_slot_ptr(b.slot_draw));
}

inline bool check_dispatch_ownership(const ParticleEngineBindings& b) noexcept {
    if (b.ignore_dispatch_check) {
        return true;
    }
    const void* cur_upd = load_slot_ptr(b.slot_update_vb);
    const void* cur_set = load_slot_ptr(b.slot_set_vb);
    const void* cur_drw = load_slot_ptr(b.slot_draw);
    return (cur_upd == b.fn_update_vb_expected) &&
           (cur_set == b.fn_set_vb_expected) &&
           (cur_drw == b.fn_draw_expected);
}

inline bool read_d3d_handles(
    const ParticleEngineBindings& b,
    void**                        out_gfx_ctx,
    void**                        out_d3d_dev,
    void**                        out_d3d_ctx) noexcept
{
    if (b.get_gfx_master == nullptr || b.get_gfx_context == nullptr || b.p_master_device == nullptr) {
        return false;
    }
    void* master = b.get_gfx_master();
    if (master == nullptr) {
        return false;
    }
    void* gfx_ctx = b.get_gfx_context(master);
    if (gfx_ctx == nullptr) {
        return false;
    }
    void* master_dev = *static_cast<void* const*>(b.p_master_device);
    if (master_dev == nullptr) {
        return false;
    }
    using MasterLayout = mts::sdk::gen::win64_v462_9281::SGfxMasterDeviceLayout;
    using CtxLayout    = mts::sdk::gen::win64_v462_9281::SGfxContextLayout;
    const std::uintptr_t raw_dev = mts::sdk::read_field<MasterLayout::D3dDeviceValueType>(
        master_dev, MasterLayout::kD3dDeviceOffset);
    const std::uintptr_t raw_ctx = mts::sdk::read_field<CtxLayout::D3dDeviceContextValueType>(
        gfx_ctx, CtxLayout::kD3dDeviceContextOffset);
    if (raw_dev == 0u || raw_ctx == 0u) {
        return false;
    }
    void* d3d_dev = ptr_from_uptr(raw_dev);
    void* d3d_ctx = ptr_from_uptr(raw_ctx);
    if (com_ctx_get_type(d3d_ctx) != d3d_const::kContextImmediate) {
        return false;
    }
    *out_gfx_ctx = gfx_ctx;
    *out_d3d_dev = d3d_dev;
    *out_d3d_ctx = d3d_ctx;
    return true;
}

void release_ring_buffers(bool call_com_release) noexcept {
    gather::end();
    reuse::discard(call_com_release);
    if (g_state.cb_is_mapped && call_com_release && g_state.bound_d3d_ctx != nullptr && g_state.cb_ring_buf != nullptr) {
        com_ctx_unmap(g_state.bound_d3d_ctx, g_state.cb_ring_buf, 0u);
        ++g_state.hot.fp_cb_direct_unmaps;
    }
    g_state.cb_is_mapped     = false;
    g_state.cb_mapped_ptr    = nullptr;
    g_state.cb_write_cursor  = 0u;
    g_state.fp_active_in_seg = false;
    if (g_state.is_mapped && call_com_release && g_state.bound_d3d_ctx != nullptr && g_state.streaming_d3d_vb != nullptr) {
        com_ctx_unmap(g_state.bound_d3d_ctx, g_state.streaming_d3d_vb, 0u);
        g_state.unmap_calls.fetch_add(1u, std::memory_order_relaxed);
    }
    g_state.is_mapped    = false;
    g_state.mapped_ptr   = nullptr;
    g_state.write_cursor = 0u;
    if (call_com_release) {
        com_safe_release(g_state.seg_verify_staging);
        com_safe_release(g_state.cb_ring_buf);
        com_safe_release(g_state.ctx1_);
        com_safe_release(g_state.verify_staging_buf);
        com_safe_release(g_state.streaming_d3d_vb);
    } else {
        g_state.seg_verify_staging = nullptr;
        g_state.cb_ring_buf        = nullptr;
        g_state.ctx1_              = nullptr;
        g_state.verify_staging_buf = nullptr;
        g_state.streaming_d3d_vb   = nullptr;
    }
    g_state.cb_offsetting_checked = false;
    g_state.cb_offsetting_ok      = false;
    g_state.last_wm_arena_valid   = false;
    g_state.fp_scope_valid        = false;
    g_state.fp_scope_gfx_ctx      = nullptr;
    g_state.fp_scope_d3d_dev      = nullptr;
    g_state.fp_scope_d3d_ctx      = nullptr;
    g_state.fp_last_tex_group     = nullptr;
    g_state.bound_d3d_device = nullptr;
    g_state.bound_d3d_ctx    = nullptr;
    g_state.bound_gfx_ctx    = nullptr;
    std::memset(g_state.streaming_vb_wrapper, 0, sizeof(g_state.streaming_vb_wrapper));
}

inline void reset_fp_caches() noexcept {
    for (WmCacheEntry& e : g_state.wm_cache) {
        e.valid = false;
    }
    for (PmCacheEntry& e : g_state.pm_cache) {
        e.valid = false;
    }
    for (TexCacheEntry& e : g_state.tex_cache) {
        e.valid = false;
    }
}

bool ensure_cb_mapped(void* d3d_ctx) noexcept {
    if (g_state.cb_is_mapped) {
        return true;
    }
    if (g_state.cb_ring_buf == nullptr || d3d_ctx == nullptr) {
        return false;
    }
    ComMappedSubresource mapped{};
    const HRESULT hr = com_ctx_map(
        d3d_ctx, g_state.cb_ring_buf, 0u, d3d_const::kMapWriteDiscard, 0u, &mapped);
    ++g_state.hot.fp_cb_direct_maps;
    if (FAILED(hr) || mapped.pData == nullptr) {
        g_state.fp_fb_cb_map_failed.fetch_add(1u, std::memory_order_relaxed);
        return false;
    }
    g_state.cb_is_mapped    = true;
    g_state.cb_mapped_ptr   = static_cast<uint8_t*>(mapped.pData);
    g_state.cb_write_cursor = 0u;
    reset_fp_caches();
    return true;
}

inline bool fp_alloc_or_reuse_wm(
    const float* wm_src,
    uint32_t     wm_count,
    uint32_t*    out_fc,
    uint32_t*    out_nc,
    bool*        out_need_rollover) noexcept
{
    *out_need_rollover = false;
    const uint32_t payload_b = wm_count * d3d_const::kMatBytes;
    const uint32_t aligned_b = align_up_u32(payload_b, d3d_const::kCbAlignBytes);
    // Hash selects a probe only. The following byte comparison remains
    // authoritative, including +0/-0 and non-canonical matrix bits.
    __m128i a = _mm_setzero_si128();
    __m128i b = a;
    const auto* wm_mats = reinterpret_cast<const ParticleChunk64*>(wm_src);
    for (uint32_t i = 0; i < wm_count; ++i) {
        const ParticleChunk64& m = wm_mats[i];
        const __m128i r0 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(&m.c0));
        const __m128i r1 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(&m.c1));
        const __m128i r2 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(&m.c2));
        const __m128i r3 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(&m.c3));
        a = _mm_add_epi32(a, _mm_xor_si128(r0, r2));
        b = _mm_add_epi32(b, _mm_xor_si128(r1, r3));
    }
    const __m128i mix = _mm_xor_si128(a, _mm_shuffle_epi32(b, _MM_SHUFFLE(0,3,2,1)));
    const uint64_t h = hash_u64_mix(static_cast<uint64_t>(_mm_cvtsi128_si64(mix)) ^
        (static_cast<uint64_t>(_mm_cvtsi128_si64(_mm_srli_si128(mix, 8))) * 0x9e3779b97f4a7c15ULL) ^
        (static_cast<uint64_t>(wm_count) << 32));
    const size_t slot = static_cast<size_t>(h & (kWmCacheSlots - 1u));
    if (g_state.wm_cache.size() < kWmCacheSlots) {
        g_state.wm_cache.resize(kWmCacheSlots);
    }
    WmCacheEntry& e = g_state.wm_cache[slot];
    if (e.valid && e.hash == h && e.wm_count == wm_count &&
        std::memcmp(e.mats, wm_src, payload_b) == 0) {
        *out_fc = e.first_c;
        *out_nc = e.num_c;
        ++g_state.hot.fp_wm_cache_hits;
        ++g_state.hot.seg_cb_wm_reused;
        return true;
    }
    if (aligned_b > g_state.cb_ring_cap_bytes ||
        g_state.cb_write_cursor > g_state.cb_ring_cap_bytes - aligned_b) {
        *out_need_rollover = true;
        return false;
    }
    const uint32_t off = g_state.cb_write_cursor;
    std::memcpy(g_state.cb_mapped_ptr + off, wm_src, payload_b);
    if (reuse::state.verify) reuse::proof(true, off, wm_src, payload_b, aligned_b);
    if (aligned_b > payload_b) {
        std::memset(g_state.cb_mapped_ptr + off + payload_b, 0, aligned_b - payload_b);
    }
    g_state.cb_write_cursor += aligned_b;
    const uint32_t fc = off / 16u;
    const uint32_t nc = aligned_b / 16u;
    e.hash      = h;
    e.wm_count  = wm_count;
    e.first_c   = fc;
    e.num_c     = nc;
    e.payload_b = payload_b;
    e.valid     = true;
    std::memcpy(e.mats, wm_src, payload_b);
    *out_fc = fc;
    *out_nc = nc;
    ++g_state.hot.fp_wm_cache_misses;
    ++g_state.hot.seg_cb_wm_slices;
    return true;
}

inline bool fp_alloc_or_reuse_pm(
    const float params[6],
    uint32_t*   out_fc,
    bool*       out_need_rollover) noexcept
{
    *out_need_rollover = false;
    uint64_t k0 = 0u, k1 = 0u, k2 = 0u;
    std::memcpy(&k0, params + 0, 8u);
    std::memcpy(&k1, params + 2, 8u);
    std::memcpy(&k2, params + 4, 8u);
    const uint64_t h = hash_u64_mix(k0 ^ hash_u64_mix(k1 ^ (k2 * 0x9e3779b97f4a7c15ULL)));
    const size_t slot = static_cast<size_t>(h & (kPmCacheSlots - 1u));
    PmCacheEntry& e = g_state.pm_cache[slot];
    if (e.valid && e.hash == h && std::memcmp(e.params, params, d3d_const::kParamBytes) == 0) {
        *out_fc = e.first_c;
        ++g_state.hot.fp_pm_cache_hits;
        ++g_state.hot.seg_cb_param_reused;
        return true;
    }
    if (d3d_const::kCbAlignBytes > g_state.cb_ring_cap_bytes ||
        g_state.cb_write_cursor > g_state.cb_ring_cap_bytes - d3d_const::kCbAlignBytes) {
        *out_need_rollover = true;
        return false;
    }
    const uint32_t off = g_state.cb_write_cursor;
    std::memcpy(g_state.cb_mapped_ptr + off, params, d3d_const::kParamBytes);
    if (reuse::state.verify) reuse::proof(true, off, params, d3d_const::kParamBytes, d3d_const::kCbAlignBytes);
    std::memset(g_state.cb_mapped_ptr + off + d3d_const::kParamBytes, 0,
                d3d_const::kCbAlignBytes - d3d_const::kParamBytes);
    g_state.cb_write_cursor += d3d_const::kCbAlignBytes;
    const uint32_t fc = off / 16u;
    e.hash    = h;
    e.first_c = fc;
    e.valid   = true;
    std::memcpy(e.params, params, d3d_const::kParamBytes);
    *out_fc = fc;
    ++g_state.hot.fp_pm_cache_misses;
    ++g_state.hot.seg_cb_param_slices;
    return true;
}

bool ensure_cb_ring_ready(void* d3d_dev, void* d3d_ctx) noexcept {
    if (!g_state.seg_submit_enabled || d3d_dev == nullptr || d3d_ctx == nullptr) {
        return false;
    }
    if (g_state.cb_ring_buf != nullptr && g_state.ctx1_ != nullptr && g_state.cb_offsetting_ok) {
        return true;
    }
    if (!g_state.cb_offsetting_checked) {
        g_state.cb_offsetting_checked = true;
        ComFeatureDataD3d11Options opts{};
        const HRESULT fhr = com_dev_check_feature_support(
            d3d_dev, d3d_const::kFeatureD3d11Options, &opts, sizeof(opts));
        void* ctx1 = nullptr;
        const HRESULT qhr = com_ctx_qi(d3d_ctx, kIID_ID3D11DeviceContext1, &ctx1);
        if (FAILED(fhr) || opts.ConstantBufferOffsetting == 0 || FAILED(qhr) || ctx1 == nullptr) {
            if (ctx1 != nullptr) {
                com_unk_vtbl(ctx1)->Release(ctx1);
            }
            g_state.cb_offsetting_ok = false;
            g_state.seg_fb_no_cb_offsetting.fetch_add(1u, std::memory_order_relaxed);
            return false;
        }
        g_state.ctx1_            = ctx1;
        g_state.cb_offsetting_ok = true;
    }
    if (!g_state.cb_offsetting_ok || g_state.ctx1_ == nullptr) {
        return false;
    }
    if (g_state.cb_ring_buf == nullptr) {
        ComBufferDesc desc{};
        desc.ByteWidth           = g_state.cb_ring_cap_bytes;
        desc.Usage               = d3d_const::kUsageDynamic;
        desc.BindFlags           = d3d_const::kBindConstantBuffer;
        desc.CPUAccessFlags      = d3d_const::kCpuAccessWrite;
        desc.MiscFlags           = 0u;
        desc.StructureByteStride = 0u;
        void* new_cb = nullptr;
        const HRESULT hr = com_dev_create_buffer(d3d_dev, &desc, nullptr, &new_cb);
        if (FAILED(hr) || new_cb == nullptr) {
            g_state.seg_fb_cb_create_failed.fetch_add(1u, std::memory_order_relaxed);
            return false;
        }
        g_state.cb_ring_buf = new_cb;
    }
    if (g_state.seg_verify_enabled && g_state.seg_verify_staging == nullptr) {
        ComBufferDesc sdesc{};
        sdesc.ByteWidth           = d3d_const::kMaxWmSliceBytes;
        sdesc.Usage               = d3d_const::kUsageStaging;
        sdesc.BindFlags           = 0u;
        sdesc.CPUAccessFlags      = d3d_const::kCpuAccessRead;
        sdesc.MiscFlags           = 0u;
        sdesc.StructureByteStride = 0u;
        void* new_staging = nullptr;
        if (SUCCEEDED(com_dev_create_buffer(d3d_dev, &sdesc, nullptr, &new_staging)) && new_staging != nullptr) {
            g_state.seg_verify_staging = new_staging;
        }
    }
    return true;
}

void verify_cb_slice_gpu_readback(
    void*          d3d_ctx,
    uint32_t       slice_byte_off,
    uint32_t       aligned_bytes,
    const uint8_t* expected_payload,
    uint32_t       payload_bytes) noexcept
{
    if (!g_state.seg_verify_enabled || g_state.seg_verify_staging == nullptr || g_state.cb_ring_buf == nullptr) {
        return;
    }
    if (aligned_bytes == 0u || aligned_bytes > d3d_const::kMaxWmSliceBytes || payload_bytes > aligned_bytes) {
        return;
    }
    ComBox box{};
    box.left   = slice_byte_off;
    box.right  = slice_byte_off + aligned_bytes;
    box.top    = 0u;
    box.bottom = 1u;
    box.front  = 0u;
    box.back   = 1u;
    com_ctx_copy_subres_region(
        d3d_ctx,
        g_state.seg_verify_staging, 0u, 0u, 0u, 0u,
        g_state.cb_ring_buf,        0u, &box);
    ComMappedSubresource mapped{};
    if (FAILED(com_ctx_map(d3d_ctx, g_state.seg_verify_staging, 0u, d3d_const::kMapRead, 0u, &mapped)) ||
        mapped.pData == nullptr) {
        return;
    }
    const auto* gpu = static_cast<const uint8_t*>(mapped.pData);
    const bool payload_ok = (std::memcmp(gpu, expected_payload, payload_bytes) == 0);
    const bool tail_ok    = is_all_zero(gpu + payload_bytes, aligned_bytes - payload_bytes);
    com_ctx_unmap(d3d_ctx, g_state.seg_verify_staging, 0u);
    if (payload_ok && tail_ok) {
        ++g_state.hot.seg_verify_ok;
    } else {
        ++g_state.hot.seg_verify_mismatch;
    }
}

bool ensure_ring_buffer(void* gfx_ctx, void* d3d_dev, void* d3d_ctx) noexcept {
    if (g_state.streaming_d3d_vb != nullptr && g_state.bound_d3d_device == d3d_dev) {
        if (g_state.bound_d3d_ctx != d3d_ctx) {
            reuse::discard(true);
            // Dynamic buffers are device-owned. Context1 must follow the active
            // 3D context, including a same-device immediate-context proxy.
            com_safe_release(g_state.ctx1_);
            g_state.cb_offsetting_checked = false;
            g_state.cb_offsetting_ok = false;
        }
        g_state.bound_d3d_ctx = d3d_ctx;
        g_state.bound_gfx_ctx = gfx_ctx;
        return true;
    }

    if (g_state.streaming_d3d_vb != nullptr && g_state.bound_d3d_device != d3d_dev) {
        g_state.device_resets.fetch_add(1u, std::memory_order_relaxed);
        release_ring_buffers(true);
    }

    ComBufferDesc desc{};
    desc.ByteWidth           = g_state.ring_capacity_bytes;
    desc.Usage               = d3d_const::kUsageDynamic;
    desc.BindFlags           = d3d_const::kBindVertexBuffer;
    desc.CPUAccessFlags      = d3d_const::kCpuAccessWrite;
    desc.MiscFlags           = 0u;
    desc.StructureByteStride = 0u;

    void* new_vb = nullptr;
    const HRESULT hr = com_dev_create_buffer(d3d_dev, &desc, nullptr, &new_vb);
    if (FAILED(hr) || new_vb == nullptr) {
        g_state.fallback_create_failed.fetch_add(1u, std::memory_order_relaxed);
        return false;
    }

    g_state.streaming_d3d_vb = new_vb;
    g_state.bound_d3d_device = d3d_dev;
    g_state.bound_d3d_ctx    = d3d_ctx;
    g_state.bound_gfx_ctx    = gfx_ctx;
    init_streaming_vb_wrapper(g_state.streaming_vb_wrapper, new_vb, g_state.ring_capacity_bytes);

    if (g_state.verify_enabled) {
        ComBufferDesc sdesc{};
        sdesc.ByteWidth           = d3d_const::kVerifyStageCap;
        sdesc.Usage               = d3d_const::kUsageStaging;
        sdesc.BindFlags           = 0u;
        sdesc.CPUAccessFlags      = d3d_const::kCpuAccessRead;
        sdesc.MiscFlags           = 0u;
        sdesc.StructureByteStride = 0u;
        void* new_staging = nullptr;
        if (SUCCEEDED(com_dev_create_buffer(d3d_dev, &sdesc, nullptr, &new_staging)) && new_staging != nullptr) {
            g_state.verify_staging_buf = new_staging;
        }
    }
    return true;
}

bool ensure_mapped(void* d3d_ctx) noexcept {
    if (g_state.is_mapped) {
        return true;
    }
    if (g_state.streaming_d3d_vb == nullptr || d3d_ctx == nullptr) {
        return false;
    }
    ComMappedSubresource mapped{};
    const HRESULT hr = com_ctx_map(
        d3d_ctx,
        g_state.streaming_d3d_vb,
        0u,
        d3d_const::kMapWriteDiscard,
        0u,
        &mapped);
    g_state.map_discard_calls.fetch_add(1u, std::memory_order_relaxed);
    if (FAILED(hr) || mapped.pData == nullptr) {
        g_state.fallback_map_failed.fetch_add(1u, std::memory_order_relaxed);
        release_ring_buffers(true);
        return false;
    }
    g_state.is_mapped    = true;
    g_state.mapped_ptr   = static_cast<uint8_t*>(mapped.pData);
    g_state.write_cursor = 0u;
    return true;
}

void verify_segment_gpu_readback(void* d3d_ctx) noexcept {
    if (!g_state.verify_enabled || g_state.verify_staging_buf == nullptr || g_state.streaming_d3d_vb == nullptr) {
        return;
    }
    for (const RecordedDraw& rec : g_state.pending_draws) {
        if (rec.byte_len == 0u || rec.byte_len > d3d_const::kVerifyStageCap) {
            continue;
        }
        ComBox box{};
        box.left   = rec.vb_offset;
        box.right  = rec.vb_offset + rec.byte_len;
        box.top    = 0u;
        box.bottom = 1u;
        box.front  = 0u;
        box.back   = 1u;
        com_ctx_copy_subres_region(
            d3d_ctx,
            g_state.verify_staging_buf, 0u, 0u, 0u, 0u,
            g_state.streaming_d3d_vb,   0u, &box);
        ComMappedSubresource mapped{};
        const HRESULT hr = com_ctx_map(
            d3d_ctx, g_state.verify_staging_buf, 0u, d3d_const::kMapRead, 0u, &mapped);
        if (FAILED(hr) || mapped.pData == nullptr) {
            continue;
        }
        const uint64_t gpu_hash = fnv1a_64(mapped.pData, rec.byte_len);
        com_ctx_unmap(d3d_ctx, g_state.verify_staging_buf, 0u);
        if (gpu_hash == rec.src_hash) {
            ++g_state.hot.verify_ok;
        } else {
            ++g_state.hot.verify_mismatch;
        }
    }
}

void verify_compact_segment_gpu_readback(void* d3d_ctx) noexcept {
    if (!g_state.verify_enabled || g_state.verify_staging_buf == nullptr || g_state.streaming_d3d_vb == nullptr) {
        return;
    }
    for (size_t i = 0u; i < g_state.compact_draws.size() && i < g_state.compact_verify_hashes.size(); ++i) {
        const CompactDraw& rec = g_state.compact_draws[i];
        if (rec.byte_len == 0u || rec.byte_len > d3d_const::kVerifyStageCap) {
            continue;
        }
        ComBox box{};
        box.left   = rec.vb_offset;
        box.right  = rec.vb_offset + rec.byte_len;
        box.top    = 0u;
        box.bottom = 1u;
        box.front  = 0u;
        box.back   = 1u;
        com_ctx_copy_subres_region(
            d3d_ctx,
            g_state.verify_staging_buf, 0u, 0u, 0u, 0u,
            g_state.streaming_d3d_vb,   0u, &box);
        ComMappedSubresource mapped{};
        if (FAILED(com_ctx_map(d3d_ctx, g_state.verify_staging_buf, 0u, d3d_const::kMapRead, 0u, &mapped)) ||
            mapped.pData == nullptr) {
            continue;
        }
        const uint64_t gpu_hash = fnv1a_64(mapped.pData, rec.byte_len);
        com_ctx_unmap(d3d_ctx, g_state.verify_staging_buf, 0u);
        if (gpu_hash == g_state.compact_verify_hashes[i]) {
            ++g_state.hot.verify_ok;
        } else {
            ++g_state.hot.verify_mismatch;
        }
    }
}

void replay_compact_segment(bool batch_state_alive) noexcept {
    void* d3d_ctx = g_state.bound_d3d_ctx;
    if (g_state.is_mapped) {
        if (d3d_ctx != nullptr && g_state.streaming_d3d_vb != nullptr) {
            com_ctx_unmap(d3d_ctx, g_state.streaming_d3d_vb, 0u);
            g_state.unmap_calls.fetch_add(1u, std::memory_order_relaxed);
        }
        g_state.is_mapped    = false;
        g_state.mapped_ptr   = nullptr;
        g_state.write_cursor = 0u;
    }
    if (g_state.cb_is_mapped) {
        if (d3d_ctx != nullptr && g_state.cb_ring_buf != nullptr) {
            com_ctx_unmap(d3d_ctx, g_state.cb_ring_buf, 0u);
            ++g_state.hot.fp_cb_direct_unmaps;
        }
        g_state.cb_is_mapped    = false;
        g_state.cb_mapped_ptr   = nullptr;
        g_state.cb_write_cursor = 0u;
    }

    if (g_state.compact_draws.empty()) {
        g_state.compact_verify_hashes.clear();
        g_state.fp_active_in_seg  = false;
        g_state.fp_last_tex_group = nullptr;
        g_state.shadow_state_valid = false;
        if (!batch_state_alive) {
            g_state.active_batch_state  = nullptr;
            g_state.compact_batch_state = nullptr;
            g_state.replay_snap.valid   = false;
        }
        publish_hot_stats();
        return;
    }

    g_state.segment_flushes.fetch_add(1u, std::memory_order_relaxed);
    verify_compact_segment_gpu_readback(d3d_ctx);

    ModuleState::ReplaySnapshot snap = g_state.replay_snap;
    using BatchLayout = mts::sdk::gen::win64_v462_9281::CPdxParticleBatchStateLayout;
    using MatLayout   = mts::sdk::gen::win64_v462_9281::CPdxParticleMatEntryLayout;

    const bool can_replay = snap.valid &&
                            (snap.gfx_ctx != nullptr) &&
                            (snap.set_topology != nullptr) &&
                            (snap.set_vb != nullptr) &&
                            (snap.set_state0 != nullptr) &&
                            (snap.set_state1 != nullptr) &&
                            (snap.set_state2 != nullptr) &&
                            (snap.set_state3 != nullptr) &&
                            (snap.set_texture != nullptr) &&
                            (snap.draw_indexed_inst != nullptr) &&
                            (snap.get_tex_by_key != nullptr) &&
                            (snap.quad_vb != nullptr) &&
                            (g_state.cb_ring_buf != nullptr) &&
                            (g_state.ctx1_ != nullptr) &&
                            (d3d_ctx != nullptr);

    if (can_replay) {
        g_state.in_replay = true;
        void* vb_arr_quad[1] = { snap.quad_vb };

        if (read_gfx_lazy_flush_flag(snap.gfx_ctx) == 0u && snap.ensure_ctx_ready != nullptr) {
            snap.ensure_ctx_ready(snap.gfx_ctx);
        }
        if (g_state.shadow_quad_dirty != 0) {
            snap.set_topology(snap.gfx_ctx, d3d_const::kTopologyTriangles);
            snap.set_vb(snap.gfx_ctx, 1u, vb_arr_quad, 0u, nullptr, nullptr);
            g_state.shadow_quad_dirty = 0;
            if (batch_state_alive && g_state.compact_batch_state != nullptr) {
                write_field_at<int32_t>(g_state.compact_batch_state, BatchLayout::kQuadDirtyOffset, 0);
            }
        }

        const uint32_t default_index_count = read_gfx_default_index_count(snap.gfx_ctx);
        if (default_index_count == 0u) {
            g_state.seg_fb_zero_index_count.fetch_add(1u, std::memory_order_relaxed);
        }

        void* prev_vs_cbs[2] = { nullptr, nullptr };
        com_ctx_vs_get_cb(d3d_ctx, d3d_const::kCbSlotParams, 2u, prev_vs_cbs);

        void* const cb_ring = g_state.cb_ring_buf;
        void* const d3d_vb  = g_state.streaming_d3d_vb;
        void* const ctx1    = g_state.ctx1_;
        const uint32_t pm_nc_const = d3d_const::kCbAlignConsts;

        bool     wm_bound      = false;
        uint32_t bound_wm_fc   = 0u;
        uint32_t bound_wm_nc   = 0u;
        bool     pm_bound      = false;
        uint32_t bound_pm_fc   = 0u;
        bool     vb_bound      = false;
        uint32_t bound_vb_off  = 0u;
        uint32_t bound_vb_str  = 0u;
        bool     tex_bound     = false;
        void*    bound_tex_ptr = nullptr;
        void*    bound_sampler = nullptr;

        for (TexCacheEntry& e : g_state.tex_cache) {
            e.valid = false;
        }

        const size_t total_draws = g_state.compact_draws.size();
        for (size_t i = 0u; i < total_draws; ++i) {
            const CompactDraw& rec = g_state.compact_draws[i];

            if (!wm_bound || bound_wm_fc != rec.wm_first_c || bound_wm_nc != rec.wm_num_c) {
                com_ctx1_vs_set_cb1(ctx1, d3d_const::kCbSlotWorldMats, 1u, &cb_ring, &rec.wm_first_c, &rec.wm_num_c);
                wm_bound    = true;
                bound_wm_fc = rec.wm_first_c;
                bound_wm_nc = rec.wm_num_c;
                ++g_state.hot.seg_cb_wm_binds;
            }

            if (g_state.shadow_last_mat_entry != rec.mat_entry) {
                const void* m = rec.mat_entry;
                snap.set_state0(snap.gfx_ctx, ptr_from_uptr(mts::sdk::read_field<MatLayout::State0ValueType>(m, MatLayout::kState0Offset)));
                snap.set_state1(snap.gfx_ctx, ptr_from_uptr(mts::sdk::read_field<MatLayout::State1ValueType>(m, MatLayout::kState1Offset)));
                snap.set_state3(snap.gfx_ctx, ptr_from_uptr(mts::sdk::read_field<MatLayout::State3ValueType>(m, MatLayout::kState3Offset)));
                snap.set_state2(snap.gfx_ctx, ptr_from_uptr(mts::sdk::read_field<MatLayout::State2ValueType>(m, MatLayout::kState2Offset)));
                g_state.shadow_last_mat_entry = rec.mat_entry;
                if (batch_state_alive && g_state.compact_batch_state != nullptr) {
                    write_field_at<std::uintptr_t>(
                        g_state.compact_batch_state, BatchLayout::kLastMatEntryOffset, reinterpret_cast<std::uintptr_t>(m));
                }
            }

            if (!vb_bound || bound_vb_off != rec.vb_offset || bound_vb_str != rec.vert_stride) {
                com_ctx_ia_set_vb(d3d_ctx, 1u, 1u, &d3d_vb, &rec.vert_stride, &rec.vb_offset);
                vb_bound     = true;
                bound_vb_off = rec.vb_offset;
                bound_vb_str = rec.vert_stride;
                ++g_state.hot.seg_vb_binds;
            } else {
                ++g_state.hot.seg_vb_binds_skipped;
            }

            // 64-slot direct-mapped synchronous texture cache (handles A/B/C/D bucket cycling).
            const size_t tslot = static_cast<size_t>((reinterpret_cast<uintptr_t>(rec.tex_mgr) >> 4) ^
                                                     (static_cast<uint32_t>(rec.tex_key) * 2654435761u)) &
                                 (kTexCacheSlots - 1u);
            TexCacheEntry& te = g_state.tex_cache[tslot];
            void* tex_ptr = nullptr;
            if (te.valid && te.tex_mgr == rec.tex_mgr && te.tex_key == rec.tex_key && te.tex_ptr != nullptr) {
                tex_ptr = te.tex_ptr;
                ++g_state.hot.fp_tex_cache_hits;
                ++g_state.hot.seg_tex_lookups_skipped;
            } else {
                tex_ptr = snap.get_tex_by_key(rec.tex_mgr, rec.tex_key);
                ++g_state.hot.fp_tex_cache_misses;
                ++g_state.hot.seg_tex_lookups;
                if (tex_ptr != nullptr) {
                    te.tex_mgr = rec.tex_mgr;
                    te.tex_key = rec.tex_key;
                    te.tex_ptr = tex_ptr;
                    te.valid   = true;
                }
            }

            void* sampler = ptr_from_uptr(mts::sdk::read_field<MatLayout::SamplerValueType>(
                rec.mat_entry, MatLayout::kSamplerOffset));
            if (!tex_bound || bound_tex_ptr != tex_ptr || bound_sampler != sampler) {
                void* tex_arr[1] = { tex_ptr };
                snap.set_texture(snap.gfx_ctx, 1u, tex_arr, 1u, 0u, sampler);
                tex_bound     = true;
                bound_tex_ptr = tex_ptr;
                bound_sampler = sampler;
                ++g_state.hot.seg_tex_binds;
            } else {
                ++g_state.hot.seg_tex_binds_skipped;
            }

            if (!pm_bound || bound_pm_fc != rec.pm_first_c) {
                com_ctx1_vs_set_cb1(ctx1, d3d_const::kCbSlotParams, 1u, &cb_ring, &rec.pm_first_c, &pm_nc_const);
                pm_bound    = true;
                bound_pm_fc = rec.pm_first_c;
                ++g_state.hot.seg_cb_param_binds;
            }

            if (g_state.seg_verify_enabled && ((i == 0u) || (i + 1u == total_draws) || ((i & 63u) == 0u))) {
                void* chk_buf[2] = {};
                uint32_t chk_fc[2] = {};
                uint32_t chk_nc[2] = {};
                com_ctx1_vs_get_cb1(ctx1, d3d_const::kCbSlotParams, 2u, chk_buf, chk_fc, chk_nc);
                const bool ok_pm = (chk_buf[0] == cb_ring) && (chk_fc[0] == rec.pm_first_c) && (chk_nc[0] == pm_nc_const);
                const bool ok_wm = (chk_buf[1] == cb_ring) && (chk_fc[1] == rec.wm_first_c) && (chk_nc[1] == rec.wm_num_c);
                com_safe_release(chk_buf[0]);
                com_safe_release(chk_buf[1]);
                if (ok_pm && ok_wm) {
                    ++g_state.hot.seg_verify_ok;
                } else {
                    ++g_state.hot.seg_verify_mismatch;
                }
            }

            if (default_index_count > 0u) {
                com_ctx_draw_idx_inst(d3d_ctx, default_index_count, rec.inst_count, 0u, 0, 0u);
                ++g_state.hot.seg_direct_draws;
            } else {
                snap.draw_indexed_inst(snap.gfx_ctx, 0u, rec.inst_count);
            }
            ++g_state.hot.draws_replayed;
            ++g_state.hot.fp_compact_draws;
            g_state.hot.instances_replayed += rec.inst_count;
        }

        com_ctx_vs_set_cb(d3d_ctx, d3d_const::kCbSlotParams, 2u, prev_vs_cbs);
        if (g_state.seg_verify_enabled) {
            void* rest_cbs[2] = {};
            com_ctx_vs_get_cb(d3d_ctx, d3d_const::kCbSlotParams, 2u, rest_cbs);
            const bool ok_rest = (rest_cbs[0] == prev_vs_cbs[0]) && (rest_cbs[1] == prev_vs_cbs[1]);
            com_safe_release(rest_cbs[0]);
            com_safe_release(rest_cbs[1]);
            if (ok_rest) {
                ++g_state.hot.seg_verify_ok;
            } else {
                ++g_state.hot.seg_verify_mismatch;
            }
        }
        com_safe_release(prev_vs_cbs[0]);
        com_safe_release(prev_vs_cbs[1]);

        if (batch_state_alive && g_state.active_batch_state != nullptr) {
            write_field_at<uint32_t>(g_state.active_batch_state, BatchLayout::kVbOffsetOffset, 0u);
        }
        g_state.in_replay = false;
    } else {
        const uint64_t dropped = static_cast<uint64_t>(g_state.compact_draws.size());
        g_state.replay_aborted_segments.fetch_add(1u, std::memory_order_relaxed);
        g_state.replay_dropped_draws.fetch_add(dropped, std::memory_order_relaxed);
        g_state.circuit_broken = true;
        g_state.circuit_broken_atomic.store(true, std::memory_order_release);
    }

    g_state.compact_draws.clear();
    g_state.compact_verify_hashes.clear();
    g_state.fp_active_in_seg   = false;
    g_state.fp_last_tex_group  = nullptr;
    reset_fp_caches();
    g_state.replay_snap.valid  = false;
    g_state.shadow_state_valid = false;
    if (!batch_state_alive) {
        g_state.active_batch_state  = nullptr;
        g_state.compact_batch_state = nullptr;
    }
    publish_hot_stats();
}

void replay_segment(bool batch_state_alive) noexcept {
    if (g_state.fp_active_in_seg || !g_state.compact_draws.empty() || g_state.cb_is_mapped) {
        replay_compact_segment(batch_state_alive);
        return;
    }
    const bool had_work = g_state.is_mapped || !g_state.pending_draws.empty();
    if (!had_work) {
        if (!batch_state_alive) {
            g_state.active_batch_state = nullptr;
            g_state.shadow_state_valid = false;
            g_state.replay_snap.valid  = false;
        }
        publish_hot_stats();
        return;
    }

    void* d3d_ctx = g_state.bound_d3d_ctx;
    if (g_state.is_mapped) {
        if (d3d_ctx != nullptr && g_state.streaming_d3d_vb != nullptr) {
            com_ctx_unmap(d3d_ctx, g_state.streaming_d3d_vb, 0u);
            g_state.unmap_calls.fetch_add(1u, std::memory_order_relaxed);
        }
        g_state.is_mapped    = false;
        g_state.mapped_ptr   = nullptr;
        g_state.write_cursor = 0u;
    }

    if (g_state.pending_draws.empty()) {
        g_state.wm_arena.clear();
        if (!batch_state_alive) {
            g_state.active_batch_state = nullptr;
            g_state.shadow_state_valid = false;
            g_state.replay_snap.valid  = false;
        }
        publish_hot_stats();
        return;
    }

    g_state.segment_flushes.fetch_add(1u, std::memory_order_relaxed);
    verify_segment_gpu_readback(d3d_ctx);

    ModuleState::ReplaySnapshot snap = g_state.replay_snap;
    // Refresh SetCB live right before replay for seamless composition with opt_mesh_dyn_cb;
    // keep cached snap.set_cb if live slot is unexpectedly null so queued draws are never dropped.
    if (g_state.bindings.slot_set_cb != nullptr) {
        if (void* live_cb = load_slot_ptr(g_state.bindings.slot_set_cb); live_cb != nullptr) {
            snap.set_cb = reinterpret_cast<PfnSetCB>(live_cb);
        }
    }

    using BatchLayout = mts::sdk::gen::win64_v462_9281::CPdxParticleBatchStateLayout;
    using MatLayout   = mts::sdk::gen::win64_v462_9281::CPdxParticleMatEntryLayout;

    const bool can_replay = snap.valid &&
                            (snap.gfx_ctx != nullptr) &&
                            (snap.set_topology != nullptr) &&
                            (snap.set_vb != nullptr) &&
                            (snap.set_state0 != nullptr) &&
                            (snap.set_state1 != nullptr) &&
                            (snap.set_state2 != nullptr) &&
                            (snap.set_state3 != nullptr) &&
                            (snap.set_texture != nullptr) &&
                            (snap.update_cb != nullptr) &&
                            (snap.set_cb != nullptr) &&
                            (snap.draw_indexed_inst != nullptr) &&
                            (snap.get_tex_by_key != nullptr) &&
                            (snap.cb_world != nullptr) &&
                            (snap.cb_param != nullptr) &&
                            (snap.quad_vb != nullptr);

    if (can_replay) {
        g_state.in_replay = true;
        void* vb_arr_inst[1] = { g_state.streaming_vb_wrapper };
        void* vb_arr_quad[1] = { snap.quad_vb };

        const bool use_seg_cb = g_state.seg_submit_enabled &&
                                (d3d_ctx != nullptr) &&
                                ensure_cb_ring_ready(g_state.bound_d3d_device, d3d_ctx);

        if (use_seg_cb) {
            using MatLayoutRef = mts::sdk::gen::win64_v462_9281::CPdxParticleMatEntryLayout;
            // Ensure engine lazy graphics state is flushed ONCE before issuing direct COM calls.
            if (read_gfx_lazy_flush_flag(snap.gfx_ctx) == 0u && snap.ensure_ctx_ready != nullptr) {
                snap.ensure_ctx_ready(snap.gfx_ctx);
            }

            // Ensure quad VB & topology are bound before reading/using default_index_count.
            if (g_state.shadow_quad_dirty != 0) {
                snap.set_topology(snap.gfx_ctx, d3d_const::kTopologyTriangles);
                snap.set_vb(snap.gfx_ctx, 1u, vb_arr_quad, 0u, nullptr, nullptr);
                g_state.shadow_quad_dirty = 0;
                if (batch_state_alive && g_state.pending_draws[0].batch_state != nullptr) {
                    write_field_at<int32_t>(g_state.pending_draws[0].batch_state, BatchLayout::kQuadDirtyOffset, 0);
                }
            }

            const uint32_t default_index_count = read_gfx_default_index_count(snap.gfx_ctx);
            if (default_index_count == 0u) {
                g_state.seg_fb_zero_index_count.fetch_add(1u, std::memory_order_relaxed);
            }

            // Save caller VS CB slots 2 & 3 (restored cleanly on exit, exact AddRef/Release balance).
            void* prev_vs_cbs[2] = { nullptr, nullptr };
            com_ctx_vs_get_cb(d3d_ctx, d3d_const::kCbSlotParams, 2u, prev_vs_cbs);

            void* const cb_ring = g_state.cb_ring_buf;
            void* const d3d_vb  = g_state.streaming_d3d_vb;
            void* const ctx1    = g_state.ctx1_;
            const size_t total_draws = g_state.pending_draws.size();

            size_t sub_start = 0u;
            bool fallback_to_legacy_tail = false;

            while (sub_start < total_draws) {
                // Phase 1: plan 256B-aligned CB ring slices for [sub_start, sub_end)
                g_state.cb_plans.clear();
                uint32_t cb_cursor = 0u;
                bool     has_prev_wm = false;
                uint32_t prev_wm_off = 0u;
                uint32_t prev_wm_cnt = 0u;
                uint32_t prev_wm_byte_off = 0u;
                uint32_t prev_wm_fc = 0u;
                uint32_t prev_wm_nc = 0u;

                bool     has_prev_pm = false;
                float    prev_pm[6] = {};
                uint32_t prev_pm_byte_off = 0u;
                uint32_t prev_pm_fc = 0u;

                size_t sub_end = sub_start;
                while (sub_end < total_draws) {
                    const RecordedDraw& rec = g_state.pending_draws[sub_end];
                    const uint32_t wm_cnt = rec.wm_own_count;
                    const uint32_t wm_payload_b = wm_cnt * d3d_const::kMatBytes;
                    const uint32_t wm_aligned_b = align_up_u32(wm_payload_b, d3d_const::kCbAlignBytes);

                    const bool wm_same = has_prev_wm &&
                                         (wm_cnt == prev_wm_cnt) &&
                                         ((rec.wm_offset == prev_wm_off) ||
                                          (std::memcmp(
                                               g_state.wm_arena.data() + rec.wm_offset,
                                               g_state.wm_arena.data() + prev_wm_off,
                                               wm_payload_b) == 0));

                    const bool pm_same = has_prev_pm &&
                                         (std::memcmp(rec.params, prev_pm, d3d_const::kParamBytes) == 0);

                    const uint32_t need_wm = wm_same ? 0u : wm_aligned_b;
                    const uint32_t need_pm = pm_same ? 0u : d3d_const::kCbAlignBytes;
                    if (need_wm > g_state.cb_ring_cap_bytes ||
                        need_pm > g_state.cb_ring_cap_bytes - need_wm ||
                        (need_wm + need_pm) > g_state.cb_ring_cap_bytes - cb_cursor) {
                        break;
                    }

                    CbSlicePlan plan{};
                    if (wm_same) {
                        plan.wm_byte_off  = prev_wm_byte_off;
                        plan.wm_first_c   = prev_wm_fc;
                        plan.wm_num_c     = prev_wm_nc;
                        plan.wm_payload_b = wm_payload_b;
                        plan.wm_aligned_b = wm_aligned_b;
                        plan.wm_new       = false;
                        ++g_state.hot.seg_cb_wm_reused;
                    } else {
                        plan.wm_byte_off  = cb_cursor;
                        plan.wm_first_c   = cb_cursor / 16u;
                        plan.wm_num_c     = wm_aligned_b / 16u;
                        plan.wm_payload_b = wm_payload_b;
                        plan.wm_aligned_b = wm_aligned_b;
                        plan.wm_new       = true;
                        cb_cursor        += wm_aligned_b;
                        has_prev_wm       = true;
                        prev_wm_off       = rec.wm_offset;
                        prev_wm_cnt       = wm_cnt;
                        prev_wm_byte_off  = plan.wm_byte_off;
                        prev_wm_fc        = plan.wm_first_c;
                        prev_wm_nc        = plan.wm_num_c;
                        ++g_state.hot.seg_cb_wm_slices;
                    }

                    if (pm_same) {
                        plan.pm_byte_off = prev_pm_byte_off;
                        plan.pm_first_c  = prev_pm_fc;
                        plan.pm_new      = false;
                        ++g_state.hot.seg_cb_param_reused;
                    } else {
                        plan.pm_byte_off = cb_cursor;
                        plan.pm_first_c  = cb_cursor / 16u;
                        plan.pm_new      = true;
                        cb_cursor       += d3d_const::kCbAlignBytes;
                        has_prev_pm      = true;
                        std::memcpy(prev_pm, rec.params, d3d_const::kParamBytes);
                        prev_pm_byte_off = plan.pm_byte_off;
                        prev_pm_fc       = plan.pm_first_c;
                        ++g_state.hot.seg_cb_param_slices;
                    }

                    g_state.cb_plans.push_back(plan);
                    ++sub_end;
                }

                // Single Map(WRITE_DISCARD) -> copy all unique wm + param slices -> single Unmap
                ComMappedSubresource cb_mapped{};
                const HRESULT mhr = com_ctx_map(
                    d3d_ctx, cb_ring, 0u, d3d_const::kMapWriteDiscard, 0u, &cb_mapped);
                ++g_state.hot.seg_cb_map_discard;
                if (FAILED(mhr) || cb_mapped.pData == nullptr || sub_end == sub_start) {
                    if (SUCCEEDED(mhr) && cb_mapped.pData != nullptr) {
                        com_ctx_unmap(d3d_ctx, cb_ring, 0u);
                        ++g_state.hot.seg_cb_unmap;
                    }
                    g_state.seg_fb_cb_map_failed.fetch_add(1u, std::memory_order_relaxed);
                    fallback_to_legacy_tail = true;
                    break;
                }

                auto* cb_dst = static_cast<uint8_t*>(cb_mapped.pData);
                for (size_t k = 0u; k < g_state.cb_plans.size(); ++k) {
                    const CbSlicePlan& plan = g_state.cb_plans[k];
                    const RecordedDraw& rec = g_state.pending_draws[sub_start + k];
                    if (plan.wm_new) {
                        const float* wm_f = g_state.wm_arena.data() + rec.wm_offset;
                        const auto* src = reinterpret_cast<const uint8_t*>(wm_f);
                        std::memcpy(cb_dst + plan.wm_byte_off, src, plan.wm_payload_b);
                        if (plan.wm_aligned_b > plan.wm_payload_b) {
                            std::memset(cb_dst + plan.wm_byte_off + plan.wm_payload_b, 0,
                                        plan.wm_aligned_b - plan.wm_payload_b);
                        }
                    }
                    if (plan.pm_new) {
                        std::memcpy(cb_dst + plan.pm_byte_off, rec.params, d3d_const::kParamBytes);
                        std::memset(cb_dst + plan.pm_byte_off + d3d_const::kParamBytes, 0,
                                    d3d_const::kCbAlignBytes - d3d_const::kParamBytes);
                    }
                }
                com_ctx_unmap(d3d_ctx, cb_ring, 0u);
                ++g_state.hot.seg_cb_unmap;
                ++g_state.hot.seg_cb_subsegments;

                // Phase 2: replay [sub_start, sub_end) in exact original draw order
                bool     wm_bound       = false;
                uint32_t bound_wm_fc    = 0u;
                uint32_t bound_wm_nc    = 0u;
                bool     pm_bound       = false;
                uint32_t bound_pm_fc    = 0u;
                bool     vb_bound       = false;
                uint32_t bound_vb_off   = 0u;
                uint32_t bound_vb_str   = 0u;
                bool     tex_key_cached = false;
                void*    cached_tex_mgr = nullptr;
                int32_t  cached_tex_key = 0;
                void*    cached_tex_ptr = nullptr;
                bool     tex_bound      = false;
                void*    bound_tex_ptr  = nullptr;
                void*    bound_sampler  = nullptr;

                const uint32_t pm_nc_const = d3d_const::kCbAlignConsts;

                for (size_t k = 0u; k < g_state.cb_plans.size(); ++k) {
                    const size_t draw_idx   = sub_start + k;
                    const CbSlicePlan& plan = g_state.cb_plans[k];
                    const RecordedDraw& rec = g_state.pending_draws[draw_idx];

                    if (g_state.seg_verify_enabled) {
                        const bool sample = (k == 0u) || (k + 1u == g_state.cb_plans.size()) || ((k & 63u) == 0u);
                        if (sample) {
                            if (plan.wm_new) {
                                const float* wm_f = g_state.wm_arena.data() + rec.wm_offset;
                                verify_cb_slice_gpu_readback(
                                    d3d_ctx, plan.wm_byte_off, plan.wm_aligned_b,
                                    reinterpret_cast<const uint8_t*>(wm_f),
                                    plan.wm_payload_b);
                            }
                            if (plan.pm_new) {
                                verify_cb_slice_gpu_readback(
                                    d3d_ctx, plan.pm_byte_off, d3d_const::kCbAlignBytes,
                                    reinterpret_cast<const uint8_t*>(rec.params),
                                    d3d_const::kParamBytes);
                            }
                        }
                    }

                    if (!wm_bound || bound_wm_fc != plan.wm_first_c || bound_wm_nc != plan.wm_num_c) {
                        com_ctx1_vs_set_cb1(
                            ctx1, d3d_const::kCbSlotWorldMats, 1u, &cb_ring, &plan.wm_first_c, &plan.wm_num_c);
                        wm_bound    = true;
                        bound_wm_fc = plan.wm_first_c;
                        bound_wm_nc = plan.wm_num_c;
                        ++g_state.hot.seg_cb_wm_binds;
                    }

                    if (g_state.shadow_last_mat_entry != rec.mat_entry) {
                        const void* m = rec.mat_entry;
                        void* s0 = ptr_from_uptr(mts::sdk::read_field<MatLayoutRef::State0ValueType>(m, MatLayoutRef::kState0Offset));
                        void* s1 = ptr_from_uptr(mts::sdk::read_field<MatLayoutRef::State1ValueType>(m, MatLayoutRef::kState1Offset));
                        void* s2 = ptr_from_uptr(mts::sdk::read_field<MatLayoutRef::State2ValueType>(m, MatLayoutRef::kState2Offset));
                        void* s3 = ptr_from_uptr(mts::sdk::read_field<MatLayoutRef::State3ValueType>(m, MatLayoutRef::kState3Offset));
                        snap.set_state0(snap.gfx_ctx, s0);
                        snap.set_state1(snap.gfx_ctx, s1);
                        snap.set_state3(snap.gfx_ctx, s3);
                        snap.set_state2(snap.gfx_ctx, s2);
                        g_state.shadow_last_mat_entry = rec.mat_entry;
                        if (batch_state_alive && rec.batch_state != nullptr) {
                            write_field_at<std::uintptr_t>(
                                rec.batch_state, BatchLayout::kLastMatEntryOffset, reinterpret_cast<std::uintptr_t>(m));
                        }
                    }

                    if (!vb_bound || bound_vb_off != rec.vb_offset || bound_vb_str != rec.vert_stride) {
                        com_ctx_ia_set_vb(d3d_ctx, 1u, 1u, &d3d_vb, &rec.vert_stride, &rec.vb_offset);
                        vb_bound     = true;
                        bound_vb_off = rec.vb_offset;
                        bound_vb_str = rec.vert_stride;
                        ++g_state.hot.seg_vb_binds;
                    } else {
                        ++g_state.hot.seg_vb_binds_skipped;
                    }

                    void* tex_ptr = nullptr;
                    if (tex_key_cached && cached_tex_mgr == rec.tex_mgr && cached_tex_key == rec.tex_key && cached_tex_ptr != nullptr) {
                        tex_ptr = cached_tex_ptr;
                        ++g_state.hot.seg_tex_lookups_skipped;
                    } else {
                        tex_ptr = snap.get_tex_by_key(rec.tex_mgr, rec.tex_key);
                        ++g_state.hot.seg_tex_lookups;
                        tex_key_cached = (tex_ptr != nullptr);
                        cached_tex_mgr = rec.tex_mgr;
                        cached_tex_key = rec.tex_key;
                        cached_tex_ptr = tex_ptr;
                    }

                    void* sampler = ptr_from_uptr(mts::sdk::read_field<MatLayoutRef::SamplerValueType>(
                        rec.mat_entry, MatLayoutRef::kSamplerOffset));
                    if (!tex_bound || bound_tex_ptr != tex_ptr || bound_sampler != sampler) {
                        void* tex_arr[1] = { tex_ptr };
                        snap.set_texture(snap.gfx_ctx, 1u, tex_arr, 1u, 0u, sampler);
                        tex_bound     = true;
                        bound_tex_ptr = tex_ptr;
                        bound_sampler = sampler;
                        ++g_state.hot.seg_tex_binds;
                    } else {
                        ++g_state.hot.seg_tex_binds_skipped;
                    }

                    if (!pm_bound || bound_pm_fc != plan.pm_first_c) {
                        com_ctx1_vs_set_cb1(
                            ctx1, d3d_const::kCbSlotParams, 1u, &cb_ring, &plan.pm_first_c, &pm_nc_const);
                        pm_bound    = true;
                        bound_pm_fc = plan.pm_first_c;
                        ++g_state.hot.seg_cb_param_binds;
                    }

                    if (g_state.seg_verify_enabled && ((draw_idx == 0u) || (draw_idx + 1u == total_draws) || ((draw_idx & 63u) == 0u))) {
                        void* chk_buf[2] = {};
                        uint32_t chk_fc[2] = {};
                        uint32_t chk_nc[2] = {};
                        com_ctx1_vs_get_cb1(ctx1, d3d_const::kCbSlotParams, 2u, chk_buf, chk_fc, chk_nc);
                        const bool ok_pm = (chk_buf[0] == cb_ring) && (chk_fc[0] == plan.pm_first_c) && (chk_nc[0] == pm_nc_const);
                        const bool ok_wm = (chk_buf[1] == cb_ring) && (chk_fc[1] == plan.wm_first_c) && (chk_nc[1] == plan.wm_num_c);
                        com_safe_release(chk_buf[0]);
                        com_safe_release(chk_buf[1]);
                        if (ok_pm && ok_wm) {
                            ++g_state.hot.seg_verify_ok;
                        } else {
                            ++g_state.hot.seg_verify_mismatch;
                        }
                    }

                    if (default_index_count > 0u) {
                        com_ctx_draw_idx_inst(d3d_ctx, default_index_count, rec.inst_count, 0u, 0, 0u);
                        ++g_state.hot.seg_direct_draws;
                    } else {
                        snap.draw_indexed_inst(snap.gfx_ctx, 0u, rec.inst_count);
                    }
                    ++g_state.hot.draws_replayed;
                    g_state.hot.instances_replayed += rec.inst_count;
                }

                sub_start = sub_end;
            }

            // Restore caller VS CB slots 2 & 3 unconditionally (exact AddRef/Release balance).
            com_ctx_vs_set_cb(d3d_ctx, d3d_const::kCbSlotParams, 2u, prev_vs_cbs);
            if (g_state.seg_verify_enabled) {
                void* rest_cbs[2] = {};
                com_ctx_vs_get_cb(d3d_ctx, d3d_const::kCbSlotParams, 2u, rest_cbs);
                const bool ok_rest = (rest_cbs[0] == prev_vs_cbs[0]) && (rest_cbs[1] == prev_vs_cbs[1]);
                com_safe_release(rest_cbs[0]);
                com_safe_release(rest_cbs[1]);
                if (ok_rest) {
                    ++g_state.hot.seg_verify_ok;
                } else {
                    ++g_state.hot.seg_verify_mismatch;
                }
            }
            com_safe_release(prev_vs_cbs[0]);
            com_safe_release(prev_vs_cbs[1]);

            if (fallback_to_legacy_tail) {
                for (size_t i = sub_start; i < total_draws; ++i) {
                    const RecordedDraw& rec = g_state.pending_draws[i];
                    if (rec.wm_own_count > 0u) {
                        const int32_t wm_floats = static_cast<int32_t>(rec.wm_own_count * d3d_const::kMatFloats);
                        snap.update_cb(snap.gfx_ctx, snap.cb_world, g_state.wm_arena.data() + rec.wm_offset, wm_floats);
                        snap.set_cb(snap.gfx_ctx, snap.cb_world, d3d_const::kStageMaskVS, d3d_const::kCbSlotWorldMats, d3d_const::kCbRegWorldMats, wm_floats);
                    }
                    if (g_state.shadow_last_mat_entry != rec.mat_entry) {
                        const void* m = rec.mat_entry;
                        snap.set_state0(snap.gfx_ctx, ptr_from_uptr(mts::sdk::read_field<MatLayoutRef::State0ValueType>(m, MatLayoutRef::kState0Offset)));
                        snap.set_state1(snap.gfx_ctx, ptr_from_uptr(mts::sdk::read_field<MatLayoutRef::State1ValueType>(m, MatLayoutRef::kState1Offset)));
                        snap.set_state3(snap.gfx_ctx, ptr_from_uptr(mts::sdk::read_field<MatLayoutRef::State3ValueType>(m, MatLayoutRef::kState3Offset)));
                        snap.set_state2(snap.gfx_ctx, ptr_from_uptr(mts::sdk::read_field<MatLayoutRef::State2ValueType>(m, MatLayoutRef::kState2Offset)));
                        g_state.shadow_last_mat_entry = rec.mat_entry;
                        if (batch_state_alive && rec.batch_state != nullptr) {
                            write_field_at<std::uintptr_t>(rec.batch_state, BatchLayout::kLastMatEntryOffset, reinterpret_cast<std::uintptr_t>(m));
                        }
                    }
                    const uint32_t vb_off = rec.vb_offset;
                    const uint32_t vb_str = rec.vert_stride;
                    snap.set_vb(snap.gfx_ctx, 1u, vb_arr_inst, 1u, &vb_off, &vb_str);
                    void* tex_ptr = snap.get_tex_by_key(rec.tex_mgr, rec.tex_key);
                    void* sampler = ptr_from_uptr(mts::sdk::read_field<MatLayoutRef::SamplerValueType>(rec.mat_entry, MatLayoutRef::kSamplerOffset));
                    void* tex_arr[1] = { tex_ptr };
                    snap.set_texture(snap.gfx_ctx, 1u, tex_arr, 1u, 0u, sampler);
                    snap.update_cb(snap.gfx_ctx, snap.cb_param, rec.params, -1);
                    snap.set_cb(snap.gfx_ctx, snap.cb_param, d3d_const::kStageMaskVS, d3d_const::kCbSlotParams, d3d_const::kCbRegParams, -1);
                    snap.draw_indexed_inst(snap.gfx_ctx, 0u, rec.inst_count);
                    ++g_state.hot.draws_replayed;
                    g_state.hot.instances_replayed += rec.inst_count;
                }
            }
        } else {
            for (const RecordedDraw& rec : g_state.pending_draws) {
                if (rec.wm_count > 0u) {
                    if (g_state.shadow_quad_dirty != 0) {
                        snap.set_topology(snap.gfx_ctx, d3d_const::kTopologyTriangles);
                        snap.set_vb(snap.gfx_ctx, 1u, vb_arr_quad, 0u, nullptr, nullptr);
                        g_state.shadow_quad_dirty = 0;
                        if (batch_state_alive && rec.batch_state != nullptr) {
                            write_field_at<int32_t>(rec.batch_state, BatchLayout::kQuadDirtyOffset, 0);
                        }
                    }
                    const int32_t wm_floats = static_cast<int32_t>(rec.wm_count * d3d_const::kMatFloats);
                    const float* wm_ptr = g_state.wm_arena.data() + rec.wm_offset;
                    snap.update_cb(snap.gfx_ctx, snap.cb_world, wm_ptr, wm_floats);
                    snap.set_cb(snap.gfx_ctx, snap.cb_world, d3d_const::kStageMaskVS, d3d_const::kCbSlotWorldMats, d3d_const::kCbRegWorldMats, wm_floats);
                }

                if (g_state.shadow_last_mat_entry != rec.mat_entry) {
                    const void* m = rec.mat_entry;
                    void* s0 = ptr_from_uptr(mts::sdk::read_field<MatLayout::State0ValueType>(m, MatLayout::kState0Offset));
                    void* s1 = ptr_from_uptr(mts::sdk::read_field<MatLayout::State1ValueType>(m, MatLayout::kState1Offset));
                    void* s2 = ptr_from_uptr(mts::sdk::read_field<MatLayout::State2ValueType>(m, MatLayout::kState2Offset));
                    void* s3 = ptr_from_uptr(mts::sdk::read_field<MatLayout::State3ValueType>(m, MatLayout::kState3Offset));
                    snap.set_state0(snap.gfx_ctx, s0);
                    snap.set_state1(snap.gfx_ctx, s1);
                    // Preserve exact vanilla setter ordering: state3 before state2 (0x01c4af6f..0x01c4af83)
                    snap.set_state3(snap.gfx_ctx, s3);
                    snap.set_state2(snap.gfx_ctx, s2);
                    g_state.shadow_last_mat_entry = rec.mat_entry;
                    if (batch_state_alive && rec.batch_state != nullptr) {
                        write_field_at<std::uintptr_t>(
                            rec.batch_state, BatchLayout::kLastMatEntryOffset, reinterpret_cast<std::uintptr_t>(m));
                    }
                }

                const uint32_t vb_off = rec.vb_offset;
                const uint32_t vb_str = rec.vert_stride;
                snap.set_vb(snap.gfx_ctx, 1u, vb_arr_inst, 1u, &vb_off, &vb_str);

                void* tex_ptr = snap.get_tex_by_key(rec.tex_mgr, rec.tex_key);
                void* sampler = ptr_from_uptr(mts::sdk::read_field<MatLayout::SamplerValueType>(
                    rec.mat_entry, MatLayout::kSamplerOffset));
                void* tex_arr[1] = { tex_ptr };
                snap.set_texture(snap.gfx_ctx, 1u, tex_arr, 1u, 0u, sampler);

                snap.update_cb(snap.gfx_ctx, snap.cb_param, rec.params, -1);
                snap.set_cb(snap.gfx_ctx, snap.cb_param, d3d_const::kStageMaskVS, d3d_const::kCbSlotParams, d3d_const::kCbRegParams, -1);

                snap.draw_indexed_inst(snap.gfx_ctx, 0u, rec.inst_count);
                ++g_state.hot.draws_replayed;
                g_state.hot.instances_replayed += rec.inst_count;
            }
        }

        // Only write back vb_offset=0 when RenderParticles stack frame is guaranteed live.
        if (batch_state_alive && g_state.active_batch_state != nullptr) {
            write_field_at<uint32_t>(g_state.active_batch_state, BatchLayout::kVbOffsetOffset, 0u);
        }
        g_state.in_replay = false;
    } else {
        // Never silently swallow queued draws: account explicitly and trip circuit breaker.
        const uint64_t dropped = static_cast<uint64_t>(g_state.pending_draws.size());
        g_state.replay_aborted_segments.fetch_add(1u, std::memory_order_relaxed);
        g_state.replay_dropped_draws.fetch_add(dropped, std::memory_order_relaxed);
        g_state.circuit_broken = true;
        g_state.circuit_broken_atomic.store(true, std::memory_order_release);
    }

    g_state.pending_draws.clear();
    g_state.wm_arena.clear();
    g_state.cb_plans.clear();
    g_state.last_wm_arena_valid = false;
    g_state.replay_snap.valid   = false;
    if (!batch_state_alive) {
        g_state.active_batch_state = nullptr;
        g_state.shadow_state_valid = false;
    }
    publish_hot_stats();
}

enum class FlushReason {
    Rollover,
    BarrierDirect,
    BarrierRibbon,
    ScopeExit,
    FallbackDrain
};

void flush_pending_segment(FlushReason reason, bool batch_state_alive) noexcept {
    gather::end();
    if (reuse::state.dry_capturing || reuse::state.partial_packing) {
        if (reason == FlushReason::Rollover) ++reuse::state.spills;
        if (reason == FlushReason::BarrierRibbon || reason == FlushReason::BarrierDirect) ++reuse::state.barriers;
        if (reuse::state.dry_capturing) reuse::state.dry_aborted = true;
        if (reuse::state.partial_packing) reuse::state.partial_aborted = true;
        void* d3d_ctx = g_state.bound_d3d_ctx;
        if (g_state.is_mapped) {
            if (d3d_ctx != nullptr && g_state.streaming_d3d_vb != nullptr) {
                com_ctx_unmap(d3d_ctx, g_state.streaming_d3d_vb, 0u);
                g_state.unmap_calls.fetch_add(1u, std::memory_order_relaxed);
            }
            g_state.is_mapped    = false;
            g_state.mapped_ptr   = nullptr;
            g_state.write_cursor = 0u;
        }
        if (g_state.cb_is_mapped) {
            if (d3d_ctx != nullptr && g_state.cb_ring_buf != nullptr) {
                com_ctx_unmap(d3d_ctx, g_state.cb_ring_buf, 0u);
                ++g_state.hot.fp_cb_direct_unmaps;
            }
            g_state.cb_is_mapped    = false;
            g_state.cb_mapped_ptr   = nullptr;
            g_state.cb_write_cursor = 0u;
        }
        g_state.compact_draws.clear();
        g_state.compact_verify_hashes.clear();
        g_state.pending_draws.clear();
        g_state.wm_arena.clear();
        g_state.cb_plans.clear();
        g_state.fp_active_in_seg   = false;
        g_state.fp_last_tex_group  = nullptr;
        g_state.shadow_state_valid = false;
        g_state.replay_snap.valid  = false;
        reset_fp_caches();
        return;
    }
    if (reuse::state.recording && reason != FlushReason::ScopeExit) {
        if (reason == FlushReason::Rollover) ++reuse::state.spills;
        if (reason == FlushReason::BarrierRibbon || reason == FlushReason::BarrierDirect) ++reuse::state.barriers;
        reuse::reject();
    }
    if (!g_state.is_mapped && !g_state.cb_is_mapped &&
        g_state.pending_draws.empty() && g_state.compact_draws.empty()) {
        if (!batch_state_alive) {
            g_state.active_batch_state  = nullptr;
            g_state.compact_batch_state = nullptr;
            g_state.shadow_state_valid  = false;
            g_state.replay_snap.valid   = false;
            g_state.fp_scope_valid      = false;
        }
        publish_hot_stats();
        return;
    }
    switch (reason) {
        case FlushReason::Rollover:
            g_state.rollover_flushes.fetch_add(1u, std::memory_order_relaxed);
            break;
        case FlushReason::BarrierDirect:
            g_state.barrier_direct_flushes.fetch_add(1u, std::memory_order_relaxed);
            break;
        case FlushReason::BarrierRibbon:
            g_state.barrier_ribbon_flushes.fetch_add(1u, std::memory_order_relaxed);
            break;
        case FlushReason::ScopeExit:
            g_state.scope_exit_flushes.fetch_add(1u, std::memory_order_relaxed);
            break;
        case FlushReason::FallbackDrain:
            break;
    }
    replay_segment(batch_state_alive);
}

// ============================================================================
// Core Recording Logic (FlushParticleBatch Replacement)
// ============================================================================

bool record_flush_particle_batch(void* batch_state, void* renderer, const void* tex_group) noexcept {
    if ((reuse::state.dry_capturing && reuse::state.dry_aborted) ||
        (reuse::state.partial_packing && reuse::state.partial_aborted)) {
        return false;
    }
    ++g_state.hot.flushes_intercepted;

    const DWORD tid = GetCurrentThreadId();
    const DWORD main_tid = g_state.main_tid.load(std::memory_order_acquire);
    if (main_tid != 0u && tid != main_tid) {
        g_state.fallback_wrong_thread.fetch_add(1u, std::memory_order_relaxed);
        return false;
    }
    if (g_state.in_replay) {
        g_state.fallback_reentrant.fetch_add(1u, std::memory_order_relaxed);
        return false;
    }

    const bool in_scope = (g_state.render_depth > 0);
    if (!g_state.enabled || g_state.circuit_broken) {
        flush_pending_segment(FlushReason::FallbackDrain, in_scope);
        g_state.fallback_disabled.fetch_add(1u, std::memory_order_relaxed);
        return false;
    }
    if (!in_scope) {
        flush_pending_segment(FlushReason::ScopeExit, false);
        g_state.fallback_outside_scope.fetch_add(1u, std::memory_order_relaxed);
        return false;
    }
    if (batch_state == nullptr || renderer == nullptr || tex_group == nullptr) {
        flush_pending_segment(FlushReason::FallbackDrain, true);
        g_state.fallback_bad_state.fetch_add(1u, std::memory_order_relaxed);
        return false;
    }

    ParticleEngineBindings& b = g_state.bindings;

    using BatchLayout    = mts::sdk::gen::win64_v462_9281::CPdxParticleBatchStateLayout;
    using BucketLayout   = mts::sdk::gen::win64_v462_9281::CPdxParticleBucketLayout;
    using RendererLayout = mts::sdk::gen::win64_v462_9281::CPdxParticleRendererLayout;
    using GroupLayout    = mts::sdk::gen::win64_v462_9281::CPdxParticleTexGroupLayout;
    using MasterLayout   = mts::sdk::gen::win64_v462_9281::SGfxMasterDeviceLayout;
    using CtxLayout      = mts::sdk::gen::win64_v462_9281::SGfxContextLayout;

    // Fast-Prep caches dispatch ownership/handles once per RenderParticles scope,
    // while STILL reading SGfxContext and SGfxMasterDevice live on EVERY flush
    // so same-device immediate-context proxy switches are handled instantaneously!
    bool need_full_resolve = true;
    void* gfx_ctx = nullptr;
    void* d3d_dev = nullptr;
    void* d3d_ctx = nullptr;
    if (g_state.fast_prep_enabled && g_state.fp_scope_valid && b.p_master_device != nullptr) {
        void* master_dev = *static_cast<void* const*>(b.p_master_device);
        if (master_dev != nullptr && g_state.fp_scope_gfx_ctx != nullptr) {
            const std::uintptr_t live_dev_raw = mts::sdk::read_field<MasterLayout::D3dDeviceValueType>(
                master_dev, MasterLayout::kD3dDeviceOffset);
            const std::uintptr_t live_ctx_raw = mts::sdk::read_field<CtxLayout::D3dDeviceContextValueType>(
                g_state.fp_scope_gfx_ctx, CtxLayout::kD3dDeviceContextOffset);
            if (live_dev_raw != 0u && live_ctx_raw != 0u &&
                ptr_from_uptr(live_dev_raw) == g_state.fp_scope_d3d_dev &&
                ptr_from_uptr(live_ctx_raw) == g_state.fp_scope_d3d_ctx) {
                gfx_ctx = g_state.fp_scope_gfx_ctx;
                d3d_dev = g_state.fp_scope_d3d_dev;
                d3d_ctx = g_state.fp_scope_d3d_ctx;
                need_full_resolve = false;
            } else {
                ++g_state.hot.fp_ctx_switches;
                g_state.fp_scope_valid = false;
            }
        }
    }

    if (need_full_resolve && !check_dispatch_ownership(b)) {
        flush_pending_segment(FlushReason::FallbackDrain, true);
        g_state.fallback_foreign_dispatch.fetch_add(1u, std::memory_order_relaxed);
        return false;
    }

    const uint8_t can_no_overwrite = mts::sdk::read_field<BatchLayout::CanNoOverwriteValueType>(
        batch_state, BatchLayout::kCanNoOverwriteOffset);
    if (can_no_overwrite == 0u) {
        flush_pending_segment(FlushReason::FallbackDrain, true);
        g_state.fallback_bad_state.fetch_add(1u, std::memory_order_relaxed);
        return false;
    }

    const void* instance_vb = (b.p_instance_vb != nullptr) ? *static_cast<void* const*>(b.p_instance_vb) : nullptr;
    if (!validate_particle_vb(instance_vb)) {
        flush_pending_segment(FlushReason::FallbackDrain, true);
        g_state.fallback_bad_vb.fetch_add(1u, std::memory_order_relaxed);
        return false;
    }

    if (b.p_buckets_ptr == nullptr || b.p_bucket_count == nullptr ||
        b.p_world_mats_ptr == nullptr || b.p_world_mats_count == nullptr) {
        flush_pending_segment(FlushReason::FallbackDrain, true);
        g_state.fallback_bad_state.fetch_add(1u, std::memory_order_relaxed);
        return false;
    }

    const int32_t bucket_count = *static_cast<const int32_t*>(b.p_bucket_count);
    uint8_t* buckets_base = *static_cast<uint8_t* const*>(b.p_buckets_ptr);
    if (bucket_count <= 0 || buckets_base == nullptr) {
        return true; // Nothing to flush; exact vanilla no-op
    }

    // Check if there is any non-empty bucket before validating D3D / world matrices
    uint32_t total_flush_bytes = 0u;
    uint32_t non_empty_buckets = 0u;
    for (int32_t i = 0; i < bucket_count; ++i) {
        uint8_t* bkt = buckets_base + static_cast<size_t>(i) * BucketLayout::kKnownExactSize;
        const uint32_t byte_len = mts::sdk::read_field<BucketLayout::ByteLenValueType>(
            bkt, BucketLayout::kByteLenOffset);
        if (byte_len == 0u) {
            continue;
        }
        const std::uintptr_t src_raw = mts::sdk::read_field<BucketLayout::StagingPtrValueType>(
            bkt, BucketLayout::kStagingPtrOffset);
        const uint32_t stride = mts::sdk::read_field<BucketLayout::VertexStrideValueType>(
            bkt, BucketLayout::kVertexStrideOffset);
        const uint32_t inst_count = mts::sdk::read_field<BucketLayout::InstanceCountValueType>(
            bkt, BucketLayout::kInstanceCountOffset);
        if (src_raw == 0u || stride == 0u || inst_count == 0u) {
            flush_pending_segment(FlushReason::FallbackDrain, true);
            g_state.fallback_bad_state.fetch_add(1u, std::memory_order_relaxed);
            return false;
        }
        const uint32_t aligned = align_up_u32(byte_len, d3d_const::kAlignBytes);
        if (aligned < byte_len || aligned > g_state.ring_capacity_bytes) {
            flush_pending_segment(FlushReason::FallbackDrain, true);
            g_state.fallback_oversized.fetch_add(1u, std::memory_order_relaxed);
            return false;
        }
        if (total_flush_bytes > g_state.ring_capacity_bytes - aligned) {
            flush_pending_segment(FlushReason::FallbackDrain, true);
            g_state.fallback_oversized.fetch_add(1u, std::memory_order_relaxed);
            return false;
        }
        total_flush_bytes += aligned;
        ++non_empty_buckets;
    }

    if (non_empty_buckets == 0u) {
        *static_cast<uint32_t*>(b.p_world_mats_count) = 0u;
        return true;
    }

    const uint32_t wm_count = *static_cast<const uint32_t*>(b.p_world_mats_count);
    const float* wm_src = *static_cast<const float* const*>(b.p_world_mats_ptr);
    if (wm_count == 0u || wm_count > d3d_const::kMaxWorldMats || wm_src == nullptr) {
        flush_pending_segment(FlushReason::FallbackDrain, true);
        g_state.fallback_bad_wm.fetch_add(1u, std::memory_order_relaxed);
        return false;
    }

    if (need_full_resolve) {
        resolve_live_dispatch(b);
        if (!read_d3d_handles(b, &gfx_ctx, &d3d_dev, &d3d_ctx)) {
            flush_pending_segment(FlushReason::FallbackDrain, true);
            g_state.fallback_non_dx11.fetch_add(1u, std::memory_order_relaxed);
            return false;
        }
        if (g_state.fast_prep_enabled) {
            g_state.fp_scope_valid   = true;
            g_state.fp_scope_gfx_ctx = gfx_ctx;
            g_state.fp_scope_d3d_dev = d3d_dev;
            g_state.fp_scope_d3d_ctx = d3d_ctx;
            ++g_state.hot.fp_scope_resolves;
        }
    }

    // Validate ALL replay prerequisites BEFORE recording or zeroing vanilla buckets!
    void* cb_world = (b.p_world_mats_cb != nullptr) ? *static_cast<void* const*>(b.p_world_mats_cb) : nullptr;
    void* cb_param = (b.p_params_cb != nullptr) ? *static_cast<void* const*>(b.p_params_cb) : nullptr;
    void* quad_vb  = (b.p_quad_vb != nullptr) ? *static_cast<void* const*>(b.p_quad_vb) : nullptr;
    const bool replay_ready = (gfx_ctx != nullptr) &&
                              (cb_world != nullptr) &&
                              (cb_param != nullptr) &&
                              (quad_vb != nullptr) &&
                              (b.set_topology != nullptr) &&
                              (b.set_vb != nullptr) &&
                              (b.set_state0 != nullptr) &&
                              (b.set_state1 != nullptr) &&
                              (b.set_state2 != nullptr) &&
                              (b.set_state3 != nullptr) &&
                              (b.set_texture != nullptr) &&
                              (b.update_cb != nullptr) &&
                              (b.set_cb != nullptr) &&
                              (b.draw_indexed_inst != nullptr) &&
                              (b.get_tex_by_key != nullptr);
    if (!replay_ready) {
        flush_pending_segment(FlushReason::FallbackDrain, true);
        g_state.fallback_bad_state.fetch_add(1u, std::memory_order_relaxed);
        return false;
    }

    const std::uintptr_t tex_mgr_raw = mts::sdk::read_field<RendererLayout::TexMgrValueType>(
        renderer, RendererLayout::kTexMgrOffset);
    const std::uintptr_t mat_base_raw = mts::sdk::read_field<RendererLayout::MatBaseValueType>(
        renderer, RendererLayout::kMatBaseOffset);
    const std::uintptr_t mat_indices_raw = mts::sdk::read_field<GroupLayout::MatIndicesValueType>(
        tex_group, GroupLayout::kMatIndicesOffset);
    const std::uintptr_t tex_entries_raw = mts::sdk::read_field<GroupLayout::TexEntriesValueType>(
        tex_group, GroupLayout::kTexEntriesOffset);
    if (tex_mgr_raw == 0u || mat_base_raw == 0u || mat_indices_raw == 0u || tex_entries_raw == 0u) {
        flush_pending_segment(FlushReason::FallbackDrain, true);
        g_state.fallback_bad_state.fetch_add(1u, std::memory_order_relaxed);
        return false;
    }

    if ((g_state.is_mapped || g_state.cb_is_mapped ||
         !g_state.pending_draws.empty() || !g_state.compact_draws.empty()) &&
        (g_state.bound_d3d_ctx != d3d_ctx || g_state.bound_d3d_device != d3d_dev ||
         g_state.bound_gfx_ctx != gfx_ctx)) {
        flush_pending_segment(FlushReason::FallbackDrain, true);
        if (reuse::state.dry_aborted || reuse::state.partial_aborted) {
            return false;
        }
    }
    if (!ensure_ring_buffer(gfx_ctx, d3d_dev, d3d_ctx)) {
        flush_pending_segment(FlushReason::FallbackDrain, true);
        return false;
    }

    if (g_state.is_mapped && (g_state.write_cursor > g_state.ring_capacity_bytes - total_flush_bytes)) {
        flush_pending_segment(FlushReason::Rollover, true);
        if (reuse::state.dry_aborted || reuse::state.partial_aborted) {
            return false;
        }
    }

    // Decide whether this segment uses Phase 2 Fast-Prep direct-to-CB-ring mode.
    const bool want_fp = g_state.fast_prep_enabled && g_state.seg_submit_enabled &&
                         g_state.pending_draws.empty();
    bool use_fp = false;
    if (want_fp && ensure_cb_ring_ready(d3d_dev, d3d_ctx)) {
        // Reserve worst-case CB space for this flush before mapping/writing VB.
        const uint32_t wm_aligned_b = align_up_u32(wm_count * d3d_const::kMatBytes, d3d_const::kCbAlignBytes);
        const uint32_t worst_cb_b   = wm_aligned_b + non_empty_buckets * d3d_const::kCbAlignBytes;
        if (worst_cb_b > g_state.cb_ring_cap_bytes &&
            (reuse::state.dry_capturing || reuse::state.partial_packing)) {
            flush_pending_segment(FlushReason::Rollover, true);
            ++g_state.hot.fp_cb_rollovers;
            return false;
        }
        if (worst_cb_b <= g_state.cb_ring_cap_bytes &&
            g_state.cb_is_mapped &&
            (g_state.cb_write_cursor > g_state.cb_ring_cap_bytes - worst_cb_b)) {
            flush_pending_segment(FlushReason::Rollover, true);
            ++g_state.hot.fp_cb_rollovers;
            if (reuse::state.dry_aborted || reuse::state.partial_aborted) {
                return false;
            }
        }
        if (worst_cb_b <= g_state.cb_ring_cap_bytes && ensure_cb_mapped(d3d_ctx)) {
            use_fp = true;
            g_state.fp_active_in_seg = true;
        }
    }
    if (!use_fp) gather::end();
    if (!use_fp && (g_state.fp_active_in_seg || reuse::state.dry_capturing || reuse::state.partial_packing)) {
        flush_pending_segment(FlushReason::FallbackDrain, true);
    }
    if (!use_fp) {
        reuse::reject();
        if (reuse::state.dry_capturing || reuse::state.partial_packing) {
            return false;
        }
    }

    if (!ensure_mapped(d3d_ctx)) {
        if (g_state.cb_is_mapped && g_state.bound_d3d_ctx != nullptr && g_state.cb_ring_buf != nullptr) {
            com_ctx_unmap(g_state.bound_d3d_ctx, g_state.cb_ring_buf, 0u);
            ++g_state.hot.fp_cb_direct_unmaps;
            g_state.cb_is_mapped    = false;
            g_state.cb_mapped_ptr   = nullptr;
            g_state.cb_write_cursor = 0u;
        }
        g_state.fp_active_in_seg = false;
        publish_hot_stats();
        return false;
    }

    // Capture validated replay snapshot before recording draws.
    g_state.replay_snap.valid             = true;
    g_state.replay_snap.gfx_ctx           = gfx_ctx;
    g_state.replay_snap.cb_world          = cb_world;
    g_state.replay_snap.cb_param          = cb_param;
    g_state.replay_snap.quad_vb           = quad_vb;
    g_state.replay_snap.set_topology      = b.set_topology;
    g_state.replay_snap.set_vb            = b.set_vb;
    g_state.replay_snap.set_state0        = b.set_state0;
    g_state.replay_snap.set_state1        = b.set_state1;
    g_state.replay_snap.set_state2        = b.set_state2;
    g_state.replay_snap.set_state3        = b.set_state3;
    g_state.replay_snap.set_texture       = b.set_texture;
    g_state.replay_snap.update_cb         = b.update_cb;
    g_state.replay_snap.set_cb            = b.set_cb;
    g_state.replay_snap.draw_indexed_inst = b.draw_indexed_inst;
    g_state.replay_snap.get_tex_by_key    = b.get_tex_by_key;
    g_state.replay_snap.ensure_ctx_ready  = b.ensure_ctx_ready;

    // Seed shadow batch state while orig_render_particles stack frame is guaranteed live.
    if (!g_state.shadow_state_valid || g_state.active_batch_state != batch_state) {
        g_state.shadow_quad_dirty = mts::sdk::read_field<BatchLayout::QuadDirtyValueType>(
            batch_state, BatchLayout::kQuadDirtyOffset);
        const std::uintptr_t last_mat = mts::sdk::read_field<BatchLayout::LastMatEntryValueType>(
            batch_state, BatchLayout::kLastMatEntryOffset);
        g_state.shadow_last_mat_entry = reinterpret_cast<void*>(last_mat);
        g_state.shadow_state_valid    = true;
    }

    const float scale_x = mts::sdk::read_field<BatchLayout::ScaleXValueType>(
        batch_state, BatchLayout::kScaleXOffset);
    const float scale_y = mts::sdk::read_field<BatchLayout::ScaleYValueType>(
        batch_state, BatchLayout::kScaleYOffset);
    const auto* mat_indices = reinterpret_cast<const int32_t*>(mat_indices_raw);
    const auto* tex_entries = reinterpret_cast<const uint8_t*>(tex_entries_raw);

    g_state.active_batch_state = batch_state;

    // ------------------------------------------------------------------------
    // Phase 2 Fast-Prep direct-to-CB-ring recording (CompactDraw 48B, 0 wm_arena, 0 cb_plans)
    // ------------------------------------------------------------------------
    if (use_fp) {
        g_state.compact_batch_state = batch_state;
        uint32_t wm_fc = 0u, wm_nc = 0u;
        bool need_rollover = false;
        if (!fp_alloc_or_reuse_wm(wm_src, wm_count, &wm_fc, &wm_nc, &need_rollover)) {
            if (need_rollover) {
                flush_pending_segment(FlushReason::Rollover, true);
                ++g_state.hot.fp_cb_rollovers;
                if (reuse::state.dry_aborted || reuse::state.partial_aborted) {
                    publish_hot_stats();
                    return false;
                }
                if (ensure_mapped(d3d_ctx) && ensure_cb_mapped(d3d_ctx)) {
                    g_state.fp_active_in_seg = true;
                    (void)fp_alloc_or_reuse_wm(wm_src, wm_count, &wm_fc, &wm_nc, &need_rollover);
                } else {
                    publish_hot_stats();
                    return false;
                }
            }
        }
        using MatTableLayout = mts::sdk::gen::win64_v462_9281::CPdxParticleMatTableLayout;
        using MatEntryLayout = mts::sdk::gen::win64_v462_9281::CPdxParticleMatEntryLayout;
        void* tex_mgr_ptr = ptr_from_uptr(tex_mgr_raw);

        for (int32_t i = 0; i < bucket_count; ++i) {
            uint8_t* bkt = buckets_base + static_cast<size_t>(i) * BucketLayout::kKnownExactSize;
            const uint32_t byte_len = mts::sdk::read_field<BucketLayout::ByteLenValueType>(
                bkt, BucketLayout::kByteLenOffset);
            if (byte_len == 0u) {
                continue;
            }
            const void* src_ptr = ptr_from_uptr(mts::sdk::read_field<BucketLayout::StagingPtrValueType>(
                bkt, BucketLayout::kStagingPtrOffset));
            const uint32_t stride = mts::sdk::read_field<BucketLayout::VertexStrideValueType>(
                bkt, BucketLayout::kVertexStrideOffset);
            const uint32_t inst_count = mts::sdk::read_field<BucketLayout::InstanceCountValueType>(
                bkt, BucketLayout::kInstanceCountOffset);

            const int32_t mat_idx = mat_indices[i];
            void* mat_entry = (mat_idx < 0)
                ? b.p_default_mat_entry
                : static_cast<uint8_t*>(ptr_from_uptr(mat_base_raw)) +
                  MatTableLayout::kFirstEntryOffset.bytes() +
                  static_cast<size_t>(mat_idx) * MatEntryLayout::kKnownExactSize;

            const uint8_t* entry = tex_entries + static_cast<size_t>(i) * d3d_const::kTexEntryBytes;
            int32_t tex_key = 0;
            float rec_params[6] = {};
            std::memcpy(&tex_key, entry, sizeof(int32_t));
            std::memcpy(&rec_params[0], entry + sizeof(int32_t), 4u * sizeof(float));
            rec_params[4] = scale_x;
            rec_params[5] = scale_y;

            uint32_t pm_fc = 0u;
            bool pm_roll = false;
            if (!fp_alloc_or_reuse_pm(rec_params, &pm_fc, &pm_roll)) {
                if (reuse::state.dry_capturing || reuse::state.partial_packing) {
                    flush_pending_segment(FlushReason::Rollover, true);
                    publish_hot_stats();
                    return false;
                }
            }

            // Fast integer-ID coalescing (2 uint32 compares instead of 3,200B memcmp!).
            // Never coalesce across distinct PassGroup/tex_group boundaries when reuse is active,
            // so per-group [draw_begin, draw_end) slices stay 100% self-contained.
            bool coalesced = false;
            if (!g_state.compact_draws.empty() &&
                (!reuse::state.enabled || !::mts::rv2::fleet_scene_enabled() || g_state.fp_last_tex_group == tex_group)) {
                CompactDraw& prev = g_state.compact_draws.back();
                const uint64_t prev_exp = static_cast<uint64_t>(prev.inst_count) * prev.vert_stride;
                const uint64_t cur_exp  = static_cast<uint64_t>(inst_count) * stride;
                if (prev.mat_entry == mat_entry &&
                    prev.tex_mgr == tex_mgr_ptr &&
                    prev.tex_key == tex_key &&
                    prev.vert_stride == stride &&
                    prev.wm_first_c == wm_fc &&
                    prev.wm_num_c == wm_nc &&
                    prev.pm_first_c == pm_fc &&
                    prev.vb_offset + prev.byte_len == g_state.write_cursor &&
                    prev_exp == prev.byte_len &&
                    cur_exp == byte_len &&
                    prev.inst_count <= UINT32_MAX - inst_count &&
                    prev.byte_len <= g_state.ring_capacity_bytes - byte_len &&
                    g_state.write_cursor <= g_state.ring_capacity_bytes - byte_len &&
                    (!g_state.verify_enabled || (prev.byte_len + byte_len <= d3d_const::kVerifyStageCap))) {
                    gather::upload(static_cast<uint32_t>(i), g_state.write_cursor, src_ptr, byte_len);
                    if (reuse::state.verify) reuse::proof(false, g_state.write_cursor, src_ptr, byte_len, byte_len);
                    g_state.write_cursor += byte_len;
                    prev.byte_len        += byte_len;
                    prev.inst_count      += inst_count;
                    if (g_state.verify_enabled && !g_state.compact_verify_hashes.empty()) {
                        uint64_t& hh = g_state.compact_verify_hashes.back();
                        hh = fnv1a_64_continue(hh, src_ptr, byte_len);
                    }
                    ++g_state.hot.seg_draws_coalesced;
                    coalesced = true;
                }
            }

            if (!coalesced) {
                const uint32_t vb_offset = g_state.write_cursor;
                gather::upload(static_cast<uint32_t>(i), vb_offset, src_ptr, byte_len);
                if (reuse::state.verify) reuse::proof(false, vb_offset, src_ptr, byte_len, byte_len);
                g_state.write_cursor += byte_len;

                CompactDraw rec{};
                if (reuse::state.recording) reuse::record_binding(tex_group, i, mat_idx, entry);
                rec.mat_entry   = mat_entry;
                rec.tex_mgr     = tex_mgr_ptr;
                rec.wm_first_c  = wm_fc;
                rec.wm_num_c    = wm_nc;
                rec.pm_first_c  = pm_fc;
                rec.vb_offset   = vb_offset;
                rec.inst_count  = inst_count;
                rec.vert_stride = stride;
                rec.byte_len    = byte_len;
                rec.tex_key     = tex_key;
                g_state.compact_draws.push_back(rec);
                g_state.fp_last_tex_group = tex_group;
                if (g_state.verify_enabled) {
                    g_state.compact_verify_hashes.push_back(fnv1a_64(src_ptr, byte_len));
                }
            }

            ++g_state.hot.draws_recorded;
            g_state.hot.instances_recorded += inst_count;
            g_state.hot.bytes_streamed += byte_len;

            write_field_at<uint32_t>(bkt, BucketLayout::kByteLenOffset, 0u);
            write_field_at<uint32_t>(bkt, BucketLayout::kVertexStrideOffset, 0u);
            write_field_at<uint32_t>(bkt, BucketLayout::kInstanceCountOffset, 0u);
        }

        *static_cast<uint32_t*>(b.p_world_mats_count) = 0u;
        ++g_state.hot.flushes_streamed;
        return true;
    }

    bool first_bucket_in_flush = true;
    uint32_t wm_arena_offset = 0u;
    bool wm_reused_from_prev_flush = false;

    for (int32_t i = 0; i < bucket_count; ++i) {
        uint8_t* bkt = buckets_base + static_cast<size_t>(i) * BucketLayout::kKnownExactSize;
        const uint32_t byte_len = mts::sdk::read_field<BucketLayout::ByteLenValueType>(
            bkt, BucketLayout::kByteLenOffset);
        if (byte_len == 0u) {
            continue;
        }

        const void* src_ptr = ptr_from_uptr(mts::sdk::read_field<BucketLayout::StagingPtrValueType>(
            bkt, BucketLayout::kStagingPtrOffset));
        const uint32_t stride = mts::sdk::read_field<BucketLayout::VertexStrideValueType>(
            bkt, BucketLayout::kVertexStrideOffset);
        const uint32_t inst_count = mts::sdk::read_field<BucketLayout::InstanceCountValueType>(
            bkt, BucketLayout::kInstanceCountOffset);

        if (first_bucket_in_flush) {
            const size_t wm_floats = static_cast<size_t>(wm_count) * d3d_const::kMatFloats;
            if (g_state.seg_submit_enabled &&
                g_state.last_wm_arena_valid &&
                g_state.last_wm_arena_count == wm_count &&
                std::memcmp(g_state.wm_arena.data() + g_state.last_wm_arena_off,
                            wm_src, wm_floats * sizeof(float)) == 0) {
                wm_arena_offset = g_state.last_wm_arena_off;
                wm_reused_from_prev_flush = true;
            } else {
                wm_arena_offset = static_cast<uint32_t>(g_state.wm_arena.size());
                g_state.wm_arena.insert(g_state.wm_arena.end(), wm_src, wm_src + wm_floats);
                g_state.last_wm_arena_off   = wm_arena_offset;
                g_state.last_wm_arena_count = wm_count;
                g_state.last_wm_arena_valid = true;
            }
        }

        const int32_t mat_idx = mat_indices[i];
        using MatTableLayout = mts::sdk::gen::win64_v462_9281::CPdxParticleMatTableLayout;
        using MatEntryLayout = mts::sdk::gen::win64_v462_9281::CPdxParticleMatEntryLayout;
        void* mat_entry = (mat_idx < 0)
            ? b.p_default_mat_entry
            : static_cast<uint8_t*>(ptr_from_uptr(mat_base_raw)) +
              MatTableLayout::kFirstEntryOffset.bytes() +
              static_cast<size_t>(mat_idx) * MatEntryLayout::kKnownExactSize;

        const uint8_t* entry = tex_entries + static_cast<size_t>(i) * d3d_const::kTexEntryBytes;
        int32_t tex_key = 0;
        float rec_params[6] = {};
        std::memcpy(&tex_key, entry, sizeof(int32_t));
        std::memcpy(&rec_params[0], entry + sizeof(int32_t), 4u * sizeof(float));
        rec_params[4] = scale_x;
        rec_params[5] = scale_y;

        // Exact contiguous same-state coalescing (100% original draw & instance order).
        bool coalesced = false;
        if (g_state.seg_submit_enabled && !g_state.pending_draws.empty()) {
            RecordedDraw& prev = g_state.pending_draws.back();
            const uint64_t prev_expected_bytes = static_cast<uint64_t>(prev.inst_count) * prev.vert_stride;
            const uint64_t cur_expected_bytes  = static_cast<uint64_t>(inst_count) * stride;
            const bool state_match =
                (prev.batch_state == batch_state) &&
                (prev.renderer == renderer) &&
                (prev.tex_mgr == ptr_from_uptr(tex_mgr_raw)) &&
                (prev.mat_entry == mat_entry) &&
                (prev.tex_key == tex_key) &&
                (prev.vert_stride == stride) &&
                (std::memcmp(prev.params, rec_params, sizeof(rec_params)) == 0) &&
                (prev.wm_own_count == wm_count) &&
                ((prev.wm_offset == wm_arena_offset) ||
                 (std::memcmp(g_state.wm_arena.data() + prev.wm_offset,
                              g_state.wm_arena.data() + wm_arena_offset,
                              static_cast<size_t>(wm_count) * d3d_const::kMatBytes) == 0));
            const bool layout_ok =
                (prev.vb_offset + prev.byte_len == g_state.write_cursor) &&
                (prev_expected_bytes == prev.byte_len) &&
                (cur_expected_bytes == byte_len) &&
                (prev.inst_count <= UINT32_MAX - inst_count) &&
                (prev.byte_len <= g_state.ring_capacity_bytes - byte_len) &&
                (g_state.write_cursor <= g_state.ring_capacity_bytes - byte_len) &&
                (!g_state.verify_enabled || (prev.byte_len + byte_len <= d3d_const::kVerifyStageCap));
            if (state_match && layout_ok) {
                std::memcpy(g_state.mapped_ptr + g_state.write_cursor, src_ptr, byte_len);
                g_state.write_cursor += byte_len;
                prev.byte_len        += byte_len;
                prev.inst_count      += inst_count;
                if (g_state.verify_enabled) {
                    prev.src_hash = fnv1a_64_continue(prev.src_hash, src_ptr, byte_len);
                }
                ++g_state.hot.seg_draws_coalesced;
                coalesced = true;
            }
        }

        if (!coalesced) {
            const uint32_t vb_offset = g_state.write_cursor;
            std::memcpy(g_state.mapped_ptr + vb_offset, src_ptr, byte_len);
            // In segmented mode, pack tightly with no gap if stride == 0 is impossible; otherwise keep 16B align
            // unless exact stride packing benefits subsequent coalescing.
            const uint32_t advance = g_state.seg_submit_enabled
                ? byte_len
                : align_up_u32(byte_len, d3d_const::kAlignBytes);
            g_state.write_cursor += advance;

            RecordedDraw rec{};
            rec.batch_state  = batch_state;
            rec.renderer     = renderer;
            rec.tex_mgr      = ptr_from_uptr(tex_mgr_raw);
            rec.mat_entry    = mat_entry;
            rec.wm_offset    = wm_arena_offset;
            rec.wm_count     = (first_bucket_in_flush && !wm_reused_from_prev_flush) ? wm_count : 0u;
            rec.wm_own_count = wm_count;
            rec.vb_offset    = vb_offset;
            rec.byte_len     = byte_len;
            rec.vert_stride  = stride;
            rec.inst_count   = inst_count;
            rec.tex_key      = tex_key;
            std::memcpy(rec.params, rec_params, sizeof(rec_params));
            if (g_state.verify_enabled) {
                rec.src_hash = fnv1a_64(src_ptr, byte_len);
            }
            g_state.pending_draws.push_back(rec);
        }

        ++g_state.hot.draws_recorded;
        g_state.hot.instances_recorded += inst_count;
        g_state.hot.bytes_streamed += byte_len;

        // Zero bucket counters immediately, matching vanilla FlushParticleBatch (0x01c4b0ca..0x01c4b0cf)
        write_field_at<uint32_t>(bkt, BucketLayout::kByteLenOffset, 0u);
        static_assert(BucketLayout::kVertexStrideCanWrite);
        write_field_at<uint32_t>(bkt, BucketLayout::kVertexStrideOffset, 0u);
        write_field_at<uint32_t>(bkt, BucketLayout::kInstanceCountOffset, 0u);

        first_bucket_in_flush = false;
    }

    *static_cast<uint32_t*>(b.p_world_mats_count) = 0u;
    ++g_state.hot.flushes_streamed;
    return true;
}

// ============================================================================
// Phase 2 Fast AppendToBatch (0x01c4b200):
//   - Replaces 533B scalar MatEq (0x010d33d0) with branchless SSE2 exact IEEE-754 cmpeqps
//   - Direct 64B SSE2 push without dead Swap64 calls when wm_count < wm_cap
//   - Single-pass SSE2 copy + in-register byte[+0x1e] = wm_byte (zero 2nd loop / imul / RMW)
// ============================================================================

bool ref_scalar_mat4_eq(const float* a, const float* b) noexcept {
    for (int i = 0; i < 16; ++i) {
        if (!(a[i] == b[i])) {
            return false;
        }
    }
    return true;
}

namespace lookahead {
struct Lines { uintptr_t obj, sys, base; int32_t count; };
static std::vector<Lines> lines;
static size_t cursor;
static bool armed;
inline void request() noexcept {
    const size_t i = cursor++;
    if (i >= lines.size()) return;
    const auto& r = lines[i];
    using Emit = ::mts::sdk::gen::win64_v462_9281::CPdxParticleEmitterLayout;
    _mm_prefetch(reinterpret_cast<const char*>(r.obj), _MM_HINT_T0);
    _mm_prefetch(reinterpret_cast<const char*>(r.sys), _MM_HINT_T0);
    const char* const emit_base = reinterpret_cast<const char*>(r.base);
    for (int32_t j = 0; r.base && j < r.count && j < 8; ++j) {
        const char* const ep = emit_base + static_cast<size_t>(j) * Emit::kKnownExactSize;
        _mm_prefetch(ep + Emit::kNumAliveOffset.bytes(), _MM_HINT_T0);
        _mm_prefetch(ep + Emit::kRenderDataPtrOffset.bytes(), _MM_HINT_T0);
    }
}
}

void fast_append_to_batch(const void* entries_raw, int32_t count) noexcept {
    if (count <= 0) {
        return;
    }
    const DWORD main_tid = g_state.main_tid.load(std::memory_order_acquire);
    if (main_tid && GetCurrentThreadId() != main_tid) {
        // A foreign caller may not touch the active renderer's batch.
        if (g_state.orig_append_batch) g_state.orig_append_batch(entries_raw, count);
        return;
    }
    ++g_state.hot.fa_calls;
    if (!g_state.fast_append_enabled || !g_state.enabled || g_state.circuit_broken ||
        g_state.render_depth <= 0 || g_state.in_replay || !entries_raw) {
        gather::end();
        ++g_state.hot.fa_fallback_calls;
        if (g_state.orig_append_batch != nullptr) {
            g_state.orig_append_batch(entries_raw, count);
        }
        return;
    }
    if (lookahead::armed && g_state.render_depth == 1) lookahead::request();

    const ParticleEngineBindings& b = g_state.bindings;
    if (b.p_buckets_ptr == nullptr || b.p_bucket_count == nullptr ||
        b.p_world_mats_ptr == nullptr || b.p_world_mats_cap == nullptr ||
        b.p_world_mats_count == nullptr) {
        gather::end();
        ++g_state.hot.fa_fallback_calls;
        if (g_state.orig_append_batch != nullptr) {
            g_state.orig_append_batch(entries_raw, count);
        }
        return;
    }

    const int32_t bucket_count = *static_cast<const int32_t*>(b.p_bucket_count);
    uint8_t* buckets_base = *static_cast<uint8_t* const*>(b.p_buckets_ptr);
    if (bucket_count <= 0 || buckets_base == nullptr) {
        gather::end();
        ++g_state.hot.fa_fallback_calls;
        if (g_state.orig_append_batch != nullptr) {
            g_state.orig_append_batch(entries_raw, count);
        }
        return;
    }

    using BucketLayout = mts::sdk::gen::win64_v462_9281::CPdxParticleBucketLayout;
    const auto* entries = static_cast<const ParticleAppendEntry*>(entries_raw);

    for (int32_t i = 0; i < count; ++i) {
        if (entries[i].inst_count && entries[i].src_quads)
            _mm_prefetch(static_cast<const char*>(entries[i].src_quads), _MM_HINT_T0);
    }

    for (int32_t idx = 0; idx < count; ++idx) {
        const ParticleAppendEntry& e = entries[idx];
        if (e.inst_count == 0u) {
            continue;
        }
        if (e.src_quads == nullptr || e.vert_stride < 32u ||
            e.bucket_idx >= static_cast<uint32_t>(bucket_count)) {
            gather::end();
            ++g_state.hot.fa_fallback_calls;
            if (g_state.orig_append_batch != nullptr) {
                g_state.orig_append_batch(&entries[idx], count - idx);
            }
            return;
        }
        const uint64_t bytes64 = static_cast<uint64_t>(e.inst_count) * e.vert_stride;
        uint8_t* bkt = buckets_base + static_cast<size_t>(e.bucket_idx) * BucketLayout::kKnownExactSize;
        const std::uintptr_t bkt_ptr_raw = mts::sdk::read_field<BucketLayout::StagingPtrValueType>(
            bkt, BucketLayout::kStagingPtrOffset);
        const uint32_t bkt_len = mts::sdk::read_field<BucketLayout::ByteLenValueType>(
            bkt, BucketLayout::kByteLenOffset);
        const uint32_t bkt_inst = mts::sdk::read_field<BucketLayout::InstanceCountValueType>(
            bkt, BucketLayout::kInstanceCountOffset);
        if (bkt_ptr_raw == 0u || bytes64 > kMaxVanillaBucketBytes ||
            bkt_len > kMaxVanillaBucketBytes - static_cast<uint32_t>(bytes64)) {
            gather::end();
            ++g_state.hot.fa_fallback_calls;
            if (g_state.orig_append_batch != nullptr) {
                g_state.orig_append_batch(&entries[idx], count - idx);
            }
            return;
        }

        uint32_t wm_count = *static_cast<const uint32_t*>(b.p_world_mats_count);
        const uint32_t wm_cap = *static_cast<const uint32_t*>(b.p_world_mats_cap);
        float* wm_base = *static_cast<float* const*>(b.p_world_mats_ptr);
        if (wm_base == nullptr || wm_count > wm_cap) {
            gather::end();
            ++g_state.hot.fa_fallback_calls;
            if (g_state.orig_append_batch != nullptr) {
                g_state.orig_append_batch(&entries[idx], count - idx);
            }
            return;
        }

        bool reused = false;
        if (wm_count > 0u) {
            const float* last_wm = wm_base + static_cast<size_t>(wm_count - 1u) * d3d_const::kMatFloats;
            reused = sse2_mat4_eq(last_wm, e.world_mat);
            if (g_state.fast_append_verify) {
                const bool ref_eq = ref_scalar_mat4_eq(last_wm, e.world_mat);
                if (reused == ref_eq) {
                    ++g_state.hot.fa_verify_ok;
                } else {
                    ++g_state.hot.fa_verify_mismatch;
                }
            }
        }
        if (!reused) {
            if (wm_count >= wm_cap) {
                // Delegate vector growth to vanilla AppendToBatch for exact allocator semantics.
                gather::end();
                ++g_state.hot.fa_fallback_calls;
                if (g_state.orig_append_batch != nullptr) {
                    g_state.orig_append_batch(&entries[idx], count - idx);
                }
                return;
            }
            sse2_copy_mat4(wm_base + static_cast<size_t>(wm_count) * d3d_const::kMatFloats, e.world_mat);
            ++wm_count;
            *static_cast<uint32_t*>(b.p_world_mats_count) = wm_count;
            ++g_state.hot.fa_wm_pushed;
        } else {
            ++g_state.hot.fa_wm_reused;
        }

        const uint8_t wm_byte = static_cast<uint8_t>(wm_count - 1u);
        uint8_t* dst = static_cast<uint8_t*>(ptr_from_uptr(bkt_ptr_raw)) + bkt_len;
        const auto* src = static_cast<const uint8_t*>(e.src_quads);
        if (!gather::defer(e.bucket_idx, bkt_len, dst, src, e.inst_count, e.vert_stride, wm_byte))
            sse2_copy_and_stamp_wm(dst, src, e.inst_count, e.vert_stride, wm_byte);

        if (g_state.fast_append_verify) {
            struct ParticleStampView {
                uint8_t prefix[30];
                uint8_t wm_byte;
                uint8_t suffix[1];
            };
            bool ok = true;
            const uint8_t* s_cur = src;
            const uint8_t* d_cur = dst;
            for (uint32_t p = 0u; p < e.inst_count && ok; ++p) {
                const auto* s_v = reinterpret_cast<const ParticleStampView*>(s_cur);
                const auto* d_v = reinterpret_cast<const ParticleStampView*>(d_cur);
                if (std::memcmp(d_v->prefix, s_v->prefix, sizeof(s_v->prefix)) != 0 ||
                    d_v->wm_byte != wm_byte ||
                    std::memcmp(d_v->suffix, s_v->suffix, e.vert_stride - sizeof(s_v->prefix) - 1u) != 0) {
                    ok = false;
                }
                s_cur += e.vert_stride;
                d_cur += e.vert_stride;
            }
            if (ok) {
                ++g_state.hot.fa_verify_ok;
            } else {
                ++g_state.hot.fa_verify_mismatch;
            }
        }

        write_field_at<uint32_t>(bkt, BucketLayout::kByteLenOffset, bkt_len + static_cast<uint32_t>(bytes64));
        write_field_at<uint32_t>(bkt, BucketLayout::kInstanceCountOffset, bkt_inst + e.inst_count);
        write_field_at<uint32_t>(bkt, BucketLayout::kVertexStrideOffset, e.vert_stride);

        ++g_state.hot.fa_fast_entries;
        g_state.hot.fa_instances_stamped += e.inst_count;
    }
}

void hk_append_to_batch(const void* entries, int32_t count) {
    fast_append_to_batch(entries, count);
}

void hk_flush_particle_batch(void* batch_state, void* renderer, const void* tex_group);
void hk_draw_particle_direct(void* batch_state, void* renderer, const void* tex_group, const void* quads, int32_t count);
void hk_draw_particle_ribbons(void* batch_state, void* renderer, const void* tex_group, const void* ribbons, const void* scratch, int32_t count);

// ============================================================================
// Detour Entry Points (v4.6.2)
// ============================================================================

namespace reuse {
inline const uint8_t* ptr(const void* owner, ::mts::sdk::ByteOffset offset) noexcept {
    return reinterpret_cast<const uint8_t*>(::mts::sdk::read_field<uintptr_t>(owner, offset));
}
struct Pass {
    const uint8_t* lists = nullptr;
    const uint8_t* groups = nullptr;
    const int16_t* ids = nullptr;
    int32_t count = 0;
    size_t objects = 0;
};

bool read_pass(const void* camera, int32_t pass_idx, Pass& pass) noexcept {
    if (!camera || pass_idx < 0 || pass_idx >= kPasses) return false;
    const uint8_t* group_headers;
    if (state.test_camera) {
        if (camera != state.test_camera) return false;
        pass.lists = state.test_lists;
        group_headers = state.test_groups;
    } else {
        const uintptr_t exe_base = g_state.exe_base;
        if (!exe_base) return false;
        const auto* idler = *reinterpret_cast<const uint8_t* const*>(exe_base + kIdler);
        const auto idler_v = ::mts::sdk::InGameIdlerView<abi::CInGameIdlerLayout>::from_const_raw(idler);
        if (!idler || camera != idler_v.camera_ptr() ||
            idler_v.viewed_system_handle() < 0 ||
            idler_v.exiting()) return false;
        pass.lists = reinterpret_cast<const uint8_t*>(exe_base + kListHdr);
        group_headers = reinterpret_cast<const uint8_t*>(exe_base + kGroupHdr);
    }
    const auto index = static_cast<size_t>(pass_idx) * Header::kKnownExactSize;
    const auto* list = pass.lists + index;
    const auto* groups = group_headers + index;
    pass.count = ::mts::sdk::read_field<int32_t>(list, Header::kCountOffset);
    const int32_t size = ::mts::sdk::read_field<int32_t>(groups, Header::kCountOffset);
    if (pass.count <= 0 || pass.count > 16384 || size <= 0 || size > 16384 ||
        pass.count > ::mts::sdk::read_field<int32_t>(list, Header::kCapacityOffset) ||
        size > ::mts::sdk::read_field<int32_t>(groups, Header::kCapacityOffset)) return false;
    pass.ids = reinterpret_cast<const int16_t*>(ptr(list, Header::kItemsOffset));
    pass.groups = ptr(groups, Header::kItemsOffset);
    if (!pass.ids || !pass.groups) return false;
    for (int32_t j = 0; j < pass.count; ++j) {
        const int32_t idx = pass.ids[j];
        if (idx < 0 || idx >= size) return false;
        const auto* group = pass.groups + static_cast<size_t>(idx) * Group::kKnownExactSize;
        const auto n = ::mts::sdk::read_field<int32_t>(group, Group::kObjectCountOffset);
        if (n < 0 || n > 131072 ||
            n > ::mts::sdk::read_field<int32_t>(group + sizeof(uintptr_t), Header::kCapacityOffset)) return false;
        pass.objects += static_cast<size_t>(n);
    }
    // Leave small passes on the normal stream so they cannot displace
    // the retained emitter-heavy pass when an epoch changes.
    return pass.objects >= (state.test_camera ? 1u : 8192u) && pass.objects <= 262144u;
}

// Touch only future list entries, never previously cached object tags.
inline void prefetch_queue_object(const void* const* objects, int32_t k, int32_t count) noexcept {
    if (count - k <= 16) return;
    const auto* next = static_cast<const char*>(objects[k + 16]);
    if (next) _mm_prefetch(next + Obj::kFlagsOffset.bytes(), _MM_HINT_T0);
}

__forceinline bool read_queue_input(const void* obj, QueueInput& q, bool warm = false) noexcept {
    if (!obj) return false;
    q.object = id(obj);
    q.flags = ::mts::sdk::read_field<uint8_t>(obj, Obj::kFlagsOffset);
    if (q.flags & 1u) {
        const auto* inst = ptr(obj, Obj::kSysInstOffset);
        if (inst) {
            q.instance = id(inst);
            if (warm) {
                const auto* emit = ptr(inst, Sys::kEmittersPtrOffset);
                const int32_t n = ::mts::sdk::read_field<int32_t>(inst, Sys::kEmitterCountOffset);
                if (lookahead::lines.size() < lookahead::lines.capacity()) {
                    lookahead::lines.push_back({reinterpret_cast<uintptr_t>(obj),reinterpret_cast<uintptr_t>(inst),
                          reinterpret_cast<uintptr_t>(emit),n});
                }
            }
            q.definition = id(ptr(inst, Sys::kSysDefOffset));
            q.scale = ::mts::sdk::read_field<uint32_t>(obj, Obj::kObjectScaleOffset);
            q.system_scale = ::mts::sdk::read_field<uint32_t>(inst, Sys::kScaleOffset);
            q.system_alpha = ::mts::sdk::read_field<uint32_t>(inst, Sys::kAlphaMultOffset);
            q.rng_state_0 = ::mts::sdk::read_field<Sys::RngState0ValueType>(inst, Sys::kRngState0Offset);
            const auto* world = ptr(inst, Sys::kWorldMatPtrOffset);
            if (!world) return false;
            std::memcpy(q.world, world, sizeof(q.world));
            return true;
        }
    }
    // Inactive entries have no instance state. A previously active
    // slot can be reused on the next capture, so clear all payload.
    const auto key = q.object;
    const auto flags = q.flags;
    q = QueueInput{};
    q.object = key;
    q.flags = flags;
    return true;
}

// The manager epoch guarantees the contents of the P40 instance slots. An
// additional ordered check guards quadtree membership, active/scale flags and
// transforms which can be touched independently of P1/P2. Only compare current
// objects via the live list. Numeric identity tags are never dereferenced.
bool inspect_inputs(const Pass& pass, bool save) {
    auto& bank = state.bank;
    if (save) {
        bank.inputs.resize(pass.objects);
        lookahead::lines.clear();
        lookahead::lines.reserve(pass.objects);
        bank.groups.resize(static_cast<size_t>(pass.count));
        bank.group_slices.assign(static_cast<size_t>(pass.count), GroupSlice{});
        state.key_scratch.resize(static_cast<size_t>(pass.count));
    } else if (bank.inputs.size() != pass.objects ||
               bank.groups.size() != static_cast<size_t>(pass.count)) return false;
    size_t pos = 0u;
    for (int32_t j = 0; j < pass.count; ++j) {
        const int32_t idx = pass.ids[j];
        const auto* group = pass.groups + static_cast<size_t>(idx) * Group::kKnownExactSize;
        const auto* tex = ptr(group, Group::kTexGroupOffset);
        const auto* objects = reinterpret_cast<const void* const*>(ptr(group, Group::kObjectsPtrOffset));
        const int32_t count = ::mts::sdk::read_field<int32_t>(group, Group::kObjectCountOffset);
        if (!tex || count < 0 || (count > 0 && !objects) ||
            static_cast<size_t>(count) > bank.inputs.size() - pos) return false;
        const uint64_t key = id(tex);
        GroupInput gi{key, idx, count, ::mts::sdk::read_field<uint32_t>(tex, Tex::kGroupScaleOffset)};
        auto& ref = bank.groups[static_cast<size_t>(j)];
        const uint32_t obj_begin = static_cast<uint32_t>(pos);
        if (save) {
            ref = gi;
            state.key_scratch[static_cast<size_t>(j)] = key;
        } else if (!(gi == ref)) return false;
        for (int32_t k = 0; k < count; ++k, ++pos) {
            prefetch_queue_object(objects, k, count);
            if (save) {
                if (!read_queue_input(objects[k], bank.inputs[pos], !state.test_camera)) return false;
            } else {
                QueueInput q;
                if (!read_queue_input(objects[k], q) || !(q == bank.inputs[pos])) return false;
            }
        }
        if (save) {
            bank.group_slices[static_cast<size_t>(j)] = GroupSlice{
                obj_begin, static_cast<uint32_t>(pos), 0u, 0u
            };
        }
    }
    if (save && state.key_scratch.size() > 1u) {
        std::sort(state.key_scratch.begin(), state.key_scratch.end());
        for (size_t i = 1u; i < state.key_scratch.size(); ++i) {
            if (state.key_scratch[i] == state.key_scratch[i - 1u]) return false;
        }
    }
    return pos == pass.objects;
}

bool live_resources(void* renderer, const void* camera, bool save) noexcept {
    auto& b = g_state.bindings;
    auto& bank = state.bank;
    if (!renderer || !b.p_bucket_count || !b.p_quad_vb || !b.p_instance_vb ||
        !b.p_world_mats_cb || !b.p_params_cb || !check_dispatch_ownership(b)) return false;
    const int32_t buckets = *static_cast<const int32_t*>(b.p_bucket_count);
    const auto* mat = ptr(renderer, Render::kMatBaseOffset);
    const auto* tex = ptr(renderer, Render::kTexMgrOffset);
    const void* quad = *static_cast<void* const*>(b.p_quad_vb);
    const void* instance = *static_cast<void* const*>(b.p_instance_vb);
    if (!mat || !tex || !quad || !validate_particle_vb(instance) || buckets <= 0 || buckets > 4096) return false;
    const auto* view = static_cast<const uint8_t*>(camera) + abi::SCameraLayout::kViewMat0Offset.bytes();
    if (save) {
        bank.renderer_id = id(renderer);
        bank.camera_id = id(camera);
        bank.quad_id = id(quad);
        bank.instance_id = id(instance);
        bank.mat_id = id(mat);
        bank.tex_id = id(tex);
        bank.bucket_count = buckets;
        std::memcpy(bank.camera_view, view, sizeof(bank.camera_view));
        return true;
    }
    return bank.renderer_id == id(renderer) && bank.camera_id == id(camera) &&
        bank.mat_id == id(mat) && bank.tex_id == id(tex) && bank.quad_id == id(quad) &&
        bank.instance_id == id(instance) && bank.bucket_count == buckets &&
        (std::memcmp(bank.camera_view, view, sizeof(bank.camera_view)) == 0 ||
         (bank.view_independent_quads && !gather::queue.broken &&
          gather::run.load(std::memory_order_acquire) != nullptr));
}

inline int32_t get_max_emitter_entries() noexcept {
    if (state.test_camera != nullptr) {
        return state.test_partial.max_entries;
    }
    return (state.p_max_emitter_entries != nullptr) ? *state.p_max_emitter_entries : 0;
}

inline bool is_batching_enabled() noexcept {
    if (state.test_camera != nullptr) {
        return state.test_partial.batching_enabled;
    }
    return (state.p_batching_enabled != nullptr) && (*state.p_batching_enabled != 0u);
}

inline uint8_t resolve_can_no_overwrite() noexcept {
    if (state.test_camera != nullptr) {
        return state.test_partial.can_no_overwrite ? 1u : 0u;
    }
    if (!state.p_can_no_overwrite_cfg || !state.slot_get_api_type) return 0u;
    uint8_t cno = *state.p_can_no_overwrite_cfg;
    if (cno != 0u) {
        const auto fn_api = reinterpret_cast<PfnGetGfxApiType>(load_slot_ptr(state.slot_get_api_type));
        if (!fn_api) return 0u;
        const uint32_t api_minus_2 = static_cast<uint32_t>(fn_api() - 2);
        if (api_minus_2 <= 2u) {
            cno = 0u;
        }
    }
    return cno;
}

inline bool partial_helpers_ready() noexcept {
    const bool append_ok = g_state.fast_append_enabled ||
                           (g_state.orig_append_batch != nullptr) ||
                           (state.live_append_batch != nullptr);
    if (!append_ok) return false;
    bool pointers_ok = false;
    if (state.test_camera != nullptr) {
        pointers_ok = state.test_partial_enabled &&
                      (state.test_partial.build_quads != nullptr) &&
                      (state.test_partial.uses_obj_scale != nullptr) &&
                      (state.test_partial.check_batch_flush != nullptr);
    } else {
        pointers_ok = state.live_partial_ok &&
                      (state.live_build_quads != nullptr) &&
                      (state.live_uses_obj_scale != nullptr) &&
                      (state.live_check_batch_flush != nullptr) &&
                      (state.p_can_no_overwrite_cfg != nullptr) &&
                      (state.p_batching_enabled != nullptr) &&
                      (state.slot_get_api_type != nullptr) &&
                      (state.p_max_emitter_entries != nullptr);
    }
    if (!pointers_ok) return false;
    const int32_t max_entries = get_max_emitter_entries();
    const uint8_t cno = resolve_can_no_overwrite();
    return (max_entries > 0) && (max_entries <= 16384) && (cno != 0u);
}

inline void invoke_append_to_batch(const void* entries, int32_t count) {
    if (count <= 0) return;
    if (g_state.fast_append_enabled || g_state.orig_append_batch != nullptr) {
        hk_append_to_batch(entries, count);
    } else if (state.live_append_batch != nullptr) {
        state.live_append_batch(entries, count);
    }
}

inline bool verify_buckets_clean_and_reset_wm() noexcept {
    const auto& b = g_state.bindings;
    if (!b.p_buckets_ptr || !b.p_bucket_count || !b.p_world_mats_count) return false;
    const int32_t bucket_count = *static_cast<const int32_t*>(b.p_bucket_count);
    uint8_t* buckets_base = *static_cast<uint8_t* const*>(b.p_buckets_ptr);
    if (bucket_count <= 0 || buckets_base == nullptr) return false;
    using BucketLayout = abi::CPdxParticleBucketLayout;
    for (int32_t i = 0; i < bucket_count; ++i) {
        uint8_t* bkt = buckets_base + static_cast<size_t>(i) * BucketLayout::kKnownExactSize;
        const std::uintptr_t staging = ::mts::sdk::read_field<BucketLayout::StagingPtrValueType>(
            bkt, BucketLayout::kStagingPtrOffset);
        if (staging == 0u) return false;
        write_field_at<uint32_t>(bkt, BucketLayout::kByteLenOffset, 0u);
        write_field_at<uint32_t>(bkt, BucketLayout::kVertexStrideOffset, 0u);
        write_field_at<uint32_t>(bkt, BucketLayout::kInstanceCountOffset, 0u);
    }
    *static_cast<uint32_t*>(b.p_world_mats_count) = 0u;
    return true;
}

// Per-group ordered diff + clean-group binding restoration.
// Two-pointer matching on (index, tex_key) keeps subsequent clean groups aligned
// even when expired shield-hit groups become empty and get pruned from pass.ids,
// or when new groups appear in pass.ids.
bool inspect_inputs_partial(void* renderer, const Pass& pass) {
    auto& bank = state.bank;
    auto& b = g_state.bindings;
    const auto* mat = ptr(renderer, Render::kMatBaseOffset);
    const auto* mgr = ptr(renderer, Render::kTexMgrOffset);
    const size_t bank_group_count = bank.groups.size();
    if (bank_group_count == 0u ||
        bank.group_slices.size() != bank_group_count ||
        bank.bindings.size() != bank.draws.size() ||
        !mat || !mgr) {
        return false;
    }

    state.plan_groups.resize(static_cast<size_t>(pass.count));
    state.live_draws.clear();
    state.plan_mode = PlanMode::None;
    state.plan_any_pruned = false;
    state.plan_dirty_groups = 0u;
    state.plan_dirty_objs = 0u;

    const size_t max_dirty_objs = pass.objects / 3u;
    size_t bg = 0u;
    uint32_t dirty_groups = 0u;
    size_t dirty_objs = 0u;

    for (int32_t j = 0; j < pass.count; ++j) {
        const int32_t idx = pass.ids[j];
        const auto* group = pass.groups + static_cast<size_t>(idx) * Group::kKnownExactSize;
        const auto* tex = ptr(group, Group::kTexGroupOffset);
        const auto* objects = reinterpret_cast<const void* const*>(ptr(group, Group::kObjectsPtrOffset));
        const int32_t count = ::mts::sdk::read_field<int32_t>(group, Group::kObjectCountOffset);
        if (!tex || count < 0 || (count > 0 && !objects)) return false;

        const uint64_t key = id(tex);
        const uint32_t scale_bits = ::mts::sdk::read_field<uint32_t>(tex, Tex::kGroupScaleOffset);
        const GroupInput gi{ key, idx, count, scale_bits };

        int32_t matched_bg = -1;
        for (size_t probe = bg; probe < bank_group_count; ++probe) {
            if (bank.groups[probe].index == idx && bank.groups[probe].key == key) {
                matched_bg = static_cast<int32_t>(probe);
                bg = probe + 1u;
                break;
            }
        }

        bool clean = false;
        bool objs_validated = false;
        if (matched_bg >= 0) {
            const size_t m = static_cast<size_t>(matched_bg);
            const GroupSlice& sl = bank.group_slices[m];
            if (gi == bank.groups[m] &&
                sl.obj_end >= sl.obj_begin &&
                (sl.obj_end - sl.obj_begin) == static_cast<uint32_t>(count) &&
                sl.obj_end <= bank.inputs.size() &&
                sl.draw_end >= sl.draw_begin &&
                sl.draw_end <= bank.draws.size()) {
                clean = true;
                for (int32_t k = 0; k < count; ++k) {
                    prefetch_queue_object(objects, k, count);
                    QueueInput q;
                    if (!read_queue_input(objects[k], q)) return false;
                    if (!(q == bank.inputs[sl.obj_begin + static_cast<uint32_t>(k)])) {
                        clean = false;
                        for (int32_t rem = k + 1; rem < count; ++rem) {
                            if (!objects[rem]) return false;
                        }
                        objs_validated = true;
                        break;
                    }
                }
                if (clean) objs_validated = true;
            }
        }

        const uint32_t live_d_begin = static_cast<uint32_t>(state.live_draws.size());
        if (clean) {
            const size_t m = static_cast<size_t>(matched_bg);
            const GroupSlice& sl = bank.group_slices[m];
            const auto* indices = reinterpret_cast<const int32_t*>(ptr(tex, Tex::kMatIndicesOffset));
            const auto* entries = ptr(tex, Tex::kTexEntriesOffset);
            if ((sl.draw_end > sl.draw_begin) && (!indices || !entries)) return false;
            for (uint32_t d = sl.draw_begin; d < sl.draw_end; ++d) {
                const Binding& src = bank.bindings[d];
                if (src.group != static_cast<uint32_t>(m) ||
                    src.bucket < 0 || src.bucket >= bank.bucket_count) {
                    return false;
                }
                if (indices[src.bucket] != src.material ||
                    std::memcmp(entries + static_cast<size_t>(src.bucket) * sizeof(src.texture),
                                src.texture, sizeof(src.texture)) != 0) {
                    return false;
                }
                CompactDraw rec = bank.draws[d];
                rec.tex_mgr = const_cast<uint8_t*>(mgr);
                rec.mat_entry = src.material < 0 ? b.p_default_mat_entry :
                    const_cast<uint8_t*>(mat) + abi::CPdxParticleMatTableLayout::kFirstEntryOffset.bytes() +
                    static_cast<size_t>(src.material) * abi::CPdxParticleMatEntryLayout::kKnownExactSize;
                if (!rec.mat_entry) return false;
                state.live_draws.push_back(rec);
            }
        } else {
            if (!objs_validated) {
                for (int32_t k = 0; k < count; ++k) {
                    if (!objects[k]) return false;
                }
            }
            ++dirty_groups;
            dirty_objs += static_cast<size_t>(count);
            if (dirty_objs > max_dirty_objs || !partial_helpers_ready()) {
                return false;
            }
        }
        const uint32_t live_d_end = static_cast<uint32_t>(state.live_draws.size());

        LiveGroupPlan& lp = state.plan_groups[static_cast<size_t>(j)];
        lp.tex_group        = tex;
        lp.objects          = objects;
        lp.object_count     = count;
        lp.matched_bg       = clean ? matched_bg : -1;
        lp.draw_begin       = live_d_begin;
        lp.draw_end         = live_d_end;
        lp.dirty_draw_begin = 0u;
        lp.dirty_draw_end   = 0u;
        lp.is_clean         = clean;
    }

    state.plan_dirty_groups = dirty_groups;
    state.plan_dirty_objs   = dirty_objs;
    if (dirty_groups == 0u) {
        state.plan_mode       = PlanMode::FullClean;
        state.plan_any_pruned = (static_cast<size_t>(pass.count) != bank_group_count);
    } else {
        state.plan_mode       = PlanMode::Partial;
        state.plan_any_pruned = false;
    }
    return true;
}

inline bool build_draw_digest(
    const CompactDraw&          d,
    const std::vector<uint8_t>& vb_bytes,
    const std::vector<uint8_t>& cb_bytes,
    VerifyDrawDigest&           out) noexcept
{
    if (d.vb_offset > vb_bytes.size() || d.byte_len > vb_bytes.size() - d.vb_offset) {
        return false;
    }
    const uint64_t wm_off64 = static_cast<uint64_t>(d.wm_first_c) * 16u;
    const uint64_t wm_len64 = static_cast<uint64_t>(d.wm_num_c) * 16u;
    const uint64_t pm_off64 = static_cast<uint64_t>(d.pm_first_c) * 16u;
    if (wm_len64 == 0u || wm_off64 + wm_len64 > cb_bytes.size() ||
        pm_off64 + d3d_const::kCbAlignBytes > cb_bytes.size()) {
        return false;
    }
    out.mat_entry   = d.mat_entry;
    out.tex_mgr     = d.tex_mgr;
    out.tex_key     = d.tex_key;
    out.inst_count  = d.inst_count;
    out.vert_stride = d.vert_stride;
    out.byte_len    = d.byte_len;
    out.wm_num_c    = d.wm_num_c;
    out.vb_hash     = fnv1a_64(vb_bytes.data() + d.vb_offset, d.byte_len);
    out.wm_hash     = fnv1a_64(cb_bytes.data() + static_cast<size_t>(wm_off64), static_cast<size_t>(wm_len64));
    std::memcpy(out.params, cb_bytes.data() + static_cast<size_t>(pm_off64), d3d_const::kParamBytes);
    out.pm_tail_ok  = is_all_zero(
        cb_bytes.data() + static_cast<size_t>(pm_off64) + d3d_const::kParamBytes,
        d3d_const::kCbAlignBytes - d3d_const::kParamBytes);
    return true;
}

// Validate the active immediate context before any work is suppressed.
bool bind_snapshot() noexcept {
    auto& b = g_state.bindings;
    auto& bank = state.bank;
    void* gfx = nullptr;
    void* dev = nullptr;
    void* ctx = nullptr;
    resolve_live_dispatch(b);
    if (!read_d3d_handles(b, &gfx, &dev, &ctx) || !g_state.ctx1_ || !g_state.cb_offsetting_ok ||
        gfx != g_state.bound_gfx_ctx || dev != g_state.bound_d3d_device || ctx != g_state.bound_d3d_ctx ||
        bank.gfx_id != id(gfx) || bank.dev_id != id(dev) || bank.ctx_id != id(ctx) ||
        !bank.vb || !bank.cb || !read_gfx_default_index_count(gfx)) return false;
    auto& snap = state.live_snap;
    snap.gfx_ctx = gfx;
    snap.cb_world = *static_cast<void* const*>(b.p_world_mats_cb);
    snap.cb_param = *static_cast<void* const*>(b.p_params_cb);
    snap.quad_vb = *static_cast<void* const*>(b.p_quad_vb);
    snap.set_topology = b.set_topology;
    snap.set_vb = b.set_vb;
    snap.set_state0 = b.set_state0;
    snap.set_state1 = b.set_state1;
    snap.set_state2 = b.set_state2;
    snap.set_state3 = b.set_state3;
    snap.set_texture = b.set_texture;
    snap.update_cb = b.update_cb;
    snap.set_cb = b.set_cb;
    snap.draw_indexed_inst = b.draw_indexed_inst;
    snap.get_tex_by_key = b.get_tex_by_key;
    snap.ensure_ctx_ready = b.ensure_ctx_ready;
    snap.valid = snap.cb_world && snap.cb_param && snap.quad_vb && snap.set_topology &&
        snap.set_vb && snap.set_state0 && snap.set_state1 && snap.set_state2 && snap.set_state3 &&
        snap.set_texture && snap.update_cb && snap.set_cb && snap.draw_indexed_inst && snap.get_tex_by_key;
    return snap.valid;
}

// Exact verified inner object loop matching RenderParticles (0x01c4b750 .. 0x01c4b8e5).
void render_dirty_group(
    void*                batch_state,
    void*                renderer,
    const void*          camera,
    const LiveGroupPlan& lp,
    int32_t              max_entries)
{
    using BatchLayout = abi::CPdxParticleBatchStateLayout;
    const PfnBuildParticleQuads fn_build_quads = (state.test_camera != nullptr)
        ? state.test_partial.build_quads
        : state.live_build_quads;
    const PfnUsesParticleObjScale fn_uses_obj_scale = (state.test_camera != nullptr)
        ? state.test_partial.uses_obj_scale
        : state.live_uses_obj_scale;
    const PfnCheckParticleBatchFlush fn_check_flush = (state.test_camera != nullptr)
        ? state.test_partial.check_batch_flush
        : state.live_check_batch_flush;

    const void* tex_group = lp.tex_group;
    const float tex_scale = ::mts::sdk::read_field<Tex::GroupScaleValueType>(tex_group, Tex::kGroupScaleOffset);
    const bool batching_on = is_batching_enabled();
    const void* cam_ribbon_ctx = static_cast<const uint8_t*>(camera) + abi::SCameraLayout::kCamPosXOffset.bytes();

    for (int32_t k = 0; k < lp.object_count; ++k) {
        if (state.dry_aborted || state.partial_aborted) return;
        const void* obj = lp.objects[k];
        if (!obj) continue;
        const uint8_t flags = ::mts::sdk::read_field<Obj::FlagsValueType>(obj, Obj::kFlagsOffset);
        if ((flags & 1u) == 0u) continue;
        const void* sys_inst = ptr(obj, Obj::kSysInstOffset);
        if (!sys_inst) continue;

        int32_t quad_count = 0;
        int32_t ribbon_count = 0;
        fn_build_quads(
            sys_inst,
            state.quad_scratch.data(),
            &quad_count,
            state.ribbon_scratch.data(),
            &ribbon_count,
            max_entries);

        float scale_x = tex_scale;
        float scale_y = 1.0f;
        if (fn_uses_obj_scale(sys_inst)) {
            scale_x *= ::mts::sdk::read_field<Obj::ObjectScaleValueType>(obj, Obj::kObjectScaleOffset);
            scale_y = scale_x;
        }

        const float cur_sx = ::mts::sdk::read_field<BatchLayout::ScaleXValueType>(
            batch_state, BatchLayout::kScaleXOffset);
        const float cur_sy = ::mts::sdk::read_field<BatchLayout::ScaleYValueType>(
            batch_state, BatchLayout::kScaleYOffset);
        uint8_t need_flush = (!(scale_x == cur_sx && scale_y == cur_sy)) ? 1u : 0u;

        if (batching_on) {
            uint8_t draw_direct = 0u;
            fn_check_flush(state.quad_scratch.data(), quad_count, &need_flush, &draw_direct);
            if (need_flush != 0u) {
                hk_flush_particle_batch(batch_state, renderer, tex_group);
                if (state.dry_aborted || state.partial_aborted) return;
                write_field_at<float>(batch_state, BatchLayout::kScaleXOffset, scale_x);
                write_field_at<float>(batch_state, BatchLayout::kScaleYOffset, scale_y);
            }
            if (draw_direct == 0u) {
                invoke_append_to_batch(state.quad_scratch.data(), quad_count);
            } else if (quad_count > 0) {
                hk_draw_particle_direct(batch_state, renderer, tex_group, state.quad_scratch.data(), quad_count);
                if (state.dry_aborted || state.partial_aborted) return;
            }
        } else {
            write_field_at<float>(batch_state, BatchLayout::kScaleXOffset, scale_x);
            write_field_at<float>(batch_state, BatchLayout::kScaleYOffset, scale_y);
            if (quad_count > 0) {
                hk_draw_particle_direct(batch_state, renderer, tex_group, state.quad_scratch.data(), quad_count);
                if (state.dry_aborted || state.partial_aborted) return;
            }
        }

        write_field_at<float>(batch_state, BatchLayout::kScaleXOffset, scale_x);
        write_field_at<float>(batch_state, BatchLayout::kScaleYOffset, scale_y);
        if (ribbon_count > 0) {
            hk_draw_particle_ribbons(
                batch_state, renderer, tex_group, cam_ribbon_ctx, state.ribbon_scratch.data(), ribbon_count);
            if (state.dry_aborted || state.partial_aborted) return;
        }
    }

    if (batching_on && !state.dry_aborted && !state.partial_aborted) {
        hk_flush_particle_batch(batch_state, renderer, tex_group);
    }
}

inline void discard_dry_run_segment() noexcept {
    void* d3d_ctx = g_state.bound_d3d_ctx;
    if (g_state.is_mapped) {
        if (d3d_ctx != nullptr && g_state.streaming_d3d_vb != nullptr) {
            com_ctx_unmap(d3d_ctx, g_state.streaming_d3d_vb, 0u);
            g_state.unmap_calls.fetch_add(1u, std::memory_order_relaxed);
        }
        g_state.is_mapped    = false;
        g_state.mapped_ptr   = nullptr;
        g_state.write_cursor = 0u;
    }
    if (g_state.cb_is_mapped) {
        if (d3d_ctx != nullptr && g_state.cb_ring_buf != nullptr) {
            com_ctx_unmap(d3d_ctx, g_state.cb_ring_buf, 0u);
            ++g_state.hot.fp_cb_direct_unmaps;
        }
        g_state.cb_is_mapped    = false;
        g_state.cb_mapped_ptr   = nullptr;
        g_state.cb_write_cursor = 0u;
    }
    g_state.compact_draws.clear();
    g_state.compact_verify_hashes.clear();
    g_state.pending_draws.clear();
    g_state.wm_arena.clear();
    g_state.cb_plans.clear();
    g_state.fp_active_in_seg    = false;
    g_state.fp_last_tex_group   = nullptr;
    g_state.shadow_state_valid  = false;
    g_state.active_batch_state  = nullptr;
    g_state.compact_batch_state = nullptr;
    g_state.replay_snap.valid   = false;
    reset_fp_caches();
}

// Dry-run candidate digest builder for MTS_RV2_PARTICLE_REUSE_VERIFY=1 on
// Mode 2 (two-phase single-Map partial reuse) and Mode 1 (pruned empty groups) frames.
bool prepare_partial_verify_expected(void* renderer, const void* camera) {
    const auto& bank = state.bank;
    state.expected_digests.clear();
    state.scratch_vb_proof.clear();
    state.scratch_cb_proof.clear();

    int32_t max_entries = 0;
    uint8_t cno = 1u;
    if (state.plan_mode == PlanMode::Partial) {
        if (!partial_helpers_ready() ||
            !g_state.streaming_d3d_vb || !g_state.cb_ring_buf ||
            g_state.streaming_d3d_vb == bank.vb || g_state.cb_ring_buf == bank.cb) {
            return false;
        }
        max_entries = get_max_emitter_entries();
        if (max_entries <= 0 || max_entries > 16384) return false;
        cno = resolve_can_no_overwrite();
        if (cno == 0u || !verify_buckets_clean_and_reset_wm()) return false;
        if (state.quad_scratch.size() < static_cast<size_t>(max_entries)) {
            state.quad_scratch.resize(static_cast<size_t>(max_entries));
        }
        if (state.ribbon_scratch.size() < static_cast<size_t>(max_entries)) {
            state.ribbon_scratch.resize(static_cast<size_t>(max_entries));
        }
    }

    const ModuleState::LocalHotStats saved_hot = g_state.hot;
    const uint64_t saved_maps   = g_state.map_discard_calls.load(std::memory_order_relaxed);
    const uint64_t saved_unmaps = g_state.unmap_calls.load(std::memory_order_relaxed);

    bool ok = true;
    const size_t total_groups = state.plan_groups.size();

    // Phase 1: Single-Map dry pre-pack across ALL dirty groups in plan_groups
    // (mirrors replay_partial Phase 1 1:1, including cross-dirty-group CB caches).
    if (state.plan_mode == PlanMode::Partial) {
        using BatchLayout = abi::CPdxParticleBatchStateLayout;
        alignas(8) uint8_t batch_state[32]{};
        write_field_at<int32_t>(batch_state, BatchLayout::kQuadDirtyOffset, -1);
        write_field_at<uint32_t>(batch_state, BatchLayout::kVbOffsetOffset, 0u);
        write_field_at<uintptr_t>(batch_state, BatchLayout::kLastMatEntryOffset, 0u);
        write_field_at<float>(batch_state, BatchLayout::kScaleXOffset, -1.0f);
        write_field_at<float>(batch_state, BatchLayout::kScaleYOffset, -1.0f);
        write_field_at<uint8_t>(batch_state, BatchLayout::kCanNoOverwriteOffset, cno);

        state.dry_capturing = true;
        state.dry_aborted   = false;
        state.cb_bytes      = 0u;
        state.vb_bytes      = 0u;
        g_state.fp_last_tex_group  = nullptr;
        g_state.shadow_state_valid = false;

        for (size_t j = 0u; j < total_groups; ++j) {
            LiveGroupPlan& lp = state.plan_groups[j];
            if (lp.is_clean) {
                lp.dirty_draw_begin = 0u;
                lp.dirty_draw_end   = 0u;
                continue;
            }
            if (j == 0u || state.plan_groups[j - 1u].is_clean) {
                write_field_at<float>(batch_state, BatchLayout::kScaleXOffset, -1.0f);
                write_field_at<float>(batch_state, BatchLayout::kScaleYOffset, -1.0f);
            }
            g_state.fp_last_tex_group = nullptr;
            const uint32_t d_begin = static_cast<uint32_t>(g_state.compact_draws.size());
            render_dirty_group(batch_state, renderer, camera, lp, max_entries);
            if (state.dry_aborted || !g_state.pending_draws.empty() || g_state.circuit_broken) {
                ok = false;
                break;
            }
            lp.dirty_draw_begin = d_begin;
            lp.dirty_draw_end   = static_cast<uint32_t>(g_state.compact_draws.size());
        }

        if (ok && (state.dry_aborted || !g_state.pending_draws.empty() ||
                   (!g_state.compact_draws.empty() &&
                    (!g_state.fp_active_in_seg ||
                     state.vb_bytes != g_state.write_cursor ||
                     state.cb_bytes != g_state.cb_write_cursor)))) {
            ok = false;
        }
    }

    // Phase 2: Build expected digests in exact interleaved submission order 0..total_groups-1.
    for (size_t j = 0u; ok && j < total_groups; ++j) {
        const LiveGroupPlan& lp = state.plan_groups[j];
        if (lp.is_clean) {
            for (uint32_t d = lp.draw_begin; d < lp.draw_end; ++d) {
                VerifyDrawDigest dg{};
                if (!build_draw_digest(state.live_draws[d], bank.vb_proof, bank.cb_proof, dg)) {
                    ok = false;
                    break;
                }
                state.expected_digests.push_back(dg);
            }
        } else {
            for (uint32_t d = lp.dirty_draw_begin; d < lp.dirty_draw_end; ++d) {
                VerifyDrawDigest dg{};
                if (!build_draw_digest(g_state.compact_draws[d], state.scratch_vb_proof, state.scratch_cb_proof, dg)) {
                    ok = false;
                    break;
                }
                state.expected_digests.push_back(dg);
            }
        }
    }

    discard_dry_run_segment();
    state.dry_capturing = false;
    state.dry_aborted   = false;
    if (state.plan_mode == PlanMode::Partial) {
        (void)verify_buckets_clean_and_reset_wm();
    }
    state.scratch_cb_proof.clear();
    state.scratch_vb_proof.clear();
    state.cb_bytes = 0u;
    state.vb_bytes = 0u;
    g_state.fp_scope_valid = false;
    g_state.hot = saved_hot;
    g_state.map_discard_calls.store(saved_maps, std::memory_order_relaxed);
    g_state.unmap_calls.store(saved_unmaps, std::memory_order_relaxed);
    if (!ok) {
        state.expected_digests.clear();
    }
    return ok;
}

// Each bank holds one *whole* native pass. Keep the largest one seen in this
// generation, so small overlays cannot evict the emitter-heavy ship pass.
int prepare(void* renderer, const void* camera, int32_t pass_idx) noexcept {
    auto& bank = state.bank;
    state.recording = state.checking = state.partial_checking = state.rejected = false;
    state.dry_capturing = state.dry_aborted = false;
    state.partial_packing = state.partial_aborted = false;
    state.plan_mode = PlanMode::None;
    state.plan_any_pruned = false;
    state.plan_dirty_groups = 0u;
    state.plan_dirty_objs = 0u;
    state.live_draws.clear();
    state.plan_groups.clear();
    state.expected_digests.clear();
    state.live_snap = {};
    const auto callback = get_epoch.load(std::memory_order_acquire);
    if (!callback || !state.enabled || state.broken || !g_state.enabled || g_state.circuit_broken ||
        !g_state.fast_prep_enabled || g_state.verify_enabled || g_state.seg_verify_enabled ||
        g_state.in_replay || g_state.is_mapped || g_state.cb_is_mapped ||
        !g_state.pending_draws.empty() || !g_state.compact_draws.empty() ||
        g_rv2_fx_hooks.on_render_begin != nullptr) return -1;
    Pass pass;
    if (!read_pass(camera, pass_idx, pass)) return -1;
    const uint64_t token = callback();
    const uint64_t epoch = token & ~kLight;
    if (!epoch) {
        bank.epoch = 0;
        return -1;
    }
    if (bank.epoch == epoch && bank.pass != pass_idx && pass.objects <= bank.inputs.size()) return -1;

    state.pass = pass_idx;
    state.epoch = epoch;
    state.cb_bytes = state.vb_bytes = 0u;
    state.wrong_cb = state.wrong_vb = 0u;
    state.group = 0u;
    try {
        if ((token & kLight) && bank.epoch == epoch && bank.pass == pass_idx) {
            if (live_resources(renderer, camera, false) && bind_snapshot() &&
                inspect_inputs_partial(renderer, pass) && callback() == token) {
                if (state.verify) {
                    if (state.plan_mode == PlanMode::FullClean && !state.plan_any_pruned) {
                        state.recording = state.checking = true;
                        return -1;
                    }
                    if (prepare_partial_verify_expected(renderer, camera)) {
                        state.recording = state.checking = state.partial_checking = true;
                        return -1;
                    }
                } else {
                    // RenderParticles uses R8D only for its list/group selector
                    // (+0x22c). An empty slot runs the same profiling, camera
                    // uploads and scratch reset, then +0x257 branches to +0x437.
                    // Never modify game-owned pass lists to skip the traversal.
                    for (int32_t i = 0; i < 6; ++i) {
                        const auto* h = pass.lists + static_cast<size_t>(i) * Header::kKnownExactSize;
                        if (i != pass_idx && ::mts::sdk::read_field<int32_t>(h, Header::kCountOffset) == 0)
                            return i;
                    }
                    ++state.no_empty;
                    state.plan_mode = PlanMode::None;
                    return -1;
                }
            }
            state.plan_mode = PlanMode::None;
            state.live_draws.clear();
            state.plan_groups.clear();
            ++state.stale;
        }
        ++state.misses;
        bank.epoch = 0;
        bank.group_slices.clear();
        bank.bindings.clear();
        bank.draws.clear();
        bank.vb_proof.clear();
        bank.cb_proof.clear();
        if (live_resources(renderer, camera, true) && inspect_inputs(pass, true)) state.recording = true;
    } catch (...) {
        state.plan_mode = PlanMode::None;
        bank.epoch = 0;
        ++state.rejected_segments;
    }
    return -1;
}

void swap_buffers() noexcept {
    std::swap(state.bank.vb, g_state.streaming_d3d_vb);
    std::swap(state.bank.cb, g_state.cb_ring_buf);
    init_streaming_vb_wrapper(g_state.streaming_vb_wrapper, g_state.streaming_d3d_vb, g_state.ring_capacity_bytes);
}

// The first captured pass needs one spare VB/CB. Subsequent captures simply
// exchange the two pairs. Any allocation failure leaves the current pair alone.
bool ensure_spare() noexcept {
    auto& bank = state.bank;
    if (bank.vb && bank.cb) return true;
    ComBufferDesc desc{};
    desc.Usage = d3d_const::kUsageDynamic;
    desc.CPUAccessFlags = d3d_const::kCpuAccessWrite;
    desc.ByteWidth = g_state.ring_capacity_bytes;
    desc.BindFlags = d3d_const::kBindVertexBuffer;
    if (FAILED(com_dev_create_buffer(g_state.bound_d3d_device, &desc, nullptr, &bank.vb)) || !bank.vb) {
        discard(true);
        return false;
    }
    desc.ByteWidth = g_state.cb_ring_cap_bytes;
    desc.BindFlags = d3d_const::kBindConstantBuffer;
    if (FAILED(com_dev_create_buffer(g_state.bound_d3d_device, &desc, nullptr, &bank.cb)) || !bank.cb) {
        discard(true);
        return false;
    }
    return true;
}

void finish_recording() noexcept {
    auto& bank = state.bank;
    const auto callback = get_epoch.load(std::memory_order_acquire);
    const auto& draws = g_state.compact_draws;
    const bool epoch_ok = !state.rejected && callback && (callback() & ~kLight) == state.epoch;
    const bool empty_partial_check = state.checking && state.partial_checking && epoch_ok &&
        g_state.pending_draws.empty() && draws.empty() && !g_state.is_mapped && !g_state.cb_is_mapped;
    const bool complete = epoch_ok &&
        g_state.fp_active_in_seg && g_state.pending_draws.empty() && !draws.empty() &&
        g_state.is_mapped && g_state.cb_is_mapped && g_state.replay_snap.valid &&
        g_state.shadow_state_valid && g_state.shadow_quad_dirty == -1 && !g_state.shadow_last_mat_entry &&
        g_state.ctx1_ && g_state.bound_d3d_ctx && g_state.bound_d3d_device &&
        (!state.verify || (state.vb_bytes == g_state.write_cursor && state.cb_bytes == g_state.cb_write_cursor));
    bool retain = false;
    state.recording = false;
    if (empty_partial_check) {
        ++state.verified;
        if (!state.expected_digests.empty()) {
            ++state.mismatches;
            ++state.bad_draw;
            bank.epoch = 0;
            state.broken = true;
        } else if (state.plan_mode == PlanMode::Partial) {
            ++state.partial_replays;
            state.partial_dirty_groups += state.plan_dirty_groups;
            state.partial_dirty_objs   += state.plan_dirty_objs;
        } else {
            ++state.replayed;
        }
    } else if (!complete) {
        ++state.rejected_segments;
        bank.epoch = 0;
    } else if (state.checking && state.partial_checking) {
        ++state.verified;
        bool bad_draw = (state.expected_digests.size() != draws.size());
        bool bad_vb = false;
        bool bad_cb = false;
        for (size_t i = 0u; i < draws.size() && !bad_draw; ++i) {
            VerifyDrawDigest act{};
            if (!build_draw_digest(draws[i], state.scratch_vb_proof, state.scratch_cb_proof, act)) {
                bad_cb = true;
                bad_vb = true;
                break;
            }
            const VerifyDrawDigest& exp = state.expected_digests[i];
            if (act.mat_entry != exp.mat_entry ||
                act.tex_mgr != exp.tex_mgr ||
                act.tex_key != exp.tex_key ||
                act.inst_count != exp.inst_count ||
                act.vert_stride != exp.vert_stride ||
                act.byte_len != exp.byte_len) {
                bad_draw = true;
                break;
            }
            if (act.vb_hash != exp.vb_hash) {
                bad_vb = true;
            }
            if (act.wm_num_c != exp.wm_num_c ||
                act.wm_hash != exp.wm_hash ||
                !act.pm_tail_ok || !exp.pm_tail_ok ||
                std::memcmp(act.params, exp.params, sizeof(act.params)) != 0) {
                bad_cb = true;
            }
        }
        if (bad_draw || bad_vb || bad_cb) {
            ++state.mismatches;
            if (bad_draw) ++state.bad_draw;
            if (bad_vb) ++state.bad_vb;
            if (bad_cb) ++state.bad_cb;
            bank.epoch = 0;
            state.broken = true;
        } else if (state.plan_mode == PlanMode::Partial) {
            ++state.partial_replays;
            state.partial_dirty_groups += state.plan_dirty_groups;
            state.partial_dirty_objs   += state.plan_dirty_objs;
            for (const auto& d : state.live_draws) state.replay_instances += d.inst_count;
            state.replay_draws += state.live_draws.size();
        } else {
            ++state.replayed;
            for (const auto& d : state.live_draws) state.replay_instances += d.inst_count;
            state.replay_draws += state.live_draws.size();
        }
    } else if (state.checking) {
        ++state.verified;
        const bool bad_vb = state.wrong_vb || bank.vb_proof.size() != state.vb_bytes;
        const bool bad_cb = state.wrong_cb || bank.cb_proof.size() != state.cb_bytes;
        const bool bad_draw = state.live_draws.size() != draws.size() ||
            std::memcmp(state.live_draws.data(), draws.data(), draws.size() * sizeof(CompactDraw)) != 0;
        if (bad_draw || bad_vb || bad_cb) {
            ++state.mismatches;
            if (bad_draw) ++state.bad_draw;
            if (bad_vb) ++state.bad_vb;
            if (bad_cb) ++state.bad_cb;
            bank.epoch = 0;
            state.broken = true;
        }
    } else if (bank.bindings.size() == draws.size() && bank.group_slices.size() == bank.groups.size()) {
        uint32_t d = 0u;
        const uint32_t total_d = static_cast<uint32_t>(draws.size());
        const uint32_t total_g = static_cast<uint32_t>(bank.groups.size());
        for (uint32_t g = 0u; g < total_g; ++g) {
            const uint32_t d_begin = d;
            while (d < total_d && bank.bindings[d].group == g) {
                ++d;
            }
            bank.group_slices[g].draw_begin = d_begin;
            bank.group_slices[g].draw_end   = d;
        }
        if (d == total_d) {
            try {
                bank.draws = draws;
                for (auto& draw : bank.draws) {
                    draw.mat_entry = nullptr;
                    draw.tex_mgr = nullptr;
                }
                retain = true;
            } catch (...) {
                ++state.rejected_segments;
            }
        } else {
            ++state.rejected_segments;
        }
    } else {
        ++state.rejected_segments;
    }
    // Always submit fresh work on a capture, a shadow check or a rejection.
    flush_pending_segment(FlushReason::ScopeExit, false);
    if (retain && !g_state.circuit_broken && ensure_spare()) {
        swap_buffers();
        bank.dev_id = id(g_state.bound_d3d_device);
        bank.gfx_id = id(g_state.bound_gfx_ctx);
        bank.ctx_id = id(g_state.bound_d3d_ctx);
        bank.pass = state.pass;
        // Only completely gathered P40 quads carry no view-dependent
        // vertices. Same epoch, live world matrices, bindings and resource
        // identities are still mandatory. The engine uploads the current
        // view/projection in the original RenderParticles header every time.
        bank.view_independent_quads = gather::queue.complete_quads;
        bank.epoch = state.epoch;
        ++state.captured;
    } else if (retain) {
        ++state.rejected_segments;
    }
    state.checking = false;
    state.partial_checking = false;
    state.scratch_cb_proof.clear();
    state.scratch_vb_proof.clear();
    state.expected_digests.clear();
}

// Nothing from the cached pass has been drawn before this last preflight.
// If a resource changed during the header setup, run the complete original.
bool replay() noexcept {
    const auto callback = get_epoch.load(std::memory_order_acquire);
    if (!callback || callback() != (state.epoch | kLight) || state.bank.epoch != state.epoch ||
        !state.live_snap.valid || g_state.circuit_broken || state.rejected ||
        g_state.is_mapped || g_state.cb_is_mapped || !g_state.compact_draws.empty() ||
        !g_state.pending_draws.empty() || !g_state.ctx1_ || !state.bank.vb || !state.bank.cb ||
        !check_dispatch_ownership(g_state.bindings) || !bind_snapshot()) {
        ++state.rejected_segments;
        state.bank.epoch = 0;
        return false;
    }
    g_state.replay_snap = state.live_snap;
    g_state.shadow_quad_dirty = -1;
    g_state.shadow_last_mat_entry = nullptr;
    g_state.shadow_state_valid = true;
    g_state.active_batch_state = nullptr;
    g_state.compact_batch_state = nullptr;
    g_state.compact_draws.swap(state.live_draws);
    for (const auto& draw : g_state.compact_draws) state.replay_instances += draw.inst_count;
    state.replay_draws += g_state.compact_draws.size();
    swap_buffers();
    replay_compact_segment(false);
    swap_buffers();
    ++state.replayed;
    return true;
}

// Mode 2 Two-Phase Single-Map Ordered Interleaved Replay:
//   - Phase 1 (Single-Map Dirty Pre-Pack): pre-packs ALL dirty groups in plan_groups
//     consecutively into g_state.streaming_d3d_vb / g_state.cb_ring_buf with AT MOST
//     ONE Map(WRITE_DISCARD) + ONE Unmap per frame, recording each dirty group's
//     [dirty_draw_begin, dirty_draw_end) slice in g_state.compact_draws.
//     If any dirty group hits a Direct/Ribbon barrier or overflows the VB/CB ring,
//     cleanly unmaps & discards partial pre-packed draws (nothing submitted to D3D11 yet!),
//     keeps Bank (bank.vb / bank.cb / bank.epoch) 100% untouched, and returns false so
//     hk_render_particles runs full orig_render_particles in exact draw order.
//   - Phase 2 (Single Ordered Interleaved Submit): walks plan_groups 0..total_groups-1
//     in exact submission order, binding bank.vb/cb for clean slices and
//     streaming_d3d_vb/cb_ring_buf for dirty slices with zero Map(WRITE_DISCARD) on Bank.
bool replay_partial(void* renderer, const void* camera) noexcept {
    const auto callback = get_epoch.load(std::memory_order_acquire);
    if (!callback || callback() != (state.epoch | kLight) || state.bank.epoch != state.epoch ||
        !state.live_snap.valid || g_state.circuit_broken || state.rejected ||
        g_state.is_mapped || g_state.cb_is_mapped || !g_state.compact_draws.empty() ||
        !g_state.pending_draws.empty() || !g_state.ctx1_ || !state.bank.vb || !state.bank.cb ||
        !g_state.streaming_d3d_vb || !g_state.cb_ring_buf ||
        g_state.streaming_d3d_vb == state.bank.vb || g_state.cb_ring_buf == state.bank.cb ||
        !partial_helpers_ready() || !check_dispatch_ownership(g_state.bindings) || !bind_snapshot()) {
        ++state.rejected_segments;
        return false;
    }

    const int32_t max_entries = get_max_emitter_entries();
    const uint8_t cno = resolve_can_no_overwrite();
    if (max_entries <= 0 || max_entries > 16384 || cno == 0u || !verify_buckets_clean_and_reset_wm()) {
        ++state.rejected_segments;
        return false;
    }

    try {
        if (state.quad_scratch.size() < static_cast<size_t>(max_entries)) {
            state.quad_scratch.resize(static_cast<size_t>(max_entries));
        }
        if (state.ribbon_scratch.size() < static_cast<size_t>(max_entries)) {
            state.ribbon_scratch.resize(static_cast<size_t>(max_entries));
        }
    } catch (...) {
        ++state.rejected_segments;
        return false;
    }

    using BatchLayout = abi::CPdxParticleBatchStateLayout;
    using MatLayout   = abi::CPdxParticleMatEntryLayout;

    // ------------------------------------------------------------------------
    // Phase 1: Single-Map Dirty Pre-Pack (0 D3D11 draws submitted here)
    // ------------------------------------------------------------------------
    const uint64_t maps_before = g_state.map_discard_calls.load(std::memory_order_relaxed);
    alignas(8) uint8_t batch_state[32]{};
    write_field_at<int32_t>(batch_state, BatchLayout::kQuadDirtyOffset, -1);
    write_field_at<uint32_t>(batch_state, BatchLayout::kVbOffsetOffset, 0u);
    write_field_at<uintptr_t>(batch_state, BatchLayout::kLastMatEntryOffset, 0u);
    write_field_at<float>(batch_state, BatchLayout::kScaleXOffset, -1.0f);
    write_field_at<float>(batch_state, BatchLayout::kScaleYOffset, -1.0f);
    write_field_at<uint8_t>(batch_state, BatchLayout::kCanNoOverwriteOffset, cno);

    state.partial_packing      = true;
    state.partial_aborted      = false;
    g_state.shadow_state_valid = false;
    g_state.fp_last_tex_group  = nullptr;

    const size_t total_groups = state.plan_groups.size();
    try {
        for (size_t j = 0u; j < total_groups; ++j) {
            LiveGroupPlan& lp = state.plan_groups[j];
            if (lp.is_clean) {
                lp.dirty_draw_begin = 0u;
                lp.dirty_draw_end   = 0u;
                continue;
            }
            if (j == 0u || state.plan_groups[j - 1u].is_clean) {
                write_field_at<float>(batch_state, BatchLayout::kScaleXOffset, -1.0f);
                write_field_at<float>(batch_state, BatchLayout::kScaleYOffset, -1.0f);
            }
            g_state.fp_last_tex_group = nullptr;
            const uint32_t d_begin = static_cast<uint32_t>(g_state.compact_draws.size());
            render_dirty_group(batch_state, renderer, camera, lp, max_entries);
            if (state.partial_aborted || !g_state.pending_draws.empty() || g_state.circuit_broken) {
                state.partial_aborted = true;
                break;
            }
            lp.dirty_draw_begin = d_begin;
            lp.dirty_draw_end   = static_cast<uint32_t>(g_state.compact_draws.size());
        }
    } catch (...) {
        state.partial_aborted = true;
    }
    state.partial_packing = false;

    const bool has_dirty_draws = !g_state.compact_draws.empty();
    const bool prepack_bad = state.partial_aborted ||
                             !g_state.pending_draws.empty() ||
                             g_state.circuit_broken ||
                             (has_dirty_draws &&
                              (!g_state.fp_active_in_seg || !g_state.is_mapped || !g_state.cb_is_mapped));

    ModuleState::ReplaySnapshot snap = state.live_snap;
    void* const d3d_ctx = g_state.bound_d3d_ctx;
    void* const ctx1    = g_state.ctx1_;
    const bool can_submit = !prepack_bad &&
                            snap.valid &&
                            (snap.gfx_ctx != nullptr) &&
                            (snap.set_topology != nullptr) &&
                            (snap.set_vb != nullptr) &&
                            (snap.set_state0 != nullptr) &&
                            (snap.set_state1 != nullptr) &&
                            (snap.set_state2 != nullptr) &&
                            (snap.set_state3 != nullptr) &&
                            (snap.set_texture != nullptr) &&
                            (snap.draw_indexed_inst != nullptr) &&
                            (snap.get_tex_by_key != nullptr) &&
                            (snap.quad_vb != nullptr) &&
                            (state.bank.vb != nullptr) &&
                            (state.bank.cb != nullptr) &&
                            (g_state.streaming_d3d_vb != nullptr) &&
                            (g_state.cb_ring_buf != nullptr) &&
                            (ctx1 != nullptr) &&
                            (d3d_ctx != nullptr);
    if (!can_submit) {
        discard_dry_run_segment();
        state.partial_aborted = false;
        (void)verify_buckets_clean_and_reset_wm();
        publish_hot_stats();
        ++state.rejected_segments;
        return false;
    }

    // Unmap streaming_d3d_vb and cb_ring_buf ONCE before Phase 2 submits any draws.
    if (g_state.is_mapped) {
        com_ctx_unmap(d3d_ctx, g_state.streaming_d3d_vb, 0u);
        g_state.unmap_calls.fetch_add(1u, std::memory_order_relaxed);
        g_state.is_mapped    = false;
        g_state.mapped_ptr   = nullptr;
        g_state.write_cursor = 0u;
    }
    if (g_state.cb_is_mapped) {
        com_ctx_unmap(d3d_ctx, g_state.cb_ring_buf, 0u);
        ++g_state.hot.fp_cb_direct_unmaps;
        g_state.cb_is_mapped    = false;
        g_state.cb_mapped_ptr   = nullptr;
        g_state.cb_write_cursor = 0u;
    }

    const uint64_t maps_used = g_state.map_discard_calls.load(std::memory_order_relaxed) - maps_before;

    // ------------------------------------------------------------------------
    // Phase 2: Single Ordered Interleaved Submit (bank.vb/cb <-> stream.vb/cb)
    // ------------------------------------------------------------------------
    if (!state.live_draws.empty() || has_dirty_draws) {
        if (has_dirty_draws) {
            g_state.scope_exit_flushes.fetch_add(1u, std::memory_order_relaxed);
        }
        g_state.segment_flushes.fetch_add(1u, std::memory_order_relaxed);

        g_state.in_replay = true;
        if (read_gfx_lazy_flush_flag(snap.gfx_ctx) == 0u && snap.ensure_ctx_ready != nullptr) {
            snap.ensure_ctx_ready(snap.gfx_ctx);
        }

        void* vb_arr_quad[1] = { snap.quad_vb };
        snap.set_topology(snap.gfx_ctx, d3d_const::kTopologyTriangles);
        snap.set_vb(snap.gfx_ctx, 1u, vb_arr_quad, 0u, nullptr, nullptr);

        const uint32_t default_index_count = read_gfx_default_index_count(snap.gfx_ctx);
        if (default_index_count == 0u) {
            g_state.seg_fb_zero_index_count.fetch_add(1u, std::memory_order_relaxed);
        }

        void* prev_vs_cbs[2] = { nullptr, nullptr };
        com_ctx_vs_get_cb(d3d_ctx, d3d_const::kCbSlotParams, 2u, prev_vs_cbs);

        void* const bank_vb   = state.bank.vb;
        void* const bank_cb   = state.bank.cb;
        void* const stream_vb = g_state.streaming_d3d_vb;
        void* const stream_cb = g_state.cb_ring_buf;
        const uint32_t pm_nc_const = d3d_const::kCbAlignConsts;

        void*    bound_wm_cb      = nullptr;
        uint32_t bound_wm_fc      = 0u;
        uint32_t bound_wm_nc      = 0u;
        void*    bound_pm_cb      = nullptr;
        uint32_t bound_pm_fc      = 0u;
        void*    bound_vb_buf     = nullptr;
        uint32_t bound_vb_off     = 0u;
        uint32_t bound_vb_str     = 0u;
        void*    cur_last_mat     = nullptr;
        bool     tex_bound        = false;
        void*    bound_tex_ptr    = nullptr;
        void*    bound_sampler    = nullptr;

        for (TexCacheEntry& e : g_state.tex_cache) {
            e.valid = false;
        }

        auto submit_slice = [&](const CompactDraw* draws_base,
                                uint32_t           d_begin,
                                uint32_t           d_end,
                                void*              cur_vb,
                                void*              cur_cb,
                                bool               from_bank) noexcept {
            for (uint32_t d = d_begin; d < d_end; ++d) {
                const CompactDraw& rec = draws_base[d];

                if (bound_wm_cb != cur_cb || bound_wm_fc != rec.wm_first_c || bound_wm_nc != rec.wm_num_c) {
                    com_ctx1_vs_set_cb1(ctx1, d3d_const::kCbSlotWorldMats, 1u, &cur_cb, &rec.wm_first_c, &rec.wm_num_c);
                    bound_wm_cb = cur_cb;
                    bound_wm_fc = rec.wm_first_c;
                    bound_wm_nc = rec.wm_num_c;
                    ++g_state.hot.seg_cb_wm_binds;
                }

                if (cur_last_mat != rec.mat_entry) {
                    const void* m = rec.mat_entry;
                    snap.set_state0(snap.gfx_ctx, ptr_from_uptr(mts::sdk::read_field<MatLayout::State0ValueType>(m, MatLayout::kState0Offset)));
                    snap.set_state1(snap.gfx_ctx, ptr_from_uptr(mts::sdk::read_field<MatLayout::State1ValueType>(m, MatLayout::kState1Offset)));
                    snap.set_state3(snap.gfx_ctx, ptr_from_uptr(mts::sdk::read_field<MatLayout::State3ValueType>(m, MatLayout::kState3Offset)));
                    snap.set_state2(snap.gfx_ctx, ptr_from_uptr(mts::sdk::read_field<MatLayout::State2ValueType>(m, MatLayout::kState2Offset)));
                    cur_last_mat = rec.mat_entry;
                }

                if (bound_vb_buf != cur_vb || bound_vb_off != rec.vb_offset || bound_vb_str != rec.vert_stride) {
                    com_ctx_ia_set_vb(d3d_ctx, 1u, 1u, &cur_vb, &rec.vert_stride, &rec.vb_offset);
                    bound_vb_buf = cur_vb;
                    bound_vb_off = rec.vb_offset;
                    bound_vb_str = rec.vert_stride;
                    ++g_state.hot.seg_vb_binds;
                } else {
                    ++g_state.hot.seg_vb_binds_skipped;
                }

                const size_t tslot = static_cast<size_t>((reinterpret_cast<uintptr_t>(rec.tex_mgr) >> 4) ^
                                                         (static_cast<uint32_t>(rec.tex_key) * 2654435761u)) &
                                     (kTexCacheSlots - 1u);
                TexCacheEntry& te = g_state.tex_cache[tslot];
                void* tex_ptr = nullptr;
                if (te.valid && te.tex_mgr == rec.tex_mgr && te.tex_key == rec.tex_key && te.tex_ptr != nullptr) {
                    tex_ptr = te.tex_ptr;
                    ++g_state.hot.fp_tex_cache_hits;
                    ++g_state.hot.seg_tex_lookups_skipped;
                } else {
                    tex_ptr = snap.get_tex_by_key(rec.tex_mgr, rec.tex_key);
                    ++g_state.hot.fp_tex_cache_misses;
                    ++g_state.hot.seg_tex_lookups;
                    if (tex_ptr != nullptr) {
                        te.tex_mgr = rec.tex_mgr;
                        te.tex_key = rec.tex_key;
                        te.tex_ptr = tex_ptr;
                        te.valid   = true;
                    }
                }

                void* sampler = ptr_from_uptr(mts::sdk::read_field<MatLayout::SamplerValueType>(
                    rec.mat_entry, MatLayout::kSamplerOffset));
                if (!tex_bound || bound_tex_ptr != tex_ptr || bound_sampler != sampler) {
                    void* tex_arr[1] = { tex_ptr };
                    snap.set_texture(snap.gfx_ctx, 1u, tex_arr, 1u, 0u, sampler);
                    tex_bound     = true;
                    bound_tex_ptr = tex_ptr;
                    bound_sampler = sampler;
                    ++g_state.hot.seg_tex_binds;
                } else {
                    ++g_state.hot.seg_tex_binds_skipped;
                }

                if (bound_pm_cb != cur_cb || bound_pm_fc != rec.pm_first_c) {
                    com_ctx1_vs_set_cb1(ctx1, d3d_const::kCbSlotParams, 1u, &cur_cb, &rec.pm_first_c, &pm_nc_const);
                    bound_pm_cb = cur_cb;
                    bound_pm_fc = rec.pm_first_c;
                    ++g_state.hot.seg_cb_param_binds;
                }

                if (default_index_count > 0u) {
                    com_ctx_draw_idx_inst(d3d_ctx, default_index_count, rec.inst_count, 0u, 0, 0u);
                    ++g_state.hot.seg_direct_draws;
                } else {
                    snap.draw_indexed_inst(snap.gfx_ctx, 0u, rec.inst_count);
                }
                ++g_state.hot.draws_replayed;
                ++g_state.hot.fp_compact_draws;
                g_state.hot.instances_replayed += rec.inst_count;
                if (from_bank) {
                    ++state.replay_draws;
                    state.replay_instances += rec.inst_count;
                }
            }
        };

        const CompactDraw* const clean_base = state.live_draws.data();
        const CompactDraw* const dirty_base = g_state.compact_draws.data();
        size_t j = 0u;
        while (j < total_groups) {
            if (state.plan_groups[j].is_clean) {
                const uint32_t d_begin = state.plan_groups[j].draw_begin;
                uint32_t d_end = state.plan_groups[j].draw_end;
                ++j;
                while (j < total_groups && state.plan_groups[j].is_clean) {
                    d_end = state.plan_groups[j].draw_end;
                    ++j;
                }
                if (d_end > d_begin) {
                    submit_slice(clean_base, d_begin, d_end, bank_vb, bank_cb, /*from_bank=*/true);
                }
            } else {
                const uint32_t d_begin = state.plan_groups[j].dirty_draw_begin;
                uint32_t d_end = state.plan_groups[j].dirty_draw_end;
                ++j;
                while (j < total_groups && !state.plan_groups[j].is_clean) {
                    d_end = state.plan_groups[j].dirty_draw_end;
                    ++j;
                }
                if (d_end > d_begin) {
                    submit_slice(dirty_base, d_begin, d_end, stream_vb, stream_cb, /*from_bank=*/false);
                }
            }
        }

        com_ctx_vs_set_cb(d3d_ctx, d3d_const::kCbSlotParams, 2u, prev_vs_cbs);
        com_safe_release(prev_vs_cbs[0]);
        com_safe_release(prev_vs_cbs[1]);
        g_state.in_replay = false;
    }

    g_state.compact_draws.clear();
    g_state.compact_verify_hashes.clear();
    g_state.fp_active_in_seg    = false;
    g_state.fp_last_tex_group   = nullptr;
    reset_fp_caches();
    g_state.active_batch_state  = nullptr;
    g_state.compact_batch_state = nullptr;
    g_state.shadow_state_valid  = false;
    g_state.replay_snap.valid   = false;
    publish_hot_stats();

    ++state.partial_replays;
    state.partial_maps         += maps_used;
    state.partial_dirty_groups += state.plan_dirty_groups;
    state.partial_dirty_objs   += state.plan_dirty_objs;
    return true;
}
} // namespace reuse

void hk_render_particles(void* renderer, const void* camera, int32_t pass_idx) {
    const bool is_top_scope = (g_state.render_depth == 0);
    bool skip_orig = false;
    if (is_top_scope) {
        g_state.main_tid.store(GetCurrentThreadId(), std::memory_order_release);
        g_state.fp_scope_valid    = false;
        g_state.fp_last_tex_group = nullptr;
        if (g_rv2_fx_hooks.on_render_begin != nullptr) {
            skip_orig = g_rv2_fx_hooks.on_render_begin(renderer, camera, pass_idx);
        }
    }
    ++g_state.render_depth;
    ++g_state.hot.scope_entries;

    bool reused = false;
    if (!is_top_scope && reuse::state.enabled) {
        lookahead::armed = false;
        lookahead::lines.clear();
        gather::end();
        reuse::state.rejected = true;
    }
    if (!skip_orig && g_state.orig_render_particles != nullptr) {
        const int32_t empty = is_top_scope && reuse::state.enabled && ::mts::rv2::fleet_scene_enabled()
            ? reuse::prepare(renderer, camera, pass_idx) : -1;
        if (empty >= 0) {
            g_state.orig_render_particles(renderer, camera, empty);
            if (reuse::state.plan_mode == reuse::PlanMode::Partial) {
                reused = reuse::replay_partial(renderer, camera);
            } else {
                reused = reuse::replay();
            }
        }
        if (!reused) {
            if (is_top_scope) gather::begin();
            if (is_top_scope && reuse::state.recording && !reuse::state.test_camera && !lookahead::lines.empty()) {
                lookahead::armed = true;
                lookahead::cursor = 0;
                // Cover dependent system/emitter loads while the engine
                // appends preceding systems. Addresses are hints only.
                for (unsigned i = 0; i < 9; ++i) lookahead::request();
            }
            g_state.orig_render_particles(renderer, camera, pass_idx);
            if (is_top_scope && lookahead::armed) {
                lookahead::armed = false;
                lookahead::lines.clear();
            }
            if (is_top_scope) gather::end(true);
        }
    }

    --g_state.render_depth;
    if (g_state.render_depth == 0) {
        if (!skip_orig && !reused) {
            // orig_render_particles has already returned: its stack-local batch_state MUST NOT be touched!
            if (reuse::state.recording) reuse::finish_recording();
            else flush_pending_segment(FlushReason::ScopeExit, false);
        }
        if (reuse::state.enabled) {
            reuse::state.plan_mode = reuse::PlanMode::None;
            reuse::state.live_snap = {};
            reuse::state.live_draws.clear();
            reuse::state.plan_groups.clear();
        }
        g_state.fp_scope_valid    = false;
        g_state.fp_last_tex_group = nullptr;
        if (g_rv2_fx_hooks.on_render_end != nullptr) {
            g_rv2_fx_hooks.on_render_end(renderer, camera, pass_idx);
        }
    }
}

void hk_flush_particle_batch(void* batch_state, void* renderer, const void* tex_group) {
    if (!record_flush_particle_batch(batch_state, renderer, tex_group)) {
        gather::end();
        reuse::reject();
        if (reuse::state.dry_capturing || reuse::state.partial_packing) {
            return;
        }
        if (g_state.orig_flush_batch != nullptr) {
            g_state.orig_flush_batch(batch_state, renderer, tex_group);
        }
        g_state.shadow_state_valid = false;
        g_state.fp_last_tex_group  = nullptr;
    }
}

void hk_draw_particle_direct(
    void*       batch_state,
    void*       renderer,
    const void* tex_group,
    const void* quads,
    int32_t     count)
{
    if (reuse::state.dry_capturing || reuse::state.partial_packing) {
        if (count > 0) {
            flush_pending_segment(FlushReason::BarrierDirect, true);
        }
        return;
    }
    if (count > 0) {
        flush_pending_segment(FlushReason::BarrierDirect, true);
    }
    if (g_state.orig_draw_direct != nullptr) {
        g_state.orig_draw_direct(batch_state, renderer, tex_group, quads, count);
    }
    if (count > 0) {
        g_state.shadow_state_valid = false;
        g_state.fp_last_tex_group  = nullptr;
    }
}

void hk_draw_particle_ribbons(
    void*       batch_state,
    void*       renderer,
    const void* tex_group,
    const void* ribbons,
    const void* scratch,
    int32_t     count)
{
    if (reuse::state.dry_capturing || reuse::state.partial_packing) {
        if (count > 0) {
            flush_pending_segment(FlushReason::BarrierRibbon, true);
        }
        return;
    }
    if (count > 0) {
        flush_pending_segment(FlushReason::BarrierRibbon, true);
    }
    if (g_state.orig_draw_ribbons != nullptr) {
        g_state.orig_draw_ribbons(batch_state, renderer, tex_group, ribbons, scratch, count);
    }
    if (count > 0) {
        g_state.shadow_state_valid = false;
        g_state.fp_last_tex_group  = nullptr;
    }
}

} // namespace

// ============================================================================
// Standard Pluggable Module Lifecycle API
// ============================================================================

OptModuleResult init_opt_particle_vb_stream(const MtContext& ctx) noexcept {
    OptModuleResult res{};
    res.name = "particle_vb_stream";

    // Strictly default OFF; missing key leaves 0 hooks installed.
    const bool requested = mts_env_bool(L"MTS_OPT_PARTICLE_VB_STREAM", false);
    if (!requested) {
        res.enabled = false;
        return res;
    }
    res.enabled = true;

    // Hard PE header target gate: v4.6.2 (9281) only; 0-hook passthrough on v3.14 & unknown binaries.
    uint32_t ts = 0u, img_sz = 0u;
    if (!read_pe_identity(ctx.exe_base, &ts, &img_sz)) {
        res.hooks_failed = 1u;
        std::snprintf(res.summary, sizeof(res.summary), "PE header unreadable");
        return res;
    }
    if (ts != mts::sdk::gen::win64_v462_9281::kPeTimeDateStamp ||
        img_sz != mts::sdk::gen::win64_v462_9281::kPeSizeOfImage) {
        g_state.enabled = false;
        std::snprintf(res.summary, sizeof(res.summary), "passthrough (ts=0x%08x sz=0x%08x)", ts, img_sz);
        return res;
    }

    int ring_mb = mts_env_int(L"MTS_OPT_PARTICLE_VB_RING_MB", static_cast<int>(d3d_const::kDefaultRingMB));
    ring_mb = std::clamp(ring_mb, static_cast<int>(d3d_const::kMinRingMB), static_cast<int>(d3d_const::kMaxRingMB));
    const bool verify_on = mts_env_bool(L"MTS_OPT_PARTICLE_VB_VERIFY", false);

    // Stage D segmented CB + direct COM replay (independent default-OFF sub-switch)
    const bool seg_submit_on = mts_env_bool(L"MTS_OPT_PARTICLE_SEG_SUBMIT", false);
    int cb_ring_mb = mts_env_int(L"MTS_OPT_PARTICLE_CB_RING_MB", static_cast<int>(d3d_const::kDefaultCbRingMB));
    cb_ring_mb = std::clamp(cb_ring_mb, static_cast<int>(d3d_const::kMinCbRingMB), static_cast<int>(d3d_const::kMaxCbRingMB));
    const bool seg_verify_on = mts_env_bool(L"MTS_OPT_PARTICLE_SEG_VERIFY", false);

    // Phase 2 Fast-Prep & Fast-Append (independent default-OFF sub-switches)
    const bool fast_prep_on          = mts_env_bool(L"MTS_OPT_PARTICLE_FAST_PREP", false);
    const bool fast_append_on        = mts_env_bool(L"MTS_OPT_PARTICLE_FAST_APPEND", false);
    const bool fast_append_verify_on = mts_env_bool(L"MTS_OPT_PARTICLE_FAST_APPEND_VERIFY", false);

    // Verify read-only GfxEnsureContextReady (0x01eb3180) 12-byte prologue before enabling direct COM replay.
    bool ensure_sig_ok = false;
    g_state.live_ensure_ctx_ready = nullptr;
    if (seg_submit_on &&
        mts_is_readable_range(ctx.exe_base + v462_rva::kGfxEnsureCtxReady, 12u) &&
        std::memcmp(reinterpret_cast<const void*>(ctx.exe_base + v462_rva::kGfxEnsureCtxReady),
                    v462_rva::kSigEnsureCtxReady, 12u) == 0) {
        g_state.live_ensure_ctx_ready = reinterpret_cast<PfnEnsureCtxReady>(ctx.exe_base + v462_rva::kGfxEnsureCtxReady);
        ensure_sig_ok = true;
    }

    // Verify 12-byte prologues of inner RenderParticles helpers (0x01e96640, 0x01e96970, 0x01c4b120,
    // and pre-detour 0x01c4b200) + global readability for Mode 2 partial reuse (non-fatal if mismatched).
    reuse::state.live_partial_ok        = false;
    reuse::state.live_build_quads       = nullptr;
    reuse::state.live_uses_obj_scale    = nullptr;
    reuse::state.live_check_batch_flush = nullptr;
    reuse::state.live_append_batch      = nullptr;
    reuse::state.p_can_no_overwrite_cfg = nullptr;
    reuse::state.p_batching_enabled     = nullptr;
    reuse::state.slot_get_api_type      = nullptr;
    reuse::state.p_max_emitter_entries  = nullptr;

    const bool append_sig_ok =
        mts_is_readable_range(ctx.exe_base + v462_rva::kAppendToBatch, 12u) &&
        std::memcmp(reinterpret_cast<const void*>(ctx.exe_base + v462_rva::kAppendToBatch),
                    v462_rva::kSigAppendToBatch, 12u) == 0;
    if (append_sig_ok) {
        reuse::state.live_append_batch = reinterpret_cast<PfnAppendToBatch>(
            ctx.exe_base + v462_rva::kAppendToBatch);
    }
    const bool partial_sigs_ok =
        append_sig_ok &&
        mts_is_readable_range(ctx.exe_base + v462_rva::kBuildParticleQuads, 12u) &&
        std::memcmp(reinterpret_cast<const void*>(ctx.exe_base + v462_rva::kBuildParticleQuads),
                    v462_rva::kSigBuildParticleQuads, 12u) == 0 &&
        mts_is_readable_range(ctx.exe_base + v462_rva::kUsesParticleObjScale, 12u) &&
        std::memcmp(reinterpret_cast<const void*>(ctx.exe_base + v462_rva::kUsesParticleObjScale),
                    v462_rva::kSigUsesParticleObjScale, 12u) == 0 &&
        mts_is_readable_range(ctx.exe_base + v462_rva::kCheckParticleBatchFlush, 12u) &&
        std::memcmp(reinterpret_cast<const void*>(ctx.exe_base + v462_rva::kCheckParticleBatchFlush),
                    v462_rva::kSigCheckParticleBatchFlush, 12u) == 0 &&
        mts_is_readable_range(ctx.exe_base + v462_rva::kGlobalCanNoOverwrite, 2u) &&
        mts_is_readable_range(ctx.exe_base + v462_rva::kSlotGetGfxApiType, sizeof(void*)) &&
        mts_is_readable_range(ctx.exe_base + v462_rva::kGlobalMaxEmitterEntries, sizeof(int32_t));
    if (partial_sigs_ok) {
        reuse::state.live_build_quads = reinterpret_cast<PfnBuildParticleQuads>(
            ctx.exe_base + v462_rva::kBuildParticleQuads);
        reuse::state.live_uses_obj_scale = reinterpret_cast<PfnUsesParticleObjScale>(
            ctx.exe_base + v462_rva::kUsesParticleObjScale);
        reuse::state.live_check_batch_flush = reinterpret_cast<PfnCheckParticleBatchFlush>(
            ctx.exe_base + v462_rva::kCheckParticleBatchFlush);
        reuse::state.p_can_no_overwrite_cfg = reinterpret_cast<const uint8_t*>(
            ctx.exe_base + v462_rva::kGlobalCanNoOverwrite);
        reuse::state.p_batching_enabled = reinterpret_cast<const uint8_t*>(
            ctx.exe_base + v462_rva::kGlobalBatchingEnabled);
        reuse::state.slot_get_api_type = reinterpret_cast<const void*>(
            ctx.exe_base + v462_rva::kSlotGetGfxApiType);
        reuse::state.p_max_emitter_entries = reinterpret_cast<const int32_t*>(
            ctx.exe_base + v462_rva::kGlobalMaxEmitterEntries);
        reuse::state.live_partial_ok = true;
    }

    g_state.exe_base            = ctx.exe_base;
    g_state.ring_capacity_bytes = static_cast<uint32_t>(ring_mb) * 1024u * 1024u;
    g_state.verify_enabled      = verify_on;
    g_state.seg_submit_enabled  = seg_submit_on && ensure_sig_ok;
    g_state.cb_ring_cap_bytes   = static_cast<uint32_t>(cb_ring_mb) * 1024u * 1024u;
    g_state.seg_verify_enabled  = seg_verify_on && g_state.seg_submit_enabled;
    g_state.fast_prep_enabled   = fast_prep_on && g_state.seg_submit_enabled;
    g_state.fast_append_enabled = false;
    g_state.fast_append_verify  = fast_append_verify_on;
    init_live_bindings(ctx.exe_base);

    g_state.pending_draws.reserve(2048u);
    g_state.wm_arena.reserve(65536u);
    if (g_state.seg_submit_enabled) {
        g_state.cb_plans.reserve(2048u);
    }
    if (g_state.fast_prep_enabled) {
        g_state.compact_draws.reserve(4096u);
        g_state.wm_cache.resize(kWmCacheSlots);
        if (verify_on) {
            g_state.compact_verify_hashes.reserve(4096u);
        }
    }

    constexpr uint32_t kTotalSites = 4u;
    const HookTxMark tx = mts_hook_tx_begin();

    void* orig_rp = nullptr;
    if (mts_install_detour(
            "ParticleVB_RenderParticles",
            ctx.exe_base + v462_rva::kRenderParticles,
            reinterpret_cast<void*>(&hk_render_particles),
            &orig_rp,
            v462_rva::kSigRenderParticles,
            sizeof(v462_rva::kSigRenderParticles))) {
        g_state.orig_render_particles = reinterpret_cast<PfnRenderParticles>(orig_rp);
        ++res.hooks_ok;
    } else {
        ++res.hooks_failed;
    }

    void* orig_fb = nullptr;
    if (mts_install_detour(
            "ParticleVB_FlushParticleBatch",
            ctx.exe_base + v462_rva::kFlushParticleBatch,
            reinterpret_cast<void*>(&hk_flush_particle_batch),
            &orig_fb,
            v462_rva::kSigFlushParticleBatch,
            sizeof(v462_rva::kSigFlushParticleBatch))) {
        g_state.orig_flush_batch = reinterpret_cast<PfnFlushParticleBatch>(orig_fb);
        ++res.hooks_ok;
    } else {
        ++res.hooks_failed;
    }

    void* orig_dd = nullptr;
    if (mts_install_detour(
            "ParticleVB_DrawParticleDirect",
            ctx.exe_base + v462_rva::kDrawParticleDirect,
            reinterpret_cast<void*>(&hk_draw_particle_direct),
            &orig_dd,
            v462_rva::kSigDrawParticleDirect,
            sizeof(v462_rva::kSigDrawParticleDirect))) {
        g_state.orig_draw_direct = reinterpret_cast<PfnDrawParticleDirect>(orig_dd);
        ++res.hooks_ok;
    } else {
        ++res.hooks_failed;
    }

    void* orig_dr = nullptr;
    if (mts_install_detour(
            "ParticleVB_DrawParticleRibbons",
            ctx.exe_base + v462_rva::kDrawParticleRibbons,
            reinterpret_cast<void*>(&hk_draw_particle_ribbons),
            &orig_dr,
            v462_rva::kSigDrawParticleRibbons,
            sizeof(v462_rva::kSigDrawParticleRibbons))) {
        g_state.orig_draw_ribbons = reinterpret_cast<PfnDrawParticleRibbons>(orig_dr);
        ++res.hooks_ok;
    } else {
        ++res.hooks_failed;
    }

    // Activate only when ALL 4 core sites installed cleanly; rollback partial hooks otherwise.
    const bool all_ok = (res.hooks_ok == kTotalSites);
    if (!all_ok) {
        mts_hook_tx_rollback(tx);
        g_state.orig_render_particles = nullptr;
        g_state.orig_flush_batch      = nullptr;
        g_state.orig_draw_direct      = nullptr;
        g_state.orig_draw_ribbons     = nullptr;
        g_state.orig_append_batch     = nullptr;
    } else if (fast_append_on) {
        // Optional 5th particle-exclusive site: AppendToBatch (0x01c4b200)
        void* orig_ab = nullptr;
        if (mts_install_detour(
                "ParticleVB_AppendToBatch",
                ctx.exe_base + v462_rva::kAppendToBatch,
                reinterpret_cast<void*>(&hk_append_to_batch),
                &orig_ab,
                v462_rva::kSigAppendToBatch,
                sizeof(v462_rva::kSigAppendToBatch))) {
            g_state.orig_append_batch   = reinterpret_cast<PfnAppendToBatch>(orig_ab);
            g_state.fast_append_enabled = true;
            ++res.hooks_ok;
        } else {
            // Non-fatal: leave core VB/CB streaming active without Fast-Append.
            g_state.orig_append_batch   = nullptr;
            g_state.fast_append_enabled = false;
        }
    }
    g_state.initialized = true;
    g_state.enabled     = all_ok;
    reuse::state.enabled = all_ok && g_state.fast_prep_enabled &&
        mts_env_bool(L"MTS_RV2_PARTICLE_REUSE", false);
    reuse::state.verify = reuse::state.enabled &&
        mts_env_bool(L"MTS_RV2_PARTICLE_REUSE_VERIFY", false);
    reuse::state.log = ctx.log_fn;
    res.installed       = all_ok;
    std::snprintf(res.summary, sizeof(res.summary),
                  "%s ring=%dMB verify=%d seg=%d cb=%dMB segv=%d fp=%d fa=%d fav=%d",
                  all_ok ? "active" : "rollback", ring_mb, verify_on ? 1 : 0,
                  g_state.seg_submit_enabled ? 1 : 0, cb_ring_mb, g_state.seg_verify_enabled ? 1 : 0,
                  g_state.fast_prep_enabled ? 1 : 0, g_state.fast_append_enabled ? 1 : 0,
                  g_state.fast_append_verify ? 1 : 0);
    return res;
}

void shutdown_opt_particle_vb_stream(bool process_terminating) noexcept {
    g_state.enabled = false;
    publish_hot_stats();
    const auto& r = reuse::state;
    if (r.enabled && r.log) {
        const auto& q = gather::queue;
        r.log("RV2 GATHER calls=%llu spans=%llu bytes=%llu verified=%llu mismatches=%llu stops=%llu broken=%d",
              q.calls, q.jobs, q.bytes, q.verified, q.mismatches, q.stops, q.broken ? 1 : 0);
        const unsigned long long vb_map_discard = static_cast<unsigned long long>(
            g_state.map_discard_calls.load(std::memory_order_relaxed));
        r.log("RV2 PARTICLE_REUSE SHUTDOWN verify=%d captured=%llu replayed=%llu "
              "partial_replays=%llu partial_maps=%llu partial_dirty_groups=%llu partial_dirty_objs=%llu "
              "vb_map_discard=%llu rejected=%llu "
              "verified=%llu mismatches=%llu mismatch(draw=%llu vb=%llu cb=%llu) "
              "stale=%llu barriers=%llu rollovers=%llu no_empty=%llu misses=%llu "
              "replay_draws=%llu replay_instances=%llu last_pass=%d objects=%zu broken=%d",
              r.verify ? 1 : 0, r.captured, r.replayed,
              r.partial_replays, r.partial_maps, r.partial_dirty_groups, r.partial_dirty_objs,
              vb_map_discard, r.rejected_segments,
              r.verified, r.mismatches, r.bad_draw, r.bad_vb, r.bad_cb, r.stale,
              r.barriers, r.spills, r.no_empty, r.misses, r.replay_draws,
              r.replay_instances, r.bank.pass, r.bank.inputs.size(), r.broken ? 1 : 0);
    }
    reuse::get_epoch.store(nullptr, std::memory_order_release);
    g_state.pending_draws.clear();
    g_state.wm_arena.clear();
    g_state.cb_plans.clear();
    g_state.compact_draws.clear();
    g_state.compact_verify_hashes.clear();
    g_state.wm_cache.clear();
    g_state.active_batch_state    = nullptr;
    g_state.compact_batch_state   = nullptr;
    g_state.fp_scope_valid        = false;
    g_state.shadow_state_valid    = false;
    g_state.shadow_quad_dirty     = -1;
    g_state.shadow_last_mat_entry = nullptr;
    g_state.replay_snap.valid     = false;
    release_ring_buffers(!process_terminating);
    reuse::state = {};
    g_state.initialized = false;
}

ParticleVbStreamStats get_opt_particle_vb_stream_stats() noexcept {
    ParticleVbStreamStats s{};
    s.active                    = g_state.enabled;
    s.verify_enabled            = g_state.verify_enabled;
    s.ring_capacity_bytes       = g_state.ring_capacity_bytes;
    s.scope_entries             = g_state.scope_entries.load(std::memory_order_relaxed);
    s.flushes_intercepted       = g_state.flushes_intercepted.load(std::memory_order_relaxed);
    s.flushes_streamed          = g_state.flushes_streamed.load(std::memory_order_relaxed);
    s.draws_recorded            = g_state.draws_recorded.load(std::memory_order_relaxed);
    s.draws_replayed            = g_state.draws_replayed.load(std::memory_order_relaxed);
    s.bytes_streamed            = g_state.bytes_streamed.load(std::memory_order_relaxed);
    s.map_discard_calls         = g_state.map_discard_calls.load(std::memory_order_relaxed);
    s.unmap_calls               = g_state.unmap_calls.load(std::memory_order_relaxed);
    s.segment_flushes           = g_state.segment_flushes.load(std::memory_order_relaxed);
    s.rollover_flushes          = g_state.rollover_flushes.load(std::memory_order_relaxed);
    s.barrier_direct_flushes    = g_state.barrier_direct_flushes.load(std::memory_order_relaxed);
    s.barrier_ribbon_flushes    = g_state.barrier_ribbon_flushes.load(std::memory_order_relaxed);
    s.scope_exit_flushes        = g_state.scope_exit_flushes.load(std::memory_order_relaxed);
    s.device_resets             = g_state.device_resets.load(std::memory_order_relaxed);
    s.fallback_disabled         = g_state.fallback_disabled.load(std::memory_order_relaxed);
    s.fallback_outside_scope    = g_state.fallback_outside_scope.load(std::memory_order_relaxed);
    s.fallback_wrong_thread     = g_state.fallback_wrong_thread.load(std::memory_order_relaxed);
    s.fallback_reentrant        = g_state.fallback_reentrant.load(std::memory_order_relaxed);
    s.fallback_bad_state        = g_state.fallback_bad_state.load(std::memory_order_relaxed);
    s.fallback_foreign_dispatch = g_state.fallback_foreign_dispatch.load(std::memory_order_relaxed);
    s.fallback_non_dx11         = g_state.fallback_non_dx11.load(std::memory_order_relaxed);
    s.fallback_bad_vb           = g_state.fallback_bad_vb.load(std::memory_order_relaxed);
    s.fallback_bad_wm           = g_state.fallback_bad_wm.load(std::memory_order_relaxed);
    s.fallback_oversized        = g_state.fallback_oversized.load(std::memory_order_relaxed);
    s.fallback_create_failed    = g_state.fallback_create_failed.load(std::memory_order_relaxed);
    s.fallback_map_failed       = g_state.fallback_map_failed.load(std::memory_order_relaxed);
    s.verify_ok                 = g_state.verify_ok.load(std::memory_order_relaxed);
    s.verify_mismatch           = g_state.verify_mismatch.load(std::memory_order_relaxed);
    s.replay_aborted_segments   = g_state.replay_aborted_segments.load(std::memory_order_relaxed);
    s.replay_dropped_draws      = g_state.replay_dropped_draws.load(std::memory_order_relaxed);
    s.circuit_broken            = g_state.circuit_broken_atomic.load(std::memory_order_relaxed);
    s.seg_submit_enabled        = g_state.seg_submit_enabled;
    s.seg_verify_enabled        = g_state.seg_verify_enabled;
    s.cb_ring_capacity_bytes    = g_state.cb_ring_cap_bytes;
    s.seg_cb_map_discard        = g_state.seg_cb_map_discard.load(std::memory_order_relaxed);
    s.seg_cb_unmap              = g_state.seg_cb_unmap.load(std::memory_order_relaxed);
    s.seg_cb_subsegments        = g_state.seg_cb_subsegments.load(std::memory_order_relaxed);
    s.seg_cb_wm_slices          = g_state.seg_cb_wm_slices.load(std::memory_order_relaxed);
    s.seg_cb_wm_reused          = g_state.seg_cb_wm_reused.load(std::memory_order_relaxed);
    s.seg_cb_param_slices       = g_state.seg_cb_param_slices.load(std::memory_order_relaxed);
    s.seg_cb_param_reused       = g_state.seg_cb_param_reused.load(std::memory_order_relaxed);
    s.seg_cb_wm_binds           = g_state.seg_cb_wm_binds.load(std::memory_order_relaxed);
    s.seg_cb_param_binds        = g_state.seg_cb_param_binds.load(std::memory_order_relaxed);
    s.seg_vb_binds              = g_state.seg_vb_binds.load(std::memory_order_relaxed);
    s.seg_vb_binds_skipped      = g_state.seg_vb_binds_skipped.load(std::memory_order_relaxed);
    s.seg_tex_lookups           = g_state.seg_tex_lookups.load(std::memory_order_relaxed);
    s.seg_tex_lookups_skipped   = g_state.seg_tex_lookups_skipped.load(std::memory_order_relaxed);
    s.seg_tex_binds             = g_state.seg_tex_binds.load(std::memory_order_relaxed);
    s.seg_tex_binds_skipped     = g_state.seg_tex_binds_skipped.load(std::memory_order_relaxed);
    s.seg_direct_draws          = g_state.seg_direct_draws.load(std::memory_order_relaxed);
    s.seg_draws_coalesced       = g_state.seg_draws_coalesced.load(std::memory_order_relaxed);
    s.instances_recorded        = g_state.instances_recorded.load(std::memory_order_relaxed);
    s.instances_replayed        = g_state.instances_replayed.load(std::memory_order_relaxed);
    s.seg_fb_no_cb_offsetting   = g_state.seg_fb_no_cb_offsetting.load(std::memory_order_relaxed);
    s.seg_fb_cb_create_failed   = g_state.seg_fb_cb_create_failed.load(std::memory_order_relaxed);
    s.seg_fb_cb_map_failed      = g_state.seg_fb_cb_map_failed.load(std::memory_order_relaxed);
    s.seg_fb_zero_index_count   = g_state.seg_fb_zero_index_count.load(std::memory_order_relaxed);
    s.seg_verify_ok             = g_state.seg_verify_ok.load(std::memory_order_relaxed);
    s.seg_verify_mismatch       = g_state.seg_verify_mismatch.load(std::memory_order_relaxed);
    s.fast_prep_enabled         = g_state.fast_prep_enabled;
    s.fast_append_enabled       = g_state.fast_append_enabled;
    s.fast_append_verify        = g_state.fast_append_verify;
    s.fp_scope_resolves         = g_state.fp_scope_resolves.load(std::memory_order_relaxed);
    s.fp_ctx_switches           = g_state.fp_ctx_switches.load(std::memory_order_relaxed);
    s.fp_cb_direct_maps         = g_state.fp_cb_direct_maps.load(std::memory_order_relaxed);
    s.fp_cb_direct_unmaps       = g_state.fp_cb_direct_unmaps.load(std::memory_order_relaxed);
    s.fp_cb_rollovers           = g_state.fp_cb_rollovers.load(std::memory_order_relaxed);
    s.fp_wm_cache_hits          = g_state.fp_wm_cache_hits.load(std::memory_order_relaxed);
    s.fp_wm_cache_misses        = g_state.fp_wm_cache_misses.load(std::memory_order_relaxed);
    s.fp_pm_cache_hits          = g_state.fp_pm_cache_hits.load(std::memory_order_relaxed);
    s.fp_pm_cache_misses        = g_state.fp_pm_cache_misses.load(std::memory_order_relaxed);
    s.fp_tex_cache_hits         = g_state.fp_tex_cache_hits.load(std::memory_order_relaxed);
    s.fp_tex_cache_misses       = g_state.fp_tex_cache_misses.load(std::memory_order_relaxed);
    s.fp_compact_draws          = g_state.fp_compact_draws.load(std::memory_order_relaxed);
    s.fp_fb_cb_map_failed       = g_state.fp_fb_cb_map_failed.load(std::memory_order_relaxed);
    s.fa_calls                  = g_state.fa_calls.load(std::memory_order_relaxed);
    s.fa_fast_entries           = g_state.fa_fast_entries.load(std::memory_order_relaxed);
    s.fa_fallback_calls         = g_state.fa_fallback_calls.load(std::memory_order_relaxed);
    s.fa_wm_reused              = g_state.fa_wm_reused.load(std::memory_order_relaxed);
    s.fa_wm_pushed              = g_state.fa_wm_pushed.load(std::memory_order_relaxed);
    s.fa_instances_stamped      = g_state.fa_instances_stamped.load(std::memory_order_relaxed);
    s.fa_verify_ok              = g_state.fa_verify_ok.load(std::memory_order_relaxed);
    s.fa_verify_mismatch        = g_state.fa_verify_mismatch.load(std::memory_order_relaxed);
    return s;
}

void append_opt_particle_vb_stream_json(char* buf, size_t buf_cap, size_t* pos) noexcept {
    if (!buf || !pos || buf_cap <= 1u || *pos >= buf_cap - 1u) {
        return;
    }
    const ParticleVbStreamStats s = get_opt_particle_vb_stream_stats();
    mts_json_appendf(
        buf, buf_cap, pos,
        "{"
        "\"active\": %s, \"verify\": %s, \"circuit_broken\": %s, \"ring_bytes\": %u, "
        "\"scope_entries\": %llu, \"flushes_intercepted\": %llu, \"flushes_streamed\": %llu, "
        "\"draws_recorded\": %llu, \"draws_replayed\": %llu, \"bytes_streamed\": %llu, "
        "\"map_discard\": %llu, \"unmap\": %llu, \"segment_flushes\": %llu, "
        "\"rollover_flushes\": %llu, \"barrier_direct\": %llu, \"barrier_ribbon\": %llu, "
        "\"scope_exit_flushes\": %llu, \"device_resets\": %llu, "
        "\"fb_disabled\": %llu, \"fb_outside_scope\": %llu, \"fb_wrong_thread\": %llu, "
        "\"fb_reentrant\": %llu, \"fb_bad_state\": %llu, \"fb_foreign_dispatch\": %llu, "
        "\"fb_non_dx11\": %llu, \"fb_bad_vb\": %llu, \"fb_bad_wm\": %llu, "
        "\"fb_oversized\": %llu, \"fb_create_failed\": %llu, \"fb_map_failed\": %llu, "
        "\"verify_ok\": %llu, \"verify_mismatch\": %llu, "
        "\"replay_aborted_segments\": %llu, \"replay_dropped_draws\": %llu, "
        "\"seg_submit\": %s, \"seg_verify\": %s, \"cb_ring_bytes\": %u, "
        "\"seg_cb_map_discard\": %llu, \"seg_cb_unmap\": %llu, \"seg_cb_subsegments\": %llu, "
        "\"seg_cb_wm_slices\": %llu, \"seg_cb_wm_reused\": %llu, "
        "\"seg_cb_param_slices\": %llu, \"seg_cb_param_reused\": %llu, "
        "\"seg_cb_wm_binds\": %llu, \"seg_cb_param_binds\": %llu, "
        "\"seg_vb_binds\": %llu, \"seg_vb_binds_skipped\": %llu, "
        "\"seg_tex_lookups\": %llu, \"seg_tex_lookups_skipped\": %llu, "
        "\"seg_tex_binds\": %llu, \"seg_tex_binds_skipped\": %llu, "
        "\"seg_direct_draws\": %llu, \"seg_draws_coalesced\": %llu, "
        "\"instances_recorded\": %llu, \"instances_replayed\": %llu, "
        "\"seg_fb_no_cb_offsetting\": %llu, \"seg_fb_cb_create_failed\": %llu, "
        "\"seg_fb_cb_map_failed\": %llu, \"seg_fb_zero_index_count\": %llu, "
        "\"seg_verify_ok\": %llu, \"seg_verify_mismatch\": %llu, "
        "\"fast_prep\": %s, \"fast_append\": %s, \"fast_append_verify\": %s, "
        "\"fp_scope_resolves\": %llu, \"fp_ctx_switches\": %llu, "
        "\"fp_cb_direct_maps\": %llu, \"fp_cb_direct_unmaps\": %llu, \"fp_cb_rollovers\": %llu, "
        "\"fp_wm_cache_hits\": %llu, \"fp_wm_cache_misses\": %llu, "
        "\"fp_pm_cache_hits\": %llu, \"fp_pm_cache_misses\": %llu, "
        "\"fp_tex_cache_hits\": %llu, \"fp_tex_cache_misses\": %llu, "
        "\"fp_compact_draws\": %llu, \"fp_fb_cb_map_failed\": %llu, "
        "\"fa_calls\": %llu, \"fa_fast_entries\": %llu, \"fa_fallback_calls\": %llu, "
        "\"fa_wm_reused\": %llu, \"fa_wm_pushed\": %llu, \"fa_instances_stamped\": %llu, "
        "\"fa_verify_ok\": %llu, \"fa_verify_mismatch\": %llu"
        "}",
        s.active ? "true" : "false",
        s.verify_enabled ? "true" : "false",
        s.circuit_broken ? "true" : "false",
        s.ring_capacity_bytes,
        static_cast<unsigned long long>(s.scope_entries),
        static_cast<unsigned long long>(s.flushes_intercepted),
        static_cast<unsigned long long>(s.flushes_streamed),
        static_cast<unsigned long long>(s.draws_recorded),
        static_cast<unsigned long long>(s.draws_replayed),
        static_cast<unsigned long long>(s.bytes_streamed),
        static_cast<unsigned long long>(s.map_discard_calls),
        static_cast<unsigned long long>(s.unmap_calls),
        static_cast<unsigned long long>(s.segment_flushes),
        static_cast<unsigned long long>(s.rollover_flushes),
        static_cast<unsigned long long>(s.barrier_direct_flushes),
        static_cast<unsigned long long>(s.barrier_ribbon_flushes),
        static_cast<unsigned long long>(s.scope_exit_flushes),
        static_cast<unsigned long long>(s.device_resets),
        static_cast<unsigned long long>(s.fallback_disabled),
        static_cast<unsigned long long>(s.fallback_outside_scope),
        static_cast<unsigned long long>(s.fallback_wrong_thread),
        static_cast<unsigned long long>(s.fallback_reentrant),
        static_cast<unsigned long long>(s.fallback_bad_state),
        static_cast<unsigned long long>(s.fallback_foreign_dispatch),
        static_cast<unsigned long long>(s.fallback_non_dx11),
        static_cast<unsigned long long>(s.fallback_bad_vb),
        static_cast<unsigned long long>(s.fallback_bad_wm),
        static_cast<unsigned long long>(s.fallback_oversized),
        static_cast<unsigned long long>(s.fallback_create_failed),
        static_cast<unsigned long long>(s.fallback_map_failed),
        static_cast<unsigned long long>(s.verify_ok),
        static_cast<unsigned long long>(s.verify_mismatch),
        static_cast<unsigned long long>(s.replay_aborted_segments),
        static_cast<unsigned long long>(s.replay_dropped_draws),
        s.seg_submit_enabled ? "true" : "false",
        s.seg_verify_enabled ? "true" : "false",
        s.cb_ring_capacity_bytes,
        static_cast<unsigned long long>(s.seg_cb_map_discard),
        static_cast<unsigned long long>(s.seg_cb_unmap),
        static_cast<unsigned long long>(s.seg_cb_subsegments),
        static_cast<unsigned long long>(s.seg_cb_wm_slices),
        static_cast<unsigned long long>(s.seg_cb_wm_reused),
        static_cast<unsigned long long>(s.seg_cb_param_slices),
        static_cast<unsigned long long>(s.seg_cb_param_reused),
        static_cast<unsigned long long>(s.seg_cb_wm_binds),
        static_cast<unsigned long long>(s.seg_cb_param_binds),
        static_cast<unsigned long long>(s.seg_vb_binds),
        static_cast<unsigned long long>(s.seg_vb_binds_skipped),
        static_cast<unsigned long long>(s.seg_tex_lookups),
        static_cast<unsigned long long>(s.seg_tex_lookups_skipped),
        static_cast<unsigned long long>(s.seg_tex_binds),
        static_cast<unsigned long long>(s.seg_tex_binds_skipped),
        static_cast<unsigned long long>(s.seg_direct_draws),
        static_cast<unsigned long long>(s.seg_draws_coalesced),
        static_cast<unsigned long long>(s.instances_recorded),
        static_cast<unsigned long long>(s.instances_replayed),
        static_cast<unsigned long long>(s.seg_fb_no_cb_offsetting),
        static_cast<unsigned long long>(s.seg_fb_cb_create_failed),
        static_cast<unsigned long long>(s.seg_fb_cb_map_failed),
        static_cast<unsigned long long>(s.seg_fb_zero_index_count),
        static_cast<unsigned long long>(s.seg_verify_ok),
        static_cast<unsigned long long>(s.seg_verify_mismatch),
        s.fast_prep_enabled ? "true" : "false",
        s.fast_append_enabled ? "true" : "false",
        s.fast_append_verify ? "true" : "false",
        static_cast<unsigned long long>(s.fp_scope_resolves),
        static_cast<unsigned long long>(s.fp_ctx_switches),
        static_cast<unsigned long long>(s.fp_cb_direct_maps),
        static_cast<unsigned long long>(s.fp_cb_direct_unmaps),
        static_cast<unsigned long long>(s.fp_cb_rollovers),
        static_cast<unsigned long long>(s.fp_wm_cache_hits),
        static_cast<unsigned long long>(s.fp_wm_cache_misses),
        static_cast<unsigned long long>(s.fp_pm_cache_hits),
        static_cast<unsigned long long>(s.fp_pm_cache_misses),
        static_cast<unsigned long long>(s.fp_tex_cache_hits),
        static_cast<unsigned long long>(s.fp_tex_cache_misses),
        static_cast<unsigned long long>(s.fp_compact_draws),
        static_cast<unsigned long long>(s.fp_fb_cb_map_failed),
        static_cast<unsigned long long>(s.fa_calls),
        static_cast<unsigned long long>(s.fa_fast_entries),
        static_cast<unsigned long long>(s.fa_fallback_calls),
        static_cast<unsigned long long>(s.fa_wm_reused),
        static_cast<unsigned long long>(s.fa_wm_pushed),
        static_cast<unsigned long long>(s.fa_instances_stamped),
        static_cast<unsigned long long>(s.fa_verify_ok),
        static_cast<unsigned long long>(s.fa_verify_mismatch));
}

// ============================================================================
// Unit-Test Harness Helpers
// ============================================================================

void test_configure(
    const ParticleEngineBindings& bindings,
    bool                          enabled,
    uint32_t                      ring_capacity_bytes,
    bool                          verify_enabled,
    PfnFlushParticleBatch         orig_flush,
    PfnDrawParticleDirect         orig_direct,
    PfnDrawParticleRibbons        orig_ribbons) noexcept
{
    g_state.bindings            = bindings;
    g_state.exe_base            = bindings.exe_base;
    g_state.enabled             = enabled;
    g_state.ring_capacity_bytes = ring_capacity_bytes;
    g_state.verify_enabled      = verify_enabled;
    g_state.orig_flush_batch    = orig_flush;
    g_state.orig_draw_direct    = orig_direct;
    g_state.orig_draw_ribbons   = orig_ribbons;
    g_state.initialized         = true;
}

void test_configure_seg(
    bool     seg_submit_enabled,
    uint32_t cb_ring_capacity_bytes,
    bool     seg_verify_enabled) noexcept
{
    g_state.seg_submit_enabled = seg_submit_enabled;
    g_state.cb_ring_cap_bytes  = cb_ring_capacity_bytes;
    g_state.seg_verify_enabled = seg_verify_enabled;
}

void test_configure_phase2(
    bool             fast_prep_enabled,
    bool             fast_append_enabled,
    bool             fast_append_verify,
    PfnAppendToBatch orig_append) noexcept
{
    g_state.fast_prep_enabled   = fast_prep_enabled;
    g_state.fast_append_enabled = fast_append_enabled;
    g_state.fast_append_verify  = fast_append_verify;
    g_state.orig_append_batch   = orig_append;
    if (fast_prep_enabled && g_state.wm_cache.size() < kWmCacheSlots) {
        g_state.wm_cache.resize(kWmCacheSlots);
    }
}

void test_invoke_append_to_batch(const void* entries, int32_t count) noexcept {
    hk_append_to_batch(entries, count);
}

bool test_sse2_mat4_eq(const float* a, const float* b) noexcept {
    return sse2_mat4_eq(a, b);
}

void test_copy_and_stamp_wm(uint8_t* dst, const uint8_t* src, uint32_t inst_count, uint32_t stride, uint8_t wm_byte) noexcept {
    sse2_copy_and_stamp_wm(dst, src, inst_count, stride, wm_byte);
}

void test_reset_state(bool release_com_buffers) noexcept {
    gather::end();
    gather::run.store(nullptr, std::memory_order_release);
    gather::queue = {};
    lookahead::armed = false;
    lookahead::lines.clear();
    reuse::get_epoch.store(nullptr, std::memory_order_release);
    reuse::discard(release_com_buffers);
    reuse::state = {};
    g_state.orig_render_particles = nullptr;
    g_state.pending_draws.clear();
    g_state.wm_arena.clear();
    g_state.cb_plans.clear();
    g_state.compact_draws.clear();
    g_state.compact_verify_hashes.clear();
    g_state.wm_cache.clear();
    reset_fp_caches();
    g_state.last_wm_arena_valid   = false;
    g_state.seg_submit_enabled    = false;
    g_state.seg_verify_enabled    = false;
    g_state.fast_prep_enabled     = false;
    g_state.fast_append_enabled   = false;
    g_state.fast_append_verify    = false;
    g_state.orig_append_batch     = nullptr;
    g_state.fp_active_in_seg      = false;
    g_state.fp_scope_valid        = false;
    g_state.fp_scope_gfx_ctx      = nullptr;
    g_state.fp_scope_d3d_dev      = nullptr;
    g_state.fp_scope_d3d_ctx      = nullptr;
    g_state.fp_last_tex_group     = nullptr;
    g_state.compact_batch_state   = nullptr;
    g_state.cb_ring_cap_bytes     = d3d_const::kDefaultCbRingMB * 1024u * 1024u;
    g_state.active_batch_state    = nullptr;
    g_state.shadow_state_valid    = false;
    g_state.shadow_quad_dirty     = -1;
    g_state.shadow_last_mat_entry = nullptr;
    g_state.replay_snap           = ModuleState::ReplaySnapshot{};
    g_state.hot                   = ModuleState::LocalHotStats{};
    g_state.render_depth          = 0;
    g_state.in_replay             = false;
    g_state.circuit_broken        = false;
    g_state.circuit_broken_atomic.store(false, std::memory_order_release);
    g_state.main_tid.store(0u, std::memory_order_release);
    release_ring_buffers(release_com_buffers);

    g_state.scope_entries.store(0u, std::memory_order_relaxed);
    g_state.flushes_intercepted.store(0u, std::memory_order_relaxed);
    g_state.flushes_streamed.store(0u, std::memory_order_relaxed);
    g_state.draws_recorded.store(0u, std::memory_order_relaxed);
    g_state.draws_replayed.store(0u, std::memory_order_relaxed);
    g_state.bytes_streamed.store(0u, std::memory_order_relaxed);
    g_state.map_discard_calls.store(0u, std::memory_order_relaxed);
    g_state.unmap_calls.store(0u, std::memory_order_relaxed);
    g_state.segment_flushes.store(0u, std::memory_order_relaxed);
    g_state.rollover_flushes.store(0u, std::memory_order_relaxed);
    g_state.barrier_direct_flushes.store(0u, std::memory_order_relaxed);
    g_state.barrier_ribbon_flushes.store(0u, std::memory_order_relaxed);
    g_state.scope_exit_flushes.store(0u, std::memory_order_relaxed);
    g_state.device_resets.store(0u, std::memory_order_relaxed);
    g_state.fallback_disabled.store(0u, std::memory_order_relaxed);
    g_state.fallback_outside_scope.store(0u, std::memory_order_relaxed);
    g_state.fallback_wrong_thread.store(0u, std::memory_order_relaxed);
    g_state.fallback_reentrant.store(0u, std::memory_order_relaxed);
    g_state.fallback_bad_state.store(0u, std::memory_order_relaxed);
    g_state.fallback_foreign_dispatch.store(0u, std::memory_order_relaxed);
    g_state.fallback_non_dx11.store(0u, std::memory_order_relaxed);
    g_state.fallback_bad_vb.store(0u, std::memory_order_relaxed);
    g_state.fallback_bad_wm.store(0u, std::memory_order_relaxed);
    g_state.fallback_oversized.store(0u, std::memory_order_relaxed);
    g_state.fallback_create_failed.store(0u, std::memory_order_relaxed);
    g_state.fallback_map_failed.store(0u, std::memory_order_relaxed);
    g_state.verify_ok.store(0u, std::memory_order_relaxed);
    g_state.verify_mismatch.store(0u, std::memory_order_relaxed);
    g_state.replay_aborted_segments.store(0u, std::memory_order_relaxed);
    g_state.replay_dropped_draws.store(0u, std::memory_order_relaxed);
    g_state.seg_cb_map_discard.store(0u, std::memory_order_relaxed);
    g_state.seg_cb_unmap.store(0u, std::memory_order_relaxed);
    g_state.seg_cb_subsegments.store(0u, std::memory_order_relaxed);
    g_state.seg_cb_wm_slices.store(0u, std::memory_order_relaxed);
    g_state.seg_cb_wm_reused.store(0u, std::memory_order_relaxed);
    g_state.seg_cb_param_slices.store(0u, std::memory_order_relaxed);
    g_state.seg_cb_param_reused.store(0u, std::memory_order_relaxed);
    g_state.seg_cb_wm_binds.store(0u, std::memory_order_relaxed);
    g_state.seg_cb_param_binds.store(0u, std::memory_order_relaxed);
    g_state.seg_vb_binds.store(0u, std::memory_order_relaxed);
    g_state.seg_vb_binds_skipped.store(0u, std::memory_order_relaxed);
    g_state.seg_tex_lookups.store(0u, std::memory_order_relaxed);
    g_state.seg_tex_lookups_skipped.store(0u, std::memory_order_relaxed);
    g_state.seg_tex_binds.store(0u, std::memory_order_relaxed);
    g_state.seg_tex_binds_skipped.store(0u, std::memory_order_relaxed);
    g_state.seg_direct_draws.store(0u, std::memory_order_relaxed);
    g_state.seg_draws_coalesced.store(0u, std::memory_order_relaxed);
    g_state.instances_recorded.store(0u, std::memory_order_relaxed);
    g_state.instances_replayed.store(0u, std::memory_order_relaxed);
    g_state.seg_fb_no_cb_offsetting.store(0u, std::memory_order_relaxed);
    g_state.seg_fb_cb_create_failed.store(0u, std::memory_order_relaxed);
    g_state.seg_fb_cb_map_failed.store(0u, std::memory_order_relaxed);
    g_state.seg_fb_zero_index_count.store(0u, std::memory_order_relaxed);
    g_state.seg_verify_ok.store(0u, std::memory_order_relaxed);
    g_state.seg_verify_mismatch.store(0u, std::memory_order_relaxed);
    g_state.fp_scope_resolves.store(0u, std::memory_order_relaxed);
    g_state.fp_ctx_switches.store(0u, std::memory_order_relaxed);
    g_state.fp_cb_direct_maps.store(0u, std::memory_order_relaxed);
    g_state.fp_cb_direct_unmaps.store(0u, std::memory_order_relaxed);
    g_state.fp_cb_rollovers.store(0u, std::memory_order_relaxed);
    g_state.fp_wm_cache_hits.store(0u, std::memory_order_relaxed);
    g_state.fp_wm_cache_misses.store(0u, std::memory_order_relaxed);
    g_state.fp_pm_cache_hits.store(0u, std::memory_order_relaxed);
    g_state.fp_pm_cache_misses.store(0u, std::memory_order_relaxed);
    g_state.fp_tex_cache_hits.store(0u, std::memory_order_relaxed);
    g_state.fp_tex_cache_misses.store(0u, std::memory_order_relaxed);
    g_state.fp_compact_draws.store(0u, std::memory_order_relaxed);
    g_state.fp_fb_cb_map_failed.store(0u, std::memory_order_relaxed);
    g_state.fa_calls.store(0u, std::memory_order_relaxed);
    g_state.fa_fast_entries.store(0u, std::memory_order_relaxed);
    g_state.fa_fallback_calls.store(0u, std::memory_order_relaxed);
    g_state.fa_wm_reused.store(0u, std::memory_order_relaxed);
    g_state.fa_wm_pushed.store(0u, std::memory_order_relaxed);
    g_state.fa_instances_stamped.store(0u, std::memory_order_relaxed);
    g_state.fa_verify_ok.store(0u, std::memory_order_relaxed);
    g_state.fa_verify_mismatch.store(0u, std::memory_order_relaxed);
}

void test_enter_render_particles() noexcept {
    if (g_state.render_depth == 0) {
        g_state.main_tid.store(GetCurrentThreadId(), std::memory_order_release);
        g_state.fp_scope_valid = false;
    }
    ++g_state.render_depth;
    ++g_state.hot.scope_entries;
}

void test_exit_render_particles() noexcept {
    if (g_state.render_depth > 0) {
        --g_state.render_depth;
    }
    if (g_state.render_depth == 0) {
        flush_pending_segment(FlushReason::ScopeExit, false);
        g_state.fp_scope_valid = false;
    }
}

void test_invoke_flush_particle_batch(void* batch_state, void* renderer, const void* tex_group) noexcept {
    hk_flush_particle_batch(batch_state, renderer, tex_group);
}

void test_invoke_draw_direct(void* batch_state, void* renderer, const void* tex_group, const void* quads, int32_t count) noexcept {
    hk_draw_particle_direct(batch_state, renderer, tex_group, quads, count);
}

void test_invoke_draw_ribbons(void* batch_state, void* renderer, const void* tex_group, const void* ribbons, const void* scratch, int32_t count) noexcept {
    hk_draw_particle_ribbons(batch_state, renderer, tex_group, ribbons, scratch, count);
}

void set_particle_gather_dispatch(ParticleGatherDispatch callback) noexcept {
    reuse::state.bank.epoch = 0;
    gather::run.store(callback, std::memory_order_release);
}

void set_particle_vb_rv2_reuse_epoch(ParticleReuseEpochFn callback) noexcept {
    // Same main-thread lifecycle as set_particle_vb_rv2_fx_hooks. A replacement
    // controller may start its epoch at one again.
    reuse::state.bank.epoch = 0;
    reuse::get_epoch.store(callback, std::memory_order_release);
}

void test_configure_particle_reuse(PfnRenderParticles render, const void* camera,
                                   const void* lists, const void* groups, bool verify) noexcept {
    if (g_state.exe_base != 0u) return;
    g_state.orig_render_particles = render;
    reuse::state.enabled = true;
    reuse::state.verify = verify;
    reuse::state.test_camera = camera;
    reuse::state.test_lists = static_cast<const uint8_t*>(lists);
    reuse::state.test_groups = static_cast<const uint8_t*>(groups);
}

void test_configure_particle_partial_reuse(const ParticlePartialReuseTestBindings* partial) noexcept {
    if (g_state.exe_base != 0u) return;
    if (partial != nullptr) {
        reuse::state.test_partial = *partial;
        reuse::state.test_partial_enabled = true;
    } else {
        reuse::state.test_partial = ParticlePartialReuseTestBindings{};
        reuse::state.test_partial_enabled = false;
    }
}

void test_set_particle_reuse_log(MtLogFn log_fn) noexcept {
    reuse::state.log = log_fn;
}

void test_render_particle_pass(void* renderer, const void* camera, int32_t pass_idx) {
    hk_render_particles(renderer, camera, pass_idx);
}

uint64_t test_particle_reuse_mismatches() noexcept {
    return reuse::state.mismatches;
}

ParticleReuseTestStats test_get_particle_reuse_stats() noexcept {
    ParticleReuseTestStats s{};
    s.gather_calls = gather::queue.calls;
    s.gather_verified = gather::queue.verified;
    s.gather_mismatches = gather::queue.mismatches;
    s.gathered_quads = reuse::state.bank.view_independent_quads;
    s.captured             = reuse::state.captured;
    s.replayed             = reuse::state.replayed;
    s.partial_replays      = reuse::state.partial_replays;
    s.partial_maps         = reuse::state.partial_maps;
    s.partial_dirty_groups = reuse::state.partial_dirty_groups;
    s.partial_dirty_objs   = reuse::state.partial_dirty_objs;
    s.rejected_segments    = reuse::state.rejected_segments;
    s.verified             = reuse::state.verified;
    s.mismatches           = reuse::state.mismatches;
    s.bad_draw             = reuse::state.bad_draw;
    s.bad_vb               = reuse::state.bad_vb;
    s.bad_cb               = reuse::state.bad_cb;
    s.stale                = reuse::state.stale;
    s.misses               = reuse::state.misses;
    s.replay_draws         = reuse::state.replay_draws;
    s.replay_instances     = reuse::state.replay_instances;
    s.broken               = reuse::state.broken;
    return s;
}

void set_particle_vb_rv2_fx_hooks(const ParticleVbRv2FxHooks* hooks) noexcept {
    if (hooks != nullptr) {
        g_rv2_fx_hooks = *hooks;
    } else {
        g_rv2_fx_hooks = ParticleVbRv2FxHooks{};
    }
}

} // namespace mts::particle_vb
