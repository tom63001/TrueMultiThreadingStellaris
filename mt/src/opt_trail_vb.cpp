#include "opt_trail_vb.h"

#include <algorithm>
#include <cmath>
#include <cstdarg>
#include <cstdio>
#include <cstring>

#include "mts_sdk/units.h"
#include "win64_v462_9281/layouts.g.h"

namespace mts::trail_vb {

namespace {

// ============================================================================
// Pure COM Vtable Helpers (ZERO d3d11.lib / dxgi.lib imports)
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

inline bool is_all_zero_bytes(const uint8_t* ptr, size_t len) noexcept {
    for (size_t i = 0; i < len; ++i) {
        if (ptr[i] != 0u) return false;
    }
    return true;
}

inline void com_safe_release(void*& obj) noexcept {
    if (obj != nullptr) {
        void* p = obj;
        obj = nullptr;
        com_unk_vtbl(p)->Release(p);
    }
}

inline bool is_device_lost_hr(HRESULT hr) noexcept {
    return hr == d3d_const::kDxgiErrorDeviceRemoved ||
           hr == d3d_const::kDxgiErrorDeviceHung ||
           hr == d3d_const::kDxgiErrorDeviceReset;
}

inline uint32_t float_bits(float f) noexcept {
    uint32_t b = 0u;
    std::memcpy(&b, &f, sizeof(b));
    return b;
}

inline uint32_t mix32(uint32_t x) noexcept {
    x ^= x >> 16;
    x *= 0x85ebca6bu;
    x ^= x >> 13;
    x *= 0xc2b2ae35u;
    x ^= x >> 16;
    return x;
}

inline const float* field_float_ptr(const void* base, mts::sdk::ByteOffset off) noexcept {
    const auto addr = reinterpret_cast<uintptr_t>(base) + off.bytes();
    return reinterpret_cast<const float*>(addr);
}

inline const void* field_void_ptr(const void* base, mts::sdk::ByteOffset off) noexcept {
    const auto addr = reinterpret_cast<uintptr_t>(base) + off.bytes();
    return reinterpret_cast<const void*>(addr);
}

struct ShipGfxVtbl {
    void*              reserved[2];
    FnShipGfxGetEntity get_entity;
};

// Bit-exact match to engine helper 0x0151c6a0:
//   v0 = { p - b, idx, 1, alpha }
//   v1 = { p + b, idx, 0, alpha }
inline void emit_vertex_pair(
    TrailVertex* out,
    const float* pos,
    float        bx,
    float        by,
    float        bz,
    uint16_t     idx_c,
    float        alpha) noexcept
{
    out[0].x     = pos[0] - bx;
    out[0].y     = pos[1] - by;
    out[0].z     = pos[2] - bz;
    out[0].idx   = idx_c;
    out[0].side  = 1u;
    out[0].alpha = alpha;

    out[1].x     = pos[0] + bx;
    out[1].y     = pos[1] + by;
    out[1].z     = pos[2] + bz;
    out[1].idx   = idx_c;
    out[1].side  = 0u;
    out[1].alpha = alpha;
}

// ============================================================================
// Typed SDK Accessors (ZERO raw numeric offset literals)
// ============================================================================

inline uint32_t read_gal_handle(const void* gal_obj) noexcept {
    using Layout = mts::sdk::gen::win64_v462_9281::CGalacticObjectLayout;
    static_assert(Layout::kHandleCanRead);
    return mts::sdk::read_field<Layout::HandleValueType>(gal_obj, Layout::kHandleOffset);
}

inline int32_t read_idler_viewed_sys(const void* idler) noexcept {
    using Layout = mts::sdk::gen::win64_v462_9281::CInGameIdlerLayout;
    static_assert(Layout::kViewedSystemHandleCanRead);
    return mts::sdk::read_field<Layout::ViewedSystemHandleValueType>(idler, Layout::kViewedSystemHandleOffset);
}

inline void* read_gfx_d3d_ctx(const void* gfx_ctx) noexcept {
    using Layout = mts::sdk::gen::win64_v462_9281::SGfxContextLayout;
    static_assert(Layout::kD3dDeviceContextCanRead);
    return reinterpret_cast<void*>(
        mts::sdk::read_field<Layout::D3dDeviceContextValueType>(gfx_ctx, Layout::kD3dDeviceContextOffset));
}

inline uint32_t read_gfx_default_vertex_count(const void* gfx_ctx) noexcept {
    using Layout = mts::sdk::gen::win64_v462_9281::SGfxContextLayout;
    static_assert(Layout::kDefaultVertexCountCanRead);
    return mts::sdk::read_field<Layout::DefaultVertexCountValueType>(gfx_ctx, Layout::kDefaultVertexCountOffset);
}

inline void write_gfx_default_vertex_count(void* gfx_ctx, uint32_t stride) noexcept {
    using Layout = mts::sdk::gen::win64_v462_9281::SGfxContextLayout;
    static_assert(Layout::kDefaultVertexCountCanWrite);
    static_assert(sizeof(Layout::DefaultVertexCountValueType) == sizeof(stride));
    std::memcpy(static_cast<uint8_t*>(gfx_ctx) + Layout::kDefaultVertexCountOffset.bytes(), &stride, sizeof(stride));
}

inline void* read_master_d3d_dev(const void* master_dev) noexcept {
    using Layout = mts::sdk::gen::win64_v462_9281::SGfxMasterDeviceLayout;
    static_assert(Layout::kD3dDeviceCanRead);
    return reinterpret_cast<void*>(
        mts::sdk::read_field<Layout::D3dDeviceValueType>(master_dev, Layout::kD3dDeviceOffset));
}

inline void* read_master_imm_ctx(const void* master_dev) noexcept {
    using Layout = mts::sdk::gen::win64_v462_9281::SGfxMasterDeviceLayout;
    static_assert(Layout::kImmD3dContextCanRead);
    return reinterpret_cast<void*>(
        mts::sdk::read_field<Layout::ImmD3dContextValueType>(master_dev, Layout::kImmD3dContextOffset));
}

inline void* read_pool_slots(const void* pool) noexcept {
    using Layout = mts::sdk::gen::win64_v462_9281::CPdxRefDatabaseHeaderLayout;
    static_assert(Layout::kSlotsCanRead);
    return reinterpret_cast<void*>(
        mts::sdk::read_field<Layout::SlotsValueType>(pool, Layout::kSlotsOffset));
}

inline uint32_t read_pool_capacity(const void* pool) noexcept {
    using Layout = mts::sdk::gen::win64_v462_9281::CPdxRefDatabaseHeaderLayout;
    static_assert(Layout::kCapacityCanRead);
    return mts::sdk::read_field<Layout::CapacityValueType>(pool, Layout::kCapacityOffset);
}

inline void* read_pool_slot_obj(const void* slot_base, uint32_t idx) noexcept {
    using Layout = mts::sdk::gen::win64_v462_9281::CPdxRefDatabaseSlotLayout;
    static_assert(Layout::kHasKnownExactSize && Layout::kObjectCanRead);
    const auto* exact_slot = static_cast<const uint8_t*>(slot_base) + static_cast<size_t>(idx) * Layout::kKnownExactSize;
    return reinterpret_cast<void*>(
        mts::sdk::read_field<Layout::ObjectValueType>(exact_slot, Layout::kObjectOffset));
}

inline void* read_gmap_ship_mgr(const void* gmap) noexcept {
    using Layout = mts::sdk::gen::win64_v462_9281::CGraphicalMapLayout;
    static_assert(Layout::kShipGfxMgrCanRead);
    return reinterpret_cast<void*>(
        mts::sdk::read_field<Layout::ShipGfxMgrValueType>(gmap, Layout::kShipGfxMgrOffset));
}

inline void* read_gmap_tail_obj(const void* gmap) noexcept {
    using Layout = mts::sdk::gen::win64_v462_9281::CGraphicalMapLayout;
    static_assert(Layout::kTailObjCanRead);
    return reinterpret_cast<void*>(
        mts::sdk::read_field<Layout::TailObjValueType>(gmap, Layout::kTailObjOffset));
}

inline uint8_t read_entity_visible(const void* entity) noexcept {
    using Layout = mts::sdk::gen::win64_v462_9281::CPdxEntityLayout;
    static_assert(Layout::kVisibleCanRead);
    return mts::sdk::read_field<Layout::VisibleValueType>(entity, Layout::kVisibleOffset);
}

inline const float* read_cam_view_proj(const void* cam) noexcept {
    using Layout = mts::sdk::gen::win64_v462_9281::SCameraLayout;
    static_assert(Layout::kViewProj0CanRead);
    return field_float_ptr(cam, Layout::kViewProj0Offset);
}

inline const float* read_cam_frustum_planes(const void* cam) noexcept {
    using Layout = mts::sdk::gen::win64_v462_9281::SCameraLayout;
    static_assert(Layout::kFrustumPlanes0CanRead);
    return field_float_ptr(cam, Layout::kFrustumPlanes0Offset);
}

inline uint8_t read_gfx_lazy_flush_flag(const void* gfx_ctx) noexcept {
    using Layout = mts::sdk::gen::win64_v462_9281::SGfxContextLayout;
    static_assert(Layout::kLazyFlushFlagCanRead);
    return mts::sdk::read_field<Layout::LazyFlushFlagValueType>(gfx_ctx, Layout::kLazyFlushFlagOffset);
}

inline void* read_mgr_ships(const void* mgr) noexcept {
    using Layout = mts::sdk::gen::win64_v462_9281::CShipGraphicsManagerLayout;
    static_assert(Layout::kShipsCanRead);
    return reinterpret_cast<void*>(
        mts::sdk::read_field<Layout::ShipsValueType>(mgr, Layout::kShipsOffset));
}

inline void* read_mgr_trails(const void* mgr) noexcept {
    using Layout = mts::sdk::gen::win64_v462_9281::CShipGraphicsManagerLayout;
    static_assert(Layout::kTrailsCanRead);
    return reinterpret_cast<void*>(
        mts::sdk::read_field<Layout::TrailsValueType>(mgr, Layout::kTrailsOffset));
}

inline int32_t read_mgr_active_count(const void* mgr) noexcept {
    using Layout = mts::sdk::gen::win64_v462_9281::CShipGraphicsManagerLayout;
    static_assert(Layout::kActiveCountCanRead);
    return mts::sdk::read_field<Layout::ActiveCountValueType>(mgr, Layout::kActiveCountOffset);
}

inline void* read_mgr_dying_trails(const void* mgr) noexcept {
    using Layout = mts::sdk::gen::win64_v462_9281::CShipGraphicsManagerLayout;
    static_assert(Layout::kDyingTrailsCanRead);
    return reinterpret_cast<void*>(
        mts::sdk::read_field<Layout::DyingTrailsValueType>(mgr, Layout::kDyingTrailsOffset));
}

inline int32_t read_mgr_dying_count(const void* mgr) noexcept {
    using Layout = mts::sdk::gen::win64_v462_9281::CShipGraphicsManagerLayout;
    static_assert(Layout::kDyingCountCanRead);
    return mts::sdk::read_field<Layout::DyingCountValueType>(mgr, Layout::kDyingCountOffset);
}

inline const float* read_trail_pos_base(const void* trail) noexcept {
    using Layout = mts::sdk::gen::win64_v462_9281::CTrailEffectLayout;
    static_assert(Layout::kPosX0CanRead);
    return field_float_ptr(trail, Layout::kPosX0Offset);
}

inline const float* read_trail_binormal_base(const void* trail) noexcept {
    using Layout = mts::sdk::gen::win64_v462_9281::CTrailEffectLayout;
    static_assert(Layout::kBinormalX0CanRead);
    return field_float_ptr(trail, Layout::kBinormalX0Offset);
}

inline const float* read_trail_alpha_base(const void* trail) noexcept {
    using Layout = mts::sdk::gen::win64_v462_9281::CTrailEffectLayout;
    static_assert(Layout::kAlpha0CanRead);
    return field_float_ptr(trail, Layout::kAlpha0Offset);
}

inline int32_t read_trail_head(const void* trail) noexcept {
    using Layout = mts::sdk::gen::win64_v462_9281::CTrailEffectLayout;
    static_assert(Layout::kHeadCanRead);
    return mts::sdk::read_field<Layout::HeadValueType>(trail, Layout::kHeadOffset);
}

inline int32_t read_trail_tail(const void* trail) noexcept {
    using Layout = mts::sdk::gen::win64_v462_9281::CTrailEffectLayout;
    static_assert(Layout::kTailCanRead);
    return mts::sdk::read_field<Layout::TailValueType>(trail, Layout::kTailOffset);
}

inline uint8_t read_trail_variant(const void* trail) noexcept {
    using Layout = mts::sdk::gen::win64_v462_9281::CTrailEffectLayout;
    static_assert(Layout::kVariantCanRead);
    return mts::sdk::read_field<Layout::VariantValueType>(trail, Layout::kVariantOffset);
}

inline float read_trail_width_scale(const void* trail) noexcept {
    using Layout = mts::sdk::gen::win64_v462_9281::CTrailEffectLayout;
    static_assert(Layout::kWidthScaleCanRead);
    return mts::sdk::read_field<Layout::WidthScaleValueType>(trail, Layout::kWidthScaleOffset);
}

inline const float* read_trail_live_tip(const void* trail) noexcept {
    using Layout = mts::sdk::gen::win64_v462_9281::CTrailEffectLayout;
    static_assert(Layout::kLiveTipXCanRead);
    return field_float_ptr(trail, Layout::kLiveTipXOffset);
}

inline uint32_t read_trail_sys_handle(const void* trail) noexcept {
    using Layout = mts::sdk::gen::win64_v462_9281::CTrailEffectLayout;
    static_assert(Layout::kSysHandleCanRead);
    return mts::sdk::read_field<Layout::SysHandleValueType>(trail, Layout::kSysHandleOffset);
}

inline void read_trail_rgba(const void* trail, float out_rgba[4]) noexcept {
    using Layout = mts::sdk::gen::win64_v462_9281::CTrailEffectLayout;
    static_assert(Layout::kColorRCanRead && Layout::kColorGCanRead &&
                  Layout::kColorBCanRead && Layout::kColorACanRead);
    out_rgba[0] = mts::sdk::read_field<Layout::ColorRValueType>(trail, Layout::kColorROffset);
    out_rgba[1] = mts::sdk::read_field<Layout::ColorGValueType>(trail, Layout::kColorGOffset);
    out_rgba[2] = mts::sdk::read_field<Layout::ColorBValueType>(trail, Layout::kColorBOffset);
    out_rgba[3] = mts::sdk::read_field<Layout::ColorAValueType>(trail, Layout::kColorAOffset);
}

inline void* read_trail_ctx_owner(const void* trail) noexcept {
    using Layout = mts::sdk::gen::win64_v462_9281::CTrailEffectLayout;
    static_assert(Layout::kRenderCtxOwnerCanRead);
    return reinterpret_cast<void*>(
        mts::sdk::read_field<Layout::RenderCtxOwnerValueType>(trail, Layout::kRenderCtxOwnerOffset));
}

inline void* read_owner_master_dev(const void* owner) noexcept {
    using Layout = mts::sdk::gen::win64_v462_9281::CTrailRenderCtxOwnerLayout;
    static_assert(Layout::kMasterDeviceCanRead);
    return reinterpret_cast<void*>(
        mts::sdk::read_field<Layout::MasterDeviceValueType>(owner, Layout::kMasterDeviceOffset));
}

inline int32_t read_tail_state_idx(const void* tail_obj) noexcept {
    using Layout = mts::sdk::gen::win64_v462_9281::CTrailTailObjLayout;
    static_assert(Layout::kStateIdxCanRead);
    return mts::sdk::read_field<Layout::StateIdxValueType>(tail_obj, Layout::kStateIdxOffset);
}

inline uint8_t read_tail_use_fallback(const void* entry) noexcept {
    using Layout = mts::sdk::gen::win64_v462_9281::CTrailTailEntryLayout;
    static_assert(Layout::kUseFallbackCanRead);
    return mts::sdk::read_field<Layout::UseFallbackValueType>(entry, Layout::kUseFallbackOffset);
}

inline void** read_tail_table_entries(const void* tbl) noexcept {
    using Layout = mts::sdk::gen::win64_v462_9281::CTrailTailTableLayout;
    static_assert(Layout::kEntriesCanRead);
    return reinterpret_cast<void**>(
        mts::sdk::read_field<Layout::EntriesValueType>(tbl, Layout::kEntriesOffset));
}

inline int32_t read_tail_table_count(const void* tbl) noexcept {
    using Layout = mts::sdk::gen::win64_v462_9281::CTrailTailTableLayout;
    static_assert(Layout::kCountCanRead);
    return mts::sdk::read_field<Layout::CountValueType>(tbl, Layout::kCountOffset);
}

inline float read_tail_param_f32(const void* param_obj) noexcept {
    using Layout = mts::sdk::gen::win64_v462_9281::CTrailTailParamLayout;
    static_assert(Layout::kParamF32CanRead);
    return mts::sdk::read_field<Layout::ParamF32ValueType>(param_obj, Layout::kParamF32Offset);
}

inline const void* read_tail_entry_arg1(const void* entry) noexcept {
    using Layout = mts::sdk::gen::win64_v462_9281::CTrailTailEntryLayout;
    static_assert(Layout::kArg1BaseCanRead);
    return field_void_ptr(entry, Layout::kArg1BaseOffset);
}

struct TrailStateRawEntry {
    uint8_t bytes[0x68];
};
static_assert(sizeof(TrailStateRawEntry) == 0x68u);

inline const void* read_state_block_ptr(const void* state_base, size_t entry_idx) noexcept {
    using Layout = mts::sdk::gen::win64_v462_9281::CTrailStateTableLayout;
    static_assert(Layout::kStateBlock0CanRead);
    const auto* entries = static_cast<const TrailStateRawEntry*>(field_void_ptr(state_base, Layout::kStateBlock0Offset));
    return &entries[entry_idx];
}

inline uint64_t read_state_tex_slot_desc(const void* state_base, size_t entry_idx) noexcept {
    using Layout = mts::sdk::gen::win64_v462_9281::CTrailStateTableLayout;
    static_assert(Layout::kTexSlotDesc0CanRead);
    const auto* entries = static_cast<const TrailStateRawEntry*>(field_void_ptr(state_base, Layout::kTexSlotDesc0Offset));
    uint64_t val = 0u;
    std::memcpy(&val, &entries[entry_idx], sizeof(val));
    return val;
}

inline void* call_ship_gfx_get_entity(void* ship_gfx, FnShipGfxGetEntity override_fn) noexcept {
    if (override_fn != nullptr) {
        return override_fn(ship_gfx);
    }
    const auto* vtbl = *static_cast<const ShipGfxVtbl* const*>(ship_gfx);
    return vtbl->get_entity(ship_gfx);
}

inline bool read_verify_trail_cb_bytes_ok(const uint8_t* gpu_bytes, const uint8_t* cpu_bytes, size_t nbytes) noexcept {
    return std::memcmp(gpu_bytes, cpu_bytes, nbytes) == 0;
}

inline uint32_t clamp_vb_bytes(uint32_t requested_bytes) noexcept {
    const uint32_t min_bytes = d3d_const::kTrailMaxVertsPerObj * d3d_const::kTrailVertexSize;
    const uint32_t max_bytes = 64u * 1024u * 1024u;
    uint32_t clamped = std::clamp(requested_bytes, min_bytes, max_bytes);
    // Round down to exact multiple of 20-byte vertex stride
    clamped -= (clamped % d3d_const::kTrailVertexSize);
    return clamped;
}

// ============================================================================
// Global Module Runtime State (v4.6.2 only)
// ============================================================================

struct GlobalRuntime {
    TrailVbCore          core;
    uintptr_t            exe_base          = 0u;
    bool                 installed         = false;
    uint32_t             hooks_ok          = 0u;
    uint32_t             hooks_failed      = 0u;
    FnRenderShipTrails   orig_render_trails = nullptr;
    FnTrailRender        orig_trail_render  = nullptr;
    FnTrailTail          tail_fn            = nullptr;
    FnGfxEnsureCtxReady  ensure_ctx_ready   = nullptr;
    void               (*log_fn)(const char*, ...) = nullptr;
};

static GlobalRuntime g_rt;
static FnTrailRv2Batched g_rv2_trail_hook = nullptr;

template <typename Fn>
inline Fn read_disp_fn(uintptr_t exe_base, uint32_t slot_rva) noexcept {
    Fn fn = nullptr;
    std::memcpy(&fn, reinterpret_cast<const void*>(exe_base + slot_rva), sizeof(fn));
    return fn;
}

template <typename T>
inline T read_global(uintptr_t exe_base, uint32_t rva) noexcept {
    T val{};
    std::memcpy(&val, reinterpret_cast<const void*>(exe_base + rva), sizeof(val));
    return val;
}

static void __fastcall hk_render_ship_trails(void* graphical_map, void* cam) {
    const uintptr_t base = g_rt.exe_base;
    TrailFrameInputs in{};
    in.graphical_map = graphical_map;
    in.cam           = cam;

    TrailVbCallbacks live_cbs{};
    live_cbs.orig_render_ship_trails = g_rt.orig_render_trails;
    live_cbs.orig_trail_render       = g_rt.orig_trail_render;
    live_cbs.trail_tail_fn           = g_rt.tail_fn;
    live_cbs.ensure_ctx_ready        = g_rt.ensure_ctx_ready;

    if (base != 0u) {
        uint32_t bad_slot  = 0u;
        bool     was_stale = false;
        in.dx11_dispatch_ok = resolve_live_dx11_callbacks(base, &live_cbs, &bad_slot, &was_stale);
        if (!in.dx11_dispatch_ok) {
            g_rt.core.record_dispatch_reject(bad_slot, was_stale);
        } else {
            g_rt.core.record_live_dispatch_ok();
        }

        in.idler            = read_global<void*>(base, v462_rva::kInGameIdlerPtr);
        in.gal_obj_pool     = read_global<void*>(base, v462_rva::kGalObjPoolPtr);
        in.null_gal_obj     = read_global<void*>(base, v462_rva::kNullGalObjPtr);
        in.trails_enabled   = read_global<uint8_t>(base, v462_rva::kTrailEnableByte);
        in.state_idx        = read_global<int32_t>(base, v462_rva::kTrailStateIdx);
        in.gamma_flag       = read_global<uint8_t>(base, v462_rva::kTrailGammaFlag);
        in.gamma_exp        = read_global<float>(base, v462_rva::kTrailGammaExp);
        in.trail_cb_obj     = read_global<void*>(base, v462_rva::kTrailCbPtr);
        in.tex0             = read_global<void*>(base, v462_rva::kTrailTex0Ptr);
        in.tex1             = read_global<void*>(base, v462_rva::kTrailTex1Ptr);
        in.base_width0      = read_global<float>(base, v462_rva::kTrailBaseWidth0);
        in.base_width1      = read_global<float>(base, v462_rva::kTrailBaseWidth1);

        if (in.state_idx >= 0) {
            const uint8_t* state_base = read_global<const uint8_t*>(base, v462_rva::kTrailStateBasePtr);
            if (state_base != nullptr) {
                const size_t entry_idx = static_cast<size_t>(in.state_idx);
                in.state_block   = read_state_block_ptr(state_base, entry_idx);
                in.tex_slot_desc = read_state_tex_slot_desc(state_base, entry_idx);
            }
        } else {
            in.state_block   = reinterpret_cast<const void*>(base + v462_rva::kTrailStateFallback);
            in.tex_slot_desc = read_global<uint64_t>(base, v462_rva::kTrailTexSlotFallback);
        }

        if (in.dx11_dispatch_ok) {
            auto get_master = read_disp_fn<FnGfxGetMasterDevice>(base, v462_rva::kDispGetMasterDevice);
            auto get_ctx    = live_cbs.gfx_get_ctx;
            if (get_master != nullptr && get_ctx != nullptr) {
                in.master_dev = get_master();
                if (in.master_dev != nullptr) {
                    in.d3d_dev = read_master_d3d_dev(in.master_dev);
                    in.gfx_ctx = get_ctx(in.master_dev);
                    if (in.gfx_ctx != nullptr) {
                        in.d3d_ctx = read_gfx_d3d_ctx(in.gfx_ctx);
                    }
                }
            }
        }

        if (graphical_map != nullptr) {
            void* tail_obj = read_gmap_tail_obj(graphical_map);
            void* tail_param = read_global<void*>(base, v462_rva::kTailParamPtr);
            if (tail_obj != nullptr && tail_param != nullptr) {
                const int32_t idx = read_tail_state_idx(tail_obj);
                void* entry = nullptr;
                if (idx >= 0) {
                    void* tbl = read_global<void*>(base, v462_rva::kTailTablePtr);
                    if (tbl != nullptr && idx < read_tail_table_count(tbl)) {
                        void** entries = read_tail_table_entries(tbl);
                        if (entries != nullptr) {
                            void* cand = entries[idx];
                            if (cand != nullptr && read_tail_use_fallback(cand) == 0u) {
                                entry = cand;
                            }
                        }
                    }
                }
                if (entry == nullptr) {
                    entry = read_global<void*>(base, v462_rva::kTailFallbackPtr);
                }
                if (entry != nullptr) {
                    in.tail_arg1      = read_tail_entry_arg1(entry);
                    in.tail_param_f32 = read_tail_param_f32(tail_param);
                    in.has_tail_call  = true;
                }
            }
        }
    }

    g_rt.core.render_ship_trails(GetCurrentThreadId(), in, &live_cbs);
}

static bool verify_sig12(uintptr_t addr, const uint8_t expected[12]) noexcept {
    if (addr == 0u) {
        return false;
    }
    return std::memcmp(reinterpret_cast<const void*>(addr), expected, 12u) == 0;
}

} // namespace

// ============================================================================
// BitExactPowfCache
// ============================================================================

float BitExactPowfCache::eval(float c, float exp, uint64_t* out_hits, uint64_t* out_misses) noexcept {
    const uint32_t cb = float_bits(c);
    const uint32_t eb = float_bits(exp);
    const uint32_t h  = mix32(cb ^ mix32(eb));
    Entry& e = slots_[h & (kSlots - 1u)];
    if (e.valid && e.c_bits == cb && e.exp_bits == eb) {
        if (out_hits != nullptr) {
            ++(*out_hits);
        }
        return e.result;
    }
    if (out_misses != nullptr) {
        ++(*out_misses);
    }
    const float r = std::powf(c, exp);
    e.c_bits   = cb;
    e.exp_bits = eb;
    e.result   = r;
    e.valid    = true;
    return r;
}

const char* trail_stage_name(TrailStage stage) noexcept {
    switch (stage) {
        case TrailStage::None:            return "none";
        case TrailStage::DispatchCheck:   return "dispatch_check";
        case TrailStage::EnsureBuffers:   return "ensure_buffers";
        case TrailStage::MapInitial:      return "map_initial";
        case TrailStage::BindState0:      return "bind_state0";
        case TrailStage::BindState1:      return "bind_state1";
        case TrailStage::BindState2:      return "bind_state2";
        case TrailStage::BindState3:      return "bind_state3";
        case TrailStage::SetPrimTopo:     return "set_prim_topo";
        case TrailStage::IaGetPrevVb:     return "ia_get_prev_vb";
        case TrailStage::LoopActive:      return "loop_active";
        case TrailStage::LoopDying:       return "loop_dying";
        case TrailStage::FlushUnmap:      return "flush_unmap";
        case TrailStage::FlushIaSetVb:    return "flush_ia_set_vb";
        case TrailStage::FlushIaVerify:   return "flush_ia_verify";
        case TrailStage::FlushUpdateCb:   return "flush_update_cb";
        case TrailStage::FlushSetCb:      return "flush_set_cb";
        case TrailStage::FlushSetTexture: return "flush_set_texture";
        case TrailStage::FlushVerifyRead: return "flush_verify_readback";
        case TrailStage::FlushDraw:       return "flush_draw";
        case TrailStage::RestorePrevVb:   return "restore_prev_vb";
        case TrailStage::TailCall:        return "tail_call";
        case TrailStage::Done:            return "done";
        default:                          return "unknown";
    }
}

bool resolve_live_dx11_callbacks(
    uintptr_t         exe_base,
    TrailVbCallbacks* out_cbs,
    uint32_t*         out_bad_slot_rva,
    bool*             out_was_stale) noexcept
{
    if (out_bad_slot_rva != nullptr) *out_bad_slot_rva = 0u;
    if (out_was_stale != nullptr)    *out_was_stale = false;
    if (exe_base == 0u || out_cbs == nullptr) {
        return false;
    }

    auto read_slot = [exe_base](uint32_t rva) noexcept -> uintptr_t {
        void* p = nullptr;
        std::memcpy(&p, reinterpret_cast<const void*>(exe_base + rva), sizeof(p));
        return reinterpret_cast<uintptr_t>(p);
    };

    auto fail_slot = [out_bad_slot_rva, out_was_stale](uint32_t slot_rva, bool stale) noexcept -> bool {
        if (out_bad_slot_rva != nullptr) *out_bad_slot_rva = slot_rva;
        if (out_was_stale != nullptr)    *out_was_stale = stale;
        return false;
    };

    auto check_exact = [&](uint32_t slot_rva, uint32_t expected_rva, uint32_t stale_rva, uintptr_t* out_val) noexcept -> bool {
        const uintptr_t cur = read_slot(slot_rva);
        if (cur != exe_base + expected_rva) {
            const bool is_stale = (stale_rva != 0u && cur == exe_base + stale_rva);
            return fail_slot(slot_rva, is_stale);
        }
        if (out_val != nullptr) {
            *out_val = cur;
        }
        return true;
    };

    uintptr_t fn_draw = 0u;
    uintptr_t fn_get_ctx    = 0u;
    uintptr_t fn_set_s0     = 0u;
    uintptr_t fn_set_s1     = 0u;
    uintptr_t fn_set_s2     = 0u;
    uintptr_t fn_set_s3     = 0u;
    uintptr_t fn_set_topo   = 0u;
    uintptr_t fn_set_tex    = 0u;

    if (!check_exact(v462_rva::kDispGetMasterDevice, v462_rva::kExpectedGetMasterDev, v462_rva::kStaleGetMasterDev, nullptr)) return false;
    if (!check_exact(v462_rva::kDispGetCtx,          v462_rva::kExpectedGetCtx,       v462_rva::kStaleGetCtx,                             &fn_get_ctx)) return false;
    if (!check_exact(v462_rva::kDispUpdateVB,        v462_rva::kExpectedUpdateVB,     v462_rva::kStaleUpdateVB,       nullptr)) return false;
    if (!check_exact(v462_rva::kDispSetVB,           v462_rva::kExpectedSetVB,        v462_rva::kStaleSetVB,          nullptr)) return false;
    if (!check_exact(v462_rva::kDispDraw,            v462_rva::kExpectedDraw,         v462_rva::kStaleDraw,           &fn_draw)) return false;
    if (!check_exact(v462_rva::kDispSetState0,       v462_rva::kExpectedSetState0,    v462_rva::kStaleSetState0,      &fn_set_s0)) return false;
    if (!check_exact(v462_rva::kDispSetState1,       v462_rva::kExpectedSetState1,    v462_rva::kStaleSetState1,      &fn_set_s1)) return false;
    if (!check_exact(v462_rva::kDispSetState2,       v462_rva::kExpectedSetState2,    v462_rva::kStaleSetState2,      &fn_set_s2)) return false;
    if (!check_exact(v462_rva::kDispSetState3,       v462_rva::kExpectedSetState3,    v462_rva::kStaleSetState3,      &fn_set_s3)) return false;
    if (!check_exact(v462_rva::kDispSetPrimTopology, v462_rva::kExpectedSetPrimTopo,  v462_rva::kStaleSetPrimTopo,    &fn_set_topo)) return false;
    if (!check_exact(v462_rva::kDispSetTexture,      v462_rva::kExpectedSetTexture,   v462_rva::kStaleSetTexture,     &fn_set_tex)) return false;

    // CB slots allow live wrappers (e.g., opt_mesh_dyn_cb patching kDispSetCB),
    // but MUST be non-null and MUST NOT still hold pre-DX11 static PE stubs.
    const uintptr_t fn_upd_cb = read_slot(v462_rva::kDispUpdateCB);
    if (fn_upd_cb == 0u || fn_upd_cb == exe_base + v462_rva::kStaleUpdateCB) {
        return fail_slot(v462_rva::kDispUpdateCB, fn_upd_cb != 0u);
    }
    const uintptr_t fn_set_cb = read_slot(v462_rva::kDispSetCB);
    if (fn_set_cb == 0u || fn_set_cb == exe_base + v462_rva::kStaleSetCB) {
        return fail_slot(v462_rva::kDispSetCB, fn_set_cb != 0u);
    }

    out_cbs->draw = reinterpret_cast<decltype(out_cbs->draw)>(fn_draw);
    out_cbs->gfx_get_ctx   = reinterpret_cast<FnGfxGetCtx>(fn_get_ctx);
    out_cbs->bind_state0   = reinterpret_cast<FnGfxBindStatePtr>(fn_set_s0);
    out_cbs->bind_state1   = reinterpret_cast<FnGfxBindStatePtr>(fn_set_s1);
    out_cbs->bind_state2   = reinterpret_cast<FnGfxBindStatePtr>(fn_set_s2);
    out_cbs->bind_state3   = reinterpret_cast<FnGfxBindStatePtr>(fn_set_s3);
    out_cbs->set_prim_topo = reinterpret_cast<FnGfxSetPrimTopo>(fn_set_topo);
    out_cbs->update_cb     = reinterpret_cast<FnGfxUpdateCB>(fn_upd_cb);
    out_cbs->set_cb        = reinterpret_cast<FnGfxSetCB>(fn_set_cb);
    out_cbs->set_texture   = reinterpret_cast<FnGfxSetTexture>(fn_set_tex);
    return true;
}

// ============================================================================
// Pure Vertex Builder & Galactic Handle Resolver
// ============================================================================

uint32_t resolve_viewed_gal_handle(
    const void* idler,
    const void* gal_obj_pool,
    const void* null_gal_obj) noexcept
{
    void* gal_obj = nullptr;
    if (idler != nullptr && gal_obj_pool != nullptr) {
        const uint32_t h   = static_cast<uint32_t>(read_idler_viewed_sys(idler));
        const uint32_t idx = h & 0x00ffffffu;
        if (idx < read_pool_capacity(gal_obj_pool)) {
            void* slots_base = read_pool_slots(gal_obj_pool);
            if (slots_base != nullptr) {
                void* slot_obj = read_pool_slot_obj(slots_base, idx);
                if (slot_obj != nullptr && read_gal_handle(slot_obj) == h) {
                    gal_obj = slot_obj;
                }
            }
        }
    }
    if (gal_obj == nullptr) {
        gal_obj = const_cast<void*>(null_gal_obj);
    }
    return gal_obj != nullptr ? read_gal_handle(gal_obj) : 0u;
}

uint32_t build_trail_vertices(
    const void*  trail_ptr,
    float        base_width,
    TrailVertex* out_verts,
    uint32_t     out_cap_verts,
    TrailVertex* out_first,
    TrailVertex* out_last) noexcept
{
    if (trail_ptr == nullptr || out_verts == nullptr) {
        return 0u;
    }
    const int32_t head = read_trail_head(trail_ptr);
    const int32_t tail = read_trail_tail(trail_ptr);
    const uint32_t diff = static_cast<uint32_t>(head) - static_cast<uint32_t>(tail);
    if (diff <= 2 || static_cast<uint32_t>(diff) > d3d_const::kTrailMaxNodesFast) {
        return 0u;
    }

    const uint32_t count = static_cast<uint32_t>(diff);
    const uint32_t total_verts = 2u * count + 2u;
    if (total_verts > out_cap_verts) {
        return 0u;
    }

    const float width = base_width * read_trail_width_scale(trail_ptr);
    const float* pos_base      = read_trail_pos_base(trail_ptr);
    const float* binormal_base = read_trail_binormal_base(trail_ptr);
    const float* alpha_base    = read_trail_alpha_base(trail_ptr);
    const float* live_tip      = read_trail_live_tip(trail_ptr);

    uint32_t     prev   = static_cast<uint32_t>(tail);
    uint32_t     cur    = prev + 1u;
    const uint32_t head_u = static_cast<uint32_t>(head);
    bool         first  = true;
    uint16_t     idx_c  = 0u;
    TrailVertex* out    = out_verts;

    while (cur != head_u) {
        const uint32_t p_slot = prev & d3d_const::kTrailRingMask;
        const uint32_t c_slot = cur & d3d_const::kTrailRingMask;
        const float alpha = first ? 0.0f : alpha_base[p_slot];
        const float* bin = binormal_base + static_cast<size_t>(c_slot) * 3u;
        const float* pos = pos_base + static_cast<size_t>(p_slot) * 3u;
        if (first && out_first != nullptr) {
            const float bx = width * bin[0];
            const float by = width * bin[1];
            const float bz = width * bin[2];
            out_first->x = pos[0] - bx; out_first->y = pos[1] - by; out_first->z = pos[2] - bz;
            out_first->idx = idx_c; out_first->side = 1u; out_first->alpha = alpha;
            out[0] = *out_first;
            out[1].x = pos[0] + bx; out[1].y = pos[1] + by; out[1].z = pos[2] + bz;
            out[1].idx = idx_c; out[1].side = 0u; out[1].alpha = alpha;
        } else {
            emit_vertex_pair(out, pos, width * bin[0], width * bin[1], width * bin[2], idx_c, alpha);
        }
        out += 2;
        ++idx_c;
        prev = cur;
        ++cur;
        first = false;
    }

    const uint32_t last_slot = (head_u - 1u) & d3d_const::kTrailRingMask;
    const float* last_bin = binormal_base + static_cast<size_t>(last_slot) * 3u;
    const float* last_pos = pos_base + static_cast<size_t>(last_slot) * 3u;
    const float last_bx = width * last_bin[0];
    const float last_by = width * last_bin[1];
    const float last_bz = width * last_bin[2];

    emit_vertex_pair(out, last_pos, last_bx, last_by, last_bz, idx_c, alpha_base[last_slot]);
    out += 2;
    ++idx_c;

    if (out_last != nullptr) {
        out[0].x = live_tip[0] - last_bx; out[0].y = live_tip[1] - last_by; out[0].z = live_tip[2] - last_bz;
        out[0].idx = idx_c; out[0].side = 1u; out[0].alpha = 0.0f;
        out_last->x = live_tip[0] + last_bx; out_last->y = live_tip[1] + last_by; out_last->z = live_tip[2] + last_bz;
        out_last->idx = idx_c; out_last->side = 0u; out_last->alpha = 0.0f;
        out[1] = *out_last;
    } else {
        emit_vertex_pair(out, live_tip, last_bx, last_by, last_bz, idx_c, 0.0f);
    }
    return total_verts;
}

bool trail_is_frustum_culled(
    const void*  trail_ptr,
    float        base_width,
    const float* planes_4x4,
    int32_t*     out_cull_plane) noexcept
{
    if (out_cull_plane != nullptr) *out_cull_plane = -1;
    if (trail_ptr == nullptr || planes_4x4 == nullptr) {
        return false;
    }
    const int32_t head = read_trail_head(trail_ptr);
    const int32_t tail = read_trail_tail(trail_ptr);
    const uint32_t diff = static_cast<uint32_t>(head) - static_cast<uint32_t>(tail);
    if (diff <= 2u || diff > d3d_const::kTrailMaxNodesFast) {
        return false;
    }

    // Validate all 4 plane equations are finite and non-degenerate.
    float plane_len[4]{};
    for (int p = 0; p < 4; ++p) {
        const float nx = planes_4x4[p * 4 + 0];
        const float ny = planes_4x4[p * 4 + 1];
        const float nz = planes_4x4[p * 4 + 2];
        const float d  = planes_4x4[p * 4 + 3];
        if (!std::isfinite(nx) || !std::isfinite(ny) || !std::isfinite(nz) || !std::isfinite(d)) {
            return false;
        }
        const float n2 = nx * nx + ny * ny + nz * nz;
        if (!(n2 > 1e-6f)) {
            return false;
        }
        plane_len[p] = std::sqrt(n2);
    }

    const float width = std::fabs(base_width * read_trail_width_scale(trail_ptr));
    if (!std::isfinite(width)) {
        return false;
    }

    const float* pos_base      = read_trail_pos_base(trail_ptr);
    const float* binormal_base = read_trail_binormal_base(trail_ptr);
    const float* live_tip      = read_trail_live_tip(trail_ptr);

    float min_x = 0.0f, max_x = 0.0f;
    float min_y = 0.0f, max_y = 0.0f;
    float min_z = 0.0f, max_z = 0.0f;
    bool have_box = false;

    auto expand = [&](const float* pos, const float* bin) noexcept -> bool {
        const float bx = std::fabs(width * bin[0]);
        const float by = std::fabs(width * bin[1]);
        const float bz = std::fabs(width * bin[2]);
        if (!std::isfinite(pos[0]) || !std::isfinite(pos[1]) || !std::isfinite(pos[2]) ||
            !std::isfinite(bx) || !std::isfinite(by) || !std::isfinite(bz)) {
            return false;
        }
        const float lo_x = pos[0] - bx, hi_x = pos[0] + bx;
        const float lo_y = pos[1] - by, hi_y = pos[1] + by;
        const float lo_z = pos[2] - bz, hi_z = pos[2] + bz;
        if (!have_box) {
            min_x = lo_x; max_x = hi_x;
            min_y = lo_y; max_y = hi_y;
            min_z = lo_z; max_z = hi_z;
            have_box = true;
        } else {
            if (lo_x < min_x) min_x = lo_x;
            if (hi_x > max_x) max_x = hi_x;
            if (lo_y < min_y) min_y = lo_y;
            if (hi_y > max_y) max_y = hi_y;
            if (lo_z < min_z) min_z = lo_z;
            if (hi_z > max_z) max_z = hi_z;
        }
        return true;
    };

    uint32_t prev = static_cast<uint32_t>(tail);
    uint32_t cur  = prev + 1u;
    const uint32_t head_u = static_cast<uint32_t>(head);
    while (cur != head_u) {
        if (!expand(pos_base + static_cast<size_t>(prev & d3d_const::kTrailRingMask) * 3u,
                    binormal_base + static_cast<size_t>(cur & d3d_const::kTrailRingMask) * 3u)) {
            return false;
        }
        prev = cur;
        ++cur;
    }
    const uint32_t last_slot = (head_u - 1u) & d3d_const::kTrailRingMask;
    const float* last_bin = binormal_base + static_cast<size_t>(last_slot) * 3u;
    if (!expand(pos_base + static_cast<size_t>(last_slot) * 3u, last_bin)) return false;
    if (!expand(live_tip, last_bin)) return false;

    // Conservative N-vertex test matching TestCameraFrustum (0x01c13000):
    // point strictly outside plane iff dot(n, p) + d > 0.
    for (int p = 0; p < 4; ++p) {
        const float nx = planes_4x4[p * 4 + 0];
        const float ny = planes_4x4[p * 4 + 1];
        const float nz = planes_4x4[p * 4 + 2];
        const float d  = planes_4x4[p * 4 + 3];
        const float vx = (nx >= 0.0f) ? min_x : max_x;
        const float vy = (ny >= 0.0f) ? min_y : max_y;
        const float vz = (nz >= 0.0f) ? min_z : max_z;
        const float dist = nx * vx + ny * vy + nz * vz + d;
        const float eps  = 1e-2f * plane_len[p];
        if (dist > eps) {
            if (out_cull_plane != nullptr) *out_cull_plane = p;
            return true;
        }
    }
    return false;
}

// ============================================================================
// TrailVbCore
// ============================================================================

void TrailVbCore::configure(
    const TrailVbConfig&    cfg,
    const TrailVbCallbacks& cbs,
    DWORD                   main_tid) noexcept
{
    release_com_resources(true);
    cfg_ = cfg;
    cfg_.vb_capacity_bytes = clamp_vb_bytes(cfg.vb_capacity_bytes);
    cbs_ = cbs;
    stats_ = {};
    stats_.enabled           = cfg_.enabled;
    stats_.verify_mode       = cfg_.verify_mode;
    stats_.vb_capacity_bytes = cfg_.vb_capacity_bytes;
    stats_.vb_capacity_verts = cfg_.vb_capacity_bytes / d3d_const::kTrailVertexSize;
    stats_.bound_main_tid    = main_tid;
    stats_.seg_submit_enabled   = cfg_.seg_submit_enabled;
    stats_.seg_verify_enabled   = cfg_.seg_verify_enabled;
    stats_.frustum_cull_enabled = cfg_.frustum_cull_enabled;

    cb_capacity_bytes_ = std::clamp<uint32_t>(
        cfg_.cb_ring_capacity_bytes,
        d3d_const::kMinCbRingMB * 1024u * 1024u,
        d3d_const::kMaxCbRingMB * 1024u * 1024u);
    cb_capacity_bytes_ -= (cb_capacity_bytes_ % d3d_const::kCbAlignBytes);
    if (cb_capacity_bytes_ == 0u) {
        cb_capacity_bytes_ = d3d_const::kDefaultCbRingMB * 1024u * 1024u;
    }
    stats_.cb_ring_capacity_bytes = cb_capacity_bytes_;

    vb_capacity_bytes_ = cfg_.vb_capacity_bytes;
    vb_capacity_verts_ = vb_capacity_bytes_ / d3d_const::kTrailVertexSize;
    has_prev_span_last_ = false;

    main_tid_.store(main_tid, std::memory_order_release);
    enabled_flag_.store(cfg_.enabled, std::memory_order_release);
    circuit_breaker_flag_.store(false, std::memory_order_release);
    atomic_passthrough_off_thread_.store(0u, std::memory_order_release);

    powf_cache_.clear();
    spans_.clear();
    cb_plans_.clear();
    if (cfg_.enabled) {
        spans_.reserve(8192u);
        if (cfg_.seg_submit_enabled) {
            cb_plans_.reserve(8192u);
        }
    }
    if (cfg_.verify_mode) {
        verify_cpu_verts_.resize(vb_capacity_verts_);
    } else {
        verify_cpu_verts_.clear();
    }
}

void TrailVbCore::set_enabled(bool en) noexcept {
    enabled_flag_.store(en, std::memory_order_release);
    if (!en) {
        release_com_resources(true);
    }
}

void TrailVbCore::record_verify_mismatch(const char* fmt, ...) noexcept {
    ++stats_.verify_mismatches;
    if (stats_.first_mismatch_reason[0] == '\0' && fmt != nullptr) {
        va_list ap;
        va_start(ap, fmt);
        std::vsnprintf(stats_.first_mismatch_reason, sizeof(stats_.first_mismatch_reason), fmt, ap);
        va_end(ap);
    }
    circuit_breaker_flag_.store(true, std::memory_order_release);
    stats_.circuit_breaker_tripped = true;
}

void TrailVbCore::release_com_resources(bool allow_com_release) noexcept {
    if (allow_com_release) {
        com_safe_release(cb_staging_);
        com_safe_release(cb_ring_);
        com_safe_release(ctx1_);
        com_safe_release(staging_vb_);
        com_safe_release(trail_vb_);
    } else {
        cb_staging_ = nullptr;
        cb_ring_    = nullptr;
        ctx1_       = nullptr;
        staging_vb_ = nullptr;
        trail_vb_   = nullptr;
    }
    cb_offsetting_checked_ = false;
    cb_offsetting_ok_      = false;
    has_prev_span_last_    = false;
    bound_dev_             = nullptr;
    bound_ctx_             = nullptr;
}

bool TrailVbCore::ensure_cb_ring_ready(void* d3d_dev, void* d3d_ctx) noexcept {
    if (!cfg_.seg_submit_enabled || d3d_dev == nullptr || d3d_ctx == nullptr) {
        return false;
    }
    if (cb_ring_ != nullptr && ctx1_ != nullptr && cb_offsetting_ok_) {
        return true;
    }
    if (!cb_offsetting_checked_) {
        cb_offsetting_checked_ = true;
        detail_com::TrailFeatureDataD3d11Options opts{};
        const HRESULT fhr = com_dev_vtbl(d3d_dev)->CheckFeatureSupport(
            d3d_dev, d3d_const::kFeatureD3d11Options, &opts, sizeof(opts));
        void* ctx1 = nullptr;
        const HRESULT qhr = com_unk_vtbl(d3d_ctx)->QueryInterface(
            d3d_ctx, kIID_ID3D11DeviceContext1, &ctx1);
        if (FAILED(fhr) || opts.ConstantBufferOffsetting == 0 || FAILED(qhr) || ctx1 == nullptr) {
            if (ctx1 != nullptr) {
                com_unk_vtbl(ctx1)->Release(ctx1);
            }
            cb_offsetting_ok_ = false;
            ++stats_.seg_fb_no_cb_offsetting;
            return false;
        }
        ctx1_             = ctx1;
        cb_offsetting_ok_ = true;
    }
    if (!cb_offsetting_ok_ || ctx1_ == nullptr) {
        return false;
    }
    if (cb_ring_ == nullptr) {
        TrailComBufferDesc desc{};
        desc.ByteWidth      = cb_capacity_bytes_;
        desc.Usage          = d3d_const::kUsageDynamic;
        desc.BindFlags      = d3d_const::kBindConstantBuffer;
        desc.CPUAccessFlags = d3d_const::kCpuAccessWrite;
        void* new_cb = nullptr;
        const HRESULT hr = com_dev_vtbl(d3d_dev)->CreateBuffer(d3d_dev, &desc, nullptr, &new_cb);
        if (FAILED(hr) || new_cb == nullptr) {
            ++stats_.seg_fb_cb_create_failed;
            return false;
        }
        cb_ring_ = new_cb;
    }
    if (cfg_.seg_verify_enabled && cb_staging_ == nullptr) {
        TrailComBufferDesc sdesc{};
        sdesc.ByteWidth      = d3d_const::kCbAlignBytes;
        sdesc.Usage          = d3d_const::kUsageStaging;
        sdesc.BindFlags      = 0u;
        sdesc.CPUAccessFlags = d3d_const::kCpuAccessRead;
        void* new_staging = nullptr;
        if (SUCCEEDED(com_dev_vtbl(d3d_dev)->CreateBuffer(d3d_dev, &sdesc, nullptr, &new_staging)) && new_staging != nullptr) {
            cb_staging_ = new_staging;
        }
    }
    return true;
}

void TrailVbCore::verify_cb_slice_gpu_readback(
    void*          d3d_ctx,
    uint32_t       slice_byte_off,
    const uint8_t* expected_cb80) noexcept
{
    if (!cfg_.seg_verify_enabled || cb_staging_ == nullptr || cb_ring_ == nullptr) {
        return;
    }
    TrailComBox box{};
    box.left   = slice_byte_off;
    box.right  = slice_byte_off + d3d_const::kCbAlignBytes;
    box.top    = 0u;
    box.bottom = 1u;
    box.front  = 0u;
    box.back   = 1u;
    com_ctx_vtbl(d3d_ctx)->CopySubresourceRegion(
        d3d_ctx, cb_staging_, 0u, 0u, 0u, 0u, cb_ring_, 0u, &box);
    TrailComMappedSubresource rm{};
    if (FAILED(com_ctx_vtbl(d3d_ctx)->Map(d3d_ctx, cb_staging_, 0u, d3d_const::kMapRead, 0u, &rm)) ||
        rm.pData == nullptr) {
        return;
    }
    const auto* gpu = static_cast<const uint8_t*>(rm.pData);
    const bool payload_ok = (std::memcmp(gpu, expected_cb80, d3d_const::kTrailCbBytes) == 0);
    const bool tail_ok    = is_all_zero_bytes(gpu + d3d_const::kTrailCbBytes,
                                              d3d_const::kCbAlignBytes - d3d_const::kTrailCbBytes);
    com_ctx_vtbl(d3d_ctx)->Unmap(d3d_ctx, cb_staging_, 0u);
    if (payload_ok && tail_ok) {
        ++stats_.seg_verify_ok;
    } else {
        ++stats_.seg_verify_mismatch;
        record_verify_mismatch("trail CB ring readback mismatch at byte_off=%u", slice_byte_off);
    }
}

bool TrailVbCore::ensure_buffers_ready(void* d3d_dev, void* d3d_ctx) noexcept {
    if (d3d_dev == nullptr || d3d_ctx == nullptr) {
        return false;
    }
    if (bound_dev_ != d3d_dev || bound_ctx_ != d3d_ctx) {
        if (trail_vb_ != nullptr || staging_vb_ != nullptr) {
            ++stats_.device_recreations;
            release_com_resources(true);
        }
        bound_dev_ = d3d_dev;
        bound_ctx_ = d3d_ctx;
    }
    if (trail_vb_ == nullptr) {
        const HRESULT reason = com_dev_vtbl(d3d_dev)->GetDeviceRemovedReason(d3d_dev);
        if (FAILED(reason)) {
            ++stats_.passthrough_device_lost;
            return false;
        }
        TrailComBufferDesc desc{};
        desc.ByteWidth      = vb_capacity_bytes_;
        desc.Usage          = d3d_const::kUsageDynamic;
        desc.BindFlags      = d3d_const::kBindVertexBuffer;
        desc.CPUAccessFlags = d3d_const::kCpuAccessWrite;
        void* new_vb = nullptr;
        const HRESULT hr = com_dev_vtbl(d3d_dev)->CreateBuffer(d3d_dev, &desc, nullptr, &new_vb);
        if (FAILED(hr) || new_vb == nullptr) {
            if (is_device_lost_hr(hr)) {
                ++stats_.passthrough_device_lost;
            }
            return false;
        }
        trail_vb_ = new_vb;
        ++stats_.vbs_created;
    }
    if (cfg_.verify_mode && staging_vb_ == nullptr) {
        TrailComBufferDesc sdesc{};
        sdesc.ByteWidth      = d3d_const::kTrailMaxVertsPerObj * d3d_const::kTrailVertexSize;
        sdesc.Usage          = d3d_const::kUsageStaging;
        sdesc.BindFlags      = 0u;
        sdesc.CPUAccessFlags = d3d_const::kCpuAccessRead;
        void* new_staging = nullptr;
        const HRESULT hr = com_dev_vtbl(d3d_dev)->CreateBuffer(d3d_dev, &sdesc, nullptr, &new_staging);
        if (SUCCEEDED(hr) && new_staging != nullptr) {
            staging_vb_ = new_staging;
        }
    }
    return true;
}

bool TrailVbCore::map_discard_vb(void* d3d_ctx, TrailVertex** out_ptr) noexcept {
    TrailComMappedSubresource mapped{};
    const HRESULT hr = com_ctx_vtbl(d3d_ctx)->Map(
        d3d_ctx, trail_vb_, 0u, d3d_const::kMapWriteDiscard, 0u, &mapped);
    if (FAILED(hr) || mapped.pData == nullptr) {
        ++stats_.map_discard_failures;
        if (is_device_lost_hr(hr)) {
            ++stats_.passthrough_device_lost;
            release_com_resources(true);
        }
        return false;
    }
    ++stats_.map_discard_cnt;
    *out_ptr = static_cast<TrailVertex*>(mapped.pData);
    return true;
}

void TrailVbCore::flush_chunk(
    const TrailFrameInputs& in,
    const TrailVbCallbacks& cbs,
    bool                    vb_mapped,
    void*                   prev_vb,
    uint32_t                prev_stride,
    uint32_t                prev_offset,
    uint32_t                prev_ctx_vertex_count) noexcept
{
    void* d3d_ctx = in.d3d_ctx;
    if (vb_mapped) {
        stats_.last_stage = static_cast<uint32_t>(TrailStage::FlushUnmap);
        com_ctx_vtbl(d3d_ctx)->Unmap(d3d_ctx, trail_vb_, 0u);
    }
    if (spans_.empty()) {
        return;
    }

    ++stats_.chunks_flushed;

    const uint32_t stride = d3d_const::kTrailVertexSize;
    const uint32_t offset = 0u;
    void* vb_arr[1] = { trail_vb_ };
    stats_.last_stage = static_cast<uint32_t>(TrailStage::FlushIaSetVb);
    com_ctx_vtbl(d3d_ctx)->IASetVertexBuffers(d3d_ctx, 0u, 1u, vb_arr, &stride, &offset);

    ++stats_.ia_bind_cnt;

    if (cfg_.verify_mode) {
        stats_.last_stage = static_cast<uint32_t>(TrailStage::FlushIaVerify);
        void* check_vb = nullptr;
        uint32_t check_stride = 0u;
        uint32_t check_offset = 0u;
        com_ctx_vtbl(d3d_ctx)->IAGetVertexBuffers(d3d_ctx, 0u, 1u, &check_vb, &check_stride, &check_offset);
        ++stats_.verify_ia_slot_checks;
        if (check_vb != trail_vb_ || check_stride != stride || check_offset != offset) {
            record_verify_mismatch(
                "IA slot0 mismatch: got vb=%p stride=%u offset=%u exp vb=%p stride=%u offset=%u",
                check_vb, check_stride, check_offset, trail_vb_, stride, offset);
        }
        com_safe_release(check_vb);
    }

    float cb80[d3d_const::kTrailCbFloats]{};
    std::memcpy(cb80, read_cam_view_proj(in.cam), 64u);

    const uint32_t readback_stride = cfg_.verify_gpu_readback_stride > 0u ? cfg_.verify_gpu_readback_stride : 256u;

    const bool use_seg_cb = cfg_.seg_submit_enabled && ensure_cb_ring_ready(in.d3d_dev, d3d_ctx);
    if (use_seg_cb) {
        // Ensure engine lazy state cache is flushed ONCE before issuing direct COM calls.
        if (read_gfx_lazy_flush_flag(in.gfx_ctx) == 0u && cbs.ensure_ctx_ready != nullptr) {
            cbs.ensure_ctx_ready(in.gfx_ctx);
        }

        // Save caller VS/PS CB slot 0 (restored cleanly with balanced Release).
        void* prev_vs_cb0 = nullptr;
        void* prev_ps_cb0 = nullptr;
        com_ctx_vtbl(d3d_ctx)->VSGetConstantBuffers(d3d_ctx, 0u, 1u, &prev_vs_cb0);
        com_ctx_vtbl(d3d_ctx)->PSGetConstantBuffers(d3d_ctx, 0u, 1u, &prev_ps_cb0);

        const uint32_t num_consts = d3d_const::kCbAlignConsts;
        const size_t total_spans = spans_.size();
        size_t sub_start = 0u;
        bool fallback_tail = false;

        auto fill_cb80_for_span = [&](const TrailSpan& s, float out_cb[d3d_const::kTrailCbFloats]) noexcept -> bool {
            if (in.gamma_flag != 0u) {
                const float lr = powf_cache_.eval(s.rgba[0], in.gamma_exp, &stats_.powf_cache_hits, &stats_.powf_cache_misses);
                const float lg = powf_cache_.eval(s.rgba[1], in.gamma_exp, &stats_.powf_cache_hits, &stats_.powf_cache_misses);
                const float lb = powf_cache_.eval(s.rgba[2], in.gamma_exp, &stats_.powf_cache_hits, &stats_.powf_cache_misses);
                if (cfg_.verify_mode) {
                    ++stats_.verify_powf_checks;
                    if (float_bits(lr) != float_bits(std::powf(s.rgba[0], in.gamma_exp)) ||
                        float_bits(lg) != float_bits(std::powf(s.rgba[1], in.gamma_exp)) ||
                        float_bits(lb) != float_bits(std::powf(s.rgba[2], in.gamma_exp))) {
                        record_verify_mismatch("powf cache bit mismatch");
                        return false;
                    }
                }
                out_cb[16] = lr;
                out_cb[17] = lg;
                out_cb[18] = lb;
                out_cb[19] = s.rgba[3];
            } else {
                out_cb[16] = s.rgba[0];
                out_cb[17] = s.rgba[1];
                out_cb[18] = s.rgba[2];
                out_cb[19] = s.rgba[3];
            }
            return true;
        };

        while (sub_start < total_spans) {
            cb_plans_.clear();
            uint32_t cb_cursor = 0u;
            bool     has_prev_rgba = false;
            uint32_t prev_rgba[4]{};
            uint32_t prev_off = 0u;
            uint32_t prev_fc  = 0u;

            size_t sub_end = sub_start;
            while (sub_end < total_spans) {
                const TrailSpan& s = spans_[sub_end];
                const bool same_rgba = has_prev_rgba &&
                                       (std::memcmp(prev_rgba, s.rgba_bits, sizeof(prev_rgba)) == 0);
                const uint32_t need = same_rgba ? 0u : d3d_const::kCbAlignBytes;
                if (need > cb_capacity_bytes_ - cb_cursor) {
                    break;
                }
                TrailCbSlicePlan plan{};
                if (same_rgba) {
                    plan.byte_off = prev_off;
                    plan.first_c  = prev_fc;
                    plan.is_new   = false;
                    ++stats_.seg_cb_slices_reused;
                } else {
                    plan.byte_off = cb_cursor;
                    plan.first_c  = cb_cursor / 16u;
                    plan.is_new   = true;
                    cb_cursor    += d3d_const::kCbAlignBytes;
                    has_prev_rgba = true;
                    std::memcpy(prev_rgba, s.rgba_bits, sizeof(prev_rgba));
                    prev_off = plan.byte_off;
                    prev_fc  = plan.first_c;
                    ++stats_.seg_cb_slices_written;
                }
                cb_plans_.push_back(plan);
                ++sub_end;
            }

            TrailComMappedSubresource cb_mapped{};
            const HRESULT mhr = com_ctx_vtbl(d3d_ctx)->Map(
                d3d_ctx, cb_ring_, 0u, d3d_const::kMapWriteDiscard, 0u, &cb_mapped);
            ++stats_.seg_cb_map_discard;
            if (FAILED(mhr) || cb_mapped.pData == nullptr || sub_end == sub_start) {
                if (SUCCEEDED(mhr) && cb_mapped.pData != nullptr) {
                    com_ctx_vtbl(d3d_ctx)->Unmap(d3d_ctx, cb_ring_, 0u);
                    ++stats_.seg_cb_unmap;
                }
                ++stats_.seg_fb_cb_map_failed;
                fallback_tail = true;
                break;
            }

            auto* cb_dst = static_cast<uint8_t*>(cb_mapped.pData);
            bool powf_ok = true;
            for (size_t k = 0u; k < cb_plans_.size(); ++k) {
                const TrailCbSlicePlan& plan = cb_plans_[k];
                if (!plan.is_new) continue;
                const TrailSpan& s = spans_[sub_start + k];
                if (!fill_cb80_for_span(s, cb80)) {
                    powf_ok = false;
                    break;
                }
                std::memcpy(cb_dst + plan.byte_off, cb80, d3d_const::kTrailCbBytes);
                std::memset(cb_dst + plan.byte_off + d3d_const::kTrailCbBytes, 0,
                            d3d_const::kCbAlignBytes - d3d_const::kTrailCbBytes);
            }
            com_ctx_vtbl(d3d_ctx)->Unmap(d3d_ctx, cb_ring_, 0u);
            ++stats_.seg_cb_unmap;
            ++stats_.seg_cb_subsegments;
            if (!powf_ok) {
                break;
            }

            bool     cb_bound  = false;
            uint32_t bound_fc  = 0u;
            bool     tex_bound = false;
            void*    bound_tex = nullptr;

            for (size_t k = 0u; k < cb_plans_.size(); ++k) {
                const size_t span_idx = sub_start + k;
                stats_.last_draw_idx = static_cast<uint32_t>(span_idx);
                const TrailSpan& s = spans_[span_idx];
                const TrailCbSlicePlan& plan = cb_plans_[k];

                if (cfg_.seg_verify_enabled && plan.is_new &&
                    ((k == 0u) || (k + 1u == cb_plans_.size()) || ((k & 63u) == 0u))) {
                    fill_cb80_for_span(s, cb80);
                    verify_cb_slice_gpu_readback(
                        d3d_ctx, plan.byte_off, reinterpret_cast<const uint8_t*>(cb80));
                    if (stats_.verify_mismatches > 0u) {
                        break;
                    }
                }

                if (!cb_bound || bound_fc != plan.first_c) {
                    stats_.last_stage = static_cast<uint32_t>(TrailStage::FlushSetCb);
                    com_ctx1_vtbl(ctx1_)->VSSetConstantBuffers1(ctx1_, 0u, 1u, &cb_ring_, &plan.first_c, &num_consts);
                    com_ctx1_vtbl(ctx1_)->PSSetConstantBuffers1(ctx1_, 0u, 1u, &cb_ring_, &plan.first_c, &num_consts);
                    cb_bound = true;
                    bound_fc = plan.first_c;
                    ++stats_.seg_cb_binds;
                } else {
                    ++stats_.seg_cb_binds_skipped;
                }

                void* desired_tex = (s.variant != 0u) ? in.tex1 : in.tex0;
                if (!tex_bound || bound_tex != desired_tex) {
                    if (cbs.set_texture != nullptr) {
                        stats_.last_stage = static_cast<uint32_t>(TrailStage::FlushSetTexture);
                        void* tex_arr[1] = { desired_tex };
                        cbs.set_texture(in.gfx_ctx, 1u, tex_arr, 1u, 0u, in.tex_slot_desc);
                    }
                    tex_bound = true;
                    bound_tex = desired_tex;
                    ++stats_.seg_tex_binds;
                } else {
                    ++stats_.seg_tex_binds_skipped;
                }

                if (cfg_.seg_verify_enabled && ((span_idx == 0u) || (span_idx + 1u == total_spans) || ((span_idx & 63u) == 0u))) {
                    void* vbuf = nullptr; uint32_t vfc = 0u, vnc = 0u;
                    void* pbuf = nullptr; uint32_t pfc = 0u, pnc = 0u;
                    com_ctx1_vtbl(ctx1_)->VSGetConstantBuffers1(ctx1_, 0u, 1u, &vbuf, &vfc, &vnc);
                    com_ctx1_vtbl(ctx1_)->PSGetConstantBuffers1(ctx1_, 0u, 1u, &pbuf, &pfc, &pnc);
                    const bool ok = (vbuf == cb_ring_ && vfc == plan.first_c && vnc == num_consts &&
                                     pbuf == cb_ring_ && pfc == plan.first_c && pnc == num_consts);
                    com_safe_release(vbuf);
                    com_safe_release(pbuf);
                    if (ok) {
                        ++stats_.seg_verify_ok;
                    } else {
                        ++stats_.seg_verify_mismatch;
                        record_verify_mismatch("trail VS/PS CB1 slot0 mismatch at span=%zu", span_idx);
                        break;
                    }
                }

                if (cfg_.verify_mode) {
                    ++stats_.verify_trails_checked;
                    stats_.verify_verts_checked += s.vert_count;
                    if (staging_vb_ != nullptr && ((stats_.trails_drawn % readback_stride) == 0u) &&
                        s.vert_count <= d3d_const::kTrailMaxVertsPerObj &&
                        s.start_vert + s.vert_count <= verify_cpu_verts_.size()) {
                        stats_.last_stage = static_cast<uint32_t>(TrailStage::FlushVerifyRead);
                        TrailComBox box{};
                        box.left   = s.start_vert * d3d_const::kTrailVertexSize;
                        box.top    = 0u;
                        box.front  = 0u;
                        box.right  = (s.start_vert + s.vert_count) * d3d_const::kTrailVertexSize;
                        box.bottom = 1u;
                        box.back   = 1u;
                        com_ctx_vtbl(d3d_ctx)->CopySubresourceRegion(
                            d3d_ctx, staging_vb_, 0u, 0u, 0u, 0u, trail_vb_, 0u, &box);
                        TrailComMappedSubresource rm{};
                        if (SUCCEEDED(com_ctx_vtbl(d3d_ctx)->Map(d3d_ctx, staging_vb_, 0u, d3d_const::kMapRead, 0u, &rm)) &&
                            rm.pData != nullptr) {
                            ++stats_.verify_gpu_readbacks;
                            const size_t nbytes = static_cast<size_t>(s.vert_count) * d3d_const::kTrailVertexSize;
                            const auto* cpu_ptr = reinterpret_cast<const uint8_t*>(&verify_cpu_verts_[s.start_vert]);
                            if (!read_verify_trail_cb_bytes_ok(static_cast<const uint8_t*>(rm.pData), cpu_ptr, nbytes)) {
                                record_verify_mismatch("GPU staging readback mismatch at start_vert=%u vert_count=%u",
                                                       s.start_vert, s.vert_count);
                            }
                            com_ctx_vtbl(d3d_ctx)->Unmap(d3d_ctx, staging_vb_, 0u);
                            if (stats_.verify_mismatches > 0u) break;
                        }
                    }
                }

                stats_.last_stage = static_cast<uint32_t>(TrailStage::FlushDraw);
                com_ctx_vtbl(d3d_ctx)->Draw(d3d_ctx, s.vert_count, s.start_vert);
                ++stats_.seg_direct_draws;
                stats_.trails_drawn += s.trails_count;
            }

            if (stats_.verify_mismatches > 0u) {
                break;
            }
            sub_start = sub_end;
        }

        // Restore caller VS/PS CB slot 0 unconditionally.
        com_ctx_vtbl(d3d_ctx)->VSSetConstantBuffers(d3d_ctx, 0u, 1u, &prev_vs_cb0);
        com_ctx_vtbl(d3d_ctx)->PSSetConstantBuffers(d3d_ctx, 0u, 1u, &prev_ps_cb0);
        com_safe_release(prev_vs_cb0);
        com_safe_release(prev_ps_cb0);

        if (fallback_tail) {
            for (size_t i = sub_start; i < total_spans; ++i) {
                const TrailSpan& s = spans_[i];
                if (!fill_cb80_for_span(s, cb80)) break;
                if (cbs.update_cb != nullptr) cbs.update_cb(in.gfx_ctx, in.trail_cb_obj, cb80, -1);
                if (cbs.set_cb != nullptr)    cbs.set_cb(in.gfx_ctx, in.trail_cb_obj, 3u, 0u, 0, -1);
                if (cbs.set_texture != nullptr) {
                    void* tex_arr[1] = { (s.variant != 0u) ? in.tex1 : in.tex0 };
                    cbs.set_texture(in.gfx_ctx, 1u, tex_arr, 1u, 0u, in.tex_slot_desc);
                }
                write_gfx_default_vertex_count(in.gfx_ctx, s.vert_count);
                cbs.draw(in.gfx_ctx, s.vert_count, s.start_vert);
                stats_.trails_drawn += s.trails_count;
            }
        }

        spans_.clear();
        cb_plans_.clear();
        has_prev_span_last_ = false;
        (void)prev_vb;
        (void)prev_stride;
        (void)prev_offset;
        (void)prev_ctx_vertex_count;
        return;
    }

    for (size_t i = 0; i < spans_.size(); ++i) {
        stats_.last_draw_idx = static_cast<uint32_t>(i);
        const TrailSpan& s = spans_[i];

        if (in.gamma_flag != 0u) {
            const float lr = powf_cache_.eval(s.rgba[0], in.gamma_exp, &stats_.powf_cache_hits, &stats_.powf_cache_misses);
            const float lg = powf_cache_.eval(s.rgba[1], in.gamma_exp, &stats_.powf_cache_hits, &stats_.powf_cache_misses);
            const float lb = powf_cache_.eval(s.rgba[2], in.gamma_exp, &stats_.powf_cache_hits, &stats_.powf_cache_misses);
            if (cfg_.verify_mode) {
                ++stats_.verify_powf_checks;
                const float rr = std::powf(s.rgba[0], in.gamma_exp);
                const float rg = std::powf(s.rgba[1], in.gamma_exp);
                const float rb = std::powf(s.rgba[2], in.gamma_exp);
                if (float_bits(lr) != float_bits(rr) ||
                    float_bits(lg) != float_bits(rg) ||
                    float_bits(lb) != float_bits(rb)) {
                    record_verify_mismatch("powf cache bit mismatch");
                    break;
                }
            }
            cb80[16] = lr;
            cb80[17] = lg;
            cb80[18] = lb;
            cb80[19] = s.rgba[3];
        } else {
            cb80[16] = s.rgba[0];
            cb80[17] = s.rgba[1];
            cb80[18] = s.rgba[2];
            cb80[19] = s.rgba[3];
        }

        if (cbs.update_cb != nullptr) {
            stats_.last_stage = static_cast<uint32_t>(TrailStage::FlushUpdateCb);
            cbs.update_cb(in.gfx_ctx, in.trail_cb_obj, cb80, -1);
        }
        if (cbs.set_cb != nullptr) {
            stats_.last_stage = static_cast<uint32_t>(TrailStage::FlushSetCb);
            cbs.set_cb(in.gfx_ctx, in.trail_cb_obj, 3u, 0u, 0, -1);
        }
        if (cbs.set_texture != nullptr) {
            stats_.last_stage = static_cast<uint32_t>(TrailStage::FlushSetTexture);
            void* tex_arr[1] = { (s.variant != 0u) ? in.tex1 : in.tex0 };
            cbs.set_texture(in.gfx_ctx, 1u, tex_arr, 1u, 0u, in.tex_slot_desc);
        }

        if (cfg_.verify_mode) {
            ++stats_.verify_trails_checked;
            stats_.verify_verts_checked += s.vert_count;
            if (staging_vb_ != nullptr && ((stats_.trails_drawn % readback_stride) == 0u) &&
                s.start_vert + s.vert_count <= verify_cpu_verts_.size()) {
                stats_.last_stage = static_cast<uint32_t>(TrailStage::FlushVerifyRead);
                TrailComBox box{};
                box.left   = s.start_vert * d3d_const::kTrailVertexSize;
                box.top    = 0u;
                box.front  = 0u;
                box.right  = (s.start_vert + s.vert_count) * d3d_const::kTrailVertexSize;
                box.bottom = 1u;
                box.back   = 1u;
                com_ctx_vtbl(d3d_ctx)->CopySubresourceRegion(
                    d3d_ctx, staging_vb_, 0u, 0u, 0u, 0u, trail_vb_, 0u, &box);
                TrailComMappedSubresource rm{};
                const HRESULT hr = com_ctx_vtbl(d3d_ctx)->Map(
                    d3d_ctx, staging_vb_, 0u, d3d_const::kMapRead, 0u, &rm);
                if (SUCCEEDED(hr) && rm.pData != nullptr) {
                    ++stats_.verify_gpu_readbacks;
                    const size_t nbytes = static_cast<size_t>(s.vert_count) * d3d_const::kTrailVertexSize;
                    const TrailVertex& cpu_v = verify_cpu_verts_[s.start_vert];
                    const auto* cpu_ptr = reinterpret_cast<const uint8_t*>(&cpu_v);
                    if (!read_verify_trail_cb_bytes_ok(static_cast<const uint8_t*>(rm.pData), cpu_ptr, nbytes)) {
                        record_verify_mismatch(
                            "GPU staging readback mismatch at start_vert=%u vert_count=%u",
                            s.start_vert, s.vert_count);
                    }
                    com_ctx_vtbl(d3d_ctx)->Unmap(d3d_ctx, staging_vb_, 0u);
                    if (stats_.verify_mismatches > 0u) {
                        break;
                    }
                }
            }
        }

        stats_.last_stage = static_cast<uint32_t>(TrailStage::FlushDraw);
        // GfxDraw (0x01eb5870) flushes deferred graphics state before the COM draw.
        write_gfx_default_vertex_count(in.gfx_ctx, s.vert_count);
        cbs.draw(in.gfx_ctx, s.vert_count, s.start_vert);
        stats_.trails_drawn += s.trails_count;
    }

    spans_.clear();
    has_prev_span_last_ = false;
    (void)prev_vb;
    (void)prev_stride;
    (void)prev_offset;
    (void)prev_ctx_vertex_count;
}

void TrailVbCore::render_ship_trails(
    DWORD                   caller_tid,
    const TrailFrameInputs& in,
    const TrailVbCallbacks* live_cbs_override) noexcept
{
    const TrailVbCallbacks& cbs = live_cbs_override != nullptr ? *live_cbs_override : cbs_;

    auto passthrough = [&]() noexcept {
        ++stats_.frames_passthrough;
        if (cbs.orig_render_ship_trails != nullptr) {
            cbs.orig_render_ship_trails(in.graphical_map, in.cam);
        }
    };

    if (!is_enabled()) {
        ++stats_.passthrough_disabled;
        passthrough();
        return;
    }

    // Authoritative main-render-thread lock
    DWORD mtid = main_tid_.load(std::memory_order_acquire);
    if (mtid == 0u && caller_tid != 0u) {
        if (main_tid_.compare_exchange_strong(mtid, caller_tid, std::memory_order_acq_rel)) {
            mtid = caller_tid;
            stats_.bound_main_tid = caller_tid;
        }
    }
    if (mtid != 0u && caller_tid != mtid) {
        atomic_passthrough_off_thread_.fetch_add(1u, std::memory_order_relaxed);
        if (cbs.orig_render_ship_trails != nullptr) {
            cbs.orig_render_ship_trails(in.graphical_map, in.cam);
        }
        return;
    }

    if (in.graphical_map == nullptr || in.cam == nullptr || in.idler == nullptr ||
        read_idler_viewed_sys(in.idler) == -1 || in.trails_enabled == 0u) {
        ++stats_.passthrough_null_input;
        passthrough();
        return;
    }

    void* mgr = read_gmap_ship_mgr(in.graphical_map);
    if (mgr == nullptr) {
        ++stats_.passthrough_null_input;
        passthrough();
        return;
    }
    const int32_t active_count = read_mgr_active_count(mgr);
    const int32_t dying_count  = read_mgr_dying_count(mgr);
    if (active_count <= 0 && dying_count <= 0) {
        ++stats_.passthrough_empty;
        passthrough();
        return;
    }

    if (!in.dx11_dispatch_ok) {
        ++stats_.passthrough_dispatch_mismatch;
        passthrough();
        return;
    }

    if (in.master_dev == nullptr || in.gfx_ctx == nullptr ||
        in.d3d_dev == nullptr || in.d3d_ctx == nullptr ||
        in.state_block == nullptr || in.trail_cb_obj == nullptr ||
        in.tex0 == nullptr || in.tex1 == nullptr ||
        cbs.bind_state0 == nullptr || cbs.bind_state1 == nullptr ||
        cbs.bind_state2 == nullptr || cbs.bind_state3 == nullptr ||
        cbs.set_prim_topo == nullptr || cbs.update_cb == nullptr ||
        cbs.set_cb == nullptr || cbs.set_texture == nullptr || cbs.draw == nullptr ||
        (in.has_tail_call && cbs.trail_tail_fn == nullptr)) {
        ++stats_.passthrough_init_fail;
        passthrough();
        return;
    }

    if (com_ctx_vtbl(in.d3d_ctx)->GetType(in.d3d_ctx) != d3d_const::kContextImmediate) {
        ++stats_.passthrough_deferred_ctx;
        passthrough();
        return;
    }

    if (g_rv2_trail_hook != nullptr && !cfg_.verify_mode && !cfg_.seg_verify_enabled) {
        if (g_rv2_trail_hook(in, cbs)) {
            ++stats_.frames_processed;
            return;
        }
    }

    stats_.last_stage = static_cast<uint32_t>(TrailStage::EnsureBuffers);
    if (!ensure_buffers_ready(in.d3d_dev, in.d3d_ctx)) {
        ++stats_.passthrough_init_fail;
        passthrough();
        return;
    }

    stats_.last_stage = static_cast<uint32_t>(TrailStage::MapInitial);
    TrailVertex* mapped_verts = nullptr;
    if (!map_discard_vb(in.d3d_ctx, &mapped_verts)) {
        // Nothing drawn yet: safe to fall back completely to original RenderShipTrails
        passthrough();
        return;
    }

    ++stats_.frames_processed;
    powf_cache_.clear();
    spans_.clear();

    // Bind the exact 4 trail pipeline states + TRIANGLESTRIP topology once (matching 0x010833d9..0x01083414)
    void* const* state_ptrs = static_cast<void* const*>(in.state_block);
    stats_.last_stage = static_cast<uint32_t>(TrailStage::BindState0);
    cbs.bind_state0(in.gfx_ctx, state_ptrs[3]);
    stats_.last_stage = static_cast<uint32_t>(TrailStage::BindState1);
    cbs.bind_state1(in.gfx_ctx, state_ptrs[2]);
    stats_.last_stage = static_cast<uint32_t>(TrailStage::BindState2);
    cbs.bind_state2(in.gfx_ctx, state_ptrs[1]);
    stats_.last_stage = static_cast<uint32_t>(TrailStage::BindState3);
    cbs.bind_state3(in.gfx_ctx, state_ptrs[0]);
    stats_.last_stage = static_cast<uint32_t>(TrailStage::SetPrimTopo);
    cbs.set_prim_topo(in.gfx_ctx, static_cast<int32_t>(d3d_const::kTrailTopologyIdx));

    // Save previous IA slot-0 VB binding and SGfxContext default vertex count
    stats_.last_stage = static_cast<uint32_t>(TrailStage::IaGetPrevVb);
    void*    prev_vb         = nullptr;
    uint32_t prev_stride     = 0u;
    uint32_t prev_offset     = 0u;
    uint32_t prev_ctx_vertex_count = read_gfx_default_vertex_count(in.gfx_ctx);
    com_ctx_vtbl(in.d3d_ctx)->IAGetVertexBuffers(in.d3d_ctx, 0u, 1u, &prev_vb, &prev_stride, &prev_offset);

    const uint32_t viewed_handle = resolve_viewed_gal_handle(in.idler, in.gal_obj_pool, in.null_gal_obj);
    uint32_t chunk_verts = 0u;
    bool vb_mapped = true;
    bool midbatch_fallback = false;
    const auto lost_at_start = stats_.passthrough_device_lost;
    auto stop_after_device_loss = [&]() noexcept {
        if (stats_.passthrough_device_lost == lost_at_start) return false;
        // Map reported a removed context. Only CPU cache and the retained COM
        // reference need cleanup. Never draw the previous chunk a second time.
        write_gfx_default_vertex_count(in.gfx_ctx, prev_ctx_vertex_count);
        com_safe_release(prev_vb);
        return true;
    };

    auto process_one_trail = [&](void* trail) noexcept {
        if (trail == nullptr) {
            return;
        }
        const int32_t head = read_trail_head(trail);
        const int32_t tail = read_trail_tail(trail);
        const uint32_t diff = static_cast<uint32_t>(head) - static_cast<uint32_t>(tail);
        if (diff <= 2) {
            ++stats_.trails_skipped_short;
            return;
        }
        if (read_trail_sys_handle(trail) != viewed_handle) {
            ++stats_.trails_skipped_sys;
            return;
        }

        // Check abnormal node count or context mismatch -> flush chunk and run vanilla single trail
        bool ctx_match = true;
        if (cbs.gfx_get_ctx != nullptr) {
            void* owner = read_trail_ctx_owner(trail);
            void* owner_mdev = owner != nullptr ? read_owner_master_dev(owner) : nullptr;
            void* trail_gfx_ctx = owner_mdev != nullptr ? cbs.gfx_get_ctx(owner_mdev) : nullptr;
            ctx_match = (trail_gfx_ctx == in.gfx_ctx);
        }
        const bool abnormal_nodes = (static_cast<uint32_t>(diff) > d3d_const::kTrailMaxNodesFast);
        if (abnormal_nodes || !ctx_match || midbatch_fallback) {
            if (midbatch_fallback) {
                ++stats_.fallback_trails_midbatch_map;
            } else if (abnormal_nodes) {
                ++stats_.fallback_trails_overflow;
            } else {
                ++stats_.fallback_trails_ctx_mismatch;
            }
            if (vb_mapped || !spans_.empty()) {
                flush_chunk(in, cbs, vb_mapped, prev_vb, prev_stride, prev_offset, prev_ctx_vertex_count);
                vb_mapped = false;
                chunk_verts = 0u;
            }
            // Restore prior slot 0 before vanilla trail render
            com_ctx_vtbl(in.d3d_ctx)->IASetVertexBuffers(in.d3d_ctx, 0u, 1u, &prev_vb, &prev_stride, &prev_offset);
            write_gfx_default_vertex_count(in.gfx_ctx, prev_ctx_vertex_count);
            if (cbs.orig_trail_render != nullptr) {
                cbs.orig_trail_render(trail, in.cam);
            }
            if (!midbatch_fallback && ensure_buffers_ready(in.d3d_dev, in.d3d_ctx)) {
                if (map_discard_vb(in.d3d_ctx, &mapped_verts)) {
                    vb_mapped = true;
                } else {
                    midbatch_fallback = true;
                }
            }
            return;
        }

        const uint8_t variant = read_trail_variant(trail);
        const float base_w = (variant != 0u) ? in.base_width1 : in.base_width0;

        // Optional exact conservative 4-plane world-space frustum rejection (MTS_OPT_TRAIL_FRUSTUM_CULL)
        if (cfg_.frustum_cull_enabled && in.cam != nullptr) {
            const float* planes = read_cam_frustum_planes(in.cam);
            int32_t cull_plane = -1;
            if (trail_is_frustum_culled(trail, base_w, planes, &cull_plane)) {
                if (cfg_.seg_verify_enabled && cull_plane >= 0) {
                    TrailVertex chk[d3d_const::kTrailMaxVertsPerObj];
                    const uint32_t nchk = build_trail_vertices(trail, base_w, chk, d3d_const::kTrailMaxVertsPerObj);
                    const float nx = planes[cull_plane * 4 + 0];
                    const float ny = planes[cull_plane * 4 + 1];
                    const float nz = planes[cull_plane * 4 + 2];
                    const float d  = planes[cull_plane * 4 + 3];
                    for (uint32_t vi = 0u; vi < nchk; ++vi) {
                        const float dist = nx * chk[vi].x + ny * chk[vi].y + nz * chk[vi].z + d;
                        if (!(dist > 0.0f)) {
                            ++stats_.seg_cull_false_positives;
                            record_verify_mismatch("trail cull false positive plane=%d vert=%u dist=%f",
                                                   cull_plane, vi, dist);
                            break;
                        }
                    }
                }
                ++stats_.seg_trails_culled;
                return;
            }
        }

        float cur_rgba[4]{};
        read_trail_rgba(trail, cur_rgba);
        uint32_t cur_rgba_bits[4]{};
        std::memcpy(cur_rgba_bits, cur_rgba, sizeof(cur_rgba_bits));

        const uint32_t needed_verts = 2u * static_cast<uint32_t>(diff) + 2u;
        bool can_merge = false;
        if (cfg_.seg_submit_enabled && has_prev_span_last_ && !spans_.empty()) {
            const TrailSpan& prev_s = spans_.back();
            can_merge = (prev_s.variant == variant) &&
                        (std::memcmp(prev_s.rgba_bits, cur_rgba_bits, sizeof(cur_rgba_bits)) == 0) &&
                        (prev_s.start_vert + prev_s.vert_count == chunk_verts) &&
                        (chunk_verts + 2u + needed_verts <= vb_capacity_verts_);
        }

        const uint32_t reserve_verts = can_merge ? (2u + needed_verts) : needed_verts;
        if (chunk_verts + reserve_verts > vb_capacity_verts_) {
            flush_chunk(in, cbs, vb_mapped, prev_vb, prev_stride, prev_offset, prev_ctx_vertex_count);
            vb_mapped = false;
            chunk_verts = 0u;
            can_merge = false;
            if (!map_discard_vb(in.d3d_ctx, &mapped_verts)) {
                midbatch_fallback = true;
                ++stats_.fallback_trails_midbatch_map;
                if (stats_.passthrough_device_lost != lost_at_start) return;
                com_ctx_vtbl(in.d3d_ctx)->IASetVertexBuffers(in.d3d_ctx, 0u, 1u, &prev_vb, &prev_stride, &prev_offset);
                write_gfx_default_vertex_count(in.gfx_ctx, prev_ctx_vertex_count);
                if (cbs.orig_trail_render != nullptr) {
                    cbs.orig_trail_render(trail, in.cam);
                }
                return;
            }
            vb_mapped = true;
        }

        const uint32_t write_at = can_merge ? (chunk_verts + 2u) : chunk_verts;
        TrailVertex cur_first{};
        TrailVertex cur_last{};
        const uint32_t written = build_trail_vertices(
            trail, base_w,
            mapped_verts + write_at,
            vb_capacity_verts_ - write_at,
            &cur_first, &cur_last);
        if (written == 0u) {
            ++stats_.trails_skipped_short;
            return;
        }

        if (can_merge) {
            // Write 2 strictly degenerate connector vertices using stack-cached endpoints (zero WC reads).
            mapped_verts[chunk_verts]      = prev_span_last_;
            mapped_verts[chunk_verts + 1u] = cur_first;
            if (cfg_.verify_mode && chunk_verts + 2u + written <= verify_cpu_verts_.size()) {
                verify_cpu_verts_[chunk_verts]      = prev_span_last_;
                verify_cpu_verts_[chunk_verts + 1u] = cur_first;
                const uint32_t ref_written = build_trail_vertices(
                    trail, base_w, verify_cpu_verts_.data() + chunk_verts + 2u,
                    static_cast<uint32_t>(verify_cpu_verts_.size()) - (chunk_verts + 2u));
                if (ref_written != written) {
                    record_verify_mismatch("vertex count mismatch: %u vs %u", written, ref_written);
                }
            }
            TrailSpan& prev_s = spans_.back();
            prev_s.vert_count   += 2u + written;
            prev_s.trails_count += 1u;
            chunk_verts         += 2u + written;
            ++stats_.seg_trails_merged;
            stats_.seg_degen_verts_inserted += 2u;
        } else {
            if (cfg_.verify_mode && chunk_verts + written <= verify_cpu_verts_.size()) {
                const uint32_t ref_written = build_trail_vertices(
                    trail, base_w, verify_cpu_verts_.data() + chunk_verts,
                    static_cast<uint32_t>(verify_cpu_verts_.size()) - chunk_verts);
                if (ref_written != written) {
                    record_verify_mismatch("vertex count mismatch: %u vs %u", written, ref_written);
                }
            }

            TrailSpan span{};
            span.start_vert   = chunk_verts;
            span.vert_count   = written;
            std::memcpy(span.rgba, cur_rgba, sizeof(cur_rgba));
            std::memcpy(span.rgba_bits, cur_rgba_bits, sizeof(cur_rgba_bits));
            span.variant      = variant;
            span.trails_count = 1u;
            spans_.push_back(span);
            chunk_verts += written;
        }

        prev_span_last_     = cur_last;
        has_prev_span_last_ = true;
        ++stats_.trails_packed;
        stats_.verts_packed += written;
        stats_.bytes_packed += static_cast<uint64_t>(written) * d3d_const::kTrailVertexSize;
    };

    // Loop 1: Active + dissolving ship trails (exact order matching 0x0108341a..0x0108346e)
    stats_.last_stage = static_cast<uint32_t>(TrailStage::LoopActive);
    if (active_count > 0) {
        auto* ships_base  = static_cast<uint8_t*>(read_mgr_ships(mgr));
        auto* trails_base = static_cast<uint8_t*>(read_mgr_trails(mgr));
        if (ships_base != nullptr && trails_base != nullptr) {
            for (int32_t i = 0; i < active_count; ++i) {
                stats_.last_active_idx = static_cast<uint32_t>(i);
                ++stats_.trails_seen_active;
                void* ship_gfx = ships_base + static_cast<size_t>(i) * d3d_const::kShipGfxElemBytes;
                void* entity   = call_ship_gfx_get_entity(ship_gfx, cbs.ship_gfx_get_entity);
                if (entity == nullptr || read_entity_visible(entity) == 0u) {
                    ++stats_.trails_skipped_hidden;
                    continue;
                }
                void* trail = trails_base + static_cast<size_t>(i) * d3d_const::kTrailElemBytes;
                process_one_trail(trail);
                if (stop_after_device_loss()) return;
            }
        }
    }

    // Loop 2: Dying entity-less trails (exact order matching 0x01083470..0x010834aa)
    stats_.last_stage = static_cast<uint32_t>(TrailStage::LoopDying);
    if (dying_count > 0) {
        auto* dying_base = static_cast<uint8_t*>(read_mgr_dying_trails(mgr));
        if (dying_base != nullptr) {
            for (int32_t j = 0; j < dying_count; ++j) {
                stats_.last_dying_idx = static_cast<uint32_t>(j);
                ++stats_.trails_seen_dying;
                void* trail = dying_base + static_cast<size_t>(j) * d3d_const::kTrailElemBytes;
                process_one_trail(trail);
                if (stop_after_device_loss()) return;
            }
        }
    }

    if (vb_mapped || !spans_.empty()) {
        flush_chunk(in, cbs, vb_mapped, prev_vb, prev_stride, prev_offset, prev_ctx_vertex_count);
        vb_mapped = false;
    }

    // Restore prior IA slot-0 VB binding and SGfxContext default vertex count with exact Release balance
    stats_.last_stage = static_cast<uint32_t>(TrailStage::RestorePrevVb);
    com_ctx_vtbl(in.d3d_ctx)->IASetVertexBuffers(in.d3d_ctx, 0u, 1u, &prev_vb, &prev_stride, &prev_offset);
    write_gfx_default_vertex_count(in.gfx_ctx, prev_ctx_vertex_count);
    com_safe_release(prev_vb);

    // Execute exact RenderShipTrails tail call (0x00fce260) without mutating CShipGraphicsManager
    if (in.has_tail_call && cbs.trail_tail_fn != nullptr) {
        stats_.last_stage = static_cast<uint32_t>(TrailStage::TailCall);
        cbs.trail_tail_fn(read_gmap_tail_obj(in.graphical_map), in.tail_arg1, in.tail_param_f32);
    }

    stats_.last_stage = static_cast<uint32_t>(TrailStage::Done);
}

void TrailVbCore::shutdown(bool process_terminating) noexcept {
    enabled_flag_.store(false, std::memory_order_release);
    release_com_resources(!process_terminating);
    if (!process_terminating) {
        std::vector<TrailSpan>().swap(spans_);
        std::vector<TrailCbSlicePlan>().swap(cb_plans_);
        std::vector<TrailVertex>().swap(verify_cpu_verts_);
    }
}

TrailVbStats TrailVbCore::stats() const noexcept {
    TrailVbStats snap = stats_;
    snap.enabled                 = enabled_flag_.load(std::memory_order_acquire);
    snap.circuit_breaker_tripped = circuit_breaker_flag_.load(std::memory_order_acquire);
    snap.bound_main_tid          = main_tid_.load(std::memory_order_acquire);
    snap.passthrough_off_thread  = atomic_passthrough_off_thread_.load(std::memory_order_relaxed);
    return snap;
}

void set_trail_vb_rv2_fx_hook(FnTrailRv2Batched fn) noexcept {
    g_rv2_trail_hook = fn;
}

// ============================================================================
// Standard Pluggable Module Lifecycle API
// ============================================================================

OptModuleResult init_opt_trail_vb(const MtContext& ctx) noexcept {
    OptModuleResult res{};
    res.name = "trail_vb";

    g_rt.exe_base     = ctx.exe_base;
    g_rt.log_fn       = ctx.log_fn;
    g_rt.installed    = false;
    g_rt.hooks_ok     = 0u;
    g_rt.hooks_failed = 0u;

    const bool requested = mts::mts_env_bool(L"MTS_OPT_TRAIL_VB", false);
    if (!requested) {
        res.enabled = false;
        std::snprintf(res.summary, sizeof(res.summary), "disabled (MTS_OPT_TRAIL_VB=0)");
        return res;
    }

    // Strict PE header target gate: v4.6.2 (9281) only
    if (ctx.exe_base == 0u) {
        res.enabled = false;
        std::snprintf(res.summary, sizeof(res.summary), "passthrough (null exe_base)");
        return res;
    }
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(ctx.exe_base);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) {
        res.enabled = false;
        std::snprintf(res.summary, sizeof(res.summary), "passthrough (invalid DOS header)");
        return res;
    }
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(ctx.exe_base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE ||
        nt->FileHeader.TimeDateStamp != v462_rva::kExpectedTimeDateStamp ||
        nt->OptionalHeader.SizeOfImage != v462_rva::kExpectedSizeOfImage) {
        res.enabled = false;
        std::snprintf(res.summary, sizeof(res.summary),
                      "passthrough (unsupported target ts=0x%08x soi=0x%08x; v4.6.2 only)",
                      nt->FileHeader.TimeDateStamp, nt->OptionalHeader.SizeOfImage);
        return res;
    }

    res.enabled = true;

    // Verify read-only callee signatures before installing our single detour
    if (!verify_sig12(ctx.exe_base + v462_rva::kTrailRender, v462_rva::kSigTrailRender) ||
        !verify_sig12(ctx.exe_base + v462_rva::kTrailTailFn, v462_rva::kSigTrailTailFn)) {
        res.installed    = false;
        res.hooks_failed = 1u;
        g_rt.hooks_failed = 1u;
        std::snprintf(res.summary, sizeof(res.summary), "fallback (read-only callee sig mismatch)");
        return res;
    }

    g_rt.orig_trail_render = reinterpret_cast<FnTrailRender>(ctx.exe_base + v462_rva::kTrailRender);
    g_rt.tail_fn           = reinterpret_cast<FnTrailTail>(ctx.exe_base + v462_rva::kTrailTailFn);

    // Install single detour on CGraphicalMap::RenderShipTrails (0x01083330)
    void* orig_fn = nullptr;
    const HookTxMark tx = mts::mts_hook_tx_begin();
    const bool ok = mts::mts_install_detour(
        "TrailVb_RenderShipTrails",
        ctx.exe_base + v462_rva::kRenderShipTrails,
        reinterpret_cast<void*>(&hk_render_ship_trails),
        &orig_fn,
        v462_rva::kSigRenderShipTrails,
        12u);
    if (!ok || orig_fn == nullptr) {
        mts::mts_hook_tx_rollback(tx);
        res.installed     = false;
        res.hooks_failed  = 1u;
        g_rt.hooks_failed = 1u;
        std::snprintf(res.summary, sizeof(res.summary), "failed to detour 0x%08x",
                      v462_rva::kRenderShipTrails);
        return res;
    }

    g_rt.orig_render_trails = reinterpret_cast<FnRenderShipTrails>(orig_fn);
    g_rt.installed          = true;
    g_rt.hooks_ok           = 1u;

    const int32_t vb_mb = std::clamp<int32_t>(mts::mts_env_int(L"MTS_TRAIL_VB_MB", 8), 1, 64);
    const bool verify_mode = mts::mts_env_bool(L"MTS_OPT_TRAIL_VB_VERIFY", false);
    const int32_t verify_stride = std::clamp<int32_t>(mts::mts_env_int(L"MTS_TRAIL_VB_VERIFY_STRIDE", 256), 1, 65536);

    // Independent default-OFF Stage D switches
    const bool seg_submit_req = mts::mts_env_bool(L"MTS_OPT_TRAIL_SEG_SUBMIT", false);
    const bool seg_verify_req = mts::mts_env_bool(L"MTS_OPT_TRAIL_SEG_VERIFY", false);
    const bool frustum_cull_req = mts::mts_env_bool(L"MTS_OPT_TRAIL_FRUSTUM_CULL", false);
    const int32_t cb_mb = std::clamp<int32_t>(
        mts::mts_env_int(L"MTS_OPT_TRAIL_CB_RING_MB", static_cast<int32_t>(d3d_const::kDefaultCbRingMB)),
        static_cast<int32_t>(d3d_const::kMinCbRingMB),
        static_cast<int32_t>(d3d_const::kMaxCbRingMB));

    g_rt.ensure_ctx_ready = nullptr;
    const bool ensure_ok = verify_sig12(ctx.exe_base + v462_rva::kGfxEnsureCtxReady, v462_rva::kSigEnsureCtxReady);
    if (seg_submit_req && ensure_ok) {
        g_rt.ensure_ctx_ready = reinterpret_cast<FnGfxEnsureCtxReady>(ctx.exe_base + v462_rva::kGfxEnsureCtxReady);
    }

    TrailVbConfig cfg{};
    cfg.enabled                    = true;
    cfg.verify_mode                = verify_mode;
    cfg.vb_capacity_bytes          = static_cast<uint32_t>(vb_mb) * 1024u * 1024u;
    cfg.verify_gpu_readback_stride = static_cast<uint32_t>(verify_stride);
    cfg.seg_submit_enabled         = seg_submit_req && ensure_ok;
    cfg.seg_verify_enabled         = seg_verify_req && (cfg.seg_submit_enabled || frustum_cull_req);
    cfg.frustum_cull_enabled       = frustum_cull_req;
    cfg.cb_ring_capacity_bytes     = static_cast<uint32_t>(cb_mb) * 1024u * 1024u;

    // Do NOT cache DX11 .data dispatch slots during DllMain: at DllMain time those
    // slots still hold pre-DX11 static PE OpenGL/dummy stubs (e.g. 0x01eacb80).
    // All dispatch callbacks are resolved live on every RenderShipTrails invocation.
    TrailVbCallbacks cbs{};
    cbs.orig_render_ship_trails = g_rt.orig_render_trails;
    cbs.orig_trail_render       = g_rt.orig_trail_render;
    cbs.trail_tail_fn           = g_rt.tail_fn;
    cbs.ensure_ctx_ready        = g_rt.ensure_ctx_ready;

    // Note: pass 0 for main_tid so authoritative first RenderShipTrails call binds render thread ID
    g_rt.core.configure(cfg, cbs, 0u);

    res.installed = true;
    res.hooks_ok  = 1u;
    std::snprintf(res.summary, sizeof(res.summary),
                  "active (v4.6.2 E1 single-VB %d MiB, verify=%d, stride=%d, seg=%d cb=%dMiB cull=%d segv=%d)",
                  vb_mb, verify_mode ? 1 : 0, verify_stride,
                  cfg.seg_submit_enabled ? 1 : 0, cb_mb,
                  cfg.frustum_cull_enabled ? 1 : 0,
                  cfg.seg_verify_enabled ? 1 : 0);
    return res;
}

void shutdown_opt_trail_vb(bool process_terminating) noexcept {
    g_rt.core.shutdown(process_terminating);
    g_rt.installed = false;
}

TrailVbStats get_opt_trail_vb_stats() noexcept {
    TrailVbStats s = g_rt.core.stats();
    s.installed      = g_rt.installed;
    s.target_version = g_rt.installed ? 462u : 0u;
    s.hooks_ok       = g_rt.hooks_ok;
    s.hooks_failed   = g_rt.hooks_failed;
    return s;
}

void append_opt_trail_vb_json(char* buf, size_t buf_cap, size_t* pos) noexcept {
    const TrailVbStats s = get_opt_trail_vb_stats();
    mts::mts_json_appendf(
        buf, buf_cap, pos,
        "{\"enabled\": %s, \"installed\": %s, \"verify_mode\": %s, "
        "\"circuit_breaker_tripped\": %s, \"target_version\": %u, "
        "\"hooks_ok\": %u, \"hooks_failed\": %u, "
        "\"vb_capacity_bytes\": %u, \"vb_capacity_verts\": %u, "
        "\"vbs_created\": %llu, \"device_recreations\": %llu, "
        "\"frames_processed\": %llu, \"frames_passthrough\": %llu, "
        "\"trails_seen_active\": %llu, \"trails_seen_dying\": %llu, "
        "\"trails_skipped_short\": %llu, \"trails_skipped_sys\": %llu, "
        "\"trails_skipped_hidden\": %llu, \"trails_packed\": %llu, "
        "\"trails_drawn\": %llu, \"verts_packed\": %llu, \"bytes_packed\": %llu, "
        "\"chunks_flushed\": %llu, \"map_discard_cnt\": %llu, "
        "\"map_discard_failures\": %llu, \"ia_bind_cnt\": %llu, "
        "\"fallback_trails_overflow\": %llu, \"fallback_trails_ctx_mismatch\": %llu, "
        "\"fallback_trails_midbatch_map\": %llu, "
        "\"powf_cache_hits\": %llu, \"powf_cache_misses\": %llu, "
        "\"last_stage\": %u, \"last_stage_name\": \"%s\", "
        "\"last_bad_dispatch_slot\": \"0x%08x\", "
        "\"last_active_idx\": %u, \"last_dying_idx\": %u, \"last_draw_idx\": %u, "
        "\"live_dispatch_resolves\": %llu, \"stale_dispatch_rejects\": %llu, "
        "\"passthrough_disabled\": %llu, \"passthrough_off_thread\": %llu, "
        "\"passthrough_dispatch_mismatch\": %llu, \"passthrough_deferred_ctx\": %llu, "
        "\"passthrough_device_lost\": %llu, \"passthrough_empty\": %llu, "
        "\"passthrough_init_fail\": %llu, \"passthrough_null_input\": %llu, "
        "\"verify_trails_checked\": %llu, \"verify_verts_checked\": %llu, "
        "\"verify_gpu_readbacks\": %llu, \"verify_powf_checks\": %llu, "
        "\"verify_ia_slot_checks\": %llu, \"verify_mismatches\": %llu, "
        "\"first_mismatch_reason\": \"%s\", "
        "\"seg_submit_enabled\": %s, \"seg_verify_enabled\": %s, \"frustum_cull_enabled\": %s, "
        "\"cb_ring_capacity_bytes\": %u, "
        "\"seg_cb_map_discard\": %llu, \"seg_cb_unmap\": %llu, \"seg_cb_subsegments\": %llu, "
        "\"seg_cb_slices_written\": %llu, \"seg_cb_slices_reused\": %llu, "
        "\"seg_cb_binds\": %llu, \"seg_cb_binds_skipped\": %llu, "
        "\"seg_tex_binds\": %llu, \"seg_tex_binds_skipped\": %llu, "
        "\"seg_direct_draws\": %llu, \"seg_trails_merged\": %llu, \"seg_degen_verts_inserted\": %llu, "
        "\"seg_trails_culled\": %llu, \"seg_cull_false_positives\": %llu, "
        "\"seg_fb_no_cb_offsetting\": %llu, \"seg_fb_cb_create_failed\": %llu, \"seg_fb_cb_map_failed\": %llu, "
        "\"seg_verify_ok\": %llu, \"seg_verify_mismatch\": %llu}",
        s.enabled ? "true" : "false",
        s.installed ? "true" : "false",
        s.verify_mode ? "true" : "false",
        s.circuit_breaker_tripped ? "true" : "false",
        s.target_version,
        s.hooks_ok,
        s.hooks_failed,
        s.vb_capacity_bytes,
        s.vb_capacity_verts,
        static_cast<unsigned long long>(s.vbs_created),
        static_cast<unsigned long long>(s.device_recreations),
        static_cast<unsigned long long>(s.frames_processed),
        static_cast<unsigned long long>(s.frames_passthrough),
        static_cast<unsigned long long>(s.trails_seen_active),
        static_cast<unsigned long long>(s.trails_seen_dying),
        static_cast<unsigned long long>(s.trails_skipped_short),
        static_cast<unsigned long long>(s.trails_skipped_sys),
        static_cast<unsigned long long>(s.trails_skipped_hidden),
        static_cast<unsigned long long>(s.trails_packed),
        static_cast<unsigned long long>(s.trails_drawn),
        static_cast<unsigned long long>(s.verts_packed),
        static_cast<unsigned long long>(s.bytes_packed),
        static_cast<unsigned long long>(s.chunks_flushed),
        static_cast<unsigned long long>(s.map_discard_cnt),
        static_cast<unsigned long long>(s.map_discard_failures),
        static_cast<unsigned long long>(s.ia_bind_cnt),
        static_cast<unsigned long long>(s.fallback_trails_overflow),
        static_cast<unsigned long long>(s.fallback_trails_ctx_mismatch),
        static_cast<unsigned long long>(s.fallback_trails_midbatch_map),
        static_cast<unsigned long long>(s.powf_cache_hits),
        static_cast<unsigned long long>(s.powf_cache_misses),
        s.last_stage,
        trail_stage_name(static_cast<TrailStage>(s.last_stage)),
        s.last_bad_dispatch_slot,
        s.last_active_idx,
        s.last_dying_idx,
        s.last_draw_idx,
        static_cast<unsigned long long>(s.live_dispatch_resolves),
        static_cast<unsigned long long>(s.stale_dispatch_rejects),
        static_cast<unsigned long long>(s.passthrough_disabled),
        static_cast<unsigned long long>(s.passthrough_off_thread),
        static_cast<unsigned long long>(s.passthrough_dispatch_mismatch),
        static_cast<unsigned long long>(s.passthrough_deferred_ctx),
        static_cast<unsigned long long>(s.passthrough_device_lost),
        static_cast<unsigned long long>(s.passthrough_empty),
        static_cast<unsigned long long>(s.passthrough_init_fail),
        static_cast<unsigned long long>(s.passthrough_null_input),
        static_cast<unsigned long long>(s.verify_trails_checked),
        static_cast<unsigned long long>(s.verify_verts_checked),
        static_cast<unsigned long long>(s.verify_gpu_readbacks),
        static_cast<unsigned long long>(s.verify_powf_checks),
        static_cast<unsigned long long>(s.verify_ia_slot_checks),
        static_cast<unsigned long long>(s.verify_mismatches),
        s.first_mismatch_reason,
        s.seg_submit_enabled ? "true" : "false",
        s.seg_verify_enabled ? "true" : "false",
        s.frustum_cull_enabled ? "true" : "false",
        s.cb_ring_capacity_bytes,
        static_cast<unsigned long long>(s.seg_cb_map_discard),
        static_cast<unsigned long long>(s.seg_cb_unmap),
        static_cast<unsigned long long>(s.seg_cb_subsegments),
        static_cast<unsigned long long>(s.seg_cb_slices_written),
        static_cast<unsigned long long>(s.seg_cb_slices_reused),
        static_cast<unsigned long long>(s.seg_cb_binds),
        static_cast<unsigned long long>(s.seg_cb_binds_skipped),
        static_cast<unsigned long long>(s.seg_tex_binds),
        static_cast<unsigned long long>(s.seg_tex_binds_skipped),
        static_cast<unsigned long long>(s.seg_direct_draws),
        static_cast<unsigned long long>(s.seg_trails_merged),
        static_cast<unsigned long long>(s.seg_degen_verts_inserted),
        static_cast<unsigned long long>(s.seg_trails_culled),
        static_cast<unsigned long long>(s.seg_cull_false_positives),
        static_cast<unsigned long long>(s.seg_fb_no_cb_offsetting),
        static_cast<unsigned long long>(s.seg_fb_cb_create_failed),
        static_cast<unsigned long long>(s.seg_fb_cb_map_failed),
        static_cast<unsigned long long>(s.seg_verify_ok),
        static_cast<unsigned long long>(s.seg_verify_mismatch));
}

} // namespace mts::trail_vb
