#include "opt_mesh_pipeline.h"
#include "opt_mesh_instance.h"

#include <algorithm>
#include <atomic>
#include <cmath>
#include <cstdarg>
#include <cstdio>
#include <cstring>

#include "mts_sdk/units.h"
#include "win64_v462_9281/layouts.g.h"

namespace mts::mesh_pipe {

namespace {

using namespace mts::sdk::gen::win64_v462_9281;

// ============================================================================
// Pure COM Typed Vtable Dispatch Helpers (ZERO d3d11.lib / dxgi.lib / dxguid.lib)
// ============================================================================
inline const mts::mesh_cb::detail_com::ComUnknownVtbl* com_unk(void* p) noexcept {
    return *static_cast<const mts::mesh_cb::detail_com::ComUnknownVtbl* const*>(p);
}

inline const mts::mesh_cb::detail_com::ComDeviceVtbl* com_dev(void* p) noexcept {
    return *static_cast<const mts::mesh_cb::detail_com::ComDeviceVtbl* const*>(p);
}

inline const detail_com::ComMeshContextVtbl* com_ctx(void* p) noexcept {
    return *static_cast<const detail_com::ComMeshContextVtbl* const*>(p);
}

inline void com_safe_release(void*& obj) noexcept {
    if (obj != nullptr) {
        void* p = obj;
        obj = nullptr;
        com_unk(p)->Release(p);
    }
}

inline void com_bs_get_desc(void* d3d_bs, ComBlendDesc* out) noexcept {
    (*static_cast<const detail_com::ComBlendStateVtbl* const*>(d3d_bs))->GetDesc(d3d_bs, out);
}

inline void com_ds_get_desc(void* d3d_ds, ComDepthStencilDesc* out) noexcept {
    (*static_cast<const detail_com::ComDepthStencilStateVtbl* const*>(d3d_ds))->GetDesc(d3d_ds, out);
}

inline bool is_device_lost_hr(HRESULT hr) noexcept {
    return hr == d3d_const::kDxgiErrorDeviceRemoved ||
           hr == d3d_const::kDxgiErrorDeviceHung    ||
           hr == d3d_const::kDxgiErrorDeviceReset;
}

inline uint64_t mix64(uint64_t h, uint64_t v) noexcept {
    h ^= v + 0x9e3779b97f4a7c15ULL + (h << 6) + (h >> 2);
    return h;
}

inline uint64_t fnv1a_64(const void* data, size_t len) noexcept {
    const auto* p = static_cast<const uint8_t*>(data);
    uint64_t h = 14695981039346656037ULL;
    for (size_t i = 0; i < len; ++i) {
        h ^= static_cast<uint64_t>(p[i]);
        h *= 1099511628211ULL;
    }
    return h;
}

template <typename T>
inline void write_field(void* base, mts::sdk::ByteOffset off, T val) noexcept {
    static_assert(std::is_trivially_copyable_v<T>);
    std::memcpy(static_cast<uint8_t*>(base) + off.bytes(), &val, sizeof(T));
}

inline void* ptr_at(const void* base, mts::sdk::ByteOffset offset) noexcept {
    const std::uintptr_t v = mts::sdk::read_field<std::uintptr_t>(base, offset);
    return reinterpret_cast<void*>(v);
}

inline void* read_ptr_slot(const void* base, mts::sdk::ByteOffset base_off, size_t idx) noexcept {
    std::uintptr_t v = 0u;
    const auto* p = static_cast<const uint8_t*>(base);
    std::memcpy(&v, p + base_off.bytes() + idx * sizeof(void*), sizeof(v));
    return reinterpret_cast<void*>(v);
}

inline void write_ptr_slot(void* base, mts::sdk::ByteOffset base_off, size_t idx, void* ptr_val) noexcept {
    const auto v = reinterpret_cast<std::uintptr_t>(ptr_val);
    auto* p = static_cast<uint8_t*>(base);
    std::memcpy(p + base_off.bytes() + idx * sizeof(void*), &v, sizeof(v));
}

inline int32_t read_i32_slot(const void* base, mts::sdk::ByteOffset base_off, size_t idx) noexcept {
    int32_t v = 0;
    const auto* p = static_cast<const uint8_t*>(base);
    std::memcpy(&v, p + base_off.bytes() + idx * sizeof(int32_t), sizeof(v));
    return v;
}

inline const uint8_t* b1_tail_bytes(const mts::mesh_cb::PaddedB1Slice256& slice) noexcept {
    constexpr size_t kWorldMatrixBytes = 64u;
    return slice.payload + kWorldMatrixBytes;
}

inline void build_b1_slice(
    mts::mesh_cb::PaddedB1Slice256* out_slice,
    const void*                     world_64,
    const void*                     obj_vars_16,
    const void*                     custom_ptr,
    int32_t                         custom_len,
    uint32_t*                       out_stage_mask) noexcept
{
    struct B1PayloadLayout {
        uint8_t world[64];
        uint8_t obj_vars[16];
        uint8_t custom[d3d_const::kCustomB1MaxBytes];
    };
    static_assert(sizeof(B1PayloadLayout) == d3d_const::kMeshB1PayloadBytes);

    B1PayloadLayout tmp{};
    std::memcpy(tmp.world, world_64, sizeof(tmp.world));
    std::memcpy(tmp.obj_vars, obj_vars_16, sizeof(tmp.obj_vars));
    uint32_t sm = 2u;
    if (custom_ptr != nullptr) {
        if (custom_len > 0 && static_cast<size_t>(custom_len) <= sizeof(tmp.custom)) {
            std::memcpy(tmp.custom, custom_ptr, static_cast<size_t>(custom_len));
        }
        sm = 3u;
    } else {
        float fv[4]{};
        std::memcpy(fv, obj_vars_16, sizeof(fv));
        for (int c = 0; c < 4; ++c) {
            if (d3d_const::kStageMaskEps < std::fabs(fv[c])) {
                sm = 3u;
                break;
            }
        }
    }
    std::memcpy(out_slice->payload, &tmp, sizeof(tmp));
    *out_stage_mask = sm;
}

inline void* read_sgfx_d3d_ctx(const void* gfx_ctx) noexcept {
    return gfx_ctx ? ptr_at(gfx_ctx, SGfxContextLayout::kD3dDeviceContextOffset) : nullptr;
}

inline void read_cb_meta(const void* cb_obj, void** out_buf, int32_t* out_floats) noexcept {
    if (!cb_obj) {
        if (out_buf) *out_buf = nullptr;
        if (out_floats) *out_floats = 0;
        return;
    }
    if (out_buf) {
        *out_buf = ptr_at(cb_obj, SGfxConstantBufferLayout::kCurrentBufOffset);
    }
    if (out_floats) {
        *out_floats = mts::sdk::read_field<int32_t>(cb_obj, SGfxConstantBufferLayout::kNumFloatsOffset);
    }
}

inline bool is_valid_opaque_depth_func(uint32_t fn) noexcept {
    return fn == d3d_const::kCmpLess ||
           fn == d3d_const::kCmpLessEqual ||
           fn == d3d_const::kCmpGreater ||
           fn == d3d_const::kCmpGreaterEqual;
}

inline void* resolve_tex_fast_readonly(const void* tex_mgr, int32_t tex_id) noexcept {
    if (tex_mgr == nullptr || tex_id < 0) {
        return nullptr;
    }
    const int32_t count = mts::sdk::read_field<int32_t>(tex_mgr, SGfxTextureManagerLayout::kCountOffset);
    if (tex_id >= count) {
        return nullptr;
    }
    const auto* entries = static_cast<const uint8_t*>(ptr_at(tex_mgr, SGfxTextureManagerLayout::kEntriesOffset));
    if (entries == nullptr) {
        return nullptr;
    }
    const uint8_t* entry = entries + static_cast<size_t>(tex_id) * SGfxTextureEntryLayout::kKnownExactSize;
    void* gfx_tex = ptr_at(entry, SGfxTextureEntryLayout::kGfxTexOffset);
    const uint8_t loaded = mts::sdk::read_field<uint8_t>(entry, SGfxTextureEntryLayout::kLoadedFlagOffset);
    if (gfx_tex == nullptr && loaded == 0u) {
        return nullptr; // unresolved — defer to vanilla loader without taking lock
    }
    return gfx_tex;
}

inline void* resolve_tex_redirect(void* gfx_tex) noexcept {
    if (gfx_tex == nullptr) {
        return nullptr;
    }
    void* redir = ptr_at(gfx_tex, SGfxTextureObjectLayout::kRedirectTexOffset);
    return (redir != nullptr) ? redir : gfx_tex;
}

inline void sync_sgfx_state_caches(
    void*    gfx_ctx,
    uint32_t slot_kind,
    uint32_t slot_idx,
    void*    ptr_val,
    uint32_t u32_val) noexcept
{
    switch (slot_kind) {
        case 0u:
            write_field<std::uintptr_t>(
                gfx_ctx, SGfxContextLayout::kCurrentShaderProgOffset, reinterpret_cast<std::uintptr_t>(ptr_val));
            break;
        case 1u:
            write_field<std::uintptr_t>(
                gfx_ctx, SGfxContextLayout::kCurrentBlendStateOffset, reinterpret_cast<std::uintptr_t>(ptr_val));
            break;
        case 2u:
            write_field<std::uintptr_t>(
                gfx_ctx, SGfxContextLayout::kCurrentDepthStencilStateOffset, reinterpret_cast<std::uintptr_t>(ptr_val));
            break;
        case 3u:
            write_field<std::uintptr_t>(
                gfx_ctx, SGfxContextLayout::kCurrentRasterizerStateOffset, reinterpret_cast<std::uintptr_t>(ptr_val));
            break;
        case 4u:
            write_ptr_slot(gfx_ctx, SGfxContextLayout::kPsSrvCacheBaseOffset, slot_idx, ptr_val);
            break;
        case 5u:
            write_ptr_slot(gfx_ctx, SGfxContextLayout::kPsSamplerCacheBaseOffset, slot_idx, ptr_val);
            break;
        case 6u:
            write_field<uint32_t>(gfx_ctx, SGfxContextLayout::kDefaultVertexCountOffset, u32_val);
            break;
        case 7u:
            write_field<uint32_t>(gfx_ctx, SGfxContextLayout::kDefaultIndexCountOffset, u32_val);
            break;
        case 8u:
            write_field<uint32_t>(gfx_ctx, SGfxContextLayout::kCurrentTopologyOffset, u32_val);
            break;
        case 9u:
            write_ptr_slot(gfx_ctx, SGfxContextLayout::kVsSrvCacheBaseOffset, slot_idx, ptr_val);
            break;
        case 10u:
            write_ptr_slot(gfx_ctx, SGfxContextLayout::kVsSamplerCacheBaseOffset, slot_idx, ptr_val);
            break;
        default:
            break;
    }
}

inline const void* select_effect_ptr(
    const void* effect_mgr,
    const void* default_effect,
    int32_t     effect_idx) noexcept
{
    if (effect_idx >= 0 && effect_mgr != nullptr) {
        const auto* base = static_cast<const uint8_t*>(effect_mgr);
        const size_t start = SGfxEffectManagerLayout::kEffectTableStartOffset.bytes();
        return base + start + static_cast<size_t>(effect_idx) * CPdxMeshEffectLayout::kKnownExactSize;
    }
    return default_effect;
}

inline void* load_slot_ptr(uintptr_t exe_base, uint32_t slot_rva) noexcept {
    auto* slot = reinterpret_cast<void**>(exe_base + slot_rva);
    return std::atomic_ref<void*>(*slot).load(std::memory_order_acquire);
}

inline bool verify_dx11_dispatch_table(uintptr_t exe_base, void* allowed_dyn_cb_set_cb) noexcept {
    auto eq = [&](uint32_t slot_rva, uint32_t fn_rva) noexcept -> bool {
        return load_slot_ptr(exe_base, slot_rva) == reinterpret_cast<void*>(exe_base + fn_rva);
    };
    if (!eq(v462_rva::kSlotGetMasterDev,    v462_rva::kFnGetMasterDevDX11))    return false;
    if (!eq(v462_rva::kSlotGetGfxCtx,       v462_rva::kFnGetGfxCtxDX11))       return false;
    if (!eq(v462_rva::kSlotSetBlendState,   v462_rva::kFnSetBlendStateDX11))   return false;
    if (!eq(v462_rva::kSlotSetDepthStencil, v462_rva::kFnSetDepthStencilDX11)) return false;
    if (!eq(v462_rva::kSlotSetRasterizer,   v462_rva::kFnSetRasterizerDX11))   return false;
    if (!eq(v462_rva::kSlotSetShaderProg,   v462_rva::kFnSetShaderProgDX11))   return false;
    if (!eq(v462_rva::kSlotSetSRV,          v462_rva::kFnSetSRVDX11))          return false;
    if (!eq(v462_rva::kSlotSetVB,           v462_rva::kFnSetVBDX11))           return false;
    if (!eq(v462_rva::kSlotSetIB,           v462_rva::kFnSetIBDX11))           return false;
    if (!eq(v462_rva::kSlotSetTopo,         v462_rva::kFnSetTopoDX11))         return false;
    if (!eq(v462_rva::kSlotUpdateCB,        v462_rva::kFnUpdateCBDX11))        return false;
    if (!eq(v462_rva::kSlotDrawIndexed,     v462_rva::kFnDrawIndexedDX11))     return false;
    if (!eq(v462_rva::kSlotDrawIdxInst,     v462_rva::kFnDrawIdxInstDX11))     return false;

    void* const set_cb_cur = load_slot_ptr(exe_base, v462_rva::kSlotSetCB);
    if (set_cb_cur != reinterpret_cast<void*>(exe_base + v462_rva::kFnSetCBDX11) &&
        (allowed_dyn_cb_set_cb == nullptr || set_cb_cur != allowed_dyn_cb_set_cb)) {
        return false;
    }
    return true;
}

inline MeshPipelineMode effective_mode_for(MeshPipelineMode req, bool allow_reorder) noexcept {
    if (!allow_reorder) {
        return MeshPipelineMode::InOrder;
    }
    return req;
}

inline const char* mode_name(MeshPipelineMode m) noexcept {
    switch (m) {
        case MeshPipelineMode::InOrder:   return "inorder";
        case MeshPipelineMode::Window64:  return "window64";
        case MeshPipelineMode::Segmented: return "segmented";
        case MeshPipelineMode::Channel:   return "channel";
    }
    return "unknown";
}

inline bool parse_mode_env(MeshPipelineMode* out) noexcept {
    wchar_t wbuf[64]{};
    const DWORD n = GetEnvironmentVariableW(L"MTS_OPT_MESH_PIPELINE_MODE", wbuf, 64u);
    if (n == 0u || n >= 64u) {
        *out = MeshPipelineMode::InOrder;
        return true;
    }
    if (_wcsicmp(wbuf, L"inorder") == 0 || _wcsicmp(wbuf, L"d1a") == 0) {
        *out = MeshPipelineMode::InOrder;
        return true;
    }
    if (_wcsicmp(wbuf, L"window64") == 0 || _wcsicmp(wbuf, L"w64") == 0 || _wcsicmp(wbuf, L"d2a_w64") == 0) {
        *out = MeshPipelineMode::Window64;
        return true;
    }
    if (_wcsicmp(wbuf, L"segmented") == 0 || _wcsicmp(wbuf, L"seg") == 0 || _wcsicmp(wbuf, L"d2a_seg") == 0) {
        *out = MeshPipelineMode::Segmented;
        return true;
    }
    if (_wcsicmp(wbuf, L"channel") == 0 || _wcsicmp(wbuf, L"d3a") == 0) {
        *out = MeshPipelineMode::Channel;
        return true;
    }
    *out = MeshPipelineMode::InOrder;
    return false;
}

inline uint32_t next_pow2(uint32_t v) noexcept {
    if (v <= 16u) return 16u;
    --v;
    v |= v >> 1;
    v |= v >> 2;
    v |= v >> 4;
    v |= v >> 8;
    v |= v >> 16;
    return v + 1u;
}

} // namespace

// ============================================================================
// MeshPipelineCore Implementation
// ============================================================================

void MeshPipelineCore::configure(const MeshPipelineConfig& cfg, const MeshPipelineCallbacks& cbs) noexcept {
    release_com_resources(true);
    cfg_                        = cfg;
    cbs_                        = cbs;
    stats_                      = {};
    stats_.enabled              = cfg.enabled;
    stats_.verify_mode          = cfg.verify_mode;
    stats_.allow_z_equal_reorder = cfg.allow_z_equal_reorder;
    stats_.requested_mode       = cfg.requested_mode;
    stats_.effective_mode       = effective_mode_for(cfg.requested_mode, cfg.allow_z_equal_reorder);
    stats_.diag_skip_wpo_neg       = cfg.diag_skip_wpo_neg;
    stats_.diag_bind_neg_std_tex   = cfg.diag_bind_neg_std_tex;
    stats_.diag_force_state_bind   = cfg.diag_force_state_bind;
    stats_.diag_no_b1_reuse        = cfg.diag_no_b1_reuse;
    stats_.diag_no_b1_stage_skip   = cfg.diag_no_b1_stage_skip;
    stats_.diag_barrier_bypass_all = cfg.diag_barrier_bypass_all;
    stats_.diag_flush_after_n      = cfg.diag_flush_after_n;

    enabled_flag_.store(cfg.enabled, std::memory_order_release);
    circuit_breaker_flag_.store(false, std::memory_order_release);

    cap_state_                  = CapState::Unchecked;
    bound_dev_                  = nullptr;
    ring_cap_slots_             = 0u;
    write_cursor_               = 0u;
    discards_this_frame_        = 0u;
    ring_discard_gen_           = 0u;
    ring_needs_initial_discard_ = true;
    std::memset(blend_cache_, 0, sizeof(blend_cache_));
    std::memset(depth_cache_, 0, sizeof(depth_cache_));
    rigid_records_.clear();
    staged_payloads_.clear();
    staged_stage_masks_.clear();
    order_indices_.clear();
    bucket_table_.clear();
    effect_table_.clear();
    deferred_barriers_.clear();
    shadow_ring_slices_.clear();
    inst_matrix_scratch_.clear();
}

void MeshPipelineCore::set_runtime_cb_helpers(
    mts::mesh_cb::FnGfxUpdateCB       orig_update_cb,
    mts::mesh_cb::FnGfxSetCB          orig_set_cb,
    mts::mesh_cb::FnGfxEnsureCtxReady ensure_ctx_ready) noexcept
{
    bool changed = false;
    if (cbs_.orig_update_cb != orig_update_cb) {
        cbs_.orig_update_cb = orig_update_cb;
        changed = true;
    }
    if (cbs_.orig_set_cb != orig_set_cb) {
        cbs_.orig_set_cb = orig_set_cb;
        changed = true;
    }
    if (cbs_.ensure_ctx_ready != ensure_ctx_ready) {
        cbs_.ensure_ctx_ready = ensure_ctx_ready;
        changed = true;
    }
    if (changed) {
        ++stats_.stale_cb_callback_refreshes;
    }
}

void MeshPipelineCore::set_enabled(bool en) noexcept {
    const bool prev = enabled_flag_.exchange(en, std::memory_order_acq_rel);
    cfg_.enabled    = en;
    stats_.enabled  = en;
    if (prev && !en) {
        release_com_resources(true);
        cap_state_     = CapState::Unchecked;
        bound_dev_     = nullptr;
        std::memset(blend_cache_, 0, sizeof(blend_cache_));
        std::memset(depth_cache_, 0, sizeof(depth_cache_));
    }
}

void MeshPipelineCore::release_com_resources(bool allow_com_release) noexcept {
    if (allow_com_release) {
        com_safe_release(staging_verify_cb_);
        com_safe_release(ring_buf_);
    } else {
        staging_verify_cb_ = nullptr;
        ring_buf_          = nullptr;
    }
    ring_cap_slots_             = 0u;
    write_cursor_               = 0u;
    ring_needs_initial_discard_ = true;
    stats_.ring_capacity_bytes  = 0u;
    stats_.ring_capacity_slots  = 0u;
    shadow_ring_slices_.clear();
}

bool MeshPipelineCore::ensure_device_and_ring_ready(
    void*  d3d_ctx,
    void*  live_imm_ctx,
    void*  live_dev,
    void** out_batch_ctx1,
    void** out_batch_dev) noexcept
{
    if (out_batch_ctx1) *out_batch_ctx1 = nullptr;
    if (out_batch_dev)  *out_batch_dev  = nullptr;

    if (d3d_ctx == nullptr) {
        return false;
    }
    // Always validate against the LIVE immediate context pointer (Layer 5 proxy safe — never cached across frames!).
    if (live_imm_ctx != nullptr && d3d_ctx != live_imm_ctx) {
        return false;
    }
    if (com_ctx(d3d_ctx)->GetType(d3d_ctx) != d3d_const::kContextImmediate) {
        return false;
    }

    void* dev = nullptr;
    com_ctx(d3d_ctx)->GetDevice(d3d_ctx, &dev);
    if (dev == nullptr) {
        stats_.cap_checked   = true;
        stats_.cap_supported = false;
        return false;
    }
    if (live_dev != nullptr && dev != live_dev) {
        com_safe_release(dev);
        return false;
    }

    if (bound_dev_ != nullptr && dev != bound_dev_) {
        release_com_resources(true);
        std::memset(blend_cache_, 0, sizeof(blend_cache_));
        std::memset(depth_cache_, 0, sizeof(depth_cache_));
        cap_state_ = CapState::Unchecked;
        bound_dev_ = nullptr;
        ++stats_.device_recreations;
    }

    void* batch_ctx1 = nullptr;
    if (FAILED(com_unk(d3d_ctx)->QueryInterface(d3d_ctx, mts::mesh_cb::kIID_ID3D11DeviceContext1, &batch_ctx1)) ||
        batch_ctx1 == nullptr) {
        com_safe_release(batch_ctx1);
        com_safe_release(dev);
        stats_.cap_checked   = true;
        stats_.cap_supported = false;
        return false;
    }

    // Fast path: ring buffer already ready for this ID3D11Device*
    if (dev == bound_dev_ && cap_state_ == CapState::Supported && ring_buf_ != nullptr) {
        if (out_batch_ctx1) *out_batch_ctx1 = batch_ctx1;
        else com_safe_release(batch_ctx1);
        if (out_batch_dev) *out_batch_dev = dev; // caller releases dev
        else com_safe_release(dev);
        return true;
    }
    if (dev == bound_dev_ && cap_state_ != CapState::Unchecked) {
        com_safe_release(batch_ctx1);
        com_safe_release(dev);
        return false;
    }

    bound_dev_         = dev;
    stats_.cap_checked = true;

    if (FAILED(com_dev(dev)->GetDeviceRemovedReason(dev))) {
        com_safe_release(batch_ctx1);
        com_safe_release(dev);
        cap_state_           = CapState::DeviceLostLatched;
        stats_.cap_supported = false;
        ++stats_.device_lost_events;
        return false;
    }

    mts::mesh_cb::ComFeatureDataD3d11Options opts{};
    if (FAILED(com_dev(dev)->CheckFeatureSupport(
            dev, d3d_const::kFeatureD3d11Options, &opts, static_cast<uint32_t>(sizeof(opts)))) ||
        opts.ConstantBufferOffsetting == 0 ||
        opts.MapNoOverwriteOnDynamicConstantBuffer == 0) {
        com_safe_release(batch_ctx1);
        com_safe_release(dev);
        cap_state_           = CapState::UnsupportedLatched;
        stats_.cap_supported = false;
        return false;
    }
    stats_.partial_copy_supported = (opts.ConstantBufferPartialUpdate != 0);

    const uint32_t min_aligned = std::max<uint32_t>(
        d3d_const::kCbAlignBytes * 4u,
        (cfg_.min_ring_bytes + d3d_const::kCbAlignBytes - 1u) & ~(d3d_const::kCbAlignBytes - 1u));
    const uint32_t pref_aligned = std::max<uint32_t>(
        min_aligned,
        (cfg_.preferred_ring_bytes + d3d_const::kCbAlignBytes - 1u) & ~(d3d_const::kCbAlignBytes - 1u));

    uint32_t candidates[6]{};
    size_t   ncand = 0u;
    candidates[ncand++] = pref_aligned;
    const uint32_t fallbacks[] = {
        16u * 1024u * 1024u,
        4u  * 1024u * 1024u,
        1u  * 1024u * 1024u,
        64u * 1024u,
        min_aligned
    };
    for (uint32_t fb : fallbacks) {
        if (fb < candidates[ncand - 1u] && fb >= min_aligned) {
            candidates[ncand++] = fb;
        }
    }

    void*    created_ring = nullptr;
    uint32_t chosen_bytes = 0u;
    for (size_t i = 0u; i < ncand; ++i) {
        mts::mesh_cb::ComBufferDesc desc{};
        desc.ByteWidth      = candidates[i];
        desc.Usage          = d3d_const::kUsageDynamic;
        desc.BindFlags      = d3d_const::kBindConstantBuffer;
        desc.CPUAccessFlags = d3d_const::kCpuAccessWrite;
        void* buf = nullptr;
        if (SUCCEEDED(com_dev(dev)->CreateBuffer(dev, &desc, nullptr, &buf)) && buf != nullptr) {
            created_ring = buf;
            chosen_bytes = candidates[i];
            break;
        }
    }
    if (created_ring == nullptr) {
        com_safe_release(batch_ctx1);
        com_safe_release(dev);
        cap_state_           = CapState::UnsupportedLatched;
        stats_.cap_supported = false;
        return false;
    }

    const uint32_t cap_slots = chosen_bytes / d3d_const::kCbAlignBytes;
    if (cfg_.verify_mode) {
        mts::mesh_cb::ComBufferDesc st_desc{};
        st_desc.ByteWidth      = d3d_const::kCbAlignBytes;
        st_desc.Usage          = d3d_const::kUsageStaging;
        st_desc.BindFlags      = 0u;
        st_desc.CPUAccessFlags = d3d_const::kCpuAccessRead;
        void* st_buf = nullptr;
        if (SUCCEEDED(com_dev(dev)->CreateBuffer(dev, &st_desc, nullptr, &st_buf)) && st_buf != nullptr) {
            staging_verify_cb_ = st_buf;
        }
        mts::mesh_cb::PaddedB1Slice256 poison{};
        std::memset(&poison, 0xCC, sizeof(poison));
        shadow_ring_slices_.assign(cap_slots, poison);
    }

    ring_buf_                   = created_ring;
    ring_cap_slots_             = cap_slots;
    write_cursor_               = 0u;
    discards_this_frame_        = 0u;
    ring_needs_initial_discard_ = true;
    cap_state_                  = CapState::Supported;
    stats_.cap_supported        = true;
    stats_.ring_capacity_bytes  = chosen_bytes;
    stats_.ring_capacity_slots  = cap_slots;
    if (out_batch_ctx1) *out_batch_ctx1 = batch_ctx1;
    else com_safe_release(batch_ctx1);
    if (out_batch_dev) *out_batch_dev = dev;
    else com_safe_release(dev);
    return true;
}

bool MeshPipelineCore::check_blend_opaque_cached(void* d3d_bs) noexcept {
    if (d3d_bs == nullptr) {
        return false;
    }
    const uint32_t idx = static_cast<uint32_t>(
        (reinterpret_cast<uintptr_t>(d3d_bs) >> 4) ^ (reinterpret_cast<uintptr_t>(d3d_bs) >> 11))
        & (d3d_const::kStateDescCacheSlots - 1u);
    BlendCacheEntry& e = blend_cache_[idx];
    if (e.valid && e.key == d3d_bs) {
        return e.opaque_ok != 0u;
    }

    ComBlendDesc desc{};
    com_bs_get_desc(d3d_bs, &desc);
    bool ok = (desc.AlphaToCoverageEnable == 0);
    if (ok) {
        const uint32_t rt_count = (desc.IndependentBlendEnable != 0) ? 8u : 1u;
        for (uint32_t r = 0u; r < rt_count; ++r) {
            if (desc.RenderTarget[r].BlendEnable != 0) {
                ok = false;
                break;
            }
        }
    }
    e.key       = d3d_bs;
    e.opaque_ok = ok ? 1u : 0u;
    e.valid     = 1u;
    return ok;
}

bool MeshPipelineCore::check_depth_opaque_cached(void* d3d_ds, uint32_t* out_depth_func) noexcept {
    if (d3d_ds == nullptr) {
        return false;
    }
    const uint32_t idx = static_cast<uint32_t>(
        (reinterpret_cast<uintptr_t>(d3d_ds) >> 4) ^ (reinterpret_cast<uintptr_t>(d3d_ds) >> 11))
        & (d3d_const::kStateDescCacheSlots - 1u);
    DepthCacheEntry& e = depth_cache_[idx];
    if (e.valid && e.key == d3d_ds) {
        if (out_depth_func) *out_depth_func = e.depth_fn;
        return e.depth_ok != 0u;
    }

    ComDepthStencilDesc desc{};
    com_ds_get_desc(d3d_ds, &desc);
    const bool ok =
        (desc.DepthEnable != 0) &&
        (desc.DepthWriteMask == d3d_const::kDepthWriteMaskAll) &&
        (desc.StencilEnable == 0) &&
        is_valid_opaque_depth_func(desc.DepthFunc);

    e.key      = d3d_ds;
    e.depth_fn = desc.DepthFunc;
    e.depth_ok = ok ? 1u : 0u;
    e.valid    = 1u;
    if (out_depth_func) *out_depth_func = desc.DepthFunc;
    return ok;
}

void MeshPipelineCore::tally_reject(RejectCode rc) noexcept {
    switch (rc) {
        case RejectCode::Ok:                 break;
        case RejectCode::ObjOrModelNull:     ++stats_.reject_mesh_obj_or_model_null; break;
        case RejectCode::TransparentObj:     ++stats_.reject_transparent_obj; break;
        case RejectCode::TransparentSubmesh: ++stats_.reject_transparent_submesh; break;
        case RejectCode::ActiveSkin:         ++stats_.reject_active_skin; break;
        case RejectCode::SecondVB:           ++stats_.reject_second_vb; break;
        case RejectCode::EffectNullOrMissing:++stats_.reject_effect_null_or_missing; break;
        case RejectCode::BlendOrA2C:         ++stats_.reject_blend_or_a2c; break;
        case RejectCode::DepthStencil:       ++stats_.reject_depth_stencil; break;
        case RejectCode::WpoTex:             ++stats_.reject_wpo_tex; break;
        case RejectCode::WpoTexUnresolved:   ++stats_.reject_wpo_tex_unresolved; ++stats_.reject_tex_unresolved; break;
        case RejectCode::NoStdTexWithTex:    ++stats_.reject_no_std_tex_with_tex; break;
        case RejectCode::TexUnresolved:      ++stats_.reject_tex_unresolved; break;
        case RejectCode::CustomB1Bounds:     ++stats_.reject_custom_b1_bounds; break;
        case RejectCode::CustomSrvSlotOob:   ++stats_.reject_custom_srv_slot_oob; break;
        case RejectCode::SamplerSlotOob:     ++stats_.reject_sampler_slot_oob; break;
        case RejectCode::VbOrIbInvalid:      ++stats_.reject_vb_or_ib_invalid; break;
    }
}

bool MeshPipelineCore::records_same_state(
    const RigidDrawRecord& a,
    const RigidDrawRecord& b,
    bool                   match_b1_tail) const noexcept
{
    if (a.effect_ptr != b.effect_ptr ||
        a.vb0_d3d != b.vb0_d3d ||
        a.ib_d3d != b.ib_d3d ||
        a.vb0_stride != b.vb0_stride ||
        a.ib_icount != b.ib_icount ||
        a.stage_mask != b.stage_mask ||
        a.depth_func != b.depth_func ||
        a.has_wpo_tex != b.has_wpo_tex ||
        a.std_tex_count != b.std_tex_count ||
        a.custom_tex_cnt != b.custom_tex_cnt) {
        return false;
    }
    if (a.has_wpo_tex != b.has_wpo_tex ||
        a.wpo_skip_bind != b.wpo_skip_bind) {
        return false;
    }
    if (a.has_wpo_tex != 0u && a.wpo_skip_bind == 0u) {
        if (a.wpo_tex.d3d_slot != b.wpo_tex.d3d_slot ||
            a.wpo_tex.sampler_wrapper != b.wpo_tex.sampler_wrapper ||
            a.wpo_tex.gfx_tex != b.wpo_tex.gfx_tex) {
            return false;
        }
    }
    for (uint32_t i = 0u; i < a.std_tex_count; ++i) {
        if (a.std_skip_bind[i] != b.std_skip_bind[i]) {
            return false;
        }
        if (a.std_skip_bind[i] == 0u &&
            (a.std_tex[i].d3d_slot != b.std_tex[i].d3d_slot ||
             a.std_tex[i].sampler_wrapper != b.std_tex[i].sampler_wrapper ||
             a.std_tex[i].gfx_tex != b.std_tex[i].gfx_tex)) {
            return false;
        }
    }
    for (uint32_t i = 0u; i < a.custom_tex_cnt; ++i) {
        if (a.custom_tex[i].d3d_slot != b.custom_tex[i].d3d_slot ||
            a.custom_tex[i].sampler_wrapper != b.custom_tex[i].sampler_wrapper ||
            a.custom_tex[i].gfx_tex != b.custom_tex[i].gfx_tex) {
            return false;
        }
    }
    if (match_b1_tail) {
        if (a.b1_tail_hash != b.b1_tail_hash) {
            return false;
        }
        if (std::memcmp(
                b1_tail_bytes(staged_payloads_[a.payload_idx]),
                b1_tail_bytes(staged_payloads_[b.payload_idx]),
                d3d_const::kMeshB1PayloadBytes - 64u) != 0) {
            return false;
        }
    }
    return true;
}

void MeshPipelineCore::build_order_indices(MeshPipelineMode mode, size_t count, bool match_b1_tail) noexcept {
    order_indices_.clear();
    order_indices_.reserve(count);
    if (count == 0u) {
        return;
    }
    if (mode == MeshPipelineMode::InOrder || count <= 1u) {
        for (uint32_t i = 0u; i < static_cast<uint32_t>(count); ++i) {
            order_indices_.push_back(i);
        }
        return;
    }

    // O(N) 2-level stable intrusive bucket grouping:
    //   Outer level: Effect pointer (first-seen order)
    //   Inner level: Exact full StateKey (Submesh VB/IB + std_tex + custom_srv + stage_mask + depth_func)
    // Preserves 100% original FIFO order among draws with identical state!
    const uint32_t bkt_cap = next_pow2(static_cast<uint32_t>(count * 2u));
    if (bucket_table_.size() < bkt_cap) {
        bucket_table_.resize(bkt_cap);
    }
    const uint32_t eff_cap = 256u;
    if (effect_table_.size() < eff_cap) {
        effect_table_.resize(eff_cap);
    }
    const uint32_t bkt_mask = bkt_cap - 1u;
    const uint32_t eff_mask = eff_cap - 1u;

    if (++bucket_gen_ == 0u) {
        for (auto& b : bucket_table_) b.gen = 0u;
        bucket_gen_ = 1u;
    }
    if (++effect_gen_ == 0u) {
        for (auto& e : effect_table_) e.gen = 0u;
        effect_gen_ = 1u;
    }
    const uint32_t bgen = bucket_gen_;
    const uint32_t egen = effect_gen_;

    uint32_t first_eff = 0xFFFFFFFFu;
    uint32_t last_eff  = 0xFFFFFFFFu;
    uint32_t groups    = 0u;

    for (uint32_t i = 0u; i < static_cast<uint32_t>(count); ++i) {
        RigidDrawRecord& rec = rigid_records_[i];
        rec.next_in_bucket = 0xFFFFFFFFu;

        // 1. Find or insert effect group
        uint32_t es = static_cast<uint32_t>(
            (reinterpret_cast<uintptr_t>(rec.effect_ptr) >> 4) * 2654435761u) & eff_mask;
        uint32_t e_probes = 0u;
        while (e_probes < eff_cap) {
            EffectGroupHead& eh = effect_table_[es];
            if (eh.gen != egen) {
                eh.gen         = egen;
                eh.effect_ptr  = rec.effect_ptr;
                eh.first_bkt   = 0xFFFFFFFFu;
                eh.last_bkt    = 0xFFFFFFFFu;
                eh.next_effect = 0xFFFFFFFFu;
                if (first_eff == 0xFFFFFFFFu) {
                    first_eff = es;
                } else {
                    effect_table_[last_eff].next_effect = es;
                }
                last_eff = es;
                break;
            }
            if (eh.effect_ptr == rec.effect_ptr) {
                break;
            }
            es = (es + 1u) & eff_mask;
            ++e_probes;
        }
        if (e_probes >= eff_cap) {
            // Overflow safeguard: fall back to strict FIFO order for this segment
            order_indices_.clear();
            for (uint32_t k = 0u; k < static_cast<uint32_t>(count); ++k) {
                order_indices_.push_back(k);
            }
            return;
        }

        // 2. Find or insert exact state bucket inside bucket_table_
        uint32_t bs = static_cast<uint32_t>(rec.state_hash) & bkt_mask;
        for (;;) {
            BucketHead& bh = bucket_table_[bs];
            if (bh.gen != bgen) {
                bh.gen        = bgen;
                bh.head       = i;
                bh.tail       = i;
                bh.next_group = 0xFFFFFFFFu;
                EffectGroupHead& eh = effect_table_[es];
                if (eh.first_bkt == 0xFFFFFFFFu) {
                    eh.first_bkt = bs;
                } else {
                    bucket_table_[eh.last_bkt].next_group = bs;
                }
                eh.last_bkt = bs;
                ++groups;
                break;
            }
            if (records_same_state(rigid_records_[bh.head], rec, match_b1_tail)) {
                rigid_records_[bh.tail].next_in_bucket = i;
                bh.tail = i;
                break;
            }
            bs = (bs + 1u) & bkt_mask;
        }
    }

    stats_.reorder_groups_formed += groups;

    for (uint32_t es = first_eff; es != 0xFFFFFFFFu; es = effect_table_[es].next_effect) {
        for (uint32_t bs = effect_table_[es].first_bkt; bs != 0xFFFFFFFFu; bs = bucket_table_[bs].next_group) {
            for (uint32_t idx = bucket_table_[bs].head; idx != 0xFFFFFFFFu; idx = rigid_records_[idx].next_in_bucket) {
                order_indices_.push_back(idx);
            }
        }
    }
}

void MeshPipelineCore::record_verify_mismatch(const char* fmt, ...) noexcept {
    ++stats_.verify_mismatches;
    if (stats_.first_mismatch_reason[0] == '\0') {
        va_list args;
        va_start(args, fmt);
        std::vsnprintf(stats_.first_mismatch_reason, sizeof(stats_.first_mismatch_reason), fmt, args);
        va_end(args);
    }
    stats_.circuit_breaker_tripped = true;
    circuit_breaker_flag_.store(true, std::memory_order_release);
}

void MeshPipelineCore::verify_before_draw(
    void*                  d3d_ctx,
    void*                  batch_ctx1,
    const RigidDrawRecord& rec,
    uint32_t               fc) noexcept
{
    if (!cfg_.verify_mode || batch_ctx1 == nullptr || ring_buf_ == nullptr) {
        return;
    }
    ++stats_.verify_draws_checked;

    const uint32_t slot_idx = fc / d3d_const::kCbAlignConstants;
    if (slot_idx >= shadow_ring_slices_.size()) {
        record_verify_mismatch("ring slot_idx %u out of range %zu", slot_idx, shadow_ring_slices_.size());
        return;
    }

    const auto& exp = staged_payloads_[rec.payload_idx];
    const auto& got_shadow = shadow_ring_slices_[slot_idx];
    ++stats_.verify_cpu_shadow_checks;
    if (std::memcmp(got_shadow.payload, exp.payload, d3d_const::kMeshB1PayloadBytes) != 0) {
        record_verify_mismatch("CPU shadow 224B mismatch at fc=%u seq=%u", fc, rec.orig_seq);
        return;
    }
    ++stats_.verify_tail_zero_checks;
    for (size_t z = 0u; z < d3d_const::kMeshB1PadZeroBytes; ++z) {
        if (got_shadow.zero_pad[z] != 0u) {
            record_verify_mismatch("non-zero tail pad 0x%02x at +%zu fc=%u", got_shadow.zero_pad[z], z, fc);
            return;
        }
    }

    auto check_stage = [&](bool is_ps) {
        void*    got_buf = nullptr;
        uint32_t got_fc  = 0xFFFFFFFFu;
        uint32_t got_nc  = 0xFFFFFFFFu;
        if (is_ps) {
            com_ctx(batch_ctx1)->PSGetConstantBuffers1(batch_ctx1, 1u, 1u, &got_buf, &got_fc, &got_nc);
            ++stats_.verify_ps_cb1_checks;
        } else {
            com_ctx(batch_ctx1)->VSGetConstantBuffers1(batch_ctx1, 1u, 1u, &got_buf, &got_fc, &got_nc);
            ++stats_.verify_vs_cb1_checks;
        }
        void* id = got_buf;
        com_safe_release(got_buf);
        if (id != ring_buf_ || got_fc != fc || got_nc != d3d_const::kCbAlignConstants) {
            record_verify_mismatch(
                "%s b1 mismatch: buf=%p(exp=%p) fc=%u(exp=%u) nc=%u",
                is_ps ? "PS" : "VS", id, ring_buf_, got_fc, fc, got_nc);
        }
    };
    if ((rec.stage_mask & 2u) != 0u) check_stage(false);
    if ((rec.stage_mask & 1u) != 0u) check_stage(true);

    const uint32_t stride = (cfg_.verify_gpu_readback_stride > 0u) ? cfg_.verify_gpu_readback_stride : 512u;
    if (staging_verify_cb_ != nullptr &&
        stats_.partial_copy_supported &&
        (stats_.verify_draws_checked == 1u ||
         fc <= d3d_const::kCbAlignConstants * 2u ||
         (stats_.verify_draws_checked % stride) == 0u)) {
        const uint32_t byte_off = slot_idx * d3d_const::kCbAlignBytes;
        mts::mesh_cb::ComBox box{};
        box.left   = byte_off;
        box.right  = byte_off + d3d_const::kCbAlignBytes;
        box.bottom = 1u;
        box.back   = 1u;
        com_ctx(batch_ctx1)->CopySubresourceRegion1(
            batch_ctx1, staging_verify_cb_, 0u, 0u, 0u, 0u, ring_buf_, 0u, &box, 0u);
        mts::mesh_cb::ComMappedSubresource st{};
        if (SUCCEEDED(com_ctx(d3d_ctx)->Map(d3d_ctx, staging_verify_cb_, 0u, d3d_const::kMapRead, 0u, &st)) &&
            st.pData != nullptr) {
            mts::mesh_cb::PaddedB1Slice256 gpu_slice{};
            std::memcpy(&gpu_slice, st.pData, sizeof(gpu_slice));
            com_ctx(d3d_ctx)->Unmap(d3d_ctx, staging_verify_cb_, 0u);
            ++stats_.verify_gpu_staging_readbacks;
            if (std::memcmp(gpu_slice.payload, exp.payload, d3d_const::kMeshB1PayloadBytes) != 0) {
                record_verify_mismatch("GPU STAGING 224B mismatch at fc=%u", fc);
                return;
            }
            for (size_t z = 0u; z < d3d_const::kMeshB1PadZeroBytes; ++z) {
                if (gpu_slice.zero_pad[z] != 0u) {
                    record_verify_mismatch("GPU STAGING non-zero tail pad 0x%02x at +%zu", gpu_slice.zero_pad[z], z);
                    return;
                }
            }
        }
    }
}

// Typed free-function SDK layout readers shared by MeshPipelineCore methods.
// Kept as free functions so Clang AST attributes every SDK layout field usage
// directly to the exact owning function in entities.json consumer_contracts.
inline void* read_d3d_sampler_ptr(const void* smp) noexcept {
    return ptr_at(smp, SGfxSamplerStateLayout::kD3dSamplerOffset);
}

inline uint32_t read_sampler_slot_idx(const void* smp) noexcept {
    return mts::sdk::read_field<uint32_t>(smp, SGfxSamplerStateLayout::kSlotIdxOffset);
}

inline void* read_d3d_srv_ptr(const void* gfx_tex) noexcept {
    return ptr_at(gfx_tex, SGfxTextureObjectLayout::kD3dSrvOffset);
}

inline void* read_state_wrapper_d3d(const void* wrapper) noexcept {
    return ptr_at(wrapper, SGfxStateObjectWrapperLayout::kD3dStateOffset);
}

struct ShaderProgramD3DView {
    void* il = nullptr;
    void* vs = nullptr;
    void* ps = nullptr;
};
inline ShaderProgramD3DView read_shader_program_d3d(const void* prog, bool read_il = true) noexcept {
    ShaderProgramD3DView v{};
    if (read_il) {
        v.il = ptr_at(prog, SGfxShaderProgramLayout::kD3dInputLayoutOffset);
    }
    v.vs = ptr_at(prog, SGfxShaderProgramLayout::kD3dVertexShaderOffset);
    v.ps = ptr_at(prog, SGfxShaderProgramLayout::kD3dPixelShaderOffset);
    return v;
}

struct BufferCommonView {
    void*    d3d_buf         = nullptr;
    uint32_t stride_or_count = 0u;
    uint32_t vertex_count    = 0u;
};
inline BufferCommonView read_buffer_common_view(const void* buf, bool read_vcount) noexcept {
    BufferCommonView v{};
    v.d3d_buf         = ptr_at(buf, SGfxBufferCommonLayout::kD3dBufferOffset);
    v.stride_or_count = mts::sdk::read_field<uint32_t>(buf, SGfxBufferCommonLayout::kStrideOrIndexCountOffset);
    if (read_vcount) {
        v.vertex_count = mts::sdk::read_field<uint32_t>(buf, SGfxBufferCommonLayout::kVertexCountOffset);
    }
    return v;
}

struct MeshBoneDataView {
    uint64_t       active_flag_ptr = 0u;
    int32_t        active_count    = 0;
    const int32_t* bone_count_ptr  = nullptr;
    const void*    bone_mats_ptr   = nullptr;
};
inline MeshBoneDataView read_bone_data_view(const void* bone, bool read_upload_ptrs) noexcept {
    MeshBoneDataView v{};
    v.active_flag_ptr = mts::sdk::read_field<uint64_t>(bone, SGfxBoneDataLayout::kActiveFlagPtrOffset);
    v.active_count    = mts::sdk::read_field<int32_t>(bone, SGfxBoneDataLayout::kActiveCountOffset);
    if (read_upload_ptrs) {
        v.bone_count_ptr = static_cast<const int32_t*>(ptr_at(bone, SGfxBoneDataLayout::kBoneCountPtrOffset));
        v.bone_mats_ptr  = ptr_at(bone, SGfxBoneDataLayout::kBoneMatricesPtrOffset);
    }
    return v;
}

struct MeshQueueItemRefs {
    int32_t     mesh_idx = -1;
    const void* mesh_obj = nullptr;
};
inline MeshQueueItemRefs read_mesh_queue_item_refs(const uint8_t* item) noexcept {
    MeshQueueItemRefs v{};
    v.mesh_idx = mts::sdk::read_field<int32_t>(item, SGfxMeshQueueItemLayout::kMeshIdxOffset);
    v.mesh_obj = ptr_at(item, SGfxMeshQueueItemLayout::kMeshObjOffset);
    return v;
}

inline const void* read_mesh_queue_item_world_ptr(const void* item) noexcept {
    return static_cast<const uint8_t*>(item) + SGfxMeshQueueItemLayout::kWorldM00Offset.bytes();
}

struct MeshObjectHeader {
    int32_t        mat_group_count = 0;
    const void*    model           = nullptr;
    const uint8_t* mat_group_array = nullptr;
};
inline MeshObjectHeader read_mesh_object_header(const void* mesh_obj) noexcept {
    MeshObjectHeader v{};
    v.mat_group_count = mts::sdk::read_field<int32_t>(mesh_obj, CPdxMeshObjectLayout::kMatGroupCountOffset);
    v.model           = ptr_at(mesh_obj, CPdxMeshObjectLayout::kModelOffset);
    v.mat_group_array = static_cast<const uint8_t*>(ptr_at(mesh_obj, CPdxMeshObjectLayout::kMatGroupArrayOffset));
    return v;
}

struct MeshObjectFlagsAndCustomB1 {
    uint8_t     is_transparent  = 0u;
    void*       bone_data       = nullptr;
    const void* custom_b1_data  = nullptr;
    int32_t     custom_b1_bytes = 0;
};
inline MeshObjectFlagsAndCustomB1 read_mesh_object_flags_and_custom_b1(const void* mesh_obj, bool only_custom_b1) noexcept {
    MeshObjectFlagsAndCustomB1 v{};
    if (!only_custom_b1) {
        v.is_transparent = mts::sdk::read_field<uint8_t>(mesh_obj, CPdxMeshObjectLayout::kIsTransparentOffset);
    }
    v.bone_data      = ptr_at(mesh_obj, CPdxMeshObjectLayout::kBoneDataOffset);
    v.custom_b1_data = ptr_at(mesh_obj, CPdxMeshObjectLayout::kCustomB1DataOffset);
    if (v.custom_b1_data != nullptr) {
        v.custom_b1_bytes = mts::sdk::read_field<int32_t>(mesh_obj, CPdxMeshObjectLayout::kCustomB1BytesOffset);
    }
    return v;
}

inline const void* read_mesh_object_vars_ptr(const void* mesh_obj) noexcept {
    return static_cast<const uint8_t*>(mesh_obj) + CPdxMeshObjectLayout::kObjVarsXOffset.bytes();
}

struct MeshObjectCustomSrvView {
    int32_t base_slot = -1;
    void*   srvs[d3d_const::kCustomSrvCount]{};
};
inline MeshObjectCustomSrvView read_mesh_object_custom_srv(const void* mesh_obj) noexcept {
    MeshObjectCustomSrvView v{};
    v.base_slot = mts::sdk::read_field<int32_t>(mesh_obj, CPdxMeshObjectLayout::kCustomSrvBaseSlotOffset);
    for (uint32_t i = 0u; i < d3d_const::kCustomSrvCount; ++i) {
        v.srvs[i] = read_ptr_slot(mesh_obj, CPdxMeshObjectLayout::kCustomSrv0Offset, i);
    }
    return v;
}

inline const uint8_t* read_mesh_model_submesh_groups(const void* model) noexcept {
    return static_cast<const uint8_t*>(ptr_at(model, CPdxMeshModelLayout::kSubmeshGroupArrayOffset));
}

struct MeshGroupSliceView {
    int32_t        count = 0;
    const uint8_t* items = nullptr;
};
inline MeshGroupSliceView read_mesh_group_slice(const uint8_t* slice) noexcept {
    MeshGroupSliceView v{};
    v.count = mts::sdk::read_field<int32_t>(slice, CPdxMeshGroupSliceLayout::kCountOffset);
    v.items = static_cast<const uint8_t*>(ptr_at(slice, CPdxMeshGroupSliceLayout::kItemsOffset));
    return v;
}

struct MeshSubmeshBuffers {
    void* vb0 = nullptr;
    void* vb1 = nullptr;
    void* ib  = nullptr;
};
inline MeshSubmeshBuffers read_mesh_submesh_buffers(const void* submesh) noexcept {
    MeshSubmeshBuffers v{};
    v.vb0 = ptr_at(submesh, CPdxMeshSubmeshLayout::kVb0Offset);
    v.vb1 = ptr_at(submesh, CPdxMeshSubmeshLayout::kVb1Offset);
    v.ib  = ptr_at(submesh, CPdxMeshSubmeshLayout::kIbOffset);
    return v;
}

inline uint8_t read_mesh_submesh_flags(const uint8_t* submesh) noexcept {
    return mts::sdk::read_field<uint8_t>(submesh, CPdxMeshSubmeshLayout::kFlagsOffset);
}

inline int32_t read_mesh_mat_entry_effect_idx(const uint8_t* mat, int32_t pass) noexcept {
    return read_i32_slot(mat, CPdxMeshMatEntryLayout::kEffectIdxPass0Offset, static_cast<size_t>(pass));
}

struct MeshMatEntryTextures {
    int32_t diffuse  = -1;
    int32_t normal   = -1;
    int32_t specular = -1;
    int32_t wpo      = -1;
};
inline MeshMatEntryTextures read_mesh_mat_entry_textures(const void* mat) noexcept {
    MeshMatEntryTextures v{};
    v.diffuse  = mts::sdk::read_field<int32_t>(mat, CPdxMeshMatEntryLayout::kTexDiffuseOffset);
    v.normal   = mts::sdk::read_field<int32_t>(mat, CPdxMeshMatEntryLayout::kTexNormalOffset);
    v.specular = mts::sdk::read_field<int32_t>(mat, CPdxMeshMatEntryLayout::kTexSpecularOffset);
    v.wpo      = mts::sdk::read_field<int32_t>(mat, CPdxMeshMatEntryLayout::kTexWpoOffset);
    return v;
}

struct MeshEffectStates {
    void* shader_prog = nullptr;
    void* blend_state = nullptr;
    void* ds_state    = nullptr;
    void* rs_state    = nullptr;
};
inline MeshEffectStates read_mesh_effect_states(const void* effect) noexcept {
    MeshEffectStates v{};
    v.shader_prog = ptr_at(effect, CPdxMeshEffectLayout::kShaderProgOffset);
    v.blend_state = ptr_at(effect, CPdxMeshEffectLayout::kBlendStateOffset);
    v.ds_state    = ptr_at(effect, CPdxMeshEffectLayout::kDepthStencilStateOffset);
    v.rs_state    = ptr_at(effect, CPdxMeshEffectLayout::kRasterizerStateOffset);
    return v;
}

struct MeshEffectTextures {
    int32_t      has_std_tex       = 0;
    void* const* srv_sampler_table = nullptr;
    int32_t      has_wpo_tex       = 0;
    void* const* wpo_sampler       = nullptr;
};
inline MeshEffectTextures read_mesh_effect_textures(const void* effect) noexcept {
    MeshEffectTextures v{};
    v.has_std_tex       = mts::sdk::read_field<int32_t>(effect, CPdxMeshEffectLayout::kHasStdTexOffset);
    v.srv_sampler_table = static_cast<void* const*>(ptr_at(effect, CPdxMeshEffectLayout::kSrvSamplerTableOffset));
    v.has_wpo_tex       = mts::sdk::read_field<int32_t>(effect, CPdxMeshEffectLayout::kHasWpoTexOffset);
    v.wpo_sampler       = static_cast<void* const*>(ptr_at(effect, CPdxMeshEffectLayout::kWpoSamplerOffset));
    return v;
}

struct MeshRendererManagers {
    void* effect_mgr = nullptr;
    void* tex_mgr    = nullptr;
};
inline MeshRendererManagers read_mesh_renderer_managers(const void* renderer) noexcept {
    MeshRendererManagers v{};
    v.effect_mgr = ptr_at(renderer, SGfxMeshRendererLayout::kEffectManagerOffset);
    v.tex_mgr    = ptr_at(renderer, SGfxMeshRendererLayout::kTextureManagerOffset);
    return v;
}

struct MeshRendererRestoreStates {
    void* rs = nullptr;
    void* ds = nullptr;
};
inline MeshRendererRestoreStates read_mesh_renderer_restore_states(const void* renderer) noexcept {
    MeshRendererRestoreStates v{};
    v.rs = ptr_at(renderer, SGfxMeshRendererLayout::kRestoreRasterizerStateOffset);
    v.ds = ptr_at(renderer, SGfxMeshRendererLayout::kRestoreDepthStencilStateOffset);
    return v;
}

bool MeshPipelineCore::flush_rigid_segment(
    void*            d3d_ctx,
    void*            batch_ctx1,
    void*            batch_dev,
    void*            gfx_ctx,
    MeshPipelineMode mode,
    void*            inst_core_void,
    uint32_t*        inout_vs_b1_fc,
    uint32_t*        inout_ps_b1_fc,
    uint64_t*        inout_vs_b1_gen,
    uint64_t*        inout_ps_b1_gen) noexcept
{
    auto* inst_core = static_cast<mts::mesh_inst::MeshInstanceCore*>(inst_core_void);
    const bool inst_active = (inst_core != nullptr && inst_core->is_enabled());

    const size_t total_recs = rigid_records_.size();
    const size_t total_pay  = staged_payloads_.size();
    if (total_recs == 0u || total_pay == 0u) {
        rigid_records_.clear();
        staged_payloads_.clear();
        staged_stage_masks_.clear();
        return true;
    }

    // 1. Build stable submission order (InOrder FIFO or O(N) Effect->StateKey[+160B tail] groups)
    build_order_indices(mode, total_recs, inst_active && mode != MeshPipelineMode::InOrder);

    // 2. Initialize local cache mirrors from live SGfxContext (100% coherency!)
    void* cur_prog = ptr_at(gfx_ctx, SGfxContextLayout::kCurrentShaderProgOffset);
    void* cur_bs   = ptr_at(gfx_ctx, SGfxContextLayout::kCurrentBlendStateOffset);
    void* cur_ds   = ptr_at(gfx_ctx, SGfxContextLayout::kCurrentDepthStencilStateOffset);
    void* cur_rs   = ptr_at(gfx_ctx, SGfxContextLayout::kCurrentRasterizerStateOffset);
    void* cur_vb0  = nullptr;
    void* cur_ib   = nullptr;

    void* cur_ps_srv[d3d_const::kMaxPsSrvSlots]{};
    void* cur_ps_smp[d3d_const::kMaxPsSrvSlots]{};
    void* cur_vs_srv[d3d_const::kMaxVsSrvSlots]{};
    void* cur_vs_smp[d3d_const::kMaxVsSrvSlots]{};
    for (uint32_t s = 0u; s < d3d_const::kMaxPsSrvSlots; ++s) {
        cur_ps_srv[s] = read_ptr_slot(gfx_ctx, SGfxContextLayout::kPsSrvCacheBaseOffset, s);
        cur_ps_smp[s] = read_ptr_slot(gfx_ctx, SGfxContextLayout::kPsSamplerCacheBaseOffset, s);
    }
    for (uint32_t s = 0u; s < d3d_const::kMaxVsSrvSlots; ++s) {
        cur_vs_srv[s] = read_ptr_slot(gfx_ctx, SGfxContextLayout::kVsSrvCacheBaseOffset, s);
        cur_vs_smp[s] = read_ptr_slot(gfx_ctx, SGfxContextLayout::kVsSamplerCacheBaseOffset, s);
    }

    // 3. Emit in ring-sized chunks so we NEVER discard slices pending draw!
    size_t pay_cursor_base = 0u;
    size_t ord_pos         = 0u;
    if (pay_to_slot_.size() < total_pay) {
        pay_to_slot_.resize(total_pay, 0xFFFFFFFFu);
    }
    std::fill_n(pay_to_slot_.data(), total_pay, 0xFFFFFFFFu);
    uint32_t* pay_to_slot = pay_to_slot_.data();

    while (ord_pos < total_recs) {
        uint32_t avail_slots = (ring_needs_initial_discard_ || write_cursor_ >= ring_cap_slots_)
            ? ring_cap_slots_
            : (ring_cap_slots_ - write_cursor_);
        const bool need_discard = ring_needs_initial_discard_ || (write_cursor_ >= ring_cap_slots_);

        if (need_discard) {
            if (!ring_needs_initial_discard_ && discards_this_frame_ >= cfg_.max_discards_per_frame) {
                ++stats_.batches_fallback_discard_cap;
                rigid_records_.clear();
                staged_payloads_.clear();
                staged_stage_masks_.clear();
                return false;
            }
            avail_slots = ring_cap_slots_;
        }

        const bool whole_segment_fast = (ord_pos == 0u && total_pay <= avail_slots);
        size_t ord_end = ord_pos;
        uint32_t unique_in_chunk = 0u;
        const uint32_t chunk_mark_base = static_cast<uint32_t>(pay_cursor_base);

        if (whole_segment_fast) {
            ord_end         = total_recs;
            unique_in_chunk = static_cast<uint32_t>(total_pay);
        } else {
            // Gather how many ordered draws fit inside `avail_slots`
            while (ord_end < total_recs) {
                const uint32_t ri = order_indices_[ord_end];
                const uint32_t pi = rigid_records_[ri].payload_idx;
                if (pay_to_slot[pi] == 0xFFFFFFFFu) {
                    if (unique_in_chunk >= avail_slots) {
                        break;
                    }
                    pay_to_slot[pi] = chunk_mark_base + unique_in_chunk;
                    ++unique_in_chunk;
                }
                ++ord_end;
            }
        }
        if (ord_end == ord_pos) {
            // Single chunk impossible (degenerate ring)
            ++stats_.batches_fallback_discard_cap;
            rigid_records_.clear();
            staged_payloads_.clear();
            staged_stage_masks_.clear();
            return false;
        }

        // SINGLE batched Map/Unmap for the entire chunk!
        const uint32_t map_type = need_discard
            ? d3d_const::kMapWriteDiscard
            : d3d_const::kMapWriteNoOverwrite;
        mts::mesh_cb::ComMappedSubresource mapped{};
        const HRESULT hr = com_ctx(d3d_ctx)->Map(d3d_ctx, ring_buf_, 0u, map_type, 0u, &mapped);
        if (FAILED(hr) || mapped.pData == nullptr) {
            if (is_device_lost_hr(hr) || (bound_dev_ && FAILED(com_dev(bound_dev_)->GetDeviceRemovedReason(bound_dev_)))) {
                cap_state_ = CapState::DeviceLostLatched;
                ++stats_.device_lost_events;
            }
            ++stats_.batches_fallback_map_failure;
            rigid_records_.clear();
            staged_payloads_.clear();
            staged_stage_masks_.clear();
            return false;
        }

        if (need_discard) {
            ring_needs_initial_discard_ = false;
            write_cursor_               = 0u;
            ++ring_discard_gen_;
            ++discards_this_frame_;
            ++stats_.batched_map_discard;
            if (cfg_.verify_mode && shadow_ring_slices_.size() == ring_cap_slots_) {
                std::memset(shadow_ring_slices_.data(), 0xCC, shadow_ring_slices_.size() * sizeof(mts::mesh_cb::PaddedB1Slice256));
            }
        } else {
            ++stats_.batched_map_no_overwrite;
        }

        auto* dst_slices = static_cast<mts::mesh_cb::PaddedB1Slice256*>(mapped.pData);
        const uint32_t slot_base = write_cursor_;

        if (whole_segment_fast) {
            // Fast linear streaming upload (zero random gather, 32B tails already zeroed in staged_payloads_)
            std::memcpy(
                dst_slices + slot_base,
                staged_payloads_.data(),
                total_pay * sizeof(mts::mesh_cb::PaddedB1Slice256));
            if (cfg_.verify_mode && shadow_ring_slices_.size() == ring_cap_slots_) {
                std::memcpy(
                    shadow_ring_slices_.data() + slot_base,
                    staged_payloads_.data(),
                    total_pay * sizeof(mts::mesh_cb::PaddedB1Slice256));
            }
            stats_.b1_slices_allocated            += total_pay;
            stats_.b1_slices_reused_multi_submesh += (total_recs - total_pay);
        } else {
            // Copy each unique payload ONCE into the mapped ring buffer
            for (size_t k = ord_pos; k < ord_end; ++k) {
                RigidDrawRecord& rec = rigid_records_[order_indices_[k]];
                const uint32_t pi = rec.payload_idx;
                const uint32_t tag = pay_to_slot[pi];
                if (tag >= chunk_mark_base && tag < chunk_mark_base + unique_in_chunk) {
                    const uint32_t local_idx = tag - chunk_mark_base;
                    const uint32_t abs_slot  = slot_base + local_idx;
                    std::memcpy(dst_slices[abs_slot].payload, staged_payloads_[pi].payload, d3d_const::kMeshB1PayloadBytes);
                    std::memset(dst_slices[abs_slot].zero_pad, 0, d3d_const::kMeshB1PadZeroBytes);
                    if (cfg_.verify_mode && shadow_ring_slices_.size() == ring_cap_slots_) {
                        std::memcpy(shadow_ring_slices_[abs_slot].payload, staged_payloads_[pi].payload, d3d_const::kMeshB1PayloadBytes);
                        std::memset(shadow_ring_slices_[abs_slot].zero_pad, 0, d3d_const::kMeshB1PadZeroBytes);
                    }
                    rec.assigned_fc = abs_slot * d3d_const::kCbAlignConstants;
                    // Mark as copied using high bit
                    pay_to_slot[pi] = 0x80000000u | abs_slot;
                    ++stats_.b1_slices_allocated;
                } else {
                    const uint32_t abs_slot = tag & 0x7FFFFFFFu;
                    rec.assigned_fc = abs_slot * d3d_const::kCbAlignConstants;
                    ++stats_.b1_slices_reused_multi_submesh;
                }
            }
        }

        com_ctx(d3d_ctx)->Unmap(d3d_ctx, ring_buf_, 0u);
        write_cursor_ += unique_in_chunk;

        // Emit all draws in this chunk with ZERO redundant state changes!
        void* const rbuf = ring_buf_;
        const uint32_t nc = d3d_const::kCbAlignConstants;
        const auto* vtbl = com_ctx(d3d_ctx);
        const auto* vtbl1 = com_ctx(batch_ctx1);

        void*    cur_d3d_vs           = nullptr;
        void*    cur_d3d_ps           = nullptr;
        uint32_t cur_inst_cb_slot     = 0xFFFFFFFFu;
        // A temporary shader slot can have an unrelated caller binding.
        // GetConstantBuffers1 returns an owned reference and the original slice.
        void* saved_vs = nullptr;
        void* saved_ps = nullptr;
        uint32_t old_vs_first = 0, old_vs_count = 0;
        uint32_t old_ps_first = 0, old_ps_count = 0;
        bool cur_inst_ps_cb_bound = false;
        auto restore_ps = [&]() noexcept {
            if (!cur_inst_ps_cb_bound) return;
            if (saved_ps && old_ps_count != 0) {
                vtbl1->PSSetConstantBuffers1(batch_ctx1, cur_inst_cb_slot, 1u, &saved_ps, &old_ps_first, &old_ps_count);
            } else {
                vtbl->PSSetConstantBuffers(d3d_ctx, cur_inst_cb_slot, 1u, &saved_ps);
            }
            com_safe_release(saved_ps);
            cur_inst_ps_cb_bound = false;
        };
        auto restore_inst_bindings = [&]() noexcept {
            if (cur_inst_cb_slot == 0xFFFFFFFFu) return;
            if (saved_vs && old_vs_count != 0) {
                vtbl1->VSSetConstantBuffers1(batch_ctx1, cur_inst_cb_slot, 1u, &saved_vs, &old_vs_first, &old_vs_count);
            } else {
                vtbl->VSSetConstantBuffers(d3d_ctx, cur_inst_cb_slot, 1u, &saved_vs);
            }
            com_safe_release(saved_vs);
            restore_ps();
            cur_inst_cb_slot = 0xFFFFFFFFu;
        };

        const bool force_bind = cfg_.diag_force_state_bind;
        // Resource ownership cannot outlive this device/segment. When the
        // next draw uses the same original pair, reuse only the resolved metadata.
        struct PairReuses {
            mts::mesh_inst::MeshInstanceCore* core;
            uint64_t original_ps = 0;
            uint64_t derived_ps = 0;
            ~PairReuses() {
                if (original_ps || derived_ps) core->count_segment_reuses(original_ps, derived_ps);
            }
        } hits{inst_core};
        void* last_vs = nullptr;
        void* last_ps = nullptr;
        mts::mesh_inst::ResolvedInstancedPair last_pair{};
        auto pair_for = [&](const RigidDrawRecord& draw,
                            mts::mesh_inst::ResolvedInstancedPair& pair) noexcept {
            if (last_pair.inst_vs && last_vs == draw.d3d_vs && last_ps == draw.d3d_ps &&
                inst_core->is_enabled()) {
                if (last_pair.inst_ps) ++hits.derived_ps;
                else ++hits.original_ps;
                pair = last_pair;
                return true;
            }
            if (!inst_core->resolve_instanced_pair(batch_dev, draw.d3d_vs, draw.d3d_ps, &pair)) {
                return false;
            }
            last_vs = draw.d3d_vs;
            last_ps = draw.d3d_ps;
            last_pair = pair;
            return true;
        };

        // Plan only matrix offsets. Shader resolution and every state change
        // stay at the original draw point. A singleton or unsupported shader
        // can use DrawIndexed between slices without touching this ring.
        struct MatrixRun {
            size_t first;
            uint32_t offset, count;
            bool distinct;
        };
        MatrixRun runs[64];
        uint32_t next_run = 0, run_count = 0;
        mts::mesh_inst::UploadedMatrixSlice page{};
        auto count_run = [&](size_t start, uint32_t limit) noexcept {
            const auto& head = rigid_records_[order_indices_[start]];
            uint32_t count = 1;
            while (count < limit && start + count < ord_end &&
                   records_same_state(head, rigid_records_[order_indices_[start + count]], true)) {
                ++count;
            }
            return count;
        };
        auto upload_page = [&](size_t start, uint32_t count, uint32_t limit) noexcept {
            using namespace mts::mesh_inst;
            next_run = run_count = 0;
            uint32_t used = 0;
            while (start + 1 < ord_end && run_count < std::size(runs)) {
                const uint32_t offset = (used + kCbAlignMatrices - 1u) & ~(kCbAlignMatrices - 1u);
                if (offset + count > limit) break;
                if (count >= kMinInstancesPerDraw) {
                    runs[run_count++] = {start, offset, count, false};
                    used = offset + count;
                }
                start += count;
                if (start + 1 >= ord_end || used + kMinInstancesPerDraw > limit) break;
                count = count_run(start, limit);
            }
            inst_matrix_scratch_.resize(static_cast<size_t>(used) * kMatrixBytes);
            uint32_t end = 0;
            for (uint32_t r = 0; r < run_count; ++r) {
                auto& run = runs[r];
                auto* base = inst_matrix_scratch_.data() + run.offset * kMatrixBytes;
                std::memset(inst_matrix_scratch_.data() + end * kMatrixBytes, 0,
                            (run.offset - end) * kMatrixBytes);
                for (uint32_t i = 0; i < run.count; ++i) {
                    const auto& draw = rigid_records_[order_indices_[run.first + i]];
                    const auto* src = staged_payloads_[draw.payload_idx].payload;
                    if (i && !run.distinct) run.distinct = std::memcmp(base, src, kMatrixBytes) != 0;
                    std::memcpy(base + i * kMatrixBytes, src, kMatrixBytes);
                }
                end = run.offset + run.count;
            }
            if (inst_core->upload_matrices(d3d_ctx, batch_dev, inst_matrix_scratch_.data(), used, &page))
                return true;
            run_count = 0;
            return false;
        };

        for (size_t k = ord_pos; k < ord_end; ) {
            const RigidDrawRecord& rec = rigid_records_[order_indices_[k]];

            // 1. Effect state objects (BS / DS / RS / ShaderProgram)
            if (force_bind || rec.rs_wrapper != cur_rs) {
                vtbl->RSSetState(d3d_ctx, rec.d3d_rs);
                cur_rs = rec.rs_wrapper;
                sync_sgfx_state_caches(gfx_ctx, 3u, 0u, cur_rs, 0u);
                ++stats_.d3d_rs_switches;
            }
            if (force_bind || rec.ds_wrapper != cur_ds) {
                vtbl->OMSetDepthStencilState(d3d_ctx, rec.d3d_ds, 0u);
                cur_ds = rec.ds_wrapper;
                sync_sgfx_state_caches(gfx_ctx, 2u, 0u, cur_ds, 0u);
                ++stats_.d3d_ds_switches;
            }
            if (force_bind || rec.bs_wrapper != cur_bs) {
                vtbl->OMSetBlendState(d3d_ctx, rec.d3d_bs, nullptr, 0xFFFFFFFFu);
                cur_bs = rec.bs_wrapper;
                sync_sgfx_state_caches(gfx_ctx, 1u, 0u, cur_bs, 0u);
                ++stats_.d3d_bs_switches;
            }
            if (force_bind || rec.shader_prog != cur_prog) {
                restore_inst_bindings();
                vtbl->VSSetShader(d3d_ctx, rec.d3d_vs, nullptr, 0u);
                vtbl->PSSetShader(d3d_ctx, rec.d3d_ps, nullptr, 0u);
                vtbl->IASetInputLayout(d3d_ctx, rec.d3d_il);
                cur_prog   = rec.shader_prog;
                cur_d3d_vs = rec.d3d_vs;
                cur_d3d_ps = rec.d3d_ps;
                sync_sgfx_state_caches(gfx_ctx, 0u, 0u, cur_prog, 0u);
                ++stats_.d3d_prog_switches;
            }

            // 2a. WPO VS texture & sampler (exact match to 0x01c45c44..0x01c45c8a & 0x01eb99f1..0x01eb9acf!)
            if (rec.has_wpo_tex != 0u) {
                if (rec.wpo_skip_bind != 0u) {
                    ++stats_.fast_wpo_neg_skips;
                } else {
                    const uint32_t s = rec.wpo_tex.d3d_slot;
                    if (force_bind || rec.wpo_tex.sampler_wrapper != cur_vs_smp[s]) {
                        void* d3d_smp = rec.wpo_tex.sampler_wrapper
                            ? read_d3d_sampler_ptr(rec.wpo_tex.sampler_wrapper)
                            : nullptr;
                        vtbl->VSSetSamplers(d3d_ctx, s, 1u, &d3d_smp);
                        cur_vs_smp[s] = rec.wpo_tex.sampler_wrapper;
                        sync_sgfx_state_caches(gfx_ctx, 10u, s, rec.wpo_tex.sampler_wrapper, 0u);
                        ++stats_.d3d_vs_sampler_switches;
                    }
                    if (force_bind || rec.wpo_tex.gfx_tex != cur_vs_srv[s]) {
                        void* d3d_srv = rec.wpo_tex.gfx_tex
                            ? read_d3d_srv_ptr(rec.wpo_tex.gfx_tex)
                            : nullptr;
                        vtbl->VSSetShaderResources(d3d_ctx, s, 1u, &d3d_srv);
                        cur_vs_srv[s] = rec.wpo_tex.gfx_tex;
                        sync_sgfx_state_caches(gfx_ctx, 9u, s, rec.wpo_tex.gfx_tex, 0u);
                        ++stats_.d3d_vs_srv_switches;
                    }
                }
            }

            // 2b. Standard textures + Custom SRVs (matching 0x01eb98d0 cache rules!)
            auto bind_tex_slot = [&](const ResolvedTexSlot& ts) noexcept {
                const uint32_t s = ts.d3d_slot;
                if (ts.sampler_wrapper != nullptr && (force_bind || ts.sampler_wrapper != cur_ps_smp[s])) {
                    void* d3d_smp = read_d3d_sampler_ptr(ts.sampler_wrapper);
                    vtbl->PSSetSamplers(d3d_ctx, s, 1u, &d3d_smp);
                    cur_ps_smp[s] = ts.sampler_wrapper;
                    sync_sgfx_state_caches(gfx_ctx, 5u, s, ts.sampler_wrapper, 0u);
                    ++stats_.d3d_sampler_switches;
                }
                if (force_bind || ts.gfx_tex != cur_ps_srv[s]) {
                    void* d3d_srv = ts.gfx_tex
                        ? read_d3d_srv_ptr(ts.gfx_tex)
                        : nullptr;
                    vtbl->PSSetShaderResources(d3d_ctx, s, 1u, &d3d_srv);
                    cur_ps_srv[s] = ts.gfx_tex;
                    sync_sgfx_state_caches(gfx_ctx, 4u, s, ts.gfx_tex, 0u);
                    ++stats_.d3d_srv_switches;
                }
            };
            for (uint32_t i = 0u; i < rec.std_tex_count; ++i) {
                if (rec.std_skip_bind[i] != 0u) {
                    ++stats_.fast_std_tex_neg_skips;
                    continue;
                }
                if (rec.std_tex[i].tex_id_neg != 0u) {
                    ++stats_.fast_std_tex_neg_binds;
                }
                bind_tex_slot(rec.std_tex[i]);
            }
            for (uint32_t i = 0u; i < rec.custom_tex_cnt; ++i) {
                ++stats_.fast_custom_srv_binds;
                bind_tex_slot(rec.custom_tex[i]);
            }

            // 3. Vertex / Index buffers
            if (force_bind || rec.vb0_d3d != cur_vb0 || rec.ib_d3d != cur_ib) {
                const uint32_t zero   = 0u;
                const uint32_t stride = rec.vb0_stride;
                void* vb_arr = rec.vb0_d3d;
                vtbl->IASetVertexBuffers(d3d_ctx, 0u, 1u, &vb_arr, &stride, &zero);
                vtbl->IASetIndexBuffer(d3d_ctx, rec.ib_d3d, d3d_const::kDxgiFormatR16Uint, 0u);
                cur_vb0 = rec.vb0_d3d;
                cur_ib  = rec.ib_d3d;
                sync_sgfx_state_caches(gfx_ctx, 6u, 0u, nullptr, rec.vb0_vcount);
                sync_sgfx_state_caches(gfx_ctx, 7u, 0u, nullptr, rec.ib_icount);
                ++stats_.d3d_vb_ib_switches;
            }

            // 4. Per-object b1 ring slice (independent VS/PS generation tracking!)
            const uint32_t fc = whole_segment_fast
                ? (slot_base + rec.payload_idx) * d3d_const::kCbAlignConstants
                : rec.assigned_fc;
            if (rec.stage_mask == 2u) {
                ++stats_.b1_stage_mask_2_draws;
            } else {
                ++stats_.b1_stage_mask_3_draws;
            }
            const uint32_t bind_mask = cfg_.diag_no_b1_stage_skip ? 3u : rec.stage_mask;
            if ((bind_mask & 1u) != 0u &&
                (force_bind || *inout_ps_b1_gen != ring_discard_gen_ || *inout_ps_b1_fc != fc)) {
                vtbl1->PSSetConstantBuffers1(batch_ctx1, 1u, 1u, &rbuf, &fc, &nc);
                *inout_ps_b1_fc  = fc;
                *inout_ps_b1_gen = ring_discard_gen_;
                ++stats_.d3d_cb1_ps_binds;
            }
            if ((bind_mask & 2u) != 0u &&
                (force_bind || *inout_vs_b1_gen != ring_discard_gen_ || *inout_vs_b1_fc != fc)) {
                vtbl1->VSSetConstantBuffers1(batch_ctx1, 1u, 1u, &rbuf, &fc, &nc);
                *inout_vs_b1_fc  = fc;
                *inout_vs_b1_gen = ring_discard_gen_;
                ++stats_.d3d_cb1_vs_binds;
            }

            // 5. D3b True GPU Multi-Instance Fast Path (adjacent same-state [incl. WPO] + exact same 160B b1 tail, count >= 2!)
            if (inst_active && k + 1u < ord_end) {
                const uint32_t max_inst = inst_core->max_instances_per_draw();
                const uint32_t run_len = next_run < run_count
                    ? (runs[next_run].first == k ? runs[next_run].count : 1u)
                    : count_run(k, max_inst);
                const size_t run_end = k + run_len;
                if (run_len >= mts::mesh_inst::kMinInstancesPerDraw) {
                    mts::mesh_inst::ResolvedInstancedPair pair{};
                    if (pair_for(rec, pair)) {
                        if (next_run < run_count || upload_page(k, run_len, max_inst)) {
                            const auto& run = runs[next_run++];
                            auto mslice = page;
                            mslice.start_matrix += run.offset;
                            mslice.first_constant += run.offset * mts::mesh_inst::kMatrixFloat4s;
                            mslice.num_constants = ((run_len + 3u) & ~3u) * mts::mesh_inst::kMatrixFloat4s;
                            mslice.matrix_count = run_len;
                            const bool has_distinct = run.distinct;
                            const auto* expected = inst_matrix_scratch_.data() + run.offset * mts::mesh_inst::kMatrixBytes;
                            if (cur_inst_cb_slot != 0xFFFFFFFFu && cur_inst_cb_slot != pair.inst_cb_slot) {
                                restore_inst_bindings();
                            }
                            if (cur_d3d_vs != pair.inst_vs) {
                                vtbl->VSSetShader(d3d_ctx, pair.inst_vs, nullptr, 0u);
                                cur_d3d_vs = pair.inst_vs;
                            }
                            void* target_ps = (pair.inst_ps != nullptr) ? pair.inst_ps : rec.d3d_ps;
                            if (cur_d3d_ps != target_ps) {
                                vtbl->PSSetShader(d3d_ctx, target_ps, nullptr, 0u);
                                cur_d3d_ps = target_ps;
                            }
                            if (cur_inst_cb_slot == 0xFFFFFFFFu) {
                                vtbl1->VSGetConstantBuffers1(batch_ctx1, pair.inst_cb_slot, 1u, &saved_vs, &old_vs_first, &old_vs_count);
                            }
                            if (pair.ps_uses_cb && !cur_inst_ps_cb_bound) {
                                vtbl1->PSGetConstantBuffers1(batch_ctx1, pair.inst_cb_slot, 1u, &saved_ps, &old_ps_first, &old_ps_count);
                            }
                            void* mring = mslice.ring_buf;
                            vtbl1->VSSetConstantBuffers1(
                                batch_ctx1, pair.inst_cb_slot, 1u, &mring, &mslice.first_constant, &mslice.num_constants);
                            if (pair.ps_uses_cb) {
                                vtbl1->PSSetConstantBuffers1(
                                    batch_ctx1, pair.inst_cb_slot, 1u, &mring, &mslice.first_constant, &mslice.num_constants);
                                cur_inst_ps_cb_bound = true;
                            } else {
                                restore_ps();
                            }
                            cur_inst_cb_slot = pair.inst_cb_slot;

                            if (cfg_.verify_mode) {
                                verify_before_draw(d3d_ctx, batch_ctx1, rec, fc);
                                if (circuit_breaker_flag_.load(std::memory_order_acquire)) {
                                    break;
                                }
                            }
                            inst_core->verify_and_record_instanced_draw(
                                d3d_ctx, batch_ctx1, mslice, pair.inst_cb_slot, pair.ps_uses_cb, expected, has_distinct);
                            if (!inst_core->is_enabled()) {
                                restore_inst_bindings();
                                if (cur_d3d_vs != rec.d3d_vs) {
                                    vtbl->VSSetShader(d3d_ctx, rec.d3d_vs, nullptr, 0u);
                                    cur_d3d_vs = rec.d3d_vs;
                                }
                                if (cur_d3d_ps != rec.d3d_ps) {
                                    vtbl->PSSetShader(d3d_ctx, rec.d3d_ps, nullptr, 0u);
                                    cur_d3d_ps = rec.d3d_ps;
                                }
                                break;
                            }

                            vtbl->DrawIndexedInstanced(d3d_ctx, rec.ib_icount, run_len, 0u, 0, 0u);
                            ++stats_.d3d_draw_indexed_instanced_calls;
                            stats_.inst_instances_emitted += run_len;
                            stats_.inst_draws_saved       += (run_len - 1u);
                            if (has_distinct) ++stats_.inst_distinct_matrix_batches;
                            if (run_len > stats_.inst_max_count_seen) stats_.inst_max_count_seen = run_len;
                            stats_.eligible_draws_emitted += run_len;
                            k = run_end;
                            continue;
                        } else {
                            ++stats_.inst_ring_fallback;
                        }
                    } else {
                        if (next_run < run_count) ++next_run;
                        ++stats_.inst_shader_fallback;
                    }
                } else {
                    ++stats_.inst_singletons_fallback;
                    inst_core->record_singleton_skipped();
                }
            } else if (inst_active) {
                ++stats_.inst_singletons_fallback;
                inst_core->record_singleton_skipped();
            }

            // 6. Standard single-object DrawIndexed path (restore original VS/PS & clear inst CB if switching from instanced)
            if (cur_d3d_vs != rec.d3d_vs || cur_d3d_ps != rec.d3d_ps) {
                restore_inst_bindings();
                if (cur_d3d_vs != rec.d3d_vs) {
                    vtbl->VSSetShader(d3d_ctx, rec.d3d_vs, nullptr, 0u);
                    cur_d3d_vs = rec.d3d_vs;
                }
                if (cur_d3d_ps != rec.d3d_ps) {
                    vtbl->PSSetShader(d3d_ctx, rec.d3d_ps, nullptr, 0u);
                    cur_d3d_ps = rec.d3d_ps;
                }
            }

            // 7. Diagnostic verify (pre-draw CB1 + CPU shadow + periodic GPU STAGING readback)
            if (cfg_.verify_mode) {
                verify_before_draw(d3d_ctx, batch_ctx1, rec, fc);
                if (circuit_breaker_flag_.load(std::memory_order_acquire)) {
                    break;
                }
            }

            // 8. DrawIndexed!
            vtbl->DrawIndexed(d3d_ctx, rec.ib_icount, 0u, 0);
            ++stats_.d3d_draw_indexed_calls;
            ++stats_.eligible_draws_emitted;
            ++k;
        }

        // Always restore original VS/PS & unbind scratch inst CB slot before exiting chunk (zero downstream pollution!)
        if (cur_inst_cb_slot != 0xFFFFFFFFu) {
            restore_inst_bindings();
            if (cur_prog != nullptr) {
                const auto orig_prog_d3d = read_shader_program_d3d(cur_prog, false);
                void* orig_prog_vs = orig_prog_d3d.vs;
                void* orig_prog_ps = orig_prog_d3d.ps;
                if (orig_prog_vs != nullptr && cur_d3d_vs != orig_prog_vs) {
                    vtbl->VSSetShader(d3d_ctx, orig_prog_vs, nullptr, 0u);
                    cur_d3d_vs = orig_prog_vs;
                }
                if (orig_prog_ps != nullptr && cur_d3d_ps != orig_prog_ps) {
                    vtbl->PSSetShader(d3d_ctx, orig_prog_ps, nullptr, 0u);
                    cur_d3d_ps = orig_prog_ps;
                }
            }
        }

        // Clear payload tags used in this chunk in case a later chunk shares one?
        // (No draw in a later chunk shares `pi` unless multi-submesh split across chunk boundary.)
        for (size_t k = ord_pos; k < ord_end; ++k) {
            pay_to_slot[rigid_records_[order_indices_[k]].payload_idx] = 0xFFFFFFFFu;
        }
        pay_cursor_base += unique_in_chunk;
        ord_pos = ord_end;

        if (circuit_breaker_flag_.load(std::memory_order_acquire)) {
            break;
        }
    }

    ++stats_.segments_flushed;
    rigid_records_.clear();
    staged_payloads_.clear();
    staged_stage_masks_.clear();
    return true;
}

void MeshPipelineCore::execute_barrier_item(
    void*                    gfx_ctx,
    void*                    renderer,
    void*                    b1_cb,
    void*                    b2_cb,
    const BarrierDrawRecord& br,
    uint8_t*                 inout_vanilla_tex_cache,
    bool*                    inout_batch_saw_pos_wpo,
    uint32_t*                inout_vs_b1_fc,
    uint32_t*                inout_ps_b1_fc,
    uint64_t*                inout_vs_b1_gen,
    uint64_t*                inout_ps_b1_gen) noexcept
{
    const void* mesh_obj = br.mesh_obj;
    const void* submesh  = br.submesh_ptr;
    const void* mat      = br.mat_entry;
    const void* effect   = br.effect_ptr;

    // 1. Active skinning (b2)
    const auto obj_b1_info = read_mesh_object_flags_and_custom_b1(mesh_obj, true);
    void* bone = obj_b1_info.bone_data;
    if (bone != nullptr) {
        const auto bv = read_bone_data_view(bone, true);
        const uint64_t flag_ptr = bv.active_flag_ptr;
        const int32_t  cnt      = bv.active_count;
        if ((flag_ptr != 0u || cnt != 0) && b2_cb != nullptr && cbs_.orig_update_cb && cbs_.orig_set_cb) {
            // Let vanilla format/upload b2 only when needed: read bone count & ptr using verified offsets from 0x01c45981
            const auto* cnt_ptr = bv.bone_count_ptr;
            const void* mat_ptr = bv.bone_mats_ptr;
            if (cnt_ptr != nullptr && mat_ptr != nullptr) {
                const int32_t nfloats = (*cnt_ptr) << 4;
                cbs_.orig_update_cb(gfx_ctx, b2_cb, mat_ptr, nfloats);
                cbs_.orig_set_cb(gfx_ctx, b2_cb, 2u, 2u, 0x2au, nfloats);
                ++stats_.barrier_b2_updates;
            }
        }
    }

    // 2. Effect state objects via engine dispatch helpers (auto-syncs SGfxContext caches!)
    if (effect != nullptr) {
        const auto eff_st = read_mesh_effect_states(effect);
        const auto eff_tx = read_mesh_effect_textures(effect);
        const auto mat_tx = read_mesh_mat_entry_textures(mat);
        if (cbs_.set_rs_state)    cbs_.set_rs_state(gfx_ctx, eff_st.rs_state);
        if (cbs_.set_ds_state)    cbs_.set_ds_state(gfx_ctx, eff_st.ds_state);
        if (cbs_.set_blend_state) cbs_.set_blend_state(gfx_ctx, eff_st.blend_state);
        if (cbs_.set_shader_prog) cbs_.set_shader_prog(gfx_ctx, eff_st.shader_prog);

        // 3. WPO VS texture (exact match to 0x01c45c44..0x01c45c8a & 0x01eb99f1..0x01eb9acf:
        //    effect->wpo_sampler (+0x40) IS SGfxSamplerState** (array ptr, paired with count at +0x4c),
        //    NEVER pass &wpo_smp_tbl — pass wpo_smp_tbl directly!)
        const int32_t wpo_cnt = eff_tx.has_wpo_tex;
        const int32_t wpo_id  = mat_tx.wpo;
        if (wpo_cnt > 0 && cbs_.set_srv) {
            if (wpo_id >= 0) {
                *inout_batch_saw_pos_wpo = true;
            }
            const bool skip_wpo_neg = cfg_.diag_skip_wpo_neg && (wpo_id < 0) && !(*inout_batch_saw_pos_wpo);
            if (skip_wpo_neg) {
                ++stats_.barrier_wpo_neg_skips;
            } else {
                void* tex_obj = nullptr;
                if (wpo_id >= 0 && cbs_.get_tex_obj) {
                    void* tex_mgr = read_mesh_renderer_managers(renderer).tex_mgr;
                    tex_obj = cbs_.get_tex_obj(tex_mgr, wpo_id);
                }
                void* const* wpo_smp_tbl = eff_tx.wpo_sampler;
                void* wpo_smp = (wpo_smp_tbl != nullptr) ? wpo_smp_tbl[0] : nullptr;
                uint32_t wpo_slot = 0u;
                bool slot_ok = true;
                if (wpo_smp != nullptr) {
                    wpo_slot = read_sampler_slot_idx(wpo_smp);
                    slot_ok  = (wpo_slot < d3d_const::kMaxVsSrvSlots);
                }
                if (slot_ok) {
                    const bool cache_dirty =
                        (read_ptr_slot(gfx_ctx, SGfxContextLayout::kVsSrvCacheBaseOffset, wpo_slot) != resolve_tex_redirect(tex_obj)) ||
                        (read_ptr_slot(gfx_ctx, SGfxContextLayout::kVsSamplerCacheBaseOffset, wpo_slot) != wpo_smp);
                    if (wpo_id >= 0 || cache_dirty) {
                        cbs_.set_srv(gfx_ctx, 1u, &tex_obj, 2u, 0u, wpo_smp_tbl);
                        ++stats_.barrier_wpo_binds;
                    }
                }
            }
        }

        // 4. Standard textures
        const int32_t has_std = eff_tx.has_std_tex;
        if (has_std != 0 && cbs_.bind_std_tex) {
            // Re-seed vanilla stack cache from invalid sentinel (-1) so BindStdTex binds cleanly against SGfxContext
            cbs_.bind_std_tex(gfx_ctx, renderer, mat, effect, inout_vanilla_tex_cache);
        }

        // 5. Custom SRV slots (0..5)
        if (has_std > 0 && cbs_.set_srv) {
            const auto csrv = read_mesh_object_custom_srv(mesh_obj);
            const int32_t base_slot = csrv.base_slot;
            void* const* smp_tbl = eff_tx.srv_sampler_table;
            for (uint32_t i = 0u; i < d3d_const::kCustomSrvCount; ++i) {
                void* tex = csrv.srvs[i];
                if (tex != nullptr && base_slot >= 0) {
                    const uint32_t slot = static_cast<uint32_t>(base_slot) + i;
                    void* const* smp_arg = (smp_tbl != nullptr && slot < static_cast<uint32_t>(has_std))
                        ? &smp_tbl[slot]
                        : nullptr;
                    if (smp_arg != nullptr && smp_arg[0] != nullptr) {
                        const uint32_t sidx = read_sampler_slot_idx(smp_arg[0]);
                        if (sidx >= d3d_const::kMaxPsSrvSlots) {
                            continue;
                        }
                    }
                    cbs_.set_srv(gfx_ctx, 1u, &tex, 1u, slot, smp_arg);
                    ++stats_.barrier_custom_srv_binds;
                }
            }
        }
    }

    // 6. VB0 (+ optional VB1) and IB
    const auto sm_bufs = read_mesh_submesh_buffers(submesh);
    void* vb0 = sm_bufs.vb0;
    void* vb1 = sm_bufs.vb1;
    void* ib  = sm_bufs.ib;
    if (vb1 != nullptr) ++stats_.barrier_vb1_draws;
    if (cbs_.set_vb && vb0 != nullptr) {
        void* vbs[2] = { vb0, vb1 };
        const uint32_t count = (vb1 != nullptr) ? 2u : 1u;
        cbs_.set_vb(gfx_ctx, count, vbs, 0u, nullptr, nullptr);
    }
    if (cbs_.set_ib && ib != nullptr) {
        cbs_.set_ib(gfx_ctx, ib);
    }

    // 7. Per-object b1 payload via orig_update_cb / orig_set_cb
    uint8_t b1_data[d3d_const::kMeshB1PayloadBytes]{};
    std::memcpy(b1_data + 0x00u, read_mesh_queue_item_world_ptr(br.queue_item), 64u);
    std::memcpy(b1_data + 0x40u, read_mesh_object_vars_ptr(mesh_obj), 16u);
    uint32_t stage_mask = 2u;
    const void* custom_ptr = obj_b1_info.custom_b1_data;
    if (custom_ptr != nullptr) {
        const int32_t custom_len = obj_b1_info.custom_b1_bytes;
        if (custom_len > 0 && static_cast<size_t>(custom_len) <= d3d_const::kCustomB1MaxBytes) {
            std::memcpy(b1_data + 0x50u, custom_ptr, static_cast<size_t>(custom_len));
        }
        stage_mask = 3u;
    } else {
        const auto* fv = reinterpret_cast<const float*>(b1_data + 0x40u);
        for (int i = 0; i < 4; ++i) {
            if (d3d_const::kStageMaskEps < std::fabs(fv[i])) {
                stage_mask = 3u;
                break;
            }
        }
    }

    if (b1_cb != nullptr && cbs_.orig_update_cb && cbs_.orig_set_cb) {
        const uint32_t bind_mask = cfg_.diag_no_b1_stage_skip ? 3u : stage_mask;
        cbs_.orig_update_cb(gfx_ctx, b1_cb, b1_data, -1);
        cbs_.orig_set_cb(gfx_ctx, b1_cb, bind_mask, 1u, 0x1cu, -1);
        ++stats_.barrier_b1_updates;
        // Invalidate BOTH stages' ring tracking so subsequent rigid draws rebind
        // ring_buf_ instead of leaving either VS or PS pointing at b1_cb.
        *inout_vs_b1_gen = 0u;
        *inout_ps_b1_gen = 0u;
        *inout_vs_b1_fc  = 0xFFFFFFFFu;
        *inout_ps_b1_fc  = 0xFFFFFFFFu;
    }

    // 8. DrawIndexed(0, 0, 0)
    if (cbs_.orig_draw_indexed) {
        cbs_.orig_draw_indexed(gfx_ctx, 0, 0, 0);
    }
    ++stats_.barrier_draws_emitted;
}

bool batch_has_barrier(MeshPipelineCore& core, const MeshPipelineBatchContext& bc) noexcept {
    const void* effect_mgr = ptr_at(bc.renderer, SGfxMeshRendererLayout::kEffectManagerOffset);
    const void* tex_mgr    = ptr_at(bc.renderer, SGfxMeshRendererLayout::kTextureManagerOffset);
    const auto* queue_base = static_cast<const uint8_t*>(bc.queue_items);

    for (int32_t qi = 0; qi < bc.queue_count; ++qi) {
        const uint8_t* item = queue_base + static_cast<size_t>(qi) * SGfxMeshQueueItemLayout::kKnownExactSize;
        const int32_t mesh_idx = mts::sdk::read_field<int32_t>(item, SGfxMeshQueueItemLayout::kMeshIdxOffset);
        const void* mesh_obj = ptr_at(item, SGfxMeshQueueItemLayout::kMeshObjOffset);
        if (mesh_obj == nullptr || mesh_idx < 0) continue;
        if (mesh_idx >= mts::sdk::read_field<int32_t>(mesh_obj, CPdxMeshObjectLayout::kMatGroupCountOffset)) continue;
        const void* model = ptr_at(mesh_obj, CPdxMeshObjectLayout::kModelOffset);
        if (model == nullptr) continue;
        const auto* sm_groups  = static_cast<const uint8_t*>(ptr_at(model, CPdxMeshModelLayout::kSubmeshGroupArrayOffset));
        const auto* mat_groups = static_cast<const uint8_t*>(ptr_at(mesh_obj, CPdxMeshObjectLayout::kMatGroupArrayOffset));
        if (sm_groups == nullptr || mat_groups == nullptr) continue;
        const size_t grp_off = static_cast<size_t>(mesh_idx) * CPdxMeshGroupSliceLayout::kKnownExactSize;
        const int32_t sm_count = mts::sdk::read_field<int32_t>(sm_groups + grp_off, CPdxMeshGroupSliceLayout::kCountOffset);
        if (sm_count <= 0) continue;
        const auto* sm_items  = static_cast<const uint8_t*>(ptr_at(sm_groups + grp_off, CPdxMeshGroupSliceLayout::kItemsOffset));
        const auto* mat_items = static_cast<const uint8_t*>(ptr_at(mat_groups + grp_off, CPdxMeshGroupSliceLayout::kItemsOffset));
        if (sm_items == nullptr || mat_items == nullptr) continue;

        const uint8_t obj_trans = mts::sdk::read_field<uint8_t>(mesh_obj, CPdxMeshObjectLayout::kIsTransparentOffset);
        const void* bone = ptr_at(mesh_obj, CPdxMeshObjectLayout::kBoneDataOffset);
        const bool has_active_skin = (bone != nullptr) &&
            (mts::sdk::read_field<uint64_t>(bone, SGfxBoneDataLayout::kActiveFlagPtrOffset) != 0u ||
             mts::sdk::read_field<int32_t>(bone, SGfxBoneDataLayout::kActiveCountOffset) != 0);
        const void* custom_b1_ptr = ptr_at(mesh_obj, CPdxMeshObjectLayout::kCustomB1DataOffset);
        const int32_t custom_b1_len = custom_b1_ptr
            ? mts::sdk::read_field<int32_t>(mesh_obj, CPdxMeshObjectLayout::kCustomB1BytesOffset)
            : 0;
        const bool custom_b1_ok = (custom_b1_ptr == nullptr) ||
            (custom_b1_len >= 0 && static_cast<size_t>(custom_b1_len) <= d3d_const::kCustomB1MaxBytes);

        for (int32_t si = 0; si < sm_count; ++si) {
            const uint8_t* submesh = sm_items + static_cast<size_t>(si) * CPdxMeshSubmeshLayout::kKnownExactSize;
            const uint8_t* mat     = mat_items + static_cast<size_t>(si) * CPdxMeshMatEntryLayout::kKnownExactSize;
            const uint8_t sm_flags = mts::sdk::read_field<uint8_t>(submesh, CPdxMeshSubmeshLayout::kFlagsOffset);
            if (obj_trans != 0u || (sm_flags & 0x02u) != 0u) continue;
            if (has_active_skin || !custom_b1_ok || ptr_at(submesh, CPdxMeshSubmeshLayout::kVb1Offset) != nullptr) {
                return true;
            }
            const int32_t eff_idx = read_i32_slot(mat, CPdxMeshMatEntryLayout::kEffectIdxPass0Offset, static_cast<size_t>(bc.pass));
            const void* effect = select_effect_ptr(effect_mgr, bc.default_effect, eff_idx);
            if (!effect) return true;
            void* prog = ptr_at(effect, CPdxMeshEffectLayout::kShaderProgOffset);
            void* bs_w = ptr_at(effect, CPdxMeshEffectLayout::kBlendStateOffset);
            void* ds_w = ptr_at(effect, CPdxMeshEffectLayout::kDepthStencilStateOffset);
            void* rs_w = ptr_at(effect, CPdxMeshEffectLayout::kRasterizerStateOffset);
            if (!prog || !bs_w || !ds_w || !rs_w) return true;
            void* d3d_bs = ptr_at(bs_w, SGfxStateObjectWrapperLayout::kD3dStateOffset);
            void* d3d_ds = ptr_at(ds_w, SGfxStateObjectWrapperLayout::kD3dStateOffset);
            uint32_t df = 0u;
            if (!ptr_at(prog, SGfxShaderProgramLayout::kD3dInputLayoutOffset) ||
                !ptr_at(prog, SGfxShaderProgramLayout::kD3dVertexShaderOffset) ||
                !ptr_at(prog, SGfxShaderProgramLayout::kD3dPixelShaderOffset) ||
                !d3d_bs || !d3d_ds || !ptr_at(rs_w, SGfxStateObjectWrapperLayout::kD3dStateOffset) ||
                !core.check_blend_opaque_cached(d3d_bs) || !core.check_depth_opaque_cached(d3d_ds, &df)) {
                return true;
            }
            if (mts::sdk::read_field<int32_t>(effect, CPdxMeshEffectLayout::kHasWpoTexOffset) > 0) {
                const int32_t wpo_id = mts::sdk::read_field<int32_t>(mat, CPdxMeshMatEntryLayout::kTexWpoOffset);
                void* const* wpo_smp_tbl = static_cast<void* const*>(ptr_at(effect, CPdxMeshEffectLayout::kWpoSamplerOffset));
                void* wpo_smp = wpo_smp_tbl ? wpo_smp_tbl[0] : nullptr;
                if (wpo_smp && mts::sdk::read_field<uint32_t>(wpo_smp, SGfxSamplerStateLayout::kSlotIdxOffset) >= d3d_const::kMaxVsSrvSlots) {
                    return true;
                }
                if (wpo_id >= 0 && resolve_tex_fast_readonly(tex_mgr, wpo_id) == nullptr) {
                    return true;
                }
            }
            void* vb0 = ptr_at(submesh, CPdxMeshSubmeshLayout::kVb0Offset);
            void* ib  = ptr_at(submesh, CPdxMeshSubmeshLayout::kIbOffset);
            if (!vb0 || !ib ||
                !ptr_at(vb0, SGfxBufferCommonLayout::kD3dBufferOffset) ||
                !ptr_at(ib, SGfxBufferCommonLayout::kD3dBufferOffset) ||
                mts::sdk::read_field<uint32_t>(ib, SGfxBufferCommonLayout::kStrideOrIndexCountOffset) == 0u) {
                return true;
            }
            const int32_t has_std = mts::sdk::read_field<int32_t>(effect, CPdxMeshEffectLayout::kHasStdTexOffset);
            const int32_t tids[3] = {
                mts::sdk::read_field<int32_t>(mat, CPdxMeshMatEntryLayout::kTexDiffuseOffset),
                mts::sdk::read_field<int32_t>(mat, CPdxMeshMatEntryLayout::kTexNormalOffset),
                mts::sdk::read_field<int32_t>(mat, CPdxMeshMatEntryLayout::kTexSpecularOffset)
            };
            if (has_std == 0) {
                if (tids[0] != -1 || tids[1] != -1 || tids[2] != -1) return true;
                for (uint32_t c = 0u; c < d3d_const::kCustomSrvCount; ++c) {
                    if (read_ptr_slot(mesh_obj, CPdxMeshObjectLayout::kCustomSrv0Offset, c) != nullptr) return true;
                }
            } else {
                void* const* smp_tbl = static_cast<void* const*>(ptr_at(effect, CPdxMeshEffectLayout::kSrvSamplerTableOffset));
                if (!smp_tbl) return true;
                for (uint32_t s = 0u; s < 3u; ++s) {
                    if (tids[s] >= 0 && resolve_tex_fast_readonly(tex_mgr, tids[s]) == nullptr) return true;
                    void* smp = smp_tbl[s];
                    if (smp && mts::sdk::read_field<uint32_t>(smp, SGfxSamplerStateLayout::kSlotIdxOffset) >= d3d_const::kMaxPsSrvSlots) {
                        return true;
                    }
                }
                const int32_t base_slot = mts::sdk::read_field<int32_t>(mesh_obj, CPdxMeshObjectLayout::kCustomSrvBaseSlotOffset);
                for (uint32_t c = 0u; c < d3d_const::kCustomSrvCount; ++c) {
                    if (read_ptr_slot(mesh_obj, CPdxMeshObjectLayout::kCustomSrv0Offset, c) == nullptr) continue;
                    if (base_slot < 0 ||
                        base_slot + static_cast<int32_t>(c) >= static_cast<int32_t>(d3d_const::kMaxPsSrvSlots) ||
                        static_cast<uint32_t>(base_slot) + c >= static_cast<uint32_t>(has_std)) {
                        return true;
                    }
                    void* smp = smp_tbl[static_cast<uint32_t>(base_slot) + c];
                    if (smp && mts::sdk::read_field<uint32_t>(smp, SGfxSamplerStateLayout::kSlotIdxOffset) >= d3d_const::kMaxPsSrvSlots) {
                        return true;
                    }
                }
            }
        }
    }
    return false;
}

bool MeshPipelineCore::execute_opaque_batch(const MeshPipelineBatchContext& bc) noexcept {
    ++stats_.batches_entered;

    if (!is_enabled()) {
        if (circuit_breaker_flag_.load(std::memory_order_acquire)) {
            ++stats_.batches_fallback_circuit_breaker;
        }
        return false;
    }
    if (bc.pass != 1 || bc.is_trans != 0u) {
        ++stats_.batches_fallback_non_opaque_pass;
        return false;
    }
    if (bc.debug_flag != 0u || bc.custom_pass_fn != nullptr) {
        ++stats_.batches_fallback_debug_or_custom;
        return false;
    }
    if (bc.renderer == nullptr || bc.gfx_ctx == nullptr || bc.queue_items == nullptr ||
        bc.queue_count < static_cast<int32_t>(cfg_.min_batch_items)) {
        ++stats_.batches_fallback_small;
        return false;
    }

    void* d3d_ctx = cbs_.ensure_ctx_ready
        ? cbs_.ensure_ctx_ready(bc.gfx_ctx)
        : read_sgfx_d3d_ctx(bc.gfx_ctx);
    void* batch_ctx1 = nullptr;
    void* batch_dev  = nullptr;
    if (!ensure_device_and_ring_ready(d3d_ctx, bc.live_imm_ctx, bc.live_dev, &batch_ctx1, &batch_dev)) {
        ++stats_.batches_fallback_cap_or_device;
        return false;
    }
    struct ScopedComPair {
        void*& ctx1;
        void*& dev;
        ~ScopedComPair() {
            com_safe_release(ctx1);
            com_safe_release(dev);
        }
    } scoped_com{ batch_ctx1, batch_dev };

    auto* inst_core = instance_core_override_
        ? static_cast<mts::mesh_inst::MeshInstanceCore*>(instance_core_override_)
        : mts::mesh_inst::get_live_mesh_instance_core();
    const bool inst_active = (inst_core != nullptr && inst_core->is_enabled());
    if (inst_active) {
        inst_core->begin_batch(batch_dev);
    }

    if (cfg_.diag_barrier_bypass_all && batch_has_barrier(*this, bc)) {
        ++stats_.batches_fallback_barrier_mixed;
        return false;
    }

    // Reset per-frame discard budget lazily? Caller may invoke multiple opaque batches per frame.
    // On single pass=1 opaque batch per frame in Stellaris, resetting discards_this_frame_ on each
    // batch is safe because each batch submits synchronously on the immediate context.
    discards_this_frame_ = 0u;

    const MeshPipelineMode mode = effective_mode_for(cfg_.requested_mode, cfg_.allow_z_equal_reorder);
    stats_.effective_mode = mode;

    // 1. Setup b0 Constant Buffer & TRIANGLELIST topology (exact match to 0x01c45837..0x01c458c8)
    if (!bc.b0_already_set) {
        alignas(16) uint8_t b0_buf[512]{};
        if (bc.custom_b0_fn != nullptr) {
            reinterpret_cast<FnMeshCustomB0>(bc.custom_b0_fn)(bc.custom_b0_ctx, b0_buf, bc.cam, 0u);
        } else if (cbs_.setup_b0_a && cbs_.setup_b0_b) {
            cbs_.setup_b0_a(bc.renderer);
            std::memset(b0_buf + 0x160u, 0, 16u);
            cbs_.setup_b0_b(bc.renderer, b0_buf);
        } else {
            ++stats_.batches_fallback_debug_or_custom;
            return false;
        }
        if (bc.b0_cb != nullptr && cbs_.orig_update_cb && cbs_.orig_set_cb) {
            cbs_.orig_update_cb(bc.gfx_ctx, bc.b0_cb, b0_buf, -1);
            cbs_.orig_set_cb(bc.gfx_ctx, bc.b0_cb, 3u, 0u, 0, -1);
        }
        if (cbs_.set_topo) {
            cbs_.set_topo(bc.gfx_ctx, static_cast<int32_t>(d3d_const::kEngineTopoTriangleListIdx));
        }
    }

    const auto renderer_mgrs = read_mesh_renderer_managers(bc.renderer);
    const void* effect_mgr = renderer_mgrs.effect_mgr;
    const void* tex_mgr    = renderer_mgrs.tex_mgr;

    rigid_records_.clear();
    staged_payloads_.clear();
    staged_stage_masks_.clear();
    deferred_barriers_.clear();

    uint32_t seg_depth_func = 0u;
    uint32_t cur_vs_b1_fc   = 0xFFFFFFFFu;
    uint32_t cur_ps_b1_fc   = 0xFFFFFFFFu;
    uint64_t cur_vs_b1_gen  = 0u;
    uint64_t cur_ps_b1_gen  = 0u;
    bool     batch_saw_pos_wpo = false;
    bool     batch_saw_pos_std[3]{ false, false, false };

    // Vanilla stack texture cache layout used by 0x01c488b0 (int32 at +0x10, +0x14, +0x18)
    uint8_t vanilla_tex_cache[0x40]{};
    std::memset(vanilla_tex_cache, 0xFF, sizeof(vanilla_tex_cache));

    const uint64_t batch_seen_before     = stats_.submesh_slots_seen;
    const uint64_t batch_skipped_before  = stats_.skipped_wrong_queue;
    const uint64_t batch_eligible_before = stats_.eligible_draws_emitted;
    const uint64_t batch_barrier_before  = stats_.barrier_draws_emitted;

    auto flush_now = [&]() noexcept -> bool {
        if (rigid_records_.empty()) {
            return true;
        }
        seg_depth_func = 0u;
        return flush_rigid_segment(
            d3d_ctx, batch_ctx1, batch_dev, bc.gfx_ctx, mode, inst_core,
            &cur_vs_b1_fc, &cur_ps_b1_fc, &cur_vs_b1_gen, &cur_ps_b1_gen);
    };

    auto flush_deferred_barriers = [&]() noexcept {
        for (const auto& br : deferred_barriers_) {
            execute_barrier_item(
                bc.gfx_ctx, bc.renderer, bc.b1_cb, bc.b2_cb, br,
                vanilla_tex_cache, &batch_saw_pos_wpo,
                &cur_vs_b1_fc, &cur_ps_b1_fc, &cur_vs_b1_gen, &cur_ps_b1_gen);
            std::memset(vanilla_tex_cache, 0xFF, sizeof(vanilla_tex_cache));
        }
        deferred_barriers_.clear();
    };

    const auto* queue_base = static_cast<const uint8_t*>(bc.queue_items);

    for (int32_t qi = 0; qi < bc.queue_count; ++qi) {
        const uint8_t* item = queue_base + static_cast<size_t>(qi) * SGfxMeshQueueItemLayout::kKnownExactSize;
        const auto qref = read_mesh_queue_item_refs(item);
        const int32_t mesh_idx = qref.mesh_idx;
        const void* mesh_obj   = qref.mesh_obj;
        if (mesh_obj == nullptr || mesh_idx < 0) {
            continue;
        }
        const auto obj_hdr = read_mesh_object_header(mesh_obj);
        if (mesh_idx >= obj_hdr.mat_group_count || obj_hdr.model == nullptr) {
            continue;
        }
        const auto* sm_groups  = read_mesh_model_submesh_groups(obj_hdr.model);
        const auto* mat_groups = obj_hdr.mat_group_array;
        if (sm_groups == nullptr || mat_groups == nullptr) {
            continue;
        }

        const size_t grp_off = static_cast<size_t>(mesh_idx) * CPdxMeshGroupSliceLayout::kKnownExactSize;
        const auto sm_slice  = read_mesh_group_slice(sm_groups + grp_off);
        const auto mat_slice = read_mesh_group_slice(mat_groups + grp_off);
        const int32_t sm_count = sm_slice.count;
        if (sm_count <= 0) {
            continue;
        }
        const auto* sm_items  = sm_slice.items;
        const auto* mat_items = mat_slice.items;
        if (sm_items == nullptr || mat_items == nullptr) {
            continue;
        }

        // Per-object fields checked once across all submeshes of this item
        const auto obj_info = read_mesh_object_flags_and_custom_b1(mesh_obj, false);
        const uint8_t obj_trans = obj_info.is_transparent;
        const void* bone = obj_info.bone_data;
        bool has_active_skin = false;
        if (bone != nullptr) {
            const auto bv = read_bone_data_view(bone, false);
            has_active_skin = (bv.active_flag_ptr != 0u || bv.active_count != 0);
        }

        const void* custom_b1_ptr = obj_info.custom_b1_data;
        const int32_t custom_b1_len = obj_info.custom_b1_bytes;
        const bool custom_b1_ok = (custom_b1_ptr == nullptr) ||
            (custom_b1_len >= 0 && static_cast<size_t>(custom_b1_len) <= d3d_const::kCustomB1MaxBytes);

        // Lazy-stage item b1 payload ONCE per item (reused across all eligible submeshes!)
        uint32_t item_payload_idx = 0xFFFFFFFFu;
        uint32_t item_stage_mask  = 2u;

        auto ensure_item_payload_staged = [&]() noexcept {
            if (!cfg_.diag_no_b1_reuse && item_payload_idx != 0xFFFFFFFFu) {
                return;
            }
            mts::mesh_cb::PaddedB1Slice256 slice{};
            uint32_t sm = 2u;
            build_b1_slice(
                &slice,
                read_mesh_queue_item_world_ptr(item),
                read_mesh_object_vars_ptr(mesh_obj),
                custom_b1_ptr,
                custom_b1_len,
                &sm);
            item_payload_idx = static_cast<uint32_t>(staged_payloads_.size());
            item_stage_mask  = sm;
            staged_payloads_.push_back(slice);
            staged_stage_masks_.push_back(sm);
        };

        for (int32_t si = 0; si < sm_count; ++si) {
            ++stats_.submesh_slots_seen;

            const uint8_t* submesh = sm_items + static_cast<size_t>(si) * CPdxMeshSubmeshLayout::kKnownExactSize;
            const uint8_t* mat     = mat_items + static_cast<size_t>(si) * CPdxMeshMatEntryLayout::kKnownExactSize;
            const uint8_t sm_flags = read_mesh_submesh_flags(submesh);

            // Queue filter matching 0x01c45ae0..0x01c45b57: opaque pass skips transparent objects & (flags & 2)
            if (obj_trans != 0u || (sm_flags & 0x02u) != 0u) {
                ++stats_.skipped_wrong_queue;
                continue;
            }

            const int32_t eff_idx = read_mesh_mat_entry_effect_idx(mat, bc.pass);
            const void* effect = select_effect_ptr(effect_mgr, bc.default_effect, eff_idx);

            // Classify item against ALL commutativity barriers
            RejectCode rc = RejectCode::Ok;
            bool opaque_barrier_deferrable = false; // only pure opaque skin/vb1/wpo in Channel mode

            RigidDrawRecord rec{};
            rec.effect_ptr  = effect;
            rec.submesh_ptr = submesh;
            rec.orig_seq    = static_cast<uint32_t>(stats_.submesh_slots_seen - 1u);

            const auto sm_bufs = read_mesh_submesh_buffers(submesh);
            const auto eff_st  = (effect != nullptr) ? read_mesh_effect_states(effect) : MeshEffectStates{};
            const auto eff_tx  = (effect != nullptr) ? read_mesh_effect_textures(effect) : MeshEffectTextures{};
            const auto mat_tx  = read_mesh_mat_entry_textures(mat);

            if (has_active_skin) {
                rc = RejectCode::ActiveSkin;
                opaque_barrier_deferrable = true;
            } else if (sm_bufs.vb1 != nullptr) {
                rc = RejectCode::SecondVB;
                opaque_barrier_deferrable = true;
            } else if (!custom_b1_ok) {
                rc = RejectCode::CustomB1Bounds;
            } else if (effect == nullptr) {
                rc = RejectCode::EffectNullOrMissing;
            } else {
                rec.shader_prog = eff_st.shader_prog;
                rec.bs_wrapper  = eff_st.blend_state;
                rec.ds_wrapper  = eff_st.ds_state;
                rec.rs_wrapper  = eff_st.rs_state;

                if (rec.shader_prog == nullptr || rec.bs_wrapper == nullptr ||
                    rec.ds_wrapper == nullptr || rec.rs_wrapper == nullptr) {
                    rc = RejectCode::EffectNullOrMissing;
                } else {
                    const auto prog_d3d = read_shader_program_d3d(rec.shader_prog);
                    rec.d3d_il = prog_d3d.il;
                    rec.d3d_vs = prog_d3d.vs;
                    rec.d3d_ps = prog_d3d.ps;
                    rec.d3d_bs = read_state_wrapper_d3d(rec.bs_wrapper);
                    rec.d3d_ds = read_state_wrapper_d3d(rec.ds_wrapper);
                    rec.d3d_rs = read_state_wrapper_d3d(rec.rs_wrapper);

                    if (rec.d3d_il == nullptr || rec.d3d_vs == nullptr || rec.d3d_ps == nullptr ||
                        rec.d3d_bs == nullptr || rec.d3d_ds == nullptr || rec.d3d_rs == nullptr) {
                        rc = RejectCode::EffectNullOrMissing;
                    } else if (!check_blend_opaque_cached(rec.d3d_bs)) {
                        rc = RejectCode::BlendOrA2C;
                    } else if (!check_depth_opaque_cached(rec.d3d_ds, &rec.depth_func)) {
                        rc = RejectCode::DepthStencil;
                    } else if (eff_tx.has_wpo_tex > 0) {
                        // Exact replay of WPO VS SRV/Sampler bind (0x01c45c44..0x01c45c8a & 0x01eb99f1..0x01eb9acf).
                        // effect->wpo_sampler (+0x40) IS SGfxSamplerState** (array ptr, count at +0x4c)!
                        const int32_t wpo_id = mat_tx.wpo;
                        void* const* wpo_smp_tbl = eff_tx.wpo_sampler;
                        void* wpo_smp = (wpo_smp_tbl != nullptr) ? wpo_smp_tbl[0] : nullptr;
                        uint32_t wpo_slot = 0u;
                        if (wpo_smp != nullptr) {
                            wpo_slot = read_sampler_slot_idx(wpo_smp);
                            if (wpo_slot >= d3d_const::kMaxVsSrvSlots) {
                                rc = RejectCode::SamplerSlotOob;
                            }
                        }
                        if (rc == RejectCode::Ok) {
                            void* wpo_gfx_tex = nullptr;
                            if (wpo_id >= 0) {
                                wpo_gfx_tex = resolve_tex_fast_readonly(tex_mgr, wpo_id);
                                if (wpo_gfx_tex == nullptr) {
                                    rc = RejectCode::WpoTexUnresolved;
                                    opaque_barrier_deferrable = true;
                                }
                            }
                            if (rc == RejectCode::Ok) {
                                if (wpo_id >= 0) {
                                    batch_saw_pos_wpo = true;
                                }
                                rec.has_wpo_tex   = 1u;
                                rec.wpo_skip_bind = (cfg_.diag_skip_wpo_neg && wpo_id < 0 && !batch_saw_pos_wpo) ? 1u : 0u;
                                rec.wpo_tex       = { wpo_smp, resolve_tex_redirect(wpo_gfx_tex), wpo_slot, static_cast<uint8_t>(wpo_id < 0 ? 1u : 0u) };
                            }
                        }
                    }
                }
            }

            // Check VB0 / IB validity
            if (rc == RejectCode::Ok) {
                void* vb0 = sm_bufs.vb0;
                void* ib  = sm_bufs.ib;
                if (vb0 == nullptr || ib == nullptr) {
                    rc = RejectCode::VbOrIbInvalid;
                } else {
                    const auto vb0_v = read_buffer_common_view(vb0, true);
                    const auto ib_v  = read_buffer_common_view(ib, false);
                    rec.vb0_d3d    = vb0_v.d3d_buf;
                    rec.vb0_stride = vb0_v.stride_or_count;
                    rec.vb0_vcount = vb0_v.vertex_count;
                    rec.ib_d3d     = ib_v.d3d_buf;
                    rec.ib_icount  = ib_v.stride_or_count;
                    if (rec.vb0_d3d == nullptr || rec.ib_d3d == nullptr || rec.ib_icount == 0u) {
                        rc = RejectCode::VbOrIbInvalid;
                    }
                }
            }

            // Resolve standard & custom texture slots (zero-lock fast path)
            if (rc == RejectCode::Ok) {
                const int32_t has_std = eff_tx.has_std_tex;
                const int32_t t0 = mat_tx.diffuse;
                const int32_t t1 = mat_tx.normal;
                const int32_t t2 = mat_tx.specular;
                const auto csrv = read_mesh_object_custom_srv(mesh_obj);

                if (has_std == 0) {
                    if (t0 != -1 || t1 != -1 || t2 != -1) {
                        rc = RejectCode::NoStdTexWithTex;
                    } else {
                        for (uint32_t c = 0u; c < d3d_const::kCustomSrvCount; ++c) {
                            if (csrv.srvs[c] != nullptr) {
                                rc = RejectCode::NoStdTexWithTex;
                                break;
                            }
                        }
                    }
                } else {
                    void* const* smp_tbl = eff_tx.srv_sampler_table;
                    if (smp_tbl == nullptr) {
                        rc = RejectCode::EffectNullOrMissing;
                    } else {
                        const int32_t tids[3] = { t0, t1, t2 };
                        for (uint32_t s = 0u; s < 3u; ++s) {
                            void* gfx_tex = resolve_tex_fast_readonly(tex_mgr, tids[s]);
                            if (tids[s] >= 0 && gfx_tex == nullptr) {
                                rc = RejectCode::TexUnresolved;
                                break;
                            }
                            void* smp = smp_tbl[s];
                            uint32_t d3d_slot = s;
                            if (smp != nullptr) {
                                d3d_slot = read_sampler_slot_idx(smp);
                                if (d3d_slot >= d3d_const::kMaxPsSrvSlots) {
                                    rc = RejectCode::SamplerSlotOob;
                                    break;
                                }
                            }
                            if (tids[s] >= 0) {
                                batch_saw_pos_std[s] = true;
                            }
                            const uint8_t is_neg = static_cast<uint8_t>(tids[s] < 0 ? 1u : 0u);
                            rec.std_skip_bind[rec.std_tex_count] =
                                (!cfg_.diag_bind_neg_std_tex && is_neg != 0u && !batch_saw_pos_std[s]) ? 1u : 0u;
                            rec.std_tex[rec.std_tex_count++] = { smp, resolve_tex_redirect(gfx_tex), d3d_slot, is_neg };
                        }
                    }

                    if (rc == RejectCode::Ok) {
                        const int32_t base_slot = csrv.base_slot;
                        for (uint32_t c = 0u; c < d3d_const::kCustomSrvCount; ++c) {
                            void* ctex = csrv.srvs[c];
                            if (ctex == nullptr) {
                                continue;
                            }
                            if (base_slot < 0 ||
                                base_slot + static_cast<int32_t>(c) >= static_cast<int32_t>(d3d_const::kMaxPsSrvSlots) ||
                                static_cast<uint32_t>(base_slot) + c >= static_cast<uint32_t>(has_std)) {
                                rc = RejectCode::CustomSrvSlotOob;
                                break;
                            }
                            uint32_t d3d_slot = static_cast<uint32_t>(base_slot) + c;
                            void* smp = smp_tbl[d3d_slot];
                            if (smp != nullptr) {
                                d3d_slot = read_sampler_slot_idx(smp);
                                if (d3d_slot >= d3d_const::kMaxPsSrvSlots) {
                                    rc = RejectCode::SamplerSlotOob;
                                    break;
                                }
                            }
                            rec.custom_tex[rec.custom_tex_cnt++] = {
                                smp, resolve_tex_redirect(ctex), d3d_slot
                            };
                        }
                    }
                }
            }

            if (rc != RejectCode::Ok) {
                tally_reject(rc);
                BarrierDrawRecord br{ item, mesh_obj, submesh, mat, effect, eff_idx, opaque_barrier_deferrable ? 1u : 0u };
                if (mode == MeshPipelineMode::Channel && opaque_barrier_deferrable) {
                    // Wait: verify its Blend/DS is truly opaque before deferring past rigid draws!
                    if (effect != nullptr) {
                        void* bs_w = eff_st.blend_state;
                        void* ds_w = eff_st.ds_state;
                        uint32_t b_df = 0u;
                        const bool truly_opaque =
                            bs_w && ds_w &&
                            check_blend_opaque_cached(read_state_wrapper_d3d(bs_w)) &&
                            check_depth_opaque_cached(read_state_wrapper_d3d(ds_w), &b_df) &&
                            (seg_depth_func == 0u || b_df == seg_depth_func);
                        if (truly_opaque) {
                            deferred_barriers_.push_back(br);
                            continue;
                        }
                    }
                }

                // Hard barrier: flush open rigid segment + any deferred barriers BEFORE executing this item!
                if (!flush_now()) {
                    // Map/discard failure mid-batch -> stop safely (partial batch already drawn, return true to avoid double draw)
                    return true;
                }
                flush_deferred_barriers();
                execute_barrier_item(
                    bc.gfx_ctx, bc.renderer, bc.b1_cb, bc.b2_cb, br,
                    vanilla_tex_cache, &batch_saw_pos_wpo,
                    &cur_vs_b1_fc, &cur_ps_b1_fc, &cur_vs_b1_gen, &cur_ps_b1_gen);
                std::memset(vanilla_tex_cache, 0xFF, sizeof(vanilla_tex_cache));
                continue;
            }

            // DepthFunc transition barrier inside reorder modes (COMMUTATIVITY_BARRIERS.md #5)
            if (mode != MeshPipelineMode::InOrder && seg_depth_func != 0u && rec.depth_func != seg_depth_func) {
                ++stats_.reject_depth_func_mismatch;
                if (!flush_now()) {
                    return true;
                }
                flush_deferred_barriers();
            }
            seg_depth_func = rec.depth_func;

            // Stage item b1 payload once & compute exact state key hash
            ensure_item_payload_staged();
            rec.payload_idx  = item_payload_idx;
            rec.stage_mask   = item_stage_mask;
            if (rec.has_wpo_tex != 0u) {
                if (rec.wpo_tex.gfx_tex != nullptr) ++stats_.wpo_tex_id_pos_eligible;
                else ++stats_.wpo_tex_id_neg_eligible;
            }
            // Hash keys are only consumed by grouping modes. In the ordered pass
            // records_same_state still checks every byte of the payload tail.
            if (mode != MeshPipelineMode::InOrder) {
                rec.b1_tail_hash = inst_active
                    ? fnv1a_64(b1_tail_bytes(staged_payloads_[item_payload_idx]), d3d_const::kMeshB1PayloadBytes - 64u)
                    : 0u;

                uint64_t h = 14695981039346656037ULL;
                h = mix64(h, reinterpret_cast<uintptr_t>(rec.effect_ptr));
                h = mix64(h, reinterpret_cast<uintptr_t>(rec.vb0_d3d));
                h = mix64(h, reinterpret_cast<uintptr_t>(rec.ib_d3d));
                h = mix64(h, (static_cast<uint64_t>(rec.vb0_stride) << 32) | rec.ib_icount);
                h = mix64(h, (static_cast<uint64_t>(rec.stage_mask) << 32) | rec.depth_func);
                h = mix64(h, (static_cast<uint64_t>(rec.has_wpo_tex) << 32) | (static_cast<uint64_t>(rec.wpo_skip_bind) << 24) | (static_cast<uint64_t>(rec.std_tex_count) << 16) | rec.custom_tex_cnt);
                if (rec.has_wpo_tex != 0u) {
                    if (rec.wpo_skip_bind == 0u) {
                        h = mix64(h, reinterpret_cast<uintptr_t>(rec.wpo_tex.gfx_tex));
                        h = mix64(h, reinterpret_cast<uintptr_t>(rec.wpo_tex.sampler_wrapper));
                        h = mix64(h, rec.wpo_tex.d3d_slot);
                    }

                }
                for (uint32_t i = 0u; i < rec.std_tex_count; ++i) {
                    h = mix64(h, rec.std_skip_bind[i]);
                    if (rec.std_skip_bind[i] == 0u) {
                        h = mix64(h, reinterpret_cast<uintptr_t>(rec.std_tex[i].gfx_tex));
                        h = mix64(h, reinterpret_cast<uintptr_t>(rec.std_tex[i].sampler_wrapper));
                        h = mix64(h, rec.std_tex[i].d3d_slot);
                    }
                }
                for (uint32_t i = 0u; i < rec.custom_tex_cnt; ++i) {
                    h = mix64(h, reinterpret_cast<uintptr_t>(rec.custom_tex[i].gfx_tex));
                    h = mix64(h, reinterpret_cast<uintptr_t>(rec.custom_tex[i].sampler_wrapper));
                    h = mix64(h, rec.custom_tex[i].d3d_slot);
                }
                if (inst_active && mode != MeshPipelineMode::InOrder) {
                    h = mix64(h, rec.b1_tail_hash);
                }
                rec.state_hash = h;
            }

            rigid_records_.push_back(rec);

            if ((mode == MeshPipelineMode::Window64 && rigid_records_.size() >= 64u) ||
                (cfg_.diag_flush_after_n > 0u && rigid_records_.size() >= cfg_.diag_flush_after_n)) {
                if (!flush_now()) {
                    return true;
                }
            }

            if (circuit_breaker_flag_.load(std::memory_order_acquire)) {
                break;
            }
        }
        if (circuit_breaker_flag_.load(std::memory_order_acquire)) {
            break;
        }
    }

    (void)flush_now();
    flush_deferred_barriers();

    // 3. Exact exit state restore (matching 0x01c45efe..0x01c45f3b)
    const auto restore_st = read_mesh_renderer_restore_states(bc.renderer);
    if (cbs_.set_rs_state) {
        cbs_.set_rs_state(bc.gfx_ctx, restore_st.rs);
    }
    if (cbs_.set_ds_state) {
        cbs_.set_ds_state(bc.gfx_ctx, restore_st.ds);
    }

    if (cfg_.verify_mode) {
        ++stats_.verify_conservation_checks;
        const uint64_t seen_d = stats_.submesh_slots_seen - batch_seen_before;
        const uint64_t skip_d = stats_.skipped_wrong_queue - batch_skipped_before;
        const uint64_t elig_d = stats_.eligible_draws_emitted - batch_eligible_before;
        const uint64_t barr_d = stats_.barrier_draws_emitted - batch_barrier_before;
        if (!circuit_breaker_flag_.load(std::memory_order_acquire) &&
            (skip_d + elig_d + barr_d != seen_d)) {
            record_verify_mismatch(
                "conservation mismatch: seen=%llu skip=%llu elig=%llu barr=%llu",
                static_cast<unsigned long long>(seen_d),
                static_cast<unsigned long long>(skip_d),
                static_cast<unsigned long long>(elig_d),
                static_cast<unsigned long long>(barr_d));
        }
    }

    ++stats_.batches_handled;
    return true;
}

void MeshPipelineCore::shutdown(bool process_terminating) noexcept {
    release_com_resources(!process_terminating);
    cap_state_ = CapState::Unchecked;
    bound_dev_ = nullptr;
}

MeshPipelineStats MeshPipelineCore::stats() const noexcept {
    MeshPipelineStats s       = stats_;
    s.enabled                 = enabled_flag_.load(std::memory_order_acquire);
    s.circuit_breaker_tripped = circuit_breaker_flag_.load(std::memory_order_acquire);
    return s;
}

// ============================================================================
// Live Stellaris v4.6.2 Pluggable Runtime (0 hooks on v3.14 & unknown binaries)
// ============================================================================

namespace {

struct LiveRuntime {
    uintptr_t                        exe_base         = 0u;
    bool                             installed        = false;
    bool                             via_bridge       = false;
    uint32_t                         target_ver       = 0u;
    uint32_t                         hooks_ok         = 0u;
    uint32_t                         hooks_failed     = 0u;
    MeshPipelineCallbacks            cbs{};
    MeshPipelineCore                 core;
};

LiveRuntime g_rt{};

inline bool read_pe_identity(uintptr_t base, uint32_t* out_ts, uint32_t* out_img_sz) noexcept {
    if (!mts_is_readable_range(base, 0x400u)) {
        return false;
    }
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0 || dos->e_lfanew > 0x1000) {
        return false;
    }
    const uintptr_t nt_addr = base + static_cast<uintptr_t>(dos->e_lfanew);
    if (!mts_is_readable_range(nt_addr, sizeof(IMAGE_NT_HEADERS64))) {
        return false;
    }
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(nt_addr);
    if (nt->Signature != IMAGE_NT_SIGNATURE || nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        return false;
    }
    *out_ts     = nt->FileHeader.TimeDateStamp;
    *out_img_sz = nt->OptionalHeader.SizeOfImage;
    return true;
}

inline bool execute_live_batch(
    void*   renderer,
    void*   cam,
    int32_t pass,
    uint8_t /*arg4*/,
    uint8_t is_trans,
    void*   live_imm_ctx,
    void*   live_dev,
    void*   live_b1_cb,
    void*   orig_update_cb,
    void*   orig_set_cb,
    void*   ensure_ctx_ready,
    void*   allowed_dyn_cb_set_cb) noexcept
{
    if (!g_rt.installed || g_rt.target_ver != 462u || g_rt.exe_base == 0u) {
        return false;
    }
    if (pass != 1 || is_trans != 0u) {
        return false;
    }
    if (!g_rt.core.is_enabled()) {
        return false;
    }
    if (!verify_dx11_dispatch_table(g_rt.exe_base, allowed_dyn_cb_set_cb)) {
        g_rt.core.record_dx11_mismatch_fallback();
        return false;
    }

    // Read SGfxContext and live immediate D3D11 context/device fresh on EVERY batch
    // from SGfxMasterDevice ([0x034712f0]); never pin a stale original device!
    using FnGetMaster = void* (__fastcall*)();
    using FnGetCtx    = void* (__fastcall*)(void*);
    auto fn_master = reinterpret_cast<FnGetMaster>(load_slot_ptr(g_rt.exe_base, v462_rva::kSlotGetMasterDev));
    auto fn_ctx    = reinterpret_cast<FnGetCtx>(load_slot_ptr(g_rt.exe_base, v462_rva::kSlotGetGfxCtx));
    void* master = fn_master ? fn_master() : nullptr;
    void* gfx_ctx = (master && fn_ctx) ? fn_ctx(master) : nullptr;
    if (master == nullptr || gfx_ctx == nullptr) {
        return false;
    }
    void* cur_imm_ctx = ptr_at(master, SGfxMasterDeviceLayout::kImmD3dContextOffset);
    void* cur_dev     = ptr_at(master, SGfxMasterDeviceLayout::kD3dDeviceOffset);
    if (cur_imm_ctx != nullptr) live_imm_ctx = cur_imm_ctx;
    if (cur_dev != nullptr)     live_dev     = cur_dev;

    const uint8_t* q_entry = reinterpret_cast<const uint8_t*>(
        g_rt.exe_base + v462_rva::kOpaqueQueueBase + static_cast<size_t>(pass) * SGfxMeshQueueLayout::kKnownExactSize);
    const void* q_items = ptr_at(q_entry, SGfxMeshQueueLayout::kItemsOffset);
    const int32_t q_cnt = mts::sdk::read_field<int32_t>(q_entry, SGfxMeshQueueLayout::kCountOffset);

    // Refresh LIVE unhooked trampoline callbacks on BOTH g_rt.cbs AND g_rt.core!
    // Critical fix4: previously only g_rt.cbs was updated, leaving g_rt.core calling
    // detoured 0x01eb7e70 (hk_GfxUpdateCB) paired with raw 0x01eb7fe0 (bypassing hk_GfxSetCB)
    // on every barrier draw — causing all 55,548 barriers to bind stale b1_cb->current_buf!
    const auto eff_update_cb = orig_update_cb
        ? reinterpret_cast<mts::mesh_cb::FnGfxUpdateCB>(orig_update_cb)
        : reinterpret_cast<mts::mesh_cb::FnGfxUpdateCB>(g_rt.exe_base + v462_rva::kFnUpdateCBDX11);
    const auto eff_set_cb = orig_set_cb
        ? reinterpret_cast<mts::mesh_cb::FnGfxSetCB>(orig_set_cb)
        : reinterpret_cast<mts::mesh_cb::FnGfxSetCB>(g_rt.exe_base + v462_rva::kFnSetCBDX11);
    const auto eff_ensure_ctx_ready = ensure_ctx_ready
        ? reinterpret_cast<mts::mesh_cb::FnGfxEnsureCtxReady>(ensure_ctx_ready)
        : reinterpret_cast<mts::mesh_cb::FnGfxEnsureCtxReady>(g_rt.exe_base + mts::mesh_cb::v462_rva::kGfxEnsureCtxReady);
    g_rt.cbs.orig_update_cb   = eff_update_cb;
    g_rt.cbs.orig_set_cb      = eff_set_cb;
    g_rt.cbs.ensure_ctx_ready = eff_ensure_ctx_ready;
    g_rt.core.set_runtime_cb_helpers(eff_update_cb, eff_set_cb, eff_ensure_ctx_ready);

    MeshPipelineBatchContext bc{};
    bc.renderer       = renderer;
    bc.cam            = cam;
    bc.gfx_ctx        = gfx_ctx;
    bc.live_imm_ctx   = live_imm_ctx;
    bc.live_dev       = live_dev;
    bc.b0_cb          = *reinterpret_cast<void* const*>(g_rt.exe_base + v462_rva::kMeshCbB0Ptr);
    bc.b1_cb          = live_b1_cb ? live_b1_cb : *reinterpret_cast<void* const*>(g_rt.exe_base + v462_rva::kMeshCbB1Ptr);
    bc.b2_cb          = *reinterpret_cast<void* const*>(g_rt.exe_base + v462_rva::kMeshCbB2Ptr);
    bc.default_effect = reinterpret_cast<void*>(g_rt.exe_base + v462_rva::kDefaultEffect);
    bc.custom_b0_fn   = *reinterpret_cast<void* const*>(g_rt.exe_base + v462_rva::kCustomB0FnPtr);
    bc.custom_b0_ctx  = *reinterpret_cast<void* const*>(g_rt.exe_base + v462_rva::kCustomB0CtxPtr);
    bc.queue_items    = q_items;
    bc.queue_count    = q_cnt;
    bc.pass           = pass;
    bc.is_trans       = is_trans;
    bc.debug_flag     = *reinterpret_cast<const uint8_t*>(g_rt.exe_base + v462_rva::kDebugFlagByte);
    bc.custom_pass_fn = *reinterpret_cast<void* const*>(g_rt.exe_base + v462_rva::kCustomPassFnPtr);
    bc.b0_already_set = false;

    return g_rt.core.execute_opaque_batch(bc);
}

bool bridge_intercept_mesh_batch(
    void*   renderer,
    void*   cam,
    int32_t pass,
    uint8_t arg4,
    uint8_t is_trans,
    void*   live_imm_ctx,
    void*   live_dev,
    void*   live_b1_cb,
    void*   orig_update_cb,
    void*   orig_set_cb,
    void*   ensure_ctx_ready,
    void*   dyn_cb_set_cb_hook_fn,
    bool    dyn_cb_verify_active) noexcept
{
    if (dyn_cb_verify_active) {
        return false; // yield cleanly when MTS_MESH_DYN_CB_VERIFY=1 is running
    }
    return execute_live_batch(
        renderer, cam, pass, arg4, is_trans,
        live_imm_ctx, live_dev, live_b1_cb,
        orig_update_cb, orig_set_cb, ensure_ctx_ready,
        dyn_cb_set_cb_hook_fn);
}

    // Bridge-only mode uses opt_mesh_dyn_cb's hk_MeshDrawBatch exclusively.

} // namespace

MeshPipelineStats get_opt_mesh_pipeline_stats() noexcept {
    MeshPipelineStats s  = g_rt.core.stats();
    s.installed          = g_rt.installed;
    s.via_dyn_cb_bridge  = g_rt.via_bridge;
    s.target_version     = g_rt.target_ver;
    s.hooks_ok           = g_rt.hooks_ok;
    s.hooks_failed       = g_rt.hooks_failed;
    return s;
}

OptModuleResult init_opt_mesh_pipeline(const MtContext& ctx) noexcept {
    OptModuleResult out{};
    out.name = "mesh_pipeline";

    g_rt.exe_base       = ctx.exe_base;
    g_rt.installed      = false;
    g_rt.via_bridge     = false;
    g_rt.target_ver     = 0u;
    g_rt.hooks_ok       = 0u;
    g_rt.hooks_failed   = 0u;

    const bool enabled = mts_env_bool(L"MTS_OPT_MESH_PIPELINE", false);
    if (!enabled) {
        g_rt.core.configure(MeshPipelineConfig{}, MeshPipelineCallbacks{});
        std::snprintf(out.summary, sizeof(out.summary), "disabled (MTS_OPT_MESH_PIPELINE=0)");
        return out;
    }
    out.enabled = true;

    uint32_t ts = 0u, img_sz = 0u;
    if (!read_pe_identity(ctx.exe_base, &ts, &img_sz)) {
        out.hooks_failed  = 1u;
        g_rt.hooks_failed = 1u;
        std::snprintf(out.summary, sizeof(out.summary), "PE header unreadable");
        return out;
    }

    if (ts != kPeTimeDateStamp || img_sz != kPeSizeOfImage) {
        g_rt.core.configure(MeshPipelineConfig{}, MeshPipelineCallbacks{});
        std::snprintf(out.summary, sizeof(out.summary), "passthrough (ts=0x%08x sz=0x%08x)", ts, img_sz);
        return out;
    }
    g_rt.target_ver = 462u;

    // Verify 12B signatures for every referenced engine helper
    struct SigCheck { uint32_t rva; const uint8_t* sig; const char* name; };
    const SigCheck checks[] = {
        { v462_rva::kMeshDrawBatch, v462_rva::kSigMeshDrawBatch, "MeshDrawBatch" },
        { v462_rva::kBindStdTex,    v462_rva::kSigBindStdTex,    "BindStdTex" },
        { v462_rva::kGetTextureObj, v462_rva::kSigGetTextureObj, "GetTextureObj" },
        { v462_rva::kSetupB0PartA,  v462_rva::kSigSetupB0PartA,  "SetupB0PartA" },
        { v462_rva::kSetupB0PartB,  v462_rva::kSigSetupB0PartB,  "SetupB0PartB" },
    };
    for (const auto& sc : checks) {
        if (sc.rva == v462_rva::kMeshDrawBatch && mts::mesh_cb::is_opt_mesh_dyn_cb_installed()) {
            if (mts::mesh_cb::verify_owned_mesh_draw_batch(ctx.exe_base, v462_rva::kSigMeshDrawBatch)) continue;
            out.hooks_failed = g_rt.hooks_failed = 1u;
            std::snprintf(out.summary, sizeof(out.summary), "unverified MeshDrawBatch bridge");
            return out;
        }
        const uintptr_t va = ctx.exe_base + sc.rva;
        if (!mts_is_readable_range(va, 12u) ||
            std::memcmp(reinterpret_cast<const void*>(va), sc.sig, 12u) != 0) {
            out.hooks_failed  = 1u;
            g_rt.hooks_failed = 1u;
            std::snprintf(out.summary, sizeof(out.summary), "signature mismatch on %s", sc.name);
            return out;
        }
    }

    MeshPipelineMode req_mode = MeshPipelineMode::InOrder;
    (void)parse_mode_env(&req_mode);
    const bool allow_reorder = mts_env_bool(L"MTS_OPT_MESH_PIPELINE_ALLOW_Z_EQUAL_REORDER", false);
    const bool verify_mode   = mts_env_bool(L"MTS_OPT_MESH_PIPELINE_VERIFY", false);

    int ring_mb = mts_env_int(L"MTS_MESH_PIPELINE_RING_MB", 32);
    if (ring_mb < 1)   ring_mb = 1;
    if (ring_mb > 128) ring_mb = 128;

    int max_disc = mts_env_int(L"MTS_MESH_PIPELINE_MAX_DISCARDS", 8);
    if (max_disc < 1)  max_disc = 1;
    if (max_disc > 64) max_disc = 64;

    int min_batch = mts_env_int(L"MTS_OPT_MESH_PIPELINE_MIN_BATCH", 8);
    if (min_batch < 1)    min_batch = 1;
    if (min_batch > 4096) min_batch = 4096;

    int verify_stride = mts_env_int(L"MTS_OPT_MESH_PIPELINE_VERIFY_STRIDE", 512);
    if (verify_stride < 1) verify_stride = 1;

    int flush_after_n = mts_env_int(L"MTS_OPT_MESH_PIPELINE_FLUSH_AFTER_N", 0);
    if (flush_after_n < 0) flush_after_n = 0;

    MeshPipelineConfig cfg{};
    cfg.enabled                    = true;
    cfg.allow_z_equal_reorder      = allow_reorder;
    cfg.verify_mode                = verify_mode;
    cfg.requested_mode             = req_mode;
    cfg.preferred_ring_bytes       = static_cast<uint32_t>(ring_mb) * 1024u * 1024u;
    cfg.min_ring_bytes             = 64u * 1024u;
    cfg.max_discards_per_frame     = static_cast<uint32_t>(max_disc);
    cfg.min_batch_items            = static_cast<uint32_t>(min_batch);
    cfg.verify_gpu_readback_stride = static_cast<uint32_t>(verify_stride);
    cfg.diag_skip_wpo_neg          = mts_env_bool(L"MTS_OPT_MESH_PIPELINE_SKIP_WPO_NEG", true);
    cfg.diag_bind_neg_std_tex      = mts_env_bool(L"MTS_OPT_MESH_PIPELINE_BIND_NEG_STD_TEX", true);
    cfg.diag_force_state_bind      = mts_env_bool(L"MTS_OPT_MESH_PIPELINE_FORCE_STATE_BIND", false);
    cfg.diag_no_b1_reuse           = mts_env_bool(L"MTS_OPT_MESH_PIPELINE_NO_B1_REUSE", false);
    cfg.diag_no_b1_stage_skip      = mts_env_bool(L"MTS_OPT_MESH_PIPELINE_NO_B1_STAGE_SKIP", false);
    cfg.diag_barrier_bypass_all    = mts_env_bool(L"MTS_OPT_MESH_PIPELINE_BARRIER_BYPASS_ALL", false);
    cfg.diag_flush_after_n         = static_cast<uint32_t>(flush_after_n);

    MeshPipelineCallbacks cbs{};
    cbs.bind_std_tex      = reinterpret_cast<FnMeshBindStdTex>(ctx.exe_base + v462_rva::kBindStdTex);
    cbs.get_tex_obj       = reinterpret_cast<FnMeshGetTexObj>(ctx.exe_base + v462_rva::kGetTextureObj);
    cbs.setup_b0_a        = reinterpret_cast<FnMeshSetupB0A>(ctx.exe_base + v462_rva::kSetupB0PartA);
    cbs.setup_b0_b        = reinterpret_cast<FnMeshSetupB0B>(ctx.exe_base + v462_rva::kSetupB0PartB);
    cbs.orig_update_cb    = reinterpret_cast<mts::mesh_cb::FnGfxUpdateCB>(ctx.exe_base + v462_rva::kFnUpdateCBDX11);
    cbs.orig_set_cb       = reinterpret_cast<mts::mesh_cb::FnGfxSetCB>(ctx.exe_base + v462_rva::kFnSetCBDX11);
    cbs.orig_draw_indexed = reinterpret_cast<mts::mesh_cb::FnGfxDrawIndexed>(ctx.exe_base + v462_rva::kFnDrawIndexedDX11);
    cbs.ensure_ctx_ready  = reinterpret_cast<mts::mesh_cb::FnGfxEnsureCtxReady>(ctx.exe_base + mts::mesh_cb::v462_rva::kGfxEnsureCtxReady);
    cbs.set_blend_state   = reinterpret_cast<FnGfxSetStateObj>(ctx.exe_base + v462_rva::kFnSetBlendStateDX11);
    cbs.set_ds_state      = reinterpret_cast<FnGfxSetStateObj>(ctx.exe_base + v462_rva::kFnSetDepthStencilDX11);
    cbs.set_rs_state      = reinterpret_cast<FnGfxSetStateObj>(ctx.exe_base + v462_rva::kFnSetRasterizerDX11);
    cbs.set_shader_prog   = reinterpret_cast<FnGfxSetShaderPrg>(ctx.exe_base + v462_rva::kFnSetShaderProgDX11);
    cbs.set_srv           = reinterpret_cast<FnGfxSetSRV>(ctx.exe_base + v462_rva::kFnSetSRVDX11);
    cbs.set_vb            = reinterpret_cast<FnGfxSetVB>(ctx.exe_base + v462_rva::kFnSetVBDX11);
    cbs.set_ib            = reinterpret_cast<FnGfxSetIB>(ctx.exe_base + v462_rva::kFnSetIBDX11);
    cbs.set_topo          = reinterpret_cast<FnGfxSetTopo>(ctx.exe_base + v462_rva::kFnSetTopoDX11);
    g_rt.cbs = cbs;
    g_rt.core.configure(cfg, cbs);

    // Zero-RVA-overlap collaboration with opt_mesh_dyn_cb:
    // opt_mesh_dyn_cb is the sole detour owner of CPdxMeshObject::DrawBatch (0x01c45740).
    // When opt_mesh_dyn_cb is inactive, request bridge-only install of that single detour.
    const bool dyn_cb_was_installed = mts::mesh_cb::is_opt_mesh_dyn_cb_installed();
    if (!dyn_cb_was_installed && !mts::mesh_cb::install_mesh_draw_batch_bridge_only(ctx)) {
        g_rt.hooks_failed = 1u;
        out.hooks_failed  = 1u;
        std::snprintf(out.summary, sizeof(out.summary), "failed to acquire MeshDrawBatch bridge");
        return out;
    }
    mts::mesh_cb::set_mesh_draw_batch_interceptor(&bridge_intercept_mesh_batch);
    g_rt.via_bridge = true;
    g_rt.installed  = true;
    g_rt.hooks_ok   = dyn_cb_was_installed ? 0u : 1u;

    out.installed    = true;
    out.hooks_ok     = g_rt.hooks_ok;
    out.hooks_failed = 0u;
    const MeshPipelineMode eff = effective_mode_for(req_mode, allow_reorder);
    std::snprintf(
        out.summary, sizeof(out.summary),
        "mode=%s(req=%s) reorder=%d ring=%dMiB verify=%d bridge=%d hooks=%u",
        mode_name(eff), mode_name(req_mode), allow_reorder ? 1 : 0,
        ring_mb, verify_mode ? 1 : 0, g_rt.via_bridge ? 1 : 0, g_rt.hooks_ok);
    return out;
}

void set_opt_mesh_pipeline_runtime_enabled(bool enabled) noexcept {
    if (g_rt.installed) g_rt.core.set_enabled(enabled);
}

bool is_opt_mesh_pipeline_runtime_enabled() noexcept {
    return g_rt.installed && g_rt.core.is_enabled();
}

void shutdown_opt_mesh_pipeline(bool process_terminating) noexcept {
    if (!g_rt.installed) {
        return;
    }
    if (g_rt.via_bridge) {
        mts::mesh_cb::set_mesh_draw_batch_interceptor(nullptr);
    }
    g_rt.core.shutdown(process_terminating);
    g_rt.installed  = false;
    g_rt.via_bridge = false;
}

void append_opt_mesh_pipeline_json(char* buf, size_t buf_cap, size_t* pos) noexcept {
    if (!buf || !pos || buf_cap <= 1u || *pos >= buf_cap - 1u) {
        return;
    }
    const MeshPipelineStats s = get_opt_mesh_pipeline_stats();
    mts_json_appendf(
        buf, buf_cap, pos,
        "{"
        "\"enabled\": %s, "
        "\"installed\": %s, "
        "\"via_dyn_cb_bridge\": %s, "
        "\"verify_mode\": %s, "
        "\"allow_z_equal_reorder\": %s, "
        "\"cap_checked\": %s, "
        "\"cap_supported\": %s, "
        "\"partial_copy_supported\": %s, "
        "\"circuit_breaker_tripped\": %s, "
        "\"requested_mode\": \"%s\", "
        "\"effective_mode\": \"%s\", "
        "\"target_version\": %u, "
        "\"hooks_ok\": %u, "
        "\"hooks_failed\": %u, "
        "\"ring_capacity_bytes\": %u, "
        "\"ring_capacity_slots\": %u, "
        "\"batches_entered\": %llu, "
        "\"batches_handled\": %llu, "
        "\"batches_fallback_small\": %llu, "
        "\"batches_fallback_dx11_mismatch\": %llu, "
        "\"batches_fallback_debug_or_custom\": %llu, "
        "\"batches_fallback_non_opaque_pass\": %llu, "
        "\"batches_fallback_cap_or_device\": %llu, "
        "\"batches_fallback_discard_cap\": %llu, "
        "\"batches_fallback_map_failure\": %llu, "
        "\"batches_fallback_circuit_breaker\": %llu, "
        "\"batches_fallback_barrier_mixed\": %llu, "
        "\"submesh_slots_seen\": %llu, "
        "\"skipped_wrong_queue\": %llu, "
        "\"eligible_draws_emitted\": %llu, "
        "\"barrier_draws_emitted\": %llu, "
        "\"segments_flushed\": %llu, "
        "\"reorder_groups_formed\": %llu, "
        "\"b1_slices_allocated\": %llu, "
        "\"b1_slices_reused_multi_submesh\": %llu, "
        "\"batched_map_no_overwrite\": %llu, "
        "\"batched_map_discard\": %llu, "
        "\"d3d_prog_switches\": %llu, "
        "\"d3d_bs_switches\": %llu, "
        "\"d3d_ds_switches\": %llu, "
        "\"d3d_rs_switches\": %llu, "
        "\"d3d_vb_ib_switches\": %llu, "
        "\"d3d_srv_switches\": %llu, "
        "\"d3d_sampler_switches\": %llu, "
        "\"d3d_vs_srv_switches\": %llu, "
        "\"d3d_vs_sampler_switches\": %llu, "
        "\"wpo_tex_id_neg_eligible\": %llu, "
        "\"wpo_tex_id_pos_eligible\": %llu, "
        "\"d3d_cb1_vs_binds\": %llu, "
        "\"d3d_cb1_ps_binds\": %llu, "
        "\"d3d_draw_indexed_calls\": %llu, "
        "\"d3d_draw_indexed_instanced_calls\": %llu, "
        "\"inst_instances_emitted\": %llu, "
        "\"inst_draws_saved\": %llu, "
        "\"inst_singletons_fallback\": %llu, "
        "\"inst_max_count_seen\": %llu, "
        "\"inst_distinct_matrix_batches\": %llu, "
        "\"inst_shader_fallback\": %llu, "
        "\"inst_ring_fallback\": %llu, "
        "\"reject_transparent_obj\": %llu, "
        "\"reject_transparent_submesh\": %llu, "
        "\"reject_active_skin\": %llu, "
        "\"reject_second_vb\": %llu, "
        "\"reject_effect_null_or_missing\": %llu, "
        "\"reject_blend_or_a2c\": %llu, "
        "\"reject_depth_stencil\": %llu, "
        "\"reject_depth_func_mismatch\": %llu, "
        "\"reject_wpo_tex\": %llu, "
        "\"reject_wpo_tex_unresolved\": %llu, "
        "\"reject_no_std_tex_with_tex\": %llu, "
        "\"reject_tex_unresolved\": %llu, "
        "\"reject_custom_b1_bounds\": %llu, "
        "\"reject_custom_srv_slot_oob\": %llu, "
        "\"reject_sampler_slot_oob\": %llu, "
        "\"reject_vb_or_ib_invalid\": %llu, "
        "\"verify_draws_checked\": %llu, "
        "\"verify_vs_cb1_checks\": %llu, "
        "\"verify_ps_cb1_checks\": %llu, "
        "\"verify_cpu_shadow_checks\": %llu, "
        "\"verify_tail_zero_checks\": %llu, "
        "\"verify_gpu_staging_readbacks\": %llu, "
        "\"verify_conservation_checks\": %llu, "
        "\"verify_mismatches\": %llu, "
        "\"stale_cb_callback_refreshes\": %llu, "
        "\"barrier_b1_updates\": %llu, "
        "\"barrier_b2_updates\": %llu, "
        "\"barrier_wpo_binds\": %llu, "
        "\"barrier_wpo_neg_skips\": %llu, "
        "\"barrier_custom_srv_binds\": %llu, "
        "\"barrier_vb1_draws\": %llu, "
        "\"fast_wpo_neg_skips\": %llu, "
        "\"fast_std_tex_neg_binds\": %llu, "
        "\"fast_std_tex_neg_skips\": %llu, "
        "\"fast_custom_srv_binds\": %llu, "
        "\"b1_stage_mask_2_draws\": %llu, "
        "\"b1_stage_mask_3_draws\": %llu, "
        "\"diag_skip_wpo_neg\": %s, "
        "\"diag_bind_neg_std_tex\": %s, "
        "\"diag_force_state_bind\": %s, "
        "\"diag_no_b1_reuse\": %s, "
        "\"diag_no_b1_stage_skip\": %s, "
        "\"diag_barrier_bypass_all\": %s, "
        "\"diag_flush_after_n\": %u"
        "}",
        s.enabled ? "true" : "false",
        s.installed ? "true" : "false",
        s.via_dyn_cb_bridge ? "true" : "false",
        s.verify_mode ? "true" : "false",
        s.allow_z_equal_reorder ? "true" : "false",
        s.cap_checked ? "true" : "false",
        s.cap_supported ? "true" : "false",
        s.partial_copy_supported ? "true" : "false",
        s.circuit_breaker_tripped ? "true" : "false",
        mode_name(s.requested_mode),
        mode_name(s.effective_mode),
        s.target_version,
        s.hooks_ok,
        s.hooks_failed,
        s.ring_capacity_bytes,
        s.ring_capacity_slots,
        static_cast<unsigned long long>(s.batches_entered),
        static_cast<unsigned long long>(s.batches_handled),
        static_cast<unsigned long long>(s.batches_fallback_small),
        static_cast<unsigned long long>(s.batches_fallback_dx11_mismatch),
        static_cast<unsigned long long>(s.batches_fallback_debug_or_custom),
        static_cast<unsigned long long>(s.batches_fallback_non_opaque_pass),
        static_cast<unsigned long long>(s.batches_fallback_cap_or_device),
        static_cast<unsigned long long>(s.batches_fallback_discard_cap),
        static_cast<unsigned long long>(s.batches_fallback_map_failure),
        static_cast<unsigned long long>(s.batches_fallback_circuit_breaker),
        static_cast<unsigned long long>(s.batches_fallback_barrier_mixed),
        static_cast<unsigned long long>(s.submesh_slots_seen),
        static_cast<unsigned long long>(s.skipped_wrong_queue),
        static_cast<unsigned long long>(s.eligible_draws_emitted),
        static_cast<unsigned long long>(s.barrier_draws_emitted),
        static_cast<unsigned long long>(s.segments_flushed),
        static_cast<unsigned long long>(s.reorder_groups_formed),
        static_cast<unsigned long long>(s.b1_slices_allocated),
        static_cast<unsigned long long>(s.b1_slices_reused_multi_submesh),
        static_cast<unsigned long long>(s.batched_map_no_overwrite),
        static_cast<unsigned long long>(s.batched_map_discard),
        static_cast<unsigned long long>(s.d3d_prog_switches),
        static_cast<unsigned long long>(s.d3d_bs_switches),
        static_cast<unsigned long long>(s.d3d_ds_switches),
        static_cast<unsigned long long>(s.d3d_rs_switches),
        static_cast<unsigned long long>(s.d3d_vb_ib_switches),
        static_cast<unsigned long long>(s.d3d_srv_switches),
        static_cast<unsigned long long>(s.d3d_sampler_switches),
        static_cast<unsigned long long>(s.d3d_vs_srv_switches),
        static_cast<unsigned long long>(s.d3d_vs_sampler_switches),
        static_cast<unsigned long long>(s.wpo_tex_id_neg_eligible),
        static_cast<unsigned long long>(s.wpo_tex_id_pos_eligible),
        static_cast<unsigned long long>(s.d3d_cb1_vs_binds),
        static_cast<unsigned long long>(s.d3d_cb1_ps_binds),
        static_cast<unsigned long long>(s.d3d_draw_indexed_calls),
        static_cast<unsigned long long>(s.d3d_draw_indexed_instanced_calls),
        static_cast<unsigned long long>(s.inst_instances_emitted),
        static_cast<unsigned long long>(s.inst_draws_saved),
        static_cast<unsigned long long>(s.inst_singletons_fallback),
        static_cast<unsigned long long>(s.inst_max_count_seen),
        static_cast<unsigned long long>(s.inst_distinct_matrix_batches),
        static_cast<unsigned long long>(s.inst_shader_fallback),
        static_cast<unsigned long long>(s.inst_ring_fallback),
        static_cast<unsigned long long>(s.reject_transparent_obj),
        static_cast<unsigned long long>(s.reject_transparent_submesh),
        static_cast<unsigned long long>(s.reject_active_skin),
        static_cast<unsigned long long>(s.reject_second_vb),
        static_cast<unsigned long long>(s.reject_effect_null_or_missing),
        static_cast<unsigned long long>(s.reject_blend_or_a2c),
        static_cast<unsigned long long>(s.reject_depth_stencil),
        static_cast<unsigned long long>(s.reject_depth_func_mismatch),
        static_cast<unsigned long long>(s.reject_wpo_tex),
        static_cast<unsigned long long>(s.reject_wpo_tex_unresolved),
        static_cast<unsigned long long>(s.reject_no_std_tex_with_tex),
        static_cast<unsigned long long>(s.reject_tex_unresolved),
        static_cast<unsigned long long>(s.reject_custom_b1_bounds),
        static_cast<unsigned long long>(s.reject_custom_srv_slot_oob),
        static_cast<unsigned long long>(s.reject_sampler_slot_oob),
        static_cast<unsigned long long>(s.reject_vb_or_ib_invalid),
        static_cast<unsigned long long>(s.verify_draws_checked),
        static_cast<unsigned long long>(s.verify_vs_cb1_checks),
        static_cast<unsigned long long>(s.verify_ps_cb1_checks),
        static_cast<unsigned long long>(s.verify_cpu_shadow_checks),
        static_cast<unsigned long long>(s.verify_tail_zero_checks),
        static_cast<unsigned long long>(s.verify_gpu_staging_readbacks),
        static_cast<unsigned long long>(s.verify_conservation_checks),
        static_cast<unsigned long long>(s.verify_mismatches),
        static_cast<unsigned long long>(s.stale_cb_callback_refreshes),
        static_cast<unsigned long long>(s.barrier_b1_updates),
        static_cast<unsigned long long>(s.barrier_b2_updates),
        static_cast<unsigned long long>(s.barrier_wpo_binds),
        static_cast<unsigned long long>(s.barrier_wpo_neg_skips),
        static_cast<unsigned long long>(s.barrier_custom_srv_binds),
        static_cast<unsigned long long>(s.barrier_vb1_draws),
        static_cast<unsigned long long>(s.fast_wpo_neg_skips),
        static_cast<unsigned long long>(s.fast_std_tex_neg_binds),
        static_cast<unsigned long long>(s.fast_std_tex_neg_skips),
        static_cast<unsigned long long>(s.fast_custom_srv_binds),
        static_cast<unsigned long long>(s.b1_stage_mask_2_draws),
        static_cast<unsigned long long>(s.b1_stage_mask_3_draws),
        s.diag_skip_wpo_neg ? "true" : "false",
        s.diag_bind_neg_std_tex ? "true" : "false",
        s.diag_force_state_bind ? "true" : "false",
        s.diag_no_b1_reuse ? "true" : "false",
        s.diag_no_b1_stage_skip ? "true" : "false",
        s.diag_barrier_bypass_all ? "true" : "false",
        s.diag_flush_after_n);
}

} // namespace mts::mesh_pipe
