#include "opt_mesh_dyn_cb.h"

#include <algorithm>
#include <atomic>
#include <cstdarg>
#include <cstdio>
#include <cstring>

#include "mts_sdk/units.h"
#include "win64_v462_9281/layouts.g.h"

namespace mts::mesh_cb {

static_assert(std::atomic_ref<void*>::is_always_lock_free, "64-bit pointer atomic_ref must be lock-free");

namespace {

// ============================================================================
// Pure COM Typed Vtable Dispatch Helpers (ZERO d3d11.lib / dxgi.lib / dxguid.lib!)
// ============================================================================

inline const detail_com::ComUnknownVtbl* com_unk_vtbl(void* obj) noexcept {
    return *static_cast<const detail_com::ComUnknownVtbl* const*>(obj);
}

inline const detail_com::ComDeviceVtbl* com_dev_vtbl(void* obj) noexcept {
    return *static_cast<const detail_com::ComDeviceVtbl* const*>(obj);
}

inline const detail_com::ComDeviceContext1Vtbl* com_ctx_vtbl(void* obj) noexcept {
    return *static_cast<const detail_com::ComDeviceContext1Vtbl* const*>(obj);
}

inline void com_safe_release(void*& obj) noexcept {
    if (obj != nullptr) {
        void* p = obj;
        obj = nullptr;
        com_unk_vtbl(p)->Release(p);
    }
}

inline HRESULT com_query_interface(void* obj, const GUID& iid, void** out_iface) noexcept {
    return com_unk_vtbl(obj)->QueryInterface(obj, iid, out_iface);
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

inline HRESULT com_dev_get_removed_reason(void* dev) noexcept {
    return com_dev_vtbl(dev)->GetDeviceRemovedReason(dev);
}

inline void com_ctx_get_device(void* ctx, void** out_dev) noexcept {
    com_ctx_vtbl(ctx)->GetDevice(ctx, out_dev);
}

inline void com_ctx_vs_set_cb(void* ctx, uint32_t slot, uint32_t count, void* const* bufs) noexcept {
    com_ctx_vtbl(ctx)->VSSetConstantBuffers(ctx, slot, count, bufs);
}

inline void com_ctx_ps_set_cb(void* ctx, uint32_t slot, uint32_t count, void* const* bufs) noexcept {
    com_ctx_vtbl(ctx)->PSSetConstantBuffers(ctx, slot, count, bufs);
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

inline void com_ctx_update_subresource(
    void*         ctx,
    void*         dst,
    uint32_t      dst_subres,
    const ComBox* dst_box,
    const void*   src_data,
    uint32_t      row_pitch,
    uint32_t      depth_pitch) noexcept
{
    com_ctx_vtbl(ctx)->UpdateSubresource(
        ctx, dst, dst_subres, dst_box, src_data, row_pitch, depth_pitch);
}

inline uint32_t com_ctx_get_type(void* ctx) noexcept {
    return com_ctx_vtbl(ctx)->GetType(ctx);
}

inline void com_ctx1_copy_subresource_region1(
    void*         ctx1,
    void*         dst,
    uint32_t      dst_subres,
    uint32_t      dst_x,
    uint32_t      dst_y,
    uint32_t      dst_z,
    void*         src,
    uint32_t      src_subres,
    const ComBox* src_box,
    uint32_t      copy_flags) noexcept
{
    com_ctx_vtbl(ctx1)->CopySubresourceRegion1(
        ctx1, dst, dst_subres, dst_x, dst_y, dst_z, src, src_subres, src_box, copy_flags);
}

inline void com_ctx1_vs_set_cb1(
    void*           ctx1,
    uint32_t        slot,
    uint32_t        count,
    void* const*    bufs,
    const uint32_t* first_c,
    const uint32_t* num_c) noexcept
{
    com_ctx_vtbl(ctx1)->VSSetConstantBuffers1(ctx1, slot, count, bufs, first_c, num_c);
}

inline void com_ctx1_ps_set_cb1(
    void*           ctx1,
    uint32_t        slot,
    uint32_t        count,
    void* const*    bufs,
    const uint32_t* first_c,
    const uint32_t* num_c) noexcept
{
    com_ctx_vtbl(ctx1)->PSSetConstantBuffers1(ctx1, slot, count, bufs, first_c, num_c);
}

inline void com_ctx1_vs_get_cb1(
    void*     ctx1,
    uint32_t  slot,
    uint32_t  count,
    void**    bufs,
    uint32_t* first_c,
    uint32_t* num_c) noexcept
{
    com_ctx_vtbl(ctx1)->VSGetConstantBuffers1(ctx1, slot, count, bufs, first_c, num_c);
}

inline void com_ctx1_ps_get_cb1(
    void*     ctx1,
    uint32_t  slot,
    uint32_t  count,
    void**    bufs,
    uint32_t* first_c,
    uint32_t* num_c) noexcept
{
    com_ctx_vtbl(ctx1)->PSGetConstantBuffers1(ctx1, slot, count, bufs, first_c, num_c);
}

// ============================================================================
// Typed Zero-Raw-Offset Engine Field Readers (generated win64_v462_9281 SDK)
// ============================================================================

inline void* read_cb_current_buf(const void* cb_obj) noexcept {
    if (cb_obj == nullptr) {
        return nullptr;
    }
    using Layout = mts::sdk::gen::win64_v462_9281::SGfxConstantBufferLayout;
    static_assert(Layout::kCurrentBufCanRead);
    const std::uintptr_t raw = mts::sdk::read_field<Layout::CurrentBufValueType>(
        cb_obj, Layout::kCurrentBufOffset);
    return reinterpret_cast<void*>(raw);
}

inline int32_t read_cb_num_floats(const void* cb_obj) noexcept {
    if (cb_obj == nullptr) {
        return 0;
    }
    using Layout = mts::sdk::gen::win64_v462_9281::SGfxConstantBufferLayout;
    static_assert(Layout::kNumFloatsCanRead);
    return mts::sdk::read_field<Layout::NumFloatsValueType>(
        cb_obj, Layout::kNumFloatsOffset);
}

inline void* read_sgfx_d3d_context(const void* gfx_ctx) noexcept {
    if (gfx_ctx == nullptr) {
        return nullptr;
    }
    using Layout = mts::sdk::gen::win64_v462_9281::SGfxContextLayout;
    static_assert(Layout::kD3dDeviceContextCanRead);
    const std::uintptr_t raw = mts::sdk::read_field<Layout::D3dDeviceContextValueType>(
        gfx_ctx, Layout::kD3dDeviceContextOffset);
    return reinterpret_cast<void*>(raw);
}

inline void* load_ptr_atomic(void** slot_addr) noexcept {
    return std::atomic_ref<void*>(*slot_addr).load(std::memory_order_acquire);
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

inline bool is_device_lost_hr(HRESULT hr) noexcept {
    return hr == d3d_const::kDxgiErrorDeviceRemoved ||
           hr == d3d_const::kDxgiErrorDeviceHung    ||
           hr == d3d_const::kDxgiErrorDeviceReset;
}

} // namespace

// ============================================================================
// Unified 7-Class D3D11 Resource Creation Taxonomy
// ============================================================================
W1D3dResClass classify_d3d11_buffer_desc(
    uint32_t      byte_width,
    uint32_t      usage,
    uint32_t      bind_flags,
    W1CbSubClass* out_cb_sub) noexcept
{
    if (out_cb_sub) {
        *out_cb_sub = W1CbSubClass::NONE;
    }
    if ((bind_flags & d3d_const::kBindConstantBuffer) != 0u) {
        if (out_cb_sub) {
            if (usage == d3d_const::kUsageDynamic && byte_width >= 224u && byte_width <= 256u) {
                *out_cb_sub = W1CbSubClass::CB_DYN_224_256;
            } else if (usage == d3d_const::kUsageDynamic && byte_width >= 65536u) {
                *out_cb_sub = W1CbSubClass::CB_DYN_RING;
            } else {
                *out_cb_sub = W1CbSubClass::CB_OTHER;
            }
        }
        return W1D3dResClass::CB;
    }
    if ((bind_flags & d3d_const::kBindVertexBuffer) != 0u) {
        return W1D3dResClass::VB;
    }
    if ((bind_flags & d3d_const::kBindIndexBuffer) != 0u) {
        return W1D3dResClass::IB;
    }
    return W1D3dResClass::BUF_OTHER;
}

// ============================================================================
// MeshDynCbCore Implementation
// ============================================================================

void MeshDynCbCore::configure(
    const MeshDynCbConfig&    cfg,
    const MeshDynCbCallbacks& cbs,
    DWORD                     main_tid) noexcept
{
    release_com_resources(true, true);
    cfg_                  = cfg;
    cbs_                  = cbs;
    stats_                = {};
    stats_.enabled        = cfg.enabled;
    stats_.verify_mode    = cfg.verify_mode;

    main_tid_.store(main_tid, std::memory_order_release);
    enabled_flag_.store(cfg.enabled, std::memory_order_release);
    circuit_breaker_flag_.store(false, std::memory_order_release);
    set_cb_table_patched_flag_.store(false, std::memory_order_release);
    dispatch_state_.store(
        static_cast<uint8_t>(DispatchOwnerState::DisabledOrNoTable),
        std::memory_order_release);

    atomic_passthrough_off_thread_.store(0u, std::memory_order_relaxed);
    atomic_passthrough_off_thread_binds_.store(0u, std::memory_order_relaxed);
    atomic_passthrough_unowned_dispatch_.store(0u, std::memory_order_relaxed);

    dispatch_slot_              = nullptr;
    expected_vanilla_fn_        = nullptr;
    our_hook_fn_                = nullptr;
    dispatch_use_vprotect_      = false;
    ever_patched_dispatch_      = false;

    mesh_batch_depth_           = 0;
    tracked_b1_cb_              = nullptr;
    auth_master_imm_ctx_        = nullptr;
    auth_master_dev_            = nullptr;
    last_viewed_sys_            = -999999;
    cap_state_                  = CapState::Unchecked;
    bound_imm_ctx_              = nullptr;
    bound_dev_                  = nullptr;
    ring_needs_initial_discard_ = true;
    ring_cap_slots_             = 0u;
    write_cursor_               = 0u;
    discards_this_frame_        = 0u;
    slots_this_frame_           = 0u;
    std::memset(frame_slots_hist_, 0, sizeof(frame_slots_hist_));
    frame_hist_idx_             = 0u;
    update_seq_                 = 0u;
    last_b1_bind_stage_         = 0u;
    last_b1_bind_slot_          = 1u;
    b1_latest_                  = {};
    for (auto& s : slot_vs_) s = {};
    for (auto& s : slot_ps_) s = {};
    shadow_ring_slices_.clear();
}

void MeshDynCbCore::configure_dispatch_table(
    void** slot_addr,
    void*  expected_vanilla_fn,
    void*  our_hook_fn,
    bool   use_virtual_protect) noexcept
{
    dispatch_slot_         = slot_addr;
    expected_vanilla_fn_   = expected_vanilla_fn;
    our_hook_fn_           = our_hook_fn;
    dispatch_use_vprotect_ = use_virtual_protect;
    ever_patched_dispatch_ = false;
    set_cb_table_patched_flag_.store(false, std::memory_order_release);
    dispatch_state_.store(
        static_cast<uint8_t>(
            slot_addr != nullptr
                ? DispatchOwnerState::UnpatchedWaitingForVanilla
                : DispatchOwnerState::DisabledOrNoTable),
        std::memory_order_release);
}

bool MeshDynCbCore::write_dispatch_slot_checked(void* expected_cur, void* desired_next) noexcept {
    if (dispatch_slot_ == nullptr) {
        return false;
    }
    if (dispatch_use_vprotect_) {
        DWORD old_prot = 0u;
        if (!VirtualProtect(dispatch_slot_, sizeof(void*), PAGE_READWRITE, &old_prot)) {
            return false;
        }
        void* exp = expected_cur;
        const bool ok = std::atomic_ref<void*>(*dispatch_slot_).compare_exchange_strong(
            exp, desired_next, std::memory_order_acq_rel);
        DWORD dummy = 0u;
        VirtualProtect(dispatch_slot_, sizeof(void*), old_prot, &dummy);
        return ok;
    }
    void* exp = expected_cur;
    return std::atomic_ref<void*>(*dispatch_slot_).compare_exchange_strong(
        exp, desired_next, std::memory_order_acq_rel);
}

bool MeshDynCbCore::reconcile_dispatch_ownership(bool allow_patch_or_rehook) noexcept {
    if (dispatch_slot_ == nullptr) {
        return true; // Standalone core mode without dispatch table
    }
    if (expected_vanilla_fn_ == nullptr || our_hook_fn_ == nullptr) {
        set_cb_table_patched_flag_.store(false, std::memory_order_release);
        return false;
    }

    void* const cur = load_ptr_atomic(dispatch_slot_);
    const auto prev_state = dispatch_owner_state();

    // 1. Still owned by our hook
    if (cur == our_hook_fn_) {
        dispatch_state_.store(static_cast<uint8_t>(DispatchOwnerState::OwnedByModule), std::memory_order_release);
        set_cb_table_patched_flag_.store(true, std::memory_order_release);
        return true;
    }

    // 2. Currently equal to exact vanilla target (`0x01eb7fe0`)
    if (cur == expected_vanilla_fn_) {
        if (prev_state == DispatchOwnerState::OwnedByModule) {
            // Engine / backend reset overwrote `[0x02a42af0]` back to exact vanilla!
            ++stats_.dispatch_reset_to_vanilla_events;
            invalidate_b1_to_vanilla(tracked_b1_cb_);
            reset_tracking_for_scene_or_cb_change();
        }

        const bool policy_forbids_rehook =
            ever_patched_dispatch_ &&
            (cfg_.rehook_policy == DispatchRehookPolicy::LatchFallbackOnReset);

        if (!allow_patch_or_rehook || policy_forbids_rehook) {
            dispatch_state_.store(
                static_cast<uint8_t>(DispatchOwnerState::UnpatchedWaitingForVanilla),
                std::memory_order_release);
            set_cb_table_patched_flag_.store(false, std::memory_order_release);
            return false;
        }

        if (write_dispatch_slot_checked(expected_vanilla_fn_, our_hook_fn_)) {
            if (ever_patched_dispatch_) {
                ++stats_.dispatch_rehooks;
            } else {
                ++stats_.dispatch_initial_patches;
                ever_patched_dispatch_ = true;
            }
            dispatch_state_.store(
                static_cast<uint8_t>(DispatchOwnerState::OwnedByModule),
                std::memory_order_release);
            set_cb_table_patched_flag_.store(true, std::memory_order_release);
            return true;
        }

        dispatch_state_.store(
            static_cast<uint8_t>(DispatchOwnerState::UnpatchedWaitingForVanilla),
            std::memory_order_release);
        set_cb_table_patched_flag_.store(false, std::memory_order_release);
        return false;
    }

    // 3. Foreign / third-party hook or non-DX11 backend (`cur != our_hook_fn_ && cur != expected_vanilla_fn_`):
    //    STRICTLY FORBIDDEN to overwrite `*dispatch_slot_`! Immediately stop ring writes!
    set_cb_table_patched_flag_.store(false, std::memory_order_release);
    if (prev_state == DispatchOwnerState::OwnedByModule) {
        ++stats_.dispatch_ownership_lost_foreign;
        invalidate_b1_to_vanilla(tracked_b1_cb_);
        for (auto& s : slot_vs_) s = {};
        for (auto& s : slot_ps_) s = {};
        dispatch_state_.store(
            static_cast<uint8_t>(DispatchOwnerState::YieldedToForeign),
            std::memory_order_release);
    } else if (cur != nullptr) {
        ++stats_.dispatch_foreign_skips;
        if (ever_patched_dispatch_) {
            dispatch_state_.store(
                static_cast<uint8_t>(DispatchOwnerState::YieldedToForeign),
                std::memory_order_release);
        }
    }
    return false;
}

bool MeshDynCbCore::verify_live_dispatch_owned_fast() noexcept {
    if (dispatch_slot_ == nullptr) {
        return true;
    }
    void* const cur = load_ptr_atomic(dispatch_slot_);
    if (cur == our_hook_fn_ && our_hook_fn_ != nullptr) {
        return true;
    }

    // Real-time mid-frame ownership loss detected right before a ring write!
    const auto prev_state = dispatch_owner_state();
    set_cb_table_patched_flag_.store(false, std::memory_order_release);
    if (prev_state == DispatchOwnerState::OwnedByModule) {
        if (cur == expected_vanilla_fn_) {
            ++stats_.dispatch_reset_to_vanilla_events;
            dispatch_state_.store(
                static_cast<uint8_t>(DispatchOwnerState::UnpatchedWaitingForVanilla),
                std::memory_order_release);
        } else {
            ++stats_.dispatch_ownership_lost_foreign;
            dispatch_state_.store(
                static_cast<uint8_t>(DispatchOwnerState::YieldedToForeign),
                std::memory_order_release);
        }
        for (auto& s : slot_vs_) s = {};
        for (auto& s : slot_ps_) s = {};
    }
    return false;
}

void MeshDynCbCore::restore_dispatch_ownership_if_owned() noexcept {
    if (dispatch_slot_ == nullptr) {
        return;
    }
    void* const cur = load_ptr_atomic(dispatch_slot_);
    if (cur == our_hook_fn_ && our_hook_fn_ != nullptr && expected_vanilla_fn_ != nullptr) {
        if (write_dispatch_slot_checked(our_hook_fn_, expected_vanilla_fn_)) {
            dispatch_state_.store(
                static_cast<uint8_t>(DispatchOwnerState::RestoredCleanly),
                std::memory_order_release);
            set_cb_table_patched_flag_.store(false, std::memory_order_release);
            return;
        }
    } else if (cur != nullptr && cur != expected_vanilla_fn_) {
        // Third-party hooked after us: NEVER clobber their pointer on shutdown!
        ++stats_.dispatch_restore_skipped_foreign;
        dispatch_state_.store(
            static_cast<uint8_t>(DispatchOwnerState::YieldedToForeign),
            std::memory_order_release);
    }
    set_cb_table_patched_flag_.store(false, std::memory_order_release);
}

void MeshDynCbCore::set_enabled(bool en) noexcept {
    const bool prev = enabled_flag_.exchange(en, std::memory_order_acq_rel);
    cfg_.enabled    = en;
    stats_.enabled  = en;
    if (prev && !en) {
        release_com_resources(true, true);
        cap_state_     = CapState::Unchecked;
        bound_imm_ctx_ = nullptr;
        bound_dev_     = nullptr;
        ++stats_.toggle_off_releases;
    }
}

void MeshDynCbCore::invalidate_b1_to_vanilla(const void* cb_obj) noexcept {
    b1_latest_            = {};
    b1_latest_.kind       = SourceKind::VanillaBuffer;
    b1_latest_.buf        = read_cb_current_buf(cb_obj);
    b1_latest_.device_gen = stats_.device_gen;
    b1_latest_.seq_id     = ++update_seq_;
}

void MeshDynCbCore::reset_tracking_for_scene_or_cb_change() noexcept {
    b1_latest_ = {};
    for (auto& s : slot_vs_) {
        if (s.kind != SourceKind::RingSlice) {
            s = {};
        }
    }
    for (auto& s : slot_ps_) {
        if (s.kind != SourceKind::RingSlice) {
            s = {};
        }
    }
}

void MeshDynCbCore::release_com_resources(bool unbind_slots_first, bool allow_com_release) noexcept {
    if (unbind_slots_first && allow_com_release && bound_imm_ctx_ != nullptr &&
        (ring_buf_ != nullptr || emergency_vs_cb_ != nullptr || emergency_ps_cb_ != nullptr)) {
        void* null_buf = nullptr;
        for (uint32_t s = 0u; s < d3d_const::kCommonShaderCbSlotCount; ++s) {
            if ((ring_buf_ && slot_vs_[s].buf == ring_buf_) ||
                (emergency_vs_cb_ && slot_vs_[s].buf == emergency_vs_cb_)) {
                com_ctx_vs_set_cb(bound_imm_ctx_, s, 1u, &null_buf);
            }
            if ((ring_buf_ && slot_ps_[s].buf == ring_buf_) ||
                (emergency_ps_cb_ && slot_ps_[s].buf == emergency_ps_cb_)) {
                com_ctx_ps_set_cb(bound_imm_ctx_, s, 1u, &null_buf);
            }
        }
    }

    if (allow_com_release) {
        com_safe_release(staging_verify_cb_);
        com_safe_release(emergency_ps_cb_);
        com_safe_release(emergency_vs_cb_);
        com_safe_release(ring_buf_);
        com_safe_release(ctx1_);
    } else {
        staging_verify_cb_ = nullptr;
        emergency_ps_cb_   = nullptr;
        emergency_vs_cb_   = nullptr;
        ring_buf_          = nullptr;
        ctx1_              = nullptr;
    }

    ring_cap_slots_             = 0u;
    write_cursor_               = 0u;
    ring_needs_initial_discard_ = true;
    stats_.ring_capacity_bytes  = 0u;
    stats_.ring_capacity_slots  = 0u;
    stats_.ring_cursor_slots    = 0u;
    shadow_ring_slices_.clear();
    b1_latest_ = {};
    for (auto& s : slot_vs_) s = {};
    for (auto& s : slot_ps_) s = {};
}

void* MeshDynCbCore::resolve_d3d_context(void* gfx_ctx) noexcept {
    if (gfx_ctx == nullptr) {
        return nullptr;
    }
    if (cbs_.ensure_ctx_ready != nullptr) {
        return cbs_.ensure_ctx_ready(gfx_ctx);
    }
    return read_sgfx_d3d_context(gfx_ctx);
}

void MeshDynCbCore::on_enter_mesh_draw_batch(
    DWORD   caller_tid,
    void*   live_master_imm_ctx,
    void*   live_master_dev,
    void*   live_mesh_cb_b1,
    int32_t viewed_sys_id) noexcept
{
    const DWORD mtid = try_bind_authoritative_main_tid(caller_tid);
    if (mtid == 0u || caller_tid != mtid) {
        return;
    }

    auth_master_imm_ctx_ = live_master_imm_ctx;
    auth_master_dev_     = live_master_dev;

    // Detect Device or ImmediateContext replacement/loss BEFORE checking dispatch table
    if ((bound_dev_ != nullptr && live_master_dev != nullptr && live_master_dev != bound_dev_) ||
        (bound_imm_ctx_ != nullptr && live_master_imm_ctx != nullptr && live_master_imm_ctx != bound_imm_ctx_)) {
        release_com_resources(false, true);
        cap_state_     = CapState::Unchecked;
        bound_dev_     = nullptr;
        bound_imm_ctx_ = nullptr;
        ++stats_.device_recreations;
    } else if (bound_dev_ != nullptr && live_master_dev == nullptr) {
        release_com_resources(false, true);
        cap_state_     = CapState::Unchecked;
        bound_dev_     = nullptr;
        bound_imm_ctx_ = nullptr;
    }

    // Detect SwapChain / 0x01c38860 recreation of g_pMeshCbB1 ([0x0339b0a0])
    if (live_mesh_cb_b1 != tracked_b1_cb_) {
        if (tracked_b1_cb_ != nullptr) {
            ++stats_.cb_ptr_replacements;
        }
        tracked_b1_cb_ = live_mesh_cb_b1;
        ++stats_.cb_obj_gen;
        reset_tracking_for_scene_or_cb_change();
    }

    // Detect Solar-System <-> Galaxy or System A <-> System B scene switch
    if (viewed_sys_id != last_viewed_sys_) {
        if (last_viewed_sys_ != -999999) {
            ++stats_.scene_switches;
        }
        last_viewed_sys_ = viewed_sys_id;
        ++stats_.scene_gen;
        reset_tracking_for_scene_or_cb_change();
    }

    // Real-time dispatch table `[0x02a42af0]` ownership verification at every batch entry
    (void)reconcile_dispatch_ownership(is_enabled());

    ++mesh_batch_depth_;
    ++stats_.mesh_batches_entered;
}

void MeshDynCbCore::on_exit_mesh_draw_batch(DWORD caller_tid) noexcept {
    const DWORD mtid = main_tid_.load(std::memory_order_acquire);
    if (mtid == 0u || caller_tid != mtid) {
        return;
    }
    if (mesh_batch_depth_ > 0) {
        --mesh_batch_depth_;
    }
}

void MeshDynCbCore::on_exit_mesh_draw_batch_after_interceptor(DWORD caller_tid) noexcept {
    const DWORD mtid = main_tid_.load(std::memory_order_acquire);
    if (mtid == 0u || caller_tid != mtid) {
        return;
    }
    // External mesh pipeline wrote slot b1 directly on its own ring buffer;
    // drop cached b1 slot tracking so future ring discards never preserve a stale slot.
    b1_latest_ = {};
    static_assert(d3d_const::kCommonShaderCbSlotCount > 1u);
    slot_vs_[1] = {};
    slot_ps_[1] = {};
    if (mesh_batch_depth_ > 0) {
        --mesh_batch_depth_;
    }
}

bool MeshDynCbCore::ensure_device_and_ring_ready(void* d3d_ctx) noexcept {
    if (d3d_ctx == nullptr) {
        return false;
    }

    if (auth_master_imm_ctx_ != nullptr && d3d_ctx != auth_master_imm_ctx_) {
        ++stats_.passthrough_deferred_ctx;
        return false;
    }

    if (d3d_ctx == bound_imm_ctx_) {
        if (cap_state_ == CapState::Supported && ring_buf_ != nullptr && ctx1_ != nullptr) {
            return true;
        }
        if (cap_state_ == CapState::UnsupportedLatched) {
            ++stats_.passthrough_cap_unsupported;
            return false;
        }
        if (cap_state_ == CapState::DeviceLostLatched) {
            ++stats_.passthrough_device_lost;
            return false;
        }
    }

    if (com_ctx_get_type(d3d_ctx) != d3d_const::kContextImmediate) {
        ++stats_.passthrough_deferred_ctx;
        return false;
    }

    if (bound_imm_ctx_ != nullptr && bound_imm_ctx_ != d3d_ctx) {
        release_com_resources(false, true);
        ++stats_.device_recreations;
    }

    void* dev = nullptr;
    com_ctx_get_device(d3d_ctx, &dev);
    if (dev == nullptr) {
        bound_imm_ctx_        = d3d_ctx;
        cap_state_            = CapState::UnsupportedLatched;
        stats_.cap_checked    = true;
        stats_.cap_supported  = false;
        ++stats_.passthrough_cap_unsupported;
        return false;
    }

    if (auth_master_dev_ != nullptr && dev != auth_master_dev_) {
        com_safe_release(dev);
        ++stats_.passthrough_deferred_ctx;
        return false;
    }

    bound_imm_ctx_     = d3d_ctx;
    bound_dev_         = dev;
    ++stats_.device_gen;
    stats_.cap_checked = true;

    const HRESULT removed_hr = com_dev_get_removed_reason(dev);
    if (FAILED(removed_hr)) {
        com_safe_release(dev);
        cap_state_           = CapState::DeviceLostLatched;
        stats_.cap_supported = false;
        ++stats_.device_lost_events;
        ++stats_.passthrough_device_lost;
        return false;
    }

    ComFeatureDataD3d11Options opts{};
    const HRESULT feat_hr = com_dev_check_feature_support(
        dev,
        d3d_const::kFeatureD3d11Options,
        &opts,
        static_cast<uint32_t>(sizeof(opts)));
    if (FAILED(feat_hr) ||
        opts.ConstantBufferOffsetting == 0 ||
        opts.MapNoOverwriteOnDynamicConstantBuffer == 0) {
        com_safe_release(dev);
        cap_state_           = CapState::UnsupportedLatched;
        stats_.cap_supported = false;
        ++stats_.passthrough_cap_unsupported;
        return false;
    }
    stats_.partial_copy_supported = (opts.ConstantBufferPartialUpdate != 0);

    void* ctx1 = nullptr;
    const HRESULT qi_hr = com_query_interface(d3d_ctx, kIID_ID3D11DeviceContext1, &ctx1);
    if (FAILED(qi_hr) || ctx1 == nullptr) {
        com_safe_release(ctx1);
        com_safe_release(dev);
        cap_state_           = CapState::UnsupportedLatched;
        stats_.cap_supported = false;
        ++stats_.passthrough_cap_unsupported;
        return false;
    }

    uint32_t candidates[6]{};
    size_t   num_cand = 0u;
    const uint32_t min_aligned = std::max<uint32_t>(
        d3d_const::kCbAlignBytes * 4u,
        (cfg_.min_ring_bytes + d3d_const::kCbAlignBytes - 1u) & ~(d3d_const::kCbAlignBytes - 1u));
    const uint32_t pref_aligned = std::max<uint32_t>(
        min_aligned,
        (cfg_.preferred_ring_bytes + d3d_const::kCbAlignBytes - 1u) & ~(d3d_const::kCbAlignBytes - 1u));

    candidates[num_cand++] = pref_aligned;
    const uint32_t fallbacks[] = {
        16u * 1024u * 1024u,
        4u  * 1024u * 1024u,
        1u  * 1024u * 1024u,
        64u * 1024u,
        min_aligned
    };
    for (uint32_t fb : fallbacks) {
        if (fb < candidates[num_cand - 1u] && fb >= min_aligned) {
            candidates[num_cand++] = fb;
        }
    }

    void*    created_ring = nullptr;
    uint32_t chosen_bytes = 0u;
    for (size_t i = 0u; i < num_cand; ++i) {
        ComBufferDesc desc{};
        desc.ByteWidth           = candidates[i];
        desc.Usage               = d3d_const::kUsageDynamic;
        desc.BindFlags           = d3d_const::kBindConstantBuffer;
        desc.CPUAccessFlags      = d3d_const::kCpuAccessWrite;
        desc.MiscFlags           = 0u;
        desc.StructureByteStride = 0u;

        void* buf = nullptr;
        const HRESULT cb_hr = com_dev_create_buffer(dev, &desc, nullptr, &buf);
        if (SUCCEEDED(cb_hr) && buf != nullptr) {
            created_ring = buf;
            chosen_bytes = candidates[i];
            W1CbSubClass sub = W1CbSubClass::NONE;
            (void)classify_d3d11_buffer_desc(desc.ByteWidth, desc.Usage, desc.BindFlags, &sub);
            ++stats_.created_cb_dyn_ring_cnt;
            stats_.created_cb_dyn_ring_bytes += chosen_bytes;
            break;
        }
    }

    if (created_ring == nullptr) {
        com_safe_release(ctx1);
        com_safe_release(dev);
        cap_state_           = CapState::UnsupportedLatched;
        stats_.cap_supported = false;
        ++stats_.passthrough_cap_unsupported;
        return false;
    }

    {
        ComBufferDesc em_desc{};
        em_desc.ByteWidth      = d3d_const::kCbAlignBytes;
        em_desc.Usage          = d3d_const::kUsageDefault;
        em_desc.BindFlags      = d3d_const::kBindConstantBuffer;
        em_desc.CPUAccessFlags = 0u;
        void* em_vs = nullptr;
        void* em_ps = nullptr;
        if (SUCCEEDED(com_dev_create_buffer(dev, &em_desc, nullptr, &em_vs)) && em_vs != nullptr &&
            SUCCEEDED(com_dev_create_buffer(dev, &em_desc, nullptr, &em_ps)) && em_ps != nullptr) {
            emergency_vs_cb_ = em_vs;
            emergency_ps_cb_ = em_ps;
            stats_.created_cb_other_cnt   += 2u;
            stats_.created_cb_other_bytes += em_desc.ByteWidth * 2u;
        } else {
            com_safe_release(em_vs);
            com_safe_release(em_ps);
        }
    }

    const uint32_t cap_slots = chosen_bytes / d3d_const::kCbAlignBytes;
    if (cfg_.verify_mode) {
        ComBufferDesc st_desc{};
        st_desc.ByteWidth      = d3d_const::kCbAlignBytes;
        st_desc.Usage          = d3d_const::kUsageStaging;
        st_desc.BindFlags      = 0u;
        st_desc.CPUAccessFlags = d3d_const::kCpuAccessRead;
        void* st_buf = nullptr;
        if (SUCCEEDED(com_dev_create_buffer(dev, &st_desc, nullptr, &st_buf)) && st_buf != nullptr) {
            staging_verify_cb_ = st_buf;
            ++stats_.created_buf_other_staging_cnt;
            stats_.created_buf_other_staging_bytes += st_desc.ByteWidth;
        }
        PaddedB1Slice256 poison_slice{};
        std::memset(&poison_slice, 0xCC, sizeof(poison_slice));
        shadow_ring_slices_.assign(cap_slots, poison_slice);
    }

    com_safe_release(dev);

    ctx1_                       = ctx1;
    ring_buf_                   = created_ring;
    ring_cap_slots_             = cap_slots;
    write_cursor_               = 0u;
    ring_needs_initial_discard_ = true;
    cap_state_                  = CapState::Supported;
    stats_.cap_supported        = true;
    stats_.ring_capacity_bytes  = chosen_bytes;
    stats_.ring_capacity_slots  = ring_cap_slots_;
    stats_.ring_cursor_slots    = 0u;
    return true;
}

bool MeshDynCbCore::allocate_and_write_ring_slice(
    void*       d3d_ctx,
    const void* payload_224,
    uint32_t*   out_first_constant) noexcept
{
    if (ring_buf_ == nullptr || ctx1_ == nullptr || ring_cap_slots_ < 4u) {
        return false;
    }

    const bool need_discard = ring_needs_initial_discard_ || (write_cursor_ >= ring_cap_slots_);
    if (need_discard) {
        if (!ring_needs_initial_discard_ && discards_this_frame_ >= cfg_.max_discards_per_frame) {
            ++stats_.fallbacks_discard_cap;
            return false;
        }

        struct PreserveReq {
            bool     is_ps;
            uint32_t slot;
            uint32_t old_fc;
            int32_t  assigned_new_slot;
        };
        PreserveReq reqs[d3d_const::kCommonShaderCbSlotCount * 2u]{};
        size_t      num_reqs          = 0u;
        uint32_t    unique_pres_slots = 0u;
        const uint64_t outgoing_gen   = stats_.ring_discard_gen;

        if (!ring_needs_initial_discard_) {
            for (uint32_t s = 0u; s < d3d_const::kCommonShaderCbSlotCount; ++s) {
                if (slot_vs_[s].kind == SourceKind::RingSlice &&
                    slot_vs_[s].buf == ring_buf_ &&
                    slot_vs_[s].discard_gen == outgoing_gen &&
                    slot_vs_[s].has_224) {
                    int32_t reuse_slot = -1;
                    for (size_t k = 0u; k < num_reqs; ++k) {
                        if (reqs[k].old_fc == slot_vs_[s].first_constant) {
                            reuse_slot = reqs[k].assigned_new_slot;
                            break;
                        }
                    }
                    if (reuse_slot < 0) {
                        reuse_slot = static_cast<int32_t>(unique_pres_slots++);
                    }
                    reqs[num_reqs++] = { false, s, slot_vs_[s].first_constant, reuse_slot };
                }
                if (slot_ps_[s].kind == SourceKind::RingSlice &&
                    slot_ps_[s].buf == ring_buf_ &&
                    slot_ps_[s].discard_gen == outgoing_gen &&
                    slot_ps_[s].has_224) {
                    int32_t reuse_slot = -1;
                    for (size_t k = 0u; k < num_reqs; ++k) {
                        if (reqs[k].old_fc == slot_ps_[s].first_constant) {
                            reuse_slot = reqs[k].assigned_new_slot;
                            break;
                        }
                    }
                    if (reuse_slot < 0) {
                        reuse_slot = static_cast<int32_t>(unique_pres_slots++);
                    }
                    reqs[num_reqs++] = { true, s, slot_ps_[s].first_constant, reuse_slot };
                }
            }
        }

        if (unique_pres_slots + 1u > ring_cap_slots_) {
            ++stats_.fallbacks_discard_cap;
            return false;
        }

        ComMappedSubresource mapped{};
        const HRESULT hr = com_ctx_map(d3d_ctx, ring_buf_, 0u, d3d_const::kMapWriteDiscard, 0u, &mapped);
        if (FAILED(hr) || mapped.pData == nullptr) {
            if (is_device_lost_hr(hr) || (bound_dev_ && FAILED(com_dev_get_removed_reason(bound_dev_)))) {
                cap_state_ = CapState::DeviceLostLatched;
                ++stats_.device_lost_events;
            }
            ++stats_.fallbacks_map_failure;
            return false;
        }

        const bool was_initial      = ring_needs_initial_discard_;
        ring_needs_initial_discard_ = false;
        const uint64_t new_gen      = ++stats_.ring_discard_gen;
        if (was_initial) {
            ++stats_.map_discard_initial_cnt;
        } else {
            ++discards_this_frame_;
            if (slots_this_frame_ >= ring_cap_slots_) {
                ++stats_.map_discard_segmented_cnt;
            } else {
                ++stats_.map_discard_wrap_cnt;
            }
        }

        if (cfg_.verify_mode && shadow_ring_slices_.size() == ring_cap_slots_) {
            std::memset(shadow_ring_slices_.data(), 0xCC, shadow_ring_slices_.size() * sizeof(PaddedB1Slice256));
        }

        auto* slices = static_cast<PaddedB1Slice256*>(mapped.pData);
        bool  wrote_pres[d3d_const::kCommonShaderCbSlotCount * 2u]{};

        for (size_t i = 0u; i < num_reqs; ++i) {
            const uint32_t dst_slot = static_cast<uint32_t>(reqs[i].assigned_new_slot);
            if (!wrote_pres[dst_slot]) {
                const uint8_t* src224 = reqs[i].is_ps
                    ? slot_ps_[reqs[i].slot].data_224
                    : slot_vs_[reqs[i].slot].data_224;
                std::memcpy(slices[dst_slot].payload, src224, d3d_const::kMeshB1PayloadBytes);
                std::memset(slices[dst_slot].zero_pad, 0, d3d_const::kMeshB1PadZeroBytes);
                if (cfg_.verify_mode && shadow_ring_slices_.size() == ring_cap_slots_) {
                    std::memcpy(shadow_ring_slices_[dst_slot].payload, src224, d3d_const::kMeshB1PayloadBytes);
                    std::memset(shadow_ring_slices_[dst_slot].zero_pad, 0, d3d_const::kMeshB1PadZeroBytes);
                }
                wrote_pres[dst_slot] = true;
                ++stats_.opposite_stage_preserves;
            }
        }

        const uint32_t new_slot = unique_pres_slots;
        {
            std::memcpy(slices[new_slot].payload, payload_224, d3d_const::kMeshB1PayloadBytes);
            std::memset(slices[new_slot].zero_pad, 0, d3d_const::kMeshB1PadZeroBytes);
            if (cfg_.verify_mode && shadow_ring_slices_.size() == ring_cap_slots_) {
                std::memcpy(shadow_ring_slices_[new_slot].payload, payload_224, d3d_const::kMeshB1PayloadBytes);
                std::memset(shadow_ring_slices_[new_slot].zero_pad, 0, d3d_const::kMeshB1PadZeroBytes);
            }
        }

        com_ctx_unmap(d3d_ctx, ring_buf_, 0u);

        write_cursor_            = new_slot + 1u;
        stats_.ring_cursor_slots = write_cursor_;
        slots_this_frame_       += (unique_pres_slots + 1u);

        void*          rbuf = ring_buf_;
        const uint32_t nc   = d3d_const::kCbAlignConstants;
        for (size_t i = 0u; i < num_reqs; ++i) {
            const uint32_t fc = static_cast<uint32_t>(reqs[i].assigned_new_slot) * d3d_const::kCbAlignConstants;
            if (reqs[i].is_ps) {
                com_ctx1_ps_set_cb1(ctx1_, reqs[i].slot, 1u, &rbuf, &fc, &nc);
                slot_ps_[reqs[i].slot].discard_gen    = new_gen;
                slot_ps_[reqs[i].slot].first_constant = fc;
                slot_ps_[reqs[i].slot].num_constants  = nc;
            } else {
                com_ctx1_vs_set_cb1(ctx1_, reqs[i].slot, 1u, &rbuf, &fc, &nc);
                slot_vs_[reqs[i].slot].discard_gen    = new_gen;
                slot_vs_[reqs[i].slot].first_constant = fc;
                slot_vs_[reqs[i].slot].num_constants  = nc;
            }
        }

        *out_first_constant = new_slot * d3d_const::kCbAlignConstants;
        return true;
    }

    ComMappedSubresource mapped{};
    const HRESULT hr = com_ctx_map(d3d_ctx, ring_buf_, 0u, d3d_const::kMapWriteNoOverwrite, 0u, &mapped);
    if (FAILED(hr) || mapped.pData == nullptr) {
        if (is_device_lost_hr(hr) || (bound_dev_ && FAILED(com_dev_get_removed_reason(bound_dev_)))) {
            cap_state_ = CapState::DeviceLostLatched;
            ++stats_.device_lost_events;
        }
        ++stats_.fallbacks_map_failure;
        return false;
    }

    const uint32_t slot_idx = write_cursor_;
    auto* slices = static_cast<PaddedB1Slice256*>(mapped.pData);
    std::memcpy(slices[slot_idx].payload, payload_224, d3d_const::kMeshB1PayloadBytes);
    std::memset(slices[slot_idx].zero_pad, 0, d3d_const::kMeshB1PadZeroBytes);

    com_ctx_unmap(d3d_ctx, ring_buf_, 0u);

    if (cfg_.verify_mode && shadow_ring_slices_.size() == ring_cap_slots_) {
        std::memcpy(shadow_ring_slices_[slot_idx].payload, payload_224, d3d_const::kMeshB1PayloadBytes);
        std::memset(shadow_ring_slices_[slot_idx].zero_pad, 0, d3d_const::kMeshB1PadZeroBytes);
    }

    write_cursor_            = slot_idx + 1u;
    stats_.ring_cursor_slots = write_cursor_;
    ++slots_this_frame_;
    ++stats_.map_no_overwrite_cnt;

    *out_first_constant = slot_idx * d3d_const::kCbAlignConstants;
    return true;
}

void MeshDynCbCore::fallback_update_b1(
    void*       d3d_ctx,
    void*       gfx_ctx,
    void*       cb_obj,
    const void* data,
    int32_t     float_count) noexcept
{
    if (data != b1_latest_.data_224) {
        std::memcpy(b1_latest_.data_224, data, d3d_const::kMeshB1PayloadBytes);
    }
    b1_latest_.hash64          = cfg_.verify_mode ? fnv1a_64(b1_latest_.data_224, d3d_const::kMeshB1PayloadBytes) : 0u;
    b1_latest_.seq_id          = ++update_seq_;
    b1_latest_.bound_since_upd = false;
    b1_latest_.drawn_since_upd = false;
    b1_latest_.device_gen      = stats_.device_gen;

    if (d3d_ctx != nullptr &&
        d3d_ctx == bound_imm_ctx_ &&
        cap_state_ != CapState::DeviceLostLatched &&
        emergency_vs_cb_ != nullptr &&
        emergency_ps_cb_ != nullptr) {
        b1_latest_.kind           = SourceKind::EmergencyDefaultCb;
        b1_latest_.buf            = emergency_vs_cb_;
        b1_latest_.discard_gen    = 0u;
        b1_latest_.first_constant = 0u;
        b1_latest_.num_constants  = d3d_const::kCbAlignConstants;
        ++stats_.fallbacks_emergency_default_cb;
        return;
    }

    if (cbs_.orig_update_cb != nullptr) {
        cbs_.orig_update_cb(gfx_ctx, cb_obj, data, float_count);
    }
    b1_latest_.kind           = SourceKind::VanillaBuffer;
    b1_latest_.buf            = read_cb_current_buf(cb_obj);
    b1_latest_.discard_gen    = 0u;
    b1_latest_.first_constant = 0u;
    b1_latest_.num_constants  = 14u;
    ++stats_.fallbacks_vanilla_cb;
}

void MeshDynCbCore::handle_update_cb(
    DWORD       caller_tid,
    void*       gfx_ctx,
    void*       cb_obj,
    const void* data,
    int32_t     float_count,
    uint8_t     gfx_skip_flag) noexcept
{
    // 1. Lock-free thread-identity gate: NEVER let a worker thread claim main_tid_!
    const DWORD mtid = main_tid_.load(std::memory_order_acquire);
    if (mtid == 0u || caller_tid != mtid) {
        atomic_passthrough_off_thread_.fetch_add(1u, std::memory_order_relaxed);
        if (cbs_.orig_update_cb) cbs_.orig_update_cb(gfx_ctx, cb_obj, data, float_count);
        return;
    }

    // 2. Real-time dispatch table `[0x02a42af0]` ownership check BEFORE touching ring buffer!
    if (!verify_live_dispatch_owned_fast()) {
        atomic_passthrough_unowned_dispatch_.fetch_add(1u, std::memory_order_relaxed);
        if (cbs_.orig_update_cb) cbs_.orig_update_cb(gfx_ctx, cb_obj, data, float_count);
        if (cb_obj != nullptr && cb_obj == tracked_b1_cb_) {
            invalidate_b1_to_vanilla(cb_obj);
        }
        return;
    }

    // 3. Skip flag / null CB / null data passthrough (ZERO bytes read from `data`, immediate invalidation!)
    if (gfx_skip_flag != 0u || cb_obj == nullptr || data == nullptr) {
        ++stats_.passthrough_skip_or_null;
        if (cbs_.orig_update_cb) cbs_.orig_update_cb(gfx_ctx, cb_obj, data, float_count);
        if (cb_obj != nullptr && cb_obj == tracked_b1_cb_) {
            invalidate_b1_to_vanilla(cb_obj);
        }
        return;
    }

    // 4. Disabled / circuit-breaker passthrough (ZERO bytes read from `data`!)
    if (!is_enabled()) {
        ++stats_.passthrough_disabled;
        if (cbs_.orig_update_cb) cbs_.orig_update_cb(gfx_ctx, cb_obj, data, float_count);
        if (cb_obj == tracked_b1_cb_) {
            invalidate_b1_to_vanilla(cb_obj);
        }
        return;
    }

    // 5. Outside MeshDrawBatch passthrough (Problem #1 Fix: ZERO bytes read from `data`,
    //    ZERO shadow copy, immediate invalidation of any prior RingSlice!)
    if (mesh_batch_depth_ <= 0) {
        ++stats_.passthrough_non_mesh;
        if (cbs_.orig_update_cb) cbs_.orig_update_cb(gfx_ctx, cb_obj, data, float_count);
        if (cb_obj == tracked_b1_cb_) {
            invalidate_b1_to_vanilla(cb_obj);
        }
        return;
    }

    // 6. Non-b1 constant buffers inside MeshDrawBatch (b0 Common 368B, b2 Bones <=3200B)
    if (tracked_b1_cb_ == nullptr || cb_obj != tracked_b1_cb_) {
        ++stats_.passthrough_other_cb_in_mesh;
        if (cbs_.orig_update_cb) cbs_.orig_update_cb(gfx_ctx, cb_obj, data, float_count);
        return;
    }

    // 7. Strict effective source length check: ONLY read 224 B when effective float count == 56!
    const int32_t cap_floats = read_cb_num_floats(cb_obj);
    const int32_t eff_floats = (float_count == -1) ? cap_floats : float_count;
    if (eff_floats != static_cast<int32_t>(d3d_const::kMeshB1Floats)) {
        ++stats_.passthrough_non_224b;
        if (cbs_.orig_update_cb) cbs_.orig_update_cb(gfx_ctx, cb_obj, data, float_count);
        invalidate_b1_to_vanilla(cb_obj);
        return;
    }

    ++stats_.b1_updates_total;

    void* d3d_ctx = resolve_d3d_context(gfx_ctx);
    if (!ensure_device_and_ring_ready(d3d_ctx)) {
        if (cbs_.orig_update_cb) cbs_.orig_update_cb(gfx_ctx, cb_obj, data, float_count);
        invalidate_b1_to_vanilla(cb_obj);
        return;
    }

    uint32_t first_const = 0u;
    if (!allocate_and_write_ring_slice(d3d_ctx, data, &first_const)) {
        fallback_update_b1(d3d_ctx, gfx_ctx, cb_obj, data, float_count);
        return;
    }

    ++stats_.ring_slice_hits;
    b1_latest_.kind            = SourceKind::RingSlice;
    b1_latest_.buf             = ring_buf_;
    b1_latest_.discard_gen     = stats_.ring_discard_gen;
    b1_latest_.device_gen      = stats_.device_gen;
    b1_latest_.first_constant  = first_const;
    b1_latest_.num_constants   = d3d_const::kCbAlignConstants;
    b1_latest_.seq_id          = ++update_seq_;
    b1_latest_.bound_since_upd = false;
    b1_latest_.drawn_since_upd = false;
    b1_latest_.hash64          = cfg_.verify_mode ? fnv1a_64(data, d3d_const::kMeshB1PayloadBytes) : 0u;
    std::memcpy(b1_latest_.data_224, data, d3d_const::kMeshB1PayloadBytes);
}

void MeshDynCbCore::handle_set_cb(
    DWORD    caller_tid,
    void*    gfx_ctx,
    void*    cb_obj,
    uint32_t stage_mask,
    uint32_t slot,
    int32_t  reg_off,
    int32_t  num_floats) noexcept
{
    const DWORD mtid = main_tid_.load(std::memory_order_acquire);
    if (mtid == 0u || caller_tid != mtid) {
        atomic_passthrough_off_thread_binds_.fetch_add(1u, std::memory_order_relaxed);
        if (cbs_.orig_set_cb) cbs_.orig_set_cb(gfx_ctx, cb_obj, stage_mask, slot, reg_off, num_floats);
        return;
    }

    if (cb_obj == nullptr) {
        return;
    }

    // Interleaved ordinary CB (`cb_obj != tracked_b1_cb_`)
    if (tracked_b1_cb_ == nullptr || cb_obj != tracked_b1_cb_ || slot >= d3d_const::kCommonShaderCbSlotCount) {
        if (cbs_.orig_set_cb) {
            cbs_.orig_set_cb(gfx_ctx, cb_obj, stage_mask, slot, reg_off, num_floats);
        } else {
            void* d3d_ctx = resolve_d3d_context(gfx_ctx);
            if (d3d_ctx != nullptr) {
                void* buf = read_cb_current_buf(cb_obj);
                if ((stage_mask & 1u) != 0u) com_ctx_ps_set_cb(d3d_ctx, slot, 1u, &buf);
                if ((stage_mask & 2u) != 0u) com_ctx_vs_set_cb(d3d_ctx, slot, 1u, &buf);
            }
        }
        if (slot < d3d_const::kCommonShaderCbSlotCount) {
            if (slot == 1u && mesh_batch_depth_ > 0) {
                ++stats_.interleaved_ordinary_cb_binds;
            }
            void* const live_buf = read_cb_current_buf(cb_obj);
            if ((stage_mask & 1u) != 0u) {
                slot_ps_[slot]            = {};
                slot_ps_[slot].kind       = SourceKind::VanillaBuffer;
                slot_ps_[slot].buf        = live_buf;
                slot_ps_[slot].device_gen = stats_.device_gen;
                slot_ps_[slot].has_224    = false;
            }
            if ((stage_mask & 2u) != 0u) {
                slot_vs_[slot]            = {};
                slot_vs_[slot].kind       = SourceKind::VanillaBuffer;
                slot_vs_[slot].buf        = live_buf;
                slot_vs_[slot].device_gen = stats_.device_gen;
                slot_vs_[slot].has_224    = false;
            }
        }
        return;
    }

    void* d3d_ctx = resolve_d3d_context(gfx_ctx);
    if (d3d_ctx == nullptr) {
        return;
    }

    // DeferredContext, unsupported capability, toggled off, or dispatch ownership lost mid-pair
    if (d3d_ctx != bound_imm_ctx_ || cap_state_ != CapState::Supported || !is_enabled() ||
        !verify_live_dispatch_owned_fast()) {
        if (b1_latest_.kind == SourceKind::RingSlice && cbs_.orig_update_cb != nullptr) {
            uint8_t saved_224[d3d_const::kMeshB1PayloadBytes];
            std::memcpy(saved_224, b1_latest_.data_224, sizeof(saved_224));
            cbs_.orig_update_cb(gfx_ctx, cb_obj, saved_224, static_cast<int32_t>(d3d_const::kMeshB1Floats));
            invalidate_b1_to_vanilla(cb_obj);
        }
        if (cbs_.orig_set_cb) {
            cbs_.orig_set_cb(gfx_ctx, cb_obj, stage_mask, slot, reg_off, num_floats);
        } else {
            void* buf = read_cb_current_buf(cb_obj);
            if ((stage_mask & 1u) != 0u) com_ctx_ps_set_cb(d3d_ctx, slot, 1u, &buf);
            if ((stage_mask & 2u) != 0u) com_ctx_vs_set_cb(d3d_ctx, slot, 1u, &buf);
        }
        void* const live_buf = read_cb_current_buf(cb_obj);
        if ((stage_mask & 1u) != 0u) {
            slot_ps_[slot]            = {};
            slot_ps_[slot].kind       = SourceKind::VanillaBuffer;
            slot_ps_[slot].buf        = live_buf;
            slot_ps_[slot].device_gen = stats_.device_gen;
            slot_ps_[slot].has_224    = false;
        }
        if ((stage_mask & 2u) != 0u) {
            slot_vs_[slot]            = {};
            slot_vs_[slot].kind       = SourceKind::VanillaBuffer;
            slot_vs_[slot].buf        = live_buf;
            slot_vs_[slot].device_gen = stats_.device_gen;
            slot_vs_[slot].has_224    = false;
        }
        last_b1_bind_stage_        = stage_mask;
        last_b1_bind_slot_         = slot;
        b1_latest_.bound_since_upd = true;
        return;
    }

    last_b1_bind_stage_ = stage_mask;
    last_b1_bind_slot_  = slot;

    if (b1_latest_.kind == SourceKind::RingSlice) {
        if (b1_latest_.buf != ring_buf_ ||
            b1_latest_.discard_gen != stats_.ring_discard_gen ||
            b1_latest_.device_gen != stats_.device_gen) {
            uint32_t remat_fc = 0u;
            if (allocate_and_write_ring_slice(d3d_ctx, b1_latest_.data_224, &remat_fc)) {
                b1_latest_.buf            = ring_buf_;
                b1_latest_.discard_gen    = stats_.ring_discard_gen;
                b1_latest_.device_gen     = stats_.device_gen;
                b1_latest_.first_constant = remat_fc;
                b1_latest_.num_constants  = d3d_const::kCbAlignConstants;
                ++stats_.rematerialized_after_discard;
            } else {
                uint8_t saved_224[d3d_const::kMeshB1PayloadBytes];
                std::memcpy(saved_224, b1_latest_.data_224, sizeof(saved_224));
                fallback_update_b1(d3d_ctx, gfx_ctx, cb_obj, saved_224, static_cast<int32_t>(d3d_const::kMeshB1Floats));
            }
        }
    }

    if (b1_latest_.kind == SourceKind::RingSlice && ctx1_ != nullptr && ring_buf_ != nullptr) {
        void*          buf = ring_buf_;
        const uint32_t fc  = b1_latest_.first_constant;
        const uint32_t nc  = b1_latest_.num_constants;

        if ((stage_mask & 1u) != 0u) {
            com_ctx1_ps_set_cb1(ctx1_, slot, 1u, &buf, &fc, &nc);
            slot_ps_[slot].kind           = SourceKind::RingSlice;
            slot_ps_[slot].buf            = buf;
            slot_ps_[slot].discard_gen    = b1_latest_.discard_gen;
            slot_ps_[slot].device_gen     = b1_latest_.device_gen;
            slot_ps_[slot].first_constant = fc;
            slot_ps_[slot].num_constants  = nc;
            slot_ps_[slot].hash64         = b1_latest_.hash64;
            slot_ps_[slot].has_224        = true;
            std::memcpy(slot_ps_[slot].data_224, b1_latest_.data_224, d3d_const::kMeshB1PayloadBytes);
            ++stats_.b1_binds_ring_ps;
        }
        if ((stage_mask & 2u) != 0u) {
            com_ctx1_vs_set_cb1(ctx1_, slot, 1u, &buf, &fc, &nc);
            slot_vs_[slot].kind           = SourceKind::RingSlice;
            slot_vs_[slot].buf            = buf;
            slot_vs_[slot].discard_gen    = b1_latest_.discard_gen;
            slot_vs_[slot].device_gen     = b1_latest_.device_gen;
            slot_vs_[slot].first_constant = fc;
            slot_vs_[slot].num_constants  = nc;
            slot_vs_[slot].hash64         = b1_latest_.hash64;
            slot_vs_[slot].has_224        = true;
            std::memcpy(slot_vs_[slot].data_224, b1_latest_.data_224, d3d_const::kMeshB1PayloadBytes);
            ++stats_.b1_binds_ring_vs;
        }
        b1_latest_.bound_since_upd = true;
        return;
    }

    if (b1_latest_.kind == SourceKind::EmergencyDefaultCb &&
        emergency_vs_cb_ != nullptr && emergency_ps_cb_ != nullptr) {
        PaddedB1Slice256 padded{};
        std::memcpy(padded.payload, b1_latest_.data_224, d3d_const::kMeshB1PayloadBytes);
        std::memset(padded.zero_pad, 0, d3d_const::kMeshB1PadZeroBytes);

        if ((stage_mask & 1u) != 0u) {
            void* ps_buf = emergency_ps_cb_;
            com_ctx_update_subresource(d3d_ctx, ps_buf, 0u, nullptr, &padded, 0u, 0u);
            com_ctx_ps_set_cb(d3d_ctx, slot, 1u, &ps_buf);
            slot_ps_[slot].kind           = SourceKind::EmergencyDefaultCb;
            slot_ps_[slot].buf            = ps_buf;
            slot_ps_[slot].device_gen     = stats_.device_gen;
            slot_ps_[slot].first_constant = 0u;
            slot_ps_[slot].num_constants  = d3d_const::kCbAlignConstants;
            slot_ps_[slot].hash64         = b1_latest_.hash64;
            slot_ps_[slot].has_224        = true;
            std::memcpy(slot_ps_[slot].data_224, b1_latest_.data_224, d3d_const::kMeshB1PayloadBytes);
        }
        if ((stage_mask & 2u) != 0u) {
            void* vs_buf = emergency_vs_cb_;
            com_ctx_update_subresource(d3d_ctx, vs_buf, 0u, nullptr, &padded, 0u, 0u);
            com_ctx_vs_set_cb(d3d_ctx, slot, 1u, &vs_buf);
            slot_vs_[slot].kind           = SourceKind::EmergencyDefaultCb;
            slot_vs_[slot].buf            = vs_buf;
            slot_vs_[slot].device_gen     = stats_.device_gen;
            slot_vs_[slot].first_constant = 0u;
            slot_vs_[slot].num_constants  = d3d_const::kCbAlignConstants;
            slot_vs_[slot].hash64         = b1_latest_.hash64;
            slot_vs_[slot].has_224        = true;
            std::memcpy(slot_vs_[slot].data_224, b1_latest_.data_224, d3d_const::kMeshB1PayloadBytes);
        }
        b1_latest_.bound_since_upd = true;
        return;
    }

    // Vanilla buffer fallback bind (Problem #1 / QA M-1 Fix: NEVER set has_224=true or copy stale data_224!)
    if (cbs_.orig_set_cb) {
        cbs_.orig_set_cb(gfx_ctx, cb_obj, stage_mask, slot, reg_off, num_floats);
    } else {
        void* buf = read_cb_current_buf(cb_obj);
        if ((stage_mask & 1u) != 0u) com_ctx_ps_set_cb(d3d_ctx, slot, 1u, &buf);
        if ((stage_mask & 2u) != 0u) com_ctx_vs_set_cb(d3d_ctx, slot, 1u, &buf);
    }
    void* const live_buf = read_cb_current_buf(cb_obj);
    if ((stage_mask & 1u) != 0u) {
        slot_ps_[slot]            = {};
        slot_ps_[slot].kind       = SourceKind::VanillaBuffer;
        slot_ps_[slot].buf        = live_buf;
        slot_ps_[slot].device_gen = stats_.device_gen;
        slot_ps_[slot].has_224    = false;
    }
    if ((stage_mask & 2u) != 0u) {
        slot_vs_[slot]            = {};
        slot_vs_[slot].kind       = SourceKind::VanillaBuffer;
        slot_vs_[slot].buf        = live_buf;
        slot_vs_[slot].device_gen = stats_.device_gen;
        slot_vs_[slot].has_224    = false;
    }
    b1_latest_.bound_since_upd = true;
}

void MeshDynCbCore::record_verify_mismatch(const char* fmt, ...) noexcept {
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

void MeshDynCbCore::verify_before_draw(void* d3d_ctx) noexcept {
    if (!cfg_.verify_mode || mesh_batch_depth_ <= 0 || d3d_ctx == nullptr) {
        return;
    }
    if (d3d_ctx != bound_imm_ctx_ || cap_state_ != CapState::Supported || ctx1_ == nullptr) {
        return;
    }

    const uint32_t slot = last_b1_bind_slot_;
    if (slot >= d3d_const::kCommonShaderCbSlotCount) {
        return;
    }

    ++stats_.verify_draws_checked;

    if (b1_latest_.bound_since_upd && !b1_latest_.drawn_since_upd) {
        b1_latest_.drawn_since_upd = true;
        ++stats_.verify_seq_1to1_pairs;
    }

    auto verify_stage = [&](bool is_ps, const SlotTrackState& exp) {
        if (exp.kind == SourceKind::None) {
            return;
        }
        void*    got_buf = nullptr;
        uint32_t got_fc  = 0xFFFFFFFFu;
        uint32_t got_nc  = 0xFFFFFFFFu;
        if (is_ps) {
            com_ctx1_ps_get_cb1(ctx1_, slot, 1u, &got_buf, &got_fc, &got_nc);
            ++stats_.verify_ps_slot_checks;
        } else {
            com_ctx1_vs_get_cb1(ctx1_, slot, 1u, &got_buf, &got_fc, &got_nc);
            ++stats_.verify_vs_slot_checks;
        }
        void* got_ptr_identity = got_buf;
        com_safe_release(got_buf);

        if (got_ptr_identity == nullptr || got_ptr_identity != exp.buf) {
            record_verify_mismatch(
                "%s[%u] buffer ptr mismatch: got=%p expected=%p",
                is_ps ? "PS" : "VS", slot, got_ptr_identity, exp.buf);
            return;
        }

        if (exp.kind == SourceKind::RingSlice) {
            if (exp.discard_gen != stats_.ring_discard_gen) {
                record_verify_mismatch(
                    "%s[%u] stale discard_gen: slot_gen=%llu cur_gen=%llu",
                    is_ps ? "PS" : "VS", slot,
                    static_cast<unsigned long long>(exp.discard_gen),
                    static_cast<unsigned long long>(stats_.ring_discard_gen));
                return;
            }
            if (got_fc != exp.first_constant || (got_fc % d3d_const::kCbAlignConstants) != 0u ||
                got_nc != d3d_const::kCbAlignConstants) {
                record_verify_mismatch(
                    "%s[%u] CB1 window mismatch: got=(fc=%u,nc=%u) exp=(fc=%u,nc=%u)",
                    is_ps ? "PS" : "VS", slot, got_fc, got_nc,
                    exp.first_constant, d3d_const::kCbAlignConstants);
                return;
            }

            const size_t slice_idx = static_cast<size_t>(got_fc / d3d_const::kCbAlignConstants);
            if (slice_idx >= shadow_ring_slices_.size()) {
                record_verify_mismatch(
                    "%s[%u] ring slice_idx %zu out of range %zu",
                    is_ps ? "PS" : "VS", slot, slice_idx, shadow_ring_slices_.size());
                return;
            }

            const PaddedB1Slice256& shadow_slice = shadow_ring_slices_[slice_idx];
            ++stats_.verify_cpu_shadow_checks;
            if (std::memcmp(shadow_slice.payload, exp.data_224, d3d_const::kMeshB1PayloadBytes) != 0 ||
                fnv1a_64(shadow_slice.payload, d3d_const::kMeshB1PayloadBytes) != exp.hash64) {
                record_verify_mismatch("%s[%u] 224B shadow payload mismatch at fc=%u", is_ps ? "PS" : "VS", slot, got_fc);
                return;
            }

            ++stats_.verify_tail_zero_32b_checks;
            for (size_t z = 0u; z < d3d_const::kMeshB1PadZeroBytes; ++z) {
                if (shadow_slice.zero_pad[z] != 0u) {
                    record_verify_mismatch(
                        "%s[%u] non-zero trailing pad byte 0x%02x at +%zu (fc=%u)",
                        is_ps ? "PS" : "VS", slot, shadow_slice.zero_pad[z],
                        d3d_const::kMeshB1PayloadBytes + z, got_fc);
                    return;
                }
            }

            const uint32_t stride = (cfg_.verify_gpu_readback_stride > 0u) ? cfg_.verify_gpu_readback_stride : 512u;
            const bool do_gpu_readback =
                !is_ps &&
                staging_verify_cb_ != nullptr &&
                stats_.partial_copy_supported &&
                (stats_.verify_draws_checked == 1u ||
                 got_fc <= d3d_const::kCbAlignConstants * 2u ||
                 (stats_.verify_draws_checked % stride) == 0u);

            if (do_gpu_readback) {
                const uint32_t byte_off = static_cast<uint32_t>(slice_idx * d3d_const::kCbAlignBytes);
                ComBox box{};
                box.left   = byte_off;
                box.top    = 0u;
                box.front  = 0u;
                box.right  = byte_off + d3d_const::kCbAlignBytes;
                box.bottom = 1u;
                box.back   = 1u;

                com_ctx1_copy_subresource_region1(
                    ctx1_, staging_verify_cb_, 0u, 0u, 0u, 0u, ring_buf_, 0u, &box, 0u);

                ComMappedSubresource st_map{};
                if (SUCCEEDED(com_ctx_map(d3d_ctx, staging_verify_cb_, 0u, d3d_const::kMapRead, 0u, &st_map)) &&
                    st_map.pData != nullptr) {
                    PaddedB1Slice256 gpu_slice{};
                    std::memcpy(&gpu_slice, st_map.pData, sizeof(gpu_slice));
                    com_ctx_unmap(d3d_ctx, staging_verify_cb_, 0u);

                    ++stats_.verify_gpu_staging_readbacks;
                    if (std::memcmp(gpu_slice.payload, exp.data_224, d3d_const::kMeshB1PayloadBytes) != 0) {
                        record_verify_mismatch("GPU STAGING readback 224B payload mismatch at fc=%u", got_fc);
                        return;
                    }
                    for (size_t z = 0u; z < d3d_const::kMeshB1PadZeroBytes; ++z) {
                        if (gpu_slice.zero_pad[z] != 0u) {
                            record_verify_mismatch(
                                "GPU STAGING readback dirty pad byte 0x%02x at +%zu",
                                gpu_slice.zero_pad[z], d3d_const::kMeshB1PayloadBytes + z);
                            return;
                        }
                    }
                }
            }
        }
    };

    if ((last_b1_bind_stage_ & 2u) != 0u) {
        verify_stage(false, slot_vs_[slot]);
    }
    if ((last_b1_bind_stage_ & 1u) != 0u) {
        verify_stage(true, slot_ps_[slot]);
    }
}

void MeshDynCbCore::handle_draw_indexed(
    DWORD   caller_tid,
    void*   gfx_ctx,
    int32_t index_count,
    int32_t start_index,
    int32_t base_vertex) noexcept
{
    const DWORD mtid = main_tid_.load(std::memory_order_acquire);
    if (cfg_.verify_mode && mtid != 0u && caller_tid == mtid && mesh_batch_depth_ > 0) {
        void* d3d_ctx = resolve_d3d_context(gfx_ctx);
        verify_before_draw(d3d_ctx);
    }
    if (cbs_.orig_draw_indexed != nullptr) {
        cbs_.orig_draw_indexed(gfx_ctx, index_count, start_index, base_vertex);
    }
}

void MeshDynCbCore::on_present(
    DWORD   caller_tid,
    void*   live_master_imm_ctx,
    void*   live_master_dev,
    int32_t viewed_sys_id) noexcept
{
    const DWORD mtid = try_bind_authoritative_main_tid(caller_tid);
    if (mtid == 0u || caller_tid != mtid) {
        return;
    }

    ++stats_.frames_presented;
    if (slots_this_frame_ > stats_.max_slots_used_in_single_frame) {
        stats_.max_slots_used_in_single_frame = slots_this_frame_;
    }

    frame_slots_hist_[frame_hist_idx_ & 3u] = slots_this_frame_;
    ++frame_hist_idx_;
    const uint32_t win4 =
        frame_slots_hist_[0] + frame_slots_hist_[1] + frame_slots_hist_[2] + frame_slots_hist_[3];
    if (win4 > stats_.max_slots_in_4frame_window) {
        stats_.max_slots_in_4frame_window = win4;
    }

    slots_this_frame_    = 0u;
    discards_this_frame_ = 0u;
    mesh_batch_depth_    = 0;

    if ((bound_dev_ != nullptr && live_master_dev != nullptr && live_master_dev != bound_dev_) ||
        (bound_imm_ctx_ != nullptr && live_master_imm_ctx != nullptr && live_master_imm_ctx != bound_imm_ctx_)) {
        release_com_resources(false, true);
        cap_state_     = CapState::Unchecked;
        bound_dev_     = nullptr;
        bound_imm_ctx_ = nullptr;
        ++stats_.device_recreations;
    }

    if (viewed_sys_id != -999999 && viewed_sys_id != last_viewed_sys_) {
        if (last_viewed_sys_ != -999999) {
            ++stats_.scene_switches;
        }
        last_viewed_sys_ = viewed_sys_id;
        ++stats_.scene_gen;
        reset_tracking_for_scene_or_cb_change();
    }

    // Re-verify `[0x02a42af0]` dispatch slot ownership at every Present frame boundary
    (void)reconcile_dispatch_ownership(is_enabled());
}

void MeshDynCbCore::shutdown(bool process_terminating) noexcept {
    if (!process_terminating) {
        restore_dispatch_ownership_if_owned();
    }
    release_com_resources(!process_terminating, !process_terminating);
    cap_state_        = CapState::Unchecked;
    bound_imm_ctx_    = nullptr;
    bound_dev_        = nullptr;
    mesh_batch_depth_ = 0;
}

MeshDynCbStats MeshDynCbCore::stats() const noexcept {
    MeshDynCbStats s               = stats_;
    s.enabled                      = enabled_flag_.load(std::memory_order_acquire);
    s.circuit_breaker_tripped      = circuit_breaker_flag_.load(std::memory_order_acquire);
    s.set_cb_table_patched         = set_cb_table_patched_flag_.load(std::memory_order_acquire);
    s.dispatch_owner_state         = dispatch_owner_state();
    s.bound_main_tid               = main_tid_.load(std::memory_order_acquire);
    s.passthrough_off_thread       = atomic_passthrough_off_thread_.load(std::memory_order_relaxed);
    s.passthrough_off_thread_binds = atomic_passthrough_off_thread_binds_.load(std::memory_order_relaxed);
    s.passthrough_unowned_dispatch = atomic_passthrough_unowned_dispatch_.load(std::memory_order_relaxed);
    return s;
}

// ============================================================================
// Live Stellaris Pluggable Hook Runtime (Windows x64 v4.6.2 ONLY; v3.14 = 0 hooks)
// ============================================================================

namespace {

struct LiveRuntime {
    uintptr_t           exe_base               = 0u;
    MtLogFn             log_fn                 = nullptr;
    uint32_t            target_ver             = 0u;
    bool                installed              = false;
    bool                verify_mode            = false;
    uint32_t            hooks_ok               = 0u;
    uint32_t            hooks_failed           = 0u;

    void**              set_cb_dispatch_slot   = nullptr;
    uintptr_t           expected_set_cb_target = 0u;

    FnGfxMeshDrawBatch  orig_mesh_draw_batch   = nullptr;
    FnGfxUpdateCB       orig_update_cb         = nullptr;
    FnGfxSetCB          orig_set_cb            = nullptr;
    FnGfxPresent        orig_present           = nullptr;
    FnGfxDrawIndexed    orig_draw_indexed      = nullptr;
    FnGfxEnsureCtxReady fn_ensure_ctx_ready    = nullptr;

    char                summary_json_path[MAX_PATH]{};
    MeshDynCbCore       core;
};

LiveRuntime g_rt{};
std::atomic<FnMeshDrawBatchInterceptor> g_mesh_batch_interceptor{nullptr};
std::atomic<FnMeshDrawBatchPostHook>    g_mesh_batch_post_hook{nullptr};
std::atomic<FnMeshPresentPreHook>       g_mesh_present_pre_hook{nullptr};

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

inline void read_live_v462_pointers(
    void**   out_master_imm_ctx,
    void**   out_master_dev,
    void**   out_b1_cb,
    int32_t* out_viewed_sys) noexcept
{
    *out_master_imm_ctx = nullptr;
    *out_master_dev     = nullptr;
    *out_b1_cb          = nullptr;
    *out_viewed_sys     = -1;

    if (g_rt.exe_base == 0u || g_rt.target_ver != 462u) {
        return;
    }

    const void* master = *reinterpret_cast<const void* const*>(g_rt.exe_base + v462_rva::kGfxMasterDevicePtr);
    if (master != nullptr) {
        using MasterLayout = mts::sdk::gen::win64_v462_9281::SGfxMasterDeviceLayout;
        static_assert(MasterLayout::kImmD3dContextCanRead && MasterLayout::kD3dDeviceCanRead);
        const std::uintptr_t raw_ctx = mts::sdk::read_field<MasterLayout::ImmD3dContextValueType>(
            master, MasterLayout::kImmD3dContextOffset);
        const std::uintptr_t raw_dev = mts::sdk::read_field<MasterLayout::D3dDeviceValueType>(
            master, MasterLayout::kD3dDeviceOffset);
        *out_master_imm_ctx = reinterpret_cast<void*>(raw_ctx);
        *out_master_dev     = reinterpret_cast<void*>(raw_dev);
    }

    *out_b1_cb = *reinterpret_cast<void* const*>(g_rt.exe_base + v462_rva::kMeshCbB1Ptr);

    const void* idler = *reinterpret_cast<const void* const*>(g_rt.exe_base + v462_rva::kInGameIdlerPtr);
    if (idler != nullptr) {
        using IdlerLayout = mts::sdk::gen::win64_v462_9281::CInGameIdlerLayout;
        static_assert(IdlerLayout::kViewedSystemHandleCanRead);
        *out_viewed_sys = mts::sdk::read_field<IdlerLayout::ViewedSystemHandleValueType>(
            idler, IdlerLayout::kViewedSystemHandleOffset);
    }
}

void __fastcall hk_GfxSetCB(
    void*    gfx_ctx,
    void*    cb_obj,
    uint32_t stage_mask,
    uint32_t slot,
    int32_t  reg_off,
    int32_t  num_floats)
{
    g_rt.core.handle_set_cb(GetCurrentThreadId(), gfx_ctx, cb_obj, stage_mask, slot, reg_off, num_floats);
}

void write_summary_json_file() noexcept {
    if (g_rt.summary_json_path[0] == '\0') {
        return;
    }
    char   buf[4608]{};
    size_t pos = 0u;
    append_opt_mesh_dyn_cb_json(buf, sizeof(buf), &pos);

    HANDLE h = CreateFileA(
        g_rt.summary_json_path,
        GENERIC_WRITE,
        FILE_SHARE_READ,
        nullptr,
        CREATE_ALWAYS,
        FILE_ATTRIBUTE_NORMAL,
        nullptr);
    if (h != INVALID_HANDLE_VALUE) {
        DWORD written = 0u;
        WriteFile(h, buf, static_cast<DWORD>(pos), &written, nullptr);
        CloseHandle(h);
    }
}

void __fastcall hk_MeshDrawBatch(void* renderer, void* cam, int32_t pass, uint8_t arg4, uint8_t is_trans) {
    const DWORD tid  = GetCurrentThreadId();
    const DWORD mtid = g_rt.core.try_bind_authoritative_main_tid(tid);
    const bool  is_main = (mtid != 0u && tid == mtid);

    void*   imm_ctx    = nullptr;
    void*   dev        = nullptr;
    void*   b1_cb      = nullptr;
    int32_t viewed_sys = -1;
    if (is_main) {
        read_live_v462_pointers(&imm_ctx, &dev, &b1_cb, &viewed_sys);
        g_rt.core.on_enter_mesh_draw_batch(tid, imm_ctx, dev, b1_cb, viewed_sys);
    }

    if (is_main && pass == 1 && is_trans == 0u) {
        const FnMeshDrawBatchInterceptor fn = g_mesh_batch_interceptor.load(std::memory_order_acquire);
        if (fn != nullptr &&
            fn(renderer, cam, pass, arg4, is_trans,
               imm_ctx, dev, b1_cb,
               reinterpret_cast<void*>(g_rt.orig_update_cb),
               reinterpret_cast<void*>(g_rt.orig_set_cb),
               reinterpret_cast<void*>(g_rt.fn_ensure_ctx_ready),
               g_rt.core.is_enabled() ? reinterpret_cast<void*>(&hk_GfxSetCB) : nullptr,
               g_rt.verify_mode)) {
            const FnMeshDrawBatchPostHook post_fn = g_mesh_batch_post_hook.load(std::memory_order_acquire);
            if (post_fn != nullptr) {
                post_fn(renderer, cam, pass, is_trans, imm_ctx, dev);
            }
            g_rt.core.on_exit_mesh_draw_batch_after_interceptor(tid);
            return;
        }
    }

    g_rt.orig_mesh_draw_batch(renderer, cam, pass, arg4, is_trans);

    if (is_main && pass == 1 && is_trans == 0u) {
        const FnMeshDrawBatchPostHook post_fn = g_mesh_batch_post_hook.load(std::memory_order_acquire);
        if (post_fn != nullptr) {
            post_fn(renderer, cam, pass, is_trans, imm_ctx, dev);
        }
    }

    if (is_main) {
        g_rt.core.on_exit_mesh_draw_batch(tid);
    }
}

void __fastcall hk_GfxUpdateCB(
    void*       gfx_ctx,
    void*       cb_obj,
    const void* data,
    int32_t     float_count)
{
    const uint8_t skip_flag = (g_rt.target_ver == 462u && g_rt.exe_base != 0u)
        ? *reinterpret_cast<const uint8_t*>(g_rt.exe_base + v462_rva::kGfxSkipByte)
        : 0u;
    g_rt.core.handle_update_cb(GetCurrentThreadId(), gfx_ctx, cb_obj, data, float_count, skip_flag);
}

void __fastcall hk_GfxDrawIndexed(
    void*   gfx_ctx,
    int32_t index_count,
    int32_t start_index,
    int32_t base_vertex)
{
    g_rt.core.handle_draw_indexed(GetCurrentThreadId(), gfx_ctx, index_count, start_index, base_vertex);
}

uint8_t __fastcall hk_GfxPresent(void* master_dev) {
    if (const FnMeshPresentPreHook pre_fn = g_mesh_present_pre_hook.load(std::memory_order_acquire)) {
        void*   pre_imm_ctx = nullptr;
        void*   pre_dev     = nullptr;
        void*   pre_b1_cb   = nullptr;
        int32_t pre_sys     = -1;
        read_live_v462_pointers(&pre_imm_ctx, &pre_dev, &pre_b1_cb, &pre_sys);
        pre_fn(master_dev, pre_imm_ctx, pre_dev);
    }
    const uint8_t res = g_rt.orig_present(master_dev);
    const DWORD   tid = GetCurrentThreadId();
    void*   imm_ctx    = nullptr;
    void*   dev        = nullptr;
    void*   b1_cb      = nullptr;
    int32_t viewed_sys = -1;
    read_live_v462_pointers(&imm_ctx, &dev, &b1_cb, &viewed_sys);
    g_rt.core.on_present(tid, imm_ctx, dev, viewed_sys);

    if (g_rt.summary_json_path[0] != '\0' && (g_rt.core.stats().frames_presented % 64ULL) == 0ULL) {
        write_summary_json_file();
    }
    return res;
}

} // namespace

void set_opt_mesh_dyn_cb_runtime_enabled(bool enabled) noexcept {
    if (g_rt.installed) {
        g_rt.core.set_enabled(enabled);
    }
}

bool is_opt_mesh_dyn_cb_runtime_enabled() noexcept {
    return g_rt.installed && g_rt.core.is_enabled();
}

// Explicit internal layout of hook.cpp's raw FF25 entry stub + relocated trampoline slot
// and the patched prologue bytes at target entry (5-byte rel32 jump or 14-byte indirect jump).
#pragma pack(push, 1)
struct RawIndirectJump {
    uint8_t   opcode[6];
    uintptr_t target;
};
struct RawRelJump {
    uint8_t opcode;
    int32_t rel;
};
struct RawRelJumpPrologue12 {
    RawRelJump jump;
    uint8_t    tail[7];
};
struct HookBridgeSlot {
    RawIndirectJump stub;
    uint8_t         pad[0x20u - sizeof(RawIndirectJump)];
    uint8_t         trampoline[12];
};
struct Prologue12Bytes {
    uint8_t head[5];
    uint8_t tail[7];
};
#pragma pack(pop)
static_assert(sizeof(RawIndirectJump) == 14u);
static_assert(offsetof(RawIndirectJump, target) == 6u);
static_assert(sizeof(RawRelJump) == 5u);
static_assert(sizeof(RawRelJumpPrologue12) == 12u);
static_assert(offsetof(RawRelJumpPrologue12, tail) == 5u);
static_assert(sizeof(HookBridgeSlot) == 0x20u + 12u);
static_assert(offsetof(HookBridgeSlot, stub) == 0u);
static_assert(offsetof(HookBridgeSlot, trampoline) == 0x20u);
static_assert(sizeof(Prologue12Bytes) == 12u);

// Verify both the exact jump we installed and all original signature bytes.
// hook.cpp places the raw FF25 stub at trampoline - offsetof(HookBridgeSlot, trampoline).
// The first instruction here is five bytes, with no RIP-relative operands in the signature.
bool verify_mesh_bridge_bytes(uintptr_t entry, uintptr_t trampoline, uintptr_t handler,
                              const uint8_t (&signature)[12]) noexcept {
    constexpr uintptr_t kStubLead = offsetof(HookBridgeSlot, trampoline);
    if (!handler || trampoline < kStubLead ||
        !mts_is_readable_range(entry, sizeof(RawIndirectJump)) ||
        !mts_is_readable_range(trampoline - kStubLead, sizeof(HookBridgeSlot))) {
        return false;
    }

    const uintptr_t stub_addr = trampoline - kStubLead;
    HookBridgeSlot slot{};
    std::memcpy(&slot, reinterpret_cast<const void*>(stub_addr), sizeof(slot));

    constexpr uint8_t kIndirectOpcode[6] = { 0xff, 0x25, 0x00, 0x00, 0x00, 0x00 };
    if (std::memcmp(slot.stub.opcode, kIndirectOpcode, sizeof(kIndirectOpcode)) != 0 ||
        slot.stub.target != handler) {
        return false;
    }

    Prologue12Bytes expected{};
    std::memcpy(&expected, signature, sizeof(expected));

    RawRelJumpPrologue12 rel_entry{};
    std::memcpy(&rel_entry, reinterpret_cast<const void*>(entry), sizeof(rel_entry));
    if (rel_entry.jump.opcode == 0xe9) {
        const uintptr_t target = entry + sizeof(RawRelJump) + static_cast<uintptr_t>(rel_entry.jump.rel);
        return target == stub_addr &&
               std::memcmp(slot.trampoline, expected.head, sizeof(expected.head)) == 0 &&
               std::memcmp(rel_entry.tail, expected.tail, sizeof(expected.tail)) == 0;
    }

    RawIndirectJump abs_entry{};
    std::memcpy(&abs_entry, reinterpret_cast<const void*>(entry), sizeof(abs_entry));
    return std::memcmp(abs_entry.opcode, kIndirectOpcode, sizeof(kIndirectOpcode)) == 0 &&
           abs_entry.target == stub_addr &&
           std::memcmp(slot.trampoline, signature, sizeof(slot.trampoline)) == 0;
}

bool verify_owned_mesh_draw_batch(uintptr_t base, const uint8_t (&signature)[12]) noexcept {
    const uintptr_t addr = base + v462_rva::kMeshDrawBatch;
    return g_rt.installed && base == g_rt.exe_base && g_rt.target_ver == 462u &&
           g_rt.orig_mesh_draw_batch && mts_is_target_detoured(addr) &&
           std::memcmp(signature, v462_rva::kSigMeshDrawBatch, 12) == 0 &&
           verify_mesh_bridge_bytes(addr, reinterpret_cast<uintptr_t>(g_rt.orig_mesh_draw_batch),
                                    reinterpret_cast<uintptr_t>(&hk_MeshDrawBatch), signature);
}

bool is_opt_mesh_dyn_cb_installed() noexcept {
    return g_rt.installed;
}

void set_mesh_draw_batch_interceptor(FnMeshDrawBatchInterceptor fn) noexcept {
    g_mesh_batch_interceptor.store(fn, std::memory_order_release);
}

void set_mesh_draw_batch_post_hook(FnMeshDrawBatchPostHook fn) noexcept {
    g_mesh_batch_post_hook.store(fn, std::memory_order_release);
}

void set_mesh_present_pre_hook(FnMeshPresentPreHook fn) noexcept {
    g_mesh_present_pre_hook.store(fn, std::memory_order_release);
}

bool install_mesh_draw_batch_bridge_only(const MtContext& ctx) noexcept {
    if (g_rt.installed || g_rt.orig_mesh_draw_batch != nullptr) {
        return true;
    }
    uint32_t ts = 0u, img_sz = 0u;
    if (!read_pe_identity(ctx.exe_base, &ts, &img_sz)) {
        return false;
    }
    if (ts != mts::sdk::gen::win64_v462_9281::kPeTimeDateStamp ||
        img_sz != mts::sdk::gen::win64_v462_9281::kPeSizeOfImage) {
        return false;
    }
    g_rt.exe_base = ctx.exe_base;
    g_rt.log_fn   = ctx.log_fn;
    g_rt.target_ver = 462u;
    const HookTxMark tx = mts_hook_tx_begin();
    if (!mts_install_detour(
            "MeshDynCB_MeshDrawBatch",
            ctx.exe_base + v462_rva::kMeshDrawBatch,
            reinterpret_cast<void*>(&hk_MeshDrawBatch),
            reinterpret_cast<void**>(&g_rt.orig_mesh_draw_batch),
            v462_rva::kSigMeshDrawBatch,
            sizeof(v462_rva::kSigMeshDrawBatch))) {
        mts_hook_tx_rollback(tx);
        return false;
    }
    g_rt.orig_update_cb      = reinterpret_cast<FnGfxUpdateCB>(ctx.exe_base + v462_rva::kGfxUpdateCB);
    g_rt.orig_set_cb         = reinterpret_cast<FnGfxSetCB>(ctx.exe_base + v462_rva::kGfxSetCBTarget);
    g_rt.fn_ensure_ctx_ready = reinterpret_cast<FnGfxEnsureCtxReady>(ctx.exe_base + v462_rva::kGfxEnsureCtxReady);
    g_rt.hooks_ok            = 1u;
    g_rt.installed           = true;
    return true;
}

MeshDynCbStats get_opt_mesh_dyn_cb_stats() noexcept {
    MeshDynCbStats s = g_rt.core.stats();
    s.installed      = g_rt.installed;
    s.target_version = g_rt.target_ver;
    s.hooks_ok       = g_rt.hooks_ok;
    s.hooks_failed   = g_rt.hooks_failed;
    return s;
}

OptModuleResult init_opt_mesh_dyn_cb(const MtContext& ctx) noexcept {
    OptModuleResult out{};
    out.name = "mesh_dyn_cb";

    SetEnvironmentVariableA("MTS_MESH_DYN_CB_BRIDGE_PTR", nullptr);
    g_rt.installed             = false;
    g_rt.target_ver            = 0u;
    g_rt.hooks_ok              = 0u;
    g_rt.hooks_failed          = 0u;
    g_rt.exe_base              = ctx.exe_base;
    g_rt.log_fn                = ctx.log_fn;
    g_rt.set_cb_dispatch_slot  = nullptr;
    g_rt.expected_set_cb_target= 0u;

    // Missing-key default MUST be false (0 hooks when INI absent or MTS_PROBE_OUT-only)
    const bool enabled = mts_env_bool(L"MTS_OPT_MESH_DYN_CB", false);
    if (!enabled) {
        g_rt.core.configure(MeshDynCbConfig{ false }, MeshDynCbCallbacks{}, 0u);
        std::snprintf(out.summary, sizeof(out.summary), "disabled (MTS_OPT_MESH_DYN_CB=0)");
        return out;
    }
    out.enabled = true;

    uint32_t ts = 0u, img_sz = 0u;
    if (!read_pe_identity(ctx.exe_base, &ts, &img_sz)) {
        out.hooks_failed = 1u;
        g_rt.hooks_failed = 1u;
        std::snprintf(out.summary, sizeof(out.summary), "PE header unreadable");
        return out;
    }

    // Strict Windows v4.6.2 (9281) gate: Stellaris v3.14 (b9c5) and unknown binaries
    // execute 0-hook safe passthrough even when MTS_OPT_MESH_DYN_CB=1 is explicitly set!
    if (ts != mts::sdk::gen::win64_v462_9281::kPeTimeDateStamp ||
        img_sz != mts::sdk::gen::win64_v462_9281::kPeSizeOfImage) {
        g_rt.core.configure(MeshDynCbConfig{ false }, MeshDynCbCallbacks{}, 0u);
        std::snprintf(out.summary, sizeof(out.summary), "passthrough (ts=0x%08x sz=0x%08x)", ts, img_sz);
        return out;
    }
    g_rt.target_ver = 462u;

    const uintptr_t va_set_cb     = ctx.exe_base + v462_rva::kGfxSetCBTarget;
    const uintptr_t va_ensure_ctx = ctx.exe_base + v462_rva::kGfxEnsureCtxReady;
    if (!mts_is_readable_range(va_set_cb, 12u) ||
        std::memcmp(reinterpret_cast<const void*>(va_set_cb), v462_rva::kSigGfxSetCBTarget, 12u) != 0 ||
        !mts_is_readable_range(va_ensure_ctx, 12u) ||
        std::memcmp(reinterpret_cast<const void*>(va_ensure_ctx), v462_rva::kSigEnsureCtxReady, 12u) != 0) {
        out.hooks_failed  = 1u;
        g_rt.hooks_failed = 1u;
        std::snprintf(out.summary, sizeof(out.summary), "signature mismatch on GfxSetCB / GfxEnsureCtxReady");
        return out;
    }

    g_rt.verify_mode            = mts_env_bool(L"MTS_MESH_DYN_CB_VERIFY", false);
    g_rt.fn_ensure_ctx_ready    = reinterpret_cast<FnGfxEnsureCtxReady>(va_ensure_ctx);
    g_rt.orig_set_cb            = reinterpret_cast<FnGfxSetCB>(va_set_cb);
    g_rt.set_cb_dispatch_slot   = reinterpret_cast<void**>(ctx.exe_base + v462_rva::kGfxSetCBDispatchPtr);
    g_rt.expected_set_cb_target = va_set_cb;

    const DWORD json_len = GetEnvironmentVariableA("MTS_MESH_DYN_CB_SUMMARY_JSON", g_rt.summary_json_path, MAX_PATH);
    if (json_len == 0u || json_len >= MAX_PATH) {
        g_rt.summary_json_path[0] = '\0';
    }

    const HookTxMark tx = mts_hook_tx_begin();
    uint32_t ok = 0u, fail = 0u;

    if (mts_install_detour(
            "MeshDynCB_MeshDrawBatch",
            ctx.exe_base + v462_rva::kMeshDrawBatch,
            reinterpret_cast<void*>(&hk_MeshDrawBatch),
            reinterpret_cast<void**>(&g_rt.orig_mesh_draw_batch),
            v462_rva::kSigMeshDrawBatch,
            sizeof(v462_rva::kSigMeshDrawBatch))) {
        ++ok;
    } else {
        ++fail;
    }

    if (fail == 0u && mts_install_detour(
            "MeshDynCB_GfxUpdateCB",
            ctx.exe_base + v462_rva::kGfxUpdateCB,
            reinterpret_cast<void*>(&hk_GfxUpdateCB),
            reinterpret_cast<void**>(&g_rt.orig_update_cb),
            v462_rva::kSigGfxUpdateCB,
            sizeof(v462_rva::kSigGfxUpdateCB))) {
        ++ok;
    } else if (fail == 0u) {
        ++fail;
    }

    if (fail == 0u && mts_install_detour(
            "MeshDynCB_GfxPresent",
            ctx.exe_base + v462_rva::kGfxPresent,
            reinterpret_cast<void*>(&hk_GfxPresent),
            reinterpret_cast<void**>(&g_rt.orig_present),
            v462_rva::kSigGfxPresent,
            sizeof(v462_rva::kSigGfxPresent))) {
        ++ok;
    } else if (fail == 0u) {
        ++fail;
    }

    if (fail == 0u && g_rt.verify_mode) {
        if (mts_install_detour(
                "MeshDynCB_GfxDrawIndexed_Verify",
                ctx.exe_base + v462_rva::kGfxDrawIndexed,
                reinterpret_cast<void*>(&hk_GfxDrawIndexed),
                reinterpret_cast<void**>(&g_rt.orig_draw_indexed),
                v462_rva::kSigGfxDrawIndexed,
                sizeof(v462_rva::kSigGfxDrawIndexed))) {
            ++ok;
        } else {
            ++fail;
        }
    }

    if (fail > 0u) {
        mts_hook_tx_rollback(tx);
        g_rt.hooks_ok     = 0u;
        g_rt.hooks_failed = fail;
        out.hooks_ok      = 0u;
        out.hooks_failed  = fail;
        out.installed     = false;
        std::snprintf(out.summary, sizeof(out.summary), "rolled back (%u hook failure)", fail);
        return out;
    }

    int ring_mb = mts_env_int(L"MTS_MESH_DYN_CB_RING_MB", 32);
    if (ring_mb < 1)   ring_mb = 1;
    if (ring_mb > 128) ring_mb = 128;

    int max_disc = mts_env_int(L"MTS_MESH_DYN_CB_MAX_DISCARDS", 8);
    if (max_disc < 1)  max_disc = 1;
    if (max_disc > 64) max_disc = 64;

    int verify_stride = mts_env_int(L"MTS_MESH_DYN_CB_VERIFY_STRIDE", 512);
    if (verify_stride < 1) verify_stride = 1;

    const bool latch_on_reset = mts_env_bool(L"MTS_MESH_DYN_CB_LATCH_FALLBACK_ON_RESET", false);

    MeshDynCbConfig cfg{};
    cfg.enabled                    = true;
    cfg.verify_mode                = g_rt.verify_mode;
    cfg.preferred_ring_bytes       = static_cast<uint32_t>(ring_mb) * 1024u * 1024u;
    cfg.min_ring_bytes             = 64u * 1024u;
    cfg.max_frames_in_flight       = 4u;
    cfg.max_discards_per_frame     = static_cast<uint32_t>(max_disc);
    cfg.verify_gpu_readback_stride = static_cast<uint32_t>(verify_stride);
    cfg.rehook_policy              = latch_on_reset
        ? DispatchRehookPolicy::LatchFallbackOnReset
        : DispatchRehookPolicy::RehookOnlyWhenExactVanilla;

    MeshDynCbCallbacks cbs{};
    cbs.orig_update_cb    = g_rt.orig_update_cb;
    cbs.orig_set_cb       = g_rt.orig_set_cb;
    cbs.ensure_ctx_ready  = g_rt.fn_ensure_ctx_ready;
    cbs.orig_draw_indexed = g_rt.orig_draw_indexed;

    g_rt.core.configure(cfg, cbs, 0u);
    g_rt.core.configure_dispatch_table(
        g_rt.set_cb_dispatch_slot,
        reinterpret_cast<void*>(va_set_cb),
        reinterpret_cast<void*>(&hk_GfxSetCB),
        true);

    g_rt.installed    = true;
    g_rt.hooks_ok     = ok;
    g_rt.hooks_failed = 0u;

    static const MeshDynCbRuntimeBridge kLiveBridge{
        kMeshDynCbBridgeMagic,
        1u,
        &set_opt_mesh_dyn_cb_runtime_enabled,
        &is_opt_mesh_dyn_cb_runtime_enabled,
        &get_opt_mesh_dyn_cb_stats
    };
    char bridge_hex[32]{};
    std::snprintf(
        bridge_hex,
        sizeof(bridge_hex),
        "0x%llX",
        static_cast<unsigned long long>(reinterpret_cast<uintptr_t>(&kLiveBridge)));
    SetEnvironmentVariableA("MTS_MESH_DYN_CB_BRIDGE_PTR", bridge_hex);

    out.installed     = true;
    out.hooks_ok      = ok;
    out.hooks_failed  = 0u;
    std::snprintf(
        out.summary,
        sizeof(out.summary),
        "ring=%dMiB verify=%d hooks=%u",
        ring_mb,
        g_rt.verify_mode ? 1 : 0,
        ok);
    return out;
}

void shutdown_opt_mesh_dyn_cb(bool process_terminating) noexcept {
    if (!g_rt.installed) {
        return;
    }
    SetEnvironmentVariableA("MTS_MESH_DYN_CB_BRIDGE_PTR", nullptr);
    write_summary_json_file();
    g_rt.core.shutdown(process_terminating);
    g_rt.installed = false;
}

void append_opt_mesh_dyn_cb_json(char* buf, size_t buf_cap, size_t* pos) noexcept {
    if (!buf || !pos || buf_cap <= 1u || *pos >= buf_cap - 1u) {
        return;
    }
    const MeshDynCbStats s = get_opt_mesh_dyn_cb_stats();
    mts_json_appendf(
        buf, buf_cap, pos,
        "{"
        "\"enabled\": %s, "
        "\"installed\": %s, "
        "\"verify_mode\": %s, "
        "\"cap_checked\": %s, "
        "\"cap_supported\": %s, "
        "\"partial_copy_supported\": %s, "
        "\"set_cb_table_patched\": %s, "
        "\"dispatch_owner_state\": %u, "
        "\"circuit_breaker_tripped\": %s, "
        "\"target_version\": %u, "
        "\"hooks_ok\": %u, "
        "\"hooks_failed\": %u, "
        "\"bound_main_tid\": %lu, "
        "\"ring_capacity_bytes\": %u, "
        "\"ring_capacity_slots\": %u, "
        "\"max_slots_single_frame\": %u, "
        "\"max_slots_4frame_window\": %u, "
        "\"device_gen\": %llu, "
        "\"ring_discard_gen\": %llu, "
        "\"cb_obj_gen\": %llu, "
        "\"scene_gen\": %llu, "
        "\"frames_presented\": %llu, "
        "\"mesh_batches_entered\": %llu, "
        "\"b1_updates_total\": %llu, "
        "\"ring_slice_hits\": %llu, "
        "\"map_no_overwrite_cnt\": %llu, "
        "\"map_discard_initial_cnt\": %llu, "
        "\"map_discard_wrap_cnt\": %llu, "
        "\"map_discard_segmented_cnt\": %llu, "
        "\"opposite_stage_preserves\": %llu, "
        "\"rematerialized_after_discard\": %llu, "
        "\"b1_binds_ring_vs\": %llu, "
        "\"b1_binds_ring_ps\": %llu, "
        "\"interleaved_ordinary_cb_binds\": %llu, "
        "\"passthrough_disabled\": %llu, "
        "\"passthrough_off_thread\": %llu, "
        "\"passthrough_off_thread_binds\": %llu, "
        "\"passthrough_unowned_dispatch\": %llu, "
        "\"passthrough_skip_or_null\": %llu, "
        "\"passthrough_non_mesh\": %llu, "
        "\"passthrough_other_cb_in_mesh\": %llu, "
        "\"passthrough_non_224b\": %llu, "
        "\"passthrough_deferred_ctx\": %llu, "
        "\"passthrough_cap_unsupported\": %llu, "
        "\"dispatch_initial_patches\": %llu, "
        "\"dispatch_rehooks\": %llu, "
        "\"dispatch_reset_to_vanilla_events\": %llu, "
        "\"dispatch_ownership_lost_foreign\": %llu, "
        "\"dispatch_foreign_skips\": %llu, "
        "\"dispatch_restore_skipped_foreign\": %llu, "
        "\"fallbacks_discard_cap\": %llu, "
        "\"fallbacks_map_failure\": %llu, "
        "\"fallbacks_emergency_default_cb\": %llu, "
        "\"fallbacks_vanilla_cb\": %llu, "
        "\"device_recreations\": %llu, "
        "\"device_lost_events\": %llu, "
        "\"cb_ptr_replacements\": %llu, "
        "\"scene_switches\": %llu, "
        "\"toggle_off_releases\": %llu, "
        "\"created_cb_dyn_ring_cnt\": %llu, "
        "\"created_cb_dyn_ring_bytes\": %llu, "
        "\"created_cb_other_cnt\": %llu, "
        "\"created_buf_other_staging_cnt\": %llu, "
        "\"verify_draws_checked\": %llu, "
        "\"verify_vs_slot_checks\": %llu, "
        "\"verify_ps_slot_checks\": %llu, "
        "\"verify_cpu_shadow_checks\": %llu, "
        "\"verify_tail_zero_32b_checks\": %llu, "
        "\"verify_gpu_staging_readbacks\": %llu, "
        "\"verify_seq_1to1_pairs\": %llu, "
        "\"verify_mismatches\": %llu, "
        "\"first_mismatch_reason\": \"%s\""
        "}",
        s.enabled ? "true" : "false",
        s.installed ? "true" : "false",
        s.verify_mode ? "true" : "false",
        s.cap_checked ? "true" : "false",
        s.cap_supported ? "true" : "false",
        s.partial_copy_supported ? "true" : "false",
        s.set_cb_table_patched ? "true" : "false",
        static_cast<unsigned int>(s.dispatch_owner_state),
        s.circuit_breaker_tripped ? "true" : "false",
        s.target_version,
        s.hooks_ok,
        s.hooks_failed,
        static_cast<unsigned long>(s.bound_main_tid),
        s.ring_capacity_bytes,
        s.ring_capacity_slots,
        s.max_slots_used_in_single_frame,
        s.max_slots_in_4frame_window,
        static_cast<unsigned long long>(s.device_gen),
        static_cast<unsigned long long>(s.ring_discard_gen),
        static_cast<unsigned long long>(s.cb_obj_gen),
        static_cast<unsigned long long>(s.scene_gen),
        static_cast<unsigned long long>(s.frames_presented),
        static_cast<unsigned long long>(s.mesh_batches_entered),
        static_cast<unsigned long long>(s.b1_updates_total),
        static_cast<unsigned long long>(s.ring_slice_hits),
        static_cast<unsigned long long>(s.map_no_overwrite_cnt),
        static_cast<unsigned long long>(s.map_discard_initial_cnt),
        static_cast<unsigned long long>(s.map_discard_wrap_cnt),
        static_cast<unsigned long long>(s.map_discard_segmented_cnt),
        static_cast<unsigned long long>(s.opposite_stage_preserves),
        static_cast<unsigned long long>(s.rematerialized_after_discard),
        static_cast<unsigned long long>(s.b1_binds_ring_vs),
        static_cast<unsigned long long>(s.b1_binds_ring_ps),
        static_cast<unsigned long long>(s.interleaved_ordinary_cb_binds),
        static_cast<unsigned long long>(s.passthrough_disabled),
        static_cast<unsigned long long>(s.passthrough_off_thread),
        static_cast<unsigned long long>(s.passthrough_off_thread_binds),
        static_cast<unsigned long long>(s.passthrough_unowned_dispatch),
        static_cast<unsigned long long>(s.passthrough_skip_or_null),
        static_cast<unsigned long long>(s.passthrough_non_mesh),
        static_cast<unsigned long long>(s.passthrough_other_cb_in_mesh),
        static_cast<unsigned long long>(s.passthrough_non_224b),
        static_cast<unsigned long long>(s.passthrough_deferred_ctx),
        static_cast<unsigned long long>(s.passthrough_cap_unsupported),
        static_cast<unsigned long long>(s.dispatch_initial_patches),
        static_cast<unsigned long long>(s.dispatch_rehooks),
        static_cast<unsigned long long>(s.dispatch_reset_to_vanilla_events),
        static_cast<unsigned long long>(s.dispatch_ownership_lost_foreign),
        static_cast<unsigned long long>(s.dispatch_foreign_skips),
        static_cast<unsigned long long>(s.dispatch_restore_skipped_foreign),
        static_cast<unsigned long long>(s.fallbacks_discard_cap),
        static_cast<unsigned long long>(s.fallbacks_map_failure),
        static_cast<unsigned long long>(s.fallbacks_emergency_default_cb),
        static_cast<unsigned long long>(s.fallbacks_vanilla_cb),
        static_cast<unsigned long long>(s.device_recreations),
        static_cast<unsigned long long>(s.device_lost_events),
        static_cast<unsigned long long>(s.cb_ptr_replacements),
        static_cast<unsigned long long>(s.scene_switches),
        static_cast<unsigned long long>(s.toggle_off_releases),
        static_cast<unsigned long long>(s.created_cb_dyn_ring_cnt),
        static_cast<unsigned long long>(s.created_cb_dyn_ring_bytes),
        static_cast<unsigned long long>(s.created_cb_other_cnt),
        static_cast<unsigned long long>(s.created_buf_other_staging_cnt),
        static_cast<unsigned long long>(s.verify_draws_checked),
        static_cast<unsigned long long>(s.verify_vs_slot_checks),
        static_cast<unsigned long long>(s.verify_ps_slot_checks),
        static_cast<unsigned long long>(s.verify_cpu_shadow_checks),
        static_cast<unsigned long long>(s.verify_tail_zero_32b_checks),
        static_cast<unsigned long long>(s.verify_gpu_staging_readbacks),
        static_cast<unsigned long long>(s.verify_seq_1to1_pairs),
        static_cast<unsigned long long>(s.verify_mismatches),
        s.first_mismatch_reason);
}

} // namespace mts::mesh_cb
