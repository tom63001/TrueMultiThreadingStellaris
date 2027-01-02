#ifndef NOMINMAX
#define NOMINMAX
#endif

#include "opt_s9d_sys3d_render.h"
#include "render_v2/schema/rv2_config.h"
#include "render_gpu/live.h"

#include <immintrin.h>
#include <intrin.h>

#include <algorithm>
#include <atomic>
#include <cmath>
#include <cstdio>
#include <cstring>

#include "mts_sdk/combat_target_view.h"
#include "mts_sdk/galactic_object_view.h"
#include "mts_sdk/particle_fx_view.h"
#include "mts_sdk/ref_database_view.h"
#include "mts_sdk/render_pacing_view.h"
#include "mts_sdk/ship_graphics_view.h"
#include "win64_v462_9281/layouts.g.h"

namespace mts::s9 {

namespace {

// ============================================================================
// Audited 12-Byte Prologue Signatures (Stellaris v4.6.2, TimeDateStamp 0x6b12a621)
// Verified directly via .github/Scripts/inspect_rva.py --target 4.6.2
// ============================================================================
constexpr uint8_t kSigShipGraphicsMgrUpdate[12] = {
    0x48, 0x8b, 0xc4, 0x48, 0x89, 0x58, 0x08, 0x48, 0x89, 0x68, 0x18, 0x48
};
constexpr uint8_t kSigShipGraphicsUpdate[12] = {
    0x48, 0x8b, 0xc4, 0x48, 0x89, 0x58, 0x10, 0x4c, 0x89, 0x48, 0x20, 0x55
};
constexpr uint8_t kSigShipGraphicsTransform[12] = {
    0x48, 0x8b, 0xc4, 0x48, 0x89, 0x58, 0x10, 0x48, 0x89, 0x70, 0x18, 0x55
};
constexpr uint8_t kSigShipGraphicsDestroy[12] = {
    0x48, 0x89, 0x5c, 0x24, 0x08, 0x48, 0x89, 0x6c, 0x24, 0x10, 0x48, 0x89
};

constexpr S9DSys3dRenderVerifyEntry kVerifyTable[] = {
    { "S9D1_ShipGraphicsMgrUpdate", s9d_rva::kShipGraphicsMgrUpdate, kSigShipGraphicsMgrUpdate, sizeof(kSigShipGraphicsMgrUpdate), false },
    { "S9D2_ShipGraphicsUpdate",    s9d_rva::kShipGraphicsUpdate,    kSigShipGraphicsUpdate,    sizeof(kSigShipGraphicsUpdate),    false },
    { "S9D3_ShipGraphicsTransform", s9d_rva::kShipGraphicsTransform, kSigShipGraphicsTransform, sizeof(kSigShipGraphicsTransform), false },
    { "S9D4_ShipGraphicsDestroy",   s9d_rva::kShipGraphicsDestroy,   kSigShipGraphicsDestroy,   sizeof(kSigShipGraphicsDestroy),   false },
};

// ============================================================================
// Engine Function Pointer Typedefs (Windows x64 __fastcall)
// ============================================================================
using ShipGraphicsMgrUpdateFn    = void     (__fastcall*)(void* mgr, float dt_real, float dt_sim, void* view_ctx);
using ShipGraphicsUpdateFn       = uint8_t  (__fastcall*)(void* self, float dt_sim, float dt_real, void* scene_gfx, void* view_ctx);
using ShipGraphicsTransformFn    = void     (__fastcall*)(void* self, float dt_sim, void* scene_gfx);
using ShipGraphicsDestroyFn      = void     (__fastcall*)(void* self, void* scene_gfx);

using ShipGraphicsCtorFn         = void*    (__fastcall*)(void* out_buf, void* ship, void* mgr);
using ShipGraphicsFieldDtorFn    = void     (__fastcall*)(void* buf);
using TrailEffectCtorFn          = void*    (__fastcall*)(void* out_buf);
using MgrInsertShipGfxAtFn       = void     (__fastcall*)(void* mgr, int32_t idx, const void* elem);
using MgrInsertTrailAtFn         = void     (__fastcall*)(void* arr_18, int32_t idx, const void* elem);
using MgrRemoveShipGraphicsAtFn  = void     (__fastcall*)(void* mgr, int32_t idx);
using MgrShouldShowShipInSysFn   = uint8_t  (__fastcall*)(const void* mgr, const void* ship);
using MgrUpdateFleetEffectsFn    = void     (__fastcall*)(void* mgr, float dt_sim);

using ShipGraphicsSyncOverrideFn = void     (__fastcall*)(void* self, void* fleet);
using ShipGraphicsOrderSpecialFn = uint8_t  (__fastcall*)(void* self, void* ship, void* fleet, void* pdx_entity, float dt_real);
using ShipGraphicsApplyShaderFn  = void     (__fastcall*)(void* self, void* ship, void* pdx_entity);
using ShipGraphicsDeathKinFn     = void     (__fastcall*)(void* self, float dt_real, void* pdx_entity);
using ShipGraphicsSubFxFn        = void     (__fastcall*)(void* self, void* ship, void* scene_gfx);
using ShipGraphicsUpdateDmgFxFn  = void     (__fastcall*)(void* self, float dt_real, void* scene_gfx);
using ShipGraphicsStartFadeFn    = uint8_t  (__fastcall*)(void* self, float dt_real, void* ship, void* pdx_entity, uint8_t any_hit_flag);
using ShipShouldRenderInSysFn    = uint8_t  (__fastcall*)(const void* ship);

using ShipGraphicsEnsureEntFn    = void     (__fastcall*)(void* self, void* ship, void* fleet, int32_t mode);
using ShipGraphicsUpdatePoseFn   = void     (__fastcall*)(void* self, void* ship, void* fleet, int32_t mode, float dt_sim, void* scene_gfx);
using CalcHullRatioFixedFn       = int64_t* (__fastcall*)(int64_t* out_fp, const void* cur_hp_fp, const void* max_hp_fp);
using GetShipColorSourceFn       = uint8_t* (__fastcall*)(void* ship);
using CopyShipColorUniformsFn    = void     (__fastcall*)(void* dst_26c, const void* src_2bc);
using ShipGraphicsDestroyMeshFn  = void     (__fastcall*)(void* self, void* scene_gfx);
using GfxEffectHandleFn          = void     (__fastcall*)(void* scene_gfx, void* handle_slot_ptr);
using CArrayU32RemoveRangeFn     = void     (__fastcall*)(void* arr, int32_t begin_idx, int32_t end_idx);
using GetObserverCountryFn       = uint8_t* (__fastcall*)(void* game_state);

using SectionGetShipSectionFn    = void*       (__fastcall*)(const void* section_gfx);
using ShipSectionGetWeaponFn     = void*       (__fastcall*)(const void* ship_sec, int32_t weap_idx);
using WeaponResolveTargetFn      = void*       (__fastcall*)(const void* weap_target_ref);
using ShipGetGfxCultureFn        = const void* (__fastcall*)(const void* ship);
using WeapGetProjGfxFn           = const void* (__fastcall*)(const void* weap_tmpl, const void* gfx_culture);
using ShipIsTractoredFn          = uint8_t     (__fastcall*)(const void* ship);
using AuraGetTemplateFn          = const void* (__fastcall*)(const void* aura_entry_plus10);
using UpdateSectionTurretsFn     = void     (__fastcall*)(void* section_gfx, float dt_eff, float hull_yaw, void* scene_gfx);
using Mat4MulInPlaceFn           = void     (__fastcall*)(const float* lhs_rcx, float* io_rhs_rdx);
using ExtractMatrixMaxScaleFn    = float    (__fastcall*)(const float* mat16);
using MeshGetSubMatFn            = void     (__fastcall*)(const void* mesh_obj, int32_t idx, float* out_mat16);
using ParticleSysSetScaleFn      = void     (__fastcall*)(void* em_obj, float scale);

using BoolVtFn                   = uint8_t     (__fastcall*)(const void* obj);
using BoolVt2Fn                  = uint8_t     (__fastcall*)(const void* obj, const void* arg1);
using PtrVtFn                    = void*       (__fastcall*)(void* obj);
using ConstPtrVtFn               = const void* (__fastcall*)(const void* obj);
using VirtualDeleteFn            = void        (__fastcall*)(void* obj, uint32_t flags);

// ============================================================================
// SDL Window Offsets (matching opt_s6_render.h audited v4.6.2 layout)
// ============================================================================
constexpr size_t kSdlDevWindowsOff     = 0x308u;
constexpr size_t kSdlWinFlagsOff       = 0x040u; // 0x40 = SDL_WINDOW_MINIMIZED
constexpr size_t kSdlWinDriverDataOff  = 0x0d8u;
constexpr size_t kSdlWinDataHwndOff    = 0x008u;

// ============================================================================
// Runtime State (Main-Thread Render/Pacing Singleton — 0 static .tls bytes!)
// ============================================================================
struct S9DFleetOrderCache {
    const uint8_t* fleet                    = nullptr;
    bool           fleet_valid              = false;
    bool           fleet_hidden_bit5        = false;
    bool           has_special_order_120    = false;
    bool           has_special_gfx_130      = false;
    bool           has_windup_ftl_150       = false;
    uint8_t        fleet_windup_state_18    = 0u; // 4 or 5 when has_windup_ftl_150 is true (0x010af6ed..0x010af735)
    bool           may_need_mia_fx          = true;
    bool           may_need_work_beam_fx    = true;
};

struct S9DFrameContext {
    bool           active                   = false;
    bool           in_sys_view              = false;
    int32_t        viewed_sys_h             = -1;
    uint32_t       viewed_galobj_handle     = 0xFFFFFFFFu;
    bool           viewed_galobj_valid      = false;
    bool           is_observer_mode         = false;
    bool           game_paused              = false;
    float          hit_dt                   = -1.0f;
    S9DFleetOrderCache fleet_cache{};
};

struct S9DRuntime {
    uintptr_t exe_base               = 0;
    MtLogFn   log_fn                 = nullptr;

    bool      enabled                = false;
    bool      installed              = false;
    bool      enable_subtick_dedup   = false;
    bool      enable_mgr_update      = false;
    bool      enable_ship_gfx        = false;
    uint32_t  verify_stride          = 0;
    uint32_t  hooks_ok               = 0;
    uint32_t  hooks_failed           = 0;

    int32_t   grace_ms               = 250;
    int32_t   max_dedup_ms           = 250;
    int64_t   qpc_freq               = 10000000LL;
    int64_t   grace_qpc              = 2500000LL;
    int64_t   max_dedup_qpc          = 2500000LL;

    // 0.5 ms RDTSC fast paths for ShouldRenderMidTick (~50,000x/day)
    uint64_t  rdtsc_suppress_ttl     = 1000000ULL;
    uint64_t  last_suppress_tsc      = 0ULL;
    uint32_t  last_suppress_subtick  = 0u;
    bool      suppress_cache_active  = false;
    uint64_t  last_allow_tsc         = 0ULL;
    uint32_t  last_allow_subtick     = 0u;
    int32_t   last_allow_viewed_sys  = -2;
    uint64_t  last_allow_frame_bits  = 0ULL;
    uint8_t   last_allow_paused      = 0u;
    uint8_t   last_allow_exiting     = 0u;
    bool      allow_cache_active     = false;

    // 16 ms-throttled window/input polling state
    HWND      main_hwnd              = nullptr;
    uint64_t  last_iconic_poll_ms    = 0ULL;
    bool      cached_is_iconic       = false;
    uint64_t  last_input_poll_ms     = 0ULL;
    bool      cached_input_active    = false;
    bool      cursor_initialized     = false;
    POINT     last_cursor_pos{};

    S9DSubtickDedupState dedup_state{};
    S9DFrameContext      frame_ctx{};

    // Original trampolines
    ShipGraphicsMgrUpdateFn   orig_mgr_update          = nullptr;
    ShipGraphicsUpdateFn      orig_ship_gfx_update     = nullptr;
    ShipGraphicsTransformFn   orig_ship_gfx_transform  = nullptr;
    ShipGraphicsDestroyFn     orig_ship_gfx_destroy    = nullptr;

    // Bound engine helpers
    ShipGraphicsCtorFn        fn_ship_gfx_ctor         = nullptr;
    ShipGraphicsFieldDtorFn   fn_ship_gfx_field_dtor   = nullptr;
    TrailEffectCtorFn         fn_trail_ctor            = nullptr;
    S9DTrailAssignFn          fn_trail_assign          = nullptr;
    S9DTrailUpdateFn          fn_trail_update          = nullptr;
    MgrInsertShipGfxAtFn      fn_mgr_insert_ship_gfx   = nullptr;
    MgrInsertTrailAtFn        fn_mgr_insert_trail      = nullptr;
    MgrRemoveShipGraphicsAtFn fn_mgr_remove_ship_gfx   = nullptr;
    MgrShouldShowShipInSysFn  fn_mgr_should_show_ship  = nullptr;
    MgrUpdateFleetEffectsFn   fn_mgr_update_fleet_fx   = nullptr;

    S9DShieldHitUpdateFn      fn_shield_hit_update     = nullptr;
    S9DShieldHitReleaseFn     fn_shield_hit_release    = nullptr;
    S9DShieldHitMoveAssignFn  fn_shield_hit_move       = nullptr;
    S9DShieldHitRemoveRangeFn fn_shield_hit_rem_range  = nullptr;

    ShipGraphicsSyncOverrideFn fn_sync_override        = nullptr;
    ShipGraphicsOrderSpecialFn fn_order_special        = nullptr;
    ShipGraphicsApplyShaderFn  fn_apply_shader         = nullptr;
    ShipGraphicsDeathKinFn     fn_death_kinematic      = nullptr;
    ShipGraphicsSubFxFn        fn_update_jump_fx       = nullptr;
    ShipGraphicsUpdateDmgFxFn  fn_update_dmg_fx        = nullptr;
    ShipGraphicsSubFxFn        fn_update_mia_fx        = nullptr;
    ShipGraphicsSubFxFn        fn_update_aura_fx       = nullptr;
    ShipGraphicsStartFadeFn    fn_start_death_fade     = nullptr;
    ShipShouldRenderInSysFn    fn_ship_should_render   = nullptr;

    ShipGraphicsEnsureEntFn    fn_ensure_entities      = nullptr;
    ShipGraphicsUpdatePoseFn   fn_update_pose          = nullptr;
    CalcHullRatioFixedFn       fn_calc_hull_ratio      = nullptr;
    GetShipColorSourceFn       fn_get_ship_color_src   = nullptr;
    CopyShipColorUniformsFn    fn_copy_color_uniforms  = nullptr;
    ShipGraphicsDestroyMeshFn  fn_destroy_meshes       = nullptr;
    GfxEffectHandleFn          fn_gfx_release_handle   = nullptr;
    GfxEffectHandleFn          fn_gfx_stop_handle      = nullptr;
    CArrayU32RemoveRangeFn     fn_carray_u32_rem_range = nullptr;
    GetObserverCountryFn       fn_get_observer_country = nullptr;

    SectionGetShipSectionFn    fn_sec_get_ship_sec       = nullptr;
    ShipSectionGetWeaponFn     fn_ship_sec_get_weap      = nullptr;
    WeaponResolveTargetFn      fn_weap_resolve_target    = nullptr;
    ShipGetGfxCultureFn        fn_ship_get_gfx_culture   = nullptr;
    WeapGetProjGfxFn           fn_weap_get_proj_gfx      = nullptr;
    ShipIsTractoredFn          fn_ship_is_tractored      = nullptr;
    AuraGetTemplateFn          fn_aura_get_template      = nullptr;
    UpdateSectionTurretsFn     fn_update_sec_turrets     = nullptr;
    Mat4MulInPlaceFn           fn_mat4_mul_inplace       = nullptr;
    ExtractMatrixMaxScaleFn    fn_extract_max_scale      = nullptr;
    MeshGetSubMatFn            fn_mesh_get_model_loc_mat = nullptr;
    MeshGetSubMatFn            fn_mesh_get_bone_mat      = nullptr;
    ParticleSysSetScaleFn      fn_particle_set_scale     = nullptr;
    S9dBeamMgrAddFn            fn_beam_mgr_add           = nullptr;
    bool                       has_parallel_block_byte   = false;
    bool                       has_visual_prng_global    = false;

    uintptr_t va_fn_ret_true          = 0;
    uintptr_t va_fn_ret_false         = 0;
    uintptr_t va_fn_ship_get_coord    = 0;
    uintptr_t va_fn_ship_is_in_sys    = 0;
    uintptr_t va_vtable_ship_gfx      = 0;

    // Telemetry counters
    uint64_t midtick_polls                  = 0;
    uint64_t midtick_allowed                = 0;
    uint64_t midtick_suppressed_dup         = 0;
    uint64_t midtick_rdtsc_fast_skips       = 0;
    uint64_t midtick_input_wakes            = 0;
    uint64_t midtick_cam_wakes              = 0;
    uint64_t midtick_safety_floor_allows    = 0;

    uint64_t mgr_frames                     = 0;
    uint64_t dying_trails_scanned           = 0;
    uint64_t dying_trails_inline_timer      = 0;
    uint64_t dying_trails_expired           = 0;
    uint64_t dying_trails_copies_saved      = 0;
    uint64_t timestamps_compacted           = 0;
    uint64_t galaxy_ships_prefiltered       = 0;
    uint64_t active_ships_updated           = 0;

    uint64_t ship_gfx_updates               = 0;
    uint64_t shield_hits_scanned            = 0;
    uint64_t shield_hits_expired            = 0;
    uint64_t shield_hits_moves_saved        = 0;
    uint64_t sub_fx_noop_skips              = 0;
    uint64_t transform_fast_calls           = 0;
    uint64_t destroy_null_releases_elided   = 0;

    std::atomic<uint64_t> verify_checks{ 0 };
    std::atomic<uint64_t> verify_mismatches{ 0 };
};

S9DRuntime g_s9d{};
S9dRv2SceneHooks g_rv2_hooks{};
S9dRv2PipelineSkipFn g_rv2_pipeline_skip_cb = nullptr;
S9dRv2PipelineDtFilterFn g_rv2_pipeline_dt_filter_cb = nullptr;
float g_s9d_frame_dt_real = 0.0f;
bool g_publish_poses = false;
mts::render_gpu::live::Publisher g_pose_publisher;

// ============================================================================
// Low-Level Inline Helpers
// ============================================================================
inline int64_t s9d_qpc_now() noexcept {
    LARGE_INTEGER li{};
    QueryPerformanceCounter(&li);
    return li.QuadPart;
}

inline bool s9d_float_arr_changed(
    const float* a,
    const float* b,
    size_t       n,
    float        eps) noexcept
{
    for (size_t i = 0; i < n; ++i) {
        const float d = a[i] - b[i];
        if (!(d <= eps && d >= -eps)) { // catches NaN as changed safely
            return true;
        }
    }
    return false;
}

template <size_t ByteOffset>
inline uint8_t s9d_call_vt_bool(const void* obj) noexcept {
    const auto* vt = *reinterpret_cast<const uintptr_t* const*>(obj);
    return reinterpret_cast<BoolVtFn>(vt[ByteOffset / sizeof(uintptr_t)])(obj);
}

template <size_t ByteOffset>
inline uint8_t s9d_call_vt_bool2(const void* obj, const void* arg1) noexcept {
    const auto* vt = *reinterpret_cast<const uintptr_t* const*>(obj);
    return reinterpret_cast<BoolVt2Fn>(vt[ByteOffset / sizeof(uintptr_t)])(obj, arg1);
}

template <size_t ByteOffset>
inline void* s9d_call_vt_ptr(void* obj) noexcept {
    const auto* vt = *reinterpret_cast<const uintptr_t* const*>(obj);
    return reinterpret_cast<PtrVtFn>(vt[ByteOffset / sizeof(uintptr_t)])(obj);
}

template <size_t ByteOffset>
inline const void* s9d_call_vt_cptr(const void* obj) noexcept {
    const auto* vt = *reinterpret_cast<const uintptr_t* const*>(obj);
    return reinterpret_cast<ConstPtrVtFn>(vt[ByteOffset / sizeof(uintptr_t)])(obj);
}

inline bool s9d_call_is_valid_devirt(const void* obj, size_t vt_byte_off) noexcept {
    const auto* vt = *reinterpret_cast<const uintptr_t* const*>(obj);
    const uintptr_t fn = vt[vt_byte_off / sizeof(uintptr_t)];
    if (fn == g_s9d.va_fn_ret_true && fn != 0u) {
        return true;
    }
    if (fn == g_s9d.va_fn_ret_false && fn != 0u) {
        return false;
    }
    return reinterpret_cast<BoolVtFn>(fn)(obj) != 0u;
}

// Resolve handles in CEntityPool<T> via mts::sdk::PdxRefDatabaseView::resolve_or_null_object.
using V462RefDbHeaderLayout = ::mts::sdk::gen::win64_v462_9281::CPdxRefDatabaseHeaderLayout;
using V462RefDbSlotLayout   = ::mts::sdk::gen::win64_v462_9281::CPdxRefDatabaseSlotLayout;

using V462ShipRefDbLayout = ::mts::sdk::PdxRefDatabaseLayout<
    V462RefDbHeaderLayout, V462RefDbSlotLayout, ::mts::sdk::gen::win64_v462_9281::CShipLayout>;
using V462FleetRefDbLayout = ::mts::sdk::PdxRefDatabaseLayout<
    V462RefDbHeaderLayout, V462RefDbSlotLayout, ::mts::sdk::gen::win64_v462_9281::CFleetLayout>;
using V462GalObjRefDbLayout = ::mts::sdk::PdxRefDatabaseLayout<
    V462RefDbHeaderLayout, V462RefDbSlotLayout, ::mts::sdk::gen::win64_v462_9281::CGalacticObjectLayout>;
using V462GalObjConstView = ::mts::sdk::GalacticObjectConstView<
    ::mts::sdk::gen::win64_v462_9281::CGalacticObjectLayout>;

namespace v462_s9d = ::mts::sdk::gen::win64_v462_9281;
using V462IdlerView             = ::mts::sdk::InGameIdlerView<v462_s9d::CInGameIdlerLayout>;
using V462GraphicalMapView      = ::mts::sdk::GraphicalMapConstView<v462_s9d::CGraphicalMapLayout>;
using V462BeamMgrView           = ::mts::sdk::BeamGraphicsMgrView<v462_s9d::CBeamGraphicsMgrLayout>;
using V462BeamArrayView         = ::mts::sdk::BeamRenderArrayView<v462_s9d::CBeamRenderArrayLayout>;
using V462FleetRenderView       = ::mts::sdk::FleetShipsConstView<v462_s9d::CFleetLayout>;
using V462FleetOrderView        = ::mts::sdk::FleetOrderConstView<v462_s9d::CFleetOrderLayout>;
using V462ShipRenderView        = ::mts::sdk::ShipRenderConstView<v462_s9d::CShipLayout>;
using V462ShipSpatialView       = ::mts::sdk::ShipSpatialSubobjectConstView<v462_s9d::CShipSpatialSubobjectLayout>;
using V462ShipGfxMgrView        = ::mts::sdk::ShipGraphicsManagerView<v462_s9d::CShipGraphicsManagerLayout>;
using V462ShipGfxView           = ::mts::sdk::ShipGraphicsView<v462_s9d::CShipGraphicsLayout>;
using V462ShipGfxSlotView       = ::mts::sdk::ShipGfxSlotConstView<v462_s9d::CShipGfxSlotLayout>;
using V462ShipSecGfxView        = ::mts::sdk::ShipSectionGraphicsConstView<v462_s9d::CShipSectionGraphicsLayout>;
using V462TurretGfxView         = ::mts::sdk::TurretGraphicsConstView<v462_s9d::CTurretGraphicsLayout>;
using V462WeaponCompView        = ::mts::sdk::ShipWeaponComponentConstView<v462_s9d::CShipWeaponComponentLayout>;
using V462ProjGfxView           = ::mts::sdk::ProjectileGfxConstView<v462_s9d::CProjectileGfxLayout>;
using V462HitLocatorView        = ::mts::sdk::ShipHitLocatorConstView<v462_s9d::CShipHitLocatorLayout>;
using V462PdxEntityView         = ::mts::sdk::PdxEntityRenderView<v462_s9d::CPdxEntityLayout>;
using V462PdxMeshObjView        = ::mts::sdk::PdxMeshObjectRenderView<v462_s9d::CPdxMeshObjectLayout>;
using V462ParticleSysObjView    = ::mts::sdk::PdxParticleSysObjView<v462_s9d::CPdxParticleSysObjLayout>;
using V462ParticleSysInstView   = ::mts::sdk::PdxParticleSysInstView<v462_s9d::CPdxParticleSystemInstanceLayout>;
using V462EmitterAttachView     = ::mts::sdk::PdxEntityEmitterAttachmentConstView<v462_s9d::CPdxEntityEmitterAttachmentLayout>;

inline uint8_t* resolve_ship_pool_entity(
    const uint8_t*                        pool,
    ::mts::sdk::PdxRef<::mts::sdk::CShip> handle,
    uint8_t*                              null_sentinel) noexcept
{
    return static_cast<uint8_t*>(
        ::mts::sdk::PdxRefDatabaseView<::mts::sdk::CShip, V462ShipRefDbLayout>::from_raw(pool)
            .resolve_or_null_object(handle, null_sentinel));
}

inline uint8_t* resolve_fleet_pool_entity(
    const uint8_t*                         pool,
    ::mts::sdk::PdxRef<::mts::sdk::CFleet> handle,
    uint8_t*                               null_sentinel) noexcept
{
    return static_cast<uint8_t*>(
        ::mts::sdk::PdxRefDatabaseView<::mts::sdk::CFleet, V462FleetRefDbLayout>::from_raw(pool)
            .resolve_or_null_object(handle, null_sentinel));
}

inline uint8_t* resolve_galobj_pool_entity(
    const uint8_t*                                  pool,
    ::mts::sdk::PdxRef<::mts::sdk::CGalacticObject> handle,
    uint8_t*                                        null_sentinel) noexcept
{
    return static_cast<uint8_t*>(
        ::mts::sdk::PdxRefDatabaseView<::mts::sdk::CGalacticObject, V462GalObjRefDbLayout>::from_raw(pool)
            .resolve_or_null_object(handle, null_sentinel));
}

// Inline 0x010b2c00: active 40-byte entity slot inside CShipGraphics
inline uint8_t* s9d_get_ship_gfx_active_slot(uint8_t* self) noexcept {
    const int32_t last = *reinterpret_cast<const int32_t*>(self + 0x54u) - 1;
    if (last < 0) {
        return nullptr;
    }
    int32_t idx = *reinterpret_cast<const int32_t*>(self + 0x38u);
    if (idx < 0) {
        idx = 0;
    } else if (idx > last) {
        idx = last;
    }
    uint8_t* const slots = *reinterpret_cast<uint8_t* const*>(self + 0x48u);
    if (slots == nullptr) {
        return nullptr;
    }
    return slots + static_cast<intptr_t>(idx) * static_cast<intptr_t>(s9d_rva::kShipEntitySlotStride);
}

// Inline 0x010ae3e0 (CShipGraphics::vt[2]) with vtable check for subclass safety
inline uint8_t* s9d_get_ship_gfx_pdx_entity(uint8_t* self) noexcept {
    if (self == nullptr) {
        return nullptr;
    }
    const uintptr_t vt = *reinterpret_cast<const uintptr_t*>(self);
    if (vt == g_s9d.va_vtable_ship_gfx && vt != 0u) {
        uint8_t* const slot = s9d_get_ship_gfx_active_slot(self);
        return slot ? *reinterpret_cast<uint8_t* const*>(slot + 8u) : nullptr;
    }
    return static_cast<uint8_t*>(s9d_call_vt_ptr<0x10>(self));
}

// Inline 0x010ae650: returns true iff ship death fade animation is still active
inline bool s9d_is_ship_gfx_death_fading(const uint8_t* self) noexcept {
    if (self[0x21u] == 0u) {
        return false;
    }
    const float dur = *reinterpret_cast<const float*>(self + 0x234u);
    if (!(dur > 0.0f)) {
        return false;
    }
    const float elapsed = *reinterpret_cast<const float*>(self + 0x238u);
    return (dur >= elapsed);
}

// Devirtualized (CShip + 0x20)->vt[+0x08] (`GetCoord()`)
inline const uint8_t* s9d_get_ship_coord(const uint8_t* ship) noexcept {
    const uint8_t* const sub20 = ship + 0x20u;
    const auto* vt = *reinterpret_cast<const uintptr_t* const*>(sub20);
    const uintptr_t fn = vt[0x08u / sizeof(uintptr_t)];
    if (fn == g_s9d.va_fn_ship_get_coord && fn != 0u) {
        return ship + 0xaa8u; // 0x20 + 0xa88
    }
    return static_cast<const uint8_t*>(reinterpret_cast<ConstPtrVtFn>(fn)(sub20));
}

// Fast 0x010b54c0 (`CShip::ShouldRenderInViewedSystem`): tests inline +0x510 bitmask
// BEFORE making the virtual `(ship + 0x40)->vt[+0x80]` system lookup call!
inline bool s9d_ship_should_render_in_sys(const uint8_t* ship, int32_t viewed_sys_h) noexcept {
    if (viewed_sys_h == -1) {
        return false;
    }
    const uint32_t flags_510 = *reinterpret_cast<const uint32_t*>(ship + 0x510u);
    if (((flags_510 >> 11u) & 1u) == 0u || ((flags_510 >> 8u) & 1u) != 0u) {
        return false;
    }
    const uint8_t* const sub40 = ship + 0x40u;
    const auto* sys_obj = static_cast<const uint8_t*>(s9d_call_vt_cptr<0x80>(sub40));
    return (static_cast<int32_t>(V462GalObjConstView::from_raw(sys_obj).handle().raw()) == viewed_sys_h);
}

// All 8 civilian work-beam leaf order IDs checked across 0x010b1414..0x010b1920
inline bool s9d_is_work_beam_order_id(uint32_t order_type_id) noexcept {
    switch (order_type_id) {
        case 0x395du:
        case 0x2ee2u:
        case 0x2d19u:
        case 0x3030u:
        case 0x3d79u:
        case 0x3334u:
        case 0x3335u:
        case 0x45b7u:
            return true;
        default:
            return false;
    }
}

bool s9d_is_va_committed(uintptr_t va, size_t min_bytes, bool require_exec) noexcept;

void s9d_populate_fleet_order_cache(const uint8_t* fleet, S9DFleetOrderCache& out) noexcept {
    out.fleet                 = fleet;
    out.fleet_valid           = s9d_call_is_valid_devirt(fleet + 0x18u, 0x20u);
    out.fleet_hidden_bit5     = ((*reinterpret_cast<const uint32_t*>(fleet + 0x1268u) >> 5u) & 1u) != 0u;
    out.has_special_order_120 = false;
    out.has_special_gfx_130   = false;
    out.has_windup_ftl_150    = false;
    out.fleet_windup_state_18 = 0u;
    out.may_need_mia_fx       = false;
    out.may_need_work_beam_fx = false;

    if (!out.fleet_valid) {
        return;
    }

    using OrdBool2Fn   = uint8_t (__fastcall*)(const void*, const void*);
    using OrdGetProgFn = const int64_t* (__fastcall*)(const void* ord, int64_t* scratch, const void* fl);
    auto call_ord_is_active = [](const uint8_t* ord) noexcept -> bool {
        const uintptr_t vt = V462FleetOrderView::from_raw(ord).vptr();
        const uintptr_t fn = ::mts::sdk::read_field<uintptr_t>(
            reinterpret_cast<const void*>(vt), v462_s9d::CFleetOrderMethodsLayout::kIsActiveOffset);
        return reinterpret_cast<BoolVtFn>(fn)(ord) != 0u;
    };

    const auto fleet_view = V462FleetRenderView::from_raw(fleet);
    const uint8_t* const top_ord = fleet_view.top_order();
    const bool top_active = (top_ord != nullptr) && call_ord_is_active(top_ord);
    if (top_active) {
        out.has_special_order_120 = (s9d_call_vt_bool<0x120>(top_ord) != 0u);
        if (out.has_special_order_120) {
            // Fast 1-cycle live-PE gate (0 VirtualQuery syscalls in hot loop!)
            if (g_s9d.has_visual_prng_global) {
                const uintptr_t top_vt = V462FleetOrderView::from_raw(top_ord).vptr();
                const uintptr_t fn_130 = ::mts::sdk::read_field<uintptr_t>(
                    reinterpret_cast<const void*>(top_vt), v462_s9d::CFleetOrderMethodsLayout::kHasSpecialGfxOffset);
                const uintptr_t fn_150 = ::mts::sdk::read_field<uintptr_t>(
                    reinterpret_cast<const void*>(top_vt), v462_s9d::CFleetOrderMethodsLayout::kHasWindupFtlOffset);
                out.has_special_gfx_130 = (reinterpret_cast<OrdBool2Fn>(fn_130)(top_ord, fleet) != 0u);
                out.has_windup_ftl_150  = (reinterpret_cast<BoolVtFn>(fn_150)(top_ord) != 0u);
                if (out.has_windup_ftl_150) {
                    const uint8_t* const sub_ord = V462FleetOrderView::from_raw(top_ord).sub_order();
                    const uint8_t* const act_ord =
                        (sub_ord != nullptr && call_ord_is_active(sub_ord)) ? sub_ord : top_ord;
                    int64_t scratch_fp[2]{};
                    const uintptr_t act_vt = V462FleetOrderView::from_raw(act_ord).vptr();
                    const uintptr_t fn_prog_va = ::mts::sdk::read_field<uintptr_t>(
                        reinterpret_cast<const void*>(act_vt), v462_s9d::CFleetOrderMethodsLayout::kGetProgressOffset);
                    const int64_t* const p_prog = reinterpret_cast<OrdGetProgFn>(fn_prog_va)(act_ord, scratch_fp, fleet);
                    out.fleet_windup_state_18 = (p_prog != nullptr && *p_prog > 0) ? 5u : 4u;
                }
            } else {
                out.has_special_gfx_130 = true;
                out.has_windup_ftl_150  = false;
            }
        }
    }

    const uint32_t mia_state = fleet_view.mia_state();
    const uint32_t top_type  = top_ord ? V462FleetOrderView::from_raw(top_ord).order_type() : 0u;
    out.may_need_mia_fx =
        (mia_state <= 1u) ||
        (out.has_special_order_120 && (top_type == 0x3c34u || top_type == 0x4294u));

    if (top_ord != nullptr) {
        const uint8_t* leaf = top_ord;
        bool exceeded_bound = false;
        for (uint32_t depth = 0; depth < 16u; ++depth) {
            const uint8_t* const next = V462FleetOrderView::from_raw(leaf).sub_order();
            if (next == nullptr || !call_ord_is_active(next)) {
                break;
            }
            leaf = next;
            if (depth == 15u) {
                exceeded_bound = true;
            }
        }
        const uint32_t leaf_type = V462FleetOrderView::from_raw(leaf).order_type();
        out.may_need_work_beam_fx = exceeded_bound || s9d_is_work_beam_order_id(leaf_type);
    }
}

// ============================================================================
// Window & 16ms-Throttled Foreground Input Detection (Zero Background Wakeups!)
// ============================================================================
bool s9d_read_window_active() noexcept {
    if (!g_s9d.exe_base) {
        return true;
    }
    const auto* gfx = *reinterpret_cast<const uint8_t* const*>(
        g_s9d.exe_base + s9d_rva::kGraphicsPtr);
    if (gfx != nullptr && gfx[s9d_rva::kGraphicsActiveOff] == 0u) {
        return false;
    }

    const auto* sdl_dev = *reinterpret_cast<const uint8_t* const*>(
        g_s9d.exe_base + s9d_rva::kSdlVideoDevicePtr);
    if (sdl_dev != nullptr) {
        const auto* sdl_win = *reinterpret_cast<const uint8_t* const*>(
            sdl_dev + kSdlDevWindowsOff);
        if (sdl_win != nullptr) {
            const uint32_t flags = *reinterpret_cast<const uint32_t*>(
                sdl_win + kSdlWinFlagsOff);
            if ((flags & 0x40u) != 0u) { // SDL_WINDOW_MINIMIZED
                return false;
            }
            const auto* drv = *reinterpret_cast<const uint8_t* const*>(
                sdl_win + kSdlWinDriverDataOff);
            if (drv != nullptr) {
                const HWND hwnd = *reinterpret_cast<const HWND*>(drv + kSdlWinDataHwndOff);
                if (hwnd != nullptr) {
                    g_s9d.main_hwnd = hwnd;
                    const uint64_t now_ms = GetTickCount64();
                    if (g_s9d.last_iconic_poll_ms == 0ULL ||
                        (now_ms - g_s9d.last_iconic_poll_ms) >= 16ULL) {
                        g_s9d.last_iconic_poll_ms = now_ms;
                        g_s9d.cached_is_iconic    = (IsIconic(hwnd) != 0);
                    }
                    if (g_s9d.cached_is_iconic) {
                        return false;
                    }
                }
            }
        }
    }
    return true;
}

bool s9d_is_window_focused_or_cursor_inside(POINT* out_pt) noexcept {
    const HWND hwnd = g_s9d.main_hwnd;
    if (!hwnd) {
        return false;
    }
    if (GetForegroundWindow() == hwnd) {
        if (out_pt) {
            GetCursorPos(out_pt);
        }
        return true;
    }
    POINT pt{};
    if (GetCursorPos(&pt)) {
        if (out_pt) {
            *out_pt = pt;
        }
        RECT rc{};
        if (GetWindowRect(hwnd, &rc) &&
            pt.x >= rc.left && pt.x < rc.right &&
            pt.y >= rc.top  && pt.y < rc.bottom) {
            return true;
        }
    }
    return false;
}

bool s9d_check_user_input_active() noexcept {
    const uint64_t now_ms = GetTickCount64();
    if (g_s9d.last_input_poll_ms != 0ULL && (now_ms - g_s9d.last_input_poll_ms) < 16ULL) {
        return g_s9d.cached_input_active;
    }
    g_s9d.last_input_poll_ms = now_ms;

    POINT pt{};
    if (!s9d_is_window_focused_or_cursor_inside(&pt)) {
        g_s9d.cached_input_active = false;
        return false;
    }

    if (!g_s9d.cursor_initialized) {
        g_s9d.last_cursor_pos    = pt;
        g_s9d.cursor_initialized = true;
    } else if (pt.x != g_s9d.last_cursor_pos.x || pt.y != g_s9d.last_cursor_pos.y) {
        g_s9d.last_cursor_pos     = pt;
        g_s9d.cached_input_active = true;
        return true;
    }

    if ((GetQueueStatus(QS_INPUT | QS_HOTKEY) & 0xFFFFu) != 0u) {
        g_s9d.cached_input_active = true;
        return true;
    }

    if (g_s9d.main_hwnd && GetForegroundWindow() == g_s9d.main_hwnd) {
        static constexpr int kWatchKeys[] = {
            VK_LBUTTON, VK_RBUTTON, VK_MBUTTON,
            VK_SPACE, VK_ESCAPE, VK_RETURN, VK_TAB,
            'W', 'A', 'S', 'D', 'Q', 'E',
            VK_UP, VK_DOWN, VK_LEFT, VK_RIGHT,
            VK_OEM_PLUS, VK_OEM_MINUS, VK_ADD, VK_SUBTRACT
        };
        for (int vk : kWatchKeys) {
            if ((GetAsyncKeyState(vk) & 0x8000) != 0) {
                g_s9d.cached_input_active = true;
                return true;
            }
        }
    }

    g_s9d.cached_input_active = false;
    return false;
}

// ============================================================================
// Rare New-Ship Spawn Helper (noinline to keep hot frame stack < 128 B!)
// ============================================================================
__declspec(noinline) void s9d_spawn_new_ship_graphics(
    uint8_t* mgr,
    uint8_t* ship,
    float    inv_fixed_scale)
{
    alignas(16) uint8_t tmp_buf[s9d_rva::kTrailEffectStride]; // max(0x2e0, 0xe50)

    void* const built_ship = g_s9d.fn_ship_gfx_ctor(tmp_buf, ship, mgr);
    const int32_t old_ship_cnt = *reinterpret_cast<const int32_t*>(mgr + 0x14u);
    g_s9d.fn_mgr_insert_ship_gfx(mgr, old_ship_cnt, built_ship);
    g_s9d.fn_ship_gfx_field_dtor(tmp_buf);

    void* const built_trail = g_s9d.fn_trail_ctor(tmp_buf);
    const int32_t old_trail_cnt = *reinterpret_cast<const int32_t*>(mgr + 0x2cu);
    g_s9d.fn_mgr_insert_trail(mgr + 0x18u, old_trail_cnt, built_trail);

    const int32_t new_ship_cnt = *reinterpret_cast<const int32_t*>(mgr + 0x14u);
    const int32_t assigned_idx = new_ship_cnt - 1;
    *reinterpret_cast<int32_t*>(ship + 0x100cu) = assigned_idx;

    uint8_t* const ships_base = *reinterpret_cast<uint8_t* const*>(mgr + 0x08u);
    const auto* heading_fp = static_cast<const int64_t*>(s9d_call_vt_cptr<0x10>(ship + 0x20u));
    const float heading_rad = static_cast<float>(*heading_fp) / inv_fixed_scale;
    // Matches 0x010b60b8: [ships_base + new_ship_cnt * 0x2e0 - 0x1d0] == &ships[assigned_idx] + 0x110
    *reinterpret_cast<float*>(
        ships_base + static_cast<size_t>(assigned_idx) * s9d_rva::kShipGraphicsStride + 0x110u) =
        heading_rad;
}

// ============================================================================
// Part B2/B3 Accelerated CShipGraphics Transform & Update Fast Paths
// ============================================================================
void s9d_ship_gfx_transform_fast(
    uint8_t*                  self,
    float                     raw_dt_sim,
    void*                     scene_gfx,
    uint8_t*                  ship,
    uint8_t*                  fleet,
    bool                      ship_valid,
    bool                      should_render_in_sys,
    const S9DFleetOrderCache* fleet_info)
{
    int32_t want_38 = 0;
    if (self[0x21u] == 0u && ship_valid) {
        const int32_t eb0 = *reinterpret_cast<const int32_t*>(ship + 0xeb0u);
        if (eb0 == 1 || (eb0 != 0 && *reinterpret_cast<const int64_t*>(ship + 0x1318u) > 0)) {
            want_38 = 1;
        }
    }

    const int32_t cur_38 = *reinterpret_cast<const int32_t*>(self + 0x38u);
    if (!ship_valid || fleet == nullptr || want_38 != cur_38 || cur_38 == 1 || !should_render_in_sys) {
        g_s9d.orig_ship_gfx_transform(self, raw_dt_sim, scene_gfx);
        return;
    }

    ++g_s9d.transform_fast_calls;

    bool game_paused = g_s9d.frame_ctx.active ? g_s9d.frame_ctx.game_paused : false;
    if (!g_s9d.frame_ctx.active && g_s9d.exe_base) {
        const auto* idler = *reinterpret_cast<const uint8_t* const*>(
            g_s9d.exe_base + s9d_rva::kInGameIdlerPtr);
        game_paused = (idler != nullptr && idler[s9d_rva::kIdlerGamePausedOff] != 0u);
    }
    const float dt_eff = game_paused ? 0.0f : raw_dt_sim;

    const bool ship_in_sys = (s9d_call_vt_bool<0x70>(ship + 0x20u) != 0u);
    const bool fleet_valid = fleet_info
        ? fleet_info->fleet_valid
        : s9d_call_is_valid_devirt(fleet + 0x18u, 0x20u);

    if (ship_in_sys && fleet_valid) {
        uint8_t* const pre_slot = s9d_get_ship_gfx_active_slot(self);
        uint8_t* const pre_ent  = pre_slot
            ? reinterpret_cast<uint8_t*>(mts::sdk::read_field<std::uintptr_t>(
                  pre_slot, mts::sdk::gen::win64_v462_9281::CShipGfxSlotLayout::kEntityOffset))
            : nullptr;
        const int32_t design_idx = mts::sdk::read_field<int32_t>(
            ship, mts::sdk::gen::win64_v462_9281::CShipLayout::kDesignIdxOffset);
        bool skip_pose = false;
        const bool rv2_fast_pose =
            (g_rv2_hooks.try_skip_ensure_entities != nullptr && pre_ent != nullptr &&
             g_rv2_hooks.try_skip_ensure_entities(self, ship, pre_ent, design_idx, dt_eff, &skip_pose));
        if (!rv2_fast_pose) {
            g_s9d.fn_ensure_entities(self, ship, fleet, 2);
        }
        if (rv2_fast_pose && skip_pose && (!fleet_info || !fleet_info->may_need_work_beam_fx)) {
            // Truly frozen (dt_eff == 0.0f on same sim subtick, non-work-beam ship):
            // 0x010b3710 damping delta is 0 and turrets are frozen -> exact 0-cycle skip!
        } else if (rv2_fast_pose && g_rv2_hooks.on_pose_scope != nullptr) {
            g_rv2_hooks.on_pose_scope(pre_ent);
            g_s9d.fn_update_pose(self, ship, fleet, 2, dt_eff, scene_gfx);
            g_rv2_hooks.on_pose_scope(nullptr);
        } else {
            g_s9d.fn_update_pose(self, ship, fleet, 2, dt_eff, scene_gfx);
        }
    }

    // Dissolve / hull-damage uniform [self + 0x264] (0x010ae9b2..0x010aea9f)
    const float death_dur = *reinterpret_cast<const float*>(self + 0x234u);
    float next_264 = 0.0f;
    if (!(0.0f < death_dur)) {
        int64_t ratio_fp = 0;
        g_s9d.fn_calc_hull_ratio(&ratio_fp, ship + 0xb00u, ship + 0xfb8u);
        if (ratio_fp < 0) {
            ratio_fp = 0;
        } else if (ratio_fp > 100000LL) {
            ratio_fp = 100000LL;
        }
        const float target = 1.0f - (static_cast<float>(ratio_fp) / 100000.0f);
        float cur = *reinterpret_cast<const float*>(self + 0x264u);
        if (0.0f > cur) {
            cur = 0.0f;
        }
        cur += dt_eff;
        next_264 = (target <= cur) ? target : cur;
    }
    *reinterpret_cast<float*>(self + 0x264u) = next_264;

    uint8_t* const slot    = s9d_get_ship_gfx_active_slot(self);
    uint8_t* const pdx_ent = *reinterpret_cast<uint8_t* const*>(slot + 8u);
    if (pdx_ent != nullptr) {
        *reinterpret_cast<float*>(self + 0x260u) =
            static_cast<float>(*reinterpret_cast<const int64_t*>(ship + 0x1318u)) / 100000.0f;
        *reinterpret_cast<float*>(self + 0x268u) = 0.0f;
        if (g_rv2_hooks.try_ship_cutover != nullptr &&
            g_rv2_hooks.try_ship_cutover(self, ship, fleet, pdx_ent, dt_eff, g_s9d_frame_dt_real, false)) {
            return;
        }
        uint8_t* const col_src = g_s9d.fn_get_ship_color_src(ship);
        g_s9d.fn_copy_color_uniforms(self + 0x26cu, col_src + 0x2bcu);
        g_s9d.fn_apply_shader(self, ship, pdx_ent);
    }
}

uint8_t s9d_ship_gfx_update_fast(
    uint8_t* self,
    float    dt_sim,
    float    dt_real,
    void*    scene_gfx,
    void*    view_ctx,
    bool     hits_only = false)
{
    if (!g_s9d.exe_base) {
        if (hits_only) return 0u;
        return g_s9d.orig_ship_gfx_update(self, dt_sim, dt_real, scene_gfx, view_ctx);
    }

    // Rare debug cvar fallback (0x0339a825 wireframe raycast / 0x0339a826 dissolve override)
    if (*reinterpret_cast<const uint8_t*>(g_s9d.exe_base + s9d_rva::kDebugRaycastDrawByte) != 0u ||
        *reinterpret_cast<const uint8_t*>(g_s9d.exe_base + s9d_rva::kDebugDissolveOverrideByte) != 0u) {
        if (hits_only) return 0u;
        return g_s9d.orig_ship_gfx_update(self, dt_sim, dt_real, scene_gfx, view_ctx);
    }

    if (!hits_only) ++g_s9d.ship_gfx_updates;

    const bool in_sys_view = g_s9d.frame_ctx.active
        ? g_s9d.frame_ctx.in_sys_view
        : (s9d_call_vt_bool<0x08>(view_ctx) != 0u);
    uint8_t not_visible_bl = in_sys_view ? 0u : 1u;

    const auto* ship_pool = *reinterpret_cast<const uint8_t* const*>(
        g_s9d.exe_base + s9d_rva::kShipPoolPtr);
    auto* null_ship = *reinterpret_cast<uint8_t* const*>(
        g_s9d.exe_base + s9d_rva::kNullShipPtr);
    const uint32_t ship_h = *reinterpret_cast<const uint32_t*>(self + 0x1cu);
    uint8_t* const ship = resolve_ship_pool_entity(
        ship_pool, ::mts::sdk::PdxRef<::mts::sdk::CShip>::from_raw(ship_h), null_ship);

    uint8_t* const pdx_entity = s9d_get_ship_gfx_pdx_entity(self);

    const bool ship_valid = (ship != null_ship)
        ? s9d_call_is_valid_devirt(ship, 0x20u)
        : (ship != nullptr && s9d_call_is_valid_devirt(ship, 0x20u));
    const bool ship_in_sys = ship_valid && (s9d_call_vt_bool<0x70>(ship + 0x20u) != 0u);

    const auto* fleet_pool = *reinterpret_cast<const uint8_t* const*>(
        g_s9d.exe_base + s9d_rva::kFleetPoolPtr);
    auto* null_fleet = *reinterpret_cast<uint8_t* const*>(
        g_s9d.exe_base + s9d_rva::kNullFleetPtr);
    const uint32_t fleet_h = *reinterpret_cast<const uint32_t*>(ship + 0xa58u);
    uint8_t* const fleet = resolve_fleet_pool_entity(
        fleet_pool, ::mts::sdk::PdxRef<::mts::sdk::CFleet>::from_raw(fleet_h), null_fleet);

    S9DFleetOrderCache local_fleet_cache{};
    const S9DFleetOrderCache* fleet_info = nullptr;
    if (g_s9d.frame_ctx.active) {
        if (g_s9d.frame_ctx.fleet_cache.fleet != fleet) {
            s9d_populate_fleet_order_cache(fleet, g_s9d.frame_ctx.fleet_cache);
        }
        fleet_info = &g_s9d.frame_ctx.fleet_cache;
    } else {
        s9d_populate_fleet_order_cache(fleet, local_fleet_cache);
        fleet_info = &local_fleet_cache;
    }

    int32_t viewed_sys_h = -1;
    if (g_s9d.frame_ctx.active) {
        viewed_sys_h = g_s9d.frame_ctx.viewed_sys_h;
    } else {
        const auto* idler = *reinterpret_cast<const uint8_t* const*>(
            g_s9d.exe_base + s9d_rva::kInGameIdlerPtr);
        if (idler != nullptr) {
            viewed_sys_h = *reinterpret_cast<const int32_t*>(idler + s9d_rva::kIdlerViewedSysOff);
        }
    }
    const bool should_render_in_sys = s9d_ship_should_render_in_sys(ship, viewed_sys_h);

    // Exact match to 0x010afeb9..0x010afee2: only flips `not_visible_bl` when BOTH
    // `ship_valid` AND `ship_in_sys` are true!
    if (not_visible_bl == 0u && ship_valid && ship_in_sys) {
        bool should_show = false;
        if (g_s9d.frame_ctx.active) {
            if (viewed_sys_h != -1 &&
                g_s9d.frame_ctx.viewed_galobj_valid &&
                should_render_in_sys &&
                !fleet_info->fleet_hidden_bit5) {
                const uint8_t* const coord = s9d_get_ship_coord(ship);
                if (*reinterpret_cast<const uint32_t*>(coord + 0x20u) ==
                    g_s9d.frame_ctx.viewed_galobj_handle) {
                    if (g_s9d.frame_ctx.is_observer_mode) {
                        should_show = true;
                    } else {
                        should_show = (g_s9d.fn_mgr_should_show_ship(nullptr, ship) != 0u);
                    }
                }
            }
        } else {
            should_show = (g_s9d.fn_mgr_should_show_ship(nullptr, ship) != 0u);
        }
        not_visible_bl = should_show ? 0u : 1u;
    }

    const bool has_override =
        (*reinterpret_cast<const int32_t*>(self + 0x1e8u) != 0) || (self[0x1ecu] != 0u);
    const bool hide_ship = has_override ? false : (not_visible_bl != 0u);

    // O(N) two-pointer CShieldHitEffect (`0xa0` B) update & compaction (0x010aff12..0x010b0003)
    bool any_shield_hit_60 = false;
    const int32_t hit_cnt = *reinterpret_cast<const int32_t*>(self + 0x1b4u);
    if (hit_cnt > 0) {
        uint8_t* const hit_data = *reinterpret_cast<uint8_t* const*>(self + 0x1a8u);
        S9DShieldHitMetrics hm{};
        s9d_compact_shield_hits_pure(
            self + 0x1a0u,
            hit_data,
            hit_cnt,
            hide_ship,
            (!hits_only && g_s9d.frame_ctx.active && g_s9d.frame_ctx.hit_dt >= 0.0f)
                ? g_s9d.frame_ctx.hit_dt : dt_real,
            scene_gfx,
            self,
            g_s9d.fn_shield_hit_update,
            g_s9d.fn_shield_hit_release,
            g_s9d.fn_shield_hit_move,
            g_s9d.fn_shield_hit_rem_range,
            &any_shield_hit_60,
            &hm);
        g_s9d.shield_hits_scanned     += hm.scanned;
        g_s9d.shield_hits_expired     += hm.expired;
        g_s9d.shield_hits_moves_saved += hm.moves_saved;
    }

    if (hits_only) return 1u;

    *reinterpret_cast<float*>(self + 0x22cu) += dt_real;
    if (*reinterpret_cast<const int32_t*>(self + 0x1ccu) > 0) {
        any_shield_hit_60 = true;
    }

    if (hide_ship) {
        return 0u;
    }

    if (*reinterpret_cast<const int32_t*>(self + 0x1e8u) != 0) {
        g_s9d.fn_sync_override(self, fleet);
    }

    if (fleet_info->has_special_order_120) {
        const uint8_t* const top_ord = *reinterpret_cast<const uint8_t* const*>(fleet + 0x2c8u);
        if (top_ord != nullptr && s9d_call_vt_bool2<0x130>(top_ord, fleet) != 0u) {
            if (g_s9d.fn_order_special(self, ship, fleet, pdx_entity, dt_real) != 0u) {
                return 1u;
            }
        }
    }
    if (self[0x1ecu] != 0u && *reinterpret_cast<const int32_t*>(self + 0x1e8u) == 0) {
        self[0x1ecu] = 0u;
        *reinterpret_cast<int32_t*>(self + 0x1f0u) = 0;
    }

    // Active death-fade tail (0x010b013a..0x010b0150 -> 0x010b059f..0x010b05f0)
    if (s9d_is_ship_gfx_death_fading(self)) {
        *reinterpret_cast<float*>(self + 0x238u) += dt_real;
        const float neg_elapsed = -(*reinterpret_cast<const float*>(self + 0x238u));
        *reinterpret_cast<float*>(self + 0x264u) =
            neg_elapsed / (*reinterpret_cast<const float*>(self + 0x234u));
        if (g_rv2_hooks.try_ship_cutover == nullptr ||
            !g_rv2_hooks.try_ship_cutover(self, ship, fleet, pdx_entity, 0.0f, dt_real, true)) {
            g_s9d.fn_apply_shader(self, ship, pdx_entity);
        }
        if (self[0x208u] != 0u) {
            g_s9d.fn_death_kinematic(self, dt_real, pdx_entity);
        }
        return 0u;
    }

    if (should_render_in_sys ||
        *reinterpret_cast<const int32_t*>(self + 0x1e8u) != 0 ||
        self[0x1ecu] != 0u) {
        s9d_ship_gfx_transform_fast(
            self,
            dt_sim,
            scene_gfx,
            ship,
            fleet,
            ship_valid,
            should_render_in_sys,
            fleet_info);
    }

    if (pdx_entity != nullptr) {
        // 1. Work-beam / special order effect (0x010b12d0)
        if (fleet_info->may_need_work_beam_fx ||
            *reinterpret_cast<void* const*>(self + 0x148u) != nullptr) {
            g_s9d.fn_update_jump_fx(self, ship, scene_gfx);
        } else {
            ++g_s9d.sub_fx_noop_skips;
        }

        // 2. Aux effect slots +0x128 / +0x130 (0x010b1eb0 — inline 2-pointer check)
        if (*reinterpret_cast<void* const*>(self + 0x128u) != nullptr ||
            *reinterpret_cast<void* const*>(self + 0x130u) != nullptr) {
            if (*reinterpret_cast<void* const*>(self + 0x128u) != nullptr) {
                g_s9d.fn_gfx_release_handle(scene_gfx, self + 0x128u);
            }
            if (*reinterpret_cast<void* const*>(self + 0x130u) != nullptr) {
                g_s9d.fn_gfx_release_handle(scene_gfx, self + 0x130u);
            }
        } else {
            ++g_s9d.sub_fx_noop_skips;
        }

        // 3. MIA / orbital-bombardment effect (0x010b44d0)
        if (fleet_info->may_need_mia_fx ||
            *reinterpret_cast<void* const*>(self + 0x140u) != nullptr) {
            g_s9d.fn_update_mia_fx(self, ship, scene_gfx);
        } else {
            ++g_s9d.sub_fx_noop_skips;
        }

        // 4. Hull damage / explosion sub-effects (0x010b1f00)
        if (*reinterpret_cast<const int32_t*>(self + 0x16cu) > 0 ||
            *reinterpret_cast<const uint8_t*>(g_s9d.exe_base + s9d_rva::kDebugSpawnDmgFxByte) != 0u) {
            g_s9d.fn_update_dmg_fx(self, dt_real, scene_gfx);
        } else {
            ++g_s9d.sub_fx_noop_skips;
        }

        // 5. Ship aura component visuals (0x010b2130)
        if (*reinterpret_cast<const int32_t*>(ship + 0xde4u) > 0 ||
            *reinterpret_cast<const int32_t*>(self + 0x1e4u) > 0) {
            g_s9d.fn_update_aura_fx(self, ship, scene_gfx);
        } else {
            ++g_s9d.sub_fx_noop_skips;
        }

        if (!ship_valid || !ship_in_sys) {
            if (g_s9d.fn_start_death_fade(
                    self,
                    dt_real,
                    ship,
                    pdx_entity,
                    any_shield_hit_60 ? 1u : 0u) == 0u) {
                return 0u;
            }
        }
    }

    return 1u;
}

// ============================================================================
// V2.2 Deterministic 16-Core Ship Update, Per-Ship Beam Buffering & VERIFY=N
// ============================================================================
struct S9dThreadParCtx {
    int32_t par_ship_idx   = -1; // >= 0 ONLY on parallel worker Stage A/B
    int32_t order_ship_idx = -1; // >= 0 on parallel worker Stage A/B, Mid-Step MID_SERIAL, AND Post-Pass POST_SERIAL!
    int32_t beam_buf_idx   = -1; // >= 0 when AddBeam buffers into per_ship_beams[beam_buf_idx] (PAR + Mid-Step MID_SERIAL!)
    uint8_t stage          = 0u; // 0 = serial, 1 = Stage A (hull), 2 = Stage B (turrets/cutover/trail)
    uint8_t pad[3]{};
};
static_assert(sizeof(S9dThreadParCtx) == 16u);
thread_local S9dThreadParCtx t_s9d_par_ctx{};

bool s9d_is_va_committed(uintptr_t va, size_t min_bytes, bool require_exec) noexcept {
    if (va == 0u || min_bytes == 0u) return false;
    MEMORY_BASIC_INFORMATION mbi{};
    if (VirtualQuery(reinterpret_cast<const void*>(va), &mbi, sizeof(mbi)) != sizeof(mbi)) {
        return false;
    }
    if (mbi.State != MEM_COMMIT || (mbi.Protect & PAGE_GUARD)) return false;
    // Check the complete range before touching either probe byte.
    const uintptr_t within = va - reinterpret_cast<uintptr_t>(mbi.BaseAddress);
    if (within >= mbi.RegionSize || min_bytes > mbi.RegionSize - within) return false;
    const DWORD prot = mbi.Protect & 0xFFu;
    if (prot == PAGE_NOACCESS) return false;
    if (require_exec) {
        if (prot != PAGE_EXECUTE && prot != PAGE_EXECUTE_READ &&
            prot != PAGE_EXECUTE_READWRITE && prot != PAGE_EXECUTE_WRITECOPY) {
            return false;
        }
        // Synthetic unit tests reserve RWX pages zero-filled unless stubbed: check non-zero opcode
        uint8_t probe_op[2]{};
        if (sizeof(probe_op) > mbi.RegionSize - within) return false;
        std::memcpy(probe_op, reinterpret_cast<const void*>(va), sizeof(probe_op));
        if (probe_op[0] == 0u && probe_op[1] == 0u) {
            return false;
        }
    }
    return true;
}

struct S9dParallelBlockGuard {
    uint8_t* flag_ptr = nullptr;
    bool     captured = false;

    S9dParallelBlockGuard(uintptr_t exe_base, bool valid_va) noexcept {
        if (exe_base != 0u && valid_va) {
            flag_ptr = reinterpret_cast<uint8_t*>(exe_base + s9d_rva::kInParallelBlockByte);
            if (*flag_ptr == 0u) {
                *flag_ptr = 1u;
                std::atomic_thread_fence(std::memory_order_seq_cst);
                captured = true;
            }
        }
    }
    ~S9dParallelBlockGuard() noexcept {
        if (captured && flag_ptr != nullptr) {
            std::atomic_thread_fence(std::memory_order_seq_cst);
            *flag_ptr = 0u;
        }
    }
    S9dParallelBlockGuard(const S9dParallelBlockGuard&) = delete;
    S9dParallelBlockGuard& operator=(const S9dParallelBlockGuard&) = delete;
};

#ifdef _MSC_VER
#pragma warning(push)
#pragma warning(disable : 4324) // intentional 64B cache-line padding on atomic counters
#endif

class S9dShipParPool {
public:
    using StageRangeFn = void (*)(void* ctx, int32_t begin_idx, int32_t end_idx) noexcept;

private:
    static constexpr int32_t kChunkShips = 32; // 32 * 0x2e0 & 32 * 0xe50 are exact 64B cache-line multiples!

    SRWLOCK                  srw_lock_     = SRWLOCK_INIT;
    CONDITION_VARIABLE       cv_work_      = CONDITION_VARIABLE_INIT;
    std::vector<HANDLE>      workers_{};
    uint32_t                 total_threads_ = 0u;
    bool                     pool_ready_    = false;
    bool                     stop_          = false;
    uint64_t                 epoch_         = 0u;

    alignas(64) std::atomic<int32_t>  next_a_{0};
    alignas(64) std::atomic<int32_t>  next_b_{0};
    alignas(64) std::atomic<uint32_t> done_a_{0};
    alignas(64) std::atomic<uint32_t> done_b_{0};

    uint32_t                 participants_  = 1u;
    int32_t                  job_count_     = 0;
    uint32_t                 job_mxcsr_     = 0x1F80u;
    StageRangeFn             fn_a_          = nullptr;
    StageRangeFn             fn_b_          = nullptr;
    void*                    job_ctx_       = nullptr;

    struct WorkerStartArg {
        S9dShipParPool* pool         = nullptr;
        uint64_t        ccd_mask     = 0ULL;
        DWORD           ideal_lp     = MAXIMUM_PROCESSORS;
    };

    static void discover_topology_masks(
        uint64_t              hint_primary,
        uint64_t              hint_secondary,
        uint32_t*             out_auto_threads,
        uint64_t*             out_primary_mask,
        uint64_t*             out_secondary_mask,
        std::vector<DWORD>*   out_phys_first_lps) noexcept
    {
        DWORD_PTR proc_aff = 0u, sys_aff = 0u;
        if (!GetProcessAffinityMask(GetCurrentProcess(), &proc_aff, &sys_aff) || proc_aff == 0u) {
            proc_aff = ~static_cast<DWORD_PTR>(0u);
        }
        const uint64_t allowed = static_cast<uint64_t>(proc_aff);

        uint64_t l3_masks[16]{};
        uint64_t l3_sizes[16]{};
        uint32_t l3_cnt = 0u;
        uint64_t p_eff_mask = 0ULL;
        uint64_t e_eff_mask = 0ULL;
        uint8_t  max_eff_class = 0u;

        DWORD len = 0u;
        GetLogicalProcessorInformationEx(RelationAll, nullptr, &len);
        if (len > 0u && len <= (256u * 1024u)) {
            std::vector<uint8_t> buf(len, 0u);
            auto* base = reinterpret_cast<SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX*>(buf.data());
            if (GetLogicalProcessorInformationEx(RelationAll, base, &len)) {
                size_t off = 0u;
                while (off + sizeof(PROCESSOR_RELATIONSHIP) <= len) {
                    const uint8_t* rec_ptr = &buf[off];
                    const auto* rec = reinterpret_cast<const SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX*>(rec_ptr);
                    if (rec->Size == 0u || off + rec->Size > len) break;
                    if (rec->Relationship == RelationProcessorCore && rec->Processor.GroupCount >= 1u &&
                        rec->Processor.GroupMask[0].Group == 0u) {
                        if (rec->Processor.EfficiencyClass > max_eff_class) {
                            max_eff_class = rec->Processor.EfficiencyClass;
                        }
                    }
                    off += rec->Size;
                }
                off = 0u;
                while (off + sizeof(PROCESSOR_RELATIONSHIP) <= len) {
                    const uint8_t* rec_ptr = &buf[off];
                    const auto* rec = reinterpret_cast<const SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX*>(rec_ptr);
                    if (rec->Size == 0u || off + rec->Size > len) break;
                    if (rec->Relationship == RelationProcessorCore && rec->Processor.GroupCount >= 1u &&
                        rec->Processor.GroupMask[0].Group == 0u) {
                        const uint64_t cm = static_cast<uint64_t>(rec->Processor.GroupMask[0].Mask) & allowed;
                        if (cm != 0ULL) {
                            unsigned long bit = 0ul;
                            _BitScanForward64(&bit, cm);
                            out_phys_first_lps->push_back(static_cast<DWORD>(bit));
                            if (max_eff_class > 0u) {
                                if (rec->Processor.EfficiencyClass == max_eff_class) p_eff_mask |= cm;
                                else e_eff_mask |= cm;
                            }
                        }
                    } else if (rec->Relationship == RelationCache && rec->Cache.Level == 3u &&
                               rec->Cache.GroupMask.Group == 0u &&
                               l3_cnt < 16u) {
                        const uint64_t lm = static_cast<uint64_t>(rec->Cache.GroupMask.Mask) & allowed;
                        if (lm != 0ULL) {
                            l3_masks[l3_cnt] = lm;
                            l3_sizes[l3_cnt] = rec->Cache.CacheSize;
                            ++l3_cnt;
                        }
                    }
                    off += rec->Size;
                }
            }
        }

        uint64_t pri = hint_primary & allowed;
        uint64_t sec = hint_secondary & allowed;
        if (pri == 0ULL) {
            if (p_eff_mask != 0ULL && e_eff_mask != 0ULL) {
                pri = p_eff_mask;
                sec = e_eff_mask;
            } else if (l3_cnt >= 2u) {
                uint32_t best = 0u;
                for (uint32_t i = 1u; i < l3_cnt; ++i) {
                    if (l3_sizes[i] > l3_sizes[best]) best = i;
                }
                pri = l3_masks[best];
                sec = 0ULL;
                for (uint32_t i = 0u; i < l3_cnt; ++i) {
                    if (i != best) sec |= l3_masks[i];
                }
            } else {
                pri = allowed;
                sec = 0ULL;
            }
        }

        SYSTEM_INFO si{};
        GetSystemInfo(&si);
        const uint32_t lp_cnt = (si.dwNumberOfProcessors > 0u) ? si.dwNumberOfProcessors : 1u;
        const uint32_t phys_cnt = !out_phys_first_lps->empty()
            ? static_cast<uint32_t>(out_phys_first_lps->size())
            : lp_cnt;
        // Prefer 16 threads on 8C/16T or 16C/32T CPUs (matching V2.2 16-core design)
        const uint32_t auto_t = std::clamp<uint32_t>(std::max<uint32_t>(phys_cnt, std::min<uint32_t>(lp_cnt, 16u)), 1u, 16u);
        *out_auto_threads   = auto_t;
        *out_primary_mask   = pri;
        *out_secondary_mask = sec;
    }

    void run_participant_stages() noexcept {
        const int32_t total = job_count_;
        if (fn_a_ != nullptr) {
            for (;;) {
                const int32_t beg = next_a_.fetch_add(kChunkShips, std::memory_order_relaxed);
                if (beg >= total) break;
                const int32_t end = (beg + kChunkShips < total) ? (beg + kChunkShips) : total;
                fn_a_(job_ctx_, beg, end);
            }
        }

        // Intra-pool Stage A -> Stage B barrier (guarantees all hull & section WorldMat_NEW are visible)
        const uint32_t part = participants_;
        done_a_.fetch_add(1u, std::memory_order_acq_rel);
        uint32_t spins = 0u;
        while (done_a_.load(std::memory_order_acquire) < part) {
            _mm_pause();
            if ((++spins & 4095u) == 0u) {
                SwitchToThread();
            }
        }

        if (fn_b_ != nullptr) {
            for (;;) {
                const int32_t beg = next_b_.fetch_add(kChunkShips, std::memory_order_relaxed);
                if (beg >= total) break;
                const int32_t end = (beg + kChunkShips < total) ? (beg + kChunkShips) : total;
                fn_b_(job_ctx_, beg, end);
            }
        }

        done_b_.fetch_add(1u, std::memory_order_acq_rel);
    }

    static DWORD WINAPI worker_entry(LPVOID param) noexcept {
        auto* start_arg = static_cast<WorkerStartArg*>(param);
        S9dShipParPool* const pool     = start_arg->pool;
        const uint64_t        ccd_mask = start_arg->ccd_mask;
        const DWORD           ideal_lp = start_arg->ideal_lp;
        delete start_arg;

        // NEVER use THREAD_PRIORITY_LOWEST (causes severe Fork-Join convoy stalls!)
        SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_NORMAL);
        if (ccd_mask != 0ULL) {
            SetThreadAffinityMask(GetCurrentThread(), static_cast<DWORD_PTR>(ccd_mask));
        }
        if (ideal_lp < 64u) {
            SetThreadIdealProcessor(GetCurrentThread(), ideal_lp);
        }

        uint64_t seen_epoch = 0u;
        for (;;) {
            AcquireSRWLockExclusive(&pool->srw_lock_);
            while (!pool->stop_ && pool->epoch_ == seen_epoch) {
                SleepConditionVariableSRW(&pool->cv_work_, &pool->srw_lock_, INFINITE, 0u);
            }
            if (pool->stop_) {
                ReleaseSRWLockExclusive(&pool->srw_lock_);
                return 0u;
            }
            seen_epoch = pool->epoch_;
            const uint32_t target_mxcsr = pool->job_mxcsr_;
            ReleaseSRWLockExclusive(&pool->srw_lock_);

            const uint32_t prev_mxcsr = _mm_getcsr();
            if (prev_mxcsr != target_mxcsr) {
                _mm_setcsr(target_mxcsr);
            }
            pool->run_participant_stages();
            if (prev_mxcsr != target_mxcsr) {
                _mm_setcsr(prev_mxcsr);
            }
        }
    }

public:
    void ensure_configured(const S9dShipParConfig& cfg) noexcept {
        if (!cfg.enable) {
            return;
        }
        uint32_t auto_threads = 1u;
        uint64_t pri_mask = 0ULL, sec_mask = 0ULL;
        std::vector<DWORD> phys_lps{};
        discover_topology_masks(
            cfg.primary_core_mask, cfg.secondary_core_mask,
            &auto_threads, &pri_mask, &sec_mask, &phys_lps);
        const uint32_t want_total = (cfg.threads > 0u)
            ? std::clamp<uint32_t>(cfg.threads, 1u, 64u)
            : auto_threads;

        if (pool_ready_ && total_threads_ == want_total) {
            return;
        }
        if (pool_ready_) {
            shutdown(false);
        }

        stop_          = false;
        epoch_         = 0u;
        total_threads_ = want_total;
        pool_ready_    = true;
        if (want_total <= 1u) {
            return;
        }

        std::vector<DWORD> pri_lps{}, sec_lps{};
        for (DWORD lp : phys_lps) {
            const uint64_t b = 1ULL << lp;
            if ((pri_mask & b) != 0ULL) pri_lps.push_back(lp);
            else if ((sec_mask & b) != 0ULL) sec_lps.push_back(lp);
        }

        const uint32_t num_workers = want_total - 1u;
        workers_.reserve(num_workers);
        for (uint32_t wi = 0u; wi < num_workers; ++wi) {
            auto* arg = new (std::nothrow) WorkerStartArg{};
            if (!arg) break;
            arg->pool = this;
            // Spread workers across physical cores: primary CCD physical cores first (skipping LP0 for TR_0_MAIN),
            // then secondary CCD physical cores, then wrap across CCD masks (CCD-wide mask prevents preemption convoy).
            const size_t pri_avail = (pri_lps.size() > 1u) ? (pri_lps.size() - 1u) : 0u;
            if (wi < pri_avail) {
                arg->ccd_mask = pri_mask;
                arg->ideal_lp = pri_lps[wi + 1u];
            } else if (!sec_lps.empty() && (wi - pri_avail) < sec_lps.size()) {
                arg->ccd_mask = sec_mask;
                arg->ideal_lp = sec_lps[wi - pri_avail];
            } else if (sec_mask != 0ULL && ((wi & 1u) != 0u)) {
                arg->ccd_mask = sec_mask;
                arg->ideal_lp = sec_lps.empty() ? MAXIMUM_PROCESSORS : sec_lps[wi % sec_lps.size()];
            } else {
                arg->ccd_mask = pri_mask;
                arg->ideal_lp = pri_lps.empty() ? MAXIMUM_PROCESSORS : pri_lps[(wi + 1u) % pri_lps.size()];
            }

            HANDLE h = CreateThread(nullptr, 0u, &S9dShipParPool::worker_entry, arg, 0u, nullptr);
            if (h != nullptr) {
                workers_.push_back(h);
            } else {
                delete arg;
                break;
            }
        }
        total_threads_ = 1u + static_cast<uint32_t>(workers_.size());
    }

    void dispatch_two_stage(
        int32_t      count,
        StageRangeFn fn_a,
        StageRangeFn fn_b,
        void*        ctx) noexcept
    {
        if (count <= 0) return;
        const uint32_t active_workers = static_cast<uint32_t>(workers_.size());
        if (active_workers == 0u || count <= kChunkShips) {
            if (fn_a) fn_a(ctx, 0, count);
            if (fn_b) fn_b(ctx, 0, count);
            return;
        }

        next_a_.store(0, std::memory_order_relaxed);
        next_b_.store(0, std::memory_order_relaxed);
        done_a_.store(0u, std::memory_order_relaxed);
        done_b_.store(0u, std::memory_order_relaxed);
        participants_ = 1u + active_workers;
        job_count_    = count;
        job_mxcsr_    = _mm_getcsr();
        fn_a_         = fn_a;
        fn_b_         = fn_b;
        job_ctx_      = ctx;

        AcquireSRWLockExclusive(&srw_lock_);
        ++epoch_;
        ReleaseSRWLockExclusive(&srw_lock_);
        WakeAllConditionVariable(&cv_work_);

        run_participant_stages();

        uint32_t spins = 0u;
        while (done_b_.load(std::memory_order_acquire) < participants_) {
            _mm_pause();
            if ((++spins & 4095u) == 0u) {
                SwitchToThread();
            }
        }
    }

    void shutdown(bool process_terminating) noexcept {
        if (!pool_ready_ && workers_.empty()) return;
        AcquireSRWLockExclusive(&srw_lock_);
        stop_ = true;
        ReleaseSRWLockExclusive(&srw_lock_);
        WakeAllConditionVariable(&cv_work_);

        if (!process_terminating && !workers_.empty()) {
            for (HANDLE h : workers_) {
                if (h != nullptr) {
                    WaitForSingleObject(h, INFINITE);
                    CloseHandle(h);
                }
            }
        }
        workers_.clear();
        pool_ready_    = false;
        total_threads_ = 0u;
    }

    [[nodiscard]] bool is_ready() const noexcept { return pool_ready_; }
    [[nodiscard]] uint32_t total_threads() const noexcept { return total_threads_; }
    [[nodiscard]] uint32_t planned_threads(const S9dShipParConfig& cfg) const noexcept {
        if (!cfg.enable) return 0u;
        if (pool_ready_) return total_threads_;
        if (cfg.threads > 0u) return std::clamp<uint32_t>(cfg.threads, 1u, 64u);
        uint32_t auto_threads = 1u;
        uint64_t pri_mask = 0ULL, sec_mask = 0ULL;
        std::vector<DWORD> phys_lps{};
        discover_topology_masks(
            cfg.primary_core_mask, cfg.secondary_core_mask,
            &auto_threads, &pri_mask, &sec_mask, &phys_lps);
        return auto_threads;
    }
};

#ifdef _MSC_VER
#pragma warning(pop)
#endif

struct S9dPhase4ShipPlan {
    uint8_t* ship_gfx          = nullptr;
    uint8_t* ship              = nullptr;
    uint8_t* fleet             = nullptr;
    uint8_t* root_ent          = nullptr;
    int32_t  orig_ship_idx     = -1;
    int32_t  design_idx        = -1;
    uint32_t prewarm_nodes     = 0u;
    int32_t  lower_targets[16]{};
    int32_t  higher_targets[16]{};
    uint16_t topo_slot         = 0xFFFFu;
    uint8_t  lower_target_cnt  = 0u;
    uint8_t  higher_target_cnt = 0u;
    uint8_t  turret_steady     = 0u;
    uint8_t  trail_disabled    = 0u;
    uint8_t  may_remove        = 0u;
    uint8_t  may_swap_remove   = 0u;
    uint8_t  is_destructive    = 0u;
    uint8_t  force_serial      = 0u;
    uint8_t  worker_cutover_ok = 0u;
    uint8_t  late_prepare      = 0u;
    uint8_t  late_ready        = 0u;
    uint8_t  mid_alive         = 0u;
};

struct S9dVerifyPreclassified {
    const std::vector<S9dPhase4ShipPlan>*          plans           = nullptr;
    const std::vector<uint8_t>*                    par_mask        = nullptr;
    const std::vector<uint8_t>*                    hull_only_mask  = nullptr;
    const std::vector<uint8_t>*                    stage_a_mask    = nullptr;
    const std::vector<uint8_t>*                    mid_mask        = nullptr;
    const std::vector<uint8_t>*                    mid_alive       = nullptr;
    const std::vector<uint32_t>*                   pred_bases      = nullptr;
    const std::vector<uint32_t>*                   pred_cnts       = nullptr;
    const std::vector<float>*                      old_ship_pos3   = nullptr;
    const std::vector<std::vector<S9dBeamRecord>>* mid_beams       = nullptr;
    uint32_t                                       par_slice_nodes = 0u;
    uint32_t                                       num_par         = 0u;
    uint32_t                                       num_hull_only   = 0u;
    uint32_t                                       num_mid_serial  = 0u;
    int32_t                                        mid_limit       = 0;
};

struct S9dParallelRuntime {
    S9dShipParConfig                        cfg{};
    S9dShipParPool                          pool{};
    void*                                   last_beam_arr     = nullptr;

    // Reusable heap scratch (0 steady-state heap allocations!)
    std::vector<S9DFleetOrderCache>         fleet_caches{};
    std::vector<S9dPhase4ShipPlan>          plans{};
    std::vector<uint8_t>                    is_par_u8{};
    std::vector<uint8_t>                    hull_only_par_u8{};
    std::vector<uint8_t>                    stage_a_hull_u8{};
    std::vector<uint8_t>                    mid_serial_u8{};
    std::vector<uint8_t>                    mid_serial_done{};
    std::vector<uint8_t>                    has_old_snap_u8{};
    std::vector<uint8_t>                    tentative_par_u8{};
    int32_t                                 mid_limit         = 0;
    uint32_t                                num_hull_only     = 0u;
    uint32_t                                num_mid_serial    = 0u;
    std::vector<uint32_t>                   pred_bases{};
    std::vector<uint32_t>                   pred_cnts{};
    std::vector<uint32_t>                   actual_bases{};
    std::vector<uint32_t>                   actual_cnts{};
    std::vector<std::vector<S9dBeamRecord>> per_ship_beams{};
    std::vector<std::pair<void*, int32_t>>  beam_arr_init_sizes{};
    const uint8_t*                          cur_ships_base            = nullptr;
    int32_t                                 cur_ships_cnt             = 0;
    std::vector<float>                      old_ship_pos3{};
    bool                                    verify_capture_par_subset = false;
    std::vector<uint8_t>                    verify_cand_par_beams{};
    std::vector<void*>                      verify_late_roots{};
    std::vector<S9dEmitterVerifyItem>        verify_late_emitters{};
    std::vector<uint8_t>                    verify_cand_par_pose_nodes{};
    bool                                    serial_beam_tap_active    = false;
    void*                                   serial_tap_orig_arr       = nullptr;
    int32_t                                 serial_tap_orig_cnt       = 0;
    std::vector<uint8_t>                    serial_tap_orig_bytes{};
    std::vector<S9dBeamRecord>              serial_tapped_ship_beams{};

    // Telemetry
    uint64_t par_frames           = 0u;
    uint64_t par_ships_eligible   = 0u;
    uint64_t par_ships_hull_only  = 0u;
    uint64_t par_ships_serial     = 0u;
    uint64_t par_ships_mid_serial = 0u;
    std::atomic<uint64_t> par_beams_buffered{0u};
    uint64_t par_beams_merged     = 0u;
    uint64_t verify_frames        = 0u;
    uint64_t verify_ships         = 0u;
    uint64_t verify_mismatches    = 0u;
    int64_t  pre_pass_qpc_sum     = 0;
    int64_t  par_pass_qpc_sum     = 0;
    int64_t  mid_pass_qpc_sum     = 0;
    int64_t  post_pass_qpc_sum    = 0;
    uint64_t rej_remove_or_tail   = 0u;
    uint64_t rej_fleet_or_cloak   = 0u;
    uint64_t rej_hit              = 0u;
    uint64_t rej_dmg              = 0u;
    uint64_t rej_aura             = 0u;
    uint64_t rej_tractor_or_fx    = 0u;
    uint64_t rej_anim             = 0u;
    uint64_t rej_turret           = 0u;
    uint64_t rej_turret_direct    = 0u;
    uint64_t rej_turret_domino    = 0u;
    uint64_t rej_prewarm          = 0u;
    uint64_t late_considered      = 0u;
    uint64_t late_ready_count     = 0u;
    uint64_t late_fallback        = 0u;
    uint64_t late_verified_roots  = 0u;
    uint64_t late_ref_emitters    = 0u;
    bool     logged_shutdown      = false;
};

S9dParallelRuntime g_s9d_par{};

// Inline 0x00dc4530: stationary ship check used by 0x010af600
inline bool s9d_is_ship_stationary_0x00dc4530(const uint8_t* ship) noexcept {
    const auto sv = V462ShipRenderView::from_raw(ship);
    if (sv.cur_sys_id() != sv.prev_sys_id()) {
        return false;
    }
    if (sv.cur_pos_x_fp() != sv.prev_pos_x_fp()) {
        return false;
    }
    if (sv.cur_pos_y_fp() != sv.prev_pos_y_fp()) {
        return false;
    }
    const int64_t da = sv.cur_heading_fp() - sv.target_heading_fp();
    const int64_t abs_da = (da < 0) ? -da : da;
    return abs_da <= 0x2710LL;
}

inline bool s9d_is_jump_order_type(uint32_t ord_type) noexcept {
    return (ord_type == 0x2d0du || ord_type == 0x2d0eu || ord_type == 0x33a2u);
}

inline bool s9d_ship_is_tractored_check(const uint8_t* ship) noexcept {
    if (g_s9d.fn_ship_is_tractored != nullptr) {
        return g_s9d.fn_ship_is_tractored(ship) != 0u;
    }
    return V462ShipRenderView::from_raw(ship).tractor_beam_source_fp() >= 0;
}

inline bool s9d_ship_needs_aura_fx(const uint8_t* self, const uint8_t* ship) noexcept {
    if (V462ShipGfxView::from_const_raw(self).aura_fx_count() > 0) return true;
    const auto sv = V462ShipRenderView::from_raw(ship);
    const int32_t acnt = sv.auras_count();
    if (acnt <= 0) return false;
    if (g_s9d.fn_aura_get_template == nullptr) return true;
    const auto* const abase = sv.auras_data();
    if (!abase) return false;
    for (int32_t k = 0; k < acnt; ++k) {
        const auto* const tmpl = static_cast<const uint8_t*>(
            g_s9d.fn_aura_get_template(abase + static_cast<size_t>(k) * 0x60u + 0x10u));
        if (tmpl != nullptr &&
            ::mts::sdk::read_field<int32_t>(tmpl, v462_s9d::CAuraTemplateLayout::kHasVisualFxOffset) != 0) {
            return true;
        }
    }
    return false;
}

// Returns true iff 0x010af600 (`UpdateEngineAnimState`) is guaranteed to be a pure read-only no-op this frame!
bool s9d_is_engine_anim_steady(
    const uint8_t*            self,
    const uint8_t*            ship,
    const uint8_t*            fleet,
    const S9DFleetOrderCache& fleet_info) noexcept
{
    const auto sg = V462ShipGfxView::from_const_raw(self);
    const int32_t d24 = sg.engine_state_a();
    const int32_t d28 = sg.engine_state_b();
    if (d28 != 0 && d28 == d24) return true;
    const int32_t d2c = sg.engine_state_c();
    if (d2c != 0 && d2c == d24) return true;

    if (!fleet_info.fleet_valid) return false;
    const auto fv = V462FleetRenderView::from_raw(fleet);
    const uint8_t* const combat_ptr = fv.combat_ptr();
    const uint8_t want_19 =
        ((combat_ptr != nullptr &&
          ::mts::sdk::read_field<int32_t>(combat_ptr, v462_s9d::CFleetCombatLayout::kActiveCombatantsOffset) != 0 &&
          fv.in_combat_count() != 0) ||
         (sg.shield_hit_count() > 0)) ? 1u : 0u;
    if (want_19 != sg.engine_combat_flag()) return false;

    const uint8_t* const top_ord = fv.top_order();
    if (top_ord == nullptr) return false;
    const uint8_t* const sub_ord = V462FleetOrderView::from_raw(top_ord).sub_order();
    if (sub_ord == nullptr) return false;

    const uint8_t cur_18 = sg.engine_windup_state();
    if (s9d_is_jump_order_type(V462FleetOrderView::from_raw(top_ord).order_type()) ||
        s9d_is_jump_order_type(V462FleetOrderView::from_raw(sub_ord).order_type())) {
        // Audited 0x010af748..0x010af8e3: cl is 2 or 3; for both cl==2 and cl==3, when
        // self[0x18]==2 and bpl==0 (want_19==self[0x19]), 0x010af600 returns with 0 calls & 0 mutations!
        return (cur_18 == 2u);
    }
    if (fleet_info.has_windup_ftl_150) {
        return (cur_18 == fleet_info.fleet_windup_state_18);
    }
    if (cur_18 != 1u && cur_18 != 2u) return false;
    const uint8_t want_18 = s9d_is_ship_stationary_0x00dc4530(ship) ? 1u : 2u;
    return (want_18 == cur_18);
}

// Checks whether all turrets on `self` are steady-state (no new muzzle entity spawn, no StopEffectHandle,
// no new target visual PRNG advance, and no read-after-write on a preceding SERIAL_ONLY ship).
bool s9d_eval_ship_turret_precheck(
    int32_t            ship_idx,
    S9dPhase4ShipPlan& plan,
    float              dt_eff,
    uint8_t*           ships_base,
    int32_t            active_cnt,
    int32_t            tail_guard_start) noexcept
{
    plan.lower_target_cnt  = 0u;
    plan.higher_target_cnt = 0u;
    if (dt_eff == 0.0f) return true;
    uint8_t* const self = plan.ship_gfx;
    const uint8_t* const ship = plan.ship;
    uint8_t* const slot = s9d_get_ship_gfx_active_slot(self);
    if (!slot) return true;
    const auto slot_v = V462ShipGfxSlotView::from_raw(slot);
    const int32_t sec_cnt = slot_v.sections_count();
    uint8_t* const sec_base = slot_v.sections_ptr();
    if (sec_cnt <= 0 || sec_base == nullptr) return true;

    const void* ship_gfx_cult     = nullptr;
    bool        resolved_gfx_cult = false;

    for (int32_t si = 0; si < sec_cnt; ++si) {
        const uint8_t* const sec = sec_base + static_cast<size_t>(si) * v462_s9d::CShipSectionGraphicsLayout::kKnownExactSize;
        const auto sec_v = V462ShipSecGfxView::from_raw(sec);
        const int32_t sec_ent_cnt = sec_v.entities_count();
        const int32_t tur_cnt     = sec_v.turrets_count();
        const uint8_t* const tur_base = sec_v.turrets_ptr();
        if (tur_cnt <= 0 || tur_base == nullptr) continue;

        for (int32_t ti = 0; ti < tur_cnt; ++ti) {
            const uint8_t* const tur = tur_base + static_cast<size_t>(ti) * v462_s9d::CTurretGraphicsLayout::kKnownExactSize;
            const auto tur_v = V462TurretGfxView::from_raw(tur);
            const int32_t mount_idx = tur_v.mount_idx();
            if (mount_idx < 0 || mount_idx >= sec_ent_cnt) continue;
            void* const eff_88 = tur_v.charge_effect();

            if (g_s9d.fn_sec_get_ship_sec != nullptr && g_s9d.fn_ship_sec_get_weap != nullptr) {
                const int32_t w_sec_idx = tur_v.weapon_sec_idx();
                if (w_sec_idx < 0 || w_sec_idx >= sec_cnt) {
                    if (eff_88 != nullptr) return false;
                    continue;
                }
                void* const ship_sec = g_s9d.fn_sec_get_ship_sec(
                    sec_base + static_cast<size_t>(w_sec_idx) * v462_s9d::CShipSectionGraphicsLayout::kKnownExactSize);
                if (!ship_sec) {
                    if (eff_88 != nullptr) return false;
                    continue;
                }
                const auto* const weap = static_cast<const uint8_t*>(
                    g_s9d.fn_ship_sec_get_weap(ship_sec, tur_v.weapon_idx()));
                if (!weap) {
                    if (eff_88 != nullptr) return false;
                    continue;
                }
                const auto weap_v = V462WeaponCompView::from_raw(weap);

                const int32_t tur_shots  = tur_v.last_shots();
                const int32_t weap_shots = weap_v.shots_fired();
                if (tur_shots == -1 || tur_shots != weap_shots) {
                    return false; // New shot fired (timestamps push + muzzle flash spawn) -> SERIAL_ONLY
                }
                const int64_t cooldown_fp = weap_v.cooldown_fp();
                if (eff_88 != nullptr && cooldown_fp <= 0) {
                    // Audited 0x0152cf7e..0x0152cfa0: StopEffectHandle(scene_gfx, &tur[0x88]) ONLY executes
                    // on the single frame when [tur + 0x88] != nullptr && weap->m_Cooldown <= 0!
                    return false;
                }
                if (cooldown_fp > 0) {
                    // Audited 0x0152cc94..0x0152d041: when tur_shots == weap_shots and m_Cooldown > 0:
                    // - if eff_88 != nullptr, 0x0152ccbb jumps to 0x0152cf88 and 0x0152cf94 skips StopEffectHandle!
                    // - if eff_88 == nullptr, 0x0152cccc spawns a charging entity ONLY if [proj_gfx + 0x164] > 0!
                    // - 0x0152cfb7..0x0152d040 runs cooldown anims ONLY if [proj_gfx + 0xbc/+0xc4/+0xcc] != 0!
                    if (g_s9d.fn_ship_get_gfx_culture != nullptr &&
                        g_s9d.fn_weap_get_proj_gfx != nullptr &&
                        ship != nullptr) {
                        if (!resolved_gfx_cult) {
                            ship_gfx_cult     = g_s9d.fn_ship_get_gfx_culture(ship);
                            resolved_gfx_cult = true;
                        }
                        const void* const weap_tmpl = weap_v.weapon_template();
                        const auto* const proj_gfx  = (weap_tmpl != nullptr && ship_gfx_cult != nullptr)
                            ? static_cast<const uint8_t*>(g_s9d.fn_weap_get_proj_gfx(weap_tmpl, ship_gfx_cult))
                            : nullptr;
                        if (proj_gfx != nullptr && s9d_call_is_valid_devirt(proj_gfx, 0x08u)) {
                            const auto pgv = V462ProjGfxView::from_raw(proj_gfx);
                            if ((eff_88 == nullptr && pgv.charge_entity_count() > 0) || pgv.has_cooldown_anim()) {
                                return false;
                            }
                        }
                    } else {
                        return false;
                    }
                }

                if (weap_v.disabled_flag() == 0u && g_s9d.fn_weap_resolve_target != nullptr) {
                    const int32_t mslot = tur_v.muzzle_slot();
                    void* const muzzle_ent = tur_v.muzzle_entity_by_slot(mslot);
                    // Audited 0x0152c76b..0x0152c7bc: CTurretGraphics::Update tests ONLY [tur + 0x38 + mslot*8]
                    // before calling 0x0152c570; turretless fixed mounts ([tur+0x38]==nullptr, [tur+0x48]!=nullptr)
                    // jump directly to 0x0152c8d6 without reading target ships or touching [tur+0x18] / PRNG!
                    if (muzzle_ent != nullptr) {
                        const auto* const tgt_sub20 = static_cast<const uint8_t*>(
                            g_s9d.fn_weap_resolve_target(weap_v.target_resolver_subobj_ptr()));
                        const auto call_tgt_spatial_ok = [](const uint8_t* sub) noexcept -> bool {
                            const auto tsv = V462ShipSpatialView::from_raw(sub);
                            if (tsv.target_kind() != 0) return false;
                            const uintptr_t tvt = tsv.vptr();
                            const uintptr_t fn_78 = ::mts::sdk::read_field<uintptr_t>(
                                reinterpret_cast<const void*>(tvt), v462_s9d::CShipSpatialMethodsLayout::kIsTargetableOffset);
                            const uintptr_t fn_70 = ::mts::sdk::read_field<uintptr_t>(
                                reinterpret_cast<const void*>(tvt), v462_s9d::CShipSpatialMethodsLayout::kIsInSystemOffset);
                            return reinterpret_cast<BoolVtFn>(fn_78)(sub) != 0u &&
                                   reinterpret_cast<BoolVtFn>(fn_70)(sub) != 0u;
                        };
                        if (tgt_sub20 != nullptr && call_tgt_spatial_ok(tgt_sub20)) {
                            const int32_t tgt_idx = V462ShipSpatialView::from_raw(tgt_sub20).ship_gfx_idx();
                            if (tgt_idx >= 0 && tgt_idx < active_cnt) {
                                uint8_t* const tgt_sg =
                                    ships_base + static_cast<size_t>(tgt_idx) * s9d_rva::kShipGraphicsStride;
                                uint8_t* const tgt_ent = s9d_get_ship_gfx_pdx_entity(tgt_sg);
                                if (tur_v.target_entity() != tgt_ent) {
                                    return false; // New target acquires random hit locator via global visual PRNG!
                                }
                                if (tgt_idx >= tail_guard_start) {
                                    return false; // Swap-removed tail target ship -> preserve 0 ULP!
                                }
                                if (tgt_idx < ship_idx) {
                                    bool seen = false;
                                    for (uint8_t k = 0u; k < plan.lower_target_cnt; ++k) {
                                        if (plan.lower_targets[k] == tgt_idx) { seen = true; break; }
                                    }
                                    if (!seen) {
                                        if (plan.lower_target_cnt >= 16u) return false;
                                        plan.lower_targets[plan.lower_target_cnt++] = tgt_idx;
                                    }
                                } else if (tgt_idx > ship_idx) {
                                    bool seen = false;
                                    for (uint8_t k = 0u; k < plan.higher_target_cnt; ++k) {
                                        if (plan.higher_targets[k] == tgt_idx) { seen = true; break; }
                                    }
                                    if (!seen) {
                                        if (plan.higher_target_cnt >= 16u) return false;
                                        plan.higher_targets[plan.higher_target_cnt++] = tgt_idx;
                                    }
                                }
                            }
                        }
                    }
                }
            } else if (eff_88 != nullptr) {
                return false;
            }
        }
    }
    return true;
}

struct S9dParPrecheckCtx {
    uint8_t* ships_base       = nullptr;
    int32_t  active_cnt       = 0;
    int32_t  tail_guard_start = 0;
    float    dt_eff           = 0.0f;
};

void s9d_par_worker_turret_precheck(void* raw_ctx, int32_t begin_idx, int32_t end_idx) noexcept {
    const auto* const pc = static_cast<const S9dParPrecheckCtx*>(raw_ctx);
    for (int32_t i = begin_idx; i < end_idx; ++i) {
        S9dPhase4ShipPlan& plan = g_s9d_par.plans[static_cast<size_t>(i)];
        if (plan.force_serial != 0u) {
            plan.turret_steady = 0u;
            continue;
        }
        if (g_rv2_hooks.par_check_pose) {
            g_rv2_hooks.par_check_pose(i, plan.root_ent, plan.ship_gfx, plan.ship, plan.design_idx);
        }
        plan.turret_steady = s9d_eval_ship_turret_precheck(
            i, plan, pc->dt_eff, pc->ships_base, pc->active_cnt, pc->tail_guard_start) ? 1u : 0u;
    }
}

inline bool s9d_should_run_phase4_parallel(
    bool    in_sys_view,
    bool    is_outermost_frame,
    bool    idler_exiting,
    int32_t active_cnt) noexcept
{
    if (!g_s9d_par.cfg.enable || !::mts::rv2::fleet_scene_enabled() || !g_s9d.enable_ship_gfx || !in_sys_view ||
        !is_outermost_frame || idler_exiting || active_cnt <= 0) {
        return false;
    }
    if (*reinterpret_cast<const uint8_t*>(g_s9d.exe_base + s9d_rva::kDebugRaycastDrawByte) != 0u ||
        *reinterpret_cast<const uint8_t*>(g_s9d.exe_base + s9d_rva::kDebugDissolveOverrideByte) != 0u ||
        *reinterpret_cast<const uint8_t*>(g_s9d.exe_base + s9d_rva::kDebugSpawnDmgFxByte) != 0u) {
        return false;
    }
    if (g_s9d.has_parallel_block_byte &&
        *reinterpret_cast<const uint8_t*>(g_s9d.exe_base + s9d_rva::kInParallelBlockByte) != 0u) {
        return false;
    }
    return g_s9d.frame_ctx.viewed_sys_h >= 0 && g_s9d.frame_ctx.viewed_galobj_valid;
}

int32_t s9d_execute_phase4_serial_baseline(
    uint8_t*                      mgr,
    float                         dt_real,
    float                         dt_sim,
    void*                         view_ctx,
    const uint8_t*                ship_pool,
    uint8_t*                      null_ship,
    mts::render_gpu::live::Slot*  snapshot,
    uint32_t*                     io_captured)
{
    const auto mgr_v = V462ShipGfxMgrView::from_raw(mgr);
    int32_t active_cnt = mgr_v.ships_count();
    void* const scene_gfx = mgr_v.scene_gfx_ptr();

    for (int32_t i = 0; i < active_cnt; ++i) {
        uint8_t* const ships_base  = mgr_v.ships();
        uint8_t* const trails_base = mgr_v.trails();
        uint8_t* const ship_gfx =
            ships_base + static_cast<size_t>(i) * v462_s9d::CShipGraphicsLayout::kKnownExactSize;

        if (i + 2 < active_cnt) {
            const char* const ships_pf = reinterpret_cast<const char*>(ships_base) +
                static_cast<size_t>(i + 2) * v462_s9d::CShipGraphicsLayout::kKnownExactSize;
            const char* const trails_pf = reinterpret_cast<const char*>(trails_base) +
                static_cast<size_t>(i + 2) * v462_s9d::CTrailEffectLayout::kKnownExactSize +
                v462_s9d::CTrailEffectLayout::kTailCachelineBaseOffset.bytes();
            _mm_prefetch(ships_pf, _MM_HINT_T0);
            _mm_prefetch(trails_pf, _MM_HINT_T0);
        }

        const uint8_t alive = g_s9d.enable_ship_gfx
            ? s9d_ship_gfx_update_fast(ship_gfx, dt_sim, dt_real, scene_gfx, view_ctx)
            : g_s9d.orig_ship_gfx_update(ship_gfx, dt_sim, dt_real, scene_gfx, view_ctx);

        if (alive == 0u) {
            if (!s9d_is_ship_gfx_death_fading(ship_gfx)) {
                if (g_rv2_hooks.on_ship_destroyed != nullptr) {
                    g_rv2_hooks.on_ship_destroyed(ship_gfx, s9d_get_ship_gfx_pdx_entity(ship_gfx));
                }
                g_s9d.fn_mgr_remove_ship_gfx(mgr, i);
                --i;
                --active_cnt;
            }
            continue;
        }

        const auto sg_v = V462ShipGfxView::from_const_raw(ship_gfx);
        const uint32_t ship_h = sg_v.ship_handle();
        if (snapshot && io_captured &&
            *reinterpret_cast<const uintptr_t*>(ship_gfx) == g_s9d.va_vtable_ship_gfx &&
            sg_v.slots_count() > 0 &&
            sg_v.slots_ptr() != 0u) {
            const auto* entity = s9d_get_ship_gfx_pdx_entity(ship_gfx);
            if (entity) {
                using Entity = mts::sdk::gen::win64_v462_9281::CPdxEntityLayout;
                constexpr size_t local_matrix = Entity::kLocalMat0Offset.bytes();
                static_assert(local_matrix + sizeof(snapshot->poses[0].matrix) <= Entity::kMinReadableSize);
                auto& pose = snapshot->poses[(*io_captured)++];
                pose.handle = ship_h;
                std::memcpy(pose.matrix, entity + local_matrix, sizeof(pose.matrix));
            }
        }
        uint8_t* const ship = resolve_ship_pool_entity(
            ship_pool, ::mts::sdk::PdxRef<::mts::sdk::CShip>::from_raw(ship_h), null_ship);
        const auto sv = V462ShipRenderView::from_raw(ship);
        const uintptr_t sp_vt = sv.section_provider_vptr();
        const uintptr_t fn_get_design = ::mts::sdk::read_field<uintptr_t>(
            reinterpret_cast<const void*>(sp_vt), v462_s9d::CShipSectionProviderMethodsLayout::kGetDesignOffset);
        const auto* design = static_cast<const uint8_t*>(
            reinterpret_cast<ConstPtrVtFn>(fn_get_design)(sv.section_provider_ptr()));
        const auto* sec0 = reinterpret_cast<const uint8_t*>(
            ::mts::sdk::read_field<uintptr_t>(design, v462_s9d::CShipDesignLayout::kFirstSectionOffset));
        const auto* ssize = reinterpret_cast<const uint8_t*>(
            ::mts::sdk::read_field<uintptr_t>(sec0, v462_s9d::CShipSectionDesignLayout::kShipSizeOffset));
        if (s9d_call_is_valid_devirt(ssize, 0x08u) &&
            ((::mts::sdk::read_field<uint8_t>(ssize, v462_s9d::CShipSizeTemplateLayout::kRenderFlagsOffset) >> 3u) & 1u) != 0u) {
            continue;
        }

        uint8_t* const trail =
            trails_base + static_cast<size_t>(i) * s9d_rva::kTrailEffectStride;
        g_s9d.fn_trail_update(trail, ship_gfx, dt_real);
    }
    return active_cnt;
}

struct S9dParWorkerJobCtx {
    uint8_t* mgr        = nullptr;
    uint8_t* ships_base = nullptr;
    uint8_t* trails_base= nullptr;
    void*    scene_gfx  = nullptr;
    float    dt_real    = 0.0f;
    float    dt_eff     = 0.0f;
};

void s9d_par_worker_stage_a(void* raw_ctx, int32_t begin_idx, int32_t end_idx) noexcept {
    const auto* const jc = static_cast<const S9dParWorkerJobCtx*>(raw_ctx);
    for (int32_t i = begin_idx; i < end_idx; ++i) {
        if (g_s9d_par.stage_a_hull_u8[static_cast<size_t>(i)] == 0u) continue;
        S9dPhase4ShipPlan& plan = g_s9d_par.plans[static_cast<size_t>(i)];
        uint8_t* const self = plan.ship_gfx;

        t_s9d_par_ctx.par_ship_idx   = i;
        t_s9d_par_ctx.order_ship_idx = i;
        t_s9d_par_ctx.beam_buf_idx   = i;
        t_s9d_par_ctx.stage          = 1u;

        V462ShipGfxView::from_raw(self).add_anim_clock(jc->dt_real);
        // Preserve EnsureEntities side effect: root_ent->inherit_anim_time (+0x15b) = 0
        if (plan.root_ent != nullptr) {
            V462PdxEntityView::from_raw(plan.root_ent).set_inherit_anim_time(0u);
        }

        if (g_rv2_hooks.par_enter_worker_ship != nullptr) {
            g_rv2_hooks.par_enter_worker_ship(i, 1u, plan.root_ent, plan.topo_slot, plan.design_idx);
        }
        g_s9d.fn_update_pose(self, plan.ship, plan.fleet, 2, jc->dt_eff, jc->scene_gfx);
        if (g_rv2_hooks.par_leave_worker_ship != nullptr) {
            g_rv2_hooks.par_leave_worker_ship();
        }
    }
    t_s9d_par_ctx = {};
}

void s9d_par_worker_stage_b(void* raw_ctx, int32_t begin_idx, int32_t end_idx) noexcept {
    const auto* const jc = static_cast<const S9dParWorkerJobCtx*>(raw_ctx);
    for (int32_t i = begin_idx; i < end_idx; ++i) {
        if (g_s9d_par.is_par_u8[static_cast<size_t>(i)] == 0u) continue;
        S9dPhase4ShipPlan& plan = g_s9d_par.plans[static_cast<size_t>(i)];
        uint8_t* const self = plan.ship_gfx;
        uint8_t* const ship = plan.ship;

        t_s9d_par_ctx.par_ship_idx   = i;
        t_s9d_par_ctx.order_ship_idx = i;
        t_s9d_par_ctx.beam_buf_idx   = i;
        t_s9d_par_ctx.stage          = 2u;

        if (g_rv2_hooks.par_enter_worker_ship != nullptr) {
            g_rv2_hooks.par_enter_worker_ship(i, 2u, plan.root_ent, plan.topo_slot, plan.design_idx);
        }

        // 1. Run deferred section turrets now that all ships' hull/section WorldMat_NEW & WorldMat_OLD are finalized
        if (jc->dt_eff != 0.0f &&
            (g_rv2_hooks.par_run_section_turrets != nullptr || g_s9d.fn_update_sec_turrets != nullptr)) {
            uint8_t* const slot = s9d_get_ship_gfx_active_slot(self);
            if (slot != nullptr) {
                const auto slot_v = V462ShipGfxSlotView::from_raw(slot);
                const int32_t sec_cnt = slot_v.sections_count();
                uint8_t* const sec_base = slot_v.sections_ptr();
                const float hull_yaw = V462ShipGfxView::from_const_raw(self).hull_yaw();
                for (int32_t si = 0; si < sec_cnt && sec_base != nullptr; ++si) {
                    void* const sec_ptr = sec_base + static_cast<size_t>(si) * v462_s9d::CShipSectionGraphicsLayout::kKnownExactSize;
                    if (g_rv2_hooks.par_run_section_turrets != nullptr) {
                        g_rv2_hooks.par_run_section_turrets(sec_ptr, jc->dt_eff, hull_yaw, jc->scene_gfx);
                    } else if (g_s9d.fn_update_sec_turrets != nullptr) {
                        g_s9d.fn_update_sec_turrets(sec_ptr, jc->dt_eff, hull_yaw, jc->scene_gfx);
                    }
                }
            }
        }

        // 2. Hull-damage / dissolve ratio [self + 0x264]
        const auto sv = V462ShipRenderView::from_raw(ship);
        const auto sg_v = V462ShipGfxView::from_raw(self);
        int64_t ratio_fp = 0;
        g_s9d.fn_calc_hull_ratio(&ratio_fp, sv.hull_damage_base_ptr(), sv.hull_max_base_ptr());
        if (ratio_fp < 0) ratio_fp = 0;
        else if (ratio_fp > 100000LL) ratio_fp = 100000LL;
        const float target = 1.0f - (static_cast<float>(ratio_fp) / 100000.0f);
        float cur = sg_v.dissolve_ratio();
        if (0.0f > cur) cur = 0.0f;
        cur += jc->dt_eff;
        sg_v.set_dissolve_ratio((target <= cur) ? target : cur);

        sg_v.set_cloak_alpha(static_cast<float>(sv.cloak_fp()) / 100000.0f);
        sg_v.set_dissolve_aux(0.0f);

        // 3. Stage exclusive Rv2GpuPoseInput slice + entity clocks + emitter WorldMat sync (0 D3D11 calls!)
        if (g_rv2_hooks.par_cutover_ship_worker != nullptr) {
            plan.worker_cutover_ok = g_rv2_hooks.par_cutover_ship_worker(
                i,
                plan.topo_slot,
                g_s9d_par.pred_bases[static_cast<size_t>(i)],
                g_s9d_par.pred_cnts[static_cast<size_t>(i)],
                self,
                ship,
                plan.fleet,
                plan.root_ent,
                jc->dt_real) ? 1u : 0u;
        } else {
            uint8_t* const col_src = g_s9d.fn_get_ship_color_src(ship);
            g_s9d.fn_copy_color_uniforms(sg_v.light_uniforms_ptr(), col_src + v462_s9d::CShipColorSourceLayout::kLightData0Offset.bytes());
            g_s9d.fn_apply_shader(self, ship, plan.root_ent);
            plan.worker_cutover_ok = 1u;
        }

        // 4. Independent 0xe50-byte CTrailEffect update
        if (plan.trail_disabled == 0u) {
            uint8_t* const trail =
                jc->trails_base + static_cast<size_t>(i) * s9d_rva::kTrailEffectStride;
            g_s9d.fn_trail_update(trail, self, jc->dt_real);
        }

        if (g_rv2_hooks.par_leave_worker_ship != nullptr) {
            g_rv2_hooks.par_leave_worker_ship();
        }
    }
    t_s9d_par_ctx = {};
}

static void s9d_finish_poses(void* raw, int32_t from, int32_t until) noexcept {
    auto& ctx = *static_cast<S9dParWorkerJobCtx*>(raw);
    for(int32_t i=from; i<until; ++i) {
        auto& plan = g_s9d_par.plans[i];
        if (!plan.late_ready) continue;
        t_s9d_par_ctx.par_ship_idx = i;
        t_s9d_par_ctx.order_ship_idx = i;
        t_s9d_par_ctx.beam_buf_idx = i;
        t_s9d_par_ctx.stage = 2u;
        g_rv2_hooks.par_enter_worker_ship(i, 2u, plan.root_ent, plan.topo_slot, plan.design_idx);
        plan.worker_cutover_ok = g_rv2_hooks.par_cutover_ship_worker(
            i, plan.topo_slot, g_s9d_par.actual_bases[i], plan.prewarm_nodes,
            plan.ship_gfx, plan.ship, plan.fleet, plan.root_ent, ctx.dt_real);
        if (!plan.trail_disabled && plan.worker_cutover_ok) {
            g_s9d.fn_trail_update(ctx.trails_base + size_t(i) * s9d_rva::kTrailEffectStride, plan.ship_gfx, ctx.dt_real);
        }
        g_rv2_hooks.par_leave_worker_ship();
    }
    t_s9d_par_ctx = {};
}

uint32_t s9d_classify_phase4_prepass(
    int32_t        active_cnt,
    uint8_t*       ships_base_init,
    float          dt_real,
    float          dt_eff,
    const uint8_t* ship_pool,
    uint8_t*       null_ship,
    const uint8_t* fleet_pool,
    uint8_t*       null_fleet,
    uint32_t*      out_par_slice_nodes,
    bool           count_rej_stats = false) noexcept
{
    const size_t n_sz = static_cast<size_t>(active_cnt > 0 ? active_cnt : 0);
    g_s9d_par.fleet_caches.clear();
    g_s9d_par.plans.assign(n_sz, S9dPhase4ShipPlan{});
    g_s9d_par.is_par_u8.assign(n_sz, 0u);
    g_s9d_par.hull_only_par_u8.assign(n_sz, 0u);
    g_s9d_par.stage_a_hull_u8.assign(n_sz, 0u);
    g_s9d_par.mid_serial_u8.assign(n_sz, 0u);
    g_s9d_par.mid_serial_done.assign(n_sz, 0u);
    g_s9d_par.has_old_snap_u8.assign(n_sz, 0u);
    g_s9d_par.tentative_par_u8.assign(n_sz, 0u);
    g_s9d_par.mid_limit      = 0;
    g_s9d_par.num_hull_only  = 0u;
    g_s9d_par.num_mid_serial = 0u;
    g_s9d_par.pred_bases.assign(n_sz, 0u);
    g_s9d_par.pred_cnts.assign(n_sz, 0u);
    g_s9d_par.actual_bases.assign(n_sz, 0u);
    g_s9d_par.actual_cnts.assign(n_sz, 0u);
    if (g_s9d_par.per_ship_beams.size() < n_sz) {
        g_s9d_par.per_ship_beams.resize(n_sz);
    }
    for (size_t i = 0u; i < n_sz; ++i) {
        g_s9d_par.per_ship_beams[i].clear();
    }
    g_s9d_par.beam_arr_init_sizes.clear();
    g_s9d_par.cur_ships_base = ships_base_init;
    g_s9d_par.cur_ships_cnt  = active_cnt;
    g_s9d_par.old_ship_pos3.resize(n_sz * 3u);
    for (size_t i = 0u; i < n_sz; ++i) {
        std::memcpy(
            &g_s9d_par.old_ship_pos3[i * 3u],
            ships_base_init + i * s9d_rva::kShipGraphicsStride + 0x118u,
            3u * sizeof(float));
    }

    if (g_rv2_hooks.par_begin_prepass != nullptr) {
        g_rv2_hooks.par_begin_prepass(active_cnt);
    }

    auto get_fleet_info = [&](const uint8_t* fl) -> const S9DFleetOrderCache& {
        for (const auto& fc : g_s9d_par.fleet_caches) {
            if (fc.fleet == fl) return fc;
        }
        S9DFleetOrderCache nfc{};
        s9d_populate_fleet_order_cache(fl, nfc);
        g_s9d_par.fleet_caches.push_back(nfc);
        return g_s9d_par.fleet_caches.back();
    };

    int32_t num_may_swap_remove   = 0;
    int32_t first_swap_remove_idx = active_cnt;
    for (int32_t i = 0; i < active_cnt; ++i) {
        S9dPhase4ShipPlan& plan = g_s9d_par.plans[static_cast<size_t>(i)];
        uint8_t* const self = ships_base_init + static_cast<size_t>(i) * s9d_rva::kShipGraphicsStride;
        plan.ship_gfx      = self;
        plan.orig_ship_idx = i;

        const auto sg = V462ShipGfxView::from_const_raw(self);
        const uint32_t ship_h = sg.ship_handle();
        uint8_t* const ship = resolve_ship_pool_entity(
            ship_pool, ::mts::sdk::PdxRef<::mts::sdk::CShip>::from_raw(ship_h), null_ship);
        plan.ship = ship;
        plan.root_ent = s9d_get_ship_gfx_pdx_entity(self);
        const auto sv = V462ShipRenderView::from_raw(ship);

        const bool ship_valid = (ship != null_ship)
            ? s9d_call_is_valid_devirt(ship, 0x20u)
            : (ship != nullptr && s9d_call_is_valid_devirt(ship, 0x20u));
        bool ship_in_sys = false;
        if (ship_valid) {
            const uint8_t* const sub20 = sv.spatial_subobj_ptr();
            const uintptr_t s20_vt = V462ShipSpatialView::from_raw(sub20).vptr();
            const uintptr_t fn_70 = ::mts::sdk::read_field<uintptr_t>(
                reinterpret_cast<const void*>(s20_vt), v462_s9d::CShipSpatialMethodsLayout::kIsInSystemOffset);
            ship_in_sys = (reinterpret_cast<BoolVtFn>(fn_70)(sub20) != 0u);
        }

        const uint32_t fleet_h = sv.fleet_handle();
        uint8_t* const fleet = resolve_fleet_pool_entity(
            fleet_pool, ::mts::sdk::PdxRef<::mts::sdk::CFleet>::from_raw(fleet_h), null_fleet);
        plan.fleet = fleet;
        const S9DFleetOrderCache& finfo = get_fleet_info(fleet);

        const bool should_render_in_sys = s9d_ship_should_render_in_sys(ship, g_s9d.frame_ctx.viewed_sys_h);
        bool not_visible = false;
        if (ship_valid && ship_in_sys) {
            bool should_show = false;
            if (g_s9d.frame_ctx.viewed_sys_h != -1 &&
                g_s9d.frame_ctx.viewed_galobj_valid &&
                should_render_in_sys &&
                !finfo.fleet_hidden_bit5) {
                const uint8_t* const coord = s9d_get_ship_coord(ship);
                if (::mts::sdk::read_field<uint32_t>(coord, v462_s9d::CCoordinateLayout::kSystemHandleOffset) ==
                    g_s9d.frame_ctx.viewed_galobj_handle) {
                    should_show = g_s9d.frame_ctx.is_observer_mode
                        ? true
                        : (g_s9d.fn_mgr_should_show_ship(nullptr, ship) != 0u);
                }
            }
            not_visible = !should_show;
        }
        const bool has_override =
            (sg.ftl_fx_state() != 0) || (sg.ftl_fx_active() != 0u);
        const bool hide_ship = has_override ? false : not_visible;
        const bool death_fading = s9d_is_ship_gfx_death_fading(self);

        if (hide_ship || death_fading || !ship_valid || !ship_in_sys) {
            plan.may_remove   = 1u;
            plan.force_serial = 1u;
            bool can_swap_remove = true;
            if (death_fading) {
                const float d_dur  = sg.death_dur();
                const float d_elap = sg.death_elapsed();
                const float d_next = hide_ship ? d_elap : (d_elap + dt_real);
                if (d_dur >= d_next) {
                    can_swap_remove = false;
                }
            } else if (!hide_ship && (plan.root_ent == nullptr || sg.entity_ready() == 0u)) {
                // Audited 0x010b03b0 & 0x010b4c14..0x010b4d27:
                // - when root_ent == nullptr and !hide_ship, Update skips StartDeathFade and returns 1u;
                // - when self[0x21] == 0 and !hide_ship, StartDeathFade sets self[0x21]=1 and returns 1u!
                can_swap_remove = false;
            }
            if (can_swap_remove) {
                plan.may_swap_remove = 1u;
                if (first_swap_remove_idx == active_cnt) {
                    first_swap_remove_idx = i;
                }
                ++num_may_swap_remove;
            }
            if (count_rej_stats) ++g_s9d_par.rej_remove_or_tail;
            continue;
        }

        plan.design_idx = mts::sdk::read_field<int32_t>(
            ship, mts::sdk::gen::win64_v462_9281::CShipLayout::kDesignIdxOffset);
        const uintptr_t sp_vt = sv.section_provider_vptr();
        const uintptr_t fn_get_design = ::mts::sdk::read_field<uintptr_t>(
            reinterpret_cast<const void*>(sp_vt), v462_s9d::CShipSectionProviderMethodsLayout::kGetDesignOffset);
        const auto* design = static_cast<const uint8_t*>(
            reinterpret_cast<ConstPtrVtFn>(fn_get_design)(sv.section_provider_ptr()));
        const auto* sec0 = reinterpret_cast<const uint8_t*>(
            ::mts::sdk::read_field<uintptr_t>(design, v462_s9d::CShipDesignLayout::kFirstSectionOffset));
        const auto* ssize = reinterpret_cast<const uint8_t*>(
            ::mts::sdk::read_field<uintptr_t>(sec0, v462_s9d::CShipSectionDesignLayout::kShipSizeOffset));
        if (s9d_call_is_valid_devirt(ssize, 0x08u) &&
            ((::mts::sdk::read_field<uint8_t>(ssize, v462_s9d::CShipSizeTemplateLayout::kRenderFlagsOffset) >> 3u) & 1u) != 0u) {
            plan.trail_disabled = 1u;
        }

        const int32_t eb0 = sv.combat_stance_state();
        const int64_t cloak_fp = sv.cloak_fp();
        const int32_t cur_38 = sg.state_mode();
        const float death_dur = sg.death_dur();

        if (*reinterpret_cast<const uintptr_t*>(self) != g_s9d.va_vtable_ship_gfx ||
            plan.root_ent == nullptr ||
            sg.entity_ready() != 0u || (0.0f < death_dur) ||
            eb0 == 1 || (eb0 != 0 && cloak_fp > 0) || cloak_fp > 0 || cur_38 != 0 ||
            has_override || !should_render_in_sys ||
            !finfo.fleet_valid || finfo.has_special_gfx_130 ||
            finfo.may_need_work_beam_fx || finfo.may_need_mia_fx) {
            plan.force_serial = 1u;
            if (count_rej_stats) ++g_s9d_par.rej_fleet_or_cloak;
        } else if (sg.shield_hit_count() > 0) {
            plan.force_serial = 1u;
            if (count_rej_stats) ++g_s9d_par.rej_hit;
        } else if (sg.damage_fx_count() > 0) {
            plan.force_serial = 1u;
            if (count_rej_stats) ++g_s9d_par.rej_dmg;
        } else if (s9d_ship_needs_aura_fx(self, ship)) {
            plan.force_serial = 1u;
            if (count_rej_stats) ++g_s9d_par.rej_aura;
        } else if (sg.has_any_aux_effect_handle() ||
                   s9d_ship_is_tractored_check(ship)) {
            plan.force_serial = 1u;
            if (count_rej_stats) ++g_s9d_par.rej_tractor_or_fx;
        } else if (!s9d_is_engine_anim_steady(self, ship, fleet, finfo)) {
            plan.force_serial = 1u;
            if (count_rej_stats) ++g_s9d_par.rej_anim;
        }
    }

    const int32_t tail_guard_start = (num_may_swap_remove > 0)
        ? std::max<int32_t>(0, active_cnt - num_may_swap_remove)
        : active_cnt;
    if (num_may_swap_remove > 0) {
        for (int32_t i = tail_guard_start; i < active_cnt; ++i) {
            if (g_s9d_par.plans[static_cast<size_t>(i)].force_serial == 0u && count_rej_stats) {
                ++g_s9d_par.rej_remove_or_tail;
            }
            g_s9d_par.plans[static_cast<size_t>(i)].force_serial = 1u;
        }
    }
    (void)first_swap_remove_idx;
    g_s9d_par.mid_limit      = 0;
    g_s9d_par.num_mid_serial = 0u;

    // 16-Core parallel read-only turret steadiness & lower_targets (< i) precheck!
    if (active_cnt > 0) {
        g_s9d_par.pool.ensure_configured(g_s9d_par.cfg);
        S9dParallelBlockGuard pre_guard(g_s9d.exe_base, g_s9d.has_parallel_block_byte);
        S9dParPrecheckCtx pc_ctx{};
        pc_ctx.ships_base       = ships_base_init;
        pc_ctx.active_cnt       = active_cnt;
        pc_ctx.tail_guard_start = tail_guard_start;
        pc_ctx.dt_eff           = dt_eff;
        g_s9d_par.pool.dispatch_two_stage(
            active_cnt, &s9d_par_worker_turret_precheck, nullptr, &pc_ctx);
    }

    uint32_t par_slice_nodes = 0u;
    uint32_t num_par         = 0u;
    uint32_t num_hull_only   = 0u;
    for (int32_t i = 0; i < active_cnt; ++i) {
        const size_t si = static_cast<size_t>(i);
        S9dPhase4ShipPlan& plan = g_s9d_par.plans[si];
        if (plan.force_serial != 0u) {
            g_s9d_par.is_par_u8[si]        = 0u;
            g_s9d_par.hull_only_par_u8[si] = 0u;
            g_s9d_par.stage_a_hull_u8[si]  = 0u;
            g_s9d_par.pred_bases[si]       = 0u;
            g_s9d_par.pred_cnts[si]        = 0u;
            continue;
        }

        bool turret_ok = (plan.turret_steady != 0u);
        if (!turret_ok) {
            if (count_rej_stats) {
                ++g_s9d_par.rej_turret;
                ++g_s9d_par.rej_turret_direct;
            }
        } else {
            for (uint8_t k = 0u; k < plan.lower_target_cnt; ++k) {
                const size_t lt = static_cast<size_t>(plan.lower_targets[k]);
                // Domino breaker: Stage B aiming at lt < i ONLY reads lt's m_vPos_NEW & root/section
                // WorldMat_NEW, which are finalized in Stage A whenever stage_a_hull_u8[lt] != 0u!
                if (g_s9d_par.stage_a_hull_u8[lt] == 0u) {
                    turret_ok = false;
                    if (count_rej_stats) {
                        ++g_s9d_par.rej_turret;
                        ++g_s9d_par.rej_turret_domino;
                    }
                    break;
                }
            }
        }

        bool par_ok  = false;
        bool hull_ok = false;
        if (turret_ok) {
            if (g_rv2_hooks.par_prewarm_ship != nullptr) {
                S9dRv2PrewarmInfo pw{};
                if (g_rv2_hooks.par_prewarm_ship(
                        i, plan.ship_gfx, plan.ship, plan.fleet, plan.root_ent, plan.design_idx, false, &pw) &&
                    pw.par_cutover_ok) {
                    plan.topo_slot     = pw.topo_slot;
                    plan.prewarm_nodes = pw.predicted_nodes;
                    par_ok             = true;
                    hull_ok            = true;
                } else if (count_rej_stats) {
                    ++g_s9d_par.rej_prewarm;
                }
            } else {
                par_ok  = true;
                hull_ok = true;
            }
        } else if (g_rv2_hooks.par_prewarm_ship != nullptr) {
            // Turret unsteady (e.g. firing shot or new target PRNG), but ship is non-removed,
            // hit_cnt==0, anim-steady: prewarm WorldMat_OLD(i) via (-2 - i) so Stage A runs its
            // pure hull/section transform in parallel on 16 cores and prevents domino cascades!
            S9dRv2PrewarmInfo pw{};
            if (g_rv2_hooks.par_can_finish_pose && g_rv2_hooks.par_cutover_ship_worker &&
                g_rv2_hooks.par_begin_serial_ship && g_rv2_hooks.par_commit_slices && g_rv2_hooks.par_postpass_merge_ship &&
                g_rv2_hooks.par_prewarm_ship(i, plan.ship_gfx, plan.ship, plan.fleet, plan.root_ent, plan.design_idx, false, &pw) &&
                pw.par_cutover_ok && pw.predicted_nodes > 0) {
                plan.topo_slot = pw.topo_slot;
                plan.prewarm_nodes = pw.predicted_nodes;
                plan.late_prepare = 1u;
                hull_ok = true;
            } else if (g_rv2_hooks.par_prewarm_ship(
                    -2 - i, plan.ship_gfx, plan.ship, plan.fleet, plan.root_ent, plan.design_idx, false, &pw)) {
                plan.topo_slot = pw.topo_slot;
                hull_ok        = true;
            }
        }

        g_s9d_par.is_par_u8[si]        = par_ok ? 1u : 0u;
        g_s9d_par.hull_only_par_u8[si] = (!par_ok && hull_ok) ? 1u : 0u;
        g_s9d_par.stage_a_hull_u8[si]  = hull_ok ? 1u : 0u;
        if (par_ok) {
            g_s9d_par.pred_bases[si] = par_slice_nodes;
            g_s9d_par.pred_cnts[si]  = plan.prewarm_nodes;
            par_slice_nodes += plan.prewarm_nodes;
            ++num_par;
        } else {
            g_s9d_par.pred_bases[si] = 0u;
            g_s9d_par.pred_cnts[si]  = 0u;
            if (hull_ok) ++num_hull_only;
        }
    }
    g_s9d_par.num_hull_only = num_hull_only;

    if (g_rv2_hooks.par_commit_slices != nullptr) {
        g_rv2_hooks.par_commit_slices(
            g_s9d_par.pred_bases.data(), g_s9d_par.pred_cnts.data(), active_cnt, par_slice_nodes);
    }
    if (out_par_slice_nodes != nullptr) {
        *out_par_slice_nodes = par_slice_nodes;
    }
    return num_par;
}

int32_t s9d_run_phase4_parallel_core(
    uint8_t*                       mgr,
    float                          dt_real,
    float                          dt_sim,
    void*                          view_ctx,
    const uint8_t*                 ship_pool,
    uint8_t*                       null_ship,
    mts::render_gpu::live::Slot*   snapshot,
    uint32_t*                      io_captured,
    const S9dVerifyPreclassified*  verify_pre = nullptr)
{
    g_s9d_par.pool.ensure_configured(g_s9d_par.cfg);
    ++g_s9d_par.par_frames;

    const int64_t qpc_pre0 = s9d_qpc_now();
    const auto mgr_v = V462ShipGfxMgrView::from_raw(mgr);
    int32_t active_cnt = mgr_v.ships_count();
    uint8_t* const ships_base_init  = mgr_v.ships();
    uint8_t* const trails_base_init = mgr_v.trails();
    void* const scene_gfx = mgr_v.scene_gfx_ptr();
    const float dt_eff = g_s9d.frame_ctx.game_paused ? 0.0f : dt_sim;

    const auto* const fleet_pool = *reinterpret_cast<const uint8_t* const*>(
        g_s9d.exe_base + s9d_rva::kFleetPoolPtr);
    auto* const null_fleet = *reinterpret_cast<uint8_t* const*>(
        g_s9d.exe_base + s9d_rva::kNullFleetPtr);

    uint32_t par_slice_nodes = 0u;
    uint32_t num_par         = 0u;
    if (verify_pre == nullptr) {
        num_par = s9d_classify_phase4_prepass(
            active_cnt, ships_base_init, dt_real, dt_eff,
            ship_pool, null_ship, fleet_pool, null_fleet, &par_slice_nodes, true);
    } else {
        const size_t n_sz = static_cast<size_t>(active_cnt > 0 ? active_cnt : 0);
        g_s9d_par.plans            = *verify_pre->plans;
        g_s9d_par.is_par_u8        = *verify_pre->par_mask;
        g_s9d_par.hull_only_par_u8 = (verify_pre->hull_only_mask != nullptr)
            ? *verify_pre->hull_only_mask
            : std::vector<uint8_t>(n_sz, 0u);
        g_s9d_par.stage_a_hull_u8  = (verify_pre->stage_a_mask != nullptr)
            ? *verify_pre->stage_a_mask
            : g_s9d_par.is_par_u8;
        g_s9d_par.mid_serial_u8    = *verify_pre->mid_mask;
        g_s9d_par.mid_serial_done.assign(n_sz, 0u);
        g_s9d_par.pred_bases       = *verify_pre->pred_bases;
        g_s9d_par.pred_cnts        = *verify_pre->pred_cnts;
        g_s9d_par.actual_bases.assign(n_sz, 0u);
        g_s9d_par.actual_cnts.assign(n_sz, 0u);
        g_s9d_par.old_ship_pos3    = *verify_pre->old_ship_pos3;
        g_s9d_par.mid_limit        = verify_pre->mid_limit;
        g_s9d_par.num_hull_only    = verify_pre->num_hull_only;
        g_s9d_par.num_mid_serial   = verify_pre->num_mid_serial;
        g_s9d_par.cur_ships_base   = ships_base_init;
        g_s9d_par.cur_ships_cnt    = active_cnt;
        if (g_s9d_par.per_ship_beams.size() < n_sz) {
            g_s9d_par.per_ship_beams.resize(n_sz);
        }
        for (size_t i = 0u; i < n_sz; ++i) {
            if (verify_pre->mid_beams != nullptr && i < verify_pre->mid_beams->size() &&
                g_s9d_par.mid_serial_u8[i] != 0u) {
                g_s9d_par.per_ship_beams[i] = (*verify_pre->mid_beams)[i];
            } else {
                g_s9d_par.per_ship_beams[i].clear();
            }
        }
        g_s9d_par.beam_arr_init_sizes.clear();
        par_slice_nodes = verify_pre->par_slice_nodes;
        num_par         = verify_pre->num_par;

        if (g_rv2_hooks.par_begin_prepass != nullptr) {
            g_rv2_hooks.par_begin_prepass(active_cnt);
        }
        if (g_rv2_hooks.par_prewarm_ship != nullptr) {
            for (int32_t i = 0; i < active_cnt; ++i) {
                const size_t si = static_cast<size_t>(i);
                if (g_s9d_par.is_par_u8[si] != 0u) {
                    S9dPhase4ShipPlan& plan = g_s9d_par.plans[si];
                    S9dRv2PrewarmInfo pw{};
                    (void)g_rv2_hooks.par_prewarm_ship(
                        i, plan.ship_gfx, plan.ship, plan.fleet, plan.root_ent, plan.design_idx, false, &pw);
                    plan.topo_slot = pw.topo_slot;
                } else if (g_s9d_par.hull_only_par_u8[si] != 0u) {
                    S9dPhase4ShipPlan& plan = g_s9d_par.plans[si];
                    S9dRv2PrewarmInfo pw{};
                    (void)g_rv2_hooks.par_prewarm_ship(
                        plan.late_prepare ? i : -2 - i, plan.ship_gfx, plan.ship, plan.fleet, plan.root_ent, plan.design_idx, false, &pw);
                    plan.topo_slot = pw.topo_slot;
                }
            }
        }
        if (g_rv2_hooks.verify_replay_mid_old_wms != nullptr) {
            g_rv2_hooks.verify_replay_mid_old_wms();
        }
        if (g_rv2_hooks.par_commit_slices != nullptr) {
            g_rv2_hooks.par_commit_slices(
                g_s9d_par.pred_bases.data(), g_s9d_par.pred_cnts.data(), active_cnt, par_slice_nodes);
        }
    }

    g_s9d_par.par_ships_eligible   += num_par;
    g_s9d_par.par_ships_hull_only  += g_s9d_par.num_hull_only;
    g_s9d_par.par_ships_serial     += static_cast<uint64_t>(active_cnt) - num_par;
    g_s9d_par.par_ships_mid_serial += g_s9d_par.num_mid_serial;
    const int64_t qpc_par0 = s9d_qpc_now();
    g_s9d_par.pre_pass_qpc_sum += (qpc_par0 - qpc_pre0);

    bool any_count_changed = false;
    S9dParWorkerJobCtx job_ctx{};
    job_ctx.mgr         = mgr;
    job_ctx.ships_base  = ships_base_init;
    job_ctx.trails_base = trails_base_init;
    job_ctx.scene_gfx   = scene_gfx;
    job_ctx.dt_real     = dt_real;
    job_ctx.dt_eff      = dt_eff;

    if (g_s9d_par.num_mid_serial == 0u) {
        if ((num_par + g_s9d_par.num_hull_only) > 0u) {
            S9dParallelBlockGuard par_guard(g_s9d.exe_base, g_s9d.has_parallel_block_byte);
            g_s9d_par.pool.dispatch_two_stage(
                active_cnt,
                &s9d_par_worker_stage_a,
                (num_par > 0u) ? &s9d_par_worker_stage_b : nullptr,
                &job_ctx);
        }
        g_s9d_par.par_pass_qpc_sum += (s9d_qpc_now() - qpc_par0);
    } else {
        if ((num_par + g_s9d_par.num_hull_only) > 0u) {
            S9dParallelBlockGuard par_guard_a(g_s9d.exe_base, g_s9d.has_parallel_block_byte);
            g_s9d_par.pool.dispatch_two_stage(
                active_cnt, &s9d_par_worker_stage_a, nullptr, &job_ctx);
        }
        const int64_t qpc_mid0 = s9d_qpc_now();
        g_s9d_par.par_pass_qpc_sum += (qpc_mid0 - qpc_par0);

        const int32_t mid_lim = std::min<int32_t>(g_s9d_par.mid_limit, active_cnt);
        for (int32_t i = 0; i < mid_lim; ++i) {
            const size_t si = static_cast<size_t>(i);
            if (g_s9d_par.mid_serial_u8[si] == 0u) continue;
            S9dPhase4ShipPlan& plan = g_s9d_par.plans[si];

            if (verify_pre != nullptr) {
                const uint32_t ser_base = (g_rv2_hooks.par_begin_serial_ship != nullptr)
                    ? g_rv2_hooks.par_begin_serial_ship(i)
                    : 0u;
                const uint32_t ser_cnt = (g_rv2_hooks.verify_cand_replay_mid_ship != nullptr)
                    ? g_rv2_hooks.verify_cand_replay_mid_ship(i)
                    : 0u;
                plan.mid_alive = (verify_pre->mid_alive != nullptr && si < verify_pre->mid_alive->size())
                    ? (*verify_pre->mid_alive)[si]
                    : 1u;
                g_s9d_par.actual_bases[si] = ser_base;
                g_s9d_par.actual_cnts[si]  = (plan.mid_alive != 0u) ? ser_cnt : 0u;
                if (g_s9d_par.actual_cnts[si] != g_s9d_par.pred_cnts[si] ||
                    (g_s9d_par.actual_cnts[si] > 0u && ser_base != g_s9d_par.pred_bases[si])) {
                    any_count_changed = true;
                }
                g_s9d_par.mid_serial_done[si] = 1u;
                continue;
            }

            uint8_t* const ships_base  = mgr_v.ships();
            uint8_t* const trails_base = mgr_v.trails();
            uint8_t* const ship_gfx    = ships_base + si * s9d_rva::kShipGraphicsStride;

            t_s9d_par_ctx.par_ship_idx   = -1;
            t_s9d_par_ctx.order_ship_idx = i;
            t_s9d_par_ctx.beam_buf_idx   = i;
            t_s9d_par_ctx.stage          = 0u;

            uint32_t ser_base = 0u;
            if (g_rv2_hooks.par_begin_serial_ship != nullptr) {
                ser_base = g_rv2_hooks.par_begin_serial_ship(i);
            }

            const uint8_t alive = s9d_ship_gfx_update_fast(ship_gfx, dt_sim, dt_real, scene_gfx, view_ctx);

            uint32_t ser_cnt = 0u;
            if (g_rv2_hooks.par_end_serial_ship != nullptr) {
                ser_cnt = g_rv2_hooks.par_end_serial_ship(ser_base);
            }

            plan.mid_alive             = alive;
            g_s9d_par.actual_bases[si] = ser_base;
            g_s9d_par.actual_cnts[si]  = (alive != 0u) ? ser_cnt : 0u;
            if (g_s9d_par.actual_cnts[si] != g_s9d_par.pred_cnts[si] ||
                (g_s9d_par.actual_cnts[si] > 0u && ser_base != g_s9d_par.pred_bases[si])) {
                any_count_changed = true;
            }

            if (alive != 0u) {
                const uint32_t ship_h = V462ShipGfxView::from_const_raw(ship_gfx).ship_handle();
                uint8_t* const ship = resolve_ship_pool_entity(
                    ship_pool, ::mts::sdk::PdxRef<::mts::sdk::CShip>::from_raw(ship_h), null_ship);
                const auto sv_d = V462ShipRenderView::from_raw(ship);
                const uintptr_t sp_vt = sv_d.section_provider_vptr();
                const uintptr_t fn_get_design = ::mts::sdk::read_field<uintptr_t>(
                    reinterpret_cast<const void*>(sp_vt), v462_s9d::CShipSectionProviderMethodsLayout::kGetDesignOffset);
                const auto* design = static_cast<const uint8_t*>(
                    reinterpret_cast<ConstPtrVtFn>(fn_get_design)(sv_d.section_provider_ptr()));
                const auto* sec0 = reinterpret_cast<const uint8_t*>(
                    ::mts::sdk::read_field<uintptr_t>(design, v462_s9d::CShipDesignLayout::kFirstSectionOffset));
                const auto* ssize = reinterpret_cast<const uint8_t*>(
                    ::mts::sdk::read_field<uintptr_t>(sec0, v462_s9d::CShipSectionDesignLayout::kShipSizeOffset));
                if (!(s9d_call_is_valid_devirt(ssize, 0x08u) &&
                      ((::mts::sdk::read_field<uint8_t>(ssize, v462_s9d::CShipSizeTemplateLayout::kRenderFlagsOffset) >> 3u) & 1u) != 0u)) {
                    uint8_t* const trail = trails_base + si * s9d_rva::kTrailEffectStride;
                    g_s9d.fn_trail_update(trail, ship_gfx, dt_real);
                }
            }
            t_s9d_par_ctx = {};
            g_s9d_par.mid_serial_done[si] = 1u;
        }
        const int64_t qpc_par_b0 = s9d_qpc_now();
        g_s9d_par.mid_pass_qpc_sum += (qpc_par_b0 - qpc_mid0);

        if (num_par > 0u) {
            S9dParallelBlockGuard par_guard_b(g_s9d.exe_base, g_s9d.has_parallel_block_byte);
            g_s9d_par.pool.dispatch_two_stage(
                active_cnt, nullptr, &s9d_par_worker_stage_b, &job_ctx);
        }
        g_s9d_par.par_pass_qpc_sum += (s9d_qpc_now() - qpc_par_b0);
    }

    const int64_t qpc_post0 = s9d_qpc_now();
    int32_t late_count = 0;

    if (g_s9d_par.verify_capture_par_subset && g_rv2_hooks.verify_capture_par_subset_output != nullptr) {
        g_rv2_hooks.verify_capture_par_subset_output(
            par_slice_nodes, &g_s9d_par.verify_cand_par_pose_nodes, nullptr);
    }

    auto get_init_beam_arr_sz = [&](void* arr_rcx) noexcept -> int32_t {
        for (const auto& kv : g_s9d_par.beam_arr_init_sizes) {
            if (kv.first == arr_rcx) return kv.second;
        }
        const int32_t sz = V462BeamArrayView::from_const_raw(arr_rcx).count();
        g_s9d_par.beam_arr_init_sizes.emplace_back(arr_rcx, sz);
        return sz;
    };

    // Snapshot initial beam-array lengths BEFORE Post-Pass runs any early hull_only / force_serial beams!
    for (int32_t i = 0; i < active_cnt; ++i) {
        for (const S9dBeamRecord& br : g_s9d_par.per_ship_beams[static_cast<size_t>(i)]) {
            if (br.arr_rcx != nullptr) {
                (void)get_init_beam_arr_sz(br.arr_rcx);
            }
        }
    }

    auto replay_buffered_ship_beams = [&](size_t si, bool record_for_par_verify) noexcept {
        const auto& beams = g_s9d_par.per_ship_beams[si];
        if (beams.empty() || g_s9d.fn_beam_mgr_add == nullptr) return;
        for (const S9dBeamRecord& br : beams) {
            if (!br.arr_rcx) continue;
            g_s9d_par.last_beam_arr = br.arr_rcx;
            const int32_t init_sz = get_init_beam_arr_sz(br.arr_rcx);
            const int32_t cur_sz  = V462BeamArrayView::from_const_raw(br.arr_rcx).count();
            if (cur_sz < 0x800) {
                const int32_t ins_idx = (br.idx_edx >= init_sz)
                    ? cur_sz
                    : std::clamp<int32_t>(br.idx_edx, 0, cur_sz);
                g_s9d.fn_beam_mgr_add(br.arr_rcx, ins_idx, br.bytes);
                ++g_s9d_par.par_beams_merged;
                if (record_for_par_verify) {
                    g_s9d_par.verify_cand_par_beams.insert(
                        g_s9d_par.verify_cand_par_beams.end(),
                        br.bytes,
                        br.bytes + v462_s9d::SBeamRenderInstanceLayout::kKnownExactSize);
                }
            }
        }
    };

    for (int32_t i = 0; i < active_cnt; ++i) {
        uint8_t* const ships_base  = mgr_v.ships();
        uint8_t* const trails_base = mgr_v.trails();
        uint8_t* const ship_gfx    = ships_base + static_cast<size_t>(i) * s9d_rva::kShipGraphicsStride;
        const size_t si = static_cast<size_t>(i);

        if (g_s9d_par.is_par_u8[si] != 0u) {
            S9dPhase4ShipPlan& plan = g_s9d_par.plans[si];
            ++g_s9d.ship_gfx_updates;
            ++g_s9d.transform_fast_calls;
            g_s9d.sub_fx_noop_skips += 5u;

            replay_buffered_ship_beams(si, g_s9d_par.verify_capture_par_subset);

            if (plan.worker_cutover_ok != 0u) {
                if (g_rv2_hooks.par_postpass_merge_ship != nullptr) {
                    g_rv2_hooks.par_postpass_merge_ship(i, plan.topo_slot, plan.root_ent);
                }
                g_s9d_par.actual_bases[si] = g_s9d_par.pred_bases[si];
                g_s9d_par.actual_cnts[si]  = g_s9d_par.pred_cnts[si];
            } else {
                uint8_t* const col_src = g_s9d.fn_get_ship_color_src(plan.ship);
                g_s9d.fn_copy_color_uniforms(V462ShipGfxView::from_raw(ship_gfx).light_uniforms_ptr(), col_src + v462_s9d::CShipColorSourceLayout::kLightData0Offset.bytes());
                g_s9d.fn_apply_shader(ship_gfx, plan.ship, plan.root_ent);
                g_s9d_par.actual_bases[si] = g_s9d_par.pred_bases[si];
                g_s9d_par.actual_cnts[si]  = 0u;
                if (g_s9d_par.pred_cnts[si] != 0u) any_count_changed = true;
            }

            if (snapshot && io_captured && plan.root_ent != nullptr) {
                using Entity = mts::sdk::gen::win64_v462_9281::CPdxEntityLayout;
                constexpr size_t local_matrix = Entity::kLocalMat0Offset.bytes();
                auto& pose = snapshot->poses[(*io_captured)++];
                pose.handle = V462ShipGfxView::from_const_raw(ship_gfx).ship_handle();
                std::memcpy(pose.matrix, plan.root_ent + local_matrix, sizeof(pose.matrix));
            }
            continue;
        }

        if (g_s9d_par.mid_serial_u8[si] != 0u) {
            replay_buffered_ship_beams(si, false);
            if (g_s9d_par.plans[si].mid_alive != 0u &&
                snapshot && io_captured &&
                *reinterpret_cast<const uintptr_t*>(ship_gfx) == g_s9d.va_vtable_ship_gfx &&
                V462ShipGfxView::from_const_raw(ship_gfx).slots_count() > 0 &&
                V462ShipGfxView::from_const_raw(ship_gfx).slots_ptr() != 0u) {
                const auto* entity = s9d_get_ship_gfx_pdx_entity(ship_gfx);
                if (entity) {
                    using Entity = mts::sdk::gen::win64_v462_9281::CPdxEntityLayout;
                    constexpr size_t local_matrix = Entity::kLocalMat0Offset.bytes();
                    auto& pose = snapshot->poses[(*io_captured)++];
                    pose.handle = V462ShipGfxView::from_const_raw(ship_gfx).ship_handle();
                    std::memcpy(pose.matrix, entity + local_matrix, sizeof(pose.matrix));
                }
            }
            continue;
        }

        if (g_s9d_par.hull_only_par_u8[si] != 0u) {
            S9dPhase4ShipPlan& plan = g_s9d_par.plans[si];
            ++g_s9d.ship_gfx_updates;
            ++g_s9d.transform_fast_calls;
            g_s9d.sub_fx_noop_skips += 5u;

            t_s9d_par_ctx.par_ship_idx   = -1;
            t_s9d_par_ctx.order_ship_idx = i;
            t_s9d_par_ctx.beam_buf_idx   = -1;
            t_s9d_par_ctx.stage          = 0u;

            // Prime s_last_ship_gfx / s_last_ship_design_idx & increment ensure_skips once
            if (g_rv2_hooks.try_skip_ensure_entities != nullptr && plan.root_ent != nullptr) {
                bool dummy_skip = false;
                (void)g_rv2_hooks.try_skip_ensure_entities(
                    ship_gfx, plan.ship, plan.root_ent, plan.design_idx, dt_eff, &dummy_skip);
            }

            // 1. Run ONLY deferred section turrets on TR_0_MAIN (Stage A already stepped hull pose!)
            if (dt_eff != 0.0f &&
                (g_rv2_hooks.par_run_section_turrets != nullptr || g_s9d.fn_update_sec_turrets != nullptr)) {
                if (g_rv2_hooks.on_pose_scope != nullptr) {
                    g_rv2_hooks.on_pose_scope(plan.root_ent);
                }
                uint8_t* const slot = s9d_get_ship_gfx_active_slot(ship_gfx);
                if (slot != nullptr) {
                    const auto slot_v = V462ShipGfxSlotView::from_raw(slot);
                    const int32_t sec_cnt   = slot_v.sections_count();
                    uint8_t* const sec_base = slot_v.sections_ptr();
                    const float hull_yaw    = V462ShipGfxView::from_const_raw(ship_gfx).hull_yaw();
                    for (int32_t s_i = 0; s_i < sec_cnt && sec_base != nullptr; ++s_i) {
                        void* const sec_ptr = sec_base + static_cast<size_t>(s_i) * v462_s9d::CShipSectionGraphicsLayout::kKnownExactSize;
                        if (g_rv2_hooks.par_run_section_turrets != nullptr) {
                            g_rv2_hooks.par_run_section_turrets(sec_ptr, dt_eff, hull_yaw, scene_gfx);
                        } else if (g_s9d.fn_update_sec_turrets != nullptr) {
                            g_s9d.fn_update_sec_turrets(sec_ptr, dt_eff, hull_yaw, scene_gfx);
                        }
                    }
                }
                if (g_rv2_hooks.on_pose_scope != nullptr) {
                    g_rv2_hooks.on_pose_scope(nullptr);
                }
            }

            // 2. Dissolve / hull-damage ratio [ship_gfx + 0x264] & cloak uniforms (+0x260/+0x268)
            const auto sv_p = V462ShipRenderView::from_raw(plan.ship);
            const auto sg_p = V462ShipGfxView::from_raw(ship_gfx);
            int64_t ratio_fp = 0;
            g_s9d.fn_calc_hull_ratio(&ratio_fp, sv_p.hull_damage_base_ptr(), sv_p.hull_max_base_ptr());
            if (ratio_fp < 0) ratio_fp = 0;
            else if (ratio_fp > 100000LL) ratio_fp = 100000LL;
            const float target = 1.0f - (static_cast<float>(ratio_fp) / 100000.0f);
            float cur = sg_p.dissolve_ratio();
            if (0.0f > cur) cur = 0.0f;
            cur += dt_eff;
            sg_p.set_dissolve_ratio((target <= cur) ? target : cur);
            sg_p.set_cloak_alpha(static_cast<float>(sv_p.cloak_fp()) / 100000.0f);
            sg_p.set_dissolve_aux(0.0f);

            if (plan.late_prepare) {
                ++g_s9d_par.late_considered;
                if (plan.ship_gfx == ship_gfx && g_rv2_hooks.par_can_finish_pose(
                        i, plan.topo_slot, plan.root_ent, ship_gfx, plan.ship)) {
                    plan.late_ready = 1u;
                    ++late_count;
                    if (g_s9d_par.verify_capture_par_subset)
                        g_s9d_par.verify_late_roots.push_back(plan.root_ent);
                    if (snapshot && io_captured && plan.root_ent) {
                        using Layout = mts::sdk::gen::win64_v462_9281::CPdxEntityLayout;
                        auto& pose = snapshot->poses[(*io_captured)++];
                        pose.handle = V462ShipGfxView::from_const_raw(ship_gfx).ship_handle();
                        std::memcpy(pose.matrix,plan.root_ent+Layout::kLocalMat0Offset.bytes(),sizeof(pose.matrix));
                    }
                    t_s9d_par_ctx = {};
                    continue;
                }
            }

            // 3. Serial RV2 GPU cutover (gracefully falls back to ApplyShader if firing added c108!)
            uint32_t ser_base = 0u;
            if (g_rv2_hooks.par_begin_serial_ship != nullptr) {
                ser_base = g_rv2_hooks.par_begin_serial_ship(i);
            }
            if (g_rv2_hooks.try_ship_cutover == nullptr ||
                !g_rv2_hooks.try_ship_cutover(
                    ship_gfx, plan.ship, plan.fleet, plan.root_ent, dt_eff, dt_real, false)) {
                uint8_t* const col_src = g_s9d.fn_get_ship_color_src(plan.ship);
                g_s9d.fn_copy_color_uniforms(V462ShipGfxView::from_raw(ship_gfx).light_uniforms_ptr(), col_src + v462_s9d::CShipColorSourceLayout::kLightData0Offset.bytes());
                g_s9d.fn_apply_shader(ship_gfx, plan.ship, plan.root_ent);
            }
            uint32_t ser_cnt = 0u;
            if (g_rv2_hooks.par_end_serial_ship != nullptr) {
                ser_cnt = g_rv2_hooks.par_end_serial_ship(ser_base);
            }
            g_s9d_par.actual_bases[si] = ser_base;
            g_s9d_par.actual_cnts[si]  = ser_cnt;
            if (ser_cnt != g_s9d_par.pred_cnts[si] || (ser_cnt > 0u && ser_base != g_s9d_par.pred_bases[si])) {
                any_count_changed = true;
            }

            // 4. Optional live pose mirror + CTrailEffect::Update
            if (snapshot && io_captured && plan.root_ent != nullptr) {
                using Entity = mts::sdk::gen::win64_v462_9281::CPdxEntityLayout;
                constexpr size_t local_matrix = Entity::kLocalMat0Offset.bytes();
                auto& pose = snapshot->poses[(*io_captured)++];
                pose.handle = V462ShipGfxView::from_const_raw(ship_gfx).ship_handle();
                std::memcpy(pose.matrix, plan.root_ent + local_matrix, sizeof(pose.matrix));
            }
            if (plan.trail_disabled == 0u) {
                uint8_t* const trail = trails_base + si * s9d_rva::kTrailEffectStride;
                g_s9d.fn_trail_update(trail, ship_gfx, dt_real);
            }
            t_s9d_par_ctx = {};
            continue;
        }

        t_s9d_par_ctx.par_ship_idx   = -1;
        t_s9d_par_ctx.order_ship_idx = i;
        t_s9d_par_ctx.beam_buf_idx   = -1;
        t_s9d_par_ctx.stage          = 0u;

        uint32_t ser_base = 0u;
        if (g_rv2_hooks.par_begin_serial_ship != nullptr) {
            ser_base = g_rv2_hooks.par_begin_serial_ship(i);
        }

        const uint8_t alive = s9d_ship_gfx_update_fast(ship_gfx, dt_sim, dt_real, scene_gfx, view_ctx);

        uint32_t ser_cnt = 0u;
        if (g_rv2_hooks.par_end_serial_ship != nullptr) {
            ser_cnt = g_rv2_hooks.par_end_serial_ship(ser_base);
        }

        if (alive == 0u) {
            t_s9d_par_ctx = {};
            if (g_s9d_par.pred_cnts[si] != 0u || ser_cnt != 0u) {
                any_count_changed = true;
            }
            g_s9d_par.actual_bases[si] = ser_base;
            g_s9d_par.actual_cnts[si]  = 0u;
            if (!s9d_is_ship_gfx_death_fading(ship_gfx)) {
                if (g_rv2_hooks.on_ship_destroyed != nullptr) {
                    g_rv2_hooks.on_ship_destroyed(ship_gfx, s9d_get_ship_gfx_pdx_entity(ship_gfx));
                }
                g_s9d.fn_mgr_remove_ship_gfx(mgr, i);
                const size_t last_si = static_cast<size_t>(active_cnt - 1);
                if (si < last_si) {
                    g_s9d_par.plans[si]            = g_s9d_par.plans[last_si];
                    g_s9d_par.is_par_u8[si]        = g_s9d_par.is_par_u8[last_si];
                    g_s9d_par.hull_only_par_u8[si] = g_s9d_par.hull_only_par_u8[last_si];
                    g_s9d_par.stage_a_hull_u8[si]  = g_s9d_par.stage_a_hull_u8[last_si];
                    g_s9d_par.mid_serial_u8[si]    = g_s9d_par.mid_serial_u8[last_si];
                    g_s9d_par.mid_serial_done[si]  = g_s9d_par.mid_serial_done[last_si];
                    g_s9d_par.pred_bases[si]       = g_s9d_par.pred_bases[last_si];
                    g_s9d_par.pred_cnts[si]        = g_s9d_par.pred_cnts[last_si];
                    g_s9d_par.actual_bases[si]     = g_s9d_par.actual_bases[last_si];
                    g_s9d_par.actual_cnts[si]      = g_s9d_par.actual_cnts[last_si];
                }
                any_count_changed = true;
                --i;
                --active_cnt;
            }
            continue;
        }

        g_s9d_par.actual_bases[si] = ser_base;
        g_s9d_par.actual_cnts[si]  = ser_cnt;
        if (ser_cnt != g_s9d_par.pred_cnts[si] || (ser_cnt > 0u && ser_base != g_s9d_par.pred_bases[si])) {
            any_count_changed = true;
        }

        const uint32_t ship_h = V462ShipGfxView::from_const_raw(ship_gfx).ship_handle();
        if (snapshot && io_captured &&
            *reinterpret_cast<const uintptr_t*>(ship_gfx) == g_s9d.va_vtable_ship_gfx &&
            V462ShipGfxView::from_const_raw(ship_gfx).slots_count() > 0 &&
            V462ShipGfxView::from_const_raw(ship_gfx).slots_ptr() != 0u) {
            const auto* entity = s9d_get_ship_gfx_pdx_entity(ship_gfx);
            if (entity) {
                using Entity = mts::sdk::gen::win64_v462_9281::CPdxEntityLayout;
                constexpr size_t local_matrix = Entity::kLocalMat0Offset.bytes();
                auto& pose = snapshot->poses[(*io_captured)++];
                pose.handle = ship_h;
                std::memcpy(pose.matrix, entity + local_matrix, sizeof(pose.matrix));
            }
        }
        uint8_t* const ship = resolve_ship_pool_entity(
            ship_pool, ::mts::sdk::PdxRef<::mts::sdk::CShip>::from_raw(ship_h), null_ship);
        const auto sv_t = V462ShipRenderView::from_raw(ship);
        const uintptr_t sp_vt = sv_t.section_provider_vptr();
        const uintptr_t fn_get_design = ::mts::sdk::read_field<uintptr_t>(
            reinterpret_cast<const void*>(sp_vt), v462_s9d::CShipSectionProviderMethodsLayout::kGetDesignOffset);
        const auto* design = static_cast<const uint8_t*>(
            reinterpret_cast<ConstPtrVtFn>(fn_get_design)(sv_t.section_provider_ptr()));
        const auto* sec0 = reinterpret_cast<const uint8_t*>(
            ::mts::sdk::read_field<uintptr_t>(design, v462_s9d::CShipDesignLayout::kFirstSectionOffset));
        const auto* ssize = reinterpret_cast<const uint8_t*>(
            ::mts::sdk::read_field<uintptr_t>(sec0, v462_s9d::CShipSectionDesignLayout::kShipSizeOffset));
        if (s9d_call_is_valid_devirt(ssize, 0x08u) &&
            ((::mts::sdk::read_field<uint8_t>(ssize, v462_s9d::CShipSizeTemplateLayout::kRenderFlagsOffset) >> 3u) & 1u) != 0u) {
            t_s9d_par_ctx = {};
            continue;
        }
        uint8_t* const trail = trails_base + static_cast<size_t>(i) * s9d_rva::kTrailEffectStride;
        g_s9d.fn_trail_update(trail, ship_gfx, dt_real);
        t_s9d_par_ctx = {};
    }

    if (late_count) {
        g_s9d_par.late_ready_count += static_cast<unsigned>(late_count);
        any_count_changed = true;
        uint32_t base = g_rv2_hooks.par_begin_serial_ship(0);
        for (int32_t i=0; i<active_cnt; ++i) {
            auto& plan = g_s9d_par.plans[i];
            if (!plan.late_ready) continue;
            g_s9d_par.actual_bases[i] = base;
            g_s9d_par.actual_cnts[i] = plan.prewarm_nodes;
            base += plan.prewarm_nodes;
        }
        g_rv2_hooks.par_commit_slices(g_s9d_par.actual_bases.data(),g_s9d_par.actual_cnts.data(),active_cnt,base);
        job_ctx.ships_base = mgr_v.ships();
        job_ctx.trails_base = mgr_v.trails();
        {
            S9dParallelBlockGuard guard(g_s9d.exe_base,g_s9d.has_parallel_block_byte);
            g_s9d_par.pool.dispatch_two_stage(active_cnt, &s9d_finish_poses,nullptr,&job_ctx);
        }
        // Native shots execute only once. Traverse the chosen roots recursively
        // before stamping any of them. The normal P reference was captured
        // separately before the ordered part of this pass.
        if (g_s9d_par.verify_capture_par_subset && g_rv2_hooks.verify_collect_unstamped_for_roots) {
            g_rv2_hooks.verify_collect_unstamped_for_roots(
                g_s9d_par.verify_late_roots, &g_s9d_par.verify_late_emitters);
        }
        for (int32_t i=0; i<active_cnt; ++i) {
            auto& plan = g_s9d_par.plans[i];
            if (!plan.late_ready) continue;
            if (plan.worker_cutover_ok) {
                g_rv2_hooks.par_postpass_merge_ship(i,plan.topo_slot,plan.root_ent);
            } else {
                ++g_s9d_par.late_fallback;
                g_s9d_par.actual_cnts[i] = 0u;
                uint8_t* color = g_s9d.fn_get_ship_color_src(plan.ship);
                g_s9d.fn_copy_color_uniforms(V462ShipGfxView::from_raw(plan.ship_gfx).light_uniforms_ptr(), color + v462_s9d::CShipColorSourceLayout::kLightData0Offset.bytes());
                g_s9d.fn_apply_shader(plan.ship_gfx, plan.ship, plan.root_ent);
                if (!plan.trail_disabled)
                    g_s9d.fn_trail_update(job_ctx.trails_base + size_t(i) * s9d_rva::kTrailEffectStride,
                        plan.ship_gfx, dt_real);
            }
        }
    }

    if (g_rv2_hooks.par_end_postpass != nullptr) {
        g_rv2_hooks.par_end_postpass(
            g_s9d_par.is_par_u8.data(),
            g_s9d_par.actual_bases.data(),
            g_s9d_par.actual_cnts.data(),
            active_cnt,
            any_count_changed);
    }

    g_s9d_par.cur_ships_base = nullptr;
    g_s9d_par.cur_ships_cnt  = 0;
    g_s9d_par.post_pass_qpc_sum += (s9d_qpc_now() - qpc_post0);
    return active_cnt;
}

// ============================================================================
// In-Process Lockstep Shadow Verifier (MTS_RV2_SHIP_PAR_VERIFY=N, 6 Domains!)
// ============================================================================
struct S9dVerifyEntitySnap {
    uint8_t* ent              = nullptr;
    int32_t  ship_idx         = -1;
    float    local_mat[16]{};
    double   anim_time        = 0.0;
    double   clock_time       = 0.0;
    float    fade_in_elap     = 0.0f;
    float    fade_out_elap    = 0.0f;
    uint8_t  flags_158[8]{};
    uint32_t frame_stamp      = 0u;
    uint8_t* mesh_obj         = nullptr;
    float    mesh_world[16]{};
    float    mesh_vars[4]{};
    uint8_t  mesh_dirty       = 0u;
};

struct S9dVerifyEntityOutput {
    float   local_mat[16]{};
    double  anim_time  = 0.0;
    double  clock_time = 0.0;
    uint8_t visible    = 0u;
    uint8_t hidden     = 0u;
    uint8_t pad[6]{};
};

struct S9dVerifyTurretArraySnap {
    uint8_t*             ptr = nullptr;
    std::vector<uint8_t> bytes{};
};

struct S9dVerifyEmitterObjSnap {
    uint8_t* em_obj        = nullptr;
    float*   fallback_mat  = nullptr;
    float    world_mat[16]{};
    uint8_t  dirty_68      = 0u;
    float    scale_78      = 1.0f;
    uint8_t* inst_70       = nullptr;
    float    inst_scale_48 = 1.0f;
};

void s9d_collect_verify_subtree(
    uint8_t*                              ent,
    int32_t                               ship_idx,
    uint32_t                              depth,
    std::vector<S9dVerifyEntitySnap>*     out_ents,
    std::vector<S9dVerifyEmitterObjSnap>* out_ems)
{
    if (!ent || depth > 5u) return;
    const auto ev = V462PdxEntityView::from_raw(ent);
    S9dVerifyEntitySnap es{};
    es.ent      = ent;
    es.ship_idx = ship_idx;
    ev.read_local_mat16(es.local_mat);
    es.anim_time     = ev.anim_time();
    es.clock_time    = ev.clock_time();
    es.fade_in_elap  = ev.fade_in_elapsed();
    es.fade_out_elap = ev.fade_out_elapsed();
    ev.read_flags_block(es.flags_158);
    es.frame_stamp   = ev.frame_stamp();
    es.mesh_obj      = ev.mesh_obj();
    if (es.mesh_obj != nullptr) {
        const auto mv = V462PdxMeshObjView::from_const_raw(es.mesh_obj);
        mv.read_world_mat16(es.mesh_world);
        mv.read_obj_vars(es.mesh_vars);
        es.mesh_dirty = mv.dirty_flags();
    }
    out_ents->push_back(es);

    const int32_t ecnt = ev.emitter_count();
    auto* const* const earr = ev.emitters_array();
    if (ecnt > 0 && earr != nullptr) {
        for (int32_t ei = 0; ei < ecnt; ++ei) {
            uint8_t* const wrap = earr[ei];
            if (!wrap) continue;
            const auto wv = V462EmitterAttachView::from_raw(wrap);
            S9dVerifyEmitterObjSnap ems{};
            ems.em_obj = wv.emitter_obj();
            if (ems.em_obj != nullptr) {
                const auto pso = V462ParticleSysObjView::from_const_raw(ems.em_obj);
                pso.read_world_mat16(ems.world_mat);
                ems.dirty_68 = pso.flags();
                ems.scale_78 = pso.object_scale();
                ems.inst_70  = pso.sys_inst();
                if (ems.inst_70 != nullptr) {
                    ems.inst_scale_48 = V462ParticleSysInstView::from_const_raw(ems.inst_70).scale();
                }
                out_ems->push_back(ems);
            } else {
                ems.fallback_mat = wv.world_mat_dest();
                if (ems.fallback_mat != nullptr) {
                    std::memcpy(ems.world_mat, ems.fallback_mat, sizeof(ems.world_mat));
                    out_ems->push_back(ems);
                }
            }
        }
    }

    const int32_t ccnt = ev.children_count();
    auto* const* const carr = ev.children_array();
    if (ccnt > 0 && carr != nullptr) {
        for (int32_t ci = 0; ci < ccnt; ++ci) {
            s9d_collect_verify_subtree(carr[ci], ship_idx, depth + 1u, out_ents, out_ems);
        }
    }
}

void* s9d_discover_beam_array(const uint8_t* idler) noexcept {
    if (idler != nullptr) {
        const uintptr_t p198 = V462IdlerView::from_const_raw(idler).system_gfx_va();
        if (p198 != 0u) {
            const uintptr_t beam_mgr_va = V462GraphicalMapView::from_raw(reinterpret_cast<const void*>(p198)).beam_gfx_mgr_va();
            if (beam_mgr_va != 0u) {
                return V462BeamMgrView::from_raw(reinterpret_cast<void*>(beam_mgr_va)).beam_array_ptr();
            }
        }
    }
    return g_s9d_par.last_beam_arr;
}

bool s9d_can_verify_full_frame_nondestructive(
    uint8_t*       mgr,
    const uint8_t* ship_pool,
    uint8_t*       null_ship,
    float          dt_eff) noexcept
{
    const auto mgr_v = V462ShipGfxMgrView::from_raw(mgr);
    const int32_t active_cnt = mgr_v.ships_count();
    uint8_t* const ships_base = mgr_v.ships();
    const auto* const fleet_pool = *reinterpret_cast<const uint8_t* const*>(
        g_s9d.exe_base + s9d_rva::kFleetPoolPtr);
    auto* const null_fleet = *reinterpret_cast<uint8_t* const*>(
        g_s9d.exe_base + s9d_rva::kNullFleetPtr);

    for (int32_t i = 0; i < active_cnt; ++i) {
        uint8_t* const self = ships_base + static_cast<size_t>(i) * s9d_rva::kShipGraphicsStride;
        const auto sg = V462ShipGfxView::from_const_raw(self);
        const uint32_t ship_h = sg.ship_handle();
        uint8_t* const ship = resolve_ship_pool_entity(
            ship_pool, ::mts::sdk::PdxRef<::mts::sdk::CShip>::from_raw(ship_h), null_ship);
        const auto sv = V462ShipRenderView::from_raw(ship);
        const bool ship_valid = (ship != null_ship)
            ? s9d_call_is_valid_devirt(ship, 0x20u)
            : (ship != nullptr && s9d_call_is_valid_devirt(ship, 0x20u));
        bool ship_in_sys = false;
        if (ship_valid) {
            const uint8_t* const sub20 = sv.spatial_subobj_ptr();
            const uintptr_t s20_vt = V462ShipSpatialView::from_raw(sub20).vptr();
            const uintptr_t fn_70 = ::mts::sdk::read_field<uintptr_t>(
                reinterpret_cast<const void*>(s20_vt), v462_s9d::CShipSpatialMethodsLayout::kIsInSystemOffset);
            ship_in_sys = (reinterpret_cast<BoolVtFn>(fn_70)(sub20) != 0u);
        }
        if (!ship_valid || !ship_in_sys || s9d_is_ship_gfx_death_fading(self)) return false;
        if (s9d_get_ship_gfx_pdx_entity(self) == nullptr) return false;
        if (!s9d_ship_should_render_in_sys(ship, g_s9d.frame_ctx.viewed_sys_h)) return false;

        const uint32_t fleet_h = sv.fleet_handle();
        uint8_t* const fleet = resolve_fleet_pool_entity(
            fleet_pool, ::mts::sdk::PdxRef<::mts::sdk::CFleet>::from_raw(fleet_h), null_fleet);
        S9DFleetOrderCache finfo{};
        s9d_populate_fleet_order_cache(fleet, finfo);
        if (!finfo.fleet_valid || finfo.fleet_hidden_bit5) {
            return false;
        }
        const uint8_t* const coord = s9d_get_ship_coord(ship);
        if (::mts::sdk::read_field<uint32_t>(coord, v462_s9d::CCoordinateLayout::kSystemHandleOffset) !=
            g_s9d.frame_ctx.viewed_galobj_handle) {
            return false;
        }
        if (!g_s9d.frame_ctx.is_observer_mode && g_s9d.fn_mgr_should_show_ship(nullptr, ship) == 0u) {
            return false;
        }
        if (sg.shield_hit_count() > 0 ||
            sg.damage_fx_count() > 0 ||
            sg.has_any_aux_effect_handle() ||
            s9d_ship_is_tractored_check(ship)) {
            return false;
        }
        uint8_t* const slot = s9d_get_ship_gfx_active_slot(self);
        if (dt_eff != 0.0f && slot != nullptr && g_s9d.fn_sec_get_ship_sec && g_s9d.fn_ship_sec_get_weap) {
            const auto slot_v = V462ShipGfxSlotView::from_raw(slot);
            const int32_t sec_cnt = slot_v.sections_count();
            uint8_t* const sec_base = slot_v.sections_ptr();
            for (int32_t si = 0; si < sec_cnt && sec_base != nullptr; ++si) {
                const uint8_t* const sec = sec_base + static_cast<size_t>(si) * v462_s9d::CShipSectionGraphicsLayout::kKnownExactSize;
                const auto sec_v = V462ShipSecGfxView::from_raw(sec);
                const int32_t tur_cnt = sec_v.turrets_count();
                const uint8_t* const tur_base = sec_v.turrets_ptr();
                for (int32_t ti = 0; ti < tur_cnt && tur_base != nullptr; ++ti) {
                    const uint8_t* const tur = tur_base + static_cast<size_t>(ti) * v462_s9d::CTurretGraphicsLayout::kKnownExactSize;
                    const auto tur_v = V462TurretGfxView::from_raw(tur);
                    if (tur_v.charge_effect() != nullptr) return false;
                    const int32_t ws = tur_v.weapon_sec_idx();
                    if (ws >= 0 && ws < sec_cnt) {
                        void* ssec = g_s9d.fn_sec_get_ship_sec(sec_base + static_cast<size_t>(ws) * v462_s9d::CShipSectionGraphicsLayout::kKnownExactSize);
                        const auto* weap = ssec ? static_cast<const uint8_t*>(g_s9d.fn_ship_sec_get_weap(ssec, tur_v.weapon_idx())) : nullptr;
                        if (weap != nullptr) {
                            const auto weap_v = V462WeaponCompView::from_raw(weap);
                            const int32_t ts = tur_v.last_shots();
                            const int32_t ws_cnt = weap_v.shots_fired();
                            if ((ts != -1 && ts != ws_cnt) || weap_v.cooldown_fp() > 0) {
                                return false;
                            }
                        }
                    }
                }
            }
        }
    }
    return true;
}

void s9d_report_verify_mismatch(
    const char* domain,
    int32_t     ship_idx,
    size_t      byte_off,
    uint8_t     ref_b,
    uint8_t     cand_b) noexcept
{
    ++g_s9d_par.verify_mismatches;
    g_s9d.verify_mismatches.fetch_add(1u, std::memory_order_relaxed);
    if (g_s9d.log_fn && g_s9d_par.verify_mismatches <= 32u) {
        g_s9d.log_fn(
            "RV2 SHIP_PAR_VERIFY MISMATCH #%llu frame=%llu domain=%s ship=%d byte_off=0x%zx ref=0x%02x cand=0x%02x",
            static_cast<unsigned long long>(g_s9d_par.verify_mismatches),
            static_cast<unsigned long long>(g_s9d_par.verify_frames),
            domain,
            ship_idx,
            byte_off,
            static_cast<unsigned>(ref_b),
            static_cast<unsigned>(cand_b));
    }
}

__declspec(noinline) int32_t s9d_run_phase4_lockstep_verified_par_subset(
    uint8_t*                      mgr,
    float                         dt_real,
    float                         dt_sim,
    void*                         view_ctx,
    const uint8_t*                gs,
    const uint8_t*                idler,
    const uint8_t*                ship_pool,
    uint8_t*                      null_ship,
    bool                          rv2_frame_started,
    mts::render_gpu::live::Slot*  snapshot,
    uint32_t*                     io_captured)
{
    const auto mgr_v = V462ShipGfxMgrView::from_raw(mgr);
    const int32_t init_cnt = mgr_v.ships_count();
    if (init_cnt <= 0) {
        if (rv2_frame_started) {
            g_rv2_hooks.on_begin_frame(
                mgr, dt_real, dt_sim, gs, idler, g_s9d.frame_ctx.viewed_sys_h, g_s9d.frame_ctx.game_paused);
        }
        const int32_t res = s9d_run_phase4_parallel_core(
            mgr, dt_real, dt_sim, view_ctx, ship_pool, null_ship, snapshot, io_captured);
        if (rv2_frame_started && g_rv2_hooks.on_end_frame != nullptr) {
            g_rv2_hooks.on_end_frame();
        }
        return res;
    }

    uint8_t* const ships_base  = mgr_v.ships();
    uint8_t* const trails_base = mgr_v.trails();
    void* const    scene_gfx   = mgr_v.scene_gfx_ptr();
    const float    dt_eff      = g_s9d.frame_ctx.game_paused ? 0.0f : dt_sim;
    const size_t   ships_bytes = static_cast<size_t>(init_cnt) * s9d_rva::kShipGraphicsStride;

    const auto* const fleet_pool = *reinterpret_cast<const uint8_t* const*>(
        g_s9d.exe_base + s9d_rva::kFleetPoolPtr);
    auto* const null_fleet = *reinterpret_cast<uint8_t* const*>(
        g_s9d.exe_base + s9d_rva::kNullFleetPtr);

    // 0. Dry Pre-Pass classification on exact S_pre to identify all PARALLEL_ELIGIBLE ships P,
    //    Stage-A HULL_ONLY ships H, and MID_SERIAL ships M while leaving destructive POST_SERIAL
    //    ships completely untouched in Ref!
    const uint64_t pre_rej_rm      = g_s9d_par.rej_remove_or_tail;
    const uint64_t pre_rej_fl      = g_s9d_par.rej_fleet_or_cloak;
    const uint64_t pre_rej_hit     = g_s9d_par.rej_hit;
    const uint64_t pre_rej_dmg     = g_s9d_par.rej_dmg;
    const uint64_t pre_rej_aura    = g_s9d_par.rej_aura;
    const uint64_t pre_rej_trc     = g_s9d_par.rej_tractor_or_fx;
    const uint64_t pre_rej_anm     = g_s9d_par.rej_anim;
    const uint64_t pre_rej_tur     = g_s9d_par.rej_turret;
    const uint64_t pre_rej_tur_dir = g_s9d_par.rej_turret_direct;
    const uint64_t pre_rej_tur_dom = g_s9d_par.rej_turret_domino;
    const uint64_t pre_rej_pw      = g_s9d_par.rej_prewarm;

    std::vector<uint8_t> pre_all_ships(ships_base, ships_base + ships_bytes);
    if (rv2_frame_started && g_rv2_hooks.verify_save_pre_state != nullptr) {
        g_rv2_hooks.verify_save_pre_state();
    }
    if (rv2_frame_started) {
        g_rv2_hooks.on_begin_frame(
            mgr, dt_real, dt_sim, gs, idler, g_s9d.frame_ctx.viewed_sys_h, g_s9d.frame_ctx.game_paused);
    }
    uint32_t dry_par_nodes = 0u;
    const uint32_t num_par = s9d_classify_phase4_prepass(
        init_cnt, ships_base, dt_real, dt_eff, ship_pool, null_ship, fleet_pool, null_fleet, &dry_par_nodes, true);
    const std::vector<S9dPhase4ShipPlan> saved_plans         = g_s9d_par.plans;
    const std::vector<uint8_t>           par_mask            = g_s9d_par.is_par_u8;
    const std::vector<uint8_t>           hull_only_mask      = g_s9d_par.hull_only_par_u8;
    const std::vector<uint8_t>           stage_a_mask        = g_s9d_par.stage_a_hull_u8;
    const std::vector<uint8_t>           mid_mask            = g_s9d_par.mid_serial_u8;
    const std::vector<uint32_t>          saved_pred_bases    = g_s9d_par.pred_bases;
    const std::vector<uint32_t>          saved_pred_cnts     = g_s9d_par.pred_cnts;
    const std::vector<float>             saved_old_pos3      = g_s9d_par.old_ship_pos3;
    const uint32_t                       saved_num_hull_only = g_s9d_par.num_hull_only;
    const uint32_t                       saved_num_mid       = g_s9d_par.num_mid_serial;
    const int32_t                        saved_mid_limit     = g_s9d_par.mid_limit;
    if (rv2_frame_started && g_rv2_hooks.verify_save_mid_old_wms != nullptr) {
        g_rv2_hooks.verify_save_mid_old_wms(hull_only_mask.data(), init_cnt);
    }

    std::memcpy(ships_base, pre_all_ships.data(), ships_bytes);
    if (rv2_frame_started && g_rv2_hooks.verify_restore_pre_state != nullptr) {
        g_rv2_hooks.verify_restore_pre_state();
    }

    if (num_par == 0u) {
        g_s9d_par.rej_remove_or_tail = pre_rej_rm;
        g_s9d_par.rej_fleet_or_cloak = pre_rej_fl;
        g_s9d_par.rej_hit            = pre_rej_hit;
        g_s9d_par.rej_dmg            = pre_rej_dmg;
        g_s9d_par.rej_aura           = pre_rej_aura;
        g_s9d_par.rej_tractor_or_fx  = pre_rej_trc;
        g_s9d_par.rej_anim           = pre_rej_anm;
        g_s9d_par.rej_turret         = pre_rej_tur;
        g_s9d_par.rej_turret_direct  = pre_rej_tur_dir;
        g_s9d_par.rej_turret_domino  = pre_rej_tur_dom;
        g_s9d_par.rej_prewarm        = pre_rej_pw;
        if (rv2_frame_started) {
            g_rv2_hooks.on_begin_frame(
                mgr, dt_real, dt_sim, gs, idler, g_s9d.frame_ctx.viewed_sys_h, g_s9d.frame_ctx.game_paused);
        }
        const int32_t res = s9d_run_phase4_parallel_core(
            mgr, dt_real, dt_sim, view_ctx, ship_pool, null_ship, snapshot, io_captured);
        if (rv2_frame_started && g_rv2_hooks.on_end_frame != nullptr) {
            g_rv2_hooks.on_end_frame();
        }
        return res;
    }

    ++g_s9d_par.verify_frames;
    g_s9d_par.verify_ships += static_cast<uint64_t>(num_par);
    g_s9d.verify_checks.fetch_add(1u, std::memory_order_relaxed);

    // 1. Save complete S_pre(P) for all `num_par` PARALLEL_ELIGIBLE ships
    if (rv2_frame_started && g_rv2_hooks.verify_save_pre_state != nullptr) {
        g_rv2_hooks.verify_save_pre_state();
    }

    std::vector<int32_t> par_indices{};
    par_indices.reserve(num_par);
    std::vector<uint8_t> pre_par_trails(static_cast<size_t>(num_par) * s9d_rva::kTrailEffectStride);
    std::vector<S9dVerifyEntitySnap>      pre_ents{};
    std::vector<S9dVerifyEmitterObjSnap>  pre_ems{};
    std::vector<S9dVerifyTurretArraySnap> pre_turrets{};
    std::vector<S9dVerifyEntitySnap>      pre_hull_ents{};
    std::vector<S9dVerifyEmitterObjSnap>  pre_hull_ems{};
    pre_ents.reserve(static_cast<size_t>(num_par) * 6u);
    pre_turrets.reserve(static_cast<size_t>(num_par) * 3u);
    if (saved_num_hull_only > 0u) {
        pre_hull_ents.reserve(static_cast<size_t>(saved_num_hull_only) * 6u);
    }

    for (int32_t i = 0; i < init_cnt; ++i) {
        if (par_mask[static_cast<size_t>(i)] == 0u) {
            if (hull_only_mask[static_cast<size_t>(i)] != 0u) {
                uint8_t* const hsg = ships_base + static_cast<size_t>(i) * s9d_rva::kShipGraphicsStride;
                s9d_collect_verify_subtree(s9d_get_ship_gfx_pdx_entity(hsg), i, 0u, &pre_hull_ents, &pre_hull_ems);
            }
            continue;
        }
        const size_t k = par_indices.size();
        par_indices.push_back(i);
        std::memcpy(
            pre_par_trails.data() + k * s9d_rva::kTrailEffectStride,
            trails_base + static_cast<size_t>(i) * s9d_rva::kTrailEffectStride,
            s9d_rva::kTrailEffectStride);
        uint8_t* const sg = ships_base + static_cast<size_t>(i) * s9d_rva::kShipGraphicsStride;
        s9d_collect_verify_subtree(s9d_get_ship_gfx_pdx_entity(sg), i, 0u, &pre_ents, &pre_ems);
        uint8_t* const slot = s9d_get_ship_gfx_active_slot(sg);
        if (slot != nullptr) {
            const auto slot_v = V462ShipGfxSlotView::from_raw(slot);
            const int32_t sec_cnt = slot_v.sections_count();
            uint8_t* const sec_base = slot_v.sections_ptr();
            for (int32_t si = 0; si < sec_cnt && sec_base != nullptr; ++si) {
                uint8_t* const sec = sec_base + static_cast<size_t>(si) * v462_s9d::CShipSectionGraphicsLayout::kKnownExactSize;
                const auto sec_v = V462ShipSecGfxView::from_raw(sec);
                const int32_t tur_cnt = sec_v.turrets_count();
                uint8_t* const tur_ptr = sec_v.turrets_ptr();
                if (tur_cnt > 0 && tur_ptr != nullptr) {
                    const size_t tb = static_cast<size_t>(tur_cnt) * v462_s9d::CTurretGraphicsLayout::kKnownExactSize;
                    pre_turrets.push_back({tur_ptr, std::vector<uint8_t>(tur_ptr, tur_ptr + tb)});
                }
            }
        }
    }

    void* beam_arr = s9d_discover_beam_array(idler);
    int32_t pre_beam_cnt = 0;
    std::vector<uint8_t> pre_beams{};
    if (beam_arr != nullptr) {
        const auto bav = V462BeamArrayView::from_const_raw(beam_arr);
        pre_beam_cnt = bav.count();
        const uint8_t* const bdata = bav.items() + v462_s9d::SBeamRenderInstanceLayout::kPayload0Offset.bytes();
        if (pre_beam_cnt > 0 && bdata != nullptr) {
            pre_beams.assign(bdata, bdata + static_cast<size_t>(pre_beam_cnt) * v462_s9d::SBeamRenderInstanceLayout::kKnownExactSize);
        }
    }

    const uint64_t saved_ship_updates = g_s9d.ship_gfx_updates;
    const uint64_t saved_tf_calls     = g_s9d.transform_fast_calls;
    const uint64_t saved_sub_skips    = g_s9d.sub_fx_noop_skips;

    t_s9d_par_ctx = {};
    g_s9d_par.serial_beam_tap_active = true;
    g_s9d_par.serial_tap_orig_arr    = beam_arr;
    g_s9d_par.serial_tap_orig_cnt    = pre_beam_cnt;
    g_s9d_par.serial_tap_orig_bytes  = pre_beams;
    g_s9d_par.serial_tapped_ship_beams.clear();

    std::vector<uint8_t>                    ref_pose_nodes{};
    std::vector<void*>                      ref_par_stamped_roots{};
    std::vector<uint8_t>                    ref_par_beams{};
    std::vector<uint8_t>                    saved_mid_alive(static_cast<size_t>(init_cnt), 0u);
    std::vector<std::vector<S9dBeamRecord>> saved_mid_beams(static_cast<size_t>(init_cnt));
    ref_pose_nodes.reserve(static_cast<size_t>(dry_par_nodes) * 128u);
    ref_par_stamped_roots.reserve(num_par);

    if (rv2_frame_started) {
        g_rv2_hooks.on_begin_frame(
            mgr, dt_real, dt_sim, gs, idler, g_s9d.frame_ctx.viewed_sys_h, g_s9d.frame_ctx.game_paused);
    }
    uint64_t mid_ship_updates = 0u;
    uint64_t mid_tf_calls     = 0u;
    uint64_t mid_sub_skips    = 0u;
    for (int32_t i = 0; i < init_cnt; ++i) {
        const size_t si = static_cast<size_t>(i);
        const bool is_p = (par_mask[si] != 0u);
        if (!is_p && hull_only_mask[si] != 0u) {
            const S9dPhase4ShipPlan& hplan = saved_plans[si];
            uint8_t* const hsg = ships_base + si * s9d_rva::kShipGraphicsStride;
            t_s9d_par_ctx.par_ship_idx   = i;
            t_s9d_par_ctx.order_ship_idx = i;
            t_s9d_par_ctx.beam_buf_idx   = i;
            t_s9d_par_ctx.stage          = 1u;
            V462ShipGfxView::from_raw(hsg).add_anim_clock(dt_real);
            if (hplan.root_ent != nullptr) {
                V462PdxEntityView::from_raw(hplan.root_ent).set_inherit_anim_time(0u);
            }
            if (g_rv2_hooks.par_enter_worker_ship != nullptr) {
                g_rv2_hooks.par_enter_worker_ship(i, 1u, hplan.root_ent, hplan.topo_slot, hplan.design_idx);
            }
            g_s9d.fn_update_pose(hsg, hplan.ship, hplan.fleet, 2, dt_eff, scene_gfx);
            if (g_rv2_hooks.par_leave_worker_ship != nullptr) {
                g_rv2_hooks.par_leave_worker_ship();
            }
            t_s9d_par_ctx = {};
            continue;
        }
        const bool is_m = (!is_p && mid_mask[si] != 0u);
        if (!is_p && !is_m) continue;

        g_s9d_par.serial_tapped_ship_beams.clear();
        size_t stamped_before = 0u;
        const uint32_t node_before = (rv2_frame_started && g_rv2_hooks.verify_get_cursors != nullptr)
            ? g_rv2_hooks.verify_get_cursors(&stamped_before)
            : 0u;
        const uint64_t u0 = g_s9d.ship_gfx_updates;
        const uint64_t t0 = g_s9d.transform_fast_calls;
        const uint64_t s0 = g_s9d.sub_fx_noop_skips;

        uint8_t* const ship_gfx = ships_base + si * s9d_rva::kShipGraphicsStride;
        const uint8_t alive = g_s9d.enable_ship_gfx
            ? s9d_ship_gfx_update_fast(ship_gfx, dt_sim, dt_real, scene_gfx, view_ctx)
            : g_s9d.orig_ship_gfx_update(ship_gfx, dt_sim, dt_real, scene_gfx, view_ctx);

        if (rv2_frame_started && g_rv2_hooks.verify_ref_record_ship_slice != nullptr) {
            g_rv2_hooks.verify_ref_record_ship_slice(
                is_p, i, saved_pred_bases[si], node_before, stamped_before,
                &ref_pose_nodes, &ref_par_stamped_roots);
        }

        if (alive != 0u) {
            const uint32_t ship_h = V462ShipGfxView::from_const_raw(ship_gfx).ship_handle();
            uint8_t* const ship = resolve_ship_pool_entity(
                ship_pool, ::mts::sdk::PdxRef<::mts::sdk::CShip>::from_raw(ship_h), null_ship);
            const auto sv_d = V462ShipRenderView::from_raw(ship);
            const uintptr_t sp_vt = sv_d.section_provider_vptr();
            const uintptr_t fn_get_design = ::mts::sdk::read_field<uintptr_t>(
                reinterpret_cast<const void*>(sp_vt), v462_s9d::CShipSectionProviderMethodsLayout::kGetDesignOffset);
            const auto* design = static_cast<const uint8_t*>(
                reinterpret_cast<ConstPtrVtFn>(fn_get_design)(sv_d.section_provider_ptr()));
            const auto* sec0 = reinterpret_cast<const uint8_t*>(
                ::mts::sdk::read_field<uintptr_t>(design, v462_s9d::CShipDesignLayout::kFirstSectionOffset));
            const auto* ssize = reinterpret_cast<const uint8_t*>(
                ::mts::sdk::read_field<uintptr_t>(sec0, v462_s9d::CShipSectionDesignLayout::kShipSizeOffset));
            if (!(s9d_call_is_valid_devirt(ssize, 0x08u) &&
                  ((::mts::sdk::read_field<uint8_t>(ssize, v462_s9d::CShipSizeTemplateLayout::kRenderFlagsOffset) >> 3u) & 1u) != 0u)) {
                uint8_t* const trail = trails_base + si * s9d_rva::kTrailEffectStride;
                g_s9d.fn_trail_update(trail, ship_gfx, dt_real);
            }
        }

        if (is_p) {
            for (const S9dBeamRecord& br : g_s9d_par.serial_tapped_ship_beams) {
                ref_par_beams.insert(ref_par_beams.end(), br.bytes, br.bytes + v462_s9d::SBeamRenderInstanceLayout::kKnownExactSize);
            }
        } else {
            saved_mid_alive[si] = alive;
            saved_mid_beams[si] = g_s9d_par.serial_tapped_ship_beams;
            mid_ship_updates += (g_s9d.ship_gfx_updates - u0);
            mid_tf_calls     += (g_s9d.transform_fast_calls - t0);
            mid_sub_skips    += (g_s9d.sub_fx_noop_skips - s0);
        }
    }
    g_s9d_par.serial_beam_tap_active = false;
    if (!beam_arr && g_s9d_par.serial_tap_orig_arr != nullptr) {
        beam_arr     = g_s9d_par.serial_tap_orig_arr;
        pre_beam_cnt = g_s9d_par.serial_tap_orig_cnt;
        pre_beams    = g_s9d_par.serial_tap_orig_bytes;
    }

    std::vector<S9dEmitterVerifyItem> ref_emitters{};
    if (rv2_frame_started && g_rv2_hooks.verify_collect_unstamped_for_roots != nullptr) {
        g_rv2_hooks.verify_collect_unstamped_for_roots(ref_par_stamped_roots, &ref_emitters);
    }
    if (rv2_frame_started && g_rv2_hooks.on_end_frame != nullptr) {
        g_rv2_hooks.on_end_frame();
    }

    std::vector<uint8_t> ref_par_ships(static_cast<size_t>(num_par) * s9d_rva::kShipGraphicsStride);
    std::vector<uint8_t> ref_par_trails(static_cast<size_t>(num_par) * s9d_rva::kTrailEffectStride);
    for (size_t k = 0u; k < par_indices.size(); ++k) {
        const size_t i = static_cast<size_t>(par_indices[k]);
        std::memcpy(
            ref_par_ships.data() + k * s9d_rva::kShipGraphicsStride,
            ships_base + i * s9d_rva::kShipGraphicsStride,
            s9d_rva::kShipGraphicsStride);
        std::memcpy(
            ref_par_trails.data() + k * s9d_rva::kTrailEffectStride,
            trails_base + i * s9d_rva::kTrailEffectStride,
            s9d_rva::kTrailEffectStride);
    }
    std::vector<std::vector<uint8_t>> ref_turrets{};
    ref_turrets.reserve(pre_turrets.size());
    for (const auto& ts : pre_turrets) {
        ref_turrets.emplace_back(ts.ptr, ts.ptr + ts.bytes.size());
    }

    std::vector<S9dVerifyEntityOutput> ref_ent_outs(pre_ents.size());
    for (size_t k = 0u; k < pre_ents.size(); ++k) {
        const uint8_t* const e = pre_ents[k].ent;
        S9dVerifyEntityOutput& eo = ref_ent_outs[k];
        const auto ev_out = V462PdxEntityView::from_const_raw(e);
        ev_out.read_local_mat16(eo.local_mat);
        eo.anim_time  = ev_out.anim_time();
        eo.clock_time = ev_out.clock_time();
        eo.visible    = ev_out.visible();
        eo.hidden     = ev_out.hidden_flag();
    }

    if (rv2_frame_started && g_rv2_hooks.verify_restore_pre_state != nullptr) {
        g_rv2_hooks.verify_restore_pre_state();
    }
    for (size_t k = 0u; k < par_indices.size(); ++k) {
        const size_t i = static_cast<size_t>(par_indices[k]);
        std::memcpy(
            ships_base + i * s9d_rva::kShipGraphicsStride,
            pre_all_ships.data() + i * s9d_rva::kShipGraphicsStride,
            s9d_rva::kShipGraphicsStride);
        std::memcpy(
            trails_base + i * s9d_rva::kTrailEffectStride,
            pre_par_trails.data() + k * s9d_rva::kTrailEffectStride,
            s9d_rva::kTrailEffectStride);
    }
    for (const auto& ts : pre_turrets) {
        std::memcpy(ts.ptr, ts.bytes.data(), ts.bytes.size());
    }
    for (const auto& es : pre_ents) {
        const auto ev_r = V462PdxEntityView::from_raw(es.ent);
        ev_r.write_local_mat16(es.local_mat);
        ev_r.set_anim_time(es.anim_time);
        ev_r.set_clock_time(es.clock_time);
        ev_r.set_fade_in_elapsed(es.fade_in_elap);
        ev_r.set_fade_out_elapsed(es.fade_out_elap);
        ev_r.write_flags_block(es.flags_158);
        ev_r.set_frame_stamp(es.frame_stamp);
        if (es.mesh_obj != nullptr) {
            const auto mv_r = V462PdxMeshObjView::from_raw(es.mesh_obj);
            mv_r.write_world_mat16(es.mesh_world);
            mv_r.write_obj_vars(es.mesh_vars);
            mv_r.set_dirty_flags(es.mesh_dirty);
        }
    }
    for (const auto& ems : pre_ems) {
        if (ems.em_obj != nullptr) {
            const auto pso_r = V462ParticleSysObjView::from_raw(ems.em_obj);
            pso_r.write_world_mat16(ems.world_mat);
            pso_r.set_flags(ems.dirty_68);
            pso_r.set_object_scale(ems.scale_78);
            if (ems.inst_70 != nullptr) {
                V462ParticleSysInstView::from_raw(ems.inst_70).set_scale(ems.inst_scale_48);
            }
        } else if (ems.fallback_mat != nullptr) {
            std::memcpy(ems.fallback_mat, ems.world_mat, sizeof(ems.world_mat));
        }
    }
    if (saved_num_hull_only > 0u) {
        for (int32_t i = 0; i < init_cnt; ++i) {
            if (hull_only_mask[static_cast<size_t>(i)] == 0u) continue;
            std::memcpy(
                ships_base + static_cast<size_t>(i) * s9d_rva::kShipGraphicsStride,
                pre_all_ships.data() + static_cast<size_t>(i) * s9d_rva::kShipGraphicsStride,
                s9d_rva::kShipGraphicsStride);
        }
        for (const auto& es : pre_hull_ents) {
            const auto ev_r = V462PdxEntityView::from_raw(es.ent);
        ev_r.write_local_mat16(es.local_mat);
        ev_r.set_anim_time(es.anim_time);
        ev_r.set_clock_time(es.clock_time);
        ev_r.set_fade_in_elapsed(es.fade_in_elap);
        ev_r.set_fade_out_elapsed(es.fade_out_elap);
        ev_r.write_flags_block(es.flags_158);
        ev_r.set_frame_stamp(es.frame_stamp);
        if (es.mesh_obj != nullptr) {
            const auto mv_r = V462PdxMeshObjView::from_raw(es.mesh_obj);
            mv_r.write_world_mat16(es.mesh_world);
            mv_r.write_obj_vars(es.mesh_vars);
            mv_r.set_dirty_flags(es.mesh_dirty);
        }
        }
        for (const auto& ems : pre_hull_ems) {
            if (ems.em_obj != nullptr) {
                const auto pso_r = V462ParticleSysObjView::from_raw(ems.em_obj);
            pso_r.write_world_mat16(ems.world_mat);
            pso_r.set_flags(ems.dirty_68);
            pso_r.set_object_scale(ems.scale_78);
            if (ems.inst_70 != nullptr) {
                V462ParticleSysInstView::from_raw(ems.inst_70).set_scale(ems.inst_scale_48);
            }
            } else if (ems.fallback_mat != nullptr) {
                std::memcpy(ems.fallback_mat, ems.world_mat, sizeof(ems.world_mat));
            }
        }
    }
    if (beam_arr != nullptr) {
        const auto bav_r = V462BeamArrayView::from_raw(beam_arr);
        bav_r.set_count(pre_beam_cnt);
        uint8_t* const bdata = bav_r.items();
        if (pre_beam_cnt > 0 && bdata != nullptr && !pre_beams.empty()) {
            std::memcpy(bdata, pre_beams.data(), pre_beams.size());
        }
    }
    g_s9d.ship_gfx_updates     = saved_ship_updates + mid_ship_updates;
    g_s9d.transform_fast_calls = saved_tf_calls + mid_tf_calls;
    g_s9d.sub_fx_noop_skips    = saved_sub_skips + mid_sub_skips;
    g_s9d.frame_ctx.fleet_cache = {};

    S9dVerifyPreclassified vpre{};
    vpre.plans           = &saved_plans;
    vpre.par_mask        = &par_mask;
    vpre.hull_only_mask  = &hull_only_mask;
    vpre.stage_a_mask    = &stage_a_mask;
    vpre.mid_mask        = &mid_mask;
    vpre.mid_alive       = &saved_mid_alive;
    vpre.pred_bases      = &saved_pred_bases;
    vpre.pred_cnts       = &saved_pred_cnts;
    vpre.old_ship_pos3   = &saved_old_pos3;
    vpre.mid_beams       = &saved_mid_beams;
    vpre.par_slice_nodes = dry_par_nodes;
    vpre.num_par         = num_par;
    vpre.num_hull_only   = saved_num_hull_only;
    vpre.num_mid_serial  = saved_num_mid;
    vpre.mid_limit       = saved_mid_limit;

    g_s9d_par.verify_capture_par_subset = true;
    g_s9d_par.verify_cand_par_beams.clear();
    g_s9d_par.verify_late_roots.clear();
    g_s9d_par.verify_late_emitters.clear();
    g_s9d_par.verify_cand_par_pose_nodes.clear();

    if (rv2_frame_started) {
        g_rv2_hooks.on_begin_frame(
            mgr, dt_real, dt_sim, gs, idler, g_s9d.frame_ctx.viewed_sys_h, g_s9d.frame_ctx.game_paused);
    }
    const int32_t cand_cnt = s9d_run_phase4_parallel_core(
        mgr, dt_real, dt_sim, view_ctx, ship_pool, null_ship, snapshot, io_captured, &vpre);
    if (rv2_frame_started && g_rv2_hooks.on_end_frame != nullptr) {
        g_rv2_hooks.on_end_frame();
    }
    g_s9d_par.verify_capture_par_subset = false;

    std::vector<S9dEmitterVerifyItem> cand_emitters{};
    if (rv2_frame_started && g_rv2_hooks.verify_capture_par_subset_output != nullptr) {
        g_rv2_hooks.verify_capture_par_subset_output(0u, nullptr, &cand_emitters);
    }

    g_s9d_par.late_verified_roots += g_s9d_par.verify_late_roots.size();
    g_s9d_par.late_ref_emitters += g_s9d_par.verify_late_emitters.size();
    ref_emitters.insert(ref_emitters.end(),
        g_s9d_par.verify_late_emitters.begin(), g_s9d_par.verify_late_emitters.end());

    // 5. Byte-for-byte comparison across all 6 output domains for P (0 ULP / memcmp == 0!)
    uint8_t* const cand_ships_base  = mgr_v.ships();
    uint8_t* const cand_trails_base = mgr_v.trails();
    std::vector<uint8_t> cand_par_ships(static_cast<size_t>(num_par) * s9d_rva::kShipGraphicsStride);
    std::vector<uint8_t> cand_par_trails(static_cast<size_t>(num_par) * s9d_rva::kTrailEffectStride);
    for (size_t k = 0u; k < par_indices.size(); ++k) {
        const size_t i = static_cast<size_t>(par_indices[k]);
        std::memcpy(
            cand_par_ships.data() + k * s9d_rva::kShipGraphicsStride,
            cand_ships_base + i * s9d_rva::kShipGraphicsStride,
            s9d_rva::kShipGraphicsStride);
        std::memcpy(
            cand_par_trails.data() + k * s9d_rva::kTrailEffectStride,
            cand_trails_base + i * s9d_rva::kTrailEffectStride,
            s9d_rva::kTrailEffectStride);
    }

    auto cmp_bytes = [&](const char* dom, const uint8_t* r, size_t r_len, const uint8_t* c, size_t c_len, size_t elem_stride, bool map_par_idx) {
        if (r_len != c_len) {
            s9d_report_verify_mismatch(dom, -1, (r_len < c_len) ? r_len : c_len,
                                       static_cast<uint8_t>(r_len & 0xFFu), static_cast<uint8_t>(c_len & 0xFFu));
            return;
        }
        if (r_len > 0u && std::memcmp(r, c, r_len) != 0) {
            for (size_t b = 0u; b < r_len; ++b) {
                if (r[b] != c[b]) {
                    int32_t sidx = (elem_stride > 0u) ? static_cast<int32_t>(b / elem_stride) : -1;
                    if (map_par_idx && sidx >= 0 && static_cast<size_t>(sidx) < par_indices.size()) {
                        sidx = par_indices[static_cast<size_t>(sidx)];
                    }
                    const size_t foff = (elem_stride > 0u) ? (b % elem_stride) : b;
                    s9d_report_verify_mismatch(dom, sidx, foff, r[b], c[b]);
                    break;
                }
            }
        }
    };

    // Domain 1: CShipGraphics + CTurretGraphics
    cmp_bytes("CShipGraphics", ref_par_ships.data(), ref_par_ships.size(),
              cand_par_ships.data(), cand_par_ships.size(), s9d_rva::kShipGraphicsStride, true);
    for (size_t ti = 0u; ti < pre_turrets.size(); ++ti) {
        cmp_bytes("CTurretGraphics", ref_turrets[ti].data(), ref_turrets[ti].size(),
                  pre_turrets[ti].ptr, pre_turrets[ti].bytes.size(), v462_s9d::CTurretGraphicsLayout::kKnownExactSize, false);
    }
    // Domain 2: CTrailEffect
    cmp_bytes("CTrailEffect", ref_par_trails.data(), ref_par_trails.size(),
              cand_par_trails.data(), cand_par_trails.size(), s9d_rva::kTrailEffectStride, true);
    // Domain 3: CBeamGraphicsMgr 72B beam array (content + ascending ship order)
    cmp_bytes("CBeamGraphicsMgr", ref_par_beams.data(), ref_par_beams.size(),
              g_s9d_par.verify_cand_par_beams.data(), g_s9d_par.verify_cand_par_beams.size(),
              v462_s9d::SBeamRenderInstanceLayout::kKnownExactSize, false);
    // Domain 4: CPdxEntity subtrees (LocalMat / anim_time / clock_time / visible / hidden, 0 ULP)
    for (size_t k = 0u; k < pre_ents.size(); ++k) {
        const uint8_t* const e = pre_ents[k].ent;
        S9dVerifyEntityOutput co{};
        const auto ev_out = V462PdxEntityView::from_const_raw(e);
        ev_out.read_local_mat16(co.local_mat);
        co.anim_time  = ev_out.anim_time();
        co.clock_time = ev_out.clock_time();
        co.visible    = ev_out.visible();
        co.hidden     = ev_out.hidden_flag();
        if (std::memcmp(&ref_ent_outs[k], &co, sizeof(co)) != 0) {
            const auto* rb = reinterpret_cast<const uint8_t*>(&ref_ent_outs[k]);
            const auto* cb = reinterpret_cast<const uint8_t*>(&co);
            for (size_t b = 0u; b < sizeof(co); ++b) {
                if (rb[b] != cb[b]) {
                    s9d_report_verify_mismatch("CPdxEntitySubtree", pre_ents[k].ship_idx, b, rb[b], cb[b]);
                    break;
                }
            }
            break;
        }
    }
    // Domain 5: Rv2GpuPoseInput[] snapshot nodes
    cmp_bytes("Rv2GpuPoseInput", ref_pose_nodes.data(), ref_pose_nodes.size(),
              g_s9d_par.verify_cand_par_pose_nodes.data(), g_s9d_par.verify_cand_par_pose_nodes.size(),
              128u, false);
    // Domain 6: Particle emitter enqueue sequence & 64B emitter WorldMat parity
    cmp_bytes("ParticleEmitterEnqueue",
              reinterpret_cast<const uint8_t*>(ref_emitters.data()),
              ref_emitters.size() * sizeof(S9dEmitterVerifyItem),
              reinterpret_cast<const uint8_t*>(cand_emitters.data()),
              cand_emitters.size() * sizeof(S9dEmitterVerifyItem),
              sizeof(S9dEmitterVerifyItem), false);

    return cand_cnt;
}

__declspec(noinline) int32_t s9d_run_phase4_lockstep_verified(
    uint8_t*                      mgr,
    float                         dt_real,
    float                         dt_sim,
    void*                         view_ctx,
    const uint8_t*                gs,
    const uint8_t*                idler,
    const uint8_t*                ship_pool,
    uint8_t*                      null_ship,
    bool                          rv2_frame_started,
    mts::render_gpu::live::Slot*  snapshot,
    uint32_t*                     io_captured)
{
    const auto mgr_v = V462ShipGfxMgrView::from_raw(mgr);
    const int32_t init_cnt = mgr_v.ships_count();
    const float dt_eff = g_s9d.frame_ctx.game_paused ? 0.0f : dt_sim;

    // On live combat frames containing destructive SERIAL_ONLY heap spawns/frees (shield hits,
    // damage smoke, auras, newly firing shots, death-fade/Swap-Remove), verify 100% of the
    // PARALLEL_ELIGIBLE subset P across all 6 output domains while executing SERIAL_ONLY once!
    if (init_cnt <= 0 || !s9d_can_verify_full_frame_nondestructive(mgr, ship_pool, null_ship, dt_eff)) {
        return s9d_run_phase4_lockstep_verified_par_subset(
            mgr, dt_real, dt_sim, view_ctx, gs, idler, ship_pool, null_ship,
            rv2_frame_started, snapshot, io_captured);
    }

    ++g_s9d_par.verify_frames;
    g_s9d_par.verify_ships += static_cast<uint64_t>(init_cnt);
    g_s9d.verify_checks.fetch_add(1u, std::memory_order_relaxed);

    // 1. Save complete pre-Phase-4 snapshot S_pre
    if (rv2_frame_started && g_rv2_hooks.verify_save_pre_state != nullptr) {
        g_rv2_hooks.verify_save_pre_state();
    }

    uint8_t* const ships_base  = mgr_v.ships();
    uint8_t* const trails_base = mgr_v.trails();
    const size_t ships_bytes   = static_cast<size_t>(init_cnt) * s9d_rva::kShipGraphicsStride;
    const size_t trails_bytes  = static_cast<size_t>(init_cnt) * s9d_rva::kTrailEffectStride;

    std::vector<uint8_t> pre_ships(ships_base, ships_base + ships_bytes);
    std::vector<uint8_t> pre_trails(trails_base, trails_base + trails_bytes);
    std::vector<S9dVerifyEntitySnap>     pre_ents{};
    std::vector<S9dVerifyEmitterObjSnap> pre_ems{};
    std::vector<S9dVerifyTurretArraySnap> pre_turrets{};
    pre_ents.reserve(static_cast<size_t>(init_cnt) * 6u);
    pre_turrets.reserve(static_cast<size_t>(init_cnt) * 3u);

    for (int32_t i = 0; i < init_cnt; ++i) {
        uint8_t* const sg = ships_base + static_cast<size_t>(i) * s9d_rva::kShipGraphicsStride;
        s9d_collect_verify_subtree(s9d_get_ship_gfx_pdx_entity(sg), i, 0u, &pre_ents, &pre_ems);
        uint8_t* const slot = s9d_get_ship_gfx_active_slot(sg);
        if (slot != nullptr) {
            const auto slot_v = V462ShipGfxSlotView::from_raw(slot);
            const int32_t sec_cnt = slot_v.sections_count();
            uint8_t* const sec_base = slot_v.sections_ptr();
            for (int32_t si = 0; si < sec_cnt && sec_base != nullptr; ++si) {
                uint8_t* const sec = sec_base + static_cast<size_t>(si) * v462_s9d::CShipSectionGraphicsLayout::kKnownExactSize;
                const auto sec_v = V462ShipSecGfxView::from_raw(sec);
                const int32_t tur_cnt = sec_v.turrets_count();
                uint8_t* const tur_ptr = sec_v.turrets_ptr();
                if (tur_cnt > 0 && tur_ptr != nullptr) {
                    const size_t tb = static_cast<size_t>(tur_cnt) * v462_s9d::CTurretGraphicsLayout::kKnownExactSize;
                    pre_turrets.push_back({tur_ptr, std::vector<uint8_t>(tur_ptr, tur_ptr + tb)});
                }
            }
        }
    }

    const int32_t pre_ts_cnt = mgr_v.timestamps_count();
    uint64_t pre_prng[2]{};
    if (g_s9d.has_visual_prng_global) {
        std::memcpy(pre_prng, reinterpret_cast<const void*>(g_s9d.exe_base + s9d_rva::kVisualPrngSeedGlobal), sizeof(pre_prng));
    }

    void* beam_arr = s9d_discover_beam_array(idler);
    int32_t pre_beam_cnt = 0;
    std::vector<uint8_t> pre_beams{};
    if (beam_arr != nullptr) {
        const auto bav = V462BeamArrayView::from_const_raw(beam_arr);
        pre_beam_cnt = bav.count();
        const uint8_t* const bdata = bav.items() + v462_s9d::SBeamRenderInstanceLayout::kPayload0Offset.bytes();
        if (pre_beam_cnt > 0 && bdata != nullptr) {
            pre_beams.assign(bdata, bdata + static_cast<size_t>(pre_beam_cnt) * v462_s9d::SBeamRenderInstanceLayout::kKnownExactSize);
        }
    }

    const uint64_t saved_ship_updates = g_s9d.ship_gfx_updates;
    const uint64_t saved_tf_calls     = g_s9d.transform_fast_calls;
    const uint64_t saved_sub_skips    = g_s9d.sub_fx_noop_skips;

    // 2. Execute single-threaded serial reference pass (unstamped baseline quadtree emitter reference)
    if (rv2_frame_started) {
        g_rv2_hooks.on_begin_frame(
            mgr, dt_real, dt_sim, gs, idler, g_s9d.frame_ctx.viewed_sys_h, g_s9d.frame_ctx.game_paused);
    }
    const int32_t ref_cnt = s9d_execute_phase4_serial_baseline(
        mgr, dt_real, dt_sim, view_ctx, ship_pool, null_ship, nullptr, nullptr);
    if (rv2_frame_started && g_rv2_hooks.on_end_frame != nullptr) {
        g_rv2_hooks.on_end_frame();
    }

    // Capture Reference 6 output domains
    std::vector<uint8_t> ref_ships(ships_base, ships_base + ships_bytes);
    std::vector<uint8_t> ref_trails(trails_base, trails_base + trails_bytes);
    std::vector<std::vector<uint8_t>> ref_turrets{};
    ref_turrets.reserve(pre_turrets.size());
    for (const auto& ts : pre_turrets) {
        ref_turrets.emplace_back(ts.ptr, ts.ptr + ts.bytes.size());
    }

    if (!beam_arr) beam_arr = s9d_discover_beam_array(idler);
    std::vector<uint8_t> ref_beams{};
    if (beam_arr != nullptr) {
        const auto bav_rbc = V462BeamArrayView::from_const_raw(beam_arr);
        const int32_t rbc = bav_rbc.count();
        const uint8_t* const bdata = bav_rbc.items();
        if (rbc > 0 && bdata != nullptr) {
            ref_beams.assign(bdata, bdata + static_cast<size_t>(rbc) * v462_s9d::SBeamRenderInstanceLayout::kKnownExactSize);
        }
    }

    std::vector<S9dVerifyEntityOutput> ref_ent_outs(pre_ents.size());
    for (size_t k = 0u; k < pre_ents.size(); ++k) {
        const uint8_t* const e = pre_ents[k].ent;
        S9dVerifyEntityOutput& eo = ref_ent_outs[k];
        const auto ev_out = V462PdxEntityView::from_const_raw(e);
        ev_out.read_local_mat16(eo.local_mat);
        eo.anim_time  = ev_out.anim_time();
        eo.clock_time = ev_out.clock_time();
        eo.visible    = ev_out.visible();
        eo.hidden     = ev_out.hidden_flag();
    }

    std::vector<uint8_t>              ref_pose_nodes{};
    std::vector<S9dEmitterVerifyItem> ref_emitters{};
    if (rv2_frame_started && g_rv2_hooks.verify_capture_output != nullptr) {
        g_rv2_hooks.verify_capture_output(true, &ref_pose_nodes, &ref_emitters);
    }

    // 3. Byte-exact rollback to S_pre
    if (rv2_frame_started && g_rv2_hooks.verify_restore_pre_state != nullptr) {
        g_rv2_hooks.verify_restore_pre_state();
    }
    mgr_v.set_ships_count(init_cnt);
    mgr_v.set_active_count(init_cnt);
    mgr_v.set_timestamps_count(pre_ts_cnt);
    std::memcpy(ships_base,  pre_ships.data(),  ships_bytes);
    std::memcpy(trails_base, pre_trails.data(), trails_bytes);
    for (const auto& ts : pre_turrets) {
        std::memcpy(ts.ptr, ts.bytes.data(), ts.bytes.size());
    }
    for (const auto& es : pre_ents) {
        const auto ev_r = V462PdxEntityView::from_raw(es.ent);
        ev_r.write_local_mat16(es.local_mat);
        ev_r.set_anim_time(es.anim_time);
        ev_r.set_clock_time(es.clock_time);
        ev_r.set_fade_in_elapsed(es.fade_in_elap);
        ev_r.set_fade_out_elapsed(es.fade_out_elap);
        ev_r.write_flags_block(es.flags_158);
        ev_r.set_frame_stamp(es.frame_stamp);
        if (es.mesh_obj != nullptr) {
            const auto mv_r = V462PdxMeshObjView::from_raw(es.mesh_obj);
            mv_r.write_world_mat16(es.mesh_world);
            mv_r.write_obj_vars(es.mesh_vars);
            mv_r.set_dirty_flags(es.mesh_dirty);
        }
    }
    for (const auto& ems : pre_ems) {
        if (ems.em_obj != nullptr) {
            const auto pso_r = V462ParticleSysObjView::from_raw(ems.em_obj);
            pso_r.write_world_mat16(ems.world_mat);
            pso_r.set_flags(ems.dirty_68);
            pso_r.set_object_scale(ems.scale_78);
            if (ems.inst_70 != nullptr) {
                V462ParticleSysInstView::from_raw(ems.inst_70).set_scale(ems.inst_scale_48);
            }
        } else if (ems.fallback_mat != nullptr) {
            std::memcpy(ems.fallback_mat, ems.world_mat, sizeof(ems.world_mat));
        }
    }
    if (beam_arr != nullptr) {
        const auto bav_r = V462BeamArrayView::from_raw(beam_arr);
        bav_r.set_count(pre_beam_cnt);
        uint8_t* const bdata = bav_r.items();
        if (pre_beam_cnt > 0 && bdata != nullptr && !pre_beams.empty()) {
            std::memcpy(bdata, pre_beams.data(), pre_beams.size());
        }
    }
    if (g_s9d.has_visual_prng_global) {
        std::memcpy(reinterpret_cast<void*>(g_s9d.exe_base + s9d_rva::kVisualPrngSeedGlobal), pre_prng, sizeof(pre_prng));
    }
    g_s9d.ship_gfx_updates     = saved_ship_updates;
    g_s9d.transform_fast_calls = saved_tf_calls;
    g_s9d.sub_fx_noop_skips    = saved_sub_skips;
    g_s9d.frame_ctx.fleet_cache = {};

    // 4. Execute Candidate 16-core parallel + all-ship stamped direct-enqueue pass
    if (rv2_frame_started) {
        g_rv2_hooks.on_begin_frame(
            mgr, dt_real, dt_sim, gs, idler, g_s9d.frame_ctx.viewed_sys_h, g_s9d.frame_ctx.game_paused);
    }
    const int32_t cand_cnt = s9d_run_phase4_parallel_core(
        mgr, dt_real, dt_sim, view_ctx, ship_pool, null_ship, snapshot, io_captured);
    if (rv2_frame_started && g_rv2_hooks.on_end_frame != nullptr) {
        g_rv2_hooks.on_end_frame();
    }

    std::vector<uint8_t>              cand_pose_nodes{};
    std::vector<S9dEmitterVerifyItem> cand_emitters{};
    if (rv2_frame_started && g_rv2_hooks.verify_capture_output != nullptr) {
        g_rv2_hooks.verify_capture_output(false, &cand_pose_nodes, &cand_emitters);
    }

    // 5. Byte-for-byte comparison across all 6 output domains (0 ULP / memcmp == 0!)
    auto cmp_bytes = [&](const char* dom, const uint8_t* r, size_t r_len, const uint8_t* c, size_t c_len, size_t elem_stride) {
        if (r_len != c_len) {
            s9d_report_verify_mismatch(dom, -1, (r_len < c_len) ? r_len : c_len,
                                       static_cast<uint8_t>(r_len & 0xFFu), static_cast<uint8_t>(c_len & 0xFFu));
            return;
        }
        if (r_len > 0u && std::memcmp(r, c, r_len) != 0) {
            for (size_t b = 0u; b < r_len; ++b) {
                if (r[b] != c[b]) {
                    const int32_t sidx = (elem_stride > 0u) ? static_cast<int32_t>(b / elem_stride) : -1;
                    const size_t  foff = (elem_stride > 0u) ? (b % elem_stride) : b;
                    s9d_report_verify_mismatch(dom, sidx, foff, r[b], c[b]);
                    break;
                }
            }
        }
    };

    if (ref_cnt != cand_cnt) {
        s9d_report_verify_mismatch("active_cnt", -1, 0u, static_cast<uint8_t>(ref_cnt), static_cast<uint8_t>(cand_cnt));
    }
    // Domain 1: CShipGraphics array (0x2e0 * N) + CTurretGraphics arrays (0xa8 * M)
    cmp_bytes("CShipGraphics", ref_ships.data(), ships_bytes, ships_base, ships_bytes, s9d_rva::kShipGraphicsStride);
    for (size_t ti = 0u; ti < pre_turrets.size(); ++ti) {
        cmp_bytes("CTurretGraphics", ref_turrets[ti].data(), ref_turrets[ti].size(),
                  pre_turrets[ti].ptr, pre_turrets[ti].bytes.size(), v462_s9d::CTurretGraphicsLayout::kKnownExactSize);
    }
    // Domain 2: CTrailEffect array (0xe50 * N)
    cmp_bytes("CTrailEffect", ref_trails.data(), trails_bytes, trails_base, trails_bytes, s9d_rva::kTrailEffectStride);
    // Domain 3: CBeamGraphicsMgr 72B beam array (content + ascending ship order!)
    std::vector<uint8_t> cand_beams{};
    if (beam_arr != nullptr) {
        const auto bav_cbc = V462BeamArrayView::from_const_raw(beam_arr);
        const int32_t cbc = bav_cbc.count();
        const uint8_t* const bdata = bav_cbc.items();
        if (cbc > 0 && bdata != nullptr) {
            cand_beams.assign(bdata, bdata + static_cast<size_t>(cbc) * v462_s9d::SBeamRenderInstanceLayout::kKnownExactSize);
        }
    }
    cmp_bytes("CBeamGraphicsMgr", ref_beams.data(), ref_beams.size(),
              cand_beams.data(), cand_beams.size(), v462_s9d::SBeamRenderInstanceLayout::kKnownExactSize);
    // Domain 4: All ship subtrees CPdxEntity::LocalMat / anim_time / clock_time / visible / hidden (0 ULP!)
    for (size_t k = 0u; k < pre_ents.size(); ++k) {
        const uint8_t* const e = pre_ents[k].ent;
        S9dVerifyEntityOutput co{};
        const auto ev_out = V462PdxEntityView::from_const_raw(e);
        ev_out.read_local_mat16(co.local_mat);
        co.anim_time  = ev_out.anim_time();
        co.clock_time = ev_out.clock_time();
        co.visible    = ev_out.visible();
        co.hidden     = ev_out.hidden_flag();
        if (std::memcmp(&ref_ent_outs[k], &co, sizeof(co)) != 0) {
            const auto* rb = reinterpret_cast<const uint8_t*>(&ref_ent_outs[k]);
            const auto* cb = reinterpret_cast<const uint8_t*>(&co);
            for (size_t b = 0u; b < sizeof(co); ++b) {
                if (rb[b] != cb[b]) {
                    s9d_report_verify_mismatch("CPdxEntitySubtree", pre_ents[k].ship_idx, b, rb[b], cb[b]);
                    break;
                }
            }
            break;
        }
    }
    // Domain 5: Rv2GpuPoseInput[] snapshot nodes (memcmp == 0!)
    cmp_bytes("Rv2GpuPoseInput", ref_pose_nodes.data(), ref_pose_nodes.size(),
              cand_pose_nodes.data(), cand_pose_nodes.size(), 128u);
    // Domain 6: Particle emitter enqueue sequence & 64B emitter WorldMat parity!
    cmp_bytes("ParticleEmitterEnqueue",
              reinterpret_cast<const uint8_t*>(ref_emitters.data()),
              ref_emitters.size() * sizeof(S9dEmitterVerifyItem),
              reinterpret_cast<const uint8_t*>(cand_emitters.data()),
              cand_emitters.size() * sizeof(S9dEmitterVerifyItem),
              sizeof(S9dEmitterVerifyItem));

    return cand_cnt;
}

int32_t s9d_execute_phase4_parallel_or_verified(
    uint8_t*                      mgr,
    float                         dt_real,
    float                         dt_sim,
    void*                         view_ctx,
    const uint8_t*                gs,
    const uint8_t*                idler,
    const uint8_t*                ship_pool,
    uint8_t*                      null_ship,
    bool                          rv2_frame_started,
    mts::render_gpu::live::Slot*  snapshot,
    uint32_t*                     io_captured)
{
    const uint32_t vstride = g_s9d_par.cfg.verify_stride;
    if (vstride > 0u && ((g_s9d_par.par_frames % static_cast<uint64_t>(vstride)) == 0u)) {
        return s9d_run_phase4_lockstep_verified(
            mgr, dt_real, dt_sim, view_ctx, gs, idler, ship_pool, null_ship,
            rv2_frame_started, snapshot, io_captured);
    }

    if (rv2_frame_started) {
        g_rv2_hooks.on_begin_frame(
            mgr, dt_real, dt_sim, gs, idler, g_s9d.frame_ctx.viewed_sys_h, g_s9d.frame_ctx.game_paused);
    }
    const int32_t final_cnt = s9d_run_phase4_parallel_core(
        mgr, dt_real, dt_sim, view_ctx, ship_pool, null_ship, snapshot, io_captured);
    if (rv2_frame_started && g_rv2_hooks.on_end_frame != nullptr) {
        g_rv2_hooks.on_end_frame();
    }
    return final_cnt;
}

// ============================================================================
// Installed Detour Entry Points (S9D1 .. S9D4)
// ============================================================================

// S9D1: CShipGraphicsManager::Update (0x010b5e80)
void __fastcall hk_ShipGraphicsMgrUpdate(
    void* mgr_p,
    float dt_real,
    float dt_sim,
    void* view_ctx)
{
    if (!g_s9d.enable_mgr_update || mgr_p == nullptr || view_ctx == nullptr || !g_s9d.exe_base) {
        g_s9d.orig_mgr_update(mgr_p, dt_real, dt_sim, view_ctx);
        return;
    }

    ++g_s9d.mgr_frames;
    auto* const mgr = static_cast<uint8_t*>(mgr_p);

    // Record real mid-tick render completion for Part A sub-tick deduplicator
    if (g_s9d.enable_subtick_dedup) {
        const uint8_t mid1 = *reinterpret_cast<const uint8_t*>(
            g_s9d.exe_base + s9d_rva::kInMidTickRenderFlag);
        const uint8_t mid2 = *reinterpret_cast<const uint8_t*>(
            g_s9d.exe_base + s9d_rva::kInMidTickRenderFlag2);
        const auto* gs = *reinterpret_cast<const uint8_t* const*>(
            g_s9d.exe_base + s9d_rva::kGameStatePtr);
        if (mid1 != 0u && mid2 != 0u && gs != nullptr) {
            const uint32_t cur_subtick = *reinterpret_cast<const uint32_t*>(
                gs + s9d_rva::kGameStateSubTickOff);
            const int64_t now = s9d_qpc_now();
            g_s9d.dedup_state.subtick_tracked     = true;
            g_s9d.dedup_state.tracked_subtick     = cur_subtick;
            g_s9d.dedup_state.rendered_in_subtick = true;
            g_s9d.dedup_state.last_render_qpc     = now;
        }
    }

    // Phase 1 (+0x38..+0x88): Orphaned/dying 3,664B CTrailEffect update & O(N) compaction
    const bool in_sys_view1 = (s9d_call_vt_bool<0x08>(view_ctx) != 0u);
    if (!in_sys_view1) {
        *reinterpret_cast<int32_t*>(mgr + 0x44u) = 0;
    } else {
        const int32_t dying_cnt = *reinterpret_cast<const int32_t*>(mgr + 0x44u);
        if (dying_cnt > 0) {
            uint8_t* const dying_data = *reinterpret_cast<uint8_t* const*>(mgr + 0x38u);
            const float fade_thresh = *reinterpret_cast<const float*>(
                g_s9d.exe_base + s9d_rva::kTrailFadeStepFloat);
            S9DDyingTrailMetrics tm{};
            const int32_t new_cnt = s9d_compact_dying_trails_pure(
                dying_data,
                dying_cnt,
                dt_real,
                fade_thresh,
                g_s9d.fn_trail_update,
                g_s9d.fn_trail_assign,
                &tm);
            *reinterpret_cast<int32_t*>(mgr + 0x44u) = new_cnt;
            g_s9d.dying_trails_scanned      += tm.scanned;
            g_s9d.dying_trails_inline_timer += tm.inline_timer_hits;
            g_s9d.dying_trails_expired      += tm.expired;
            g_s9d.dying_trails_copies_saved += tm.copies_saved;
        }
    }

    // Phase 2 (+0x89..+0xe0): O(N) single-memmove timestamp window compaction
    const float cur_time = dt_real + *reinterpret_cast<const float*>(mgr + 0x80u);
    *reinterpret_cast<float*>(mgr + 0x80u) = cur_time;
    const int32_t ts_cnt = *reinterpret_cast<const int32_t*>(mgr + 0x9cu);
    if (ts_cnt > 0) {
        float* const ts_data = *reinterpret_cast<float* const*>(mgr + 0x90u);
        const float window = *reinterpret_cast<const float*>(
            g_s9d.exe_base + s9d_rva::kMgrTimestampWindowFloat);
        const int32_t remain = s9d_compact_timestamps_pure(ts_data, ts_cnt, cur_time - window);
        if (remain != ts_cnt) {
            *reinterpret_cast<int32_t*>(mgr + 0x9cu) = remain;
            g_s9d.timestamps_compacted += static_cast<uint64_t>(ts_cnt - remain);
        }
    }

    // Lightweight MidTick GPU interpolation frame: Phase 1 & 2 preserved above (< 1 us);
    // skip heavy Phase 3/3b/4 (fleet FX + 6,302-ship scan + pose/extract) while conserving
    // 100% of `(dt_real, dt_sim)` onto the next full frame!
    const float frame_hit_dt = dt_real;
    bool native_hits = false;
    if (g_rv2_pipeline_dt_filter_cb != nullptr) {
        const bool can_step = in_sys_view1 && g_s9d.enable_ship_gfx && !g_s9d.frame_ctx.active &&
            *reinterpret_cast<const uint8_t*>(g_s9d.exe_base + s9d_rva::kDebugRaycastDrawByte) == 0u &&
            *reinterpret_cast<const uint8_t*>(g_s9d.exe_base + s9d_rva::kDebugDissolveOverrideByte) == 0u;
        if (g_rv2_pipeline_dt_filter_cb(mgr_p, &dt_real, &dt_sim, view_ctx, can_step ? &native_hits : nullptr)) {
            if (native_hits) {
                // Match the manager's original ship order. No updates to transforms,
                // lifetime, trails or the ship list in this pass.
                const auto mgr_nh = V462ShipGfxMgrView::from_raw(mgr);
                const int32_t count = mgr_nh.ships_count();
                uint8_t* const base = mgr_nh.ships();
                void* const scene_nh = mgr_nh.scene_gfx_ptr();
                for (int32_t i = 0; i < count; ++i) {
                    uint8_t* const gfx = base + static_cast<size_t>(i) * s9d_rva::kShipGraphicsStride;
                    if (V462ShipGfxView::from_const_raw(gfx).shield_hit_count() > 0) {
                        s9d_ship_gfx_update_fast(gfx, 0.0f, frame_hit_dt, scene_nh, view_ctx, true);
                    }
                }
            }
            return;
        }
    } else if (g_rv2_pipeline_skip_cb != nullptr &&
               g_rv2_pipeline_skip_cb(mgr_p, dt_real, dt_sim, view_ctx)) {
        return;
    }

    // Phase 3 (+0xe1..+0xec): Fleet order / system beam effect pass
    g_s9d.fn_mgr_update_fleet_fx(mgr, dt_sim);

    // Build per-frame hoisted context for Phase 3b & Phase 4
    const bool in_sys_view2 = (s9d_call_vt_bool<0x08>(view_ctx) != 0u);
    auto* const gs = *reinterpret_cast<uint8_t* const*>(
        g_s9d.exe_base + s9d_rva::kGameStatePtr);
    const auto* idler = *reinterpret_cast<const uint8_t* const*>(
        g_s9d.exe_base + s9d_rva::kInGameIdlerPtr);
    const auto* ship_pool = *reinterpret_cast<const uint8_t* const*>(
        g_s9d.exe_base + s9d_rva::kShipPoolPtr);
    auto* const null_ship = *reinterpret_cast<uint8_t* const*>(
        g_s9d.exe_base + s9d_rva::kNullShipPtr);

    S9DFrameContext prev_ctx = g_s9d.frame_ctx;
    g_s9d.frame_ctx = {};
    g_s9d.frame_ctx.active      = true;
    g_s9d.frame_ctx.in_sys_view = in_sys_view2;
    // Hit age has already advanced on the intervening light frames.
    if (native_hits) g_s9d.frame_ctx.hit_dt = frame_hit_dt;
    g_s9d.frame_ctx.game_paused = (idler != nullptr && idler[s9d_rva::kIdlerGamePausedOff] != 0u);

    if (idler != nullptr) {
        const int32_t vsys = *reinterpret_cast<const int32_t*>(
            idler + s9d_rva::kIdlerViewedSysOff);
        g_s9d.frame_ctx.viewed_sys_h = vsys;
        if (vsys != -1) {
            const auto* gal_pool = *reinterpret_cast<const uint8_t* const*>(
                g_s9d.exe_base + s9d_rva::kGalObjPoolPtr);
            auto* const null_gal = *reinterpret_cast<uint8_t* const*>(
                g_s9d.exe_base + s9d_rva::kNullGalObjPtr);
            uint8_t* const gal_obj = resolve_galobj_pool_entity(
                gal_pool,
                ::mts::sdk::PdxRef<::mts::sdk::CGalacticObject>::from_raw(static_cast<uint32_t>(vsys)),
                null_gal);
            if (gal_obj != nullptr) {
                g_s9d.frame_ctx.viewed_galobj_handle =
                    V462GalObjConstView::from_raw(gal_obj).handle().raw();
                g_s9d.frame_ctx.viewed_galobj_valid =
                    s9d_call_is_valid_devirt(gal_obj, 0x08u);
            }
        }
    }
    if (gs != nullptr && g_s9d.fn_get_observer_country != nullptr) {
        const uint8_t* const obs = g_s9d.fn_get_observer_country(gs);
        g_s9d.frame_ctx.is_observer_mode =
            (obs != nullptr) && !s9d_call_is_valid_devirt(obs + 0x18u, 0x08u);
    }

    // Phase 3b (+0xf8..+0x25b): Hoisted + devirtualized galaxy m_AllShips scan
    if (in_sys_view2 && gs != nullptr && g_s9d.frame_ctx.viewed_sys_h != -1) {
        auto* const spawn_guard = reinterpret_cast<uint8_t*>(
            g_s9d.exe_base + s9d_rva::kMgrSpawnGuardByte);
        const uint8_t saved_guard = *spawn_guard;
        *spawn_guard = 1u;

        const auto* all_ships = *reinterpret_cast<const uint32_t* const*>(
            gs + s9d_rva::kGameStateAllShipsDataOff);
        const int32_t num_ships = *reinterpret_cast<const int32_t*>(
            gs + s9d_rva::kGameStateAllShipsSizeOff);
        const float fixed_div = *reinterpret_cast<const float*>(
            g_s9d.exe_base + s9d_rva::kFixedDivisorFloat);
        const uint32_t target_sys_h = g_s9d.frame_ctx.viewed_galobj_handle;

        const auto ship_slots =
            ::mts::sdk::PdxRefDatabaseView<::mts::sdk::CShip, V462ShipRefDbLayout>::from_raw(ship_pool)
                .slots_view();

        for (int32_t i = 0; i < num_ships; ++i) {
            if (i + 12 < num_ships) {
                const uint32_t pf_idx = all_ships[i + 12] & 0xFFFFFFu;
                const uint8_t* const pf_slot = ship_slots.slot_address_if_in_bounds(pf_idx);
                if (pf_slot != nullptr) {
                    _mm_prefetch(reinterpret_cast<const char*>(pf_slot), _MM_HINT_T0);
                }
            }

            const uint32_t h = all_ships[i];
            uint8_t* const ship = static_cast<uint8_t*>(
                ship_slots.resolve_or_null_object(
                    ::mts::sdk::PdxRef<::mts::sdk::CShip>::from_raw(h), null_ship));

            if (ship == null_ship || ship == nullptr) {
                ++g_s9d.galaxy_ships_prefiltered;
                continue;
            }
            // Fast 1-cycle integer check before any virtual call: skip already-registered ships!
            if (*reinterpret_cast<const int32_t*>(ship + 0x100cu) >= 0) {
                ++g_s9d.galaxy_ships_prefiltered;
                continue;
            }
            if (!s9d_call_is_valid_devirt(ship, 0x20u)) {
                ++g_s9d.galaxy_ships_prefiltered;
                continue;
            }
            // Fast devirtualized coordinate system-handle check rejects 99.99% of galaxy ships!
            const uint8_t* const coord = s9d_get_ship_coord(ship);
            if (*reinterpret_cast<const uint32_t*>(coord + 0x20u) != target_sys_h) {
                ++g_s9d.galaxy_ships_prefiltered;
                continue;
            }

            if (g_s9d.fn_mgr_should_show_ship(mgr, ship) != 0u) {
                s9d_spawn_new_ship_graphics(mgr, ship, fixed_div);
            }
        }

        *spawn_guard = saved_guard;
    }

    // Phase 4 (+0x25c..+0x30d): Active system CShipGraphics (0x2e0 B) & CTrailEffect (0xe50 B) loop
    int32_t active_cnt = V462ShipGfxMgrView::from_const_raw(mgr).ships_count();
    const float prev_dt_real = g_s9d_frame_dt_real;
    g_s9d_frame_dt_real = dt_real;
    const bool idler_exiting = (idler != nullptr && V462IdlerView::from_const_raw(idler).exiting() != 0u);
    const bool rv2_frame_started =
        (g_rv2_hooks.on_begin_frame != nullptr && ::mts::rv2::fleet_scene_enabled() && !prev_ctx.active && in_sys_view2 &&
         gs != nullptr && idler != nullptr && g_s9d.frame_ctx.viewed_sys_h >= 0 &&
         !idler_exiting);

    mts::render_gpu::live::Slot* snapshot = nullptr;
    uint32_t captured = 0;
    if (g_publish_poses && !prev_ctx.active && in_sys_view2 && gs && idler &&
        g_s9d.frame_ctx.viewed_sys_h != -1 && active_cnt > 0 &&
        static_cast<uint32_t>(active_cnt) <= mts::render_gpu::live::limit &&
        !idler_exiting) {
        // Same player-count field used by S6. Never export a multiplayer scene.
        const int32_t players = ::mts::sdk::read_field<int32_t>(gs, v462_s9d::CGameStateLayout::kPlayerCountOffset);
        if (players >= 0 && players <= 1)
            snapshot = g_pose_publisher.begin(g_s9d.frame_ctx.viewed_sys_h, V462IdlerView::from_const_raw(idler).camera_vp_ptr());
    }

    int32_t final_active_cnt = active_cnt;
    if (s9d_should_run_phase4_parallel(in_sys_view2, !prev_ctx.active, idler_exiting, active_cnt)) {
        final_active_cnt = s9d_execute_phase4_parallel_or_verified(
            mgr, dt_real, dt_sim, view_ctx, gs, idler, ship_pool, null_ship,
            rv2_frame_started, snapshot, &captured);
    } else {
        if (rv2_frame_started) {
            g_rv2_hooks.on_begin_frame(
                mgr, dt_real, dt_sim, gs, idler, g_s9d.frame_ctx.viewed_sys_h, g_s9d.frame_ctx.game_paused);
        } else if (!prev_ctx.active && g_rv2_hooks.on_leave_or_switch_system != nullptr) {
            g_rv2_hooks.on_leave_or_switch_system(-1);
        }
        final_active_cnt = s9d_execute_phase4_serial_baseline(
            mgr, dt_real, dt_sim, view_ctx, ship_pool, null_ship, snapshot, &captured);
        if (rv2_frame_started && g_rv2_hooks.on_end_frame != nullptr) {
            g_rv2_hooks.on_end_frame();
        }
    }

    g_s9d_frame_dt_real = prev_dt_real;
    if (snapshot) {
        snapshot->count = captured;
        InterlockedExchange(&snapshot->state, 2);
    }
    g_s9d.active_ships_updated += static_cast<uint64_t>(final_active_cnt > 0 ? final_active_cnt : 0);
    g_s9d.frame_ctx = prev_ctx;
}

// S9D2: CShipGraphics::Update (0x010afe00) — exact Win64 float XMM1/XMM2 + stack arg5 ABI
uint8_t __fastcall hk_ShipGraphicsUpdate(
    void* self,
    float dt_sim,
    float dt_real,
    void* scene_gfx,
    void* view_ctx)
{
    if (!g_s9d.enable_ship_gfx || self == nullptr || view_ctx == nullptr) {
        return g_s9d.orig_ship_gfx_update(self, dt_sim, dt_real, scene_gfx, view_ctx);
    }
    return s9d_ship_gfx_update_fast(
        static_cast<uint8_t*>(self),
        dt_sim,
        dt_real,
        scene_gfx,
        view_ctx);
}

// S9D3: CShipGraphics::UpdateTransform (0x010ae7f0) — exact Win64 float XMM1 ABI
void __fastcall hk_ShipGraphicsTransform(
    void* self_p,
    float dt_sim,
    void* scene_gfx)
{
    if (!g_s9d.enable_ship_gfx || self_p == nullptr || !g_s9d.exe_base) {
        g_s9d.orig_ship_gfx_transform(self_p, dt_sim, scene_gfx);
        return;
    }

    auto* const self = static_cast<uint8_t*>(self_p);
    const auto* ship_pool = *reinterpret_cast<const uint8_t* const*>(
        g_s9d.exe_base + s9d_rva::kShipPoolPtr);
    auto* const null_ship = *reinterpret_cast<uint8_t* const*>(
        g_s9d.exe_base + s9d_rva::kNullShipPtr);
    const uint32_t ship_h = *reinterpret_cast<const uint32_t*>(self + 0x1cu);
    uint8_t* const ship = resolve_ship_pool_entity(
        ship_pool, ::mts::sdk::PdxRef<::mts::sdk::CShip>::from_raw(ship_h), null_ship);
    const bool ship_valid = (ship != nullptr) && s9d_call_is_valid_devirt(ship, 0x20u);
    if (!ship_valid) {
        g_s9d.orig_ship_gfx_transform(self_p, dt_sim, scene_gfx);
        return;
    }

    const auto* fleet_pool = *reinterpret_cast<const uint8_t* const*>(
        g_s9d.exe_base + s9d_rva::kFleetPoolPtr);
    auto* const null_fleet = *reinterpret_cast<uint8_t* const*>(
        g_s9d.exe_base + s9d_rva::kNullFleetPtr);
    const uint32_t fleet_h = *reinterpret_cast<const uint32_t*>(ship + 0xa58u);
    uint8_t* const fleet = resolve_fleet_pool_entity(
        fleet_pool, ::mts::sdk::PdxRef<::mts::sdk::CFleet>::from_raw(fleet_h), null_fleet);

    const auto* idler = *reinterpret_cast<const uint8_t* const*>(
        g_s9d.exe_base + s9d_rva::kInGameIdlerPtr);
    const int32_t viewed_sys_h = idler
        ? *reinterpret_cast<const int32_t*>(idler + s9d_rva::kIdlerViewedSysOff)
        : -1;
    const bool should_render = s9d_ship_should_render_in_sys(ship, viewed_sys_h);

    s9d_ship_gfx_transform_fast(
        self,
        dt_sim,
        scene_gfx,
        ship,
        fleet,
        ship_valid,
        should_render,
        nullptr);
}

// S9D4: CShipGraphics::DestroyGraphics (0x010ae420) — elides 25,200+ null std::function releases
void __fastcall hk_ShipGraphicsDestroy(
    void* self_p,
    void* scene_gfx)
{
    if (g_rv2_hooks.on_ship_destroyed != nullptr && self_p != nullptr) {
        g_rv2_hooks.on_ship_destroyed(
            self_p,
            s9d_get_ship_gfx_pdx_entity(static_cast<uint8_t*>(self_p)));
    }
    if (!g_s9d.enable_ship_gfx || self_p == nullptr || !g_s9d.exe_base) {
        g_s9d.orig_ship_gfx_destroy(self_p, scene_gfx);
        return;
    }

    auto* const self = static_cast<uint8_t*>(self_p);

    // 1. Optional sorted registration ID removal (0x010ae43a..0x010ae4d0)
    const uint32_t reg_id = *reinterpret_cast<const uint32_t*>(self + 0x2d8u);
    if (reg_id != 0xFFFFFFFFu) {
        const auto* app_root = *reinterpret_cast<const uint8_t* const*>(
            g_s9d.exe_base + s9d_rva::kAppRootForDestroyPtr);
        if (app_root != nullptr) {
            const auto* p198 = *reinterpret_cast<const uint8_t* const*>(app_root + 0x198u);
            if (p198 != nullptr) {
                auto* const pa8 = *reinterpret_cast<uint8_t* const*>(p198 + 0xa8u);
                if (pa8 != nullptr) {
                    const int32_t cnt = *reinterpret_cast<const int32_t*>(pa8 + 0x5cu);
                    const auto* data = *reinterpret_cast<const uint32_t* const*>(pa8 + 0x50u);
                    if (cnt > 0 && data != nullptr) {
                        const uint32_t* const end = data + cnt;
                        const uint32_t* const lo  = std::lower_bound(data, end, reg_id);
                        const uint32_t* hi = lo;
                        while (hi != end && !(reg_id < *hi)) {
                            ++hi;
                        }
                        g_s9d.fn_carray_u32_rem_range(
                            pa8 + 0x48u,
                            static_cast<int32_t>(lo - data),
                            static_cast<int32_t>(hi - data));
                    } else {
                        g_s9d.fn_carray_u32_rem_range(pa8 + 0x48u, 0, 0);
                    }
                }
            }
        }
    }

    // 2. Release 3D meshes & turret sub-entities (0x010b2c40)
    g_s9d.fn_destroy_meshes(self, scene_gfx);

    // 3. Release +0x170 effect handle if active
    if (*reinterpret_cast<void* const*>(self + 0x170u) != nullptr) {
        g_s9d.fn_gfx_release_handle(scene_gfx, self + 0x170u);
    }

    // 4. Release & destroy CShieldHitEffect elements (0x010ae4f1..0x010ae568)
    int32_t hit_cnt = *reinterpret_cast<const int32_t*>(self + 0x1b4u);
    if (hit_cnt > 0) {
        uint8_t* const hit_data = *reinterpret_cast<uint8_t* const*>(self + 0x1a8u);
        for (int32_t i = 0; i < hit_cnt; ++i) {
            g_s9d.fn_shield_hit_release(
                hit_data + static_cast<size_t>(i) * s9d_rva::kShieldHitStride,
                scene_gfx);
        }
        hit_cnt = *reinterpret_cast<const int32_t*>(self + 0x1b4u);
        for (int32_t i = 0; i < hit_cnt; ++i) {
            uint8_t* const hit_data2 = *reinterpret_cast<uint8_t* const*>(self + 0x1a8u);
            void* const sub_obj = *reinterpret_cast<void* const*>(
                hit_data2 + static_cast<size_t>(i) * s9d_rva::kShieldHitStride + 8u);
            if (sub_obj != nullptr) {
                const auto* vt = *reinterpret_cast<const uintptr_t* const*>(sub_obj);
                reinterpret_cast<VirtualDeleteFn>(vt[0])(sub_obj, 1u);
            }
        }
    }
    *reinterpret_cast<int32_t*>(self + 0x1b4u) = 0;
    *reinterpret_cast<int32_t*>(self + 0x1ccu) = 0;

    // 5. Stop damage sub-effects (0x010ae56f..0x010ae5af)
    const int32_t dmg_cnt = *reinterpret_cast<const int32_t*>(self + 0x16cu);
    if (dmg_cnt > 0) {
        for (int32_t i = 0; i < dmg_cnt; ++i) {
            uint8_t* const dmg_data = *reinterpret_cast<uint8_t* const*>(self + 0x160u);
            g_s9d.fn_gfx_stop_handle(
                scene_gfx,
                dmg_data + static_cast<size_t>(i) * s9d_rva::kDamageFxStride + 0x10u);
        }
    }
    *reinterpret_cast<int32_t*>(self + 0x16cu) = 0;
    *reinterpret_cast<void**>(self + 0x30u)    = nullptr;

    // 6. Guarded release of +0x148, +0x128, +0x130, +0x138 (elides null std::function calls!)
    static constexpr size_t kAuxSlots[4] = { 0x148u, 0x128u, 0x130u, 0x138u };
    for (size_t off : kAuxSlots) {
        if (*reinterpret_cast<void* const*>(self + off) != nullptr) {
            g_s9d.fn_gfx_release_handle(scene_gfx, self + off);
        } else {
            ++g_s9d.destroy_null_releases_elided;
        }
    }
    *reinterpret_cast<void**>(self + 0x140u) = nullptr;
}

} // namespace

// ============================================================================
// Verification Table Accessor
// ============================================================================
size_t get_s9d_sys3d_render_verify_table(const S9DSys3dRenderVerifyEntry** out_entries) noexcept {
    if (out_entries) {
        *out_entries = kVerifyTable;
    }
    return sizeof(kVerifyTable) / sizeof(kVerifyTable[0]);
}

// ============================================================================
// Pure Testable Core Implementations
// ============================================================================
bool s9d_eval_subtick_dedup_pure(
    const S9DSubtickDedupInput& in,
    S9DSubtickDedupState&       st,
    S9DDedupReason*             out_reason) noexcept
{
    auto emit = [&](bool allow, S9DDedupReason why) noexcept -> bool {
        if (out_reason) {
            *out_reason = why;
        }
        return allow;
    };

    st.initialized = true;

    if (!in.enabled || !in.has_game_state || !in.has_idler) {
        return emit(true, S9DDedupReason::AllowedDisabledOrMissing);
    }

    if (!in.window_active) {
        st.was_minimized = true;
    } else if (st.was_minimized) {
        st.was_minimized         = false;
        st.input_grace_until_qpc = in.now_qpc + in.grace_qpc;
        st.rendered_in_subtick   = false;
        return emit(true, S9DDedupReason::AllowedRestoreOrSysSwitch);
    }

    if (in.exiting || in.paused) {
        st.rendered_in_subtick = false;
        return emit(true, S9DDedupReason::AllowedPausedOrExiting);
    }

    // Strictly target 3D Solar-System View (viewed_sys >= 0); Galaxy View is -1.
    // Fast O(1) pass-through in Galaxy View avoids 19-float matrix compares and preserves
    // sys_changed (-1 -> >=0) grace wakeup when entering a 3D Solar System.
    if (in.viewed_sys < 0) {
        st.last_viewed_sys     = in.viewed_sys;
        st.subtick_tracked     = false;
        st.rendered_in_subtick = false;
        return emit(true, S9DDedupReason::AllowedGalaxyView);
    }

    const bool sys_changed = (!st.cam_initialized) || (in.viewed_sys != st.last_viewed_sys);
    const bool cam_changed =
        (!st.cam_initialized) ||
        s9d_float_arr_changed(in.cam_vp,  st.last_vp,  16u, 1e-3f) ||
        s9d_float_arr_changed(in.cam_pos, st.last_pos,  3u, 1e-2f);

    if (sys_changed || cam_changed) {
        const bool was_init = st.cam_initialized;
        st.cam_initialized  = true;
        st.last_viewed_sys  = in.viewed_sys;
        std::memcpy(st.last_vp,  in.cam_vp,  sizeof(st.last_vp));
        std::memcpy(st.last_pos, in.cam_pos, sizeof(st.last_pos));
        if (in.grace_qpc > 0) {
            st.input_grace_until_qpc = in.now_qpc + in.grace_qpc;
        }
        st.rendered_in_subtick = false;
        return emit(
            true,
            (!was_init || sys_changed)
                ? S9DDedupReason::AllowedRestoreOrSysSwitch
                : S9DDedupReason::AllowedCameraMoved);
    }

    if (in.user_input_active) {
        if (in.grace_qpc > 0) {
            st.input_grace_until_qpc = in.now_qpc + in.grace_qpc;
        }
        st.rendered_in_subtick = false;
        return emit(true, S9DDedupReason::AllowedUserInput);
    }

    if (in.now_qpc < st.input_grace_until_qpc) {
        return emit(true, S9DDedupReason::AllowedInputGraceWindow);
    }

    // Track unique simulation sub-tick ([CGameState + 0x08])
    if (!st.subtick_tracked || in.subtick != st.tracked_subtick) {
        st.subtick_tracked        = true;
        st.tracked_subtick        = in.subtick;
        st.entry_frame_stamp_bits = in.frame_stamp_bits;
        st.rendered_in_subtick    = !in.has_frame_stamp;
        st.last_render_qpc        = in.now_qpc;
        return emit(true, S9DDedupReason::AllowedFirstInSubtick);
    }

    // Same sub-tick: confirm whether an actual frame rendered since sub-tick entry
    if (!st.rendered_in_subtick && in.has_frame_stamp) {
        if (in.frame_stamp_bits != st.entry_frame_stamp_bits) {
            st.rendered_in_subtick = true;
            if (st.last_render_qpc == 0) {
                st.last_render_qpc = in.now_qpc;
            }
        } else {
            // Earlier poll in this sub-tick did not render (e.g. <16.6ms); keep allowing!
            st.last_render_qpc = in.now_qpc;
            return emit(true, S9DDedupReason::AllowedFirstInSubtick);
        }
    }

    // Only a new checkpoint can retry rendering after the suppression limit (default 250 ms).
    if (in.max_dedup_qpc > 0 &&
        st.last_render_qpc > 0 &&
        (in.now_qpc - st.last_render_qpc) >= in.max_dedup_qpc) {
        st.entry_frame_stamp_bits = in.frame_stamp_bits;
        st.rendered_in_subtick    = !in.has_frame_stamp;
        st.last_render_qpc        = in.now_qpc;
        return emit(true, S9DDedupReason::AllowedSafetyFloor250Ms);
    }

    return emit(false, S9DDedupReason::SuppressedDuplicateSubtick);
}

int32_t s9d_compact_timestamps_pure(
    float*  timestamps,
    int32_t count,
    float   cutoff) noexcept
{
    if (!timestamps || count <= 0) {
        return 0;
    }
    int32_t drop = 0;
    // Exact IEEE-754 match to `comiss xmm0 (cutoff), [rax]; jbe break`:
    // continues dropping iff `cutoff > timestamps[drop]` (false on <= or NaN).
    while (drop < count && (cutoff > timestamps[drop])) {
        ++drop;
    }
    if (drop <= 0) {
        return count;
    }
    const int32_t remain = count - drop;
    if (remain > 0) {
        std::memmove(timestamps, timestamps + drop, static_cast<size_t>(remain) * sizeof(float));
    }
    return remain;
}

int32_t s9d_compact_dying_trails_pure(
    uint8_t*              dying_data,
    int32_t               count,
    float                 dt_real,
    float                 fade_step_thresh,
    S9DTrailUpdateFn      fn_update,
    S9DTrailAssignFn      fn_assign,
    S9DDyingTrailMetrics* out_metrics)
{
    if (!dying_data || count <= 0 || !fn_update || !fn_assign) {
        return 0;
    }

    S9DDyingTrailMetrics m{};

    auto eval_one = [&](uint8_t* trail) -> bool {
        ++m.scanned;
        const float cur_fade  = *reinterpret_cast<const float*>(trail + 0xe0cu);
        const float next_fade = dt_real + cur_fade;
        // Exact IEEE-754 match to 0x0151c0bd: `comiss fade_step_thresh, next_fade; jae return_1`
        if (fade_step_thresh >= next_fade) {
            *reinterpret_cast<float*>(trail + 0xe0cu) = next_fade;
            *reinterpret_cast<float*>(trail + 0xe10u) =
                dt_real + *reinterpret_cast<const float*>(trail + 0xe10u);
            ++m.inline_timer_hits;
            return true;
        }
        ++m.full_updates;
        return (fn_update(trail, nullptr, dt_real) != 0u);
    };

    int32_t lo = 0;
    int32_t hi = count;
    while (lo < hi) {
        uint8_t* const lo_ptr = dying_data + static_cast<size_t>(lo) * s9d_rva::kTrailEffectStride;
        if (eval_one(lo_ptr)) {
            ++lo;
            continue;
        }

        // Element at `lo` expired (vanilla would copy `hi - 1` into `lo` immediately,
        // even if `hi - 1 == lo` or `hi - 1` also expires on this exact frame!).
        ++m.expired;
        bool replaced = false;
        while (hi - 1 > lo) {
            --hi;
            uint8_t* const hi_ptr = dying_data + static_cast<size_t>(hi) * s9d_rva::kTrailEffectStride;
            if (eval_one(hi_ptr)) {
                fn_assign(lo_ptr, hi_ptr);
                ++m.assign_copies;
                replaced = true;
                break;
            }
            // `hi` also expired: vanilla copied `hi` into `lo` (3,664 B) and immediately
            // overwrote it on the next iteration!
            ++m.expired;
            ++m.copies_saved;
        }

        if (!replaced) {
            // `lo` was the last remaining element: vanilla copied `lo` onto itself (3,664 B)!
            --hi;
            ++m.copies_saved;
            break;
        }
        ++lo;
    }

    if (out_metrics) {
        *out_metrics = m;
    }
    return hi;
}

int32_t s9d_compact_shield_hits_pure(
    void*                     hit_array_hdr,
    uint8_t*                  hit_data,
    int32_t                   count,
    bool                      force_expire_all,
    float                     dt_real,
    void*                     scene_gfx,
    void*                     ship_gfx,
    S9DShieldHitUpdateFn      fn_update,
    S9DShieldHitReleaseFn     fn_release_fx,
    S9DShieldHitMoveAssignFn  fn_move_assign,
    S9DShieldHitRemoveRangeFn fn_remove_range,
    bool*                     out_any_flag60,
    S9DShieldHitMetrics*      out_metrics)
{
    if (out_any_flag60) {
        *out_any_flag60 = false;
    }
    if (!hit_data || count <= 0 || !fn_release_fx || !fn_move_assign || !fn_remove_range) {
        return 0;
    }

    S9DShieldHitMetrics m{};
    bool any_60 = false;

    auto eval_hit = [&](uint8_t* hit) -> bool {
        ++m.scanned;
        // Matches 0x010aff4e: `cmp byte ptr [r12 + 0x60], 0; cmovne r15d, 1` BEFORE `test cl, cl`!
        if (hit[0x60u] != 0u) {
            any_60 = true;
        }
        if (force_expire_all) {
            return false;
        }
        return fn_update && (fn_update(hit, dt_real, scene_gfx, ship_gfx) != 0u);
    };

    int32_t lo = 0;
    int32_t hi = count;
    while (lo < hi) {
        uint8_t* const lo_ptr = hit_data + static_cast<size_t>(lo) * s9d_rva::kShieldHitStride;
        if (eval_hit(lo_ptr)) {
            ++lo;
            continue;
        }

        fn_release_fx(lo_ptr, scene_gfx);
        ++m.expired;

        bool replaced = false;
        while (hi - 1 > lo) {
            --hi;
            uint8_t* const hi_ptr = hit_data + static_cast<size_t>(hi) * s9d_rva::kShieldHitStride;
            if (eval_hit(hi_ptr)) {
                fn_move_assign(lo_ptr, hi_ptr);
                ++m.move_assigns;
                replaced = true;
                break;
            }
            fn_release_fx(hi_ptr, scene_gfx);
            ++m.expired;
            ++m.moves_saved;
        }

        if (!replaced) {
            --hi;
            ++m.moves_saved;
            break;
        }
        ++lo;
    }

    if (hi < count) {
        // Single batch tail shrink [hi .. count): releases any non-moved owned `+0x08`
        // pointers in dead tail slots and updates `m_nSize = hi` in 1 call!
        fn_remove_range(hit_array_hdr, hi, count);
        ++m.batch_shrinks;
    }

    if (out_any_flag60) {
        *out_any_flag60 = any_60;
    }
    if (out_metrics) {
        *out_metrics = m;
    }
    return hi;
}

// ============================================================================
// Part A Public Entry Point: `s9d_should_allow_midtick_render()`
// ============================================================================
bool s9d_should_allow_midtick_render() noexcept {
    if (!g_s9d.enabled || !g_s9d.enable_subtick_dedup || !g_s9d.exe_base) {
        return true;
    }

    ++g_s9d.midtick_polls;

    const auto* gs = *reinterpret_cast<const uint8_t* const*>(
        g_s9d.exe_base + s9d_rva::kGameStatePtr);
    const auto* idler = *reinterpret_cast<const uint8_t* const*>(
        g_s9d.exe_base + s9d_rva::kInGameIdlerPtr);
    if (gs == nullptr || idler == nullptr) {
        ++g_s9d.midtick_allowed;
        return true;
    }

    const uint32_t cur_subtick = *reinterpret_cast<const uint32_t*>(
        gs + s9d_rva::kGameStateSubTickOff);
    const int32_t viewed_sys = *reinterpret_cast<const int32_t*>(
        idler + s9d_rva::kIdlerViewedSysOff);
    const uint8_t paused  = idler[s9d_rva::kIdlerGamePausedOff];
    const uint8_t exiting = idler[s9d_rva::kIdlerExitingOff];

    // Zero-syscall fast-path in Galaxy View (viewed_sys < 0) when not restoring from minimize:
    // preserves exact s9d_eval_subtick_dedup_pure state transitions without burning QPC,
    // GetTickCount64, or 76B memcpy millions of times per second in foreground Galaxy View!
    if (viewed_sys < 0 && !g_s9d.dedup_state.was_minimized) {
        g_s9d.suppress_cache_active           = false;
        g_s9d.allow_cache_active              = false;
        g_s9d.dedup_state.initialized         = true;
        g_s9d.dedup_state.last_viewed_sys     = viewed_sys;
        g_s9d.dedup_state.subtick_tracked     = false;
        g_s9d.dedup_state.rendered_in_subtick = false;
        ++g_s9d.midtick_allowed;
        return true;
    }

    // 0.5 ms RDTSC fast-path when we ALREADY confirmed & suppressed this exact sub-tick
    if (g_s9d.suppress_cache_active &&
        viewed_sys >= 0 &&
        paused == 0u &&
        exiting == 0u &&
        cur_subtick == g_s9d.last_suppress_subtick) {
        const uint64_t tsc = __rdtsc();
        if ((tsc - g_s9d.last_suppress_tsc) < g_s9d.rdtsc_suppress_ttl) {
            ++g_s9d.midtick_rdtsc_fast_skips;
            ++g_s9d.midtick_suppressed_dup;
            return false;
        }
    }

    const auto* gfx_master = *reinterpret_cast<const uint8_t* const*>(
        idler + s9d_rva::kIdlerGfxMasterCtxOff);
    const bool     has_frame_stamp  = (gfx_master != nullptr);
    const uint64_t frame_stamp_bits = has_frame_stamp
        ? *reinterpret_cast<const uint64_t*>(gfx_master + s9d_rva::kGfxMasterLastRenderSecOff)
        : 0ULL;

    // 0.5 ms RDTSC allow-cache in Solar-System View (invalidates immediately if frame_stamp_bits
    // advances after a real frame, or if subtick/viewed_sys/paused/exiting changes!)
    if (g_s9d.allow_cache_active &&
        cur_subtick == g_s9d.last_allow_subtick &&
        viewed_sys == g_s9d.last_allow_viewed_sys &&
        paused == g_s9d.last_allow_paused &&
        exiting == g_s9d.last_allow_exiting &&
        frame_stamp_bits == g_s9d.last_allow_frame_bits) {
        const uint64_t tsc = __rdtsc();
        if ((tsc - g_s9d.last_allow_tsc) < g_s9d.rdtsc_suppress_ttl) {
            ++g_s9d.midtick_allowed;
            return true;
        }
    }

    S9DSubtickDedupInput in{};
    in.now_qpc          = s9d_qpc_now();
    in.grace_qpc        = g_s9d.grace_qpc;
    in.max_dedup_qpc    = g_s9d.max_dedup_qpc;
    in.enabled          = true;
    in.window_active    = s9d_read_window_active();
    in.has_game_state   = true;
    in.has_idler        = true;
    in.exiting          = (exiting != 0u);
    in.paused           = (paused != 0u);
    in.viewed_sys       = viewed_sys;
    in.subtick          = cur_subtick;
    in.has_frame_stamp  = has_frame_stamp;
    in.frame_stamp_bits = frame_stamp_bits;

    std::memcpy(in.cam_vp,  idler + s9d_rva::kIdlerCamVpOff,  sizeof(in.cam_vp));
    std::memcpy(in.cam_pos, idler + s9d_rva::kIdlerCamPosOff, sizeof(in.cam_pos));

    if (in.window_active && !in.exiting && !in.paused && viewed_sys >= 0) {
        in.user_input_active = s9d_check_user_input_active();
    }

    S9DDedupReason reason = S9DDedupReason::AllowedDisabledOrMissing;
    const bool allow = s9d_eval_subtick_dedup_pure(in, g_s9d.dedup_state, &reason);

    if (allow) {
        g_s9d.suppress_cache_active = false;
        // Only cache `allow` when the next poll on the same (subtick, viewed_sys, paused,
        // exiting, frame_stamp_bits) is guaranteed to remain allowed — never cache when
        // !has_frame_stamp has already latched rendered_in_subtick=true (next poll must suppress!).
        const bool can_cache_allow =
            (reason == S9DDedupReason::AllowedFirstInSubtick && has_frame_stamp && !g_s9d.dedup_state.rendered_in_subtick) ||
            (reason == S9DDedupReason::AllowedInputGraceWindow) ||
            (reason == S9DDedupReason::AllowedPausedOrExiting);
        g_s9d.allow_cache_active    = can_cache_allow;
        g_s9d.last_allow_subtick    = cur_subtick;
        g_s9d.last_allow_viewed_sys = viewed_sys;
        g_s9d.last_allow_paused     = paused;
        g_s9d.last_allow_exiting    = exiting;
        g_s9d.last_allow_frame_bits = frame_stamp_bits;
        g_s9d.last_allow_tsc        = __rdtsc();
        ++g_s9d.midtick_allowed;
        if (reason == S9DDedupReason::AllowedUserInput) {
            ++g_s9d.midtick_input_wakes;
        } else if (reason == S9DDedupReason::AllowedCameraMoved) {
            ++g_s9d.midtick_cam_wakes;
        } else if (reason == S9DDedupReason::AllowedSafetyFloor250Ms) {
            ++g_s9d.midtick_safety_floor_allows;
        }
    } else {
        g_s9d.allow_cache_active    = false;
        g_s9d.suppress_cache_active = true;
        g_s9d.last_suppress_subtick = cur_subtick;
        g_s9d.last_suppress_tsc     = __rdtsc();
        ++g_s9d.midtick_suppressed_dup;
    }

    return allow;
}

// ============================================================================
// Telemetry Snapshot & Reset Helpers
// ============================================================================
S9DSys3dRenderStats get_s9d_sys3d_render_stats() noexcept {
    S9DSys3dRenderStats st{};
    st.enabled                      = g_s9d.enabled;
    st.installed                    = g_s9d.installed;
    st.subtick_dedup_enabled        = g_s9d.enable_subtick_dedup;
    st.mgr_update_enabled           = g_s9d.enable_mgr_update;
    st.ship_gfx_enabled             = g_s9d.enable_ship_gfx;
    st.hooks_ok                     = g_s9d.hooks_ok;
    st.hooks_failed                 = g_s9d.hooks_failed;

    st.midtick_polls                = g_s9d.midtick_polls;
    st.midtick_allowed              = g_s9d.midtick_allowed;
    st.midtick_suppressed_dup       = g_s9d.midtick_suppressed_dup;
    st.midtick_rdtsc_fast_skips     = g_s9d.midtick_rdtsc_fast_skips;
    st.midtick_input_wakes          = g_s9d.midtick_input_wakes;
    st.midtick_cam_wakes            = g_s9d.midtick_cam_wakes;
    st.midtick_safety_floor_allows  = g_s9d.midtick_safety_floor_allows;

    st.mgr_frames                   = g_s9d.mgr_frames;
    st.dying_trails_scanned         = g_s9d.dying_trails_scanned;
    st.dying_trails_inline_timer    = g_s9d.dying_trails_inline_timer;
    st.dying_trails_expired         = g_s9d.dying_trails_expired;
    st.dying_trails_copies_saved    = g_s9d.dying_trails_copies_saved;
    st.timestamps_compacted         = g_s9d.timestamps_compacted;
    st.galaxy_ships_prefiltered     = g_s9d.galaxy_ships_prefiltered;
    st.active_ships_updated         = g_s9d.active_ships_updated;

    st.ship_gfx_updates             = g_s9d.ship_gfx_updates;
    st.shield_hits_scanned          = g_s9d.shield_hits_scanned;
    st.shield_hits_expired          = g_s9d.shield_hits_expired;
    st.shield_hits_moves_saved      = g_s9d.shield_hits_moves_saved;
    st.sub_fx_noop_skips            = g_s9d.sub_fx_noop_skips;
    st.transform_fast_calls         = g_s9d.transform_fast_calls;
    st.destroy_null_releases_elided = g_s9d.destroy_null_releases_elided;

    st.verify_checks                = g_s9d.verify_checks.load(std::memory_order_relaxed);
    st.verify_mismatches            = g_s9d.verify_mismatches.load(std::memory_order_relaxed);
    return st;
}

void reset_s9d_sys3d_render_stats_for_test() noexcept {
    g_s9d.midtick_polls                = 0;
    g_s9d.midtick_allowed              = 0;
    g_s9d.midtick_suppressed_dup       = 0;
    g_s9d.midtick_rdtsc_fast_skips     = 0;
    g_s9d.midtick_input_wakes          = 0;
    g_s9d.midtick_cam_wakes            = 0;
    g_s9d.midtick_safety_floor_allows  = 0;

    g_s9d.mgr_frames                   = 0;
    g_s9d.dying_trails_scanned         = 0;
    g_s9d.dying_trails_inline_timer    = 0;
    g_s9d.dying_trails_expired         = 0;
    g_s9d.dying_trails_copies_saved    = 0;
    g_s9d.timestamps_compacted         = 0;
    g_s9d.galaxy_ships_prefiltered     = 0;
    g_s9d.active_ships_updated         = 0;

    g_s9d.ship_gfx_updates             = 0;
    g_s9d.shield_hits_scanned          = 0;
    g_s9d.shield_hits_expired          = 0;
    g_s9d.shield_hits_moves_saved      = 0;
    g_s9d.sub_fx_noop_skips            = 0;
    g_s9d.transform_fast_calls         = 0;
    g_s9d.destroy_null_releases_elided = 0;

    g_s9d.verify_checks.store(0, std::memory_order_relaxed);
    g_s9d.verify_mismatches.store(0, std::memory_order_relaxed);
    g_s9d.dedup_state           = {};
    g_s9d.suppress_cache_active = false;
    g_s9d.allow_cache_active    = false;
}

// ============================================================================
// Stage 9D Lifecycle Entry Points (`init` / `shutdown` / `append_*_json`)
// ============================================================================
OptModuleResult init_s9d_sys3d_render(const MtContext& ctx) {
    OptModuleResult out{};
    out.name = "s9d_sys3d_render";

    g_s9d.enabled              = false;
    g_s9d.installed            = false;
    g_s9d.enable_subtick_dedup = false;
    g_s9d.enable_mgr_update    = false;
    g_s9d.enable_ship_gfx      = false;
    g_s9d.hooks_ok             = 0;
    g_s9d.hooks_failed         = 0;
    reset_s9d_sys3d_render_stats_for_test();

    const bool mod_on = mts_env_bool(L"MTS_OPT_S9D_SYS3D_RENDER", true);
    if (!mod_on) {
        std::snprintf(out.summary, sizeof(out.summary), "disabled (MTS_OPT_S9D_SYS3D_RENDER=0)");
        return out;
    }

    g_s9d.exe_base             = ctx.exe_base;
    g_s9d.log_fn               = ctx.log_fn;
    g_s9d.enabled              = true;
    g_s9d.enable_subtick_dedup = mts_env_bool(L"MTS_OPT_S9D_SUBTICK_DEDUP", false);
    g_s9d.enable_mgr_update    = mts_env_bool(L"MTS_OPT_S9D_MGR_UPDATE",    true);
    g_publish_poses = mts_env_bool(L"MTS_RENDER_GPU_MIRROR", false);
    g_s9d.enable_ship_gfx      = mts_env_bool(L"MTS_OPT_S9D_SHIP_GFX",      true);

    int verify_cfg = mts_env_int(L"MTS_S9D_SYS3D_VERIFY", -1);
    if (verify_cfg < 0) {
        verify_cfg = mts_env_int(L"MTS_S9_COMBAT_VERIFY", 0);
    }
    g_s9d.verify_stride = (verify_cfg > 0) ? static_cast<uint32_t>(verify_cfg) : 0u;

    // Respect Issue #11 low-memory helper pool cap law (0 background threads spawned by S9D)
    (void)mts_cap_helper_pool_threads(1u);

    g_s9d.grace_ms = mts_env_int(L"MTS_S9D_INPUT_GRACE_MS", 250);
    if (g_s9d.grace_ms < 0)    g_s9d.grace_ms = 0;
    if (g_s9d.grace_ms > 2000) g_s9d.grace_ms = 2000;

    g_s9d.max_dedup_ms = mts_env_int(L"MTS_S9D_MAX_DEDUP_MS", 250);
    if (g_s9d.max_dedup_ms < 50)   g_s9d.max_dedup_ms = 50;
    if (g_s9d.max_dedup_ms > 2000) g_s9d.max_dedup_ms = 2000;

    LARGE_INTEGER freq{};
    QueryPerformanceFrequency(&freq);
    g_s9d.qpc_freq      = (freq.QuadPart > 0) ? freq.QuadPart : 10000000LL;
    g_s9d.grace_qpc     = (g_s9d.qpc_freq * g_s9d.grace_ms) / 1000LL;
    g_s9d.max_dedup_qpc = (g_s9d.qpc_freq * g_s9d.max_dedup_ms) / 1000LL;

    // Calibrate ~0.5 ms RDTSC TTL conservatively (~1.5M cycles @ 3 GHz)
    g_s9d.rdtsc_suppress_ttl = 1500000ULL;

    if (ctx.exe_base == 0u) {
        out.enabled   = true;
        out.installed = g_s9d.enable_subtick_dedup;
        std::snprintf(
            out.summary,
            sizeof(out.summary),
            "dedup=%d (no exe_base for binary detours)",
            g_s9d.enable_subtick_dedup ? 1 : 0);
        return out;
    }

    // Bind internal Stellaris v4.6.2 helpers
    const uintptr_t base = ctx.exe_base;
    g_s9d.fn_ship_gfx_ctor         = reinterpret_cast<ShipGraphicsCtorFn>(base + s9d_rva::kShipGraphicsCtor);
    g_s9d.fn_ship_gfx_field_dtor   = reinterpret_cast<ShipGraphicsFieldDtorFn>(base + s9d_rva::kShipGraphicsFieldDtor);
    g_s9d.fn_trail_ctor            = reinterpret_cast<TrailEffectCtorFn>(base + s9d_rva::kTrailEffectCtor);
    g_s9d.fn_trail_assign          = reinterpret_cast<S9DTrailAssignFn>(base + s9d_rva::kTrailEffectAssign);
    g_s9d.fn_trail_update          = reinterpret_cast<S9DTrailUpdateFn>(base + s9d_rva::kTrailEffectUpdate);
    g_s9d.fn_mgr_insert_ship_gfx   = reinterpret_cast<MgrInsertShipGfxAtFn>(base + s9d_rva::kMgrInsertShipGfxAt);
    g_s9d.fn_mgr_insert_trail      = reinterpret_cast<MgrInsertTrailAtFn>(base + s9d_rva::kMgrInsertTrailAt);
    g_s9d.fn_mgr_remove_ship_gfx   = reinterpret_cast<MgrRemoveShipGraphicsAtFn>(base + s9d_rva::kMgrRemoveShipGraphicsAt);
    g_s9d.fn_mgr_should_show_ship  = reinterpret_cast<MgrShouldShowShipInSysFn>(base + s9d_rva::kMgrShouldShowShipInSys);
    g_s9d.fn_mgr_update_fleet_fx   = reinterpret_cast<MgrUpdateFleetEffectsFn>(base + s9d_rva::kMgrUpdateFleetEffects);

    g_s9d.fn_shield_hit_update     = reinterpret_cast<S9DShieldHitUpdateFn>(base + s9d_rva::kShieldHitUpdateFx);
    g_s9d.fn_shield_hit_release    = reinterpret_cast<S9DShieldHitReleaseFn>(base + s9d_rva::kShieldHitReleaseFx);
    g_s9d.fn_shield_hit_move       = reinterpret_cast<S9DShieldHitMoveAssignFn>(base + s9d_rva::kShieldHitMoveAssign);
    g_s9d.fn_shield_hit_rem_range  = reinterpret_cast<S9DShieldHitRemoveRangeFn>(base + s9d_rva::kShieldHitRemoveRange);

    g_s9d.fn_sync_override         = reinterpret_cast<ShipGraphicsSyncOverrideFn>(base + s9d_rva::kShipGraphicsSyncOverride);
    g_s9d.fn_order_special         = reinterpret_cast<ShipGraphicsOrderSpecialFn>(base + s9d_rva::kShipGraphicsOrderSpecial);
    g_s9d.fn_apply_shader          = reinterpret_cast<ShipGraphicsApplyShaderFn>(base + s9d_rva::kShipGraphicsApplyShader);
    g_s9d.fn_death_kinematic       = reinterpret_cast<ShipGraphicsDeathKinFn>(base + s9d_rva::kShipGraphicsDeathKinematic);
    g_s9d.fn_update_jump_fx        = reinterpret_cast<ShipGraphicsSubFxFn>(base + s9d_rva::kShipGraphicsUpdateJumpFx);
    g_s9d.fn_update_dmg_fx         = reinterpret_cast<ShipGraphicsUpdateDmgFxFn>(base + s9d_rva::kShipGraphicsUpdateDmgFx);
    g_s9d.fn_update_mia_fx         = reinterpret_cast<ShipGraphicsSubFxFn>(base + s9d_rva::kShipGraphicsUpdateMiaFx);
    g_s9d.fn_update_aura_fx        = reinterpret_cast<ShipGraphicsSubFxFn>(base + s9d_rva::kShipGraphicsUpdateAuraFx);
    g_s9d.fn_start_death_fade      = reinterpret_cast<ShipGraphicsStartFadeFn>(base + s9d_rva::kShipGraphicsStartDeathFade);
    g_s9d.fn_ship_should_render    = reinterpret_cast<ShipShouldRenderInSysFn>(base + s9d_rva::kShipShouldRenderInSys);

    g_s9d.fn_ensure_entities       = reinterpret_cast<ShipGraphicsEnsureEntFn>(base + s9d_rva::kShipGraphicsEnsureEntities);
    g_s9d.fn_update_pose           = reinterpret_cast<ShipGraphicsUpdatePoseFn>(base + s9d_rva::kShipGraphicsUpdatePose);
    g_s9d.fn_calc_hull_ratio       = reinterpret_cast<CalcHullRatioFixedFn>(base + s9d_rva::kCalcHullRatioFixed);
    g_s9d.fn_get_ship_color_src    = reinterpret_cast<GetShipColorSourceFn>(base + s9d_rva::kGetShipColorSource);
    g_s9d.fn_copy_color_uniforms   = reinterpret_cast<CopyShipColorUniformsFn>(base + s9d_rva::kCopyShipColorUniforms);
    g_s9d.fn_destroy_meshes        = reinterpret_cast<ShipGraphicsDestroyMeshFn>(base + s9d_rva::kShipGraphicsDestroyMeshes);
    g_s9d.fn_gfx_release_handle    = reinterpret_cast<GfxEffectHandleFn>(base + s9d_rva::kGfxReleaseEffectHandle);
    g_s9d.fn_gfx_stop_handle       = reinterpret_cast<GfxEffectHandleFn>(base + s9d_rva::kGfxStopEffectHandle);
    g_s9d.fn_carray_u32_rem_range  = reinterpret_cast<CArrayU32RemoveRangeFn>(base + s9d_rva::kCArrayU32RemoveRange);
    g_s9d.fn_get_observer_country  = reinterpret_cast<GetObserverCountryFn>(base + s9d_rva::kGetObserverOrLocalCountry);

    g_s9d.fn_sec_get_ship_sec      = s9d_is_va_committed(base + s9d_rva::kSectionGetShipSection, 16u, true)
        ? reinterpret_cast<SectionGetShipSectionFn>(base + s9d_rva::kSectionGetShipSection) : nullptr;
    g_s9d.fn_ship_sec_get_weap     = s9d_is_va_committed(base + s9d_rva::kShipSectionGetWeapon, 16u, true)
        ? reinterpret_cast<ShipSectionGetWeaponFn>(base + s9d_rva::kShipSectionGetWeapon) : nullptr;
    g_s9d.fn_weap_resolve_target   = s9d_is_va_committed(base + s9d_rva::kWeaponResolveTarget, 16u, true)
        ? reinterpret_cast<WeaponResolveTargetFn>(base + s9d_rva::kWeaponResolveTarget) : nullptr;
    g_s9d.fn_ship_get_gfx_culture  = s9d_is_va_committed(base + s9d_rva::kShipGetGfxCulture, 16u, true)
        ? reinterpret_cast<ShipGetGfxCultureFn>(base + s9d_rva::kShipGetGfxCulture) : nullptr;
    g_s9d.fn_weap_get_proj_gfx     = s9d_is_va_committed(base + s9d_rva::kWeapGetProjGfx, 16u, true)
        ? reinterpret_cast<WeapGetProjGfxFn>(base + s9d_rva::kWeapGetProjGfx) : nullptr;
    g_s9d.fn_ship_is_tractored     = s9d_is_va_committed(base + s9d_rva::kShipIsTractored, 16u, true)
        ? reinterpret_cast<ShipIsTractoredFn>(base + s9d_rva::kShipIsTractored) : nullptr;
    g_s9d.fn_aura_get_template     = s9d_is_va_committed(base + s9d_rva::kAuraGetTemplate, 16u, true)
        ? reinterpret_cast<AuraGetTemplateFn>(base + s9d_rva::kAuraGetTemplate) : nullptr;
    g_s9d.fn_update_sec_turrets    = s9d_is_va_committed(base + s9d_rva::kUpdateSectionTurrets, 16u, true)
        ? reinterpret_cast<UpdateSectionTurretsFn>(base + s9d_rva::kUpdateSectionTurrets) : nullptr;
    g_s9d.fn_mat4_mul_inplace      = s9d_is_va_committed(base + s9d_rva::kMat4MulInPlace, 16u, true)
        ? reinterpret_cast<Mat4MulInPlaceFn>(base + s9d_rva::kMat4MulInPlace) : nullptr;
    g_s9d.fn_extract_max_scale     = s9d_is_va_committed(base + s9d_rva::kExtractMatrixMaxScale, 16u, true)
        ? reinterpret_cast<ExtractMatrixMaxScaleFn>(base + s9d_rva::kExtractMatrixMaxScale) : nullptr;
    g_s9d.fn_mesh_get_model_loc_mat = s9d_is_va_committed(base + s9d_rva::kMeshGetModelLocatorMat, 16u, true)
        ? reinterpret_cast<MeshGetSubMatFn>(base + s9d_rva::kMeshGetModelLocatorMat) : nullptr;
    g_s9d.fn_mesh_get_bone_mat     = s9d_is_va_committed(base + s9d_rva::kMeshGetBoneWorldMat, 16u, true)
        ? reinterpret_cast<MeshGetSubMatFn>(base + s9d_rva::kMeshGetBoneWorldMat) : nullptr;
    g_s9d.fn_particle_set_scale    = s9d_is_va_committed(base + s9d_rva::kParticleSysSetScale, 16u, true)
        ? reinterpret_cast<ParticleSysSetScaleFn>(base + s9d_rva::kParticleSysSetScale) : nullptr;
    if (g_s9d.fn_beam_mgr_add == nullptr && s9d_is_va_committed(base + s9d_rva::kBeamMgrAddBeam, 16u, true)) {
        g_s9d.fn_beam_mgr_add = reinterpret_cast<S9dBeamMgrAddFn>(base + s9d_rva::kBeamMgrAddBeam);
    }
    g_s9d.has_parallel_block_byte  = s9d_is_va_committed(base + s9d_rva::kInParallelBlockByte, 1u, false);
    g_s9d.has_visual_prng_global   = s9d_is_va_committed(base + s9d_rva::kVisualPrngSeedGlobal, 16u, false);

    g_s9d.va_fn_ret_true           = base + s9d_rva::kFnRetTrue;
    g_s9d.va_fn_ret_false          = base + s9d_rva::kFnRetFalse;
    g_s9d.va_fn_ship_get_coord     = base + s9d_rva::kFnShipGetCoordVt1;
    g_s9d.va_fn_ship_is_in_sys     = base + s9d_rva::kFnShipIsInSystemVt70;
    g_s9d.va_vtable_ship_gfx       = base + s9d_rva::kVtableShipGraphics;

    // Default fallback pointers before hook installation (in case a sub-toggle is off)
    g_s9d.orig_mgr_update          = reinterpret_cast<ShipGraphicsMgrUpdateFn>(base + s9d_rva::kShipGraphicsMgrUpdate);
    g_s9d.orig_ship_gfx_update     = reinterpret_cast<ShipGraphicsUpdateFn>(base + s9d_rva::kShipGraphicsUpdate);
    g_s9d.orig_ship_gfx_transform  = reinterpret_cast<ShipGraphicsTransformFn>(base + s9d_rva::kShipGraphicsTransform);
    g_s9d.orig_ship_gfx_destroy    = reinterpret_cast<ShipGraphicsDestroyFn>(base + s9d_rva::kShipGraphicsDestroy);

    uint32_t ok   = 0;
    uint32_t fail = 0;
    const HookTxMark tx = mts_hook_tx_begin();

    if (g_s9d.enable_ship_gfx) {
        if (mts_install_detour(
                "S9D2_ShipGraphicsUpdate",
                ctx.exe_base + s9d_rva::kShipGraphicsUpdate,
                reinterpret_cast<void*>(&hk_ShipGraphicsUpdate),
                reinterpret_cast<void**>(&g_s9d.orig_ship_gfx_update),
                kSigShipGraphicsUpdate,
                sizeof(kSigShipGraphicsUpdate))) {
            ++ok;
        } else {
            g_s9d.enable_ship_gfx = false;
            ++fail;
        }

        if (g_s9d.enable_ship_gfx) {
            if (mts_install_detour(
                    "S9D3_ShipGraphicsTransform",
                    ctx.exe_base + s9d_rva::kShipGraphicsTransform,
                    reinterpret_cast<void*>(&hk_ShipGraphicsTransform),
                    reinterpret_cast<void**>(&g_s9d.orig_ship_gfx_transform),
                    kSigShipGraphicsTransform,
                    sizeof(kSigShipGraphicsTransform))) {
                ++ok;
            } else {
                g_s9d.enable_ship_gfx = false;
                ++fail;
            }
        }

        if (g_s9d.enable_ship_gfx) {
            if (mts_install_detour(
                    "S9D4_ShipGraphicsDestroy",
                    ctx.exe_base + s9d_rva::kShipGraphicsDestroy,
                    reinterpret_cast<void*>(&hk_ShipGraphicsDestroy),
                    reinterpret_cast<void**>(&g_s9d.orig_ship_gfx_destroy),
                    kSigShipGraphicsDestroy,
                    sizeof(kSigShipGraphicsDestroy))) {
                ++ok;
            } else {
                ++fail;
            }
        }
    }

    if (g_s9d.enable_mgr_update) {
        if (mts_install_detour(
                "S9D1_ShipGraphicsMgrUpdate",
                ctx.exe_base + s9d_rva::kShipGraphicsMgrUpdate,
                reinterpret_cast<void*>(&hk_ShipGraphicsMgrUpdate),
                reinterpret_cast<void**>(&g_s9d.orig_mgr_update),
                kSigShipGraphicsMgrUpdate,
                sizeof(kSigShipGraphicsMgrUpdate))) {
            ++ok;
        } else {
            g_s9d.enable_mgr_update = false;
            ++fail;
        }
    }

    if (fail > 0u) {
        mts_hook_tx_rollback(tx);
        g_s9d.orig_mgr_update         = reinterpret_cast<ShipGraphicsMgrUpdateFn>(base + s9d_rva::kShipGraphicsMgrUpdate);
        g_s9d.orig_ship_gfx_update    = reinterpret_cast<ShipGraphicsUpdateFn>(base + s9d_rva::kShipGraphicsUpdate);
        g_s9d.orig_ship_gfx_transform = reinterpret_cast<ShipGraphicsTransformFn>(base + s9d_rva::kShipGraphicsTransform);
        g_s9d.orig_ship_gfx_destroy   = reinterpret_cast<ShipGraphicsDestroyFn>(base + s9d_rva::kShipGraphicsDestroy);
        g_s9d.enable_subtick_dedup    = false;
        g_s9d.enable_mgr_update       = false;
        g_s9d.enable_ship_gfx         = false;
        ok                            = 0u;
    }

    g_s9d.hooks_ok     = ok;
    g_s9d.hooks_failed = fail;
    g_s9d.installed    = (fail == 0u) && ((ok > 0u) || g_s9d.enable_subtick_dedup);

    out.enabled      = true;
    out.installed    = g_s9d.installed;
    out.hooks_ok     = ok;
    out.hooks_failed = fail;
    std::snprintf(
        out.summary,
        sizeof(out.summary),
        "hooks=%u/%u dedup=%d(grace=%dms,floor=%dms) mgr=%d shipgfx=%d",
        ok,
        ok + fail,
        g_s9d.enable_subtick_dedup ? 1 : 0,
        g_s9d.grace_ms,
        g_s9d.max_dedup_ms,
        g_s9d.enable_mgr_update ? 1 : 0,
        g_s9d.enable_ship_gfx ? 1 : 0);
    return out;
}

void shutdown_s9d_sys3d_render(bool process_terminating) {
    if (g_s9d.log_fn && g_s9d_par.late_considered) {
        const auto& p = g_s9d_par;
        g_s9d.log_fn("RV2 LATE_POSE considered=%llu ready=%llu fallback=%llu checked_roots=%llu reference_emitters=%llu",
            p.late_considered, p.late_ready_count, p.late_fallback, p.late_verified_roots, p.late_ref_emitters);
    }
    if (g_s9d.log_fn && g_s9d_par.par_frames > 0u) {
        const double inv_f_ms = (g_s9d.qpc_freq > 0LL)
            ? (1000.0 / (static_cast<double>(g_s9d.qpc_freq) * static_cast<double>(g_s9d_par.par_frames)))
            : 0.0;
        g_s9d.log_fn(
            "S9D SHIP_PAR SHUTDOWN frames=%llu par_ships=%llu hull_par_ships=%llu ser_ships=%llu mid_ships=%llu beams_merged=%llu "
            "pre_avg=%.3fms par_avg=%.3fms mid_avg=%.3fms post_avg=%.3fms "
            "rej(rm=%llu fl=%llu hit=%llu dmg=%llu aura=%llu trc=%llu anm=%llu tur=%llu tur_dir=%llu tur_dom=%llu pw=%llu)",
            static_cast<unsigned long long>(g_s9d_par.par_frames),
            static_cast<unsigned long long>(g_s9d_par.par_ships_eligible),
            static_cast<unsigned long long>(g_s9d_par.par_ships_hull_only),
            static_cast<unsigned long long>(g_s9d_par.par_ships_serial),
            static_cast<unsigned long long>(g_s9d_par.par_ships_mid_serial),
            static_cast<unsigned long long>(g_s9d_par.par_beams_merged),
            static_cast<double>(g_s9d_par.pre_pass_qpc_sum) * inv_f_ms,
            static_cast<double>(g_s9d_par.par_pass_qpc_sum) * inv_f_ms,
            static_cast<double>(g_s9d_par.mid_pass_qpc_sum) * inv_f_ms,
            static_cast<double>(g_s9d_par.post_pass_qpc_sum) * inv_f_ms,
            static_cast<unsigned long long>(g_s9d_par.rej_remove_or_tail),
            static_cast<unsigned long long>(g_s9d_par.rej_fleet_or_cloak),
            static_cast<unsigned long long>(g_s9d_par.rej_hit),
            static_cast<unsigned long long>(g_s9d_par.rej_dmg),
            static_cast<unsigned long long>(g_s9d_par.rej_aura),
            static_cast<unsigned long long>(g_s9d_par.rej_tractor_or_fx),
            static_cast<unsigned long long>(g_s9d_par.rej_anim),
            static_cast<unsigned long long>(g_s9d_par.rej_turret),
            static_cast<unsigned long long>(g_s9d_par.rej_turret_direct),
            static_cast<unsigned long long>(g_s9d_par.rej_turret_domino),
            static_cast<unsigned long long>(g_s9d_par.rej_prewarm));
    }
    if (g_s9d.log_fn && !g_s9d_par.logged_shutdown &&
        (g_s9d_par.verify_frames > 0u || g_s9d_par.cfg.verify_stride > 0u)) {
        g_s9d_par.logged_shutdown = true;
        g_s9d.log_fn(
            "RV2 SHIP_PAR_VERIFY frames=%llu ships=%llu mismatches=%llu",
            static_cast<unsigned long long>(g_s9d_par.verify_frames),
            static_cast<unsigned long long>(g_s9d_par.verify_ships),
            static_cast<unsigned long long>(g_s9d_par.verify_mismatches));
    }
    g_s9d_par.pool.shutdown(process_terminating);
    g_s9d_par.cfg.enable = false;
    g_publish_poses = false;
    if (!process_terminating) g_pose_publisher.close();
    g_s9d.enabled               = false;
    g_s9d.installed             = false;
    g_s9d.enable_subtick_dedup  = false;
    g_s9d.enable_mgr_update     = false;
    g_s9d.enable_ship_gfx       = false;
    g_s9d.suppress_cache_active = false;
    g_s9d.frame_ctx             = {};
}

void append_s9d_sys3d_render_json(char* buf, size_t buf_cap, size_t* pos) {
    if (!buf || !pos || *pos + 1 >= buf_cap) {
        return;
    }
    if (!g_s9d.enabled) {
        mts_json_appendf(buf, buf_cap, pos, "{\"enabled\": false}");
        return;
    }

    const S9DSys3dRenderStats st = get_s9d_sys3d_render_stats();
    mts_json_appendf(
        buf,
        buf_cap,
        pos,
        "{"
        "\"enabled\": true, "
        "\"installed\": %s, "
        "\"hooks_ok\": %u, "
        "\"hooks_failed\": %u, "
        "\"subtick_dedup_enabled\": %s, "
        "\"mgr_update_enabled\": %s, "
        "\"ship_gfx_enabled\": %s, "
        "\"grace_ms\": %d, "
        "\"max_dedup_ms\": %d, "
        "\"midtick_polls\": %llu, "
        "\"midtick_allowed\": %llu, "
        "\"midtick_suppressed_dup\": %llu, "
        "\"midtick_rdtsc_fast_skips\": %llu, "
        "\"midtick_input_wakes\": %llu, "
        "\"midtick_cam_wakes\": %llu, "
        "\"midtick_safety_floor_allows\": %llu, "
        "\"mgr_frames\": %llu, "
        "\"dying_trails_scanned\": %llu, "
        "\"dying_trails_inline_timer\": %llu, "
        "\"dying_trails_expired\": %llu, "
        "\"dying_trails_copies_saved\": %llu, "
        "\"timestamps_compacted\": %llu, "
        "\"galaxy_ships_prefiltered\": %llu, "
        "\"active_ships_updated\": %llu, "
        "\"ship_gfx_updates\": %llu, "
        "\"shield_hits_scanned\": %llu, "
        "\"shield_hits_expired\": %llu, "
        "\"shield_hits_moves_saved\": %llu, "
        "\"sub_fx_noop_skips\": %llu, "
        "\"transform_fast_calls\": %llu, "
        "\"destroy_null_releases_elided\": %llu, "
        "\"verify_checks\": %llu, "
        "\"verify_mismatches\": %llu"
        "}",
        st.installed ? "true" : "false",
        st.hooks_ok,
        st.hooks_failed,
        st.subtick_dedup_enabled ? "true" : "false",
        st.mgr_update_enabled ? "true" : "false",
        st.ship_gfx_enabled ? "true" : "false",
        g_s9d.grace_ms,
        g_s9d.max_dedup_ms,
        static_cast<unsigned long long>(st.midtick_polls),
        static_cast<unsigned long long>(st.midtick_allowed),
        static_cast<unsigned long long>(st.midtick_suppressed_dup),
        static_cast<unsigned long long>(st.midtick_rdtsc_fast_skips),
        static_cast<unsigned long long>(st.midtick_input_wakes),
        static_cast<unsigned long long>(st.midtick_cam_wakes),
        static_cast<unsigned long long>(st.midtick_safety_floor_allows),
        static_cast<unsigned long long>(st.mgr_frames),
        static_cast<unsigned long long>(st.dying_trails_scanned),
        static_cast<unsigned long long>(st.dying_trails_inline_timer),
        static_cast<unsigned long long>(st.dying_trails_expired),
        static_cast<unsigned long long>(st.dying_trails_copies_saved),
        static_cast<unsigned long long>(st.timestamps_compacted),
        static_cast<unsigned long long>(st.galaxy_ships_prefiltered),
        static_cast<unsigned long long>(st.active_ships_updated),
        static_cast<unsigned long long>(st.ship_gfx_updates),
        static_cast<unsigned long long>(st.shield_hits_scanned),
        static_cast<unsigned long long>(st.shield_hits_expired),
        static_cast<unsigned long long>(st.shield_hits_moves_saved),
        static_cast<unsigned long long>(st.sub_fx_noop_skips),
        static_cast<unsigned long long>(st.transform_fast_calls),
        static_cast<unsigned long long>(st.destroy_null_releases_elided),
        static_cast<unsigned long long>(st.verify_checks),
        static_cast<unsigned long long>(st.verify_mismatches));
}

bool s9d_is_window_active() noexcept {
    return s9d_read_window_active();
}

bool dispatch_s9d_upload(int32_t count, void (*fn)(void*, int32_t, int32_t) noexcept, void* ctx) noexcept {
    if (!g_s9d_par.cfg.enable || !g_s9d_par.pool.is_ready() || g_s9d.frame_ctx.active || !fn || count <= 0)
        return false;
    g_s9d_par.pool.dispatch_two_stage(count, fn, nullptr, ctx);
    return true;
}

void set_s9d_rv2_scene_hooks(const S9dRv2SceneHooks* hooks) noexcept {
    if (hooks != nullptr) {
        g_rv2_hooks = *hooks;
    } else {
        g_rv2_hooks = S9dRv2SceneHooks{};
    }
}

void set_s9d_rv2_pipeline_skip_cb(S9dRv2PipelineSkipFn cb) noexcept {
    g_rv2_pipeline_skip_cb = cb;
}

void set_s9d_rv2_pipeline_dt_filter_cb(S9dRv2PipelineDtFilterFn cb) noexcept {
    g_rv2_pipeline_dt_filter_cb = cb;
}

void set_s9d_ship_par_config(const S9dShipParConfig& cfg, bool start_workers_immediately) noexcept {
    g_s9d_par.cfg             = cfg;
    g_s9d_par.logged_shutdown = false;
    if (cfg.enable) {
        if (start_workers_immediately) {
            g_s9d_par.pool.ensure_configured(cfg);
        }
    } else {
        g_s9d_par.pool.shutdown(false);
    }
}

S9dShipParStats get_s9d_ship_par_stats() noexcept {
    S9dShipParStats st{};
    st.enabled             = g_s9d_par.cfg.enable;
    st.pool_initialized    = g_s9d_par.pool.is_ready();
    st.total_threads       = g_s9d_par.pool.is_ready()
        ? g_s9d_par.pool.total_threads()
        : g_s9d_par.pool.planned_threads(g_s9d_par.cfg);
    st.par_frames          = g_s9d_par.par_frames;
    st.par_ships_eligible  = g_s9d_par.par_ships_eligible;
    st.par_ships_hull_only = g_s9d_par.par_ships_hull_only;
    st.par_ships_serial    = g_s9d_par.par_ships_serial;
    st.par_beams_buffered  = g_s9d_par.par_beams_buffered.load(std::memory_order_relaxed);
    st.par_beams_merged    = g_s9d_par.par_beams_merged;
    st.verify_frames       = g_s9d_par.verify_frames;
    st.verify_ships        = g_s9d_par.verify_ships;
    st.verify_mismatches   = g_s9d_par.verify_mismatches;
    st.pre_pass_qpc_sum    = g_s9d_par.pre_pass_qpc_sum;
    st.par_pass_qpc_sum    = g_s9d_par.par_pass_qpc_sum;
    st.post_pass_qpc_sum   = g_s9d_par.post_pass_qpc_sum;
    st.rej_turret_direct   = g_s9d_par.rej_turret_direct;
    st.rej_turret_domino   = g_s9d_par.rej_turret_domino;
    return st;
}

void reset_s9d_ship_par_stats_for_test() noexcept {
    g_s9d_par.par_frames           = 0u;
    g_s9d_par.par_ships_eligible   = 0u;
    g_s9d_par.par_ships_hull_only  = 0u;
    g_s9d_par.par_ships_serial     = 0u;
    g_s9d_par.par_ships_mid_serial = 0u;
    g_s9d_par.par_beams_buffered.store(0u, std::memory_order_relaxed);
    g_s9d_par.par_beams_merged     = 0u;
    g_s9d_par.verify_frames        = 0u;
    g_s9d_par.verify_ships         = 0u;
    g_s9d_par.verify_mismatches    = 0u;
    g_s9d_par.pre_pass_qpc_sum     = 0;
    g_s9d_par.par_pass_qpc_sum     = 0;
    g_s9d_par.mid_pass_qpc_sum     = 0;
    g_s9d_par.post_pass_qpc_sum    = 0;
    g_s9d_par.rej_remove_or_tail   = 0u;
    g_s9d_par.rej_fleet_or_cloak   = 0u;
    g_s9d_par.rej_hit              = 0u;
    g_s9d_par.rej_dmg              = 0u;
    g_s9d_par.rej_aura             = 0u;
    g_s9d_par.rej_tractor_or_fx    = 0u;
    g_s9d_par.rej_anim             = 0u;
    g_s9d_par.rej_turret           = 0u;
    g_s9d_par.rej_turret_direct    = 0u;
    g_s9d_par.rej_turret_domino    = 0u;
    g_s9d_par.rej_prewarm          = 0u;
    g_s9d_par.last_beam_arr        = nullptr;
    g_s9d_par.logged_shutdown      = false;
}

void set_s9d_beam_add_trampoline(S9dBeamMgrAddFn orig_fn) noexcept {
    if (orig_fn != nullptr) {
        g_s9d.fn_beam_mgr_add = orig_fn;
    } else if (g_s9d.exe_base != 0u && s9d_is_va_committed(g_s9d.exe_base + s9d_rva::kBeamMgrAddBeam, 16u, true)) {
        g_s9d.fn_beam_mgr_add = reinterpret_cast<S9dBeamMgrAddFn>(g_s9d.exe_base + s9d_rva::kBeamMgrAddBeam);
    } else {
        g_s9d.fn_beam_mgr_add = nullptr;
    }
}

bool s9d_try_buffer_parallel_beam(void* arr_rcx, int32_t idx_edx, const void* beam72_r8) noexcept {
    const int32_t sidx = t_s9d_par_ctx.beam_buf_idx;
    if (sidx < 0 || !arr_rcx || !beam72_r8) {
        if (arr_rcx) {
            g_s9d_par.last_beam_arr = arr_rcx;
            if (g_s9d_par.serial_beam_tap_active && beam72_r8) {
                if (g_s9d_par.serial_tap_orig_arr == nullptr) {
                    g_s9d_par.serial_tap_orig_arr = arr_rcx;
                    const auto bav_tap = V462BeamArrayView::from_const_raw(arr_rcx);
                    const int32_t orig_cnt = bav_tap.count();
                    g_s9d_par.serial_tap_orig_cnt = orig_cnt;
                    const uint8_t* const bdata = bav_tap.items();
                    if (orig_cnt > 0 && bdata != nullptr) {
                        const uint8_t* const b0 = bdata + v462_s9d::SBeamRenderInstanceLayout::kPayload0Offset.bytes();
                        g_s9d_par.serial_tap_orig_bytes.assign(
                            b0, b0 + static_cast<size_t>(orig_cnt) * v462_s9d::SBeamRenderInstanceLayout::kKnownExactSize);
                    } else {
                        g_s9d_par.serial_tap_orig_bytes.clear();
                    }
                }
                S9dBeamRecord rec{};
                rec.arr_rcx = arr_rcx;
                rec.idx_edx = idx_edx;
                std::memcpy(rec.bytes, beam72_r8, sizeof(rec.bytes));
                g_s9d_par.serial_tapped_ship_beams.push_back(rec);
            }
        }
        return false;
    }
    const size_t si = static_cast<size_t>(sidx);
    if (si >= g_s9d_par.per_ship_beams.size()) {
        return false;
    }
    S9dBeamRecord rec{};
    rec.arr_rcx = arr_rcx;
    rec.idx_edx = idx_edx;
    std::memcpy(rec.bytes, beam72_r8, sizeof(rec.bytes));
    g_s9d_par.per_ship_beams[si].push_back(rec);
    g_s9d_par.par_beams_buffered.fetch_add(1u, std::memory_order_relaxed);
    return true;
}

bool s9d_try_get_old_ship_target_hit_pos(const void* tgt_sg, float* out_pos3, const void* hit_loc) noexcept {
    const int32_t ord_idx = (t_s9d_par_ctx.par_ship_idx >= 0)
        ? t_s9d_par_ctx.par_ship_idx
        : t_s9d_par_ctx.order_ship_idx;
    if (ord_idx < 0 || !tgt_sg || !out_pos3 || !g_s9d_par.cur_ships_base || g_s9d_par.cur_ships_cnt <= 0) {
        return false;
    }
    const uintptr_t base_va = reinterpret_cast<uintptr_t>(g_s9d_par.cur_ships_base);
    const uintptr_t tgt_va  = reinterpret_cast<uintptr_t>(tgt_sg);
    if (tgt_va < base_va) return false;
    const size_t diff = static_cast<size_t>(tgt_va - base_va);
    if (diff >= static_cast<size_t>(g_s9d_par.cur_ships_cnt) * s9d_rva::kShipGraphicsStride ||
        (diff % s9d_rva::kShipGraphicsStride) != 0u) {
        return false;
    }
    const int32_t owner_idx = static_cast<int32_t>(diff / s9d_rva::kShipGraphicsStride);
    const size_t so = static_cast<size_t>(owner_idx);
    if (owner_idx <= ord_idx ||
        so >= g_s9d_par.stage_a_hull_u8.size() ||
        (g_s9d_par.stage_a_hull_u8[so] == 0u &&
         (so >= g_s9d_par.mid_serial_done.size() || g_s9d_par.mid_serial_done[so] == 0u))) {
        return false;
    }
    // Audited 0x010b117b..0x010b128b: when hit_loc has no hit entity ([hit_loc + 0x00] == nullptr)
    // or loc_type == 0 ([hit_loc + 0x0c] == 0), CShipGraphics::vt[1] falls back directly to
    // reading CShipGraphics::m_vPos ([tgt_sg + 0x118..0x123]) without calling 0x010caca0!
    // Return pre-Stage-A m_vPos_OLD for owner_idx > ord_idx so cross-ship aiming is 0 ULP!
    if (hit_loc == nullptr ||
        V462HitLocatorView::from_raw(hit_loc).entity() == nullptr ||
        V462HitLocatorView::from_raw(hit_loc).loc_type() == 0) {
        const size_t off3 = static_cast<size_t>(owner_idx) * 3u;
        if (off3 + 3u <= g_s9d_par.old_ship_pos3.size()) {
            std::memcpy(out_pos3, &g_s9d_par.old_ship_pos3[off3], 3u * sizeof(float));
            return true;
        }
    }
    return false;
}

int32_t s9d_current_parallel_ship_index() noexcept {
    return t_s9d_par_ctx.par_ship_idx;
}

int32_t s9d_current_ship_order_index() noexcept {
    return t_s9d_par_ctx.order_ship_idx;
}

void s9d_read_emitter_world_mat(const void* em_obj, float out_world_mat16[16]) noexcept {
    if (!out_world_mat16) return;
    if (!em_obj) {
        std::memset(out_world_mat16, 0, 16u * sizeof(float));
        return;
    }
    V462ParticleSysObjView::from_const_raw(em_obj).read_world_mat16(out_world_mat16);
}

void s9d_sync_entity_emitters_world_mat(void* em_ent_p, const float* em_ent_world_mat16) noexcept {
    if (!em_ent_p || !em_ent_world_mat16) return;
    const auto em_ev = V462PdxEntityView::from_raw(em_ent_p);
    const int32_t ecnt = em_ev.emitter_count();
    if (ecnt <= 0) return;
    auto* const* const earr = em_ev.emitters_array();
    if (!earr) return;

    struct LocalMat4Row { float x, y, z, w; };
    auto extract_max_scale_fallback = [](const float* m) noexcept -> float {
        LocalMat4Row rows[4]{};
        std::memcpy(rows, m, sizeof(rows));
        const float s0 = rows[0].x * rows[0].x + rows[0].y * rows[0].y + rows[0].z * rows[0].z;
        const float s1 = rows[1].x * rows[1].x + rows[1].y * rows[1].y + rows[1].z * rows[1].z;
        const float s2 = rows[2].x * rows[2].x + rows[2].y * rows[2].y + rows[2].z * rows[2].z;
        const float mx = std::max(s0, std::max(s1, s2));
        return (mx > 0.0f) ? std::sqrt(mx) : 0.0f;
    };
    auto mul_mat_inplace_fallback = [](const float* lhs, float* io_rhs) noexcept {
        float out[16]{};
        for (int r = 0; r < 4; ++r) {
            for (int c = 0; c < 4; ++c) {
                out[r * 4 + c] = lhs[r * 4 + 0] * io_rhs[0 * 4 + c]
                               + lhs[r * 4 + 1] * io_rhs[1 * 4 + c]
                               + lhs[r * 4 + 2] * io_rhs[2 * 4 + c]
                               + lhs[r * 4 + 3] * io_rhs[3 * 4 + c];
            }
        }
        std::memcpy(io_rhs, out, sizeof(out));
    };

    for (int32_t ei = 0; ei < ecnt; ++ei) {
        uint8_t* const wrap = earr[ei];
        if (!wrap) continue;
        const auto wv = V462EmitterAttachView::from_raw(wrap);
        if (wv.active_flag() == 0u) continue;
        float* dst_mat = wv.world_mat_dest();
        uint8_t* const em_obj = wv.emitter_obj();
        if (em_obj != nullptr) {
            const auto pso = V462ParticleSysObjView::from_raw(em_obj);
            pso.or_flags(6u);
            dst_mat = pso.world_mat_ptr();
            const float s0 = g_s9d.fn_extract_max_scale
                ? g_s9d.fn_extract_max_scale(dst_mat)
                : extract_max_scale_fallback(dst_mat);
            if (g_s9d.fn_particle_set_scale) {
                g_s9d.fn_particle_set_scale(em_obj, s0);
            } else {
                pso.set_object_scale(s0);
            }
        }
        if (!dst_mat) continue;

        const uint8_t* const attach_mesh = wv.attach_mesh();
        if (!attach_mesh) {
            std::memcpy(dst_mat, em_ent_world_mat16, 16u * sizeof(float));
        } else {
            const auto mv = V462PdxMeshObjView::from_const_raw(attach_mesh);
            const int32_t attach_type = wv.attach_type();
            const int32_t attach_idx  = wv.attach_idx();
            if (attach_type == 2 && g_s9d.fn_mesh_get_model_loc_mat) {
                g_s9d.fn_mesh_get_model_loc_mat(attach_mesh, attach_idx, dst_mat);
            } else if (attach_type == 1 && g_s9d.fn_mesh_get_bone_mat) {
                g_s9d.fn_mesh_get_bone_mat(attach_mesh, attach_idx, dst_mat);
            } else if (attach_type == 3) {
                const uint8_t* const owner_ent = wv.owner_entity();
                const uint8_t* const desc = owner_ent
                    ? V462PdxEntityView::from_const_raw(owner_ent).descriptor()
                    : nullptr;
                const uint8_t* const locs = desc
                    ? reinterpret_cast<const uint8_t*>(
                          ::mts::sdk::read_field<uintptr_t>(desc, v462_s9d::CPdxEntityDescLayout::kLocatorsPtrOffset))
                    : nullptr;
                if (locs != nullptr && attach_idx >= 0) {
                    const uint8_t* const loc = locs + static_cast<size_t>(attach_idx) * v462_s9d::CPdxLocatorEntryLayout::kKnownExactSize;
                    const int32_t bone_idx = ::mts::sdk::read_field<int32_t>(loc, v462_s9d::CPdxLocatorEntryLayout::kBoneIdxOffset);
                    const uint8_t* const mdl = mv.model();
                    if (bone_idx >= 0 && mdl != nullptr &&
                        ::mts::sdk::read_field<uint32_t>(mdl, v462_s9d::CPdxMeshModelLayout::kModelTypeOffset) == 0x180u &&
                        g_s9d.fn_mesh_get_bone_mat != nullptr) {
                        g_s9d.fn_mesh_get_bone_mat(attach_mesh, bone_idx, dst_mat);
                    } else {
                        mv.read_world_mat16(dst_mat);
                    }
                    alignas(16) float loc_mat[16]{};
                    std::memcpy(loc_mat, loc + v462_s9d::CPdxLocatorEntryLayout::kMat0Offset.bytes(), sizeof(loc_mat));
                    if (g_s9d.fn_mat4_mul_inplace) {
                        g_s9d.fn_mat4_mul_inplace(loc_mat, dst_mat);
                    } else {
                        mul_mat_inplace_fallback(loc_mat, dst_mat);
                    }
                } else {
                    mv.read_world_mat16(dst_mat);
                }
            } else {
                mv.read_world_mat16(dst_mat);
            }
        }

        if (em_obj != nullptr) {
            const float s1 = g_s9d.fn_extract_max_scale
                ? g_s9d.fn_extract_max_scale(dst_mat)
                : extract_max_scale_fallback(dst_mat);
            if (g_s9d.fn_particle_set_scale) {
                g_s9d.fn_particle_set_scale(em_obj, s1);
            } else {
                V462ParticleSysObjView::from_raw(em_obj).set_object_scale(s1);
            }
        }
    }
}

} // namespace mts::s9
