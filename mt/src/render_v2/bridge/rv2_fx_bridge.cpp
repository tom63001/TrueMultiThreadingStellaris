// ============================================================================
// Render Pipeline V2.1 — Upstream Particle & Trail GPUFX Cutover Bridge
// Path: mt/src/render_v2/bridge/rv2_fx_bridge.cpp
//
// ZERO graphics headers, ZERO static d3d11.lib linkage, ZERO raw struct offsets.
//
// V2.1 Exact Vanilla Curve Baking & Zero-White-Ball Architecture:
//   1. First discovery of a leaf 2D billboard `CPdxParticleEmitterDef` on
//      `TR_0_MAIN` validates all 12 Section C curves (`0x001726a0` no-op or
//      `0x01d23f50` `OverLifeCurveEval` with `domain == 3` `age / lifetime`),
//      calls the vanilla curve virtual functions directly at 64 uniform steps
//      `t_k = k / 63.0f` to bake affine `(scale, bias)` LUTs for Size, RGBA,
//      and Roll/SpinZ, extracts exact `HalfPixelWH`, `RowsCols`, `tiles_xy`,
//      `anim_cycles`, and `tex_group_scale ([tex_group+0x38])`, and uploads to
//      GPU `EmitterDefLUT` via `D3D11_USAGE_DEFAULT` + `UpdateSubresource`.
//   2. Newly spawned particles read initial attributes 100% from `p92`
//      (`vel`, `lifetime`, `base_size`, `base_roll_deg`, `base_spin_z_deg`,
//      `base_col_0..3`) + `p40` (`birth_pos`, `tile_xy` just written by
//      `0x01e887e0 SpawnParticles`), NEVER reading unevaluated stale `p40`
//      size/color/yaw!
//   3. Conservative exact CPU fallback (`orig_update_emitter` +
//      `orig_collect_emitter`) for ribbons/lasers (`is_ribbon != 0`),
//      sub-emitters (`sub_def_count > 0`), 3D `NO_BILLBOARD` quads
//      (`is_billboard == 0` or `CullMode == CULL_NONE`), force-coupled
//      emitters (`force_count > 0`), hidden buckets (`bucket_idx < 0`),
//      non-`domain==3` curves, and any emitter whose texture SRV / material
//      is not yet resolved.
//   4. Group 0 is strictly `kRv2PsModeDiscard` (0 draw calls, 0 pixels),
//      permanently eliminating untextured `SoftSprite + Additive` white balls.
// ============================================================================

#include "render_v2/bridge/rv2_fx_bridge.h"

#include "config.h"
#include "hook.h"
#include "mts_sdk/particle_fx_view.h"
#include "mts_sdk/render_pacing_view.h"
#include "mts_sdk/units.h"
#include "opt_particle_update.h"
#include "opt_particle_vb_stream.h"
#include "opt_trail_vb.h"
#include "probe.h"
#include "render_v2/gpu_fx/rv2_gpu_fx.h"
#include "render_v2/gpu_fx/rv2_v462_fx_offsets.h"
#include "render_v2/gpu_scene/rv2_gpu_scene.h"
#include "render_v2/schema/rv2_config.h"
#include "render_v2/schema/rv2_d3d11_com.h"
#include "render_v2/schema/rv2_gpu_abi.h"
#include "render_v2/schema/rv2_telemetry.h"
#include "win64_v462_9281/layouts.g.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <memory>
#include <mutex>
#include <vector>

namespace mts::rv2::bridge {

namespace v462 = ::mts::sdk::gen::win64_v462_9281;

namespace {

// Verified Windows x64 Stellaris v4.6.2 "Corona Borealis" (9281) PE identity
inline constexpr uint32_t kPeTimeDateStamp = 0x6b12a621u;
inline constexpr uint32_t kPeSizeOfImage   = 0x03a68000u;

// Verified Stellaris v4.6.2 (9281) RVAs (CUTOVER_OFFSETS.md §0 & §2)
inline constexpr uint32_t kRvaUpdateSingleEmitter     = 0x01e8fc00u;
inline constexpr uint32_t kRvaCollectEmitterForRender = 0x01e96300u;
inline constexpr uint32_t kRvaSpawnParticles          = 0x01e887e0u;
inline constexpr uint32_t kRvaGetTextureByKey         = 0x01ea1ca0u;
inline constexpr uint32_t kRvaColorChanMapPtr         = 0x02a42940u;
inline constexpr uint32_t kRvaSlotGetMasterDev        = 0x02a42970u;
inline constexpr uint32_t kRvaSlotGetGfxCtx           = 0x02a42a18u;
inline constexpr uint32_t kRvaGlobalDefaultMatEntry   = 0x02ae1ee0u;
inline constexpr uint32_t kRvaPassGroupsBase          = 0x02ad9dd8u;
inline constexpr uint32_t kRvaPassListBase            = 0x02ad9e88u;
inline constexpr uint32_t kRvaGameStatePtr            = 0x03359b98u;
inline constexpr uint32_t kRvaInGameIdlerPtr          = 0x0335a3d8u;

// Verified 12-byte prologue signatures (inspect_rva.py --target 4.6.2)
inline constexpr uint8_t kSigUpdateSingleEmitter[12] = {
    0x48, 0x8b, 0xc4, 0x44, 0x89, 0x48, 0x20, 0x48, 0x89, 0x48, 0x08, 0x55
};
inline constexpr uint8_t kSigCollectEmitterForRender[12] = {
    0x4c, 0x8b, 0xdc, 0x4d, 0x89, 0x4b, 0x20, 0x4d, 0x89, 0x43, 0x18, 0x55
};
inline constexpr uint8_t kSigSpawnParticles[12] = {
    0x4c, 0x89, 0x4c, 0x24, 0x20, 0x4c, 0x89, 0x44, 0x24, 0x18, 0x48, 0x89
};
inline constexpr uint8_t kSigCurveOverLifeActive[12] = {
    0x4c, 0x89, 0x4c, 0x24, 0x20, 0x55, 0x56, 0x57, 0x41, 0x55, 0x41, 0x56
};

// Exact engine array strides derived from SDK layouts (zero raw offset literals)
inline constexpr size_t   kRootEmitterDefBytes  = v462::CPdxParticleEmitterDefLayout::kKnownExactSize - sizeof(void*); // 0x900
inline constexpr size_t   kShipGfxElemBytes     = 0x2e0u;
inline constexpr size_t   kTrailElemBytes       = 0xe50u;
inline constexpr uint32_t kTrailRingMask        = 0x7fu;
inline constexpr uint32_t kTrailMaxVertsPerDraw = 131070u; // <= 131072, multiple of 6
inline constexpr float    kDegToRad             = 3.14159265359f / 180.0f;

// Lock-free emitter & emitter_def table capacities (powers of 2)
inline constexpr uint32_t kEmitterHashCap     = 262144u;
inline constexpr uint32_t kEmitterHashMask    = kEmitterHashCap - 1u;
inline constexpr uint32_t kMaxCpuEmitterSlots = 131072u;
inline constexpr uint32_t kMaxGpuEmitterSlots = 65535u; // slot 0 = shared world-space; 1..65534 = local-space

inline constexpr uint32_t kDefHashCap         = 16384u;
inline constexpr uint32_t kDefHashMask        = kDefHashCap - 1u;
inline constexpr uint32_t kMaxDefRecords      = 8192u;

inline constexpr int32_t  kDefStateUnresolved = 0;
inline constexpr int32_t  kDefStateFallback   = -1;
inline constexpr int32_t  kDefStateReady      = 1;

// Function signatures matching exact Win64 x64 ABI
using FnUpdateSingleEmitter = void (__fastcall*)(
    void*       sys,
    const void* sys_world_mat,
    float       dt_eff,
    int32_t     r9d_flag,
    uint8_t     can_spawn,
    const void* emitter_def,
    void*       emitter);

using FnCollectEmitterForRender = void (__fastcall*)(
    const void* world_mat,
    const void* emitter_def,
    void*       emitter,
    void*       quads_out,
    void*       ribbons_out,
    int32_t     max_entries,
    int32_t*    quad_count_ptr,
    int32_t*    ribbon_count_ptr);

using FnSpawnParticles = void (__fastcall*)(
    const float* xform,
    float        scale,
    void*        rng_ptr,
    const void*  emitter_def,
    void*        emitter,
    int32_t      start_alive,
    int32_t      start_sub,
    int32_t      spawn_count);

using FnRateCurveEval = void (__fastcall*)(
    const void* curve_obj,
    void*       rng_ptr,
    float       emitter_age,
    uint64_t    zero0,
    uint32_t    zero1,
    float*      out_rate,
    uint32_t    count,
    uint32_t    stride,
    void*       null0,
    void*       null1);

// Exact 10-argument Win64 ABI for Section C `[curve_obj + 0x08]` (0x01d23f50 OverLifeCurveEval)
// Verified at 0x01e9045c..0x01e9049c & 0x01d23f50..0x01d24131
using FnOverLifeCurveEval = void (__fastcall*)(
    const void*  curve_obj,
    void*        rng_ptr,
    float        emitter_age,
    const float* base_vals,
    uint32_t     in_stride_bytes,
    float*       out_vals,
    uint32_t     count,
    uint32_t     out_stride_bytes,
    const float* age_vals,
    const float* lifetime_vals);

using FnGetMasterDev    = void* (__fastcall*)();
using FnGetGfxCtx       = void* (__fastcall*)(void* master_dev);
using FnGetTextureByKey = void* (__fastcall*)(void* tex_mgr, int32_t key);

// Pure COM GetDesc & CreateSamplerState vtable subsets (slot 7 for ID3D11DeviceChild+GetDesc)
struct Rv2BlendStateGetDescVtbl {
    void* base_slots[7];
    void (STDMETHODCALLTYPE* GetDesc)(void*, com::Rv2BlendDesc*);
};

struct Rv2RasterizerStateGetDescVtbl {
    void* base_slots[7];
    void (STDMETHODCALLTYPE* GetDesc)(void*, com::Rv2RasterizerDesc*);
};

struct Rv2DepthStencilStateGetDescVtbl {
    void* base_slots[7];
    void (STDMETHODCALLTYPE* GetDesc)(void*, com::Rv2DepthStencilDesc*);
};

struct Rv2SamplerDesc {
    uint32_t Filter         = 0x15u; // D3D11_FILTER_MIN_MAG_MIP_LINEAR
    uint32_t AddressU       = 3u;    // 1 = WRAP, 3 = CLAMP
    uint32_t AddressV       = 3u;
    uint32_t AddressW       = 3u;
    float    MipLODBias     = 0.0f;
    uint32_t MaxAnisotropy  = 1u;
    uint32_t ComparisonFunc = 1u;    // D3D11_COMPARISON_NEVER
    float    BorderColor[4] = {0.0f, 0.0f, 0.0f, 0.0f};
    float    MinLOD         = 0.0f;
    float    MaxLOD         = 3.402823466e+38f;
};
static_assert(sizeof(Rv2SamplerDesc) == 52u);

struct Rv2DeviceCreateSamplerVtbl {
    void* base_slots[23];
    HRESULT (STDMETHODCALLTYPE* CreateSamplerState)(void*, const Rv2SamplerDesc*, com::Rv2ID3D11SamplerState**);
};

// ============================================================================
// Pure SDK Typed Field Helpers (ZERO raw numeric struct offsets)
// ============================================================================

template <typename OffsetT>
inline void* read_ptr_field(const void* base, OffsetT off) noexcept {
    if (!base) return nullptr;
    const std::uintptr_t v = ::mts::sdk::read_field<std::uintptr_t>(base, off);
    return reinterpret_cast<void*>(v);
}

template <typename T>
inline void write_sdk_field(void* base, ::mts::sdk::ByteOffset off, const T& val) noexcept {
    std::memcpy(static_cast<uint8_t*>(base) + off.bytes(), &val, sizeof(T));
}

inline const uint8_t* field_ptr(const void* base, ::mts::sdk::ByteOffset off) noexcept {
    return static_cast<const uint8_t*>(base) + off.bytes();
}

inline uint8_t* field_ptr_mut(void* base, ::mts::sdk::ByteOffset off) noexcept {
    return static_cast<uint8_t*>(base) + off.bytes();
}

inline void read_float16_at(const void* base, ::mts::sdk::ByteOffset off, float out[16]) noexcept {
    std::memcpy(out, field_ptr(base, off), 16u * sizeof(float));
}

inline bool read_pe_identity(uintptr_t base, uint32_t* out_ts, uint32_t* out_img_sz) noexcept {
    if (base == 0u || !mts_is_readable_range(base, sizeof(IMAGE_DOS_HEADER))) return false;
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0 || dos->e_lfanew > 0x10000) return false;
    const uintptr_t nt_addr = base + static_cast<uintptr_t>(dos->e_lfanew);
    if (!mts_is_readable_range(nt_addr, sizeof(IMAGE_NT_HEADERS64))) return false;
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

inline void* resolve_tex_fast_readonly(const void* tex_mgr, int32_t tex_id) noexcept {
    if (!tex_mgr || tex_id < 0) return nullptr;
    const int32_t count = ::mts::sdk::read_field<int32_t>(
        tex_mgr, v462::SGfxTextureManagerLayout::kCountOffset);
    if (tex_id >= count) return nullptr;
    const auto* entries = static_cast<const uint8_t*>(
        read_ptr_field(tex_mgr, v462::SGfxTextureManagerLayout::kEntriesOffset));
    if (!entries) return nullptr;
    const uint8_t* entry = entries + static_cast<size_t>(tex_id) * v462::SGfxTextureEntryLayout::kKnownExactSize;
    if (::mts::sdk::read_field<uint8_t>(entry, v462::SGfxTextureEntryLayout::kLoadedFlagOffset) == 0u) {
        return nullptr;
    }
    return read_ptr_field(entry, v462::SGfxTextureEntryLayout::kGfxTexOffset);
}

inline void* resolve_tex_d3d_srv(void* gfx_tex) noexcept {
    if (!gfx_tex) return nullptr;
    void* cur = gfx_tex;
    for (int hop = 0; hop < 4; ++hop) {
        void* redir = read_ptr_field(cur, v462::SGfxTextureObjectLayout::kRedirectTexOffset);
        if (!redir || redir == cur) break;
        cur = redir;
    }
    return read_ptr_field(cur, v462::SGfxTextureObjectLayout::kD3dSrvOffset);
}

inline uint32_t hash_ptr_u32(uintptr_t p) noexcept {
    uint64_t x = static_cast<uint64_t>(p) >> 4;
    x ^= x >> 30;
    x *= 0xbf58476d1ce4e5b9ULL;
    x ^= x >> 27;
    x *= 0x94d049bb133111ebULL;
    x ^= x >> 31;
    return static_cast<uint32_t>(x);
}

// ============================================================================
// Baked EmitterDef Registry Record & Per-Slot O(1) Deterministic Drain Tracker
// ============================================================================

#ifdef _MSC_VER
#pragma warning(push)
#pragma warning(disable : 4324)
#endif

struct alignas(32) DefLutRecord {
    std::atomic<int32_t> state{kDefStateUnresolved}; // 0=Unresolved, -1=Fallback, +1=Ready
    uint16_t             def_lut_id      = 0u;       // 1..2047 when Ready
    uint16_t             blend_group_id  = 0u;       // 1..255 when Ready (NEVER 0!)
    float                tex_group_scale = 1.0f;     // [tex_group + 0x38]
    bool                 roll_curve_on   = false;
};

struct DefHashEntry {
    std::atomic<uintptr_t> def_ptr{0u};
    std::atomic<uint32_t>  rec_id{0xFFFFFFFFu};
};

struct alignas(64) EmitterSlotState {
    static constexpr uint32_t kCohortSlots = 64u;
    struct Cohort {
        double   expiry_s = 0.0;
        uint32_t count    = 0u;
    };

    const void*           sys_ptr         = nullptr;
    const void*           def_ptr         = nullptr;
    const void*           p92_ptr         = nullptr;
    double                local_clock_s   = 0.0;
    double                latest_expiry_s = 0.0;
    float                 last_em_age     = -1.0f;
    uint32_t              logical_alive   = 0u;
    uint16_t              gpu_em_slot     = 0u; // 0 = shared world-space; 1..65534 = dedicated local-space
    uint16_t              def_lut_id      = 0u;
    uint16_t              blend_group_id  = 0u;
    uint16_t              head            = 0u;
    uint16_t              size            = 0u;
    bool                  gpu_pos_active  = false;
    uint64_t              last_ep_frame   = 0u;
    std::atomic<uint64_t> last_seen_frame{0u};
    std::array<Cohort, kCohortSlots> ring{};

    void reset(
        const void* sys,
        const void* def,
        const void* p92,
        float       age,
        uint16_t    gpu_slot,
        uint16_t    lut_id,
        uint16_t    bg_id) noexcept
    {
        sys_ptr         = sys;
        def_ptr         = def;
        p92_ptr         = p92;
        local_clock_s   = 0.0;
        latest_expiry_s = 0.0;
        last_em_age     = age;
        logical_alive   = 0u;
        gpu_em_slot     = gpu_slot;
        def_lut_id      = lut_id;
        blend_group_id  = bg_id;
        head            = 0u;
        size            = 0u;
        gpu_pos_active  = false;
        last_ep_frame   = 0u;
    }

    uint32_t advance(float dt_eff) noexcept {
        if (!(dt_eff > 0.0f)) return logical_alive;
        local_clock_s += static_cast<double>(dt_eff);
        constexpr double eps = 1e-7;
        if (logical_alive > 0u && (local_clock_s + eps) >= latest_expiry_s) {
            logical_alive = 0u;
            head          = 0u;
            size          = 0u;
            return 0u;
        }
        uint32_t expired = 0u;
        while (size > 0u) {
            const Cohort& f = ring[head];
            if ((local_clock_s + eps) >= f.expiry_s) {
                expired += f.count;
                head = static_cast<uint16_t>((head + 1u) % kCohortSlots);
                --size;
            } else {
                break;
            }
        }
        if (expired > 0u) {
            uint32_t next_alive = (expired < logical_alive) ? (logical_alive - expired) : 0u;
            if (next_alive == 0u && (local_clock_s + eps) < latest_expiry_s) {
                next_alive = 1u;
            }
            logical_alive = next_alive;
        }
        return logical_alive;
    }

    uint32_t record_spawn(float max_life_s, uint32_t count) noexcept {
        if (count == 0u || !(max_life_s > 0.0f)) return logical_alive;
        const double expiry = local_clock_s + static_cast<double>(max_life_s);
        if (expiry > latest_expiry_s) latest_expiry_s = expiry;
        if (size > 0u) {
            const uint16_t tail_idx = static_cast<uint16_t>((head + size - 1u) % kCohortSlots);
            Cohort& tail = ring[tail_idx];
            if (size == kCohortSlots || std::abs(tail.expiry_s - expiry) <= 1e-4) {
                if (expiry > tail.expiry_s) tail.expiry_s = expiry;
                tail.count += count;
                logical_alive += count;
                return logical_alive;
            }
        }
        const uint16_t push_idx = static_cast<uint16_t>((head + size) % kCohortSlots);
        ring[push_idx] = Cohort{expiry, count};
        ++size;
        logical_alive += count;
        return logical_alive;
    }
};

struct EmitterHashEntry {
    std::atomic<uintptr_t> em_ptr{0u};
    std::atomic<uint32_t>  slot_id{0xFFFFFFFFu};
};

#ifdef _MSC_VER
#pragma warning(pop)
#endif

// Per-thread lock-free spawn/emitter collector (zero contention during parallel P1!)
struct TlsFxScratch {
    std::vector<Rv2ParticleSpawnEvent> spawns;
    std::vector<Rv2GpuEmitterParams>   emitters;
    std::atomic<bool>                  alive{true};
    // Thread-local hot counters (zero cross-core lock xadd contention during 16T P1!)
    uint64_t                           em_owned      = 0u;
    uint64_t                           em_migrated   = 0u;
    uint64_t                           spawns_cap    = 0u;
    uint64_t                           spawn_calls   = 0u;
    uint64_t                           life_ok       = 0u;
    uint64_t                           life_zero     = 0u;
};

struct BlendGroupKey {
    void*    srv          = nullptr;
    void*    sampler      = nullptr;
    uint32_t blend_mode   = kRv2BlendAlpha;
    uint32_t ps_mode      = gpu_fx::kRv2PsModeDiscard;
    bool     depth_enable = true;

    bool operator==(const BlendGroupKey& o) const noexcept {
        return srv == o.srv && sampler == o.sampler &&
               blend_mode == o.blend_mode && ps_mode == o.ps_mode &&
               depth_enable == o.depth_enable;
    }
};

struct BlendStateModeCache {
    void*    d3d_bs     = nullptr;
    uint32_t blend_mode = kRv2BlendAlpha;
};

struct RsCullModeCache {
    void* d3d_rs       = nullptr;
    bool  is_cull_none = false;
};

struct DsEnableCache {
    void* d3d_ds       = nullptr;
    bool  depth_enable = true;
};

struct ResolvedSysDefPair {
    const void* sys_def   = nullptr;
    const void* tex_group = nullptr;
};

struct Rv2FxBridgeRuntime {
    std::atomic<bool>     active{false};
    std::atomic<bool>     engine_ready{false};
    std::atomic<bool>     multiplayer_blocked{false};
    bool                  initialized = false;
    bool                  hooks_ok    = false;
    Rv2Config             cfg{};
    Rv2FallbackLatch      fallback_latch{};
    uintptr_t             exe_base    = 0u;
    MtLogFn               log_fn      = nullptr;

    FnUpdateSingleEmitter     orig_update_emitter  = nullptr;
    FnCollectEmitterForRender orig_collect_emitter = nullptr;
    FnSpawnParticles          fn_spawn_particles   = nullptr;
    FnGetTextureByKey         fn_get_tex_by_key    = nullptr;
    bool                      over_life_sig_ok     = false;

    void*                 live_dev     = nullptr;
    void*                 live_imm_ctx = nullptr;
    com::Rv2ComPtr<com::Rv2ID3D11SamplerState> linear_wrap_sampler{};
    com::Rv2ComPtr<com::Rv2ID3D11SamplerState> linear_clamp_sampler{};
    std::vector<com::Rv2ComPtr<com::Rv2ID3D11ShaderResourceView>> retained_srvs;
    gpu_fx::Rv2GpuFxEngine engine{};

    std::atomic<uint64_t> frame_seq{1u};
    uint64_t              scene_gen           = 1u;
    int32_t               last_viewed_sys     = -2;
    const void*           last_game_state     = nullptr;
    int32_t               last_date_ticks     = -1;
    uint64_t              begin_pass0_frames  = 0u;
    int64_t               last_render_qpc     = 0;
    float                 last_dt_real        = 1.0f / 60.0f;
    bool                  last_paused         = false;
    bool                  logged_first_render = false;
    bool                  logged_first_trail  = false;
    Rv2GpuCameraCB        last_cam_cb{};

    // Lock-free EmitterDef 64-step LUT registry (written ONLY on TR_0_MAIN, read lock-free in P1)
    std::unique_ptr<DefHashEntry[]>     def_hash_table;
    std::unique_ptr<DefLutRecord[]>     def_records;
    uint32_t                            next_def_rec{0u};
    uint32_t                            next_def_lut_id{1u}; // 1..2047

    // Lock-free emitter instance ownership table
    std::unique_ptr<EmitterHashEntry[]> hash_table;
    std::unique_ptr<EmitterSlotState[]> slot_states;
    std::atomic<uint32_t>               next_slot{0u};
    std::atomic<uint32_t>               next_local_gpu_slot{1u};
    std::atomic<uint32_t>               table_entries{0u};

    // Registered per-thread scratch collectors
    std::mutex                          tls_list_mtx;
    std::vector<TlsFxScratch*>          tls_list;

    // Main-thread staging vectors (zero per-frame heap alloc after warmup)
    std::vector<Rv2ParticleSpawnEvent>  frame_spawns;
    std::vector<Rv2GpuEmitterParams>    frame_emitters;
    std::vector<BlendGroupKey>          blend_groups;
    std::vector<BlendStateModeCache>    bs_mode_cache;
    std::vector<RsCullModeCache>        rs_mode_cache;
    std::vector<DsEnableCache>          ds_mode_cache;
    std::vector<ResolvedSysDefPair>     resolved_sys_defs;
    std::vector<Rv2GpuTrailVertex>      trail_verts_v0;
    std::vector<Rv2GpuTrailVertex>      trail_verts_v1;
    std::array<uint32_t, 256>           gamma_lut_bits{};
    bool                                gamma_lut_ready   = false;
    int32_t                             color_chan_map[4] = {0, 1, 2, 3};
    bool                                color_chan_cached = false;
    uint64_t                            begin_qpc_sum     = 0u;
    uint64_t                            begin_scans       = 0u;

    // Telemetry & native-passthrough gate counters
    std::atomic<uint64_t> em_update_owned{0u};
    std::atomic<uint64_t> em_update_fb_not_ready{0u};
    std::atomic<uint64_t> em_update_fb_unresolved{0u};
    std::atomic<uint64_t> em_update_fb_sub{0u};
    std::atomic<uint64_t> em_update_fb_ribbon{0u};
    std::atomic<uint64_t> em_update_fb_nobb{0u};
    std::atomic<uint64_t> em_update_fb_force{0u};
    std::atomic<uint64_t> em_update_fb_curve{0u};
    std::atomic<uint64_t> em_update_fb_cap{0u};
    std::atomic<uint64_t> em_update_fb_other{0u};
    std::atomic<uint64_t> defs_baked_ready{0u};
    std::atomic<uint64_t> defs_marked_fallback{0u};
    std::atomic<uint64_t> em_migrated{0u};
    std::atomic<uint64_t> em_collect_skipped{0u};
    std::atomic<uint64_t> em_collect_passthrough{0u};
    std::atomic<uint64_t> em_sort_skipped{0u};
    std::atomic<uint64_t> p2_dispatch_skipped{0u};
    std::atomic<uint64_t> render_orig_skipped{0u};
    std::atomic<uint32_t> scene_has_native_emitters{0u};
    std::atomic<uint32_t> pending_def_scan{0u};
    std::atomic<uint64_t> spawns_captured{0u};
    std::atomic<uint64_t> spawn_calls{0u};
    std::atomic<uint64_t> life_ok_cnt{0u};
    std::atomic<uint64_t> life_zero_cnt{0u};
    std::atomic<uint64_t> frames_stepped{0u};
    std::atomic<uint64_t> frames_drawn{0u};
    std::atomic<uint64_t> trail_frames{0u};
    std::atomic<uint64_t> trail_drawn{0u};
    std::atomic<uint64_t> trail_culled{0u};
    std::atomic<uint64_t> trail_draws_issued{0u};
    std::atomic<uint64_t> step_qpc_sum{0u};
    std::atomic<uint64_t> draw_qpc_sum{0u};
};

Rv2FxBridgeRuntime g_fx{};

// Minimal 8-byte static PE .tls footprint!
struct TlsFxHolder {
    TlsFxScratch* ptr = nullptr;
    ~TlsFxHolder() {
        if (ptr) {
            ptr->alive.store(false, std::memory_order_release);
        }
    }
};
thread_local TlsFxHolder t_fx_holder;

inline TlsFxScratch* get_tls_scratch() noexcept {
    if (t_fx_holder.ptr != nullptr) return t_fx_holder.ptr;
    auto* s = new (std::nothrow) TlsFxScratch();
    if (!s) return nullptr;
    s->spawns.reserve(2048u);
    s->emitters.reserve(1024u);
    {
        std::lock_guard<std::mutex> lk(g_fx.tls_list_mtx);
        g_fx.tls_list.push_back(s);
    }
    t_fx_holder.ptr = s;
    return s;
}

// ============================================================================
// Lock-Free DefLut & Emitter Instance Lookup / Claim Helpers
// ============================================================================

inline const DefLutRecord* find_def_record_lockfree(const void* def) noexcept {
    if (!def || !g_fx.def_hash_table || !g_fx.def_records) return nullptr;
    const uintptr_t key = reinterpret_cast<uintptr_t>(def);
    uint32_t idx = hash_ptr_u32(key) & kDefHashMask;
    for (uint32_t probe = 0u; probe < 64u; ++probe) {
        const uintptr_t cur = g_fx.def_hash_table[idx].def_ptr.load(std::memory_order_acquire);
        if (cur == key) {
            const uint32_t rid = g_fx.def_hash_table[idx].rec_id.load(std::memory_order_acquire);
            return (rid < kMaxDefRecords) ? &g_fx.def_records[rid] : nullptr;
        }
        if (cur == 0u) {
            return nullptr;
        }
        idx = (idx + 1u) & kDefHashMask;
    }
    return nullptr;
}

// Called exclusively on TR_0_MAIN during `on_render_particles_begin`
inline DefLutRecord* get_or_insert_def_record_main_thread(const void* def) noexcept {
    if (!def || !g_fx.def_hash_table || !g_fx.def_records) return nullptr;
    const uintptr_t key = reinterpret_cast<uintptr_t>(def);
    uint32_t idx = hash_ptr_u32(key) & kDefHashMask;
    for (uint32_t probe = 0u; probe < 64u; ++probe) {
        const uintptr_t cur = g_fx.def_hash_table[idx].def_ptr.load(std::memory_order_relaxed);
        if (cur == key) {
            const uint32_t rid = g_fx.def_hash_table[idx].rec_id.load(std::memory_order_relaxed);
            return (rid < kMaxDefRecords) ? &g_fx.def_records[rid] : nullptr;
        }
        if (cur == 0u) {
            if (g_fx.next_def_rec >= kMaxDefRecords) return nullptr;
            const uint32_t rid = g_fx.next_def_rec++;
            DefLutRecord& rec = g_fx.def_records[rid];
            rec.state.store(kDefStateUnresolved, std::memory_order_relaxed);
            rec.def_lut_id      = 0u;
            rec.blend_group_id  = 0u;
            rec.tex_group_scale = 1.0f;
            rec.roll_curve_on   = false;
            g_fx.def_hash_table[idx].rec_id.store(rid, std::memory_order_release);
            g_fx.def_hash_table[idx].def_ptr.store(key, std::memory_order_release);
            return &rec;
        }
        idx = (idx + 1u) & kDefHashMask;
    }
    return nullptr;
}

inline uint32_t find_emitter_slot_lockfree(const void* em) noexcept {
    if (!em || !g_fx.hash_table) return 0xFFFFFFFFu;
    const uintptr_t key = reinterpret_cast<uintptr_t>(em);
    uint32_t idx = hash_ptr_u32(key) & kEmitterHashMask;
    for (uint32_t probe = 0u; probe < 64u; ++probe) {
        const uintptr_t cur = g_fx.hash_table[idx].em_ptr.load(std::memory_order_acquire);
        if (cur == key) {
            return g_fx.hash_table[idx].slot_id.load(std::memory_order_acquire);
        }
        if (cur == 0u) {
            return 0xFFFFFFFFu;
        }
        idx = (idx + 1u) & kEmitterHashMask;
    }
    return 0xFFFFFFFFu;
}

inline uint32_t claim_or_find_emitter_slot(const void* em) noexcept {
    if (!em || !g_fx.hash_table) return 0xFFFFFFFFu;
    const uintptr_t key = reinterpret_cast<uintptr_t>(em);
    uint32_t idx = hash_ptr_u32(key) & kEmitterHashMask;
    for (uint32_t probe = 0u; probe < 64u; ++probe) {
        uintptr_t cur = g_fx.hash_table[idx].em_ptr.load(std::memory_order_acquire);
        if (cur == key) {
            uint32_t sid = g_fx.hash_table[idx].slot_id.load(std::memory_order_acquire);
            for (int w = 0; sid == 0xFFFFFFFFu && w < 64; ++w) {
                sid = g_fx.hash_table[idx].slot_id.load(std::memory_order_acquire);
            }
            return sid;
        }
        if (cur == 0u) {
            const uint32_t approx = g_fx.next_slot.load(std::memory_order_relaxed);
            if (approx >= kMaxCpuEmitterSlots) return 0xFFFFFFFFu;
            uintptr_t expected = 0u;
            if (g_fx.hash_table[idx].em_ptr.compare_exchange_strong(
                    expected, key, std::memory_order_acq_rel, std::memory_order_acquire)) {
                const uint32_t sid = g_fx.next_slot.fetch_add(1u, std::memory_order_acq_rel);
                if (sid >= kMaxCpuEmitterSlots) {
                    return 0xFFFFFFFFu;
                }
                g_fx.hash_table[idx].slot_id.store(sid, std::memory_order_release);
                g_fx.table_entries.fetch_add(1u, std::memory_order_relaxed);
                return sid;
            }
            if (expected == key) {
                return g_fx.hash_table[idx].slot_id.load(std::memory_order_acquire);
            }
        }
        idx = (idx + 1u) & kEmitterHashMask;
    }
    return 0xFFFFFFFFu;
}

void reset_def_and_emitter_tables_main_thread() noexcept {
    if (g_fx.hash_table && g_fx.slot_states) {
        for (uint32_t i = 0u; i < kEmitterHashCap; ++i) {
            g_fx.hash_table[i].em_ptr.store(0u, std::memory_order_relaxed);
            g_fx.hash_table[i].slot_id.store(0xFFFFFFFFu, std::memory_order_relaxed);
        }
    }
    if (g_fx.def_hash_table && g_fx.def_records) {
        for (uint32_t i = 0u; i < kDefHashCap; ++i) {
            g_fx.def_hash_table[i].def_ptr.store(0u, std::memory_order_relaxed);
            g_fx.def_hash_table[i].rec_id.store(0xFFFFFFFFu, std::memory_order_relaxed);
        }
    }
    g_fx.next_def_rec    = 0u;
    g_fx.next_def_lut_id = 1u;
    g_fx.resolved_sys_defs.clear();
    g_fx.next_slot.store(0u, std::memory_order_release);
    g_fx.next_local_gpu_slot.store(1u, std::memory_order_release);
    g_fx.table_entries.store(0u, std::memory_order_release);
}

inline void seed_discard_group_zero_main_thread() noexcept {
    g_fx.blend_groups.clear();
    g_fx.bs_mode_cache.clear();
    g_fx.rs_mode_cache.clear();
    g_fx.ds_mode_cache.clear();
    g_fx.retained_srvs.clear();

    // Group 0 is strictly `kRv2PsModeDiscard` (0 draw calls, 0 white-ball leakage!)
    g_fx.blend_groups.push_back(BlendGroupKey{
        nullptr, nullptr, kRv2BlendAlpha, gpu_fx::kRv2PsModeDiscard, true
    });
    gpu_fx::Rv2BlendGroupConfig def0{};
    def0.blend_mode   = kRv2BlendAlpha;
    def0.ps_mode      = gpu_fx::kRv2PsModeDiscard;
    def0.texture_srv  = nullptr;
    def0.sampler      = nullptr;
    def0.depth_enable = true;
    g_fx.engine.set_blend_group_config(0u, def0);
}

// ============================================================================
// Game State / Camera / Material & 64-Step Vanilla Curve Baking Helpers
// ============================================================================

inline void check_session_state(
    bool*        out_mp,
    bool*        out_paused,
    bool*        out_exiting,
    int32_t*     out_viewed_sys,
    const void** out_gs = nullptr,
    int32_t*     out_date_ticks = nullptr) noexcept {
    *out_mp         = false;
    *out_paused     = false;
    *out_exiting    = false;
    *out_viewed_sys = -1;
    if (out_gs) *out_gs = nullptr;
    if (out_date_ticks) *out_date_ticks = -1;
    if (g_fx.exe_base == 0u) return;

    void* const* idler_slot = reinterpret_cast<void* const*>(g_fx.exe_base + kRvaInGameIdlerPtr);
    if (mts_is_readable_range(reinterpret_cast<uintptr_t>(idler_slot), sizeof(void*)) && *idler_slot) {
        const void* idler = *idler_slot;
        *out_viewed_sys = ::mts::sdk::read_field<int32_t>(
            idler, v462::CInGameIdlerLayout::kViewedSystemHandleOffset);
        *out_paused = (::mts::sdk::read_field<uint8_t>(
            idler, v462::CInGameIdlerLayout::kIsPausedOffset) != 0u);
        *out_exiting = (::mts::sdk::read_field<uint8_t>(
            idler, v462::CInGameIdlerLayout::kExitingOffset) != 0u);
    }

    void* const* gs_slot = reinterpret_cast<void* const*>(g_fx.exe_base + kRvaGameStatePtr);
    if (mts_is_readable_range(reinterpret_cast<uintptr_t>(gs_slot), sizeof(void*)) && *gs_slot) {
        const void* gs = *gs_slot;
        if (out_gs) *out_gs = gs;
        if (out_date_ticks) {
            *out_date_ticks = ::mts::sdk::read_field<int32_t>(
                gs, v462::CGameStateLayout::kDateTicksOffset);
        }
        const int32_t pcnt = ::mts::sdk::read_field<int32_t>(
            gs, v462::CGameStateLayout::kPlayerCountOffset);
        if (pcnt > 1) {
            *out_mp = true;
        }
    }
}

// Distinguishes `CInGameIdler`'s 5 main 3D solar-system passes (`0x00a3bbe0`: `pass_idx` 0..4 with
// `camera == idler + 0x218` and `viewed_sys >= 0`) from 2D UI particle widgets (`0x01d8e494`,
// `pass_idx == 0`, UI ortho camera) and 3D leader portraits (`pass_idx == 6`, portrait camera).
inline bool classify_particle_render_scope(
    const void* camera,
    int32_t     pass_idx,
    bool*       out_is_draw_pass) noexcept
{
    if (out_is_draw_pass) *out_is_draw_pass = false;
    if (!camera || pass_idx < 0 || static_cast<size_t>(pass_idx) >= v462_fx::kScene3dPassCount) {
        return false;
    }
    if (g_fx.exe_base == 0u) {
        if (out_is_draw_pass) *out_is_draw_pass = (pass_idx == 0);
        return true;
    }
    void* const* idler_slot = reinterpret_cast<void* const*>(g_fx.exe_base + kRvaInGameIdlerPtr);
    if (!mts_is_readable_range(reinterpret_cast<uintptr_t>(idler_slot), sizeof(void*)) || !*idler_slot) {
        return false;
    }
    const void* idler = *idler_slot;
    const int32_t viewed_sys = ::mts::sdk::read_field<int32_t>(
        idler, v462::CInGameIdlerLayout::kViewedSystemHandleOffset);
    if (viewed_sys < 0) {
        return false;
    }
    const void* idler_cam = ::mts::sdk::InGameIdlerView<v462::CInGameIdlerLayout>::from_const_raw(idler).camera_ptr();
    if (camera != idler_cam) {
        return false;
    }
    if (out_is_draw_pass) {
        *out_is_draw_pass = (pass_idx == v462_fx::kPrimary3dParticlePass);
    }
    return true;
}

inline void resolve_d3d_device_and_ctx(void** out_gfx_ctx, void** out_dev, void** out_imm_ctx) noexcept {
    *out_gfx_ctx = nullptr;
    *out_dev     = nullptr;
    *out_imm_ctx = nullptr;
    if (g_fx.exe_base == 0u) return;

    const auto fn_get_master = *reinterpret_cast<FnGetMasterDev const*>(g_fx.exe_base + kRvaSlotGetMasterDev);
    const auto fn_get_ctx    = *reinterpret_cast<FnGetGfxCtx const*>(g_fx.exe_base + kRvaSlotGetGfxCtx);
    if (!fn_get_master || !fn_get_ctx) return;

    void* master = fn_get_master();
    if (!master) return;
    void* gfx_ctx = fn_get_ctx(master);
    if (!gfx_ctx) return;

    void* dev     = read_ptr_field(master, v462::SGfxMasterDeviceLayout::kD3dDeviceOffset);
    void* imm_ctx = read_ptr_field(gfx_ctx, v462::SGfxContextLayout::kD3dDeviceContextOffset);
    if (!imm_ctx) {
        imm_ctx = read_ptr_field(master, v462::SGfxMasterDeviceLayout::kImmD3dContextOffset);
    }
    *out_gfx_ctx = gfx_ctx;
    *out_dev     = dev;
    *out_imm_ctx = imm_ctx;
}

inline uint32_t classify_d3d_blend_mode(void* d3d_bs) noexcept {
    if (!d3d_bs) return kRv2BlendAlpha;
    for (const auto& e : g_fx.bs_mode_cache) {
        if (e.d3d_bs == d3d_bs) return e.blend_mode;
    }
    uint32_t mode = kRv2BlendAlpha;
    const auto* vt = *reinterpret_cast<const Rv2BlendStateGetDescVtbl* const*>(d3d_bs);
    if (vt && vt->GetDesc) {
        com::Rv2BlendDesc bd{};
        vt->GetDesc(d3d_bs, &bd);
        if (bd.RenderTarget[0].BlendEnable != 0) {
            const uint32_t src = bd.RenderTarget[0].SrcBlend;
            const uint32_t dst = bd.RenderTarget[0].DestBlend;
            // D3D11_BLEND_ONE = 2, D3D11_BLEND_SRC_ALPHA = 5, D3D11_BLEND_INV_SRC_ALPHA = 6
            if (dst == 2u) {
                mode = kRv2BlendAdditive;
            } else if (src == 2u && dst == 6u) {
                mode = kRv2BlendPremult;
            } else {
                mode = kRv2BlendAlpha;
            }
        }
    }
    if (g_fx.bs_mode_cache.size() < 256u) {
        g_fx.bs_mode_cache.push_back({d3d_bs, mode});
    }
    return mode;
}

inline bool is_d3d_rs_cull_none(void* d3d_rs) noexcept {
    if (!d3d_rs) return false;
    for (const auto& e : g_fx.rs_mode_cache) {
        if (e.d3d_rs == d3d_rs) return e.is_cull_none;
    }
    bool cull_none = false;
    const auto* vt = *reinterpret_cast<const Rv2RasterizerStateGetDescVtbl* const*>(d3d_rs);
    if (vt && vt->GetDesc) {
        com::Rv2RasterizerDesc rd{};
        vt->GetDesc(d3d_rs, &rd);
        cull_none = (rd.CullMode == 1u); // D3D11_CULL_NONE == 1 -> NO_BILLBOARD effect variant
    }
    if (g_fx.rs_mode_cache.size() < 256u) {
        g_fx.rs_mode_cache.push_back({d3d_rs, cull_none});
    }
    return cull_none;
}

inline bool is_d3d_ds_depth_enabled(void* d3d_ds) noexcept {
    if (!d3d_ds) return true;
    for (const auto& e : g_fx.ds_mode_cache) {
        if (e.d3d_ds == d3d_ds) return e.depth_enable;
    }
    bool depth_on = true;
    const auto* vt = *reinterpret_cast<const Rv2DepthStencilStateGetDescVtbl* const*>(d3d_ds);
    if (vt && vt->GetDesc) {
        com::Rv2DepthStencilDesc dd{};
        vt->GetDesc(d3d_ds, &dd);
        depth_on = (dd.DepthEnable != 0);
    }
    if (g_fx.ds_mode_cache.size() < 256u) {
        g_fx.ds_mode_cache.push_back({d3d_ds, depth_on});
    }
    return depth_on;
}

inline void ensure_samplers(void* dev) noexcept {
    if (!dev) return;
    const auto* vt = *reinterpret_cast<const Rv2DeviceCreateSamplerVtbl* const*>(dev);
    if (!vt || !vt->CreateSamplerState) return;

    if (!g_fx.linear_wrap_sampler) {
        Rv2SamplerDesc sd{};
        sd.AddressU = 1u; // D3D11_TEXTURE_ADDRESS_WRAP (matches DiffuseMap in gfx/FX/particle.shader)
        sd.AddressV = 1u;
        sd.AddressW = 1u;
        com::Rv2ComPtr<com::Rv2ID3D11SamplerState> smp{};
        if (SUCCEEDED(vt->CreateSamplerState(dev, &sd, smp.put())) && smp) {
            g_fx.linear_wrap_sampler = std::move(smp);
        }
    }
    if (!g_fx.linear_clamp_sampler) {
        Rv2SamplerDesc sd{};
        sd.AddressU = 3u; // D3D11_TEXTURE_ADDRESS_CLAMP (for ship trails)
        sd.AddressV = 3u;
        sd.AddressW = 3u;
        com::Rv2ComPtr<com::Rv2ID3D11SamplerState> smp{};
        if (SUCCEEDED(vt->CreateSamplerState(dev, &sd, smp.put())) && smp) {
            g_fx.linear_clamp_sampler = std::move(smp);
        }
    }
}

// Registers a verified textured Clausewitz particle blend group (`gid >= 1`).
// NEVER falls back to untextured SoftSprite: returns `0u` (unresolved) if SRV/sampler missing!
inline uint32_t get_or_register_pdx_blend_group(
    void*    d3d_srv,
    void*    d3d_sampler,
    uint32_t blend_mode,
    bool     depth_enable) noexcept
{
    if (d3d_srv == nullptr || d3d_sampler == nullptr) {
        return 0u;
    }
    const BlendGroupKey key{d3d_srv, d3d_sampler, blend_mode, gpu_fx::kRv2PsModePdxParticle, depth_enable};
    for (size_t i = 1u; i < g_fx.blend_groups.size(); ++i) {
        if (g_fx.blend_groups[i] == key) {
            return static_cast<uint32_t>(i);
        }
    }
    if (g_fx.blend_groups.size() >= gpu_fx::kMaxBlendGroups) {
        return 0u;
    }
    auto* srv_com = static_cast<com::Rv2ID3D11ShaderResourceView*>(d3d_srv);
    srv_com->lpVtbl->AddRef(srv_com);
    com::Rv2ComPtr<com::Rv2ID3D11ShaderResourceView> hold{};
    *hold.put() = srv_com;
    g_fx.retained_srvs.push_back(std::move(hold));

    const uint32_t gid = static_cast<uint32_t>(g_fx.blend_groups.size());
    g_fx.blend_groups.push_back(key);

    gpu_fx::Rv2BlendGroupConfig gcfg{};
    gcfg.blend_mode   = blend_mode;
    gcfg.ps_mode      = gpu_fx::kRv2PsModePdxParticle;
    gcfg.texture_srv  = srv_com;
    gcfg.sampler      = static_cast<com::Rv2ID3D11SamplerState*>(d3d_sampler);
    gcfg.depth_enable = depth_enable;
    g_fx.engine.set_blend_group_config(gid, gcfg);
    return gid;
}

// Validates that a `CPdxParticleCurve` is either the vanilla `0x001726a0` no-op
// or `0x01d23f50` (`OverLifeCurveEval`) with 100% `domain == 3` (`age / lifetime`) modifiers.
inline bool validate_over_life_curve_domain3(
    const void* curve_obj,
    bool*       out_is_active,
    FnOverLifeCurveEval* out_fn) noexcept
{
    *out_is_active = false;
    *out_fn        = nullptr;
    if (!curve_obj || g_fx.exe_base == 0u) return false;

    const auto curve_v = ::mts::sdk::ParticleCurveConstView<v462::CPdxParticleCurveLayout>::from_raw(curve_obj);
    const uintptr_t fn_va = curve_v.over_life_fn();
    if (fn_va == (g_fx.exe_base + v462_fx::kRvaCurveOverLifeNoop)) {
        return true;
    }
    if (!g_fx.over_life_sig_ok || fn_va != (g_fx.exe_base + v462_fx::kRvaCurveOverLifeActive)) {
        return false;
    }

    const int32_t mod_cnt = curve_v.modifier_count();
    if (mod_cnt == 0) {
        return true;
    }
    if (mod_cnt < 0 || mod_cnt > 16) {
        return false;
    }

    const void* const* mods = curve_v.modifiers_ptr();
    if (!mods || !mts_is_readable_range(reinterpret_cast<uintptr_t>(mods), static_cast<size_t>(mod_cnt) * sizeof(void*))) {
        return false;
    }

    for (int32_t m = 0; m < mod_cnt; ++m) {
        const void* mod = mods[m];
        if (!mod || !mts_is_readable_range(reinterpret_cast<uintptr_t>(mod), v462::CPdxCurveModifierLayout::kKnownExactSize)) {
            return false;
        }
        const auto mod_v = ::mts::sdk::CurveModifierConstView<v462::CPdxCurveModifierLayout>::from_raw(mod);
        const int32_t dom = mod_v.domain();
        const int32_t op  = mod_v.op();
        const uint8_t lp  = mod_v.loop_flag();
        const float   end = mod_v.domain_end();

        if (dom != v462_fx::kCurveDomainNormParticleLife) {
            return false; // Depends on emitter_age or unnormalized seconds -> conservative CPU fallback!
        }
        if (op < 0 || op > v462_fx::kCurveModMaxSupportedOp) {
            return false;
        }
        if (lp != 0u && end < 0.25f) {
            return false; // High-frequency loop (>4 cycles/lifetime) -> conservative CPU fallback!
        }
    }

    *out_is_active = true;
    *out_fn        = reinterpret_cast<FnOverLifeCurveEval>(fn_va);
    return true;
}

// Resolves & bakes a `CPdxParticleEmitterDef` on `TR_0_MAIN`.
// Returns:
//   `true`  if `def` reached terminal classification (`kDefStateReady` or `kDefStateFallback`),
//   `false` if `def` is still waiting on async texture load (`kDefStateUnresolved`).
bool try_resolve_and_bake_emitter_def_main_thread(
    const void* renderer,
    const void* tex_group,
    const void* emitter_def) noexcept
{
    DefLutRecord* rec = get_or_insert_def_record_main_thread(emitter_def);
    if (!rec) return true;

    const int32_t cur_st = rec->state.load(std::memory_order_relaxed);
    if (cur_st != kDefStateUnresolved) {
        return true;
    }

    auto mark_fallback = [&]() noexcept -> bool {
        rec->state.store(kDefStateFallback, std::memory_order_release);
        g_fx.defs_marked_fallback.fetch_add(1u, std::memory_order_relaxed);
        g_fx.scene_has_native_emitters.store(1u, std::memory_order_relaxed);
        return true;
    };

    // 1. Structural eligibility checks (leaf 2D camera-facing billboard with zero force fields;
    //    note `[def + 0x89d]` is a ribbon-only flag read at `0x01c4a211` inside `DrawParticleRibbons`,
    //    whereas `NO_BILLBOARD` 3D-oriented quads in `gfx/FX/particle.shader` are uniquely identified
    //    by `RasterizerStateNoCulling` (`CullMode == CULL_NONE`) checked via `is_d3d_rs_cull_none` below!)
    const int32_t sub_cnt   = ::mts::sdk::read_field<int32_t>(emitter_def, v462::CPdxParticleEmitterDefLayout::kSubDefCountOffset);
    const uint8_t is_ribbon = ::mts::sdk::read_field<uint8_t>(emitter_def, v462::CPdxParticleEmitterDefLayout::kIsRibbonOffset);
    const auto def_v = ::mts::sdk::ParticleEmitterDefConstView<v462::CPdxParticleEmitterDefLayout>::from_raw(emitter_def);
    const int32_t force_cnt = def_v.force_count();
    const int32_t bidx      = ::mts::sdk::read_field<int32_t>(emitter_def, v462::CPdxParticleEmitterDefLayout::kBucketIdxOffset);
    const int32_t max_p     = ::mts::sdk::read_field<int32_t>(emitter_def, v462::CPdxParticleEmitterDefLayout::kMaxParticlesOffset);

    if (sub_cnt > 0 || is_ribbon != 0u || force_cnt > 0 ||
        bidx < 0 || bidx > 4096 || max_p <= 0) {
        return mark_fallback();
    }

    // 2. Validate material states (reject NO_BILLBOARD CULL_NONE shaders) & resolve real atlas SRV
    void* tex_mgr  = read_ptr_field(renderer, v462::CPdxParticleRendererLayout::kTexMgrOffset);
    void* mat_base = read_ptr_field(renderer, v462::CPdxParticleRendererLayout::kMatBaseOffset);
    const auto* mat_indices = static_cast<const int32_t*>(
        read_ptr_field(tex_group, v462::CPdxParticleTexGroupLayout::kMatIndicesOffset));
    const auto* tex_entries = static_cast<const uint8_t*>(
        read_ptr_field(tex_group, v462::CPdxParticleTexGroupLayout::kTexEntriesOffset));
    if (!tex_mgr || !mat_base || !mat_indices || !tex_entries) {
        return false;
    }
    const uint8_t* tex_entry = tex_entries + static_cast<size_t>(bidx) * v462::CPdxParticleTexBucketEntryLayout::kKnownExactSize;
    if (!mts_is_readable_range(reinterpret_cast<uintptr_t>(&mat_indices[bidx]), sizeof(int32_t)) ||
        !mts_is_readable_range(reinterpret_cast<uintptr_t>(tex_entry), v462::CPdxParticleTexBucketEntryLayout::kKnownExactSize)) {
        return mark_fallback();
    }

    const int32_t mat_idx = mat_indices[bidx];
    const void* mat_entry = (mat_idx < 0)
        ? reinterpret_cast<const void*>(g_fx.exe_base + kRvaGlobalDefaultMatEntry)
        : (static_cast<const uint8_t*>(mat_base) +
           v462::CPdxParticleMatTableLayout::kFirstEntryOffset.bytes() +
           static_cast<size_t>(mat_idx) * v462::CPdxParticleMatEntryLayout::kKnownExactSize);
    if (!mts_is_readable_range(reinterpret_cast<uintptr_t>(mat_entry),
                               v462::CPdxParticleMatEntryLayout::kKnownExactSize)) {
        return mark_fallback();
    }

    void* state2_w = read_ptr_field(mat_entry, v462::CPdxParticleMatEntryLayout::kState2Offset);
    void* d3d_rs   = (state2_w && mts_is_readable_range(reinterpret_cast<uintptr_t>(state2_w), sizeof(void*)))
                         ? read_ptr_field(state2_w, v462::SGfxStateObjectWrapperLayout::kD3dStateOffset)
                         : nullptr;
    if (is_d3d_rs_cull_none(d3d_rs)) {
        return mark_fallback(); // Effect Particle*NoBillboard -> 3D oriented quad, conservative CPU fallback!
    }

    // 3. Validate all Section C curves before touching textures or allocating a LUT slot
    const void* c_size  = def_v.size_curve_ptr();
    const void* c_roll  = def_v.roll_curve_ptr();
    const void* c_spinz = def_v.spin_z_curve_ptr();
    const void* c_col[4] = {
        def_v.color0_curve_ptr(),
        def_v.color1_curve_ptr(),
        def_v.color2_curve_ptr(),
        def_v.color3_curve_ptr(),
    };

    bool size_on = false, roll_on = false, spin_on = false, col_on[4]{};
    FnOverLifeCurveEval fn_size = nullptr, fn_roll = nullptr, fn_spin = nullptr, fn_col[4]{};

    if (!validate_over_life_curve_domain3(c_size,  &size_on, &fn_size) ||
        !validate_over_life_curve_domain3(c_roll,  &roll_on, &fn_roll) ||
        !validate_over_life_curve_domain3(c_spinz, &spin_on, &fn_spin)) {
        return mark_fallback();
    }
    if (roll_on && spin_on) {
        return mark_fallback();
    }
    for (int c = 0; c < 4; ++c) {
        if (!validate_over_life_curve_domain3(c_col[c], &col_on[c], &fn_col[c])) {
            return mark_fallback();
        }
    }

    // 4. Resolve real D3D11 texture SRV & blend group (wait in Unresolved if texture still streaming!)
    const auto tex_entry_v   = ::mts::sdk::ParticleTexBucketEntryConstView<v462::CPdxParticleTexBucketEntryLayout>::from_raw(tex_entry);
    const int32_t tex_key    = tex_entry_v.tex_key();
    if (tex_key < 0) {
        return mark_fallback();
    }

    void* gfx_tex = resolve_tex_fast_readonly(tex_mgr, tex_key);
    if (!gfx_tex && g_fx.fn_get_tex_by_key) {
        gfx_tex = g_fx.fn_get_tex_by_key(tex_mgr, tex_key);
    }
    void* d3d_srv = resolve_tex_d3d_srv(gfx_tex);
    if (d3d_srv != nullptr && !mts_is_readable_range(reinterpret_cast<uintptr_t>(d3d_srv), sizeof(void*))) {
        d3d_srv = nullptr;
    }
    if (d3d_srv == nullptr) {
        // Texture not yet resident in SGfxTextureManager; keep Unresolved (native CPU renders meanwhile, 0 white balls!)
        return false;
    }

    void* state1_w = read_ptr_field(mat_entry, v462::CPdxParticleMatEntryLayout::kState1Offset);
    void* d3d_bs   = (state1_w && mts_is_readable_range(reinterpret_cast<uintptr_t>(state1_w), sizeof(void*)))
                         ? read_ptr_field(state1_w, v462::SGfxStateObjectWrapperLayout::kD3dStateOffset)
                         : nullptr;
    void* state3_w = read_ptr_field(mat_entry, v462::CPdxParticleMatEntryLayout::kState3Offset);
    void* d3d_ds   = (state3_w && mts_is_readable_range(reinterpret_cast<uintptr_t>(state3_w), sizeof(void*)))
                         ? read_ptr_field(state3_w, v462::SGfxStateObjectWrapperLayout::kD3dStateOffset)
                         : nullptr;

    const uint32_t blend_mode   = classify_d3d_blend_mode(d3d_bs);
    const bool     depth_enable = is_d3d_ds_depth_enabled(d3d_ds);
    const uint32_t gid          = get_or_register_pdx_blend_group(
        d3d_srv, g_fx.linear_wrap_sampler.get(), blend_mode, depth_enable);
    if (gid == 0u) {
        return mark_fallback();
    }

    if (g_fx.next_def_lut_id >= gpu_fx::kMaxEmitterDefLuts) {
        return mark_fallback();
    }

    // 5. Bake 64-step uniform curve LUT by calling the vanilla `[curve + 0x08]` virtual functions directly!
    alignas(16) float age_64[gpu_fx::kRv2LutSteps]{};
    alignas(16) float life_64[gpu_fx::kRv2LutSteps]{};
    alignas(16) float zero_64[gpu_fx::kRv2LutSteps]{};
    alignas(16) float one_64[gpu_fx::kRv2LutSteps]{};
    alignas(16) float c255_64[gpu_fx::kRv2LutSteps]{};
    alignas(16) float y0[gpu_fx::kRv2LutSteps]{};
    alignas(16) float y1[gpu_fx::kRv2LutSteps]{};

    for (uint32_t k = 0u; k < gpu_fx::kRv2LutSteps; ++k) {
        age_64[k]  = static_cast<float>(k) * (1.0f / 63.0f);
        life_64[k] = 1.0f;
        zero_64[k] = 0.0f;
        one_64[k]  = 1.0f;
        c255_64[k] = 255.0f;
    }
    uint64_t dummy_rng[4] = {0x9E3779B97F4A7C15ULL, 0xBF58476D1CE4E5B9ULL, 1ULL, 1ULL};

    gpu_fx::Rv2GpuEmitterDefLut lut = gpu_fx::Rv2GpuEmitterDefLut::make_neutral();

    const float hpw  = tex_entry_v.half_pix_w();
    const float hph  = tex_entry_v.half_pix_h();
    const float cols = std::max(1.0f, tex_entry_v.cols());
    const float rows = std::max(1.0f, tex_entry_v.rows());
    lut.uv_half_pix_rows_cols = {hpw, hph, cols, rows};

    const int32_t tx_i = std::max(1, def_v.tiles_x());
    const int32_t ty_i = std::max(1, def_v.tiles_y());
    const uint8_t anim = def_v.anim_sheet();
    const float   cyc  = def_v.anim_cycles();

    lut.tiles_x     = static_cast<uint32_t>(tx_i);
    lut.tiles_y     = static_cast<uint32_t>(ty_i);
    lut.anim_cycles = (cyc > 0.0f) ? cyc : 0.0f;
    lut.flags       = gpu_fx::kRv2LutFlagValid |
                      ((anim != 0u) ? gpu_fx::kRv2LutFlagAnimSheet : 0u) |
                      (roll_on ? gpu_fx::kRv2LutFlagRollCurve : 0u);

    if (size_on && fn_size) {
        fn_size(c_size, dummy_rng, 0.0f, zero_64, 4u, y0, gpu_fx::kRv2LutSteps, 4u, age_64, life_64);
        fn_size(c_size, dummy_rng, 0.0f, one_64,  4u, y1, gpu_fx::kRv2LutSteps, 4u, age_64, life_64);
        for (uint32_t k = 0u; k < gpu_fx::kRv2LutSteps; ++k) {
            lut.kin_sb[k].x = y1[k] - y0[k];
            lut.kin_sb[k].y = y0[k];
        }
    }

    if (roll_on && fn_roll) {
        fn_roll(c_roll, dummy_rng, 0.0f, zero_64, 4u, y0, gpu_fx::kRv2LutSteps, 4u, age_64, life_64);
        fn_roll(c_roll, dummy_rng, 0.0f, one_64,  4u, y1, gpu_fx::kRv2LutSteps, 4u, age_64, life_64);
        for (uint32_t k = 0u; k < gpu_fx::kRv2LutSteps; ++k) {
            lut.kin_sb[k].z = y1[k] - y0[k];
            lut.kin_sb[k].w = y0[k] * kDegToRad;
        }
    } else if (spin_on && fn_spin) {
        fn_spin(c_spinz, dummy_rng, 0.0f, zero_64, 4u, y0, gpu_fx::kRv2LutSteps, 4u, age_64, life_64);
        fn_spin(c_spinz, dummy_rng, 0.0f, one_64,  4u, y1, gpu_fx::kRv2LutSteps, 4u, age_64, life_64);
        for (uint32_t k = 0u; k < gpu_fx::kRv2LutSteps; ++k) {
            lut.kin_sb[k].z = y1[k] - y0[k];
            lut.kin_sb[k].w = y0[k] * kDegToRad;
        }
    }

    for (int c = 0; c < 4; ++c) {
        if (!col_on[c] || !fn_col[c]) continue;
        fn_col[c](c_col[c], dummy_rng, 0.0f, zero_64, 4u, y0, gpu_fx::kRv2LutSteps, 4u, age_64, life_64);
        fn_col[c](c_col[c], dummy_rng, 0.0f, c255_64, 4u, y1, gpu_fx::kRv2LutSteps, 4u, age_64, life_64);
        const int dst_ch = g_fx.color_chan_map[c] & 3;
        for (uint32_t k = 0u; k < gpu_fx::kRv2LutSteps; ++k) {
            const float sc = (y1[k] - y0[k]) * (1.0f / 255.0f);
            const float bi = y0[k] * (1.0f / 255.0f);
            (&lut.col_scale[k].x)[dst_ch] = sc;
            (&lut.col_bias[k].x)[dst_ch]  = bi;
        }
    }

    float tg_scale = ::mts::sdk::read_field<float>(tex_group, v462::CPdxParticleTexGroupLayout::kGroupScaleOffset);
    if (!(tg_scale > 1e-6f)) {
        tg_scale = 1.0f;
    }

    const uint32_t lut_id = g_fx.next_def_lut_id++;
    if (!g_fx.engine.set_emitter_def_lut(lut_id, lut)) {
        return mark_fallback();
    }

    rec->def_lut_id      = static_cast<uint16_t>(lut_id);
    rec->blend_group_id  = static_cast<uint16_t>(gid);
    rec->tex_group_scale = tg_scale;
    rec->roll_curve_on   = roll_on;
    rec->state.store(kDefStateReady, std::memory_order_release);
    g_fx.defs_baked_ready.fetch_add(1u, std::memory_order_relaxed);
    return true;
}

void scan_pass_groups_and_bake_defs_main_thread(const void* renderer) noexcept {
    if (!renderer || g_fx.exe_base == 0u) return;

    auto inspect_pass_group = [&](const uint8_t* pg) noexcept {
        if (!pg) return;
        const void* tex_group = read_ptr_field(pg, v462::CPdxParticlePassGroupLayout::kTexGroupOffset);
        const auto* objs = static_cast<void* const*>(
            read_ptr_field(pg, v462::CPdxParticlePassGroupLayout::kObjectsPtrOffset));
        const int32_t obj_cnt = ::mts::sdk::read_field<int32_t>(
            pg, v462::CPdxParticlePassGroupLayout::kObjectCountOffset);
        if (!tex_group || !objs || obj_cnt <= 0 || obj_cnt > 65536) return;

        for (int32_t oi = 0; oi < obj_cnt; ++oi) {
            const void* obj = objs[oi];
            if (!obj) continue;
            const uint8_t flags = ::mts::sdk::read_field<uint8_t>(obj, v462::CPdxParticleSysObjLayout::kFlagsOffset);
            if ((flags & 1u) == 0u) continue;
            const void* sys = read_ptr_field(obj, v462::CPdxParticleSysObjLayout::kSysInstOffset);
            if (!sys) continue;

            const void* sys_def = read_ptr_field(sys, v462::CPdxParticleSystemInstanceLayout::kSysDefOffset);
            const int32_t em_cnt = ::mts::sdk::read_field<int32_t>(
                sys, v462::CPdxParticleSystemInstanceLayout::kEmitterCountOffset);
            if (!sys_def || em_cnt <= 0 || em_cnt > 256) continue;

            bool already_done = false;
            for (const auto& p : g_fx.resolved_sys_defs) {
                if (p.sys_def == sys_def && p.tex_group == tex_group) {
                    already_done = true;
                    break;
                }
            }
            if (already_done) continue;

            const auto* def_base = static_cast<const uint8_t*>(
                read_ptr_field(sys_def, v462::CPdxParticleSystemDefLayout::kEmitterDefsPtrOffset));
            if (!def_base) continue;

            bool all_terminal = true;
            for (int32_t k = 0; k < em_cnt; ++k) {
                const void* def = def_base + static_cast<size_t>(k) * kRootEmitterDefBytes;
                if (!try_resolve_and_bake_emitter_def_main_thread(renderer, tex_group, def)) {
                    all_terminal = false;
                }
            }
            if (all_terminal && g_fx.resolved_sys_defs.size() < 4096u) {
                g_fx.resolved_sys_defs.push_back({sys_def, tex_group});
            }
        }
    };

    // Walk ALL `CPdxParticlePassGroups[0..4] (0x02ad9dd8 + pass * 0x18)` groups across the 5 main 3D
    // scene passes rendered in `0x00a3bbe0` (`pass 0` background/stars, `pass 1` main 3D ships/thrusters/
    // explosions/weapons, `pass 2..4` 3D overlays), strictly excluding `pass 5` and `pass 6` (portraits)!
    for (size_t pass = 0u; pass < v462_fx::kScene3dPassCount; ++pass) {
        const auto* pass_grp_hdr = reinterpret_cast<const uint8_t*>(
            g_fx.exe_base + kRvaPassGroupsBase + pass * v462::CPdxParticlePassListLayout::kKnownExactSize);
        if (mts_is_readable_range(reinterpret_cast<uintptr_t>(pass_grp_hdr), v462::CPdxParticlePassListLayout::kKnownExactSize)) {
            const auto* grp_arr = static_cast<const uint8_t*>(
                read_ptr_field(pass_grp_hdr, v462::CPdxParticlePassListLayout::kDataPtrOffset));
            const int32_t total_grps = ::mts::sdk::read_field<int32_t>(
                pass_grp_hdr, v462::CPdxParticlePassListLayout::kCountOffset);
            if (grp_arr && total_grps > 0 && total_grps <= 4096) {
                for (int32_t gidx = 0; gidx < total_grps; ++gidx) {
                    inspect_pass_group(grp_arr + static_cast<size_t>(gidx) * v462::CPdxParticlePassGroupLayout::kKnownExactSize);
                }
            }
        }
    }
}

inline void populate_camera_cb(const void* camera, float dt_real, bool paused, Rv2GpuCameraCB& cb) noexcept {
    cb = Rv2GpuCameraCB{};
    if (!camera) return;

    read_float16_at(camera, v462::SCameraLayout::kViewProj0Offset, &cb.view_proj.row[0].x);

    float view_m[16]{};
    read_float16_at(camera, v462::SCameraLayout::kViewMat0Offset, view_m);

    auto norm3 = [](float x, float y, float z, float fx, float fy, float fz) noexcept -> Rv2Float4 {
        const float len = std::sqrt(x * x + y * y + z * z);
        if (len > 1e-5f) {
            const float inv = 1.0f / len;
            return {x * inv, y * inv, z * inv, 0.0f};
        }
        return {fx, fy, fz, 0.0f};
    };

    cb.cam_right_dt = norm3(view_m[0], view_m[4], view_m[8],  1.0f, 0.0f, 0.0f);
    cb.cam_up_alpha = norm3(view_m[1], view_m[5], view_m[9],  0.0f, 1.0f, 0.0f);
    cb.cam_fwd_far  = norm3(view_m[2], view_m[6], view_m[10], 0.0f, 0.0f, 1.0f);

    float cam_pos[3]{};
    std::memcpy(cam_pos, field_ptr(camera, v462::SCameraLayout::kCamPosXOffset), sizeof(cam_pos));
    cb.cam_pos_time   = {cam_pos[0], cam_pos[1], cam_pos[2], 0.0f};
    cb.cam_right_dt.w = paused ? 0.0f : dt_real;
    cb.cam_up_alpha.w = 1.0f;
    cb.cam_fwd_far.w  = 100000.0f;

    float raw_planes[16]{};
    read_float16_at(camera, v462::SCameraLayout::kFrustumPlanes0Offset, raw_planes);
    for (int p = 0; p < 4; ++p) {
        const float nx = -raw_planes[p * 4 + 0];
        const float ny = -raw_planes[p * 4 + 1];
        const float nz = -raw_planes[p * 4 + 2];
        const float d  = -raw_planes[p * 4 + 3];
        const float l  = std::sqrt(nx * nx + ny * ny + nz * nz);
        if (l > 1e-6f) {
            const float inv = 1.0f / l;
            cb.frustum_planes[p] = {nx * inv, ny * inv, nz * inv, d * inv};
        } else {
            cb.frustum_planes[p] = {0.0f, 0.0f, 0.0f, 1e9f};
        }
    }
    cb.frustum_planes[4] = {0.0f, 0.0f, 0.0f, 1e9f};
    cb.frustum_planes[5] = {0.0f, 0.0f, 0.0f, 1e9f};
}

// ============================================================================
// Particle Birth Extraction Helper (`p92` base attributes + `p40` birth pos/tile)
// NEVER reads unevaluated `p40` size, RGBA8, or Yaw!
// ============================================================================

inline void extract_particles_from_p92_to_tls(
    TlsFxScratch*       scratch,
    const uint8_t*      p92_base,
    const uint8_t*      p40_base,
    int32_t             count,
    const float*        sys_world_mat,
    uint8_t             local_space,
    float               alpha_mult,
    uint16_t            gpu_em_slot,
    const DefLutRecord& def_rec,
    bool                is_migration,
    float*              out_max_rem_life) noexcept
{
    if (!scratch || !p92_base || !p40_base || count <= 0 ||
        def_rec.def_lut_id == 0u || def_rec.blend_group_id == 0u) {
        return;
    }

    float m[16]{};
    float obj_scale = 1.0f;
    if (local_space != 0u && sys_world_mat != nullptr) {
        std::memcpy(m, sys_world_mat, sizeof(m));
        const float sx = std::sqrt(m[0] * m[0] + m[1] * m[1] + m[2] * m[2]);
        if (sx > 1e-5f) obj_scale = sx;
    }

    // Matches RenderParticles (0x01c4b7b4..0x01c4b7d5) & CollectSystemForRender (0x01e96640):
    //   - World-space (`local_space == 0`): SpawnParticles already scaled by `sys->scale`; `Scale.x = tex_group_scale`
    //   - Local-space (`local_space != 0`): `Scale.x = Scale.y = tex_group_scale * sys_obj_scale`
    const float tg_scale       = def_rec.tex_group_scale;
    const float eff_scale      = (local_space != 0u) ? (tg_scale * obj_scale) : tg_scale;
    const float half_eff_scale = 0.5f * eff_scale;
    const float eff_alpha_mult = (alpha_mult < 1.0f) ? std::max(0.0f, alpha_mult) : 1.0f;
    const uint32_t packed_eb   = gpu_fx::rv2_pack_emitter_blend(gpu_em_slot, def_rec.blend_group_id);

    const size_t tls_spawn_limit = std::max<size_t>(4096u, g_fx.cfg.max_spawn_events / 4u);
    float max_rem = *out_max_rem_life;

    for (int32_t i = 0; i < count; ++i) {
        const uint8_t* p92 = p92_base + static_cast<size_t>(i) * v462::CPdxParticleSlotLayout::kKnownExactSize;

        const float life_full = ::mts::sdk::read_field<float>(p92, v462::CPdxParticleSlotLayout::kLifetimeOffset);
        const float age_now   = is_migration
                                    ? std::max(0.0f, ::mts::sdk::read_field<float>(p92, v462::CPdxParticleSlotLayout::kAgeOffset))
                                    : 0.0f;
        const float rem_life  = life_full - age_now;
        if (!(life_full > 1e-4f) || !(rem_life > 1e-4f)) {
            ++scratch->life_zero;
            continue;
        }
        ++scratch->life_ok;
        if (rem_life > max_rem) max_rem = rem_life;

        if (scratch->spawns.size() >= tls_spawn_limit) {
            continue;
        }

        const uint8_t* p40 = p40_base + static_cast<size_t>(i) * v462::CPdxParticleRenderSlotLayout::kKnownExactSize;

        // SpawnParticles (0x01e8b16e..0x01e8b19b & 0x01e8b2a1..0x01e8b2db) writes birth pos & sub-UV tile into p40
        float px = ::mts::sdk::read_field<float>(p40, v462::CPdxParticleRenderSlotLayout::kPosXOffset);
        float py = ::mts::sdk::read_field<float>(p40, v462::CPdxParticleRenderSlotLayout::kPosYOffset);
        float pz = ::mts::sdk::read_field<float>(p40, v462::CPdxParticleRenderSlotLayout::kPosZOffset);
        const auto p92_v = ::mts::sdk::ParticleSlotConstView<v462::CPdxParticleSlotLayout>::from_raw(p92);
        const auto p40_v = ::mts::sdk::ParticleRenderSlotConstView<v462::CPdxParticleRenderSlotLayout>::from_raw(p40);
        const uint8_t tile_x = p40_v.tile_x();
        const uint8_t tile_y = p40_v.tile_y();

        // Read birth velocity, base size, base Roll (deg), base SpinZ (deg/s), and base RGBA floats 100% from p92!
        float vx = ::mts::sdk::read_field<float>(p92, v462::CPdxParticleSlotLayout::kVelXOffset);
        float vy = ::mts::sdk::read_field<float>(p92, v462::CPdxParticleSlotLayout::kVelYOffset);
        float vz = ::mts::sdk::read_field<float>(p92, v462::CPdxParticleSlotLayout::kVelZOffset);

        const float base_size     = std::max(0.0f, p92_v.base_size());
        const float base_spin_rad = p92_v.base_spin_z_deg() * kDegToRad;
        float base_roll_rad       = p92_v.base_roll_deg() * kDegToRad;
        if (is_migration && !def_rec.roll_curve_on) {
            base_roll_rad = p40_v.roll_deg() * kDegToRad;
        }

        const float raw_c[4] = {
            p92_v.base_col_0(),
            p92_v.base_col_1(),
            p92_v.base_col_2(),
            p92_v.base_col_3(),
        };
        float base_rgba[4]{};
        for (int c = 0; c < 4; ++c) {
            const int dst = g_fx.color_chan_map[c] & 3;
            base_rgba[dst] = std::clamp(raw_c[c], 0.0f, 255.0f) * (1.0f / 255.0f);
        }

        if (local_space != 0u && sys_world_mat != nullptr) {
            // `sys_world_mat` 3x3 rows carry `sys_obj_scale`, so multiplying by `tg_scale` produces
            // `R_unit * (local_pos * tg_scale * sys_obj_scale) + T` matching `particle.shader` 1:1!
            const float wx = (px * m[0] + py * m[4] + pz * m[8])  * tg_scale + m[12];
            const float wy = (px * m[1] + py * m[5] + pz * m[9])  * tg_scale + m[13];
            const float wz = (px * m[2] + py * m[6] + pz * m[10]) * tg_scale + m[14];
            px = wx; py = wy; pz = wz;

            const float wvx = (vx * m[0] + vy * m[4] + vz * m[8])  * tg_scale;
            const float wvy = (vx * m[1] + vy * m[5] + vz * m[9])  * tg_scale;
            const float wvz = (vx * m[2] + vy * m[6] + vz * m[10]) * tg_scale;
            vx = wvx; vy = wvy; vz = wvz;
        }

        const float base_half_sz  = base_size * half_eff_scale;
        const float init_age_frac = is_migration ? std::clamp(age_now / life_full, 0.0f, 0.99f) : 0.0f;

        Rv2ParticleSpawnEvent ev{};
        ev.pos_size       = {px, py, pz, base_half_sz};
        ev.vel_rot        = {vx, vy, vz, base_roll_rad};
        ev.color_rgba     = {base_rgba[0], base_rgba[1], base_rgba[2], base_rgba[3]};
        ev.lifetime_s     = life_full;
        ev.blend_group_id = packed_eb;
        ev.burst_count    = gpu_fx::rv2_pack_lut_spawn_kin(base_spin_rad, half_eff_scale);
        ev.seed_and_flags = gpu_fx::rv2_pack_lut_spawn_meta(
            def_rec.def_lut_id, tile_x, tile_y, eff_alpha_mult, init_age_frac);
        scratch->spawns.push_back(ev);
    }
    *out_max_rem_life = max_rem;
}

// ============================================================================
// Exclusive Detour 1: UpdateSingleEmitter (0x01e8fc00)
//   - Only takes over verified, baked 2D billboard leaf emitters (`kDefStateReady`)
//     with real `def_lut_id >= 1` and real `blend_group_id >= 1`!
//   - Unresolved / ribbon / sub-emitter / NO_BILLBOARD / force-coupled / custom-curve
//     emitters run 100% vanilla CPU (`orig_update_emitter` + `orig_collect_emitter`).
// ============================================================================

void __fastcall hk_update_single_emitter(
    void*       sys,
    const void* sys_world_mat,
    float       dt_eff,
    int32_t     r9d_flag,
    uint8_t     can_spawn,
    const void* emitter_def,
    void*       emitter)
{
    if (!fleet_scene_enabled() || !g_fx.active.load(std::memory_order_acquire) ||
        !g_fx.engine_ready.load(std::memory_order_acquire) ||
        g_fx.multiplayer_blocked.load(std::memory_order_relaxed) ||
        !sys || !sys_world_mat || !emitter_def || !emitter || !g_fx.fn_spawn_particles) {
        g_fx.em_update_fb_not_ready.fetch_add(1u, std::memory_order_relaxed);
        g_fx.scene_has_native_emitters.store(1u, std::memory_order_relaxed);
        g_fx.orig_update_emitter(sys, sys_world_mat, dt_eff, r9d_flag, can_spawn, emitter_def, emitter);
        return;
    }

    // Fast structural conservative fallbacks
    const int32_t sub_def_count = ::mts::sdk::read_field<int32_t>(
        emitter_def, v462::CPdxParticleEmitterDefLayout::kSubDefCountOffset);
    if (sub_def_count > 0) {
        g_fx.em_update_fb_sub.fetch_add(1u, std::memory_order_relaxed);
        g_fx.scene_has_native_emitters.store(1u, std::memory_order_relaxed);
        g_fx.orig_update_emitter(sys, sys_world_mat, dt_eff, r9d_flag, can_spawn, emitter_def, emitter);
        return;
    }

    const uint8_t is_ribbon = ::mts::sdk::read_field<uint8_t>(
        emitter_def, v462::CPdxParticleEmitterDefLayout::kIsRibbonOffset);
    if (is_ribbon != 0u) {
        g_fx.em_update_fb_ribbon.fetch_add(1u, std::memory_order_relaxed);
        g_fx.scene_has_native_emitters.store(1u, std::memory_order_relaxed);
        g_fx.orig_update_emitter(sys, sys_world_mat, dt_eff, r9d_flag, can_spawn, emitter_def, emitter);
        return;
    }

    const int32_t force_count = ::mts::sdk::ParticleEmitterDefConstView<v462::CPdxParticleEmitterDefLayout>::from_raw(
        emitter_def).force_count();
    if (force_count > 0) {
        g_fx.em_update_fb_force.fetch_add(1u, std::memory_order_relaxed);
        g_fx.scene_has_native_emitters.store(1u, std::memory_order_relaxed);
        g_fx.orig_update_emitter(sys, sys_world_mat, dt_eff, r9d_flag, can_spawn, emitter_def, emitter);
        return;
    }

    const int32_t bucket_idx = ::mts::sdk::read_field<int32_t>(
        emitter_def, v462::CPdxParticleEmitterDefLayout::kBucketIdxOffset);
    if (bucket_idx < 0) {
        g_fx.em_update_fb_other.fetch_add(1u, std::memory_order_relaxed);
        g_fx.scene_has_native_emitters.store(1u, std::memory_order_relaxed);
        g_fx.orig_update_emitter(sys, sys_world_mat, dt_eff, r9d_flag, can_spawn, emitter_def, emitter);
        return;
    }

    // Look up baked 64-step DefLutRecord (`kDefStateReady` guarantees real SRV + real BlendState + baked LUT!)
    const DefLutRecord* def_rec = find_def_record_lockfree(emitter_def);
    if (!def_rec) {
        g_fx.pending_def_scan.store(1u, std::memory_order_relaxed);
        g_fx.em_update_fb_unresolved.fetch_add(1u, std::memory_order_relaxed);
        g_fx.scene_has_native_emitters.store(1u, std::memory_order_relaxed);
        g_fx.orig_update_emitter(sys, sys_world_mat, dt_eff, r9d_flag, can_spawn, emitter_def, emitter);
        return;
    }
    const int32_t def_st = def_rec->state.load(std::memory_order_acquire);
    if (def_st != kDefStateReady || def_rec->def_lut_id == 0u || def_rec->blend_group_id == 0u) {
        if (def_st == kDefStateUnresolved) {
            g_fx.pending_def_scan.store(1u, std::memory_order_relaxed);
            g_fx.em_update_fb_unresolved.fetch_add(1u, std::memory_order_relaxed);
        } else {
            g_fx.em_update_fb_curve.fetch_add(1u, std::memory_order_relaxed);
        }
        g_fx.scene_has_native_emitters.store(1u, std::memory_order_relaxed);
        g_fx.orig_update_emitter(sys, sys_world_mat, dt_eff, r9d_flag, can_spawn, emitter_def, emitter);
        return;
    }

    const int32_t p92_cap = ::mts::sdk::read_field<int32_t>(emitter, v462::CPdxParticleEmitterLayout::kP92CapOffset);
    const int32_t p40_cap = ::mts::sdk::read_field<int32_t>(emitter, v462::CPdxParticleEmitterLayout::kP40CapOffset);
    const uint8_t* p92_ptr = static_cast<const uint8_t*>(
        read_ptr_field(emitter, v462::CPdxParticleEmitterLayout::kParticlesPtrOffset));
    const uint8_t* p40_ptr = static_cast<const uint8_t*>(
        read_ptr_field(emitter, v462::CPdxParticleEmitterLayout::kRenderDataPtrOffset));
    const int32_t max_particles = ::mts::sdk::read_field<int32_t>(
        emitter_def, v462::CPdxParticleEmitterDefLayout::kMaxParticlesOffset);

    if (p92_cap <= 0 || p40_cap <= 0 || !p92_ptr || !p40_ptr || max_particles <= 0) {
        g_fx.em_update_fb_other.fetch_add(1u, std::memory_order_relaxed);
        g_fx.scene_has_native_emitters.store(1u, std::memory_order_relaxed);
        g_fx.orig_update_emitter(sys, sys_world_mat, dt_eff, r9d_flag, can_spawn, emitter_def, emitter);
        return;
    }

    const uint32_t slot = claim_or_find_emitter_slot(emitter);
    if (slot >= kMaxCpuEmitterSlots) {
        g_fx.em_update_fb_cap.fetch_add(1u, std::memory_order_relaxed);
        g_fx.scene_has_native_emitters.store(1u, std::memory_order_relaxed);
        g_fx.orig_update_emitter(sys, sys_world_mat, dt_eff, r9d_flag, can_spawn, emitter_def, emitter);
        return;
    }

    TlsFxScratch* scratch = get_tls_scratch();
    if (!scratch) {
        g_fx.em_update_fb_other.fetch_add(1u, std::memory_order_relaxed);
        g_fx.scene_has_native_emitters.store(1u, std::memory_order_relaxed);
        g_fx.orig_update_emitter(sys, sys_world_mat, dt_eff, r9d_flag, can_spawn, emitter_def, emitter);
        return;
    }

    EmitterSlotState& st = g_fx.slot_states[slot];
    const float em_age_in = ::mts::sdk::read_field<float>(
        emitter, v462::CPdxParticleEmitterLayout::kEmitterAgeOffset);
    const uint8_t local_space = ::mts::sdk::read_field<uint8_t>(
        emitter_def, v462::CPdxParticleEmitterDefLayout::kLocalSpaceOffset);
    const float alpha_mult = ::mts::sdk::read_field<float>(
        sys, v462::CPdxParticleSystemInstanceLayout::kAlphaMultOffset);
    const float* wm_f = static_cast<const float*>(sys_world_mat);

    // Detect fresh claim or mimalloc emitter address reuse -> one-time migrate any pre-existing CPU particles
    const bool is_fresh = (st.sys_ptr != sys) || (st.def_ptr != emitter_def) ||
                          (st.p92_ptr != p92_ptr) || (em_age_in + 1e-4f < st.last_em_age);
    if (is_fresh) {
        if (st.gpu_em_slot != 0u && st.gpu_pos_active) {
            Rv2GpuEmitterParams retire_ep{};
            retire_ep.emitter_slot = st.gpu_em_slot;
            retire_ep.flags        = 0u;
            scratch->emitters.push_back(retire_ep);
        }
        uint16_t gpu_slot = 0u; // World-space emitters share GPU slot 0
        if (local_space != 0u) {
            const uint32_t g = g_fx.next_local_gpu_slot.fetch_add(1u, std::memory_order_relaxed);
            gpu_slot = (g < kMaxGpuEmitterSlots) ? static_cast<uint16_t>(g) : 0u;
        }
        st.reset(sys, emitter_def, p92_ptr, em_age_in, gpu_slot, def_rec->def_lut_id, def_rec->blend_group_id);
        const int32_t existing_alive = ::mts::sdk::read_field<int32_t>(
            emitter, v462::CPdxParticleEmitterLayout::kNumAliveOffset);
        if (existing_alive > 0) {
            const int32_t mig_n = std::min(existing_alive, std::min(p92_cap, p40_cap));
            float max_rem = 0.0f;
            extract_particles_from_p92_to_tls(
                scratch, p92_ptr, p40_ptr, mig_n, wm_f, local_space, alpha_mult,
                st.gpu_em_slot, *def_rec, /*is_migration=*/true, &max_rem);
            if (max_rem > 0.0f) {
                st.record_spawn(max_rem, static_cast<uint32_t>(mig_n));
                scratch->em_migrated += static_cast<uint64_t>(mig_n);
            }
        }
    }
    st.last_seen_frame.store(g_fx.frame_seq.load(std::memory_order_relaxed), std::memory_order_relaxed);

    Rv2Float4x4 active_mat{};
    if (local_space != 0u) {
        active_mat.row[0] = {1.0f, 0.0f, 0.0f, 0.0f};
        active_mat.row[1] = {0.0f, 1.0f, 0.0f, 0.0f};
        active_mat.row[2] = {0.0f, 0.0f, 1.0f, 0.0f};
        active_mat.row[3] = {0.0f, 0.0f, 0.0f, 1.0f};
    } else {
        std::memcpy(&active_mat, wm_f, sizeof(active_mat));
    }
    const float* active_xform = &active_mat.row[0].x;

    if (st.logical_alive == 0u) {
        write_sdk_field<float>(emitter, v462::CPdxParticleEmitterLayout::kAnchorXOffset, active_mat.row[3].x);
        write_sdk_field<float>(emitter, v462::CPdxParticleEmitterLayout::kAnchorYOffset, active_mat.row[3].y);
        write_sdk_field<float>(emitter, v462::CPdxParticleEmitterLayout::kAnchorZOffset, active_mat.row[3].z);
    }

    // Section A replacement: O(1) cohort drain (0 RNG, 0 92B/40B scan)
    uint32_t logical_alive = st.advance(dt_eff);
    write_sdk_field<int32_t>(emitter, v462::CPdxParticleEmitterLayout::kNumAliveOffset, static_cast<int32_t>(logical_alive));
    write_sdk_field<int32_t>(emitter, v462::CPdxParticleEmitterLayout::kSubInstCountOffset, static_cast<int32_t>(logical_alive));

    // Section B: Exact preservation of 0x01e90246..0x01e903e5 (phase timer + rate curve + SpawnParticles RNG!)
    const float duration = ::mts::sdk::read_field<float>(emitter, v462::CPdxParticleEmitterLayout::kDurationOffset);
    if (0.0f > duration) {
        const float active_period   = ::mts::sdk::read_field<float>(emitter, v462::CPdxParticleEmitterLayout::kActivePeriodOffset);
        const float inactive_period = ::mts::sdk::read_field<float>(emitter, v462::CPdxParticleEmitterLayout::kInactivePeriodOffset);
        if (active_period > 0.0f && inactive_period > 0.0f) {
            float pt = ::mts::sdk::read_field<float>(emitter, v462::CPdxParticleEmitterLayout::kPhaseTimerOffset) + dt_eff;
            write_sdk_field<float>(emitter, v462::CPdxParticleEmitterLayout::kPhaseTimerOffset, pt);
            const int32_t estate = ::mts::sdk::read_field<int32_t>(emitter, v462::CPdxParticleEmitterLayout::kEmittingStateOffset);
            if (estate != 0) {
                if (pt > active_period) {
                    write_sdk_field<int32_t>(emitter, v462::CPdxParticleEmitterLayout::kEmittingStateOffset, 0);
                    write_sdk_field<float>(emitter, v462::CPdxParticleEmitterLayout::kPhaseTimerOffset, 0.0f);
                }
            } else {
                if (pt > inactive_period) {
                    write_sdk_field<int32_t>(emitter, v462::CPdxParticleEmitterLayout::kEmittingStateOffset, 1);
                    write_sdk_field<float>(emitter, v462::CPdxParticleEmitterLayout::kEmitterAgeOffset, dt_eff);
                    write_sdk_field<float>(emitter, v462::CPdxParticleEmitterLayout::kPhaseTimerOffset, 0.0f);
                }
            }
        }
    }

    const float cur_age = ::mts::sdk::read_field<float>(emitter, v462::CPdxParticleEmitterLayout::kEmitterAgeOffset);
    const int32_t emit_state = ::mts::sdk::read_field<int32_t>(emitter, v462::CPdxParticleEmitterLayout::kEmittingStateOffset);
    const bool age_ok = (cur_age >= 0.0f) && ((duration >= cur_age) || (0.0f > duration));

    if (age_ok && can_spawn != 0u && emit_state == 1) {
        const void* rate_curve_obj = field_ptr(emitter_def, v462::CPdxParticleEmitterDefLayout::kRateCurveFnOffset);
        const auto fn_rate = reinterpret_cast<FnRateCurveEval>(
            read_ptr_field(emitter_def, v462::CPdxParticleEmitterDefLayout::kRateCurveFnOffset));
        void* rng_ptr = field_ptr_mut(sys, v462::CPdxParticleSystemInstanceLayout::kRngState0Offset);

        float rate_out = 0.0f;
        if (fn_rate) {
            fn_rate(rate_curve_obj, rng_ptr, cur_age, 0u, 0u, &rate_out, 1u, 4u, nullptr, nullptr);
        }
        if (rate_out < 0.0f) rate_out = 0.0f;

        float accum = ::mts::sdk::read_field<float>(emitter, v462::CPdxParticleEmitterLayout::kSpawnAccumOffset) + rate_out * dt_eff;
        if (accum < 0.0f) accum = 0.0f;
        write_sdk_field<float>(emitter, v462::CPdxParticleEmitterLayout::kSpawnAccumOffset, accum);

        const int32_t want    = static_cast<int32_t>(accum);
        const int32_t cur_sub = static_cast<int32_t>(logical_alive);
        const int32_t can_add = ((cur_sub + want) <= max_particles) ? want : (max_particles - cur_sub);

        if (can_add > 0) {
            const float spawn_scale = (local_space != 0u)
                                          ? 1.0f
                                          : ::mts::sdk::read_field<float>(sys, v462::CPdxParticleSystemInstanceLayout::kScaleOffset);
            const int32_t buf_cap = std::min(p92_cap, p40_cap);
            int32_t rem = can_add;
            float max_life = 0.0f;
            while (rem > 0) {
                const int32_t chunk = std::min(rem, buf_cap);
                // Exact vanilla 0x01e887e0 writing to slot [0..chunk) -> 100% bit-exact `[sys+0x20]` RNG!
                g_fx.fn_spawn_particles(active_xform, spawn_scale, rng_ptr, emitter_def, emitter, 0, 0, chunk);
                ++scratch->spawn_calls;
                extract_particles_from_p92_to_tls(
                    scratch, p92_ptr, p40_ptr, chunk, wm_f, local_space, alpha_mult,
                    st.gpu_em_slot, *def_rec, /*is_migration=*/false, &max_life);
                rem -= chunk;
            }
            logical_alive = st.record_spawn(max_life > 0.0f ? max_life : 0.25f, static_cast<uint32_t>(can_add));
            write_sdk_field<int32_t>(emitter, v462::CPdxParticleEmitterLayout::kSubInstCountOffset, static_cast<int32_t>(logical_alive));
            write_sdk_field<int32_t>(emitter, v462::CPdxParticleEmitterLayout::kNumAliveOffset, static_cast<int32_t>(logical_alive));
            write_sdk_field<float>(emitter, v462::CPdxParticleEmitterLayout::kSpawnAccumOffset, accum - static_cast<float>(can_add));
            scratch->spawns_cap += static_cast<uint64_t>(can_add);
        }
    }

    // Always update anchor (0x01e903ec..0x01e90405) & advance emitter_age (0x01e90a5b..0x01e90a61)
    write_sdk_field<float>(emitter, v462::CPdxParticleEmitterLayout::kAnchorXOffset, active_mat.row[3].x);
    write_sdk_field<float>(emitter, v462::CPdxParticleEmitterLayout::kAnchorYOffset, active_mat.row[3].y);
    write_sdk_field<float>(emitter, v462::CPdxParticleEmitterLayout::kAnchorZOffset, active_mat.row[3].z);
    const float next_age = cur_age + dt_eff;
    write_sdk_field<float>(emitter, v462::CPdxParticleEmitterLayout::kEmitterAgeOffset, next_age);
    st.last_em_age = next_age;

    // Upload local-space emitter world_pos delta once per rendered frame
    // (and clear `emitter_prev_pos_.valid` when a local-space emitter drains to 0 alive so
    //  future intermittent bursts never inherit a stale position across idle movement; if a later
    //  sub-step in the same `ParticleMgrUpdate` spawns particles after draining, always re-activate!)
    const uint64_t cur_fseq = g_fx.frame_seq.load(std::memory_order_relaxed);
    if (st.gpu_em_slot != 0u) {
        if (logical_alive > 0u) {
            if (st.last_ep_frame != cur_fseq || !st.gpu_pos_active) {
                st.last_ep_frame  = cur_fseq;
                st.gpu_pos_active = true;
                Rv2Float4x4 wm_copy{};
                std::memcpy(&wm_copy, wm_f, sizeof(wm_copy));
                Rv2GpuEmitterParams ep{};
                ep.world_pos_drag   = {wm_copy.row[3].x, wm_copy.row[3].y, wm_copy.row[3].z, 0.0f};
                ep.force_accel_spin = {0.0f, 0.0f, 0.0f, 0.0f};
                ep.size_alpha_curve = {1.0f, 1.0f, 0.0f, 0.0f};
                ep.emitter_slot     = st.gpu_em_slot;
                ep.blend_group_id   = st.blend_group_id;
                ep.flags            = gpu_fx::kRv2EmitterFlagAlive;
                scratch->emitters.push_back(ep);
            }
        } else if (st.gpu_pos_active && st.last_ep_frame != cur_fseq) {
            st.last_ep_frame  = cur_fseq;
            st.gpu_pos_active = false;
            Rv2GpuEmitterParams ep{};
            ep.emitter_slot = st.gpu_em_slot;
            ep.flags        = 0u;
            scratch->emitters.push_back(ep);
        }
    }

    ++scratch->em_owned;
    // Section C (12 curves + ApplyForces + AABB) replaced by GPU 64-step baked EmitterDefLUT!
}

// ============================================================================
// Exclusive Detour 2: CollectEmitterForRender (0x01e96300)
//   - Skips GPU-owned leaf billboard emitters in O(1) while passing through
//     all ribbons/lasers, sub-emitters, NO_BILLBOARD, force, and unresolved emitters!
// ============================================================================

void __fastcall hk_collect_emitter_for_render(
    const void* world_mat,
    const void* emitter_def,
    void*       emitter,
    void*       quads_out,
    void*       ribbons_out,
    int32_t     max_entries,
    int32_t*    quad_count_ptr,
    int32_t*    ribbon_count_ptr)
{
    if (fleet_scene_enabled() && g_fx.active.load(std::memory_order_acquire) &&
        g_fx.engine_ready.load(std::memory_order_acquire) &&
        !g_fx.multiplayer_blocked.load(std::memory_order_relaxed) &&
        emitter != nullptr &&
        find_emitter_slot_lockfree(emitter) < kMaxCpuEmitterSlots) {
        g_fx.em_collect_skipped.fetch_add(1u, std::memory_order_relaxed);
        return;
    }
    g_fx.em_collect_passthrough.fetch_add(1u, std::memory_order_relaxed);
    g_fx.orig_collect_emitter(
        world_mat, emitter_def, emitter, quads_out, ribbons_out,
        max_entries, quad_count_ptr, ribbon_count_ptr);
}

// ============================================================================
// Trail Geometry Helpers (Batched 1-2 Draw Frustum-Culled GPUFX Trail Ribbon)
// ============================================================================

inline uint32_t pack_rgba8(float r, float g, float b, float a) noexcept {
    auto to_u8 = [](float v) noexcept -> uint32_t {
        const float c = std::clamp(v, 0.0f, 1.0f);
        return static_cast<uint32_t>(c * 255.0f + 0.5f);
    };
    return to_u8(r) | (to_u8(g) << 8u) | (to_u8(b) << 16u) | (to_u8(a) << 24u);
}

inline float pow_gamma_22(float c, uint8_t gamma_flag) noexcept {
    if (gamma_flag == 0u) return c;
    if (!(c > 0.0f)) return 0.0f;
    if (c >= 1.0f) return 1.0f;
    if (!g_fx.gamma_lut_ready) {
        for (uint32_t i = 0u; i < 256u; ++i) {
            const float x = static_cast<float>(i) * (1.0f / 255.0f);
            const float y = std::pow(x, 2.2f);
            std::memcpy(&g_fx.gamma_lut_bits[i], &y, sizeof(float));
        }
        g_fx.gamma_lut_ready = true;
    }
    const uint32_t lut_i = static_cast<uint32_t>(c * 255.0f + 0.5f) & 0xFFu;
    float out = 0.0f;
    std::memcpy(&out, g_fx.gamma_lut_bits.data() + lut_i, sizeof(float));
    return out;
}

inline bool trail_is_culled_4plane(const void* trail, float base_w, const float* planes) noexcept {
    if (!planes) return false;
    const int32_t head = ::mts::sdk::read_field<int32_t>(trail, v462::CTrailEffectLayout::kHeadOffset);
    const int32_t tail = ::mts::sdk::read_field<int32_t>(trail, v462::CTrailEffectLayout::kTailOffset);
    const uint32_t diff = static_cast<uint32_t>(head) - static_cast<uint32_t>(tail);
    if (diff <= 2u || diff > 128u) return false;

    const float* ring_pos = reinterpret_cast<const float*>(
        field_ptr(trail, v462::CTrailEffectLayout::kPosX0Offset));
    const float* live_tip = reinterpret_cast<const float*>(
        field_ptr(trail, v462::CTrailEffectLayout::kLiveTipXOffset));
    const float w_scale = ::mts::sdk::read_field<float>(trail, v462::CTrailEffectLayout::kWidthScaleOffset);
    const float margin = std::abs(base_w * w_scale) + 0.5f;

    for (int p = 0; p < 4; ++p) {
        const float nx = planes[p * 4 + 0];
        const float ny = planes[p * 4 + 1];
        const float nz = planes[p * 4 + 2];
        const float d  = planes[p * 4 + 3];
        bool all_out = (nx * live_tip[0] + ny * live_tip[1] + nz * live_tip[2] + d > margin);
        for (int32_t k = tail; all_out && k < head; ++k) {
            const uint32_t slot = static_cast<uint32_t>(k) & kTrailRingMask;
            const float* pt = ring_pos + static_cast<size_t>(slot) * 3u;
            if (nx * pt[0] + ny * pt[1] + nz * pt[2] + d <= margin) {
                all_out = false;
                break;
            }
        }
        if (all_out) return true;
    }
    return false;
}

inline void append_trail_quads(
    const void*                     trail,
    float                           base_w,
    uint8_t                         gamma_flag,
    std::vector<Rv2GpuTrailVertex>& out_verts) noexcept {
    const int32_t head = ::mts::sdk::read_field<int32_t>(trail, v462::CTrailEffectLayout::kHeadOffset);
    const int32_t tail = ::mts::sdk::read_field<int32_t>(trail, v462::CTrailEffectLayout::kTailOffset);
    const uint32_t diff = static_cast<uint32_t>(head) - static_cast<uint32_t>(tail);
    if (diff <= 2u || diff > 128u) return;

    const float* ring_pos = reinterpret_cast<const float*>(field_ptr(trail, v462::CTrailEffectLayout::kPosX0Offset));
    const float* ring_bin = reinterpret_cast<const float*>(field_ptr(trail, v462::CTrailEffectLayout::kBinormalX0Offset));
    const float* ring_alp = reinterpret_cast<const float*>(field_ptr(trail, v462::CTrailEffectLayout::kAlpha0Offset));
    const float* live_tip = reinterpret_cast<const float*>(field_ptr(trail, v462::CTrailEffectLayout::kLiveTipXOffset));
    const float  width    = base_w * ::mts::sdk::read_field<float>(trail, v462::CTrailEffectLayout::kWidthScaleOffset);

    const float cr = ::mts::sdk::read_field<float>(trail, v462::CTrailEffectLayout::kColorROffset);
    const float cg = ::mts::sdk::read_field<float>(trail, v462::CTrailEffectLayout::kColorGOffset);
    const float cb = ::mts::sdk::read_field<float>(trail, v462::CTrailEffectLayout::kColorBOffset);
    const float ca = ::mts::sdk::read_field<float>(trail, v462::CTrailEffectLayout::kColorAOffset);

    const uint32_t col_u32 = pack_rgba8(
        pow_gamma_22(cr, gamma_flag),
        pow_gamma_22(cg, gamma_flag),
        pow_gamma_22(cb, gamma_flag),
        ca);
    float col_f = 0.0f;
    std::memcpy(&col_f, &col_u32, sizeof(float));

    const float inv_span = 1.0f / static_cast<float>(diff);
    Rv2GpuTrailVertex prev_l{}, prev_r{};
    bool has_prev = false;

    auto push_pair = [&](const float* p, const float* bin, float u, float alpha) noexcept {
        const float bx = bin[0] * width;
        const float by = bin[1] * width;
        const float bz = bin[2] * width;

        Rv2GpuTrailVertex cur_l{};
        cur_l.pos_width = {p[0] - bx, p[1] - by, p[2] - bz, width};
        cur_l.color_uv  = {u, 1.0f, col_f, alpha};

        Rv2GpuTrailVertex cur_r{};
        cur_r.pos_width = {p[0] + bx, p[1] + by, p[2] + bz, width};
        cur_r.color_uv  = {u, 0.0f, col_f, alpha};

        if (has_prev) {
            out_verts.push_back(prev_l);
            out_verts.push_back(cur_l);
            out_verts.push_back(prev_r);
            out_verts.push_back(prev_r);
            out_verts.push_back(cur_l);
            out_verts.push_back(cur_r);
        }
        prev_l   = cur_l;
        prev_r   = cur_r;
        has_prev = true;
    };

    const uint32_t head_u = static_cast<uint32_t>(head);
    uint32_t prev_k = static_cast<uint32_t>(tail);
    uint32_t cur_k  = prev_k + 1u;
    uint32_t step   = 0u;
    while (cur_k != head_u) {
        const uint32_t pslot = prev_k & kTrailRingMask;
        const uint32_t cslot = cur_k & kTrailRingMask;
        push_pair(ring_pos + static_cast<size_t>(pslot) * 3u,
                  ring_bin + static_cast<size_t>(cslot) * 3u,
                  static_cast<float>(step) * inv_span,
                  std::clamp(ring_alp[pslot], 0.0f, 1.0f));
        prev_k = cur_k;
        ++cur_k;
        ++step;
    }
    const uint32_t last_slot = (head_u - 1u) & kTrailRingMask;
    const float* last_bin = ring_bin + static_cast<size_t>(last_slot) * 3u;
    push_pair(ring_pos + static_cast<size_t>(last_slot) * 3u, last_bin,
              static_cast<float>(step) * inv_span,
              std::clamp(ring_alp[last_slot], 0.0f, 1.0f));
    push_pair(live_tip, last_bin, 1.0f, 0.0f);
}

inline uint32_t resolve_viewed_gal_handle(
    const void* idler, const void* gal_pool, const void* null_gal) noexcept {
    if (!idler || !gal_pool) {
        return null_gal ? ::mts::sdk::read_field<uint32_t>(null_gal, v462::CGalacticObjectLayout::kHandleOffset) : 0u;
    }
    const int32_t idx = ::mts::sdk::read_field<int32_t>(
        idler, v462::CInGameIdlerLayout::kViewedSystemHandleOffset);
    const uint32_t cap = ::mts::sdk::read_field<uint32_t>(
        gal_pool, v462::CPdxRefDatabaseHeaderLayout::kCapacityOffset);
    const auto* slots = static_cast<const uint8_t*>(
        read_ptr_field(gal_pool, v462::CPdxRefDatabaseHeaderLayout::kSlotsOffset));
    if (idx >= 0 && static_cast<uint32_t>(idx) < cap && slots) {
        const uint8_t* sl = slots + static_cast<size_t>(idx) * v462::CPdxRefDatabaseSlotLayout::kKnownExactSize;
        const void* obj = read_ptr_field(sl, v462::CPdxRefDatabaseSlotLayout::kObjectOffset);
        if (obj) {
            return ::mts::sdk::read_field<uint32_t>(obj, v462::CGalacticObjectLayout::kHandleOffset);
        }
    }
    return null_gal ? ::mts::sdk::read_field<uint32_t>(null_gal, v462::CGalacticObjectLayout::kHandleOffset) : 0u;
}

} // namespace

// ============================================================================
// Public Lifecycle & In-Process Bridge API
// ============================================================================

OptModuleResult init_rv2_fx_bridge(const MtContext& ctx) noexcept {
    OptModuleResult res{};
    res.name = "rv2_fx";

    uint32_t ts = 0u, img_sz = 0u;
    const bool is_v462 = read_pe_identity(ctx.exe_base, &ts, &img_sz) &&
                         (ts == kPeTimeDateStamp) && (img_sz == kPeSizeOfImage);
    const Rv2Config cfg = load_rv2_config(is_v462, /*is_multiplayer=*/false);
    if (!cfg.enable || !cfg.gpu_fx) {
        res.enabled = false;
        std::snprintf(res.summary, sizeof(res.summary), "disabled (v462=%d rv2=%d gpufx=%d)",
                      is_v462 ? 1 : 0, cfg.enable ? 1 : 0, cfg.gpu_fx ? 1 : 0);
        return res;
    }

    res.enabled           = true;
    g_fx.cfg              = cfg;
    g_fx.cfg.max_emitters = kMaxGpuEmitterSlots;
    g_fx.exe_base         = ctx.exe_base;
    g_fx.log_fn           = ctx.log_fn;

    // Verify 0x01e887e0 SpawnParticles & 0x01d23f50 OverLifeCurveEval 12B signatures (called directly, never detoured)
    const uintptr_t spawn_va = ctx.exe_base + kRvaSpawnParticles;
    if (!mts_is_readable_range(spawn_va, sizeof(kSigSpawnParticles)) ||
        std::memcmp(reinterpret_cast<const void*>(spawn_va), kSigSpawnParticles, sizeof(kSigSpawnParticles)) != 0) {
        res.hooks_failed = 1u;
        std::snprintf(res.summary, sizeof(res.summary), "SpawnParticles sig mismatch");
        return res;
    }
    const uintptr_t curve_va = ctx.exe_base + v462_fx::kRvaCurveOverLifeActive;
    g_fx.over_life_sig_ok = mts_is_readable_range(curve_va, sizeof(kSigCurveOverLifeActive)) &&
                            (std::memcmp(reinterpret_cast<const void*>(curve_va),
                                         kSigCurveOverLifeActive, sizeof(kSigCurveOverLifeActive)) == 0);

    g_fx.fn_spawn_particles = reinterpret_cast<FnSpawnParticles>(spawn_va);
    g_fx.fn_get_tex_by_key  = reinterpret_cast<FnGetTextureByKey>(ctx.exe_base + kRvaGetTextureByKey);

    g_fx.def_hash_table = std::make_unique<DefHashEntry[]>(kDefHashCap);
    g_fx.def_records    = std::make_unique<DefLutRecord[]>(kMaxDefRecords);
    g_fx.hash_table     = std::make_unique<EmitterHashEntry[]>(kEmitterHashCap);
    g_fx.slot_states    = std::make_unique<EmitterSlotState[]>(kMaxCpuEmitterSlots);
    reset_def_and_emitter_tables_main_thread();

    g_fx.frame_spawns.reserve(cfg.max_spawn_events);
    g_fx.frame_emitters.reserve(16384u);
    g_fx.resolved_sys_defs.reserve(512u);
    g_fx.trail_verts_v0.reserve(65536u);
    g_fx.trail_verts_v1.reserve(16384u);

    const HookTxMark tx = mts_hook_tx_begin();

    void* orig_upd = nullptr;
    if (mts_install_detour(
            "Rv2Fx_UpdateSingleEmitter",
            ctx.exe_base + kRvaUpdateSingleEmitter,
            reinterpret_cast<void*>(&hk_update_single_emitter),
            &orig_upd,
            kSigUpdateSingleEmitter,
            sizeof(kSigUpdateSingleEmitter))) {
        g_fx.orig_update_emitter = reinterpret_cast<FnUpdateSingleEmitter>(orig_upd);
        ++res.hooks_ok;
    } else {
        ++res.hooks_failed;
    }

    void* orig_col = nullptr;
    if (mts_install_detour(
            "Rv2Fx_CollectEmitterForRender",
            ctx.exe_base + kRvaCollectEmitterForRender,
            reinterpret_cast<void*>(&hk_collect_emitter_for_render),
            &orig_col,
            kSigCollectEmitterForRender,
            sizeof(kSigCollectEmitterForRender))) {
        g_fx.orig_collect_emitter = reinterpret_cast<FnCollectEmitterForRender>(orig_col);
        ++res.hooks_ok;
    } else {
        ++res.hooks_failed;
    }

    if (res.hooks_failed != 0u) {
        mts_hook_tx_rollback(tx);
        g_fx.orig_update_emitter  = nullptr;
        g_fx.orig_collect_emitter = nullptr;
        g_fx.def_hash_table.reset();
        g_fx.def_records.reset();
        g_fx.hash_table.reset();
        g_fx.slot_states.reset();
        std::snprintf(res.summary, sizeof(res.summary), "rollback hooks_ok=%u failed=%u",
                      res.hooks_ok, res.hooks_failed);
        return res;
    }

    g_fx.hooks_ok    = true;
    g_fx.initialized = true;
    g_fx.active.store(true, std::memory_order_release);

    // Register zero-RVA-overlap in-process hooks with sibling particle/trail modules
    {
        mts::particle_update::ParticleUpdateRv2FxHooks pu_hooks{};
        pu_hooks.is_emitter_gpu_owned    = &is_emitter_gpu_owned;
        pu_hooks.should_skip_p2_dispatch = &should_skip_p2_dispatch;
        mts::particle_update::set_particle_update_rv2_fx_hooks(&pu_hooks);

        mts::particle_vb::ParticleVbRv2FxHooks vb_hooks{};
        vb_hooks.on_render_begin = &on_render_particles_begin;
        vb_hooks.on_render_end   = &on_render_particles_end;
        mts::particle_vb::set_particle_vb_rv2_fx_hooks(&vb_hooks);

        auto trail_adapter = [](
            const mts::trail_vb::TrailFrameInputs& in,
            const mts::trail_vb::TrailVbCallbacks& cbs) noexcept -> bool {
            Rv2TrailBatchInput ti{};
            ti.graphical_map       = in.graphical_map;
            ti.cam                 = in.cam;
            ti.gfx_ctx             = in.gfx_ctx;
            ti.d3d_dev             = in.d3d_dev;
            ti.d3d_ctx             = in.d3d_ctx;
            ti.ship_mgr            = in.graphical_map
                                         ? read_ptr_field(in.graphical_map, v462::CGraphicalMapLayout::kShipGfxMgrOffset)
                                         : nullptr;
            ti.idler               = in.idler;
            ti.gal_obj_pool        = in.gal_obj_pool;
            ti.null_gal_obj        = in.null_gal_obj;
            ti.tex_obj0            = in.tex0;
            ti.tex_obj1            = in.tex1;
            ti.sampler_obj         = (in.tex_slot_desc != 0u &&
                                      mts_is_readable_range(static_cast<uintptr_t>(in.tex_slot_desc), 16u))
                                         ? reinterpret_cast<void*>(static_cast<uintptr_t>(in.tex_slot_desc))
                                         : nullptr;
            ti.base_width0         = in.base_width0;
            ti.base_width1         = in.base_width1;
            ti.gamma_flag          = in.gamma_flag;
            ti.has_tail_call       = in.has_tail_call;
            ti.tail_arg1           = const_cast<void*>(in.tail_arg1);
            ti.tail_param_f32      = in.tail_param_f32;
            ti.ship_gfx_get_entity = cbs.ship_gfx_get_entity;
            ti.trail_tail_fn       = reinterpret_cast<void(*)(void*, void*, float)>(cbs.trail_tail_fn);
            return try_render_trails_batched(ti);
        };
        mts::trail_vb::set_trail_vb_rv2_fx_hook(+trail_adapter);
    }

    res.installed = true;
    std::snprintf(res.summary, sizeof(res.summary), "active (v4.6.2 V2.1 LUT-GPUFX max_p=%u cpu_em=%u curve_sig=%d)",
                  cfg.max_particles, kMaxCpuEmitterSlots, g_fx.over_life_sig_ok ? 1 : 0);
    return res;
}

void shutdown_rv2_fx_bridge(bool process_terminating) noexcept {
    g_fx.active.store(false, std::memory_order_release);
    g_fx.engine_ready.store(false, std::memory_order_release);
    mts::particle_update::set_particle_update_rv2_fx_hooks(nullptr);
    mts::particle_vb::set_particle_vb_rv2_fx_hooks(nullptr);
    mts::trail_vb::set_trail_vb_rv2_fx_hook(nullptr);

    if (g_fx.log_fn && g_fx.initialized) {
        uint64_t tot_em_owned = g_fx.em_update_owned.load(std::memory_order_relaxed);
        uint64_t tot_mig      = g_fx.em_migrated.load(std::memory_order_relaxed);
        uint64_t tot_spawns   = g_fx.spawns_captured.load(std::memory_order_relaxed);
        uint64_t tot_scalls   = g_fx.spawn_calls.load(std::memory_order_relaxed);
        uint64_t tot_lok      = g_fx.life_ok_cnt.load(std::memory_order_relaxed);
        uint64_t tot_lz       = g_fx.life_zero_cnt.load(std::memory_order_relaxed);
        {
            std::lock_guard<std::mutex> lk(g_fx.tls_list_mtx);
            for (const TlsFxScratch* s : g_fx.tls_list) {
                if (!s) continue;
                tot_em_owned += s->em_owned;
                tot_mig      += s->em_migrated;
                tot_spawns   += s->spawns_cap;
                tot_scalls   += s->spawn_calls;
                tot_lok      += s->life_ok;
                tot_lz       += s->life_zero;
            }
        }
        const auto& st = g_fx.engine.stats();
        const uint64_t f_st = g_fx.frames_stepped.load(std::memory_order_relaxed);
        const double step_avg  = (f_st > 0u) ? (rv2_qpc_to_ms(static_cast<int64_t>(g_fx.step_qpc_sum.load(std::memory_order_relaxed))) / static_cast<double>(f_st)) : 0.0;
        const double draw_avg  = (f_st > 0u) ? (rv2_qpc_to_ms(static_cast<int64_t>(g_fx.draw_qpc_sum.load(std::memory_order_relaxed))) / static_cast<double>(f_st)) : 0.0;
        const double begin_avg = (f_st > 0u) ? (rv2_qpc_to_ms(static_cast<int64_t>(g_fx.begin_qpc_sum)) / static_cast<double>(f_st)) : 0.0;
        g_fx.log_fn(
            "RV2 GPUFX V2.1 SHUTDOWN frames_step=%llu frames_draw=%llu em_owned=%llu "
            "em_fb(nr=%llu unres=%llu sub=%llu rib=%llu nobb=%llu frc=%llu crv=%llu cap=%llu oth=%llu) "
            "defs(baked=%llu fb=%llu) mig=%llu col_sk=%llu col_pt=%llu sort_sk=%llu p2_sk=%llu rp_sk=%llu "
            "spawns=%llu(calls=%llu life_ok=%llu life_z=%llu) dropped=%llu groups=%zu slots=%u/%u "
            "scans=%llu begin_avg=%.2fms step_avg=%.2fms draw_avg=%.2fms trails(f=%llu ok=%llu cull=%llu dc=%llu)",
            static_cast<unsigned long long>(f_st),
            static_cast<unsigned long long>(g_fx.frames_drawn.load(std::memory_order_relaxed)),
            static_cast<unsigned long long>(tot_em_owned),
            static_cast<unsigned long long>(g_fx.em_update_fb_not_ready.load(std::memory_order_relaxed)),
            static_cast<unsigned long long>(g_fx.em_update_fb_unresolved.load(std::memory_order_relaxed)),
            static_cast<unsigned long long>(g_fx.em_update_fb_sub.load(std::memory_order_relaxed)),
            static_cast<unsigned long long>(g_fx.em_update_fb_ribbon.load(std::memory_order_relaxed)),
            static_cast<unsigned long long>(g_fx.em_update_fb_nobb.load(std::memory_order_relaxed)),
            static_cast<unsigned long long>(g_fx.em_update_fb_force.load(std::memory_order_relaxed)),
            static_cast<unsigned long long>(g_fx.em_update_fb_curve.load(std::memory_order_relaxed)),
            static_cast<unsigned long long>(g_fx.em_update_fb_cap.load(std::memory_order_relaxed)),
            static_cast<unsigned long long>(g_fx.em_update_fb_other.load(std::memory_order_relaxed)),
            static_cast<unsigned long long>(g_fx.defs_baked_ready.load(std::memory_order_relaxed)),
            static_cast<unsigned long long>(g_fx.defs_marked_fallback.load(std::memory_order_relaxed)),
            static_cast<unsigned long long>(tot_mig),
            static_cast<unsigned long long>(g_fx.em_collect_skipped.load(std::memory_order_relaxed)),
            static_cast<unsigned long long>(g_fx.em_collect_passthrough.load(std::memory_order_relaxed)),
            static_cast<unsigned long long>(g_fx.em_sort_skipped.load(std::memory_order_relaxed)),
            static_cast<unsigned long long>(g_fx.p2_dispatch_skipped.load(std::memory_order_relaxed)),
            static_cast<unsigned long long>(g_fx.render_orig_skipped.load(std::memory_order_relaxed)),
            static_cast<unsigned long long>(tot_spawns),
            static_cast<unsigned long long>(tot_scalls),
            static_cast<unsigned long long>(tot_lok),
            static_cast<unsigned long long>(tot_lz),
            static_cast<unsigned long long>(st.total_dropped_particles),
            g_fx.blend_groups.size(),
            g_fx.next_slot.load(std::memory_order_relaxed),
            g_fx.next_local_gpu_slot.load(std::memory_order_relaxed),
            static_cast<unsigned long long>(g_fx.begin_scans),
            begin_avg, step_avg, draw_avg,
            static_cast<unsigned long long>(g_fx.trail_frames.load(std::memory_order_relaxed)),
            static_cast<unsigned long long>(g_fx.trail_drawn.load(std::memory_order_relaxed)),
            static_cast<unsigned long long>(g_fx.trail_culled.load(std::memory_order_relaxed)),
            static_cast<unsigned long long>(g_fx.trail_draws_issued.load(std::memory_order_relaxed)));
    }

    if (!process_terminating) {
        g_fx.retained_srvs.clear();
        g_fx.linear_wrap_sampler.reset();
        g_fx.linear_clamp_sampler.reset();
        g_fx.engine.shutdown();
        g_fx.def_hash_table.reset();
        g_fx.def_records.reset();
        g_fx.hash_table.reset();
        g_fx.slot_states.reset();
        std::lock_guard<std::mutex> lk(g_fx.tls_list_mtx);
        for (TlsFxScratch* s : g_fx.tls_list) {
            delete s;
        }
        g_fx.tls_list.clear();
    }
}

void append_rv2_fx_bridge_json(char* buf, size_t buf_cap, size_t* pos) noexcept {
    if (!buf || !pos || buf_cap <= 1u || *pos >= buf_cap - 1u) return;
    uint64_t tot_em_owned = g_fx.em_update_owned.load(std::memory_order_relaxed);
    uint64_t tot_spawns   = g_fx.spawns_captured.load(std::memory_order_relaxed);
    {
        std::lock_guard<std::mutex> lk(g_fx.tls_list_mtx);
        for (const TlsFxScratch* s : g_fx.tls_list) {
            if (!s) continue;
            tot_em_owned += s->em_owned;
            tot_spawns   += s->spawns_cap;
        }
    }
    const auto& st = g_fx.engine.stats();
    mts_json_appendf(
        buf, buf_cap, pos,
        "{\"enabled\":%s,\"engine_ready\":%s,\"em_owned\":%llu,\"defs_baked\":%llu,\"defs_fb\":%llu,"
        "\"em_col_skip\":%llu,\"em_sort_skip\":%llu,\"p2_skip\":%llu,\"rp_skip\":%llu,\"spawns\":%llu,"
        "\"dropped\":%llu,\"frames_step\":%llu,\"frames_draw\":%llu,\"blend_groups\":%zu,"
        "\"trail_drawn\":%llu,\"trail_culled\":%llu}",
        g_fx.active.load(std::memory_order_relaxed) ? "true" : "false",
        g_fx.engine_ready.load(std::memory_order_relaxed) ? "true" : "false",
        static_cast<unsigned long long>(tot_em_owned),
        static_cast<unsigned long long>(g_fx.defs_baked_ready.load(std::memory_order_relaxed)),
        static_cast<unsigned long long>(g_fx.defs_marked_fallback.load(std::memory_order_relaxed)),
        static_cast<unsigned long long>(g_fx.em_collect_skipped.load(std::memory_order_relaxed)),
        static_cast<unsigned long long>(g_fx.em_sort_skipped.load(std::memory_order_relaxed)),
        static_cast<unsigned long long>(g_fx.p2_dispatch_skipped.load(std::memory_order_relaxed)),
        static_cast<unsigned long long>(g_fx.render_orig_skipped.load(std::memory_order_relaxed)),
        static_cast<unsigned long long>(tot_spawns),
        static_cast<unsigned long long>(st.total_dropped_particles),
        static_cast<unsigned long long>(g_fx.frames_stepped.load(std::memory_order_relaxed)),
        static_cast<unsigned long long>(g_fx.frames_drawn.load(std::memory_order_relaxed)),
        g_fx.blend_groups.size(),
        static_cast<unsigned long long>(g_fx.trail_drawn.load(std::memory_order_relaxed)),
        static_cast<unsigned long long>(g_fx.trail_culled.load(std::memory_order_relaxed)));
}

bool is_rv2_fx_bridge_active() noexcept {
    return fleet_scene_enabled() && g_fx.active.load(std::memory_order_relaxed);
}

static std::atomic<Rv2FxSpawnForwardFn> g_fx_spawn_forward_cb{nullptr};

void set_rv2_fx_spawn_forward_cb(Rv2FxSpawnForwardFn cb) noexcept {
    g_fx_spawn_forward_cb.store(cb, std::memory_order_release);
}

void rv2_fx_on_scene_switch(uint64_t new_scene_gen, int32_t new_viewed_sys) noexcept {
    g_fx.last_viewed_sys    = new_viewed_sys;
    g_fx.last_game_state    = nullptr;
    g_fx.last_date_ticks    = -1;
    g_fx.begin_pass0_frames = 0u;
    if (!g_fx.initialized) return;

    g_fx.scene_gen = (new_scene_gen > g_fx.scene_gen) ? new_scene_gen : (g_fx.scene_gen + 1u);
    reset_def_and_emitter_tables_main_thread();
    if (g_fx.engine_ready.load(std::memory_order_acquire) && g_fx.engine.is_initialized()) {
        g_fx.engine.clear_scene(g_fx.scene_gen);
        g_fx.engine.clear_emitter_def_luts();
        seed_discard_group_zero_main_thread();
    }
    g_fx.scene_has_native_emitters.store(0u, std::memory_order_relaxed);
    g_fx.pending_def_scan.store(1u, std::memory_order_relaxed);
    g_fx.frame_spawns.clear();
    g_fx.frame_emitters.clear();
    {
        std::lock_guard<std::mutex> lk(g_fx.tls_list_mtx);
        for (TlsFxScratch* s : g_fx.tls_list) {
            if (s) {
                s->spawns.clear();
                s->emitters.clear();
            }
        }
    }
}

bool is_emitter_gpu_owned(const void* emitter) noexcept {
    if (!fleet_scene_enabled() || !g_fx.active.load(std::memory_order_relaxed) ||
        !g_fx.engine_ready.load(std::memory_order_relaxed) ||
        g_fx.multiplayer_blocked.load(std::memory_order_relaxed) ||
        !emitter) {
        return false;
    }
    if (find_emitter_slot_lockfree(emitter) < kMaxCpuEmitterSlots) {
        g_fx.em_sort_skipped.fetch_add(1u, std::memory_order_relaxed);
        return true;
    }
    return false;
}

bool should_skip_p2_dispatch() noexcept {
    if (!fleet_scene_enabled() || !g_fx.active.load(std::memory_order_relaxed) ||
        !g_fx.engine_ready.load(std::memory_order_relaxed) ||
        g_fx.multiplayer_blocked.load(std::memory_order_relaxed) ||
        g_fx.scene_has_native_emitters.load(std::memory_order_relaxed) != 0u ||
        g_fx.next_slot.load(std::memory_order_relaxed) == 0u) {
        return false;
    }
    g_fx.p2_dispatch_skipped.fetch_add(1u, std::memory_order_relaxed);
    return true;
}

bool on_render_particles_begin(void* renderer, const void* camera, int32_t pass_idx) noexcept {
    if (!fleet_scene_enabled() || !g_fx.active.load(std::memory_order_acquire) || !renderer || !camera) return false;

    bool is_mp = false, is_paused = false, is_exiting = false;
    int32_t viewed_sys = -1;
    const void* cur_gs = nullptr;
    int32_t cur_date_ticks = -1;
    check_session_state(&is_mp, &is_paused, &is_exiting, &viewed_sys, &cur_gs, &cur_date_ticks);
    g_fx.multiplayer_blocked.store(is_mp || is_exiting, std::memory_order_relaxed);
    if (is_mp || is_exiting) {
        if (g_fx.engine_ready.load(std::memory_order_relaxed)) {
            rv2_fx_on_scene_switch(g_fx.scene_gen + 1u, -1);
            if (is_mp) {
                g_fx.engine.set_enabled(false);
                g_fx.engine_ready.store(false, std::memory_order_release);
            }
        }
        return false;
    }

    void* gfx_ctx = nullptr;
    void* dev     = nullptr;
    void* imm_ctx = nullptr;
    resolve_d3d_device_and_ctx(&gfx_ctx, &dev, &imm_ctx);
    if (!dev || !imm_ctx) return false;

    // Lazy init or device-reset recovery on main render thread (`TR_0_MAIN`)
    if (!g_fx.engine.is_initialized()) {
        g_fx.engine.set_strict_capacity_fallback(false);
        if (g_fx.engine.init(static_cast<com::Rv2ID3D11Device*>(dev), g_fx.cfg, &g_fx.fallback_latch)) {
            g_fx.live_dev     = dev;
            g_fx.live_imm_ctx = imm_ctx;
            g_fx.linear_wrap_sampler.reset();
            g_fx.linear_clamp_sampler.reset();
            ensure_samplers(dev);
            if (!g_fx.color_chan_cached && g_fx.exe_base != 0u) {
                const int32_t* const* pp = reinterpret_cast<const int32_t* const*>(g_fx.exe_base + kRvaColorChanMapPtr);
                if (pp && *pp) {
                    const int32_t* cm = *pp;
                    if ((static_cast<uint32_t>(cm[0]) | static_cast<uint32_t>(cm[1]) |
                         static_cast<uint32_t>(cm[2]) | static_cast<uint32_t>(cm[3])) < 4u) {
                        g_fx.color_chan_map[0] = cm[0];
                        g_fx.color_chan_map[1] = cm[1];
                        g_fx.color_chan_map[2] = cm[2];
                        g_fx.color_chan_map[3] = cm[3];
                    }
                }
                g_fx.color_chan_cached = true;
            }
            reset_def_and_emitter_tables_main_thread();
            seed_discard_group_zero_main_thread();
            g_fx.pending_def_scan.store(1u, std::memory_order_relaxed);
            g_fx.engine_ready.store(true, std::memory_order_release);
            if (g_fx.log_fn) {
                g_fx.log_fn("RV2 GPUFX V2.1 engine init=1 dev=%p cap=%u cpu_em=%u gpu_em=%u curve_sig=%d",
                            dev, g_fx.engine.particle_capacity(), kMaxCpuEmitterSlots,
                            kMaxGpuEmitterSlots, g_fx.over_life_sig_ok ? 1 : 0);
            }
        } else {
            return false;
        }
    } else if (dev != g_fx.live_dev) {
        g_fx.retained_srvs.clear();
        g_fx.linear_wrap_sampler.reset();
        g_fx.linear_clamp_sampler.reset();
        g_fx.engine.clear_emitter_def_luts();
        if (g_fx.engine.on_device_reset(static_cast<com::Rv2ID3D11Device*>(dev))) {
            g_fx.live_dev     = dev;
            g_fx.live_imm_ctx = imm_ctx;
            ensure_samplers(dev);
            reset_def_and_emitter_tables_main_thread();
            seed_discard_group_zero_main_thread();
            g_fx.scene_has_native_emitters.store(0u, std::memory_order_relaxed);
            g_fx.pending_def_scan.store(1u, std::memory_order_relaxed);
        } else {
            return false;
        }
    }
    g_fx.live_imm_ctx = imm_ctx;

    // Detect system/galaxy view switch or save-load reset -> clean scene reset
    const bool sys_changed = (g_fx.last_viewed_sys != -2) && (viewed_sys != g_fx.last_viewed_sys);
    const bool save_changed =
        (g_fx.last_game_state != nullptr && cur_gs != g_fx.last_game_state) ||
        (g_fx.last_date_ticks > 0 && cur_date_ticks > 0 && cur_date_ticks < g_fx.last_date_ticks);
    g_fx.last_paused = is_paused;

    if (sys_changed || save_changed) {
        rv2_fx_on_scene_switch(g_fx.scene_gen + 1u, viewed_sys);
    } else {
        g_fx.last_viewed_sys = viewed_sys;
    }
    g_fx.last_game_state = cur_gs;
    g_fx.last_date_ticks = cur_date_ticks;

    // Never touch 2D UI particle widgets (`camera != idler + 0x218`), Galaxy Map (`viewed_sys < 0`),
    // or 3D portrait passes (`pass_idx == 6`)!
    bool is_draw_pass = false;
    if (!classify_particle_render_scope(camera, pass_idx, &is_draw_pass)) {
        return false;
    }

    if (pass_idx == 0) {
        ++g_fx.begin_pass0_frames;

        // Continuously scan & bake any unresolved `CPdxParticleEmitterDef`s across 3D passes 0..4
        if (g_fx.pending_def_scan.exchange(0u, std::memory_order_acq_rel) != 0u ||
            g_fx.begin_pass0_frames <= 4u) {
            const int64_t tb0 = rv2_qpc_now();
            ++g_fx.begin_scans;
            scan_pass_groups_and_bake_defs_main_thread(renderer);
            g_fx.begin_qpc_sum += static_cast<uint64_t>(rv2_qpc_now() - tb0);
        }
    }

    // ONLY skip native `RenderParticles` when 100% of emitters in the current scene are GPU-owned
    // (`scene_has_native_emitters == 0`). Whenever ANY laser ribbon, sub-emitter, NO_BILLBOARD,
    // force-coupled, or unresolved emitter exists, return `false` so native `RenderParticles`
    // renders them cleanly while `hk_collect_emitter_for_render` skips GPU-owned emitters in O(1)!
    const bool all_owned = (g_fx.next_slot.load(std::memory_order_relaxed) > 0u) &&
                           (g_fx.scene_has_native_emitters.load(std::memory_order_relaxed) == 0u);
    if (all_owned) {
        g_fx.render_orig_skipped.fetch_add(1u, std::memory_order_relaxed);
        return true;
    }
    return false;
}

void on_render_particles_end(void* renderer, const void* camera, int32_t pass_idx) noexcept {
    if (!fleet_scene_enabled() || !g_fx.active.load(std::memory_order_acquire) ||
        !g_fx.engine_ready.load(std::memory_order_acquire) ||
        g_fx.multiplayer_blocked.load(std::memory_order_relaxed) ||
        !renderer || !camera) {
        return;
    }

    // Execute GPUFX compute step & indirect draw ONCE per rendered 3D frame on `pass_idx == 1`
    // (immediately after `pass == 1` transparent star corona / planet atmosphere meshes, `0x01c4c3e0`
    //  star glare sprites, and `pass == 1` native laser ribbons have drawn into the HDR MSAA RTV!) —
    // including every `MidTick` light frame (where `frame_spawns` is empty, advancing resident pool by real `dt_real`)!
    bool is_draw_pass = false;
    if (!classify_particle_render_scope(camera, pass_idx, &is_draw_pass) || !is_draw_pass) {
        return;
    }

    // Drain per-thread P1 scratch buffers on main render thread (all P1 workers idle!)
    g_fx.frame_spawns.clear();
    g_fx.frame_emitters.clear();

    // Always seed GPU slot 0 = shared world-space emitter parameters
    {
        Rv2GpuEmitterParams ws0{};
        ws0.world_pos_drag   = {0.0f, 0.0f, 0.0f, 0.0f};
        ws0.force_accel_spin = {0.0f, 0.0f, 0.0f, 0.0f};
        ws0.size_alpha_curve = {1.0f, 1.0f, 0.0f, 0.0f};
        ws0.emitter_slot     = 0u;
        ws0.blend_group_id   = 0u;
        ws0.flags            = gpu_fx::kRv2EmitterFlagAlive | gpu_fx::kRv2EmitterFlagWorldSpace;
        g_fx.frame_emitters.push_back(ws0);
    }

    {
        const size_t max_sp = g_fx.cfg.max_spawn_events;
        std::lock_guard<std::mutex> lk(g_fx.tls_list_mtx);
        for (TlsFxScratch* s : g_fx.tls_list) {
            if (!s) continue;
            if (!s->spawns.empty()) {
                const size_t room = (g_fx.frame_spawns.size() < max_sp)
                                        ? (max_sp - g_fx.frame_spawns.size())
                                        : 0u;
                const size_t take = std::min(room, s->spawns.size());
                if (take > 0u) {
                    g_fx.frame_spawns.insert(
                        g_fx.frame_spawns.end(),
                        s->spawns.begin(),
                        s->spawns.begin() + static_cast<std::ptrdiff_t>(take));
                }
                s->spawns.clear();
            }
            if (!s->emitters.empty()) {
                g_fx.frame_emitters.insert(g_fx.frame_emitters.end(), s->emitters.begin(), s->emitters.end());
                s->emitters.clear();
            }
        }
    }

    // Forward drained spawn batch to rv2_pipeline_bridge reliable SPSC ring (0 drops)
    if (!g_fx.frame_spawns.empty()) {
        if (const auto fwd = g_fx_spawn_forward_cb.load(std::memory_order_acquire)) {
            fwd(g_fx.frame_spawns.data(), g_fx.frame_spawns.size());
        }
    }

    void* gfx_ctx = nullptr;
    void* dev     = nullptr;
    void* imm_ctx = nullptr;
    resolve_d3d_device_and_ctx(&gfx_ctx, &dev, &imm_ctx);
    if (!imm_ctx || dev != g_fx.live_dev) return;

    const int64_t now_qpc = rv2_qpc_now();
    float dt_real = 1.0f / 60.0f;
    if (g_fx.last_render_qpc != 0) {
        const double ms = rv2_qpc_to_ms(now_qpc - g_fx.last_render_qpc);
        dt_real = static_cast<float>(std::clamp(ms * 0.001, 0.0, 0.25));
    }
    g_fx.last_render_qpc = now_qpc;
    g_fx.last_dt_real    = dt_real;

    const uint64_t fseq = g_fx.frame_seq.fetch_add(1u, std::memory_order_relaxed);
    populate_camera_cb(camera, dt_real, g_fx.last_paused, g_fx.last_cam_cb);

    gpu_fx::Rv2GpuFxFrameInput fin{};
    fin.scene_gen         = g_fx.scene_gen;
    fin.frame_seq         = static_cast<uint32_t>(fseq);
    fin.is_paused         = g_fx.last_paused;
    fin.dt_real           = dt_real;
    fin.camera            = g_fx.last_cam_cb;
    fin.spawn_events      = g_fx.frame_spawns.data();
    fin.spawn_event_count = g_fx.frame_spawns.size();
    fin.emitters          = g_fx.frame_emitters.data();
    fin.emitter_count     = g_fx.frame_emitters.size();

    auto* d3d_ctx = static_cast<com::Rv2ID3D11DeviceContext*>(imm_ctx);

    const int64_t t0 = rv2_qpc_now();
    const auto st_step = g_fx.engine.step_frame(fin, d3d_ctx, /*preserve_context_state=*/true);
    const int64_t t1 = rv2_qpc_now();

    if (st_step == gpu_fx::Rv2GpuFxStatus::Ok) {
        g_fx.frames_stepped.fetch_add(1u, std::memory_order_relaxed);
        g_fx.step_qpc_sum.fetch_add(static_cast<uint64_t>(t1 - t0), std::memory_order_relaxed);

        const int64_t t2 = rv2_qpc_now();
        if (g_fx.engine.record_draws(d3d_ctx, gpu_fx::Rv2GpuFxDrawMode::IndexedIndirect, /*preserve_context_state=*/true)) {
            g_fx.frames_drawn.fetch_add(1u, std::memory_order_relaxed);
        }
        const int64_t t3 = rv2_qpc_now();
        g_fx.draw_qpc_sum.fetch_add(static_cast<uint64_t>(t3 - t2), std::memory_order_relaxed);

        // Invalidate Clausewitz SGfxContext cached D3D11 bindings so subsequent passes rebind cleanly
        if (gfx_ctx) {
            gpu_scene::rv2_invalidate_sgfx_cache_t<v462::SGfxContextLayout>(gfx_ctx, 0xFFFFFFFFu);
        }

        if (!g_fx.logged_first_render && g_fx.log_fn && g_fx.engine.stats().cpu_live_upper_bound > 0u) {
            g_fx.logged_first_render = true;
            const auto& es = g_fx.engine.stats();
            g_fx.log_fn(
                "RV2 GPUFX V2.1 first_render pass=%d live_ub=%u spawns=%zu defs_baked=%u groups=%zu step=%.2fms draw=%.2fms",
                pass_idx, es.cpu_live_upper_bound, g_fx.frame_spawns.size(),
                es.active_def_luts, g_fx.blend_groups.size(),
                rv2_qpc_to_ms(t1 - t0), rv2_qpc_to_ms(t3 - t2));
        }
    }
}

// ============================================================================
// Frustum-Culled Single-Batch Ship Trail Submission (UpdateSubresource, 0 DISCARD)
// ============================================================================

bool try_render_trails_batched(const Rv2TrailBatchInput& in) noexcept {
    if (!fleet_scene_enabled() || !g_fx.active.load(std::memory_order_acquire) ||
        !g_fx.engine_ready.load(std::memory_order_acquire) ||
        g_fx.multiplayer_blocked.load(std::memory_order_relaxed) ||
        !in.cam || !in.gfx_ctx || !in.d3d_dev || !in.d3d_ctx || !in.ship_mgr ||
        in.d3d_dev != g_fx.live_dev) {
        return false;
    }

    const int32_t active_cnt = ::mts::sdk::read_field<int32_t>(
        in.ship_mgr, v462::CShipGraphicsManagerLayout::kActiveCountOffset);
    const int32_t dying_cnt = ::mts::sdk::read_field<int32_t>(
        in.ship_mgr, v462::CShipGraphicsManagerLayout::kDyingCountOffset);
    const uint32_t viewed_handle = resolve_viewed_gal_handle(in.idler, in.gal_obj_pool, in.null_gal_obj);
    const float* frustum_planes = reinterpret_cast<const float*>(
        field_ptr(in.cam, v462::SCameraLayout::kFrustumPlanes0Offset));

    g_fx.trail_verts_v0.clear();
    g_fx.trail_verts_v1.clear();
    uint64_t drawn_cnt = 0u, culled_cnt = 0u;

    auto process_trail = [&](const void* trail) noexcept {
        if (!trail) return;
        const int32_t head = ::mts::sdk::read_field<int32_t>(trail, v462::CTrailEffectLayout::kHeadOffset);
        const int32_t tail = ::mts::sdk::read_field<int32_t>(trail, v462::CTrailEffectLayout::kTailOffset);
        const uint32_t diff = static_cast<uint32_t>(head) - static_cast<uint32_t>(tail);
        if (diff <= 2u || diff > 128u) return;
        if (::mts::sdk::read_field<uint32_t>(trail, v462::CTrailEffectLayout::kSysHandleOffset) != viewed_handle) return;

        const uint8_t variant = ::mts::sdk::read_field<uint8_t>(trail, v462::CTrailEffectLayout::kVariantOffset);
        const float base_w    = (variant != 0u) ? in.base_width1 : in.base_width0;
        if (trail_is_culled_4plane(trail, base_w, frustum_planes)) {
            ++culled_cnt;
            return;
        }
        append_trail_quads(trail, base_w, in.gamma_flag, (variant != 0u) ? g_fx.trail_verts_v1 : g_fx.trail_verts_v0);
        ++drawn_cnt;
    };

    if (active_cnt > 0) {
        struct Rv2ShipGfxVtbl {
            void* reserved[2];
            void* (__fastcall* get_entity)(void*);
        };
        auto* ships_base  = static_cast<uint8_t*>(read_ptr_field(in.ship_mgr, v462::CShipGraphicsManagerLayout::kShipsOffset));
        auto* trails_base = static_cast<uint8_t*>(read_ptr_field(in.ship_mgr, v462::CShipGraphicsManagerLayout::kTrailsOffset));
        if (ships_base && trails_base) {
            for (int32_t i = 0; i < active_cnt; ++i) {
                void* ship_gfx = ships_base + static_cast<size_t>(i) * kShipGfxElemBytes;
                void* entity   = nullptr;
                if (in.ship_gfx_get_entity) {
                    entity = in.ship_gfx_get_entity(ship_gfx);
                } else {
                    const auto* vt = *reinterpret_cast<const Rv2ShipGfxVtbl* const*>(ship_gfx);
                    if (vt && vt->get_entity) {
                        entity = vt->get_entity(ship_gfx);
                    }
                }
                if (!entity || ::mts::sdk::read_field<uint8_t>(entity, v462::CPdxEntityLayout::kVisibleOffset) == 0u) {
                    continue;
                }
                process_trail(trails_base + static_cast<size_t>(i) * kTrailElemBytes);
            }
        }
    }

    if (dying_cnt > 0) {
        auto* dying_base = static_cast<uint8_t*>(read_ptr_field(in.ship_mgr, v462::CShipGraphicsManagerLayout::kDyingTrailsOffset));
        if (dying_base) {
            for (int32_t j = 0; j < dying_cnt; ++j) {
                process_trail(dying_base + static_cast<size_t>(j) * kTrailElemBytes);
            }
        }
    }

    auto* d3d_ctx = static_cast<com::Rv2ID3D11DeviceContext*>(in.d3d_ctx);
    auto* d3d_smp = g_fx.linear_clamp_sampler.get();
    uint64_t draws_issued = 0u;

    auto submit_variant = [&](const std::vector<Rv2GpuTrailVertex>& verts, void* tex_obj) noexcept {
        if (verts.empty()) return;
        void* raw_srv = resolve_tex_d3d_srv(tex_obj);
        if (raw_srv != nullptr && !mts_is_readable_range(reinterpret_cast<uintptr_t>(raw_srv), sizeof(void*))) {
            raw_srv = nullptr;
        }
        auto* d3d_srv = (d3d_smp != nullptr) ? static_cast<com::Rv2ID3D11ShaderResourceView*>(raw_srv) : nullptr;
        size_t offset = 0u;
        while (offset < verts.size()) {
            const uint32_t chunk = static_cast<uint32_t>(
                std::min<size_t>(verts.size() - offset, kTrailMaxVertsPerDraw));
            if (g_fx.engine.upload_trail_vertices(verts.data() + offset, chunk, d3d_ctx)) {
                if (g_fx.engine.record_trail_draws(
                        d3d_ctx, kRv2BlendAdditive, d3d_srv, d3d_smp, /*preserve_context_state=*/true)) {
                    ++draws_issued;
                }
            }
            offset += chunk;
        }
    };

    submit_variant(g_fx.trail_verts_v0, in.tex_obj0);
    submit_variant(g_fx.trail_verts_v1, in.tex_obj1);

    if (draws_issued > 0u) {
        gpu_scene::rv2_invalidate_sgfx_cache_t<v462::SGfxContextLayout>(in.gfx_ctx, 0xFFFFFFFFu);
    }

    // Execute exact RenderShipTrails tail call (0x00fce260)
    if (in.has_tail_call && in.trail_tail_fn && in.graphical_map) {
        void* tail_obj = read_ptr_field(in.graphical_map, v462::CGraphicalMapLayout::kTailObjOffset);
        in.trail_tail_fn(tail_obj, in.tail_arg1, in.tail_param_f32);
    }

    g_fx.trail_frames.fetch_add(1u, std::memory_order_relaxed);
    g_fx.trail_drawn.fetch_add(drawn_cnt, std::memory_order_relaxed);
    g_fx.trail_culled.fetch_add(culled_cnt, std::memory_order_relaxed);
    g_fx.trail_draws_issued.fetch_add(draws_issued, std::memory_order_relaxed);

    if (!g_fx.logged_first_trail && g_fx.log_fn && (drawn_cnt > 0u || culled_cnt > 0u)) {
        g_fx.logged_first_trail = true;
        g_fx.log_fn("RV2 GPUFX first_trails drawn=%llu culled=%llu v0=%zu v1=%zu draws=%llu",
                    static_cast<unsigned long long>(drawn_cnt),
                    static_cast<unsigned long long>(culled_cnt),
                    g_fx.trail_verts_v0.size(), g_fx.trail_verts_v1.size(),
                    static_cast<unsigned long long>(draws_issued));
    }
    return true;
}

} // namespace mts::rv2::bridge
