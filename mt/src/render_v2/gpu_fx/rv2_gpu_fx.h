#pragma once

// ============================================================================
// Render Pipeline V2.1 — VRAM-Resident GPU Particle & Trail FX Engine (GPUFX)
// Path: mt/src/render_v2/gpu_fx/rv2_gpu_fx.h
//
// STRICT PLUGIN HYGIENE:
//   - ZERO #include <d3d11*.h>, <dxgi*.h>, <d3dcompiler*.h>, <wrl*.h>.
//   - ZERO static linkage to d3d11.lib, dxgi.lib, d3dcompiler.lib, dxguid.lib.
//   - All shaders loaded from precompiled embedded DXBC blobs via rv2_d3d11_com.h.
//   - Aligned 1:1 with schema-v2 (`rv2_gpu_abi.h`, `rv2_config.h`, `rv2_snapshot.h`,
//     `rv2_telemetry.h`) and `CUTOVER_OFFSETS.md` §2.
// ============================================================================

#include <algorithm>
#include <array>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <vector>

#include "../schema/rv2_config.h"
#include "../schema/rv2_d3d11_com.h"
#include "../schema/rv2_gpu_abi.h"
#include "../schema/rv2_snapshot.h"
#include "../schema/rv2_telemetry.h"

namespace mts::rv2::gpu_fx {

inline constexpr uint32_t kMaxBlendGroups    = 256u;
inline constexpr uint32_t kMaxEmitterDefLuts = 2048u; // slot 0 = legacy/none; 1..2047 = baked emitter_defs
inline constexpr uint32_t kRv2LutSteps       = 64u;   // uniform t_k = k / 63.0f (k = 0..63)
inline constexpr uint32_t kRv2LutVec4PerSlot = 2u + 3u * kRv2LutSteps; // 194 x float4 = 3,104 B

// Rv2GpuEmitterParams::flags bit definitions (matches rv2_gpu_abi.h line 185)
inline constexpr uint32_t kRv2EmitterFlagWorldSpace = 1u << 0;
inline constexpr uint32_t kRv2EmitterFlagVelAligned = 1u << 1;
inline constexpr uint32_t kRv2EmitterFlagAlive      = 1u << 2;

// Pixel shader shading modes for blend groups
inline constexpr uint32_t kRv2PsModeFlat        = 0u; // Exact flat RGBA tint (reference pixel parity & solid quads)
inline constexpr uint32_t kRv2PsModeTextured    = 1u; // Atlas Texture2D(t0) * Sampler(s0) * linear RGBA tint
inline constexpr uint32_t kRv2PsModeSoftSprite  = 2u; // Procedural radial smooth falloff (unit tests ONLY; never fallback!)
inline constexpr uint32_t kRv2PsModePdxParticle = 3u; // Exact Clausewitz particle.shader: ToLinear(rgb) + sub-UV flipbook + 0.8 alpha
inline constexpr uint32_t kRv2PsModeDiscard     = 4u; // Unresolved material safeguard: 0 draw calls, 0 white-ball leakage
inline constexpr uint32_t kRv2PsModeCount       = 5u;

// Rv2GpuEmitterDefLut::flags & Rv2ParticleSpawnEvent::seed_and_flags bit definitions
inline constexpr uint32_t kRv2LutFlagValid     = 1u << 0;
inline constexpr uint32_t kRv2LutFlagAnimSheet = 1u << 1; // Animated spritesheet over lifetime (0x01e8fdbb)
inline constexpr uint32_t kRv2LutFlagRollCurve = 1u << 2; // Active over-life Roll curve (+0x4c8) vs integrated SpinZ (+0x5a0)

inline constexpr uint32_t kRv2SpawnFlagLutMode = 0x80000000u; // Marks V2.1 baked-LUT particle in seed_and_flags

// Pack/unpack helpers matching Rv2GpuParticle::emitter_blend & Rv2ParticleSpawnEvent::blend_group_id
[[nodiscard]] constexpr uint32_t rv2_pack_emitter_blend(uint16_t emitter_slot, uint16_t blend_group_id) noexcept {
    return (static_cast<uint32_t>(emitter_slot) << 16u) | static_cast<uint32_t>(blend_group_id);
}

[[nodiscard]] constexpr uint16_t rv2_unpack_blend_group(uint32_t packed_emitter_blend) noexcept {
    return static_cast<uint16_t>(packed_emitter_blend & 0xFFFFu);
}

[[nodiscard]] constexpr uint16_t rv2_unpack_emitter_slot(uint32_t packed_emitter_blend) noexcept {
    return static_cast<uint16_t>(packed_emitter_blend >> 16u);
}

// Pure C++20 IEEE-754 float32 <-> float16 conversion (matches HLSL f16tof32 / f32tof16)
[[nodiscard]] inline uint16_t rv2_f32_to_f16(float val) noexcept {
    uint32_t bits = 0u;
    std::memcpy(&bits, &val, sizeof(uint32_t));
    const uint32_t sign = (bits >> 16u) & 0x8000u;
    const int32_t  exp  = static_cast<int32_t>((bits >> 23u) & 0xFFu) - 127 + 15;
    uint32_t       mant = bits & 0x007FFFFFu;
    if (exp <= 0) {
        if (exp < -10) return static_cast<uint16_t>(sign);
        mant = (mant | 0x00800000u) >> static_cast<uint32_t>(1 - exp);
        return static_cast<uint16_t>(sign | ((mant + 0x00001000u) >> 13u));
    }
    if (exp >= 31) {
        return static_cast<uint16_t>(sign | 0x7BFFu); // clamp finite to max f16 (65504.0f)
    }
    const uint32_t rounded = mant + 0x00001000u;
    if ((rounded & 0x00800000u) != 0u) {
        const int32_t next_exp = exp + 1;
        if (next_exp >= 31) return static_cast<uint16_t>(sign | 0x7BFFu);
        return static_cast<uint16_t>(sign | (static_cast<uint32_t>(next_exp) << 10u));
    }
    return static_cast<uint16_t>(sign | (static_cast<uint32_t>(exp) << 10u) | (rounded >> 13u));
}

[[nodiscard]] inline float rv2_f16_to_f32(uint16_t h) noexcept {
    const uint32_t sign = (static_cast<uint32_t>(h & 0x8000u)) << 16u;
    const uint32_t exp  = (h >> 10u) & 0x1Fu;
    const uint32_t mant = h & 0x03FFu;
    uint32_t bits = 0u;
    if (exp == 0u) {
        if (mant == 0u) {
            bits = sign;
        } else {
            uint32_t m = mant;
            int32_t  e = -14 + 127;
            while ((m & 0x0400u) == 0u) {
                m <<= 1u;
                --e;
            }
            m &= 0x03FFu;
            bits = sign | (static_cast<uint32_t>(e) << 23u) | (m << 13u);
        }
    } else if (exp == 31u) {
        bits = sign | 0x7F800000u | (mant << 13u);
    } else {
        bits = sign | ((exp - 15u + 127u) << 23u) | (mant << 13u);
    }
    float out = 0.0f;
    std::memcpy(&out, &bits, sizeof(float));
    return out;
}

// Pack V2.1 `Rv2ParticleSpawnEvent::seed_and_flags` (lut_meta) and `burst_count` (kinematics)
[[nodiscard]] inline uint32_t rv2_pack_lut_spawn_meta(
    uint16_t def_lut_id,
    uint8_t  init_tile_x,
    uint8_t  init_tile_y,
    float    alpha_mult = 1.0f,
    float    init_age_frac = 0.0f) noexcept
{
    const uint32_t id  = static_cast<uint32_t>(def_lut_id) & 0x7FFu;
    const uint32_t tx  = std::min<uint32_t>(init_tile_x, 31u);
    const uint32_t ty  = std::min<uint32_t>(init_tile_y, 31u);
    const float    am  = std::clamp(alpha_mult, 0.0f, 1.0f);
    const uint32_t aq7 = static_cast<uint32_t>(am * 127.0f + 0.5f) & 0x7Fu;
    const uint32_t ag3 = (init_age_frac > 1e-4f)
                             ? std::min<uint32_t>(7u, static_cast<uint32_t>(std::clamp(init_age_frac, 0.0f, 0.999f) * 8.0f + 0.5f))
                             : 0u;
    return kRv2SpawnFlagLutMode | (ag3 << 28u) | (aq7 << 21u) | (ty << 16u) | (tx << 11u) | id;
}

[[nodiscard]] inline uint32_t rv2_pack_lut_spawn_kin(
    float base_spin_rad_s,
    float half_eff_scale) noexcept
{
    const uint32_t lo = static_cast<uint32_t>(rv2_f32_to_f16(base_spin_rad_s));
    const uint32_t hi = static_cast<uint32_t>(rv2_f32_to_f16(half_eff_scale));
    return (hi << 16u) | lo;
}

// ============================================================================
// 64-Step Baked Vanilla Curve & Flipbook Sub-UV LUT (`Rv2GpuEmitterDefLut`)
// Matches HLSL `g_CsDefLuts` / `g_VsDefLuts` (`194 x float4 = 3,104 B`)
// ============================================================================

struct alignas(16) Rv2GpuEmitterDefLut {
    Rv2Float4 uv_half_pix_rows_cols{0.0f, 0.0f, 1.0f, 1.0f}; // [0]: (HalfPixelWH.xy, RowsCols.xy)
    uint32_t  tiles_x     = 1u;                              // [1].x
    uint32_t  tiles_y     = 1u;                              // [1].y
    float     anim_cycles = 1.0f;                            // [1].z
    uint32_t  flags       = 0u;                              // [1].w (kRv2LutFlag*)

    std::array<Rv2Float4, kRv2LutSteps> col_scale{};         // [2..65]:   RGBA affine scale(t_k)
    std::array<Rv2Float4, kRv2LutSteps> col_bias{};          // [66..129]: RGBA affine bias(t_k)
    std::array<Rv2Float4, kRv2LutSteps> kin_sb{};            // [130..193]: (size_scale, size_bias, rot_scale, rot_bias)

    static Rv2GpuEmitterDefLut make_neutral() noexcept {
        Rv2GpuEmitterDefLut lut{};
        lut.uv_half_pix_rows_cols = {0.0f, 0.0f, 1.0f, 1.0f};
        lut.tiles_x               = 1u;
        lut.tiles_y               = 1u;
        lut.anim_cycles           = 1.0f;
        lut.flags                 = kRv2LutFlagValid;
        for (uint32_t k = 0u; k < kRv2LutSteps; ++k) {
            lut.col_scale[k] = {1.0f, 1.0f, 1.0f, 1.0f};
            lut.col_bias[k]  = {0.0f, 0.0f, 0.0f, 0.0f};
            lut.kin_sb[k]    = {1.0f, 0.0f, 1.0f, 0.0f};
        }
        return lut;
    }
};
static_assert(sizeof(Rv2GpuEmitterDefLut) == kRv2LutVec4PerSlot * sizeof(Rv2Float4));

// ============================================================================
// Deterministic O(1) CPU Emitter Drain & Logical Alive Tracker
// (Implements CUTOVER_OFFSETS.md §2.2 Section-A skip without RNG drift or
// premature `byte [sys+0x54]` particle system reclamation)
// ============================================================================

class Rv2EmitterDrainTracker {
public:
    static constexpr uint32_t kCohortRingSlots = 64u;

    struct Cohort {
        double   expiry_clock_s = 0.0;
        uint32_t count          = 0u;
    };

    struct EmitterEntry {
        double   local_clock_s   = 0.0;
        double   latest_expiry_s = 0.0;
        uint64_t scene_gen       = 0u;
        uint32_t logical_alive   = 0u;
        uint16_t head            = 0u;
        uint16_t size            = 0u;
        std::array<Cohort, kCohortRingSlots> ring{};
    };

private:
    std::vector<EmitterEntry> emitters_;
    uint64_t                  active_scene_gen_    = 0u;
    uint64_t                  total_active_alive_  = 0u;

public:
    explicit Rv2EmitterDrainTracker(uint32_t max_emitters = kDefaultMaxEmitters);

    void resize_clear(uint32_t max_emitters, uint64_t scene_gen = 0u);
    void reset_all(uint64_t new_scene_gen = 0u) noexcept;
    void reset_emitter(uint32_t emitter_slot) noexcept;

    // Replaces 0x01e8fd3c..0x01e901f1 (Section A 92B/40B lifetime scan) in O(1) time.
    // Advances emitter local clock by `dt_eff` (0 when paused -> zero expiry) and returns
    // updated logical `[em + 0x48] (num_alive)`. Consumes ZERO RNG.
    uint32_t advance_before_spawn(uint32_t emitter_slot, float dt_eff) noexcept;

    // Records newly spawned batch from 0x01e887e0 (Section B `SpawnParticles`) in O(1) time.
    // Returns updated logical `[em + 0x48] (num_alive)`.
    uint32_t record_spawn(uint32_t emitter_slot, float max_lifetime_s, uint32_t count) noexcept;

    [[nodiscard]] uint32_t logical_alive(uint32_t emitter_slot) const noexcept;
    [[nodiscard]] double   emitter_clock(uint32_t emitter_slot) const noexcept;
    [[nodiscard]] double   latest_expiry(uint32_t emitter_slot) const noexcept;

    // True iff emission has stopped AND all previously spawned particles have expired.
    [[nodiscard]] bool is_emitter_drained(uint32_t emitter_slot, bool emission_finished) const noexcept;

    // True iff every emitter in a `CPdxParticleSystemInstance` has finished emitting and drained,
    // matching native `byte [sys + 0x54] = 0` reclamation timing without scanning 92B/40B arrays.
    [[nodiscard]] bool can_reclaim_system(
        const uint32_t* emitter_slots, size_t slot_count, bool all_emission_finished) const noexcept;

    [[nodiscard]] uint32_t capacity() const noexcept { return static_cast<uint32_t>(emitters_.size()); }
    [[nodiscard]] uint64_t scene_gen() const noexcept { return active_scene_gen_; }
    [[nodiscard]] uint64_t total_logical_alive() const noexcept { return total_active_alive_; }
};

// ============================================================================
// GPUFX Engine Configuration, Blend Group Table, Inputs & Telemetry
// ============================================================================

enum class Rv2GpuFxDrawMode : uint32_t {
    IndexedIndirect   = 0u, // DrawIndexedInstancedIndirect (20B args + immutable 6-index IB)
    InstancedIndirect = 1u, // DrawInstancedIndirect (16B args, pure SV_VertexID 0..5, zero IB)
};

enum class Rv2GpuFxStatus : uint32_t {
    Ok               = 0u,
    Disabled         = 1u,
    NotInitialized   = 2u,
    DeviceLost       = 3u,
    CapacityFallback = 4u,
    UploadFailed     = 5u,
};

struct Rv2BlendGroupConfig {
    uint32_t                            blend_mode   = kRv2BlendAlpha; // kRv2BlendAlpha / Additive / Premult
    uint32_t                            ps_mode      = kRv2PsModeFlat; // kRv2PsMode*
    com::Rv2ID3D11ShaderResourceView*   texture_srv  = nullptr;        // Non-owning optional atlas SRV
    com::Rv2ID3D11SamplerState*         sampler      = nullptr;        // Non-owning optional sampler
    bool                                depth_enable = true;           // False for ParticleAdditiveNoDepth
};

struct Rv2GpuFxFrameInput {
    uint64_t                         scene_gen              = 0u;
    uint32_t                         frame_seq              = 0u;
    bool                             is_paused              = false;
    bool                             force_clear            = false;
    float                            dt_real                = 0.0f;
    Rv2GpuCameraCB                   camera{};
    const Rv2ParticleSpawnEvent*     spawn_events           = nullptr;
    size_t                           spawn_event_count      = 0u;
    const Rv2GpuEmitterParams*       emitters               = nullptr;
    size_t                           emitter_count          = 0u;
    const Rv2LifecycleEvent*         lifecycle_events       = nullptr;
    size_t                           lifecycle_event_count  = 0u;
};

struct Rv2GpuFxStats {
    uint64_t frames_stepped          = 0u;
    uint64_t frames_drawn            = 0u;
    uint64_t total_spawned_particles = 0u;
    uint64_t total_dropped_particles = 0u;
    uint64_t scene_clears            = 0u;
    uint64_t device_resets           = 0u;
    uint64_t capacity_fallbacks      = 0u;
    uint64_t def_lut_uploads         = 0u;
    uint32_t cpu_live_upper_bound    = 0u;
    uint32_t last_spawn_count        = 0u;
    uint32_t last_radix_passes       = 0u;
    uint32_t last_active_groups      = 0u;
    uint32_t active_def_luts         = 0u;
    double   last_cpu_submit_ms      = 0.0;
};

// ============================================================================
// Rv2GpuFxEngine — Resident >= 1,572,864 VRAM Particle Pool & Compute Pipeline
// ============================================================================

class Rv2GpuFxEngine {
public:
    struct GpuBuffer {
        com::Rv2ComPtr<com::Rv2ID3D11Buffer>             buf;
        com::Rv2ComPtr<com::Rv2ID3D11ShaderResourceView> srv;
        com::Rv2ComPtr<com::Rv2ID3D11UnorderedAccessView> uav;

        void reset() noexcept {
            uav.reset();
            srv.reset();
            buf.reset();
        }
    };

private:
    struct GlobalCohort {
        double   expiry_s   = 0.0;
        uint32_t count      = 0u;
        uint16_t group_id   = 0u;
    };

    struct EmitterPrevRecord {
        Rv2Float4 pos_valid{}; // xyz = prev world pos, w = 1.0 if valid else 0.0
    };

    Rv2Config           cfg_{};
    Rv2FallbackLatch*   fallback_latch_            = nullptr;
    bool                strict_capacity_fallback_  = true;
    bool                enabled_                   = false;
    bool                initialized_               = false;

    uint32_t            particle_capacity_         = kDefaultMaxParticles;
    uint32_t            max_spawn_events_          = kDefaultMaxSpawnEvents;
    uint32_t            max_spawn_work_items_      = 262144u;
    uint32_t            max_emitters_              = kDefaultMaxEmitters;
    uint32_t            max_trail_vertices_        = 131072u;
    uint32_t            max_tiles_                 = 0u;

    uint64_t            active_scene_gen_          = 0u;
    uint64_t            device_gen_                = 0u;
    double              sim_clock_s_               = 0.0;
    uint32_t            active_ping_               = 0u;
    uint32_t            sorted_key_idx_            = 0u;
    uint32_t            serial_cursor_             = 0u;
    uint32_t            cpu_live_upper_bound_      = 0u;
    uint32_t            pending_gpu_clear_         = 1u;
    uint32_t            uploaded_emitter_bound_    = 0u;
    uint32_t            persistent_emitter_bound_  = 0u;
    bool                prev_pos_needs_sync_       = false;
    uint32_t            trail_vertex_count_        = 0u;

    // 64-step baked vanilla curve & sub-UV LUT CPU mirror + dirty upload range
    std::vector<Rv2GpuEmitterDefLut>                  def_luts_cpu_;
    uint32_t                                          def_lut_bound_ = 0u;
    uint32_t                                          dirty_lut_lo_  = 0xFFFFFFFFu;
    uint32_t                                          dirty_lut_hi_  = 0u;

    std::array<uint64_t, 4>                           active_group_mask_{};
    std::array<uint32_t, kMaxBlendGroups>             group_live_counts_{};
    std::array<Rv2BlendGroupConfig, kMaxBlendGroups>  blend_groups_{};
    std::vector<GlobalCohort>                         global_cohorts_;
    std::vector<Rv2GpuEmitterParams>                  emitter_stage_;
    std::vector<EmitterPrevRecord>                    emitter_prev_cpu_;
    std::vector<Rv2ParticleSpawnEvent>                ring_drain_scratch_;
    std::vector<uint32_t>                             work_item_scratch_; // pairs of (event_idx, sub_idx)

    Rv2EmitterDrainTracker                            drain_tracker_;
    Rv2GpuCameraCB                                    last_camera_cb_{};
    Rv2GpuFxStats                                     stats_{};

    // Pure-COM D3D11 handles (released 100% cleanly on reset/shutdown)
    com::Rv2ComPtr<com::Rv2ID3D11Device>              device_;
    com::Rv2ComPtr<com::Rv2ID3D11DeviceContext>       imm_ctx_;

    com::Rv2ComPtr<com::Rv2ID3D11ComputeShader>       cs_compact_count_;
    com::Rv2ComPtr<com::Rv2ID3D11ComputeShader>       cs_prefix_scan_groups_;
    com::Rv2ComPtr<com::Rv2ID3D11ComputeShader>       cs_physics_compact_;
    com::Rv2ComPtr<com::Rv2ID3D11ComputeShader>       cs_spawn_;
    com::Rv2ComPtr<com::Rv2ID3D11ComputeShader>       cs_radix_hist_;
    com::Rv2ComPtr<com::Rv2ID3D11ComputeShader>       cs_radix_prefix_scan_;
    com::Rv2ComPtr<com::Rv2ID3D11ComputeShader>       cs_radix_scan_blocks_;
    com::Rv2ComPtr<com::Rv2ID3D11ComputeShader>       cs_radix_scatter_;
    com::Rv2ComPtr<com::Rv2ID3D11ComputeShader>       cs_find_group_bounds_;
    com::Rv2ComPtr<com::Rv2ID3D11ComputeShader>       cs_finalize_draw_args_;

    com::Rv2ComPtr<com::Rv2ID3D11VertexShader>        vs_particle_;
    com::Rv2ComPtr<com::Rv2ID3D11PixelShader>         ps_particle_;
    com::Rv2ComPtr<com::Rv2ID3D11VertexShader>        vs_trail_;
    com::Rv2ComPtr<com::Rv2ID3D11PixelShader>         ps_trail_;

    std::array<com::Rv2ComPtr<com::Rv2ID3D11BlendState>, 3> blend_states_{};
    com::Rv2ComPtr<com::Rv2ID3D11DepthStencilState>   depth_read_no_write_;
    com::Rv2ComPtr<com::Rv2ID3D11DepthStencilState>   depth_disabled_;
    com::Rv2ComPtr<com::Rv2ID3D11RasterizerState>     rs_no_cull_;
    com::Rv2ComPtr<com::Rv2ID3D11Buffer>              quad_ib_;
    com::Rv2ComPtr<com::Rv2ID3D11Buffer>              frame_cb_;

    // Pre-baked immutable 16B pass ConstantBuffers (zero runtime CB Map/Update in loops!)
    std::array<com::Rv2ComPtr<com::Rv2ID3D11Buffer>, 2> spawn_pass_cbs_{};
    std::array<com::Rv2ComPtr<com::Rv2ID3D11Buffer>, 6> radix_pass_cbs_{};
    // Indexed by [ps_mode (0..4)][group_id (0..255)], plus merged slot [ps_mode]
    std::array<std::array<com::Rv2ComPtr<com::Rv2ID3D11Buffer>, kMaxBlendGroups>, kRv2PsModeCount> draw_group_cbs_{};
    std::array<com::Rv2ComPtr<com::Rv2ID3D11Buffer>, kRv2PsModeCount>                              draw_merged_cbs_{};

    // Double-buffered VRAM particle pools & sort buffers
    GpuBuffer pool_[2]{};
    GpuBuffer base_[2]{};
    GpuBuffer keys_[2]{};
    GpuBuffer counters_[2]{};
    GpuBuffer dispatch_args_[2]{};

    GpuBuffer group_survive_counts_{};
    GpuBuffer group_survive_offsets_{};
    GpuBuffer radix_hist_{};
    GpuBuffer radix_offsets_{};
    GpuBuffer radix_block_sums_{};
    GpuBuffer radix_block_offsets_{};
    GpuBuffer group_bounds_{};
    GpuBuffer indexed_draw_args_{};
    GpuBuffer instanced_draw_args_{};

    // Default-usage SRV buffers uploaded exclusively via UpdateSubresource (ZERO WRITE_DISCARD!)
    GpuBuffer spawn_events_{};
    GpuBuffer spawn_work_items_{};
    GpuBuffer emitters_{};
    GpuBuffer emitter_prev_pos_{};
    GpuBuffer def_luts_{};
    GpuBuffer trail_verts_{};

    bool create_structured_buffer(
        uint32_t count, uint32_t stride, bool gpu_writable, bool cpu_dynamic, GpuBuffer& out) noexcept;
    bool create_raw_indirect_buffer(
        uint32_t byte_width, const void* init_bytes, GpuBuffer& out) noexcept;
    bool create_immutable_pass_cb(
        uint32_t p0, uint32_t p1, uint32_t p2, uint32_t p3,
        com::Rv2ComPtr<com::Rv2ID3D11Buffer>& out) noexcept;
    bool upload_default_buffer_prefix(
        com::Rv2ID3D11DeviceContext* ctx, com::Rv2ID3D11Buffer* buf,
        const void* src, size_t byte_count, bool is_constant_buffer = false) noexcept;
    bool flush_dirty_def_luts(com::Rv2ID3D11DeviceContext* ctx) noexcept;
    bool check_device_healthy() noexcept;
    void clear_cpu_occupancy(uint64_t new_scene_gen) noexcept;
    void expire_cpu_cohorts(double now_s) noexcept;
    void mark_group_active(uint16_t g, uint32_t add_count) noexcept;
    void release_all_gpu_resources() noexcept;

public:
    Rv2GpuFxEngine() = default;
    ~Rv2GpuFxEngine() noexcept { shutdown(); }

    Rv2GpuFxEngine(const Rv2GpuFxEngine&) = delete;
    Rv2GpuFxEngine& operator=(const Rv2GpuFxEngine&) = delete;

    // Initialize resident >= 1,572,864 double-buffered VRAM pool & precompiled shaders.
    bool init(
        com::Rv2ID3D11Device* device,
        const Rv2Config& cfg,
        Rv2FallbackLatch* fallback_latch = nullptr) noexcept;

    // Release 100% of COM resources and reset CPU state.
    void shutdown() noexcept;

    // Cleanly recover from DXGI_ERROR_DEVICE_REMOVED / RESET or explicit device recreation.
    bool on_device_reset(com::Rv2ID3D11Device* new_device) noexcept;

    // Dynamic enable/disable gate (evicts live particles & zeroes draw args on disable).
    void set_enabled(bool enable) noexcept;
    [[nodiscard]] bool is_enabled() const noexcept { return enabled_ && initialized_; }
    [[nodiscard]] bool is_initialized() const noexcept { return initialized_; }

    // Configure over-capacity policy:
    //   true  (default): trips Rv2FallbackReason::CapacityExceeded and signals CPU fallback;
    //   false          : clamps excess spawns at capacity ceiling while keeping pool active.
    void set_strict_capacity_fallback(bool strict) noexcept { strict_capacity_fallback_ = strict; }
    [[nodiscard]] bool strict_capacity_fallback() const noexcept { return strict_capacity_fallback_; }

    void set_blend_group_config(uint32_t group_id, const Rv2BlendGroupConfig& cfg) noexcept;
    [[nodiscard]] const Rv2BlendGroupConfig& blend_group_config(uint32_t group_id) const noexcept;

    // Register / update a 64-step baked vanilla curve & sub-UV LUT (`1 <= def_lut_id < kMaxEmitterDefLuts`).
    // Queues a narrow 1D `UpdateSubresource` range flushed automatically at the start of `step_frame`.
    bool set_emitter_def_lut(uint32_t def_lut_id, const Rv2GpuEmitterDefLut& lut) noexcept;
    [[nodiscard]] const Rv2GpuEmitterDefLut& emitter_def_lut(uint32_t def_lut_id) const noexcept;
    void clear_emitter_def_luts() noexcept;
    [[nodiscard]] uint32_t active_def_lut_bound() const noexcept { return def_lut_bound_; }

    // Explicit galaxy / system view switch (`scene_gen` invalidation).
    void clear_scene(uint64_t new_scene_gen) noexcept;

    // Drain an SPSC spawn-event ring + scene snapshot and execute the full GPU CS pipeline.
    template <size_t RingCap>
    Rv2GpuFxStatus step_from_snapshot_and_ring(
        const Rv2SceneSnapshot& snap,
        Rv2SpscRing<Rv2ParticleSpawnEvent, RingCap>& spawn_ring,
        const Rv2LifecycleEvent* lifecycle_events = nullptr,
        size_t lifecycle_count = 0u,
        com::Rv2ID3D11DeviceContext* override_ctx = nullptr,
        bool preserve_context_state = false) {
        ring_drain_scratch_.clear();
        (void)spawn_ring.drain_into(ring_drain_scratch_);

        Rv2GpuFxFrameInput in{};
        in.scene_gen             = snap.gen.scene_gen;
        in.frame_seq             = snap.camera.frame_seq;
        in.is_paused             = (snap.clock.is_paused != 0u) ||
                                   ((snap.camera.flags & kRv2CamFlagPaused) != 0u);
        in.force_clear           = (snap.camera.flags & kRv2CamFlagClearParticles) != 0u;
        in.dt_real               = snap.clock.dt_real;
        in.camera                = snap.camera;
        in.spawn_events          = ring_drain_scratch_.data();
        in.spawn_event_count     = ring_drain_scratch_.size();
        in.emitters              = snap.emitters.data();
        in.emitter_count         = snap.emitters.size();
        in.lifecycle_events      = lifecycle_events;
        in.lifecycle_event_count = lifecycle_count;
        return step_frame(in, override_ctx, preserve_context_state);
    }

    // Core per-frame GPU Compute execution (Spawn + Physics & Prefix Compact +
    // Stable 8-bit LSD Radix Depth/BlendGroup Sort + Indirect Draw Args CS).
    Rv2GpuFxStatus step_frame(
        const Rv2GpuFxFrameInput& input,
        com::Rv2ID3D11DeviceContext* override_ctx = nullptr,
        bool preserve_context_state = false) noexcept;

    // Record per-blend-group indirect particle billboard draws onto ImmediateContext
    // or ID3D11DeferredContext (`TR_RENDER` CommandList compatible, zero CPU BuildQuads!).
    bool record_draws(
        com::Rv2ID3D11DeviceContext* target_ctx = nullptr,
        Rv2GpuFxDrawMode mode = Rv2GpuFxDrawMode::IndexedIndirect,
        bool preserve_context_state = false) noexcept;

    // Optional frustum-culled batched ship trail ribbon upload + draw (`Rv2GpuTrailVertex`).
    bool upload_trail_vertices(
        const Rv2GpuTrailVertex* verts,
        uint32_t vertex_count,
        com::Rv2ID3D11DeviceContext* target_ctx = nullptr) noexcept;

    bool record_trail_draws(
        com::Rv2ID3D11DeviceContext* target_ctx = nullptr,
        uint32_t blend_mode = kRv2BlendAdditive,
        com::Rv2ID3D11ShaderResourceView* tex_srv = nullptr,
        com::Rv2ID3D11SamplerState* sampler = nullptr,
        bool preserve_context_state = false) noexcept;

    // Accessors for CPU O(1) emitter drain tracker, telemetry & verification readbacks
    [[nodiscard]] Rv2EmitterDrainTracker&       drain_tracker() noexcept { return drain_tracker_; }
    [[nodiscard]] const Rv2EmitterDrainTracker& drain_tracker() const noexcept { return drain_tracker_; }
    [[nodiscard]] const Rv2GpuFxStats&          stats() const noexcept { return stats_; }
    [[nodiscard]] uint32_t                      particle_capacity() const noexcept { return particle_capacity_; }
    [[nodiscard]] uint64_t                      active_scene_gen() const noexcept { return active_scene_gen_; }
    [[nodiscard]] uint64_t                      device_gen() const noexcept { return device_gen_; }

    [[nodiscard]] com::Rv2ID3D11Buffer* active_particle_buffer() const noexcept {
        return pool_[active_ping_].buf.get();
    }
    [[nodiscard]] com::Rv2ID3D11Buffer* active_sorted_keys_buffer() const noexcept {
        return keys_[sorted_key_idx_].buf.get();
    }
    [[nodiscard]] com::Rv2ID3D11Buffer* active_counters_buffer() const noexcept {
        return counters_[active_ping_].buf.get();
    }
    [[nodiscard]] com::Rv2ID3D11Buffer* indexed_indirect_args_buffer() const noexcept {
        return indexed_draw_args_.buf.get();
    }
    [[nodiscard]] com::Rv2ID3D11Buffer* instanced_indirect_args_buffer() const noexcept {
        return instanced_draw_args_.buf.get();
    }
};

} // namespace mts::rv2::gpu_fx
