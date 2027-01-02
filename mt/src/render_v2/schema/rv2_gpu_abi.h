#pragma once

// ============================================================================
// Render Pipeline V2 — Frozen GPU ABI & Cross-Empire Material Bucket Layouts
// Path: mt/src/render_v2/schema/rv2_gpu_abi.h
//
// INVARIANTS:
//   - Zero graphics headers, zero engine pointers, 100% HLSL-aligned PODs.
//   - Cross-empire same-(Mesh, Material, Shader) bucket batching via 128-byte
//     SV_InstanceID StructuredBuffer (`Rv2GpuSceneInstance`), collapsing ~36k
//     ship/turret sub-mesh draws into ~100..300 DrawIndexedInstancedIndirect.
//   - VRAM-resident >= 1.5M GPU particle pool (`Rv2GpuParticle`, 64 B) driven
//     solely by compact CPU `Rv2ParticleSpawnEvent` (64 B) — zero CPU 92B/40B
//     simulation/sorting and zero 48 MiB/frame vertex upload for owned emitters.
// ============================================================================

#include <cstddef>
#include <cstdint>

namespace mts::rv2 {

struct alignas(16) Rv2Float4 {
    float x = 0.0f;
    float y = 0.0f;
    float z = 0.0f;
    float w = 0.0f;
};
static_assert(sizeof(Rv2Float4) == 16);

struct alignas(16) Rv2Float4x4 {
    Rv2Float4 row[4]{};
};
static_assert(sizeof(Rv2Float4x4) == 64);

// ============================================================================
// D3D11 Indirect Draw Argument Structs (Raw ByteAddressBuffer / IndirectArgs)
// ============================================================================

struct Rv2DrawIndexedInstancedArgs {
    uint32_t index_count_per_instance = 0u;
    uint32_t instance_count           = 0u;
    uint32_t start_index_location     = 0u;
    int32_t  base_vertex_location     = 0;
    uint32_t start_instance_location  = 0u;
};
static_assert(sizeof(Rv2DrawIndexedInstancedArgs) == 20);

struct Rv2DrawInstancedArgs {
    uint32_t vertex_count_per_instance = 0u;
    uint32_t instance_count            = 0u;
    uint32_t start_vertex_location     = 0u;
    uint32_t start_instance_location   = 0u;
};
static_assert(sizeof(Rv2DrawInstancedArgs) == 16);

// ============================================================================
// Shared Camera, Frustum & Frame Constant Buffer (`b0`, 256 B)
// ============================================================================

struct alignas(16) Rv2GpuCameraCB {
    Rv2Float4x4 view_proj{};          // 0..63:   world -> clip (row-vector convention matching 9281)
    Rv2Float4   frustum_planes[6]{};  // 64..159: inward unit normals (xyz) + signed offset (w)
    Rv2Float4   cam_pos_time{};       // 160..175: xyz = world cam pos, w = elapsed sim time (s)
    Rv2Float4   cam_right_dt{};       // 176..191: xyz = cam right, w = real dt (s) for GPU particles
    Rv2Float4   cam_up_alpha{};       // 192..207: xyz = cam up, w = pose interpolation alpha [0..1]
    Rv2Float4   cam_fwd_far{};        // 208..223: xyz = cam forward (depth axis), w = far plane
    uint32_t    node_count           = 0u; // 224
    uint32_t    bucket_count         = 0u; // 228
    uint32_t    particle_capacity    = 0u; // 232
    uint32_t    frame_seq            = 0u; // 236
    uint32_t    spawn_event_count    = 0u; // 240
    uint32_t    active_emitter_count = 0u; // 244
    uint32_t    flags                = 0u; // 248 (bit0=paused, bit1=midtick_interp, bit2=clear_particles)
    uint32_t    serial_base          = 0u; // 252 (monotonic tie-break base for new particles)
};
static_assert(sizeof(Rv2GpuCameraCB) == 256);

inline constexpr uint32_t kRv2CamFlagPaused         = 1u << 0;
inline constexpr uint32_t kRv2CamFlagMidTickInterp  = 1u << 1;
inline constexpr uint32_t kRv2CamFlagClearParticles = 1u << 2;

// ============================================================================
// GPUSCENE: Cross-Empire Material Bucket Instancing Layouts
// ============================================================================

inline constexpr uint32_t kRv2InvalidParent = 0xFFFFFFFFu;

inline constexpr uint32_t kRv2NodeFlagRoot     = 1u << 0; // Root ship hull (world-space prev/curr pose)
inline constexpr uint32_t kRv2NodeFlagTurret   = 1u << 1; // Child turret/attachment (local pose relative to parent_index)
inline constexpr uint32_t kRv2NodeFlagVisible  = 1u << 2; // Active & eligible for GPU frustum cull
inline constexpr uint32_t kRv2NodeFlagFallback = 1u << 3; // Skinned/special shader — left on CPU fallback path

// CPU->GPU flat pose snapshot node (roots first, then child turrets referencing parent_index < root_count).
// GPU CS performs lerp(prev_pos, curr_pos, alpha) + slerp(prev_quat, curr_quat, alpha),
// composes child turret world matrix from parent hull, frustum-culls conservative sphere,
// and compacts surviving instances into per-bucket contiguous runs of `Rv2GpuSceneInstance`.
struct alignas(16) Rv2GpuPoseInput {
    Rv2Float4 prev_pos_radius{};   // 0..15:   xyz = prev pos (world if root, local if child), w = bounding sphere radius
    Rv2Float4 curr_pos_scale{};    // 16..31:  xyz = curr pos, w = uniform scale
    Rv2Float4 prev_quat{};         // 32..47:  xyzw unit quaternion at prev snapshot
    Rv2Float4 curr_quat{};         // 48..63:  xyzw unit quaternion at curr snapshot
    Rv2Float4 primary_color{};     // 64..79:  empire primary color RGBA
    Rv2Float4 secondary_color{};   // 80..95:  empire secondary / accent color RGBA
    Rv2Float4 obj_vars{};          // 96..111: (hull_ratio, shield_ratio, damage_flash, cloak_or_anim)
    Rv2Float4 emblem_and_uv{};     // 112..127: (emblem_u0, emblem_v0, emblem_u_scale, emblem_v_scale)
    uint32_t  parent_index = kRv2InvalidParent; // 128: kRv2InvalidParent for root ship; < node_count for child
    uint32_t  bucket_id    = 0u;   // 132: cross-empire (Mesh, Material, Shader) bucket index
    uint32_t  empire_id    = 0u;   // 136: empire ordinal (diagnostics & verify)
    uint32_t  flags        = 0u;   // 140: kRv2NodeFlag*
};
static_assert(sizeof(Rv2GpuPoseInput) == 144);
static_assert(offsetof(Rv2GpuPoseInput, parent_index) == 128);

// GPU-computed 128-byte per-instance StructuredBuffer entry read via `SV_InstanceID` in VS/PS.
// Encodes affine 3x4 world transform (3 dp4 rows with translation in .w) + cross-empire colors + obj_vars.
struct alignas(16) Rv2GpuSceneInstance {
    Rv2Float4 world_r0{};          // 0..15:   (m00, m10, m20, tx) — 3x4 affine world matrix row 0
    Rv2Float4 world_r1{};          // 16..31:  (m01, m11, m21, ty) — 3x4 affine world matrix row 1
    Rv2Float4 world_r2{};          // 32..47:  (m02, m12, m22, tz) — 3x4 affine world matrix row 2
    Rv2Float4 primary_color{};     // 48..63:  empire primary RGBA
    Rv2Float4 secondary_color{};   // 64..79:  empire secondary RGBA
    Rv2Float4 obj_vars{};          // 80..95:  (hull_ratio, shield_ratio, damage_flash, cloak_or_anim)
    Rv2Float4 emblem_and_uv{};     // 96..111: emblem UV rect / custom shader float4
    uint32_t  bucket_id  = 0u;     // 112
    uint32_t  empire_id  = 0u;     // 116
    uint32_t  flags      = 0u;     // 120
    uint32_t  node_index = 0u;     // 124 (source pose node index for verify & deterministic tie-break)
};
static_assert(sizeof(Rv2GpuSceneInstance) == 128);
static_assert(offsetof(Rv2GpuSceneInstance, primary_color) == 48);
static_assert(offsetof(Rv2GpuSceneInstance, bucket_id) == 112);

// Material bucket descriptor (one per unique compatible Mesh + Material + Shader combination)
struct alignas(16) Rv2GpuBucketDesc {
    uint32_t bucket_id            = 0u; // 0
    uint32_t index_count          = 0u; // 4
    uint32_t start_index          = 0u; // 8
    int32_t  base_vertex          = 0;  // 12
    uint32_t instance_base_offset = 0u; // 16: starting slot in compacted Rv2GpuSceneInstance buffer
    uint32_t instance_capacity    = 0u; // 20: reserved capacity for this bucket in the current frame
    uint32_t material_flags       = 0u; // 24: bit0=alpha_test, bit1=double_sided, bit2=emissive
    uint32_t sort_key             = 0u; // 28: deterministic draw order key
};
static_assert(sizeof(Rv2GpuBucketDesc) == 32);

// ============================================================================
// GPUFX: VRAM-Resident >= 1.5M GPU Particle Pool & Spawn Event Layouts
// ============================================================================

inline constexpr uint32_t kRv2BlendAlpha    = 0u;
inline constexpr uint32_t kRv2BlendAdditive = 1u;
inline constexpr uint32_t kRv2BlendPremult  = 2u;

// VRAM-resident particle state (64 B => 1,572,864 particles = 96 MiB/pool, 192 MiB ping-pong)
struct alignas(16) Rv2GpuParticle {
    Rv2Float4 pos_size{};          // 0..15:  xyz = world pos, w = billboard half-extent
    Rv2Float4 vel_rot{};           // 16..31: xyz = velocity, w = current rotation angle (rad)
    Rv2Float4 color_rgba{};        // 32..47: rgba tint
    float     age_s       = 0.0f;  // 48: elapsed lifetime (dead when age_s >= lifetime_s)
    float     lifetime_s  = 0.0f;  // 52: total lifetime (s)
    uint32_t  emitter_blend = 0u;  // 56: low 16b = blend_group_id, high 16b = emitter_slot
    uint32_t  serial      = 0u;    // 60: monotonic spawn serial (deterministic equal-depth tie-break)
};
static_assert(sizeof(Rv2GpuParticle) == 64);

// Compact CPU->GPU particle spawn event (CPU emits ONLY spawn events + preserves RNG order)
struct alignas(16) Rv2ParticleSpawnEvent {
    Rv2Float4 pos_size{};          // 0..15:  xyz = spawn pos, w = initial billboard half-extent
    Rv2Float4 vel_rot{};           // 16..31: xyz = initial velocity, w = initial rotation / spin
    Rv2Float4 color_rgba{};        // 32..47: initial RGBA color
    float     lifetime_s     = 0.0f; // 48
    uint32_t  blend_group_id = 0u;   // 52: compatible (texture_atlas, blend_mode) draw group
    uint32_t  burst_count    = 1u;   // 56: 1 = explicit particle, >1 = GPU-expanded burst
    uint32_t  seed_and_flags = 0u;   // 60: deterministic GPU sub-emitter seed (NEVER touches sim RNG)
};
static_assert(sizeof(Rv2ParticleSpawnEvent) == 64);

// Per-emitter runtime parameters updated once per frame (for gravity/drag/emitter-space effects)
struct alignas(16) Rv2GpuEmitterParams {
    Rv2Float4 world_pos_drag{};    // 0..15:  xyz = emitter world pos, w = linear drag coeff
    Rv2Float4 force_accel_spin{};  // 16..31: xyz = constant accel, w = angular velocity (rad/s)
    Rv2Float4 size_alpha_curve{};  // 32..47: (start_scale, end_scale, fade_in_frac, fade_out_frac)
    uint32_t  emitter_slot   = 0u; // 48
    uint32_t  blend_group_id = 0u; // 52
    uint32_t  flags          = 0u; // 56 (bit0=world_space, bit1=billboard_vel_aligned, bit2=alive)
    uint32_t  reserved0      = 0u; // 60
};
static_assert(sizeof(Rv2GpuEmitterParams) == 64);

// GPU bitonic / radix depth sort key (16 B; sorted back-to-front per blend group with serial tie-break)
struct alignas(16) Rv2GpuParticleSortKey {
    float    cam_depth      = 0.0f; // 0
    uint32_t blend_group_id = 0u;   // 4
    uint32_t serial         = 0u;   // 8
    uint32_t particle_index = 0u;   // 12
};
static_assert(sizeof(Rv2GpuParticleSortKey) == 16);

// Frustum-culled batched ship trail vertex (32 B)
struct alignas(16) Rv2GpuTrailVertex {
    Rv2Float4 pos_width{}; // 0..15:  xyz = world pos, w = ribbon half-width
    Rv2Float4 color_uv{};  // 16..31: rg = uv, b = packed RGBA8 as float/uint bits, a = alpha
};
static_assert(sizeof(Rv2GpuTrailVertex) == 32);

} // namespace mts::rv2
