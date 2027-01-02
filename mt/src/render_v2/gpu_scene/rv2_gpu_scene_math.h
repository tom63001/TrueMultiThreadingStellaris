#pragma once

// ============================================================================
// Render Pipeline V2 — GPUSCENE Deterministic CPU Reference Math & Classifiers
// Path: mt/src/render_v2/gpu_scene/rv2_gpu_scene_math.h
//
// INVARIANTS:
//   - ZERO graphics headers (<d3d11*.h>/<dxgi*.h>/<d3dcompiler*.h>/wrl).
//   - Exact CPU counterpart of CS_PoseHierarchyAndCull & PS_SceneInstanced for
//     shadow verification (MTS_RV2_VERIFY) and 8x MSAA pixel/depth parity tests.
//   - Implements fallback eligibility classification per CUTOVER_OFFSETS.md §1.2
//     and SCENECUT_SPEC.zh-CN.md §3.4.
// ============================================================================

#include <algorithm>
#include <cmath>
#include <cstddef>
#include <cstdint>

#include "render_v2/schema/rv2_gpu_abi.h"

namespace mts::rv2::gpu_scene {

struct Rv2Affine3x4 {
    Rv2Float4 r0{1.0f, 0.0f, 0.0f, 0.0f};
    Rv2Float4 r1{0.0f, 1.0f, 0.0f, 0.0f};
    Rv2Float4 r2{0.0f, 0.0f, 1.0f, 0.0f};
};

// Material flags encoded in Rv2GpuBucketDesc::material_flags
inline constexpr uint32_t kRv2MatFlagAlphaTest   = 1u << 0;
inline constexpr uint32_t kRv2MatFlagDoubleSided = 1u << 1;
inline constexpr uint32_t kRv2MatFlagEmissive    = 1u << 2;

// Entity fallback reasons (CUTOVER_OFFSETS.md §1.2 & SCENECUT_SPEC.zh-CN.md §3.4)
inline constexpr uint32_t kRv2EntityFallbackNone             = 0u;
inline constexpr uint32_t kRv2EntityFallbackExpiring         = 1u << 0;
inline constexpr uint32_t kRv2EntityFallbackUnownedEmitters  = 1u << 1;
inline constexpr uint32_t kRv2EntityFallbackChildren108      = 1u << 2;
inline constexpr uint32_t kRv2EntityFallbackActiveSkinned    = 1u << 3;
inline constexpr uint32_t kRv2EntityFallbackTransparent      = 1u << 4;
inline constexpr uint32_t kRv2EntityFallbackNonLoopAnim      = 1u << 5;
inline constexpr uint32_t kRv2EntityFallbackSpecialShader    = 1u << 6;
inline constexpr uint32_t kRv2EntityFallbackCloakedOrFading  = 1u << 7;

struct Rv2EntityEligibilityDesc {
    bool is_expiring          = false; // byte [ent + 0x15d] != 0
    bool has_unowned_emitters = false; // int32 [ent + 0xd4] > 0 when not migrated to GPUFX
    bool has_children_108     = false; // int32 [ent + 0x114] > 0
    bool has_active_skinning  = false; // active bone palette / secondary stream VB1 / bone_idx >= 0
    bool is_transparent       = false; // byte [mesh_obj + 0x78] != 0 or submesh transparent/blend/no-depth-write
    bool has_nonloop_anim     = false; // anim event_count > 0 or next_anim != nullptr
    bool has_special_shader   = false; // WPO texture or unverified custom shader
    bool is_cloaked_or_fading = false; // active cloak slot or death-fade override
};

[[nodiscard]] inline constexpr uint32_t rv2_classify_entity_fallback(
    const Rv2EntityEligibilityDesc& d) noexcept
{
    uint32_t mask = kRv2EntityFallbackNone;
    if (d.is_expiring)          mask |= kRv2EntityFallbackExpiring;
    if (d.has_unowned_emitters) mask |= kRv2EntityFallbackUnownedEmitters;
    if (d.has_children_108)     mask |= kRv2EntityFallbackChildren108;
    if (d.has_active_skinning)  mask |= kRv2EntityFallbackActiveSkinned;
    if (d.is_transparent)       mask |= kRv2EntityFallbackTransparent;
    if (d.has_nonloop_anim)     mask |= kRv2EntityFallbackNonLoopAnim;
    if (d.has_special_shader)   mask |= kRv2EntityFallbackSpecialShader;
    if (d.is_cloaked_or_fading) mask |= kRv2EntityFallbackCloakedOrFading;
    return mask;
}

[[nodiscard]] inline constexpr float rv2_saturate(float x) noexcept {
    return (x < 0.0f) ? 0.0f : ((x > 1.0f) ? 1.0f : x);
}

[[nodiscard]] inline float rv2_frac(float x) noexcept {
    return x - std::floor(x);
}

[[nodiscard]] inline constexpr float rv2_dot3(
    float ax, float ay, float az, float bx, float by, float bz) noexcept
{
    return ax * bx + ay * by + az * bz;
}

[[nodiscard]] inline constexpr float rv2_dot4(const Rv2Float4& a, const Rv2Float4& b) noexcept {
    return a.x * b.x + a.y * b.y + a.z * b.z + a.w * b.w;
}

[[nodiscard]] inline Rv2Float4 rv2_normalize_quat(const Rv2Float4& q) noexcept {
    const float len2 = rv2_dot4(q, q);
    if (len2 > 1e-12f) {
        const float inv = 1.0f / std::sqrt(len2);
        return {q.x * inv, q.y * inv, q.z * inv, q.w * inv};
    }
    return {0.0f, 0.0f, 0.0f, 1.0f};
}

[[nodiscard]] inline Rv2Float4 rv2_slerp_shortest(
    const Rv2Float4& q0_in, const Rv2Float4& q1_in, float alpha) noexcept
{
    const Rv2Float4 a = rv2_normalize_quat(q0_in);
    Rv2Float4       b = rv2_normalize_quat(q1_in);
    float d = rv2_dot4(a, b);
    if (d < 0.0f) {
        b = {-b.x, -b.y, -b.z, -b.w};
        d = -d;
    }
    d = rv2_saturate(d);
    if (d > 0.9995f) {
        const Rv2Float4 lerped{
            a.x + (b.x - a.x) * alpha,
            a.y + (b.y - a.y) * alpha,
            a.z + (b.z - a.z) * alpha,
            a.w + (b.w - a.w) * alpha
        };
        return rv2_normalize_quat(lerped);
    }
    const float theta = std::acos(d);
    const float sin_t = std::sin(theta);
    if (sin_t <= 1e-8f) {
        return a;
    }
    const float inv_sin = 1.0f / sin_t;
    const float w0 = std::sin((1.0f - alpha) * theta) * inv_sin;
    const float w1 = std::sin(alpha * theta) * inv_sin;
    return rv2_normalize_quat({
        a.x * w0 + b.x * w1,
        a.y * w0 + b.y * w1,
        a.z * w0 + b.z * w1,
        a.w * w0 + b.w * w1
    });
}

[[nodiscard]] inline Rv2Affine3x4 rv2_build_trs_3x4(
    float px, float py, float pz, const Rv2Float4& q, float s) noexcept
{
    const float xx = q.x * q.x;
    const float yy = q.y * q.y;
    const float zz = q.z * q.z;
    const float xy = q.x * q.y;
    const float xz = q.x * q.z;
    const float yz = q.y * q.z;
    const float wx = q.w * q.x;
    const float wy = q.w * q.y;
    const float wz = q.w * q.z;

    Rv2Affine3x4 m{};
    m.r0 = {
        s * (1.0f - 2.0f * (yy + zz)),
        s * (2.0f * (xy - wz)),
        s * (2.0f * (xz + wy)),
        px
    };
    m.r1 = {
        s * (2.0f * (xy + wz)),
        s * (1.0f - 2.0f * (xx + zz)),
        s * (2.0f * (yz - wx)),
        py
    };
    m.r2 = {
        s * (2.0f * (xz - wy)),
        s * (2.0f * (yz + wx)),
        s * (1.0f - 2.0f * (xx + yy)),
        pz
    };
    return m;
}

[[nodiscard]] inline constexpr Rv2Affine3x4 rv2_affine_mul_3x4(
    const Rv2Affine3x4& a, const Rv2Affine3x4& b) noexcept
{
    auto combine_row = [](const Rv2Float4& ar, const Rv2Affine3x4& rhs) constexpr noexcept -> Rv2Float4 {
        return {
            ar.x * rhs.r0.x + ar.y * rhs.r1.x + ar.z * rhs.r2.x,
            ar.x * rhs.r0.y + ar.y * rhs.r1.y + ar.z * rhs.r2.y,
            ar.x * rhs.r0.z + ar.y * rhs.r1.z + ar.z * rhs.r2.z,
            ar.x * rhs.r0.w + ar.y * rhs.r1.w + ar.z * rhs.r2.w + ar.w
        };
    };
    return {
        combine_row(a.r0, b),
        combine_row(a.r1, b),
        combine_row(a.r2, b)
    };
}

[[nodiscard]] inline float rv2_max_axis_scale_3x4(const Rv2Affine3x4& m) noexcept {
    const float c0 = rv2_dot3(m.r0.x, m.r1.x, m.r2.x, m.r0.x, m.r1.x, m.r2.x);
    const float c1 = rv2_dot3(m.r0.y, m.r1.y, m.r2.y, m.r0.y, m.r1.y, m.r2.y);
    const float c2 = rv2_dot3(m.r0.z, m.r1.z, m.r2.z, m.r0.z, m.r1.z, m.r2.z);
    const float max_len2 = (std::max)(0.0f, (std::max)(c0, (std::max)(c1, c2)));
    return std::sqrt(max_len2);
}

// Gribb-Hartmann extraction of 6 normalized inward frustum planes for D3D [0..1] depth
// from a row-vector ViewProjection matrix (`clip = world_row * vp`).
inline void rv2_extract_frustum_planes(const Rv2Float4x4& vp, Rv2Float4 out_planes[6]) noexcept {
    const Rv2Float4 c0{vp.row[0].x, vp.row[1].x, vp.row[2].x, vp.row[3].x};
    const Rv2Float4 c1{vp.row[0].y, vp.row[1].y, vp.row[2].y, vp.row[3].y};
    const Rv2Float4 c2{vp.row[0].z, vp.row[1].z, vp.row[2].z, vp.row[3].z};
    const Rv2Float4 c3{vp.row[0].w, vp.row[1].w, vp.row[2].w, vp.row[3].w};

    const Rv2Float4 raw[6]{
        {c3.x + c0.x, c3.y + c0.y, c3.z + c0.z, c3.w + c0.w}, // Left:   x + w >= 0
        {c3.x - c0.x, c3.y - c0.y, c3.z - c0.z, c3.w - c0.w}, // Right:  w - x >= 0
        {c3.x + c1.x, c3.y + c1.y, c3.z + c1.z, c3.w + c1.w}, // Bottom: y + w >= 0
        {c3.x - c1.x, c3.y - c1.y, c3.z - c1.z, c3.w - c1.w}, // Top:    w - y >= 0
        {c2.x,        c2.y,        c2.z,        c2.w       }, // Near:   z >= 0 (D3D)
        {c3.x - c2.x, c3.y - c2.y, c3.z - c2.z, c3.w - c2.w}  // Far:    w - z >= 0
    };

    for (int i = 0; i < 6; ++i) {
        const float nlen2 = rv2_dot3(raw[i].x, raw[i].y, raw[i].z, raw[i].x, raw[i].y, raw[i].z);
        if (nlen2 > 1e-16f) {
            const float inv = 1.0f / std::sqrt(nlen2);
            out_planes[i] = {raw[i].x * inv, raw[i].y * inv, raw[i].z * inv, raw[i].w * inv};
        } else {
            out_planes[i] = raw[i];
        }
    }
}

[[nodiscard]] inline bool rv2_test_sphere_frustum(
    const Rv2Float4 planes[6], float cx, float cy, float cz, float radius) noexcept
{
    const Rv2Float4 c4{cx, cy, cz, 1.0f};
    for (int i = 0; i < 6; ++i) {
        if (rv2_dot4(planes[i], c4) < -radius) {
            return false;
        }
    }
    return true;
}

// Exact CPU reference evaluation of a single node's pose + parent chain + attachment local matrix
[[nodiscard]] inline Rv2GpuSceneInstance rv2_eval_node_instance_cpu(
    const Rv2GpuPoseInput* nodes,
    uint32_t               node_count,
    uint32_t               node_idx,
    float                  alpha_in,
    uint32_t               cam_flags,
    const Rv2Float4x4*     attach_matrices = nullptr,
    uint32_t               attach_count    = 0u) noexcept
{
    const float alpha = ((cam_flags & kRv2CamFlagPaused) != 0u) ? 1.0f : rv2_saturate(alpha_in);
    auto eval_local = [&](const Rv2GpuPoseInput& n, uint32_t idx) noexcept -> Rv2Affine3x4 {
        const float px = n.prev_pos_radius.x + (n.curr_pos_scale.x - n.prev_pos_radius.x) * alpha;
        const float py = n.prev_pos_radius.y + (n.curr_pos_scale.y - n.prev_pos_radius.y) * alpha;
        const float pz = n.prev_pos_radius.z + (n.curr_pos_scale.z - n.prev_pos_radius.z) * alpha;
        const Rv2Float4 q = rv2_slerp_shortest(n.prev_quat, n.curr_quat, alpha);
        Rv2Affine3x4 m = rv2_build_trs_3x4(px, py, pz, q, n.curr_pos_scale.w);
        if (attach_matrices != nullptr && idx < attach_count) {
            const Rv2Affine3x4 la{
                attach_matrices[idx].row[0],
                attach_matrices[idx].row[1],
                attach_matrices[idx].row[2]
            };
            m = rv2_affine_mul_3x4(la, m);
        }
        return m;
    };

    const Rv2GpuPoseInput& node = nodes[node_idx];
    Rv2Affine3x4 world_m = eval_local(node, node_idx);

    uint32_t p = node.parent_index;
    uint32_t depth = 0u;
    while (p != kRv2InvalidParent && p < node_count && depth < 8u) {
        const Rv2GpuPoseInput& pnode = nodes[p];
        const Rv2Affine3x4 pm = eval_local(pnode, p);
        world_m = rv2_affine_mul_3x4(pm, world_m);
        p = pnode.parent_index;
        ++depth;
    }

    Rv2GpuSceneInstance inst{};
    inst.world_r0        = world_m.r0;
    inst.world_r1        = world_m.r1;
    inst.world_r2        = world_m.r2;
    inst.primary_color   = node.primary_color;
    inst.secondary_color = node.secondary_color;
    inst.obj_vars        = node.obj_vars;
    inst.emblem_and_uv   = node.emblem_and_uv;
    inst.bucket_id       = node.bucket_id;
    inst.empire_id       = node.empire_id;
    inst.flags           = node.flags;
    inst.node_index      = node_idx;
    return inst;
}

// Exact CPU reference shading matching PS_SceneInstanced (returns false if discarded by alpha_test)
[[nodiscard]] inline bool rv2_shade_instance_cpu(
    const Rv2GpuSceneInstance& inst,
    uint32_t                   material_flags,
    float                      wnx,
    float                      wny,
    float                      wnz,
    float                      uv_x,
    float                      uv_y,
    float                      emblem_uv_x,
    float                      emblem_uv_y,
    bool                       is_front,
    Rv2Float4&                 out_rgba) noexcept
{
    const float dissolve = rv2_saturate(-inst.obj_vars.z);
    if ((material_flags & kRv2MatFlagAlphaTest) != 0u) {
        const float pattern = std::fabs(rv2_frac(uv_x * 4.0f + uv_y * 4.0f) * 2.0f - 1.0f);
        if (dissolve > pattern || inst.primary_color.w < 0.05f) {
            return false;
        }
    }

    const float nlen2 = rv2_dot3(wnx, wny, wnz, wnx, wny, wnz);
    float nx = 0.0f;
    float ny = 1.0f;
    float nz = 0.0f;
    if (nlen2 > 1e-12f) {
        const float inv = 1.0f / std::sqrt(nlen2);
        nx = wnx * inv;
        ny = wny * inv;
        nz = wnz * inv;
    }
    if (((material_flags & kRv2MatFlagDoubleSided) != 0u) && !is_front) {
        nx = -nx;
        ny = -ny;
        nz = -nz;
    }

    const float euv_x = rv2_frac(emblem_uv_x);
    const float euv_y = rv2_frac(emblem_uv_y);
    const float ex = rv2_saturate(1.0f - std::fabs(euv_x - 0.5f) * 3.0f);
    const float ey = rv2_saturate(1.0f - std::fabs(euv_y - 0.5f) * 3.0f);
    const float emblem_w = (ex * ey) * rv2_saturate(inst.secondary_color.w);

    const float coat_r = inst.primary_color.x + (inst.secondary_color.x - inst.primary_color.x) * emblem_w;
    const float coat_g = inst.primary_color.y + (inst.secondary_color.y - inst.primary_color.y) * emblem_w;
    const float coat_b = inst.primary_color.z + (inst.secondary_color.z - inst.primary_color.z) * emblem_w;

    const float ndotl = rv2_saturate(nx * 0.0f + ny * 0.6f + nz * (-0.8f));
    const float diffuse = ((material_flags & kRv2MatFlagEmissive) != 0u) ? 1.0f : (0.35f + 0.65f * ndotl);

    const float hull_ratio   = rv2_saturate(inst.obj_vars.x);
    const float shield_ratio = rv2_saturate(inst.obj_vars.y);
    const float dmg_flash    = rv2_saturate(inst.obj_vars.z);
    const float cloak_ratio  = rv2_saturate(inst.obj_vars.w);

    const float hull_factor = diffuse * (0.45f + 0.55f * hull_ratio);
    const float base_r = coat_r * hull_factor + 0.95f * (dmg_flash * 0.40f) + 0.15f * (shield_ratio * 0.12f);
    const float base_g = coat_g * hull_factor + 0.25f * (dmg_flash * 0.40f) + 0.55f * (shield_ratio * 0.12f);
    const float base_b = coat_b * hull_factor + 0.05f * (dmg_flash * 0.40f) + 1.00f * (shield_ratio * 0.12f);

    const float cloak_t = cloak_ratio * 0.65f;
    const float rgb_r = rv2_saturate(base_r + (0.20f - base_r) * cloak_t);
    const float rgb_g = rv2_saturate(base_g + (0.32f - base_g) * cloak_t);
    const float rgb_b = rv2_saturate(base_b + (0.45f - base_b) * cloak_t);
    const float out_a = rv2_saturate(inst.primary_color.w * (1.0f - cloak_ratio * 0.5f));

    out_rgba = {rgb_r, rgb_g, rgb_b, out_a};
    return true;
}

} // namespace mts::rv2::gpu_scene
