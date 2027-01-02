// ============================================================================
// Render Pipeline V2 — GPUSCENE HLSL Shader Suite (SM 5.0)
// Path: mt/src/render_v2/gpu_scene/rv2_gpu_scene_shaders.hlsl
//
// Precompiled offline via Windows SDK fxc.exe (/nologo /O3 /Ges /WX) into
// `rv2_gpu_scene_shaders.h` (zero runtime d3dcompiler_47.dll dependency).
//   - Compute kernels compiled with `/DRV2_COMPILE_CS=1 /T cs_5_0`:
//       CS_ClearTileHist, CS_PoseHierarchyAndCull, CS_BucketScan,
//       CS_FinalizeIndirectArgs, CS_ScatterInstances
//   - Graphics shaders compiled with `/T vs_5_0` and `/T ps_5_0`:
//       VS_SceneInstanced, PS_SceneInstanced
// ============================================================================

struct Rv2GpuPoseInput {
    float4 prev_pos_radius;
    float4 curr_pos_scale;
    float4 prev_quat;
    float4 curr_quat;
    float4 primary_color;
    float4 secondary_color;
    float4 obj_vars;
    float4 emblem_and_uv;
    uint   parent_index;
    uint   bucket_id;
    uint   empire_id;
    uint   flags;
};

struct Rv2AttachMatrix {
    float4 r0;
    float4 r1;
    float4 r2;
    float4 r3;
};

struct Rv2GpuBucketDesc {
    uint bucket_id;
    uint index_count;
    uint start_index;
    int  base_vertex;
    uint instance_base_offset;
    uint instance_capacity;
    uint material_flags;
    uint sort_key;
};

struct Rv2GpuSceneInstance {
    float4 world_r0;
    float4 world_r1;
    float4 world_r2;
    float4 primary_color;
    float4 secondary_color;
    float4 obj_vars;
    float4 emblem_and_uv;
    uint   bucket_id;
    uint   empire_id;
    uint   flags;
    uint   node_index;
};

#ifdef RV2_COMPILE_CS

cbuffer Rv2CameraCB : register(b0) {
    float4 cb_vp_r0;
    float4 cb_vp_r1;
    float4 cb_vp_r2;
    float4 cb_vp_r3;
    float4 cb_frustum[6];
    float4 cb_cam_pos_time;
    float4 cb_cam_right_dt;
    float4 cb_cam_up_alpha;
    float4 cb_cam_fwd_far;
    uint   cb_node_count;
    uint   cb_bucket_count;
    uint   cb_particle_cap;
    uint   cb_frame_seq;
    uint   cb_spawn_count;
    uint   cb_emitter_count;
    uint   cb_cam_flags;
    uint   cb_serial_base;
};

cbuffer Rv2SceneDispatchCB : register(b1) {
    uint cb_num_tiles;
    uint cb_attach_count;
    uint cb_max_instances;
    uint cb_explicit_bucket_cap;
    uint cb_total_hist_elems;
    uint cb_reserved0;
    uint cb_reserved1;
    uint cb_reserved2;
};

struct Affine3x4 {
    float4 r0;
    float4 r1;
    float4 r2;
};

StructuredBuffer<Rv2GpuPoseInput>     g_PoseInputs     : register(t0);
StructuredBuffer<Rv2AttachMatrix>     g_AttachMatrices : register(t1);
StructuredBuffer<Rv2GpuBucketDesc>    g_CsBuckets      : register(t2);
StructuredBuffer<uint>                g_SrvTileHist    : register(t3);
StructuredBuffer<uint>                g_SrvVisCounts   : register(t4);
StructuredBuffer<uint>                g_SrvNodeVisRank : register(t5);
StructuredBuffer<uint>                g_SrvTileOffsets : register(t6);
StructuredBuffer<uint>                g_SrvBaseOffsets : register(t7);
StructuredBuffer<uint>                g_SrvCapacities  : register(t8);
StructuredBuffer<Rv2GpuSceneInstance> g_SrvEvalInst    : register(t9);

RWStructuredBuffer<uint>                g_UavTileHist    : register(u0);
RWStructuredBuffer<Rv2GpuSceneInstance> g_UavEvalInst    : register(u1);
RWStructuredBuffer<uint>                g_UavNodeVisRank : register(u2);
RWStructuredBuffer<uint>                g_UavTileOffsets : register(u3);
RWStructuredBuffer<uint>                g_UavVisCounts   : register(u4);
RWStructuredBuffer<uint>                g_UavBaseOffsets : register(u5);
RWStructuredBuffer<uint>                g_UavCapacities  : register(u6);
RWByteAddressBuffer                     g_UavIndirect    : register(u7);
RWStructuredBuffer<Rv2GpuSceneInstance> g_UavCompactInst : register(u0);

static const uint kInvalidParent    = 0xFFFFFFFFu;
static const uint kNodeFlagVisible  = 1u << 2;
static const uint kNodeFlagFallback = 1u << 3;
static const uint kCamFlagPaused    = 1u << 0;

float4 norm_quat_safe(float4 q) {
    float len2 = dot(q, q);
    if (len2 > 1e-12f) return q * rsqrt(len2);
    return float4(0.0f, 0.0f, 0.0f, 1.0f);
}

float4 slerp_shortest(float4 q0_in, float4 q1_in, float alpha) {
    float4 a = norm_quat_safe(q0_in);
    float4 b = norm_quat_safe(q1_in);
    float d = dot(a, b);
    if (d < 0.0f) { b = -b; d = -d; }
    d = saturate(d);
    if (d > 0.9995f) return norm_quat_safe(lerp(a, b, alpha));
    float theta = acos(d);
    float inv_sin = rcp(sin(theta));
    float w0 = sin((1.0f - alpha) * theta) * inv_sin;
    float w1 = sin(alpha * theta) * inv_sin;
    return norm_quat_safe(a * w0 + b * w1);
}

Affine3x4 build_trs_3x4(float3 pos, float4 q, float s) {
    float xx = q.x * q.x, yy = q.y * q.y, zz = q.z * q.z;
    float xy = q.x * q.y, xz = q.x * q.z, yz = q.y * q.z;
    float wx = q.w * q.x, wy = q.w * q.y, wz = q.w * q.z;
    Affine3x4 m;
    m.r0 = float4(s * (1.0f - 2.0f * (yy + zz)), s * (2.0f * (xy - wz)), s * (2.0f * (xz + wy)), pos.x);
    m.r1 = float4(s * (2.0f * (xy + wz)), s * (1.0f - 2.0f * (xx + zz)), s * (2.0f * (yz - wx)), pos.y);
    m.r2 = float4(s * (2.0f * (xz - wy)), s * (2.0f * (yz + wx)), s * (1.0f - 2.0f * (xx + yy)), pos.z);
    return m;
}

Affine3x4 affine_mul_3x4(Affine3x4 a, Affine3x4 b) {
    Affine3x4 out_m;
    out_m.r0 = a.r0.x * b.r0 + a.r0.y * b.r1 + a.r0.z * b.r2 + float4(0.0f, 0.0f, 0.0f, a.r0.w);
    out_m.r1 = a.r1.x * b.r0 + a.r1.y * b.r1 + a.r1.z * b.r2 + float4(0.0f, 0.0f, 0.0f, a.r1.w);
    out_m.r2 = a.r2.x * b.r0 + a.r2.y * b.r1 + a.r2.z * b.r2 + float4(0.0f, 0.0f, 0.0f, a.r2.w);
    return out_m;
}

Affine3x4 eval_single_node_local(Rv2GpuPoseInput n, uint idx, float alpha) {
    float3 pos = lerp(n.prev_pos_radius.xyz, n.curr_pos_scale.xyz, alpha);
    float4 q   = slerp_shortest(n.prev_quat, n.curr_quat, alpha);
    Affine3x4 m = build_trs_3x4(pos, q, n.curr_pos_scale.w);
    if (idx < cb_attach_count) {
        Rv2AttachMatrix att = g_AttachMatrices[idx];
        Affine3x4 la = {att.r0, att.r1, att.r2};
        m = affine_mul_3x4(la, m);
    }
    return m;
}

float max_axis_scale_3x4(Affine3x4 m) {
    float3 c0 = float3(m.r0.x, m.r1.x, m.r2.x);
    float3 c1 = float3(m.r0.y, m.r1.y, m.r2.y);
    float3 c2 = float3(m.r0.z, m.r1.z, m.r2.z);
    return sqrt(max(0.0f, max(dot(c0, c0), max(dot(c1, c1), dot(c2, c2)))));
}

[numthreads(256, 1, 1)]
void CS_ClearTileHist(uint tid : SV_DispatchThreadID) {
    if (tid < cb_total_hist_elems) g_UavTileHist[tid] = 0u;
}

groupshared uint gs_tile_buckets[256];

[numthreads(256, 1, 1)]
void CS_PoseHierarchyAndCull(uint3 gid : SV_GroupID, uint lane : SV_GroupIndex) {
    uint node_idx = gid.x * 256u + lane;
    float alpha = ((cb_cam_flags & kCamFlagPaused) != 0u) ? 1.0f : saturate(cb_cam_up_alpha.w);

    uint vis_bucket = 0xFFFFFFFFu;
    if (node_idx < cb_node_count) {
        Rv2GpuPoseInput node = g_PoseInputs[node_idx];
        Affine3x4 world_m = eval_single_node_local(node, node_idx, alpha);

        uint p = node.parent_index;
        uint depth = 0u;
        [loop]
        while (p != kInvalidParent && p < cb_node_count && depth < 8u) {
            Rv2GpuPoseInput pnode = g_PoseInputs[p];
            Affine3x4 pm = eval_single_node_local(pnode, p, alpha);
            world_m = affine_mul_3x4(pm, world_m);
            p = pnode.parent_index;
            ++depth;
        }

        Rv2GpuSceneInstance inst;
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
        g_UavEvalInst[node_idx] = inst;

        bool eligible = ((node.flags & kNodeFlagVisible) != 0u) &&
                        ((node.flags & kNodeFlagFallback) == 0u) &&
                        (node.bucket_id < cb_bucket_count);
        if (eligible) {
            float3 center = float3(world_m.r0.w, world_m.r1.w, world_m.r2.w);
            float  radius = max(0.0f, node.prev_pos_radius.w) * max_axis_scale_3x4(world_m);
            float4 c4     = float4(center, 1.0f);
            [unroll]
            for (uint pl = 0u; pl < 6u; ++pl) {
                if (dot(cb_frustum[pl], c4) < -radius) eligible = false;
            }
        }
        if (eligible) vis_bucket = node.bucket_id;
    }

    gs_tile_buckets[lane] = vis_bucket;
    GroupMemoryBarrierWithGroupSync();

    if (node_idx < cb_node_count) {
        if (vis_bucket != 0xFFFFFFFFu) {
            uint rank_before = 0u;
            uint tile_total  = 0u;
            for (uint k = 0u; k < 256u; ++k) {
                if (gs_tile_buckets[k] == vis_bucket) {
                    if (k < lane) ++rank_before;
                    ++tile_total;
                }
            }
            if (rank_before == 0u) g_UavTileHist[vis_bucket * cb_num_tiles + gid.x] = tile_total;
            g_UavNodeVisRank[node_idx] = (rank_before << 24u) | (vis_bucket & 0x00FFFFFFu);
        } else {
            g_UavNodeVisRank[node_idx] = 0xFFFFFFFFu;
        }
    }
}

groupshared uint gs_scan[256];
groupshared uint gs_running_sum;

[numthreads(256, 1, 1)]
void CS_BucketScan(uint3 gid : SV_GroupID, uint lane : SV_GroupIndex) {
    uint b = gid.x;
    if (b >= cb_bucket_count) return;
    if (lane == 0u) gs_running_sum = 0u;
    GroupMemoryBarrierWithGroupSync();

    uint hist_base = b * cb_num_tiles;
    for (uint blk = 0u; blk < cb_num_tiles; blk += 256u) {
        uint t = blk + lane;
        uint cnt = (t < cb_num_tiles) ? g_SrvTileHist[hist_base + t] : 0u;
        gs_scan[lane] = cnt;
        GroupMemoryBarrierWithGroupSync();

        [unroll]
        for (uint step = 1u; step < 256u; step <<= 1u) {
            uint v = gs_scan[lane];
            if (lane >= step) v += gs_scan[lane - step];
            GroupMemoryBarrierWithGroupSync();
            gs_scan[lane] = v;
            GroupMemoryBarrierWithGroupSync();
        }

        if (t < cb_num_tiles) g_UavTileOffsets[hist_base + t] = gs_running_sum + (gs_scan[lane] - cnt);
        GroupMemoryBarrierWithGroupSync();
        if (lane == 0u) gs_running_sum += gs_scan[255];
        GroupMemoryBarrierWithGroupSync();
    }
    if (lane == 0u) g_UavVisCounts[b] = gs_running_sum;
}

[numthreads(256, 1, 1)]
void CS_FinalizeIndirectArgs(uint lane : SV_GroupIndex) {
    if (lane == 0u) gs_running_sum = 0u;
    GroupMemoryBarrierWithGroupSync();

    for (uint blk = 0u; blk < cb_bucket_count; blk += 256u) {
        uint b = blk + lane;
        uint vis = (b < cb_bucket_count) ? g_SrvVisCounts[b] : 0u;
        gs_scan[lane] = vis;
        GroupMemoryBarrierWithGroupSync();

        [unroll]
        for (uint step = 1u; step < 256u; step <<= 1u) {
            uint v = gs_scan[lane];
            if (lane >= step) v += gs_scan[lane - step];
            GroupMemoryBarrierWithGroupSync();
            gs_scan[lane] = v;
            GroupMemoryBarrierWithGroupSync();
        }

        if (b < cb_bucket_count) {
            Rv2GpuBucketDesc desc = g_CsBuckets[b];
            uint base_off = 0u, emit_cnt = 0u;
            if (cb_explicit_bucket_cap != 0u) {
                base_off = desc.instance_base_offset;
                uint avail = (base_off < cb_max_instances) ? (cb_max_instances - base_off) : 0u;
                emit_cnt = min(vis, min(desc.instance_capacity, avail));
            } else {
                base_off = gs_running_sum + (gs_scan[lane] - vis);
                uint avail = (base_off < cb_max_instances) ? (cb_max_instances - base_off) : 0u;
                emit_cnt = min(vis, avail);
            }
            g_UavBaseOffsets[b] = base_off;
            g_UavCapacities[b]  = emit_cnt;

            uint byte_off = b * 20u;
            g_UavIndirect.Store4(byte_off, uint4(desc.index_count, emit_cnt, desc.start_index, asuint(desc.base_vertex)));
            g_UavIndirect.Store(byte_off + 16u, base_off);
        }
        GroupMemoryBarrierWithGroupSync();
        if (lane == 0u) gs_running_sum += gs_scan[255];
        GroupMemoryBarrierWithGroupSync();
    }
}

[numthreads(256, 1, 1)]
void CS_ScatterInstances(uint3 gid : SV_GroupID, uint lane : SV_GroupIndex) {
    uint node_idx = gid.x * 256u + lane;
    if (node_idx >= cb_node_count) return;
    uint packed = g_SrvNodeVisRank[node_idx];
    if (packed == 0xFFFFFFFFu) return;
    uint b           = packed & 0x00FFFFFFu;
    uint rank_before = packed >> 24u;
    uint within_b    = g_SrvTileOffsets[b * cb_num_tiles + gid.x] + rank_before;
    if (within_b < g_SrvCapacities[b]) {
        g_UavCompactInst[g_SrvBaseOffsets[b] + within_b] = g_SrvEvalInst[node_idx];
    }
}

#else

cbuffer Rv2BucketDrawCB : register(b5) {
    uint cb_draw_bucket_id;
    uint cb_draw_pad0;
    uint cb_draw_pad1;
    uint cb_draw_pad2;
};

cbuffer Rv2DrawCameraCB : register(b6) {
    float4 g_vp_r0;
    float4 g_vp_r1;
    float4 g_vp_r2;
    float4 g_vp_r3;
    float4 g_frustum[6];
    float4 g_cam_pos_time;
    float4 g_cam_right_dt;
    float4 g_cam_up_alpha;
    float4 g_cam_fwd_far;
    uint4  g_cam_counts0;
    uint4  g_cam_counts1;
};

StructuredBuffer<uint>                g_DrawBucketBases : register(t13);
StructuredBuffer<Rv2GpuBucketDesc>    g_DrawBuckets     : register(t14);
StructuredBuffer<Rv2GpuSceneInstance> g_DrawInstances   : register(t15);

struct VsIn {
    float3 pos    : POSITION0;
    float3 normal : NORMAL0;
    float2 uv     : TEXCOORD0;
    uint   iid    : SV_InstanceID;
};

struct VsOut {
    float4 clip_pos     : SV_Position;
    float3 world_normal : NORMAL0;
    float2 uv           : TEXCOORD0;
    float2 emblem_uv    : TEXCOORD1;
    nointerpolation uint inst_slot : TEXCOORD2;
};

VsOut VS_SceneInstanced(VsIn vin) {
    uint inst_slot = g_DrawBucketBases[cb_draw_bucket_id] + vin.iid;
    Rv2GpuSceneInstance inst = g_DrawInstances[inst_slot];

    float4 lp = float4(vin.pos, 1.0f);
    float3 wp = float3(dot(lp, inst.world_r0), dot(lp, inst.world_r1), dot(lp, inst.world_r2));

    float3 wn = float3(dot(vin.normal, inst.world_r0.xyz), dot(vin.normal, inst.world_r1.xyz), dot(vin.normal, inst.world_r2.xyz));
    float wn2 = dot(wn, wn);
    wn = (wn2 > 1e-12f) ? (wn * rsqrt(wn2)) : float3(0.0f, 1.0f, 0.0f);

    VsOut o;
    o.clip_pos     = wp.x * g_vp_r0 + wp.y * g_vp_r1 + wp.z * g_vp_r2 + g_vp_r3;
    o.world_normal = wn;
    o.uv           = vin.uv;
    o.emblem_uv    = inst.emblem_and_uv.xy + vin.uv * inst.emblem_and_uv.zw;
    o.inst_slot    = inst_slot;
    return o;
}

float4 PS_SceneInstanced(VsOut pin, bool is_front : SV_IsFrontFace) : SV_Target0 {
    Rv2GpuSceneInstance inst = g_DrawInstances[pin.inst_slot];
    uint mat_flags = g_DrawBuckets[cb_draw_bucket_id].material_flags;

    float dissolve = saturate(-inst.obj_vars.z);
    if ((mat_flags & 1u) != 0u) {
        float pattern = abs(frac(pin.uv.x * 4.0f + pin.uv.y * 4.0f) * 2.0f - 1.0f);
        if (dissolve > pattern || inst.primary_color.a < 0.05f) {
            discard;
        }
    }

    float3 n = normalize(pin.world_normal);
    if (((mat_flags & 2u) != 0u) && !is_front) n = -n;

    float2 euv = frac(pin.emblem_uv);
    float ex = saturate(1.0f - abs(euv.x - 0.5f) * 3.0f);
    float ey = saturate(1.0f - abs(euv.y - 0.5f) * 3.0f);
    float emblem_mask = ex * ey;

    float3 coat_rgb = lerp(inst.primary_color.rgb, inst.secondary_color.rgb, emblem_mask * saturate(inst.secondary_color.a));

    float3 light_dir = float3(0.0f, 0.6f, -0.8f);
    float ndotl = saturate(dot(n, light_dir));
    float diffuse = ((mat_flags & 4u) != 0u) ? 1.0f : (0.35f + 0.65f * ndotl);

    float hull_ratio   = saturate(inst.obj_vars.x);
    float shield_ratio = saturate(inst.obj_vars.y);
    float dmg_flash    = saturate(inst.obj_vars.z);
    float cloak_ratio  = saturate(inst.obj_vars.w);

    float3 hull_lit = coat_rgb * diffuse * (0.45f + 0.55f * hull_ratio);
    float3 ember    = float3(0.95f, 0.25f, 0.05f) * (dmg_flash * 0.40f);
    float3 shield   = float3(0.15f, 0.55f, 1.00f) * (shield_ratio * 0.12f);
    float3 rgb      = lerp(hull_lit + ember + shield, float3(0.20f, 0.32f, 0.45f), cloak_ratio * 0.65f);

    float out_a = saturate(inst.primary_color.a * (1.0f - cloak_ratio * 0.5f));
    return float4(saturate(rgb), out_a);
}

#endif
