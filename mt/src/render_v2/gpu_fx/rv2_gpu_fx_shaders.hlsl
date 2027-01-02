// ============================================================================
// Render Pipeline V2.1 — GPUFX Precompiled Shader Source (Shader Model 5.0)
// Path: mt/src/render_v2/gpu_fx/rv2_gpu_fx_shaders.hlsl
//
// Precompiled offline via Windows SDK fxc.exe (/nologo /O3 /Ges /Gis /WX) into
// `rv2_gpu_fx_shaders_dxbc.h` as embedded `constexpr uint8_t[]` DXBC blobs so
// the runtime plugin (`version.dll`) has ZERO d3dcompiler/d3d11 DLL imports.
//
// Struct layouts match `mt/src/render_v2/schema/rv2_gpu_abi.h` byte-for-byte:
//   - Rv2GpuCameraCB        : 256 B (register b0; offset 228 = g_DefLutCount)
//   - Rv2GpuParticle        :  64 B
//   - Rv2ParticleSpawnEvent :  64 B
//   - Rv2GpuEmitterParams   :  64 B
//   - Rv2GpuParticleSortKey :  16 B
//   - Rv2GpuTrailVertex     :  32 B
//
// V2.1 Vanilla Curve LUT & Atlas Flipbook Parity:
//   - 64-step uniform baked `EmitterDefLUT` (`g_CsDefLuts` / `g_VsDefLuts`,
//     194 x float4 = 3,104 B/def) storing affine `(scale, bias)` curves for
//     Size, RGBA, and Roll / SpinZ, plus exact Clausewitz `HalfPixelWH`,
//     `RowsCols`, `tiles_x`, `tiles_y`, and `anim_cycles`.
//   - `g_PassParam1 == 3` (`kRv2PsModePdxParticle`): exact Clausewitz
//     `particle.shader` `ToLinear(rgb)` (`pow(rgb, 2.2)`), dual-tile flipbook
//     `vColorBlend` cross-fade, and `0.8f` bloom-reduction alpha multiplier.
//   - `g_PassParam1 == 4` (`kRv2PsModeDiscard`): zero-pixel discard safeguard
//     for unresolved material groups (0 white-ball leakage).
// ============================================================================

static const uint kMaxBlendGroups     = 256u;
static const uint kEmitterWorldSpace  = 1u << 0;
static const uint kEmitterVelAligned  = 1u << 1;
static const uint kEmitterAlive       = 1u << 2;

static const uint kCamFlagPaused         = 1u << 0;
static const uint kCamFlagMidTickInterp  = 1u << 1;
static const uint kCamFlagClearParticles = 1u << 2;

static const uint kLutSteps              = 64u;
static const uint kLutVec4Stride         = 194u; // 2 header float4s + 3 * 64 curve float4s
static const uint kSpawnFlagLutMode      = 0x80000000u;
static const uint kLutFlagValid          = 1u << 0;
static const uint kLutFlagAnimSheet      = 1u << 1;
static const uint kLutFlagRollCurve      = 1u << 2;

cbuffer Rv2FrameCB : register(b0) {
    float4 g_ViewProjR0;          // 0..15
    float4 g_ViewProjR1;          // 16..31
    float4 g_ViewProjR2;          // 32..47
    float4 g_ViewProjR3;          // 48..63
    float4 g_FrustumPlanes[6];    // 64..159
    float4 g_CamPosTime;          // 160..175: xyz = world cam pos, w = sim time (s)
    float4 g_CamRightDt;          // 176..191: xyz = cam right, w = real dt (s)
    float4 g_CamUpAlpha;          // 192..207: xyz = cam up, w = interp alpha
    float4 g_CamFwdFar;           // 208..223: xyz = cam forward, w = far plane
    uint   g_NodeCount;           // 224
    uint   g_DefLutCount;         // 228 (Rv2GpuCameraCB::bucket_count)
    uint   g_ParticleCapacity;    // 232
    uint   g_FrameSeq;            // 236
    uint   g_SpawnEventCount;     // 240: total expanded spawn items this frame
    uint   g_ActiveEmitterCount;  // 244: emitter table bound size
    uint   g_Flags;               // 248: kCamFlag*
    uint   g_SerialBase;          // 252: monotonic tie-break base
};

cbuffer Rv2PassCB : register(b1) {
    uint g_PassParam0; // Spawn: 0=1:1 events, 1=expanded work items; Radix: 0=depth, 1=group; VS/PS: group_id
    uint g_PassParam1; // Radix: bit_shift (0,8,16,24); VS/PS: ps_mode (0=flat,1=tex,2=soft,3=pdx_particle,4=discard)
    uint g_PassParam2; // Reserved / flags
    uint g_PassParam3; // Reserved
};

struct Rv2GpuParticle {
    float4 pos_size;       // 0..15:  xyz = world pos, w = current billboard half-extent
    float4 vel_rot;        // 16..31: xyz = velocity, w = current rotation angle (rad)
    float4 color_rgba;     // 32..47: evaluated rgba tint (sRGB [0..1] in pool; ToLinear applied in VS for mode 3)
    float  age_s;          // 48
    float  lifetime_s;     // 52
    uint   emitter_blend;  // 56: low 16b = blend_group_id, high 16b = emitter_slot
    uint   serial;         // 60: monotonic spawn serial
};

// Internal 32-byte per-particle immutable birth base attributes (`base_[0/1]`)
struct Rv2GpuParticleBase {
    float4 base_rgba;   // 0..15:  birth base RGBA in [0..1] (routed through color_chan_map)
    float  base_size;   // 16..19: birth base half-extent (0.5 * eff_scale * p92.base_size)
    float  base_rot;    // 20..23: if kLutFlagRollCurve: base_roll_rad; else: base_spin_rad_s
    uint   lut_meta;    // 24..27: bit31=kSpawnFlagLutMode, [28..30]=age_q3, [21..27]=alpha_q7, [16..20]=ty, [11..15]=tx, [0..10]=def_id
    float  half_scale;  // 28..31: 0.5 * eff_scale (scales additive/overwrite size_bias)
};

struct Rv2ParticleSpawnEvent {
    float4 pos_size;       // 0..15
    float4 vel_rot;        // 16..31
    float4 color_rgba;     // 32..47
    float  lifetime_s;     // 48
    uint   blend_group_id; // 52: low 16b = blend_group_id, high 16b = emitter_slot
    uint   burst_count;    // 56: legacy burst count, OR (f16(half_scale)<<16 | f16(spin_rad_s)) when bit31 of seed_and_flags == 1
    uint   seed_and_flags; // 60: legacy PRNG seed, OR packed lut_meta when bit31 == 1
};

struct Rv2GpuEmitterParams {
    float4 world_pos_drag;   // 0..15:  xyz = emitter world pos, w = linear drag coeff
    float4 force_accel_spin; // 16..31: xyz = constant accel, w = angular velocity (rad/s)
    float4 size_alpha_curve; // 32..47: (start_scale, end_scale, fade_in_frac, fade_out_frac)
    uint   emitter_slot;     // 48
    uint   blend_group_id;   // 52
    uint   flags;            // 56
    uint   reserved0;        // 60
};

struct Rv2GpuParticleSortKey {
    float cam_depth;      // 0
    uint  blend_group_id; // 4
    uint  serial;         // 8
    uint  particle_index; // 12
};

struct Rv2GpuTrailVertex {
    float4 pos_width; // 0..15:  xyz = world pos, w = ribbon half-width
    float4 color_uv;  // 16..31: rg = uv, b = asfloat(packed_rgba8), a = alpha_scale
};

// ============================================================================
// Shared Math, sRGB->Linear & Curve Helpers
// ============================================================================

float4 project_world_to_clip(float3 world_pos) {
    return world_pos.x * g_ViewProjR0
         + world_pos.y * g_ViewProjR1
         + world_pos.z * g_ViewProjR2
         + g_ViewProjR3;
}

float compute_cam_depth(float3 world_pos) {
    return dot(world_pos - g_CamPosTime.xyz, g_CamFwdFar.xyz);
}

// Exact match for `ToLinear(float3 aGamma)` in Clausewitz `standardfuncsgfx.fxh` (NaN-safe at 0.0f)
float pdx_to_linear_ch(float c) {
    return (c > 0.0f) ? pow(max(c, 1e-12f), 2.2f) : 0.0f;
}

float3 pdx_to_linear_rgb(float3 rgb) {
    return float3(pdx_to_linear_ch(rgb.x), pdx_to_linear_ch(rgb.y), pdx_to_linear_ch(rgb.z));
}

float2 evaluate_size_alpha_curve(float4 curve, float age_s, float lifetime_s) {
    float inv_life = (lifetime_s > 1e-6f) ? rcp(lifetime_s) : 0.0f;
    float t = saturate(age_s * inv_life);

    // Default-initialized (0, 0, ...) curve behaves as neutral scale = 1.0
    bool neutral_size = (curve.x == 0.0f) && (curve.y == 0.0f);
    float size_scale = neutral_size ? 1.0f : lerp(curve.x, curve.y, t);

    float fade_in  = (curve.z > 1e-6f) ? saturate(t * rcp(curve.z)) : 1.0f;
    float fade_out = (curve.w > 1e-6f) ? saturate((1.0f - t) * rcp(curve.w)) : 1.0f;
    return float2(max(0.0f, size_scale), fade_in * fade_out);
}

uint pcg_hash(inout uint state) {
    state = state * 747796405u + 2891336453u;
    uint word = ((state >> ((state >> 28u) + 4u)) ^ state) * 277803737u;
    return (word >> 22u) ^ word;
}

float rand01(inout uint state) {
    return float(pcg_hash(state) >> 8u) * (1.0f / 16777216.0f);
}

// Order-preserving float->uint32 key for back-to-front (descending) depth sort
uint extract_radix_digit(Rv2GpuParticleSortKey k, uint key_source, uint bit_shift) {
    uint word = 0u;
    if (key_source == 0u) {
        uint u = asuint(k.cam_depth);
        if ((u & 0x7FFFFFFFu) == 0u) {
            u = 0u; // Unify -0.0f and +0.0f so serial tie-break applies identically
        }
        uint asc = ((u & 0x80000000u) != 0u) ? (~u) : (u ^ 0x80000000u);
        word = ~asc; // Descending: larger cam_depth => smaller uint key => drawn first
    } else {
        word = k.blend_group_id;
    }
    return (word >> bit_shift) & 0xFFu;
}

// ============================================================================
// Resource Declarations (bound selectively per stage; zero SRV/UAV overlap)
// ============================================================================

#ifdef RV2_COMPILE_CS

// Compute SRVs
StructuredBuffer<Rv2GpuParticle>        g_OldPool              : register(t0);
StructuredBuffer<Rv2GpuParticleBase>    g_OldBase              : register(t1);
StructuredBuffer<uint>                  g_PrevCounters         : register(t2);
StructuredBuffer<uint>                  g_GroupSurviveCountsIn : register(t3);
StructuredBuffer<uint>                  g_GroupSurviveOffsets  : register(t4);
StructuredBuffer<Rv2GpuEmitterParams>   g_Emitters             : register(t5);
StructuredBuffer<float4>                g_EmitterPrevPos       : register(t6);
StructuredBuffer<Rv2ParticleSpawnEvent> g_SpawnEvents          : register(t7);
StructuredBuffer<uint2>                 g_SpawnWorkItems       : register(t8);
StructuredBuffer<uint>                  g_CurrCountersIn       : register(t9);
StructuredBuffer<Rv2GpuParticleSortKey> g_KeysIn               : register(t10);
StructuredBuffer<uint>                  g_RadixHistIn          : register(t11);
StructuredBuffer<uint>                  g_RadixOffsetsIn       : register(t12);
StructuredBuffer<uint>                  g_RadixBlockSumsIn     : register(t13);
StructuredBuffer<uint>                  g_RadixBlockOffsetsIn  : register(t14);
StructuredBuffer<uint>                  g_GroupBoundsIn        : register(t15);
StructuredBuffer<float4>                g_CsDefLuts            : register(t16);

// Compute UAVs (strictly <= 4 UAVs bound per CS kernel for D3D11 FL 11_0)
RWStructuredBuffer<uint>                  u_GroupSurviveCounts  : register(u0);
RWStructuredBuffer<uint>                  u_GroupSurviveOffsets : register(u0);
RWStructuredBuffer<uint>                  u_CurrCounters        : register(u1);
RWByteAddressBuffer                       u_CurrDispatchArgs    : register(u2);
RWStructuredBuffer<uint>                  u_GroupBounds         : register(u3);

RWStructuredBuffer<Rv2GpuParticle>        u_NewPool             : register(u0);
RWStructuredBuffer<Rv2GpuParticleBase>    u_NewBase             : register(u1);
RWStructuredBuffer<Rv2GpuParticleSortKey> u_KeysOut             : register(u2);

RWStructuredBuffer<uint>                  u_RadixHist           : register(u0);
RWStructuredBuffer<uint>                  u_RadixOffsets        : register(u0);
RWStructuredBuffer<uint>                  u_RadixBlockSums      : register(u1);
RWStructuredBuffer<uint>                  u_RadixBlockOffsets   : register(u0);

RWByteAddressBuffer                       u_IndexedDrawArgs     : register(u0);
RWByteAddressBuffer                       u_InstancedDrawArgs   : register(u1);

// Sample 64-step baked vanilla curve LUT at normalized `t = saturate(age_s / lifetime_s)`
void evaluate_baked_def_lut(
    uint               def_id,
    Rv2GpuParticleBase base_rec,
    float              age_s,
    float              lifetime_s,
    float              dt,
    bool               is_spawn,
    inout float        io_half_size,
    inout float        io_rot_rad,
    inout float4       io_rgba)
{
    uint lut_base = def_id * kLutVec4Stride;
    uint lut_flags = asuint(g_CsDefLuts[lut_base + 1u].w);
    if ((lut_flags & kLutFlagValid) == 0u) {
        return;
    }

    float inv_life = (lifetime_s > 1e-6f) ? rcp(lifetime_s) : 0.0f;
    float u = saturate(age_s * inv_life) * 63.0f;
    uint k0 = min(uint(u), 62u);
    uint k1 = k0 + 1u;
    float frac_u = saturate(u - float(k0));

    float4 col_s = lerp(g_CsDefLuts[lut_base + 2u   + k0], g_CsDefLuts[lut_base + 2u   + k1], frac_u);
    float4 col_b = lerp(g_CsDefLuts[lut_base + 66u  + k0], g_CsDefLuts[lut_base + 66u  + k1], frac_u);
    float4 kin   = lerp(g_CsDefLuts[lut_base + 130u + k0], g_CsDefLuts[lut_base + 130u + k1], frac_u);

    float alpha_mult = float((base_rec.lut_meta >> 21u) & 0x7Fu) * (1.0f / 127.0f);

    io_half_size = max(0.0f, base_rec.base_size * kin.x + base_rec.half_scale * kin.y);
    io_rgba      = saturate(base_rec.base_rgba * col_s + col_b);
    io_rgba.w   *= alpha_mult;

    if ((lut_flags & kLutFlagRollCurve) != 0u) {
        io_rot_rad = base_rec.base_rot * kin.z + kin.w;
    } else if (!is_spawn && dt > 0.0f) {
        float spin_rad_s = base_rec.base_rot * kin.z + kin.w;
        io_rot_rad += spin_rad_s * dt;
    }
}

// ============================================================================
// 1. CS_CompactCount: Count surviving particles per 1024-particle tile
// ============================================================================

groupshared uint s_reduce256[256];

[numthreads(256, 1, 1)]
void CS_CompactCount(uint3 group_id : SV_GroupID, uint lane : SV_GroupIndex) {
    uint old_live = ((g_Flags & kCamFlagClearParticles) != 0u) ? 0u : g_PrevCounters[2];
    float dt = ((g_Flags & kCamFlagPaused) != 0u) ? 0.0f : max(0.0f, g_CamRightDt.w);

    uint base = group_id.x * 1024u;
    uint my_survive = 0u;

    [unroll]
    for (uint sub = 0u; sub < 4u; ++sub) {
        uint idx = base + sub * 256u + lane;
        if (idx < old_live) {
            Rv2GpuParticle p = g_OldPool[idx];
            if (p.lifetime_s > 0.0f && (p.age_s + dt) < p.lifetime_s) {
                ++my_survive;
            }
        }
    }

    s_reduce256[lane] = my_survive;
    GroupMemoryBarrierWithGroupSync();

    [unroll]
    for (uint stride = 128u; stride > 0u; stride >>= 1u) {
        if (lane < stride) {
            s_reduce256[lane] += s_reduce256[lane + stride];
        }
        GroupMemoryBarrierWithGroupSync();
    }

    if (lane == 0u) {
        u_GroupSurviveCounts[group_id.x] = s_reduce256[0];
    }
}

// ============================================================================
// 2. CS_PrefixScanGroups: Single-group exclusive scan over <= 2048 tile counts
//    + exact frame admission counters + DispatchIndirect arguments
// ============================================================================

groupshared uint s_group_scan[2048];

[numthreads(1024, 1, 1)]
void CS_PrefixScanGroups(uint tid : SV_GroupIndex) {
    uint old_live = ((g_Flags & kCamFlagClearParticles) != 0u) ? 0u : g_PrevCounters[2];
    uint num_old_groups = (old_live + 1023u) >> 10;

    s_group_scan[tid]         = (tid < num_old_groups) ? g_GroupSurviveCountsIn[tid] : 0u;
    s_group_scan[tid + 1024u] = ((tid + 1024u) < num_old_groups) ? g_GroupSurviveCountsIn[tid + 1024u] : 0u;

    [unroll]
    for (uint step = 0u; step < 11u; ++step) {
        GroupMemoryBarrierWithGroupSync();
        uint d   = 1024u >> step;
        uint off = 1u << step;
        if (tid < d) {
            uint ai = off * (2u * tid + 1u) - 1u;
            uint bi = off * (2u * tid + 2u) - 1u;
            s_group_scan[bi] += s_group_scan[ai];
        }
    }

    GroupMemoryBarrierWithGroupSync();
    uint total_surviving = s_group_scan[2047];
    if (tid == 0u) {
        s_group_scan[2047] = 0u;
    }

    [unroll]
    for (uint step2 = 0u; step2 < 11u; ++step2) {
        GroupMemoryBarrierWithGroupSync();
        uint d2   = 1u << step2;
        uint off2 = 1024u >> step2;
        if (tid < d2) {
            uint ai = off2 * (2u * tid + 1u) - 1u;
            uint bi = off2 * (2u * tid + 2u) - 1u;
            uint tmp = s_group_scan[ai];
            s_group_scan[ai] = s_group_scan[bi];
            s_group_scan[bi] += tmp;
        }
    }
    GroupMemoryBarrierWithGroupSync();

    u_GroupSurviveOffsets[tid]         = s_group_scan[tid];
    u_GroupSurviveOffsets[tid + 1024u] = s_group_scan[tid + 1024u];

    if (tid < kMaxBlendGroups) {
        u_GroupBounds[2u * tid + 0u] = 0xFFFFFFFFu;
        u_GroupBounds[2u * tid + 1u] = 0u;
    }

    if (tid == 0u) {
        uint room      = (total_surviving < g_ParticleCapacity) ? (g_ParticleCapacity - total_surviving) : 0u;
        uint accepted  = min(g_SpawnEventCount, room);
        uint dropped   = g_SpawnEventCount - accepted;
        uint new_live  = total_surviving + accepted;
        uint num_tiles = (new_live + 1023u) >> 10;

        uint tile_groups   = max(1u, num_tiles);
        uint scan_groups   = max(1u, (256u * num_tiles + 1023u) >> 10);
        uint bounds_groups = max(1u, (new_live + 255u) >> 8);

        u_CurrCounters[0] = total_surviving;
        u_CurrCounters[1] = accepted;
        u_CurrCounters[2] = new_live;
        u_CurrCounters[3] = num_tiles;
        u_CurrCounters[4] = dropped;

        // 4 x uint3 DispatchIndirect argument records (48 bytes total)
        u_CurrDispatchArgs.Store3(0u,  uint3(tile_groups,   1u, 1u));
        u_CurrDispatchArgs.Store3(12u, uint3(tile_groups,   1u, 1u));
        u_CurrDispatchArgs.Store3(24u, uint3(scan_groups,   1u, 1u));
        u_CurrDispatchArgs.Store3(36u, uint3(bounds_groups, 1u, 1u));
    }
}

// ============================================================================
// 3. CS_PhysicsCompact: Advance physics, forces, drag, local-space delta,
//    64-step baked vanilla curves (or analytical fallback), preserve strict
//    serial order, and seed initial sort keys
// ============================================================================

groupshared uint s_compact_scan[256];

[numthreads(256, 1, 1)]
void CS_PhysicsCompact(uint3 group_id : SV_GroupID, uint lane : SV_GroupIndex) {
    uint old_live = ((g_Flags & kCamFlagClearParticles) != 0u) ? 0u : g_PrevCounters[2];
    float dt = ((g_Flags & kCamFlagPaused) != 0u) ? 0.0f : max(0.0f, g_CamRightDt.w);

    uint base = group_id.x * 1024u;
    uint running_out = (base < old_live) ? g_GroupSurviveOffsets[group_id.x] : 0u;

    [unroll]
    for (uint sub = 0u; sub < 4u; ++sub) {
        uint idx = base + sub * 256u + lane;
        bool valid = (idx < old_live);

        Rv2GpuParticle p = (Rv2GpuParticle)0;
        Rv2GpuParticleBase base_rec = (Rv2GpuParticleBase)0;
        bool keep = false;

        if (valid) {
            p = g_OldPool[idx];
            base_rec = g_OldBase[idx];
            keep = (p.lifetime_s > 0.0f) && ((p.age_s + dt) < p.lifetime_s);
        }

        uint flag = keep ? 1u : 0u;
        s_compact_scan[lane] = flag;
        GroupMemoryBarrierWithGroupSync();

        [unroll]
        for (uint h = 1u; h < 256u; h <<= 1u) {
            uint v = s_compact_scan[lane];
            if (lane >= h) {
                v += s_compact_scan[lane - h];
            }
            GroupMemoryBarrierWithGroupSync();
            s_compact_scan[lane] = v;
            GroupMemoryBarrierWithGroupSync();
        }

        uint sub_total  = s_compact_scan[255];
        uint local_excl = s_compact_scan[lane] - flag;

        if (keep) {
            uint out_idx = running_out + local_excl;
            if (dt > 0.0f) {
                p.age_s += dt;
                bool use_lut = ((base_rec.lut_meta & kSpawnFlagLutMode) != 0u);
                uint em_slot = p.emitter_blend >> 16u;
                if (em_slot < g_ActiveEmitterCount) {
                    Rv2GpuEmitterParams em = g_Emitters[em_slot];
                    if ((em.flags & kEmitterAlive) != 0u) {
                        if ((em.flags & kEmitterWorldSpace) == 0u) {
                            float4 prev_ep = g_EmitterPrevPos[em_slot];
                            if (prev_ep.w > 0.5f) {
                                p.pos_size.xyz += (em.world_pos_drag.xyz - prev_ep.xyz);
                            }
                        }
                        p.vel_rot.xyz += em.force_accel_spin.xyz * dt;
                        float drag = max(0.0f, em.world_pos_drag.w);
                        if (drag > 0.0f) {
                            p.vel_rot.xyz *= rcp(1.0f + drag * dt);
                        }
                        if (!use_lut) {
                            p.vel_rot.w += em.force_accel_spin.w * dt;
                            float2 sa = evaluate_size_alpha_curve(em.size_alpha_curve, p.age_s, p.lifetime_s);
                            p.pos_size.w   = base_rec.base_size * sa.x;
                            p.color_rgba.w = base_rec.base_rgba.w * sa.y;
                        }
                    }
                }

                if (use_lut) {
                    uint def_id = base_rec.lut_meta & 0x7FFu;
                    if (def_id > 0u && def_id < g_DefLutCount) {
                        evaluate_baked_def_lut(
                            def_id, base_rec, p.age_s, p.lifetime_s, dt, false,
                            p.pos_size.w, p.vel_rot.w, p.color_rgba);
                    }
                }

                p.pos_size.xyz += p.vel_rot.xyz * dt;
            }

            u_NewPool[out_idx] = p;
            u_NewBase[out_idx] = base_rec;

            Rv2GpuParticleSortKey key;
            key.cam_depth      = compute_cam_depth(p.pos_size.xyz);
            key.blend_group_id = p.emitter_blend & 0xFFFFu;
            key.serial         = p.serial;
            key.particle_index = out_idx;
            u_KeysOut[out_idx] = key;
        }

        running_out += sub_total;
        GroupMemoryBarrierWithGroupSync();
    }
}

// ============================================================================
// 4. CS_Spawn: Deterministically materialize CPU spawn events / GPU bursts
//    into compacted pool tail & evaluate birth curve LUT (t = age0 / lifetime)
// ============================================================================

[numthreads(256, 1, 1)]
void CS_Spawn(uint3 dtid : SV_DispatchThreadID) {
    uint tid = dtid.x;
    uint accepted = g_CurrCountersIn[1];
    if (tid >= accepted) {
        return;
    }

    uint event_idx = tid;
    uint sub_idx   = 0u;
    if (g_PassParam0 != 0u) {
        uint2 item = g_SpawnWorkItems[tid];
        event_idx = item.x;
        sub_idx   = item.y;
    }

    Rv2ParticleSpawnEvent ev = g_SpawnEvents[event_idx];
    float3 pos   = ev.pos_size.xyz;
    float  size0 = max(0.0f, ev.pos_size.w);
    float3 vel   = ev.vel_rot.xyz;
    float  rot0  = ev.vel_rot.w;
    float4 col   = ev.color_rgba;
    float  life  = max(1e-4f, ev.lifetime_s);
    float  age0  = 0.0f;

    bool use_lut = false;
    uint def_id  = 0u;
    if ((ev.seed_and_flags & kSpawnFlagLutMode) != 0u) {
        uint cand_id = ev.seed_and_flags & 0x7FFu;
        if (cand_id > 0u && cand_id < g_DefLutCount) {
            uint cand_flags = asuint(g_CsDefLuts[cand_id * kLutVec4Stride + 1u].w);
            if ((cand_flags & kLutFlagValid) != 0u) {
                use_lut = true;
                def_id  = cand_id;
            }
        }
    }

    // Deterministic GPU-side burst expansion (only when NOT in V2.1 explicit LUT mode)
    if (!use_lut && ev.burst_count > 1u) {
        uint rng = ev.seed_and_flags ^ ((sub_idx + 1u) * 2654435761u);
        float z     = 2.0f * rand01(rng) - 1.0f;
        float phi   = 6.283185307f * rand01(rng);
        float r_xy  = sqrt(saturate(1.0f - z * z));
        float s_phi, c_phi;
        sincos(phi, s_phi, c_phi);
        float3 dir  = float3(r_xy * c_phi, r_xy * s_phi, z);
        float speed_scale = 0.5f + 0.75f * rand01(rng);
        float base_speed  = length(vel);
        vel  = (base_speed > 1e-5f) ? (vel * speed_scale + dir * (0.25f * base_speed)) : (dir * speed_scale);
        rot0 += (2.0f * rand01(rng) - 1.0f) * 3.14159265f;
        life *= (0.75f + 0.5f * rand01(rng));
    }

    Rv2GpuParticleBase base_rec;
    base_rec.base_rgba  = col;
    base_rec.base_size  = size0;
    base_rec.base_rot   = rot0;
    base_rec.lut_meta   = use_lut ? ev.seed_and_flags : 0u;
    base_rec.half_scale = 1.0f;

    if (use_lut) {
        uint q3 = (ev.seed_and_flags >> 28u) & 0x7u;
        if (q3 != 0u) {
            age0 = float(q3) * 0.125f * life;
        }
        float spin0   = f16tof32(ev.burst_count & 0xFFFFu);
        float half_sc = f16tof32((ev.burst_count >> 16u) & 0xFFFFu);
        base_rec.half_scale = half_sc;
        base_rec.base_rot   = spin0;

        uint lut_flags = asuint(g_CsDefLuts[def_id * kLutVec4Stride + 1u].w);
        if ((lut_flags & kLutFlagRollCurve) != 0u) {
            base_rec.base_rot = rot0;
        }
        evaluate_baked_def_lut(
            def_id, base_rec, age0, life, 0.0f, true,
            size0, rot0, col);
    } else {
        uint em_slot = ev.blend_group_id >> 16u;
        if (em_slot < g_ActiveEmitterCount) {
            Rv2GpuEmitterParams em = g_Emitters[em_slot];
            if ((em.flags & kEmitterAlive) != 0u) {
                float2 sa0 = evaluate_size_alpha_curve(em.size_alpha_curve, 0.0f, life);
                size0 = base_rec.base_size * sa0.x;
                col.w = base_rec.base_rgba.w * sa0.y;
            }
        }
    }

    uint out_idx = g_CurrCountersIn[0] + tid;
    Rv2GpuParticle p;
    p.pos_size      = float4(pos, size0);
    p.vel_rot       = float4(vel, rot0);
    p.color_rgba    = col;
    p.age_s         = age0;
    p.lifetime_s    = life;
    p.emitter_blend = ev.blend_group_id;
    p.serial        = g_SerialBase + tid;

    u_NewPool[out_idx] = p;
    u_NewBase[out_idx] = base_rec;

    Rv2GpuParticleSortKey key;
    key.cam_depth      = compute_cam_depth(pos);
    key.blend_group_id = ev.blend_group_id & 0xFFFFu;
    key.serial         = p.serial;
    key.particle_index = out_idx;
    u_KeysOut[out_idx] = key;
}

// ============================================================================
// 5. CS_RadixHistogram: Per-1024-key tile 256-bin digit histogram
// ============================================================================

groupshared uint s_radix_hist[256];

[numthreads(256, 1, 1)]
void CS_RadixHistogram(uint3 group_id : SV_GroupID, uint lane : SV_GroupIndex) {
    uint live_count = g_CurrCountersIn[2];
    uint num_tiles  = g_CurrCountersIn[3];
    bool active_tile = (group_id.x < num_tiles) && (live_count > 0u);

    s_radix_hist[lane] = 0u;
    GroupMemoryBarrierWithGroupSync();

    uint base = group_id.x * 1024u;
    [unroll]
    for (uint sub = 0u; sub < 4u; ++sub) {
        uint idx = base + sub * 256u + lane;
        if (active_tile && (idx < live_count)) {
            uint d = extract_radix_digit(g_KeysIn[idx], g_PassParam0, g_PassParam1);
            InterlockedAdd(s_radix_hist[d], 1u);
        }
    }

    GroupMemoryBarrierWithGroupSync();
    if (active_tile) {
        u_RadixHist[lane * num_tiles + group_id.x] = s_radix_hist[lane];
    }
}

// ============================================================================
// 6. CS_RadixPrefixScan & CS_RadixScanBlocks: 2-level exclusive prefix sum
//    over 256 * num_tiles histogram entries (up to 524,288 entries = 2M keys)
// ============================================================================

groupshared uint s_hist_block[1024];

[numthreads(256, 1, 1)]
void CS_RadixPrefixScan(uint3 group_id : SV_GroupID, uint lane : SV_GroupIndex) {
    uint num_tiles = g_CurrCountersIn[3];
    uint total_entries = 256u * num_tiles;
    uint base = group_id.x * 1024u;

    uint i0 = base + lane;
    uint i1 = base + lane + 256u;
    uint i2 = base + lane + 512u;
    uint i3 = base + lane + 768u;

    s_hist_block[lane]        = (i0 < total_entries) ? g_RadixHistIn[i0] : 0u;
    s_hist_block[lane + 256u] = (i1 < total_entries) ? g_RadixHistIn[i1] : 0u;
    s_hist_block[lane + 512u] = (i2 < total_entries) ? g_RadixHistIn[i2] : 0u;
    s_hist_block[lane + 768u] = (i3 < total_entries) ? g_RadixHistIn[i3] : 0u;

    // Blelloch exclusive scan over 1024 elements with 256 threads (2 pairs/step on step 0)
    [unroll]
    for (uint step = 0u; step < 10u; ++step) {
        GroupMemoryBarrierWithGroupSync();
        uint d   = 512u >> step;
        uint off = 1u << step;
        if (lane < d) {
            uint ai = off * (2u * lane + 1u) - 1u;
            uint bi = off * (2u * lane + 2u) - 1u;
            s_hist_block[bi] += s_hist_block[ai];
        }
        if ((lane + 256u) < d) {
            uint t2 = lane + 256u;
            uint ai = off * (2u * t2 + 1u) - 1u;
            uint bi = off * (2u * t2 + 2u) - 1u;
            s_hist_block[bi] += s_hist_block[ai];
        }
    }

    GroupMemoryBarrierWithGroupSync();
    uint block_sum = s_hist_block[1023];
    if (lane == 0u) {
        u_RadixBlockSums[group_id.x] = block_sum;
        s_hist_block[1023] = 0u;
    }

    [unroll]
    for (uint step2 = 0u; step2 < 10u; ++step2) {
        GroupMemoryBarrierWithGroupSync();
        uint d2   = 1u << step2;
        uint off2 = 512u >> step2;
        if (lane < d2) {
            uint ai = off2 * (2u * lane + 1u) - 1u;
            uint bi = off2 * (2u * lane + 2u) - 1u;
            uint tmp = s_hist_block[ai];
            s_hist_block[ai] = s_hist_block[bi];
            s_hist_block[bi] += tmp;
        }
        if ((lane + 256u) < d2) {
            uint t2 = lane + 256u;
            uint ai = off2 * (2u * t2 + 1u) - 1u;
            uint bi = off2 * (2u * t2 + 2u) - 1u;
            uint tmp = s_hist_block[ai];
            s_hist_block[ai] = s_hist_block[bi];
            s_hist_block[bi] += tmp;
        }
    }
    GroupMemoryBarrierWithGroupSync();

    if (i0 < total_entries) u_RadixOffsets[i0] = s_hist_block[lane];
    if (i1 < total_entries) u_RadixOffsets[i1] = s_hist_block[lane + 256u];
    if (i2 < total_entries) u_RadixOffsets[i2] = s_hist_block[lane + 512u];
    if (i3 < total_entries) u_RadixOffsets[i3] = s_hist_block[lane + 768u];
}

groupshared uint s_top_blocks[512];

[numthreads(256, 1, 1)]
void CS_RadixScanBlocks(uint lane : SV_GroupIndex) {
    uint num_tiles  = g_CurrCountersIn[3];
    uint num_blocks = (256u * num_tiles + 1023u) >> 10;

    s_top_blocks[lane]        = (lane < num_blocks) ? g_RadixBlockSumsIn[lane] : 0u;
    s_top_blocks[lane + 256u] = ((lane + 256u) < num_blocks) ? g_RadixBlockSumsIn[lane + 256u] : 0u;

    [unroll]
    for (uint step = 0u; step < 9u; ++step) {
        GroupMemoryBarrierWithGroupSync();
        uint d   = 256u >> step;
        uint off = 1u << step;
        if (lane < d) {
            uint ai = off * (2u * lane + 1u) - 1u;
            uint bi = off * (2u * lane + 2u) - 1u;
            s_top_blocks[bi] += s_top_blocks[ai];
        }
    }

    GroupMemoryBarrierWithGroupSync();
    if (lane == 0u) {
        s_top_blocks[511] = 0u;
    }

    [unroll]
    for (uint step2 = 0u; step2 < 9u; ++step2) {
        GroupMemoryBarrierWithGroupSync();
        uint d2   = 1u << step2;
        uint off2 = 256u >> step2;
        if (lane < d2) {
            uint ai = off2 * (2u * lane + 1u) - 1u;
            uint bi = off2 * (2u * lane + 2u) - 1u;
            uint tmp = s_top_blocks[ai];
            s_top_blocks[ai] = s_top_blocks[bi];
            s_top_blocks[bi] += tmp;
        }
    }
    GroupMemoryBarrierWithGroupSync();

    u_RadixBlockOffsets[lane]        = s_top_blocks[lane];
    u_RadixBlockOffsets[lane + 256u] = s_top_blocks[lane + 256u];
}

// ============================================================================
// 7. CS_RadixScatter: Deterministic atomic-free stable 8-bit key scatter
//    Preserves exact ascending `serial` tie-break order across all passes
// ============================================================================

groupshared uint s_digit_base[256];
groupshared uint s_digits[256];
groupshared uint s_chunk_hist[8][256];

[numthreads(256, 1, 1)]
void CS_RadixScatter(uint3 group_id : SV_GroupID, uint lane : SV_GroupIndex) {
    uint live_count  = g_CurrCountersIn[2];
    uint num_tiles   = g_CurrCountersIn[3];
    bool active_tile = (group_id.x < num_tiles) && (live_count > 0u);

    if (active_tile) {
        uint flat_idx = lane * num_tiles + group_id.x;
        s_digit_base[lane] = g_RadixOffsetsIn[flat_idx] + g_RadixBlockOffsetsIn[flat_idx >> 10];
    } else {
        s_digit_base[lane] = 0u;
    }
    GroupMemoryBarrierWithGroupSync();

    uint base = group_id.x * 1024u;
    uint chunk = lane >> 5u;
    uint sub_lane = lane & 31u;
    uint chunk_base = chunk << 5u;

    [unroll]
    for (uint sub = 0u; sub < 4u; ++sub) {
        uint idx = base + sub * 256u + lane;
        bool valid = active_tile && (idx < live_count);

        Rv2GpuParticleSortKey k = (Rv2GpuParticleSortKey)0;
        uint d = 0xFFFFFFFFu;
        if (valid) {
            k = g_KeysIn[idx];
            d = extract_radix_digit(k, g_PassParam0, g_PassParam1);
        }

        s_digits[lane] = d;
        [unroll]
        for (uint c = 0u; c < 8u; ++c) {
            s_chunk_hist[c][lane] = 0u;
        }
        GroupMemoryBarrierWithGroupSync();

        uint intra_rank = 0u;
        uint chunk_cnt  = 0u;
        if (valid) {
            [unroll]
            for (uint j = 0u; j < 32u; ++j) {
                bool match = (s_digits[chunk_base + j] == d);
                if (j < sub_lane && match) {
                    ++intra_rank;
                }
                if (match) {
                    ++chunk_cnt;
                }
            }
            if (intra_rank == 0u) {
                s_chunk_hist[chunk][d] = chunk_cnt;
            }
        }
        GroupMemoryBarrierWithGroupSync();

        uint acc = s_digit_base[lane];
        [unroll]
        for (uint c2 = 0u; c2 < 8u; ++c2) {
            uint cnt = s_chunk_hist[c2][lane];
            s_chunk_hist[c2][lane] = acc;
            acc += cnt;
        }
        s_digit_base[lane] = acc;
        GroupMemoryBarrierWithGroupSync();

        if (valid) {
            uint dst_idx = s_chunk_hist[chunk][d] + intra_rank;
            u_KeysOut[dst_idx] = k;
        }
        GroupMemoryBarrierWithGroupSync();
    }
}

// ============================================================================
// 8. CS_FindGroupBounds & 9. CS_FinalizeDrawArgs:
//    Locate per-blend-group contiguous ranges & populate both
//    DrawIndexedInstancedIndirect (20B) and DrawInstancedIndirect (16B) buffers
// ============================================================================

[numthreads(256, 1, 1)]
void CS_FindGroupBounds(uint3 dtid : SV_DispatchThreadID) {
    uint live_count = g_CurrCountersIn[2];
    uint i = dtid.x;
    if (i >= live_count) {
        return;
    }

    uint g = min(g_KeysIn[i].blend_group_id, kMaxBlendGroups - 1u);
    if (i == 0u || min(g_KeysIn[i - 1u].blend_group_id, kMaxBlendGroups - 1u) != g) {
        u_GroupBounds[2u * g + 0u] = i;
    }
    if ((i + 1u) == live_count || min(g_KeysIn[i + 1u].blend_group_id, kMaxBlendGroups - 1u) != g) {
        u_GroupBounds[2u * g + 1u] = i + 1u;
    }
}

[numthreads(256, 1, 1)]
void CS_FinalizeDrawArgs(uint lane : SV_GroupIndex) {
    uint g = lane; // 0..255
    uint s = g_GroupBoundsIn[2u * g + 0u];
    uint e = g_GroupBoundsIn[2u * g + 1u];
    uint cnt = (s != 0xFFFFFFFFu && e > s) ? (e - s) : 0u;
    uint first_inst = (cnt > 0u) ? s : 0u;

    uint idx_off = g * 20u;
    u_IndexedDrawArgs.Store4(idx_off, uint4(6u, cnt, 0u, 0u));
    u_IndexedDrawArgs.Store(idx_off + 16u, first_inst);

    uint inst_off = g * 16u;
    u_InstancedDrawArgs.Store4(inst_off, uint4(6u, cnt, 0u, first_inst));

    // Slot kMaxBlendGroups (256): merged draw args covering all live particles [0..live_count)
    if (lane == 0u) {
        uint live_count = g_CurrCountersIn[2];
        uint all_idx_off = kMaxBlendGroups * 20u;
        u_IndexedDrawArgs.Store4(all_idx_off, uint4(6u, live_count, 0u, 0u));
        u_IndexedDrawArgs.Store(all_idx_off + 16u, 0u);

        uint all_inst_off = kMaxBlendGroups * 16u;
        u_InstancedDrawArgs.Store4(all_inst_off, uint4(6u, live_count, 0u, 0u));
    }
}

#endif // RV2_COMPILE_CS

// ============================================================================
// 10. VS_ParticleBillboard & 11. PS_ParticleBillboard:
//     Zero-VB / Zero-CPU-BuildQuads billboard expansion via SV_VertexID / SV_InstanceID
//     Supports exact Clausewitz atlas sub-UV + animated flipbook `vColorBlend`
//     + `ToLinear(rgb)` + `0.8f` alpha bloom scaling (`g_PassParam1 == 3`).
// ============================================================================

StructuredBuffer<Rv2GpuParticle>        g_VsPool        : register(t0);
StructuredBuffer<Rv2GpuParticleSortKey> g_VsSortedKeys  : register(t1);
StructuredBuffer<uint>                  g_VsGroupBounds : register(t2);
StructuredBuffer<Rv2GpuEmitterParams>   g_VsEmitters    : register(t3);
StructuredBuffer<Rv2GpuParticleBase>    g_VsBase        : register(t4);
StructuredBuffer<float4>                g_VsDefLuts     : register(t5);

Texture2D<float4> g_ParticleAtlas   : register(t0);
SamplerState      g_ParticleSampler : register(s0);

struct VsParticleOut {
    float4 clip_pos : SV_Position;
    float4 color    : COLOR0;
    float4 uv01     : TEXCOORD0; // xy = vUV0, zw = vUV1
    float  blend    : TEXCOORD1; // flipbook vColorBlend in [0..1)
};

VsParticleOut VS_ParticleBillboard(uint vid : SV_VertexID, uint iid : SV_InstanceID) {
    VsParticleOut o;
    if (g_PassParam1 == 4u) {
        o.clip_pos = float4(2.0f, 2.0f, 2.0f, 0.0f);
        o.color    = float4(0.0f, 0.0f, 0.0f, 0.0f);
        o.uv01     = float4(0.0f, 0.0f, 0.0f, 0.0f);
        o.blend    = 0.0f;
        return o;
    }

    // 2 CW triangles in D3D11 screen space: (0, 2, 1) and (1, 2, 3)
    uint corner = 0u;
    if (vid == 0u)      corner = 0u;
    else if (vid == 1u) corner = 2u;
    else if (vid == 2u) corner = 1u;
    else if (vid == 3u) corner = 1u;
    else if (vid == 4u) corner = 2u;
    else                corner = 3u;

    uint base_inst = 0u;
    if (g_PassParam0 < kMaxBlendGroups) {
        uint s = g_VsGroupBounds[2u * g_PassParam0 + 0u];
        base_inst = (s != 0xFFFFFFFFu) ? s : 0u;
    }

    uint key_idx = base_inst + iid;
    uint p_idx   = g_VsSortedKeys[key_idx].particle_index;
    Rv2GpuParticle p = g_VsPool[p_idx];
    Rv2GpuParticleBase base_rec = g_VsBase[p_idx];

    float2 local_xy = float2(((corner & 1u) != 0u) ? 1.0f : -1.0f,
                             ((corner & 2u) != 0u) ? 1.0f : -1.0f);
    // Matches `tmpUV = float2(vUV0.x, 1.0 - vUV0.y)` in Clausewitz `particle.shader`
    float2 tmp_uv = float2(((corner & 1u) != 0u) ? 1.0f : 0.0f,
                           ((corner & 2u) != 0u) ? 0.0f : 1.0f);

    float3 right_axis = g_CamRightDt.xyz;
    float3 up_axis    = g_CamUpAlpha.xyz;

    float s_rot, c_rot;
    sincos(p.vel_rot.w, s_rot, c_rot);
    float2 rot_xy = float2(local_xy.x * c_rot - local_xy.y * s_rot,
                           local_xy.x * s_rot + local_xy.y * c_rot);

    uint em_slot = p.emitter_blend >> 16u;
    if (em_slot < g_ActiveEmitterCount) {
        uint eflags = g_VsEmitters[em_slot].flags;
        if ((eflags & kEmitterVelAligned) != 0u) {
            float2 v2 = float2(dot(p.vel_rot.xyz, right_axis), dot(p.vel_rot.xyz, up_axis));
            float vlen2 = dot(v2, v2);
            if (vlen2 > 1e-8f) {
                v2 *= rsqrt(vlen2);
                rot_xy = float2(local_xy.x * v2.x - local_xy.y * v2.y,
                                local_xy.x * v2.y + local_xy.y * v2.x);
            }
        }
    }

    float3 world_pos = p.pos_size.xyz + p.pos_size.w * (rot_xy.x * right_axis + rot_xy.y * up_axis);

    float2 uv0 = tmp_uv;
    float2 uv1 = tmp_uv;
    float  color_blend = 0.0f;

    if ((base_rec.lut_meta & kSpawnFlagLutMode) != 0u) {
        uint def_id = base_rec.lut_meta & 0x7FFu;
        if (def_id > 0u && def_id < g_DefLutCount) {
            uint lut_base = def_id * kLutVec4Stride;
            float4 hdr0 = g_VsDefLuts[lut_base + 0u]; // (HalfPixelWH.xy, RowsCols.xy)
            float4 hdr1 = g_VsDefLuts[lut_base + 1u]; // (asfloat(tiles_x), asfloat(tiles_y), anim_cycles, asfloat(flags))
            uint lut_flags = asuint(hdr1.w);
            if ((lut_flags & kLutFlagValid) != 0u) {
                float2 half_pix  = hdr0.xy;
                float2 rows_cols = max(hdr0.zw, float2(1.0f, 1.0f));

                float2 v_tile;
                if ((lut_flags & kLutFlagAnimSheet) != 0u) {
                    // Exact match for UpdateSingleEmitter Section A (0x01e8fdc9..0x01e8fe3c)
                    uint tx_cnt = max(1u, asuint(hdr1.x));
                    uint ty_cnt = max(1u, asuint(hdr1.y));
                    float total_tiles = float(tx_cnt * ty_cnt);
                    float t_norm = (p.lifetime_s > 1e-6f) ? clamp(p.age_s * rcp(p.lifetime_s), 0.0f, 0.999999f) : 0.0f;
                    float frame_pos = total_tiles * t_norm * max(0.0f, hdr1.z);
                    float tile_x = floor(frame_pos);
                    float tile_y = floor(frame_pos * rcp(float(ty_cnt)));
                    v_tile = float2(tile_x, tile_y);
                    color_blend = frac(frame_pos);
                } else {
                    uint init_tx = (base_rec.lut_meta >> 11u) & 0x1Fu;
                    uint init_ty = (base_rec.lut_meta >> 16u) & 0x1Fu;
                    v_tile = float2(float(init_tx), float(init_ty));
                    color_blend = 0.0f;
                }

                // Exact match for `VertexParticle` in `gfx/FX/particle.shader` lines 150-154
                uv0 = half_pix + (v_tile + tmp_uv) / rows_cols - half_pix * (2.0f * tmp_uv);
                float next_x = v_tile.x + 1.0f;
                float2 next_tile = float2(next_x, floor(next_x / rows_cols.y));
                uv1 = half_pix + (next_tile + tmp_uv) / rows_cols - half_pix * (2.0f * tmp_uv);
            }
        }
    }

    float4 out_col = p.color_rgba;
    if (g_PassParam1 == 3u) {
        // Exact match for `Out.vColor = ToLinear(v.vColor);` in `gfx/FX/particle.shader` line 147
        out_col.rgb = pdx_to_linear_rgb(out_col.rgb);
    }

    o.clip_pos = project_world_to_clip(world_pos);
    o.color    = out_col;
    o.uv01     = float4(uv0, uv1);
    o.blend    = color_blend;
    return o;
}

float4 PS_ParticleBillboard(VsParticleOut input) : SV_Target {
    if (g_PassParam1 == 4u) {
        discard;
        return float4(0.0f, 0.0f, 0.0f, 0.0f);
    }
    if (g_PassParam1 == 3u) {
        // Exact match for `PixelParticle` in `gfx/FX/particle.shader` lines 183-189
        float4 c0 = g_ParticleAtlas.Sample(g_ParticleSampler, input.uv01.xy) * input.color;
        c0.a *= 0.8f;
        if (input.blend > 1e-5f) {
            float4 c1 = g_ParticleAtlas.Sample(g_ParticleSampler, input.uv01.zw) * input.color;
            c1.a *= 0.8f;
            return lerp(c0, c1, input.blend);
        }
        return c0;
    }
    if (g_PassParam1 == 1u) {
        return g_ParticleAtlas.Sample(g_ParticleSampler, input.uv01.xy) * input.color;
    }
    if (g_PassParam1 == 2u) {
        float2 d = input.uv01.xy * 2.0f - 1.0f;
        float w = saturate(1.0f - dot(d, d));
        return float4(input.color.rgb, input.color.a * (w * w));
    }
    return input.color;
}

// ============================================================================
// 12. VS_TrailRibbon & 13. PS_TrailRibbon:
//     Frustum-culled batched ship trail ribbon drawer (`Rv2GpuTrailVertex`, 32 B)
// ============================================================================

StructuredBuffer<Rv2GpuTrailVertex> g_VsTrailVerts : register(t0);

struct VsTrailOut {
    float4 clip_pos : SV_Position;
    float4 color    : COLOR0;
    float2 uv       : TEXCOORD0;
};

VsTrailOut VS_TrailRibbon(uint vid : SV_VertexID) {
    Rv2GpuTrailVertex tv = g_VsTrailVerts[vid];
    uint rgba8 = asuint(tv.color_uv.z);
    float4 col = float4(
        float((rgba8 >>  0u) & 0xFFu) * (1.0f / 255.0f),
        float((rgba8 >>  8u) & 0xFFu) * (1.0f / 255.0f),
        float((rgba8 >> 16u) & 0xFFu) * (1.0f / 255.0f),
        float((rgba8 >> 24u) & 0xFFu) * (1.0f / 255.0f) * tv.color_uv.w);

    VsTrailOut o;
    o.clip_pos = project_world_to_clip(tv.pos_width.xyz);
    o.color    = col;
    o.uv       = tv.color_uv.xy;
    return o;
}

float4 PS_TrailRibbon(VsTrailOut input) : SV_Target {
    if (g_PassParam1 == 1u) {
        return g_ParticleAtlas.Sample(g_ParticleSampler, input.uv) * input.color;
    }
    return input.color;
}
