// ============================================================================
// Render Pipeline V2 — Upstream Ship / Quadtree Cutover & Cross-Empire Bridge
// Path: mt/src/render_v2/bridge/rv2_scene_bridge.cpp
//
// ZERO graphics headers, ZERO static d3d11.lib linkage, ZERO raw struct offsets.
// ============================================================================

#include "render_v2/bridge/rv2_scene_bridge.h"
#include "render_v2/bridge/rv2_fx_bridge.h"
#include "render_v2/bridge/rv2_pipeline_bridge.h"

#include "config.h"
#include "hook.h"
#include "mts_sdk/ship_graphics_view.h"
#include "mts_sdk/units.h"
#include "opt_mesh_dyn_cb.h"
#include "opt_mesh_instance.h"
#include "opt_s9d_sys3d_render.h"
#include "probe.h"
#include "topology.h"
#include "render_v2/gpu_scene/rv2_gpu_scene.h"
#include "render_v2/schema/rv2_config.h"
#include "render_v2/schema/rv2_d3d11_com.h"
#include "render_v2/schema/rv2_gpu_abi.h"
#include "render_v2/schema/rv2_snapshot.h"
#include "render_v2/schema/rv2_telemetry.h"
#include "win64_v462_9281/layouts.g.h"

#include <algorithm>
#include <atomic>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <vector>

namespace mts::rv2::bridge {

#ifdef _MSC_VER
#pragma warning(push)
#pragma warning(disable : 4324) // structure padded due to alignas(16) GPU ABI members
#endif

namespace v462 = ::mts::sdk::gen::win64_v462_9281;

namespace {

// Verified Stellaris v4.6.2 (9281) RVAs (CUTOVER_OFFSETS.md §0 & §1)
inline constexpr uint32_t kPeTimeDateStamp         = 0x6b12a621u;
inline constexpr uint32_t kPeSizeOfImage           = 0x03a68000u;

inline constexpr uint32_t kRvaGetShipTargetHitPos  = 0x010b1030u;
inline constexpr uint32_t kRvaUpdateRecursive      = 0x010c1b50u;
inline constexpr uint32_t kRvaEnqueueVisibleRec    = 0x010c1210u;
inline constexpr uint32_t kRvaSetLocalTransform    = 0x010c7d30u;
inline constexpr uint32_t kRvaGetLocatorWorldMat   = 0x010caca0u;
inline constexpr uint32_t kRvaSetVisibleRecursive  = 0x010cae30u;
inline constexpr uint32_t kRvaMat4MulInPlace       = 0x010d1380u;
inline constexpr uint32_t kRvaBeamMgrAddBeam       = 0x0150a0f0u;
inline constexpr uint32_t kRvaGetMuzzlePos         = 0x0152d0a0u;
inline constexpr uint32_t kRvaUpdateSectionTurrets = 0x0152db30u;
inline constexpr uint32_t kRvaUpdateEntityTimeVar  = 0x0103a9f0u;
inline constexpr uint32_t kRvaComputePrimaryColor  = 0x010af970u;
inline constexpr uint32_t kRvaGetShipColorSrc      = 0x01037180u;
inline constexpr uint32_t kRvaCopyColorUniforms    = 0x00fcf520u;
inline constexpr uint32_t kRvaUpdateEntityFade     = 0x010c1a80u;
inline constexpr uint32_t kRvaSetSoundPosition     = 0x01cc4ca0u;
inline constexpr uint32_t kRvaAppGlobalPtr         = 0x0339af40u;
inline constexpr uint32_t kRvaGameStatePtr         = 0x03359b98u;
inline constexpr uint32_t kRvaGraphicsPtr          = 0x0339b050u;
inline constexpr uint32_t kRvaInParallelBlockByte  = 0x02a42688u;
inline constexpr uint32_t kRvaSlotGetMasterDev     = 0x02a42970u;
inline constexpr uint32_t kRvaSlotGetGfxCtx        = 0x02a42a18u;

inline constexpr uint8_t kSigGetShipTargetHitPos[12] = {
    0x40, 0x56, 0x57, 0x41, 0x57, 0x48, 0x83, 0xec, 0x70, 0x4c, 0x8b, 0x0d
};
inline constexpr uint8_t kSigUpdateRecursive[12] = {
    0x48, 0x8b, 0xc4, 0x48, 0x89, 0x58, 0x10, 0x48, 0x89, 0x70, 0x18, 0x48
};
inline constexpr uint8_t kSigEnqueueVisibleRec[12] = {
    0x40, 0x53, 0x41, 0x54, 0x41, 0x55, 0x41, 0x56, 0x48, 0x83, 0xec, 0x38
};
inline constexpr uint8_t kSigSetLocalTransform[12] = {
    0x48, 0x89, 0x5c, 0x24, 0x10, 0x55, 0x56, 0x57, 0x41, 0x54, 0x41, 0x55
};
inline constexpr uint8_t kSigGetLocatorWorldMat[12] = {
    0x48, 0x89, 0x5c, 0x24, 0x08, 0x48, 0x89, 0x74, 0x24, 0x10, 0x57, 0x48
};
inline constexpr uint8_t kSigSetVisibleRecursive[12] = {
    0x48, 0x89, 0x5c, 0x24, 0x08, 0x48, 0x89, 0x6c, 0x24, 0x10, 0x48, 0x89
};
inline constexpr uint8_t kSigBeamMgrAddBeam[12] = {
    0x48, 0x89, 0x5c, 0x24, 0x18, 0x55, 0x41, 0x56, 0x41, 0x57, 0x48, 0x83
};
inline constexpr uint8_t kSigGetMuzzlePos[12] = {
    0x48, 0x89, 0x5c, 0x24, 0x10, 0x48, 0x89, 0x74, 0x24, 0x18, 0x55, 0x57
};
inline constexpr uint8_t kSigUpdateSectionTurrets[12] = {
    0x40, 0x55, 0x41, 0x54, 0x41, 0x55, 0x41, 0x56, 0x41, 0x57, 0x48, 0x81
};

inline constexpr uint32_t kDxgiFormatR16Uint       = 57u;
inline constexpr uint32_t kMaxOwnedTreeDepth       = 4u;
inline constexpr uint8_t  kMaxDirectShipEmitters   = 16u;
inline constexpr float    kConservativeShipRadius  = 45.0f;

using FnGetShipTargetHitPos  = float*  (__fastcall*)(void* tgt_sg, float* out_pos3, const void* hit_loc);
using FnUpdateRecursive      = uint8_t (__fastcall*)(void* world, void* ent, double dt, double parent_anim_time, const float* parent_mat, float parent_scale);
using FnEnqueueVisibleRec    = void    (__fastcall*)(void* world, void* ent, int32_t pass_idx, void* cam, uint8_t skip_mesh);
using FnSetLocalTransform    = void    (__fastcall*)(void* ent, const float* mat16);
using FnGetLocatorWorldMat   = void    (__fastcall*)(void* ent, const int32_t* loc_ref, float* out_mat16);
using FnSetVisibleRecursive  = void    (__fastcall*)(void* ent, uint8_t visible);
using FnBeamMgrAddBeam       = void    (__fastcall*)(void* arr_rcx, int32_t idx_edx, const void* beam72_r8);
using FnGetMuzzlePos         = uint8_t (__fastcall*)(void* turret_gfx, float* out_pos3, float* out_yaw);
using FnUpdateSectionTurrets = void    (__fastcall*)(void* section, float dt_eff, float hull_yaw, void* scene_gfx);
using FnMat4MulInPlace       = void    (__fastcall*)(const float* lhs_rcx, float* io_rhs_rdx);
using FnUpdateEntityTimeVar = uint8_t (__fastcall*)(void* pdx_ent, float anim_clock, void* out_f4);
using FnComputePrimaryColor = void    (__fastcall*)(void* ship_gfx, void* ship, void* custom_data);
using FnGetShipColorSrc     = void*   (__fastcall*)(void* ship);
using FnCopyColorUniforms   = void    (__fastcall*)(void* dst, const void* src);
using FnUpdateEntityFade    = void    (__fastcall*)(void* pdx_ent, float dt);
using FnSetSoundPosition    = void    (__fastcall*)(void* audio_mgr, void* sound_handle, const float* pos3);
using FnGetMasterDev        = void*   (__fastcall*)();
using FnGetGfxCtx           = void*   (__fastcall*)(void* master_dev);

// ============================================================================
// Pure SDK Pointer & Matrix Read Helpers (ZERO raw offsets)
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

inline void read_float4_at(const void* base, size_t byte_off, Rv2Float4& out) noexcept {
    std::memcpy(&out, static_cast<const uint8_t*>(base) + byte_off, sizeof(out));
}

inline void read_float16_at(const void* base, size_t byte_off, float out[16]) noexcept {
    std::memcpy(out, static_cast<const uint8_t*>(base) + byte_off, 16u * sizeof(float));
}

inline bool read_pe_identity(uintptr_t exe_base, uint32_t* out_ts, uint32_t* out_sz) noexcept {
    if (!exe_base || !out_ts || !out_sz) return false;
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(exe_base);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return false;
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(exe_base + static_cast<uintptr_t>(dos->e_lfanew));
    if (nt->Signature != IMAGE_NT_SIGNATURE || nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) return false;
    *out_ts = nt->FileHeader.TimeDateStamp;
    *out_sz = nt->OptionalHeader.SizeOfImage;
    return true;
}

// ============================================================================
// Matrix Decomposition: Stellaris Row-Vector 4x4 -> Rv2GpuPoseInput (pos, q, s)
// ============================================================================
// Stellaris stores row-vector 4x4 matrices (translation in row 3 = m[12..14]).
// Rv2GpuSceneRenderer CS uses column-vector 3x4 affine matrices (transpose of Stellaris).
// Returns false if matrix has non-uniform scale, shear, reflection, or NaN/Inf.
bool decompose_stellaris_row_mat4(
    const float m[16],
    float       desc_scale,
    float       out_pos[3],
    Rv2Float4&  out_quat,
    float&      out_scale) noexcept
{
    if (!std::isfinite(desc_scale) || desc_scale <= 1e-6f) return false;
    if (!std::isfinite(m[12]) || !std::isfinite(m[13]) || !std::isfinite(m[14])) return false;

    const float r00 = m[0], r10 = m[1], r20 = m[2];
    const float r01 = m[4], r11 = m[5], r21 = m[6];
    const float r02 = m[8], r12 = m[9], r22 = m[10];

    // Fast path #1: pure identity rotation + unit scale (~90% of child hull/turret/locator nodes!)
    if (r00 == 1.0f && r11 == 1.0f && r22 == 1.0f &&
        r10 == 0.0f && r20 == 0.0f && r01 == 0.0f &&
        r21 == 0.0f && r02 == 0.0f && r12 == 0.0f) {
        out_pos[0] = m[12];
        out_pos[1] = m[13];
        out_pos[2] = m[14];
        out_quat   = {0.0f, 0.0f, 0.0f, 1.0f};
        out_scale  = desc_scale;
        return true;
    }

    const float s0_sq = r00 * r00 + r10 * r10 + r20 * r20;
    const float s1_sq = r01 * r01 + r11 * r11 + r21 * r21;
    const float s2_sq = r02 * r02 + r12 * r12 + r22 * r22;
    if (!(s0_sq >= 1e-10f && s1_sq >= 1e-10f && s2_sq >= 1e-10f) ||
        !std::isfinite(s0_sq) || !std::isfinite(s1_sq) || !std::isfinite(s2_sq)) {
        return false;
    }

    float a00, a10, a20, a01, a11, a21, a02, a12, a22;
    float s_avg;
    // Fast path #2: unit-scale rotation (common for all standard moving ships -> 0 sqrtf, 0 fdiv!)
    if (std::fabs(s0_sq - 1.0f) < 1e-3f &&
        std::fabs(s1_sq - 1.0f) < 1e-3f &&
        std::fabs(s2_sq - 1.0f) < 1e-3f) {
        a00 = r00; a10 = r10; a20 = r20;
        a01 = r01; a11 = r11; a21 = r21;
        a02 = r02; a12 = r12; a22 = r22;
        s_avg = 1.0f;
    } else {
        const float s0 = std::sqrt(s0_sq);
        const float s1 = std::sqrt(s1_sq);
        const float s2 = std::sqrt(s2_sq);
        s_avg = (s0 + s1 + s2) * (1.0f / 3.0f);
        const float tol = 0.02f * s_avg;
        if (std::fabs(s0 - s_avg) > tol || std::fabs(s1 - s_avg) > tol || std::fabs(s2 - s_avg) > tol) {
            return false; // Non-uniform scale -> fallback
        }
        const float inv0 = 1.0f / s0;
        const float inv1 = 1.0f / s1;
        const float inv2 = 1.0f / s2;
        a00 = r00 * inv0; a10 = r10 * inv0; a20 = r20 * inv0;
        a01 = r01 * inv1; a11 = r11 * inv1; a21 = r21 * inv1;
        a02 = r02 * inv2; a12 = r12 * inv2; a22 = r22 * inv2;
    }

    // Check orthogonality & right-handedness (det > 0)
    const float d01 = a00 * a01 + a10 * a11 + a20 * a21;
    const float d02 = a00 * a02 + a10 * a12 + a20 * a22;
    const float d12 = a01 * a02 + a11 * a12 + a21 * a22;
    if (std::fabs(d01) > 0.03f || std::fabs(d02) > 0.03f || std::fabs(d12) > 0.03f) {
        return false;
    }
    const float det = a00 * (a11 * a22 - a12 * a21)
                    - a01 * (a10 * a22 - a12 * a20)
                    + a02 * (a10 * a21 - a11 * a20);
    if (det <= 0.5f) {
        return false; // Reflection -> fallback
    }

    // Shepperd's method (single 1/s divide; GPU CS_PoseHierarchyAndCull normalizes)
    float qx, qy, qz, qw;
    const float trace = a00 + a11 + a22;
    if (trace > 0.0f) {
        const float s = std::sqrt(trace + 1.0f) * 2.0f;
        const float inv_s = 1.0f / s;
        qw = 0.25f * s;
        qx = (a21 - a12) * inv_s;
        qy = (a02 - a20) * inv_s;
        qz = (a10 - a01) * inv_s;
    } else if (a00 > a11 && a00 > a22) {
        const float s = std::sqrt(1.0f + a00 - a11 - a22) * 2.0f;
        const float inv_s = 1.0f / s;
        qw = (a21 - a12) * inv_s;
        qx = 0.25f * s;
        qy = (a01 + a10) * inv_s;
        qz = (a02 + a20) * inv_s;
    } else if (a11 > a22) {
        const float s = std::sqrt(1.0f + a11 - a00 - a22) * 2.0f;
        const float inv_s = 1.0f / s;
        qw = (a02 - a20) * inv_s;
        qx = (a01 + a10) * inv_s;
        qy = 0.25f * s;
        qz = (a12 + a21) * inv_s;
    } else {
        const float s = std::sqrt(1.0f + a22 - a00 - a11) * 2.0f;
        const float inv_s = 1.0f / s;
        qw = (a10 - a01) * inv_s;
        qx = (a02 + a20) * inv_s;
        qy = (a12 + a21) * inv_s;
        qz = 0.25f * s;
    }

    out_pos[0] = m[12];
    out_pos[1] = m[13];
    out_pos[2] = m[14];
    out_quat   = {qx, qy, qz, qw};
    out_scale  = s_avg * desc_scale;
    return true;
}

inline Rv2Float4x4 transpose_row_mat4_to_attach(const float m[16]) noexcept {
    Rv2Float4x4 out{};
    out.row[0] = {m[0], m[4], m[8],  m[12]};
    out.row[1] = {m[1], m[5], m[9],  m[13]};
    out.row[2] = {m[2], m[6], m[10], m[14]};
    out.row[3] = {0.0f, 0.0f, 0.0f,  1.0f};
    return out;
}

inline void mul_row_mat4(const float a[16], const float b[16], float out[16]) noexcept {
    for (int r = 0; r < 4; ++r) {
        const float a0 = a[r * 4 + 0];
        const float a1 = a[r * 4 + 1];
        const float a2 = a[r * 4 + 2];
        const float a3 = a[r * 4 + 3];
        for (int c = 0; c < 4; ++c) {
            out[r * 4 + c] = a0 * b[0 * 4 + c] + a1 * b[1 * 4 + c] + a2 * b[2 * 4 + c] + a3 * b[3 * 4 + c];
        }
    }
}

inline void get_parent_bone_mats(
    const void*  parent_ent,
    const float** out_mats,
    int32_t*     out_count) noexcept
{
    *out_mats  = nullptr;
    *out_count = 0;
    if (!parent_ent) return;
    const void* pmesh = read_ptr_field(parent_ent, v462::CPdxEntityLayout::kMeshObjOffset);
    if (!pmesh) return;
    const void* pmdl = read_ptr_field(pmesh, v462::CPdxMeshObjectLayout::kModelOffset);
    if (!pmdl || ::mts::sdk::read_field<uint32_t>(pmdl, v462::CPdxMeshModelLayout::kModelTypeOffset) != 0x180u) {
        return;
    }
    const void* bone = read_ptr_field(pmesh, v462::CPdxMeshObjectLayout::kBoneDataOffset);
    if (!bone) return;
    const std::uintptr_t act_ptr = ::mts::sdk::read_field<std::uintptr_t>(bone, v462::SGfxBoneDataLayout::kActiveFlagPtrOffset);
    const int32_t act_cnt = ::mts::sdk::read_field<int32_t>(bone, v462::SGfxBoneDataLayout::kActiveCountOffset);
    if (act_ptr == 0u && act_cnt == 0) return;
    const auto* cnt_ptr = static_cast<const int32_t*>(read_ptr_field(bone, v462::SGfxBoneDataLayout::kBoneCountPtrOffset));
    const auto* mats = static_cast<const float*>(read_ptr_field(bone, v462::SGfxBoneDataLayout::kBoneLocalMatsOffset));
    if (cnt_ptr && mats && *cnt_ptr > 0) {
        *out_mats  = mats;
        *out_count = *cnt_ptr;
    }
}

inline Rv2Float4x4 make_identity_4x4() noexcept {
    Rv2Float4x4 out{};
    out.row[0] = {1.0f, 0.0f, 0.0f, 0.0f};
    out.row[1] = {0.0f, 1.0f, 0.0f, 0.0f};
    out.row[2] = {0.0f, 0.0f, 1.0f, 0.0f};
    out.row[3] = {0.0f, 0.0f, 0.0f, 1.0f};
    return out;
}

// ============================================================================
// O(1) Generation-Stamped Pointer Hash Table (0 memset per frame!)
// ============================================================================
struct OwnedEntityFlag {
    static constexpr uint8_t kOwnedMesh          = 1u << 0;
    static constexpr uint8_t kSubtreeHasEmitters = 1u << 1;
    static constexpr uint8_t kIsShipRoot         = 1u << 2;
    static constexpr uint8_t kFirstRootChild     = 1u << 3;
};

// Thread-isolated 24-byte pose context (replaces single-thread active_pose_* globals across 16 workers!)
struct Rv2ThreadPoseCtx {
    void*    ship_root       = nullptr; // 8B
    float    extra_turret_dt = 0.0f;    // 4B
    int32_t  par_ship_idx    = -1;      // 4B: >= 0 on parallel worker slot, -1 on serial/main
    int32_t  design_idx      = -1;      // 4B
    uint16_t topo_slot       = 0xFFFFu; // 2B
    uint8_t  skip_turrets    = 0u;      // 1B
    uint8_t  stage           = 0u;      // 1B: 0 = serial, 1 = Stage A (hull), 2 = Stage B (turrets/cutover/trail)
};
static_assert(sizeof(Rv2ThreadPoseCtx) == 24u);
static thread_local Rv2ThreadPoseCtx t_pose_ctx{};

// Lock-free read-only pre-Phase-4 WorldMat table for cross-ship turret target aiming (j > i -> WorldMat_OLD!)
struct ParOldWorldMatEntry {
    float m[16]{};
};

class FastParOldWorldMatMap {
    static constexpr uint32_t kCap  = 65536u;
    static constexpr uint32_t kMask = kCap - 1u;

    struct Slot {
        uintptr_t key      = 0u;
        uint32_t  gen      = 0u;
        int32_t   ship_idx = -1;
        uint32_t  wm_idx   = 0u;
        uint32_t  pad      = 0u;
    };
    static_assert(sizeof(Slot) == 24u);

    std::vector<Slot> slots_{};
    uint32_t          gen_ = 1u;

    static inline uint32_t hash_ptr(uintptr_t p) noexcept {
        uint64_t x = static_cast<uint64_t>(p) >> 4u;
        x ^= x >> 33u;
        x *= 0xff51afd7ed558ccdULL;
        x ^= x >> 33u;
        return static_cast<uint32_t>(x) & kMask;
    }

public:
    void init() {
        if (slots_.empty()) slots_.resize(kCap);
        gen_ = 1u;
    }
    void clear_fast() noexcept {
        if (slots_.empty()) return;
        ++gen_;
        if (gen_ == 0u) {
            std::memset(slots_.data(), 0, slots_.size() * sizeof(Slot));
            gen_ = 1u;
        }
    }
    void insert(const void* ent, int32_t ship_idx, uint32_t wm_idx) noexcept {
        if (!ent || slots_.empty()) return;
        const uintptr_t k = reinterpret_cast<uintptr_t>(ent);
        uint32_t idx = hash_ptr(k);
        for (uint32_t p = 0u; p < 64u; ++p) {
            Slot& s = slots_[idx];
            if (s.gen != gen_ || s.key == k) {
                s.key      = k;
                s.gen      = gen_;
                s.ship_idx = ship_idx;
                s.wm_idx   = wm_idx;
                return;
            }
            idx = (idx + 1u) & kMask;
        }
    }
    bool lookup(const void* ent, int32_t* out_ship_idx, uint32_t* out_wm_idx) const noexcept {
        if (!ent || slots_.empty()) return false;
        const uintptr_t k = reinterpret_cast<uintptr_t>(ent);
        uint32_t idx = hash_ptr(k);
        for (uint32_t p = 0u; p < 64u; ++p) {
            const Slot& s = slots_[idx];
            if (s.gen != gen_) return false;
            if (s.key == k) {
                *out_ship_idx = s.ship_idx;
                *out_wm_idx   = s.wm_idx;
                return true;
            }
            idx = (idx + 1u) & kMask;
        }
        return false;
    }
};

class GenerationPtrMap {
    static constexpr uint32_t kCapacity = 65536u; // 64K * 16B = 1.0 MiB (L2-resident at ~12K emit-path inserts!)
    static constexpr uint32_t kMask     = kCapacity - 1u;

    struct Slot {
        uintptr_t key       = 0u;
        uint32_t  gen       = 0u;
        uint16_t  topo_slot = 0xFFFFu;
        uint8_t   flags     = 0u;
        uint8_t   pad       = 0u;
    };
    static_assert(sizeof(Slot) == 16u);

    std::vector<Slot> slots_;
    uint32_t          cur_gen_ = 1u;

    static inline uint32_t hash_ptr(uintptr_t p) noexcept {
        uint64_t x = static_cast<uint64_t>(p) >> 4u;
        x ^= x >> 33u;
        x *= 0xff51afd7ed558ccdULL;
        x ^= x >> 33u;
        return static_cast<uint32_t>(x) & kMask;
    }

public:
    void init() {
        if (slots_.empty()) {
            slots_.resize(kCapacity);
        }
        cur_gen_ = 1u;
    }

    void clear_fast() noexcept {
        if (slots_.empty()) return;
        ++cur_gen_;
        if (cur_gen_ == 0u) {
            std::memset(slots_.data(), 0, slots_.size() * sizeof(Slot));
            cur_gen_ = 1u;
        }
    }

    void insert(const void* ptr, uint8_t flags, uint16_t topo_slot = 0xFFFFu) noexcept {
        if (!ptr || slots_.empty()) return;
        const uintptr_t k = reinterpret_cast<uintptr_t>(ptr);
        uint32_t idx = hash_ptr(k);
        uint32_t first_tomb = 0xFFFFFFFFu;
        for (uint32_t probe = 0u; probe < 128u; ++probe) {
            Slot& s = slots_[idx];
            if (s.gen != cur_gen_) {
                Slot& dst     = (first_tomb != 0xFFFFFFFFu) ? slots_[first_tomb] : s;
                dst.key       = k;
                dst.gen       = cur_gen_;
                dst.topo_slot = topo_slot;
                dst.flags     = flags;
                return;
            }
            if (s.key == k) {
                s.flags = flags;
                if (topo_slot != 0xFFFFu) s.topo_slot = topo_slot;
                return;
            }
            if (s.key == 0u && first_tomb == 0xFFFFFFFFu) {
                first_tomb = idx;
            }
            idx = (idx + 1u) & kMask;
        }
        if (first_tomb != 0xFFFFFFFFu) {
            Slot& dst     = slots_[first_tomb];
            dst.key       = k;
            dst.gen       = cur_gen_;
            dst.topo_slot = topo_slot;
            dst.flags     = flags;
        }
    }

    void erase(const void* ptr) noexcept {
        if (!ptr || slots_.empty()) return;
        const uintptr_t k = reinterpret_cast<uintptr_t>(ptr);
        uint32_t idx = hash_ptr(k);
        for (uint32_t probe = 0u; probe < 128u; ++probe) {
            Slot& s = slots_[idx];
            if (s.gen != cur_gen_) return;
            if (s.key == k) {
                s.key       = 0u;
                s.topo_slot = 0xFFFFu;
                s.flags     = 0u;
                return;
            }
            idx = (idx + 1u) & kMask;
        }
    }

    [[nodiscard]] uint8_t lookup(const void* ptr) const noexcept {
        uint16_t unused_slot = 0xFFFFu;
        return lookup_ex(ptr, &unused_slot);
    }

    [[nodiscard]] uint8_t lookup_ex(const void* ptr, uint16_t* out_topo_slot) const noexcept {
        if (out_topo_slot) *out_topo_slot = 0xFFFFu;
        if (!ptr || slots_.empty()) return 0u;
        const uintptr_t k = reinterpret_cast<uintptr_t>(ptr);
        uint32_t idx = hash_ptr(k);
        for (uint32_t probe = 0u; probe < 128u; ++probe) {
            const Slot& s = slots_[idx];
            if (s.gen != cur_gen_) return 0u;
            if (s.key == k) {
                if (out_topo_slot) *out_topo_slot = s.topo_slot;
                return s.flags;
            }
            idx = (idx + 1u) & kMask;
        }
        return 0u;
    }
};

// ============================================================================
// Texture & Bucket Caching Helpers (100% SDK Layouts)
// ============================================================================
void* resolve_tex_fast_readonly(const void* tex_mgr, int32_t tex_id) noexcept {
    if (!tex_mgr || tex_id < 0) return nullptr;
    const int32_t count = ::mts::sdk::read_field<int32_t>(tex_mgr, v462::SGfxTextureManagerLayout::kCountOffset);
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

void* resolve_tex_d3d_srv(void* gfx_tex) noexcept {
    if (!gfx_tex) return nullptr;
    void* cur = gfx_tex;
    for (int hop = 0; hop < 4; ++hop) {
        void* redir = read_ptr_field(cur, v462::SGfxTextureObjectLayout::kRedirectTexOffset);
        if (!redir || redir == cur) break;
        cur = redir;
    }
    return read_ptr_field(cur, v462::SGfxTextureObjectLayout::kD3dSrvOffset);
}

// Verified in CPdxMeshObject::DrawBatch (0x01c45d7b..0x01c45d7f):
// `effect->srv_sampler_table` (+0x28) is a 16-entry `SGfxSamplerState*[16]` array indexed
// directly by PS sampler slot 0..15 (matching pdxmesh_samplers.fxh Index = 0..15), while
// `effect->has_std_tex` (+0x34) is a boolean (0 or 1), NOT an array length!
void* resolve_effect_ps_sampler(void* const* smp_tbl, uint32_t target_slot) noexcept {
    if (!smp_tbl || target_slot >= 16u) return nullptr;
    if (void* direct = smp_tbl[target_slot]) {
        const uint32_t sl = ::mts::sdk::read_field<uint32_t>(
            direct, v462::SGfxSamplerStateLayout::kSlotIdxOffset);
        if (sl == target_slot) {
            return read_ptr_field(direct, v462::SGfxSamplerStateLayout::kD3dSamplerOffset);
        }
    }
    for (uint32_t i = 0u; i < 16u; ++i) {
        void* cand = smp_tbl[i];
        if (!cand) continue;
        if (::mts::sdk::read_field<uint32_t>(cand, v462::SGfxSamplerStateLayout::kSlotIdxOffset) == target_slot) {
            return read_ptr_field(cand, v462::SGfxSamplerStateLayout::kD3dSamplerOffset);
        }
    }
    return nullptr;
}

struct CrossEmpireBucketKey {
    void*    vb0       = nullptr;
    void*    ib        = nullptr;
    void*    vs        = nullptr;
    void*    ps        = nullptr;
    void*    il        = nullptr;
    void*    rs        = nullptr;
    void*    dss       = nullptr;
    void*    bs        = nullptr;
    void*    cb1       = nullptr;
    void*    srv0      = nullptr;
    void*    srv1      = nullptr;
    void*    srv2      = nullptr;
    void*    srv10     = nullptr;
    void*    srv11     = nullptr;
    void*    smp0      = nullptr;
    void*    smp1      = nullptr;
    void*    smp2      = nullptr;
    void*    smp10     = nullptr;
    void*    smp11     = nullptr;
    uint32_t vb_stride = 0u;
    uint32_t idx_count = 0u;

    bool operator==(const CrossEmpireBucketKey& o) const noexcept {
        return std::memcmp(this, &o, sizeof(*this)) == 0;
    }

    uint64_t hash64() const noexcept {
        const auto* words = reinterpret_cast<const uint64_t*>(this);
        constexpr size_t n = sizeof(*this) / sizeof(uint64_t);
        uint64_t h = 14695981039346656037ULL;
        for (size_t i = 0u; i < n; ++i) {
            h ^= words[i];
            h *= 1099511628211ULL;
        }
        return h;
    }
};
static_assert((sizeof(CrossEmpireBucketKey) % 8u) == 0u);

struct ShaderPairCacheEntry {
    void* orig_vs    = nullptr;
    void* orig_ps    = nullptr;
    void* derived_vs = nullptr;
    void* derived_ps = nullptr;
    bool  ok         = false;
};

struct BucketHashSlot {
    uint32_t gen       = 0u;
    uint32_t bucket_id = 0u;
    uint64_t hash      = 0u;
};

struct FastBucketHashTable {
    static constexpr uint32_t kMask = 4095u;
    BucketHashSlot slots[4096]{};
    uint32_t       gen = 1u;

    void clear_fast() noexcept {
        ++gen;
        if (gen == 0u) {
            std::memset(slots, 0, sizeof(slots));
            gen = 1u;
        }
    }
};

// Persistent O(1) MeshObject -> Submesh Bucket IDs cache (eliminates 42K/frame metadata & texture lookups!)
struct MeshObjCacheSlot {
    const void* mesh_obj    = nullptr;
    const void* model       = nullptr;
    const void* light_cb1   = nullptr;
    const void* srv10       = nullptr;
    const void* srv11       = nullptr;
    uint32_t    gen         = 0u;
    int32_t     mesh_idx    = -1;
    uint8_t     status      = 0u; // 1=ok, 2=fail
    uint8_t     fail_bucket = 0u;
    uint8_t     sm_count    = 0u;
    uint8_t     pad0        = 0u;
    uint16_t    bucket_ids[8]{};
};

class FastMeshObjBucketCache {
    static constexpr uint32_t kCap  = 65536u;
    static constexpr uint32_t kMask = kCap - 1u;
    std::vector<MeshObjCacheSlot> slots_;
    uint32_t                      gen_ = 1u;

    static inline uint32_t hash_key(const void* mesh_obj, int32_t mesh_idx) noexcept {
        uint64_t x = (reinterpret_cast<uintptr_t>(mesh_obj) >> 4u) ^ (static_cast<uint64_t>(mesh_idx) * 0x9e3779b97f4a7c15ULL);
        x ^= x >> 33u;
        x *= 0xff51afd7ed558ccdULL;
        x ^= x >> 33u;
        return static_cast<uint32_t>(x) & kMask;
    }

public:
    void init() {
        if (slots_.empty()) slots_.resize(kCap);
        gen_ = 1u;
    }

    void clear_fast() noexcept {
        if (slots_.empty()) return;
        ++gen_;
        if (gen_ == 0u) {
            std::memset(slots_.data(), 0, slots_.size() * sizeof(MeshObjCacheSlot));
            gen_ = 1u;
        }
    }

    const MeshObjCacheSlot* lookup(
        const void* mesh_obj, const void* model, int32_t mesh_idx,
        const void* light_cb1, const void* srv10, const void* srv11) const noexcept
    {
        if (slots_.empty()) return nullptr;
        uint32_t idx = hash_key(mesh_obj, mesh_idx);
        for (uint32_t p = 0u; p < 16u; ++p) {
            const MeshObjCacheSlot& s = slots_[idx];
            if (s.gen != gen_) return nullptr;
            if (s.mesh_obj == mesh_obj && s.mesh_idx == mesh_idx &&
                s.model == model && s.light_cb1 == light_cb1 &&
                s.srv10 == srv10 && s.srv11 == srv11) {
                return &s;
            }
            idx = (idx + 1u) & kMask;
        }
        return nullptr;
    }

    void insert(const MeshObjCacheSlot& val) noexcept {
        if (slots_.empty()) return;
        uint32_t idx = hash_key(val.mesh_obj, val.mesh_idx);
        uint32_t first_tomb = 0xFFFFFFFFu;
        for (uint32_t p = 0u; p < 16u; ++p) {
            MeshObjCacheSlot& s = slots_[idx];
            if (s.gen != gen_) {
                MeshObjCacheSlot& dst = (first_tomb != 0xFFFFFFFFu) ? slots_[first_tomb] : s;
                dst     = val;
                dst.gen = gen_;
                return;
            }
            if (s.mesh_obj == val.mesh_obj && s.mesh_idx == val.mesh_idx) {
                s     = val;
                s.gen = gen_;
                return;
            }
            if (s.mesh_obj == nullptr && first_tomb == 0xFFFFFFFFu) {
                first_tomb = idx;
            }
            idx = (idx + 1u) & kMask;
        }
        if (first_tomb != 0xFFFFFFFFu) {
            MeshObjCacheSlot& dst = slots_[first_tomb];
            dst     = val;
            dst.gen = gen_;
        }
    }

    void erase_mesh(const void* mesh_obj) noexcept {
        if (!mesh_obj || slots_.empty()) return;
        for (int32_t midx = 0; midx < 8; ++midx) {
            uint32_t idx = hash_key(mesh_obj, midx);
            for (uint32_t p = 0u; p < 16u; ++p) {
                MeshObjCacheSlot& s = slots_[idx];
                if (s.gen != gen_) break;
                if (s.mesh_obj == mesh_obj && s.mesh_idx == midx) {
                    s.mesh_obj = nullptr;
                    s.model    = nullptr;
                    s.status   = 0u;
                    break;
                }
                idx = (idx + 1u) & kMask;
            }
        }
    }
};

struct ShipColorCacheSlot {
    const void*           ship       = nullptr;
    void*                 col_src    = nullptr;
    com::Rv2ID3D11Buffer* light_cb1  = nullptr;
    uint32_t              country_h  = 0u;
    int32_t               design_idx = -1;
    uint32_t              gen        = 0u;
};

class FastShipColorCache {
    static constexpr uint32_t kCap  = 16384u;
    static constexpr uint32_t kMask = kCap - 1u;
    std::vector<ShipColorCacheSlot> slots_;
    uint32_t                        gen_ = 1u;

    static inline uint32_t hash_ptr(const void* p) noexcept {
        uint64_t x = reinterpret_cast<uintptr_t>(p) >> 4u;
        x ^= x >> 33u;
        x *= 0xff51afd7ed558ccdULL;
        x ^= x >> 33u;
        return static_cast<uint32_t>(x) & kMask;
    }

public:
    void init() {
        if (slots_.empty()) slots_.resize(kCap);
        gen_ = 1u;
    }
    void clear_fast() noexcept {
        if (slots_.empty()) return;
        ++gen_;
        if (gen_ == 0u) {
            std::memset(slots_.data(), 0, slots_.size() * sizeof(ShipColorCacheSlot));
            gen_ = 1u;
        }
    }
    bool lookup(
        const void*            ship,
        uint32_t               country_h,
        int32_t                design_idx,
        void**                 out_col_src,
        com::Rv2ID3D11Buffer** out_cb1) const noexcept
    {
        if (slots_.empty()) return false;
        uint32_t idx = hash_ptr(ship);
        for (uint32_t p = 0u; p < 8u; ++p) {
            const auto& s = slots_[idx];
            if (s.gen != gen_) return false;
            if (s.ship == ship && s.country_h == country_h &&
                (design_idx < 0 || s.design_idx == design_idx)) {
                *out_col_src = s.col_src;
                *out_cb1     = s.light_cb1;
                return true;
            }
            idx = (idx + 1u) & kMask;
        }
        return false;
    }
    void insert(
        const void*           ship,
        uint32_t              country_h,
        int32_t               design_idx,
        void*                 col_src,
        com::Rv2ID3D11Buffer* cb1) noexcept
    {
        if (slots_.empty()) return;
        uint32_t idx = hash_ptr(ship);
        for (uint32_t p = 0u; p < 8u; ++p) {
            auto& s = slots_[idx];
            if (s.gen != gen_ || s.ship == ship) {
                s.ship       = ship;
                s.country_h  = country_h;
                s.design_idx = design_idx;
                s.col_src    = col_src;
                s.light_cb1  = cb1;
                s.gen        = gen_;
                return;
            }
            idx = (idx + 1u) & kMask;
        }
    }
};

struct LightCb1Shadow256 {
    uint64_t header_w64[16]{}; // cb1[0..7] (+0x00..+0x7f, overridden by t15 in derived VS/PS)
    uint64_t light_w64[11]{};  // cb1[8..13] (+0x80..+0xd7, 88B exact SShipLightData)
    uint64_t tail_w64[5]{};    // +0xd8..+0xff constant-buffer tail padding
};
static_assert(sizeof(LightCb1Shadow256) == 256u);

struct LightCbCacheEntry {
    LightCb1Shadow256                    shadow{}; // 256B exact (8B-aligned, 0 C4324 padding warning)
    const void*                          col_src           = nullptr;
    com::Rv2ComPtr<com::Rv2ID3D11Buffer> cb1{};
    uint64_t                             checked_frame_seq = 0u;
    uint64_t                             hash88            = 0u;
    bool                                 gpu_dirty         = false;
};

struct CustomDataUvCacheEntry {
    const void* cdata    = nullptr;
    float       dir_x    = 0.0f;
    float       dir_y    = 1.0f;
    float       speed    = 0.0f;
    float       bloom    = 1.0f;
    bool        modifies = false;
};

struct CountryColorCacheEntry {
    uint32_t    country_h   = 0xFFFFFFFFu;
    const void* col_src     = nullptr;
    const void* custom_data = nullptr;
    Rv2Float4   color{};
};

struct StateBlendDepthCache {
    void* bs = nullptr;
    void* ds = nullptr;
    bool  opaque_ok = false;
};

struct DirectEmitterPath {
    void*   expected_ent = nullptr;
    uint8_t depth        = 0u;
    uint8_t pad[3]{};
    int32_t path[4]{};
};

struct FlatNodeTpl {
    void*       ent                 = nullptr;
    void*       mesh_obj            = nullptr;
    const void* cdata               = nullptr;
    float       desc_scale          = 1.0f;
    float       eff_mat_ovr         = -1.0f;
    uint32_t    local_parent_idx    = kRv2InvalidParent;
    uint32_t    tpl_parent_idx      = kRv2InvalidParent;
    int32_t     child_idx_in_parent = -1;
    Rv2Float4x4 attach_mat{};
    float       prev_pos[3]{};
    Rv2Float4   prev_quat{0.0f, 0.0f, 0.0f, 1.0f};
    float       cached_pos[3]{};
    float       cached_scale     = 1.0f;
    Rv2Float4   cached_quat{0.0f, 0.0f, 0.0f, 1.0f};
    float       last_lm[16]{};
    uint8_t     has_last_lm      = 0u;
    uint8_t     has_attach       = 0u;
    uint8_t     is_root          = 0u;
    uint8_t     sm_count         = 0u;
    uint8_t     has_anim_check   = 0u;
    uint8_t     pad_tpl[3]{};
    uint16_t    bucket_ids[8]{};
};

struct EmitterJobTpl {
    void*    em_ent            = nullptr;
    void*    parent_ent        = nullptr;
    void*    root_ent          = nullptr;
    float    parent_attach[16]{};
    uint8_t  parent_is_root    = 1u;
    uint8_t  has_parent_attach = 0u;
    uint8_t  pad[2]{};
};

struct OwnedEntTpl {
    void*   ent   = nullptr;
    uint8_t flags = 0u;
    uint8_t pad[7]{};
};

struct PreorderEntVerify {
    void*   ent                  = nullptr;
    int32_t parent_verify_idx    = -1;
    int32_t child_slot_in_parent = -1;
    int32_t expected_child_cnt   = 0;
};

struct ShipTopologyEntry {
    void*             root_ent             = nullptr;
    void*             root_mesh_obj        = nullptr;
    void*             ship_gfx             = nullptr;
    void*             ship                 = nullptr;
    const void*       light_cb1            = nullptr;
    const void*       srv10                = nullptr;
    const void*       srv11                = nullptr;
    uint32_t          gen                  = 0u;
    int32_t           design_idx           = -1;
    int32_t           root_child_cnt       = 0;
    uint32_t          first_node           = 0u;
    uint32_t          node_count           = 0u;
    uint32_t          total_emitted_nodes  = 0u;
    uint32_t          first_own            = 0u;
    uint32_t          own_count            = 0u;
    uint32_t          emit_own_count       = 0u;
    uint32_t          first_verify         = 0u;
    uint32_t          verify_count         = 0u;
    uint32_t          last_node_base       = 0xFFFFFFFFu;
    uint64_t          last_written_seq     = 0u;
    uint64_t          seeded_from_native_seq = 0u;
    uint64_t          verified_em_seq      = 0u;
    void*             verified_ems[kMaxDirectShipEmitters]{};
    void*             direct_em_ents[kMaxDirectShipEmitters]{};
    DirectEmitterPath direct_em_paths[kMaxDirectShipEmitters]{};
    float             accum_turret_dt      = 0.0f;
    uint16_t          topo_slot_self       = 0xFFFFu;
    uint16_t          active_em_mask       = 0u;
    uint8_t           direct_em_cnt        = 0u;
    uint8_t           all_emitters_cached  = 0u;
    uint8_t           has_complex_flags    = 0u;
    uint8_t           subtree_has_emitters = 0u;
    uint8_t           has_any_child_cdata  = 0u;
};

class FastShipTopologyCache {
    static constexpr uint32_t kCap  = 16384u;
    static constexpr uint32_t kMask = kCap - 1u;
    std::vector<ShipTopologyEntry> slots_;
    uint32_t                       gen_ = 1u;

    static inline uint32_t hash_ptr(const void* p) noexcept {
        uint64_t x = reinterpret_cast<uintptr_t>(p) >> 4u;
        x ^= x >> 33u;
        x *= 0xff51afd7ed558ccdULL;
        x ^= x >> 33u;
        return static_cast<uint32_t>(x) & kMask;
    }

public:
    std::vector<FlatNodeTpl>       nodes_arena;
    std::vector<OwnedEntTpl>       owns_arena;
    std::vector<PreorderEntVerify> verify_arena;

    void init() {
        if (slots_.empty()) slots_.resize(kCap);
        nodes_arena.reserve(65536u);
        owns_arena.reserve(65536u);
        verify_arena.reserve(65536u);
        gen_ = 1u;
    }
    void clear_fast() noexcept {
        nodes_arena.clear();
        owns_arena.clear();
        verify_arena.clear();
        if (slots_.empty()) return;
        ++gen_;
        if (gen_ == 0u) {
            std::memset(slots_.data(), 0, slots_.size() * sizeof(ShipTopologyEntry));
            gen_ = 1u;
        }
    }
    const ShipTopologyEntry* lookup(const void* root_ent) const noexcept {
        if (!root_ent || slots_.empty()) return nullptr;
        uint32_t idx = hash_ptr(root_ent);
        for (uint32_t p = 0u; p < 16u; ++p) {
            const auto& s = slots_[idx];
            if (s.gen != gen_) return nullptr;
            if (s.root_ent == root_ent) return &s;
            idx = (idx + 1u) & kMask;
        }
        return nullptr;
    }
    ShipTopologyEntry* lookup_mut(const void* root_ent) noexcept {
        uint16_t unused_slot = 0xFFFFu;
        return lookup_mut_slot(root_ent, &unused_slot);
    }
    ShipTopologyEntry* lookup_mut_slot(const void* root_ent, uint16_t* out_slot) noexcept {
        if (out_slot) *out_slot = 0xFFFFu;
        if (!root_ent || slots_.empty()) return nullptr;
        uint32_t idx = hash_ptr(root_ent);
        for (uint32_t p = 0u; p < 16u; ++p) {
            auto& s = slots_[idx];
            if (s.gen != gen_) return nullptr;
            if (s.root_ent == root_ent) {
                if (out_slot) *out_slot = static_cast<uint16_t>(idx);
                return &s;
            }
            idx = (idx + 1u) & kMask;
        }
        return nullptr;
    }
    ShipTopologyEntry* slot_at_mut(uint16_t slot_idx, const void* expected_root) noexcept {
        if (slot_idx >= kCap || slots_.empty()) return nullptr;
        auto& s = slots_[slot_idx];
        return (s.gen == gen_ && s.root_ent == expected_root) ? &s : nullptr;
    }
    ShipTopologyEntry* slot_by_index_mut(uint16_t slot_idx) noexcept {
        if (slot_idx >= kCap || slots_.empty()) return nullptr;
        auto& s = slots_[slot_idx];
        return (s.gen == gen_ && s.root_ent != nullptr) ? &s : nullptr;
    }
    struct SavedState {
        std::vector<ShipTopologyEntry> slots{};
        std::vector<FlatNodeTpl>       nodes{};
        std::vector<OwnedEntTpl>       owns{};
        std::vector<PreorderEntVerify> verifies{};
        uint32_t                       gen = 1u;
    };
    void save_state(SavedState* out) const {
        out->slots    = slots_;
        out->nodes    = nodes_arena;
        out->owns     = owns_arena;
        out->verifies = verify_arena;
        out->gen      = gen_;
    }
    void restore_state(const SavedState& st) {
        slots_       = st.slots;
        nodes_arena  = st.nodes;
        owns_arena   = st.owns;
        verify_arena = st.verifies;
        gen_         = st.gen;
    }
    void invalidate(const void* root_ent) noexcept {
        if (!root_ent || slots_.empty()) return;
        uint32_t idx = hash_ptr(root_ent);
        for (uint32_t p = 0u; p < 16u; ++p) {
            auto& s = slots_[idx];
            if (s.gen != gen_) return;
            if (s.root_ent == root_ent) {
                s.root_ent = nullptr;
                return;
            }
            idx = (idx + 1u) & kMask;
        }
    }
    uint16_t insert(const ShipTopologyEntry& e) noexcept {
        if (!e.root_ent || slots_.empty()) return 0xFFFFu;
        uint32_t idx = hash_ptr(e.root_ent);
        uint32_t first_tomb = 0xFFFFFFFFu;
        for (uint32_t p = 0u; p < 16u; ++p) {
            auto& s = slots_[idx];
            if (s.gen != gen_) {
                const uint32_t dst_idx = (first_tomb != 0xFFFFFFFFu) ? first_tomb : idx;
                auto& dst          = slots_[dst_idx];
                dst                = e;
                dst.gen            = gen_;
                dst.topo_slot_self = static_cast<uint16_t>(dst_idx);
                return dst.topo_slot_self;
            }
            if (s.root_ent == e.root_ent) {
                s                = e;
                s.gen            = gen_;
                s.topo_slot_self = static_cast<uint16_t>(idx);
                return s.topo_slot_self;
            }
            if (s.root_ent == nullptr && first_tomb == 0xFFFFFFFFu) {
                first_tomb = idx;
            }
            idx = (idx + 1u) & kMask;
        }
        if (first_tomb != 0xFFFFFFFFu) {
            auto& dst          = slots_[first_tomb];
            dst                = e;
            dst.gen            = gen_;
            dst.topo_slot_self = static_cast<uint16_t>(first_tomb);
            return dst.topo_slot_self;
        }
        return 0xFFFFu;
    }
};

struct EntityParentInfo {
    void*   ent           = nullptr;
    void*   parent_ent    = nullptr;
    float   attach_row[16]{};
    float   desc_scale    = 1.0f;
    uint32_t gen          = 0u;
    uint8_t has_attach    = 0u;
    uint8_t is_root       = 0u;
    uint8_t pad[2]{};
};

class FastEntityParentMap {
    static constexpr uint32_t kCap  = 131072u;
    static constexpr uint32_t kMask = kCap - 1u;
    std::vector<EntityParentInfo> slots_;
    uint32_t                      gen_ = 1u;

    static inline uint32_t hash_ptr(const void* p) noexcept {
        uint64_t x = reinterpret_cast<uintptr_t>(p) >> 4u;
        x ^= x >> 33u;
        x *= 0xff51afd7ed558ccdULL;
        x ^= x >> 33u;
        return static_cast<uint32_t>(x) & kMask;
    }

public:
    void init() {
        if (slots_.empty()) slots_.resize(kCap);
        gen_ = 1u;
    }
    void clear_fast() noexcept {
        if (slots_.empty()) return;
        ++gen_;
        if (gen_ == 0u) {
            std::memset(slots_.data(), 0, slots_.size() * sizeof(EntityParentInfo));
            gen_ = 1u;
        }
    }
    const EntityParentInfo* lookup(const void* ent) const noexcept {
        if (!ent || slots_.empty()) return nullptr;
        uint32_t idx = hash_ptr(ent);
        for (uint32_t p = 0u; p < 16u; ++p) {
            const auto& s = slots_[idx];
            if (s.gen != gen_) return nullptr;
            if (s.ent == ent) return &s;
            idx = (idx + 1u) & kMask;
        }
        return nullptr;
    }
    void insert(const EntityParentInfo& info) noexcept {
        if (!info.ent || slots_.empty()) return;
        uint32_t idx = hash_ptr(info.ent);
        uint32_t first_tomb = 0xFFFFFFFFu;
        for (uint32_t p = 0u; p < 16u; ++p) {
            auto& s = slots_[idx];
            if (s.gen != gen_) {
                auto& dst = (first_tomb != 0xFFFFFFFFu) ? slots_[first_tomb] : s;
                dst     = info;
                dst.gen = gen_;
                return;
            }
            if (s.ent == info.ent) {
                s     = info;
                s.gen = gen_;
                return;
            }
            if (s.ent == nullptr && first_tomb == 0xFFFFFFFFu) {
                first_tomb = idx;
            }
            idx = (idx + 1u) & kMask;
        }
        if (first_tomb != 0xFFFFFFFFu) {
            auto& dst = slots_[first_tomb];
            dst     = info;
            dst.gen = gen_;
        }
    }
    void erase(const void* ent) noexcept {
        if (!ent || slots_.empty()) return;
        uint32_t idx = hash_ptr(ent);
        for (uint32_t p = 0u; p < 16u; ++p) {
            auto& s = slots_[idx];
            if (s.gen != gen_) return;
            if (s.ent == ent) {
                s.ent        = nullptr;
                s.parent_ent = nullptr;
                return;
            }
            idx = (idx + 1u) & kMask;
        }
    }
};

struct SuppressedRootMesh {
    void*   mesh_obj   = nullptr;
    uint8_t saved_byte = 0u;
};

// ============================================================================
// Bridge Singleton State (Main Render Thread Owned; 0 static .tls bytes)
// ============================================================================
struct Rv2SceneBridgeRuntime {
    std::atomic<bool>   active{false};
    bool                installed         = false;
    bool                hooks_installed   = false;
    uintptr_t           exe_base          = 0u;
    MtLogFn             log_fn            = nullptr;
    Rv2Config           cfg{};
    Rv2FallbackLatch    latch{};

    // Resolved engine function pointers
    FnGetShipTargetHitPos  orig_get_ship_target_hit_pos = nullptr;
    FnUpdateRecursive      orig_update_recursive        = nullptr;
    FnEnqueueVisibleRec    orig_enqueue_visible       = nullptr;
    FnSetLocalTransform    orig_set_local_xform       = nullptr;
    FnGetLocatorWorldMat   orig_get_locator_world_mat = nullptr;
    FnSetVisibleRecursive  orig_set_visible_rec       = nullptr;
    FnBeamMgrAddBeam       orig_beam_mgr_add          = nullptr;
    FnGetMuzzlePos         orig_get_muzzle_pos        = nullptr;
    FnUpdateSectionTurrets orig_update_sec_turrets    = nullptr;
    FnMat4MulInPlace       fn_mat4_mul_inplace        = nullptr;
    FnUpdateEntityTimeVar  fn_update_time_var         = nullptr;
    FnComputePrimaryColor  fn_compute_primary      = nullptr;
    FnGetShipColorSrc      fn_get_color_src        = nullptr;
    FnCopyColorUniforms    fn_copy_color_unif      = nullptr;
    FnUpdateEntityFade     fn_update_fade          = nullptr;
    FnSetSoundPosition     fn_set_sound_pos        = nullptr;
    void*                  audio_mgr               = nullptr;

    // Fast-pose & subtick scopes (Main thread only, 0 hash lookups!)
    void*                 active_pose_ship_root   = nullptr;
    void*                 active_pose_last_root   = nullptr;
    ShipTopologyEntry*    active_pose_last_tpl    = nullptr;
    uint16_t              active_pose_last_slot   = 0xFFFFu;
    bool                  active_pose_skip_turrets = false;
    float                 active_pose_extra_turret_dt = 0.0f;
    uint32_t              in_owned_ship_update_depth = 0u;
    bool                  in_emitter_sync         = false;
    void*                 last_cam                = nullptr;
    int32_t               last_date_ticks         = -1;
    int32_t               last_subtick            = -1;
    bool                  same_sim_subtick        = false;
    int64_t               pose_scope_qpc0         = 0;
    int64_t               pose_qpc_sum            = 0;
    uint64_t              turret_skips            = 0u;
    uint64_t              same_subtick_frames     = 0u;

    // C0 dual-pose continuity tracking across pos0 -> MidTick -> pos0 transitions
    float                 last_rendered_alpha     = 1.0f;
    uint64_t              last_submitted_snap_seq = 0u;
    bool                  has_submitted_in_scene  = false;
    bool                  trace_poses             = false;
    bool                  has_saved_root_prev     = false;
    float                 saved_root_prev_pos[3]{};
    Rv2Float4             saved_root_prev_quat{0.0f, 0.0f, 0.0f, 1.0f};

    // Live D3D11 & Engine Renderer State (captured on warmup frame 0)
    void*                             live_dev       = nullptr;
    void*                             live_renderer  = nullptr;
    void*                             live_effect_mgr = nullptr;
    void*                             live_tex_mgr   = nullptr;
    gpu_scene::Rv2GpuSceneRenderer    renderer{};
    bool                              renderer_ready = false;

    // Frame State
    bool                              in_frame                   = false;
    bool                              snapshot_ready             = false;
    bool                              snapshot_valid_for_midtick = false;
    bool                              frame_paused               = false;
    float                             frame_dt_real  = 0.0f;
    float                             frame_dt_sim   = 0.0f;
    int32_t                           viewed_sys_h      = -1;
    int32_t                           last_sys_h        = -1;
    const void*                       last_game_state   = nullptr;
    void*                             last_ship_mgr     = nullptr;
    void*                             last_entity_world = nullptr;
    uint64_t                          scene_gen         = 1u;
    uint64_t                          device_gen     = 1u;
    uint64_t                          frame_seq      = 0u;
    void*                             entity_world   = nullptr;
    uint32_t                          next_stamp     = 0u;
    uint32_t                          world_layer_mask = 0xFFFFFFFFu;
    float                             last_cam_pos[3]{0.0f, 0.0f, 0.0f};
    bool                              has_cam_pos        = false;
    Rv2Float4                         last_frustum_planes[4]{};
    bool                              has_frustum_planes = false;

    // Snapshot & Staging Buffers (pre-reserved once; 0 steady-state heap allocs or zero-fill!)
    Rv2SceneSnapshot                  snapshot{};
    // Slot reuse is keyed by the original per-ship staging offset, including
    // serial overflow slots. Compaction must never overwrite this array.
    std::vector<Rv2Float4x4>          attach_mats{};
    std::vector<Rv2Float4x4>          compact_attach{};
    std::vector<Rv2GpuPoseInput>      compact_nodes{};
    bool                              use_compact_attach = false;
    uint32_t                          frame_node_cursor = 0u;
    uint32_t                          prev_attach_count = 0u;
    bool                              attach_dirty      = true;
    bool                              any_attach_used   = false;
    uint64_t                          prev_frame_seq    = 0u;
    std::vector<void*>                stamped_roots{};
    std::vector<SuppressedRootMesh>   suppressed_root_meshes{};
    GenerationPtrMap                  owned_entities{};

    // Per-frame & Persistent Caches
    std::vector<CountryColorCacheEntry> country_color_cache{};
    std::vector<LightCbCacheEntry>      light_cb_cache{};
    std::vector<CustomDataUvCacheEntry> cdata_uv_cache{};
    std::vector<StateBlendDepthCache>   state_check_cache{};
    std::vector<ShaderPairCacheEntry>   shader_pair_cache{};
    std::vector<CrossEmpireBucketKey>   frame_bucket_keys{};
    std::vector<Rv2GpuBucketDesc>       persistent_bucket_descs{};
    FastBucketHashTable                 bucket_hash{};
    FastMeshObjBucketCache              mesh_bucket_cache{};
    FastShipColorCache                  ship_color_cache{};
    FastShipTopologyCache               ship_topo_cache{};
    FastEntityParentMap                 entity_parent_map{};
    FastParOldWorldMatMap               par_old_wm_map{};
    std::vector<ParOldWorldMatEntry>    par_old_wms{};
    std::vector<EmitterJobTpl>          frame_emitter_jobs{};
    uint32_t                            par_overflow_cursor    = 0u;
    bool                                verify_in_ref_pass     = false;
    bool                                verify_force_unstamped = false;
    uint64_t                            ensure_skips          = 0u;
    uint64_t                            pose_checks           = 0u;
    uint64_t                            pose_rechecks         = 0u;
    uint64_t                            pose_disagreements    = 0u;
    uint64_t                            xform_skips           = 0u;
    uint64_t                            vis_skips             = 0u;
    uint64_t                            topo_hits             = 0u;
    uint64_t                            emitter_sync_calls    = 0u;

    // Optional 1-shot or multi-frame D3D11 SwapChain BackBuffer screenshot (zero overhead when unset)
    char     screenshot_path[512]{};
    char     screenshot_dir[512]{};
    bool     screenshot_done         = false;
    bool     last_submit_was_light   = false;
    uint32_t seq_burst_saved[3]{};
    uint64_t present_frames_seen     = 0u;
    int64_t  cutover_self_qpc_sum    = 0;

    // Telemetry
    uint64_t frames_captured         = 0u;
    uint64_t frames_submitted        = 0u;
    uint64_t ships_owned_total       = 0u;
    uint64_t ships_fallback_total    = 0u;
    uint64_t nodes_emitted_total     = 0u;
    uint64_t buckets_emitted_total   = 0u;
    uint64_t roots_stamped_total     = 0u;
    uint64_t update_rec_skips        = 0u;
    uint64_t enqueue_vis_skips       = 0u;
    uint64_t fb_warmup               = 0u;
    uint64_t fb_cloaked_or_mode      = 0u;
    uint64_t fb_flg_exp              = 0u;
    uint64_t fb_flg_c108             = 0u;
    uint64_t fb_flg_snd              = 0u;
    uint64_t fb_flg_anim             = 0u;
    uint64_t fb_flg_depth            = 0u;
    uint64_t fb_skn_atype            = 0u;
    uint64_t fb_skn_locbone          = 0u;
    uint64_t fb_skn_objtr            = 0u;
    uint64_t fb_skn_mdltr            = 0u;
    uint64_t fb_skn_bone             = 0u;
    uint64_t fb_skn_smflag           = 0u;
    uint64_t fb_skn_vb1              = 0u;
    uint64_t fb_skn_bsds             = 0u;
    uint64_t fb_shader_unsupported   = 0u;
    uint64_t fb_matrix_or_tex        = 0u;
    uint64_t fb_capacity             = 0u;
    uint64_t scene_switches_total    = 0u;
    uint64_t ships_evicted_total     = 0u;
    uint64_t direct_em_mismatches    = 0u;
    int64_t  extract_qpc_sum         = 0;
    int64_t  submit_qpc_sum          = 0;
    int64_t  frame_extract_start_qpc = 0;

    void reset_device_caches(bool allow_release) noexcept {
        if (allow_release) {
            notify_scene_renderer_reset();
            renderer.shutdown();
            light_cb_cache.clear();
        } else {
            for (auto& e : light_cb_cache) {
                (void)e.cb1.detach();
            }
            light_cb_cache.clear();
        }
        snapshot_valid_for_midtick = false;
        cdata_uv_cache.clear();
        state_check_cache.clear();
        shader_pair_cache.clear();
        frame_bucket_keys.clear();
        persistent_bucket_descs.clear();
        bucket_hash.clear_fast();
        mesh_bucket_cache.clear_fast();
        ship_color_cache.clear_fast();
        ship_topo_cache.clear_fast();
        entity_parent_map.clear_fast();
        frame_emitter_jobs.clear();
        frame_node_cursor          = 0u;
        prev_attach_count          = 0u;
        use_compact_attach         = false;
        attach_dirty               = true;
        prev_frame_seq             = 0u;
        active_pose_ship_root      = nullptr;
        active_pose_last_root      = nullptr;
        active_pose_last_tpl       = nullptr;
        active_pose_last_slot      = 0xFFFFu;
        active_pose_skip_turrets   = false;
        active_pose_extra_turret_dt = 0.0f;
        in_owned_ship_update_depth = 0u;
        in_emitter_sync            = false;
        last_cam                   = nullptr;
        has_frustum_planes         = false;
        last_rendered_alpha        = 1.0f;
        last_submitted_snap_seq    = 0u;
        has_submitted_in_scene     = false;
        has_saved_root_prev        = false;
        renderer_ready = false;
        live_dev       = nullptr;
    }
};

static Rv2SceneBridgeRuntime g_rv2{};

static std::atomic<uint64_t> g_attach_checks{0u};
static std::atomic<uint64_t> g_attach_repairs{0u};

static inline bool needs_attachment_write(bool same_slot, const Rv2Float4x4& staged,
                                          const Rv2Float4x4& expected) noexcept {
    if (!same_slot) return true;
    // A slot can be touched by a rejected extraction or a verifier pass.
    // Never skip an upload solely because the numeric slot was reused.
    if (g_rv2.cfg.ship_par_verify)
        g_attach_checks.fetch_add(1u, std::memory_order_relaxed);
    if (std::memcmp(&staged, &expected, sizeof(staged)) == 0) return false;
    g_attach_repairs.fetch_add(1u, std::memory_order_relaxed);
    return true;
}

// ============================================================================
// Pure COM BlendState / DepthStencilState Opaque Verification (cached)
// ============================================================================
struct Rv2BlendStateGetDescVtbl {
    void* base_slots[7];
    void (STDMETHODCALLTYPE* GetDesc)(void*, com::Rv2BlendDesc*);
};
struct Rv2DepthStencilStateGetDescVtbl {
    void* base_slots[7];
    void (STDMETHODCALLTYPE* GetDesc)(void*, com::Rv2DepthStencilDesc*);
};

bool is_blend_ds_opaque_compatible(void* d3d_bs, void* d3d_ds) noexcept {
    for (const auto& e : g_rv2.state_check_cache) {
        if (e.bs == d3d_bs && e.ds == d3d_ds) return e.opaque_ok;
    }
    bool ok = true;
    if (d3d_bs != nullptr) {
        const auto* bs_vt = *reinterpret_cast<const Rv2BlendStateGetDescVtbl* const*>(d3d_bs);
        com::Rv2BlendDesc bd{};
        bs_vt->GetDesc(d3d_bs, &bd);
        if (bd.AlphaToCoverageEnable != 0 || bd.RenderTarget[0].BlendEnable != 0) {
            ok = false;
        }
    }
    if (ok && d3d_ds != nullptr) {
        const auto* ds_vt = *reinterpret_cast<const Rv2DepthStencilStateGetDescVtbl* const*>(d3d_ds);
        com::Rv2DepthStencilDesc dsd{};
        ds_vt->GetDesc(d3d_ds, &dsd);
        if (dsd.DepthEnable == 0 || dsd.DepthWriteMask != 1u || dsd.StencilEnable != 0) {
            ok = false;
        }
    }
    if (g_rv2.state_check_cache.size() < 256u) {
        g_rv2.state_check_cache.push_back({d3d_bs, d3d_ds, ok});
    }
    return ok;
}

inline uint64_t hash_bytes88(const uint8_t* p) noexcept {
    const auto* w = reinterpret_cast<const uint64_t*>(p);
    uint64_t h = 14695981039346656037ULL;
    for (size_t i = 0u; i < 11u; ++i) { // 11 * 8B = 88B exact
        h ^= w[i];
        h *= 1099511628211ULL;
    }
    return h;
}

com::Rv2ID3D11Buffer* get_or_create_light_cb1(const void* col_src) noexcept {
    if (!col_src || !g_rv2.live_dev || !g_rv2.fn_copy_color_unif) return nullptr;
    const uint8_t* src_ptr = static_cast<const uint8_t*>(col_src);
    for (auto& e : g_rv2.light_cb_cache) {
        if (e.col_src == col_src) {
            if (e.checked_frame_seq != g_rv2.frame_seq) {
                e.checked_frame_seq = g_rv2.frame_seq;
                alignas(8) uint8_t cur88[88]{};
                g_rv2.fn_copy_color_unif(cur88, src_ptr + v462::CShipColorSourceLayout::kLightData0Offset.bytes());
                const uint64_t h = hash_bytes88(cur88);
                if (h != e.hash88 || std::memcmp(e.shadow.light_w64, cur88, sizeof(e.shadow.light_w64)) != 0) {
                    std::memcpy(e.shadow.light_w64, cur88, sizeof(e.shadow.light_w64));
                    e.hash88    = h;
                    e.gpu_dirty = true;
                }
            }
            return e.cb1.get();
        }
    }
    LightCbCacheEntry entry{};
    entry.col_src           = col_src;
    entry.checked_frame_seq = g_rv2.frame_seq;
    // cb1[0..7] = 0 (overridden by t15 in derived VS/PS); cb1[8..13] (+0x80..+0xd7) = 88B SShipLightData
    g_rv2.fn_copy_color_unif(entry.shadow.light_w64, src_ptr + v462::CShipColorSourceLayout::kLightData0Offset.bytes());
    entry.hash88 = hash_bytes88(reinterpret_cast<const uint8_t*>(entry.shadow.light_w64));

    auto* dev = static_cast<com::Rv2ID3D11Device*>(g_rv2.live_dev);
    com::Rv2BufferDesc desc{};
    desc.ByteWidth = 256u;
    desc.Usage     = com::d3d::kUsageDefault;
    desc.BindFlags = com::d3d::kBindConstantBuffer;
    com::Rv2SubresourceData init{&entry.shadow, 0u, 0u};
    if (FAILED(dev->lpVtbl->CreateBuffer(dev, &desc, &init, entry.cb1.put())) || !entry.cb1) {
        return nullptr;
    }
    com::Rv2ID3D11Buffer* raw = entry.cb1.get();
    g_rv2.light_cb_cache.push_back(std::move(entry));
    return raw;
}

void flush_dirty_light_cb1s(com::Rv2ID3D11DeviceContext* imm_ctx) noexcept {
    if (!imm_ctx) return;
    for (auto& e : g_rv2.light_cb_cache) {
        if (e.gpu_dirty && e.cb1) {
            imm_ctx->lpVtbl->UpdateSubresource(imm_ctx, e.cb1.get(), 0u, nullptr, &e.shadow, 0u, 0u);
            e.gpu_dirty = false;
        }
    }
}

// Zero-raw-offset cached evaluator for UpdateEntityTimeVar (0x0103a9f0):
// Vanilla 0x0103a9f0 heap-copies std::string inside CPdxEntityCustomData on EVERY call just to
// compute `{dir_x, dir_y, speed * anim_clock, bloom}`! Probing once at t=0.0f and t=1.0f per
// unique `cdata` pointer reproduces 0x0103a9f0 bit-identically in 1 ns with 0 heap allocs.
bool eval_custom_data_uv_cached(
    void*       ent,
    const void* cdata,
    float       anim_clock,
    Rv2Float4*  io_uv) noexcept
{
    if (!ent || !cdata || !io_uv || !g_rv2.fn_update_time_var) return false;
    for (const auto& ce : g_rv2.cdata_uv_cache) {
        if (ce.cdata == cdata) {
            if (!ce.modifies) return false;
            *io_uv = {ce.dir_x, ce.dir_y, ce.speed * anim_clock, ce.bloom};
            return true;
        }
    }
    Rv2Float4 u0 = *io_uv;
    if (g_rv2.fn_update_time_var(ent, 0.0f, &u0) == 0u) {
        if (g_rv2.cdata_uv_cache.size() < 1024u) {
            CustomDataUvCacheEntry ne{};
            ne.cdata    = cdata;
            ne.modifies = false;
            g_rv2.cdata_uv_cache.push_back(ne);
        }
        return false;
    }
    Rv2Float4 u1 = u0;
    (void)g_rv2.fn_update_time_var(ent, 1.0f, &u1);
    const float spd = u1.z - u0.z;
    if (g_rv2.cdata_uv_cache.size() < 1024u) {
        CustomDataUvCacheEntry ne{};
        ne.cdata    = cdata;
        ne.dir_x    = u0.x;
        ne.dir_y    = u0.y;
        ne.speed    = spd;
        ne.bloom    = u0.w;
        ne.modifies = true;
        g_rv2.cdata_uv_cache.push_back(ne);
    }
    *io_uv = {u0.x, u0.y, spd * anim_clock, u0.w};
    return true;
}

inline void bake_c0_pos3(const float p0[3], const float p1[3], float alpha, float out[3]) noexcept {
    if (alpha >= 0.9999f) {
        out[0] = p1[0]; out[1] = p1[1]; out[2] = p1[2];
        return;
    }
    if (alpha <= 0.0001f) {
        out[0] = p0[0]; out[1] = p0[1]; out[2] = p0[2];
        return;
    }
    out[0] = p0[0] + (p1[0] - p0[0]) * alpha;
    out[1] = p0[1] + (p1[1] - p0[1]) * alpha;
    out[2] = p0[2] + (p1[2] - p0[2]) * alpha;
}

inline Rv2Float4 bake_c0_quat(const Rv2Float4& q0, const Rv2Float4& q1, float alpha) noexcept {
    if (alpha >= 0.9999f ||
        (q0.x == q1.x && q0.y == q1.y && q0.z == q1.z && q0.w == q1.w)) {
        return q1;
    }
    if (alpha <= 0.0001f) {
        return q0;
    }
    return gpu_scene::rv2_slerp_shortest(q0, q1, alpha);
}

uint32_t get_or_add_bucket(
    const CrossEmpireBucketKey& key,
    uint32_t                    index_count,
    bool*                       out_cap_exceeded) noexcept
{
    const uint64_t h   = key.hash64();
    const uint32_t cur = g_rv2.bucket_hash.gen;
    uint32_t slot_idx  = static_cast<uint32_t>(h) & FastBucketHashTable::kMask;
    for (uint32_t probe = 0u; probe < 4096u; ++probe) {
        BucketHashSlot& sl = g_rv2.bucket_hash.slots[slot_idx];
        if (sl.gen != cur) {
            const uint32_t new_id = static_cast<uint32_t>(g_rv2.frame_bucket_keys.size());
            if (new_id >= g_rv2.cfg.max_scene_buckets) {
                if (out_cap_exceeded) *out_cap_exceeded = true;
                return 0xFFFFFFFFu;
            }
            sl.gen       = cur;
            sl.bucket_id = new_id;
            sl.hash      = h;
            g_rv2.frame_bucket_keys.push_back(key);

            Rv2GpuBucketDesc bdesc{};
            bdesc.bucket_id      = new_id;
            bdesc.index_count    = index_count;
            bdesc.start_index    = 0u;
            bdesc.base_vertex    = 0;
            bdesc.material_flags = 0u;
            bdesc.sort_key       = static_cast<uint32_t>(
                (reinterpret_cast<uintptr_t>(key.ps) >> 4u) & 0xFFFFu) << 16u | (new_id & 0xFFFFu);
            g_rv2.persistent_bucket_descs.push_back(bdesc);
            g_rv2.snapshot.buckets.push_back(bdesc);

            gpu_scene::Rv2SceneBucketBinding bind{};
            bind.vertex_buffer        = static_cast<com::Rv2ID3D11Buffer*>(key.vb0);
            bind.vertex_stride        = key.vb_stride;
            bind.vertex_offset        = 0u;
            bind.index_buffer         = static_cast<com::Rv2ID3D11Buffer*>(key.ib);
            bind.index_format         = kDxgiFormatR16Uint;
            bind.index_offset         = 0u;
            bind.custom_vs            = static_cast<com::Rv2ID3D11VertexShader*>(key.vs);
            bind.custom_ps            = static_cast<com::Rv2ID3D11PixelShader*>(key.ps);
            bind.custom_layout        = static_cast<com::Rv2ID3D11InputLayout*>(key.il);
            bind.custom_rs            = static_cast<com::Rv2ID3D11RasterizerState*>(key.rs);
            bind.custom_dss           = static_cast<com::Rv2ID3D11DepthStencilState*>(key.dss);
            bind.custom_bs            = static_cast<com::Rv2ID3D11BlendState*>(key.bs);
            bind.custom_cb1           = static_cast<com::Rv2ID3D11Buffer*>(key.cb1);
            bind.ps_srvs_0_2[0]       = static_cast<com::Rv2ID3D11ShaderResourceView*>(key.srv0);
            bind.ps_srvs_0_2[1]       = static_cast<com::Rv2ID3D11ShaderResourceView*>(key.srv1);
            bind.ps_srvs_0_2[2]       = static_cast<com::Rv2ID3D11ShaderResourceView*>(key.srv2);
            bind.ps_srvs_10_11[0]     = static_cast<com::Rv2ID3D11ShaderResourceView*>(key.srv10);
            bind.ps_srvs_10_11[1]     = static_cast<com::Rv2ID3D11ShaderResourceView*>(key.srv11);
            bind.ps_samplers_0_2[0]   = static_cast<com::Rv2ID3D11SamplerState*>(key.smp0);
            bind.ps_samplers_0_2[1]   = static_cast<com::Rv2ID3D11SamplerState*>(key.smp1);
            bind.ps_samplers_0_2[2]   = static_cast<com::Rv2ID3D11SamplerState*>(key.smp2);
            bind.ps_samplers_10_11[0] = static_cast<com::Rv2ID3D11SamplerState*>(key.smp10);
            bind.ps_samplers_10_11[1] = static_cast<com::Rv2ID3D11SamplerState*>(key.smp11);
            (void)g_rv2.renderer.set_bucket_binding(new_id, bind);
            return new_id;
        }
        if (sl.hash == h && g_rv2.frame_bucket_keys[sl.bucket_id] == key) {
            return sl.bucket_id;
        }
        slot_idx = (slot_idx + 1u) & FastBucketHashTable::kMask;
    }
    if (out_cap_exceeded) *out_cap_exceeded = true;
    return 0xFFFFFFFFu;
}

bool resolve_shader_pair_cached(
    mts::mesh_inst::MeshInstanceCore* inst_core,
    void*                             orig_vs,
    void*                             orig_ps,
    void**                            out_vs,
    void**                            out_ps,
    char*                             out_diag,
    size_t                            diag_cap) noexcept
{
    for (const auto& e : g_rv2.shader_pair_cache) {
        if (e.orig_vs == orig_vs && e.orig_ps == orig_ps) {
            *out_vs = e.derived_vs;
            *out_ps = e.derived_ps;
            return e.ok;
        }
    }
    void* dvs = nullptr;
    void* dps = nullptr;
    const bool ok = inst_core->resolve_rv2_instanced_pair(
        g_rv2.live_dev, orig_vs, orig_ps, &dvs, &dps, out_diag, diag_cap);
    if (g_rv2.shader_pair_cache.size() < 256u) {
        g_rv2.shader_pair_cache.push_back({orig_vs, orig_ps, dvs, dps, ok});
    }
    *out_vs = dvs;
    *out_ps = dps;
    return ok;
}

// ============================================================================
// Pure-COM D3D11 SwapChain BackBuffer 1-Shot BMP Screenshot (Zero <d3d11.h>)
// ============================================================================
struct Rv2SampleDesc {
    uint32_t Count   = 1u;
    uint32_t Quality = 0u;
};
struct Rv2Tex2DDesc {
    uint32_t      Width          = 0u;
    uint32_t      Height         = 0u;
    uint32_t      MipLevels      = 1u;
    uint32_t      ArraySize      = 1u;
    uint32_t      Format         = 0u;
    Rv2SampleDesc SampleDesc{};
    uint32_t      Usage          = 0u;
    uint32_t      BindFlags      = 0u;
    uint32_t      CPUAccessFlags = 0u;
    uint32_t      MiscFlags      = 0u;
};
static_assert(sizeof(Rv2Tex2DDesc) == 44u);

struct Rv2SwapChainVtbl {
    void*   base_slots[9];
    HRESULT (STDMETHODCALLTYPE* GetBuffer)(void*, uint32_t, const GUID*, void**);
};
struct Rv2Tex2DVtbl {
    void*   base_slots[10];
    void    (STDMETHODCALLTYPE* GetDesc)(void*, Rv2Tex2DDesc*);
};
struct Rv2DevCreateTex2DVtbl {
    void*   base_slots[5];
    HRESULT (STDMETHODCALLTYPE* CreateTexture2D)(void*, const Rv2Tex2DDesc*, const void*, void**);
};
struct Rv2CtxResolveVtbl {
    void*   base_slots[57];
    void    (STDMETHODCALLTYPE* ResolveSubresource)(void*, void*, uint32_t, void*, uint32_t, uint32_t);
};

void rv2_on_present_pre_hook(void* master_dev, void* live_imm_ctx, void* live_dev) noexcept {
    const bool has_single = (g_rv2.screenshot_path[0] != '\0');
    const bool has_dir    = (g_rv2.screenshot_dir[0] != '\0');
    if (g_rv2.screenshot_done || (!has_single && !has_dir)) return;
    ++g_rv2.present_frames_seen;
    if (!g_rv2.renderer_ready || !master_dev || !live_imm_ctx || !live_dev) return;

    char target_file[640]{};
    if (has_dir) {
        if (g_rv2.last_sys_h < 0 || g_rv2.frames_submitted < 5u || !g_rv2.exe_base) return;
        const void* gs = *reinterpret_cast<const void* const*>(g_rv2.exe_base + kRvaGameStatePtr);
        if (!gs) return;
        const int32_t dticks  = ::mts::sdk::read_field<int32_t>(gs, v462::CGameStateLayout::kDateTicksOffset);
        const int32_t subtick = ::mts::sdk::read_field<int32_t>(gs, v462::CGameStateLayout::kSubtickOffset);
        if (g_rv2.frame_paused) return;

        // Capture consecutive presented frames (spanning BOTH pos0 `full` and MidTick/Outer `light` frames!)
        // across 3 battle milestones:
        //   Burst 0: Day 2/3 (`2400.01.02`, date_ticks >= 64536024, subtick >= 4) — 6 consecutive frames
        //   Burst 1: Day 4   (`2400.01.04`, date_ticks >= 64536072, subtick >= 2) — 4 consecutive frames
        //   Burst 2: Day 5/6 (`2400.01.05..06`, date_ticks >= 64536096 && subtick >= 8, or >= 64536120) — 8 consecutive frames
        bool want_capture = false;
        uint32_t burst_id = 0u;
        if (dticks >= 64536024 && dticks < 64536072 && (dticks > 64536024 || subtick >= 4) &&
            g_rv2.seq_burst_saved[0] < 6u) {
            want_capture = true;
            burst_id     = 0u;
            ++g_rv2.seq_burst_saved[0];
        } else if (dticks >= 64536072 && dticks < 64536096 && (dticks > 64536072 || subtick >= 2) &&
                   g_rv2.seq_burst_saved[1] < 4u) {
            want_capture = true;
            burst_id     = 1u;
            ++g_rv2.seq_burst_saved[1];
        } else if (((dticks == 64536096 && subtick >= 8) || dticks >= 64536120) &&
                   g_rv2.seq_burst_saved[2] < 8u) {
            want_capture = true;
            burst_id     = 2u;
            ++g_rv2.seq_burst_saved[2];
            if (g_rv2.seq_burst_saved[0] >= 6u &&
                g_rv2.seq_burst_saved[1] >= 4u &&
                g_rv2.seq_burst_saved[2] >= 8u) {
                g_rv2.screenshot_done = true;
            }
        }
        if (!want_capture) return;
        const unsigned alpha_pct = static_cast<unsigned>(
            std::clamp(g_rv2.last_rendered_alpha, 0.0f, 1.0f) * 100.0f + 0.5f);
        std::snprintf(
            target_file, sizeof(target_file),
            "%s\\b%u_f%04llu_dt%d_st%02d_%s_a%03u.bmp",
            g_rv2.screenshot_dir,
            burst_id,
            static_cast<unsigned long long>(g_rv2.frames_submitted),
            dticks,
            subtick,
            g_rv2.last_submit_was_light ? "light" : "full",
            alpha_pct);
    } else {
        // Wait until GPUSCENE has rendered >= 25 real frames in-game
        if (g_rv2.frames_submitted < 25u) return;
        g_rv2.screenshot_done = true;
        std::snprintf(target_file, sizeof(target_file), "%s", g_rv2.screenshot_path);
    }

    // IDXGISwapChain* lives at SGfxMasterDevice::swap_chain (verified in 0x01eb5614 GfxPresent)
    void* swapchain = read_ptr_field(master_dev, v462::SGfxMasterDeviceLayout::kSwapChainOffset);
    if (!swapchain) return;

    static constexpr GUID kIidTex2D = {
        0x6f15aaf2u, 0xd208u, 0x4e89u, {0x9au, 0xb4u, 0x48u, 0x95u, 0x35u, 0xd3u, 0x4fu, 0x9cu}
    };
    const auto* sc_vt = *reinterpret_cast<const Rv2SwapChainVtbl* const*>(swapchain);
    void* bb_raw = nullptr;
    if (!sc_vt || !sc_vt->GetBuffer || FAILED(sc_vt->GetBuffer(swapchain, 0u, &kIidTex2D, &bb_raw)) || !bb_raw) {
        return;
    }
    auto rel_com = [](void* p) noexcept {
        if (p) {
            auto* u = static_cast<com::Rv2IUnknown*>(p);
            u->lpVtbl->Release(u);
        }
    };

    const auto* t2d_vt = *reinterpret_cast<const Rv2Tex2DVtbl* const*>(bb_raw);
    Rv2Tex2DDesc desc{};
    t2d_vt->GetDesc(bb_raw, &desc);
    if (desc.Width == 0u || desc.Height == 0u) {
        rel_com(bb_raw);
        return;
    }

    const auto* dev_t2d_vt = *reinterpret_cast<const Rv2DevCreateTex2DVtbl* const*>(live_dev);
    auto* ctx = static_cast<com::Rv2ID3D11DeviceContext*>(live_imm_ctx);

    void* copy_src = bb_raw;
    void* resolved_tex = nullptr;
    if (desc.SampleDesc.Count > 1u) {
        Rv2Tex2DDesc rdesc = desc;
        rdesc.SampleDesc.Count   = 1u;
        rdesc.SampleDesc.Quality = 0u;
        rdesc.MipLevels          = 1u;
        rdesc.ArraySize          = 1u;
        rdesc.Usage              = com::d3d::kUsageDefault;
        rdesc.BindFlags          = 0u;
        rdesc.CPUAccessFlags     = 0u;
        rdesc.MiscFlags          = 0u;
        if (SUCCEEDED(dev_t2d_vt->CreateTexture2D(live_dev, &rdesc, nullptr, &resolved_tex)) && resolved_tex) {
            const auto* res_vt = *reinterpret_cast<const Rv2CtxResolveVtbl* const*>(live_imm_ctx);
            res_vt->ResolveSubresource(live_imm_ctx, resolved_tex, 0u, bb_raw, 0u, desc.Format);
            copy_src = resolved_tex;
        }
    }

    Rv2Tex2DDesc sdesc = desc;
    sdesc.SampleDesc.Count   = 1u;
    sdesc.SampleDesc.Quality = 0u;
    sdesc.MipLevels          = 1u;
    sdesc.ArraySize          = 1u;
    sdesc.Usage              = com::d3d::kUsageStaging;
    sdesc.BindFlags          = 0u;
    sdesc.CPUAccessFlags     = com::d3d::kCpuAccessRead;
    sdesc.MiscFlags          = 0u;
    void* staging_tex = nullptr;
    if (SUCCEEDED(dev_t2d_vt->CreateTexture2D(live_dev, &sdesc, nullptr, &staging_tex)) && staging_tex) {
        ctx->lpVtbl->CopyResource(
            ctx,
            static_cast<com::Rv2ID3D11Resource*>(staging_tex),
            static_cast<com::Rv2ID3D11Resource*>(copy_src));
        com::Rv2MappedSubresource mapped{};
        if (SUCCEEDED(ctx->lpVtbl->Map(
                ctx, static_cast<com::Rv2ID3D11Resource*>(staging_tex), 0u, com::d3d::kMapRead, 0u, &mapped)) &&
            mapped.pData != nullptr) {
            // Write uncompressed 24-bit BGR BMP (bottom-up); works for RGBA8 (28/29) & BGRA8 (87/91)!
            const bool is_bgra = (desc.Format == 87u || desc.Format == 91u);
            const uint32_t w = desc.Width;
            const uint32_t h = desc.Height;
            const uint32_t row_stride = ((w * 3u) + 3u) & ~3u;
            const uint32_t pixel_bytes = row_stride * h;
            const uint32_t file_bytes  = 54u + pixel_bytes;

            std::FILE* fp = nullptr;
            if (fopen_s(&fp, target_file, "wb") == 0 && fp != nullptr) {
                uint8_t hdr[54]{};
                hdr[0] = 'B'; hdr[1] = 'M';
                std::memcpy(hdr + 2, &file_bytes, 4);
                const uint32_t pix_off = 54u;
                std::memcpy(hdr + 10, &pix_off, 4);
                const uint32_t dib_sz = 40u;
                std::memcpy(hdr + 14, &dib_sz, 4);
                std::memcpy(hdr + 18, &w, 4);
                std::memcpy(hdr + 22, &h, 4);
                const uint16_t planes = 1u, bpp = 24u;
                std::memcpy(hdr + 26, &planes, 2);
                std::memcpy(hdr + 28, &bpp, 2);
                std::memcpy(hdr + 34, &pixel_bytes, 4);
                std::fwrite(hdr, 1, 54, fp);

                std::vector<uint8_t> row_buf(row_stride, 0u);
                const auto* src_base = static_cast<const uint8_t*>(mapped.pData);
                for (int32_t y = static_cast<int32_t>(h) - 1; y >= 0; --y) {
                    const uint8_t* srow = src_base + static_cast<size_t>(y) * mapped.RowPitch;
                    for (uint32_t x = 0u; x < w; ++x) {
                        const uint8_t c0 = srow[x * 4u + 0u];
                        const uint8_t c1 = srow[x * 4u + 1u];
                        const uint8_t c2 = srow[x * 4u + 2u];
                        if (is_bgra) {
                            row_buf[x * 3u + 0u] = c0;
                            row_buf[x * 3u + 1u] = c1;
                            row_buf[x * 3u + 2u] = c2;
                        } else {
                            row_buf[x * 3u + 0u] = c2;
                            row_buf[x * 3u + 1u] = c1;
                            row_buf[x * 3u + 2u] = c0;
                        }
                    }
                    std::fwrite(row_buf.data(), 1, row_stride, fp);
                }
                std::fclose(fp);
                if (g_rv2.log_fn) {
                    g_rv2.log_fn(
                        "RV2 GPUSCENE BACKBUFFER SCREENSHOT saved: %s (%ux%u fmt=%u msaa=%u frames_sub=%llu light=%d alpha=%.3f)",
                        target_file, w, h, desc.Format, desc.SampleDesc.Count,
                        static_cast<unsigned long long>(g_rv2.frames_submitted),
                        g_rv2.last_submit_was_light ? 1 : 0,
                        static_cast<double>(g_rv2.last_rendered_alpha));
                }
            }
            ctx->lpVtbl->Unmap(ctx, static_cast<com::Rv2ID3D11Resource*>(staging_tex), 0u);
        }
        rel_com(staging_tex);
    }
    rel_com(resolved_tex);
    rel_com(bb_raw);
}

// ============================================================================
// Entity Clock / Fade Side Effects (§1.2 Mandatory Side Effects)
// ============================================================================
void advance_entity_clock_light(void* ent, double dt, double parent_anim_time, bool has_parent = false) noexcept {
    if (!ent) return;
    const void* anim = read_ptr_field(ent, v462::CPdxEntityLayout::kAnimStateOffset);
    const double spd = ::mts::sdk::read_field<double>(ent, v462::CPdxEntityLayout::kAnimSpeedOffset);
    const uint8_t inherit = ::mts::sdk::read_field<uint8_t>(ent, v462::CPdxEntityLayout::kInheritAnimTimeOffset);
    if (has_parent && inherit != 0u) {
        write_sdk_field(ent, v462::CPdxEntityLayout::kAnimTimeOffset, parent_anim_time);
    } else {
        double at = ::mts::sdk::read_field<double>(ent, v462::CPdxEntityLayout::kAnimTimeOffset);
        if (at < 0.0) at = 0.0;
        at += dt * spd;
        if (anim != nullptr &&
            ::mts::sdk::read_field<uint8_t>(anim, v462::CPdxEntityAnimStateLayout::kIsLoopingOffset) != 0u) {
            const double dur = static_cast<double>(
                ::mts::sdk::read_field<float>(anim, v462::CPdxEntityAnimStateLayout::kDurationOffset));
            if (dur > 0.0) {
                at = std::fmod(at, dur);
                if (at < 0.0) at += dur;
            }
        }
        write_sdk_field(ent, v462::CPdxEntityLayout::kAnimTimeOffset, at);
    }
    if (::mts::sdk::read_field<uint8_t>(ent, v462::CPdxEntityLayout::kVisibleOffset) != 0u) {
        const double clk = ::mts::sdk::read_field<double>(ent, v462::CPdxEntityLayout::kClockTimeOffset);
        write_sdk_field(ent, v462::CPdxEntityLayout::kClockTimeOffset, clk + dt * spd);
    }
    const float fade_in  = ::mts::sdk::read_field<float>(ent, v462::CPdxEntityLayout::kFadeInOffset);
    const float fade_out = ::mts::sdk::read_field<float>(ent, v462::CPdxEntityLayout::kFadeOutOffset);
    if ((fade_in != 0.0f || fade_out != 0.0f) && g_rv2.fn_update_fade != nullptr) {
        g_rv2.fn_update_fade(ent, static_cast<float>(dt));
    }
}

void restore_suppressed_root_meshes() noexcept {
    for (const auto& s : g_rv2.suppressed_root_meshes) {
        if (s.mesh_obj != nullptr) {
            const uint8_t cur = ::mts::sdk::read_field<uint8_t>(s.mesh_obj, v462::CPdxMeshObjectLayout::kDirtyFlagsOffset);
            write_sdk_field(
                s.mesh_obj,
                v462::CPdxMeshObjectLayout::kDirtyFlagsOffset,
                static_cast<uint8_t>(cur | (s.saved_byte & 1u)));
        }
    }
    g_rv2.suppressed_root_meshes.clear();
}

// ============================================================================
// Temporary Per-Ship Extraction Scratch (reused across ships, 0 allocs)
// ============================================================================
struct StagedSubmeshNode {
    Rv2GpuPoseInput pose{};
    Rv2Float4x4     attach_mat{};
    bool            has_attach = false;
};

struct SoundUpdateEntry {
    void* ent = nullptr;
    float pos[3]{};
};

struct ShipExtractScratch {
    std::vector<StagedSubmeshNode> nodes;
    std::vector<FlatNodeTpl>       tpl_nodes;
    std::vector<EmitterJobTpl>     tpl_emits;
    std::vector<void*>             direct_em_ents;
    std::vector<DirectEmitterPath> direct_em_paths;
    std::vector<void*>             entities;
    std::vector<uint8_t>           entity_has_emitters;
    std::vector<PreorderEntVerify> verify_nodes;
    std::vector<SoundUpdateEntry>  sound_entities;
    bool                           subtree_has_emitters  = false;
    bool                           root_self_has_emitters = false;
    bool                           has_complex_flags     = false;
    bool                           has_any_child_cdata   = false;
    void*                          root_mesh_to_suppress = nullptr;
    uint32_t                       fail_bucket = 0u; // 1=flags, 2=skin/trans, 3=shader, 4=mat/tex, 5=cap

    void clear() noexcept {
        nodes.clear();
        tpl_nodes.clear();
        tpl_emits.clear();
        direct_em_ents.clear();
        direct_em_paths.clear();
        entities.clear();
        entity_has_emitters.clear();
        verify_nodes.clear();
        sound_entities.clear();
        subtree_has_emitters   = false;
        root_self_has_emitters = false;
        has_complex_flags      = false;
        has_any_child_cdata    = false;
        root_mesh_to_suppress  = nullptr;
        fail_bucket            = 0u;
    }
};

static ShipExtractScratch g_scratch{};

struct ShipShaderUniforms {
    Rv2Float4            uv_anim{};
    Rv2Float4            primary_color{};
    Rv2Float4            ship_vars{};
    com::Rv2ID3D11Buffer* light_cb1 = nullptr;
    void*                srv10     = nullptr;
    void*                srv11     = nullptr;
    uint32_t             empire_id = 0u;
};

bool extract_entity_recursive(
    void*                     ent,
    void*                     parent_ent,
    void*                     root_ent,
    uint32_t                  base_node_idx,
    uint32_t                  parent_node_idx,
    uint32_t                  parent_tpl_idx,
    uint32_t                  depth,
    int32_t                   child_idx_in_parent,
    int32_t                   parent_verify_idx,
    int32_t                   path_stack[4],
    const ShipShaderUniforms& ship_u,
    void*                     ship_gfx,
    float                     anim_clock,
    bool                      is_root,
    const float               root_world_pos[3],
    bool*                     out_subtree_has_emitters) noexcept
{
    if (!ent || depth > kMaxOwnedTreeDepth) {
        g_scratch.fail_bucket = 15u;
        return false;
    }

    // 1. Check mandatory §1.2 fallback flags
    if (::mts::sdk::read_field<uint8_t>(ent, v462::CPdxEntityLayout::kExpiringOffset) != 0u) {
        g_scratch.fail_bucket = 11u;
        return false;
    }
    if (::mts::sdk::read_field<int32_t>(ent, v462::CPdxEntityLayout::kChildren108CountOffset) > 0) {
        g_scratch.fail_bucket = 12u;
        return false;
    }
    const int32_t snd_cnt = ::mts::sdk::read_field<int32_t>(ent, v462::CPdxEntityLayout::kSoundCountOffset);
    if (snd_cnt > 0 && g_rv2.audio_mgr != nullptr && g_rv2.fn_set_sound_pos != nullptr) {
        const auto* sarr = static_cast<const uint8_t*>(
            read_ptr_field(ent, v462::CPdxEntityLayout::kSoundArrayOffset));
        if (sarr != nullptr) {
            bool any_non_null = false;
            for (int32_t si = 0; si < snd_cnt; ++si) {
                const uint8_t* entry = sarr + static_cast<size_t>(si) * v462::CPdxSoundEntryLayout::kKnownExactSize;
                void* handle = read_ptr_field(entry, v462::CPdxSoundEntryLayout::kHandleOffset);
                if (handle != nullptr) {
                    const uint8_t playing = ::mts::sdk::read_field<uint8_t>(handle, v462::CSoundHandleLayout::kPlayingFlagOffset);
                    const void* ch = read_ptr_field(handle, v462::CSoundHandleLayout::kChannelPtrOffset);
                    if (playing != 0u || ch != nullptr) {
                        any_non_null = true;
                        break;
                    }
                }
            }
            if (any_non_null) {
                SoundUpdateEntry se{};
                se.ent    = ent;
                se.pos[0] = root_world_pos[0];
                se.pos[1] = root_world_pos[1];
                se.pos[2] = root_world_pos[2];
                g_scratch.sound_entities.push_back(se);
            }
        }
    }

    // Check anim_state: ONLY fall back if a state transition or animation event fires THIS frame!
    // Note: `UpdateAndCullQuadtree (0x01c100e2)` advances `CPdxEntity.anim_time` by unscaled
    // wall-clock `[idler + 0xe0]` (not the 10x game-speed-scaled `xmm1` passed to `0x010b5e80`).
    bool ent_needs_anim_check = false;
    const void* anim = read_ptr_field(ent, v462::CPdxEntityLayout::kAnimStateOffset);
    if (anim != nullptr) {
        const float eff_wall_dt = (g_rv2.frame_dt_sim > 0.0f && g_rv2.frame_dt_sim < g_rv2.frame_dt_real)
                                      ? g_rv2.frame_dt_sim
                                      : g_rv2.frame_dt_real;
        const double dt_s = g_rv2.frame_paused ? 0.0 : static_cast<double>(eff_wall_dt);
        const double spd  = ::mts::sdk::read_field<double>(ent, v462::CPdxEntityLayout::kAnimSpeedOffset);
        const double cur_at = ::mts::sdk::read_field<double>(ent, v462::CPdxEntityLayout::kAnimTimeOffset);
        const double dur  = static_cast<double>(
            ::mts::sdk::read_field<float>(anim, v462::CPdxEntityAnimStateLayout::kDurationOffset));
        const uint8_t is_loop = ::mts::sdk::read_field<uint8_t>(anim, v462::CPdxEntityAnimStateLayout::kIsLoopingOffset);
        const void* next_anim = read_ptr_field(anim, v462::CPdxEntityAnimStateLayout::kNextAnimOffset);
        const int32_t evt_cnt = ::mts::sdk::read_field<int32_t>(anim, v462::CPdxEntityAnimStateLayout::kEventCountOffset);
        if ((is_loop == 0u && next_anim != nullptr) || evt_cnt > 0) {
            ent_needs_anim_check = true;
        }

        if (is_loop == 0u &&
            next_anim != nullptr &&
            (cur_at < 0.0 || (cur_at + dt_s * spd) >= dur)) {
            g_scratch.fail_bucket = 14u;
            return false;
        }
        if (evt_cnt > 0 && dt_s > 0.0 && spd > 0.0) {
            const auto* evts = static_cast<const uint8_t*>(
                read_ptr_field(anim, v462::CPdxEntityAnimStateLayout::kEventsPtrOffset));
            if (evts != nullptr) {
                const double prev_at = (cur_at < 0.0) ? 0.0 : cur_at;
                double next_at = prev_at + dt_s * spd;
                if (is_loop != 0u && dur > 0.0) {
                    next_at = std::fmod(next_at, dur);
                    if (next_at < 0.0) next_at += dur;
                }
                const double clk_after = ::mts::sdk::read_field<double>(ent, v462::CPdxEntityLayout::kClockTimeOffset) + dt_s * spd;
                for (int32_t ei = 0; ei < evt_cnt; ++ei) {
                    const uint8_t* ev = evts + static_cast<size_t>(ei) * v462::CPdxAnimEventLayout::kKnownExactSize;
                    const uint8_t trig_once = ::mts::sdk::read_field<uint8_t>(ev, v462::CPdxAnimEventLayout::kTriggerOnceOffset);
                    if (trig_once != 0u && clk_after > dur) {
                        continue; // Already fired once in earlier loop (0x010c3945)
                    }
                    const double ev_t = static_cast<double>(
                        ::mts::sdk::read_field<float>(ev, v462::CPdxAnimEventLayout::kTriggerTimeOffset));
                    const bool fires = (next_at >= prev_at)
                        ? (ev_t >= prev_at && ev_t < next_at)
                        : (ev_t >= prev_at || ev_t < next_at);
                    if (fires) {
                        g_scratch.fail_bucket = 14u;
                        return false;
                    }
                }
            }
        }
    }

    const int32_t emitter_cnt = ::mts::sdk::read_field<int32_t>(ent, v462::CPdxEntityLayout::kEmitterCountOffset);
    bool my_subtree_emit = (emitter_cnt > 0);
    if (my_subtree_emit) {
        g_scratch.subtree_has_emitters = true;
        g_scratch.direct_em_ents.push_back(ent);
        DirectEmitterPath dep{};
        dep.expected_ent = ent;
        dep.depth        = static_cast<uint8_t>(depth);
        for (uint32_t pi = 0u; pi < depth && pi < 4u; ++pi) {
            dep.path[pi] = path_stack[pi];
        }
        g_scratch.direct_em_paths.push_back(dep);
        if (is_root) {
            g_scratch.root_self_has_emitters = true;
        }
    }

    // 2. Read entity descriptor & local transform
    const void* desc = read_ptr_field(ent, v462::CPdxEntityLayout::kDescriptorOffset);
    const float desc_scale = desc
        ? ::mts::sdk::read_field<float>(desc, v462::CPdxEntityDescLayout::kDescScaleOffset)
        : 1.0f;

    float local_mat[16]{};
    read_float16_at(ent, v462::CPdxEntityLayout::kLocalMat0Offset.bytes(), local_mat);

    float pos[3]{};
    Rv2Float4 quat{};
    float uni_scale = 1.0f;
    if (!decompose_stellaris_row_mat4(local_mat, desc_scale, pos, quat, uni_scale)) {
        g_scratch.fail_bucket = 4u;
        return false;
    }

    // Compute exact child attachment matrix for all 3 Stellaris attach types (1=bone, 2=model locator, 3=desc locator)
    // Exact match to 0x01c456d0, 0x01c455f0, and 0x010c41a0..0x010c42ec!
    Rv2Float4x4 attach_m = make_identity_4x4();
    bool has_attach = false;
    if (!is_root && parent_ent != nullptr) {
        const int32_t attach_type = ::mts::sdk::read_field<int32_t>(ent, v462::CPdxEntityLayout::kAttachTypeOffset);
        const int32_t attach_idx  = ::mts::sdk::read_field<int32_t>(ent, v462::CPdxEntityLayout::kAttachIndexOffset);
        if (attach_type == 1 && attach_idx >= 0) {
            const float* bmats = nullptr;
            int32_t bcnt = 0;
            get_parent_bone_mats(parent_ent, &bmats, &bcnt);
            if (bmats != nullptr && attach_idx < bcnt) {
                attach_m   = transpose_row_mat4_to_attach(bmats + static_cast<size_t>(attach_idx) * 16u);
                has_attach = true;
            }
        } else if (attach_type == 2 && attach_idx >= 0) {
            const void* pmesh = read_ptr_field(parent_ent, v462::CPdxEntityLayout::kMeshObjOffset);
            const void* pmdl  = pmesh ? read_ptr_field(pmesh, v462::CPdxMeshObjectLayout::kModelOffset) : nullptr;
            if (pmdl != nullptr) {
                const int32_t lcnt = ::mts::sdk::read_field<int32_t>(pmdl, v462::CPdxMeshModelLayout::kModelLocatorsCountOffset);
                const auto* locs   = static_cast<const uint8_t*>(
                    read_ptr_field(pmdl, v462::CPdxMeshModelLayout::kModelLocatorsPtrOffset));
                if (locs != nullptr && attach_idx < lcnt) {
                    const uint8_t* loc = locs + static_cast<size_t>(attach_idx) * v462::CPdxLocatorEntryLayout::kKnownExactSize;
                    float loc_mat[16]{};
                    read_float16_at(loc, v462::CPdxLocatorEntryLayout::kMat0Offset.bytes(), loc_mat);
                    const int32_t bone_idx = ::mts::sdk::read_field<int32_t>(loc, v462::CPdxLocatorEntryLayout::kBoneIdxOffset);
                    const float* bmats = nullptr;
                    int32_t bcnt = 0;
                    if (bone_idx >= 0) {
                        get_parent_bone_mats(parent_ent, &bmats, &bcnt);
                    }
                    if (bone_idx >= 0 && bmats != nullptr && bone_idx < bcnt) {
                        float combined[16]{};
                        mul_row_mat4(loc_mat, bmats + static_cast<size_t>(bone_idx) * 16u, combined);
                        attach_m = transpose_row_mat4_to_attach(combined);
                    } else {
                        attach_m = transpose_row_mat4_to_attach(loc_mat);
                    }
                    has_attach = true;
                }
            }
        } else if (attach_type == 3 && attach_idx >= 0) {
            const void* pdesc = read_ptr_field(parent_ent, v462::CPdxEntityLayout::kDescriptorOffset);
            const auto* locs  = pdesc
                ? static_cast<const uint8_t*>(read_ptr_field(pdesc, v462::CPdxEntityDescLayout::kLocatorsPtrOffset))
                : nullptr;
            if (locs != nullptr) {
                const uint8_t* loc = locs + static_cast<size_t>(attach_idx) * v462::CPdxLocatorEntryLayout::kKnownExactSize;
                float loc_mat[16]{};
                read_float16_at(loc, v462::CPdxLocatorEntryLayout::kMat0Offset.bytes(), loc_mat);
                const int32_t bone_idx = ::mts::sdk::read_field<int32_t>(loc, v462::CPdxLocatorEntryLayout::kBoneIdxOffset);
                const float* bmats = nullptr;
                int32_t bcnt = 0;
                if (bone_idx >= 0) {
                    get_parent_bone_mats(parent_ent, &bmats, &bcnt);
                }
                if (bone_idx >= 0 && bmats != nullptr && bone_idx < bcnt) {
                    float combined[16]{};
                    mul_row_mat4(loc_mat, bmats + static_cast<size_t>(bone_idx) * 16u, combined);
                    attach_m = transpose_row_mat4_to_attach(combined);
                } else {
                    attach_m = transpose_row_mat4_to_attach(loc_mat);
                }
                has_attach = true;
            }
        }
    }

    // Record parent/attach info for O(1) on-demand world_mat computation (hk_GetMuzzlePos & emitter sync)
    {
        EntityParentInfo epi{};
        epi.ent        = ent;
        epi.parent_ent = parent_ent;
        epi.desc_scale = desc_scale;
        epi.has_attach = has_attach ? 1u : 0u;
        epi.is_root    = is_root ? 1u : 0u;
        if (has_attach) {
            // Convert column-major attach_m back to row-major 4x4 for Stellaris row-vector matmul
            epi.attach_row[0]  = attach_m.row[0].x; epi.attach_row[1]  = attach_m.row[1].x; epi.attach_row[2]  = attach_m.row[2].x; epi.attach_row[3]  = 0.0f;
            epi.attach_row[4]  = attach_m.row[0].y; epi.attach_row[5]  = attach_m.row[1].y; epi.attach_row[6]  = attach_m.row[2].y; epi.attach_row[7]  = 0.0f;
            epi.attach_row[8]  = attach_m.row[0].z; epi.attach_row[9]  = attach_m.row[1].z; epi.attach_row[10] = attach_m.row[2].z; epi.attach_row[11] = 0.0f;
            epi.attach_row[12] = attach_m.row[0].w; epi.attach_row[13] = attach_m.row[1].w; epi.attach_row[14] = attach_m.row[2].w; epi.attach_row[15] = 1.0f;
        }
        g_rv2.entity_parent_map.insert(epi);
    }

    // Per-entity UV scroll / mat_override overrides (matches 0x010afc49..0x010afc9c recursive inheritance!)
    Rv2Float4 ent_uv   = ship_u.uv_anim;
    Rv2Float4 ent_vars = ship_u.ship_vars;
    const void* ent_cdata = nullptr;
    if (!is_root && desc != nullptr) {
        const void* cdata = read_ptr_field(desc, v462::CPdxEntityDescLayout::kCustomDataOffset);
        if (cdata != nullptr) {
            ent_cdata = cdata;
            g_scratch.has_any_child_cdata = true;
            const float mo = ::mts::sdk::read_field<float>(cdata, v462::CPdxEntityCustomDataLayout::kMatOverrideOffset);
            if (mo >= 0.0f) {
                ent_vars.x = mo;
            }
            (void)eval_custom_data_uv_cached(ent, cdata, anim_clock, &ent_uv);
        }
    }

    const uint8_t ent_visible = ::mts::sdk::read_field<uint8_t>(ent, v462::CPdxEntityLayout::kVisibleOffset);
    const uint8_t ent_hidden  = ::mts::sdk::read_field<uint8_t>(ent, v462::CPdxEntityLayout::kHiddenFlagOffset);
    const bool draw_visible   = (ent_visible != 0u) && (ent_hidden == 0u);

    float init_prev_pos[3]{pos[0], pos[1], pos[2]};
    Rv2Float4 init_prev_quat = quat;
    if (is_root && g_rv2.has_saved_root_prev) {
        const float dx = pos[0] - g_rv2.saved_root_prev_pos[0];
        const float dy = pos[1] - g_rv2.saved_root_prev_pos[1];
        const float dz = pos[2] - g_rv2.saved_root_prev_pos[2];
        if ((dx * dx + dy * dy + dz * dz) <= 40000.0f) {
            init_prev_pos[0] = g_rv2.saved_root_prev_pos[0];
            init_prev_pos[1] = g_rv2.saved_root_prev_pos[1];
            init_prev_pos[2] = g_rv2.saved_root_prev_pos[2];
            init_prev_quat   = g_rv2.saved_root_prev_quat;
        }
    }

    // 3. Inspect CPdxMeshObject & submeshes (O(1) MeshObjBucketCache fast path + zero-copy direct staging!)
    void* mesh_obj = read_ptr_field(ent, v462::CPdxEntityLayout::kMeshObjOffset);
    const uint32_t my_node_idx = g_rv2.frame_node_cursor;
    bool emitted_any_submesh = false;
    FlatNodeTpl cur_tpl{};
    cur_tpl.ent                 = ent;
    cur_tpl.mesh_obj            = mesh_obj;
    cur_tpl.cdata               = ent_cdata;
    cur_tpl.desc_scale          = desc_scale;
    cur_tpl.eff_mat_ovr         = ent_vars.x;
    cur_tpl.local_parent_idx    = (parent_node_idx == kRv2InvalidParent) ? kRv2InvalidParent : (parent_node_idx - base_node_idx);
    cur_tpl.tpl_parent_idx      = parent_tpl_idx;
    cur_tpl.child_idx_in_parent = child_idx_in_parent;
    cur_tpl.attach_mat          = attach_m;
    cur_tpl.prev_pos[0]         = init_prev_pos[0];
    cur_tpl.prev_pos[1]         = init_prev_pos[1];
    cur_tpl.prev_pos[2]         = init_prev_pos[2];
    cur_tpl.prev_quat           = init_prev_quat;
    cur_tpl.cached_pos[0]       = pos[0];
    cur_tpl.cached_pos[1]       = pos[1];
    cur_tpl.cached_pos[2]       = pos[2];
    cur_tpl.cached_scale        = uni_scale;
    cur_tpl.cached_quat         = quat;
    std::memcpy(cur_tpl.last_lm, local_mat, sizeof(cur_tpl.last_lm));
    cur_tpl.has_last_lm         = 1u;
    cur_tpl.has_attach          = has_attach ? 1u : 0u;
    cur_tpl.is_root             = is_root ? 1u : 0u;
    cur_tpl.has_anim_check      = ent_needs_anim_check ? 1u : 0u;

    if (mesh_obj != nullptr && draw_visible) {
        const uint8_t dirty_flags = ::mts::sdk::read_field<uint8_t>(mesh_obj, v462::CPdxMeshObjectLayout::kDirtyFlagsOffset);
        const void* model = read_ptr_field(mesh_obj, v462::CPdxMeshObjectLayout::kModelOffset);
        if (model != nullptr) {
            const int32_t grp_count = ::mts::sdk::read_field<int32_t>(model, v462::CPdxMeshModelLayout::kSubmeshGroupCountOffset);
            const uint8_t obj_trans = ::mts::sdk::read_field<uint8_t>(mesh_obj, v462::CPdxMeshObjectLayout::kIsTransparentOffset);
            const uint8_t has_trans = ::mts::sdk::read_field<uint8_t>(model, v462::CPdxMeshModelLayout::kHasTransPassOffset);
            const uint8_t has_opaq  = ::mts::sdk::read_field<uint8_t>(model, v462::CPdxMeshModelLayout::kHasOpaquePassOffset);

            if (obj_trans != 0u) {
                g_scratch.fail_bucket = 23u;
                return false;
            }
            if (has_trans != 0u) {
                g_scratch.fail_bucket = 24u;
                return false;
            }

            if ((dirty_flags & 1u) != 0u && grp_count > 0 && has_opaq != 0u) {
                // Exact LOD selection matching 0x01c45122..0x01c45191
                int32_t mesh_idx = grp_count - 1;
                const int32_t lod_cnt = ::mts::sdk::read_field<int32_t>(model, v462::CPdxMeshModelLayout::kLodDistsCountOffset);
                if (lod_cnt > 0 && g_rv2.has_cam_pos) {
                    const auto* lod_dists = static_cast<const float*>(
                        read_ptr_field(model, v462::CPdxMeshModelLayout::kLodDistsPtrOffset));
                    if (lod_dists != nullptr) {
                        const float dx = root_world_pos[0] - g_rv2.last_cam_pos[0];
                        const float dy = root_world_pos[1] - g_rv2.last_cam_pos[1];
                        const float dz = root_world_pos[2] - g_rv2.last_cam_pos[2];
                        const float dist2 = dx * dx + dy * dy + dz * dz;
                        for (int32_t d = lod_cnt - 1; d >= 0; --d) {
                            if (dist2 >= lod_dists[d]) {
                                mesh_idx = d;
                                break;
                            }
                        }
                    }
                }
                const int32_t mat_grp_cnt = ::mts::sdk::read_field<int32_t>(mesh_obj, v462::CPdxMeshObjectLayout::kMatGroupCountOffset);
                if (mesh_idx < 0 || mesh_idx >= grp_count || mesh_idx >= mat_grp_cnt) {
                    mesh_idx = 0;
                }

                Rv2Float4 erosion_v{};
                read_float4_at(mesh_obj, v462::CPdxMeshObjectLayout::kObjVarsXOffset.bytes(), erosion_v);

                const MeshObjCacheSlot* cached = g_rv2.mesh_bucket_cache.lookup(
                    mesh_obj, model, mesh_idx, ship_u.light_cb1, ship_u.srv10, ship_u.srv11);
                if (cached != nullptr) {
                    if (cached->status != 1u) {
                        g_scratch.fail_bucket = cached->fail_bucket;
                        return false;
                    }
                    if (cached->sm_count > 0u) {
                        if (g_rv2.frame_node_cursor + cached->sm_count > g_rv2.cfg.max_scene_nodes) {
                            g_scratch.fail_bucket = 5u;
                            return false;
                        }
                        if (g_rv2.frame_node_cursor + cached->sm_count > g_rv2.snapshot.nodes.size()) {
                            g_rv2.snapshot.nodes.resize(g_rv2.frame_node_cursor + cached->sm_count);
                        }
                        if (has_attach) g_rv2.any_attach_used = true;
                        const uint32_t nflags = (is_root ? kRv2NodeFlagRoot : kRv2NodeFlagTurret) | kRv2NodeFlagVisible;
                        cur_tpl.sm_count = cached->sm_count;
                        for (uint8_t si = 0u; si < cached->sm_count; ++si) {
                            cur_tpl.bucket_ids[si] = cached->bucket_ids[si];
                            const uint32_t wi = g_rv2.frame_node_cursor++;
                            Rv2GpuPoseInput& pose = g_rv2.snapshot.nodes[wi];
                            pose.prev_pos_radius = {init_prev_pos[0], init_prev_pos[1], init_prev_pos[2], kConservativeShipRadius};
                            pose.curr_pos_scale  = {pos[0], pos[1], pos[2], uni_scale};
                            pose.prev_quat       = init_prev_quat;
                            pose.curr_quat       = quat;
                            pose.primary_color   = ship_u.primary_color;
                            pose.secondary_color = erosion_v;
                            pose.obj_vars        = ent_vars;
                            pose.emblem_and_uv   = ent_uv;
                            pose.parent_index    = parent_node_idx;
                            pose.bucket_id       = cached->bucket_ids[si];
                            pose.empire_id       = ship_u.empire_id;
                            pose.flags           = nflags;
                            g_rv2.attach_mats[wi] = attach_m;
                            g_rv2.attach_dirty    = true;
                        }
                        emitted_any_submesh = true;
                        if (is_root) g_scratch.root_mesh_to_suppress = mesh_obj;
                    }
                } else {
                    const auto* sm_groups  = static_cast<const uint8_t*>(read_ptr_field(model, v462::CPdxMeshModelLayout::kSubmeshGroupArrayOffset));
                    const auto* mat_groups = static_cast<const uint8_t*>(read_ptr_field(mesh_obj, v462::CPdxMeshObjectLayout::kMatGroupArrayOffset));
                    if (!sm_groups || !mat_groups) {
                        g_scratch.fail_bucket = 4u;
                        return false;
                    }
                    const size_t grp_off = static_cast<size_t>(mesh_idx) * v462::CPdxMeshGroupSliceLayout::kKnownExactSize;
                    const int32_t sm_count = ::mts::sdk::read_field<int32_t>(sm_groups + grp_off, v462::CPdxMeshGroupSliceLayout::kCountOffset);
                    const auto* sm_items   = static_cast<const uint8_t*>(read_ptr_field(sm_groups + grp_off, v462::CPdxMeshGroupSliceLayout::kItemsOffset));
                    const auto* mat_items  = static_cast<const uint8_t*>(read_ptr_field(mat_groups + grp_off, v462::CPdxMeshGroupSliceLayout::kItemsOffset));

                    auto* inst_core = mts::mesh_inst::get_live_mesh_instance_capture_core();
                    static bool s_logged_shd = false;
                    if (!inst_core || !g_rv2.live_effect_mgr || !g_rv2.live_tex_mgr) {
                        if (!s_logged_shd && g_rv2.log_fn) {
                            s_logged_shd = true;
                            g_rv2.log_fn("RV2 GPUSCENE first shd fail [no_core]: core=%p eff_mgr=%p tex_mgr=%p",
                                         inst_core, g_rv2.live_effect_mgr, g_rv2.live_tex_mgr);
                        }
                        g_scratch.fail_bucket = 3u;
                        return false;
                    }

                    MeshObjCacheSlot cslot{};
                    cslot.mesh_obj  = mesh_obj;
                    cslot.model     = model;
                    cslot.light_cb1 = ship_u.light_cb1;
                    cslot.srv10     = ship_u.srv10;
                    cslot.srv11     = ship_u.srv11;
                    cslot.mesh_idx  = mesh_idx;

                    if (sm_count > 0 && sm_items != nullptr && mat_items != nullptr) {
                        if (g_rv2.frame_node_cursor + static_cast<uint32_t>(sm_count) > g_rv2.cfg.max_scene_nodes) {
                            g_scratch.fail_bucket = 5u;
                            return false;
                        }
                        if (g_rv2.frame_node_cursor + static_cast<uint32_t>(sm_count) > g_rv2.snapshot.nodes.size()) {
                            g_rv2.snapshot.nodes.resize(g_rv2.frame_node_cursor + static_cast<uint32_t>(sm_count));
                        }
                        const uint32_t nflags = (is_root ? kRv2NodeFlagRoot : kRv2NodeFlagTurret) | kRv2NodeFlagVisible;
                        for (int32_t si = 0; si < sm_count; ++si) {
                            const uint8_t* submesh = sm_items + static_cast<size_t>(si) * v462::CPdxMeshSubmeshLayout::kKnownExactSize;
                            const uint8_t* mat     = mat_items + static_cast<size_t>(si) * v462::CPdxMeshMatEntryLayout::kKnownExactSize;
                            const uint8_t sm_flags = ::mts::sdk::read_field<uint8_t>(submesh, v462::CPdxMeshSubmeshLayout::kFlagsOffset);
                            if ((sm_flags & 2u) != 0u) {
                                cslot.status = 2u; cslot.fail_bucket = 26u;
                                g_rv2.mesh_bucket_cache.insert(cslot);
                                g_scratch.fail_bucket = 26u;
                                return false;
                            }
                            if (read_ptr_field(submesh, v462::CPdxMeshSubmeshLayout::kVb1Offset) != nullptr) {
                                cslot.status = 2u; cslot.fail_bucket = 27u;
                                g_rv2.mesh_bucket_cache.insert(cslot);
                                g_scratch.fail_bucket = 27u;
                                return false;
                            }

                            const size_t eff_slot_off = v462::CPdxMeshMatEntryLayout::kEffectIdxPass0Offset.bytes() + sizeof(int32_t);
                            int32_t eff_idx = -1;
                            std::memcpy(&eff_idx, mat + eff_slot_off, sizeof(eff_idx));
                            if (eff_idx < 0) {
                                if (!s_logged_shd && g_rv2.log_fn) {
                                    s_logged_shd = true;
                                    g_rv2.log_fn("RV2 GPUSCENE first shd fail [eff_idx<0]: eff_idx=%d si=%d", eff_idx, si);
                                }
                                cslot.status = 2u; cslot.fail_bucket = 3u;
                                g_rv2.mesh_bucket_cache.insert(cslot);
                                g_scratch.fail_bucket = 3u;
                                return false;
                            }
                            const uint8_t* effect = static_cast<const uint8_t*>(g_rv2.live_effect_mgr)
                                + v462::SGfxEffectManagerLayout::kEffectTableStartOffset.bytes()
                                + static_cast<size_t>(eff_idx) * v462::CPdxMeshEffectLayout::kKnownExactSize;

                            const int32_t has_wpo = ::mts::sdk::read_field<int32_t>(effect, v462::CPdxMeshEffectLayout::kHasWpoTexOffset);
                            const int32_t wpo_id  = ::mts::sdk::read_field<int32_t>(mat, v462::CPdxMeshMatEntryLayout::kTexWpoOffset);
                            if (has_wpo != 0 && wpo_id >= 0) {
                                if (!s_logged_shd && g_rv2.log_fn) {
                                    s_logged_shd = true;
                                    g_rv2.log_fn("RV2 GPUSCENE first shd fail [wpo]: eff_idx=%d has_wpo=%d wpo_id=%d",
                                                 eff_idx, has_wpo, wpo_id);
                                }
                                cslot.status = 2u; cslot.fail_bucket = 3u;
                                g_rv2.mesh_bucket_cache.insert(cslot);
                                g_scratch.fail_bucket = 3u;
                                return false;
                            }

                            const void* prog = read_ptr_field(effect, v462::CPdxMeshEffectLayout::kShaderProgOffset);
                            const void* bs_w = read_ptr_field(effect, v462::CPdxMeshEffectLayout::kBlendStateOffset);
                            const void* ds_w = read_ptr_field(effect, v462::CPdxMeshEffectLayout::kDepthStencilStateOffset);
                            const void* rs_w = read_ptr_field(effect, v462::CPdxMeshEffectLayout::kRasterizerStateOffset);
                            if (!prog || !bs_w || !ds_w || !rs_w) {
                                if (!s_logged_shd && g_rv2.log_fn) {
                                    s_logged_shd = true;
                                    g_rv2.log_fn("RV2 GPUSCENE first shd fail [null_state]: eff_idx=%d prog=%p bs=%p ds=%p rs=%p",
                                                 eff_idx, prog, bs_w, ds_w, rs_w);
                                }
                                g_scratch.fail_bucket = 3u;
                                return false;
                            }

                            void* orig_vs = read_ptr_field(prog, v462::SGfxShaderProgramLayout::kD3dVertexShaderOffset);
                            void* orig_ps = read_ptr_field(prog, v462::SGfxShaderProgramLayout::kD3dPixelShaderOffset);
                            void* d3d_il  = read_ptr_field(prog, v462::SGfxShaderProgramLayout::kD3dInputLayoutOffset);
                            void* d3d_bs  = read_ptr_field(bs_w, v462::SGfxStateObjectWrapperLayout::kD3dStateOffset);
                            void* d3d_ds  = read_ptr_field(ds_w, v462::SGfxStateObjectWrapperLayout::kD3dStateOffset);
                            void* d3d_rs  = read_ptr_field(rs_w, v462::SGfxStateObjectWrapperLayout::kD3dStateOffset);
                            if (!orig_vs || !orig_ps || !d3d_il) {
                                if (!s_logged_shd && g_rv2.log_fn) {
                                    s_logged_shd = true;
                                    g_rv2.log_fn("RV2 GPUSCENE first shd fail [null_vs_ps_il]: eff_idx=%d vs=%p ps=%p il=%p",
                                                 eff_idx, orig_vs, orig_ps, d3d_il);
                                }
                                g_scratch.fail_bucket = 3u;
                                return false;
                            }
                            if (!is_blend_ds_opaque_compatible(d3d_bs, d3d_ds)) {
                                cslot.status = 2u; cslot.fail_bucket = 28u;
                                g_rv2.mesh_bucket_cache.insert(cslot);
                                g_scratch.fail_bucket = 28u;
                                return false;
                            }

                            void* derived_vs = nullptr;
                            void* derived_ps = nullptr;
                            char diag[192]{};
                            if (!resolve_shader_pair_cached(
                                    inst_core, orig_vs, orig_ps, &derived_vs, &derived_ps,
                                    !s_logged_shd ? diag : nullptr, sizeof(diag))) {
                                if (!s_logged_shd && g_rv2.log_fn) {
                                    s_logged_shd = true;
                                    const auto st = inst_core->stats();
                                    g_rv2.log_fn(
                                        "RV2 GPUSCENE first shd fail [resolve]: eff_idx=%d vs=%p ps=%p cap_vs=%llu cap_ps=%llu diag=%s",
                                        eff_idx, orig_vs, orig_ps,
                                        static_cast<unsigned long long>(st.vs_captured),
                                        static_cast<unsigned long long>(st.ps_captured),
                                        diag);
                                }
                                cslot.status = 2u; cslot.fail_bucket = 3u;
                                g_rv2.mesh_bucket_cache.insert(cslot);
                                g_scratch.fail_bucket = 3u;
                                return false;
                            }

                            const void* vb0_obj = read_ptr_field(submesh, v462::CPdxMeshSubmeshLayout::kVb0Offset);
                            const void* ib_obj  = read_ptr_field(submesh, v462::CPdxMeshSubmeshLayout::kIbOffset);
                            if (!vb0_obj || !ib_obj) {
                                g_scratch.fail_bucket = 4u;
                                return false;
                            }
                            void* vb0_d3d = read_ptr_field(vb0_obj, v462::SGfxBufferCommonLayout::kD3dBufferOffset);
                            const uint32_t vb_stride = ::mts::sdk::read_field<uint32_t>(vb0_obj, v462::SGfxBufferCommonLayout::kStrideOrIndexCountOffset);
                            void* ib_d3d  = read_ptr_field(ib_obj, v462::SGfxBufferCommonLayout::kD3dBufferOffset);
                            const uint32_t ib_icount = ::mts::sdk::read_field<uint32_t>(ib_obj, v462::SGfxBufferCommonLayout::kStrideOrIndexCountOffset);
                            if (!vb0_d3d || !ib_d3d || vb_stride == 0u || ib_icount == 0u) {
                                g_scratch.fail_bucket = 4u;
                                return false;
                            }

                            const int32_t has_std = ::mts::sdk::read_field<int32_t>(effect, v462::CPdxMeshEffectLayout::kHasStdTexOffset);
                            void* const* smp_tbl  = static_cast<void* const*>(read_ptr_field(effect, v462::CPdxMeshEffectLayout::kSrvSamplerTableOffset));
                            if (has_std <= 0 || !smp_tbl) {
                                g_scratch.fail_bucket = 4u;
                                return false;
                            }

                            CrossEmpireBucketKey bkey{};
                            bkey.vb0       = vb0_d3d;
                            bkey.vb_stride = vb_stride;
                            bkey.ib        = ib_d3d;
                            bkey.idx_count = ib_icount;
                            bkey.vs        = derived_vs;
                            bkey.ps        = derived_ps;
                            bkey.il        = d3d_il;
                            bkey.rs        = d3d_rs;
                            bkey.dss       = d3d_ds;
                            bkey.bs        = d3d_bs;
                            bkey.cb1       = ship_u.light_cb1;

                            const int32_t tids[3] = {
                                ::mts::sdk::read_field<int32_t>(mat, v462::CPdxMeshMatEntryLayout::kTexDiffuseOffset),
                                ::mts::sdk::read_field<int32_t>(mat, v462::CPdxMeshMatEntryLayout::kTexNormalOffset),
                                ::mts::sdk::read_field<int32_t>(mat, v462::CPdxMeshMatEntryLayout::kTexSpecularOffset)
                            };
                            void* srvs02[3]{};
                            void* smps02[3]{};
                            for (uint32_t s = 0u; s < 3u; ++s) {
                                void* gtex = resolve_tex_fast_readonly(g_rv2.live_tex_mgr, tids[s]);
                                if (tids[s] >= 0 && !gtex) {
                                    g_scratch.fail_bucket = 4u;
                                    return false;
                                }
                                void* smp_w = smp_tbl[s];
                                uint32_t slot = s;
                                void* d3d_smp = nullptr;
                                if (smp_w != nullptr) {
                                    slot    = ::mts::sdk::read_field<uint32_t>(smp_w, v462::SGfxSamplerStateLayout::kSlotIdxOffset);
                                    d3d_smp = read_ptr_field(smp_w, v462::SGfxSamplerStateLayout::kD3dSamplerOffset);
                                }
                                if (slot >= 3u) {
                                    g_scratch.fail_bucket = 4u;
                                    return false;
                                }
                                srvs02[slot] = resolve_tex_d3d_srv(gtex);
                                smps02[slot] = d3d_smp;
                            }
                            bkey.srv0 = srvs02[0]; bkey.srv1 = srvs02[1]; bkey.srv2 = srvs02[2];
                            bkey.smp0 = smps02[0]; bkey.smp1 = smps02[1]; bkey.smp2 = smps02[2];
                            bkey.srv10 = ship_u.srv10;
                            bkey.srv11 = ship_u.srv11;
                            bkey.smp10 = resolve_effect_ps_sampler(smp_tbl, 10u);
                            bkey.smp11 = resolve_effect_ps_sampler(smp_tbl, 11u);

                            bool cap_exc = false;
                            const uint32_t bid = get_or_add_bucket(bkey, ib_icount, &cap_exc);
                            if (cap_exc || bid == 0xFFFFFFFFu) {
                                g_scratch.fail_bucket = 5u;
                                return false;
                            }
                            if (si < 8) {
                                cslot.bucket_ids[si] = static_cast<uint16_t>(bid);
                                cur_tpl.bucket_ids[si] = static_cast<uint16_t>(bid);
                            }

                            if (has_attach) g_rv2.any_attach_used = true;
                            const uint32_t wi = g_rv2.frame_node_cursor++;
                            Rv2GpuPoseInput& pose = g_rv2.snapshot.nodes[wi];
                            pose.prev_pos_radius = {init_prev_pos[0], init_prev_pos[1], init_prev_pos[2], kConservativeShipRadius};
                            pose.curr_pos_scale  = {pos[0], pos[1], pos[2], uni_scale};
                            pose.prev_quat       = init_prev_quat;
                            pose.curr_quat       = quat;
                            pose.primary_color   = ship_u.primary_color;
                            pose.secondary_color = erosion_v;
                            pose.obj_vars        = ent_vars;
                            pose.emblem_and_uv   = ent_uv;
                            pose.parent_index    = parent_node_idx;
                            pose.bucket_id       = bid;
                            pose.empire_id       = ship_u.empire_id;
                            pose.flags           = nflags;
                            g_rv2.attach_mats[wi] = attach_m;
                            g_rv2.attach_dirty    = true;
                            emitted_any_submesh = true;
                        }
                        if (sm_count <= 8) {
                            cslot.status   = 1u;
                            cslot.sm_count = static_cast<uint8_t>(sm_count);
                            cur_tpl.sm_count = static_cast<uint8_t>(sm_count);
                            g_rv2.mesh_bucket_cache.insert(cslot);
                        } else {
                            g_scratch.has_complex_flags = true;
                        }
                        if (is_root) {
                            g_scratch.root_mesh_to_suppress = mesh_obj;
                        }
                    } else {
                        cslot.status   = 1u;
                        cslot.sm_count = 0u;
                        g_rv2.mesh_bucket_cache.insert(cslot);
                    }
                }
            }
        }
    }

    // If this entity has children but emitted no drawable submesh (e.g. empty ship root frame),
    // emit a pure hierarchy transform node (visible bit = 0) so children compose against it!
    const int32_t child_cnt = ::mts::sdk::read_field<int32_t>(ent, v462::CPdxEntityLayout::kChildrenCountOffset);
    uint32_t my_tpl_idx = kRv2InvalidParent;
    if (!emitted_any_submesh && (is_root || child_cnt > 0)) {
        if (g_rv2.frame_node_cursor + 1u > g_rv2.cfg.max_scene_nodes) {
            g_scratch.fail_bucket = 5u;
            return false;
        }
        if (g_rv2.frame_node_cursor + 1u > g_rv2.snapshot.nodes.size()) {
            g_rv2.snapshot.nodes.resize(g_rv2.frame_node_cursor + 1u);
        }
        if (has_attach) g_rv2.any_attach_used = true;
        const uint32_t wi = g_rv2.frame_node_cursor++;
        Rv2GpuPoseInput& pose = g_rv2.snapshot.nodes[wi];
        pose.prev_pos_radius = {init_prev_pos[0], init_prev_pos[1], init_prev_pos[2], 0.0f};
        pose.curr_pos_scale  = {pos[0], pos[1], pos[2], uni_scale};
        pose.prev_quat       = init_prev_quat;
        pose.curr_quat       = quat;
        pose.parent_index    = parent_node_idx;
        pose.bucket_id       = 0u;
        pose.empire_id       = ship_u.empire_id;
        pose.flags           = is_root ? kRv2NodeFlagRoot : kRv2NodeFlagTurret; // NOT Visible!
        g_rv2.attach_mats[wi] = attach_m;
        g_rv2.attach_dirty    = true;
        cur_tpl.sm_count = 0u;
        my_tpl_idx = static_cast<uint32_t>(g_scratch.tpl_nodes.size());
        g_scratch.tpl_nodes.push_back(cur_tpl);
    } else if (emitted_any_submesh) {
        my_tpl_idx = static_cast<uint32_t>(g_scratch.tpl_nodes.size());
        g_scratch.tpl_nodes.push_back(cur_tpl);
    }

    const size_t ent_rec_idx = g_scratch.entities.size();
    g_scratch.entities.push_back(ent);
    g_scratch.entity_has_emitters.push_back(my_subtree_emit ? 1u : 0u);
    const int32_t my_verify_idx = static_cast<int32_t>(g_scratch.verify_nodes.size());
    g_scratch.verify_nodes.push_back({ent, parent_verify_idx, child_idx_in_parent, child_cnt});

    // 4. Recurse into rigid child entities (+0xf0/+0xfc), propagating inherited cdata mat_override/uv_anim
    if (child_cnt > 0) {
        void* const* children = static_cast<void* const*>(
            read_ptr_field(ent, v462::CPdxEntityLayout::kChildrenArrayOffset));
        if (!children) {
            g_scratch.fail_bucket = 4u;
            return false;
        }
        ShipShaderUniforms child_ship_u = ship_u;
        child_ship_u.uv_anim   = ent_uv;
        child_ship_u.ship_vars = ent_vars;
        for (int32_t ci = 0; ci < child_cnt; ++ci) {
            bool child_emit = false;
            if (depth < 4u) {
                path_stack[depth] = ci;
            }
            if (!extract_entity_recursive(
                    children[ci], ent, root_ent, base_node_idx, my_node_idx, my_tpl_idx, depth + 1u,
                    ci, my_verify_idx, path_stack,
                    child_ship_u, ship_gfx, anim_clock, false, root_world_pos, &child_emit)) {
                return false;
            }
            if (child_emit) my_subtree_emit = true;
        }
        if (my_subtree_emit) {
            g_scratch.entity_has_emitters[ent_rec_idx] = 1u;
        }
    }

    if (out_subtree_has_emitters) *out_subtree_has_emitters = my_subtree_emit;
    return true;
}

inline void make_scaled_row_mat4(const float local_m[16], float scale, float out[16]) noexcept {
    out[0]  = local_m[0] * scale; out[1]  = local_m[1] * scale; out[2]  = local_m[2] * scale; out[3]  = local_m[3];
    out[4]  = local_m[4] * scale; out[5]  = local_m[5] * scale; out[6]  = local_m[6] * scale; out[7]  = local_m[7];
    out[8]  = local_m[8] * scale; out[9]  = local_m[9] * scale; out[10] = local_m[10] * scale; out[11] = local_m[11];
    out[12] = local_m[12];        out[13] = local_m[13];        out[14] = local_m[14];         out[15] = local_m[15];
}

bool compute_entity_world_mat_on_demand(const void* ent, float out_world[16]) noexcept {
    const EntityParentInfo* chain[6]{};
    int depth = 0;
    const void* cur = ent;
    while (cur != nullptr && depth < 6) {
        const EntityParentInfo* info = g_rv2.entity_parent_map.lookup(cur);
        if (!info) return false;
        chain[depth++] = info;
        if (info->is_root != 0u || info->parent_ent == nullptr) break;
        cur = info->parent_ent;
    }
    if (depth == 0 || chain[depth - 1]->is_root == 0u) return false;

    // Start from root world matrix (row-vector convention: child_world = child_local * attach * parent_world)
    float cur_w[16]{};
    float tmp_l[16]{};
    float tmp_s[16]{};
    float tmp_m[16]{};
    read_float16_at(chain[depth - 1]->ent, v462::CPdxEntityLayout::kLocalMat0Offset.bytes(), tmp_l);
    make_scaled_row_mat4(tmp_l, chain[depth - 1]->desc_scale, cur_w);

    for (int i = depth - 2; i >= 0; --i) {
        const EntityParentInfo* node = chain[i];
        read_float16_at(node->ent, v462::CPdxEntityLayout::kLocalMat0Offset.bytes(), tmp_l);
        make_scaled_row_mat4(tmp_l, node->desc_scale, tmp_s);
        if (node->has_attach != 0u) {
            mul_row_mat4(tmp_s, node->attach_row, tmp_m);
            mul_row_mat4(tmp_m, cur_w, cur_w);
        } else {
            mul_row_mat4(tmp_s, cur_w, cur_w);
        }
    }
    std::memcpy(out_world, cur_w, 16u * sizeof(float));
    return true;
}

void __fastcall hk_SetLocalTransform(void* ent, const float* mat16) {
    void* const active_root = (t_pose_ctx.ship_root != nullptr)
        ? t_pose_ctx.ship_root
        : g_rv2.active_pose_ship_root;
    if (active_root != nullptr && ent != nullptr && mat16 != nullptr) {
        // Fast-path inside UpdatePose for cached rigid GPU-owned ship:
        // write 64B LocalMat directly and skip Pass-1/2 36K CascadeWorldMatrix + ReinsertInQuadtree!
        std::memcpy(
            static_cast<uint8_t*>(ent) + v462::CPdxEntityLayout::kLocalMat0Offset.bytes(),
            mat16, 16u * sizeof(float));
        if (ent == active_root) {
            void* mesh_obj = read_ptr_field(ent, v462::CPdxEntityLayout::kMeshObjOffset);
            const void* desc = read_ptr_field(ent, v462::CPdxEntityLayout::kDescriptorOffset);
            const float ds = desc
                ? ::mts::sdk::read_field<float>(desc, v462::CPdxEntityDescLayout::kDescScaleOffset)
                : 1.0f;
            float wm[16]{};
            make_scaled_row_mat4(mat16, ds, wm);
            if (mesh_obj != nullptr) {
                std::memcpy(
                    static_cast<uint8_t*>(mesh_obj) + v462::CPdxMeshObjectLayout::kWorldMat0Offset.bytes(),
                    wm, 16u * sizeof(float));
            }
            // ALWAYS refresh direct section children's mesh_obj->world_mat so BOTH Stage B
            // UpdateSectionTurrets (0x0152db30) AND CTrailEffect::Update (0x0151bee0 reading
            // exhaust_trail locators via 0x010caca0) read up-to-date section WorldMat!
            const int32_t ccnt = ::mts::sdk::read_field<int32_t>(
                ent, v462::CPdxEntityLayout::kChildrenCountOffset);
            void* const* carr = (ccnt > 0 && ccnt <= 32)
                ? static_cast<void* const*>(read_ptr_field(ent, v462::CPdxEntityLayout::kChildrenArrayOffset))
                : nullptr;
            if (carr != nullptr) {
                for (int32_t ci = 0; ci < ccnt; ++ci) {
                    void* sec_ent = carr[ci];
                    if (!sec_ent) continue;
                    void* sec_mesh = read_ptr_field(sec_ent, v462::CPdxEntityLayout::kMeshObjOffset);
                    if (!sec_mesh) continue;
                    float sec_wm[16]{};
                    if (compute_entity_world_mat_on_demand(sec_ent, sec_wm)) {
                        std::memcpy(
                            static_cast<uint8_t*>(sec_mesh) + v462::CPdxMeshObjectLayout::kWorldMat0Offset.bytes(),
                            sec_wm, 16u * sizeof(float));
                    }
                }
            }
        }
        if (t_pose_ctx.par_ship_idx < 0) {
            ++g_rv2.xform_skips;
        }
        return;
    }
    g_rv2.orig_set_local_xform(ent, mat16);
}

void __fastcall hk_SetVisibleRecursive(void* ent, uint8_t visible) {
    void* const active_root = (t_pose_ctx.ship_root != nullptr)
        ? t_pose_ctx.ship_root
        : g_rv2.active_pose_ship_root;
    if (active_root != nullptr &&
        ent == active_root &&
        visible == 1u &&
        ::mts::sdk::read_field<uint8_t>(ent, v462::CPdxEntityLayout::kVisibleOffset) == 1u) {
        if (t_pose_ctx.par_ship_idx < 0) {
            ++g_rv2.vis_skips;
        }
        return;
    }
    g_rv2.orig_set_visible_rec(ent, visible);
}

void __fastcall hk_BeamMgrAddBeam(void* arr_rcx, int32_t idx_edx, const void* beam72_r8) {
    if (mts::s9::s9d_try_buffer_parallel_beam(arr_rcx, idx_edx, beam72_r8)) {
        return;
    }
    g_rv2.orig_beam_mgr_add(arr_rcx, idx_edx, beam72_r8);
}

// Exact IEEE-754 instruction-level reproduction of 0x010caca0 (CPdxEntity::GetLocatorWorldMatrix)
// parameterized on an explicit base 4x4 WorldMat (`base_wm16`), calling engine 0x010d1380 for 0 ULP parity!
void eval_locator_with_base_world_mat(
    const void*    ent,
    const int32_t* loc_ref,
    const float    base_wm16[16],
    float*         out_mat16) noexcept
{
    auto mul_inplace = [](const float* lhs, float* io_rhs) noexcept {
        if (g_rv2.fn_mat4_mul_inplace != nullptr) {
            g_rv2.fn_mat4_mul_inplace(lhs, io_rhs);
        } else {
            float tmp[16]{};
            mul_row_mat4(lhs, io_rhs, tmp);
            std::memcpy(io_rhs, tmp, sizeof(tmp));
        }
    };

    std::memcpy(out_mat16, base_wm16, 16u * sizeof(float));
    const int32_t loc_idx  = loc_ref[0];
    const int32_t loc_type = loc_ref[1];
    const void* mesh_obj = read_ptr_field(ent, v462::CPdxEntityLayout::kMeshObjOffset);
    if (!mesh_obj || loc_idx < 0) return;
    const void* model = read_ptr_field(mesh_obj, v462::CPdxMeshObjectLayout::kModelOffset);

    if (loc_type == 1) {
        if (!model || ::mts::sdk::read_field<uint32_t>(model, v462::CPdxMeshModelLayout::kModelTypeOffset) != 0x180u) {
            return;
        }
        const float* bmats = nullptr;
        int32_t bcnt = 0;
        get_parent_bone_mats(ent, &bmats, &bcnt);
        if (bmats != nullptr && loc_idx < bcnt) {
            mul_inplace(bmats + static_cast<size_t>(loc_idx) * 16u, out_mat16);
        }
        return;
    }
    if (loc_type == 2) {
        if (!model || ::mts::sdk::read_field<uint32_t>(model, v462::CPdxMeshModelLayout::kModelTypeOffset) != 0x180u) {
            return;
        }
        const int32_t lcnt = ::mts::sdk::read_field<int32_t>(model, v462::CPdxMeshModelLayout::kModelLocatorsCountOffset);
        const auto* locs = static_cast<const uint8_t*>(
            read_ptr_field(model, v462::CPdxMeshModelLayout::kModelLocatorsPtrOffset));
        if (!locs || loc_idx >= lcnt) return;
        const uint8_t* loc = locs + static_cast<size_t>(loc_idx) * v462::CPdxLocatorEntryLayout::kKnownExactSize;
        const int32_t bone_idx = ::mts::sdk::read_field<int32_t>(loc, v462::CPdxLocatorEntryLayout::kBoneIdxOffset);
        alignas(16) float loc_mat[16]{};
        read_float16_at(loc, v462::CPdxLocatorEntryLayout::kMat0Offset.bytes(), loc_mat);
        const float* bmats = nullptr;
        int32_t bcnt = 0;
        if (bone_idx >= 0) get_parent_bone_mats(ent, &bmats, &bcnt);
        if (bone_idx >= 0 && bmats != nullptr && bone_idx < bcnt) {
            alignas(16) float bone_copy[16]{};
            std::memcpy(bone_copy, bmats + static_cast<size_t>(bone_idx) * 16u, sizeof(bone_copy));
            mul_inplace(loc_mat, bone_copy);
            mul_inplace(bone_copy, out_mat16);
        } else {
            mul_inplace(loc_mat, out_mat16);
        }
        return;
    }
    if (loc_type == 3) {
        const void* desc = read_ptr_field(ent, v462::CPdxEntityLayout::kDescriptorOffset);
        const auto* locs = desc
            ? static_cast<const uint8_t*>(read_ptr_field(desc, v462::CPdxEntityDescLayout::kLocatorsPtrOffset))
            : nullptr;
        if (!locs) return;
        const uint8_t* loc = locs + static_cast<size_t>(loc_idx) * v462::CPdxLocatorEntryLayout::kKnownExactSize;
        const int32_t bone_idx = ::mts::sdk::read_field<int32_t>(loc, v462::CPdxLocatorEntryLayout::kBoneIdxOffset);
        alignas(16) float loc_mat[16]{};
        read_float16_at(loc, v462::CPdxLocatorEntryLayout::kMat0Offset.bytes(), loc_mat);
        if (bone_idx >= 0 && model != nullptr &&
            ::mts::sdk::read_field<uint32_t>(model, v462::CPdxMeshModelLayout::kModelTypeOffset) == 0x180u) {
            const float* bmats = nullptr;
            int32_t bcnt = 0;
            get_parent_bone_mats(ent, &bmats, &bcnt);
            if (bmats != nullptr && bone_idx < bcnt) {
                mul_inplace(bmats + static_cast<size_t>(bone_idx) * 16u, out_mat16);
            }
        }
        mul_inplace(loc_mat, out_mat16);
    }
}

float* __fastcall hk_GetShipTargetHitPos(void* tgt_sg, float* out_pos3, const void* hit_loc) {
    if (mts::s9::s9d_try_get_old_ship_target_hit_pos(tgt_sg, out_pos3, hit_loc)) {
        return out_pos3;
    }
    return g_rv2.orig_get_ship_target_hit_pos(tgt_sg, out_pos3, hit_loc);
}

void __fastcall hk_GetLocatorWorldMat(void* ent, const int32_t* loc_ref, float* out_mat16) {
    const int32_t ord_idx = (t_pose_ctx.par_ship_idx >= 0)
        ? t_pose_ctx.par_ship_idx
        : mts::s9::s9d_current_ship_order_index();
    if (ord_idx >= 0 && ent != nullptr && loc_ref != nullptr && out_mat16 != nullptr) {
        int32_t owner_ship_idx = -1;
        uint32_t wm_idx = 0u;
        if (g_rv2.par_old_wm_map.lookup(ent, &owner_ship_idx, &wm_idx) &&
            owner_ship_idx > ord_idx &&
            wm_idx < g_rv2.par_old_wms.size()) {
            eval_locator_with_base_world_mat(ent, loc_ref, g_rv2.par_old_wms[wm_idx].m, out_mat16);
            return;
        }
    }
    g_rv2.orig_get_locator_world_mat(ent, loc_ref, out_mat16);
}

uint8_t __fastcall hk_GetMuzzlePos(void* turret_gfx, float* out_pos3, float* out_yaw) {
    if (g_rv2.active.load(std::memory_order_acquire) && g_rv2.last_sys_h >= 0 && turret_gfx != nullptr) {
        const int32_t mslot = ::mts::sdk::read_field<int32_t>(
            turret_gfx, v462::CTurretGraphicsLayout::kMuzzleSlotOffset);
        void* tent = nullptr;
        if (mslot == 0) {
            tent = read_ptr_field(turret_gfx, v462::CTurretGraphicsLayout::kMuzzleEnt0Offset);
        } else if (mslot == 1) {
            tent = read_ptr_field(turret_gfx, v462::CTurretGraphicsLayout::kMuzzleEnt1Offset);
        }
        if (tent == nullptr) {
            tent = read_ptr_field(turret_gfx, v462::CTurretGraphicsLayout::kFallbackEntOffset);
        }
        if (tent != nullptr) {
            float wm[16]{};
            if (compute_entity_world_mat_on_demand(tent, wm)) {
                void* mesh_obj = read_ptr_field(tent, v462::CPdxEntityLayout::kMeshObjOffset);
                if (mesh_obj != nullptr) {
                    std::memcpy(
                        static_cast<uint8_t*>(mesh_obj) + v462::CPdxMeshObjectLayout::kWorldMat0Offset.bytes(),
                        wm, 16u * sizeof(float));
                }
            }
        }
    }
    return g_rv2.orig_get_muzzle_pos(turret_gfx, out_pos3, out_yaw);
}

void __fastcall hk_UpdateSectionTurrets(
    void* section,
    float dt_eff,
    float hull_yaw,
    void* scene_gfx)
{
    if (t_pose_ctx.ship_root != nullptr) {
        if (dt_eff == 0.0f || t_pose_ctx.skip_turrets != 0u) {
            if (t_pose_ctx.par_ship_idx < 0) ++g_rv2.turret_skips;
            return;
        }
        g_rv2.orig_update_sec_turrets(
            section, dt_eff + t_pose_ctx.extra_turret_dt, hull_yaw, scene_gfx);
        return;
    }
    if (g_rv2.active_pose_ship_root != nullptr) {
        if (dt_eff == 0.0f || g_rv2.active_pose_skip_turrets) {
            ++g_rv2.turret_skips;
            return;
        }
        g_rv2.orig_update_sec_turrets(
            section, dt_eff + g_rv2.active_pose_extra_turret_dt, hull_yaw, scene_gfx);
        return;
    }
    g_rv2.orig_update_sec_turrets(section, dt_eff, hull_yaw, scene_gfx);
}

void advance_subtree_clocks_only(void* ent, double dt, double parent_anim_time, bool has_parent = false) noexcept {
    if (!ent) return;
    advance_entity_clock_light(ent, dt, parent_anim_time, has_parent);
    const int32_t ccnt = ::mts::sdk::read_field<int32_t>(ent, v462::CPdxEntityLayout::kChildrenCountOffset);
    if (ccnt > 0) {
        const double my_anim = ::mts::sdk::read_field<double>(ent, v462::CPdxEntityLayout::kAnimTimeOffset);
        void* const* carr = static_cast<void* const*>(
            read_ptr_field(ent, v462::CPdxEntityLayout::kChildrenArrayOffset));
        if (carr != nullptr) {
            for (int32_t i = 0; i < ccnt; ++i) {
                advance_subtree_clocks_only(carr[i], dt, my_anim, true);
            }
        }
    }
}

void sync_ship_emitters_world_mats(const ShipTopologyEntry* tpl) noexcept {
    if (!tpl || !tpl->root_ent) return;
    // Always keep root_ent->mesh_obj->WorldMat synced for UpdateAndCullQuadtree frustum sphere culling (0x010c4806)
    if (tpl->root_mesh_obj != nullptr) {
        float rlm[16]{}, rwm[16]{};
        read_float16_at(tpl->root_ent, v462::CPdxEntityLayout::kLocalMat0Offset.bytes(), rlm);
        const void* rdesc = read_ptr_field(tpl->root_ent, v462::CPdxEntityLayout::kDescriptorOffset);
        const float rds = rdesc
            ? ::mts::sdk::read_field<float>(rdesc, v462::CPdxEntityDescLayout::kDescScaleOffset)
            : 1.0f;
        make_scaled_row_mat4(rlm, rds, rwm);
        std::memcpy(
            static_cast<uint8_t*>(tpl->root_mesh_obj) + v462::CPdxMeshObjectLayout::kWorldMat0Offset.bytes(),
            rwm, 16u * sizeof(float));
    }
    for (uint8_t di = 0u; di < tpl->direct_em_cnt && di < kMaxDirectShipEmitters; ++di) {
        void* em_ent = tpl->direct_em_ents[di];
        if (!em_ent) continue;
        float em_wm[16]{};
        if (compute_entity_world_mat_on_demand(em_ent, em_wm)) {
            void* em_mesh = read_ptr_field(em_ent, v462::CPdxEntityLayout::kMeshObjOffset);
            if (em_mesh != nullptr) {
                std::memcpy(
                    static_cast<uint8_t*>(em_mesh) + v462::CPdxMeshObjectLayout::kWorldMat0Offset.bytes(),
                    em_wm, 16u * sizeof(float));
            }
            mts::s9::s9d_sync_entity_emitters_world_mat(em_ent, em_wm);
        }
    }
}

void register_ship_quadtree_ownership(
    void*              root_pdx_ent,
    ShipTopologyEntry* tpl,
    uint16_t           topo_slot) noexcept
{
    if (!root_pdx_ent || !tpl) return;
    const bool stamp_all =
        (!g_rv2.verify_force_unstamped) &&
        (tpl->all_emitters_cached != 0u) &&
        (g_rv2.entity_world != nullptr);

    if (stamp_all) {
        bool has_descendant_emitters = false;
        for (uint8_t di = 0u; di < tpl->direct_em_cnt && di < kMaxDirectShipEmitters; ++di) {
            if (tpl->direct_em_paths[di].depth >= 1u) {
                has_descendant_emitters = true;
                break;
            }
        }
        g_rv2.owned_entities.insert(
            root_pdx_ent,
            OwnedEntityFlag::kOwnedMesh | OwnedEntityFlag::kIsShipRoot |
                (tpl->subtree_has_emitters ? OwnedEntityFlag::kSubtreeHasEmitters : 0u),
            topo_slot);

        const int32_t ccnt = ::mts::sdk::read_field<int32_t>(
            root_pdx_ent, v462::CPdxEntityLayout::kChildrenCountOffset);
        void* const* carr = (ccnt > 0)
            ? static_cast<void* const*>(read_ptr_field(root_pdx_ent, v462::CPdxEntityLayout::kChildrenArrayOffset))
            : nullptr;
        if (carr != nullptr) {
            if (carr[0] != nullptr) {
                g_rv2.owned_entities.insert(
                    carr[0],
                    OwnedEntityFlag::kOwnedMesh | OwnedEntityFlag::kFirstRootChild |
                        (has_descendant_emitters ? OwnedEntityFlag::kSubtreeHasEmitters : 0u),
                    topo_slot);
            }
            for (int32_t ci = 1; ci < ccnt; ++ci) {
                if (carr[ci] != nullptr) {
                    g_rv2.owned_entities.insert(carr[ci], OwnedEntityFlag::kOwnedMesh, 0xFFFFu);
                }
            }
        }
        g_rv2.stamped_roots.push_back(root_pdx_ent);
    } else {
        const auto* towns = g_rv2.ship_topo_cache.owns_arena.data() + tpl->first_own;
        const uint32_t insert_cnt = tpl->emit_own_count;
        for (uint32_t oi = 0u; oi < insert_cnt; ++oi) {
            g_rv2.owned_entities.insert(
                towns[oi].ent,
                towns[oi].flags,
                (towns[oi].ent == root_pdx_ent) ? topo_slot : 0xFFFFu);
        }
    }

    if (tpl->root_mesh_obj != nullptr) {
        const uint8_t cur_df = ::mts::sdk::read_field<uint8_t>(
            tpl->root_mesh_obj, v462::CPdxMeshObjectLayout::kDirtyFlagsOffset);
        if ((cur_df & 1u) != 0u) {
            g_rv2.suppressed_root_meshes.push_back({tpl->root_mesh_obj, cur_df});
            write_sdk_field(
                tpl->root_mesh_obj,
                v462::CPdxMeshObjectLayout::kDirtyFlagsOffset,
                static_cast<uint8_t>(cur_df & ~1u));
        }
    }
}

// ============================================================================
// Exclusive Detours on 0x010c1b50 (UpdateRecursive) & 0x010c1210 (EnqueueVisible)
// ============================================================================
uint8_t __fastcall hk_UpdateRecursive(
    void*        world,
    void*        ent,
    double       dt,
    double       parent_anim_time,
    const float* parent_mat,
    float        parent_scale)
{
    if (g_rv2.in_emitter_sync && ent != nullptr) {
        if (::mts::sdk::read_field<int32_t>(ent, v462::CPdxEntityLayout::kEmitterCountOffset) <= 0) {
            ++g_rv2.update_rec_skips;
            return 1u;
        }
    }
    if (g_rv2.active.load(std::memory_order_acquire) && g_rv2.snapshot_ready && g_rv2.last_sys_h >= 0 && ent != nullptr) {
        const uint8_t flags = g_rv2.owned_entities.lookup(ent);
        if ((flags & OwnedEntityFlag::kOwnedMesh) != 0u) {
            if ((flags & OwnedEntityFlag::kSubtreeHasEmitters) == 0u) {
                advance_subtree_clocks_only(ent, dt, parent_anim_time);
                ++g_rv2.update_rec_skips;
                return 1u;
            }
            ++g_rv2.in_owned_ship_update_depth;
            const uint8_t res = g_rv2.orig_update_recursive(
                world, ent, dt, parent_anim_time, parent_mat, parent_scale);
            --g_rv2.in_owned_ship_update_depth;
            return res;
        }
        if (g_rv2.in_owned_ship_update_depth > 0u) {
            // Non-emitter child inside a GPU-owned ship tree (omitted from owned_entities to save 30K inserts/frame!)
            advance_subtree_clocks_only(ent, dt, parent_anim_time);
            ++g_rv2.update_rec_skips;
            return 1u;
        }
    }
    return g_rv2.orig_update_recursive(world, ent, dt, parent_anim_time, parent_mat, parent_scale);
}

void __fastcall hk_EnqueueVisibleRec(
    void*   world,
    void*   ent,
    int32_t pass_idx,
    void*   cam,
    uint8_t skip_mesh)
{
    if (g_rv2.in_emitter_sync && ent != nullptr) {
        if (::mts::sdk::read_field<int32_t>(ent, v462::CPdxEntityLayout::kEmitterCountOffset) <= 0) {
            ++g_rv2.enqueue_vis_skips;
            return;
        }
    }
    if (g_rv2.active.load(std::memory_order_acquire) && g_rv2.snapshot_ready && g_rv2.last_sys_h >= 0 && ent != nullptr) {
        uint16_t topo_slot = 0xFFFFu;
        const uint8_t flags = g_rv2.owned_entities.lookup_ex(ent, &topo_slot);
        if ((flags & OwnedEntityFlag::kOwnedMesh) != 0u) {
            ++g_rv2.enqueue_vis_skips;
            const bool is_first_child = (flags & OwnedEntityFlag::kFirstRootChild) != 0u;
            const bool is_ship_root   = (flags & OwnedEntityFlag::kIsShipRoot) != 0u;

            // Stamped ships register carr[0] with kFirstRootChild and carr[1..ccnt-1] with kOwnedMesh only!
            // NOTE: check kFirstRootChild BEFORE testing ent->hidden so hiding carr[0] never skips carr[1..]'s emitters!
            if (is_first_child || is_ship_root) {
                if ((flags & OwnedEntityFlag::kSubtreeHasEmitters) == 0u) {
                    return;
                }
                ShipTopologyEntry* tpl = (topo_slot != 0xFFFFu)
                    ? g_rv2.ship_topo_cache.slot_by_index_mut(topo_slot)
                    : (is_ship_root ? g_rv2.ship_topo_cache.lookup_mut(ent) : nullptr);
                if (tpl != nullptr &&
                    tpl->root_ent != nullptr &&
                    tpl->last_written_seq == g_rv2.frame_seq &&
                    tpl->all_emitters_cached != 0u &&
                    tpl->direct_em_cnt <= kMaxDirectShipEmitters)
                {
                    if (::mts::sdk::read_field<uint8_t>(tpl->root_ent, v462::CPdxEntityLayout::kHiddenFlagOffset) != 0u) {
                        return;
                    }
                    if (tpl->verified_em_seq != g_rv2.frame_seq) {
                        bool all_live_verified = true;
                        uint16_t mask = 0u;
                        for (uint8_t i = 0u; i < tpl->direct_em_cnt; ++i) {
                            const DirectEmitterPath& dp = tpl->direct_em_paths[i];
                            void* cur = tpl->root_ent;
                            bool path_hidden = false;
                            for (uint8_t h = 0u; h < dp.depth; ++h) {
                                if (!cur) { all_live_verified = false; break; }
                                const int32_t ccnt = ::mts::sdk::read_field<int32_t>(
                                    cur, v462::CPdxEntityLayout::kChildrenCountOffset);
                                const int32_t cidx = dp.path[h];
                                if (cidx < 0 || cidx >= ccnt) { all_live_verified = false; break; }
                                void* const* carr = static_cast<void* const*>(
                                    read_ptr_field(cur, v462::CPdxEntityLayout::kChildrenArrayOffset));
                                if (!carr || !carr[cidx]) { all_live_verified = false; break; }
                                cur = carr[cidx];
                                if (::mts::sdk::read_field<uint8_t>(cur, v462::CPdxEntityLayout::kHiddenFlagOffset) != 0u) {
                                    path_hidden = true;
                                }
                            }
                            if (!all_live_verified || cur == nullptr || cur != dp.expected_ent) {
                                all_live_verified = false;
                                break;
                            }
                            tpl->verified_ems[i] = cur;
                            if (!path_hidden) {
                                mask |= static_cast<uint16_t>(1u << i);
                            }
                        }
                        if (!all_live_verified) {
                            ++g_rv2.direct_em_mismatches;
                            void* const root_e = tpl->root_ent;
                            g_rv2.ship_topo_cache.invalidate(root_e);
                            if (is_first_child) {
                                const int32_t r_ccnt = ::mts::sdk::read_field<int32_t>(
                                    root_e, v462::CPdxEntityLayout::kChildrenCountOffset);
                                void* const* r_carr = (r_ccnt > 0)
                                    ? static_cast<void* const*>(read_ptr_field(root_e, v462::CPdxEntityLayout::kChildrenArrayOffset))
                                    : nullptr;
                                for (int32_t rci = 0; rci < r_ccnt && r_carr != nullptr; ++rci) {
                                    if (r_carr[rci]) g_rv2.orig_enqueue_visible(world, r_carr[rci], pass_idx, cam, 1u);
                                }
                            } else {
                                g_rv2.orig_enqueue_visible(world, ent, pass_idx, cam, 1u);
                            }
                            return;
                        }
                        tpl->active_em_mask  = mask;
                        tpl->verified_em_seq = g_rv2.frame_seq;
                    }
                    if (tpl->active_em_mask != 0u &&
                        world != nullptr &&
                        ::mts::sdk::read_field<uint8_t>(world, v462::CPdxEntityWorldLayout::kEmittersEnabledOffset) != 0u) {
                        struct Rv2EmitterObjVtbl {
                            void* pad[14];
                            void (__fastcall* enqueue)(void*, int32_t, void*);
                        };
                        for (uint8_t i = 0u; i < tpl->direct_em_cnt; ++i) {
                            if ((tpl->active_em_mask & static_cast<uint16_t>(1u << i)) == 0u) continue;
                            // UpdateAndCullQuadtree already enqueues depth-0 root emitters at 0x010c48f0 before calling children!
                            if (is_first_child && tpl->direct_em_paths[i].depth == 0u) continue;
                            void* em = tpl->verified_ems[i];
                            if (!em) continue;
                            const int32_t ecnt = ::mts::sdk::read_field<int32_t>(em, v462::CPdxEntityLayout::kEmitterCountOffset);
                            if (ecnt <= 0) continue;
                            void* const* earr = static_cast<void* const*>(
                                read_ptr_field(em, v462::CPdxEntityLayout::kEmittersArrayOffset));
                            if (!earr) continue;
                            for (int32_t ei = 0; ei < ecnt; ++ei) {
                                void* const* wrap = static_cast<void* const*>(earr[ei]);
                                if (!wrap) continue;
                                void* em_obj = *wrap;
                                if (!em_obj) continue;
                                const auto* vt = *reinterpret_cast<const Rv2EmitterObjVtbl* const*>(em_obj);
                                vt->enqueue(em_obj, pass_idx, nullptr);
                            }
                        }
                    }
                    return;
                }
            }

            if ((flags & OwnedEntityFlag::kSubtreeHasEmitters) == 0u ||
                ::mts::sdk::read_field<uint8_t>(ent, v462::CPdxEntityLayout::kHiddenFlagOffset) != 0u) {
                return; // Zero emitters in subtree (or carr[1..ccnt-1] of stamped ship) -> 1-ns total skip!
            }
            // Fallback for unstamped / >16 emitter entities:
            if (::mts::sdk::read_field<int32_t>(ent, v462::CPdxEntityLayout::kEmitterCountOffset) > 0) {
                g_rv2.orig_enqueue_visible(world, ent, pass_idx, cam, 1u);
                return;
            }
            const int32_t ccnt = ::mts::sdk::read_field<int32_t>(ent, v462::CPdxEntityLayout::kChildrenCountOffset);
            if (ccnt > 0) {
                void* const* carr = static_cast<void* const*>(
                    read_ptr_field(ent, v462::CPdxEntityLayout::kChildrenArrayOffset));
                if (carr != nullptr) {
                    for (int32_t i = 0; i < ccnt; ++i) {
                        void* ch = carr[i];
                        if (ch != nullptr &&
                            (g_rv2.owned_entities.lookup(ch) & OwnedEntityFlag::kSubtreeHasEmitters) != 0u) {
                            hk_EnqueueVisibleRec(world, ch, pass_idx, cam, 1u);
                        }
                    }
                }
            }
            return;
        }
    }
    g_rv2.orig_enqueue_visible(world, ent, pass_idx, cam, skip_mesh);
}

void sync_scene_graphics_cache(void* context, uint32_t topology) noexcept {
    gpu_scene::rv2_invalidate_sgfx_cache_t<v462::SGfxContextLayout>(context, topology);
}

// ============================================================================
// Post-DrawBatch Hook (called inside hk_MeshDrawBatch pass==1 && is_trans==0)
// ============================================================================
void rv2_on_post_opaque_draw_batch(
    void*   renderer,
    void*   cam,
    int32_t pass,
    uint8_t is_trans,
    void*   live_imm_ctx,
    void*   live_dev) noexcept
{
    if (pass != 1 || is_trans != 0u) return;

    // Always restore any suppressed root mesh dirty_flags first
    restore_suppressed_root_meshes();

    if (!is_rv2_scene_bridge_active()) return;

    // Capture live renderer / device pointers & camera position for next frame's extraction
    if (renderer != nullptr) {
        g_rv2.live_renderer   = renderer;
        g_rv2.live_effect_mgr = read_ptr_field(renderer, v462::SGfxMeshRendererLayout::kEffectManagerOffset);
        g_rv2.live_tex_mgr    = read_ptr_field(renderer, v462::SGfxMeshRendererLayout::kTextureManagerOffset);
    }
    if (cam != nullptr) {
        g_rv2.last_cam = cam;
        std::memcpy(
            g_rv2.last_cam_pos,
            static_cast<const uint8_t*>(cam) + v462::SCameraLayout::kCamPosXOffset.bytes(),
            sizeof(g_rv2.last_cam_pos));
        g_rv2.has_cam_pos = true;
    }

    if (live_dev == nullptr || live_imm_ctx == nullptr) return;

    // Initialize or reinitialize Rv2GpuSceneRenderer on device creation/change
    if (g_rv2.live_dev != live_dev || !g_rv2.renderer_ready) {
        g_rv2.reset_device_caches(true);
        g_rv2.live_dev = live_dev;
        ++g_rv2.device_gen;
        g_rv2.renderer.set_host_state_cache_sync(&sync_scene_graphics_cache);
        g_rv2.renderer_ready = g_rv2.renderer.initialize(
            static_cast<com::Rv2ID3D11Device*>(live_dev), g_rv2.cfg, &g_rv2.latch);
        if (g_rv2.renderer_ready) {
            notify_scene_renderer_ready(
                static_cast<com::Rv2ID3D11Device*>(live_dev), &g_rv2.renderer, g_rv2.device_gen);
        }
        if (g_rv2.log_fn) {
            g_rv2.log_fn(
                "RV2 GPUSCENE renderer init=%d dev=%p max_nodes=%u max_buckets=%u",
                g_rv2.renderer_ready ? 1 : 0,
                live_dev,
                g_rv2.cfg.max_scene_nodes,
                g_rv2.cfg.max_scene_buckets);
        }
        return; // Warmup frame: submit starts on the next frame once bucket bindings are populated
    }

    const bool is_midtick_light = is_current_frame_midtick_light();
    const bool can_submit =
        (g_rv2.last_sys_h >= 0) &&
        (g_rv2.snapshot_ready || (is_midtick_light && g_rv2.snapshot_valid_for_midtick));
    if (!can_submit || g_rv2.snapshot.nodes.empty() || g_rv2.snapshot.buckets.empty()) {
        return;
    }

    const bool reuse_gpu_buffers = is_midtick_light && !g_rv2.snapshot_ready && g_rv2.snapshot_valid_for_midtick;
    if (reuse_gpu_buffers && native_quadtree_rendered_ships()) {
        // Native draw already used the current transforms. Never superimpose
        // a second, interpolated copy, or bake an older pose on the next tick.
        g_rv2.last_rendered_alpha = 1.0f;
        return;
    }
    float render_alpha = 1.0f;
    if (is_rv2_pipeline_bridge_active() && (g_rv2.cfg.midtick_light || is_midtick_light)) {
        // Unified C0 monotonic alpha contract (aligned with v21-pipe):
        // NEVER hard-pin pos0 to alpha=1.0f when pipeline interpolation is active!
        // Both pos0 and MidTick read current_interpolation_step().alpha (monotonically
        // advancing from ~0.05..0.50 on pos0 toward 1.0 on MidTick/OuterDedup, and freezing
        // cleanly at the current alpha when paused).
        const Rv2InterpolationStep step = current_interpolation_step();
        render_alpha = rv2_pose_progress(gpu_scene::rv2_saturate(step.alpha),
            reuse_gpu_buffers && g_rv2.last_submitted_snap_seq == g_rv2.snapshot.gen.snapshot_seq,
            g_rv2.last_rendered_alpha);
        g_rv2.snapshot.clock.is_midtick      = reuse_gpu_buffers ? 1u : 0u;
        g_rv2.snapshot.clock.interp_alpha    = render_alpha;
        g_rv2.snapshot.clock.dt_real         = step.dt_real;
        // Keep clock.is_paused=0 whenever a mid-subtick frozen alpha < 1.0f is active so
        // CS_PoseHierarchyAndCull evaluates exact frozen alpha instead of snapping to 1.0f!
        g_rv2.snapshot.clock.is_paused       = (g_rv2.frame_paused && render_alpha >= 0.9999f) ? 1u : 0u;
        g_rv2.snapshot.camera.cam_up_alpha.w = render_alpha;
        g_rv2.snapshot.camera.cam_right_dt.w = step.dt_sim;
        uint32_t cflags = g_rv2.snapshot.camera.flags & ~(kRv2CamFlagPaused | kRv2CamFlagMidTickInterp);
        cflags |= (step.camera_flags & kRv2CamFlagMidTickInterp);
        if (g_rv2.snapshot.clock.is_paused != 0u) {
            cflags |= kRv2CamFlagPaused;
        }
        g_rv2.snapshot.camera.flags = cflags;
    } else {
        render_alpha = 1.0f;
        g_rv2.snapshot.clock.is_midtick      = 0u;
        g_rv2.snapshot.clock.is_paused       = g_rv2.frame_paused ? 1u : 0u;
        g_rv2.snapshot.clock.interp_alpha    = 1.0f;
        g_rv2.snapshot.camera.cam_up_alpha.w = 1.0f;
        if (g_rv2.frame_paused) {
            g_rv2.snapshot.camera.flags |= kRv2CamFlagPaused;
        } else {
            g_rv2.snapshot.camera.flags &= ~kRv2CamFlagPaused;
        }
        g_rv2.snapshot.camera.flags &= ~kRv2CamFlagMidTickInterp;
    }

    const int64_t qpc0 = rv2_qpc_now();
    flush_dirty_light_cb1s(static_cast<com::Rv2ID3D11DeviceContext*>(live_imm_ctx));

    // Populate camera ViewProj & exact negated inward 4-plane frustum from live SCamera
    if (cam != nullptr) {
        read_float16_at(
            cam,
            v462::SCameraLayout::kViewProj0Offset.bytes(),
            &g_rv2.snapshot.camera.view_proj.row[0].x);
        // SCamera+0x1b8 holds 4 outward planes (nx*x+ny*y+nz*z+d > 0 => outside).
        // Negate & normalize to inward planes (dot(p, c4) < -r => outside) matching CS_PoseHierarchyAndCull.
        float raw_planes[16]{};
        read_float16_at(cam, v462::SCameraLayout::kFrustumPlanes0Offset.bytes(), raw_planes);
        for (int p = 0; p < 4; ++p) {
            const float nx = -raw_planes[p * 4 + 0];
            const float ny = -raw_planes[p * 4 + 1];
            const float nz = -raw_planes[p * 4 + 2];
            const float d  = -raw_planes[p * 4 + 3];
            const float l2 = nx * nx + ny * ny + nz * nz;
            if (l2 > 1e-12f) {
                const float inv = 1.0f / std::sqrt(l2);
                g_rv2.snapshot.camera.frustum_planes[p] = {nx * inv, ny * inv, nz * inv, d * inv};
            } else {
                g_rv2.snapshot.camera.frustum_planes[p] = {0.0f, 0.0f, 0.0f, 1e9f};
            }
            g_rv2.last_frustum_planes[p] = g_rv2.snapshot.camera.frustum_planes[p];
        }
        g_rv2.has_frustum_planes = true;
        g_rv2.snapshot.camera.frustum_planes[4] = {0.0f, 0.0f, 0.0f, 1e9f};
        g_rv2.snapshot.camera.frustum_planes[5] = {0.0f, 0.0f, 0.0f, 1e9f};
    }

    if (g_rv2.any_attach_used && g_rv2.frame_node_cursor > 0u) {
        if (g_rv2.attach_dirty || g_rv2.prev_attach_count != g_rv2.frame_node_cursor) {
            (void)g_rv2.renderer.set_attachment_matrices(
                g_rv2.use_compact_attach ? g_rv2.compact_attach.data() : g_rv2.attach_mats.data(),
                g_rv2.frame_node_cursor);
            g_rv2.prev_attach_count = g_rv2.frame_node_cursor;
            g_rv2.attach_dirty      = false;
        }
    } else if (g_rv2.prev_attach_count != 0u) {
        g_rv2.renderer.clear_attachment_matrices();
        g_rv2.prev_attach_count = 0u;
    }

    // Fetch live SGfxContext so Rv2GpuSceneRenderer invalidates its shadow cache after drawing
    void* sgfx_ctx = nullptr;
    if (g_rv2.exe_base != 0u) {
        auto fn_get_master = *reinterpret_cast<FnGetMasterDev const*>(g_rv2.exe_base + kRvaSlotGetMasterDev);
        auto fn_get_ctx    = *reinterpret_cast<FnGetGfxCtx const*>(g_rv2.exe_base + kRvaSlotGetGfxCtx);
        if (fn_get_master && fn_get_ctx) {
            if (void* mdev = fn_get_master()) {
                sgfx_ctx = fn_get_ctx(mdev);
            }
        }
    }

    com::Rv2ComPtr<com::Rv2ID3D11CommandList> pre_recorded_cl{};
    if (is_rv2_pipeline_bridge_active()) {
        (void)try_acquire_opaque_command_list(
            static_cast<com::Rv2ID3D11DeviceContext*>(live_imm_ctx),
            g_rv2.scene_gen,
            g_rv2.device_gen,
            g_rv2.renderer.binding_version(),
            g_rv2.frame_paused,
            pre_recorded_cl);
    }

    const auto sub = g_rv2.renderer.submit_snapshot(
        static_cast<com::Rv2ID3D11DeviceContext*>(live_imm_ctx),
        g_rv2.snapshot,
        sgfx_ctx,
        nullptr,
        nullptr,
        reuse_gpu_buffers,
        pre_recorded_cl.get());

    g_rv2.submit_qpc_sum += (rv2_qpc_now() - qpc0);
    if (sub.ok) {
        if (g_rv2.trace_poses && g_rv2.log_fn && !g_rv2.frame_paused) {
            // Sample the same root transforms the shader interpolates, independently
            // of the presentation counter. Never count an unchanged pose as motion.
            const auto& nodes = g_rv2.snapshot.nodes;
            uint64_t digest = 14695981039346656037ull;
            size_t roots = 0u;
            auto fold = [&](float prev, float curr) noexcept {
                const float p = prev + (curr - prev) * render_alpha;
                uint32_t value = 0;
                std::memcpy(&value, &p, sizeof(p));
                digest = (digest ^ value) * 1099511628211ull;
            };
            for (const auto& node : nodes) {
                if (node.parent_index != kRv2InvalidParent) continue;
                fold(node.prev_pos_radius.x, node.curr_pos_scale.x);
                fold(node.prev_pos_radius.y, node.curr_pos_scale.y);
                fold(node.prev_pos_radius.z, node.curr_pos_scale.z);
                if (++roots == 128u) break;
            }
            g_rv2.log_fn("RV2 POSE qpc=%lld seq=%llu light=%u alpha=%.6f roots=%u digest=%016llx",
                static_cast<long long>(rv2_qpc_now()), static_cast<unsigned long long>(g_rv2.snapshot.gen.snapshot_seq),
                reuse_gpu_buffers ? 1u : 0u, render_alpha, static_cast<unsigned>(roots),
                static_cast<unsigned long long>(digest));
        }
        g_rv2.last_submit_was_light   = reuse_gpu_buffers;
        g_rv2.last_rendered_alpha     = render_alpha;
        g_rv2.last_submitted_snap_seq = g_rv2.snapshot.gen.snapshot_seq;
        g_rv2.has_submitted_in_scene  = true;
        ++g_rv2.frames_submitted;
        if (g_rv2.log_fn && (g_rv2.frames_submitted == 1u || (g_rv2.frames_submitted % 120u) == 0u)) {
            const double freq_ms = static_cast<double>(rv2_qpc_freq()) / 1000.0;
            g_rv2.log_fn(
                "RV2 GPUSCENE frame=%llu nodes=%u buckets=%u draws=%u ships_ok=%llu ships_fb=%llu "
                "(wu=%llu clk=%llu exp=%llu c108=%llu anm=%llu aty=%llu lbn=%llu otr=%llu mtr=%llu bon=%llu smf=%llu vb1=%llu bsd=%llu shd=%llu mtx=%llu cap=%llu) "
                "stamped=%llu rec_sk=%llu enq_sk=%llu ext_avg=%.2fms sub_avg=%.2fms",
                static_cast<unsigned long long>(g_rv2.frames_submitted),
                sub.total_nodes,
                sub.active_buckets,
                sub.bucket_draws_emitted,
                static_cast<unsigned long long>(g_rv2.ships_owned_total),
                static_cast<unsigned long long>(g_rv2.ships_fallback_total),
                static_cast<unsigned long long>(g_rv2.fb_warmup),
                static_cast<unsigned long long>(g_rv2.fb_cloaked_or_mode),
                static_cast<unsigned long long>(g_rv2.fb_flg_exp),
                static_cast<unsigned long long>(g_rv2.fb_flg_c108),
                static_cast<unsigned long long>(g_rv2.fb_flg_anim),
                static_cast<unsigned long long>(g_rv2.fb_skn_atype),
                static_cast<unsigned long long>(g_rv2.fb_skn_locbone),
                static_cast<unsigned long long>(g_rv2.fb_skn_objtr),
                static_cast<unsigned long long>(g_rv2.fb_skn_mdltr),
                static_cast<unsigned long long>(g_rv2.fb_skn_bone),
                static_cast<unsigned long long>(g_rv2.fb_skn_smflag),
                static_cast<unsigned long long>(g_rv2.fb_skn_vb1),
                static_cast<unsigned long long>(g_rv2.fb_skn_bsds),
                static_cast<unsigned long long>(g_rv2.fb_shader_unsupported),
                static_cast<unsigned long long>(g_rv2.fb_matrix_or_tex),
                static_cast<unsigned long long>(g_rv2.fb_capacity),
                static_cast<unsigned long long>(g_rv2.roots_stamped_total),
                static_cast<unsigned long long>(g_rv2.update_rec_skips),
                static_cast<unsigned long long>(g_rv2.enqueue_vis_skips),
                (g_rv2.frames_captured > 0u && freq_ms > 0.0)
                    ? (static_cast<double>(g_rv2.extract_qpc_sum) / (freq_ms * static_cast<double>(g_rv2.frames_captured)))
                    : 0.0,
                (g_rv2.frames_submitted > 0u && freq_ms > 0.0)
                    ? (static_cast<double>(g_rv2.submit_qpc_sum) / (freq_ms * static_cast<double>(g_rv2.frames_submitted)))
                    : 0.0);
        }
    } else if (g_rv2.log_fn) {
        g_rv2.log_fn(
            "RV2 GPUSCENE submit FAILED reason=%u nodes=%u buckets=%u",
            static_cast<uint32_t>(sub.fallback_reason),
            sub.total_nodes,
            sub.active_buckets);
    }

    g_rv2.snapshot_ready = false;
}

} // namespace

// ============================================================================
// Public Bridge Entry Points
// ============================================================================
bool is_rv2_scene_bridge_active() noexcept {
    return g_rv2.active.load(std::memory_order_acquire) && fleet_scene_enabled();
}

static int32_t s_last_ship_design_idx = -1;
static void*   s_last_ship_gfx        = nullptr;
static bool    s_in_scene_switch      = false;
static int32_t s_last_synced_sys      = -2;

bool has_rv2_scene_live_state() noexcept {
    return g_rv2.in_frame ||
           g_rv2.snapshot_ready ||
           g_rv2.snapshot_valid_for_midtick ||
           g_rv2.last_sys_h >= 0 ||
           g_rv2.viewed_sys_h >= 0 ||
           !g_rv2.ship_topo_cache.nodes_arena.empty() ||
           !g_rv2.snapshot.nodes.empty();
}

void rv2_restore_for_native_draw(const void* world, int32_t sys, int32_t date) noexcept {
    // A reload can replace the graphics world even with the same
    // system handle. Never dereference meshes from the retired world.
    if (g_rv2.suppressed_root_meshes.empty() || !world || world != g_rv2.last_game_state ||
        sys < 0 || sys != g_rv2.last_sys_h || date < g_rv2.last_date_ticks ||
        !g_rv2.last_entity_world || !g_rv2.exe_base) return;
    const void* app = *reinterpret_cast<void* const*>(g_rv2.exe_base + kRvaAppGlobalPtr);
    const void* subsys = app ? read_ptr_field(app, v462::CApplicationLayout::kSubsystemsOffset) : nullptr;
    if (subsys && read_ptr_field(subsys, v462::CEngineSubsystemsLayout::kEntityWorldOffset)
                  == g_rv2.last_entity_world)
        restore_suppressed_root_meshes();
}

void rv2_on_leave_or_switch_system(int32_t new_viewed_sys) noexcept {
    if (s_in_scene_switch) return;

    // Fast 2-ns idempotent skip when already cleanly left into Galaxy Map / menu
    if (new_viewed_sys < 0 && s_last_synced_sys < 0 && s_last_synced_sys != -2 &&
        !has_rv2_scene_live_state()) {
        return;
    }

    reset_native_hull_poses_locked();
    s_in_scene_switch = true;
    const int32_t prev_sys = g_rv2.last_sys_h;
    const uint64_t next_gen = ++g_rv2.scene_gen;

    // 1. Drain TR_RENDER & invalidate pre-recorded CommandLists + all 3 fallback queues FIRST
    //    (guarantees TR_RENDER is quiescent before Rv2GpuSceneRenderer clears bucket bindings!).
    const uint64_t pipe_gen = rv2_pipeline_on_scene_switch(next_gen, new_viewed_sys);
    if (pipe_gen > g_rv2.scene_gen) {
        g_rv2.scene_gen = pipe_gen;
    }

    // 2. Immediately invalidate all rv2_scene_bridge state & raw-pointer caches.
    g_rv2.in_frame                   = false;
    g_rv2.snapshot_ready             = false;
    g_rv2.snapshot_valid_for_midtick = false;
    g_rv2.last_sys_h                 = -1;
    g_rv2.viewed_sys_h               = -1;
    g_rv2.active_pose_ship_root      = nullptr;
    g_rv2.active_pose_last_root      = nullptr;
    g_rv2.active_pose_last_tpl       = nullptr;
    g_rv2.active_pose_last_slot      = 0xFFFFu;
    g_rv2.active_pose_skip_turrets   = false;
    g_rv2.active_pose_extra_turret_dt = 0.0f;
    g_rv2.in_owned_ship_update_depth = 0u;
    g_rv2.in_emitter_sync            = false;
    g_rv2.prev_frame_seq             = 0u;
    g_rv2.last_date_ticks            = -1;
    g_rv2.last_subtick               = -1;
    g_rv2.same_sim_subtick           = false;
    g_rv2.last_rendered_alpha        = 1.0f;
    g_rv2.last_submitted_snap_seq    = 0u;
    g_rv2.has_submitted_in_scene     = false;
    g_rv2.has_saved_root_prev        = false;
    g_rv2.frame_node_cursor          = 0u;
    g_rv2.prev_attach_count          = 0u;
    g_rv2.attach_dirty               = true;
    g_rv2.any_attach_used            = false;
    g_rv2.entity_world               = nullptr;
    g_rv2.audio_mgr                  = nullptr;
    g_rv2.last_cam                   = nullptr;
    g_rv2.has_cam_pos                = false;
    g_rv2.has_frustum_planes         = false;
    g_rv2.last_game_state            = nullptr;
    g_rv2.last_ship_mgr              = nullptr;
    g_rv2.last_entity_world          = nullptr;
    s_last_ship_gfx                  = nullptr;
    s_last_ship_design_idx           = -1;

    // Do NOT dereference suppressed_root_meshes on scene leave/switch (engine may have freed them!)
    g_rv2.suppressed_root_meshes.clear();
    g_rv2.owned_entities.clear_fast();
    g_rv2.ship_topo_cache.clear_fast();
    g_rv2.entity_parent_map.clear_fast();
    g_rv2.par_old_wm_map.clear_fast();
    g_rv2.par_old_wms.clear();
    g_rv2.mesh_bucket_cache.clear_fast();
    g_rv2.ship_color_cache.clear_fast();
    g_rv2.country_color_cache.clear();
    g_rv2.cdata_uv_cache.clear();
    g_rv2.light_cb_cache.clear();
    g_rv2.stamped_roots.clear();
    g_rv2.frame_emitter_jobs.clear();
    g_rv2.frame_bucket_keys.clear();
    g_rv2.persistent_bucket_descs.clear();
    g_rv2.bucket_hash.clear_fast();
    g_rv2.snapshot.clear_payload();
    if (g_rv2.renderer_ready) {
        g_rv2.renderer.on_scene_switch(g_rv2.scene_gen, true);
    }

    // 3. Synchronously clear GPUFX emitter table & VRAM particle pool.
    rv2_fx_on_scene_switch(g_rv2.scene_gen, new_viewed_sys);

    ++g_rv2.scene_switches_total;
    s_last_synced_sys = new_viewed_sys;
    if (g_rv2.log_fn && g_rv2.scene_switches_total <= 64u) {
        g_rv2.log_fn(
            "RV2 SCENE_SWITCH #%llu gen=%llu sys=%d->%d (cleared topo/owned/parent/mesh/fb/fx/cl)",
            static_cast<unsigned long long>(g_rv2.scene_switches_total),
            static_cast<unsigned long long>(g_rv2.scene_gen),
            prev_sys,
            new_viewed_sys);
    }
    s_in_scene_switch = false;
}

void on_ship_destroyed(void* ship_gfx, void* root_pdx_ent) noexcept {
    if (!g_rv2.active.load(std::memory_order_acquire)) return;
    if (ship_gfx != nullptr && s_last_ship_gfx == ship_gfx) {
        s_last_ship_gfx        = nullptr;
        s_last_ship_design_idx = -1;
    }
    if (root_pdx_ent == nullptr) return;

    if (g_rv2.active_pose_ship_root == root_pdx_ent) {
        g_rv2.active_pose_ship_root = nullptr;
    }
    if (g_rv2.active_pose_last_root == root_pdx_ent) {
        g_rv2.active_pose_last_root = nullptr;
        g_rv2.active_pose_last_tpl  = nullptr;
        g_rv2.active_pose_last_slot = 0xFFFFu;
    }
    if (const ShipTopologyEntry* tpl = g_rv2.ship_topo_cache.lookup(root_pdx_ent)) {
        if (tpl->own_count > 0u &&
            tpl->first_own + tpl->own_count <= g_rv2.ship_topo_cache.owns_arena.size()) {
            const auto* towns = g_rv2.ship_topo_cache.owns_arena.data() + tpl->first_own;
            for (uint32_t oi = 0u; oi < tpl->own_count; ++oi) {
                g_rv2.owned_entities.erase(towns[oi].ent);
                g_rv2.entity_parent_map.erase(towns[oi].ent);
            }
        }
        if (tpl->node_count > 0u &&
            tpl->first_node + tpl->node_count <= g_rv2.ship_topo_cache.nodes_arena.size()) {
            const auto* tnodes = g_rv2.ship_topo_cache.nodes_arena.data() + tpl->first_node;
            for (uint32_t ni = 0u; ni < tpl->node_count; ++ni) {
                g_rv2.owned_entities.erase(tnodes[ni].ent);
                g_rv2.entity_parent_map.erase(tnodes[ni].ent);
                if (tnodes[ni].mesh_obj != nullptr) {
                    g_rv2.mesh_bucket_cache.erase_mesh(tnodes[ni].mesh_obj);
                }
            }
        }
        for (uint8_t di = 0u; di < tpl->direct_em_cnt && di < kMaxDirectShipEmitters; ++di) {
            g_rv2.owned_entities.erase(tpl->direct_em_ents[di]);
            g_rv2.entity_parent_map.erase(tpl->direct_em_ents[di]);
        }
        if (tpl->root_mesh_obj != nullptr) {
            g_rv2.mesh_bucket_cache.erase_mesh(tpl->root_mesh_obj);
            for (auto& s : g_rv2.suppressed_root_meshes) {
                if (s.mesh_obj == tpl->root_mesh_obj) s.mesh_obj = nullptr;
            }
        }
        g_rv2.ship_topo_cache.invalidate(root_pdx_ent);
        ++g_rv2.ships_evicted_total;
    }
    g_rv2.owned_entities.erase(root_pdx_ent);
    g_rv2.entity_parent_map.erase(root_pdx_ent);
    if (is_rv2_pipeline_bridge_active()) {
        const uint32_t handle = static_cast<uint32_t>(
            reinterpret_cast<uintptr_t>(root_pdx_ent) >> 4u);
        push_ship_lifecycle_event(false, handle, 0u, 0u);
    }
}

void on_mesh_object_destroyed(void* mesh_obj) noexcept {
    if (!mesh_obj || !g_rv2.active.load(std::memory_order_acquire)) return;
    g_rv2.mesh_bucket_cache.erase_mesh(mesh_obj);
    for (auto& s : g_rv2.suppressed_root_meshes) {
        if (s.mesh_obj == mesh_obj) {
            s.mesh_obj = nullptr;
        }
    }
}

void on_ship_mgr_begin_frame(
    void*       mgr,
    float       dt_real,
    float       dt_sim,
    const void* game_state,
    const void* idler,
    int32_t     viewed_sys_h,
    bool        game_paused) noexcept
{
    g_rv2.in_frame                    = false;
    g_rv2.snapshot_ready              = false;
    g_rv2.active_pose_ship_root       = nullptr;
    g_rv2.active_pose_last_root       = nullptr;
    g_rv2.active_pose_last_tpl        = nullptr;
    g_rv2.active_pose_last_slot       = 0xFFFFu;
    g_rv2.active_pose_skip_turrets    = false;
    g_rv2.active_pose_extra_turret_dt = 0.0f;
    g_rv2.in_owned_ship_update_depth  = 0u;
    g_rv2.in_emitter_sync             = false;

    if (!is_rv2_scene_bridge_active() || !game_state || !idler || viewed_sys_h < 0) {
        rv2_on_leave_or_switch_system(-1);
        return;
    }
    // Single-player gate & exiting gate
    const int32_t players = ::mts::sdk::read_field<int32_t>(game_state, v462::CGameStateLayout::kPlayerCountOffset);
    const uint8_t exiting = ::mts::sdk::read_field<uint8_t>(idler, v462::CInGameIdlerLayout::kExitingOffset);
    if (players > 1 || exiting != 0u) {
        rv2_on_leave_or_switch_system(-1);
        return;
    }
    // Parallel block gate (§1.2). Native ships advance on this pass. The
    // last GPU frame is no longer a valid replay or interpolation origin.
    if (*reinterpret_cast<const uint8_t*>(g_rv2.exe_base + kRvaInParallelBlockByte) != 0u) {
        const bool same_scene =
            (g_rv2.last_sys_h == viewed_sys_h &&
             mgr == g_rv2.last_ship_mgr &&
             game_state == g_rv2.last_game_state);
        if (same_scene) {
            restore_suppressed_root_meshes();
        } else {
            g_rv2.suppressed_root_meshes.clear();
        }
        if (same_scene && g_rv2.cfg.midtick_light && !g_rv2.verify_in_ref_pass) {
            start_native_hull_sampling_locked();
        } else {
            reset_native_hull_poses_locked();
        }
        if (g_rv2.snapshot_valid_for_midtick || g_rv2.has_submitted_in_scene) {
            g_rv2.snapshot_valid_for_midtick = false;
            g_rv2.has_submitted_in_scene = false;
            g_rv2.has_saved_root_prev = false;
            notify_native_ship_frame();
        }
        return;
    }

    // Read live CPdxEntityWorld* & audio_mgr before comparing against previous frame's world
    void* live_entity_world = nullptr;
    void* live_audio_mgr    = nullptr;
    uint32_t live_next_stamp = 0u;
    uint32_t live_layer_mask = 0xFFFFFFFFu;
    const void* app = *reinterpret_cast<void* const*>(g_rv2.exe_base + kRvaAppGlobalPtr);
    if (app != nullptr) {
        const void* subsys = read_ptr_field(app, v462::CApplicationLayout::kSubsystemsOffset);
        if (subsys != nullptr) {
            live_audio_mgr = read_ptr_field(subsys, v462::CEngineSubsystemsLayout::kAudioMgrOffset);
            void* w = read_ptr_field(subsys, v462::CEngineSubsystemsLayout::kEntityWorldOffset);
            if (w != nullptr) {
                live_entity_world = w;
                live_next_stamp   = ::mts::sdk::read_field<uint32_t>(w, v462::CPdxEntityWorldLayout::kFrameStampOffset) + 1u;
                live_layer_mask   = ::mts::sdk::read_field<uint32_t>(w, v462::CPdxEntityWorldLayout::kLayerMaskOffset);
            }
        }
    }

    const int32_t cur_date_ticks = ::mts::sdk::read_field<int32_t>(game_state, v462::CGameStateLayout::kDateTicksOffset);
    const int32_t cur_subtick    = ::mts::sdk::read_field<int32_t>(game_state, v462::CGameStateLayout::kSubtickOffset);

    const bool save_or_world_changed =
        (g_rv2.last_ship_mgr != nullptr && mgr != g_rv2.last_ship_mgr) ||
        (g_rv2.last_game_state != nullptr && game_state != g_rv2.last_game_state) ||
        (g_rv2.last_entity_world != nullptr && live_entity_world != g_rv2.last_entity_world) ||
        (g_rv2.last_date_ticks > 0 && cur_date_ticks > 0 && cur_date_ticks < g_rv2.last_date_ticks);

    if (viewed_sys_h != g_rv2.last_sys_h || save_or_world_changed) {
        rv2_on_leave_or_switch_system(viewed_sys_h);
        g_rv2.last_sys_h = viewed_sys_h;
    } else {
        restore_suppressed_root_meshes();
    }

    g_rv2.last_ship_mgr     = mgr;
    g_rv2.last_game_state   = game_state;
    g_rv2.last_entity_world = live_entity_world;

    g_rv2.owned_entities.clear_fast();
    g_rv2.stamped_roots.clear();
    g_rv2.frame_emitter_jobs.clear();
    g_rv2.country_color_cache.clear();
    g_rv2.frame_node_cursor = 0u;
    g_rv2.any_attach_used   = false;
    // A return to the original layout also requires upload at equal count.
    g_rv2.attach_dirty      = g_rv2.use_compact_attach;
    g_rv2.use_compact_attach = false;
    g_rv2.snapshot.buckets.clear();

    // Ensure attach_mats has max_scene_nodes capacity once; snapshot.nodes grows lazily (0 per-frame memset!)
    if (g_rv2.attach_mats.size() < g_rv2.cfg.max_scene_nodes) {
        g_rv2.attach_mats.resize(g_rv2.cfg.max_scene_nodes);
        g_rv2.attach_dirty = true;
    }
    // Seed snapshot buckets from persistent scene buckets (0 COM AddRef/Release per frame!)
    g_rv2.snapshot.buckets = g_rv2.persistent_bucket_descs;

    g_rv2.entity_world     = live_entity_world;
    g_rv2.audio_mgr        = live_audio_mgr;
    g_rv2.next_stamp       = live_next_stamp;
    g_rv2.world_layer_mask = live_layer_mask;

    g_rv2.frame_dt_real = dt_real;
    g_rv2.frame_dt_sim  = dt_sim;
    g_rv2.frame_paused  = game_paused;
    g_rv2.viewed_sys_h  = viewed_sys_h;
    ++g_rv2.frame_seq;

    if (g_rv2.cfg.midtick_light && !g_rv2.verify_in_ref_pass) {
        begin_native_hull_poses_locked(
            g_rv2.frame_seq,
            g_rv2.has_submitted_in_scene && g_rv2.last_submitted_snap_seq == g_rv2.prev_frame_seq);
    }

    g_rv2.same_sim_subtick = (g_rv2.cfg.midtick_light && !g_rv2.cfg.ship_par &&
                              g_rv2.has_submitted_in_scene && g_rv2.frames_captured > 2u &&
                              cur_date_ticks == g_rv2.last_date_ticks &&
                              cur_subtick == g_rv2.last_subtick);
    if (g_rv2.same_sim_subtick) ++g_rv2.same_subtick_frames;
    g_rv2.last_date_ticks = cur_date_ticks;
    g_rv2.last_subtick    = cur_subtick;

    g_rv2.snapshot.gen.scene_gen      = g_rv2.scene_gen;
    g_rv2.snapshot.gen.device_gen     = g_rv2.device_gen;
    g_rv2.snapshot.gen.resource_gen   = 1u;
    g_rv2.snapshot.gen.snapshot_seq   = g_rv2.frame_seq;
    g_rv2.snapshot.viewed_system_id   = viewed_sys_h;
    g_rv2.snapshot.clock.date_ticks   = cur_date_ticks;
    g_rv2.snapshot.clock.subtick      = cur_subtick;
    g_rv2.snapshot.clock.is_paused    = game_paused ? 1u : 0u;
    g_rv2.snapshot.clock.interp_alpha = 1.0f;
    g_rv2.snapshot.clock.dt_real      = dt_real;
    g_rv2.snapshot.camera.cam_up_alpha.w = 1.0f;
    g_rv2.snapshot.camera.flags       = game_paused ? kRv2CamFlagPaused : 0u;
    g_rv2.snapshot.camera.frame_seq   = static_cast<uint32_t>(g_rv2.frame_seq);

    g_rv2.frame_extract_start_qpc = rv2_qpc_now();
    g_rv2.in_frame = true;
}

inline bool verify_tpl_subtree_intact(const ShipTopologyEntry* tpl) noexcept {
    if (!tpl) return false;
    const auto size = g_rv2.ship_topo_cache.verify_arena.size();
    if (tpl->first_verify > size || tpl->verify_count > size - tpl->first_verify) return false;
    const PreorderEntVerify* const v = g_rv2.ship_topo_cache.verify_arena.data() + tpl->first_verify;
    for (uint32_t vi = 0u; vi < tpl->verify_count; ++vi) {
        const PreorderEntVerify& vn = v[vi];
        if (!vn.ent) return false;
        if (vi > 0u) {
            if (vn.parent_verify_idx < 0 || static_cast<uint32_t>(vn.parent_verify_idx) >= vi) return false;
            const void* const p_ent = v[vn.parent_verify_idx].ent;
            const int32_t p_ccnt    = v[vn.parent_verify_idx].expected_child_cnt;
            if (vn.child_slot_in_parent < 0 || vn.child_slot_in_parent >= p_ccnt) return false;
            void* const* const p_carr = static_cast<void* const*>(
                read_ptr_field(p_ent, v462::CPdxEntityLayout::kChildrenArrayOffset));
            if (!p_carr || p_carr[vn.child_slot_in_parent] != vn.ent) return false;
            if (::mts::sdk::read_field<uint8_t>(vn.ent, v462::CPdxEntityLayout::kExpiringOffset) != 0u) return false;
        }
        if (::mts::sdk::read_field<int32_t>(vn.ent, v462::CPdxEntityLayout::kChildrenCountOffset) != vn.expected_child_cnt ||
            ::mts::sdk::read_field<int32_t>(vn.ent, v462::CPdxEntityLayout::kChildren108CountOffset) != 0) {
            return false;
        }
    }
    return true;
}

bool try_skip_ensure_entities(
    void*   ship_gfx,
    void*   ship,
    void*   hull_ent,
    int32_t design_idx,
    float   dt_eff,
    bool*   out_skip_pose) noexcept
{
    if (out_skip_pose) *out_skip_pose = false;
    (void)dt_eff;
    s_last_ship_gfx        = ship_gfx;
    s_last_ship_design_idx = design_idx;
    if (!g_rv2.in_frame || !g_rv2.renderer_ready || !ship_gfx || !ship || !hull_ent) return false;
    const ShipTopologyEntry* tpl = g_rv2.ship_topo_cache.lookup(hull_ent);
    if (!tpl || tpl->ship_gfx != ship_gfx || tpl->ship != ship ||
        tpl->design_idx != design_idx || tpl->has_complex_flags != 0u) {
        return false;
    }
    const int32_t ccnt = ::mts::sdk::read_field<int32_t>(hull_ent, v462::CPdxEntityLayout::kChildrenCountOffset);
    if (ccnt != tpl->root_child_cnt ||
        ::mts::sdk::read_field<uint8_t>(hull_ent, v462::CPdxEntityLayout::kExpiringOffset) != 0u ||
        !verify_tpl_subtree_intact(tpl)) {
        g_rv2.ship_topo_cache.invalidate(hull_ent);
        return false;
    }
    // Preserve exact EnsureEntities (0x010b0c78) side effect: byte [hull_ent + 0x15b] = 0
    write_sdk_field(hull_ent, v462::CPdxEntityLayout::kInheritAnimTimeOffset, static_cast<uint8_t>(0u));
    if (out_skip_pose && g_rv2.same_sim_subtick &&
        rv2_has_pose_history(g_rv2.has_submitted_in_scene, g_rv2.last_submitted_snap_seq,
                             tpl->last_written_seq)) {
        *out_skip_pose = true;
    }
    ++g_rv2.ensure_skips;
    return true;
}

// When recovering onto GPU capture after a guarded native frame in the same
// continuous system (`!rv2_has_pose_history(...)` while `frames_captured > 1u &&
// tpl->last_written_seq > 0u`), sample each intact entity's pre-`UpdatePose`
// `LocalMat` (the exact pose just displayed natively on screen!) so `cutover`
// smoothly interpolates `[P_native, P_new]` instead of snapping `prev = curr`
// and freezing the entire 5,961-ship GPU fleet for 500 ms.
static void maybe_seed_tpl_from_native_live_pose(ShipTopologyEntry* tpl) noexcept {
    if (!tpl || tpl->seeded_from_native_seq == g_rv2.frame_seq) return;
    if (rv2_has_pose_history(
            g_rv2.has_submitted_in_scene,
            g_rv2.last_submitted_snap_seq,
            tpl->last_written_seq)) {
        return;
    }
    if (g_rv2.frames_captured <= 1u || tpl->last_written_seq == 0u) {
        return;
    }
    if (tpl->node_count == 0u ||
        tpl->first_node + tpl->node_count > g_rv2.ship_topo_cache.nodes_arena.size()) {
        return;
    }
    auto* const tnodes = g_rv2.ship_topo_cache.nodes_arena.data() + tpl->first_node;
    struct SeededNodePose {
        float     lm[16]{};
        float     pos[3]{};
        Rv2Float4 quat{};
        float     scale = 1.0f;
    };
    static constexpr uint32_t kMaxInlineSeedNodes = 64u;
    SeededNodePose staged[kMaxInlineSeedNodes]{};
    const bool use_inline = (tpl->node_count <= kMaxInlineSeedNodes);

    for (uint32_t ti = 0u; ti < tpl->node_count; ++ti) {
        const FlatNodeTpl& tn = tnodes[ti];
        if (!tn.ent) return;
        SeededNodePose tmp{};
        read_float16_at(tn.ent, v462::CPdxEntityLayout::kLocalMat0Offset.bytes(), tmp.lm);
        if (!decompose_stellaris_row_mat4(tmp.lm, tn.desc_scale, tmp.pos, tmp.quat, tmp.scale)) {
            return;
        }
        if (use_inline) {
            staged[ti] = tmp;
        }
    }

    for (uint32_t ti = 0u; ti < tpl->node_count; ++ti) {
        FlatNodeTpl& tn = tnodes[ti];
        SeededNodePose cur{};
        if (use_inline) {
            cur = staged[ti];
        } else {
            read_float16_at(tn.ent, v462::CPdxEntityLayout::kLocalMat0Offset.bytes(), cur.lm);
            if (!decompose_stellaris_row_mat4(cur.lm, tn.desc_scale, cur.pos, cur.quat, cur.scale)) {
                return;
            }
        }
        tn.prev_pos[0]   = cur.pos[0];
        tn.prev_pos[1]   = cur.pos[1];
        tn.prev_pos[2]   = cur.pos[2];
        tn.cached_pos[0] = cur.pos[0];
        tn.cached_pos[1] = cur.pos[1];
        tn.cached_pos[2] = cur.pos[2];
        tn.prev_quat     = cur.quat;
        tn.cached_quat   = cur.quat;
        tn.cached_scale  = cur.scale;
        std::memcpy(tn.last_lm, cur.lm, sizeof(cur.lm));
        tn.has_last_lm   = 1u;
    }
    tpl->accum_turret_dt        = 0.0f;
    tpl->seeded_from_native_seq = g_rv2.frame_seq;
}

void on_pose_scope(void* root_pdx_ent) noexcept {
    if (root_pdx_ent != nullptr) {
        g_rv2.pose_scope_qpc0             = rv2_qpc_now();
        g_rv2.active_pose_extra_turret_dt = 0.0f;
        g_rv2.active_pose_skip_turrets    = g_rv2.same_sim_subtick;

        uint16_t slot = 0xFFFFu;
        ShipTopologyEntry* tpl = g_rv2.ship_topo_cache.lookup_mut_slot(root_pdx_ent, &slot);
        g_rv2.active_pose_last_root = root_pdx_ent;
        g_rv2.active_pose_last_tpl  = tpl;
        g_rv2.active_pose_last_slot = slot;

        if (tpl != nullptr && verify_tpl_subtree_intact(tpl)) {
            maybe_seed_tpl_from_native_live_pose(tpl);
        }

        // Distance / off-screen dt-conserving turret animation stagger (100% pure visual state):
        //   - Close-up on-screen (dist <= 650): update every pos0 frame (100% rate).
        //   - Mid-range on-screen (650 < dist <= 1600): 2x stagger with conserved dt_sim.
        //   - Zoomed-out (dist > 1600, e.g. zoom=3 dist=2250 where turrets < 0.4px) or off-screen:
        //     4x stagger with conserved dt_sim + smooth GPU C0 slerp interpolation!
        if (!g_rv2.cfg.ship_par && g_rv2.cfg.midtick_light &&
            !g_rv2.same_sim_subtick && tpl != nullptr && tpl->node_count > 0u &&
            tpl->first_node < g_rv2.ship_topo_cache.nodes_arena.size() &&
            g_rv2.has_cam_pos && !g_rv2.frame_paused)
        {
            const FlatNodeTpl& rn = g_rv2.ship_topo_cache.nodes_arena[tpl->first_node];
            const float rx = rn.cached_pos[0];
            const float ry = rn.cached_pos[1];
            const float rz = rn.cached_pos[2];
            const float dx = rx - g_rv2.last_cam_pos[0];
            const float dy = ry - g_rv2.last_cam_pos[1];
            const float dz = rz - g_rv2.last_cam_pos[2];
            const float dist2 = dx * dx + dy * dy + dz * dz;

            bool off_screen = false;
            if (g_rv2.has_frustum_planes) {
                for (int p = 0; p < 4; ++p) {
                    const Rv2Float4& pl = g_rv2.last_frustum_planes[p];
                    if ((rx * pl.x + ry * pl.y + rz * pl.z + pl.w) < -80.0f) {
                        off_screen = true;
                        break;
                    }
                }
            }

            uint32_t period_mask = 0u;
            if (off_screen || dist2 > (1600.0f * 1600.0f)) {
                period_mask = 3u; // 4x stagger
            } else if (dist2 > (650.0f * 650.0f)) {
                period_mask = 1u; // 2x stagger
            }

            if (period_mask != 0u &&
                ((static_cast<uint32_t>(slot) + static_cast<uint32_t>(g_rv2.frames_captured)) & period_mask) != 0u)
            {
                g_rv2.active_pose_skip_turrets = true;
                tpl->accum_turret_dt += g_rv2.frame_dt_sim;
            } else {
                g_rv2.active_pose_extra_turret_dt = tpl->accum_turret_dt;
                tpl->accum_turret_dt              = 0.0f;
            }
        }
    } else if (g_rv2.active_pose_ship_root != nullptr) {
        g_rv2.pose_qpc_sum += (rv2_qpc_now() - g_rv2.pose_scope_qpc0);
    }
    g_rv2.active_pose_ship_root = root_pdx_ent;
    t_pose_ctx.ship_root        = root_pdx_ent;
    t_pose_ctx.par_ship_idx     = -1;
    t_pose_ctx.stage            = 0u;
    t_pose_ctx.skip_turrets     = g_rv2.active_pose_skip_turrets ? 1u : 0u;
    t_pose_ctx.extra_turret_dt  = g_rv2.active_pose_extra_turret_dt;
}

static void*    s_last_cutover_root_ent  = nullptr;
static uint16_t s_last_cutover_topo_slot = 0xFFFFu;

// Called by the serial cutover path only. A transparent model may reject GPU
// extraction after the first section. Register all its rigid meshes (`kChildrenArrayOffset`
// only, ignoring transient `+0x108` hit/muzzle attachments) or none, so turrets and
// hulls receive one common translation without changing animation.
static bool gather_native_meshes(void* ent, uintptr_t* meshes, uint32_t& used,
                                 uint32_t& remaining, uint32_t depth) noexcept {
    if (!ent || !remaining || depth > kMaxOwnedTreeDepth) return false;
    --remaining;
    using E = v462::CPdxEntityLayout;
    if (::mts::sdk::read_field<uint8_t>(ent, E::kExpiringOffset) != 0u) return false;
    if (auto* obj = read_ptr_field(ent, E::kMeshObjOffset))
        meshes[used++] = reinterpret_cast<uintptr_t>(obj);
    const int32_t count = ::mts::sdk::read_field<int32_t>(ent, E::kChildrenCountOffset);
    if (!count) return true;
    if (count < 0 || static_cast<uint32_t>(count) > remaining) return false;
    auto* children = static_cast<void* const*>(read_ptr_field(ent, E::kChildrenArrayOffset));
    if (!children) return false;
    for (int32_t i = 0; i < count; ++i)
        if (!gather_native_meshes(children[i], meshes, used, remaining, depth + 1u)) return false;
    return true;
}

static void track_native_ship(void* ship, void* root) noexcept {
    uintptr_t meshes[256];
    uint32_t used = 0, remaining = 256;
    if (!gather_native_meshes(root, meshes, used, remaining, 0) || !used) return;
    float mat[16]{};
    read_float16_at(root, v462::CPdxEntityLayout::kLocalMat0Offset.bytes(), mat);
    const auto id = ::mts::sdk::read_field<uint32_t>(ship, v462::CShipLayout::kHandleOffset);
    track_native_hull_pose_locked(id, reinterpret_cast<uintptr_t>(root), mat + 12, meshes, used);
}

bool try_ship_gpu_cutover(
    void* ship_gfx,
    void* ship,
    void* fleet,
    void* root_pdx_ent,
    float dt_eff,
    float dt_real,
    bool  is_death_fading) noexcept
{
    // The manager has already computed this ship's local matrix on the main
    // thread. Copy translation only. Never walk the tree or extract GPU state
    // while the engine is inside a parallel block.
    if (!g_rv2.in_frame && is_native_hull_sampling() && root_pdx_ent && ship &&
        ship_gfx && !is_death_fading &&
        ::mts::sdk::read_field<int32_t>(ship_gfx, v462::CShipGraphicsLayout::kStateModeOffset) == 0 &&
        ::mts::sdk::read_field<int64_t>(ship, v462::CShipLayout::kCloakFpOffset) <= 0) {
        float mat[16]{};
        read_float16_at(root_pdx_ent, v462::CPdxEntityLayout::kLocalMat0Offset.bytes(), mat);
        sample_native_hull_pose_locked(
            ::mts::sdk::read_field<uint32_t>(ship, v462::CShipLayout::kHandleOffset),
            reinterpret_cast<uintptr_t>(root_pdx_ent),
            mat + 12);
    }
    if (!g_rv2.in_frame || !ship_gfx || !ship || !root_pdx_ent) return false;
    (void)dt_eff;

    if (!g_rv2.renderer_ready || !g_rv2.live_dev || !g_rv2.live_effect_mgr || !g_rv2.live_tex_mgr) {
        ++g_rv2.ships_fallback_total;
        ++g_rv2.fb_warmup;
        return false;
    }

    // Conservatively keep cloaked ships (state_mode==1) and override ships on vanilla path
    const int32_t state_mode = ::mts::sdk::read_field<int32_t>(ship_gfx, v462::CShipGraphicsLayout::kStateModeOffset);
    const int64_t cloak_fp   = ::mts::sdk::read_field<int64_t>(ship, v462::CShipLayout::kCloakFpOffset);
    if (state_mode != 0 || cloak_fp > 0) {
        ++g_rv2.ships_fallback_total;
        ++g_rv2.fb_cloaked_or_mode;
        return false;
    }

    const int64_t cut_qpc0 = rv2_qpc_now();

    // 1. Compute / cache per-ship shader uniforms (replacing 0x010afb60 ApplyShader!)
    ShipShaderUniforms ship_u{};
    const float anim_clock = ::mts::sdk::read_field<float>(ship_gfx, v462::CShipGraphicsLayout::kAnimClockOffset);

    // 1a. UV animation float4 (+0x23c..+0x24b) — O(1) cached evaluation (0 std::string heap allocs!)
    const void* root_desc  = read_ptr_field(root_pdx_ent, v462::CPdxEntityLayout::kDescriptorOffset);
    void* root_cdata       = root_desc ? read_ptr_field(root_desc, v462::CPdxEntityDescLayout::kCustomDataOffset) : nullptr;
    ship_u.uv_anim = {0.0f, 1.0f, 0.0f, 1.0f};
    if (root_cdata != nullptr) {
        read_float4_at(ship_gfx, v462::CShipGraphicsLayout::kUvAnim0Offset.bytes(), ship_u.uv_anim);
        (void)eval_custom_data_uv_cached(root_pdx_ent, root_cdata, anim_clock, &ship_u.uv_anim);
    }

    // 1b. Material override (+0x25c), cloak (+0x260), dissolve/dmg (+0x264), w (+0x268)
    float mat_ovr = ::mts::sdk::read_field<float>(ship_gfx, v462::CShipGraphicsLayout::kMatOverrideOffset);
    if (root_cdata != nullptr) {
        const float mo = ::mts::sdk::read_field<float>(root_cdata, v462::CPdxEntityCustomDataLayout::kMatOverrideOffset);
        if (mo >= 0.0f) mat_ovr = mo;
    }
    const float cloak_ratio = static_cast<float>(cloak_fp) / 100000.0f;
    const float dissolve    = ::mts::sdk::read_field<float>(ship_gfx, v462::CShipGraphicsLayout::kDissolveRatioOffset);
    ship_u.ship_vars = {mat_ovr, cloak_ratio, dissolve, 0.0f};

    // 1c. Shared SShipLightData CB1 (88B cached per ship/design & dynamically content-checked per frame!)
    const uint32_t country_h = fleet
        ? ::mts::sdk::read_field<uint32_t>(fleet, v462::CFleetLayout::kCountryHandleOffset)
        : 0xFFFFFFFFu;
    const int32_t cur_design_idx = (s_last_ship_gfx == ship_gfx) ? s_last_ship_design_idx : -1;
    ship_u.empire_id = country_h & 0xFFFFu;

    void* col_src = nullptr;
    if (!g_rv2.ship_color_cache.lookup(ship, country_h, cur_design_idx, &col_src, &ship_u.light_cb1)) {
        col_src = g_rv2.fn_get_color_src ? g_rv2.fn_get_color_src(ship) : nullptr;
        ship_u.light_cb1 = get_or_create_light_cb1(col_src);
        if (ship_u.light_cb1 != nullptr) {
            g_rv2.ship_color_cache.insert(ship, country_h, cur_design_idx, col_src, ship_u.light_cb1);
        }
    } else if (col_src != nullptr) {
        // Ensure 88B SShipLightData at col_src+0x2bc is content-checked once per frame_seq
        ship_u.light_cb1 = get_or_create_light_cb1(col_src);
    }
    if (!ship_u.light_cb1) {
        ++g_rv2.ships_fallback_total;
        ++g_rv2.fb_matrix_or_tex;
        g_rv2.cutover_self_qpc_sum += (rv2_qpc_now() - cut_qpc0);
        return false;
    }

    // 1d. Per-country PrimaryColor (+0x24c..+0x25b, incl. gamma 2.2 & .w emissive flag!):
    //   - On cache hit, MUST write 16B back to ship_gfx+0x24c so CShipGraphics never retains
    //     its constructor default `(1,1,1,0.0f)` (.w=0 disables emissive recolor on death fade!).
    //   - On death-fading / invalid-country ships (`!ship->IsValid()`), 0x010af970 early-returns
    //     without writing +0x24c, so read the ship's preserved +0x24c directly and NEVER poison
    //     `country_color_cache`!
    if (is_death_fading || country_h == 0xFFFFFFFFu) {
        read_float4_at(ship_gfx, v462::CShipGraphicsLayout::kPrimaryColor0Offset.bytes(), ship_u.primary_color);
    } else {
        bool color_hit = false;
        for (const auto& ce : g_rv2.country_color_cache) {
            if (ce.country_h == country_h && ce.col_src == col_src && ce.custom_data == root_cdata) {
                ship_u.primary_color = ce.color;
                color_hit = true;
                break;
            }
        }
        if (color_hit) {
            std::memcpy(
                static_cast<uint8_t*>(ship_gfx) + v462::CShipGraphicsLayout::kPrimaryColor0Offset.bytes(),
                &ship_u.primary_color,
                sizeof(ship_u.primary_color));
        } else {
            if (g_rv2.fn_compute_primary != nullptr) {
                g_rv2.fn_compute_primary(ship_gfx, ship, root_cdata);
            }
            read_float4_at(ship_gfx, v462::CShipGraphicsLayout::kPrimaryColor0Offset.bytes(), ship_u.primary_color);
            if (g_rv2.country_color_cache.size() < 128u) {
                g_rv2.country_color_cache.push_back({country_h, col_src, root_cdata, ship_u.primary_color});
            }
        }
    }

    // 1e. Custom SRVs t10 / t11 (matches 0x010afca9..0x010afdb0)
    if (::mts::sdk::read_field<uint8_t>(ship_gfx, v462::CShipGraphicsLayout::kHasCustomSrvsOffset) != 0u) {
        if (root_cdata != nullptr &&
            ::mts::sdk::read_field<uint64_t>(root_cdata, v462::CPdxEntityCustomDataLayout::kTexNameLenOffset) != 0u) {
            // Custom per-entity texture string lookup -> fallback to vanilla
            ++g_rv2.ships_fallback_total;
            ++g_rv2.fb_matrix_or_tex;
            g_rv2.cutover_self_qpc_sum += (rv2_qpc_now() - cut_qpc0);
            return false;
        }
        const void* tdesc = read_ptr_field(ship_gfx, v462::CShipGraphicsLayout::kTexDescPtrOffset);
        if (tdesc != nullptr) {
            const float ddur = ::mts::sdk::read_field<float>(ship_gfx, v462::CShipGraphicsLayout::kDeathDurOffset);
            const int32_t tid11 = (is_death_fading || ddur > 0.0f)
                ? ::mts::sdk::read_field<int32_t>(tdesc, v462::CShipGraphicsTexDescLayout::kTexIdxDeathOffset)
                : ::mts::sdk::read_field<int32_t>(tdesc, v462::CShipGraphicsTexDescLayout::kTexIdxNormalOffset);
            if (tid11 >= 0) {
                void* gtex = resolve_tex_fast_readonly(g_rv2.live_tex_mgr, tid11);
                if (!gtex) {
                    ++g_rv2.ships_fallback_total;
                    ++g_rv2.fb_matrix_or_tex;
                    g_rv2.cutover_self_qpc_sum += (rv2_qpc_now() - cut_qpc0);
                    return false;
                }
                ship_u.srv11 = resolve_tex_d3d_srv(gtex);
            }
        }
    }

    // 2. Fast-path: replay cached flat ShipTopology directly (0 recursion, 0 memset, true C0 dual-pose!)
    const uint32_t saved_nodes   = g_rv2.frame_node_cursor;
    const uint32_t base_node_idx = saved_nodes;

    g_rv2.has_saved_root_prev = false;
    uint16_t topo_slot = 0xFFFFu;
    ShipTopologyEntry* tpl = nullptr;
    if (g_rv2.active_pose_last_root == root_pdx_ent && g_rv2.active_pose_last_tpl != nullptr) {
        tpl       = g_rv2.active_pose_last_tpl;
        topo_slot = g_rv2.active_pose_last_slot;
    } else {
        tpl = g_rv2.ship_topo_cache.lookup_mut_slot(root_pdx_ent, &topo_slot);
    }

    // Preserve last rendered root pose across topology rebuilds (e.g. LOD switch) for C0 continuity
    const bool continuous = tpl != nullptr &&
        rv2_has_pose_history(g_rv2.has_submitted_in_scene, g_rv2.last_submitted_snap_seq,
                             tpl->last_written_seq);
    const bool seeded_native = !continuous && tpl != nullptr &&
        (tpl->seeded_from_native_seq == g_rv2.frame_seq);
    if ((continuous || seeded_native) &&
        tpl->node_count > 0u && tpl->first_node < g_rv2.ship_topo_cache.nodes_arena.size())
    {
        const FlatNodeTpl& rn = g_rv2.ship_topo_cache.nodes_arena[tpl->first_node];
        const float eff_a = seeded_native ? 1.0f : g_rv2.last_rendered_alpha;
        bake_c0_pos3(rn.prev_pos, rn.cached_pos, eff_a, g_rv2.saved_root_prev_pos);
        g_rv2.saved_root_prev_quat = bake_c0_quat(rn.prev_quat, rn.cached_quat, eff_a);
        g_rv2.has_saved_root_prev  = true;
    }

    if (tpl != nullptr &&
        tpl->has_complex_flags == 0u &&
        tpl->ship_gfx == ship_gfx &&
        tpl->ship == ship &&
        tpl->light_cb1 == ship_u.light_cb1 &&
        tpl->srv10 == ship_u.srv10 &&
        tpl->srv11 == ship_u.srv11 &&
        (cur_design_idx < 0 || tpl->design_idx == cur_design_idx) &&
        saved_nodes + tpl->total_emitted_nodes <= g_rv2.cfg.max_scene_nodes &&
        ::mts::sdk::read_field<uint8_t>(root_pdx_ent, v462::CPdxEntityLayout::kExpiringOffset) == 0u &&
        ::mts::sdk::read_field<uint8_t>(root_pdx_ent, v462::CPdxEntityLayout::kVisibleOffset) != 0u &&
        ::mts::sdk::read_field<uint8_t>(root_pdx_ent, v462::CPdxEntityLayout::kHiddenFlagOffset) == 0u &&
        ::mts::sdk::read_field<int32_t>(root_pdx_ent, v462::CPdxEntityLayout::kChildrenCountOffset) == tpl->root_child_cnt &&
        ::mts::sdk::read_field<int32_t>(root_pdx_ent, v462::CPdxEntityLayout::kChildren108CountOffset) == 0 &&
        verify_tpl_subtree_intact(tpl))
    {
        bool fast_ok = true;
        auto* tnodes = g_rv2.ship_topo_cache.nodes_arena.data() + tpl->first_node;
        const uint32_t tcnt = tpl->node_count;
        const bool same_slot_as_prev =
            (tpl->last_node_base == base_node_idx &&
             tpl->last_written_seq == g_rv2.prev_frame_seq &&
             g_rv2.prev_frame_seq != 0u);
        const bool reuse_pose_this_subtick = continuous && g_rv2.same_sim_subtick;
        const bool reset_pose = !continuous && !seeded_native;
        const float prev_bake_alpha = seeded_native ? 1.0f : g_rv2.last_rendered_alpha;

        if (saved_nodes + tpl->total_emitted_nodes > g_rv2.snapshot.nodes.size()) {
            g_rv2.snapshot.nodes.resize(saved_nodes + tpl->total_emitted_nodes);
        }
        Rv2GpuPoseInput* dst_p = g_rv2.snapshot.nodes.data() + saved_nodes;
        Rv2Float4x4*     dst_a = g_rv2.attach_mats.data() + saved_nodes;
        uint32_t written = 0u;
        for (uint32_t ti = 0u; ti < tcnt; ++ti) {
            FlatNodeTpl& tn = tnodes[ti];
            // Live parent->child pointer verification before dereferencing any cached child entity!
            if (tn.is_root == 0u) {
                if (tn.tpl_parent_idx >= ti || tn.child_idx_in_parent < 0) {
                    fast_ok = false;
                    break;
                }
                void* p_ent = tnodes[tn.tpl_parent_idx].ent;
                const int32_t p_ccnt = ::mts::sdk::read_field<int32_t>(
                    p_ent, v462::CPdxEntityLayout::kChildrenCountOffset);
                void* const* p_carr = (tn.child_idx_in_parent < p_ccnt)
                    ? static_cast<void* const*>(read_ptr_field(p_ent, v462::CPdxEntityLayout::kChildrenArrayOffset))
                    : nullptr;
                if (!p_carr || p_carr[tn.child_idx_in_parent] != tn.ent) {
                    fast_ok = false;
                    break;
                }
            }
            if (tn.has_anim_check != 0u && !g_rv2.frame_paused) {
                const void* anim = read_ptr_field(tn.ent, v462::CPdxEntityLayout::kAnimStateOffset);
                if (anim != nullptr) {
                    const float eff_wall_dt = (g_rv2.frame_dt_sim > 0.0f && g_rv2.frame_dt_sim < g_rv2.frame_dt_real)
                                                  ? g_rv2.frame_dt_sim
                                                  : g_rv2.frame_dt_real;
                    const double dt_s = static_cast<double>(eff_wall_dt);
                    const double spd  = ::mts::sdk::read_field<double>(tn.ent, v462::CPdxEntityLayout::kAnimSpeedOffset);
                    const double cur_at = ::mts::sdk::read_field<double>(tn.ent, v462::CPdxEntityLayout::kAnimTimeOffset);
                    const double dur  = static_cast<double>(
                        ::mts::sdk::read_field<float>(anim, v462::CPdxEntityAnimStateLayout::kDurationOffset));
                    const uint8_t is_loop = ::mts::sdk::read_field<uint8_t>(anim, v462::CPdxEntityAnimStateLayout::kIsLoopingOffset);
                    if (is_loop == 0u &&
                        read_ptr_field(anim, v462::CPdxEntityAnimStateLayout::kNextAnimOffset) != nullptr &&
                        (cur_at < 0.0 || (cur_at + dt_s * spd) >= dur)) {
                        fast_ok = false;
                        break;
                    }
                    const int32_t evt_cnt = ::mts::sdk::read_field<int32_t>(anim, v462::CPdxEntityAnimStateLayout::kEventCountOffset);
                    if (evt_cnt > 0 && dt_s > 0.0 && spd > 0.0) {
                        const auto* evts = static_cast<const uint8_t*>(
                            read_ptr_field(anim, v462::CPdxEntityAnimStateLayout::kEventsPtrOffset));
                        if (evts != nullptr) {
                            const double prev_at = (cur_at < 0.0) ? 0.0 : cur_at;
                            double next_at = prev_at + dt_s * spd;
                            if (is_loop != 0u && dur > 0.0) {
                                next_at = std::fmod(next_at, dur);
                                if (next_at < 0.0) next_at += dur;
                            }
                            const double clk_after = ::mts::sdk::read_field<double>(tn.ent, v462::CPdxEntityLayout::kClockTimeOffset) + dt_s * spd;
                            for (int32_t ei = 0; ei < evt_cnt; ++ei) {
                                const uint8_t* ev = evts + static_cast<size_t>(ei) * v462::CPdxAnimEventLayout::kKnownExactSize;
                                if (::mts::sdk::read_field<uint8_t>(ev, v462::CPdxAnimEventLayout::kTriggerOnceOffset) != 0u && clk_after > dur) {
                                    continue;
                                }
                                const double ev_t = static_cast<double>(
                                    ::mts::sdk::read_field<float>(ev, v462::CPdxAnimEventLayout::kTriggerTimeOffset));
                                const bool fires = (next_at >= prev_at)
                                    ? (ev_t >= prev_at && ev_t < next_at)
                                    : (ev_t >= prev_at || ev_t < next_at);
                                if (fires) {
                                    fast_ok = false;
                                    break;
                                }
                            }
                            if (!fast_ok) break;
                        }
                    }
                }
            }

            float pos[3];
            Rv2Float4 quat;
            float uni_scale;
            if (reuse_pose_this_subtick) {
                pos[0]    = tn.cached_pos[0];
                pos[1]    = tn.cached_pos[1];
                pos[2]    = tn.cached_pos[2];
                quat      = tn.cached_quat;
                uni_scale = tn.cached_scale;
            } else {
                float lm[16]{};
                read_float16_at(tn.ent, v462::CPdxEntityLayout::kLocalMat0Offset.bytes(), lm);
                if (tn.has_last_lm != 0u && std::memcmp(lm, tn.last_lm, sizeof(lm)) == 0) {
                    // 64B LocalMat unchanged (100% of rigid hull sections & un-rotated turrets!):
                    // skip matrix decomposition, bake C0 prev toward cached_pos/quat!
                    pos[0]    = tn.cached_pos[0];
                    pos[1]    = tn.cached_pos[1];
                    pos[2]    = tn.cached_pos[2];
                    quat      = tn.cached_quat;
                    uni_scale = tn.cached_scale;
                    if (reset_pose) {
                        tn.prev_pos[0] = pos[0];
                        tn.prev_pos[1] = pos[1];
                        tn.prev_pos[2] = pos[2];
                        tn.prev_quat   = quat;
                    } else {
                        float new_prev[3];
                        bake_c0_pos3(tn.prev_pos, tn.cached_pos, prev_bake_alpha, new_prev);
                        tn.prev_pos[0] = new_prev[0];
                        tn.prev_pos[1] = new_prev[1];
                        tn.prev_pos[2] = new_prev[2];
                        tn.prev_quat   = bake_c0_quat(tn.prev_quat, tn.cached_quat, prev_bake_alpha);
                    }
                } else {
                    if (!decompose_stellaris_row_mat4(lm, tn.desc_scale, pos, quat, uni_scale)) {
                        fast_ok = false;
                        break;
                    }
                    std::memcpy(tn.last_lm, lm, sizeof(lm));
                    tn.has_last_lm = 1u;

                    if (reset_pose) {
                        tn.prev_pos[0] = pos[0];
                        tn.prev_pos[1] = pos[1];
                        tn.prev_pos[2] = pos[2];
                        tn.prev_quat   = quat;
                    } else {
                        float new_prev[3];
                        bake_c0_pos3(tn.prev_pos, tn.cached_pos, prev_bake_alpha, new_prev);
                        const float jx = pos[0] - new_prev[0];
                        const float jy = pos[1] - new_prev[1];
                        const float jz = pos[2] - new_prev[2];
                        if (tn.is_root != 0u && (jx * jx + jy * jy + jz * jz) > 40000.0f) {
                            // Teleport / FTL jump > 200 units: snap prev=curr to avoid cross-system streak
                            tn.prev_pos[0] = pos[0];
                            tn.prev_pos[1] = pos[1];
                            tn.prev_pos[2] = pos[2];
                            tn.prev_quat   = quat;
                        } else {
                            tn.prev_pos[0] = new_prev[0];
                            tn.prev_pos[1] = new_prev[1];
                            tn.prev_pos[2] = new_prev[2];
                            tn.prev_quat   = bake_c0_quat(tn.prev_quat, tn.cached_quat, prev_bake_alpha);
                        }
                    }
                    tn.cached_pos[0] = pos[0];
                    tn.cached_pos[1] = pos[1];
                    tn.cached_pos[2] = pos[2];
                    tn.cached_quat   = quat;
                    tn.cached_scale  = uni_scale;
                }
            }

            const uint32_t p_idx = (tn.local_parent_idx == kRv2InvalidParent)
                ? kRv2InvalidParent
                : (base_node_idx + tn.local_parent_idx);
            if (tn.has_attach != 0u) g_rv2.any_attach_used = true;
            if (tn.sm_count > 0u) {
                Rv2Float4 erosion_v{};
                if (tn.mesh_obj != nullptr) {
                    // Always read cb1[4] Erosion ([mesh_obj + 0x48]) on live & death-fading ships!
                    read_float4_at(tn.mesh_obj, v462::CPdxMeshObjectLayout::kObjVarsXOffset.bytes(), erosion_v);
                }
                Rv2Float4 ent_uv   = ship_u.uv_anim;
                Rv2Float4 ent_vars = ship_u.ship_vars;
                if (tn.is_root == 0u && tn.tpl_parent_idx < ti) {
                    // Inherit ancestor's effective mat_override (`EmissiveRecolorCrunch`)
                    const float p_mo = tnodes[tn.tpl_parent_idx].eff_mat_ovr;
                    if (p_mo >= 0.0f) ent_vars.x = p_mo;
                }
                if (tn.cdata != nullptr) {
                    const float mo = ::mts::sdk::read_field<float>(tn.cdata, v462::CPdxEntityCustomDataLayout::kMatOverrideOffset);
                    if (mo >= 0.0f) ent_vars.x = mo;
                    (void)eval_custom_data_uv_cached(tn.ent, tn.cdata, anim_clock, &ent_uv);
                }
                tn.eff_mat_ovr = ent_vars.x;

                const uint32_t nflags = (tn.is_root ? kRv2NodeFlagRoot : kRv2NodeFlagTurret) | kRv2NodeFlagVisible;
                for (uint8_t si = 0u; si < tn.sm_count; ++si) {
                    Rv2GpuPoseInput& pose = dst_p[written];
                    pose.prev_pos_radius = {tn.prev_pos[0], tn.prev_pos[1], tn.prev_pos[2], kConservativeShipRadius};
                    pose.curr_pos_scale  = {pos[0], pos[1], pos[2], uni_scale};
                    pose.prev_quat       = tn.prev_quat;
                    pose.curr_quat       = quat;
                    pose.primary_color   = ship_u.primary_color;
                    pose.secondary_color = erosion_v;
                    pose.obj_vars        = ent_vars;
                    pose.emblem_and_uv   = ent_uv;
                    pose.parent_index    = p_idx;
                    pose.bucket_id       = tn.bucket_ids[si];
                    pose.empire_id       = ship_u.empire_id;
                    pose.flags           = nflags;
                    if (needs_attachment_write(same_slot_as_prev, dst_a[written], tn.attach_mat)) {
                        dst_a[written] = tn.attach_mat;
                        g_rv2.attach_dirty = true;
                    }
                    ++written;
                }
            } else {
                if (tn.is_root == 0u && tn.tpl_parent_idx < ti) {
                    tn.eff_mat_ovr = tnodes[tn.tpl_parent_idx].eff_mat_ovr;
                } else {
                    tn.eff_mat_ovr = ship_u.ship_vars.x;
                }
                Rv2GpuPoseInput& pose = dst_p[written];
                pose.prev_pos_radius = {tn.prev_pos[0], tn.prev_pos[1], tn.prev_pos[2], 0.0f};
                pose.curr_pos_scale  = {pos[0], pos[1], pos[2], uni_scale};
                pose.prev_quat       = tn.prev_quat;
                pose.curr_quat       = quat;
                pose.primary_color   = {};
                pose.secondary_color = {};
                pose.obj_vars        = {};
                pose.emblem_and_uv   = {};
                pose.parent_index    = p_idx;
                pose.bucket_id       = 0u;
                pose.empire_id       = ship_u.empire_id;
                pose.flags           = tn.is_root ? kRv2NodeFlagRoot : kRv2NodeFlagTurret;
                if (needs_attachment_write(same_slot_as_prev, dst_a[written], tn.attach_mat)) {
                    dst_a[written] = tn.attach_mat;
                    g_rv2.attach_dirty = true;
                }
                ++written;
            }
        }
        if (fast_ok && written == tpl->total_emitted_nodes) {
            g_rv2.frame_node_cursor = saved_nodes + written;
            tpl->last_node_base     = base_node_idx;
            tpl->last_written_seq   = g_rv2.frame_seq;
            const double dt_anim = g_rv2.frame_paused ? 0.0 : static_cast<double>(dt_real);
            const bool stamp_this_frame =
                (!g_rv2.verify_force_unstamped) &&
                (tpl->all_emitters_cached != 0u) &&
                (g_rv2.entity_world != nullptr);
            if (stamp_this_frame) {
                advance_subtree_clocks_only(root_pdx_ent, dt_anim, 0.0, false);
                sync_ship_emitters_world_mats(tpl);
            }
            register_ship_quadtree_ownership(root_pdx_ent, tpl, topo_slot);
            s_last_cutover_root_ent  = root_pdx_ent;
            s_last_cutover_topo_slot = topo_slot;
            ++g_rv2.topo_hits;
            ++g_rv2.ships_owned_total;
            g_rv2.nodes_emitted_total += written;
            g_rv2.cutover_self_qpc_sum += (rv2_qpc_now() - cut_qpc0);
            return true;
        }
        // Rollback partial fast-path and invalidate topology entry before slow-path retry
        g_rv2.frame_node_cursor = saved_nodes;
        g_rv2.attach_dirty      = true;
        g_rv2.ship_topo_cache.invalidate(root_pdx_ent);
    }

    // 2b. Slow-path: recursively validate & directly stage the ship's entity tree (0 double-copy!)
    g_scratch.clear();
    float root_m[16]{};
    read_float16_at(root_pdx_ent, v462::CPdxEntityLayout::kLocalMat0Offset.bytes(), root_m);
    const float root_pos[3]{root_m[12], root_m[13], root_m[14]};

    bool root_has_emitters = false;
    int32_t path_stack[4]{};
    if (!extract_entity_recursive(
            root_pdx_ent, nullptr, root_pdx_ent, base_node_idx, kRv2InvalidParent, kRv2InvalidParent, 0u,
            -1, -1, path_stack,
            ship_u, ship_gfx, anim_clock, true, root_pos, &root_has_emitters)) {
        g_rv2.frame_node_cursor = saved_nodes;
        ++g_rv2.ships_fallback_total;
        if (g_rv2.cfg.midtick_light && !g_rv2.verify_in_ref_pass && !is_death_fading &&
            (g_scratch.fail_bucket == 23u || g_scratch.fail_bucket == 24u ||
             g_scratch.fail_bucket == 14u || g_scratch.fail_bucket == 12u)) {
            track_native_ship(ship, root_pdx_ent);
        }
        switch (g_scratch.fail_bucket) {
            case 11u: ++g_rv2.fb_flg_exp; break;
            case 12u: ++g_rv2.fb_flg_c108; break;
            case 13u: ++g_rv2.fb_flg_snd; break;
            case 14u: ++g_rv2.fb_flg_anim; break;
            case 15u: ++g_rv2.fb_flg_depth; break;
            case 21u: ++g_rv2.fb_skn_atype; break;
            case 22u: ++g_rv2.fb_skn_locbone; break;
            case 23u: ++g_rv2.fb_skn_objtr; break;
            case 24u: ++g_rv2.fb_skn_mdltr; break;
            case 25u: ++g_rv2.fb_skn_bone; break;
            case 26u: ++g_rv2.fb_skn_smflag; break;
            case 27u: ++g_rv2.fb_skn_vb1; break;
            case 28u: ++g_rv2.fb_skn_bsds; break;
            case 3u:  ++g_rv2.fb_shader_unsupported; break;
            case 5u:  ++g_rv2.fb_capacity; break;
            default:  ++g_rv2.fb_matrix_or_tex; break;
        }
        g_rv2.cutover_self_qpc_sum += (rv2_qpc_now() - cut_qpc0);
        return false;
    }

    const uint32_t staged_cnt = g_rv2.frame_node_cursor - saved_nodes;
    if (staged_cnt == 0u) {
        g_rv2.frame_node_cursor = saved_nodes;
        ++g_rv2.ships_fallback_total;
        ++g_rv2.fb_capacity;
        g_rv2.cutover_self_qpc_sum += (rv2_qpc_now() - cut_qpc0);
        return false;
    }

    // Cache flat ShipTopology for next frame's O(1) replay + EnsureEntities/SetLocalTransform skip!
    uint16_t inserted_topo_slot = 0xFFFFu;
    if (!g_scratch.has_complex_flags &&
        !g_scratch.tpl_nodes.empty() &&
        g_rv2.ship_topo_cache.nodes_arena.size() + g_scratch.tpl_nodes.size() <= 131072u &&
        g_rv2.ship_topo_cache.owns_arena.size() + g_scratch.entities.size() <= 131072u &&
        g_rv2.ship_topo_cache.verify_arena.size() + g_scratch.verify_nodes.size() <= 131072u)
    {
        ShipTopologyEntry ne{};
        ne.root_ent             = root_pdx_ent;
        ne.root_mesh_obj        = g_scratch.root_mesh_to_suppress;
        ne.ship_gfx             = ship_gfx;
        ne.ship                 = ship;
        ne.light_cb1            = ship_u.light_cb1;
        ne.srv10                = ship_u.srv10;
        ne.srv11                = ship_u.srv11;
        ne.design_idx           = cur_design_idx;
        ne.root_child_cnt       = ::mts::sdk::read_field<int32_t>(root_pdx_ent, v462::CPdxEntityLayout::kChildrenCountOffset);
        ne.first_node           = static_cast<uint32_t>(g_rv2.ship_topo_cache.nodes_arena.size());
        ne.node_count           = static_cast<uint32_t>(g_scratch.tpl_nodes.size());
        ne.total_emitted_nodes  = staged_cnt;
        ne.first_own            = static_cast<uint32_t>(g_rv2.ship_topo_cache.owns_arena.size());
        ne.own_count            = static_cast<uint32_t>(g_scratch.entities.size());
        ne.first_verify         = static_cast<uint32_t>(g_rv2.ship_topo_cache.verify_arena.size());
        ne.verify_count         = static_cast<uint32_t>(g_scratch.verify_nodes.size());
        ne.last_node_base       = base_node_idx;
        ne.last_written_seq     = g_rv2.frame_seq;
        ne.has_complex_flags    = 0u;
        ne.subtree_has_emitters = g_scratch.subtree_has_emitters ? 1u : 0u;
        ne.has_any_child_cdata  = g_scratch.has_any_child_cdata ? 1u : 0u;
        if (g_scratch.direct_em_ents.size() <= kMaxDirectShipEmitters &&
            g_scratch.direct_em_paths.size() == g_scratch.direct_em_ents.size()) {
            ne.all_emitters_cached = 1u;
            ne.direct_em_cnt       = static_cast<uint8_t>(g_scratch.direct_em_ents.size());
            for (uint8_t di = 0u; di < ne.direct_em_cnt; ++di) {
                ne.direct_em_ents[di]  = g_scratch.direct_em_ents[di];
                ne.direct_em_paths[di] = g_scratch.direct_em_paths[di];
            }
        }
        g_rv2.ship_topo_cache.nodes_arena.insert(
            g_rv2.ship_topo_cache.nodes_arena.end(), g_scratch.tpl_nodes.begin(), g_scratch.tpl_nodes.end());
        g_rv2.ship_topo_cache.verify_arena.insert(
            g_rv2.ship_topo_cache.verify_arena.end(), g_scratch.verify_nodes.begin(), g_scratch.verify_nodes.end());
        uint32_t emit_own_cnt = 0u;
        for (size_t i = 0u; i < g_scratch.entities.size(); ++i) {
            if (g_scratch.entities[i] == root_pdx_ent || g_scratch.entity_has_emitters[i] != 0u) {
                OwnedEntTpl oe{};
                oe.ent   = g_scratch.entities[i];
                oe.flags = OwnedEntityFlag::kOwnedMesh |
                    (g_scratch.entity_has_emitters[i] != 0u ? OwnedEntityFlag::kSubtreeHasEmitters : 0u);
                g_rv2.ship_topo_cache.owns_arena.push_back(oe);
                ++emit_own_cnt;
            }
        }
        ne.emit_own_count = emit_own_cnt;
        for (size_t i = 0u; i < g_scratch.entities.size(); ++i) {
            if (g_scratch.entities[i] != root_pdx_ent && g_scratch.entity_has_emitters[i] == 0u) {
                OwnedEntTpl oe{};
                oe.ent   = g_scratch.entities[i];
                oe.flags = OwnedEntityFlag::kOwnedMesh;
                g_rv2.ship_topo_cache.owns_arena.push_back(oe);
            }
        }
        inserted_topo_slot = g_rv2.ship_topo_cache.insert(ne);
        if (!g_rv2.verify_in_ref_pass && is_rv2_pipeline_bridge_active()) {
            const uint32_t handle = static_cast<uint32_t>(
                reinterpret_cast<uintptr_t>(root_pdx_ent) >> 4u);
            push_ship_lifecycle_event(
                true,
                handle,
                ship_u.empire_id,
                g_scratch.tpl_nodes.empty() ? 0u : g_scratch.tpl_nodes[0].bucket_ids[0]);
        }
    }

    // 4. Register entity ownership & perform §1.2 mandatory clock/fade/emitter/3D-sound side effects
    const double dt_anim = g_rv2.frame_paused ? 0.0 : static_cast<double>(dt_real);
    ShipTopologyEntry* live_tpl = (inserted_topo_slot != 0xFFFFu)
        ? g_rv2.ship_topo_cache.slot_at_mut(inserted_topo_slot, root_pdx_ent)
        : nullptr;
    const bool stamp_slow_ship =
        (!g_rv2.verify_force_unstamped) &&
        (g_rv2.entity_world != nullptr) &&
        (!g_scratch.subtree_has_emitters || (live_tpl != nullptr && live_tpl->all_emitters_cached != 0u));

    if (stamp_slow_ship) {
        advance_subtree_clocks_only(root_pdx_ent, dt_anim, 0.0, false);
        if (live_tpl != nullptr) {
            sync_ship_emitters_world_mats(live_tpl);
        }
        for (const auto& se : g_scratch.sound_entities) {
            if (::mts::sdk::read_field<uint8_t>(se.ent, v462::CPdxEntityLayout::kVisibleOffset) != 0u) {
                const int32_t scnt = ::mts::sdk::read_field<int32_t>(se.ent, v462::CPdxEntityLayout::kSoundCountOffset);
                const auto* sarr = static_cast<const uint8_t*>(
                    read_ptr_field(se.ent, v462::CPdxEntityLayout::kSoundArrayOffset));
                const float escale = ::mts::sdk::read_field<float>(se.ent, v462::CPdxEntityLayout::kEntityScaleOffset);
                for (int32_t si = scnt - 1; si >= 0; --si) {
                    const uint8_t* entry = sarr + static_cast<size_t>(si) * v462::CPdxSoundEntryLayout::kKnownExactSize;
                    void* handle = read_ptr_field(entry, v462::CPdxSoundEntryLayout::kHandleOffset);
                    if (handle != nullptr) {
                        g_rv2.fn_set_sound_pos(g_rv2.audio_mgr, handle, se.pos);
                        write_sdk_field(handle, v462::CSoundHandleLayout::kScaleOffset, escale);
                    }
                }
            }
        }
        if (live_tpl != nullptr) {
            register_ship_quadtree_ownership(root_pdx_ent, live_tpl, inserted_topo_slot);
        } else {
            g_rv2.owned_entities.insert(root_pdx_ent, OwnedEntityFlag::kOwnedMesh | OwnedEntityFlag::kIsShipRoot, inserted_topo_slot);
            g_rv2.stamped_roots.push_back(root_pdx_ent);
            if (g_scratch.root_mesh_to_suppress != nullptr) {
                const uint8_t cur_df = ::mts::sdk::read_field<uint8_t>(
                    g_scratch.root_mesh_to_suppress, v462::CPdxMeshObjectLayout::kDirtyFlagsOffset);
                if ((cur_df & 1u) != 0u) {
                    g_rv2.suppressed_root_meshes.push_back({g_scratch.root_mesh_to_suppress, cur_df});
                    write_sdk_field(
                        g_scratch.root_mesh_to_suppress,
                        v462::CPdxMeshObjectLayout::kDirtyFlagsOffset,
                        static_cast<uint8_t>(cur_df & ~1u));
                }
            }
        }
    } else {
        // Unstamped fallback (>16 emitters or VERIFY unstamped Ref pass):
        for (size_t i = 0u; i < g_scratch.entities.size(); ++i) {
            if (g_scratch.entities[i] == root_pdx_ent || g_scratch.entity_has_emitters[i] != 0u) {
                const uint8_t fl = OwnedEntityFlag::kOwnedMesh |
                    (g_scratch.entity_has_emitters[i] != 0u ? OwnedEntityFlag::kSubtreeHasEmitters : 0u);
                g_rv2.owned_entities.insert(
                    g_scratch.entities[i],
                    fl,
                    (g_scratch.entities[i] == root_pdx_ent) ? inserted_topo_slot : 0xFFFFu);
            }
        }
        if (g_scratch.root_mesh_to_suppress != nullptr) {
            const uint8_t cur_df = ::mts::sdk::read_field<uint8_t>(
                g_scratch.root_mesh_to_suppress, v462::CPdxMeshObjectLayout::kDirtyFlagsOffset);
            if ((cur_df & 1u) != 0u) {
                g_rv2.suppressed_root_meshes.push_back({g_scratch.root_mesh_to_suppress, cur_df});
                write_sdk_field(
                    g_scratch.root_mesh_to_suppress,
                    v462::CPdxMeshObjectLayout::kDirtyFlagsOffset,
                    static_cast<uint8_t>(cur_df & ~1u));
            }
        }
    }

    s_last_cutover_root_ent  = root_pdx_ent;
    s_last_cutover_topo_slot = inserted_topo_slot;
    ++g_rv2.ships_owned_total;
    g_rv2.nodes_emitted_total += staged_cnt;
    g_rv2.cutover_self_qpc_sum += (rv2_qpc_now() - cut_qpc0);
    return true;
}

void on_ship_mgr_end_frame() noexcept {
    if (!g_rv2.in_frame) {
        finish_native_hull_sampling_locked();
        return;
    }
    g_rv2.in_frame              = false;
    g_rv2.active_pose_ship_root = nullptr;
    g_rv2.active_pose_last_root = nullptr;
    g_rv2.active_pose_last_tpl  = nullptr;
    g_rv2.active_pose_last_slot = 0xFFFFu;
    g_rv2.has_saved_root_prev   = false;

    // Stamp emitter-free GPU-owned ship roots so UpdateAndCullQuadtree (0x010c3100) skips them in 1 CPU cycle!
    if (g_rv2.entity_world != nullptr && !g_rv2.stamped_roots.empty()) {
        const uint32_t stamp =
            ::mts::sdk::read_field<uint32_t>(g_rv2.entity_world, v462::CPdxEntityWorldLayout::kFrameStampOffset) + 1u;
        for (void* root_ent : g_rv2.stamped_roots) {
            write_sdk_field(root_ent, v462::CPdxEntityLayout::kFrameStampOffset, stamp);
        }
        g_rv2.roots_stamped_total += static_cast<uint64_t>(g_rv2.stamped_roots.size());
    }

    // Finalize exact active node count for Rv2GpuSceneRenderer::submit_snapshot without per-frame memset!
    g_rv2.snapshot.nodes.resize(g_rv2.frame_node_cursor);
    if (g_rv2.frame_node_cursor > 0u && !g_rv2.snapshot.buckets.empty()) {
        g_rv2.buckets_emitted_total += static_cast<uint64_t>(g_rv2.snapshot.buckets.size());
        g_rv2.snapshot_ready             = true;
        g_rv2.snapshot_valid_for_midtick = true;
        g_rv2.prev_frame_seq             = g_rv2.frame_seq;
        if (!g_rv2.verify_in_ref_pass && is_rv2_pipeline_bridge_active()) {
            publish_scene_snapshot_for_overlap(g_rv2.snapshot);
            const float pub_alpha = g_rv2.cfg.midtick_light
                ? gpu_scene::rv2_saturate(current_interpolation_step().alpha)
                : 1.0f;
            g_rv2.snapshot.clock.interp_alpha    = pub_alpha;
            g_rv2.snapshot.camera.cam_up_alpha.w = pub_alpha;
        }
    }
    ++g_rv2.frames_captured;
    g_rv2.extract_qpc_sum += (rv2_qpc_now() - g_rv2.frame_extract_start_qpc);
    if (g_rv2.log_fn && (g_rv2.frames_captured == 2u || g_rv2.frames_captured == 5u)) {
        g_rv2.log_fn(
            "RV2 GPUSCENE CAP_DIAG f=%llu ready=%d ships_ok=%llu ships_fb=%llu "
            "(wu=%llu clk=%llu anm=%llu smf=%llu vb1=%llu bsd=%llu shd=%llu mtx=%llu cap=%llu) nodes=%zu bkt=%zu",
            static_cast<unsigned long long>(g_rv2.frames_captured),
            g_rv2.renderer_ready ? 1 : 0,
            static_cast<unsigned long long>(g_rv2.ships_owned_total),
            static_cast<unsigned long long>(g_rv2.ships_fallback_total),
            static_cast<unsigned long long>(g_rv2.fb_warmup),
            static_cast<unsigned long long>(g_rv2.fb_cloaked_or_mode),
            static_cast<unsigned long long>(g_rv2.fb_flg_anim),
            static_cast<unsigned long long>(g_rv2.fb_skn_smflag),
            static_cast<unsigned long long>(g_rv2.fb_skn_vb1),
            static_cast<unsigned long long>(g_rv2.fb_skn_bsds),
            static_cast<unsigned long long>(g_rv2.fb_shader_unsupported),
            static_cast<unsigned long long>(g_rv2.fb_matrix_or_tex),
            static_cast<unsigned long long>(g_rv2.fb_capacity),
            g_rv2.snapshot.nodes.size(),
            g_rv2.snapshot.buckets.size());
    }
}

// ============================================================================
// V2.2 Deterministic 16-Core Parallel Cutover, Pre-Pass Slicing & VERIFY=N Hooks
// ============================================================================
struct Rv2ParPrewarmSlot {
    uint16_t                      checked_slot   = 0xffffu;
    ShipShaderUniforms            uniforms{};
    std::vector<SoundUpdateEntry> sounds{};
    uint32_t                      written_nodes  = 0u;
    uint16_t                      topo_slot      = 0xFFFFu;
    uint8_t                       used_attach    = 0u;
    uint8_t                       dirtied_attach = 0u;
    uint8_t                       valid          = 0u;
    uint8_t                       pad[3]{};
};

static std::vector<Rv2ParPrewarmSlot> s_par_slots{};
static std::vector<void*>             s_frame_active_roots{};
static std::vector<void*>             s_par_stamped_roots{};

struct Rv2VerifyMidOldWmEntry {
    void*               ent      = nullptr;
    int32_t             ship_idx = -1;
    ParOldWorldMatEntry wm{};
};
struct Rv2VerifyMidShipSaved {
    std::vector<Rv2GpuPoseInput> nodes{};
    std::vector<Rv2Float4x4>     attach{};
    void*                        root_ent    = nullptr;
    uint16_t                     topo_slot   = 0xFFFFu;
    bool                         used_attach = false;
    bool                         owned_ok    = false;
};
static std::vector<Rv2VerifyMidOldWmEntry> s_last_prewarm_old_wms{};
static std::vector<Rv2VerifyMidOldWmEntry> s_saved_mid_old_wms{};
static std::vector<Rv2VerifyMidShipSaved>  s_saved_mid_ships{};

struct Rv2VerifySavedState {
    FastShipTopologyCache::SavedState topo{};
    std::vector<CountryColorCacheEntry> country_colors{};
    std::vector<CustomDataUvCacheEntry> cdata_uvs{};
    uint64_t frame_seq               = 0u;
    uint64_t prev_frame_seq          = 0u;
    uint64_t frames_captured         = 0u;
    int32_t  last_date_ticks         = -1;
    int32_t  last_subtick            = -1;
    bool     same_sim_subtick        = false;
    float    last_rendered_alpha     = 1.0f;
    uint64_t last_submitted_snap_seq = 0u;
    bool     has_submitted_in_scene  = false;
    uint64_t ships_owned_total       = 0u;
    uint64_t ships_fallback_total    = 0u;
    uint64_t nodes_emitted_total     = 0u;
    uint64_t buckets_emitted_total   = 0u;
    uint64_t roots_stamped_total     = 0u;
    uint64_t ensure_skips            = 0u;
    uint64_t xform_skips             = 0u;
    uint64_t vis_skips               = 0u;
    uint64_t turret_skips            = 0u;
    uint64_t same_subtick_frames     = 0u;
    uint64_t topo_hits               = 0u;
    int64_t  extract_qpc_sum         = 0;
    int64_t  pose_qpc_sum            = 0;
    int64_t  cutover_self_qpc_sum    = 0;
};
static Rv2VerifySavedState s_verify_saved{};

bool eval_custom_data_uv_readonly(const void* cdata, float anim_clock, Rv2Float4* io_uv) noexcept {
    if (!cdata || !io_uv) return false;
    for (const auto& ce : g_rv2.cdata_uv_cache) {
        if (ce.cdata == cdata) {
            if (!ce.modifies) return false;
            *io_uv = {ce.dir_x, ce.dir_y, ce.speed * anim_clock, ce.bloom};
            return true;
        }
    }
    return false;
}

bool check_entity_anim_steady_for_worker(const void* ent) noexcept {
    if (g_rv2.frame_paused) return true;
    const void* anim = read_ptr_field(ent, v462::CPdxEntityLayout::kAnimStateOffset);
    if (!anim) return true;
    const float eff_wall_dt = (g_rv2.frame_dt_sim > 0.0f && g_rv2.frame_dt_sim < g_rv2.frame_dt_real)
        ? g_rv2.frame_dt_sim
        : g_rv2.frame_dt_real;
    const double dt_s = static_cast<double>(eff_wall_dt);
    const double spd  = ::mts::sdk::read_field<double>(ent, v462::CPdxEntityLayout::kAnimSpeedOffset);
    const double cur_at = ::mts::sdk::read_field<double>(ent, v462::CPdxEntityLayout::kAnimTimeOffset);
    const double dur  = static_cast<double>(
        ::mts::sdk::read_field<float>(anim, v462::CPdxEntityAnimStateLayout::kDurationOffset));
    const uint8_t is_loop = ::mts::sdk::read_field<uint8_t>(anim, v462::CPdxEntityAnimStateLayout::kIsLoopingOffset);
    if (is_loop == 0u &&
        read_ptr_field(anim, v462::CPdxEntityAnimStateLayout::kNextAnimOffset) != nullptr &&
        (cur_at < 0.0 || (cur_at + dt_s * spd) >= dur)) {
        return false;
    }
    const int32_t evt_cnt = ::mts::sdk::read_field<int32_t>(anim, v462::CPdxEntityAnimStateLayout::kEventCountOffset);
    if (evt_cnt > 0 && dt_s > 0.0 && spd > 0.0) {
        const auto* evts = static_cast<const uint8_t*>(
            read_ptr_field(anim, v462::CPdxEntityAnimStateLayout::kEventsPtrOffset));
        if (evts != nullptr) {
            const double prev_at = (cur_at < 0.0) ? 0.0 : cur_at;
            double next_at = prev_at + dt_s * spd;
            if (is_loop != 0u && dur > 0.0) {
                next_at = std::fmod(next_at, dur);
                if (next_at < 0.0) next_at += dur;
            }
            const double clk_after = ::mts::sdk::read_field<double>(ent, v462::CPdxEntityLayout::kClockTimeOffset) + dt_s * spd;
            for (int32_t ei = 0; ei < evt_cnt; ++ei) {
                const uint8_t* ev = evts + static_cast<size_t>(ei) * v462::CPdxAnimEventLayout::kKnownExactSize;
                if (::mts::sdk::read_field<uint8_t>(ev, v462::CPdxAnimEventLayout::kTriggerOnceOffset) != 0u && clk_after > dur) {
                    continue;
                }
                const double ev_t = static_cast<double>(
                    ::mts::sdk::read_field<float>(ev, v462::CPdxAnimEventLayout::kTriggerTimeOffset));
                const bool fires = (next_at >= prev_at)
                    ? (ev_t >= prev_at && ev_t < next_at)
                    : (ev_t >= prev_at || ev_t < next_at);
                if (fires) return false;
            }
        }
    }
    return true;
}

void rv2_par_begin_prepass(int32_t active_cnt) noexcept {
    const size_t n = (active_cnt > 0) ? static_cast<size_t>(active_cnt) : 0u;
    s_par_slots.assign(n, Rv2ParPrewarmSlot{});
    s_frame_active_roots.clear();
    s_frame_active_roots.reserve(n);
    s_par_stamped_roots.clear();
    s_par_stamped_roots.reserve(n);
    g_rv2.par_old_wm_map.clear_fast();
    g_rv2.par_old_wms.clear();
    g_rv2.par_overflow_cursor = 0u;
    if (g_rv2.cfg.ship_par_verify > 0u) {
        s_last_prewarm_old_wms.clear();
    }
}

// Called only inside the existing read-only turret precheck. Each lane owns
// its slot, the caller joins all lanes before accessing any result. No game
// calls, material caches, D3D, transforms or topology mutations are allowed.
void rv2_par_check_pose(int32_t index, void* root, void* gfx, void* ship, int32_t design) noexcept {
    if (!g_rv2.in_frame || !g_rv2.renderer_ready || !g_rv2.live_dev ||
        !g_rv2.live_effect_mgr || !g_rv2.live_tex_mgr ||
        !root || !gfx || !ship || static_cast<size_t>(index) >= s_par_slots.size()) return;
    uint16_t slot = 0xffffu;
    const auto* tpl = g_rv2.ship_topo_cache.lookup_mut_slot(root, &slot);
    if (!tpl || tpl->has_complex_flags || tpl->ship_gfx != gfx || tpl->ship != ship ||
        (design >= 0 && tpl->design_idx != design) ||
        ::mts::sdk::read_field<uint8_t>(root, v462::CPdxEntityLayout::kExpiringOffset) ||
        !::mts::sdk::read_field<uint8_t>(root, v462::CPdxEntityLayout::kVisibleOffset) ||
        ::mts::sdk::read_field<uint8_t>(root, v462::CPdxEntityLayout::kHiddenFlagOffset) ||
        ::mts::sdk::read_field<int32_t>(root, v462::CPdxEntityLayout::kChildrenCountOffset) != tpl->root_child_cnt ||
        ::mts::sdk::read_field<int32_t>(root, v462::CPdxEntityLayout::kChildren108CountOffset) != 0 ||
        !verify_tpl_subtree_intact(tpl)) return;
    const auto& arena = g_rv2.ship_topo_cache.nodes_arena;
    if (tpl->first_node > arena.size() || tpl->node_count > arena.size() - tpl->first_node) return;
    for (uint32_t i = 0; i < tpl->node_count; ++i) {
        const auto& tn = arena[tpl->first_node + i];
        if (tn.has_anim_check && !check_entity_anim_steady_for_worker(tn.ent)) return;
    }
    s_par_slots[index].checked_slot = slot;
}

bool rv2_par_prewarm_ship(
    int32_t                     ship_idx,
    void*                       ship_gfx,
    void*                       ship,
    void*                       fleet,
    void*                       root_pdx_ent,
    int32_t                     design_idx,
    bool                        is_death_fading,
    mts::s9::S9dRv2PrewarmInfo* out_info) noexcept
{
    if (out_info) *out_info = {};
    if (!g_rv2.in_frame || !g_rv2.renderer_ready || !g_rv2.live_dev ||
        !g_rv2.live_effect_mgr || !g_rv2.live_tex_mgr ||
        !ship_gfx || !ship || !root_pdx_ent) {
        return false;
    }

    const int32_t state_mode = ::mts::sdk::read_field<int32_t>(ship_gfx, v462::CShipGraphicsLayout::kStateModeOffset);
    const int64_t cloak_fp   = ::mts::sdk::read_field<int64_t>(ship, v462::CShipLayout::kCloakFpOffset);
    if (state_mode != 0 || cloak_fp > 0) return false;

    uint16_t topo_slot = 0xFFFFu;
    ShipTopologyEntry* tpl = g_rv2.ship_topo_cache.lookup_mut_slot(root_pdx_ent, &topo_slot);
    const bool checked = topo_slot != 0xffffu &&
        static_cast<size_t>(ship_idx) < s_par_slots.size() &&
        s_par_slots[ship_idx].checked_slot == topo_slot;
    const bool replay = checked && g_rv2.cfg.ship_par_verify != 0u;
    if (checked) ++g_rv2.pose_checks;
    if (replay) ++g_rv2.pose_rechecks;
    if (!tpl || tpl->has_complex_flags != 0u || tpl->ship_gfx != ship_gfx || tpl->ship != ship ||
        (design_idx >= 0 && tpl->design_idx != design_idx) ||
        ::mts::sdk::read_field<uint8_t>(root_pdx_ent, v462::CPdxEntityLayout::kExpiringOffset) != 0u ||
        ::mts::sdk::read_field<uint8_t>(root_pdx_ent, v462::CPdxEntityLayout::kVisibleOffset) == 0u ||
        ::mts::sdk::read_field<uint8_t>(root_pdx_ent, v462::CPdxEntityLayout::kHiddenFlagOffset) != 0u ||
        ::mts::sdk::read_field<int32_t>(root_pdx_ent, v462::CPdxEntityLayout::kChildrenCountOffset) != tpl->root_child_cnt ||
        ::mts::sdk::read_field<int32_t>(root_pdx_ent, v462::CPdxEntityLayout::kChildren108CountOffset) != 0 ||
        ((!checked || replay) && !verify_tpl_subtree_intact(tpl))) {
        if (replay) ++g_rv2.pose_disagreements;
        return false;
    }

    if (ship_idx < 0) {
        if (ship_idx <= -2) {
            // Seed C0 recovery pose BEFORE Stage A overwrites tn.ent->LocalMat on hull_only_par ships!
            maybe_seed_tpl_from_native_live_pose(tpl);

            // Snapshot pre-frame WorldMat_OLD for Stage-A hull-prestepped serial ship j = -(ship_idx + 2)
            // so earlier ships i < j aiming at j > i read WorldMat_OLD(j) with 0 ULP!
            const int32_t snap_ship_idx = -(ship_idx + 2);
            const auto* const tnodes = g_rv2.ship_topo_cache.nodes_arena.data() + tpl->first_node;
            const uint32_t tcnt = tpl->node_count;
            for (uint32_t ti = 0u; ti < tcnt; ++ti) {
                const FlatNodeTpl& tn = tnodes[ti];
                if (tn.mesh_obj != nullptr) {
                    ParOldWorldMatEntry owm{};
                    read_float16_at(tn.mesh_obj, v462::CPdxMeshObjectLayout::kWorldMat0Offset.bytes(), owm.m);
                    const uint32_t wm_idx = static_cast<uint32_t>(g_rv2.par_old_wms.size());
                    g_rv2.par_old_wms.push_back(owm);
                    g_rv2.par_old_wm_map.insert(tn.ent, snap_ship_idx, wm_idx);
                    if (g_rv2.cfg.ship_par_verify > 0u) {
                        s_last_prewarm_old_wms.push_back({tn.ent, snap_ship_idx, owm});
                    }
                }
            }
        }
        if (out_info) {
            out_info->predicted_nodes = tpl->total_emitted_nodes;
            out_info->topo_slot       = topo_slot;
            out_info->par_cutover_ok  = false;
        }
        return true;
    }

    // Pre-warm all D3D11 / country color / cdata UV caches on TR_0_MAIN (0 D3D11 or vector push_back on workers!)
    maybe_seed_tpl_from_native_live_pose(tpl);
    ShipShaderUniforms ship_u{};
    const uint32_t country_h = fleet
        ? ::mts::sdk::read_field<uint32_t>(fleet, v462::CFleetLayout::kCountryHandleOffset)
        : 0xFFFFFFFFu;
    ship_u.empire_id = country_h & 0xFFFFu;

    void* col_src = nullptr;
    if (!g_rv2.ship_color_cache.lookup(ship, country_h, design_idx, &col_src, &ship_u.light_cb1)) {
        col_src = g_rv2.fn_get_color_src ? g_rv2.fn_get_color_src(ship) : nullptr;
        ship_u.light_cb1 = get_or_create_light_cb1(col_src);
        if (ship_u.light_cb1 != nullptr) {
            g_rv2.ship_color_cache.insert(ship, country_h, design_idx, col_src, ship_u.light_cb1);
        }
    } else if (col_src != nullptr) {
        ship_u.light_cb1 = get_or_create_light_cb1(col_src);
    }
    if (!ship_u.light_cb1 || tpl->light_cb1 != ship_u.light_cb1) {
        return false;
    }

    const void* root_desc = read_ptr_field(root_pdx_ent, v462::CPdxEntityLayout::kDescriptorOffset);
    void* root_cdata      = root_desc ? read_ptr_field(root_desc, v462::CPdxEntityDescLayout::kCustomDataOffset) : nullptr;
    if (root_cdata != nullptr) {
        Rv2Float4 dummy_uv{0.0f, 1.0f, 0.0f, 1.0f};
        (void)eval_custom_data_uv_cached(root_pdx_ent, root_cdata, 0.0f, &dummy_uv);
    }

    if (is_death_fading || country_h == 0xFFFFFFFFu) {
        read_float4_at(ship_gfx, v462::CShipGraphicsLayout::kPrimaryColor0Offset.bytes(), ship_u.primary_color);
    } else {
        bool color_hit = false;
        for (const auto& ce : g_rv2.country_color_cache) {
            if (ce.country_h == country_h && ce.col_src == col_src && ce.custom_data == root_cdata) {
                ship_u.primary_color = ce.color;
                color_hit = true;
                break;
            }
        }
        if (color_hit) {
            std::memcpy(
                static_cast<uint8_t*>(ship_gfx) + v462::CShipGraphicsLayout::kPrimaryColor0Offset.bytes(),
                &ship_u.primary_color,
                sizeof(ship_u.primary_color));
        } else {
            if (g_rv2.fn_compute_primary != nullptr) {
                g_rv2.fn_compute_primary(ship_gfx, ship, root_cdata);
            }
            read_float4_at(ship_gfx, v462::CShipGraphicsLayout::kPrimaryColor0Offset.bytes(), ship_u.primary_color);
            if (g_rv2.country_color_cache.size() < 128u) {
                g_rv2.country_color_cache.push_back({country_h, col_src, root_cdata, ship_u.primary_color});
            }
        }
    }

    if (::mts::sdk::read_field<uint8_t>(ship_gfx, v462::CShipGraphicsLayout::kHasCustomSrvsOffset) != 0u) {
        if (root_cdata != nullptr &&
            ::mts::sdk::read_field<uint64_t>(root_cdata, v462::CPdxEntityCustomDataLayout::kTexNameLenOffset) != 0u) {
            return false;
        }
        const void* tdesc = read_ptr_field(ship_gfx, v462::CShipGraphicsLayout::kTexDescPtrOffset);
        if (tdesc != nullptr) {
            const float ddur = ::mts::sdk::read_field<float>(ship_gfx, v462::CShipGraphicsLayout::kDeathDurOffset);
            const int32_t tid11 = (is_death_fading || ddur > 0.0f)
                ? ::mts::sdk::read_field<int32_t>(tdesc, v462::CShipGraphicsTexDescLayout::kTexIdxDeathOffset)
                : ::mts::sdk::read_field<int32_t>(tdesc, v462::CShipGraphicsTexDescLayout::kTexIdxNormalOffset);
            if (tid11 >= 0) {
                void* gtex = resolve_tex_fast_readonly(g_rv2.live_tex_mgr, tid11);
                if (!gtex) return false;
                ship_u.srv11 = resolve_tex_d3d_srv(gtex);
            }
        }
    }
    if (tpl->srv10 != ship_u.srv10 || tpl->srv11 != ship_u.srv11) {
        return false;
    }

    // Verify anim steadiness, pre-warm child cdata UV cache, and snapshot pre-frame WorldMat_OLD!
    // (Note: verify_tpl_subtree_intact(tpl) above already verified every parent->child pointer in pre-order!)
    auto* const tnodes = g_rv2.ship_topo_cache.nodes_arena.data() + tpl->first_node;
    const uint32_t tcnt = tpl->node_count;
    for (uint32_t ti = 0u; ti < tcnt; ++ti) {
        const FlatNodeTpl& tn = tnodes[ti];
        if ((!checked || replay) && tn.has_anim_check != 0u && !check_entity_anim_steady_for_worker(tn.ent)) {
            if (replay) ++g_rv2.pose_disagreements;
            return false;
        }
        if (tn.cdata != nullptr) {
            Rv2Float4 dummy_uv{0.0f, 1.0f, 0.0f, 1.0f};
            (void)eval_custom_data_uv_cached(tn.ent, tn.cdata, 0.0f, &dummy_uv);
        }
    }

    // Snapshot pre-frame WorldMat_OLD for all mesh-bearing entities of this ship (for cross-ship j > i turret aiming!)
    for (uint32_t ti = 0u; ti < tcnt; ++ti) {
        const FlatNodeTpl& tn = tnodes[ti];
        if (tn.mesh_obj != nullptr) {
            ParOldWorldMatEntry owm{};
            read_float16_at(tn.mesh_obj, v462::CPdxMeshObjectLayout::kWorldMat0Offset.bytes(), owm.m);
            const uint32_t wm_idx = static_cast<uint32_t>(g_rv2.par_old_wms.size());
            g_rv2.par_old_wms.push_back(owm);
            g_rv2.par_old_wm_map.insert(tn.ent, ship_idx, wm_idx);
            if (g_rv2.cfg.ship_par_verify > 0u) {
                s_last_prewarm_old_wms.push_back({tn.ent, ship_idx, owm});
            }
        }
    }

    Rv2ParPrewarmSlot& ps = s_par_slots[static_cast<size_t>(ship_idx)];
    ps.uniforms  = ship_u;
    ps.topo_slot = topo_slot;
    ps.valid     = 1u;
    ++g_rv2.ensure_skips;

    if (out_info) {
        out_info->predicted_nodes = tpl->total_emitted_nodes;
        out_info->topo_slot       = topo_slot;
        out_info->par_cutover_ok  = true;
    }
    return true;
}

void rv2_par_commit_slices(
    const uint32_t* node_bases,
    const uint32_t* node_cnts,
    int32_t         active_cnt,
    uint32_t        total_pred_nodes) noexcept
{
    (void)node_bases;
    (void)node_cnts;
    (void)active_cnt;
    const uint32_t clamped = std::min<uint32_t>(total_pred_nodes, g_rv2.cfg.max_scene_nodes);
    if (g_rv2.snapshot.nodes.size() < clamped) {
        g_rv2.snapshot.nodes.resize(clamped);
    }
    if (g_rv2.attach_mats.size() < g_rv2.cfg.max_scene_nodes) {
        g_rv2.attach_mats.resize(g_rv2.cfg.max_scene_nodes);
        g_rv2.attach_dirty = true;
    }
    g_rv2.frame_node_cursor   = clamped;
    g_rv2.par_overflow_cursor = clamped;
}

void rv2_par_enter_worker_ship(
    int32_t  ship_idx,
    uint8_t  stage,
    void*    root_pdx_ent,
    uint16_t topo_slot,
    int32_t  design_idx) noexcept
{
    t_pose_ctx.ship_root       = root_pdx_ent;
    t_pose_ctx.par_ship_idx    = ship_idx;
    t_pose_ctx.topo_slot       = topo_slot;
    t_pose_ctx.design_idx      = design_idx;
    t_pose_ctx.stage           = stage;
    // Stage A (stage == 1) defers section turrets until after the intra-pool WorldMat barrier!
    t_pose_ctx.skip_turrets    = (stage == 1u) ? 1u : 0u;
    t_pose_ctx.extra_turret_dt = 0.0f;
}

void rv2_par_leave_worker_ship() noexcept {
    t_pose_ctx = {};
}

void rv2_par_run_section_turrets(
    void* section_gfx,
    float dt_eff,
    float hull_yaw,
    void* scene_gfx) noexcept
{
    if (g_rv2.orig_update_sec_turrets != nullptr && dt_eff != 0.0f) {
        g_rv2.orig_update_sec_turrets(section_gfx, dt_eff, hull_yaw, scene_gfx);
    }
}

// The main thread has now completed the native muzzle, shot, targeting
// and beam operations in ship order. Re-check topology before splitting
// disjoint visual work from that ordered pass.
bool rv2_can_finish_pose(int32_t index, uint16_t slot, void* root, void* ship_gfx, void* ship) noexcept {
    if (index < 0 || size_t(index) >= s_par_slots.size() ||
        s_par_slots[index].valid == 0 || s_par_slots[index].topo_slot != slot) return false;
    ShipTopologyEntry* tpl = g_rv2.ship_topo_cache.slot_at_mut(slot, root);
    if (!tpl || !root || tpl->has_complex_flags || tpl->ship_gfx != ship_gfx || tpl->ship != ship ||
        !tpl->all_emitters_cached || !g_rv2.entity_world || g_rv2.verify_force_unstamped ||
        ::mts::sdk::read_field<uint8_t>(root, v462::CPdxEntityLayout::kExpiringOffset) != 0u ||
        ::mts::sdk::read_field<uint8_t>(root, v462::CPdxEntityLayout::kVisibleOffset) == 0u ||
        ::mts::sdk::read_field<uint8_t>(root, v462::CPdxEntityLayout::kHiddenFlagOffset) != 0u ||
        ::mts::sdk::read_field<int32_t>(root, v462::CPdxEntityLayout::kChildrenCountOffset) != tpl->root_child_cnt ||
        ::mts::sdk::read_field<int32_t>(root, v462::CPdxEntityLayout::kChildren108CountOffset) != 0 ||
        !verify_tpl_subtree_intact(tpl)) return false;
    const auto* nodes = g_rv2.ship_topo_cache.nodes_arena.data()+tpl->first_node;
    for (uint32_t i=0; i<tpl->node_count; ++i) {
        if (nodes[i].has_anim_check && !check_entity_anim_steady_for_worker(nodes[i].ent)) return false;
    }
    return true;
}

bool rv2_par_cutover_ship_worker(
    int32_t  ship_idx,
    uint16_t topo_slot,
    uint32_t node_base,
    uint32_t node_cnt,
    void*    ship_gfx,
    void*    ship,
    void*    fleet,
    void*    root_pdx_ent,
    float    dt_real) noexcept
{
    (void)ship;
    (void)fleet;
    if (ship_idx < 0 || static_cast<size_t>(ship_idx) >= s_par_slots.size() || !ship_gfx || !root_pdx_ent) {
        return false;
    }
    Rv2ParPrewarmSlot& ps = s_par_slots[static_cast<size_t>(ship_idx)];
    if (ps.valid == 0u || node_cnt == 0u || node_base + node_cnt > g_rv2.cfg.max_scene_nodes) {
        return false;
    }
    ShipTopologyEntry* tpl = g_rv2.ship_topo_cache.slot_at_mut(topo_slot, root_pdx_ent);
    if (!tpl || tpl->total_emitted_nodes != node_cnt) {
        return false;
    }

    // Complete anim_clock-dependent UV scroll & dissolve ship_vars after Stage A + B updated ship_gfx!
    ShipShaderUniforms ship_u = ps.uniforms;
    const float anim_clock = ::mts::sdk::read_field<float>(ship_gfx, v462::CShipGraphicsLayout::kAnimClockOffset);
    const void* root_desc  = read_ptr_field(root_pdx_ent, v462::CPdxEntityLayout::kDescriptorOffset);
    const void* root_cdata = root_desc ? read_ptr_field(root_desc, v462::CPdxEntityDescLayout::kCustomDataOffset) : nullptr;
    ship_u.uv_anim = {0.0f, 1.0f, 0.0f, 1.0f};
    if (root_cdata != nullptr) {
        read_float4_at(ship_gfx, v462::CShipGraphicsLayout::kUvAnim0Offset.bytes(), ship_u.uv_anim);
        (void)eval_custom_data_uv_readonly(root_cdata, anim_clock, &ship_u.uv_anim);
    }
    float mat_ovr = ::mts::sdk::read_field<float>(ship_gfx, v462::CShipGraphicsLayout::kMatOverrideOffset);
    if (root_cdata != nullptr) {
        const float mo = ::mts::sdk::read_field<float>(root_cdata, v462::CPdxEntityCustomDataLayout::kMatOverrideOffset);
        if (mo >= 0.0f) mat_ovr = mo;
    }
    const float dissolve = ::mts::sdk::read_field<float>(ship_gfx, v462::CShipGraphicsLayout::kDissolveRatioOffset);
    ship_u.ship_vars = {mat_ovr, 0.0f, dissolve, 0.0f};

    auto* const tnodes = g_rv2.ship_topo_cache.nodes_arena.data() + tpl->first_node;
    const uint32_t tcnt = tpl->node_count;
    const bool same_slot_as_prev =
        (tpl->last_node_base == node_base &&
         tpl->last_written_seq == g_rv2.prev_frame_seq &&
         g_rv2.prev_frame_seq != 0u);
    const bool has_hist = rv2_has_pose_history(
        g_rv2.has_submitted_in_scene, g_rv2.last_submitted_snap_seq, tpl->last_written_seq);
    const bool seeded_native = !has_hist && (tpl->seeded_from_native_seq == g_rv2.frame_seq);
    const bool reset_pose = !has_hist && !seeded_native;
    const float prev_bake_alpha = seeded_native ? 1.0f : g_rv2.last_rendered_alpha;

    Rv2GpuPoseInput* const dst_p = g_rv2.snapshot.nodes.data() + node_base;
    Rv2Float4x4* const     dst_a = g_rv2.attach_mats.data() + node_base;
    uint32_t written = 0u;
    uint8_t used_attach = 0u;
    uint8_t dirtied_attach = 0u;
    float root_world_pos[3]{};
    ps.sounds.clear();

    for (uint32_t ti = 0u; ti < tcnt; ++ti) {
        FlatNodeTpl& tn = tnodes[ti];
        float pos[3]{};
        Rv2Float4 quat{};
        float uni_scale = 1.0f;

        float lm[16]{};
        read_float16_at(tn.ent, v462::CPdxEntityLayout::kLocalMat0Offset.bytes(), lm);
        if (tn.has_last_lm != 0u && std::memcmp(lm, tn.last_lm, sizeof(lm)) == 0) {
            pos[0]    = tn.cached_pos[0];
            pos[1]    = tn.cached_pos[1];
            pos[2]    = tn.cached_pos[2];
            quat      = tn.cached_quat;
            uni_scale = tn.cached_scale;
            if (reset_pose) {
                tn.prev_pos[0] = pos[0];
                tn.prev_pos[1] = pos[1];
                tn.prev_pos[2] = pos[2];
                tn.prev_quat   = quat;
            } else {
                float new_prev[3]{};
                bake_c0_pos3(tn.prev_pos, tn.cached_pos, prev_bake_alpha, new_prev);
                tn.prev_pos[0] = new_prev[0];
                tn.prev_pos[1] = new_prev[1];
                tn.prev_pos[2] = new_prev[2];
                tn.prev_quat   = bake_c0_quat(tn.prev_quat, tn.cached_quat, prev_bake_alpha);
            }
        } else {
            if (!decompose_stellaris_row_mat4(lm, tn.desc_scale, pos, quat, uni_scale)) {
                return false;
            }
            std::memcpy(tn.last_lm, lm, sizeof(lm));
            tn.has_last_lm = 1u;

            if (reset_pose) {
                tn.prev_pos[0] = pos[0];
                tn.prev_pos[1] = pos[1];
                tn.prev_pos[2] = pos[2];
                tn.prev_quat   = quat;
            } else {
                float new_prev[3]{};
                bake_c0_pos3(tn.prev_pos, tn.cached_pos, prev_bake_alpha, new_prev);
                const float jx = pos[0] - new_prev[0];
                const float jy = pos[1] - new_prev[1];
                const float jz = pos[2] - new_prev[2];
                if (tn.is_root != 0u && (jx * jx + jy * jy + jz * jz) > 40000.0f) {
                    tn.prev_pos[0] = pos[0];
                    tn.prev_pos[1] = pos[1];
                    tn.prev_pos[2] = pos[2];
                    tn.prev_quat   = quat;
                } else {
                    tn.prev_pos[0] = new_prev[0];
                    tn.prev_pos[1] = new_prev[1];
                    tn.prev_pos[2] = new_prev[2];
                    tn.prev_quat   = bake_c0_quat(tn.prev_quat, tn.cached_quat, prev_bake_alpha);
                }
            }
            tn.cached_pos[0] = pos[0];
            tn.cached_pos[1] = pos[1];
            tn.cached_pos[2] = pos[2];
            tn.cached_quat   = quat;
            tn.cached_scale  = uni_scale;
        }

        const uint32_t p_idx = (tn.local_parent_idx == kRv2InvalidParent)
            ? kRv2InvalidParent
            : (node_base + tn.local_parent_idx);
        if (tn.is_root != 0u) {
            root_world_pos[0] = pos[0];
            root_world_pos[1] = pos[1];
            root_world_pos[2] = pos[2];
        }
        if (g_rv2.audio_mgr != nullptr && g_rv2.fn_set_sound_pos != nullptr) {
            const int32_t snd_cnt = ::mts::sdk::read_field<int32_t>(tn.ent, v462::CPdxEntityLayout::kSoundCountOffset);
            if (snd_cnt > 0) {
                const auto* sarr = static_cast<const uint8_t*>(
                    read_ptr_field(tn.ent, v462::CPdxEntityLayout::kSoundArrayOffset));
                if (sarr != nullptr) {
                    for (int32_t si = 0; si < snd_cnt; ++si) {
                        const uint8_t* entry = sarr + static_cast<size_t>(si) * v462::CPdxSoundEntryLayout::kKnownExactSize;
                        void* handle = read_ptr_field(entry, v462::CPdxSoundEntryLayout::kHandleOffset);
                        if (handle != nullptr &&
                            (::mts::sdk::read_field<uint8_t>(handle, v462::CSoundHandleLayout::kPlayingFlagOffset) != 0u ||
                             read_ptr_field(handle, v462::CSoundHandleLayout::kChannelPtrOffset) != nullptr)) {
                            SoundUpdateEntry se{};
                            se.ent    = tn.ent;
                            se.pos[0] = root_world_pos[0];
                            se.pos[1] = root_world_pos[1];
                            se.pos[2] = root_world_pos[2];
                            ps.sounds.push_back(se);
                            break;
                        }
                    }
                }
            }
        }
        if (tn.has_attach != 0u) used_attach = 1u;

        if (tn.sm_count > 0u) {
            Rv2Float4 erosion_v{};
            if (tn.mesh_obj != nullptr) {
                read_float4_at(tn.mesh_obj, v462::CPdxMeshObjectLayout::kObjVarsXOffset.bytes(), erosion_v);
            }
            Rv2Float4 ent_uv   = ship_u.uv_anim;
            Rv2Float4 ent_vars = ship_u.ship_vars;
            if (tn.is_root == 0u && tn.tpl_parent_idx < ti) {
                const float p_mo = tnodes[tn.tpl_parent_idx].eff_mat_ovr;
                if (p_mo >= 0.0f) ent_vars.x = p_mo;
            }
            if (tn.cdata != nullptr) {
                const float mo = ::mts::sdk::read_field<float>(tn.cdata, v462::CPdxEntityCustomDataLayout::kMatOverrideOffset);
                if (mo >= 0.0f) ent_vars.x = mo;
                (void)eval_custom_data_uv_readonly(tn.cdata, anim_clock, &ent_uv);
            }
            tn.eff_mat_ovr = ent_vars.x;

            const uint32_t nflags = (tn.is_root ? kRv2NodeFlagRoot : kRv2NodeFlagTurret) | kRv2NodeFlagVisible;
            for (uint8_t si = 0u; si < tn.sm_count; ++si) {
                Rv2GpuPoseInput& pose = dst_p[written];
                pose.prev_pos_radius = {tn.prev_pos[0], tn.prev_pos[1], tn.prev_pos[2], kConservativeShipRadius};
                pose.curr_pos_scale  = {pos[0], pos[1], pos[2], uni_scale};
                pose.prev_quat       = tn.prev_quat;
                pose.curr_quat       = quat;
                pose.primary_color   = ship_u.primary_color;
                pose.secondary_color = erosion_v;
                pose.obj_vars        = ent_vars;
                pose.emblem_and_uv   = ent_uv;
                pose.parent_index    = p_idx;
                pose.bucket_id       = tn.bucket_ids[si];
                pose.empire_id       = ship_u.empire_id;
                pose.flags           = nflags;
                if (needs_attachment_write(same_slot_as_prev, dst_a[written], tn.attach_mat)) {
                    dst_a[written] = tn.attach_mat;
                    dirtied_attach = 1u;
                }
                ++written;
            }
        } else {
            if (tn.is_root == 0u && tn.tpl_parent_idx < ti) {
                tn.eff_mat_ovr = tnodes[tn.tpl_parent_idx].eff_mat_ovr;
            } else {
                tn.eff_mat_ovr = ship_u.ship_vars.x;
            }
            Rv2GpuPoseInput& pose = dst_p[written];
            pose.prev_pos_radius = {tn.prev_pos[0], tn.prev_pos[1], tn.prev_pos[2], 0.0f};
            pose.curr_pos_scale  = {pos[0], pos[1], pos[2], uni_scale};
            pose.prev_quat       = tn.prev_quat;
            pose.curr_quat       = quat;
            pose.primary_color   = {};
            pose.secondary_color = {};
            pose.obj_vars        = {};
            pose.emblem_and_uv   = {};
            pose.parent_index    = p_idx;
            pose.bucket_id       = 0u;
            pose.empire_id       = ship_u.empire_id;
            pose.flags           = tn.is_root ? kRv2NodeFlagRoot : kRv2NodeFlagTurret;
            if (needs_attachment_write(same_slot_as_prev, dst_a[written], tn.attach_mat)) {
                dst_a[written] = tn.attach_mat;
                dirtied_attach = 1u;
            }
            ++written;
        }
    }

    if (written != node_cnt) return false;
    tpl->last_node_base   = node_base;
    tpl->last_written_seq = g_rv2.frame_seq;

    // Advance entity clocks & sync emitter 64B WorldMats + scales on the worker (100% private to this ship!)
    if (!g_rv2.verify_force_unstamped && tpl->all_emitters_cached != 0u && g_rv2.entity_world != nullptr) {
        const double dt_anim = g_rv2.frame_paused ? 0.0 : static_cast<double>(dt_real);
        advance_subtree_clocks_only(root_pdx_ent, dt_anim, 0.0, false);
        sync_ship_emitters_world_mats(tpl);
    }

    ps.written_nodes  = written;
    ps.used_attach    = used_attach;
    ps.dirtied_attach = dirtied_attach;
    return true;
}

void rv2_par_postpass_merge_ship(int32_t ship_idx, uint16_t topo_slot, void* root_pdx_ent) noexcept {
    if (ship_idx < 0 || static_cast<size_t>(ship_idx) >= s_par_slots.size() || !root_pdx_ent) return;
    const Rv2ParPrewarmSlot& ps = s_par_slots[static_cast<size_t>(ship_idx)];
    ShipTopologyEntry* tpl = g_rv2.ship_topo_cache.slot_at_mut(topo_slot, root_pdx_ent);
    if (!tpl) return;

    if (ps.used_attach != 0u) g_rv2.any_attach_used = true;
    if (ps.dirtied_attach != 0u) g_rv2.attach_dirty = true;
    if (!ps.sounds.empty() && g_rv2.audio_mgr != nullptr && g_rv2.fn_set_sound_pos != nullptr) {
        for (const auto& se : ps.sounds) {
            if (::mts::sdk::read_field<uint8_t>(se.ent, v462::CPdxEntityLayout::kVisibleOffset) != 0u) {
                const int32_t scnt = ::mts::sdk::read_field<int32_t>(se.ent, v462::CPdxEntityLayout::kSoundCountOffset);
                const auto* sarr = static_cast<const uint8_t*>(
                    read_ptr_field(se.ent, v462::CPdxEntityLayout::kSoundArrayOffset));
                const float escale = ::mts::sdk::read_field<float>(se.ent, v462::CPdxEntityLayout::kEntityScaleOffset);
                for (int32_t si = scnt - 1; si >= 0 && sarr != nullptr; --si) {
                    const uint8_t* entry = sarr + static_cast<size_t>(si) * v462::CPdxSoundEntryLayout::kKnownExactSize;
                    void* handle = read_ptr_field(entry, v462::CPdxSoundEntryLayout::kHandleOffset);
                    if (handle != nullptr) {
                        g_rv2.fn_set_sound_pos(g_rv2.audio_mgr, handle, se.pos);
                        write_sdk_field(handle, v462::CSoundHandleLayout::kScaleOffset, escale);
                    }
                }
            }
        }
    }
    const size_t prev_stamped_cnt = g_rv2.stamped_roots.size();
    register_ship_quadtree_ownership(root_pdx_ent, tpl, topo_slot);
    if (g_rv2.stamped_roots.size() > prev_stamped_cnt) {
        s_par_stamped_roots.push_back(root_pdx_ent);
    }
    s_frame_active_roots.push_back(root_pdx_ent);

    ++g_rv2.topo_hits;
    ++g_rv2.ships_owned_total;
    g_rv2.nodes_emitted_total += ps.written_nodes;
}

uint32_t rv2_par_begin_serial_ship(int32_t orig_ship_idx) noexcept {
    (void)orig_ship_idx;
    g_rv2.frame_node_cursor = g_rv2.par_overflow_cursor;
    return g_rv2.par_overflow_cursor;
}

uint32_t rv2_par_end_serial_ship(uint32_t start_base) noexcept {
    const uint32_t end_cur = g_rv2.frame_node_cursor;
    g_rv2.par_overflow_cursor = end_cur;
    return (end_cur >= start_base) ? (end_cur - start_base) : 0u;
}

void rv2_par_end_postpass(
    const uint8_t*  is_par_ship,
    const uint32_t* actual_bases,
    const uint32_t* actual_cnts,
    int32_t         final_active_cnt,
    bool            any_count_changed) noexcept
{
    (void)is_par_ship;
    if (!any_count_changed) {
        g_rv2.frame_node_cursor = g_rv2.par_overflow_cursor;
        return;
    }

    // Linear O(N) compaction & parent_index rebase when any SERIAL_ONLY ship emitted != predicted_nodes
    uint32_t total_final = 0u;
    for (int32_t i = 0; i < final_active_cnt; ++i) {
        total_final += actual_cnts[i];
    }
    total_final = std::min<uint32_t>(total_final, g_rv2.cfg.max_scene_nodes);

    auto& compact_nodes = g_rv2.compact_nodes;
    compact_nodes.resize(total_final);
    g_rv2.compact_attach.resize(total_final);

    uint32_t dst_cur = 0u;
    for (int32_t i = 0; i < final_active_cnt; ++i) {
        const uint32_t cnt = actual_cnts[i];
        if (cnt == 0u) continue;
        const uint32_t src_base = actual_bases[i];
        if (dst_cur + cnt > total_final || src_base + cnt > g_rv2.snapshot.nodes.size()) break;
        for (uint32_t k = 0u; k < cnt; ++k) {
            Rv2GpuPoseInput pose = g_rv2.snapshot.nodes[src_base + k];
            if (pose.parent_index != kRv2InvalidParent) {
                pose.parent_index = dst_cur + (pose.parent_index - src_base);
            }
            compact_nodes[dst_cur + k]  = pose;
            g_rv2.compact_attach[dst_cur + k] = g_rv2.attach_mats[src_base + k];
        }
        dst_cur += cnt;
    }

    compact_nodes.resize(dst_cur);
    g_rv2.snapshot.nodes.swap(compact_nodes);
    g_rv2.use_compact_attach = dst_cur > 0u;
    g_rv2.attach_dirty = true;
    g_rv2.frame_node_cursor = dst_cur;
}

void collect_unstamped_emitters_recursive(
    void*                                        ent,
    std::vector<mts::s9::S9dEmitterVerifyItem>*  out_ems) noexcept
{
    if (!ent || ::mts::sdk::read_field<uint8_t>(ent, v462::CPdxEntityLayout::kHiddenFlagOffset) != 0u) {
        return;
    }
    const int32_t ecnt = ::mts::sdk::read_field<int32_t>(ent, v462::CPdxEntityLayout::kEmitterCountOffset);
    if (ecnt > 0) {
        void* const* earr = static_cast<void* const*>(
            read_ptr_field(ent, v462::CPdxEntityLayout::kEmittersArrayOffset));
        for (int32_t ei = 0; ei < ecnt && earr != nullptr; ++ei) {
            void* const* wrap = static_cast<void* const*>(earr[ei]);
            if (!wrap || !*wrap) continue;
            mts::s9::S9dEmitterVerifyItem item{};
            item.em_obj = *wrap;
            mts::s9::s9d_read_emitter_world_mat(item.em_obj, item.world_mat);
            out_ems->push_back(item);
        }
    }
    const int32_t ccnt = ::mts::sdk::read_field<int32_t>(ent, v462::CPdxEntityLayout::kChildrenCountOffset);
    void* const* carr = (ccnt > 0)
        ? static_cast<void* const*>(read_ptr_field(ent, v462::CPdxEntityLayout::kChildrenArrayOffset))
        : nullptr;
    for (int32_t ci = 0; ci < ccnt && carr != nullptr; ++ci) {
        collect_unstamped_emitters_recursive(carr[ci], out_ems);
    }
}

void collect_stamped_emitters_for_root(
    void*                                        root_ent,
    std::vector<mts::s9::S9dEmitterVerifyItem>*  out_ems) noexcept
{
    if (!root_ent ||
        ::mts::sdk::read_field<uint8_t>(root_ent, v462::CPdxEntityLayout::kVisibleOffset) == 0u ||
        ::mts::sdk::read_field<uint8_t>(root_ent, v462::CPdxEntityLayout::kHiddenFlagOffset) != 0u) {
        return;
    }
    // 1. UpdateAndCullQuadtree (0x010c48f0) depth-0 root emitters
    const int32_t r_ecnt = ::mts::sdk::read_field<int32_t>(root_ent, v462::CPdxEntityLayout::kEmitterCountOffset);
    if (r_ecnt > 0) {
        void* const* r_earr = static_cast<void* const*>(
            read_ptr_field(root_ent, v462::CPdxEntityLayout::kEmittersArrayOffset));
        for (int32_t ei = 0; ei < r_ecnt && r_earr != nullptr; ++ei) {
            void* const* wrap = static_cast<void* const*>(r_earr[ei]);
            if (!wrap || !*wrap) continue;
            mts::s9::S9dEmitterVerifyItem item{};
            item.em_obj = *wrap;
            mts::s9::s9d_read_emitter_world_mat(item.em_obj, item.world_mat);
            out_ems->push_back(item);
        }
    }
    // 2. UpdateAndCullQuadtree (0x010c4940..0x010c4987) loop over root->children[0..ccnt-1] -> hk_EnqueueVisibleRec!
    const int32_t ccnt = ::mts::sdk::read_field<int32_t>(root_ent, v462::CPdxEntityLayout::kChildrenCountOffset);
    void* const* carr = (ccnt > 0)
        ? static_cast<void* const*>(read_ptr_field(root_ent, v462::CPdxEntityLayout::kChildrenArrayOffset))
        : nullptr;
    for (int32_t ci = 0; ci < ccnt && carr != nullptr; ++ci) {
        void* ch = carr[ci];
        if (!ch) continue;
        uint16_t topo_slot = 0xFFFFu;
        const uint8_t flags = g_rv2.owned_entities.lookup_ex(ch, &topo_slot);
        if ((flags & OwnedEntityFlag::kFirstRootChild) != 0u) {
            if ((flags & OwnedEntityFlag::kSubtreeHasEmitters) == 0u) continue;
            ShipTopologyEntry* tpl = g_rv2.ship_topo_cache.slot_by_index_mut(topo_slot);
            if (tpl != nullptr && tpl->all_emitters_cached != 0u) {
                for (uint8_t i = 0u; i < tpl->direct_em_cnt && i < kMaxDirectShipEmitters; ++i) {
                    const DirectEmitterPath& dp = tpl->direct_em_paths[i];
                    if (dp.depth == 0u) continue;
                    void* cur = tpl->root_ent;
                    bool ok = true;
                    for (uint8_t h = 0u; h < dp.depth; ++h) {
                        const int32_t hc = ::mts::sdk::read_field<int32_t>(cur, v462::CPdxEntityLayout::kChildrenCountOffset);
                        void* const* ha = (dp.path[h] >= 0 && dp.path[h] < hc)
                            ? static_cast<void* const*>(read_ptr_field(cur, v462::CPdxEntityLayout::kChildrenArrayOffset))
                            : nullptr;
                        if (!ha || !ha[dp.path[h]]) { ok = false; break; }
                        cur = ha[dp.path[h]];
                        if (::mts::sdk::read_field<uint8_t>(cur, v462::CPdxEntityLayout::kHiddenFlagOffset) != 0u) {
                            ok = false; break;
                        }
                    }
                    if (!ok || cur != dp.expected_ent) continue;
                    const int32_t ecnt = ::mts::sdk::read_field<int32_t>(cur, v462::CPdxEntityLayout::kEmitterCountOffset);
                    void* const* earr = (ecnt > 0)
                        ? static_cast<void* const*>(read_ptr_field(cur, v462::CPdxEntityLayout::kEmittersArrayOffset))
                        : nullptr;
                    for (int32_t ei = 0; ei < ecnt && earr != nullptr; ++ei) {
                        void* const* wrap = static_cast<void* const*>(earr[ei]);
                        if (!wrap || !*wrap) continue;
                        mts::s9::S9dEmitterVerifyItem item{};
                        item.em_obj = *wrap;
                        ::mts::sdk::PdxParticleSysObjView<v462::CPdxParticleSysObjLayout>::from_const_raw(item.em_obj).read_world_mat16(item.world_mat);
                        out_ems->push_back(item);
                    }
                }
            }
        } else if ((flags & OwnedEntityFlag::kOwnedMesh) == 0u) {
            collect_unstamped_emitters_recursive(ch, out_ems);
        }
    }
}

void rv2_verify_save_pre_state() noexcept {
    restore_suppressed_root_meshes();
    g_rv2.ship_topo_cache.save_state(&s_verify_saved.topo);
    s_verify_saved.country_colors          = g_rv2.country_color_cache;
    s_verify_saved.cdata_uvs               = g_rv2.cdata_uv_cache;
    s_verify_saved.frame_seq               = g_rv2.frame_seq;
    s_verify_saved.prev_frame_seq          = g_rv2.prev_frame_seq;
    s_verify_saved.frames_captured         = g_rv2.frames_captured;
    s_verify_saved.last_date_ticks         = g_rv2.last_date_ticks;
    s_verify_saved.last_subtick            = g_rv2.last_subtick;
    s_verify_saved.same_sim_subtick        = g_rv2.same_sim_subtick;
    s_verify_saved.last_rendered_alpha     = g_rv2.last_rendered_alpha;
    s_verify_saved.last_submitted_snap_seq = g_rv2.last_submitted_snap_seq;
    s_verify_saved.has_submitted_in_scene  = g_rv2.has_submitted_in_scene;
    s_verify_saved.ships_owned_total       = g_rv2.ships_owned_total;
    s_verify_saved.ships_fallback_total    = g_rv2.ships_fallback_total;
    s_verify_saved.nodes_emitted_total     = g_rv2.nodes_emitted_total;
    s_verify_saved.buckets_emitted_total   = g_rv2.buckets_emitted_total;
    s_verify_saved.roots_stamped_total     = g_rv2.roots_stamped_total;
    s_verify_saved.ensure_skips            = g_rv2.ensure_skips;
    s_verify_saved.xform_skips             = g_rv2.xform_skips;
    s_verify_saved.vis_skips               = g_rv2.vis_skips;
    s_verify_saved.turret_skips            = g_rv2.turret_skips;
    s_verify_saved.same_subtick_frames     = g_rv2.same_subtick_frames;
    s_verify_saved.topo_hits               = g_rv2.topo_hits;
    s_verify_saved.extract_qpc_sum         = g_rv2.extract_qpc_sum;
    s_verify_saved.pose_qpc_sum            = g_rv2.pose_qpc_sum;
    s_verify_saved.cutover_self_qpc_sum    = g_rv2.cutover_self_qpc_sum;
    g_rv2.verify_in_ref_pass     = true;
    g_rv2.verify_force_unstamped = false; // Run exact same clock/emitter sync in Ref, then compare unstamped vs stamped emitter walk!
}

void rv2_verify_capture_output(
    bool                                        is_ref_unstamped,
    std::vector<uint8_t>*                       out_pose_nodes_bytes,
    std::vector<mts::s9::S9dEmitterVerifyItem>* out_emitters) noexcept
{
    if (out_pose_nodes_bytes) {
        const size_t nb = g_rv2.snapshot.nodes.size() * sizeof(Rv2GpuPoseInput);
        out_pose_nodes_bytes->resize(nb);
        if (nb > 0u) {
            std::memcpy(out_pose_nodes_bytes->data(), g_rv2.snapshot.nodes.data(), nb);
        }
    }
    if (out_emitters) {
        out_emitters->clear();
        const bool em_on = (g_rv2.entity_world == nullptr) ||
            (::mts::sdk::read_field<uint8_t>(g_rv2.entity_world, v462::CPdxEntityWorldLayout::kEmittersEnabledOffset) != 0u);
        if (em_on) {
            for (void* r : g_rv2.stamped_roots) {
                if (is_ref_unstamped) {
                    if (r != nullptr && ::mts::sdk::read_field<uint8_t>(r, v462::CPdxEntityLayout::kVisibleOffset) != 0u) {
                        collect_unstamped_emitters_recursive(r, out_emitters);
                    }
                } else {
                    collect_stamped_emitters_for_root(r, out_emitters);
                }
            }
        }
    }
}

void rv2_verify_capture_par_subset_output(
    uint32_t                                    par_slice_nodes,
    std::vector<uint8_t>*                       out_pose_nodes_bytes,
    std::vector<mts::s9::S9dEmitterVerifyItem>* out_emitters) noexcept
{
    if (out_pose_nodes_bytes) {
        const size_t cnt = std::min<size_t>(static_cast<size_t>(par_slice_nodes), g_rv2.snapshot.nodes.size());
        const size_t nb  = cnt * sizeof(Rv2GpuPoseInput);
        out_pose_nodes_bytes->resize(nb);
        if (nb > 0u) {
            std::memcpy(out_pose_nodes_bytes->data(), g_rv2.snapshot.nodes.data(), nb);
        }
    }
    if (out_emitters) {
        out_emitters->clear();
        const bool em_on = (g_rv2.entity_world == nullptr) ||
            (::mts::sdk::read_field<uint8_t>(g_rv2.entity_world, v462::CPdxEntityWorldLayout::kEmittersEnabledOffset) != 0u);
        if (em_on) {
            for (void* r : s_par_stamped_roots) {
                collect_stamped_emitters_for_root(r, out_emitters);
            }
        }
    }
}

uint32_t rv2_verify_get_cursors(size_t* out_stamped_cnt) noexcept {
    if (out_stamped_cnt) *out_stamped_cnt = g_rv2.stamped_roots.size();
    s_last_cutover_root_ent  = nullptr;
    s_last_cutover_topo_slot = 0xFFFFu;
    return g_rv2.frame_node_cursor;
}

void rv2_verify_ref_record_ship_slice(
    bool                  is_par_ship,
    int32_t               ship_idx,
    uint32_t              par_pred_base,
    uint32_t              node_before,
    size_t                stamped_before,
    std::vector<uint8_t>* io_ref_par_pose_bytes,
    std::vector<void*>*   io_ref_par_stamped_roots) noexcept
{
    const uint32_t node_after    = g_rv2.frame_node_cursor;
    const size_t   stamped_after = g_rv2.stamped_roots.size();
    if (is_par_ship) {
        if (io_ref_par_pose_bytes && node_after > node_before && node_after <= g_rv2.snapshot.nodes.size()) {
            const uint32_t cnt = node_after - node_before;
            const size_t old_sz = io_ref_par_pose_bytes->size();
            io_ref_par_pose_bytes->resize(old_sz + static_cast<size_t>(cnt) * sizeof(Rv2GpuPoseInput));
            for (uint32_t k = 0u; k < cnt; ++k) {
                Rv2GpuPoseInput p = g_rv2.snapshot.nodes[node_before + k];
                if (p.parent_index != kRv2InvalidParent) {
                    p.parent_index = par_pred_base + (p.parent_index - node_before);
                }
                const size_t dst_off = old_sz + static_cast<size_t>(k) * sizeof(Rv2GpuPoseInput);
                std::memcpy(&(*io_ref_par_pose_bytes)[dst_off], &p, sizeof(p));
            }
        }
        if (io_ref_par_stamped_roots && stamped_after > stamped_before) {
            for (size_t s = stamped_before; s < stamped_after; ++s) {
                io_ref_par_stamped_roots->push_back(g_rv2.stamped_roots[s]);
            }
        }
        return;
    }

    if (ship_idx < 0) return;
    if (static_cast<size_t>(ship_idx) >= s_saved_mid_ships.size()) {
        s_saved_mid_ships.resize(static_cast<size_t>(ship_idx) + 1u);
    }
    Rv2VerifyMidShipSaved& ms = s_saved_mid_ships[static_cast<size_t>(ship_idx)];
    ms.nodes.clear();
    ms.attach.clear();
    ms.root_ent    = s_last_cutover_root_ent;
    ms.topo_slot   = s_last_cutover_topo_slot;
    ms.used_attach = g_rv2.any_attach_used;
    ms.owned_ok    = (s_last_cutover_root_ent != nullptr);
    if (node_after > node_before && node_after <= g_rv2.snapshot.nodes.size()) {
        const uint32_t cnt = node_after - node_before;
        ms.nodes.resize(cnt);
        ms.attach.resize(cnt);
        for (uint32_t k = 0u; k < cnt; ++k) {
            Rv2GpuPoseInput p = g_rv2.snapshot.nodes[node_before + k];
            if (p.parent_index != kRv2InvalidParent) {
                p.parent_index = p.parent_index - node_before;
            }
            ms.nodes[k] = p;
            if (node_before + k < g_rv2.attach_mats.size()) {
                ms.attach[k] = g_rv2.attach_mats[node_before + k];
            }
        }
    }
}

void rv2_verify_collect_unstamped_for_roots(
    const std::vector<void*>&                   roots,
    std::vector<mts::s9::S9dEmitterVerifyItem>* out_emitters) noexcept
{
    if (!out_emitters) return;
    out_emitters->clear();
    const bool em_on = (g_rv2.entity_world == nullptr) ||
        (::mts::sdk::read_field<uint8_t>(g_rv2.entity_world, v462::CPdxEntityWorldLayout::kEmittersEnabledOffset) != 0u);
    if (!em_on) return;
    for (void* r : roots) {
        if (r != nullptr && ::mts::sdk::read_field<uint8_t>(r, v462::CPdxEntityLayout::kVisibleOffset) != 0u) {
            collect_unstamped_emitters_recursive(r, out_emitters);
        }
    }
}

void rv2_verify_save_mid_old_wms(const uint8_t* mid_serial_mask, int32_t active_cnt) noexcept {
    s_saved_mid_old_wms.clear();
    s_saved_mid_ships.assign(active_cnt > 0 ? static_cast<size_t>(active_cnt) : 0u, Rv2VerifyMidShipSaved{});
    if (!mid_serial_mask || active_cnt <= 0) return;
    for (const auto& e : s_last_prewarm_old_wms) {
        if (e.ship_idx >= 0 && e.ship_idx < active_cnt && mid_serial_mask[e.ship_idx] != 0u) {
            s_saved_mid_old_wms.push_back(e);
        }
    }
}

void rv2_verify_replay_mid_old_wms() noexcept {
    for (const auto& e : s_saved_mid_old_wms) {
        const uint32_t wm_idx = static_cast<uint32_t>(g_rv2.par_old_wms.size());
        g_rv2.par_old_wms.push_back(e.wm);
        g_rv2.par_old_wm_map.insert(e.ent, e.ship_idx, wm_idx);
    }
}

uint32_t rv2_verify_cand_replay_mid_ship(int32_t ship_idx) noexcept {
    if (ship_idx < 0 || static_cast<size_t>(ship_idx) >= s_saved_mid_ships.size()) return 0u;
    const Rv2VerifyMidShipSaved& ms = s_saved_mid_ships[static_cast<size_t>(ship_idx)];
    const uint32_t cnt = static_cast<uint32_t>(ms.nodes.size());
    const uint32_t base = g_rv2.par_overflow_cursor;
    if (cnt > 0u && base + cnt <= g_rv2.cfg.max_scene_nodes) {
        if (g_rv2.snapshot.nodes.size() < base + cnt) {
            g_rv2.snapshot.nodes.resize(base + cnt);
        }
        if (g_rv2.attach_mats.size() < g_rv2.cfg.max_scene_nodes) {
            g_rv2.attach_mats.resize(g_rv2.cfg.max_scene_nodes);
        }
        for (uint32_t k = 0u; k < cnt; ++k) {
            Rv2GpuPoseInput p = ms.nodes[k];
            if (p.parent_index != kRv2InvalidParent) {
                p.parent_index = base + p.parent_index;
            }
            g_rv2.snapshot.nodes[base + k] = p;
            g_rv2.attach_mats[base + k]    = ms.attach[k];
        }
        g_rv2.attach_dirty        = true;
        if (ms.used_attach) g_rv2.any_attach_used = true;
        g_rv2.par_overflow_cursor = base + cnt;
        g_rv2.frame_node_cursor   = base + cnt;
        g_rv2.nodes_emitted_total += cnt;
    }
    if (ms.owned_ok && ms.root_ent != nullptr) {
        ShipTopologyEntry* tpl = (ms.topo_slot != 0xFFFFu)
            ? g_rv2.ship_topo_cache.slot_at_mut(ms.topo_slot, ms.root_ent)
            : g_rv2.ship_topo_cache.lookup_mut(ms.root_ent);
        if (tpl != nullptr) {
            register_ship_quadtree_ownership(ms.root_ent, tpl, tpl->topo_slot_self);
            ++g_rv2.ships_owned_total;
        }
    }
    return cnt;
}

void rv2_verify_restore_pre_state() noexcept {
    restore_suppressed_root_meshes();
    g_rv2.ship_topo_cache.restore_state(s_verify_saved.topo);
    g_rv2.country_color_cache     = s_verify_saved.country_colors;
    g_rv2.cdata_uv_cache          = s_verify_saved.cdata_uvs;
    g_rv2.frame_seq               = s_verify_saved.frame_seq;
    g_rv2.prev_frame_seq          = s_verify_saved.prev_frame_seq;
    g_rv2.frames_captured         = s_verify_saved.frames_captured;
    g_rv2.last_date_ticks         = s_verify_saved.last_date_ticks;
    g_rv2.last_subtick            = s_verify_saved.last_subtick;
    g_rv2.same_sim_subtick        = s_verify_saved.same_sim_subtick;
    g_rv2.last_rendered_alpha     = s_verify_saved.last_rendered_alpha;
    g_rv2.last_submitted_snap_seq = s_verify_saved.last_submitted_snap_seq;
    g_rv2.has_submitted_in_scene  = s_verify_saved.has_submitted_in_scene;
    g_rv2.ships_owned_total       = s_verify_saved.ships_owned_total;
    g_rv2.ships_fallback_total    = s_verify_saved.ships_fallback_total;
    g_rv2.nodes_emitted_total     = s_verify_saved.nodes_emitted_total;
    g_rv2.buckets_emitted_total   = s_verify_saved.buckets_emitted_total;
    g_rv2.roots_stamped_total     = s_verify_saved.roots_stamped_total;
    g_rv2.ensure_skips            = s_verify_saved.ensure_skips;
    g_rv2.xform_skips             = s_verify_saved.xform_skips;
    g_rv2.vis_skips               = s_verify_saved.vis_skips;
    g_rv2.turret_skips            = s_verify_saved.turret_skips;
    g_rv2.same_subtick_frames     = s_verify_saved.same_subtick_frames;
    g_rv2.topo_hits               = s_verify_saved.topo_hits;
    g_rv2.extract_qpc_sum         = s_verify_saved.extract_qpc_sum;
    g_rv2.pose_qpc_sum            = s_verify_saved.pose_qpc_sum;
    g_rv2.cutover_self_qpc_sum    = s_verify_saved.cutover_self_qpc_sum;
    g_rv2.owned_entities.clear_fast();
    g_rv2.stamped_roots.clear();
    s_par_stamped_roots.clear();
    g_rv2.in_frame                = false;
    g_rv2.active_pose_ship_root   = nullptr;
    g_rv2.active_pose_last_root   = nullptr;
    g_rv2.active_pose_last_tpl    = nullptr;
    g_rv2.active_pose_last_slot   = 0xFFFFu;
    g_rv2.has_saved_root_prev     = false;
    g_rv2.snapshot_ready          = false;
    g_rv2.verify_in_ref_pass      = false;
    g_rv2.verify_force_unstamped  = false;
    s_last_ship_gfx               = nullptr;
    s_last_ship_design_idx        = -1;
}

OptModuleResult init_rv2_scene_bridge(const MtContext& ctx) noexcept {
    OptModuleResult out{};
    out.name = "rv2_scene";

    g_rv2.active.store(false, std::memory_order_release);
    g_rv2.installed       = false;
    g_rv2.hooks_installed = false;
    g_rv2.exe_base        = ctx.exe_base;
    g_rv2.log_fn          = ctx.log_fn;

    uint32_t ts = 0u, img_sz = 0u;
    const bool is_v462 = read_pe_identity(ctx.exe_base, &ts, &img_sz) &&
                         (ts == kPeTimeDateStamp) && (img_sz == kPeSizeOfImage);

    g_rv2.cfg = load_rv2_config(is_v462, false);
    if (!g_rv2.cfg.enable || !g_rv2.cfg.gpu_scene) {
        std::snprintf(out.summary, sizeof(out.summary), "disabled (MTS_RV2_ENABLE=%d GPUSCENE=%d)",
                      g_rv2.cfg.enable ? 1 : 0, g_rv2.cfg.gpu_scene ? 1 : 0);
        return out;
    }
    out.enabled = true;

    if (!is_v462) {
        std::snprintf(out.summary, sizeof(out.summary), "passthrough (non-v462 ts=0x%08x sz=0x%08x)", ts, img_sz);
        return out;
    }

    // Resolve read-only engine helper pointers
    g_rv2.fn_mat4_mul_inplace = reinterpret_cast<FnMat4MulInPlace>(ctx.exe_base + kRvaMat4MulInPlace);
    g_rv2.fn_update_time_var  = reinterpret_cast<FnUpdateEntityTimeVar>(ctx.exe_base + kRvaUpdateEntityTimeVar);
    g_rv2.fn_compute_primary  = reinterpret_cast<FnComputePrimaryColor>(ctx.exe_base + kRvaComputePrimaryColor);
    g_rv2.fn_get_color_src    = reinterpret_cast<FnGetShipColorSrc>(ctx.exe_base + kRvaGetShipColorSrc);
    g_rv2.fn_copy_color_unif  = reinterpret_cast<FnCopyColorUniforms>(ctx.exe_base + kRvaCopyColorUniforms);
    g_rv2.fn_update_fade      = reinterpret_cast<FnUpdateEntityFade>(ctx.exe_base + kRvaUpdateEntityFade);
    g_rv2.fn_set_sound_pos    = reinterpret_cast<FnSetSoundPosition>(ctx.exe_base + kRvaSetSoundPosition);

    // Pre-reserve host staging buffers (0 steady-state heap allocations)
    g_rv2.owned_entities.init();
    g_rv2.mesh_bucket_cache.init();
    g_rv2.ship_color_cache.init();
    g_rv2.ship_topo_cache.init();
    g_rv2.entity_parent_map.init();
    g_rv2.par_old_wm_map.init();
    g_rv2.par_old_wms.reserve(65536u);
    g_rv2.snapshot.reserve_capacities(g_rv2.cfg.max_scene_nodes, g_rv2.cfg.max_scene_buckets, 0u);
    g_rv2.attach_mats.reserve(g_rv2.cfg.max_scene_nodes);
    g_rv2.stamped_roots.reserve(16384u);
    g_rv2.frame_emitter_jobs.reserve(16384u);
    g_rv2.suppressed_root_meshes.reserve(16384u);
    g_rv2.frame_bucket_keys.reserve(g_rv2.cfg.max_scene_buckets);
    g_rv2.persistent_bucket_descs.reserve(g_rv2.cfg.max_scene_buckets);
    g_rv2.country_color_cache.reserve(64u);
    g_scratch.nodes.reserve(128u);
    g_scratch.tpl_nodes.reserve(128u);
    g_scratch.tpl_emits.reserve(16u);
    g_scratch.entities.reserve(128u);
    g_scratch.entity_has_emitters.reserve(128u);

    // Ensure 0x01c45740 DrawBatch bridge is installed (zero RVA overlap with opt_mesh_dyn_cb!)
    if (!mts::mesh_cb::is_opt_mesh_dyn_cb_installed()) {
        if (!mts::mesh_cb::install_mesh_draw_batch_bridge_only(ctx)) {
            out.hooks_failed = 1u;
            std::snprintf(out.summary, sizeof(out.summary), "failed to install DrawBatch bridge");
            return out;
        }
    }

    // Install exclusive verified detours (0 RVA overlap across all 45+ modules!)
    const HookTxMark tx = mts_hook_tx_begin();
    uint32_t ok = 0u, fail = 0u;

    if (mts_install_detour(
            "Rv2_UpdateRecursive",
            ctx.exe_base + kRvaUpdateRecursive,
            reinterpret_cast<void*>(&hk_UpdateRecursive),
            reinterpret_cast<void**>(&g_rv2.orig_update_recursive),
            kSigUpdateRecursive,
            sizeof(kSigUpdateRecursive))) {
        ++ok;
    } else {
        ++fail;
    }

    if (fail == 0u && mts_install_detour(
            "Rv2_EnqueueVisibleRec",
            ctx.exe_base + kRvaEnqueueVisibleRec,
            reinterpret_cast<void*>(&hk_EnqueueVisibleRec),
            reinterpret_cast<void**>(&g_rv2.orig_enqueue_visible),
            kSigEnqueueVisibleRec,
            sizeof(kSigEnqueueVisibleRec))) {
        ++ok;
    } else if (fail == 0u) {
        ++fail;
    }

    if (fail == 0u && mts_install_detour(
            "Rv2_SetLocalTransform",
            ctx.exe_base + kRvaSetLocalTransform,
            reinterpret_cast<void*>(&hk_SetLocalTransform),
            reinterpret_cast<void**>(&g_rv2.orig_set_local_xform),
            kSigSetLocalTransform,
            sizeof(kSigSetLocalTransform))) {
        ++ok;
    } else if (fail == 0u) {
        ++fail;
    }

    if (fail == 0u && mts_install_detour(
            "Rv2_GetShipTargetHitPos",
            ctx.exe_base + kRvaGetShipTargetHitPos,
            reinterpret_cast<void*>(&hk_GetShipTargetHitPos),
            reinterpret_cast<void**>(&g_rv2.orig_get_ship_target_hit_pos),
            kSigGetShipTargetHitPos,
            sizeof(kSigGetShipTargetHitPos))) {
        ++ok;
    } else if (fail == 0u) {
        ++fail;
    }

    if (fail == 0u && mts_install_detour(
            "Rv2_GetLocatorWorldMat",
            ctx.exe_base + kRvaGetLocatorWorldMat,
            reinterpret_cast<void*>(&hk_GetLocatorWorldMat),
            reinterpret_cast<void**>(&g_rv2.orig_get_locator_world_mat),
            kSigGetLocatorWorldMat,
            sizeof(kSigGetLocatorWorldMat))) {
        ++ok;
    } else if (fail == 0u) {
        ++fail;
    }

    if (fail == 0u && mts_install_detour(
            "Rv2_SetVisibleRecursive",
            ctx.exe_base + kRvaSetVisibleRecursive,
            reinterpret_cast<void*>(&hk_SetVisibleRecursive),
            reinterpret_cast<void**>(&g_rv2.orig_set_visible_rec),
            kSigSetVisibleRecursive,
            sizeof(kSigSetVisibleRecursive))) {
        ++ok;
    } else if (fail == 0u) {
        ++fail;
    }

    if (fail == 0u && mts_install_detour(
            "Rv2_BeamMgrAddBeam",
            ctx.exe_base + kRvaBeamMgrAddBeam,
            reinterpret_cast<void*>(&hk_BeamMgrAddBeam),
            reinterpret_cast<void**>(&g_rv2.orig_beam_mgr_add),
            kSigBeamMgrAddBeam,
            sizeof(kSigBeamMgrAddBeam))) {
        ++ok;
    } else if (fail == 0u) {
        ++fail;
    }

    if (fail == 0u && mts_install_detour(
            "Rv2_GetMuzzlePos",
            ctx.exe_base + kRvaGetMuzzlePos,
            reinterpret_cast<void*>(&hk_GetMuzzlePos),
            reinterpret_cast<void**>(&g_rv2.orig_get_muzzle_pos),
            kSigGetMuzzlePos,
            sizeof(kSigGetMuzzlePos))) {
        ++ok;
    } else if (fail == 0u) {
        ++fail;
    }

    if (fail == 0u && mts_install_detour(
            "Rv2_UpdateSectionTurrets",
            ctx.exe_base + kRvaUpdateSectionTurrets,
            reinterpret_cast<void*>(&hk_UpdateSectionTurrets),
            reinterpret_cast<void**>(&g_rv2.orig_update_sec_turrets),
            kSigUpdateSectionTurrets,
            sizeof(kSigUpdateSectionTurrets))) {
        ++ok;
    } else if (fail == 0u) {
        ++fail;
    }

    if (fail > 0u) {
        mts_hook_tx_rollback(tx);
        out.hooks_ok     = 0u;
        out.hooks_failed = fail;
        std::snprintf(out.summary, sizeof(out.summary), "rolled back (%u hook failures)", fail);
        return out;
    }

    mts::s9::set_s9d_beam_add_trampoline(g_rv2.orig_beam_mgr_add);
    if (g_rv2.cfg.ship_par) {
        const mts::CpuTopologyInfo topo = mts::query_cpu_topology();
        mts::s9::S9dShipParConfig pcfg{};
        pcfg.enable              = true;
        pcfg.threads             = g_rv2.cfg.ship_par_threads;
        pcfg.verify_stride       = g_rv2.cfg.ship_par_verify;
        pcfg.primary_core_mask   = topo.is_hybrid_pe ? topo.p_core_mask : topo.vcache_ccd_mask;
        pcfg.secondary_core_mask = topo.is_hybrid_pe ? topo.e_core_mask : topo.other_ccd_mask;
        // NEVER call CreateThread inside DllMain(DLL_PROCESS_ATTACH) loader lock!
        // Lazily spawn S9dShipParPool worker threads on first in-game frame.
        mts::s9::set_s9d_ship_par_config(pcfg, /*start_workers_immediately=*/false);
    } else {
        mts::s9::set_s9d_ship_par_config({}, /*start_workers_immediately=*/false);
    }

    mts::mesh_cb::set_mesh_draw_batch_post_hook(&rv2_on_post_opaque_draw_batch);
    g_rv2.screenshot_path[0]  = '\0';
    g_rv2.screenshot_dir[0]   = '\0';
    g_rv2.screenshot_done     = false;
    g_rv2.trace_poses = mts::rv2::detail::read_env_bool("MTS_RV2_POSE_TRACE", false);
    g_rv2.seq_burst_saved[0]  = 0u;
    g_rv2.seq_burst_saved[1]  = 0u;
    g_rv2.seq_burst_saved[2]  = 0u;
    g_rv2.present_frames_seen = 0u;
    const bool has_ss_path =
        (GetEnvironmentVariableA("MTS_RV2_SCREENSHOT_PATH", g_rv2.screenshot_path, static_cast<DWORD>(sizeof(g_rv2.screenshot_path))) > 0u &&
         g_rv2.screenshot_path[0] != '\0');
    const bool has_ss_dir =
        (GetEnvironmentVariableA("MTS_RV2_SCREENSHOT_DIR", g_rv2.screenshot_dir, static_cast<DWORD>(sizeof(g_rv2.screenshot_dir))) > 0u &&
         g_rv2.screenshot_dir[0] != '\0');
    if (has_ss_path || has_ss_dir) {
        mts::mesh_cb::set_mesh_present_pre_hook(&rv2_on_present_pre_hook);
    } else {
        mts::mesh_cb::set_mesh_present_pre_hook(nullptr);
    }
    const mts::s9::S9dRv2SceneHooks s9d_hooks{
        &on_ship_mgr_begin_frame,
        &rv2_on_leave_or_switch_system,
        &on_ship_destroyed,
        &try_skip_ensure_entities,
        &on_pose_scope,
        &try_ship_gpu_cutover,
        &on_ship_mgr_end_frame,
        &rv2_par_begin_prepass,
        &rv2_par_prewarm_ship,
        &rv2_par_commit_slices,
        &rv2_par_enter_worker_ship,
        &rv2_par_leave_worker_ship,
        &rv2_par_run_section_turrets,
        &rv2_par_cutover_ship_worker,
        &rv2_par_postpass_merge_ship,
        &rv2_par_begin_serial_ship,
        &rv2_par_end_serial_ship,
        &rv2_par_end_postpass,
        &rv2_verify_save_pre_state,
        &rv2_verify_capture_output,
        &rv2_verify_restore_pre_state,
        &rv2_verify_capture_par_subset_output,
        &rv2_verify_get_cursors,
        &rv2_verify_ref_record_ship_slice,
        &rv2_verify_collect_unstamped_for_roots,
        &rv2_verify_save_mid_old_wms,
        &rv2_verify_replay_mid_old_wms,
        &rv2_verify_cand_replay_mid_ship,
        &rv2_can_finish_pose,
        &rv2_par_check_pose,
    };
    mts::s9::set_s9d_rv2_scene_hooks(&s9d_hooks);

    g_rv2.hooks_installed = true;
    g_rv2.installed       = true;
    g_rv2.active.store(true, std::memory_order_release);

    out.installed    = true;
    out.hooks_ok     = ok;
    out.hooks_failed = 0u;
    std::snprintf(
        out.summary, sizeof(out.summary),
        "gpuscene=1 ship_par=%d(t=%u,v=%u) max_nodes=%u max_buckets=%u hooks=%u",
        g_rv2.cfg.ship_par ? 1 : 0,
        mts::s9::get_s9d_ship_par_stats().total_threads,
        g_rv2.cfg.ship_par_verify,
        g_rv2.cfg.max_scene_nodes, g_rv2.cfg.max_scene_buckets, ok);
    return out;
}

void shutdown_rv2_scene_bridge(bool process_terminating) noexcept {
    if (!g_rv2.installed) return;
    g_rv2.active.store(false, std::memory_order_release);
    mts::s9::set_s9d_rv2_scene_hooks(nullptr);
    if (!process_terminating) {
        mts::s9::set_s9d_ship_par_config({});
    }
    mts::s9::set_s9d_beam_add_trampoline(nullptr);
    mts::mesh_cb::set_mesh_draw_batch_post_hook(nullptr);
    mts::mesh_cb::set_mesh_present_pre_hook(nullptr);
    restore_suppressed_root_meshes();

    if (g_rv2.log_fn) {
        g_rv2.log_fn("RV2 POSE_PRECHECK accepted=%llu rechecked=%llu mismatches=%llu",
            static_cast<unsigned long long>(g_rv2.pose_checks),
            static_cast<unsigned long long>(g_rv2.pose_rechecks),
            static_cast<unsigned long long>(g_rv2.pose_disagreements));
        g_rv2.log_fn("RV2 ATTACHMENT checked=%llu repaired=%llu",
            static_cast<unsigned long long>(g_attach_checks.load(std::memory_order_relaxed)),
            static_cast<unsigned long long>(g_attach_repairs.load(std::memory_order_relaxed)));
        if (g_rv2.cfg.ship_par_verify > 0u) {
            const auto pst = mts::s9::get_s9d_ship_par_stats();
            g_rv2.log_fn(
                "RV2 SHIP_PAR_VERIFY frames=%llu ships=%llu mismatches=%llu",
                static_cast<unsigned long long>(pst.verify_frames),
                static_cast<unsigned long long>(pst.verify_ships),
                static_cast<unsigned long long>(pst.verify_mismatches));
        }
        const double freq_ms = static_cast<double>(rv2_qpc_freq()) / 1000.0;
        g_rv2.log_fn(
            "RV2 GPUSCENE SHUTDOWN frames_cap=%llu frames_sub=%llu ships_ok=%llu ships_fb=%llu "
            "(wu=%llu clk=%llu exp=%llu c108=%llu anm=%llu aty=%llu lbn=%llu otr=%llu mtr=%llu bon=%llu smf=%llu vb1=%llu bsd=%llu shd=%llu mtx=%llu cap=%llu) "
            "nodes=%llu buckets=%llu stamped=%llu rec_sk=%llu enq_sk=%llu ens_sk=%llu xf_sk=%llu vis_sk=%llu tur_sk=%llu same_st=%llu topo_h=%llu sw=%llu evict=%llu dem_mis=%llu ext_avg=%.2fms pose_avg=%.2fms cut_avg=%.2fms sub_avg=%.2fms",
            static_cast<unsigned long long>(g_rv2.frames_captured),
            static_cast<unsigned long long>(g_rv2.frames_submitted),
            static_cast<unsigned long long>(g_rv2.ships_owned_total),
            static_cast<unsigned long long>(g_rv2.ships_fallback_total),
            static_cast<unsigned long long>(g_rv2.fb_warmup),
            static_cast<unsigned long long>(g_rv2.fb_cloaked_or_mode),
            static_cast<unsigned long long>(g_rv2.fb_flg_exp),
            static_cast<unsigned long long>(g_rv2.fb_flg_c108),
            static_cast<unsigned long long>(g_rv2.fb_flg_anim),
            static_cast<unsigned long long>(g_rv2.fb_skn_atype),
            static_cast<unsigned long long>(g_rv2.fb_skn_locbone),
            static_cast<unsigned long long>(g_rv2.fb_skn_objtr),
            static_cast<unsigned long long>(g_rv2.fb_skn_mdltr),
            static_cast<unsigned long long>(g_rv2.fb_skn_bone),
            static_cast<unsigned long long>(g_rv2.fb_skn_smflag),
            static_cast<unsigned long long>(g_rv2.fb_skn_vb1),
            static_cast<unsigned long long>(g_rv2.fb_skn_bsds),
            static_cast<unsigned long long>(g_rv2.fb_shader_unsupported),
            static_cast<unsigned long long>(g_rv2.fb_matrix_or_tex),
            static_cast<unsigned long long>(g_rv2.fb_capacity),
            static_cast<unsigned long long>(g_rv2.nodes_emitted_total),
            static_cast<unsigned long long>(g_rv2.buckets_emitted_total),
            static_cast<unsigned long long>(g_rv2.roots_stamped_total),
            static_cast<unsigned long long>(g_rv2.update_rec_skips),
            static_cast<unsigned long long>(g_rv2.enqueue_vis_skips),
            static_cast<unsigned long long>(g_rv2.ensure_skips),
            static_cast<unsigned long long>(g_rv2.xform_skips),
            static_cast<unsigned long long>(g_rv2.vis_skips),
            static_cast<unsigned long long>(g_rv2.turret_skips),
            static_cast<unsigned long long>(g_rv2.same_subtick_frames),
            static_cast<unsigned long long>(g_rv2.topo_hits),
            static_cast<unsigned long long>(g_rv2.scene_switches_total),
            static_cast<unsigned long long>(g_rv2.ships_evicted_total),
            static_cast<unsigned long long>(g_rv2.direct_em_mismatches),
            (g_rv2.frames_captured > 0u && freq_ms > 0.0)
                ? (static_cast<double>(g_rv2.extract_qpc_sum) / (freq_ms * static_cast<double>(g_rv2.frames_captured)))
                : 0.0,
            (g_rv2.frames_captured > 0u && freq_ms > 0.0)
                ? (static_cast<double>(g_rv2.pose_qpc_sum) / (freq_ms * static_cast<double>(g_rv2.frames_captured)))
                : 0.0,
            (g_rv2.frames_captured > 0u && freq_ms > 0.0)
                ? (static_cast<double>(g_rv2.cutover_self_qpc_sum) / (freq_ms * static_cast<double>(g_rv2.frames_captured)))
                : 0.0,
            (g_rv2.frames_submitted > 0u && freq_ms > 0.0)
                ? (static_cast<double>(g_rv2.submit_qpc_sum) / (freq_ms * static_cast<double>(g_rv2.frames_submitted)))
                : 0.0);
    }

    g_rv2.reset_device_caches(!process_terminating);
    g_rv2.installed = false;
}

void append_rv2_scene_bridge_json(char* buf, size_t buf_cap, size_t* pos) noexcept {
    mts::mts_json_appendf(
        buf, buf_cap, pos,
        "{\"enabled\": %s, \"installed\": %s, \"frames_submitted\": %llu, "
        "\"ships_owned\": %llu, \"ships_fallback\": %llu, \"nodes_emitted\": %llu, "
        "\"buckets_emitted\": %llu, \"roots_stamped\": %llu}",
        g_rv2.cfg.gpu_scene ? "true" : "false",
        g_rv2.installed ? "true" : "false",
        static_cast<unsigned long long>(g_rv2.frames_submitted),
        static_cast<unsigned long long>(g_rv2.ships_owned_total),
        static_cast<unsigned long long>(g_rv2.ships_fallback_total),
        static_cast<unsigned long long>(g_rv2.nodes_emitted_total),
        static_cast<unsigned long long>(g_rv2.buckets_emitted_total),
        static_cast<unsigned long long>(g_rv2.roots_stamped_total));
}

#ifdef _MSC_VER
#pragma warning(pop)
#endif

} // namespace mts::rv2::bridge
