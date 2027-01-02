#include "rv2_pipeline_controller.h"
#include "mts_sdk/units.h"
#include "win64_v462_9281/layouts.g.h"

#include <algorithm>
#include <cmath>
#include <cstring>
#include <intrin.h>
#include <new>
#include <xmmintrin.h>

namespace mts::rv2 {

// Marks Clausewitz v4.6.2 (9281) `SGfxContext` (688 B) cached state slots dirty after
// `ImmediateContext::ExecuteCommandList(cl, FALSE)` or custom D3D11 pass execution.
// Verified offsets (`CUTOVER_OFFSETS.md` §4 & `SGfxContextLayout`):
//   +0x020..0x09F: PS SRV cache[16]     (128 B)
//   +0x0A0..0x11F: PS Sampler cache[16] (128 B)
//   +0x120..0x19F: VS SRV cache[16]     (128 B)
//   +0x1A0..0x21F: VS Sampler cache[16] (128 B)
//   +0x220       : current_shader_prog  (8 B)
//   +0x228       : current_blend_state  (8 B)
//   +0x230       : current_ds_state     (8 B)
//   +0x238       : current_rs_state     (8 B)
//   +0x240       : current_topology     (4 B)
inline void invalidate_sgfx_context_cache(void* sgfx_ctx) noexcept {
    if (!sgfx_ctx) return;
    using SGfx = ::mts::sdk::gen::win64_v462_9281::SGfxContextLayout;
    auto* base = static_cast<uint8_t*>(sgfx_ctx);
    std::memset(base + SGfx::kPsSrvCacheBaseOffset.bytes(), 0, 16u * sizeof(std::uintptr_t));
    std::memset(base + SGfx::kPsSamplerCacheBaseOffset.bytes(), 0, 16u * sizeof(std::uintptr_t));
    std::memset(base + SGfx::kVsSrvCacheBaseOffset.bytes(), 0, 16u * sizeof(std::uintptr_t));
    std::memset(base + SGfx::kVsSamplerCacheBaseOffset.bytes(), 0, 16u * sizeof(std::uintptr_t));
    auto write_val = [](void* p, ::mts::sdk::ByteOffset off, auto val) noexcept {
        std::memcpy(static_cast<uint8_t*>(p) + off.bytes(), &val, sizeof(val));
    };
    write_val(sgfx_ctx, SGfx::kCurrentShaderProgOffset, SGfx::CurrentShaderProgValueType{0u});
    write_val(sgfx_ctx, SGfx::kCurrentBlendStateOffset, SGfx::CurrentBlendStateValueType{0u});
    write_val(sgfx_ctx, SGfx::kCurrentDepthStencilStateOffset, SGfx::CurrentDepthStencilStateValueType{0u});
    write_val(sgfx_ctx, SGfx::kCurrentRasterizerStateOffset, SGfx::CurrentRasterizerStateValueType{0u});
    write_val(sgfx_ctx, SGfx::kCurrentTopologyOffset, SGfx::CurrentTopologyValueType{0u});
}

namespace {

using SetThreadDescriptionFn = HRESULT(WINAPI*)(HANDLE, PCWSTR);

inline void try_name_worker_thread(HANDLE h_thread, const wchar_t* name) noexcept {
    if (!h_thread || !name) return;
    const HMODULE k32 = ::GetModuleHandleW(L"kernel32.dll");
    if (!k32) return;
    const auto fn = reinterpret_cast<SetThreadDescriptionFn>(
        reinterpret_cast<void*>(::GetProcAddress(k32, "SetThreadDescription")));
    if (fn) {
        (void)fn(h_thread, name);
    }
}

inline void ordered_unique_insert(std::vector<uint32_t>& vec, uint32_t id) {
    const auto it = std::lower_bound(vec.begin(), vec.end(), id);
    if (it == vec.end() || *it != id) {
        vec.insert(it, id);
    }
}

inline void ordered_unique_erase(std::vector<uint32_t>& vec, uint32_t id) noexcept {
    const auto it = std::lower_bound(vec.begin(), vec.end(), id);
    if (it != vec.end() && *it == id) {
        vec.erase(it);
    }
}

struct Affine3x4 {
    Rv2Float4 r0{ 1.0f, 0.0f, 0.0f, 0.0f };
    Rv2Float4 r1{ 0.0f, 1.0f, 0.0f, 0.0f };
    Rv2Float4 r2{ 0.0f, 0.0f, 1.0f, 0.0f };
    float     approx_scale = 1.0f;
};

inline Rv2Float4 quat_slerp_unit(Rv2Float4 q0, Rv2Float4 q1, float t) noexcept {
    float dot = q0.x * q1.x + q0.y * q1.y + q0.z * q1.z + q0.w * q1.w;
    if (dot < 0.0f) {
        dot  = -dot;
        q1.x = -q1.x;
        q1.y = -q1.y;
        q1.z = -q1.z;
        q1.w = -q1.w;
    }

    float w0 = 1.0f - t;
    float w1 = t;
    if (dot < 0.9995f) {
        const float clamped_dot = (dot > 1.0f) ? 1.0f : dot;
        const float theta       = std::acos(clamped_dot);
        const float sin_theta   = std::sin(theta);
        if (sin_theta > 1e-6f) {
            const float inv_sin = 1.0f / sin_theta;
            w0 = std::sin((1.0f - t) * theta) * inv_sin;
            w1 = std::sin(t * theta) * inv_sin;
        }
    }

    Rv2Float4 out{
        q0.x * w0 + q1.x * w1,
        q0.y * w0 + q1.y * w1,
        q0.z * w0 + q1.z * w1,
        q0.w * w0 + q1.w * w1,
    };
    const float len2 = out.x * out.x + out.y * out.y + out.z * out.z + out.w * out.w;
    if (len2 > 1e-12f) {
        const float inv_len = 1.0f / std::sqrt(len2);
        out.x *= inv_len;
        out.y *= inv_len;
        out.z *= inv_len;
        out.w *= inv_len;
    } else {
        out = { 0.0f, 0.0f, 0.0f, 1.0f };
    }
    return out;
}

inline Affine3x4 compose_trs_3x4(const Rv2GpuPoseInput& n, float alpha) noexcept {
    const float tx = n.prev_pos_radius.x + (n.curr_pos_scale.x - n.prev_pos_radius.x) * alpha;
    const float ty = n.prev_pos_radius.y + (n.curr_pos_scale.y - n.prev_pos_radius.y) * alpha;
    const float tz = n.prev_pos_radius.z + (n.curr_pos_scale.z - n.prev_pos_radius.z) * alpha;
    const float s  = (n.curr_pos_scale.w > 1e-6f) ? n.curr_pos_scale.w : 1.0f;

    const Rv2Float4 q = quat_slerp_unit(n.prev_quat, n.curr_quat, alpha);
    const float xx = q.x * q.x;
    const float yy = q.y * q.y;
    const float zz = q.z * q.z;
    const float xy = q.x * q.y;
    const float xz = q.x * q.z;
    const float yz = q.y * q.z;
    const float wx = q.w * q.x;
    const float wy = q.w * q.y;
    const float wz = q.w * q.z;

    Affine3x4 m{};
    m.r0 = { (1.0f - 2.0f * (yy + zz)) * s, (2.0f * (xy - wz)) * s,        (2.0f * (xz + wy)) * s,        tx };
    m.r1 = { (2.0f * (xy + wz)) * s,        (1.0f - 2.0f * (xx + zz)) * s, (2.0f * (yz - wx)) * s,        ty };
    m.r2 = { (2.0f * (xz - wy)) * s,        (2.0f * (yz + wx)) * s,        (1.0f - 2.0f * (xx + yy)) * s, tz };
    m.approx_scale = s;
    return m;
}

inline Affine3x4 mul_affine_3x4(const Affine3x4& p, const Affine3x4& c) noexcept {
    Affine3x4 out{};
    out.r0 = {
        p.r0.x * c.r0.x + p.r0.y * c.r1.x + p.r0.z * c.r2.x,
        p.r0.x * c.r0.y + p.r0.y * c.r1.y + p.r0.z * c.r2.y,
        p.r0.x * c.r0.z + p.r0.y * c.r1.z + p.r0.z * c.r2.z,
        p.r0.x * c.r0.w + p.r0.y * c.r1.w + p.r0.z * c.r2.w + p.r0.w,
    };
    out.r1 = {
        p.r1.x * c.r0.x + p.r1.y * c.r1.x + p.r1.z * c.r2.x,
        p.r1.x * c.r0.y + p.r1.y * c.r1.y + p.r1.z * c.r2.y,
        p.r1.x * c.r0.z + p.r1.y * c.r1.z + p.r1.z * c.r2.z,
        p.r1.x * c.r0.w + p.r1.y * c.r1.w + p.r1.z * c.r2.w + p.r1.w,
    };
    out.r2 = {
        p.r2.x * c.r0.x + p.r2.y * c.r1.x + p.r2.z * c.r2.x,
        p.r2.x * c.r0.y + p.r2.y * c.r1.y + p.r2.z * c.r2.y,
        p.r2.x * c.r0.z + p.r2.y * c.r1.z + p.r2.z * c.r2.z,
        p.r2.x * c.r0.w + p.r2.y * c.r1.w + p.r2.z * c.r2.w + p.r2.w,
    };
    out.approx_scale = p.approx_scale * c.approx_scale;
    return out;
}

inline bool sphere_inside_frustum(
    const Rv2Float4 planes[6],
    bool            frustum_active,
    float           wx,
    float           wy,
    float           wz,
    float           radius) noexcept {
    if (!frustum_active) return true;
    const float r = (radius > 0.0f) ? radius : 0.0f;
    for (uint32_t i = 0u; i < 6u; ++i) {
        const Rv2Float4& pl = planes[i];
        const float n2 = pl.x * pl.x + pl.y * pl.y + pl.z * pl.z;
        if (n2 < 1e-8f) continue;
        const float dist = pl.x * wx + pl.y * wy + pl.z * wz + pl.w;
        if (dist < -r) {
            return false;
        }
    }
    return true;
}

struct QpcInterval {
    int64_t lo = 0;
    int64_t hi = 0;
};

inline void merge_intervals_inplace(std::vector<QpcInterval>& ivs) {
    if (ivs.empty()) return;
    std::sort(ivs.begin(), ivs.end(), [](const QpcInterval& a, const QpcInterval& b) noexcept {
        return (a.lo != b.lo) ? (a.lo < b.lo) : (a.hi < b.hi);
    });
    size_t out_idx = 0u;
    for (size_t i = 1u; i < ivs.size(); ++i) {
        if (ivs[i].lo <= ivs[out_idx].hi) {
            if (ivs[i].hi > ivs[out_idx].hi) {
                ivs[out_idx].hi = ivs[i].hi;
            }
        } else {
            ++out_idx;
            ivs[out_idx] = ivs[i];
        }
    }
    ivs.resize(out_idx + 1u);
}

inline int64_t sum_intervals(const std::vector<QpcInterval>& ivs) noexcept {
    int64_t acc = 0;
    for (const auto& iv : ivs) {
        if (iv.hi > iv.lo) acc += (iv.hi - iv.lo);
    }
    return acc;
}

inline int64_t intersect_merged_intervals(
    const std::vector<QpcInterval>& a,
    const std::vector<QpcInterval>& b) noexcept {
    int64_t acc = 0;
    size_t ia = 0u;
    size_t ib = 0u;
    while (ia < a.size() && ib < b.size()) {
        acc += rv2_overlap_qpc(a[ia].lo, a[ia].hi, b[ib].lo, b[ib].hi);
        if (a[ia].hi < b[ib].hi) {
            ++ia;
        } else {
            ++ib;
        }
    }
    return acc;
}

} // namespace

// ============================================================================
// Pure KERNEL32 Topology Planner for Persistent `TR_RENDER` Worker
// ============================================================================

Rv2WorkerTopologyInfo plan_tr_render_topology(uint32_t affinity_mode) noexcept {
    Rv2WorkerTopologyInfo info{};
    SYSTEM_INFO sys_info{};
    ::GetSystemInfo(&sys_info);
    info.logical_processors = (sys_info.dwNumberOfProcessors > 0u) ? sys_info.dwNumberOfProcessors : 1u;

    DWORD bytes = 0u;
    (void)::GetLogicalProcessorInformationEx(RelationAll, nullptr, &bytes);
    if (bytes > 0u && bytes <= 262144u) {
        std::vector<uint8_t> raw(bytes);
        auto* base_ptr = reinterpret_cast<SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX*>(raw.data());
        if (::GetLogicalProcessorInformationEx(RelationAll, base_ptr, &bytes)) {
            struct L3Rec {
                uint64_t mask = 0u;
                uint64_t size = 0u;
            };
            struct CoreRec {
                uint64_t mask      = 0u;
                uint8_t  eff_class = 0u;
            };
            L3Rec   l3_list[16]{};
            size_t  l3_cnt = 0u;
            CoreRec core_list[128]{};
            size_t  core_cnt = 0u;

            const uint8_t* cursor = raw.data();
            const uint8_t* const end_ptr = raw.data() + bytes;
            while (static_cast<size_t>(end_ptr - cursor) >=
                   sizeof(LOGICAL_PROCESSOR_RELATIONSHIP) + sizeof(DWORD)) {
                SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX rec{};
                DWORD rec_size = 0u;
                std::memcpy(&rec_size, &cursor[sizeof(LOGICAL_PROCESSOR_RELATIONSHIP)], sizeof(rec_size));
                if (rec_size == 0u || rec_size > static_cast<size_t>(end_ptr - cursor)) break;
                const size_t copy_len = (rec_size < sizeof(rec)) ? rec_size : sizeof(rec);
                std::memcpy(&rec, cursor, copy_len);
                if (rec.Relationship == RelationCache && rec.Cache.Level == 3u &&
                    rec.Cache.GroupMask.Group == 0u && rec.Cache.GroupMask.Mask != 0u &&
                    l3_cnt < 16u) {
                    l3_list[l3_cnt++] = {
                        static_cast<uint64_t>(rec.Cache.GroupMask.Mask),
                        static_cast<uint64_t>(rec.Cache.CacheSize),
                    };
                } else if (rec.Relationship == RelationProcessorCore &&
                           rec.Processor.GroupCount >= 1u &&
                           rec.Processor.GroupMask[0].Group == 0u &&
                           rec.Processor.GroupMask[0].Mask != 0u &&
                           core_cnt < 128u) {
                    core_list[core_cnt++] = {
                        static_cast<uint64_t>(rec.Processor.GroupMask[0].Mask),
                        rec.Processor.EfficiencyClass,
                    };
                }
                cursor += rec_size;
            }

            info.l3_group_count = static_cast<uint32_t>(l3_cnt);
            if (core_cnt >= 2u) {
                uint8_t min_eff = core_list[0].eff_class;
                uint8_t max_eff = core_list[0].eff_class;
                for (size_t i = 1u; i < core_cnt; ++i) {
                    min_eff = std::min(min_eff, core_list[i].eff_class);
                    max_eff = std::max(max_eff, core_list[i].eff_class);
                }
                if (max_eff > min_eff) {
                    info.is_hybrid_pe = true;
                    for (size_t i = 0u; i < core_cnt; ++i) {
                        if (core_list[i].eff_class == max_eff) {
                            info.primary_mask |= core_list[i].mask;
                        } else {
                            info.offload_mask |= core_list[i].mask;
                        }
                    }
                }
            }

            if (!info.is_hybrid_pe && l3_cnt >= 2u) {
                uint64_t max_l3 = l3_list[0].size;
                uint64_t min_l3 = l3_list[0].size;
                size_t   max_idx = 0u;
                for (size_t i = 1u; i < l3_cnt; ++i) {
                    if (l3_list[i].size > max_l3) {
                        max_l3  = l3_list[i].size;
                        max_idx = i;
                    }
                    if (l3_list[i].size < min_l3) {
                        min_l3 = l3_list[i].size;
                    }
                }
                info.is_asymmetric_l3 = (max_l3 > min_l3);
                info.primary_mask     = l3_list[max_idx].mask;
                for (size_t i = 0u; i < l3_cnt; ++i) {
                    if (i != max_idx) {
                        info.offload_mask |= l3_list[i].mask;
                    }
                }
            } else if (!info.is_hybrid_pe && l3_cnt == 1u) {
                info.primary_mask = l3_list[0].mask;
            }
        }
    }

    DWORD_PTR proc_mask = 0u;
    DWORD_PTR sys_mask  = 0u;
    const uint64_t allowed_mask =
        ::GetProcessAffinityMask(::GetCurrentProcess(), &proc_mask, &sys_mask)
            ? static_cast<uint64_t>(proc_mask)
            : ~uint64_t{0u};

    const uint64_t eff_primary = info.primary_mask & allowed_mask;
    const uint64_t eff_offload = info.offload_mask & allowed_mask;

    switch (affinity_mode) {
        case 3u: // Explicit OS default unpinned
            info.chosen_worker_mask = 0u;
            info.chosen_thread_prio = THREAD_PRIORITY_NORMAL;
            break;
        case 2u: // Force primary CCD0 / P-tier (share kindly via BELOW_NORMAL)
            info.chosen_worker_mask = eff_primary;
            info.chosen_thread_prio = THREAD_PRIORITY_BELOW_NORMAL;
            break;
        case 1u: // Force offload CCD1 / E-tier
            if (eff_offload != 0u) {
                info.chosen_worker_mask = eff_offload;
                info.chosen_thread_prio = THREAD_PRIORITY_NORMAL;
            } else if (allowed_mask != 0u && (allowed_mask & (allowed_mask - 1u)) != 0u) {
                // Homogeneous single-CCD fallback: avoid lowest set bit (Core 0 / TR_0_MAIN)
                info.chosen_worker_mask = allowed_mask & (allowed_mask - 1u);
                info.chosen_thread_prio = THREAD_PRIORITY_BELOW_NORMAL;
            }
            break;
        case 0u: // Auto: 9950X3D/Dual-CCD -> CCD1 offload; Hybrid -> E-tier offload; 1-CCD -> non-Core0 BelowNormal
        default:
            if (eff_offload != 0u) {
                info.chosen_worker_mask = eff_offload;
                info.chosen_thread_prio = THREAD_PRIORITY_NORMAL;
            } else if (allowed_mask != 0u && (allowed_mask & (allowed_mask - 1u)) != 0u) {
                info.chosen_worker_mask = allowed_mask & (allowed_mask - 1u);
                info.chosen_thread_prio = THREAD_PRIORITY_BELOW_NORMAL;
            } else {
                info.chosen_worker_mask = 0u;
                info.chosen_thread_prio = THREAD_PRIORITY_BELOW_NORMAL;
            }
            break;
    }

    return info;
}

// ============================================================================
// Rv2PipelineController Lifecycle & Setup
// ============================================================================

Rv2PipelineController::Rv2PipelineController() noexcept
    : telemetry_ring_(std::make_unique<Rv2TelemetryRing<4096>>()) {}

Rv2PipelineController::~Rv2PipelineController() noexcept {
    // A stack owner cannot transfer live worker buffers to anybody else.
    (void)shutdown(false, INFINITE);
}

bool Rv2PipelineController::initialize(const Rv2Config& cfg, bool start_worker_immediately, bool trace_slices) {
    if (!shutdown(false, 2000u)) return false;
    reset_failed_.store(false, std::memory_order_release);

    cfg_ = cfg;
    fallback_latch_.reset();
    midtick_sched_.reset(rv2_qpc_freq());
    midtick_sched_.set_midtick_light_enabled(cfg_.midtick_light);
    topo_info_ = plan_tr_render_topology(cfg_.worker_affinity_mode);

    stat_bucket_only_publishes_.store(0u, std::memory_order_relaxed);
    stat_worker_nodes_packed_.store(0u, std::memory_order_relaxed);

    stopping_.store(false, std::memory_order_release);
    worker_paused_.store(false, std::memory_order_release);
    enabled_.store(cfg_.enable && cfg_.pipeline, std::memory_order_release);

    const uint64_t s_gen = scene_gen_.load(std::memory_order_relaxed);
    const uint64_t d_gen = device_gen_.load(std::memory_order_relaxed);
    const uint64_t r_gen = resource_gen_.load(std::memory_order_relaxed);

    snapshot_ring_.reserve_all(
        std::min<uint32_t>(cfg_.max_scene_nodes, 65536u),
        std::min<uint32_t>(cfg_.max_scene_buckets, 4096u),
        std::min<uint32_t>(cfg_.max_emitters, 16384u));
    snapshot_ring_.reset_quiescent(s_gen, d_gen, r_gen);

    lifecycle_ch_.reset_quiescent();
    spawn_ch_.reset_quiescent();

    for (auto& slot : prep_slots_) {
        slot.clear_all();
    }
    prep_write_idx_     = 0u;
    prep_shared_.store(1u, std::memory_order_release);
    prep_submit_idx_    = 2u;
    has_submitted_slot_ = false;

    worker_last_scene_gen_          = s_gen;
    worker_last_snap_seq_           = 0u;
    worker_particle_serial_         = 1u;
    worker_clear_particles_pending_ = false;
    worker_live_ships_.clear();
    worker_live_emitters_.clear();
    worker_rescued_lifecycle_.clear();
    worker_rescued_spawns_.clear();

    stat_live_ships_.store(0u, std::memory_order_relaxed);
    stat_live_emitters_.store(0u, std::memory_order_relaxed);
    active_sim_begin_qpc_    = 0;
    last_submit_display_qpc_ = 0;
    submitted_frame_seq_     = 0u;
    recent_sim_cursor_       = 0u;
    recent_sim_count_        = 0u;
    if (!telemetry_ring_) {
        telemetry_ring_ = std::make_unique<Rv2TelemetryRing<4096>>();
    }
    telemetry_ring_->reset();
    slice_trace_.reset(trace_slices ? new (std::nothrow) Rv2SliceTrace<>() : nullptr);

    initialized_.store(true, std::memory_order_release);
    if (start_worker_immediately && cfg_.enable && cfg_.pipeline) {
        return start_worker();
    }
    return true;
}

bool Rv2PipelineController::start_worker() noexcept {
    if (reset_failed_.load(std::memory_order_acquire)) return false;
    if (worker_running_.load(std::memory_order_acquire)) {
        return true;
    }
    AcquireSRWLockExclusive(&cv_lock_);
    if (worker_running_.load(std::memory_order_relaxed)) {
        ReleaseSRWLockExclusive(&cv_lock_);
        return true;
    }
    stopping_.store(false, std::memory_order_release);
    DWORD tid = 0u;
    HANDLE h = ::CreateThread(nullptr, 0u, &Rv2PipelineController::worker_thread_entry, this, 0u, &tid);
    if (!h) {
        ReleaseSRWLockExclusive(&cv_lock_);
        fallback_latch_.trip(Rv2FallbackReason::ResourceAllocFailed);
        return false;
    }
    if (topo_info_.chosen_worker_mask != 0u) {
        (void)::SetThreadAffinityMask(h, static_cast<DWORD_PTR>(topo_info_.chosen_worker_mask));
    }
    (void)::SetThreadPriority(h, topo_info_.chosen_thread_prio);
    try_name_worker_thread(h, L"MTS_TR_RENDER");

    worker_released_ = false;
    worker_thread_ = h;
    worker_tid_.store(tid, std::memory_order_release);
    worker_running_.store(true, std::memory_order_release);
    ReleaseSRWLockExclusive(&cv_lock_);
    return true;
}

void Rv2PipelineController::wake_worker() noexcept {
    AcquireSRWLockExclusive(&cv_lock_);
    wake_gen_.fetch_add(1u, std::memory_order_release);
    ::WakeAllConditionVariable(&work_cv_);
    ReleaseSRWLockExclusive(&cv_lock_);
}

bool Rv2PipelineController::drain_worker_bounded(uint32_t timeout_ms) noexcept {
    if (!worker_running_.load(std::memory_order_acquire)) {
        return true;
    }
    const ULONGLONG deadline = ::GetTickCount64() + static_cast<ULONGLONG>(timeout_ms);
    AcquireSRWLockExclusive(&cv_lock_);
    const uint64_t target_gen = wake_gen_.fetch_add(1u, std::memory_order_acq_rel) + 1u;
    ::WakeAllConditionVariable(&work_cv_);

    while (done_gen_.load(std::memory_order_acquire) < target_gen &&
           worker_running_.load(std::memory_order_acquire) &&
           !stopping_.load(std::memory_order_acquire)) {
        const ULONGLONG now = ::GetTickCount64();
        if (now >= deadline) {
            ReleaseSRWLockExclusive(&cv_lock_);
            return false;
        }
        const DWORD rem = static_cast<DWORD>(std::min<ULONGLONG>(deadline - now, 0xFFFFFFFFULL));
        (void)::SleepConditionVariableSRW(&done_cv_, &cv_lock_, rem, 0u);
    }
    const bool finished = done_gen_.load(std::memory_order_acquire) >= target_gen || worker_released_;
    ReleaseSRWLockExclusive(&cv_lock_);
    return finished;
}

bool Rv2PipelineController::pause_for_reset(uint32_t timeout_ms) noexcept {
    if (reset_failed_.load(std::memory_order_acquire)) return false;
    worker_paused_.store(true, std::memory_order_release);
    if (drain_worker_bounded(timeout_ms)) return true;

    // The current iteration can still own a snapshot, slot, vectors and a deferred context.
    // Leave them untouched, close admission and prevent stale publication after a mode toggle.
    reset_failed_.store(true, std::memory_order_release);
    enabled_.store(false, std::memory_order_release);
    fallback_latch_.trip(Rv2FallbackReason::WorkerDrainTimeout);
    return false;
}

// Called only while producer and consumer are both quiescent. Count actual payloads,
// independently of the cumulative push/retire counters used to verify conservation.
void Rv2PipelineController::count_invalidated_events(bool include_queued) noexcept {
    size_t lc = include_queued ? lifecycle_ch_.pending_total_approx() : 0u;
    size_t sp = include_queued ? spawn_ch_.pending_total_approx() : 0u;
    const uint32_t shared = prep_shared_.load(std::memory_order_acquire);
    if ((shared & kPrepDirtyBit) != 0u) {
        const auto& slot = prep_slots_[shared & kPrepIndexMask];
        if (!slot.events_submitted) {
            lc += slot.lifecycle_events.size();
            sp += slot.spawn_events.size();
        }
    }
    stat_lifecycle_invalidated_.fetch_add(lc, std::memory_order_relaxed);
    stat_spawns_invalidated_.fetch_add(sp, std::memory_order_relaxed);
}

void Rv2PipelineController::set_enabled(bool enabled, uint32_t drain_timeout_ms) noexcept {
    if (reset_failed_.load(std::memory_order_acquire)) return;
    const bool prev = enabled_.exchange(enabled, std::memory_order_acq_rel);
    if (prev == enabled) return;

    if (!enabled) {
        if (!pause_for_reset(drain_timeout_ms)) return;
        count_invalidated_events(true);
        midtick_sched_.invalidate_scene_caches();
        lifecycle_ch_.reset_quiescent();
        spawn_ch_.reset_quiescent();
        for (auto& slot : prep_slots_) {
            slot.clear_all();
        }
        prep_write_idx_     = 0u;
        prep_shared_.store(1u, std::memory_order_release);
        prep_submit_idx_    = 2u;
        has_submitted_slot_ = false;
        worker_rescued_lifecycle_.clear();
        worker_rescued_spawns_.clear();
    } else {
        if (fallback_latch_.reason() == Rv2FallbackReason::ConfigDisabled) {
            fallback_latch_.reset();
        }
        worker_paused_.store(false, std::memory_order_release);
        if (cfg_.pipeline && !worker_running_.load(std::memory_order_acquire)) {
            (void)start_worker();
        } else {
            wake_worker();
        }
    }
}

bool Rv2PipelineController::shutdown(bool process_terminating, uint32_t timeout_ms) noexcept {
    stopping_.store(true, std::memory_order_release);
    enabled_.store(false, std::memory_order_release);

    if (process_terminating) {
        // Under DllMain(DLL_PROCESS_DETACH, lpvReserved != nullptr) loader lock:
        // Do NOT WaitForSingleObject on worker thread and do NOT call into potentially
        // unloaded d3d11.dll COM vtables; detach pointers cleanly and exit immediately.
        (void)deferred_ctx1_.detach();
        (void)deferred_ctx_.detach();
        (void)gpu_camera_cb_.detach();
        (void)gpu_bucket_cb_b1_.detach();
        (void)gpu_instance_srv_.detach();
        (void)gpu_instance_sb_.detach();
        (void)gpu_spawn_srv_.detach();
        (void)gpu_spawn_sb_.detach();
        (void)gpu_indirect_args_.detach();
        (void)device_.detach();
        for (auto& slot : prep_slots_) {
            (void)slot.opaque_cmd_list.detach();
            (void)slot.fx_cmd_list.detach();
        }
        worker_running_.store(false, std::memory_order_release);
        return true;
    }

    HANDLE h_join = nullptr;
    {
        AcquireSRWLockExclusive(&cv_lock_);
        wake_gen_.fetch_add(1u, std::memory_order_release);
        ::WakeAllConditionVariable(&work_cv_);
        ::WakeAllConditionVariable(&done_cv_);
        h_join = worker_thread_;
        ReleaseSRWLockExclusive(&cv_lock_);
    }

    if (h_join) {
        if (::WaitForSingleObject(h_join, timeout_ms) != WAIT_OBJECT_0) {
            // DLL_THREAD_DETACH can be blocked by the loader after the last controller
            // access. Check that hand-off under the same lock before releasing anything.
            AcquireSRWLockExclusive(&cv_lock_);
            const bool released = worker_released_;
            ReleaseSRWLockExclusive(&cv_lock_);
            if (!released) {
                reset_failed_.store(true, std::memory_order_release);
                fallback_latch_.trip(Rv2FallbackReason::WorkerDrainTimeout);
                return false;
            }
        }
        worker_thread_ = nullptr;
        ::CloseHandle(h_join);
    }
    worker_running_.store(false, std::memory_order_release);
    worker_tid_.store(0u, std::memory_order_release);
    count_invalidated_events(true);

    for (auto& slot : prep_slots_) {
        slot.clear_all();
    }
    prep_write_idx_     = 0u;
    prep_shared_.store(1u, std::memory_order_release);
    prep_submit_idx_    = 2u;
    has_submitted_slot_ = false;

    lifecycle_ch_.reset_quiescent();
    spawn_ch_.reset_quiescent();
    worker_rescued_lifecycle_.clear();
    worker_rescued_spawns_.clear();
    worker_live_ships_.clear();
    worker_live_emitters_.clear();
    midtick_sched_.invalidate_scene_caches();

    AcquireSRWLockExclusive(&binding_lock_);
    bucket_bindings_.clear();
    pass_target_ = {};
    release_device_resources_locked();
    ReleaseSRWLockExclusive(&binding_lock_);
    return true;
}

// ============================================================================
// Pure-COM D3D11 Device Attachment & Reset Management
// ============================================================================

void Rv2PipelineController::release_device_resources_locked() noexcept {
    record_mode_.store(static_cast<uint32_t>(Rv2RecordMode::Inactive), std::memory_order_release);
    deferred_ctx1_.reset();
    deferred_ctx_.reset();
    gpu_camera_cb_.reset();
    gpu_bucket_cb_b1_.reset();
    gpu_instance_srv_.reset();
    gpu_instance_sb_.reset();
    gpu_spawn_srv_.reset();
    gpu_spawn_sb_.reset();
    gpu_indirect_args_.reset();
    device_.reset();
    threading_caps_    = {};
    has_cb_offsetting_ = false;
    gpu_instance_cap_  = 0u;
    gpu_bucket_cap_    = 0u;
    gpu_spawn_cap_     = 0u;
}

bool Rv2PipelineController::create_device_resources_locked(
    com::Rv2ID3D11Device* dev,
    bool                  force_disable_driver_command_lists) noexcept {
    release_device_resources_locked();
    if (!dev) {
        return true;
    }

    device_.add_ref_from(dev);
    (void)com::query_threading_support(dev, threading_caps_);
    has_cb_offsetting_ = query_cb_offsetting_support(dev);
    if (force_disable_driver_command_lists) {
        threading_caps_.DriverCommandLists = 0;
    }

    const uint32_t inst_cap   = std::clamp<uint32_t>(cfg_.max_scene_nodes, 256u, 65536u);
    const uint32_t bucket_cap = std::clamp<uint32_t>(cfg_.max_scene_buckets, 64u, 256u);
    const uint32_t spawn_cap  = std::clamp<uint32_t>(cfg_.max_spawn_events, 256u, 65536u);

    // 1. Camera CB b0 (256 B DEFAULT — avoids NVIDIA WDDM Map(WRITE_DISCARD) sysmem alloc stalls)
    com::Rv2BufferDesc cb_desc{};
    cb_desc.ByteWidth      = sizeof(Rv2GpuCameraCB);
    cb_desc.Usage          = com::d3d::kUsageDefault;
    cb_desc.BindFlags      = com::d3d::kBindConstantBuffer;
    cb_desc.CPUAccessFlags = 0u;
    if (FAILED(dev->lpVtbl->CreateBuffer(dev, &cb_desc, nullptr, gpu_camera_cb_.put()))) {
        release_device_resources_locked();
        fallback_latch_.trip(Rv2FallbackReason::ResourceAllocFailed);
        return false;
    }

    // 2. Per-bucket instance base offset CB b1 (256B-aligned DEFAULT CB for VSSetConstantBuffers1,
    //    max 256 * 256 B = 64 KiB D3D11 CB limit; 16 B fallback when ConstantBufferOffsetting is absent)
    cb_desc.ByteWidth = has_cb_offsetting_ ? (bucket_cap * 256u) : 16u;
    if (FAILED(dev->lpVtbl->CreateBuffer(dev, &cb_desc, nullptr, gpu_bucket_cb_b1_.put()))) {
        release_device_resources_locked();
        fallback_latch_.trip(Rv2FallbackReason::ResourceAllocFailed);
        return false;
    }

    // 3. Cross-empire Rv2GpuSceneInstance StructuredBuffer + SRV (128 B stride, DEFAULT + partial Box UpdateSubresource:
    //    empirically 0.39 ms on RTX 4080 vs 17.8 ms for Map(WRITE_DISCARD) on multi-MB StructuredBuffer!)
    com::Rv2BufferDesc sb_desc{};
    sb_desc.ByteWidth           = inst_cap * static_cast<uint32_t>(sizeof(Rv2GpuSceneInstance));
    sb_desc.Usage               = com::d3d::kUsageDefault;
    sb_desc.BindFlags           = com::d3d::kBindShaderResource;
    sb_desc.CPUAccessFlags      = 0u;
    sb_desc.MiscFlags           = com::d3d::kMiscBufferStructured;
    sb_desc.StructureByteStride = sizeof(Rv2GpuSceneInstance);
    if (FAILED(dev->lpVtbl->CreateBuffer(dev, &sb_desc, nullptr, gpu_instance_sb_.put()))) {
        release_device_resources_locked();
        fallback_latch_.trip(Rv2FallbackReason::ResourceAllocFailed);
        return false;
    }

    com::Rv2SrvDesc srv_desc{};
    srv_desc.Format              = com::d3d::kFmtUnknown;
    srv_desc.ViewDimension       = com::d3d::kSrvDimBuffer;
    srv_desc.Buffer.FirstElement = 0u;
    srv_desc.Buffer.NumElements  = inst_cap;
    if (FAILED(dev->lpVtbl->CreateShaderResourceView(
            dev, gpu_instance_sb_.get(), &srv_desc, gpu_instance_srv_.put()))) {
        release_device_resources_locked();
        fallback_latch_.trip(Rv2FallbackReason::ResourceAllocFailed);
        return false;
    }

    // 4. Rv2ParticleSpawnEvent StructuredBuffer + SRV (64 B stride, DEFAULT + partial Box UpdateSubresource)
    sb_desc.ByteWidth           = spawn_cap * static_cast<uint32_t>(sizeof(Rv2ParticleSpawnEvent));
    sb_desc.StructureByteStride = sizeof(Rv2ParticleSpawnEvent);
    if (FAILED(dev->lpVtbl->CreateBuffer(dev, &sb_desc, nullptr, gpu_spawn_sb_.put()))) {
        release_device_resources_locked();
        fallback_latch_.trip(Rv2FallbackReason::ResourceAllocFailed);
        return false;
    }
    srv_desc.Buffer.NumElements = spawn_cap;
    if (FAILED(dev->lpVtbl->CreateShaderResourceView(
            dev, gpu_spawn_sb_.get(), &srv_desc, gpu_spawn_srv_.put()))) {
        release_device_resources_locked();
        fallback_latch_.trip(Rv2FallbackReason::ResourceAllocFailed);
        return false;
    }

    // 5. Indirect DrawIndexedInstancedArgs buffer (`D3D11_USAGE_DEFAULT` + `DRAWINDIRECT_ARGS`)
    com::Rv2BufferDesc ind_desc{};
    ind_desc.ByteWidth = bucket_cap * static_cast<uint32_t>(sizeof(Rv2DrawIndexedInstancedArgs));
    ind_desc.Usage     = com::d3d::kUsageDefault;
    ind_desc.BindFlags = 0u;
    ind_desc.MiscFlags = com::d3d::kMiscDrawIndirectArgs;
    if (FAILED(dev->lpVtbl->CreateBuffer(dev, &ind_desc, nullptr, gpu_indirect_args_.put()))) {
        release_device_resources_locked();
        fallback_latch_.trip(Rv2FallbackReason::ResourceAllocFailed);
        return false;
    }

    gpu_instance_cap_ = inst_cap;
    gpu_bucket_cap_   = bucket_cap;
    gpu_spawn_cap_    = spawn_cap;

    // 6. Native `ID3D11DeferredContext` if `cfg_.deferred_ctx && DriverCommandLists != 0`;
    //    otherwise automatic smooth fallback to `PrepackagedPacketStream`.
    if (cfg_.deferred_ctx && threading_caps_.DriverCommandLists != 0) {
        const HRESULT hr = dev->lpVtbl->CreateDeferredContext(dev, 0u, deferred_ctx_.put());
        if (SUCCEEDED(hr) && deferred_ctx_ &&
            deferred_ctx_->lpVtbl->GetType(deferred_ctx_.get()) == com::d3d::kContextDeferred) {
            deferred_ctx1_ = query_context1(deferred_ctx_.get());
            record_mode_.store(
                static_cast<uint32_t>(Rv2RecordMode::DeferredCommandList), std::memory_order_release);
            return true;
        }
        deferred_ctx1_.reset();
        deferred_ctx_.reset();
        stat_deferred_degradations_.fetch_add(1u, std::memory_order_relaxed);
    } else if (cfg_.deferred_ctx && threading_caps_.DriverCommandLists == 0) {
        stat_deferred_degradations_.fetch_add(1u, std::memory_order_relaxed);
    }

    record_mode_.store(
        static_cast<uint32_t>(Rv2RecordMode::PrepackagedPacketStream), std::memory_order_release);
    return true;
}

bool Rv2PipelineController::attach_device(
    com::Rv2ID3D11Device* dev,
    bool                  force_disable_driver_command_lists) noexcept {
    return notify_device_reset(dev, force_disable_driver_command_lists, 500u);
}

bool Rv2PipelineController::notify_device_reset(
    com::Rv2ID3D11Device* new_dev,
    bool                  force_disable_driver_command_lists,
    uint32_t              drain_timeout_ms) noexcept {
    if (!pause_for_reset(drain_timeout_ms)) return false;
    count_invalidated_events(false);

    const uint64_t new_dev_gen = device_gen_.fetch_add(1u, std::memory_order_acq_rel) + 1u;
    const uint64_t cur_scn_gen = scene_gen_.load(std::memory_order_acquire);
    const uint64_t new_res_gen = resource_gen_.fetch_add(1u, std::memory_order_acq_rel) + 1u;
    stat_device_resets_.fetch_add(1u, std::memory_order_relaxed);

    // Release all in-flight CommandLists across all 3 prepared slots BEFORE releasing device
    for (auto& slot : prep_slots_) {
        slot.clear_all();
    }
    prep_write_idx_     = 0u;
    prep_shared_.store(1u, std::memory_order_release);
    prep_submit_idx_    = 2u;
    has_submitted_slot_ = false;
    midtick_sched_.invalidate_scene_caches();
    snapshot_ring_.reset_quiescent(cur_scn_gen, new_dev_gen, new_res_gen);

    bool ok = true;
    {
        AcquireSRWLockExclusive(&binding_lock_);
        if (!new_dev) {
            bucket_bindings_.clear();
            pass_target_ = {};
        }
        ok = create_device_resources_locked(new_dev, force_disable_driver_command_lists);
        ReleaseSRWLockExclusive(&binding_lock_);
    }

    if (!new_dev) {
        fallback_latch_.trip(Rv2FallbackReason::DeviceLostOrReset);
    } else if (ok && fallback_latch_.reason() == Rv2FallbackReason::DeviceLostOrReset) {
        fallback_latch_.reset();
    }

    worker_paused_.store(false, std::memory_order_release);
    if (new_dev && ok && enabled_.load(std::memory_order_acquire)) {
        wake_worker();
    }
    return ok;
}

void Rv2PipelineController::set_bucket_draw_bindings(
    const Rv2BucketDrawBinding* bindings,
    size_t                      count,
    const Rv2PassTargetBinding* opt_pass_target) {
    AcquireSRWLockExclusive(&binding_lock_);
    bucket_bindings_.clear();
    if (bindings && count > 0u) {
        bucket_bindings_.assign(bindings, bindings + count);
    }
    if (opt_pass_target) {
        pass_target_ = *opt_pass_target;
    } else {
        pass_target_ = {};
    }
    resource_gen_.fetch_add(1u, std::memory_order_release);
    ReleaseSRWLockExclusive(&binding_lock_);
}

void Rv2PipelineController::set_render_backend_callbacks(const Rv2RenderBackendCallbacks& cbs) noexcept {
    AcquireSRWLockExclusive(&binding_lock_);
    backend_cbs_ = cbs;
    ReleaseSRWLockExclusive(&binding_lock_);
}

void Rv2PipelineController::set_event_retire_callback(Rv2EventRetireCallback cb, void* user_ctx) noexcept {
    AcquireSRWLockExclusive(&binding_lock_);
    retire_cb_     = cb;
    retire_cb_ctx_ = user_ctx;
    ReleaseSRWLockExclusive(&binding_lock_);
}

// ============================================================================
// Simulation Producer API (`TR_0_MAIN`)
// ============================================================================

void Rv2PipelineController::begin_sim_slice(int64_t now_qpc, Rv2SliceKind kind) noexcept {
    main_slice_kind_ = kind;
    active_sim_begin_qpc_ = now_qpc;
}

void Rv2PipelineController::end_sim_slice(int64_t now_qpc) noexcept {
    if (active_sim_begin_qpc_ > 0 && now_qpc >= active_sim_begin_qpc_) {
        if (slice_trace_) slice_trace_->main.append(main_slice_kind_, active_sim_begin_qpc_, now_qpc);
        recent_sim_slices_[recent_sim_cursor_] = { active_sim_begin_qpc_, now_qpc };
        recent_sim_cursor_ = (recent_sim_cursor_ + 1u) % kRecentSimSlices;
        if (recent_sim_count_ < kRecentSimSlices) {
            ++recent_sim_count_;
        }
    }
    active_sim_begin_qpc_ = 0;
}

Rv2SceneSnapshot& Rv2PipelineController::begin_snapshot_write() noexcept {
    Rv2SceneSnapshot& snap = snapshot_ring_.begin_write();
    snap.clear_payload();
    snap.gen.scene_gen    = scene_gen_.load(std::memory_order_acquire);
    snap.gen.device_gen   = device_gen_.load(std::memory_order_acquire);
    snap.gen.resource_gen = resource_gen_.load(std::memory_order_acquire);
    return snap;
}

uint64_t Rv2PipelineController::publish_snapshot(int64_t publish_qpc) noexcept {
    return publish_slot(publish_qpc, true);
}

uint64_t Rv2PipelineController::publish_slot(int64_t publish_qpc, bool new_pose) noexcept {
    Rv2SceneSnapshot& snap   = snapshot_ring_.begin_write();
    snap.gen.scene_gen       = scene_gen_.load(std::memory_order_acquire);
    snap.gen.device_gen      = device_gen_.load(std::memory_order_acquire);
    snap.gen.resource_gen    = resource_gen_.load(std::memory_order_acquire);
    snap.clock.publish_qpc   = publish_qpc;
    active_viewed_sys_       = snap.viewed_system_id;

    const uint64_t seq = snapshot_ring_.publish();
    // The worker also receives bucket-only packets to pre-record command lists.
    // Their ring sequence advances several times during one simulation tick.
    // Only pose updates may change the interpolation clock.
    if (new_pose) midtick_sched_.on_snapshot_observed(seq, publish_qpc);
    if (enabled_.load(std::memory_order_acquire) && !worker_paused_.load(std::memory_order_acquire)) {
        wake_worker();
    }
    return seq;
}

uint64_t Rv2PipelineController::publish_bucket_metadata_for_overlap(
    const Rv2SceneSnapshot& full_snap,
    float                   interp_alpha,
    bool                    is_paused,
    bool                    is_midtick,
    int64_t                 publish_qpc) noexcept {
    Rv2SceneSnapshot& dst  = begin_snapshot_write();
    dst.clock              = full_snap.clock;
    dst.clock.interp_alpha = interp_alpha;
    dst.clock.is_paused    = is_paused ? 1u : 0u;
    dst.clock.is_midtick   = is_midtick ? 1u : 0u;
    dst.camera             = full_snap.camera;
    dst.opaque_pass        = full_snap.opaque_pass;
    dst.camera.node_count  = !full_snap.nodes.empty()
                                 ? static_cast<uint32_t>(full_snap.nodes.size())
                                 : full_snap.camera.node_count;
    dst.viewed_system_id   = full_snap.viewed_system_id;
    dst.zoom_step          = full_snap.zoom_step;
    dst.root_node_count    = full_snap.root_node_count;
    dst.fallback_count     = full_snap.fallback_count;
    try {
        dst.buckets  = full_snap.buckets;
        dst.emitters = full_snap.emitters;
    } catch (...) {
        dst.clear_payload();
        return 0u;
    }
    dst.nodes.clear();
    stat_bucket_only_publishes_.fetch_add(1u, std::memory_order_relaxed);
    return publish_slot(publish_qpc, false);
}

template <typename T, size_t CapPow2>
void Rv2PipelineController::push_reliable_batch(
    ReliableEventChannel<T, CapPow2>& ch,
    const T*                          items,
    size_t                            count) {
    if (!items || count == 0u || reset_failed_.load(std::memory_order_acquire)) return;
    ch.total_pushed.fetch_add(count, std::memory_order_relaxed);

    // Wait-free fast path when FIFO spill queue is empty and SPSC ring has headroom
    if (ch.spill_count.load(std::memory_order_acquire) == 0u) {
        const size_t pending = ch.ring.pending_approx();
        if (pending + count < CapPow2) {
            const size_t pushed = ch.ring.push_batch(items, count);
            if (pushed == count) {
                return;
            }
            items += pushed;
            count -= pushed;
        }
    }

    // Ring near/at capacity: record backpressure, wake `TR_RENDER`, and briefly spin/yield
    // if `spill` is empty so `TR_RENDER` drains directly in parallel without taking spill lock.
    ch.backpressure_hits.fetch_add(1u, std::memory_order_relaxed);
    if (worker_running_.load(std::memory_order_acquire) &&
        !worker_paused_.load(std::memory_order_acquire) &&
        !stopping_.load(std::memory_order_acquire)) {
        wake_worker();
        if (ch.spill_count.load(std::memory_order_acquire) == 0u && count < CapPow2) {
            for (uint32_t spin = 0u; spin < 48u; ++spin) {
                if (ch.ring.pending_approx() + count < CapPow2) {
                    const size_t pushed = ch.ring.push_batch(items, count);
                    if (pushed == count) {
                        return;
                    }
                    items += pushed;
                    count -= pushed;
                    break;
                }
                if (spin < 32u) {
                    _mm_pause();
                } else {
                    ::SwitchToThread();
                }
            }
        }
    }

    // Safe non-dropping FIFO spill fallback (zero deadlock even if worker is paused/stopped!)
    ch.spill_degrades.fetch_add(1u, std::memory_order_relaxed);
    AcquireSRWLockExclusive(&ch.spill_lock);

    // First flush any existing spill items into SPSC ring in strict FIFO order
    while (ch.spill_head < ch.spill.size()) {
        const size_t pending = ch.ring.pending_approx();
        if (pending + 1u >= CapPow2) break;
        const size_t avail   = (CapPow2 - 1u) - pending;
        const size_t rem     = ch.spill.size() - ch.spill_head;
        const size_t to_move = std::min(avail, rem);
        const size_t moved   = ch.ring.push_batch(ch.spill.data() + ch.spill_head, to_move);
        ch.spill_head += moved;
        if (moved < to_move) break;
    }
    if (ch.spill_head >= ch.spill.size()) {
        ch.spill.clear();
        ch.spill_head = 0u;
    } else if (ch.spill_head >= 4096u && ch.spill_head * 2u >= ch.spill.size()) {
        ch.spill.erase(ch.spill.begin(), ch.spill.begin() + static_cast<std::ptrdiff_t>(ch.spill_head));
        ch.spill_head = 0u;
    }

    // If spill completely drained, push as much of the new batch directly into SPSC ring as fits
    if (ch.spill.empty()) {
        const size_t pending = ch.ring.pending_approx();
        if (pending + 1u < CapPow2) {
            const size_t avail   = (CapPow2 - 1u) - pending;
            const size_t to_push = std::min(avail, count);
            const size_t pushed  = ch.ring.push_batch(items, to_push);
            items += pushed;
            count -= pushed;
        }
    }

    // Append any remaining items to FIFO spill vector (0 events lost)
    if (count > 0u) {
        ch.spill.insert(ch.spill.end(), items, items + count);
    }
    const uint64_t live_spill = static_cast<uint64_t>(ch.spill.size() - ch.spill_head);
    ch.spill_count.store(live_spill, std::memory_order_release);
    ReleaseSRWLockExclusive(&ch.spill_lock);

    if (live_spill > 0u && worker_running_.load(std::memory_order_acquire) &&
        !worker_paused_.load(std::memory_order_acquire)) {
        wake_worker();
    }
}

template <typename T, size_t CapPow2>
size_t Rv2PipelineController::drain_reliable_all(
    ReliableEventChannel<T, CapPow2>& ch,
    std::vector<T>&                   out) {
    size_t total = ch.ring.drain_into(out, CapPow2);
    if (ch.spill_count.load(std::memory_order_acquire) > 0u) {
        AcquireSRWLockExclusive(&ch.spill_lock);
        total += ch.ring.drain_into(out, CapPow2);
        if (ch.spill_head < ch.spill.size()) {
            const size_t n = ch.spill.size() - ch.spill_head;
            out.insert(
                out.end(),
                ch.spill.begin() + static_cast<std::ptrdiff_t>(ch.spill_head),
                ch.spill.end());
            total += n;
        }
        ch.spill.clear();
        ch.spill_head = 0u;
        ch.spill_count.store(0u, std::memory_order_release);
        ReleaseSRWLockExclusive(&ch.spill_lock);
    }
    return total;
}

void Rv2PipelineController::push_lifecycle_event(const Rv2LifecycleEvent& ev) {
    Rv2LifecycleEvent tagged = ev;
    if (tagged.scene_gen == 0u) {
        tagged.scene_gen = scene_gen_.load(std::memory_order_acquire);
    }
    push_reliable_batch(lifecycle_ch_, &tagged, 1u);
}

void Rv2PipelineController::push_ship_create(
    uint32_t entity_handle,
    uint32_t empire_id,
    uint32_t bucket_id) {
    Rv2LifecycleEvent ev{};
    ev.scene_gen     = scene_gen_.load(std::memory_order_acquire);
    ev.kind          = Rv2LifecycleEventKind::ShipCreate;
    ev.entity_handle = entity_handle;
    ev.aux0          = empire_id;
    ev.aux1          = bucket_id;
    push_reliable_batch(lifecycle_ch_, &ev, 1u);
}

void Rv2PipelineController::push_ship_destroy(uint32_t entity_handle) {
    Rv2LifecycleEvent ev{};
    ev.scene_gen     = scene_gen_.load(std::memory_order_acquire);
    ev.kind          = Rv2LifecycleEventKind::ShipDestroy;
    ev.entity_handle = entity_handle;
    push_reliable_batch(lifecycle_ch_, &ev, 1u);
}

void Rv2PipelineController::push_particle_spawn(const Rv2ParticleSpawnEvent& ev) {
    push_reliable_batch(spawn_ch_, &ev, 1u);
}

void Rv2PipelineController::push_particle_spawns(const Rv2ParticleSpawnEvent* events, size_t count) {
    push_reliable_batch(spawn_ch_, events, count);
}

uint64_t Rv2PipelineController::notify_scene_switch(int32_t new_viewed_system_id) {
    const uint64_t new_gen = scene_gen_.fetch_add(1u, std::memory_order_acq_rel) + 1u;
    active_viewed_sys_     = new_viewed_system_id;
    midtick_sched_.invalidate_scene_caches();

    Rv2LifecycleEvent ev{};
    ev.scene_gen = new_gen;
    ev.kind      = Rv2LifecycleEventKind::SystemSwitch;
    ev.aux0      = static_cast<uint32_t>(new_viewed_system_id);
    push_reliable_batch(lifecycle_ch_, &ev, 1u);

    if (enabled_.load(std::memory_order_acquire) && !worker_paused_.load(std::memory_order_acquire)) {
        wake_worker();
    }
    return new_gen;
}

uint64_t Rv2PipelineController::flush_scene_switch(
    int32_t  new_viewed_system_id,
    uint32_t drain_timeout_ms) noexcept {
    if (!pause_for_reset(drain_timeout_ms)) return 0u;
    count_invalidated_events(true);

    const uint64_t new_gen     = scene_gen_.fetch_add(1u, std::memory_order_acq_rel) + 1u;
    const uint64_t cur_dev_gen = device_gen_.load(std::memory_order_acquire);
    const uint64_t cur_res_gen = resource_gen_.load(std::memory_order_acquire);
    active_viewed_sys_         = new_viewed_system_id;
    stat_scene_clears_.fetch_add(1u, std::memory_order_relaxed);
    midtick_sched_.invalidate_scene_caches();

    for (auto& slot : prep_slots_) {
        slot.clear_all();
    }
    prep_write_idx_     = 0u;
    prep_shared_.store(1u, std::memory_order_release);
    prep_submit_idx_    = 2u;
    has_submitted_slot_ = false;

    snapshot_ring_.reset_quiescent(new_gen, cur_dev_gen, cur_res_gen);
    lifecycle_ch_.reset_quiescent();
    spawn_ch_.reset_quiescent();

    worker_last_scene_gen_          = new_gen;
    worker_clear_particles_pending_ = false;
    worker_live_ships_.clear();
    worker_live_emitters_.clear();
    worker_rescued_lifecycle_.clear();
    worker_rescued_spawns_.clear();
    stat_live_ships_.store(0u, std::memory_order_release);
    stat_live_emitters_.store(0u, std::memory_order_release);

    worker_paused_.store(false, std::memory_order_release);
    return new_gen;
}

void Rv2PipelineController::request_async_drain() noexcept {
    if (enabled_.load(std::memory_order_acquire) && !worker_paused_.load(std::memory_order_acquire)) {
        wake_worker();
    }
}

// ============================================================================
// Persistent `TR_RENDER` Background Worker (Zero Clausewitz TLS Dependency)
// ============================================================================

DWORD WINAPI Rv2PipelineController::worker_thread_entry(LPVOID param) noexcept {
    auto* self = static_cast<Rv2PipelineController*>(param);
    if (self) {
        self->worker_loop();
    }
    return 0u;
}

void Rv2PipelineController::worker_loop() noexcept {
    uint64_t seen_wake_gen = 0u;
    for (;;) {
        if (stopping_.load(std::memory_order_acquire)) {
            break;
        }

        uint64_t cur_wake = wake_gen_.load(std::memory_order_acquire);
        if (cur_wake == seen_wake_gen) {
            bool woke = false;
            for (uint32_t s = 0u; s < 128u; ++s) {
                _mm_pause();
                cur_wake = wake_gen_.load(std::memory_order_acquire);
                if (cur_wake != seen_wake_gen || stopping_.load(std::memory_order_acquire)) {
                    woke = true;
                    break;
                }
            }
            if (!woke) {
                AcquireSRWLockExclusive(&cv_lock_);
                while (wake_gen_.load(std::memory_order_acquire) == seen_wake_gen &&
                       !stopping_.load(std::memory_order_acquire)) {
                    (void)::SleepConditionVariableSRW(&work_cv_, &cv_lock_, INFINITE, 0u);
                }
                cur_wake = wake_gen_.load(std::memory_order_acquire);
                ReleaseSRWLockExclusive(&cv_lock_);
            }
        }

        if (stopping_.load(std::memory_order_acquire)) {
            break;
        }

        seen_wake_gen = cur_wake;

        if (!worker_paused_.load(std::memory_order_acquire) &&
            enabled_.load(std::memory_order_acquire) &&
            !fallback_latch_.is_tripped()) {
            for (;;) {
                const bool fresh_snap    = snapshot_ring_.acquire_latest();
                const bool has_mandatory = (pending_mandatory_events_approx() > 0u);
                if (!fresh_snap && !has_mandatory) {
                    break;
                }
                worker_process_iteration(fresh_snap);
                if (stopping_.load(std::memory_order_acquire) ||
                    worker_paused_.load(std::memory_order_acquire)) {
                    break;
                }
            }
        }

        AcquireSRWLockExclusive(&cv_lock_);
        done_gen_.store(seen_wake_gen, std::memory_order_release);
        ::WakeAllConditionVariable(&done_cv_);
        ReleaseSRWLockExclusive(&cv_lock_);
    }

    AcquireSRWLockExclusive(&cv_lock_);
    done_gen_.store(wake_gen_.load(std::memory_order_relaxed), std::memory_order_release);
    worker_released_ = true; // last access to controller storage precedes releasing cv_lock_
    ::WakeAllConditionVariable(&done_cv_);
    ReleaseSRWLockExclusive(&cv_lock_);
}

void Rv2PipelineController::worker_process_iteration(bool has_new_snapshot) noexcept {
    const int64_t w_begin = rv2_qpc_now();

    // Atomically reclaim any unsubmitted prepared frame slot from `prep_shared_` so its
    // mandatory lifecycle & particle spawn events are rescued in exact FIFO order (0 loss,
    // 0 duplicate submission, 0 leaked CommandLists!).
    const uint32_t prev_shared = prep_shared_.exchange(
        prep_write_idx_ & kPrepIndexMask, std::memory_order_acq_rel);
    prep_write_idx_ = prev_shared & kPrepIndexMask;
    Rv2PreparedFrame& slot = prep_slots_[prep_write_idx_];

    worker_rescued_lifecycle_.clear();
    worker_rescued_spawns_.clear();
    if ((prev_shared & kPrepDirtyBit) != 0u) {
        stat_prepared_superseded_.fetch_add(1u, std::memory_order_relaxed);
        if (!slot.events_submitted) {
            worker_rescued_lifecycle_ = std::move(slot.lifecycle_events);
            worker_rescued_spawns_    = std::move(slot.spawn_events);
        }
    }
    slot.clear_all();

    const Rv2SceneSnapshot& snap = snapshot_ring_.current_read();
    const uint64_t cur_scene_gen = std::max(
        scene_gen_.load(std::memory_order_acquire), snap.gen.scene_gen);

    // Check for `scene_gen` system/galaxy switch invalidation
    if (worker_last_scene_gen_ != 0u && cur_scene_gen != worker_last_scene_gen_) {
        worker_live_ships_.clear();
        worker_live_emitters_.clear();
        // Discard pre-switch particle spawns while retaining lifecycle events >= cur_scene_gen
        worker_rescued_spawns_.clear();
        worker_clear_particles_pending_ = true;
        stat_scene_clears_.fetch_add(1u, std::memory_order_relaxed);
    }
    worker_last_scene_gen_ = cur_scene_gen;

    // Seed slot event vectors with any rescued unsubmitted events, then drain fresh SPSC + spill events
    for (const auto& ev : worker_rescued_lifecycle_) {
        if (ev.scene_gen >= cur_scene_gen || ev.kind == Rv2LifecycleEventKind::ResetAll) {
            slot.lifecycle_events.push_back(ev);
        }
    }
    slot.spawn_events = std::move(worker_rescued_spawns_);

    std::vector<Rv2LifecycleEvent> newly_drained_lc;
    const size_t n_lc = drain_reliable_all(lifecycle_ch_, newly_drained_lc);
    if (n_lc > 0u) {
        stat_lifecycle_worker_.fetch_add(n_lc, std::memory_order_relaxed);
        for (const auto& ev : newly_drained_lc) {
            switch (ev.kind) {
                case Rv2LifecycleEventKind::ShipCreate:
                    if (ev.scene_gen >= cur_scene_gen) {
                        ordered_unique_insert(worker_live_ships_, ev.entity_handle);
                    }
                    break;
                case Rv2LifecycleEventKind::ShipDestroy:
                    ordered_unique_erase(worker_live_ships_, ev.entity_handle);
                    break;
                case Rv2LifecycleEventKind::EmitterCreate:
                    if (ev.scene_gen >= cur_scene_gen) {
                        ordered_unique_insert(worker_live_emitters_, ev.entity_handle);
                    }
                    break;
                case Rv2LifecycleEventKind::EmitterDestroy:
                    ordered_unique_erase(worker_live_emitters_, ev.entity_handle);
                    break;
                case Rv2LifecycleEventKind::SystemSwitch:
                    worker_live_ships_.clear();
                    worker_live_emitters_.clear();
                    slot.spawn_events.clear();
                    worker_clear_particles_pending_ = true;
                    stat_scene_clears_.fetch_add(1u, std::memory_order_relaxed);
                    break;
                case Rv2LifecycleEventKind::ResetAll:
                    worker_live_ships_.clear();
                    worker_live_emitters_.clear();
                    slot.spawn_events.clear();
                    worker_clear_particles_pending_ = true;
                    break;
                case Rv2LifecycleEventKind::None:
                default:
                    break;
            }
            slot.lifecycle_events.push_back(ev);
        }
        stat_live_ships_.store(static_cast<uint32_t>(worker_live_ships_.size()), std::memory_order_relaxed);
        stat_live_emitters_.store(
            static_cast<uint32_t>(worker_live_emitters_.size()), std::memory_order_relaxed);
    }

    const size_t prev_spawns = slot.spawn_events.size();
    const size_t n_spawns    = drain_reliable_all(spawn_ch_, slot.spawn_events);
    if (n_spawns > 0u) {
        stat_spawns_worker_.fetch_add(n_spawns, std::memory_order_relaxed);
        // If a SystemSwitch event was drained in this same batch, drop pre-switch spawns
        if (worker_clear_particles_pending_ && prev_spawns > 0u) {
            slot.spawn_events.erase(
                slot.spawn_events.begin(),
                slot.spawn_events.begin() + static_cast<std::ptrdiff_t>(prev_spawns));
        }
    }

    const bool have_valid_snap = (snap.gen.snapshot_seq > 0u && snap.gen.scene_gen == cur_scene_gen);
    if (has_new_snapshot && have_valid_snap) {
        worker_last_snap_seq_ = snap.gen.snapshot_seq;
    }

    const bool pulse_clear = worker_clear_particles_pending_;
    if (have_valid_snap || !slot.lifecycle_events.empty() || !slot.spawn_events.empty()) {
        worker_pack_and_record(snap, slot, pulse_clear);
        if (have_valid_snap && pulse_clear) {
            worker_clear_particles_pending_ = false;
        }
    }

    const uint32_t prep_us = synthetic_worker_prep_us_.load(std::memory_order_relaxed);
    if (prep_us > 0u) {
        const int64_t freq        = rv2_qpc_freq();
        const int64_t target_qpc  = w_begin + (freq * static_cast<int64_t>(prep_us)) / 1000000LL;
        while (rv2_qpc_now() < target_qpc && !stopping_.load(std::memory_order_relaxed)) {
            _mm_pause();
        }
    }

    const int64_t w_end   = rv2_qpc_now();
    slot.publish_qpc      = snap.clock.publish_qpc;
    slot.worker_begin_qpc = w_begin;
    slot.worker_end_qpc   = w_end;
    if (slice_trace_) slice_trace_->worker.append(Rv2SliceKind::Render, w_begin, w_end);

    // Publish prepared frame atomically for `TR_0_MAIN`
    const uint32_t next_shared = (prep_write_idx_ & kPrepIndexMask) | kPrepDirtyBit;
    const uint32_t old_shared  = prep_shared_.exchange(next_shared, std::memory_order_acq_rel);
    prep_write_idx_            = old_shared & kPrepIndexMask;
    stat_prepared_built_.fetch_add(1u, std::memory_order_relaxed);
}

void Rv2PipelineController::worker_pack_and_record(
    const Rv2SceneSnapshot& snap,
    Rv2PreparedFrame&       slot,
    bool                    pulse_clear_particles) noexcept {
    const size_t n_nodes  = snap.nodes.size();
    slot.gen              = snap.gen;
    slot.gen.scene_gen    = worker_last_scene_gen_;
    slot.gen.device_gen   = device_gen_.load(std::memory_order_acquire);
    slot.clock            = snap.clock;
    slot.camera_cb        = snap.camera;
    slot.opaque_pass      = snap.opaque_pass;
    slot.viewed_system_id = snap.viewed_system_id;
    slot.zoom_step        = snap.zoom_step;
    slot.total_nodes      = (n_nodes > 0u) ? static_cast<uint32_t>(n_nodes) : snap.camera.node_count;
    slot.fallback_nodes   = snap.fallback_count;
    slot.packed_emitters  = snap.emitters;

    const float alpha = std::clamp(snap.clock.interp_alpha, 0.0f, 1.0f);
    const float dt_fx = (snap.clock.is_paused != 0u) ? 0.0f : std::max(0.0f, snap.clock.dt_real);

    slot.camera_cb.cam_up_alpha.w        = alpha;
    slot.camera_cb.cam_right_dt.w        = dt_fx;
    slot.camera_cb.node_count            = slot.total_nodes;
    slot.camera_cb.spawn_event_count     = static_cast<uint32_t>(slot.spawn_events.size());
    slot.camera_cb.active_emitter_count  = static_cast<uint32_t>(slot.packed_emitters.size());
    slot.camera_cb.serial_base           = worker_particle_serial_;
    if (snap.clock.is_paused != 0u) {
        slot.camera_cb.flags |= kRv2CamFlagPaused;
    }
    if (snap.clock.is_midtick != 0u) {
        slot.camera_cb.flags |= kRv2CamFlagMidTickInterp;
    }
    if (pulse_clear_particles) {
        slot.camera_cb.flags |= kRv2CamFlagClearParticles;
    }
    for (const auto& sp : slot.spawn_events) {
        worker_particle_serial_ += std::max<uint32_t>(1u, sp.burst_count);
    }

    // 1. Deterministic Bucket Table Preparation & Fast Dense Bucket LUT
    slot.packed_buckets = snap.buckets;
    if (slot.packed_buckets.empty() && n_nodes > 0u) {
        for (const auto& n : snap.nodes) {
            if ((n.flags & kRv2NodeFlagFallback) != 0u || (n.flags & kRv2NodeFlagVisible) == 0u) {
                continue;
            }
            const auto it = std::find_if(
                slot.packed_buckets.begin(),
                slot.packed_buckets.end(),
                [&](const Rv2GpuBucketDesc& b) noexcept { return b.bucket_id == n.bucket_id; });
            if (it == slot.packed_buckets.end()) {
                Rv2GpuBucketDesc bd{};
                bd.bucket_id   = n.bucket_id;
                bd.index_count = 3u;
                bd.sort_key    = n.bucket_id;
                slot.packed_buckets.push_back(bd);
            }
        }
    }

    std::sort(
        slot.packed_buckets.begin(),
        slot.packed_buckets.end(),
        [](const Rv2GpuBucketDesc& a, const Rv2GpuBucketDesc& b) noexcept {
            return (a.sort_key != b.sort_key) ? (a.sort_key < b.sort_key) : (a.bucket_id < b.bucket_id);
        });

    if (n_nodes > 0u) {
        stat_worker_nodes_packed_.fetch_add(n_nodes, std::memory_order_relaxed);
        constexpr size_t kFastBucketLutCap = 4096u;
        if (worker_fast_bucket_lut_.size() < kFastBucketLutCap) {
            worker_fast_bucket_lut_.assign(kFastBucketLutCap, -1);
        } else {
            std::fill(worker_fast_bucket_lut_.begin(), worker_fast_bucket_lut_.end(), -1);
        }
        for (size_t bi = 0u; bi < slot.packed_buckets.size(); ++bi) {
            const uint32_t bid = slot.packed_buckets[bi].bucket_id;
            if (bid < kFastBucketLutCap) {
                worker_fast_bucket_lut_[bid] = static_cast<int32_t>(bi);
            }
        }

        // 2. O(N) Pass 1: Hierarchical Pose Interpolation (`lerp` + `slerp` + Parent -> Child) & Frustum Cull
        bool frustum_active = false;
        for (uint32_t p = 0u; p < 6u; ++p) {
            const auto& pl = slot.camera_cb.frustum_planes[p];
            if ((pl.x * pl.x + pl.y * pl.y + pl.z * pl.z) >= 1e-8f) {
                frustum_active = true;
                break;
            }
        }

        worker_world_mats_.resize(n_nodes);
        worker_surviving_refs_.clear();
        if (worker_surviving_refs_.capacity() < n_nodes) {
            worker_surviving_refs_.reserve(n_nodes);
        }
        worker_bucket_counts_.assign(slot.packed_buckets.size(), 0u);
        uint32_t dyn_fallback_cnt = 0u;

        for (size_t i = 0u; i < n_nodes; ++i) {
            const Rv2GpuPoseInput& n = snap.nodes[i];
            const Affine3x4 local_m = compose_trs_3x4(n, alpha);
            Affine3x4 wm = local_m;
            if (n.parent_index != kRv2InvalidParent && static_cast<size_t>(n.parent_index) < i) {
                const auto& pw = worker_world_mats_[n.parent_index];
                wm = mul_affine_3x4({ pw.r0, pw.r1, pw.r2, pw.approx_scale }, local_m);
            }
            worker_world_mats_[i] = { wm.r0, wm.r1, wm.r2, wm.approx_scale };

            if ((n.flags & kRv2NodeFlagFallback) != 0u) {
                ++dyn_fallback_cnt;
                continue;
            }
            if ((n.flags & kRv2NodeFlagVisible) == 0u) {
                continue;
            }

            const float world_radius = std::max(0.0f, n.prev_pos_radius.w) * wm.approx_scale;
            if (!sphere_inside_frustum(
                    slot.camera_cb.frustum_planes, frustum_active, wm.r0.w, wm.r1.w, wm.r2.w, world_radius)) {
                continue;
            }

            int32_t b_slot = (n.bucket_id < kFastBucketLutCap) ? worker_fast_bucket_lut_[n.bucket_id] : -1;
            if (b_slot < 0) {
                for (size_t bi = 0u; bi < slot.packed_buckets.size(); ++bi) {
                    if (slot.packed_buckets[bi].bucket_id == n.bucket_id) {
                        b_slot = static_cast<int32_t>(bi);
                        break;
                    }
                }
            }
            if (b_slot < 0) continue;

            const auto ub = static_cast<uint32_t>(b_slot);
            ++worker_bucket_counts_[ub];
            worker_surviving_refs_.push_back({ static_cast<uint32_t>(i), ub });
        }

        if (slot.fallback_nodes == 0u) {
            slot.fallback_nodes = dyn_fallback_cnt;
        }
        slot.visible_nodes = static_cast<uint32_t>(worker_surviving_refs_.size());

        // 3. O(B + N) Prefix-Sum Bucket Offsets, Indirect Draw Args & Single-Pass Contiguous Scatter
        worker_bucket_cursors_.resize(slot.packed_buckets.size());
        slot.indirect_args.resize(slot.packed_buckets.size());
        uint32_t prefix_offset     = 0u;
        uint32_t active_bucket_cnt = 0u;

        for (size_t bi = 0u; bi < slot.packed_buckets.size(); ++bi) {
            Rv2GpuBucketDesc& bd       = slot.packed_buckets[bi];
            const uint32_t inst_cnt    = worker_bucket_counts_[bi];
            bd.instance_base_offset    = prefix_offset;
            bd.instance_capacity       = inst_cnt;
            worker_bucket_cursors_[bi] = prefix_offset;
            prefix_offset += inst_cnt;
            if (inst_cnt > 0u) {
                ++active_bucket_cnt;
            }

            Rv2DrawIndexedInstancedArgs args{};
            args.index_count_per_instance = bd.index_count;
            args.instance_count           = inst_cnt;
            args.start_index_location     = bd.start_index;
            args.base_vertex_location     = bd.base_vertex;
            args.start_instance_location  = 0u;
            slot.indirect_args[bi]        = args;
        }

        slot.packed_instances.resize(prefix_offset);
        for (const WorkerSurvivingRef& ref : worker_surviving_refs_) {
            const Rv2GpuPoseInput& n     = snap.nodes[ref.node_idx];
            const WorkerAffineScratch& w = worker_world_mats_[ref.node_idx];
            const uint32_t dst_slot      = worker_bucket_cursors_[ref.bucket_slot]++;
            Rv2GpuSceneInstance& inst    = slot.packed_instances[dst_slot];
            inst.world_r0                = w.r0;
            inst.world_r1                = w.r1;
            inst.world_r2                = w.r2;
            inst.primary_color           = n.primary_color;
            inst.secondary_color         = n.secondary_color;
            inst.obj_vars                = n.obj_vars;
            inst.emblem_and_uv           = n.emblem_and_uv;
            inst.bucket_id               = n.bucket_id;
            inst.empire_id               = n.empire_id;
            inst.flags                   = n.flags;
            inst.node_index              = ref.node_idx;
        }

        slot.active_buckets = active_bucket_cnt;
    } else {
        // Bucket-metadata-only overlap path (`Rv2GpuSceneRenderer` uploads & culls nodes via GPU CS):
        // skip O(N) CPU slerp/cull/scatter and record multi-bucket `ID3D11CommandList` directly!
        slot.visible_nodes = 0u;
        slot.active_buckets = static_cast<uint32_t>(slot.packed_buckets.size());
        slot.packed_instances.clear();
        slot.indirect_args.clear();
    }
    slot.camera_cb.bucket_count = static_cast<uint32_t>(slot.packed_buckets.size());

    // 4. Pure-COM D3D11 Direct DeferredContext Recording (0 intermediate 2 MiB blob copy,
    //    1 single CB1 ring Map + VSSetConstantBuffers1 across all buckets!) or Fallback Stream
    AcquireSRWLockShared(&binding_lock_);
    const auto mode  = static_cast<Rv2RecordMode>(record_mode_.load(std::memory_order_acquire));
    slot.record_mode = mode;

    if (mode != Rv2RecordMode::Inactive && device_) {
        const Rv2RenderBackendCallbacks cbs = backend_cbs_;
        const bool use_cb1_ring = has_cb_offsetting_;
        const uint32_t n_bck    = std::min<uint32_t>(
            static_cast<uint32_t>(slot.packed_buckets.size()), gpu_bucket_cap_);

        const bool has_internal_bindings = !bucket_bindings_.empty();
        if (has_internal_bindings && use_cb1_ring && n_bck > 0u) {
            slot.packed_cb1_ring.assign(static_cast<size_t>(gpu_bucket_cap_) * 256u, 0u);
            for (uint32_t bi = 0u; bi < n_bck; ++bi) {
                const uint32_t base_off = slot.packed_buckets[bi].instance_base_offset;
                std::memcpy(slot.packed_cb1_ring.data() + static_cast<size_t>(bi) * 256u, &base_off, 4u);
            }
        }
        if (has_internal_bindings && !slot.indirect_args.empty()) {
            slot.packed_indirect_slab.assign(gpu_bucket_cap_, Rv2DrawIndexedInstancedArgs{});
            std::memcpy(
                slot.packed_indirect_slab.data(),
                slot.indirect_args.data(),
                static_cast<size_t>(n_bck) * sizeof(Rv2DrawIndexedInstancedArgs));
        }

        auto build_fallback_packet_stream = [&]() {
            slot.opaque_packets.clear();
            slot.opaque_packets.reserve(
                n_bck + 8u,
                sizeof(Rv2GpuCameraCB) +
                    slot.packed_instances.size() * sizeof(Rv2GpuSceneInstance) +
                    slot.packed_cb1_ring.size() +
                    slot.packed_indirect_slab.size() * sizeof(Rv2DrawIndexedInstancedArgs) +
                    slot.spawn_events.size() * sizeof(Rv2ParticleSpawnEvent));

            if (pass_target_.bind_targets || pass_target_.bind_vp) {
                slot.opaque_packets.set_pass_targets(pass_target_);
            }
            slot.opaque_packets.push_update_default(
                gpu_camera_cb_.get(), &slot.camera_cb, static_cast<uint32_t>(sizeof(Rv2GpuCameraCB)));
            if (use_cb1_ring && !slot.packed_cb1_ring.empty()) {
                slot.opaque_packets.push_update_default(
                    gpu_bucket_cb_b1_.get(),
                    slot.packed_cb1_ring.data(),
                    static_cast<uint32_t>(slot.packed_cb1_ring.size()));
            }
            if (!slot.packed_instances.empty()) {
                const uint32_t upload_inst = std::min<uint32_t>(
                    static_cast<uint32_t>(slot.packed_instances.size()), gpu_instance_cap_);
                slot.opaque_packets.push_update_default_box(
                    gpu_instance_sb_.get(),
                    slot.packed_instances.data(),
                    upload_inst * static_cast<uint32_t>(sizeof(Rv2GpuSceneInstance)));
            }
            if (!slot.spawn_events.empty()) {
                const uint32_t upload_sp = std::min<uint32_t>(
                    static_cast<uint32_t>(slot.spawn_events.size()), gpu_spawn_cap_);
                slot.opaque_packets.push_update_default_box(
                    gpu_spawn_sb_.get(),
                    slot.spawn_events.data(),
                    upload_sp * static_cast<uint32_t>(sizeof(Rv2ParticleSpawnEvent)));
            }
            if (!slot.packed_indirect_slab.empty()) {
                slot.opaque_packets.push_update_default(
                    gpu_indirect_args_.get(),
                    slot.packed_indirect_slab.data(),
                    static_cast<uint32_t>(slot.packed_indirect_slab.size() * sizeof(Rv2DrawIndexedInstancedArgs)));
            }
            slot.opaque_packets.push_bind_camera_and_instances(
                gpu_camera_cb_.get(), gpu_instance_srv_.get(), 0u);

            if (has_internal_bindings) {
                const uint32_t draw_bck = std::min<uint32_t>(
                    n_bck, static_cast<uint32_t>(slot.indirect_args.size()));
                for (uint32_t bi = 0u; bi < draw_bck; ++bi) {
                    const auto& bd   = slot.packed_buckets[bi];
                    const auto& args = slot.indirect_args[bi];
                    if (args.instance_count == 0u || args.index_count_per_instance == 0u) continue;
                    const auto bit = std::find_if(
                        bucket_bindings_.begin(),
                        bucket_bindings_.end(),
                        [&](const Rv2BucketDrawBinding& b) noexcept { return b.bucket_id == bd.bucket_id; });
                    if (bit == bucket_bindings_.end()) continue;
                    const uint32_t bind_idx = slot.opaque_packets.add_bucket_binding(*bit);
                    slot.opaque_packets.push_draw_bucket_indexed_indirect(
                        bind_idx,
                        gpu_indirect_args_.get(),
                        bi * static_cast<uint32_t>(sizeof(Rv2DrawIndexedInstancedArgs)),
                        gpu_bucket_cb_b1_.get(),
                        bd.instance_base_offset,
                        use_cb1_ring ? (bi * 16u) : 0xFFFFFFFFu);
                }
            }
        };

        if (mode == Rv2RecordMode::DeferredCommandList && deferred_ctx_) {
            com::Rv2ID3D11DeviceContext* dctx = deferred_ctx_.get();
            const auto* vt                    = dctx->lpVtbl;
            HRESULT hr                        = S_OK;

            // NOTE: Large contiguous sysmem->VRAM transfers (`packed_instances`, `packed_cb1_ring`,
            // `packed_indirect_slab`) are uploaded on `ImmediateContext` in `0.39 ms` right before
            // `ExecuteCommandList`, avoiding D3D11 `DeferredContext` temporary 4 MiB VirtualAlloc
            // kernel page-zeroing stalls (`~15-18 ms`) while `TR_RENDER` records all 100..300
            // draw batches & state transitions into `ID3D11CommandList` in `~25 us`!
            if (pass_target_.bind_targets) {
                com::Rv2ID3D11RenderTargetView* rtv = pass_target_.rtv;
                vt->OMSetRenderTargets(dctx, rtv ? 1u : 0u, rtv ? &rtv : nullptr, pass_target_.dsv);
            }
            if (pass_target_.bind_vp) {
                vt->RSSetViewports(dctx, 1u, &pass_target_.viewport);
            }

            uint32_t draws = 0u;
            if (has_internal_bindings && !slot.indirect_args.empty()) {
                const uint32_t draw_bck = std::min<uint32_t>(
                    n_bck, static_cast<uint32_t>(slot.indirect_args.size()));
                com::Rv2ID3D11Buffer* cb0             = gpu_camera_cb_.get();
                com::Rv2ID3D11ShaderResourceView* srv = gpu_instance_srv_.get();
                vt->VSSetConstantBuffers(dctx, 0u, 1u, &cb0);
                vt->PSSetConstantBuffers(dctx, 0u, 1u, &cb0);
                vt->VSSetShaderResources(dctx, 0u, 1u, &srv);

                com::Rv2ID3D11InputLayout*        cur_il   = nullptr;
                com::Rv2ID3D11Buffer*             cur_vb   = nullptr;
                com::Rv2ID3D11Buffer*             cur_ib   = nullptr;
                com::Rv2ID3D11VertexShader*       cur_vs   = nullptr;
                com::Rv2ID3D11PixelShader*        cur_ps   = nullptr;
                com::Rv2ID3D11BlendState*         cur_bs   = nullptr;
                com::Rv2ID3D11DepthStencilState*  cur_ds   = nullptr;
                com::Rv2ID3D11RasterizerState*    cur_rs   = nullptr;
                uint32_t                          cur_topo = 0u;
                const float blend_f[4] = { 1.0f, 1.0f, 1.0f, 1.0f };

                for (uint32_t bi = 0u; bi < draw_bck; ++bi) {
                    const auto& bd   = slot.packed_buckets[bi];
                    const auto& args = slot.indirect_args[bi];
                    if (args.instance_count == 0u || args.index_count_per_instance == 0u) continue;
                    const auto bit = std::find_if(
                        bucket_bindings_.begin(),
                        bucket_bindings_.end(),
                        [&](const Rv2BucketDrawBinding& b) noexcept { return b.bucket_id == bd.bucket_id; });
                    if (bit == bucket_bindings_.end()) continue;

                    const Rv2BucketDrawBinding& b = *bit;
                    if (b.input_layout && b.input_layout != cur_il) {
                        vt->IASetInputLayout(dctx, b.input_layout);
                        cur_il = b.input_layout;
                    }
                    if (b.vb0 && b.vb0 != cur_vb) {
                        com::Rv2ID3D11Buffer* vb = b.vb0;
                        vt->IASetVertexBuffers(dctx, 0u, 1u, &vb, &b.vb0_stride, &b.vb0_offset);
                        cur_vb = b.vb0;
                    }
                    if (b.ib && b.ib != cur_ib) {
                        vt->IASetIndexBuffer(dctx, b.ib, b.ib_format, b.ib_offset);
                        cur_ib = b.ib;
                    }
                    if (b.topology != cur_topo) {
                        vt->IASetPrimitiveTopology(dctx, b.topology);
                        cur_topo = b.topology;
                    }
                    if (b.vs && b.vs != cur_vs) {
                        vt->VSSetShader(dctx, b.vs, nullptr, 0u);
                        cur_vs = b.vs;
                    }
                    if (b.ps && b.ps != cur_ps) {
                        vt->PSSetShader(dctx, b.ps, nullptr, 0u);
                        cur_ps = b.ps;
                    }
                    if (b.blend_state && b.blend_state != cur_bs) {
                        vt->OMSetBlendState(dctx, b.blend_state, blend_f, 0xFFFFFFFFu);
                        cur_bs = b.blend_state;
                    }
                    if (b.ds_state && b.ds_state != cur_ds) {
                        vt->OMSetDepthStencilState(dctx, b.ds_state, b.stencil_ref);
                        cur_ds = b.ds_state;
                    }
                    if (b.rs_state && b.rs_state != cur_rs) {
                        vt->RSSetState(dctx, b.rs_state);
                        cur_rs = b.rs_state;
                    }
                    if (b.ps_srv0 || b.ps_srv1) {
                        com::Rv2ID3D11ShaderResourceView* srvs[2] = { b.ps_srv0, b.ps_srv1 };
                        vt->PSSetShaderResources(dctx, 0u, 2u, srvs);
                    }

                    if (use_cb1_ring && deferred_ctx1_) {
                        com::Rv2ID3D11Buffer* cb1 = gpu_bucket_cb_b1_.get();
                        const uint32_t first_c    = bi * 16u;
                        const uint32_t num_c      = 16u;
                        deferred_ctx1_->lpVtbl->VSSetConstantBuffers1(
                            deferred_ctx1_.get(), 1u, 1u, &cb1, &first_c, &num_c);
                    } else {
                        const uint32_t cb_data[4] = { bd.instance_base_offset, 0u, 0u, 0u };
                        vt->UpdateSubresource(dctx, gpu_bucket_cb_b1_.get(), 0u, nullptr, cb_data, 0u, 0u);
                        com::Rv2ID3D11Buffer* cb1 = gpu_bucket_cb_b1_.get();
                        vt->VSSetConstantBuffers(dctx, 1u, 1u, &cb1);
                    }

                    vt->DrawIndexedInstancedIndirect(
                        dctx,
                        gpu_indirect_args_.get(),
                        bi * static_cast<uint32_t>(sizeof(Rv2DrawIndexedInstancedArgs)));
                    ++draws;
                }
            }

            if (SUCCEEDED(hr) && cbs.record_opaque_pass) {
                hr = cbs.record_opaque_pass(cbs.user_ctx, dctx, slot, &draws);
            }
            if (SUCCEEDED(hr)) {
                hr = vt->FinishCommandList(dctx, 0, slot.opaque_cmd_list.put());
            }
            if (SUCCEEDED(hr)) {
                slot.recorded_draws += draws;
                stat_deferred_cl_recorded_.fetch_add(1u, std::memory_order_relaxed);
            } else {
                vt->ClearState(dctx);
                slot.opaque_cmd_list.reset();
                if (is_dxgi_device_lost_hr(hr)) {
                    fallback_latch_.trip(Rv2FallbackReason::DeviceLostOrReset);
                } else {
                    slot.record_mode = Rv2RecordMode::PrepackagedPacketStream;
                    build_fallback_packet_stream();
                    stat_deferred_degradations_.fetch_add(1u, std::memory_order_relaxed);
                }
            }

            if (SUCCEEDED(hr) && slot.record_mode == Rv2RecordMode::DeferredCommandList &&
                cbs.record_fx_pass != nullptr) {
                uint32_t fx_draws = 0u;
                HRESULT fx_hr     = cbs.record_fx_pass(cbs.user_ctx, dctx, slot, &fx_draws);
                if (SUCCEEDED(fx_hr)) {
                    fx_hr = vt->FinishCommandList(dctx, 0, slot.fx_cmd_list.put());
                }
                if (SUCCEEDED(fx_hr)) {
                    slot.recorded_draws += fx_draws;
                    stat_deferred_cl_recorded_.fetch_add(1u, std::memory_order_relaxed);
                } else {
                    vt->ClearState(dctx);
                    slot.fx_cmd_list.reset();
                }
            }
        } else {
            build_fallback_packet_stream();
        }
    }
    ReleaseSRWLockShared(&binding_lock_);
}

// ============================================================================
// Main-Thread Submission & QPC Overlap Recording (`TR_0_MAIN`)
// ============================================================================

bool Rv2PipelineController::acquire_prepared_opaque_cl(
    bool                       is_midtick,
    bool                       is_paused,
    AcquiredOpaqueCommandList* out_cl,
    Rv2FrameTelemetry*         out_telemetry) noexcept {
    if (out_cl) {
        out_cl->cmd_list.reset();
        out_cl->scene_gen      = 0u;
        out_cl->device_gen     = 0u;
        out_cl->resource_gen   = 0u;
        out_cl->snapshot_seq   = 0u;
        out_cl->recorded_draws = 0u;
        out_cl->opaque_pass    = {};
        out_cl->fresh          = false;
    }
    if (!enabled_.load(std::memory_order_acquire) || fallback_latch_.is_tripped()) {
        return false;
    }

    const int64_t submit_begin = rv2_qpc_now();

    bool fresh_prepared = false;
    uint32_t cur_shared = prep_shared_.load(std::memory_order_acquire);
    while ((cur_shared & kPrepDirtyBit) != 0u) {
        if (prep_shared_.compare_exchange_weak(
                cur_shared,
                prep_submit_idx_ & kPrepIndexMask,
                std::memory_order_acq_rel,
                std::memory_order_acquire)) {
            prep_slots_[prep_submit_idx_].release_command_lists();
            prep_submit_idx_    = cur_shared & kPrepIndexMask;
            has_submitted_slot_ = true;
            fresh_prepared      = true;
            break;
        }
    }

    if (!has_submitted_slot_) {
        return false;
    }

    Rv2PreparedFrame& slot = prep_slots_[prep_submit_idx_];

    uint32_t retired_spawns = 0u;
    if (!slot.events_submitted) {
        Rv2EventRetireCallback cb = nullptr;
        void*                  cb_ctx = nullptr;
        AcquireSRWLockShared(&binding_lock_);
        cb     = retire_cb_;
        cb_ctx = retire_cb_ctx_;
        ReleaseSRWLockShared(&binding_lock_);

        if (cb && (!slot.lifecycle_events.empty() || !slot.spawn_events.empty())) {
            cb(cb_ctx,
               slot.lifecycle_events.data(),
               slot.lifecycle_events.size(),
               slot.spawn_events.data(),
               slot.spawn_events.size());
        }
        stat_lifecycle_retired_.fetch_add(slot.lifecycle_events.size(), std::memory_order_relaxed);
        stat_spawns_retired_.fetch_add(slot.spawn_events.size(), std::memory_order_relaxed);
        retired_spawns        = static_cast<uint32_t>(slot.spawn_events.size());
        slot.events_submitted = true;
    }

    if (out_cl) {
        if (slot.opaque_cmd_list) {
            // Keep AddRef'd copy so the same CommandList can also serve subsequent MidTick
            // frames on identical (scene_gen, device_gen, resource_gen, pass_target) if needed.
            out_cl->cmd_list.add_ref_from(slot.opaque_cmd_list.get());
        }
        out_cl->scene_gen      = slot.gen.scene_gen;
        out_cl->device_gen     = slot.gen.device_gen;
        out_cl->resource_gen   = slot.gen.resource_gen;
        out_cl->snapshot_seq   = slot.gen.snapshot_seq;
        out_cl->recorded_draws = slot.recorded_draws;
        out_cl->opaque_pass    = slot.opaque_pass;
        out_cl->fresh          = fresh_prepared;
    }

    const int64_t submit_end = rv2_qpc_now();
    const int64_t freq       = rv2_qpc_freq();
    const uint64_t fid       = ++submitted_frame_seq_;

    Rv2FrameTelemetry rec{};
    rec.scene_gen         = slot.gen.scene_gen;
    rec.frame_id          = fid;
    rec.snapshot_seq      = slot.gen.snapshot_seq;
    rec.date_ticks        = slot.clock.date_ticks;
    rec.subtick           = slot.clock.subtick;
    rec.is_midtick        = is_midtick ? 1u : static_cast<uint8_t>(slot.clock.is_midtick != 0u ? 1u : 0u);
    rec.submitted         = 1u;
    rec.displayed         = 1u;
    rec.unique_content    = (fresh_prepared || !is_paused) ? 1u : 0u;
    rec.publish_qpc       = fresh_prepared ? slot.publish_qpc : 0;
    rec.worker_begin_qpc  = fresh_prepared ? slot.worker_begin_qpc : 0;
    rec.worker_end_qpc    = fresh_prepared ? slot.worker_end_qpc : 0;
    rec.submit_begin_qpc  = submit_begin;
    rec.submit_end_qpc    = submit_end;
    rec.display_qpc       = submit_end;
    rec.qpc_frequency     = freq;

    int64_t best_ov        = -1;
    SimInterval chosen_sim = {};
    for (size_t i = 0u; i < recent_sim_count_; ++i) {
        const SimInterval& cand = recent_sim_slices_[i];
        if (rec.worker_end_qpc > rec.worker_begin_qpc) {
            const int64_t ov = rv2_overlap_qpc(
                cand.begin_qpc, cand.end_qpc, rec.worker_begin_qpc, rec.worker_end_qpc);
            if (ov > best_ov) {
                best_ov    = ov;
                chosen_sim = cand;
            }
        } else if (cand.end_qpc > chosen_sim.end_qpc) {
            chosen_sim = cand;
        }
    }
    if (active_sim_begin_qpc_ > 0 && submit_begin > active_sim_begin_qpc_) {
        const int64_t ov = (rec.worker_end_qpc > rec.worker_begin_qpc)
                               ? rv2_overlap_qpc(
                                     active_sim_begin_qpc_,
                                     submit_begin,
                                     rec.worker_begin_qpc,
                                     rec.worker_end_qpc)
                               : 0;
        if (ov > best_ov) {
            chosen_sim = { active_sim_begin_qpc_, submit_begin };
        }
    }

    rec.sim_begin_qpc = chosen_sim.begin_qpc;
    rec.sim_end_qpc   = chosen_sim.end_qpc;
    rec.sim_slice_qpc = (chosen_sim.end_qpc > chosen_sim.begin_qpc)
                            ? (chosen_sim.end_qpc - chosen_sim.begin_qpc)
                            : 0;
    rec.finalize_overlap();

    if (last_submit_display_qpc_ > 0 && submit_end > last_submit_display_qpc_) {
        rec.interval_ms = static_cast<float>(rv2_qpc_to_ms(submit_end - last_submit_display_qpc_, freq));
    }
    last_submit_display_qpc_ = submit_end;

    rec.total_nodes    = slot.total_nodes;
    rec.visible_nodes  = slot.visible_nodes;
    rec.bucket_draws   = slot.recorded_draws;
    rec.fallback_draws = slot.fallback_nodes;
    rec.spawn_events   = retired_spawns;

    if (telemetry_ring_) {
        telemetry_ring_->record(rec);
    }
    if (out_telemetry) {
        *out_telemetry = rec;
    }
    stat_prepared_submitted_.fetch_add(1u, std::memory_order_relaxed);
    return true;
}

bool Rv2PipelineController::submit_prepared_frame(
    com::Rv2ID3D11DeviceContext* imm_ctx,
    void*                        sgfx_ctx,
    bool                         is_midtick,
    float                        override_alpha,
    float                        override_dt_real,
    bool                         is_paused,
    Rv2FrameTelemetry*           out_telemetry) noexcept {
    if (!enabled_.load(std::memory_order_acquire) || fallback_latch_.is_tripped()) {
        return false;
    }

    const int64_t submit_begin = rv2_qpc_now();

    // Atomically acquire latest prepared slot via CAS (preserves exact {0,1,2} slot bijection
    // even if `TR_RENDER` concurrently reclaims an unsubmitted dirty slot to rescue events).
    bool fresh_prepared = false;
    uint32_t cur_shared = prep_shared_.load(std::memory_order_acquire);
    while ((cur_shared & kPrepDirtyBit) != 0u) {
        if (prep_shared_.compare_exchange_weak(
                cur_shared,
                prep_submit_idx_ & kPrepIndexMask,
                std::memory_order_acq_rel,
                std::memory_order_acquire)) {
            prep_slots_[prep_submit_idx_].release_command_lists();
            prep_submit_idx_    = cur_shared & kPrepIndexMask;
            has_submitted_slot_ = true;
            fresh_prepared      = true;
            break;
        }
    }

    if (!has_submitted_slot_) {
        return false;
    }

    Rv2PreparedFrame& slot = prep_slots_[prep_submit_idx_];

    // Retire mandatory lifecycle & particle spawn events strictly ONCE per prepared slot
    uint32_t retired_spawns = 0u;
    if (!slot.events_submitted) {
        Rv2EventRetireCallback cb = nullptr;
        void*                  cb_ctx = nullptr;
        AcquireSRWLockShared(&binding_lock_);
        cb     = retire_cb_;
        cb_ctx = retire_cb_ctx_;
        ReleaseSRWLockShared(&binding_lock_);

        if (cb && (!slot.lifecycle_events.empty() || !slot.spawn_events.empty())) {
            cb(cb_ctx,
               slot.lifecycle_events.data(),
               slot.lifecycle_events.size(),
               slot.spawn_events.data(),
               slot.spawn_events.size());
        }
        stat_lifecycle_retired_.fetch_add(slot.lifecycle_events.size(), std::memory_order_relaxed);
        stat_spawns_retired_.fetch_add(slot.spawn_events.size(), std::memory_order_relaxed);
        retired_spawns        = static_cast<uint32_t>(slot.spawn_events.size());
        slot.events_submitted = true;
    }

    uint32_t draws_executed = slot.recorded_draws;

    if (imm_ctx != nullptr) {
        com::Rv2SavedContextState saved_state{};
        saved_state.capture(imm_ctx);

        if (slot.record_mode == Rv2RecordMode::DeferredCommandList) {
            if (slot.opaque_cmd_list) {
                // Fast pinned-DMA ImmediateContext uploads (~0.40 ms for 2 MiB) prior to ExecuteCommandList (~0.01 ms)
                if (gpu_camera_cb_) {
                    imm_ctx->lpVtbl->UpdateSubresource(
                        imm_ctx, gpu_camera_cb_.get(), 0u, nullptr, &slot.camera_cb, 0u, 0u);
                }
                if (gpu_bucket_cb_b1_ && !slot.packed_cb1_ring.empty()) {
                    imm_ctx->lpVtbl->UpdateSubresource(
                        imm_ctx, gpu_bucket_cb_b1_.get(), 0u, nullptr, slot.packed_cb1_ring.data(), 0u, 0u);
                }
                if (gpu_instance_sb_ && !slot.packed_instances.empty()) {
                    const uint32_t upload_inst = std::min<uint32_t>(
                        static_cast<uint32_t>(slot.packed_instances.size()), gpu_instance_cap_);
                    const com::Rv2Box box{
                        0u, 0u, 0u, upload_inst * static_cast<uint32_t>(sizeof(Rv2GpuSceneInstance)), 1u, 1u
                    };
                    imm_ctx->lpVtbl->UpdateSubresource(
                        imm_ctx, gpu_instance_sb_.get(), 0u, &box, slot.packed_instances.data(), 0u, 0u);
                }
                if (gpu_spawn_sb_ && !slot.spawn_events.empty()) {
                    const uint32_t upload_sp = std::min<uint32_t>(
                        static_cast<uint32_t>(slot.spawn_events.size()), gpu_spawn_cap_);
                    const com::Rv2Box box{
                        0u, 0u, 0u, upload_sp * static_cast<uint32_t>(sizeof(Rv2ParticleSpawnEvent)), 1u, 1u
                    };
                    imm_ctx->lpVtbl->UpdateSubresource(
                        imm_ctx, gpu_spawn_sb_.get(), 0u, &box, slot.spawn_events.data(), 0u, 0u);
                }
                if (gpu_indirect_args_ && !slot.packed_indirect_slab.empty()) {
                    imm_ctx->lpVtbl->UpdateSubresource(
                        imm_ctx, gpu_indirect_args_.get(), 0u, nullptr, slot.packed_indirect_slab.data(), 0u, 0u);
                }

                imm_ctx->lpVtbl->ExecuteCommandList(imm_ctx, slot.opaque_cmd_list.get(), 0);
                slot.opaque_cmd_list.reset();
                slot.opaque_submitted = true;
            } else if (!fresh_prepared && gpu_camera_cb_) {
                // Lightweight MidTick re-interpolation beat on existing GPU buffers: update 256B Camera CB
                Rv2GpuCameraCB cb_copy = slot.camera_cb;
                if (is_paused) {
                    if (override_alpha >= 0.0f) {
                        cb_copy.cam_up_alpha.w = std::clamp(override_alpha, 0.0f, 1.0f);
                    }
                    cb_copy.cam_right_dt.w = 0.0f;
                    cb_copy.flags |= kRv2CamFlagPaused;
                } else {
                    if (override_alpha >= 0.0f) cb_copy.cam_up_alpha.w = std::clamp(override_alpha, 0.0f, 1.0f);
                    if (override_dt_real >= 0.0f) cb_copy.cam_right_dt.w = std::max(0.0f, override_dt_real);
                }
                if (is_midtick) cb_copy.flags |= kRv2CamFlagMidTickInterp;
                cb_copy.spawn_event_count = 0u;
                cb_copy.flags &= ~kRv2CamFlagClearParticles;

                imm_ctx->lpVtbl->UpdateSubresource(imm_ctx, gpu_camera_cb_.get(), 0u, nullptr, &cb_copy, 0u, 0u);
            }
            if (slot.fx_cmd_list) {
                imm_ctx->lpVtbl->ExecuteCommandList(imm_ctx, slot.fx_cmd_list.get(), 0);
                slot.fx_cmd_list.reset();
                slot.fx_submitted = true;
            }
        } else if (slot.record_mode == Rv2RecordMode::PrepackagedPacketStream) {
            AcquireSRWLockShared(&binding_lock_);
            const Rv2RenderBackendCallbacks cbs = backend_cbs_;
            ReleaseSRWLockShared(&binding_lock_);

            uint32_t d0 = 0u;
            HRESULT hr = slot.opaque_packets.execute_on_context(imm_ctx, &d0);
            if (SUCCEEDED(hr) && cbs.record_opaque_pass) {
                hr = cbs.record_opaque_pass(cbs.user_ctx, imm_ctx, slot, &d0);
            }
            uint32_t d1 = 0u;
            if (SUCCEEDED(hr) && (!slot.fx_packets.empty() || cbs.record_fx_pass != nullptr)) {
                hr = slot.fx_packets.execute_on_context(imm_ctx, &d1);
                if (SUCCEEDED(hr) && cbs.record_fx_pass) {
                    hr = cbs.record_fx_pass(cbs.user_ctx, imm_ctx, slot, &d1);
                }
            }
            draws_executed = d0 + d1;
            stat_fallback_replayed_.fetch_add(1u, std::memory_order_relaxed);
            if (FAILED(hr) && is_dxgi_device_lost_hr(hr)) {
                fallback_latch_.trip(Rv2FallbackReason::DeviceLostOrReset);
            }
        }

        saved_state.restore(imm_ctx);
        invalidate_sgfx_context_cache(sgfx_ctx);

        AcquireSRWLockShared(&binding_lock_);
        com::Rv2ID3D11Device* dev_raw = device_.get();
        const HRESULT removed_hr = dev_raw ? dev_raw->lpVtbl->GetDeviceRemovedReason(dev_raw) : S_OK;
        ReleaseSRWLockShared(&binding_lock_);

        if (FAILED(removed_hr)) {
            fallback_latch_.trip(Rv2FallbackReason::DeviceLostOrReset);
            return false;
        }
    }

    const int64_t submit_end = rv2_qpc_now();
    const int64_t freq       = rv2_qpc_freq();
    const uint64_t fid       = ++submitted_frame_seq_;

    Rv2FrameTelemetry rec{};
    rec.scene_gen        = slot.gen.scene_gen;
    rec.frame_id         = fid;
    rec.snapshot_seq     = slot.gen.snapshot_seq;
    rec.date_ticks       = slot.clock.date_ticks;
    rec.subtick          = slot.clock.subtick;
    rec.is_midtick       = is_midtick ? 1u : static_cast<uint8_t>(slot.clock.is_midtick != 0u ? 1u : 0u);
    rec.submitted        = 1u;
    rec.displayed        = 1u;
    rec.unique_content   = (fresh_prepared || !is_paused) ? 1u : 0u;
    rec.publish_qpc      = fresh_prepared ? slot.publish_qpc : 0;
    rec.worker_begin_qpc = fresh_prepared ? slot.worker_begin_qpc : 0;
    rec.worker_end_qpc   = fresh_prepared ? slot.worker_end_qpc : 0;
    rec.submit_begin_qpc = submit_begin;
    rec.submit_end_qpc   = submit_end;
    rec.display_qpc      = submit_end;
    rec.qpc_frequency    = freq;
    rec.opaque_submit_qpc = (submit_end > submit_begin) ? (submit_end - submit_begin) : 0;

    // Pair with the best overlapping simulation slice (or latest completed sim slice)
    int64_t best_ov        = -1;
    SimInterval chosen_sim = {};
    for (size_t i = 0u; i < recent_sim_count_; ++i) {
        const SimInterval& cand = recent_sim_slices_[i];
        if (rec.worker_end_qpc > rec.worker_begin_qpc) {
            const int64_t ov = rv2_overlap_qpc(
                cand.begin_qpc, cand.end_qpc, rec.worker_begin_qpc, rec.worker_end_qpc);
            if (ov > best_ov) {
                best_ov    = ov;
                chosen_sim = cand;
            }
        } else if (cand.end_qpc > chosen_sim.end_qpc) {
            chosen_sim = cand;
        }
    }
    // Also consider an actively running simulation slice if `MidTickRender` interrupted mid-slice!
    if (active_sim_begin_qpc_ > 0 && submit_begin > active_sim_begin_qpc_) {
        const int64_t ov = (rec.worker_end_qpc > rec.worker_begin_qpc)
                               ? rv2_overlap_qpc(
                                     active_sim_begin_qpc_,
                                     submit_begin,
                                     rec.worker_begin_qpc,
                                     rec.worker_end_qpc)
                               : 0;
        if (ov > best_ov) {
            chosen_sim = { active_sim_begin_qpc_, submit_begin };
        }
    }

    rec.sim_begin_qpc  = chosen_sim.begin_qpc;
    rec.sim_end_qpc    = chosen_sim.end_qpc;
    rec.sim_slice_qpc  = (chosen_sim.end_qpc > chosen_sim.begin_qpc)
                             ? (chosen_sim.end_qpc - chosen_sim.begin_qpc)
                             : 0;
    rec.finalize_overlap();

    if (last_submit_display_qpc_ > 0 && submit_end > last_submit_display_qpc_) {
        rec.interval_ms = static_cast<float>(rv2_qpc_to_ms(submit_end - last_submit_display_qpc_, freq));
    }
    last_submit_display_qpc_ = submit_end;

    rec.total_nodes    = slot.total_nodes;
    rec.visible_nodes  = slot.visible_nodes;
    rec.bucket_draws   = draws_executed;
    rec.fallback_draws = slot.fallback_nodes;
    rec.spawn_events   = retired_spawns;

    if (telemetry_ring_) {
        telemetry_ring_->record(rec);
    }
    if (out_telemetry) {
        *out_telemetry = rec;
    }
    stat_prepared_submitted_.fetch_add(1u, std::memory_order_relaxed);
    return true;
}

const Rv2PreparedFrame* Rv2PipelineController::current_submitted_frame() const noexcept {
    return is_enabled() && has_submitted_slot_ ? &prep_slots_[prep_submit_idx_] : nullptr;
}

Rv2OverlapSummary Rv2PipelineController::compute_timeline_overlap_summary() const noexcept {
    Rv2OverlapSummary sum{};
    if (!telemetry_ring_) return sum;
    const size_t n = telemetry_ring_->retained_count();
    sum.frame_count = n;
    if (n == 0u) return sum;

    std::vector<QpcInterval> sim_ivs;
    std::vector<QpcInterval> wrk_ivs;
    sim_ivs.reserve(n + recent_sim_count_);
    wrk_ivs.reserve(n);

    for (size_t i = 0u; i < n; ++i) {
        const Rv2FrameTelemetry& r = telemetry_ring_->at_chronological(i);
        if (r.sim_end_qpc > r.sim_begin_qpc) {
            sum.total_sim_qpc += (r.sim_end_qpc - r.sim_begin_qpc);
            sim_ivs.push_back({ r.sim_begin_qpc, r.sim_end_qpc });
        }
        if (r.worker_end_qpc > r.worker_begin_qpc) {
            sum.total_worker_qpc += (r.worker_end_qpc - r.worker_begin_qpc);
            wrk_ivs.push_back({ r.worker_begin_qpc, r.worker_end_qpc });
        }
        sum.per_frame_overlap_qpc += r.sim_render_overlap_qpc;
    }
    for (size_t i = 0u; i < recent_sim_count_; ++i) {
        const auto& s = recent_sim_slices_[i];
        if (s.end_qpc > s.begin_qpc) {
            sim_ivs.push_back({ s.begin_qpc, s.end_qpc });
        }
    }

    merge_intervals_inplace(sim_ivs);
    merge_intervals_inplace(wrk_ivs);

    sum.merged_sim_qpc     = sum_intervals(sim_ivs);
    sum.merged_worker_qpc  = sum_intervals(wrk_ivs);
    sum.merged_overlap_qpc = intersect_merged_intervals(sim_ivs, wrk_ivs);

    if (sum.total_worker_qpc > 0) {
        sum.per_frame_overlap_pct =
            100.0 * static_cast<double>(sum.per_frame_overlap_qpc) / static_cast<double>(sum.total_worker_qpc);
    }
    if (sum.merged_worker_qpc > 0) {
        sum.merged_timeline_overlap_pct =
            100.0 * static_cast<double>(sum.merged_overlap_qpc) / static_cast<double>(sum.merged_worker_qpc);
    }
    return sum;
}

size_t Rv2PipelineController::pending_mandatory_events_approx() const noexcept {
    return lifecycle_ch_.pending_total_approx() + spawn_ch_.pending_total_approx();
}

std::vector<uint32_t> Rv2PipelineController::snapshot_worker_live_ships() noexcept {
    if (reset_failed_.load(std::memory_order_acquire) || !drain_worker_bounded(500u)) return {};
    const bool paused = worker_paused_.exchange(true, std::memory_order_acq_rel);
    std::vector<uint32_t> copy;
    if (drain_worker_bounded(500u)) copy = worker_live_ships_;
    worker_paused_.store(paused, std::memory_order_release);
    return copy;
}

Rv2PipelineStats Rv2PipelineController::stats() const noexcept {
    Rv2PipelineStats s{};
    s.snapshots_published         = snapshot_ring_.published_count();
    s.snapshots_consumed          = snapshot_ring_.consumed_count();
    s.snapshots_superseded        = snapshot_ring_.superseded_count();
    s.bucket_only_publishes       = stat_bucket_only_publishes_.load(std::memory_order_relaxed);
    s.worker_nodes_packed         = stat_worker_nodes_packed_.load(std::memory_order_relaxed);
    s.prepared_frames_built       = stat_prepared_built_.load(std::memory_order_relaxed);
    s.prepared_frames_submitted   = stat_prepared_submitted_.load(std::memory_order_relaxed);
    s.prepared_frames_superseded  = stat_prepared_superseded_.load(std::memory_order_relaxed);
    s.lifecycle_pushed            = lifecycle_ch_.total_pushed.load(std::memory_order_relaxed);
    s.lifecycle_applied_worker    = stat_lifecycle_worker_.load(std::memory_order_relaxed);
    s.lifecycle_retired_submit    = stat_lifecycle_retired_.load(std::memory_order_relaxed);
    s.spawns_pushed               = spawn_ch_.total_pushed.load(std::memory_order_relaxed);
    s.spawns_processed_worker     = stat_spawns_worker_.load(std::memory_order_relaxed);
    s.spawns_retired_submit       = stat_spawns_retired_.load(std::memory_order_relaxed);
    s.lifecycle_invalidated       = stat_lifecycle_invalidated_.load(std::memory_order_relaxed);
    s.spawns_invalidated          = stat_spawns_invalidated_.load(std::memory_order_relaxed);
    s.reset_failed                = reset_failed_.load(std::memory_order_acquire);
    s.backpressure_hits           = lifecycle_ch_.backpressure_hits.load(std::memory_order_relaxed) +
                                    spawn_ch_.backpressure_hits.load(std::memory_order_relaxed);
    s.backpressure_spill_degrades = lifecycle_ch_.spill_degrades.load(std::memory_order_relaxed) +
                                    spawn_ch_.spill_degrades.load(std::memory_order_relaxed);
    s.ring_overflow_drops         = lifecycle_ch_.ring.overflow_drops() +
                                    spawn_ch_.ring.overflow_drops();
    s.deferred_cl_recorded        = stat_deferred_cl_recorded_.load(std::memory_order_relaxed);
    s.fallback_packets_replayed   = stat_fallback_replayed_.load(std::memory_order_relaxed);
    s.deferred_ctx_degradations   = stat_deferred_degradations_.load(std::memory_order_relaxed);
    s.scene_switch_clears         = stat_scene_clears_.load(std::memory_order_relaxed);
    s.device_resets               = stat_device_resets_.load(std::memory_order_relaxed);
    s.worker_live_ships           = stat_live_ships_.load(std::memory_order_relaxed);
    s.worker_live_emitters        = stat_live_emitters_.load(std::memory_order_relaxed);
    s.worker_thread_id            = worker_tid_.load(std::memory_order_acquire);
    s.active_record_mode          = static_cast<Rv2RecordMode>(
        record_mode_.load(std::memory_order_acquire));
    return s;
}

} // namespace mts::rv2
