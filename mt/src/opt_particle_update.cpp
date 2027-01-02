#include "opt_particle_update.h"

#include <immintrin.h>

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <memory>
#include <vector>

#include "win64_v462_9281/layouts.g.h"

namespace mts::particle_update {

namespace {

using namespace mts::sdk::gen::win64_v462_9281;

constexpr uint32_t kV462TimeDateStamp = 0x6b12a621u;
constexpr uint32_t kV462SizeOfImage   = 0x03a68000u;

struct ModuleState {
    bool                 hot_counters       = false;
    bool                 initialized        = false;
    bool                 v1_enabled         = false;
    bool                 fast_sort_active   = false;
    bool                 verify_enabled     = false;
    bool                 v2_enabled         = false;
    bool                 fast_af_active     = false;
    bool                 sort_keycache      = false;
    bool                 v2_verify_enabled  = false;
    int32_t              p1_target_chunk    = 0;
    int32_t              p2_target_chunk    = 0;
    std::atomic<bool>    circuit_broken{false};
    MtLogFn              log_fn             = nullptr;

    PfnPhaseDispatch     orig_p1_dispatch   = nullptr;
    PfnPhaseDispatch     orig_p2_dispatch   = nullptr;
    PfnSortParticles     orig_sort          = nullptr;
    PfnApplyForces       orig_apply_forces  = nullptr;

    // Phase 1 scheduling stats
    std::atomic<uint64_t> p1_dispatches{0u};
    std::atomic<uint64_t> p1_shrunk{0u};
    std::atomic<uint64_t> p1_fb_bad_state{0u};
    std::atomic<uint64_t> p1_orig_chunk_sum{0u};
    std::atomic<uint64_t> p1_new_chunk_sum{0u};
    std::atomic<uint64_t> p1_orig_est_tasks{0u};
    std::atomic<uint64_t> p1_new_est_tasks{0u};
    std::atomic<uint32_t> p1_orig_chunk_max{0u};
    std::atomic<uint32_t> p1_new_chunk_min{0u};

    // Phase 2 scheduling stats
    std::atomic<uint64_t> p2_dispatches{0u};
    std::atomic<uint64_t> p2_batched{0u};
    std::atomic<uint64_t> p2_fb_bad_state{0u};
    std::atomic<uint64_t> p2_orig_est_tasks{0u};
    std::atomic<uint64_t> p2_new_est_tasks{0u};
    std::atomic<uint32_t> p2_new_chunk_max{0u};

    // Sort stats
    std::atomic<uint64_t> sort_calls{0u};
    std::atomic<uint64_t> sort_fast_handled{0u};
    std::atomic<uint64_t> sort_early_empty{0u};
    std::atomic<uint64_t> sort_early_unsorted{0u};
    std::atomic<uint64_t> sort_early_small_gap{0u};
    std::atomic<uint64_t> sort_mode1_runs{0u};
    std::atomic<uint64_t> sort_mode1_keycache{0u};
    std::atomic<uint64_t> sort_mode1_gap1{0u};
    std::atomic<uint64_t> sort_mode2_runs{0u};
    std::atomic<uint64_t> sort_mode3_runs{0u};
    std::atomic<uint64_t> sort_sub_emitters{0u};
    std::atomic<uint64_t> sort_fallbacks{0u};

    // ApplyForces zero-force fast path stats
    std::atomic<uint64_t> af_calls{0u};
    std::atomic<uint64_t> af_no_force{0u};
    std::atomic<uint64_t> af_no_force_empty{0u};
    std::atomic<uint64_t> af_with_forces{0u};
    std::atomic<uint64_t> af_particles_fast{0u};
    std::atomic<uint64_t> af_fallbacks{0u};


    // Verification stats
    std::atomic<uint64_t> verify_p1_ok{0u};
    std::atomic<uint64_t> verify_p1_mismatch{0u};
    std::atomic<uint64_t> verify_p2_ok{0u};
    std::atomic<uint64_t> verify_p2_mismatch{0u};
    std::atomic<uint64_t> verify_sort_ok{0u};
    std::atomic<uint64_t> verify_sort_mismatch{0u};
    std::atomic<uint64_t> verify_sort_skipped{0u};
    std::atomic<uint64_t> verify_af_ok{0u};
    std::atomic<uint64_t> verify_af_mismatch{0u};
    std::atomic<uint64_t> verify_af_skipped{0u};
};

ModuleState g_state;
ParticleUpdateRv2FxHooks g_rv2_fx_hooks{};
ParticleUpdateRv2SkipP1Fn g_rv2_pipeline_skip_p1_cb = nullptr;
ParticleUpdateRv2FilterP1DtFn g_rv2_pipeline_dt_filter_p1_cb = nullptr;

// Lazily allocated per-thread scratch (keeps static PE .tls tiny: 16 B)
struct SortVerifyScratch {
    uint8_t              def_copy[kSubDefStrideBytes] = {};
    uint8_t              em_copy[kSubEmStrideBytes]   = {};
    std::vector<uint8_t> p92_copy;
    std::vector<uint8_t> p40_copy;
    std::vector<uint8_t> af_p40_copy;
};

thread_local std::unique_ptr<SortVerifyScratch> t_verify_scratch;
thread_local std::unique_ptr<std::vector<float>> t_key_heap_scratch;

// ============================================================================
// Typed ABI Field Accessors (all offsets sourced from generated SDK layouts.g.h)
// ============================================================================

template <typename T>
inline T read_field_at(const void* base, mts::sdk::ByteOffset offset) noexcept {
    T val{};
    std::memcpy(&val, static_cast<const uint8_t*>(base) + offset.bytes(), sizeof(T));
    return val;
}

template <typename T>
inline void write_field_at(void* base, mts::sdk::ByteOffset offset, T val) noexcept {
    std::memcpy(static_cast<uint8_t*>(base) + offset.bytes(), &val, sizeof(T));
}

inline void atomic_update_max(std::atomic<uint32_t>& dst, uint32_t val) noexcept {
    uint32_t cur = dst.load(std::memory_order_relaxed);
    while (val > cur && !dst.compare_exchange_weak(cur, val, std::memory_order_relaxed)) {
    }
}

inline void atomic_update_min_nonzero(std::atomic<uint32_t>& dst, uint32_t val) noexcept {
    if (val == 0u) {
        return;
    }
    uint32_t cur = dst.load(std::memory_order_relaxed);
    while ((cur == 0u || val < cur) && !dst.compare_exchange_weak(cur, val, std::memory_order_relaxed)) {
    }
}

inline uint64_t ceil_div_u64(uint64_t n, uint64_t d) noexcept {
    return (d == 0u) ? 0u : ((n + d - 1u) / d);
}

inline bool read_pe_identity(uintptr_t base, uint32_t* out_ts, uint32_t* out_img_sz) noexcept {
    if (base == 0u || !mts_is_readable_range(base, sizeof(IMAGE_DOS_HEADER))) {
        return false;
    }
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0 || dos->e_lfanew > 0x10000) {
        return false;
    }
    const uintptr_t nt_addr = base + static_cast<uintptr_t>(dos->e_lfanew);
    if (!mts_is_readable_range(nt_addr, sizeof(IMAGE_NT_HEADERS64))) {
        return false;
    }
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

inline int32_t clamp_chunk_env(int32_t v) noexcept {
    if (v <= 0) {
        return 0;
    }
    return std::clamp(v, kMinChunkConfig, kMaxChunkConfig);
}

// ============================================================================
// Exact IEEE-754 Scalar / 4-Wide SSE Keys (ZERO FMA, exact operand order)
// Matches v4.6.2 helpers 0x01e87fe0 / 0x01e880d0 / 0x01e881c0 / 0x01e882a0
// ============================================================================

inline float load_unaligned_f32(const uint8_t* ptr) noexcept {
    float v = 0.0f;
    std::memcpy(&v, ptr, sizeof(float));
    return v;
}

inline void store_unaligned_f32(uint8_t* ptr, float v) noexcept {
    std::memcpy(ptr, &v, sizeof(float));
}

// Exact match for 0x01e882a0 / 0x01e881c0:
//   dy = (p.y - cy) * dir_y;  dx = (p.x - cx) * dir_x;  dz = (p.z - cz) * dir_z;
//   key = (dy + dx) + dz;
inline float compute_dot_key_exact(
    const uint8_t* p40,
    float cx, float cy, float cz,
    float dx_dir, float dy_dir, float dz_dir) noexcept
{
    const __m128 px  = _mm_set_ss(load_unaligned_f32(p40 + CPdxParticleRenderSlotLayout::kPosXOffset.bytes()));
    const __m128 py  = _mm_set_ss(load_unaligned_f32(p40 + CPdxParticleRenderSlotLayout::kPosYOffset.bytes()));
    const __m128 pz  = _mm_set_ss(load_unaligned_f32(p40 + CPdxParticleRenderSlotLayout::kPosZOffset.bytes()));
    const __m128 tx  = _mm_mul_ss(_mm_sub_ss(px, _mm_set_ss(cx)), _mm_set_ss(dx_dir));
    const __m128 ty  = _mm_mul_ss(_mm_sub_ss(py, _mm_set_ss(cy)), _mm_set_ss(dy_dir));
    const __m128 tz  = _mm_mul_ss(_mm_sub_ss(pz, _mm_set_ss(cz)), _mm_set_ss(dz_dir));
    const __m128 sum = _mm_add_ss(_mm_add_ss(ty, tx), tz);
    return _mm_cvtss_f32(sum);
}

// Exact 4-wide IEEE-754 dot product batch (lane-for-lane bit-identical to scalar)
inline void compute_dot_keys_batch4(
    const uint8_t* p40_base,
    int32_t        count,
    float          cx, float cy, float cz,
    float          dx_dir, float dy_dir, float dz_dir,
    float*         out_keys) noexcept
{
    const __m128 vcx = _mm_set1_ps(cx);
    const __m128 vcy = _mm_set1_ps(cy);
    const __m128 vcz = _mm_set1_ps(cz);
    const __m128 vdx = _mm_set1_ps(dx_dir);
    const __m128 vdy = _mm_set1_ps(dy_dir);
    const __m128 vdz = _mm_set1_ps(dz_dir);

    const uint8_t* ptr = p40_base;
    int32_t i = 0;
    for (; i + 4 <= count; i += 4) {
        const float x0 = load_unaligned_f32(ptr + CPdxParticleRenderSlotLayout::kPosXOffset.bytes());
        const float y0 = load_unaligned_f32(ptr + CPdxParticleRenderSlotLayout::kPosYOffset.bytes());
        const float z0 = load_unaligned_f32(ptr + CPdxParticleRenderSlotLayout::kPosZOffset.bytes());
        ptr += kRenderSlotBytes;
        const float x1 = load_unaligned_f32(ptr + CPdxParticleRenderSlotLayout::kPosXOffset.bytes());
        const float y1 = load_unaligned_f32(ptr + CPdxParticleRenderSlotLayout::kPosYOffset.bytes());
        const float z1 = load_unaligned_f32(ptr + CPdxParticleRenderSlotLayout::kPosZOffset.bytes());
        ptr += kRenderSlotBytes;
        const float x2 = load_unaligned_f32(ptr + CPdxParticleRenderSlotLayout::kPosXOffset.bytes());
        const float y2 = load_unaligned_f32(ptr + CPdxParticleRenderSlotLayout::kPosYOffset.bytes());
        const float z2 = load_unaligned_f32(ptr + CPdxParticleRenderSlotLayout::kPosZOffset.bytes());
        ptr += kRenderSlotBytes;
        const float x3 = load_unaligned_f32(ptr + CPdxParticleRenderSlotLayout::kPosXOffset.bytes());
        const float y3 = load_unaligned_f32(ptr + CPdxParticleRenderSlotLayout::kPosYOffset.bytes());
        const float z3 = load_unaligned_f32(ptr + CPdxParticleRenderSlotLayout::kPosZOffset.bytes());
        ptr += kRenderSlotBytes;

        const __m128 vx = _mm_setr_ps(x0, x1, x2, x3);
        const __m128 vy = _mm_setr_ps(y0, y1, y2, y3);
        const __m128 vz = _mm_setr_ps(z0, z1, z2, z3);
        const __m128 tx = _mm_mul_ps(_mm_sub_ps(vx, vcx), vdx);
        const __m128 ty = _mm_mul_ps(_mm_sub_ps(vy, vcy), vdy);
        const __m128 tz = _mm_mul_ps(_mm_sub_ps(vz, vcz), vdz);
        const __m128 res = _mm_add_ps(_mm_add_ps(ty, tx), tz);
        _mm_storeu_ps(out_keys + i, res);
    }
    for (; i < count; ++i) {
        out_keys[i] = compute_dot_key_exact(ptr, cx, cy, cz, dx_dir, dy_dir, dz_dir);
        ptr += kRenderSlotBytes;
    }
}

// Exact match for 0x01e880d0 / 0x01e87fe0:
//   dx = p.x - cx;  dy = p.y - cy;  dz = p.z - cz;
//   key = ((dy*dy + dz*dz) + dx*dx) + 0.0f;
inline float compute_dist2_key_exact(
    const uint8_t* p40,
    float cx, float cy, float cz) noexcept
{
    const __m128 dx  = _mm_sub_ss(_mm_set_ss(load_unaligned_f32(p40 + CPdxParticleRenderSlotLayout::kPosXOffset.bytes())), _mm_set_ss(cx));
    const __m128 dy  = _mm_sub_ss(_mm_set_ss(load_unaligned_f32(p40 + CPdxParticleRenderSlotLayout::kPosYOffset.bytes())), _mm_set_ss(cy));
    const __m128 dz  = _mm_sub_ss(_mm_set_ss(load_unaligned_f32(p40 + CPdxParticleRenderSlotLayout::kPosZOffset.bytes())), _mm_set_ss(cz));
    const __m128 dxx = _mm_mul_ss(dx, dx);
    const __m128 dyy = _mm_mul_ss(dy, dy);
    const __m128 dzz = _mm_mul_ss(dz, dz);
    const __m128 sum = _mm_add_ss(_mm_add_ss(_mm_add_ss(dyy, dzz), dxx), _mm_setzero_ps());
    return _mm_cvtss_f32(sum);
}

// Strict ordered greater-than matching x86 `comiss lhs, rhs; seta al`
inline bool float_strict_gt(float lhs, float rhs) noexcept {
    return _mm_comigt_ss(_mm_set_ss(lhs), _mm_set_ss(rhs)) != 0;
}

// ============================================================================
// Vectorized Unaligned Parallel-Array Swaps (92 B simulation + 40 B render)
// Zero raw pointer-offset literals; overlap-safe (reads both before writes).
// ============================================================================

inline void swap92_impl(uint8_t* p92_a, uint8_t* p92_b) noexcept {
    __m128i a_v[5];
    __m128i b_v[5];
    uint64_t a_q = 0u, b_q = 0u;
    uint32_t a_d = 0u, b_d = 0u;
    std::memcpy(a_v, p92_a, sizeof(a_v));
    std::memcpy(b_v, p92_b, sizeof(b_v));
    const uint8_t* a_tail = p92_a;
    const uint8_t* b_tail = p92_b;
    a_tail += sizeof(a_v);
    b_tail += sizeof(b_v);
    std::memcpy(&a_q, a_tail, sizeof(a_q));
    std::memcpy(&b_q, b_tail, sizeof(b_q));
    a_tail += sizeof(a_q);
    b_tail += sizeof(b_q);
    std::memcpy(&a_d, a_tail, sizeof(a_d));
    std::memcpy(&b_d, b_tail, sizeof(b_d));

    std::memcpy(p92_a, b_v, sizeof(b_v));
    std::memcpy(p92_b, a_v, sizeof(a_v));
    uint8_t* a_wtail = p92_a;
    uint8_t* b_wtail = p92_b;
    a_wtail += sizeof(b_v);
    b_wtail += sizeof(a_v);
    std::memcpy(a_wtail, &b_q, sizeof(b_q));
    std::memcpy(b_wtail, &a_q, sizeof(a_q));
    a_wtail += sizeof(b_q);
    b_wtail += sizeof(a_q);
    std::memcpy(a_wtail, &b_d, sizeof(b_d));
    std::memcpy(b_wtail, &a_d, sizeof(a_d));
}

inline void swap40_impl(uint8_t* p40_a, uint8_t* p40_b) noexcept {
    __m128i r_v[2];
    __m128i s_v[2];
    uint64_t r_q = 0u, s_q = 0u;
    std::memcpy(r_v, p40_a, sizeof(r_v));
    std::memcpy(s_v, p40_b, sizeof(s_v));
    const uint8_t* r_tail = p40_a;
    const uint8_t* s_tail = p40_b;
    r_tail += sizeof(r_v);
    s_tail += sizeof(s_v);
    std::memcpy(&r_q, r_tail, sizeof(r_q));
    std::memcpy(&s_q, s_tail, sizeof(s_q));

    std::memcpy(p40_a, s_v, sizeof(s_v));
    std::memcpy(p40_b, r_v, sizeof(r_v));
    uint8_t* r_wtail = p40_a;
    uint8_t* s_wtail = p40_b;
    r_wtail += sizeof(s_v);
    s_wtail += sizeof(r_v);
    std::memcpy(r_wtail, &s_q, sizeof(s_q));
    std::memcpy(s_wtail, &r_q, sizeof(r_q));
}

inline void swap_particle_pair(uint8_t* p92_a, uint8_t* p92_b, uint8_t* p40_a, uint8_t* p40_b) noexcept {
    swap92_impl(p92_a, p92_b);
    swap40_impl(p40_a, p40_b);
}

template <typename KeyFn>
inline void run_odd_even_gapped_pass(
    uint8_t* p92_base,
    uint8_t* p40_base,
    int32_t  num_alive,
    int32_t  gap,
    bool     ascending,
    KeyFn&&  key_fn) noexcept
{
    const int32_t stride2 = gap + gap;
    const size_t  gap_p92 = static_cast<size_t>(gap) * kParticleSlotBytes;
    const size_t  gap_p40 = static_cast<size_t>(gap) * kRenderSlotBytes;

    for (int32_t phase = 0; phase < 2; ++phase) {
        const int32_t first_start = (phase == 0) ? stride2 : (stride2 + gap);
        for (int32_t start = first_start; start < num_alive; start += stride2) {
            const int32_t i_begin = start - stride2;
            const int32_t i_end   = start - gap;
            uint8_t* p92_i = p92_base + static_cast<size_t>(i_begin) * kParticleSlotBytes;
            uint8_t* p40_i = p40_base + static_cast<size_t>(i_begin) * kRenderSlotBytes;
            uint8_t* p92_j = p92_i + gap_p92;
            uint8_t* p40_j = p40_i + gap_p40;

            for (int32_t i = i_begin; i < i_end; ++i) {
                const float ki = key_fn(p92_i, p40_i);
                const float kj = key_fn(p92_j, p40_j);
                const bool do_swap = ascending ? float_strict_gt(ki, kj) : float_strict_gt(kj, ki);
                if (do_swap) {
                    swap_particle_pair(p92_i, p92_j, p40_i, p40_j);
                }
                p92_i += kParticleSlotBytes;
                p40_i += kRenderSlotBytes;
                p92_j += kParticleSlotBytes;
                p40_j += kRenderSlotBytes;
            }
        }
    }
}

// Compute tight upper bound of indices actually touched by Phase A/B
inline int32_t compute_active_sort_end(int32_t num_alive, int32_t gap) noexcept {
    const int32_t stride2 = gap + gap;
    int32_t last_a = 0;
    if (num_alive > stride2) {
        last_a = (((num_alive - 1 - stride2) / stride2) + 1) * stride2;
    }
    int32_t last_b = 0;
    const int32_t first_b = stride2 + gap;
    if (num_alive > first_b) {
        last_b = (((num_alive - 1 - first_b) / stride2) + 1) * stride2 + gap;
    }
    return std::min(num_alive, std::max(last_a, last_b));
}

// Specialized Mode-1 key-cached pass (covers 100% of live sorted emitters in BDE)
inline void run_mode1_keycached_pass(
    uint8_t* p92_base,
    uint8_t* p40_base,
    int32_t  num_alive,
    int32_t  gap,
    bool     ascending,
    float    cx, float cy, float cz,
    float    dx_dir, float dy_dir, float dz_dir,
    float*   keys) noexcept
{
    if (gap == 1) {
        // Exact bounds for gap == 1:
        //   Phase A: start = 2, 4, ... < num_alive  -> pairs (0,1), (2,3), ...
        //   Phase B: start = 3, 5, ... < num_alive  -> pairs (1,2), (3,4), ...
        const int32_t active_end = compute_active_sort_end(num_alive, 1);
        compute_dot_keys_batch4(p40_base, active_end, cx, cy, cz, dx_dir, dy_dir, dz_dir, keys);

        // Phase A: (0,1), (2,3), ...
        const int32_t a_limit = num_alive - 2;
        for (int32_t i = 0; i < a_limit; i += 2) {
            const float ki = keys[i];
            const float kj = keys[i + 1];
            const bool do_swap = ascending ? float_strict_gt(ki, kj) : float_strict_gt(kj, ki);
            if (do_swap) {
                keys[i]     = kj;
                keys[i + 1] = ki;
                uint8_t* p92_i = p92_base + static_cast<size_t>(i) * kParticleSlotBytes;
                uint8_t* p40_i = p40_base + static_cast<size_t>(i) * kRenderSlotBytes;
                swap_particle_pair(p92_i, p92_i + kParticleSlotBytes, p40_i, p40_i + kRenderSlotBytes);
            }
        }
        // Phase B: (1,2), (3,4), ...
        for (int32_t i = 1; i < a_limit; i += 2) {
            const float ki = keys[i];
            const float kj = keys[i + 1];
            const bool do_swap = ascending ? float_strict_gt(ki, kj) : float_strict_gt(kj, ki);
            if (do_swap) {
                keys[i]     = kj;
                keys[i + 1] = ki;
                uint8_t* p92_i = p92_base + static_cast<size_t>(i) * kParticleSlotBytes;
                uint8_t* p40_i = p40_base + static_cast<size_t>(i) * kRenderSlotBytes;
                swap_particle_pair(p92_i, p92_i + kParticleSlotBytes, p40_i, p40_i + kRenderSlotBytes);
            }
        }
        return;
    }

    // General gap > 1 (4, 16, 64)
    const int32_t active_end = compute_active_sort_end(num_alive, gap);
    compute_dot_keys_batch4(p40_base, active_end, cx, cy, cz, dx_dir, dy_dir, dz_dir, keys);

    const int32_t stride2 = gap + gap;
    const size_t  gap_p92 = static_cast<size_t>(gap) * kParticleSlotBytes;
    const size_t  gap_p40 = static_cast<size_t>(gap) * kRenderSlotBytes;

    for (int32_t phase = 0; phase < 2; ++phase) {
        const int32_t first_start = (phase == 0) ? stride2 : (stride2 + gap);
        for (int32_t start = first_start; start < num_alive; start += stride2) {
            const int32_t i_begin = start - stride2;
            const int32_t i_end   = start - gap;
            for (int32_t i = i_begin; i < i_end; ++i) {
                const int32_t j = i + gap;
                const float ki = keys[i];
                const float kj = keys[j];
                const bool do_swap = ascending ? float_strict_gt(ki, kj) : float_strict_gt(kj, ki);
                if (do_swap) {
                    keys[i] = kj;
                    keys[j] = ki;
                    uint8_t* p92_i = p92_base + static_cast<size_t>(i) * kParticleSlotBytes;
                    uint8_t* p40_i = p40_base + static_cast<size_t>(i) * kRenderSlotBytes;
                    swap_particle_pair(p92_i, p92_i + gap_p92, p40_i, p40_i + gap_p40);
                }
            }
        }
    }
}

// ============================================================================
// Hook 1 & Hook 2: Phase 1 / Phase 2 Work-Stealing Chunk Dispatch Adjustments
// ============================================================================

void adjust_and_dispatch(
    void*            wait_group,
    int32_t          num_tasks,
    uint64_t         unused_r8,
    uint64_t         unused_r9,
    void*            task_pool,
    int32_t          priority,
    bool             is_phase1,
    PfnPhaseDispatch orig_fn) noexcept
{
    if (!orig_fn) {
        return;
    }

    const int32_t target_chunk = is_phase1 ? g_state.p1_target_chunk : g_state.p2_target_chunk;
    if (!g_state.v1_enabled || target_chunk <= 0 || g_state.circuit_broken.load(std::memory_order_relaxed)) {
        orig_fn(wait_group, num_tasks, unused_r8, unused_r9, task_pool, priority);
        return;
    }

    if (is_phase1) {
        g_state.p1_dispatches.fetch_add(1u, std::memory_order_relaxed);
    } else {
        g_state.p2_dispatches.fetch_add(1u, std::memory_order_relaxed);
    }

    if (!wait_group || num_tasks <= 0) {
        if (is_phase1) {
            g_state.p1_fb_bad_state.fetch_add(1u, std::memory_order_relaxed);
        } else {
            g_state.p2_fb_bad_state.fetch_add(1u, std::memory_order_relaxed);
        }
        orig_fn(wait_group, num_tasks, unused_r8, unused_r9, task_pool, priority);
        return;
    }

    uint8_t* payload = static_cast<uint8_t*>(wait_group) + CPdxParticleWaitGroupLayout::kPayloadOffset.bytes();
    if (!mts_is_readable_range(reinterpret_cast<uintptr_t>(payload), 48u)) {
        if (is_phase1) {
            g_state.p1_fb_bad_state.fetch_add(1u, std::memory_order_relaxed);
        } else {
            g_state.p2_fb_bad_state.fetch_add(1u, std::memory_order_relaxed);
        }
        orig_fn(wait_group, num_tasks, unused_r8, unused_r9, task_pool, priority);
        return;
    }

    const int32_t  cursor      = read_field_at<int32_t>(payload, CPdxParticleTaskPayloadLayout::kCursorOffset);
    const uint64_t one_marker  = read_field_at<uint64_t>(payload, CPdxParticleTaskPayloadLayout::kOneOffset);
    const int32_t  total_count = read_field_at<int32_t>(payload, CPdxParticleTaskPayloadLayout::kTotalCountOffset);
    const int32_t  num_threads = read_field_at<int32_t>(payload, CPdxParticleTaskPayloadLayout::kNumThreadsOffset);
    const int32_t  old_chunk   = read_field_at<int32_t>(payload, CPdxParticleTaskPayloadLayout::kChunkSizeOffset);
    const int32_t  pay_prio    = read_field_at<int32_t>(payload, CPdxParticleTaskPayloadLayout::kPriorityOffset);
    const void*    mgr         = read_field_at<const void*>(payload, CPdxParticleTaskPayloadLayout::kMgrOffset);

    const int32_t expected_prio = is_phase1 ? kP1ExpectedPriority : kP2ExpectedPriority;
    if (cursor != 0 || one_marker != 1u || total_count <= 0 || num_threads <= 0 ||
        old_chunk <= 0 || pay_prio != expected_prio || mgr == nullptr) {
        if (is_phase1) {
            g_state.p1_fb_bad_state.fetch_add(1u, std::memory_order_relaxed);
            if (g_state.verify_enabled) {
                g_state.verify_p1_mismatch.fetch_add(1u, std::memory_order_relaxed);
            }
        } else {
            g_state.p2_fb_bad_state.fetch_add(1u, std::memory_order_relaxed);
            if (g_state.verify_enabled) {
                g_state.verify_p2_mismatch.fetch_add(1u, std::memory_order_relaxed);
            }
        }
        orig_fn(wait_group, num_tasks, unused_r8, unused_r9, task_pool, priority);
        return;
    }

    int32_t new_chunk = old_chunk;
    if (is_phase1) {
        if (old_chunk > target_chunk) {
            new_chunk = target_chunk;
        }
        const uint64_t orig_chunks = ceil_div_u64(static_cast<uint64_t>(total_count), static_cast<uint64_t>(old_chunk));
        const uint64_t new_chunks  = ceil_div_u64(static_cast<uint64_t>(total_count), static_cast<uint64_t>(new_chunk));

        if (g_state.verify_enabled) {
            if (new_chunk >= 1 && new_chunk <= old_chunk && new_chunks >= static_cast<uint64_t>(num_tasks)) {
                g_state.verify_p1_ok.fetch_add(1u, std::memory_order_relaxed);
            } else {
                g_state.verify_p1_mismatch.fetch_add(1u, std::memory_order_relaxed);
                new_chunk = old_chunk;
            }
        }

        if (new_chunk != old_chunk) {
            write_field_at<int32_t>(payload, CPdxParticleTaskPayloadLayout::kChunkSizeOffset, new_chunk);
            g_state.p1_shrunk.fetch_add(1u, std::memory_order_relaxed);
        }
        g_state.p1_orig_chunk_sum.fetch_add(static_cast<uint64_t>(old_chunk), std::memory_order_relaxed);
        g_state.p1_new_chunk_sum.fetch_add(static_cast<uint64_t>(new_chunk), std::memory_order_relaxed);
        g_state.p1_orig_est_tasks.fetch_add(orig_chunks, std::memory_order_relaxed);
        g_state.p1_new_est_tasks.fetch_add(new_chunks, std::memory_order_relaxed);
        atomic_update_max(g_state.p1_orig_chunk_max, static_cast<uint32_t>(old_chunk));
        atomic_update_min_nonzero(g_state.p1_new_chunk_min, static_cast<uint32_t>(new_chunk));
    } else {
        if (old_chunk == 1 && target_chunk > 1) {
            const int64_t denom        = static_cast<int64_t>(num_threads) * 4LL;
            const int64_t max_balanced = std::max<int64_t>(1LL, static_cast<int64_t>(total_count) / denom);
            const int64_t clamped      = std::min<int64_t>(static_cast<int64_t>(target_chunk), max_balanced);
            new_chunk = static_cast<int32_t>(std::max<int64_t>(1LL, clamped));
        }
        const uint64_t orig_chunks = ceil_div_u64(static_cast<uint64_t>(total_count), static_cast<uint64_t>(old_chunk));
        const uint64_t new_chunks  = ceil_div_u64(static_cast<uint64_t>(total_count), static_cast<uint64_t>(new_chunk));

        if (g_state.verify_enabled) {
            if (new_chunk >= 1 && new_chunks >= static_cast<uint64_t>(num_tasks)) {
                g_state.verify_p2_ok.fetch_add(1u, std::memory_order_relaxed);
            } else {
                g_state.verify_p2_mismatch.fetch_add(1u, std::memory_order_relaxed);
                new_chunk = old_chunk;
            }
        }

        if (new_chunk != old_chunk) {
            write_field_at<int32_t>(payload, CPdxParticleTaskPayloadLayout::kChunkSizeOffset, new_chunk);
            g_state.p2_batched.fetch_add(1u, std::memory_order_relaxed);
            atomic_update_max(g_state.p2_new_chunk_max, static_cast<uint32_t>(new_chunk));
        }
        g_state.p2_orig_est_tasks.fetch_add(orig_chunks, std::memory_order_relaxed);
        g_state.p2_new_est_tasks.fetch_add(new_chunks, std::memory_order_relaxed);
    }

    orig_fn(wait_group, num_tasks, unused_r8, unused_r9, task_pool, priority);
}

void hk_p1_dispatch(
    void*    wait_group,
    int32_t  num_tasks,
    uint64_t unused_r8,
    uint64_t unused_r9,
    void*    task_pool,
    int32_t  priority)
{
    if (g_rv2_pipeline_dt_filter_p1_cb != nullptr && wait_group != nullptr) {
        // Verified at `0x01e93e3c..0x01e93f55`: `wait_group + 0x158` (`payload + kMgrOffset`)
        // stores `{ CPdxParticleMgr* mgr (8B), float sub_dt (4B), int32 [mgr+0x38] (4B) }`.
        constexpr size_t kSubDtFromPayloadBytes =
            CPdxParticleTaskPayloadLayout::kMgrOffset.bytes() + sizeof(std::uintptr_t);
        uint8_t* sub_dt_ptr =
            static_cast<uint8_t*>(wait_group) +
            CPdxParticleWaitGroupLayout::kPayloadOffset.bytes() +
            kSubDtFromPayloadBytes;
        if (mts_is_readable_range(reinterpret_cast<uintptr_t>(sub_dt_ptr), sizeof(float))) {
            float sub_dt = 0.0f;
            std::memcpy(&sub_dt, sub_dt_ptr, sizeof(float));
            if (g_rv2_pipeline_dt_filter_p1_cb(&sub_dt)) {
                return;
            }
            std::memcpy(sub_dt_ptr, &sub_dt, sizeof(float));
        }
    } else if (g_rv2_pipeline_skip_p1_cb != nullptr && g_rv2_pipeline_skip_p1_cb()) {
        return;
    }
    adjust_and_dispatch(wait_group, num_tasks, unused_r8, unused_r9, task_pool, priority, true, g_state.orig_p1_dispatch);
}

void hk_p2_dispatch(
    void*    wait_group,
    int32_t  num_tasks,
    uint64_t unused_r8,
    uint64_t unused_r9,
    void*    task_pool,
    int32_t  priority)
{
    if (g_rv2_fx_hooks.should_skip_p2_dispatch != nullptr &&
        g_rv2_fx_hooks.should_skip_p2_dispatch()) {
        return;
    }
    adjust_and_dispatch(wait_group, num_tasks, unused_r8, unused_r9, task_pool, priority, false, g_state.orig_p2_dispatch);
}

// ============================================================================
// Hook 3: SortParticlesByCameraDepth (0x01e90ca0) Fast Exact Replacement
// ============================================================================

void sort_particles_recursive(
    const void* sort_ctx,
    const void* emitter_def,
    void*       emitter,
    int32_t     depth) noexcept
{
    if (!sort_ctx || !emitter_def || !emitter || depth >= kMaxSubEmitDepth) {
        if (g_state.hot_counters) g_state.sort_fallbacks.fetch_add(1u, std::memory_order_relaxed);
        if (g_state.orig_sort) {
            g_state.orig_sort(sort_ctx, emitter_def, emitter);
        }
        return;
    }

    const int32_t num_alive = read_field_at<int32_t>(emitter, CPdxParticleEmitterLayout::kNumAliveOffset);
    const auto*   def_bytes = static_cast<const uint8_t*>(emitter_def);
    auto*         em_bytes  = static_cast<uint8_t*>(emitter);

    const bool do_verify = (g_state.verify_enabled || g_state.v2_verify_enabled) && g_state.orig_sort != nullptr;
    bool shadow_prepared = false;
    SortVerifyScratch* scratch = nullptr;
    size_t p92_bytes = 0u;
    size_t p40_bytes = 0u;

    if (do_verify && num_alive > 0) {
        const int32_t sort_mode_chk = read_field_at<int32_t>(def_bytes, CPdxParticleEmitterDefLayout::kSortModeOffset);
        const int32_t idx_chk       = read_field_at<int32_t>(em_bytes, CPdxParticleEmitterLayout::kSortStepIdxOffset);
        const uint8_t* p92_ptr      = read_field_at<const uint8_t*>(em_bytes, CPdxParticleEmitterLayout::kParticlesPtrOffset);
        const uint8_t* p40_ptr      = read_field_at<const uint8_t*>(em_bytes, CPdxParticleEmitterLayout::kRenderDataPtrOffset);

        if (num_alive <= kVerifyMaxAlive && p92_ptr && p40_ptr &&
            sort_mode_chk >= 1 && sort_mode_chk <= 3 && idx_chk >= 0 && idx_chk < 6) {
            if (!t_verify_scratch) {
                t_verify_scratch = std::make_unique<SortVerifyScratch>();
            }
            scratch = t_verify_scratch.get();
            p92_bytes = static_cast<size_t>(num_alive) * kParticleSlotBytes;
            p40_bytes = static_cast<size_t>(num_alive) * kRenderSlotBytes;
            if (scratch->p92_copy.size() < p92_bytes) {
                scratch->p92_copy.resize(p92_bytes);
            }
            if (scratch->p40_copy.size() < p40_bytes) {
                scratch->p40_copy.resize(p40_bytes);
            }
            std::memcpy(scratch->def_copy, def_bytes, kSubDefStrideBytes);
            write_field_at<int32_t>(scratch->def_copy, CPdxParticleEmitterDefLayout::kSubDefCountOffset, 0);
            std::memcpy(scratch->em_copy, em_bytes, kSubEmStrideBytes);
            std::memcpy(scratch->p92_copy.data(), p92_ptr, p92_bytes);
            std::memcpy(scratch->p40_copy.data(), p40_ptr, p40_bytes);
            write_field_at<uint8_t*>(scratch->em_copy, CPdxParticleEmitterLayout::kParticlesPtrOffset, scratch->p92_copy.data());
            write_field_at<uint8_t*>(scratch->em_copy, CPdxParticleEmitterLayout::kRenderDataPtrOffset, scratch->p40_copy.data());

            g_state.orig_sort(sort_ctx, scratch->def_copy, scratch->em_copy);
            shadow_prepared = true;
        } else if (num_alive > kVerifyMaxAlive) {
            g_state.verify_sort_skipped.fetch_add(1u, std::memory_order_relaxed);
        }
    }

    int32_t mode_used     = 0;
    int32_t early_reason  = 0;
    bool    used_keycache = false;
    bool    used_gap1     = false;
    const bool use_kc     = g_state.v2_enabled && g_state.sort_keycache;
    const bool ok = sort_single_emitter_core_v2(
        sort_ctx, emitter_def, emitter, use_kc, &mode_used, &early_reason, &used_keycache, &used_gap1);
    if (!ok) {
        if (g_state.hot_counters) g_state.sort_fallbacks.fetch_add(1u, std::memory_order_relaxed);
        if (g_state.orig_sort) {
            g_state.orig_sort(sort_ctx, emitter_def, emitter);
        }
        return;
    }

    if (g_state.hot_counters) {
        g_state.sort_fast_handled.fetch_add(1u, std::memory_order_relaxed);
        if (early_reason == 1) {
            g_state.sort_early_empty.fetch_add(1u, std::memory_order_relaxed);
        } else if (early_reason == 2) {
            g_state.sort_early_unsorted.fetch_add(1u, std::memory_order_relaxed);
        } else if (early_reason == 3) {
            g_state.sort_early_small_gap.fetch_add(1u, std::memory_order_relaxed);
        } else if (mode_used == 1) {
            g_state.sort_mode1_runs.fetch_add(1u, std::memory_order_relaxed);
            if (used_keycache) {
                g_state.sort_mode1_keycache.fetch_add(1u, std::memory_order_relaxed);
            }
            if (used_gap1) {
                g_state.sort_mode1_gap1.fetch_add(1u, std::memory_order_relaxed);
            }
        } else if (mode_used == 2) {
            g_state.sort_mode2_runs.fetch_add(1u, std::memory_order_relaxed);
        } else if (mode_used == 3) {
            g_state.sort_mode3_runs.fetch_add(1u, std::memory_order_relaxed);
        }
    }

    if (shadow_prepared && scratch != nullptr) {
        uint8_t* p92_live = read_field_at<uint8_t*>(em_bytes, CPdxParticleEmitterLayout::kParticlesPtrOffset);
        uint8_t* p40_live = read_field_at<uint8_t*>(em_bytes, CPdxParticleEmitterLayout::kRenderDataPtrOffset);
        const int32_t idx_live = read_field_at<int32_t>(em_bytes, CPdxParticleEmitterLayout::kSortStepIdxOffset);
        const int32_t idx_ref  = read_field_at<int32_t>(scratch->em_copy, CPdxParticleEmitterLayout::kSortStepIdxOffset);

        const bool idx_ok = (idx_live == idx_ref);
        const bool p92_ok = (std::memcmp(p92_live, scratch->p92_copy.data(), p92_bytes) == 0);
        const bool p40_ok = (std::memcmp(p40_live, scratch->p40_copy.data(), p40_bytes) == 0);
        if (idx_ok && p92_ok && p40_ok) {
            g_state.verify_sort_ok.fetch_add(1u, std::memory_order_relaxed);
        } else {
            g_state.verify_sort_mismatch.fetch_add(1u, std::memory_order_relaxed);
            g_state.circuit_broken.store(true, std::memory_order_release);
            write_field_at<int32_t>(em_bytes, CPdxParticleEmitterLayout::kSortStepIdxOffset, idx_ref);
            std::memcpy(p92_live, scratch->p92_copy.data(), p92_bytes);
            std::memcpy(p40_live, scratch->p40_copy.data(), p40_bytes);
            if (g_state.log_fn) {
                g_state.log_fn(
                    "OPT particle_update VERIFY MISMATCH: mode=%d n=%d kc=%d idx_ok=%d p92_ok=%d p40_ok=%d -> circuit broken",
                    mode_used, num_alive, used_keycache ? 1 : 0, idx_ok ? 1 : 0, p92_ok ? 1 : 0, p40_ok ? 1 : 0);
            }
        }
    } else if (do_verify && num_alive <= 0) {
        g_state.verify_sort_ok.fetch_add(1u, std::memory_order_relaxed);
    }

    const int32_t sub_def_count = read_field_at<int32_t>(def_bytes, CPdxParticleEmitterDefLayout::kSubDefCountOffset);
    if (sub_def_count > 0) {
        const int32_t sub_inst_count = read_field_at<int32_t>(em_bytes, CPdxParticleEmitterLayout::kSubInstCountOffset);
        if (sub_inst_count > 0) {
            const uint8_t* sub_defs_base = read_field_at<const uint8_t*>(def_bytes, CPdxParticleEmitterDefLayout::kSubDefsPtrOffset);
            const uint8_t* p92_base      = read_field_at<const uint8_t*>(em_bytes, CPdxParticleEmitterLayout::kParticlesPtrOffset);
            uint8_t*       sub_em_base   = read_field_at<uint8_t*>(em_bytes, CPdxParticleEmitterLayout::kSubEmittersPtrOffset);
            if (!sub_defs_base || !p92_base || !sub_em_base) {
                if (g_state.hot_counters) g_state.sort_fallbacks.fetch_add(1u, std::memory_order_relaxed);
                return;
            }
            for (int32_t k = 0; k < sub_inst_count; ++k) {
                const uint8_t* p92_k = p92_base + static_cast<size_t>(k) * kParticleSlotBytes;
                const int32_t  slot  = read_field_at<int32_t>(p92_k, CPdxParticleSlotLayout::kSubEmitterSlotOffset);
                if (slot < 0) {
                    if (g_state.hot_counters) g_state.sort_fallbacks.fetch_add(1u, std::memory_order_relaxed);
                    continue;
                }
                uint8_t* sub_em = sub_em_base + static_cast<size_t>(slot) * kSubEmStrideBytes;
                for (int32_t s = 0; s < sub_def_count; ++s) {
                    const uint8_t* sub_def = sub_defs_base + static_cast<size_t>(s) * kSubDefStrideBytes;
                    if (g_state.hot_counters) g_state.sort_sub_emitters.fetch_add(1u, std::memory_order_relaxed);
                    sort_particles_recursive(sort_ctx, sub_def, sub_em, depth + 1);
                }
            }
        }
    }
}

void hk_sort_particles(const void* sort_ctx, const void* emitter_def, void* emitter) {
    if (g_rv2_fx_hooks.is_emitter_gpu_owned != nullptr &&
        g_rv2_fx_hooks.is_emitter_gpu_owned(emitter)) {
        return;
    }
    const bool sort_on = g_state.fast_sort_active || (g_state.v2_enabled && g_state.sort_keycache);
    if (!sort_on || g_state.circuit_broken.load(std::memory_order_relaxed)) {
        if (g_state.orig_sort) {
            g_state.orig_sort(sort_ctx, emitter_def, emitter);
        }
        return;
    }
    if (g_state.hot_counters) g_state.sort_calls.fetch_add(1u, std::memory_order_relaxed);
    sort_particles_recursive(sort_ctx, emitter_def, emitter, 0);
}

// ============================================================================
// Hook 4: ApplyForces (0x01e8b3f0) Zero-Force Fast Path
// Eliminates 5.5 KiB __chkstk + 10 XMM spills + 18 debug Vector3 calls/particle
// across all `force_count == 0` emitters (61.0% of all 5,125 4.6.2 subsystems).
// ============================================================================

void hk_apply_forces(
    const void* local_xform,
    const void* sys,
    const void* emitter_def,
    uint8_t*    p92_base,
    uint8_t*    p40_base,
    int32_t     num_alive,
    const void* forces_ptr,
    int32_t     force_count,
    int32_t     grid_cells,
    float       dt,
    float       emitter_age,
    const void* sys_pos_ptr)
{
    if (!g_state.v2_enabled || !g_state.fast_af_active ||
        g_state.circuit_broken.load(std::memory_order_relaxed)) {
        if (g_state.orig_apply_forces) {
            g_state.orig_apply_forces(
                local_xform, sys, emitter_def, p92_base, p40_base,
                num_alive, forces_ptr, force_count, grid_cells, dt, emitter_age, sys_pos_ptr);
        }
        return;
    }

    if (g_state.hot_counters) g_state.af_calls.fetch_add(1u, std::memory_order_relaxed);
    if (force_count != 0) {
        if (g_state.hot_counters) g_state.af_with_forces.fetch_add(1u, std::memory_order_relaxed);
        if (g_state.orig_apply_forces) {
            g_state.orig_apply_forces(
                local_xform, sys, emitter_def, p92_base, p40_base,
                num_alive, forces_ptr, force_count, grid_cells, dt, emitter_age, sys_pos_ptr);
        }
        return;
    }

    if (num_alive <= 0) {
        if (num_alive == 0) {
            if (g_state.hot_counters) g_state.af_no_force.fetch_add(1u, std::memory_order_relaxed);
            if (g_state.hot_counters) g_state.af_no_force_empty.fetch_add(1u, std::memory_order_relaxed);
            if (g_state.v2_verify_enabled) {
                g_state.verify_af_ok.fetch_add(1u, std::memory_order_relaxed);
            }
            return;
        }
        if (g_state.hot_counters) g_state.af_fallbacks.fetch_add(1u, std::memory_order_relaxed);
        if (g_state.orig_apply_forces) {
            g_state.orig_apply_forces(
                local_xform, sys, emitter_def, p92_base, p40_base,
                num_alive, forces_ptr, force_count, grid_cells, dt, emitter_age, sys_pos_ptr);
        }
        return;
    }

    if (!emitter_def || !p92_base || !p40_base) {
        if (g_state.hot_counters) g_state.af_fallbacks.fetch_add(1u, std::memory_order_relaxed);
        if (g_state.orig_apply_forces) {
            g_state.orig_apply_forces(
                local_xform, sys, emitter_def, p92_base, p40_base,
                num_alive, forces_ptr, force_count, grid_cells, dt, emitter_age, sys_pos_ptr);
        }
        return;
    }

    const uint8_t local_space = read_field_at<uint8_t>(emitter_def, CPdxParticleEmitterDefLayout::kLocalSpaceOffset);
    if (local_space == 0u && !sys) {
        if (g_state.hot_counters) g_state.af_fallbacks.fetch_add(1u, std::memory_order_relaxed);
        if (g_state.orig_apply_forces) {
            g_state.orig_apply_forces(
                local_xform, sys, emitter_def, p92_base, p40_base,
                num_alive, forces_ptr, force_count, grid_cells, dt, emitter_age, sys_pos_ptr);
        }
        return;
    }

    const bool do_verify = g_state.v2_verify_enabled && g_state.orig_apply_forces != nullptr;
    SortVerifyScratch* scratch = nullptr;
    size_t p40_bytes = 0u;
    bool shadow_ok = false;

    if (do_verify) {
        if (num_alive <= kVerifyMaxAlive) {
            if (!t_verify_scratch) {
                t_verify_scratch = std::make_unique<SortVerifyScratch>();
            }
            scratch = t_verify_scratch.get();
            p40_bytes = static_cast<size_t>(num_alive) * kRenderSlotBytes;
            if (scratch->af_p40_copy.size() < p40_bytes) {
                scratch->af_p40_copy.resize(p40_bytes);
            }
            std::memcpy(scratch->af_p40_copy.data(), p40_base, p40_bytes);
            g_state.orig_apply_forces(
                local_xform, sys, emitter_def, p92_base, scratch->af_p40_copy.data(),
                num_alive, forces_ptr, force_count, grid_cells, dt, emitter_age, sys_pos_ptr);
            shadow_ok = true;
        } else {
            g_state.verify_af_skipped.fetch_add(1u, std::memory_order_relaxed);
        }
    }

    apply_forces_zero_core(sys, emitter_def, p92_base, p40_base, num_alive, dt);
    if (g_state.hot_counters) g_state.af_no_force.fetch_add(1u, std::memory_order_relaxed);
    if (g_state.hot_counters) g_state.af_particles_fast.fetch_add(static_cast<uint64_t>(num_alive), std::memory_order_relaxed);

    if (shadow_ok && scratch != nullptr) {
        if (std::memcmp(p40_base, scratch->af_p40_copy.data(), p40_bytes) == 0) {
            g_state.verify_af_ok.fetch_add(1u, std::memory_order_relaxed);
        } else {
            g_state.verify_af_mismatch.fetch_add(1u, std::memory_order_relaxed);
            g_state.circuit_broken.store(true, std::memory_order_release);
            std::memcpy(p40_base, scratch->af_p40_copy.data(), p40_bytes);
            if (g_state.log_fn) {
                g_state.log_fn(
                    "OPT particle_update_v2 VERIFY MISMATCH in ApplyForces: n=%d -> circuit broken",
                    num_alive);
            }
        }
    }
}

// ============================================================================
} // namespace

// ============================================================================
// Pure Core Functions (exported internally for unit tests & benchmarks)
// ============================================================================

void apply_forces_zero_core(
    const void*    sys,
    const void*    emitter_def,
    const uint8_t* p92_base,
    uint8_t*       p40_base,
    int32_t        num_alive,
    float          dt) noexcept
{
    if (num_alive <= 0) {
        return;
    }
    const uint8_t local_space = read_field_at<uint8_t>(emitter_def, CPdxParticleEmitterDefLayout::kLocalSpaceOffset);
    const float scale = (local_space != 0u)
        ? 1.0f
        : read_field_at<float>(sys, CPdxParticleInstanceViewLayout::kTimeScaleOffset);
    const __m128 sdt = _mm_mul_ss(_mm_set_ss(scale), _mm_set_ss(dt));

    const uint8_t* p92 = p92_base;
    uint8_t*       p40 = p40_base;
    for (int32_t i = 0; i < num_alive; ++i) {
        const float vx = load_unaligned_f32(p92 + CPdxParticleSlotLayout::kVelXOffset.bytes());
        const float vy = load_unaligned_f32(p92 + CPdxParticleSlotLayout::kVelYOffset.bytes());
        const float vz = load_unaligned_f32(p92 + CPdxParticleSlotLayout::kVelZOffset.bytes());
        const float px = load_unaligned_f32(p40 + CPdxParticleRenderSlotLayout::kPosXOffset.bytes());
        const float py = load_unaligned_f32(p40 + CPdxParticleRenderSlotLayout::kPosYOffset.bytes());
        const float pz = load_unaligned_f32(p40 + CPdxParticleRenderSlotLayout::kPosZOffset.bytes());

        const float nx = _mm_cvtss_f32(_mm_add_ss(_mm_mul_ss(sdt, _mm_set_ss(vx)), _mm_set_ss(px)));
        const float ny = _mm_cvtss_f32(_mm_add_ss(_mm_mul_ss(sdt, _mm_set_ss(vy)), _mm_set_ss(py)));
        const float nz = _mm_cvtss_f32(_mm_add_ss(_mm_mul_ss(sdt, _mm_set_ss(vz)), _mm_set_ss(pz)));

        store_unaligned_f32(p40 + CPdxParticleRenderSlotLayout::kPosXOffset.bytes(), nx);
        store_unaligned_f32(p40 + CPdxParticleRenderSlotLayout::kPosYOffset.bytes(), ny);
        store_unaligned_f32(p40 + CPdxParticleRenderSlotLayout::kPosZOffset.bytes(), nz);

        p92 += kParticleSlotBytes;
        p40 += kRenderSlotBytes;
    }
}

bool sort_single_emitter_core_v2(
    const void* sort_ctx,
    const void* emitter_def,
    void*       emitter,
    bool        use_keycache,
    int32_t*    out_mode,
    int32_t*    out_early_reason,
    bool*       out_used_keycache,
    bool*       out_used_gap1) noexcept
{
    if (out_mode)          *out_mode = 0;
    if (out_early_reason)  *out_early_reason = 0;
    if (out_used_keycache) *out_used_keycache = false;
    if (out_used_gap1)     *out_used_gap1 = false;
    if (!sort_ctx || !emitter_def || !emitter) {
        return false;
    }

    auto*       em_bytes  = static_cast<uint8_t*>(emitter);
    const auto* def_bytes = static_cast<const uint8_t*>(emitter_def);

    const int32_t num_alive = read_field_at<int32_t>(em_bytes, CPdxParticleEmitterLayout::kNumAliveOffset);
    if (num_alive <= 0) {
        if (out_early_reason) *out_early_reason = 1;
        return true;
    }

    const int32_t sort_mode = read_field_at<int32_t>(def_bytes, CPdxParticleEmitterDefLayout::kSortModeOffset);
    if (out_mode) *out_mode = sort_mode;
    if (sort_mode < 1 || sort_mode > 3) {
        if (out_early_reason) *out_early_reason = 2;
        return true;
    }

    const int32_t step_idx = read_field_at<int32_t>(em_bytes, CPdxParticleEmitterLayout::kSortStepIdxOffset);
    if (step_idx < 0 || step_idx >= 6) {
        return false;
    }

    uint8_t* p92_base = read_field_at<uint8_t*>(em_bytes, CPdxParticleEmitterLayout::kParticlesPtrOffset);
    uint8_t* p40_base = read_field_at<uint8_t*>(em_bytes, CPdxParticleEmitterLayout::kRenderDataPtrOffset);
    if (!p92_base || !p40_base) {
        return false;
    }

    const int32_t gap      = kSortGaps[step_idx];
    const int32_t next_idx = (step_idx + 1) % 6;
    write_field_at<int32_t>(em_bytes, CPdxParticleEmitterLayout::kSortStepIdxOffset, next_idx);

    if (num_alive <= gap + gap) {
        if (out_early_reason) *out_early_reason = 3;
        return true;
    }

    const bool ascending  = (read_field_at<uint8_t>(def_bytes, CPdxParticleEmitterDefLayout::kSortAscOffset) != 0u);
    const auto* ctx_bytes = static_cast<const uint8_t*>(sort_ctx);

    if (sort_mode == 3) {
        run_odd_even_gapped_pass(
            p92_base, p40_base, num_alive, gap, ascending,
            [](const uint8_t* p92, const uint8_t*) noexcept -> float {
                return load_unaligned_f32(p92 + CPdxParticleSlotLayout::kAgeOffset.bytes());
            });
    } else if (sort_mode == 2) {
        float cp[3] = {};
        std::memcpy(cp, ctx_bytes + CPdxParticleSortContextLayout::kCamPosXOffset.bytes(), sizeof(cp));
        const float cx = cp[0], cy = cp[1], cz = cp[2];
        run_odd_even_gapped_pass(
            p92_base, p40_base, num_alive, gap, ascending,
            [cx, cy, cz](const uint8_t*, const uint8_t* p40) noexcept -> float {
                return compute_dist2_key_exact(p40, cx, cy, cz);
            });
    } else {
        float cp[3] = {};
        float cd[3] = {};
        std::memcpy(cp, ctx_bytes + CPdxParticleSortContextLayout::kCamPosXOffset.bytes(), sizeof(cp));
        std::memcpy(cd, ctx_bytes + CPdxParticleSortContextLayout::kCamDirXOffset.bytes(), sizeof(cd));
        const float cx = cp[0], cy = cp[1], cz = cp[2];
        const float dx = cd[0], dy = cd[1], dz = cd[2];
        if (use_keycache) {
            if (out_used_keycache) *out_used_keycache = true;
            if (out_used_gap1 && gap == 1) *out_used_gap1 = true;
            if (num_alive <= kStackKeyCap) {
                float stack_keys[kStackKeyCap];
                run_mode1_keycached_pass(p92_base, p40_base, num_alive, gap, ascending, cx, cy, cz, dx, dy, dz, stack_keys);
            } else {
                if (!t_key_heap_scratch) {
                    t_key_heap_scratch = std::make_unique<std::vector<float>>();
                }
                auto& kv = *t_key_heap_scratch;
                if (static_cast<int32_t>(kv.size()) < num_alive) {
                    kv.resize(static_cast<size_t>(num_alive));
                }
                run_mode1_keycached_pass(p92_base, p40_base, num_alive, gap, ascending, cx, cy, cz, dx, dy, dz, kv.data());
            }
        } else {
            run_odd_even_gapped_pass(
                p92_base, p40_base, num_alive, gap, ascending,
                [cx, cy, cz, dx, dy, dz](const uint8_t*, const uint8_t* p40) noexcept -> float {
                    return compute_dot_key_exact(p40, cx, cy, cz, dx, dy, dz);
                });
        }
    }
    return true;
}

bool sort_single_emitter_core(
    const void* sort_ctx,
    const void* emitter_def,
    void*       emitter,
    int32_t*    out_mode,
    int32_t*    out_early_reason) noexcept
{
    return sort_single_emitter_core_v2(sort_ctx, emitter_def, emitter, false, out_mode, out_early_reason, nullptr, nullptr);
}

// ============================================================================
// Standard Pluggable Module Lifecycle API
// ============================================================================

OptModuleResult init_opt_particle_update(const MtContext& ctx) noexcept {
    OptModuleResult res{};
    res.name = "particle_update";

    const bool v1_enabled = mts_env_bool(L"MTS_OPT_PARTICLE_UPDATE", false);
    const bool v2_enabled = mts_env_bool(L"MTS_OPT_PARTICLE_UPDATE_V2", false);
    if (!v1_enabled && !v2_enabled) {
        std::snprintf(res.summary, sizeof(res.summary),
                      "disabled (MTS_OPT_PARTICLE_UPDATE=0 MTS_OPT_PARTICLE_UPDATE_V2=0)");
        return res;
    }

    res.enabled = true;

    uint32_t ts = 0u;
    uint32_t img_sz = 0u;
    if (!read_pe_identity(ctx.exe_base, &ts, &img_sz) ||
        ts != kV462TimeDateStamp || img_sz != kV462SizeOfImage) {
        std::snprintf(
            res.summary, sizeof(res.summary),
            "unsupported target (ts=0x%08x sz=0x%08x) -> pass-through",
            ts, img_sz);
        return res;
    }

    const int32_t p1_chunk    = v1_enabled ? clamp_chunk_env(mts_env_int(L"MTS_OPT_PARTICLE_P1_CHUNK", kDefaultP1Chunk)) : 0;
    const int32_t p2_chunk    = v1_enabled ? clamp_chunk_env(mts_env_int(L"MTS_OPT_PARTICLE_P2_CHUNK", kDefaultP2Chunk)) : 0;
    const bool    fast_sort   = v1_enabled && mts_env_bool(L"MTS_OPT_PARTICLE_FAST_SORT", true);
    const bool    v1_verify   = v1_enabled && mts_env_bool(L"MTS_OPT_PARTICLE_UPDATE_VERIFY", false);

    const bool    fast_af     = v2_enabled && mts_env_bool(L"MTS_OPT_PARTICLE_FAST_APPLY_FORCES", true);
    const bool    keycache    = v2_enabled && mts_env_bool(L"MTS_OPT_PARTICLE_SORT_KEYCACHE", true);
    const bool    v2_verify   = v2_enabled && mts_env_bool(L"MTS_OPT_PARTICLE_UPDATE_V2_VERIFY", false);

    g_state.log_fn             = ctx.log_fn;
    g_state.p1_target_chunk    = p1_chunk;
    g_state.p2_target_chunk    = p2_chunk;
    g_state.fast_sort_active   = fast_sort;
    g_state.verify_enabled     = v1_verify;
    g_state.fast_af_active     = fast_af;
    g_state.sort_keycache      = keycache;
    g_state.v2_verify_enabled  = v2_verify;
    // The per-particle hooks run hundreds of thousands of times per frame.
    // Keep their shared accounting out of the regular non-diagnostic path.
    g_state.hot_counters = v1_verify || v2_verify ||
        GetEnvironmentVariableW(L"MTS_PROBE_OUT", nullptr, 0) != 0;
    g_state.circuit_broken.store(false, std::memory_order_release);

    const HookTxMark tx = mts_hook_tx_begin();
    uint32_t ok_cnt   = 0u;
    uint32_t fail_cnt = 0u;

    if (p1_chunk > 0) {
        if (mts_install_detour(
                "ParticlePhase1Dispatch",
                ctx.exe_base + v462_rva::kParticlePhase1Dispatch,
                reinterpret_cast<void*>(&hk_p1_dispatch),
                reinterpret_cast<void**>(&g_state.orig_p1_dispatch),
                v462_rva::kSigPhase1Dispatch,
                sizeof(v462_rva::kSigPhase1Dispatch))) {
            ++ok_cnt;
        } else {
            ++fail_cnt;
        }
    }

    if (fail_cnt == 0u && p2_chunk > 0) {
        if (mts_install_detour(
                "ParticlePhase2Dispatch",
                ctx.exe_base + v462_rva::kParticlePhase2Dispatch,
                reinterpret_cast<void*>(&hk_p2_dispatch),
                reinterpret_cast<void**>(&g_state.orig_p2_dispatch),
                v462_rva::kSigPhase2Dispatch,
                sizeof(v462_rva::kSigPhase2Dispatch))) {
            ++ok_cnt;
        } else {
            ++fail_cnt;
        }
    }

    if (fail_cnt == 0u && (fast_sort || keycache)) {
        if (mts_install_detour(
                "SortParticlesByCameraDepth",
                ctx.exe_base + v462_rva::kSortParticlesByCameraDepth,
                reinterpret_cast<void*>(&hk_sort_particles),
                reinterpret_cast<void**>(&g_state.orig_sort),
                v462_rva::kSigSortParticles,
                sizeof(v462_rva::kSigSortParticles))) {
            ++ok_cnt;
        } else {
            ++fail_cnt;
        }
    }

    if (fail_cnt == 0u && fast_af) {
        if (mts_install_detour(
                "ParticleApplyForces",
                ctx.exe_base + v462_rva::kApplyForces,
                reinterpret_cast<void*>(&hk_apply_forces),
                reinterpret_cast<void**>(&g_state.orig_apply_forces),
                v462_rva::kSigApplyForces,
                sizeof(v462_rva::kSigApplyForces))) {
            ++ok_cnt;
        } else {
            ++fail_cnt;
        }
    }

    if (fail_cnt > 0u || ok_cnt == 0u) {
        mts_hook_tx_rollback(tx);
        g_state.orig_p1_dispatch   = nullptr;
        g_state.orig_p2_dispatch   = nullptr;
        g_state.orig_sort          = nullptr;
        g_state.orig_apply_forces  = nullptr;
        g_state.v1_enabled         = false;
        g_state.v2_enabled         = false;
        g_state.fast_sort_active   = false;
        g_state.fast_af_active     = false;
        g_state.sort_keycache      = false;
        res.hooks_ok     = 0u;
        res.hooks_failed = fail_cnt;
        std::snprintf(
            res.summary, sizeof(res.summary),
            "inactive (ok=%u fail=%u, rolled back)",
            ok_cnt, fail_cnt);
        return res;
    }

    g_state.v1_enabled  = v1_enabled;
    g_state.v2_enabled  = v2_enabled;
    g_state.initialized = true;
    res.installed       = true;
    res.hooks_ok        = ok_cnt;
    res.hooks_failed    = 0u;
    std::snprintf(
        res.summary, sizeof(res.summary),
        "v1=%d(p1=%d p2=%d sort=%d ver=%d) v2=%d(af=%d kc=%d ver=%d) hooks=%u",
        v1_enabled ? 1 : 0, p1_chunk, p2_chunk, fast_sort ? 1 : 0, v1_verify ? 1 : 0,
        v2_enabled ? 1 : 0, fast_af ? 1 : 0, keycache ? 1 : 0, v2_verify ? 1 : 0,
        ok_cnt);
    return res;
}

void shutdown_opt_particle_update(bool process_terminating) noexcept {
    if (g_state.log_fn && (g_state.v1_enabled || g_state.v2_enabled)) {
        const ParticleUpdateStats s = get_opt_particle_update_stats();
        g_state.log_fn(
            "OPT particle_update SHUTDOWN: p1=%llu(shrunk=%llu fb=%llu chunks %llu->%llu) "
            "p2=%llu(batched=%llu fb=%llu chunks %llu->%llu) "
            "sort=%llu(fast=%llu empty=%llu unsort=%llu small=%llu m1=%llu kc=%llu gap1=%llu m2=%llu m3=%llu sub=%llu fb=%llu) "
            "af=%llu(no_force=%llu empty=%llu with_forces=%llu particles=%llu fb=%llu) "
            "verify(p1=%llu/%llu p2=%llu/%llu sort=%llu/%llu/%llu af=%llu/%llu/%llu) broken=%d",
            static_cast<unsigned long long>(s.p1_dispatches),
            static_cast<unsigned long long>(s.p1_shrunk),
            static_cast<unsigned long long>(s.p1_fb_bad_state),
            static_cast<unsigned long long>(s.p1_orig_est_tasks),
            static_cast<unsigned long long>(s.p1_new_est_tasks),
            static_cast<unsigned long long>(s.p2_dispatches),
            static_cast<unsigned long long>(s.p2_batched),
            static_cast<unsigned long long>(s.p2_fb_bad_state),
            static_cast<unsigned long long>(s.p2_orig_est_tasks),
            static_cast<unsigned long long>(s.p2_new_est_tasks),
            static_cast<unsigned long long>(s.sort_calls),
            static_cast<unsigned long long>(s.sort_fast_handled),
            static_cast<unsigned long long>(s.sort_early_empty),
            static_cast<unsigned long long>(s.sort_early_unsorted),
            static_cast<unsigned long long>(s.sort_early_small_gap),
            static_cast<unsigned long long>(s.sort_mode1_runs),
            static_cast<unsigned long long>(s.sort_mode1_keycache),
            static_cast<unsigned long long>(s.sort_mode1_gap1),
            static_cast<unsigned long long>(s.sort_mode2_runs),
            static_cast<unsigned long long>(s.sort_mode3_runs),
            static_cast<unsigned long long>(s.sort_sub_emitters),
            static_cast<unsigned long long>(s.sort_fallbacks),
            static_cast<unsigned long long>(s.af_calls),
            static_cast<unsigned long long>(s.af_no_force),
            static_cast<unsigned long long>(s.af_no_force_empty),
            static_cast<unsigned long long>(s.af_with_forces),
            static_cast<unsigned long long>(s.af_particles_fast),
            static_cast<unsigned long long>(s.af_fallbacks),
            static_cast<unsigned long long>(s.verify_p1_ok),
            static_cast<unsigned long long>(s.verify_p1_mismatch),
            static_cast<unsigned long long>(s.verify_p2_ok),
            static_cast<unsigned long long>(s.verify_p2_mismatch),
            static_cast<unsigned long long>(s.verify_sort_ok),
            static_cast<unsigned long long>(s.verify_sort_mismatch),
            static_cast<unsigned long long>(s.verify_sort_skipped),
            static_cast<unsigned long long>(s.verify_af_ok),
            static_cast<unsigned long long>(s.verify_af_mismatch),
            static_cast<unsigned long long>(s.verify_af_skipped),
            s.circuit_broken ? 1 : 0);
    }

    g_state.v1_enabled         = false;
    g_state.v2_enabled         = false;
    g_state.fast_sort_active   = false;
    g_state.fast_af_active     = false;
    g_state.sort_keycache      = false;
    if (!process_terminating) {
        t_verify_scratch.reset();
        t_key_heap_scratch.reset();
    }
}

ParticleUpdateStats get_opt_particle_update_stats() noexcept {
    ParticleUpdateStats s{};
    s.active                 = g_state.v1_enabled;
    s.fast_sort_active       = g_state.fast_sort_active;
    s.verify_enabled         = g_state.verify_enabled;
    s.v2_active              = g_state.v2_enabled;
    s.fast_af_active         = g_state.fast_af_active;
    s.sort_keycache_active   = g_state.sort_keycache;
    s.v2_verify_enabled      = g_state.v2_verify_enabled;
    s.circuit_broken         = g_state.circuit_broken.load(std::memory_order_relaxed);
    s.p1_target_chunk        = g_state.p1_target_chunk;
    s.p2_target_chunk        = g_state.p2_target_chunk;

    s.p1_dispatches          = g_state.p1_dispatches.load(std::memory_order_relaxed);
    s.p1_shrunk              = g_state.p1_shrunk.load(std::memory_order_relaxed);
    s.p1_fb_bad_state        = g_state.p1_fb_bad_state.load(std::memory_order_relaxed);
    s.p1_orig_chunk_sum      = g_state.p1_orig_chunk_sum.load(std::memory_order_relaxed);
    s.p1_new_chunk_sum       = g_state.p1_new_chunk_sum.load(std::memory_order_relaxed);
    s.p1_orig_est_tasks      = g_state.p1_orig_est_tasks.load(std::memory_order_relaxed);
    s.p1_new_est_tasks       = g_state.p1_new_est_tasks.load(std::memory_order_relaxed);
    s.p1_orig_chunk_max      = g_state.p1_orig_chunk_max.load(std::memory_order_relaxed);
    s.p1_new_chunk_min       = g_state.p1_new_chunk_min.load(std::memory_order_relaxed);

    s.p2_dispatches          = g_state.p2_dispatches.load(std::memory_order_relaxed);
    s.p2_batched             = g_state.p2_batched.load(std::memory_order_relaxed);
    s.p2_fb_bad_state        = g_state.p2_fb_bad_state.load(std::memory_order_relaxed);
    s.p2_orig_est_tasks      = g_state.p2_orig_est_tasks.load(std::memory_order_relaxed);
    s.p2_new_est_tasks       = g_state.p2_new_est_tasks.load(std::memory_order_relaxed);
    s.p2_new_chunk_max       = g_state.p2_new_chunk_max.load(std::memory_order_relaxed);

    s.sort_calls             = g_state.sort_calls.load(std::memory_order_relaxed);
    s.sort_fast_handled      = g_state.sort_fast_handled.load(std::memory_order_relaxed);
    s.sort_early_empty       = g_state.sort_early_empty.load(std::memory_order_relaxed);
    s.sort_early_unsorted    = g_state.sort_early_unsorted.load(std::memory_order_relaxed);
    s.sort_early_small_gap   = g_state.sort_early_small_gap.load(std::memory_order_relaxed);
    s.sort_mode1_runs        = g_state.sort_mode1_runs.load(std::memory_order_relaxed);
    s.sort_mode1_keycache    = g_state.sort_mode1_keycache.load(std::memory_order_relaxed);
    s.sort_mode1_gap1        = g_state.sort_mode1_gap1.load(std::memory_order_relaxed);
    s.sort_mode2_runs        = g_state.sort_mode2_runs.load(std::memory_order_relaxed);
    s.sort_mode3_runs        = g_state.sort_mode3_runs.load(std::memory_order_relaxed);
    s.sort_sub_emitters      = g_state.sort_sub_emitters.load(std::memory_order_relaxed);
    s.sort_fallbacks         = g_state.sort_fallbacks.load(std::memory_order_relaxed);

    s.af_calls               = g_state.af_calls.load(std::memory_order_relaxed);
    s.af_no_force            = g_state.af_no_force.load(std::memory_order_relaxed);
    s.af_no_force_empty      = g_state.af_no_force_empty.load(std::memory_order_relaxed);
    s.af_with_forces         = g_state.af_with_forces.load(std::memory_order_relaxed);
    s.af_particles_fast      = g_state.af_particles_fast.load(std::memory_order_relaxed);
    s.af_fallbacks           = g_state.af_fallbacks.load(std::memory_order_relaxed);


    s.verify_p1_ok           = g_state.verify_p1_ok.load(std::memory_order_relaxed);
    s.verify_p1_mismatch     = g_state.verify_p1_mismatch.load(std::memory_order_relaxed);
    s.verify_p2_ok           = g_state.verify_p2_ok.load(std::memory_order_relaxed);
    s.verify_p2_mismatch     = g_state.verify_p2_mismatch.load(std::memory_order_relaxed);
    s.verify_sort_ok         = g_state.verify_sort_ok.load(std::memory_order_relaxed);
    s.verify_sort_mismatch   = g_state.verify_sort_mismatch.load(std::memory_order_relaxed);
    s.verify_sort_skipped    = g_state.verify_sort_skipped.load(std::memory_order_relaxed);
    s.verify_af_ok           = g_state.verify_af_ok.load(std::memory_order_relaxed);
    s.verify_af_mismatch     = g_state.verify_af_mismatch.load(std::memory_order_relaxed);
    s.verify_af_skipped      = g_state.verify_af_skipped.load(std::memory_order_relaxed);
    return s;
}

void append_opt_particle_update_json(char* buf, size_t buf_cap, size_t* pos) noexcept {
    if (!buf || !pos || buf_cap <= 1u || *pos >= buf_cap - 1u) {
        return;
    }
    const ParticleUpdateStats s = get_opt_particle_update_stats();
    mts_json_appendf(
        buf, buf_cap, pos,
        "{"
        "\"enabled\": %s, \"fast_sort\": %s, \"verify\": %s, "
        "\"v2_enabled\": %s, \"fast_af\": %s, \"sort_keycache\": %s, \"v2_verify\": %s, "
        "\"circuit_broken\": %s, \"p1_target_chunk\": %d, \"p2_target_chunk\": %d, "
        "\"p1_dispatches\": %llu, \"p1_shrunk\": %llu, \"p1_fb_bad_state\": %llu, "
        "\"p1_orig_chunk_sum\": %llu, \"p1_new_chunk_sum\": %llu, "
        "\"p1_orig_est_tasks\": %llu, \"p1_new_est_tasks\": %llu, "
        "\"p1_orig_chunk_max\": %u, \"p1_new_chunk_min\": %u, "
        "\"p2_dispatches\": %llu, \"p2_batched\": %llu, \"p2_fb_bad_state\": %llu, "
        "\"p2_orig_est_tasks\": %llu, \"p2_new_est_tasks\": %llu, \"p2_new_chunk_max\": %u, "
        "\"sort_calls\": %llu, \"sort_fast_handled\": %llu, \"sort_early_empty\": %llu, "
        "\"sort_early_unsorted\": %llu, \"sort_early_small_gap\": %llu, "
        "\"sort_mode1_runs\": %llu, \"sort_mode1_keycache\": %llu, \"sort_mode1_gap1\": %llu, "
        "\"sort_mode2_runs\": %llu, \"sort_mode3_runs\": %llu, "
        "\"sort_sub_emitters\": %llu, \"sort_fallbacks\": %llu, "
        "\"af_calls\": %llu, \"af_no_force\": %llu, \"af_no_force_empty\": %llu, "
        "\"af_with_forces\": %llu, \"af_particles_fast\": %llu, \"af_fallbacks\": %llu, "
        "\"verify_p1_ok\": %llu, \"verify_p1_mismatch\": %llu, "
        "\"verify_p2_ok\": %llu, \"verify_p2_mismatch\": %llu, "
        "\"verify_sort_ok\": %llu, \"verify_sort_mismatch\": %llu, \"verify_sort_skipped\": %llu, "
        "\"verify_af_ok\": %llu, \"verify_af_mismatch\": %llu, \"verify_af_skipped\": %llu"
        "}",
        s.active ? "true" : "false",
        s.fast_sort_active ? "true" : "false",
        s.verify_enabled ? "true" : "false",
        s.v2_active ? "true" : "false",
        s.fast_af_active ? "true" : "false",
        s.sort_keycache_active ? "true" : "false",
        s.v2_verify_enabled ? "true" : "false",
        s.circuit_broken ? "true" : "false",
        s.p1_target_chunk,
        s.p2_target_chunk,
        static_cast<unsigned long long>(s.p1_dispatches),
        static_cast<unsigned long long>(s.p1_shrunk),
        static_cast<unsigned long long>(s.p1_fb_bad_state),
        static_cast<unsigned long long>(s.p1_orig_chunk_sum),
        static_cast<unsigned long long>(s.p1_new_chunk_sum),
        static_cast<unsigned long long>(s.p1_orig_est_tasks),
        static_cast<unsigned long long>(s.p1_new_est_tasks),
        s.p1_orig_chunk_max,
        s.p1_new_chunk_min,
        static_cast<unsigned long long>(s.p2_dispatches),
        static_cast<unsigned long long>(s.p2_batched),
        static_cast<unsigned long long>(s.p2_fb_bad_state),
        static_cast<unsigned long long>(s.p2_orig_est_tasks),
        static_cast<unsigned long long>(s.p2_new_est_tasks),
        s.p2_new_chunk_max,
        static_cast<unsigned long long>(s.sort_calls),
        static_cast<unsigned long long>(s.sort_fast_handled),
        static_cast<unsigned long long>(s.sort_early_empty),
        static_cast<unsigned long long>(s.sort_early_unsorted),
        static_cast<unsigned long long>(s.sort_early_small_gap),
        static_cast<unsigned long long>(s.sort_mode1_runs),
        static_cast<unsigned long long>(s.sort_mode1_keycache),
        static_cast<unsigned long long>(s.sort_mode1_gap1),
        static_cast<unsigned long long>(s.sort_mode2_runs),
        static_cast<unsigned long long>(s.sort_mode3_runs),
        static_cast<unsigned long long>(s.sort_sub_emitters),
        static_cast<unsigned long long>(s.sort_fallbacks),
        static_cast<unsigned long long>(s.af_calls),
        static_cast<unsigned long long>(s.af_no_force),
        static_cast<unsigned long long>(s.af_no_force_empty),
        static_cast<unsigned long long>(s.af_with_forces),
        static_cast<unsigned long long>(s.af_particles_fast),
        static_cast<unsigned long long>(s.af_fallbacks),
        static_cast<unsigned long long>(s.verify_p1_ok),
        static_cast<unsigned long long>(s.verify_p1_mismatch),
        static_cast<unsigned long long>(s.verify_p2_ok),
        static_cast<unsigned long long>(s.verify_p2_mismatch),
        static_cast<unsigned long long>(s.verify_sort_ok),
        static_cast<unsigned long long>(s.verify_sort_mismatch),
        static_cast<unsigned long long>(s.verify_sort_skipped),
        static_cast<unsigned long long>(s.verify_af_ok),
        static_cast<unsigned long long>(s.verify_af_mismatch),
        static_cast<unsigned long long>(s.verify_af_skipped));
}

// ============================================================================
// Unit-Test Harness Helpers
// ============================================================================

void test_configure(
    const ParticleUpdateConfig& cfg,
    PfnPhaseDispatch            orig_p1,
    PfnPhaseDispatch            orig_p2,
    PfnSortParticles            orig_sort,
    PfnApplyForces              orig_af) noexcept
{
    g_state.v1_enabled         = cfg.enabled;
    g_state.p1_target_chunk    = clamp_chunk_env(cfg.p1_chunk);
    g_state.p2_target_chunk    = clamp_chunk_env(cfg.p2_chunk);
    g_state.fast_sort_active   = cfg.fast_sort;
    g_state.verify_enabled     = cfg.verify_enabled;
    g_state.v2_enabled         = cfg.v2_enabled;
    g_state.fast_af_active     = cfg.fast_apply_forces;
    g_state.sort_keycache      = cfg.sort_keycache;
    g_state.v2_verify_enabled  = cfg.v2_verify_enabled;
    g_state.hot_counters = cfg.collect_probe_stats || cfg.verify_enabled || cfg.v2_verify_enabled;
    g_state.orig_p1_dispatch   = orig_p1;
    g_state.orig_p2_dispatch   = orig_p2;
    g_state.orig_sort          = orig_sort;
    g_state.orig_apply_forces  = orig_af;
    g_state.circuit_broken.store(false, std::memory_order_release);
    g_state.initialized        = true;
}

void test_reset_stats() noexcept {
    g_state.circuit_broken.store(false, std::memory_order_release);
    g_state.p1_dispatches.store(0u, std::memory_order_relaxed);
    g_state.p1_shrunk.store(0u, std::memory_order_relaxed);
    g_state.p1_fb_bad_state.store(0u, std::memory_order_relaxed);
    g_state.p1_orig_chunk_sum.store(0u, std::memory_order_relaxed);
    g_state.p1_new_chunk_sum.store(0u, std::memory_order_relaxed);
    g_state.p1_orig_est_tasks.store(0u, std::memory_order_relaxed);
    g_state.p1_new_est_tasks.store(0u, std::memory_order_relaxed);
    g_state.p1_orig_chunk_max.store(0u, std::memory_order_relaxed);
    g_state.p1_new_chunk_min.store(0u, std::memory_order_relaxed);

    g_state.p2_dispatches.store(0u, std::memory_order_relaxed);
    g_state.p2_batched.store(0u, std::memory_order_relaxed);
    g_state.p2_fb_bad_state.store(0u, std::memory_order_relaxed);
    g_state.p2_orig_est_tasks.store(0u, std::memory_order_relaxed);
    g_state.p2_new_est_tasks.store(0u, std::memory_order_relaxed);
    g_state.p2_new_chunk_max.store(0u, std::memory_order_relaxed);

    g_state.sort_calls.store(0u, std::memory_order_relaxed);
    g_state.sort_fast_handled.store(0u, std::memory_order_relaxed);
    g_state.sort_early_empty.store(0u, std::memory_order_relaxed);
    g_state.sort_early_unsorted.store(0u, std::memory_order_relaxed);
    g_state.sort_early_small_gap.store(0u, std::memory_order_relaxed);
    g_state.sort_mode1_runs.store(0u, std::memory_order_relaxed);
    g_state.sort_mode1_keycache.store(0u, std::memory_order_relaxed);
    g_state.sort_mode1_gap1.store(0u, std::memory_order_relaxed);
    g_state.sort_mode2_runs.store(0u, std::memory_order_relaxed);
    g_state.sort_mode3_runs.store(0u, std::memory_order_relaxed);
    g_state.sort_sub_emitters.store(0u, std::memory_order_relaxed);
    g_state.sort_fallbacks.store(0u, std::memory_order_relaxed);

    g_state.af_calls.store(0u, std::memory_order_relaxed);
    g_state.af_no_force.store(0u, std::memory_order_relaxed);
    g_state.af_no_force_empty.store(0u, std::memory_order_relaxed);
    g_state.af_with_forces.store(0u, std::memory_order_relaxed);
    g_state.af_particles_fast.store(0u, std::memory_order_relaxed);
    g_state.af_fallbacks.store(0u, std::memory_order_relaxed);


    g_state.verify_p1_ok.store(0u, std::memory_order_relaxed);
    g_state.verify_p1_mismatch.store(0u, std::memory_order_relaxed);
    g_state.verify_p2_ok.store(0u, std::memory_order_relaxed);
    g_state.verify_p2_mismatch.store(0u, std::memory_order_relaxed);
    g_state.verify_sort_ok.store(0u, std::memory_order_relaxed);
    g_state.verify_sort_mismatch.store(0u, std::memory_order_relaxed);
    g_state.verify_sort_skipped.store(0u, std::memory_order_relaxed);
    g_state.verify_af_ok.store(0u, std::memory_order_relaxed);
    g_state.verify_af_mismatch.store(0u, std::memory_order_relaxed);
    g_state.verify_af_skipped.store(0u, std::memory_order_relaxed);
}

void test_invoke_p1_dispatch(
    void*    wait_group,
    int32_t  num_tasks,
    uint64_t unused_r8,
    uint64_t unused_r9,
    void*    task_pool,
    int32_t  priority) noexcept
{
    hk_p1_dispatch(wait_group, num_tasks, unused_r8, unused_r9, task_pool, priority);
}

void test_invoke_p2_dispatch(
    void*    wait_group,
    int32_t  num_tasks,
    uint64_t unused_r8,
    uint64_t unused_r9,
    void*    task_pool,
    int32_t  priority) noexcept
{
    hk_p2_dispatch(wait_group, num_tasks, unused_r8, unused_r9, task_pool, priority);
}

void test_invoke_sort(
    const void* sort_ctx,
    const void* emitter_def,
    void*       emitter) noexcept
{
    hk_sort_particles(sort_ctx, emitter_def, emitter);
}

void test_invoke_apply_forces(
    const void* local_xform,
    const void* sys,
    const void* emitter_def,
    uint8_t*    p92_base,
    uint8_t*    p40_base,
    int32_t     num_alive,
    const void* forces_ptr,
    int32_t     force_count,
    int32_t     grid_cells,
    float       dt,
    float       emitter_age,
    const void* sys_pos_ptr) noexcept
{
    hk_apply_forces(
        local_xform, sys, emitter_def, p92_base, p40_base,
        num_alive, forces_ptr, force_count, grid_cells, dt, emitter_age, sys_pos_ptr);
}

void set_particle_update_rv2_fx_hooks(const ParticleUpdateRv2FxHooks* hooks) noexcept {
    if (hooks != nullptr) {
        g_rv2_fx_hooks = *hooks;
    } else {
        g_rv2_fx_hooks = ParticleUpdateRv2FxHooks{};
    }
}

void set_particle_update_rv2_pipeline_skip_p1_cb(ParticleUpdateRv2SkipP1Fn cb) noexcept {
    g_rv2_pipeline_skip_p1_cb = cb;
}

void set_particle_update_rv2_pipeline_dt_filter_p1_cb(ParticleUpdateRv2FilterP1DtFn cb) noexcept {
    g_rv2_pipeline_dt_filter_p1_cb = cb;
}

} // namespace mts::particle_update
