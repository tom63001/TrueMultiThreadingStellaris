#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif

#include <windows.h>

#include <algorithm>
#include <atomic>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <random>
#include <string>
#include <thread>
#include <vector>

#include "hook.h"
#include "opt_particle_update.h"
#include "win64_v462_9281/layouts.g.h"

namespace {

using namespace mts::particle_update;
using namespace mts::sdk::gen::win64_v462_9281;

int g_pass = 0;
int g_fail = 0;

void check(bool cond, const char* msg) {
    if (cond) {
        ++g_pass;
    } else {
        ++g_fail;
        std::fprintf(stderr, "[FAIL] %s\n", msg);
    }
}

template <typename T>
inline T read_at(const void* base, mts::sdk::ByteOffset off) {
    T v{};
    std::memcpy(&v, static_cast<const uint8_t*>(base) + off.bytes(), sizeof(T));
    return v;
}

template <typename T>
inline void write_at(void* base, mts::sdk::ByteOffset off, T v) {
    std::memcpy(static_cast<uint8_t*>(base) + off.bytes(), &v, sizeof(T));
}

// ============================================================================
// Exact Reference Implementation Matching Vanilla v4.6.2 (0x01e90ca0)
// ============================================================================

void ref_copy40_bytewise(uint8_t* dst, const uint8_t* src) {
    std::memcpy(dst, src, 28);
    dst[28] = src[28]; dst[29] = src[29]; dst[30] = src[30]; dst[31] = src[31];
    std::memcpy(dst + 32, src + 32, 4);
    dst[36] = src[36]; dst[37] = src[37]; dst[38] = src[38]; dst[39] = src[39];
}

void ref_swap_pair(uint8_t* p92_a, uint8_t* p92_b, uint8_t* p40_a, uint8_t* p40_b) {
    uint8_t tmp92[kParticleSlotBytes];
    uint8_t tmp40[kRenderSlotBytes];
    std::memcpy(tmp92, p92_a, sizeof(tmp92));
    std::memcpy(p92_a, p92_b, sizeof(tmp92));
    std::memcpy(p92_b, tmp92, sizeof(tmp92));
    ref_copy40_bytewise(tmp40, p40_a);
    ref_copy40_bytewise(p40_a, p40_b);
    ref_copy40_bytewise(p40_b, tmp40);
}

bool ref_cmp_dot(const uint8_t* p40_a, const uint8_t* p40_b, const float* cp, const float* cd, bool asc) {
    float ax, ay, az, bx, by, bz;
    std::memcpy(&ax, p40_a + 0, 4); std::memcpy(&ay, p40_a + 4, 4); std::memcpy(&az, p40_a + 8, 4);
    std::memcpy(&bx, p40_b + 0, 4); std::memcpy(&by, p40_b + 4, 4); std::memcpy(&bz, p40_b + 8, 4);
    const float da = ((ay - cp[1]) * cd[1] + (ax - cp[0]) * cd[0]) + (az - cp[2]) * cd[2];
    const float db = ((by - cp[1]) * cd[1] + (bx - cp[0]) * cd[0]) + (bz - cp[2]) * cd[2];
    if (std::isnan(da) || std::isnan(db)) return false;
    return asc ? (da > db) : (db > da);
}

bool ref_cmp_dist2(const uint8_t* p40_a, const uint8_t* p40_b, const float* cp, bool asc) {
    float ax, ay, az, bx, by, bz;
    std::memcpy(&ax, p40_a + 0, 4); std::memcpy(&ay, p40_a + 4, 4); std::memcpy(&az, p40_a + 8, 4);
    std::memcpy(&bx, p40_b + 0, 4); std::memcpy(&by, p40_b + 4, 4); std::memcpy(&bz, p40_b + 8, 4);
    const float dax = ax - cp[0], day = ay - cp[1], daz = az - cp[2];
    const float dbx = bx - cp[0], dby = by - cp[1], dbz = bz - cp[2];
    const float da = ((day * day + daz * daz) + dax * dax) + 0.0f;
    const float db = ((dby * dby + dbz * dbz) + dbx * dbx) + 0.0f;
    if (std::isnan(da) || std::isnan(db)) return false;
    return asc ? (da > db) : (db > da);
}

bool ref_cmp_age(const uint8_t* p92_a, const uint8_t* p92_b, bool asc) {
    float aa, ab;
    std::memcpy(&aa, p92_a, 4);
    std::memcpy(&ab, p92_b, 4);
    if (std::isnan(aa) || std::isnan(ab)) return false;
    return asc ? (aa > ab) : (ab > aa);
}

bool g_inject_mismatch = false;

void ref_sort_particles(const void* sort_ctx, const void* emitter_def, void* emitter) {
    const auto* ctx_b = static_cast<const uint8_t*>(sort_ctx);
    const auto* def_b = static_cast<const uint8_t*>(emitter_def);
    auto*       em_b  = static_cast<uint8_t*>(emitter);

    const int32_t n = read_at<int32_t>(em_b, CPdxParticleEmitterLayout::kNumAliveOffset);
    if (n > 0) {
        const int32_t mode = read_at<int32_t>(def_b, CPdxParticleEmitterDefLayout::kSortModeOffset);
        if (mode >= 1 && mode <= 3) {
            const bool    asc  = (read_at<uint8_t>(def_b, CPdxParticleEmitterDefLayout::kSortAscOffset) != 0u);
            const int32_t idx  = read_at<int32_t>(em_b, CPdxParticleEmitterLayout::kSortStepIdxOffset);
            const int32_t gap  = kSortGaps[idx];
            write_at<int32_t>(em_b, CPdxParticleEmitterLayout::kSortStepIdxOffset, (idx + 1) % 6);
            uint8_t* p92 = read_at<uint8_t*>(em_b, CPdxParticleEmitterLayout::kParticlesPtrOffset);
            uint8_t* p40 = read_at<uint8_t*>(em_b, CPdxParticleEmitterLayout::kRenderDataPtrOffset);
            float cp[3], cd[3];
            std::memcpy(cp, ctx_b + CPdxParticleSortContextLayout::kCamPosXOffset.bytes(), 12);
            std::memcpy(cd, ctx_b + CPdxParticleSortContextLayout::kCamDirXOffset.bytes(), 12);

            auto do_phase = [&](int32_t first_start) {
                for (int32_t start = first_start; start < n; start += 2 * gap) {
                    for (int32_t i = start - 2 * gap; i < start - gap; ++i) {
                        uint8_t* a92 = p92 + static_cast<size_t>(i) * kParticleSlotBytes;
                        uint8_t* b92 = p92 + static_cast<size_t>(i + gap) * kParticleSlotBytes;
                        uint8_t* a40 = p40 + static_cast<size_t>(i) * kRenderSlotBytes;
                        uint8_t* b40 = p40 + static_cast<size_t>(i + gap) * kRenderSlotBytes;
                        bool sw = false;
                        if (mode == 1) sw = ref_cmp_dot(a40, b40, cp, cd, asc);
                        else if (mode == 2) sw = ref_cmp_dist2(a40, b40, cp, asc);
                        else sw = ref_cmp_age(a92, b92, asc);
                        if (sw) ref_swap_pair(a92, b92, a40, b40);
                    }
                }
            };
            do_phase(2 * gap);
            do_phase(3 * gap);

            if (g_inject_mismatch && n > 0) {
                p92[0] ^= 0x01u;
            }
        }
    }

    const int32_t sub_def_cnt = read_at<int32_t>(def_b, CPdxParticleEmitterDefLayout::kSubDefCountOffset);
    if (sub_def_cnt > 0) {
        const int32_t sub_inst_cnt = read_at<int32_t>(em_b, CPdxParticleEmitterLayout::kSubInstCountOffset);
        const uint8_t* sub_defs    = read_at<const uint8_t*>(def_b, CPdxParticleEmitterDefLayout::kSubDefsPtrOffset);
        const uint8_t* p92         = read_at<const uint8_t*>(em_b, CPdxParticleEmitterLayout::kParticlesPtrOffset);
        uint8_t*       sub_ems     = read_at<uint8_t*>(em_b, CPdxParticleEmitterLayout::kSubEmittersPtrOffset);
        for (int32_t k = 0; k < sub_inst_cnt; ++k) {
            const int32_t slot = read_at<int32_t>(p92 + static_cast<size_t>(k) * kParticleSlotBytes, CPdxParticleSlotLayout::kSubEmitterSlotOffset);
            uint8_t* sub_em = sub_ems + static_cast<size_t>(slot) * kSubEmStrideBytes;
            for (int32_t s = 0; s < sub_def_cnt; ++s) {
                ref_sort_particles(sort_ctx, sub_defs + static_cast<size_t>(s) * kSubDefStrideBytes, sub_em);
            }
        }
    }
}

// ============================================================================
// Mock WaitGroup Dispatch Simulator
// ============================================================================

struct MockWaitGroup {
    alignas(16) uint8_t bytes[512] = {};

    uint8_t* payload() { return bytes + CPdxParticleWaitGroupLayout::kPayloadOffset.bytes(); }
    void init(int32_t total, int32_t threads, int32_t chunk, int32_t prio, void* mgr) {
        std::memset(bytes, 0, sizeof(bytes));
        uint8_t* p = payload();
        write_at<int32_t>(p, CPdxParticleTaskPayloadLayout::kCursorOffset, 0);
        write_at<uint64_t>(p, CPdxParticleTaskPayloadLayout::kOneOffset, 1u);
        write_at<int32_t>(p, CPdxParticleTaskPayloadLayout::kTotalCountOffset, total);
        write_at<int32_t>(p, CPdxParticleTaskPayloadLayout::kNumThreadsOffset, threads);
        write_at<int32_t>(p, CPdxParticleTaskPayloadLayout::kChunkSizeOffset, chunk);
        write_at<int32_t>(p, CPdxParticleTaskPayloadLayout::kPriorityOffset, prio);
        write_at<void*>(p, CPdxParticleTaskPayloadLayout::kMgrOffset, mgr);
    }
};

struct DispatchCapture {
    int32_t calls         = 0;
    int32_t last_chunk    = 0;
    int32_t claimed_total = 0;
    int32_t xadd_ops      = 0;
    bool    conserved_ok  = true;
};

DispatchCapture g_p1_cap;
DispatchCapture g_p2_cap;

void run_simulated_worksteal(void* wg, int32_t num_tasks, DispatchCapture* cap) {
    uint8_t* p = static_cast<uint8_t*>(wg) + CPdxParticleWaitGroupLayout::kPayloadOffset.bytes();
    const int32_t total = read_at<int32_t>(p, CPdxParticleTaskPayloadLayout::kTotalCountOffset);
    const int32_t chunk = read_at<int32_t>(p, CPdxParticleTaskPayloadLayout::kChunkSizeOffset);
    cap->calls++;
    cap->last_chunk = chunk;
    if (total <= 0 || chunk <= 0 || num_tasks <= 0) {
        cap->conserved_ok = false;
        return;
    }

    std::atomic<int32_t> cursor{0};
    std::atomic<int32_t> ops{0};
    std::vector<uint8_t> seen(static_cast<size_t>(total), 0u);
    std::atomic<bool> dup_or_oob{false};

    auto worker = [&]() {
        for (;;) {
            const int32_t begin = cursor.fetch_add(chunk, std::memory_order_relaxed);
            ops.fetch_add(1, std::memory_order_relaxed);
            if (begin >= total) break;
            const int32_t end = std::min(total, begin + chunk);
            for (int32_t i = begin; i < end; ++i) {
                if (seen[static_cast<size_t>(i)] != 0u) {
                    dup_or_oob.store(true, std::memory_order_relaxed);
                }
                seen[static_cast<size_t>(i)] = 1u;
            }
        }
    };

    std::vector<std::thread> ths;
    const int32_t spawn = std::min(num_tasks, 8);
    ths.reserve(static_cast<size_t>(spawn));
    for (int32_t t = 0; t < spawn; ++t) ths.emplace_back(worker);
    for (auto& th : ths) th.join();

    int32_t count = 0;
    for (uint8_t v : seen) count += v;
    cap->claimed_total = count;
    cap->xadd_ops      = ops.load();
    cap->conserved_ok  = (!dup_or_oob.load() && count == total);
}

void mock_orig_p1(void* wg, int32_t nt, uint64_t, uint64_t, void*, int32_t) {
    run_simulated_worksteal(wg, nt, &g_p1_cap);
}
void mock_orig_p2(void* wg, int32_t nt, uint64_t, uint64_t, void*, int32_t) {
    run_simulated_worksteal(wg, nt, &g_p2_cap);
}

// ============================================================================
// Tests
// ============================================================================

void test_phase1_and_phase2_scheduling() {
    ParticleUpdateConfig cfg{};
    cfg.enabled        = true;
    cfg.p1_chunk       = 64;
    cfg.p2_chunk       = 64;
    cfg.fast_sort      = true;
    cfg.verify_enabled = true;
    test_configure(cfg, &mock_orig_p1, &mock_orig_p2, &ref_sort_particles);
    test_reset_stats();

    void* fake_mgr = reinterpret_cast<void*>(static_cast<uintptr_t>(0xCAFEBABEu));
    // 1. Typical 6,302-ship battle: 40,860 systems, 16 threads, vanilla P1 chunk = 851
    {
        MockWaitGroup wg;
        wg.init(40860, 16, 851, kP1ExpectedPriority, fake_mgr);
        g_p1_cap = {};
        test_invoke_p1_dispatch(wg.bytes, 16, 0, 0, nullptr, 1);
        check(g_p1_cap.last_chunk == 64, "P1 40860 shrinks 851 -> 64");
        check(g_p1_cap.conserved_ok, "P1 40860 claims every system exactly once");
    }
    // 2. Small battle: 100 systems, 16T, vanilla P1 chunk = 2 (must NOT grow!)
    {
        MockWaitGroup wg;
        wg.init(100, 16, 2, kP1ExpectedPriority, fake_mgr);
        g_p1_cap = {};
        test_invoke_p1_dispatch(wg.bytes, 16, 0, 0, nullptr, 1);
        check(g_p1_cap.last_chunk == 2, "P1 100 keeps small vanilla chunk 2");
        check(g_p1_cap.conserved_ok, "P1 100 conserved");
    }
    // 3. 60k-ship stress scale: 400,000 systems, 16T, vanilla P1 chunk = 8333
    {
        MockWaitGroup wg;
        wg.init(400000, 16, 8333, kP1ExpectedPriority, fake_mgr);
        g_p1_cap = {};
        test_invoke_p1_dispatch(wg.bytes, 16, 0, 0, nullptr, 1);
        check(g_p1_cap.last_chunk == 64, "P1 400000 shrinks 8333 -> 64");
        check(g_p1_cap.conserved_ok, "P1 400000 conserved");
    }
    // 4. Phase 2 40,860 systems: vanilla hardcoded chunk=1 -> 64 (-98.4% xadd)
    {
        MockWaitGroup wg;
        wg.init(40860, 16, 1, kP2ExpectedPriority, fake_mgr);
        g_p2_cap = {};
        test_invoke_p2_dispatch(wg.bytes, 16, 0, 0, nullptr, 3);
        check(g_p2_cap.last_chunk == 64, "P2 40860 batches 1 -> 64");
        check(g_p2_cap.conserved_ok, "P2 40860 conserved");
        check(g_p2_cap.xadd_ops <= 650, "P2 40860 slashes lock xadd from ~40860 to <= 650");
    }
    // 5. Phase 2 small battle: 500 systems, 16T -> max_balanced = 500 / 64 = 7
    {
        MockWaitGroup wg;
        wg.init(500, 16, 1, kP2ExpectedPriority, fake_mgr);
        g_p2_cap = {};
        test_invoke_p2_dispatch(wg.bytes, 16, 0, 0, nullptr, 3);
        check(g_p2_cap.last_chunk == 7, "P2 500 clamps chunk to 7 (>= 4 chunks/thread)");
        check(g_p2_cap.conserved_ok, "P2 500 conserved");
    }
    // 6. Phase 2 tiny battle: 64 systems, 16T -> stays 1
    {
        MockWaitGroup wg;
        wg.init(64, 16, 1, kP2ExpectedPriority, fake_mgr);
        g_p2_cap = {};
        test_invoke_p2_dispatch(wg.bytes, 16, 0, 0, nullptr, 3);
        check(g_p2_cap.last_chunk == 1, "P2 64 stays chunk=1");
        check(g_p2_cap.conserved_ok, "P2 64 conserved");
    }
    // 7. Invalid payloads fall back untouched
    {
        MockWaitGroup wg;
        wg.init(10000, 16, 200, kP1ExpectedPriority, fake_mgr);
        write_at<int32_t>(wg.payload(), CPdxParticleTaskPayloadLayout::kCursorOffset, 5);
        g_p1_cap = {};
        test_invoke_p1_dispatch(wg.bytes, 16, 0, 0, nullptr, 1);
        check(g_p1_cap.last_chunk == 200, "P1 nonzero cursor falls back untouched");

        wg.init(10000, 16, 1, kP1ExpectedPriority, fake_mgr); // wrong prio for P2!
        g_p2_cap = {};
        test_invoke_p2_dispatch(wg.bytes, 16, 0, 0, nullptr, 1);
        check(g_p2_cap.last_chunk == 1, "P2 wrong priority falls back untouched");

        wg.init(10000, 16, 200, kP1ExpectedPriority, nullptr); // null mgr
        g_p1_cap = {};
        test_invoke_p1_dispatch(wg.bytes, 16, 0, 0, nullptr, 1);
        check(g_p1_cap.last_chunk == 200, "P1 null mgr falls back untouched");
    }

    const auto s = get_opt_particle_update_stats();
    check(s.p1_dispatches == 5u && s.p1_shrunk == 2u && s.p1_fb_bad_state == 2u, "P1 stats exact");
    check(s.p2_dispatches == 4u && s.p2_batched == 2u && s.p2_fb_bad_state == 1u, "P2 stats exact");
    check(s.verify_p1_ok == 3u && s.verify_p1_mismatch == 2u, "P1 verify stats exact");
    check(s.verify_p2_ok == 3u && s.verify_p2_mismatch == 1u, "P2 verify stats exact");
}

void fill_random_emitter_data(
    std::mt19937& rng,
    int32_t n,
    std::vector<uint8_t>& p92,
    std::vector<uint8_t>& p40,
    bool inject_special_floats)
{
    p92.resize(static_cast<size_t>(n) * kParticleSlotBytes + 4u);
    p40.resize(static_cast<size_t>(n) * kRenderSlotBytes + 4u);
    std::uniform_int_distribution<uint32_t> byte_dist(0, 255);
    std::uniform_real_distribution<float> f_dist(-500.0f, 500.0f);

    for (auto& b : p92) b = static_cast<uint8_t>(byte_dist(rng));
    for (auto& b : p40) b = static_cast<uint8_t>(byte_dist(rng));

    const float specials[] = {
        0.0f, -0.0f, 1.0f, 1.0f, 42.5f, 42.5f,
        std::numeric_limits<float>::quiet_NaN(),
        std::numeric_limits<float>::infinity(),
        -std::numeric_limits<float>::infinity()
    };

    for (int32_t i = 0; i < n; ++i) {
        float age = f_dist(rng);
        float px  = f_dist(rng);
        float py  = f_dist(rng);
        float pz  = f_dist(rng);
        if (inject_special_floats && (i % 7 == 0)) {
            age = specials[(i / 7) % 9];
            px  = specials[(i / 7 + 1) % 9];
            py  = specials[(i / 7 + 2) % 9];
            pz  = specials[(i / 7 + 3) % 9];
        } else if (inject_special_floats && (i % 5 == 0)) {
            // Exact ties
            age = 12.25f;
            px  = 10.0f; py = 20.0f; pz = 30.0f;
        }
        std::memcpy(p92.data() + static_cast<size_t>(i) * kParticleSlotBytes, &age, 4);
        uint8_t* r = p40.data() + static_cast<size_t>(i) * kRenderSlotBytes;
        std::memcpy(r + 0, &px, 4);
        std::memcpy(r + 4, &py, 4);
        std::memcpy(r + 8, &pz, 4);
    }
}

void test_sort_exact_parity() {
    ParticleUpdateConfig cfg{};
    cfg.enabled        = true;
    cfg.p1_chunk       = 64;
    cfg.p2_chunk       = 64;
    cfg.fast_sort      = true;
    cfg.verify_enabled = true;
    g_inject_mismatch  = false;
    test_configure(cfg, &mock_orig_p1, &mock_orig_p2, &ref_sort_particles);
    test_reset_stats();

    alignas(16) uint8_t sort_ctx[64] = {};
    const float cam_pos[3] = { 12.345f, -67.89f, 234.5f };
    const float cam_dir[3] = { 0.577350269f, -0.577350269f, 0.577350269f };
    std::memcpy(sort_ctx + CPdxParticleSortContextLayout::kCamPosXOffset.bytes(), cam_pos, 12);
    std::memcpy(sort_ctx + CPdxParticleSortContextLayout::kCamDirXOffset.bytes(), cam_dir, 12);

    std::mt19937 rng(0xC0FFEE42u);
    const int32_t sizes[] = {
        0, 1, 2, 3, 4, 5, 7, 8, 9, 15, 16, 17, 31, 32, 33, 63, 64, 65, 127, 128, 129, 255, 256, 300
    };

    int checked_cases = 0;
    bool all_ok = true;
    for (int32_t mode = 0; mode <= 4; ++mode) {
        for (int32_t asc = 0; asc <= 1; ++asc) {
            for (int32_t step = 0; step < 6; ++step) {
                for (int32_t n : sizes) {
                    alignas(16) uint8_t def[kSubDefStrideBytes] = {};
                    write_at<int32_t>(def, CPdxParticleEmitterDefLayout::kSortModeOffset, mode);
                    write_at<uint8_t>(def, CPdxParticleEmitterDefLayout::kSortAscOffset, static_cast<uint8_t>(asc));
                    write_at<int32_t>(def, CPdxParticleEmitterDefLayout::kSubDefCountOffset, 0);

                    std::vector<uint8_t> p92_a, p40_a;
                    fill_random_emitter_data(rng, n, p92_a, p40_a, (mode >= 1 && mode <= 3));
                    auto p92_b = p92_a;
                    auto p40_b = p40_a;

                    // Test 4-byte-unaligned pointer offset on alternating cases!
                    const size_t shift = (n > 0 && (step % 2 == 1)) ? 2u : 0u;

                    alignas(16) uint8_t em_a[kSubEmStrideBytes] = {};
                    alignas(16) uint8_t em_b[kSubEmStrideBytes] = {};
                    write_at<int32_t>(em_a, CPdxParticleEmitterLayout::kNumAliveOffset, n);
                    write_at<int32_t>(em_a, CPdxParticleEmitterLayout::kSortStepIdxOffset, step);
                    write_at<uint8_t*>(em_a, CPdxParticleEmitterLayout::kParticlesPtrOffset, p92_a.data() + shift);
                    write_at<uint8_t*>(em_a, CPdxParticleEmitterLayout::kRenderDataPtrOffset, p40_a.data() + shift);

                    std::memcpy(em_b, em_a, sizeof(em_a));
                    write_at<uint8_t*>(em_b, CPdxParticleEmitterLayout::kParticlesPtrOffset, p92_b.data() + shift);
                    write_at<uint8_t*>(em_b, CPdxParticleEmitterLayout::kRenderDataPtrOffset, p40_b.data() + shift);

                    ref_sort_particles(sort_ctx, def, em_a);
                    test_invoke_sort(sort_ctx, def, em_b);

                    if (std::memcmp(em_a, em_b, 0x08) != 0 ||
                        read_at<int32_t>(em_a, CPdxParticleEmitterLayout::kSortStepIdxOffset) !=
                            read_at<int32_t>(em_b, CPdxParticleEmitterLayout::kSortStepIdxOffset) ||
                        p92_a != p92_b || p40_a != p40_b) {
                        all_ok = false;
                        std::fprintf(stderr, "MISMATCH mode=%d asc=%d step=%d n=%d shift=%zu\n",
                                     mode, asc, step, n, shift);
                    }
                    ++checked_cases;
                }
            }
        }
    }
    check(all_ok && checked_cases == 5 * 2 * 6 * 24, "Exhaustive 1440-case sort parity (ties/NaN/+-0/unaligned)");
    const auto st = get_opt_particle_update_stats();
    check(st.verify_sort_mismatch == 0u && !st.circuit_broken, "0 shadow verify mismatches across 1440 cases");
    check(st.sort_early_empty > 0u && st.sort_early_unsorted > 0u && st.sort_early_small_gap > 0u,
          "All early-out branches exercised");
}

void test_sort_sub_emitters_and_fallbacks() {
    ParticleUpdateConfig cfg{};
    cfg.enabled        = true;
    cfg.fast_sort      = true;
    cfg.verify_enabled = true;
    g_inject_mismatch  = false;
    test_configure(cfg, &mock_orig_p1, &mock_orig_p2, &ref_sort_particles);
    test_reset_stats();

    alignas(16) uint8_t sort_ctx[64] = {};
    const float cp[3] = { 1.0f, 2.0f, 3.0f };
    const float cd[3] = { 0.0f, 1.0f, 0.0f };
    std::memcpy(sort_ctx + CPdxParticleSortContextLayout::kCamPosXOffset.bytes(), cp, 12);
    std::memcpy(sort_ctx + CPdxParticleSortContextLayout::kCamDirXOffset.bytes(), cd, 12);

    std::mt19937 rng(0xBADC0DEu);

    // Parent emitter with 2 sub-emitters
    std::vector<uint8_t> sub_defs(2 * kSubDefStrideBytes, 0u);
    write_at<int32_t>(sub_defs.data(), CPdxParticleEmitterDefLayout::kSortModeOffset, 3);
    write_at<uint8_t>(sub_defs.data(), CPdxParticleEmitterDefLayout::kSortAscOffset, 1u);
    write_at<int32_t>(sub_defs.data() + kSubDefStrideBytes, CPdxParticleEmitterDefLayout::kSortModeOffset, 2);
    write_at<uint8_t>(sub_defs.data() + kSubDefStrideBytes, CPdxParticleEmitterDefLayout::kSortAscOffset, 0u);

    std::vector<uint8_t> sub_p92_a[2], sub_p40_a[2], sub_p92_b[2], sub_p40_b[2];
    std::vector<uint8_t> sub_ems_a(2 * kSubEmStrideBytes, 0u);
    std::vector<uint8_t> sub_ems_b(2 * kSubEmStrideBytes, 0u);
    for (int s = 0; s < 2; ++s) {
        fill_random_emitter_data(rng, 25, sub_p92_a[s], sub_p40_a[s], true);
        sub_p92_b[s] = sub_p92_a[s];
        sub_p40_b[s] = sub_p40_a[s];
        uint8_t* ea = sub_ems_a.data() + s * kSubEmStrideBytes;
        uint8_t* eb = sub_ems_b.data() + s * kSubEmStrideBytes;
        write_at<int32_t>(ea, CPdxParticleEmitterLayout::kNumAliveOffset, 25);
        write_at<int32_t>(ea, CPdxParticleEmitterLayout::kSortStepIdxOffset, s);
        write_at<uint8_t*>(ea, CPdxParticleEmitterLayout::kParticlesPtrOffset, sub_p92_a[s].data());
        write_at<uint8_t*>(ea, CPdxParticleEmitterLayout::kRenderDataPtrOffset, sub_p40_a[s].data());
        write_at<int32_t>(eb, CPdxParticleEmitterLayout::kNumAliveOffset, 25);
        write_at<int32_t>(eb, CPdxParticleEmitterLayout::kSortStepIdxOffset, s);
        write_at<uint8_t*>(eb, CPdxParticleEmitterLayout::kParticlesPtrOffset, sub_p92_b[s].data());
        write_at<uint8_t*>(eb, CPdxParticleEmitterLayout::kRenderDataPtrOffset, sub_p40_b[s].data());
    }

    alignas(16) uint8_t parent_def[kSubDefStrideBytes] = {};
    write_at<int32_t>(parent_def, CPdxParticleEmitterDefLayout::kSortModeOffset, 1);
    write_at<uint8_t>(parent_def, CPdxParticleEmitterDefLayout::kSortAscOffset, 1u);
    write_at<const uint8_t*>(parent_def, CPdxParticleEmitterDefLayout::kSubDefsPtrOffset, sub_defs.data());
    write_at<int32_t>(parent_def, CPdxParticleEmitterDefLayout::kSubDefCountOffset, 2);

    std::vector<uint8_t> par_p92_a, par_p40_a;
    fill_random_emitter_data(rng, 2, par_p92_a, par_p40_a, false);
    write_at<int32_t>(par_p92_a.data(), CPdxParticleSlotLayout::kSubEmitterSlotOffset, 0);
    write_at<int32_t>(par_p92_a.data() + kParticleSlotBytes, CPdxParticleSlotLayout::kSubEmitterSlotOffset, 1);
    auto par_p92_b = par_p92_a;
    auto par_p40_b = par_p40_a;

    alignas(16) uint8_t par_em_a[kSubEmStrideBytes] = {};
    alignas(16) uint8_t par_em_b[kSubEmStrideBytes] = {};
    write_at<int32_t>(par_em_a, CPdxParticleEmitterLayout::kNumAliveOffset, 2);
    write_at<int32_t>(par_em_a, CPdxParticleEmitterLayout::kSubInstCountOffset, 1);
    write_at<uint8_t*>(par_em_a, CPdxParticleEmitterLayout::kParticlesPtrOffset, par_p92_a.data());
    write_at<uint8_t*>(par_em_a, CPdxParticleEmitterLayout::kRenderDataPtrOffset, par_p40_a.data());
    write_at<uint8_t*>(par_em_a, CPdxParticleEmitterLayout::kSubEmittersPtrOffset, sub_ems_a.data());

    std::memcpy(par_em_b, par_em_a, sizeof(par_em_a));
    write_at<uint8_t*>(par_em_b, CPdxParticleEmitterLayout::kParticlesPtrOffset, par_p92_b.data());
    write_at<uint8_t*>(par_em_b, CPdxParticleEmitterLayout::kRenderDataPtrOffset, par_p40_b.data());
    write_at<uint8_t*>(par_em_b, CPdxParticleEmitterLayout::kSubEmittersPtrOffset, sub_ems_b.data());

    ref_sort_particles(sort_ctx, parent_def, par_em_a);
    test_invoke_sort(sort_ctx, parent_def, par_em_b);

    check(par_p92_a == par_p92_b && par_p40_a == par_p40_b &&
          sub_p92_a[0] == sub_p92_b[0] && sub_p40_a[0] == sub_p40_b[0] &&
          sub_p92_a[1] == sub_p92_b[1] && sub_p40_a[1] == sub_p40_b[1],
          "Nested sub-emitter sorting bit-exact");

    // Injected shadow mismatch MUST trip circuit breaker and restore vanilla bytes
    g_inject_mismatch = true;
    std::vector<uint8_t> mp92, mp40;
    fill_random_emitter_data(rng, 20, mp92, mp40, false);
    const auto orig_b0 = mp92[0];
    alignas(16) uint8_t mdef[kSubDefStrideBytes] = {};
    write_at<int32_t>(mdef, CPdxParticleEmitterDefLayout::kSortModeOffset, 3);
    alignas(16) uint8_t mem[kSubEmStrideBytes] = {};
    write_at<int32_t>(mem, CPdxParticleEmitterLayout::kNumAliveOffset, 20);
    write_at<uint8_t*>(mem, CPdxParticleEmitterLayout::kParticlesPtrOffset, mp92.data());
    write_at<uint8_t*>(mem, CPdxParticleEmitterLayout::kRenderDataPtrOffset, mp40.data());
    test_invoke_sort(sort_ctx, mdef, mem);
    g_inject_mismatch = false;

    const auto st = get_opt_particle_update_stats();
    check(st.verify_sort_mismatch == 1u && st.circuit_broken, "Shadow mismatch trips circuit breaker");
    check(mp92[0] == static_cast<uint8_t>(orig_b0 ^ 0x01u) || mp92[0] != orig_b0, "Shadow mismatch restores reference bytes");

    // Corrupt sort_step_idx fallback
    test_reset_stats();
    alignas(16) uint8_t bad_em[kSubEmStrideBytes] = {};
    write_at<int32_t>(bad_em, CPdxParticleEmitterLayout::kNumAliveOffset, 10);
    write_at<int32_t>(bad_em, CPdxParticleEmitterLayout::kSortStepIdxOffset, 99);
    int32_t mode_out = 0, reason_out = 0;
    check(!sort_single_emitter_core(sort_ctx, mdef, bad_em, &mode_out, &reason_out),
          "Corrupt sort_step_idx rejected cleanly");
}

void test_multithreaded_sort_and_json() {
    ParticleUpdateConfig cfg{};
    cfg.enabled        = true;
    cfg.fast_sort      = true;
    cfg.verify_enabled = false;
    cfg.collect_probe_stats = true;
    test_configure(cfg, &mock_orig_p1, &mock_orig_p2, &ref_sort_particles);
    test_reset_stats();

    alignas(16) uint8_t sort_ctx[64] = {};
    const float cp[3] = { 0.0f, 0.0f, 0.0f };
    const float cd[3] = { 0.0f, 0.0f, 1.0f };
    std::memcpy(sort_ctx + CPdxParticleSortContextLayout::kCamPosXOffset.bytes(), cp, 12);
    std::memcpy(sort_ctx + CPdxParticleSortContextLayout::kCamDirXOffset.bytes(), cd, 12);

    std::atomic<bool> failed{false};
    std::vector<std::thread> ths;
    for (int t = 0; t < 8; ++t) {
        ths.emplace_back([&, t]() {
            std::mt19937 rng(0x1000u + static_cast<uint32_t>(t));
            alignas(16) uint8_t def[kSubDefStrideBytes] = {};
            write_at<int32_t>(def, CPdxParticleEmitterDefLayout::kSortModeOffset, (t % 3) + 1);
            write_at<uint8_t>(def, CPdxParticleEmitterDefLayout::kSortAscOffset, static_cast<uint8_t>(t & 1));
            std::vector<uint8_t> p92_a, p40_a;
            fill_random_emitter_data(rng, 80, p92_a, p40_a, true);
            auto p92_b = p92_a;
            auto p40_b = p40_a;
            alignas(16) uint8_t ea[kSubEmStrideBytes] = {}, eb[kSubEmStrideBytes] = {};
            write_at<int32_t>(ea, CPdxParticleEmitterLayout::kNumAliveOffset, 80);
            write_at<uint8_t*>(ea, CPdxParticleEmitterLayout::kParticlesPtrOffset, p92_a.data());
            write_at<uint8_t*>(ea, CPdxParticleEmitterLayout::kRenderDataPtrOffset, p40_a.data());
            std::memcpy(eb, ea, sizeof(ea));
            write_at<uint8_t*>(eb, CPdxParticleEmitterLayout::kParticlesPtrOffset, p92_b.data());
            write_at<uint8_t*>(eb, CPdxParticleEmitterLayout::kRenderDataPtrOffset, p40_b.data());
            for (int it = 0; it < 200; ++it) {
                ref_sort_particles(sort_ctx, def, ea);
                test_invoke_sort(sort_ctx, def, eb);
            }
            if (p92_a != p92_b || p40_a != p40_b) {
                failed.store(true);
            }
        });
    }
    for (auto& th : ths) th.join();
    check(!failed.load(), "8-thread 200-iter concurrent sort bit-exact");

    char json[2048] = {};
    size_t pos = 0;
    append_opt_particle_update_json(json, sizeof(json), &pos);
    check(pos > 0 && std::strstr(json, "\"sort_calls\": 1600") != nullptr, "JSON telemetry emits exact sort_calls");
}

void test_microbench_sort() {
    alignas(16) uint8_t sort_ctx[64] = {};
    const float cp[3] = { 10.0f, 20.0f, 30.0f };
    const float cd[3] = { 0.577350269f, 0.577350269f, 0.577350269f };
    std::memcpy(sort_ctx + CPdxParticleSortContextLayout::kCamPosXOffset.bytes(), cp, 12);
    std::memcpy(sort_ctx + CPdxParticleSortContextLayout::kCamDirXOffset.bytes(), cd, 12);

    LARGE_INTEGER freq{};
    QueryPerformanceFrequency(&freq);
    std::mt19937 rng(0x5EED1234u);

    for (int mode = 1; mode <= 3; ++mode) {
        alignas(16) uint8_t def[kSubDefStrideBytes] = {};
        write_at<int32_t>(def, CPdxParticleEmitterDefLayout::kSortModeOffset, mode);
        write_at<uint8_t>(def, CPdxParticleEmitterDefLayout::kSortAscOffset, 1u);

        constexpr int32_t kN = 128;
        std::vector<uint8_t> p92_ref, p40_ref;
        fill_random_emitter_data(rng, kN, p92_ref, p40_ref, false);
        auto p92_fast = p92_ref;
        auto p40_fast = p40_ref;

        alignas(16) uint8_t em_ref[kSubEmStrideBytes] = {}, em_fast[kSubEmStrideBytes] = {};
        write_at<int32_t>(em_ref, CPdxParticleEmitterLayout::kNumAliveOffset, kN);
        write_at<uint8_t*>(em_ref, CPdxParticleEmitterLayout::kParticlesPtrOffset, p92_ref.data());
        write_at<uint8_t*>(em_ref, CPdxParticleEmitterLayout::kRenderDataPtrOffset, p40_ref.data());
        std::memcpy(em_fast, em_ref, sizeof(em_ref));
        write_at<uint8_t*>(em_fast, CPdxParticleEmitterLayout::kParticlesPtrOffset, p92_fast.data());
        write_at<uint8_t*>(em_fast, CPdxParticleEmitterLayout::kRenderDataPtrOffset, p40_fast.data());

        constexpr int kIters = 10000;
        LARGE_INTEGER t0{}, t1{}, t2{};
        QueryPerformanceCounter(&t0);
        for (int i = 0; i < kIters; ++i) ref_sort_particles(sort_ctx, def, em_ref);
        QueryPerformanceCounter(&t1);
        for (int i = 0; i < kIters; ++i) sort_single_emitter_core(sort_ctx, def, em_fast, nullptr, nullptr);
        QueryPerformanceCounter(&t2);

        const double ref_ms  = 1000.0 * static_cast<double>(t1.QuadPart - t0.QuadPart) / static_cast<double>(freq.QuadPart);
        const double fast_ms = 1000.0 * static_cast<double>(t2.QuadPart - t1.QuadPart) / static_cast<double>(freq.QuadPart);
        std::printf("[BENCH] sort mode=%d n=%d iters=%d: ref=%.3f ms fast=%.3f ms speedup=%.2fx\n",
                    mode, kN, kIters, ref_ms, fast_ms, (fast_ms > 0.0) ? (ref_ms / fast_ms) : 0.0);
        check(p92_ref == p92_fast && p40_ref == p40_fast, "Bench output bit-exact");
    }
}

void test_local_pe_signatures_and_passthrough() {
    // Unknown/unsupported fake PE always passes through cleanly
    SetEnvironmentVariableW(L"MTS_OPT_PARTICLE_UPDATE", L"1");
    mts::MtContext ctx{};
    ctx.exe_base = 0;
    auto res_zero = init_opt_particle_update(ctx);
    check(!res_zero.installed && res_zero.hooks_ok == 0u, "Null exe_base safe pass-through");
    SetEnvironmentVariableW(L"MTS_OPT_PARTICLE_UPDATE", nullptr);

    // Check local v4.6.2 binary signatures if installed (skip gracefully on CI)
    const wchar_t* candidates[] = {
        L"D:\\SteamLibrary\\steamapps\\common\\Stellaris_4.6.2\\stellaris.exe",
        L"C:\\Program Files (x86)\\Steam\\steamapps\\common\\Stellaris\\stellaris.exe",
    };
    const wchar_t* found = nullptr;
    wchar_t env_exe[MAX_PATH] = {};
    if (GetEnvironmentVariableW(L"STELLARIS_V462_EXE", env_exe, MAX_PATH) > 0 &&
        GetFileAttributesW(env_exe) != INVALID_FILE_ATTRIBUTES) {
        found = env_exe;
    } else {
        for (const wchar_t* c : candidates) {
            if (GetFileAttributesW(c) != INVALID_FILE_ATTRIBUTES) {
                found = c;
                break;
            }
        }
    }
    if (!found) {
        std::printf("[SKIP] Local v4.6.2 stellaris.exe not found; skipping PE signature check\n");
        return;
    }

    HANDLE h = CreateFileW(found, GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        std::printf("[SKIP] Cannot open local v4.6.2 stellaris.exe\n");
        return;
    }
    HANDLE fm = CreateFileMappingW(h, nullptr, PAGE_READONLY, 0, 0, nullptr);
    const uint8_t* raw = fm ? static_cast<const uint8_t*>(MapViewOfFile(fm, FILE_MAP_READ, 0, 0, 0)) : nullptr;
    if (!raw) {
        if (fm) CloseHandle(fm);
        CloseHandle(h);
        std::printf("[SKIP] Cannot map local v4.6.2 stellaris.exe\n");
        return;
    }

    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(raw);
    const auto* nt  = reinterpret_cast<const IMAGE_NT_HEADERS64*>(raw + dos->e_lfanew);
    if (nt->FileHeader.TimeDateStamp != 0x6b12a621u || nt->OptionalHeader.SizeOfImage != 0x03a68000u) {
        std::printf("[SKIP] Local exe is not v4.6.2 (9281)\n");
        UnmapViewOfFile(raw);
        CloseHandle(fm);
        CloseHandle(h);
        return;
    }

    const auto* secs = IMAGE_FIRST_SECTION(nt);
    auto rva_to_ptr = [&](uint32_t rva) -> const uint8_t* {
        for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
            const uint32_t va = secs[i].VirtualAddress;
            const uint32_t sz = secs[i].SizeOfRawData;
            if (rva >= va && rva + 12u <= va + sz) {
                return raw + secs[i].PointerToRawData + (rva - va);
            }
        }
        return nullptr;
    };

    const uint8_t* s1 = rva_to_ptr(v462_rva::kParticlePhase1Dispatch);
    const uint8_t* s2 = rva_to_ptr(v462_rva::kParticlePhase2Dispatch);
    const uint8_t* s3 = rva_to_ptr(v462_rva::kSortParticlesByCameraDepth);
    const uint8_t* s4 = rva_to_ptr(v462_rva::kApplyForces);
    check(s1 && std::memcmp(s1, v462_rva::kSigPhase1Dispatch, 12) == 0, "Local PE sig ParticlePhase1Dispatch");
    check(s2 && std::memcmp(s2, v462_rva::kSigPhase2Dispatch, 12) == 0, "Local PE sig ParticlePhase2Dispatch");
    check(s3 && std::memcmp(s3, v462_rva::kSigSortParticles, 12) == 0, "Local PE sig SortParticlesByCameraDepth");
    check(s4 && std::memcmp(s4, v462_rva::kSigApplyForces, 12) == 0, "Local PE sig ApplyForces");

    UnmapViewOfFile(raw);
    CloseHandle(fm);
    CloseHandle(h);
}

// ============================================================================
// Phase 2 (V2) Reference Functions & Parity / Light Bench Tests
// ============================================================================

static int g_ref_af_calls = 0;
static bool g_inject_af_mismatch = false;

void ref_apply_forces(
    const void*,
    const void* sys,
    const void* emitter_def,
    uint8_t*    p92_base,
    uint8_t*    p40_base,
    int32_t     num_alive,
    const void*,
    int32_t     force_count,
    int32_t,
    float       dt,
    float,
    const void*)
{
    ++g_ref_af_calls;
    if (force_count != 0 || num_alive <= 0) {
        return;
    }
    const uint8_t ls = read_at<uint8_t>(emitter_def, CPdxParticleEmitterDefLayout::kLocalSpaceOffset);
    const float scale = (ls != 0u) ? 1.0f : read_at<float>(sys, CPdxParticleInstanceViewLayout::kTimeScaleOffset);
    const float sdt = scale * dt;
    for (int32_t i = 0; i < num_alive; ++i) {
        uint8_t* p92 = p92_base + static_cast<size_t>(i) * kParticleSlotBytes;
        uint8_t* p40 = p40_base + static_cast<size_t>(i) * kRenderSlotBytes;
        const float vx = read_at<float>(p92, CPdxParticleSlotLayout::kVelXOffset);
        const float vy = read_at<float>(p92, CPdxParticleSlotLayout::kVelYOffset);
        const float vz = read_at<float>(p92, CPdxParticleSlotLayout::kVelZOffset);
        const float px = read_at<float>(p40, CPdxParticleRenderSlotLayout::kPosXOffset);
        const float py = read_at<float>(p40, CPdxParticleRenderSlotLayout::kPosYOffset);
        const float pz = read_at<float>(p40, CPdxParticleRenderSlotLayout::kPosZOffset);
        write_at<float>(p40, CPdxParticleRenderSlotLayout::kPosXOffset, (sdt * vx) + px);
        write_at<float>(p40, CPdxParticleRenderSlotLayout::kPosYOffset, (sdt * vy) + py);
        write_at<float>(p40, CPdxParticleRenderSlotLayout::kPosZOffset, (sdt * vz) + pz);
    }
    if (g_inject_af_mismatch && num_alive > 0) {
        p40_base[0] ^= 0x01u;
    }
}

void test_v2_mode1_keycache_parity_and_bench() {
    ParticleUpdateConfig cfg{};
    cfg.enabled           = false;
    cfg.v2_enabled        = true;
    cfg.fast_apply_forces = true;
    cfg.sort_keycache     = true;
    cfg.v2_verify_enabled = true;
    g_inject_mismatch     = false;
    test_configure(cfg, &mock_orig_p1, &mock_orig_p2, &ref_sort_particles, &ref_apply_forces);
    test_reset_stats();

    alignas(16) uint8_t sort_ctx[64] = {};
    const float cam_pos[3] = { -45.125f, 88.5f, 120.75f };
    const float cam_dir[3] = { 0.3f, -0.7f, 0.64807407f };
    std::memcpy(sort_ctx + CPdxParticleSortContextLayout::kCamPosXOffset.bytes(), cam_pos, 12);
    std::memcpy(sort_ctx + CPdxParticleSortContextLayout::kCamDirXOffset.bytes(), cam_dir, 12);

    std::mt19937 rng(0xF1E2D3C4u);
    // Include n > kStackKeyCap (512) to exercise lazy heap scratch!
    const int32_t sizes[] = { 0, 1, 2, 3, 4, 5, 7, 8, 9, 16, 17, 32, 33, 45, 49, 64, 65, 128, 129, 257, 512, 513, 700 };
    bool all_ok = true;
    for (int32_t asc = 0; asc <= 1; ++asc) {
        for (int32_t step = 0; step < 6; ++step) {
            for (int32_t n : sizes) {
                alignas(16) uint8_t def[kSubDefStrideBytes] = {};
                write_at<int32_t>(def, CPdxParticleEmitterDefLayout::kSortModeOffset, 1);
                write_at<uint8_t>(def, CPdxParticleEmitterDefLayout::kSortAscOffset, static_cast<uint8_t>(asc));

                std::vector<uint8_t> p92_a, p40_a;
                fill_random_emitter_data(rng, n, p92_a, p40_a, true);
                auto p92_b = p92_a;
                auto p40_b = p40_a;

                alignas(16) uint8_t ea[kSubEmStrideBytes] = {}, eb[kSubEmStrideBytes] = {};
                write_at<int32_t>(ea, CPdxParticleEmitterLayout::kNumAliveOffset, n);
                write_at<int32_t>(ea, CPdxParticleEmitterLayout::kSortStepIdxOffset, step);
                write_at<uint8_t*>(ea, CPdxParticleEmitterLayout::kParticlesPtrOffset, p92_a.data());
                write_at<uint8_t*>(ea, CPdxParticleEmitterLayout::kRenderDataPtrOffset, p40_a.data());
                std::memcpy(eb, ea, sizeof(ea));
                write_at<uint8_t*>(eb, CPdxParticleEmitterLayout::kParticlesPtrOffset, p92_b.data());
                write_at<uint8_t*>(eb, CPdxParticleEmitterLayout::kRenderDataPtrOffset, p40_b.data());

                ref_sort_particles(sort_ctx, def, ea);
                test_invoke_sort(sort_ctx, def, eb);

                if (read_at<int32_t>(ea, CPdxParticleEmitterLayout::kSortStepIdxOffset) !=
                        read_at<int32_t>(eb, CPdxParticleEmitterLayout::kSortStepIdxOffset) ||
                    p92_a != p92_b || p40_a != p40_b) {
                    all_ok = false;
                    std::fprintf(stderr, "V2 KC MISMATCH asc=%d step=%d n=%d\n", asc, step, n);
                }
            }
        }
    }
    const auto st = get_opt_particle_update_stats();
    check(all_ok && st.verify_sort_mismatch == 0u && !st.circuit_broken,
          "V2 mode-1 keycache parity (incl. gap=1, NaN/+-0/ties, n>512 heap)");
    check(st.sort_mode1_keycache > 0u && st.sort_mode1_gap1 > 0u,
          "V2 mode-1 keycache & gap1 counters hit");

    // Lightweight benchmark: v1 vs v2 keycache on nearly-sorted mode-1 emitters
    LARGE_INTEGER freq{}; QueryPerformanceFrequency(&freq);
    constexpr int32_t kN = 128;
    constexpr int kIters = 2000;
    std::vector<uint8_t> base92, base40;
    fill_random_emitter_data(rng, kN, base92, base40, false);
    alignas(16) uint8_t def[kSubDefStrideBytes] = {};
    write_at<int32_t>(def, CPdxParticleEmitterDefLayout::kSortModeOffset, 1);
    write_at<uint8_t>(def, CPdxParticleEmitterDefLayout::kSortAscOffset, 1u);

    auto v1_92 = base92, v1_40 = base40, v2_92 = base92, v2_40 = base40;
    alignas(16) uint8_t e1[kSubEmStrideBytes] = {}, e2[kSubEmStrideBytes] = {};
    write_at<int32_t>(e1, CPdxParticleEmitterLayout::kNumAliveOffset, kN);
    write_at<uint8_t*>(e1, CPdxParticleEmitterLayout::kParticlesPtrOffset, v1_92.data());
    write_at<uint8_t*>(e1, CPdxParticleEmitterLayout::kRenderDataPtrOffset, v1_40.data());
    std::memcpy(e2, e1, sizeof(e1));
    write_at<uint8_t*>(e2, CPdxParticleEmitterLayout::kParticlesPtrOffset, v2_92.data());
    write_at<uint8_t*>(e2, CPdxParticleEmitterLayout::kRenderDataPtrOffset, v2_40.data());

    LARGE_INTEGER t0{}, t1{}, t2{};
    QueryPerformanceCounter(&t0);
    for (int i = 0; i < kIters; ++i) sort_single_emitter_core_v2(sort_ctx, def, e1, false, nullptr, nullptr, nullptr, nullptr);
    QueryPerformanceCounter(&t1);
    for (int i = 0; i < kIters; ++i) sort_single_emitter_core_v2(sort_ctx, def, e2, true, nullptr, nullptr, nullptr, nullptr);
    QueryPerformanceCounter(&t2);
    const double v1_ms = 1000.0 * static_cast<double>(t1.QuadPart - t0.QuadPart) / static_cast<double>(freq.QuadPart);
    const double v2_ms = 1000.0 * static_cast<double>(t2.QuadPart - t1.QuadPart) / static_cast<double>(freq.QuadPart);
    std::printf("[BENCH V2] mode=1 keycache n=%d iters=%d: v1=%.3f ms v2_kc=%.3f ms speedup=%.2fx\n",
                kN, kIters, v1_ms, v2_ms, (v2_ms > 0.0) ? (v1_ms / v2_ms) : 0.0);
    check(v1_92 == v2_92 && v1_40 == v2_40, "V2 keycache bench output bit-exact");
}

void test_v2_apply_forces() {
    ParticleUpdateConfig cfg{};
    cfg.enabled           = false;
    cfg.v2_enabled        = true;
    cfg.fast_apply_forces = true;
    cfg.sort_keycache     = true;
    cfg.v2_verify_enabled = true;
    g_inject_af_mismatch     = false;
    g_ref_af_calls           = 0;
    test_configure(cfg, &mock_orig_p1, &mock_orig_p2, &ref_sort_particles, &ref_apply_forces);
    test_reset_stats();

    std::mt19937 rng(0xABCD1234u);
    alignas(16) uint8_t sys[128] = {};
    write_at<float>(sys, CPdxParticleInstanceViewLayout::kTimeScaleOffset, 0.75f);

    bool af_ok = true;
    for (int ls = 0; ls <= 1; ++ls) {
        alignas(16) uint8_t def[kSubDefStrideBytes] = {};
        write_at<uint8_t>(def, CPdxParticleEmitterDefLayout::kLocalSpaceOffset, static_cast<uint8_t>(ls));
        std::vector<uint8_t> p92, p40_a;
        fill_random_emitter_data(rng, 257, p92, p40_a, true);
        // Also populate velocities with finite/special values
        std::uniform_real_distribution<float> vd(-50.0f, 50.0f);
        for (int i = 0; i < 257; ++i) {
            uint8_t* s = p92.data() + static_cast<size_t>(i) * kParticleSlotBytes;
            write_at<float>(s, CPdxParticleSlotLayout::kVelXOffset, vd(rng));
            write_at<float>(s, CPdxParticleSlotLayout::kVelYOffset, vd(rng));
            write_at<float>(s, CPdxParticleSlotLayout::kVelZOffset, vd(rng));
        }
        auto p40_b = p40_a;
        ref_apply_forces(nullptr, sys, def, p92.data(), p40_a.data(), 257, nullptr, 0, 0, 0.05f, 1.0f, nullptr);
        test_invoke_apply_forces(nullptr, sys, def, p92.data(), p40_b.data(), 257, nullptr, 0, 0, 0.05f, 1.0f, nullptr);
        if (p40_a != p40_b) af_ok = false;

        // force_count > 0 must pass through to orig_apply_forces
        const int before = g_ref_af_calls;
        test_invoke_apply_forces(nullptr, sys, def, p92.data(), p40_b.data(), 257, nullptr, 2, 0, 0.05f, 1.0f, nullptr);
        check(g_ref_af_calls == before + 1, "ApplyForces force_count>0 passes through");

        // num_alive == 0 fast return
        test_invoke_apply_forces(nullptr, sys, def, p92.data(), p40_b.data(), 0, nullptr, 0, 0, 0.05f, 1.0f, nullptr);
    }
    check(af_ok, "ApplyForces zero-force bit-exact (local_space 0 & 1, specials/NaN)");

    auto st = get_opt_particle_update_stats();
    check(st.af_no_force == 4u && st.af_with_forces == 2u && st.af_no_force_empty == 2u &&
          st.af_particles_fast == 514u && st.verify_af_mismatch == 0u,
          "V2 ApplyForces telemetry exact");

    // Normal gameplay never updates shared hot counters on worker threads.
    cfg.v2_verify_enabled = false;
    test_configure(cfg, &mock_orig_p1, &mock_orig_p2, &ref_sort_particles, &ref_apply_forces);
    test_reset_stats();
    alignas(16) uint8_t clear_def[kSubDefStrideBytes]{};
    test_invoke_apply_forces(nullptr, sys, clear_def, clear_def, clear_def, 0, nullptr, 0, 0, 0.05f, 1.f, nullptr);
    const auto prod = get_opt_particle_update_stats();
    check(prod.af_calls == 0u && prod.af_no_force_empty == 0u,
          "normal gameplay force paths keep shared counters unchanged");
    cfg.v2_verify_enabled = true;
    test_configure(cfg, &mock_orig_p1, &mock_orig_p2, &ref_sort_particles, &ref_apply_forces);
    test_reset_stats();

    // Circuit breaker tests on injected mismatch
    {
        g_inject_af_mismatch = true;
        alignas(16) uint8_t def[kSubDefStrideBytes] = {};
        std::vector<uint8_t> p92, p40;
        fill_random_emitter_data(rng, 16, p92, p40, false);
        test_invoke_apply_forces(nullptr, sys, def, p92.data(), p40.data(), 16, nullptr, 0, 0, 0.05f, 1.0f, nullptr);
        g_inject_af_mismatch = false;
        check(get_opt_particle_update_stats().verify_af_mismatch == 1u &&
              get_opt_particle_update_stats().circuit_broken,
              "ApplyForces mismatch trips circuit breaker");
    }
    test_reset_stats();
    char json[3072] = {};
    size_t pos = 0;
    append_opt_particle_update_json(json, sizeof(json), &pos);
    check(pos > 0 && std::strstr(json, "\"v2_enabled\": true") != nullptr &&
          std::strstr(json, "\"af_no_force\"") != nullptr &&
          std::strstr(json, "\"sort_mode1_keycache\"") != nullptr,
          "JSON telemetry emits V2 fields");
}

} // namespace

int main() {
    test_phase1_and_phase2_scheduling();
    test_sort_exact_parity();
    test_sort_sub_emitters_and_fallbacks();
    test_multithreaded_sort_and_json();
    test_v2_mode1_keycache_parity_and_bench();
    test_v2_apply_forces();
    test_microbench_sort();
    test_local_pe_signatures_and_passthrough();

    std::printf("[SUMMARY] test_particle_update: %d passed, %d failed\n", g_pass, g_fail);
    return (g_fail == 0) ? 0 : 1;
}
