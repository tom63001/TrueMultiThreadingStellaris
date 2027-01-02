#pragma once

// ============================================================================
// Render Pipeline V2 — Lightweight QPC Stage Timer & Sim||Render Overlap Log
// Path: mt/src/render_v2/schema/rv2_telemetry.h
//
// INVARIANTS:
//   - Aligned 1:1 with EVIDENCE.zh-CN.md `stage_timing.csv` & `frames.csv`
//     and RUN/base/stage_timing.csv baseline denominators.
//   - Zero heap allocations and zero disk I/O during scoring windows.
//   - Exact QPC interval intersection helper for proving TR_0_MAIN || TR_RENDER
//     concurrency on a single monotonic clock.
// ============================================================================

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif

#include <windows.h>
#include <atomic>
#include <cstdint>
#include <cstdio>

namespace mts::rv2 {

inline int64_t rv2_qpc_now() noexcept {
    LARGE_INTEGER li{};
    ::QueryPerformanceCounter(&li);
    return static_cast<int64_t>(li.QuadPart);
}

inline int64_t rv2_qpc_freq() noexcept {
    static const int64_t freq = []() noexcept -> int64_t {
        LARGE_INTEGER li{};
        ::QueryPerformanceFrequency(&li);
        return (li.QuadPart > 0) ? static_cast<int64_t>(li.QuadPart) : 10000000LL;
    }();
    return freq;
}

inline double rv2_qpc_to_ms(int64_t ticks, int64_t freq = rv2_qpc_freq()) noexcept {
    return (freq > 0) ? (static_cast<double>(ticks) * 1000.0 / static_cast<double>(freq)) : 0.0;
}

// Exact closed-interval overlap [a0, a1] ∩ [b0, b1] in QPC ticks (>= 0)
inline constexpr int64_t rv2_overlap_qpc(int64_t a0, int64_t a1, int64_t b0, int64_t b1) noexcept {
    if (a1 <= a0 || b1 <= b0) return 0;
    const int64_t lo = (a0 > b0) ? a0 : b0;
    const int64_t hi = (a1 < b1) ? a1 : b1;
    return (hi > lo) ? (hi - lo) : 0;
}

// Per-frame record aligned with EVIDENCE.zh-CN.md `frames.csv` & `stage_timing.csv`
struct Rv2FrameTelemetry {
    uint64_t scene_gen      = 0u;
    uint64_t frame_id       = 0u;
    uint64_t snapshot_seq   = 0u;
    int32_t  date_ticks     = 0;
    int32_t  subtick        = 0;
    uint8_t  is_midtick     = 0u;
    uint8_t  submitted      = 0u;
    uint8_t  displayed      = 0u;
    uint8_t  unique_content = 1u;
    uint32_t gpu_disjoint   = 0u;

    // Shared-clock QPC endpoints (for frames.csv & TIMING independent overlap recomputation)
    int64_t sim_begin_qpc    = 0;
    int64_t sim_end_qpc      = 0;
    int64_t publish_qpc      = 0;
    int64_t worker_begin_qpc = 0;
    int64_t worker_end_qpc   = 0;
    int64_t submit_begin_qpc = 0;
    int64_t submit_end_qpc   = 0;
    int64_t display_qpc      = 0;
    int64_t qpc_frequency    = 10000000;

    // Per-stage QPC durations matching RUN/base/stage_timing.csv columns
    int64_t sim_slice_qpc          = 0;
    int64_t ship_gfx_qpc           = 0;
    int64_t quadtree_qpc           = 0;
    int64_t particle_cpu_qpc       = 0;
    int64_t opaque_submit_qpc      = 0;
    int64_t fx_trail_submit_qpc    = 0;
    int64_t gui_post_qpc           = 0;
    int64_t render_worker_qpc      = 0;
    int64_t sim_render_overlap_qpc = 0;

    float    gpu_ms         = 0.0f;
    float    interval_ms    = 0.0f;

    // Work-elimination counters (proving old CPU work was actually removed)
    uint32_t total_nodes    = 0u;
    uint32_t visible_nodes  = 0u;
    uint32_t bucket_draws   = 0u;
    uint32_t fallback_draws = 0u;
    uint32_t live_particles = 0u;
    uint32_t spawn_events   = 0u;

    void finalize_overlap() noexcept {
        render_worker_qpc = (worker_end_qpc > worker_begin_qpc) ? (worker_end_qpc - worker_begin_qpc) : 0;
        sim_render_overlap_qpc = rv2_overlap_qpc(sim_begin_qpc, sim_end_qpc, worker_begin_qpc, worker_end_qpc);
    }
};

// Scoped QPC stage accumulator (no-op overhead when active==false)
struct Rv2ScopedStageTimer {
    int64_t* target_qpc = nullptr;
    int64_t  start_qpc  = 0;

    explicit Rv2ScopedStageTimer(int64_t* dst, bool enabled = true) noexcept
        : target_qpc(enabled ? dst : nullptr), start_qpc(enabled ? rv2_qpc_now() : 0) {}

    ~Rv2ScopedStageTimer() noexcept {
        if (target_qpc) {
            const int64_t dt = rv2_qpc_now() - start_qpc;
            if (dt > 0) *target_qpc += dt;
        }
    }

    Rv2ScopedStageTimer(const Rv2ScopedStageTimer&) = delete;
    Rv2ScopedStageTimer& operator=(const Rv2ScopedStageTimer&) = delete;
};

// Optional raw QPC trace for diagnosing which work actually overlapped.
// The frame table selects one slice per submission. Keep the unpaired
// sources too, including superseded worker batches. Each lane has one
// writer and never reuses published storage, including during shutdown.
enum class Rv2SliceKind : uint8_t { AdvanceTick, Subsystems, Render };

template<size_t Capacity = 16384u>
struct Rv2SliceTrace {
    struct Span {
        int64_t begin, end;
        DWORD tid;
        Rv2SliceKind kind;
    };
    static constexpr size_t kCacheLine = 64u;
    struct alignas(kCacheLine) Lane {
        Span spans[Capacity]{};
        std::atomic<size_t> count{};
        // Keep the two single-writer lanes on separate cache lines. Make the
        // tail explicit so /W4 /WX needs no exception for implicit padding.
        uint8_t reserved[kCacheLine - (sizeof(spans) + sizeof(count)) % kCacheLine]{};

        void append(Rv2SliceKind kind, int64_t begin, int64_t end) noexcept {
            if (begin <= 0 || end <= begin) return;
            const size_t i = count.load(std::memory_order_relaxed);
            if (i < Capacity) spans[i] = { begin, end, ::GetCurrentThreadId(), kind };
            if (i <= Capacity) count.store(i + 1, std::memory_order_release);
        }
    };
    Lane main, worker;

    bool write_csv(const char* path) const noexcept {
        if (!path || !*path) return false;
        FILE* fp = nullptr;
        if (::fopen_s(&fp, path, "wbx") != 0 || !fp) return false;
        bool ok = std::fprintf(fp, "kind,tid,begin_qpc,end_qpc,qpc_frequency,truncated\n") > 0;
        const long long hz = rv2_qpc_freq();
        auto emit = [&](const Lane& lane) {
            const auto n = lane.count.load(std::memory_order_acquire);
            for (size_t i = 0; i < n && i < Capacity; ++i) {
                const Span& s = lane.spans[i];
                const char* kind = s.kind == Rv2SliceKind::Render ? "render" :
                    (s.kind == Rv2SliceKind::AdvanceTick ? "tick" : "subsystems");
                if (std::fprintf(fp, "%s,%lu,%lld,%lld,%lld,%d\n", kind, s.tid,
                                 s.begin, s.end, hz, int(n > Capacity)) <= 0) ok = false;
            }
            if (n > Capacity) ok = false;
        };
        emit(main);
        emit(worker);
        return std::fclose(fp) == 0 && ok;
    }
};

// Fixed-capacity lock-free telemetry ring (zero runtime heap/disk activity)
template <size_t Capacity = 4096u>
class Rv2TelemetryRing {
    static_assert(Capacity >= 64u, "Rv2TelemetryRing capacity must be >= 64");

    std::atomic<uint64_t> write_count_{0u};
    Rv2FrameTelemetry     records_[Capacity]{};

public:
    void reset() noexcept {
        write_count_.store(0u, std::memory_order_release);
    }

    void record(const Rv2FrameTelemetry& rec) noexcept {
        const uint64_t idx = write_count_.fetch_add(1u, std::memory_order_relaxed);
        records_[idx % Capacity] = rec;
    }

    [[nodiscard]] uint64_t total_recorded() const noexcept {
        return write_count_.load(std::memory_order_acquire);
    }

    [[nodiscard]] size_t retained_count() const noexcept {
        const uint64_t tot = total_recorded();
        return (tot < Capacity) ? static_cast<size_t>(tot) : Capacity;
    }

    [[nodiscard]] const Rv2FrameTelemetry& at_chronological(size_t i) const noexcept {
        const uint64_t tot = total_recorded();
        const uint64_t start = (tot > Capacity) ? (tot - Capacity) : 0u;
        return records_[(start + i) % Capacity];
    }

    // Flush retained records to EVIDENCE.zh-CN.md `frames.csv` schema (call only at shutdown/exit)
    bool write_frames_csv(const char* path, const char* run_id) const noexcept {
        if (!path || !run_id) return false;
        FILE* fp = nullptr;
        if (::fopen_s(&fp, path, "wb") != 0 || !fp) return false;
        std::fprintf(
            fp,
            "run,scene_gen,frame,snapshot,tick,is_midtick,submitted,displayed,unique_content,"
            "sim_begin_qpc,sim_end_qpc,publish_qpc,worker_begin_qpc,worker_end_qpc,"
            "submit_begin_qpc,submit_end_qpc,display_qpc,qpc_frequency,gpu_disjoint,gpu_ms,interval_ms\n");
        const size_t n = retained_count();
        for (size_t i = 0u; i < n; ++i) {
            const auto& r = at_chronological(i);
            std::fprintf(
                fp,
                "%s,%llu,%llu,%llu,%d,%u,%u,%u,%u,%lld,%lld,%lld,%lld,%lld,%lld,%lld,%lld,%lld,%u,%.4f,%.4f\n",
                run_id,
                static_cast<unsigned long long>(r.scene_gen),
                static_cast<unsigned long long>(r.frame_id),
                static_cast<unsigned long long>(r.snapshot_seq),
                r.date_ticks * 10 + r.subtick,
                static_cast<unsigned>(r.is_midtick),
                static_cast<unsigned>(r.submitted),
                static_cast<unsigned>(r.displayed),
                static_cast<unsigned>(r.unique_content),
                static_cast<long long>(r.sim_begin_qpc),
                static_cast<long long>(r.sim_end_qpc),
                static_cast<long long>(r.publish_qpc),
                static_cast<long long>(r.worker_begin_qpc),
                static_cast<long long>(r.worker_end_qpc),
                static_cast<long long>(r.submit_begin_qpc),
                static_cast<long long>(r.submit_end_qpc),
                static_cast<long long>(r.display_qpc),
                static_cast<long long>(r.qpc_frequency),
                static_cast<unsigned>(r.gpu_disjoint),
                static_cast<double>(r.gpu_ms),
                static_cast<double>(r.interval_ms));
        }
        std::fclose(fp);
        return true;
    }
};

} // namespace mts::rv2
