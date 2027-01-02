// Included in the particle stream translation unit, after the native batch
// and reuse state. Only the renderer thread owns the queue, segment and COM
// state. The emitter P40 ranges are frozen from CPdxParticleMgr::Update's
// final worker join to the next update. Consume them within this render pass.
namespace gather {

std::atomic<ParticleGatherDispatch> run{nullptr};
struct Span {
    const uint8_t* src;
    uint8_t* dst;
    uint32_t count;
    uint8_t stamp;
    uint32_t next;
};
struct Bucket {
    uint8_t* ptr;
    uint32_t size, first, last;
};
struct Queue {
    static constexpr unsigned kBuckets = 256;
    static constexpr unsigned kSpans = 196608;
    Bucket buckets[kBuckets]{};
    std::vector<Span> spans;
    ParticleGatherDispatch dispatch = nullptr;
    unsigned staged = 0;
    bool shadow = false;
    bool broken = false;
    uint32_t uploaded = 0;
    bool complete_quads = false;
    std::vector<uint8_t> expected, candidate;
    uint32_t shadow_end = 0;
    uint64_t calls = 0, jobs = 0, bytes = 0, verified = 0, mismatches = 0, stops = 0;
};
static Queue queue;

static void pack(void* raw, int32_t first, int32_t end) noexcept {
    const auto* spans = static_cast<const Span*>(raw);
    for (int32_t i = first; i < end; ++i) {
        const auto& e = spans[i];
        if (i + 3 < end) _mm_prefetch(reinterpret_cast<const char*>(spans[i + 3].src), _MM_HINT_T0);
        sse2_copy_and_stamp_wm(e.dst, e.src, e.count, 40u, e.stamp);
    }
    _mm_sfence();
}

// Called before unmap, buffer replacement, nested calls and every escape to
// native. Uncommitted spans still point at their original staging bucket.
inline void end(bool success = false) noexcept {
    auto& q = queue;
    if (!q.dispatch) return;
    if (GetCurrentThreadId() != g_state.main_tid.load(std::memory_order_relaxed)) return;
    auto dispatch = q.dispatch;
    q.dispatch = nullptr;
    if (!success || q.staged) ++q.stops;
    if (!q.spans.empty()) {
        ++q.calls;
        q.jobs += q.spans.size();
        const int32_t count = static_cast<int32_t>(q.spans.size());
        if (count < 512 || !dispatch(count, &pack, q.spans.data())) pack(q.spans.data(), 0, count);
        if (q.shadow && q.shadow_end) {
            ++q.verified;
            if (std::memcmp(q.candidate.data(), q.expected.data(), q.shadow_end) != 0) {
                q.broken = true;
                ++q.mismatches;
            }
        }
    }
    q.complete_quads = success && !q.broken && q.staged == 0u && !q.spans.empty() &&
        q.uploaded != 0u && q.uploaded == g_state.write_cursor;
    q.spans.clear();
    q.staged = 0;
    q.shadow_end = 0;
    std::memset(q.buckets, 0, sizeof(q.buckets));
}

inline void begin() noexcept {
    auto& q = queue;
    q.complete_quads = false;
    q.uploaded = 0u;
    const auto cb = run.load(std::memory_order_acquire);
    if (!cb || q.broken || !reuse::state.recording || reuse::state.rejected ||
        !g_state.fast_append_enabled || !g_state.fast_prep_enabled || g_state.is_mapped ||
        g_state.verify_enabled || g_state.seg_verify_enabled || g_state.render_depth != 1 ||
        g_state.ring_capacity_bytes == 0 || g_state.main_tid.load(std::memory_order_relaxed) != GetCurrentThreadId()) return;
    q.shadow = reuse::state.verify;
    try {
        q.spans.reserve(Queue::kSpans);
        if (q.shadow) {
            q.expected.resize(g_state.ring_capacity_bytes);
            q.candidate.resize(g_state.ring_capacity_bytes);
        }
    } catch (...) { return; }
    q.dispatch = cb;
}

inline bool defer(uint32_t slot, uint32_t off, uint8_t* dst, const uint8_t* src, uint32_t n, uint32_t stride, uint8_t stamp) noexcept {
    auto& q = queue;
    if (!q.dispatch) return false;
    if (slot >= Queue::kBuckets || stride != 40u || q.spans.size() >= Queue::kSpans ||
        !reuse::state.recording || reuse::state.rejected) {
        end();
        return false;
    }
    auto& b = q.buckets[slot];
    if (b.size != off || (off && dst != b.ptr + off)) {
        end();
        return false;
    }
    const auto k = static_cast<unsigned>(q.spans.size());
    if (off) {
        q.spans[b.last].next = k;
    } else {
        b.ptr = dst;
        b.first = k;
        ++q.staged;
    }
    b.last = k;
    b.size += n * 40u;
    q.spans.push_back({src, dst, n, stamp, UINT32_MAX});
    return !q.shadow && !g_state.fast_append_verify;
}

inline void upload(uint32_t slot, uint32_t offset, const void* src, uint32_t len) noexcept {
    auto& q = queue;
    auto* dst = g_state.mapped_ptr + offset;
    if (q.dispatch) {
        if (slot < Queue::kBuckets && q.buckets[slot].size == len &&
            q.buckets[slot].ptr == src && len != 0 &&
            (!q.shadow || (q.shadow_end == offset && offset <= q.expected.size() && len <= q.expected.size() - offset))) {
            auto& b = q.buckets[slot];
            if (q.shadow) {
                std::memcpy(dst, src, len);
                std::memcpy(q.expected.data() + offset, src, len);
                dst = q.candidate.data() + offset;
                q.shadow_end = offset + len;
            }
            for (unsigned k = b.first; k != UINT32_MAX; k = q.spans[k].next) {
                auto& s = q.spans[k];
                s.dst = dst;
                dst += s.count * 40u;
            }
            b = {};
            --q.staged;
            q.bytes += len;
            q.uploaded += len;
            return;
        }
        end();
    }
    std::memcpy(dst, src, len);
}
} // namespace gather
