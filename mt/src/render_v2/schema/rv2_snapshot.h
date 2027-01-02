#pragma once

// ============================================================================
// Render Pipeline V2 — Lock-Free Triple-Buffered Snapshot & Reliable Event Ring
// Path: mt/src/render_v2/schema/rv2_snapshot.h
//
// INVARIANTS:
//   - Zero graphics headers, zero Clausewitz mutable pointers (no CGameState*,
//     no CShip*, no CPdxMeshObject*). Only value-copied PODs and opaque IDs.
//   - Simulation thread (`TR_0_MAIN`) publishes read-only snapshots without
//     waiting for `TR_RENDER`; `TR_RENDER` consumes completed snapshots cleanly.
//   - Mandatory lifecycle & particle spawn events flow through a bounded
//     non-overwriting SPSC ring (`Rv2SpscRing`) so create/destroy/spawn events
//     are NEVER lost even if intermediate pose snapshots are superseded.
//   - Explicit generational invalidation (`scene_gen`, `device_gen`,
//     `resource_gen`) handles system switch, galaxy switch, reload, minimize,
//     device reset, and DLL shutdown cleanly in bounded time.
// ============================================================================

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <vector>

#include "rv2_gpu_abi.h"

namespace mts::rv2 {

// A native update can advance the displayed ship without advancing its GPU
// cache. Only the immediately preceding submitted snapshot can seed a blend.
constexpr bool rv2_has_pose_history(bool submitted, uint64_t submitted_seq,
                                    uint64_t ship_seq) noexcept {
    return submitted && submitted_seq != 0u && ship_seq == submitted_seq;
}

// Drawing a native hull reaches the endpoint of a reused pose. Subsequent
// light passes on that snapshot cannot interpolate back behind that endpoint.
constexpr float rv2_pose_progress(float alpha, bool same_snapshot, float last) noexcept {
    return same_snapshot && last > alpha ? last : alpha;
}

struct Rv2Generations {
    uint64_t scene_gen    = 0u; // Incremented on system/galaxy view change or save reload
    uint64_t device_gen   = 0u; // Incremented on D3D11 device creation / reset / removal
    uint64_t resource_gen = 0u; // Incremented whenever bucket resource table is rebuilt
    uint64_t snapshot_seq = 0u; // Monotonically increasing published snapshot ordinal
};

struct Rv2SimClock {
    int32_t  date_ticks   = 0;    // [CGameState + 0x0c0] (1 day = 24 date_ticks)
    int32_t  subtick      = 0;    // [CGameState + 0x008] (0..9, 1 day = 10 subticks)
    uint32_t is_paused    = 0u;   // 1 if game paused (dt_real forced to 0 for sim interpolation)
    uint32_t is_midtick   = 0u;   // 1 if triggered from MidTickRender (0x002e8420)
    double   sim_time_s   = 0.0;  // Monotonic simulation clock (s)
    float    interp_alpha = 1.0f; // Pose interpolation factor [0.0..1.0] between prev & curr snapshot
    float    dt_real      = 0.0f; // Real frame delta time (s) for GPU particle advancement
    int64_t  publish_qpc  = 0;    // QPC timestamp when simulation published this snapshot
};

// Mandatory non-droppable lifecycle event (32 B POD)
enum class Rv2LifecycleEventKind : uint32_t {
    None           = 0u,
    ShipCreate     = 1u,
    ShipDestroy    = 2u,
    EmitterCreate  = 3u,
    EmitterDestroy = 4u,
    SystemSwitch   = 5u,
    ResetAll       = 6u,
};

struct Rv2LifecycleEvent {
    uint64_t              scene_gen     = 0u;
    Rv2LifecycleEventKind kind          = Rv2LifecycleEventKind::None;
    uint32_t              entity_handle = 0u;
    uint32_t              aux0          = 0u;
    uint32_t              aux1          = 0u;
    float                 param0        = 0.0f;
    float                 param1        = 0.0f;
};
static_assert(sizeof(Rv2LifecycleEvent) == 32);

// The pass target and material table used by a command list belong to that frame.
// A different in-flight recording must never make an earlier list look current.
struct Rv2OpaquePassVersion {
    uint64_t target   = 0u;
    uint64_t bindings = 0u;
    [[nodiscard]] bool matches(uint64_t current_target, uint64_t current_bindings) const noexcept {
        return target != 0u && target == current_target && bindings == current_bindings;
    }
};

// Complete read-only scene snapshot handed from TR_0_MAIN to TR_RENDER
struct Rv2SceneSnapshot {
    Rv2Generations                   gen{};
    Rv2SimClock                      clock{};
    Rv2GpuCameraCB                   camera{};
    Rv2OpaquePassVersion             opaque_pass{};
    int32_t                          viewed_system_id = -1;
    int32_t                          zoom_step        = -1;
    uint32_t                         root_node_count  = 0u; // Prefix of `nodes` that are root ship hulls
    uint32_t                         fallback_count   = 0u; // Skinned/special meshes left on CPU path
    std::vector<Rv2GpuPoseInput>     nodes;                 // Roots [0..root_node_count), children [root_node_count..N)
    std::vector<Rv2GpuBucketDesc>    buckets;               // Cross-empire material buckets
    std::vector<Rv2GpuEmitterParams> emitters;              // Active GPU-owned particle emitters

    void clear_payload() noexcept {
        opaque_pass = {};
        root_node_count = 0u;
        fallback_count  = 0u;
        nodes.clear();
        buckets.clear();
        emitters.clear();
    }

    void reserve_capacities(uint32_t max_nodes, uint32_t max_buckets, uint32_t max_emitters) {
        nodes.reserve(max_nodes);
        buckets.reserve(max_buckets);
        emitters.reserve(max_emitters);
    }
};

// ============================================================================
// Wait-Free Bounded SPSC Ring for Mandatory Events & Particle Spawn Streams
// (Guarantees ZERO silent loss across triple-buffer overwrites)
// ============================================================================

#ifdef _MSC_VER
#pragma warning(push)
#pragma warning(disable : 4324) // Intentional 64-byte cache-line isolation against false sharing
#endif

template <typename T, size_t CapacityPow2>
class Rv2SpscRing {
    static_assert((CapacityPow2 >= 16u) && ((CapacityPow2 & (CapacityPow2 - 1u)) == 0u),
                  "Rv2SpscRing capacity must be a power of two >= 16");
    static_assert(sizeof(std::vector<T>) < 64u, "Unexpected std::vector size");
    static constexpr size_t kMask = CapacityPow2 - 1u;

    alignas(64) std::atomic<uint64_t> head_{0u}; // Producer write cursor
    uint8_t                           pad_head_[64u - sizeof(std::atomic<uint64_t>)]{};
    alignas(64) std::atomic<uint64_t> tail_{0u}; // Consumer read cursor
    uint8_t                           pad_tail_[64u - sizeof(std::atomic<uint64_t>)]{};
    alignas(64) std::atomic<uint64_t> overflow_drops_{0u};
    uint8_t                           pad_drops_[64u - sizeof(std::atomic<uint64_t>)]{};
    std::vector<T>                    storage_;
    uint8_t                           pad_storage_[64u - sizeof(std::vector<T>)]{};

public:
    Rv2SpscRing() : storage_(CapacityPow2) {}

    [[nodiscard]] bool try_push(const T& item) noexcept {
        const uint64_t h = head_.load(std::memory_order_relaxed);
        const uint64_t t = tail_.load(std::memory_order_acquire);
        if ((h - t) >= CapacityPow2) {
            overflow_drops_.fetch_add(1u, std::memory_order_relaxed);
            return false;
        }
        storage_[static_cast<size_t>(h & kMask)] = item;
        head_.store(h + 1u, std::memory_order_release);
        return true;
    }

    [[nodiscard]] size_t push_batch(const T* items, size_t count) noexcept {
        if (!items || count == 0u) return 0u;
        const uint64_t h = head_.load(std::memory_order_relaxed);
        const uint64_t t = tail_.load(std::memory_order_acquire);
        const size_t avail = static_cast<size_t>(CapacityPow2 - (h - t));
        const size_t to_push = (count < avail) ? count : avail;
        for (size_t i = 0u; i < to_push; ++i) {
            storage_[static_cast<size_t>((h + i) & kMask)] = items[i];
        }
        if (to_push > 0u) {
            head_.store(h + to_push, std::memory_order_release);
        }
        if (to_push < count) {
            overflow_drops_.fetch_add(count - to_push, std::memory_order_relaxed);
        }
        return to_push;
    }

    [[nodiscard]] size_t drain_into(std::vector<T>& out, size_t max_items = CapacityPow2) {
        const uint64_t t = tail_.load(std::memory_order_relaxed);
        const uint64_t h = head_.load(std::memory_order_acquire);
        const size_t avail = static_cast<size_t>(h - t);
        const size_t n = (avail < max_items) ? avail : max_items;
        if (n == 0u) return 0u;
        out.reserve(out.size() + n);
        for (size_t i = 0u; i < n; ++i) {
            out.push_back(storage_[static_cast<size_t>((t + i) & kMask)]);
        }
        tail_.store(t + n, std::memory_order_release);
        return n;
    }

    void clear_consumer_side() noexcept {
        const uint64_t h = head_.load(std::memory_order_acquire);
        tail_.store(h, std::memory_order_release);
    }

    [[nodiscard]] size_t pending_approx() const noexcept {
        const uint64_t h = head_.load(std::memory_order_acquire);
        const uint64_t t = tail_.load(std::memory_order_acquire);
        return (h >= t) ? static_cast<size_t>(h - t) : 0u;
    }

    [[nodiscard]] uint64_t overflow_drops() const noexcept {
        return overflow_drops_.load(std::memory_order_relaxed);
    }
};

// ============================================================================
// Wait-Free Tear-Free Triple-Buffered Snapshot Exchange (Sim -> TR_RENDER)
//   Slot roles:
//     - write_idx_ : exclusively owned by producer (`TR_0_MAIN`)
//     - shared_    : packed `(dirty_bit << 2) | ready_idx` exchanged atomically
//     - read_idx_  : exclusively owned by consumer (`TR_RENDER`)
//   Guarantees:
//     - Producer NEVER blocks on consumer; consumer ALWAYS sees a complete,
//       immutable snapshot with strictly monotonic `snapshot_seq`.
//     - MidTickRender reads the latest completed snapshot + advances `alpha`
//       without re-running CPU scene/quadtree/particle updates.
// ============================================================================

class Rv2TripleBufferRing {
    static constexpr uint32_t kIndexMask = 0x3u;
    static constexpr uint32_t kDirtyBit  = 0x4u;

    std::array<Rv2SceneSnapshot, 3> slots_{};

    alignas(64) uint32_t               write_idx_{0u};
    alignas(64) std::atomic<uint32_t>  shared_{1u}; // initial ready slot = 1, dirty = 0
    alignas(64) uint32_t               read_idx_{2u};
    alignas(64) std::atomic<uint64_t>  published_count_{0u};
    alignas(64) std::atomic<uint64_t>  consumed_count_{0u};
    alignas(64) std::atomic<uint64_t>  superseded_count_{0u};

public:
    void reserve_all(uint32_t max_nodes, uint32_t max_buckets, uint32_t max_emitters) {
        for (auto& s : slots_) {
            s.reserve_capacities(max_nodes, max_buckets, max_emitters);
        }
    }

    // Producer (TR_0_MAIN): obtain exclusive mutable write buffer.
    [[nodiscard]] Rv2SceneSnapshot& begin_write() noexcept {
        return slots_[write_idx_];
    }

    // Producer (TR_0_MAIN): atomically publish write buffer as latest completed snapshot.
    // Returns the newly assigned monotonic snapshot_seq.
    uint64_t publish() noexcept {
        const uint64_t seq = published_count_.fetch_add(1u, std::memory_order_relaxed) + 1u;
        slots_[write_idx_].gen.snapshot_seq = seq;

        const uint32_t next_shared = (write_idx_ & kIndexMask) | kDirtyBit;
        const uint32_t prev_shared = shared_.exchange(next_shared, std::memory_order_acq_rel);
        if ((prev_shared & kDirtyBit) != 0u) {
            superseded_count_.fetch_add(1u, std::memory_order_relaxed);
        }
        write_idx_ = prev_shared & kIndexMask;
        return seq;
    }

    // Consumer (TR_RENDER): acquire latest completed snapshot if a new one was published.
    // Returns true if `read_idx_` advanced to a fresh snapshot; false if unchanged.
    [[nodiscard]] bool acquire_latest() noexcept {
        const uint32_t cur = shared_.load(std::memory_order_acquire);
        if ((cur & kDirtyBit) == 0u) {
            return false;
        }
        const uint32_t prev = shared_.exchange(read_idx_ & kIndexMask, std::memory_order_acq_rel);
        read_idx_ = prev & kIndexMask;
        consumed_count_.fetch_add(1u, std::memory_order_relaxed);
        return true;
    }

    // Consumer (TR_RENDER): read-only view of currently held completed snapshot.
    [[nodiscard]] const Rv2SceneSnapshot& current_read() const noexcept {
        return slots_[read_idx_];
    }

    [[nodiscard]] uint64_t published_count() const noexcept {
        return published_count_.load(std::memory_order_acquire);
    }

    [[nodiscard]] uint64_t consumed_count() const noexcept {
        return consumed_count_.load(std::memory_order_acquire);
    }

    [[nodiscard]] uint64_t superseded_count() const noexcept {
        return superseded_count_.load(std::memory_order_relaxed);
    }

    // Safe quiescent reset (call only when TR_RENDER is paused/drained, e.g. device reset/shutdown)
    void reset_quiescent(uint64_t new_scene_gen, uint64_t new_device_gen, uint64_t new_resource_gen) noexcept {
        for (auto& s : slots_) {
            s.clear_payload();
            s.gen.scene_gen    = new_scene_gen;
            s.gen.device_gen   = new_device_gen;
            s.gen.resource_gen = new_resource_gen;
            s.gen.snapshot_seq = 0u;
        }
        write_idx_ = 0u;
        shared_.store(1u, std::memory_order_release);
        read_idx_ = 2u;
    }
};

#ifdef _MSC_VER
#pragma warning(pop)
#endif

} // namespace mts::rv2
