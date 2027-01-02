#pragma once

#include <array>
#include <atomic>
#include <cstdint>
#include <vector>
#include <utility>

namespace mts::render_gpu {

struct Vec4 { float x, y, z, w; };
struct Ship {
    Vec4 from, to; // xyz center, w conservative radius
    Vec4 q0, q1;   // unit quaternion xyzw
    Vec4 tint;
};
// Built-in visual effects only. Seeds come from the renderer, never the
// simulation RNG. One event expands to 32 independent particles in Emit.
enum class Effect : uint32_t { explosion, exhaust };
struct Spawn {
    float position[3];
    Effect effect;
    float direction[3];
    uint32_t seed;
};
static_assert(sizeof(Spawn)==32);
struct Particle {
    Vec4 position; // xyz center, w billboard half extent
    Vec4 velocity; // xyz velocity, w vertical acceleration
    Vec4 tint;
    uint32_t death_ms, effect, seed, serial;
};
struct Batch {
    uint32_t first, count, mesh, material;
};
struct Camera {
    Vec4 clip[4];    // rows of world -> clip
    Vec4 planes[6];  // inward unit normals and signed offsets
    Vec4 depth;      // view-space depth increases away from camera
    Vec4 right, up;
};
struct Frame {
    uint64_t sequence = 0;
    uint32_t time_ms = 0;
    Camera camera{};
    std::vector<Ship> ships;
    std::vector<Batch> batches; // contiguous runs, in original order
    std::vector<Spawn> events;
    std::vector<Particle> births; // optional explicit initial states
};
static_assert(sizeof(Ship) == 80 && sizeof(Particle) == 64 && sizeof(Batch) == 16);
static_assert(sizeof(Camera) == 208);

// Single producer, single consumer. A rejected push leaves the caller's
// pending frame intact, including all one-shot events. Recycle vector storage
// only after the consumer is done reading the slot.
class Exchange {
    std::array<Frame, 3> frames_;
    std::atomic<uint64_t> written_{0};
    char separation_[64]{};
    std::atomic<uint64_t> read_{0};
public:
    bool publish(Frame& pending) noexcept {
        const auto w = written_.load(std::memory_order_relaxed);
        if (w - read_.load(std::memory_order_acquire) == frames_.size()) return false;
        std::swap(frames_[w % frames_.size()], pending);
        written_.store(w + 1, std::memory_order_release);
        return true;
    }
    template<class F>
    bool consume(F&& accept) {
        const auto r = read_.load(std::memory_order_relaxed);
        if (r == written_.load(std::memory_order_acquire)) return false;
        if (!accept(std::as_const(frames_[r % frames_.size()]))) return false;
        read_.store(r + 1, std::memory_order_release);
        return true;
    }
};

} // namespace mts::render_gpu
