#pragma once

// ============================================================================
// Render Pipeline V2 — Frozen Feature Flag Matrix & Fallback State Machine
// Path: mt/src/render_v2/schema/rv2_config.h
//
// INVARIANTS:
//   - Zero graphics headers (<d3d11*.h>/<dxgi*.h>/<d3dcompiler*.h>/wrl).
//   - Zero graphics library imports (KERNEL32.dll GetEnvironmentVariableA only).
//   - ALL MTS_RV2_* feature flags strictly default to 0 (OFF).
//   - Strictly gated to Windows x64 Stellaris v4.6.2 (9281) single-player;
//     v3.14 (b9c5), unknown binaries, and multiplayer force all flags to 0.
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
#include <cstdlib>

namespace mts::rv2 {

// Verified Windows x64 Stellaris v4.6.2 "Corona Borealis" (9281) PE identity
inline constexpr uint32_t kV462TimeDateStamp = 0x6b12a621u;
inline constexpr uint32_t kV462SizeOfImage   = 0x03a68000u;

// Default V2 capacity ceilings (6,302+ ships / 42,734+ scene nodes / >= 1.5M VRAM particles)
inline constexpr uint32_t kDefaultMaxSceneNodes   = 65536u;
inline constexpr uint32_t kDefaultMaxSceneBuckets = 2048u;
inline constexpr uint32_t kDefaultMaxParticles    = 1572864u; // 1.5 Mi (1,572,864) VRAM-resident particles
inline constexpr uint32_t kMaxSupportedParticles  = 2097152u; // 2.0 Mi hard cap
inline constexpr uint32_t kMinSupportedParticles  = 65536u;
inline constexpr uint32_t kDefaultMaxSpawnEvents  = 65536u;
inline constexpr uint32_t kDefaultMaxEmitters     = 16384u;

// A configured RV2 pipeline starts on the native path until the main
// thread has counted the current system at a safe simulation boundary.
// Standalone modules without a pipeline retain their original behaviour.
inline constexpr uint32_t kDefaultFleetCutoff = 900u;
inline std::atomic<bool> fleet_scene_allowed{true};
inline bool fleet_scene_enabled() noexcept {
    return fleet_scene_allowed.load(std::memory_order_acquire);
}

// The handle array belongs to this system only. Reject unresolvable
// members and invalid lengths rather than sampling the galaxy-wide pool.
template<class CountShips>
inline int32_t rv2_system_ship_count(const uint32_t* fleets, int32_t size, CountShips count) noexcept {
    if (size < 0 || size > 65536 || (size && !fleets)) return -1;
    int32_t ships = 0;
    for (int32_t i = 0; i < size; ++i) {
        const int32_t n = count(fleets[i]);
        if (n < 0 || n > 0x00ffffff - ships) return -1;
        ships += n;
    }
    return ships;
}

inline constexpr bool rv2_above_cutoff(int32_t ships, uint32_t cutoff) noexcept {
    return cutoff == 0u || (ships > 0 && static_cast<uint32_t>(ships) > cutoff);
}

// Only published during the interior of a live single-player simulation tick.
inline std::atomic<uint32_t> active_interpolation_lead_us{0u};
// Target mid-tick post-Present sim slice spacing in us (e.g. 20500 = 20.5 ms) when active 3D battle midtick_light is ready; 0 = off.
inline std::atomic<uint32_t> active_midtick_target_period_us{0u};
inline constexpr uint32_t    kDefaultActiveMidTickTargetUs = 20500u;

struct Rv2Config {
    // Master & stage gates — ALL default OFF (0)
    bool enable               = false; // MTS_RV2_ENABLE
    bool gpu_scene            = false; // MTS_RV2_GPUSCENE      (CUTSCENE: pose/cull/bucket instancing)
    bool gpu_fx               = false; // MTS_RV2_GPUFX         (CUTFX: >=1.5M VRAM particles + trail batch)
    bool pipeline             = false; // MTS_RV2_PIPELINE      (CUTOVERLAP: triple-buf + TR_RENDER worker)
    bool midtick_light        = false; // MTS_RV2_MIDTICK_LIGHT (CUTOVERLAP: skip heavy CPU re-run on MidTick)
    bool verify               = false; // MTS_RV2_VERIFY        (shadow/MSAA depth/color/conservation checks)
    bool stage_timing         = false; // MTS_RV2_STAGE_TIMING  (QPC stage + Sim||Render overlap telemetry)
    bool deferred_ctx         = false; // MTS_RV2_DEFERRED_CTX  (use D3D11 Deferred Context CommandList)
    bool ship_par             = false; // MTS_RV2_SHIP_PAR      (V2.2: deterministic multi-core Phase 4 ship update)

    bool native_hits = false; // Run active CShieldHitEffect updates on every live render.
    uint32_t particle_step_ms = 0; // Optional maximum run of deferred particle time.
    uint32_t interpolation_lead_us = 0;
    uint32_t fleet_cutoff = 0u; // MTS_RV2_SHIP_THRESHOLD, inclusive. Zero opts out.
    uint32_t midtick_target_us     = 0; // Active 3D battle midtick yield spacing (default 20500 us when midtick_light=1 & lead_us>0)

    // Capacity & scheduling knobs
    uint32_t max_scene_nodes      = kDefaultMaxSceneNodes;   // MTS_RV2_MAX_SCENE_NODES
    uint32_t max_scene_buckets    = kDefaultMaxSceneBuckets; // MTS_RV2_MAX_SCENE_BUCKETS
    uint32_t max_particles        = kDefaultMaxParticles;    // MTS_RV2_MAX_PARTICLES
    uint32_t max_spawn_events     = kDefaultMaxSpawnEvents;  // MTS_RV2_MAX_SPAWN_EVENTS
    uint32_t max_emitters         = kDefaultMaxEmitters;     // MTS_RV2_MAX_EMITTERS
    uint32_t worker_affinity_mode = 0u;                      // MTS_RV2_WORKER_AFFINITY (0=auto CCD1/BelowNormal)
    uint32_t ship_par_threads     = 0u;                      // MTS_RV2_SHIP_PAR_THREADS (0=auto topology up to 16, 1..64=explicit)
    uint32_t ship_par_verify      = 0u;                      // MTS_RV2_SHIP_PAR_VERIFY  (0=off, N>=1=lockstep shadow verify every N frames)

    [[nodiscard]] constexpr bool any_active() const noexcept {
        return enable && (gpu_scene || gpu_fx || pipeline || midtick_light || ship_par);
    }
};

enum class Rv2FallbackReason : uint32_t {
    None                   = 0u,
    ConfigDisabled         = 1u,
    UnsupportedBinary      = 2u,
    MultiplayerDisabled    = 3u,
    DeviceLostOrReset      = 4u,
    ResourceAllocFailed    = 5u,
    CapacityExceeded       = 6u,
    UnsupportedShader      = 7u,
    DeferredCtxUnsupported = 8u,
    VerifyMismatch         = 9u,
    ShutdownDrain          = 10u,
    WorkerDrainTimeout     = 11u,
};

// Shared lock-free fallback latch consumed by GPUSCENE, GPUFX, and PIPELINE.
class Rv2FallbackLatch {
    std::atomic<uint32_t> reason_{static_cast<uint32_t>(Rv2FallbackReason::None)};
    std::atomic<uint64_t> trip_count_{0u};

public:
    void reset() noexcept {
        reason_.store(static_cast<uint32_t>(Rv2FallbackReason::None), std::memory_order_release);
    }

    // Latches the first non-None fallback reason; increments total trip count.
    void trip(Rv2FallbackReason r) noexcept {
        if (r == Rv2FallbackReason::None) return;
        trip_count_.fetch_add(1u, std::memory_order_relaxed);
        uint32_t expected = static_cast<uint32_t>(Rv2FallbackReason::None);
        (void)reason_.compare_exchange_strong(
            expected, static_cast<uint32_t>(r), std::memory_order_acq_rel, std::memory_order_acquire);
    }

    [[nodiscard]] bool is_tripped() const noexcept {
        return reason_.load(std::memory_order_acquire) != static_cast<uint32_t>(Rv2FallbackReason::None);
    }

    [[nodiscard]] Rv2FallbackReason reason() const noexcept {
        return static_cast<Rv2FallbackReason>(reason_.load(std::memory_order_acquire));
    }

    [[nodiscard]] uint64_t trip_count() const noexcept {
        return trip_count_.load(std::memory_order_relaxed);
    }
};

namespace detail {

inline bool read_env_bool(const char* name, bool default_val) noexcept {
    char buf[32]{};
    const DWORD n = ::GetEnvironmentVariableA(name, buf, static_cast<DWORD>(sizeof(buf)));
    if (n == 0u || n >= sizeof(buf)) return default_val;
    if (buf[0] == '1' || buf[0] == 't' || buf[0] == 'T' || buf[0] == 'y' || buf[0] == 'Y') return true;
    if (buf[0] == '0' || buf[0] == 'f' || buf[0] == 'F' || buf[0] == 'n' || buf[0] == 'N') return false;
    return default_val;
}

inline uint32_t read_env_u32(const char* name, uint32_t default_val, uint32_t lo, uint32_t hi) noexcept {
    char buf[32]{};
    const DWORD n = ::GetEnvironmentVariableA(name, buf, static_cast<DWORD>(sizeof(buf)));
    if (n == 0u || n >= sizeof(buf)) return default_val;
    char* end = nullptr;
    const unsigned long v = std::strtoul(buf, &end, 10);
    if (end == buf) return default_val;
    if (v < lo) return lo;
    if (v > hi) return hi;
    return static_cast<uint32_t>(v);
}

} // namespace detail

// Load MTS_RV2_* flags from process environment (already populated by config_load_ini_for_module).
// Strictly forces all flags OFF on non-v4.6.2 (9281) binaries or multiplayer sessions.
inline Rv2Config load_rv2_config(bool is_v462_9281, bool is_multiplayer) noexcept {
    Rv2Config cfg{};
    if (!is_v462_9281 || is_multiplayer) {
        return cfg; // All booleans remain false (0)
    }

    cfg.enable = detail::read_env_bool("MTS_RV2_ENABLE", false);
    if (!cfg.enable) {
        return cfg; // Master switch OFF guarantees 0 active V2 hooks/paths
    }

    cfg.gpu_scene     = detail::read_env_bool("MTS_RV2_GPUSCENE", false);
    cfg.gpu_fx        = detail::read_env_bool("MTS_RV2_GPUFX", false);
    cfg.pipeline      = detail::read_env_bool("MTS_RV2_PIPELINE", false);
    if (cfg.pipeline)
        cfg.fleet_cutoff = detail::read_env_u32("MTS_RV2_SHIP_THRESHOLD", kDefaultFleetCutoff, 0u, 0x00ffffffu);
    cfg.midtick_light = cfg.pipeline && detail::read_env_bool("MTS_RV2_MIDTICK_LIGHT", false);
    cfg.native_hits = cfg.midtick_light && detail::read_env_bool("MTS_RV2_NATIVE_HITS", false);
    if (cfg.midtick_light && !cfg.gpu_fx)
        cfg.particle_step_ms = detail::read_env_u32("MTS_RV2_PARTICLE_STEP_MS", 0u, 0u, 400u);
    if (cfg.midtick_light) {
        cfg.interpolation_lead_us = detail::read_env_u32("MTS_RV2_INTERPOLATION_LEAD_US", 0u, 0u, 4000u);
        const uint32_t def_target_us = (cfg.interpolation_lead_us > 0u) ? kDefaultActiveMidTickTargetUs : 0u;
        cfg.midtick_target_us = detail::read_env_u32("MTS_RV2_MIDTICK_TARGET_US", def_target_us, 0u, 33333u);
    }
    cfg.verify        = detail::read_env_bool("MTS_RV2_VERIFY", false);
    cfg.stage_timing  = detail::read_env_bool("MTS_RV2_STAGE_TIMING", false);
    cfg.deferred_ctx  = cfg.pipeline && detail::read_env_bool("MTS_RV2_DEFERRED_CTX", false);
    cfg.ship_par      = detail::read_env_bool("MTS_RV2_SHIP_PAR", false);

    cfg.max_scene_nodes      = detail::read_env_u32("MTS_RV2_MAX_SCENE_NODES",   kDefaultMaxSceneNodes,   1024u, 262144u);
    cfg.max_scene_buckets    = detail::read_env_u32("MTS_RV2_MAX_SCENE_BUCKETS", kDefaultMaxSceneBuckets, 64u,   16384u);
    cfg.max_particles        = detail::read_env_u32("MTS_RV2_MAX_PARTICLES",     kDefaultMaxParticles,    kMinSupportedParticles, kMaxSupportedParticles);
    cfg.max_spawn_events     = detail::read_env_u32("MTS_RV2_MAX_SPAWN_EVENTS",  kDefaultMaxSpawnEvents,  1024u, 262144u);
    cfg.max_emitters         = detail::read_env_u32("MTS_RV2_MAX_EMITTERS",      kDefaultMaxEmitters,     256u,  65536u);
    cfg.worker_affinity_mode = detail::read_env_u32("MTS_RV2_WORKER_AFFINITY",   0u,                      0u,    3u);
    cfg.ship_par_threads     = detail::read_env_u32("MTS_RV2_SHIP_PAR_THREADS",  0u,                      0u,    64u);
    cfg.ship_par_verify      = detail::read_env_u32("MTS_RV2_SHIP_PAR_VERIFY",   0u,                      0u,    1000000u);
    return cfg;
}

} // namespace mts::rv2
