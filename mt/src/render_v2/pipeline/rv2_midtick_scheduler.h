#pragma once

// ============================================================================
// Render Pipeline V2 — MidTickRender Lightweight Interpolation & 4-Guard FSM
// Path: mt/src/render_v2/pipeline/rv2_midtick_scheduler.h
//
// Implements CUTOVER_OFFSETS.md §3.1 & §3.2:
//   1. MTS_RV2_MIDTICK_LIGHT activation gate & dual-snapshot interpolation
//      (`alpha`, `dt_real`, `dt_sim`, paused `alpha=1.0f, dt_sim=0.0f`).
//   2. Fallback `SGfxMeshQueueItem` (80 B) 6-queue replay token & cache to
//      prevent `0x003cfd90` queue clears from flickering non-GPU meshes.
//   3. `Issue #3` `CGui::HandleInput` (`0x01dcf320`) hover/focus safety guard.
//   4. `S6R5b` `4 Hz` (minimized) / `2 Hz` (`fast_hz==0`) mandatory drain
//      metronome (`b_allow_throttle = 0`) preventing staging/event buildup.
// ============================================================================

#include <array>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <vector>

#include "../schema/rv2_config.h"
#include "../schema/rv2_gpu_abi.h"
#include "../schema/rv2_telemetry.h"

namespace mts::rv2 {

// Exact 80-byte binary representation of Stellaris v4.6.2 (9281) `SGfxMeshQueueItem`
// (`SGfxMeshQueueItemLayout`: +0x00 mesh_idx, +0x08 mesh_obj, +0x10 world_m[16]).
struct Rv2GfxMeshQueueItem80 {
    int32_t   mesh_idx     = 0;
    uint32_t  pad_or_flags = 0u;
    uintptr_t mesh_obj     = 0u;
    float     world_m[16]{};
};
static_assert(sizeof(Rv2GfxMeshQueueItem80) == 80u);

// Exact 24-byte (`0x18` stride) binary layout of Stellaris v4.6.2 `SGfxMeshQueue`
// (`0x02ad9bc0`, 6 queues, `CPdxArrayHeaderLayout`: +0x08 items, +0x10 cap, +0x14 count).
inline constexpr uint32_t kRv2GfxMeshQueueCount       = 6u;
inline constexpr size_t   kRv2GfxMeshQueueStrideBytes = 0x18u;

struct Rv2FallbackReplayToken {
    uint64_t scene_gen        = 0u;
    uint64_t snapshot_seq     = 0u;
    int32_t  viewed_system_id = -1;
    uint32_t total_items      = 0u;
    bool     valid            = false;
};

// Presentation only. Never retain a pointer for use in a later frame.
// A direct-mapped collision discards continuity for that entry.
class Rv2FleetIconPoses {
    struct Entry {
        uintptr_t identity = 0;
        uint64_t scene = 0, seq = 0, pass = 0;
        uint32_t handle = UINT32_MAX;
        float origin[3]{}, target[3]{}, shown[3]{}, progress = 0;
    };
    static constexpr size_t kSlots = 4096;
    std::array<Entry, kSlots> entries_{};
    uint64_t pass_ = 0;
public:
    void begin_pass() noexcept { ++pass_; }
    bool project(uint64_t scene, uint64_t sequence, uintptr_t identity, uint32_t handle,
                 float alpha, bool paused, float (&position)[3]) noexcept;
};

// Main-thread presentation state for ship subtrees which keep their native
// shader. Pointer values here are identity keys only, never dereferenced.
class Rv2NativeHullPoses {
    struct Hull {
        uintptr_t root = 0u;
        uint32_t  handle = 0u;
        float     target[3]{};
        float     from[3]{};
        bool      valid = false;
        bool      sampled = false;
    };
    struct RootSlot {
        uint32_t handle = 0u;
        uint16_t slot_plus1 = 0u;
        uint16_t gen = 0u;
    };
    struct Mesh {
        uintptr_t key = 0u;
        uint32_t  gen = 0u;
        uint16_t  owner = 0u;
        uint16_t  pad = 0u;
    };
    static constexpr size_t kHulls  = 1024u;
    static constexpr size_t kRoots  = 4096u;
    static constexpr size_t kMeshes = 16384u;

    std::array<Hull, kHulls>     hull_tables_[2]{};
    std::array<RootSlot, kRoots> root_tables_[2]{};
    std::array<Mesh, kMeshes>    meshes_{};
    uint32_t                     mesh_gen_ = 1u;
    uint16_t                     table_root_gen_[2]{0u, 0u};
    uint8_t                      cur_tbl_ = 0u;
    bool                         sampling_ = false;
    bool                         native_ = false;
    uint32_t                     size_ = 0u;
    uint32_t                     previous_size_ = 0u;
    uint64_t                     sequence_ = 0u;
    float                        progress_ = 1.0f;
    float                        previous_progress_ = 1.0f;

    static constexpr size_t hash_handle(uint32_t handle) noexcept {
        return static_cast<size_t>((handle ^ (handle >> 12u)) & (kRoots - 1u));
    }
    [[nodiscard]] uint16_t root_lookup(uint8_t tbl, uint32_t handle) const noexcept;
    void root_insert(uint32_t handle, uint16_t hull_idx) noexcept;

public:
    void begin(uint64_t sequence, bool continuous) noexcept;
    void start_native() noexcept;
    void finish_native() noexcept;
    bool sampling() const noexcept { return sampling_; }
    bool native() const noexcept { return native_; }
    [[nodiscard]] bool empty() const noexcept { return size_ == 0u; }
    void sample(uint32_t handle, uintptr_t root, const float* target) noexcept;
    uint32_t draw_native(void* queues_base) const noexcept;
    void track(uint32_t handle, uintptr_t root, const float* target,
               const uintptr_t* mesh_keys, size_t count) noexcept;
    void evict_mesh(uintptr_t mesh_obj) noexcept;
    float advance(uint64_t sequence, float progress) noexcept;
    bool translate(uint64_t sequence, const Rv2GfxMeshQueueItem80& source,
                   Rv2GfxMeshQueueItem80& draw) const noexcept;
};

// Caches fallback `SGfxMeshQueueItem` (80 B) entries across all 6 render queues from
// the last full quadtree frame so lightweight MidTick frames can replay them after
// `CGameIdler::Idle` (`0x003cfd90`) clears `queue.count (+0x14)` to 0.
class Rv2FallbackMeshQueueCache {
    std::array<std::vector<Rv2GfxMeshQueueItem80>, kRv2GfxMeshQueueCount> queues_{};
    Rv2FallbackReplayToken                                                token_{};
    uint64_t                                                              replays_succeeded_{0u};
    uint64_t                                                              replays_rejected_{0u};

public:
    void invalidate() noexcept;

    // Captures current items present in the 6 `SGfxMeshQueue` headers at `queues_base_02ad9bc0`.
    Rv2FallbackReplayToken capture_from_raw_queues(
        const void* queues_base,
        uint64_t    scene_gen,
        uint64_t    snapshot_seq,
        int32_t     viewed_system_id);

    // Resets all 6 `SGfxMeshQueue.count (+0x14)` fields at `queues_base` to 0 (for transactional rollback).
    static void clear_raw_queues(void* queues_base) noexcept;

    // Replays cached 80-byte fallback items back into the 6 `SGfxMeshQueue` headers if
    // `expected_token` & current `(scene_gen, viewed_system_id)` match and capacities suffice.
    [[nodiscard]] bool replay_into_raw_queues(
        void*                         queues_base,
        const Rv2FallbackReplayToken& expected_token,
        uint64_t                      current_scene_gen,
        int32_t                       current_viewed_system_id) noexcept;

    // Apply only to the live suffix that was just captured or replayed.
    uint32_t interpolate_hulls(void* queues_base, uint64_t sequence,
                               const Rv2NativeHullPoses& poses) const noexcept;

    // Evicts any cached 80-byte fallback items referencing a destroyed `CPdxMeshObject*`
    // so lightweight MidTick replay can NEVER emit a dangling mesh pointer.
    uint32_t evict_mesh_object(uintptr_t mesh_obj) noexcept;

    [[nodiscard]] const Rv2FallbackReplayToken& token() const noexcept { return token_; }
    [[nodiscard]] size_t cached_count_for_queue(uint32_t q_idx) const noexcept {
        return (q_idx < kRv2GfxMeshQueueCount) ? queues_[q_idx].size() : 0u;
    }
    [[nodiscard]] uint64_t replays_succeeded() const noexcept { return replays_succeeded_; }
    [[nodiscard]] uint64_t replays_rejected() const noexcept { return replays_rejected_; }
};

// ============================================================================
// V2.1 Guard 2b: Particle / Ribbon PassList + PassGroups & Sprite Group Caches
// ============================================================================
// Captures & replays the per-pass particle/laser render lists cleared every frame by
// `CGameIdler::Idle` (`0x003cfd90..0x003cfe2b`):
//   - `0x02ad9dd0` (6 x `CPdxArray<CPdxParticlePassGroup>`, stride 0x18, 32B groups;
//     `group.object_count` at `+0x1c` cleared to 0 at `0x003cfdd0`)
//   - `0x02ad9e80` (6 x `CPdxArray<int16_t>` `CPdxParticlePassList`, stride 0x18;
//     `list.size` at `+0x14` (`0x02ad9e94`) cleared to 0 at `0x003cfddd`)
//   - `0x02ad9f60` (6 x `CPdxArray<CPdxSpritePassGroup>`, stride 0x18, 32B groups;
//     `group.object_count` at `+0x1c` cleared to 0 at `0x003cfe10`)
// Paired with O(1) destructor eviction hooks on `~CPdxParticleSysObj (0x01c491d0)`
// and `~CPdxSpriteSysObj (0x01c4c390)` to guarantee ZERO dangling pointers / ZERO UAF!
class Rv2FallbackParticlePassCache {
    struct CachedPassGroup {
        int16_t                group_idx = -1;
        uintptr_t              group_def = 0u; // `CPdxParticleTexGroup*` at `pg + 0x00`
        std::vector<uintptr_t> objects{};      // `CPdxParticleSysObj*` / `CPdxSpriteSysObj*`
    };

    struct HashSlot {
        uintptr_t obj_ptr   = 0u;
        uint8_t   pass_mask = 0u; // Bit `1 << pass_idx` for fast O(1) destructor lookup
    };

    std::array<std::vector<CachedPassGroup>, kRv2GfxMeshQueueCount> passes_{};
    std::vector<HashSlot>                                           obj_index_{};
    size_t                                                          obj_index_mask_{0u};
    Rv2FallbackReplayToken                                          token_{};
    uint64_t                                                        replays_succeeded_{0u};
    uint64_t                                                        replays_rejected_{0u};
    uint64_t                                                        objects_evicted_{0u};

    void rebuild_object_index();
    void index_insert(uintptr_t obj_ptr, uint32_t pass_idx) noexcept;
    [[nodiscard]] uint8_t index_take(uintptr_t obj_ptr) noexcept;

public:
    void invalidate() noexcept;

    // Captures active groups & `CPdxParticleSysObj*` lists across all 6 render passes.
    // Pass `pass_list_hdr_base = nullptr` for direct group tables without an `int16_t` index list
    // (such as `0x02ad9f60` `CPdxSpritePassGroups` rendered by `0x01c4c3e0`).
    Rv2FallbackReplayToken capture_from_raw_passes(
        const void* pass_groups_hdr_base,
        const void* pass_list_hdr_base,
        uint64_t    scene_gen,
        uint64_t    snapshot_seq,
        int32_t     viewed_system_id);

    // Atomically verifies capacities & cleanliness (`count == 0`) across all 6 passes and
    // replays `PassList` group indices + `PassGroups[g].objects[0..N)` back into engine memory.
    [[nodiscard]] bool replay_into_raw_passes(
        void*                         pass_groups_hdr_base,
        void*                         pass_list_hdr_base,
        const Rv2FallbackReplayToken& expected_token,
        uint64_t                      current_scene_gen,
        int32_t                       current_viewed_system_id) noexcept;

    // Resets all 6 per-pass `PassGroup.object_count` and optional `PassList.count` fields to 0 (for rollback).
    static void clear_raw_passes(void* pass_groups_hdr_base, void* pass_list_hdr_base) noexcept;

    // O(1) lookup + order-preserving eviction when `~CPdxParticleSysObj` / `~CPdxSpriteSysObj` runs.
    // Automatically prunes any `CachedPassGroup` whose object list becomes empty so `PassList` stays clean.
    uint32_t evict_object(uintptr_t sys_obj) noexcept;

    [[nodiscard]] const Rv2FallbackReplayToken& token() const noexcept { return token_; }
    [[nodiscard]] size_t cached_group_count_for_pass(uint32_t pass_idx) const noexcept {
        return (pass_idx < kRv2GfxMeshQueueCount) ? passes_[pass_idx].size() : 0u;
    }
    [[nodiscard]] uint64_t replays_succeeded() const noexcept { return replays_succeeded_; }
    [[nodiscard]] uint64_t replays_rejected() const noexcept { return replays_rejected_; }
    [[nodiscard]] uint64_t objects_evicted() const noexcept { return objects_evicted_; }
};

// ============================================================================
// V2.1 Strict `dt` Conservation & Compensation Tracker (Zero Visual Lag Law)
// ============================================================================
// Conserves 100% of skipped lightweight-frame `(dt_real, dt_sim)` for stateful
// Clausewitz visual integrators (`CShipGraphicsManager::Update` & `CPdxParticleMgr::Update`)
// in double precision. Protected ship spans can need two safe updates. The
// per-update stall cap stays in force. Pause and scene changes cancel pending time.
inline constexpr double kRv2DefaultMaxConservedDtSec = 0.5;

struct Rv2ShipTimeStats {
    uint64_t split_steps = 0;
    uint64_t completed = 0;
    uint64_t cancelled = 0;
    uint64_t real_clips = 0;
    uint64_t sim_clips = 0;
    double carried_real = 0;
    double carried_sim = 0;
    double lost_real = 0;
    double lost_sim = 0;
};

class Rv2DtConservationTracker {
    double   max_accum_sec_      = kRv2DefaultMaxConservedDtSec;
    double   accum_ship_dt_real_ = 0.0;
    double   accum_ship_dt_sim_  = 0.0;
    double   accum_particle_dt_  = 0.0;
    uint64_t ship_skips_         = 0u;
    uint64_t ship_flushes_       = 0u;
    uint64_t particle_skips_     = 0u;
    uint64_t particle_flushes_   = 0u;
    uint64_t clamp_events_       = 0u;
    uint64_t reset_events_       = 0u;
    bool     enabled_            = true;
    bool     last_full_deferred_particles_ = false;
    bool     guarded_ship_skip_  = false;
    bool     ship_repay_due_     = false;
    Rv2ShipTimeStats ship_time_{};

public:
    explicit Rv2DtConservationTracker(double max_accum_sec = kRv2DefaultMaxConservedDtSec) noexcept;

    // When disabled (`MTS_RV2_MIDTICK_LIGHT=0` uniform every-frame mode), all filter_* calls
    // pass straight through with zero accumulation, zero clamping, and zero `dt` mutation.
    void set_enabled(bool enabled) noexcept;
    [[nodiscard]] bool is_enabled() const noexcept { return enabled_; }

    void set_max_accum_sec(double max_accum_sec) noexcept;
    void reset_accumulators() noexcept;
    void reset_all(double max_accum_sec = kRv2DefaultMaxConservedDtSec) noexcept;

    // Returns true if caller should SKIP `CShipGraphicsManager::Update` (accumulating `*io_dt_real`, `*io_dt_sim`);
    // returns false if caller should RUN `CShipGraphicsManager::Update` with conserved `(*io_dt_real, *io_dt_sim)`.
    [[nodiscard]] bool filter_ship_mgr_dt(
        bool   skip_light_frame,
        bool   is_paused,
        float* io_dt_real,
        float* io_dt_sim,
        bool   guarded_light = false) noexcept;

    [[nodiscard]] bool ship_repay_due() const noexcept { return ship_repay_due_; }
    // XMM2 is the wall-time channel here. Leave one native step of room
    // after a guarded span, even if the published pose has a newer QPC.
    [[nodiscard]] bool needs_ship_refresh() const noexcept {
        return ship_repay_due_ || (guarded_ship_skip_ && accum_ship_dt_sim_ >= max_accum_sec_ * 0.8);
    }
    [[nodiscard]] const Rv2ShipTimeStats& ship_time() const noexcept { return ship_time_; }

    // Bound visual age independently from pose publication. Run a complete
    // native step on the original thread, using all the deferred time.
    // When `allow_pos0_stagger` is true (steady-state 3D system view with warm
    // snapshot & fallback caches):
    //   - `light` frames cap their flush threshold at `min(interval_sec, 0.110)` (`110 ms`)
    //     so light frames reliably flush ~16-18 ms particle steps before `full_pos0`.
    //   - `!light` (`full`) frames stagger up to `0.220 s` on a 1st deferred full frame
    //     (`!last_full_deferred_particles_`) so `p_sim` stays `0 ms` on normal `full_pos0`
    //     frames, and tighten to `< 0.150 s` on a 2nd consecutive full frame without an
    //     intervening flush so back-to-back full salvos NEVER double-stack (`Gate 1`).
    [[nodiscard]] bool defer_particles(bool light, bool paused,
                                       double dt, uint32_t interval_ms,
                                       bool allow_pos0_stagger = false) noexcept {
        if (!enabled_) return false;
        const double in_dt = (std::isfinite(dt) && dt > 0.0) ? dt : 0.0;
        const double total = accum_particle_dt_ + in_dt;
        const double interval_sec = static_cast<double>(interval_ms) * 0.001;
        if (light) {
            if (paused || interval_ms == 0u) {
                return true;
            }
            const double eff_light_s = allow_pos0_stagger
                ? ((interval_sec < 0.110) ? interval_sec : 0.110)
                : interval_sec;
            return total < eff_light_s;
        }
        if (!allow_pos0_stagger || paused || interval_ms == 0u) {
            return false;
        }
        if (total >= max_accum_sec_) {
            return false;
        }
        if (!last_full_deferred_particles_) {
            if (total < 0.220) {
                last_full_deferred_particles_ = true;
                return true;
            }
            return false;
        }
        return total < 0.150;
    }

    // Returns true if caller should SKIP `CPdxParticleMgr::Update` (accumulating `*io_dt`);
    // returns false if caller should RUN `CPdxParticleMgr::Update` with conserved `*io_dt`.
    [[nodiscard]] bool filter_particle_mgr_dt(
        bool    skip_light_frame,
        bool    is_paused,
        double* io_dt, bool pace_substeps = false) noexcept;

    // Float overload for `ParticlePhase1Dispatch` sub-step fallback when `0x01e93d20` is not directly hooked.
    [[nodiscard]] bool filter_particle_p1_sub_dt(
        bool   skip_light_frame,
        bool   is_paused,
        float* io_sub_dt) noexcept;

    // A previous full pose already postponed the particle pass. Reserve
    // one light slot when the next frame could cross the 150 ms double-
    // full limit. Never defer a pending ship time repayment for this.
    [[nodiscard]] bool needs_particle_slot() const noexcept {
        return enabled_ && last_full_deferred_particles_ && !needs_ship_refresh() &&
               accum_particle_dt_ >= 0.100 && accum_ship_dt_sim_ < 0.300;
    }
    [[nodiscard]] double accum_ship_dt_real() const noexcept { return accum_ship_dt_real_; }
    [[nodiscard]] double accum_ship_dt_sim() const noexcept { return accum_ship_dt_sim_; }
    [[nodiscard]] double accum_particle_dt() const noexcept { return accum_particle_dt_; }
    [[nodiscard]] double max_accum_sec() const noexcept { return max_accum_sec_; }
    [[nodiscard]] uint64_t ship_skips() const noexcept { return ship_skips_; }
    [[nodiscard]] uint64_t ship_flushes() const noexcept { return ship_flushes_; }
    [[nodiscard]] uint64_t particle_skips() const noexcept { return particle_skips_; }
    [[nodiscard]] uint64_t particle_flushes() const noexcept { return particle_flushes_; }
    [[nodiscard]] uint64_t clamp_events() const noexcept { return clamp_events_; }
    [[nodiscard]] uint64_t reset_events() const noexcept { return reset_events_; }
    [[nodiscard]] bool last_full_deferred_particles() const noexcept { return last_full_deferred_particles_; }
};

// Extra render opportunities are worthwhile only while the light path stays cheap.
// Measure preparation inside UpdateOneFrame, never a simulation slice or an outer
// frame containing nested updates. Full scene refreshes are deliberately ignored.
// This state only controls the two optional pacing overrides; it does not drop
// any requested native draw, change pose interpolation or touch dt accounting.
struct Rv2LightPrepBudget {
    bool    native_pacing = false;
    uint8_t streak = 0u;

    constexpr void reset() noexcept {
        native_pacing = false;
        streak = 0u;
    }

    constexpr void observe(int64_t prep_qpc, int64_t hz, uint32_t target_us) noexcept {
        if (prep_qpc <= 0 || hz <= 0) return;
        const uint32_t budget_us = target_us >= 16000u && target_us <= 33333u
            ? target_us : kDefaultActiveMidTickTargetUs;
        const double elapsed = static_cast<double>(prep_qpc) * 1000000.0;
        const double budget = static_cast<double>(hz) * static_cast<double>(budget_us);
        // Require four sustained misses. A single particle or scheduling spike
        // must not change the cadence. Re-arm after two clearly cheaper samples.
        const bool advance = native_pacing ? elapsed < budget * 0.90 : elapsed >= budget;
        if (!advance) {
            streak = 0u;
        } else if (++streak >= (native_pacing ? 2u : 4u)) {
            native_pacing = !native_pacing;
            streak = 0u;
        }
    }
};

// Pure T5 active-battle MidTick pacing decision (`cb_on_sim_tick_begin` / `cb_on_update_frame_end`).
struct Rv2ActiveMidTickPacingInput {
    bool     allow_arm             = false;
    bool     is_tick_begin         = false;
    bool     waiting_for_pose      = false;
    bool     native_pacing         = false;
    bool     in_sim_tick           = false;
    bool     midtick_light_cfg     = false;
    bool     mp_blocked            = false;
    bool     is_paused             = false;
    int32_t  viewed_system_id      = -1;
    bool     has_cached_full_snap  = false;
    bool     fb_caches_ready       = false;
    bool     has_controller        = false;
    bool     fallback_tripped      = false;
    bool     window_active         = true;
    float    current_alpha         = 1.0f;
    uint32_t cfg_lead_us           = 0u;
    uint32_t cfg_target_period_us  = 0u;
};

struct Rv2ActiveMidTickPacingDecision {
    uint32_t lead_us          = 0u;
    uint32_t target_period_us = 0u;
};

[[nodiscard]] constexpr Rv2ActiveMidTickPacingDecision eval_active_midtick_pacing(
    const Rv2ActiveMidTickPacingInput& in) noexcept
{
    if (!in.allow_arm || in.native_pacing || !in.in_sim_tick || !in.midtick_light_cfg ||
        in.mp_blocked || in.is_paused || in.viewed_system_id < 0 ||
        !in.has_cached_full_snap || !in.fb_caches_ready ||
        !in.has_controller || in.fallback_tripped || !in.window_active) {
        return {};
    }
    // At `cb_on_sim_tick_begin` (`is_tick_begin == true`), `current_alpha` may still hold
    // `1.0f` from the end of the previous subtick — arm the first opportunity if within budget.
    // Once mid-subtick pose interpolation reaches `>= 0.96f`, back off to vanilla 33.3 ms so
    // `AdvanceTick` finishes promptly without emitting frozen `MAE <= 1.5` frames.
    const bool pose_moving = in.is_tick_begin || in.waiting_for_pose || (in.current_alpha < 0.96f);
    if (!pose_moving) {
        return {};
    }
    Rv2ActiveMidTickPacingDecision out{};
    out.lead_us          = (in.cfg_lead_us != 0u) ? in.cfg_lead_us : 0u;
    out.target_period_us = (in.cfg_target_period_us >= 16000u && in.cfg_target_period_us <= 33333u)
        ? in.cfg_target_period_us
        : 0u;
    return out;
}

// ============================================================================
// Guard 1: MTS_RV2_MIDTICK_LIGHT Activation Gate & Interpolation Step
// ============================================================================

struct Rv2MidTickGateInput {
    bool     rv2_enable            = false;
    bool     rv2_pipeline          = false;
    bool     rv2_midtick_light     = false;
    bool     fallback_tripped      = false;
    int32_t  num_players           = 1;     // [CGameState + 0x24] <= 1 (single-player only)
    uint8_t  midtick_flag_a        = 0u;    // byte [0x02a35848] != 0
    uint8_t  midtick_flag_b        = 0u;    // byte [0x02a359c0] != 0
    uint8_t  b_outer_loop          = 0u;    // UpdateOneFrame arg2 == 0
    int32_t  viewed_system_id      = -1;    // int32 [idler + 0x48c] >= 0 (3D system view)
    uint8_t  idler_exiting         = 0u;    // byte [idler + 0xaf0] == 0
    uint8_t  is_paused             = 0u;    // byte [idler + 0x594]
    bool     has_completed_snap    = false;
    uint64_t current_scene_gen     = 0u;
    uint64_t snapshot_scene_gen    = 0u;
    int32_t  snapshot_viewed_sys   = -1;
    // V2.1 same-subtick `b_outer_loop == 1` deduplication & S6R5b mandatory drain guards:
    bool     same_subtick_or_paused = false; // True when current (date_ticks, subtick) already captured a full frame (or paused)
    bool     ease_late_pose         = false;
    bool     staggered_refresh      = false;
    bool     is_day_boundary        = false; // True during `subtick == 0` (`DailyUpdate` long day-boundary subticks)
    bool     is_ai_subtick          = false; // True during `subtick == 4` (`UpdateAI` mid-day parallel subticks)
    bool     is_mandatory_drain     = false; // True on S6R5b 4Hz minimized / 2Hz fast_hz==0 drain frames (must NOT light-skip)
};

struct Rv2InterpolationStep {
    bool     use_midtick_light  = false;
    float    alpha              = 1.0f; // Monotonic C0 [0.05..1.0] across subtick; frozen phase when paused
    float    dt_real            = 0.0f; // Monotonic wall-clock delta (s)
    float    dt_sim             = 0.0f; // Simulation / particle delta (s), strictly 0.0f when paused
    uint32_t camera_flags       = 0u;   // kRv2CamFlagPaused | kRv2CamFlagMidTickInterp
    uint8_t  unique_content     = 1u;   // 0 if paused + unchanged snapshot + unchanged camera
};

// ============================================================================
// Guard 3: Issue #3 CGui::HandleInput (0x01dcf320) Hover / Focus Safety
// ============================================================================

enum class Rv2GuiInputAction : uint32_t {
    MustRunNative      = 0u, // Execute original CGui::HandleInput (preserves hover/focus/events)
    FastSkipVisible    = 1u, // Safe MidTick/FF skip on visible window (clears +0x1f0, +0x238 ONLY)
    FastSkipMinimized  = 2u, // Minimized skip (clears +0x180, +0x19c, +0x1f0, +0x238)
};

struct Rv2GuiHoverFocusState {
    uint64_t top_hovered_element = 0u; // [gui + 0x180] m_pTopHoveredElement
    uint32_t hovered_count       = 0u; // [gui + 0x19c] m_HoveredElements.m_nSize
    uint64_t focused_element     = 0u; // [gui + 0x1f8] m_pFocusedElement

    [[nodiscard]] constexpr bool any_active() const noexcept {
        return top_hovered_element != 0u || hovered_count != 0u || focused_element != 0u;
    }
};

[[nodiscard]] Rv2GuiHoverFocusState read_raw_gui_hover_focus(const void* gui_ptr) noexcept;

[[nodiscard]] Rv2GuiInputAction eval_gui_handle_input_guard(
    const void* gui_ptr,
    bool        window_visible,
    bool        wants_light_skip,
    uint32_t    queued_os_events) noexcept;

// Applies the required transient byte clears on `gui_ptr` when `eval_gui_handle_input_guard`
// returns `FastSkipVisible` or `FastSkipMinimized`; returns true iff native HandleInput should be skipped.
bool apply_gui_handle_input_guard(
    void*    gui_ptr,
    bool     window_visible,
    bool     wants_light_skip,
    uint32_t queued_os_events) noexcept;

// ============================================================================
// Guard 4: S6R5b 4 Hz (Minimized) / 2 Hz (fast_hz==0) Mandatory Drain Metronome
// ============================================================================

struct Rv2DrainDecision {
    bool    skip_render              = false;
    bool    is_mandatory_drain_frame = false;
    uint8_t effective_allow_throttle = 1u; // Forced to 0 on mandatory drain frames (bypasses 0x00a44970)
};

class Rv2DrainMetronome {
    int64_t  qpc_freq_               = 10000000LL;
    int64_t  min_drain_interval_qpc_ = 2500000LL; // 4 Hz (250 ms) when minimized
    int64_t  ff_drain_interval_qpc_  = 5000000LL; // 2 Hz (500 ms) when fast_hz == 0
    int64_t  last_outer_render_qpc_  = 0LL;
    bool     initialized_            = false;
    uint64_t min_drains_fired_       = 0u;
    uint64_t ff_drains_fired_        = 0u;
    uint64_t midtick_min_skips_      = 0u;
    uint64_t outer_skips_            = 0u;

public:
    explicit Rv2DrainMetronome(int64_t qpc_freq = rv2_qpc_freq()) noexcept;

    void reset(int64_t qpc_freq = rv2_qpc_freq()) noexcept;

    // Evaluates outer `CInGameIdler::Render (0x00a3b140)` or `MidTickRender (0x002e8420)`.
    [[nodiscard]] Rv2DrainDecision evaluate(
        int64_t now_qpc,
        bool    in_midtick,
        bool    is_minimized,
        bool    should_pace_fast_forward,
        int32_t fast_hz,
        int64_t fast_pace_interval_qpc,
        uint8_t orig_allow_throttle) noexcept;

    void notify_outer_rendered(int64_t now_qpc) noexcept {
        last_outer_render_qpc_ = now_qpc;
        initialized_           = true;
    }

    [[nodiscard]] uint64_t min_drains_fired() const noexcept { return min_drains_fired_; }
    [[nodiscard]] uint64_t ff_drains_fired() const noexcept { return ff_drains_fired_; }
    [[nodiscard]] uint64_t midtick_min_skips() const noexcept { return midtick_min_skips_; }
    [[nodiscard]] uint64_t outer_skips() const noexcept { return outer_skips_; }
};

// ============================================================================
// Unified MidTick Lightweight Interpolation Scheduler
// ============================================================================

// Unit-speed response of the native ship smoothing law. This observes
// input and paid time only. It never supplies a position, a target or dt.
class Rv2PoseClock {
    std::array<double, 10> periods_{};
    uint32_t count_ = 0, cursor_ = 0;
    int64_t tick_ = -1;
    double elapsed_ = 0.0, lag_ = 9.0;
    double at_start_ = 9.0, travel_sec_ = 0.0;
    double unobserved_ = 1.0;
    double marker_period_ = 0.0, marker_input_ = 0.0;
    double next_pressure_ = 0.0;
    float shown_ = 1.0f;
public:
    void observe(int32_t date_ticks, int32_t subtick, double elapsed, double paid) noexcept;
    void presented(float alpha) noexcept {
        if (alpha >= 0.0f && alpha <= 1.0f) shown_ = alpha;
    }
    [[nodiscard]] double duration_scale(double interval) const noexcept;
    [[nodiscard]] float marker_progress(float alpha) const noexcept;
};

class Rv2MidTickScheduler {
    int64_t  qpc_freq_                        = 10000000LL;
    int64_t  est_snap_cycle_qpc_              = 0LL; // Unified snapshot-to-snapshot publish interval EWMA [40ms..450ms] driving `alpha`
    int64_t  est_subtick_qpc_                 = 0LL; // Adaptive true normal sub-tick (`subtick 1..3, 5..9`) duration estimate
    int64_t  est_daytick_qpc_                 = 0LL; // Adaptive day-boundary (`subtick == 0` / `DailyUpdate`) duration estimate up to 1.2s
    int64_t  est_ai_subtick_qpc_              = 0LL; // Adaptive mid-day AI (`subtick == 4` / `UpdateAI`) duration estimate up to 1.0s
    int64_t  normal_subtick_origin_qpc_       = 0LL;
    int64_t  daytick_origin_qpc_              = 0LL;
    int64_t  ai_subtick_origin_qpc_           = 0LL;
    int64_t  active_cycle_est_qpc_            = 0LL;
    int64_t  prev_snap_publish_qpc_           = 0LL;
    int64_t  curr_snap_publish_qpc_           = 0LL;
    int64_t  cycle_origin_qpc_                = 0LL; // C0 subtick interpolation origin (anchored at previous rendered frame)
    int64_t  last_frame_qpc_                  = 0LL;
    int64_t  last_render_begin_qpc_           = 0LL; // Actual 3D render start timestamp (`cb_on_idler_render_begin`)
    int64_t  pos0_eval_qpc_                   = 0LL;
    uint64_t last_seen_snap_seq_              = 0u;
    uint64_t last_rendered_snap_              = 0u;
    uint64_t last_cam_hash_                   = 0u;
    float    last_subtick_alpha_              = 0.05f;
    float    last_rendered_alpha_             = -1.0f;
    int64_t  last_dt_frame_qpc_               = 0LL;
    bool     has_active_cycle_                = false;
    bool     in_pos0_cycle_start_             = false;
    bool     daytick_observed_                = false;
    bool     ai_subtick_observed_             = false;
    bool     active_cycle_is_daytick_         = false;
    bool     active_cycle_is_ai_subtick_      = false;
    bool     pending_is_day_boundary_         = false;
    bool     pending_is_ai_subtick_           = false;
    bool     pending_is_intra_subtick_refresh_ = false;
    bool     ease_late_pose_active_           = false;
    bool     staggered_cycle_                 = false;
    Rv2PoseClock pose_clock_{};
    bool     midtick_light_enabled_           = true;

    [[nodiscard]] int64_t effective_cycle_est_qpc() const noexcept;
    [[nodiscard]] float sample_pose(int64_t now, bool paused, int64_t* anchor) const noexcept;

    Rv2FallbackMeshQueueCache    fallback_cache_{};
    Rv2FallbackParticlePassCache particle_pass_cache_{};
    Rv2FallbackParticlePassCache sprite_pass_cache_{};
    Rv2DtConservationTracker     dt_tracker_{};
    Rv2DrainMetronome            drain_metronome_;
    // Test-only: production bridge resets s_native_hulls under fb_cache_lock via reset_native_hull_poses_locked().
    Rv2NativeHullPoses*          attached_native_hulls_ = nullptr;

    uint64_t midtick_light_frames_  = 0u;
    uint64_t full_frames_           = 0u;

public:
    explicit Rv2MidTickScheduler(int64_t qpc_freq = rv2_qpc_freq()) noexcept;
    Rv2PoseClock& pose_clock() noexcept { return pose_clock_; }

    void reset(int64_t qpc_freq = rv2_qpc_freq()) noexcept;
    void invalidate_scene_caches() noexcept;
    // Test-only hook for offline Rv2PipelineController unit tests; production uses reset_native_hull_poses_locked().
    void attach_native_hull_poses(Rv2NativeHullPoses* poses) noexcept { attached_native_hulls_ = poses; }

    // Configures V2.2 Uniform Every-Frame Full-Advancement Mode (`enabled = false`,
    // `MTS_RV2_MIDTICK_LIGHT=0`: `alpha == 1.0f` on every frame, 0 fallback queue capture,
    // 0 `dt` conservation accumulation) vs V2.1 Lightweight MidTick Mode (`enabled = true`).
    void set_midtick_light_enabled(bool enabled) noexcept;
    [[nodiscard]] bool is_midtick_light_enabled() const noexcept { return midtick_light_enabled_; }
    [[nodiscard]] bool should_capture_fallback_queues() const noexcept { return midtick_light_enabled_; }

    void on_snapshot_observed(
        uint64_t snapshot_seq,
        int64_t  publish_qpc,
        bool     is_day_boundary          = false,
        bool     is_ai_subtick            = false,
        bool     is_intra_subtick_refresh = false) noexcept;

    // Binds a snapshot published mid-frame during a `pos0` full frame, refreshes `pos0`'s
    // initial C0 `alpha` (`[0.05..0.50]`) against the updated cycle estimate, and returns
    // the refreshed `alpha` so `pos0` and subsequent `MidTick` frames share one exact slope!
    float notify_pos0_snapshot_published(
        uint64_t snapshot_seq,
        int64_t  publish_qpc,
        bool     is_day_boundary = false,
        bool     is_ai_subtick   = false) noexcept;

    // Icon culling occurs after pose publication and before Render.
    // Sample the current clock without consuming a render or a new pose.
    [[nodiscard]] float icon_alpha_at(int64_t now, bool paused) const noexcept {
        const float a = sample_pose(now, paused, nullptr);
        return staggered_cycle_ && !paused && midtick_light_enabled_ ?
            pose_clock_.marker_progress(a) : a;
    }

    // Re-anchors `pos0` lead at actual 3D render entry (`cb_on_idler_render_begin`) to account
    // for `pos0`'s own heavy prep duration (`max_pos0_lead_qpc = 0.35 * eff_est_qpc`), and
    // monotonically updates lightweight frame `alpha` at the true render start timestamp.
    float refresh_alpha_at_render_begin(int64_t render_now_qpc, bool is_paused) noexcept;
    void  notify_render_begin_qpc(int64_t render_now_qpc) noexcept;

    [[nodiscard]] static bool eval_midtick_light_gate(const Rv2MidTickGateInput& in) noexcept;

    [[nodiscard]] Rv2InterpolationStep compute_frame_step(
        const Rv2MidTickGateInput& gate_in,
        int64_t                    now_qpc,
        uint64_t                   latest_snapshot_seq,
        int64_t                    latest_publish_qpc,
        uint64_t                   camera_view_hash = 0u) noexcept;

    [[nodiscard]] Rv2FallbackMeshQueueCache& fallback_cache() noexcept { return fallback_cache_; }
    [[nodiscard]] const Rv2FallbackMeshQueueCache& fallback_cache() const noexcept { return fallback_cache_; }

    [[nodiscard]] Rv2FallbackParticlePassCache& particle_pass_cache() noexcept { return particle_pass_cache_; }
    [[nodiscard]] const Rv2FallbackParticlePassCache& particle_pass_cache() const noexcept { return particle_pass_cache_; }

    [[nodiscard]] Rv2FallbackParticlePassCache& sprite_pass_cache() noexcept { return sprite_pass_cache_; }
    [[nodiscard]] const Rv2FallbackParticlePassCache& sprite_pass_cache() const noexcept { return sprite_pass_cache_; }

    [[nodiscard]] Rv2DtConservationTracker& dt_tracker() noexcept { return dt_tracker_; }
    [[nodiscard]] const Rv2DtConservationTracker& dt_tracker() const noexcept { return dt_tracker_; }

    [[nodiscard]] Rv2DrainMetronome& drain_metronome() noexcept { return drain_metronome_; }
    [[nodiscard]] const Rv2DrainMetronome& drain_metronome() const noexcept { return drain_metronome_; }

    [[nodiscard]] uint64_t midtick_light_frames() const noexcept { return midtick_light_frames_; }
    [[nodiscard]] uint64_t full_frames() const noexcept { return full_frames_; }
    [[nodiscard]] int64_t estimated_snapshot_cycle_qpc() const noexcept { return est_snap_cycle_qpc_; }
    [[nodiscard]] int64_t estimated_subtick_qpc() const noexcept { return est_subtick_qpc_; }
    [[nodiscard]] int64_t estimated_daytick_qpc() const noexcept { return est_daytick_qpc_; }
    [[nodiscard]] int64_t estimated_ai_subtick_qpc() const noexcept { return est_ai_subtick_qpc_; }
    [[nodiscard]] int64_t last_render_begin_qpc() const noexcept { return last_render_begin_qpc_; }
    [[nodiscard]] float last_rendered_alpha() const noexcept { return last_rendered_alpha_; }
};

} // namespace mts::rv2
