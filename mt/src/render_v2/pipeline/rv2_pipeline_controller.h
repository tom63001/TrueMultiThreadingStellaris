#pragma once

// ============================================================================
// Render Pipeline V2 — Async Triple-Buffered Pipeline & TR_RENDER Controller
// Path: mt/src/render_v2/pipeline/rv2_pipeline_controller.h
//
// CORE ARCHITECTURE:
//   - Lock-free tear-free `Rv2TripleBufferRing` pose snapshot exchange from
//     `TR_0_MAIN` (simulation) to persistent `TR_RENDER` worker thread.
//   - Reliable bounded `Rv2SpscRing` + FIFO backpressure spill queues for
//     mandatory `ShipCreate`/`ShipDestroy`/lifecycle & `Rv2ParticleSpawnEvent`
//     streams (0 silent drops even when intermediate pose snapshots are overwritten).
//   - Topology-aware persistent `TR_RENDER` worker (CCD1 / E-tier offload on
//     9950X3D & Hybrid CPUs, ZERO Clausewitz TLS or mutable engine pointer access).
//   - Pure-COM `ID3D11DeferredContext -> ID3D11CommandList` recording with
//     automatic fallback to `Rv2CommandPacketStream` when `DriverCommandLists==0`.
//   - Exact QPC stage & `TR_0_MAIN || TR_RENDER` overlap telemetry.
// ============================================================================

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif

#include <windows.h>
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <vector>

#include "../schema/rv2_config.h"
#include "../schema/rv2_d3d11_com.h"
#include "../schema/rv2_gpu_abi.h"
#include "../schema/rv2_snapshot.h"
#include "../schema/rv2_telemetry.h"
#include "rv2_cmd_stream.h"
#include "rv2_midtick_scheduler.h"

namespace mts::rv2 {

#ifdef _MSC_VER
#pragma warning(push)
#pragma warning(disable : 4324) // Intentional 64-byte cache-line padding against false sharing
#endif

inline constexpr size_t kRv2LifecycleRingCapacity = 65536u;
inline constexpr size_t kRv2SpawnRingCapacity     = 131072u;

struct Rv2WorkerTopologyInfo {
    uint32_t logical_processors  = 0u;
    uint32_t l3_group_count      = 0u;
    bool     is_asymmetric_l3    = false;
    bool     is_hybrid_pe        = false;
    uint64_t primary_mask        = 0u; // CCD0 (3D V-Cache) or P-cores
    uint64_t offload_mask        = 0u; // CCD1 (frequency CCD) or E-cores
    uint64_t chosen_worker_mask  = 0u;
    int32_t  chosen_thread_prio  = THREAD_PRIORITY_NORMAL;
};

// Pure Win32 KERNEL32 topology planner for `TR_RENDER` (`0` external .cpp link dependency).
[[nodiscard]] Rv2WorkerTopologyInfo plan_tr_render_topology(uint32_t affinity_mode) noexcept;

// Prepared render frame handed atomically from `TR_RENDER` to `TR_0_MAIN`.
struct Rv2PreparedFrame {
    Rv2Generations                        gen{};
    Rv2SimClock                           clock{};
    Rv2GpuCameraCB                        camera_cb{};
    Rv2OpaquePassVersion                  opaque_pass{};
    int32_t                               viewed_system_id = -1;
    int32_t                               zoom_step        = -1;
    uint32_t                              total_nodes      = 0u;
    uint32_t                              visible_nodes    = 0u;
    uint32_t                              active_buckets   = 0u;
    uint32_t                              fallback_nodes   = 0u;
    uint32_t                              recorded_draws   = 0u;
    Rv2RecordMode                         record_mode      = Rv2RecordMode::Inactive;

    // Shared-clock QPC endpoints from producer & TR_RENDER worker
    int64_t                               publish_qpc      = 0;
    int64_t                               worker_begin_qpc = 0;
    int64_t                               worker_end_qpc   = 0;

    // Per-frame pre-packed CB1 256B-slice ring & full indirect args slab uploaded immediately prior to ExecuteCommandList
    std::vector<uint8_t>                      packed_cb1_ring;
    std::vector<Rv2DrawIndexedInstancedArgs>  packed_indirect_slab;
    std::vector<Rv2GpuSceneInstance>      packed_instances;
    std::vector<Rv2GpuBucketDesc>         packed_buckets;
    std::vector<Rv2DrawIndexedInstancedArgs> indirect_args;
    std::vector<Rv2GpuEmitterParams>      packed_emitters;
    std::vector<Rv2LifecycleEvent>        lifecycle_events;
    std::vector<Rv2ParticleSpawnEvent>    spawn_events;

    // Pass 0 (Opaque) & Pass 1 (Trans+Particles) recorded CommandLists or fallback packet streams
    com::Rv2ComPtr<com::Rv2ID3D11CommandList> opaque_cmd_list;
    com::Rv2ComPtr<com::Rv2ID3D11CommandList> fx_cmd_list;
    Rv2CommandPacketStream                    opaque_packets;
    Rv2CommandPacketStream                    fx_packets;

    bool                                  events_submitted = false;
    bool                                  opaque_submitted = false;
    bool                                  fx_submitted     = false;

    void release_command_lists() noexcept {
        opaque_cmd_list.reset();
        fx_cmd_list.reset();
    }

    void clear_all() noexcept {
        release_command_lists();
        opaque_packets.clear();
        fx_packets.clear();
        packed_instances.clear();
        packed_buckets.clear();
        indirect_args.clear();
        packed_cb1_ring.clear();
        packed_indirect_slab.clear();
        packed_emitters.clear();
        lifecycle_events.clear();
        spawn_events.clear();
        total_nodes      = 0u;
        visible_nodes    = 0u;
        active_buckets   = 0u;
        fallback_nodes   = 0u;
        recorded_draws   = 0u;
        opaque_pass      = {};
        record_mode      = Rv2RecordMode::Inactive;
        publish_qpc      = 0;
        worker_begin_qpc = 0;
        worker_end_qpc   = 0;
        events_submitted = false;
        opaque_submitted = false;
        fx_submitted     = false;
    }
};

// Optional custom GPU backend hook (for CUTOVERLAP integration of GPUSCENE & GPUFX shaders).
struct Rv2RenderBackendCallbacks {
    void* user_ctx = nullptr;
    HRESULT (*record_opaque_pass)(
        void*                         user_ctx,
        com::Rv2ID3D11DeviceContext*  ctx,
        const Rv2PreparedFrame&       frame,
        uint32_t*                     io_draw_count) noexcept = nullptr;
    HRESULT (*record_fx_pass)(
        void*                         user_ctx,
        com::Rv2ID3D11DeviceContext*  ctx,
        const Rv2PreparedFrame&       frame,
        uint32_t*                     io_draw_count) noexcept = nullptr;
};

// Callback invoked on `TR_0_MAIN` when mandatory events in a prepared frame are retired/submitted.
using Rv2EventRetireCallback = void (*)(
    void*                            user_ctx,
    const Rv2LifecycleEvent*         lifecycle_data,
    size_t                           lifecycle_count,
    const Rv2ParticleSpawnEvent*     spawn_data,
    size_t                           spawn_count) noexcept;

struct Rv2OverlapSummary {
    uint64_t frame_count                = 0u;
    int64_t  total_sim_qpc              = 0;
    int64_t  total_worker_qpc           = 0;
    int64_t  per_frame_overlap_qpc      = 0;
    int64_t  merged_sim_qpc             = 0;
    int64_t  merged_worker_qpc          = 0;
    int64_t  merged_overlap_qpc         = 0;
    double   per_frame_overlap_pct      = 0.0; // 100 * per_frame_overlap_qpc / total_worker_qpc
    double   merged_timeline_overlap_pct = 0.0; // 100 * merged_overlap_qpc / merged_worker_qpc
};

struct Rv2PipelineStats {
    uint64_t snapshots_published        = 0u;
    uint64_t snapshots_consumed         = 0u;
    uint64_t snapshots_superseded       = 0u;
    uint64_t bucket_only_publishes      = 0u;
    uint64_t worker_nodes_packed        = 0u;
    uint64_t prepared_frames_built      = 0u;
    uint64_t prepared_frames_submitted  = 0u;
    uint64_t prepared_frames_superseded = 0u;
    uint64_t lifecycle_pushed           = 0u;
    uint64_t lifecycle_applied_worker   = 0u;
    uint64_t lifecycle_retired_submit   = 0u;
    uint64_t spawns_pushed              = 0u;
    uint64_t spawns_processed_worker    = 0u;
    uint64_t spawns_retired_submit      = 0u;
    uint64_t lifecycle_invalidated      = 0u;
    uint64_t spawns_invalidated         = 0u;
    bool     reset_failed               = false;
    uint64_t backpressure_hits          = 0u;
    uint64_t backpressure_spill_degrades = 0u;
    uint64_t ring_overflow_drops        = 0u; // Must remain 0!
    uint64_t deferred_cl_recorded       = 0u;
    uint64_t fallback_packets_replayed  = 0u;
    uint64_t deferred_ctx_degradations  = 0u;
    uint64_t scene_switch_clears        = 0u;
    uint64_t device_resets              = 0u;
    uint32_t worker_live_ships          = 0u;
    uint32_t worker_live_emitters       = 0u;
    DWORD    worker_thread_id           = 0u;
    Rv2RecordMode active_record_mode    = Rv2RecordMode::Inactive;
};

class Rv2PipelineController {
public:
    Rv2PipelineController() noexcept;
    ~Rv2PipelineController() noexcept;

    Rv2PipelineController(const Rv2PipelineController&) = delete;
    Rv2PipelineController& operator=(const Rv2PipelineController&) = delete;

    // Initialize configuration, pre-reserve triple buffers, and optionally start `TR_RENDER`.
    bool initialize(const Rv2Config& cfg, bool start_worker_immediately = true, bool trace_slices = false);
    [[nodiscard]] const Rv2SliceTrace<>* slice_trace() const noexcept { return slice_trace_.get(); }

    // Attach or replace pure-COM D3D11 device; queries `D3D11_FEATURE_THREADING` and creates
    // `ID3D11DeferredContext` + dynamic staging buffers when `DriverCommandLists != 0`.
    bool attach_device(
        com::Rv2ID3D11Device* dev,
        bool                  force_disable_driver_command_lists = false) noexcept;

    // Configure per-bucket pure-COM D3D11 draw bindings & optional pass render targets
    // (safe to update across frames; synchronized via generation lock with `TR_RENDER`).
    void set_bucket_draw_bindings(
        const Rv2BucketDrawBinding* bindings,
        size_t                      count,
        const Rv2PassTargetBinding* opt_pass_target = nullptr);

    void set_render_backend_callbacks(const Rv2RenderBackendCallbacks& cbs) noexcept;
    void set_event_retire_callback(Rv2EventRetireCallback cb, void* user_ctx) noexcept;

    // Optional artificial worker compute delay (in microseconds) for deterministic synthetic
    // timeline overlap benchmarking without altering functional staging or CommandList recording.
    void set_synthetic_worker_prep_us(uint32_t prep_us) noexcept {
        synthetic_worker_prep_us_.store(prep_us, std::memory_order_relaxed);
    }

    // Dynamic runtime enable/disable (`MTS_RV2_ENABLE=0` clean drain & fallback).
    void set_enabled(bool enabled, uint32_t drain_timeout_ms = 500u) noexcept;
    [[nodiscard]] bool is_enabled() const noexcept {
        return enabled_.load(std::memory_order_acquire) && !fallback_latch_.is_tripped();
    }

    // Start / stop persistent `TR_RENDER` worker thread.
    bool start_worker() noexcept;
    // On a timed-out join, retain ownership of the live thread, its storage and COM references.
    // Rejoin before reinitializing or destroying this object. Process termination never waits.
    bool shutdown(bool process_terminating = false, uint32_t timeout_ms = 2000u) noexcept;

    // Bounded synchronous barrier waiting until `TR_RENDER` finishes all currently queued work.
    bool drain_worker_bounded(uint32_t timeout_ms = 500u) noexcept;

    // ========================================================================
    // Simulation Producer API (`TR_0_MAIN`, Wait-Free Snapshot + Reliable Events)
    // ========================================================================

    void begin_sim_slice(int64_t now_qpc = rv2_qpc_now(),
                         Rv2SliceKind kind = Rv2SliceKind::AdvanceTick) noexcept;
    void end_sim_slice(int64_t now_qpc = rv2_qpc_now()) noexcept;

    [[nodiscard]] Rv2SceneSnapshot& begin_snapshot_write() noexcept;
    uint64_t publish_snapshot(int64_t publish_qpc = rv2_qpc_now()) noexcept;

    // Zero-node-copy fast producer for external GPU-compute scene rendering (`Rv2GpuSceneRenderer`):
    // copies ONLY scalar clock/camera/generation metadata and `buckets` (< 3 KiB), eliminating
    // `2 x 5.4 MiB/frame` main-thread `Rv2GpuPoseInput` copies and worker CPU pose packing while
    // immediately waking `TR_RENDER` to record the multi-bucket `ID3D11CommandList` in parallel.
    uint64_t publish_bucket_metadata_for_overlap(
        const Rv2SceneSnapshot& full_snap,
        float                   interp_alpha,
        bool                    is_paused,
        bool                    is_midtick,
        int64_t                 publish_qpc = rv2_qpc_now()) noexcept;

    // Mandatory non-droppable lifecycle & particle spawn producers (backpressure + FIFO spill; 0 loss).
    void push_lifecycle_event(const Rv2LifecycleEvent& ev);
    void push_ship_create(uint32_t entity_handle, uint32_t empire_id = 0u, uint32_t bucket_id = 0u);
    void push_ship_destroy(uint32_t entity_handle);
    void push_particle_spawn(const Rv2ParticleSpawnEvent& ev);
    void push_particle_spawns(const Rv2ParticleSpawnEvent* events, size_t count);

    // Explicit generational invalidation transitions
    uint64_t notify_scene_switch(int32_t new_viewed_system_id);
    // Synchronous scene-switch barrier: pauses & drains TR_RENDER, invalidates all 3
    // prepared CommandList slots, resets triple-buffer snapshot & event rings cleanly.
    // Returns 0 on timeout. The pipeline stays unavailable until a full initialize().
    uint64_t flush_scene_switch(int32_t new_viewed_system_id, uint32_t drain_timeout_ms = 500u) noexcept;
    bool notify_device_reset(
        com::Rv2ID3D11Device* new_dev = nullptr,
        bool                  force_disable_driver_command_lists = false,
        uint32_t              drain_timeout_ms = 500u) noexcept;

    // Wakes `TR_RENDER` to drain pending SPSC rings even when no new snapshot is published
    // (e.g., on `S6R5b` 4 Hz minimized drain frames).
    void request_async_drain() noexcept;

    // ========================================================================
    // Main-Thread Render Submission & Lightweight MidTick Interpolation (`TR_0_MAIN`)
    // ========================================================================

    // Acquires latest `Rv2PreparedFrame` if available and extracts its pre-recorded
    // opaque `ID3D11CommandList` (without executing it inside the controller) so an
    // external GPU compute/scene renderer (`Rv2GpuSceneRenderer`) can run fresh live-camera
    // compute culling first and then execute the `ID3D11CommandList` inside its state guard.
    // Still retires mandatory events once and records full QPC overlap telemetry!
    struct AcquiredOpaqueCommandList {
        com::Rv2ComPtr<com::Rv2ID3D11CommandList> cmd_list;
        uint64_t                                  scene_gen    = 0u;
        uint64_t                                  device_gen   = 0u;
        uint64_t                                  resource_gen = 0u;
        uint64_t                                  snapshot_seq = 0u;
        uint32_t                                  recorded_draws = 0u;
        Rv2OpaquePassVersion                      opaque_pass{};
        bool                                      fresh        = false;
    };

    bool acquire_prepared_opaque_cl(
        bool                       is_midtick,
        bool                       is_paused,
        AcquiredOpaqueCommandList* out_cl,
        Rv2FrameTelemetry*         out_telemetry = nullptr) noexcept;

    // Acquires latest `Rv2PreparedFrame` if available and submits GPU commands onto `imm_ctx`
    // (`ExecuteCommandList` in native mode or packet stream replay in fallback mode),
    // saving/restoring `ImmediateContext` state and invalidating `sgfx_ctx` cache slots.
    bool submit_prepared_frame(
        com::Rv2ID3D11DeviceContext* imm_ctx,
        void*                        sgfx_ctx          = nullptr,
        bool                         is_midtick        = false,
        float                        override_alpha    = -1.0f,
        float                        override_dt_real  = -1.0f,
        bool                         is_paused         = false,
        Rv2FrameTelemetry*           out_telemetry     = nullptr) noexcept;

    // Read-only access to the most recently submitted prepared frame on `TR_0_MAIN`.
    [[nodiscard]] const Rv2PreparedFrame* current_submitted_frame() const noexcept;

    // Accessors
    [[nodiscard]] Rv2MidTickScheduler& midtick_scheduler() noexcept { return midtick_sched_; }
    [[nodiscard]] const Rv2MidTickScheduler& midtick_scheduler() const noexcept { return midtick_sched_; }

    [[nodiscard]] Rv2FallbackLatch& fallback_latch() noexcept { return fallback_latch_; }
    [[nodiscard]] const Rv2FallbackLatch& fallback_latch() const noexcept { return fallback_latch_; }

    [[nodiscard]] const Rv2TelemetryRing<4096>& telemetry_ring() const noexcept { return *telemetry_ring_; }
    void reset_telemetry() noexcept {
        if (telemetry_ring_) telemetry_ring_->reset();
    }
    [[nodiscard]] Rv2OverlapSummary compute_timeline_overlap_summary() const noexcept;

    [[nodiscard]] Rv2PipelineStats stats() const noexcept;
    [[nodiscard]] const Rv2WorkerTopologyInfo& worker_topology() const noexcept { return topo_info_; }
    [[nodiscard]] const com::Rv2FeatureDataThreading& threading_caps() const noexcept { return threading_caps_; }
    [[nodiscard]] bool is_worker_running() const noexcept {
        return worker_running_.load(std::memory_order_acquire);
    }
    [[nodiscard]] uint64_t current_scene_gen() const noexcept {
        return scene_gen_.load(std::memory_order_acquire);
    }
    [[nodiscard]] uint64_t current_device_gen() const noexcept {
        return device_gen_.load(std::memory_order_acquire);
    }
    [[nodiscard]] size_t pending_mandatory_events_approx() const noexcept;
    [[nodiscard]] std::vector<uint32_t> snapshot_worker_live_ships() noexcept;

    // GPU resource views created by controller (for external shaders / verification readback)
    [[nodiscard]] com::Rv2ID3D11Buffer* gpu_camera_cb() const noexcept { return gpu_camera_cb_.get(); }
    [[nodiscard]] com::Rv2ID3D11Buffer* gpu_instance_buffer() const noexcept { return gpu_instance_sb_.get(); }
    [[nodiscard]] com::Rv2ID3D11ShaderResourceView* gpu_instance_srv() const noexcept { return gpu_instance_srv_.get(); }
    [[nodiscard]] com::Rv2ID3D11Buffer* gpu_indirect_args_buffer() const noexcept { return gpu_indirect_args_.get(); }

private:
    uint64_t publish_slot(int64_t publish_qpc, bool new_pose) noexcept;
    template <typename T, size_t CapPow2>
    struct ReliableEventChannel {
        Rv2SpscRing<T, CapPow2> ring{};
        SRWLOCK                 spill_lock = SRWLOCK_INIT;
        std::vector<T>          spill{};
        size_t                  spill_head = 0u;
        std::atomic<uint64_t>   spill_count{0u};
        std::atomic<uint64_t>   total_pushed{0u};
        std::atomic<uint64_t>   backpressure_hits{0u};
        std::atomic<uint64_t>   spill_degrades{0u};

        void reset_quiescent() noexcept {
            ring.clear_consumer_side();
            AcquireSRWLockExclusive(&spill_lock);
            spill.clear();
            spill_head = 0u;
            spill_count.store(0u, std::memory_order_release);
            ReleaseSRWLockExclusive(&spill_lock);
        }

        [[nodiscard]] size_t pending_total_approx() const noexcept {
            return ring.pending_approx() + static_cast<size_t>(spill_count.load(std::memory_order_acquire));
        }
    };

    struct SimInterval {
        int64_t begin_qpc = 0;
        int64_t end_qpc   = 0;
    };

    static DWORD WINAPI worker_thread_entry(LPVOID param) noexcept;
    void worker_loop() noexcept;
    void worker_process_iteration(bool has_new_snapshot) noexcept;
    void worker_pack_and_record(
        const Rv2SceneSnapshot& snap,
        Rv2PreparedFrame&       slot,
        bool                    pulse_clear_particles) noexcept;

    template <typename T, size_t CapPow2>
    void push_reliable_batch(ReliableEventChannel<T, CapPow2>& ch, const T* items, size_t count);

    template <typename T, size_t CapPow2>
    size_t drain_reliable_all(ReliableEventChannel<T, CapPow2>& ch, std::vector<T>& out);

    bool pause_for_reset(uint32_t timeout_ms) noexcept;
    void count_invalidated_events(bool include_queued) noexcept;
    void wake_worker() noexcept;
    void release_device_resources_locked() noexcept;
    bool create_device_resources_locked(
        com::Rv2ID3D11Device* dev,
        bool                  force_disable_driver_command_lists) noexcept;

    Rv2Config                  cfg_{};
    Rv2FallbackLatch           fallback_latch_{};
    Rv2MidTickScheduler        midtick_sched_{};
    Rv2WorkerTopologyInfo      topo_info_{};

    std::atomic<bool>          initialized_{false};
    std::atomic<bool>          enabled_{false};
    std::atomic<bool>          stopping_{false};
    std::atomic<bool>          worker_paused_{false};
    std::atomic<bool>          reset_failed_{false};
    bool                       worker_released_{true}; // guarded by cv_lock_
    std::atomic<bool>          worker_running_{false};
    std::atomic<DWORD>         worker_tid_{0u};
    HANDLE                     worker_thread_{nullptr};

    SRWLOCK                    cv_lock_  = SRWLOCK_INIT;
    CONDITION_VARIABLE         work_cv_  = CONDITION_VARIABLE_INIT;
    CONDITION_VARIABLE         done_cv_  = CONDITION_VARIABLE_INIT;
    std::atomic<uint64_t>      wake_gen_{0u};
    std::atomic<uint64_t>      done_gen_{0u};

    std::atomic<uint64_t>      scene_gen_{1u};
    std::atomic<uint64_t>      device_gen_{0u};
    std::atomic<uint64_t>      resource_gen_{1u};
    int32_t                    active_viewed_sys_{-1};

    // Sim -> TR_RENDER wait-free snapshot triple buffer & mandatory event channels
    Rv2TripleBufferRing                                              snapshot_ring_{};
    ReliableEventChannel<Rv2LifecycleEvent, kRv2LifecycleRingCapacity> lifecycle_ch_{};
    ReliableEventChannel<Rv2ParticleSpawnEvent, kRv2SpawnRingCapacity> spawn_ch_{};

    // TR_RENDER -> TR_0_MAIN atomic prepared-frame triple buffer
    static constexpr uint32_t kPrepIndexMask = 0x3u;
    static constexpr uint32_t kPrepDirtyBit  = 0x4u;
    std::array<Rv2PreparedFrame, 3> prep_slots_{};
    alignas(64) uint32_t            prep_write_idx_{0u};
    alignas(64) std::atomic<uint32_t> prep_shared_{1u};
    alignas(64) uint32_t            prep_submit_idx_{2u};
    bool                            has_submitted_slot_{false};

    struct WorkerAffineScratch {
        Rv2Float4 r0{};
        Rv2Float4 r1{};
        Rv2Float4 r2{};
        float     approx_scale = 1.0f;
    };
    struct WorkerSurvivingRef {
        uint32_t node_idx    = 0u;
        uint32_t bucket_slot = 0u;
    };

    // Worker-owned persistent state (touched ONLY by TR_RENDER or while worker_paused_/stopped)
    uint64_t                        worker_last_scene_gen_{0u};
    uint64_t                        worker_last_snap_seq_{0u};
    uint32_t                        worker_particle_serial_{1u};
    bool                            worker_clear_particles_pending_{false};
    std::vector<uint32_t>           worker_live_ships_;
    std::vector<uint32_t>           worker_live_emitters_;
    std::vector<Rv2LifecycleEvent>  worker_rescued_lifecycle_;
    std::vector<Rv2ParticleSpawnEvent> worker_rescued_spawns_;
    std::vector<WorkerAffineScratch> worker_world_mats_;
    std::vector<WorkerSurvivingRef>  worker_surviving_refs_;
    std::vector<uint32_t>            worker_bucket_counts_;
    std::vector<uint32_t>            worker_bucket_cursors_;
    std::vector<int32_t>             worker_fast_bucket_lut_;
    std::vector<uint8_t>             worker_cb1_ring_scratch_;
    std::vector<Rv2DrawIndexedInstancedArgs> worker_indirect_scratch_;

    // Pure-COM D3D11 device & worker recording resources
    SRWLOCK                                           binding_lock_ = SRWLOCK_INIT;
    std::vector<Rv2BucketDrawBinding>                 bucket_bindings_;
    Rv2PassTargetBinding                              pass_target_{};
    Rv2RenderBackendCallbacks                         backend_cbs_{};
    Rv2EventRetireCallback                            retire_cb_{nullptr};
    void*                                             retire_cb_ctx_{nullptr};

    com::Rv2FeatureDataThreading                      threading_caps_{};
    bool                                              has_cb_offsetting_{false};
    std::atomic<uint32_t>                             record_mode_{static_cast<uint32_t>(Rv2RecordMode::Inactive)};
    com::Rv2ComPtr<com::Rv2ID3D11Device>              device_;
    com::Rv2ComPtr<com::Rv2ID3D11DeviceContext>       deferred_ctx_;
    com::Rv2ComPtr<Rv2ID3D11DeviceContext1>           deferred_ctx1_;
    com::Rv2ComPtr<com::Rv2ID3D11Buffer>              gpu_camera_cb_;
    com::Rv2ComPtr<com::Rv2ID3D11Buffer>              gpu_bucket_cb_b1_;
    com::Rv2ComPtr<com::Rv2ID3D11Buffer>              gpu_instance_sb_;
    com::Rv2ComPtr<com::Rv2ID3D11ShaderResourceView>  gpu_instance_srv_;
    com::Rv2ComPtr<com::Rv2ID3D11Buffer>              gpu_spawn_sb_;
    com::Rv2ComPtr<com::Rv2ID3D11ShaderResourceView>  gpu_spawn_srv_;
    com::Rv2ComPtr<com::Rv2ID3D11Buffer>              gpu_indirect_args_;
    uint32_t                                          gpu_instance_cap_{0u};
    uint32_t                                          gpu_bucket_cap_{0u};
    uint32_t                                          gpu_spawn_cap_{0u};

    // QPC simulation slice & frame telemetry tracking
    int64_t                                           active_sim_begin_qpc_{0};
    int64_t                                           last_submit_display_qpc_{0};
    uint64_t                                          submitted_frame_seq_{0u};
    static constexpr size_t                           kRecentSimSlices = 64u;
    std::array<SimInterval, kRecentSimSlices>         recent_sim_slices_{};
    size_t                                            recent_sim_cursor_{0u};
    size_t                                            recent_sim_count_{0u};
    std::unique_ptr<Rv2TelemetryRing<4096>>           telemetry_ring_;
    std::unique_ptr<Rv2SliceTrace<>>                   slice_trace_;
    Rv2SliceKind                                       main_slice_kind_{Rv2SliceKind::AdvanceTick};

    // Atomic counters
    std::atomic<uint32_t>                             synthetic_worker_prep_us_{0u};
    std::atomic<uint64_t>                             stat_bucket_only_publishes_{0u};
    std::atomic<uint64_t>                             stat_worker_nodes_packed_{0u};
    std::atomic<uint64_t>                             stat_prepared_built_{0u};
    std::atomic<uint64_t>                             stat_prepared_submitted_{0u};
    std::atomic<uint64_t>                             stat_prepared_superseded_{0u};
    std::atomic<uint64_t>                             stat_lifecycle_worker_{0u};
    std::atomic<uint64_t>                             stat_lifecycle_retired_{0u};
    std::atomic<uint64_t>                             stat_spawns_worker_{0u};
    std::atomic<uint64_t>                             stat_spawns_retired_{0u};
    std::atomic<uint64_t>                             stat_lifecycle_invalidated_{0u};
    std::atomic<uint64_t>                             stat_spawns_invalidated_{0u};
    std::atomic<uint64_t>                             stat_deferred_cl_recorded_{0u};
    std::atomic<uint64_t>                             stat_fallback_replayed_{0u};
    std::atomic<uint64_t>                             stat_deferred_degradations_{0u};
    std::atomic<uint64_t>                             stat_scene_clears_{0u};
    std::atomic<uint64_t>                             stat_device_resets_{0u};
    std::atomic<uint32_t>                             stat_live_ships_{0u};
    std::atomic<uint32_t>                             stat_live_emitters_{0u};
};

#ifdef _MSC_VER
#pragma warning(pop)
#endif

} // namespace mts::rv2
