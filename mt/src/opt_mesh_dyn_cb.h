#pragma once

// ============================================================================
// Production Module: Mesh-Only Dynamic Constant Buffer (`opt_mesh_dyn_cb`)
// Wave 1.5 Rework (`r1-mesh`) — Windows x64 Stellaris v4.6.2 "Corona Borealis" (9281)
//
// NON-NEGOTIABLE INVARIANTS:
//   1. STRICT PE IMPORT HYGIENE:
//      Zero static linkage to d3d11.lib, dxgi.lib, or dxguid.lib.
//      100% pure COM typed vtable struct dispatch + inline constexpr GUID; only KERNEL32.dll APIs.
//   2. STRICT VERSION & SINGLE-VARIABLE SCOPE:
//      Only activates on Windows x64 Stellaris v4.6.2 (9281) (`TimeDateStamp = 0x6b12a621`,
//      `SizeOfImage = 0x03a68000`) when `MTS_OPT_MESH_DYN_CB=1` (missing-key default: `false`).
//      Executes 0-hook safe passthrough on Stellaris v3.14.1592653 (b9c5) and unknown binaries
//      even when `MTS_OPT_MESH_DYN_CB=1` is explicitly set.
//      Only optimizes the Mesh per-object constant buffer (`b1`, 56 floats = 224 B -> 256 B
//      aligned ring slices via `ID3D11DeviceContext1::VS/PSSetConstantBuffers1`) inside
//      `CPdxMeshObject::DrawBatch (0x01c45740)`.
//   3. ZERO RAW OFFSETS & ZERO PASSTHROUGH OUT-OF-BOUNDS READS:
//      All engine struct fields are read exclusively through generated `mts::sdk::gen::win64_v462_9281`
//      layouts (`SGfxConstantBufferLayout`, `SGfxContextLayout`, `SGfxMasterDeviceLayout`,
//      `CInGameIdlerLayout`). Every passthrough path reads ZERO bytes from `data`, performs
//      ZERO redundant shadow copies, and immediately invalidates any prior `RingSlice` state.
//   4. LOCK-FREE THREAD SAFETY & DISPATCH TABLE `[0x02a42af0]` OWNERSHIP STATE MACHINE:
//      `main_tid_` is atomically bound only at authoritative main-render-thread entry points
//      (immune to worker-thread preemption); all cross-thread telemetry counters are lock-free
//      `std::atomic<uint64_t>`. Real-time verification of `[0x02a42af0]` at every batch/present/
//      reset boundary and before every ring write guarantees immediate passthrough on ownership
//      loss and strictly forbids overwriting any foreign/third-party function pointer.
// ============================================================================

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif

#include <windows.h>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <vector>

#include "mt_module.h"

namespace mts::mesh_cb {

// ============================================================================
// Pure COM D3D11 / D3D11.1 ABI Declarations (0 external headers / 0 .lib imports)
// Compile-time cross-checked against <d3d11_1.h> in test_mesh_dyn_cb.cpp.
// ============================================================================

// MIDL_INTERFACE("bb2c6faa-b5fb-4082-8e6b-388b8cfa90e1") ID3D11DeviceContext1
inline constexpr GUID kIID_ID3D11DeviceContext1 = {
    0xbb2c6faau,
    0xb5fbu,
    0x4082u,
    { 0x8eu, 0x6bu, 0x38u, 0x8bu, 0x8cu, 0xfau, 0x90u, 0xe1u }
};

namespace d3d_const {

// D3D11_USAGE
inline constexpr uint32_t kUsageDefault   = 0u;
inline constexpr uint32_t kUsageImmutable = 1u;
inline constexpr uint32_t kUsageDynamic   = 2u;
inline constexpr uint32_t kUsageStaging   = 3u;

// D3D11_BIND_FLAG
inline constexpr uint32_t kBindVertexBuffer   = 0x1u;
inline constexpr uint32_t kBindIndexBuffer    = 0x2u;
inline constexpr uint32_t kBindConstantBuffer = 0x4u;
inline constexpr uint32_t kBindShaderResource = 0x8u;

// D3D11_CPU_ACCESS_FLAG
inline constexpr uint32_t kCpuAccessWrite = 0x10000u;
inline constexpr uint32_t kCpuAccessRead  = 0x20000u;

// D3D11_MAP
inline constexpr uint32_t kMapRead             = 1u;
inline constexpr uint32_t kMapWrite            = 2u;
inline constexpr uint32_t kMapReadWrite        = 3u;
inline constexpr uint32_t kMapWriteDiscard     = 4u;
inline constexpr uint32_t kMapWriteNoOverwrite = 5u;

// D3D11_DEVICE_CONTEXT_TYPE
inline constexpr uint32_t kContextImmediate = 0u;
inline constexpr uint32_t kContextDeferred  = 1u;

// D3D11_FEATURE
inline constexpr uint32_t kFeatureD3d11Options = 5u;

// Common Shader Constant Buffer Slots
inline constexpr uint32_t kCommonShaderCbSlotCount = 14u;

// Mesh b1 constant geometry: 56 floats = 224 B payload -> 16 float4 constants = 256 B slice
inline constexpr uint32_t kMeshB1Floats        = 56u;
inline constexpr uint32_t kMeshB1PayloadBytes  = 224u;
inline constexpr uint32_t kCbAlignBytes        = 256u;
inline constexpr uint32_t kCbAlignConstants    = 16u;
inline constexpr uint32_t kMeshB1PadZeroBytes  = kCbAlignBytes - kMeshB1PayloadBytes; // 32 B

// DXGI Device-Removed / Reset HRESULTs
inline constexpr HRESULT kDxgiErrorDeviceRemoved = static_cast<HRESULT>(0x887A0005u);
inline constexpr HRESULT kDxgiErrorDeviceHung    = static_cast<HRESULT>(0x887A0006u);
inline constexpr HRESULT kDxgiErrorDeviceReset   = static_cast<HRESULT>(0x887A0007u);

// Exact COM Vtable Indices (cross-checked in test_mesh_dyn_cb.cpp)
inline constexpr size_t kVtQueryInterface             = 0u;
inline constexpr size_t kVtAddRef                     = 1u;
inline constexpr size_t kVtRelease                    = 2u;
inline constexpr size_t kVtDevCreateBuffer            = 3u;
inline constexpr size_t kVtDevCheckFeatureSupport     = 33u;
inline constexpr size_t kVtDevGetDeviceRemovedReason  = 39u;

inline constexpr size_t kVtCtxGetDevice               = 3u;
inline constexpr size_t kVtCtxVSSetConstantBuffers    = 7u;
inline constexpr size_t kVtCtxDrawIndexed             = 12u;
inline constexpr size_t kVtCtxDraw                    = 13u;
inline constexpr size_t kVtCtxMap                     = 14u;
inline constexpr size_t kVtCtxUnmap                   = 15u;
inline constexpr size_t kVtCtxPSSetConstantBuffers    = 16u;
inline constexpr size_t kVtCtxCopySubresourceRegion   = 46u;
inline constexpr size_t kVtCtxCopyResource            = 47u;
inline constexpr size_t kVtCtxUpdateSubresource       = 48u;
inline constexpr size_t kVtCtxVSGetConstantBuffers    = 72u;
inline constexpr size_t kVtCtxPSGetConstantBuffers    = 77u;
inline constexpr size_t kVtCtxGetType                 = 112u;

inline constexpr size_t kVtCtx1CopySubresourceRegion1 = 115u;
inline constexpr size_t kVtCtx1VSSetConstantBuffers1  = 119u;
inline constexpr size_t kVtCtx1PSSetConstantBuffers1  = 123u;
inline constexpr size_t kVtCtx1VSGetConstantBuffers1  = 125u;
inline constexpr size_t kVtCtx1PSGetConstantBuffers1  = 129u;

} // namespace d3d_const

struct ComBufferDesc {
    uint32_t ByteWidth           = 0u;
    uint32_t Usage               = 0u;
    uint32_t BindFlags           = 0u;
    uint32_t CPUAccessFlags      = 0u;
    uint32_t MiscFlags           = 0u;
    uint32_t StructureByteStride = 0u;
};
static_assert(sizeof(ComBufferDesc) == 24, "ComBufferDesc must match D3D11_BUFFER_DESC (24 B)");

struct ComSubresourceData {
    const void* pSysMem          = nullptr;
    uint32_t    SysMemPitch      = 0u;
    uint32_t    SysMemSlicePitch = 0u;
};

struct ComMappedSubresource {
    void*    pData      = nullptr;
    uint32_t RowPitch   = 0u;
    uint32_t DepthPitch = 0u;
};
static_assert(sizeof(ComMappedSubresource) == 16, "ComMappedSubresource must match D3D11_MAPPED_SUBRESOURCE (16 B)");

struct ComBox {
    uint32_t left   = 0u;
    uint32_t top    = 0u;
    uint32_t front  = 0u;
    uint32_t right  = 0u;
    uint32_t bottom = 1u;
    uint32_t back   = 1u;
};
static_assert(sizeof(ComBox) == 24, "ComBox must match D3D11_BOX (24 B)");

struct ComFeatureDataD3d11Options {
    int32_t OutputMergerLogicOp                    = 0;
    int32_t UAVOnlyRenderingForcedSampleCount      = 0;
    int32_t DiscardAPIsSeenByDriver                = 0;
    int32_t FlagsForUpdateAndCopySeenByDriver      = 0;
    int32_t ClearView                              = 0;
    int32_t CopyWithOverlap                        = 0;
    int32_t ConstantBufferPartialUpdate            = 0;
    int32_t ConstantBufferOffsetting               = 0;
    int32_t MapNoOverwriteOnDynamicConstantBuffer  = 0;
    int32_t MapNoOverwriteOnDynamicBufferSRV       = 0;
    int32_t MultisampleRTVWithForcedSampleCountOne = 0;
    int32_t SAD4ShaderInstructions                 = 0;
    int32_t ExtendedDoublesShaderInstructions      = 0;
    int32_t ExtendedResourceSharing                = 0;
};
static_assert(sizeof(ComFeatureDataD3d11Options) == 56, "ComFeatureDataD3d11Options must be 56 B");

struct alignas(16) PaddedB1Slice256 {
    uint8_t payload[d3d_const::kMeshB1PayloadBytes];
    uint8_t zero_pad[d3d_const::kMeshB1PadZeroBytes];
};
static_assert(sizeof(PaddedB1Slice256) == d3d_const::kCbAlignBytes, "PaddedB1Slice256 must be 256 B");

// ============================================================================
// Unified 7-Class D3D11 Resource Creation Taxonomy
// ============================================================================
enum class W1D3dResClass : uint8_t {
    CB        = 0,
    VB        = 1,
    IB        = 2,
    BUF_OTHER = 3,
    TEXTURE   = 4,
    SRV       = 5,
    SHADER    = 6,
    COUNT     = 7
};

enum class W1CbSubClass : uint8_t {
    NONE           = 0,
    CB_DYN_224_256 = 1,
    CB_DYN_RING    = 2,
    CB_OTHER       = 3
};

W1D3dResClass classify_d3d11_buffer_desc(
    uint32_t      byte_width,
    uint32_t      usage,
    uint32_t      bind_flags,
    W1CbSubClass* out_cb_sub = nullptr) noexcept;

// Engine Gfx callback function pointer signatures (Windows x64 __fastcall, opaque void* engine structs)
using FnGfxMeshDrawBatch  = void    (__fastcall*)(void* renderer, void* cam, int32_t pass, uint8_t arg4, uint8_t is_trans);
using FnGfxUpdateCB       = void    (__fastcall*)(void* gfx_ctx, void* cb_obj, const void* data, int32_t float_count);
using FnGfxSetCB          = void    (__fastcall*)(void* gfx_ctx, void* cb_obj, uint32_t stage_mask, uint32_t slot, int32_t reg_off, int32_t num_floats);
using FnGfxEnsureCtxReady = void*   (__fastcall*)(void* gfx_ctx);
using FnGfxDrawIndexed    = void    (__fastcall*)(void* gfx_ctx, int32_t index_count, int32_t start_index, int32_t base_vertex);
using FnGfxPresent        = uint8_t (__fastcall*)(void* master_dev);

// ============================================================================
// Audited Windows x64 Stellaris v4.6.2 (9281) RVAs & 12-Byte Prologue Signatures
// ============================================================================
namespace v462_rva {
inline constexpr uint32_t kExpectedTimeDateStamp = 0x6b12a621u;
inline constexpr uint32_t kExpectedSizeOfImage   = 0x03a68000u;

inline constexpr uint32_t kMeshDrawBatch         = 0x01c45740u; // .pdata ENTRY, stolen=5B
inline constexpr uint32_t kGfxUpdateCB           = 0x01eb7e70u; // .pdata ENTRY, stolen=5B
inline constexpr uint32_t kGfxSetCBTarget        = 0x01eb7fe0u; // .pdata ENTRY (+3 short br 74 79 -> table hook!)
inline constexpr uint32_t kGfxSetCBDispatchPtr   = 0x02a42af0u; // .data dispatch pointer -> 0x01eb7fe0
inline constexpr uint32_t kGfxPresent            = 0x01eb5520u; // .pdata ENTRY, stolen=7B
inline constexpr uint32_t kGfxDrawIndexed        = 0x01eb58b0u; // .pdata ENTRY, stolen=5B (VERIFY=1 only)
inline constexpr uint32_t kGfxEnsureCtxReady     = 0x01eb3180u; // .pdata ENTRY (called read-only)

inline constexpr uint32_t kGfxSkipByte           = 0x0336724eu; // uint8_t skip flag read by 0x01eb7e70
inline constexpr uint32_t kGfxMasterDevicePtr    = 0x034712f0u; // SGfxMasterDevice*
inline constexpr uint32_t kMeshCbB1Ptr           = 0x0339b0a0u; // SGfxConstantBuffer* Object b1 (56 floats)
inline constexpr uint32_t kInGameIdlerPtr        = 0x0335a3d8u; // CInGameIdler*

inline constexpr uint8_t kSigMeshDrawBatch[12]   = { 0x48, 0x89, 0x5c, 0x24, 0x10, 0x44, 0x88, 0x4c, 0x24, 0x20, 0x48, 0x89 };
inline constexpr uint8_t kSigGfxUpdateCB[12]     = { 0x40, 0x55, 0x57, 0x41, 0x57, 0x48, 0x83, 0xec, 0x50, 0x0f, 0xb6, 0x05 };
inline constexpr uint8_t kSigGfxSetCBTarget[12]  = { 0x48, 0x85, 0xd2, 0x74, 0x79, 0x48, 0x89, 0x5c, 0x24, 0x10, 0x48, 0x89 };
inline constexpr uint8_t kSigGfxPresent[12]      = { 0x40, 0x53, 0x57, 0x48, 0x83, 0xec, 0x28, 0x48, 0x8b, 0x41, 0x08, 0x48 };
inline constexpr uint8_t kSigGfxDrawIndexed[12]  = { 0x48, 0x89, 0x5c, 0x24, 0x08, 0x57, 0x48, 0x83, 0xec, 0x20, 0x41, 0x8b };
inline constexpr uint8_t kSigEnsureCtxReady[12]  = { 0x40, 0x57, 0x48, 0x83, 0xec, 0x20, 0x80, 0xb9, 0x98, 0x02, 0x00, 0x00 };
} // namespace v462_rva

// ============================================================================
// Dispatch Table `[0x02a42af0]` Entry Ownership State Machine (Problem #4B)
// ============================================================================
enum class DispatchOwnerState : uint8_t {
    DisabledOrNoTable          = 0, // Standalone core unit test without dispatch slot
    UnpatchedWaitingForVanilla = 1, // Waiting for *slot == expected_vanilla_fn (or latched fallback)
    OwnedByModule              = 2, // *slot == our_hook_fn (verified live)
    YieldedToForeign           = 3, // *slot overwritten by third-party/non-DX11; NEVER overwrite!
    RestoredCleanly            = 4  // Restored *slot == expected_vanilla_fn on shutdown
};

enum class DispatchRehookPolicy : uint8_t {
    RehookOnlyWhenExactVanilla = 0, // Default: re-acquire ONLY when *slot == expected_vanilla_fn (0x01eb7fe0)
    LatchFallbackOnReset       = 1  // Conservative: stay on 100% vanilla passthrough after any ownership loss
};

// ============================================================================
// Configuration, Telemetry Snapshot & Testable Core State Machine
// ============================================================================
struct MeshDynCbConfig {
    bool                 enabled                    = true;
    bool                 verify_mode                = false;
    uint32_t             preferred_ring_bytes       = 32u * 1024u * 1024u;
    uint32_t             min_ring_bytes             = 1024u;
    uint32_t             max_frames_in_flight       = 4u;
    uint32_t             max_discards_per_frame     = 8u;
    uint32_t             verify_gpu_readback_stride = 512u;
    DispatchRehookPolicy rehook_policy              = DispatchRehookPolicy::RehookOnlyWhenExactVanilla;
};

struct MeshDynCbCallbacks {
    FnGfxUpdateCB       orig_update_cb    = nullptr;
    FnGfxSetCB          orig_set_cb       = nullptr;
    FnGfxEnsureCtxReady ensure_ctx_ready  = nullptr;
    FnGfxDrawIndexed    orig_draw_indexed = nullptr;
};

struct MeshDynCbStats {
    bool               enabled                          = false;
    bool               installed                        = false;
    bool               verify_mode                      = false;
    bool               cap_checked                      = false;
    bool               cap_supported                    = false;
    bool               partial_copy_supported           = false;
    bool               set_cb_table_patched             = false;
    bool               circuit_breaker_tripped          = false;
    DispatchOwnerState dispatch_owner_state             = DispatchOwnerState::DisabledOrNoTable;
    uint32_t           target_version                   = 0u;
    uint32_t           hooks_ok                         = 0u;
    uint32_t           hooks_failed                     = 0u;
    DWORD              bound_main_tid                   = 0u;

    uint32_t           ring_capacity_bytes              = 0u;
    uint32_t           ring_capacity_slots              = 0u;
    uint32_t           ring_cursor_slots                = 0u;
    uint32_t           max_slots_used_in_single_frame   = 0u;
    uint32_t           max_slots_in_4frame_window       = 0u;

    // 4-dimensional generation tracking
    uint64_t           device_gen                       = 0u;
    uint64_t           ring_discard_gen                 = 0u;
    uint64_t           cb_obj_gen                       = 0u;
    uint64_t           scene_gen                        = 0u;

    // Core operation counters
    uint64_t           frames_presented                 = 0u;
    uint64_t           mesh_batches_entered             = 0u;
    uint64_t           b1_updates_total                 = 0u;
    uint64_t           ring_slice_hits                  = 0u;
    uint64_t           map_no_overwrite_cnt             = 0u;
    uint64_t           map_discard_initial_cnt          = 0u;
    uint64_t           map_discard_wrap_cnt             = 0u;
    uint64_t           map_discard_segmented_cnt        = 0u;
    uint64_t           opposite_stage_preserves         = 0u;
    uint64_t           rematerialized_after_discard     = 0u;

    uint64_t           b1_binds_ring_vs                 = 0u;
    uint64_t           b1_binds_ring_ps                 = 0u;
    uint64_t           interleaved_ordinary_cb_binds    = 0u;

    // Passthrough & fallback counters (all cross-thread counters backed by std::atomic<uint64_t>)
    uint64_t           passthrough_disabled             = 0u;
    uint64_t           passthrough_off_thread           = 0u;
    uint64_t           passthrough_off_thread_binds     = 0u;
    uint64_t           passthrough_unowned_dispatch     = 0u;
    uint64_t           passthrough_skip_or_null         = 0u;
    uint64_t           passthrough_non_mesh             = 0u;
    uint64_t           passthrough_other_cb_in_mesh     = 0u;
    uint64_t           passthrough_non_224b             = 0u;
    uint64_t           passthrough_deferred_ctx         = 0u;
    uint64_t           passthrough_cap_unsupported      = 0u;
    uint64_t           passthrough_device_lost          = 0u;

    // Dispatch table ownership state-machine counters
    uint64_t           dispatch_initial_patches         = 0u;
    uint64_t           dispatch_rehooks                 = 0u;
    uint64_t           dispatch_reset_to_vanilla_events = 0u;
    uint64_t           dispatch_ownership_lost_foreign  = 0u;
    uint64_t           dispatch_foreign_skips           = 0u;
    uint64_t           dispatch_restore_skipped_foreign = 0u;

    uint64_t           fallbacks_discard_cap            = 0u;
    uint64_t           fallbacks_map_failure            = 0u;
    uint64_t           fallbacks_emergency_default_cb   = 0u;
    uint64_t           fallbacks_vanilla_cb             = 0u;

    uint64_t           device_recreations               = 0u;
    uint64_t           device_lost_events               = 0u;
    uint64_t           cb_ptr_replacements              = 0u;
    uint64_t           scene_switches                   = 0u;
    uint64_t           toggle_off_releases              = 0u;

    // Unified W1D3dResClass self-allocation accounting
    uint64_t           created_cb_dyn_ring_cnt          = 0u;
    uint64_t           created_cb_dyn_ring_bytes        = 0u;
    uint64_t           created_cb_other_cnt             = 0u;
    uint64_t           created_cb_other_bytes           = 0u;
    uint64_t           created_buf_other_staging_cnt    = 0u;
    uint64_t           created_buf_other_staging_bytes  = 0u;

    // Per-draw shadow & GPU STAGING readback verification counters (VERIFY=1)
    uint64_t           verify_draws_checked             = 0u;
    uint64_t           verify_vs_slot_checks            = 0u;
    uint64_t           verify_ps_slot_checks            = 0u;
    uint64_t           verify_cpu_shadow_checks         = 0u;
    uint64_t           verify_tail_zero_32b_checks      = 0u;
    uint64_t           verify_gpu_staging_readbacks     = 0u;
    uint64_t           verify_seq_1to1_pairs            = 0u;
    uint64_t           verify_mismatches                = 0u;
    char               first_mismatch_reason[160]{};
};

class MeshDynCbCore {
public:
    MeshDynCbCore() = default;
    ~MeshDynCbCore() = default;

    MeshDynCbCore(const MeshDynCbCore&)            = delete;
    MeshDynCbCore& operator=(const MeshDynCbCore&) = delete;

    void configure(
        const MeshDynCbConfig&    cfg,
        const MeshDynCbCallbacks& cbs,
        DWORD                     main_tid) noexcept;

    // Bind `[0x02a42af0]` dispatch slot ownership state machine directly to this core instance
    void configure_dispatch_table(
        void** slot_addr,
        void*  expected_vanilla_fn,
        void*  our_hook_fn,
        bool   use_virtual_protect) noexcept;

    // Reconciles `[0x02a42af0]` ownership at batch/frame/recreate boundaries.
    // Returns true iff our hook currently owns the dispatch slot (or no table is configured).
    bool reconcile_dispatch_ownership(bool allow_patch_or_rehook) noexcept;
    void restore_dispatch_ownership_if_owned() noexcept;

    void set_enabled(bool en) noexcept;
    bool is_enabled() const noexcept {
        return enabled_flag_.load(std::memory_order_acquire) &&
               !circuit_breaker_flag_.load(std::memory_order_acquire);
    }

    // Authoritative main-render-thread lock: ONLY invoked from main-render-thread boundaries
    // (`on_enter_mesh_draw_batch` / `on_present` / explicit non-zero `configure`), never from
    // `handle_update_cb` or `handle_set_cb` where a worker thread could preempt initialization!
    DWORD try_bind_authoritative_main_tid(DWORD caller_tid) noexcept {
        DWORD cur = main_tid_.load(std::memory_order_acquire);
        if (cur == 0u && caller_tid != 0u) {
            if (main_tid_.compare_exchange_strong(cur, caller_tid, std::memory_order_acq_rel)) {
                return caller_tid;
            }
        }
        return cur;
    }

    DWORD main_tid() const noexcept { return main_tid_.load(std::memory_order_acquire); }
    DispatchOwnerState dispatch_owner_state() const noexcept {
        return static_cast<DispatchOwnerState>(dispatch_state_.load(std::memory_order_acquire));
    }

    void on_enter_mesh_draw_batch(
        DWORD   caller_tid,
        void*   live_master_imm_ctx,
        void*   live_master_dev,
        void*   live_mesh_cb_b1,
        int32_t viewed_sys_id) noexcept;

    void on_exit_mesh_draw_batch(DWORD caller_tid) noexcept;
    void on_exit_mesh_draw_batch_after_interceptor(DWORD caller_tid) noexcept;

    void handle_update_cb(
        DWORD       caller_tid,
        void*       gfx_ctx,
        void*       cb_obj,
        const void* data,
        int32_t     float_count,
        uint8_t     gfx_skip_flag = 0u) noexcept;

    void handle_set_cb(
        DWORD    caller_tid,
        void*    gfx_ctx,
        void*    cb_obj,
        uint32_t stage_mask,
        uint32_t slot,
        int32_t  reg_off,
        int32_t  num_floats) noexcept;

    void handle_draw_indexed(
        DWORD   caller_tid,
        void*   gfx_ctx,
        int32_t index_count,
        int32_t start_index,
        int32_t base_vertex) noexcept;

    void on_present(
        DWORD   caller_tid,
        void*   live_master_imm_ctx,
        void*   live_master_dev,
        int32_t viewed_sys_id) noexcept;

    void shutdown(bool process_terminating) noexcept;

    MeshDynCbStats stats() const noexcept;
    void* active_ring_buffer() const noexcept { return ring_buf_; }

private:
    enum class CapState : uint8_t {
        Unchecked          = 0,
        Supported          = 1,
        UnsupportedLatched = 2,
        DeviceLostLatched  = 3
    };

    enum class SourceKind : uint8_t {
        None               = 0,
        RingSlice          = 1,
        EmergencyDefaultCb = 2,
        VanillaBuffer      = 3
    };

    struct LatestB1State {
        SourceKind kind            = SourceKind::None;
        void*      buf             = nullptr;
        uint64_t   discard_gen     = 0u;
        uint64_t   device_gen      = 0u;
        uint32_t   first_constant  = 0u;
        uint32_t   num_constants   = 0u;
        uint64_t   seq_id          = 0u;
        uint64_t   hash64          = 0u;
        bool       bound_since_upd = false;
        bool       drawn_since_upd = false;
        uint8_t    data_224[d3d_const::kMeshB1PayloadBytes]{};
    };

    struct SlotTrackState {
        SourceKind kind           = SourceKind::None;
        void*      buf            = nullptr;
        uint64_t   discard_gen    = 0u;
        uint64_t   device_gen     = 0u;
        uint32_t   first_constant = 0u;
        uint32_t   num_constants  = 0u;
        uint64_t   hash64         = 0u;
        bool       has_224        = false;
        uint8_t    data_224[d3d_const::kMeshB1PayloadBytes]{};
    };

    void* resolve_d3d_context(void* gfx_ctx) noexcept;
    bool  ensure_device_and_ring_ready(void* d3d_ctx) noexcept;
    void  release_com_resources(bool unbind_slots_first, bool allow_com_release) noexcept;
    void  reset_tracking_for_scene_or_cb_change() noexcept;
    void  invalidate_b1_to_vanilla(const void* cb_obj) noexcept;
    bool  verify_live_dispatch_owned_fast() noexcept;
    bool  write_dispatch_slot_checked(void* expected_cur, void* desired_next) noexcept;
    bool  allocate_and_write_ring_slice(
        void*       d3d_ctx,
        const void* payload_224,
        uint32_t*   out_first_constant) noexcept;
    void  fallback_update_b1(
        void*       d3d_ctx,
        void*       gfx_ctx,
        void*       cb_obj,
        const void* data,
        int32_t     float_count) noexcept;
    void  verify_before_draw(void* d3d_ctx) noexcept;
    void  record_verify_mismatch(const char* fmt, ...) noexcept;

    MeshDynCbConfig        cfg_{};
    MeshDynCbCallbacks     cbs_{};
    MeshDynCbStats         stats_{};

    // Lock-free cross-thread state & counters
    std::atomic<DWORD>     main_tid_{0u};
    std::atomic<bool>      enabled_flag_{false};
    std::atomic<bool>      circuit_breaker_flag_{false};
    std::atomic<bool>      set_cb_table_patched_flag_{false};
    std::atomic<uint8_t>   dispatch_state_{static_cast<uint8_t>(DispatchOwnerState::DisabledOrNoTable)};

    std::atomic<uint64_t>  atomic_passthrough_off_thread_{0u};
    std::atomic<uint64_t>  atomic_passthrough_off_thread_binds_{0u};
    std::atomic<uint64_t>  atomic_passthrough_unowned_dispatch_{0u};

    // Dispatch slot tracking (`[0x02a42af0]`)
    void**                 dispatch_slot_          = nullptr;
    void*                  expected_vanilla_fn_    = nullptr;
    void*                  our_hook_fn_            = nullptr;
    bool                   dispatch_use_vprotect_  = false;
    bool                   ever_patched_dispatch_  = false;

    // Main-render-thread owned state
    int32_t                mesh_batch_depth_       = 0;
    void*                  tracked_b1_cb_          = nullptr;
    void*                  auth_master_imm_ctx_    = nullptr;
    void*                  auth_master_dev_        = nullptr;
    int32_t                last_viewed_sys_        = -999999;

    CapState               cap_state_              = CapState::Unchecked;
    void*                  bound_imm_ctx_          = nullptr;
    void*                  bound_dev_              = nullptr;
    void*                  ctx1_                   = nullptr;
    void*                  ring_buf_               = nullptr;
    void*                  emergency_vs_cb_        = nullptr;
    void*                  emergency_ps_cb_        = nullptr;
    void*                  staging_verify_cb_      = nullptr;

    bool                   ring_needs_initial_discard_ = true;
    uint32_t               ring_cap_slots_         = 0u;
    uint32_t               write_cursor_           = 0u;
    uint32_t               discards_this_frame_    = 0u;
    uint32_t               slots_this_frame_       = 0u;
    uint32_t               frame_slots_hist_[4]{};
    uint32_t               frame_hist_idx_         = 0u;

    uint64_t               update_seq_             = 0u;
    uint32_t               last_b1_bind_stage_     = 0u;
    uint32_t               last_b1_bind_slot_      = 1u;

    LatestB1State          b1_latest_{};
    SlotTrackState         slot_vs_[d3d_const::kCommonShaderCbSlotCount]{};
    SlotTrackState         slot_ps_[d3d_const::kCommonShaderCbSlotCount]{};

    std::vector<PaddedB1Slice256> shadow_ring_slices_;
};

// ============================================================================
// Standard Pluggable Module Lifecycle API + Isolated Same-Frame Helper Toggle
// ============================================================================
OptModuleResult init_opt_mesh_dyn_cb(const MtContext& ctx) noexcept;
void            shutdown_opt_mesh_dyn_cb(bool process_terminating) noexcept;
void            append_opt_mesh_dyn_cb_json(char* buf, size_t buf_cap, size_t* pos) noexcept;
MeshDynCbStats  get_opt_mesh_dyn_cb_stats() noexcept;

// Runtime main-thread toggle & zero-PE-export in-process bridge used by isolated
// `vis_equiv_helper.dll` during `L2-M` same-frame `V1 (false) -> V2 (false) -> C1 (true)`
void            set_opt_mesh_dyn_cb_runtime_enabled(bool enabled) noexcept;
bool            is_opt_mesh_dyn_cb_runtime_enabled() noexcept;
bool verify_owned_mesh_draw_batch(uintptr_t base, const uint8_t (&signature)[12]) noexcept;
bool verify_mesh_bridge_bytes(uintptr_t entry, uintptr_t trampoline, uintptr_t handler,
                              const uint8_t (&signature)[12]) noexcept;
bool            is_opt_mesh_dyn_cb_installed() noexcept;

// Optional zero-RVA-overlap mesh-batch interceptor registered by `opt_mesh_pipeline`
// so `CPdxMeshObject::DrawBatch (0x01c45740)` is detoured exactly once.
using FnMeshDrawBatchInterceptor = bool (*)(
    void*   renderer,
    void*   cam,
    int32_t pass,
    uint8_t arg4,
    uint8_t is_trans,
    void*   live_imm_ctx,
    void*   live_dev,
    void*   live_b1_cb,
    void*   orig_update_cb,
    void*   orig_set_cb,
    void*   ensure_ctx_ready,
    void*   dyn_cb_set_cb_hook_fn,
    bool    dyn_cb_verify_active) noexcept;
void            set_mesh_draw_batch_interceptor(FnMeshDrawBatchInterceptor fn) noexcept;
// Optional post-DrawBatch callback invoked right after native/interceptor opaque pass
// submission (inside hk_MeshDrawBatch pass==1 && is_trans==0) for Render Pipeline V2.
using FnMeshDrawBatchPostHook = void (*)(
    void*   renderer,
    void*   cam,
    int32_t pass,
    uint8_t is_trans,
    void*   live_imm_ctx,
    void*   live_dev) noexcept;
void            set_mesh_draw_batch_post_hook(FnMeshDrawBatchPostHook fn) noexcept;
// Optional pre-Present callback invoked right before IDXGISwapChain::Present inside hk_GfxPresent.
using FnMeshPresentPreHook = void (*)(
    void*   master_dev,
    void*   live_imm_ctx,
    void*   live_dev) noexcept;
void            set_mesh_present_pre_hook(FnMeshPresentPreHook fn) noexcept;
// Installs ONLY the single 0x01c45740 detour in pass-through bridge mode when
// MTS_OPT_MESH_PIPELINE=1 and MTS_OPT_MESH_DYN_CB=0 (eliminates duplicate RVA detours).
bool            install_mesh_draw_batch_bridge_only(const MtContext& ctx) noexcept;

inline constexpr uint32_t kMeshDynCbBridgeMagic = 0x4D434231u; // 'MCB1'

struct MeshDynCbRuntimeBridge {
    uint32_t       magic      = kMeshDynCbBridgeMagic;
    uint32_t       abi_rev    = 1u;
    void           (*set_enabled)(bool enabled) noexcept = nullptr;
    bool           (*is_enabled)() noexcept              = nullptr;
    MeshDynCbStats (*get_stats)() noexcept               = nullptr;
};

// Exposed pure-COM vtable structs for compile-time <d3d11_1.h> offset static_asserts in tests
namespace detail_com {
using PfnQueryInterface         = HRESULT (STDMETHODCALLTYPE*)(void*, const GUID&, void**);
using PfnAddRef                 = ULONG   (STDMETHODCALLTYPE*)(void*);
using PfnRelease                = ULONG   (STDMETHODCALLTYPE*)(void*);
using PfnDevCreateBuffer        = HRESULT (STDMETHODCALLTYPE*)(void*, const ComBufferDesc*, const ComSubresourceData*, void**);
using PfnDevCheckFeatureSupport = HRESULT (STDMETHODCALLTYPE*)(void*, uint32_t, void*, uint32_t);
using PfnDevGetRemovedReason    = HRESULT (STDMETHODCALLTYPE*)(void*);

using PfnCtxGetDevice           = void    (STDMETHODCALLTYPE*)(void*, void**);
using PfnCtxSetCB               = void    (STDMETHODCALLTYPE*)(void*, uint32_t, uint32_t, void* const*);
using PfnCtxDrawIndexed         = void    (STDMETHODCALLTYPE*)(void*, uint32_t, uint32_t, int32_t);
using PfnCtxDraw                = void    (STDMETHODCALLTYPE*)(void*, uint32_t, uint32_t);
using PfnCtxMap                 = HRESULT (STDMETHODCALLTYPE*)(void*, void*, uint32_t, uint32_t, uint32_t, ComMappedSubresource*);
using PfnCtxUnmap               = void    (STDMETHODCALLTYPE*)(void*, void*, uint32_t);
using PfnCtxCopySubresRegion    = void    (STDMETHODCALLTYPE*)(void*, void*, uint32_t, uint32_t, uint32_t, uint32_t, void*, uint32_t, const ComBox*);
using PfnCtxCopyResource        = void    (STDMETHODCALLTYPE*)(void*, void*, void*);
using PfnCtxUpdateSubresource   = void    (STDMETHODCALLTYPE*)(void*, void*, uint32_t, const ComBox*, const void*, uint32_t, uint32_t);
using PfnCtxGetCB               = void    (STDMETHODCALLTYPE*)(void*, uint32_t, uint32_t, void**);
using PfnCtxGetType             = uint32_t(STDMETHODCALLTYPE*)(void*);
using PfnCtx1CopySubresRegion1  = void    (STDMETHODCALLTYPE*)(void*, void*, uint32_t, uint32_t, uint32_t, uint32_t, void*, uint32_t, const ComBox*, uint32_t);
using PfnCtx1SetCB1             = void    (STDMETHODCALLTYPE*)(void*, uint32_t, uint32_t, void* const*, const uint32_t*, const uint32_t*);
using PfnCtx1GetCB1             = void    (STDMETHODCALLTYPE*)(void*, uint32_t, uint32_t, void**, uint32_t*, uint32_t*);

struct ComUnknownVtbl {
    PfnQueryInterface QueryInterface; // 0
    PfnAddRef         AddRef;         // 1
    PfnRelease        Release;        // 2
};

struct ComDeviceVtbl {
    PfnQueryInterface         QueryInterface;         // 0
    PfnAddRef                 AddRef;                 // 1
    PfnRelease                Release;                // 2
    PfnDevCreateBuffer        CreateBuffer;           // 3
    void*                     reserved_04_to_32[29];  // 4..32
    PfnDevCheckFeatureSupport CheckFeatureSupport;    // 33
    void*                     reserved_34_to_38[5];   // 34..38
    PfnDevGetRemovedReason    GetDeviceRemovedReason; // 39
};

struct ComDeviceContext1Vtbl {
    PfnQueryInterface        QueryInterface;          // 0
    PfnAddRef                AddRef;                  // 1
    PfnRelease               Release;                 // 2
    PfnCtxGetDevice          GetDevice;               // 3
    void*                    reserved_04_to_06[3];    // 4..6
    PfnCtxSetCB              VSSetConstantBuffers;    // 7
    void*                    reserved_08_to_11[4];    // 8..11
    PfnCtxDrawIndexed        DrawIndexed;             // 12
    PfnCtxDraw               Draw;                    // 13
    PfnCtxMap                Map;                     // 14
    PfnCtxUnmap              Unmap;                   // 15
    PfnCtxSetCB              PSSetConstantBuffers;    // 16
    void*                    reserved_17_to_45[29];   // 17..45
    PfnCtxCopySubresRegion   CopySubresourceRegion;   // 46
    PfnCtxCopyResource       CopyResource;            // 47
    PfnCtxUpdateSubresource  UpdateSubresource;       // 48
    void*                    reserved_49_to_71[23];   // 49..71
    PfnCtxGetCB              VSGetConstantBuffers;    // 72
    void*                    reserved_73_to_76[4];    // 73..76
    PfnCtxGetCB              PSGetConstantBuffers;    // 77
    void*                    reserved_78_to_111[34];  // 78..111
    PfnCtxGetType            GetType;                 // 112
    void*                    reserved_113_to_114[2];  // 113..114
    PfnCtx1CopySubresRegion1 CopySubresourceRegion1;  // 115
    void*                    reserved_116_to_118[3];  // 116..118
    PfnCtx1SetCB1            VSSetConstantBuffers1;   // 119
    void*                    reserved_120_to_122[3];  // 120..122
    PfnCtx1SetCB1            PSSetConstantBuffers1;   // 123
    void*                    reserved_124[1];         // 124
    PfnCtx1GetCB1            VSGetConstantBuffers1;   // 125
    void*                    reserved_126_to_128[3];  // 126..128
    PfnCtx1GetCB1            PSGetConstantBuffers1;   // 129
};
} // namespace detail_com

} // namespace mts::mesh_cb
