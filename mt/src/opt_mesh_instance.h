#pragma once

// ============================================================================
// Production Module: Mesh Multi-Instance GPU Rendering (`opt_mesh_instance`)
// Task F (D3b) — Windows x64 Stellaris v4.6.2 "Corona Borealis" (9281)
//
// DESIGN & SAFETY INVARIANTS:
//   1. STRICT PE IMPORT HYGIENE:
//      Zero static linkage to d3d11.lib, dxgi.lib, d3dcompiler.lib, or dxguid.lib.
//      100% pure COM typed vtable dispatch + in-memory SM4/SM5 DXBC bytecode
//      validator/rewriter + built-in MD5-variant DXBC checksum. KERNEL32.dll only.
//   2. ZERO ASSET DISTRIBUTION:
//      Captures raw VS/PS DXBC strictly inside process memory from the engine's
//      own shader creation entry points (0x01eb6aa0, 0x01eb6c70, 0x01eb6540).
//      Derived instanced VS variants live strictly in RAM; zero game shader
//      assets are ever written to disk or the repository.
//   3. MATHEMATICALLY PROVEN M1 SAFETY (`WorldMatrix` 64 B instancing, PS untouched):
//      - Every PS is fully parsed token-by-token. Any read of `cb1[0..3]`
//        (e.g. `PixelPdxMeshExtraDimensionalShipUpdated`), dynamic `cb1` indexing,
//        or unrecognized encoding immediately rejects instancing for that pair
//        and falls back cleanly to original `DrawIndexed`.
//      - Every VS is fully parsed token-by-token, declares an unused `cb` slot
//        (highest free in `b13..b4`), adds `SV_InstanceID` to `ISGN` (leaving
//        all vertex inputs and the game's `ID3D11InputLayout` 100% intact),
//        preloads `WorldMatrix` rows into 4 fresh temp registers at `main()`
//        entry, and replaces every `cb1[0..3]` operand with those temps while
//        preserving exact swizzles and modifiers.
//      - Recomputes the exact Microsoft DXBC MD5-variant checksum.
//   4. NO CROSS-FRAME RAW CONTEXT CACHING (Layer 5 D3D11.1 Proxy Safe):
//      Matrix ring buffer and derived `ID3D11VertexShader*` objects are keyed
//      solely by `ID3D11Device*`. Every `Map`/`Unmap` and draw executes against
//      the live `ID3D11DeviceContext*` freshly re-read from `SGfxContext` /
//      `SGfxMasterDevice` on the current batch.
//   5. REAL MULTI-OBJECT INSTANCING & FULL RECONCILIATION:
//      Never calls `DrawIndexedInstanced` with `InstanceCount < 2`. Singletons
//      remain on `DrawIndexed`. Counts emitted batches, total instances,
//      saved draws, distinct-matrix multi-instance batches, and every fallback.
//   6. DEFAULT-OFF, STRICT VERSION GATE & SAFE PASSTHROUGH:
//      `MTS_OPT_MESH_INSTANCE` defaults to `0` (0 hooks installed).
//      Safe 0-hook passthrough on Stellaris v3.14 (b9c5) and unknown binaries.
//      Zero simulation rule or visual-quality changes; unknown shaders fallback.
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
#include "opt_mesh_dyn_cb.h"

namespace mts::mesh_inst {

// ============================================================================
// Constants & Audited Stellaris v4.6.2 (9281) Shader Creation RVAs
// ============================================================================
inline constexpr uint32_t kMatrixBytes             = 64u;   // float4x4 = 4 * float4
inline constexpr uint32_t kMatrixFloat4s           = 4u;
inline constexpr uint32_t kCbAlignBytes            = 256u;  // 4 matrices per 256B slice
inline constexpr uint32_t kCbAlignMatrices         = 4u;
inline constexpr uint32_t kCbAlignFloat4s          = 16u;
inline constexpr uint32_t kMaxCbFloat4s            = 4096u; // D3D11_REQ_CONSTANT_BUFFER_ELEMENT_COUNT
inline constexpr uint32_t kMaxInstancesPerDraw     = 1024u; // 4096 / 4 matrices max per CB window
inline constexpr uint32_t kMinInstancesPerDraw     = 2u;    // Never emit single-instance DrawIndexedInstanced!
inline constexpr uint32_t kMinFreeCbSlot           = 4u;
inline constexpr uint32_t kMaxFreeCbSlot           = 13u;
inline constexpr size_t   kVtDevCreateVertexShader = 12u;   // ID3D11Device::CreateVertexShader

namespace v462_rva {
inline constexpr uint32_t kCreateVertexShader      = 0x01eb6aa0u; // .pdata ENTRY [0x01eb6aa0..0x01eb6b13), stolen=5B
inline constexpr uint32_t kCreatePixelShader       = 0x01eb6c70u; // .pdata ENTRY [0x01eb6c70..0x01eb6d7b), stolen=5B
inline constexpr uint32_t kCompileOrLoadBytecode   = 0x01eb6540u; // .pdata ENTRY [0x01eb6540..0x01eb6a9d), stolen=5B

inline constexpr uint8_t kSigCreateVertexShader[12] = {
    0x48, 0x89, 0x5c, 0x24, 0x10, 0x56, 0x48, 0x83, 0xec, 0x30, 0x8b, 0x41
};
inline constexpr uint8_t kSigCreatePixelShader[12] = {
    0x48, 0x89, 0x5c, 0x24, 0x08, 0x48, 0x89, 0x6c, 0x24, 0x10, 0x48, 0x89
};
inline constexpr uint8_t kSigCompileOrLoadBytecode[12] = {
    0x48, 0x89, 0x5c, 0x24, 0x08, 0x48, 0x89, 0x74, 0x24, 0x10, 0x48, 0x89
};
} // namespace v462_rva

// Pure COM partial ID3D11Device vtable including CreateVertexShader (index 12)
namespace detail_com {
using PfnDevCreateVertexShader = HRESULT (STDMETHODCALLTYPE*)(void*, const void*, size_t, void*, void**);

struct ComDeviceInstVtbl {
    mts::mesh_cb::detail_com::PfnQueryInterface         QueryInterface;         // 0
    mts::mesh_cb::detail_com::PfnAddRef                 AddRef;                 // 1
    mts::mesh_cb::detail_com::PfnRelease                Release;                // 2
    mts::mesh_cb::detail_com::PfnDevCreateBuffer        CreateBuffer;           // 3
    void*                                               reserved_04_to_11[8];   // 4..11
    PfnDevCreateVertexShader                            CreateVertexShader;     // 12
    void*                                               reserved_13_to_14[2];   // 13..14
    PfnDevCreateVertexShader                            CreatePixelShader;      // 15 (identical COM signature!)
    void*                                               reserved_16_to_32[17];  // 16..32
    mts::mesh_cb::detail_com::PfnDevCheckFeatureSupport CheckFeatureSupport;    // 33
    void*                                               reserved_34_to_38[5];   // 34..38
    mts::mesh_cb::detail_com::PfnDevGetRemovedReason    GetDeviceRemovedReason; // 39
};
} // namespace detail_com

// ============================================================================
// Pure In-Memory DXBC SM4.0 / SM5.0 Auditor & Instancing Rewriter API
// ============================================================================
enum class DxbcStatus : uint8_t {
    Ok = 0,
    InvalidHeader,
    UnsupportedShaderType,
    UnsupportedShaderModel,
    ParseError,
    MissingChunk,
    PsReadsCb1World,
    PsDynamicCb1Index,
    DynamicCbBankIndex,
    // Per-derived-pair error codes (ZERO DXBC output!)
    VsNoCb1,
    VsCb1DynamicDeclared,
    VsDynamicCb1Index,
    VsNoCb1WorldReads,
    VsAlreadyInstanced,
    VsNoFreeCbSlot,
    VsNoFreeInputReg,
    VsTempOverflow,
    SigLinkRegOverflow,
    NoCommonCbSlot,
    PsDynamicCb1Unsupported
};

const char* dxbc_status_name(DxbcStatus st) noexcept;

// Computes Microsoft DXBC MD5-variant 16-byte checksum over bytes [20 .. size).
bool compute_dxbc_digest(const uint8_t* dxbc, size_t size, uint8_t out_digest[16]) noexcept;

// Pure C++20 SHA-256 helper for shader audit / telemetry (no bcrypt dependency).
void compute_sha256(const uint8_t* data, size_t size, uint8_t out_hash[32]) noexcept;

struct PsAuditResult {
    DxbcStatus status              = DxbcStatus::InvalidHeader;
    bool       safe_for_m1         = false; // true iff 0 cb1[0..3] reads & static cb1 only (no PS rewrite needed)
    bool       needs_ps_rewrite    = false; // true iff PS reads cb1[0..3] OR uses dynamic cb1 indexing
    uint32_t   shader_major        = 0u;
    uint32_t   shader_minor        = 0u;
    uint32_t   cb1_world_reads     = 0u;
    uint32_t   cb1_non_world_reads = 0u;
    uint32_t   cb1_dyn_reads       = 0u;
    uint32_t   used_cb_mask        = 0u;
    int32_t    max_v_reg           = -1;
    int32_t    max_tc_idx          = -1;
    uint32_t   instructions_walked = 0u;
    uint8_t    sha256[32]{};
};

struct VsRewriteResult {
    DxbcStatus           status              = DxbcStatus::InvalidHeader;
    bool                 ok                  = false;
    uint32_t             shader_major        = 0u;
    uint32_t             shader_minor        = 0u;
    uint32_t             inst_cb_slot        = 0u;
    uint32_t             inst_v_reg          = 0u;
    uint32_t             link_o_reg          = 0u;
    uint32_t             link_tc_idx         = 0u;
    bool                 passed_inst_id_out  = false;
    uint32_t             old_temps           = 0u;
    uint32_t             new_temps           = 0u;
    uint32_t             cb1_world_rewrites  = 0u;
    uint32_t             cb1_tail_kept       = 0u;
    uint32_t             instructions_walked = 0u;
    uint8_t              orig_sha256[32]{};
    uint8_t              derived_sha256[32]{};
    std::vector<uint8_t> derived_dxbc;
};

struct PsRewriteResult {
    DxbcStatus           status              = DxbcStatus::InvalidHeader;
    bool                 ok                  = false;
    uint32_t             shader_major        = 0u;
    uint32_t             shader_minor        = 0u;
    uint32_t             inst_cb_slot        = 0u;
    uint32_t             link_v_reg          = 0u;
    uint32_t             link_tc_idx         = 0u;
    uint32_t             old_temps           = 0u;
    uint32_t             new_temps           = 0u;
    uint32_t             cb1_world_rewrites  = 0u;
    uint32_t             cb1_dyn_rewrites    = 0u;
    uint32_t             cb1_tail_kept       = 0u;
    uint32_t             instructions_walked = 0u;
    uint8_t              orig_sha256[32]{};
    uint8_t              derived_sha256[32]{};
    std::vector<uint8_t> derived_dxbc;
};

// Audits a Pixel Shader DXBC for M1 safety (guarantees 0 reads of cb1[0..3] / WorldMatrix).
PsAuditResult audit_ps_dxbc_for_m1(const uint8_t* dxbc, size_t size) noexcept;

// Rewrites a Vertex Shader DXBC in-memory to fetch WorldMatrix from cb{inst_cb_slot}[SV_InstanceID*4 + 0..3].
// Original ISGN vertex inputs & OSGN/PCSG outputs are preserved verbatim.
VsRewriteResult rewrite_vs_dxbc_for_m1(const uint8_t* dxbc, size_t size) noexcept;

// Linked VS+PS M1 rewrite: passes SV_InstanceID from VS -> PS via a free nointerpolation uint TEXCOORD channel
// and rewrites both static cb1[0..3] and dynamic cb1[idx] reads inside PS using a shared free CB slot.
bool rewrite_vs_ps_pair_for_m1(
    const uint8_t*   vs_dxbc,
    size_t           vs_size,
    const uint8_t*   ps_dxbc,
    size_t           ps_size,
    VsRewriteResult* out_vs,
    PsRewriteResult* out_ps,
    DxbcStatus*      out_fail_status) noexcept;

// Render Pipeline V2 cross-empire SM5.0 rewrite:
//   - Upgrades VS/PS to SM5.0 (SHEX) and binds RV2 bucket-base SRV (t13), instance
//     StructuredBuffer (t15, stride 128B Rv2GpuSceneInstance), and bucket-ID CB (b5).
//   - Rewrites cb1[0..3] (WorldMatrix), cb1[4] (Erosion), cb1[5] (UVAnim),
//     cb1[6] (PrimaryColor), and cb1[7] (ShipVars) from t15[inst_slot], while keeping
//     cb1[8..13] (shared 88B SShipLightData) on b1 (`custom_cb1`).
bool rewrite_vs_ps_pair_for_rv2_scene(
    const uint8_t*   vs_dxbc,
    size_t           vs_size,
    const uint8_t*   ps_dxbc,
    size_t           ps_size,
    VsRewriteResult* out_vs,
    PsRewriteResult* out_ps,
    DxbcStatus*      out_fail_status) noexcept;

// ============================================================================
// Configuration & Telemetry Snapshot
// ============================================================================
struct MeshInstanceConfig {
    bool     enabled                    = false;
    bool     verify_mode                = false;
    uint32_t preferred_ring_bytes       = 16u * 1024u * 1024u;
    uint32_t min_ring_bytes             = 64u * 1024u;
    uint32_t max_discards_per_frame     = 8u;
    uint32_t max_instances_per_draw     = kMaxInstancesPerDraw;
    uint32_t verify_gpu_readback_stride = 256u;
};

struct MeshInstanceStats {
    bool     enabled                         = false;
    bool     installed                       = false;
    bool     verify_mode                     = false;
    bool     circuit_breaker_tripped         = false;
    uint32_t target_version                  = 0u;
    uint32_t hooks_ok                        = 0u;
    uint32_t hooks_failed                    = 0u;
    uint32_t ring_capacity_bytes             = 0u;
    uint32_t ring_capacity_matrices          = 0u;
    uint32_t max_instances_per_draw          = kMaxInstancesPerDraw;

    // Shader capture & derivation counters
    uint64_t vs_captured                     = 0u;
    uint64_t ps_captured                     = 0u;
    uint64_t vs_evicted_on_recreate          = 0u;
    uint64_t ps_evicted_on_recreate          = 0u;
    uint64_t vs_derived_ok                   = 0u;
    uint64_t vs_derived_failed               = 0u;
    uint64_t vs_rejected_no_cb1              = 0u;
    uint64_t vs_rejected_already_inst        = 0u;
    uint64_t vs_rejected_dyn_cb1             = 0u;
    uint64_t vs_rejected_no_free_cb          = 0u;
    uint64_t vs_rejected_parse               = 0u;
    uint64_t vs_rejected_d3d_create          = 0u;
    uint64_t ps_audited_safe                 = 0u;
    uint64_t ps_rejected_reads_world         = 0u;
    uint64_t ps_rejected_dyn_cb1             = 0u;
    uint64_t ps_rejected_parse               = 0u;
    uint64_t vs_unknown_fallback             = 0u;
    uint64_t ps_unknown_fallback             = 0u;

    // Per-draw pair resolution breakdown (ZERO DXBC output!)
    uint64_t pair_segment_hits               = 0u;
    uint64_t pair_ok_ps_untouched            = 0u;
    uint64_t pair_ok_vs_ps_derived           = 0u;
    uint64_t pair_ps_derived_created         = 0u;
    uint64_t pair_fail_vs_unknown            = 0u;
    uint64_t pair_fail_ps_unknown            = 0u;
    uint64_t pair_fail_vs_no_cb1             = 0u;
    uint64_t pair_fail_vs_dyn_cb1            = 0u;
    uint64_t pair_fail_vs_other              = 0u;
    uint64_t pair_fail_ps_derive             = 0u;
    uint64_t pair_fail_no_common_cb          = 0u;
    uint64_t pair_fail_link_overflow         = 0u;
    uint64_t pair_fail_d3d_create            = 0u;
    uint32_t first_pair_fail_code            = 0u;
    char     first_pair_fail_reason[128]{};

    // Matrix ring buffer counters
    uint64_t ring_map_no_overwrite           = 0u;
    uint64_t ring_map_discard                = 0u;
    uint64_t ring_uploads                    = 0u;
    uint64_t ring_matrices_uploaded          = 0u;
    uint64_t ring_fallback_discard_cap       = 0u;
    uint64_t ring_fallback_map_failure       = 0u;
    uint64_t device_recreations              = 0u;
    uint64_t device_lost_events              = 0u;

    // Draw reconciliation counters
    uint64_t inst_batches_emitted            = 0u;
    uint64_t inst_instances_emitted          = 0u;
    uint64_t inst_draws_saved                = 0u;
    uint64_t inst_distinct_matrix_batches    = 0u;
    uint64_t inst_max_count_seen             = 0u;
    uint64_t inst_singletons_skipped         = 0u;

    // Verify counters
    uint64_t verify_batches_checked          = 0u;
    uint64_t verify_vs_cb_slot_checks        = 0u;
    uint64_t verify_ps_cb_slot_checks        = 0u;
    uint64_t verify_cpu_shadow_checks        = 0u;
    uint64_t verify_gpu_staging_readbacks    = 0u;
    uint64_t verify_tail_eq_checks           = 0u;
    uint64_t verify_mismatches               = 0u;
    char     first_mismatch_reason[160]{};
};

// ============================================================================
// Pure-Core Instancing Manager (Testable with fake OR real D3D11 devices)
// Holds shader cache & dynamic matrix ring keyed strictly by ID3D11Device*.
// NEVER caches raw ID3D11DeviceContext* / ID3D11DeviceContext1* across frames!
// ============================================================================
struct ResolvedInstancedPair {
    void*    inst_vs      = nullptr; // ID3D11VertexShader* (owned by cache; valid while device unchanged)
    void*    inst_ps      = nullptr; // nullptr if original PS is untouched; else derived ID3D11PixelShader*
    uint32_t inst_cb_slot = 0u;      // Unused CB slot (4..13), free in both VS and (if inst_ps!=null) PS
    bool     ps_uses_cb   = false;   // true iff mat_ring must also be bound to PS at inst_cb_slot
    uint64_t variant_id   = 0u;      // Monotonic id for telemetry
};

struct UploadedMatrixSlice {
    void*    ring_buf       = nullptr;
    uint32_t first_constant = 0u; // in float4 units (multiple of 16)
    uint32_t num_constants  = 0u; // in float4 units (multiple of 16, <= 4096)
    uint32_t start_matrix   = 0u; // index inside ring for CPU shadow / GPU readback
    uint32_t matrix_count   = 0u;
};

class MeshInstanceCore {
public:
    MeshInstanceCore() = default;
    ~MeshInstanceCore() = default;

    MeshInstanceCore(const MeshInstanceCore&)            = delete;
    MeshInstanceCore& operator=(const MeshInstanceCore&) = delete;

    void configure(const MeshInstanceConfig& cfg) noexcept;
    void set_enabled(bool en) noexcept;
    bool is_enabled() const noexcept {
        return enabled_flag_.load(std::memory_order_acquire) &&
               !circuit_breaker_flag_.load(std::memory_order_acquire);
    }
    bool is_verify_mode() const noexcept { return cfg_.verify_mode; }
    uint32_t max_instances_per_draw() const noexcept { return cfg_.max_instances_per_draw; }

    // Called from shader creation hooks (thread-safe via SRWLOCK)
    void register_captured_vs(void* orig_vs, const uint8_t* dxbc, size_t size) noexcept;
    void register_captured_ps(void* orig_ps, const uint8_t* dxbc, size_t size) noexcept;
    void evict_vs(void* orig_vs) noexcept;
    void evict_ps(void* orig_ps) noexcept;

    // Resets per-batch discard budget (render thread, start of opaque batch)
    void begin_batch(void* live_dev) noexcept;

    // Checks PS safety + VS rewrite + lazy CreateVertexShader on `live_dev`.
    // Returns true iff `(orig_vs, orig_ps)` is proven M1-safe and `out_pair` is ready.
    bool resolve_instanced_pair(
        void*                  live_dev,
        void*                  orig_vs,
        void*                  orig_ps,
        ResolvedInstancedPair* out_pair) noexcept;

    // Render Pipeline V2 cross-empire SM5.0 pair resolution (t13 + t15 + b5).
    // Returns borrowed COM pointers (owned by cache while device unchanged).
    bool resolve_rv2_instanced_pair(
        void*  live_dev,
        void*  orig_vs,
        void*  orig_ps,
        void** out_vs,
        void** out_ps,
        char*  out_diag = nullptr,
        size_t diag_cap = 0u) noexcept;

    // Count all resolved draws, including those that reused the last successful
    // result. Aggregate once at segment exit to avoid a lock per draw.
    void count_segment_reuses(uint64_t original_ps, uint64_t derived_ps) noexcept;

    // Uploads `count` contiguous 64B WorldMatrices into the device's dynamic matrix ring
    // using the CURRENT live `d3d_ctx` (never cached across frames!).
    bool upload_matrices(
        void*                d3d_ctx,
        void*                live_dev,
        const uint8_t*       contiguous_matrices_64,
        uint32_t             count,
        UploadedMatrixSlice* out_slice) noexcept;

    // Records accounting & runs optional pre-draw verification (live ctx + ctx1 only!)
    void verify_and_record_instanced_draw(
        void*                      d3d_ctx,
        void*                      ctx1,
        const UploadedMatrixSlice& slice,
        uint32_t                   inst_cb_slot,
        bool                       ps_uses_cb,
        const uint8_t*             expected_matrices_64,
        bool                       has_distinct_matrices) noexcept;

    void record_singleton_skipped() noexcept { ++stats_.inst_singletons_skipped; }

    // Diagnostic/test helper: record a verification mismatch and trip circuit breaker
    void record_verify_mismatch(const char* fmt, ...) noexcept;

    void shutdown(bool process_terminating) noexcept;
    MeshInstanceStats stats() const noexcept;

private:
    struct VsEntry {
        void*                orig_vs        = nullptr;
        void*                derived_vs     = nullptr;
        void*                derived_dev    = nullptr;
        uint32_t             inst_cb_slot   = 0u;
        uint64_t             variant_id     = 0u;
        DxbcStatus           rewrite_status = DxbcStatus::InvalidHeader;
        bool                 rewrite_done   = false;
        bool                 rewrite_ok     = false;
        bool                 create_failed  = false;
        std::vector<uint8_t> orig_dxbc;     // held purely in RAM for linked VS+PS derivation
        std::vector<uint8_t> derived_dxbc;
    };

    struct PsEntry {
        void*                orig_ps          = nullptr;
        DxbcStatus           audit_status     = DxbcStatus::InvalidHeader;
        bool                 safe_for_m1      = false;
        bool                 needs_ps_rewrite = false;
        std::vector<uint8_t> orig_dxbc;       // held purely in RAM iff needs_ps_rewrite
    };

    struct PairEntry {
        void*      orig_vs      = nullptr;
        void*      orig_ps      = nullptr;
        void*      derived_vs   = nullptr;
        void*      derived_ps   = nullptr;
        void*      derived_dev  = nullptr;
        uint32_t   inst_cb_slot = 0u;
        uint64_t   variant_id   = 0u;
        DxbcStatus fail_status  = DxbcStatus::Ok;
        bool       ok           = false;
        bool       create_failed = false;
    };

    bool ensure_ring_ready(void* live_dev) noexcept;
    void release_device_resources_locked(bool allow_com_release) noexcept;
    void release_all_derived_vs_locked(bool allow_com_release) noexcept;
    void release_pairs_for_vs_locked(void* orig_vs, bool allow_com_release) noexcept;
    void release_pairs_for_ps_locked(void* orig_ps, bool allow_com_release) noexcept;
    void handle_device_change_locked(void* live_dev, bool allow_com_release) noexcept;
    void record_pair_fail_locked(DxbcStatus st, const char* tag) noexcept;

    MeshInstanceConfig cfg_{};
    MeshInstanceStats  stats_{};

    std::atomic<bool>  enabled_flag_{false};
    std::atomic<bool>  circuit_breaker_flag_{false};

    mutable SRWLOCK    lock_ = SRWLOCK_INIT;

    void*              bound_dev_               = nullptr;
    void*              ring_buf_                = nullptr;
    void*              staging_verify_buf_      = nullptr;
    uint32_t           ring_cap_matrices_       = 0u;
    uint32_t           write_cursor_matrices_   = 0u;
    uint32_t           discards_this_batch_     = 0u;
    bool               ring_needs_init_discard_ = true;
    bool               ring_cap_failed_         = false;
    bool               partial_copy_supported_  = false;
    uint64_t           next_variant_id_         = 1u;

    std::vector<VsEntry>   vs_entries_;
    std::vector<PsEntry>   ps_entries_;
    std::vector<PairEntry> pair_entries_;
    std::vector<PairEntry> rv2_pair_entries_;
    std::vector<uint8_t>   shadow_matrices_; // cap_matrices * 64B when verify_mode=true
};

// ============================================================================
// Standard Pluggable Module Lifecycle API & Integration Helpers
// ============================================================================
OptModuleResult   init_opt_mesh_instance(const MtContext& ctx) noexcept;
void              set_opt_mesh_instance_runtime_enabled(bool enabled) noexcept;
bool              is_opt_mesh_instance_runtime_enabled() noexcept;
bool              is_opt_mesh_instance_installed() noexcept;
void              shutdown_opt_mesh_instance(bool process_terminating) noexcept;
void              append_opt_mesh_instance_json(char* buf, size_t buf_cap, size_t* pos) noexcept;
MeshInstanceStats get_opt_mesh_instance_stats() noexcept;

// Called by `opt_mesh_pipeline` (render thread, strictly using live `d3d_ctx`/`live_dev`)
MeshInstanceCore* get_live_mesh_instance_core() noexcept;
// Called by `rv2_scene_bridge` (works even when MTS_OPT_MESH_INSTANCE=0 & MTS_RV2_GPUSCENE=1)
MeshInstanceCore* get_live_mesh_instance_capture_core() noexcept;

} // namespace mts::mesh_inst
