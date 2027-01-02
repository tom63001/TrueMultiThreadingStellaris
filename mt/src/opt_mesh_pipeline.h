#pragma once

// ============================================================================
// Production Module: Opaque Mesh Pipeline Refactor (`opt_mesh_pipeline`)
// Task C — Windows x64 Stellaris v4.6.2 "Corona Borealis" (9281)
//
// DESIGN & SAFETY INVARIANTS:
//   1. STRICT PE IMPORT HYGIENE:
//      Zero static linkage to d3d11.lib, dxgi.lib, or dxguid.lib.
//      100% pure COM typed vtable dispatch; KERNEL32.dll only.
//   2. ZERO GLOBAL D3D HIJACKING & ZERO RVA OVERLAP:
//      Intercepts strictly at the mesh-specific layer (`CPdxMeshObject::DrawBatch`,
//      RVA 0x01c45740). When `opt_mesh_dyn_cb` is active, registers an in-process
//      interceptor callback with `opt_mesh_dyn_cb` instead of double-hooking
//      0x01c45740. When `opt_mesh_dyn_cb` is inactive, installs its own verified
//      detour on 0x01c45740 only.
//   3. DEFAULT-OFF, STRICT VERSION GATE & CONSERVATIVE ORDERING:
//      `MTS_OPT_MESH_PIPELINE` defaults to `0` (0 hooks installed).
//      Safe 0-hook passthrough on Stellaris v3.14 (b9c5) and unknown binaries.
//      Order-preserving mode (`inorder` / D1a) is always safe and is enforced
//      whenever `MTS_OPT_MESH_PIPELINE_ALLOW_Z_EQUAL_REORDER=0` (default).
//      Local/segmented/channel state reordering (D2a W=64, D2a Seg, D3a) only
//      activates when explicitly opted in via `ALLOW_Z_EQUAL_REORDER=1`.
//   4. COMMUTATIVITY BARRIERS & HARDWARE-AUTHORITATIVE STATE CHECKS:
//      Every item is verified against all barriers from COMMUTATIVITY_BARRIERS.md:
//      - transparent object/submesh, active skinning (b2), second VB (VB1),
//        WPO texture (VS SRV), invalid/unloaded texture, custom b1 bounds,
//        BlendEnable / AlphaToCoverageEnable (via ID3D11BlendState::GetDesc),
//        !DepthEnable / DepthWriteMask!=ALL / StencilEnable / DepthFunc mismatch
//        (via ID3D11DepthStencilState::GetDesc).
//      Every rejected item carries its own telemetry counter and executes on
//      the vanilla path.
//   5. FULL `SGfxContext` CACHE COHERENCY & DIAGNOSTIC VERIFY MODE:
//      Every D3D11 state/VB/IB/SRV/Sampler write mirrors straight back into
//      `SGfxContext` caches (via generated win64_v462_9281 SDK layouts) so
//      barrier items and downstream passes (`0x01c752d0`, `RenderParticles`)
//      see 100% consistent state. `MTS_OPT_MESH_PIPELINE_VERIFY=1` enables
//      pre-draw CB1 checks, CPU shadow + trailing-zero checks, periodic GPU
//      STAGING readbacks, and per-batch item conservation checks with automatic
//      circuit-breaker fallback.
//   6. NO ASSET DISTRIBUTION / ZERO SHADER BYTECODE MUTATION:
//      Implements D1a / D2a(W=64) / D2a(Seg) / D3a with batched ring Map/Unmap,
//      multi-submesh b1 slice reuse, inline texture fast-path, and O(N) stable
//      intrusive bucket grouping — zero shader patching, zero D3D global hooks.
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

namespace mts::mesh_pipe {

// Reuse verified D3D11.1 constants & basic structs from opt_mesh_dyn_cb.h
namespace d3d_const {
using namespace mts::mesh_cb::d3d_const;

inline constexpr uint32_t kDxgiFormatR16Uint            = 57u;  // 0x39 (0x01eb7ca2)
inline constexpr uint32_t kTopologyTriangleList         = 4u;   // D3D11_PRIMITIVE_TOPOLOGY_TRIANGLELIST
inline constexpr uint32_t kEngineTopoTriangleListIdx    = 3u;   // index into 0x027a06c0 -> 4
inline constexpr uint32_t kDepthWriteMaskAll            = 1u;   // D3D11_DEPTH_WRITE_MASK_ALL
inline constexpr uint32_t kCmpLess                      = 2u;   // D3D11_COMPARISON_LESS
inline constexpr uint32_t kCmpLessEqual                 = 4u;   // D3D11_COMPARISON_LESS_EQUAL
inline constexpr uint32_t kCmpGreater                   = 5u;   // D3D11_COMPARISON_GREATER
inline constexpr uint32_t kCmpGreaterEqual              = 7u;   // D3D11_COMPARISON_GREATER_EQUAL
inline constexpr uint32_t kMaxPsSrvSlots                = 16u;
inline constexpr uint32_t kMaxVsSrvSlots                = 16u;
inline constexpr uint32_t kCustomSrvCount               = 6u;
inline constexpr uint32_t kCustomB1MaxBytes             = kMeshB1PayloadBytes - 0x50u; // 144 B (0x90)
inline constexpr uint32_t kStateDescCacheSlots          = 64u;
inline constexpr float    kStageMaskEps                 = 9.99999975e-06f; // 0x027a3120 (1e-5f)

// Verified ID3D11DeviceContext / State vtable indices (cross-checked in test_mesh_pipeline.cpp)
inline constexpr size_t kVtStateGetDesc                 = 7u;
inline constexpr size_t kVtCtxPSSetShaderResources      = 8u;
inline constexpr size_t kVtCtxPSSetShader               = 9u;
inline constexpr size_t kVtCtxPSSetSamplers             = 10u;
inline constexpr size_t kVtCtxVSSetShader               = 11u;
inline constexpr size_t kVtCtxIASetInputLayout          = 17u;
inline constexpr size_t kVtCtxIASetVertexBuffers        = 18u;
inline constexpr size_t kVtCtxIASetIndexBuffer          = 19u;
inline constexpr size_t kVtCtxDrawIndexedInstanced      = 20u;
inline constexpr size_t kVtCtxIASetPrimitiveTopology    = 24u;
inline constexpr size_t kVtCtxVSSetShaderResources      = 25u;
inline constexpr size_t kVtCtxVSSetSamplers             = 26u;
inline constexpr size_t kVtCtxOMSetBlendState           = 35u;
inline constexpr size_t kVtCtxOMSetDepthStencilState    = 36u;
inline constexpr size_t kVtCtxRSSetState                = 43u;
} // namespace d3d_const

// ============================================================================
// Pure COM State Descriptor Layouts (cross-checked against <d3d11.h> in tests)
// ============================================================================
struct ComRenderTargetBlendDesc {
    int32_t  BlendEnable           = 0;
    uint32_t SrcBlend              = 0;
    uint32_t DestBlend             = 0;
    uint32_t BlendOp               = 0;
    uint32_t SrcBlendAlpha         = 0;
    uint32_t DestBlendAlpha        = 0;
    uint32_t BlendOpAlpha          = 0;
    uint8_t  RenderTargetWriteMask = 0;
    uint8_t  pad[3]{};
};
static_assert(sizeof(ComRenderTargetBlendDesc) == 32, "ComRenderTargetBlendDesc must be 32 B");

struct ComBlendDesc {
    int32_t                  AlphaToCoverageEnable  = 0;
    int32_t                  IndependentBlendEnable = 0;
    ComRenderTargetBlendDesc RenderTarget[8]{};
};
static_assert(sizeof(ComBlendDesc) == 264, "ComBlendDesc must match D3D11_BLEND_DESC (264 B)");

struct ComDepthStencilOpDesc {
    uint32_t StencilFailOp      = 0;
    uint32_t StencilDepthFailOp = 0;
    uint32_t StencilPassOp      = 0;
    uint32_t StencilFunc        = 0;
};
static_assert(sizeof(ComDepthStencilOpDesc) == 16, "ComDepthStencilOpDesc must be 16 B");

struct ComDepthStencilDesc {
    int32_t               DepthEnable      = 0;
    uint32_t              DepthWriteMask   = 0;
    uint32_t              DepthFunc        = 0;
    int32_t               StencilEnable    = 0;
    uint8_t               StencilReadMask  = 0;
    uint8_t               StencilWriteMask = 0;
    uint8_t               pad[2]{};
    ComDepthStencilOpDesc FrontFace{};
    ComDepthStencilOpDesc BackFace{};
};
static_assert(sizeof(ComDepthStencilDesc) == 52, "ComDepthStencilDesc must match D3D11_DEPTH_STENCIL_DESC (52 B)");

namespace detail_com {
using PfnStateGetBlendDesc        = void (STDMETHODCALLTYPE*)(void*, ComBlendDesc*);
using PfnStateGetDepthStencilDesc = void (STDMETHODCALLTYPE*)(void*, ComDepthStencilDesc*);
using PfnCtxPSSetSRVs             = void (STDMETHODCALLTYPE*)(void*, uint32_t, uint32_t, void* const*);
using PfnCtxPSSetSamplers         = void (STDMETHODCALLTYPE*)(void*, uint32_t, uint32_t, void* const*);
using PfnCtxSetShader             = void (STDMETHODCALLTYPE*)(void*, void*, void* const*, uint32_t);
using PfnCtxIASetInputLayout      = void (STDMETHODCALLTYPE*)(void*, void*);
using PfnCtxIASetVertexBuffers    = void (STDMETHODCALLTYPE*)(void*, uint32_t, uint32_t, void* const*, const uint32_t*, const uint32_t*);
using PfnCtxIASetIndexBuffer      = void (STDMETHODCALLTYPE*)(void*, void*, uint32_t, uint32_t);
using PfnCtxDrawIndexedInstanced  = void (STDMETHODCALLTYPE*)(void*, uint32_t, uint32_t, uint32_t, int32_t, uint32_t);
using PfnCtxIASetTopology         = void (STDMETHODCALLTYPE*)(void*, uint32_t);
using PfnCtxOMSetBlendState       = void (STDMETHODCALLTYPE*)(void*, void*, const float*, uint32_t);
using PfnCtxOMSetDepthStencil     = void (STDMETHODCALLTYPE*)(void*, void*, uint32_t);
using PfnCtxRSSetState            = void (STDMETHODCALLTYPE*)(void*, void*);

struct ComBlendStateVtbl {
    void*                reserved[7];
    PfnStateGetBlendDesc GetDesc; // 7
};

struct ComDepthStencilStateVtbl {
    void*                       reserved[7];
    PfnStateGetDepthStencilDesc GetDesc; // 7
};

struct ComMeshContextVtbl {
    mts::mesh_cb::detail_com::PfnQueryInterface        QueryInterface;          // 0
    mts::mesh_cb::detail_com::PfnAddRef                AddRef;                  // 1
    mts::mesh_cb::detail_com::PfnRelease               Release;                 // 2
    mts::mesh_cb::detail_com::PfnCtxGetDevice          GetDevice;               // 3
    void*                                              reserved_04_to_06[3];    // 4..6
    mts::mesh_cb::detail_com::PfnCtxSetCB              VSSetConstantBuffers;    // 7
    PfnCtxPSSetSRVs                                    PSSetShaderResources;    // 8
    PfnCtxSetShader                                    PSSetShader;             // 9
    PfnCtxPSSetSamplers                                PSSetSamplers;           // 10
    PfnCtxSetShader                                    VSSetShader;             // 11
    mts::mesh_cb::detail_com::PfnCtxDrawIndexed        DrawIndexed;             // 12
    mts::mesh_cb::detail_com::PfnCtxDraw               Draw;                    // 13
    mts::mesh_cb::detail_com::PfnCtxMap                Map;                     // 14
    mts::mesh_cb::detail_com::PfnCtxUnmap              Unmap;                   // 15
    mts::mesh_cb::detail_com::PfnCtxSetCB              PSSetConstantBuffers;    // 16
    PfnCtxIASetInputLayout                             IASetInputLayout;        // 17
    PfnCtxIASetVertexBuffers                           IASetVertexBuffers;      // 18
    PfnCtxIASetIndexBuffer                             IASetIndexBuffer;        // 19
    PfnCtxDrawIndexedInstanced                         DrawIndexedInstanced;    // 20
    void*                                              reserved_21_to_23[3];    // 21..23
    PfnCtxIASetTopology                                IASetPrimitiveTopology;  // 24
    PfnCtxPSSetSRVs                                    VSSetShaderResources;    // 25
    PfnCtxPSSetSamplers                                VSSetSamplers;           // 26
    void*                                              reserved_27_to_34[8];    // 27..34
    PfnCtxOMSetBlendState                              OMSetBlendState;         // 35
    PfnCtxOMSetDepthStencil                            OMSetDepthStencilState;  // 36
    void*                                              reserved_37_to_42[6];    // 37..42
    PfnCtxRSSetState                                   RSSetState;              // 43
    void*                                              reserved_44_to_45[2];    // 44..45
    mts::mesh_cb::detail_com::PfnCtxCopySubresRegion   CopySubresourceRegion;   // 46
    void*                                              reserved_47_to_111[65];  // 47..111
    mts::mesh_cb::detail_com::PfnCtxGetType            GetType;                 // 112
    void*                                              reserved_113_to_114[2];  // 113..114
    mts::mesh_cb::detail_com::PfnCtx1CopySubresRegion1 CopySubresourceRegion1;  // 115
    void*                                              reserved_116_to_118[3];  // 116..118
    mts::mesh_cb::detail_com::PfnCtx1SetCB1            VSSetConstantBuffers1;   // 119
    void*                                              reserved_120_to_122[3];  // 120..122
    mts::mesh_cb::detail_com::PfnCtx1SetCB1            PSSetConstantBuffers1;   // 123
    void*                                              reserved_124[1];         // 124
    mts::mesh_cb::detail_com::PfnCtx1GetCB1            VSGetConstantBuffers1;   // 125
    void*                                              reserved_126_to_128[3];  // 126..128
    mts::mesh_cb::detail_com::PfnCtx1GetCB1            PSGetConstantBuffers1;   // 129
};
} // namespace detail_com

// ============================================================================
// Audited Windows x64 Stellaris v4.6.2 (9281) RVAs, Globals & DX11 Slots
// ============================================================================
namespace v462_rva {
inline constexpr uint32_t kMeshDrawBatch         = 0x01c45740u;
inline constexpr uint32_t kBindStdTex            = 0x01c488b0u;
inline constexpr uint32_t kGetTextureObj         = 0x01ea1ca0u;
inline constexpr uint32_t kSetupB0PartA          = 0x01c3aa40u;
inline constexpr uint32_t kSetupB0PartB          = 0x01c3ad00u;
inline constexpr uint32_t kDefaultEffect         = 0x02ae1ee0u;

inline constexpr uint32_t kOpaqueQueueBase       = 0x02ad9bc0u; // stride 0x18 per pass
inline constexpr uint32_t kDebugFlagByte         = 0x0339b080u;
inline constexpr uint32_t kCustomPassFnPtr       = 0x0339b070u;
inline constexpr uint32_t kCustomB0FnPtr         = 0x0339b068u;
inline constexpr uint32_t kCustomB0CtxPtr        = 0x0339b078u;
inline constexpr uint32_t kMeshCbB0Ptr           = 0x0339b088u;
inline constexpr uint32_t kMeshCbB2Ptr           = 0x0339b098u;
inline constexpr uint32_t kMeshCbB1Ptr           = 0x0339b0a0u;
inline constexpr uint32_t kGfxMasterDevicePtr    = 0x034712f0u;

// DX11 dispatch table slots and their verified DX11 target RVAs (dx11_dispatch.txt)
inline constexpr uint32_t kSlotGetMasterDev      = 0x02a42970u;
inline constexpr uint32_t kFnGetMasterDevDX11    = 0x01eb5510u;
inline constexpr uint32_t kSlotGetGfxCtx         = 0x02a42a18u;
inline constexpr uint32_t kFnGetGfxCtxDX11       = 0x00296e50u;
inline constexpr uint32_t kSlotSetBlendState     = 0x02a42ad0u;
inline constexpr uint32_t kFnSetBlendStateDX11   = 0x01eb8280u;
inline constexpr uint32_t kSlotSetDepthStencil   = 0x02a42ae0u;
inline constexpr uint32_t kFnSetDepthStencilDX11 = 0x01eb8400u;
inline constexpr uint32_t kSlotSetRasterizer     = 0x02a42ad8u;
inline constexpr uint32_t kFnSetRasterizerDX11   = 0x01eb85c0u;
inline constexpr uint32_t kSlotSetShaderProg     = 0x02a42b10u;
inline constexpr uint32_t kFnSetShaderProgDX11   = 0x01eb5f70u;
inline constexpr uint32_t kSlotSetSRV            = 0x02a42b00u;
inline constexpr uint32_t kFnSetSRVDX11          = 0x01eb98d0u;
inline constexpr uint32_t kSlotSetVB             = 0x02a42b30u;
inline constexpr uint32_t kFnSetVBDX11           = 0x01eb76b0u;
inline constexpr uint32_t kSlotSetIB             = 0x02a42b80u;
inline constexpr uint32_t kFnSetIBDX11           = 0x01eb7c80u;
inline constexpr uint32_t kSlotSetTopo           = 0x02a42b20u;
inline constexpr uint32_t kFnSetTopoDX11         = 0x01eb5770u;
inline constexpr uint32_t kSlotUpdateCB          = 0x02a42ae8u;
inline constexpr uint32_t kFnUpdateCBDX11        = 0x01eb7e70u;
inline constexpr uint32_t kSlotSetCB             = 0x02a42af0u;
inline constexpr uint32_t kFnSetCBDX11           = 0x01eb7fe0u;
inline constexpr uint32_t kSlotDrawIndexed       = 0x02a42b78u;
inline constexpr uint32_t kFnDrawIndexedDX11     = 0x01eb58b0u;
inline constexpr uint32_t kSlotDrawIdxInst       = 0x02a42ba0u;
inline constexpr uint32_t kFnDrawIdxInstDX11     = 0x01eb58f0u;

inline constexpr uint8_t kSigMeshDrawBatch[12]   = { 0x48, 0x89, 0x5c, 0x24, 0x10, 0x44, 0x88, 0x4c, 0x24, 0x20, 0x48, 0x89 };
inline constexpr uint8_t kSigBindStdTex[12]      = { 0x48, 0x89, 0x5c, 0x24, 0x08, 0x48, 0x89, 0x6c, 0x24, 0x10, 0x48, 0x89 };
inline constexpr uint8_t kSigGetTextureObj[12]   = { 0x48, 0x89, 0x5c, 0x24, 0x08, 0x55, 0x56, 0x57, 0x41, 0x56, 0x41, 0x57 };
inline constexpr uint8_t kSigSetupB0PartA[12]    = { 0x48, 0x89, 0x5c, 0x24, 0x18, 0x55, 0x56, 0x57, 0x48, 0x83, 0xec, 0x50 };
inline constexpr uint8_t kSigSetupB0PartB[12]    = { 0x80, 0x3d, 0x82, 0x65, 0x83, 0x01, 0x00, 0x8b, 0x81, 0x94, 0x00, 0x00 };
} // namespace v462_rva

// ============================================================================
// Pipeline Modes, Configuration & Detailed Telemetry Stats
// ============================================================================
enum class MeshPipelineMode : uint8_t {
    InOrder   = 0, // D1a: 100% strict original draw order, batched ring Map/Unmap, b1 slice reuse
    Window64  = 1, // D2a(W=64): barrier-bounded 64-item stable state group
    Segmented = 2, // D2a(Seg): barrier-bounded full-segment O(N) stable state group
    Channel   = 3  // D3a: full-pass O(N) rigid channel (still flushes before trans/blend/stencil/!zwrite)
};

struct MeshPipelineConfig {
    bool             enabled                    = false;
    bool             allow_z_equal_reorder      = false; // default conservative: forces InOrder when false!
    bool             verify_mode                = false;
    MeshPipelineMode requested_mode             = MeshPipelineMode::InOrder;
    uint32_t         preferred_ring_bytes       = 32u * 1024u * 1024u;
    uint32_t         min_ring_bytes             = 64u * 1024u;
    uint32_t         max_discards_per_frame     = 8u;
    uint32_t         min_batch_items            = 8u;
    uint32_t         verify_gpu_readback_stride = 512u;
    // Live diagnostic / segment-isolation switches (fix4):
    bool             diag_skip_wpo_neg          = true;  // true = exact vanilla 0x01c45c44 skip while no wpo_id>=0 seen
    bool             diag_bind_neg_std_tex      = true;  // true = bind nullptr for tex_id==-1; false = exact BindStdTex skip
    bool             diag_force_state_bind      = false; // true = disable state/tex/VB/IB/CB1 dedup in flush_rigid_segment
    bool             diag_no_b1_reuse           = false; // true = fresh 256B b1 slice per submesh draw
    bool             diag_no_b1_stage_skip      = false; // true = bind both VS+PS b1 even when stage_mask==2
    bool             diag_barrier_bypass_all    = false; // true = reject whole batch to vanilla if any barrier item exists
    uint32_t         diag_flush_after_n         = 0u;    // >0 = force flush rigid segment after N draws (e.g. 1 = per-draw)
};

struct MeshPipelineStats {
    bool             enabled                       = false;
    bool             installed                     = false;
    bool             via_dyn_cb_bridge             = false;
    bool             verify_mode                   = false;
    bool             allow_z_equal_reorder         = false;
    bool             cap_checked                   = false;
    bool             cap_supported                 = false;
    bool             partial_copy_supported        = false;
    bool             circuit_breaker_tripped       = false;
    MeshPipelineMode requested_mode                = MeshPipelineMode::InOrder;
    MeshPipelineMode effective_mode                = MeshPipelineMode::InOrder;
    uint32_t         target_version                = 0u;
    uint32_t         hooks_ok                      = 0u;
    uint32_t         hooks_failed                  = 0u;
    uint32_t         ring_capacity_bytes           = 0u;
    uint32_t         ring_capacity_slots           = 0u;

    // Batch-level counters
    uint64_t batches_entered                       = 0u;
    uint64_t batches_handled                       = 0u;
    uint64_t batches_fallback_small                = 0u;
    uint64_t batches_fallback_dx11_mismatch        = 0u;
    uint64_t batches_fallback_debug_or_custom      = 0u;
    uint64_t batches_fallback_non_opaque_pass      = 0u;
    uint64_t batches_fallback_cap_or_device        = 0u;
    uint64_t batches_fallback_off_thread           = 0u;
    uint64_t batches_fallback_verify_cb_conflict   = 0u;
    uint64_t batches_fallback_discard_cap          = 0u;
    uint64_t batches_fallback_map_failure          = 0u;
    uint64_t batches_fallback_circuit_breaker      = 0u;
    uint64_t batches_fallback_barrier_mixed        = 0u;

    // Draw & state-switch counters
    uint64_t submesh_slots_seen                    = 0u;
    uint64_t skipped_wrong_queue                   = 0u;
    uint64_t eligible_draws_emitted                = 0u;
    uint64_t barrier_draws_emitted                 = 0u;
    uint64_t segments_flushed                      = 0u;
    uint64_t reorder_groups_formed                 = 0u;
    uint64_t b1_slices_allocated                   = 0u;
    uint64_t b1_slices_reused_multi_submesh        = 0u;
    uint64_t batched_map_no_overwrite              = 0u;
    uint64_t batched_map_discard                   = 0u;
    uint64_t device_recreations                    = 0u;
    uint64_t device_lost_events                    = 0u;

    // Actual D3D11 switch telemetry (measure real switch elimination!)
    uint64_t d3d_prog_switches                     = 0u;
    uint64_t d3d_bs_switches                       = 0u;
    uint64_t d3d_ds_switches                       = 0u;
    uint64_t d3d_rs_switches                       = 0u;
    uint64_t d3d_vb_ib_switches                    = 0u;
    uint64_t d3d_srv_switches                      = 0u;
    uint64_t d3d_sampler_switches                  = 0u;
    uint64_t d3d_vs_srv_switches                   = 0u;
    uint64_t d3d_vs_sampler_switches               = 0u;
    uint64_t wpo_tex_id_neg_eligible               = 0u;
    uint64_t wpo_tex_id_pos_eligible               = 0u;
    uint64_t d3d_cb1_vs_binds                      = 0u;
    uint64_t d3d_cb1_ps_binds                      = 0u;
    uint64_t d3d_draw_indexed_calls                = 0u;
    uint64_t d3d_draw_indexed_instanced_calls      = 0u;
    uint64_t inst_instances_emitted                = 0u;
    uint64_t inst_draws_saved                      = 0u;
    uint64_t inst_singletons_fallback              = 0u;
    uint64_t inst_max_count_seen                   = 0u;
    uint64_t inst_distinct_matrix_batches          = 0u;
    uint64_t inst_shader_fallback                  = 0u;
    uint64_t inst_ring_fallback                    = 0u;

    // Per-state barrier rejection counters (COMMUTATIVITY_BARRIERS.md #1..#8)
    uint64_t reject_mesh_obj_or_model_null         = 0u;
    uint64_t reject_transparent_obj                = 0u;
    uint64_t reject_transparent_submesh            = 0u;
    uint64_t reject_active_skin                    = 0u;
    uint64_t reject_second_vb                      = 0u;
    uint64_t reject_effect_null_or_missing         = 0u;
    uint64_t reject_blend_or_a2c                   = 0u;
    uint64_t reject_depth_stencil                  = 0u;
    uint64_t reject_depth_func_mismatch            = 0u;
    uint64_t reject_wpo_tex                        = 0u;
    uint64_t reject_wpo_tex_unresolved             = 0u;
    uint64_t reject_no_std_tex_with_tex            = 0u;
    uint64_t reject_tex_unresolved                 = 0u;
    uint64_t reject_custom_b1_bounds               = 0u;
    uint64_t reject_custom_srv_slot_oob            = 0u;
    uint64_t reject_sampler_slot_oob               = 0u;
    uint64_t reject_vb_or_ib_invalid               = 0u;

    // Diagnostic verify mode counters
    uint64_t verify_draws_checked                  = 0u;
    uint64_t verify_vs_cb1_checks                  = 0u;
    uint64_t verify_ps_cb1_checks                  = 0u;
    uint64_t verify_cpu_shadow_checks              = 0u;
    uint64_t verify_tail_zero_checks               = 0u;
    uint64_t verify_gpu_staging_readbacks          = 0u;
    uint64_t verify_conservation_checks            = 0u;
    uint64_t verify_mismatches                     = 0u;
    char     first_mismatch_reason[160]{};

    // Per-branch & live-diagnostic telemetry (fix4)
    uint64_t stale_cb_callback_refreshes           = 0u;
    uint64_t barrier_b1_updates                    = 0u;
    uint64_t barrier_b2_updates                    = 0u;
    uint64_t barrier_wpo_binds                     = 0u;
    uint64_t barrier_wpo_neg_skips                 = 0u;
    uint64_t barrier_custom_srv_binds              = 0u;
    uint64_t barrier_vb1_draws                     = 0u;
    uint64_t fast_wpo_neg_skips                    = 0u;
    uint64_t fast_std_tex_neg_binds                = 0u;
    uint64_t fast_std_tex_neg_skips                = 0u;
    uint64_t fast_custom_srv_binds                 = 0u;
    uint64_t b1_stage_mask_2_draws                 = 0u;
    uint64_t b1_stage_mask_3_draws                 = 0u;
    bool     diag_skip_wpo_neg                     = true;
    bool     diag_bind_neg_std_tex                 = true;
    bool     diag_force_state_bind                 = false;
    bool     diag_no_b1_reuse                      = false;
    bool     diag_no_b1_stage_skip                 = false;
    bool     diag_barrier_bypass_all               = false;
    uint32_t diag_flush_after_n                    = 0u;
};

// Engine helper function signatures used strictly for barrier fallback & b0 setup
using FnMeshBindStdTex  = void  (__fastcall*)(void* gfx_ctx, void* renderer, const void* mat, const void* effect, void* tex_cache);
using FnMeshGetTexObj   = void* (__fastcall*)(void* tex_mgr, int32_t tex_id);
using FnMeshSetupB0A    = void  (__fastcall*)(void* renderer);
using FnMeshSetupB0B    = void  (__fastcall*)(void* renderer, void* b0_out);
using FnMeshCustomB0    = void  (__fastcall*)(void* b0_ctx, void* b0_out, void* cam, uint32_t zero_flag);
using FnGfxSetStateObj  = void  (__fastcall*)(void* gfx_ctx, void* state_obj);
using FnGfxSetShaderPrg = void  (__fastcall*)(void* gfx_ctx, void* prog);
using FnGfxSetSRV       = void  (__fastcall*)(void* gfx_ctx, uint32_t count, void* const* tex_arr, uint32_t stage_mask, uint32_t slot, void* const* sampler_arr);
using FnGfxSetVB        = void  (__fastcall*)(void* gfx_ctx, uint32_t count, void* const* vb_arr, uint32_t start_slot, const uint32_t* offsets, const uint32_t* strides);
using FnGfxSetIB        = void  (__fastcall*)(void* gfx_ctx, void* ib_obj);
using FnGfxSetTopo      = void  (__fastcall*)(void* gfx_ctx, int32_t topo_idx);

struct MeshPipelineCallbacks {
    FnMeshBindStdTex                  bind_std_tex      = nullptr;
    FnMeshGetTexObj                   get_tex_obj       = nullptr;
    FnMeshSetupB0A                    setup_b0_a        = nullptr;
    FnMeshSetupB0B                    setup_b0_b        = nullptr;
    mts::mesh_cb::FnGfxUpdateCB       orig_update_cb    = nullptr;
    mts::mesh_cb::FnGfxSetCB          orig_set_cb       = nullptr;
    mts::mesh_cb::FnGfxDrawIndexed    orig_draw_indexed = nullptr;
    mts::mesh_cb::FnGfxEnsureCtxReady ensure_ctx_ready  = nullptr;
    FnGfxSetStateObj                  set_blend_state   = nullptr;
    FnGfxSetStateObj                  set_ds_state      = nullptr;
    FnGfxSetStateObj                  set_rs_state      = nullptr;
    FnGfxSetShaderPrg                 set_shader_prog   = nullptr;
    FnGfxSetSRV                       set_srv           = nullptr;
    FnGfxSetVB                        set_vb            = nullptr;
    FnGfxSetIB                        set_ib            = nullptr;
    FnGfxSetTopo                      set_topo          = nullptr;
};

struct MeshPipelineBatchContext {
    void*       renderer        = nullptr;
    void*       cam             = nullptr;
    void*       gfx_ctx         = nullptr;
    void*       live_imm_ctx    = nullptr;
    void*       live_dev        = nullptr;
    void*       b0_cb           = nullptr;
    void*       b1_cb           = nullptr;
    void*       b2_cb           = nullptr;
    void*       default_effect  = nullptr;
    void*       custom_b0_fn    = nullptr;
    void*       custom_b0_ctx   = nullptr;
    const void* queue_items     = nullptr;
    int32_t     queue_count     = 0;
    int32_t     pass            = 1;
    uint8_t     is_trans        = 0u;
    uint8_t     debug_flag      = 0u;
    void*       custom_pass_fn  = nullptr;
    bool        b0_already_set  = false; // unit tests may skip real engine b0 setup
};

// Pure-core processor — fully unit-testable with fake OR real D3D11 contexts
class MeshPipelineCore {
public:
    MeshPipelineCore() = default;
    ~MeshPipelineCore() = default;

    MeshPipelineCore(const MeshPipelineCore&)            = delete;
    MeshPipelineCore& operator=(const MeshPipelineCore&) = delete;

    void configure(const MeshPipelineConfig& cfg, const MeshPipelineCallbacks& cbs) noexcept;
    void set_runtime_cb_helpers(
        mts::mesh_cb::FnGfxUpdateCB       orig_update_cb,
        mts::mesh_cb::FnGfxSetCB          orig_set_cb,
        mts::mesh_cb::FnGfxEnsureCtxReady ensure_ctx_ready) noexcept;
    void set_enabled(bool en) noexcept;
    bool is_enabled() const noexcept {
        return enabled_flag_.load(std::memory_order_acquire) &&
               !circuit_breaker_flag_.load(std::memory_order_acquire);
    }

    // Returns true if the batch was executed by this pipeline (vanilla MUST be skipped).
    // Returns false if rejected before drawing (vanilla MUST run normally).
    bool execute_opaque_batch(const MeshPipelineBatchContext& bc) noexcept;
    void record_dx11_mismatch_fallback() noexcept { ++stats_.batches_fallback_dx11_mismatch; }

    void shutdown(bool process_terminating) noexcept;
    MeshPipelineStats stats() const noexcept;
    void* active_ring_buffer() const noexcept { return ring_buf_; }

    // Optional override for isolated unit tests (nullptr = use live opt_mesh_instance core).
    void set_instance_core_override(void* core_ptr) noexcept { instance_core_override_ = core_ptr; }

private:
    enum class CapState : uint8_t {
        Unchecked          = 0,
        Supported          = 1,
        UnsupportedLatched = 2,
        DeviceLostLatched  = 3
    };

    enum class RejectCode : uint8_t {
        Ok = 0,
        ObjOrModelNull,
        TransparentObj,
        TransparentSubmesh,
        ActiveSkin,
        SecondVB,
        EffectNullOrMissing,
        BlendOrA2C,
        DepthStencil,
        WpoTex,
        WpoTexUnresolved,
        NoStdTexWithTex,
        TexUnresolved,
        CustomB1Bounds,
        CustomSrvSlotOob,
        SamplerSlotOob,
        VbOrIbInvalid
    };

    struct BlendCacheEntry {
        void*   key        = nullptr;
        uint8_t opaque_ok  = 0u;
        uint8_t valid      = 0u;
    };

    struct DepthCacheEntry {
        void*    key       = nullptr;
        uint32_t depth_fn  = 0u;
        uint8_t  depth_ok  = 0u;
        uint8_t  valid     = 0u;
    };

    struct ResolvedTexSlot {
        void*    sampler_wrapper = nullptr;
        void*    gfx_tex         = nullptr; // after redirect resolution
        uint32_t d3d_slot        = 0u;
        uint8_t  tex_id_neg      = 0u;      // 1 = source material tex_id < 0
    };

    struct RigidDrawRecord {
        const void* effect_ptr      = nullptr;
        const void* submesh_ptr     = nullptr;
        void*       d3d_il          = nullptr;
        void*       d3d_vs          = nullptr;
        void*       d3d_ps          = nullptr;
        void*       shader_prog     = nullptr;
        void*       bs_wrapper      = nullptr;
        void*       ds_wrapper      = nullptr;
        void*       rs_wrapper      = nullptr;
        void*       d3d_bs          = nullptr;
        void*       d3d_ds          = nullptr;
        void*       d3d_rs          = nullptr;
        void*       vb0_d3d         = nullptr;
        void*       ib_d3d          = nullptr;
        uint32_t    vb0_stride      = 0u;
        uint32_t    vb0_vcount      = 0u;
        uint32_t    ib_icount       = 0u;
        uint32_t    depth_func      = 0u;
        uint32_t    stage_mask      = 2u;
        uint8_t     has_wpo_tex     = 0u;
        uint8_t     wpo_skip_bind   = 0u; // 1 = exact vanilla skip (wpo_id < 0 && no prior wpo_id >= 0 in batch)
        ResolvedTexSlot wpo_tex{};
        uint32_t    std_tex_count   = 0u;
        uint32_t    custom_tex_cnt  = 0u;
        uint8_t     std_skip_bind[3]{};
        ResolvedTexSlot std_tex[3]{};
        ResolvedTexSlot custom_tex[d3d_const::kCustomSrvCount]{};
        uint32_t    payload_idx     = 0u; // index into staged_payloads_
        uint32_t    orig_seq        = 0u;
        uint64_t    state_hash      = 0u;
        uint64_t    b1_tail_hash    = 0u; // FNV-1a of payload[64..223] (160 B) when instancing active
        uint32_t    next_in_bucket  = 0xFFFFFFFFu;
        uint32_t    assigned_fc     = 0u; // ring first_constant (in float4 units)
    };

    struct BarrierDrawRecord {
        const void* queue_item   = nullptr;
        const void* mesh_obj     = nullptr;
        const void* submesh_ptr  = nullptr;
        const void* mat_entry    = nullptr;
        const void* effect_ptr   = nullptr;
        int32_t     effect_idx   = -1;
        uint8_t     is_opaque_ok = 0u; // 1 = pure opaque skin/vb1 eligible for Channel deferral
    };

    struct BucketHead {
        uint32_t gen        = 0u;
        uint32_t head       = 0xFFFFFFFFu;
        uint32_t tail       = 0xFFFFFFFFu;
        uint32_t next_group = 0xFFFFFFFFu;
    };

    struct EffectGroupHead {
        const void* effect_ptr  = nullptr;
        uint32_t    gen         = 0u;
        uint32_t    first_bkt   = 0xFFFFFFFFu;
        uint32_t    last_bkt    = 0xFFFFFFFFu;
        uint32_t    next_effect = 0xFFFFFFFFu;
    };

    bool ensure_device_and_ring_ready(
        void*  d3d_ctx,
        void*  live_imm_ctx,
        void*  live_dev,
        void** out_batch_ctx1,
        void** out_batch_dev) noexcept;
    void release_com_resources(bool allow_com_release) noexcept;
    bool check_blend_opaque_cached(void* d3d_bs) noexcept;
    bool check_depth_opaque_cached(void* d3d_ds, uint32_t* out_depth_func) noexcept;
    void tally_reject(RejectCode rc) noexcept;
    bool records_same_state(const RigidDrawRecord& a, const RigidDrawRecord& b, bool match_b1_tail) const noexcept;
    void build_order_indices(MeshPipelineMode mode, size_t count, bool match_b1_tail) noexcept;
    bool flush_rigid_segment(
        void*            d3d_ctx,
        void*            batch_ctx1,
        void*            batch_dev,
        void*            gfx_ctx,
        MeshPipelineMode mode,
        void*            inst_core_void,
        uint32_t*        inout_vs_b1_fc,
        uint32_t*        inout_ps_b1_fc,
        uint64_t*        inout_vs_b1_gen,
        uint64_t*        inout_ps_b1_gen) noexcept;
    void execute_barrier_item(
        void*                    gfx_ctx,
        void*                    renderer,
        void*                    b1_cb,
        void*                    b2_cb,
        const BarrierDrawRecord& br,
        uint8_t*                 inout_vanilla_tex_cache,
        bool*                    inout_batch_saw_pos_wpo,
        uint32_t*                inout_vs_b1_fc,
        uint32_t*                inout_ps_b1_fc,
        uint64_t*                inout_vs_b1_gen,
        uint64_t*                inout_ps_b1_gen) noexcept;
    friend bool batch_has_barrier(MeshPipelineCore& core, const MeshPipelineBatchContext& bc) noexcept;
    void verify_before_draw(
        void*                  d3d_ctx,
        void*                  batch_ctx1,
        const RigidDrawRecord& rec,
        uint32_t               fc) noexcept;
    void record_verify_mismatch(const char* fmt, ...) noexcept;

    MeshPipelineConfig    cfg_{};
    MeshPipelineCallbacks cbs_{};
    MeshPipelineStats     stats_{};

    std::atomic<bool>     enabled_flag_{false};
    std::atomic<bool>     circuit_breaker_flag_{false};

    CapState              cap_state_                  = CapState::Unchecked;
    // Keyed strictly by ID3D11Device* — NEVER caches raw ID3D11DeviceContext* / ID3D11DeviceContext1* across frames!
    void*                 bound_dev_                  = nullptr;
    void*                 ring_buf_                   = nullptr;
    void*                 staging_verify_cb_          = nullptr;
    void*                 instance_core_override_     = nullptr;
    uint32_t              ring_cap_slots_             = 0u;
    uint32_t              write_cursor_               = 0u;
    uint32_t              discards_this_frame_        = 0u;
    uint64_t              ring_discard_gen_           = 0u;
    bool                  ring_needs_initial_discard_ = true;

    BlendCacheEntry       blend_cache_[d3d_const::kStateDescCacheSlots]{};
    DepthCacheEntry       depth_cache_[d3d_const::kStateDescCacheSlots]{};

    // Reusable zero-malloc-per-frame scratch vectors
    std::vector<RigidDrawRecord>                  rigid_records_;
    std::vector<mts::mesh_cb::PaddedB1Slice256>   staged_payloads_;
    std::vector<uint32_t>                         staged_stage_masks_;
    std::vector<uint32_t>                         order_indices_;
    std::vector<uint32_t>                         pay_to_slot_;
    std::vector<BucketHead>                       bucket_table_;
    std::vector<EffectGroupHead>                  effect_table_;
    std::vector<BarrierDrawRecord>                deferred_barriers_;
    std::vector<mts::mesh_cb::PaddedB1Slice256>   shadow_ring_slices_;
    std::vector<uint8_t>                          inst_matrix_scratch_;
    uint32_t                                      bucket_gen_ = 1u;
    uint32_t                                      effect_gen_ = 1u;
};

// ============================================================================
// Standard Pluggable Module Lifecycle API
// ============================================================================
OptModuleResult   init_opt_mesh_pipeline(const MtContext& ctx) noexcept;
// Render thread only, at a frame boundary after all prior draws have completed.
void set_opt_mesh_pipeline_runtime_enabled(bool enabled) noexcept;
bool is_opt_mesh_pipeline_runtime_enabled() noexcept;
void              shutdown_opt_mesh_pipeline(bool process_terminating) noexcept;
void              append_opt_mesh_pipeline_json(char* buf, size_t buf_cap, size_t* pos) noexcept;
MeshPipelineStats get_opt_mesh_pipeline_stats() noexcept;

} // namespace mts::mesh_pipe
