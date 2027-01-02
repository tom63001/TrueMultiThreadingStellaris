#pragma once

// ============================================================================
// Production Module: Particle Dynamic VB Streaming (`opt_particle_vb_stream`)
// Track A1 — Windows x64 Stellaris v4.6.2 "Corona Borealis" (9281)
//
// NON-NEGOTIABLE INVARIANTS:
//   1. STRICT PE IMPORT HYGIENE:
//      Zero static linkage to d3d11.lib, dxgi.lib, or dxguid.lib.
//      100% pure COM typed vtable struct dispatch; only KERNEL32.dll APIs.
//   2. PARTICLE-EXCLUSIVE HOOK SITES (ZERO OVERLAP WITH MESH / TRAIL / S6 / S9D):
//      - CPdxParticleRenderer::RenderParticles  (0x01c4b4d0) — scope guard
//      - FlushParticleBatch                     (0x01c4ad90) — batch recorder
//      - DrawParticleQuadsDirect                (0x01c499d0) — order barrier
//      - DrawParticleRibbons                    (0x01c49e30) — order barrier
//      Never hooks global GfxUpdateVertexBuffer (0x01eb7120) or GfxSetCB.
//      Reads [0x02a42af0] live during replay so `opt_mesh_dyn_cb` composes cleanly.
//   3. DEFAULT-OFF & FULL PASS-THROUGH ON v3.14 / UNKNOWN BINARIES:
//      Only activates on Windows x64 Stellaris v4.6.2 (9281) when
//      `MTS_OPT_PARTICLE_VB_STREAM=1` (missing-key default: false).
//      Installs 0 hooks on v3.14.1592653 (b9c5) and unknown binaries.
//   4. BIT-EXACT EQUIVALENCE:
//      Preserves exact vertex bytes, world matrices, particle params, material
//      state transitions, DrawIndexedInstanced count/order, RNG, and lifecycle.
//      Never modifies shader bytecode, source particle arrays (+0x1e), or quality.
// ============================================================================

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif

#include <windows.h>
#include <cstddef>
#include <cstdint>

#include "mt_module.h"

namespace mts::particle_vb {

// ============================================================================
// Pure COM D3D11 / D3D11.1 Subset (0 external headers / 0 .lib imports)
// Cross-checked against <d3d11_1.h> via static_assert in test_particle_vb_stream.cpp
// ============================================================================

// MIDL_INTERFACE("bb2c6faa-b5fb-4082-8e6b-388b8cfa90e1") ID3D11DeviceContext1
inline constexpr GUID kIID_ID3D11DeviceContext1 = {
    0xbb2c6faau,
    0xb5fbu,
    0x4082u,
    { 0x8eu, 0x6bu, 0x38u, 0x8bu, 0x8cu, 0xfau, 0x90u, 0xe1u }
};

namespace d3d_const {

inline constexpr uint32_t kUsageDefault   = 0u;
inline constexpr uint32_t kUsageImmutable = 1u;
inline constexpr uint32_t kUsageDynamic   = 2u;
inline constexpr uint32_t kUsageStaging   = 3u;

inline constexpr uint32_t kBindVertexBuffer   = 0x1u;
inline constexpr uint32_t kBindConstantBuffer = 0x4u;

inline constexpr uint32_t kCpuAccessWrite = 0x10000u;
inline constexpr uint32_t kCpuAccessRead  = 0x20000u;

inline constexpr uint32_t kMapRead         = 1u;
inline constexpr uint32_t kMapWriteDiscard = 4u;

inline constexpr uint32_t kContextImmediate    = 0u;
inline constexpr uint32_t kFeatureD3d11Options = 5u;

inline constexpr uint32_t kDefaultRingMB   = 64u;
inline constexpr uint32_t kMinRingMB       = 4u;
inline constexpr uint32_t kMaxRingMB       = 128u;
inline constexpr uint32_t kDefaultCbRingMB = 16u;
inline constexpr uint32_t kMinCbRingMB     = 2u;
inline constexpr uint32_t kMaxCbRingMB     = 64u;
inline constexpr uint32_t kAlignBytes      = 16u;
inline constexpr uint32_t kCbAlignBytes    = 256u;
inline constexpr uint32_t kCbAlignConsts   = 16u;
inline constexpr uint32_t kMaxWorldMats    = 50u;
inline constexpr uint32_t kMatFloats       = 16u;
inline constexpr uint32_t kMatBytes        = 64u;
inline constexpr uint32_t kParamFloats     = 6u;
inline constexpr uint32_t kParamBytes      = 24u;
inline constexpr uint32_t kMaxWmSliceBytes = 3328u; // align_up(50 * 64, 256)
inline constexpr uint32_t kTexEntryBytes   = 20u;
inline constexpr uint32_t kVerifyStageCap  = 128u * 1024u;

inline constexpr uint32_t kStageMaskVS       = 2u;
inline constexpr uint32_t kCbSlotWorldMats   = 3u;
inline constexpr uint32_t kCbRegWorldMats    = 0x2au;
inline constexpr uint32_t kCbSlotParams      = 2u;
inline constexpr uint32_t kCbRegParams       = 0x24u;
inline constexpr uint32_t kTopologyTriangles = 3u;

inline constexpr size_t kVtRelease              = 2u;
inline constexpr size_t kVtDevCreateBuffer      = 3u;
inline constexpr size_t kVtDevCheckFeatureSupp  = 33u;
inline constexpr size_t kVtCtxVSSetCB           = 7u;
inline constexpr size_t kVtCtxMap               = 14u;
inline constexpr size_t kVtCtxUnmap             = 15u;
inline constexpr size_t kVtCtxIASetVB           = 18u;
inline constexpr size_t kVtCtxDrawIdxInst       = 20u;
inline constexpr size_t kVtCtxCopySubresReg     = 46u;
inline constexpr size_t kVtCtxVSGetCB           = 72u;
inline constexpr size_t kVtCtxGetType           = 112u;
inline constexpr size_t kVtCtx1VSSetCB1         = 119u;
inline constexpr size_t kVtCtx1VSGetCB1         = 125u;

} // namespace d3d_const

struct ComBufferDesc {
    uint32_t ByteWidth           = 0u;
    uint32_t Usage               = 0u;
    uint32_t BindFlags           = 0u;
    uint32_t CPUAccessFlags      = 0u;
    uint32_t MiscFlags           = 0u;
    uint32_t StructureByteStride = 0u;
};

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

struct ComBox {
    uint32_t left   = 0u;
    uint32_t top    = 0u;
    uint32_t front  = 0u;
    uint32_t right  = 0u;
    uint32_t bottom = 1u;
    uint32_t back   = 1u;
};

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

namespace detail_com {
using PfnQueryInterface         = HRESULT (STDMETHODCALLTYPE*)(void*, const GUID&, void**);
using PfnAddRef                 = ULONG   (STDMETHODCALLTYPE*)(void*);
using PfnRelease                = ULONG   (STDMETHODCALLTYPE*)(void*);
using PfnDevCreateBuffer        = HRESULT (STDMETHODCALLTYPE*)(void*, const ComBufferDesc*, const ComSubresourceData*, void**);
using PfnDevCheckFeatureSupport = HRESULT (STDMETHODCALLTYPE*)(void*, uint32_t, void*, uint32_t);
using PfnCtxSetCB               = void    (STDMETHODCALLTYPE*)(void*, uint32_t, uint32_t, void* const*);
using PfnCtxMap                 = HRESULT (STDMETHODCALLTYPE*)(void*, void*, uint32_t, uint32_t, uint32_t, ComMappedSubresource*);
using PfnCtxUnmap               = void    (STDMETHODCALLTYPE*)(void*, void*, uint32_t);
using PfnCtxIASetVB             = void    (STDMETHODCALLTYPE*)(void*, uint32_t, uint32_t, void* const*, const uint32_t*, const uint32_t*);
using PfnCtxDrawIdxInst         = void    (STDMETHODCALLTYPE*)(void*, uint32_t, uint32_t, uint32_t, int32_t, uint32_t);
using PfnCtxCopySubresRegion    = void    (STDMETHODCALLTYPE*)(void*, void*, uint32_t, uint32_t, uint32_t, uint32_t, void*, uint32_t, const ComBox*);
using PfnCtxGetCB               = void    (STDMETHODCALLTYPE*)(void*, uint32_t, uint32_t, void**);
using PfnCtxGetType             = uint32_t(STDMETHODCALLTYPE*)(void*);
using PfnCtx1SetCB1             = void    (STDMETHODCALLTYPE*)(void*, uint32_t, uint32_t, void* const*, const uint32_t*, const uint32_t*);
using PfnCtx1GetCB1             = void    (STDMETHODCALLTYPE*)(void*, uint32_t, uint32_t, void**, uint32_t*, uint32_t*);

struct ComUnknownVtbl {
    PfnQueryInterface QueryInterface; // 0
    PfnAddRef         AddRef;         // 1
    PfnRelease        Release;        // 2
};

struct ComDeviceVtbl {
    PfnQueryInterface         QueryInterface;        // 0
    PfnAddRef                 AddRef;                // 1
    PfnRelease                Release;               // 2
    PfnDevCreateBuffer        CreateBuffer;          // 3
    void*                     reserved_04_to_32[29]; // 4..32
    PfnDevCheckFeatureSupport CheckFeatureSupport;   // 33
};

struct ComDeviceContextVtbl {
    PfnQueryInterface      QueryInterface;        // 0
    PfnAddRef              AddRef;                // 1
    PfnRelease             Release;               // 2
    void*                  reserved_03_to_06[4];  // 3..6
    PfnCtxSetCB            VSSetConstantBuffers;  // 7
    void*                  reserved_08_to_13[6];  // 8..13
    PfnCtxMap              Map;                   // 14
    PfnCtxUnmap            Unmap;                 // 15
    void*                  reserved_16_to_17[2];  // 16..17
    PfnCtxIASetVB          IASetVertexBuffers;    // 18
    void*                  reserved_19[1];        // 19
    PfnCtxDrawIdxInst      DrawIndexedInstanced;  // 20
    void*                  reserved_21_to_45[25]; // 21..45
    PfnCtxCopySubresRegion CopySubresourceRegion; // 46
    void*                  reserved_47_to_71[25]; // 47..71
    PfnCtxGetCB            VSGetConstantBuffers;  // 72
    void*                  reserved_73_to_111[39];// 73..111
    PfnCtxGetType          GetType;               // 112
};

struct ComDeviceContext1Vtbl {
    ComDeviceContextVtbl base;                    // 0..112
    void*                reserved_113_to_118[6];  // 113..118
    PfnCtx1SetCB1        VSSetConstantBuffers1;   // 119
    void*                reserved_120_to_124[5];  // 120..124
    PfnCtx1GetCB1        VSGetConstantBuffers1;   // 125
};
} // namespace detail_com

// ============================================================================
// Verified Stellaris v4.6.2 "Corona Borealis" (9281) Particle RVAs & Signatures
// ============================================================================
namespace v462_rva {

// 5 particle-exclusive hook sites (0 overlap with any other module)
inline constexpr uint32_t kRenderParticles        = 0x01c4b4d0u;
inline constexpr uint32_t kFlushParticleBatch     = 0x01c4ad90u;
inline constexpr uint32_t kDrawParticleDirect     = 0x01c499d0u;
inline constexpr uint32_t kDrawParticleRibbons    = 0x01c49e30u;
inline constexpr uint32_t kAppendToBatch          = 0x01c4b200u;

// Expected native DX11 dispatch targets (verified at runtime)
inline constexpr uint32_t kGfxUpdateVBD3D11       = 0x01eb7120u;
inline constexpr uint32_t kGfxSetVBD3D11          = 0x01eb76b0u;
// DX11 dispatch table2 (store at 0x01e9fc80 -> [0x02a42ba0] = 0x01eb58f0);
// 0x01eaa9d0 was table3 fallback and caused fb_foreign_dispatch in r3partdiag.
inline constexpr uint32_t kGfxDrawIndexedInst     = 0x01eb58f0u;
inline constexpr uint32_t kGfxEnsureCtxReady      = 0x01eb3180u;
inline constexpr uint32_t kGetTextureByKey        = 0x01ea1ca0u;

// Inner RenderParticles helpers called directly during Mode 2 partial reuse
// (0 detours installed; 12-byte signatures verified at init time)
inline constexpr uint32_t kBuildParticleQuads      = 0x01e96640u;
inline constexpr uint32_t kUsesParticleObjScale    = 0x01e96970u;
inline constexpr uint32_t kCheckParticleBatchFlush = 0x01c4b120u;

// Dispatch table pointer slots (.data)
inline constexpr uint32_t kSlotGetGfxMaster       = 0x02a42970u;
inline constexpr uint32_t kSlotGetGfxApiType      = 0x02a42980u;
inline constexpr uint32_t kSlotGetGfxContext      = 0x02a42a18u;
inline constexpr uint32_t kSlotUpdateVB           = 0x02a42a98u;
inline constexpr uint32_t kSlotSetState1          = 0x02a42ad0u;
inline constexpr uint32_t kSlotSetState3          = 0x02a42ad8u;
inline constexpr uint32_t kSlotSetState2          = 0x02a42ae0u;
inline constexpr uint32_t kSlotUpdateCB           = 0x02a42ae8u;
inline constexpr uint32_t kSlotSetCB              = 0x02a42af0u;
inline constexpr uint32_t kSlotSetTexture         = 0x02a42b00u;
inline constexpr uint32_t kSlotSetState0          = 0x02a42b10u;
inline constexpr uint32_t kSlotSetTopology        = 0x02a42b20u;
inline constexpr uint32_t kSlotSetVB              = 0x02a42b30u;
inline constexpr uint32_t kSlotDrawIndexedInst    = 0x02a42ba0u;

// Engine globals (.data / .bss)
inline constexpr uint32_t kGlobalCanNoOverwrite   = 0x02a42690u;
inline constexpr uint32_t kGlobalBatchingEnabled  = 0x02a42691u;
inline constexpr uint32_t kGlobalBucketsPtr       = 0x02ad9f30u;
inline constexpr uint32_t kGlobalBucketCount      = 0x02ad9f3cu;
inline constexpr uint32_t kGlobalWorldMatsPtr     = 0x02ad9f48u;
inline constexpr uint32_t kGlobalWorldMatsCap     = 0x02ad9f50u;
inline constexpr uint32_t kGlobalWorldMatsCount   = 0x02ad9f54u;
inline constexpr uint32_t kGlobalDefaultMatEntry  = 0x02ae1ee0u;
inline constexpr uint32_t kGlobalWorldMatsCB      = 0x0339b0d8u;
inline constexpr uint32_t kGlobalQuadVB           = 0x0339b0e8u;
inline constexpr uint32_t kGlobalInstanceVB       = 0x0339b0f0u;
inline constexpr uint32_t kGlobalParamsCB         = 0x0339b108u;
inline constexpr uint32_t kGlobalMaxEmitterEntries= 0x0339b128u;
inline constexpr uint32_t kGlobalMasterDevice     = 0x034712f0u;

// Verified 12-byte prologue signatures (extracted via inspect_rva.py --target 4.6.2)
inline constexpr uint8_t kSigRenderParticles[12] = {
    0x48, 0x89, 0x54, 0x24, 0x10, 0x55, 0x56, 0x57, 0x41, 0x54, 0x41, 0x55
};
inline constexpr uint8_t kSigFlushParticleBatch[12] = {
    0x4c, 0x89, 0x44, 0x24, 0x18, 0x48, 0x89, 0x54, 0x24, 0x10, 0x53, 0x56
};
inline constexpr uint8_t kSigDrawParticleDirect[12] = {
    0x4c, 0x89, 0x4c, 0x24, 0x20, 0x4c, 0x89, 0x44, 0x24, 0x18, 0x48, 0x89
};
inline constexpr uint8_t kSigDrawParticleRibbons[12] = {
    0x4c, 0x89, 0x4c, 0x24, 0x20, 0x4c, 0x89, 0x44, 0x24, 0x18, 0x48, 0x89
};
inline constexpr uint8_t kSigAppendToBatch[12] = {
    0x85, 0xd2, 0x0f, 0x8e, 0xc6, 0x02, 0x00, 0x00, 0x48, 0x8b, 0xc4, 0x41
};
inline constexpr uint8_t kSigEnsureCtxReady[12] = {
    0x40, 0x57, 0x48, 0x83, 0xec, 0x20, 0x80, 0xb9, 0x98, 0x02, 0x00, 0x00
};
inline constexpr uint8_t kSigBuildParticleQuads[12] = {
    0x48, 0x8b, 0xc4, 0x4c, 0x89, 0x48, 0x20, 0x53, 0x57, 0x41, 0x54, 0x41
};
inline constexpr uint8_t kSigUsesParticleObjScale[12] = {
    0x48, 0x8b, 0x01, 0x48, 0x63, 0x88, 0xb4, 0x00, 0x00, 0x00, 0x85, 0xc9
};
inline constexpr uint8_t kSigCheckParticleBatchFlush[12] = {
    0x85, 0xd2, 0x0f, 0x8e, 0xcf, 0x00, 0x00, 0x00, 0x48, 0x89, 0x74, 0x24
};

} // namespace v462_rva

// ============================================================================
// Telemetry Snapshot
// ============================================================================
struct ParticleVbStreamStats {
    bool     active                    = false;
    bool     verify_enabled            = false;
    uint32_t ring_capacity_bytes       = 0u;
    uint64_t scope_entries             = 0u;
    uint64_t flushes_intercepted       = 0u;
    uint64_t flushes_streamed          = 0u;
    uint64_t draws_recorded            = 0u;
    uint64_t draws_replayed            = 0u;
    uint64_t bytes_streamed            = 0u;
    uint64_t map_discard_calls         = 0u;
    uint64_t unmap_calls               = 0u;
    uint64_t segment_flushes           = 0u;
    uint64_t rollover_flushes          = 0u;
    uint64_t barrier_direct_flushes    = 0u;
    uint64_t barrier_ribbon_flushes    = 0u;
    uint64_t scope_exit_flushes        = 0u;
    uint64_t device_resets             = 0u;
    uint64_t fallback_disabled         = 0u;
    uint64_t fallback_outside_scope    = 0u;
    uint64_t fallback_wrong_thread     = 0u;
    uint64_t fallback_reentrant        = 0u;
    uint64_t fallback_bad_state        = 0u;
    uint64_t fallback_foreign_dispatch = 0u;
    uint64_t fallback_non_dx11         = 0u;
    uint64_t fallback_bad_vb           = 0u;
    uint64_t fallback_bad_wm           = 0u;
    uint64_t fallback_oversized        = 0u;
    uint64_t fallback_create_failed    = 0u;
    uint64_t fallback_map_failed       = 0u;
    uint64_t verify_ok                 = 0u;
    uint64_t verify_mismatch           = 0u;
    uint64_t replay_aborted_segments   = 0u;
    uint64_t replay_dropped_draws      = 0u;
    bool     circuit_broken            = false;

    // Segmented CB + direct COM replay telemetry (MTS_OPT_PARTICLE_SEG_SUBMIT)
    bool     seg_submit_enabled        = false;
    bool     seg_verify_enabled        = false;
    uint32_t cb_ring_capacity_bytes    = 0u;
    uint64_t seg_cb_map_discard        = 0u;
    uint64_t seg_cb_unmap              = 0u;
    uint64_t seg_cb_subsegments        = 0u;
    uint64_t seg_cb_wm_slices          = 0u;
    uint64_t seg_cb_wm_reused          = 0u;
    uint64_t seg_cb_param_slices       = 0u;
    uint64_t seg_cb_param_reused       = 0u;
    uint64_t seg_cb_wm_binds           = 0u;
    uint64_t seg_cb_param_binds        = 0u;
    uint64_t seg_vb_binds              = 0u;
    uint64_t seg_vb_binds_skipped      = 0u;
    uint64_t seg_tex_lookups           = 0u;
    uint64_t seg_tex_lookups_skipped   = 0u;
    uint64_t seg_tex_binds             = 0u;
    uint64_t seg_tex_binds_skipped     = 0u;
    uint64_t seg_direct_draws          = 0u;
    uint64_t seg_draws_coalesced       = 0u;
    uint64_t instances_recorded        = 0u;
    uint64_t instances_replayed        = 0u;
    uint64_t seg_fb_no_cb_offsetting   = 0u;
    uint64_t seg_fb_cb_create_failed   = 0u;
    uint64_t seg_fb_cb_map_failed      = 0u;
    uint64_t seg_fb_zero_index_count   = 0u;
    uint64_t seg_verify_ok             = 0u;
    uint64_t seg_verify_mismatch       = 0u;

    // Phase 2 Fast-Prep (MTS_OPT_PARTICLE_FAST_PREP) & Fast-Append (MTS_OPT_PARTICLE_FAST_APPEND)
    bool     fast_prep_enabled         = false;
    bool     fast_append_enabled       = false;
    bool     fast_append_verify        = false;
    uint64_t fp_scope_resolves         = 0u;
    uint64_t fp_ctx_switches           = 0u;
    uint64_t fp_cb_direct_maps         = 0u;
    uint64_t fp_cb_direct_unmaps       = 0u;
    uint64_t fp_cb_rollovers           = 0u;
    uint64_t fp_wm_cache_hits          = 0u;
    uint64_t fp_wm_cache_misses        = 0u;
    uint64_t fp_pm_cache_hits          = 0u;
    uint64_t fp_pm_cache_misses        = 0u;
    uint64_t fp_tex_cache_hits         = 0u;
    uint64_t fp_tex_cache_misses       = 0u;
    uint64_t fp_compact_draws          = 0u;
    uint64_t fp_fb_cb_map_failed       = 0u;
    uint64_t fa_calls                  = 0u;
    uint64_t fa_fast_entries           = 0u;
    uint64_t fa_fallback_calls         = 0u;
    uint64_t fa_wm_reused              = 0u;
    uint64_t fa_wm_pushed              = 0u;
    uint64_t fa_instances_stamped      = 0u;
    uint64_t fa_verify_ok              = 0u;
    uint64_t fa_verify_mismatch        = 0u;
};

// Exact 96-byte emitter entry passed to AppendToBatch (0x01c4b200).
struct ParticleAppendEntry {
    float       world_mat[16]; // +0x00
    uint32_t    inst_count;    // +0x40
    uint32_t    pad_44;        // +0x44
    const void* src_quads;     // +0x48
    uint32_t    vert_stride;   // +0x50
    uint32_t    pad_54;        // +0x54
    uint32_t    bucket_idx;    // +0x58
    uint32_t    pad_5c;        // +0x5c
};
static_assert(sizeof(ParticleAppendEntry) == 0x60u, "ParticleAppendEntry must be 96 B");
static_assert(offsetof(ParticleAppendEntry, world_mat)   == 0x00u, "world_mat");
static_assert(offsetof(ParticleAppendEntry, inst_count)  == 0x40u, "inst_count");
static_assert(offsetof(ParticleAppendEntry, src_quads)   == 0x48u, "src_quads");
static_assert(offsetof(ParticleAppendEntry, vert_stride) == 0x50u, "vert_stride");
static_assert(offsetof(ParticleAppendEntry, bucket_idx)  == 0x58u, "bucket_idx");

// ============================================================================
// Unit-Test Dependency Injection Interface (used exclusively by test_particle_vb_stream)
// ============================================================================
struct ParticleEngineBindings {
    uintptr_t exe_base              = 0u;
    void*     (*get_gfx_master)()   = nullptr;
    void*     (*get_gfx_context)(void* master) = nullptr;
    void*     (*ensure_ctx_ready)(void* gfx_ctx) = nullptr;
    void*     (*get_tex_by_key)(void* tex_mgr, int32_t key) = nullptr;
    void      (*set_topology)(void* ctx, uint32_t topo) = nullptr;
    void      (*set_vb)(void* ctx, uint32_t count, void** vbs, uint32_t slot, const uint32_t* offsets, const uint32_t* strides) = nullptr;
    void      (*set_state0)(void* ctx, void* p) = nullptr;
    void      (*set_state1)(void* ctx, void* p) = nullptr;
    void      (*set_state2)(void* ctx, void* p) = nullptr;
    void      (*set_state3)(void* ctx, void* p) = nullptr;
    void      (*set_texture)(void* ctx, uint32_t count, void* const* texs, uint32_t slot, uint32_t flags, void* sampler) = nullptr;
    void      (*update_cb)(void* ctx, void* cb, const void* data, int32_t num_floats) = nullptr;
    void      (*set_cb)(void* ctx, void* cb, uint32_t stage_mask, uint32_t slot, uint32_t reg_base, int32_t num_floats) = nullptr;
    void      (*draw_indexed_inst)(void* ctx, uint32_t start_index, uint32_t instance_count) = nullptr;
    void*     fn_update_vb_expected = nullptr;
    void*     fn_set_vb_expected    = nullptr;
    void*     fn_draw_expected      = nullptr;
    void*     slot_update_vb        = nullptr;
    void*     slot_set_vb           = nullptr;
    void*     slot_draw             = nullptr;
    void*     slot_set_cb           = nullptr;
    void*     p_buckets_ptr         = nullptr;
    void*     p_bucket_count        = nullptr;
    void*     p_world_mats_ptr      = nullptr;
    void*     p_world_mats_cap      = nullptr;
    void*     p_world_mats_count    = nullptr;
    void*     p_default_mat_entry   = nullptr;
    void*     p_world_mats_cb       = nullptr;
    void*     p_quad_vb             = nullptr;
    void*     p_instance_vb         = nullptr;
    void*     p_params_cb           = nullptr;
    void*     p_master_device       = nullptr;
    bool      ignore_dispatch_check = false;
};

using PfnRenderParticles     = void (*)(void* renderer, const void* camera, int32_t pass_idx);
using PfnFlushParticleBatch  = void (*)(void* batch_state, void* renderer, const void* tex_group);
using PfnDrawParticleDirect  = void (*)(void* batch_state, void* renderer, const void* tex_group, const void* quads, int32_t count);
using PfnDrawParticleRibbons = void (*)(void* batch_state, void* renderer, const void* tex_group, const void* ribbons, const void* scratch, int32_t count);
using PfnAppendToBatch       = void (*)(const void* entries, int32_t count);
using PfnBuildParticleQuads  = void (*)(const void* sys_inst, void* quad_scratch, int32_t* out_quad_count, void* ribbon_scratch, int32_t* out_ribbon_count, int32_t max_entries);
using PfnUsesParticleObjScale    = bool (*)(const void* sys_inst);
using PfnCheckParticleBatchFlush = void (*)(const void* quad_entries, int32_t quad_count, uint8_t* inout_need_flush, uint8_t* out_draw_direct);

// ============================================================================
// Standard Pluggable Module Lifecycle API
// ============================================================================
OptModuleResult       init_opt_particle_vb_stream(const MtContext& ctx) noexcept;
void                  shutdown_opt_particle_vb_stream(bool process_terminating) noexcept;
void                  append_opt_particle_vb_stream_json(char* buf, size_t buf_cap, size_t* pos) noexcept;
ParticleVbStreamStats get_opt_particle_vb_stream_stats() noexcept;

// Unit-test harness helpers (no PE exports; zero impact on production path)
void test_configure(
    const ParticleEngineBindings& bindings,
    bool                          enabled,
    uint32_t                      ring_capacity_bytes,
    bool                          verify_enabled,
    PfnFlushParticleBatch         orig_flush,
    PfnDrawParticleDirect         orig_direct,
    PfnDrawParticleRibbons        orig_ribbons) noexcept;
void test_configure_seg(
    bool     seg_submit_enabled,
    uint32_t cb_ring_capacity_bytes,
    bool     seg_verify_enabled) noexcept;
void test_configure_phase2(
    bool           fast_prep_enabled,
    bool           fast_append_enabled,
    bool           fast_append_verify,
    PfnAppendToBatch orig_append) noexcept;
void test_invoke_append_to_batch(const void* entries, int32_t count) noexcept;
bool test_sse2_mat4_eq(const float* a, const float* b) noexcept;
void test_copy_and_stamp_wm(uint8_t* dst, const uint8_t* src, uint32_t inst_count, uint32_t stride, uint8_t wm_byte) noexcept;
void test_reset_state(bool release_com_buffers) noexcept;
void test_enter_render_particles() noexcept;
void test_exit_render_particles() noexcept;
void test_invoke_flush_particle_batch(void* batch_state, void* renderer, const void* tex_group) noexcept;
void test_invoke_draw_direct(void* batch_state, void* renderer, const void* tex_group, const void* quads, int32_t count) noexcept;
void test_invoke_draw_ribbons(void* batch_state, void* renderer, const void* tex_group, const void* ribbons, const void* scratch, int32_t count) noexcept;

// Optional zero-RVA-overlap Render Pipeline V2 GPUFX hook registered by `rv2_fx_bridge`.
struct ParticleVbRv2FxHooks {
    bool (*on_render_begin)(void* renderer, const void* camera, int32_t pass_idx) noexcept = nullptr;
    void (*on_render_end)(void* renderer, const void* camera, int32_t pass_idx) noexcept   = nullptr;
};
void set_particle_vb_rv2_fx_hooks(const ParticleVbRv2FxHooks* hooks) noexcept;

// Zero is never reusable. The bridge advances the low 63 bits on any source
// mutation and sets bit 63 only for successful same-generation light replay.
using ParticleReuseEpochFn = uint64_t (*)() noexcept;
using ParticleGatherDispatch = bool (*)(int32_t, void (*)(void*, int32_t, int32_t) noexcept, void*) noexcept;
void set_particle_gather_dispatch(ParticleGatherDispatch callback) noexcept;
void set_particle_vb_rv2_reuse_epoch(ParticleReuseEpochFn callback) noexcept;

// Isolated test seam for the real scope and retained-buffer path (mock DX11).
struct ParticlePartialReuseTestBindings {
    PfnBuildParticleQuads      build_quads       = nullptr;
    PfnUsesParticleObjScale    uses_obj_scale    = nullptr;
    PfnCheckParticleBatchFlush check_batch_flush = nullptr;
    int32_t                    max_entries       = 32;
    bool                       batching_enabled  = true;
    bool                       can_no_overwrite  = true;
};

struct ParticleReuseTestStats {
    uint64_t gather_calls         = 0u;
    uint64_t gather_verified      = 0u;
    uint64_t gather_mismatches    = 0u;
    bool     gathered_quads       = false;
    uint64_t captured             = 0u;
    uint64_t replayed             = 0u;
    uint64_t partial_replays      = 0u;
    uint64_t partial_maps         = 0u;
    uint64_t partial_dirty_groups = 0u;
    uint64_t partial_dirty_objs   = 0u;
    uint64_t rejected_segments    = 0u;
    uint64_t verified             = 0u;
    uint64_t mismatches           = 0u;
    uint64_t bad_draw             = 0u;
    uint64_t bad_vb               = 0u;
    uint64_t bad_cb               = 0u;
    uint64_t stale                = 0u;
    uint64_t misses               = 0u;
    uint64_t replay_draws         = 0u;
    uint64_t replay_instances     = 0u;
    bool     broken               = false;
};

void test_configure_particle_reuse(PfnRenderParticles render, const void* camera,
                                   const void* lists, const void* groups, bool verify) noexcept;
void test_configure_particle_partial_reuse(const ParticlePartialReuseTestBindings* partial) noexcept;
void test_set_particle_reuse_log(MtLogFn log_fn) noexcept;
void test_render_particle_pass(void* renderer, const void* camera, int32_t pass_idx);
uint64_t test_particle_reuse_mismatches() noexcept;
ParticleReuseTestStats test_get_particle_reuse_stats() noexcept;

} // namespace mts::particle_vb
