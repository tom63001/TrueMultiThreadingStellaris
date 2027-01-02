#pragma once

// ============================================================================
// Production Module: Ship Trail Dedicated Single Dynamic VB (`opt_trail_vb`)
// v1.2.1 Render Round 3 (E1) — Windows x64 Stellaris v4.6.2 "Corona Borealis" (9281)
//
// NON-NEGOTIABLE INVARIANTS:
//   1. STRICT PE IMPORT HYGIENE:
//      Zero static linkage to d3d11.lib, dxgi.lib, or dxguid.lib.
//      100% pure COM typed vtable struct dispatch; only KERNEL32.dll APIs.
//   2. STRICT VERSION & SINGLE-VARIABLE SCOPE:
//      Only activates on Windows x64 Stellaris v4.6.2 (9281)
//      (`TimeDateStamp = 0x6b12a621`, `SizeOfImage = 0x03a68000`) when
//      `MTS_OPT_TRAIL_VB=1` (missing-key default: `false`).
//      0-hook passthrough on Stellaris v3.14.1592653 (b9c5) and unknown binaries.
//      Never touches particle sites, mesh sites, `opt_mesh_dyn_cb` (`0x02a42af0`),
//      or any `opt_s9d*` / `opt_s6*` / `opt_scheduler*` / `opt_s7*` module.
//   3. BYTE-EXACT EQUIVALENCE:
//      - Identical 20-byte `TrailVertex` layout and IEEE-754 float arithmetic order
//        matching `0x0151c6a0` and `0x0151c96c..0x0151cbe8`.
//      - Identical Loop 1 (active + dissolving) then Loop 2 (dying) order.
//      - Identical per-trail `ID3D11DeviceContext::Draw(v_count, start_vertex)`
//        count, primitive topology (`TRIANGLESTRIP`), CB update/bind calls via
//        live dispatch table `[0x02a42ae8]/[0x02a42af0]`, and texture binds via
//        live `[0x02a42b00]`.
//      - Eliminates ~6,215 per-frame `Map(WRITE_DISCARD)` + `Unmap` +
//        `IASetVertexBuffers` calls on `[0x0339aac8]` (and avoids ~18,600
//        3-frame-ring `ID3D11Buffer` handles), replacing them with 1 single
//        dedicated dynamic VB chunk per frame (auto-flushing on overflow for
//        arbitrary 60k+ ship counts).
//      - Eliminates redundant ~18,600/frame `powf(c, 2.2f)` calls via a
//        zero-allocation direct-mapped bit-exact `(c_bits, exp_bits) -> float`
//        cache.
//      - Saves and restores IA slot-0 VB binding (with exact AddRef/Release
//        balance) and `SGfxContext::default_vertex_count` on exit.
//   4. ZERO RAW OFFSETS:
//      All engine struct fields are accessed strictly through generated
//      `mts::sdk::gen::win64_v462_9281` typed layouts.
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

namespace mts::trail_vb {

// ============================================================================
// Pure COM D3D11 / D3D11.1 ABI Declarations (0 external headers / 0 .lib imports)
// Compile-time cross-checked against <d3d11_1.h> in test_trail_vb.cpp.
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

inline constexpr uint32_t kCbAlignBytes     = 256u;
inline constexpr uint32_t kCbAlignConsts    = 16u;
inline constexpr uint32_t kDefaultCbRingMB  = 4u;
inline constexpr uint32_t kMinCbRingMB      = 1u;
inline constexpr uint32_t kMaxCbRingMB      = 32u;

inline constexpr HRESULT kDxgiErrorDeviceRemoved = static_cast<HRESULT>(0x887A0005u);
inline constexpr HRESULT kDxgiErrorDeviceHung    = static_cast<HRESULT>(0x887A0006u);
inline constexpr HRESULT kDxgiErrorDeviceReset   = static_cast<HRESULT>(0x887A0007u);

// Exact COM Vtable Indices
inline constexpr size_t kVtRelease                   = 2u;
inline constexpr size_t kVtDevCreateBuffer           = 3u;
inline constexpr size_t kVtDevCheckFeatureSupport    = 33u;
inline constexpr size_t kVtDevGetDeviceRemovedReason = 39u;

inline constexpr size_t kVtCtxGetDevice              = 3u;
inline constexpr size_t kVtCtxVSSetConstantBuffers   = 7u;
inline constexpr size_t kVtCtxDraw                   = 13u;
inline constexpr size_t kVtCtxMap                    = 14u;
inline constexpr size_t kVtCtxUnmap                  = 15u;
inline constexpr size_t kVtCtxPSSetConstantBuffers   = 16u;
inline constexpr size_t kVtCtxIASetVertexBuffers     = 18u;
inline constexpr size_t kVtCtxCopySubresourceRegion  = 46u;
inline constexpr size_t kVtCtxVSGetConstantBuffers   = 72u;
inline constexpr size_t kVtCtxPSGetConstantBuffers   = 77u;
inline constexpr size_t kVtCtxIAGetVertexBuffers     = 79u;
inline constexpr size_t kVtCtxGetType                = 112u;
inline constexpr size_t kVtCtx1VSSetConstantBuffers1 = 119u;
inline constexpr size_t kVtCtx1PSSetConstantBuffers1 = 123u;
inline constexpr size_t kVtCtx1VSGetConstantBuffers1 = 125u;
inline constexpr size_t kVtCtx1PSGetConstantBuffers1 = 129u;

// Trail vertex geometry
inline constexpr uint32_t kTrailVertexSize     = 20u;
inline constexpr uint32_t kTrailRingSlots      = 128u;
inline constexpr uint32_t kTrailRingMask       = 0x7fu;
inline constexpr uint32_t kTrailMinNodesToDraw = 3u;   // head - tail <= 2 exits
inline constexpr uint32_t kTrailMaxNodesFast   = 128u; // abnormal >128 falls back to vanilla
inline constexpr uint32_t kTrailMaxVertsPerObj = 2u * kTrailMaxNodesFast + 2u; // 258
inline constexpr uint32_t kTrailCbFloats       = 20u;  // 80 B: 64B ViewProj + 16B linear RGBA
inline constexpr uint32_t kTrailCbBytes        = 80u;
inline constexpr size_t   kShipGfxElemBytes    = 0x2e0u;
inline constexpr size_t   kTrailElemBytes      = 0xe50u;
inline constexpr uint32_t kTrailTopologyIdx    = 4u;   // D3D11_PRIMITIVE_TOPOLOGY_TRIANGLESTRIP

} // namespace d3d_const

struct TrailComBufferDesc {
    uint32_t ByteWidth           = 0u;
    uint32_t Usage               = 0u;
    uint32_t BindFlags           = 0u;
    uint32_t CPUAccessFlags      = 0u;
    uint32_t MiscFlags           = 0u;
    uint32_t StructureByteStride = 0u;
};
static_assert(sizeof(TrailComBufferDesc) == 24, "TrailComBufferDesc must match D3D11_BUFFER_DESC (24 B)");

struct TrailComSubresourceData {
    const void* pSysMem          = nullptr;
    uint32_t    SysMemPitch      = 0u;
    uint32_t    SysMemSlicePitch = 0u;
};

struct TrailComMappedSubresource {
    void*    pData      = nullptr;
    uint32_t RowPitch   = 0u;
    uint32_t DepthPitch = 0u;
};
static_assert(sizeof(TrailComMappedSubresource) == 16, "TrailComMappedSubresource must match D3D11_MAPPED_SUBRESOURCE (16 B)");

struct TrailComBox {
    uint32_t left   = 0u;
    uint32_t top    = 0u;
    uint32_t front  = 0u;
    uint32_t right  = 0u;
    uint32_t bottom = 1u;
    uint32_t back   = 1u;
};
static_assert(sizeof(TrailComBox) == 24, "TrailComBox must match D3D11_BOX (24 B)");

// Exact 20-byte vertex emitted by 0x0151c6a0
struct TrailVertex {
    float    x;
    float    y;
    float    z;
    uint16_t idx;
    uint16_t side; // 1 = pos - b, 0 = pos + b
    float    alpha;
};
static_assert(sizeof(TrailVertex) == 20, "TrailVertex must be exactly 20 bytes");
static_assert(offsetof(TrailVertex, x)     == 0,  "TrailVertex.x");
static_assert(offsetof(TrailVertex, y)     == 4,  "TrailVertex.y");
static_assert(offsetof(TrailVertex, z)     == 8,  "TrailVertex.z");
static_assert(offsetof(TrailVertex, idx)   == 12, "TrailVertex.idx");
static_assert(offsetof(TrailVertex, side)  == 14, "TrailVertex.side");
static_assert(offsetof(TrailVertex, alpha) == 16, "TrailVertex.alpha");

// Engine callback function pointer types (Win64 __fastcall)
using FnRenderShipTrails   = void  (__fastcall*)(void* graphical_map, void* cam);
using FnTrailRender        = void  (__fastcall*)(void* trail, void* cam);
using FnTrailTail          = void  (__fastcall*)(void* tail_obj, const void* entry_plus_108, float param_f32);
using FnGfxGetMasterDevice = void* (__fastcall*)();
using FnGfxGetCtx          = void* (__fastcall*)(void* master_dev);
using FnGfxEnsureCtxReady  = void* (__fastcall*)(void* gfx_ctx);
using FnGfxBindStatePtr    = void  (__fastcall*)(void* gfx_ctx, void* state_obj);
using FnGfxSetPrimTopo     = void  (__fastcall*)(void* gfx_ctx, int32_t topo_idx);
using FnGfxUpdateCB        = void  (__fastcall*)(void* gfx_ctx, void* cb_obj, const void* data, int32_t float_count);
using FnGfxSetCB           = void  (__fastcall*)(void* gfx_ctx, void* cb_obj, uint32_t stage_mask, uint32_t slot, int32_t reg_off, int32_t num_floats);
using FnGfxSetTexture      = void  (__fastcall*)(void* gfx_ctx, uint32_t count, void* const* textures, uint32_t stage_mask, uint32_t slot, uint64_t slot_desc);
using FnShipGfxGetEntity   = void* (__fastcall*)(void* ship_gfx);

// ============================================================================
// Audited Windows x64 Stellaris v4.6.2 (9281) RVAs & 12-Byte Prologue Signatures
// All extracted verbatim via `.github/Scripts/inspect_rva.py --target 4.6.2`.
// ============================================================================
namespace v462_rva {

inline constexpr uint32_t kExpectedTimeDateStamp = 0x6b12a621u;
inline constexpr uint32_t kExpectedSizeOfImage   = 0x03a68000u;

// Hooked target (1 single site, zero conflict with all other modules)
inline constexpr uint32_t kRenderShipTrails      = 0x01083330u; // .pdata ENTRY, stolen=11B (RIP-rel)
inline constexpr uint8_t  kSigRenderShipTrails[12] = {
    0x48, 0x83, 0xec, 0x38, 0x48, 0x8b, 0x05, 0x9d, 0x70, 0x2d, 0x02, 0x4c
};

// Read-only verified call targets (NOT hooked)
inline constexpr uint32_t kTrailRender           = 0x0151c730u; // .pdata ENTRY, fallback for abnormal trails
inline constexpr uint8_t  kSigTrailRender[12] = {
    0x40, 0x55, 0x56, 0x57, 0x41, 0x54, 0x41, 0x55, 0x41, 0x56, 0x41, 0x57
};

inline constexpr uint32_t kTrailTailFn           = 0x00fce260u; // .pdata ENTRY, post-trail tail jump target
inline constexpr uint8_t  kSigTrailTailFn[12] = {
    0x48, 0x89, 0x5c, 0x24, 0x08, 0x48, 0x89, 0x6c, 0x24, 0x10, 0x48, 0x89
};

inline constexpr uint32_t kGfxEnsureCtxReady     = 0x01eb3180u; // .pdata ENTRY (read-only callee)
inline constexpr uint8_t  kSigEnsureCtxReady[12] = {
    0x40, 0x57, 0x48, 0x83, 0xec, 0x20, 0x80, 0xb9, 0x98, 0x02, 0x00, 0x00
};

// DX11 dispatch table slot RVAs (verified from 0x01e9fb74..0x01e9ff74)
inline constexpr uint32_t kDispGetMasterDevice   = 0x02a42970u; // expected: 0x01eb5510
inline constexpr uint32_t kDispGetCtx            = 0x02a42a18u; // expected: 0x00296e50
inline constexpr uint32_t kDispUpdateVB          = 0x02a42a98u; // expected: 0x01eb7120
inline constexpr uint32_t kDispSetState2         = 0x02a42ad0u; // expected: 0x01eb8280
inline constexpr uint32_t kDispSetState0         = 0x02a42ad8u; // expected: 0x01eb85c0
inline constexpr uint32_t kDispSetState1         = 0x02a42ae0u; // expected: 0x01eb8400
inline constexpr uint32_t kDispUpdateCB          = 0x02a42ae8u; // called live (opt_mesh_dyn_cb compatible)
inline constexpr uint32_t kDispSetCB             = 0x02a42af0u; // called live (opt_mesh_dyn_cb compatible)
inline constexpr uint32_t kDispSetTexture        = 0x02a42b00u; // expected: 0x01eb98d0
inline constexpr uint32_t kDispDraw              = 0x02a42b08u; // expected: 0x01eb5870
inline constexpr uint32_t kDispSetState3         = 0x02a42b10u; // expected: 0x01eb5f70
inline constexpr uint32_t kDispSetPrimTopology   = 0x02a42b20u; // expected: 0x01eb5770
inline constexpr uint32_t kDispSetVB             = 0x02a42b30u; // expected: 0x01eb76b0

// Expected DX11 implementation RVAs (ownership & backend check)
inline constexpr uint32_t kExpectedGetMasterDev   = 0x01eb5510u;
inline constexpr uint32_t kExpectedGetCtx         = 0x00296e50u;
inline constexpr uint32_t kExpectedUpdateVB       = 0x01eb7120u;
inline constexpr uint32_t kExpectedSetVB          = 0x01eb76b0u;
inline constexpr uint32_t kExpectedDraw           = 0x01eb5870u;
inline constexpr uint32_t kExpectedSetState0      = 0x01eb85c0u;
inline constexpr uint32_t kExpectedSetState1      = 0x01eb8400u;
inline constexpr uint32_t kExpectedSetState2      = 0x01eb8280u;
inline constexpr uint32_t kExpectedSetState3      = 0x01eb5f70u;
inline constexpr uint32_t kExpectedSetPrimTopo    = 0x01eb5770u;
inline constexpr uint32_t kExpectedSetTexture     = 0x01eb98d0u;

// Pre-DX11 static PE stub RVAs (MUST NEVER be called with a DX11 SGfxContext)
inline constexpr uint32_t kStaleGetCtx          = 0x002a0270u;
inline constexpr uint32_t kStaleGetMasterDev      = 0x01eaa7d0u;
inline constexpr uint32_t kStaleUpdateVB          = 0x01eabb70u;
inline constexpr uint32_t kStaleSetVB             = 0x01eabdc0u;
inline constexpr uint32_t kStaleDraw              = 0x01eaa8b0u;
inline constexpr uint32_t kStaleSetState0         = 0x01eacb80u;
inline constexpr uint32_t kStaleSetState1         = 0x01eac900u;
inline constexpr uint32_t kStaleSetState2         = 0x01eac640u;
inline constexpr uint32_t kStaleSetState3         = 0x01eab680u;
inline constexpr uint32_t kStaleSetPrimTopo       = 0x01eaa890u;
inline constexpr uint32_t kStaleSetTexture        = 0x01eadd80u;
inline constexpr uint32_t kStaleUpdateCB          = 0x01eac460u;
inline constexpr uint32_t kStaleSetCB             = 0x01eac3c0u;

// Globals read by RenderShipTrails / CTrailEffect::Render
inline constexpr uint32_t kTrailEnableByte       = 0x02a42532u; // uint8_t
inline constexpr uint32_t kTrailStateIdx         = 0x02a4259cu; // int32_t
inline constexpr uint32_t kTrailGammaFlag        = 0x02a42991u; // uint8_t
inline constexpr uint32_t kTrailGammaExp         = 0x027a32c0u; // float (2.2f)
inline constexpr uint32_t kTrailStateBasePtr     = 0x03471290u; // ptr (+0x1020 / +0x1048 + idx*0x68)
inline constexpr uint32_t kTrailStateFallback    = 0x02ae1ee0u; // fallback state block
inline constexpr uint32_t kTrailTexSlotFallback  = 0x02ae1f08u; // fallback texture slot desc
inline constexpr uint32_t kTrailCbPtr            = 0x0339aae0u; // SGfxConstantBuffer* (80 B)
inline constexpr uint32_t kTrailTex0Ptr          = 0x0339aad0u; // variant == 0 texture ptr
inline constexpr uint32_t kTrailTex1Ptr          = 0x0339aad8u; // variant != 0 texture ptr
inline constexpr uint32_t kTrailBaseWidth1       = 0x0335a7bcu; // float (variant != 0)
inline constexpr uint32_t kTrailBaseWidth0       = 0x0335a7c0u; // float (variant == 0)

inline constexpr uint32_t kInGameIdlerPtr        = 0x0335a3d8u; // CInGameIdler*
inline constexpr uint32_t kGalObjPoolPtr         = 0x0335a398u; // CPdxRefDatabaseHeader*
inline constexpr uint32_t kNullGalObjPtr         = 0x03359b80u; // CGalacticObject*

inline constexpr uint32_t kTailTablePtr          = 0x03357388u; // CTrailTailTable*
inline constexpr uint32_t kTailFallbackPtr       = 0x03359158u; // fallback entry ptr (+0x108)
inline constexpr uint32_t kTailParamPtr          = 0x0335a3d0u; // CTrailTailParam* (+0xe0 float)

} // namespace v462_rva

// ============================================================================
// Pure Direct-Mapped Bit-Exact `powf(c, exp)` Cache (zero heap allocation)
// ============================================================================
class BitExactPowfCache {
public:
    static constexpr size_t kSlots = 512u;

    void clear() noexcept {
        for (size_t i = 0; i < kSlots; ++i) {
            slots_[i].valid = false;
        }
    }

    float eval(float c, float exp, uint64_t* out_hits, uint64_t* out_misses) noexcept;

private:
    struct Entry {
        uint32_t c_bits   = 0u;
        uint32_t exp_bits = 0u;
        float    result   = 0.0f;
        bool     valid    = false;
    };
    Entry slots_[kSlots]{};
};

// ============================================================================
// Configuration, Callbacks, Frame Inputs & Telemetry Snapshot
// ============================================================================
struct TrailVbConfig {
    bool     enabled                   = true;
    bool     verify_mode               = false;
    uint32_t vb_capacity_bytes         = 8u * 1024u * 1024u; // rounded down to multiple of 20 B
    uint32_t verify_gpu_readback_stride = 256u;
    bool     seg_submit_enabled        = false; // MTS_OPT_TRAIL_SEG_SUBMIT (default OFF)
    bool     seg_verify_enabled        = false; // MTS_OPT_TRAIL_SEG_VERIFY (default OFF)
    bool     frustum_cull_enabled      = false; // MTS_OPT_TRAIL_FRUSTUM_CULL (default OFF)
    uint32_t cb_ring_capacity_bytes    = d3d_const::kDefaultCbRingMB * 1024u * 1024u;
};

struct TrailFrameInputs {
    void*       graphical_map      = nullptr;
    void*       cam                = nullptr;
    void*       idler              = nullptr;
    void*       gal_obj_pool       = nullptr;
    void*       null_gal_obj       = nullptr;
    uint8_t     trails_enabled     = 0u;
    int32_t     state_idx          = -1;
    uint8_t     gamma_flag         = 0u;
    float       gamma_exp          = 2.2f;
    const void* state_block        = nullptr; // 4 x void* at +0x00,+0x08,+0x10,+0x18
    uint64_t    tex_slot_desc      = 0u;
    void*       trail_cb_obj       = nullptr;
    void*       tex0               = nullptr;
    void*       tex1               = nullptr;
    float       base_width0        = 1.0f;
    float       base_width1        = 1.0f;
    bool        dx11_dispatch_ok   = false;
    void*       master_dev         = nullptr;
    void*       gfx_ctx            = nullptr;
    void*       d3d_dev            = nullptr;
    void*       d3d_ctx            = nullptr;
    const void* tail_arg1          = nullptr;
    float       tail_param_f32     = 0.0f;
    bool        has_tail_call      = false;
};

struct TrailVbCallbacks {
    FnRenderShipTrails orig_render_ship_trails = nullptr;
    FnTrailRender      orig_trail_render       = nullptr;
    FnTrailTail        trail_tail_fn           = nullptr;
    void (__fastcall* draw)(void*, uint32_t, uint32_t) = nullptr;
    FnGfxGetCtx        gfx_get_ctx             = nullptr;
    FnGfxEnsureCtxReady ensure_ctx_ready       = nullptr;
    FnGfxBindStatePtr  bind_state0             = nullptr;
    FnGfxBindStatePtr  bind_state1             = nullptr;
    FnGfxBindStatePtr  bind_state2             = nullptr;
    FnGfxBindStatePtr  bind_state3             = nullptr;
    FnGfxSetPrimTopo   set_prim_topo           = nullptr;
    FnGfxUpdateCB      update_cb               = nullptr;
    FnGfxSetCB         set_cb                  = nullptr;
    FnGfxSetTexture    set_texture             = nullptr;
    FnShipGfxGetEntity ship_gfx_get_entity     = nullptr; // optional test override; null -> ship_gfx vtbl[2]
};

// Fine-grained execution stage diagnostics (single integer store per stage)
enum class TrailStage : uint32_t {
    None              = 0u,
    DispatchCheck     = 1u,
    EnsureBuffers     = 2u,
    MapInitial        = 3u,
    BindState0        = 4u,
    BindState1        = 5u,
    BindState2        = 6u,
    BindState3        = 7u,
    SetPrimTopo       = 8u,
    IaGetPrevVb       = 9u,
    LoopActive        = 10u,
    LoopDying         = 11u,
    FlushUnmap        = 12u,
    FlushIaSetVb      = 13u,
    FlushIaVerify     = 14u,
    FlushUpdateCb     = 15u,
    FlushSetCb        = 16u,
    FlushSetTexture   = 17u,
    FlushVerifyRead   = 18u,
    FlushDraw         = 19u,
    RestorePrevVb     = 20u,
    TailCall          = 21u,
    Done              = 22u
};

const char* trail_stage_name(TrailStage stage) noexcept;

struct TrailVbStats {
    bool     enabled                          = false;
    bool     installed                        = false;
    bool     verify_mode                      = false;
    bool     circuit_breaker_tripped          = false;
    uint32_t target_version                   = 0u;
    uint32_t hooks_ok                         = 0u;
    uint32_t hooks_failed                     = 0u;
    DWORD    bound_main_tid                   = 0u;

    uint32_t vb_capacity_bytes                = 0u;
    uint32_t vb_capacity_verts                = 0u;
    uint64_t vbs_created                      = 0u;
    uint64_t device_recreations               = 0u;

    uint64_t frames_processed                 = 0u;
    uint64_t frames_passthrough               = 0u;
    uint64_t trails_seen_active               = 0u;
    uint64_t trails_seen_dying                = 0u;
    uint64_t trails_skipped_short             = 0u;
    uint64_t trails_skipped_sys               = 0u;
    uint64_t trails_skipped_hidden            = 0u;
    uint64_t trails_packed                    = 0u;
    uint64_t trails_drawn                     = 0u;
    uint64_t verts_packed                     = 0u;
    uint64_t bytes_packed                     = 0u;
    uint64_t chunks_flushed                   = 0u;
    uint64_t map_discard_cnt                  = 0u;
    uint64_t map_discard_failures             = 0u;
    uint64_t ia_bind_cnt                      = 0u;
    uint64_t fallback_trails_overflow         = 0u;
    uint64_t fallback_trails_ctx_mismatch     = 0u;
    uint64_t fallback_trails_midbatch_map     = 0u;
    uint64_t powf_cache_hits                  = 0u;
    uint64_t powf_cache_misses                = 0u;

    // Fine-grained stage & live dispatch diagnostics
    uint32_t last_stage                       = 0u;
    uint32_t last_bad_dispatch_slot           = 0u;
    uint32_t last_active_idx                  = 0u;
    uint32_t last_dying_idx                   = 0u;
    uint32_t last_draw_idx                    = 0u;
    uint64_t live_dispatch_resolves           = 0u;
    uint64_t stale_dispatch_rejects           = 0u;

    // Passthrough reasons
    uint64_t passthrough_disabled             = 0u;
    uint64_t passthrough_off_thread           = 0u;
    uint64_t passthrough_dispatch_mismatch    = 0u;
    uint64_t passthrough_deferred_ctx         = 0u;
    uint64_t passthrough_device_lost          = 0u;
    uint64_t passthrough_empty                = 0u;
    uint64_t passthrough_init_fail            = 0u;
    uint64_t passthrough_null_input           = 0u;

    // Live shadow / GPU STAGING verification counters (VERIFY=1)
    uint64_t verify_trails_checked            = 0u;
    uint64_t verify_verts_checked             = 0u;
    uint64_t verify_gpu_readbacks             = 0u;
    uint64_t verify_powf_checks               = 0u;
    uint64_t verify_ia_slot_checks            = 0u;
    uint64_t verify_mismatches                = 0u;
    char     first_mismatch_reason[160]{};

    // Segmented CB ring + degenerate-strip merge + optional conservative culling telemetry
    bool     seg_submit_enabled               = false;
    bool     seg_verify_enabled               = false;
    bool     frustum_cull_enabled             = false;
    uint32_t cb_ring_capacity_bytes           = 0u;
    uint64_t seg_cb_map_discard               = 0u;
    uint64_t seg_cb_unmap                     = 0u;
    uint64_t seg_cb_subsegments               = 0u;
    uint64_t seg_cb_slices_written            = 0u;
    uint64_t seg_cb_slices_reused             = 0u;
    uint64_t seg_cb_binds                     = 0u;
    uint64_t seg_cb_binds_skipped             = 0u;
    uint64_t seg_tex_binds                    = 0u;
    uint64_t seg_tex_binds_skipped            = 0u;
    uint64_t seg_direct_draws                 = 0u;
    uint64_t seg_trails_merged                = 0u;
    uint64_t seg_degen_verts_inserted         = 0u;
    uint64_t seg_trails_culled                = 0u;
    uint64_t seg_cull_false_positives         = 0u;
    uint64_t seg_fb_no_cb_offsetting          = 0u;
    uint64_t seg_fb_cb_create_failed          = 0u;
    uint64_t seg_fb_cb_map_failed             = 0u;
    uint64_t seg_verify_ok                    = 0u;
    uint64_t seg_verify_mismatch              = 0u;
};

// Pure vertex emission helper (bit-identical to 0x0151c6a0 + 0x0151c96c..0x0151cbe8).
// Returns number of TrailVertex written (`2 * (head - tail) + 2`), or 0 if early-exit/invalid.
uint32_t build_trail_vertices(
    const void*  trail_ptr,
    float        base_width,
    TrailVertex* out_verts,
    uint32_t     out_cap_verts,
    TrailVertex* out_first = nullptr,
    TrailVertex* out_last  = nullptr) noexcept;

// Conservative 4-plane world-space frustum rejection helper (zero false positives).
// Returns true ONLY if the trail's exact vertex AABB lies strictly outside a single plane.
bool trail_is_frustum_culled(
    const void*  trail_ptr,
    float        base_width,
    const float* planes_4x4,
    int32_t*     out_cull_plane = nullptr) noexcept;

// Resolves live DX11 dispatch callbacks directly from the target process table.
// Returns false (with *out_bad_slot_rva populated) if any slot is null, still holds
// a pre-DX11 static PE stub, or points to an unexpected non-DX11 handler.
// `kDispUpdateCB` and `kDispSetCB` permit any non-null, non-stale live handler so
// `opt_mesh_dyn_cb` coexists seamlessly.
bool resolve_live_dx11_callbacks(
    uintptr_t         exe_base,
    TrailVbCallbacks* out_cbs,
    uint32_t*         out_bad_slot_rva,
    bool*             out_was_stale) noexcept;

// Resolves viewed CGalacticObject handle matching 0x0151c780..0x0151c7d1.
uint32_t resolve_viewed_gal_handle(
    const void* idler,
    const void* gal_obj_pool,
    const void* null_gal_obj) noexcept;

// ============================================================================
// Testable Core Streaming Engine (`TrailVbCore`)
// ============================================================================
class TrailVbCore {
public:
    TrailVbCore() = default;
    ~TrailVbCore() = default;

    TrailVbCore(const TrailVbCore&)            = delete;
    TrailVbCore& operator=(const TrailVbCore&) = delete;

    void configure(
        const TrailVbConfig&    cfg,
        const TrailVbCallbacks& cbs,
        DWORD                   main_tid) noexcept;

    void set_enabled(bool en) noexcept;
    bool is_enabled() const noexcept {
        return enabled_flag_.load(std::memory_order_acquire) &&
               !circuit_breaker_flag_.load(std::memory_order_acquire);
    }

    void render_ship_trails(
        DWORD                   caller_tid,
        const TrailFrameInputs& in,
        const TrailVbCallbacks* live_cbs_override = nullptr) noexcept;

    void record_dispatch_reject(uint32_t bad_slot_rva, bool was_stale) noexcept {
        stats_.last_stage = static_cast<uint32_t>(TrailStage::DispatchCheck);
        stats_.last_bad_dispatch_slot = bad_slot_rva;
        if (was_stale) {
            ++stats_.stale_dispatch_rejects;
        }
    }

    void record_live_dispatch_ok() noexcept {
        ++stats_.live_dispatch_resolves;
    }

    void shutdown(bool process_terminating) noexcept;

    TrailVbStats stats() const noexcept;
    void* active_vb() const noexcept { return trail_vb_; }

private:
    struct TrailSpan {
        uint32_t start_vert   = 0u;
        uint32_t vert_count   = 0u;
        float    rgba[4]{};
        uint32_t rgba_bits[4]{};
        uint8_t  variant      = 0u;
        uint32_t trails_count = 1u;
    };

    struct TrailCbSlicePlan {
        uint32_t byte_off  = 0u;
        uint32_t first_c   = 0u;
        bool     is_new    = false;
    };

    bool  ensure_buffers_ready(void* d3d_dev, void* d3d_ctx) noexcept;
    bool  ensure_cb_ring_ready(void* d3d_dev, void* d3d_ctx) noexcept;
    void  release_com_resources(bool allow_com_release) noexcept;
    bool  map_discard_vb(void* d3d_ctx, TrailVertex** out_ptr) noexcept;
    void  verify_cb_slice_gpu_readback(
        void*          d3d_ctx,
        uint32_t       slice_byte_off,
        const uint8_t* expected_cb80) noexcept;
    void  flush_chunk(
        const TrailFrameInputs& in,
        const TrailVbCallbacks& cbs,
        bool                    vb_mapped,
        void*                   prev_vb,
        uint32_t                prev_stride,
        uint32_t                prev_offset,
        uint32_t                prev_ctx_vertex_count) noexcept;
    void  record_verify_mismatch(const char* fmt, ...) noexcept;

    TrailVbConfig    cfg_{};
    TrailVbCallbacks cbs_{};
    TrailVbStats     stats_{};

    std::atomic<DWORD>    main_tid_{0u};
    std::atomic<bool>     enabled_flag_{false};
    std::atomic<bool>     circuit_breaker_flag_{false};
    std::atomic<uint64_t> atomic_passthrough_off_thread_{0u};

    void*    bound_dev_             = nullptr;
    void*    bound_ctx_             = nullptr;
    void*    trail_vb_              = nullptr;
    void*    staging_vb_            = nullptr; // VERIFY=1 only (single-trail 258 * 20 B = 5,160 B)
    void*    ctx1_                  = nullptr;
    bool     cb_offsetting_checked_ = false;
    bool     cb_offsetting_ok_      = false;
    void*    cb_ring_               = nullptr;
    void*    cb_staging_            = nullptr; // SEG_VERIFY=1 only (256 B)
    uint32_t vb_capacity_bytes_     = 0u;
    uint32_t vb_capacity_verts_     = 0u;
    uint32_t cb_capacity_bytes_     = 0u;

    bool        has_prev_span_last_ = false;
    TrailVertex prev_span_last_{};

    BitExactPowfCache             powf_cache_{};
    std::vector<TrailSpan>        spans_{};
    std::vector<TrailCbSlicePlan> cb_plans_{};
    std::vector<TrailVertex>      verify_cpu_verts_{};
};

// ============================================================================
// Standard Pluggable Module Lifecycle API
// ============================================================================
OptModuleResult init_opt_trail_vb(const MtContext& ctx) noexcept;
void            shutdown_opt_trail_vb(bool process_terminating) noexcept;
void            append_opt_trail_vb_json(char* buf, size_t buf_cap, size_t* pos) noexcept;
TrailVbStats    get_opt_trail_vb_stats() noexcept;

// Exposed pure-COM vtable structs for compile-time <d3d11_1.h> static_asserts in tests
namespace detail_com {

struct TrailFeatureDataD3d11Options {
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
static_assert(sizeof(TrailFeatureDataD3d11Options) == 56, "TrailFeatureDataD3d11Options must be 56 B");

using PfnQueryInterface         = HRESULT  (STDMETHODCALLTYPE*)(void*, const GUID&, void**);
using PfnRelease                = ULONG    (STDMETHODCALLTYPE*)(void*);
using PfnDevCreateBuffer        = HRESULT  (STDMETHODCALLTYPE*)(void*, const TrailComBufferDesc*, const TrailComSubresourceData*, void**);
using PfnDevCheckFeatureSupport = HRESULT  (STDMETHODCALLTYPE*)(void*, uint32_t, void*, uint32_t);
using PfnDevGetRemovedReason    = HRESULT  (STDMETHODCALLTYPE*)(void*);
using PfnCtxGetDevice           = void     (STDMETHODCALLTYPE*)(void*, void**);
using PfnCtxSetCB               = void     (STDMETHODCALLTYPE*)(void*, uint32_t, uint32_t, void* const*);
using PfnCtxDraw                = void     (STDMETHODCALLTYPE*)(void*, uint32_t, uint32_t);
using PfnCtxMap                 = HRESULT  (STDMETHODCALLTYPE*)(void*, void*, uint32_t, uint32_t, uint32_t, TrailComMappedSubresource*);
using PfnCtxUnmap               = void     (STDMETHODCALLTYPE*)(void*, void*, uint32_t);
using PfnCtxIASetVertexBufs     = void     (STDMETHODCALLTYPE*)(void*, uint32_t, uint32_t, void* const*, const uint32_t*, const uint32_t*);
using PfnCtxCopySubresRegion    = void     (STDMETHODCALLTYPE*)(void*, void*, uint32_t, uint32_t, uint32_t, uint32_t, void*, uint32_t, const TrailComBox*);
using PfnCtxGetCB               = void     (STDMETHODCALLTYPE*)(void*, uint32_t, uint32_t, void**);
using PfnCtxIAGetVertexBufs     = void     (STDMETHODCALLTYPE*)(void*, uint32_t, uint32_t, void**, uint32_t*, uint32_t*);
using PfnCtxGetType             = uint32_t (STDMETHODCALLTYPE*)(void*);
using PfnCtx1SetCB1             = void     (STDMETHODCALLTYPE*)(void*, uint32_t, uint32_t, void* const*, const uint32_t*, const uint32_t*);
using PfnCtx1GetCB1             = void     (STDMETHODCALLTYPE*)(void*, uint32_t, uint32_t, void**, uint32_t*, uint32_t*);

struct ComUnknownVtbl {
    PfnQueryInterface QueryInterface; // 0
    void*             AddRef;         // 1
    PfnRelease        Release;        // 2
};

struct ComDeviceVtbl {
    PfnQueryInterface         QueryInterface;         // 0
    void*                     AddRef;                 // 1
    PfnRelease                Release;                // 2
    PfnDevCreateBuffer        CreateBuffer;           // 3
    void*                     reserved_04_to_32[29];  // 4..32
    PfnDevCheckFeatureSupport CheckFeatureSupport;    // 33
    void*                     reserved_34_to_38[5];   // 34..38
    PfnDevGetRemovedReason    GetDeviceRemovedReason; // 39
};

struct ComDeviceContextVtbl {
    PfnQueryInterface      QueryInterface;         // 0
    void*                  AddRef;                 // 1
    PfnRelease             Release;                // 2
    PfnCtxGetDevice        GetDevice;              // 3
    void*                  reserved_04_to_06[3];   // 4..6
    PfnCtxSetCB            VSSetConstantBuffers;   // 7
    void*                  reserved_08_to_12[5];   // 8..12
    PfnCtxDraw             Draw;                   // 13
    PfnCtxMap              Map;                    // 14
    PfnCtxUnmap            Unmap;                  // 15
    PfnCtxSetCB            PSSetConstantBuffers;   // 16
    void*                  reserved_17[1];         // 17
    PfnCtxIASetVertexBufs  IASetVertexBuffers;     // 18
    void*                  reserved_19_to_45[27];  // 19..45
    PfnCtxCopySubresRegion CopySubresourceRegion;  // 46
    void*                  reserved_47_to_71[25];  // 47..71
    PfnCtxGetCB            VSGetConstantBuffers;   // 72
    void*                  reserved_73_to_76[4];   // 73..76
    PfnCtxGetCB            PSGetConstantBuffers;   // 77
    void*                  reserved_78[1];         // 78
    PfnCtxIAGetVertexBufs  IAGetVertexBuffers;     // 79
    void*                  reserved_80_to_111[32]; // 80..111
    PfnCtxGetType          GetType;                // 112
};

struct ComDeviceContext1Vtbl {
    ComDeviceContextVtbl base;                    // 0..112
    void*                reserved_113_to_118[6];  // 113..118
    PfnCtx1SetCB1        VSSetConstantBuffers1;   // 119
    void*                reserved_120_to_122[3];  // 120..122
    PfnCtx1SetCB1        PSSetConstantBuffers1;   // 123
    void*                reserved_124[1];         // 124
    PfnCtx1GetCB1        VSGetConstantBuffers1;   // 125
    void*                reserved_126_to_128[3];  // 126..128
    PfnCtx1GetCB1        PSGetConstantBuffers1;   // 129
};

} // namespace detail_com

// Optional zero-RVA-overlap Render Pipeline V2 GPUFX trail batching hook registered by `rv2_fx_bridge`.
using FnTrailRv2Batched = bool (*)(const TrailFrameInputs& in, const TrailVbCallbacks& cbs) noexcept;
void set_trail_vb_rv2_fx_hook(FnTrailRv2Batched fn) noexcept;

} // namespace mts::trail_vb
