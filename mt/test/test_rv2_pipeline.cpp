// ============================================================================
// Render Pipeline V2 — PIPELINE Unit, Concurrency Stress & HW/WARP GPU Suite
// Path: mt/test/test_rv2_pipeline.cpp
//
// Verifies:
//   1. 100,000-iteration randomized-cadence Sim || TR_RENDER || Submit stress:
//      zero tearing, zero deadlock, zero mandatory lifecycle/spawn event loss
//      (including SPSC full-ring backpressure + FIFO spill degradation).
//   2. Synthetic QPC timeline: TR_RENDER || Sim overlap >= 80.0% + frames.csv.
//   3. RTX 4080 Hardware + `--warp` dual-mode pure-COM D3D11 DeferredContext
//      CommandList recording + ImmediateContext::ExecuteCommandList + automatic
//      DriverCommandLists==0 fallback packet stream replay + SGfxContext restore.
//   4. MidTickRender lightweight interpolation scheduler & 4-guard FSM
//      (SP/scene_gen gate, paused alpha=1/dt_sim=0, 80B SGfxMeshQueueItem
//      replay token, Issue #3 hover/focus guard, S6R5b 4Hz/2Hz drain metronome).
//   5. scene_gen switch, device reset, dynamic MTS_RV2_ENABLE=0 disable,
//      bounded worker join, and 100% COM reference balance (dev->Release()==0).
// ============================================================================

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif

#include <windows.h>
#include "rv2_test_adapter.h"
#include <algorithm>
#include <atomic>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

#include "../src/render_v2/pipeline/rv2_pipeline_controller.h"

using namespace mts::rv2;

#define RV2_CHECK(cond)                                                                                \
    do {                                                                                               \
        if (!(cond)) {                                                                                 \
            throw std::runtime_error(                                                                  \
                std::string("RV2_CHECK failed at line ") + std::to_string(__LINE__) + ": " #cond);     \
        }                                                                                              \
    } while (false)

namespace {

// ============================================================================
// Pure-COM Dynamic `d3d11.dll` Loader & Test Offscreen Texture2D/RTV Vtable
// (Zero `<d3d11.h>`, zero `d3d11.lib`, zero `d3dcompiler.lib`)
// ============================================================================

inline constexpr uint32_t kD3dDriverTypeHardware = 1u;
inline constexpr uint32_t kD3dDriverTypeWarp     = 5u;
inline constexpr uint32_t kD3d11SdkVersion       = 7u;

using PFN_D3D11CreateDevice = HRESULT(WINAPI*)(
    void*                          pAdapter,
    uint32_t                       DriverType,
    HMODULE                        Software,
    uint32_t                       Flags,
    const uint32_t*                pFeatureLevels,
    uint32_t                       FeatureLevels,
    uint32_t                       SDKVersion,
    com::Rv2ID3D11Device**         ppDevice,
    uint32_t*                      pFeatureLevel,
    com::Rv2ID3D11DeviceContext**  ppImmediateContext);

struct TestSampleDesc {
    uint32_t Count   = 1u;
    uint32_t Quality = 0u;
};

struct TestTexture2DDesc {
    uint32_t       Width          = 0u;
    uint32_t       Height         = 0u;
    uint32_t       MipLevels      = 1u;
    uint32_t       ArraySize      = 1u;
    uint32_t       Format         = com::d3d::kFmtR8G8B8A8Unorm;
    TestSampleDesc SampleDesc{};
    uint32_t       Usage          = com::d3d::kUsageDefault;
    uint32_t       BindFlags      = 0u;
    uint32_t       CPUAccessFlags = 0u;
    uint32_t       MiscFlags      = 0u;
};
static_assert(sizeof(TestTexture2DDesc) == 44u);

struct TestID3D11Texture2D : com::Rv2ID3D11Resource {};

using CreateTexture2DFn = HRESULT(STDMETHODCALLTYPE*)(
    void*, const TestTexture2DDesc*, const com::Rv2SubresourceData*, TestID3D11Texture2D**);
using CreateRenderTargetViewFn = HRESULT(STDMETHODCALLTYPE*)(
    void*, com::Rv2ID3D11Resource*, const void*, com::Rv2ID3D11RenderTargetView**);
using ClearRenderTargetViewFn = void(STDMETHODCALLTYPE*)(
    void*, com::Rv2ID3D11RenderTargetView*, const float[4]);

inline HRESULT test_create_texture2d(
    com::Rv2ID3D11Device*  dev,
    const TestTexture2DDesc& desc,
    TestID3D11Texture2D**  out_tex) noexcept {
    auto* const* raw_vtbl = *reinterpret_cast<void* const* const*>(dev);
    const auto fn = reinterpret_cast<CreateTexture2DFn>(raw_vtbl[5]); // Slot 5: CreateTexture2D
    return fn(dev, &desc, nullptr, out_tex);
}

inline HRESULT test_create_rtv(
    com::Rv2ID3D11Device*           dev,
    com::Rv2ID3D11Resource*         res,
    com::Rv2ID3D11RenderTargetView** out_rtv) noexcept {
    auto* const* raw_vtbl = *reinterpret_cast<void* const* const*>(dev);
    const auto fn = reinterpret_cast<CreateRenderTargetViewFn>(raw_vtbl[9]); // Slot 9: CreateRenderTargetView
    return fn(dev, res, nullptr, out_rtv);
}

inline void test_clear_rtv(
    com::Rv2ID3D11DeviceContext*    ctx,
    com::Rv2ID3D11RenderTargetView* rtv,
    const float                     rgba[4]) noexcept {
    auto* const* raw_vtbl = *reinterpret_cast<void* const* const*>(ctx);
    const auto fn = reinterpret_cast<ClearRenderTargetViewFn>(raw_vtbl[50]); // Slot 50: ClearRenderTargetView
    fn(ctx, rtv, rgba);
}

// Precompiled embedded DXBC shaders for Cross-Empire Bucket Instanced Draw verification:
//   VS (`vs_5_0`): reads `CameraCB (b0)`, `BucketOffsetCB (b1)`, `StructuredBuffer<Rv2GpuSceneInstance> (t0)`
//                  via `g_InstanceBase + SV_InstanceID`, transforms 3D `POSITION` by 3x4 `world_r0..r2`
//                  and `g_ViewProj`, forwards `primary_color`.
//   PS (`ps_5_0`): outputs `pin.color` to `SV_Target0`.
inline constexpr uint8_t kTestBucketVsDxbc[2428] = {
    0x44u, 0x58u, 0x42u, 0x43u, 0x9fu, 0x5eu, 0x29u, 0x98u, 0x1eu, 0x25u, 0x3cu, 0xe6u, 0xb4u, 0xc8u, 0x51u, 0x94u,
    0xaeu, 0x1bu, 0x21u, 0x66u, 0x01u, 0x00u, 0x00u, 0x00u, 0x7cu, 0x09u, 0x00u, 0x00u, 0x05u, 0x00u, 0x00u, 0x00u,
    0x34u, 0x00u, 0x00u, 0x00u, 0xd0u, 0x05u, 0x00u, 0x00u, 0x28u, 0x06u, 0x00u, 0x00u, 0x7cu, 0x06u, 0x00u, 0x00u,
    0xe0u, 0x08u, 0x00u, 0x00u, 0x52u, 0x44u, 0x45u, 0x46u, 0x94u, 0x05u, 0x00u, 0x00u, 0x03u, 0x00u, 0x00u, 0x00u,
    0xc0u, 0x00u, 0x00u, 0x00u, 0x03u, 0x00u, 0x00u, 0x00u, 0x3cu, 0x00u, 0x00u, 0x00u, 0x00u, 0x05u, 0xfeu, 0xffu,
    0x00u, 0x81u, 0x00u, 0x00u, 0x6cu, 0x05u, 0x00u, 0x00u, 0x52u, 0x44u, 0x31u, 0x31u, 0x3cu, 0x00u, 0x00u, 0x00u,
    0x18u, 0x00u, 0x00u, 0x00u, 0x20u, 0x00u, 0x00u, 0x00u, 0x28u, 0x00u, 0x00u, 0x00u, 0x24u, 0x00u, 0x00u, 0x00u,
    0x0cu, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x9cu, 0x00u, 0x00u, 0x00u, 0x05u, 0x00u, 0x00u, 0x00u,
    0x06u, 0x00u, 0x00u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u, 0x80u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x01u, 0x00u, 0x00u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u, 0xa8u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x01u, 0x00u, 0x00u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u, 0xb1u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u,
    0x01u, 0x00u, 0x00u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u, 0x67u, 0x5fu, 0x49u, 0x6eu, 0x73u, 0x74u, 0x61u, 0x6eu,
    0x63u, 0x65u, 0x73u, 0x00u, 0x43u, 0x61u, 0x6du, 0x65u, 0x72u, 0x61u, 0x43u, 0x42u, 0x00u, 0x42u, 0x75u, 0x63u,
    0x6bu, 0x65u, 0x74u, 0x4fu, 0x66u, 0x66u, 0x73u, 0x65u, 0x74u, 0x43u, 0x42u, 0x00u, 0xa8u, 0x00u, 0x00u, 0x00u,
    0x08u, 0x00u, 0x00u, 0x00u, 0x08u, 0x01u, 0x00u, 0x00u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0xb1u, 0x00u, 0x00u, 0x00u, 0x02u, 0x00u, 0x00u, 0x00u, 0x54u, 0x03u, 0x00u, 0x00u,
    0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x9cu, 0x00u, 0x00u, 0x00u,
    0x01u, 0x00u, 0x00u, 0x00u, 0x10u, 0x04u, 0x00u, 0x00u, 0x80u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x03u, 0x00u, 0x00u, 0x00u, 0x48u, 0x02u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x40u, 0x00u, 0x00u, 0x00u,
    0x02u, 0x00u, 0x00u, 0x00u, 0x5cu, 0x02u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0xffu, 0xffu, 0xffu, 0xffu,
    0x00u, 0x00u, 0x00u, 0x00u, 0xffu, 0xffu, 0xffu, 0xffu, 0x00u, 0x00u, 0x00u, 0x00u, 0x80u, 0x02u, 0x00u, 0x00u,
    0x40u, 0x00u, 0x00u, 0x00u, 0x60u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x94u, 0x02u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0xffu, 0xffu, 0xffu, 0xffu, 0x00u, 0x00u, 0x00u, 0x00u, 0xffu, 0xffu, 0xffu, 0xffu,
    0x00u, 0x00u, 0x00u, 0x00u, 0xb8u, 0x02u, 0x00u, 0x00u, 0xa0u, 0x00u, 0x00u, 0x00u, 0x10u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0xc8u, 0x02u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0xffu, 0xffu, 0xffu, 0xffu,
    0x00u, 0x00u, 0x00u, 0x00u, 0xffu, 0xffu, 0xffu, 0xffu, 0x00u, 0x00u, 0x00u, 0x00u, 0xecu, 0x02u, 0x00u, 0x00u,
    0xb0u, 0x00u, 0x00u, 0x00u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0xc8u, 0x02u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0xffu, 0xffu, 0xffu, 0xffu, 0x00u, 0x00u, 0x00u, 0x00u, 0xffu, 0xffu, 0xffu, 0xffu,
    0x00u, 0x00u, 0x00u, 0x00u, 0xf9u, 0x02u, 0x00u, 0x00u, 0xc0u, 0x00u, 0x00u, 0x00u, 0x10u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0xc8u, 0x02u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0xffu, 0xffu, 0xffu, 0xffu,
    0x00u, 0x00u, 0x00u, 0x00u, 0xffu, 0xffu, 0xffu, 0xffu, 0x00u, 0x00u, 0x00u, 0x00u, 0x06u, 0x03u, 0x00u, 0x00u,
    0xd0u, 0x00u, 0x00u, 0x00u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0xc8u, 0x02u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0xffu, 0xffu, 0xffu, 0xffu, 0x00u, 0x00u, 0x00u, 0x00u, 0xffu, 0xffu, 0xffu, 0xffu,
    0x00u, 0x00u, 0x00u, 0x00u, 0x12u, 0x03u, 0x00u, 0x00u, 0xe0u, 0x00u, 0x00u, 0x00u, 0x10u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x24u, 0x03u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0xffu, 0xffu, 0xffu, 0xffu,
    0x00u, 0x00u, 0x00u, 0x00u, 0xffu, 0xffu, 0xffu, 0xffu, 0x00u, 0x00u, 0x00u, 0x00u, 0x48u, 0x03u, 0x00u, 0x00u,
    0xf0u, 0x00u, 0x00u, 0x00u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x24u, 0x03u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0xffu, 0xffu, 0xffu, 0xffu, 0x00u, 0x00u, 0x00u, 0x00u, 0xffu, 0xffu, 0xffu, 0xffu,
    0x00u, 0x00u, 0x00u, 0x00u, 0x67u, 0x5fu, 0x56u, 0x69u, 0x65u, 0x77u, 0x50u, 0x72u, 0x6fu, 0x6au, 0x00u, 0x66u,
    0x6cu, 0x6fu, 0x61u, 0x74u, 0x34u, 0x78u, 0x34u, 0x00u, 0x02u, 0x00u, 0x03u, 0x00u, 0x04u, 0x00u, 0x04u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x53u, 0x02u, 0x00u, 0x00u, 0x67u, 0x5fu, 0x46u, 0x72u,
    0x75u, 0x73u, 0x74u, 0x75u, 0x6du, 0x00u, 0x66u, 0x6cu, 0x6fu, 0x61u, 0x74u, 0x34u, 0x00u, 0xabu, 0xabu, 0xabu,
    0x01u, 0x00u, 0x03u, 0x00u, 0x01u, 0x00u, 0x04u, 0x00u, 0x06u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x8au, 0x02u, 0x00u, 0x00u, 0x67u, 0x5fu, 0x43u, 0x61u, 0x6du, 0x50u, 0x6fu, 0x73u, 0x54u, 0x69u, 0x6du, 0x65u,
    0x00u, 0xabu, 0xabu, 0xabu, 0x01u, 0x00u, 0x03u, 0x00u, 0x01u, 0x00u, 0x04u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x8au, 0x02u, 0x00u, 0x00u, 0x67u, 0x5fu, 0x43u, 0x61u, 0x6du, 0x52u, 0x69u, 0x67u,
    0x68u, 0x74u, 0x44u, 0x74u, 0x00u, 0x67u, 0x5fu, 0x43u, 0x61u, 0x6du, 0x55u, 0x70u, 0x41u, 0x6cu, 0x70u, 0x68u,
    0x61u, 0x00u, 0x67u, 0x5fu, 0x43u, 0x61u, 0x6du, 0x46u, 0x77u, 0x64u, 0x46u, 0x61u, 0x72u, 0x00u, 0x67u, 0x5fu,
    0x43u, 0x6fu, 0x75u, 0x6eu, 0x74u, 0x73u, 0x30u, 0x00u, 0x75u, 0x69u, 0x6eu, 0x74u, 0x34u, 0x00u, 0xabu, 0xabu,
    0x01u, 0x00u, 0x13u, 0x00u, 0x01u, 0x00u, 0x04u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x1cu, 0x03u, 0x00u, 0x00u, 0x67u, 0x5fu, 0x43u, 0x6fu, 0x75u, 0x6eu, 0x74u, 0x73u, 0x31u, 0x00u, 0xabu, 0xabu,
    0xa4u, 0x03u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x04u, 0x00u, 0x00u, 0x00u, 0x02u, 0x00u, 0x00u, 0x00u,
    0xbcu, 0x03u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0xffu, 0xffu, 0xffu, 0xffu, 0x00u, 0x00u, 0x00u, 0x00u,
    0xffu, 0xffu, 0xffu, 0xffu, 0x00u, 0x00u, 0x00u, 0x00u, 0xe0u, 0x03u, 0x00u, 0x00u, 0x04u, 0x00u, 0x00u, 0x00u,
    0x0cu, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0xecu, 0x03u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0xffu, 0xffu, 0xffu, 0xffu, 0x00u, 0x00u, 0x00u, 0x00u, 0xffu, 0xffu, 0xffu, 0xffu, 0x00u, 0x00u, 0x00u, 0x00u,
    0x67u, 0x5fu, 0x49u, 0x6eu, 0x73u, 0x74u, 0x61u, 0x6eu, 0x63u, 0x65u, 0x42u, 0x61u, 0x73u, 0x65u, 0x00u, 0x64u,
    0x77u, 0x6fu, 0x72u, 0x64u, 0x00u, 0xabu, 0xabu, 0xabu, 0x00u, 0x00u, 0x13u, 0x00u, 0x01u, 0x00u, 0x01u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0xb3u, 0x03u, 0x00u, 0x00u, 0x67u, 0x5fu, 0x50u, 0x61u,
    0x64u, 0x00u, 0x75u, 0x69u, 0x6eu, 0x74u, 0x33u, 0x00u, 0x01u, 0x00u, 0x13u, 0x00u, 0x01u, 0x00u, 0x03u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0xe6u, 0x03u, 0x00u, 0x00u, 0x38u, 0x04u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x80u, 0x00u, 0x00u, 0x00u, 0x02u, 0x00u, 0x00u, 0x00u, 0x48u, 0x05u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0xffu, 0xffu, 0xffu, 0xffu, 0x00u, 0x00u, 0x00u, 0x00u, 0xffu, 0xffu, 0xffu, 0xffu,
    0x00u, 0x00u, 0x00u, 0x00u, 0x24u, 0x45u, 0x6cu, 0x65u, 0x6du, 0x65u, 0x6eu, 0x74u, 0x00u, 0x53u, 0x63u, 0x65u,
    0x6eu, 0x65u, 0x49u, 0x6eu, 0x73u, 0x74u, 0x00u, 0x77u, 0x6fu, 0x72u, 0x6cu, 0x64u, 0x5fu, 0x72u, 0x30u, 0x00u,
    0x01u, 0x00u, 0x03u, 0x00u, 0x01u, 0x00u, 0x04u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x8au, 0x02u, 0x00u, 0x00u, 0x77u, 0x6fu, 0x72u, 0x6cu, 0x64u, 0x5fu, 0x72u, 0x31u, 0x00u, 0x77u, 0x6fu, 0x72u,
    0x6cu, 0x64u, 0x5fu, 0x72u, 0x32u, 0x00u, 0x70u, 0x72u, 0x69u, 0x6du, 0x61u, 0x72u, 0x79u, 0x5fu, 0x63u, 0x6fu,
    0x6cu, 0x6fu, 0x72u, 0x00u, 0x73u, 0x65u, 0x63u, 0x6fu, 0x6eu, 0x64u, 0x61u, 0x72u, 0x79u, 0x5fu, 0x63u, 0x6fu,
    0x6cu, 0x6fu, 0x72u, 0x00u, 0x6fu, 0x62u, 0x6au, 0x5fu, 0x76u, 0x61u, 0x72u, 0x73u, 0x00u, 0x65u, 0x6du, 0x62u,
    0x6cu, 0x65u, 0x6du, 0x5fu, 0x61u, 0x6eu, 0x64u, 0x5fu, 0x75u, 0x76u, 0x00u, 0x6du, 0x65u, 0x74u, 0x61u, 0x00u,
    0x01u, 0x00u, 0x13u, 0x00u, 0x01u, 0x00u, 0x04u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x1cu, 0x03u, 0x00u, 0x00u, 0x4bu, 0x04u, 0x00u, 0x00u, 0x54u, 0x04u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x78u, 0x04u, 0x00u, 0x00u, 0x54u, 0x04u, 0x00u, 0x00u, 0x10u, 0x00u, 0x00u, 0x00u, 0x81u, 0x04u, 0x00u, 0x00u,
    0x54u, 0x04u, 0x00u, 0x00u, 0x20u, 0x00u, 0x00u, 0x00u, 0x8au, 0x04u, 0x00u, 0x00u, 0x54u, 0x04u, 0x00u, 0x00u,
    0x30u, 0x00u, 0x00u, 0x00u, 0x98u, 0x04u, 0x00u, 0x00u, 0x54u, 0x04u, 0x00u, 0x00u, 0x40u, 0x00u, 0x00u, 0x00u,
    0xa8u, 0x04u, 0x00u, 0x00u, 0x54u, 0x04u, 0x00u, 0x00u, 0x50u, 0x00u, 0x00u, 0x00u, 0xb1u, 0x04u, 0x00u, 0x00u,
    0x54u, 0x04u, 0x00u, 0x00u, 0x60u, 0x00u, 0x00u, 0x00u, 0xbfu, 0x04u, 0x00u, 0x00u, 0xc4u, 0x04u, 0x00u, 0x00u,
    0x70u, 0x00u, 0x00u, 0x00u, 0x05u, 0x00u, 0x00u, 0x00u, 0x01u, 0x00u, 0x20u, 0x00u, 0x00u, 0x00u, 0x08u, 0x00u,
    0xe8u, 0x04u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x41u, 0x04u, 0x00u, 0x00u, 0x4du, 0x69u, 0x63u, 0x72u, 0x6fu, 0x73u, 0x6fu, 0x66u,
    0x74u, 0x20u, 0x28u, 0x52u, 0x29u, 0x20u, 0x48u, 0x4cu, 0x53u, 0x4cu, 0x20u, 0x53u, 0x68u, 0x61u, 0x64u, 0x65u,
    0x72u, 0x20u, 0x43u, 0x6fu, 0x6du, 0x70u, 0x69u, 0x6cu, 0x65u, 0x72u, 0x20u, 0x31u, 0x30u, 0x2eu, 0x31u, 0x00u,
    0x49u, 0x53u, 0x47u, 0x4eu, 0x50u, 0x00u, 0x00u, 0x00u, 0x02u, 0x00u, 0x00u, 0x00u, 0x08u, 0x00u, 0x00u, 0x00u,
    0x38u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x03u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x07u, 0x07u, 0x00u, 0x00u, 0x41u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x08u, 0x00u, 0x00u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u, 0x01u, 0x01u, 0x00u, 0x00u,
    0x50u, 0x4fu, 0x53u, 0x49u, 0x54u, 0x49u, 0x4fu, 0x4eu, 0x00u, 0x53u, 0x56u, 0x5fu, 0x49u, 0x6eu, 0x73u, 0x74u,
    0x61u, 0x6eu, 0x63u, 0x65u, 0x49u, 0x44u, 0x00u, 0xabu, 0x4fu, 0x53u, 0x47u, 0x4eu, 0x4cu, 0x00u, 0x00u, 0x00u,
    0x02u, 0x00u, 0x00u, 0x00u, 0x08u, 0x00u, 0x00u, 0x00u, 0x38u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x01u, 0x00u, 0x00u, 0x00u, 0x03u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x0fu, 0x00u, 0x00u, 0x00u,
    0x44u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x03u, 0x00u, 0x00u, 0x00u,
    0x01u, 0x00u, 0x00u, 0x00u, 0x0fu, 0x00u, 0x00u, 0x00u, 0x53u, 0x56u, 0x5fu, 0x50u, 0x6fu, 0x73u, 0x69u, 0x74u,
    0x69u, 0x6fu, 0x6eu, 0x00u, 0x43u, 0x4fu, 0x4cu, 0x4fu, 0x52u, 0x00u, 0xabu, 0xabu, 0x53u, 0x48u, 0x45u, 0x58u,
    0x5cu, 0x02u, 0x00u, 0x00u, 0x50u, 0x00u, 0x01u, 0x00u, 0x97u, 0x00u, 0x00u, 0x00u, 0x6au, 0x08u, 0x00u, 0x01u,
    0x59u, 0x00u, 0x00u, 0x04u, 0x46u, 0x8eu, 0x20u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x04u, 0x00u, 0x00u, 0x00u,
    0x59u, 0x00u, 0x00u, 0x04u, 0x46u, 0x8eu, 0x20u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u,
    0xa2u, 0x00u, 0x00u, 0x04u, 0x00u, 0x70u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x80u, 0x00u, 0x00u, 0x00u,
    0x5fu, 0x00u, 0x00u, 0x03u, 0x72u, 0x10u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x60u, 0x00u, 0x00u, 0x04u,
    0x12u, 0x10u, 0x10u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u, 0x08u, 0x00u, 0x00u, 0x00u, 0x67u, 0x00u, 0x00u, 0x04u,
    0xf2u, 0x20u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u, 0x65u, 0x00u, 0x00u, 0x03u,
    0xf2u, 0x20u, 0x10u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u, 0x68u, 0x00u, 0x00u, 0x02u, 0x04u, 0x00u, 0x00u, 0x00u,
    0x1eu, 0x00u, 0x00u, 0x08u, 0x12u, 0x00u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x0au, 0x10u, 0x10u, 0x00u,
    0x01u, 0x00u, 0x00u, 0x00u, 0x0au, 0x80u, 0x20u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0xa7u, 0x00u, 0x00u, 0x8bu, 0x02u, 0x03u, 0x04u, 0x80u, 0x83u, 0x99u, 0x19u, 0x00u, 0xf2u, 0x00u, 0x10u, 0x00u,
    0x01u, 0x00u, 0x00u, 0x00u, 0x0au, 0x00u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x01u, 0x40u, 0x00u, 0x00u,
    0x10u, 0x00u, 0x00u, 0x00u, 0x46u, 0x7eu, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x36u, 0x00u, 0x00u, 0x05u,
    0x72u, 0x00u, 0x10u, 0x00u, 0x02u, 0x00u, 0x00u, 0x00u, 0x46u, 0x12u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x36u, 0x00u, 0x00u, 0x05u, 0x82u, 0x00u, 0x10u, 0x00u, 0x02u, 0x00u, 0x00u, 0x00u, 0x01u, 0x40u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x80u, 0x3fu, 0x11u, 0x00u, 0x00u, 0x07u, 0x22u, 0x00u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x46u, 0x0eu, 0x10u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u, 0x46u, 0x0eu, 0x10u, 0x00u, 0x02u, 0x00u, 0x00u, 0x00u,
    0x38u, 0x00u, 0x00u, 0x08u, 0xf2u, 0x00u, 0x10u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u, 0x56u, 0x05u, 0x10u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x46u, 0x8eu, 0x20u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u,
    0xa7u, 0x00u, 0x00u, 0x8bu, 0x02u, 0x03u, 0x04u, 0x80u, 0x83u, 0x99u, 0x19u, 0x00u, 0xf2u, 0x00u, 0x10u, 0x00u,
    0x03u, 0x00u, 0x00u, 0x00u, 0x0au, 0x00u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x01u, 0x40u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x46u, 0x7eu, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x11u, 0x00u, 0x00u, 0x07u,
    0x22u, 0x00u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x46u, 0x0eu, 0x10u, 0x00u, 0x03u, 0x00u, 0x00u, 0x00u,
    0x46u, 0x0eu, 0x10u, 0x00u, 0x02u, 0x00u, 0x00u, 0x00u, 0x32u, 0x00u, 0x00u, 0x0au, 0xf2u, 0x00u, 0x10u, 0x00u,
    0x01u, 0x00u, 0x00u, 0x00u, 0x56u, 0x05u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x46u, 0x8eu, 0x20u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x46u, 0x0eu, 0x10u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u,
    0xa7u, 0x00u, 0x00u, 0x8bu, 0x02u, 0x03u, 0x04u, 0x80u, 0x83u, 0x99u, 0x19u, 0x00u, 0xf2u, 0x00u, 0x10u, 0x00u,
    0x03u, 0x00u, 0x00u, 0x00u, 0x0au, 0x00u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x01u, 0x40u, 0x00u, 0x00u,
    0x20u, 0x00u, 0x00u, 0x00u, 0x46u, 0x7eu, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0xa7u, 0x00u, 0x00u, 0x8bu,
    0x02u, 0x03u, 0x04u, 0x80u, 0x83u, 0x99u, 0x19u, 0x00u, 0xf2u, 0x20u, 0x10u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u,
    0x0au, 0x00u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x01u, 0x40u, 0x00u, 0x00u, 0x30u, 0x00u, 0x00u, 0x00u,
    0x46u, 0x7eu, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x11u, 0x00u, 0x00u, 0x07u, 0x12u, 0x00u, 0x10u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x46u, 0x0eu, 0x10u, 0x00u, 0x03u, 0x00u, 0x00u, 0x00u, 0x46u, 0x0eu, 0x10u, 0x00u,
    0x02u, 0x00u, 0x00u, 0x00u, 0x32u, 0x00u, 0x00u, 0x0au, 0xf2u, 0x00u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x06u, 0x00u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x46u, 0x8eu, 0x20u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x02u, 0x00u, 0x00u, 0x00u, 0x46u, 0x0eu, 0x10u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x08u,
    0xf2u, 0x20u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x46u, 0x0eu, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x46u, 0x8eu, 0x20u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x03u, 0x00u, 0x00u, 0x00u, 0x3eu, 0x00u, 0x00u, 0x01u,
    0x53u, 0x54u, 0x41u, 0x54u, 0x94u, 0x00u, 0x00u, 0x00u, 0x0fu, 0x00u, 0x00u, 0x00u, 0x04u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x04u, 0x00u, 0x00u, 0x00u, 0x07u, 0x00u, 0x00u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x04u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x02u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
};

inline constexpr uint8_t kTestBucketPsDxbc[520] = {
    0x44u, 0x58u, 0x42u, 0x43u, 0xc0u, 0x8eu, 0x1au, 0x57u, 0x0du, 0x41u, 0x2eu, 0x10u, 0xd1u, 0x83u, 0x8eu, 0xdau,
    0x19u, 0x36u, 0x03u, 0xfcu, 0x01u, 0x00u, 0x00u, 0x00u, 0x08u, 0x02u, 0x00u, 0x00u, 0x05u, 0x00u, 0x00u, 0x00u,
    0x34u, 0x00u, 0x00u, 0x00u, 0xa0u, 0x00u, 0x00u, 0x00u, 0xf4u, 0x00u, 0x00u, 0x00u, 0x28u, 0x01u, 0x00u, 0x00u,
    0x6cu, 0x01u, 0x00u, 0x00u, 0x52u, 0x44u, 0x45u, 0x46u, 0x64u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x3cu, 0x00u, 0x00u, 0x00u, 0x00u, 0x05u, 0xffu, 0xffu,
    0x00u, 0x81u, 0x00u, 0x00u, 0x3cu, 0x00u, 0x00u, 0x00u, 0x52u, 0x44u, 0x31u, 0x31u, 0x3cu, 0x00u, 0x00u, 0x00u,
    0x18u, 0x00u, 0x00u, 0x00u, 0x20u, 0x00u, 0x00u, 0x00u, 0x28u, 0x00u, 0x00u, 0x00u, 0x24u, 0x00u, 0x00u, 0x00u,
    0x0cu, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x4du, 0x69u, 0x63u, 0x72u, 0x6fu, 0x73u, 0x6fu, 0x66u,
    0x74u, 0x20u, 0x28u, 0x52u, 0x29u, 0x20u, 0x48u, 0x4cu, 0x53u, 0x4cu, 0x20u, 0x53u, 0x68u, 0x61u, 0x64u, 0x65u,
    0x72u, 0x20u, 0x43u, 0x6fu, 0x6du, 0x70u, 0x69u, 0x6cu, 0x65u, 0x72u, 0x20u, 0x31u, 0x30u, 0x2eu, 0x31u, 0x00u,
    0x49u, 0x53u, 0x47u, 0x4eu, 0x4cu, 0x00u, 0x00u, 0x00u, 0x02u, 0x00u, 0x00u, 0x00u, 0x08u, 0x00u, 0x00u, 0x00u,
    0x38u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u, 0x03u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x0fu, 0x00u, 0x00u, 0x00u, 0x44u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x03u, 0x00u, 0x00u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u, 0x0fu, 0x0fu, 0x00u, 0x00u,
    0x53u, 0x56u, 0x5fu, 0x50u, 0x6fu, 0x73u, 0x69u, 0x74u, 0x69u, 0x6fu, 0x6eu, 0x00u, 0x43u, 0x4fu, 0x4cu, 0x4fu,
    0x52u, 0x00u, 0xabu, 0xabu, 0x4fu, 0x53u, 0x47u, 0x4eu, 0x2cu, 0x00u, 0x00u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u,
    0x08u, 0x00u, 0x00u, 0x00u, 0x20u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x03u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x0fu, 0x00u, 0x00u, 0x00u, 0x53u, 0x56u, 0x5fu, 0x54u,
    0x61u, 0x72u, 0x67u, 0x65u, 0x74u, 0x00u, 0xabu, 0xabu, 0x53u, 0x48u, 0x45u, 0x58u, 0x3cu, 0x00u, 0x00u, 0x00u,
    0x50u, 0x00u, 0x00u, 0x00u, 0x0fu, 0x00u, 0x00u, 0x00u, 0x6au, 0x08u, 0x00u, 0x01u, 0x62u, 0x10u, 0x00u, 0x03u,
    0xf2u, 0x10u, 0x10u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u, 0x65u, 0x00u, 0x00u, 0x03u, 0xf2u, 0x20u, 0x10u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x36u, 0x00u, 0x00u, 0x05u, 0xf2u, 0x20u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x46u, 0x1eu, 0x10u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u, 0x3eu, 0x00u, 0x00u, 0x01u, 0x53u, 0x54u, 0x41u, 0x54u,
    0x94u, 0x00u, 0x00u, 0x00u, 0x02u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x02u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x01u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x01u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
};

struct DynamicD3D11Loader {
    HMODULE               mod = nullptr;
    PFN_D3D11CreateDevice fn  = nullptr;

    DynamicD3D11Loader() {
        mod = ::LoadLibraryA("d3d11.dll");
        RV2_CHECK(mod != nullptr);
        fn = reinterpret_cast<PFN_D3D11CreateDevice>(
            reinterpret_cast<void*>(::GetProcAddress(mod, "D3D11CreateDevice")));
        RV2_CHECK(fn != nullptr);
    }

    ~DynamicD3D11Loader() {
        if (mod) ::FreeLibrary(mod);
    }

    bool create_device(
        bool                                         prefer_warp,
        com::Rv2ComPtr<com::Rv2ID3D11Device>&        out_dev,
        com::Rv2ComPtr<com::Rv2ID3D11DeviceContext>& out_ctx,
        bool*                                        out_is_warp = nullptr) const {
        const uint32_t fl = com::d3d::kFeatureLevel11_0;
        uint32_t out_fl   = 0u;
        const uint32_t dt = prefer_warp ? kD3dDriverTypeWarp : kD3dDriverTypeHardware;
        HRESULT hr = fn(
            nullptr, dt, nullptr, 0u, &fl, 1u, kD3d11SdkVersion, out_dev.put(), &out_fl, out_ctx.put());
        if (SUCCEEDED(hr)) {
            if (out_is_warp) {
                DXGI_ADAPTER_DESC1 desc{};
                if (!rv2_test::describe_adapter(out_dev.get(), desc)) return false;
                *out_is_warp = prefer_warp || rv2_test::is_software(desc);
            }
            return true;
        }
        if (!prefer_warp) {
            hr = fn(
                nullptr,
                kD3dDriverTypeWarp,
                nullptr,
                0u,
                &fl,
                1u,
                kD3d11SdkVersion,
                out_dev.put(),
                &out_fl,
                out_ctx.put());
            if (SUCCEEDED(hr)) {
                if (out_is_warp) *out_is_warp = true;
                return true;
            }
        }
        return false;
    }
};

uint32_t read_rt_pixel(
    com::Rv2ID3D11Device*        dev,
    com::Rv2ID3D11DeviceContext* imm_ctx,
    TestID3D11Texture2D*         rt_tex,
    uint32_t                     width,
    uint32_t                     height,
    uint32_t                     px,
    uint32_t                     py) {
    TestTexture2DDesc st_desc{};
    st_desc.Width          = width;
    st_desc.Height         = height;
    st_desc.Usage          = com::d3d::kUsageStaging;
    st_desc.BindFlags      = 0u;
    st_desc.CPUAccessFlags = com::d3d::kCpuAccessRead;
    com::Rv2ComPtr<TestID3D11Texture2D> stage;
    RV2_CHECK(SUCCEEDED(test_create_texture2d(dev, st_desc, stage.put())));

    imm_ctx->lpVtbl->CopyResource(imm_ctx, stage.get(), rt_tex);
    com::Rv2MappedSubresource mapped{};
    RV2_CHECK(SUCCEEDED(imm_ctx->lpVtbl->Map(imm_ctx, stage.get(), 0u, com::d3d::kMapRead, 0u, &mapped)));
    RV2_CHECK(mapped.pData != nullptr);
    uint32_t rgba = 0u;
    const auto* row = static_cast<const uint8_t*>(mapped.pData) + py * mapped.RowPitch + px * 4u;
    std::memcpy(&rgba, row, sizeof(rgba));
    imm_ctx->lpVtbl->Unmap(imm_ctx, stage.get(), 0u);
    return rgba;
}

Rv2GpuCameraCB make_identity_camera() noexcept {
    Rv2GpuCameraCB cam{};
    cam.view_proj.row[0] = { 1.0f, 0.0f, 0.0f, 0.0f };
    cam.view_proj.row[1] = { 0.0f, 1.0f, 0.0f, 0.0f };
    cam.view_proj.row[2] = { 0.0f, 0.0f, 1.0f, 0.0f };
    cam.view_proj.row[3] = { 0.0f, 0.0f, 0.0f, 1.0f };
    // Box frustum [-1.5, +1.5] on X/Y and [0.0, 2.0] on Z (inward normals + offset)
    cam.frustum_planes[0] = {  1.0f,  0.0f,  0.0f, 1.5f }; // x >= -1.5
    cam.frustum_planes[1] = { -1.0f,  0.0f,  0.0f, 1.5f }; // x <= +1.5
    cam.frustum_planes[2] = {  0.0f,  1.0f,  0.0f, 1.5f }; // y >= -1.5
    cam.frustum_planes[3] = {  0.0f, -1.0f,  0.0f, 1.5f }; // y <= +1.5
    cam.frustum_planes[4] = {  0.0f,  0.0f,  1.0f, 0.0f }; // z >=  0.0
    cam.frustum_planes[5] = {  0.0f,  0.0f, -1.0f, 2.0f }; // z <= +2.0
    cam.cam_fwd_far       = {  0.0f,  0.0f,  1.0f, 2.0f };
    return cam;
}

// ============================================================================
// 1. 100,000-Iteration Randomized-Cadence Concurrent Stress Test
// ============================================================================

struct StressCollector {
    SRWLOCK               lock               = SRWLOCK_INIT;
    uint64_t              lifecycle_received = 0u;
    uint64_t              spawns_received    = 0u;
    uint32_t              expected_spawn_ser = 1u;
    bool                  order_error        = false;
    std::vector<uint32_t> retired_live_ships;

    static void on_retire(
        void*                        ctx,
        const Rv2LifecycleEvent*     lc,
        size_t                       lc_n,
        const Rv2ParticleSpawnEvent* sp,
        size_t                       sp_n) noexcept {
        auto* self = static_cast<StressCollector*>(ctx);
        AcquireSRWLockExclusive(&self->lock);
        for (size_t i = 0u; i < lc_n; ++i) {
            const auto& ev = lc[i];
            if (ev.kind == Rv2LifecycleEventKind::ShipCreate) {
                const auto it = std::lower_bound(
                    self->retired_live_ships.begin(), self->retired_live_ships.end(), ev.entity_handle);
                if (it == self->retired_live_ships.end() || *it != ev.entity_handle) {
                    self->retired_live_ships.insert(it, ev.entity_handle);
                } else {
                    self->order_error = true; // Duplicate create!
                }
            } else if (ev.kind == Rv2LifecycleEventKind::ShipDestroy) {
                const auto it = std::lower_bound(
                    self->retired_live_ships.begin(), self->retired_live_ships.end(), ev.entity_handle);
                if (it != self->retired_live_ships.end() && *it == ev.entity_handle) {
                    self->retired_live_ships.erase(it);
                } else {
                    self->order_error = true; // Destroy before create or duplicate destroy!
                }
            }
            ++self->lifecycle_received;
        }
        for (size_t i = 0u; i < sp_n; ++i) {
            if (sp[i].seed_and_flags != self->expected_spawn_ser) {
                self->order_error = true;
            }
            ++self->expected_spawn_ser;
            ++self->spawns_received;
        }
        ReleaseSRWLockExclusive(&self->lock);
    }
};

void test_stress_100k_concurrent() {
    Rv2Config cfg{};
    cfg.enable            = true;
    cfg.pipeline          = true;
    cfg.midtick_light     = true;
    cfg.stage_timing      = true;
    cfg.max_scene_nodes   = 4096u;
    cfg.max_scene_buckets = 128u;
    cfg.max_spawn_events  = 65536u;

    Rv2PipelineController ctrl;
    RV2_CHECK(ctrl.initialize(cfg, true));
    RV2_CHECK(ctrl.is_worker_running());

    const DWORD main_tid = ::GetCurrentThreadId();
    RV2_CHECK(ctrl.stats().worker_thread_id != 0u && ctrl.stats().worker_thread_id != main_tid);

    StressCollector collector;
    ctrl.set_event_retire_callback(&StressCollector::on_retire, &collector);

    constexpr uint32_t kIterations = 100000u;
    std::atomic<bool> producer_done{false};
    std::atomic<bool> tear_detected{false};

    // Concurrent main-submitter consumer running at randomized jittered cadence
    std::thread submit_consumer([&]() {
        uint64_t last_seen_snap = 0u;
        uint32_t rng            = 0x9E3779B9u;
        while (!producer_done.load(std::memory_order_acquire)) {
            if (ctrl.submit_prepared_frame(nullptr, nullptr, false, 1.0f, 0.001f, false)) {
                const Rv2PreparedFrame* pf = ctrl.current_submitted_frame();
                if (pf && pf->gen.snapshot_seq > 0u) {
                    const uint64_t seq = pf->gen.snapshot_seq;
                    if (seq < last_seen_snap) {
                        tear_detected.store(true, std::memory_order_release);
                    }
                    last_seen_snap = seq;

                    // Verify 100% tear-free payload consistency against deterministic `seq` signature
                    const uint32_t expected_vis = 4u + static_cast<uint32_t>(seq % 5u) * 2u;
                    if (pf->camera_cb.frame_seq != static_cast<uint32_t>(seq) ||
                        pf->packed_instances.size() != expected_vis) {
                        tear_detected.store(true, std::memory_order_release);
                    } else {
                        const float sig = static_cast<float>(seq & 0xFFFFu) * 0.0001f;
                        for (const auto& inst : pf->packed_instances) {
                            if (std::fabs(inst.obj_vars.x - sig) > 1e-6f ||
                                inst.empire_id != static_cast<uint32_t>((seq + inst.bucket_id) % 6u)) {
                                tear_detected.store(true, std::memory_order_release);
                                break;
                            }
                        }
                    }
                }
            }
            rng ^= rng << 13;
            rng ^= rng >> 17;
            rng ^= rng << 5;
            if ((rng & 0x1Fu) == 0u) {
                ::SwitchToThread();
            }
        }
    });

    // Producer (`TR_0_MAIN`) running 100,000 randomized-speed publishes + mandatory events
    uint32_t next_spawn_serial     = 1u;
    uint64_t total_lc_expected     = 0u;
    uint64_t total_spawns_expected = 0u;
    std::vector<uint32_t> truth_live_ships;
    truth_live_ships.reserve(kIterations + 32u);

    uint32_t prng = 0xA5A5F00Du;
    for (uint32_t iter = 1u; iter <= kIterations; ++iter) {
        // Mandatory lifecycle: create 2 ships, destroy 1 older ship
        const uint32_t h_a = iter * 2u;
        const uint32_t h_b = iter * 2u + 1u;
        ctrl.push_ship_create(h_a, iter % 6u, 0u);
        ctrl.push_ship_create(h_b, (iter + 1u) % 6u, 1u);
        truth_live_ships.push_back(h_a);
        truth_live_ships.push_back(h_b);
        total_lc_expected += 2u;

        if (iter > 17u) {
            const uint32_t h_kill = (iter - 17u) * 2u;
            ctrl.push_ship_destroy(h_kill);
            const auto kit = std::lower_bound(truth_live_ships.begin(), truth_live_ships.end(), h_kill);
            RV2_CHECK(kit != truth_live_ships.end() && *kit == h_kill);
            truth_live_ships.erase(kit);
            ++total_lc_expected;
        }

        // Mandatory particle spawns (1..3 per tick; plus a huge 20,000 burst at iter==50,000 to stress ring)
        const uint32_t sp_cnt = (iter == 50000u) ? 20000u : (1u + (iter % 3u));
        std::vector<Rv2ParticleSpawnEvent> batch(sp_cnt);
        for (uint32_t s = 0u; s < sp_cnt; ++s) {
            batch[s].pos_size       = { 0.1f, 0.2f, 0.5f, 0.05f };
            batch[s].lifetime_s     = 2.0f;
            batch[s].blend_group_id = s & 1u;
            batch[s].burst_count    = 1u;
            batch[s].seed_and_flags = next_spawn_serial++;
        }
        ctrl.push_particle_spawns(batch.data(), batch.size());
        total_spawns_expected += sp_cnt;

        // Publish tear-checked snapshot (roots + child turrets)
        Rv2SceneSnapshot& snap = ctrl.begin_snapshot_write();
        snap.viewed_system_id  = 125;
        snap.zoom_step         = 6;
        snap.clock.date_ticks  = static_cast<int32_t>(iter / 10u);
        snap.clock.subtick     = static_cast<int32_t>(iter % 10u);
        snap.clock.interp_alpha = 1.0f;
        snap.clock.dt_real     = 0.016f;
        snap.camera            = make_identity_camera();
        snap.camera.frame_seq  = iter;

        const uint32_t pairs = 2u + (iter % 5u);
        snap.root_node_count = pairs;
        snap.nodes.resize(pairs * 2u);
        const float sig = static_cast<float>(iter & 0xFFFFu) * 0.0001f;

        for (uint32_t r = 0u; r < pairs; ++r) {
            Rv2GpuPoseInput& root = snap.nodes[r];
            root.prev_pos_radius  = { -0.2f, 0.0f, 0.5f, 0.1f };
            root.curr_pos_scale   = {  0.2f, 0.0f, 0.5f, 1.0f };
            root.prev_quat        = {  0.0f, 0.0f, 0.0f, 1.0f };
            root.curr_quat        = {  0.0f, 0.0f, 0.0f, 1.0f };
            root.obj_vars         = {  sig,  1.0f, 0.0f, 0.0f };
            root.parent_index     = kRv2InvalidParent;
            root.bucket_id        = r & 1u;
            root.empire_id        = (iter + root.bucket_id) % 6u;
            root.flags            = kRv2NodeFlagRoot | kRv2NodeFlagVisible;

            Rv2GpuPoseInput& tur = snap.nodes[pairs + r];
            tur                  = root;
            tur.parent_index     = r;
            tur.bucket_id        = 2u + (r & 1u);
            tur.empire_id        = (iter + tur.bucket_id) % 6u;
            tur.flags            = kRv2NodeFlagTurret | kRv2NodeFlagVisible;
        }
        (void)ctrl.publish_snapshot();

        // Randomized speed bursts (64 back-to-back zero-yield publishes mixed with jittered yields)
        prng ^= prng << 13;
        prng ^= prng >> 17;
        prng ^= prng << 5;
        if ((iter & 63u) == 0u && (prng & 3u) == 0u) {
            ::SwitchToThread();
        }
    }

    // Drain all remaining worker & submission events cleanly
    RV2_CHECK(ctrl.drain_worker_bounded(2000u));
    producer_done.store(true, std::memory_order_release);
    submit_consumer.join();

    // Final retire flush on main thread
    for (int flush_try = 0; flush_try < 8; ++flush_try) {
        RV2_CHECK(ctrl.drain_worker_bounded(1000u));
        (void)ctrl.submit_prepared_frame(nullptr, nullptr, false, 1.0f, 0.001f, false);
        if (ctrl.pending_mandatory_events_approx() == 0u &&
            collector.spawns_received == total_spawns_expected &&
            collector.lifecycle_received == total_lc_expected) {
            break;
        }
        ::Sleep(1);
    }

    // Explicitly verify full-ring backpressure / FIFO spill zero-drop guarantee as well
    {
        Rv2Config bp_cfg = cfg;
        Rv2PipelineController bp_ctrl;
        RV2_CHECK(bp_ctrl.initialize(bp_cfg, false)); // Worker NOT started yet -> forces SPSC ring fill + FIFO spill!
        constexpr size_t kOverflowBurst = kRv2SpawnRingCapacity + 8192u;
        std::vector<Rv2ParticleSpawnEvent> burst(kOverflowBurst);
        for (size_t i = 0u; i < kOverflowBurst; ++i) {
            burst[i].seed_and_flags = static_cast<uint32_t>(i + 1u);
            burst[i].burst_count    = 1u;
        }
        bp_ctrl.push_particle_spawns(burst.data(), burst.size());
        RV2_CHECK(bp_ctrl.stats().backpressure_hits > 0u);
        RV2_CHECK(bp_ctrl.stats().backpressure_spill_degrades > 0u);
        RV2_CHECK(bp_ctrl.stats().ring_overflow_drops == 0u);

        StressCollector bp_col;
        bp_ctrl.set_event_retire_callback(&StressCollector::on_retire, &bp_col);
        RV2_CHECK(bp_ctrl.start_worker());
        RV2_CHECK(bp_ctrl.drain_worker_bounded(2000u));
        (void)bp_ctrl.submit_prepared_frame(nullptr, nullptr, false, 1.0f, 0.0f, false);
        RV2_CHECK(!bp_col.order_error);
        RV2_CHECK(bp_col.spawns_received == kOverflowBurst);
        RV2_CHECK(bp_ctrl.stats().ring_overflow_drops == 0u);
        bp_ctrl.shutdown(false, 2000u);
    }

    const Rv2PipelineStats st = ctrl.stats();
    const std::vector<uint32_t> worker_ships = ctrl.snapshot_worker_live_ships();

    std::printf(
        "[STRESS_100K] published=%llu consumed=%llu superseded=%llu lc=%llu/%llu spawns=%llu/%llu "
        "live_ships=%zu ring_drops=%llu tear=%d order_err=%d\n",
        static_cast<unsigned long long>(st.snapshots_published),
        static_cast<unsigned long long>(st.snapshots_consumed),
        static_cast<unsigned long long>(st.snapshots_superseded),
        static_cast<unsigned long long>(collector.lifecycle_received),
        static_cast<unsigned long long>(total_lc_expected),
        static_cast<unsigned long long>(collector.spawns_received),
        static_cast<unsigned long long>(total_spawns_expected),
        worker_ships.size(),
        static_cast<unsigned long long>(st.ring_overflow_drops),
        tear_detected.load() ? 1 : 0,
        collector.order_error ? 1 : 0);

    RV2_CHECK(!tear_detected.load());
    RV2_CHECK(!collector.order_error);
    RV2_CHECK(st.snapshots_published == kIterations);
    RV2_CHECK(st.snapshots_superseded > 0u); // Proves intermediate pose snapshots WERE overwritten!
    RV2_CHECK(st.ring_overflow_drops == 0u);
    RV2_CHECK(collector.lifecycle_received == total_lc_expected);
    RV2_CHECK(collector.spawns_received == total_spawns_expected);
    RV2_CHECK(worker_ships == truth_live_ships);
    RV2_CHECK(collector.retired_live_ships == truth_live_ships);

    ctrl.shutdown(false, 2000u);
    RV2_CHECK(!ctrl.is_worker_running());
}

// ============================================================================
// 2. Synthetic QPC Overlap Timeline Benchmark (`TR_0_MAIN || TR_RENDER >= 80%`)
// ============================================================================

double test_synthetic_qpc_overlap_timeline(
    com::Rv2ID3D11Device*        dev,
    com::Rv2ID3D11DeviceContext* imm_ctx) {
    Rv2Config cfg{};
    cfg.enable            = true;
    cfg.pipeline          = true;
    cfg.midtick_light     = true;
    cfg.stage_timing      = true;
    cfg.deferred_ctx      = true;
    cfg.max_scene_nodes   = 32768u;
    cfg.max_scene_buckets = 256u;
    cfg.max_spawn_events  = 8192u;

    Rv2PipelineController ctrl;
    RV2_CHECK(ctrl.slice_trace() == nullptr);
    RV2_CHECK(ctrl.initialize(cfg, true, true));

    // Optional real GPU resources for 128-bucket `DrawIndexedInstancedIndirect` recording on TR_RENDER
    com::Rv2ComPtr<TestID3D11Texture2D>           rt_tex;
    com::Rv2ComPtr<com::Rv2ID3D11RenderTargetView> rtv;
    com::Rv2ComPtr<com::Rv2ID3D11VertexShader>    vs;
    com::Rv2ComPtr<com::Rv2ID3D11PixelShader>     ps;
    com::Rv2ComPtr<com::Rv2ID3D11InputLayout>     il;
    com::Rv2ComPtr<com::Rv2ID3D11Buffer>          vb;
    com::Rv2ComPtr<com::Rv2ID3D11Buffer>          ib;

    constexpr uint32_t kNumBuckets = 128u;
    if (dev) {
        RV2_CHECK(ctrl.attach_device(dev, false));

        TestTexture2DDesc rt_desc{};
        rt_desc.Width     = 64u;
        rt_desc.Height    = 64u;
        rt_desc.Format    = com::d3d::kFmtR8G8B8A8Unorm;
        rt_desc.Usage     = com::d3d::kUsageDefault;
        rt_desc.BindFlags = com::d3d::kBindRenderTarget;
        RV2_CHECK(SUCCEEDED(test_create_texture2d(dev, rt_desc, rt_tex.put())));
        RV2_CHECK(SUCCEEDED(test_create_rtv(dev, rt_tex.get(), rtv.put())));

        RV2_CHECK(SUCCEEDED(com::create_vertex_shader(
            dev, com::Rv2DxbcBlobView{ kTestBucketVsDxbc, sizeof(kTestBucketVsDxbc) }, vs)));
        RV2_CHECK(SUCCEEDED(com::create_pixel_shader(
            dev, com::Rv2DxbcBlobView{ kTestBucketPsDxbc, sizeof(kTestBucketPsDxbc) }, ps)));
        const com::Rv2InputElementDesc il_elem{
            "POSITION", 0u, com::d3d::kFmtR32G32B32Float, 0u, 0u, com::d3d::kInputPerVertexData, 0u
        };
        RV2_CHECK(SUCCEEDED(dev->lpVtbl->CreateInputLayout(
            dev, &il_elem, 1u, kTestBucketVsDxbc, sizeof(kTestBucketVsDxbc), il.put())));

        const float tri_verts[9]   = { -0.02f, -0.02f, 0.0f, 0.0f, 0.02f, 0.0f, 0.02f, -0.02f, 0.0f };
        const uint32_t tri_idx[3]  = { 0u, 1u, 2u };
        com::Rv2BufferDesc bd{};
        bd.ByteWidth = sizeof(tri_verts);
        bd.Usage     = com::d3d::kUsageImmutable;
        bd.BindFlags = com::d3d::kBindVertexBuffer;
        com::Rv2SubresourceData sd{ tri_verts, 0u, 0u };
        RV2_CHECK(SUCCEEDED(dev->lpVtbl->CreateBuffer(dev, &bd, &sd, vb.put())));
        bd.ByteWidth = sizeof(tri_idx);
        bd.BindFlags = com::d3d::kBindIndexBuffer;
        sd.pSysMem   = tri_idx;
        RV2_CHECK(SUCCEEDED(dev->lpVtbl->CreateBuffer(dev, &bd, &sd, ib.put())));

        std::vector<Rv2BucketDrawBinding> bindings(kNumBuckets);
        for (uint32_t b = 0u; b < kNumBuckets; ++b) {
            bindings[b].bucket_id    = b;
            bindings[b].vs           = vs.get();
            bindings[b].ps           = ps.get();
            bindings[b].input_layout = il.get();
            bindings[b].vb0          = vb.get();
            bindings[b].vb0_stride   = 12u;
            bindings[b].ib           = ib.get();
            bindings[b].ib_format    = com::d3d::kFmtR32Uint;
            bindings[b].topology     = com::d3d::kTopoTriangleList;
        }
        Rv2PassTargetBinding target{};
        target.rtv          = rtv.get();
        target.viewport     = { 0.0f, 0.0f, 64.0f, 64.0f, 0.0f, 1.0f };
        target.bind_targets = true;
        target.bind_vp      = true;
        ctrl.set_bucket_draw_bindings(bindings.data(), bindings.size(), &target);
    }

    // Zero synthetic sleep: 100% genuine 16,384-node hierarchical pose pack + frustum cull +
    // bucket compaction + 2 MiB dynamic upload + 128-bucket D3D11 CommandList recording on TR_RENDER!
    ctrl.set_synthetic_worker_prep_us(0u);

    const int64_t freq         = rv2_qpc_freq();
    const int64_t sim_slice_dt = (freq * 8000LL) / 1000000LL; // 8.0 ms simulation sub-tick slice

    // Pre-build reusable template arrays so publish_snapshot on TR_0_MAIN is < 0.2 ms (as in live game)
    constexpr uint32_t kRoots   = 8192u;
    constexpr uint32_t kTurrets = 8192u;
    std::vector<Rv2GpuBucketDesc> template_buckets(kNumBuckets);
    for (uint32_t b = 0u; b < kNumBuckets; ++b) {
        template_buckets[b].bucket_id   = b;
        template_buckets[b].index_count = 3u;
        template_buckets[b].sort_key    = b;
    }
    std::vector<Rv2GpuPoseInput> template_nodes(kRoots + kTurrets);
    for (uint32_t i = 0u; i < kRoots; ++i) {
        auto& n           = template_nodes[i];
        n.prev_pos_radius = { -0.5f, 0.0f, 0.5f, 0.1f };
        n.curr_pos_scale  = {  0.5f, 0.0f, 0.5f, 1.0f };
        n.prev_quat       = {  0.0f, 0.0f, 0.0f, 1.0f };
        n.curr_quat       = {  0.0f, 0.3826834f, 0.0f, 0.9238795f }; // 45 deg slerp
        n.primary_color   = {  0.8f, 0.3f, 0.2f, 1.0f };
        n.parent_index    = kRv2InvalidParent;
        n.bucket_id       = i & 63u;
        n.empire_id       = i % 6u;
        n.flags           = kRv2NodeFlagRoot | kRv2NodeFlagVisible;

        auto& t        = template_nodes[kRoots + i];
        t              = n;
        t.parent_index = i;
        t.bucket_id    = 64u + (i & 63u);
        t.flags        = kRv2NodeFlagTurret | kRv2NodeFlagVisible;
    }

    auto publish_synthetic_tick = [&](uint32_t tick_idx) {
        Rv2SceneSnapshot& snap  = ctrl.begin_snapshot_write();
        snap.viewed_system_id   = 125;
        snap.zoom_step          = 6;
        snap.clock.date_ticks   = static_cast<int32_t>(tick_idx / 10u);
        snap.clock.subtick      = static_cast<int32_t>(tick_idx % 10u);
        snap.clock.interp_alpha = 0.5f;
        snap.clock.dt_real      = 0.016f;
        snap.camera             = make_identity_camera();
        snap.camera.frame_seq   = tick_idx;
        snap.root_node_count    = kRoots;
        snap.buckets            = template_buckets;
        snap.nodes              = template_nodes;
        (void)ctrl.publish_snapshot();
    };

    // Warmup tick 0 so thread & D3D11 CommandList allocator are hot, then reset telemetry
    publish_synthetic_tick(1u);
    RV2_CHECK(ctrl.drain_worker_bounded(1000u));
    (void)ctrl.submit_prepared_frame(imm_ctx, nullptr, false, 1.0f, 0.016f, false);
    ctrl.reset_telemetry();

    constexpr uint32_t kMeasuredTicks = 32u;
    for (uint32_t t = 2u; t < 2u + kMeasuredTicks; ++t) {
        // 1. Publish Snapshot N (immediately wakes persistent `TR_RENDER` on offload core/CCD1)
        publish_synthetic_tick(t);

        // 2. Concurrently advance Simulation Tick N+1 on `TR_0_MAIN` while `TR_RENDER` packs & records!
        const int64_t s0 = rv2_qpc_now();
        ctrl.begin_sim_slice(s0);
        const int64_t target_end = s0 + sim_slice_dt;
        volatile uint64_t acc    = t;
        while (rv2_qpc_now() < target_end) {
            acc = acc * 6364136223846793005ULL + 1442695040888963407ULL;
        }
        ctrl.end_sim_slice(rv2_qpc_now());

        // 3. Lightweight main-thread submission (`ExecuteCommandList` < 0.05 ms)
        RV2_CHECK(ctrl.drain_worker_bounded(1000u));
        Rv2FrameTelemetry rec{};
        RV2_CHECK(ctrl.submit_prepared_frame(imm_ctx, nullptr, false, 1.0f, 0.016f, false, &rec));
        RV2_CHECK(rec.worker_end_qpc > rec.worker_begin_qpc);
        RV2_CHECK(rec.sim_end_qpc > rec.sim_begin_qpc);
    }

    const Rv2OverlapSummary ov = ctrl.compute_timeline_overlap_summary();

    // Verify `frames.csv` export in `%TEMP%` and immediately clean up
    char tmp_dir[MAX_PATH]{};
    const DWORD td_len = ::GetTempPathA(MAX_PATH, tmp_dir);
    RV2_CHECK(td_len > 0u && td_len < MAX_PATH);
    const std::string csv_path =
        std::string(tmp_dir) + "mts_v2_pipeline_frames_" + std::to_string(::GetCurrentProcessId()) + ".csv";
    RV2_CHECK(ctrl.telemetry_ring().write_frames_csv(csv_path.c_str(), "test_rv2_pipeline"));
    ::DeleteFileA(csv_path.c_str());

    const auto* trace = ctrl.slice_trace();
    RV2_CHECK(trace != nullptr);
    if (trace) {
        RV2_CHECK(trace->worker.count.load() >= kMeasuredTicks);
        RV2_CHECK(trace->main.count.load() == kMeasuredTicks);
        RV2_CHECK(trace->main.spans[0].tid == ::GetCurrentThreadId());
        RV2_CHECK(trace->main.spans[0].tid != trace->worker.spans[0].tid);
        RV2_CHECK(trace->main.spans[0].kind == Rv2SliceKind::AdvanceTick);
        RV2_CHECK(trace->worker.spans[0].kind == Rv2SliceKind::Render);
        ctrl.begin_sim_slice(1, Rv2SliceKind::Subsystems);
        ctrl.end_sim_slice(2);
        RV2_CHECK(trace->main.spans[kMeasuredTicks].kind == Rv2SliceKind::Subsystems);
        RV2_CHECK(trace->write_csv(csv_path.c_str()));
        RV2_CHECK(!trace->write_csv(csv_path.c_str()));
        ::DeleteFileA(csv_path.c_str());
    }
    // Preserve the production and overflow-test layouts, including cursor offsets.
    using Normal = Rv2SliceTrace<>;
    using Tiny   = Rv2SliceTrace<1>;
    static_assert(alignof(Normal::Lane) == 64 && sizeof(Normal::Span) == 24);
    static_assert(offsetof(Normal::Lane, count) == 16384 * 24);
    static_assert(sizeof(Normal::Lane) == 16384 * 24 + 64);
    static_assert(offsetof(Normal, worker) == sizeof(Normal::Lane));
    static_assert(alignof(Tiny::Lane) == 64 && sizeof(Tiny::Lane) == 64);
    static_assert(offsetof(Tiny::Lane, count) == 24 && offsetof(Tiny, worker) == 64);
    Rv2SliceTrace<1> tiny{};
    tiny.main.append(Rv2SliceKind::AdvanceTick, 3, 2);
    RV2_CHECK(tiny.main.count.load() == 0);
    tiny.main.append(Rv2SliceKind::AdvanceTick, 4, 6);
    tiny.main.append(Rv2SliceKind::AdvanceTick, 7, 8);
    RV2_CHECK(tiny.main.count.load() == 2 && tiny.main.spans[0].begin == 4);
    RV2_CHECK(!tiny.write_csv(csv_path.c_str()));
    ::DeleteFileA(csv_path.c_str());

    int64_t total_submit_qpc = 0;
    for (size_t i = 0u; i < ctrl.telemetry_ring().retained_count(); ++i) {
        total_submit_qpc += ctrl.telemetry_ring().at_chronological(i).opaque_submit_qpc;
    }

    std::printf(
        "[OVERLAP_QPC] frames=%llu worker_ms=%.2f (%.3f/f) submit_ms=%.2f (%.3f/f) sim_ms=%.2f overlap_ms=%.2f "
        "per_frame_pct=%.2f%% merged_timeline_pct=%.2f%%\n",
        static_cast<unsigned long long>(ov.frame_count),
        rv2_qpc_to_ms(ov.total_worker_qpc, freq),
        rv2_qpc_to_ms(ov.total_worker_qpc, freq) / static_cast<double>(ov.frame_count),
        rv2_qpc_to_ms(total_submit_qpc, freq),
        rv2_qpc_to_ms(total_submit_qpc, freq) / static_cast<double>(ov.frame_count),
        rv2_qpc_to_ms(ov.total_sim_qpc, freq),
        rv2_qpc_to_ms(ov.per_frame_overlap_qpc, freq),
        ov.per_frame_overlap_pct,
        ov.merged_timeline_overlap_pct);

    RV2_CHECK(ov.frame_count == kMeasuredTicks);
    RV2_CHECK(ov.per_frame_overlap_pct >= 80.0);
    RV2_CHECK(ov.merged_timeline_overlap_pct >= 80.0);

    ctrl.shutdown(false, 2000u);
    return ov.merged_timeline_overlap_pct;
}

// ============================================================================
// 3. Pure-COM D3D11 DeferredContext CommandList & Fallback Packet Replay Test
// ============================================================================

void verify_gpu_pipeline_render_pass(
    com::Rv2ID3D11Device*        dev,
    com::Rv2ID3D11DeviceContext* imm_ctx,
    bool                         is_warp,
    bool                         force_fallback_packets) {
    constexpr uint32_t kRtW = 64u;
    constexpr uint32_t kRtH = 64u;

    TestTexture2DDesc rt_desc{};
    rt_desc.Width     = kRtW;
    rt_desc.Height    = kRtH;
    rt_desc.Format    = com::d3d::kFmtR8G8B8A8Unorm;
    rt_desc.Usage     = com::d3d::kUsageDefault;
    rt_desc.BindFlags = com::d3d::kBindRenderTarget;

    com::Rv2ComPtr<TestID3D11Texture2D> rt_tex;
    com::Rv2ComPtr<com::Rv2ID3D11RenderTargetView> rtv;
    RV2_CHECK(SUCCEEDED(test_create_texture2d(dev, rt_desc, rt_tex.put())));
    RV2_CHECK(SUCCEEDED(test_create_rtv(dev, rt_tex.get(), rtv.put())));

    const float clear_black[4] = { 0.0f, 0.0f, 0.0f, 0.0f };
    test_clear_rtv(imm_ctx, rtv.get(), clear_black);

    // Create embedded DXBC VertexShader, PixelShader & InputLayout
    com::Rv2ComPtr<com::Rv2ID3D11VertexShader> vs;
    com::Rv2ComPtr<com::Rv2ID3D11PixelShader>  ps;
    RV2_CHECK(SUCCEEDED(com::create_vertex_shader(
        dev, com::Rv2DxbcBlobView{ kTestBucketVsDxbc, sizeof(kTestBucketVsDxbc) }, vs)));
    RV2_CHECK(SUCCEEDED(com::create_pixel_shader(
        dev, com::Rv2DxbcBlobView{ kTestBucketPsDxbc, sizeof(kTestBucketPsDxbc) }, ps)));

    const com::Rv2InputElementDesc il_elem{
        "POSITION", 0u, com::d3d::kFmtR32G32B32Float, 0u, 0u, com::d3d::kInputPerVertexData, 0u
    };
    com::Rv2ComPtr<com::Rv2ID3D11InputLayout> input_layout;
    RV2_CHECK(SUCCEEDED(dev->lpVtbl->CreateInputLayout(
        dev, &il_elem, 1u, kTestBucketVsDxbc, sizeof(kTestBucketVsDxbc), input_layout.put())));

    // Create unit quad VB (4 vertices covering [-0.15, +0.15]^2) & IB (2 triangles = 6 indices)
    const float quad_verts[12] = {
        -0.15f, -0.15f, 0.0f,
        -0.15f,  0.15f, 0.0f,
         0.15f,  0.15f, 0.0f,
         0.15f, -0.15f, 0.0f,
    };
    const uint32_t quad_indices[6] = { 0u, 1u, 2u, 0u, 2u, 3u };

    com::Rv2BufferDesc vb_desc{};
    vb_desc.ByteWidth = sizeof(quad_verts);
    vb_desc.Usage     = com::d3d::kUsageImmutable;
    vb_desc.BindFlags = com::d3d::kBindVertexBuffer;
    com::Rv2SubresourceData vb_init{ quad_verts, 0u, 0u };
    com::Rv2ComPtr<com::Rv2ID3D11Buffer> vb;
    RV2_CHECK(SUCCEEDED(dev->lpVtbl->CreateBuffer(dev, &vb_desc, &vb_init, vb.put())));

    com::Rv2BufferDesc ib_desc{};
    ib_desc.ByteWidth = sizeof(quad_indices);
    ib_desc.Usage     = com::d3d::kUsageImmutable;
    ib_desc.BindFlags = com::d3d::kBindIndexBuffer;
    com::Rv2SubresourceData ib_init{ quad_indices, 0u, 0u };
    com::Rv2ComPtr<com::Rv2ID3D11Buffer> ib;
    RV2_CHECK(SUCCEEDED(dev->lpVtbl->CreateBuffer(dev, &ib_desc, &ib_init, ib.put())));

    // Disable backface culling so orientation tests never accidentally cull
    com::Rv2RasterizerDesc rs_desc{};
    rs_desc.FillMode = 3u; // SOLID
    rs_desc.CullMode = 1u; // NONE
    com::Rv2ComPtr<com::Rv2ID3D11RasterizerState> rs;
    RV2_CHECK(SUCCEEDED(dev->lpVtbl->CreateRasterizerState(dev, &rs_desc, rs.put())));

    // Sentinel constant buffer bound on ImmediateContext before submit to prove Rv2SavedContextState restore
    com::Rv2BufferDesc sent_desc{};
    sent_desc.ByteWidth = 16u;
    sent_desc.Usage     = com::d3d::kUsageDefault;
    sent_desc.BindFlags = com::d3d::kBindConstantBuffer;
    com::Rv2ComPtr<com::Rv2ID3D11Buffer> sentinel_cb;
    RV2_CHECK(SUCCEEDED(dev->lpVtbl->CreateBuffer(dev, &sent_desc, nullptr, sentinel_cb.put())));

    Rv2Config cfg{};
    cfg.enable            = true;
    cfg.pipeline          = true;
    cfg.deferred_ctx      = true;
    cfg.stage_timing      = true;
    cfg.max_scene_nodes   = 1024u;
    cfg.max_scene_buckets = 64u;
    cfg.max_spawn_events  = 1024u;

    Rv2PipelineController ctrl;
    RV2_CHECK(ctrl.initialize(cfg, true));
    RV2_CHECK(ctrl.attach_device(dev, force_fallback_packets));

    if (!is_warp && !force_fallback_packets) {
        // RTX 4080 Hardware contract from CUTOVER_OFFSETS.md §4:
        RV2_CHECK(ctrl.threading_caps().DriverConcurrentCreates == 1);
        RV2_CHECK(ctrl.threading_caps().DriverCommandLists == 1);
        RV2_CHECK(ctrl.stats().active_record_mode == Rv2RecordMode::DeferredCommandList);
    }
    if (force_fallback_packets || ctrl.threading_caps().DriverCommandLists == 0) {
        RV2_CHECK(ctrl.stats().active_record_mode == Rv2RecordMode::PrepackagedPacketStream);
        RV2_CHECK(ctrl.stats().deferred_ctx_degradations >= 1u);
    }

    // Register 2 cross-empire material buckets sharing quad geometry
    Rv2BucketDrawBinding b0{};
    b0.bucket_id    = 10u;
    b0.vs           = vs.get();
    b0.ps           = ps.get();
    b0.input_layout = input_layout.get();
    b0.vb0          = vb.get();
    b0.vb0_stride   = 12u;
    b0.ib           = ib.get();
    b0.ib_format    = com::d3d::kFmtR32Uint;
    b0.topology     = com::d3d::kTopoTriangleList;
    b0.rs_state     = rs.get();

    Rv2BucketDrawBinding b1 = b0;
    b1.bucket_id            = 20u;
    const Rv2BucketDrawBinding bindings[2] = { b0, b1 };

    Rv2PassTargetBinding target{};
    target.rtv          = rtv.get();
    target.dsv          = nullptr;
    target.viewport     = { 0.0f, 0.0f, static_cast<float>(kRtW), static_cast<float>(kRtH), 0.0f, 1.0f };
    target.bind_targets = true;
    target.bind_vp      = true;
    ctrl.set_bucket_draw_bindings(bindings, 2u, &target);

    // Build snapshot with `alpha = 0.5f`:
    //   - Root 0 (Bucket 10, Empire 1 RED):   lerp(-0.5, -0.5, 0.5) = -0.5  -> pixel x=16, y=32
    //   - Root 1 (Bucket 10, Empire 2 GREEN): lerp(-0.5, +0.5, 0.5) =  0.0  -> pixel x=32, y=32 (interpolated!)
    //   - Root 2 (Bucket 10, Culled YELLOW):  x = +4.0 (outside frustum [-1.5, +1.5] -> GPU/worker culled!)
    //   - Child Turret 3 (parent=Root 1, Bucket 20, Empire 3 BLUE): local +0.5 -> world x = 0.0 + 0.5 = +0.5 -> pixel x=48, y=32!
    Rv2SceneSnapshot& snap  = ctrl.begin_snapshot_write();
    snap.viewed_system_id   = 125;
    snap.zoom_step          = 6;
    snap.clock.interp_alpha = 0.5f;
    snap.clock.dt_real      = 0.008f;
    snap.camera             = make_identity_camera();
    snap.root_node_count    = 3u;

    Rv2GpuBucketDesc bd0{};
    bd0.bucket_id   = 10u;
    bd0.index_count = 6u;
    bd0.sort_key    = 1u;
    Rv2GpuBucketDesc bd1{};
    bd1.bucket_id   = 20u;
    bd1.index_count = 6u;
    bd1.sort_key    = 2u;
    snap.buckets    = { bd0, bd1 };

    snap.nodes.resize(4u);
    // Root 0: Red @ x = -0.5
    snap.nodes[0].prev_pos_radius = { -0.5f, 0.0f, 0.5f, 0.2f };
    snap.nodes[0].curr_pos_scale  = { -0.5f, 0.0f, 0.5f, 1.0f };
    snap.nodes[0].prev_quat       = {  0.0f, 0.0f, 0.0f, 1.0f };
    snap.nodes[0].curr_quat       = {  0.0f, 0.0f, 0.0f, 1.0f };
    snap.nodes[0].primary_color   = {  1.0f, 0.0f, 0.0f, 1.0f }; // RED (0xFF0000FF)
    snap.nodes[0].parent_index    = kRv2InvalidParent;
    snap.nodes[0].bucket_id       = 10u;
    snap.nodes[0].empire_id       = 1u;
    snap.nodes[0].flags           = kRv2NodeFlagRoot | kRv2NodeFlagVisible;

    // Root 1: Green interpolated from x=-0.5 to x=+0.5 at alpha=0.5 -> world x = 0.0
    snap.nodes[1]                 = snap.nodes[0];
    snap.nodes[1].prev_pos_radius = { -0.5f, 0.0f, 0.5f, 0.2f };
    snap.nodes[1].curr_pos_scale  = {  0.5f, 0.0f, 0.5f, 1.0f };
    snap.nodes[1].primary_color   = {  0.0f, 1.0f, 0.0f, 1.0f }; // GREEN (0xFF00FF00)
    snap.nodes[1].empire_id       = 2u;

    // Root 2: Frustum-culled ship at x = +4.0
    snap.nodes[2]                 = snap.nodes[0];
    snap.nodes[2].prev_pos_radius = {  4.0f, 0.0f, 0.5f, 0.2f };
    snap.nodes[2].curr_pos_scale  = {  4.0f, 0.0f, 0.5f, 1.0f };
    snap.nodes[2].primary_color   = {  1.0f, 1.0f, 0.0f, 1.0f };

    // Child Turret 3 attached to Root 1: local x = +0.5 -> composed world x = 0.0 + 0.5 = +0.5
    snap.nodes[3]                 = snap.nodes[0];
    snap.nodes[3].prev_pos_radius = {  0.5f, 0.0f, 0.0f, 0.2f };
    snap.nodes[3].curr_pos_scale  = {  0.5f, 0.0f, 0.0f, 1.0f };
    snap.nodes[3].primary_color   = {  0.0f, 0.0f, 1.0f, 1.0f }; // BLUE (0xFFFF0000)
    snap.nodes[3].parent_index    = 1u;
    snap.nodes[3].bucket_id       = 20u;
    snap.nodes[3].empire_id       = 3u;
    snap.nodes[3].flags           = kRv2NodeFlagTurret | kRv2NodeFlagVisible;

    (void)ctrl.publish_snapshot();
    RV2_CHECK(ctrl.drain_worker_bounded(2000u));

    // Pre-bind sentinel state on ImmediateContext + synthetic 688B Clausewitz SGfxContext
    com::Rv2ID3D11Buffer* raw_sent = sentinel_cb.get();
    imm_ctx->lpVtbl->VSSetConstantBuffers(imm_ctx, 0u, 1u, &raw_sent);
    imm_ctx->lpVtbl->IASetPrimitiveTopology(imm_ctx, com::d3d::kTopoTriangleStrip);

    alignas(16) uint8_t fake_sgfx_ctx[688];
    std::memset(fake_sgfx_ctx, 0xCC, sizeof(fake_sgfx_ctx));

    RV2_CHECK(ctrl.submit_prepared_frame(imm_ctx, fake_sgfx_ctx, true, 0.5f, 0.008f, false));

    // Verify ImmediateContext state restoration
    com::Rv2ComPtr<com::Rv2ID3D11Buffer> restored_cb0;
    imm_ctx->lpVtbl->VSGetConstantBuffers(imm_ctx, 0u, 1u, restored_cb0.put());
    uint32_t restored_topo = 0u;
    imm_ctx->lpVtbl->IAGetPrimitiveTopology(imm_ctx, &restored_topo);
    RV2_CHECK(restored_cb0.get() == sentinel_cb.get());
    RV2_CHECK(restored_topo == com::d3d::kTopoTriangleStrip);

    // Verify Clausewitz `SGfxContext` cache slots (+0x20, +0xa0, +0x120, +0x1a0, +0x220..0x240) invalidated
    uint64_t slot_20 = 1u, slot_220 = 1u;
    uint32_t slot_240 = 1u;
    std::memcpy(&slot_20,  fake_sgfx_ctx + 0x020u, sizeof(slot_20));
    std::memcpy(&slot_220, fake_sgfx_ctx + 0x220u, sizeof(slot_220));
    std::memcpy(&slot_240, fake_sgfx_ctx + 0x240u, sizeof(slot_240));
    RV2_CHECK(slot_20 == 0u && slot_220 == 0u && slot_240 == 0u);
    RV2_CHECK(fake_sgfx_ctx[0x004u] == 0xCCu); // Untouched non-cache header field preserved!

    // Readback & verify rasterized cross-empire + parent->turret pixels!
    const uint32_t px_left   = read_rt_pixel(dev, imm_ctx, rt_tex.get(), kRtW, kRtH, 16u, 32u);
    const uint32_t px_center = read_rt_pixel(dev, imm_ctx, rt_tex.get(), kRtW, kRtH, 32u, 32u);
    const uint32_t px_right  = read_rt_pixel(dev, imm_ctx, rt_tex.get(), kRtW, kRtH, 48u, 32u);
    const uint32_t px_corner = read_rt_pixel(dev, imm_ctx, rt_tex.get(), kRtW, kRtH, 2u,  2u);

    std::printf(
        "[GPU_%s_%s] left=0x%08X center=0x%08X right=0x%08X corner=0x%08X cl=%llu fb=%llu\n",
        is_warp ? "WARP" : "HW",
        force_fallback_packets ? "FALLBACK_PKT" : "DEFERRED_CL",
        px_left,
        px_center,
        px_right,
        px_corner,
        static_cast<unsigned long long>(ctrl.stats().deferred_cl_recorded),
        static_cast<unsigned long long>(ctrl.stats().fallback_packets_replayed));

    RV2_CHECK(px_left   == 0xFF0000FFu); // Empire 1 RED
    RV2_CHECK(px_center == 0xFF00FF00u); // Empire 2 GREEN @ interpolated alpha=0.5 center!
    RV2_CHECK(px_right  == 0xFFFF0000u); // Empire 3 BLUE child turret composed from Root 1!
    RV2_CHECK(px_corner == 0x00000000u); // Clear background / culled ship absent!

    if (ctrl.stats().active_record_mode == Rv2RecordMode::DeferredCommandList) {
        // Hold a real deferred-context callback across a bounded shutdown. Its binding
        // lock, command list, slots and device must all survive until the worker exits.
        struct Gate { std::atomic<bool> entered{false}, resume{false}; } gate;
        Rv2RenderBackendCallbacks hooks{};
        hooks.user_ctx = &gate;
        hooks.record_opaque_pass = [](void* p, com::Rv2ID3D11DeviceContext*,
                                      const Rv2PreparedFrame&, uint32_t*) noexcept -> HRESULT {
            auto& g = *static_cast<Gate*>(p);
            g.entered.store(true, std::memory_order_release);
            const auto limit = ::GetTickCount64() + 5000u;
            while (!g.resume.load(std::memory_order_acquire) && ::GetTickCount64() < limit) ::Sleep(1u);
            return S_OK;
        };
        ctrl.set_render_backend_callbacks(hooks);
        auto& next = ctrl.begin_snapshot_write();
        next.viewed_system_id = 125;
        next.buckets = { bd0, bd1 };
        (void)ctrl.publish_snapshot();
        const auto deadline = ::GetTickCount64() + 2000u;
        while (!gate.entered.load(std::memory_order_acquire) && ::GetTickCount64() < deadline) ::Sleep(1u);
        const bool entered = gate.entered.load(std::memory_order_acquire);
        const bool early = ctrl.shutdown(false, 1u);
        const bool held = ctrl.is_worker_running() && ctrl.gpu_camera_cb() != nullptr;
        gate.resume.store(true, std::memory_order_release);
        RV2_CHECK(ctrl.shutdown(false, 2000u));
        RV2_CHECK(entered && !early && held && !ctrl.is_worker_running() && !ctrl.gpu_camera_cb());
        std::puts("[BUSY_JOIN] owned during timeout, released after callback PASS");
    }

    // Cleanly unbind sentinel from ImmediateContext before scope exit
    com::Rv2ID3D11Buffer* null_cb = nullptr;
    imm_ctx->lpVtbl->VSSetConstantBuffers(imm_ctx, 0u, 1u, &null_cb);
    ctrl.shutdown(false, 2000u);
}

// ============================================================================
// 4. MidTickRender Lightweight Interpolation Scheduler & 4-Guard FSM Test
// ============================================================================

void test_busy_worker_resets() {
    Rv2Config cfg{};
    cfg.enable = cfg.pipeline = true;
    for (int path = 0; path < 3; ++path) {
        Rv2PipelineController ctrl;
        RV2_CHECK(ctrl.initialize(cfg, true));
        ctrl.set_synthetic_worker_prep_us(250000u);
        ctrl.push_ship_create(1234u);
        ctrl.request_async_drain();
        const auto deadline = ::GetTickCount64() + 2000u;
        while (!ctrl.stats().worker_live_ships && ::GetTickCount64() < deadline) ::Sleep(1u);
        RV2_CHECK(ctrl.stats().worker_live_ships == 1u && ctrl.stats().prepared_frames_built == 0u);
        // A diagnostic timeout alone must leave normal admission open.
        RV2_CHECK(!ctrl.drain_worker_bounded(1u) && ctrl.is_enabled());
        const auto scene = ctrl.current_scene_gen();
        const auto dev = ctrl.current_device_gen();
        if (path == 0) RV2_CHECK(ctrl.flush_scene_switch(402, 1u) == 0u);
        if (path == 1) RV2_CHECK(!ctrl.notify_device_reset(nullptr, false, 1u));
        if (path == 2) ctrl.set_enabled(false, 1u);
        RV2_CHECK(!ctrl.is_enabled() && ctrl.stats().reset_failed);
        RV2_CHECK(ctrl.fallback_latch().reason() == Rv2FallbackReason::WorkerDrainTimeout);
        RV2_CHECK(ctrl.current_scene_gen() == scene && ctrl.current_device_gen() == dev);
        RV2_CHECK(ctrl.stats().worker_live_ships == 1u);
        ctrl.set_enabled(true);
        ctrl.push_ship_create(4567u);
        RV2_CHECK(!ctrl.is_enabled() && ctrl.pending_mandatory_events_approx() == 0u);
        RV2_CHECK(ctrl.snapshot_worker_live_ships().empty());
        RV2_CHECK(ctrl.drain_worker_bounded(2000u));
        RV2_CHECK(ctrl.stats().prepared_frames_built == 1u);
        RV2_CHECK(!ctrl.submit_prepared_frame(nullptr, nullptr));
        RV2_CHECK(!ctrl.current_submitted_frame());
        RV2_CHECK(!ctrl.flush_scene_switch(125) && !ctrl.notify_device_reset());
        ctrl.set_synthetic_worker_prep_us(0u);
        RV2_CHECK(ctrl.initialize(cfg, true));
        RV2_CHECK(ctrl.is_enabled() && ctrl.stats().worker_live_ships == 0u);
        RV2_CHECK(ctrl.stats().lifecycle_invalidated == 1u);
        RV2_CHECK(!ctrl.submit_prepared_frame(nullptr, nullptr));
        ctrl.push_ship_create(9876u);
        RV2_CHECK(ctrl.drain_worker_bounded(2000u));
        RV2_CHECK(ctrl.snapshot_worker_live_ships() == std::vector<uint32_t>{9876u});
        RV2_CHECK(ctrl.submit_prepared_frame(nullptr, nullptr));
        RV2_CHECK(ctrl.stats().lifecycle_retired_submit == 1u);
        RV2_CHECK(ctrl.shutdown());
    }
    std::puts("[BUSY_RESET] scene, device, disable, re-enable and reinitialize PASS");
}

void test_event_reset_accounting() {
    Rv2Config cfg{};
    cfg.enable = cfg.pipeline = true;
    Rv2PipelineController ctrl;
    RV2_CHECK(ctrl.initialize(cfg, true));
    ctrl.push_ship_create(1u);
    RV2_CHECK(ctrl.drain_worker_bounded(2000u));
    RV2_CHECK(ctrl.submit_prepared_frame(nullptr, nullptr));
    for (uint32_t i = 2; i < 6; ++i) {
        ctrl.push_ship_create(i);
        ctrl.push_particle_spawn({});
        RV2_CHECK(ctrl.drain_worker_bounded(2000u));
    }
    // Four rescued events of each kind in a dirty slot, and one per ring not yet consumed.
    ctrl.push_ship_create(6u);
    ctrl.push_particle_spawn({});
    RV2_CHECK(ctrl.flush_scene_switch(402) == 2u);
    const auto s = ctrl.stats();
    RV2_CHECK(s.lifecycle_invalidated == 5u && s.spawns_invalidated == 5u);
    RV2_CHECK(s.lifecycle_retired_submit + s.lifecycle_invalidated == s.lifecycle_pushed);
    RV2_CHECK(s.spawns_retired_submit + s.spawns_invalidated == s.spawns_pushed);
    RV2_CHECK(!s.reset_failed && !s.ring_overflow_drops);
    RV2_CHECK(ctrl.flush_scene_switch(125) == 3u && ctrl.stats().lifecycle_invalidated == 5u);
    Rv2SceneSnapshot snap{};
    snap.opaque_pass = {11u, 101u};
    (void)ctrl.publish_bucket_metadata_for_overlap(snap, 1.f, false, false);
    RV2_CHECK(ctrl.drain_worker_bounded(2000u));
    Rv2PipelineController::AcquiredOpaqueCommandList old{}, next{};
    RV2_CHECK(ctrl.acquire_prepared_opaque_cl(false, false, &old));
    snap.opaque_pass = {12u, 102u};
    (void)ctrl.publish_bucket_metadata_for_overlap(snap, 1.f, false, false);
    RV2_CHECK(ctrl.drain_worker_bounded(2000u));
    RV2_CHECK(ctrl.acquire_prepared_opaque_cl(false, false, &next));
    RV2_CHECK(old.opaque_pass.matches(11u, 101u) && !old.opaque_pass.matches(12u, 102u));
    RV2_CHECK(next.opaque_pass.matches(12u, 102u) && !next.opaque_pass.matches(11u, 102u));
    RV2_CHECK(ctrl.flush_scene_switch(402) != 0u);
    RV2_CHECK(!ctrl.acquire_prepared_opaque_cl(false, false, &next));
    RV2_CHECK(!next.opaque_pass.matches(0u, 0u) && !next.opaque_pass.matches(12u, 102u));
    std::puts("[OPAQUE_VERSION] list-specific target, bindings and reset PASS");
    std::puts("[RESET_EVENTS] submitted, queued and superseded counted separately PASS");
}

void test_pose_clock() {
    Rv2PoseClock t;
    RV2_CHECK(t.duration_scale(.08) == 1.5);
    for (int i = 0; i < 30; ++i) {
        t.observe(24 * (1 + i / 10), i % 10, .08, .08);
        if (i >= 10) {
            RV2_CHECK(std::fabs(t.duration_scale(.08) - 1.125) < 1.e-6);
            RV2_CHECK(t.duration_scale(.001) == 2.5);
            RV2_CHECK(t.duration_scale(1.0) == .75);
        }
        t.presented(1.0f);
    }
    const auto published = t.duration_scale(.08);
    t.presented(.25f);
    t.observe(96, 0, .08, 0.);
    RV2_CHECK(t.duration_scale(.08) == published);
    t.observe(96, 0, .02, .10);
    RV2_CHECK(t.duration_scale(.08) > published && t.duration_scale(.08) <= 2.5);
    t.presented(1.0f);
    t.observe(96, 1, .08, .01);
    RV2_CHECK(t.duration_scale(.08) == .75);
    t.observe(120, 2, .08, .08);
    RV2_CHECK(t.duration_scale(.08) == 1.5);
    // One exceptional delay must not change the presentation rate on
    // all following steps. The physical lag still uses the full span.
    for (int i = 0; i <= 10; ++i) {
        const double dt = i == 4 ? .28 : .08;
        t.observe(24 * (1 + i / 10), i % 10, dt, i == 10 ? .10 : dt);
    }
    RV2_CHECK(std::fabs(t.duration_scale(.08) - 1.125) < 1.e-6);
    t.observe(96, 0, .08, NAN);
    RV2_CHECK(t.duration_scale(.08) == 1.5);

    // After a partial pose payment, a steady translating endpoint
    // and its displayed origin have different phase errors.
    Rv2PoseClock partial;
    for (int i = 0; i < 10; ++i) {
        partial.observe(24, i, .08, .08);
        partial.presented(1.f);
    }
    partial.observe(48, 0, .08, .06);
    // Raw lag 9.25, origin 10. Rate 1 + .25 * .25 / .4.
    const double speed = 1.0 + .25 * .25 / .4;
    RV2_CHECK(std::fabs(partial.duration_scale(.08) - (.375 + .75 * .75 / speed)) < 1.e-6);

    // Two equal frames per step. Only the second pays the accumulated
    // time. Startup confidence must evolve with payment, approach
    // steady motion, and reset on a discontinuity.
    Rv2PoseClock arriving;
    for (int i = 0; i < 340; ++i) {
        const int date = 24 * (i / 10 + 1);
        arriving.observe(date, i % 10, .04, 0.);
        arriving.observe(date, i % 10, .04, .08);
        arriving.presented(1.f);
        if (i == 10) RV2_CHECK(arriving.duration_scale(.08) < 1.125);
    }
    RV2_CHECK(std::fabs(arriving.duration_scale(.08) - 1.125) < 1.e-6);
    arriving.observe(24, 0, .04, 0.);
    RV2_CHECK(arriving.duration_scale(.08) == 1.5);
}

void test_marker_clock() {
    Rv2PoseClock clock, reference;
    bool adjusted = false;
    for (int i = 0; i != 120; ++i) {
        const int date = 24 * (1 + i / 10);
        const int step = i % 10;
        const double period = step == 1 ? .46 : step == 5 ? .28 : .14;
        for (int j = 0; j != 7; ++j) {
            const double paid = j == 1 ? period : 0.;
            clock.observe(date, step, period / 7., paid);
            reference.observe(date, step, period / 7., paid);
            RV2_CHECK(clock.marker_progress(0.f) == 0.f && clock.marker_progress(1.f) == 1.f);
            float last = 0.f;
            for (int k = 1; k <= 64; ++k) {
                const float u = static_cast<float>(k) / 64.f;
                const float m = clock.marker_progress(u);
                RV2_CHECK(last <= m && m <= 1.f && std::fabs(m - u) <= .220001f);
                RV2_CHECK(clock.marker_progress(u) == m);
                if (i < 10) RV2_CHECK(m == u);
                if (i > 10 && std::fabs(m - u) > .01f) adjusted = true;
                last = m;
            }
            RV2_CHECK(clock.duration_scale(.15) == reference.duration_scale(.15));
            const float shown = static_cast<float>(j) / 7.f;
            clock.presented(shown);
            reference.presented(shown);
        }
    }
    RV2_CHECK(adjusted);
    clock.observe(24, 0, .04, .04);
    RV2_CHECK(clock.marker_progress(.44f) == .44f);
    clock.observe(24, 1, NAN, 0.);
    RV2_CHECK(clock.marker_progress(.57f) == .57f);
    std::puts("[MARKER_CLOCK] read-only, bounded, endpoints and discontinuity PASS");
}

void test_particle_substeps() {
    {
        Rv2DtConservationTracker t;
        RV2_CHECK(!t.needs_particle_slot());
        double dt = .055;
        RV2_CHECK(t.defer_particles(false, false, dt, 160u, true));
        RV2_CHECK(t.filter_particle_mgr_dt(true, false, &dt));
        RV2_CHECK(!t.needs_particle_slot());
        RV2_CHECK(t.filter_particle_mgr_dt(true, false, &dt));
        RV2_CHECK(t.needs_particle_slot());
        RV2_CHECK(!t.defer_particles(true, false, dt, 160u, true));
        RV2_CHECK(!t.filter_particle_mgr_dt(false, false, &dt, true));
        RV2_CHECK(!t.needs_particle_slot());
        RV2_CHECK(std::fabs(dt + t.accum_particle_dt() - .165) < 1.e-10);
        t.reset_accumulators();
        dt = .120;
        RV2_CHECK(t.defer_particles(false, false, dt, 160u, true));
        RV2_CHECK(t.filter_particle_mgr_dt(true, false, &dt));
        float a = .32f, b = .32f;
        RV2_CHECK(t.filter_ship_mgr_dt(true, false, &a, &b));
        RV2_CHECK(!t.needs_particle_slot());
        t.reset_accumulators();
        RV2_CHECK(!t.needs_particle_slot());
    }
    constexpr double q = static_cast<double>(0.1f);
    // The native particle quantum is float. Keep the residual in double,
    // including near the two-step and three-step boundaries.
    for (const double input : {q * .5, q, q + 1e-9, 2*q, 2*q + 1e-9,
                               2.5*q, 3*q, 3*q + 1e-9, .41}) {
        Rv2DtConservationTracker tr;
        double submitted = input;
        RV2_CHECK(!tr.filter_particle_mgr_dt(false, false, &submitted, true));
        const double expected = input <= q || input > 3*q ? input : (input <= 2*q ? q : 2*q);
        RV2_CHECK(submitted == expected);
        RV2_CHECK(std::fabs(input - submitted - tr.accum_particle_dt()) < 1e-12);
        double drain = 0.;
        RV2_CHECK(!tr.filter_particle_mgr_dt(false, false, &drain, true));
        RV2_CHECK(std::fabs(input - submitted - drain) < 1e-12 && !tr.accum_particle_dt());
    }
    Rv2DtConservationTracker tr;
    double input = 0., output = 0.;
    for (int i = 0; i < 1000; ++i) {
        double dt = .013 + .006 * (i % 5);
        input += dt;
        if (!tr.filter_particle_mgr_dt(i % 4 != 3, false, &dt, true)) output += dt;
        RV2_CHECK(std::fabs(input - output - tr.accum_particle_dt()) < 1e-10);
    }
    double tail = 0.;
    RV2_CHECK(!tr.filter_particle_mgr_dt(false, false, &tail));
    RV2_CHECK(std::fabs(input - output - tail) < 1e-10);
}


void test_fleet_icon_motion() {
    Rv2FleetIconPoses history;
    float p[3]{};
    auto step = [&](uint64_t seq, float x, float alpha, float expected,
                    bool pause = false, uint32_t id = 9u, uintptr_t ptr = 42u, uint64_t scene = 1u) {
        history.begin_pass();
        p[0] = x;
        p[1] = 2.0f;
        p[2] = -4.0f;
        const bool changed = history.project(scene, seq, ptr, id, alpha, pause, p);
        RV2_CHECK(p[0] == expected && p[1] == 2.0f && p[2] == -4.0f);
        RV2_CHECK(changed == (x != expected));
    };
    step(1, 12, .5f, 12);
    step(2, 20, .25f, 14);
    step(2, 20, .75f, 14, true);
    step(2, 20, .50f, 16);
    step(2, 20, .25f, 16);
    step(3, 24, .50f, 20);
    step(4, 300, .1f, 300);
    step(5, 280, .25f, 280, false, 4105u);
    step(6, 260, .25f, 260);
    step(7, 240, .25f, 240, false, 9u, 43u);
    step(8, 220, .25f, 220, false, 9u, 43u, 2u);
    history.begin_pass();
    step(9, 215, .25f, 215, false, 9u, 43u, 2u);
    step(10, 208, NAN, 208, false, 9u, 43u, 2u);
    step(11, 205, .25f, 205, false, 9u, 43u, 2u);
}


void test_midtick_scheduler_and_guards() {
    constexpr int64_t kFreq = 10000000LL; // 10 MHz QPC (1 tick = 100 ns)
    Rv2MidTickScheduler sched(kFreq);

    // --- Guard 1: Activation Gate & Interpolation Alpha / Paused Invariants ---
    Rv2MidTickGateInput gate{};
    gate.rv2_enable          = true;
    gate.rv2_pipeline        = true;
    gate.rv2_midtick_light   = true;
    gate.fallback_tripped    = false;
    gate.num_players         = 1;
    gate.midtick_flag_a      = 1u;
    gate.midtick_flag_b      = 1u;
    gate.b_outer_loop        = 0u;
    gate.viewed_system_id    = 125;
    gate.idler_exiting       = 0u;
    gate.is_paused           = 0u;
    gate.has_completed_snap  = true;
    gate.current_scene_gen   = 7u;
    gate.snapshot_scene_gen  = 7u;
    gate.snapshot_viewed_sys = 125;
    RV2_CHECK(Rv2MidTickScheduler::eval_midtick_light_gate(gate));

    // Reject multiplayer, outer loop, galaxy view, exiting, and stale scene_gen
    {
        auto g_mp = gate; g_mp.num_players = 2;
        RV2_CHECK(!Rv2MidTickScheduler::eval_midtick_light_gate(g_mp));
        auto g_out = gate; g_out.b_outer_loop = 1u;
        RV2_CHECK(!Rv2MidTickScheduler::eval_midtick_light_gate(g_out));
        auto g_gal = gate; g_gal.viewed_system_id = -1;
        RV2_CHECK(!Rv2MidTickScheduler::eval_midtick_light_gate(g_gal));
        auto g_ext = gate; g_ext.idler_exiting = 1u;
        RV2_CHECK(!Rv2MidTickScheduler::eval_midtick_light_gate(g_ext));
        auto g_gen = gate; g_gen.snapshot_scene_gen = 6u;
        RV2_CHECK(!Rv2MidTickScheduler::eval_midtick_light_gate(g_gen));
    }

    // Dual-snapshot smooth alpha progression across 30 ms subtick
    const int64_t t_pub1 = 10000000LL;
    sched.on_snapshot_observed(1u, t_pub1);
    const auto s_q1 = sched.compute_frame_step(gate, t_pub1 + 75000LL, 1u, t_pub1, 100u);  // +7.5 ms -> alpha = 0.25
    const auto s_q2 = sched.compute_frame_step(gate, t_pub1 + 150000LL, 1u, t_pub1, 100u); // +15.0 ms -> alpha = 0.50
    const auto s_q3 = sched.compute_frame_step(gate, t_pub1 + 225000LL, 1u, t_pub1, 100u); // +22.5 ms -> alpha = 0.75
    RV2_CHECK(s_q1.use_midtick_light && std::fabs(s_q1.alpha - 0.25f) < 1e-3f);
    RV2_CHECK(s_q2.use_midtick_light && std::fabs(s_q2.alpha - 0.50f) < 1e-3f && std::fabs(s_q2.dt_real - 0.0075f) < 1e-4f);
    RV2_CHECK(s_q3.use_midtick_light && std::fabs(s_q3.alpha - 0.75f) < 1e-3f);

    {
        auto eased = gate;
        eased.ease_late_pose = true;
        Rv2MidTickScheduler late(kFreq);
        late.on_snapshot_observed(1u, t_pub1);
        auto phase = [&](int delta) {
            return late.compute_frame_step(eased, t_pub1 + delta, 1u, t_pub1, 100u).alpha;
        };
        RV2_CHECK(std::fabs(phase(75000) - 0.25f) < 1e-4f);
        RV2_CHECK(std::fabs(phase(210000) - 0.70f) < 1e-4f);
        const float target = phase(300000);
        RV2_CHECK(std::fabs(target - 0.925f) < 1e-4f);
        const float tail = phase(350000);
        RV2_CHECK(tail > target && tail < 1.0f);
        RV2_CHECK(phase(390000) == 1.0f && phase(430000) == 1.0f);
        eased.is_paused = 1u;
        RV2_CHECK(phase(450000) == 1.0f);
    }

    {
        auto delayed = gate;
        delayed.ease_late_pose = true;
        delayed.staggered_refresh = true;
        delayed.rv2_midtick_light = false;
        Rv2MidTickScheduler shifted(kFreq);
        (void)shifted.compute_frame_step(delayed, t_pub1, 0u, 0, 100u);
        (void)shifted.notify_pos0_snapshot_published(1u, t_pub1, false, false);
        const float prior = shifted.last_rendered_alpha();
        const float peek = shifted.icon_alpha_at(t_pub1 + 40000, false);
        RV2_CHECK(shifted.last_rendered_alpha() == prior);
        const float first = shifted.refresh_alpha_at_render_begin(t_pub1 + 40000, false);
        RV2_CHECK(first == peek);
        RV2_CHECK(shifted.icon_alpha_at(t_pub1 + 160000, true) == first);
        const float advance = shifted.icon_alpha_at(t_pub1 + 160000, false);
        RV2_CHECK(advance > first && shifted.last_rendered_alpha() == first);
        const float next = shifted.refresh_alpha_at_render_begin(t_pub1 + 160000, false);
        RV2_CHECK(next == advance);
        RV2_CHECK(first > 0.0f && first < next && next < 0.60f);
        RV2_CHECK(std::fabs(next - first - 12.0f / 45.0f) < 1e-4f);
        RV2_CHECK(shifted.refresh_alpha_at_render_begin(t_pub1 + 250000, true) == next);
        RV2_CHECK(shifted.refresh_alpha_at_render_begin(t_pub1 + 900000, false) == 1.0f);
        delayed.staggered_refresh = false;
        delayed.same_subtick_or_paused = true;
        const int64_t t2 = t_pub1 + 1000000;
        (void)shifted.compute_frame_step(delayed, t2, 1u, t_pub1, 100u);
        (void)shifted.notify_pos0_snapshot_published(2u, t2, false, false);
        const float refresh = shifted.refresh_alpha_at_render_begin(t2 + 40000, false);
        const float later = shifted.refresh_alpha_at_render_begin(t2 + 160000, false);
        // 47.5 ms EWMA (30 ms, then 100 ms), 12 ms of progression.
        RV2_CHECK(std::fabs(later - refresh - 120000.0f / 712500.0f) < 1e-4f);
    }

    // Paused invariant (V2.1 C0 freeze): alpha MUST freeze at last rendered phase (0.75f, 0 twitch!)
    // and dt_sim MUST equal 0.0f!
    auto g_paused      = gate;
    g_paused.is_paused = 1u;
    const auto s_pause = sched.compute_frame_step(g_paused, t_pub1 + 240000LL, 1u, t_pub1, 100u);
    RV2_CHECK(std::fabs(s_pause.alpha - s_q3.alpha) == 0.0f);
    RV2_CHECK(s_pause.dt_sim == 0.0f);
    RV2_CHECK((s_pause.camera_flags & kRv2CamFlagPaused) != 0u);

    // --- Guard 2: 80B `SGfxMeshQueueItem` 6-Queue Fallback Replay Token & Cache ---
    alignas(16) uint8_t raw_queues[kRv2GfxMeshQueueCount * kRv2GfxMeshQueueStrideBytes]{};
    std::vector<Rv2GfxMeshQueueItem80> backing[kRv2GfxMeshQueueCount];
    for (uint32_t qi = 0u; qi < kRv2GfxMeshQueueCount; ++qi) {
        backing[qi].resize(8u);
        uint8_t* hdr       = raw_queues + qi * kRv2GfxMeshQueueStrideBytes;
        const uintptr_t p  = reinterpret_cast<uintptr_t>(backing[qi].data());
        const int32_t cap  = 8;
        const int32_t cnt  = (qi == 0u) ? 2 : ((qi == 3u) ? 1 : 0);
        for (int32_t j = 0; j < cnt; ++j) {
            backing[qi][j].mesh_idx   = static_cast<int32_t>(qi * 100u + j + 1);
            backing[qi][j].mesh_obj   = 0x140000000ULL + qi * 0x1000ULL + static_cast<uintptr_t>(j) * 0x80ULL;
            backing[qi][j].world_m[0] = 1.0f + static_cast<float>(j);
            backing[qi][j].world_m[12] = -42.5f * static_cast<float>(qi + 1u);
        }
        std::memcpy(hdr + 0x08u, &p,   sizeof(p));
        std::memcpy(hdr + 0x10u, &cap, sizeof(cap));
        std::memcpy(hdr + 0x14u, &cnt, sizeof(cnt));
    }

    const Rv2FallbackReplayToken tok =
        sched.fallback_cache().capture_from_raw_queues(raw_queues, 7u, 15u, 125);
    RV2_CHECK(tok.valid && tok.total_items == 3u);

    // Simulate `0x003cfd90` clearing all 6 `queue.count (+0x14) = 0` and zeroing backing buffers
    for (uint32_t qi = 0u; qi < kRv2GfxMeshQueueCount; ++qi) {
        const int32_t zero = 0;
        std::memcpy(raw_queues + qi * kRv2GfxMeshQueueStrideBytes + 0x14u, &zero, sizeof(zero));
        std::memset(backing[qi].data(), 0, backing[qi].size() * sizeof(Rv2GfxMeshQueueItem80));
    }

    RV2_CHECK(sched.fallback_cache().replay_into_raw_queues(raw_queues, tok, 7u, 125));
    int32_t q0_cnt = 0, q3_cnt = 0;
    std::memcpy(&q0_cnt, raw_queues + 0u * kRv2GfxMeshQueueStrideBytes + 0x14u, sizeof(q0_cnt));
    std::memcpy(&q3_cnt, raw_queues + 3u * kRv2GfxMeshQueueStrideBytes + 0x14u, sizeof(q3_cnt));
    RV2_CHECK(q0_cnt == 2 && q3_cnt == 1);
    RV2_CHECK(backing[0][1].mesh_idx == 2 && backing[3][0].mesh_idx == 301);
    RV2_CHECK(std::fabs(backing[3][0].world_m[12] - (-170.0f)) < 1e-5f);

    {
        static Rv2NativeHullPoses poses;
        const uintptr_t keys[] = {backing[0][0].mesh_obj, backing[3][0].mesh_obj};
        const float old[] = {0,1,2}, now[] = {8,5,2}, teleport[] = {500,600,2};
        poses.begin(14, false);
        poses.track(77, 0x100, old, keys, 2);
        poses.begin(15, true);
        poses.track(77, 0x100, now, keys, 2);
        const auto original = backing[0][0];
        const auto second = backing[3][0];
        const auto other = backing[0][1];
        RV2_CHECK(poses.advance(15, .25f) == .25f);
        RV2_CHECK(sched.fallback_cache().interpolate_hulls(raw_queues,15,poses)==2);
        RV2_CHECK(backing[0][0].world_m[12]==original.world_m[12]-6.f);
        RV2_CHECK(backing[3][0].world_m[12]==second.world_m[12]-6.f);
        RV2_CHECK(backing[0][0].world_m[13]==original.world_m[13]-3.f);
        RV2_CHECK(std::memcmp(&backing[0][1],&other,sizeof(other))==0);
        RV2_CHECK(poses.advance(15, .5f)==.5f);
        RV2_CHECK(poses.advance(15, .1f)==.5f);
        RV2_CHECK(sched.fallback_cache().interpolate_hulls(raw_queues,15,poses)==2);
        RV2_CHECK(backing[0][0].world_m[12]==original.world_m[12]-4.f);
        RV2_CHECK(sched.fallback_cache().interpolate_hulls(raw_queues,16,poses)==0);
        poses.advance(15, 1.f);
        RV2_CHECK(sched.fallback_cache().interpolate_hulls(raw_queues,15,poses)==2);
        RV2_CHECK(std::memcmp(&backing[0][0],&original,sizeof(original))==0);
        auto check = original;
        poses.start_native();
        poses.sample(77, 0x100, old);
        poses.finish_native();
        poses.advance(15, .25f);
        RV2_CHECK(poses.draw_native(raw_queues)==2);
        RV2_CHECK(backing[0][0].world_m[12]==original.world_m[12]+6.f);
        backing[0][0] = original;
        backing[3][0] = second;
        poses.begin(16,false);
        poses.track(77,0x100,teleport,keys,2);
        RV2_CHECK(poses.translate(16,original,check) && check.world_m[12]==original.world_m[12]);
        poses.begin(17,false);
        poses.track(77,0x100,old,keys,2);
        RV2_CHECK(poses.translate(17,original,check) && check.world_m[12]==original.world_m[12]);
        poses.track(78,0x200,now,keys,2);
        RV2_CHECK(!poses.translate(17,original,check));
    }

    // Stale `scene_gen` (7 -> 8, system switch 125 -> 402) MUST reject replay!
    RV2_CHECK(!sched.fallback_cache().replay_into_raw_queues(raw_queues, tok, 8u, 402));

    // --- Guard 3: Issue #3 `CGui::HandleInput` Hover / Focus Anti-Flicker Guard ---
    alignas(16) uint8_t fake_gui[0x260]{};
    fake_gui[0x1f0u] = 1u;
    fake_gui[0x238u] = 1u;

    // Visible + 0 hover/focus + 0 queued events -> FastSkipVisible (clears +0x1f0/+0x238)
    RV2_CHECK(apply_gui_handle_input_guard(fake_gui, true, true, 0u));
    RV2_CHECK(fake_gui[0x1f0u] == 0u && fake_gui[0x238u] == 0u);

    // Visible + active `m_pTopHoveredElement (+0x180)` -> MUST run native & preserve pointer!
    const uint64_t hovered_ptr = 0x00007FF612345678ULL;
    std::memcpy(fake_gui + 0x180u, &hovered_ptr, sizeof(hovered_ptr));
    fake_gui[0x1f0u] = 1u;
    RV2_CHECK(!apply_gui_handle_input_guard(fake_gui, true, true, 0u));
    RV2_CHECK(read_raw_gui_hover_focus(fake_gui).top_hovered_element == hovered_ptr);
    RV2_CHECK(fake_gui[0x1f0u] == 1u);

    // Minimized + 0 queued events -> clears +0x180, +0x19c, +0x1f0, +0x238 and skips
    RV2_CHECK(apply_gui_handle_input_guard(fake_gui, false, true, 0u));
    RV2_CHECK(read_raw_gui_hover_focus(fake_gui).top_hovered_element == 0u);
    RV2_CHECK(fake_gui[0x1f0u] == 0u);

    // --- Guard 4: S6R5b 4 Hz (Minimized) / 2 Hz (fast_hz==0) Mandatory Drain Metronome ---
    Rv2Config d_cfg{};
    d_cfg.enable   = true;
    d_cfg.pipeline = true;
    Rv2PipelineController drain_ctrl;
    RV2_CHECK(drain_ctrl.initialize(d_cfg, true));

    sched.drain_metronome().reset(kFreq);
    int64_t sim_qpc      = 100000000LL;
    uint32_t min_drains  = 0u;
    const int64_t step10 = kFreq / 100LL; // 10 ms step across 2,000 ms (200 steps)
    for (uint32_t step = 0u; step < 200u; ++step) {
        drain_ctrl.push_ship_create(10000u + step, 0u, 0u);
        // MidTick while minimized MUST always skip
        const auto mid_dec = sched.drain_metronome().evaluate(sim_qpc, true, true, false, -1, 0, 1u);
        RV2_CHECK(mid_dec.skip_render);

        // Outer Render while minimized MUST fire at 4 Hz (every 250 ms = 25 steps -> 8 times in 200 steps)
        const auto out_dec = sched.drain_metronome().evaluate(sim_qpc, false, true, false, -1, 0, 1u);
        if (!out_dec.skip_render) {
            RV2_CHECK(out_dec.is_mandatory_drain_frame);
            RV2_CHECK(out_dec.effective_allow_throttle == 0u);
            drain_ctrl.request_async_drain();
            RV2_CHECK(drain_ctrl.drain_worker_bounded(500u));
            (void)drain_ctrl.submit_prepared_frame(nullptr, nullptr, false, 1.0f, 0.0f, false);
            RV2_CHECK(drain_ctrl.pending_mandatory_events_approx() == 0u);
            ++min_drains;
        }
        sim_qpc += step10;
    }
    RV2_CHECK(min_drains == 8u); // Exact 4 Hz over 2.0 s!

    // Visible + fast_hz == 0 MUST fire at 2 Hz (every 500 ms = 50 steps -> 4 times in 200 steps)
    sched.drain_metronome().reset(kFreq);
    uint32_t ff_drains = 0u;
    for (uint32_t step = 0u; step < 200u; ++step) {
        const auto out_dec = sched.drain_metronome().evaluate(sim_qpc, false, false, true, 0, 0, 1u);
        if (!out_dec.skip_render) {
            RV2_CHECK(out_dec.is_mandatory_drain_frame);
            RV2_CHECK(out_dec.effective_allow_throttle == 0u);
            ++ff_drains;
        }
        sim_qpc += step10;
    }
    RV2_CHECK(ff_drains == 4u); // Exact 2 Hz over 2.0 s!

    drain_ctrl.shutdown(false, 2000u);
    std::puts("[MIDTICK_4GUARDS] gate, paused(alpha=1,dt=0), 80B fallback replay, Issue #3, S6R5b 4Hz/2Hz PASS");
}

// ============================================================================
// 5. Lifecycle Transitions (`scene_gen`, Device Reset, Disable, Join & 0 COM Leak)
// ============================================================================

void test_lifecycle_and_com_balance(const DynamicD3D11Loader& loader, bool prefer_warp) {
    com::Rv2ComPtr<com::Rv2ID3D11Device>        dev1;
    com::Rv2ComPtr<com::Rv2ID3D11DeviceContext> ctx1;
    RV2_CHECK(loader.create_device(prefer_warp, dev1, ctx1));

    Rv2Config cfg{};
    cfg.enable            = true;
    cfg.pipeline          = true;
    cfg.midtick_light     = true;
    cfg.deferred_ctx      = true;
    cfg.max_scene_nodes   = 1024u;
    cfg.max_scene_buckets = 64u;
    cfg.max_spawn_events  = 1024u;

    {
        Rv2PipelineController ctrl;
        RV2_CHECK(ctrl.initialize(cfg, true));
        RV2_CHECK(ctrl.attach_device(dev1.get(), false));

        // Populate system 125 ships & particles
        ctrl.push_ship_create(101u, 0u, 0u);
        ctrl.push_ship_create(102u, 1u, 0u);
        Rv2ParticleSpawnEvent sp{};
        sp.lifetime_s     = 5.0f;
        sp.burst_count    = 1u;
        sp.seed_and_flags = 77u;
        ctrl.push_particle_spawn(sp);

        Rv2SceneSnapshot& s1 = ctrl.begin_snapshot_write();
        s1.viewed_system_id  = 125;
        s1.camera            = make_identity_camera();
        (void)ctrl.publish_snapshot();
        RV2_CHECK(ctrl.drain_worker_bounded(1000u));
        RV2_CHECK(ctrl.snapshot_worker_live_ships().size() == 2u);

        // 1. System switch 125 -> 402 (`scene_gen` invalidation & particle clear flag pulse)
        const uint64_t new_gen = ctrl.notify_scene_switch(402);
        RV2_CHECK(new_gen == 2u);
        Rv2SceneSnapshot& s2 = ctrl.begin_snapshot_write();
        s2.viewed_system_id  = 402;
        s2.camera            = make_identity_camera();
        (void)ctrl.publish_snapshot();
        RV2_CHECK(ctrl.drain_worker_bounded(1000u));
        RV2_CHECK(ctrl.snapshot_worker_live_ships().empty());
        RV2_CHECK(ctrl.submit_prepared_frame(ctx1.get(), nullptr, false, 1.0f, 0.016f, false));
        RV2_CHECK(ctrl.current_submitted_frame() != nullptr);
        RV2_CHECK((ctrl.current_submitted_frame()->camera_cb.flags & kRv2CamFlagClearParticles) != 0u);

        // 2. Device Lost / Reset: detach `dev1` (`notify_device_reset(nullptr)`) and verify `dev1` COM ref balance!
        RV2_CHECK(ctrl.notify_device_reset(nullptr, false, 1000u));
        RV2_CHECK(ctrl.fallback_latch().is_tripped());
        RV2_CHECK(ctrl.fallback_latch().reason() == Rv2FallbackReason::DeviceLostOrReset);

        // Release `ctx1` and verify `dev1->Release() == 0` (proves ZERO leaked CommandLists/Buffers/DeferredCtx!)
        ctx1.reset();
        com::Rv2ID3D11Device* raw_dev1 = dev1.detach();
        const ULONG rem_ref1 = raw_dev1->lpVtbl->Release(raw_dev1);
        RV2_CHECK(rem_ref1 == 0u);

        // Attach replacement `dev2` and verify seamless recovery!
        com::Rv2ComPtr<com::Rv2ID3D11Device>        dev2;
        com::Rv2ComPtr<com::Rv2ID3D11DeviceContext> ctx2;
        RV2_CHECK(loader.create_device(prefer_warp, dev2, ctx2));
        RV2_CHECK(ctrl.notify_device_reset(dev2.get(), false, 1000u));
        RV2_CHECK(!ctrl.fallback_latch().is_tripped());

        // 3. Dynamic `MTS_RV2_ENABLE=0` runtime disable & clean re-enable
        ctrl.set_enabled(false, 1000u);
        RV2_CHECK(!ctrl.is_enabled());
        RV2_CHECK(!ctrl.submit_prepared_frame(ctx2.get(), nullptr, false, 1.0f, 0.016f, false));

        ctrl.set_enabled(true, 1000u);
        RV2_CHECK(ctrl.is_enabled());
        Rv2SceneSnapshot& s3 = ctrl.begin_snapshot_write();
        s3.viewed_system_id  = 402;
        s3.camera            = make_identity_camera();
        (void)ctrl.publish_snapshot();
        RV2_CHECK(ctrl.drain_worker_bounded(1000u));
        RV2_CHECK(ctrl.submit_prepared_frame(ctx2.get(), nullptr, false, 1.0f, 0.016f, false));

        // 4. Bounded DLL unload / shutdown & thread join + `dev2->Release() == 0`
        ctrl.shutdown(false, 2000u);
        RV2_CHECK(!ctrl.is_worker_running());

        ctx2.reset();
        com::Rv2ID3D11Device* raw_dev2 = dev2.detach();
        const ULONG rem_ref2 = raw_dev2->lpVtbl->Release(raw_dev2);
        RV2_CHECK(rem_ref2 == 0u);
    }

    std::puts("[LIFECYCLE_COM] scene_gen switch, device reset, dynamic disable, worker join & 0 COM leak PASS");
}

// ============================================================================
// 6. V2.1 Suite ①: Strict `dt_real / dt_sim` Conservation (< 1e-6 Error)
// ============================================================================

void test_guarded_ship_time() {
    using mts::rv2::Rv2DtConservationTracker;
    Rv2DtConservationTracker d;
    auto defer = [&d](float r, float s) {
        RV2_CHECK(d.filter_ship_mgr_dt(true, false, &r, &s, true));
    };
    // A long parallel daily update, then the first two safe frames at speed 4.
    for (int i = 0; i < 12; ++i) defer(0.125f, 0.0625f);
    RV2_CHECK(d.needs_ship_refresh() && d.ship_flushes() == 0);
    float r = 0.125f, s = 0.0625f;
    RV2_CHECK(!d.filter_ship_mgr_dt(false, false, &r, &s));
    RV2_CHECK(r == 1.0f && s == 0.5f && d.ship_repay_due());
    RV2_CHECK(d.accum_ship_dt_real() == 0.625 && d.accum_ship_dt_sim() == 0.3125);
    r = 0.0625f; s = 0.03125f;
    RV2_CHECK(!d.filter_ship_mgr_dt(false, false, &r, &s));
    RV2_CHECK(r == 0.6875f && s == 0.34375f);
    RV2_CHECK(!d.needs_ship_refresh() && d.clamp_events() == 0);
    RV2_CHECK(d.ship_time().split_steps == 1 && d.ship_time().completed == 1);
    RV2_CHECK(d.ship_time().carried_sim == 0.3125);

    // Exactly on the limit, then overflow only when submitting at a different speed.
    d.reset_all();
    defer(0.375f, 0.375f);
    r = s = 0.125f;
    RV2_CHECK(!d.filter_ship_mgr_dt(false, false, &r, &s));
    RV2_CHECK(r == 0.5f && s == 0.5f && !d.ship_repay_due());
    defer(0.5f, 0.25f);
    r = s = 0.125f;
    RV2_CHECK(!d.filter_ship_mgr_dt(false, false, &r, &s));
    RV2_CHECK(r == 0.5f && std::fabs(s - 0.3f) < 1e-6f);
    RV2_CHECK(std::fabs(s + d.accum_ship_dt_sim() - 0.375) < 1e-6);
    RV2_CHECK(d.ship_repay_due() && d.clamp_events() == 0);
    d.reset_accumulators();
    RV2_CHECK(!d.ship_repay_due() && d.ship_time().cancelled == 1);
    RV2_CHECK(d.accum_ship_dt_real() == 0.0 && d.accum_ship_dt_sim() == 0.0);
    for (int pass = 0; pass < 2; ++pass) {
        d.reset_all();
        defer(0.375f, 0.375f);
        r = s = 0.25f;
        RV2_CHECK(!d.filter_ship_mgr_dt(false, false, &r, &s) && d.ship_repay_due());
        if (pass == 0) {
            RV2_CHECK(!d.filter_ship_mgr_dt(false, true, &r, &s) && s == 0.0f);
        } else {
            d.set_enabled(false);
            d.set_enabled(true);
        }
        r = s = 0.125f;
        RV2_CHECK(!d.filter_ship_mgr_dt(false, false, &r, &s));
        RV2_CHECK(r == 0.125f && s == 0.125f && !d.needs_ship_refresh());
    }

    // A real stall must still clip. The protected backlog cannot grow without bound.
    d.reset_all();
    defer(0.125f, 0.125f);
    r = s = 2.0f;
    RV2_CHECK(!d.filter_ship_mgr_dt(false, false, &r, &s));
    RV2_CHECK(r == 0.5f && s == 0.5f && !d.ship_repay_due() && d.clamp_events() == 2);
    d.reset_all();
    for (int i = 0; i < 20; ++i) defer(0.125f, 0.125f);
    RV2_CHECK(d.accum_ship_dt_real() == 1.0 && d.accum_ship_dt_sim() == 1.0);
    RV2_CHECK(d.ship_time().lost_real == 1.5 && d.ship_time().lost_sim == 1.5);
    RV2_CHECK(d.clamp_events() == 24);
    std::puts("[GUARDED_SHIP_TIME] conservation, bounded steps, speed change, resets and stalls PASS");
}

void test_v21_dt_conservation() {
    Rv2DtConservationTracker tracker(0.5);

    // Independent particle drain must never consume part of the ship clock.
    {
        Rv2DtConservationTracker d(0.5);
        float real = 0.2f, sim = 0.1f;
        RV2_CHECK(d.filter_ship_mgr_dt(true, false, &real, &sim));
        RV2_CHECK(d.defer_particles(true, false, 0.3, 0u));
        RV2_CHECK(!d.defer_particles(false, false, 0.01, 230u));
        RV2_CHECK(d.defer_particles(true, true, 0.3, 230u));
        double dt = 0.125;
        RV2_CHECK(d.filter_particle_mgr_dt(d.defer_particles(true, false, dt, 250u), false, &dt));
        RV2_CHECK(d.accum_particle_dt() == 0.125);
        RV2_CHECK(!d.filter_particle_mgr_dt(d.defer_particles(true, false, dt, 250u), false, &dt));
        RV2_CHECK(dt == 0.25 && d.accum_particle_dt() == 0.0);
        RV2_CHECK(d.accum_ship_dt_real() == static_cast<double>(real));
        dt = 0.0625;
        RV2_CHECK(!d.filter_particle_mgr_dt(false, false, &dt) && dt == 0.0625);
        RV2_CHECK(!d.filter_ship_mgr_dt(false, false, &real, &sim));
        RV2_CHECK(real == 0.4f && sim == 0.2f);
        RV2_CHECK(d.clamp_events() == 0u);
    }

    // 1. 1,200 randomized mixed `pos0` (full) + `MidTick` (light) + `b_outer_loop=1` (dedup light or pos0 full) frames
    //    keeping consecutive light bursts well below the 0.5s background-stall safety cap.
    double truth_ship_real = 0.0;
    double truth_ship_sim  = 0.0;
    double truth_part_dt   = 0.0;

    double deliv_ship_real = 0.0;
    double deliv_ship_sim  = 0.0;
    double deliv_part_dt   = 0.0;

    uint32_t rng = 0xC0FFEE11u;
    uint32_t consec_light = 0u;
    constexpr uint32_t kTotalFrames = 1200u;

    for (uint32_t f = 0u; f < kTotalFrames; ++f) {
        rng ^= rng << 13u;
        rng ^= rng >> 17u;
        rng ^= rng << 5u;

        // Realistic frame intervals 4..28 ms, speed multiplier 0.5x..2.0x
        const float raw_real = 0.004f + static_cast<float>(rng & 0xFFu) * (0.024f / 255.0f);
        const float speed_m  = 0.5f + static_cast<float>((rng >> 8u) & 0x3u) * 0.5f;
        const float raw_sim  = raw_real * speed_m;
        const double raw_pdt = static_cast<double>(raw_sim);

        // Mix pos0 full frames, MidTick light frames, and same-subtick b_outer_loop=1 dedup light frames;
        // guarantee at least 1 full frame every <= 6 frames (~ <= 0.17s < 0.5s cap) + final flush frame.
        bool is_light = ((rng >> 12u) % 4u != 0u) && (consec_light < 5u) && (f + 1u < kTotalFrames);
        if (f == 0u) {
            is_light = false; // Initial pos0 full frame
        }
        consec_light = is_light ? (consec_light + 1u) : 0u;

        truth_ship_real += static_cast<double>(raw_real);
        truth_ship_sim  += static_cast<double>(raw_sim);
        truth_part_dt   += raw_pdt;

        float io_real = raw_real;
        float io_sim  = raw_sim;
        double io_pdt = raw_pdt;

        const bool skip_ship = tracker.filter_ship_mgr_dt(is_light, false, &io_real, &io_sim);
        const bool skip_part = tracker.filter_particle_mgr_dt(is_light, false, &io_pdt);
        RV2_CHECK(skip_ship == is_light);
        RV2_CHECK(skip_part == is_light);

        if (!skip_ship) {
            deliv_ship_real += static_cast<double>(io_real);
            deliv_ship_sim  += static_cast<double>(io_sim);
        }
        if (!skip_part) {
            deliv_part_dt += io_pdt;
        }
    }

    const double err_real = std::fabs(deliv_ship_real - truth_ship_real);
    const double err_sim  = std::fabs(deliv_ship_sim  - truth_ship_sim);
    const double err_part = std::fabs(deliv_part_dt   - truth_part_dt);

    std::printf(
        "[V21_DT_CONSERVE] frames=%u skips=%llu flushes=%llu err_real=%.3e err_sim=%.3e err_part=%.3e clamps=%llu\n",
        kTotalFrames,
        static_cast<unsigned long long>(tracker.ship_skips()),
        static_cast<unsigned long long>(tracker.ship_flushes()),
        err_real,
        err_sim,
        err_part,
        static_cast<unsigned long long>(tracker.clamp_events()));

    RV2_CHECK(tracker.clamp_events() == 0u);
    RV2_CHECK(tracker.ship_skips() > 700u && tracker.ship_flushes() > 200u);
    RV2_CHECK(err_real < 1e-6);
    RV2_CHECK(err_sim  < 1e-6);
    RV2_CHECK(err_part < 1e-6);

    // 2. Also verify `filter_particle_p1_sub_dt` (float WaitGroup sub_dt fallback) < 1e-6 error
    {
        Rv2DtConservationTracker p1_tr(0.5);
        float s1 = 0.015f, s2 = 0.020f, s3 = 0.012f;
        RV2_CHECK(p1_tr.filter_particle_p1_sub_dt(true, false, &s1));
        RV2_CHECK(p1_tr.filter_particle_p1_sub_dt(true, false, &s2));
        RV2_CHECK(!p1_tr.filter_particle_p1_sub_dt(false, false, &s3));
        RV2_CHECK(std::fabs(s3 - (0.015f + 0.020f + 0.012f)) < 1e-6f);
    }

    // 3. Paused state, system switch & 0.5s background-stall safety cap
    {
        float r = 0.04f, s = 0.04f;
        double pd = 0.04;
        RV2_CHECK(tracker.filter_ship_mgr_dt(true, false, &r, &s));
        RV2_CHECK(tracker.filter_particle_mgr_dt(true, false, &pd));
        RV2_CHECK(tracker.accum_ship_dt_real() > 0.0 && tracker.accum_particle_dt() > 0.0);

        // Pausing MUST zero accumulators so unpausing later emits zero pent-up burst!
        float pr = 0.016f, ps = 0.016f;
        double ppd = 0.016;
        RV2_CHECK(!tracker.filter_ship_mgr_dt(false, /*is_paused=*/true, &pr, &ps));
        RV2_CHECK(!tracker.filter_particle_mgr_dt(false, /*is_paused=*/true, &ppd));
        RV2_CHECK(ps == 0.0f && ppd == 0.0);
        RV2_CHECK(tracker.accum_ship_dt_real() == 0.0 && tracker.accum_ship_dt_sim() == 0.0 && tracker.accum_particle_dt() == 0.0);

        // Background stall of 30 light frames @ 0.1s (= 3.0s) MUST clamp cleanly to 0.5s safety cap!
        for (int k = 0; k < 30; ++k) {
            float br = 0.1f, bs = 0.1f;
            double bpd = 0.1;
            RV2_CHECK(tracker.filter_ship_mgr_dt(true, false, &br, &bs));
            RV2_CHECK(tracker.filter_particle_mgr_dt(true, false, &bpd));
        }
        float fr = 0.02f, fs = 0.02f;
        double fpd = 0.02;
        RV2_CHECK(!tracker.filter_ship_mgr_dt(false, false, &fr, &fs));
        RV2_CHECK(!tracker.filter_particle_mgr_dt(false, false, &fpd));
        RV2_CHECK(std::fabs(fr - 0.5f) < 1e-6f && std::fabs(fs - 0.5f) < 1e-6f && std::fabs(fpd - 0.5) < 1e-9);
        RV2_CHECK(tracker.clamp_events() > 0u);
    }
}

// ============================================================================
// 7. V2.1 Suite ②: Same-Subtick `b_outer_loop == 1` Dedup & S6R5b Drain Gate
// ============================================================================

void test_v21_outer_loop_dedup_and_drain_gate() {
    Rv2MidTickGateInput base{};
    base.rv2_enable          = true;
    base.rv2_pipeline        = true;
    base.rv2_midtick_light   = true;
    base.fallback_tripped    = false;
    base.num_players         = 1;
    base.viewed_system_id    = 125;
    base.idler_exiting       = 0u;
    base.is_paused           = 0u;
    base.has_completed_snap  = true;
    base.current_scene_gen   = 11u;
    base.snapshot_scene_gen  = 11u;
    base.snapshot_viewed_sys = 125;

    // An excluded native pass can advance ships without publishing a new
    // sequence. Both a nested light frame and a paused outer frame must refresh.
    {
        auto g = base;
        g.same_subtick_or_paused = true;
        g.has_completed_snap = false;
        g.midtick_flag_a = 1u;
        RV2_CHECK(!Rv2MidTickScheduler::eval_midtick_light_gate(g));
        g.b_outer_loop = 1u;
        g.is_paused = 1u;
        g.midtick_flag_a = 0u;
        RV2_CHECK(!Rv2MidTickScheduler::eval_midtick_light_gate(g));
        RV2_CHECK(!rv2_has_pose_history(false, 128u, 128u));
        RV2_CHECK(!rv2_has_pose_history(true, 0u, 0u));
        RV2_CHECK(!rv2_has_pose_history(true, 200u, 199u));
        RV2_CHECK(rv2_has_pose_history(true, 201u, 201u));
        RV2_CHECK(rv2_pose_progress(0.65f, true, 1.0f) == 1.0f);
        RV2_CHECK(rv2_pose_progress(0.65f, true, 0.4f) == 0.65f);
        RV2_CHECK(rv2_pose_progress(0.25f, false, 1.0f) == 0.25f);
    }

    // Case A: Outer loop (`b_outer_loop == 1`, `midtick_flag_a/b == 0`) on a NEW subtick (`pos0`,
    // `same_subtick_or_paused == false`) MUST run a FULL frame!
    {
        auto g = base;
        g.b_outer_loop           = 1u;
        g.midtick_flag_a         = 0u;
        g.midtick_flag_b         = 0u;
        g.same_subtick_or_paused = false;
        g.is_mandatory_drain     = false;
        RV2_CHECK(!Rv2MidTickScheduler::eval_midtick_light_gate(g));
    }

    // Case B: Outer loop (`b_outer_loop == 1`, `midtick_flag_a/b == 0`) on the SAME subtick after
    // nested `MidTickRender` already captured `pos0` (`same_subtick_or_paused == true`,
    // `!is_mandatory_drain`) MUST take the lightweight path (eliminating the 64.1 ms duplicate full frame)!
    {
        auto g = base;
        g.b_outer_loop           = 1u;
        g.midtick_flag_a         = 0u;
        g.midtick_flag_b         = 0u;
        g.same_subtick_or_paused = true;
        g.is_mandatory_drain     = false;
        RV2_CHECK(Rv2MidTickScheduler::eval_midtick_light_gate(g));
    }

    // Case C: Same-subtick outer loop on an S6R5b 4Hz/2Hz mandatory drain frame (`is_mandatory_drain == true`)
    // MUST reject lightweight skip so staging & SPSC rings drain completely!
    {
        auto g = base;
        g.b_outer_loop           = 1u;
        g.same_subtick_or_paused = true;
        g.is_mandatory_drain     = true;
        RV2_CHECK(!Rv2MidTickScheduler::eval_midtick_light_gate(g));
    }

    // Case D: Outer loop (`b_outer_loop == 1`) `CGui::HandleInput` preservation (`wants_light_skip = false`)
    {
        alignas(16) uint8_t fake_gui[0x260]{};
        fake_gui[0x1f0u] = 1u;
        RV2_CHECK(eval_gui_handle_input_guard(fake_gui, true, /*wants_light_skip=*/false, 0u) ==
                  Rv2GuiInputAction::MustRunNative);
        RV2_CHECK(!apply_gui_handle_input_guard(fake_gui, true, /*wants_light_skip=*/false, 0u));
        RV2_CHECK(fake_gui[0x1f0u] == 1u);
    }

    std::puts("[V21_OUTER_DEDUP] b_outer_loop==1 same-subtick dedup + S6R5b drain + HandleInput PASS");
}

// ============================================================================
// 8. V2.1 Suite ③: Monotonic C0 `alpha` (`pos0 -> MidTick1 -> MidTick2 -> next pos0`) & Pause Zero-Jump
// ============================================================================

void test_v21_monotonic_c0_alpha_and_pause() {
    constexpr int64_t kFreq  = 10000000LL; // 10 MHz
    constexpr int64_t kSubDt = 400000LL;   // 40.0 ms subtick
    constexpr int64_t kFrmDt = 100000LL;   // 10.0 ms frame interval

    Rv2MidTickScheduler sched(kFreq);
    // Warm EWMA subtick estimate toward 40 ms
    sched.on_snapshot_observed(1u, 1000000LL);
    sched.on_snapshot_observed(2u, 1000000LL + kSubDt);
    sched.on_snapshot_observed(3u, 1000000LL + 2LL * kSubDt);
    sched.on_snapshot_observed(4u, 1000000LL + 3LL * kSubDt);

    Rv2MidTickGateInput gate_pos0{};
    gate_pos0.rv2_enable             = true;
    gate_pos0.rv2_pipeline           = true;
    gate_pos0.rv2_midtick_light      = false;
    gate_pos0.num_players            = 1;
    gate_pos0.midtick_flag_a         = 1u;
    gate_pos0.midtick_flag_b         = 1u;
    gate_pos0.b_outer_loop           = 0u;
    gate_pos0.viewed_system_id       = 125;
    gate_pos0.has_completed_snap     = true;
    gate_pos0.current_scene_gen      = 1u;
    gate_pos0.snapshot_scene_gen     = 1u;
    gate_pos0.snapshot_viewed_sys    = 125;
    gate_pos0.same_subtick_or_paused = false;

    Rv2MidTickGateInput gate_mid = gate_pos0;
    gate_mid.rv2_midtick_light      = true;
    gate_mid.same_subtick_or_paused = true;

    Rv2MidTickGateInput gate_outer_dedup = gate_mid;
    gate_outer_dedup.b_outer_loop   = 1u;
    gate_outer_dedup.midtick_flag_a = 0u;
    gate_outer_dedup.midtick_flag_b = 0u;

    int64_t  now_qpc       = 2500000LL;
    uint64_t snap_seq      = 4u;
    int64_t  last_pub_qpc  = 2200000LL;

    // Simulate `v21-scene` C0 ship X coordinate advancing +100 units per subtick:
    //   On `pos0`: `prev_x = rendered_x`, `curr_x = target_x` (first frame: `prev_x = curr_x = 100.0f`).
    float prev_x     = 100.0f;
    float curr_x     = 100.0f;
    float rendered_x = 100.0f;

    for (uint32_t sub = 0u; sub < 5u; ++sub) {
        // 1. `pos0` frame entry (exact live `rv2_pipeline_bridge` order: `compute_frame_step` runs
        //    BEFORE `publish_scene_snapshot_for_overlap`, which then refreshes `pos0_alpha`!)
        now_qpc += kFrmDt;
        auto s_pos0 = sched.compute_frame_step(gate_pos0, now_qpc, snap_seq, last_pub_qpc, 1u);
        RV2_CHECK(!s_pos0.use_midtick_light);

        // Mid-frame `pos0` snapshot publish (`CShipGraphicsManager::Update` -> `publish_scene_snapshot_for_overlap`)
        ++snap_seq;
        last_pub_qpc = now_qpc + 20000LL;
        s_pos0.alpha = sched.notify_pos0_snapshot_published(snap_seq, last_pub_qpc);
        // `pos0` MUST start at normalized frame lead (never pinned to 1.0f!)
        RV2_CHECK(s_pos0.alpha >= 0.05f && s_pos0.alpha <= 0.50f);

        if (sub == 0u) {
            prev_x = 100.0f;
            curr_x = 100.0f;
        } else {
            prev_x = rendered_x;
            curr_x = 100.0f + static_cast<float>(sub) * 100.0f;
        }
        const float x_pos0 = prev_x + (curr_x - prev_x) * s_pos0.alpha;
        if (sub > 0u) {
            RV2_CHECK(x_pos0 > rendered_x); // Strictly monotonic forward across `prev_sub -> next pos0`!
        }
        rendered_x = x_pos0;

        // 2. `MidTick1`
        now_qpc += kFrmDt;
        const auto s_m1 = sched.compute_frame_step(gate_mid, now_qpc, snap_seq, last_pub_qpc, 1u);
        RV2_CHECK(s_m1.use_midtick_light);
        RV2_CHECK(s_m1.alpha > s_pos0.alpha); // Strictly increasing `pos0 -> MidTick1`!
        const float x_m1 = prev_x + (curr_x - prev_x) * s_m1.alpha;
        if (sub > 0u) RV2_CHECK(x_m1 > rendered_x);
        rendered_x = x_m1;

        // 3. Inject 3-second PAUSE in the middle of `sub == 2` and verify 0.000000 phase twitch + smooth unpause!
        if (sub == 2u) {
            auto g_pause      = gate_outer_dedup;
            g_pause.is_paused = 1u;
            const float frozen_alpha = s_m1.alpha;
            const float frozen_x     = rendered_x;
            for (int pf = 0; pf < 20; ++pf) {
                now_qpc += 150000LL; // +15 ms/frame across 300 ms paused
                const auto sp = sched.compute_frame_step(g_pause, now_qpc, snap_seq, last_pub_qpc, 1u);
                RV2_CHECK(sp.dt_sim == 0.0f);
                RV2_CHECK(std::fabs(sp.alpha - frozen_alpha) == 0.0f);
                const float xp = prev_x + (curr_x - prev_x) * sp.alpha;
                RV2_CHECK(std::fabs(xp - frozen_x) == 0.0f);
            }
        }

        // 4. `MidTick2` (after optional pause/unpause: MUST resume monotonically without snapping to 1.0f!)
        now_qpc += kFrmDt;
        const auto s_m2 = sched.compute_frame_step(gate_mid, now_qpc, snap_seq, last_pub_qpc, 1u);
        RV2_CHECK(s_m2.use_midtick_light);
        RV2_CHECK(s_m2.alpha > s_m1.alpha && s_m2.alpha < 1.0f);
        const float x_m2 = prev_x + (curr_x - prev_x) * s_m2.alpha;
        if (sub > 0u) RV2_CHECK(x_m2 > rendered_x);
        rendered_x = x_m2;

        // 5. Same-subtick `b_outer_loop == 1` dedup frame at subtick tail
        now_qpc += kFrmDt;
        const auto s_out = sched.compute_frame_step(gate_outer_dedup, now_qpc, snap_seq, last_pub_qpc, 1u);
        RV2_CHECK(s_out.use_midtick_light);
        RV2_CHECK(s_out.alpha >= s_m2.alpha && s_out.alpha <= 1.0f);
        const float x_out = prev_x + (curr_x - prev_x) * s_out.alpha;
        if (sub > 0u) RV2_CHECK(x_out >= rendered_x);
        rendered_x = x_out;
    }

    std::printf("[V21_C0_ALPHA] final_rendered_x=%.2f monotonic pos0->MidTick1->MidTick2->Outer->next_pos0 & pause 0-jump PASS\n",
                rendered_x);
}

// ============================================================================
// 9. V2.1 Suite ④: Particle / Laser PassList + PassGroups Replay & Dtor Eviction (0 UAF)
// ============================================================================

void test_v21_particle_pass_replay_and_eviction() {
    // Build synthetic 6-pass `CPdxParticlePassGroups (0x02ad9dd0)` + `CPdxParticlePassList (0x02ad9e80)`
    // and direct `CPdxSpritePassGroups (0x02ad9f60)` matching exact v4.6.2 binary layout!
    alignas(16) uint8_t raw_grp_hdrs[kRv2GfxMeshQueueCount * kRv2GfxMeshQueueStrideBytes]{};
    alignas(16) uint8_t raw_list_hdrs[kRv2GfxMeshQueueCount * kRv2GfxMeshQueueStrideBytes]{};
    alignas(16) uint8_t raw_spr_hdrs[kRv2GfxMeshQueueCount * kRv2GfxMeshQueueStrideBytes]{};

    // Pass 0 has 4 particle groups (32B each); Groups 1 (lasers/ribbons) & 3 (solar corona) are active!
    alignas(16) uint8_t pass0_groups[4 * 32]{};
    std::vector<uintptr_t> grp1_objs(8, 0u);
    std::vector<uintptr_t> grp3_objs(8, 0u);
    std::vector<int16_t>   pass0_list(8, -1);

    constexpr uintptr_t kTexGrpLasers = 0x140A00100ULL;
    constexpr uintptr_t kTexGrpCorona = 0x140A00300ULL;
    constexpr uintptr_t kLaserObjA    = 0x7FF600110010ULL;
    constexpr uintptr_t kLaserObjB    = 0x7FF600110020ULL; // Will be destroyed before replay!
    constexpr uintptr_t kLaserObjC    = 0x7FF600110030ULL;
    constexpr uintptr_t kCoronaObj    = 0x7FF600220010ULL; // Sole object in group 3 — will also be tested!

    auto init_group32 = [](uint8_t* pg, uintptr_t tex_grp, std::vector<uintptr_t>& backing, int32_t cnt) {
        const uintptr_t p   = reinterpret_cast<uintptr_t>(backing.data());
        const int32_t   cap = static_cast<int32_t>(backing.size());
        std::memcpy(pg + 0x00u, &tex_grp, sizeof(tex_grp));
        std::memcpy(pg + 0x10u, &p,       sizeof(p));
        std::memcpy(pg + 0x18u, &cap,     sizeof(cap));
        std::memcpy(pg + 0x1cu, &cnt,     sizeof(cnt));
    };

    grp1_objs[0] = kLaserObjA;
    grp1_objs[1] = kLaserObjB;
    grp1_objs[2] = kLaserObjC;
    grp3_objs[0] = kCoronaObj;
    init_group32(pass0_groups + 1u * 32u, kTexGrpLasers, grp1_objs, 3);
    init_group32(pass0_groups + 3u * 32u, kTexGrpCorona, grp3_objs, 1);

    pass0_list[0] = 1;
    pass0_list[1] = 3;

    // Wire Pass 0 `CPdxArrayHeaderLayout` headers
    {
        const uintptr_t gp = reinterpret_cast<uintptr_t>(pass0_groups);
        const int32_t gcap = 4, gcnt = 4;
        std::memcpy(raw_grp_hdrs + 0x08u, &gp,   sizeof(gp));
        std::memcpy(raw_grp_hdrs + 0x10u, &gcap, sizeof(gcap));
        std::memcpy(raw_grp_hdrs + 0x14u, &gcnt, sizeof(gcnt));

        const uintptr_t lp = reinterpret_cast<uintptr_t>(pass0_list.data());
        const int32_t lcap = static_cast<int32_t>(pass0_list.size()), lcnt = 2;
        std::memcpy(raw_list_hdrs + 0x08u, &lp,   sizeof(lp));
        std::memcpy(raw_list_hdrs + 0x10u, &lcap, sizeof(lcap));
        std::memcpy(raw_list_hdrs + 0x14u, &lcnt, sizeof(lcnt));
    }

    // Wire Pass 0 direct `CPdxSpritePassGroups (0x02ad9f60)` (no separate PassList)
    alignas(16) uint8_t spr0_groups[2 * 32]{};
    std::vector<uintptr_t> spr_objs(4, 0u);
    constexpr uintptr_t kStarFlareDef = 0x140B00500ULL;
    constexpr uintptr_t kStarFlareObj = 0x7FF600330010ULL;
    spr_objs[0] = kStarFlareObj;
    init_group32(spr0_groups + 1u * 32u, kStarFlareDef, spr_objs, 1);
    {
        const uintptr_t sp = reinterpret_cast<uintptr_t>(spr0_groups);
        const int32_t scap = 2, scnt = 2;
        std::memcpy(raw_spr_hdrs + 0x08u, &sp,   sizeof(sp));
        std::memcpy(raw_spr_hdrs + 0x10u, &scap, sizeof(scap));
        std::memcpy(raw_spr_hdrs + 0x14u, &scnt, sizeof(scnt));
    }

    Rv2MidTickScheduler sched;
    const Rv2FallbackReplayToken p_tok =
        sched.particle_pass_cache().capture_from_raw_passes(raw_grp_hdrs, raw_list_hdrs, 9u, 42u, 125);
    const Rv2FallbackReplayToken s_tok =
        sched.sprite_pass_cache().capture_from_raw_passes(raw_spr_hdrs, nullptr, 9u, 42u, 125);
    RV2_CHECK(p_tok.valid && p_tok.total_items == 4u);
    RV2_CHECK(s_tok.valid && s_tok.total_items == 1u);

    // Helper simulating `CGameIdler::Idle (0x003cfd90..0x003cfe2b)` clearing counts & backing arrays
    auto simulate_idle_clear = [&]() {
        const int32_t zero = 0;
        std::memcpy(pass0_groups + 1u * 32u + 0x1cu, &zero, sizeof(zero));
        std::memcpy(pass0_groups + 3u * 32u + 0x1cu, &zero, sizeof(zero));
        std::memcpy(raw_list_hdrs + 0x14u,           &zero, sizeof(zero));
        std::memcpy(spr0_groups + 1u * 32u + 0x1cu,  &zero, sizeof(zero));
        std::fill(grp1_objs.begin(), grp1_objs.end(), 0u);
        std::fill(grp3_objs.begin(), grp3_objs.end(), 0u);
        std::fill(pass0_list.begin(), pass0_list.end(), int16_t{-1});
        std::fill(spr_objs.begin(), spr_objs.end(), 0u);
    };

    simulate_idle_clear();

    // O(1) fast reject on 1,000 unrelated off-system `~CPdxParticleSysObj` destructions
    for (uintptr_t k = 0u; k < 1000u; ++k) {
        RV2_CHECK(sched.particle_pass_cache().evict_object(0x7FF699000000ULL + k * 0x80ULL) == 0u);
    }

    // Destroy `kLaserObjB` before lightweight replay -> MUST evict in O(1) with 0 UAF & preserve `[A, C]` order!
    RV2_CHECK(sched.particle_pass_cache().evict_object(kLaserObjB) == 1u);
    RV2_CHECK(sched.particle_pass_cache().evict_object(kLaserObjB) == 0u); // Idempotent

    RV2_CHECK(sched.particle_pass_cache().replay_into_raw_passes(raw_grp_hdrs, raw_list_hdrs, p_tok, 9u, 125));
    RV2_CHECK(sched.sprite_pass_cache().replay_into_raw_passes(raw_spr_hdrs, nullptr, s_tok, 9u, 125));

    int32_t out_lcnt = 0, out_g1_cnt = 0, out_g3_cnt = 0, out_s1_cnt = 0;
    std::memcpy(&out_lcnt,   raw_list_hdrs + 0x14u,           sizeof(out_lcnt));
    std::memcpy(&out_g1_cnt, pass0_groups + 1u * 32u + 0x1cu, sizeof(out_g1_cnt));
    std::memcpy(&out_g3_cnt, pass0_groups + 3u * 32u + 0x1cu, sizeof(out_g3_cnt));
    std::memcpy(&out_s1_cnt, spr0_groups + 1u * 32u + 0x1cu,  sizeof(out_s1_cnt));
    RV2_CHECK(out_lcnt == 2 && pass0_list[0] == 1 && pass0_list[1] == 3);
    RV2_CHECK(out_g1_cnt == 2 && grp1_objs[0] == kLaserObjA && grp1_objs[1] == kLaserObjC); // 0 UAF!
    RV2_CHECK(out_g3_cnt == 1 && grp3_objs[0] == kCoronaObj);
    RV2_CHECK(out_s1_cnt == 1 && spr_objs[0]  == kStarFlareObj);

    // Double-replay without intermediate `0x003cfd90` clear MUST be rejected (prevents duplication!)
    RV2_CHECK(!sched.particle_pass_cache().replay_into_raw_passes(raw_grp_hdrs, raw_list_hdrs, p_tok, 9u, 125));

    // Now clear again and destroy `kCoronaObj` (the SOLE object in Group 3) -> Group 3 MUST prune from `PassList`!
    simulate_idle_clear();
    RV2_CHECK(sched.particle_pass_cache().evict_object(kCoronaObj) == 1u);
    RV2_CHECK(sched.particle_pass_cache().evict_object(kStarFlareObj) == 0u);
    RV2_CHECK(sched.sprite_pass_cache().evict_object(kStarFlareObj) == 1u);

    RV2_CHECK(sched.particle_pass_cache().replay_into_raw_passes(raw_grp_hdrs, raw_list_hdrs, p_tok, 9u, 125));
    RV2_CHECK(sched.sprite_pass_cache().replay_into_raw_passes(raw_spr_hdrs, nullptr, s_tok, 9u, 125));
    std::memcpy(&out_lcnt,   raw_list_hdrs + 0x14u,           sizeof(out_lcnt));
    std::memcpy(&out_g3_cnt, pass0_groups + 3u * 32u + 0x1cu, sizeof(out_g3_cnt));
    std::memcpy(&out_s1_cnt, spr0_groups + 1u * 32u + 0x1cu,  sizeof(out_s1_cnt));
    RV2_CHECK(out_lcnt == 1 && pass0_list[0] == 1);
    RV2_CHECK(out_g3_cnt == 0 && out_s1_cnt == 0);

    // Stale `scene_gen` or mismatched `viewed_system_id` MUST reject replay cleanly!
    simulate_idle_clear();
    RV2_CHECK(!sched.particle_pass_cache().replay_into_raw_passes(raw_grp_hdrs, raw_list_hdrs, p_tok, 10u, 125));
    RV2_CHECK(!sched.particle_pass_cache().replay_into_raw_passes(raw_grp_hdrs, raw_list_hdrs, p_tok, 9u, 999));

    // A pointer can occur at both ends of one group and in another group.
    // Removing it must leave no references, maintain order, and drop the empty group.
    grp1_objs[0] = kLaserObjB;
    grp1_objs[1] = kLaserObjA;
    grp1_objs[2] = kLaserObjB;
    grp1_objs[3] = kLaserObjC;
    grp1_objs[4] = kLaserObjB;
    grp3_objs[0] = kLaserObjB;
    init_group32(pass0_groups + 1u * 32u, kTexGrpLasers, grp1_objs, 5);
    init_group32(pass0_groups + 3u * 32u, kTexGrpCorona, grp3_objs, 1);
    pass0_list[0] = 1;
    pass0_list[1] = 3;
    const int32_t two_groups = 2;
    std::memcpy(raw_list_hdrs + 0x14u, &two_groups, sizeof(two_groups));
    auto& cache = sched.particle_pass_cache();
    const auto duplicates = cache.capture_from_raw_passes(raw_grp_hdrs, raw_list_hdrs, 10u, 43u, 125);
    RV2_CHECK(duplicates.valid && duplicates.total_items == 6u);
    simulate_idle_clear();
    RV2_CHECK(cache.evict_object(kLaserObjB) == 4u);
    RV2_CHECK(cache.evict_object(kLaserObjB) == 0u);
    RV2_CHECK(cache.token().total_items == 2u && cache.cached_group_count_for_pass(0) == 1u);
    RV2_CHECK(cache.replay_into_raw_passes(raw_grp_hdrs, raw_list_hdrs, duplicates, 10u, 125));
    RV2_CHECK(grp1_objs[0] == kLaserObjA && grp1_objs[1] == kLaserObjC && !grp1_objs[2]);
    RV2_CHECK(!grp3_objs[0]);
    simulate_idle_clear();
    RV2_CHECK(cache.evict_object(kLaserObjA) == 1u);
    RV2_CHECK(cache.evict_object(kLaserObjC) == 1u);
    RV2_CHECK(cache.cached_group_count_for_pass(0) == 0u);
    RV2_CHECK(cache.replay_into_raw_passes(raw_grp_hdrs, raw_list_hdrs, duplicates, 10u, 125));
    RV2_CHECK(!grp1_objs[0] && !grp3_objs[0]);

    std::puts("[V21_PARTICLE_REPLAY] CPdxParticlePassList/PassGroups + SpriteGroups replay & O(1) 0-UAF eviction PASS");
}

// ============================================================================
// 10. V2.2 Uniform Every-Frame Full-Advancement Mode (`MTS_RV2_MIDTICK_LIGHT=0`)
//     Verifies:
//       - `alpha == 1.0f` across ALL `pos0`, `MidTick`, `Outer` & `Paused` frames
//         (both `compute_frame_step` and `notify_pos0_snapshot_published`, 0 phase lag).
//       - `0` fallback queue captures (`!should_capture_fallback_queues()`) and
//         `0` `dt` accumulation / clamping overhead (`!dt_tracker().is_enabled()`).
//       - `0` redundant 42,734-node (`5.47 MiB` x 2 = `10.94 MiB/frame`) copies via
//         `publish_bucket_metadata_for_overlap` (`worker_nodes_packed == 0`).
//       - Same-frame `TR_RENDER` `ID3D11CommandList` recording & hit during
//         `UpdateEngineSubsystems` (`~4 ms` CPU overlap), including dynamic mid-battle
//         bucket expansion (`93 -> 96` buckets), verified on Hardware + `--warp`!
// ============================================================================

struct UniformModeBackendCtx {
    com::Rv2ID3D11RenderTargetView*   rtv          = nullptr;
    com::Rv2Viewport                  viewport{};
    com::Rv2ID3D11VertexShader*       vs           = nullptr;
    com::Rv2ID3D11PixelShader*        ps           = nullptr;
    com::Rv2ID3D11InputLayout*        il           = nullptr;
    com::Rv2ID3D11RasterizerState*    rs           = nullptr;
    com::Rv2ID3D11Buffer*             vb           = nullptr;
    com::Rv2ID3D11Buffer*             ib           = nullptr;
    com::Rv2ID3D11Buffer*             cam_cb       = nullptr;
    com::Rv2ID3D11Buffer*             bucket_cb_b1 = nullptr;
    com::Rv2ID3D11ShaderResourceView* inst_srv     = nullptr;
    com::Rv2ID3D11Buffer*             indirect_buf = nullptr;
    DWORD                             main_tid     = 0u;
    bool                              expect_defer = false;
    std::atomic<uint32_t>             callbacks{0u};
    std::atomic<bool>                 contract_err{false};

    static HRESULT record_opaque(
        void*                        user_ctx,
        com::Rv2ID3D11DeviceContext* dctx,
        const Rv2PreparedFrame&      frame,
        uint32_t*                    io_draw_count) noexcept {
        auto* self = static_cast<UniformModeBackendCtx*>(user_ctx);
        if (!self || !dctx || frame.packed_buckets.empty()) {
            return E_INVALIDARG;
        }
        if (self->expect_defer && ::GetCurrentThreadId() == self->main_tid) {
            self->contract_err.store(true, std::memory_order_release);
            return E_FAIL;
        }
        // Must have copied ZERO `Rv2GpuPoseInput` nodes and pinned `alpha == 1.0f`!
        if (!frame.packed_instances.empty() ||
            frame.total_nodes != 42734u ||
            std::fabs(frame.camera_cb.cam_up_alpha.w - 1.0f) > 1e-6f) {
            self->contract_err.store(true, std::memory_order_release);
            return E_FAIL;
        }
        // Verify deterministic `(sort_key, bucket_id)` ordering of all buckets
        for (size_t i = 1u; i < frame.packed_buckets.size(); ++i) {
            const auto& prev = frame.packed_buckets[i - 1u];
            const auto& curr = frame.packed_buckets[i];
            const bool ordered = (prev.sort_key < curr.sort_key) ||
                                 (prev.sort_key == curr.sort_key && prev.bucket_id <= curr.bucket_id);
            if (!ordered) {
                self->contract_err.store(true, std::memory_order_release);
                return E_FAIL;
            }
        }

        const auto* vt = dctx->lpVtbl;
        com::Rv2ID3D11RenderTargetView* rtv = self->rtv;
        vt->OMSetRenderTargets(dctx, 1u, &rtv, nullptr);
        vt->RSSetViewports(dctx, 1u, &self->viewport);
        vt->IASetInputLayout(dctx, self->il);
        const uint32_t stride = 12u, offset = 0u;
        vt->IASetVertexBuffers(dctx, 0u, 1u, &self->vb, &stride, &offset);
        vt->IASetIndexBuffer(dctx, self->ib, com::d3d::kFmtR32Uint, 0u);
        vt->IASetPrimitiveTopology(dctx, com::d3d::kTopoTriangleList);
        vt->RSSetState(dctx, self->rs);
        vt->VSSetShader(dctx, self->vs, nullptr, 0u);
        vt->PSSetShader(dctx, self->ps, nullptr, 0u);
        vt->VSSetConstantBuffers(dctx, 0u, 1u, &self->cam_cb);
        vt->PSSetConstantBuffers(dctx, 0u, 1u, &self->cam_cb);
        vt->VSSetConstantBuffers(dctx, 1u, 1u, &self->bucket_cb_b1);
        vt->VSSetShaderResources(dctx, 0u, 1u, &self->inst_srv);

        uint32_t draws = 0u;
        for (size_t bi = 0u; bi < frame.packed_buckets.size(); ++bi) {
            const uint32_t bid = frame.packed_buckets[bi].bucket_id;
            vt->DrawIndexedInstancedIndirect(
                dctx,
                self->indirect_buf,
                bid * static_cast<uint32_t>(sizeof(Rv2DrawIndexedInstancedArgs)));
            ++draws;
        }
        if (io_draw_count) {
            *io_draw_count += draws;
        }
        self->callbacks.fetch_add(1u, std::memory_order_relaxed);
        return S_OK;
    }
};

void test_v22_uniform_every_frame_mode(
    com::Rv2ID3D11Device*        dev,
    com::Rv2ID3D11DeviceContext* imm_ctx,
    bool                         is_warp) {
    Rv2Config cfg{};
    cfg.enable            = true;
    cfg.pipeline          = true;
    cfg.midtick_light     = false; // V2.2 Golden Path: `MTS_RV2_MIDTICK_LIGHT=0`!
    cfg.deferred_ctx      = true;
    cfg.stage_timing      = true;
    cfg.max_scene_nodes   = 65536u;
    cfg.max_scene_buckets = 256u;
    cfg.max_spawn_events  = 4096u;

    Rv2PipelineController ctrl;
    RV2_CHECK(ctrl.initialize(cfg, true));
    RV2_CHECK(ctrl.attach_device(dev, false));

    auto& sched = ctrl.midtick_scheduler();
    RV2_CHECK(!sched.is_midtick_light_enabled());
    RV2_CHECK(!sched.should_capture_fallback_queues());
    RV2_CHECK(!sched.dt_tracker().is_enabled());

    // 1. Verify `alpha == 1.0f` across 24 mixed `pos0`, `MidTick1`, `MidTick2`, `Outer` & `Paused` frames
    {
        constexpr int64_t kFrmQpc = 350000LL; // 35.0 ms uniform frame cadence
        int64_t  now_qpc  = 5000000LL;
        uint64_t snap_seq = 0u;

        for (uint32_t sub = 0u; sub < 6u; ++sub) {
            for (uint32_t ord = 0u; ord < 4u; ++ord) {
                now_qpc += kFrmQpc;
                const bool is_outer  = (ord == 3u);
                const bool is_paused = (sub == 3u);

                Rv2MidTickGateInput gate{};
                gate.rv2_enable             = true;
                gate.rv2_pipeline           = true;
                gate.rv2_midtick_light      = true; // Even if gate input sets true, scheduler mode=false MUST reject!
                gate.num_players            = 1;
                gate.midtick_flag_a         = is_outer ? 0u : 1u;
                gate.midtick_flag_b         = is_outer ? 0u : 1u;
                gate.b_outer_loop           = is_outer ? 1u : 0u;
                gate.viewed_system_id       = 125;
                gate.is_paused              = is_paused ? 1u : 0u;
                gate.has_completed_snap     = (snap_seq > 0u);
                gate.current_scene_gen      = ctrl.current_scene_gen();
                gate.snapshot_scene_gen     = ctrl.current_scene_gen();
                gate.snapshot_viewed_sys    = 125;
                gate.same_subtick_or_paused = (ord > 0u) || is_paused;

                const Rv2InterpolationStep st = sched.compute_frame_step(
                    gate, now_qpc, snap_seq, now_qpc - 10000LL, 77u);
                RV2_CHECK(!st.use_midtick_light);
                RV2_CHECK(st.alpha == 1.0f);
                RV2_CHECK((st.camera_flags & kRv2CamFlagMidTickInterp) == 0u);
                if (is_paused) {
                    RV2_CHECK(st.dt_sim == 0.0f);
                    RV2_CHECK((st.camera_flags & kRv2CamFlagPaused) != 0u);
                }

                // Every frame runs `CShipGraphicsManager::Update` and publishes a fresh snapshot
                ++snap_seq;
                const float pub_alpha = sched.notify_pos0_snapshot_published(snap_seq, now_qpc + 5000LL);
                RV2_CHECK(pub_alpha == 1.0f);
                RV2_CHECK(sched.last_rendered_alpha() == 1.0f);
            }
        }
        RV2_CHECK(sched.midtick_light_frames() == 0u);
        RV2_CHECK(sched.full_frames() == 24u);
        // Zero fallback queue captures performed
        RV2_CHECK(!sched.fallback_cache().token().valid);
        RV2_CHECK(!sched.particle_pass_cache().token().valid);
        RV2_CHECK(!sched.sprite_pass_cache().token().valid);
    }

    // 2. Verify `Rv2DtConservationTracker` 100% zero-overhead passthrough when `!cfg.midtick_light`
    {
        auto& dtt = sched.dt_tracker();
        float dt_r = 0.038f, dt_s = 0.038f;
        double dt_p = 0.038;
        float sub_p = 0.038f;
        RV2_CHECK(!dtt.filter_ship_mgr_dt(true, false, &dt_r, &dt_s));
        RV2_CHECK(!dtt.filter_particle_mgr_dt(true, false, &dt_p));
        RV2_CHECK(!dtt.filter_particle_p1_sub_dt(true, false, &sub_p));
        RV2_CHECK(dt_r == 0.038f && dt_s == 0.038f && dt_p == 0.038 && sub_p == 0.038f);

        // Even large Fastest-speed `dt > 0.5s` or `is_paused == true` passes untouched (`0` clamps, `0` flushes)
        float big_r = 0.85f, big_s = 0.040f;
        double big_p = 0.85;
        RV2_CHECK(!dtt.filter_ship_mgr_dt(false, false, &big_r, &big_s));
        RV2_CHECK(!dtt.filter_particle_mgr_dt(false, false, &big_p));
        RV2_CHECK(big_r == 0.85f && big_s == 0.040f && big_p == 0.85);
        RV2_CHECK(dtt.ship_skips() == 0u && dtt.ship_flushes() == 0u);
        RV2_CHECK(dtt.particle_skips() == 0u && dtt.particle_flushes() == 0u);
        RV2_CHECK(dtt.clamp_events() == 0u && dtt.accum_particle_dt() == 0.0);
    }

    // 3. Setup pure-COM D3D11 offscreen target & GPU-resident IndirectArgs/Instances (emulating `Rv2GpuSceneRenderer`)
    constexpr uint32_t kRtW = 64u;
    constexpr uint32_t kRtH = 64u;
    TestTexture2DDesc rt_desc{};
    rt_desc.Width     = kRtW;
    rt_desc.Height    = kRtH;
    rt_desc.Format    = com::d3d::kFmtR8G8B8A8Unorm;
    rt_desc.Usage     = com::d3d::kUsageDefault;
    rt_desc.BindFlags = com::d3d::kBindRenderTarget;

    com::Rv2ComPtr<TestID3D11Texture2D>           rt_tex;
    com::Rv2ComPtr<com::Rv2ID3D11RenderTargetView> rtv;
    RV2_CHECK(SUCCEEDED(test_create_texture2d(dev, rt_desc, rt_tex.put())));
    RV2_CHECK(SUCCEEDED(test_create_rtv(dev, rt_tex.get(), rtv.put())));

    com::Rv2ComPtr<com::Rv2ID3D11VertexShader> vs;
    com::Rv2ComPtr<com::Rv2ID3D11PixelShader>  ps;
    RV2_CHECK(SUCCEEDED(com::create_vertex_shader(
        dev, com::Rv2DxbcBlobView{ kTestBucketVsDxbc, sizeof(kTestBucketVsDxbc) }, vs)));
    RV2_CHECK(SUCCEEDED(com::create_pixel_shader(
        dev, com::Rv2DxbcBlobView{ kTestBucketPsDxbc, sizeof(kTestBucketPsDxbc) }, ps)));

    const com::Rv2InputElementDesc il_elem{
        "POSITION", 0u, com::d3d::kFmtR32G32B32Float, 0u, 0u, com::d3d::kInputPerVertexData, 0u
    };
    com::Rv2ComPtr<com::Rv2ID3D11InputLayout> il;
    RV2_CHECK(SUCCEEDED(dev->lpVtbl->CreateInputLayout(
        dev, &il_elem, 1u, kTestBucketVsDxbc, sizeof(kTestBucketVsDxbc), il.put())));

    const float quad_verts[12] = {
        -0.15f, -0.15f, 0.0f,
        -0.15f,  0.15f, 0.0f,
         0.15f,  0.15f, 0.0f,
         0.15f, -0.15f, 0.0f,
    };
    const uint32_t quad_indices[6] = { 0u, 1u, 2u, 0u, 2u, 3u };

    com::Rv2BufferDesc vb_desc{};
    vb_desc.ByteWidth = sizeof(quad_verts);
    vb_desc.Usage     = com::d3d::kUsageImmutable;
    vb_desc.BindFlags = com::d3d::kBindVertexBuffer;
    com::Rv2SubresourceData vb_init{ quad_verts, 0u, 0u };
    com::Rv2ComPtr<com::Rv2ID3D11Buffer> vb;
    RV2_CHECK(SUCCEEDED(dev->lpVtbl->CreateBuffer(dev, &vb_desc, &vb_init, vb.put())));

    com::Rv2BufferDesc ib_desc{};
    ib_desc.ByteWidth = sizeof(quad_indices);
    ib_desc.Usage     = com::d3d::kUsageImmutable;
    ib_desc.BindFlags = com::d3d::kBindIndexBuffer;
    com::Rv2SubresourceData ib_init{ quad_indices, 0u, 0u };
    com::Rv2ComPtr<com::Rv2ID3D11Buffer> ib;
    RV2_CHECK(SUCCEEDED(dev->lpVtbl->CreateBuffer(dev, &ib_desc, &ib_init, ib.put())));

    com::Rv2RasterizerDesc rs_desc{};
    rs_desc.FillMode = 3u;
    rs_desc.CullMode = 1u;
    com::Rv2ComPtr<com::Rv2ID3D11RasterizerState> rs;
    RV2_CHECK(SUCCEEDED(dev->lpVtbl->CreateRasterizerState(dev, &rs_desc, rs.put())));

    const uint32_t zero_cb1[4] = { 0u, 0u, 0u, 0u };
    com::Rv2BufferDesc cb1_desc{};
    cb1_desc.ByteWidth = 16u;
    cb1_desc.Usage     = com::d3d::kUsageImmutable;
    cb1_desc.BindFlags = com::d3d::kBindConstantBuffer;
    com::Rv2SubresourceData cb1_init{ zero_cb1, 0u, 0u };
    com::Rv2ComPtr<com::Rv2ID3D11Buffer> zero_b1;
    RV2_CHECK(SUCCEEDED(dev->lpVtbl->CreateBuffer(dev, &cb1_desc, &cb1_init, zero_b1.put())));

    // Populate GPU camera CB + 3 compacted instances @ exact `alpha = 1.0f` positions (-0.5, 0.0, +0.5)
    // and 128-slot IndirectArgs buffer (Bucket 0 draws all 3 instances; Buckets 1..95 have 0 instances,
    // exercising all 93 -> 96 recorded `DrawIndexedInstancedIndirect` commands on GPU!).
    const Rv2GpuCameraCB cam_cb = make_identity_camera();
    imm_ctx->lpVtbl->UpdateSubresource(imm_ctx, ctrl.gpu_camera_cb(), 0u, nullptr, &cam_cb, 0u, 0u);

    Rv2GpuSceneInstance gpu_insts[3]{};
    // Inst 0: RED @ x = -0.5 -> pixel (16, 32)
    gpu_insts[0].world_r0      = { 1.0f, 0.0f, 0.0f, -0.5f };
    gpu_insts[0].world_r1      = { 0.0f, 1.0f, 0.0f,  0.0f };
    gpu_insts[0].world_r2      = { 0.0f, 0.0f, 1.0f,  0.5f };
    gpu_insts[0].primary_color = { 1.0f, 0.0f, 0.0f,  1.0f };
    // Inst 1: GREEN @ exact `curr_pos` x = 0.0 (`alpha == 1.0f`, NOT `prev_pos`) -> pixel (32, 32)
    gpu_insts[1]               = gpu_insts[0];
    gpu_insts[1].world_r0.w    = 0.0f;
    gpu_insts[1].primary_color = { 0.0f, 1.0f, 0.0f,  1.0f };
    // Inst 2: BLUE @ exact `curr_pos` x = +0.5 -> pixel (48, 32)
    gpu_insts[2]               = gpu_insts[0];
    gpu_insts[2].world_r0.w    = 0.5f;
    gpu_insts[2].primary_color = { 0.0f, 0.0f, 1.0f,  1.0f };

    const com::Rv2Box inst_box{ 0u, 0u, 0u, static_cast<uint32_t>(sizeof(gpu_insts)), 1u, 1u };
    imm_ctx->lpVtbl->UpdateSubresource(
        imm_ctx, ctrl.gpu_instance_buffer(), 0u, &inst_box, gpu_insts, 0u, 0u);

    std::vector<Rv2DrawIndexedInstancedArgs> ind_slab(256u, Rv2DrawIndexedInstancedArgs{});
    ind_slab[0].index_count_per_instance = 6u;
    ind_slab[0].instance_count           = 3u;
    imm_ctx->lpVtbl->UpdateSubresource(
        imm_ctx, ctrl.gpu_indirect_args_buffer(), 0u, nullptr, ind_slab.data(), 0u, 0u);

    const bool has_native_cl = (ctrl.stats().active_record_mode == Rv2RecordMode::DeferredCommandList);
    if (!is_warp) {
        RV2_CHECK(has_native_cl);
    }

    UniformModeBackendCtx bctx{};
    bctx.rtv          = rtv.get();
    bctx.viewport     = { 0.0f, 0.0f, static_cast<float>(kRtW), static_cast<float>(kRtH), 0.0f, 1.0f };
    bctx.vs           = vs.get();
    bctx.ps           = ps.get();
    bctx.il           = il.get();
    bctx.rs           = rs.get();
    bctx.vb           = vb.get();
    bctx.ib           = ib.get();
    bctx.cam_cb       = ctrl.gpu_camera_cb();
    bctx.bucket_cb_b1 = zero_b1.get();
    bctx.inst_srv     = ctrl.gpu_instance_srv();
    bctx.indirect_buf = ctrl.gpu_indirect_args_buffer();
    bctx.main_tid     = ::GetCurrentThreadId();
    bctx.expect_defer = has_native_cl;

    Rv2RenderBackendCallbacks cbs{};
    cbs.user_ctx           = &bctx;
    cbs.record_opaque_pass = &UniformModeBackendCtx::record_opaque;
    ctrl.set_render_backend_callbacks(cbs);
    ctrl.reset_telemetry();

    // 4. Build full 42,734-node (`5.47 MiB`) + 93-bucket `Rv2SceneSnapshot` (exact `fleet6302 / sys=125` scale!)
    Rv2SceneSnapshot full_snap{};
    full_snap.viewed_system_id   = 125;
    full_snap.zoom_step          = 3;
    full_snap.root_node_count    = 6302u;
    full_snap.camera             = cam_cb;
    full_snap.nodes.resize(42734u);
    full_snap.nodes[0].curr_pos_scale = { -0.5f, 0.0f, 0.5f, 1.0f };
    full_snap.nodes[0].flags          = kRv2NodeFlagRoot | kRv2NodeFlagVisible;
    full_snap.buckets.resize(93u);
    for (uint32_t b = 0u; b < 93u; ++b) {
        full_snap.buckets[b].bucket_id   = b;
        full_snap.buckets[b].index_count = 6u;
        // Reverse sort_key to prove worker sorts deterministically before recording
        full_snap.buckets[b].sort_key    = 1000u - b;
    }

    const int64_t freq         = rv2_qpc_freq();
    const int64_t subsys_dt    = (freq * 4500LL) / 1000000LL; // ~4.5 ms `UpdateEngineSubsystems` window
    constexpr uint32_t kFrames = 16u;
    uint32_t same_frame_cl_hits = 0u;

    const float clear_black[4] = { 0.0f, 0.0f, 0.0f, 0.0f };
    test_clear_rtv(imm_ctx, rtv.get(), clear_black);

    for (uint32_t f = 1u; f <= kFrames; ++f) {
        // Mid-battle dynamic ship class arrival on frame 8: bucket table expands 93 -> 96!
        if (f == 8u) {
            for (uint32_t extra = 93u; extra < 96u; ++extra) {
                Rv2GpuBucketDesc bd{};
                bd.bucket_id   = extra;
                bd.index_count = 6u;
                bd.sort_key    = 1000u - extra;
                full_snap.buckets.push_back(bd);
            }
        }
        const uint32_t expected_buckets = static_cast<uint32_t>(full_snap.buckets.size());
        // Frame 8 replaces bindings. Frame 12 changes target with the same bindings.
        const uint64_t target = f < 12u ? 100u : 101u;
        full_snap.opaque_pass = {target, expected_buckets};
        const bool     in_midtick       = ((f % 4u) != 0u);
        const bool     is_paused        = (f == 12u);

        full_snap.clock.date_ticks = 64536000 + static_cast<int32_t>(f / 4u);
        full_snap.clock.subtick    = static_cast<int32_t>((f / 4u) % 10u);
        full_snap.clock.dt_real    = 0.038f;

        // `on_ship_mgr_end_frame`: start `UpdateEngineSubsystems` QPC overlap bracket and publish
        // bucket metadata (`0` bytes of the `5.47 MiB` `full_snap.nodes` copied!)
        const int64_t t_sub_begin = rv2_qpc_now();
        ctrl.begin_sim_slice(t_sub_begin);
        const auto before_prewarm = ctrl.midtick_scheduler().estimated_subtick_qpc();
        const uint64_t pub_seq = ctrl.publish_bucket_metadata_for_overlap(
            full_snap, /*interp_alpha=*/1.0f, is_paused, in_midtick, t_sub_begin);
        RV2_CHECK(ctrl.midtick_scheduler().estimated_subtick_qpc() == before_prewarm);
        RV2_CHECK(pub_seq == f);

        // Simulate `TR_0_MAIN` running `UpdateEngineSubsystems` (`UpdateAndCullQuadtree` ~1ms +
        // single-step `CPdxParticleMgr::Update` ~3.5ms = ~4.5ms) while `TR_RENDER` records the
        // 93/96-bucket `ID3D11CommandList` concurrently on CCD1!
        const int64_t target_end = t_sub_begin + subsys_dt;
        volatile uint64_t acc    = f;
        while (rv2_qpc_now() < target_end) {
            acc = acc * 2862933555777941757ULL + 3037000493ULL;
        }
        // Guarantee bounded determinism even under heavy OS scheduler contention on CI VMs
        if ((ctrl.stats().prepared_frames_built < f)) {
            RV2_CHECK(ctrl.drain_worker_bounded(1000u));
        }
        ctrl.end_sim_slice(rv2_qpc_now());

        // `RenderOpaquePass -> try_acquire_opaque_command_list`: MUST hit same-frame CL!
        if (has_native_cl) {
            Rv2PipelineController::AcquiredOpaqueCommandList acq{};
            Rv2FrameTelemetry rec{};
            RV2_CHECK(ctrl.acquire_prepared_opaque_cl(in_midtick, is_paused, &acq, &rec));
            RV2_CHECK(acq.fresh);
            RV2_CHECK(acq.cmd_list.get() != nullptr);
            RV2_CHECK(acq.snapshot_seq == pub_seq);
            RV2_CHECK(acq.opaque_pass.matches(target, expected_buckets));
            RV2_CHECK(!acq.opaque_pass.matches(target + 1u, expected_buckets));
            RV2_CHECK(!acq.opaque_pass.matches(target, expected_buckets + 1u));
            RV2_CHECK(acq.recorded_draws == expected_buckets);
            RV2_CHECK(rec.total_nodes == 42734u);
            RV2_CHECK(rec.worker_end_qpc > rec.worker_begin_qpc);

            com::Rv2SavedContextState guard{};
            guard.capture(imm_ctx);
            imm_ctx->lpVtbl->ExecuteCommandList(imm_ctx, acq.cmd_list.get(), 0);
            guard.restore(imm_ctx);
            ++same_frame_cl_hits;
        } else {
            Rv2FrameTelemetry rec{};
            RV2_CHECK(ctrl.submit_prepared_frame(imm_ctx, nullptr, in_midtick, 1.0f, 0.038f, is_paused, &rec));
            RV2_CHECK(rec.total_nodes == 42734u);
            RV2_CHECK(rec.bucket_draws == expected_buckets);
            ++same_frame_cl_hits;
        }
    }

    RV2_CHECK(!bctx.contract_err.load(std::memory_order_acquire));
    RV2_CHECK(same_frame_cl_hits == kFrames);

    const Rv2PipelineStats st  = ctrl.stats();
    const Rv2OverlapSummary ov = ctrl.compute_timeline_overlap_summary();
    RV2_CHECK(st.bucket_only_publishes == kFrames);
    RV2_CHECK(st.worker_nodes_packed == 0u); // 0 of 42,734 * 16 = 683,744 nodes copied or CPU-packed!
    RV2_CHECK(st.ring_overflow_drops == 0u);
    RV2_CHECK(ov.frame_count == kFrames);
    RV2_CHECK(ov.total_worker_qpc > 0);
    RV2_CHECK(ov.per_frame_overlap_qpc > 0);

    // Verify rendered pixels from `ExecuteCommandList` match exact `alpha == 1.0f` positions!
    const uint32_t px_left   = read_rt_pixel(dev, imm_ctx, rt_tex.get(), kRtW, kRtH, 16u, 32u);
    const uint32_t px_center = read_rt_pixel(dev, imm_ctx, rt_tex.get(), kRtW, kRtH, 32u, 32u);
    const uint32_t px_right  = read_rt_pixel(dev, imm_ctx, rt_tex.get(), kRtW, kRtH, 48u, 32u);
    const uint32_t px_corner = read_rt_pixel(dev, imm_ctx, rt_tex.get(), kRtW, kRtH, 2u,  2u);
    RV2_CHECK(px_left   == 0xFF0000FFu);
    RV2_CHECK(px_center == 0xFF00FF00u);
    RV2_CHECK(px_right  == 0xFFFF0000u);
    RV2_CHECK(px_corner == 0x00000000u);

    std::printf(
        "[V22_UNIFORM_%s] frames=%u same_frame_cl_hits=%u/%u bkt_only_pub=%llu nodes_copied=%llu "
        "worker_ms=%.3f overlap_pct=%.1f%% buckets=93->96 alpha=1.0 PASS\n",
        is_warp ? "WARP" : "HW",
        kFrames,
        same_frame_cl_hits,
        kFrames,
        static_cast<unsigned long long>(st.bucket_only_publishes),
        static_cast<unsigned long long>(st.worker_nodes_packed),
        rv2_qpc_to_ms(ov.total_worker_qpc, freq),
        ov.per_frame_overlap_pct);

    ctrl.shutdown(false, 2000u);
}

// ============================================================================
// 11. Iteration 1 (`iter1`) Ship-Motion, Particle-Stagger & DayTick Glide Suite
//     Verifies:
//       - `Rv2NativeHullPoses` congruent-handle collision (`h=1836` & `h=5932` +
//         exact bucket-hash collision `h=1836` & `h=5933`), `evict_mesh` ABA &
//         tombstone probe-chain safety, pause C0 fixed-point (0 backward snap),
//         guarded full-frame 1.0f parity (no 0.25f rollback), and reset clearing.
//       - `refresh_alpha_at_render_begin` monotonicity & `pos0` prep-duration
//         lead anchoring (`max_pos0_lead_qpc = 0.35 * eff_est_qpc`).
//       - `defer_particles` off-`pos0` staggering (`allow_pos0_stagger = true`) +
//         100% IEEE-754 `double dt` conservation + `0` clamps.
//       - `est_daytick_qpc_` long-subtick (`subtick == 0` / `DailyUpdate`) glide
//         across `ord = 1..20` without clamping at `ord = 3` and without polluting
//         normal `est_subtick_qpc_`, plus clean reset on `invalidate_scene_caches`.
// ============================================================================

void test_iter1_motion_stagger_and_daytick() {
    constexpr int64_t kFreq = 10000000LL; // 10 MHz QPC

    // --- (A) Rv2NativeHullPoses: Congruent handles, ABA evict_mesh, Pause C0, Guarded Full 1.0f & Reset ---
    {
        static Rv2NativeHullPoses poses;
        alignas(16) uint8_t raw_queues[kRv2GfxMeshQueueCount * kRv2GfxMeshQueueStrideBytes]{};
        std::vector<Rv2GfxMeshQueueItem80> q0_items(8u);
        {
            const uintptr_t p = reinterpret_cast<uintptr_t>(q0_items.data());
            const int32_t cap = 8, cnt = 4;
            std::memcpy(raw_queues + 0x08u, &p,   sizeof(p));
            std::memcpy(raw_queues + 0x10u, &cap, sizeof(cap));
            std::memcpy(raw_queues + 0x14u, &cnt, sizeof(cnt));
        }

        // Handles 1836 (0x072C) & 5932 (0x172C = 1836 + 4096, congruent mod 4096!)
        // PLUS 5933 (0x172D: (0x172D ^ 0x1) & 0xFFF == 0x72C, exact hash bucket collision with 1836!)
        constexpr uint32_t  kH1    = 1836u;
        constexpr uint32_t  kH2    = 5932u;
        constexpr uint32_t  kH3    = 5933u;
        constexpr uintptr_t kRoot1 = 0x7FF610001000ULL;
        constexpr uintptr_t kRoot2 = 0x7FF610002000ULL;
        constexpr uintptr_t kRoot3 = 0x7FF610003000ULL;

        // Craft two mesh keys that hash to the EXACT same `meshes_` slot:
        // slot(k) = ((k >> 4) ^ (k >> 17)) & 16383. Adding (1ULL << 31) preserves (k >> 4) & 16383 and (k >> 17) & 16383!
        constexpr uintptr_t kMesh1 = 0x0000014000100010ULL;
        constexpr uintptr_t kMesh2 = kMesh1 + (1ULL << 31); // Exact `meshes_` bucket collision with kMesh1!
        constexpr uintptr_t kMesh3 = 0x0000014000200050ULL;
        static_assert((((kMesh1 >> 4u) ^ (kMesh1 >> 17u)) & 16383u) ==
                      (((kMesh2 >> 4u) ^ (kMesh2 >> 17u)) & 16383u));

        const float p1_f1[3] = { 10.0f,  0.0f, 0.0f };
        const float p2_f1[3] = { 20.0f, 10.0f, 0.0f };
        const float p3_f1[3] = { 30.0f, -5.0f, 0.0f };
        poses.begin(100u, false);
        poses.track(kH1, kRoot1, p1_f1, &kMesh1, 1u);
        poses.track(kH2, kRoot2, p2_f1, &kMesh2, 1u);
        poses.track(kH3, kRoot3, p3_f1, &kMesh3, 1u);
        RV2_CHECK(!poses.empty());
        RV2_CHECK(poses.advance(100u, 1.0f) == 1.0f);

        // Frame 101 (continuous GPU frame): all 3 colliding ships advance +10 on X
        const float p1_f2[3] = { 20.0f,  0.0f, 0.0f };
        const float p2_f2[3] = { 30.0f, 10.0f, 0.0f };
        const float p3_f2[3] = { 40.0f, -5.0f, 0.0f };
        poses.begin(101u, true);
        poses.track(kH1, kRoot1, p1_f2, &kMesh1, 1u);
        poses.track(kH2, kRoot2, p2_f2, &kMesh2, 1u);
        poses.track(kH3, kRoot3, p3_f2, &kMesh3, 1u);

        auto make_item = [](uintptr_t mobj, float wx, float wy) {
            Rv2GfxMeshQueueItem80 it{};
            it.mesh_idx    = 0;
            it.mesh_obj    = mobj;
            it.world_m[0]  = 1.0f;
            it.world_m[5]  = 1.0f;
            it.world_m[10] = 1.0f;
            it.world_m[15] = 1.0f;
            it.world_m[12] = wx;
            it.world_m[13] = wy;
            return it;
        };

        // Pause C0 fixed-point at alpha = 0.60f (passing scheduler's frozen 0.60f, NEVER 0.0f!)
        RV2_CHECK(std::fabs(poses.advance(101u, 0.60f) - 0.60f) < 1e-6f);
        Rv2GfxMeshQueueItem80 src1 = make_item(kMesh1, 20.0f,  0.0f);
        Rv2GfxMeshQueueItem80 src2 = make_item(kMesh2, 30.0f, 10.0f);
        Rv2GfxMeshQueueItem80 src3 = make_item(kMesh3, 40.0f, -5.0f);
        Rv2GfxMeshQueueItem80 out1 = src1, out2 = src2, out3 = src3;
        RV2_CHECK(poses.translate(101u, src1, out1) && std::fabs(out1.world_m[12] - 16.0f) < 1e-5f);
        RV2_CHECK(poses.translate(101u, src2, out2) && std::fabs(out2.world_m[12] - 26.0f) < 1e-5f);
        RV2_CHECK(poses.translate(101u, src3, out3) && std::fabs(out3.world_m[12] - 36.0f) < 1e-5f);

        // Guarded Native Frame: `start_native -> sample -> finish_native` MUST resolve ALL 3 colliding handles!
        const float p1_nat[3] = { 26.0f,  0.0f, 0.0f }; // from = 16.0 -> target = 26.0 (+10)
        const float p2_nat[3] = { 36.0f, 10.0f, 0.0f }; // from = 26.0 -> target = 36.0 (+10)
        const float p3_nat[3] = { 46.0f, -5.0f, 0.0f }; // from = 36.0 -> target = 46.0 (+10)
        poses.start_native();
        poses.sample(kH1, kRoot1, p1_nat);
        poses.sample(kH2, kRoot2, p2_nat);
        poses.sample(kH3, kRoot3, p3_nat);
        poses.finish_native();
        RV2_CHECK(poses.native());

        // Guarded Native FULL Frame parity: advancing to 1.0f (no hardcoded 0.25f rollback!) leaves
        // live 1.0f native queue matrices untouched (`draw_native == 0`) AND records `progress = 1.0f`
        // so the subsequent GPU recovery frame (seq 102) bakes `from == p*_nat` seamlessly!
        q0_items[0] = make_item(kMesh1, 26.0f,  0.0f);
        q0_items[1] = make_item(kMesh2, 36.0f, 10.0f);
        q0_items[2] = make_item(kMesh3, 46.0f, -5.0f);
        q0_items[3] = make_item(0x999900ULL, 99.0f, 0.0f);
        RV2_CHECK(poses.advance(101u, 1.0f) == 1.0f);
        RV2_CHECK(poses.draw_native(raw_queues) == 0u);
        RV2_CHECK(q0_items[0].world_m[12] == 26.0f && q0_items[1].world_m[12] == 36.0f && q0_items[2].world_m[12] == 46.0f);

        // Next GPU recovery frame (seq 102, continuous = false after guarded native frame, but `native_ == true`!):
        const float p1_rec[3] = { 36.0f,  0.0f, 0.0f };
        const float p2_rec[3] = { 46.0f, 10.0f, 0.0f };
        const float p3_rec[3] = { 56.0f, -5.0f, 0.0f };
        poses.begin(102u, false);
        poses.track(kH1, kRoot1, p1_rec, &kMesh1, 1u);
        poses.track(kH2, kRoot2, p2_rec, &kMesh2, 1u);
        poses.track(kH3, kRoot3, p3_rec, &kMesh3, 1u);
        RV2_CHECK(std::fabs(poses.advance(102u, 0.25f) - 0.25f) < 1e-6f);

        // At alpha = 0.25 on recovery frame 102, positions MUST be 26 + 0.25*(36-26) = 28.5, 38.5, 48.5!
        Rv2GfxMeshQueueItem80 r1 = make_item(kMesh1, 36.0f,  0.0f);
        Rv2GfxMeshQueueItem80 r2 = make_item(kMesh2, 46.0f, 10.0f);
        Rv2GfxMeshQueueItem80 r3 = make_item(kMesh3, 56.0f, -5.0f);
        out1 = r1; out2 = r2; out3 = r3;
        RV2_CHECK(poses.translate(102u, r1, out1) && std::fabs(out1.world_m[12] - 28.5f) < 1e-5f);
        RV2_CHECK(poses.translate(102u, r2, out2) && std::fabs(out2.world_m[12] - 38.5f) < 1e-5f);
        RV2_CHECK(poses.translate(102u, r3, out3) && std::fabs(out3.world_m[12] - 48.5f) < 1e-5f);

        // Destroy `kMesh1` (`~CPdxMeshObject` -> `evict_mesh(kMesh1)`):
        //   1. `kMesh1` (even if mimalloc reuses the exact pointer for a new mesh at x = -500!) MUST NOT translate (0 ABA!).
        //   2. `kMesh2` (which probed past `kMesh1`'s tombstone in the same hash bucket!) MUST STILL translate!
        poses.evict_mesh(kMesh1);
        Rv2GfxMeshQueueItem80 aba_reused = make_item(kMesh1, -500.0f, 77.0f);
        Rv2GfxMeshQueueItem80 aba_out    = aba_reused;
        RV2_CHECK(!poses.translate(102u, aba_reused, aba_out));
        RV2_CHECK(aba_out.world_m[12] == -500.0f && aba_out.world_m[13] == 77.0f);
        out2 = r2;
        RV2_CHECK(poses.translate(102u, r2, out2) && std::fabs(out2.world_m[12] - 38.5f) < 1e-5f);

        // Device reset / scene renderer reset (`notify_device_reset` -> `invalidate_scene_caches`) MUST clear native hull state!
        Rv2Config dcfg{};
        dcfg.enable        = true;
        dcfg.pipeline      = true;
        dcfg.midtick_light = true;
        Rv2PipelineController reset_ctrl;
        RV2_CHECK(reset_ctrl.initialize(dcfg, false));
        reset_ctrl.midtick_scheduler().attach_native_hull_poses(&poses);
        RV2_CHECK(!poses.empty());
        RV2_CHECK(reset_ctrl.notify_device_reset(nullptr, false, 100u));
        RV2_CHECK(poses.empty());
        out2 = r2;
        RV2_CHECK(!poses.translate(102u, r2, out2));
        RV2_CHECK(poses.draw_native(raw_queues) == 0u);
        reset_ctrl.shutdown(false, 500u);
    }

    // --- (B) `refresh_alpha_at_render_begin` Monotonicity & Heavy `pos0` Prep-Duration Lead Anchoring ---
    {
        Rv2MidTickScheduler sched(kFreq);
        // Warm subtick estimate to 200 ms (2,000,000 QPC ticks)
        int64_t t_qpc = 10000000LL;
        for (uint64_t s = 1u; s <= 12u; ++s) {
            sched.on_snapshot_observed(s, t_qpc, false);
            t_qpc += 2000000LL; // 200 ms
        }
        RV2_CHECK(sched.estimated_subtick_qpc() >= 1900000LL);

        Rv2MidTickGateInput g_pos0{};
        g_pos0.rv2_enable             = true;
        g_pos0.rv2_pipeline           = true;
        g_pos0.rv2_midtick_light      = false;
        g_pos0.num_players            = 1;
        g_pos0.viewed_system_id       = 125;
        g_pos0.has_completed_snap     = true;
        g_pos0.current_scene_gen      = 1u;
        g_pos0.snapshot_scene_gen     = 1u;
        g_pos0.snapshot_viewed_sys    = 125;
        g_pos0.same_subtick_or_paused = false;

        Rv2MidTickGateInput g_light = g_pos0;
        g_light.rv2_midtick_light      = true;
        g_light.midtick_flag_a         = 1u;
        g_light.midtick_flag_b         = 1u;
        g_light.same_subtick_or_paused = true;

        // Previous light frame rendered at `t_prev_render`
        const int64_t t_prev_render = t_qpc;
        sched.notify_render_begin_qpc(t_prev_render);

        // `pos0` starts evaluation only +10 ms after `t_prev_render`, so pre-prep `dt_frame` is tiny (10 ms -> alpha ~0.05),
        // BUT `pos0` then spends +50 ms in `ShipMgrUpdate + Quadtree` before `cb_on_idler_render_begin` (+60 ms total since `t_prev_render`)!
        const int64_t t_pos0_eval   = t_prev_render + 100000LL; // +10 ms
        const int64_t t_pos0_pub    = t_prev_render + 420000LL; // +42 ms
        const int64_t t_pos0_render = t_prev_render + 600000LL; // +60 ms
        (void)sched.compute_frame_step(g_pos0, t_pos0_eval, 12u, t_prev_render - 200000LL, 1u);
        (void)sched.notify_pos0_snapshot_published(13u, t_pos0_pub, false);
        const float a_pos0 = sched.refresh_alpha_at_render_begin(t_pos0_render, false);

        // 60 ms / ~196 ms ~= 0.306 (well above old 0.05..0.10 under-lead, and capped <= 0.35!)
        RV2_CHECK(a_pos0 >= 0.28f && a_pos0 <= 0.35f);

        // Subsequent light frames `ord = 1, 2, 3` every +25 ms at render begin MUST glide linearly without lurch!
        const float a_ord1 = [&]() {
            (void)sched.compute_frame_step(g_light, t_pos0_render + 220000LL, 13u, t_pos0_pub, 1u);
            return sched.refresh_alpha_at_render_begin(t_pos0_render + 250000LL, false);
        }();
        const float a_ord2 = [&]() {
            (void)sched.compute_frame_step(g_light, t_pos0_render + 470000LL, 13u, t_pos0_pub, 1u);
            return sched.refresh_alpha_at_render_begin(t_pos0_render + 500000LL, false);
        }();
        const float step_01 = a_ord1 - a_pos0;
        const float step_12 = a_ord2 - a_ord1;
        RV2_CHECK(a_ord1 > a_pos0 && a_ord2 > a_ord1);
        // Uniform slope: step_01 and step_12 MUST match within 1e-4 (zero `pos0 -> ord=1` velocity jump!)
        RV2_CHECK(std::fabs(step_01 - step_12) < 1e-4f);

        // Pause at `a_ord2` MUST hold exact C0 fixed-point at `refresh_alpha_at_render_begin` too!
        auto g_paused = g_light;
        g_paused.is_paused = 1u;
        (void)sched.compute_frame_step(g_paused, t_pos0_render + 800000LL, 13u, t_pos0_pub, 1u);
        const float a_paused = sched.refresh_alpha_at_render_begin(t_pos0_render + 820000LL, true);
        RV2_CHECK(a_paused == a_ord2);
    }

    // --- (C) `defer_particles` 110ms Light Cap + 220ms 1st-Full / 150ms 2nd-Full Stagger + 100% Double `dt` Conservation ---
    {
        Rv2DtConservationTracker tr(0.5);
        // 1. Warmup / `!allow_pos0_stagger` or `paused` on `!light` MUST NOT defer;
        //    and `!allow_pos0_stagger` on `light` keeps `interval_ms` (`160 ms`) verbatim!
        RV2_CHECK(!tr.defer_particles(false, false, 0.030, 160u, /*allow_pos0_stagger=*/false));
        RV2_CHECK(!tr.defer_particles(false, true,  0.030, 160u, /*allow_pos0_stagger=*/true));
        RV2_CHECK(tr.defer_particles(true,  false, 0.130, 160u, /*allow_pos0_stagger=*/false));
        RV2_CHECK(!tr.defer_particles(true, false, 0.165, 160u, /*allow_pos0_stagger=*/false));

        // 2. Steady-state `pos0` (`!light`, `allow_pos0_stagger = true`) below `220 ms` MUST stagger off `full_pos0`
        //    (keeping `p_sim = 0 ms` on normal full frames, even above `125 ms`!)
        double dt0 = 0.180;
        RV2_CHECK(!tr.last_full_deferred_particles());
        RV2_CHECK(tr.defer_particles(false, false, dt0, 160u, true));
        RV2_CHECK(tr.last_full_deferred_particles());
        RV2_CHECK(tr.filter_particle_mgr_dt(true, false, &dt0));
        RV2_CHECK(std::fabs(tr.accum_particle_dt() - 0.180) < 1e-12);

        // 3. Light frame `ord = 1` crossing `min(interval_sec, 0.110)` MUST flush & clear `last_full_deferred_particles_`!
        double dt_ord1 = 0.025;
        RV2_CHECK(!tr.defer_particles(true, false, dt_ord1, 160u, true));
        RV2_CHECK(!tr.filter_particle_mgr_dt(false, false, &dt_ord1));
        RV2_CHECK(!tr.last_full_deferred_particles());
        RV2_CHECK(std::fabs(dt_ord1 - 0.205) < 1e-12);
        RV2_CHECK(tr.accum_particle_dt() == 0.0 && tr.clamp_events() == 0u);

        // Verify exact `110 ms` light threshold (`0.105 < 0.110` defers, `0.115 >= 0.110` flushes)
        RV2_CHECK(tr.defer_particles(true,  false, 0.105, 160u, true));
        RV2_CHECK(!tr.defer_particles(true, false, 0.115, 160u, true));

        // 4. Gate 1 anti-stack invariant on consecutive full frames (`220 ms` 1st-full, `150 ms` 2nd-full):
        //    - 1st full frame >= 0.220 flushes immediately.
        //    - 1st full frame < 0.220 defers & arms `last_full_deferred_particles_ = true`.
        //    - 2nd consecutive full frame without intervening flush defers ONLY while `< 0.150`, and flushes at `>= 0.150`!
        RV2_CHECK(!tr.defer_particles(false, false, 0.225, 160u, true)); // `>= 0.220` on 1st full -> MUST FLUSH!
        RV2_CHECK(!tr.last_full_deferred_particles());
        double d_f1 = 0.080;
        RV2_CHECK(tr.defer_particles(false, false, d_f1, 160u, true)); // 1st full (`0.080 < 0.220`) -> defers
        RV2_CHECK(tr.filter_particle_mgr_dt(true, false, &d_f1));
        double d_f2a = 0.040;
        RV2_CHECK(tr.defer_particles(false, false, d_f2a, 160u, true)); // 2nd full (`0.120 < 0.150`) -> still safe to defer
        RV2_CHECK(tr.filter_particle_mgr_dt(true, false, &d_f2a));
        double d_f2b = 0.035;
        RV2_CHECK(!tr.defer_particles(false, false, d_f2b, 160u, true)); // 3rd full (`0.155 >= 0.150` with flag set!) -> MUST FLUSH!
        RV2_CHECK(!tr.filter_particle_mgr_dt(false, false, &d_f2b));
        RV2_CHECK(!tr.last_full_deferred_particles());
        RV2_CHECK(std::fabs(d_f2b - 0.155) < 1e-12);

        // 5. 1,500-frame randomized mixed `pos0` + `ord=1..6` cadence with off-`pos0` staggering:
        //    verify 100% double `dt` conservation (< 1e-12 error) and 0 clamps!
        Rv2DtConservationTracker sim_tr(0.5);
        double truth_dt = 0.0;
        double flushed_dt = 0.0;
        uint32_t rng = 0x51A66E21u;
        uint32_t pos0_defers = 0u;
        uint32_t light_flushes = 0u;
        for (uint32_t f = 0u; f < 1500u; ++f) {
            rng ^= rng << 13u;
            rng ^= rng >> 17u;
            rng ^= rng << 5u;
            const bool is_last = (f == 1499u);
            const bool is_light = !is_last && ((f % 4u) != 0u);
            const double raw_dt = 0.015 + static_cast<double>(rng & 0xFFu) * (0.020 / 255.0);
            truth_dt += raw_dt;

            double io_dt = raw_dt;
            const bool skip = is_last
                ? false
                : sim_tr.defer_particles(is_light, false, io_dt, 160u, /*allow_pos0_stagger=*/(f > 0u));
            if (!is_light && skip) ++pos0_defers;
            if (is_light && !skip) ++light_flushes;
            const bool did_skip = sim_tr.filter_particle_mgr_dt(skip, false, &io_dt);
            RV2_CHECK(did_skip == skip);
            if (!did_skip) {
                flushed_dt += io_dt;
            }
        }
        RV2_CHECK(pos0_defers > 200u);
        RV2_CHECK(light_flushes > 200u);
        RV2_CHECK(sim_tr.clamp_events() == 0u);
        RV2_CHECK(std::fabs(flushed_dt - truth_dt) < 1e-11);

        // 6. [MAJOR-02] Default `MTS_RV2_PARTICLE_STEP_MS == 0` (`interval_ms == 0u`) with
        //    `allow_pos0_stagger == true` MUST NEVER defer `!light` (`pos0`) frames across
        //    subsequent long subticks (preventing 0.50s `clamp_events_` accumulation loss!).
        Rv2DtConservationTracker zero_step_tr(0.5);
        double truth_zero_dt = 0.0;
        double flushed_zero_dt = 0.0;
        for (uint32_t cycle = 0u; cycle < 8u; ++cycle) {
            for (uint32_t lf = 0u; lf < 18u; ++lf) {
                double ldt = 0.025;
                truth_zero_dt += ldt;
                const bool lskip = zero_step_tr.defer_particles(true, false, ldt, /*interval_ms=*/0u, /*allow_pos0_stagger=*/true);
                RV2_CHECK(lskip);
                RV2_CHECK(zero_step_tr.filter_particle_mgr_dt(lskip, false, &ldt));
            }
            double pdt = 0.030;
            truth_zero_dt += pdt;
            const bool pskip = zero_step_tr.defer_particles(false, false, pdt, /*interval_ms=*/0u, /*allow_pos0_stagger=*/true);
            RV2_CHECK(!pskip);
            RV2_CHECK(!zero_step_tr.filter_particle_mgr_dt(pskip, false, &pdt));
            flushed_zero_dt += pdt;
        }
        RV2_CHECK(zero_step_tr.clamp_events() == 0u);
        RV2_CHECK(std::fabs(flushed_zero_dt - truth_zero_dt) < 1e-12);
    }

    // --- (D) Unified Snapshot-to-Snapshot EWMA (`est_snap_cycle_qpc_` [40..450ms]) Eliminating `st==0`/`st==4` Spring-Coiling ---
    {
        Rv2MidTickScheduler sched(kFreq);
        int64_t t_qpc = 20000000LL;
        uint64_t seq = 1u;

        // Warm 12 normal subticks (`subtick 1..12`) of 190 ms each (1,900,000 QPC ticks — exact live `vis_iter1r2` cadence!)
        for (int st = 1; st <= 12; ++st) {
            sched.on_snapshot_observed(seq++, t_qpc, /*is_day_boundary=*/false, /*is_ai_subtick=*/false);
            t_qpc += 1900000LL; // +190 ms
        }
        RV2_CHECK(sched.estimated_subtick_qpc() >= 1700000LL && sched.estimated_subtick_qpc() <= 1950000LL);
        RV2_CHECK(sched.estimated_snapshot_cycle_qpc() >= 1700000LL && sched.estimated_snapshot_cycle_qpc() <= 1950000LL);

        // Day 2 `subtick == 0` (`DailyUpdate`, 760 ms total) runs with 4 intra-subtick `ship_pose_cap_s` refreshes
        // spaced 190 ms apart! Verify:
        //   1. `est_daytick_qpc_` records true 760 ms daytick duration on exit to `subtick == 1`,
        //      while `est_subtick_qpc_` stays ~190 ms (0 daily spike pollution!).
        //   2. Inside EVERY 190 ms refresh window of `subtick == 0`, `alpha` glides smoothly up to
        //      `~0.85..1.0` instead of starving at `0.24` (0 spring-coiling!).
        Rv2MidTickGateInput g_pos0{};
        g_pos0.rv2_enable             = true;
        g_pos0.rv2_pipeline           = true;
        g_pos0.rv2_midtick_light      = false;
        g_pos0.num_players            = 1;
        g_pos0.viewed_system_id       = 125;
        g_pos0.has_completed_snap     = true;
        g_pos0.current_scene_gen      = 1u;
        g_pos0.snapshot_scene_gen     = 1u;
        g_pos0.snapshot_viewed_sys    = 125;
        g_pos0.is_day_boundary        = true;
        g_pos0.ease_late_pose         = true;

        auto g_light = g_pos0;
        g_light.rv2_midtick_light      = true;
        g_light.midtick_flag_a         = 1u;
        g_light.midtick_flag_b         = 1u;
        g_light.same_subtick_or_paused = true;

        const int64_t day_start_qpc = t_qpc;
        uint64_t cur_seq = seq - 1u;
        int64_t last_pub = t_qpc - 1900000LL;
        sched.notify_render_begin_qpc(t_qpc - 300000LL);

        for (int refresh_idx = 0; refresh_idx < 4; ++refresh_idx) {
            g_pos0.same_subtick_or_paused = (refresh_idx > 0);
            (void)sched.compute_frame_step(g_pos0, t_qpc, cur_seq, last_pub, 1u);
            cur_seq  = seq++;
            last_pub = t_qpc + 100000LL; // +10 ms publish
            (void)sched.notify_pos0_snapshot_published(cur_seq, last_pub, /*is_day_boundary=*/true, false);
            float prev_a = sched.refresh_alpha_at_render_begin(t_qpc + 200000LL, false);
            RV2_CHECK(prev_a >= 0.05f && prev_a <= 0.35f);

            // 4 light frames spaced 38 ms apart across the 190 ms snapshot refresh window
            int64_t lt = t_qpc + 200000LL;
            for (int ord = 1; ord <= 4; ++ord) {
                lt += 380000LL; // +38 ms
                (void)sched.compute_frame_step(g_light, lt - 10000LL, cur_seq, last_pub, 1u);
                const float a = sched.refresh_alpha_at_render_begin(lt, false);
                RV2_CHECK(a > prev_a);
                prev_a = a;
            }
            // End of 190 ms snapshot window MUST reach >= 0.85 (NEVER stuck at 0.24 spring-coil!)
            RV2_CHECK(prev_a >= 0.85f && prev_a <= 1.0f);
            t_qpc += 1900000LL; // +190 ms to next refresh / subtick
        }

        // Transition to `subtick == 1`: finalizes `est_daytick_qpc_` (~760 ms) while keeping `est_subtick_qpc_` ~190 ms!
        g_pos0.is_day_boundary        = false;
        g_pos0.same_subtick_or_paused = false;
        (void)sched.compute_frame_step(g_pos0, t_qpc, cur_seq, last_pub, 1u);
        cur_seq  = seq++;
        last_pub = t_qpc + 100000LL;
        (void)sched.notify_pos0_snapshot_published(cur_seq, last_pub, /*is_day_boundary=*/false, false);
        RV2_CHECK(std::llabs(sched.estimated_daytick_qpc() - (last_pub - (day_start_qpc + 100000LL))) < 1000LL);
        RV2_CHECK(sched.estimated_subtick_qpc() <= 2000000LL);

        // Same verification on `subtick == 4` (`UpdateAI`, 2x 195 ms snapshot windows = 390 ms + 315 ms = 705 ms):
        const int64_t ai_start_pub = last_pub + 1900000LL;
        t_qpc = ai_start_pub - 100000LL;
        for (int refresh_idx = 0; refresh_idx < 3; ++refresh_idx) {
            g_pos0.is_ai_subtick          = true;
            g_pos0.same_subtick_or_paused = (refresh_idx > 0);
            (void)sched.compute_frame_step(g_pos0, t_qpc, cur_seq, last_pub, 1u);
            cur_seq  = seq++;
            last_pub = t_qpc + 100000LL;
            (void)sched.notify_pos0_snapshot_published(cur_seq, last_pub, false, /*is_ai_subtick=*/true);
            float prev_a = sched.refresh_alpha_at_render_begin(t_qpc + 200000LL, false);
            int64_t lt = t_qpc + 200000LL;
            for (int ord = 1; ord <= 4; ++ord) {
                lt += 400000LL;
                (void)sched.compute_frame_step(g_light, lt - 10000LL, cur_seq, last_pub, 1u);
                const float a = sched.refresh_alpha_at_render_begin(lt, false);
                RV2_CHECK(a >= prev_a);
                prev_a = a;
            }
            RV2_CHECK(prev_a >= 0.85f && prev_a <= 1.0f);
            t_qpc += (refresh_idx < 2) ? 1950000LL : 3150000LL;
        }
        // Exit `subtick == 4` -> `subtick == 5` (`+705 ms` since `ai_start_pub`):
        g_pos0.is_ai_subtick          = false;
        g_pos0.same_subtick_or_paused = false;
        (void)sched.compute_frame_step(g_pos0, t_qpc, cur_seq, last_pub, 1u);
        cur_seq  = seq++;
        last_pub = t_qpc + 100000LL;
        (void)sched.notify_pos0_snapshot_published(cur_seq, last_pub, false, /*is_ai_subtick=*/false);
        RV2_CHECK(std::llabs(sched.estimated_ai_subtick_qpc() - 7050000LL) < 1000LL);
        RV2_CHECK(sched.estimated_subtick_qpc() <= 2000000LL);

        // Verify `[40 ms, 450 ms]` clamp on `est_snap_cycle_qpc_` & clean reset on `invalidate_scene_caches`
        sched.invalidate_scene_caches();
        RV2_CHECK(sched.estimated_snapshot_cycle_qpc() == 300000LL);
        RV2_CHECK(sched.estimated_daytick_qpc() == 3500000LL);
        RV2_CHECK(sched.estimated_ai_subtick_qpc() == 2500000LL);
        for (uint64_t k = 1u; k <= 20u; ++k) {
            sched.on_snapshot_observed(k, static_cast<int64_t>(k) * 10000000LL, false, false); // 1.0 s apart -> clamps at 450 ms!
        }
        RV2_CHECK(sched.estimated_snapshot_cycle_qpc() <= 4500000LL && sched.estimated_snapshot_cycle_qpc() >= 4400000LL);
    }

    {
        const auto n = static_cast<int32_t>(kDefaultFleetCutoff);
        RV2_CHECK(!rv2_above_cutoff(-1, n));
        RV2_CHECK(!rv2_above_cutoff(n - 1, n));
        RV2_CHECK(!rv2_above_cutoff(n, n));
        RV2_CHECK(rv2_above_cutoff(n + 1, n));
        RV2_CHECK(rv2_above_cutoff(1, 0));
        const uint32_t local[] = {0x12000001u, 0x01000003u};
        auto count = [&](uint32_t h) -> int32_t {
            if (h == local[0]) return n - 1;
            if (h == local[1]) return 1;
            return -1;
        };
        RV2_CHECK(rv2_system_ship_count(local, 2, count) == n);
        RV2_CHECK(rv2_system_ship_count(nullptr, 0, count) == 0);
        RV2_CHECK(rv2_system_ship_count(nullptr, 1, count) == -1);
        RV2_CHECK(rv2_system_ship_count(local, -1, count) == -1);
        RV2_CHECK(rv2_system_ship_count(local, 65537, count) == -1);
        RV2_CHECK(rv2_system_ship_count(local, 2, [](uint32_t) { return 0x00ffffff; }) == -1);
        const uint32_t stale = 0x22000001u;
        RV2_CHECK(rv2_system_ship_count(&stale, 1, count) == -1);
    }

    // --- (E) [ITER2 T5] `eval_active_midtick_pacing` Lifecycle (`ord==0` Arming, `alpha>=0.96f` Backoff & Disarm) ---
    {
        Rv2ActiveMidTickPacingInput p{};
        p.allow_arm            = true;
        p.is_tick_begin        = true;
        p.in_sim_tick          = true;
        p.midtick_light_cfg    = true;
        p.mp_blocked           = false;
        p.is_paused            = false;
        p.viewed_system_id     = 125;
        p.has_cached_full_snap = true;
        p.fb_caches_ready      = true;
        p.has_controller       = true;
        p.fallback_tripped     = false;
        p.window_active        = true;
        p.current_alpha        = 1.0f; // Residual `1.0f` from end of previous subtick!
        p.cfg_lead_us          = 3450u;
        p.cfg_target_period_us = kDefaultActiveMidTickTargetUs; // 20500 us

        // 1. Within budget, even a completed previous pose can arm the first opportunity.
        const auto d_begin = eval_active_midtick_pacing(p);
        RV2_CHECK(d_begin.lead_us == 3450u && d_begin.target_period_us == 20500u);

        // Sustained work on otherwise light frames cancels both early triggers.
        // Cover exact budget boundaries and recovery at non-default QPC rates.
        Rv2LightPrepBudget budget{};
        for (unsigned i = 0u; i < 3u; ++i) budget.observe(205000, 10000000, 20500u);
        RV2_CHECK(!budget.native_pacing);
        budget.observe(204999, 10000000, 20500u);
        RV2_CHECK(!budget.native_pacing && budget.streak == 0u);
        for (unsigned i = 0u; i < 4u; ++i) budget.observe(205000, 10000000, 20500u);
        RV2_CHECK(budget.native_pacing && budget.streak == 0u);
        {
            auto q = p;
            q.native_pacing = budget.native_pacing;
            const auto at_begin = eval_active_midtick_pacing(q);
            RV2_CHECK(at_begin.lead_us == 0u && at_begin.target_period_us == 0u);
            q.is_tick_begin = false;
            q.current_alpha = 0.20f;
            q.waiting_for_pose = true;
            const auto during = eval_active_midtick_pacing(q);
            RV2_CHECK(during.lead_us == 0u && during.target_period_us == 0u);
        }
        budget.observe(184499, 10000000, 20500u);
        RV2_CHECK(budget.native_pacing);
        budget.observe(184500, 10000000, 20500u);
        RV2_CHECK(budget.native_pacing && budget.streak == 0u);
        budget.observe(0, 10000000, 20500u);
        budget.observe(100, 0, 20500u);
        RV2_CHECK(budget.native_pacing && budget.streak == 0u);
        budget.observe(184499, 10000000, 20500u);
        budget.observe(184499, 10000000, 20500u);
        RV2_CHECK(!budget.native_pacing);
        for (unsigned i = 0u; i < 4u; ++i) budget.observe(24000, 1000000, 25000u);
        RV2_CHECK(!budget.native_pacing);
        for (unsigned i = 0u; i < 4u; ++i) budget.observe(24000, 1000000, 0u);
        RV2_CHECK(budget.native_pacing);
        budget.reset();
        RV2_CHECK(!budget.native_pacing && budget.streak == 0u);

        // 2. Mid-subtick (`is_tick_begin == false`) while `alpha < 0.96f` stays armed
        p.is_tick_begin = false;
        p.current_alpha = 0.72f;
        const auto d_mid = eval_active_midtick_pacing(p);
        RV2_CHECK(d_mid.lead_us == 3450u && d_mid.target_period_us == 20500u);

        // 3. Late-subtick (`!is_tick_begin && alpha >= 0.96f`) MUST back off to `0u` (vanilla 33.3 ms)!
        p.current_alpha = 0.96f;
        const auto d_late = eval_active_midtick_pacing(p);
        RV2_CHECK(d_late.lead_us == 0u && d_late.target_period_us == 0u);

        // 4. Pause, Galaxy Map (`viewed_sys = -1`), Minimized (`!window_active`), Multiplayer, or `sim_tick_end` MUST disarm!
        p.current_alpha = 0.45f;
        { auto q = p; q.is_paused = true;        RV2_CHECK(eval_active_midtick_pacing(q).target_period_us == 0u); }
        { auto q = p; q.viewed_system_id = -1;   RV2_CHECK(eval_active_midtick_pacing(q).target_period_us == 0u); }
        { auto q = p; q.window_active = false;   RV2_CHECK(eval_active_midtick_pacing(q).target_period_us == 0u); }
        { auto q = p; q.mp_blocked = true;       RV2_CHECK(eval_active_midtick_pacing(q).target_period_us == 0u); }
        { auto q = p; q.fb_caches_ready = false; RV2_CHECK(eval_active_midtick_pacing(q).target_period_us == 0u); }
        { auto q = p; q.allow_arm = false;       RV2_CHECK(eval_active_midtick_pacing(q).target_period_us == 0u); }
    }

    std::puts("[ITER2_SUITE] T5 20.5ms pacing + 0-spring-coil snapshot EWMA + 95ms/1-full anti-flash particle stagger PASS");
}

} // namespace

int main(int argc, char** argv) {
    try {
        bool prefer_warp = false;
        for (int i = 1; i < argc; ++i) {
            if (std::strcmp(argv[i], "--warp") == 0) {
                prefer_warp = true;
            }
        }

        // Verify `MTS_RV2_*` default-OFF contract first
        const Rv2Config def_cfg = load_rv2_config(true, false);
        RV2_CHECK(!def_cfg.enable && !def_cfg.any_active());
        const Rv2Config mp_cfg = load_rv2_config(true, true);
        RV2_CHECK(!mp_cfg.enable && !mp_cfg.any_active());
        const Rv2Config v314_cfg = load_rv2_config(false, false);
        RV2_CHECK(!v314_cfg.enable && !v314_cfg.any_active());
        RV2_CHECK(!def_cfg.fleet_cutoff && !mp_cfg.fleet_cutoff && !v314_cfg.fleet_cutoff);
        // Only the measured 9281 pipeline uses the configurable fleet gate.
        {
            RV2_CHECK(::SetEnvironmentVariableA("MTS_RV2_ENABLE", "1"));
            RV2_CHECK(::SetEnvironmentVariableA("MTS_RV2_PIPELINE", "1"));
            (void)::SetEnvironmentVariableA("MTS_RV2_SHIP_THRESHOLD", nullptr);
            RV2_CHECK(load_rv2_config(true, false).fleet_cutoff == kDefaultFleetCutoff);
            RV2_CHECK(::SetEnvironmentVariableA("MTS_RV2_SHIP_THRESHOLD", "555"));
            RV2_CHECK(load_rv2_config(true, false).fleet_cutoff == 555u);
            RV2_CHECK(!load_rv2_config(false, false).fleet_cutoff);
            RV2_CHECK(!load_rv2_config(true, true).fleet_cutoff);
            RV2_CHECK(::SetEnvironmentVariableA("MTS_RV2_SHIP_THRESHOLD", "0"));
            RV2_CHECK(!load_rv2_config(true, false).fleet_cutoff);
            RV2_CHECK(::SetEnvironmentVariableA("MTS_RV2_SHIP_THRESHOLD", nullptr));
            RV2_CHECK(::SetEnvironmentVariableA("MTS_RV2_PIPELINE", nullptr));
            RV2_CHECK(::SetEnvironmentVariableA("MTS_RV2_ENABLE", nullptr));
        }

        const Rv2WorkerTopologyInfo topo = plan_tr_render_topology(0u);
        std::printf(
            "[TOPOLOGY] logical=%u l3_groups=%u asym_l3=%d hybrid_pe=%d primary=0x%llX offload=0x%llX chosen=0x%llX prio=%d\n",
            topo.logical_processors,
            topo.l3_group_count,
            topo.is_asymmetric_l3 ? 1 : 0,
            topo.is_hybrid_pe ? 1 : 0,
            static_cast<unsigned long long>(topo.primary_mask),
            static_cast<unsigned long long>(topo.offload_mask),
            static_cast<unsigned long long>(topo.chosen_worker_mask),
            topo.chosen_thread_prio);

        // 1. 100,000-iteration concurrent stress test
        test_stress_100k_concurrent();

        // 2. MidTickRender lightweight scheduler, 4 guards & all 4 V2.1 fixes
        test_busy_worker_resets();
        test_event_reset_accounting();
        test_pose_clock();
        test_marker_clock();
        test_particle_substeps();
        test_fleet_icon_motion();
        test_midtick_scheduler_and_guards();
        test_v21_dt_conservation();
        test_guarded_ship_time();
        test_v21_outer_loop_dedup_and_drain_gate();
        test_v21_monotonic_c0_alpha_and_pause();
        test_v21_particle_pass_replay_and_eviction();

        // 3. Hardware (RTX 4080) or `--warp` D3D11 pure-COM DeferredContext + Fallback + QPC Overlap + COM Balance
        DynamicD3D11Loader loader;
        com::Rv2ComPtr<com::Rv2ID3D11Device>        dev;
        com::Rv2ComPtr<com::Rv2ID3D11DeviceContext> imm_ctx;
        bool actual_warp = false;
        RV2_CHECK(loader.create_device(prefer_warp, dev, imm_ctx, &actual_warp));

        com::Rv2FeatureDataThreading th{};
        RV2_CHECK(com::query_threading_support(dev.get(), th));
        std::printf(
            "[D3D11_DEVICE] mode=%s ConcurrentCreates=%d CommandLists=%d\n",
            actual_warp ? "WARP" : "HARDWARE",
            th.DriverConcurrentCreates,
            th.DriverCommandLists);

        // Native DeferredContext CommandList path (or auto-fallback if WARP driver reports CommandLists==0)
        verify_gpu_pipeline_render_pass(dev.get(), imm_ctx.get(), actual_warp, false);
        // Forced fallback PrepackagedPacketStream path (`DriverCommandLists == 0` simulation)
        verify_gpu_pipeline_render_pass(dev.get(), imm_ctx.get(), actual_warp, true);

        // Synthetic QPC Sim || TR_RENDER overlap timeline (>= 80.0%)
        const double ov_pct = test_synthetic_qpc_overlap_timeline(dev.get(), imm_ctx.get());
        RV2_CHECK(ov_pct >= 80.0);

        // V2.2 Uniform Every-Frame Full-Advancement Mode (`MTS_RV2_MIDTICK_LIGHT=0`)
        test_v22_uniform_every_frame_mode(dev.get(), imm_ctx.get(), actual_warp);

        // Iteration 1 (`iter1`) Ship-Motion, Off-pos0 Particle Stagger & DayTick Glide Suite
        test_iter1_motion_stagger_and_daytick();

        // Verify main device zero COM leak before lifecycle reset suite
        imm_ctx.reset();
        com::Rv2ID3D11Device* raw_main_dev = dev.detach();
        const ULONG main_rem_ref = raw_main_dev->lpVtbl->Release(raw_main_dev);
        RV2_CHECK(main_rem_ref == 0u);

        // Lifecycle transitions & multi-device reset COM balance
        test_lifecycle_and_com_balance(loader, prefer_warp);

        std::printf("[PASS] test_rv2_pipeline (%s) all checks passed!\n", actual_warp ? "WARP" : "HARDWARE");
        return 0;
    } catch (const std::exception& ex) {
        std::fprintf(stderr, "[FAIL] %s\n", ex.what());
        return 1;
    }
}
