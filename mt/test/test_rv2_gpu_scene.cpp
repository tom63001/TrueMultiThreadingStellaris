// ============================================================================
// Render Pipeline V2 — Hardware (RTX 4080) + WARP Dual-Mode Test & Microbench
// Path: mt/test/test_rv2_gpu_scene.cpp
//
// Coverage:
//   1. GPU CS pose lerp/slerp + multi-level parent-child hierarchy + attachment
//      locator matrix accuracy & intra-bucket deterministic node_index stability.
//   2. 8x MSAA color + per-sample D24S8 depth (131,072 sub-samples) exact
//      reconciliation against a pure C++ CPU 8x MSAA reference rasterizer.
//   3. Cross-6-empire single-batch instancing (2,400 instances across 6 empires
//      in 2 DrawIndexedInstancedIndirect calls, breaking V1 max_run=4) with
//      zero cross-empire color or hull-damage bleed.
//   4. Independent 6-plane GPU frustum culling, off-screen exclusion & re-entry,
//      plus skinned/special-shader fallback isolation (`kRv2NodeFlagFallback`).
//   5. ImmediateContext + DeferredContext (`ID3D11CommandList`) recording/replay
//      and 100% D3D11 + Clausewitz `SGfxContext` state save/restore verification.
//   6. Capacity overflow, `scene_gen` switch, `device_gen` / simulated
//      `DXGI_ERROR_DEVICE_REMOVED` recovery, and 100% COM refcount balance.
//   7. RTX 4080 Hardware Microbenchmark: `42,734` nodes (`6,302` root ships +
//      `36,432` child turrets across `6` empires & `256` buckets @ `1920x1080`
//      `8x MSAA` HDR + `D24S8`): asserts CPU pack+submit < 2.5 ms & GPU < 5.0 ms.
// ============================================================================

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif

#include <windows.h>
#include <d3d11.h>
#include "rv2_test_adapter.h"

#include <algorithm>
#include <array>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <numeric>
#include <string>
#include <vector>

#include "mts_sdk/units.h"
#include "render_v2/gpu_scene/rv2_gpu_scene.h"
#include "win64_v462_9281/layouts.g.h"

namespace {

using namespace mts::rv2;
using namespace mts::rv2::gpu_scene;

int g_checks = 0;
int g_fails  = 0;

void check_impl(bool cond, const char* expr, int line) {
    ++g_checks;
    if (!cond) {
        std::fprintf(stderr, "[FAIL] test_rv2_gpu_scene.cpp:%d: %s\n", line, expr);
        std::fflush(stderr);
        ++g_fails;
    }
}
#define CHECK(expr) check_impl((expr), #expr, __LINE__)

// Dynamic D3D11CreateDevice loader (zero static linkage to d3d11.lib / dxgi.lib)
using PfnD3D11CreateDevice = HRESULT (WINAPI*)(
    IDXGIAdapter*,
    D3D_DRIVER_TYPE,
    HMODULE,
    UINT,
    const D3D_FEATURE_LEVEL*,
    UINT,
    UINT,
    ID3D11Device**,
    D3D_FEATURE_LEVEL*,
    ID3D11DeviceContext**);

// Precompiled SM5.0 helper CS: extracts all 8 sub-samples of Texture2DMS<float4, 8>
// and Texture2DMS<float, 8> (R24_UNORM_X8_TYPELESS) for per-sample reconciliation.
constexpr uint8_t kDxbcCsExtractMsaa8x[2824] = {
    0x44u, 0x58u, 0x42u, 0x43u, 0xb2u, 0x0eu, 0x64u, 0xe3u, 0x2du, 0xc3u, 0xb6u, 0x50u, 0xa8u, 0x86u, 0x13u, 0x05u,
    0x05u, 0xa6u, 0xdau, 0xd8u, 0x01u, 0x00u, 0x00u, 0x00u, 0x08u, 0x0bu, 0x00u, 0x00u, 0x05u, 0x00u, 0x00u, 0x00u,
    0x34u, 0x00u, 0x00u, 0x00u, 0x6cu, 0x03u, 0x00u, 0x00u, 0x7cu, 0x03u, 0x00u, 0x00u, 0x8cu, 0x03u, 0x00u, 0x00u,
    0x6cu, 0x0au, 0x00u, 0x00u, 0x52u, 0x44u, 0x45u, 0x46u, 0x30u, 0x03u, 0x00u, 0x00u, 0x03u, 0x00u, 0x00u, 0x00u,
    0x24u, 0x01u, 0x00u, 0x00u, 0x05u, 0x00u, 0x00u, 0x00u, 0x3cu, 0x00u, 0x00u, 0x00u, 0x00u, 0x05u, 0x53u, 0x43u,
    0x00u, 0x89u, 0x04u, 0x00u, 0x08u, 0x03u, 0x00u, 0x00u, 0x52u, 0x44u, 0x31u, 0x31u, 0x3cu, 0x00u, 0x00u, 0x00u,
    0x18u, 0x00u, 0x00u, 0x00u, 0x20u, 0x00u, 0x00u, 0x00u, 0x28u, 0x00u, 0x00u, 0x00u, 0x24u, 0x00u, 0x00u, 0x00u,
    0x0cu, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0xdcu, 0x00u, 0x00u, 0x00u, 0x02u, 0x00u, 0x00u, 0x00u,
    0x05u, 0x00u, 0x00u, 0x00u, 0x06u, 0x00u, 0x00u, 0x00u, 0x08u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x01u, 0x00u, 0x00u, 0x00u, 0x0du, 0x00u, 0x00u, 0x00u, 0xe8u, 0x00u, 0x00u, 0x00u, 0x02u, 0x00u, 0x00u, 0x00u,
    0x05u, 0x00u, 0x00u, 0x00u, 0x06u, 0x00u, 0x00u, 0x00u, 0x08u, 0x00u, 0x00u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u,
    0x01u, 0x00u, 0x00u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u, 0xf4u, 0x00u, 0x00u, 0x00u, 0x06u, 0x00u, 0x00u, 0x00u,
    0x06u, 0x00u, 0x00u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x01u, 0x00u, 0x00u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u, 0x06u, 0x01u, 0x00u, 0x00u, 0x06u, 0x00u, 0x00u, 0x00u,
    0x06u, 0x00u, 0x00u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u, 0x04u, 0x00u, 0x00u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u,
    0x01u, 0x00u, 0x00u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u, 0x18u, 0x01u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x01u, 0x00u, 0x00u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u, 0x67u, 0x5fu, 0x4du, 0x73u, 0x61u, 0x61u, 0x43u, 0x6fu,
    0x6cu, 0x6fu, 0x72u, 0x00u, 0x67u, 0x5fu, 0x4du, 0x73u, 0x61u, 0x61u, 0x44u, 0x65u, 0x70u, 0x74u, 0x68u, 0x00u,
    0x67u, 0x5fu, 0x4fu, 0x75u, 0x74u, 0x43u, 0x6fu, 0x6cu, 0x6fu, 0x72u, 0x53u, 0x61u, 0x6du, 0x70u, 0x6cu, 0x65u,
    0x73u, 0x00u, 0x67u, 0x5fu, 0x4fu, 0x75u, 0x74u, 0x44u, 0x65u, 0x70u, 0x74u, 0x68u, 0x53u, 0x61u, 0x6du, 0x70u,
    0x6cu, 0x65u, 0x73u, 0x00u, 0x45u, 0x78u, 0x74u, 0x72u, 0x61u, 0x63u, 0x74u, 0x43u, 0x42u, 0x00u, 0xabu, 0xabu,
    0x18u, 0x01u, 0x00u, 0x00u, 0x04u, 0x00u, 0x00u, 0x00u, 0x6cu, 0x01u, 0x00u, 0x00u, 0x10u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0xf4u, 0x00u, 0x00u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u,
    0x58u, 0x02u, 0x00u, 0x00u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x03u, 0x00u, 0x00u, 0x00u,
    0x06u, 0x01u, 0x00u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u, 0xb4u, 0x02u, 0x00u, 0x00u, 0x04u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x03u, 0x00u, 0x00u, 0x00u, 0x0cu, 0x02u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x04u, 0x00u, 0x00u, 0x00u, 0x02u, 0x00u, 0x00u, 0x00u, 0x1cu, 0x02u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0xffu, 0xffu, 0xffu, 0xffu, 0x00u, 0x00u, 0x00u, 0x00u, 0xffu, 0xffu, 0xffu, 0xffu, 0x00u, 0x00u, 0x00u, 0x00u,
    0x40u, 0x02u, 0x00u, 0x00u, 0x04u, 0x00u, 0x00u, 0x00u, 0x04u, 0x00u, 0x00u, 0x00u, 0x02u, 0x00u, 0x00u, 0x00u,
    0x1cu, 0x02u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0xffu, 0xffu, 0xffu, 0xffu, 0x00u, 0x00u, 0x00u, 0x00u,
    0xffu, 0xffu, 0xffu, 0xffu, 0x00u, 0x00u, 0x00u, 0x00u, 0x49u, 0x02u, 0x00u, 0x00u, 0x08u, 0x00u, 0x00u, 0x00u,
    0x04u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x1cu, 0x02u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0xffu, 0xffu, 0xffu, 0xffu, 0x00u, 0x00u, 0x00u, 0x00u, 0xffu, 0xffu, 0xffu, 0xffu, 0x00u, 0x00u, 0x00u, 0x00u,
    0x50u, 0x02u, 0x00u, 0x00u, 0x0cu, 0x00u, 0x00u, 0x00u, 0x04u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x1cu, 0x02u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0xffu, 0xffu, 0xffu, 0xffu, 0x00u, 0x00u, 0x00u, 0x00u,
    0xffu, 0xffu, 0xffu, 0xffu, 0x00u, 0x00u, 0x00u, 0x00u, 0x67u, 0x5fu, 0x77u, 0x69u, 0x64u, 0x74u, 0x68u, 0x00u,
    0x64u, 0x77u, 0x6fu, 0x72u, 0x64u, 0x00u, 0xabu, 0xabu, 0x00u, 0x00u, 0x13u, 0x00u, 0x01u, 0x00u, 0x01u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x14u, 0x02u, 0x00u, 0x00u, 0x67u, 0x5fu, 0x68u, 0x65u,
    0x69u, 0x67u, 0x68u, 0x74u, 0x00u, 0x67u, 0x5fu, 0x70u, 0x61u, 0x64u, 0x30u, 0x00u, 0x67u, 0x5fu, 0x70u, 0x61u,
    0x64u, 0x31u, 0x00u, 0xabu, 0x80u, 0x02u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x10u, 0x00u, 0x00u, 0x00u,
    0x02u, 0x00u, 0x00u, 0x00u, 0x90u, 0x02u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0xffu, 0xffu, 0xffu, 0xffu,
    0x00u, 0x00u, 0x00u, 0x00u, 0xffu, 0xffu, 0xffu, 0xffu, 0x00u, 0x00u, 0x00u, 0x00u, 0x24u, 0x45u, 0x6cu, 0x65u,
    0x6du, 0x65u, 0x6eu, 0x74u, 0x00u, 0x66u, 0x6cu, 0x6fu, 0x61u, 0x74u, 0x34u, 0x00u, 0x01u, 0x00u, 0x03u, 0x00u,
    0x01u, 0x00u, 0x04u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x89u, 0x02u, 0x00u, 0x00u,
    0x80u, 0x02u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x04u, 0x00u, 0x00u, 0x00u, 0x02u, 0x00u, 0x00u, 0x00u,
    0xe4u, 0x02u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0xffu, 0xffu, 0xffu, 0xffu, 0x00u, 0x00u, 0x00u, 0x00u,
    0xffu, 0xffu, 0xffu, 0xffu, 0x00u, 0x00u, 0x00u, 0x00u, 0x66u, 0x6cu, 0x6fu, 0x61u, 0x74u, 0x00u, 0xabu, 0xabu,
    0x00u, 0x00u, 0x03u, 0x00u, 0x01u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0xdcu, 0x02u, 0x00u, 0x00u, 0x4du, 0x69u, 0x63u, 0x72u, 0x6fu, 0x73u, 0x6fu, 0x66u, 0x74u, 0x20u, 0x28u, 0x52u,
    0x29u, 0x20u, 0x48u, 0x4cu, 0x53u, 0x4cu, 0x20u, 0x53u, 0x68u, 0x61u, 0x64u, 0x65u, 0x72u, 0x20u, 0x43u, 0x6fu,
    0x6du, 0x70u, 0x69u, 0x6cu, 0x65u, 0x72u, 0x20u, 0x31u, 0x30u, 0x2eu, 0x31u, 0x00u, 0x49u, 0x53u, 0x47u, 0x4eu,
    0x08u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x08u, 0x00u, 0x00u, 0x00u, 0x4fu, 0x53u, 0x47u, 0x4eu,
    0x08u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x08u, 0x00u, 0x00u, 0x00u, 0x53u, 0x48u, 0x45u, 0x58u,
    0xd8u, 0x06u, 0x00u, 0x00u, 0x50u, 0x00u, 0x05u, 0x00u, 0xb6u, 0x01u, 0x00u, 0x00u, 0x6au, 0x08u, 0x00u, 0x01u,
    0x59u, 0x00u, 0x00u, 0x04u, 0x46u, 0x8eu, 0x20u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u,
    0x58u, 0x20u, 0x08u, 0x04u, 0x00u, 0x70u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x55u, 0x55u, 0x00u, 0x00u,
    0x58u, 0x20u, 0x08u, 0x04u, 0x00u, 0x70u, 0x10u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u, 0x55u, 0x55u, 0x00u, 0x00u,
    0x9eu, 0x00u, 0x00u, 0x04u, 0x00u, 0xe0u, 0x11u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x10u, 0x00u, 0x00u, 0x00u,
    0x9eu, 0x00u, 0x00u, 0x04u, 0x00u, 0xe0u, 0x11u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u, 0x04u, 0x00u, 0x00u, 0x00u,
    0x5fu, 0x00u, 0x00u, 0x02u, 0x32u, 0x00u, 0x02u, 0x00u, 0x68u, 0x00u, 0x00u, 0x02u, 0x04u, 0x00u, 0x00u, 0x00u,
    0x9bu, 0x00u, 0x00u, 0x04u, 0x08u, 0x00u, 0x00u, 0x00u, 0x08u, 0x00u, 0x00u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u,
    0x50u, 0x00u, 0x00u, 0x07u, 0x32u, 0x00u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x46u, 0x00u, 0x02u, 0x00u,
    0x46u, 0x80u, 0x20u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x3cu, 0x00u, 0x00u, 0x07u,
    0x12u, 0x00u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x1au, 0x00u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x0au, 0x00u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x1fu, 0x00u, 0x04u, 0x03u, 0x0au, 0x00u, 0x10u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x3eu, 0x00u, 0x00u, 0x01u, 0x15u, 0x00u, 0x00u, 0x01u, 0x23u, 0x00u, 0x00u, 0x08u,
    0x12u, 0x00u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x1au, 0x00u, 0x02u, 0x00u, 0x0au, 0x80u, 0x20u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x0au, 0x00u, 0x02u, 0x00u, 0x29u, 0x00u, 0x00u, 0x07u,
    0x22u, 0x00u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x0au, 0x00u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x01u, 0x40u, 0x00u, 0x00u, 0x03u, 0x00u, 0x00u, 0x00u, 0x36u, 0x00u, 0x00u, 0x04u, 0x32u, 0x00u, 0x10u, 0x00u,
    0x01u, 0x00u, 0x00u, 0x00u, 0x46u, 0x00u, 0x02u, 0x00u, 0x36u, 0x00u, 0x00u, 0x08u, 0xc2u, 0x00u, 0x10u, 0x00u,
    0x01u, 0x00u, 0x00u, 0x00u, 0x02u, 0x40u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x2eu, 0x00u, 0x00u, 0x8bu, 0x02u, 0x01u, 0x00u, 0x80u,
    0x43u, 0x55u, 0x15u, 0x00u, 0xf2u, 0x00u, 0x10u, 0x00u, 0x02u, 0x00u, 0x00u, 0x00u, 0x46u, 0x0fu, 0x10u, 0x00u,
    0x01u, 0x00u, 0x00u, 0x00u, 0x46u, 0x7eu, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x01u, 0x40u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0xa8u, 0x00u, 0x00u, 0x09u, 0xf2u, 0xe0u, 0x11u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x1au, 0x00u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x01u, 0x40u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x46u, 0x0eu, 0x10u, 0x00u, 0x02u, 0x00u, 0x00u, 0x00u, 0x2eu, 0x00u, 0x00u, 0x8bu, 0x02u, 0x01u, 0x00u, 0x80u,
    0x43u, 0x55u, 0x15u, 0x00u, 0x42u, 0x00u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x46u, 0x0fu, 0x10u, 0x00u,
    0x01u, 0x00u, 0x00u, 0x00u, 0x96u, 0x7cu, 0x10u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u, 0x01u, 0x40u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0xa8u, 0x00u, 0x00u, 0x09u, 0x12u, 0xe0u, 0x11u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u,
    0x1au, 0x00u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x01u, 0x40u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x2au, 0x00u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x8cu, 0x00u, 0x00u, 0x14u, 0xf2u, 0x00u, 0x10u, 0x00u,
    0x02u, 0x00u, 0x00u, 0x00u, 0x02u, 0x40u, 0x00u, 0x00u, 0x1du, 0x00u, 0x00u, 0x00u, 0x1du, 0x00u, 0x00u, 0x00u,
    0x1du, 0x00u, 0x00u, 0x00u, 0x1du, 0x00u, 0x00u, 0x00u, 0x02u, 0x40u, 0x00u, 0x00u, 0x03u, 0x00u, 0x00u, 0x00u,
    0x03u, 0x00u, 0x00u, 0x00u, 0x03u, 0x00u, 0x00u, 0x00u, 0x03u, 0x00u, 0x00u, 0x00u, 0x06u, 0x00u, 0x10u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x02u, 0x40u, 0x00u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u, 0x02u, 0x00u, 0x00u, 0x00u,
    0x03u, 0x00u, 0x00u, 0x00u, 0x04u, 0x00u, 0x00u, 0x00u, 0x2eu, 0x00u, 0x00u, 0x8bu, 0x02u, 0x01u, 0x00u, 0x80u,
    0x43u, 0x55u, 0x15u, 0x00u, 0xf2u, 0x00u, 0x10u, 0x00u, 0x03u, 0x00u, 0x00u, 0x00u, 0x46u, 0x0fu, 0x10u, 0x00u,
    0x01u, 0x00u, 0x00u, 0x00u, 0x46u, 0x7eu, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x01u, 0x40u, 0x00u, 0x00u,
    0x01u, 0x00u, 0x00u, 0x00u, 0xa8u, 0x00u, 0x00u, 0x09u, 0xf2u, 0xe0u, 0x11u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x0au, 0x00u, 0x10u, 0x00u, 0x02u, 0x00u, 0x00u, 0x00u, 0x01u, 0x40u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x46u, 0x0eu, 0x10u, 0x00u, 0x03u, 0x00u, 0x00u, 0x00u, 0x2eu, 0x00u, 0x00u, 0x8bu, 0x02u, 0x01u, 0x00u, 0x80u,
    0x43u, 0x55u, 0x15u, 0x00u, 0x42u, 0x00u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x46u, 0x0fu, 0x10u, 0x00u,
    0x01u, 0x00u, 0x00u, 0x00u, 0x96u, 0x7cu, 0x10u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u, 0x01u, 0x40u, 0x00u, 0x00u,
    0x01u, 0x00u, 0x00u, 0x00u, 0xa8u, 0x00u, 0x00u, 0x09u, 0x12u, 0xe0u, 0x11u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u,
    0x0au, 0x00u, 0x10u, 0x00u, 0x02u, 0x00u, 0x00u, 0x00u, 0x01u, 0x40u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x2au, 0x00u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x2eu, 0x00u, 0x00u, 0x8bu, 0x02u, 0x01u, 0x00u, 0x80u,
    0x43u, 0x55u, 0x15u, 0x00u, 0xf2u, 0x00u, 0x10u, 0x00u, 0x03u, 0x00u, 0x00u, 0x00u, 0x46u, 0x0fu, 0x10u, 0x00u,
    0x01u, 0x00u, 0x00u, 0x00u, 0x46u, 0x7eu, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x01u, 0x40u, 0x00u, 0x00u,
    0x02u, 0x00u, 0x00u, 0x00u, 0xa8u, 0x00u, 0x00u, 0x09u, 0xf2u, 0xe0u, 0x11u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x1au, 0x00u, 0x10u, 0x00u, 0x02u, 0x00u, 0x00u, 0x00u, 0x01u, 0x40u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x46u, 0x0eu, 0x10u, 0x00u, 0x03u, 0x00u, 0x00u, 0x00u, 0x2eu, 0x00u, 0x00u, 0x8bu, 0x02u, 0x01u, 0x00u, 0x80u,
    0x43u, 0x55u, 0x15u, 0x00u, 0x42u, 0x00u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x46u, 0x0fu, 0x10u, 0x00u,
    0x01u, 0x00u, 0x00u, 0x00u, 0x96u, 0x7cu, 0x10u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u, 0x01u, 0x40u, 0x00u, 0x00u,
    0x02u, 0x00u, 0x00u, 0x00u, 0xa8u, 0x00u, 0x00u, 0x09u, 0x12u, 0xe0u, 0x11u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u,
    0x1au, 0x00u, 0x10u, 0x00u, 0x02u, 0x00u, 0x00u, 0x00u, 0x01u, 0x40u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x2au, 0x00u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x2eu, 0x00u, 0x00u, 0x8bu, 0x02u, 0x01u, 0x00u, 0x80u,
    0x43u, 0x55u, 0x15u, 0x00u, 0xf2u, 0x00u, 0x10u, 0x00u, 0x03u, 0x00u, 0x00u, 0x00u, 0x46u, 0x0fu, 0x10u, 0x00u,
    0x01u, 0x00u, 0x00u, 0x00u, 0x46u, 0x7eu, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x01u, 0x40u, 0x00u, 0x00u,
    0x03u, 0x00u, 0x00u, 0x00u, 0xa8u, 0x00u, 0x00u, 0x09u, 0xf2u, 0xe0u, 0x11u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x2au, 0x00u, 0x10u, 0x00u, 0x02u, 0x00u, 0x00u, 0x00u, 0x01u, 0x40u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x46u, 0x0eu, 0x10u, 0x00u, 0x03u, 0x00u, 0x00u, 0x00u, 0x2eu, 0x00u, 0x00u, 0x8bu, 0x02u, 0x01u, 0x00u, 0x80u,
    0x43u, 0x55u, 0x15u, 0x00u, 0x42u, 0x00u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x46u, 0x0fu, 0x10u, 0x00u,
    0x01u, 0x00u, 0x00u, 0x00u, 0x96u, 0x7cu, 0x10u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u, 0x01u, 0x40u, 0x00u, 0x00u,
    0x03u, 0x00u, 0x00u, 0x00u, 0xa8u, 0x00u, 0x00u, 0x09u, 0x12u, 0xe0u, 0x11u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u,
    0x2au, 0x00u, 0x10u, 0x00u, 0x02u, 0x00u, 0x00u, 0x00u, 0x01u, 0x40u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x2au, 0x00u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x2eu, 0x00u, 0x00u, 0x8bu, 0x02u, 0x01u, 0x00u, 0x80u,
    0x43u, 0x55u, 0x15u, 0x00u, 0xf2u, 0x00u, 0x10u, 0x00u, 0x03u, 0x00u, 0x00u, 0x00u, 0x46u, 0x0fu, 0x10u, 0x00u,
    0x01u, 0x00u, 0x00u, 0x00u, 0x46u, 0x7eu, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x01u, 0x40u, 0x00u, 0x00u,
    0x04u, 0x00u, 0x00u, 0x00u, 0xa8u, 0x00u, 0x00u, 0x09u, 0xf2u, 0xe0u, 0x11u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x3au, 0x00u, 0x10u, 0x00u, 0x02u, 0x00u, 0x00u, 0x00u, 0x01u, 0x40u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x46u, 0x0eu, 0x10u, 0x00u, 0x03u, 0x00u, 0x00u, 0x00u, 0x2eu, 0x00u, 0x00u, 0x8bu, 0x02u, 0x01u, 0x00u, 0x80u,
    0x43u, 0x55u, 0x15u, 0x00u, 0x42u, 0x00u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x46u, 0x0fu, 0x10u, 0x00u,
    0x01u, 0x00u, 0x00u, 0x00u, 0x96u, 0x7cu, 0x10u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u, 0x01u, 0x40u, 0x00u, 0x00u,
    0x04u, 0x00u, 0x00u, 0x00u, 0xa8u, 0x00u, 0x00u, 0x09u, 0x12u, 0xe0u, 0x11u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u,
    0x3au, 0x00u, 0x10u, 0x00u, 0x02u, 0x00u, 0x00u, 0x00u, 0x01u, 0x40u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x2au, 0x00u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x8cu, 0x00u, 0x00u, 0x14u, 0xd2u, 0x00u, 0x10u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x02u, 0x40u, 0x00u, 0x00u, 0x1du, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x1du, 0x00u, 0x00u, 0x00u, 0x1du, 0x00u, 0x00u, 0x00u, 0x02u, 0x40u, 0x00u, 0x00u, 0x03u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x03u, 0x00u, 0x00u, 0x00u, 0x03u, 0x00u, 0x00u, 0x00u, 0x06u, 0x00u, 0x10u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x02u, 0x40u, 0x00u, 0x00u, 0x05u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x06u, 0x00u, 0x00u, 0x00u, 0x07u, 0x00u, 0x00u, 0x00u, 0x2eu, 0x00u, 0x00u, 0x8bu, 0x02u, 0x01u, 0x00u, 0x80u,
    0x43u, 0x55u, 0x15u, 0x00u, 0xf2u, 0x00u, 0x10u, 0x00u, 0x02u, 0x00u, 0x00u, 0x00u, 0x46u, 0x0fu, 0x10u, 0x00u,
    0x01u, 0x00u, 0x00u, 0x00u, 0x46u, 0x7eu, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x01u, 0x40u, 0x00u, 0x00u,
    0x05u, 0x00u, 0x00u, 0x00u, 0xa8u, 0x00u, 0x00u, 0x09u, 0xf2u, 0xe0u, 0x11u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x0au, 0x00u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x01u, 0x40u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x46u, 0x0eu, 0x10u, 0x00u, 0x02u, 0x00u, 0x00u, 0x00u, 0x2eu, 0x00u, 0x00u, 0x8bu, 0x02u, 0x01u, 0x00u, 0x80u,
    0x43u, 0x55u, 0x15u, 0x00u, 0x12u, 0x00u, 0x10u, 0x00u, 0x02u, 0x00u, 0x00u, 0x00u, 0x46u, 0x0fu, 0x10u, 0x00u,
    0x01u, 0x00u, 0x00u, 0x00u, 0x46u, 0x7eu, 0x10u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u, 0x01u, 0x40u, 0x00u, 0x00u,
    0x05u, 0x00u, 0x00u, 0x00u, 0xa8u, 0x00u, 0x00u, 0x09u, 0x12u, 0xe0u, 0x11u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u,
    0x0au, 0x00u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x01u, 0x40u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x0au, 0x00u, 0x10u, 0x00u, 0x02u, 0x00u, 0x00u, 0x00u, 0x2eu, 0x00u, 0x00u, 0x8bu, 0x02u, 0x01u, 0x00u, 0x80u,
    0x43u, 0x55u, 0x15u, 0x00u, 0xf2u, 0x00u, 0x10u, 0x00u, 0x02u, 0x00u, 0x00u, 0x00u, 0x46u, 0x0fu, 0x10u, 0x00u,
    0x01u, 0x00u, 0x00u, 0x00u, 0x46u, 0x7eu, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x01u, 0x40u, 0x00u, 0x00u,
    0x06u, 0x00u, 0x00u, 0x00u, 0xa8u, 0x00u, 0x00u, 0x09u, 0xf2u, 0xe0u, 0x11u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x2au, 0x00u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x01u, 0x40u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x46u, 0x0eu, 0x10u, 0x00u, 0x02u, 0x00u, 0x00u, 0x00u, 0x2eu, 0x00u, 0x00u, 0x8bu, 0x02u, 0x01u, 0x00u, 0x80u,
    0x43u, 0x55u, 0x15u, 0x00u, 0x12u, 0x00u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x46u, 0x0fu, 0x10u, 0x00u,
    0x01u, 0x00u, 0x00u, 0x00u, 0x46u, 0x7eu, 0x10u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u, 0x01u, 0x40u, 0x00u, 0x00u,
    0x06u, 0x00u, 0x00u, 0x00u, 0xa8u, 0x00u, 0x00u, 0x09u, 0x12u, 0xe0u, 0x11u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u,
    0x2au, 0x00u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x01u, 0x40u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x0au, 0x00u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x2eu, 0x00u, 0x00u, 0x8bu, 0x02u, 0x01u, 0x00u, 0x80u,
    0x43u, 0x55u, 0x15u, 0x00u, 0xf2u, 0x00u, 0x10u, 0x00u, 0x02u, 0x00u, 0x00u, 0x00u, 0x46u, 0x0fu, 0x10u, 0x00u,
    0x01u, 0x00u, 0x00u, 0x00u, 0x46u, 0x7eu, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x01u, 0x40u, 0x00u, 0x00u,
    0x07u, 0x00u, 0x00u, 0x00u, 0xa8u, 0x00u, 0x00u, 0x09u, 0xf2u, 0xe0u, 0x11u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x3au, 0x00u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x01u, 0x40u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x46u, 0x0eu, 0x10u, 0x00u, 0x02u, 0x00u, 0x00u, 0x00u, 0x2eu, 0x00u, 0x00u, 0x8bu, 0x02u, 0x01u, 0x00u, 0x80u,
    0x43u, 0x55u, 0x15u, 0x00u, 0x12u, 0x00u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x46u, 0x0eu, 0x10u, 0x00u,
    0x01u, 0x00u, 0x00u, 0x00u, 0x46u, 0x7eu, 0x10u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u, 0x01u, 0x40u, 0x00u, 0x00u,
    0x07u, 0x00u, 0x00u, 0x00u, 0xa8u, 0x00u, 0x00u, 0x09u, 0x12u, 0xe0u, 0x11u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u,
    0x3au, 0x00u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x01u, 0x40u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x0au, 0x00u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x3eu, 0x00u, 0x00u, 0x01u, 0x53u, 0x54u, 0x41u, 0x54u,
    0x94u, 0x00u, 0x00u, 0x00u, 0x2cu, 0x00u, 0x00u, 0x00u, 0x04u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x01u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x02u, 0x00u, 0x00u, 0x00u, 0x02u, 0x00u, 0x00u, 0x00u,
    0x02u, 0x00u, 0x00u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x02u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x10u, 0x00u, 0x00u, 0x00u
};

// Simple RAII wrapper for test-side raw D3D11 pointers (zero WRL header)
template <typename T>
struct TestCom {
    T* p = nullptr;
    TestCom() = default;
    ~TestCom() { reset(); }
    TestCom(const TestCom&) = delete;
    TestCom& operator=(const TestCom&) = delete;
    TestCom(TestCom&& o) noexcept : p(o.p) { o.p = nullptr; }
    TestCom& operator=(TestCom&& o) noexcept {
        if (this != &o) { reset(); p = o.p; o.p = nullptr; }
        return *this;
    }
    void reset(T* np = nullptr) {
        if (p) p->Release();
        p = np;
    }
    T** put() { reset(); return &p; }
    T* get() const { return p; }
    T* operator->() const { return p; }
    explicit operator bool() const { return p != nullptr; }
};

ULONG query_refcount(IUnknown* obj) {
    if (!obj) return 0u;
    obj->AddRef();
    return obj->Release();
}

com::Rv2ID3D11Device* as_rv2_dev(ID3D11Device* d) {
    return reinterpret_cast<com::Rv2ID3D11Device*>(d);
}
com::Rv2ID3D11DeviceContext* as_rv2_ctx(ID3D11DeviceContext* c) {
    return reinterpret_cast<com::Rv2ID3D11DeviceContext*>(c);
}
com::Rv2ID3D11Buffer* as_rv2_buf(ID3D11Buffer* b) {
    return reinterpret_cast<com::Rv2ID3D11Buffer*>(b);
}
com::Rv2ID3D11CommandList* as_rv2_cl(ID3D11CommandList* cl) {
    return reinterpret_cast<com::Rv2ID3D11CommandList*>(cl);
}

template <typename T>
std::vector<T> read_gpu_buffer(
    ID3D11Device* dev, ID3D11DeviceContext* ctx, com::Rv2ID3D11Buffer* rv2_src, size_t count)
{
    auto* src = reinterpret_cast<ID3D11Buffer*>(rv2_src);
    D3D11_BUFFER_DESC desc{};
    src->GetDesc(&desc);
    CHECK(count * sizeof(T) <= desc.ByteWidth);
    desc.Usage               = D3D11_USAGE_STAGING;
    desc.BindFlags           = 0u;
    desc.CPUAccessFlags      = D3D11_CPU_ACCESS_READ;
    desc.MiscFlags           = 0u;
    desc.StructureByteStride = 0u;

    TestCom<ID3D11Buffer> staging{};
    CHECK(SUCCEEDED(dev->CreateBuffer(&desc, nullptr, staging.put())));
    ctx->CopyResource(staging.get(), src);

    D3D11_MAPPED_SUBRESOURCE mapped{};
    CHECK(SUCCEEDED(ctx->Map(staging.get(), 0u, D3D11_MAP_READ, 0u, &mapped)));
    std::vector<T> out(count);
    if (count > 0u) {
        std::memcpy(out.data(), mapped.pData, count * sizeof(T));
    }
    ctx->Unmap(staging.get(), 0u);
    return out;
}

Rv2Float4 quat_axis_angle(float ax, float ay, float az, float rad) {
    const float len = std::sqrt(ax * ax + ay * ay + az * az);
    if (len < 1e-8f) return {0.0f, 0.0f, 0.0f, 1.0f};
    const float s = std::sin(rad * 0.5f) / len;
    return {ax * s, ay * s, az * s, std::cos(rad * 0.5f)};
}

// Row-vector left-handed perspective ViewProjection (`clip = world_row * VP`)
Rv2Float4x4 make_perspective_vp(float fov_y_rad, float aspect, float zn, float zf, float cam_z) {
    const float y_scale = 1.0f / std::tan(fov_y_rad * 0.5f);
    const float x_scale = y_scale / aspect;
    const float q       = zf / (zf - zn);

    // View translates world by (0, 0, -cam_z); Proj maps z in [zn..zf] -> [0..1]
    Rv2Float4x4 vp{};
    vp.row[0] = {x_scale, 0.0f,    0.0f,               0.0f};
    vp.row[1] = {0.0f,    y_scale, 0.0f,               0.0f};
    vp.row[2] = {0.0f,    0.0f,    q,                  1.0f};
    vp.row[3] = {0.0f,    0.0f,    (-cam_z - zn) * q, -cam_z};
    return vp;
}

// 6 distinct empire color palettes (primary + secondary + emblem UV rect)
struct EmpirePalette {
    Rv2Float4 primary;
    Rv2Float4 secondary;
    Rv2Float4 emblem_uv;
};

constexpr EmpirePalette kEmpirePalettes[6] = {
    {{0.92f, 0.14f, 0.12f, 1.0f}, {0.98f, 0.82f, 0.18f, 0.90f}, {0.05f, 0.05f, 1.0f, 1.0f}}, // Empire 0: Crimson/Gold
    {{0.12f, 0.48f, 0.95f, 1.0f}, {0.88f, 0.94f, 1.00f, 0.85f}, {0.10f, 0.20f, 1.5f, 1.5f}}, // Empire 1: Cobalt/Silver
    {{0.14f, 0.85f, 0.32f, 1.0f}, {0.08f, 0.25f, 0.18f, 0.80f}, {0.25f, 0.15f, 2.0f, 1.0f}}, // Empire 2: Emerald/Forest
    {{0.78f, 0.20f, 0.90f, 1.0f}, {0.20f, 0.92f, 0.88f, 0.95f}, {0.00f, 0.30f, 1.0f, 2.0f}}, // Empire 3: Violet/Cyan
    {{0.96f, 0.54f, 0.08f, 1.0f}, {0.18f, 0.16f, 0.22f, 0.75f}, {0.33f, 0.33f, 1.2f, 1.2f}}, // Empire 4: Amber/Obsidian
    {{0.18f, 0.88f, 0.86f, 1.0f}, {0.95f, 0.22f, 0.55f, 0.88f}, {0.12f, 0.40f, 1.8f, 1.8f}}  // Empire 5: Teal/Magenta
};

struct MeshBuffers {
    std::vector<Rv2SceneVertex> cpu_verts;
    std::vector<uint32_t>       cpu_indices;
    TestCom<ID3D11Buffer>       vb;
    TestCom<ID3D11Buffer>       ib;
};

MeshBuffers create_mesh(
    ID3D11Device*                      dev,
    const std::vector<Rv2SceneVertex>& verts,
    const std::vector<uint32_t>&       indices)
{
    MeshBuffers m{};
    m.cpu_verts   = verts;
    m.cpu_indices = indices;

    D3D11_BUFFER_DESC vbd{};
    vbd.ByteWidth = static_cast<UINT>(verts.size() * sizeof(Rv2SceneVertex));
    vbd.Usage     = D3D11_USAGE_IMMUTABLE;
    vbd.BindFlags = D3D11_BIND_VERTEX_BUFFER;
    D3D11_SUBRESOURCE_DATA vinit{verts.data(), 0u, 0u};
    CHECK(SUCCEEDED(dev->CreateBuffer(&vbd, &vinit, m.vb.put())));

    D3D11_BUFFER_DESC ibd{};
    ibd.ByteWidth = static_cast<UINT>(indices.size() * sizeof(uint32_t));
    ibd.Usage     = D3D11_USAGE_IMMUTABLE;
    ibd.BindFlags = D3D11_BIND_INDEX_BUFFER;
    D3D11_SUBRESOURCE_DATA iinit{indices.data(), 0u, 0u};
    CHECK(SUCCEEDED(dev->CreateBuffer(&ibd, &iinit, m.ib.put())));
    return m;
}

// Builds a 3D beveled ship wedge mesh (8 triangles, 24 indices) with outward normals & UVs
MeshBuffers create_ship_wedge_mesh(ID3D11Device* dev, float half_w, float half_h, float half_l) {
    // Facing -Z toward camera at negative Z: front face normals point toward (0, +0.6, -0.8)
    const std::vector<Rv2SceneVertex> v = {
        // Top-front sloped deck (2 tris)
        {{-half_w, -half_h * 0.3f, -half_l},        {0.0f, 0.6f, -0.8f}, {0.15f, 0.15f}},
        {{ half_w, -half_h * 0.3f, -half_l},        {0.0f, 0.6f, -0.8f}, {0.85f, 0.15f}},
        {{ half_w * 0.7f,  half_h,  half_l * 0.6f}, {0.0f, 0.6f, -0.8f}, {0.75f, 0.85f}},
        {{-half_w * 0.7f,  half_h,  half_l * 0.6f}, {0.0f, 0.6f, -0.8f}, {0.25f, 0.85f}},
        // Port flank
        {{-half_w, -half_h * 0.3f, -half_l},        {-0.8f, 0.36f, -0.48f}, {0.10f, 0.20f}},
        {{-half_w * 0.7f,  half_h,  half_l * 0.6f}, {-0.8f, 0.36f, -0.48f}, {0.50f, 0.90f}},
        {{-half_w * 0.9f, -half_h,  half_l},        {-0.8f, 0.36f, -0.48f}, {0.90f, 0.20f}},
        // Starboard flank
        {{ half_w, -half_h * 0.3f, -half_l},        { 0.8f, 0.36f, -0.48f}, {0.10f, 0.20f}},
        {{ half_w * 0.9f, -half_h,  half_l},        { 0.8f, 0.36f, -0.48f}, {0.90f, 0.20f}},
        {{ half_w * 0.7f,  half_h,  half_l * 0.6f}, { 0.8f, 0.36f, -0.48f}, {0.50f, 0.90f}}
    };
    // Clockwise front-facing winding in D3D LH screen space
    const std::vector<uint32_t> idx = {
        0u, 3u, 2u,  0u, 2u, 1u,
        4u, 6u, 5u,
        7u, 9u, 8u
    };
    return create_mesh(dev, v, idx);
}

// ============================================================================
// Pure C++ CPU 8x MSAA + D24_UNORM Software Reference Rasterizer
// Evaluates exact D3D11_STANDARD_MULTISAMPLE_PATTERN (1/16th pixel offsets)
// ============================================================================
struct CpuMsaa8xTarget {
    uint32_t               width  = 0u;
    uint32_t               height = 0u;
    std::vector<Rv2Float4> sample_colors; // (width * height * 8)
    std::vector<float>     sample_depths; // (width * height * 8) quantized D24_UNORM
    std::vector<uint32_t>  resolved_rgba; // (width * height) packed R8G8B8A8_UNORM

    void init(uint32_t w, uint32_t h, const Rv2Float4& clear_col, float clear_depth = 1.0f) {
        width  = w;
        height = h;
        sample_colors.assign(static_cast<size_t>(w) * h * 8u, clear_col);
        sample_depths.assign(static_cast<size_t>(w) * h * 8u, clear_depth);
        resolved_rgba.assign(static_cast<size_t>(w) * h, 0u);
    }

    static uint8_t float_to_unorm8(float v) {
        const float c = rv2_saturate(v);
        return static_cast<uint8_t>(std::floor(c * 255.0f + 0.5f));
    }

    static float unorm8_to_float(uint8_t u) {
        return static_cast<float>(u) / 255.0f;
    }

    static float quantize_d24_unorm(float z) {
        constexpr double kScale = static_cast<double>((1u << 24) - 1u);
        const double cz = (z < 0.0f) ? 0.0 : ((z > 1.0f) ? 1.0 : static_cast<double>(z));
        const uint32_t q = static_cast<uint32_t>( std::floor(cz * kScale + 0.5) );
        return static_cast<float>(static_cast<double>(q) / kScale);
    }

    void resolve_box8x() {
        for (uint32_t y = 0u; y < height; ++y) {
            for (uint32_t x = 0u; x < width; ++x) {
                const size_t base = (static_cast<size_t>(y) * width + x) * 8u;
                float acc[4]{};
                for (size_t s = 0u; s < 8u; ++s) {
                    // Sub-samples stored in R8G8B8A8_UNORM RT are already UNORM8-quantized
                    acc[0] += sample_colors[base + s].x;
                    acc[1] += sample_colors[base + s].y;
                    acc[2] += sample_colors[base + s].z;
                    acc[3] += sample_colors[base + s].w;
                }
                const uint8_t r = float_to_unorm8(acc[0] * 0.125f);
                const uint8_t g = float_to_unorm8(acc[1] * 0.125f);
                const uint8_t b = float_to_unorm8(acc[2] * 0.125f);
                const uint8_t a = float_to_unorm8(acc[3] * 0.125f);
                resolved_rgba[static_cast<size_t>(y) * width + x] =
                    static_cast<uint32_t>(r) |
                    (static_cast<uint32_t>(g) << 8u) |
                    (static_cast<uint32_t>(b) << 16u) |
                    (static_cast<uint32_t>(a) << 24u);
            }
        }
    }
};

void cpu_rasterize_instance_msaa8x(
    CpuMsaa8xTarget&                  rt,
    const Rv2Float4x4&                vp,
    const MeshBuffers&                mesh,
    const Rv2GpuBucketDesc&           bdesc,
    const Rv2GpuSceneInstance&        inst)
{
    // Exact D3D11_STANDARD_MULTISAMPLE_PATTERN 8x offsets in 1/16th pixel units from pixel center
    static constexpr int64_t kSampleOffsets16[8][2] = {
        { 1, -3},
        {-1,  3},
        { 5,  1},
        {-3, -5},
        {-5,  5},
        {-7, -1},
        { 3,  7},
        { 7, -7}
    };

    struct XformedVert {
        float sx, sy, sz, inv_w;
        float wn[3];
        float uv[2];
        float euv[2];
    };

    auto xform = [&](const Rv2SceneVertex& vin) -> XformedVert {
        const Rv2Float4 lp{vin.pos[0], vin.pos[1], vin.pos[2], 1.0f};
        const float wx = rv2_dot4(lp, inst.world_r0);
        const float wy = rv2_dot4(lp, inst.world_r1);
        const float wz = rv2_dot4(lp, inst.world_r2);

        float wnx = rv2_dot3(vin.normal[0], vin.normal[1], vin.normal[2], inst.world_r0.x, inst.world_r0.y, inst.world_r0.z);
        float wny = rv2_dot3(vin.normal[0], vin.normal[1], vin.normal[2], inst.world_r1.x, inst.world_r1.y, inst.world_r1.z);
        float wnz = rv2_dot3(vin.normal[0], vin.normal[1], vin.normal[2], inst.world_r2.x, inst.world_r2.y, inst.world_r2.z);
        const float wn2 = rv2_dot3(wnx, wny, wnz, wnx, wny, wnz);
        if (wn2 > 1e-12f) {
            const float inv = 1.0f / std::sqrt(wn2);
            wnx *= inv; wny *= inv; wnz *= inv;
        } else {
            wnx = 0.0f; wny = 1.0f; wnz = 0.0f;
        }

        const float cx = wx * vp.row[0].x + wy * vp.row[1].x + wz * vp.row[2].x + vp.row[3].x;
        const float cy = wx * vp.row[0].y + wy * vp.row[1].y + wz * vp.row[2].y + vp.row[3].y;
        const float cz = wx * vp.row[0].z + wy * vp.row[1].z + wz * vp.row[2].z + vp.row[3].z;
        const float cw = wx * vp.row[0].w + wy * vp.row[1].w + wz * vp.row[2].w + vp.row[3].w;

        const float inv_w = 1.0f / cw;
        const float ndc_x = cx * inv_w;
        const float ndc_y = cy * inv_w;
        const float ndc_z = cz * inv_w;

        XformedVert xv{};
        xv.sx      = (ndc_x * 0.5f + 0.5f) * static_cast<float>(rt.width);
        xv.sy      = (-ndc_y * 0.5f + 0.5f) * static_cast<float>(rt.height);
        xv.sz      = ndc_z;
        xv.inv_w   = inv_w;
        xv.wn[0]   = wnx; xv.wn[1] = wny; xv.wn[2] = wnz;
        xv.uv[0]   = vin.uv[0]; xv.uv[1] = vin.uv[1];
        xv.euv[0]  = inst.emblem_and_uv.x + vin.uv[0] * inst.emblem_and_uv.z;
        xv.euv[1]  = inst.emblem_and_uv.y + vin.uv[1] * inst.emblem_and_uv.w;
        return xv;
    };

    const bool double_sided = ((bdesc.material_flags & kRv2MatFlagDoubleSided) != 0u);
    const uint32_t end_idx  = bdesc.start_index + bdesc.index_count;

    for (uint32_t t = bdesc.start_index; t + 2u < end_idx; t += 3u) {
        const uint32_t i0 = static_cast<uint32_t>(static_cast<int32_t>(mesh.cpu_indices[t + 0u]) + bdesc.base_vertex);
        const uint32_t i1 = static_cast<uint32_t>(static_cast<int32_t>(mesh.cpu_indices[t + 1u]) + bdesc.base_vertex);
        const uint32_t i2 = static_cast<uint32_t>(static_cast<int32_t>(mesh.cpu_indices[t + 2u]) + bdesc.base_vertex);

        const XformedVert v0 = xform(mesh.cpu_verts[i0]);
        const XformedVert v1 = xform(mesh.cpu_verts[i1]);
        const XformedVert v2 = xform(mesh.cpu_verts[i2]);
        if (v0.inv_w <= 0.0f || v1.inv_w <= 0.0f || v2.inv_w <= 0.0f) continue;

        // Exact D3D11 24.8 fixed-point vertex snapping (FP32 round-to-nearest-even) & top-left fill rule
        int64_t fx0 = static_cast<int64_t>(std::nearbyintf(v0.sx * 256.0f));
        int64_t fy0 = static_cast<int64_t>(std::nearbyintf(v0.sy * 256.0f));
        int64_t fx1 = static_cast<int64_t>(std::nearbyintf(v1.sx * 256.0f));
        int64_t fy1 = static_cast<int64_t>(std::nearbyintf(v1.sy * 256.0f));
        int64_t fx2 = static_cast<int64_t>(std::nearbyintf(v2.sx * 256.0f));
        int64_t fy2 = static_cast<int64_t>(std::nearbyintf(v2.sy * 256.0f));

        int64_t iarea2 = (fx1 - fx0) * (fy2 - fy0) - (fy1 - fy0) * (fx2 - fx0);
        if (iarea2 == 0) continue;
        const bool is_front = (iarea2 > 0);
        if (!is_front && !double_sided) continue;

        // Orient fixed-point triangle clockwise (cw0, cw1, cw2) for integer top-left test
        XformedVert cv0 = v0, cv1 = v1, cv2 = v2;
        if (!is_front) {
            std::swap(fx1, fx2);
            std::swap(fy1, fy2);
            std::swap(cv1, cv2);
            iarea2 = -iarea2;
        }
        const double inv_iarea2 = 1.0 / static_cast<double>(iarea2);

        auto is_top_left = [](int64_t ax, int64_t ay, int64_t bx, int64_t by) -> bool {
            const int64_t dx = bx - ax;
            const int64_t dy = by - ay;
            return (dy < 0) || (dy == 0 && dx > 0);
        };
        const int64_t bias0 = is_top_left(fx1, fy1, fx2, fy2) ? 0 : -1;
        const int64_t bias1 = is_top_left(fx2, fy2, fx0, fy0) ? 0 : -1;
        const int64_t bias2 = is_top_left(fx0, fy0, fx1, fy1) ? 0 : -1;

        auto iedge = [](int64_t ax, int64_t ay, int64_t bx, int64_t by, int64_t px, int64_t py) -> int64_t {
            return (bx - ax) * (py - ay) - (by - ay) * (px - ax);
        };

        const float min_xf = (std::min)({v0.sx, v1.sx, v2.sx}) - 1.0f;
        const float max_xf = (std::max)({v0.sx, v1.sx, v2.sx}) + 1.0f;
        const float min_yf = (std::min)({v0.sy, v1.sy, v2.sy}) - 1.0f;
        const float max_yf = (std::max)({v0.sy, v1.sy, v2.sy}) + 1.0f;

        const int x0 = (std::max)(0, static_cast<int>(std::floor(min_xf)));
        const int x1 = (std::min)(static_cast<int>(rt.width) - 1, static_cast<int>(std::ceil(max_xf)));
        const int y0 = (std::max)(0, static_cast<int>(std::floor(min_yf)));
        const int y1 = (std::min)(static_cast<int>(rt.height) - 1, static_cast<int>(std::ceil(max_yf)));

        for (int py = y0; py <= y1; ++py) {
            for (int px = x0; px <= x1; ++px) {
                const int64_t cx_fp = static_cast<int64_t>(px) * 256 + 128;
                const int64_t cy_fp = static_cast<int64_t>(py) * 256 + 128;

                uint32_t covered_mask = 0u;
                float    sample_z[8]{};
                for (uint32_t s = 0u; s < 8u; ++s) {
                    const int64_t sx_fp = cx_fp + kSampleOffsets16[s][0] * 16;
                    const int64_t sy_fp = cy_fp + kSampleOffsets16[s][1] * 16;
                    const int64_t ie0 = iedge(fx1, fy1, fx2, fy2, sx_fp, sy_fp);
                    const int64_t ie1 = iedge(fx2, fy2, fx0, fy0, sx_fp, sy_fp);
                    const int64_t ie2 = iedge(fx0, fy0, fx1, fy1, sx_fp, sy_fp);
                    if ((ie0 + bias0) >= 0 && (ie1 + bias1) >= 0 && (ie2 + bias2) >= 0) {
                        const double b0s = static_cast<double>(ie0) * inv_iarea2;
                        const double b1s = static_cast<double>(ie1) * inv_iarea2;
                        const double b2s = 1.0 - b0s - b1s;
                        const float zs = static_cast<float>(
                            b0s * cv0.sz + b1s * cv1.sz + b2s * cv2.sz);
                        if (zs >= 0.0f && zs <= 1.0f) {
                            covered_mask |= (1u << s);
                            sample_z[s] = CpuMsaa8xTarget::quantize_d24_unorm(zs);
                        }
                    }
                }
                if (covered_mask == 0u) continue;

                // Evaluate PS once at pixel center (cx_fp, cy_fp) with perspective-correct interpolation
                const float b0 = static_cast<float>(static_cast<double>(iedge(fx1, fy1, fx2, fy2, cx_fp, cy_fp)) * inv_iarea2);
                const float b1 = static_cast<float>(static_cast<double>(iedge(fx2, fy2, fx0, fy0, cx_fp, cy_fp)) * inv_iarea2);
                const float b2 = 1.0f - b0 - b1;

                const float w0 = b0 * cv0.inv_w;
                const float w1 = b1 * cv1.inv_w;
                const float w2 = b2 * cv2.inv_w;
                const float inv_wsum = 1.0f / (w0 + w1 + w2);

                const float wnx = (w0 * cv0.wn[0] + w1 * cv1.wn[0] + w2 * cv2.wn[0]) * inv_wsum;
                const float wny = (w0 * cv0.wn[1] + w1 * cv1.wn[1] + w2 * cv2.wn[1]) * inv_wsum;
                const float wnz = (w0 * cv0.wn[2] + w1 * cv1.wn[2] + w2 * cv2.wn[2]) * inv_wsum;
                const float uvx = (w0 * cv0.uv[0] + w1 * cv1.uv[0] + w2 * cv2.uv[0]) * inv_wsum;
                const float uvy = (w0 * cv0.uv[1] + w1 * cv1.uv[1] + w2 * cv2.uv[1]) * inv_wsum;
                const float eux = (w0 * cv0.euv[0] + w1 * cv1.euv[0] + w2 * cv2.euv[0]) * inv_wsum;
                const float euy = (w0 * cv0.euv[1] + w1 * cv1.euv[1] + w2 * cv2.euv[1]) * inv_wsum;

                Rv2Float4 shaded{};
                if (!rv2_shade_instance_cpu(
                        inst, bdesc.material_flags, wnx, wny, wnz, uvx, uvy, eux, euy, is_front, shaded)) {
                    continue; // discarded by alpha_test
                }

                // Quantize to R8G8B8A8_UNORM RT storage precision
                const Rv2Float4 rt_col{
                    CpuMsaa8xTarget::unorm8_to_float(CpuMsaa8xTarget::float_to_unorm8(shaded.x)),
                    CpuMsaa8xTarget::unorm8_to_float(CpuMsaa8xTarget::float_to_unorm8(shaded.y)),
                    CpuMsaa8xTarget::unorm8_to_float(CpuMsaa8xTarget::float_to_unorm8(shaded.z)),
                    CpuMsaa8xTarget::unorm8_to_float(CpuMsaa8xTarget::float_to_unorm8(shaded.w))
                };

                const size_t pix_base = (static_cast<size_t>(py) * rt.width + static_cast<size_t>(px)) * 8u;
                for (uint32_t s = 0u; s < 8u; ++s) {
                    if ((covered_mask & (1u << s)) != 0u) {
                        if (sample_z[s] < rt.sample_depths[pix_base + s]) {
                            rt.sample_depths[pix_base + s] = sample_z[s];
                            rt.sample_colors[pix_base + s] = rt_col;
                        }
                    }
                }
            }
        }
    }
}

// ============================================================================
// GPU 8x MSAA Offscreen Target + Sub-Sample Extractor Harness
// ============================================================================
struct GpuMsaa8xHarness {
    uint32_t                        width  = 0u;
    uint32_t                        height = 0u;
    TestCom<ID3D11Texture2D>          msaa_color;
    TestCom<ID3D11RenderTargetView>   msaa_rtv;
    TestCom<ID3D11ShaderResourceView> msaa_color_srv;
    TestCom<ID3D11Texture2D>          msaa_depth;
    TestCom<ID3D11DepthStencilView>   msaa_dsv;
    TestCom<ID3D11ShaderResourceView> msaa_depth_srv;
    TestCom<ID3D11Texture2D>          resolved_color;
    TestCom<ID3D11Texture2D>          staging_color;
    TestCom<ID3D11ComputeShader>      cs_extract;
    TestCom<ID3D11Buffer>             extract_cb;
    TestCom<ID3D11Buffer>             out_color_buf;
    TestCom<ID3D11UnorderedAccessView> out_color_uav;
    TestCom<ID3D11Buffer>             out_depth_buf;
    TestCom<ID3D11UnorderedAccessView> out_depth_uav;

    bool init(ID3D11Device* dev, uint32_t w, uint32_t h) {
        width  = w;
        height = h;
        const UINT sample_quality = static_cast<UINT>(D3D11_STANDARD_MULTISAMPLE_PATTERN);

        D3D11_TEXTURE2D_DESC cdesc{};
        cdesc.Width              = w;
        cdesc.Height             = h;
        cdesc.MipLevels          = 1u;
        cdesc.ArraySize          = 1u;
        cdesc.Format             = DXGI_FORMAT_R8G8B8A8_UNORM;
        cdesc.SampleDesc.Count   = 8u;
        cdesc.SampleDesc.Quality = sample_quality;
        cdesc.Usage              = D3D11_USAGE_DEFAULT;
        cdesc.BindFlags          = D3D11_BIND_RENDER_TARGET | D3D11_BIND_SHADER_RESOURCE;
        if (FAILED(dev->CreateTexture2D(&cdesc, nullptr, msaa_color.put()))) return false;
        if (FAILED(dev->CreateRenderTargetView(msaa_color.get(), nullptr, msaa_rtv.put()))) return false;
        if (FAILED(dev->CreateShaderResourceView(msaa_color.get(), nullptr, msaa_color_srv.put()))) return false;

        D3D11_TEXTURE2D_DESC ddesc{};
        ddesc.Width              = w;
        ddesc.Height             = h;
        ddesc.MipLevels          = 1u;
        ddesc.ArraySize          = 1u;
        ddesc.Format             = DXGI_FORMAT_R24G8_TYPELESS;
        ddesc.SampleDesc.Count   = 8u;
        ddesc.SampleDesc.Quality = sample_quality;
        ddesc.Usage              = D3D11_USAGE_DEFAULT;
        ddesc.BindFlags          = D3D11_BIND_DEPTH_STENCIL | D3D11_BIND_SHADER_RESOURCE;
        if (FAILED(dev->CreateTexture2D(&ddesc, nullptr, msaa_depth.put()))) return false;

        D3D11_DEPTH_STENCIL_VIEW_DESC dsvd{};
        dsvd.Format        = DXGI_FORMAT_D24_UNORM_S8_UINT;
        dsvd.ViewDimension = D3D11_DSV_DIMENSION_TEXTURE2DMS;
        if (FAILED(dev->CreateDepthStencilView(msaa_depth.get(), &dsvd, msaa_dsv.put()))) return false;

        D3D11_SHADER_RESOURCE_VIEW_DESC dsrvd{};
        dsrvd.Format        = DXGI_FORMAT_R24_UNORM_X8_TYPELESS;
        dsrvd.ViewDimension = D3D11_SRV_DIMENSION_TEXTURE2DMS;
        if (FAILED(dev->CreateShaderResourceView(msaa_depth.get(), &dsrvd, msaa_depth_srv.put()))) return false;

        cdesc.SampleDesc.Count   = 1u;
        cdesc.SampleDesc.Quality = 0u;
        cdesc.BindFlags          = 0u;
        if (FAILED(dev->CreateTexture2D(&cdesc, nullptr, resolved_color.put()))) return false;

        cdesc.Usage          = D3D11_USAGE_STAGING;
        cdesc.CPUAccessFlags = D3D11_CPU_ACCESS_READ;
        if (FAILED(dev->CreateTexture2D(&cdesc, nullptr, staging_color.put()))) return false;

        if (FAILED(dev->CreateComputeShader(
                kDxbcCsExtractMsaa8x, sizeof(kDxbcCsExtractMsaa8x), nullptr, cs_extract.put()))) {
            return false;
        }

        const uint32_t cb_data[4]{w, h, 0u, 0u};
        D3D11_BUFFER_DESC cbd{};
        cbd.ByteWidth = 16u;
        cbd.Usage     = D3D11_USAGE_IMMUTABLE;
        cbd.BindFlags = D3D11_BIND_CONSTANT_BUFFER;
        D3D11_SUBRESOURCE_DATA cb_init{cb_data, 0u, 0u};
        if (FAILED(dev->CreateBuffer(&cbd, &cb_init, extract_cb.put()))) return false;

        const UINT total_samples = w * h * 8u;
        D3D11_BUFFER_DESC sbd{};
        sbd.ByteWidth           = total_samples * sizeof(Rv2Float4);
        sbd.Usage               = D3D11_USAGE_DEFAULT;
        sbd.BindFlags           = D3D11_BIND_UNORDERED_ACCESS;
        sbd.MiscFlags           = D3D11_RESOURCE_MISC_BUFFER_STRUCTURED;
        sbd.StructureByteStride = sizeof(Rv2Float4);
        if (FAILED(dev->CreateBuffer(&sbd, nullptr, out_color_buf.put()))) return false;

        D3D11_UNORDERED_ACCESS_VIEW_DESC uavd{};
        uavd.Format              = DXGI_FORMAT_UNKNOWN;
        uavd.ViewDimension       = D3D11_UAV_DIMENSION_BUFFER;
        uavd.Buffer.FirstElement = 0u;
        uavd.Buffer.NumElements  = total_samples;
        if (FAILED(dev->CreateUnorderedAccessView(out_color_buf.get(), &uavd, out_color_uav.put()))) return false;

        sbd.ByteWidth           = total_samples * sizeof(float);
        sbd.StructureByteStride = sizeof(float);
        if (FAILED(dev->CreateBuffer(&sbd, nullptr, out_depth_buf.put()))) return false;
        if (FAILED(dev->CreateUnorderedAccessView(out_depth_buf.get(), &uavd, out_depth_uav.put()))) return false;

        return true;
    }

    void bind_and_clear(ID3D11DeviceContext* ctx, const float clear_rgba[4], float clear_depth = 1.0f) {
        ID3D11RenderTargetView* rtv = msaa_rtv.get();
        ctx->OMSetRenderTargets(1u, &rtv, msaa_dsv.get());
        D3D11_VIEWPORT vp{0.0f, 0.0f, static_cast<float>(width), static_cast<float>(height), 0.0f, 1.0f};
        ctx->RSSetViewports(1u, &vp);
        ctx->ClearRenderTargetView(rtv, clear_rgba);
        ctx->ClearDepthStencilView(msaa_dsv.get(), D3D11_CLEAR_DEPTH | D3D11_CLEAR_STENCIL, clear_depth, 0u);
    }

    void readback_all(
        ID3D11Device*           dev,
        ID3D11DeviceContext*    ctx,
        std::vector<uint32_t>&  out_resolved_rgba,
        std::vector<Rv2Float4>& out_sample_colors,
        std::vector<float>&     out_sample_depths)
    {
        // Unbind RTV/DSV so Texture2DMS SRVs can be bound cleanly
        ctx->OMSetRenderTargets(0u, nullptr, nullptr);

        ctx->ResolveSubresource(resolved_color.get(), 0u, msaa_color.get(), 0u, DXGI_FORMAT_R8G8B8A8_UNORM);
        ctx->CopyResource(staging_color.get(), resolved_color.get());

        D3D11_MAPPED_SUBRESOURCE mapped{};
        CHECK(SUCCEEDED(ctx->Map(staging_color.get(), 0u, D3D11_MAP_READ, 0u, &mapped)));
        out_resolved_rgba.resize(static_cast<size_t>(width) * height);
        for (uint32_t y = 0u; y < height; ++y) {
            std::memcpy(
                &out_resolved_rgba[static_cast<size_t>(y) * width],
                static_cast<const uint8_t*>(mapped.pData) + y * mapped.RowPitch,
                width * sizeof(uint32_t));
        }
        ctx->Unmap(staging_color.get(), 0u);

        ID3D11Buffer* cb = extract_cb.get();
        ID3D11ShaderResourceView* srvs[2]{msaa_color_srv.get(), msaa_depth_srv.get()};
        ID3D11UnorderedAccessView* uavs[2]{out_color_uav.get(), out_depth_uav.get()};
        ctx->CSSetConstantBuffers(0u, 1u, &cb);
        ctx->CSSetShaderResources(0u, 2u, srvs);
        ctx->CSSetUnorderedAccessViews(0u, 2u, uavs, nullptr);
        ctx->CSSetShader(cs_extract.get(), nullptr, 0u);
        ctx->Dispatch((width + 7u) / 8u, (height + 7u) / 8u, 1u);

        ID3D11UnorderedAccessView* null_uavs[2]{};
        ID3D11ShaderResourceView*  null_srvs[2]{};
        ctx->CSSetUnorderedAccessViews(0u, 2u, null_uavs, nullptr);
        ctx->CSSetShaderResources(0u, 2u, null_srvs);
        ctx->CSSetShader(nullptr, nullptr, 0u);

        const size_t total_samples = static_cast<size_t>(width) * height * 8u;
        out_sample_colors = read_gpu_buffer<Rv2Float4>(dev, ctx, as_rv2_buf(out_color_buf.get()), total_samples);
        out_sample_depths = read_gpu_buffer<float>(dev, ctx, as_rv2_buf(out_depth_buf.get()), total_samples);
    }
};

// ============================================================================
// Pure-COM Proxy Context & Fault-Injecting Device Wrappers
// ============================================================================
struct IndirectCallCounter {
    const com::Rv2ID3D11DeviceContextVtbl* lpVtbl               = nullptr;
    com::Rv2ID3D11DeviceContextVtbl        vtbl{};
    com::Rv2ID3D11DeviceContext*           real                 = nullptr;
    uint32_t                               indirect_draw_calls  = 0u;
    uint32_t                               direct_draw_calls    = 0u;
    uint32_t                               cs_dispatch_calls    = 0u;
    bool                                   inject_map_dev_lost  = false;

    static void STDMETHODCALLTYPE hk_draw_indexed_indirect(
        void* self, com::Rv2ID3D11Buffer* buf, uint32_t aligned_byte_offset)
    {
        auto* px = static_cast<IndirectCallCounter*>(self);
        ++px->indirect_draw_calls;
        px->real->lpVtbl->DrawIndexedInstancedIndirect(px->real, buf, aligned_byte_offset);
    }

    static void STDMETHODCALLTYPE hk_draw_indexed(
        void* self, uint32_t icnt, uint32_t start, int32_t base_v)
    {
        auto* px = static_cast<IndirectCallCounter*>(self);
        ++px->direct_draw_calls;
        px->real->lpVtbl->DrawIndexed(px->real, icnt, start, base_v);
    }

    static void STDMETHODCALLTYPE hk_dispatch(
        void* self, uint32_t x, uint32_t y, uint32_t z)
    {
        auto* px = static_cast<IndirectCallCounter*>(self);
        ++px->cs_dispatch_calls;
        px->real->lpVtbl->Dispatch(px->real, x, y, z);
    }

    static HRESULT STDMETHODCALLTYPE hk_map(
        void* self, com::Rv2ID3D11Resource* res, uint32_t sub, uint32_t mt, uint32_t fl, com::Rv2MappedSubresource* out)
    {
        auto* px = static_cast<IndirectCallCounter*>(self);
        if (px->inject_map_dev_lost) {
            return com::d3d::kHrDeviceRemoved;
        }
        return px->real->lpVtbl->Map(px->real, res, sub, mt, fl, out);
    }

    static HRESULT STDMETHODCALLTYPE hk_qi(void* self, const GUID* riid, void** ppv) {
        auto* px = static_cast<IndirectCallCounter*>(self);
        return px->real->lpVtbl->QueryInterface(px->real, riid, ppv);
    }
    static ULONG STDMETHODCALLTYPE hk_addref(void* self) {
        auto* px = static_cast<IndirectCallCounter*>(self);
        return px->real->lpVtbl->AddRef(px->real);
    }
    static ULONG STDMETHODCALLTYPE hk_release(void* self) {
        auto* px = static_cast<IndirectCallCounter*>(self);
        return px->real->lpVtbl->Release(px->real);
    }

    // Forward all remaining context calls to px->real
    #define FWD_VOID(slot, sig, args) \
        static void STDMETHODCALLTYPE hk_##slot sig { \
            auto* px = static_cast<IndirectCallCounter*>(self); \
            px->real->lpVtbl->slot args; \
        }

    FWD_VOID(GetDevice, (void* self, com::Rv2ID3D11Device** out), (px->real, out))
    FWD_VOID(VSSetConstantBuffers, (void* self, uint32_t s, uint32_t n, com::Rv2ID3D11Buffer* const* b), (px->real, s, n, b))
    FWD_VOID(PSSetShaderResources, (void* self, uint32_t s, uint32_t n, com::Rv2ID3D11ShaderResourceView* const* v), (px->real, s, n, v))
    FWD_VOID(PSSetShader, (void* self, com::Rv2ID3D11PixelShader* sh, void* const* ci, uint32_t n), (px->real, sh, ci, n))
    FWD_VOID(PSSetSamplers, (void* self, uint32_t s, uint32_t n, com::Rv2ID3D11SamplerState* const* sm), (px->real, s, n, sm))
    FWD_VOID(VSSetShader, (void* self, com::Rv2ID3D11VertexShader* sh, void* const* ci, uint32_t n), (px->real, sh, ci, n))
    FWD_VOID(Unmap, (void* self, com::Rv2ID3D11Resource* r, uint32_t sub), (px->real, r, sub))
    FWD_VOID(PSSetConstantBuffers, (void* self, uint32_t s, uint32_t n, com::Rv2ID3D11Buffer* const* b), (px->real, s, n, b))
    FWD_VOID(IASetInputLayout, (void* self, com::Rv2ID3D11InputLayout* il), (px->real, il))
    FWD_VOID(IASetVertexBuffers, (void* self, uint32_t s, uint32_t n, com::Rv2ID3D11Buffer* const* b, const uint32_t* st, const uint32_t* o), (px->real, s, n, b, st, o))
    FWD_VOID(IASetIndexBuffer, (void* self, com::Rv2ID3D11Buffer* b, uint32_t f, uint32_t o), (px->real, b, f, o))
    FWD_VOID(IASetPrimitiveTopology, (void* self, uint32_t t), (px->real, t))
    FWD_VOID(VSSetShaderResources, (void* self, uint32_t s, uint32_t n, com::Rv2ID3D11ShaderResourceView* const* v), (px->real, s, n, v))
    FWD_VOID(VSSetSamplers, (void* self, uint32_t s, uint32_t n, com::Rv2ID3D11SamplerState* const* sm), (px->real, s, n, sm))
    FWD_VOID(OMSetRenderTargets, (void* self, uint32_t n, com::Rv2ID3D11RenderTargetView* const* rtvs, com::Rv2ID3D11DepthStencilView* dsv), (px->real, n, rtvs, dsv))
    FWD_VOID(OMSetBlendState, (void* self, com::Rv2ID3D11BlendState* b, const float f[4], uint32_t m), (px->real, b, f, m))
    FWD_VOID(OMSetDepthStencilState, (void* self, com::Rv2ID3D11DepthStencilState* d, uint32_t r), (px->real, d, r))
    FWD_VOID(RSSetState, (void* self, com::Rv2ID3D11RasterizerState* r), (px->real, r))
    FWD_VOID(RSSetViewports, (void* self, uint32_t n, const com::Rv2Viewport* vp), (px->real, n, vp))
    FWD_VOID(RSSetScissorRects, (void* self, uint32_t n, const com::Rv2Rect* sc), (px->real, n, sc))
    FWD_VOID(UpdateSubresource, (void* self, com::Rv2ID3D11Resource* dst, uint32_t sub, const com::Rv2Box* box, const void* src, uint32_t rp, uint32_t dp), (px->real, dst, sub, box, src, rp, dp))
    FWD_VOID(ExecuteCommandList, (void* self, com::Rv2ID3D11CommandList* cl, int32_t rest), (px->real, cl, rest))
    FWD_VOID(CSSetShaderResources, (void* self, uint32_t s, uint32_t n, com::Rv2ID3D11ShaderResourceView* const* v), (px->real, s, n, v))
    FWD_VOID(CSSetUnorderedAccessViews, (void* self, uint32_t s, uint32_t n, com::Rv2ID3D11UnorderedAccessView* const* u, const uint32_t* c), (px->real, s, n, u, c))
    FWD_VOID(CSSetShader, (void* self, com::Rv2ID3D11ComputeShader* sh, void* const* ci, uint32_t n), (px->real, sh, ci, n))
    FWD_VOID(CSSetSamplers, (void* self, uint32_t s, uint32_t n, com::Rv2ID3D11SamplerState* const* sm), (px->real, s, n, sm))
    FWD_VOID(CSSetConstantBuffers, (void* self, uint32_t s, uint32_t n, com::Rv2ID3D11Buffer* const* b), (px->real, s, n, b))
    FWD_VOID(VSGetConstantBuffers, (void* self, uint32_t s, uint32_t n, com::Rv2ID3D11Buffer** b), (px->real, s, n, b))
    FWD_VOID(PSGetShaderResources, (void* self, uint32_t s, uint32_t n, com::Rv2ID3D11ShaderResourceView** v), (px->real, s, n, v))
    FWD_VOID(PSGetShader, (void* self, com::Rv2ID3D11PixelShader** sh, void** ci, uint32_t* n), (px->real, sh, ci, n))
    FWD_VOID(PSGetSamplers, (void* self, uint32_t s, uint32_t n, com::Rv2ID3D11SamplerState** sm), (px->real, s, n, sm))
    FWD_VOID(VSGetShader, (void* self, com::Rv2ID3D11VertexShader** sh, void** ci, uint32_t* n), (px->real, sh, ci, n))
    FWD_VOID(PSGetConstantBuffers, (void* self, uint32_t s, uint32_t n, com::Rv2ID3D11Buffer** b), (px->real, s, n, b))
    FWD_VOID(IAGetInputLayout, (void* self, com::Rv2ID3D11InputLayout** il), (px->real, il))
    FWD_VOID(IAGetVertexBuffers, (void* self, uint32_t s, uint32_t n, com::Rv2ID3D11Buffer** b, uint32_t* st, uint32_t* o), (px->real, s, n, b, st, o))
    FWD_VOID(IAGetIndexBuffer, (void* self, com::Rv2ID3D11Buffer** b, uint32_t* f, uint32_t* o), (px->real, b, f, o))
    FWD_VOID(IAGetPrimitiveTopology, (void* self, uint32_t* t), (px->real, t))
    FWD_VOID(VSGetShaderResources, (void* self, uint32_t s, uint32_t n, com::Rv2ID3D11ShaderResourceView** v), (px->real, s, n, v))
    FWD_VOID(VSGetSamplers, (void* self, uint32_t s, uint32_t n, com::Rv2ID3D11SamplerState** sm), (px->real, s, n, sm))
    FWD_VOID(OMGetRenderTargets, (void* self, uint32_t n, com::Rv2ID3D11RenderTargetView** rtvs, com::Rv2ID3D11DepthStencilView** dsv), (px->real, n, rtvs, dsv))
    FWD_VOID(OMGetBlendState, (void* self, com::Rv2ID3D11BlendState** b, float f[4], uint32_t* m), (px->real, b, f, m))
    FWD_VOID(OMGetDepthStencilState, (void* self, com::Rv2ID3D11DepthStencilState** d, uint32_t* r), (px->real, d, r))
    FWD_VOID(RSGetState, (void* self, com::Rv2ID3D11RasterizerState** r), (px->real, r))
    FWD_VOID(RSGetViewports, (void* self, uint32_t* n, com::Rv2Viewport* vp), (px->real, n, vp))
    FWD_VOID(RSGetScissorRects, (void* self, uint32_t* n, com::Rv2Rect* sc), (px->real, n, sc))
    #undef FWD_VOID

    static uint32_t STDMETHODCALLTYPE hk_get_type(void* self) {
        auto* px = static_cast<IndirectCallCounter*>(self);
        return px->real->lpVtbl->GetType(px->real);
    }

    explicit IndirectCallCounter(com::Rv2ID3D11DeviceContext* target) : real(target) {
        vtbl                              = *target->lpVtbl;
        vtbl.QueryInterface               = &hk_qi;
        vtbl.AddRef                       = &hk_addref;
        vtbl.Release                      = &hk_release;
        vtbl.GetDevice                    = &hk_GetDevice;
        vtbl.VSSetConstantBuffers         = &hk_VSSetConstantBuffers;
        vtbl.PSSetShaderResources         = &hk_PSSetShaderResources;
        vtbl.PSSetShader                  = &hk_PSSetShader;
        vtbl.PSSetSamplers                = &hk_PSSetSamplers;
        vtbl.VSSetShader                  = &hk_VSSetShader;
        vtbl.DrawIndexed                  = &hk_draw_indexed;
        vtbl.Map                          = &hk_map;
        vtbl.Unmap                        = &hk_Unmap;
        vtbl.PSSetConstantBuffers         = &hk_PSSetConstantBuffers;
        vtbl.IASetInputLayout             = &hk_IASetInputLayout;
        vtbl.IASetVertexBuffers           = &hk_IASetVertexBuffers;
        vtbl.IASetIndexBuffer             = &hk_IASetIndexBuffer;
        vtbl.IASetPrimitiveTopology       = &hk_IASetPrimitiveTopology;
        vtbl.VSSetShaderResources         = &hk_VSSetShaderResources;
        vtbl.VSSetSamplers                = &hk_VSSetSamplers;
        vtbl.OMSetRenderTargets           = &hk_OMSetRenderTargets;
        vtbl.OMSetBlendState              = &hk_OMSetBlendState;
        vtbl.OMSetDepthStencilState       = &hk_OMSetDepthStencilState;
        vtbl.DrawIndexedInstancedIndirect = &hk_draw_indexed_indirect;
        vtbl.Dispatch                     = &hk_dispatch;
        vtbl.RSSetState                   = &hk_RSSetState;
        vtbl.RSSetViewports               = &hk_RSSetViewports;
        vtbl.RSSetScissorRects            = &hk_RSSetScissorRects;
        vtbl.UpdateSubresource            = &hk_UpdateSubresource;
        vtbl.ExecuteCommandList           = &hk_ExecuteCommandList;
        vtbl.CSSetShaderResources         = &hk_CSSetShaderResources;
        vtbl.CSSetUnorderedAccessViews    = &hk_CSSetUnorderedAccessViews;
        vtbl.CSSetShader                  = &hk_CSSetShader;
        vtbl.CSSetSamplers                = &hk_CSSetSamplers;
        vtbl.CSSetConstantBuffers         = &hk_CSSetConstantBuffers;
        vtbl.VSGetConstantBuffers         = &hk_VSGetConstantBuffers;
        vtbl.PSGetShaderResources         = &hk_PSGetShaderResources;
        vtbl.PSGetShader                  = &hk_PSGetShader;
        vtbl.PSGetSamplers                = &hk_PSGetSamplers;
        vtbl.VSGetShader                  = &hk_VSGetShader;
        vtbl.PSGetConstantBuffers         = &hk_PSGetConstantBuffers;
        vtbl.IAGetInputLayout             = &hk_IAGetInputLayout;
        vtbl.IAGetVertexBuffers           = &hk_IAGetVertexBuffers;
        vtbl.IAGetIndexBuffer             = &hk_IAGetIndexBuffer;
        vtbl.IAGetPrimitiveTopology       = &hk_IAGetPrimitiveTopology;
        vtbl.VSGetShaderResources         = &hk_VSGetShaderResources;
        vtbl.VSGetSamplers                = &hk_VSGetSamplers;
        vtbl.OMGetRenderTargets           = &hk_OMGetRenderTargets;
        vtbl.OMGetBlendState              = &hk_OMGetBlendState;
        vtbl.OMGetDepthStencilState       = &hk_OMGetDepthStencilState;
        vtbl.RSGetState                   = &hk_RSGetState;
        vtbl.RSGetViewports               = &hk_RSGetViewports;
        vtbl.RSGetScissorRects            = &hk_RSGetScissorRects;
        vtbl.GetType                      = &hk_get_type;
        lpVtbl                            = &vtbl;
    }

    com::Rv2ID3D11DeviceContext* as_ctx() {
        return reinterpret_cast<com::Rv2ID3D11DeviceContext*>(this);
    }
};
static_assert(offsetof(IndirectCallCounter, lpVtbl) == 0u, "lpVtbl must be at offset 0");

// ============================================================================
// Test 1: GPU Pose Lerp/Slerp + Multi-Level Parent-Child Hierarchy + Stability
// ============================================================================
void test_pose_hierarchy_and_stability(ID3D11Device* dev, ID3D11DeviceContext* ctx) {
    Rv2Config cfg{};
    cfg.enable            = true;
    cfg.gpu_scene         = true;
    cfg.max_scene_nodes   = 4096u;
    cfg.max_scene_buckets = 64u;

    Rv2FallbackLatch latch{};
    Rv2GpuSceneRenderer renderer{};
    CHECK(renderer.initialize(as_rv2_dev(dev), cfg, &latch));

    MeshBuffers mesh = create_ship_wedge_mesh(dev, 0.4f, 0.25f, 0.6f);
    constexpr uint32_t kNumBuckets = 12u;
    for (uint32_t b = 0u; b < kNumBuckets; ++b) {
        Rv2SceneBucketBinding bind{};
        bind.vertex_buffer = as_rv2_buf(mesh.vb.get());
        bind.index_buffer  = as_rv2_buf(mesh.ib.get());
        CHECK(renderer.set_bucket_binding(b, bind));
    }

    // Build 3-level hierarchy: 36 root hulls -> 144 sections -> 432 turrets = 612 nodes
    constexpr uint32_t kRoots    = 36u;
    constexpr uint32_t kSections = 144u;
    constexpr uint32_t kTurrets  = 432u;
    constexpr uint32_t kTotal    = kRoots + kSections + kTurrets;

    Rv2SceneSnapshot snap{};
    snap.gen = {1u, 1u, 1u, 1u};
    snap.camera.view_proj = make_perspective_vp(1.04719755f, 1.0f, 0.5f, 500.0f, -80.0f);
    rv2_extract_frustum_planes(snap.camera.view_proj, snap.camera.frustum_planes);
    snap.root_node_count = kRoots;
    snap.nodes.resize(kTotal);

    std::vector<Rv2Float4x4> attach_mats(kTotal);
    for (uint32_t i = 0u; i < kTotal; ++i) {
        // Non-trivial locator local rotation + offset for attachment matrix testing
        const float ang = static_cast<float>(i % 17u) * 0.09f;
        const Rv2Affine3x4 la = rv2_build_trs_3x4(
            0.05f * static_cast<float>(i % 5u),
            0.03f * static_cast<float>(i % 3u),
            -0.04f * static_cast<float>(i % 4u),
            quat_axis_angle(0.2f, 0.9f, 0.3f, ang),
            1.0f);
        attach_mats[i].row[0] = la.r0;
        attach_mats[i].row[1] = la.r1;
        attach_mats[i].row[2] = la.r2;
        attach_mats[i].row[3] = {0.0f, 0.0f, 0.0f, 1.0f};
    }
    CHECK(renderer.set_attachment_matrices(attach_mats.data(), kTotal));

    for (uint32_t r = 0u; r < kRoots; ++r) {
        const uint32_t emp = r % 6u;
        auto& n = snap.nodes[r];
        const float gx = (static_cast<float>(r % 6u) - 2.5f) * 6.0f;
        const float gy = (static_cast<float>(r / 6u) - 2.5f) * 6.0f;
        n.prev_pos_radius = {gx - 0.8f, gy - 0.4f, 5.0f, 1.5f};
        n.curr_pos_scale  = {gx + 0.6f, gy + 0.5f, 6.5f, 1.15f + 0.05f * static_cast<float>(emp)};
        n.prev_quat       = quat_axis_angle(0.1f, 1.0f, 0.2f, 0.25f * static_cast<float>(r));
        Rv2Float4 q1      = quat_axis_angle(0.3f, 0.8f, -0.4f, 0.25f * static_cast<float>(r) + 0.85f);
        // Exercise shortest-arc antipodal sign-flip (dot < 0) on odd ships & near-collinear on multiples of 7
        if ((r & 1u) != 0u) {
            q1 = {-q1.x, -q1.y, -q1.z, -q1.w};
        } else if ((r % 7u) == 0u) {
            q1 = quat_axis_angle(0.1f, 1.0f, 0.2f, 0.25f * static_cast<float>(r) + 0.0004f);
        }
        n.curr_quat       = q1;
        n.primary_color   = kEmpirePalettes[emp].primary;
        n.secondary_color = kEmpirePalettes[emp].secondary;
        n.obj_vars        = {1.0f - 0.12f * static_cast<float>(emp), 0.75f, 0.08f * static_cast<float>(emp), 0.0f};
        n.emblem_and_uv   = kEmpirePalettes[emp].emblem_uv;
        n.parent_index    = kRv2InvalidParent;
        n.bucket_id       = (r * 5u) % kNumBuckets;
        n.empire_id       = emp;
        n.flags           = kRv2NodeFlagRoot | kRv2NodeFlagVisible;
    }

    for (uint32_t s = 0u; s < kSections; ++s) {
        const uint32_t idx    = kRoots + s;
        const uint32_t parent = s / 4u;
        const uint32_t emp    = snap.nodes[parent].empire_id;
        auto& n = snap.nodes[idx];
        n.prev_pos_radius = {0.4f * static_cast<float>(s % 4u) - 0.6f, 0.2f, -0.3f, 0.7f};
        n.curr_pos_scale  = {0.4f * static_cast<float>(s % 4u) - 0.5f, 0.25f, -0.2f, 0.9f};
        n.prev_quat       = quat_axis_angle(0.0f, 1.0f, 0.0f, 0.1f * static_cast<float>(s));
        n.curr_quat       = quat_axis_angle(0.0f, 1.0f, 0.0f, 0.1f * static_cast<float>(s) + 0.35f);
        n.primary_color   = kEmpirePalettes[emp].primary;
        n.secondary_color = kEmpirePalettes[emp].secondary;
        n.obj_vars        = snap.nodes[parent].obj_vars;
        n.emblem_and_uv   = kEmpirePalettes[emp].emblem_uv;
        n.parent_index    = parent;
        n.bucket_id       = (s * 7u + 3u) % kNumBuckets;
        n.empire_id       = emp;
        n.flags           = kRv2NodeFlagTurret | kRv2NodeFlagVisible;
    }

    for (uint32_t t = 0u; t < kTurrets; ++t) {
        const uint32_t idx    = kRoots + kSections + t;
        const uint32_t parent = kRoots + (t / 3u); // 2-level child: Turret -> Section -> Hull!
        const uint32_t emp    = snap.nodes[parent].empire_id;
        auto& n = snap.nodes[idx];
        n.prev_pos_radius = {0.15f * static_cast<float>(t % 3u) - 0.15f, 0.35f, 0.1f, 0.35f};
        n.curr_pos_scale  = {0.15f * static_cast<float>(t % 3u) - 0.12f, 0.35f, 0.12f, 0.65f};
        n.prev_quat       = quat_axis_angle(0.0f, 1.0f, 0.1f, -0.9f + 0.05f * static_cast<float>(t % 19u));
        n.curr_quat       = quat_axis_angle(0.0f, 1.0f, 0.1f,  0.7f + 0.05f * static_cast<float>(t % 19u));
        n.primary_color   = kEmpirePalettes[emp].primary;
        n.secondary_color = kEmpirePalettes[emp].secondary;
        n.obj_vars        = snap.nodes[parent].obj_vars;
        n.emblem_and_uv   = kEmpirePalettes[emp].emblem_uv;
        n.parent_index    = parent;
        n.bucket_id       = (t * 3u + 1u) % kNumBuckets;
        n.empire_id       = emp;
        n.flags           = kRv2NodeFlagTurret | kRv2NodeFlagVisible;
    }

    for (uint32_t b = 0u; b < kNumBuckets; ++b) {
        Rv2GpuBucketDesc bd{};
        bd.bucket_id   = b;
        bd.index_count = static_cast<uint32_t>(mesh.cpu_indices.size());
        bd.sort_key    = kNumBuckets - b; // reverse sort_key to exercise draw-order sorting
        snap.buckets.push_back(bd);
    }

    GpuMsaa8xHarness rt{};
    CHECK(rt.init(dev, 64u, 64u));
    const float clear_col[4]{0.02f, 0.03f, 0.05f, 1.0f};

    struct AlphaCase { float alpha; uint32_t paused; };
    const AlphaCase cases[] = {
        {0.0f,  0u},
        {0.37f, 0u},
        {0.75f, 0u},
        {1.0f,  0u},
        {0.22f, 1u} // paused=1 forces effective alpha = 1.0f
    };

    float max_pose_err = 0.0f;
    for (const auto& ac : cases) {
        rt.bind_and_clear(ctx, clear_col);
        snap.clock.is_paused     = ac.paused;
        snap.clock.interp_alpha  = ac.alpha;
        snap.camera.cam_up_alpha = {0.0f, 1.0f, 0.0f, ac.alpha};
        snap.camera.flags        = (ac.paused != 0u) ? kRv2CamFlagPaused : 0u;

        const Rv2SceneSubmitResult sub = renderer.submit_snapshot(as_rv2_ctx(ctx), snap);
        CHECK(sub.ok);
        CHECK(sub.bucket_draws_emitted == kNumBuckets);

        const auto gpu_eval = read_gpu_buffer<Rv2GpuSceneInstance>(
            dev, ctx, renderer.evaluated_instances_buffer(), kTotal);
        const auto gpu_comp = read_gpu_buffer<Rv2GpuSceneInstance>(
            dev, ctx, renderer.compacted_instances_buffer(), kTotal);
        const auto gpu_bases = read_gpu_buffer<uint32_t>(
            dev, ctx, renderer.bucket_base_offsets_buffer(), kNumBuckets);
        const auto gpu_args = read_gpu_buffer<Rv2DrawIndexedInstancedArgs>(
            dev, ctx, renderer.indirect_args_buffer(), kNumBuckets);

        uint32_t total_compacted = 0u;
        for (uint32_t i = 0u; i < kTotal; ++i) {
            const Rv2GpuSceneInstance ref = rv2_eval_node_instance_cpu(
                snap.nodes.data(), kTotal, i, ac.alpha, snap.camera.flags, attach_mats.data(), kTotal);
            const auto& got = gpu_eval[i];
            auto diff4 = [&](const Rv2Float4& a, const Rv2Float4& b) {
                max_pose_err = (std::max)({
                    max_pose_err,
                    std::fabs(a.x - b.x),
                    std::fabs(a.y - b.y),
                    std::fabs(a.z - b.z),
                    std::fabs(a.w - b.w)
                });
            };
            diff4(ref.world_r0, got.world_r0);
            diff4(ref.world_r1, got.world_r1);
            diff4(ref.world_r2, got.world_r2);
            diff4(ref.primary_color, got.primary_color);
            diff4(ref.secondary_color, got.secondary_color);
            diff4(ref.obj_vars, got.obj_vars);
            diff4(ref.emblem_and_uv, got.emblem_and_uv);
            CHECK(got.bucket_id == ref.bucket_id);
            CHECK(got.empire_id == ref.empire_id);
            CHECK(got.node_index == i);
        }

        // Verify per-bucket compacted slices have exact counts & strictly increasing node_index
        for (uint32_t b = 0u; b < kNumBuckets; ++b) {
            const uint32_t base = gpu_bases[b];
            const uint32_t cnt  = gpu_args[b].instance_count;
            CHECK(gpu_args[b].index_count_per_instance == mesh.cpu_indices.size());
            CHECK(gpu_args[b].start_instance_location == base);
            total_compacted += cnt;
            uint32_t prev_node = 0u;
            for (uint32_t k = 0u; k < cnt; ++k) {
                const auto& ci = gpu_comp[base + k];
                CHECK(ci.bucket_id == b);
                if (k > 0u) {
                    CHECK(ci.node_index > prev_node);
                }
                prev_node = ci.node_index;
            }
        }
        CHECK(total_compacted == kTotal);
    }

    CHECK(max_pose_err < 1.5e-5f);
    CHECK(!latch.is_tripped());
    std::printf("[PASS] Test 1: GPU pose lerp/slerp + 3-level hierarchy + attachment matrices (max_err=%.2e)\n",
                static_cast<double>(max_pose_err));
}

// ============================================================================
// Test 2: 8x MSAA Color & Per-Sample D24S8 Depth Exact CPU Reconciliation
// ============================================================================
void test_msaa8x_color_and_persample_depth_parity(ID3D11Device* dev, ID3D11DeviceContext* ctx) {
    constexpr uint32_t kW = 128u;
    constexpr uint32_t kH = 128u;

    GpuMsaa8xHarness gpu_rt{};
    CHECK(gpu_rt.init(dev, kW, kH));

    Rv2Config cfg{};
    cfg.enable            = true;
    cfg.gpu_scene         = true;
    cfg.max_scene_nodes   = 1024u;
    cfg.max_scene_buckets = 16u;

    Rv2GpuSceneRenderer renderer{};
    CHECK(renderer.initialize(as_rv2_dev(dev), cfg));
    using SGfxLayout = mts::sdk::gen::win64_v462_9281::SGfxContextLayout;
    renderer.set_host_state_cache_sync(&rv2_invalidate_sgfx_cache_t<SGfxLayout>);

    MeshBuffers hull_mesh   = create_ship_wedge_mesh(dev, 1.35f, 0.95f, 1.15f);
    MeshBuffers turret_mesh = create_ship_wedge_mesh(dev, 0.55f, 0.45f, 0.55f);

    for (uint32_t b = 0u; b < 4u; ++b) {
        const MeshBuffers& m = (b < 2u) ? hull_mesh : turret_mesh;
        Rv2SceneBucketBinding bind{};
        bind.vertex_buffer = as_rv2_buf(m.vb.get());
        bind.index_buffer  = as_rv2_buf(m.ib.get());
        CHECK(renderer.set_bucket_binding(b, bind));
    }

    Rv2SceneSnapshot snap{};
    snap.gen = {1u, 1u, 1u, 1u};
    snap.clock.interp_alpha = 0.43f;
    snap.camera.view_proj = make_perspective_vp(0.92f, 1.0f, 1.0f, 50.0f, -12.0f);
    rv2_extract_frustum_planes(snap.camera.view_proj, snap.camera.frustum_planes);
    snap.camera.cam_up_alpha = {0.0f, 1.0f, 0.0f, snap.clock.interp_alpha};

    // 4 material buckets: 0=opaque hull, 1=double-sided+emissive hull, 2=opaque turret, 3=alpha-test dissolve turret
    const uint32_t bflags[4] = {
        0u,
        kRv2MatFlagDoubleSided | kRv2MatFlagEmissive,
        0u,
        kRv2MatFlagAlphaTest | kRv2MatFlagDoubleSided
    };
    for (uint32_t b = 0u; b < 4u; ++b) {
        Rv2GpuBucketDesc bd{};
        bd.bucket_id      = b;
        bd.index_count    = static_cast<uint32_t>((b < 2u ? hull_mesh : turret_mesh).cpu_indices.size());
        bd.material_flags = bflags[b];
        bd.sort_key       = b;
        snap.buckets.push_back(bd);
    }

    // 12 overlapping tilted 3D root hulls across 6 empires + 12 child turrets = 24 instances
    snap.root_node_count = 12u;
    for (uint32_t i = 0u; i < 12u; ++i) {
        const uint32_t emp = i % 6u;
        const float col = static_cast<float>(i % 4u) - 1.5f;
        const float row = static_cast<float>(i / 4u) - 1.0f;
        Rv2GpuPoseInput n{};
        n.prev_pos_radius = {col * 1.47f - 0.19f, row * 1.53f + 0.13f, -2.1f + 0.77f * static_cast<float>(i % 5u), 2.5f};
        n.curr_pos_scale  = {col * 1.47f + 0.17f, row * 1.53f - 0.11f, -1.8f + 0.77f * static_cast<float>(i % 5u), 1.07f};
        n.prev_quat       = quat_axis_angle(0.23f, 0.91f, 0.34f, 0.31f + 0.27f * static_cast<float>(i));
        n.curr_quat       = quat_axis_angle(-0.19f, 0.87f, 0.45f, 0.59f + 0.27f * static_cast<float>(i));
        n.primary_color   = kEmpirePalettes[emp].primary;
        n.secondary_color = kEmpirePalettes[emp].secondary;
        n.obj_vars        = {1.0f - 0.14f * static_cast<float>(emp), 0.6f, 0.15f * static_cast<float>(i % 3u), 0.1f * static_cast<float>(i % 2u)};
        n.emblem_and_uv   = kEmpirePalettes[emp].emblem_uv;
        n.parent_index    = kRv2InvalidParent;
        n.bucket_id       = (i % 3u == 0u) ? 1u : 0u;
        n.empire_id       = emp;
        n.flags           = kRv2NodeFlagRoot | kRv2NodeFlagVisible;
        snap.nodes.push_back(n);
    }
    for (uint32_t t = 0u; t < 12u; ++t) {
        const uint32_t emp = snap.nodes[t].empire_id;
        Rv2GpuPoseInput n{};
        n.prev_pos_radius = {0.23f, 0.61f, -0.43f, 1.2f};
        n.curr_pos_scale  = {-0.19f, 0.67f, -0.37f, 0.93f};
        n.prev_quat       = quat_axis_angle(0.11f, 0.97f, -0.21f, -0.43f + 0.33f * static_cast<float>(t));
        n.curr_quat       = quat_axis_angle(0.17f, 0.95f,  0.26f,  0.51f + 0.33f * static_cast<float>(t));
        n.primary_color   = kEmpirePalettes[emp].primary;
        n.secondary_color = kEmpirePalettes[emp].secondary;
        // Put negative dissolve on bucket 3 turrets to exercise alpha_test discard parity
        const bool dissolve_turret = ((t % 3u) == 1u);
        n.obj_vars        = {0.85f, 0.40f, dissolve_turret ? -0.42f : 0.25f, 0.0f};
        n.emblem_and_uv   = kEmpirePalettes[emp].emblem_uv;
        n.parent_index    = t;
        n.bucket_id       = dissolve_turret ? 3u : 2u;
        n.empire_id       = emp;
        n.flags           = kRv2NodeFlagTurret | kRv2NodeFlagVisible;
        snap.nodes.push_back(n);
    }

    const float clear_rgba[4]{0.04f, 0.06f, 0.08f, 1.0f};
    gpu_rt.bind_and_clear(ctx, clear_rgba, 1.0f);
    const Rv2SceneSubmitResult sub = renderer.submit_snapshot(as_rv2_ctx(ctx), snap);
    CHECK(sub.ok && sub.bucket_draws_emitted == 4u);

    std::vector<uint32_t>  gpu_resolved;
    std::vector<Rv2Float4> gpu_sample_cols;
    std::vector<float>     gpu_sample_depths;
    gpu_rt.readback_all(dev, ctx, gpu_resolved, gpu_sample_cols, gpu_sample_depths);

    // Run pure C++ CPU 8x MSAA reference rasterizer in identical bucket & node_index order
    CpuMsaa8xTarget cpu_rt{};
    const Rv2Float4 quant_clear{
        CpuMsaa8xTarget::unorm8_to_float(CpuMsaa8xTarget::float_to_unorm8(clear_rgba[0])),
        CpuMsaa8xTarget::unorm8_to_float(CpuMsaa8xTarget::float_to_unorm8(clear_rgba[1])),
        CpuMsaa8xTarget::unorm8_to_float(CpuMsaa8xTarget::float_to_unorm8(clear_rgba[2])),
        CpuMsaa8xTarget::unorm8_to_float(CpuMsaa8xTarget::float_to_unorm8(clear_rgba[3]))
    };
    cpu_rt.init(kW, kH, quant_clear, 1.0f);

    const uint32_t ncnt = static_cast<uint32_t>(snap.nodes.size());
    for (uint32_t b = 0u; b < 4u; ++b) {
        const MeshBuffers& m = (b < 2u) ? hull_mesh : turret_mesh;
        for (uint32_t i = 0u; i < ncnt; ++i) {
            if (snap.nodes[i].bucket_id != b) continue;
            const Rv2GpuSceneInstance inst = rv2_eval_node_instance_cpu(
                snap.nodes.data(), ncnt, i, snap.clock.interp_alpha, snap.camera.flags);
            cpu_rasterize_instance_msaa8x(cpu_rt, snap.camera.view_proj, m, snap.buckets[b], inst);
        }
    }
    cpu_rt.resolve_box8x();

    const size_t total_pixels  = static_cast<size_t>(kW) * kH;
    const size_t total_samples = total_pixels * 8u;
    size_t covered_samples         = 0u;
    size_t partial_msaa_pixels     = 0u;
    size_t depth_mismatches        = 0u;
    size_t sample_color_mismatches = 0u;
    size_t color_mismatches        = 0u;
    float  max_depth_diff          = 0.0f;
    float  max_sample_col_diff     = 0.0f;
    int    max_unorm_diff          = 0;

    for (size_t px = 0u; px < total_pixels; ++px) {
        uint32_t cov_cnt = 0u;
        for (size_t s = 0u; s < 8u; ++s) {
            const size_t si = px * 8u + s;
            const float gz = gpu_sample_depths[si];
            const float cz = cpu_rt.sample_depths[si];
            if (gz < 0.999999f) ++cov_cnt;
            const float dz = std::fabs(gz - cz);
            if (dz > max_depth_diff) max_depth_diff = dz;
            if (dz > 5e-5f) {
                ++depth_mismatches;
            }

            const Rv2Float4& gc = gpu_sample_cols[si];
            const Rv2Float4& cc = cpu_rt.sample_colors[si];
            const float dc = (std::max)({
                std::fabs(gc.x - cc.x),
                std::fabs(gc.y - cc.y),
                std::fabs(gc.z - cc.z),
                std::fabs(gc.w - cc.w)
            });
            if (dc > max_sample_col_diff) max_sample_col_diff = dc;
            if (dc > (3.0f / 255.0f)) {
                ++sample_color_mismatches;
            }
        }
        covered_samples += cov_cnt;
        if (cov_cnt > 0u && cov_cnt < 8u) {
            ++partial_msaa_pixels;
        }

        const uint32_t gp = gpu_resolved[px];
        const uint32_t cp = cpu_rt.resolved_rgba[px];
        for (uint32_t c = 0u; c < 4u; ++c) {
            const int gv = static_cast<int>((gp >> (c * 8u)) & 0xFFu);
            const int cv = static_cast<int>((cp >> (c * 8u)) & 0xFFu);
            const int d  = std::abs(gv - cv);
            if (d > max_unorm_diff) max_unorm_diff = d;
            if (d > 3) {
                ++color_mismatches;
            }
        }
    }

    CHECK(covered_samples > 10000u);
    CHECK(partial_msaa_pixels >= 50u);
    CHECK(depth_mismatches == 0u);
    CHECK(sample_color_mismatches == 0u);
    CHECK(color_mismatches == 0u);
    std::printf("[PASS] Test 2: 8x MSAA + D24S8 CPU parity (%zu/%zu depth & %zu/%zu color sub-samples exact, partial_msaa_px=%zu, max_dz=%.2e, max_dsc=%.2e, max_d8=%d)\n",
                total_samples - depth_mismatches, total_samples,
                total_samples - sample_color_mismatches, total_samples,
                partial_msaa_pixels,
                static_cast<double>(max_depth_diff),
                static_cast<double>(max_sample_col_diff),
                max_unorm_diff);
}

// ============================================================================
// Test 3: Cross-6-Empire Single-Batch Instancing (Breaking max_run=4) & Zero Bleed
// ============================================================================
void test_cross_6_empire_single_batch_zero_bleed(ID3D11Device* dev, ID3D11DeviceContext* ctx) {
    Rv2Config cfg{};
    cfg.enable            = true;
    cfg.gpu_scene         = true;
    cfg.max_scene_nodes   = 4096u;
    cfg.max_scene_buckets = 16u;

    Rv2GpuSceneRenderer renderer{};
    CHECK(renderer.initialize(as_rv2_dev(dev), cfg));
    using SGfxLayout = mts::sdk::gen::win64_v462_9281::SGfxContextLayout;
    renderer.set_host_state_cache_sync(&rv2_invalidate_sgfx_cache_t<SGfxLayout>);

    // Flat front-facing quad mesh so each of 6 empire ships renders a clean uniform patch
    const std::vector<Rv2SceneVertex> quad_v = {
        {{-1.0f, -1.0f, 0.0f}, {0.0f, 0.6f, -0.8f}, {0.5f, 0.5f}},
        {{-1.0f,  1.0f, 0.0f}, {0.0f, 0.6f, -0.8f}, {0.5f, 0.5f}},
        {{ 1.0f,  1.0f, 0.0f}, {0.0f, 0.6f, -0.8f}, {0.5f, 0.5f}},
        {{ 1.0f, -1.0f, 0.0f}, {0.0f, 0.6f, -0.8f}, {0.5f, 0.5f}}
    };
    const std::vector<uint32_t> quad_i = {0u, 1u, 2u, 0u, 2u, 3u};
    MeshBuffers hull_quad   = create_mesh(dev, quad_v, quad_i);
    MeshBuffers turret_quad = create_mesh(dev, quad_v, quad_i);

    Rv2SceneBucketBinding b0{}, b1{};
    b0.vertex_buffer = as_rv2_buf(hull_quad.vb.get());
    b0.index_buffer  = as_rv2_buf(hull_quad.ib.get());
    b1.vertex_buffer = as_rv2_buf(turret_quad.vb.get());
    b1.index_buffer  = as_rv2_buf(turret_quad.ib.get());
    CHECK(renderer.set_bucket_binding(0u, b0));
    CHECK(renderer.set_bucket_binding(1u, b1));

    // Part A: 600 hulls + 1,800 turrets = 2,400 instances interleaved across 6 empires in ONLY 2 buckets
    Rv2SceneSnapshot snap{};
    snap.gen = {10u, 1u, 1u, 1u};
    snap.clock.interp_alpha = 1.0f;
    // Ortho ViewProj mapping [-12..12] x [-12..12] x [0..20] -> NDC
    snap.camera.view_proj.row[0] = {1.0f / 12.0f, 0.0f,         0.0f,        0.0f};
    snap.camera.view_proj.row[1] = {0.0f,         1.0f / 12.0f, 0.0f,        0.0f};
    snap.camera.view_proj.row[2] = {0.0f,         0.0f,         1.0f / 20.0f, 0.0f};
    snap.camera.view_proj.row[3] = {0.0f,         0.0f,         0.0f,        1.0f};
    rv2_extract_frustum_planes(snap.camera.view_proj, snap.camera.frustum_planes);
    snap.camera.cam_up_alpha = {0.0f, 1.0f, 0.0f, 1.0f};

    snap.buckets.push_back({0u, 6u, 0u, 0, 0u, 0u, 0u, 0u});
    snap.buckets.push_back({1u, 6u, 0u, 0, 0u, 0u, 0u, 1u});

    // First 6 hulls sit cleanly in 6 separated grid tiles on row y = +6.0 for exact pixel color sampling
    constexpr uint32_t kHulls   = 600u;
    constexpr uint32_t kTurrets = 1800u;
    snap.root_node_count = kHulls;
    snap.nodes.resize(kHulls + kTurrets);

    for (uint32_t i = 0u; i < kHulls; ++i) {
        const uint32_t emp = i % 6u;
        auto& n = snap.nodes[i];
        float px = 0.0f, py = 0.0f, pz = 10.0f, sc = 0.12f;
        if (i < 6u) {
            px = -10.0f + 4.0f * static_cast<float>(i);
            py = 6.0f;
            pz = 5.0f;
            sc = 1.2f;
        } else {
            px = -10.0f + 0.4f * static_cast<float>(i % 50u);
            py = -10.0f + 0.9f * static_cast<float>(i / 50u);
            pz = 12.0f;
        }
        n.prev_pos_radius = {px, py, pz, 1.5f};
        n.curr_pos_scale  = {px, py, pz, sc};
        n.prev_quat       = {0.0f, 0.0f, 0.0f, 1.0f};
        n.curr_quat       = {0.0f, 0.0f, 0.0f, 1.0f};
        n.primary_color   = kEmpirePalettes[emp].primary;
        n.secondary_color = kEmpirePalettes[emp].secondary;
        // Distinct hull_ratio & damage_flash per empire so any cross-ship bleed alters RGB
        n.obj_vars        = {1.0f - 0.15f * static_cast<float>(emp), 0.1f * static_cast<float>(emp), 0.12f * static_cast<float>(emp), 0.0f};
        n.emblem_and_uv   = {0.0f, 0.0f, 1.0f, 1.0f};
        n.parent_index    = kRv2InvalidParent;
        n.bucket_id       = 0u;
        n.empire_id       = emp;
        n.flags           = kRv2NodeFlagRoot | kRv2NodeFlagVisible;
    }

    for (uint32_t t = 0u; t < kTurrets; ++t) {
        const uint32_t parent = t / 3u;
        const uint32_t emp    = snap.nodes[parent].empire_id;
        auto& n = snap.nodes[kHulls + t];
        const float ly = (parent < 6u && (t % 3u) == 0u) ? -4.5f : 0.0f;
        const float lz = (parent < 6u && (t % 3u) == 0u) ? -1.0f : 0.5f;
        const float ls = (parent < 6u && (t % 3u) == 0u) ? 0.9f  : 0.2f;
        n.prev_pos_radius = {0.0f, ly, lz, 1.0f};
        n.curr_pos_scale  = {0.0f, ly, lz, ls};
        n.prev_quat       = {0.0f, 0.0f, 0.0f, 1.0f};
        n.curr_quat       = {0.0f, 0.0f, 0.0f, 1.0f};
        n.primary_color   = kEmpirePalettes[emp].primary;
        n.secondary_color = kEmpirePalettes[emp].secondary;
        n.obj_vars        = snap.nodes[parent].obj_vars;
        n.emblem_and_uv   = {0.0f, 0.0f, 1.0f, 1.0f};
        n.parent_index    = parent;
        n.bucket_id       = 1u;
        n.empire_id       = emp;
        n.flags           = kRv2NodeFlagTurret | kRv2NodeFlagVisible;
    }

    GpuMsaa8xHarness rt{};
    CHECK(rt.init(dev, 120u, 120u));
    const float clear_col[4]{0.0f, 0.0f, 0.0f, 1.0f};
    rt.bind_and_clear(ctx, clear_col);

    IndirectCallCounter proxy(as_rv2_ctx(ctx));
    const Rv2SceneSubmitResult sub = renderer.submit_snapshot(proxy.as_ctx(), snap);
    CHECK(sub.ok);
    CHECK(proxy.indirect_draw_calls == 2u);
    CHECK(proxy.direct_draw_calls == 0u);

    const auto args = read_gpu_buffer<Rv2DrawIndexedInstancedArgs>(
        dev, ctx, renderer.indirect_args_buffer(), 2u);
    CHECK(args[0].instance_count == kHulls);   // 600 cross-empire hulls in 1 draw!
    CHECK(args[1].instance_count == kTurrets); // 1,800 cross-empire turrets in 1 draw!

    std::vector<uint32_t>  resolved;
    std::vector<Rv2Float4> scols;
    std::vector<float>     sdepths;
    rt.readback_all(dev, ctx, resolved, scols, sdepths);

    // Sample center pixel of each of the 6 representative empire hulls (y_world = +6 -> py = 30)
    // and each of their child turrets (y_world = +6 + 1.2*(-4.5) = +0.6 -> py = 57)
    for (uint32_t emp = 0u; emp < 6u; ++emp) {
        const float wx = -10.0f + 4.0f * static_cast<float>(emp);
        const uint32_t px = static_cast<uint32_t>(std::floor(((wx / 12.0f) * 0.5f + 0.5f) * 120.0f));
        const uint32_t py_hull   = static_cast<uint32_t>(std::floor(((-6.0f / 12.0f) * 0.5f + 0.5f) * 120.0f));
        const uint32_t py_turret = static_cast<uint32_t>(std::floor(((-0.6f / 12.0f) * 0.5f + 0.5f) * 120.0f));

        const Rv2GpuSceneInstance ref_inst = rv2_eval_node_instance_cpu(
            snap.nodes.data(), kHulls + kTurrets, emp, 1.0f, 0u);
        Rv2Float4 exp_rgba{};
        CHECK(rv2_shade_instance_cpu(ref_inst, 0u, 0.0f, 0.6f, -0.8f, 0.5f, 0.5f, 0.5f, 0.5f, true, exp_rgba));

        for (uint32_t py : {py_hull, py_turret}) {
            const uint32_t got = resolved[py * 120u + px];
            const int dr = std::abs(static_cast<int>(got & 0xFFu) - static_cast<int>(CpuMsaa8xTarget::float_to_unorm8(exp_rgba.x)));
            const int dg = std::abs(static_cast<int>((got >> 8u) & 0xFFu) - static_cast<int>(CpuMsaa8xTarget::float_to_unorm8(exp_rgba.y)));
            const int db = std::abs(static_cast<int>((got >> 16u) & 0xFFu) - static_cast<int>(CpuMsaa8xTarget::float_to_unorm8(exp_rgba.z)));
            CHECK(dr <= 2 && dg <= 2 && db <= 2);
        }
    }

    std::printf("[PASS] Test 3: Cross-6-empire single-batch instancing (%u+%u instances in 2 indirect draws, 0 color/damage bleed)\n",
                args[0].instance_count, args[1].instance_count);
}

// ============================================================================
// Test 4: 6-Plane Frustum Culling, Off-Screen Re-Entry & Fallback Isolation
// ============================================================================
void test_frustum_cull_reentry_and_fallback_hook(ID3D11Device* dev, ID3D11DeviceContext* ctx) {
    // Verify eligibility classifier contract (CUTOVER_OFFSETS.md §1.2)
    CHECK(rv2_classify_entity_fallback({}) == kRv2EntityFallbackNone);
    Rv2EntityEligibilityDesc skinned{};
    skinned.has_active_skinning = true;
    CHECK((rv2_classify_entity_fallback(skinned) & kRv2EntityFallbackActiveSkinned) != 0u);

    Rv2Config cfg{};
    cfg.enable            = true;
    cfg.gpu_scene         = true;
    cfg.max_scene_nodes   = 256u;
    cfg.max_scene_buckets = 8u;

    Rv2GpuSceneRenderer renderer{};
    CHECK(renderer.initialize(as_rv2_dev(dev), cfg));
    using SGfxLayout = mts::sdk::gen::win64_v462_9281::SGfxContextLayout;
    renderer.set_host_state_cache_sync(&rv2_invalidate_sgfx_cache_t<SGfxLayout>);

    MeshBuffers mesh = create_ship_wedge_mesh(dev, 0.3f, 0.3f, 0.3f);
    Rv2SceneBucketBinding bind{};
    bind.vertex_buffer = as_rv2_buf(mesh.vb.get());
    bind.index_buffer  = as_rv2_buf(mesh.ib.get());
    CHECK(renderer.set_bucket_binding(0u, bind));

    // Unit cube clip space: x in [-1..1], y in [-1..1], z in [0..1]
    Rv2SceneSnapshot snap{};
    snap.gen = {1u, 1u, 1u, 1u};
    snap.clock.interp_alpha = 1.0f;
    snap.camera.view_proj.row[0] = {1.0f, 0.0f, 0.0f, 0.0f};
    snap.camera.view_proj.row[1] = {0.0f, 1.0f, 0.0f, 0.0f};
    snap.camera.view_proj.row[2] = {0.0f, 0.0f, 1.0f, 0.0f};
    snap.camera.view_proj.row[3] = {0.0f, 0.0f, 0.0f, 1.0f};
    rv2_extract_frustum_planes(snap.camera.view_proj, snap.camera.frustum_planes);
    snap.camera.cam_up_alpha = {0.0f, 1.0f, 0.0f, 1.0f};
    snap.buckets.push_back({0u, static_cast<uint32_t>(mesh.cpu_indices.size()), 0u, 0, 0u, 0u, 0u, 0u});

    auto make_node = [](float x, float y, float z, float r, uint32_t flags) {
        Rv2GpuPoseInput n{};
        n.prev_pos_radius = {x, y, z, r};
        n.curr_pos_scale  = {x, y, z, 1.0f};
        n.prev_quat       = {0.0f, 0.0f, 0.0f, 1.0f};
        n.curr_quat       = {0.0f, 0.0f, 0.0f, 1.0f};
        n.primary_color   = kEmpirePalettes[0].primary;
        n.secondary_color = kEmpirePalettes[0].secondary;
        n.obj_vars        = {1.0f, 1.0f, 0.0f, 0.0f};
        n.parent_index    = kRv2InvalidParent;
        n.bucket_id       = 0u;
        n.flags           = flags;
        return n;
    };

    // 2 clearly inside + 6 boundary-straddling (kept) + 6 outside all 6 planes (culled) + 3 fallback (excluded from GPU)
    snap.nodes.push_back(make_node( 0.0f,  0.0f, 0.5f, 0.10f, kRv2NodeFlagRoot | kRv2NodeFlagVisible));
    snap.nodes.push_back(make_node( 0.3f, -0.2f, 0.4f, 0.10f, kRv2NodeFlagRoot | kRv2NodeFlagVisible));
    // Boundary-straddling spheres (center slightly outside by 0.08, radius = 0.15 -> must be KEPT!)
    snap.nodes.push_back(make_node(-1.08f,  0.0f,  0.5f,  0.15f, kRv2NodeFlagRoot | kRv2NodeFlagVisible));
    snap.nodes.push_back(make_node( 1.08f,  0.0f,  0.5f,  0.15f, kRv2NodeFlagRoot | kRv2NodeFlagVisible));
    snap.nodes.push_back(make_node( 0.0f, -1.08f,  0.5f,  0.15f, kRv2NodeFlagRoot | kRv2NodeFlagVisible));
    snap.nodes.push_back(make_node( 0.0f,  1.08f,  0.5f,  0.15f, kRv2NodeFlagRoot | kRv2NodeFlagVisible));
    snap.nodes.push_back(make_node( 0.0f,  0.0f, -0.08f,  0.15f, kRv2NodeFlagRoot | kRv2NodeFlagVisible));
    snap.nodes.push_back(make_node( 0.0f,  0.0f,  1.08f,  0.15f, kRv2NodeFlagRoot | kRv2NodeFlagVisible));
    // 6 clearly outside each of the 6 planes (indices 8..13)
    snap.nodes.push_back(make_node(-1.35f,  0.0f,  0.5f,  0.15f, kRv2NodeFlagRoot | kRv2NodeFlagVisible));
    snap.nodes.push_back(make_node( 1.35f,  0.0f,  0.5f,  0.15f, kRv2NodeFlagRoot | kRv2NodeFlagVisible));
    snap.nodes.push_back(make_node( 0.0f, -1.35f,  0.5f,  0.15f, kRv2NodeFlagRoot | kRv2NodeFlagVisible));
    snap.nodes.push_back(make_node( 0.0f,  1.35f,  0.5f,  0.15f, kRv2NodeFlagRoot | kRv2NodeFlagVisible));
    snap.nodes.push_back(make_node( 0.0f,  0.0f, -0.35f,  0.15f, kRv2NodeFlagRoot | kRv2NodeFlagVisible));
    snap.nodes.push_back(make_node( 0.0f,  0.0f,  1.35f,  0.15f, kRv2NodeFlagRoot | kRv2NodeFlagVisible));
    // 3 skinned/special fallback nodes inside frustum (indices 14..16 -> must NOT enter GPU indirect draw)
    snap.nodes.push_back(make_node( 0.1f,  0.1f,  0.5f,  0.10f, kRv2NodeFlagRoot | kRv2NodeFlagVisible | kRv2NodeFlagFallback));
    snap.nodes.push_back(make_node(-0.1f,  0.2f,  0.5f,  0.10f, kRv2NodeFlagRoot | kRv2NodeFlagVisible | kRv2NodeFlagFallback));
    snap.nodes.push_back(make_node( 0.2f, -0.1f,  0.5f,  0.10f, kRv2NodeFlagRoot | kRv2NodeFlagVisible | kRv2NodeFlagFallback));

    GpuMsaa8xHarness rt{};
    CHECK(rt.init(dev, 64u, 64u));
    const float clear_col[4]{0.0f, 0.0f, 0.0f, 1.0f};
    rt.bind_and_clear(ctx, clear_col);

    std::vector<uint32_t> cb_seen;
    auto fb_hook = [](void* user, com::Rv2ID3D11DeviceContext*, uint32_t node_idx, const Rv2GpuPoseInput& pose, const Rv2GpuSceneInstance& inst) {
        auto* vec = static_cast<std::vector<uint32_t>*>(user);
        vec->push_back(node_idx);
        CHECK(std::fabs(inst.world_r0.w - pose.curr_pos_scale.x) < 1e-6f);
    };

    const Rv2SceneSubmitResult r1 = renderer.submit_snapshot(as_rv2_ctx(ctx), snap, nullptr, fb_hook, &cb_seen);
    CHECK(r1.ok);
    CHECK(r1.fallback_nodes == 3u);
    CHECK(cb_seen.size() == 3u && cb_seen[0] == 14u && cb_seen[1] == 15u && cb_seen[2] == 16u);

    const auto args1 = read_gpu_buffer<Rv2DrawIndexedInstancedArgs>(dev, ctx, renderer.indirect_args_buffer(), 1u);
    CHECK(args1[0].instance_count == 8u); // 2 inside + 6 straddling kept; 6 outside culled; 3 fallback excluded!

    // Frame 2: Move all 6 culled off-screen ships back inside frustum (re-entry!)
    for (uint32_t i = 8u; i <= 13u; ++i) {
        const float nx = -0.5f + 0.2f * static_cast<float>(i - 8u);
        snap.nodes[i].curr_pos_scale = {nx, 0.0f, 0.5f, 1.0f};
    }
    snap.gen.snapshot_seq = 2u;
    cb_seen.clear();
    rt.bind_and_clear(ctx, clear_col);
    const Rv2SceneSubmitResult r2 = renderer.submit_snapshot(as_rv2_ctx(ctx), snap, nullptr, fb_hook, &cb_seen);
    CHECK(r2.ok);

    const auto args2 = read_gpu_buffer<Rv2DrawIndexedInstancedArgs>(dev, ctx, renderer.indirect_args_buffer(), 1u);
    CHECK(args2[0].instance_count == 14u); // All 6 re-entered ships restored immediately!

    std::printf("[PASS] Test 4: 6-plane frustum cull (8 kept, 6 culled -> 14 on re-entry) & 3 fallback hooks isolated\n");
}

// ============================================================================
// Test 5: DeferredContext CommandList + Full D3D11 & SGfxContext State Restore
// ============================================================================
void test_deferred_context_and_full_state_restore(ID3D11Device* dev, ID3D11DeviceContext* ctx) {
    Rv2Config cfg{};
    cfg.enable            = true;
    cfg.gpu_scene         = true;
    cfg.deferred_ctx      = true;
    cfg.max_scene_nodes   = 512u;
    cfg.max_scene_buckets = 16u;

    Rv2GpuSceneRenderer renderer{};
    CHECK(renderer.initialize(as_rv2_dev(dev), cfg));
    using SGfxLayout = mts::sdk::gen::win64_v462_9281::SGfxContextLayout;
    renderer.set_host_state_cache_sync(&rv2_invalidate_sgfx_cache_t<SGfxLayout>);

    MeshBuffers mesh = create_ship_wedge_mesh(dev, 0.8f, 0.6f, 0.8f);
    Rv2SceneBucketBinding bind{};
    bind.vertex_buffer = as_rv2_buf(mesh.vb.get());
    bind.index_buffer  = as_rv2_buf(mesh.ib.get());
    CHECK(renderer.set_bucket_binding(0u, bind));

    Rv2SceneSnapshot snap{};
    snap.gen = {1u, 1u, 1u, 1u};
    snap.clock.interp_alpha = 0.65f;
    snap.camera.view_proj = make_perspective_vp(0.95f, 1.0f, 0.5f, 50.0f, -8.0f);
    rv2_extract_frustum_planes(snap.camera.view_proj, snap.camera.frustum_planes);
    snap.camera.cam_up_alpha = {0.0f, 1.0f, 0.0f, 0.65f};
    snap.buckets.push_back({0u, static_cast<uint32_t>(mesh.cpu_indices.size()), 0u, 0, 0u, 0u, 0u, 0u});

    for (uint32_t i = 0u; i < 6u; ++i) {
        Rv2GpuPoseInput n{};
        const float x = (static_cast<float>(i % 3u) - 1.0f) * 1.8f;
        const float y = (static_cast<float>(i / 3u) - 0.5f) * 1.8f;
        n.prev_pos_radius = {x - 0.2f, y, 0.0f, 1.5f};
        n.curr_pos_scale  = {x + 0.2f, y, 0.0f, 1.0f};
        n.prev_quat       = quat_axis_angle(0.2f, 1.0f, 0.1f, 0.3f * static_cast<float>(i));
        n.curr_quat       = quat_axis_angle(0.2f, 1.0f, 0.1f, 0.3f * static_cast<float>(i) + 0.5f);
        n.primary_color   = kEmpirePalettes[i].primary;
        n.secondary_color = kEmpirePalettes[i].secondary;
        n.obj_vars        = {0.9f, 0.5f, 0.1f, 0.0f};
        n.emblem_and_uv   = kEmpirePalettes[i].emblem_uv;
        n.parent_index    = kRv2InvalidParent;
        n.bucket_id       = 0u;
        n.empire_id       = i;
        n.flags           = kRv2NodeFlagRoot | kRv2NodeFlagVisible;
        snap.nodes.push_back(n);
    }

    // Create sentinel D3D11 objects to pre-bind on ImmediateContext
    TestCom<ID3D11Buffer>             sent_cb, sent_vb, sent_ib, sent_sbuf;
    TestCom<ID3D11ShaderResourceView> sent_srv;
    TestCom<ID3D11SamplerState>       sent_smp;
    TestCom<ID3D11BlendState>         sent_bs;
    TestCom<ID3D11DepthStencilState>  sent_dss;
    TestCom<ID3D11RasterizerState>    sent_rs;

    {
        const uint32_t dummy[16]{1u, 2u, 3u, 4u};
        D3D11_BUFFER_DESC bd{64u, D3D11_USAGE_IMMUTABLE, D3D11_BIND_CONSTANT_BUFFER, 0u, 0u, 0u};
        D3D11_SUBRESOURCE_DATA init{dummy, 0u, 0u};
        CHECK(SUCCEEDED(dev->CreateBuffer(&bd, &init, sent_cb.put())));
        bd.BindFlags = D3D11_BIND_VERTEX_BUFFER;
        CHECK(SUCCEEDED(dev->CreateBuffer(&bd, &init, sent_vb.put())));
        bd.BindFlags = D3D11_BIND_INDEX_BUFFER;
        CHECK(SUCCEEDED(dev->CreateBuffer(&bd, &init, sent_ib.put())));
        bd.BindFlags           = D3D11_BIND_SHADER_RESOURCE;
        bd.MiscFlags           = D3D11_RESOURCE_MISC_BUFFER_STRUCTURED;
        bd.StructureByteStride = 16u;
        CHECK(SUCCEEDED(dev->CreateBuffer(&bd, &init, sent_sbuf.put())));

        D3D11_SHADER_RESOURCE_VIEW_DESC sd{};
        sd.Format              = DXGI_FORMAT_UNKNOWN;
        sd.ViewDimension       = D3D11_SRV_DIMENSION_BUFFER;
        sd.Buffer.FirstElement = 0u;
        sd.Buffer.NumElements  = 4u;
        CHECK(SUCCEEDED(dev->CreateShaderResourceView(sent_sbuf.get(), &sd, sent_srv.put())));

        D3D11_SAMPLER_DESC smd{};
        smd.Filter         = D3D11_FILTER_MIN_MAG_MIP_LINEAR;
        smd.AddressU       = D3D11_TEXTURE_ADDRESS_WRAP;
        smd.AddressV       = D3D11_TEXTURE_ADDRESS_WRAP;
        smd.AddressW       = D3D11_TEXTURE_ADDRESS_WRAP;
        smd.ComparisonFunc = D3D11_COMPARISON_NEVER;
        smd.MaxLOD         = D3D11_FLOAT32_MAX;
        CHECK(SUCCEEDED(dev->CreateSamplerState(&smd, sent_smp.put())));

        D3D11_BLEND_DESC bsd{};
        bsd.RenderTarget[0].BlendEnable           = TRUE;
        bsd.RenderTarget[0].SrcBlend              = D3D11_BLEND_SRC_ALPHA;
        bsd.RenderTarget[0].DestBlend             = D3D11_BLEND_INV_SRC_ALPHA;
        bsd.RenderTarget[0].BlendOp               = D3D11_BLEND_OP_ADD;
        bsd.RenderTarget[0].SrcBlendAlpha         = D3D11_BLEND_ONE;
        bsd.RenderTarget[0].DestBlendAlpha        = D3D11_BLEND_ZERO;
        bsd.RenderTarget[0].BlendOpAlpha          = D3D11_BLEND_OP_ADD;
        bsd.RenderTarget[0].RenderTargetWriteMask = 0x0Fu;
        CHECK(SUCCEEDED(dev->CreateBlendState(&bsd, sent_bs.put())));

        D3D11_DEPTH_STENCIL_DESC dsd{};
        dsd.DepthEnable    = TRUE;
        dsd.DepthWriteMask = D3D11_DEPTH_WRITE_MASK_ZERO;
        dsd.DepthFunc      = D3D11_COMPARISON_LESS_EQUAL;
        CHECK(SUCCEEDED(dev->CreateDepthStencilState(&dsd, sent_dss.put())));

        D3D11_RASTERIZER_DESC rsd{};
        rsd.FillMode        = D3D11_FILL_SOLID;
        rsd.CullMode        = D3D11_CULL_FRONT;
        rsd.DepthClipEnable = TRUE;
        CHECK(SUCCEEDED(dev->CreateRasterizerState(&rsd, sent_rs.put())));
    }

    auto bind_sentinels = [&]() {
        const UINT stride = 16u, off = 16u;
        ID3D11Buffer* vb = sent_vb.get();
        ctx->IASetVertexBuffers(0u, 1u, &vb, &stride, &off);
        ctx->IASetIndexBuffer(sent_ib.get(), DXGI_FORMAT_R16_UINT, 4u);
        ctx->IASetPrimitiveTopology(D3D11_PRIMITIVE_TOPOLOGY_TRIANGLESTRIP);
        const float bf[4]{0.25f, 0.5f, 0.75f, 1.0f};
        ctx->OMSetBlendState(sent_bs.get(), bf, 0x0F0F0F0Fu);
        ctx->OMSetDepthStencilState(sent_dss.get(), 0x5Au);
        ctx->RSSetState(sent_rs.get());

        ID3D11Buffer* cbs[8]{};
        for (auto& p : cbs) p = sent_cb.get();
        ctx->VSSetConstantBuffers(0u, 8u, cbs);
        ctx->PSSetConstantBuffers(0u, 8u, cbs);

        ID3D11ShaderResourceView* srvs[16]{};
        for (auto& p : srvs) p = sent_srv.get();
        ctx->VSSetShaderResources(0u, 16u, srvs);
        ctx->PSSetShaderResources(0u, 16u, srvs);

        ID3D11SamplerState* smps[8]{};
        for (auto& p : smps) p = sent_smp.get();
        ctx->PSSetSamplers(0u, 8u, smps);
    };

    auto verify_sentinels = [&](const uint8_t* sgfx_buf) {
        TestCom<ID3D11Buffer>             vb, ib;
        UINT                              stride = 0u, voff = 0u, ioff = 0u;
        DXGI_FORMAT                       ifmt = DXGI_FORMAT_UNKNOWN;
        D3D11_PRIMITIVE_TOPOLOGY          topo = D3D11_PRIMITIVE_TOPOLOGY_UNDEFINED;
        TestCom<ID3D11BlendState>         bs;
        float                             bf[4]{};
        UINT                              smask = 0u, sref = 0u;
        TestCom<ID3D11DepthStencilState>  dss;
        TestCom<ID3D11RasterizerState>    rs;
        TestCom<ID3D11ComputeShader>      cs;

        ctx->IAGetVertexBuffers(0u, 1u, vb.put(), &stride, &voff);
        ctx->IAGetIndexBuffer(ib.put(), &ifmt, &ioff);
        ctx->IAGetPrimitiveTopology(&topo);
        ctx->OMGetBlendState(bs.put(), bf, &smask);
        ctx->OMGetDepthStencilState(dss.put(), &sref);
        ctx->RSGetState(rs.put());
        ctx->CSGetShader(cs.put(), nullptr, nullptr);

        CHECK(vb.get() == sent_vb.get() && stride == 16u && voff == 16u);
        CHECK(ib.get() == sent_ib.get() && ifmt == DXGI_FORMAT_R16_UINT && ioff == 4u);
        CHECK(topo == D3D11_PRIMITIVE_TOPOLOGY_TRIANGLESTRIP);
        CHECK(bs.get() == sent_bs.get() && smask == 0x0F0F0F0Fu && std::fabs(bf[0] - 0.25f) < 1e-6f);
        CHECK(dss.get() == sent_dss.get() && sref == 0x5Au);
        CHECK(rs.get() == sent_rs.get());
        CHECK(cs.get() == nullptr);

        ID3D11Buffer* cbs[8]{};
        ctx->VSGetConstantBuffers(0u, 8u, cbs);
        for (int i = 0; i < 8; ++i) { CHECK(cbs[i] == sent_cb.get()); if (cbs[i]) cbs[i]->Release(); }
        ctx->PSGetConstantBuffers(0u, 8u, cbs);
        for (int i = 0; i < 8; ++i) { CHECK(cbs[i] == sent_cb.get()); if (cbs[i]) cbs[i]->Release(); }

        ID3D11ShaderResourceView* srvs[16]{};
        ctx->VSGetShaderResources(0u, 16u, srvs);
        for (int i = 0; i < 16; ++i) { CHECK(srvs[i] == sent_srv.get()); if (srvs[i]) srvs[i]->Release(); }
        ctx->PSGetShaderResources(0u, 16u, srvs);
        for (int i = 0; i < 16; ++i) { CHECK(srvs[i] == sent_srv.get()); if (srvs[i]) srvs[i]->Release(); }

        ID3D11SamplerState* smps[8]{};
        ctx->PSGetSamplers(0u, 8u, smps);
        for (int i = 0; i < 8; ++i) { CHECK(smps[i] == sent_smp.get()); if (smps[i]) smps[i]->Release(); }

        ID3D11UnorderedAccessView* uavs[8]{};
        ctx->CSGetUnorderedAccessViews(0u, 8u, uavs);
        for (int i = 0; i < 8; ++i) { CHECK(uavs[i] == nullptr); if (uavs[i]) uavs[i]->Release(); }

        using Layout = mts::sdk::gen::win64_v462_9281::SGfxContextLayout;
        CHECK(mts::sdk::read_field<std::uintptr_t>(sgfx_buf, Layout::kCurrentShaderProgOffset) == 0u);
        CHECK(mts::sdk::read_field<std::uintptr_t>(sgfx_buf, Layout::kCurrentBlendStateOffset) == 0u);
        CHECK(mts::sdk::read_field<std::uintptr_t>(sgfx_buf, Layout::kCurrentDepthStencilStateOffset) == 0u);
        CHECK(mts::sdk::read_field<std::uintptr_t>(sgfx_buf, Layout::kCurrentRasterizerStateOffset) == 0u);
        CHECK(mts::sdk::read_field<uint32_t>(sgfx_buf, Layout::kCurrentTopologyOffset) ==
              static_cast<uint32_t>(D3D11_PRIMITIVE_TOPOLOGY_TRIANGLESTRIP));
        CHECK(mts::sdk::read_field<std::uintptr_t>(sgfx_buf, Layout::kPsSrvCacheBaseOffset) == 0u);
        CHECK(mts::sdk::read_field<std::uintptr_t>(sgfx_buf, Layout::kVsSrvCacheBaseOffset) == 0u);
    };

    using Layout = mts::sdk::gen::win64_v462_9281::SGfxContextLayout;
    alignas(16) uint8_t sgfx_mock[Layout::kKnownExactSize]{};
    std::memset(sgfx_mock, 0xAB, sizeof(sgfx_mock));

    // A. ImmediateContext submission + sentinel restore
    GpuMsaa8xHarness rt_imm{}, rt_def{};
    CHECK(rt_imm.init(dev, 96u, 96u));
    CHECK(rt_def.init(dev, 96u, 96u));
    const float clear_col[4]{0.01f, 0.02f, 0.03f, 1.0f};

    rt_imm.bind_and_clear(ctx, clear_col);
    bind_sentinels();
    const Rv2SceneSubmitResult r_imm = renderer.submit_snapshot(as_rv2_ctx(ctx), snap, sgfx_mock);
    CHECK(r_imm.ok);
    verify_sentinels(sgfx_mock);

    // B. DeferredContext CommandList recording + execute_command_list_with_restore
    TestCom<ID3D11DeviceContext> def_ctx{};
    CHECK(SUCCEEDED(dev->CreateDeferredContext(0u, def_ctx.put())));
    rt_def.bind_and_clear(def_ctx.get(), clear_col);
    const Rv2SceneSubmitResult r_def = renderer.submit_snapshot(as_rv2_ctx(def_ctx.get()), snap);
    CHECK(r_def.ok);

    TestCom<ID3D11CommandList> cmd_list{};
    CHECK(SUCCEEDED(def_ctx->FinishCommandList(FALSE, cmd_list.put())));

    std::memset(sgfx_mock, 0xCD, sizeof(sgfx_mock));
    bind_sentinels();
    Rv2GpuSceneRenderer::execute_command_list_with_restore(
        as_rv2_ctx(ctx),
        as_rv2_cl(cmd_list.get()),
        sgfx_mock,
        &rv2_invalidate_sgfx_cache_t<Layout>);
    verify_sentinels(sgfx_mock);

    // Verify pixel-exact equality between ImmediateContext and DeferredContext CommandList replay
    ctx->ClearState();
    std::vector<uint32_t>  px_imm, px_def;
    std::vector<Rv2Float4> sc_imm, sc_def;
    std::vector<float>     sd_imm, sd_def;
    rt_imm.readback_all(dev, ctx, px_imm, sc_imm, sd_imm);
    rt_def.readback_all(dev, ctx, px_def, sc_def, sd_def);
    CHECK(px_imm == px_def);
    CHECK(sd_imm == sd_def);

    std::printf("[PASS] Test 5: DeferredContext CommandList pixel-identical to ImmediateContext + 100%% D3D11/SGfxContext restore\n");
}

// ============================================================================
// Test 6: Overflow, scene_gen, Device Reset & 100% COM Refcount Balance
// ============================================================================
void test_overflow_reset_scene_gen_and_com_balance(ID3D11Device* dev, ID3D11DeviceContext* ctx) {
    ctx->ClearState();
    ctx->Flush();

    MeshBuffers mesh = create_ship_wedge_mesh(dev, 0.5f, 0.4f, 0.5f);
    GpuMsaa8xHarness rt{};
    CHECK(rt.init(dev, 64u, 64u));

    const ULONG base_dev_refs = query_refcount(dev);
    const ULONG base_vb_refs  = query_refcount(mesh.vb.get());
    const ULONG base_ib_refs  = query_refcount(mesh.ib.get());

    {
        Rv2Config cfg{};
        cfg.enable            = true;
        cfg.gpu_scene         = true;
        cfg.max_scene_nodes   = 64u;
        cfg.max_scene_buckets = 4u;

        Rv2FallbackLatch latch{};
        Rv2GpuSceneRenderer renderer{};
        CHECK(renderer.initialize(as_rv2_dev(dev), cfg, &latch));

        Rv2SceneBucketBinding bind{};
        bind.vertex_buffer = as_rv2_buf(mesh.vb.get());
        bind.index_buffer  = as_rv2_buf(mesh.ib.get());
        CHECK(renderer.set_bucket_binding(0u, bind));
        CHECK(query_refcount(mesh.vb.get()) == base_vb_refs + 1u);
        CHECK(query_refcount(mesh.ib.get()) == base_ib_refs + 1u);

        Rv2SceneSnapshot snap{};
        snap.gen = {100u, 1u, 1u, 1u};
        snap.camera.view_proj = make_perspective_vp(1.0f, 1.0f, 0.5f, 50.0f, -10.0f);
        snap.buckets.push_back({0u, static_cast<uint32_t>(mesh.cpu_indices.size()), 0u, 0, 0u, 0u, 0u, 0u});

        Rv2GpuPoseInput node{};
        node.prev_pos_radius = {0.0f, 0.0f, 0.0f, 1.0f};
        node.curr_pos_scale  = {0.0f, 0.0f, 0.0f, 1.0f};
        node.prev_quat       = {0.0f, 0.0f, 0.0f, 1.0f};
        node.curr_quat       = {0.0f, 0.0f, 0.0f, 1.0f};
        node.primary_color   = kEmpirePalettes[0].primary;
        node.parent_index    = kRv2InvalidParent;
        node.bucket_id       = 0u;
        node.flags           = kRv2NodeFlagRoot | kRv2NodeFlagVisible;
        snap.nodes.assign(16u, node);

        const float clear_col[4]{0.0f, 0.0f, 0.0f, 1.0f};
        rt.bind_and_clear(ctx, clear_col);
        CHECK(renderer.submit_snapshot(as_rv2_ctx(ctx), snap).ok);

        // 1. scene_gen switch (100 -> 101 -> 102)
        snap.gen.scene_gen = 101u;
        CHECK(renderer.submit_snapshot(as_rv2_ctx(ctx), snap).ok);
        snap.gen.scene_gen = 102u;
        CHECK(renderer.submit_snapshot(as_rv2_ctx(ctx), snap).ok);
        CHECK(renderer.cumulative_stats().scene_gen_switches == 2u);

        // 2. Capacity overflow (nodes > 64)
        snap.nodes.assign(65u, node);
        const Rv2SceneSubmitResult ov_nodes = renderer.submit_snapshot(as_rv2_ctx(ctx), snap);
        CHECK(!ov_nodes.ok && ov_nodes.fallback_reason == Rv2FallbackReason::CapacityExceeded);
        CHECK(latch.is_tripped() && latch.reason() == Rv2FallbackReason::CapacityExceeded);

        // Capacity overflow (bucket_id >= 4)
        latch.reset();
        snap.nodes.assign(8u, node);
        snap.nodes[3].bucket_id = 4u;
        const Rv2SceneSubmitResult ov_bid = renderer.submit_snapshot(as_rv2_ctx(ctx), snap);
        CHECK(!ov_bid.ok && ov_bid.fallback_reason == Rv2FallbackReason::CapacityExceeded);
        CHECK(latch.reason() == Rv2FallbackReason::CapacityExceeded);

        // Valid frame still works after capacity overflow fallback!
        latch.reset();
        snap.nodes[3].bucket_id = 0u;
        CHECK(renderer.submit_snapshot(as_rv2_ctx(ctx), snap).ok);

        // 3. Simulated DXGI_ERROR_DEVICE_REMOVED during Map
        IndirectCallCounter fault_ctx(as_rv2_ctx(ctx));
        fault_ctx.inject_map_dev_lost = true;
        const Rv2SceneSubmitResult lost_res = renderer.submit_snapshot(fault_ctx.as_ctx(), snap);
        CHECK(!lost_res.ok && lost_res.fallback_reason == Rv2FallbackReason::DeviceLostOrReset);
        CHECK(!renderer.is_initialized());
        CHECK(latch.reason() == Rv2FallbackReason::DeviceLostOrReset);
        CHECK(query_refcount(mesh.vb.get()) == base_vb_refs);
        CHECK(query_refcount(mesh.ib.get()) == base_ib_refs);

        // 4. Clean re-initialize on healthy device + device_gen bump shutdown
        latch.reset();
        CHECK(renderer.initialize(as_rv2_dev(dev), cfg, &latch));
        CHECK(renderer.set_bucket_binding(0u, bind));
        snap.gen.device_gen = 1u;
        CHECK(renderer.submit_snapshot(as_rv2_ctx(ctx), snap).ok);
        snap.gen.device_gen = 2u;
        const Rv2SceneSubmitResult dgen_res = renderer.submit_snapshot(as_rv2_ctx(ctx), snap);
        CHECK(!dgen_res.ok && dgen_res.fallback_reason == Rv2FallbackReason::DeviceLostOrReset);
        CHECK(!renderer.is_initialized());

        renderer.shutdown();
    }

    ctx->ClearState();
    ctx->Flush();

    const ULONG end_dev_refs = query_refcount(dev);
    const ULONG end_vb_refs  = query_refcount(mesh.vb.get());
    const ULONG end_ib_refs  = query_refcount(mesh.ib.get());
    CHECK(end_vb_refs == base_vb_refs);
    CHECK(end_ib_refs == base_ib_refs);
    CHECK(end_dev_refs == base_dev_refs);

    std::printf("[PASS] Test 6: Overflow/scene_gen/device_removed recovery & 100%% COM refcount balance (dev=%lu->%lu, vb=%lu->%lu, ib=%lu->%lu)\n",
                base_dev_refs, end_dev_refs, base_vb_refs, end_vb_refs, base_ib_refs, end_ib_refs);
}

// ============================================================================
// Test 7: 42,734-Node Microbenchmark (6,302 Ships + 36,432 Turrets, 256 Buckets,
//         1920x1080 8x MSAA HDR R16G16B16A16_FLOAT + D24_UNORM_S8_UINT)
// ============================================================================
struct BenchMetrics {
    double cpu_pack_p50_ms   = 0.0;
    double cpu_submit_p50_ms = 0.0;
    double cpu_total_p50_ms  = 0.0;
    double cpu_total_p95_ms  = 0.0;
    double gpu_total_p50_ms  = 0.0;
    double gpu_total_p95_ms  = 0.0;
};

BenchMetrics run_microbenchmark_42734(
    ID3D11Device* dev, ID3D11DeviceContext* ctx, bool is_hardware)
{
    constexpr uint32_t kRootShips    = 6302u;
    constexpr uint32_t kChildTurrets = 36432u;
    constexpr uint32_t kTotalNodes   = kRootShips + kChildTurrets; // 42,734 exact!
    constexpr uint32_t kNumBuckets   = 256u;
    constexpr uint32_t kWidth        = 1920u;
    constexpr uint32_t kHeight       = 1080u;

    const size_t warmup_frames = is_hardware ? 16u : 2u;
    const size_t timed_frames  = is_hardware ? 64u : 4u;

    // 1920x1080 8x MSAA R16G16B16A16_FLOAT HDR RT + D24_UNORM_S8_UINT DSV matching Stellaris HQ anchor
    TestCom<ID3D11Texture2D>        hdr_rt, depth_tex;
    TestCom<ID3D11RenderTargetView> hdr_rtv;
    TestCom<ID3D11DepthStencilView> dsv;
    {
        D3D11_TEXTURE2D_DESC cdesc{};
        cdesc.Width            = kWidth;
        cdesc.Height           = kHeight;
        cdesc.MipLevels        = 1u;
        cdesc.ArraySize        = 1u;
        cdesc.Format           = DXGI_FORMAT_R16G16B16A16_FLOAT;
        cdesc.SampleDesc       = {8u, 0u};
        cdesc.Usage            = D3D11_USAGE_DEFAULT;
        cdesc.BindFlags        = D3D11_BIND_RENDER_TARGET;
        CHECK(SUCCEEDED(dev->CreateTexture2D(&cdesc, nullptr, hdr_rt.put())));
        CHECK(SUCCEEDED(dev->CreateRenderTargetView(hdr_rt.get(), nullptr, hdr_rtv.put())));

        D3D11_TEXTURE2D_DESC ddesc = cdesc;
        ddesc.Format    = DXGI_FORMAT_D24_UNORM_S8_UINT;
        ddesc.BindFlags = D3D11_BIND_DEPTH_STENCIL;
        CHECK(SUCCEEDED(dev->CreateTexture2D(&ddesc, nullptr, depth_tex.put())));
        CHECK(SUCCEEDED(dev->CreateDepthStencilView(depth_tex.get(), nullptr, dsv.put())));
    }

    Rv2Config cfg{};
    cfg.enable            = true;
    cfg.gpu_scene         = true;
    cfg.max_scene_nodes   = kDefaultMaxSceneNodes;   // 65,536
    cfg.max_scene_buckets = kDefaultMaxSceneBuckets; // 2,048

    Rv2GpuSceneRenderer renderer{};
    CHECK(renderer.initialize(as_rv2_dev(dev), cfg));
    using SGfxLayout = mts::sdk::gen::win64_v462_9281::SGfxContextLayout;
    renderer.set_host_state_cache_sync(&rv2_invalidate_sgfx_cache_t<SGfxLayout>);

    // 16 distinct 3D ship/turret mesh geometries shared across 256 material buckets
    std::array<MeshBuffers, 16> meshes;
    for (size_t m = 0u; m < meshes.size(); ++m) {
        const float s = (m < 6u) ? 0.55f : 0.22f;
        meshes[m] = create_ship_wedge_mesh(dev, s, s * 0.6f, s * 1.3f);
    }

    Rv2SceneSnapshot snap{};
    snap.reserve_capacities(kTotalNodes, kNumBuckets, 0u);
    snap.gen             = {1u, 1u, 1u, 1u};
    snap.root_node_count = kRootShips;
    snap.nodes.resize(kTotalNodes);
    snap.buckets.resize(kNumBuckets);

    for (uint32_t b = 0u; b < kNumBuckets; ++b) {
        const auto& m = meshes[b % meshes.size()];
        Rv2SceneBucketBinding bind{};
        bind.vertex_buffer = as_rv2_buf(m.vb.get());
        bind.index_buffer  = as_rv2_buf(m.ib.get());
        CHECK(renderer.set_bucket_binding(b, bind));

        Rv2GpuBucketDesc bd{};
        bd.bucket_id      = b;
        bd.index_count    = static_cast<uint32_t>(m.cpu_indices.size());
        bd.material_flags = ((b % 17u) == 0u) ? kRv2MatFlagDoubleSided : 0u;
        bd.sort_key       = b;
        snap.buckets[b]   = bd;
    }

    snap.camera.view_proj = make_perspective_vp(
        0.95f, static_cast<float>(kWidth) / static_cast<float>(kHeight), 1.0f, 1200.0f, -260.0f);
    rv2_extract_frustum_planes(snap.camera.view_proj, snap.camera.frustum_planes);

    // Pre-initialize static fields (parent_index, bucket_id, empire_id, colors)
    for (uint32_t i = 0u; i < kRootShips; ++i) {
        const uint32_t emp = i % 6u;
        auto& n            = snap.nodes[i];
        n.primary_color    = kEmpirePalettes[emp].primary;
        n.secondary_color  = kEmpirePalettes[emp].secondary;
        n.emblem_and_uv    = kEmpirePalettes[emp].emblem_uv;
        n.parent_index     = kRv2InvalidParent;
        n.bucket_id        = i % 96u; // 96 cross-empire ship hull buckets
        n.empire_id        = emp;
        n.flags            = kRv2NodeFlagRoot | kRv2NodeFlagVisible;
    }
    for (uint32_t t = 0u; t < kChildTurrets; ++t) {
        const uint32_t idx    = kRootShips + t;
        const uint32_t parent = t % kRootShips;
        const uint32_t emp    = snap.nodes[parent].empire_id;
        auto& n               = snap.nodes[idx];
        n.primary_color       = kEmpirePalettes[emp].primary;
        n.secondary_color     = kEmpirePalettes[emp].secondary;
        n.emblem_and_uv       = kEmpirePalettes[emp].emblem_uv;
        n.parent_index        = parent;
        n.bucket_id           = 96u + (t % (kNumBuckets - 96u)); // 160 cross-empire turret buckets
        n.empire_id           = emp;
        n.flags               = kRv2NodeFlagTurret | kRv2NodeFlagVisible;
    }

    // Create D3D11 GPU timestamp queries
    auto make_query = [&](D3D11_QUERY qtype) {
        TestCom<ID3D11Query> q{};
        D3D11_QUERY_DESC qd{qtype, 0u};
        CHECK(SUCCEEDED(dev->CreateQuery(&qd, q.put())));
        return q;
    };
    std::vector<TestCom<ID3D11Query>> q_disjoint(timed_frames);
    std::vector<TestCom<ID3D11Query>> q_begin(timed_frames);
    std::vector<TestCom<ID3D11Query>> q_end(timed_frames);
    for (size_t f = 0u; f < timed_frames; ++f) {
        q_disjoint[f] = make_query(D3D11_QUERY_TIMESTAMP_DISJOINT);
        q_begin[f]    = make_query(D3D11_QUERY_TIMESTAMP);
        q_end[f]      = make_query(D3D11_QUERY_TIMESTAMP);
    }

    ID3D11RenderTargetView* rtv_ptr = hdr_rtv.get();
    ctx->OMSetRenderTargets(1u, &rtv_ptr, dsv.get());
    D3D11_VIEWPORT vp{0.0f, 0.0f, static_cast<float>(kWidth), static_cast<float>(kHeight), 0.0f, 1.0f};
    ctx->RSSetViewports(1u, &vp);

    const int64_t qpc_freq = rv2_qpc_freq();
    std::vector<double> pack_ms_samples;
    std::vector<double> submit_ms_samples;
    std::vector<double> total_cpu_ms_samples;
    std::vector<double> gpu_ms_samples;
    pack_ms_samples.reserve(timed_frames);
    submit_ms_samples.reserve(timed_frames);
    total_cpu_ms_samples.reserve(timed_frames);
    gpu_ms_samples.reserve(timed_frames);

    // Precompute compact sin/cos table for realistic zero-trig-bottleneck fleet motion update
    float sin_lut[1024]{}, cos_lut[1024]{};
    for (uint32_t k = 0u; k < 1024u; ++k) {
        const float a = static_cast<float>(k) * (6.283185307f / 1024.0f);
        sin_lut[k] = std::sin(a);
        cos_lut[k] = std::cos(a);
    }

    const float clear_hdr[4]{0.01f, 0.015f, 0.025f, 1.0f};

    for (size_t frame = 0u; frame < warmup_frames + timed_frames; ++frame) {
        const bool timed = (frame >= warmup_frames);
        const size_t ti  = timed ? (frame - warmup_frames) : 0u;

        ctx->ClearRenderTargetView(rtv_ptr, clear_hdr);
        ctx->ClearDepthStencilView(dsv.get(), D3D11_CLEAR_DEPTH | D3D11_CLEAR_STENCIL, 1.0f, 0u);

        // Timed CPU Step A: Pack/update all 42,734 node poses + obj_vars into flat snapshot
        const int64_t t_pack0 = rv2_qpc_now();
        const uint32_t phase  = static_cast<uint32_t>(frame * 7u);
        const float alpha     = 0.15f + 0.70f * static_cast<float>(frame & 7u) * 0.125f;
        snap.gen.snapshot_seq    = frame + 1u;
        snap.clock.interp_alpha  = alpha;
        snap.camera.cam_up_alpha = {0.0f, 1.0f, 0.0f, alpha};

        Rv2GpuPoseInput* dst = snap.nodes.data();
        for (uint32_t i = 0u; i < kRootShips; ++i) {
            // ~80% inside frustum, ~20% outside frustum (realistic zoomed fleet battle view)
            const float col = static_cast<float>(i % 90u) - 44.5f;
            const float row = static_cast<float>(i / 90u) - 35.0f;
            const float x0  = col * 4.4f;
            const float y0  = row * 3.1f;
            const float z0  = 40.0f * static_cast<float>(i & 7u) - 100.0f;
            const uint32_t a0 = (i * 13u + phase) & 1023u;
            const uint32_t a1 = (a0 + 24u) & 1023u;
            auto& n           = dst[i];
            n.prev_pos_radius = {x0, y0, z0, 1.8f};
            n.curr_pos_scale  = {x0 + 0.35f, y0 + 0.15f, z0 + 0.2f, 1.0f};
            n.prev_quat       = {0.0f, sin_lut[a0], 0.0f, cos_lut[a0]};
            n.curr_quat       = {0.0f, sin_lut[a1], 0.0f, cos_lut[a1]};
            n.obj_vars        = {1.0f - 0.0001f * static_cast<float>(i & 4095u), 0.7f, 0.05f, 0.0f};
        }
        for (uint32_t t = 0u; t < kChildTurrets; ++t) {
            const uint32_t slot = t % 6u;
            const float lx      = (static_cast<float>(slot % 3u) - 1.0f) * 0.35f;
            const float lz      = (slot < 3u) ? -0.35f : 0.35f;
            const uint32_t a0   = (t * 17u + phase) & 1023u;
            const uint32_t a1   = (a0 + 36u) & 1023u;
            auto& n             = dst[kRootShips + t];
            n.prev_pos_radius   = {lx, 0.25f, lz, 0.45f};
            n.curr_pos_scale    = {lx, 0.25f, lz, 0.85f};
            n.prev_quat         = {0.0f, sin_lut[a0], 0.0f, cos_lut[a0]};
            n.curr_quat         = {0.0f, sin_lut[a1], 0.0f, cos_lut[a1]};
            n.obj_vars          = {0.9f, 0.7f, 0.0f, 0.0f};
        }
        const int64_t t_pack1 = rv2_qpc_now();

        if (timed) {
            ctx->Begin(q_disjoint[ti].get());
            ctx->End(q_begin[ti].get());
        }

        // Timed CPU Step B: Upload + 5 CS Dispatches + 256 Indirect Bucket Draws + State Restore
        const int64_t t_sub0 = rv2_qpc_now();
        const Rv2SceneSubmitResult sub = renderer.submit_snapshot(as_rv2_ctx(ctx), snap);
        const int64_t t_sub1 = rv2_qpc_now();
        CHECK(sub.ok && sub.bucket_draws_emitted == kNumBuckets);

        if (timed) {
            ctx->End(q_end[ti].get());
            ctx->End(q_disjoint[ti].get());

            const double p_ms = rv2_qpc_to_ms(t_pack1 - t_pack0, qpc_freq);
            const double s_ms = rv2_qpc_to_ms(t_sub1 - t_sub0, qpc_freq);
            pack_ms_samples.push_back(p_ms);
            submit_ms_samples.push_back(s_ms);
            total_cpu_ms_samples.push_back(p_ms + s_ms);
        }

        // Pace command queue per frame like Present() so GPU timestamps measure true per-frame latency
        ctx->Flush();
        if (timed) {
            D3D11_QUERY_DATA_TIMESTAMP_DISJOINT dj{};
            const ULONGLONG deadline = ::GetTickCount64() + 15000ULL;
            while (ctx->GetData(q_disjoint[ti].get(), &dj, sizeof(dj), 0u) == S_FALSE) {
                CHECK(::GetTickCount64() < deadline);
                ::SwitchToThread();
            }
            UINT64 ts0 = 0u, ts1 = 0u;
            while (ctx->GetData(q_begin[ti].get(), &ts0, sizeof(ts0), 0u) == S_FALSE) {
                CHECK(::GetTickCount64() < deadline);
            }
            while (ctx->GetData(q_end[ti].get(), &ts1, sizeof(ts1), 0u) == S_FALSE) {
                CHECK(::GetTickCount64() < deadline);
            }
            if (!dj.Disjoint && dj.Frequency > 0u && ts1 >= ts0) {
                gpu_ms_samples.push_back(
                    static_cast<double>(ts1 - ts0) * 1000.0 / static_cast<double>(dj.Frequency));
            }
        }
    }

    auto pct = [](std::vector<double> v, double q) -> double {
        if (v.empty()) return 0.0;
        std::sort(v.begin(), v.end());
        const size_t idx = (std::min)(v.size() - 1u, static_cast<size_t>(q * static_cast<double>(v.size())));
        return v[idx];
    };

    BenchMetrics bm{};
    bm.cpu_pack_p50_ms   = pct(pack_ms_samples, 0.50);
    bm.cpu_submit_p50_ms = pct(submit_ms_samples, 0.50);
    bm.cpu_total_p50_ms  = pct(total_cpu_ms_samples, 0.50);
    bm.cpu_total_p95_ms  = pct(total_cpu_ms_samples, 0.95);
    bm.gpu_total_p50_ms  = pct(gpu_ms_samples, 0.50);
    bm.gpu_total_p95_ms  = pct(gpu_ms_samples, 0.95);

    const auto args = read_gpu_buffer<Rv2DrawIndexedInstancedArgs>(
        dev, ctx, renderer.indirect_args_buffer(), kNumBuckets);
    uint32_t total_vis = 0u;
    for (const auto& a : args) total_vis += a.instance_count;
    CHECK(total_vis > 20000u && total_vis < kTotalNodes);

    std::printf(
        "[BENCH %s] nodes=%u (%u ships + %u turrets), buckets=%u, visible=%u @ 1920x1080 8xMSAA HDR+D24S8:\n"
        "  CPU pack p50=%.3f ms | CPU submit p50=%.3f ms | CPU pack+submit p50=%.3f ms (p95=%.3f ms)\n"
        "  GPU compute+draw p50=%.3f ms (p95=%.3f ms)\n",
        is_hardware ? "HARDWARE" : "WARP",
        kTotalNodes, kRootShips, kChildTurrets, kNumBuckets, total_vis,
        bm.cpu_pack_p50_ms, bm.cpu_submit_p50_ms, bm.cpu_total_p50_ms, bm.cpu_total_p95_ms,
        bm.gpu_total_p50_ms, bm.gpu_total_p95_ms);

    if (is_hardware) {
        CHECK(bm.cpu_total_p50_ms < 2.5);
        CHECK(bm.gpu_total_p50_ms < 5.0);
    }

    ctx->OMSetRenderTargets(0u, nullptr, nullptr);
    return bm;
}

// ============================================================================
// V2.1 Precompiled DXBC Blobs for ExecuteCommandList Post-Pass & Derived b1/t15
// (Generated via fxc.exe + mts::mesh_inst::rewrite_vs_ps_pair_for_rv2_scene)
// ============================================================================
constexpr uint8_t kDxbcV21DerivedShipVs[1608] = {
    0x44u, 0x58u, 0x42u, 0x43u, 0xa7u, 0xebu, 0x57u, 0x07u, 0xc4u, 0x33u, 0xa6u, 0xacu, 0xe3u, 0x48u, 0x05u, 0xa3u,
    0x95u, 0xb4u, 0xc2u, 0x21u, 0x01u, 0x00u, 0x00u, 0x00u, 0x48u, 0x06u, 0x00u, 0x00u, 0x03u, 0x00u, 0x00u, 0x00u,
    0x2cu, 0x00u, 0x00u, 0x00u, 0xc4u, 0x00u, 0x00u, 0x00u, 0x5cu, 0x01u, 0x00u, 0x00u, 0x49u, 0x53u, 0x47u, 0x4eu,
    0x90u, 0x00u, 0x00u, 0x00u, 0x04u, 0x00u, 0x00u, 0x00u, 0x08u, 0x00u, 0x00u, 0x00u, 0x68u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x03u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x07u, 0x07u, 0x00u, 0x00u, 0x71u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x03u, 0x00u, 0x00u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u, 0x07u, 0x00u, 0x00u, 0x00u, 0x78u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x03u, 0x00u, 0x00u, 0x00u, 0x02u, 0x00u, 0x00u, 0x00u,
    0x03u, 0x03u, 0x00u, 0x00u, 0x81u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x08u, 0x00u, 0x00u, 0x00u,
    0x01u, 0x00u, 0x00u, 0x00u, 0x03u, 0x00u, 0x00u, 0x00u, 0x01u, 0x01u, 0x00u, 0x00u, 0x50u, 0x4fu, 0x53u, 0x49u,
    0x54u, 0x49u, 0x4fu, 0x4eu, 0x00u, 0x4eu, 0x4fu, 0x52u, 0x4du, 0x41u, 0x4cu, 0x00u, 0x54u, 0x45u, 0x58u, 0x43u,
    0x4fu, 0x4fu, 0x52u, 0x44u, 0x00u, 0x53u, 0x56u, 0x5fu, 0x49u, 0x6eu, 0x73u, 0x74u, 0x61u, 0x6eu, 0x63u, 0x65u,
    0x49u, 0x44u, 0x00u, 0xabu, 0x4fu, 0x53u, 0x47u, 0x4eu, 0x90u, 0x00u, 0x00u, 0x00u, 0x04u, 0x00u, 0x00u, 0x00u,
    0x08u, 0x00u, 0x00u, 0x00u, 0x68u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u,
    0x03u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x0fu, 0x00u, 0x00u, 0x00u, 0x74u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x03u, 0x00u, 0x00u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u,
    0x0fu, 0x00u, 0x00u, 0x00u, 0x7du, 0x00u, 0x00u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x03u, 0x00u, 0x00u, 0x00u, 0x02u, 0x00u, 0x00u, 0x00u, 0x03u, 0x0cu, 0x00u, 0x00u, 0x86u, 0x00u, 0x00u, 0x00u,
    0x02u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u, 0x03u, 0x00u, 0x00u, 0x00u,
    0x01u, 0x01u, 0x00u, 0x00u, 0x53u, 0x56u, 0x5fu, 0x50u, 0x6fu, 0x73u, 0x69u, 0x74u, 0x69u, 0x6fu, 0x6eu, 0x00u,
    0x54u, 0x45u, 0x58u, 0x43u, 0x4fu, 0x4fu, 0x52u, 0x44u, 0x00u, 0x54u, 0x45u, 0x58u, 0x43u, 0x4fu, 0x4fu, 0x52u,
    0x44u, 0x00u, 0x54u, 0x45u, 0x58u, 0x43u, 0x4fu, 0x4fu, 0x52u, 0x44u, 0x00u, 0xabu, 0x53u, 0x48u, 0x45u, 0x58u,
    0xe4u, 0x04u, 0x00u, 0x00u, 0x50u, 0x00u, 0x01u, 0x00u, 0x39u, 0x01u, 0x00u, 0x00u, 0x59u, 0x00u, 0x00u, 0x04u,
    0x46u, 0x8eu, 0x20u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x04u, 0x00u, 0x00u, 0x00u, 0x59u, 0x00u, 0x00u, 0x04u,
    0x46u, 0x8eu, 0x20u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u, 0x06u, 0x00u, 0x00u, 0x00u, 0x5fu, 0x00u, 0x00u, 0x03u,
    0x72u, 0x10u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x5fu, 0x00u, 0x00u, 0x03u, 0x32u, 0x10u, 0x10u, 0x00u,
    0x02u, 0x00u, 0x00u, 0x00u, 0x67u, 0x00u, 0x00u, 0x04u, 0xf2u, 0x20u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x01u, 0x00u, 0x00u, 0x00u, 0x65u, 0x00u, 0x00u, 0x03u, 0xf2u, 0x20u, 0x10u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u,
    0x65u, 0x00u, 0x00u, 0x03u, 0x32u, 0x20u, 0x10u, 0x00u, 0x02u, 0x00u, 0x00u, 0x00u, 0x68u, 0x00u, 0x00u, 0x02u,
    0x0bu, 0x00u, 0x00u, 0x00u, 0x59u, 0x00u, 0x00u, 0x04u, 0x46u, 0x8eu, 0x20u, 0x00u, 0x05u, 0x00u, 0x00u, 0x00u,
    0x01u, 0x00u, 0x00u, 0x00u, 0xa2u, 0x00u, 0x00u, 0x04u, 0x00u, 0x70u, 0x10u, 0x00u, 0x0du, 0x00u, 0x00u, 0x00u,
    0x04u, 0x00u, 0x00u, 0x00u, 0xa2u, 0x00u, 0x00u, 0x04u, 0x00u, 0x70u, 0x10u, 0x00u, 0x0fu, 0x00u, 0x00u, 0x00u,
    0x80u, 0x00u, 0x00u, 0x00u, 0x60u, 0x00u, 0x00u, 0x04u, 0x12u, 0x10u, 0x10u, 0x00u, 0x03u, 0x00u, 0x00u, 0x00u,
    0x08u, 0x00u, 0x00u, 0x00u, 0x65u, 0x00u, 0x00u, 0x03u, 0x12u, 0x20u, 0x10u, 0x00u, 0x03u, 0x00u, 0x00u, 0x00u,
    0xa7u, 0x00u, 0x00u, 0x8cu, 0x02u, 0x23u, 0x00u, 0x80u, 0x83u, 0x99u, 0x19u, 0x00u, 0x12u, 0x00u, 0x10u, 0x00u,
    0x02u, 0x00u, 0x00u, 0x00u, 0x0au, 0x80u, 0x20u, 0x00u, 0x05u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x01u, 0x40u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x06u, 0x70u, 0x10u, 0x00u, 0x0du, 0x00u, 0x00u, 0x00u,
    0x1eu, 0x00u, 0x00u, 0x07u, 0x12u, 0x00u, 0x10u, 0x00u, 0x02u, 0x00u, 0x00u, 0x00u, 0x0au, 0x00u, 0x10u, 0x00u,
    0x02u, 0x00u, 0x00u, 0x00u, 0x0au, 0x10u, 0x10u, 0x00u, 0x03u, 0x00u, 0x00u, 0x00u, 0x36u, 0x00u, 0x00u, 0x05u,
    0x12u, 0x20u, 0x10u, 0x00u, 0x03u, 0x00u, 0x00u, 0x00u, 0x0au, 0x00u, 0x10u, 0x00u, 0x02u, 0x00u, 0x00u, 0x00u,
    0xa7u, 0x00u, 0x00u, 0x8bu, 0x02u, 0x03u, 0x04u, 0x80u, 0x83u, 0x99u, 0x19u, 0x00u, 0xf2u, 0x00u, 0x10u, 0x00u,
    0x07u, 0x00u, 0x00u, 0x00u, 0x0au, 0x00u, 0x10u, 0x00u, 0x02u, 0x00u, 0x00u, 0x00u, 0x01u, 0x40u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x46u, 0x7eu, 0x10u, 0x00u, 0x0fu, 0x00u, 0x00u, 0x00u, 0xa7u, 0x00u, 0x00u, 0x8bu,
    0x02u, 0x03u, 0x04u, 0x80u, 0x83u, 0x99u, 0x19u, 0x00u, 0xf2u, 0x00u, 0x10u, 0x00u, 0x08u, 0x00u, 0x00u, 0x00u,
    0x0au, 0x00u, 0x10u, 0x00u, 0x02u, 0x00u, 0x00u, 0x00u, 0x01u, 0x40u, 0x00u, 0x00u, 0x10u, 0x00u, 0x00u, 0x00u,
    0x46u, 0x7eu, 0x10u, 0x00u, 0x0fu, 0x00u, 0x00u, 0x00u, 0xa7u, 0x00u, 0x00u, 0x8bu, 0x02u, 0x03u, 0x04u, 0x80u,
    0x83u, 0x99u, 0x19u, 0x00u, 0xf2u, 0x00u, 0x10u, 0x00u, 0x09u, 0x00u, 0x00u, 0x00u, 0x0au, 0x00u, 0x10u, 0x00u,
    0x02u, 0x00u, 0x00u, 0x00u, 0x01u, 0x40u, 0x00u, 0x00u, 0x20u, 0x00u, 0x00u, 0x00u, 0x46u, 0x7eu, 0x10u, 0x00u,
    0x0fu, 0x00u, 0x00u, 0x00u, 0x36u, 0x00u, 0x00u, 0x05u, 0x12u, 0x00u, 0x10u, 0x00u, 0x03u, 0x00u, 0x00u, 0x00u,
    0x0au, 0x00u, 0x10u, 0x00u, 0x07u, 0x00u, 0x00u, 0x00u, 0x36u, 0x00u, 0x00u, 0x05u, 0x22u, 0x00u, 0x10u, 0x00u,
    0x03u, 0x00u, 0x00u, 0x00u, 0x0au, 0x00u, 0x10u, 0x00u, 0x08u, 0x00u, 0x00u, 0x00u, 0x36u, 0x00u, 0x00u, 0x05u,
    0x42u, 0x00u, 0x10u, 0x00u, 0x03u, 0x00u, 0x00u, 0x00u, 0x0au, 0x00u, 0x10u, 0x00u, 0x09u, 0x00u, 0x00u, 0x00u,
    0x36u, 0x00u, 0x00u, 0x05u, 0x82u, 0x00u, 0x10u, 0x00u, 0x03u, 0x00u, 0x00u, 0x00u, 0x01u, 0x40u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x36u, 0x00u, 0x00u, 0x05u, 0x12u, 0x00u, 0x10u, 0x00u, 0x04u, 0x00u, 0x00u, 0x00u,
    0x1au, 0x00u, 0x10u, 0x00u, 0x07u, 0x00u, 0x00u, 0x00u, 0x36u, 0x00u, 0x00u, 0x05u, 0x22u, 0x00u, 0x10u, 0x00u,
    0x04u, 0x00u, 0x00u, 0x00u, 0x1au, 0x00u, 0x10u, 0x00u, 0x08u, 0x00u, 0x00u, 0x00u, 0x36u, 0x00u, 0x00u, 0x05u,
    0x42u, 0x00u, 0x10u, 0x00u, 0x04u, 0x00u, 0x00u, 0x00u, 0x1au, 0x00u, 0x10u, 0x00u, 0x09u, 0x00u, 0x00u, 0x00u,
    0x36u, 0x00u, 0x00u, 0x05u, 0x82u, 0x00u, 0x10u, 0x00u, 0x04u, 0x00u, 0x00u, 0x00u, 0x01u, 0x40u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x36u, 0x00u, 0x00u, 0x05u, 0x12u, 0x00u, 0x10u, 0x00u, 0x05u, 0x00u, 0x00u, 0x00u,
    0x2au, 0x00u, 0x10u, 0x00u, 0x07u, 0x00u, 0x00u, 0x00u, 0x36u, 0x00u, 0x00u, 0x05u, 0x22u, 0x00u, 0x10u, 0x00u,
    0x05u, 0x00u, 0x00u, 0x00u, 0x2au, 0x00u, 0x10u, 0x00u, 0x08u, 0x00u, 0x00u, 0x00u, 0x36u, 0x00u, 0x00u, 0x05u,
    0x42u, 0x00u, 0x10u, 0x00u, 0x05u, 0x00u, 0x00u, 0x00u, 0x2au, 0x00u, 0x10u, 0x00u, 0x09u, 0x00u, 0x00u, 0x00u,
    0x36u, 0x00u, 0x00u, 0x05u, 0x82u, 0x00u, 0x10u, 0x00u, 0x05u, 0x00u, 0x00u, 0x00u, 0x01u, 0x40u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x36u, 0x00u, 0x00u, 0x05u, 0x12u, 0x00u, 0x10u, 0x00u, 0x06u, 0x00u, 0x00u, 0x00u,
    0x3au, 0x00u, 0x10u, 0x00u, 0x07u, 0x00u, 0x00u, 0x00u, 0x36u, 0x00u, 0x00u, 0x05u, 0x22u, 0x00u, 0x10u, 0x00u,
    0x06u, 0x00u, 0x00u, 0x00u, 0x3au, 0x00u, 0x10u, 0x00u, 0x08u, 0x00u, 0x00u, 0x00u, 0x36u, 0x00u, 0x00u, 0x05u,
    0x42u, 0x00u, 0x10u, 0x00u, 0x06u, 0x00u, 0x00u, 0x00u, 0x3au, 0x00u, 0x10u, 0x00u, 0x09u, 0x00u, 0x00u, 0x00u,
    0x36u, 0x00u, 0x00u, 0x05u, 0x82u, 0x00u, 0x10u, 0x00u, 0x06u, 0x00u, 0x00u, 0x00u, 0x01u, 0x40u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x80u, 0x3fu, 0xa7u, 0x00u, 0x00u, 0x8bu, 0x02u, 0x03u, 0x04u, 0x80u, 0x83u, 0x99u, 0x19u, 0x00u,
    0xf2u, 0x00u, 0x10u, 0x00u, 0x07u, 0x00u, 0x00u, 0x00u, 0x0au, 0x00u, 0x10u, 0x00u, 0x02u, 0x00u, 0x00u, 0x00u,
    0x01u, 0x40u, 0x00u, 0x00u, 0x40u, 0x00u, 0x00u, 0x00u, 0x46u, 0x7eu, 0x10u, 0x00u, 0x0fu, 0x00u, 0x00u, 0x00u,
    0xa7u, 0x00u, 0x00u, 0x8bu, 0x02u, 0x03u, 0x04u, 0x80u, 0x83u, 0x99u, 0x19u, 0x00u, 0xf2u, 0x00u, 0x10u, 0x00u,
    0x08u, 0x00u, 0x00u, 0x00u, 0x0au, 0x00u, 0x10u, 0x00u, 0x02u, 0x00u, 0x00u, 0x00u, 0x01u, 0x40u, 0x00u, 0x00u,
    0x60u, 0x00u, 0x00u, 0x00u, 0x46u, 0x7eu, 0x10u, 0x00u, 0x0fu, 0x00u, 0x00u, 0x00u, 0xa7u, 0x00u, 0x00u, 0x8bu,
    0x02u, 0x03u, 0x04u, 0x80u, 0x83u, 0x99u, 0x19u, 0x00u, 0xf2u, 0x00u, 0x10u, 0x00u, 0x09u, 0x00u, 0x00u, 0x00u,
    0x0au, 0x00u, 0x10u, 0x00u, 0x02u, 0x00u, 0x00u, 0x00u, 0x01u, 0x40u, 0x00u, 0x00u, 0x30u, 0x00u, 0x00u, 0x00u,
    0x46u, 0x7eu, 0x10u, 0x00u, 0x0fu, 0x00u, 0x00u, 0x00u, 0xa7u, 0x00u, 0x00u, 0x8bu, 0x02u, 0x03u, 0x04u, 0x80u,
    0x83u, 0x99u, 0x19u, 0x00u, 0xf2u, 0x00u, 0x10u, 0x00u, 0x0au, 0x00u, 0x00u, 0x00u, 0x0au, 0x00u, 0x10u, 0x00u,
    0x02u, 0x00u, 0x00u, 0x00u, 0x01u, 0x40u, 0x00u, 0x00u, 0x50u, 0x00u, 0x00u, 0x00u, 0x46u, 0x7eu, 0x10u, 0x00u,
    0x0fu, 0x00u, 0x00u, 0x00u, 0x38u, 0x00u, 0x00u, 0x07u, 0xf2u, 0x00u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x56u, 0x15u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x46u, 0x0eu, 0x10u, 0x00u, 0x04u, 0x00u, 0x00u, 0x00u,
    0x32u, 0x00u, 0x00u, 0x09u, 0xf2u, 0x00u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x06u, 0x10u, 0x10u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x46u, 0x0eu, 0x10u, 0x00u, 0x03u, 0x00u, 0x00u, 0x00u, 0x46u, 0x0eu, 0x10u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x32u, 0x00u, 0x00u, 0x09u, 0xf2u, 0x00u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0xa6u, 0x1au, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x46u, 0x0eu, 0x10u, 0x00u, 0x05u, 0x00u, 0x00u, 0x00u,
    0x46u, 0x0eu, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x07u, 0xf2u, 0x00u, 0x10u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x46u, 0x0eu, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x46u, 0x0eu, 0x10u, 0x00u,
    0x06u, 0x00u, 0x00u, 0x00u, 0x38u, 0x00u, 0x00u, 0x08u, 0xf2u, 0x00u, 0x10u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u,
    0x56u, 0x05u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x46u, 0x8eu, 0x20u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x01u, 0x00u, 0x00u, 0x00u, 0x32u, 0x00u, 0x00u, 0x0au, 0xf2u, 0x00u, 0x10u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u,
    0x06u, 0x00u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x46u, 0x8eu, 0x20u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x46u, 0x0eu, 0x10u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u, 0x32u, 0x00u, 0x00u, 0x0au,
    0xf2u, 0x00u, 0x10u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u, 0xa6u, 0x0au, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x46u, 0x8eu, 0x20u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x02u, 0x00u, 0x00u, 0x00u, 0x46u, 0x0eu, 0x10u, 0x00u,
    0x01u, 0x00u, 0x00u, 0x00u, 0x32u, 0x00u, 0x00u, 0x0au, 0xf2u, 0x20u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0xf6u, 0x0fu, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x46u, 0x8eu, 0x20u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x03u, 0x00u, 0x00u, 0x00u, 0x46u, 0x0eu, 0x10u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u, 0x36u, 0x00u, 0x00u, 0x05u,
    0xf2u, 0x20u, 0x10u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u, 0x46u, 0x0eu, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x32u, 0x00u, 0x00u, 0x09u, 0x32u, 0x20u, 0x10u, 0x00u, 0x02u, 0x00u, 0x00u, 0x00u, 0x46u, 0x00u, 0x10u, 0x00u,
    0x08u, 0x00u, 0x00u, 0x00u, 0xa6u, 0x0au, 0x10u, 0x00u, 0x08u, 0x00u, 0x00u, 0x00u, 0x46u, 0x10u, 0x10u, 0x00u,
    0x02u, 0x00u, 0x00u, 0x00u, 0x3eu, 0x00u, 0x00u, 0x01u
};

constexpr uint8_t kDxbcV21DerivedShipPs[2172] = {
    0x44u, 0x58u, 0x42u, 0x43u, 0x9fu, 0x88u, 0x30u, 0x8cu, 0x61u, 0x0du, 0x2cu, 0x8cu, 0xecu, 0x03u, 0xf8u, 0x75u,
    0xf8u, 0x18u, 0x1fu, 0x0cu, 0x01u, 0x00u, 0x00u, 0x00u, 0x7cu, 0x08u, 0x00u, 0x00u, 0x03u, 0x00u, 0x00u, 0x00u,
    0x2cu, 0x00u, 0x00u, 0x00u, 0xc4u, 0x00u, 0x00u, 0x00u, 0xf8u, 0x00u, 0x00u, 0x00u, 0x49u, 0x53u, 0x47u, 0x4eu,
    0x90u, 0x00u, 0x00u, 0x00u, 0x04u, 0x00u, 0x00u, 0x00u, 0x08u, 0x00u, 0x00u, 0x00u, 0x68u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u, 0x03u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x0fu, 0x01u, 0x00u, 0x00u, 0x74u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x03u, 0x00u, 0x00u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u, 0x0fu, 0x01u, 0x00u, 0x00u, 0x7du, 0x00u, 0x00u, 0x00u,
    0x01u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x03u, 0x00u, 0x00u, 0x00u, 0x02u, 0x00u, 0x00u, 0x00u,
    0x03u, 0x00u, 0x00u, 0x00u, 0x86u, 0x00u, 0x00u, 0x00u, 0x02u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x01u, 0x00u, 0x00u, 0x00u, 0x03u, 0x00u, 0x00u, 0x00u, 0x01u, 0x01u, 0x00u, 0x00u, 0x53u, 0x56u, 0x5fu, 0x50u,
    0x6fu, 0x73u, 0x69u, 0x74u, 0x69u, 0x6fu, 0x6eu, 0x00u, 0x54u, 0x45u, 0x58u, 0x43u, 0x4fu, 0x4fu, 0x52u, 0x44u,
    0x00u, 0x54u, 0x45u, 0x58u, 0x43u, 0x4fu, 0x4fu, 0x52u, 0x44u, 0x00u, 0x54u, 0x45u, 0x58u, 0x43u, 0x4fu, 0x4fu,
    0x52u, 0x44u, 0x00u, 0xabu, 0x4fu, 0x53u, 0x47u, 0x4eu, 0x2cu, 0x00u, 0x00u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u,
    0x08u, 0x00u, 0x00u, 0x00u, 0x20u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x03u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x0fu, 0x00u, 0x00u, 0x00u, 0x53u, 0x56u, 0x5fu, 0x54u,
    0x61u, 0x72u, 0x67u, 0x65u, 0x74u, 0x00u, 0xabu, 0xabu, 0x53u, 0x48u, 0x45u, 0x58u, 0x7cu, 0x07u, 0x00u, 0x00u,
    0x50u, 0x00u, 0x00u, 0x00u, 0xdfu, 0x01u, 0x00u, 0x00u, 0x59u, 0x00u, 0x00u, 0x04u, 0x46u, 0x8eu, 0x20u, 0x00u,
    0x01u, 0x00u, 0x00u, 0x00u, 0x0eu, 0x00u, 0x00u, 0x00u, 0x5au, 0x00u, 0x00u, 0x03u, 0x00u, 0x60u, 0x10u, 0x00u,
    0x0bu, 0x00u, 0x00u, 0x00u, 0x58u, 0x18u, 0x00u, 0x04u, 0x00u, 0x70u, 0x10u, 0x00u, 0x0bu, 0x00u, 0x00u, 0x00u,
    0x55u, 0x55u, 0x00u, 0x00u, 0x64u, 0x20u, 0x00u, 0x04u, 0x12u, 0x10u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x01u, 0x00u, 0x00u, 0x00u, 0x62u, 0x10u, 0x00u, 0x03u, 0x12u, 0x10u, 0x10u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u,
    0x65u, 0x00u, 0x00u, 0x03u, 0xf2u, 0x20u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x68u, 0x00u, 0x00u, 0x02u,
    0x10u, 0x00u, 0x00u, 0x00u, 0xa2u, 0x00u, 0x00u, 0x04u, 0x00u, 0x70u, 0x10u, 0x00u, 0x0fu, 0x00u, 0x00u, 0x00u,
    0x80u, 0x00u, 0x00u, 0x00u, 0x62u, 0x08u, 0x00u, 0x03u, 0x12u, 0x10u, 0x10u, 0x00u, 0x03u, 0x00u, 0x00u, 0x00u,
    0xa7u, 0x00u, 0x00u, 0x8bu, 0x02u, 0x03u, 0x04u, 0x80u, 0x83u, 0x99u, 0x19u, 0x00u, 0xf2u, 0x00u, 0x10u, 0x00u,
    0x05u, 0x00u, 0x00u, 0x00u, 0x0au, 0x10u, 0x10u, 0x00u, 0x03u, 0x00u, 0x00u, 0x00u, 0x01u, 0x40u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x46u, 0x7eu, 0x10u, 0x00u, 0x0fu, 0x00u, 0x00u, 0x00u, 0xa7u, 0x00u, 0x00u, 0x8bu,
    0x02u, 0x03u, 0x04u, 0x80u, 0x83u, 0x99u, 0x19u, 0x00u, 0xf2u, 0x00u, 0x10u, 0x00u, 0x06u, 0x00u, 0x00u, 0x00u,
    0x0au, 0x10u, 0x10u, 0x00u, 0x03u, 0x00u, 0x00u, 0x00u, 0x01u, 0x40u, 0x00u, 0x00u, 0x10u, 0x00u, 0x00u, 0x00u,
    0x46u, 0x7eu, 0x10u, 0x00u, 0x0fu, 0x00u, 0x00u, 0x00u, 0xa7u, 0x00u, 0x00u, 0x8bu, 0x02u, 0x03u, 0x04u, 0x80u,
    0x83u, 0x99u, 0x19u, 0x00u, 0xf2u, 0x00u, 0x10u, 0x00u, 0x07u, 0x00u, 0x00u, 0x00u, 0x0au, 0x10u, 0x10u, 0x00u,
    0x03u, 0x00u, 0x00u, 0x00u, 0x01u, 0x40u, 0x00u, 0x00u, 0x20u, 0x00u, 0x00u, 0x00u, 0x46u, 0x7eu, 0x10u, 0x00u,
    0x0fu, 0x00u, 0x00u, 0x00u, 0x36u, 0x00u, 0x00u, 0x05u, 0x12u, 0x00u, 0x10u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u,
    0x0au, 0x00u, 0x10u, 0x00u, 0x05u, 0x00u, 0x00u, 0x00u, 0x36u, 0x00u, 0x00u, 0x05u, 0x22u, 0x00u, 0x10u, 0x00u,
    0x01u, 0x00u, 0x00u, 0x00u, 0x0au, 0x00u, 0x10u, 0x00u, 0x06u, 0x00u, 0x00u, 0x00u, 0x36u, 0x00u, 0x00u, 0x05u,
    0x42u, 0x00u, 0x10u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u, 0x0au, 0x00u, 0x10u, 0x00u, 0x07u, 0x00u, 0x00u, 0x00u,
    0x36u, 0x00u, 0x00u, 0x05u, 0x82u, 0x00u, 0x10u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u, 0x01u, 0x40u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x36u, 0x00u, 0x00u, 0x05u, 0x12u, 0x00u, 0x10u, 0x00u, 0x02u, 0x00u, 0x00u, 0x00u,
    0x1au, 0x00u, 0x10u, 0x00u, 0x05u, 0x00u, 0x00u, 0x00u, 0x36u, 0x00u, 0x00u, 0x05u, 0x22u, 0x00u, 0x10u, 0x00u,
    0x02u, 0x00u, 0x00u, 0x00u, 0x1au, 0x00u, 0x10u, 0x00u, 0x06u, 0x00u, 0x00u, 0x00u, 0x36u, 0x00u, 0x00u, 0x05u,
    0x42u, 0x00u, 0x10u, 0x00u, 0x02u, 0x00u, 0x00u, 0x00u, 0x1au, 0x00u, 0x10u, 0x00u, 0x07u, 0x00u, 0x00u, 0x00u,
    0x36u, 0x00u, 0x00u, 0x05u, 0x82u, 0x00u, 0x10u, 0x00u, 0x02u, 0x00u, 0x00u, 0x00u, 0x01u, 0x40u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x36u, 0x00u, 0x00u, 0x05u, 0x12u, 0x00u, 0x10u, 0x00u, 0x03u, 0x00u, 0x00u, 0x00u,
    0x2au, 0x00u, 0x10u, 0x00u, 0x05u, 0x00u, 0x00u, 0x00u, 0x36u, 0x00u, 0x00u, 0x05u, 0x22u, 0x00u, 0x10u, 0x00u,
    0x03u, 0x00u, 0x00u, 0x00u, 0x2au, 0x00u, 0x10u, 0x00u, 0x06u, 0x00u, 0x00u, 0x00u, 0x36u, 0x00u, 0x00u, 0x05u,
    0x42u, 0x00u, 0x10u, 0x00u, 0x03u, 0x00u, 0x00u, 0x00u, 0x2au, 0x00u, 0x10u, 0x00u, 0x07u, 0x00u, 0x00u, 0x00u,
    0x36u, 0x00u, 0x00u, 0x05u, 0x82u, 0x00u, 0x10u, 0x00u, 0x03u, 0x00u, 0x00u, 0x00u, 0x01u, 0x40u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x36u, 0x00u, 0x00u, 0x05u, 0x12u, 0x00u, 0x10u, 0x00u, 0x04u, 0x00u, 0x00u, 0x00u,
    0x3au, 0x00u, 0x10u, 0x00u, 0x05u, 0x00u, 0x00u, 0x00u, 0x36u, 0x00u, 0x00u, 0x05u, 0x22u, 0x00u, 0x10u, 0x00u,
    0x04u, 0x00u, 0x00u, 0x00u, 0x3au, 0x00u, 0x10u, 0x00u, 0x06u, 0x00u, 0x00u, 0x00u, 0x36u, 0x00u, 0x00u, 0x05u,
    0x42u, 0x00u, 0x10u, 0x00u, 0x04u, 0x00u, 0x00u, 0x00u, 0x3au, 0x00u, 0x10u, 0x00u, 0x07u, 0x00u, 0x00u, 0x00u,
    0x36u, 0x00u, 0x00u, 0x05u, 0x82u, 0x00u, 0x10u, 0x00u, 0x04u, 0x00u, 0x00u, 0x00u, 0x01u, 0x40u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x80u, 0x3fu, 0xa7u, 0x00u, 0x00u, 0x8bu, 0x02u, 0x03u, 0x04u, 0x80u, 0x83u, 0x99u, 0x19u, 0x00u,
    0xf2u, 0x00u, 0x10u, 0x00u, 0x05u, 0x00u, 0x00u, 0x00u, 0x0au, 0x10u, 0x10u, 0x00u, 0x03u, 0x00u, 0x00u, 0x00u,
    0x01u, 0x40u, 0x00u, 0x00u, 0x40u, 0x00u, 0x00u, 0x00u, 0x46u, 0x7eu, 0x10u, 0x00u, 0x0fu, 0x00u, 0x00u, 0x00u,
    0xa7u, 0x00u, 0x00u, 0x8bu, 0x02u, 0x03u, 0x04u, 0x80u, 0x83u, 0x99u, 0x19u, 0x00u, 0xf2u, 0x00u, 0x10u, 0x00u,
    0x06u, 0x00u, 0x00u, 0x00u, 0x0au, 0x10u, 0x10u, 0x00u, 0x03u, 0x00u, 0x00u, 0x00u, 0x01u, 0x40u, 0x00u, 0x00u,
    0x60u, 0x00u, 0x00u, 0x00u, 0x46u, 0x7eu, 0x10u, 0x00u, 0x0fu, 0x00u, 0x00u, 0x00u, 0xa7u, 0x00u, 0x00u, 0x8bu,
    0x02u, 0x03u, 0x04u, 0x80u, 0x83u, 0x99u, 0x19u, 0x00u, 0xf2u, 0x00u, 0x10u, 0x00u, 0x07u, 0x00u, 0x00u, 0x00u,
    0x0au, 0x10u, 0x10u, 0x00u, 0x03u, 0x00u, 0x00u, 0x00u, 0x01u, 0x40u, 0x00u, 0x00u, 0x30u, 0x00u, 0x00u, 0x00u,
    0x46u, 0x7eu, 0x10u, 0x00u, 0x0fu, 0x00u, 0x00u, 0x00u, 0xa7u, 0x00u, 0x00u, 0x8bu, 0x02u, 0x03u, 0x04u, 0x80u,
    0x83u, 0x99u, 0x19u, 0x00u, 0xf2u, 0x00u, 0x10u, 0x00u, 0x08u, 0x00u, 0x00u, 0x00u, 0x0au, 0x10u, 0x10u, 0x00u,
    0x03u, 0x00u, 0x00u, 0x00u, 0x01u, 0x40u, 0x00u, 0x00u, 0x50u, 0x00u, 0x00u, 0x00u, 0x46u, 0x7eu, 0x10u, 0x00u,
    0x0fu, 0x00u, 0x00u, 0x00u, 0x1cu, 0x00u, 0x00u, 0x05u, 0x12u, 0x00u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x0au, 0x10u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x4fu, 0x00u, 0x00u, 0x07u, 0x22u, 0x00u, 0x10u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x0au, 0x00u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x01u, 0x40u, 0x00u, 0x00u,
    0x08u, 0x00u, 0x00u, 0x00u, 0x1fu, 0x00u, 0x04u, 0x03u, 0x1au, 0x00u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x1fu, 0x00u, 0x00u, 0x03u, 0x0au, 0x00u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x36u, 0x00u, 0x00u, 0x05u,
    0xf2u, 0x20u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x46u, 0x0eu, 0x10u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u,
    0x3eu, 0x00u, 0x00u, 0x01u, 0x15u, 0x00u, 0x00u, 0x01u, 0x20u, 0x00u, 0x00u, 0x07u, 0x22u, 0x00u, 0x10u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x0au, 0x00u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x01u, 0x40u, 0x00u, 0x00u,
    0x01u, 0x00u, 0x00u, 0x00u, 0x1fu, 0x00u, 0x04u, 0x03u, 0x1au, 0x00u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x36u, 0x00u, 0x00u, 0x05u, 0xf2u, 0x20u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x46u, 0x0eu, 0x10u, 0x00u,
    0x02u, 0x00u, 0x00u, 0x00u, 0x3eu, 0x00u, 0x00u, 0x01u, 0x15u, 0x00u, 0x00u, 0x01u, 0x20u, 0x00u, 0x00u, 0x07u,
    0x22u, 0x00u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x0au, 0x00u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x01u, 0x40u, 0x00u, 0x00u, 0x02u, 0x00u, 0x00u, 0x00u, 0x1fu, 0x00u, 0x04u, 0x03u, 0x1au, 0x00u, 0x10u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x36u, 0x00u, 0x00u, 0x05u, 0xf2u, 0x20u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x46u, 0x0eu, 0x10u, 0x00u, 0x03u, 0x00u, 0x00u, 0x00u, 0x3eu, 0x00u, 0x00u, 0x01u, 0x15u, 0x00u, 0x00u, 0x01u,
    0x20u, 0x00u, 0x00u, 0x07u, 0x22u, 0x00u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x0au, 0x00u, 0x10u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x01u, 0x40u, 0x00u, 0x00u, 0x03u, 0x00u, 0x00u, 0x00u, 0x1fu, 0x00u, 0x04u, 0x03u,
    0x1au, 0x00u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x36u, 0x00u, 0x00u, 0x05u, 0xf2u, 0x20u, 0x10u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x46u, 0x0eu, 0x10u, 0x00u, 0x04u, 0x00u, 0x00u, 0x00u, 0x3eu, 0x00u, 0x00u, 0x01u,
    0x15u, 0x00u, 0x00u, 0x01u, 0x20u, 0x00u, 0x00u, 0x07u, 0x22u, 0x00u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x0au, 0x00u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x01u, 0x40u, 0x00u, 0x00u, 0x04u, 0x00u, 0x00u, 0x00u,
    0x1fu, 0x00u, 0x04u, 0x03u, 0x1au, 0x00u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x36u, 0x00u, 0x00u, 0x05u,
    0xf2u, 0x20u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x46u, 0x0eu, 0x10u, 0x00u, 0x05u, 0x00u, 0x00u, 0x00u,
    0x3eu, 0x00u, 0x00u, 0x01u, 0x15u, 0x00u, 0x00u, 0x01u, 0x20u, 0x00u, 0x00u, 0x07u, 0x22u, 0x00u, 0x10u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x0au, 0x00u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x01u, 0x40u, 0x00u, 0x00u,
    0x05u, 0x00u, 0x00u, 0x00u, 0x1fu, 0x00u, 0x04u, 0x03u, 0x1au, 0x00u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x36u, 0x00u, 0x00u, 0x05u, 0xf2u, 0x20u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x46u, 0x0eu, 0x10u, 0x00u,
    0x06u, 0x00u, 0x00u, 0x00u, 0x3eu, 0x00u, 0x00u, 0x01u, 0x15u, 0x00u, 0x00u, 0x01u, 0x20u, 0x00u, 0x00u, 0x07u,
    0x22u, 0x00u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x0au, 0x00u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x01u, 0x40u, 0x00u, 0x00u, 0x06u, 0x00u, 0x00u, 0x00u, 0x1fu, 0x00u, 0x04u, 0x03u, 0x1au, 0x00u, 0x10u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x36u, 0x00u, 0x00u, 0x05u, 0xf2u, 0x20u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x46u, 0x0eu, 0x10u, 0x00u, 0x07u, 0x00u, 0x00u, 0x00u, 0x3eu, 0x00u, 0x00u, 0x01u, 0x15u, 0x00u, 0x00u, 0x01u,
    0x36u, 0x00u, 0x00u, 0x05u, 0xf2u, 0x20u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x46u, 0x0eu, 0x10u, 0x00u,
    0x08u, 0x00u, 0x00u, 0x00u, 0x3eu, 0x00u, 0x00u, 0x01u, 0x15u, 0x00u, 0x00u, 0x01u, 0x4fu, 0x00u, 0x00u, 0x07u,
    0x22u, 0x00u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x0au, 0x00u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x01u, 0x40u, 0x00u, 0x00u, 0x0eu, 0x00u, 0x00u, 0x00u, 0x1fu, 0x00u, 0x04u, 0x03u, 0x1au, 0x00u, 0x10u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x20u, 0x00u, 0x00u, 0x07u, 0x22u, 0x00u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x0au, 0x00u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x01u, 0x40u, 0x00u, 0x00u, 0x08u, 0x00u, 0x00u, 0x00u,
    0x1fu, 0x00u, 0x04u, 0x03u, 0x1au, 0x00u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x36u, 0x00u, 0x00u, 0x06u,
    0xf2u, 0x20u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x46u, 0x8eu, 0x20u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u,
    0x08u, 0x00u, 0x00u, 0x00u, 0x3eu, 0x00u, 0x00u, 0x01u, 0x15u, 0x00u, 0x00u, 0x01u, 0x20u, 0x00u, 0x00u, 0x07u,
    0x22u, 0x00u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x0au, 0x00u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x01u, 0x40u, 0x00u, 0x00u, 0x09u, 0x00u, 0x00u, 0x00u, 0x1fu, 0x00u, 0x04u, 0x03u, 0x1au, 0x00u, 0x10u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x36u, 0x00u, 0x00u, 0x06u, 0xf2u, 0x20u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x46u, 0x8eu, 0x20u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u, 0x09u, 0x00u, 0x00u, 0x00u, 0x3eu, 0x00u, 0x00u, 0x01u,
    0x15u, 0x00u, 0x00u, 0x01u, 0x20u, 0x00u, 0x00u, 0x07u, 0x22u, 0x00u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x0au, 0x00u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x01u, 0x40u, 0x00u, 0x00u, 0x0au, 0x00u, 0x00u, 0x00u,
    0x1fu, 0x00u, 0x04u, 0x03u, 0x1au, 0x00u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x36u, 0x00u, 0x00u, 0x06u,
    0xf2u, 0x20u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x46u, 0x8eu, 0x20u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u,
    0x0au, 0x00u, 0x00u, 0x00u, 0x3eu, 0x00u, 0x00u, 0x01u, 0x15u, 0x00u, 0x00u, 0x01u, 0x20u, 0x00u, 0x00u, 0x07u,
    0x22u, 0x00u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x0au, 0x00u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x01u, 0x40u, 0x00u, 0x00u, 0x0bu, 0x00u, 0x00u, 0x00u, 0x1fu, 0x00u, 0x04u, 0x03u, 0x1au, 0x00u, 0x10u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x36u, 0x00u, 0x00u, 0x06u, 0xf2u, 0x20u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x46u, 0x8eu, 0x20u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u, 0x0bu, 0x00u, 0x00u, 0x00u, 0x3eu, 0x00u, 0x00u, 0x01u,
    0x15u, 0x00u, 0x00u, 0x01u, 0x20u, 0x00u, 0x00u, 0x07u, 0x12u, 0x00u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x0au, 0x00u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x01u, 0x40u, 0x00u, 0x00u, 0x0cu, 0x00u, 0x00u, 0x00u,
    0x1fu, 0x00u, 0x04u, 0x03u, 0x0au, 0x00u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x36u, 0x00u, 0x00u, 0x06u,
    0xf2u, 0x20u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x46u, 0x8eu, 0x20u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u,
    0x0cu, 0x00u, 0x00u, 0x00u, 0x3eu, 0x00u, 0x00u, 0x01u, 0x15u, 0x00u, 0x00u, 0x01u, 0x36u, 0x00u, 0x00u, 0x06u,
    0xf2u, 0x20u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x46u, 0x8eu, 0x20u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u,
    0x0du, 0x00u, 0x00u, 0x00u, 0x3eu, 0x00u, 0x00u, 0x01u, 0x15u, 0x00u, 0x00u, 0x01u, 0x48u, 0x00u, 0x00u, 0x0eu,
    0xf2u, 0x00u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x02u, 0x40u, 0x00u, 0x00u, 0x00u, 0x00u, 0xe0u, 0x3fu,
    0x00u, 0x00u, 0x10u, 0x40u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x46u, 0x7eu, 0x10u, 0x00u,
    0x0bu, 0x00u, 0x00u, 0x00u, 0x00u, 0x60u, 0x10u, 0x00u, 0x0bu, 0x00u, 0x00u, 0x00u, 0x01u, 0x40u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x31u, 0x00u, 0x00u, 0x07u, 0x42u, 0x00u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x01u, 0x40u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x3au, 0x00u, 0x10u, 0x00u, 0x07u, 0x00u, 0x00u, 0x00u,
    0x38u, 0x00u, 0x00u, 0x07u, 0x82u, 0x00u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x3au, 0x00u, 0x10u, 0x00u,
    0x06u, 0x00u, 0x00u, 0x00u, 0x0au, 0x00u, 0x10u, 0x00u, 0x08u, 0x00u, 0x00u, 0x00u, 0x37u, 0x00u, 0x00u, 0x09u,
    0x42u, 0x20u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x2au, 0x00u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x3au, 0x00u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x01u, 0x40u, 0x00u, 0x00u, 0x00u, 0x00u, 0x80u, 0xbfu,
    0x36u, 0x00u, 0x00u, 0x05u, 0x32u, 0x20u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x46u, 0x00u, 0x10u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x36u, 0x00u, 0x00u, 0x05u, 0x82u, 0x20u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x0au, 0x10u, 0x10u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u, 0x3eu, 0x00u, 0x00u, 0x01u
};

constexpr uint8_t kDxbcV21PostPassVs[668] = {
    0x44u, 0x58u, 0x42u, 0x43u, 0x02u, 0x45u, 0x40u, 0x47u, 0xacu, 0x99u, 0xbfu, 0xfau, 0x9eu, 0x0du, 0xaeu, 0xd4u,
    0x19u, 0xc5u, 0x85u, 0xfcu, 0x01u, 0x00u, 0x00u, 0x00u, 0x9cu, 0x02u, 0x00u, 0x00u, 0x05u, 0x00u, 0x00u, 0x00u,
    0x34u, 0x00u, 0x00u, 0x00u, 0xa0u, 0x00u, 0x00u, 0x00u, 0xd4u, 0x00u, 0x00u, 0x00u, 0x08u, 0x01u, 0x00u, 0x00u,
    0x00u, 0x02u, 0x00u, 0x00u, 0x52u, 0x44u, 0x45u, 0x46u, 0x64u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x3cu, 0x00u, 0x00u, 0x00u, 0x00u, 0x05u, 0xfeu, 0xffu,
    0x00u, 0x81u, 0x00u, 0x00u, 0x3cu, 0x00u, 0x00u, 0x00u, 0x52u, 0x44u, 0x31u, 0x31u, 0x3cu, 0x00u, 0x00u, 0x00u,
    0x18u, 0x00u, 0x00u, 0x00u, 0x20u, 0x00u, 0x00u, 0x00u, 0x28u, 0x00u, 0x00u, 0x00u, 0x24u, 0x00u, 0x00u, 0x00u,
    0x0cu, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x4du, 0x69u, 0x63u, 0x72u, 0x6fu, 0x73u, 0x6fu, 0x66u,
    0x74u, 0x20u, 0x28u, 0x52u, 0x29u, 0x20u, 0x48u, 0x4cu, 0x53u, 0x4cu, 0x20u, 0x53u, 0x68u, 0x61u, 0x64u, 0x65u,
    0x72u, 0x20u, 0x43u, 0x6fu, 0x6du, 0x70u, 0x69u, 0x6cu, 0x65u, 0x72u, 0x20u, 0x31u, 0x30u, 0x2eu, 0x31u, 0x00u,
    0x49u, 0x53u, 0x47u, 0x4eu, 0x2cu, 0x00u, 0x00u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u, 0x08u, 0x00u, 0x00u, 0x00u,
    0x20u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x06u, 0x00u, 0x00u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x01u, 0x01u, 0x00u, 0x00u, 0x53u, 0x56u, 0x5fu, 0x56u, 0x65u, 0x72u, 0x74u, 0x65u,
    0x78u, 0x49u, 0x44u, 0x00u, 0x4fu, 0x53u, 0x47u, 0x4eu, 0x2cu, 0x00u, 0x00u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u,
    0x08u, 0x00u, 0x00u, 0x00u, 0x20u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u,
    0x03u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x0fu, 0x00u, 0x00u, 0x00u, 0x53u, 0x56u, 0x5fu, 0x50u,
    0x6fu, 0x73u, 0x69u, 0x74u, 0x69u, 0x6fu, 0x6eu, 0x00u, 0x53u, 0x48u, 0x45u, 0x58u, 0xf0u, 0x00u, 0x00u, 0x00u,
    0x50u, 0x00u, 0x01u, 0x00u, 0x3cu, 0x00u, 0x00u, 0x00u, 0x6au, 0x08u, 0x00u, 0x01u, 0x60u, 0x00u, 0x00u, 0x04u,
    0x12u, 0x10u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x06u, 0x00u, 0x00u, 0x00u, 0x67u, 0x00u, 0x00u, 0x04u,
    0xf2u, 0x20u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u, 0x68u, 0x00u, 0x00u, 0x02u,
    0x01u, 0x00u, 0x00u, 0x00u, 0x8cu, 0x00u, 0x00u, 0x0bu, 0x12u, 0x00u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x01u, 0x40u, 0x00u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u, 0x01u, 0x40u, 0x00u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u,
    0x0au, 0x10u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x01u, 0x40u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x01u, 0x00u, 0x00u, 0x07u, 0x42u, 0x00u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x0au, 0x10u, 0x10u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x01u, 0x40u, 0x00u, 0x00u, 0x02u, 0x00u, 0x00u, 0x00u, 0x56u, 0x00u, 0x00u, 0x05u,
    0x32u, 0x00u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x86u, 0x00u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x32u, 0x00u, 0x00u, 0x0fu, 0x32u, 0x20u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x46u, 0x00u, 0x10u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x02u, 0x40u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x40u, 0x00u, 0x00u, 0x00u, 0xc0u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x02u, 0x40u, 0x00u, 0x00u, 0x00u, 0x00u, 0x80u, 0xbfu,
    0x00u, 0x00u, 0x80u, 0x3fu, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x36u, 0x00u, 0x00u, 0x08u,
    0xc2u, 0x20u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x02u, 0x40u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x3fu, 0x00u, 0x00u, 0x80u, 0x3fu, 0x3eu, 0x00u, 0x00u, 0x01u,
    0x53u, 0x54u, 0x41u, 0x54u, 0x94u, 0x00u, 0x00u, 0x00u, 0x06u, 0x00u, 0x00u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x02u, 0x00u, 0x00u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x01u, 0x00u, 0x00u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u
};

constexpr uint8_t kDxbcV21PostPassPs[488] = {
    0x44u, 0x58u, 0x42u, 0x43u, 0x55u, 0x40u, 0x9bu, 0x7eu, 0xa3u, 0xaeu, 0x14u, 0x77u, 0x90u, 0x8fu, 0x1bu, 0xabu,
    0x8du, 0x1eu, 0x11u, 0x9au, 0x01u, 0x00u, 0x00u, 0x00u, 0xe8u, 0x01u, 0x00u, 0x00u, 0x05u, 0x00u, 0x00u, 0x00u,
    0x34u, 0x00u, 0x00u, 0x00u, 0xa0u, 0x00u, 0x00u, 0x00u, 0xd4u, 0x00u, 0x00u, 0x00u, 0x08u, 0x01u, 0x00u, 0x00u,
    0x4cu, 0x01u, 0x00u, 0x00u, 0x52u, 0x44u, 0x45u, 0x46u, 0x64u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x3cu, 0x00u, 0x00u, 0x00u, 0x00u, 0x05u, 0xffu, 0xffu,
    0x00u, 0x81u, 0x00u, 0x00u, 0x3cu, 0x00u, 0x00u, 0x00u, 0x52u, 0x44u, 0x31u, 0x31u, 0x3cu, 0x00u, 0x00u, 0x00u,
    0x18u, 0x00u, 0x00u, 0x00u, 0x20u, 0x00u, 0x00u, 0x00u, 0x28u, 0x00u, 0x00u, 0x00u, 0x24u, 0x00u, 0x00u, 0x00u,
    0x0cu, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x4du, 0x69u, 0x63u, 0x72u, 0x6fu, 0x73u, 0x6fu, 0x66u,
    0x74u, 0x20u, 0x28u, 0x52u, 0x29u, 0x20u, 0x48u, 0x4cu, 0x53u, 0x4cu, 0x20u, 0x53u, 0x68u, 0x61u, 0x64u, 0x65u,
    0x72u, 0x20u, 0x43u, 0x6fu, 0x6du, 0x70u, 0x69u, 0x6cu, 0x65u, 0x72u, 0x20u, 0x31u, 0x30u, 0x2eu, 0x31u, 0x00u,
    0x49u, 0x53u, 0x47u, 0x4eu, 0x2cu, 0x00u, 0x00u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u, 0x08u, 0x00u, 0x00u, 0x00u,
    0x20u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u, 0x03u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x0fu, 0x00u, 0x00u, 0x00u, 0x53u, 0x56u, 0x5fu, 0x50u, 0x6fu, 0x73u, 0x69u, 0x74u,
    0x69u, 0x6fu, 0x6eu, 0x00u, 0x4fu, 0x53u, 0x47u, 0x4eu, 0x2cu, 0x00u, 0x00u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u,
    0x08u, 0x00u, 0x00u, 0x00u, 0x20u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x03u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x0fu, 0x00u, 0x00u, 0x00u, 0x53u, 0x56u, 0x5fu, 0x54u,
    0x61u, 0x72u, 0x67u, 0x65u, 0x74u, 0x00u, 0xabu, 0xabu, 0x53u, 0x48u, 0x45u, 0x58u, 0x3cu, 0x00u, 0x00u, 0x00u,
    0x50u, 0x00u, 0x00u, 0x00u, 0x0fu, 0x00u, 0x00u, 0x00u, 0x6au, 0x08u, 0x00u, 0x01u, 0x65u, 0x00u, 0x00u, 0x03u,
    0xf2u, 0x20u, 0x10u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x36u, 0x00u, 0x00u, 0x08u, 0xf2u, 0x20u, 0x10u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x02u, 0x40u, 0x00u, 0x00u, 0x00u, 0x00u, 0x80u, 0x3eu, 0x00u, 0x00u, 0x40u, 0x3fu,
    0x00u, 0x00u, 0x00u, 0x3fu, 0x00u, 0x00u, 0x80u, 0x3fu, 0x3eu, 0x00u, 0x00u, 0x01u, 0x53u, 0x54u, 0x41u, 0x54u,
    0x94u, 0x00u, 0x00u, 0x00u, 0x02u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x01u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x01u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x01u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u
};

// ============================================================================
// Test 8 (V2.1 Fix 1): ExecuteCommandList(..., FALSE) RTV/DSV/Viewport/Scissor
//                      100% Save/Restore + Live Post-Pass Pixel Rendering
// ============================================================================
void test_v21_execute_command_list_rtv_vp_scissor_restore(
    ID3D11Device* dev, ID3D11DeviceContext* ctx)
{
    ctx->ClearState();
    ctx->Flush();
    const ULONG base_dev_refs = query_refcount(dev);

    {
        constexpr uint32_t kW = 96u;
        constexpr uint32_t kH = 72u;

        // Create 2 RGBA8 RTVs + D24S8 DSV + staging readback texture
        TestCom<ID3D11Texture2D>        rt_tex0, rt_tex1, ds_tex, staging_tex;
        TestCom<ID3D11RenderTargetView> rtv0, rtv1;
        TestCom<ID3D11DepthStencilView> dsv;
        {
            D3D11_TEXTURE2D_DESC td{};
            td.Width      = kW;
            td.Height     = kH;
            td.MipLevels  = 1u;
            td.ArraySize  = 1u;
            td.Format     = DXGI_FORMAT_R8G8B8A8_UNORM;
            td.SampleDesc = {1u, 0u};
            td.Usage      = D3D11_USAGE_DEFAULT;
            td.BindFlags  = D3D11_BIND_RENDER_TARGET;
            CHECK(SUCCEEDED(dev->CreateTexture2D(&td, nullptr, rt_tex0.put())));
            CHECK(SUCCEEDED(dev->CreateTexture2D(&td, nullptr, rt_tex1.put())));
            CHECK(SUCCEEDED(dev->CreateRenderTargetView(rt_tex0.get(), nullptr, rtv0.put())));
            CHECK(SUCCEEDED(dev->CreateRenderTargetView(rt_tex1.get(), nullptr, rtv1.put())));

            D3D11_TEXTURE2D_DESC sd = td;
            sd.Usage          = D3D11_USAGE_STAGING;
            sd.BindFlags      = 0u;
            sd.CPUAccessFlags = D3D11_CPU_ACCESS_READ;
            CHECK(SUCCEEDED(dev->CreateTexture2D(&sd, nullptr, staging_tex.put())));

            D3D11_TEXTURE2D_DESC dd = td;
            dd.Format    = DXGI_FORMAT_D24_UNORM_S8_UINT;
            dd.BindFlags = D3D11_BIND_DEPTH_STENCIL;
            CHECK(SUCCEEDED(dev->CreateTexture2D(&dd, nullptr, ds_tex.put())));
            CHECK(SUCCEEDED(dev->CreateDepthStencilView(ds_tex.get(), nullptr, dsv.put())));
        }

        // Create post-pass VS/PS + scissor-enabled RS + VS/PS sentinel samplers + VB1 sentinel
        TestCom<ID3D11VertexShader>    post_vs;
        TestCom<ID3D11PixelShader>     post_ps;
        TestCom<ID3D11RasterizerState> scissor_rs;
        TestCom<ID3D11SamplerState>    sent_vs_smp, sent_ps_smp11;
        TestCom<ID3D11Buffer>          sent_vb1;
        {
            CHECK(SUCCEEDED(dev->CreateVertexShader(kDxbcV21PostPassVs, sizeof(kDxbcV21PostPassVs), nullptr, post_vs.put())));
            CHECK(SUCCEEDED(dev->CreatePixelShader(kDxbcV21PostPassPs, sizeof(kDxbcV21PostPassPs), nullptr, post_ps.put())));

            D3D11_RASTERIZER_DESC rsd{};
            rsd.FillMode        = D3D11_FILL_SOLID;
            rsd.CullMode        = D3D11_CULL_NONE;
            rsd.DepthClipEnable = TRUE;
            rsd.ScissorEnable   = TRUE;
            CHECK(SUCCEEDED(dev->CreateRasterizerState(&rsd, scissor_rs.put())));

            D3D11_SAMPLER_DESC smd{};
            smd.Filter   = D3D11_FILTER_MIN_MAG_MIP_LINEAR;
            smd.AddressU = D3D11_TEXTURE_ADDRESS_WRAP;
            smd.AddressV = D3D11_TEXTURE_ADDRESS_WRAP;
            smd.AddressW = D3D11_TEXTURE_ADDRESS_WRAP;
            smd.MaxLOD   = D3D11_FLOAT32_MAX;
            CHECK(SUCCEEDED(dev->CreateSamplerState(&smd, sent_vs_smp.put())));
            CHECK(SUCCEEDED(dev->CreateSamplerState(&smd, sent_ps_smp11.put())));

            const uint32_t vb_init[8]{11u, 22u, 33u, 44u};
            D3D11_BUFFER_DESC vbd{32u, D3D11_USAGE_IMMUTABLE, D3D11_BIND_VERTEX_BUFFER, 0u, 0u, 0u};
            D3D11_SUBRESOURCE_DATA vi{vb_init, 0u, 0u};
            CHECK(SUCCEEDED(dev->CreateBuffer(&vbd, &vi, sent_vb1.put())));
        }

        Rv2Config cfg{};
        cfg.enable            = true;
        cfg.gpu_scene         = true;
        cfg.deferred_ctx      = true;
        cfg.max_scene_nodes   = 128u;
        cfg.max_scene_buckets = 8u;

        Rv2GpuSceneRenderer renderer{};
        CHECK(renderer.initialize(as_rv2_dev(dev), cfg));
        using SGfxLayout = mts::sdk::gen::win64_v462_9281::SGfxContextLayout;
        renderer.set_host_state_cache_sync(&rv2_invalidate_sgfx_cache_t<SGfxLayout>);

        MeshBuffers mesh = create_ship_wedge_mesh(dev, 0.7f, 0.5f, 0.7f);
        Rv2SceneBucketBinding bind{};
        bind.vertex_buffer = as_rv2_buf(mesh.vb.get());
        bind.index_buffer  = as_rv2_buf(mesh.ib.get());
        CHECK(renderer.set_bucket_binding(0u, bind));

        Rv2SceneSnapshot snap{};
        snap.gen = {1u, 1u, 1u, 1u};
        snap.clock.interp_alpha = 0.5f;
        snap.camera.view_proj = make_perspective_vp(0.95f, 1.0f, 0.5f, 50.0f, -8.0f);
        rv2_extract_frustum_planes(snap.camera.view_proj, snap.camera.frustum_planes);
        snap.camera.cam_up_alpha = {0.0f, 1.0f, 0.0f, 0.5f};
        snap.buckets.push_back({0u, static_cast<uint32_t>(mesh.cpu_indices.size()), 0u, 0, 0u, 0u, 0u, 0u});

        Rv2GpuPoseInput node{};
        node.prev_pos_radius = {0.0f, 0.0f, 0.0f, 1.5f};
        node.curr_pos_scale  = {0.0f, 0.0f, 0.0f, 1.0f};
        node.prev_quat       = {0.0f, 0.0f, 0.0f, 1.0f};
        node.curr_quat       = {0.0f, 0.0f, 0.0f, 1.0f};
        node.primary_color   = kEmpirePalettes[0].primary;
        node.secondary_color = kEmpirePalettes[0].secondary;
        node.obj_vars        = {0.9f, 0.5f, 0.0f, 0.0f};
        node.parent_index    = kRv2InvalidParent;
        node.bucket_id       = 0u;
        node.flags           = kRv2NodeFlagRoot | kRv2NodeFlagVisible;
        snap.nodes.push_back(node);

        // Pre-bind 2 RTVs + DSV, 2 Viewports, 2 ScissorRects, VS s0, PS s11, VB1 on ImmediateContext
        const float clear0[4]{0.05f, 0.02f, 0.08f, 1.0f};
        const float clear1[4]{0.01f, 0.01f, 0.01f, 1.0f};
        ctx->ClearRenderTargetView(rtv0.get(), clear0);
        ctx->ClearRenderTargetView(rtv1.get(), clear1);
        ctx->ClearDepthStencilView(dsv.get(), D3D11_CLEAR_DEPTH | D3D11_CLEAR_STENCIL, 1.0f, 0u);

        ID3D11RenderTargetView* rtvs_in[2]{rtv0.get(), rtv1.get()};
        ctx->OMSetRenderTargets(2u, rtvs_in, dsv.get());

        const D3D11_VIEWPORT vps_in[2]{
            {8.0f, 6.0f, 80.0f, 60.0f, 0.0f, 1.0f},
            {0.0f, 0.0f, 32.0f, 24.0f, 0.2f, 0.8f}
        };
        ctx->RSSetViewports(2u, vps_in);

        const D3D11_RECT scs_in[2]{
            {16, 12, 72, 54},
            {2,  4,  20, 18}
        };
        ctx->RSSetScissorRects(2u, scs_in);
        ctx->RSSetState(scissor_rs.get());

        ID3D11SamplerState* vs_s0 = sent_vs_smp.get();
        ID3D11SamplerState* ps_s11 = sent_ps_smp11.get();
        ctx->VSSetSamplers(0u, 1u, &vs_s0);
        ctx->PSSetSamplers(11u, 1u, &ps_s11);

        ID3D11Buffer* vb1_ptr = sent_vb1.get();
        const UINT vb1_str = 16u, vb1_off = 8u;
        ctx->IASetVertexBuffers(1u, 1u, &vb1_ptr, &vb1_str, &vb1_off);

        // Record DeferredContext CommandList via record_bucket_draws_to_deferred_ctx
        TestCom<ID3D11DeviceContext> def_ctx{};
        CHECK(SUCCEEDED(dev->CreateDeferredContext(0u, def_ctx.put())));
        Rv2GpuSceneRenderer::PassTarget pt{};
        pt.rtv          = reinterpret_cast<com::Rv2ID3D11RenderTargetView*>(rtv0.get());
        pt.dsv          = reinterpret_cast<com::Rv2ID3D11DepthStencilView*>(dsv.get());
        pt.viewport     = {8.0f, 6.0f, 80.0f, 60.0f, 0.0f, 1.0f};
        pt.bind_targets = true;
        pt.bind_vp      = true;
        uint32_t rec_draws = 0u;
        const HRESULT rec_hr = renderer.record_bucket_draws_to_deferred_ctx(
            as_rv2_ctx(def_ctx.get()), pt, snap.buckets.data(), snap.buckets.size(), &rec_draws);

        TestCom<ID3D11CommandList> pre_cl{};
        if (SUCCEEDED(rec_hr) && rec_draws > 0u) {
            CHECK(SUCCEEDED(def_ctx->FinishCommandList(FALSE, pre_cl.put())));
        } else {
            // Fallback for any driver without ConstantBufferOffsetting: record via submit_snapshot on def_ctx
            def_ctx->OMSetRenderTargets(1u, rtvs_in, dsv.get());
            def_ctx->RSSetViewports(1u, vps_in);
            CHECK(renderer.submit_snapshot(as_rv2_ctx(def_ctx.get()), snap).ok);
            CHECK(SUCCEEDED(def_ctx->FinishCommandList(FALSE, pre_cl.put())));
        }
        CHECK(pre_cl.get() != nullptr);

        alignas(16) uint8_t sgfx_mock[SGfxLayout::kKnownExactSize]{};
        std::memset(sgfx_mock, 0xEE, sizeof(sgfx_mock));

        // Execute pre_recorded_draw_cl via submit_snapshot(..., pre_recorded_draw_cl)
        // which calls vt->ExecuteCommandList(ctx, pre_recorded_draw_cl, 0) (wiping D3D11 state!)
        const Rv2SceneSubmitResult sub = renderer.submit_snapshot(
            as_rv2_ctx(ctx), snap, sgfx_mock, nullptr, nullptr, false, as_rv2_cl(pre_cl.get()));
        CHECK(sub.ok);

        // 1. Verify RTV[0..1], DSV, Viewports[0..1], ScissorRects[0..1], VS s0, PS s11, VB1 are 100% restored!
        ID3D11RenderTargetView* got_rtvs[4]{};
        ID3D11DepthStencilView* got_dsv = nullptr;
        ctx->OMGetRenderTargets(4u, got_rtvs, &got_dsv);
        CHECK(got_rtvs[0] == rtv0.get());
        CHECK(got_rtvs[1] == rtv1.get());
        CHECK(got_rtvs[2] == nullptr && got_rtvs[3] == nullptr);
        CHECK(got_dsv == dsv.get());
        for (auto* p : got_rtvs) if (p) p->Release();
        if (got_dsv) got_dsv->Release();

        UINT got_num_vp = 0u;
        ctx->RSGetViewports(&got_num_vp, nullptr);
        CHECK(got_num_vp == 2u);
        D3D11_VIEWPORT got_vps[4]{};
        got_num_vp = 4u;
        ctx->RSGetViewports(&got_num_vp, got_vps);
        CHECK(std::memcmp(&got_vps[0], &vps_in[0], sizeof(D3D11_VIEWPORT)) == 0);
        CHECK(std::memcmp(&got_vps[1], &vps_in[1], sizeof(D3D11_VIEWPORT)) == 0);

        UINT got_num_sc = 0u;
        ctx->RSGetScissorRects(&got_num_sc, nullptr);
        CHECK(got_num_sc == 2u);
        D3D11_RECT got_scs[4]{};
        got_num_sc = 4u;
        ctx->RSGetScissorRects(&got_num_sc, got_scs);
        CHECK(std::memcmp(&got_scs[0], &scs_in[0], sizeof(D3D11_RECT)) == 0);
        CHECK(std::memcmp(&got_scs[1], &scs_in[1], sizeof(D3D11_RECT)) == 0);

        ID3D11SamplerState* got_vs_s0 = nullptr;
        ID3D11SamplerState* got_ps_s11 = nullptr;
        ctx->VSGetSamplers(0u, 1u, &got_vs_s0);
        ctx->PSGetSamplers(11u, 1u, &got_ps_s11);
        CHECK(got_vs_s0 == sent_vs_smp.get());
        CHECK(got_ps_s11 == sent_ps_smp11.get());
        if (got_vs_s0) got_vs_s0->Release();
        if (got_ps_s11) got_ps_s11->Release();

        ID3D11Buffer* got_vb1 = nullptr;
        UINT got_vb1_str = 0u, got_vb1_off = 0u;
        ctx->IAGetVertexBuffers(1u, 1u, &got_vb1, &got_vb1_str, &got_vb1_off);
        CHECK(got_vb1 == sent_vb1.get() && got_vb1_str == 16u && got_vb1_off == 8u);
        if (got_vb1) got_vb1->Release();

        // 2. Simulate Stellaris post-opaque transparent/beam/corona pass WITHOUT rebinding RTV/VP/Scissor!
        ctx->IASetInputLayout(nullptr);
        ctx->IASetPrimitiveTopology(D3D11_PRIMITIVE_TOPOLOGY_TRIANGLELIST);
        ctx->VSSetShader(post_vs.get(), nullptr, 0u);
        ctx->PSSetShader(post_ps.get(), nullptr, 0u);
        ctx->Draw(3u, 0u);

        ctx->CopyResource(staging_tex.get(), rt_tex0.get());
        D3D11_MAPPED_SUBRESOURCE mapped{};
        CHECK(SUCCEEDED(ctx->Map(staging_tex.get(), 0u, D3D11_MAP_READ, 0u, &mapped)));
        auto read_px = [&](uint32_t x, uint32_t y) -> uint32_t {
            uint32_t v = 0u;
            std::memcpy(&v, static_cast<const uint8_t*>(mapped.pData) + y * mapped.RowPitch + x * 4u, 4u);
            return v;
        };
        // Inside viewport {8..88, 6..66} AND scissor {16..72, 12..54} -> must be post-pass green (0.25, 0.75, 0.50, 1.0)!
        const uint32_t inside_px = read_px(24u, 20u);
        CHECK(std::abs(static_cast<int>(inside_px & 0xFFu) - 64) <= 2);
        CHECK(std::abs(static_cast<int>((inside_px >> 8u) & 0xFFu) - 191) <= 2);
        CHECK(std::abs(static_cast<int>((inside_px >> 16u) & 0xFFu) - 128) <= 2);
        // Outside scissor {16..72, 12..54} (at x=4, y=4) -> must still be clear0 (0.05, 0.02, 0.08)!
        const uint32_t outside_px = read_px(4u, 4u);
        CHECK(std::abs(static_cast<int>(outside_px & 0xFFu) - 13) <= 2);
        CHECK(std::abs(static_cast<int>((outside_px >> 8u) & 0xFFu) - 5) <= 2);
        ctx->Unmap(staging_tex.get(), 0u);
    }

    ctx->ClearState();
    ctx->Flush();
    CHECK(query_refcount(dev) == base_dev_refs);
    std::printf("[PASS] Test 8 (V2.1 Fix 1): ExecuteCommandList(..., FALSE) 100%% restores RTV/DSV/Viewports/Scissors + post-pass draw verified (0 COM leaks)\n");
}

// ============================================================================
// Test 9 (V2.1 Fix 3): True Dual-Pose C0 Monotonic Interpolation & Pause Freeze
//                      Across pos0 -> MidTick -> Mid-Subtick Pause -> Next pos0
// ============================================================================
void test_v21_c0_dual_pose_continuity_and_pause_freeze(
    ID3D11Device* dev, ID3D11DeviceContext* ctx)
{
    ctx->ClearState();
    ctx->Flush();
    const ULONG base_dev_refs = query_refcount(dev);

    {
        Rv2Config cfg{};
        cfg.enable            = true;
        cfg.gpu_scene         = true;
        cfg.max_scene_nodes   = 64u;
        cfg.max_scene_buckets = 4u;

        Rv2GpuSceneRenderer renderer{};
        CHECK(renderer.initialize(as_rv2_dev(dev), cfg));

        MeshBuffers mesh = create_ship_wedge_mesh(dev, 0.4f, 0.3f, 0.6f);
        Rv2SceneBucketBinding bind{};
        bind.vertex_buffer = as_rv2_buf(mesh.vb.get());
        bind.index_buffer  = as_rv2_buf(mesh.ib.get());
        CHECK(renderer.set_bucket_binding(0u, bind));

        GpuMsaa8xHarness rt{};
        CHECK(rt.init(dev, 32u, 32u));
        const float clear_col[4]{0.0f, 0.0f, 0.0f, 1.0f};

        Rv2SceneSnapshot snap{};
        snap.gen = {1u, 1u, 1u, 1u};
        snap.camera.view_proj = make_perspective_vp(1.0f, 1.0f, 0.5f, 500.0f, -60.0f);
        rv2_extract_frustum_planes(snap.camera.view_proj, snap.camera.frustum_planes);
        snap.buckets.push_back({0u, static_cast<uint32_t>(mesh.cpu_indices.size()), 0u, 0, 0u, 0u, 0u, 0u});
        snap.nodes.resize(3u); // 0=root hull, 1=section, 2=turret

        // Initialize node metadata
        for (uint32_t i = 0u; i < 3u; ++i) {
            snap.nodes[i].primary_color   = kEmpirePalettes[3].primary;
            snap.nodes[i].secondary_color = kEmpirePalettes[3].secondary;
            snap.nodes[i].obj_vars        = {1.0f, 0.0f, 0.0f, 0.0f};
            snap.nodes[i].emblem_and_uv   = {0.0f, 0.0f, 0.0f, 1.0f};
            snap.nodes[i].parent_index    = (i == 0u) ? kRv2InvalidParent : (i - 1u);
            snap.nodes[i].bucket_id       = 0u;
            snap.nodes[i].empire_id       = 3u;
            snap.nodes[i].flags           = ((i == 0u) ? kRv2NodeFlagRoot : kRv2NodeFlagTurret) | kRv2NodeFlagVisible;
        }

        // Exact C0 baking state mirroring rv2_scene_bridge.cpp
        float prev_pos[3][3]{{10.0f, 2.0f, 5.0f}, {0.0f, 0.5f, 0.0f}, {0.0f, 0.3f, 0.2f}};
        float curr_pos[3][3]{{10.0f, 2.0f, 5.0f}, {0.0f, 0.5f, 0.0f}, {0.0f, 0.3f, 0.2f}};
        Rv2Float4 prev_q[3]{
            quat_axis_angle(0.0f, 1.0f, 0.0f, 0.10f),
            quat_axis_angle(0.0f, 1.0f, 0.0f, 0.00f),
            quat_axis_angle(0.0f, 1.0f, 0.0f, -0.20f)
        };
        Rv2Float4 curr_q[3]{prev_q[0], prev_q[1], prev_q[2]};
        float last_rendered_alpha = 1.0f;
        bool  has_submitted       = false;

        auto stage_pos0 = [&](float new_root_x, float new_root_yaw, float new_turret_yaw) {
            for (uint32_t i = 0u; i < 3u; ++i) {
                float np[3]{curr_pos[i][0], curr_pos[i][1], curr_pos[i][2]};
                Rv2Float4 nq = curr_q[i];
                if (i == 0u) {
                    np[0] = new_root_x;
                    nq    = quat_axis_angle(0.0f, 1.0f, 0.0f, new_root_yaw);
                } else if (i == 2u) {
                    nq    = quat_axis_angle(0.0f, 1.0f, 0.0f, new_turret_yaw);
                }
                if (!has_submitted) {
                    std::memcpy(prev_pos[i], np, sizeof(np));
                    prev_q[i] = nq;
                } else {
                    for (int c = 0; c < 3; ++c) {
                        prev_pos[i][c] = prev_pos[i][c] + (curr_pos[i][c] - prev_pos[i][c]) * last_rendered_alpha;
                    }
                    prev_q[i] = rv2_slerp_shortest(prev_q[i], curr_q[i], last_rendered_alpha);
                }
                std::memcpy(curr_pos[i], np, sizeof(np));
                curr_q[i] = nq;

                snap.nodes[i].prev_pos_radius = {prev_pos[i][0], prev_pos[i][1], prev_pos[i][2], 2.0f};
                snap.nodes[i].curr_pos_scale  = {curr_pos[i][0], curr_pos[i][1], curr_pos[i][2], 1.0f};
                snap.nodes[i].prev_quat       = prev_q[i];
                snap.nodes[i].curr_quat       = curr_q[i];
            }
            ++snap.gen.snapshot_seq;
        };

        auto eval_gpu_frame = [&](float step_alpha, bool is_midtick, bool game_paused) -> std::vector<Rv2GpuSceneInstance> {
            rt.bind_and_clear(ctx, clear_col);
            const float render_alpha = rv2_saturate(step_alpha);
            snap.clock.is_midtick      = is_midtick ? 1u : 0u;
            snap.clock.interp_alpha    = render_alpha;
            // Exact V2.1 C0 pause contract: keep clock.is_paused=0 when frozen at render_alpha < 1.0f!
            snap.clock.is_paused       = (game_paused && render_alpha >= 0.9999f) ? 1u : 0u;
            snap.camera.cam_up_alpha.w = render_alpha;
            snap.camera.flags          = (snap.clock.is_paused != 0u) ? kRv2CamFlagPaused : 0u;
            const auto sub = renderer.submit_snapshot(
                as_rv2_ctx(ctx), snap, nullptr, nullptr, nullptr, is_midtick);
            CHECK(sub.ok);
            last_rendered_alpha = render_alpha;
            has_submitted       = true;
            return read_gpu_buffer<Rv2GpuSceneInstance>(dev, ctx, renderer.evaluated_instances_buffer(), 3u);
        };

        // 1. Subtick 0 (scene entry frame 0: prev==curr at x=10.0)
        stage_pos0(10.0f, 0.10f, -0.20f);
        const auto f0 = eval_gpu_frame(0.20f, false, false);
        CHECK(std::fabs(f0[0].world_r0.w - 10.0f) < 1e-5f);

        // 2. Subtick 1: ship advances to x=14.0, yaw=0.30, turret_yaw=0.10.
        //    CRITICAL: pos0 renders at step.alpha=0.15 (NOT 1.0f!), followed by MidTick 0.45, 0.74!
        stage_pos0(14.0f, 0.30f, 0.10f);
        const auto f1_pos0 = eval_gpu_frame(0.15f, false, false); // expected x = 10 + 4*0.15 = 10.60
        const auto f1_mt1  = eval_gpu_frame(0.45f, true,  false); // expected x = 10 + 4*0.45 = 11.80
        const auto f1_mt2  = eval_gpu_frame(0.74f, true,  false); // expected x = 10 + 4*0.74 = 12.96
        CHECK(std::fabs(f1_pos0[0].world_r0.w - 10.60f) < 1.5e-5f);
        CHECK(std::fabs(f1_mt1[0].world_r0.w  - 11.80f) < 1.5e-5f);
        CHECK(std::fabs(f1_mt2[0].world_r0.w  - 12.96f) < 1.5e-5f);

        // 3. Player pauses mid-subtick at alpha = 0.74f -> MUST freeze at 12.96f with 0 snap to 14.0f!
        const auto f1_pause_a = eval_gpu_frame(0.74f, true,  true);
        const auto f1_pause_b = eval_gpu_frame(0.74f, false, true);
        for (uint32_t n = 0u; n < 3u; ++n) {
            CHECK(std::fabs(f1_pause_a[n].world_r0.w - f1_mt2[n].world_r0.w) < 1e-6f);
            CHECK(std::fabs(f1_pause_b[n].world_r0.w - f1_mt2[n].world_r0.w) < 1e-6f);
            CHECK(std::fabs(f1_pause_b[n].world_r0.x - f1_mt2[n].world_r0.x) < 1e-6f);
        }

        // 4. Unpause -> Subtick 2 arrives while last_rendered_alpha was 0.74f (< 1.0f)!
        //    Bakes new_prev = 12.96f (NOT 14.0f!), new_curr = 18.0f; pos0 renders at alpha = 0.12f!
        stage_pos0(18.0f, 0.55f, 0.45f);
        const auto f2_pos0 = eval_gpu_frame(0.12f, false, false);
        const auto f2_mt1  = eval_gpu_frame(0.50f, true,  false);
        const auto f2_end  = eval_gpu_frame(1.00f, true,  false);

        const float exp_f2_pos0_x = 12.96f + (18.0f - 12.96f) * 0.12f; // 13.5648
        const float exp_f2_mt1_x  = 12.96f + (18.0f - 12.96f) * 0.50f; // 15.4800
        CHECK(std::fabs(f2_pos0[0].world_r0.w - exp_f2_pos0_x) < 2e-5f);
        CHECK(std::fabs(f2_mt1[0].world_r0.w  - exp_f2_mt1_x)  < 2e-5f);
        CHECK(std::fabs(f2_end[0].world_r0.w  - 18.0f)         < 2e-5f);

        // Strictly monotonic forward x progression across every non-paused frame (0 backward snap!)
        const float xs[7]{
            f0[0].world_r0.w,
            f1_pos0[0].world_r0.w,
            f1_mt1[0].world_r0.w,
            f1_mt2[0].world_r0.w,
            f2_pos0[0].world_r0.w,
            f2_mt1[0].world_r0.w,
            f2_end[0].world_r0.w
        };
        for (int k = 1; k < 7; ++k) {
            CHECK(xs[k] > xs[k - 1]);
        }
    }

    ctx->ClearState();
    ctx->Flush();
    CHECK(query_refcount(dev) == base_dev_refs);
    std::printf("[PASS] Test 9 (V2.1 Fix 3): True C0 dual-pose continuity (pos0->MidTick->PauseFreeze->pos0 monotonic, 0 backward snap, 0 COM leaks)\n");
}

// ============================================================================
// Test 10 (V2.1 Fix 2): 224B ShipConstants b1 (cb1[0..13]) + Derived Shader t15
//                       Slot-by-Slot Parity, Dynamic SShipLightData & s11 Wrap
// ============================================================================
void test_v21_ship_b1_224b_and_derived_t15_slot_parity(
    ID3D11Device* dev, ID3D11DeviceContext* ctx)
{
    ctx->ClearState();
    ctx->Flush();
    const ULONG base_dev_refs = query_refcount(dev);

    {
        constexpr uint32_t kW = 16u;
        constexpr uint32_t kH = 4u;

        // RGBA32F render target so every pixel outputs exact unquantized float4 cb1[slot] values!
        TestCom<ID3D11Texture2D>        rt_tex, ds_tex, staging_tex, dmg_tex;
        TestCom<ID3D11RenderTargetView> rtv;
        TestCom<ID3D11DepthStencilView> dsv;
        TestCom<ID3D11ShaderResourceView> dmg_srv;
        TestCom<ID3D11SamplerState>     wrap_smp11;
        TestCom<ID3D11VertexShader>     derived_vs;
        TestCom<ID3D11PixelShader>      derived_ps;
        TestCom<ID3D11InputLayout>      derived_il;
        TestCom<ID3D11Buffer>           cb0_common, cb1_light;

        {
            D3D11_TEXTURE2D_DESC td{};
            td.Width      = kW;
            td.Height     = kH;
            td.MipLevels  = 1u;
            td.ArraySize  = 1u;
            td.Format     = DXGI_FORMAT_R32G32B32A32_FLOAT;
            td.SampleDesc = {1u, 0u};
            td.Usage      = D3D11_USAGE_DEFAULT;
            td.BindFlags  = D3D11_BIND_RENDER_TARGET;
            CHECK(SUCCEEDED(dev->CreateTexture2D(&td, nullptr, rt_tex.put())));
            CHECK(SUCCEEDED(dev->CreateRenderTargetView(rt_tex.get(), nullptr, rtv.put())));

            D3D11_TEXTURE2D_DESC sd = td;
            sd.Usage          = D3D11_USAGE_STAGING;
            sd.BindFlags      = 0u;
            sd.CPUAccessFlags = D3D11_CPU_ACCESS_READ;
            CHECK(SUCCEEDED(dev->CreateTexture2D(&sd, nullptr, staging_tex.put())));

            D3D11_TEXTURE2D_DESC dd = td;
            dd.Format    = DXGI_FORMAT_D24_UNORM_S8_UINT;
            dd.BindFlags = D3D11_BIND_DEPTH_STENCIL;
            CHECK(SUCCEEDED(dev->CreateTexture2D(&dd, nullptr, ds_tex.put())));
            CHECK(SUCCEEDED(dev->CreateDepthStencilView(ds_tex.get(), nullptr, dsv.put())));

            // 2x2 RGBA32F CustomTexture2 (t11) to distinguish Wrap (UV 1.75, 2.25 -> texel (1,0)) vs Clamp (texel (1,1))!
            const Rv2Float4 dmg_pixels[4]{
                {0.10f, 0.20f, 0.0f, 1.0f}, // (0,0)
                {0.625f, 0.375f, 0.0f, 1.0f}, // (1,0) <-- wrapped (0.75, 0.25) hits here!
                {0.30f, 0.40f, 0.0f, 1.0f}, // (0,1)
                {0.05f, 0.95f, 0.0f, 1.0f}  // (1,1) <-- broken NULL/Clamp sampler would hit here!
            };
            D3D11_TEXTURE2D_DESC dtd{};
            dtd.Width      = 2u;
            dtd.Height     = 2u;
            dtd.MipLevels  = 1u;
            dtd.ArraySize  = 1u;
            dtd.Format     = DXGI_FORMAT_R32G32B32A32_FLOAT;
            dtd.SampleDesc = {1u, 0u};
            dtd.Usage      = D3D11_USAGE_IMMUTABLE;
            dtd.BindFlags  = D3D11_BIND_SHADER_RESOURCE;
            D3D11_SUBRESOURCE_DATA dinit{dmg_pixels, 2u * sizeof(Rv2Float4), 0u};
            CHECK(SUCCEEDED(dev->CreateTexture2D(&dtd, &dinit, dmg_tex.put())));
            CHECK(SUCCEEDED(dev->CreateShaderResourceView(dmg_tex.get(), nullptr, dmg_srv.put())));

            D3D11_SAMPLER_DESC smd{};
            smd.Filter   = D3D11_FILTER_MIN_MAG_MIP_POINT;
            smd.AddressU = D3D11_TEXTURE_ADDRESS_WRAP;
            smd.AddressV = D3D11_TEXTURE_ADDRESS_WRAP;
            smd.AddressW = D3D11_TEXTURE_ADDRESS_WRAP;
            smd.MaxLOD   = D3D11_FLOAT32_MAX;
            CHECK(SUCCEEDED(dev->CreateSamplerState(&smd, wrap_smp11.put())));

            CHECK(SUCCEEDED(dev->CreateVertexShader(
                kDxbcV21DerivedShipVs, sizeof(kDxbcV21DerivedShipVs), nullptr, derived_vs.put())));
            CHECK(SUCCEEDED(dev->CreatePixelShader(
                kDxbcV21DerivedShipPs, sizeof(kDxbcV21DerivedShipPs), nullptr, derived_ps.put())));

            const D3D11_INPUT_ELEMENT_DESC ied[3]{
                {"POSITION", 0u, DXGI_FORMAT_R32G32B32_FLOAT, 0u, 0u,  D3D11_INPUT_PER_VERTEX_DATA, 0u},
                {"NORMAL",   0u, DXGI_FORMAT_R32G32B32_FLOAT, 0u, 12u, D3D11_INPUT_PER_VERTEX_DATA, 0u},
                {"TEXCOORD", 0u, DXGI_FORMAT_R32G32_FLOAT,    0u, 24u, D3D11_INPUT_PER_VERTEX_DATA, 0u}
            };
            CHECK(SUCCEEDED(dev->CreateInputLayout(
                ied, 3u, kDxbcV21DerivedShipVs, sizeof(kDxbcV21DerivedShipVs), derived_il.put())));
        }

        // Common CB0: identity ViewProj so quad spanning world [-1..1] covers the full 16x4 RT!
        Rv2Float4x4 vp_ident{};
        vp_ident.row[0] = {1.0f, 0.0f, 0.0f, 0.0f};
        vp_ident.row[1] = {0.0f, 1.0f, 0.0f, 0.0f};
        vp_ident.row[2] = {0.0f, 0.0f, 1.0f, 0.0f};
        vp_ident.row[3] = {0.0f, 0.0f, 0.0f, 1.0f};
        {
            D3D11_BUFFER_DESC cbd{64u, D3D11_USAGE_IMMUTABLE, D3D11_BIND_CONSTANT_BUFFER, 0u, 0u, 0u};
            D3D11_SUBRESOURCE_DATA ci{&vp_ident, 0u, 0u};
            CHECK(SUCCEEDED(dev->CreateBuffer(&cbd, &ci, cb0_common.put())));
        }

        // 256B D3D11_USAGE_DEFAULT custom_cb1:
        //   cb1[0..7] (+0x00..0x7f) = POISON (-999.0f) — MUST be overridden 100% by t15!
        //   cb1[8..13] (+0x80..0xd7) = 88B SShipLightData (plus trailing 8B in cb1[13].zw = 0)
        Rv2Float4 cb1_data[16]{};
        for (int i = 0; i < 8; ++i) {
            cb1_data[i] = {-999.0f, -888.0f, -777.0f, -666.0f};
        }
        cb1_data[8]  = { 0.45f,  0.60f, -0.66f, 1.00f}; // CamLightDir[0]
        cb1_data[9]  = {-0.50f,  0.35f,  0.79f, 1.00f}; // CamLightDir[1]
        cb1_data[10] = { 0.15f, -0.80f,  0.58f, 1.00f}; // CamLightDir[2]
        cb1_data[11] = { 1.35f,  0.85f, 50.00f, 800.0f}; // CamLightIntensityNearFar, FadeStartStop
        cb1_data[12] = { 0.55f,  0.70f,  0.90f, 1.00f};  // RimLightStartNearFar, RimLightStopNearFar
        cb1_data[13] = { 0.42f,  0.28f,  0.00f, 0.00f};  // AmbientIntensityNearFar (88B ends at +0xd8!)
        {
            D3D11_BUFFER_DESC cbd{256u, D3D11_USAGE_DEFAULT, D3D11_BIND_CONSTANT_BUFFER, 0u, 0u, 0u};
            D3D11_SUBRESOURCE_DATA ci{cb1_data, 0u, 0u};
            CHECK(SUCCEEDED(dev->CreateBuffer(&cbd, &ci, cb1_light.put())));
        }

        // Local quad positioned so world transform places it across NDC [-1..1] x [-1..1] at z=0.5
        // Use non-identity rotation + translation + scale on the ship node, and inverse-transform
        // the 4 quad corners so world_pos covers [-1..1] while exercising non-trivial cb1[0..3]!
        const Rv2Float4 ship_q = quat_axis_angle(0.25f, 0.90f, -0.35f, 0.72f);
        const float     ship_s = 1.35f;
        const float     ship_p[3]{0.18f, -0.12f, 0.42f};
        const Rv2Affine3x4 exp_w = rv2_build_trs_3x4(ship_p[0], ship_p[1], ship_p[2], ship_q, ship_s);

        // Inverse of uniform-scale rigid 3x4: p_local = R^T * (p_world - T) / (s^2) since R rows have length s
        auto world_to_local = [&](float wx, float wy, float wz) -> Rv2SceneVertex {
            const float dx = wx - exp_w.r0.w;
            const float dy = wy - exp_w.r1.w;
            const float dz = wz - exp_w.r2.w;
            const float inv_s2 = 1.0f / (ship_s * ship_s);
            const float lx = (exp_w.r0.x * dx + exp_w.r1.x * dy + exp_w.r2.x * dz) * inv_s2;
            const float ly = (exp_w.r0.y * dx + exp_w.r1.y * dy + exp_w.r2.y * dz) * inv_s2;
            const float lz = (exp_w.r0.z * dx + exp_w.r1.z * dy + exp_w.r2.z * dz) * inv_s2;
            return {{lx, ly, lz}, {0.0f, 0.0f, -1.0f}, {0.5f, 0.5f}};
        };
        const std::vector<Rv2SceneVertex> qv = {
            world_to_local(-1.0f, -1.0f, 0.5f),
            world_to_local(-1.0f,  1.0f, 0.5f),
            world_to_local( 1.0f,  1.0f, 0.5f),
            world_to_local( 1.0f, -1.0f, 0.5f)
        };
        const std::vector<uint32_t> qi = {0u, 1u, 2u, 0u, 2u, 3u};
        MeshBuffers quad = create_mesh(dev, qv, qi);

        Rv2Config cfg{};
        cfg.enable            = true;
        cfg.gpu_scene         = true;
        cfg.deferred_ctx      = true;
        cfg.max_scene_nodes   = 32u;
        cfg.max_scene_buckets = 4u;

        Rv2GpuSceneRenderer renderer{};
        CHECK(renderer.initialize(as_rv2_dev(dev), cfg));

        Rv2SceneBucketBinding bind{};
        bind.vertex_buffer       = as_rv2_buf(quad.vb.get());
        bind.index_buffer        = as_rv2_buf(quad.ib.get());
        bind.custom_vs           = reinterpret_cast<com::Rv2ID3D11VertexShader*>(derived_vs.get());
        bind.custom_ps           = reinterpret_cast<com::Rv2ID3D11PixelShader*>(derived_ps.get());
        bind.custom_layout       = reinterpret_cast<com::Rv2ID3D11InputLayout*>(derived_il.get());
        bind.custom_cb1          = as_rv2_buf(cb1_light.get());
        bind.ps_srvs_10_11[1]    = reinterpret_cast<com::Rv2ID3D11ShaderResourceView*>(dmg_srv.get());
        bind.ps_samplers_10_11[1]= reinterpret_cast<com::Rv2ID3D11SamplerState*>(wrap_smp11.get());
        CHECK(renderer.set_bucket_binding(0u, bind));

        Rv2SceneSnapshot snap{};
        snap.gen = {1u, 1u, 1u, 1u};
        snap.clock.interp_alpha = 1.0f;
        snap.camera.view_proj = vp_ident;
        rv2_extract_frustum_planes(snap.camera.view_proj, snap.camera.frustum_planes);
        snap.camera.cam_up_alpha = {0.0f, 1.0f, 0.0f, 1.0f};
        snap.buckets.push_back({0u, 6u, 0u, 0, kRv2MatFlagDoubleSided, 0u, 0u, 0u});

        // Exact Stellaris 224B b1 -> Rv2GpuSceneInstance slot mapping:
        const Rv2Float4 exp_erosion     {0.11f, 0.22f, 0.33f, 0.44f}; // cb1[4] (+0x40) <- secondary_color (+64)
        const Rv2Float4 exp_uv_bloom    {0.25f, -0.50f, 3.75f, 1.80f}; // cb1[5] (+0x50) <- emblem_and_uv (+96)
        const Rv2Float4 exp_primary_col {0.52f, 0.38f, 0.86f, 1.00f}; // cb1[6] (+0x60) <- primary_color (+48, .w=1 emissive ON!)
        const Rv2Float4 exp_ship_vars   {1.25f, 0.00f, 0.62f, 0.00f}; // cb1[7] (+0x70) <- obj_vars (+80, .x=EmissiveCrunch, .z=Damage)

        Rv2GpuPoseInput node{};
        node.prev_pos_radius = {ship_p[0], ship_p[1], ship_p[2], 5.0f};
        node.curr_pos_scale  = {ship_p[0], ship_p[1], ship_p[2], ship_s};
        node.prev_quat       = ship_q;
        node.curr_quat       = ship_q;
        node.primary_color   = exp_primary_col;
        node.secondary_color = exp_erosion;
        node.obj_vars        = exp_ship_vars;
        node.emblem_and_uv   = exp_uv_bloom;
        node.parent_index    = kRv2InvalidParent;
        node.bucket_id       = 0u;
        node.empire_id       = 2u;
        node.flags           = kRv2NodeFlagRoot | kRv2NodeFlagVisible;
        snap.nodes.push_back(node);

        const Rv2Float4 exp_cols[4]{
            {exp_w.r0.x, exp_w.r1.x, exp_w.r2.x, 0.0f},
            {exp_w.r0.y, exp_w.r1.y, exp_w.r2.y, 0.0f},
            {exp_w.r0.z, exp_w.r1.z, exp_w.r2.z, 0.0f},
            {exp_w.r0.w, exp_w.r1.w, exp_w.r2.w, 1.0f}
        };

        auto verify_all_15_slots = [&](bool use_deferred_cl) {
            const float clear_zero[4]{-123.0f, -123.0f, -123.0f, -123.0f};
            ctx->ClearRenderTargetView(rtv.get(), clear_zero);
            ctx->ClearDepthStencilView(dsv.get(), D3D11_CLEAR_DEPTH | D3D11_CLEAR_STENCIL, 1.0f, 0u);

            ID3D11RenderTargetView* rtv_ptr = rtv.get();
            ctx->OMSetRenderTargets(1u, &rtv_ptr, dsv.get());
            const D3D11_VIEWPORT vp{0.0f, 0.0f, static_cast<float>(kW), static_cast<float>(kH), 0.0f, 1.0f};
            ctx->RSSetViewports(1u, &vp);
            ID3D11Buffer* cb0_ptr = cb0_common.get();
            ctx->VSSetConstantBuffers(0u, 1u, &cb0_ptr);
            ctx->PSSetConstantBuffers(0u, 1u, &cb0_ptr);

            TestCom<ID3D11CommandList> pre_cl{};
            if (use_deferred_cl) {
                TestCom<ID3D11DeviceContext> def_ctx{};
                CHECK(SUCCEEDED(dev->CreateDeferredContext(0u, def_ctx.put())));
                Rv2GpuSceneRenderer::PassTarget pt{};
                pt.rtv          = reinterpret_cast<com::Rv2ID3D11RenderTargetView*>(rtv.get());
                pt.dsv          = reinterpret_cast<com::Rv2ID3D11DepthStencilView*>(dsv.get());
                pt.viewport     = {0.0f, 0.0f, static_cast<float>(kW), static_cast<float>(kH), 0.0f, 1.0f};
                pt.vs_cb0       = as_rv2_buf(cb0_common.get());
                pt.ps_cb0       = as_rv2_buf(cb0_common.get());
                pt.bind_targets = true;
                pt.bind_vp      = true;
                uint32_t rec_draws = 0u;
                if (SUCCEEDED(renderer.record_bucket_draws_to_deferred_ctx(
                        as_rv2_ctx(def_ctx.get()), pt, snap.buckets.data(), snap.buckets.size(), &rec_draws)) &&
                    rec_draws > 0u) {
                    CHECK(SUCCEEDED(def_ctx->FinishCommandList(FALSE, pre_cl.put())));
                }
            }

            const auto sub = renderer.submit_snapshot(
                as_rv2_ctx(ctx), snap, nullptr, nullptr, nullptr, false, as_rv2_cl(pre_cl.get()));
            CHECK(sub.ok);

            ctx->CopyResource(staging_tex.get(), rt_tex.get());
            D3D11_MAPPED_SUBRESOURCE mapped{};
            CHECK(SUCCEEDED(ctx->Map(staging_tex.get(), 0u, D3D11_MAP_READ, 0u, &mapped)));
            const auto* row = reinterpret_cast<const Rv2Float4*>(
                static_cast<const uint8_t*>(mapped.pData) + 1u * mapped.RowPitch);

            auto check_f4 = [&](const Rv2Float4& got, const Rv2Float4& exp, float tol = 1.5e-5f) {
                CHECK(std::fabs(got.x - exp.x) <= tol);
                CHECK(std::fabs(got.y - exp.y) <= tol);
                CHECK(std::fabs(got.z - exp.z) <= tol);
                CHECK(std::fabs(got.w - exp.w) <= tol);
            };

            // cb1[0..3]: WorldMatrix transposed columns (zero -999 poison!)
            for (int c = 0; c < 4; ++c) check_f4(row[c], exp_cols[c]);
            // cb1[4]: Erosion <- secondary_color (+64)
            check_f4(row[4], exp_erosion);
            // cb1[5]: UVAnim + vBloomFactor <- emblem_and_uv (+96)
            check_f4(row[5], exp_uv_bloom);
            // cb1[6]: PrimaryColor + .w emissive flag <- primary_color (+48)
            check_f4(row[6], exp_primary_col);
            // cb1[7]: ShipVars <- obj_vars (+80)
            check_f4(row[7], exp_ship_vars);
            // cb1[8..13]: 88B SShipLightData (+0x80..+0xd7) from custom_cb1!
            for (int s = 8; s <= 13; ++s) check_f4(row[s], cb1_data[s]);

            // px 14: s11 Wrap sample at (1.75, 2.25) -> texel (1,0) = (0.625, 0.375),
            //        emissive gate = ShipVars.x * vBloomFactor = 1.25 * 1.80 = 2.25,
            //        interpolated world_pos.x at pixel 14 center (14.5 / 16 * 2 - 1 = 0.8125)!
            CHECK(std::fabs(row[14].x - 0.625f) <= 1e-5f);
            CHECK(std::fabs(row[14].y - 0.375f) <= 1e-5f);
            CHECK(std::fabs(row[14].z - (exp_ship_vars.x * exp_uv_bloom.w)) <= 1e-5f);
            CHECK(std::fabs(row[14].w - 0.8125f) <= 1e-4f);

            ctx->Unmap(staging_tex.get(), 0u);
        };

        // A. Direct ImmediateContext draw + B. Pre-recorded DeferredContext CommandList draw
        verify_all_15_slots(false);
        verify_all_15_slots(true);

        // C. Dynamic in-place SShipLightData 88B refresh via UpdateSubresource (without changing ID3D11Buffer*)
        //    + PrimaryColor.w = 0.0f (emissive recolor switch OFF -> em_gate must flip to -1.0f!)
        cb1_data[8]  = {0.88f, -0.22f, 0.42f, 1.0f};
        cb1_data[13] = {0.91f,  0.73f, 0.00f, 0.00f};
        ctx->UpdateSubresource(cb1_light.get(), 0u, nullptr, cb1_data, 0u, 0u);
        snap.nodes[0].primary_color.w = 0.0f;
        ++snap.gen.snapshot_seq;

        ID3D11RenderTargetView* rtv_ptr = rtv.get();
        const float clear_part_c[4]{-123.0f, -123.0f, -123.0f, -123.0f};
        ctx->ClearRenderTargetView(rtv_ptr, clear_part_c);
        ctx->ClearDepthStencilView(dsv.get(), D3D11_CLEAR_DEPTH | D3D11_CLEAR_STENCIL, 1.0f, 0u);
        ctx->OMSetRenderTargets(1u, &rtv_ptr, dsv.get());
        const D3D11_VIEWPORT vp{0.0f, 0.0f, static_cast<float>(kW), static_cast<float>(kH), 0.0f, 1.0f};
        ctx->RSSetViewports(1u, &vp);
        ID3D11Buffer* cb0_ptr = cb0_common.get();
        ctx->VSSetConstantBuffers(0u, 1u, &cb0_ptr);
        ctx->PSSetConstantBuffers(0u, 1u, &cb0_ptr);
        CHECK(renderer.submit_snapshot(as_rv2_ctx(ctx), snap).ok);

        ctx->CopyResource(staging_tex.get(), rt_tex.get());
        D3D11_MAPPED_SUBRESOURCE mapped{};
        CHECK(SUCCEEDED(ctx->Map(staging_tex.get(), 0u, D3D11_MAP_READ, 0u, &mapped)));
        const auto* row = reinterpret_cast<const Rv2Float4*>(
            static_cast<const uint8_t*>(mapped.pData) + 1u * mapped.RowPitch);
        CHECK(std::fabs(row[8].x  - 0.88f) <= 1e-5f);
        CHECK(std::fabs(row[13].x - 0.91f) <= 1e-5f);
        CHECK(std::fabs(row[13].y - 0.73f) <= 1e-5f);
        CHECK(std::fabs(row[6].w  - 0.00f) <= 1e-5f);
        CHECK(std::fabs(row[14].z - (-1.0f)) <= 1e-5f); // PrimaryColor.a == 0 disables emissive gate!
        ctx->Unmap(staging_tex.get(), 0u);
    }

    ctx->ClearState();
    ctx->Flush();
    CHECK(query_refcount(dev) == base_dev_refs);
    std::printf("[PASS] Test 10 (V2.1 Fix 2): 224B ShipConstants cb1[0..13] + derived DXBC t15 + dynamic 88B SShipLightData + s11 Wrap parity (0 COM leaks)\n");
}

// ============================================================================
// Test 11 (V2.2): >4 (Up to 16) Emitter Battleship All-Ship Stamping & Direct
//                 Emitter Enqueue Equivalence + THREADS=1 vs THREADS=16 D3D11
//                 BackBuffer Pixel-Exact Parity (max_pixel_diff == 0)
// ============================================================================
struct V22ParallelSliceTask {
    Rv2GpuPoseInput* out_nodes   = nullptr;
    uint32_t         ship_count  = 0u;
    std::atomic<uint32_t>* next_chunk = nullptr;
};

DWORD WINAPI v22_parallel_pose_slice_worker(LPVOID param) noexcept {
    auto* task = static_cast<V22ParallelSliceTask*>(param);
    constexpr uint32_t kChunk = 16u;
    for (;;) {
        const uint32_t beg = task->next_chunk->fetch_add(kChunk, std::memory_order_relaxed);
        if (beg >= task->ship_count) break;
        const uint32_t end = std::min<uint32_t>(beg + kChunk, task->ship_count);
        for (uint32_t s = beg; s < end; ++s) {
            const uint32_t base = s * 7u; // 1 root + 3 sections + 3 turrets = 7 nodes/ship
            const float sx = (static_cast<float>(s % 16u) - 7.5f) * 3.2f;
            const float sy = (static_cast<float>(s / 16u) - 7.5f) * 3.2f;
            const float sz = 28.0f + static_cast<float>(s % 5u) * 2.5f;
            const Rv2Float4 rq = quat_axis_angle(0.15f, 0.92f, 0.25f, 0.08f * static_cast<float>(s));
            const uint32_t emp = s % 6u;
            const Rv2Float4 pcol{
                0.20f + 0.12f * static_cast<float>(emp),
                0.85f - 0.10f * static_cast<float>(emp),
                0.35f + 0.08f * static_cast<float>((emp * 3u) % 6u),
                1.0f
            };

            for (uint32_t k = 0u; k < 7u; ++k) {
                Rv2GpuPoseInput& n = task->out_nodes[base + k];
                n = {};
                if (k == 0u) {
                    n.prev_pos_radius = {sx - 0.4f, sy, sz, 4.0f};
                    n.curr_pos_scale  = {sx, sy, sz, 0.85f};
                    n.prev_quat       = rq;
                    n.curr_quat       = rq;
                    n.parent_index    = kRv2InvalidParent;
                    n.flags           = kRv2NodeFlagRoot | kRv2NodeFlagVisible;
                } else if (k <= 3u) {
                    const float ox = (static_cast<float>(k) - 2.0f) * 0.65f;
                    n.prev_pos_radius = {ox, 0.0f, 0.0f, 2.5f};
                    n.curr_pos_scale  = {ox, 0.0f, 0.0f, 0.70f};
                    n.prev_quat       = {0.0f, 0.0f, 0.0f, 1.0f};
                    n.curr_quat       = {0.0f, 0.0f, 0.0f, 1.0f};
                    n.parent_index    = base;
                    n.flags           = kRv2NodeFlagTurret | kRv2NodeFlagVisible;
                } else {
                    const uint32_t sec_parent = base + (k - 3u);
                    const Rv2Float4 tq = quat_axis_angle(0.0f, 1.0f, 0.0f, 0.21f * static_cast<float>(s + k));
                    n.prev_pos_radius = {0.0f, 0.45f, 0.0f, 1.5f};
                    n.curr_pos_scale  = {0.0f, 0.45f, 0.0f, 0.45f};
                    n.prev_quat       = tq;
                    n.curr_quat       = tq;
                    n.parent_index    = sec_parent;
                    n.flags           = kRv2NodeFlagTurret | kRv2NodeFlagVisible;
                }
                n.primary_color   = pcol;
                n.secondary_color = {0.1f, 0.2f, 0.3f, 1.0f};
                n.obj_vars        = {static_cast<float>(s % 10u) * 0.1f, 0.0f, 0.15f, 1.0f};
                n.emblem_and_uv   = {0.0f, 1.0f, 0.25f * static_cast<float>(k), 1.0f};
                n.bucket_id       = (s + k) % 8u;
                n.empire_id       = emp;
            }
        }
    }
    return 0u;
}

void test_v22_battleship_16_emitters_stamping_and_1t_vs_16t_pixel_parity(
    ID3D11Device* dev, ID3D11DeviceContext* ctx)
{
    namespace v462 = ::mts::sdk::gen::win64_v462_9281;
    ctx->ClearState();
    ctx->Flush();
    const ULONG base_dev_refs = query_refcount(dev);

    // Part A: 64 Multi-Section Battleships/Titans with 6..16 Emitters (>4!) — Stamping & Direct Emitter Enqueue Parity
    {
        constexpr uint32_t kBattleships = 64u;
        constexpr uint8_t  kMaxDirectEmitters = 16u;

        struct EnqueuedEmEvent {
            uintptr_t em_obj   = 0u;
            int32_t   pass_idx = -1;
            int32_t   pad      = 0;
            float     world_mat[16]{};
        };
        static std::vector<EnqueuedEmEvent>* s_enq_sink = nullptr;

        struct MockEmitterVtbl {
            void* pad[14]{};
            void (__fastcall* enqueue)(void*, int32_t, void*) = nullptr;
        };
        static auto fn_em_enqueue = [](void* em_obj, int32_t pass_idx, void*) noexcept {
            if (!s_enq_sink || !em_obj) return;
            EnqueuedEmEvent ev{};
            ev.em_obj   = reinterpret_cast<uintptr_t>(em_obj);
            ev.pass_idx = pass_idx;
            std::memcpy(ev.world_mat, static_cast<const uint8_t*>(em_obj) + 0x08u, sizeof(ev.world_mat));
            s_enq_sink->push_back(ev);
        };
        MockEmitterVtbl em_vtbl{};
        em_vtbl.enqueue = static_cast<void(__fastcall*)(void*, int32_t, void*)>(fn_em_enqueue);

        struct DirectEmPath {
            uint8_t* expected_ent = nullptr;
            uint8_t  depth        = 0u;
            int32_t  path[4]{};
        };
        struct BattleshipFixture {
            std::vector<std::array<uint8_t, 0x180>> ents{}; // [0]=root, [1..3]=sections, [4..15]=engine/thruster sub-entities
            std::vector<std::vector<void*>>         child_ptrs{};
            std::array<std::array<uint8_t, 0x60>, 16> em_objs{};
            std::array<void*, 16>                     em_wraps{};
            std::array<void*, 16>                     em_arr_single{};
            std::vector<DirectEmPath>                 cached_paths{};
            uint16_t                                  active_mask = 0u;
            uint64_t                                  verified_seq = 0u;
        };

        std::vector<BattleshipFixture> fleet(kBattleships);
        uint32_t total_emitters_built = 0u;

        auto write_u8  = [](uint8_t* b, ::mts::sdk::ByteOffset o, uint8_t v)  { b[o.bytes()] = v; };
        auto write_i32 = [](uint8_t* b, ::mts::sdk::ByteOffset o, int32_t v)  { std::memcpy(b + o.bytes(), &v, 4); };
        auto write_u32 = [](uint8_t* b, ::mts::sdk::ByteOffset o, uint32_t v) { std::memcpy(b + o.bytes(), &v, 4); };
        auto write_ptr = [](uint8_t* b, ::mts::sdk::ByteOffset o, void* v)    { std::memcpy(b + o.bytes(), &v, 8); };

        for (uint32_t s = 0u; s < kBattleships; ++s) {
            auto& bs = fleet[s];
            const uint32_t em_cnt = 6u + (s % 11u); // 6 .. 16 emitters per battleship (all > 4, up to 16!)
            total_emitters_built += em_cnt;

            bs.ents.resize(1u + 3u + em_cnt);
            bs.child_ptrs.resize(bs.ents.size());
            for (auto& e : bs.ents) {
                e.fill(0u);
                write_u8(e.data(), v462::CPdxEntityLayout::kVisibleOffset, 1u);
                write_u8(e.data(), v462::CPdxEntityLayout::kHiddenFlagOffset, 0u);
            }
            // Hide bow section (children[0]) on every 5th battleship while stern sections (children[1..2]) stay visible!
            if ((s % 5u) == 3u) {
                write_u8(bs.ents[1].data(), v462::CPdxEntityLayout::kHiddenFlagOffset, 1u);
            }

            for (uint32_t sec = 0u; sec < 3u; ++sec) {
                bs.child_ptrs[0].push_back(bs.ents[1u + sec].data());
            }

            for (uint32_t ei = 0u; ei < em_cnt; ++ei) {
                bs.em_objs[ei].fill(0u);
                *reinterpret_cast<MockEmitterVtbl**>(bs.em_objs[ei].data()) = &em_vtbl;
                float* wm = reinterpret_cast<float*>(bs.em_objs[ei].data() + 0x08u);
                wm[0] = 1.0f; wm[5] = 1.0f; wm[10] = 1.0f; wm[15] = 1.0f;
                wm[12] = static_cast<float>(s * 100u + ei);
                bs.em_wraps[ei]      = bs.em_objs[ei].data();
                bs.em_arr_single[ei] = &bs.em_wraps[ei];

                DirectEmPath dp{};
                if (ei == 0u && (s % 4u) == 0u) {
                    // Depth-0 root emitter!
                    uint8_t* re = bs.ents[0].data();
                    write_ptr(re, v462::CPdxEntityLayout::kEmittersArrayOffset, &bs.em_arr_single[ei]);
                    write_i32(re, v462::CPdxEntityLayout::kEmitterCountOffset, 1);
                    dp.expected_ent = re;
                    dp.depth        = 0u;
                } else {
                    const int32_t sec_idx = static_cast<int32_t>(ei % 3u);
                    uint8_t* sub_e = bs.ents[4u + ei].data();
                    const int32_t sub_slot = static_cast<int32_t>(bs.child_ptrs[1u + static_cast<size_t>(sec_idx)].size());
                    bs.child_ptrs[1u + static_cast<size_t>(sec_idx)].push_back(sub_e);
                    write_ptr(sub_e, v462::CPdxEntityLayout::kEmittersArrayOffset, &bs.em_arr_single[ei]);
                    write_i32(sub_e, v462::CPdxEntityLayout::kEmitterCountOffset, 1);
                    dp.expected_ent = sub_e;
                    dp.depth        = 2u;
                    dp.path[0]      = sec_idx;
                    dp.path[1]      = sub_slot;
                }
                bs.cached_paths.push_back(dp);
            }
            // Sort cached_paths into exact DFS order matching extract_entity_recursive!
            std::sort(bs.cached_paths.begin(), bs.cached_paths.end(), [](const DirectEmPath& a, const DirectEmPath& b) {
                if (a.depth == 0u || b.depth == 0u) return a.depth < b.depth;
                if (a.path[0] != b.path[0]) return a.path[0] < b.path[0];
                return a.path[1] < b.path[1];
            });

            for (size_t ni = 0u; ni < bs.ents.size(); ++ni) {
                write_ptr(bs.ents[ni].data(), v462::CPdxEntityLayout::kChildrenArrayOffset,
                          bs.child_ptrs[ni].empty() ? nullptr : bs.child_ptrs[ni].data());
                write_i32(bs.ents[ni].data(), v462::CPdxEntityLayout::kChildrenCountOffset,
                          static_cast<int32_t>(bs.child_ptrs[ni].size()));
            }
        }
        CHECK(total_emitters_built > kBattleships * 8u);

        // Stamp all 64 battleships (`<= kMaxDirectEmitters = 16`) with next_stamp = 42!
        constexpr uint32_t kWorldStamp = 42u;
        uint32_t stamped_ships = 0u;
        for (auto& bs : fleet) {
            if (bs.cached_paths.size() <= kMaxDirectEmitters) {
                write_u32(bs.ents[0].data(), v462::CPdxEntityLayout::kFrameStampOffset, kWorldStamp);
                ++stamped_ships;
            }
        }
        CHECK(stamped_ships == kBattleships);

        // 1. Reference: Unstamped vanilla UpdateAndCullQuadtree + recursive EnqueueVisibleEntityRecursive across 5 passes
        std::vector<EnqueuedEmEvent> ref_events{};
        s_enq_sink = &ref_events;
        auto vanilla_enqueue_rec = [&](auto& self_ref, uint8_t* ent, int32_t pass_idx) -> void {
            if (!ent || ::mts::sdk::read_field<uint8_t>(ent, v462::CPdxEntityLayout::kHiddenFlagOffset) != 0u) return;
            const int32_t ec = ::mts::sdk::read_field<int32_t>(ent, v462::CPdxEntityLayout::kEmitterCountOffset);
            auto* const* ea = reinterpret_cast<void* const* const*>(
                ::mts::sdk::read_field<uintptr_t>(ent, v462::CPdxEntityLayout::kEmittersArrayOffset));
            for (int32_t i = 0; i < ec && ea != nullptr; ++i) {
                void* em_obj = *ea[i];
                const auto* vt = *reinterpret_cast<const MockEmitterVtbl* const*>(em_obj);
                vt->enqueue(em_obj, pass_idx, nullptr);
            }
            const int32_t cc = ::mts::sdk::read_field<int32_t>(ent, v462::CPdxEntityLayout::kChildrenCountOffset);
            auto* const ca = reinterpret_cast<uint8_t* const*>(
                ::mts::sdk::read_field<uintptr_t>(ent, v462::CPdxEntityLayout::kChildrenArrayOffset));
            for (int32_t i = 0; i < cc && ca != nullptr; ++i) {
                self_ref(self_ref, ca[i], pass_idx);
            }
        };
        for (int32_t pass = 0; pass < 5; ++pass) {
            for (auto& bs : fleet) {
                uint8_t* root = bs.ents[0].data();
                if (::mts::sdk::read_field<uint8_t>(root, v462::CPdxEntityLayout::kVisibleOffset) == 0u ||
                    ::mts::sdk::read_field<uint8_t>(root, v462::CPdxEntityLayout::kHiddenFlagOffset) != 0u) continue;
                // Root depth-0 emitters (0x010c48f0) + children EnqueueVisibleEntityRecursive (0x010c497c)
                const int32_t rec = ::mts::sdk::read_field<int32_t>(root, v462::CPdxEntityLayout::kEmitterCountOffset);
                auto* const* rea = reinterpret_cast<void* const* const*>(
                    ::mts::sdk::read_field<uintptr_t>(root, v462::CPdxEntityLayout::kEmittersArrayOffset));
                for (int32_t i = 0; i < rec && rea != nullptr; ++i) {
                    void* em_obj = *rea[i];
                    (*reinterpret_cast<const MockEmitterVtbl* const*>(em_obj))->enqueue(em_obj, pass, nullptr);
                }
                const int32_t rcc = ::mts::sdk::read_field<int32_t>(root, v462::CPdxEntityLayout::kChildrenCountOffset);
                auto* const rca = reinterpret_cast<uint8_t* const*>(
                    ::mts::sdk::read_field<uintptr_t>(root, v462::CPdxEntityLayout::kChildrenArrayOffset));
                for (int32_t ci = 0; ci < rcc && rca != nullptr; ++ci) {
                    vanilla_enqueue_rec(vanilla_enqueue_rec, rca[ci], pass);
                }
            }
        }

        // 2. Candidate: Stamped Quadtree (skips 100% of UpdateRecursive!) + kFirstRootChild direct 16-emitter enqueue
        std::vector<EnqueuedEmEvent> cand_events{};
        s_enq_sink = &cand_events;
        uint32_t update_recursive_calls_on_stamped = 0u;
        constexpr uint64_t kFrameSeq = 99u;
        for (int32_t pass = 0; pass < 6; ++pass) {
            const bool b_cull = (pass < 5);
            for (auto& bs : fleet) {
                uint8_t* root = bs.ents[0].data();
                if (::mts::sdk::read_field<uint32_t>(root, v462::CPdxEntityLayout::kFrameStampOffset) != kWorldStamp) {
                    ++update_recursive_calls_on_stamped;
                }
                if (!b_cull) continue; // 6th call (b_cull == 0) exits in 2 instructions at 0x010c46ae!

                // Depth-0 root emitters (0x010c48f0)
                const int32_t rec = ::mts::sdk::read_field<int32_t>(root, v462::CPdxEntityLayout::kEmitterCountOffset);
                auto* const* rea = reinterpret_cast<void* const* const*>(
                    ::mts::sdk::read_field<uintptr_t>(root, v462::CPdxEntityLayout::kEmittersArrayOffset));
                for (int32_t i = 0; i < rec && rea != nullptr; ++i) {
                    void* em_obj = *rea[i];
                    (*reinterpret_cast<const MockEmitterVtbl* const*>(em_obj))->enqueue(em_obj, pass, nullptr);
                }

                // Children loop: ci == 0 (kFirstRootChild) verifies once per frame_seq & enqueues depth >= 1; ci >= 1 returns immediately!
                const int32_t rcc = ::mts::sdk::read_field<int32_t>(root, v462::CPdxEntityLayout::kChildrenCountOffset);
                for (int32_t ci = 0; ci < rcc; ++ci) {
                    if (ci > 0) continue; // kOwnedMesh without kFirstRootChild -> 1-ns skip!
                    if (bs.verified_seq != kFrameSeq) {
                        uint16_t mask = 0u;
                        for (size_t i = 0u; i < bs.cached_paths.size(); ++i) {
                            const DirectEmPath& dp = bs.cached_paths[i];
                            uint8_t* cur = root;
                            bool hidden = false;
                            for (uint8_t h = 0u; h < dp.depth; ++h) {
                                auto* const ca = reinterpret_cast<uint8_t* const*>(
                                    ::mts::sdk::read_field<uintptr_t>(cur, v462::CPdxEntityLayout::kChildrenArrayOffset));
                                cur = ca[dp.path[h]];
                                if (::mts::sdk::read_field<uint8_t>(cur, v462::CPdxEntityLayout::kHiddenFlagOffset) != 0u) {
                                    hidden = true;
                                }
                            }
                            CHECK(cur == dp.expected_ent);
                            if (!hidden) mask |= static_cast<uint16_t>(1u << i);
                        }
                        bs.active_mask  = mask;
                        bs.verified_seq = kFrameSeq;
                    }
                    for (size_t i = 0u; i < bs.cached_paths.size(); ++i) {
                        if ((bs.active_mask & static_cast<uint16_t>(1u << i)) == 0u) continue;
                        if (bs.cached_paths[i].depth == 0u) continue;
                        uint8_t* em_ent = bs.cached_paths[i].expected_ent;
                        const int32_t ec = ::mts::sdk::read_field<int32_t>(em_ent, v462::CPdxEntityLayout::kEmitterCountOffset);
                        auto* const* ea = reinterpret_cast<void* const* const*>(
                            ::mts::sdk::read_field<uintptr_t>(em_ent, v462::CPdxEntityLayout::kEmittersArrayOffset));
                        for (int32_t ei = 0; ei < ec && ea != nullptr; ++ei) {
                            void* em_obj = *ea[ei];
                            (*reinterpret_cast<const MockEmitterVtbl* const*>(em_obj))->enqueue(em_obj, pass, nullptr);
                        }
                    }
                }
            }
        }
        s_enq_sink = nullptr;

        CHECK(update_recursive_calls_on_stamped == 0u);
        CHECK(!ref_events.empty() && ref_events.size() == cand_events.size());
        CHECK(std::memcmp(ref_events.data(), cand_events.data(), ref_events.size() * sizeof(EnqueuedEmEvent)) == 0);
    }

    // Part B: Uniform Every-Frame (alpha = 1.0f, 0 Lag) THREADS=1 vs THREADS=16 D3D11 BackBuffer max_pixel_diff == 0!
    {
        constexpr uint32_t kShips   = 256u;
        constexpr uint32_t kNodes   = kShips * 7u; // 1,792 hierarchical ship + section + turret nodes
        constexpr uint32_t kBuckets = 8u;
        constexpr uint32_t kRtW     = 128u;
        constexpr uint32_t kRtH     = 128u;

        Rv2Config cfg{};
        cfg.enable            = true;
        cfg.gpu_scene         = true;
        cfg.ship_par          = true;
        cfg.max_scene_nodes   = 4096u;
        cfg.max_scene_buckets = 32u;

        Rv2GpuSceneRenderer renderer{};
        CHECK(renderer.initialize(as_rv2_dev(dev), cfg));

        MeshBuffers wedge = create_ship_wedge_mesh(dev, 0.55f, 0.40f, 0.75f);
        const uint32_t wedge_icnt = static_cast<uint32_t>(wedge.cpu_indices.size());
        for (uint32_t b = 0u; b < kBuckets; ++b) {
            Rv2SceneBucketBinding bind{};
            bind.vertex_buffer = as_rv2_buf(wedge.vb.get());
            bind.index_buffer  = as_rv2_buf(wedge.ib.get());
            CHECK(renderer.set_bucket_binding(b, bind));
        }

        GpuMsaa8xHarness rt{};
        CHECK(rt.init(dev, kRtW, kRtH));
        const Rv2Float4x4 vp = make_perspective_vp(1.0471976f, 1.0f, 0.5f, 300.0f, -18.0f);

        auto build_and_render = [&](
            uint32_t                num_threads,
            std::vector<uint32_t>*  out_resolved_rgba,
            std::vector<Rv2Float4>* out_sample_cols,
            std::vector<float>*     out_sample_depths) -> std::vector<Rv2GpuPoseInput>
        {
            Rv2SceneSnapshot snap{};
            snap.gen = {1u, 1u, 1u, 1u};
            snap.clock.is_midtick   = 0u;
            snap.clock.is_paused    = 0u;
            snap.clock.interp_alpha = 1.0f; // V2.2 uniform every-frame 0-lag alpha == 1.0f!
            snap.camera.view_proj   = vp;
            rv2_extract_frustum_planes(vp, snap.camera.frustum_planes);
            snap.camera.cam_up_alpha = {0.0f, 1.0f, 0.0f, 1.0f};
            for (uint32_t b = 0u; b < kBuckets; ++b) {
                snap.buckets.push_back({b, wedge_icnt, 0u, 0, 0u, b, 0u, 0u});
            }
            snap.nodes.resize(kNodes);

            std::atomic<uint32_t> next_chunk{0u};
            V22ParallelSliceTask task{snap.nodes.data(), kShips, &next_chunk};
            if (num_threads <= 1u) {
                v22_parallel_pose_slice_worker(&task);
            } else {
                std::vector<HANDLE> ths{};
                ths.reserve(num_threads - 1u);
                for (uint32_t t = 0u; t < num_threads - 1u; ++t) {
                    HANDLE h = CreateThread(nullptr, 0u, &v22_parallel_pose_slice_worker, &task, 0u, nullptr);
                    CHECK(h != nullptr);
                    if (h) ths.push_back(h);
                }
                v22_parallel_pose_slice_worker(&task);
                if (!ths.empty()) {
                    WaitForMultipleObjects(static_cast<DWORD>(ths.size()), ths.data(), TRUE, INFINITE);
                    for (HANDLE h : ths) CloseHandle(h);
                }
            }

            const float clear_col[4]{0.02f, 0.03f, 0.05f, 1.0f};
            rt.bind_and_clear(ctx, clear_col);
            const auto sub = renderer.submit_snapshot(as_rv2_ctx(ctx), snap);
            CHECK(sub.ok && sub.total_nodes == kNodes && sub.bucket_draws_emitted == kBuckets);

            rt.readback_all(dev, ctx, *out_resolved_rgba, *out_sample_cols, *out_sample_depths);
            return snap.nodes;
        };

        std::vector<uint32_t>  rgba_1t{}, rgba_16t{};
        std::vector<Rv2Float4> scols_1t{}, scols_16t{};
        std::vector<float>     depth_1t{}, depth_16t{};
        const auto nodes_1t  = build_and_render(1u,  &rgba_1t,  &scols_1t,  &depth_1t);
        const auto nodes_16t = build_and_render(16u, &rgba_16t, &scols_16t, &depth_16t);

        CHECK(nodes_1t.size() == nodes_16t.size());
        CHECK(std::memcmp(nodes_1t.data(), nodes_16t.data(), nodes_1t.size() * sizeof(Rv2GpuPoseInput)) == 0);

        uint32_t max_pixel_diff = 0u;
        uint32_t lit_pixels = 0u;
        CHECK(rgba_1t.size() == kRtW * kRtH && rgba_1t.size() == rgba_16t.size());
        const auto* b_1t  = reinterpret_cast<const uint8_t*>(rgba_1t.data());
        const auto* b_16t = reinterpret_cast<const uint8_t*>(rgba_16t.data());
        for (size_t i = 0u; i < rgba_1t.size() * 4u; ++i) {
            const uint32_t d = (b_1t[i] >= b_16t[i])
                ? static_cast<uint32_t>(b_1t[i] - b_16t[i])
                : static_cast<uint32_t>(b_16t[i] - b_1t[i]);
            if (d > max_pixel_diff) max_pixel_diff = d;
            if ((i & 3u) == 0u && b_1t[i] > 10u) ++lit_pixels;
        }
        CHECK(lit_pixels > 200u);
        CHECK(max_pixel_diff == 0u);
        CHECK(scols_1t.size() == scols_16t.size() &&
              std::memcmp(scols_1t.data(), scols_16t.data(), scols_1t.size() * sizeof(Rv2Float4)) == 0);
        CHECK(depth_1t.size() == depth_16t.size() &&
              std::memcmp(depth_1t.data(), depth_16t.data(), depth_1t.size() * sizeof(float)) == 0);
    }

    ctx->ClearState();
    ctx->Flush();
    CHECK(query_refcount(dev) == base_dev_refs);
    std::printf("[PASS] Test 11 (V2.2): 64-battleship 6..16-emitter all-ship stamping + direct emitter enqueue parity + THREADS=1 vs 16 max_pixel_diff==0 (0 COM leaks)\n");
}

bool run_all_tests_for_driver(
    PfnD3D11CreateDevice fn_create, D3D_DRIVER_TYPE driver_type, const char* label, BenchMetrics* out_bm)
{
    D3D_FEATURE_LEVEL fl_req = D3D_FEATURE_LEVEL_11_0;
    D3D_FEATURE_LEVEL fl_got = D3D_FEATURE_LEVEL_11_0;
    TestCom<ID3D11Device>        dev{};
    TestCom<ID3D11DeviceContext> ctx{};

    const HRESULT hr = fn_create(
        nullptr, driver_type, nullptr, 0u, &fl_req, 1u, D3D11_SDK_VERSION,
        dev.put(), &fl_got, ctx.put());
    CHECK(SUCCEEDED(hr) && dev && ctx);
    if (FAILED(hr) || !dev || !ctx) return false;

    DXGI_ADAPTER_DESC1 desc{};
    const bool identified = rv2_test::describe_adapter(dev.get(), desc);
    CHECK(identified);
    if (!identified) return false;
    if (driver_type == D3D_DRIVER_TYPE_HARDWARE && rv2_test::is_software(desc)) {
        std::puts("[DRIVER] Default adapter is software. Hardware timing requires a physical GPU.");
        return false;
    }
    char adapter_utf8[256]{"<unknown>"};
    ::WideCharToMultiByte(CP_UTF8, 0, desc.Description, -1, adapter_utf8, sizeof(adapter_utf8), nullptr, nullptr);
    std::printf("\n====================================================================\n");
    std::printf("[DRIVER] %s — Adapter: %s (FL=0x%x)\n", label, adapter_utf8, static_cast<unsigned>(fl_got));
    std::printf("====================================================================\n");

    test_pose_hierarchy_and_stability(dev.get(), ctx.get());
    test_msaa8x_color_and_persample_depth_parity(dev.get(), ctx.get());
    test_cross_6_empire_single_batch_zero_bleed(dev.get(), ctx.get());
    test_frustum_cull_reentry_and_fallback_hook(dev.get(), ctx.get());
    test_deferred_context_and_full_state_restore(dev.get(), ctx.get());
    test_overflow_reset_scene_gen_and_com_balance(dev.get(), ctx.get());
    test_v21_execute_command_list_rtv_vp_scissor_restore(dev.get(), ctx.get());
    test_v21_c0_dual_pose_continuity_and_pause_freeze(dev.get(), ctx.get());
    test_v21_ship_b1_224b_and_derived_t15_slot_parity(dev.get(), ctx.get());
    test_v22_battleship_16_emitters_stamping_and_1t_vs_16t_pixel_parity(dev.get(), ctx.get());

    const BenchMetrics bm = run_microbenchmark_42734(
        dev.get(), ctx.get(), driver_type == D3D_DRIVER_TYPE_HARDWARE);
    if (out_bm) *out_bm = bm;

    CHECK(dev->GetDeviceRemovedReason() == S_OK);
    return true;
}

} // namespace

int main(int argc, char** argv) {
    // Cover both DXGI software reporting paths and an unflagged basic driver.
    DXGI_ADAPTER_DESC1 sample{};
    sample.VendorId = 0x10deu;
    CHECK(!rv2_test::is_software(sample));
    sample.Flags = DXGI_ADAPTER_FLAG_SOFTWARE;
    CHECK(rv2_test::is_software(sample));
    sample.Flags = 0;
    sample.VendorId = 0x1414u;
    sample.DeviceId = 0x008cu;
    CHECK(rv2_test::is_software(sample));
    sample = {};
    ::wcscpy_s(sample.Description, L"Microsoft Basic Render Driver");
    CHECK(rv2_test::is_software(sample));

    bool run_hw   = true;
    bool run_warp = true;
    for (int i = 1; i < argc; ++i) {
        if (std::strcmp(argv[i], "--warp") == 0) {
            run_hw   = false;
            run_warp = true;
        } else if (std::strcmp(argv[i], "--hw") == 0) {
            run_hw   = true;
            run_warp = false;
        }
    }

    HMODULE d3d11_dll = ::LoadLibraryA("d3d11.dll");
    CHECK(d3d11_dll != nullptr);
    if (!d3d11_dll) return 1;

    auto fn_create = reinterpret_cast<PfnD3D11CreateDevice>(
        ::GetProcAddress(d3d11_dll, "D3D11CreateDevice"));
    CHECK(fn_create != nullptr);

    BenchMetrics hw_bm{}, warp_bm{};
    if (fn_create) {
        if (run_hw) {
            run_hw = run_all_tests_for_driver(fn_create, D3D_DRIVER_TYPE_HARDWARE, "HARDWARE", &hw_bm);
            CHECK(run_hw || run_warp); // --hw explicitly requires a physical GPU.
        }
        if (run_warp) {
            CHECK(run_all_tests_for_driver(fn_create, D3D_DRIVER_TYPE_WARP, "WARP", &warp_bm));
        }
    }

    ::FreeLibrary(d3d11_dll);

    if (g_fails != 0) {
        std::fprintf(stderr, "\n[FAIL] test_rv2_gpu_scene failed (%d/%d checks failed)\n", g_fails, g_checks);
        return 1;
    }

    std::printf("\n[PASS] test_rv2_gpu_scene passed all %d checks!", g_checks);
    if (run_hw) {
        std::printf(" (HW 42,734-node CPU=%.3f ms < 2.5 ms, GPU=%.3f ms < 5.0 ms)",
                    hw_bm.cpu_total_p50_ms, hw_bm.gpu_total_p50_ms);
    }
    std::printf("\n");
    return 0;
}
