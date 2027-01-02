// ============================================================================
// Unit & Real-GPU Pixel-Exact Equivalence Test: `test_mesh_instance` (D3b)
// Zero static linkage to d3d11.lib / d3dcompiler.lib; loaded dynamically
// at runtime ONLY inside this standalone test executable.
// ============================================================================

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif

#include <windows.h>
#include <d3d11_1.h>
#include <d3dcompiler.h>

#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

#include "opt_mesh_instance.h"
#include "opt_mesh_pipeline.h"
#include "mts_sdk/units.h"
#include "win64_v462_9281/layouts.g.h"

namespace {

using namespace mts::mesh_inst;
using namespace mts::mesh_pipe;
using namespace mts::sdk::gen::win64_v462_9281;

// Compile-time vtable index & struct layout verification
static_assert(mts::mesh_pipe::d3d_const::kVtCtxDrawIndexedInstanced == 20u);
static_assert(kVtDevCreateVertexShader == 12u);
static_assert(offsetof(mts::mesh_inst::detail_com::ComDeviceInstVtbl, CreateVertexShader) == 12u * sizeof(void*));
static_assert(offsetof(mts::mesh_inst::detail_com::ComDeviceInstVtbl, CheckFeatureSupport) == 33u * sizeof(void*));
static_assert(offsetof(mts::mesh_inst::detail_com::ComDeviceInstVtbl, GetDeviceRemovedReason) == 39u * sizeof(void*));
static_assert(offsetof(mts::mesh_pipe::detail_com::ComMeshContextVtbl, DrawIndexedInstanced) == 20u * sizeof(void*));
static_assert(offsetof(mts::mesh_pipe::detail_com::ComMeshContextVtbl, IASetPrimitiveTopology) == 24u * sizeof(void*));

int g_checks = 0;
int g_fails  = 0;

void check_cond(bool cond, const char* expr, int line) {
    ++g_checks;
    if (!cond) {
        std::fprintf(stderr, "[FAIL] line %d: %s\n", line, expr);
        ++g_fails;
    }
}
#define CHECK(expr) check_cond((expr), #expr, __LINE__)

template <typename T>
inline void write_f(void* base, mts::sdk::ByteOffset off, T val) noexcept {
    static_assert(std::is_trivially_copyable_v<T>);
    std::memcpy(static_cast<uint8_t*>(base) + off.bytes(), &val, sizeof(T));
}

// ============================================================================
// Dynamic D3D11 + D3DCompiler Loaders (test-only!)
// ============================================================================
using PfnD3DCompile = HRESULT (WINAPI*)(
    LPCVOID, SIZE_T, LPCSTR, const D3D_SHADER_MACRO*, ID3DInclude*,
    LPCSTR, LPCSTR, UINT, UINT, ID3DBlob**, ID3DBlob**);
using PfnD3D11CreateDevice = HRESULT (WINAPI*)(
    IDXGIAdapter*, D3D_DRIVER_TYPE, HMODULE, UINT,
    const D3D_FEATURE_LEVEL*, UINT, UINT,
    ID3D11Device**, D3D_FEATURE_LEVEL*, ID3D11DeviceContext**);

bool compile_hlsl(
    PfnD3DCompile          fn_compile,
    const char*            src,
    const char*            target,
    std::vector<uint8_t>*  out_dxbc,
    std::string*           out_err = nullptr)
{
    ID3DBlob* code = nullptr;
    ID3DBlob* err  = nullptr;
    const HRESULT hr = fn_compile(
        src, std::strlen(src), nullptr, nullptr, nullptr,
        "main", target, D3DCOMPILE_OPTIMIZATION_LEVEL3, 0, &code, &err);
    if (FAILED(hr) || code == nullptr) {
        if (err && out_err) {
            out_err->assign(static_cast<const char*>(err->GetBufferPointer()), err->GetBufferSize());
        }
        if (err) err->Release();
        if (code) code->Release();
        return false;
    }
    const auto* ptr = static_cast<const uint8_t*>(code->GetBufferPointer());
    out_dxbc->assign(ptr, ptr + code->GetBufferSize());
    code->Release();
    if (err) err->Release();
    return true;
}

// ============================================================================
// Row-Major 4x4 Translation+Scale+Color Matrix Helper
// ============================================================================
struct Mat4 {
    float m[4][4]{};
};

Mat4 make_transform(float tx, float ty, float tz, float sx, float sy, float sz) {
    // HLSL default column-major float4x4 layout: rows in memory are columns of the matrix.
    // So translation (tx, ty, tz) sits in memory slot r.m[3][0..2] (cb1[3].xyz).
    Mat4 r{};
    r.m[0][0] = sx; r.m[1][1] = sy; r.m[2][2] = sz; r.m[3][3] = 1.0f;
    r.m[3][0] = tx; r.m[3][1] = ty; r.m[3][2] = tz;
    return r;
}

Mat4 make_rot_z_trans(float angle_rad, float tx, float ty, float tz, float s) {
    Mat4 r{};
    const float c = std::cos(angle_rad);
    const float sn = std::sin(angle_rad);
    r.m[0][0] =  c * s; r.m[0][1] = sn * s;
    r.m[1][0] = -sn * s; r.m[1][1] = c * s;
    r.m[2][2] = s;
    r.m[3][0] = tx; r.m[3][1] = ty; r.m[3][2] = tz; r.m[3][3] = 1.0f;
    return r;
}

// ============================================================================
// Pure-COM Proxy Context Wrapper to Test Layer 5 Context Swap & Call Counting
// ============================================================================
struct ProxyStats {
    uint64_t map_calls             = 0u;
    uint64_t unmap_calls           = 0u;
    uint64_t draw_indexed_calls    = 0u;
    uint64_t draw_instanced_calls  = 0u;
    uint64_t vs_set_cb1_calls      = 0u;
    uint64_t vs_set_shader_calls   = 0u;
    uint32_t min_instance_count    = 0xFFFFFFFFu;
    uint32_t max_instance_count    = 0u;
    uint64_t total_instances       = 0u;
    bool     fault_vs_get_cb1      = false;
    uint32_t fault_cb_slot         = 13u;
};

struct ProxyContext1 {
    void* const*          vtbl = nullptr;
    int32_t               refs = 1;
    ID3D11DeviceContext1* real = nullptr;
    ProxyStats*           st   = nullptr;
};

static mts::mesh_pipe::detail_com::ComMeshContextVtbl g_proxy_vtbl{};

HRESULT STDMETHODCALLTYPE px_qi(void* p, const GUID& iid, void** out) {
    auto* px = static_cast<ProxyContext1*>(p);
    if (std::memcmp(&iid, &mts::mesh_cb::kIID_ID3D11DeviceContext1, sizeof(GUID)) == 0) {
        ++px->refs;
        *out = px;
        return S_OK;
    }
    return px->real->QueryInterface(iid, out);
}
ULONG STDMETHODCALLTYPE px_addref(void* p) {
    return static_cast<ULONG>(++static_cast<ProxyContext1*>(p)->refs);
}
ULONG STDMETHODCALLTYPE px_release(void* p) {
    return static_cast<ULONG>(--static_cast<ProxyContext1*>(p)->refs);
}
void STDMETHODCALLTYPE px_get_dev(void* p, void** out) {
    ID3D11Device* d = nullptr;
    static_cast<ProxyContext1*>(p)->real->GetDevice(&d);
    *out = d;
}
void STDMETHODCALLTYPE px_vs_cb(void* p, uint32_t slot, uint32_t cnt, void* const* bufs) {
    static_cast<ProxyContext1*>(p)->real->VSSetConstantBuffers(
        slot, cnt, reinterpret_cast<ID3D11Buffer* const*>(bufs));
}
void STDMETHODCALLTYPE px_ps_cb(void* p, uint32_t slot, uint32_t cnt, void* const* bufs) {
    static_cast<ProxyContext1*>(p)->real->PSSetConstantBuffers(
        slot, cnt, reinterpret_cast<ID3D11Buffer* const*>(bufs));
}
void STDMETHODCALLTYPE px_ps_srv(void* p, uint32_t slot, uint32_t cnt, void* const* srvs) {
    static_cast<ProxyContext1*>(p)->real->PSSetShaderResources(
        slot, cnt, reinterpret_cast<ID3D11ShaderResourceView* const*>(srvs));
}
void STDMETHODCALLTYPE px_ps_sh(void* p, void* sh, void* const* ci, uint32_t nc) {
    static_cast<ProxyContext1*>(p)->real->PSSetShader(
        static_cast<ID3D11PixelShader*>(sh), reinterpret_cast<ID3D11ClassInstance* const*>(ci), nc);
}
void STDMETHODCALLTYPE px_ps_smp(void* p, uint32_t slot, uint32_t cnt, void* const* smps) {
    static_cast<ProxyContext1*>(p)->real->PSSetSamplers(
        slot, cnt, reinterpret_cast<ID3D11SamplerState* const*>(smps));
}
void STDMETHODCALLTYPE px_vs_sh(void* p, void* sh, void* const* ci, uint32_t nc) {
    auto* px = static_cast<ProxyContext1*>(p);
    ++px->st->vs_set_shader_calls;
    px->real->VSSetShader(
        static_cast<ID3D11VertexShader*>(sh), reinterpret_cast<ID3D11ClassInstance* const*>(ci), nc);
}
void STDMETHODCALLTYPE px_draw_idx(void* p, uint32_t icnt, uint32_t start, int32_t base) {
    auto* px = static_cast<ProxyContext1*>(p);
    ++px->st->draw_indexed_calls;
    px->real->DrawIndexed(icnt, start, base);
}
void STDMETHODCALLTYPE px_draw_idx_inst(void* p, uint32_t icnt, uint32_t inst_cnt, uint32_t start_i, int32_t base_v, uint32_t start_inst) {
    auto* px = static_cast<ProxyContext1*>(p);
    ++px->st->draw_instanced_calls;
    px->st->total_instances += inst_cnt;
    if (inst_cnt < px->st->min_instance_count) px->st->min_instance_count = inst_cnt;
    if (inst_cnt > px->st->max_instance_count) px->st->max_instance_count = inst_cnt;
    px->real->DrawIndexedInstanced(icnt, inst_cnt, start_i, base_v, start_inst);
}
HRESULT STDMETHODCALLTYPE px_map(void* p, void* res, uint32_t sub, uint32_t mt, uint32_t fl, mts::mesh_cb::ComMappedSubresource* out) {
    auto* px = static_cast<ProxyContext1*>(p);
    ++px->st->map_calls;
    D3D11_MAPPED_SUBRESOURCE ms{};
    const HRESULT hr = px->real->Map(
        static_cast<ID3D11Resource*>(res), sub, static_cast<D3D11_MAP>(mt), fl, &ms);
    out->pData      = ms.pData;
    out->RowPitch   = ms.RowPitch;
    out->DepthPitch = ms.DepthPitch;
    return hr;
}
void STDMETHODCALLTYPE px_unmap(void* p, void* res, uint32_t sub) {
    auto* px = static_cast<ProxyContext1*>(p);
    ++px->st->unmap_calls;
    px->real->Unmap(static_cast<ID3D11Resource*>(res), sub);
}
void STDMETHODCALLTYPE px_il(void* p, void* il) {
    static_cast<ProxyContext1*>(p)->real->IASetInputLayout(static_cast<ID3D11InputLayout*>(il));
}
void STDMETHODCALLTYPE px_vb(void* p, uint32_t slot, uint32_t cnt, void* const* bufs, const uint32_t* st, const uint32_t* off) {
    static_cast<ProxyContext1*>(p)->real->IASetVertexBuffers(
        slot, cnt, reinterpret_cast<ID3D11Buffer* const*>(bufs), st, off);
}
void STDMETHODCALLTYPE px_ib(void* p, void* ib, uint32_t fmt, uint32_t off) {
    static_cast<ProxyContext1*>(p)->real->IASetIndexBuffer(
        static_cast<ID3D11Buffer*>(ib), static_cast<DXGI_FORMAT>(fmt), off);
}
void STDMETHODCALLTYPE px_topo(void* p, uint32_t topo) {
    static_cast<ProxyContext1*>(p)->real->IASetPrimitiveTopology(static_cast<D3D11_PRIMITIVE_TOPOLOGY>(topo));
}
void STDMETHODCALLTYPE px_vs_srv(void* p, uint32_t slot, uint32_t cnt, void* const* srvs) {
    static_cast<ProxyContext1*>(p)->real->VSSetShaderResources(
        slot, cnt, reinterpret_cast<ID3D11ShaderResourceView* const*>(srvs));
}
void STDMETHODCALLTYPE px_vs_smp(void* p, uint32_t slot, uint32_t cnt, void* const* smps) {
    static_cast<ProxyContext1*>(p)->real->VSSetSamplers(
        slot, cnt, reinterpret_cast<ID3D11SamplerState* const*>(smps));
}
void STDMETHODCALLTYPE px_bs(void* p, void* bs, const float* bf, uint32_t sm) {
    static_cast<ProxyContext1*>(p)->real->OMSetBlendState(static_cast<ID3D11BlendState*>(bs), bf, sm);
}
void STDMETHODCALLTYPE px_ds(void* p, void* ds, uint32_t sr) {
    static_cast<ProxyContext1*>(p)->real->OMSetDepthStencilState(static_cast<ID3D11DepthStencilState*>(ds), sr);
}
void STDMETHODCALLTYPE px_rs(void* p, void* rs) {
    static_cast<ProxyContext1*>(p)->real->RSSetState(static_cast<ID3D11RasterizerState*>(rs));
}
void STDMETHODCALLTYPE px_copy1(
    void* p, void* dst, uint32_t ds, uint32_t dx, uint32_t dy, uint32_t dz,
    void* src, uint32_t ss, const mts::mesh_cb::ComBox* box, uint32_t cf)
{
    D3D11_BOX b{};
    if (box) {
        b.left = box->left; b.top = box->top; b.front = box->front;
        b.right = box->right; b.bottom = box->bottom; b.back = box->back;
    }
    static_cast<ProxyContext1*>(p)->real->CopySubresourceRegion1(
        static_cast<ID3D11Resource*>(dst), ds, dx, dy, dz,
        static_cast<ID3D11Resource*>(src), ss, box ? &b : nullptr, cf);
}
uint32_t STDMETHODCALLTYPE px_get_type(void* p) {
    return static_cast<uint32_t>(static_cast<ProxyContext1*>(p)->real->GetType());
}
void STDMETHODCALLTYPE px_vs_cb1(void* p, uint32_t slot, uint32_t cnt, void* const* bufs, const uint32_t* fc, const uint32_t* nc) {
    auto* px = static_cast<ProxyContext1*>(p);
    ++px->st->vs_set_cb1_calls;
    px->real->VSSetConstantBuffers1(
        slot, cnt, reinterpret_cast<ID3D11Buffer* const*>(bufs), fc, nc);
}
void STDMETHODCALLTYPE px_ps_cb1(void* p, uint32_t slot, uint32_t cnt, void* const* bufs, const uint32_t* fc, const uint32_t* nc) {
    static_cast<ProxyContext1*>(p)->real->PSSetConstantBuffers1(
        slot, cnt, reinterpret_cast<ID3D11Buffer* const*>(bufs), fc, nc);
}
void STDMETHODCALLTYPE px_vs_get_cb1(void* p, uint32_t slot, uint32_t cnt, void** bufs, uint32_t* fc, uint32_t* nc) {
    auto* px = static_cast<ProxyContext1*>(p);
    px->real->VSGetConstantBuffers1(
        slot, cnt, reinterpret_cast<ID3D11Buffer**>(bufs), fc, nc);
    if (px->st->fault_vs_get_cb1 && slot == px->st->fault_cb_slot && fc) {
        fc[0] += 16u;
    }
}
void STDMETHODCALLTYPE px_ps_get_cb1(void* p, uint32_t slot, uint32_t cnt, void** bufs, uint32_t* fc, uint32_t* nc) {
    static_cast<ProxyContext1*>(p)->real->PSGetConstantBuffers1(
        slot, cnt, reinterpret_cast<ID3D11Buffer**>(bufs), fc, nc);
}

void init_proxy_vtbl() {
    g_proxy_vtbl.QueryInterface         = px_qi;
    g_proxy_vtbl.AddRef                 = px_addref;
    g_proxy_vtbl.Release                = px_release;
    g_proxy_vtbl.GetDevice              = px_get_dev;
    g_proxy_vtbl.VSSetConstantBuffers   = px_vs_cb;
    g_proxy_vtbl.PSSetShaderResources   = px_ps_srv;
    g_proxy_vtbl.PSSetShader            = px_ps_sh;
    g_proxy_vtbl.PSSetSamplers          = px_ps_smp;
    g_proxy_vtbl.VSSetShader            = px_vs_sh;
    g_proxy_vtbl.DrawIndexed            = px_draw_idx;
    g_proxy_vtbl.Map                    = px_map;
    g_proxy_vtbl.Unmap                  = px_unmap;
    g_proxy_vtbl.PSSetConstantBuffers   = px_ps_cb;
    g_proxy_vtbl.IASetInputLayout       = px_il;
    g_proxy_vtbl.IASetVertexBuffers     = px_vb;
    g_proxy_vtbl.IASetIndexBuffer       = px_ib;
    g_proxy_vtbl.DrawIndexedInstanced   = px_draw_idx_inst;
    g_proxy_vtbl.IASetPrimitiveTopology = px_topo;
    g_proxy_vtbl.VSSetShaderResources   = px_vs_srv;
    g_proxy_vtbl.VSSetSamplers          = px_vs_smp;
    g_proxy_vtbl.OMSetBlendState        = px_bs;
    g_proxy_vtbl.OMSetDepthStencilState = px_ds;
    g_proxy_vtbl.RSSetState             = px_rs;
    g_proxy_vtbl.CopySubresourceRegion1 = px_copy1;
    g_proxy_vtbl.GetType                = px_get_type;
    g_proxy_vtbl.VSSetConstantBuffers1  = px_vs_cb1;
    g_proxy_vtbl.PSSetConstantBuffers1  = px_ps_cb1;
    g_proxy_vtbl.VSGetConstantBuffers1  = px_vs_get_cb1;
    g_proxy_vtbl.PSGetConstantBuffers1  = px_ps_get_cb1;
}

// ============================================================================
// Synthetic Engine Structs for Full MeshPipelineCore + MeshInstanceCore Tests
// ============================================================================
struct MockGfxCtx {
    uint8_t bytes[SGfxContextLayout::kKnownExactSize]{};
};
struct MockShaderProg {
    uint8_t bytes[SGfxShaderProgramLayout::kKnownExactSize]{};
};
struct MockStateWrap {
    uint8_t bytes[16]{};
};
struct MockEffect {
    uint8_t bytes[CPdxMeshEffectLayout::kKnownExactSize]{};
};
struct MockBufWrap {
    uint8_t bytes[SGfxBufferCommonLayout::kMinReadableSize]{};
};
struct MockSubmesh {
    uint8_t bytes[CPdxMeshSubmeshLayout::kKnownExactSize]{};
};
struct MockGroupSlice {
    uint8_t bytes[CPdxMeshGroupSliceLayout::kKnownExactSize]{};
};
struct MockMatEntry {
    uint8_t bytes[CPdxMeshMatEntryLayout::kKnownExactSize]{};
};
struct MockMeshModel {
    uint8_t bytes[CPdxMeshModelLayout::kMinReadableSize]{};
};
struct MockMeshObject {
    uint8_t bytes[CPdxMeshObjectLayout::kMinReadableSize]{};
};
struct MockQueueItem {
    uint8_t bytes[SGfxMeshQueueItemLayout::kKnownExactSize]{};
};
struct MockRenderer {
    uint8_t bytes[SGfxMeshRendererLayout::kMinReadableSize]{};
};
struct MockEffectMgr {
    uint8_t bytes[SGfxEffectManagerLayout::kEffectTableStartOffset.bytes() + 8u * CPdxMeshEffectLayout::kKnownExactSize]{};
};

struct MockTexObj {
    uint8_t bytes[SGfxTextureObjectLayout::kMinReadableSize]{};
};
struct MockSamplerWrap {
    uint8_t bytes[SGfxSamplerStateLayout::kMinReadableSize]{};
};
struct MockTexMgr {
    uint8_t bytes[SGfxTextureManagerLayout::kMinReadableSize]{};
};
struct MockTexEntry {
    uint8_t bytes[SGfxTextureEntryLayout::kKnownExactSize]{};
};

// Track barrier fallback DrawIndexed calls from engine callback
static uint32_t g_barrier_orig_draws = 0u;
static void __fastcall cb_noop_update_cb(void*, void*, const void*, int32_t) {}
static void __fastcall cb_noop_set_cb(void*, void*, uint32_t, uint32_t, int32_t, int32_t) {}
static void __fastcall cb_count_draw_indexed(void*, int32_t, int32_t, int32_t) { ++g_barrier_orig_draws; }
static void __fastcall cb_noop_state(void*, void*) {}
static void __fastcall cb_noop_srv(void*, uint32_t, void* const*, uint32_t, uint32_t, void* const*) {}
static void __fastcall cb_noop_vb(void*, uint32_t, void* const*, uint32_t, const uint32_t*, const uint32_t*) {}
static void __fastcall cb_noop_ib(void*, void*) {}
static void __fastcall cb_noop_topo(void*, int32_t) {}

} // namespace

int main() {
    init_proxy_vtbl();

    // 1. Default-off & v3.14 safety check
    {
        SetEnvironmentVariableW(L"MTS_OPT_MESH_INSTANCE", nullptr);
        mts::MtContext ctx{};
        const mts::OptModuleResult res = init_opt_mesh_instance(ctx);
        CHECK(!res.enabled);
        CHECK(!res.installed);
        CHECK(res.hooks_ok == 0u);
        CHECK(!is_opt_mesh_instance_runtime_enabled());
    }

    // Load d3dcompiler_47.dll & d3d11.dll dynamically (test only!)
    HMODULE mod_d3dc = LoadLibraryW(L"d3dcompiler_47.dll");
    HMODULE mod_d3d11 = LoadLibraryW(L"d3d11.dll");
    CHECK(mod_d3dc != nullptr);
    CHECK(mod_d3d11 != nullptr);
    if (!mod_d3dc || !mod_d3d11) {
        std::fprintf(stderr, "Missing d3dcompiler_47.dll or d3d11.dll\n");
        return 1;
    }

    auto fn_compile = reinterpret_cast<PfnD3DCompile>(GetProcAddress(mod_d3dc, "D3DCompile"));
    auto fn_create  = reinterpret_cast<PfnD3D11CreateDevice>(GetProcAddress(mod_d3d11, "D3D11CreateDevice"));
    CHECK(fn_compile != nullptr && fn_create != nullptr);

    // 2. Compile realistic Stellaris-like VS (SM5.0 & SM4.0) + Safe PS + ExtraDimensional PS (reads cb1 WorldMatrix!)
    static const char* kShipVsHlsl = R"(
cbuffer Common : register(b0) {
    float4x4 ViewProjectionMatrix;
};
cbuffer ShipConstants : register(b1) {
    float4x4 WorldMatrix;
    float4 Erosion;
    float2 vUVAnimationDir;
    float  vUVAnimationTime;
    float  vBloomFactor;
    float4 PrimaryColor;
    float4 ShipVars;
};
struct VS_IN {
    float3 vPosition : POSITION;
    float3 vNormal   : TEXCOORD0;
    float4 vTangent  : TEXCOORD1;
    float2 vUV0      : TEXCOORD2;
};
struct VS_OUT {
    float4 vPosition : SV_POSITION;
    float3 vNormal   : TEXCOORD0;
    float3 vTangent  : TEXCOORD1;
    float2 vUV0      : TEXCOORD2;
    float4 vSphere   : TEXCOORD3;
};
VS_OUT main(VS_IN v) {
    VS_OUT o;
    float4 lp = float4(v.vPosition, 1.0f);
    o.vSphere = lp;
    o.vNormal = normalize(mul((float3x3)WorldMatrix, v.vNormal));
    o.vTangent = normalize(mul((float3x3)WorldMatrix, v.vTangent.xyz));
    float4 wp = mul(WorldMatrix, lp);
    o.vPosition = mul(ViewProjectionMatrix, wp);
    o.vUV0 = v.vUV0 + vUVAnimationDir * vUVAnimationTime;
    return o;
}
)";

    static const char* kSafePsHlsl = R"(
cbuffer ShipConstants : register(b1) {
    float4x4 WorldMatrix;
    float4 Erosion;
    float2 vUVAnimationDir;
    float  vUVAnimationTime;
    float  vBloomFactor;
    float4 PrimaryColor;
    float4 ShipVars;
};
struct VS_OUT {
    float4 vPosition : SV_POSITION;
    float3 vNormal   : TEXCOORD0;
    float3 vTangent  : TEXCOORD1;
    float2 vUV0      : TEXCOORD2;
    float4 vSphere   : TEXCOORD3;
};
float4 main(VS_OUT i) : SV_Target {
    float lit = 0.5f + 0.5f * saturate(i.vNormal.z);
    return float4(PrimaryColor.rgb * lit, vBloomFactor);
}
)";

    static const char* kExtraDimPsHlsl = R"(
cbuffer ShipConstants : register(b1) {
    float4x4 WorldMatrix;
    float4 Erosion;
    float2 vUVAnimationDir;
    float  vUVAnimationTime;
    float  vBloomFactor;
    float4 PrimaryColor;
    float4 ShipVars;
};
struct VS_OUT {
    float4 vPosition : SV_POSITION;
    float3 vNormal   : TEXCOORD0;
    float3 vTangent  : TEXCOORD1;
    float2 vUV0      : TEXCOORD2;
    float4 vSphere   : TEXCOORD3;
};
float4 main(VS_OUT i) : SV_Target {
    float4 shipLoc = mul(WorldMatrix, float4(0.0f, 0.0f, 0.0f, 1.0f));
    return float4(shipLoc.xyz * 0.1f + PrimaryColor.rgb, 1.0f);
}
)";

    static const char* kAlreadyInstVsHlsl = R"(
cbuffer ShipConstants : register(b1) { float4x4 WorldMatrix; };
struct VS_IN { float3 p : POSITION; uint iid : SV_InstanceID; };
float4 main(VS_IN v) : SV_POSITION { return mul(WorldMatrix, float4(v.p, 1.0f)) + (float)v.iid; }
)";

    static const char* kNoCb1VsHlsl = R"(
cbuffer Common : register(b0) { float4x4 VP; };
struct VS_IN { float3 p : POSITION; };
float4 main(VS_IN v) : SV_POSITION { return mul(VP, float4(v.p, 1.0f)); }
)";

    static const char* kFullCbVsHlsl = R"(
cbuffer C0:register(b0){float4 v0;}; cbuffer C1:register(b1){float4x4 W;};
cbuffer C4:register(b4){float4 v4;}; cbuffer C5:register(b5){float4 v5;};
cbuffer C6:register(b6){float4 v6;}; cbuffer C7:register(b7){float4 v7;};
cbuffer C8:register(b8){float4 v8;}; cbuffer C9:register(b9){float4 v9;};
cbuffer C10:register(b10){float4 v10;}; cbuffer C11:register(b11){float4 v11;};
cbuffer C12:register(b12){float4 v12;}; cbuffer C13:register(b13){float4 v13;};
struct VS_IN { float3 p : POSITION; };
float4 main(VS_IN v) : SV_POSITION {
    return mul(W, float4(v.p, 1)) + v0 + v4 + v5 + v6 + v7 + v8 + v9 + v10 + v11 + v12 + v13;
}
)";

    static const char* kDynCb1VsHlsl = R"(
cbuffer ShipConstants : register(b1) { float4 Rows[14]; };
struct VS_IN { float3 p : POSITION; uint idx : TEXCOORD0; };
float4 main(VS_IN v) : SV_POSITION { return Rows[v.idx & 3u] + float4(v.p, 1.0f); }
)";

    static const char* kShipDynPsHlsl = R"(
cbuffer ShipConstants : register(b1) {
    float4x4 WorldMatrix;
    float4 Erosion;
    float2 vUVAnimationDir;
    float  vUVAnimationTime;
    float  vBloomFactor;
    float4 PrimaryColor;
    float4 ShipVars;
    float4 CamLightDir[3];
};
struct VS_OUT {
    float4 vPosition : SV_POSITION;
    float3 vNormal   : TEXCOORD0;
    float3 vTangent  : TEXCOORD1;
    float2 vUV0      : TEXCOORD2;
    float4 vSphere   : TEXCOORD3;
};
float4 main(VS_OUT i) : SV_Target {
    // Matches PixelPdxMeshShip CalculateShipCameraLights dynamic cb1[r0.x + 8] loop!
    float3 acc = float3(0.0f, 0.0f, 0.0f);
    [loop] for (int idx = 0; idx < 3; ++idx) {
        float3 ld = normalize(CamLightDir[idx].xyz);
        acc += saturate(dot(normalize(i.vNormal), ld)) * 0.25f;
    }
    return float4(PrimaryColor.rgb * (0.3f + acc), vBloomFactor);
}
)";

    static const char* kDynCb1PsHlsl = R"(
cbuffer ShipConstants : register(b1) { float4 Rows[14]; };
struct VS_OUT { float4 p : SV_POSITION; float2 uv : TEXCOORD0; };
float4 main(VS_OUT i) : SV_Target { return Rows[(uint)i.uv.x & 7u]; }
)";

    static const char* kNegModVsHlsl = R"(
cbuffer Common : register(b0) { float4x4 VP; };
cbuffer ShipConstants : register(b1) {
    float4x4 WorldMatrix;
    float4 Erosion;
    float2 vUVAnimationDir;
    float  vUVAnimationTime;
    float  vBloomFactor;
    float4 PrimaryColor;
    float4 ShipVars;
};
struct VS_IN { float3 p : POSITION; float3 n : TEXCOORD0; float4 t : TEXCOORD1; float2 uv : TEXCOORD2; };
struct VS_OUT { float4 p : SV_POSITION; float3 n : TEXCOORD0; float3 t : TEXCOORD1; float2 uv : TEXCOORD2; float4 sp : TEXCOORD3; };
VS_OUT main(VS_IN v) {
    VS_OUT o;
    float4 lp = float4(v.p, 1.0f);
    o.sp = lp;
    o.n = normalize(-mul((float3x3)WorldMatrix, v.n));
    o.t = normalize(mul((float3x3)WorldMatrix, -v.t.xyz));
    o.p = mul(VP, mul(WorldMatrix, lp));
    o.uv = v.uv;
    return o;
}
)";

    static const char* kWpoVsHlsl = R"(
Texture2D<float4> WPOTex : register(t0);
SamplerState      WPOSmp : register(s0);
cbuffer Common : register(b0) {
    float4x4 ViewProjectionMatrix;
};
cbuffer ShipConstants : register(b1) {
    float4x4 WorldMatrix;
    float4 Erosion;
    float2 vUVAnimationDir;
    float  vUVAnimationTime;
    float  vBloomFactor;
    float4 PrimaryColor;
    float4 ShipVars;
};
struct VS_IN {
    float3 vPosition : POSITION;
    float3 vNormal   : TEXCOORD0;
    float4 vTangent  : TEXCOORD1;
    float2 vUV0      : TEXCOORD2;
};
struct VS_OUT {
    float4 vPosition : SV_POSITION;
    float3 vNormal   : TEXCOORD0;
    float3 vTangent  : TEXCOORD1;
    float2 vUV0      : TEXCOORD2;
    float4 vSphere   : TEXCOORD3;
};
VS_OUT main(VS_IN v) {
    VS_OUT o;
    float disp = WPOTex.SampleLevel(WPOSmp, v.vUV0 + vUVAnimationDir * vUVAnimationTime, 0.0f).r * 0.03f;
    float4 lp = float4(v.vPosition + v.vNormal * disp, 1.0f);
    o.vSphere = lp;
    o.vNormal = normalize(mul((float3x3)WorldMatrix, v.vNormal));
    o.vTangent = normalize(mul((float3x3)WorldMatrix, v.vTangent.xyz));
    o.vPosition = mul(ViewProjectionMatrix, mul(WorldMatrix, lp));
    o.vUV0 = v.vUV0;
    return o;
}
)";

    std::vector<uint8_t> vs5_dxbc, vs4_dxbc, vs_wpo_dxbc, ps_safe_dxbc, ps_ed_dxbc, ps_ship_dyn_dxbc;
    std::vector<uint8_t> vs_already_dxbc, vs_nocb1_dxbc, vs_fullcb_dxbc, vs_dyncb1_dxbc, ps_dyncb1_dxbc, vs_negmod_dxbc;
    std::string err;
    CHECK(compile_hlsl(fn_compile, kShipVsHlsl, "vs_5_0", &vs5_dxbc, &err));
    if (!err.empty()) std::fprintf(stderr, "compile err: %s\n", err.c_str());
    CHECK(compile_hlsl(fn_compile, kShipVsHlsl, "vs_4_0", &vs4_dxbc, &err));
    CHECK(compile_hlsl(fn_compile, kWpoVsHlsl,  "vs_5_0", &vs_wpo_dxbc, &err));
    CHECK(compile_hlsl(fn_compile, kSafePsHlsl, "ps_5_0", &ps_safe_dxbc, &err));
    CHECK(compile_hlsl(fn_compile, kExtraDimPsHlsl, "ps_5_0", &ps_ed_dxbc, &err));
    CHECK(compile_hlsl(fn_compile, kShipDynPsHlsl, "ps_5_0", &ps_ship_dyn_dxbc, &err));
    CHECK(compile_hlsl(fn_compile, kAlreadyInstVsHlsl, "vs_5_0", &vs_already_dxbc, &err));
    CHECK(compile_hlsl(fn_compile, kNoCb1VsHlsl, "vs_5_0", &vs_nocb1_dxbc, &err));
    CHECK(compile_hlsl(fn_compile, kFullCbVsHlsl, "vs_5_0", &vs_fullcb_dxbc, &err));
    CHECK(compile_hlsl(fn_compile, kDynCb1VsHlsl, "vs_5_0", &vs_dyncb1_dxbc, &err));
    CHECK(compile_hlsl(fn_compile, kDynCb1PsHlsl, "ps_5_0", &ps_dyncb1_dxbc, &err));
    CHECK(compile_hlsl(fn_compile, kNegModVsHlsl, "vs_5_0", &vs_negmod_dxbc, &err));

    // 3. DXBC MD5-variant checksum exact parity against d3dcompiler_47.dll
    {
        uint8_t d1[16]{}, d2[16]{}, d3[16]{};
        CHECK(compute_dxbc_digest(vs5_dxbc.data(), vs5_dxbc.size(), d1));
        CHECK(std::memcmp(d1, vs5_dxbc.data() + 4, 16) == 0);
        CHECK(compute_dxbc_digest(vs4_dxbc.data(), vs4_dxbc.size(), d2));
        CHECK(std::memcmp(d2, vs4_dxbc.data() + 4, 16) == 0);
        CHECK(compute_dxbc_digest(ps_safe_dxbc.data(), ps_safe_dxbc.size(), d3));
        CHECK(std::memcmp(d3, ps_safe_dxbc.data() + 4, 16) == 0);
    }

    // 4. PS Safety Auditor & VS Rewriter negative + positive cases
    {
        const PsAuditResult a_safe = audit_ps_dxbc_for_m1(ps_safe_dxbc.data(), ps_safe_dxbc.size());
        CHECK(a_safe.safe_for_m1 && a_safe.status == DxbcStatus::Ok);
        CHECK(a_safe.cb1_world_reads == 0u && a_safe.cb1_non_world_reads > 0u);

        const PsAuditResult a_ed = audit_ps_dxbc_for_m1(ps_ed_dxbc.data(), ps_ed_dxbc.size());
        CHECK(!a_ed.safe_for_m1 && a_ed.needs_ps_rewrite && a_ed.status == DxbcStatus::PsReadsCb1World);

        const PsAuditResult a_ship_dyn = audit_ps_dxbc_for_m1(ps_ship_dyn_dxbc.data(), ps_ship_dyn_dxbc.size());
        CHECK(!a_ship_dyn.safe_for_m1 && a_ship_dyn.needs_ps_rewrite && a_ship_dyn.status == DxbcStatus::PsDynamicCb1Index);

        const PsAuditResult a_dyn = audit_ps_dxbc_for_m1(ps_dyncb1_dxbc.data(), ps_dyncb1_dxbc.size());
        CHECK(!a_dyn.safe_for_m1 && a_dyn.needs_ps_rewrite && a_dyn.status == DxbcStatus::PsDynamicCb1Index);

        // Verify linked VS+PS rewrite API succeeds on BOTH ExtraDimensional PS AND dynamic CamLightDir[i] PS!
        {
            VsRewriteResult lvs{}; PsRewriteResult lps{}; DxbcStatus fst = DxbcStatus::Ok;
            CHECK(rewrite_vs_ps_pair_for_m1(vs5_dxbc.data(), vs5_dxbc.size(), ps_ed_dxbc.data(), ps_ed_dxbc.size(), &lvs, &lps, &fst));
            CHECK(lvs.ok && lps.ok && fst == DxbcStatus::Ok && lvs.inst_cb_slot == lps.inst_cb_slot && lvs.link_o_reg == lps.link_v_reg);
            const bool ok_dyn = rewrite_vs_ps_pair_for_m1(vs5_dxbc.data(), vs5_dxbc.size(), ps_ship_dyn_dxbc.data(), ps_ship_dyn_dxbc.size(), &lvs, &lps, &fst);
            if (!ok_dyn) std::fprintf(stderr, "ps_ship_dyn rewrite FAIL: %s (vs=%s ps=%s)\n", dxbc_status_name(fst), dxbc_status_name(lvs.status), dxbc_status_name(lps.status));
            CHECK(ok_dyn);
            CHECK(lvs.ok && lps.ok && fst == DxbcStatus::Ok && lps.cb1_dyn_rewrites >= 1u);
        }

        const uint8_t garbage[40] = { 1,2,3,4 };
        CHECK(!audit_ps_dxbc_for_m1(garbage, sizeof(garbage)).safe_for_m1);

        const VsRewriteResult r_vs5 = rewrite_vs_dxbc_for_m1(vs5_dxbc.data(), vs5_dxbc.size());
        CHECK(r_vs5.ok && r_vs5.status == DxbcStatus::Ok);
        CHECK(r_vs5.inst_cb_slot == 13u);
        CHECK(r_vs5.cb1_world_rewrites >= 3u);
        CHECK(r_vs5.new_temps == r_vs5.old_temps + 5u);

        const VsRewriteResult r_vs4 = rewrite_vs_dxbc_for_m1(vs4_dxbc.data(), vs4_dxbc.size());
        CHECK(r_vs4.ok && r_vs4.status == DxbcStatus::Ok);
        CHECK(r_vs4.inst_cb_slot == 13u);

        const VsRewriteResult r_wpo = rewrite_vs_dxbc_for_m1(vs_wpo_dxbc.data(), vs_wpo_dxbc.size());
        CHECK(r_wpo.ok && r_wpo.status == DxbcStatus::Ok);
        CHECK(r_wpo.inst_cb_slot == 13u);
        CHECK(r_wpo.cb1_world_rewrites >= 3u);

        const VsRewriteResult r_neg = rewrite_vs_dxbc_for_m1(vs_negmod_dxbc.data(), vs_negmod_dxbc.size());
        CHECK(r_neg.ok && r_neg.status == DxbcStatus::Ok);

        CHECK(rewrite_vs_dxbc_for_m1(vs_already_dxbc.data(), vs_already_dxbc.size()).status == DxbcStatus::VsAlreadyInstanced);
        CHECK(rewrite_vs_dxbc_for_m1(vs_nocb1_dxbc.data(), vs_nocb1_dxbc.size()).status == DxbcStatus::VsNoCb1);
        CHECK(rewrite_vs_dxbc_for_m1(vs_fullcb_dxbc.data(), vs_fullcb_dxbc.size()).status == DxbcStatus::VsNoFreeCbSlot);
        const DxbcStatus dyn_st = rewrite_vs_dxbc_for_m1(vs_dyncb1_dxbc.data(), vs_dyncb1_dxbc.size()).status;
        CHECK(dyn_st == DxbcStatus::VsCb1DynamicDeclared || dyn_st == DxbcStatus::VsDynamicCb1Index);
        CHECK(rewrite_vs_dxbc_for_m1(garbage, sizeof(garbage)).status == DxbcStatus::InvalidHeader);
    }

    // 5. Create real D3D11.1 Device (Hardware GPU first, WARP fallback)
    ID3D11Device* dev = nullptr;
    ID3D11DeviceContext* raw_ctx = nullptr;
    D3D_FEATURE_LEVEL fl = D3D_FEATURE_LEVEL_11_0;
    const D3D_FEATURE_LEVEL fls[] = { D3D_FEATURE_LEVEL_11_1, D3D_FEATURE_LEVEL_11_0 };
    HRESULT hr = fn_create(nullptr, D3D_DRIVER_TYPE_HARDWARE, nullptr, 0, fls, 2, D3D11_SDK_VERSION, &dev, &fl, &raw_ctx);
    if (FAILED(hr)) {
        hr = fn_create(nullptr, D3D_DRIVER_TYPE_WARP, nullptr, 0, fls, 2, D3D11_SDK_VERSION, &dev, &fl, &raw_ctx);
    }
    CHECK(SUCCEEDED(hr) && dev && raw_ctx);
    ID3D11DeviceContext1* ctx1 = nullptr;
    CHECK(SUCCEEDED(raw_ctx->QueryInterface(mts::mesh_cb::kIID_ID3D11DeviceContext1, reinterpret_cast<void**>(&ctx1))) && ctx1);

    // Create original VS, PS, InputLayout, VB, IB, RT, Depth, Blend/DS/RS states
    ID3D11VertexShader* orig_vs = nullptr;
    ID3D11VertexShader* orig_vs4 = nullptr;
    ID3D11VertexShader* orig_vs_neg = nullptr;
    ID3D11PixelShader*  safe_ps     = nullptr;
    ID3D11PixelShader*  ed_ps       = nullptr;
    ID3D11PixelShader*  ship_dyn_ps = nullptr;
    CHECK(SUCCEEDED(dev->CreateVertexShader(vs5_dxbc.data(), vs5_dxbc.size(), nullptr, &orig_vs)));
    CHECK(SUCCEEDED(dev->CreateVertexShader(vs4_dxbc.data(), vs4_dxbc.size(), nullptr, &orig_vs4)));
    CHECK(SUCCEEDED(dev->CreateVertexShader(vs_negmod_dxbc.data(), vs_negmod_dxbc.size(), nullptr, &orig_vs_neg)));
    CHECK(SUCCEEDED(dev->CreatePixelShader(ps_safe_dxbc.data(), ps_safe_dxbc.size(), nullptr, &safe_ps)));
    CHECK(SUCCEEDED(dev->CreatePixelShader(ps_ed_dxbc.data(), ps_ed_dxbc.size(), nullptr, &ed_ps)));
    CHECK(SUCCEEDED(dev->CreatePixelShader(ps_ship_dyn_dxbc.data(), ps_ship_dyn_dxbc.size(), nullptr, &ship_dyn_ps)));

        // Verify derived SM5.0, SM4.0, and neg-mod VS actually compile & link in real D3D11 runtime!
    {
        const VsRewriteResult r5 = rewrite_vs_dxbc_for_m1(vs5_dxbc.data(), vs5_dxbc.size());
        const VsRewriteResult r4 = rewrite_vs_dxbc_for_m1(vs4_dxbc.data(), vs4_dxbc.size());
        const VsRewriteResult rn = rewrite_vs_dxbc_for_m1(vs_negmod_dxbc.data(), vs_negmod_dxbc.size());
        ID3D11VertexShader* dvs5 = nullptr, *dvs4 = nullptr, *dvsn = nullptr;
        CHECK(SUCCEEDED(dev->CreateVertexShader(r5.derived_dxbc.data(), r5.derived_dxbc.size(), nullptr, &dvs5)));
        CHECK(SUCCEEDED(dev->CreateVertexShader(r4.derived_dxbc.data(), r4.derived_dxbc.size(), nullptr, &dvs4)));
        CHECK(SUCCEEDED(dev->CreateVertexShader(rn.derived_dxbc.data(), rn.derived_dxbc.size(), nullptr, &dvsn)));
        if (dvs5) dvs5->Release();
        if (dvs4) dvs4->Release();
        if (dvsn) dvsn->Release();
    }

    // Verify RV2 GPUSCENE VS+PS pair rewrite compiles & validates on real D3D11 (both SM5.0 & SM4.0)!
    {
        auto test_rv2_pair = [&](const char* tag, const std::vector<uint8_t>& vdx, const std::vector<uint8_t>& pdx) {
            VsRewriteResult rvs{};
            PsRewriteResult rps{};
            DxbcStatus fst = DxbcStatus::Ok;
            const bool rw_ok = rewrite_vs_ps_pair_for_rv2_scene(
                vdx.data(), vdx.size(), pdx.data(), pdx.size(), &rvs, &rps, &fst);
            if (!rw_ok) {
                std::fprintf(stderr, "RV2 pair rewrite FAILED [%s]: fail_status=%u vs_st=%u ps_st=%u\n",
                    tag, static_cast<unsigned>(fst), static_cast<unsigned>(rvs.status), static_cast<unsigned>(rps.status));
            }
            CHECK(rw_ok);
            ID3D11VertexShader* dvs = nullptr;
            ID3D11PixelShader*  dps = nullptr;
            const HRESULT hrv = dev->CreateVertexShader(rvs.derived_dxbc.data(), rvs.derived_dxbc.size(), nullptr, &dvs);
            const HRESULT hrp = dev->CreatePixelShader(rps.derived_dxbc.data(), rps.derived_dxbc.size(), nullptr, &dps);
            if (FAILED(hrv) || FAILED(hrp)) {
                std::fprintf(stderr, "RV2 D3D11 shader create FAILED [%s]: hrv=0x%08X hrp=0x%08X\n",
                    tag, static_cast<unsigned>(hrv), static_cast<unsigned>(hrp));
            }
            CHECK(SUCCEEDED(hrv) && dvs != nullptr);
            CHECK(SUCCEEDED(hrp) && dps != nullptr);
            if (dvs) dvs->Release();
            if (dps) dps->Release();
        };
        test_rv2_pair("vs5+ps_ed", vs5_dxbc, ps_ed_dxbc);
        test_rv2_pair("vs4+ps_ed", vs4_dxbc, ps_ed_dxbc);
        test_rv2_pair("vs5+ps_ship_dyn", vs5_dxbc, ps_ship_dyn_dxbc);
        test_rv2_pair("vs4+ps_ship_dyn", vs4_dxbc, ps_ship_dyn_dxbc);
    }

    const D3D11_INPUT_ELEMENT_DESC il_desc[] = {
        { "POSITION", 0, DXGI_FORMAT_R32G32B32_FLOAT,    0, 0,  D3D11_INPUT_PER_VERTEX_DATA, 0 },
        { "TEXCOORD", 0, DXGI_FORMAT_R32G32B32_FLOAT,    0, 12, D3D11_INPUT_PER_VERTEX_DATA, 0 },
        { "TEXCOORD", 1, DXGI_FORMAT_R32G32B32A32_FLOAT, 0, 24, D3D11_INPUT_PER_VERTEX_DATA, 0 },
        { "TEXCOORD", 2, DXGI_FORMAT_R32G32_FLOAT,       0, 40, D3D11_INPUT_PER_VERTEX_DATA, 0 },
    };
    ID3D11InputLayout* il = nullptr;
    CHECK(SUCCEEDED(dev->CreateInputLayout(il_desc, 4, vs5_dxbc.data(), vs5_dxbc.size(), &il)));

    struct ShipVtx { float p[3]; float n[3]; float t[4]; float uv[2]; };
    const ShipVtx verts[4] = {
        { {-0.12f, -0.12f, 0.0f}, {0.0f, 0.0f, 1.0f}, {1,0,0,1}, {0,0} },
        { { 0.12f, -0.12f, 0.0f}, {0.2f, 0.0f, 0.98f}, {1,0,0,1}, {1,0} },
        { { 0.12f,  0.12f, 0.0f}, {0.0f, 0.2f, 0.98f}, {1,0,0,1}, {1,1} },
        { {-0.12f,  0.12f, 0.0f}, {-0.2f, 0.0f, 0.98f}, {1,0,0,1}, {0,1} },
    };
    const uint16_t indices[6] = { 0, 1, 2, 0, 2, 3 };

    D3D11_BUFFER_DESC vbd{}; vbd.ByteWidth = sizeof(verts); vbd.Usage = D3D11_USAGE_IMMUTABLE; vbd.BindFlags = D3D11_BIND_VERTEX_BUFFER;
    D3D11_SUBRESOURCE_DATA vbs{ verts, 0, 0 };
    ID3D11Buffer* vb = nullptr;
    CHECK(SUCCEEDED(dev->CreateBuffer(&vbd, &vbs, &vb)));

    D3D11_BUFFER_DESC ibd{}; ibd.ByteWidth = sizeof(indices); ibd.Usage = D3D11_USAGE_IMMUTABLE; ibd.BindFlags = D3D11_BIND_INDEX_BUFFER;
    D3D11_SUBRESOURCE_DATA ibs{ indices, 0, 0 };
    ID3D11Buffer* ib = nullptr;
    CHECK(SUCCEEDED(dev->CreateBuffer(&ibd, &ibs, &ib)));

    D3D11_BUFFER_DESC b0d{}; b0d.ByteWidth = 256; b0d.Usage = D3D11_USAGE_DYNAMIC; b0d.BindFlags = D3D11_BIND_CONSTANT_BUFFER; b0d.CPUAccessFlags = D3D11_CPU_ACCESS_WRITE;
    ID3D11Buffer* cb0 = nullptr;
    ID3D11Buffer* cb1_van = nullptr;
    CHECK(SUCCEEDED(dev->CreateBuffer(&b0d, nullptr, &cb0)));
    CHECK(SUCCEEDED(dev->CreateBuffer(&b0d, nullptr, &cb1_van)));
    {
        D3D11_MAPPED_SUBRESOURCE ms{};
        CHECK(SUCCEEDED(ctx1->Map(cb0, 0, D3D11_MAP_WRITE_DISCARD, 0, &ms)));
        Mat4 ident = make_transform(0, 0, 0, 1, 1, 1);
        std::memcpy(ms.pData, &ident, sizeof(ident));
        ctx1->Unmap(cb0, 0);
    }

    constexpr uint32_t kRTW = 256u, kRTH = 256u;
    D3D11_TEXTURE2D_DESC rtd{};
    rtd.Width = kRTW; rtd.Height = kRTH; rtd.MipLevels = 1; rtd.ArraySize = 1;
    rtd.Format = DXGI_FORMAT_R8G8B8A8_UNORM; rtd.SampleDesc.Count = 1;
    rtd.Usage = D3D11_USAGE_DEFAULT; rtd.BindFlags = D3D11_BIND_RENDER_TARGET;
    ID3D11Texture2D* rt_van = nullptr, *rt_inst = nullptr, *rt_stage_van = nullptr, *rt_stage_inst = nullptr;
    CHECK(SUCCEEDED(dev->CreateTexture2D(&rtd, nullptr, &rt_van)));
    CHECK(SUCCEEDED(dev->CreateTexture2D(&rtd, nullptr, &rt_inst)));

    D3D11_TEXTURE2D_DESC stdsc = rtd;
    stdsc.Usage = D3D11_USAGE_STAGING; stdsc.BindFlags = 0; stdsc.CPUAccessFlags = D3D11_CPU_ACCESS_READ;
    CHECK(SUCCEEDED(dev->CreateTexture2D(&stdsc, nullptr, &rt_stage_van)));
    CHECK(SUCCEEDED(dev->CreateTexture2D(&stdsc, nullptr, &rt_stage_inst)));

    ID3D11RenderTargetView* rtv_van = nullptr, *rtv_inst = nullptr;
    CHECK(SUCCEEDED(dev->CreateRenderTargetView(rt_van, nullptr, &rtv_van)));
    CHECK(SUCCEEDED(dev->CreateRenderTargetView(rt_inst, nullptr, &rtv_inst)));

    D3D11_TEXTURE2D_DESC dsd{};
    dsd.Width = kRTW; dsd.Height = kRTH; dsd.MipLevels = 1; dsd.ArraySize = 1;
    dsd.Format = DXGI_FORMAT_D24_UNORM_S8_UINT; dsd.SampleDesc.Count = 1;
    dsd.Usage = D3D11_USAGE_DEFAULT; dsd.BindFlags = D3D11_BIND_DEPTH_STENCIL;
    ID3D11Texture2D* ds_tex = nullptr;
    ID3D11DepthStencilView* dsv = nullptr;
    CHECK(SUCCEEDED(dev->CreateTexture2D(&dsd, nullptr, &ds_tex)));
    CHECK(SUCCEEDED(dev->CreateDepthStencilView(ds_tex, nullptr, &dsv)));

    D3D11_BLEND_DESC bdesc{};
    bdesc.RenderTarget[0].RenderTargetWriteMask = D3D11_COLOR_WRITE_ENABLE_ALL;
    ID3D11BlendState* bs_opaque = nullptr;
    CHECK(SUCCEEDED(dev->CreateBlendState(&bdesc, &bs_opaque)));

    D3D11_BLEND_DESC bdesc_tr = bdesc;
    bdesc_tr.RenderTarget[0].BlendEnable    = TRUE;
    bdesc_tr.RenderTarget[0].SrcBlend       = D3D11_BLEND_SRC_ALPHA;
    bdesc_tr.RenderTarget[0].DestBlend      = D3D11_BLEND_INV_SRC_ALPHA;
    bdesc_tr.RenderTarget[0].BlendOp        = D3D11_BLEND_OP_ADD;
    bdesc_tr.RenderTarget[0].SrcBlendAlpha  = D3D11_BLEND_ONE;
    bdesc_tr.RenderTarget[0].DestBlendAlpha = D3D11_BLEND_ZERO;
    bdesc_tr.RenderTarget[0].BlendOpAlpha   = D3D11_BLEND_OP_ADD;
    ID3D11BlendState* bs_blend = nullptr;
    CHECK(SUCCEEDED(dev->CreateBlendState(&bdesc_tr, &bs_blend)));

    D3D11_DEPTH_STENCIL_DESC dsdesc{};
    dsdesc.DepthEnable = TRUE;
    dsdesc.DepthWriteMask = D3D11_DEPTH_WRITE_MASK_ALL;
    dsdesc.DepthFunc = D3D11_COMPARISON_LESS;
    ID3D11DepthStencilState* dss_opaque = nullptr;
    CHECK(SUCCEEDED(dev->CreateDepthStencilState(&dsdesc, &dss_opaque)));

    D3D11_RASTERIZER_DESC rsdesc{};
    rsdesc.FillMode = D3D11_FILL_SOLID;
    rsdesc.CullMode = D3D11_CULL_NONE;
    ID3D11RasterizerState* rs_solid = nullptr;
    CHECK(SUCCEEDED(dev->CreateRasterizerState(&rsdesc, &rs_solid)));

    D3D11_VIEWPORT vp{ 0.0f, 0.0f, static_cast<float>(kRTW), static_cast<float>(kRTH), 0.0f, 1.0f };
    ctx1->RSSetViewports(1, &vp);

    // 6. PIXEL-EXACT REAL GPU TEST: 8 distinct-matrix ships (Vanilla DrawIndexed vs 1x DrawIndexedInstanced!)
    {
        MeshInstanceCore inst_core;
        MeshInstanceConfig icfg{};
        icfg.enabled = true;
        icfg.verify_mode = true;
        icfg.preferred_ring_bytes = 1024u * 1024u;
        icfg.verify_gpu_readback_stride = 1u;
        inst_core.configure(icfg);
        inst_core.register_captured_vs(orig_vs, vs5_dxbc.data(), vs5_dxbc.size());
        inst_core.register_captured_ps(safe_ps, ps_safe_dxbc.data(), ps_safe_dxbc.size());
        inst_core.register_captured_ps(ed_ps, ps_ed_dxbc.data(), ps_ed_dxbc.size());

        // ExtraDimensional PS (cb1[0..3]) & PixelPdxMeshShip-style PS (cb1[r0.x + 8]) MUST succeed via linked VS+PS!
        ResolvedInstancedPair ed_pair{};
        CHECK(inst_core.resolve_instanced_pair(dev, orig_vs, ed_ps, &ed_pair));
        CHECK(ed_pair.inst_vs != nullptr && ed_pair.inst_ps != nullptr && ed_pair.ps_uses_cb);
        // Safe PS + VS must succeed without PS rewrite!
        ResolvedInstancedPair good_pair{};
        CHECK(inst_core.resolve_instanced_pair(dev, orig_vs, safe_ps, &good_pair));
        CHECK(good_pair.inst_vs != nullptr && good_pair.inst_ps == nullptr && !good_pair.ps_uses_cb && good_pair.inst_cb_slot == 13u);

        constexpr uint32_t kN = 8u;
        Mat4 mats[kN]{};
        for (uint32_t i = 0u; i < kN; ++i) {
            const float x = -0.7f + static_cast<float>(i % 4u) * 0.46f;
            const float y = (i < 4u) ? -0.45f : 0.45f;
            const float a = static_cast<float>(i) * 0.31f;
            mats[i] = make_rot_z_trans(a, x, y, 0.25f + 0.05f * static_cast<float>(i), 0.9f);
        }

        // Common 160B tail
        struct B1Tail {
            float erosion[4];
            float uv_dir[2]; float uv_time; float bloom;
            float primary_color[4];
            float ship_vars[4];
            uint8_t rest[96];
        } tail{};
        static_assert(sizeof(B1Tail) == 160u);
        tail.bloom = 1.0f;
        tail.primary_color[0] = 0.2f; tail.primary_color[1] = 0.85f; tail.primary_color[2] = 0.4f; tail.primary_color[3] = 1.0f;

        const float clear_col[4] = { 0.0f, 0.0f, 0.0f, 1.0f };
        const UINT stride = sizeof(ShipVtx), zero = 0u;

        // Pass A: Vanilla 8 separate DrawIndexed calls
        ctx1->OMSetRenderTargets(1, &rtv_van, dsv);
        ctx1->ClearRenderTargetView(rtv_van, clear_col);
        ctx1->ClearDepthStencilView(dsv, D3D11_CLEAR_DEPTH, 1.0f, 0);
        ctx1->RSSetState(rs_solid);
        ctx1->OMSetDepthStencilState(dss_opaque, 0);
        ctx1->OMSetBlendState(bs_opaque, nullptr, 0xFFFFFFFFu);
        ctx1->IASetPrimitiveTopology(D3D11_PRIMITIVE_TOPOLOGY_TRIANGLELIST);
        ctx1->IASetInputLayout(il);
        ctx1->IASetVertexBuffers(0, 1, &vb, &stride, &zero);
        ctx1->IASetIndexBuffer(ib, DXGI_FORMAT_R16_UINT, 0);
        ctx1->VSSetShader(orig_vs, nullptr, 0);
        ctx1->PSSetShader(safe_ps, nullptr, 0);
        ctx1->VSSetConstantBuffers(0, 1, &cb0);
        ctx1->VSSetConstantBuffers(1, 1, &cb1_van);
        ctx1->PSSetConstantBuffers(1, 1, &cb1_van);
        for (uint32_t i = 0u; i < kN; ++i) {
            D3D11_MAPPED_SUBRESOURCE ms{};
            CHECK(SUCCEEDED(ctx1->Map(cb1_van, 0, D3D11_MAP_WRITE_DISCARD, 0, &ms)));
            std::memcpy(ms.pData, &mats[i], 64u);
            std::memcpy(static_cast<uint8_t*>(ms.pData) + 64u, &tail, 160u);
            std::memset(static_cast<uint8_t*>(ms.pData) + 224u, 0, 32u);
            ctx1->Unmap(cb1_van, 0);
            ctx1->DrawIndexed(6u, 0u, 0);
        }

        // Pass B: SINGLE DrawIndexedInstanced(6, 8, 0, 0, 0) via opt_mesh_instance!
        ctx1->OMSetRenderTargets(1, &rtv_inst, dsv);
        ctx1->ClearRenderTargetView(rtv_inst, clear_col);
        ctx1->ClearDepthStencilView(dsv, D3D11_CLEAR_DEPTH, 1.0f, 0);
        {
            D3D11_MAPPED_SUBRESOURCE ms{};
            CHECK(SUCCEEDED(ctx1->Map(cb1_van, 0, D3D11_MAP_WRITE_DISCARD, 0, &ms)));
            std::memcpy(ms.pData, &mats[0], 64u);
            std::memcpy(static_cast<uint8_t*>(ms.pData) + 64u, &tail, 160u);
            std::memset(static_cast<uint8_t*>(ms.pData) + 224u, 0, 32u);
            ctx1->Unmap(cb1_van, 0);
        }
        UploadedMatrixSlice mslice{};
        CHECK(inst_core.upload_matrices(ctx1, dev, reinterpret_cast<const uint8_t*>(mats), kN, &mslice));
        ID3D11Buffer* mring = static_cast<ID3D11Buffer*>(mslice.ring_buf);
        ctx1->VSSetShader(static_cast<ID3D11VertexShader*>(good_pair.inst_vs), nullptr, 0);
        ctx1->VSSetConstantBuffers1(good_pair.inst_cb_slot, 1, &mring, &mslice.first_constant, &mslice.num_constants);
        inst_core.verify_and_record_instanced_draw(
            ctx1, ctx1, mslice, good_pair.inst_cb_slot, good_pair.ps_uses_cb, reinterpret_cast<const uint8_t*>(mats), true);
        ctx1->DrawIndexedInstanced(6u, kN, 0u, 0, 0u);
        ID3D11Buffer* null_cb = nullptr;
        ctx1->VSSetConstantBuffers(good_pair.inst_cb_slot, 1, &null_cb);

        // Read back BOTH render targets & compare EVERY pixel!
        ctx1->CopyResource(rt_stage_van, rt_van);
        ctx1->CopyResource(rt_stage_inst, rt_inst);
        D3D11_MAPPED_SUBRESOURCE mv{}, mi{};
        const HRESULT hrv = ctx1->Map(rt_stage_van, 0, D3D11_MAP_READ, 0, &mv);
        const HRESULT hri = ctx1->Map(rt_stage_inst, 0, D3D11_MAP_READ, 0, &mi);
        if (FAILED(hrv) || FAILED(hri)) {
            std::fprintf(stderr, "Map staging failed: hrv=0x%08lx hri=0x%08lx removed=0x%08lx\n",
                static_cast<unsigned long>(hrv), static_cast<unsigned long>(hri),
                static_cast<unsigned long>(dev->GetDeviceRemovedReason()));
            return 1;
        }
        CHECK(SUCCEEDED(hrv));
        CHECK(SUCCEEDED(hri));

        uint32_t diff_pixels = 0u;
        uint32_t lit_pixels  = 0u;
        uint32_t quadrant_lit[8]{};
        for (uint32_t y = 0u; y < kRTH; ++y) {
            const auto* rv = static_cast<const uint8_t*>(mv.pData) + y * mv.RowPitch;
            const auto* ri = static_cast<const uint8_t*>(mi.pData) + y * mi.RowPitch;
            for (uint32_t x = 0u; x < kRTW; ++x) {
                const uint32_t pv = *reinterpret_cast<const uint32_t*>(rv + x * 4u);
                const uint32_t pi = *reinterpret_cast<const uint32_t*>(ri + x * 4u);
                if (pv != pi) ++diff_pixels;
                if ((pi & 0x00FFFFFFu) != 0u) {
                    ++lit_pixels;
                    const uint32_t qx = (x * 4u) / kRTW;
                    const uint32_t qy = (y >= kRTH / 2u) ? 1u : 0u;
                    ++quadrant_lit[qy * 4u + qx];
                }
            }
        }
        ctx1->Unmap(rt_stage_van, 0);
        ctx1->Unmap(rt_stage_inst, 0);

        std::printf("[GPU-PARITY] lit_pixels=%u diff_pixels=%u (0 required)\n", lit_pixels, diff_pixels);
        CHECK(lit_pixels > 5000u);
        CHECK(diff_pixels == 0u);
        // Verify ALL 8 distinct matrix positions actually rendered pixels!
        for (uint32_t q = 0u; q < 8u; ++q) {
            CHECK(quadrant_lit[q] > 400u);
        }
        std::printf("[GPU-PARITY] quadrants=[%u,%u,%u,%u,%u,%u,%u,%u]\n",
            quadrant_lit[0], quadrant_lit[1], quadrant_lit[2], quadrant_lit[3],
            quadrant_lit[4], quadrant_lit[5], quadrant_lit[6], quadrant_lit[7]);

        const MeshInstanceStats ist = inst_core.stats();
        CHECK(ist.inst_batches_emitted == 1u);
        CHECK(ist.inst_instances_emitted == kN);
        CHECK(ist.inst_draws_saved == kN - 1u);
        CHECK(ist.inst_distinct_matrix_batches == 1u);
        CHECK(ist.verify_gpu_staging_readbacks >= 1u);
        CHECK(ist.verify_mismatches == 0u);
        inst_core.shutdown(false);
    }

    // 7. Full MeshPipelineCore + MeshInstanceCore integration + Layer 5 Proxy Context Swap test
    {
        ProxyStats pst_a{}, pst_b{};
        ProxyContext1 proxy_a{ reinterpret_cast<void* const*>(&g_proxy_vtbl), 1, ctx1, &pst_a };
        ProxyContext1 proxy_b{ reinterpret_cast<void* const*>(&g_proxy_vtbl), 1, ctx1, &pst_b };

        MeshInstanceCore inst_core;
        MeshInstanceConfig icfg{};
        icfg.enabled = true;
        icfg.verify_mode = true;
        icfg.preferred_ring_bytes = 1024u * 1024u;
        icfg.verify_gpu_readback_stride = 1u;
        inst_core.configure(icfg);
        inst_core.register_captured_vs(orig_vs, vs5_dxbc.data(), vs5_dxbc.size());
        inst_core.register_captured_ps(safe_ps, ps_safe_dxbc.data(), ps_safe_dxbc.size());
        inst_core.register_captured_ps(ed_ps, ps_ed_dxbc.data(), ps_ed_dxbc.size());

        // Set up synthetic engine structs backed by REAL D3D11 resources
        MockGfxCtx gfx_ctx{};
        write_f<std::uintptr_t>(gfx_ctx.bytes, SGfxContextLayout::kD3dDeviceContextOffset, reinterpret_cast<std::uintptr_t>(&proxy_a));

        MockShaderProg prog_safe{}, prog_ed{}, prog_unk{};
        write_f<std::uintptr_t>(prog_safe.bytes, SGfxShaderProgramLayout::kD3dInputLayoutOffset, reinterpret_cast<std::uintptr_t>(il));
        write_f<std::uintptr_t>(prog_safe.bytes, SGfxShaderProgramLayout::kD3dVertexShaderOffset, reinterpret_cast<std::uintptr_t>(orig_vs));
        write_f<std::uintptr_t>(prog_safe.bytes, SGfxShaderProgramLayout::kD3dPixelShaderOffset, reinterpret_cast<std::uintptr_t>(safe_ps));

        write_f<std::uintptr_t>(prog_ed.bytes, SGfxShaderProgramLayout::kD3dInputLayoutOffset, reinterpret_cast<std::uintptr_t>(il));
        write_f<std::uintptr_t>(prog_ed.bytes, SGfxShaderProgramLayout::kD3dVertexShaderOffset, reinterpret_cast<std::uintptr_t>(orig_vs));
        write_f<std::uintptr_t>(prog_ed.bytes, SGfxShaderProgramLayout::kD3dPixelShaderOffset, reinterpret_cast<std::uintptr_t>(ed_ps));

        write_f<std::uintptr_t>(prog_unk.bytes, SGfxShaderProgramLayout::kD3dInputLayoutOffset, reinterpret_cast<std::uintptr_t>(il));
        write_f<std::uintptr_t>(prog_unk.bytes, SGfxShaderProgramLayout::kD3dVertexShaderOffset, reinterpret_cast<std::uintptr_t>(orig_vs4)); // uncaptured!
        write_f<std::uintptr_t>(prog_unk.bytes, SGfxShaderProgramLayout::kD3dPixelShaderOffset, reinterpret_cast<std::uintptr_t>(safe_ps));

        MockStateWrap bs_op_w{}, bs_bl_w{}, ds_op_w{}, rs_w{};
        write_f<std::uintptr_t>(bs_op_w.bytes, SGfxStateObjectWrapperLayout::kD3dStateOffset, reinterpret_cast<std::uintptr_t>(bs_opaque));
        write_f<std::uintptr_t>(bs_bl_w.bytes, SGfxStateObjectWrapperLayout::kD3dStateOffset, reinterpret_cast<std::uintptr_t>(bs_blend));
        write_f<std::uintptr_t>(ds_op_w.bytes, SGfxStateObjectWrapperLayout::kD3dStateOffset, reinterpret_cast<std::uintptr_t>(dss_opaque));
        write_f<std::uintptr_t>(rs_w.bytes,    SGfxStateObjectWrapperLayout::kD3dStateOffset, reinterpret_cast<std::uintptr_t>(rs_solid));

        MockEffectMgr eff_mgr{};
        auto init_eff = [&](int idx, MockShaderProg* pr, MockStateWrap* bsw) {
            uint8_t* ep = eff_mgr.bytes + SGfxEffectManagerLayout::kEffectTableStartOffset.bytes() +
                          static_cast<size_t>(idx) * CPdxMeshEffectLayout::kKnownExactSize;
            write_f<std::uintptr_t>(ep, CPdxMeshEffectLayout::kShaderProgOffset, reinterpret_cast<std::uintptr_t>(pr));
            write_f<std::uintptr_t>(ep, CPdxMeshEffectLayout::kBlendStateOffset, reinterpret_cast<std::uintptr_t>(bsw));
            write_f<std::uintptr_t>(ep, CPdxMeshEffectLayout::kDepthStencilStateOffset, reinterpret_cast<std::uintptr_t>(&ds_op_w));
            write_f<std::uintptr_t>(ep, CPdxMeshEffectLayout::kRasterizerStateOffset, reinterpret_cast<std::uintptr_t>(&rs_w));
            write_f<int32_t>(ep, CPdxMeshEffectLayout::kHasStdTexOffset, 0);
            write_f<int32_t>(ep, CPdxMeshEffectLayout::kHasWpoTexOffset, 0);
        };
        init_eff(0, &prog_safe, &bs_op_w);
        init_eff(1, &prog_ed,   &bs_op_w);
        init_eff(2, &prog_unk,  &bs_op_w);
        init_eff(3, &prog_safe, &bs_bl_w);

        MockBufWrap vb_w{}, ib_w{};
        write_f<std::uintptr_t>(vb_w.bytes, SGfxBufferCommonLayout::kD3dBufferOffset, reinterpret_cast<std::uintptr_t>(vb));
        write_f<uint32_t>(vb_w.bytes, SGfxBufferCommonLayout::kStrideOrIndexCountOffset, sizeof(ShipVtx));
        write_f<uint32_t>(vb_w.bytes, SGfxBufferCommonLayout::kVertexCountOffset, 4u);
        write_f<std::uintptr_t>(ib_w.bytes, SGfxBufferCommonLayout::kD3dBufferOffset, reinterpret_cast<std::uintptr_t>(ib));
        write_f<uint32_t>(ib_w.bytes, SGfxBufferCommonLayout::kStrideOrIndexCountOffset, 6u);

        MockSubmesh sm{};
        write_f<std::uintptr_t>(sm.bytes, CPdxMeshSubmeshLayout::kVb0Offset, reinterpret_cast<std::uintptr_t>(&vb_w));
        write_f<std::uintptr_t>(sm.bytes, CPdxMeshSubmeshLayout::kIbOffset,  reinterpret_cast<std::uintptr_t>(&ib_w));
        MockGroupSlice sm_grp{};
        write_f<std::uintptr_t>(sm_grp.bytes, CPdxMeshGroupSliceLayout::kItemsOffset, reinterpret_cast<std::uintptr_t>(&sm));
        write_f<int32_t>(sm_grp.bytes, CPdxMeshGroupSliceLayout::kCountOffset, 1);
        MockMeshModel model{};
        write_f<std::uintptr_t>(model.bytes, CPdxMeshModelLayout::kSubmeshGroupArrayOffset, reinterpret_cast<std::uintptr_t>(&sm_grp));

        auto make_mat = [](int32_t eff_idx) {
            MockMatEntry m{};
            write_f<int32_t>(m.bytes, CPdxMeshMatEntryLayout::kTexDiffuseOffset, -1);
            write_f<int32_t>(m.bytes, CPdxMeshMatEntryLayout::kTexNormalOffset, -1);
            write_f<int32_t>(m.bytes, CPdxMeshMatEntryLayout::kTexSpecularOffset, -1);
            write_f<int32_t>(m.bytes, CPdxMeshMatEntryLayout::kTexWpoOffset, -1);
            std::memcpy(m.bytes + CPdxMeshMatEntryLayout::kEffectIdxPass0Offset.bytes() + 4u, &eff_idx, 4u);
            return m;
        };
        MockMatEntry mat_safe = make_mat(0);
        MockMatEntry mat_ed   = make_mat(1);
        MockMatEntry mat_unk  = make_mat(2);
        MockMatEntry mat_bl   = make_mat(3);
        MockGroupSlice mat_grp_safe{}, mat_grp_ed{}, mat_grp_unk{}, mat_grp_bl{};
        auto init_mg = [](MockGroupSlice& mg, MockMatEntry* me) {
            write_f<std::uintptr_t>(mg.bytes, CPdxMeshGroupSliceLayout::kItemsOffset, reinterpret_cast<std::uintptr_t>(me));
            write_f<int32_t>(mg.bytes, CPdxMeshGroupSliceLayout::kCountOffset, 1);
        };
        init_mg(mat_grp_safe, &mat_safe);
        init_mg(mat_grp_ed,   &mat_ed);
        init_mg(mat_grp_unk,  &mat_unk);
        init_mg(mat_grp_bl,   &mat_bl);

        MockRenderer renderer{};
        write_f<std::uintptr_t>(renderer.bytes, SGfxMeshRendererLayout::kEffectManagerOffset, reinterpret_cast<std::uintptr_t>(&eff_mgr));
        write_f<std::uintptr_t>(renderer.bytes, SGfxMeshRendererLayout::kRestoreRasterizerStateOffset, reinterpret_cast<std::uintptr_t>(&rs_w));
        write_f<std::uintptr_t>(renderer.bytes, SGfxMeshRendererLayout::kRestoreDepthStencilStateOffset, reinterpret_cast<std::uintptr_t>(&ds_op_w));

        uint8_t custom_tail0[144]{}; custom_tail0[0] = 0x11;
        uint8_t custom_tail1[144]{}; custom_tail1[0] = 0x22;

        std::vector<MockMeshObject> objs(1026);
        std::vector<MockQueueItem>  items(1026);
        auto setup_item = [&](size_t i, MockGroupSlice* mg, uint8_t* ctail, float tx) {
            write_f<int32_t>(objs[i].bytes, CPdxMeshObjectLayout::kMatGroupCountOffset, 1);
            write_f<std::uintptr_t>(objs[i].bytes, CPdxMeshObjectLayout::kModelOffset, reinterpret_cast<std::uintptr_t>(&model));
            write_f<std::uintptr_t>(objs[i].bytes, CPdxMeshObjectLayout::kMatGroupArrayOffset, reinterpret_cast<std::uintptr_t>(mg));
            write_f<std::uintptr_t>(objs[i].bytes, CPdxMeshObjectLayout::kCustomB1DataOffset, reinterpret_cast<std::uintptr_t>(ctail));
            write_f<int32_t>(objs[i].bytes, CPdxMeshObjectLayout::kCustomB1BytesOffset, 144);
            write_f<int32_t>(items[i].bytes, SGfxMeshQueueItemLayout::kMeshIdxOffset, 0);
            write_f<std::uintptr_t>(items[i].bytes, SGfxMeshQueueItemLayout::kMeshObjOffset, reinterpret_cast<std::uintptr_t>(&objs[i]));
            Mat4 m = make_transform(tx, 0.0f, 0.5f, 1.0f, 1.0f, 1.0f);
            std::memcpy(items[i].bytes + SGfxMeshQueueItemLayout::kWorldM00Offset.bytes(), &m, 64u);
        };
        // Interleaved: [tail0, tail1, tail0, tail1, tail0, tail0, ed, ed, unk, unk, blend, tail0]
        setup_item(0,  &mat_grp_safe, custom_tail0, -0.5f);
        setup_item(1,  &mat_grp_safe, custom_tail1, -0.4f);
        setup_item(2,  &mat_grp_safe, custom_tail0, -0.3f);
        setup_item(3,  &mat_grp_safe, custom_tail1, -0.2f);
        setup_item(4,  &mat_grp_safe, custom_tail0, -0.1f);
        setup_item(5,  &mat_grp_safe, custom_tail0,  0.0f);
        setup_item(6,  &mat_grp_ed,   custom_tail0,  0.1f); // ExtraDim PS -> MUST NOT instance!
        setup_item(7,  &mat_grp_ed,   custom_tail0,  0.2f);
        setup_item(8,  &mat_grp_unk,  custom_tail0,  0.3f); // Unknown VS -> MUST NOT instance!
        setup_item(9,  &mat_grp_unk,  custom_tail0,  0.4f);
        setup_item(10, &mat_grp_bl,   custom_tail0,  0.5f); // Blend barrier -> vanilla fallback!
        setup_item(11, &mat_grp_safe, custom_tail0,  0.6f); // Singleton after barrier!

        MeshPipelineCallbacks cbs{};
        cbs.orig_update_cb    = cb_noop_update_cb;
        cbs.orig_set_cb       = cb_noop_set_cb;
        cbs.orig_draw_indexed = cb_count_draw_indexed;
        cbs.set_blend_state   = cb_noop_state;
        cbs.set_ds_state      = cb_noop_state;
        cbs.set_rs_state      = cb_noop_state;
        cbs.set_shader_prog   = cb_noop_state;
        cbs.set_srv           = cb_noop_srv;
        cbs.set_vb            = cb_noop_vb;
        cbs.set_ib            = cb_noop_ib;
        cbs.set_topo          = cb_noop_topo;

        // 7a. Test D3b Segmented mode on proxy_a
        g_barrier_orig_draws = 0u;
        MeshPipelineConfig pcfg{};
        pcfg.enabled               = true;
        pcfg.allow_z_equal_reorder = true;
        pcfg.verify_mode           = true;
        pcfg.requested_mode        = MeshPipelineMode::Segmented;
        pcfg.min_batch_items       = 1u;
        pcfg.verify_gpu_readback_stride = 1u;
        MeshPipelineCore pipe;
        pipe.configure(pcfg, cbs);
        pipe.set_instance_core_override(&inst_core);

        MeshPipelineBatchContext bc{};
        bc.renderer       = &renderer;
        bc.gfx_ctx        = &gfx_ctx;
        bc.live_imm_ctx   = &proxy_a;
        bc.live_dev       = dev;
        bc.queue_items    = items.data();
        bc.queue_count    = 12;
        bc.pass           = 1;
        bc.is_trans       = 0u;
        bc.b0_already_set = true;

        // Bind RT/DS so real GPU DrawIndexedInstanced executes cleanly
        const float cc[4] = { 0,0,0,1 };
        ctx1->OMSetRenderTargets(1, &rtv_inst, dsv);
        ctx1->ClearRenderTargetView(rtv_inst, cc);
        ctx1->ClearDepthStencilView(dsv, D3D11_CLEAR_DEPTH, 1.0f, 0);
        ctx1->VSSetConstantBuffers(0, 1, &cb0);

        // A free slot in the active shader is not necessarily unbound in the context.
        ctx1->VSSetConstantBuffers(13, 1, &cb0);
        ctx1->PSSetConstantBuffers(13, 1, &cb0);
        const auto before_page = inst_core.stats();
        CHECK(pipe.execute_opaque_batch(bc));
        const auto after_page = inst_core.stats();
        CHECK(after_page.ring_uploads - before_page.ring_uploads == 1u);
        CHECK(after_page.inst_batches_emitted - before_page.inst_batches_emitted == 3u);
        CHECK(after_page.verify_mismatches == 0u);
        ID3D11Buffer* saved_vs = nullptr;
        ID3D11Buffer* saved_ps = nullptr;
        ctx1->VSGetConstantBuffers(13, 1, &saved_vs);
        ctx1->PSGetConstantBuffers(13, 1, &saved_ps);
        CHECK(saved_vs == cb0 && saved_ps == cb0);
        if (saved_vs) saved_vs->Release();
        if (saved_ps) saved_ps->Release();
        ID3D11Buffer* reset_cb = nullptr;
        ctx1->VSSetConstantBuffers(13, 1, &reset_cb);
        ctx1->PSSetConstantBuffers(13, 1, &reset_cb);
        MeshPipelineStats ps1 = pipe.stats();
        // Segment 1 (items 0..5): 4x tail0 -> 1 DrawIndexedInstanced(4), 2x tail1 -> 1 DrawIndexedInstanced(2)
        // Items 6..7 (ed_ps, linked VS+PS!): 1 DrawIndexedInstanced(2)
        // Items 8..9 (unk_vs): 2x DrawIndexed (pair_fail_vs_unknown recorded!)
        // Item 10 (blend barrier): 1x orig_draw_indexed callback
        // Item 11 (singleton): 1x DrawIndexed
        CHECK(ps1.d3d_draw_indexed_instanced_calls == 3u);
        CHECK(ps1.inst_instances_emitted == 8u);
        CHECK(ps1.inst_draws_saved == 5u);
        CHECK(ps1.inst_distinct_matrix_batches == 3u);
        CHECK(ps1.inst_max_count_seen == 4u);
        CHECK(ps1.d3d_draw_indexed_calls == 3u);
        CHECK(g_barrier_orig_draws == 1u);
        CHECK(ps1.eligible_draws_emitted == 11u);
        CHECK(ps1.barrier_draws_emitted == 1u);
        CHECK(ps1.submesh_slots_seen == 12u);
        CHECK(ps1.verify_mismatches == 0u);
        CHECK(pst_a.draw_instanced_calls == 3u);
        CHECK(pst_a.min_instance_count >= 2u);
        CHECK(pst_b.draw_instanced_calls == 0u);
        const MeshInstanceStats fst_s = inst_core.stats();
        CHECK(fst_s.pair_ok_ps_untouched >= 2u);
        CHECK(fst_s.pair_segment_hits == 1u); // same VS/PS, different tail, two real draws
        CHECK(fst_s.pair_ok_vs_ps_derived >= 1u);
        CHECK(fst_s.pair_ps_derived_created == 1u);
        CHECK(fst_s.pair_fail_vs_unknown >= 1u);
        CHECK(fst_s.first_pair_fail_reason[0] != '\0');

        // 7b. Layer 5 Proxy Swap: swap SGfxContext & live_imm_ctx to proxy_b!
        const uint64_t a_map_before  = pst_a.map_calls;
        const uint64_t a_inst_before = pst_a.draw_instanced_calls;
        write_f<std::uintptr_t>(gfx_ctx.bytes, SGfxContextLayout::kD3dDeviceContextOffset, reinterpret_cast<std::uintptr_t>(&proxy_b));
        bc.live_imm_ctx = &proxy_b;
        CHECK(pipe.execute_opaque_batch(bc));
        CHECK(pst_a.map_calls == a_map_before);            // ZERO stale calls to proxy_a!
        CHECK(pst_a.draw_instanced_calls == a_inst_before);
        CHECK(pst_b.map_calls > 0u);
        CHECK(pst_b.draw_instanced_calls == 3u);
        CHECK(pst_b.min_instance_count >= 2u);

        // 7c. Swap BACK to proxy_a!
        const uint64_t b_map_before  = pst_b.map_calls;
        const uint64_t b_inst_before = pst_b.draw_instanced_calls;
        write_f<std::uintptr_t>(gfx_ctx.bytes, SGfxContextLayout::kD3dDeviceContextOffset, reinterpret_cast<std::uintptr_t>(&proxy_a));
        bc.live_imm_ctx = &proxy_a;
        CHECK(pipe.execute_opaque_batch(bc));
        CHECK(pst_b.map_calls == b_map_before);            // ZERO stale calls to proxy_b!
        CHECK(pst_b.draw_instanced_calls == b_inst_before);
        CHECK(pst_a.draw_instanced_calls == a_inst_before + 3u);

        // 7d. Strict InOrder mode: [tail0, tail1, tail0, tail1, tail0, tail0, ed, ed, unk, unk, blend, tail0]
        //     -> [4,5] merges (2x safe PS) AND [6,7] merges (2x linked VS+PS ExtraDim)!
        pcfg.requested_mode        = MeshPipelineMode::InOrder;
        pcfg.allow_z_equal_reorder = false;
        MeshPipelineCore pipe_in;
        pipe_in.configure(pcfg, cbs);
        pipe_in.set_instance_core_override(&inst_core);
        CHECK(pipe_in.execute_opaque_batch(bc));
        MeshPipelineStats psi = pipe_in.stats();
        CHECK(psi.effective_mode == MeshPipelineMode::InOrder);
        CHECK(psi.d3d_draw_indexed_instanced_calls == 2u);
        CHECK(psi.inst_instances_emitted == 4u);
        CHECK(psi.inst_draws_saved == 2u);
        CHECK(psi.verify_mismatches == 0u);

        // Share one map across a singleton and a rejected pair. They must
        // still draw individually and never shift the following matrix slice.
        setup_item(0, &mat_grp_safe, custom_tail0, -0.5f);
        setup_item(1, &mat_grp_safe, custom_tail0, -0.4f);
        setup_item(2, &mat_grp_safe, custom_tail1, -0.3f);
        setup_item(3, &mat_grp_unk,  custom_tail0, -0.2f);
        setup_item(4, &mat_grp_unk,  custom_tail0, -0.1f);
        setup_item(5, &mat_grp_ed,   custom_tail0,  0.0f);
        const auto mixed_before = inst_core.stats();
        bc.queue_count = 8;
        CHECK(pipe_in.execute_opaque_batch(bc));
        const auto mixed_after = inst_core.stats();
        CHECK(mixed_after.ring_uploads - mixed_before.ring_uploads == 1u);
        CHECK(mixed_after.inst_batches_emitted - mixed_before.inst_batches_emitted == 2u);
        CHECK(mixed_after.inst_instances_emitted - mixed_before.inst_instances_emitted == 5u);
        CHECK(mixed_after.verify_mismatches == 0u);
        CHECK(pipe_in.stats().d3d_draw_indexed_calls - psi.d3d_draw_indexed_calls == 3u);
        // Exhaust metadata and CB windows separately. Start the next map
        // only after the preceding window's last draw has been submitted.
        for (uint32_t count : {130u,1026u}) {
            for (uint32_t j=0;j<count;++j) {
                auto* tail = count==130 && (j & 2u) ? custom_tail1 : custom_tail0;
                setup_item(j, &mat_grp_safe, tail, static_cast<float>(j)*.001f);
            }
            const auto before = inst_core.stats();
            bc.queue_count = count;
            CHECK(pipe_in.execute_opaque_batch(bc));
            const auto after = inst_core.stats();
            CHECK(after.ring_uploads - before.ring_uploads == 2u);
            CHECK(after.inst_batches_emitted - before.inst_batches_emitted == (count==130 ? 65u : 2u));
            CHECK(after.inst_instances_emitted - before.inst_instances_emitted == count);
            CHECK(after.verify_mismatches == 0u);
        }
        bc.queue_count = 12;
        pipe_in.shutdown(false);

        // 7e. Fault injection -> verify circuit breaker trips cleanly on VS b13 mismatch!
        pst_a.fault_vs_get_cb1 = true;
        pst_a.fault_cb_slot    = 13u;
        CHECK(pipe.execute_opaque_batch(bc));
        const MeshInstanceStats is_after = inst_core.stats();
        CHECK(is_after.verify_mismatches >= 1u);
        CHECK(is_after.circuit_breaker_tripped);
        CHECK(!inst_core.is_enabled());
        pst_a.fault_vs_get_cb1 = false;

        pipe.shutdown(false);
        inst_core.shutdown(false);
    }

    // 8. Real RTX 4080 WPO Vertex Shader Instancing + State-Key Separation Test
    {
        ID3D11VertexShader* wpo_vs = nullptr;
        CHECK(SUCCEEDED(dev->CreateVertexShader(vs_wpo_dxbc.data(), vs_wpo_dxbc.size(), nullptr, &wpo_vs)));

        // Create 2x2 WPO displacement texture + sampler
        const uint32_t wpo_pixels[4] = { 0xFFFFFFFFu, 0xFF808080u, 0xFF404040u, 0xFFCCCCCCu };
        const uint32_t wpo_pixels2[4] = { 0xFF101010u, 0xFF202020u, 0xFF303030u, 0xFF404040u };
        D3D11_TEXTURE2D_DESC td{};
        td.Width = 2; td.Height = 2; td.MipLevels = 1; td.ArraySize = 1;
        td.Format = DXGI_FORMAT_R8G8B8A8_UNORM; td.SampleDesc.Count = 1;
        td.Usage = D3D11_USAGE_IMMUTABLE; td.BindFlags = D3D11_BIND_SHADER_RESOURCE;
        D3D11_SUBRESOURCE_DATA tsd0{ wpo_pixels, 8, 0 };
        D3D11_SUBRESOURCE_DATA tsd1{ wpo_pixels2, 8, 0 };
        ID3D11Texture2D* wt0 = nullptr, *wt1 = nullptr;
        ID3D11ShaderResourceView* wsrv0 = nullptr, *wsrv1 = nullptr;
        CHECK(SUCCEEDED(dev->CreateTexture2D(&td, &tsd0, &wt0)));
        CHECK(SUCCEEDED(dev->CreateTexture2D(&td, &tsd1, &wt1)));
        CHECK(SUCCEEDED(dev->CreateShaderResourceView(wt0, nullptr, &wsrv0)));
        CHECK(SUCCEEDED(dev->CreateShaderResourceView(wt1, nullptr, &wsrv1)));

        D3D11_SAMPLER_DESC smpd{};
        smpd.Filter = D3D11_FILTER_MIN_MAG_MIP_LINEAR;
        smpd.AddressU = D3D11_TEXTURE_ADDRESS_WRAP;
        smpd.AddressV = D3D11_TEXTURE_ADDRESS_WRAP;
        smpd.AddressW = D3D11_TEXTURE_ADDRESS_WRAP;
        smpd.MaxLOD = D3D11_FLOAT32_MAX;
        ID3D11SamplerState* wsmp = nullptr;
        CHECK(SUCCEEDED(dev->CreateSamplerState(&smpd, &wsmp)));

        // 8a. Pixel-exact GPU test: 8 distinct WPO ships (Vanilla 8x DrawIndexed vs 1x DrawIndexedInstanced)
        MeshInstanceCore wpo_inst;
        MeshInstanceConfig wcfg{};
        wcfg.enabled = true;
        wcfg.verify_mode = true;
        wcfg.preferred_ring_bytes = 1024u * 1024u;
        wcfg.verify_gpu_readback_stride = 1u;
        wpo_inst.configure(wcfg);
        wpo_inst.register_captured_vs(wpo_vs, vs_wpo_dxbc.data(), vs_wpo_dxbc.size());
        wpo_inst.register_captured_ps(safe_ps, ps_safe_dxbc.data(), ps_safe_dxbc.size());

        ResolvedInstancedPair wpair{};
        CHECK(wpo_inst.resolve_instanced_pair(dev, wpo_vs, safe_ps, &wpair));
        CHECK(wpair.inst_vs != nullptr && wpair.inst_cb_slot == 13u);

        constexpr uint32_t kN = 8u;
        Mat4 wmats[kN]{};
        for (uint32_t i = 0u; i < kN; ++i) {
            const float x = -0.7f + static_cast<float>(i % 4u) * 0.46f;
            const float y = (i < 4u) ? -0.45f : 0.45f;
            wmats[i] = make_rot_z_trans(static_cast<float>(i) * 0.27f, x, y, 0.3f, 0.85f);
        }
        uint8_t wtail[160]{};
        const float bloom = 1.0f;
        const float pcol[4] = { 0.9f, 0.5f, 0.1f, 1.0f };
        std::memcpy(wtail + 28, &bloom, 4);
        std::memcpy(wtail + 32, pcol, 16);

        const float cc[4] = { 0, 0, 0, 1 };
        const UINT stride = sizeof(ShipVtx), zero = 0u;
        ctx1->OMSetRenderTargets(1, &rtv_van, dsv);
        ctx1->ClearRenderTargetView(rtv_van, cc);
        ctx1->ClearDepthStencilView(dsv, D3D11_CLEAR_DEPTH, 1.0f, 0);
        ctx1->RSSetState(rs_solid);
        ctx1->OMSetDepthStencilState(dss_opaque, 0);
        ctx1->OMSetBlendState(bs_opaque, nullptr, 0xFFFFFFFFu);
        ctx1->IASetPrimitiveTopology(D3D11_PRIMITIVE_TOPOLOGY_TRIANGLELIST);
        ctx1->IASetInputLayout(il);
        ctx1->IASetVertexBuffers(0, 1, &vb, &stride, &zero);
        ctx1->IASetIndexBuffer(ib, DXGI_FORMAT_R16_UINT, 0);
        ctx1->VSSetShader(wpo_vs, nullptr, 0);
        ctx1->PSSetShader(safe_ps, nullptr, 0);
        ctx1->VSSetConstantBuffers(0, 1, &cb0);
        ctx1->VSSetConstantBuffers(1, 1, &cb1_van);
        ctx1->PSSetConstantBuffers(1, 1, &cb1_van);
        ctx1->VSSetShaderResources(0, 1, &wsrv0);
        ctx1->VSSetSamplers(0, 1, &wsmp);
        for (uint32_t i = 0u; i < kN; ++i) {
            D3D11_MAPPED_SUBRESOURCE ms{};
            CHECK(SUCCEEDED(ctx1->Map(cb1_van, 0, D3D11_MAP_WRITE_DISCARD, 0, &ms)));
            std::memcpy(ms.pData, &wmats[i], 64u);
            std::memcpy(static_cast<uint8_t*>(ms.pData) + 64u, wtail, 160u);
            std::memset(static_cast<uint8_t*>(ms.pData) + 224u, 0, 32u);
            ctx1->Unmap(cb1_van, 0);
            ctx1->DrawIndexed(6u, 0u, 0);
        }

        ctx1->OMSetRenderTargets(1, &rtv_inst, dsv);
        ctx1->ClearRenderTargetView(rtv_inst, cc);
        ctx1->ClearDepthStencilView(dsv, D3D11_CLEAR_DEPTH, 1.0f, 0);
        {
            D3D11_MAPPED_SUBRESOURCE ms{};
            CHECK(SUCCEEDED(ctx1->Map(cb1_van, 0, D3D11_MAP_WRITE_DISCARD, 0, &ms)));
            std::memcpy(ms.pData, &wmats[0], 64u);
            std::memcpy(static_cast<uint8_t*>(ms.pData) + 64u, wtail, 160u);
            std::memset(static_cast<uint8_t*>(ms.pData) + 224u, 0, 32u);
            ctx1->Unmap(cb1_van, 0);
        }
        UploadedMatrixSlice wms{};
        CHECK(wpo_inst.upload_matrices(ctx1, dev, reinterpret_cast<const uint8_t*>(wmats), kN, &wms));
        ID3D11Buffer* wmring = static_cast<ID3D11Buffer*>(wms.ring_buf);
        ctx1->VSSetShader(static_cast<ID3D11VertexShader*>(wpair.inst_vs), nullptr, 0);
        ctx1->VSSetConstantBuffers1(wpair.inst_cb_slot, 1, &wmring, &wms.first_constant, &wms.num_constants);
        ctx1->DrawIndexedInstanced(6u, kN, 0u, 0, 0u);
        ID3D11Buffer* ncb = nullptr;
        ctx1->VSSetConstantBuffers(wpair.inst_cb_slot, 1, &ncb);

        ctx1->CopyResource(rt_stage_van, rt_van);
        ctx1->CopyResource(rt_stage_inst, rt_inst);
        D3D11_MAPPED_SUBRESOURCE mv{}, mi{};
        CHECK(SUCCEEDED(ctx1->Map(rt_stage_van, 0, D3D11_MAP_READ, 0, &mv)));
        CHECK(SUCCEEDED(ctx1->Map(rt_stage_inst, 0, D3D11_MAP_READ, 0, &mi)));
        uint32_t wpo_diff = 0u, wpo_lit = 0u;
        for (uint32_t y = 0u; y < kRTH; ++y) {
            const auto* rv = static_cast<const uint8_t*>(mv.pData) + y * mv.RowPitch;
            const auto* ri = static_cast<const uint8_t*>(mi.pData) + y * mi.RowPitch;
            for (uint32_t x = 0u; x < kRTW; ++x) {
                const uint32_t pv = *reinterpret_cast<const uint32_t*>(rv + x * 4u);
                const uint32_t pi = *reinterpret_cast<const uint32_t*>(ri + x * 4u);
                if (pv != pi) ++wpo_diff;
                if ((pi & 0x00FFFFFFu) != 0u) ++wpo_lit;
            }
        }
        ctx1->Unmap(rt_stage_van, 0);
        ctx1->Unmap(rt_stage_inst, 0);
        std::printf("[WPO-GPU-PARITY] lit_pixels=%u diff_pixels=%u (0 required)\n", wpo_lit, wpo_diff);
        CHECK(wpo_lit > 5000u && wpo_diff == 0u);

        // 8b. End-to-end MeshPipelineCore WPO state equality test:
        //   [tex0, tex1, tex0, neg(-1), tex0, tex1] -> MUST NOT merge across different wpo_tex / -1!
        //   In Segmented D3b mode: tex0(3x) -> 1 DrawIndexedInstanced(3), tex1(2x) -> 1 DrawIndexedInstanced(2), neg(1x) -> 1 DrawIndexed!
        //   In InOrder mode: ZERO merges (all 6 stay DrawIndexed)!
        ProxyStats wpst{};
        ProxyContext1 wpx{ reinterpret_cast<void* const*>(&g_proxy_vtbl), 1, ctx1, &wpst };
        MockGfxCtx wgfx{};
        write_f<std::uintptr_t>(wgfx.bytes, SGfxContextLayout::kD3dDeviceContextOffset, reinterpret_cast<std::uintptr_t>(&wpx));

        MockTexObj tobj0{}, tobj1{};
        write_f<std::uintptr_t>(tobj0.bytes, SGfxTextureObjectLayout::kD3dSrvOffset, reinterpret_cast<std::uintptr_t>(wsrv0));
        write_f<std::uintptr_t>(tobj1.bytes, SGfxTextureObjectLayout::kD3dSrvOffset, reinterpret_cast<std::uintptr_t>(wsrv1));
        MockTexEntry tents[2]{};
        write_f<std::uintptr_t>(tents[0].bytes, SGfxTextureEntryLayout::kGfxTexOffset, reinterpret_cast<std::uintptr_t>(&tobj0));
        write_f<uint8_t>(tents[0].bytes, SGfxTextureEntryLayout::kLoadedFlagOffset, 1u);
        write_f<std::uintptr_t>(tents[1].bytes, SGfxTextureEntryLayout::kGfxTexOffset, reinterpret_cast<std::uintptr_t>(&tobj1));
        write_f<uint8_t>(tents[1].bytes, SGfxTextureEntryLayout::kLoadedFlagOffset, 1u);
        MockTexMgr tmgr{};
        write_f<std::uintptr_t>(tmgr.bytes, SGfxTextureManagerLayout::kEntriesOffset, reinterpret_cast<std::uintptr_t>(tents));
        write_f<int32_t>(tmgr.bytes, SGfxTextureManagerLayout::kCountOffset, 2);

        MockSamplerWrap wsmp_w{};
        write_f<std::uintptr_t>(wsmp_w.bytes, SGfxSamplerStateLayout::kD3dSamplerOffset, reinterpret_cast<std::uintptr_t>(wsmp));
        write_f<uint32_t>(wsmp_w.bytes, SGfxSamplerStateLayout::kSlotIdxOffset, 0u);
        // Real double-indirection array with poisoned sentinel at [1] (regression test for fix3!)
        void* wpo_smp_tbl[2] = { &wsmp_w, reinterpret_cast<void*>(0x000001af22168f78ULL) };

        MockShaderProg wprog{};
        write_f<std::uintptr_t>(wprog.bytes, SGfxShaderProgramLayout::kD3dInputLayoutOffset, reinterpret_cast<std::uintptr_t>(il));
        write_f<std::uintptr_t>(wprog.bytes, SGfxShaderProgramLayout::kD3dVertexShaderOffset, reinterpret_cast<std::uintptr_t>(wpo_vs));
        write_f<std::uintptr_t>(wprog.bytes, SGfxShaderProgramLayout::kD3dPixelShaderOffset, reinterpret_cast<std::uintptr_t>(safe_ps));
        MockStateWrap wbs{}, wds{}, wrs{};
        write_f<std::uintptr_t>(wbs.bytes, SGfxStateObjectWrapperLayout::kD3dStateOffset, reinterpret_cast<std::uintptr_t>(bs_opaque));
        write_f<std::uintptr_t>(wds.bytes, SGfxStateObjectWrapperLayout::kD3dStateOffset, reinterpret_cast<std::uintptr_t>(dss_opaque));
        write_f<std::uintptr_t>(wrs.bytes, SGfxStateObjectWrapperLayout::kD3dStateOffset, reinterpret_cast<std::uintptr_t>(rs_solid));

        MockEffectMgr wem{};
        uint8_t* wep = wem.bytes + SGfxEffectManagerLayout::kEffectTableStartOffset.bytes();
        write_f<std::uintptr_t>(wep, CPdxMeshEffectLayout::kShaderProgOffset, reinterpret_cast<std::uintptr_t>(&wprog));
        write_f<std::uintptr_t>(wep, CPdxMeshEffectLayout::kBlendStateOffset, reinterpret_cast<std::uintptr_t>(&wbs));
        write_f<std::uintptr_t>(wep, CPdxMeshEffectLayout::kDepthStencilStateOffset, reinterpret_cast<std::uintptr_t>(&wds));
        write_f<std::uintptr_t>(wep, CPdxMeshEffectLayout::kRasterizerStateOffset, reinterpret_cast<std::uintptr_t>(&wrs));
        write_f<int32_t>(wep, CPdxMeshEffectLayout::kHasStdTexOffset, 0);
        write_f<int32_t>(wep, CPdxMeshEffectLayout::kHasWpoTexOffset, 1);
        write_f<std::uintptr_t>(wep, CPdxMeshEffectLayout::kWpoSamplerOffset, reinterpret_cast<std::uintptr_t>(wpo_smp_tbl));

        MockBufWrap wvbw{}, wibw{};
        write_f<std::uintptr_t>(wvbw.bytes, SGfxBufferCommonLayout::kD3dBufferOffset, reinterpret_cast<std::uintptr_t>(vb));
        write_f<uint32_t>(wvbw.bytes, SGfxBufferCommonLayout::kStrideOrIndexCountOffset, sizeof(ShipVtx));
        write_f<uint32_t>(wvbw.bytes, SGfxBufferCommonLayout::kVertexCountOffset, 4u);
        write_f<std::uintptr_t>(wibw.bytes, SGfxBufferCommonLayout::kD3dBufferOffset, reinterpret_cast<std::uintptr_t>(ib));
        write_f<uint32_t>(wibw.bytes, SGfxBufferCommonLayout::kStrideOrIndexCountOffset, 6u);
        MockSubmesh wsm{};
        write_f<std::uintptr_t>(wsm.bytes, CPdxMeshSubmeshLayout::kVb0Offset, reinterpret_cast<std::uintptr_t>(&wvbw));
        write_f<std::uintptr_t>(wsm.bytes, CPdxMeshSubmeshLayout::kIbOffset,  reinterpret_cast<std::uintptr_t>(&wibw));
        MockGroupSlice wsmg{};
        write_f<std::uintptr_t>(wsmg.bytes, CPdxMeshGroupSliceLayout::kItemsOffset, reinterpret_cast<std::uintptr_t>(&wsm));
        write_f<int32_t>(wsmg.bytes, CPdxMeshGroupSliceLayout::kCountOffset, 1);
        MockMeshModel wmodel{};
        write_f<std::uintptr_t>(wmodel.bytes, CPdxMeshModelLayout::kSubmeshGroupArrayOffset, reinterpret_cast<std::uintptr_t>(&wsmg));

        MockMatEntry wmat[3]{};
        MockGroupSlice wmg[3]{};
        const int32_t wids[3] = { 0, 1, -1 };
        for (int i = 0; i < 3; ++i) {
            write_f<int32_t>(wmat[i].bytes, CPdxMeshMatEntryLayout::kTexDiffuseOffset, -1);
            write_f<int32_t>(wmat[i].bytes, CPdxMeshMatEntryLayout::kTexNormalOffset, -1);
            write_f<int32_t>(wmat[i].bytes, CPdxMeshMatEntryLayout::kTexSpecularOffset, -1);
            write_f<int32_t>(wmat[i].bytes, CPdxMeshMatEntryLayout::kTexWpoOffset, wids[i]);
            int32_t ei = 0;
            std::memcpy(wmat[i].bytes + CPdxMeshMatEntryLayout::kEffectIdxPass0Offset.bytes() + 4u, &ei, 4u);
            write_f<std::uintptr_t>(wmg[i].bytes, CPdxMeshGroupSliceLayout::kItemsOffset, reinterpret_cast<std::uintptr_t>(&wmat[i]));
            write_f<int32_t>(wmg[i].bytes, CPdxMeshGroupSliceLayout::kCountOffset, 1);
        }

        MockRenderer wrend{};
        write_f<std::uintptr_t>(wrend.bytes, SGfxMeshRendererLayout::kEffectManagerOffset, reinterpret_cast<std::uintptr_t>(&wem));
        write_f<std::uintptr_t>(wrend.bytes, SGfxMeshRendererLayout::kTextureManagerOffset, reinterpret_cast<std::uintptr_t>(&tmgr));
        write_f<std::uintptr_t>(wrend.bytes, SGfxMeshRendererLayout::kRestoreRasterizerStateOffset, reinterpret_cast<std::uintptr_t>(&wrs));
        write_f<std::uintptr_t>(wrend.bytes, SGfxMeshRendererLayout::kRestoreDepthStencilStateOffset, reinterpret_cast<std::uintptr_t>(&wds));

        const int seq[6] = { 0, 1, 0, 2, 0, 1 };
        MockMeshObject wobjs[6]{};
        MockQueueItem  witems[6]{};
        uint8_t wct[144]{}; wct[0] = 0x55;
        for (int i = 0; i < 6; ++i) {
            write_f<int32_t>(wobjs[i].bytes, CPdxMeshObjectLayout::kMatGroupCountOffset, 1);
            write_f<std::uintptr_t>(wobjs[i].bytes, CPdxMeshObjectLayout::kModelOffset, reinterpret_cast<std::uintptr_t>(&wmodel));
            write_f<std::uintptr_t>(wobjs[i].bytes, CPdxMeshObjectLayout::kMatGroupArrayOffset, reinterpret_cast<std::uintptr_t>(&wmg[seq[i]]));
            write_f<std::uintptr_t>(wobjs[i].bytes, CPdxMeshObjectLayout::kCustomB1DataOffset, reinterpret_cast<std::uintptr_t>(wct));
            write_f<int32_t>(wobjs[i].bytes, CPdxMeshObjectLayout::kCustomB1BytesOffset, 144);
            write_f<int32_t>(witems[i].bytes, SGfxMeshQueueItemLayout::kMeshIdxOffset, 0);
            write_f<std::uintptr_t>(witems[i].bytes, SGfxMeshQueueItemLayout::kMeshObjOffset, reinterpret_cast<std::uintptr_t>(&wobjs[i]));
            std::memcpy(witems[i].bytes + SGfxMeshQueueItemLayout::kWorldM00Offset.bytes(), &wmats[i], 64u);
        }

        MeshPipelineCallbacks wcbs{};
        wcbs.orig_update_cb = cb_noop_update_cb;
        wcbs.orig_set_cb = cb_noop_set_cb;
        wcbs.orig_draw_indexed = cb_count_draw_indexed;
        wcbs.set_blend_state = cb_noop_state;
        wcbs.set_ds_state = cb_noop_state;
        wcbs.set_rs_state = cb_noop_state;
        wcbs.set_shader_prog = cb_noop_state;
        wcbs.set_srv = cb_noop_srv;
        wcbs.set_vb = cb_noop_vb;
        wcbs.set_ib = cb_noop_ib;
        wcbs.set_topo = cb_noop_topo;

        MeshPipelineConfig wpcfg{};
        wpcfg.enabled = true;
        wpcfg.allow_z_equal_reorder = true;
        wpcfg.verify_mode = true;
        wpcfg.requested_mode = MeshPipelineMode::Segmented;
        wpcfg.min_batch_items = 1u;
        MeshPipelineCore wpipe;
        wpipe.configure(wpcfg, wcbs);
        wpipe.set_instance_core_override(&wpo_inst);

        MeshPipelineBatchContext wbc{};
        wbc.renderer = &wrend; wbc.gfx_ctx = &wgfx;
        wbc.live_imm_ctx = &wpx; wbc.live_dev = dev;
        wbc.queue_items = witems; wbc.queue_count = 6;
        wbc.pass = 1; wbc.is_trans = 0u; wbc.b0_already_set = true;

        CHECK(wpipe.execute_opaque_batch(wbc));
        const MeshPipelineStats wps = wpipe.stats();
        CHECK(wps.wpo_tex_id_pos_eligible == 5u);
        CHECK(wps.wpo_tex_id_neg_eligible == 1u);
        CHECK(wps.d3d_draw_indexed_instanced_calls == 2u); // tex0(3x) + tex1(2x)
        CHECK(wps.inst_instances_emitted == 5u);
        CHECK(wps.d3d_draw_indexed_calls == 1u);           // neg(-1)(1x) singleton!
        CHECK(wps.d3d_vs_srv_switches == 3u);
        CHECK(wps.verify_mismatches == 0u);
        wpipe.shutdown(false);

        // Strict InOrder WPO: 0 merges because sequence alternates tex0/tex1/tex0/-1/tex0/tex1
        wpcfg.requested_mode = MeshPipelineMode::InOrder;
        wpcfg.allow_z_equal_reorder = false;
        MeshPipelineCore wpipe_in;
        wpipe_in.configure(wpcfg, wcbs);
        wpipe_in.set_instance_core_override(&wpo_inst);
        CHECK(wpipe_in.execute_opaque_batch(wbc));
        const MeshPipelineStats wpi = wpipe_in.stats();
        CHECK(wpi.d3d_draw_indexed_instanced_calls == 0u);
        CHECK(wpi.d3d_draw_indexed_calls == 6u);
        CHECK(wpi.verify_mismatches == 0u);
        wpipe_in.shutdown(false);

        wpo_inst.shutdown(false);
        wsmp->Release();
        wsrv1->Release(); wsrv0->Release();
        wt1->Release(); wt0->Release();
        wpo_vs->Release();
    }

    // 9. REAL RTX 4080 LINKED VS+PS PIXEL-EXACT PARITY:
    //    (a) PixelPdxMeshShip-style PS with dynamic cb1[r0.x + 8] loop (CamLightDir[3])
    //    (b) PixelPdxMeshExtraDimensionalShipUpdated-style PS reading cb1[0..3] (WorldMatrix) directly!
    {
        auto run_linked_gpu_test = [&](const char* label, ID3D11PixelShader* ps_orig, const std::vector<uint8_t>& ps_dxbc) {
            MeshInstanceCore lc;
            MeshInstanceConfig lcfg{};
            lcfg.enabled = true; lcfg.verify_mode = true;
            lcfg.preferred_ring_bytes = 1024u * 1024u; lcfg.verify_gpu_readback_stride = 1u;
            lc.configure(lcfg);
            lc.register_captured_vs(orig_vs, vs5_dxbc.data(), vs5_dxbc.size());
            lc.register_captured_ps(ps_orig, ps_dxbc.data(), ps_dxbc.size());

            ResolvedInstancedPair lp{};
            CHECK(lc.resolve_instanced_pair(dev, orig_vs, ps_orig, &lp));
            CHECK(lp.inst_vs != nullptr && lp.inst_ps != nullptr && lp.ps_uses_cb);

            constexpr uint32_t kN = 8u;
            Mat4 lmats[kN]{};
            for (uint32_t i = 0u; i < kN; ++i) {
                const float x = -0.7f + static_cast<float>(i % 4u) * 0.46f;
                const float y = (i < 4u) ? -0.45f : 0.45f;
                lmats[i] = make_rot_z_trans(static_cast<float>(i) * 0.35f, x, y, 0.2f + 0.05f * static_cast<float>(i), 0.88f);
            }
            // Populate full 224B ShipConstants tail including CamLightDir[3] at offset 128..175
            uint8_t ltail[160]{};
            const float bloom = 1.0f;
            const float pcol[4] = { 0.3f, 0.6f, 0.95f, 1.0f };
            const float ldirs[12] = { 0.5f, 0.5f, 0.7f, 0.0f,  -0.6f, 0.2f, 0.8f, 0.0f,  0.1f, -0.7f, 0.7f, 0.0f };
            std::memcpy(ltail + 28, &bloom, 4);
            std::memcpy(ltail + 32, pcol, 16);
            std::memcpy(ltail + 64, ldirs, 48);

            const float cc[4] = { 0, 0, 0, 1 };
            const UINT stride = sizeof(ShipVtx), zero = 0u;
            ctx1->OMSetRenderTargets(1, &rtv_van, dsv);
            ctx1->ClearRenderTargetView(rtv_van, cc);
            ctx1->ClearDepthStencilView(dsv, D3D11_CLEAR_DEPTH, 1.0f, 0);
            ctx1->RSSetState(rs_solid);
            ctx1->OMSetDepthStencilState(dss_opaque, 0);
            ctx1->OMSetBlendState(bs_opaque, nullptr, 0xFFFFFFFFu);
            ctx1->IASetPrimitiveTopology(D3D11_PRIMITIVE_TOPOLOGY_TRIANGLELIST);
            ctx1->IASetInputLayout(il);
            ctx1->IASetVertexBuffers(0, 1, &vb, &stride, &zero);
            ctx1->IASetIndexBuffer(ib, DXGI_FORMAT_R16_UINT, 0);
            ctx1->VSSetShader(orig_vs, nullptr, 0);
            ctx1->PSSetShader(ps_orig, nullptr, 0);
            ctx1->VSSetConstantBuffers(0, 1, &cb0);
            ctx1->VSSetConstantBuffers(1, 1, &cb1_van);
            ctx1->PSSetConstantBuffers(1, 1, &cb1_van);
            for (uint32_t i = 0u; i < kN; ++i) {
                D3D11_MAPPED_SUBRESOURCE ms{};
                CHECK(SUCCEEDED(ctx1->Map(cb1_van, 0, D3D11_MAP_WRITE_DISCARD, 0, &ms)));
                std::memcpy(ms.pData, &lmats[i], 64u);
                std::memcpy(static_cast<uint8_t*>(ms.pData) + 64u, ltail, 160u);
                std::memset(static_cast<uint8_t*>(ms.pData) + 224u, 0, 32u);
                ctx1->Unmap(cb1_van, 0);
                ctx1->DrawIndexed(6u, 0u, 0);
            }

            ctx1->OMSetRenderTargets(1, &rtv_inst, dsv);
            ctx1->ClearRenderTargetView(rtv_inst, cc);
            ctx1->ClearDepthStencilView(dsv, D3D11_CLEAR_DEPTH, 1.0f, 0);
            {
                D3D11_MAPPED_SUBRESOURCE ms{};
                CHECK(SUCCEEDED(ctx1->Map(cb1_van, 0, D3D11_MAP_WRITE_DISCARD, 0, &ms)));
                std::memcpy(ms.pData, &lmats[0], 64u);
                std::memcpy(static_cast<uint8_t*>(ms.pData) + 64u, ltail, 160u);
                std::memset(static_cast<uint8_t*>(ms.pData) + 224u, 0, 32u);
                ctx1->Unmap(cb1_van, 0);
            }
            UploadedMatrixSlice lms{};
            CHECK(lc.upload_matrices(ctx1, dev, reinterpret_cast<const uint8_t*>(lmats), kN, &lms));
            ID3D11Buffer* lmring = static_cast<ID3D11Buffer*>(lms.ring_buf);
            ctx1->VSSetShader(static_cast<ID3D11VertexShader*>(lp.inst_vs), nullptr, 0);
            ctx1->PSSetShader(static_cast<ID3D11PixelShader*>(lp.inst_ps), nullptr, 0);
            ctx1->VSSetConstantBuffers1(lp.inst_cb_slot, 1, &lmring, &lms.first_constant, &lms.num_constants);
            ctx1->PSSetConstantBuffers1(lp.inst_cb_slot, 1, &lmring, &lms.first_constant, &lms.num_constants);
            lc.verify_and_record_instanced_draw(ctx1, ctx1, lms, lp.inst_cb_slot, lp.ps_uses_cb, reinterpret_cast<const uint8_t*>(lmats), true);
            ctx1->DrawIndexedInstanced(6u, kN, 0u, 0, 0u);
            ID3D11Buffer* ncb = nullptr;
            ctx1->VSSetConstantBuffers(lp.inst_cb_slot, 1, &ncb);
            ctx1->PSSetConstantBuffers(lp.inst_cb_slot, 1, &ncb);

            ctx1->CopyResource(rt_stage_van, rt_van);
            ctx1->CopyResource(rt_stage_inst, rt_inst);
            D3D11_MAPPED_SUBRESOURCE mv{}, mi{};
            CHECK(SUCCEEDED(ctx1->Map(rt_stage_van, 0, D3D11_MAP_READ, 0, &mv)));
            CHECK(SUCCEEDED(ctx1->Map(rt_stage_inst, 0, D3D11_MAP_READ, 0, &mi)));
            uint32_t diff = 0u, lit = 0u;
            for (uint32_t y = 0u; y < kRTH; ++y) {
                const auto* rv = static_cast<const uint8_t*>(mv.pData) + y * mv.RowPitch;
                const auto* ri = static_cast<const uint8_t*>(mi.pData) + y * mi.RowPitch;
                for (uint32_t x = 0u; x < kRTW; ++x) {
                    const uint32_t pv = *reinterpret_cast<const uint32_t*>(rv + x * 4u);
                    const uint32_t pi = *reinterpret_cast<const uint32_t*>(ri + x * 4u);
                    if (pv != pi) ++diff;
                    if ((pi & 0x00FFFFFFu) != 0u) ++lit;
                }
            }
            ctx1->Unmap(rt_stage_van, 0);
            ctx1->Unmap(rt_stage_inst, 0);
            std::printf("[LINKED-%s] lit_pixels=%u diff_pixels=%u (0 required)\n", label, lit, diff);
            CHECK(lit > 5000u && diff == 0u);
            CHECK(lc.stats().verify_ps_cb_slot_checks == 1u);
            CHECK(lc.stats().verify_mismatches == 0u);
            lc.shutdown(false);
        };
        run_linked_gpu_test("SHIP_DYN_CB1", ship_dyn_ps, ps_ship_dyn_dxbc);
        run_linked_gpu_test("EXTRADIM_WORLD", ed_ps, ps_ed_dxbc);
    }

    // Cleanup D3D11 objects
    rs_solid->Release();
    dss_opaque->Release();
    bs_blend->Release();
    bs_opaque->Release();
    dsv->Release();
    ds_tex->Release();
    rtv_inst->Release();
    rtv_van->Release();
    rt_stage_inst->Release();
    rt_stage_van->Release();
    rt_inst->Release();
    rt_van->Release();
    cb1_van->Release();
    cb0->Release();
    ib->Release();
    vb->Release();
    il->Release();
    ship_dyn_ps->Release();
    ed_ps->Release();
    safe_ps->Release();
    orig_vs_neg->Release();
    orig_vs4->Release();
    orig_vs->Release();
    ctx1->Release();
    raw_ctx->Release();
    dev->Release();
    FreeLibrary(mod_d3d11);
    FreeLibrary(mod_d3dc);

    std::printf("[SUMMARY] test_mesh_instance: checks=%d fails=%d\n", g_checks, g_fails);
    return (g_fails == 0) ? 0 : 1;
}
