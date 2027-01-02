#pragma once

// ============================================================================
// Render Pipeline V2 — Pure COM D3D11 / D3D11.1 Win64 ABI Interface
// Path: mt/src/render_v2/schema/rv2_d3d11_com.h
//
// STRICT PE IMPORT HYGIENE:
//   - ZERO #include <d3d11*.h>, <dxgi*.h>, <d3dcompiler*.h>, <wrl*.h>.
//   - ZERO static linkage to d3d11.lib, dxgi.lib, d3dcompiler.lib, dxguid.lib.
//   - Exact Win64 COM vtable slot indices verified against Windows SDK d3d11.h
//     and d3d11_1.h (ID3D11Device: 43 slots, ID3D11DeviceContext: 115 slots).
//   - Runtime shaders are loaded purely from precompiled embedded DXBC blobs
//     via Rv2DxbcBlobView + ID3D11Device::Create*Shader.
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

namespace mts::rv2::com {

// ============================================================================
// D3D11 / DXGI Constants & Inline GUIDs (0 dxguid.lib dependency)
// ============================================================================

// MIDL_INTERFACE("bb2c6faa-b5fb-4082-8e6b-388b8cfa90e1") ID3D11DeviceContext1
inline constexpr GUID kIID_ID3D11DeviceContext1 = {
    0xbb2c6faau, 0xb5fbu, 0x4082u,
    { 0x8eu, 0x6bu, 0x38u, 0x8bu, 0x8cu, 0xfau, 0x90u, 0xe1u }
};

namespace d3d {

// D3D_FEATURE_LEVEL
inline constexpr uint32_t kFeatureLevel11_0 = 0xb000u;
inline constexpr uint32_t kFeatureLevel11_1 = 0xb100u;

// D3D11_USAGE
inline constexpr uint32_t kUsageDefault   = 0u;
inline constexpr uint32_t kUsageImmutable = 1u;
inline constexpr uint32_t kUsageDynamic   = 2u;
inline constexpr uint32_t kUsageStaging   = 3u;

// D3D11_BIND_FLAG
inline constexpr uint32_t kBindVertexBuffer    = 0x01u;
inline constexpr uint32_t kBindIndexBuffer     = 0x02u;
inline constexpr uint32_t kBindConstantBuffer  = 0x04u;
inline constexpr uint32_t kBindShaderResource  = 0x08u;
inline constexpr uint32_t kBindStreamOutput    = 0x10u;
inline constexpr uint32_t kBindRenderTarget    = 0x20u;
inline constexpr uint32_t kBindDepthStencil    = 0x40u;
inline constexpr uint32_t kBindUnorderedAccess = 0x80u;

// D3D11_CPU_ACCESS_FLAG
inline constexpr uint32_t kCpuAccessWrite = 0x10000u;
inline constexpr uint32_t kCpuAccessRead  = 0x20000u;

// D3D11_RESOURCE_MISC_FLAG
inline constexpr uint32_t kMiscDrawIndirectArgs    = 0x10u;
inline constexpr uint32_t kMiscBufferAllowRawViews = 0x20u;
inline constexpr uint32_t kMiscBufferStructured    = 0x40u;

// D3D11_MAP
inline constexpr uint32_t kMapRead             = 1u;
inline constexpr uint32_t kMapWrite            = 2u;
inline constexpr uint32_t kMapReadWrite        = 3u;
inline constexpr uint32_t kMapWriteDiscard     = 4u;
inline constexpr uint32_t kMapWriteNoOverwrite = 5u;

// D3D11_SRV_DIMENSION / D3D11_UAV_DIMENSION
inline constexpr uint32_t kSrvDimBuffer   = 1u;
inline constexpr uint32_t kSrvDimBufferEx = 11u;
inline constexpr uint32_t kUavDimBuffer   = 1u;

// D3D11_BUFFEREX_SRV_FLAG / D3D11_BUFFER_UAV_FLAG
inline constexpr uint32_t kBufferExSrvFlagRaw   = 0x1u;
inline constexpr uint32_t kBufferUavFlagRaw     = 0x1u;
inline constexpr uint32_t kBufferUavFlagAppend  = 0x2u;
inline constexpr uint32_t kBufferUavFlagCounter = 0x4u;

// DXGI_FORMAT
inline constexpr uint32_t kFmtUnknown           = 0u;
inline constexpr uint32_t kFmtR32G32B32A32Float = 2u;
inline constexpr uint32_t kFmtR32G32B32Float    = 6u;
inline constexpr uint32_t kFmtR32G32Float       = 16u;
inline constexpr uint32_t kFmtR8G8B8A8Unorm     = 28u;
inline constexpr uint32_t kFmtR32Typeless       = 39u;
inline constexpr uint32_t kFmtR32Float          = 41u;
inline constexpr uint32_t kFmtR32Uint           = 42u;
inline constexpr uint32_t kFmtR16Uint           = 57u;

// D3D11_PRIMITIVE_TOPOLOGY
inline constexpr uint32_t kTopoTriangleList  = 4u;
inline constexpr uint32_t kTopoTriangleStrip = 5u;

// D3D11_FEATURE
inline constexpr uint32_t kFeatureThreading    = 0u;
inline constexpr uint32_t kFeatureD3d11Options = 5u;

// D3D11_DEVICE_CONTEXT_TYPE
inline constexpr uint32_t kContextImmediate = 0u;
inline constexpr uint32_t kContextDeferred  = 1u;

// D3D11_QUERY / D3D11_ASYNC_GETDATA_FLAG
inline constexpr uint32_t kQueryEvent             = 0u;
inline constexpr uint32_t kQueryTimestamp         = 2u;
inline constexpr uint32_t kQueryTimestampDisjoint = 3u;
inline constexpr uint32_t kGetDataDoNotFlush      = 0x1u;

// D3D11_BLEND / D3D11_BLEND_OP / D3D11_COMPARISON_FUNC / D3D11_DEPTH_WRITE_MASK
inline constexpr uint32_t kBlendZero          = 1u;
inline constexpr uint32_t kBlendOne           = 2u;
inline constexpr uint32_t kBlendSrcAlpha      = 5u;
inline constexpr uint32_t kBlendInvSrcAlpha   = 6u;
inline constexpr uint32_t kBlendOpAdd         = 1u;
inline constexpr uint32_t kDepthWriteZero     = 0u;
inline constexpr uint32_t kDepthWriteAll      = 1u;
inline constexpr uint32_t kCompLess           = 2u;
inline constexpr uint32_t kCompLessEqual      = 4u;
inline constexpr uint32_t kCompGreaterEqual   = 7u;
inline constexpr uint32_t kColorWriteAll      = 0xFu;

// D3D11_INPUT_CLASSIFICATION
inline constexpr uint32_t kInputPerVertexData   = 0u;
inline constexpr uint32_t kInputPerInstanceData = 1u;

// DXGI Device-Removed / Reset HRESULTs
inline constexpr HRESULT kHrDeviceRemoved = static_cast<HRESULT>(0x887A0005u);
inline constexpr HRESULT kHrDeviceHung    = static_cast<HRESULT>(0x887A0006u);
inline constexpr HRESULT kHrDeviceReset   = static_cast<HRESULT>(0x887A0007u);

// Exact Win64 COM Vtable Slot Indices (cross-checked against <d3d11_1.h>)
inline constexpr size_t kVtQueryInterface                    = 0u;
inline constexpr size_t kVtAddRef                            = 1u;
inline constexpr size_t kVtRelease                           = 2u;

inline constexpr size_t kVtDevCreateBuffer                   = 3u;
inline constexpr size_t kVtDevCreateShaderResourceView       = 7u;
inline constexpr size_t kVtDevCreateUnorderedAccessView      = 8u;
inline constexpr size_t kVtDevCreateInputLayout              = 11u;
inline constexpr size_t kVtDevCreateVertexShader             = 12u;
inline constexpr size_t kVtDevCreatePixelShader              = 15u;
inline constexpr size_t kVtDevCreateComputeShader            = 18u;
inline constexpr size_t kVtDevCreateBlendState               = 20u;
inline constexpr size_t kVtDevCreateDepthStencilState        = 21u;
inline constexpr size_t kVtDevCreateRasterizerState          = 22u;
inline constexpr size_t kVtDevCreateQuery                    = 24u;
inline constexpr size_t kVtDevCreateDeferredContext          = 27u;
inline constexpr size_t kVtDevCheckFeatureSupport            = 33u;
inline constexpr size_t kVtDevGetFeatureLevel                = 37u;
inline constexpr size_t kVtDevGetDeviceRemovedReason         = 39u;
inline constexpr size_t kVtDevGetImmediateContext            = 40u;

inline constexpr size_t kVtCtxGetDevice                      = 3u;
inline constexpr size_t kVtCtxVSSetConstantBuffers           = 7u;
inline constexpr size_t kVtCtxPSSetShaderResources           = 8u;
inline constexpr size_t kVtCtxPSSetShader                    = 9u;
inline constexpr size_t kVtCtxPSSetSamplers                  = 10u;
inline constexpr size_t kVtCtxVSSetShader                    = 11u;
inline constexpr size_t kVtCtxDrawIndexed                    = 12u;
inline constexpr size_t kVtCtxDraw                           = 13u;
inline constexpr size_t kVtCtxMap                            = 14u;
inline constexpr size_t kVtCtxUnmap                          = 15u;
inline constexpr size_t kVtCtxPSSetConstantBuffers           = 16u;
inline constexpr size_t kVtCtxIASetInputLayout               = 17u;
inline constexpr size_t kVtCtxIASetVertexBuffers             = 18u;
inline constexpr size_t kVtCtxIASetIndexBuffer               = 19u;
inline constexpr size_t kVtCtxDrawIndexedInstanced           = 20u;
inline constexpr size_t kVtCtxDrawInstanced                  = 21u;
inline constexpr size_t kVtCtxIASetPrimitiveTopology         = 24u;
inline constexpr size_t kVtCtxVSSetShaderResources           = 25u;
inline constexpr size_t kVtCtxVSSetSamplers                  = 26u;
inline constexpr size_t kVtCtxBegin                          = 27u;
inline constexpr size_t kVtCtxEnd                            = 28u;
inline constexpr size_t kVtCtxGetData                        = 29u;
inline constexpr size_t kVtCtxOMSetRenderTargets             = 33u;
inline constexpr size_t kVtCtxOMSetBlendState                = 35u;
inline constexpr size_t kVtCtxOMSetDepthStencilState         = 36u;
inline constexpr size_t kVtCtxDrawIndexedInstancedIndirect   = 39u;
inline constexpr size_t kVtCtxDrawInstancedIndirect          = 40u;
inline constexpr size_t kVtCtxDispatch                       = 41u;
inline constexpr size_t kVtCtxDispatchIndirect               = 42u;
inline constexpr size_t kVtCtxRSSetState                     = 43u;
inline constexpr size_t kVtCtxRSSetViewports                 = 44u;
inline constexpr size_t kVtCtxRSSetScissorRects              = 45u;
inline constexpr size_t kVtCtxCopySubresourceRegion          = 46u;
inline constexpr size_t kVtCtxCopyResource                   = 47u;
inline constexpr size_t kVtCtxUpdateSubresource              = 48u;
inline constexpr size_t kVtCtxCopyStructureCount             = 49u;
inline constexpr size_t kVtCtxClearUnorderedAccessViewUint   = 51u;
inline constexpr size_t kVtCtxExecuteCommandList             = 58u;
inline constexpr size_t kVtCtxCSSetShaderResources           = 67u;
inline constexpr size_t kVtCtxCSSetUnorderedAccessViews      = 68u;
inline constexpr size_t kVtCtxCSSetShader                    = 69u;
inline constexpr size_t kVtCtxCSSetSamplers                  = 70u;
inline constexpr size_t kVtCtxCSSetConstantBuffers           = 71u;
inline constexpr size_t kVtCtxVSGetConstantBuffers           = 72u;
inline constexpr size_t kVtCtxPSGetShaderResources           = 73u;
inline constexpr size_t kVtCtxPSGetShader                    = 74u;
inline constexpr size_t kVtCtxPSGetSamplers                  = 75u;
inline constexpr size_t kVtCtxVSGetShader                    = 76u;
inline constexpr size_t kVtCtxPSGetConstantBuffers           = 77u;
inline constexpr size_t kVtCtxIAGetInputLayout               = 78u;
inline constexpr size_t kVtCtxIAGetVertexBuffers             = 79u;
inline constexpr size_t kVtCtxIAGetIndexBuffer               = 80u;
inline constexpr size_t kVtCtxIAGetPrimitiveTopology         = 83u;
inline constexpr size_t kVtCtxVSGetShaderResources           = 84u;
inline constexpr size_t kVtCtxVSGetSamplers                  = 85u;
inline constexpr size_t kVtCtxOMGetRenderTargets             = 89u;
inline constexpr size_t kVtCtxOMGetBlendState                = 91u;
inline constexpr size_t kVtCtxOMGetDepthStencilState         = 92u;
inline constexpr size_t kVtCtxRSGetState                     = 94u;
inline constexpr size_t kVtCtxRSGetViewports                 = 95u;
inline constexpr size_t kVtCtxRSGetScissorRects              = 96u;
inline constexpr size_t kVtCtxCSGetShaderResources           = 105u;
inline constexpr size_t kVtCtxCSGetUnorderedAccessViews      = 106u;
inline constexpr size_t kVtCtxCSGetShader                    = 107u;
inline constexpr size_t kVtCtxCSGetConstantBuffers           = 109u;
inline constexpr size_t kVtCtxClearState                     = 110u;
inline constexpr size_t kVtCtxFlush                          = 111u;
inline constexpr size_t kVtCtxGetType                        = 112u;
inline constexpr size_t kVtCtxFinishCommandList              = 114u;

inline constexpr size_t kVtCtx1VSSetConstantBuffers1         = 119u;
inline constexpr size_t kVtCtx1PSSetConstantBuffers1         = 123u;

} // namespace d3d

// ============================================================================
// Exact Binary-Compatible D3D11 Descriptor Structs
// ============================================================================

struct Rv2BufferDesc {
    uint32_t ByteWidth           = 0u;
    uint32_t Usage               = 0u;
    uint32_t BindFlags           = 0u;
    uint32_t CPUAccessFlags      = 0u;
    uint32_t MiscFlags           = 0u;
    uint32_t StructureByteStride = 0u;
};
static_assert(sizeof(Rv2BufferDesc) == 24);

struct Rv2SubresourceData {
    const void* pSysMem          = nullptr;
    uint32_t    SysMemPitch      = 0u;
    uint32_t    SysMemSlicePitch = 0u;
};
static_assert(sizeof(Rv2SubresourceData) == 16);

struct Rv2MappedSubresource {
    void*    pData      = nullptr;
    uint32_t RowPitch   = 0u;
    uint32_t DepthPitch = 0u;
};
static_assert(sizeof(Rv2MappedSubresource) == 16);

struct Rv2Box {
    uint32_t left   = 0u;
    uint32_t top    = 0u;
    uint32_t front  = 0u;
    uint32_t right  = 0u;
    uint32_t bottom = 1u;
    uint32_t back   = 1u;
};
static_assert(sizeof(Rv2Box) == 24);

struct Rv2SrvBuffer {
    uint32_t FirstElement = 0u;
    uint32_t NumElements  = 0u;
};

struct Rv2SrvBufferEx {
    uint32_t FirstElement = 0u;
    uint32_t NumElements  = 0u;
    uint32_t Flags        = 0u;
};

struct Rv2SrvDesc {
    uint32_t Format        = 0u;
    uint32_t ViewDimension = 0u;
    union {
        Rv2SrvBuffer   Buffer;
        Rv2SrvBufferEx BufferEx;
        uint32_t       raw_words[4];
    };
};
static_assert(sizeof(Rv2SrvDesc) == 24);

struct Rv2UavBuffer {
    uint32_t FirstElement = 0u;
    uint32_t NumElements  = 0u;
    uint32_t Flags        = 0u;
};

struct Rv2UavDesc {
    uint32_t Format        = 0u;
    uint32_t ViewDimension = 0u;
    union {
        Rv2UavBuffer Buffer;
        uint32_t     raw_words[3];
    };
};
static_assert(sizeof(Rv2UavDesc) == 20);

struct Rv2InputElementDesc {
    const char* SemanticName         = nullptr;
    uint32_t    SemanticIndex        = 0u;
    uint32_t    Format               = 0u;
    uint32_t    InputSlot            = 0u;
    uint32_t    AlignedByteOffset    = 0u;
    uint32_t    InputSlotClass       = 0u;
    uint32_t    InstanceDataStepRate = 0u;
};
static_assert(sizeof(Rv2InputElementDesc) == 32);

struct Rv2RenderTargetBlendDesc {
    int32_t  BlendEnable           = 0;
    uint32_t SrcBlend              = d3d::kBlendOne;
    uint32_t DestBlend             = d3d::kBlendZero;
    uint32_t BlendOp               = d3d::kBlendOpAdd;
    uint32_t SrcBlendAlpha         = d3d::kBlendOne;
    uint32_t DestBlendAlpha        = d3d::kBlendZero;
    uint32_t BlendOpAlpha          = d3d::kBlendOpAdd;
    uint8_t  RenderTargetWriteMask = static_cast<uint8_t>(d3d::kColorWriteAll);
};
static_assert(sizeof(Rv2RenderTargetBlendDesc) == 32);

struct Rv2BlendDesc {
    int32_t                  AlphaToCoverageEnable  = 0;
    int32_t                  IndependentBlendEnable = 0;
    Rv2RenderTargetBlendDesc RenderTarget[8]{};
};
static_assert(sizeof(Rv2BlendDesc) == 264);

struct Rv2DepthStencilOpDesc {
    uint32_t StencilFailOp      = 1u; // KEEP
    uint32_t StencilDepthFailOp = 1u; // KEEP
    uint32_t StencilPassOp      = 1u; // KEEP
    uint32_t StencilFunc        = 8u; // ALWAYS
};
static_assert(sizeof(Rv2DepthStencilOpDesc) == 16);

struct Rv2DepthStencilDesc {
    int32_t               DepthEnable      = 1;
    uint32_t              DepthWriteMask   = d3d::kDepthWriteAll;
    uint32_t              DepthFunc        = d3d::kCompLess;
    int32_t               StencilEnable    = 0;
    uint8_t               StencilReadMask  = 0xFFu;
    uint8_t               StencilWriteMask = 0xFFu;
    Rv2DepthStencilOpDesc FrontFace{};
    Rv2DepthStencilOpDesc BackFace{};
};
static_assert(sizeof(Rv2DepthStencilDesc) == 52);

struct Rv2RasterizerDesc {
    uint32_t FillMode              = 3u; // SOLID
    uint32_t CullMode              = 3u; // BACK
    int32_t  FrontCounterClockwise = 0;
    int32_t  DepthBias             = 0;
    float    DepthBiasClamp        = 0.0f;
    float    SlopeScaledDepthBias  = 0.0f;
    int32_t  DepthClipEnable       = 1;
    int32_t  ScissorEnable         = 0;
    int32_t  MultisampleEnable     = 0;
    int32_t  AntialiasedLineEnable = 0;
};
static_assert(sizeof(Rv2RasterizerDesc) == 40);

struct Rv2Viewport {
    float TopLeftX = 0.0f;
    float TopLeftY = 0.0f;
    float Width    = 0.0f;
    float Height   = 0.0f;
    float MinDepth = 0.0f;
    float MaxDepth = 1.0f;
};
static_assert(sizeof(Rv2Viewport) == 24);

using Rv2Rect = RECT;
static_assert(sizeof(Rv2Rect) == 16);

struct Rv2QueryDesc {
    uint32_t Query     = 0u;
    uint32_t MiscFlags = 0u;
};
static_assert(sizeof(Rv2QueryDesc) == 8);

struct Rv2QueryDataTimestampDisjoint {
    uint64_t Frequency = 0u;
    int32_t  Disjoint  = 0;
};
static_assert(sizeof(Rv2QueryDataTimestampDisjoint) == 16);

struct Rv2FeatureDataThreading {
    int32_t DriverConcurrentCreates = 0;
    int32_t DriverCommandLists      = 0;
};
static_assert(sizeof(Rv2FeatureDataThreading) == 8);

struct Rv2FeatureDataD3d11Options {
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
static_assert(sizeof(Rv2FeatureDataD3d11Options) == 56);

// ============================================================================
// Pure COM Opaque Object Handles & Vtable Dispatch Helpers
// ============================================================================

struct Rv2IUnknownVtbl {
    HRESULT (STDMETHODCALLTYPE* QueryInterface)(void* self, const GUID* riid, void** ppv);
    ULONG   (STDMETHODCALLTYPE* AddRef)(void* self);
    ULONG   (STDMETHODCALLTYPE* Release)(void* self);
};

struct Rv2IUnknown {
    const Rv2IUnknownVtbl* lpVtbl;
};

struct Rv2ID3D11Resource           : Rv2IUnknown {};
struct Rv2ID3D11Buffer             : Rv2ID3D11Resource {};
struct Rv2ID3D11ShaderResourceView : Rv2IUnknown {};
struct Rv2ID3D11UnorderedAccessView: Rv2IUnknown {};
struct Rv2ID3D11RenderTargetView   : Rv2IUnknown {};
struct Rv2ID3D11DepthStencilView   : Rv2IUnknown {};
struct Rv2ID3D11VertexShader       : Rv2IUnknown {};
struct Rv2ID3D11PixelShader        : Rv2IUnknown {};
struct Rv2ID3D11ComputeShader      : Rv2IUnknown {};
struct Rv2ID3D11InputLayout        : Rv2IUnknown {};
struct Rv2ID3D11BlendState         : Rv2IUnknown {};
struct Rv2ID3D11DepthStencilState  : Rv2IUnknown {};
struct Rv2ID3D11RasterizerState    : Rv2IUnknown {};
struct Rv2ID3D11SamplerState       : Rv2IUnknown {};
struct Rv2ID3D11CommandList        : Rv2IUnknown {};
struct Rv2ID3D11Query              : Rv2IUnknown {};

// Exact 43-slot ID3D11Device vtable
struct Rv2ID3D11DeviceVtbl {
    HRESULT  (STDMETHODCALLTYPE* QueryInterface)(void*, const GUID*, void**);                                              // 0
    ULONG    (STDMETHODCALLTYPE* AddRef)(void*);                                                                           // 1
    ULONG    (STDMETHODCALLTYPE* Release)(void*);                                                                          // 2
    HRESULT  (STDMETHODCALLTYPE* CreateBuffer)(void*, const Rv2BufferDesc*, const Rv2SubresourceData*, Rv2ID3D11Buffer**); // 3
    void*    reserved_04_06[3];                                                                                            // 4..6
    HRESULT  (STDMETHODCALLTYPE* CreateShaderResourceView)(void*, Rv2ID3D11Resource*, const Rv2SrvDesc*, Rv2ID3D11ShaderResourceView**); // 7
    HRESULT  (STDMETHODCALLTYPE* CreateUnorderedAccessView)(void*, Rv2ID3D11Resource*, const Rv2UavDesc*, Rv2ID3D11UnorderedAccessView**); // 8
    void*    reserved_09_10[2];                                                                                            // 9..10
    HRESULT  (STDMETHODCALLTYPE* CreateInputLayout)(void*, const Rv2InputElementDesc*, uint32_t, const void*, size_t, Rv2ID3D11InputLayout**); // 11
    HRESULT  (STDMETHODCALLTYPE* CreateVertexShader)(void*, const void*, size_t, void*, Rv2ID3D11VertexShader**);          // 12
    void*    reserved_13_14[2];                                                                                            // 13..14
    HRESULT  (STDMETHODCALLTYPE* CreatePixelShader)(void*, const void*, size_t, void*, Rv2ID3D11PixelShader**);            // 15
    void*    reserved_16_17[2];                                                                                            // 16..17
    HRESULT  (STDMETHODCALLTYPE* CreateComputeShader)(void*, const void*, size_t, void*, Rv2ID3D11ComputeShader**);        // 18
    void*    reserved_19;                                                                                                  // 19
    HRESULT  (STDMETHODCALLTYPE* CreateBlendState)(void*, const Rv2BlendDesc*, Rv2ID3D11BlendState**);                     // 20
    HRESULT  (STDMETHODCALLTYPE* CreateDepthStencilState)(void*, const Rv2DepthStencilDesc*, Rv2ID3D11DepthStencilState**);// 21
    HRESULT  (STDMETHODCALLTYPE* CreateRasterizerState)(void*, const Rv2RasterizerDesc*, Rv2ID3D11RasterizerState**);      // 22
    void*    reserved_23;                                                                                                  // 23
    HRESULT  (STDMETHODCALLTYPE* CreateQuery)(void*, const Rv2QueryDesc*, Rv2ID3D11Query**);                               // 24
    void*    reserved_25_26[2];                                                                                            // 25..26
    HRESULT  (STDMETHODCALLTYPE* CreateDeferredContext)(void*, uint32_t, struct Rv2ID3D11DeviceContext**);                 // 27
    void*    reserved_28_32[5];                                                                                            // 28..32
    HRESULT  (STDMETHODCALLTYPE* CheckFeatureSupport)(void*, uint32_t, void*, uint32_t);                                   // 33
    void*    reserved_34_36[3];                                                                                            // 34..36
    uint32_t (STDMETHODCALLTYPE* GetFeatureLevel)(void*);                                                                  // 37
    uint32_t (STDMETHODCALLTYPE* GetCreationFlags)(void*);                                                                 // 38
    HRESULT  (STDMETHODCALLTYPE* GetDeviceRemovedReason)(void*);                                                           // 39
    void     (STDMETHODCALLTYPE* GetImmediateContext)(void*, struct Rv2ID3D11DeviceContext**);                             // 40
    HRESULT  (STDMETHODCALLTYPE* SetExceptionMode)(void*, uint32_t);                                                       // 41
    uint32_t (STDMETHODCALLTYPE* GetExceptionMode)(void*);                                                                 // 42
};
static_assert(sizeof(Rv2ID3D11DeviceVtbl) == 43u * sizeof(void*));

struct Rv2ID3D11Device {
    const Rv2ID3D11DeviceVtbl* lpVtbl;
};

// Exact 115-slot ID3D11DeviceContext vtable
struct Rv2ID3D11DeviceContextVtbl {
    HRESULT  (STDMETHODCALLTYPE* QueryInterface)(void*, const GUID*, void**);                                              // 0
    ULONG    (STDMETHODCALLTYPE* AddRef)(void*);                                                                           // 1
    ULONG    (STDMETHODCALLTYPE* Release)(void*);                                                                          // 2
    void     (STDMETHODCALLTYPE* GetDevice)(void*, Rv2ID3D11Device**);                                                     // 3
    void*    reserved_04_06[3];                                                                                            // 4..6
    void     (STDMETHODCALLTYPE* VSSetConstantBuffers)(void*, uint32_t, uint32_t, Rv2ID3D11Buffer* const*);                // 7
    void     (STDMETHODCALLTYPE* PSSetShaderResources)(void*, uint32_t, uint32_t, Rv2ID3D11ShaderResourceView* const*);    // 8
    void     (STDMETHODCALLTYPE* PSSetShader)(void*, Rv2ID3D11PixelShader*, void* const*, uint32_t);                       // 9
    void     (STDMETHODCALLTYPE* PSSetSamplers)(void*, uint32_t, uint32_t, Rv2ID3D11SamplerState* const*);                 // 10
    void     (STDMETHODCALLTYPE* VSSetShader)(void*, Rv2ID3D11VertexShader*, void* const*, uint32_t);                      // 11
    void     (STDMETHODCALLTYPE* DrawIndexed)(void*, uint32_t, uint32_t, int32_t);                                         // 12
    void     (STDMETHODCALLTYPE* Draw)(void*, uint32_t, uint32_t);                                                         // 13
    HRESULT  (STDMETHODCALLTYPE* Map)(void*, Rv2ID3D11Resource*, uint32_t, uint32_t, uint32_t, Rv2MappedSubresource*);     // 14
    void     (STDMETHODCALLTYPE* Unmap)(void*, Rv2ID3D11Resource*, uint32_t);                                              // 15
    void     (STDMETHODCALLTYPE* PSSetConstantBuffers)(void*, uint32_t, uint32_t, Rv2ID3D11Buffer* const*);                // 16
    void     (STDMETHODCALLTYPE* IASetInputLayout)(void*, Rv2ID3D11InputLayout*);                                          // 17
    void     (STDMETHODCALLTYPE* IASetVertexBuffers)(void*, uint32_t, uint32_t, Rv2ID3D11Buffer* const*, const uint32_t*, const uint32_t*); // 18
    void     (STDMETHODCALLTYPE* IASetIndexBuffer)(void*, Rv2ID3D11Buffer*, uint32_t, uint32_t);                           // 19
    void     (STDMETHODCALLTYPE* DrawIndexedInstanced)(void*, uint32_t, uint32_t, uint32_t, int32_t, uint32_t);            // 20
    void     (STDMETHODCALLTYPE* DrawInstanced)(void*, uint32_t, uint32_t, uint32_t, uint32_t);                            // 21
    void*    reserved_22_23[2];                                                                                            // 22..23
    void     (STDMETHODCALLTYPE* IASetPrimitiveTopology)(void*, uint32_t);                                                 // 24
    void     (STDMETHODCALLTYPE* VSSetShaderResources)(void*, uint32_t, uint32_t, Rv2ID3D11ShaderResourceView* const*);    // 25
    void     (STDMETHODCALLTYPE* VSSetSamplers)(void*, uint32_t, uint32_t, Rv2ID3D11SamplerState* const*);                 // 26
    void     (STDMETHODCALLTYPE* Begin)(void*, Rv2ID3D11Query*);                                                           // 27
    void     (STDMETHODCALLTYPE* End)(void*, Rv2ID3D11Query*);                                                             // 28
    HRESULT  (STDMETHODCALLTYPE* GetData)(void*, Rv2ID3D11Query*, void*, uint32_t, uint32_t);                              // 29
    void*    reserved_30_32[3];                                                                                            // 30..32
    void     (STDMETHODCALLTYPE* OMSetRenderTargets)(void*, uint32_t, Rv2ID3D11RenderTargetView* const*, Rv2ID3D11DepthStencilView*); // 33
    void*    reserved_34;                                                                                                  // 34
    void     (STDMETHODCALLTYPE* OMSetBlendState)(void*, Rv2ID3D11BlendState*, const float[4], uint32_t);                  // 35
    void     (STDMETHODCALLTYPE* OMSetDepthStencilState)(void*, Rv2ID3D11DepthStencilState*, uint32_t);                    // 36
    void*    reserved_37_38[2];                                                                                            // 37..38
    void     (STDMETHODCALLTYPE* DrawIndexedInstancedIndirect)(void*, Rv2ID3D11Buffer*, uint32_t);                         // 39
    void     (STDMETHODCALLTYPE* DrawInstancedIndirect)(void*, Rv2ID3D11Buffer*, uint32_t);                                // 40
    void     (STDMETHODCALLTYPE* Dispatch)(void*, uint32_t, uint32_t, uint32_t);                                           // 41
    void     (STDMETHODCALLTYPE* DispatchIndirect)(void*, Rv2ID3D11Buffer*, uint32_t);                                     // 42
    void     (STDMETHODCALLTYPE* RSSetState)(void*, Rv2ID3D11RasterizerState*);                                            // 43
    void     (STDMETHODCALLTYPE* RSSetViewports)(void*, uint32_t, const Rv2Viewport*);                                     // 44
    void     (STDMETHODCALLTYPE* RSSetScissorRects)(void*, uint32_t, const RECT*);                                         // 45
    void     (STDMETHODCALLTYPE* CopySubresourceRegion)(void*, Rv2ID3D11Resource*, uint32_t, uint32_t, uint32_t, uint32_t, Rv2ID3D11Resource*, uint32_t, const Rv2Box*); // 46
    void     (STDMETHODCALLTYPE* CopyResource)(void*, Rv2ID3D11Resource*, Rv2ID3D11Resource*);                             // 47
    void     (STDMETHODCALLTYPE* UpdateSubresource)(void*, Rv2ID3D11Resource*, uint32_t, const Rv2Box*, const void*, uint32_t, uint32_t); // 48
    void     (STDMETHODCALLTYPE* CopyStructureCount)(void*, Rv2ID3D11Buffer*, uint32_t, Rv2ID3D11UnorderedAccessView*);    // 49
    void*    reserved_50;                                                                                                  // 50
    void     (STDMETHODCALLTYPE* ClearUnorderedAccessViewUint)(void*, Rv2ID3D11UnorderedAccessView*, const uint32_t[4]);   // 51
    void*    reserved_52_57[6];                                                                                            // 52..57
    void     (STDMETHODCALLTYPE* ExecuteCommandList)(void*, Rv2ID3D11CommandList*, int32_t);                               // 58
    void*    reserved_59_66[8];                                                                                            // 59..66
    void     (STDMETHODCALLTYPE* CSSetShaderResources)(void*, uint32_t, uint32_t, Rv2ID3D11ShaderResourceView* const*);    // 67
    void     (STDMETHODCALLTYPE* CSSetUnorderedAccessViews)(void*, uint32_t, uint32_t, Rv2ID3D11UnorderedAccessView* const*, const uint32_t*); // 68
    void     (STDMETHODCALLTYPE* CSSetShader)(void*, Rv2ID3D11ComputeShader*, void* const*, uint32_t);                     // 69
    void     (STDMETHODCALLTYPE* CSSetSamplers)(void*, uint32_t, uint32_t, Rv2ID3D11SamplerState* const*);                 // 70
    void     (STDMETHODCALLTYPE* CSSetConstantBuffers)(void*, uint32_t, uint32_t, Rv2ID3D11Buffer* const*);                // 71
    void     (STDMETHODCALLTYPE* VSGetConstantBuffers)(void*, uint32_t, uint32_t, Rv2ID3D11Buffer**);                      // 72
    void     (STDMETHODCALLTYPE* PSGetShaderResources)(void*, uint32_t, uint32_t, Rv2ID3D11ShaderResourceView**);          // 73
    void     (STDMETHODCALLTYPE* PSGetShader)(void*, Rv2ID3D11PixelShader**, void**, uint32_t*);                           // 74
    void     (STDMETHODCALLTYPE* PSGetSamplers)(void*, uint32_t, uint32_t, Rv2ID3D11SamplerState**);                       // 75
    void     (STDMETHODCALLTYPE* VSGetShader)(void*, Rv2ID3D11VertexShader**, void**, uint32_t*);                          // 76
    void     (STDMETHODCALLTYPE* PSGetConstantBuffers)(void*, uint32_t, uint32_t, Rv2ID3D11Buffer**);                      // 77
    void     (STDMETHODCALLTYPE* IAGetInputLayout)(void*, Rv2ID3D11InputLayout**);                                         // 78
    void     (STDMETHODCALLTYPE* IAGetVertexBuffers)(void*, uint32_t, uint32_t, Rv2ID3D11Buffer**, uint32_t*, uint32_t*);  // 79
    void     (STDMETHODCALLTYPE* IAGetIndexBuffer)(void*, Rv2ID3D11Buffer**, uint32_t*, uint32_t*);                        // 80
    void*    reserved_81_82[2];                                                                                            // 81..82
    void     (STDMETHODCALLTYPE* IAGetPrimitiveTopology)(void*, uint32_t*);                                                // 83
    void     (STDMETHODCALLTYPE* VSGetShaderResources)(void*, uint32_t, uint32_t, Rv2ID3D11ShaderResourceView**);          // 84
    void     (STDMETHODCALLTYPE* VSGetSamplers)(void*, uint32_t, uint32_t, Rv2ID3D11SamplerState**);                       // 85
    void*    reserved_86_88[3];                                                                                            // 86..88
    void     (STDMETHODCALLTYPE* OMGetRenderTargets)(void*, uint32_t, Rv2ID3D11RenderTargetView**, Rv2ID3D11DepthStencilView**); // 89
    void*    reserved_90;                                                                                                  // 90
    void     (STDMETHODCALLTYPE* OMGetBlendState)(void*, Rv2ID3D11BlendState**, float[4], uint32_t*);                      // 91
    void     (STDMETHODCALLTYPE* OMGetDepthStencilState)(void*, Rv2ID3D11DepthStencilState**, uint32_t*);                  // 92
    void*    reserved_93;                                                                                                  // 93
    void     (STDMETHODCALLTYPE* RSGetState)(void*, Rv2ID3D11RasterizerState**);                                           // 94
    void     (STDMETHODCALLTYPE* RSGetViewports)(void*, uint32_t*, Rv2Viewport*);                                          // 95
    void     (STDMETHODCALLTYPE* RSGetScissorRects)(void*, uint32_t*, Rv2Rect*);                                           // 96
    void*    reserved_97_104[8];                                                                                           // 97..104
    void     (STDMETHODCALLTYPE* CSGetShaderResources)(void*, uint32_t, uint32_t, Rv2ID3D11ShaderResourceView**);          // 105
    void     (STDMETHODCALLTYPE* CSGetUnorderedAccessViews)(void*, uint32_t, uint32_t, Rv2ID3D11UnorderedAccessView**);    // 106
    void     (STDMETHODCALLTYPE* CSGetShader)(void*, Rv2ID3D11ComputeShader**, void**, uint32_t*);                         // 107
    void*    reserved_108;                                                                                                 // 108
    void     (STDMETHODCALLTYPE* CSGetConstantBuffers)(void*, uint32_t, uint32_t, Rv2ID3D11Buffer**);                      // 109
    void     (STDMETHODCALLTYPE* ClearState)(void*);                                                                       // 110
    void     (STDMETHODCALLTYPE* Flush)(void*);                                                                            // 111
    uint32_t (STDMETHODCALLTYPE* GetType)(void*);                                                                          // 112
    uint32_t (STDMETHODCALLTYPE* GetContextFlags)(void*);                                                                  // 113
    HRESULT  (STDMETHODCALLTYPE* FinishCommandList)(void*, int32_t, Rv2ID3D11CommandList**);                               // 114
};
static_assert(sizeof(Rv2ID3D11DeviceContextVtbl) == 115u * sizeof(void*));

struct Rv2ID3D11DeviceContext {
    const Rv2ID3D11DeviceContextVtbl* lpVtbl;
};

// ============================================================================
// Pure C++20 RAII COM Pointer (Zero WRL / Zero <d3d11.h>)
// ============================================================================

template <typename T>
class Rv2ComPtr {
    T* ptr_ = nullptr;

public:
    constexpr Rv2ComPtr() noexcept = default;
    constexpr Rv2ComPtr(std::nullptr_t) noexcept : ptr_(nullptr) {}

    ~Rv2ComPtr() noexcept { reset(); }

    Rv2ComPtr(const Rv2ComPtr& other) noexcept : ptr_(other.ptr_) {
        if (ptr_) ptr_->lpVtbl->AddRef(ptr_);
    }

    Rv2ComPtr& operator=(const Rv2ComPtr& other) noexcept {
        if (this != &other) {
            if (other.ptr_) other.ptr_->lpVtbl->AddRef(other.ptr_);
            T* old = ptr_;
            ptr_ = other.ptr_;
            if (old) old->lpVtbl->Release(old);
        }
        return *this;
    }

    Rv2ComPtr(Rv2ComPtr&& other) noexcept : ptr_(other.ptr_) {
        other.ptr_ = nullptr;
    }

    Rv2ComPtr& operator=(Rv2ComPtr&& other) noexcept {
        if (this != &other) {
            reset();
            ptr_ = other.ptr_;
            other.ptr_ = nullptr;
        }
        return *this;
    }

    void reset(T* p = nullptr) noexcept {
        T* old = ptr_;
        ptr_ = p;
        if (old) old->lpVtbl->Release(old);
    }

    void add_ref_from(T* raw) noexcept {
        if (raw) raw->lpVtbl->AddRef(raw);
        reset(raw);
    }

    [[nodiscard]] T* detach() noexcept {
        T* p = ptr_;
        ptr_ = nullptr;
        return p;
    }

    [[nodiscard]] T** put() noexcept {
        reset();
        return &ptr_;
    }

    [[nodiscard]] T* get() const noexcept { return ptr_; }
    [[nodiscard]] T* operator->() const noexcept { return ptr_; }
    [[nodiscard]] explicit operator bool() const noexcept { return ptr_ != nullptr; }
};

// ============================================================================
// Precompiled Embedded DXBC Blob View & Shader Creation Helpers
// ============================================================================

struct Rv2DxbcBlobView {
    const uint8_t* bytes = nullptr;
    size_t         size  = 0u;

    [[nodiscard]] constexpr bool valid() const noexcept {
        return bytes != nullptr && size >= 32u &&
               bytes[0] == 'D' && bytes[1] == 'X' && bytes[2] == 'B' && bytes[3] == 'C';
    }
};

inline HRESULT create_compute_shader(
    Rv2ID3D11Device* dev, const Rv2DxbcBlobView& blob, Rv2ComPtr<Rv2ID3D11ComputeShader>& out) noexcept {
    if (!dev || !blob.valid()) return E_INVALIDARG;
    return dev->lpVtbl->CreateComputeShader(dev, blob.bytes, blob.size, nullptr, out.put());
}

inline HRESULT create_vertex_shader(
    Rv2ID3D11Device* dev, const Rv2DxbcBlobView& blob, Rv2ComPtr<Rv2ID3D11VertexShader>& out) noexcept {
    if (!dev || !blob.valid()) return E_INVALIDARG;
    return dev->lpVtbl->CreateVertexShader(dev, blob.bytes, blob.size, nullptr, out.put());
}

inline HRESULT create_pixel_shader(
    Rv2ID3D11Device* dev, const Rv2DxbcBlobView& blob, Rv2ComPtr<Rv2ID3D11PixelShader>& out) noexcept {
    if (!dev || !blob.valid()) return E_INVALIDARG;
    return dev->lpVtbl->CreatePixelShader(dev, blob.bytes, blob.size, nullptr, out.put());
}

inline bool query_threading_support(Rv2ID3D11Device* dev, Rv2FeatureDataThreading& out) noexcept {
    out = {};
    if (!dev) return false;
    return SUCCEEDED(dev->lpVtbl->CheckFeatureSupport(
        dev, d3d::kFeatureThreading, &out, static_cast<uint32_t>(sizeof(out))));
}

// ============================================================================
// D3D11 Context State Save / Restore Contract (Preserves Clausewitz SGfxContext)
// ============================================================================

struct Rv2SavedContextState {
    static constexpr uint32_t kMaxSavedSrvs      = 8u;
    static constexpr uint32_t kMaxSavedCbs       = 8u;
    static constexpr uint32_t kMaxSavedRtvs      = 4u;
    static constexpr uint32_t kMaxSavedViewports = 4u;
    static constexpr uint32_t kMaxSavedScissors  = 4u;

    Rv2ComPtr<Rv2ID3D11VertexShader>       vs;
    Rv2ComPtr<Rv2ID3D11PixelShader>        ps;
    Rv2ComPtr<Rv2ID3D11InputLayout>        ia_layout;
    Rv2ComPtr<Rv2ID3D11Buffer>             ia_ib;
    uint32_t                               ia_ib_fmt     = 0u;
    uint32_t                               ia_ib_off     = 0u;
    uint32_t                               ia_topo       = d3d::kTopoTriangleList;
    Rv2ComPtr<Rv2ID3D11Buffer>             ia_vb0;
    uint32_t                               ia_vb0_stride = 0u;
    uint32_t                               ia_vb0_off    = 0u;
    Rv2ComPtr<Rv2ID3D11Buffer>             ia_vb1;
    uint32_t                               ia_vb1_stride = 0u;
    uint32_t                               ia_vb1_off    = 0u;
    Rv2ComPtr<Rv2ID3D11RenderTargetView>   om_rtvs[kMaxSavedRtvs]{};
    Rv2ComPtr<Rv2ID3D11DepthStencilView>   om_dsv;
    uint32_t                               om_rtv_count  = 0u;
    Rv2ComPtr<Rv2ID3D11BlendState>         om_blend;
    float                                  om_blend_factor[4]{};
    uint32_t                               om_sample_mask = 0xFFFFFFFFu;
    Rv2ComPtr<Rv2ID3D11DepthStencilState>  om_ds;
    uint32_t                               om_stencil_ref = 0u;
    Rv2ComPtr<Rv2ID3D11RasterizerState>    rs_state;
    uint32_t                               rs_num_viewports = 0u;
    Rv2Viewport                            rs_viewports[kMaxSavedViewports]{};
    uint32_t                               rs_num_scissors  = 0u;
    Rv2Rect                                rs_scissors[kMaxSavedScissors]{};
    Rv2ComPtr<Rv2ID3D11Buffer>             vs_cbs[kMaxSavedCbs]{};
    Rv2ComPtr<Rv2ID3D11Buffer>             ps_cbs[kMaxSavedCbs]{};
    Rv2ComPtr<Rv2ID3D11ShaderResourceView> vs_srvs[kMaxSavedSrvs]{};
    Rv2ComPtr<Rv2ID3D11ShaderResourceView> ps_srvs[kMaxSavedSrvs]{};
    bool                                   captured = false;

    void capture(Rv2ID3D11DeviceContext* ctx) noexcept {
        if (!ctx) return;
        const auto* vt = ctx->lpVtbl;
        uint32_t num_inst = 0u;
        vt->VSGetShader(ctx, vs.put(), nullptr, &num_inst);
        num_inst = 0u;
        vt->PSGetShader(ctx, ps.put(), nullptr, &num_inst);
        vt->IAGetInputLayout(ctx, ia_layout.put());
        vt->IAGetIndexBuffer(ctx, ia_ib.put(), &ia_ib_fmt, &ia_ib_off);
        vt->IAGetPrimitiveTopology(ctx, &ia_topo);

        Rv2ID3D11Buffer* raw_vbs[2]{};
        uint32_t         vb_strides[2]{};
        uint32_t         vb_offs[2]{};
        vt->IAGetVertexBuffers(ctx, 0u, 2u, raw_vbs, vb_strides, vb_offs);
        ia_vb0.reset(raw_vbs[0]);
        ia_vb0_stride = vb_strides[0];
        ia_vb0_off    = vb_offs[0];
        ia_vb1.reset(raw_vbs[1]);
        ia_vb1_stride = vb_strides[1];
        ia_vb1_off    = vb_offs[1];

        // Save OM RenderTargets + DepthStencilView (critical across ExecuteCommandList(..., FALSE)!)
        Rv2ID3D11RenderTargetView* raw_rtvs[kMaxSavedRtvs]{};
        Rv2ID3D11DepthStencilView* raw_dsv = nullptr;
        vt->OMGetRenderTargets(ctx, kMaxSavedRtvs, raw_rtvs, &raw_dsv);
        om_rtv_count = 0u;
        for (uint32_t i = 0u; i < kMaxSavedRtvs; ++i) {
            om_rtvs[i].reset(raw_rtvs[i]);
            if (raw_rtvs[i] != nullptr) {
                om_rtv_count = i + 1u;
            }
        }
        om_dsv.reset(raw_dsv);

        vt->OMGetBlendState(ctx, om_blend.put(), om_blend_factor, &om_sample_mask);
        vt->OMGetDepthStencilState(ctx, om_ds.put(), &om_stencil_ref);
        vt->RSGetState(ctx, rs_state.put());

        // Two-step D3D11 viewport & scissor count + array query (passing non-null array directly
        // does NOT shrink count to active bound count in D3D11!)
        uint32_t vp_cnt = 0u;
        vt->RSGetViewports(ctx, &vp_cnt, nullptr);
        if (vp_cnt > kMaxSavedViewports) vp_cnt = kMaxSavedViewports;
        rs_num_viewports = vp_cnt;
        if (vp_cnt > 0u) {
            vt->RSGetViewports(ctx, &vp_cnt, rs_viewports);
            rs_num_viewports = (vp_cnt <= kMaxSavedViewports) ? vp_cnt : kMaxSavedViewports;
        }

        uint32_t sc_cnt = 0u;
        vt->RSGetScissorRects(ctx, &sc_cnt, nullptr);
        if (sc_cnt > kMaxSavedScissors) sc_cnt = kMaxSavedScissors;
        rs_num_scissors = sc_cnt;
        if (sc_cnt > 0u) {
            vt->RSGetScissorRects(ctx, &sc_cnt, rs_scissors);
            rs_num_scissors = (sc_cnt <= kMaxSavedScissors) ? sc_cnt : kMaxSavedScissors;
        }

        Rv2ID3D11Buffer* raw_cbs[kMaxSavedCbs]{};
        vt->VSGetConstantBuffers(ctx, 0u, kMaxSavedCbs, raw_cbs);
        for (uint32_t i = 0u; i < kMaxSavedCbs; ++i) vs_cbs[i].reset(raw_cbs[i]);
        for (uint32_t i = 0u; i < kMaxSavedCbs; ++i) raw_cbs[i] = nullptr;
        vt->PSGetConstantBuffers(ctx, 0u, kMaxSavedCbs, raw_cbs);
        for (uint32_t i = 0u; i < kMaxSavedCbs; ++i) ps_cbs[i].reset(raw_cbs[i]);

        Rv2ID3D11ShaderResourceView* raw_srvs[kMaxSavedSrvs]{};
        vt->VSGetShaderResources(ctx, 0u, kMaxSavedSrvs, raw_srvs);
        for (uint32_t i = 0u; i < kMaxSavedSrvs; ++i) vs_srvs[i].reset(raw_srvs[i]);
        for (uint32_t i = 0u; i < kMaxSavedSrvs; ++i) raw_srvs[i] = nullptr;
        vt->PSGetShaderResources(ctx, 0u, kMaxSavedSrvs, raw_srvs);
        for (uint32_t i = 0u; i < kMaxSavedSrvs; ++i) ps_srvs[i].reset(raw_srvs[i]);
        captured = true;
    }

    void restore(Rv2ID3D11DeviceContext* ctx) noexcept {
        if (!ctx || !captured) return;
        const auto* vt = ctx->lpVtbl;
        // Always unbind CS UAVs/SRVs before rebinding graphics pipeline to avoid D3D11 hazard clears
        Rv2ID3D11UnorderedAccessView* null_uavs[8]{};
        Rv2ID3D11ShaderResourceView*  null_srvs[8]{};
        vt->CSSetUnorderedAccessViews(ctx, 0u, 8u, null_uavs, nullptr);
        vt->CSSetShaderResources(ctx, 0u, 8u, null_srvs);
        vt->CSSetShader(ctx, nullptr, nullptr, 0u);

        // Restore OM RenderTargets + DSV BEFORE rebinding SRVs so any transient RT<->SRV hazard
        // left by ExecuteCommandList is resolved cleanly first, and rebind Viewports + ScissorRects!
        Rv2ID3D11RenderTargetView* raw_rtvs[kMaxSavedRtvs]{};
        for (uint32_t i = 0u; i < om_rtv_count && i < kMaxSavedRtvs; ++i) {
            raw_rtvs[i] = om_rtvs[i].get();
        }
        vt->OMSetRenderTargets(
            ctx,
            om_rtv_count,
            om_rtv_count > 0u ? raw_rtvs : nullptr,
            om_dsv.get());
        vt->RSSetViewports(
            ctx,
            rs_num_viewports,
            rs_num_viewports > 0u ? rs_viewports : nullptr);
        vt->RSSetScissorRects(
            ctx,
            rs_num_scissors,
            rs_num_scissors > 0u ? rs_scissors : nullptr);

        vt->VSSetShader(ctx, vs.get(), nullptr, 0u);
        vt->PSSetShader(ctx, ps.get(), nullptr, 0u);
        vt->IASetInputLayout(ctx, ia_layout.get());
        vt->IASetIndexBuffer(ctx, ia_ib.get(), ia_ib_fmt, ia_ib_off);
        vt->IASetPrimitiveTopology(ctx, ia_topo);
        Rv2ID3D11Buffer* vbs[2]{ia_vb0.get(), ia_vb1.get()};
        const uint32_t   vb_strides[2]{ia_vb0_stride, ia_vb1_stride};
        const uint32_t   vb_offs[2]{ia_vb0_off, ia_vb1_off};
        vt->IASetVertexBuffers(ctx, 0u, 2u, vbs, vb_strides, vb_offs);
        vt->OMSetBlendState(ctx, om_blend.get(), om_blend_factor, om_sample_mask);
        vt->OMSetDepthStencilState(ctx, om_ds.get(), om_stencil_ref);
        vt->RSSetState(ctx, rs_state.get());

        Rv2ID3D11Buffer* raw_cbs[kMaxSavedCbs]{};
        for (uint32_t i = 0u; i < kMaxSavedCbs; ++i) raw_cbs[i] = vs_cbs[i].get();
        vt->VSSetConstantBuffers(ctx, 0u, kMaxSavedCbs, raw_cbs);
        for (uint32_t i = 0u; i < kMaxSavedCbs; ++i) raw_cbs[i] = ps_cbs[i].get();
        vt->PSSetConstantBuffers(ctx, 0u, kMaxSavedCbs, raw_cbs);

        Rv2ID3D11ShaderResourceView* raw_srvs[kMaxSavedSrvs]{};
        for (uint32_t i = 0u; i < kMaxSavedSrvs; ++i) raw_srvs[i] = vs_srvs[i].get();
        vt->VSSetShaderResources(ctx, 0u, kMaxSavedSrvs, raw_srvs);
        for (uint32_t i = 0u; i < kMaxSavedSrvs; ++i) raw_srvs[i] = ps_srvs[i].get();
        vt->PSSetShaderResources(ctx, 0u, kMaxSavedSrvs, raw_srvs);
    }
};

} // namespace mts::rv2::com
