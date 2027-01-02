#pragma once

#include <dxgi.h>
#include <wrl/client.h>
#include <cwchar>

namespace rv2_test {

// A successful HARDWARE request may still return the Microsoft Basic Render
// Driver. On a headless host the primary adapter can lack the SOFTWARE flag.
// https://learn.microsoft.com/windows/win32/direct3ddxgi/d3d10-graphics-programming-guide-dxgi
inline bool is_software(const DXGI_ADAPTER_DESC1& desc) noexcept {
    return (desc.Flags & DXGI_ADAPTER_FLAG_SOFTWARE) != 0 ||
           (desc.VendorId == 0x1414u && desc.DeviceId == 0x008cu) ||
           std::wcscmp(desc.Description, L"Microsoft Basic Render Driver") == 0;
}

// Keep DXGI inspection in the tests. The device can come from either the
// Windows SDK or the production COM declarations. Query failures are errors.
inline bool describe_adapter(void* device, DXGI_ADAPTER_DESC1& desc) noexcept {
    using Microsoft::WRL::ComPtr;
    ComPtr<IDXGIDevice> dxgi;
    ComPtr<IDXGIAdapter> adapter;
    ComPtr<IDXGIAdapter1> adapter1;
    return device &&
           SUCCEEDED(static_cast<IUnknown*>(device)->QueryInterface(IID_PPV_ARGS(&dxgi))) &&
           SUCCEEDED(dxgi->GetAdapter(&adapter)) &&
           SUCCEEDED(adapter.As(&adapter1)) &&
           SUCCEEDED(adapter1->GetDesc1(&desc));
}

} // namespace rv2_test
