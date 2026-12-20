#pragma once

#include <cstdint>

namespace mts::sdk::win64_v462_9281::scheduler {

inline constexpr uint32_t kGetCpuCount = 0x01d0a500u; // PdxGetCpuCount()
using GetCpuCountFn = uint32_t(__fastcall*)();

} // namespace mts::sdk::win64_v462_9281::scheduler
