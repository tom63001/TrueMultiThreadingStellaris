#pragma once

#include <cstdint>

namespace mts::sdk::win64_v314_b9c5::scheduler {

inline constexpr uint32_t kGetCpuCount = 0x01c54c80u; // _Thrd_hardware_concurrency()
using GetCpuCountFn = uint32_t(__fastcall*)();

} // namespace mts::sdk::win64_v314_b9c5::scheduler
