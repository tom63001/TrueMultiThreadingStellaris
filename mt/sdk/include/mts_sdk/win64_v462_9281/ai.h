#pragma once

#include <mts_sdk/units.h>

namespace mts::sdk::win64_v462_9281::ai {

// Relative to this thread's executable PE TLS block.
inline constexpr ByteOffset kTlsMainThreadInitFlag{0x10630u}; // uint32_t, bit 0
inline constexpr ByteOffset kTlsIsMainThreadByte{0x10648u};   // uint8_t, nonzero

} // namespace mts::sdk::win64_v462_9281::ai
