#pragma once

#include <cstdint>
#include <mts_sdk/units.h>

namespace mts::sdk::win64_v462_9281::distmatrix {

// Receiver is the star's secondary interface. X and Y are relative to the return value.
using GetCoordinateFn = const std::uint8_t* (__fastcall*)(const void*);
inline constexpr ByteOffset kCoordinateReceiver{0x28u};
inline constexpr VtableSlot kCoordinateSlot{1u};
inline constexpr ByteOffset kCoordinateX{0x08u};
inline constexpr ByteOffset kCoordinateY{0x10u};

} // namespace mts::sdk::win64_v462_9281::distmatrix
