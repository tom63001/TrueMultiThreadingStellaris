#pragma once

#include <cstdint>
#include <mts_sdk/units.h>

namespace mts::sdk::win64_v314_b9c5::distmatrix {

// Receiver is the star's secondary interface. X and Y are relative to the return value.
using GetCoordinateFn = const std::uint8_t* (__fastcall*)(const void*);
inline constexpr ByteOffset kCoordinateReceiver{0x28u};
inline constexpr VtableSlot kCoordinateSlot{0u};
inline constexpr ByteOffset kCoordinateX{0x08u};
inline constexpr ByteOffset kCoordinateY{0x10u};

// Receiver is the galactic object's primary interface (+0x00).
// Verified on win64_v314_b9c5: pooled 0x1ed3578 slot 1 -> 0xe54f0 (mov al, 1; ret),
// sentinel 0x1e85288 slot 1 -> 0xe54a0 (xor al, al; ret).
using GalacticObjectIsValidFn = bool (__fastcall*)(const void*);
inline constexpr ByteOffset kValidityReceiver{0x00u};
inline constexpr VtableSlot kValiditySlot{1u};

} // namespace mts::sdk::win64_v314_b9c5::distmatrix
