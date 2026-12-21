#pragma once

#include <cstdint>
#include <mts_sdk/units.h>

namespace mts::sdk::win64_v462_9281::micro {

// Single-level read-only validity checks; address point and RCX belong to the selected subobject.
// Each verified target returns canonical 0/1 in AL with zero memory side effects.
using FleetValidFn = std::uint8_t (__fastcall*)(void*);
inline constexpr ByteOffset kFleetValidReceiver{0x18u};
inline constexpr VtableSlot kFleetValidSlot{4u};

using ShipValidFn = std::uint8_t (__fastcall*)(void*);
inline constexpr ByteOffset kShipValidReceiver{0x00u};
inline constexpr VtableSlot kShipValidSlot{4u};

using GalObjValidFn = std::uint8_t (__fastcall*)(void*);
inline constexpr ByteOffset kGalObjValidReceiver{0x00u};
inline constexpr VtableSlot kGalObjValidSlot{1u};

} // namespace mts::sdk::win64_v462_9281::micro
