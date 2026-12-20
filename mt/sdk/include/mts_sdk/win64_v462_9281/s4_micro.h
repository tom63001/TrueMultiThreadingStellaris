#pragma once

#include <cstdint>
#include <mts_sdk/units.h>

namespace mts::sdk::win64_v462_9281::s4_micro {

// The callable address point and RCX both belong to the selected subobject.
using FleetValidFn = std::uint8_t (__fastcall*)(void*);
inline constexpr ByteOffset kFleetValidReceiver{0x18u};
inline constexpr VtableSlot kFleetValidSlot{4u};

using ShipValidFn = std::uint8_t (__fastcall*)(void*);
inline constexpr ByteOffset kShipValidReceiver{0u};
inline constexpr VtableSlot kShipValidSlot{4u};

} // namespace mts::sdk::win64_v462_9281::s4_micro
