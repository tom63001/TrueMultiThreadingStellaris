#pragma once

#include <cstdint>
#include <mts_sdk/units.h>

namespace mts::sdk::win64_v462_9281::s5_daily {

// The callable address point and RCX both belong to the selected subobject.
using GalObjValidFn = std::uint8_t (__fastcall*)(void*);
inline constexpr ByteOffset kGalObjValidReceiver{0u};
inline constexpr VtableSlot kGalObjValidSlot{1u};

using FleetValidFn = std::uint8_t (__fastcall*)(void*);
inline constexpr ByteOffset kFleetValidReceiver{0x18u};
inline constexpr VtableSlot kFleetValidSlot{4u};

using CountryValidFn = std::uint8_t (__fastcall*)(void*);
inline constexpr ByteOffset kCountryValidReceiver{0x18u};
inline constexpr VtableSlot kCountryValidSlot{1u};

} // namespace mts::sdk::win64_v462_9281::s5_daily
