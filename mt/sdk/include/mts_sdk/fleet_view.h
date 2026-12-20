#pragma once

#include <cstdint>
#include <type_traits>

#include "mts_sdk/pdx_ref.h"
#include "mts_sdk/units.h"

namespace mts::sdk {

// ============================================================================
// Non-owning, read-only CFleet self-handle view.
//
// Exposes strictly the verified read-only 32-bit TPdxReferenceObject<CFleet>
// self-handle as a strongly typed `PdxRef<CFleet>`, preserving all 32 raw bits
// (including high-byte generation tags and sentinel values) with zero
// allocation, zero ownership, zero implicit dereference, and zero sentinel
// conversion.
// ============================================================================

template <typename LayoutT>
class FleetConstView {
public:
    constexpr FleetConstView() noexcept = default;

    [[nodiscard]] static constexpr FleetConstView from_raw(const void* fleet_base) noexcept {
        if (fleet_base == nullptr) {
            return FleetConstView{nullptr};
        }
        return FleetConstView{static_cast<const std::uint8_t*>(fleet_base)};
    }

    [[nodiscard]] constexpr bool is_null() const noexcept {
        return base_ == nullptr;
    }

    [[nodiscard]] explicit constexpr operator bool() const noexcept {
        return base_ != nullptr;
    }

    [[nodiscard]] PdxRef<CFleet> handle() const noexcept {
        static_assert(LayoutT::kHandleCanRead &&
                      std::is_same_v<typename LayoutT::HandleValueType, std::uint32_t>,
                      "LayoutT::HandleValueType must be readable std::uint32_t");
        const std::uint32_t raw_h = read_field<std::uint32_t>(base_, LayoutT::kHandleOffset);
        return PdxRef<CFleet>::from_raw(raw_h);
    }

private:
    explicit constexpr FleetConstView(const std::uint8_t* base) noexcept : base_(base) {}

    const std::uint8_t* base_ = nullptr;
};

} // namespace mts::sdk
