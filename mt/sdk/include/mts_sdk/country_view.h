#pragma once

#include <cstdint>
#include <type_traits>

#include "mts_sdk/pdx_ref.h"
#include "mts_sdk/units.h"

namespace mts::sdk {

// ============================================================================
// Non-owning, read-only CCountry self-handle view.
//
// Exposes strictly the verified read-only 32-bit TPdxReferenceObject<CCountry>
// self-handle as a strongly typed `PdxRef<CCountry>`, preserving all 32 raw
// bits (including high-byte generation tags and sentinel values) with zero
// allocation, zero ownership, zero implicit dereference, and zero sentinel
// conversion. Callers retain null checks, masks, and lifecycle boundaries.
// ============================================================================

template <typename LayoutT>
class CountryConstView {
public:
    constexpr CountryConstView() noexcept = default;

    [[nodiscard]] static constexpr CountryConstView from_raw(const void* country_base) noexcept {
        if (country_base == nullptr) {
            return CountryConstView{nullptr};
        }
        return CountryConstView{static_cast<const std::uint8_t*>(country_base)};
    }

    [[nodiscard]] constexpr bool is_null() const noexcept {
        return base_ == nullptr;
    }

    [[nodiscard]] explicit constexpr operator bool() const noexcept {
        return base_ != nullptr;
    }

    [[nodiscard]] PdxRef<CCountry> handle() const noexcept {
        static_assert(LayoutT::kHandleCanRead &&
                      std::is_same_v<typename LayoutT::HandleValueType, std::uint32_t>,
                      "LayoutT::HandleValueType must be readable std::uint32_t");
        const std::uint32_t raw_h = read_field<std::uint32_t>(base_, LayoutT::kHandleOffset);
        return PdxRef<CCountry>::from_raw(raw_h);
    }

private:
    explicit constexpr CountryConstView(const std::uint8_t* base) noexcept : base_(base) {}

    const std::uint8_t* base_ = nullptr;
};

} // namespace mts::sdk
