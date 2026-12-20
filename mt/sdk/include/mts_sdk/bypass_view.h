#pragma once

#include <cstdint>
#include <type_traits>

#include "mts_sdk/pdx_ref.h"
#include "mts_sdk/units.h"

namespace mts::sdk {

// ============================================================================
// Non-owning, read-only CBypass self-handle view.
//
// Exposes strictly the verified read-only 32-bit TPdxReferenceObject<CBypass>
// self-handle as a strongly typed `PdxRef<CBypass>`, preserving all 32 raw
// bits (including high-byte generation tags and sentinel values) with zero
// allocation, zero ownership, zero implicit dereference, and zero sentinel
// conversion.
// ============================================================================

template <typename LayoutT>
class BypassConstView {
public:
    constexpr BypassConstView() noexcept = default;

    [[nodiscard]] static constexpr BypassConstView from_raw(const void* bypass_base) noexcept {
        if (bypass_base == nullptr) {
            return BypassConstView{nullptr};
        }
        return BypassConstView{static_cast<const std::uint8_t*>(bypass_base)};
    }

    [[nodiscard]] constexpr bool is_null() const noexcept {
        return base_ == nullptr;
    }

    [[nodiscard]] explicit constexpr operator bool() const noexcept {
        return base_ != nullptr;
    }

    [[nodiscard]] PdxRef<CBypass> handle() const noexcept {
        static_assert(LayoutT::kHandleCanRead &&
                      std::is_same_v<typename LayoutT::HandleValueType, std::uint32_t>,
                      "LayoutT::HandleValueType must be readable std::uint32_t");
        const std::uint32_t raw_h = read_field<std::uint32_t>(base_, LayoutT::kHandleOffset);
        return PdxRef<CBypass>::from_raw(raw_h);
    }

private:
    explicit constexpr BypassConstView(const std::uint8_t* base) noexcept : base_(base) {}

    const std::uint8_t* base_ = nullptr;
};

} // namespace mts::sdk
