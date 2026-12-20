#pragma once

#include <cstdint>
#include <type_traits>

#include "mts_sdk/pdx_ref.h"
#include "mts_sdk/units.h"

namespace mts::sdk {

// ============================================================================
// Non-owning, read-only CGalacticObject self-handle view.
//
// Exposes strictly the verified read-only 32-bit
// TPdxReferenceObject<CGalacticObject> self-handle as a strongly typed
// `PdxRef<CGalacticObject>`, preserving all 32 raw bits (including high-byte
// generation tags and sentinel values) with zero allocation, zero ownership,
// zero implicit dereference, and zero sentinel conversion.
// ============================================================================

template <typename LayoutT>
class GalacticObjectConstView {
public:
    constexpr GalacticObjectConstView() noexcept = default;

    [[nodiscard]] static constexpr GalacticObjectConstView from_raw(const void* gal_obj_base) noexcept {
        if (gal_obj_base == nullptr) {
            return GalacticObjectConstView{nullptr};
        }
        return GalacticObjectConstView{static_cast<const std::uint8_t*>(gal_obj_base)};
    }

    [[nodiscard]] constexpr bool is_null() const noexcept {
        return base_ == nullptr;
    }

    [[nodiscard]] explicit constexpr operator bool() const noexcept {
        return base_ != nullptr;
    }

    [[nodiscard]] PdxRef<CGalacticObject> handle() const noexcept {
        static_assert(LayoutT::kHandleCanRead &&
                      std::is_same_v<typename LayoutT::HandleValueType, std::uint32_t>,
                      "LayoutT::HandleValueType must be readable std::uint32_t");
        const std::uint32_t raw_h = read_field<std::uint32_t>(base_, LayoutT::kHandleOffset);
        return PdxRef<CGalacticObject>::from_raw(raw_h);
    }

private:
    explicit constexpr GalacticObjectConstView(const std::uint8_t* base) noexcept : base_(base) {}

    const std::uint8_t* base_ = nullptr;
};

} // namespace mts::sdk
