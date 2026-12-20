#pragma once

#include <cstdint>
#include <type_traits>

#include "mts_sdk/pdx_ref.h"
#include "mts_sdk/units.h"

namespace mts::sdk {

// ============================================================================
// Non-owning, read-only CPopGroup reference-field view.
//
// Exposes strictly the verified read-only owning-colony handle as a strongly
// typed `PdxRef<CColony>`, preserving all 32 raw bits (including high-byte
// generation tags and sentinel values such as 0xFFFFFFFFu) with zero heap
// allocation, zero object lifetime assumptions, and zero object caching.
// ============================================================================

template <typename LayoutT>
class PopGroupConstView {
public:
    constexpr PopGroupConstView() noexcept = default;

    [[nodiscard]] static constexpr PopGroupConstView from_raw(const void* pop_group_base) noexcept {
        if (pop_group_base == nullptr) {
            return PopGroupConstView{nullptr};
        }
        return PopGroupConstView{static_cast<const std::uint8_t*>(pop_group_base)};
    }

    [[nodiscard]] constexpr bool is_null() const noexcept {
        return base_ == nullptr;
    }

    [[nodiscard]] explicit constexpr operator bool() const noexcept {
        return base_ != nullptr;
    }

    [[nodiscard]] PdxRef<CPopGroup> handle() const noexcept {
        static_assert(LayoutT::kHandleCanRead &&
                      std::is_same_v<typename LayoutT::HandleValueType, std::uint32_t>,
                      "LayoutT::HandleValueType must be readable std::uint32_t");
        const std::uint32_t raw_h = read_field<std::uint32_t>(base_, LayoutT::kHandleOffset);
        return PdxRef<CPopGroup>::from_raw(raw_h);
    }

    [[nodiscard]] PdxRef<CColony> colony_handle() const noexcept {
        static_assert(LayoutT::kColonyHandleCanRead &&
                      std::is_same_v<typename LayoutT::ColonyHandleValueType, std::uint32_t>,
                      "LayoutT::ColonyHandleValueType must be readable std::uint32_t");
        const std::uint32_t raw_h = read_field<std::uint32_t>(base_, LayoutT::kColonyHandleOffset);
        return PdxRef<CColony>::from_raw(raw_h);
    }

private:
    explicit constexpr PopGroupConstView(const std::uint8_t* base) noexcept : base_(base) {}

    const std::uint8_t* base_ = nullptr;
};

} // namespace mts::sdk
