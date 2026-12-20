#pragma once

#include <cstddef>
#include <cstdint>
#include <type_traits>

#include "mts_sdk/pdx_ref.h"
#include "mts_sdk/units.h"

namespace mts::sdk {

// ============================================================================
// Non-owning, read-only CColony pop-groups view.
//
// Exposes strictly the verified read-only pop-groups handle pointer and signed
// count fields with zero heap allocation, zero object lifetime assumptions over
// raw game memory, and zero silent clamping of negative or empty counts.
// ============================================================================

template <typename LayoutT>
class ColonyConstView {
public:
    constexpr ColonyConstView() noexcept = default;

    [[nodiscard]] static constexpr ColonyConstView from_raw(const void* colony_base) noexcept {
        if (colony_base == nullptr) {
            return ColonyConstView{nullptr};
        }
        return ColonyConstView{static_cast<const std::uint8_t*>(colony_base)};
    }

    [[nodiscard]] constexpr bool is_null() const noexcept {
        return base_ == nullptr;
    }

    [[nodiscard]] explicit constexpr operator bool() const noexcept {
        return base_ != nullptr;
    }

    [[nodiscard]] PdxRef<CColony> handle() const noexcept {
        static_assert(LayoutT::kHandleCanRead &&
                      std::is_same_v<typename LayoutT::HandleValueType, std::uint32_t>,
                      "LayoutT::HandleValueType must be readable std::uint32_t");
        const std::uint32_t raw_h = read_field<std::uint32_t>(base_, LayoutT::kHandleOffset);
        return PdxRef<CColony>::from_raw(raw_h);
    }

    [[nodiscard]] std::int32_t pop_groups_count() const noexcept {
        static_assert(LayoutT::kPopGroupsCountCanRead &&
                      std::is_same_v<typename LayoutT::PopGroupsCountValueType, std::int32_t>,
                      "LayoutT::PopGroupsCountValueType must be readable std::int32_t");
        return read_field<std::int32_t>(base_, LayoutT::kPopGroupsCountOffset);
    }

    [[nodiscard]] const std::uint32_t* pop_groups_data() const noexcept {
        static_assert(LayoutT::kPopGroupsDataCanRead &&
                      sizeof(typename LayoutT::PopGroupsDataValueType) == sizeof(void*),
                      "LayoutT::PopGroupsDataValueType must be readable and pointer-sized");
        const auto raw_ptr = read_field<typename LayoutT::PopGroupsDataValueType>(base_, LayoutT::kPopGroupsDataOffset);
        return reinterpret_cast<const std::uint32_t*>(raw_ptr);
    }

private:
    explicit constexpr ColonyConstView(const std::uint8_t* base) noexcept : base_(base) {}

    const std::uint8_t* base_ = nullptr;
};

} // namespace mts::sdk
