#pragma once

#include <cstddef>
#include <cstdint>
#include <type_traits>

#include "mts_sdk/units.h"

namespace mts::sdk {

// ============================================================================
// Non-owning, read-only CPdxArray header view.
//
// Preserves exact Clausewitz engine header types (64-bit data pointer, signed
// int32_t capacity and size) with zero heap allocation, zero object lifetime
// assumptions over raw game memory, and zero silent clamping of negative or
// empty sizes.
// ============================================================================

template <typename ElemT, typename LayoutT>
class PdxArrayConstView {
public:
    constexpr PdxArrayConstView() noexcept = default;

    [[nodiscard]] static constexpr PdxArrayConstView from_raw(const void* array_base) noexcept {
        if (array_base == nullptr) {
            return PdxArrayConstView{nullptr};
        }
        return PdxArrayConstView{static_cast<const std::uint8_t*>(array_base)};
    }

    [[nodiscard]] static constexpr PdxArrayConstView from_embedded(
        const void* owner_base,
        ByteOffset  member_offset) noexcept
    {
        if (owner_base == nullptr) {
            return PdxArrayConstView{nullptr};
        }
        return PdxArrayConstView{static_cast<const std::uint8_t*>(owner_base) + member_offset.bytes()};
    }

    [[nodiscard]] constexpr bool is_null() const noexcept {
        return base_ == nullptr;
    }

    [[nodiscard]] explicit constexpr operator bool() const noexcept {
        return base_ != nullptr;
    }

    [[nodiscard]] ElemT* data() const noexcept {
        static_assert(LayoutT::kDataCanRead &&
                      sizeof(typename LayoutT::DataValueType) == sizeof(void*),
                      "LayoutT::DataValueType must be readable and pointer-sized");
        const auto raw_ptr = read_field<typename LayoutT::DataValueType>(base_, LayoutT::kDataOffset);
        return reinterpret_cast<ElemT*>(raw_ptr);
    }

    [[nodiscard]] std::int32_t capacity() const noexcept {
        static_assert(LayoutT::kCapacityCanRead &&
                      std::is_same_v<typename LayoutT::CapacityValueType, std::int32_t>,
                      "LayoutT::CapacityValueType must be readable std::int32_t");
        return read_field<std::int32_t>(base_, LayoutT::kCapacityOffset);
    }

    [[nodiscard]] std::int32_t size() const noexcept {
        static_assert(LayoutT::kSizeCanRead &&
                      std::is_same_v<typename LayoutT::SizeValueType, std::int32_t>,
                      "LayoutT::SizeValueType must be readable std::int32_t");
        return read_field<std::int32_t>(base_, LayoutT::kSizeOffset);
    }

private:
    explicit constexpr PdxArrayConstView(const std::uint8_t* base) noexcept : base_(base) {}

    const std::uint8_t* base_ = nullptr;
};

} // namespace mts::sdk
