#pragma once

#include <cstddef>
#include <cstdint>
#include <type_traits>

#include "mts_sdk/units.h"

namespace mts::sdk {

// ============================================================================
// Non-owning, read-only Clausewitz CPdxString (v4.6.2 48B) / MSVC std::string
// (v3.14 32B) and embedded target-name views.
//
// Zero heap allocation, zero object construction over raw engine memory, and
// zero raw byte-offset literals inside consuming translation units.
// ============================================================================

inline constexpr std::uint64_t kPdxStringSsoMaxLen  = 15u;
inline constexpr std::uint64_t kPdxStringHeapMinCap = 16u;

template <typename LayoutT>
class PdxStringConstView {
public:
    constexpr PdxStringConstView() noexcept = default;

    [[nodiscard]] static constexpr PdxStringConstView from_raw(const void* str_base) noexcept {
        if (str_base == nullptr) {
            return PdxStringConstView{nullptr};
        }
        return PdxStringConstView{static_cast<const std::uint8_t*>(str_base)};
    }

    [[nodiscard]] constexpr bool is_null() const noexcept {
        return base_ == nullptr;
    }

    [[nodiscard]] explicit constexpr operator bool() const noexcept {
        return base_ != nullptr;
    }

    [[nodiscard]] std::uint64_t size() const noexcept {
        static_assert(LayoutT::kSizeCanRead &&
                      std::is_same_v<typename LayoutT::SizeValueType, std::uint64_t>,
                      "LayoutT::SizeValueType must be readable std::uint64_t");
        return read_field<std::uint64_t>(base_, LayoutT::kSizeOffset);
    }

    [[nodiscard]] std::uint64_t capacity() const noexcept {
        static_assert(LayoutT::kCapacityCanRead &&
                      std::is_same_v<typename LayoutT::CapacityValueType, std::uint64_t>,
                      "LayoutT::CapacityValueType must be readable std::uint64_t");
        return read_field<std::uint64_t>(base_, LayoutT::kCapacityOffset);
    }

    [[nodiscard]] const char* data_if_valid_cap() const noexcept {
        static_assert(LayoutT::kBxPtrCanRead &&
                      sizeof(typename LayoutT::BxPtrValueType) == sizeof(void*),
                      "LayoutT::BxPtrValueType must be readable pointer-sized");
        if (base_ == nullptr) {
            return nullptr;
        }
        const std::uint64_t cap = capacity();
        if (cap < kPdxStringSsoMaxLen) {
            return nullptr;
        }
        if (cap >= kPdxStringHeapMinCap) {
            const auto raw_ptr = read_field<typename LayoutT::BxPtrValueType>(base_, LayoutT::kBxPtrOffset);
            return reinterpret_cast<const char*>(raw_ptr);
        }
        return reinterpret_cast<const char*>(base_ + LayoutT::kBxPtrOffset.bytes());
    }

    [[nodiscard]] static const char* c_str_at_index(
        const void* array_base,
        std::size_t index) noexcept
    {
        static_assert(LayoutT::kHasKnownExactSize,
                      "PdxStringConstView::c_str_at_index requires LayoutT::kKnownExactSize");
        if (array_base == nullptr) {
            return nullptr;
        }
        const auto* elem = static_cast<const std::uint8_t*>(array_base) + (index * LayoutT::kKnownExactSize);
        return from_raw(elem).data_if_valid_cap();
    }

private:
    explicit constexpr PdxStringConstView(const std::uint8_t* base) noexcept : base_(base) {}

    const std::uint8_t* base_ = nullptr;
};

template <typename ExtractorLayoutT>
[[nodiscard]] inline const char* read_extractor_target_name_cstr(const void* extractor_base) noexcept {
    static_assert(ExtractorLayoutT::kTargetNameBxPtrCanRead &&
                  ExtractorLayoutT::kTargetNameCapacityCanRead,
                  "ExtractorLayoutT must expose readable target_name_bx_ptr and target_name_capacity");
    if (extractor_base == nullptr) {
        return nullptr;
    }
    const auto* base = static_cast<const std::uint8_t*>(extractor_base);
    const std::uint64_t cap = read_field<std::uint64_t>(base, ExtractorLayoutT::kTargetNameCapacityOffset);
    if (cap >= kPdxStringHeapMinCap) {
        const auto raw_ptr = read_field<std::uintptr_t>(base, ExtractorLayoutT::kTargetNameBxPtrOffset);
        return reinterpret_cast<const char*>(raw_ptr);
    }
    return reinterpret_cast<const char*>(base + ExtractorLayoutT::kTargetNameBxPtrOffset.bytes());
}

} // namespace mts::sdk
