#pragma once

#include <cstdint>
#include <type_traits>

#include "mts_sdk/pdx_ref.h"
#include "mts_sdk/units.h"

namespace mts::sdk {

// Non-owning, read-only CArmy self-handle. The caller checks object lifetime.
template <typename LayoutT>
class ArmyConstView {
public:
    constexpr ArmyConstView() noexcept = default;

    [[nodiscard]] static constexpr ArmyConstView from_raw(const void* army_base) noexcept {
        if (army_base == nullptr) {
            return ArmyConstView{nullptr};
        }
        return ArmyConstView{static_cast<const std::uint8_t*>(army_base)};
    }

    [[nodiscard]] constexpr bool is_null() const noexcept {
        return base_ == nullptr;
    }

    [[nodiscard]] explicit constexpr operator bool() const noexcept {
        return base_ != nullptr;
    }

    [[nodiscard]] PdxRef<CArmy> handle() const noexcept {
        static_assert(LayoutT::kHandleCanRead &&
                      std::is_same_v<typename LayoutT::HandleValueType, std::uint32_t>,
                      "LayoutT::HandleValueType must be readable std::uint32_t");
        const std::uint32_t raw_h = read_field<std::uint32_t>(base_, LayoutT::kHandleOffset);
        return PdxRef<CArmy>::from_raw(raw_h);
    }

private:
    explicit constexpr ArmyConstView(const std::uint8_t* base) noexcept : base_(base) {}

    const std::uint8_t* base_ = nullptr;
};

} // namespace mts::sdk
