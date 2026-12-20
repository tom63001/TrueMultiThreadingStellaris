#pragma once

#include <cstdint>
#include <type_traits>

#include "mts_sdk/pdx_ref.h"
#include "mts_sdk/units.h"

namespace mts::sdk {

// Non-owning, read-only CStrikeCraft self-handle. The caller checks object lifetime.
template <typename LayoutT>
class StrikeCraftConstView {
public:
    constexpr StrikeCraftConstView() noexcept = default;

    [[nodiscard]] static constexpr StrikeCraftConstView from_raw(const void* strike_craft_base) noexcept {
        if (strike_craft_base == nullptr) {
            return StrikeCraftConstView{nullptr};
        }
        return StrikeCraftConstView{static_cast<const std::uint8_t*>(strike_craft_base)};
    }

    [[nodiscard]] constexpr bool is_null() const noexcept {
        return base_ == nullptr;
    }

    [[nodiscard]] explicit constexpr operator bool() const noexcept {
        return base_ != nullptr;
    }

    [[nodiscard]] PdxRef<CStrikeCraft> handle() const noexcept {
        static_assert(LayoutT::kHandleCanRead &&
                      std::is_same_v<typename LayoutT::HandleValueType, std::uint32_t>,
                      "LayoutT::HandleValueType must be readable std::uint32_t");
        const std::uint32_t raw_h = read_field<std::uint32_t>(base_, LayoutT::kHandleOffset);
        return PdxRef<CStrikeCraft>::from_raw(raw_h);
    }

private:
    explicit constexpr StrikeCraftConstView(const std::uint8_t* base) noexcept : base_(base) {}

    const std::uint8_t* base_ = nullptr;
};

} // namespace mts::sdk
