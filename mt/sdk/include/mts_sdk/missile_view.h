#pragma once

#include <cstdint>
#include <type_traits>

#include "mts_sdk/pdx_ref.h"
#include "mts_sdk/units.h"

namespace mts::sdk {

// Non-owning, read-only CMissile self-handle. The caller checks object lifetime.
template <typename LayoutT>
class MissileConstView {
public:
    constexpr MissileConstView() noexcept = default;

    [[nodiscard]] static constexpr MissileConstView from_raw(const void* missile_base) noexcept {
        if (missile_base == nullptr) {
            return MissileConstView{nullptr};
        }
        return MissileConstView{static_cast<const std::uint8_t*>(missile_base)};
    }

    [[nodiscard]] constexpr bool is_null() const noexcept {
        return base_ == nullptr;
    }

    [[nodiscard]] explicit constexpr operator bool() const noexcept {
        return base_ != nullptr;
    }

    [[nodiscard]] PdxRef<CMissile> handle() const noexcept {
        static_assert(LayoutT::kHandleCanRead &&
                      std::is_same_v<typename LayoutT::HandleValueType, std::uint32_t>,
                      "LayoutT::HandleValueType must be readable std::uint32_t");
        const std::uint32_t raw_h = read_field<std::uint32_t>(base_, LayoutT::kHandleOffset);
        return PdxRef<CMissile>::from_raw(raw_h);
    }

private:
    explicit constexpr MissileConstView(const std::uint8_t* base) noexcept : base_(base) {}

    const std::uint8_t* base_ = nullptr;
};

} // namespace mts::sdk
