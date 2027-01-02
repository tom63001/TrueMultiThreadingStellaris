#pragma once

#include <cstddef>
#include <cstdint>
#include <type_traits>

#include "mts_sdk/units.h"

namespace mts::sdk {

// ============================================================================
// Non-owning Combat Target Selection & System Fleet Array Views.
// ============================================================================

template <typename LayoutT>
class WeaponSizeWeightEntryConstView {
public:
    constexpr WeaponSizeWeightEntryConstView() noexcept = default;

    [[nodiscard]] static constexpr WeaponSizeWeightEntryConstView from_raw(const void* base) noexcept {
        return WeaponSizeWeightEntryConstView{static_cast<const std::uint8_t*>(base)};
    }

    [[nodiscard]] const void* ship_size() const noexcept {
        static_assert(LayoutT::kShipSizeCanRead && std::is_same_v<typename LayoutT::ShipSizeValueType, std::uintptr_t>);
        return reinterpret_cast<const void*>(read_field<std::uintptr_t>(base_, LayoutT::kShipSizeOffset));
    }

    [[nodiscard]] std::int64_t weight_bonus() const noexcept {
        static_assert(LayoutT::kWeightBonusCanRead && std::is_same_v<typename LayoutT::WeightBonusValueType, std::int64_t>);
        return read_field<std::int64_t>(base_, LayoutT::kWeightBonusOffset);
    }

private:
    explicit constexpr WeaponSizeWeightEntryConstView(const std::uint8_t* base) noexcept : base_(base) {}
    const std::uint8_t* base_ = nullptr;
};

template <typename LayoutT>
class TargetAttrConstView {
public:
    constexpr TargetAttrConstView() noexcept = default;

    [[nodiscard]] static constexpr TargetAttrConstView from_raw(const void* base) noexcept {
        return TargetAttrConstView{static_cast<const std::uint8_t*>(base)};
    }

    [[nodiscard]] bool same_damage_fields(const void* other_raw) const noexcept {
        static_assert(LayoutT::kSizeFactorCanRead && std::is_same_v<typename LayoutT::SizeFactorValueType, std::int64_t>);
        static_assert(LayoutT::kShieldHardeningCanRead && std::is_same_v<typename LayoutT::ShieldHardeningValueType, std::int64_t>);
        static_assert(LayoutT::kArmorHardeningCanRead && std::is_same_v<typename LayoutT::ArmorHardeningValueType, std::int64_t>);
        static_assert(LayoutT::kVsModIdCanRead && std::is_same_v<typename LayoutT::VsModIdValueType, std::int32_t>);
        const auto* other = static_cast<const std::uint8_t*>(other_raw);
        return read_field<std::int64_t>(base_, LayoutT::kSizeFactorOffset) ==
                   read_field<std::int64_t>(other, LayoutT::kSizeFactorOffset) &&
               read_field<std::int64_t>(base_, LayoutT::kShieldHardeningOffset) ==
                   read_field<std::int64_t>(other, LayoutT::kShieldHardeningOffset) &&
               read_field<std::int64_t>(base_, LayoutT::kArmorHardeningOffset) ==
                   read_field<std::int64_t>(other, LayoutT::kArmorHardeningOffset) &&
               read_field<std::int32_t>(base_, LayoutT::kVsModIdOffset) ==
                   read_field<std::int32_t>(other, LayoutT::kVsModIdOffset);
    }

private:
    explicit constexpr TargetAttrConstView(const std::uint8_t* base) noexcept : base_(base) {}
    const std::uint8_t* base_ = nullptr;
};

template <typename LayoutT>
class GalacticObjectFleetsConstView {
public:
    constexpr GalacticObjectFleetsConstView() noexcept = default;

    [[nodiscard]] static constexpr GalacticObjectFleetsConstView from_raw(const void* base) noexcept {
        return GalacticObjectFleetsConstView{static_cast<const std::uint8_t*>(base)};
    }

    [[nodiscard]] const std::uint32_t* fleets_data() const noexcept {
        static_assert(LayoutT::kFleetsDataCanRead && std::is_same_v<typename LayoutT::FleetsDataValueType, std::uintptr_t>);
        return reinterpret_cast<const std::uint32_t*>(read_field<std::uintptr_t>(base_, LayoutT::kFleetsDataOffset));
    }

    [[nodiscard]] std::int32_t fleets_count() const noexcept {
        static_assert(LayoutT::kFleetsCountCanRead && std::is_same_v<typename LayoutT::FleetsCountValueType, std::int32_t>);
        return read_field<std::int32_t>(base_, LayoutT::kFleetsCountOffset);
    }

private:
    explicit constexpr GalacticObjectFleetsConstView(const std::uint8_t* base) noexcept : base_(base) {}
    const std::uint8_t* base_ = nullptr;
};

template <typename LayoutT>
class FleetShipsConstView {
public:
    constexpr FleetShipsConstView() noexcept = default;

    [[nodiscard]] static constexpr FleetShipsConstView from_raw(const void* base) noexcept {
        return FleetShipsConstView{static_cast<const std::uint8_t*>(base)};
    }

    [[nodiscard]] std::int32_t ship_count() const noexcept {
        static_assert(LayoutT::kShipCountCanRead && std::is_same_v<typename LayoutT::ShipCountValueType, std::int32_t>);
        return read_field<std::int32_t>(base_, LayoutT::kShipCountOffset);
    }

    [[nodiscard]] const std::uint8_t* top_order() const noexcept {
        static_assert(LayoutT::kTopOrderCanRead && std::is_same_v<typename LayoutT::TopOrderValueType, std::uintptr_t>);
        return reinterpret_cast<const std::uint8_t*>(read_field<std::uintptr_t>(base_, LayoutT::kTopOrderOffset));
    }

    [[nodiscard]] std::uint32_t mia_state() const noexcept {
        static_assert(LayoutT::kMiaStateCanRead && std::is_same_v<typename LayoutT::MiaStateValueType, std::uint32_t>);
        return read_field<std::uint32_t>(base_, LayoutT::kMiaStateOffset);
    }

    [[nodiscard]] std::int32_t in_combat_count() const noexcept {
        static_assert(LayoutT::kInCombatCountCanRead && std::is_same_v<typename LayoutT::InCombatCountValueType, std::int32_t>);
        return read_field<std::int32_t>(base_, LayoutT::kInCombatCountOffset);
    }

    [[nodiscard]] const std::uint8_t* combat_ptr() const noexcept {
        static_assert(LayoutT::kCombatPtrCanRead && std::is_same_v<typename LayoutT::CombatPtrValueType, std::uintptr_t>);
        return reinterpret_cast<const std::uint8_t*>(read_field<std::uintptr_t>(base_, LayoutT::kCombatPtrOffset));
    }

private:
    explicit constexpr FleetShipsConstView(const std::uint8_t* base) noexcept : base_(base) {}
    const std::uint8_t* base_ = nullptr;
};

} // namespace mts::sdk
