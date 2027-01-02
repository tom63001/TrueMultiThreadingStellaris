#pragma once

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <type_traits>

#include "mts_sdk/units.h"

namespace mts::sdk {

// ============================================================================
// Non-owning System 3D Battle Render (S9D) & Clausewitz Scene Entity Views.
// ============================================================================

template <typename LayoutT>
class ShipRenderConstView {
public:
    constexpr ShipRenderConstView() noexcept = default;

    [[nodiscard]] static constexpr ShipRenderConstView from_raw(const void* base) noexcept {
        return ShipRenderConstView{static_cast<const std::uint8_t*>(base)};
    }

    [[nodiscard]] const std::uint8_t* spatial_subobj_ptr() const noexcept {
        static_assert(LayoutT::kSpatialSubobjCanRead);
        return base_ + LayoutT::kSpatialSubobjOffset.bytes();
    }

    [[nodiscard]] const std::uint8_t* section_provider_ptr() const noexcept {
        static_assert(LayoutT::kSectionProviderCanRead);
        return base_ + LayoutT::kSectionProviderOffset.bytes();
    }

    [[nodiscard]] std::uintptr_t section_provider_vptr() const noexcept {
        static_assert(LayoutT::kSectionProviderCanRead && std::is_same_v<typename LayoutT::SectionProviderValueType, std::uintptr_t>);
        return read_field<std::uintptr_t>(base_, LayoutT::kSectionProviderOffset);
    }

    [[nodiscard]] std::uint32_t fleet_handle() const noexcept {
        static_assert(LayoutT::kFleetHandleCanRead && std::is_same_v<typename LayoutT::FleetHandleValueType, std::uint32_t>);
        return read_field<std::uint32_t>(base_, LayoutT::kFleetHandleOffset);
    }

    [[nodiscard]] std::uint64_t cur_pos_x_fp() const noexcept {
        static_assert(LayoutT::kCurPosXFpCanRead && std::is_same_v<typename LayoutT::CurPosXFpValueType, std::uint64_t>);
        return read_field<std::uint64_t>(base_, LayoutT::kCurPosXFpOffset);
    }

    [[nodiscard]] std::uint64_t cur_pos_y_fp() const noexcept {
        static_assert(LayoutT::kCurPosYFpCanRead && std::is_same_v<typename LayoutT::CurPosYFpValueType, std::uint64_t>);
        return read_field<std::uint64_t>(base_, LayoutT::kCurPosYFpOffset);
    }

    [[nodiscard]] std::uint32_t cur_sys_id() const noexcept {
        static_assert(LayoutT::kCurSysIdCanRead && std::is_same_v<typename LayoutT::CurSysIdValueType, std::uint32_t>);
        return read_field<std::uint32_t>(base_, LayoutT::kCurSysIdOffset);
    }

    [[nodiscard]] std::uint64_t prev_pos_x_fp() const noexcept {
        static_assert(LayoutT::kPrevPosXFpCanRead && std::is_same_v<typename LayoutT::PrevPosXFpValueType, std::uint64_t>);
        return read_field<std::uint64_t>(base_, LayoutT::kPrevPosXFpOffset);
    }

    [[nodiscard]] std::uint64_t prev_pos_y_fp() const noexcept {
        static_assert(LayoutT::kPrevPosYFpCanRead && std::is_same_v<typename LayoutT::PrevPosYFpValueType, std::uint64_t>);
        return read_field<std::uint64_t>(base_, LayoutT::kPrevPosYFpOffset);
    }

    [[nodiscard]] std::uint32_t prev_sys_id() const noexcept {
        static_assert(LayoutT::kPrevSysIdCanRead && std::is_same_v<typename LayoutT::PrevSysIdValueType, std::uint32_t>);
        return read_field<std::uint32_t>(base_, LayoutT::kPrevSysIdOffset);
    }

    [[nodiscard]] std::int64_t cur_heading_fp() const noexcept {
        static_assert(LayoutT::kCurHeadingFpCanRead && std::is_same_v<typename LayoutT::CurHeadingFpValueType, std::int64_t>);
        return read_field<std::int64_t>(base_, LayoutT::kCurHeadingFpOffset);
    }

    [[nodiscard]] std::int64_t target_heading_fp() const noexcept {
        static_assert(LayoutT::kTargetHeadingFpCanRead && std::is_same_v<typename LayoutT::TargetHeadingFpValueType, std::int64_t>);
        return read_field<std::int64_t>(base_, LayoutT::kTargetHeadingFpOffset);
    }

    [[nodiscard]] const void* hull_damage_base_ptr() const noexcept {
        static_assert(LayoutT::kHullDamageBaseCanRead);
        return base_ + LayoutT::kHullDamageBaseOffset.bytes();
    }

    [[nodiscard]] std::int64_t tractor_beam_source_fp() const noexcept {
        static_assert(LayoutT::kTractorBeamSourceFpCanRead && std::is_same_v<typename LayoutT::TractorBeamSourceFpValueType, std::int64_t>);
        return read_field<std::int64_t>(base_, LayoutT::kTractorBeamSourceFpOffset);
    }

    [[nodiscard]] const std::uint8_t* auras_data() const noexcept {
        static_assert(LayoutT::kAurasDataCanRead && std::is_same_v<typename LayoutT::AurasDataValueType, std::uintptr_t>);
        return reinterpret_cast<const std::uint8_t*>(read_field<std::uintptr_t>(base_, LayoutT::kAurasDataOffset));
    }

    [[nodiscard]] std::int32_t auras_count() const noexcept {
        static_assert(LayoutT::kAurasCountCanRead && std::is_same_v<typename LayoutT::AurasCountValueType, std::int32_t>);
        return read_field<std::int32_t>(base_, LayoutT::kAurasCountOffset);
    }

    [[nodiscard]] std::int32_t combat_stance_state() const noexcept {
        static_assert(LayoutT::kCombatStanceStateCanRead && std::is_same_v<typename LayoutT::CombatStanceStateValueType, std::int32_t>);
        return read_field<std::int32_t>(base_, LayoutT::kCombatStanceStateOffset);
    }

    [[nodiscard]] const void* hull_max_base_ptr() const noexcept {
        static_assert(LayoutT::kHullMaxBaseCanRead);
        return base_ + LayoutT::kHullMaxBaseOffset.bytes();
    }

    [[nodiscard]] std::int64_t cloak_fp() const noexcept {
        static_assert(LayoutT::kCloakFpCanRead && std::is_same_v<typename LayoutT::CloakFpValueType, std::int64_t>);
        return read_field<std::int64_t>(base_, LayoutT::kCloakFpOffset);
    }

private:
    explicit constexpr ShipRenderConstView(const std::uint8_t* base) noexcept : base_(base) {}
    const std::uint8_t* base_ = nullptr;
};

template <typename LayoutT, bool Writable = true>
class ShipGraphicsManagerView {
    using Storage = std::conditional_t<Writable, void, const void>;
    using Byte = std::conditional_t<Writable, std::uint8_t, const std::uint8_t>;

public:
    constexpr ShipGraphicsManagerView() noexcept = default;

    [[nodiscard]] static constexpr ShipGraphicsManagerView from_raw(Storage* base) noexcept {
        return ShipGraphicsManagerView{static_cast<Byte*>(base)};
    }

    [[nodiscard]] static constexpr auto from_const_raw(const void* base) noexcept {
        return ShipGraphicsManagerView<LayoutT, false>::from_raw(base);
    }

    [[nodiscard]] std::uint8_t* ships() const noexcept {
        static_assert(LayoutT::kShipsCanRead && std::is_same_v<typename LayoutT::ShipsValueType, std::uintptr_t>);
        return reinterpret_cast<std::uint8_t*>(read_field<std::uintptr_t>(base_, LayoutT::kShipsOffset));
    }

    [[nodiscard]] std::int32_t ships_count() const noexcept {
        static_assert(LayoutT::kShipsCountCanRead && std::is_same_v<typename LayoutT::ShipsCountValueType, std::int32_t>);
        return read_field<std::int32_t>(base_, LayoutT::kShipsCountOffset);
    }

    void set_ships_count(std::int32_t v) const noexcept requires Writable {
        static_assert(LayoutT::kShipsCountCanWrite && std::is_same_v<typename LayoutT::ShipsCountValueType, std::int32_t>);
        std::memcpy(base_ + LayoutT::kShipsCountOffset.bytes(), &v, sizeof(v));
    }

    [[nodiscard]] std::uint8_t* trails() const noexcept {
        static_assert(LayoutT::kTrailsCanRead && std::is_same_v<typename LayoutT::TrailsValueType, std::uintptr_t>);
        return reinterpret_cast<std::uint8_t*>(read_field<std::uintptr_t>(base_, LayoutT::kTrailsOffset));
    }

    void set_active_count(std::int32_t v) const noexcept requires Writable {
        static_assert(LayoutT::kActiveCountCanWrite && std::is_same_v<typename LayoutT::ActiveCountValueType, std::int32_t>);
        std::memcpy(base_ + LayoutT::kActiveCountOffset.bytes(), &v, sizeof(v));
    }

    [[nodiscard]] void* scene_gfx_ptr() const noexcept requires Writable {
        static_assert(LayoutT::kSceneGfxCanRead);
        return base_ + LayoutT::kSceneGfxOffset.bytes();
    }

    [[nodiscard]] std::int32_t timestamps_count() const noexcept {
        static_assert(LayoutT::kTimestampsCountCanRead && std::is_same_v<typename LayoutT::TimestampsCountValueType, std::int32_t>);
        return read_field<std::int32_t>(base_, LayoutT::kTimestampsCountOffset);
    }

    void set_timestamps_count(std::int32_t v) const noexcept requires Writable {
        static_assert(LayoutT::kTimestampsCountCanWrite && std::is_same_v<typename LayoutT::TimestampsCountValueType, std::int32_t>);
        std::memcpy(base_ + LayoutT::kTimestampsCountOffset.bytes(), &v, sizeof(v));
    }

private:
    explicit constexpr ShipGraphicsManagerView(Byte* base) noexcept : base_(base) {}
    Byte* base_ = nullptr;
};

template <typename LayoutT, bool Writable = true>
class ShipGraphicsView {
    using Storage = std::conditional_t<Writable, void, const void>;
    using Byte = std::conditional_t<Writable, std::uint8_t, const std::uint8_t>;

public:
    constexpr ShipGraphicsView() noexcept = default;

    [[nodiscard]] static constexpr ShipGraphicsView from_raw(Storage* base) noexcept {
        return ShipGraphicsView{static_cast<Byte*>(base)};
    }

    [[nodiscard]] static constexpr auto from_const_raw(const void* base) noexcept {
        return ShipGraphicsView<LayoutT, false>::from_raw(base);
    }

    [[nodiscard]] std::uint8_t engine_windup_state() const noexcept {
        static_assert(LayoutT::kEngineWindupStateCanRead && std::is_same_v<typename LayoutT::EngineWindupStateValueType, std::uint8_t>);
        return read_field<std::uint8_t>(base_, LayoutT::kEngineWindupStateOffset);
    }

    [[nodiscard]] std::uint8_t engine_combat_flag() const noexcept {
        static_assert(LayoutT::kEngineCombatFlagCanRead && std::is_same_v<typename LayoutT::EngineCombatFlagValueType, std::uint8_t>);
        return read_field<std::uint8_t>(base_, LayoutT::kEngineCombatFlagOffset);
    }

    [[nodiscard]] std::uint32_t ship_handle() const noexcept {
        static_assert(LayoutT::kShipHandleCanRead && std::is_same_v<typename LayoutT::ShipHandleValueType, std::uint32_t>);
        return read_field<std::uint32_t>(base_, LayoutT::kShipHandleOffset);
    }

    [[nodiscard]] std::uint8_t entity_ready() const noexcept {
        static_assert(LayoutT::kEntityReadyCanRead && std::is_same_v<typename LayoutT::EntityReadyValueType, std::uint8_t>);
        return read_field<std::uint8_t>(base_, LayoutT::kEntityReadyOffset);
    }

    [[nodiscard]] std::int32_t engine_state_a() const noexcept {
        static_assert(LayoutT::kEngineStateACanRead && std::is_same_v<typename LayoutT::EngineStateAValueType, std::int32_t>);
        return read_field<std::int32_t>(base_, LayoutT::kEngineStateAOffset);
    }

    [[nodiscard]] std::int32_t engine_state_b() const noexcept {
        static_assert(LayoutT::kEngineStateBCanRead && std::is_same_v<typename LayoutT::EngineStateBValueType, std::int32_t>);
        return read_field<std::int32_t>(base_, LayoutT::kEngineStateBOffset);
    }

    [[nodiscard]] std::int32_t engine_state_c() const noexcept {
        static_assert(LayoutT::kEngineStateCCanRead && std::is_same_v<typename LayoutT::EngineStateCValueType, std::int32_t>);
        return read_field<std::int32_t>(base_, LayoutT::kEngineStateCOffset);
    }

    [[nodiscard]] std::int32_t state_mode() const noexcept {
        static_assert(LayoutT::kStateModeCanRead && std::is_same_v<typename LayoutT::StateModeValueType, std::int32_t>);
        return read_field<std::int32_t>(base_, LayoutT::kStateModeOffset);
    }

    [[nodiscard]] std::uintptr_t slots_ptr() const noexcept {
        static_assert(LayoutT::kSlotsPtrCanRead && std::is_same_v<typename LayoutT::SlotsPtrValueType, std::uintptr_t>);
        return read_field<std::uintptr_t>(base_, LayoutT::kSlotsPtrOffset);
    }

    [[nodiscard]] std::int32_t slots_count() const noexcept {
        static_assert(LayoutT::kSlotsCountCanRead && std::is_same_v<typename LayoutT::SlotsCountValueType, std::int32_t>);
        return read_field<std::int32_t>(base_, LayoutT::kSlotsCountOffset);
    }

    [[nodiscard]] float hull_yaw() const noexcept {
        static_assert(LayoutT::kHullYawCanRead && std::is_same_v<typename LayoutT::HullYawValueType, float>);
        return read_field<float>(base_, LayoutT::kHullYawOffset);
    }

    [[nodiscard]] bool has_any_aux_effect_handle() const noexcept {
        static_assert(LayoutT::kEffectHandle128CanRead && LayoutT::kEffectHandle130CanRead &&
                      LayoutT::kEffectHandle140CanRead && LayoutT::kEffectHandle148CanRead &&
                      LayoutT::kEffectHandle170CanRead);
        return read_field<std::uintptr_t>(base_, LayoutT::kEffectHandle128Offset) != 0u ||
               read_field<std::uintptr_t>(base_, LayoutT::kEffectHandle130Offset) != 0u ||
               read_field<std::uintptr_t>(base_, LayoutT::kEffectHandle140Offset) != 0u ||
               read_field<std::uintptr_t>(base_, LayoutT::kEffectHandle148Offset) != 0u ||
               read_field<std::uintptr_t>(base_, LayoutT::kEffectHandle170Offset) != 0u;
    }

    [[nodiscard]] std::int32_t damage_fx_count() const noexcept {
        static_assert(LayoutT::kDamageFxCountCanRead && std::is_same_v<typename LayoutT::DamageFxCountValueType, std::int32_t>);
        return read_field<std::int32_t>(base_, LayoutT::kDamageFxCountOffset);
    }

    [[nodiscard]] std::int32_t shield_hit_count() const noexcept {
        static_assert(LayoutT::kShieldHitCountCanRead && std::is_same_v<typename LayoutT::ShieldHitCountValueType, std::int32_t>);
        return read_field<std::int32_t>(base_, LayoutT::kShieldHitCountOffset);
    }

    [[nodiscard]] std::int32_t aura_fx_count() const noexcept {
        static_assert(LayoutT::kAuraFxCountCanRead && std::is_same_v<typename LayoutT::AuraFxCountValueType, std::int32_t>);
        return read_field<std::int32_t>(base_, LayoutT::kAuraFxCountOffset);
    }

    [[nodiscard]] std::int32_t ftl_fx_state() const noexcept {
        static_assert(LayoutT::kFtlFxStateCanRead && std::is_same_v<typename LayoutT::FtlFxStateValueType, std::int32_t>);
        return read_field<std::int32_t>(base_, LayoutT::kFtlFxStateOffset);
    }

    [[nodiscard]] std::uint8_t ftl_fx_active() const noexcept {
        static_assert(LayoutT::kFtlFxActiveCanRead && std::is_same_v<typename LayoutT::FtlFxActiveValueType, std::uint8_t>);
        return read_field<std::uint8_t>(base_, LayoutT::kFtlFxActiveOffset);
    }

    [[nodiscard]] float anim_clock() const noexcept {
        static_assert(LayoutT::kAnimClockCanRead && std::is_same_v<typename LayoutT::AnimClockValueType, float>);
        return read_field<float>(base_, LayoutT::kAnimClockOffset);
    }

    void add_anim_clock(float dt_real) const noexcept requires Writable {
        static_assert(LayoutT::kAnimClockCanRead && LayoutT::kAnimClockCanWrite &&
                      std::is_same_v<typename LayoutT::AnimClockValueType, float>);
        const float next = read_field<float>(base_, LayoutT::kAnimClockOffset) + dt_real;
        std::memcpy(base_ + LayoutT::kAnimClockOffset.bytes(), &next, sizeof(next));
    }

    [[nodiscard]] float death_dur() const noexcept {
        static_assert(LayoutT::kDeathDurCanRead && std::is_same_v<typename LayoutT::DeathDurValueType, float>);
        return read_field<float>(base_, LayoutT::kDeathDurOffset);
    }

    [[nodiscard]] float death_elapsed() const noexcept {
        static_assert(LayoutT::kDeathElapsedCanRead && std::is_same_v<typename LayoutT::DeathElapsedValueType, float>);
        return read_field<float>(base_, LayoutT::kDeathElapsedOffset);
    }

    void set_cloak_alpha(float v) const noexcept requires Writable {
        static_assert(LayoutT::kCloakAlphaCanWrite && std::is_same_v<typename LayoutT::CloakAlphaValueType, float>);
        std::memcpy(base_ + LayoutT::kCloakAlphaOffset.bytes(), &v, sizeof(v));
    }

    [[nodiscard]] float dissolve_ratio() const noexcept {
        static_assert(LayoutT::kDissolveRatioCanRead && std::is_same_v<typename LayoutT::DissolveRatioValueType, float>);
        return read_field<float>(base_, LayoutT::kDissolveRatioOffset);
    }

    void set_dissolve_ratio(float v) const noexcept requires Writable {
        static_assert(LayoutT::kDissolveRatioCanWrite && std::is_same_v<typename LayoutT::DissolveRatioValueType, float>);
        std::memcpy(base_ + LayoutT::kDissolveRatioOffset.bytes(), &v, sizeof(v));
    }

    void set_dissolve_aux(float v) const noexcept requires Writable {
        static_assert(LayoutT::kDissolveAuxCanWrite && std::is_same_v<typename LayoutT::DissolveAuxValueType, float>);
        std::memcpy(base_ + LayoutT::kDissolveAuxOffset.bytes(), &v, sizeof(v));
    }

    [[nodiscard]] void* light_uniforms_ptr() const noexcept requires Writable {
        static_assert(LayoutT::kLightUniforms0CanRead && LayoutT::kLightUniforms0CanWrite);
        return base_ + LayoutT::kLightUniforms0Offset.bytes();
    }

private:
    explicit constexpr ShipGraphicsView(Byte* base) noexcept : base_(base) {}
    Byte* base_ = nullptr;
};

template <typename LayoutT>
class ShipGfxSlotConstView {
public:
    constexpr ShipGfxSlotConstView() noexcept = default;

    [[nodiscard]] static constexpr ShipGfxSlotConstView from_raw(const void* base) noexcept {
        return ShipGfxSlotConstView{static_cast<const std::uint8_t*>(base)};
    }

    [[nodiscard]] std::uint8_t* sections_ptr() const noexcept {
        static_assert(LayoutT::kSectionsPtrCanRead && std::is_same_v<typename LayoutT::SectionsPtrValueType, std::uintptr_t>);
        return reinterpret_cast<std::uint8_t*>(read_field<std::uintptr_t>(base_, LayoutT::kSectionsPtrOffset));
    }

    [[nodiscard]] std::int32_t sections_count() const noexcept {
        static_assert(LayoutT::kSectionsCountCanRead && std::is_same_v<typename LayoutT::SectionsCountValueType, std::int32_t>);
        return read_field<std::int32_t>(base_, LayoutT::kSectionsCountOffset);
    }

private:
    explicit constexpr ShipGfxSlotConstView(const std::uint8_t* base) noexcept : base_(base) {}
    const std::uint8_t* base_ = nullptr;
};

template <typename LayoutT>
class ShipSectionGraphicsConstView {
public:
    constexpr ShipSectionGraphicsConstView() noexcept = default;

    [[nodiscard]] static constexpr ShipSectionGraphicsConstView from_raw(const void* base) noexcept {
        return ShipSectionGraphicsConstView{static_cast<const std::uint8_t*>(base)};
    }

    [[nodiscard]] std::uint8_t* turrets_ptr() const noexcept {
        static_assert(LayoutT::kTurretsPtrCanRead && std::is_same_v<typename LayoutT::TurretsPtrValueType, std::uintptr_t>);
        return reinterpret_cast<std::uint8_t*>(read_field<std::uintptr_t>(base_, LayoutT::kTurretsPtrOffset));
    }

    [[nodiscard]] std::int32_t turrets_count() const noexcept {
        static_assert(LayoutT::kTurretsCountCanRead && std::is_same_v<typename LayoutT::TurretsCountValueType, std::int32_t>);
        return read_field<std::int32_t>(base_, LayoutT::kTurretsCountOffset);
    }

    [[nodiscard]] std::int32_t entities_count() const noexcept {
        static_assert(LayoutT::kEntitiesCountCanRead && std::is_same_v<typename LayoutT::EntitiesCountValueType, std::int32_t>);
        return read_field<std::int32_t>(base_, LayoutT::kEntitiesCountOffset);
    }

private:
    explicit constexpr ShipSectionGraphicsConstView(const std::uint8_t* base) noexcept : base_(base) {}
    const std::uint8_t* base_ = nullptr;
};

template <typename LayoutT>
class TurretGraphicsConstView {
public:
    constexpr TurretGraphicsConstView() noexcept = default;

    [[nodiscard]] static constexpr TurretGraphicsConstView from_raw(const void* base) noexcept {
        return TurretGraphicsConstView{static_cast<const std::uint8_t*>(base)};
    }

    [[nodiscard]] void* target_entity() const noexcept {
        static_assert(LayoutT::kTargetEntityCanRead && std::is_same_v<typename LayoutT::TargetEntityValueType, std::uintptr_t>);
        return reinterpret_cast<void*>(read_field<std::uintptr_t>(base_, LayoutT::kTargetEntityOffset));
    }

    [[nodiscard]] std::int32_t last_shots() const noexcept {
        static_assert(LayoutT::kLastShotsCanRead && std::is_same_v<typename LayoutT::LastShotsValueType, std::int32_t>);
        return read_field<std::int32_t>(base_, LayoutT::kLastShotsOffset);
    }

    [[nodiscard]] std::int32_t weapon_sec_idx() const noexcept {
        static_assert(LayoutT::kWeaponSecIdxCanRead && std::is_same_v<typename LayoutT::WeaponSecIdxValueType, std::int32_t>);
        return read_field<std::int32_t>(base_, LayoutT::kWeaponSecIdxOffset);
    }

    [[nodiscard]] std::int32_t weapon_idx() const noexcept {
        static_assert(LayoutT::kWeaponIdxCanRead && std::is_same_v<typename LayoutT::WeaponIdxValueType, std::int32_t>);
        return read_field<std::int32_t>(base_, LayoutT::kWeaponIdxOffset);
    }

    [[nodiscard]] std::int32_t mount_idx() const noexcept {
        static_assert(LayoutT::kMountIdxCanRead && std::is_same_v<typename LayoutT::MountIdxValueType, std::int32_t>);
        return read_field<std::int32_t>(base_, LayoutT::kMountIdxOffset);
    }

    [[nodiscard]] std::int32_t muzzle_slot() const noexcept {
        static_assert(LayoutT::kMuzzleSlotCanRead && std::is_same_v<typename LayoutT::MuzzleSlotValueType, std::int32_t>);
        return read_field<std::int32_t>(base_, LayoutT::kMuzzleSlotOffset);
    }

    [[nodiscard]] void* muzzle_entity_by_slot(std::int32_t mslot) const noexcept {
        static_assert(LayoutT::kMuzzleEnt0CanRead && LayoutT::kMuzzleEnt1CanRead);
        if (mslot == 0) {
            return reinterpret_cast<void*>(read_field<std::uintptr_t>(base_, LayoutT::kMuzzleEnt0Offset));
        }
        if (mslot == 1) {
            return reinterpret_cast<void*>(read_field<std::uintptr_t>(base_, LayoutT::kMuzzleEnt1Offset));
        }
        return nullptr;
    }

    [[nodiscard]] void* charge_effect() const noexcept {
        static_assert(LayoutT::kChargeEffectCanRead && std::is_same_v<typename LayoutT::ChargeEffectValueType, std::uintptr_t>);
        return reinterpret_cast<void*>(read_field<std::uintptr_t>(base_, LayoutT::kChargeEffectOffset));
    }

private:
    explicit constexpr TurretGraphicsConstView(const std::uint8_t* base) noexcept : base_(base) {}
    const std::uint8_t* base_ = nullptr;
};

template <typename LayoutT>
class ShipWeaponComponentConstView {
public:
    constexpr ShipWeaponComponentConstView() noexcept = default;

    [[nodiscard]] static constexpr ShipWeaponComponentConstView from_raw(const void* base) noexcept {
        return ShipWeaponComponentConstView{static_cast<const std::uint8_t*>(base)};
    }

    [[nodiscard]] const void* target_resolver_subobj_ptr() const noexcept {
        static_assert(LayoutT::kTargetResolverSubobjCanRead);
        return base_ + LayoutT::kTargetResolverSubobjOffset.bytes();
    }

    [[nodiscard]] std::int64_t cooldown_fp() const noexcept {
        static_assert(LayoutT::kCooldownFpCanRead && std::is_same_v<typename LayoutT::CooldownFpValueType, std::int64_t>);
        return read_field<std::int64_t>(base_, LayoutT::kCooldownFpOffset);
    }

    [[nodiscard]] std::int32_t shots_fired() const noexcept {
        static_assert(LayoutT::kShotsFiredCanRead && std::is_same_v<typename LayoutT::ShotsFiredValueType, std::int32_t>);
        return read_field<std::int32_t>(base_, LayoutT::kShotsFiredOffset);
    }

    [[nodiscard]] const void* weapon_template() const noexcept {
        static_assert(LayoutT::kWeaponTemplateCanRead && std::is_same_v<typename LayoutT::WeaponTemplateValueType, std::uintptr_t>);
        return reinterpret_cast<const void*>(read_field<std::uintptr_t>(base_, LayoutT::kWeaponTemplateOffset));
    }

    [[nodiscard]] std::uint8_t disabled_flag() const noexcept {
        static_assert(LayoutT::kDisabledFlagCanRead && std::is_same_v<typename LayoutT::DisabledFlagValueType, std::uint8_t>);
        return read_field<std::uint8_t>(base_, LayoutT::kDisabledFlagOffset);
    }

private:
    explicit constexpr ShipWeaponComponentConstView(const std::uint8_t* base) noexcept : base_(base) {}
    const std::uint8_t* base_ = nullptr;
};

template <typename LayoutT>
class ProjectileGfxConstView {
public:
    constexpr ProjectileGfxConstView() noexcept = default;

    [[nodiscard]] static constexpr ProjectileGfxConstView from_raw(const void* base) noexcept {
        return ProjectileGfxConstView{static_cast<const std::uint8_t*>(base)};
    }

    [[nodiscard]] std::int32_t charge_entity_count() const noexcept {
        static_assert(LayoutT::kChargeEntityCountCanRead && std::is_same_v<typename LayoutT::ChargeEntityCountValueType, std::int32_t>);
        return read_field<std::int32_t>(base_, LayoutT::kChargeEntityCountOffset);
    }

    [[nodiscard]] bool has_cooldown_anim() const noexcept {
        static_assert(LayoutT::kCooldownAnimACanRead && LayoutT::kCooldownAnimBCanRead && LayoutT::kCooldownAnimCCanRead);
        return read_field<std::int32_t>(base_, LayoutT::kCooldownAnimAOffset) != 0 ||
               read_field<std::int32_t>(base_, LayoutT::kCooldownAnimBOffset) != 0 ||
               read_field<std::int32_t>(base_, LayoutT::kCooldownAnimCOffset) != 0;
    }

private:
    explicit constexpr ProjectileGfxConstView(const std::uint8_t* base) noexcept : base_(base) {}
    const std::uint8_t* base_ = nullptr;
};

template <typename LayoutT>
class PdxEntityEmitterAttachmentConstView {
public:
    constexpr PdxEntityEmitterAttachmentConstView() noexcept = default;

    [[nodiscard]] static constexpr PdxEntityEmitterAttachmentConstView from_raw(const void* base) noexcept {
        return PdxEntityEmitterAttachmentConstView{static_cast<const std::uint8_t*>(base)};
    }

    [[nodiscard]] std::uint8_t* emitter_obj() const noexcept {
        static_assert(LayoutT::kEmitterObjCanRead && std::is_same_v<typename LayoutT::EmitterObjValueType, std::uintptr_t>);
        return reinterpret_cast<std::uint8_t*>(read_field<std::uintptr_t>(base_, LayoutT::kEmitterObjOffset));
    }

    [[nodiscard]] float* world_mat_dest() const noexcept {
        static_assert(LayoutT::kWorldMatDestCanRead && std::is_same_v<typename LayoutT::WorldMatDestValueType, std::uintptr_t>);
        return reinterpret_cast<float*>(read_field<std::uintptr_t>(base_, LayoutT::kWorldMatDestOffset));
    }

    [[nodiscard]] const std::uint8_t* owner_entity() const noexcept {
        static_assert(LayoutT::kOwnerEntityCanRead && std::is_same_v<typename LayoutT::OwnerEntityValueType, std::uintptr_t>);
        return reinterpret_cast<const std::uint8_t*>(read_field<std::uintptr_t>(base_, LayoutT::kOwnerEntityOffset));
    }

    [[nodiscard]] const std::uint8_t* attach_mesh() const noexcept {
        static_assert(LayoutT::kAttachMeshCanRead && std::is_same_v<typename LayoutT::AttachMeshValueType, std::uintptr_t>);
        return reinterpret_cast<const std::uint8_t*>(read_field<std::uintptr_t>(base_, LayoutT::kAttachMeshOffset));
    }

    [[nodiscard]] std::int32_t attach_idx() const noexcept {
        static_assert(LayoutT::kAttachIdxCanRead && std::is_same_v<typename LayoutT::AttachIdxValueType, std::int32_t>);
        return read_field<std::int32_t>(base_, LayoutT::kAttachIdxOffset);
    }

    [[nodiscard]] std::int32_t attach_type() const noexcept {
        static_assert(LayoutT::kAttachTypeCanRead && std::is_same_v<typename LayoutT::AttachTypeValueType, std::int32_t>);
        return read_field<std::int32_t>(base_, LayoutT::kAttachTypeOffset);
    }

    [[nodiscard]] std::uint8_t active_flag() const noexcept {
        static_assert(LayoutT::kActiveFlagCanRead && std::is_same_v<typename LayoutT::ActiveFlagValueType, std::uint8_t>);
        return read_field<std::uint8_t>(base_, LayoutT::kActiveFlagOffset);
    }

private:
    explicit constexpr PdxEntityEmitterAttachmentConstView(const std::uint8_t* base) noexcept : base_(base) {}
    const std::uint8_t* base_ = nullptr;
};

template <typename LayoutT, bool Writable = true>
class PdxEntityRenderView {
    using Storage = std::conditional_t<Writable, void, const void>;
    using Byte = std::conditional_t<Writable, std::uint8_t, const std::uint8_t>;

public:
    constexpr PdxEntityRenderView() noexcept = default;

    [[nodiscard]] static constexpr PdxEntityRenderView from_raw(Storage* base) noexcept {
        return PdxEntityRenderView{static_cast<Byte*>(base)};
    }

    [[nodiscard]] static constexpr auto from_const_raw(const void* base) noexcept {
        return PdxEntityRenderView<LayoutT, false>::from_raw(base);
    }

    [[nodiscard]] const std::uint8_t* descriptor() const noexcept {
        static_assert(LayoutT::kDescriptorCanRead);
        return reinterpret_cast<const std::uint8_t*>(read_field<std::uintptr_t>(base_, LayoutT::kDescriptorOffset));
    }

    [[nodiscard]] std::uint8_t* mesh_obj() const noexcept {
        static_assert(LayoutT::kMeshObjCanRead);
        return reinterpret_cast<std::uint8_t*>(read_field<std::uintptr_t>(base_, LayoutT::kMeshObjOffset));
    }

    void read_local_mat16(void* dst64) const noexcept {
        static_assert(LayoutT::kLocalMat0CanRead);
        std::memcpy(dst64, base_ + LayoutT::kLocalMat0Offset.bytes(), 16u * sizeof(float));
    }

    void write_local_mat16(const void* src64) const noexcept requires Writable {
        static_assert(LayoutT::kLocalMat0CanWrite);
        std::memcpy(base_ + LayoutT::kLocalMat0Offset.bytes(), src64, 16u * sizeof(float));
    }

    [[nodiscard]] double anim_time() const noexcept {
        static_assert(LayoutT::kAnimTimeCanRead);
        return read_field<double>(base_, LayoutT::kAnimTimeOffset);
    }

    void set_anim_time(double v) const noexcept requires Writable {
        static_assert(LayoutT::kAnimTimeCanWrite);
        std::memcpy(base_ + LayoutT::kAnimTimeOffset.bytes(), &v, sizeof(v));
    }

    [[nodiscard]] double clock_time() const noexcept {
        static_assert(LayoutT::kClockTimeCanRead);
        return read_field<double>(base_, LayoutT::kClockTimeOffset);
    }

    void set_clock_time(double v) const noexcept requires Writable {
        static_assert(LayoutT::kClockTimeCanWrite);
        std::memcpy(base_ + LayoutT::kClockTimeOffset.bytes(), &v, sizeof(v));
    }

    [[nodiscard]] std::uint8_t* const* emitters_array() const noexcept {
        static_assert(LayoutT::kEmittersArrayCanRead);
        return reinterpret_cast<std::uint8_t* const*>(read_field<std::uintptr_t>(base_, LayoutT::kEmittersArrayOffset));
    }

    [[nodiscard]] std::int32_t emitter_count() const noexcept {
        static_assert(LayoutT::kEmitterCountCanRead);
        return read_field<std::int32_t>(base_, LayoutT::kEmitterCountOffset);
    }

    [[nodiscard]] std::uint8_t* const* children_array() const noexcept {
        static_assert(LayoutT::kChildrenArrayCanRead);
        return reinterpret_cast<std::uint8_t* const*>(read_field<std::uintptr_t>(base_, LayoutT::kChildrenArrayOffset));
    }

    [[nodiscard]] std::int32_t children_count() const noexcept {
        static_assert(LayoutT::kChildrenCountCanRead);
        return read_field<std::int32_t>(base_, LayoutT::kChildrenCountOffset);
    }

    [[nodiscard]] float fade_in_elapsed() const noexcept {
        static_assert(LayoutT::kFadeInElapsedCanRead);
        return read_field<float>(base_, LayoutT::kFadeInElapsedOffset);
    }

    void set_fade_in_elapsed(float v) const noexcept requires Writable {
        static_assert(LayoutT::kFadeInElapsedCanWrite);
        std::memcpy(base_ + LayoutT::kFadeInElapsedOffset.bytes(), &v, sizeof(v));
    }

    [[nodiscard]] float fade_out_elapsed() const noexcept {
        static_assert(LayoutT::kFadeOutElapsedCanRead);
        return read_field<float>(base_, LayoutT::kFadeOutElapsedOffset);
    }

    void set_fade_out_elapsed(float v) const noexcept requires Writable {
        static_assert(LayoutT::kFadeOutElapsedCanWrite);
        std::memcpy(base_ + LayoutT::kFadeOutElapsedOffset.bytes(), &v, sizeof(v));
    }

    [[nodiscard]] std::uint8_t visible() const noexcept {
        static_assert(LayoutT::kVisibleCanRead);
        return read_field<std::uint8_t>(base_, LayoutT::kVisibleOffset);
    }

    void read_flags_block(std::uint8_t (&dst)[8]) const noexcept {
        static_assert(LayoutT::kVisibleCanRead);
        std::memcpy(dst, base_ + LayoutT::kVisibleOffset.bytes(), sizeof(dst));
    }

    void write_flags_block(const std::uint8_t (&src)[8]) const noexcept requires Writable {
        static_assert(LayoutT::kVisibleCanWrite);
        std::memcpy(base_ + LayoutT::kVisibleOffset.bytes(), src, sizeof(src));
    }

    void set_inherit_anim_time(std::uint8_t v) const noexcept requires Writable {
        static_assert(LayoutT::kInheritAnimTimeCanWrite);
        std::memcpy(base_ + LayoutT::kInheritAnimTimeOffset.bytes(), &v, sizeof(v));
    }

    [[nodiscard]] std::uint8_t hidden_flag() const noexcept {
        static_assert(LayoutT::kHiddenFlagCanRead);
        return read_field<std::uint8_t>(base_, LayoutT::kHiddenFlagOffset);
    }

    [[nodiscard]] std::uint32_t frame_stamp() const noexcept {
        static_assert(LayoutT::kFrameStampCanRead);
        return read_field<std::uint32_t>(base_, LayoutT::kFrameStampOffset);
    }

    void set_frame_stamp(std::uint32_t v) const noexcept requires Writable {
        static_assert(LayoutT::kFrameStampCanWrite);
        std::memcpy(base_ + LayoutT::kFrameStampOffset.bytes(), &v, sizeof(v));
    }

private:
    explicit constexpr PdxEntityRenderView(Byte* base) noexcept : base_(base) {}
    Byte* base_ = nullptr;
};

template <typename LayoutT, bool Writable = true>
class PdxMeshObjectRenderView {
    using Storage = std::conditional_t<Writable, void, const void>;
    using Byte = std::conditional_t<Writable, std::uint8_t, const std::uint8_t>;

public:
    constexpr PdxMeshObjectRenderView() noexcept = default;

    [[nodiscard]] static constexpr PdxMeshObjectRenderView from_raw(Storage* base) noexcept {
        return PdxMeshObjectRenderView{static_cast<Byte*>(base)};
    }

    [[nodiscard]] static constexpr auto from_const_raw(const void* base) noexcept {
        return PdxMeshObjectRenderView<LayoutT, false>::from_raw(base);
    }

    void read_world_mat16(void* dst64) const noexcept {
        static_assert(LayoutT::kWorldMat0CanRead);
        std::memcpy(dst64, base_ + LayoutT::kWorldMat0Offset.bytes(), 16u * sizeof(float));
    }

    void write_world_mat16(const void* src64) const noexcept requires Writable {
        static_assert(LayoutT::kWorldMat0CanWrite);
        std::memcpy(base_ + LayoutT::kWorldMat0Offset.bytes(), src64, 16u * sizeof(float));
    }

    void read_obj_vars(float (&dst)[4]) const noexcept {
        static_assert(LayoutT::kObjVarsXCanRead);
        // Object variables end immediately before the frame counter.
        constexpr auto bytes = LayoutT::kLastRenderFrameOffset.bytes() - LayoutT::kObjVarsXOffset.bytes();
        static_assert(bytes == sizeof(dst));
        std::memcpy(dst, base_ + LayoutT::kObjVarsXOffset.bytes(), bytes);
    }

    void write_obj_vars(const float (&src)[4]) const noexcept requires Writable {
        static_assert(LayoutT::kObjVarsXCanWrite);
        // Object variables end immediately before the frame counter.
        constexpr auto bytes = LayoutT::kLastRenderFrameOffset.bytes() - LayoutT::kObjVarsXOffset.bytes();
        static_assert(bytes == sizeof(src));
        std::memcpy(base_ + LayoutT::kObjVarsXOffset.bytes(), src, bytes);
    }

    [[nodiscard]] const std::uint8_t* model() const noexcept {
        static_assert(LayoutT::kModelCanRead);
        return reinterpret_cast<const std::uint8_t*>(read_field<std::uintptr_t>(base_, LayoutT::kModelOffset));
    }

    [[nodiscard]] std::uint8_t dirty_flags() const noexcept {
        static_assert(LayoutT::kDirtyFlagsCanRead);
        return read_field<std::uint8_t>(base_, LayoutT::kDirtyFlagsOffset);
    }

    void set_dirty_flags(std::uint8_t v) const noexcept requires Writable {
        static_assert(LayoutT::kDirtyFlagsCanWrite);
        std::memcpy(base_ + LayoutT::kDirtyFlagsOffset.bytes(), &v, sizeof(v));
    }

private:
    explicit constexpr PdxMeshObjectRenderView(Byte* base) noexcept : base_(base) {}
    Byte* base_ = nullptr;
};

template <typename LayoutT, bool Writable = true>
class PdxParticleSysObjView {
    using Storage = std::conditional_t<Writable, void, const void>;
    using Byte = std::conditional_t<Writable, std::uint8_t, const std::uint8_t>;

public:
    constexpr PdxParticleSysObjView() noexcept = default;

    [[nodiscard]] static constexpr PdxParticleSysObjView from_raw(Storage* base) noexcept {
        return PdxParticleSysObjView{static_cast<Byte*>(base)};
    }

    [[nodiscard]] static constexpr auto from_const_raw(const void* base) noexcept {
        return PdxParticleSysObjView<LayoutT, false>::from_raw(base);
    }

    [[nodiscard]] float* world_mat_ptr() const noexcept requires Writable {
        static_assert(LayoutT::kWorldMat0CanRead && LayoutT::kWorldMat0CanWrite);
        return static_cast<float*>(static_cast<void*>(base_ + LayoutT::kWorldMat0Offset.bytes()));
    }

    void read_world_mat16(void* dst64) const noexcept {
        static_assert(LayoutT::kWorldMat0CanRead);
        std::memcpy(dst64, base_ + LayoutT::kWorldMat0Offset.bytes(), 16u * sizeof(float));
    }

    void write_world_mat16(const void* src64) const noexcept requires Writable {
        static_assert(LayoutT::kWorldMat0CanWrite);
        std::memcpy(base_ + LayoutT::kWorldMat0Offset.bytes(), src64, 16u * sizeof(float));
    }

    [[nodiscard]] std::uint8_t flags() const noexcept {
        static_assert(LayoutT::kFlagsCanRead);
        return read_field<std::uint8_t>(base_, LayoutT::kFlagsOffset);
    }

    void set_flags(std::uint8_t v) const noexcept requires Writable {
        static_assert(LayoutT::kFlagsCanWrite);
        std::memcpy(base_ + LayoutT::kFlagsOffset.bytes(), &v, sizeof(v));
    }

    void or_flags(std::uint8_t mask) const noexcept requires Writable {
        static_assert(LayoutT::kFlagsCanRead && LayoutT::kFlagsCanWrite);
        const std::uint8_t next = static_cast<std::uint8_t>(read_field<std::uint8_t>(base_, LayoutT::kFlagsOffset) | mask);
        std::memcpy(base_ + LayoutT::kFlagsOffset.bytes(), &next, sizeof(next));
    }

    [[nodiscard]] std::uint8_t* sys_inst() const noexcept {
        static_assert(LayoutT::kSysInstCanRead);
        return reinterpret_cast<std::uint8_t*>(read_field<std::uintptr_t>(base_, LayoutT::kSysInstOffset));
    }

    [[nodiscard]] float object_scale() const noexcept {
        static_assert(LayoutT::kObjectScaleCanRead);
        return read_field<float>(base_, LayoutT::kObjectScaleOffset);
    }

    void set_object_scale(float v) const noexcept requires Writable {
        static_assert(LayoutT::kObjectScaleCanWrite);
        std::memcpy(base_ + LayoutT::kObjectScaleOffset.bytes(), &v, sizeof(v));
    }

private:
    explicit constexpr PdxParticleSysObjView(Byte* base) noexcept : base_(base) {}
    Byte* base_ = nullptr;
};

template <typename LayoutT, bool Writable = true>
class PdxParticleSysInstView {
    using Storage = std::conditional_t<Writable, void, const void>;
    using Byte = std::conditional_t<Writable, std::uint8_t, const std::uint8_t>;

public:
    constexpr PdxParticleSysInstView() noexcept = default;

    [[nodiscard]] static constexpr PdxParticleSysInstView from_raw(Storage* base) noexcept {
        return PdxParticleSysInstView{static_cast<Byte*>(base)};
    }

    [[nodiscard]] static constexpr auto from_const_raw(const void* base) noexcept {
        return PdxParticleSysInstView<LayoutT, false>::from_raw(base);
    }

    [[nodiscard]] float scale() const noexcept {
        static_assert(LayoutT::kScaleCanRead);
        return read_field<float>(base_, LayoutT::kScaleOffset);
    }

    void set_scale(float v) const noexcept requires Writable {
        static_assert(LayoutT::kScaleCanWrite);
        std::memcpy(base_ + LayoutT::kScaleOffset.bytes(), &v, sizeof(v));
    }

private:
    explicit constexpr PdxParticleSysInstView(Byte* base) noexcept : base_(base) {}
    Byte* base_ = nullptr;
};

template <typename LayoutT>
class FleetOrderConstView {
public:
    constexpr FleetOrderConstView() noexcept = default;

    [[nodiscard]] static constexpr FleetOrderConstView from_raw(const void* base) noexcept {
        return FleetOrderConstView{static_cast<const std::uint8_t*>(base)};
    }

    [[nodiscard]] std::uintptr_t vptr() const noexcept {
        static_assert(LayoutT::kVptrCanRead);
        return read_field<std::uintptr_t>(base_, LayoutT::kVptrOffset);
    }

    [[nodiscard]] const std::uint8_t* sub_order() const noexcept {
        static_assert(LayoutT::kSubOrderCanRead);
        return reinterpret_cast<const std::uint8_t*>(read_field<std::uintptr_t>(base_, LayoutT::kSubOrderOffset));
    }

    [[nodiscard]] std::uint32_t order_type() const noexcept {
        static_assert(LayoutT::kOrderTypeCanRead);
        return read_field<std::uint32_t>(base_, LayoutT::kOrderTypeOffset);
    }

private:
    explicit constexpr FleetOrderConstView(const std::uint8_t* base) noexcept : base_(base) {}
    const std::uint8_t* base_ = nullptr;
};

template <typename LayoutT>
class ShipSpatialSubobjectConstView {
public:
    constexpr ShipSpatialSubobjectConstView() noexcept = default;

    [[nodiscard]] static constexpr ShipSpatialSubobjectConstView from_raw(const void* base) noexcept {
        return ShipSpatialSubobjectConstView{static_cast<const std::uint8_t*>(base)};
    }

    [[nodiscard]] std::uintptr_t vptr() const noexcept {
        static_assert(LayoutT::kVptrCanRead);
        return read_field<std::uintptr_t>(base_, LayoutT::kVptrOffset);
    }

    [[nodiscard]] std::int32_t target_kind() const noexcept {
        static_assert(LayoutT::kTargetKindCanRead);
        return read_field<std::int32_t>(base_, LayoutT::kTargetKindOffset);
    }

    [[nodiscard]] std::int32_t ship_gfx_idx() const noexcept {
        static_assert(LayoutT::kShipGfxIdxCanRead);
        return read_field<std::int32_t>(base_, LayoutT::kShipGfxIdxOffset);
    }

private:
    explicit constexpr ShipSpatialSubobjectConstView(const std::uint8_t* base) noexcept : base_(base) {}
    const std::uint8_t* base_ = nullptr;
};

template <typename LayoutT>
class ShipHitLocatorConstView {
public:
    constexpr ShipHitLocatorConstView() noexcept = default;

    [[nodiscard]] static constexpr ShipHitLocatorConstView from_raw(const void* base) noexcept {
        return ShipHitLocatorConstView{static_cast<const std::uint8_t*>(base)};
    }

    [[nodiscard]] const void* entity() const noexcept {
        static_assert(LayoutT::kEntityCanRead);
        return reinterpret_cast<const void*>(read_field<std::uintptr_t>(base_, LayoutT::kEntityOffset));
    }

    [[nodiscard]] std::int32_t loc_type() const noexcept {
        static_assert(LayoutT::kLocTypeCanRead);
        return read_field<std::int32_t>(base_, LayoutT::kLocTypeOffset);
    }

private:
    explicit constexpr ShipHitLocatorConstView(const std::uint8_t* base) noexcept : base_(base) {}
    const std::uint8_t* base_ = nullptr;
};

} // namespace mts::sdk
