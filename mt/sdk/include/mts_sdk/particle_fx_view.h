#pragma once

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <type_traits>

#include "mts_sdk/units.h"

namespace mts::sdk {

// ============================================================================
// Non-owning Clausewitz Particle FX, Curve, Texture Bucket & Beam Views.
//
// Preserves exact byte offsets, scalar widths, signedness, null behavior, and
// alignment-safe memcpy load/store semantics without constructing C++ objects
// over engine memory.
// ============================================================================

template <typename LayoutT>
class ParticleSlotConstView {
public:
    constexpr ParticleSlotConstView() noexcept = default;

    [[nodiscard]] static constexpr ParticleSlotConstView from_raw(const void* base) noexcept {
        return ParticleSlotConstView{static_cast<const std::uint8_t*>(base)};
    }

    [[nodiscard]] constexpr bool is_null() const noexcept { return base_ == nullptr; }
    [[nodiscard]] explicit constexpr operator bool() const noexcept { return base_ != nullptr; }

    [[nodiscard]] float age() const noexcept {
        static_assert(LayoutT::kAgeCanRead && std::is_same_v<typename LayoutT::AgeValueType, float>);
        return read_field<float>(base_, LayoutT::kAgeOffset);
    }

    [[nodiscard]] float lifetime() const noexcept {
        static_assert(LayoutT::kLifetimeCanRead && std::is_same_v<typename LayoutT::LifetimeValueType, float>);
        return read_field<float>(base_, LayoutT::kLifetimeOffset);
    }

    [[nodiscard]] float base_size() const noexcept {
        static_assert(LayoutT::kBaseSizeCanRead && std::is_same_v<typename LayoutT::BaseSizeValueType, float>);
        return read_field<float>(base_, LayoutT::kBaseSizeOffset);
    }

    [[nodiscard]] float base_roll_deg() const noexcept {
        static_assert(LayoutT::kBaseRollDegCanRead && std::is_same_v<typename LayoutT::BaseRollDegValueType, float>);
        return read_field<float>(base_, LayoutT::kBaseRollDegOffset);
    }

    [[nodiscard]] float base_spin_z_deg() const noexcept {
        static_assert(LayoutT::kBaseSpinZDegCanRead && std::is_same_v<typename LayoutT::BaseSpinZDegValueType, float>);
        return read_field<float>(base_, LayoutT::kBaseSpinZDegOffset);
    }

    [[nodiscard]] float base_col_0() const noexcept {
        static_assert(LayoutT::kBaseCol0CanRead && std::is_same_v<typename LayoutT::BaseCol0ValueType, float>);
        return read_field<float>(base_, LayoutT::kBaseCol0Offset);
    }

    [[nodiscard]] float base_col_1() const noexcept {
        static_assert(LayoutT::kBaseCol1CanRead && std::is_same_v<typename LayoutT::BaseCol1ValueType, float>);
        return read_field<float>(base_, LayoutT::kBaseCol1Offset);
    }

    [[nodiscard]] float base_col_2() const noexcept {
        static_assert(LayoutT::kBaseCol2CanRead && std::is_same_v<typename LayoutT::BaseCol2ValueType, float>);
        return read_field<float>(base_, LayoutT::kBaseCol2Offset);
    }

    [[nodiscard]] float base_col_3() const noexcept {
        static_assert(LayoutT::kBaseCol3CanRead && std::is_same_v<typename LayoutT::BaseCol3ValueType, float>);
        return read_field<float>(base_, LayoutT::kBaseCol3Offset);
    }

private:
    explicit constexpr ParticleSlotConstView(const std::uint8_t* base) noexcept : base_(base) {}
    const std::uint8_t* base_ = nullptr;
};

template <typename LayoutT>
class ParticleRenderSlotConstView {
public:
    constexpr ParticleRenderSlotConstView() noexcept = default;

    [[nodiscard]] static constexpr ParticleRenderSlotConstView from_raw(const void* base) noexcept {
        return ParticleRenderSlotConstView{static_cast<const std::uint8_t*>(base)};
    }

    [[nodiscard]] constexpr bool is_null() const noexcept { return base_ == nullptr; }
    [[nodiscard]] explicit constexpr operator bool() const noexcept { return base_ != nullptr; }

    [[nodiscard]] float roll_deg() const noexcept {
        static_assert(LayoutT::kRollDegCanRead && std::is_same_v<typename LayoutT::RollDegValueType, float>);
        return read_field<float>(base_, LayoutT::kRollDegOffset);
    }

    [[nodiscard]] std::uint8_t tile_x() const noexcept {
        static_assert(LayoutT::kTileXCanRead && std::is_same_v<typename LayoutT::TileXValueType, std::uint8_t>);
        return read_field<std::uint8_t>(base_, LayoutT::kTileXOffset);
    }

    [[nodiscard]] std::uint8_t tile_y() const noexcept {
        static_assert(LayoutT::kTileYCanRead && std::is_same_v<typename LayoutT::TileYValueType, std::uint8_t>);
        return read_field<std::uint8_t>(base_, LayoutT::kTileYOffset);
    }

private:
    explicit constexpr ParticleRenderSlotConstView(const std::uint8_t* base) noexcept : base_(base) {}
    const std::uint8_t* base_ = nullptr;
};

template <typename LayoutT>
class ParticleEmitterDefConstView {
public:
    constexpr ParticleEmitterDefConstView() noexcept = default;

    [[nodiscard]] static constexpr ParticleEmitterDefConstView from_raw(const void* base) noexcept {
        return ParticleEmitterDefConstView{static_cast<const std::uint8_t*>(base)};
    }

    [[nodiscard]] constexpr bool is_null() const noexcept { return base_ == nullptr; }
    [[nodiscard]] explicit constexpr operator bool() const noexcept { return base_ != nullptr; }

    [[nodiscard]] const void* size_curve_ptr() const noexcept {
        static_assert(LayoutT::kSizeCurveCanRead);
        return base_ + LayoutT::kSizeCurveOffset.bytes();
    }

    [[nodiscard]] const void* roll_curve_ptr() const noexcept {
        static_assert(LayoutT::kRollCurveCanRead);
        return base_ + LayoutT::kRollCurveOffset.bytes();
    }

    [[nodiscard]] const void* spin_z_curve_ptr() const noexcept {
        static_assert(LayoutT::kSpinZCurveCanRead);
        return base_ + LayoutT::kSpinZCurveOffset.bytes();
    }

    [[nodiscard]] const void* color0_curve_ptr() const noexcept {
        static_assert(LayoutT::kColor0CurveCanRead);
        return base_ + LayoutT::kColor0CurveOffset.bytes();
    }

    [[nodiscard]] const void* color1_curve_ptr() const noexcept {
        static_assert(LayoutT::kColor1CurveCanRead);
        return base_ + LayoutT::kColor1CurveOffset.bytes();
    }

    [[nodiscard]] const void* color2_curve_ptr() const noexcept {
        static_assert(LayoutT::kColor2CurveCanRead);
        return base_ + LayoutT::kColor2CurveOffset.bytes();
    }

    [[nodiscard]] const void* color3_curve_ptr() const noexcept {
        static_assert(LayoutT::kColor3CurveCanRead);
        return base_ + LayoutT::kColor3CurveOffset.bytes();
    }

    [[nodiscard]] std::int32_t tiles_x() const noexcept {
        static_assert(LayoutT::kTilesXCanRead && std::is_same_v<typename LayoutT::TilesXValueType, std::int32_t>);
        return read_field<std::int32_t>(base_, LayoutT::kTilesXOffset);
    }

    [[nodiscard]] std::int32_t tiles_y() const noexcept {
        static_assert(LayoutT::kTilesYCanRead && std::is_same_v<typename LayoutT::TilesYValueType, std::int32_t>);
        return read_field<std::int32_t>(base_, LayoutT::kTilesYOffset);
    }

    [[nodiscard]] std::uint8_t anim_sheet() const noexcept {
        static_assert(LayoutT::kAnimSheetCanRead && std::is_same_v<typename LayoutT::AnimSheetValueType, std::uint8_t>);
        return read_field<std::uint8_t>(base_, LayoutT::kAnimSheetOffset);
    }

    [[nodiscard]] float anim_cycles() const noexcept {
        static_assert(LayoutT::kAnimCyclesCanRead && std::is_same_v<typename LayoutT::AnimCyclesValueType, float>);
        return read_field<float>(base_, LayoutT::kAnimCyclesOffset);
    }

    [[nodiscard]] std::int32_t force_count() const noexcept {
        static_assert(LayoutT::kForceCountCanRead && std::is_same_v<typename LayoutT::ForceCountValueType, std::int32_t>);
        return read_field<std::int32_t>(base_, LayoutT::kForceCountOffset);
    }

private:
    explicit constexpr ParticleEmitterDefConstView(const std::uint8_t* base) noexcept : base_(base) {}
    const std::uint8_t* base_ = nullptr;
};

template <typename LayoutT>
class ParticleCurveConstView {
public:
    constexpr ParticleCurveConstView() noexcept = default;

    [[nodiscard]] static constexpr ParticleCurveConstView from_raw(const void* base) noexcept {
        return ParticleCurveConstView{static_cast<const std::uint8_t*>(base)};
    }

    [[nodiscard]] constexpr bool is_null() const noexcept { return base_ == nullptr; }
    [[nodiscard]] explicit constexpr operator bool() const noexcept { return base_ != nullptr; }

    [[nodiscard]] std::uintptr_t over_life_fn() const noexcept {
        static_assert(LayoutT::kOverLifeFnCanRead && std::is_same_v<typename LayoutT::OverLifeFnValueType, std::uintptr_t>);
        return read_field<std::uintptr_t>(base_, LayoutT::kOverLifeFnOffset);
    }

    [[nodiscard]] const void* const* modifiers_ptr() const noexcept {
        static_assert(LayoutT::kModifiersPtrCanRead && std::is_same_v<typename LayoutT::ModifiersPtrValueType, std::uintptr_t>);
        return reinterpret_cast<const void* const*>(read_field<std::uintptr_t>(base_, LayoutT::kModifiersPtrOffset));
    }

    [[nodiscard]] std::int32_t modifier_count() const noexcept {
        static_assert(LayoutT::kModifierCountCanRead && std::is_same_v<typename LayoutT::ModifierCountValueType, std::int32_t>);
        return read_field<std::int32_t>(base_, LayoutT::kModifierCountOffset);
    }

private:
    explicit constexpr ParticleCurveConstView(const std::uint8_t* base) noexcept : base_(base) {}
    const std::uint8_t* base_ = nullptr;
};

template <typename LayoutT>
class CurveModifierConstView {
public:
    constexpr CurveModifierConstView() noexcept = default;

    [[nodiscard]] static constexpr CurveModifierConstView from_raw(const void* base) noexcept {
        return CurveModifierConstView{static_cast<const std::uint8_t*>(base)};
    }

    [[nodiscard]] constexpr bool is_null() const noexcept { return base_ == nullptr; }
    [[nodiscard]] explicit constexpr operator bool() const noexcept { return base_ != nullptr; }

    [[nodiscard]] float domain_end() const noexcept {
        static_assert(LayoutT::kDomainEndCanRead && std::is_same_v<typename LayoutT::DomainEndValueType, float>);
        return read_field<float>(base_, LayoutT::kDomainEndOffset);
    }

    [[nodiscard]] std::int32_t op() const noexcept {
        static_assert(LayoutT::kOpCanRead && std::is_same_v<typename LayoutT::OpValueType, std::int32_t>);
        return read_field<std::int32_t>(base_, LayoutT::kOpOffset);
    }

    [[nodiscard]] std::int32_t domain() const noexcept {
        static_assert(LayoutT::kDomainCanRead && std::is_same_v<typename LayoutT::DomainValueType, std::int32_t>);
        return read_field<std::int32_t>(base_, LayoutT::kDomainOffset);
    }

    [[nodiscard]] std::uint8_t loop_flag() const noexcept {
        static_assert(LayoutT::kLoopFlagCanRead && std::is_same_v<typename LayoutT::LoopFlagValueType, std::uint8_t>);
        return read_field<std::uint8_t>(base_, LayoutT::kLoopFlagOffset);
    }

private:
    explicit constexpr CurveModifierConstView(const std::uint8_t* base) noexcept : base_(base) {}
    const std::uint8_t* base_ = nullptr;
};

template <typename LayoutT>
class ParticleTexBucketEntryConstView {
public:
    constexpr ParticleTexBucketEntryConstView() noexcept = default;

    [[nodiscard]] static constexpr ParticleTexBucketEntryConstView from_raw(const void* base) noexcept {
        return ParticleTexBucketEntryConstView{static_cast<const std::uint8_t*>(base)};
    }

    [[nodiscard]] constexpr bool is_null() const noexcept { return base_ == nullptr; }
    [[nodiscard]] explicit constexpr operator bool() const noexcept { return base_ != nullptr; }

    [[nodiscard]] std::int32_t tex_key() const noexcept {
        static_assert(LayoutT::kTexKeyCanRead && std::is_same_v<typename LayoutT::TexKeyValueType, std::int32_t>);
        return read_field<std::int32_t>(base_, LayoutT::kTexKeyOffset);
    }

    [[nodiscard]] float half_pix_w() const noexcept {
        static_assert(LayoutT::kHalfPixWCanRead && std::is_same_v<typename LayoutT::HalfPixWValueType, float>);
        return read_field<float>(base_, LayoutT::kHalfPixWOffset);
    }

    [[nodiscard]] float half_pix_h() const noexcept {
        static_assert(LayoutT::kHalfPixHCanRead && std::is_same_v<typename LayoutT::HalfPixHValueType, float>);
        return read_field<float>(base_, LayoutT::kHalfPixHOffset);
    }

    [[nodiscard]] float cols() const noexcept {
        static_assert(LayoutT::kColsCanRead && std::is_same_v<typename LayoutT::ColsValueType, float>);
        return read_field<float>(base_, LayoutT::kColsOffset);
    }

    [[nodiscard]] float rows() const noexcept {
        static_assert(LayoutT::kRowsCanRead && std::is_same_v<typename LayoutT::RowsValueType, float>);
        return read_field<float>(base_, LayoutT::kRowsOffset);
    }

private:
    explicit constexpr ParticleTexBucketEntryConstView(const std::uint8_t* base) noexcept : base_(base) {}
    const std::uint8_t* base_ = nullptr;
};

template <typename LayoutT>
class BeamGraphicsMgrView {
public:
    constexpr BeamGraphicsMgrView() noexcept = default;

    [[nodiscard]] static constexpr BeamGraphicsMgrView from_raw(void* base) noexcept {
        return BeamGraphicsMgrView{static_cast<std::uint8_t*>(base)};
    }

    [[nodiscard]] constexpr bool is_null() const noexcept { return base_ == nullptr; }
    [[nodiscard]] explicit constexpr operator bool() const noexcept { return base_ != nullptr; }

    [[nodiscard]] void* beam_array_ptr() const noexcept {
        static_assert(LayoutT::kBeamArrayCanRead);
        return base_ + LayoutT::kBeamArrayOffset.bytes();
    }

    [[nodiscard]] std::uintptr_t items_va() const noexcept {
        static_assert(LayoutT::kItemsCanRead && std::is_same_v<typename LayoutT::ItemsValueType, std::uintptr_t>);
        return read_field<std::uintptr_t>(base_, LayoutT::kItemsOffset);
    }

    [[nodiscard]] std::int32_t capacity() const noexcept {
        static_assert(LayoutT::kCapacityCanRead && std::is_same_v<typename LayoutT::CapacityValueType, std::int32_t>);
        return read_field<std::int32_t>(base_, LayoutT::kCapacityOffset);
    }

    [[nodiscard]] std::int32_t count() const noexcept {
        static_assert(LayoutT::kCountCanRead && std::is_same_v<typename LayoutT::CountValueType, std::int32_t>);
        return read_field<std::int32_t>(base_, LayoutT::kCountOffset);
    }

    void set_count(std::int32_t v) const noexcept {
        static_assert(LayoutT::kCountCanWrite && std::is_same_v<typename LayoutT::CountValueType, std::int32_t>);
        std::memcpy(base_ + LayoutT::kCountOffset.bytes(), &v, sizeof(v));
    }

private:
    explicit constexpr BeamGraphicsMgrView(std::uint8_t* base) noexcept : base_(base) {}
    std::uint8_t* base_ = nullptr;
};

template <typename LayoutT, bool Writable = true>
class BeamRenderArrayView {
    using Storage = std::conditional_t<Writable, void, const void>;
    using Byte = std::conditional_t<Writable, std::uint8_t, const std::uint8_t>;

public:
    constexpr BeamRenderArrayView() noexcept = default;

    [[nodiscard]] static constexpr BeamRenderArrayView from_raw(Storage* base) noexcept {
        return BeamRenderArrayView{static_cast<Byte*>(base)};
    }

    [[nodiscard]] static constexpr auto from_const_raw(const void* base) noexcept {
        return BeamRenderArrayView<LayoutT, false>::from_raw(base);
    }

    [[nodiscard]] std::uint8_t* items() const noexcept {
        static_assert(LayoutT::kItemsCanRead && std::is_same_v<typename LayoutT::ItemsValueType, std::uintptr_t>);
        return reinterpret_cast<std::uint8_t*>(read_field<std::uintptr_t>(base_, LayoutT::kItemsOffset));
    }

    [[nodiscard]] std::int32_t count() const noexcept {
        static_assert(LayoutT::kCountCanRead && std::is_same_v<typename LayoutT::CountValueType, std::int32_t>);
        return read_field<std::int32_t>(base_, LayoutT::kCountOffset);
    }

    void set_count(std::int32_t v) const noexcept requires Writable {
        static_assert(LayoutT::kCountCanWrite && std::is_same_v<typename LayoutT::CountValueType, std::int32_t>);
        std::memcpy(base_ + LayoutT::kCountOffset.bytes(), &v, sizeof(v));
    }

private:
    explicit constexpr BeamRenderArrayView(Byte* base) noexcept : base_(base) {}
    Byte* base_ = nullptr;
};

} // namespace mts::sdk
