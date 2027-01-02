#pragma once

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <type_traits>

#include "mts_sdk/units.h"

namespace mts::sdk {

// ============================================================================
// Non-owning CInGameIdler, CApplication, CGraphicsSettings & CGraphicalMap Views.
// ============================================================================

template <typename LayoutT, bool Writable = true>
class InGameIdlerView {
    using Storage = std::conditional_t<Writable, void, const void>;
    using Byte = std::conditional_t<Writable, std::uint8_t, const std::uint8_t>;

public:
    constexpr InGameIdlerView() noexcept = default;

    [[nodiscard]] static constexpr InGameIdlerView from_raw(Storage* base) noexcept {
        return InGameIdlerView{static_cast<Byte*>(base)};
    }

    [[nodiscard]] static constexpr auto from_const_raw(const void* base) noexcept {
        return InGameIdlerView<LayoutT, false>::from_raw(base);
    }

    [[nodiscard]] constexpr bool is_null() const noexcept { return base_ == nullptr; }
    [[nodiscard]] explicit constexpr operator bool() const noexcept { return base_ != nullptr; }

    [[nodiscard]] const void* application_ptr() const noexcept {
        static_assert(LayoutT::kApplicationCanRead && std::is_same_v<typename LayoutT::ApplicationValueType, std::uintptr_t>);
        return reinterpret_cast<const void*>(read_field<std::uintptr_t>(base_, LayoutT::kApplicationOffset));
    }

    void set_application_ptr(void* app_ptr) const noexcept requires Writable {
        static_assert(LayoutT::kApplicationCanWrite && std::is_same_v<typename LayoutT::ApplicationValueType, std::uintptr_t>);
        const std::uintptr_t raw = reinterpret_cast<std::uintptr_t>(app_ptr);
        std::memcpy(base_ + LayoutT::kApplicationOffset.bytes(), &raw, sizeof(raw));
    }

    [[nodiscard]] std::uintptr_t system_gfx_va() const noexcept {
        static_assert(LayoutT::kSystemGfxCanRead && std::is_same_v<typename LayoutT::SystemGfxValueType, std::uintptr_t>);
        return read_field<std::uintptr_t>(base_, LayoutT::kSystemGfxOffset);
    }

    [[nodiscard]] const void* camera_ptr() const noexcept {
        static_assert(LayoutT::kCameraCanRead);
        return base_ + LayoutT::kCameraOffset.bytes();
    }

    [[nodiscard]] const float* camera_vp_ptr() const noexcept {
        static_assert(LayoutT::kCameraVp0CanRead && std::is_same_v<typename LayoutT::CameraVp0ValueType, float>);
        return static_cast<const float*>(static_cast<const void*>(base_ + LayoutT::kCameraVp0Offset.bytes()));
    }

    [[nodiscard]] std::int32_t viewed_system_handle() const noexcept {
        static_assert(LayoutT::kViewedSystemHandleCanRead && std::is_same_v<typename LayoutT::ViewedSystemHandleValueType, std::int32_t>);
        return read_field<std::int32_t>(base_, LayoutT::kViewedSystemHandleOffset);
    }

    [[nodiscard]] std::uint8_t in_midtick() const noexcept {
        static_assert(LayoutT::kInMidtickCanRead && std::is_same_v<typename LayoutT::InMidtickValueType, std::uint8_t>);
        return read_field<std::uint8_t>(base_, LayoutT::kInMidtickOffset);
    }

    void set_in_midtick(std::uint8_t v) const noexcept requires Writable {
        static_assert(LayoutT::kInMidtickCanWrite && std::is_same_v<typename LayoutT::InMidtickValueType, std::uint8_t>);
        std::memcpy(base_ + LayoutT::kInMidtickOffset.bytes(), &v, sizeof(v));
    }

    [[nodiscard]] std::uint8_t exiting() const noexcept {
        static_assert(LayoutT::kExitingCanRead && std::is_same_v<typename LayoutT::ExitingValueType, std::uint8_t>);
        return read_field<std::uint8_t>(base_, LayoutT::kExitingOffset);
    }

private:
    explicit constexpr InGameIdlerView(Byte* base) noexcept : base_(base) {}
    Byte* base_ = nullptr;
};

template <typename LayoutT, bool Writable = true>
class ApplicationView {
    using Storage = std::conditional_t<Writable, void, const void>;
    using Byte = std::conditional_t<Writable, std::uint8_t, const std::uint8_t>;

public:
    constexpr ApplicationView() noexcept = default;

    [[nodiscard]] static constexpr ApplicationView from_raw(Storage* base) noexcept {
        return ApplicationView{static_cast<Byte*>(base)};
    }

    [[nodiscard]] static constexpr auto from_const_raw(const void* base) noexcept {
        return ApplicationView<LayoutT, false>::from_raw(base);
    }

    [[nodiscard]] const void* gfx_settings_ptr() const noexcept {
        static_assert(LayoutT::kGfxSettingsCanRead && std::is_same_v<typename LayoutT::GfxSettingsValueType, std::uintptr_t>);
        return reinterpret_cast<const void*>(read_field<std::uintptr_t>(base_, LayoutT::kGfxSettingsOffset));
    }

    void set_gfx_settings_ptr(void* cfg_ptr) const noexcept requires Writable {
        static_assert(LayoutT::kGfxSettingsCanWrite && std::is_same_v<typename LayoutT::GfxSettingsValueType, std::uintptr_t>);
        const std::uintptr_t raw = reinterpret_cast<std::uintptr_t>(cfg_ptr);
        std::memcpy(base_ + LayoutT::kGfxSettingsOffset.bytes(), &raw, sizeof(raw));
    }

private:
    explicit constexpr ApplicationView(Byte* base) noexcept : base_(base) {}
    Byte* base_ = nullptr;
};

template <typename LayoutT, bool Writable = true>
class GraphicsSettingsView {
    using Storage = std::conditional_t<Writable, void, const void>;
    using Byte = std::conditional_t<Writable, std::uint8_t, const std::uint8_t>;

public:
    constexpr GraphicsSettingsView() noexcept = default;

    [[nodiscard]] static constexpr GraphicsSettingsView from_raw(Storage* base) noexcept {
        return GraphicsSettingsView{static_cast<Byte*>(base)};
    }

    [[nodiscard]] static constexpr auto from_const_raw(const void* base) noexcept {
        return GraphicsSettingsView<LayoutT, false>::from_raw(base);
    }

    [[nodiscard]] std::int32_t refresh_rate_a() const noexcept {
        static_assert(LayoutT::kRefreshRateACanRead && std::is_same_v<typename LayoutT::RefreshRateAValueType, std::int32_t>);
        return read_field<std::int32_t>(base_, LayoutT::kRefreshRateAOffset);
    }

    [[nodiscard]] std::int32_t refresh_rate_b() const noexcept {
        static_assert(LayoutT::kRefreshRateBCanRead && std::is_same_v<typename LayoutT::RefreshRateBValueType, std::int32_t>);
        return read_field<std::int32_t>(base_, LayoutT::kRefreshRateBOffset);
    }

    void set_refresh_rate_a(std::int32_t hz) const noexcept requires Writable {
        static_assert(LayoutT::kRefreshRateACanWrite && std::is_same_v<typename LayoutT::RefreshRateAValueType, std::int32_t>);
        std::memcpy(base_ + LayoutT::kRefreshRateAOffset.bytes(), &hz, sizeof(hz));
    }

    void set_refresh_rate_b(std::int32_t hz) const noexcept requires Writable {
        static_assert(LayoutT::kRefreshRateBCanWrite && std::is_same_v<typename LayoutT::RefreshRateBValueType, std::int32_t>);
        std::memcpy(base_ + LayoutT::kRefreshRateBOffset.bytes(), &hz, sizeof(hz));
    }

private:
    explicit constexpr GraphicsSettingsView(Byte* base) noexcept : base_(base) {}
    Byte* base_ = nullptr;
};

template <typename LayoutT>
class GraphicalMapConstView {
public:
    constexpr GraphicalMapConstView() noexcept = default;

    [[nodiscard]] static constexpr GraphicalMapConstView from_raw(const void* base) noexcept {
        return GraphicalMapConstView{static_cast<const std::uint8_t*>(base)};
    }

    [[nodiscard]] std::uintptr_t ship_gfx_mgr_va() const noexcept {
        static_assert(LayoutT::kShipGfxMgrCanRead && std::is_same_v<typename LayoutT::ShipGfxMgrValueType, std::uintptr_t>);
        return read_field<std::uintptr_t>(base_, LayoutT::kShipGfxMgrOffset);
    }

    [[nodiscard]] std::uintptr_t beam_gfx_mgr_va() const noexcept {
        static_assert(LayoutT::kBeamGfxMgrCanRead && std::is_same_v<typename LayoutT::BeamGfxMgrValueType, std::uintptr_t>);
        return read_field<std::uintptr_t>(base_, LayoutT::kBeamGfxMgrOffset);
    }

private:
    explicit constexpr GraphicalMapConstView(const std::uint8_t* base) noexcept : base_(base) {}
    const std::uint8_t* base_ = nullptr;
};

} // namespace mts::sdk
