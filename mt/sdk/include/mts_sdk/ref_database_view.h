#pragma once

#include <cstddef>
#include <cstdint>
#include <type_traits>

#include "mts_sdk/pdx_ref.h"
#include "mts_sdk/units.h"

namespace mts::sdk {

// ============================================================================
// Layout-bundle trait pairing verified Clausewitz TPdxRefDatabase<T, 8u>
// header, slot-entry, and entity self-handle layouts into a single type
// parameter for `PdxRefDatabaseView<T, Layout>`.
//
// `PdxRefDatabaseView<T, Layout>` accepts EITHER:
//   - `PdxRefDatabaseLayout<HeaderLayout, SlotLayout, ObjectRefLayout>` for
//     full handle resolution (`resolve_or_null_object`, `try_resolve`) as well
//     as header queries (`capacity`, `max_id`), OR
//   - bare `HeaderLayout` when a consumer queries only `capacity()` or
//     `max_id()`.
// ============================================================================
template <typename HeaderLayoutT, typename SlotLayoutT = void, typename ObjectRefLayoutT = void>
struct PdxRefDatabaseLayout {
    using HeaderLayout    = HeaderLayoutT;
    using SlotLayout      = SlotLayoutT;
    using ObjectRefLayout = ObjectRefLayoutT;
};

namespace detail {

template <typename LayoutT>
struct RefDatabaseLayoutUnpack {
    using HeaderLayout    = LayoutT;
    using SlotLayout      = void;
    using ObjectRefLayout = void;
};

template <typename HeaderLayoutT, typename SlotLayoutT, typename ObjectRefLayoutT>
struct RefDatabaseLayoutUnpack<PdxRefDatabaseLayout<HeaderLayoutT, SlotLayoutT, ObjectRefLayoutT>> {
    using HeaderLayout    = HeaderLayoutT;
    using SlotLayout      = SlotLayoutT;
    using ObjectRefLayout = ObjectRefLayoutT;
};

} // namespace detail

// ============================================================================
// Non-owning, read-only hoisted slot-table snapshot view over a Clausewitz
// `TPdxRefDatabase<T, 8u>` slot buffer (`slots_` pointer + `uint32_t capacity_`).
//
// Designed for hot inner loops (BFS edge relaxations, sparse `[0..max_id + 1)`
// slot scans, and multi-iteration lookahead `_mm_prefetch`) where `slots_` and
// `capacity_` are hoisted once from `PdxRefDatabaseView::slots_view()` so the
// inner loop performs zero pool-header reloads.
// ============================================================================
template <typename EntityT, typename LayoutT>
class PdxRefDatabaseSlotsView {
    static_assert(
        !std::is_void_v<EntityT> &&
        !std::is_const_v<EntityT> &&
        !std::is_volatile_v<EntityT> &&
        !std::is_reference_v<EntityT> &&
        !std::is_pointer_v<EntityT>,
        "PdxRefDatabaseSlotsView<EntityT, LayoutT> requires an unqualified, non-void, non-pointer, non-reference entity tag type");

public:
    using entity_type       = EntityT;
    using handle_type       = PdxRef<EntityT>;
    using header_layout     = typename detail::RefDatabaseLayoutUnpack<LayoutT>::HeaderLayout;
    using slot_layout       = typename detail::RefDatabaseLayoutUnpack<LayoutT>::SlotLayout;
    using object_ref_layout = typename detail::RefDatabaseLayoutUnpack<LayoutT>::ObjectRefLayout;

    constexpr PdxRefDatabaseSlotsView() noexcept = default;

    [[nodiscard]] static constexpr PdxRefDatabaseSlotsView from_raw_parts(
        const void*   slots_base,
        std::uint32_t capacity) noexcept
    {
        return PdxRefDatabaseSlotsView{static_cast<const std::uint8_t*>(slots_base), capacity};
    }

    [[nodiscard]] constexpr bool has_slots() const noexcept {
        return slots_ != nullptr;
    }

    [[nodiscard]] explicit constexpr operator bool() const noexcept {
        return slots_ != nullptr;
    }

    [[nodiscard]] constexpr std::uint32_t capacity() const noexcept {
        return capacity_;
    }

    [[nodiscard]] void* object_at(std::uint32_t slot_idx) const noexcept {
        static_assert(!std::is_void_v<slot_layout>,
                      "PdxRefDatabaseSlotsView::object_at() requires a non-void SlotLayout");
        static_assert(slot_layout::kHasKnownExactSize && slot_layout::kKnownExactSize > 0u,
                      "SlotLayout must prove exact slot stride (kKnownExactSize)");
        static_assert(slot_layout::kObjectCanRead &&
                      sizeof(typename slot_layout::ObjectValueType) == sizeof(void*),
                      "SlotLayout::ObjectValueType must be readable and pointer-sized");

        if (slot_idx < capacity_) {
            const auto* const slot_base = slots_ + static_cast<std::size_t>(slot_idx) * slot_layout::kKnownExactSize;
            const auto obj_raw = read_field<typename slot_layout::ObjectValueType>(slot_base, slot_layout::kObjectOffset);
            return reinterpret_cast<void*>(obj_raw);
        }
        return nullptr;
    }

    [[nodiscard]] const std::uint8_t* slot_address_if_in_bounds(std::uint32_t slot_idx) const noexcept {
        static_assert(!std::is_void_v<slot_layout>,
                      "PdxRefDatabaseSlotsView::slot_address_if_in_bounds() requires a non-void SlotLayout");
        static_assert(slot_layout::kHasKnownExactSize && slot_layout::kKnownExactSize > 0u,
                      "SlotLayout must prove exact slot stride (kKnownExactSize)");
        static_assert(slot_layout::kObjectCanRead &&
                      sizeof(typename slot_layout::ObjectValueType) == sizeof(void*),
                      "SlotLayout::ObjectValueType must be readable and pointer-sized");
        static_assert(slot_layout::kObjectOffset.bytes() + sizeof(typename slot_layout::ObjectValueType) <=
                      slot_layout::kKnownExactSize,
                      "SlotLayout::kObjectOffset must lie within kKnownExactSize");

        const std::size_t object_off_chk = slot_layout::kObjectOffset.bytes();
        (void)object_off_chk;
        if (slot_idx < capacity_) {
            return slots_ + static_cast<std::size_t>(slot_idx) * slot_layout::kKnownExactSize;
        }
        return nullptr;
    }

    [[nodiscard]] void* resolve_or_null_object(PdxRef<EntityT> handle, void* null_obj) const noexcept {
        static_assert(!std::is_void_v<slot_layout> && !std::is_void_v<object_ref_layout>,
                      "PdxRefDatabaseSlotsView::resolve_or_null_object() requires SlotLayout and ObjectRefLayout");
        static_assert(slot_layout::kHasKnownExactSize && slot_layout::kKnownExactSize > 0u,
                      "SlotLayout must prove exact slot stride (kKnownExactSize)");
        static_assert(slot_layout::kObjectCanRead &&
                      sizeof(typename slot_layout::ObjectValueType) == sizeof(void*),
                      "SlotLayout::ObjectValueType must be readable and pointer-sized");
        static_assert(object_ref_layout::kHandleCanRead &&
                      std::is_same_v<typename object_ref_layout::HandleValueType, std::uint32_t>,
                      "ObjectRefLayout::HandleValueType must be readable std::uint32_t");

        const std::uint32_t raw_h = handle.raw();
        const std::uint32_t idx   = raw_h & 0x00FFFFFFu;
        if (idx < capacity_) {
            const auto* const slot_base = slots_ + static_cast<std::size_t>(idx) * slot_layout::kKnownExactSize;
            const auto obj_raw = read_field<typename slot_layout::ObjectValueType>(slot_base, slot_layout::kObjectOffset);
            void* const obj = reinterpret_cast<void*>(obj_raw);
            if (obj != nullptr) {
                const std::uint32_t obj_h = read_field<std::uint32_t>(obj, object_ref_layout::kHandleOffset);
                if (obj_h == raw_h) {
                    return obj;
                }
            }
        }
        return null_obj;
    }

private:
    constexpr PdxRefDatabaseSlotsView(const std::uint8_t* slots, std::uint32_t capacity) noexcept
        : slots_(slots), capacity_(slots != nullptr ? capacity : 0u) {}

    const std::uint8_t* slots_    = nullptr;
    std::uint32_t       capacity_ = 0u;
};

// ============================================================================
// Non-owning, read-only Clausewitz TPdxRefDatabase<T, 8u> entity pool view.
//
// Preserves unsigned `uint32_t capacity()` vs signed `int32_t max_id()` (-1 on
// empty pools), imposes zero full-object `sizeof` assumptions on base or
// derived database subclasses, and keeps the two verified lookup failure
// contracts strictly distinct:
//   - `resolve_or_null_object(handle, null_obj)`: Daily contract — no upfront
//     `0xFFFFFFFFu` short-circuit and no pre-exclusion of `obj == null_obj`;
//     compares full 32-bit `[obj + kHandleOffset] == handle.raw()` for any
//     non-null slot object and returns caller-supplied `null_obj` (which may
//     itself be `nullptr`) on any failure.
//   - `try_resolve(handle, sentinel_null_obj)`: S7M Colony contract — rejects
//     `base_ == nullptr || handle.raw() == 0xFFFFFFFFu` upfront before reading
//     pool header memory, rejects `obj == nullptr || obj == sentinel_null_obj`
//     without dereferencing `[obj + kHandleOffset]`, and returns `nullptr` on
//     any failure.
// ============================================================================
template <typename EntityT, typename LayoutT>
class PdxRefDatabaseView {
    static_assert(
        !std::is_void_v<EntityT> &&
        !std::is_const_v<EntityT> &&
        !std::is_volatile_v<EntityT> &&
        !std::is_reference_v<EntityT> &&
        !std::is_pointer_v<EntityT>,
        "PdxRefDatabaseView<EntityT, LayoutT> requires an unqualified, non-void, non-pointer, non-reference entity tag type");

public:
    using entity_type       = EntityT;
    using handle_type       = PdxRef<EntityT>;
    using header_layout     = typename detail::RefDatabaseLayoutUnpack<LayoutT>::HeaderLayout;
    using slot_layout       = typename detail::RefDatabaseLayoutUnpack<LayoutT>::SlotLayout;
    using object_ref_layout = typename detail::RefDatabaseLayoutUnpack<LayoutT>::ObjectRefLayout;

    constexpr PdxRefDatabaseView() noexcept = default;

    [[nodiscard]] static constexpr PdxRefDatabaseView from_raw(const void* pool_base) noexcept {
        return PdxRefDatabaseView{static_cast<const std::uint8_t*>(pool_base)};
    }

    [[nodiscard]] constexpr bool is_null() const noexcept {
        return base_ == nullptr;
    }

    [[nodiscard]] explicit constexpr operator bool() const noexcept {
        return base_ != nullptr;
    }

    [[nodiscard]] std::uint32_t capacity() const noexcept {
        static_assert(!std::is_void_v<header_layout>,
                      "PdxRefDatabaseView::capacity() requires a non-void HeaderLayout");
        static_assert(header_layout::kCapacityCanRead &&
                      std::is_same_v<typename header_layout::CapacityValueType, std::uint32_t>,
                      "HeaderLayout::CapacityValueType must be readable std::uint32_t");
        return read_field<std::uint32_t>(base_, header_layout::kCapacityOffset);
    }

    [[nodiscard]] std::int32_t max_id() const noexcept {
        static_assert(!std::is_void_v<header_layout>,
                      "PdxRefDatabaseView::max_id() requires a non-void HeaderLayout");
        static_assert(header_layout::kMaxIdCanRead &&
                      std::is_same_v<typename header_layout::MaxIdValueType, std::int32_t>,
                      "HeaderLayout::MaxIdValueType must be readable std::int32_t");
        return read_field<std::int32_t>(base_, header_layout::kMaxIdOffset);
    }

    // The caller already read the header and validated the index. Keep the
    // original slots load after that check without a second capacity read.
    [[nodiscard]] PdxRefDatabaseSlotsView<EntityT, LayoutT> slots_view_for_capacity(
        std::uint32_t capacity) const noexcept
    {
        static_assert(!std::is_void_v<slot_layout>);
        static_assert(header_layout::kSlotsCanRead &&
                      sizeof(typename header_layout::SlotsValueType) == sizeof(void*));
        const auto raw = read_field<typename header_layout::SlotsValueType>(base_, header_layout::kSlotsOffset);
        return PdxRefDatabaseSlotsView<EntityT, LayoutT>::from_raw_parts(
            reinterpret_cast<const std::uint8_t*>(raw), capacity);
    }

    // Precondition: live pool, non-null slot storage, idx < capacity.
    // For paths that explicitly handle null storage use slots_view_for_capacity.
    [[nodiscard]] void* object_at_in_bounds(std::uint32_t idx) const noexcept {
        static_assert(header_layout::kSlotsCanRead &&
                      sizeof(typename header_layout::SlotsValueType) == sizeof(void*));
        static_assert(slot_layout::kHasKnownExactSize && slot_layout::kKnownExactSize > 0u);
        static_assert(slot_layout::kObjectCanRead &&
                      sizeof(typename slot_layout::ObjectValueType) == sizeof(void*));
        const auto raw = read_field<typename header_layout::SlotsValueType>(base_, header_layout::kSlotsOffset);
        const auto* slot = reinterpret_cast<const std::uint8_t*>(raw) +
                           static_cast<std::size_t>(idx) * slot_layout::kKnownExactSize;
        return reinterpret_cast<void*>(
            read_field<typename slot_layout::ObjectValueType>(slot, slot_layout::kObjectOffset));
    }

    [[nodiscard]] PdxRefDatabaseSlotsView<EntityT, LayoutT> slots_view() const noexcept {
        static_assert(!std::is_void_v<header_layout> && !std::is_void_v<slot_layout>,
                      "PdxRefDatabaseView::slots_view() requires non-void HeaderLayout and SlotLayout");
        static_assert(header_layout::kCapacityCanRead &&
                      std::is_same_v<typename header_layout::CapacityValueType, std::uint32_t>,
                      "HeaderLayout::CapacityValueType must be readable std::uint32_t");
        static_assert(header_layout::kSlotsCanRead &&
                      sizeof(typename header_layout::SlotsValueType) == sizeof(void*),
                      "HeaderLayout::SlotsValueType must be readable and pointer-sized");

        if (base_ != nullptr) {
            const std::uint32_t cap = read_field<std::uint32_t>(base_, header_layout::kCapacityOffset);
            const auto slots_raw = read_field<typename header_layout::SlotsValueType>(base_, header_layout::kSlotsOffset);
            return PdxRefDatabaseSlotsView<EntityT, LayoutT>::from_raw_parts(
                reinterpret_cast<const std::uint8_t*>(slots_raw), cap);
        }
        return PdxRefDatabaseSlotsView<EntityT, LayoutT>{};
    }

    [[nodiscard]] void* resolve_or_null_object(PdxRef<EntityT> handle, void* null_obj) const noexcept {
        static_assert(!std::is_void_v<header_layout> &&
                      !std::is_void_v<slot_layout> &&
                      !std::is_void_v<object_ref_layout>,
                      "PdxRefDatabaseView::resolve_or_null_object() requires PdxRefDatabaseLayout<Header, Slot, ObjectRef>");
        static_assert(header_layout::kCapacityCanRead &&
                      std::is_same_v<typename header_layout::CapacityValueType, std::uint32_t>,
                      "HeaderLayout::CapacityValueType must be readable std::uint32_t");
        static_assert(header_layout::kSlotsCanRead &&
                      sizeof(typename header_layout::SlotsValueType) == sizeof(void*),
                      "HeaderLayout::SlotsValueType must be readable and pointer-sized");
        static_assert(slot_layout::kHasKnownExactSize && slot_layout::kKnownExactSize > 0u,
                      "SlotLayout must prove exact slot stride (kKnownExactSize)");
        static_assert(slot_layout::kObjectCanRead &&
                      sizeof(typename slot_layout::ObjectValueType) == sizeof(void*),
                      "SlotLayout::ObjectValueType must be readable and pointer-sized");
        static_assert(object_ref_layout::kHandleCanRead &&
                      std::is_same_v<typename object_ref_layout::HandleValueType, std::uint32_t>,
                      "ObjectRefLayout::HandleValueType must be readable std::uint32_t");

        if (base_ != nullptr) {
            const std::uint32_t raw_h = handle.raw();
            const std::uint32_t idx   = raw_h & 0x00FFFFFFu;
            const std::uint32_t cap   = read_field<std::uint32_t>(base_, header_layout::kCapacityOffset);
            if (idx < cap) {
                const auto slots_raw = read_field<typename header_layout::SlotsValueType>(base_, header_layout::kSlotsOffset);
                const auto* const slots = reinterpret_cast<const std::uint8_t*>(slots_raw);
                if (slots != nullptr) {
                    const auto* const slot_base = slots + static_cast<std::size_t>(idx) * slot_layout::kKnownExactSize;
                    const auto obj_raw = read_field<typename slot_layout::ObjectValueType>(slot_base, slot_layout::kObjectOffset);
                    void* const obj = reinterpret_cast<void*>(obj_raw);
                    if (obj != nullptr) {
                        const std::uint32_t obj_h = read_field<std::uint32_t>(obj, object_ref_layout::kHandleOffset);
                        if (obj_h == raw_h) {
                            return obj;
                        }
                    }
                }
            }
        }
        return null_obj;
    }

    [[nodiscard]] std::uint8_t* try_resolve(
        PdxRef<EntityT> handle,
        const void*     sentinel_null_obj = nullptr) const noexcept
    {
        static_assert(!std::is_void_v<header_layout> &&
                      !std::is_void_v<slot_layout> &&
                      !std::is_void_v<object_ref_layout>,
                      "PdxRefDatabaseView::try_resolve() requires PdxRefDatabaseLayout<Header, Slot, ObjectRef>");
        static_assert(header_layout::kCapacityCanRead &&
                      std::is_same_v<typename header_layout::CapacityValueType, std::uint32_t>,
                      "HeaderLayout::CapacityValueType must be readable std::uint32_t");
        static_assert(header_layout::kSlotsCanRead &&
                      sizeof(typename header_layout::SlotsValueType) == sizeof(void*),
                      "HeaderLayout::SlotsValueType must be readable and pointer-sized");
        static_assert(slot_layout::kHasKnownExactSize && slot_layout::kKnownExactSize > 0u,
                      "SlotLayout must prove exact slot stride (kKnownExactSize)");
        static_assert(slot_layout::kObjectCanRead &&
                      sizeof(typename slot_layout::ObjectValueType) == sizeof(void*),
                      "SlotLayout::ObjectValueType must be readable and pointer-sized");
        static_assert(object_ref_layout::kHandleCanRead &&
                      std::is_same_v<typename object_ref_layout::HandleValueType, std::uint32_t>,
                      "ObjectRefLayout::HandleValueType must be readable std::uint32_t");

        const std::uint32_t raw_h = handle.raw();
        if (base_ != nullptr && raw_h != 0xFFFFFFFFu) {
            const std::uint32_t idx = raw_h & 0x00FFFFFFu;
            const std::uint32_t cap = read_field<std::uint32_t>(base_, header_layout::kCapacityOffset);
            if (idx < cap) {
                const auto slots_raw = read_field<typename header_layout::SlotsValueType>(base_, header_layout::kSlotsOffset);
                const auto* const slots = reinterpret_cast<const std::uint8_t*>(slots_raw);
                if (slots != nullptr) {
                    const auto* const slot_base = slots + static_cast<std::size_t>(idx) * slot_layout::kKnownExactSize;
                    const auto obj_raw = read_field<typename slot_layout::ObjectValueType>(slot_base, slot_layout::kObjectOffset);
                    auto* const obj = reinterpret_cast<std::uint8_t*>(obj_raw);
                    if (obj != nullptr && static_cast<const void*>(obj) != sentinel_null_obj) {
                        if (read_field<std::uint32_t>(obj, object_ref_layout::kHandleOffset) == raw_h) {
                            return obj;
                        }
                    }
                }
            }
        }
        return nullptr;
    }

    [[nodiscard]] const std::uint8_t* resolve_non_sentinel_or_nullptr(
        PdxRef<EntityT> handle,
        const void*     sentinel_null_obj) const noexcept
    {
        static_assert(!std::is_void_v<header_layout> &&
                      !std::is_void_v<slot_layout> &&
                      !std::is_void_v<object_ref_layout>,
                      "PdxRefDatabaseView::resolve_non_sentinel_or_nullptr() requires PdxRefDatabaseLayout<Header, Slot, ObjectRef>");
        static_assert(header_layout::kCapacityCanRead &&
                      std::is_same_v<typename header_layout::CapacityValueType, std::uint32_t>,
                      "HeaderLayout::CapacityValueType must be readable std::uint32_t");
        static_assert(header_layout::kSlotsCanRead &&
                      sizeof(typename header_layout::SlotsValueType) == sizeof(void*),
                      "HeaderLayout::SlotsValueType must be readable and pointer-sized");
        static_assert(slot_layout::kHasKnownExactSize && slot_layout::kKnownExactSize > 0u,
                      "SlotLayout must prove exact slot stride (kKnownExactSize)");
        static_assert(slot_layout::kObjectCanRead &&
                      sizeof(typename slot_layout::ObjectValueType) == sizeof(void*),
                      "SlotLayout::ObjectValueType must be readable and pointer-sized");
        static_assert(object_ref_layout::kHandleCanRead &&
                      std::is_same_v<typename object_ref_layout::HandleValueType, std::uint32_t>,
                      "ObjectRefLayout::HandleValueType must be readable std::uint32_t");

        if (base_ != nullptr) {
            const std::uint32_t raw_h = handle.raw();
            const std::uint32_t idx   = raw_h & 0x00FFFFFFu;
            const std::uint32_t cap   = read_field<std::uint32_t>(base_, header_layout::kCapacityOffset);
            if (idx < cap) {
                const auto slots_raw = read_field<typename header_layout::SlotsValueType>(base_, header_layout::kSlotsOffset);
                const auto* const slots = reinterpret_cast<const std::uint8_t*>(slots_raw);
                if (slots != nullptr) {
                    const auto* const slot_base = slots + static_cast<std::size_t>(idx) * slot_layout::kKnownExactSize;
                    const auto obj_raw = read_field<typename slot_layout::ObjectValueType>(slot_base, slot_layout::kObjectOffset);
                    const auto* const obj = reinterpret_cast<const std::uint8_t*>(obj_raw);
                    if (obj != nullptr && static_cast<const void*>(obj) != sentinel_null_obj) {
                        if (read_field<std::uint32_t>(obj, object_ref_layout::kHandleOffset) == raw_h) {
                            return obj;
                        }
                    }
                }
            }
        }
        return nullptr;
    }

private:
    explicit constexpr PdxRefDatabaseView(const std::uint8_t* base) noexcept : base_(base) {}

    const std::uint8_t* base_ = nullptr;
};

} // namespace mts::sdk
