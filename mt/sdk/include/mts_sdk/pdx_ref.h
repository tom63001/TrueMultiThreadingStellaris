#pragma once

#include <cstdint>
#include <type_traits>

namespace mts::sdk {

// ============================================================================
// Incomplete entity tag declarations for typed SDK consumers
// and cross-entity handle non-interchangeability verification.
// ============================================================================
struct CGalacticObject;
struct CShip;
struct CFleet;
struct CCountry;
struct CStarbase;
struct CCosmicStorm;
struct CCountryFocusCard;
struct CColony;
struct CPopGroup;
struct CBypass;
struct CMegastructure;
struct CDistrict;
struct CZoneSlot;
struct CZone;
struct CSpecies;
struct CPopFaction;
struct CArmy;
struct CMissile;
struct CStrikeCraft;
struct CShipDesign;

// ============================================================================
// Typed 32-bit Clausewitz / Stellaris entity reference handle wrapper.
//
// Preserves the raw 32-bit bit pattern verbatim without encoding or assuming
// generation bit-width, slot index masks, sentinel normalization, or implicit
// truthiness (`TPdxRefDatabase<T, 8u>` does not authorize assuming generation
// width, increment timing, or slot recycling rules inside `PdxRef<T>`).
// ============================================================================
template <typename EntityT>
class PdxRef {
    static_assert(
        !std::is_void_v<EntityT> &&
        !std::is_const_v<EntityT> &&
        !std::is_volatile_v<EntityT> &&
        !std::is_reference_v<EntityT> &&
        !std::is_pointer_v<EntityT>,
        "PdxRef<EntityT> requires an unqualified, non-void, non-pointer, non-reference entity tag type");

public:
    using entity_type = EntityT;
    using raw_type    = std::uint32_t;

    constexpr PdxRef() noexcept = default;
    explicit constexpr PdxRef(std::uint32_t raw) noexcept : raw_(raw) {}

    [[nodiscard]] static constexpr PdxRef from_raw(std::uint32_t raw) noexcept {
        return PdxRef{raw};
    }

    [[nodiscard]] constexpr std::uint32_t raw() const noexcept {
        return raw_;
    }

    [[nodiscard]] friend constexpr bool operator==(PdxRef, PdxRef) noexcept = default;

private:
    std::uint32_t raw_ = 0u;
};

// ============================================================================
// Compile-time layout, triviality, and non-interchangeability invariants.
// ============================================================================
static_assert(sizeof(PdxRef<CShip>) == sizeof(std::uint32_t));
static_assert(alignof(PdxRef<CShip>) == alignof(std::uint32_t));
static_assert(sizeof(PdxRef<CCountry>) == sizeof(std::uint32_t));
static_assert(alignof(PdxRef<CCountry>) == alignof(std::uint32_t));

static_assert(std::is_trivially_copyable_v<PdxRef<CShip>>);
static_assert(std::is_trivially_copyable_v<PdxRef<CCountry>>);
static_assert(std::is_trivially_destructible_v<PdxRef<CShip>>);
static_assert(std::is_standard_layout_v<PdxRef<CShip>>);
static_assert(std::is_standard_layout_v<PdxRef<CCountry>>);

static_assert(!std::is_same_v<PdxRef<CShip>, PdxRef<CCountry>>);
static_assert(!std::is_convertible_v<PdxRef<CShip>, PdxRef<CCountry>>);
static_assert(!std::is_convertible_v<PdxRef<CCountry>, PdxRef<CShip>>);
static_assert(!std::is_constructible_v<PdxRef<CShip>, PdxRef<CCountry>>);
static_assert(!std::is_constructible_v<PdxRef<CCountry>, PdxRef<CShip>>);
static_assert(!std::is_assignable_v<PdxRef<CShip>&, PdxRef<CCountry>>);
static_assert(!std::is_assignable_v<PdxRef<CCountry>&, PdxRef<CShip>>);

static_assert(!std::is_convertible_v<std::uint32_t, PdxRef<CShip>>);
static_assert(!std::is_convertible_v<PdxRef<CShip>, std::uint32_t>);
static_assert(!std::is_constructible_v<std::uint32_t, PdxRef<CShip>>);
static_assert(!std::is_assignable_v<PdxRef<CShip>&, std::uint32_t>);
static_assert(!std::is_assignable_v<std::uint32_t&, PdxRef<CShip>>);

static_assert(!std::is_convertible_v<PdxRef<CShip>, bool>);
static_assert(!std::is_constructible_v<bool, PdxRef<CShip>>);

} // namespace mts::sdk
