#pragma once

#include <compare>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <type_traits>

namespace mts::sdk {

// ============================================================================
// Strong zero-overhead constexpr address-unit types.
// Implicit cross-unit and integer-to-unit conversions are rejected at compile
// time so RVAs, struct byte offsets, array strides, and vtable slot indices
// can never be silently mixed.
// ============================================================================

class ByteOffset {
public:
    constexpr ByteOffset() noexcept = default;
    explicit constexpr ByteOffset(std::size_t v) noexcept : value_(v) {}

    [[nodiscard]] constexpr std::size_t bytes() const noexcept { return value_; }

    [[nodiscard]] constexpr ByteOffset operator+(ByteOffset rhs) const noexcept {
        return ByteOffset{value_ + rhs.value_};
    }

    constexpr auto operator<=>(const ByteOffset&) const noexcept = default;

private:
    std::size_t value_ = 0u;
};

class StrideBytes {
public:
    constexpr StrideBytes() noexcept = default;
    explicit constexpr StrideBytes(std::size_t v) noexcept : value_(v) {}

    [[nodiscard]] constexpr std::size_t bytes() const noexcept { return value_; }

    [[nodiscard]] constexpr ByteOffset operator*(std::size_t index) const noexcept {
        return ByteOffset{value_ * index};
    }

    [[nodiscard]] friend constexpr ByteOffset operator*(std::size_t index, StrideBytes stride) noexcept {
        return ByteOffset{index * stride.value_};
    }

    constexpr auto operator<=>(const StrideBytes&) const noexcept = default;

private:
    std::size_t value_ = 0u;
};

class FuncRva {
public:
    constexpr FuncRva() noexcept = default;
    explicit constexpr FuncRva(std::uint32_t v) noexcept : value_(v) {}

    [[nodiscard]] constexpr std::uint32_t rva() const noexcept { return value_; }

    constexpr auto operator<=>(const FuncRva&) const noexcept = default;

private:
    std::uint32_t value_ = 0u;
};

class VtableSlot {
public:
    constexpr VtableSlot() noexcept = default;
    explicit constexpr VtableSlot(std::uint32_t v) noexcept : value_(v) {}

    [[nodiscard]] constexpr std::uint32_t slot() const noexcept { return value_; }

    [[nodiscard]] constexpr ByteOffset to_byte_offset(std::size_t ptr_size = sizeof(void*)) const noexcept {
        return ByteOffset{static_cast<std::size_t>(value_) * ptr_size};
    }

    constexpr auto operator<=>(const VtableSlot&) const noexcept = default;

private:
    std::uint32_t value_ = 0u;
};

// Compile-time representation & non-interconvertibility invariants
static_assert(sizeof(ByteOffset)  == sizeof(std::size_t));
static_assert(sizeof(StrideBytes) == sizeof(std::size_t));
static_assert(sizeof(FuncRva)     == sizeof(std::uint32_t));
static_assert(sizeof(VtableSlot)  == sizeof(std::uint32_t));

static_assert(std::is_trivially_copyable_v<ByteOffset>);
static_assert(std::is_trivially_copyable_v<StrideBytes>);
static_assert(std::is_trivially_copyable_v<FuncRva>);
static_assert(std::is_trivially_copyable_v<VtableSlot>);

static_assert(!std::is_convertible_v<std::size_t, ByteOffset>);
static_assert(!std::is_convertible_v<std::size_t, StrideBytes>);
static_assert(!std::is_convertible_v<std::uint32_t, FuncRva>);
static_assert(!std::is_convertible_v<std::uint32_t, VtableSlot>);
static_assert(!std::is_convertible_v<ByteOffset, std::size_t>);
static_assert(!std::is_convertible_v<StrideBytes, std::size_t>);
static_assert(!std::is_convertible_v<FuncRva, std::uint32_t>);
static_assert(!std::is_convertible_v<VtableSlot, std::uint32_t>);

static_assert(!std::is_convertible_v<FuncRva, ByteOffset>);
static_assert(!std::is_convertible_v<FuncRva, StrideBytes>);
static_assert(!std::is_convertible_v<FuncRva, VtableSlot>);
static_assert(!std::is_convertible_v<ByteOffset, FuncRva>);
static_assert(!std::is_convertible_v<ByteOffset, StrideBytes>);
static_assert(!std::is_convertible_v<ByteOffset, VtableSlot>);
static_assert(!std::is_convertible_v<StrideBytes, ByteOffset>);
static_assert(!std::is_convertible_v<StrideBytes, FuncRva>);
static_assert(!std::is_convertible_v<StrideBytes, VtableSlot>);
static_assert(!std::is_convertible_v<VtableSlot, ByteOffset>);
static_assert(!std::is_convertible_v<VtableSlot, StrideBytes>);
static_assert(!std::is_convertible_v<VtableSlot, FuncRva>);

// ============================================================================
// Safe, zero-overhead typed memory load helper.
// Compiles to a single mov/ldr under MSVC /O2 and Clang -O3 without C++
// strict-aliasing UB or constructing a C++ object over raw engine memory.
// ============================================================================

template <typename T>
[[nodiscard]] inline T read_field(const void* base, ByteOffset off) noexcept {
    static_assert(std::is_trivially_copyable_v<T>,
                  "mts::sdk::read_field<T> requires a trivially copyable type");
    T out;
    std::memcpy(&out, static_cast<const std::uint8_t*>(base) + off.bytes(), sizeof(T));
    return out;
}

} // namespace mts::sdk
