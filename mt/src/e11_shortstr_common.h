#pragma once

#include "mt_module.h"

#include <cstddef>
#include <cstdint>
#include <cstring>

namespace mts::e11 {

// ============================================================================
// Target-Agnostic Pure Stack Short-String Formatting & Telemetry Primitives
// for Dynamic Flag Resolution (`ResolveDynamicFlagId_RO`).
//
// Zero game-struct offsets, zero target RVAs, zero heap retention.
// Shared cleanly across `win64_v462_9281` (`mt/src/opt_e11_dynflag_shortstr.*`)
// and `win64_v314_b9c5` (`mt/src/v314/opt_v314_e11_dynflag_shortstr.*`).
// ============================================================================

enum class E11TargetKind : uint8_t {
    Unknown   = 0,
    V462_9281 = 1,
    V314_B9C5 = 2,
};

inline constexpr size_t   kStackShortStrBufBytes   = 256u;
inline constexpr size_t   kMaxStackShortStrLen     = 255u; // leaves 1 byte for '\0'
inline constexpr size_t   kMaxU32DecimalDigits     = 10u;  // "4294967295"
inline constexpr size_t   kMaxPreResolvePrefixLen  = kMaxStackShortStrLen - kMaxU32DecimalDigits; // 245u
inline constexpr size_t   kMaxMsvcSsoChars         = 15u;
inline constexpr size_t   kMinMsvcHeapThreshold    = 16u;
inline constexpr size_t   kEventScopeStackBufBytes = 0x180u; // >= 0x170B (v4.6.2) & 0x90B (v3.14)
inline constexpr uint16_t kInvalidFlagId           = 0xFFFFu;

// 16-byte non-owning string view passed in RDX to CFlagDatabase::LookupRO
// (+0x00: const char* data, +0x08: uint32_t length, +0x0C: uint8_t is_literal = 0)
struct alignas(16) PdxStringView {
    const char* data       = nullptr;
    uint32_t    length     = 0;
    uint8_t     is_literal = 0;
    uint8_t     pad[3]     = { 0, 0, 0 };
};
static_assert(sizeof(PdxStringView) == 16, "PdxStringView must be 16 bytes");

// 16-byte Clausewitz script error location descriptor passed in RCX to PdxLogScriptError
// (`0x00b06b9f..0x00b06bb3` in v4.6.2, `0x007c62b2..0x007c62c6` in v3.14)
struct alignas(8) PdxLogSourceLoc {
    const char* file           = nullptr;
    uint32_t    line           = 0x7Au;   // trigger_utils.cpp:122
    uint32_t    category_flags = 0x1000u; // script error category
};
static_assert(sizeof(PdxLogSourceLoc) == 16, "PdxLogSourceLoc must be 16 bytes");

// 16-byte local stack copy of two 8-byte SSO words (`_Bx` when `capacity < 16`)
struct alignas(8) SsoChars16 {
    char ch[16]{};
};
struct alignas(8) SsoWords16 {
    uint64_t lo = 0;
    uint64_t hi = 0;
};
static_assert(sizeof(SsoChars16) == 16 && sizeof(SsoWords16) == 16, "16-byte SSO buffer");

enum class PrefixInspectStatus : uint8_t {
    Ok         = 0,
    EmptyOrBad = 1,
    Overlong   = 2, // base_len > 245 checked BEFORE ResolveEventTarget!
};

// Note: `rva` is intentionally placed at field 0 (not a string literal) so
// `mt/verify_all.py`'s static detour-table scanner never misclassifies read-only
// 12-byte anchor rows as unhooked orphan detour tables.
struct E11SigVerifyEntry {
    uint32_t       rva;
    const uint8_t* expected_sig;
    size_t         sig_len;
    bool           is_detour_site;
    E11TargetKind  target;
    const char*    name;
};

// Detailed per-path telemetry (strictly partitioned per target binary):
//   total_calls == fastpath_lookup_hits + fastpath_silent_invalid + fastpath_logged_invalid
//                  + precheck_fallback_calls (+ unwound_exceptions if ResolveEventTarget threw)
//   post_resolve_orig_reentries is structurally 0 (zero code paths re-enter orig_fn after resolve).
struct E11Stats {
    uint64_t      saved_species_hits                = 0;
    uint64_t      live_key_hits                     = 0; // v4.6.2, confirmed by comparing the current table entry
    E11TargetKind target_kind                       = E11TargetKind::Unknown;
    bool          enabled                           = false;
    bool          installed                         = false;
    bool          verify_mode                       = false;
    uint64_t      total_calls                       = 0;
    uint64_t      fastpath_lookup_hits              = 0;
    uint64_t      fastpath_silent_invalid           = 0;
    uint64_t      fastpath_logged_invalid           = 0;
    uint64_t      precheck_fallback_calls           = 0;
    uint64_t      precheck_fallback_overlong_prefix = 0;
    uint64_t      precheck_fallback_empty_or_bad    = 0;
    uint64_t      precheck_fallback_circuit_open    = 0;
    uint64_t      post_resolve_orig_reentries       = 0; // invariant: always 0
    uint64_t      verify_checks                     = 0; // post-resolve format + LookupRO parity checks
    uint64_t      verify_skipped_invalid            = 0; // invalid target outcomes (no format/LookupRO to run)
    uint64_t      verify_mismatches                 = 0;
    bool          circuit_breaker_tripped           = false;
};

using ResolveEventTargetFn    = void*    (__fastcall*)(const void* target_ext, void* out_scope, const void* in_scope, uint8_t flags);
using EventScopeIsValidFn     = uint8_t  (__fastcall*)(const void* scope);
using EventScopeDtorFn        = void     (__fastcall*)(void* scope);
using FlagDbLookupROFn        = uint16_t*(__fastcall*)(uint16_t* out_id, const PdxStringView* view);
using GetScopeTypeIndexFn     = int32_t  (__fastcall*)(uint64_t type_mask);
using GetScopeTypeRegistryFn  = void*    (__fastcall*)();
using InitScopeTypeRegistryFn = void     (__fastcall*)();
using PdxLogScriptErrorFn     = void     (__fastcall*)(
    const PdxLogSourceLoc* loc,
    const char*            fmt,
    const char*            flag_prefix_cstr,
    const char*            target_name_cstr,
    const char*            scope_type_cstr,
    const char*            err_file_loc_cstr);

// RAII destructor guard for stack-constructed CEventScope.
// Starts unarmed over a zero-initialized buffer and arms STRICTLY AFTER
// ResolveEventTarget returns normally (ResolveEventTarget owns its own internal
// FH4 unwind if an exception occurs before it returns).
struct EventScopeGuard {
    void*            scope_ptr = nullptr;
    EventScopeDtorFn dtor_fn   = nullptr;
    bool             armed     = false;

    ~EventScopeGuard() {
        release();
    }

    void arm(void* ptr, EventScopeDtorFn fn) noexcept {
        scope_ptr = ptr;
        dtor_fn   = fn;
        armed     = (ptr != nullptr && fn != nullptr);
    }

    void release() noexcept {
        if (armed && scope_ptr && dtor_fn) {
            void* p   = scope_ptr;
            armed     = false;
            scope_ptr = nullptr;
            dtor_fn(p);
        }
    }
};

// Exact unsigned 32-bit decimal formatter matching Stellaris u32-to-string (`0x002da8e0` / `0x001535e0`).
// Writes 1..10 ASCII digits (no NUL) to `out_digits` and returns digit count.
inline size_t format_u32_decimal(uint32_t val, char* out_digits) noexcept {
    char   rev[16];
    size_t n = 0u;
    do {
        const uint32_t q = val / 10u;
        const uint32_t r = val - q * 10u;
        rev[n++] = static_cast<char>('0' + r);
        val = q;
    } while (val != 0u);

    for (size_t i = 0u; i < n; ++i) {
        out_digits[i] = rev[n - 1u - i];
    }
    return n;
}

// Pure stack formatting helper (exposed for deterministic boundary unit tests):
// Formats `prefix_chars[0..base_len)` + unsigned base-10 `target_id` + '\0' into `out_buf[0..256)`.
// Returns true and writes `*out_len` (in 2..255) when `base_len >= 1` and `base_len + dec_len <= 255`;
// returns false without truncation when `prefix_chars == nullptr`, `base_len == 0`, or total >= 256.
inline bool format_dynamic_flag_stack256(
    const char* prefix_chars,
    size_t      base_len,
    uint32_t    target_id,
    char        (&out_buf)[kStackShortStrBufBytes],
    size_t*     out_len) noexcept
{
    if (!prefix_chars || base_len == 0u || base_len >= kMaxStackShortStrLen) {
        if (out_len) *out_len = 0u;
        return false;
    }
    char         dec_digits[16];
    const size_t dec_len   = format_u32_decimal(target_id, dec_digits);
    const size_t total_len = base_len + dec_len;
    if (total_len > kMaxStackShortStrLen) {
        if (out_len) *out_len = 0u;
        return false;
    }
    std::memcpy(out_buf, prefix_chars, base_len);
    std::memcpy(&out_buf[base_len], dec_digits, dec_len);
    out_buf[total_len] = '\0';
    if (out_len) *out_len = total_len;
    return true;
}

inline void append_e11_stats_json_body(
    char*           buf,
    size_t          buf_cap,
    size_t*         pos,
    const char*     target_label,
    const E11Stats& s) noexcept
{
    // Note: verify_scope documents the exact single-evaluation VERIFY=1 contract:
    //   Reuses the single already-resolved (is_valid, target_id) outcome to compare
    //   stack char[256] formatting + LookupRO against an independent heap buffer
    //   concatenation + snprintf("%u") + second LookupRO query, without re-executing
    //   ResolveEventTarget or script side effects.
    mts_json_appendf(
        buf, buf_cap, pos,
        "{\"target\":\"%s\",\"enabled\":%s,\"installed\":%s,"
        "\"verify_mode\":%s,\"verify_scope\":\"post_resolve_format_and_lookup\","
        "\"total_calls\":%llu,\"fastpath_lookup_hits\":%llu,"
        "\"fastpath_silent_invalid\":%llu,\"fastpath_logged_invalid\":%llu,"
        "\"precheck_fallback_calls\":%llu,\"precheck_fallback_overlong_prefix\":%llu,"
        "\"precheck_fallback_empty_or_bad\":%llu,\"precheck_fallback_circuit_open\":%llu,"
        "\"post_resolve_orig_reentries\":%llu,"
        "\"verify_checks\":%llu,\"verify_skipped_invalid\":%llu,\"verify_mismatches\":%llu,"
        "\"saved_species_hits\":%llu,\"live_key_hits\":%llu,\"circuit_breaker_tripped\":%s}",
        target_label ? target_label : "unknown",
        s.enabled ? "true" : "false",
        s.installed ? "true" : "false",
        s.verify_mode ? "true" : "false",
        static_cast<unsigned long long>(s.total_calls),
        static_cast<unsigned long long>(s.fastpath_lookup_hits),
        static_cast<unsigned long long>(s.fastpath_silent_invalid),
        static_cast<unsigned long long>(s.fastpath_logged_invalid),
        static_cast<unsigned long long>(s.precheck_fallback_calls),
        static_cast<unsigned long long>(s.precheck_fallback_overlong_prefix),
        static_cast<unsigned long long>(s.precheck_fallback_empty_or_bad),
        static_cast<unsigned long long>(s.precheck_fallback_circuit_open),
        static_cast<unsigned long long>(s.post_resolve_orig_reentries),
        static_cast<unsigned long long>(s.verify_checks),
        static_cast<unsigned long long>(s.verify_skipped_invalid),
        static_cast<unsigned long long>(s.verify_mismatches),
        static_cast<unsigned long long>(s.saved_species_hits),
        static_cast<unsigned long long>(s.live_key_hits),
        s.circuit_breaker_tripped ? "true" : "false");
}

} // namespace mts::e11
