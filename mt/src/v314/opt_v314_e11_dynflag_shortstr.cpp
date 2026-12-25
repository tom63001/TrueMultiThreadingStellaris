#ifndef NOMINMAX
#define NOMINMAX
#endif

#include "opt_v314_e11_dynflag_shortstr.h"

#include "mts_sdk/pdx_string_view.h"
#include "mts_sdk/units.h"
#include "win64_v314_b9c5/layouts.g.h"

#include <atomic>
#include <cstdio>
#include <cstring>
#include <windows.h>

namespace mts::v314 {

namespace {

namespace gen_v314 = ::mts::sdk::gen::win64_v314_b9c5;
using namespace ::mts::e11;

// ============================================================================
// Verified 12-Byte Prologue Signatures & .rdata String Anchors
// Stellaris v3.14.1592653 "Circinus" (b9c5), TimeDateStamp = 0x67e6baf7
// ============================================================================
constexpr uint8_t kSigV314_ResolveDynamicFlagRO[12] = {
    0x48, 0x89, 0x5c, 0x24, 0x10, 0x48, 0x89, 0x6c, 0x24, 0x18, 0x48, 0x89
};
constexpr uint8_t kSigV314_FormatDynamicFlagStr[12] = {
    0x48, 0x89, 0x5c, 0x24, 0x10, 0x48, 0x89, 0x6c, 0x24, 0x18, 0x48, 0x89
};
constexpr uint8_t kSigV314_FlagDbLookupRO[12] = {
    0x40, 0x53, 0x41, 0x56, 0x48, 0x83, 0xec, 0x38, 0x0f, 0x10, 0x0a, 0x48
};
constexpr uint8_t kSigV314_ResolveEventTarget[12] = {
    0x48, 0x89, 0x5c, 0x24, 0x20, 0x48, 0x89, 0x54, 0x24, 0x10, 0x55, 0x56
};
constexpr uint8_t kSigV314_EventScopeIsValid[12] = {
    0x48, 0x83, 0xec, 0x28, 0x48, 0x8b, 0x41, 0x08, 0x48, 0x8b, 0xd1, 0x41
};
constexpr uint8_t kSigV314_EventScopeDtor[12] = {
    0x48, 0x89, 0x5c, 0x24, 0x08, 0x57, 0x48, 0x83, 0xec, 0x20, 0x48, 0x8d
};
constexpr uint8_t kSigV314_GetScopeTypeIndex[12] = {
    0x48, 0x81, 0xf9, 0x00, 0x00, 0x02, 0x00, 0x0f, 0x87, 0xf5, 0x00, 0x00
};
constexpr uint8_t kSigV314_GetScopeTypeRegistry[12] = {
    0x48, 0x83, 0xec, 0x28, 0xba, 0x10, 0x00, 0x00, 0x00, 0x65, 0x48, 0x8b
};
constexpr uint8_t kSigV314_InitScopeTypeRegistry[12] = {
    0x48, 0x89, 0x5c, 0x24, 0x08, 0x48, 0x89, 0x6c, 0x24, 0x10, 0x48, 0x89
};
constexpr uint8_t kSigV314_PdxLogScriptError[12] = {
    0x48, 0x89, 0x54, 0x24, 0x10, 0x4c, 0x89, 0x44, 0x24, 0x18, 0x4c, 0x89
};

constexpr char kExpectedTriggerUtilsPrefix[] = "C:\\mnt\\gsg\\stellaris\\";
constexpr char kExpectedDynFlagFmtPrefix[]   = "Could not get dynamic flag ";

constexpr E11SigVerifyEntry kV314VerifyTable[] = {
    { rva_v314_e11::kResolveDynamicFlagRoRva,  kSigV314_ResolveDynamicFlagRO,  12, true,  E11TargetKind::V314_B9C5, "V314_ResolveDynamicFlagId_RO" },
    { rva_v314_e11::kFormatDynamicFlagStrRva,  kSigV314_FormatDynamicFlagStr,  12, false, E11TargetKind::V314_B9C5, "V314_FormatDynamicFlagStr"    },
    { rva_v314_e11::kFlagDbLookupRoRva,        kSigV314_FlagDbLookupRO,        12, false, E11TargetKind::V314_B9C5, "V314_CFlagDatabase_LookupRO"  },
    { rva_v314_e11::kResolveEventTargetRva,    kSigV314_ResolveEventTarget,    12, false, E11TargetKind::V314_B9C5, "V314_ResolveEventTarget"      },
    { rva_v314_e11::kEventScopeIsValidRva,     kSigV314_EventScopeIsValid,     12, false, E11TargetKind::V314_B9C5, "V314_CEventScope_IsValid"     },
    { rva_v314_e11::kEventScopeDtorRva,        kSigV314_EventScopeDtor,        12, false, E11TargetKind::V314_B9C5, "V314_CEventScope_Dtor"        },
    { rva_v314_e11::kGetScopeTypeIndexRva,     kSigV314_GetScopeTypeIndex,     12, false, E11TargetKind::V314_B9C5, "V314_GetScopeTypeIndex"       },
    { rva_v314_e11::kGetScopeTypeRegistryRva,  kSigV314_GetScopeTypeRegistry,  12, false, E11TargetKind::V314_B9C5, "V314_GetScopeTypeRegistry"    },
    { rva_v314_e11::kInitScopeTypeRegistryRva, kSigV314_InitScopeTypeRegistry, 12, false, E11TargetKind::V314_B9C5, "V314_InitScopeTypeRegistry"   },
    { rva_v314_e11::kPdxLogScriptErrorRva,     kSigV314_PdxLogScriptError,     12, false, E11TargetKind::V314_B9C5, "V314_PdxLogScriptError"       },
};

struct RuntimeStateV314 {
    uintptr_t               exe_base                    = 0;
    uintptr_t               detoured_va                 = 0;
    MtLogFn                 log_fn                      = nullptr;
    bool                    enabled                     = false;
    bool                    installed                   = false;
    bool                    verify_mode                 = false;
    bool                    test_mode                   = false;
    std::atomic<bool>       inject_verify_mismatch{false};

    ResolveDynFlagV314Fn    orig_resolve_v314           = nullptr;
    ResolveEventTargetFn    fn_resolve_target           = nullptr;
    EventScopeIsValidFn     fn_scope_is_valid           = nullptr;
    EventScopeDtorFn        fn_scope_dtor               = nullptr;
    FlagDbLookupROFn        fn_flag_lookup_ro           = nullptr;
    GetScopeTypeIndexFn     fn_get_scope_type_index     = nullptr;
    GetScopeTypeRegistryFn  fn_get_scope_type_registry  = nullptr;
    InitScopeTypeRegistryFn fn_init_scope_type_registry = nullptr;
    PdxLogScriptErrorFn     fn_pdx_log_error            = nullptr;
    const char*             err_trigger_utils_file      = nullptr;
    const char*             err_dynflag_fmt             = nullptr;
};

RuntimeStateV314 g_rt314{};

struct AtomicTelemetryV314 {
    std::atomic<uint64_t> total_calls{0};
    std::atomic<uint64_t> fastpath_lookup_hits{0};
    std::atomic<uint64_t> fastpath_silent_invalid{0};
    std::atomic<uint64_t> fastpath_logged_invalid{0};
    std::atomic<uint64_t> precheck_fallback_calls{0};
    std::atomic<uint64_t> precheck_fallback_overlong_prefix{0};
    std::atomic<uint64_t> precheck_fallback_empty_or_bad{0};
    std::atomic<uint64_t> precheck_fallback_circuit_open{0};
    std::atomic<uint64_t> verify_checks{0};
    std::atomic<uint64_t> verify_skipped_invalid{0};
    std::atomic<uint64_t> verify_mismatches{0};
    std::atomic<bool>     circuit_breaker_tripped{false};
};

AtomicTelemetryV314 g_tel314{};

struct ScopedProcessHeapBuf {
    char* ptr = nullptr;
    explicit ScopedProcessHeapBuf(size_t n) noexcept {
        ptr = static_cast<char*>(HeapAlloc(GetProcessHeap(), 0, n));
    }
    ~ScopedProcessHeapBuf() {
        if (ptr) {
            HeapFree(GetProcessHeap(), 0, ptr);
        }
    }
    ScopedProcessHeapBuf(const ScopedProcessHeapBuf&)            = delete;
    ScopedProcessHeapBuf& operator=(const ScopedProcessHeapBuf&) = delete;
};

// Inspect 32-byte MSVC std::string using generated SDK layout + PdxStringConstView
// (`0` raw offsets, `0` pointer-offset arithmetic in consuming TU).
// Conservatively flags `len > 245` (`kMaxPreResolvePrefixLen`) BEFORE `ResolveEventTarget`.
PrefixInspectStatus inspect_v314_prefix(
    const void*  raw_str_obj,
    const char** out_chars,
    size_t*      out_len) noexcept
{
    using StrL    = gen_v314::MsvcStdStringLayout;
    using StrView = ::mts::sdk::PdxStringConstView<StrL>;
    if (!raw_str_obj || !out_chars || !out_len) {
        return PrefixInspectStatus::EmptyOrBad;
    }

    const StrView sv = StrView::from_raw(raw_str_obj);
    const uint64_t len = sv.size();
    const uint64_t cap = sv.capacity();

    if (len == 0u || cap < kMaxMsvcSsoChars || len > cap) {
        return PrefixInspectStatus::EmptyOrBad;
    }
    if (len > kMaxPreResolvePrefixLen) {
        return PrefixInspectStatus::Overlong;
    }

    const char* data_ptr = sv.data_if_valid_cap();
    if (!data_ptr) {
        return PrefixInspectStatus::EmptyOrBad;
    }

    *out_chars = data_ptr;
    *out_len   = static_cast<size_t>(len);
    return PrefixInspectStatus::Ok;
}

const char* extract_v314_cstr(const void* raw_str_obj) noexcept {
    using StrL    = gen_v314::MsvcStdStringLayout;
    using StrView = ::mts::sdk::PdxStringConstView<StrL>;
    if (!raw_str_obj) {
        return "";
    }
    const char* p = StrView::from_raw(raw_str_obj).data_if_valid_cap();
    return p ? p : "";
}

const char* extract_v314_target_name_cstr(const void* target_extractor_obj) noexcept {
    using ExtL = gen_v314::CEventTargetExtractorLayout;
    const char* p = ::mts::sdk::read_extractor_target_name_cstr<ExtL>(target_extractor_obj);
    return p ? p : "";
}

// Replays `0x007c62b2..0x007c634c` instruction-for-instruction without calling `orig_resolve_v314`,
// guaranteeing `ResolveEventTarget` is NEVER evaluated a second time on invalid targets.
void emit_v314_missing_flag_error(
    const void* current_scope_obj,
    const void* target_extractor_obj,
    const void* base_flag_prefix_obj,
    const void* err_file_loc_obj)
{
    using ScopeL  = gen_v314::CEventScopeLayout;
    using RegL    = gen_v314::CScopeTypeRegistryLayout;
    using StrL    = gen_v314::MsvcStdStringLayout;
    using StrView = ::mts::sdk::PdxStringConstView<StrL>;

    if (!g_rt314.fn_pdx_log_error) {
        return;
    }

    const char* err_loc_cstr = extract_v314_cstr(err_file_loc_obj);

    const char* scope_type_cstr = "";
    if (current_scope_obj && g_rt314.fn_get_scope_type_index && g_rt314.fn_get_scope_type_registry) {
        const uint64_t type_mask = ::mts::sdk::read_field<ScopeL::TypeMaskValueType>(
            current_scope_obj, ScopeL::kTypeMaskOffset);
        const int32_t type_idx = g_rt314.fn_get_scope_type_index(type_mask);
        void* reg = g_rt314.fn_get_scope_type_registry();
        if (reg && type_idx >= 0) {
            int32_t init_cnt        = ::mts::sdk::read_field<RegL::InitCountValueType>(reg, RegL::kInitCountOffset);
            const int32_t total_cnt = ::mts::sdk::read_field<RegL::TotalCountValueType>(reg, RegL::kTotalCountOffset);
            // Exact `0x007c62f4..0x007c62fc` lazy registry initialization check:
            if (init_cnt != total_cnt && g_rt314.fn_init_scope_type_registry) {
                g_rt314.fn_init_scope_type_registry();
                init_cnt = ::mts::sdk::read_field<RegL::InitCountValueType>(reg, RegL::kInitCountOffset);
            }
            const uintptr_t entries_addr = ::mts::sdk::read_field<RegL::EntriesPtrValueType>(
                reg, RegL::kEntriesPtrOffset);
            if (entries_addr != 0u && init_cnt > 0 && type_idx < init_cnt) {
                const char* p = StrView::c_str_at_index(
                    reinterpret_cast<const void*>(entries_addr),
                    static_cast<size_t>(static_cast<uint32_t>(type_idx)));
                scope_type_cstr = p ? p : "";
            }
        }
    }

    const char* target_name_cstr = extract_v314_target_name_cstr(target_extractor_obj);
    const char* flag_prefix_cstr = extract_v314_cstr(base_flag_prefix_obj);

    const PdxLogSourceLoc loc{
        g_rt314.err_trigger_utils_file ? g_rt314.err_trigger_utils_file
                                       : "C:\\mnt\\gsg\\stellaris\\augustus\\augustus\\source\\trigger_utils.cpp",
        0x7Au,
        0x1000u
    };
    const char* fmt = g_rt314.err_dynflag_fmt
        ? g_rt314.err_dynflag_fmt
        : "Could not get dynamic flag '%s' with target '%s' in scope: '%s' at %s";

    g_rt314.fn_pdx_log_error(&loc, fmt, flag_prefix_cstr, target_name_cstr, scope_type_cstr, err_loc_cstr);
}

void trip_v314_verify_mismatch(
    const char* tag,
    size_t      formatted_len,
    uint16_t    fast_id,
    uint16_t    ref_id,
    bool        str_or_ptr_mismatch) noexcept
{
    const uint64_t prev = g_tel314.verify_mismatches.fetch_add(1, std::memory_order_relaxed);
    g_tel314.circuit_breaker_tripped.store(true, std::memory_order_release);
    if (prev == 0u && g_rt314.log_fn) {
        g_rt314.log_fn(
            "[stellaris_mt][E11][VERIFY-MISMATCH] %s len=%zu fast_id=0x%04x ref_id=0x%04x str_or_ptr=%d -> circuit breaker tripped!",
            tag, formatted_len, static_cast<unsigned>(fast_id), static_cast<unsigned>(ref_id), str_or_ptr_mismatch ? 1 : 0);
    }
}

uint16_t verify_v314_post_resolve_lookup(
    const void* base_flag_prefix_obj,
    uint32_t    target_id,
    const char* fast_buf,
    size_t      fast_len,
    uint16_t    fast_id)
{
    const char* ref_prefix = nullptr;
    size_t      ref_plen   = 0u;
    const PrefixInspectStatus st = inspect_v314_prefix(base_flag_prefix_obj, &ref_prefix, &ref_plen);

    char dec_ref[32]{};
    const int dec_n = std::snprintf(dec_ref, sizeof(dec_ref), "%u", target_id);
    if (st != PrefixInspectStatus::Ok || dec_n <= 0) {
        g_tel314.verify_checks.fetch_add(1, std::memory_order_relaxed);
        trip_v314_verify_mismatch("v314_ref_extract", fast_len, fast_id, kInvalidFlagId, true);
        return fast_id;
    }

    const size_t ref_len = ref_plen + static_cast<size_t>(dec_n);
    ScopedProcessHeapBuf heap_buf(ref_len + 1u);
    if (!heap_buf.ptr) {
        return fast_id;
    }
    std::memcpy(heap_buf.ptr, ref_prefix, ref_plen);
    std::memcpy(&heap_buf.ptr[ref_plen], dec_ref, static_cast<size_t>(dec_n));
    heap_buf.ptr[ref_len] = '\0';

    const PdxStringView ref_view{ heap_buf.ptr, static_cast<uint32_t>(ref_len), 0u, { 0u, 0u, 0u } };
    uint16_t  ref_out = 0xEEEEu;
    uint16_t* ref_ret = g_rt314.fn_flag_lookup_ro(&ref_out, &ref_view);
    uint16_t  ref_id  = ref_ret ? *ref_ret : ref_out;
    if (g_rt314.inject_verify_mismatch.load(std::memory_order_relaxed)) {
        ref_id ^= 0x1234u;
    }

    g_tel314.verify_checks.fetch_add(1, std::memory_order_relaxed);

    const bool str_mismatch = (ref_len != fast_len) || (std::memcmp(fast_buf, heap_buf.ptr, ref_len + 1u) != 0);
    const bool ptr_mismatch = (ref_ret != &ref_out);
    if (str_mismatch || ptr_mismatch || ref_id != fast_id) {
        trip_v314_verify_mismatch("v314_post_resolve_lookup", fast_len, fast_id, ref_id, str_mismatch || ptr_mismatch);
        return ref_id;
    }
    return fast_id;
}

uint16_t* __fastcall hk_resolve_dynflag_v314(
    uint16_t*   out_flag_id,
    const void* current_scope,
    const void* target_extractor,
    const void* base_flag_prefix,
    const void* err_file_loc)
{
    using ScopeL = gen_v314::CEventScopeLayout;

    g_tel314.total_calls.fetch_add(1, std::memory_order_relaxed);

    if (g_tel314.circuit_breaker_tripped.load(std::memory_order_acquire)) {
        g_tel314.precheck_fallback_calls.fetch_add(1, std::memory_order_relaxed);
        g_tel314.precheck_fallback_circuit_open.fetch_add(1, std::memory_order_relaxed);
        return g_rt314.orig_resolve_v314(
            out_flag_id, current_scope, target_extractor, base_flag_prefix, err_file_loc);
    }

    if (!out_flag_id || !current_scope || !target_extractor || !base_flag_prefix ||
        !g_rt314.fn_resolve_target || !g_rt314.fn_scope_is_valid ||
        !g_rt314.fn_scope_dtor || !g_rt314.fn_flag_lookup_ro)
    {
        g_tel314.precheck_fallback_calls.fetch_add(1, std::memory_order_relaxed);
        g_tel314.precheck_fallback_empty_or_bad.fetch_add(1, std::memory_order_relaxed);
        return g_rt314.orig_resolve_v314(
            out_flag_id, current_scope, target_extractor, base_flag_prefix, err_file_loc);
    }

    const char* prefix_chars = nullptr;
    size_t      base_len     = 0u;
    const PrefixInspectStatus pst = inspect_v314_prefix(
        base_flag_prefix, &prefix_chars, &base_len);
    if (pst != PrefixInspectStatus::Ok) {
        g_tel314.precheck_fallback_calls.fetch_add(1, std::memory_order_relaxed);
        if (pst == PrefixInspectStatus::Overlong) {
            g_tel314.precheck_fallback_overlong_prefix.fetch_add(1, std::memory_order_relaxed);
        } else {
            g_tel314.precheck_fallback_empty_or_bad.fetch_add(1, std::memory_order_relaxed);
        }
        return g_rt314.orig_resolve_v314(
            out_flag_id, current_scope, target_extractor, base_flag_prefix, err_file_loc);
    }

    // Exact parity with 0x007c6220+0x24..0x29: pre-write 0xFFFF BEFORE ResolveEventTarget
    // so exception unwind inside ResolveEventTarget leaves *out_flag_id == 0xFFFF.
    *out_flag_id = kInvalidFlagId;

    alignas(16) uint8_t resolved_scope[kEventScopeStackBufBytes]{};
    EventScopeGuard scope_guard{};
    g_rt314.fn_resolve_target(target_extractor, resolved_scope, current_scope, 0u);
    scope_guard.arm(resolved_scope, g_rt314.fn_scope_dtor);

    const bool is_valid = (g_rt314.fn_scope_is_valid(resolved_scope) != 0u);
    if (!is_valid) {
        // In v3.14 (`0x007c6268 -> 0x007c62b2`), invalid target unconditionally logs error!
        scope_guard.release();
        if (g_rt314.verify_mode) {
            g_tel314.verify_skipped_invalid.fetch_add(1, std::memory_order_relaxed);
        }
        emit_v314_missing_flag_error(current_scope, target_extractor, base_flag_prefix, err_file_loc);
        g_tel314.fastpath_logged_invalid.fetch_add(1, std::memory_order_relaxed);
        return out_flag_id;
    }

    const uint32_t target_id = ::mts::sdk::read_field<ScopeL::TargetIdValueType>(
        resolved_scope, ScopeL::kTargetIdOffset);
    scope_guard.release();

    // `1 <= base_len <= 245` + `1 <= dec_len <= 10` => `2 <= formatted_len <= 255` (100% fits!)
    char   stack_buf[kStackShortStrBufBytes];
    size_t formatted_len = 0u;
    format_dynamic_flag_stack256(prefix_chars, base_len, target_id, stack_buf, &formatted_len);

    const PdxStringView view{ stack_buf, static_cast<uint32_t>(formatted_len), 0u, { 0u, 0u, 0u } };
    uint16_t lookup_out = kInvalidFlagId;
    const uint16_t* lookup_ptr = g_rt314.fn_flag_lookup_ro(&lookup_out, &view);
    uint16_t fast_id = lookup_ptr ? *lookup_ptr : lookup_out;

    if (g_rt314.verify_mode) {
        fast_id = verify_v314_post_resolve_lookup(
            base_flag_prefix, target_id, stack_buf, formatted_len, fast_id);
    }

    *out_flag_id = fast_id;
    g_tel314.fastpath_lookup_hits.fetch_add(1, std::memory_order_relaxed);
    return out_flag_id;
}

bool verify_v314_bytes(uintptr_t va, const void* expected, size_t len, const char* label) noexcept {
    if (!mts_is_readable_range(va, len)) {
        if (g_rt314.log_fn) {
            g_rt314.log_fn("[stellaris_mt][E11-v314] %s at 0x%llx is not readable", label, static_cast<unsigned long long>(va));
        }
        return false;
    }
    if (std::memcmp(reinterpret_cast<const void*>(va), expected, len) != 0) {
        if (g_rt314.log_fn) {
            g_rt314.log_fn("[stellaris_mt][E11-v314] %s signature mismatch at 0x%llx", label, static_cast<unsigned long long>(va));
        }
        return false;
    }
    return true;
}

} // namespace

size_t get_e11_v314_sig_verify_table(const E11SigVerifyEntry** out_entries) noexcept {
    if (out_entries) {
        *out_entries = kV314VerifyTable;
    }
    return sizeof(kV314VerifyTable) / sizeof(kV314VerifyTable[0]);
}

void reset_opt_v314_e11_dynflag_shortstr_stats_for_test() noexcept {
    g_tel314.total_calls.store(0, std::memory_order_relaxed);
    g_tel314.fastpath_lookup_hits.store(0, std::memory_order_relaxed);
    g_tel314.fastpath_silent_invalid.store(0, std::memory_order_relaxed);
    g_tel314.fastpath_logged_invalid.store(0, std::memory_order_relaxed);
    g_tel314.precheck_fallback_calls.store(0, std::memory_order_relaxed);
    g_tel314.precheck_fallback_overlong_prefix.store(0, std::memory_order_relaxed);
    g_tel314.precheck_fallback_empty_or_bad.store(0, std::memory_order_relaxed);
    g_tel314.precheck_fallback_circuit_open.store(0, std::memory_order_relaxed);
    g_tel314.verify_checks.store(0, std::memory_order_relaxed);
    g_tel314.verify_skipped_invalid.store(0, std::memory_order_relaxed);
    g_tel314.verify_mismatches.store(0, std::memory_order_relaxed);
    g_tel314.circuit_breaker_tripped.store(false, std::memory_order_release);
}

E11Stats get_opt_v314_e11_dynflag_shortstr_stats() noexcept {
    E11Stats s{};
    s.target_kind                       = E11TargetKind::V314_B9C5;
    s.enabled                           = g_rt314.enabled;
    s.installed                         = g_rt314.installed;
    s.verify_mode                       = g_rt314.verify_mode;
    s.total_calls                       = g_tel314.total_calls.load(std::memory_order_relaxed);
    s.fastpath_lookup_hits              = g_tel314.fastpath_lookup_hits.load(std::memory_order_relaxed);
    s.fastpath_silent_invalid           = g_tel314.fastpath_silent_invalid.load(std::memory_order_relaxed);
    s.fastpath_logged_invalid           = g_tel314.fastpath_logged_invalid.load(std::memory_order_relaxed);
    s.precheck_fallback_calls           = g_tel314.precheck_fallback_calls.load(std::memory_order_relaxed);
    s.precheck_fallback_overlong_prefix = g_tel314.precheck_fallback_overlong_prefix.load(std::memory_order_relaxed);
    s.precheck_fallback_empty_or_bad    = g_tel314.precheck_fallback_empty_or_bad.load(std::memory_order_relaxed);
    s.precheck_fallback_circuit_open    = g_tel314.precheck_fallback_circuit_open.load(std::memory_order_relaxed);
    s.post_resolve_orig_reentries       = 0u;
    s.verify_checks                     = g_tel314.verify_checks.load(std::memory_order_relaxed);
    s.verify_skipped_invalid            = g_tel314.verify_skipped_invalid.load(std::memory_order_relaxed);
    s.verify_mismatches                 = g_tel314.verify_mismatches.load(std::memory_order_relaxed);
    s.circuit_breaker_tripped           = g_tel314.circuit_breaker_tripped.load(std::memory_order_acquire);
    return s;
}

void configure_e11_v314_test_env(const E11V314TestEnv* env) noexcept {
    g_rt314.exe_base                    = 0;
    g_rt314.detoured_va                 = 0;
    g_rt314.log_fn                      = nullptr;
    g_rt314.enabled                     = false;
    g_rt314.installed                   = false;
    g_rt314.verify_mode                 = false;
    g_rt314.test_mode                   = false;
    g_rt314.inject_verify_mismatch.store(false, std::memory_order_relaxed);
    g_rt314.orig_resolve_v314           = nullptr;
    g_rt314.fn_resolve_target           = nullptr;
    g_rt314.fn_scope_is_valid           = nullptr;
    g_rt314.fn_scope_dtor               = nullptr;
    g_rt314.fn_flag_lookup_ro           = nullptr;
    g_rt314.fn_get_scope_type_index     = nullptr;
    g_rt314.fn_get_scope_type_registry  = nullptr;
    g_rt314.fn_init_scope_type_registry = nullptr;
    g_rt314.fn_pdx_log_error            = nullptr;
    g_rt314.err_trigger_utils_file      = nullptr;
    g_rt314.err_dynflag_fmt             = nullptr;

    if (!env) {
        return;
    }
    g_rt314.test_mode                   = true;
    g_rt314.enabled                     = true;
    g_rt314.installed                   = true;
    g_rt314.verify_mode                 = env->verify_mode;
    g_rt314.inject_verify_mismatch.store(env->inject_verify_mismatch_for_test, std::memory_order_relaxed);
    g_rt314.orig_resolve_v314           = env->orig_resolve_v314;
    g_rt314.fn_resolve_target           = env->fn_resolve_target;
    g_rt314.fn_scope_is_valid           = env->fn_scope_is_valid;
    g_rt314.fn_scope_dtor               = env->fn_scope_dtor;
    g_rt314.fn_flag_lookup_ro           = env->fn_flag_lookup_ro;
    g_rt314.fn_get_scope_type_index     = env->fn_get_scope_type_index;
    g_rt314.fn_get_scope_type_registry  = env->fn_get_scope_type_registry;
    g_rt314.fn_init_scope_type_registry = env->fn_init_scope_type_registry;
    g_rt314.fn_pdx_log_error            = env->fn_pdx_log_error;
    g_rt314.err_trigger_utils_file      = env->err_trigger_utils_file;
    g_rt314.err_dynflag_fmt             = env->err_dynflag_fmt;
    g_rt314.log_fn                      = env->log_fn;
}

void set_e11_v314_inject_verify_mismatch_for_test(bool inject) noexcept {
    g_rt314.inject_verify_mismatch.store(inject, std::memory_order_relaxed);
}

uint16_t* test_invoke_resolve_v314(
    uint16_t*   out_id,
    const void* current_scope,
    const void* target_extractor,
    const void* base_flag_prefix,
    const void* err_file_loc)
{
    return hk_resolve_dynflag_v314(
        out_id, current_scope, target_extractor, base_flag_prefix, err_file_loc);
}

OptModuleResult init_opt_v314_e11_dynflag_shortstr(const MtContext& ctx) noexcept {
    OptModuleResult res{};
    res.name = "e11_dynflag_shortstr";

    configure_e11_v314_test_env(nullptr);
    reset_opt_v314_e11_dynflag_shortstr_stats_for_test();

    // E11-INT-1 & QA E-2: Top-level switch MUST default to false when absent from INI/env!
    res.enabled = mts_env_bool(L"MTS_OPT_DYNFLAG_SHORTSTR", false);
    if (!res.enabled) {
        std::snprintf(res.summary, sizeof(res.summary), "disabled (default=false or MTS_OPT_DYNFLAG_SHORTSTR=0)");
        return res;
    }

    if (ctx.exe_base == 0) {
        res.hooks_failed = 1u;
        std::snprintf(res.summary, sizeof(res.summary), "null exe_base");
        return res;
    }

    g_rt314.exe_base    = ctx.exe_base;
    g_rt314.log_fn      = ctx.log_fn;
    g_rt314.enabled     = true;
    g_rt314.verify_mode = mts_env_bool(L"MTS_OPT_DYNFLAG_SHORTSTR_VERIFY", false);

    // Pre-verify all 10 audited 12-byte code prologues + 2 .rdata error string anchors before installing detour
    for (const auto& entry : kV314VerifyTable) {
        if (!verify_v314_bytes(ctx.exe_base + entry.rva, entry.expected_sig, entry.sig_len, entry.name)) {
            res.hooks_failed = 1u;
            std::snprintf(res.summary, sizeof(res.summary), "12B signature check failed on %s", entry.name);
            configure_e11_v314_test_env(nullptr);
            g_rt314.enabled = true;
            return res;
        }
    }
    if (!verify_v314_bytes(
            ctx.exe_base + rva_v314_e11::kErrTriggerUtilsFileStrRva,
            kExpectedTriggerUtilsPrefix,
            sizeof(kExpectedTriggerUtilsPrefix) - 1u,
            "V314_ErrTriggerUtilsFileStr") ||
        !verify_v314_bytes(
            ctx.exe_base + rva_v314_e11::kErrDynFlagFmtStrRva,
            kExpectedDynFlagFmtPrefix,
            sizeof(kExpectedDynFlagFmtPrefix) - 1u,
            "V314_ErrDynFlagFmtStr"))
    {
        res.hooks_failed = 1u;
        std::snprintf(res.summary, sizeof(res.summary), ".rdata error string anchor check failed");
        configure_e11_v314_test_env(nullptr);
        g_rt314.enabled = true;
        return res;
    }

    g_rt314.fn_resolve_target           = reinterpret_cast<ResolveEventTargetFn>(ctx.exe_base + rva_v314_e11::kResolveEventTargetRva);
    g_rt314.fn_scope_is_valid           = reinterpret_cast<EventScopeIsValidFn>(ctx.exe_base + rva_v314_e11::kEventScopeIsValidRva);
    g_rt314.fn_scope_dtor               = reinterpret_cast<EventScopeDtorFn>(ctx.exe_base + rva_v314_e11::kEventScopeDtorRva);
    g_rt314.fn_flag_lookup_ro           = reinterpret_cast<FlagDbLookupROFn>(ctx.exe_base + rva_v314_e11::kFlagDbLookupRoRva);
    g_rt314.fn_get_scope_type_index     = reinterpret_cast<GetScopeTypeIndexFn>(ctx.exe_base + rva_v314_e11::kGetScopeTypeIndexRva);
    g_rt314.fn_get_scope_type_registry  = reinterpret_cast<GetScopeTypeRegistryFn>(ctx.exe_base + rva_v314_e11::kGetScopeTypeRegistryRva);
    g_rt314.fn_init_scope_type_registry = reinterpret_cast<InitScopeTypeRegistryFn>(ctx.exe_base + rva_v314_e11::kInitScopeTypeRegistryRva);
    g_rt314.fn_pdx_log_error            = reinterpret_cast<PdxLogScriptErrorFn>(ctx.exe_base + rva_v314_e11::kPdxLogScriptErrorRva);
    g_rt314.err_trigger_utils_file      = reinterpret_cast<const char*>(ctx.exe_base + rva_v314_e11::kErrTriggerUtilsFileStrRva);
    g_rt314.err_dynflag_fmt             = reinterpret_cast<const char*>(ctx.exe_base + rva_v314_e11::kErrDynFlagFmtStrRva);

    const uintptr_t target_va = ctx.exe_base + rva_v314_e11::kResolveDynamicFlagRoRva;
    void* orig_tramp = nullptr;
    if (!mts_install_detour(
            "E11_V314_ResolveDynamicFlagId_RO",
            target_va,
            reinterpret_cast<void*>(&hk_resolve_dynflag_v314),
            &orig_tramp,
            kSigV314_ResolveDynamicFlagRO,
            sizeof(kSigV314_ResolveDynamicFlagRO)))
    {
        res.hooks_failed = 1u;
        std::snprintf(res.summary, sizeof(res.summary), "mts_install_detour failed at 0x007c6220");
        configure_e11_v314_test_env(nullptr);
        g_rt314.enabled = true;
        return res;
    }

    g_rt314.orig_resolve_v314 = reinterpret_cast<ResolveDynFlagV314Fn>(orig_tramp);
    g_rt314.detoured_va       = target_va;
    g_rt314.installed         = true;

    res.installed = true;
    res.hooks_ok  = 1u;
    std::snprintf(
        res.summary,
        sizeof(res.summary),
        "installed 1 detour (target=v3.14, verify=%d, max_prefix=245B, stack_cap=256B)",
        g_rt314.verify_mode ? 1 : 0);
    return res;
}

void shutdown_opt_v314_e11_dynflag_shortstr(bool process_terminating) noexcept {
    if (!process_terminating && !g_rt314.test_mode && g_rt314.installed && g_rt314.detoured_va != 0) {
        mts_uninstall_detour(g_rt314.detoured_va);
    }
    g_rt314.installed   = false;
    g_rt314.detoured_va = 0;
}

void append_opt_v314_e11_dynflag_shortstr_json(char* buf, size_t buf_cap, size_t* pos) noexcept {
    const E11Stats s = get_opt_v314_e11_dynflag_shortstr_stats();
    append_e11_stats_json_body(buf, buf_cap, pos, "v3.14", s);
}

} // namespace mts::v314
