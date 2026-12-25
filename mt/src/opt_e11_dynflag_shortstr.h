#pragma once

#include "e11_shortstr_common.h"

namespace mts::e11 {

// ============================================================================
// Card E (E11) — Stellaris v4.6.2 "Corona Borealis" (9281) Lane (`win64_v462_9281`)
// TimeDateStamp = 0x6b12a621, SizeOfImage = 0x03a68000
//
// Zero-Double-Evaluation Contract:
//   1. `MTS_OPT_DYNFLAG_SHORTSTR` defaults to `false` when absent from INI/env.
//   2. Overlong risk (`base_len == 0 || base_len > 245`) and malformed/custom-allocator
//      prefixes (`alloc_mode > 1`, `cap < 15`, `len > cap`) are conservatively routed to
//      `orig_resolve_v462` BEFORE `ResolveEventTarget` runs (`resolve_calls == 1`).
//   3. `*out_flag_id = 0xFFFF` is pre-written BEFORE `ResolveEventTarget` (`+0x24` parity)
//      so exception unwind leaves `*out_flag_id == 0xFFFF` and `scope_dtor_calls == 0`.
//   4. On `!is_valid && log_missing_error != 0`, emits the exact Clausewitz error log via
//      the 4 verified engine functions (`0x00425ba0`, `0x01d7ab00`, `0x01d7ab70`, `0x01cfa680`)
//      WITHOUT re-entering `orig_resolve_v462` (`resolve_calls == 1`).
//   5. `MTS_OPT_DYNFLAG_SHORTSTR_VERIFY=1` reuses the single already-resolved `(is_valid,
//      target_id)` outcome to cross-check independent heap formatting + `LookupRO` against
//      stack `char[256]` formatting + `LookupRO` (`resolve_calls == 1`).
//      Covered: CPdxString SSO/heap extraction, u32 decimal conversion, stack concatenation,
//      NUL termination, LookupRO return pointer & 16-bit ID, circuit breaker repair.
//      Not re-executed in VERIFY=1: `ResolveEventTarget` / error-log side effects (covered
//      by 12-byte prologue/rdata verification and offline stateful unit tests).
// ============================================================================

namespace rva_v462 {
inline constexpr uint32_t kResolveDynamicFlagRoRva   = 0x00b06b00u;
inline constexpr uint32_t kFormatDynamicFlagStrRva   = 0x00b06840u;
inline constexpr uint32_t kFlagDbLookupRoRva         = 0x01c407c0u;
inline constexpr uint32_t kResolveEventTargetRva     = 0x0066f6a0u;
inline constexpr uint32_t kEventScopeIsValidRva      = 0x00428f70u;
inline constexpr uint32_t kEventScopeDtorRva         = 0x002d00b0u;
inline constexpr uint32_t kGetScopeTypeIndexRva      = 0x00425ba0u;
inline constexpr uint32_t kGetScopeTypeRegistryRva   = 0x01d7ab00u;
inline constexpr uint32_t kInitScopeTypeRegistryRva  = 0x01d7ab70u;
inline constexpr uint32_t kPdxLogScriptErrorRva      = 0x01cfa680u;
inline constexpr uint32_t kErrTriggerUtilsFileStrRva = 0x025abf20u;
inline constexpr uint32_t kErrDynFlagFmtStrRva       = 0x025abea0u;
} // namespace rva_v462

using ResolveDynFlagV462Fn = uint16_t* (__fastcall*)(
    uint16_t*   out_id,
    const void* current_scope,
    const void* target_extractor,
    const void* base_flag_prefix,
    const void* err_file_loc,
    uint8_t     log_missing_error);

size_t get_e11_v462_sig_verify_table(const E11SigVerifyEntry** out_entries) noexcept;

// Production lifecycle entry points (wired into mt/src/dllmain.cpp)
OptModuleResult init_opt_e11_dynflag_shortstr(const MtContext& ctx) noexcept;
void            shutdown_opt_e11_dynflag_shortstr(bool process_terminating) noexcept;
void            append_opt_e11_dynflag_shortstr_json(char* buf, size_t buf_cap, size_t* pos) noexcept;
E11Stats        get_opt_e11_dynflag_shortstr_stats() noexcept;
void            reset_opt_e11_dynflag_shortstr_stats_for_test() noexcept;

// Hermetic offline unit-test harness (zero live stellaris.exe required)
struct E11V462TestEnv {
    bool                    verify_mode                     = false;
    bool                    inject_verify_mismatch_for_test = false;
    ResolveDynFlagV462Fn    orig_resolve_v462               = nullptr;
    ResolveEventTargetFn    fn_resolve_target               = nullptr;
    EventScopeIsValidFn     fn_scope_is_valid               = nullptr;
    EventScopeDtorFn        fn_scope_dtor                   = nullptr;
    FlagDbLookupROFn        fn_flag_lookup_ro               = nullptr;
    GetScopeTypeIndexFn     fn_get_scope_type_index         = nullptr;
    GetScopeTypeRegistryFn  fn_get_scope_type_registry      = nullptr;
    InitScopeTypeRegistryFn fn_init_scope_type_registry     = nullptr;
    PdxLogScriptErrorFn     fn_pdx_log_error                = nullptr;
    const char*             err_trigger_utils_file          = nullptr;
    const char*             err_dynflag_fmt                 = nullptr;
    MtLogFn                 log_fn                          = nullptr;
};

void configure_e11_v462_test_env(const E11V462TestEnv* env) noexcept;
void set_e11_v462_inject_verify_mismatch_for_test(bool inject) noexcept;

uint16_t* test_invoke_resolve_v462(
    uint16_t*   out_id,
    const void* current_scope,
    const void* target_extractor,
    const void* base_flag_prefix,
    const void* err_file_loc,
    uint8_t     log_missing_error);

} // namespace mts::e11
