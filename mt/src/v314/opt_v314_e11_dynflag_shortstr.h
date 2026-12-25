#pragma once

#include "../e11_shortstr_common.h"

namespace mts::v314 {

// ============================================================================
// Card E (E11) — Stellaris v3.14.1592653 "Circinus" (b9c5) Lane (`win64_v314_b9c5`)
// TimeDateStamp = 0x67e6baf7, SizeOfImage = 0x03011000
//
// Zero-Double-Evaluation Contract:
//   1. `MTS_OPT_DYNFLAG_SHORTSTR` defaults to `false` when absent from INI/env.
//   2. Overlong risk (`base_len == 0 || base_len > 245`) and malformed prefixes
//      (`cap < 15`, `len > cap`) are routed to `orig_resolve_v314` BEFORE
//      `ResolveEventTarget` runs (`resolve_calls == 1`).
//   3. `*out_flag_id = 0xFFFF` is pre-written BEFORE `ResolveEventTarget` (`+0x24` parity)
//      so exception unwind leaves `*out_flag_id == 0xFFFF` and `scope_dtor_calls == 0`.
//   4. On `!is_valid` (`0x007c6268 -> 0x007c62b2..0x007c634c`), v3.14 unconditionally
//      emits the Clausewitz missing-flag error log. We emit it directly through the 4
//      verified engine functions (`0x0022c310`, `0x017e65d0`, `0x017e6640`, `0x0176b300`)
//      WITHOUT re-entering `orig_resolve_v314` (`resolve_calls == 1`).
//   5. `MTS_OPT_DYNFLAG_SHORTSTR_VERIFY=1` reuses the single already-resolved `(is_valid,
//      target_id)` outcome to cross-check independent heap formatting + `LookupRO` against
//      stack `char[256]` formatting + `LookupRO` (`resolve_calls == 1`).
// ============================================================================

namespace rva_v314_e11 {
inline constexpr uint32_t kResolveDynamicFlagRoRva   = 0x007c6220u;
inline constexpr uint32_t kFormatDynamicFlagStrRva   = 0x007c5f80u;
inline constexpr uint32_t kFlagDbLookupRoRva         = 0x0169e420u;
inline constexpr uint32_t kResolveEventTargetRva     = 0x0023d6d0u;
inline constexpr uint32_t kEventScopeIsValidRva      = 0x0022efa0u;
inline constexpr uint32_t kEventScopeDtorRva         = 0x0014a950u;
inline constexpr uint32_t kGetScopeTypeIndexRva      = 0x0022c310u;
inline constexpr uint32_t kGetScopeTypeRegistryRva   = 0x017e65d0u;
inline constexpr uint32_t kInitScopeTypeRegistryRva  = 0x017e6640u;
inline constexpr uint32_t kPdxLogScriptErrorRva      = 0x0176b300u;
inline constexpr uint32_t kErrTriggerUtilsFileStrRva = 0x01eedc00u;
inline constexpr uint32_t kErrDynFlagFmtStrRva       = 0x01eedce0u;
} // namespace rva_v314_e11

using ResolveDynFlagV314Fn = uint16_t* (__fastcall*)(
    uint16_t*   out_id,
    const void* current_scope,
    const void* target_extractor,
    const void* base_flag_prefix,
    const void* err_file_loc);

size_t get_e11_v314_sig_verify_table(const mts::e11::E11SigVerifyEntry** out_entries) noexcept;

// Production lifecycle entry points (wired into mt/src/v314/v314_dispatch.cpp)
OptModuleResult    init_opt_v314_e11_dynflag_shortstr(const MtContext& ctx) noexcept;
void               shutdown_opt_v314_e11_dynflag_shortstr(bool process_terminating) noexcept;
void               append_opt_v314_e11_dynflag_shortstr_json(char* buf, size_t buf_cap, size_t* pos) noexcept;
mts::e11::E11Stats get_opt_v314_e11_dynflag_shortstr_stats() noexcept;
void               reset_opt_v314_e11_dynflag_shortstr_stats_for_test() noexcept;

// Hermetic offline unit-test harness (zero live stellaris.exe required)
struct E11V314TestEnv {
    bool                             verify_mode                     = false;
    bool                             inject_verify_mismatch_for_test = false;
    ResolveDynFlagV314Fn             orig_resolve_v314               = nullptr;
    mts::e11::ResolveEventTargetFn    fn_resolve_target               = nullptr;
    mts::e11::EventScopeIsValidFn     fn_scope_is_valid               = nullptr;
    mts::e11::EventScopeDtorFn        fn_scope_dtor                   = nullptr;
    mts::e11::FlagDbLookupROFn        fn_flag_lookup_ro               = nullptr;
    mts::e11::GetScopeTypeIndexFn     fn_get_scope_type_index         = nullptr;
    mts::e11::GetScopeTypeRegistryFn  fn_get_scope_type_registry      = nullptr;
    mts::e11::InitScopeTypeRegistryFn fn_init_scope_type_registry     = nullptr;
    mts::e11::PdxLogScriptErrorFn     fn_pdx_log_error                = nullptr;
    const char*                      err_trigger_utils_file          = nullptr;
    const char*                      err_dynflag_fmt                 = nullptr;
    MtLogFn                          log_fn                          = nullptr;
};

void configure_e11_v314_test_env(const E11V314TestEnv* env) noexcept;
void set_e11_v314_inject_verify_mismatch_for_test(bool inject) noexcept;

uint16_t* test_invoke_resolve_v314(
    uint16_t*   out_id,
    const void* current_scope,
    const void* target_extractor,
    const void* base_flag_prefix,
    const void* err_file_loc);

} // namespace mts::v314
