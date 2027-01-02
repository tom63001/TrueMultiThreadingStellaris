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
//      the formatted key and the current value found by the selected lookup.
//   6. MTS_OPT_DYNFLAG_KEY_REUSE is optional and off by default. No flag value,
//      negative result, or engine bucket pointer may outlive its query.
//   7. The optional saved-species case reads the two saved-target sets in
//      order. It is restricted to an empty primary result and a live, typed
//      secondary species. In VERIFY the original resolver is still run once
//      and supplies the authoritative result, including on disagreement.
//      Covered: CPdxString SSO/heap extraction, u32 decimal conversion, stack concatenation,
//      NUL termination, LookupRO return pointer & 16-bit ID, circuit breaker repair.
//      Not re-executed in VERIFY=1: `ResolveEventTarget` / error-log side effects (covered
//      by 12-byte prologue/rdata verification and offline stateful unit tests).
// ============================================================================

namespace rva_v462 {
inline constexpr uint32_t kResolveDynamicFlagRoRva   = 0x00b06b00u;
inline constexpr uint32_t kFormatDynamicFlagStrRva   = 0x00b06840u;
inline constexpr uint32_t kFlagHashRva             = 0x01d06850u;
inline constexpr uint32_t kFlagLookupTableRva      = 0x033671d0u;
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
// Read-only saved-target anchors and data for 4.6.2 (9281).
inline constexpr uint32_t kGetPrimary           = 0x0042d470u;
inline constexpr uint32_t kGetSecondary         = 0x0042d410u;
inline constexpr uint32_t kFindSavedContext     = 0x004316a0u;
inline constexpr uint32_t kIsNamed              = 0x0042f460u;
inline constexpr uint32_t kSelectSaved          = 0x00674775u;
inline constexpr uint32_t kStaticName           = 0x00674861u;
inline constexpr uint32_t kSpeciesValidity      = 0x00429180u;
inline constexpr uint32_t kNoSavedTarget        = 0x03358c30u;
inline constexpr uint32_t kSpeciesPool          = 0x0335a1e0u;
inline constexpr uint32_t kNoSpecies            = 0x033580a8u;
inline constexpr uint32_t kScriptProfiler       = 0x0339b42bu;
inline constexpr uint32_t kNullTargetVtable     = 0x0252d450u;
inline constexpr uint32_t kSavedTargetVtable    = 0x02529468u;
inline constexpr uint32_t kSpeciesValidityVtable= 0x025666b8u;
inline constexpr uint32_t kAlwaysFalse          = 0x0016e4b0u;
inline constexpr uint32_t kAlwaysTrue           = 0x001c9600u;
} // namespace rva_v462

using FlagHashV462Fn = uint32_t (__fastcall*)(uint32_t seed, const char* data, uint32_t len);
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
using GetSavedTargetFn = const void* (__fastcall*)(const void*, uint16_t);
using IsNamedTargetFn = uint8_t (__fastcall*)(const void*);

struct SavedSpeciesBindings {
    GetSavedTargetFn primary{};
    GetSavedTargetFn secondary{};
    IsNamedTargetFn is_named{};
    const void* null_slot{};
    const void* species_pool_slot{};
    const void* null_species_slot{};
    const uint8_t* script_profiler{};
    uintptr_t null_vtable{};
    uintptr_t saved_vtable{};
    uintptr_t species_vtable{};
    uintptr_t false_stub{};
    uintptr_t true_stub{};
};

struct E11V462TestEnv {
    SavedSpeciesBindings    species{};
    const void*             flag_table                      = nullptr;
    FlagHashV462Fn          fn_hash                         = nullptr;
    bool                    report_counters                 = true;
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
