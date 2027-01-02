#pragma once

#include "mt_module.h"

#include <cstddef>
#include <cstdint>

namespace mts::j6 {

// ============================================================================
// #7 J6: opt_j6_b38030_ro_mod_lookup
// Stellaris v4.6.2 "Corona Borealis" (9281) — win64_v462_9281 ONLY
// (TimeDateStamp = 0x6b12a621, SizeOfImage = 0x03a68000)
//
// Eliminates the 4x CModifier deep-clone + CModifierChildEntry clone storm
// inside 0x00b38030 (CPopFactionDemand support evaluation, anchored by
// .rdata "pop_faction_demand." @ 0x025ad4a0 and ".trigger" @ 0x02560290).
//
// Disassembly Contract (verified against v4.6.2 PE64):
//   - 0x00b38030 calls 0x00b38620(demand, faction) EXACTLY once.
//   - If true:  raw_base = [demand + 0x98], mod_id = 0x10d (269).
//   - If false: raw_base = [demand + 0xa0], mod_id = 0x10e (270).
//   - base_fp = fixed_mul_exact(raw_base, 1000) (0.01 in x100000 fixed-point).
//   - Resolves owner CCountry* from [faction + 0x28] via kCountryPoolPtr
//     (0x0335a1e8) with sentinel fallback kNullCountryPtr (0x03358118).
//   - Reads { country + 0x3670, faction + 0xf8 } IN ORDER and evaluates
//     0x00403ee0's exact first-match, clamp-bit-5, floor, and fixed_mul math
//     WITHOUT copying either CModifier or touching child refcounts (+0x88).
//
// Safety Contracts:
//   - Defaults to OFF (`MTS_OPT_J6_B38030=0` when absent from INI/env).
//   - v3.14.1592653 (b9c5) uses zero-hook passthrough in v314_dispatch.cpp.
//   - `MTS_OPT_J6_B38030_VERIFY=1` runs bit-exact shadow verification against
//     the engine's real 0x00403ee0 on a stack-only raw shallow 2-element
//     CModifier header copy (NO child clone, NO destructor, NO second call to
//     0x00b38620!). On mismatch, trips a release-acquire circuit breaker,
//     returns the authoritative shadow value, and routes future calls to orig.
// ============================================================================

namespace rva_v462 {
inline constexpr uint32_t kEvalFactionDemandSupportRva = 0x00b38030u; // ONLY detoured site
inline constexpr uint32_t kCheckFactionDemandTrigRva   = 0x00b38620u; // verified internal helper
inline constexpr uint32_t kEvalModifierListMultRva     = 0x00403ee0u; // verified VERIFY=1 shadow helper
inline constexpr uint32_t kCountryPoolPtrRva           = 0x0335a1e8u;
inline constexpr uint32_t kNullCountryPtrRva           = 0x03358118u;
inline constexpr uint32_t kModDefsTablePtrRva          = 0x02a42d50u;
} // namespace rva_v462

inline constexpr int32_t  kModIdFulfilled        = 0x0000010d; // 269
inline constexpr int32_t  kModIdUnfulfilled      = 0x0000010e; // 270
inline constexpr int64_t  kFixedScaleUnit        = 100000LL;   // 0x186a0
inline constexpr int64_t  kBaseScaleMilli        = 1000LL;     // 0x3e8 (0.01)
inline constexpr int64_t  kFastMulBound          = 0xb504f333LL;
inline constexpr uint64_t kFastMulSpan           = 0x16a09e666ULL;
inline constexpr uint32_t kPoolIndexMask         = 0x00ffffffu;
inline constexpr uint32_t kModDefClampUnitBit    = (1u << 5);  // verified 0x0040402b..0x0040402e

using EvalFactionDemandFn = int64_t* (__fastcall*)(
    const void* demand_obj,
    int64_t*    out_fp,
    const void* faction_obj);

using CheckDemandTriggerFn = uint8_t (__fastcall*)(
    const void* demand_obj,
    const void* faction_obj);

using EvalModListMultFn = int64_t* (__fastcall*)(
    int64_t*    out_mult_fp,
    int64_t*    io_base_fp,
    const void* mod_vec,
    int32_t     mod_id);

struct J6ShadowModVec {
    const void* vtable;
    void*       data;
    int32_t     capacity;
    int32_t     size;
};

struct J6SigVerifyEntry {
    uint32_t       rva;
    const uint8_t* expected_sig;
    size_t         sig_len;
    bool           is_detour;
    const char*    name;
};

struct J6StatsSnapshot {
    bool     enabled                      = false;
    bool     installed                    = false;
    bool     verify_mode                  = false;
    bool     circuit_breaker_tripped      = false;
    uint32_t hooks_ok                     = 0;
    uint32_t hooks_failed                 = 0;
    uint64_t total_calls                  = 0;
    uint64_t fastpath_calls               = 0;
    uint64_t branch_fulfilled_calls       = 0;
    uint64_t branch_unfulfilled_calls     = 0;
    uint64_t country_pool_hits            = 0;
    uint64_t country_sentinel_fallbacks   = 0;
    uint64_t precheck_fallback_calls      = 0;
    uint64_t precheck_fallback_circuit    = 0;
    uint64_t precheck_fallback_bad_input  = 0;
    uint64_t post_trigger_shadow_fallback = 0;
    uint64_t verify_checks                = 0;
    uint64_t verify_mismatches            = 0;
    uint64_t verify_ref_failed            = 0;
};

size_t get_j6_v462_sig_verify_table(const J6SigVerifyEntry** out_entries) noexcept;

// Pure arithmetic & modifier-pair lookup helpers (used by production detour & unit tests)
int64_t j6_fixed_mul_exact(int64_t a, int64_t b) noexcept;
bool    j6_eval_mod_pair_ro(
    const void* mod_a,
    const void* mod_b,
    const void* mod_defs_base,
    int32_t     mod_id,
    int64_t     base_fp,
    int64_t*    out_mult_fp,
    int64_t*    out_final_fp) noexcept;

// Production lifecycle entry points (wired into mt/src/dllmain.cpp)
OptModuleResult init_opt_j6_b38030_ro_mod_lookup(const MtContext& ctx) noexcept;
void            shutdown_opt_j6_b38030_ro_mod_lookup(bool process_terminating) noexcept;
void            append_opt_j6_b38030_ro_mod_lookup_json(char* buf, size_t buf_cap, size_t* pos) noexcept;
J6StatsSnapshot get_opt_j6_b38030_ro_mod_lookup_stats() noexcept;
void            reset_opt_j6_b38030_ro_mod_lookup_stats_for_test() noexcept;

// Hermetic offline unit-test harness (zero live stellaris.exe required)
struct J6V462TestEnv {
    bool                 report_counters                 = false;
    bool                 verify_mode                     = false;
    bool                 inject_verify_mismatch_for_test = false;
    EvalFactionDemandFn  orig_eval_b38030                = nullptr;
    CheckDemandTriggerFn fn_check_trigger                = nullptr;
    EvalModListMultFn    fn_eval_mod_list_mult           = nullptr;
    void* const*         country_pool_ptr_slot           = nullptr;
    void* const*         null_country_ptr_slot           = nullptr;
    const void* const*   mod_defs_base_slot              = nullptr;
    MtLogFn              log_fn                          = nullptr;
};

void     configure_j6_v462_test_env(const J6V462TestEnv* env) noexcept;
void     set_j6_v462_inject_verify_mismatch_for_test(bool inject) noexcept;
int64_t* test_invoke_eval_b38030(
    const void* demand_obj,
    int64_t*    out_fp,
    const void* faction_obj);

} // namespace mts::j6
