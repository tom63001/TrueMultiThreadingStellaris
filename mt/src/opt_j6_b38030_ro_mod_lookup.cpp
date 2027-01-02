#ifndef NOMINMAX
#define NOMINMAX
#endif

#include "opt_j6_b38030_ro_mod_lookup.h"

#include "mts_sdk/country_view.h"
#include "mts_sdk/units.h"
#include "win64_v462_9281/layouts.g.h"

#include <atomic>
#include <cstdio>
#include <cstring>
#include <intrin.h>
#include <windows.h>

namespace mts::j6 {

namespace {

namespace gen_v462 = ::mts::sdk::gen::win64_v462_9281;

// ============================================================================
// Verified 12-Byte Prologue Signatures — Stellaris v4.6.2 (9281)
// TimeDateStamp = 0x6b12a621, SizeOfImage = 0x03a68000
// ============================================================================
constexpr uint8_t kSigV462_EvalFactionDemandSupport[12] = {
    0x48, 0x89, 0x5c, 0x24, 0x08, 0x48, 0x89, 0x74, 0x24, 0x10, 0x48, 0x89
};
constexpr uint8_t kSigV462_CheckFactionDemandTrig[12] = {
    0x40, 0x55, 0x53, 0x56, 0x57, 0x41, 0x56, 0x48, 0x8d, 0xac, 0x24, 0x10
};
constexpr uint8_t kSigV462_EvalModifierListMult[12] = {
    0x40, 0x53, 0x56, 0x41, 0x54, 0x41, 0x57, 0x49, 0x63, 0xd9, 0x4c, 0x8b
};

constexpr J6SigVerifyEntry kV462VerifyTable[] = {
    { rva_v462::kEvalFactionDemandSupportRva, kSigV462_EvalFactionDemandSupport, 12, true,  "V462_CPopFactionDemand_CalcSupport" },
    { rva_v462::kCheckFactionDemandTrigRva,   kSigV462_CheckFactionDemandTrig,   12, false, "V462_CPopFactionDemand_CheckTrig"   },
    { rva_v462::kEvalModifierListMultRva,     kSigV462_EvalModifierListMult,     12, false, "V462_CModifierList_EvalScaledMult"  },
};

struct ModHeaderRO {
    uintptr_t ids_data  = 0u;
    int32_t   ids_size  = 0;
    uintptr_t vals_data = 0u;
};

struct RuntimeStateJ6 {
    uintptr_t            exe_base              = 0;
    uintptr_t            detoured_va           = 0;
    MtLogFn              log_fn                = nullptr;
    bool                 enabled               = false;
    bool                 installed             = false;
    bool                 verify_mode           = false;
    bool                 collect_stats         = false;
    bool                 test_mode             = false;
    std::atomic<bool>    inject_verify_mismatch{false};

    EvalFactionDemandFn  orig_eval_b38030      = nullptr;
    CheckDemandTriggerFn fn_check_trigger      = nullptr;
    EvalModListMultFn    fn_eval_mod_list_mult = nullptr;
    void* const*         country_pool_ptr_slot = nullptr;
    void* const*         null_country_ptr_slot = nullptr;
    const void* const*   mod_defs_base_slot    = nullptr;
};

RuntimeStateJ6 g_rt{};

struct AtomicTelemetryJ6 {
    std::atomic<uint64_t> total_calls{0};
    std::atomic<uint64_t> fastpath_calls{0};
    std::atomic<uint64_t> branch_fulfilled_calls{0};
    std::atomic<uint64_t> branch_unfulfilled_calls{0};
    std::atomic<uint64_t> country_pool_hits{0};
    std::atomic<uint64_t> country_sentinel_fallbacks{0};
    std::atomic<uint64_t> precheck_fallback_calls{0};
    std::atomic<uint64_t> precheck_fallback_circuit{0};
    std::atomic<uint64_t> precheck_fallback_bad_input{0};
    std::atomic<uint64_t> post_trigger_shadow_fallback{0};
    std::atomic<uint64_t> verify_checks{0};
    std::atomic<uint64_t> verify_mismatches{0};
    std::atomic<uint64_t> verify_ref_failed{0};
    std::atomic<bool>     circuit_breaker_tripped{false};
};

inline bool is_mod_header_sane_for_precheck(const ModHeaderRO& hdr) noexcept {
    if (hdr.ids_size < 0) return false;
    if (hdr.ids_size > 0 && (hdr.ids_data == 0u || hdr.vals_data == 0u)) return false;
    return true;
}

AtomicTelemetryJ6 g_tel{};

bool verify_v462_bytes(uintptr_t va, const void* expected, size_t len, const char* label) noexcept {
    if (!mts_is_readable_range(va, len)) {
        if (g_rt.log_fn) {
            g_rt.log_fn("[stellaris_mt][J6] %s at 0x%llx is not readable",
                        label, static_cast<unsigned long long>(va));
        }
        return false;
    }
    if (std::memcmp(reinterpret_cast<const void*>(va), expected, len) != 0) {
        if (g_rt.log_fn) {
            g_rt.log_fn("[stellaris_mt][J6] %s signature mismatch at 0x%llx",
                        label, static_cast<unsigned long long>(va));
        }
        return false;
    }
    return true;
}

// Independent 128-bit reference multiply-by-1000-div-100000 for VERIFY=1 cross-checks.
int64_t j6_fixed_mul_ref_128(int64_t a, int64_t b) noexcept {
    int64_t hi = 0;
    const int64_t lo = _mul128(a, b, &hi);
    if (hi > -50000 && hi < 50000) {
        int64_t rem = 0;
        return _div128(hi, lo, kFixedScaleUnit, &rem);
    }
    return j6_fixed_mul_exact(a, b);
}

// Exact parity with 0x00b38113..0x00b3814f using generated SDK layouts.
const void* resolve_country_from_pool(
    uint32_t     handle,
    void* const* pool_ptr_slot,
    void* const* null_ptr_slot,
    bool*        out_pool_hit) noexcept
{
    using PoolL    = gen_v462::CPdxRefDatabaseHeaderLayout;
    using SlotL    = gen_v462::CPdxRefDatabaseSlotLayout;
    using CountryL = gen_v462::CCountryLayout;

    if (out_pool_hit) {
        *out_pool_hit = false;
    }
    if (pool_ptr_slot && *pool_ptr_slot) {
        const void* pool = *pool_ptr_slot;
        const uint32_t idx = handle & kPoolIndexMask;
        const uint32_t cap = ::mts::sdk::read_field<PoolL::CapacityValueType>(
            pool, PoolL::kCapacityOffset);
        if (idx < cap) {
            const uintptr_t slots_addr = ::mts::sdk::read_field<PoolL::SlotsValueType>(
                pool, PoolL::kSlotsOffset);
            if (slots_addr != 0u) {
                const uint8_t* slot_ptr = reinterpret_cast<const uint8_t*>(slots_addr) +
                                          static_cast<size_t>(idx) * SlotL::kKnownExactSize;
                const uintptr_t cand_addr = ::mts::sdk::read_field<SlotL::ObjectValueType>(
                    slot_ptr, SlotL::kObjectOffset);
                if (cand_addr != 0u) {
                    const void* cand = reinterpret_cast<const void*>(cand_addr);
                    const uint32_t cand_h = ::mts::sdk::CountryConstView<CountryL>::from_raw(cand).handle().raw();
                    if (cand_h == handle) {
                        if (out_pool_hit) {
                            *out_pool_hit = true;
                        }
                        return cand;
                    }
                }
            }
        }
    }
    return null_ptr_slot ? *null_ptr_slot : nullptr;
}

ModHeaderRO read_country_mod_header(const void* country) noexcept {
    using CountryModL = gen_v462::CCountryModifierViewLayout;
    ModHeaderRO h{};
    h.ids_data  = ::mts::sdk::read_field<CountryModL::ModIdsDataValueType>(country, CountryModL::kModIdsDataOffset);
    h.ids_size  = ::mts::sdk::read_field<CountryModL::ModIdsSizeValueType>(country, CountryModL::kModIdsSizeOffset);
    h.vals_data = ::mts::sdk::read_field<CountryModL::ModValsDataValueType>(country, CountryModL::kModValsDataOffset);
    return h;
}

ModHeaderRO read_faction_mod_header(const void* faction) noexcept {
    using FactionModL = gen_v462::CPopFactionModViewLayout;
    ModHeaderRO h{};
    h.ids_data  = ::mts::sdk::read_field<FactionModL::ModIdsDataValueType>(faction, FactionModL::kModIdsDataOffset);
    h.ids_size  = ::mts::sdk::read_field<FactionModL::ModIdsSizeValueType>(faction, FactionModL::kModIdsSizeOffset);
    h.vals_data = ::mts::sdk::read_field<FactionModL::ModValsDataValueType>(faction, FactionModL::kModValsDataOffset);
    return h;
}

// Exact parity with inner loop 0x00403f60..0x00403f97 & 0x00404021..0x0040404e:
//   - Linear scan i = 0 .. ids_size - 1
//   - Stops at FIRST match (ids[i] == mod_id)
//   - Reads 64-bit value at vals_data[i].value_fp (generated CModifierValEntry stride)
//   - Clamps to [0, 100000] when CModifierDef.flags bit 5 is set
//   - Never touches CModifier::m_Children or any refcount vtable
bool scan_single_modifier_ro(
    const ModHeaderRO& hdr,
    int32_t            mod_id,
    bool               clamp_unit,
    int64_t*           out_contrib) noexcept
{
    using ValL = gen_v462::CModifierValEntryLayout;

    if (!out_contrib) {
        return false;
    }
    *out_contrib = 0;

    if (hdr.ids_size <= 0) {
        return true;
    }
    if (hdr.ids_data == 0u) {
        return false;
    }
    const auto* ids = reinterpret_cast<const int32_t*>(hdr.ids_data);

    for (int32_t i = 0; i < hdr.ids_size; ++i) {
        if (ids[i] == mod_id) {
            if (hdr.vals_data == 0u) {
                return false;
            }
            const uint8_t* elem_ptr = reinterpret_cast<const uint8_t*>(hdr.vals_data) +
                                      static_cast<size_t>(i) * ValL::kKnownExactSize;
            int64_t v = ::mts::sdk::read_field<ValL::ValueFpValueType>(elem_ptr, ValL::kValueFpOffset);
            if (clamp_unit) {
                if (v < 0) {
                    v = 0;
                } else if (v > kFixedScaleUnit) {
                    v = kFixedScaleUnit;
                }
            }
            *out_contrib = v;
            return true;
        }
    }
    return true;
}

bool eval_mod_headers_pair_ro(
    const ModHeaderRO& hdr_a,
    const ModHeaderRO& hdr_b,
    const void*        mod_defs_base,
    int32_t            mod_id,
    int64_t            base_fp,
    int64_t*           out_mult_fp,
    int64_t*           out_final_fp) noexcept
{
    using DefL = gen_v462::CModifierDefLayout;

    if (!mod_defs_base || !out_mult_fp || !out_final_fp) {
        return false;
    }
    if (mod_id < 0 || mod_id >= 0x7fffffff) {
        return false;
    }

    const uint8_t* def_ptr = static_cast<const uint8_t*>(mod_defs_base) +
                             static_cast<size_t>(mod_id) * DefL::kKnownExactSize;
    const int64_t min_floor = ::mts::sdk::read_field<DefL::MinFloorValueType>(
        def_ptr, DefL::kMinFloorOffset);
    const uint32_t def_flags = ::mts::sdk::read_field<DefL::FlagsValueType>(
        def_ptr, DefL::kFlagsOffset);
    const bool clamp_unit = (def_flags & kModDefClampUnitBit) != 0u;

    int64_t contrib_a = 0;
    int64_t contrib_b = 0;
    if (!scan_single_modifier_ro(hdr_a, mod_id, clamp_unit, &contrib_a)) {
        return false;
    }
    if (!scan_single_modifier_ro(hdr_b, mod_id, clamp_unit, &contrib_b)) {
        return false;
    }

    const int64_t floor_acc = (min_floor > 0) ? min_floor : 0;
    const int64_t sum       = static_cast<int64_t>(
        static_cast<uint64_t>(contrib_a) + static_cast<uint64_t>(contrib_b));
    int64_t mult = static_cast<int64_t>(
        static_cast<uint64_t>(sum) + static_cast<uint64_t>(kFixedScaleUnit));
    if (floor_acc > mult) {
        mult = floor_acc;
    }

    *out_mult_fp  = mult;
    *out_final_fp = j6_fixed_mul_exact(base_fp, mult);
    return true;
}

void write_shadow_mod_header(uint8_t* slot, const ModHeaderRO& h) noexcept {
    using ModL = gen_v462::CModifierLayout;
    std::memcpy(slot + ModL::kIdsDataOffset.bytes(),  &h.ids_data,  sizeof(h.ids_data));
    std::memcpy(slot + ModL::kIdsSizeOffset.bytes(),  &h.ids_size,  sizeof(h.ids_size));
    std::memcpy(slot + ModL::kValsDataOffset.bytes(), &h.vals_data, sizeof(h.vals_data));
}

bool call_engine_0x00403ee0_shallow(
    const ModHeaderRO& hdr_a,
    const ModHeaderRO& hdr_b,
    int32_t            mod_id,
    int64_t            base_fp,
    int64_t*           out_mult_fp,
    int64_t*           out_final_fp) noexcept
{
    using ModL = gen_v462::CModifierLayout;
    if (!g_rt.fn_eval_mod_list_mult || !out_mult_fp || !out_final_fp) {
        return false;
    }
    // Stack-only 2-element CModifier header shell populated solely with the 3 fields
    // read by 0x00403ee0 (+0x10 ids_data, +0x1c ids_size, +0x38 vals_data).
    // Zero child cloning, zero refcount operations, zero destructor invocation.
    alignas(16) uint8_t shadow_mods[2][ModL::kKnownExactSize]{};
    write_shadow_mod_header(shadow_mods[0], hdr_a);
    write_shadow_mod_header(shadow_mods[1], hdr_b);

    J6ShadowModVec vec{ nullptr, shadow_mods[0], 2, 2 };
    int64_t ref_mult = 0;
    int64_t ref_io   = base_fp;
    int64_t* ret = g_rt.fn_eval_mod_list_mult(&ref_mult, &ref_io, &vec, mod_id);
    if (ret != &ref_mult) {
        return false;
    }
    *out_mult_fp  = ref_mult;
    *out_final_fp = ref_io;
    return true;
}

void trip_verify_mismatch(
    int32_t mod_id,
    int64_t fast_base,
    int64_t ref_base,
    int64_t fast_mult,
    int64_t ref_mult,
    int64_t fast_fp,
    int64_t ref_fp) noexcept
{
    const uint64_t prev = g_tel.verify_mismatches.fetch_add(1, std::memory_order_relaxed);
    g_tel.circuit_breaker_tripped.store(true, std::memory_order_release);
    if (prev == 0u && g_rt.log_fn) {
        g_rt.log_fn(
            "[stellaris_mt][J6][VERIFY-MISMATCH] mod=0x%x base=(%lld vs %lld) mult=(%lld vs %lld) out=(%lld vs %lld) -> circuit breaker tripped!",
            static_cast<unsigned>(mod_id),
            static_cast<long long>(fast_base),
            static_cast<long long>(ref_base),
            static_cast<long long>(fast_mult),
            static_cast<long long>(ref_mult),
            static_cast<long long>(fast_fp),
            static_cast<long long>(ref_fp));
    }
}

// ============================================================================
// Detour Entry Point for v4.6.2 0x00b38030
// Calling convention: RCX = demand_obj, RDX = out_fp (sret), R8 = faction_obj
// Returns: RAX = out_fp
// ============================================================================
int64_t* __fastcall hk_eval_faction_demand_b38030(
    const void* demand_obj,
    int64_t*    out_fp,
    const void* faction_obj)
{
    using DemandL     = gen_v462::CPopFactionDemandLayout;
    using FactionModL = gen_v462::CPopFactionModViewLayout;

    // Main and worker threads both evaluate demands. Ordinary successful
    // calls should never write a shared cache line just to gather statistics.
    const bool count = g_rt.collect_stats;
    if (count) g_tel.total_calls.fetch_add(1, std::memory_order_relaxed);

    if (g_tel.circuit_breaker_tripped.load(std::memory_order_acquire)) {
        g_tel.precheck_fallback_calls.fetch_add(1, std::memory_order_relaxed);
        g_tel.precheck_fallback_circuit.fetch_add(1, std::memory_order_relaxed);
        return g_rt.orig_eval_b38030(demand_obj, out_fp, faction_obj);
    }

    if (!demand_obj || !out_fp || !faction_obj || !g_rt.fn_check_trigger ||
        !g_rt.mod_defs_base_slot || !*g_rt.mod_defs_base_slot) {
        g_tel.precheck_fallback_calls.fetch_add(1, std::memory_order_relaxed);
        g_tel.precheck_fallback_bad_input.fetch_add(1, std::memory_order_relaxed);
        return g_rt.orig_eval_b38030(demand_obj, out_fp, faction_obj);
    }

    // Early fallback must happen before invoking a potentially stateful trigger.
    // Do not retain borrowed arrays across that call.
    {
        const uint32_t owner = ::mts::sdk::read_field<FactionModL::OwnerCountryHandleValueType>(
            faction_obj, FactionModL::kOwnerCountryHandleOffset);
        const void* country = resolve_country_from_pool(
            owner, g_rt.country_pool_ptr_slot, g_rt.null_country_ptr_slot, nullptr);
        if (!country || !is_mod_header_sane_for_precheck(read_country_mod_header(country)) ||
            !is_mod_header_sane_for_precheck(read_faction_mod_header(faction_obj))) {
            g_tel.precheck_fallback_calls.fetch_add(1, std::memory_order_relaxed);
            g_tel.precheck_fallback_bad_input.fetch_add(1, std::memory_order_relaxed);
            return g_rt.orig_eval_b38030(demand_obj, out_fp, faction_obj);
        }
    }

    // Call 0x00b38620(demand, faction) EXACTLY ONCE — zero double-evaluation.
    const bool fulfilled = (g_rt.fn_check_trigger(demand_obj, faction_obj) != 0u);
    int64_t raw_base = 0;
    int32_t mod_id   = 0;
    if (fulfilled) {
        raw_base = ::mts::sdk::read_field<DemandL::FulfilledValueValueType>(
            demand_obj, DemandL::kFulfilledValueOffset);
        mod_id = kModIdFulfilled;
        if (count) g_tel.branch_fulfilled_calls.fetch_add(1, std::memory_order_relaxed);
    } else {
        raw_base = ::mts::sdk::read_field<DemandL::UnfulfilledValueValueType>(
            demand_obj, DemandL::kUnfulfilledValueOffset);
        mod_id = kModIdUnfulfilled;
        if (count) g_tel.branch_unfulfilled_calls.fetch_add(1, std::memory_order_relaxed);
    }

    const int64_t base_fp = j6_fixed_mul_exact(raw_base, kBaseScaleMilli);

    // Match the game order. Either the owner or the modifier storage may have
    // changed during trigger evaluation, even if the demand pointer is unchanged.
    const uint32_t owner_h = ::mts::sdk::read_field<FactionModL::OwnerCountryHandleValueType>(
        faction_obj, FactionModL::kOwnerCountryHandleOffset);
    bool pool_hit = false;
    const void* country = resolve_country_from_pool(
        owner_h, g_rt.country_pool_ptr_slot, g_rt.null_country_ptr_slot, &pool_hit);
    if (count) {
        auto& result = pool_hit ? g_tel.country_pool_hits : g_tel.country_sentinel_fallbacks;
        result.fetch_add(1, std::memory_order_relaxed);
    }
    const ModHeaderRO hdr_a = country ? read_country_mod_header(country) : ModHeaderRO{};
    const ModHeaderRO hdr_b = read_faction_mod_header(faction_obj);
    const void* mod_defs_base = *g_rt.mod_defs_base_slot;
    int64_t fast_mult = 0;
    int64_t fast_fp   = 0;
    if (!country || !is_mod_header_sane_for_precheck(hdr_a) || !is_mod_header_sane_for_precheck(hdr_b) ||
        !eval_mod_headers_pair_ro(hdr_a, hdr_b, mod_defs_base, mod_id, base_fp, &fast_mult, &fast_fp)) {
        // Do not repeat the trigger or call the reference evaluator on invalid data.
        g_tel.post_trigger_shadow_fallback.fetch_add(1, std::memory_order_relaxed);
        g_tel.circuit_breaker_tripped.store(true, std::memory_order_release);
        *out_fp = base_fp;
        if (g_rt.log_fn) {
            g_rt.log_fn("[stellaris_mt][J6][POST-TRIGGER-BAIL] mod=0x%x eval_mod_headers_pair_ro failed; circuit tripped!",
                        static_cast<unsigned>(mod_id));
        }
        return out_fp;
    }

    if (g_rt.verify_mode && g_rt.fn_eval_mod_list_mult) {
        const int64_t ref_base = j6_fixed_mul_ref_128(raw_base, kBaseScaleMilli);
        int64_t ref_mult = 0;
        int64_t ref_fp   = 0;
        const bool ok = call_engine_0x00403ee0_shallow(hdr_a, hdr_b, mod_id, ref_base, &ref_mult, &ref_fp);
        if (!ok) {
            const uint64_t rf = g_tel.verify_ref_failed.fetch_add(1, std::memory_order_relaxed) + 1u;
            g_tel.circuit_breaker_tripped.store(true, std::memory_order_release);
            if (rf == 1u && g_rt.log_fn) {
                g_rt.log_fn("[stellaris_mt][J6][VERIFY-REF-FAILED] mod=0x%x engine 0x00403ee0 shadow call failed -> circuit tripped!",
                            static_cast<unsigned>(mod_id));
            }
            *out_fp = fast_fp;
            return out_fp;
        }
        if (g_rt.inject_verify_mismatch.load(std::memory_order_relaxed)) {
            ref_fp ^= 1LL;
        }
        const uint64_t check_n = g_tel.verify_checks.fetch_add(1, std::memory_order_relaxed) + 1u;
        if (base_fp != ref_base || fast_mult != ref_mult || fast_fp != ref_fp) {
            trip_verify_mismatch(mod_id, base_fp, ref_base, fast_mult, ref_mult, fast_fp, ref_fp);
            *out_fp = ref_fp;
            return out_fp;
        }
        if (g_rt.log_fn &&
            (check_n == 1u || check_n == 10u || check_n == 100u ||
             check_n == 1000u || (check_n % 10000u) == 0u)) {
            g_rt.log_fn(
                "[stellaris_mt][J6][SHADOW] checks=%llu mismatches=%llu ref_failed=%llu fast=%llu breaker=%d",
                static_cast<unsigned long long>(check_n),
                static_cast<unsigned long long>(g_tel.verify_mismatches.load(std::memory_order_relaxed)),
                static_cast<unsigned long long>(g_tel.verify_ref_failed.load(std::memory_order_relaxed)),
                static_cast<unsigned long long>(g_tel.fastpath_calls.load(std::memory_order_relaxed)),
                g_tel.circuit_breaker_tripped.load(std::memory_order_acquire) ? 1 : 0);
        }
    }

    *out_fp = fast_fp;
    if (count) g_tel.fastpath_calls.fetch_add(1, std::memory_order_relaxed);
    return out_fp;
}

} // namespace

// ============================================================================
// Pure Arithmetic & Pair-Evaluation Helpers
// ============================================================================
int64_t j6_fixed_mul_exact(int64_t a, int64_t b) noexcept {
    // Exact mirror of 0x00403fdf..0x004040ae & 0x00b38082..0x00b38109
    const uint64_t ua = static_cast<uint64_t>(a) + static_cast<uint64_t>(kFastMulBound);
    const uint64_t ub = static_cast<uint64_t>(b) + static_cast<uint64_t>(kFastMulBound);
    if (ua <= kFastMulSpan && ub <= kFastMulSpan) {
        return (a * b) / kFixedScaleUnit;
    }

    const int64_t  hi    = (a >= b) ? a : b;
    const int64_t  lo    = (a <  b) ? a : b;
    const int64_t  q     = hi / kFixedScaleUnit;
    const int64_t  r     = hi - q * kFixedScaleUnit;
    const uint64_t term1 = static_cast<uint64_t>(q) * static_cast<uint64_t>(lo);
    const uint64_t prod2 = static_cast<uint64_t>(r) * static_cast<uint64_t>(lo);
    const int64_t  term2 = static_cast<int64_t>(prod2) / kFixedScaleUnit;
    return static_cast<int64_t>(term1 + static_cast<uint64_t>(term2));
}

bool j6_eval_mod_pair_ro(
    const void* mod_a,
    const void* mod_b,
    const void* mod_defs_base,
    int32_t     mod_id,
    int64_t     base_fp,
    int64_t*    out_mult_fp,
    int64_t*    out_final_fp) noexcept
{
    using ModL = gen_v462::CModifierLayout;

    if (!mod_a || !mod_b) {
        return false;
    }
    const ModHeaderRO hdr_a{
        ::mts::sdk::read_field<ModL::IdsDataValueType>(mod_a, ModL::kIdsDataOffset),
        ::mts::sdk::read_field<ModL::IdsSizeValueType>(mod_a, ModL::kIdsSizeOffset),
        ::mts::sdk::read_field<ModL::ValsDataValueType>(mod_a, ModL::kValsDataOffset)
    };
    const ModHeaderRO hdr_b{
        ::mts::sdk::read_field<ModL::IdsDataValueType>(mod_b, ModL::kIdsDataOffset),
        ::mts::sdk::read_field<ModL::IdsSizeValueType>(mod_b, ModL::kIdsSizeOffset),
        ::mts::sdk::read_field<ModL::ValsDataValueType>(mod_b, ModL::kValsDataOffset)
    };
    return eval_mod_headers_pair_ro(hdr_a, hdr_b, mod_defs_base, mod_id, base_fp, out_mult_fp, out_final_fp);
}

// ============================================================================
// Public Metadata, Stats & Test Harness
// ============================================================================
size_t get_j6_v462_sig_verify_table(const J6SigVerifyEntry** out_entries) noexcept {
    if (out_entries) {
        *out_entries = kV462VerifyTable;
    }
    return sizeof(kV462VerifyTable) / sizeof(kV462VerifyTable[0]);
}

void reset_opt_j6_b38030_ro_mod_lookup_stats_for_test() noexcept {
    g_tel.total_calls.store(0, std::memory_order_relaxed);
    g_tel.fastpath_calls.store(0, std::memory_order_relaxed);
    g_tel.branch_fulfilled_calls.store(0, std::memory_order_relaxed);
    g_tel.branch_unfulfilled_calls.store(0, std::memory_order_relaxed);
    g_tel.country_pool_hits.store(0, std::memory_order_relaxed);
    g_tel.country_sentinel_fallbacks.store(0, std::memory_order_relaxed);
    g_tel.precheck_fallback_calls.store(0, std::memory_order_relaxed);
    g_tel.precheck_fallback_circuit.store(0, std::memory_order_relaxed);
    g_tel.precheck_fallback_bad_input.store(0, std::memory_order_relaxed);
    g_tel.post_trigger_shadow_fallback.store(0, std::memory_order_relaxed);
    g_tel.verify_checks.store(0, std::memory_order_relaxed);
    g_tel.verify_mismatches.store(0, std::memory_order_relaxed);
    g_tel.verify_ref_failed.store(0, std::memory_order_relaxed);
    g_tel.circuit_breaker_tripped.store(false, std::memory_order_release);
}

J6StatsSnapshot get_opt_j6_b38030_ro_mod_lookup_stats() noexcept {
    J6StatsSnapshot s{};
    s.enabled                      = g_rt.enabled;
    s.installed                    = g_rt.installed;
    s.verify_mode                  = g_rt.verify_mode;
    s.circuit_breaker_tripped      = g_tel.circuit_breaker_tripped.load(std::memory_order_acquire);
    s.hooks_ok                     = g_rt.installed ? 1u : 0u;
    s.hooks_failed                 = 0u;
    s.total_calls                  = g_tel.total_calls.load(std::memory_order_relaxed);
    s.fastpath_calls               = g_tel.fastpath_calls.load(std::memory_order_relaxed);
    s.branch_fulfilled_calls       = g_tel.branch_fulfilled_calls.load(std::memory_order_relaxed);
    s.branch_unfulfilled_calls     = g_tel.branch_unfulfilled_calls.load(std::memory_order_relaxed);
    s.country_pool_hits            = g_tel.country_pool_hits.load(std::memory_order_relaxed);
    s.country_sentinel_fallbacks   = g_tel.country_sentinel_fallbacks.load(std::memory_order_relaxed);
    s.precheck_fallback_calls      = g_tel.precheck_fallback_calls.load(std::memory_order_relaxed);
    s.precheck_fallback_circuit    = g_tel.precheck_fallback_circuit.load(std::memory_order_relaxed);
    s.precheck_fallback_bad_input  = g_tel.precheck_fallback_bad_input.load(std::memory_order_relaxed);
    s.post_trigger_shadow_fallback = g_tel.post_trigger_shadow_fallback.load(std::memory_order_relaxed);
    s.verify_checks                = g_tel.verify_checks.load(std::memory_order_relaxed);
    s.verify_mismatches            = g_tel.verify_mismatches.load(std::memory_order_relaxed);
    s.verify_ref_failed            = g_tel.verify_ref_failed.load(std::memory_order_relaxed);
    return s;
}

void configure_j6_v462_test_env(const J6V462TestEnv* env) noexcept {
    g_rt.exe_base              = 0;
    g_rt.detoured_va           = 0;
    g_rt.log_fn                = nullptr;
    g_rt.enabled               = false;
    g_rt.installed             = false;
    g_rt.verify_mode           = false;
    g_rt.collect_stats         = false;
    g_rt.test_mode             = false;
    g_rt.inject_verify_mismatch.store(false, std::memory_order_relaxed);
    g_rt.orig_eval_b38030      = nullptr;
    g_rt.fn_check_trigger      = nullptr;
    g_rt.fn_eval_mod_list_mult = nullptr;
    g_rt.country_pool_ptr_slot = nullptr;
    g_rt.null_country_ptr_slot = nullptr;
    g_rt.mod_defs_base_slot    = nullptr;

    if (!env) {
        return;
    }
    g_rt.test_mode             = true;
    g_rt.enabled               = true;
    g_rt.installed             = true;
    g_rt.verify_mode           = env->verify_mode;
    g_rt.collect_stats         = env->verify_mode || env->report_counters;
    g_rt.inject_verify_mismatch.store(env->inject_verify_mismatch_for_test, std::memory_order_relaxed);
    g_rt.orig_eval_b38030      = env->orig_eval_b38030;
    g_rt.fn_check_trigger      = env->fn_check_trigger;
    g_rt.fn_eval_mod_list_mult = env->fn_eval_mod_list_mult;
    g_rt.country_pool_ptr_slot = env->country_pool_ptr_slot;
    g_rt.null_country_ptr_slot = env->null_country_ptr_slot;
    g_rt.mod_defs_base_slot    = env->mod_defs_base_slot;
    g_rt.log_fn                = env->log_fn;
}

void set_j6_v462_inject_verify_mismatch_for_test(bool inject) noexcept {
    g_rt.inject_verify_mismatch.store(inject, std::memory_order_relaxed);
}

int64_t* test_invoke_eval_b38030(
    const void* demand_obj,
    int64_t*    out_fp,
    const void* faction_obj)
{
    return hk_eval_faction_demand_b38030(demand_obj, out_fp, faction_obj);
}

// ============================================================================
// Production Lifecycle Entry Points
// ============================================================================
OptModuleResult init_opt_j6_b38030_ro_mod_lookup(const MtContext& ctx) noexcept {
    OptModuleResult res{};
    res.name = "j6_b38030_ro_mod_lookup";

    configure_j6_v462_test_env(nullptr);
    reset_opt_j6_b38030_ro_mod_lookup_stats_for_test();

    // Default OFF when absent from INI/env.
    res.enabled = mts_env_bool(L"MTS_OPT_J6_B38030", false);
    if (!res.enabled) {
        std::snprintf(res.summary, sizeof(res.summary), "disabled (default=false or MTS_OPT_J6_B38030=0)");
        return res;
    }

    if (ctx.exe_base == 0) {
        res.hooks_failed = 1u;
        std::snprintf(res.summary, sizeof(res.summary), "null exe_base");
        return res;
    }

    g_rt.exe_base    = ctx.exe_base;
    g_rt.log_fn      = ctx.log_fn;
    g_rt.enabled     = true;
    g_rt.verify_mode = mts_env_bool(L"MTS_OPT_J6_B38030_VERIFY", false);
    g_rt.collect_stats = g_rt.verify_mode || GetEnvironmentVariableW(L"MTS_PROBE_OUT", nullptr, 0) != 0;

    // Pre-verify all 3 audited 12-byte code signatures before installing the detour.
    for (const auto& entry : kV462VerifyTable) {
        if (!verify_v462_bytes(ctx.exe_base + entry.rva, entry.expected_sig, entry.sig_len, entry.name)) {
            res.hooks_failed = 1u;
            std::snprintf(res.summary, sizeof(res.summary), "12B signature check failed on %s", entry.name);
            configure_j6_v462_test_env(nullptr);
            g_rt.enabled = true;
            return res;
        }
    }

    g_rt.fn_check_trigger      = reinterpret_cast<CheckDemandTriggerFn>(ctx.exe_base + rva_v462::kCheckFactionDemandTrigRva);
    g_rt.fn_eval_mod_list_mult = reinterpret_cast<EvalModListMultFn>(ctx.exe_base + rva_v462::kEvalModifierListMultRva);
    g_rt.country_pool_ptr_slot = reinterpret_cast<void* const*>(ctx.exe_base + rva_v462::kCountryPoolPtrRva);
    g_rt.null_country_ptr_slot = reinterpret_cast<void* const*>(ctx.exe_base + rva_v462::kNullCountryPtrRva);
    g_rt.mod_defs_base_slot    = reinterpret_cast<const void* const*>(ctx.exe_base + rva_v462::kModDefsTablePtrRva);

    const uintptr_t target_va = ctx.exe_base + rva_v462::kEvalFactionDemandSupportRva;
    void* orig_tramp = nullptr;
    if (!mts_install_detour(
            "J6_V462_EvalFactionDemandSupport",
            target_va,
            reinterpret_cast<void*>(&hk_eval_faction_demand_b38030),
            &orig_tramp,
            kSigV462_EvalFactionDemandSupport,
            sizeof(kSigV462_EvalFactionDemandSupport)))
    {
        res.hooks_failed = 1u;
        std::snprintf(res.summary, sizeof(res.summary), "mts_install_detour failed at 0x00b38030");
        configure_j6_v462_test_env(nullptr);
        g_rt.enabled = true;
        return res;
    }

    g_rt.orig_eval_b38030 = reinterpret_cast<EvalFactionDemandFn>(orig_tramp);
    g_rt.detoured_va      = target_va;
    g_rt.installed        = true;

    res.installed = true;
    res.hooks_ok  = 1u;
    std::snprintf(
        res.summary,
        sizeof(res.summary),
        "installed 1 detour (target=v4.6.2, rva=0x00b38030, verify=%d)",
        g_rt.verify_mode ? 1 : 0);
    return res;
}

void shutdown_opt_j6_b38030_ro_mod_lookup(bool process_terminating) noexcept {
    if (!process_terminating && !g_rt.test_mode && g_rt.installed && g_rt.detoured_va != 0) {
        mts_uninstall_detour(g_rt.detoured_va);
    }
    g_rt.installed   = false;
    g_rt.detoured_va = 0;
}

void append_opt_j6_b38030_ro_mod_lookup_json(char* buf, size_t buf_cap, size_t* pos) noexcept {
    const J6StatsSnapshot s = get_opt_j6_b38030_ro_mod_lookup_stats();
    mts_json_appendf(
        buf, buf_cap, pos,
        "{\"enabled\": %s, \"installed\": %s, \"target_version\": \"v4.6.2\", "
        "\"verify_mode\": %s, \"circuit_breaker_tripped\": %s, "
        "\"hooks_ok\": %u, \"hooks_failed\": %u, "
        "\"total_calls\": %llu, \"fastpath_calls\": %llu, "
        "\"branch_fulfilled_calls\": %llu, \"branch_unfulfilled_calls\": %llu, "
        "\"country_pool_hits\": %llu, \"country_sentinel_fallbacks\": %llu, "
        "\"precheck_fallback_calls\": %llu, \"precheck_fallback_circuit\": %llu, "
        "\"precheck_fallback_bad_input\": %llu, \"post_trigger_shadow_fallback\": %llu, "
        "\"verify_checks\": %llu, \"verify_mismatches\": %llu, \"verify_ref_failed\": %llu, "
        "\"verify_scope\": \"mod_pair_0x00403ee0_and_fixed_mul_128\", "
        "\"verify_uncovered\": \"country_pool_and_trigger_branch_not_double_evaluated\"}",
        s.enabled ? "true" : "false",
        s.installed ? "true" : "false",
        s.verify_mode ? "true" : "false",
        s.circuit_breaker_tripped ? "true" : "false",
        s.hooks_ok,
        s.hooks_failed,
        static_cast<unsigned long long>(s.total_calls),
        static_cast<unsigned long long>(s.fastpath_calls),
        static_cast<unsigned long long>(s.branch_fulfilled_calls),
        static_cast<unsigned long long>(s.branch_unfulfilled_calls),
        static_cast<unsigned long long>(s.country_pool_hits),
        static_cast<unsigned long long>(s.country_sentinel_fallbacks),
        static_cast<unsigned long long>(s.precheck_fallback_calls),
        static_cast<unsigned long long>(s.precheck_fallback_circuit),
        static_cast<unsigned long long>(s.precheck_fallback_bad_input),
        static_cast<unsigned long long>(s.post_trigger_shadow_fallback),
        static_cast<unsigned long long>(s.verify_checks),
        static_cast<unsigned long long>(s.verify_mismatches),
        static_cast<unsigned long long>(s.verify_ref_failed));
}

} // namespace mts::j6
