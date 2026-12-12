#pragma once

#include "../mt_module.h"

#include <cstddef>
#include <cstdint>

namespace mts::v314 {

// ============================================================================
// Stellaris Circinus v3.14.1592653 (b9c5) — Pre-4.0 Individual CPop / CJobType
// Colony Job Evaluation & Physical Starbase CTradeRoute / Piracy Accelerator
// ============================================================================
//
// Config gating:
//   - Pops sub-module:
//       MTS_OPT_V314_POPS  (default: MTS_OPT_DAILY || MTS_OPT_S4_AI)
//       MTS_V314_POPS_VERIFY=1 (or N >= 1 stride) live shadow verification
//   - Trade sub-module:
//       MTS_OPT_V314_TRADE (default: MTS_OPT_AI || MTS_OPT_S4_DAILY)
//       MTS_V314_TRADE_VERIFY=1 (or N >= 1 stride) live shadow verification
//
OptModuleResult init_opt_pops_trade(const MtContext& ctx);
void            shutdown_opt_pops_trade(bool process_terminating);
void            append_opt_pops_trade_json(char* buf, size_t buf_cap, size_t* pos);

// ============================================================================
// Verified v3.14.1592653 (b9c5) RVAs, Offsets & 12-Byte Prologue Signatures
// (TimeDateStamp = 0x67E6BAF7, SizeOfImage = 0x03011000)
// ============================================================================
namespace pops_trade_rva {

// --- Hooked Detour RVAs (8 verified .pdata function entries; 0 overlaps) ---
constexpr uint32_t kCalcAvailableJobSlots   = 0x00ac78a0u; // CPlanet::CalcAvailableJobSlots
constexpr uint32_t kGetMaxJobSlots          = 0x00ae8400u; // CPlanet::GetMaxJobSlots
constexpr uint32_t kUpdatePopJobWeights     = 0x00ae0ac0u; // CPlanet::UpdatePopJobWeights
constexpr uint32_t kPopCalcJobWeights       = 0x004cdcd0u; // CPop::CalcJobWeights
constexpr uint32_t kPopCalcHousingUsage     = 0x004d1160u; // CPop::CalcHousingUsage (X-Ray #10 Daily W-self: 7->1 AVX2 scan)
constexpr uint32_t kPopCalcPoliticalPower   = 0x004cb350u; // CPop::CalcPoliticalPower (X-Ray #15 Daily W-self: 2->1 AVX2 scan)
constexpr uint32_t kStarbaseBoundedBfsVisit = 0x01370050u; // Trade_StarbaseBoundedBfsVisit
constexpr uint32_t kTradeRouteFindPath      = 0x0136f110u; // Trade_RouteFindPath

// --- Verified 12-Byte Prologue Signatures ---
constexpr uint8_t kSigCalcAvailableJobSlots[12] = {
    0x40, 0x53, 0x56, 0x57, 0x41, 0x55, 0x41, 0x56, 0x48, 0x83, 0xec, 0x20
};
constexpr uint8_t kSigGetMaxJobSlots[12] = {
    0x40, 0x55, 0x41, 0x56, 0x48, 0x83, 0xec, 0x38, 0x48, 0x8b, 0x02, 0x48
};
constexpr uint8_t kSigUpdatePopJobWeights[12] = {
    0x48, 0x89, 0x4c, 0x24, 0x08, 0x55, 0x53, 0x56, 0x57, 0x41, 0x54, 0x41
};
constexpr uint8_t kSigPopCalcJobWeights[12] = {
    0x40, 0x55, 0x53, 0x56, 0x57, 0x41, 0x54, 0x41, 0x55, 0x41, 0x56, 0x41
};
constexpr uint8_t kSigPopCalcHousingUsage[12] = {
    0x48, 0x89, 0x5c, 0x24, 0x08, 0x48, 0x89, 0x6c, 0x24, 0x10, 0x48, 0x89
};
constexpr uint8_t kSigPopCalcPoliticalPower[12] = {
    0x48, 0x89, 0x5c, 0x24, 0x18, 0x55, 0x56, 0x57, 0x41, 0x54, 0x41, 0x55
};
constexpr uint8_t kSigStarbaseBoundedBfsVisit[12] = {
    0x40, 0x55, 0x48, 0x81, 0xec, 0x80, 0x00, 0x00, 0x00, 0x48, 0x8d, 0x6c
};
constexpr uint8_t kSigTradeRouteFindPath[12] = {
    0x4c, 0x89, 0x4c, 0x24, 0x20, 0x4c, 0x89, 0x44, 0x24, 0x18, 0x48, 0x89
};

// --- Helper Engine Function RVAs (called, never hooked) ---
constexpr uint32_t kPopPreCalcJobWeights    = 0x004cda40u; // CPop::PreCalcJobWeights(CPop*)
constexpr uint32_t kPdxArrayReserveInt64    = 0x0014c560u; // CPdxArray<int64_t>::Reserve(this, int32_t)
constexpr uint32_t kPdxArrayCopyInt64       = 0x001c5520u; // CPdxArray<int64_t>::operator=(this, const CPdxArray<int64_t>*)
constexpr uint32_t kTradeCanEnterSystem     = 0x0136ebf0u; // TradeCanEnterSystem(CCountry*, CGalacticObject*) -> bool
constexpr uint32_t kBypassCanCountryUse     = 0x0056a000u; // CBypass::CanCountryUse(CCountry*, CBypass*) -> bool
constexpr uint32_t kPdxArrayContainsHandle  = 0x0044de80u; // CPdxArray<uint32_t>::Contains(this, const uint32_t*) -> bool
constexpr uint32_t kStellarisOperatorNew    = 0x01c57e70u; // operator new(size_t)
constexpr uint32_t kStellarisOperatorDelete = 0x01c57e68u; // operator delete(void*, size_t)
constexpr uint32_t kEmptyInt64ArrayVtable   = 0x01e52a28u; // CPdxArray<int64_t> vtable

// --- Global Data RVAs ---
constexpr uint32_t kGlobalGameStatePtr      = 0x02c11998u; // CGameState*
constexpr uint32_t kGlobalModDefsTablePtr   = 0x022900f0u; // uint8_t* (v3.14 stride 0x80, min_floor @ +0x70, flags @ +0x78)
constexpr uint32_t kGlobalJobTypeDbPtr      = 0x02af1860u; // CJobTypeDatabase*
constexpr uint32_t kGlobalScriptProfFlag    = 0x02c17fdbu; // uint8_t g_ScriptProfilerEnabled
constexpr uint32_t kGlobalBasePolPowerFp    = 0x02c121e0u; // int64_t NGameplay::BASE_POLITICAL_POWER

// --- Entity Pool RVAs & Null Sentinels ---
constexpr uint32_t kPoolGalacticObject      = 0x02c11860u;
constexpr uint32_t kNullGalacticObject      = 0x02af1f30u; // handle @ +0x08
constexpr uint32_t kPoolPlanet              = 0x02c11878u;
constexpr uint32_t kNullPlanet              = 0x02af1f20u; // handle @ +0x20
constexpr uint32_t kPoolCountry             = 0x02c11880u;
constexpr uint32_t kNullCountry             = 0x02af1f48u; // handle @ +0x10
constexpr uint32_t kPoolSpecies             = 0x02c11890u;
constexpr uint32_t kNullSpecies             = 0x02af1db0u; // handle @ +0x10
constexpr uint32_t kPoolPop                 = 0x02c118a0u;
constexpr uint32_t kNullPop                 = 0x02af2538u; // handle @ +0x10
constexpr uint32_t kPoolBypass              = 0x02c11910u;
constexpr uint32_t kNullBypass              = 0x02af2d18u; // handle @ +0x08

// --- Verified v3.14 Struct Offsets ---
// CGameState
constexpr uint32_t kGsDateTicksOff          = 0x00a8u; // int32_t
constexpr uint32_t kGsTickCountOff          = 0x00acu; // int32_t
constexpr uint32_t kGsNumGalObjsOff         = 0x0544u; // int32_t
constexpr uint32_t kGsGalaxyImplOff         = 0x0838u; // void* -> +0x13c = int32_t max_galobj_id
constexpr uint32_t kGalaxyMaxObjIdOff       = 0x013cu; // int32_t

// ModDef (NOTE: v3.14 stride is 0x80, min_floor @ +0x70, flags @ +0x78 bit 5; differs from v4.6.2 0xb0/+0xa8!)
constexpr uint32_t kModDefStride            = 0x0080u;
constexpr uint32_t kModDefMinFloorOff       = 0x0070u; // int64_t min multiplier floor
constexpr uint32_t kModDefFlagsOff          = 0x0078u; // bit 5 (0x20) => clamp [0, 100000]

// CJobTypeDatabase & CJobType
constexpr uint32_t kJobDbArrayPtrOff        = 0x0040u; // CJobType**
constexpr uint32_t kJobDbArrayCountOff      = 0x004cu; // int32_t
constexpr uint32_t kJobIdOff                = 0x0008u; // int32_t
constexpr uint32_t kJobAddModIdOff          = 0x0038u; // int32_t (id2: flat job_<type>_add)
constexpr uint32_t kJobPerPopModIdOff       = 0x003cu; // int32_t (id0: per-pop divisor)
constexpr uint32_t kJobPerFixModIdOff       = 0x0040u; // int32_t (id1: per-fixed-scale divisor)
constexpr uint32_t kJobFlagsOff             = 0x0828u; // uint32_t (bit 0 = capped/valid job slot)

// CPlanet
constexpr uint32_t kPlanetHandleOff         = 0x0020u; // uint32_t
constexpr uint32_t kPlanetModSubObjOff      = 0x0028u; // sub-object vtable[0x88/8] -> mod_cont
constexpr uint32_t kPlanetModVtblSlotOff    = 0x0088u;
constexpr uint32_t kPlanetOwnerHandleOff    = 0x00c0u; // uint32_t
constexpr uint32_t kPlanetPopsPtrOff        = 0x0118u; // const uint32_t*
constexpr uint32_t kPlanetPopsCountOff      = 0x0124u; // int32_t
constexpr uint32_t kPlanetScaleFixOff       = 0x1448u; // int64_t (CFixedPoint)
constexpr uint32_t kPlanetScaleIntOff       = 0x1454u; // int32_t (pop count / size int)
constexpr uint32_t kPlanetJobSlotsPtrOff    = 0x1468u; // 24B stride; +0x08 = int32_t max_slots
constexpr uint32_t kPlanetJobSlotsCountOff  = 0x1474u; // int32_t

// Planet CModifier container
constexpr uint32_t kModContIdsPtrOff        = 0x0020u; // const int32_t*
constexpr uint32_t kModContIdsCountOff      = 0x002cu; // int32_t
constexpr uint32_t kModContValsPtrOff       = 0x0048u; // const int64_t* (16B stride => vals[i * 2])

// CPop (verified via CPop::ReadMember 0x004c7f90 & CPop::WriteMembers 0x004c7850)
constexpr uint32_t kPopHandleOff            = 0x0010u; // uint32_t
constexpr uint32_t kPopTimedModsCountOff    = 0x00c0u; // uint32_t (ska::flat_hash_map num_elements)
constexpr uint32_t kPopTimedArrCountOff     = 0x00e4u; // int32_t
constexpr uint32_t kPopCategoryPtrOff       = 0x00e8u; // CPopCategory* (+0x08 = int32_t id)
constexpr uint32_t kPopEthicsU64Off         = 0x00f0u; // uint64_t (+0xf0 ethic, +0xf4 demotion/ethic2)
constexpr uint32_t kPopCurrentJobPtrOff     = 0x00f8u; // CJobType* (+0x08 = int32_t id)
constexpr uint32_t kPopPreviousJobPtrOff    = 0x0100u; // CJobType*
constexpr uint32_t kPopSpeciesHandleOff     = 0x0108u; // uint32_t
constexpr uint32_t kPopTraitsPtrOff         = 0x0120u; // const uintptr_t*
constexpr uint32_t kPopTraitsCountOff       = 0x012cu; // int32_t
constexpr uint32_t kPopExtra410PtrOff       = 0x0410u; // const void*
constexpr uint32_t kPopFlagsCountOff        = 0x0434u; // int32_t (has_pop_flag count)
constexpr uint32_t kPopVarsCountOff         = 0x0480u; // int32_t (pop variable store count)
constexpr uint32_t kPopExtra4a4CountOff     = 0x04a4u; // int32_t
constexpr uint32_t kPopPlanetHandleOff      = 0x04b0u; // uint32_t
constexpr uint32_t kPopFactionHandleOff     = 0x04b4u; // uint32_t
constexpr uint32_t kPopExtra4ccCountOff     = 0x04ccu; // int32_t
constexpr uint32_t kPopTimer4d0Off          = 0x04d0u; // int64_t
constexpr uint32_t kPopTimer4d8Off          = 0x04d8u; // int64_t
constexpr uint32_t kPopTimer4e0Off          = 0x04e0u; // int64_t
constexpr uint32_t kPopHappinessOff         = 0x04e8u; // int64_t
constexpr uint32_t kPopPower4f0Off          = 0x04f0u; // int64_t
constexpr uint32_t kPopCrime4f8Off          = 0x04f8u; // int64_t
constexpr uint32_t kPopStatusFlagsOff       = 0x0500u; // uint32_t (bit 0 = growing, bits 8..12 = rules)
constexpr uint32_t kPopJobWeightsOff        = 0x0508u; // CPdxArray<int64_t> (+0x08 data, +0x10 cap, +0x14 size)
constexpr uint32_t kPopJobWeightsDataOff    = 0x0510u; // int64_t*
constexpr uint32_t kPopJobWeightsCapOff     = 0x0518u; // int32_t
constexpr uint32_t kPopJobWeightsSizeOff    = 0x051cu; // int32_t
constexpr uint32_t kPopExtraFlags6e0Off     = 0x06e0u; // uint32_t

// CGalacticObject & CBypass (Trade BFS & Dijkstra)
constexpr uint32_t kGalObjHandleOff         = 0x0008u; // uint32_t (low 16b = index in 0x0136f110)
constexpr uint32_t kGalObjHyperlanesPtrOff  = 0x0338u; // stride 0x20, target handle @ +0x08
constexpr uint32_t kGalObjHyperlanesCntOff  = 0x0344u; // int32_t
constexpr uint32_t kGalObjBypassesPtrOff    = 0x0358u; // const uint32_t*
constexpr uint32_t kGalObjBypassesCntOff    = 0x0364u; // int32_t
constexpr uint32_t kGalObjOwnerHandleOff    = 0x0c70u; // uint32_t (CCountry handle)
constexpr uint32_t kBypassHandleOff         = 0x0008u; // uint32_t
constexpr uint32_t kBypassLinkedArrOff      = 0x0038u; // CPdxArray<uint32_t> (+0x40 data, +0x4c size)
constexpr uint32_t kBypassLinkedPtrOff      = 0x0040u; // const uint32_t*
constexpr uint32_t kBypassLinkedCntOff      = 0x004cu; // int32_t
constexpr uint32_t kBypassSystemHandleOff   = 0x0078u; // uint32_t

} // namespace pops_trade_rva

// ============================================================================
// Pure Algorithmic Building Blocks (Exposed for Unit & Parity Self-Tests)
// ============================================================================

bool v314_cpu_supports_avx2() noexcept;

// Clamp raw planet modifier value according to v3.14 ModDef (+0x80 stride, +0x78 bit 5).
// Matches 0x00ae84d9 / 0x00ae85fb / 0x00ae868b exact clamp semantics:
//   when bit 5 is set: raw < 0 -> 0, raw > 100000 -> 100000.
inline int64_t v314_clamp_planet_mod_val(int32_t mod_id, int64_t raw, const uint8_t* mod_defs_base) noexcept {
    if (mod_defs_base != nullptr && mod_id >= 0) {
        const uint32_t flags = *reinterpret_cast<const uint32_t*>(
            mod_defs_base + static_cast<size_t>(mod_id) * pops_trade_rva::kModDefStride +
            pops_trade_rva::kModDefFlagsOff);
        if ((flags >> 5) & 1u) {
            if (raw < 0) return 0;
            if (raw > 100000LL) return 100000LL;
        }
    }
    return raw;
}

// Single-pass AVX2 / scalar lookup of up to 3 modifier IDs simultaneously.
// Writes found[k] = true and out_raw[k] = vals_stride16[first_idx * 2] on first match.
void v314_scan_planet_mods_3(
    const int32_t* ids,
    const int64_t* vals_stride16,
    int32_t        count,
    int32_t        id0,
    int32_t        id1,
    int32_t        id2,
    bool*          out_found0,
    bool*          out_found1,
    bool*          out_found2,
    int64_t*       out_raw0,
    int64_t*       out_raw1,
    int64_t*       out_raw2,
    bool           use_avx2) noexcept;

// Generation-stamped 1024-slot open-addressed O(1) planet modifier cache (built once per CPlanet::CalcAvailableJobSlots).
struct V314PlanetModCache {
    static constexpr uint32_t kCapacity = 1024u;
    static constexpr uint32_t kMask     = kCapacity - 1u;

    uint32_t       slot_gen[kCapacity] = {};
    int32_t        keys[kCapacity]     = {};
    int64_t        raw_vals[kCapacity] = {};
    uint32_t       cur_gen             = 1u;
    const void*    planet_ptr          = nullptr;
    const void*    mod_cont_ptr        = nullptr;
    const int32_t* ids_ptr             = nullptr;
    const int64_t* vals_ptr            = nullptr;
    int32_t        mod_count           = 0;
    bool           valid               = false;

    void build(const void*    planet,
               const void*    mod_cont,
               const int32_t* ids,
               const int64_t* vals_stride16,
               int32_t        count) noexcept;

    bool lookup_raw(int32_t mod_id, int64_t* out_raw) const noexcept;
    void invalidate() noexcept { valid = false; planet_ptr = nullptr; mod_cont_ptr = nullptr; }
};

// Exact instruction-for-instruction math of v3.14 CPlanet::GetMaxJobSlots (0x00ae8400..0x00ae8723).
int32_t v314_compute_max_job_slots_exact(
    int32_t        scale_int,     // [planet + 0x1454]
    int64_t        scale_fix_fp,  // [planet + 0x1448]
    int32_t        id0_per_pop,   // [job + 0x3c]
    bool           found0,
    int64_t        raw0,
    int32_t        id1_per_fix,   // [job + 0x40]
    bool           found1,
    int64_t        raw1,
    int32_t        id2_add,       // [job + 0x38]
    bool           found2,
    int64_t        raw2,
    const uint8_t* mod_defs_base) noexcept;

// Single-pass AVX2/scalar fusion of CPop::CalcHousingUsage (0x004d1160: 7 linear scans -> 1 AVX2 range scan over IDs [6..13]).
int64_t v314_compute_pop_housing_exact(
    const int32_t* ids,
    const int64_t* vals_stride16,
    int32_t        count,
    bool           arch_use_id10, // true => ID 10, false => ID 9
    const uint8_t* mod_defs_base,
    bool           use_avx2) noexcept;

// Single-pass AVX2/scalar fusion of CPop::CalcPoliticalPower (0x004cb350 when tooltip == nullptr: 2 linear scans -> 1 pass).
int64_t v314_compute_pop_political_power_exact(
    const int32_t* ids,
    const int64_t* vals_stride16,
    int32_t        count,
    int64_t        base_pol_power_fp,
    bool           has_cat_mod,
    int32_t        cat_mod_id,
    const uint8_t* mod_defs_base,
    bool           use_avx2) noexcept;

// Complete bit-exact equivalence key for CPop::CalcJobWeights (0x004cdcd0).
struct V314PopEquivKey {
    uintptr_t planet_ptr          = 0;
    uint64_t  planet_env_hash     = 0;
    uintptr_t category_ptr        = 0;
    uintptr_t current_job_ptr     = 0;
    uintptr_t previous_job_ptr    = 0;
    uintptr_t extra_410_ptr       = 0;
    uint64_t  ethics_u64          = 0;
    uint64_t  traits_hash         = 0;
    int64_t   prev_cur_job_weight = 0;
    int64_t   happiness           = 0;
    int64_t   power_4f0           = 0;
    int64_t   crime_4f8           = 0;
    int64_t   timer_4d0           = 0;
    int64_t   timer_4d8           = 0;
    int64_t   timer_4e0           = 0;
    uint32_t  species_handle      = 0;
    uint32_t  faction_handle      = 0;
    uint32_t  status_flags_500    = 0;
    uint32_t  extra_flags_6e0     = 0;

    bool operator==(const V314PopEquivKey& o) const noexcept;
    uint64_t hash64() const noexcept;
};

// Fixed-capacity generation-stamped open-addressed PopEquivKey -> int64_t[num_jobs] memoization table.
struct V314PopEquivCache {
    static constexpr uint32_t kTableCap   = 2048u; // power of 2
    static constexpr uint32_t kTableMask  = kTableCap - 1u;
    static constexpr uint32_t kMaxEntries = 1024u;

    uint32_t        slot_gen[kTableCap]  = {};
    uint32_t        slot_idx[kTableCap]  = {};
    V314PopEquivKey keys[kMaxEntries]    = {};
    uint32_t        cur_gen              = 1u;
    uint32_t        entry_count          = 0;
    int32_t         epoch_date           = -1;
    int32_t         epoch_tick           = -1;
    int32_t         num_jobs             = 0;
    int64_t*        weights_arena        = nullptr;
    size_t          arena_cap_int64      = 0;

    ~V314PopEquivCache() noexcept;

    void reset_for_epoch(int32_t date_ticks, int32_t tick_cnt, int32_t job_count) noexcept;
    const int64_t* lookup(const V314PopEquivKey& key, uint64_t h) const noexcept;
    void insert(const V314PopEquivKey& key, uint64_t h, const int64_t* weights, int32_t job_count) noexcept;
};

// Exact binary min-heap matching MSVC's std::push_heap / std::pop_heap in TradeRouteFindPath (0x0136f110),
// including right-child preference on equal child costs during sift-down!
struct V314TradeHeapNode {
    int64_t cost;
    int16_t sys_idx;
    int16_t pad0;
    int32_t pad1;
};
static_assert(sizeof(V314TradeHeapNode) == 16, "V314TradeHeapNode must match 16B vanilla layout");

struct V314TradeMinHeap {
    V314TradeHeapNode* data     = nullptr;
    int16_t*           heap_pos = nullptr;
    int32_t            size     = 0;

    void init(V314TradeHeapNode* buf, int16_t* pos_map) noexcept {
        data     = buf;
        heap_pos = pos_map;
        size     = 0;
    }

    bool empty() const noexcept { return size <= 0; }

    void push(int16_t idx, int64_t cost) noexcept {
        const int32_t pos = size++;
        data[pos].cost    = cost;
        data[pos].sys_idx = idx;
        data[pos].pad0    = 0;
        data[pos].pad1    = 0;
        heap_pos[idx]     = static_cast<int16_t>(pos);
        sift_up(pos);
    }

    void decrease_key(int16_t idx, int64_t new_cost) noexcept {
        const int32_t pos = static_cast<int32_t>(heap_pos[idx]);
        if (pos < 0 || pos >= size) return;
        data[pos].cost = new_cost;
        sift_up(pos);
    }

    V314TradeHeapNode pop() noexcept {
        const V314TradeHeapNode top = data[0];
        const int32_t last_idx = size - 1;
        if (last_idx > 0) {
            data[0]        = data[last_idx];
            data[last_idx] = top;
            heap_pos[data[0].sys_idx] = 0;
            // Exact MSVC std::pop_heap sift-down over [0 .. last_idx - 1]:
            // prefers right child (2*p + 2) when left.cost == right.cost < cur.cost!
            const int32_t active_end = last_idx - 1;
            int32_t p = 0;
            for (;;) {
                const int32_t r = p * 2 + 2;
                const int32_t l = p * 2 + 1;
                int32_t best = p;
                if (r <= active_end && data[r].cost < data[p].cost) {
                    best = (data[l].cost < data[r].cost) ? l : r;
                } else if (l <= active_end && data[l].cost < data[p].cost) {
                    best = l;
                } else {
                    break;
                }
                if (best == p) break;
                const V314TradeHeapNode tmp = data[p];
                data[p]    = data[best];
                data[best] = tmp;
                heap_pos[data[p].sys_idx]    = static_cast<int16_t>(p);
                heap_pos[data[best].sys_idx] = static_cast<int16_t>(best);
                p = best;
            }
        }
        size = last_idx;
        return top;
    }

private:
    void sift_up(int32_t pos) noexcept {
        while (pos > 0) {
            const int32_t parent = (pos - 1) >> 1;
            if (data[pos].cost >= data[parent].cost) {
                break;
            }
            const V314TradeHeapNode tmp = data[pos];
            data[pos]    = data[parent];
            data[parent] = tmp;
            heap_pos[data[pos].sys_idx]    = static_cast<int16_t>(pos);
            heap_pos[data[parent].sys_idx] = static_cast<int16_t>(parent);
            pos = parent;
        }
    }
};

// Pure graph-abstracted Bounded BFS matching 0x01370050 + 0x013706b0 + 0x01370850 (upper_bound + LIFO bucket pop).
// Calls visit_fn(sys_id, dist) in the 100% exact visit order of vanilla StarbaseBoundedBfsVisit.
struct V314BoundedBfsScratch {
    uint32_t* state_gen   = nullptr;
    int32_t*  best_rem    = nullptr;
    int32_t*  bucket_head = nullptr; // size kMaxRangeBuckets (linked-list LIFO stack heads)
    int32_t*  node_sys    = nullptr; // arena of pushed sys indices
    int32_t*  node_rem    = nullptr; // arena of pushed rem_range
    int32_t*  node_next   = nullptr; // arena next index in bucket stack
    uint32_t  cur_gen     = 1u;
    int32_t   sys_cap     = 0;
    int32_t   arena_cap   = 0;

    static constexpr int32_t kMaxRangeBuckets = 256;
    static constexpr int32_t kClosedRem       = 0x7fffffff;

    ~V314BoundedBfsScratch() noexcept;
    bool ensure_capacity(int32_t max_sys_count) noexcept;
    bool grow_arena(int32_t min_arena_cap) noexcept;
    uint32_t next_gen(int32_t max_sys_count) noexcept;
};

template <typename NeighborEnumFn, typename VisitFn>
void v314_run_bounded_bfs_exact(
    V314BoundedBfsScratch& sc,
    int32_t                max_sys_count,
    int32_t                start_sys_idx,
    bool                   start_is_valid,
    int32_t                max_range,
    NeighborEnumFn&&       enum_owned_neighbors,
    VisitFn&&              visit_fn)
{
    if (!start_is_valid || start_sys_idx < 0 || start_sys_idx >= max_sys_count ||
        max_range < 0 || max_range >= V314BoundedBfsScratch::kMaxRangeBuckets) {
        return;
    }
    if (max_range == 0) {
        visit_fn(start_sys_idx, 0);
        return;
    }
    if (!sc.ensure_capacity(max_sys_count)) {
        return;
    }
    const uint32_t gen = sc.next_gen(max_sys_count);
    for (int32_t r = 0; r <= max_range; ++r) {
        sc.bucket_head[r] = -1;
    }

    int32_t arena_used = 0;
    auto push_or_improve = [&](int32_t sys_idx, int32_t rem) noexcept {
        if (sys_idx < 0 || sys_idx >= max_sys_count) return;
        if (sc.state_gen[sys_idx] == gen) {
            if (sc.best_rem[sys_idx] == V314BoundedBfsScratch::kClosedRem) return;
            if (sc.best_rem[sys_idx] >= rem) return;
        }
        if (arena_used >= sc.arena_cap) {
            if (!sc.grow_arena(sc.arena_cap * 2)) return;
        }
        sc.state_gen[sys_idx] = gen;
        sc.best_rem[sys_idx]  = rem;
        const int32_t slot    = arena_used++;
        sc.node_sys[slot]     = sys_idx;
        sc.node_rem[slot]     = rem;
        sc.node_next[slot]    = sc.bucket_head[rem];
        sc.bucket_head[rem]   = slot;
    };

    push_or_improve(start_sys_idx, max_range);
    int32_t top_r = max_range;
    while (top_r >= 0) {
        const int32_t slot = sc.bucket_head[top_r];
        if (slot < 0) {
            --top_r;
            continue;
        }
        sc.bucket_head[top_r] = sc.node_next[slot];
        const int32_t u   = sc.node_sys[slot];
        const int32_t rem = sc.node_rem[slot];
        if (sc.state_gen[u] == gen &&
            (sc.best_rem[u] == V314BoundedBfsScratch::kClosedRem || sc.best_rem[u] != rem)) {
            continue;
        }
        sc.state_gen[u] = gen;
        sc.best_rem[u]  = V314BoundedBfsScratch::kClosedRem;

        visit_fn(u, max_range - rem);

        if (rem > 0) {
            enum_owned_neighbors(u, [&](int32_t v) noexcept {
                push_or_improve(v, rem - 1);
            });
            if (rem - 1 > top_r) {
                top_r = rem - 1;
            }
        }
    }
}

// Pure graph-abstracted Trade Route Dijkstra matching 0x0136f110 (hyperlane +100000 / bypass +0,
// equal-cost strict hop-count tie-break, MSVC pop_heap right-child tie-break, unreachable -100000).
struct V314TradePathHop {
    int32_t sys_handle;
    int32_t is_bypass;
};

struct V314TradeDijkstraScratch {
    uint32_t*          node_gen          = nullptr;
    uint8_t*           node_state        = nullptr; // 0 = unvisited, 1 = open, 2 = closed/blocked
    int16_t*           heap_pos          = nullptr;
    int16_t*           parent_idx        = nullptr;
    int32_t*           hops              = nullptr;
    int32_t*           via_bypass        = nullptr;
    int64_t*           g_cost            = nullptr;
    const void**       sys_ptrs          = nullptr;
    V314TradeHeapNode* heap_buf          = nullptr;
    V314TradePathHop*  rev_hops          = nullptr;
    uint32_t*          bypass_cache_gen  = nullptr;
    uint8_t*           bypass_cache_val  = nullptr;
    uint32_t           cur_gen           = 1u;
    int32_t            node_cap          = 0;
    int32_t            bypass_cap        = 0;

    ~V314TradeDijkstraScratch() noexcept;
    bool ensure_node_cap(int32_t n) noexcept;
    bool ensure_bypass_cap(int32_t b_cap) noexcept;
    uint32_t next_gen(int32_t n, int32_t b_cap) noexcept;
};

// Generic exact trade-route Dijkstra kernel:
//   enum_edges(u_idx, u_ptr, emit_edge(v_idx, v_ptr, v_handle, is_bypass_edge, check_passable_fn))
// Returns total cost (*out_cost = -100000LL if unreachable), writing hops in src->dst order to out_hops[0..*out_hop_count-1].
template <typename EdgeEnumFn>
int64_t v314_run_trade_dijkstra_exact(
    V314TradeDijkstraScratch& sc,
    int32_t                   num_systems,
    int16_t                   src_idx,
    const void*               src_ptr,
    uint32_t                  src_handle,
    const void*               dst_ptr,
    EdgeEnumFn&&              enum_edges,
    int32_t*                  out_hop_count)
{
    if (out_hop_count) *out_hop_count = 0;
    if (num_systems <= 0 || src_idx < 0 || src_idx >= num_systems || !sc.ensure_node_cap(num_systems)) {
        return -100000LL;
    }

    const uint32_t gen = sc.next_gen(num_systems, sc.bypass_cap);
    V314TradeMinHeap heap;
    heap.init(sc.heap_buf, sc.heap_pos);

    sc.node_gen[src_idx]   = gen;
    sc.node_state[src_idx] = 1u;
    sc.sys_ptrs[src_idx]   = src_ptr;
    sc.parent_idx[src_idx] = -1;
    sc.g_cost[src_idx]     = 0LL;
    sc.via_bypass[src_idx] = 0;
    sc.hops[src_idx]       = 1;
    heap.push(src_idx, 0LL);

    int16_t reached_dst_idx = -1;

    while (!heap.empty()) {
        const V314TradeHeapNode top = heap.pop();
        const int16_t u = top.sys_idx;
        sc.node_gen[u]   = gen;
        sc.node_state[u] = 2u;

        const void* u_ptr = sc.sys_ptrs[u];
        if (u_ptr == dst_ptr) {
            reached_dst_idx = u;
            break;
        }

        const int64_t u_cost = sc.g_cost[u];
        const int32_t u_hops = sc.hops[u];

        enum_edges(u, u_ptr, [&](int16_t v, const void* v_ptr, int32_t is_bypass, auto&& can_enter_v) {
            if (v < 0 || v >= num_systems) return;
            if (sc.node_gen[v] == gen && sc.node_state[v] == 2u) {
                return;
            }
            if (v_ptr == u_ptr) {
                return;
            }
            if (!can_enter_v()) {
                // Exact vanilla 0x0136fc3a: mark blocked neighbor closed (2) for remainder of search!
                sc.node_gen[v]   = gen;
                sc.node_state[v] = 2u;
                return;
            }

            const int64_t edge_cost = is_bypass ? 0LL : 100000LL;
            const int64_t new_cost  = u_cost + edge_cost;
            const int32_t new_hops  = u_hops + 1;

            if (sc.node_gen[v] == gen && sc.node_state[v] == 1u) {
                const int64_t old_cost = sc.g_cost[v];
                if (new_cost < old_cost || (new_cost == old_cost && new_hops < sc.hops[v])) {
                    sc.parent_idx[v] = u;
                    sc.g_cost[v]     = new_cost;
                    sc.via_bypass[v] = is_bypass;
                    sc.hops[v]       = new_hops;
                    heap.decrease_key(v, new_cost);
                }
            } else {
                sc.node_gen[v]   = gen;
                sc.node_state[v] = 1u;
                sc.sys_ptrs[v]   = v_ptr;
                sc.parent_idx[v] = u;
                sc.g_cost[v]     = new_cost;
                sc.via_bypass[v] = is_bypass;
                sc.hops[v]       = new_hops;
                heap.push(v, new_cost);
            }
        });
    }

    if (reached_dst_idx < 0) {
        return -100000LL;
    }

    // Reconstruct path from reached_dst_idx back to src_idx into sc.rev_hops, then reverse to src->dst
    int32_t count = 0;
    int16_t cur = reached_dst_idx;
    while (cur >= 0 && count < num_systems) {
        const void* c_ptr = sc.sys_ptrs[cur];
        uint32_t h = 0xffffffffu;
        if (c_ptr != nullptr) {
            h = (cur == src_idx && c_ptr == src_ptr)
                    ? src_handle
                    : *reinterpret_cast<const uint32_t*>(
                           static_cast<const uint8_t*>(c_ptr) + pops_trade_rva::kGalObjHandleOff);
        }
        sc.rev_hops[count].sys_handle = static_cast<int32_t>(h);
        sc.rev_hops[count].is_bypass  = sc.via_bypass[cur];
        ++count;
        cur = sc.parent_idx[cur];
    }
    // Reverse sc.rev_hops[0..count-1] in place so sc.rev_hops[0] is src and sc.rev_hops[count-1] is dst
    for (int32_t i = 0, j = count - 1; i < j; ++i, --j) {
        const V314TradePathHop tmp = sc.rev_hops[i];
        sc.rev_hops[i] = sc.rev_hops[j];
        sc.rev_hops[j] = tmp;
    }
    if (out_hop_count) *out_hop_count = count;
    return sc.g_cost[reached_dst_idx];
}

} // namespace mts::v314
