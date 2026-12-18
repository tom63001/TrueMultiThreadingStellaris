#pragma once

#include "../mt_module.h"

#include <cstddef>
#include <cstdint>

namespace mts::v314 {

// ============================================================================
// Stellaris Circinus v3.14.1592653 (b9c5) Unified DailyUpdate Module
// (ImageBase 0x140000000, TimeDateStamp 0x67e6baf7, SizeOfImage 0x03011000)
// ============================================================================
// Unifies all verified bit-exact Stage 3B (MTS_OPT_DAILY), Stage 4 (MTS_OPT_S4_DAILY),
// and Stage 5 (MTS_OPT_S5_DAILY) DailyUpdate optimizations for v3.14 (`0x0016ffa0`):
//
//   Stage 3B (MTS_OPT_DAILY):
//     - D1: SectorHopBFS AllowUnassigned (0x00713a40) & StrictSector (0x007130d0)
//           O(1) global hop-matrix lower-bound reject + generation-stamped flat BFS
//           (eliminates 3x _alloca/zeroing + heap min-heap per sector hop query).
//     - D2: Parallel CShip::RecalculateStats (0x00a72330, 1-arg ABI) batch across
//           persistent CCD0-pinned CreateThread workers, bracketed by 0x00192760 &
//           0x0018c400 with handle re-validation via ShipPool [0x02c11870].
//     - D3: 8-wide AVX2 CModifierNode::GetModifierValue (0x00227ea0) &
//           CModifier::ApplyMultModifier (0x00206520) with exact 0x80-stride CModDef
//           bit-5 [0, 100000] clamping.
//     - D4: CCountry::UpdateSystemAccessCache (0x0056a270) owner-access memoization
//           (6x 0x0053a8f0 per unique owner) + generation-safe O(1) blocked/restricted
//           system tables + _mm_prefetch.
//     (Note: 4.0-only D5 CCountryFocusManager::DailyUpdate is absent in v3.14.)
//
//   Stage 4 (MTS_OPT_S4_DAILY):
//     - S4D1: Parallel CAnyRelationTrigger::Evaluate (0x0157baf0) across persistent
//             CCD0 workers with exact v3.14 0x90B CEventScope (0x4000 country tag)
//             and worker TLS slot-0 safety.
//     - S4D3: Galaxy-once lock-free CGameRuleManager::CanSeeFleetsInSystem (0x00417130)
//             cache bracketed by SensorPass2Wrapper (0x00191a80), plus non-cloaked
//             fast path in CCountry::CanSeeFleet (0x00536030, byte [fleet + 0x1041]).
//
//   Stage 5 (MTS_OPT_S5_DAILY):
//     - S5C:  Epoch-tracked duplicate CShip::RecalculateStats skip inside
//             CFleet::UpdateShipStats (0x00aa80e0, 2-arg ABI) invalidated by
//             CModifierNodeManager::Update (0x0019c3d0).
//     - S5D:  8-wide AVX2 ID search + zero-RFO test-before-_InterlockedOr bit-29
//             in CModifier::AddEntryUnscaled (0x0020fe20) & AddEntryScaled (0x0020fef0),
//             plus O(1) lock-free dirty-leaf skip in CModifierNode::MarkDirtyEntry
//             (0x0014c2e0).
//
//   Shadow Verification:
//     - MTS_DAILY_VERIFY=1, MTS_S4_DAILY_VERIFY=1, MTS_S5_DAILY_VERIFY=1 compare
//       optimized outputs live against the original trampolines.
// ============================================================================

namespace daily_rva {

// --- 16 Hook Targets (all pdata=True, >=5B clean stolen prologues, 0 collisions) ---
inline constexpr uint32_t kSectorHopAllowUnassigned = 0x00713a40u; // D1a
inline constexpr uint32_t kSectorHopStrictSector    = 0x007130d0u; // D1b
inline constexpr uint32_t kShipDailyPForPreHook     = 0x00192760u; // D2a (1 caller @ 0x001728f3)
inline constexpr uint32_t kShipRecalcStats          = 0x00a72330u; // D2b / S5C (1-arg: CShip*)
inline constexpr uint32_t kShipDailyPostLoopFlush   = 0x0018c400u; // D2c (flush @ ret 0x00172a03)
inline constexpr uint32_t kModNodeGetModifierValue  = 0x00227ea0u; // D3a
inline constexpr uint32_t kModApplyMultModifier     = 0x00206520u; // D3b
inline constexpr uint32_t kCountrySystemAccessCache = 0x0056a270u; // D4
inline constexpr uint32_t kAnyRelationTriggerEval   = 0x0157baf0u; // S4D1
inline constexpr uint32_t kSensorPass2Wrapper       = 0x00191a80u; // S4D3a
inline constexpr uint32_t kRuleCanSeeFleetsInSystem = 0x00417130u; // S4D3b
inline constexpr uint32_t kCountryCanSeeFleet       = 0x00536030u; // S4D3c
inline constexpr uint32_t kModNodeMgrUpdate         = 0x0019c3d0u; // S5C1 (2-arg: mgr, flag)
inline constexpr uint32_t kFleetUpdateShipStats     = 0x00aa80e0u; // S5C3 (2-arg: fleet, skip)
inline constexpr uint32_t kModAddEntryUnscaled      = 0x0020fe20u; // S5D1
inline constexpr uint32_t kModAddEntryScaled        = 0x0020fef0u; // S5D2
inline constexpr uint32_t kModNodeMarkDirtyEntry    = 0x0014c2e0u; // S5D6
inline constexpr uint32_t kModNodeEnsureUpToDate    = 0x001bd140u; // S5D7 (X-Ray #2: 25,273 kernel mutex stalls!)
inline constexpr uint32_t kModNodeMergeParent       = 0x004461a0u; // S5D8 (X-Ray #2/#24: 15,404 kernel mutex stalls!)

// --- Exact Audited Return Addresses for D2 Ship-Loop Bracketing ---
inline constexpr uint32_t kRetAddrShipDailyRecalc   = 0x00a59036u; // after call 0x00a72330 @ 0x00a59031
inline constexpr uint32_t kRetAddrShipLoopEnd       = 0x00172a03u; // after call 0x0018c400 @ 0x001729fe

// --- Audited Internal Game Helpers (called directly, NEVER hooked) ---
inline constexpr uint32_t kReserveUint16Array       = 0x004a8410u; // CPdxArray<uint16_t>::Reserve
inline constexpr uint32_t kCountryGetSysVis         = 0x00535da0u; // CCountry::GetSystemVisibility(country, sys)
inline constexpr uint32_t kCountryGetCloakDetect    = 0x0089dfe0u; // CCloakDetection::GetStrength(mgr, sys_h)
inline constexpr uint32_t kFleetIsCloakedOwnerCheck = 0x00abc710u; // CFleet::IsCloakedAgainst(fleet, country)
inline constexpr uint32_t kFleetIsCloakedTo         = 0x00abc6c0u; // CFleet::IsCloakedTo(fleet, country, detect)
inline constexpr uint32_t kCountryGetRelationType   = 0x00526ea0u; // CCountry::GetRelationType(other, country)
inline constexpr uint32_t kGalObjGetOwner           = 0x0059f7b0u; // CGalacticObject::GetOwner(sys)
inline constexpr uint32_t kCountryIsHostileTo       = 0x0056abd0u; // CCountry::IsHostileTo(owner, country)
inline constexpr uint32_t kCountryGetIntelEntry     = 0x00536250u; // CCountry::GetIntelEntry(country, sys)
inline constexpr uint32_t kGalObjCheckSensorHelper  = 0x005a45c0u; // CGalacticObject::HasFriendlyPresence(sys, country, 0, 0)
inline constexpr uint32_t kCountryHasAccessTo       = 0x0053a8f0u; // CCountry::HasAccessTo(country, type, owner) [3-arg!]
inline constexpr uint32_t kCountryGetRelationEntry  = 0x004fcd80u; // CCountry::GetRelationFlags(owner, &tmp, country)
inline constexpr uint32_t kFleetGetSystem           = 0x00ab7540u; // CFleet::GetSystem(fleet)
inline constexpr uint32_t kCountryCanSeeFleetSys    = 0x00536170u; // CCountry::CanSeeSystemOfFleet(country, fleet, med)
inline constexpr uint32_t kFleetGetSystemHandle     = 0x00b74cb0u; // CFleet::GetSystemHandle(&out_h, fleet)
inline constexpr uint32_t kModIdsPushBack           = 0x0014c430u; // CPdxArray<int32_t>::PushBack(arr, &id)
inline constexpr uint32_t kModValsInsertAt          = 0x0014cf40u; // CPdxArray<SModVal16>::InsertAt(arr, idx, &id, &val)
inline constexpr uint32_t kModAddModifier           = 0x002108d0u; // CModifier::AddModifier(dst, src, scale, cat, excl, extra)
inline constexpr uint32_t kModNodeChildrenInsertAt  = 0x0014bf60u; // CPdxArray<int32_t>::InsertAt(children_vec, idx, &id)
inline constexpr uint32_t kCrtMtxLock               = 0x01c54fccu; // _Mtx_lock(mtx)
inline constexpr uint32_t kCrtMtxUnlock             = 0x01c54ff0u; // _Mtx_unlock(mtx)
inline constexpr uint32_t kCrtThrowCError           = 0x01c550fcu; // std::_Throw_C_error(code)

// CEventScope helpers for S4D1 (CAnyRelationTrigger::Evaluate)
inline constexpr uint32_t kScopeGetCountry          = 0x0022d9b0u; // CEventScope::GetCountry(scope)
inline constexpr uint32_t kScopeCopyTargets         = 0x00231a70u; // CEventScope::CopySavedTargets(dst, src)
inline constexpr uint32_t kScopeValidateCountry     = 0x0022efa0u; // CEventScope::ValidateCountry(scope)
inline constexpr uint32_t kScopeVecDestroy          = 0x0014a890u; // CPdxArray::~CPdxArray(scope + 0x70)
inline constexpr uint32_t kScopeExtraStrVecDestroy  = 0x0014a530u; // Destroy(extra + 0x38)
inline constexpr uint32_t kScopeMapClear            = 0x0014a410u; // ClearMap(extra + 0x18 / extra + 0x00)
inline constexpr uint32_t kOperatorDelete           = 0x01c57e68u; // operator delete(ptr)

// --- Audited v3.14 Globals ---
inline constexpr uint32_t kGameStatePtr             = 0x02c11998u;
inline constexpr uint32_t kGalObjPoolPtr            = 0x02c11860u;
inline constexpr uint32_t kNullGalObjPtr            = 0x02af1f30u;
inline constexpr uint32_t kFleetPoolPtr             = 0x02c11868u;
inline constexpr uint32_t kNullFleetPtr             = 0x02af24e8u;
inline constexpr uint32_t kShipPoolPtr              = 0x02c11870u;
inline constexpr uint32_t kNullShipPtr              = 0x02af24c8u;
inline constexpr uint32_t kCountryPoolPtr           = 0x02c11880u;
inline constexpr uint32_t kNullCountryPtr           = 0x02af1f48u;
inline constexpr uint32_t kStarbasePoolPtr          = 0x02c11850u;
inline constexpr uint32_t kNullStarbasePtr          = 0x02af3308u;
inline constexpr uint32_t kGameRuleManagerPtr       = 0x02c15708u;
inline constexpr uint32_t kModDefsTablePtr          = 0x022900f0u;
inline constexpr uint32_t kModDefsCount             = 0x022900fcu;
inline constexpr uint32_t kGlobalHopValuesPtr       = 0x0229c210u;
inline constexpr uint32_t kGlobalHopRowOffPtr       = 0x0229c228u;
inline constexpr uint32_t kGlobalHopRowOffSize      = 0x0229c234u;
inline constexpr uint32_t kGlobalAiObserveFlag      = 0x02290433u; // byte read at 0x0056a599
inline constexpr uint32_t kGlobalFowFlag            = 0x02af3c50u; // int32 read at 0x0056a5cf (== 1)
inline constexpr uint32_t kScriptProfilerFlag       = 0x02c17fdbu;
inline constexpr uint32_t kScopeVtable              = 0x01e9c658u;
inline constexpr uint32_t kScopeVecVtable           = 0x01e87bc0u;
inline constexpr uint32_t kScopeMapVtable           = 0x01e87b28u;

// --- Verified v3.14 Struct Field Offsets ---
inline constexpr size_t   kGameStateActGalDataOff   = 0x538u;
inline constexpr size_t   kGameStateActGalCountOff  = 0x544u;
inline constexpr size_t   kGameStateGalaxyPtrOff    = 0x838u;
inline constexpr size_t   kGalaxyMaxSysIdOff        = 0x13cu;

inline constexpr size_t   kGalObjHandleOff          = 0x08u;
inline constexpr size_t   kGalObjSectorOff          = 0x32cu;
inline constexpr size_t   kGalObjHyperlanesDataOff  = 0x338u;
inline constexpr size_t   kGalObjHyperlanesCountOff = 0x344u;
inline constexpr size_t   kGalObjFleetsDataOff      = 0x948u;
inline constexpr size_t   kGalObjFleetsCountOff     = 0x954u;
inline constexpr size_t   kGalObjStarbaseHandleOff  = 0x9d8u;
inline constexpr size_t   kGalObjOwnerHandleOff     = 0xc70u;
inline constexpr size_t   kHyperlaneStride          = 0x20u;
inline constexpr size_t   kHyperlaneTargetOff       = 0x08u;

inline constexpr size_t   kSectorHandleOff          = 0x08u;

inline constexpr size_t   kShipHandleOff            = 0x20u;
inline constexpr size_t   kShipFlagsOff             = 0x48u;
inline constexpr size_t   kShipFleetHandleOff       = 0xa8u;
inline constexpr size_t   kShipCurHullOff           = 0x150u;
inline constexpr size_t   kShipModNode1Off          = 0x188u;
inline constexpr size_t   kShipModNode2Off          = 0x2d0u;
inline constexpr size_t   kShipMaxHullOff           = 0x760u;
inline constexpr size_t   kShipDirtyByteOff         = 0x9ccu;

inline constexpr size_t   kFleetHandleOff           = 0x20u;
inline constexpr size_t   kFleetPowerOff            = 0x210u;
inline constexpr size_t   kFleetShipsDataOff        = 0x228u;
inline constexpr size_t   kFleetShipCountOff        = 0x234u;
inline constexpr size_t   kFleetOwnerHandleOff      = 0x318u;
inline constexpr size_t   kFleetStateByteOff        = 0xff8u;
inline constexpr size_t   kFleetFlagsOff            = 0x1018u;
inline constexpr size_t   kFleetCloakDataPtrOff     = 0x1038u;
inline constexpr size_t   kFleetIsCloakedByteOff    = 0x1041u;
inline constexpr size_t   kFleetDeadCountOff        = 0x10b0u;
inline constexpr size_t   kFleetDisabledOrMiaOff    = 0x10b4u;
inline constexpr size_t   kFleetMiaCountOff         = 0x10b8u;
inline constexpr size_t   kFleetDisabledTotalOff    = 0x10bcu;

inline constexpr size_t   kCountryHandleOff         = 0x10u;
inline constexpr size_t   kCountrySensorCountOff    = 0x5cu;
inline constexpr size_t   kCountryRestrictDataOff   = 0x98u;
inline constexpr size_t   kCountryRestrictCountOff  = 0xa4u;
inline constexpr size_t   kCountrySysAccessArrOff   = 0x1b0u;
inline constexpr size_t   kCountryCloakDetectOff    = 0xcc8u;
inline constexpr size_t   kCountryBlockedDataOff    = 0x2290u;
inline constexpr size_t   kCountryBlockedCountOff   = 0x229cu;
inline constexpr size_t   kCountryTechFlagPtrOff    = 0x24b0u;
inline constexpr size_t   kCountryRelationsDataOff  = 0x25f0u;
inline constexpr size_t   kCountryRelationsCountOff = 0x25fcu;
inline constexpr size_t   kCountryPlayerCountOff    = 0x2a94u;

inline constexpr size_t   kStarbaseHandleOff        = 0x10u;
inline constexpr size_t   kStarbaseSubPtrOff        = 0x1b8u;

inline constexpr size_t   kModIdsPtrOff             = 0x10u;
inline constexpr size_t   kModCountOff              = 0x1cu;
inline constexpr size_t   kModValsPtrOff            = 0x38u;
inline constexpr size_t   kModCatMaskOff            = 0xb8u;

inline constexpr size_t   kModNodeIdOff             = 0x08u;
inline constexpr size_t   kModNodeModSubOff         = 0x10u;
inline constexpr size_t   kModNodeIdsPtrOff         = 0x20u;
inline constexpr size_t   kModNodeCountOff          = 0x2cu;
inline constexpr size_t   kModNodeValsPtrOff        = 0x48u;
inline constexpr size_t   kModNodeMutexOff          = 0xd0u;
inline constexpr size_t   kModNodeChildrenVecOff    = 0x120u;
inline constexpr size_t   kModNodeChildrenDataOff   = 0x128u;
inline constexpr size_t   kModNodeChildrenCountOff  = 0x134u;
inline constexpr size_t   kModNodeDirtyByteOff      = 0x138u;

inline constexpr size_t   kModDefStride             = 0x80u;
inline constexpr size_t   kModDefCategoryOff        = 0x6cu;
inline constexpr size_t   kModDefFlagsOff           = 0x78u;
inline constexpr uint32_t kModDefUsedFlagBit        = 0x20000000u; // bit 29

inline constexpr int64_t  kFixedPointOne            = 100000LL; // 0x186a0
inline constexpr uint16_t kUnreachableHops          = 0xFFFFu;
inline constexpr uint64_t kScopeTypeCountryV314     = 0x4000ULL;

} // namespace daily_rva

// ============================================================================
// Verification Table & Pure Standalone Building Blocks (for test_v314_daily_micro)
// ============================================================================

struct DailyHookVerifyEntry {
    const char*    name;
    uint32_t       rva;
    const uint8_t* expected_bytes;
    size_t         len;
    bool           is_code_patch;
};

size_t get_v314_daily_verify_table(const DailyHookVerifyEntry** out_entries) noexcept;

// Pure 8-wide AVX2 / scalar int32 ID lookup in contiguous int32_t[0..count-1].
// Returns first matching index, or -1 if absent.
int32_t mod_find_id_avx2(const int32_t* ids, int32_t count, int32_t target_id, bool use_avx2) noexcept;
int32_t mod_find_id_scalar(const int32_t* ids, int32_t count, int32_t target_id) noexcept;

// Exact v3.14 bit-5 [0, 100000] modifier value clamp using 0x80-stride CModDef table.
int64_t mod_clamp_val_v314(int64_t raw_val, int32_t mod_id, const uint8_t* mod_defs_base) noexcept;

// Exact v3.14 fixed-point scale `(val * scale) / 100000` matching 0x0020ff71 magic multiply.
int64_t mod_scale_fixed_v314(int64_t val, int64_t scale) noexcept;

// Exact v3.14 triangular global hop distance lookup matching 0x00845e70.
uint16_t lookup_global_hop_v314(
    int32_t         idx_a,
    int32_t         idx_b,
    const uint16_t* hop_values,
    const uint32_t* row_offsets,
    int32_t         row_off_size) noexcept;

// Pure unweighted sector BFS reference/optimized solver over synthetic or live adjacency.
struct SyntheticSectorGraphNode {
    uint32_t        owner_id;
    uint32_t        sector_id; // 0xFFFFFFFFu = unassigned
    const int32_t*  neighbors;
    int32_t         neighbor_count;
};

uint16_t solve_sector_bfs_v314(
    int32_t                         src_idx,
    int32_t                         dst_idx,
    uint16_t*                       out_err,
    uint32_t                        country_id,
    uint32_t                        want_sector_id,
    uint16_t                        max_jumps,
    bool                            allow_unassigned,
    const SyntheticSectorGraphNode* nodes,
    int32_t                         num_nodes,
    uint16_t                        global_hop_lower_bound = 0) noexcept;

struct DailyV314StatsSnapshot {
    bool     enabled                      = false;
    bool     installed                    = false;
    bool     s3b_enabled                  = false;
    bool     s4_enabled                   = false;
    bool     s5_enabled                   = false;
    uint32_t hooks_ok                     = 0;
    uint32_t hooks_failed                 = 0;
    uint32_t worker_threads               = 0;
    bool     has_avx2                     = false;

    uint64_t d1_calls                     = 0;
    uint64_t d1_hop_rejects               = 0;
    uint64_t d1_bfs_hits                  = 0;
    uint64_t d1_bfs_misses                = 0;

    uint64_t d2_batches                   = 0;
    uint64_t d2_ships_parallel            = 0;
    uint64_t d2_ships_serial              = 0;

    uint64_t d3_get_val_calls             = 0;
    uint64_t d3_apply_mult_calls          = 0;

    uint64_t d4_calls                     = 0;
    uint64_t d4_systems                   = 0;
    uint64_t d4_owner_cache_hits          = 0;
    uint64_t d4_owner_cache_misses        = 0;

    uint64_t s4d1_calls                   = 0;
    uint64_t s4d1_parallel_batches        = 0;
    uint64_t s4d1_relations_scanned       = 0;

    uint64_t s4d3_sys_rule_hits           = 0;
    uint64_t s4d3_sys_rule_misses         = 0;
    uint64_t s4d3_non_cloaked_fast        = 0;

    uint64_t s5c_fleet_update_calls       = 0;
    uint64_t s5c_ship_recalcs_skipped     = 0;

    uint64_t s5d_add_entry_calls          = 0;
    uint64_t s5d_bit29_rfo_avoided        = 0;
    uint64_t s5d_mark_dirty_leaf_skips    = 0;
    uint64_t s5d_ensure_clean_lock_skips  = 0;
    uint64_t s5d_merge_parent_fast_calls  = 0;

    uint64_t verify_checks                = 0;
    uint64_t verify_mismatches            = 0;
};

DailyV314StatsSnapshot get_v314_daily_stats() noexcept;

// Phase 2D-2 unit-test entry points for typed win64_v314_b9c5 PdxRefDatabaseView resolvers & run_live_sector_bfs
void* v314_daily_test_resolve_galobj(const uint8_t* pool, void* null_obj, uint32_t handle) noexcept;
void* v314_daily_test_resolve_ship(const uint8_t* pool, void* null_obj, uint32_t handle) noexcept;
void* v314_daily_test_resolve_fleet(const uint8_t* pool, void* null_obj, uint32_t handle) noexcept;
void* v314_daily_test_resolve_country(const uint8_t* pool, void* null_obj, uint32_t handle) noexcept;
void* v314_daily_test_resolve_cosmic_storm(const uint8_t* pool, void* null_obj, uint32_t handle) noexcept;
uint16_t v314_daily_test_invoke_live_sector_bfs(
    uintptr_t       mock_exe_base,
    void*           src,
    void*           dst,
    uint16_t*       out_err,
    const uint32_t* p_country_id,
    void* const*    pp_sector,
    const uint16_t* p_max_jumps,
    bool            allow_unassigned) noexcept;

// ============================================================================
// Exact Required Module Entry Points (namespace mts::v314)
// ============================================================================
OptModuleResult init_opt_daily(const MtContext& ctx);
void            shutdown_opt_daily(bool process_terminating);
void            append_opt_daily_json(char* buf, size_t buf_cap, size_t* pos);

} // namespace mts::v314
