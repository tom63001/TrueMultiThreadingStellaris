#ifndef NOMINMAX
#define NOMINMAX
#endif

#include "opt_v314_distmatrix.h"
#include "../distmatrix_consistency.h"
#include "../distmatrix_verification.h"
#include <mts_sdk/win64_v314_b9c5/distmatrix.h>

#include <algorithm>
#include <atomic>
#include <climits>
#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cwchar>
#include <limits>
#include <new>
#include <thread>
#include <vector>

namespace mts::v314 {

namespace {

// ============================================================================
// Audited Hook Specification (verified against stellaris.exe v3.14.1592653 / b9c5)
// ============================================================================
// 0x00845ee0:
//   48 89 4C 24 08   mov  qword ptr [rsp + 8], rcx
//   55               push rbp
//   57               push rdi
//   41 54            push r12
//   41 56            push r14
//   41 57            push r15
// Clean 5B/12B instruction boundaries, .pdata=True (0x00845ee0..0x0084620f),
// zero short branches, zero RIP-relative instructions.
constexpr DistMatrixHookSpec kDistMatrixHookSpecs[] = {
    {
        "RecalcGalacticDistanceMatrix",
        0x00845ee0u,
        {0x48, 0x89, 0x4c, 0x24, 0x08, 0x55, 0x57, 0x41, 0x54, 0x41, 0x56, 0x41},
        12
    },
};
static_assert(kDistMatrixHookSpecs[0].rva == distmatrix_rva::kRecalcGalacticDistanceMatrix,
              "Hook spec RVA must match distmatrix_rva::kRecalcGalacticDistanceMatrix");

// Below 64 systems vanilla finishes in <1 ms; delegate cleanly to orig_fn.
constexpr int32_t kMinFastPathSystems = 64;
// Vanilla 0x00846a30 uses int16_t node IDs (0..32767); also keeps M*(M-1)/2 < INT32_MAX.
constexpr int32_t kMaxSafeSystems     = 32767;
// Upper bound on cumulative edge weight sum to guarantee zero int64 overflow during relaxation.
constexpr int64_t kMaxSafeTotalWeight = (std::numeric_limits<int64_t>::max)() / 4;

// Function pointer typedefs matching Stellaris x86-64 MSVC ABI
using RecalcDistMatrixFn       = void (__fastcall*)(void* self, const PdxArrayRaw<uint32_t>* system_ids);
using InitTriangularOffsetsFn  = uint32_t (__fastcall*)(int32_t num_nodes, PdxArrayRaw<uint32_t>* row_offsets);
using ResizeFillInt64Fn        = void (__fastcall*)(PdxArrayRaw<int64_t>* arr, int32_t new_size, const int64_t* fill_val);
using ResizeFillUint16Fn       = void (__fastcall*)(PdxArrayRaw<uint16_t>* arr, int32_t new_size, const uint16_t* fill_val);
using ReserveInt64Fn           = void (__fastcall*)(PdxArrayRaw<int64_t>* arr, int32_t min_cap);
using ComputeNearestBypassFn   = void (__fastcall*)(const PdxArrayRaw<void*>* systems,
                                                    const PdxTriangularMatrixRaw<int64_t>* dist_matrix,
                                                    int64_t* out_nearest_bypass);

// Module runtime state
struct DistMatrixState {
    bool               enabled        = false;
    bool               installed      = false;
    uint32_t           hooks_ok       = 0;
    uint32_t           hooks_failed   = 0;
    uintptr_t          exe_base       = 0;
    uint32_t           worker_threads = 1;
    MtLogFn            log_fn         = nullptr;
    RecalcDistMatrixFn orig_recalc_fn = nullptr;

    // Telemetry (updated atomically for concurrent JSON flush)
    std::atomic<uint64_t> calls{0};
    std::atomic<uint64_t> fast_calls{0};
    std::atomic<uint64_t> fallback_calls{0};
    std::atomic<uint64_t> total_us{0};
    std::atomic<uint64_t> last_us{0};
    std::atomic<uint32_t> last_num_systems{0};
    std::atomic<uint32_t> last_active_systems{0};
    std::atomic<uint32_t> last_num_edges{0};
    std::atomic<uint32_t> last_num_components{0};
    SRWLOCK               reason_lock = SRWLOCK_INIT;
    char                  last_fallback_reason[64] = {};

    // Shadow-verification state (MTS_DISTMATRIX_VERIFY: 0=off, 1=first, UINT64_MAX=all, N=first N)
    uint64_t              verify_limit = 0;
    bool                  strict = true;
    mts::DistMatrixVerification verification;
    std::atomic<uint64_t> verify_total_pairs_checked{0};
    std::atomic<uint64_t> verify_total_bypass_checked{0};
    std::atomic<uint64_t> verify_dist_mismatches{0};
    std::atomic<uint64_t> verify_hop_mismatches{0};
    std::atomic<uint64_t> verify_bypass_mismatches{0};
    std::atomic<uint64_t> verify_size_mismatches{0};
    std::atomic<uint64_t> verify_row_offset_mismatches{0};
    std::atomic<uint64_t> verify_vanilla_total_us{0};
};

static DistMatrixState g_dm{};

inline void dm_logf(const char* fmt, ...) {
    if (!g_dm.log_fn) return;
    char buf[512];
    va_list ap;
    va_start(ap, fmt);
    std::vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    g_dm.log_fn("%s", buf);
}

inline void set_fallback_reason(const char* reason) {
    AcquireSRWLockExclusive(&g_dm.reason_lock);
    std::snprintf(g_dm.last_fallback_reason, sizeof(g_dm.last_fallback_reason), "%s", reason ? reason : "");
    ReleaseSRWLockExclusive(&g_dm.reason_lock);
}

inline uint64_t qpc_now() {
    LARGE_INTEGER li{};
    QueryPerformanceCounter(&li);
    return static_cast<uint64_t>(li.QuadPart);
}

inline uint64_t qpc_freq() {
    static const uint64_t freq = []() -> uint64_t {
        LARGE_INTEGER li{};
        QueryPerformanceFrequency(&li);
        return li.QuadPart > 0 ? static_cast<uint64_t>(li.QuadPart) : 10000000ULL;
    }();
    return freq;
}

// ============================================================================
// Exact Stellaris v3.14 CEntityPool (0x02c11860) Lookup Helper
// ============================================================================
// Matches 0x00846020..0x00846061 and 0x00846ea8..0x00846ef5 verbatim:
//   idx = handle & 0xFFFFFF
//   if (pool && idx < pool->capacity) {
//       obj = *(void**)(pool->slots + idx * 16 + 8);
//       if (obj && *(uint32_t*)(obj + 8) == handle) return obj;
//   }
//   return null_obj;
inline void* resolve_galactic_object(const uint8_t* pool, void* null_obj, uint32_t handle) {
    if (pool) {
        const uint32_t idx = handle & 0x00FFFFFFu;
        const uint32_t cap = *reinterpret_cast<const uint32_t*>(pool + distmatrix_rva::kPoolCapacityOffset);
        if (idx < cap) {
            const uint8_t* slots = *reinterpret_cast<const uint8_t* const*>(pool + distmatrix_rva::kPoolSlotsOffset);
            if (slots) {
                void* obj = *reinterpret_cast<void* const*>(slots + static_cast<size_t>(idx) * 16u + 8u);
                if (obj) {
                    const uint32_t obj_handle = *reinterpret_cast<const uint32_t*>(
                        static_cast<const uint8_t*>(obj) + distmatrix_rva::kGalObjHandleOffset);
                    if (obj_handle == handle) {
                        return obj;
                    }
                }
            }
        }
    }
    return null_obj;
}

inline bool galactic_object_is_valid(void* obj) {
    if (!obj) return false;
    const void* sub = static_cast<const uint8_t*>(obj)
        + mts::sdk::win64_v314_b9c5::distmatrix::kValidityReceiver.bytes();
    auto* vtbl = *reinterpret_cast<void* const* const*>(sub);
    if (!vtbl || !vtbl[mts::sdk::win64_v314_b9c5::distmatrix::kValiditySlot.slot()]) return false;
    return reinterpret_cast<mts::sdk::win64_v314_b9c5::distmatrix::GalacticObjectIsValidFn>(
        vtbl[mts::sdk::win64_v314_b9c5::distmatrix::kValiditySlot.slot()])(sub);
}

// ============================================================================
// 4-ary Min-Heap for Cache-Resident Dijkstra (Lexicographic on (dist, hops))
// ============================================================================
struct alignas(16) HeapNode {
    int64_t  dist;
    uint32_t node;
    uint16_t hops;
    uint16_t pad;
};
static_assert(sizeof(HeapNode) == 16, "HeapNode must be 16 bytes");

inline bool heap_less(const HeapNode& a, const HeapNode& b) noexcept {
    return (a.dist < b.dist) || (a.dist == b.dist && a.hops < b.hops);
}

class FourAryMinHeap {
public:
    void reserve(size_t cap) { data_.reserve(cap); }
    void clear() noexcept { data_.clear(); }
    bool empty() const noexcept { return data_.empty(); }

    inline void push(int64_t dist, uint32_t node, uint16_t hops) {
        size_t idx = data_.size();
        data_.push_back(HeapNode{dist, node, hops, 0});
        HeapNode* const arr = data_.data();
        const HeapNode item = arr[idx];
        while (idx > 0) {
            const size_t parent = (idx - 1u) >> 2;
            if (!heap_less(item, arr[parent])) break;
            arr[idx] = arr[parent];
            idx = parent;
        }
        arr[idx] = item;
    }

    inline HeapNode pop() noexcept {
        HeapNode* const arr = data_.data();
        const HeapNode top = arr[0];
        const size_t n = data_.size() - 1u;
        if (n == 0) {
            data_.pop_back();
            return top;
        }
        const HeapNode last = arr[n];
        data_.pop_back();

        size_t idx = 0;
        for (;;) {
            const size_t c0 = (idx << 2) + 1u;
            if (c0 >= n) break;

            size_t best = c0;
            const size_t end = (c0 + 4u < n) ? (c0 + 4u) : n;
            for (size_t c = c0 + 1u; c < end; ++c) {
                if (heap_less(arr[c], arr[best])) {
                    best = c;
                }
            }
            if (!heap_less(arr[best], last)) break;
            arr[idx] = arr[best];
            idx = best;
        }
        arr[idx] = last;
        return top;
    }

private:
    std::vector<HeapNode> data_;
};

// ============================================================================
// CSR Extraction & Validation from Live Stellaris v3.14 Entity Pool
// ============================================================================
bool extract_and_validate_csr(
    const uint8_t*            pool,
    void*                     null_obj,
    int32_t                   M,
    const std::vector<void*>& systems,
    CsrGraph*                 out_graph,
    uint32_t*                 out_active_systems,
    const char**              out_fail_reason)
{
    CsrGraph g{};
    g.num_nodes = M;
    g.row_ptr.assign(static_cast<size_t>(M) + 1u, 0u);
    g.is_endpoint.assign(static_cast<size_t>(M), 0u);

    uint32_t active_count = 0;
    size_t raw_edge_budget = 0;

    // Pass 1: count active endpoints and upper-bound edge budget
    for (int32_t u = 0; u < M; ++u) {
        void* sys = systems[static_cast<size_t>(u)];
        if (!sys) continue;
        const auto* sys_bytes = static_cast<const uint8_t*>(sys);
        const int32_t raw_deg = *reinterpret_cast<const int32_t*>(
            sys_bytes + distmatrix_rva::kGalObjHyperlanesCountOffset);
        if (raw_deg < 0) {
            *out_fail_reason = "negative_hyperlane_count";
            return false;
        }
        if (raw_deg > 0) {
            const void* edges_ptr = *reinterpret_cast<const void* const*>(
                sys_bytes + distmatrix_rva::kGalObjHyperlanesDataOffset);
            if (!edges_ptr) {
                *out_fail_reason = "null_hyperlane_data";
                return false;
            }
            g.is_endpoint[static_cast<size_t>(u)] = 1u;
            ++active_count;
            raw_edge_budget += static_cast<size_t>(raw_deg);
        }
    }

    g.edges.reserve(raw_edge_budget);

    std::vector<CsrEdge> local_edges;
    local_edges.reserve(32);

    int64_t total_weight_sum = 0;

    // Pass 2: resolve every hyperlane target ONCE via CEntityPool 0x02c11860
    for (int32_t u = 0; u < M; ++u) {
        g.row_ptr[static_cast<size_t>(u)] = static_cast<uint32_t>(g.edges.size());
        if (!g.is_endpoint[static_cast<size_t>(u)]) continue;

        const auto* sys_bytes = static_cast<const uint8_t*>(systems[static_cast<size_t>(u)]);
        const int32_t raw_deg = *reinterpret_cast<const int32_t*>(
            sys_bytes + distmatrix_rva::kGalObjHyperlanesCountOffset);
        const auto* raw_edges = *reinterpret_cast<const uint8_t* const*>(
            sys_bytes + distmatrix_rva::kGalObjHyperlanesDataOffset);

        local_edges.clear();
        for (int32_t k = 0; k < raw_deg; ++k) {
            const uint8_t* e = raw_edges + static_cast<size_t>(k) * distmatrix_rva::kHyperlaneStride;
            const uint32_t target_handle = *reinterpret_cast<const uint32_t*>(
                e + distmatrix_rva::kHyperlaneTargetHandleOffset);
            const int64_t weight = *reinterpret_cast<const int64_t*>(
                e + distmatrix_rva::kHyperlaneWeightOffset);

            void* target_obj = resolve_galactic_object(pool, null_obj, target_handle);
            // Match 0x00846ef5..0x00846f09: movsx rsi, word ptr [rcx + 8]; test si, si; js; cmp esi, M; jge
            const uint32_t target_obj_handle = *reinterpret_cast<const uint32_t*>(
                static_cast<const uint8_t*>(target_obj) + distmatrix_rva::kGalObjHandleOffset);
            const int16_t tid16 = static_cast<int16_t>(target_obj_handle & 0xFFFFu);
            if (tid16 < 0 || static_cast<int32_t>(tid16) >= M) {
                continue;
            }
            const int32_t v = static_cast<int32_t>(tid16);

            if (systems[static_cast<size_t>(v)] != target_obj) {
                *out_fail_reason = "hyperlane_target_not_in_systems";
                return false;
            }

            if (weight < 0) {
                *out_fail_reason = "negative_edge_weight";
                return false;
            }
            if (v == u) {
                continue; // Self-loops are never relaxed once u is settled
            }

            local_edges.push_back(CsrEdge{weight, static_cast<uint32_t>(v), 0u});
        }

        if (!local_edges.empty()) {
            std::sort(local_edges.begin(), local_edges.end(),
                      [](const CsrEdge& a, const CsrEdge& b) {
                          return (a.to < b.to) || (a.to == b.to && a.weight < b.weight);
                      });
            uint32_t prev_to = UINT32_MAX;
            for (const CsrEdge& e : local_edges) {
                if (e.to == prev_to) continue;
                prev_to = e.to;
                if (e.weight > kMaxSafeTotalWeight - total_weight_sum) {
                    *out_fail_reason = "edge_weight_overflow";
                    return false;
                }
                total_weight_sum += e.weight;
                g.edges.push_back(e);
            }
        }
    }
    g.row_ptr[static_cast<size_t>(M)] = static_cast<uint32_t>(g.edges.size());

    // Pass 3: O(E log deg) symmetry check — verifies every directed edge (u -> v, w) has
    // an identical reverse edge (v -> u, w).
    bool symmetric = true;
    for (int32_t u = 0; u < M && symmetric; ++u) {
        const uint32_t begin_u = g.row_ptr[static_cast<size_t>(u)];
        const uint32_t end_u   = g.row_ptr[static_cast<size_t>(u) + 1u];
        for (uint32_t ei = begin_u; ei < end_u; ++ei) {
            const uint32_t v = g.edges[ei].to;
            const int64_t  w = g.edges[ei].weight;
            const uint32_t begin_v = g.row_ptr[v];
            const uint32_t end_v   = g.row_ptr[v + 1u];
            bool found = false;
            for (uint32_t ej = begin_v; ej < end_v; ++ej) {
                if (g.edges[ej].to == static_cast<uint32_t>(u)) {
                    found = (g.edges[ej].weight == w);
                    break;
                }
                if (g.edges[ej].to > static_cast<uint32_t>(u)) break;
            }
            if (!found) {
                symmetric = false;
                break;
            }
        }
    }

    if (!symmetric) {
        *out_fail_reason = "asymmetric_hyperlanes";
        return false;
    }

    g.is_symmetric = true;
    *out_graph = std::move(g);
    if (out_active_systems) *out_active_systems = active_count;
    return true;
}

// ============================================================================
// Detour for 0x00845ee0 (RecalcGalacticDistanceMatrix)
// ============================================================================
void __fastcall detour_recalc_galactic_distance_matrix(
    void*                        self_rcx,
    const PdxArrayRaw<uint32_t>* system_ids_rdx)
{
    const uint64_t t0 = qpc_now();
    g_dm.calls.fetch_add(1, std::memory_order_relaxed);

    auto invoke_fallback = [&](const char* reason) {
        g_dm.fallback_calls.fetch_add(1, std::memory_order_relaxed);
        set_fallback_reason(reason);
        dm_logf("DISTMATRIX_V314 fallback -> orig_fn (reason=%s)", reason);
        if (g_dm.orig_recalc_fn) {
            g_dm.orig_recalc_fn(self_rcx, system_ids_rdx);
        }
        const uint64_t dt_us = ((qpc_now() - t0) * 1000000ULL) / qpc_freq();
        g_dm.last_us.store(dt_us, std::memory_order_relaxed);
        g_dm.total_us.fetch_add(dt_us, std::memory_order_relaxed);
    };

    const uintptr_t base = g_dm.exe_base;
    if (!base || !system_ids_rdx || !system_ids_rdx->data || system_ids_rdx->size <= 0) {
        invoke_fallback("invalid_input_args");
        return;
    }

    const uint8_t* pool = *reinterpret_cast<const uint8_t* const*>(base + distmatrix_rva::kGalacticObjectPoolPtr);
    void* null_obj      = *reinterpret_cast<void* const*>(base + distmatrix_rva::kNullGalacticObjectPtr);
    const uint8_t* gs   = *reinterpret_cast<const uint8_t* const*>(base + distmatrix_rva::kGameStatePtr);
    if (!pool || !null_obj || !gs) {
        invoke_fallback("null_global_singleton");
        return;
    }

    const uint8_t* gal_mgr = *reinterpret_cast<const uint8_t* const*>(gs + distmatrix_rva::kGameStateGalMgrOffset);
    if (!gal_mgr) {
        invoke_fallback("null_galactic_manager");
        return;
    }

    const int32_t max_id = *reinterpret_cast<const int32_t*>(pool + distmatrix_rva::kPoolMaxIdOffset);
    const int32_t M      = max_id + 1;
    if (M < kMinFastPathSystems) {
        invoke_fallback("below_threshold_systems");
        return;
    }
    if (M > kMaxSafeSystems) {
        invoke_fallback("exceeds_max_safe_systems");
        return;
    }

    const int32_t bypass_arr_sz =
        *reinterpret_cast<const int32_t*>(gal_mgr + distmatrix_rva::kGalMgrMaxIdOffset) + 1;
    if (bypass_arr_sz < M || bypass_arr_sz > kMaxSafeSystems) {
        invoke_fallback("bypass_array_size_mismatch");
        return;
    }

    // Step 1: Resolve valid CGalacticObject* pointers identically to 0x00846012..0x00846085
    std::vector<void*> systems(static_cast<size_t>(M), nullptr);
    const int32_t num_handles = system_ids_rdx->size;
    const uint32_t* handles   = system_ids_rdx->data;
    int32_t valid_slot_count  = 0;
    for (int32_t i = 0; i < num_handles; ++i) {
        void* obj = resolve_galactic_object(pool, null_obj, handles[i]);
        if (galactic_object_is_valid(obj)) {
            const uint32_t id = (*reinterpret_cast<const uint32_t*>(
                static_cast<const uint8_t*>(obj) + distmatrix_rva::kGalObjHandleOffset)) & 0x00FFFFFFu;
            if (id < static_cast<uint32_t>(M)) {
                if (!systems[id]) {
                    ++valid_slot_count;
                }
                systems[id] = obj;
            }
        }
    }

    // Step 2: Build & validate flat CSR BEFORE mutating any Stellaris global arrays
    CsrGraph graph{};
    uint32_t active_systems = 0;
    const char* fail_reason = "unknown";
    if (!extract_and_validate_csr_from_pool(pool, null_obj, M, systems, &graph, &active_systems, &fail_reason)) {
        invoke_fallback(fail_reason);
        return;
    }

    const auto position = [&](uint32_t u, ::mts::distmatrix::Position& p) {
        const auto* star = static_cast<const uint8_t*>(systems[u]);
        if (!star) return false;
        const void* sub = star + mts::sdk::win64_v314_b9c5::distmatrix::kCoordinateReceiver.bytes();
        auto* vtbl = *reinterpret_cast<void* const* const*>(sub);
        if (!vtbl || !vtbl[mts::sdk::win64_v314_b9c5::distmatrix::kCoordinateSlot.slot()]) return false;
        const auto* coord = reinterpret_cast<mts::sdk::win64_v314_b9c5::distmatrix::GetCoordinateFn>(
            vtbl[mts::sdk::win64_v314_b9c5::distmatrix::kCoordinateSlot.slot()])(sub);
        if (!coord) return false;
        std::memcpy(&p.x, coord + mts::sdk::win64_v314_b9c5::distmatrix::kCoordinateX.bytes(), sizeof(p.x));
        std::memcpy(&p.y, coord + mts::sdk::win64_v314_b9c5::distmatrix::kCoordinateY.bytes(), sizeof(p.y));
        return true;
    };
    if (const char* reason = ::mts::distmatrix::consistency_failure(graph, position)) {
        if (g_dm.strict || std::strcmp(reason, ::mts::distmatrix::kUnproven) != 0) {
            invoke_fallback(reason);
            return;
        }
        dm_logf("DISTMATRIX_V314 relaxed mode: %s, distances and hops may differ from vanilla", reason);
    }

    const auto check = g_dm.verification.reserve(g_dm.orig_recalc_fn ? g_dm.verify_limit : 0);
    if (check.fallback) {
        invoke_fallback(check.fallback);
        return;
    }

    // Step 3: Resize & sentinel-fill global dist_matrix (0x0229c1d8) and hop_matrix (0x0229c208)
    // using Stellaris's own allocator helpers so ownership & destruction are 100% native.
    auto* dist_mat = reinterpret_cast<PdxTriangularMatrixRaw<int64_t>*>(base + distmatrix_rva::kGlobalDistMatrix);
    auto* hop_mat  = reinterpret_cast<PdxTriangularMatrixRaw<uint16_t>*>(base + distmatrix_rva::kGlobalHopMatrix);

    const auto fn_init_offsets    = reinterpret_cast<InitTriangularOffsetsFn>(base + distmatrix_rva::kInitTriangularRowOffsets);
    const auto fn_resize_int64    = reinterpret_cast<ResizeFillInt64Fn>(base + distmatrix_rva::kResizeFillInt64Array);
    const auto fn_resize_uint16   = reinterpret_cast<ResizeFillUint16Fn>(base + distmatrix_rva::kResizeFillUint16Array);
    const auto fn_reserve_int64   = reinterpret_cast<ReserveInt64Fn>(base + distmatrix_rva::kReserveInt64Array);
    const auto fn_nearest_bypass  = reinterpret_cast<ComputeNearestBypassFn>(base + distmatrix_rva::kComputeNearestBypassDist);

    // Distance matrix init (matches 0x00845f17..0x00845f48 verbatim)
    dist_mat->values.size      = 0;
    dist_mat->row_offsets.size = 0;
    const uint32_t total_dist  = fn_init_offsets(M, &dist_mat->row_offsets);
    const int64_t  dist_sent   = distmatrix_rva::kUnreachableDist;
    fn_resize_int64(&dist_mat->values, static_cast<int32_t>(total_dist), &dist_sent);

    // Hop matrix init (matches 0x00845f49..0x00845f86 verbatim)
    hop_mat->values.size       = 0;
    hop_mat->row_offsets.size  = 0;
    const uint32_t total_hops  = fn_init_offsets(M, &hop_mat->row_offsets);
    const uint16_t hop_sent    = distmatrix_rva::kUnreachableHops;
    fn_resize_uint16(&hop_mat->values, static_cast<int32_t>(total_hops), &hop_sent);

    // Step 4: Parallel Flat-CSR All-Pairs Shortest Path Solve
    CsrSolveMetrics metrics{};
    if (total_dist > 0 && dist_mat->values.data && hop_mat->values.data && dist_mat->row_offsets.data) {
        solve_apsp_csr_parallel(
            graph,
            dist_mat->row_offsets.data,
            dist_mat->values.data,
            hop_mat->values.data,
            g_dm.worker_threads,
            &metrics);
    }

    // Step 5: Compute nearest-bypass distance array (0x0229c1c0) via Stellaris's own 0x008463d0
    // (note: if opt_v314_ai hooks 0x008463d0, calling base + 0x008463d0 automatically notifies
    // opt_v314_ai's topology_epoch invalidation hook!).
    // Also guard against null slots in sparse pools: 0x008463d0 dereferences systems_view.data[i]
    // directly at [+0x364] and indexes out_nearest_bypass[sys->handle & 0xFFFFFF].
    auto* nearest_bypass = reinterpret_cast<PdxArrayRaw<int64_t>*>(base + distmatrix_rva::kGlobalNearestBypassArr);
    if (bypass_arr_sz > nearest_bypass->size) {
        fn_reserve_int64(nearest_bypass, bypass_arr_sz);
    }
    nearest_bypass->size = bypass_arr_sz;

    std::vector<void*> compact_systems;
    PdxArrayRaw<void*> systems_view{};
    systems_view.vtable = reinterpret_cast<void*>(base + distmatrix_rva::kPreallocPtrArrayVtable);
    if (valid_slot_count == M) {
        systems_view.data     = systems.data();
        systems_view.capacity = M;
        systems_view.size     = M;
    } else {
        if (nearest_bypass->data && bypass_arr_sz > 0) {
            std::fill(nearest_bypass->data, nearest_bypass->data + bypass_arr_sz, distmatrix_rva::kUnreachableDist);
        }
        compact_systems.reserve(static_cast<size_t>(valid_slot_count));
        for (void* s : systems) {
            if (s) compact_systems.push_back(s);
        }
        systems_view.data     = compact_systems.data();
        systems_view.capacity = static_cast<int32_t>(compact_systems.size());
        systems_view.size     = static_cast<int32_t>(compact_systems.size());
    }
    fn_nearest_bypass(&systems_view, dist_mat, nearest_bypass->data);

    // Step 6: Record fast-path telemetry
    const uint64_t dt_us = ((qpc_now() - t0) * 1000000ULL) / qpc_freq();
    g_dm.fast_calls.fetch_add(1, std::memory_order_relaxed);
    g_dm.last_us.store(dt_us, std::memory_order_relaxed);
    g_dm.total_us.fetch_add(dt_us, std::memory_order_relaxed);
    g_dm.last_num_systems.store(static_cast<uint32_t>(M), std::memory_order_relaxed);
    g_dm.last_active_systems.store(active_systems, std::memory_order_relaxed);
    g_dm.last_num_edges.store(static_cast<uint32_t>(graph.edges.size()), std::memory_order_relaxed);
    g_dm.last_num_components.store(metrics.num_components, std::memory_order_relaxed);

    dm_logf("DISTMATRIX_V314 fast solve complete: M=%d active=%u directed_edges=%zu components=%u threads=%u time=%.2f ms",
            M,
            active_systems,
            graph.edges.size(),
            metrics.num_components,
            metrics.threads_used,
            static_cast<double>(dt_us) / 1000.0);

    // Step 7 (Optional): Live Byte-Exact Shadow Verification against vanilla orig_fn (0x00845ee0).
    if (check.index) {
        const uint64_t verify_idx = check.index;

        const int32_t f_doff_sz = dist_mat->row_offsets.size;
        const int32_t f_dval_sz = dist_mat->values.size;
        const int32_t f_hoff_sz = hop_mat->row_offsets.size;
        const int32_t f_hval_sz = hop_mat->values.size;
        const int32_t f_byp_sz  = nearest_bypass->size;

        std::vector<uint32_t> snap_dist_off(
            (f_doff_sz > 0 && dist_mat->row_offsets.data) ? dist_mat->row_offsets.data : nullptr,
            (f_doff_sz > 0 && dist_mat->row_offsets.data) ? (dist_mat->row_offsets.data + f_doff_sz) : nullptr);
        std::vector<int64_t> snap_dists(
            (f_dval_sz > 0 && dist_mat->values.data) ? dist_mat->values.data : nullptr,
            (f_dval_sz > 0 && dist_mat->values.data) ? (dist_mat->values.data + f_dval_sz) : nullptr);
        std::vector<uint32_t> snap_hop_off(
            (f_hoff_sz > 0 && hop_mat->row_offsets.data) ? hop_mat->row_offsets.data : nullptr,
            (f_hoff_sz > 0 && hop_mat->row_offsets.data) ? (hop_mat->row_offsets.data + f_hoff_sz) : nullptr);
        std::vector<uint16_t> snap_hops(
            (f_hval_sz > 0 && hop_mat->values.data) ? hop_mat->values.data : nullptr,
            (f_hval_sz > 0 && hop_mat->values.data) ? (hop_mat->values.data + f_hval_sz) : nullptr);
        std::vector<int64_t> snap_bypass(
            (f_byp_sz > 0 && nearest_bypass->data) ? nearest_bypass->data : nullptr,
            (f_byp_sz > 0 && nearest_bypass->data) ? (nearest_bypass->data + f_byp_sz) : nullptr);

        dm_logf("DISTMATRIX_V314 VERIFY #%llu: invoking vanilla orig_fn(0x00845ee0) for byte-exact shadow check "
                "(M=%d, pairs=%d, bypass=%d)...",
                static_cast<unsigned long long>(verify_idx), M, f_dval_sz, f_byp_sz);

        const uint64_t tv0 = qpc_now();
        g_dm.orig_recalc_fn(self_rcx, system_ids_rdx);
        const uint64_t van_us = ((qpc_now() - tv0) * 1000000ULL) / qpc_freq();

        std::vector<DistMatrixMismatchSample> samples;
        const DistMatrixVerifyReport rep = compare_distmatrix_snapshots(
            M,
            snap_dist_off.data(), static_cast<int32_t>(snap_dist_off.size()),
            snap_dists.data(),    static_cast<int32_t>(snap_dists.size()),
            snap_hop_off.data(),  static_cast<int32_t>(snap_hop_off.size()),
            snap_hops.data(),     static_cast<int32_t>(snap_hops.size()),
            snap_bypass.data(),   static_cast<int32_t>(snap_bypass.size()),
            dist_mat->row_offsets.data, dist_mat->row_offsets.size,
            dist_mat->values.data,      dist_mat->values.size,
            hop_mat->row_offsets.data,  hop_mat->row_offsets.size,
            hop_mat->values.data,       hop_mat->values.size,
            nearest_bypass->data,       nearest_bypass->size,
            &samples,
            10);

        g_dm.verify_total_pairs_checked.fetch_add(rep.total_pairs_checked, std::memory_order_relaxed);
        g_dm.verify_total_bypass_checked.fetch_add(rep.total_bypass_checked, std::memory_order_relaxed);
        g_dm.verify_dist_mismatches.fetch_add(rep.dist_mismatches, std::memory_order_relaxed);
        g_dm.verify_hop_mismatches.fetch_add(rep.hop_mismatches, std::memory_order_relaxed);
        g_dm.verify_bypass_mismatches.fetch_add(rep.bypass_mismatches, std::memory_order_relaxed);
        if (rep.size_mismatch) {
            g_dm.verify_size_mismatches.fetch_add(1, std::memory_order_relaxed);
        }
        if (rep.row_offset_mismatch) {
            g_dm.verify_row_offset_mismatches.fetch_add(1, std::memory_order_relaxed);
        }
        g_dm.verify_vanilla_total_us.fetch_add(van_us, std::memory_order_relaxed);

        const bool exact_ok =
            !rep.size_mismatch && !rep.row_offset_mismatch &&
            rep.dist_mismatches == 0 && rep.hop_mismatches == 0 && rep.bypass_mismatches == 0;
        g_dm.verification.finish(exact_ok);
        const double fast_ms = static_cast<double>(dt_us) / 1000.0;
        const double van_ms  = static_cast<double>(van_us) / 1000.0;
        const double speedup = (fast_ms > 0.0) ? (van_ms / fast_ms) : 0.0;

        dm_logf("DISTMATRIX_V314 VERIFY [%s] #%llu: pairs=%llu bypass=%llu dist_mismatches=%llu "
                "hop_mismatches=%llu bypass_mismatches=%llu size_mismatch=%d row_off_mismatch=%d "
                "| fast=%.2f ms vanilla=%.2f ms (%.1fx)",
                exact_ok ? "PASS" : "FAIL",
                static_cast<unsigned long long>(verify_idx),
                static_cast<unsigned long long>(rep.total_pairs_checked),
                static_cast<unsigned long long>(rep.total_bypass_checked),
                static_cast<unsigned long long>(rep.dist_mismatches),
                static_cast<unsigned long long>(rep.hop_mismatches),
                static_cast<unsigned long long>(rep.bypass_mismatches),
                rep.size_mismatch ? 1 : 0,
                rep.row_offset_mismatch ? 1 : 0,
                fast_ms,
                van_ms,
                speedup);

        for (size_t si = 0; si < samples.size(); ++si) {
            const auto& m = samples[si];
            const char* kind_str = (m.kind == DistMatrixMismatchSample::Kind::Dist)
                ? "dist"
                : ((m.kind == DistMatrixMismatchSample::Kind::Hop) ? "hop" : "bypass");
            dm_logf("DISTMATRIX_V314 VERIFY MISMATCH [%s] #%zu: u=%d v=%d fast=%lld vanilla=%lld",
                    kind_str,
                    si + 1u,
                    m.u,
                    m.v,
                    static_cast<long long>(m.fast_val),
                    static_cast<long long>(m.vanilla_val));
        }
    }
}

} // namespace

// ============================================================================
// Public Solver & Helper Implementations
// ============================================================================

bool extract_and_validate_csr_from_pool(
    const uint8_t*            pool,
    void*                     null_obj,
    int32_t                   num_nodes,
    const std::vector<void*>& systems,
    CsrGraph*                 out_graph,
    uint32_t*                 out_active_systems,
    const char**              out_fail_reason)
{
    return extract_and_validate_csr(pool, null_obj, num_nodes, systems,
                                    out_graph, out_active_systems, out_fail_reason);
}

uint32_t build_triangular_row_offsets(int32_t num_nodes, uint32_t* out_row_offsets) {
    if (num_nodes <= 1) return 0u;
    const uint32_t rows = static_cast<uint32_t>(num_nodes - 1);
    uint32_t acc = 0u;
    for (uint32_t r = 0u; r < rows; ++r) {
        if (out_row_offsets) {
            out_row_offsets[r] = acc;
        }
        acc += (rows - r);
    }
    return acc;
}

bool solve_apsp_csr_parallel(
    const CsrGraph&  graph,
    const uint32_t*  row_offsets,
    int64_t*         dist_values,
    uint16_t*        hop_values,
    uint32_t         requested_threads,
    CsrSolveMetrics* out_metrics)
{
    const int32_t M = graph.num_nodes;
    if (M <= 1) {
        if (out_metrics) *out_metrics = CsrSolveMetrics{};
        return true;
    }
    if (!row_offsets || !dist_values || !hop_values) return false;
    if (!graph.is_symmetric) return false;
    if (static_cast<int32_t>(graph.row_ptr.size()) != M + 1) return false;
    if (static_cast<int32_t>(graph.is_endpoint.size()) != M) return false;

    // 1. O(M + E) Connected Components BFS
    std::vector<int32_t> comp_id(static_cast<size_t>(M), -1);
    std::vector<int32_t> comp_size;
    std::vector<int32_t> bfs_q;
    bfs_q.reserve(static_cast<size_t>(M));

    const uint32_t* const row_ptr     = graph.row_ptr.data();
    const CsrEdge*  const edges       = graph.edges.data();
    const uint8_t*  const is_endpoint = graph.is_endpoint.data();

    for (int32_t start = 0; start < M; ++start) {
        if (comp_id[static_cast<size_t>(start)] != -1) continue;
        if (!is_endpoint[static_cast<size_t>(start)]) continue;

        const int32_t cid = static_cast<int32_t>(comp_size.size());
        bfs_q.clear();
        bfs_q.push_back(start);
        comp_id[static_cast<size_t>(start)] = cid;

        size_t head = 0;
        while (head < bfs_q.size()) {
            const int32_t u = bfs_q[head++];
            const uint32_t e0 = row_ptr[static_cast<size_t>(u)];
            const uint32_t e1 = row_ptr[static_cast<size_t>(u) + 1u];
            for (uint32_t ei = e0; ei < e1; ++ei) {
                const int32_t v = static_cast<int32_t>(edges[ei].to);
                if (comp_id[static_cast<size_t>(v)] == -1) {
                    comp_id[static_cast<size_t>(v)] = cid;
                    bfs_q.push_back(v);
                }
            }
        }
        comp_size.push_back(static_cast<int32_t>(bfs_q.size()));
    }

    const uint32_t num_components = static_cast<uint32_t>(comp_size.size());

    // 2. Compute exact count of active endpoints v > u in the same component for each source u.
    std::vector<int32_t> rem_targets_gt_u(static_cast<size_t>(M), 0);
    std::vector<int32_t> comp_seen_after(num_components, 0);
    std::vector<int32_t> active_sources;
    active_sources.reserve(static_cast<size_t>(M));

    for (int32_t u = M - 1; u >= 0; --u) {
        if (!is_endpoint[static_cast<size_t>(u)]) continue;
        const int32_t cid = comp_id[static_cast<size_t>(u)];
        if (cid < 0) continue;
        const int32_t rem = comp_seen_after[static_cast<size_t>(cid)];
        rem_targets_gt_u[static_cast<size_t>(u)] = rem;
        comp_seen_after[static_cast<size_t>(cid)] = rem + 1;
        if (rem > 0) {
            active_sources.push_back(u);
        }
    }

    std::reverse(active_sources.begin(), active_sources.end());
    const int32_t num_sources = static_cast<int32_t>(active_sources.size());

    if (num_sources == 0) {
        if (out_metrics) {
            out_metrics->num_components = num_components;
            out_metrics->sources_solved = 0;
            out_metrics->threads_used   = 1;
        }
        return true;
    }

    uint32_t num_threads = requested_threads;
    if (num_threads == 0) {
        num_threads = std::thread::hardware_concurrency();
        if (num_threads == 0) num_threads = 1;
    }
    if (num_threads > 32u) num_threads = 32u;
    if (static_cast<int32_t>(num_threads) > num_sources) {
        num_threads = static_cast<uint32_t>(num_sources);
    }
    if (num_threads == 0) num_threads = 1u;

    constexpr int32_t kChunkSize = 8;
    std::atomic<int32_t> cursor{0};

    auto worker_fn = [&]() {
        std::vector<int64_t>  dist(static_cast<size_t>(M), 0);
        std::vector<uint16_t> hops(static_cast<size_t>(M), 0);
        std::vector<uint32_t> seen_gen(static_cast<size_t>(M), 0u);
        std::vector<int32_t>  sparse_targets;
        FourAryMinHeap        heap;
        heap.reserve(static_cast<size_t>(M));
        sparse_targets.reserve(256);

        uint32_t gen = 0u;

        for (;;) {
            const int32_t start_idx = cursor.fetch_add(kChunkSize, std::memory_order_relaxed);
            if (start_idx >= num_sources) break;
            const int32_t end_idx = (start_idx + kChunkSize < num_sources)
                ? (start_idx + kChunkSize) : num_sources;

            for (int32_t si = start_idx; si < end_idx; ++si) {
                const int32_t src = active_sources[static_cast<size_t>(si)];
                const int32_t cid = comp_id[static_cast<size_t>(src)];
                int32_t remaining = rem_targets_gt_u[static_cast<size_t>(src)];
                const int32_t row_len = M - 1 - src;
                const bool use_sparse_write = (comp_size[static_cast<size_t>(cid)] * 4 < row_len);

                ++gen;
                if (gen == 0u) {
                    std::fill(seen_gen.begin(), seen_gen.end(), 0u);
                    gen = 1u;
                }

                heap.clear();
                if (use_sparse_write) {
                    sparse_targets.clear();
                }

                seen_gen[static_cast<size_t>(src)] = gen;
                dist[static_cast<size_t>(src)]     = 0;
                hops[static_cast<size_t>(src)]     = 0u;
                heap.push(0, static_cast<uint32_t>(src), 0u);

                while (!heap.empty()) {
                    const HeapNode cur = heap.pop();
                    const uint32_t u = cur.node;
                    if (cur.dist != dist[u] || cur.hops != hops[u]) {
                        continue;
                    }

                    if (static_cast<int32_t>(u) > src && is_endpoint[u]) {
                        if (use_sparse_write) {
                            sparse_targets.push_back(static_cast<int32_t>(u));
                        }
                        --remaining;
                        if (remaining == 0) {
                            break;
                        }
                    }

                    const uint32_t e0 = row_ptr[u];
                    const uint32_t e1 = row_ptr[u + 1u];
                    const int64_t  du = cur.dist;
                    const uint16_t nh = static_cast<uint16_t>(cur.hops + 1u);

                    for (uint32_t ei = e0; ei < e1; ++ei) {
                        const uint32_t v  = edges[ei].to;
                        const int64_t  nd = du + edges[ei].weight;
                        if (seen_gen[v] != gen) {
                            seen_gen[v] = gen;
                            dist[v]     = nd;
                            hops[v]     = nh;
                            heap.push(nd, v, nh);
                        } else {
                            const int64_t old_d = dist[v];
                            if (nd < old_d || (nd == old_d && nh < hops[v])) {
                                dist[v] = nd;
                                hops[v] = nh;
                                heap.push(nd, v, nh);
                            }
                        }
                    }
                }

                const size_t row_base = static_cast<size_t>(row_offsets[static_cast<size_t>(src)]);
                int64_t*  const out_d = dist_values + row_base;
                uint16_t* const out_h = hop_values  + row_base;

                if (use_sparse_write) {
                    for (const int32_t v : sparse_targets) {
                        const size_t col = static_cast<size_t>(v - src - 1);
                        out_d[col] = dist[static_cast<size_t>(v)];
                        out_h[col] = hops[static_cast<size_t>(v)];
                    }
                } else {
                    const int32_t offset = src + 1;
                    for (int32_t v = offset; v < M; ++v) {
                        if (seen_gen[static_cast<size_t>(v)] == gen && is_endpoint[static_cast<size_t>(v)]) {
                            const size_t col = static_cast<size_t>(v - offset);
                            out_d[col] = dist[static_cast<size_t>(v)];
                            out_h[col] = hops[static_cast<size_t>(v)];
                        }
                    }
                }
            }
        }
    };

    if (num_threads == 1u) {
        worker_fn();
    } else {
        std::vector<std::thread> workers;
        workers.reserve(num_threads - 1u);
        for (uint32_t t = 1u; t < num_threads; ++t) {
            workers.emplace_back(worker_fn);
        }
        worker_fn();
        for (auto& w : workers) {
            if (w.joinable()) w.join();
        }
    }

    if (out_metrics) {
        out_metrics->num_components = num_components;
        out_metrics->sources_solved = static_cast<uint32_t>(num_sources);
        out_metrics->threads_used   = num_threads;
    }
    return true;
}

// ============================================================================
// Shadow Verification Helpers (MTS_DISTMATRIX_VERIFY)
// ============================================================================

uint64_t parse_distmatrix_verify_limit(const wchar_t* value) {
    if (!value || value[0] == L'\0') return 0ULL;
    if (_wcsicmp(value, L"0") == 0 || _wcsicmp(value, L"false") == 0 || _wcsicmp(value, L"off") == 0) {
        return 0ULL;
    }
    if (_wcsicmp(value, L"all") == 0) {
        return (std::numeric_limits<uint64_t>::max)();
    }
    if (_wcsicmp(value, L"1") == 0 || _wcsicmp(value, L"true") == 0 ||
        _wcsicmp(value, L"on") == 0 || _wcsicmp(value, L"first") == 0) {
        return 1ULL;
    }
    wchar_t* end = nullptr;
    const unsigned long long parsed = std::wcstoull(value, &end, 10);
    if (end != value && *end == L'\0') {
        return static_cast<uint64_t>(parsed);
    }
    return 0ULL;
}

DistMatrixVerifyReport compare_distmatrix_snapshots(
    int32_t                                num_nodes,
    const uint32_t*                        fast_dist_row_offsets,
    int32_t                                fast_dist_row_offsets_size,
    const int64_t*                         fast_dists,
    int32_t                                fast_dists_size,
    const uint32_t*                        fast_hop_row_offsets,
    int32_t                                fast_hop_row_offsets_size,
    const uint16_t*                        fast_hops,
    int32_t                                fast_hops_size,
    const int64_t*                         fast_bypass,
    int32_t                                fast_bypass_size,
    const uint32_t*                        van_dist_row_offsets,
    int32_t                                van_dist_row_offsets_size,
    const int64_t*                         van_dists,
    int32_t                                van_dists_size,
    const uint32_t*                        van_hop_row_offsets,
    int32_t                                van_hop_row_offsets_size,
    const uint16_t*                        van_hops,
    int32_t                                van_hops_size,
    const int64_t*                         van_bypass,
    int32_t                                van_bypass_size,
    std::vector<DistMatrixMismatchSample>* out_samples,
    size_t                                 max_samples_per_kind)
{
    DistMatrixVerifyReport rep{};
    if (out_samples) out_samples->clear();

    if (fast_dist_row_offsets_size != van_dist_row_offsets_size ||
        fast_hop_row_offsets_size  != van_hop_row_offsets_size  ||
        fast_dists_size            != van_dists_size            ||
        fast_hops_size             != van_hops_size             ||
        fast_bypass_size           != van_bypass_size) {
        rep.size_mismatch = true;
    }

    const int32_t common_doff = (std::min)(fast_dist_row_offsets_size, van_dist_row_offsets_size);
    if (common_doff > 0) {
        if (!fast_dist_row_offsets || !van_dist_row_offsets ||
            std::memcmp(fast_dist_row_offsets, van_dist_row_offsets,
                        static_cast<size_t>(common_doff) * sizeof(uint32_t)) != 0) {
            rep.row_offset_mismatch = true;
        }
    }
    const int32_t common_hoff = (std::min)(fast_hop_row_offsets_size, van_hop_row_offsets_size);
    if (common_hoff > 0) {
        if (!fast_hop_row_offsets || !van_hop_row_offsets ||
            std::memcmp(fast_hop_row_offsets, van_hop_row_offsets,
                        static_cast<size_t>(common_hoff) * sizeof(uint32_t)) != 0) {
            rep.row_offset_mismatch = true;
        }
    }

    size_t dist_samples_logged   = 0;
    size_t hop_samples_logged    = 0;
    size_t bypass_samples_logged = 0;

    const int32_t common_dists = (std::min)(fast_dists_size, van_dists_size);
    const int32_t common_hops  = (std::min)(fast_hops_size,  van_hops_size);
    const uint32_t* ref_off    = van_dist_row_offsets ? van_dist_row_offsets : fast_dist_row_offsets;
    const int32_t rows         = (num_nodes > 1) ? (std::min)(num_nodes - 1, common_doff) : 0;

    if (ref_off && rows > 0) {
        for (int32_t u = 0; u < rows; ++u) {
            const uint32_t base = ref_off[static_cast<size_t>(u)];
            for (int32_t v = u + 1; v < num_nodes; ++v) {
                const uint32_t idx = base + static_cast<uint32_t>(v - u - 1);
                if (static_cast<int32_t>(idx) < common_dists && fast_dists && van_dists) {
                    ++rep.total_pairs_checked;
                    if (fast_dists[idx] != van_dists[idx]) {
                        ++rep.dist_mismatches;
                        if (out_samples && dist_samples_logged < max_samples_per_kind) {
                            out_samples->push_back(DistMatrixMismatchSample{
                                DistMatrixMismatchSample::Kind::Dist, u, v, fast_dists[idx], van_dists[idx]});
                            ++dist_samples_logged;
                        }
                    }
                }
                if (static_cast<int32_t>(idx) < common_hops && fast_hops && van_hops) {
                    if (fast_hops[idx] != van_hops[idx]) {
                        ++rep.hop_mismatches;
                        if (out_samples && hop_samples_logged < max_samples_per_kind) {
                            out_samples->push_back(DistMatrixMismatchSample{
                                DistMatrixMismatchSample::Kind::Hop, u, v,
                                static_cast<int64_t>(fast_hops[idx]), static_cast<int64_t>(van_hops[idx])});
                            ++hop_samples_logged;
                        }
                    }
                }
            }
        }
    }

    if (fast_dists_size != van_dists_size) {
        const int64_t diff = static_cast<int64_t>(fast_dists_size) - static_cast<int64_t>(van_dists_size);
        rep.dist_mismatches += static_cast<uint64_t>(diff < 0 ? -diff : diff);
    }
    if (fast_hops_size != van_hops_size) {
        const int64_t diff = static_cast<int64_t>(fast_hops_size) - static_cast<int64_t>(van_hops_size);
        rep.hop_mismatches += static_cast<uint64_t>(diff < 0 ? -diff : diff);
    }

    const int32_t common_bypass = (std::min)(fast_bypass_size, van_bypass_size);
    if (common_bypass > 0 && fast_bypass && van_bypass) {
        for (int32_t u = 0; u < common_bypass; ++u) {
            ++rep.total_bypass_checked;
            if (fast_bypass[u] != van_bypass[u]) {
                ++rep.bypass_mismatches;
                if (out_samples && bypass_samples_logged < max_samples_per_kind) {
                    out_samples->push_back(DistMatrixMismatchSample{
                        DistMatrixMismatchSample::Kind::Bypass, u, -1, fast_bypass[u], van_bypass[u]});
                    ++bypass_samples_logged;
                }
            }
        }
    }
    if (fast_bypass_size != van_bypass_size) {
        const int64_t diff = static_cast<int64_t>(fast_bypass_size) - static_cast<int64_t>(van_bypass_size);
        rep.bypass_mismatches += static_cast<uint64_t>(diff < 0 ? -diff : diff);
    }

    return rep;
}

// ============================================================================
// v3.14 Module Entry Points (mts::v314 contract)
// ============================================================================

const DistMatrixHookSpec* get_stellaris_distmatrix_hook_specs(size_t* out_count) {
    if (out_count) *out_count = sizeof(kDistMatrixHookSpecs) / sizeof(kDistMatrixHookSpecs[0]);
    return kDistMatrixHookSpecs;
}

DistMatrixStatsSnapshot get_opt_distmatrix_stats() {
    DistMatrixStatsSnapshot snap{};
    snap.enabled             = g_dm.enabled;
    snap.installed           = g_dm.installed;
    snap.hooks_ok            = g_dm.hooks_ok;
    snap.hooks_failed        = g_dm.hooks_failed;
    snap.worker_threads      = g_dm.worker_threads;
    snap.calls               = g_dm.calls.load(std::memory_order_relaxed);
    snap.fast_calls          = g_dm.fast_calls.load(std::memory_order_relaxed);
    snap.fallback_calls      = g_dm.fallback_calls.load(std::memory_order_relaxed);
    snap.total_ms            = static_cast<double>(g_dm.total_us.load(std::memory_order_relaxed)) / 1000.0;
    snap.last_ms             = static_cast<double>(g_dm.last_us.load(std::memory_order_relaxed)) / 1000.0;
    snap.last_num_systems    = g_dm.last_num_systems.load(std::memory_order_relaxed);
    snap.last_active_systems = g_dm.last_active_systems.load(std::memory_order_relaxed);
    snap.last_num_edges      = g_dm.last_num_edges.load(std::memory_order_relaxed);
    snap.last_num_components = g_dm.last_num_components.load(std::memory_order_relaxed);
    AcquireSRWLockShared(&g_dm.reason_lock);
    std::memcpy(snap.last_fallback_reason, g_dm.last_fallback_reason, sizeof(snap.last_fallback_reason));
    ReleaseSRWLockShared(&g_dm.reason_lock);
    snap.verify_limit                 = g_dm.verify_limit;
    snap.verify_calls                 = g_dm.verification.completed();
    snap.verify_total_pairs_checked   = g_dm.verify_total_pairs_checked.load(std::memory_order_relaxed);
    snap.verify_total_bypass_checked  = g_dm.verify_total_bypass_checked.load(std::memory_order_relaxed);
    snap.verify_dist_mismatches       = g_dm.verify_dist_mismatches.load(std::memory_order_relaxed);
    snap.verify_hop_mismatches        = g_dm.verify_hop_mismatches.load(std::memory_order_relaxed);
    snap.verify_bypass_mismatches     = g_dm.verify_bypass_mismatches.load(std::memory_order_relaxed);
    snap.verify_size_mismatches       = g_dm.verify_size_mismatches.load(std::memory_order_relaxed);
    snap.verify_row_offset_mismatches = g_dm.verify_row_offset_mismatches.load(std::memory_order_relaxed);
    snap.verify_vanilla_total_ms      = static_cast<double>(g_dm.verify_vanilla_total_us.load(std::memory_order_relaxed)) / 1000.0;
    return snap;
}

OptModuleResult init_opt_distmatrix(const MtContext& ctx) {
    OptModuleResult res{};
    res.name = "v314_distmatrix";

    g_dm.exe_base     = ctx.exe_base;
    g_dm.log_fn       = ctx.log_fn;
    g_dm.enabled      = mts::mts_env_bool(L"MTS_OPT_DISTMATRIX", false);
    g_dm.verify_limit = 0ULL;

    if (!g_dm.enabled) {
        res.enabled   = false;
        res.installed = false;
        std::snprintf(res.summary, sizeof(res.summary), "disabled (MTS_OPT_DISTMATRIX=0)");
        return res;
    }

    wchar_t verify_buf[64] = {};
    const DWORD vlen = GetEnvironmentVariableW(L"MTS_DISTMATRIX_VERIFY", verify_buf, 64);
    if (vlen > 0 && vlen < 64) {
        g_dm.verify_limit = parse_distmatrix_verify_limit(verify_buf);
    }
    g_dm.strict = ::mts::distmatrix::strict_mode(g_dm.verify_limit);

    const int env_threads = mts::mts_env_int(L"MTS_DISTMATRIX_THREADS", 0);
    uint32_t threads = 0;
    if (env_threads > 0) {
        threads = static_cast<uint32_t>(env_threads);
    } else if (ctx.logical_processors > 0) {
        threads = ctx.logical_processors;
    } else if (ctx.physical_cores > 0) {
        threads = ctx.physical_cores;
    } else {
        threads = std::thread::hardware_concurrency();
    }
    if (threads == 0) threads = 1u;
    if (threads > 32u) threads = 32u;
    g_dm.worker_threads = threads;

    res.enabled = true;
    const auto& spec = kDistMatrixHookSpecs[0];
    const uintptr_t target_addr = ctx.exe_base + spec.rva;
    void* orig_tramp = nullptr;

    const bool ok = mts::mts_install_detour(
        spec.name,
        target_addr,
        reinterpret_cast<void*>(&detour_recalc_galactic_distance_matrix),
        &orig_tramp,
        spec.expected_sig,
        spec.sig_len);

    if (ok && orig_tramp) {
        g_dm.orig_recalc_fn = reinterpret_cast<RecalcDistMatrixFn>(orig_tramp);
        g_dm.installed      = true;
        g_dm.hooks_ok       = 1;
        g_dm.hooks_failed   = 0;
        res.installed       = true;
        res.hooks_ok        = 1;
        res.hooks_failed    = 0;
        const char* vmode = (g_dm.verify_limit == 0ULL)
            ? "off"
            : ((g_dm.verify_limit == (std::numeric_limits<uint64_t>::max)()) ? "all" : "limited");
        std::snprintf(res.summary, sizeof(res.summary),
                      "hooked 0x%08x (RecalcGalacticDistanceMatrix v3.14), threads=%u, verify=%s, strict=%d",
                      spec.rva, g_dm.worker_threads, vmode, g_dm.strict ? 1 : 0);
    } else {
        g_dm.installed    = false;
        g_dm.hooks_ok     = 0;
        g_dm.hooks_failed = 1;
        res.installed     = false;
        res.hooks_ok      = 0;
        res.hooks_failed  = 1;
        std::snprintf(res.summary, sizeof(res.summary),
                      "FAILED to hook 0x%08x (signature mismatch or detour error)",
                      spec.rva);
    }
    return res;
}

void shutdown_opt_distmatrix(bool /*process_terminating*/) {
    g_dm.installed = false;
}

void append_opt_distmatrix_json(char* buf, size_t buf_cap, size_t* pos) {
    const DistMatrixStatsSnapshot s = get_opt_distmatrix_stats();
    if (!s.enabled) {
        mts::mts_json_appendf(buf, buf_cap, pos, "{\"enabled\": false}");
        return;
    }

    char verify_mode_str[32] = "off";
    if (s.verify_limit == (std::numeric_limits<uint64_t>::max)()) {
        std::snprintf(verify_mode_str, sizeof(verify_mode_str), "all");
    } else if (s.verify_limit == 1ULL) {
        std::snprintf(verify_mode_str, sizeof(verify_mode_str), "first");
    } else if (s.verify_limit > 1ULL) {
        std::snprintf(verify_mode_str, sizeof(verify_mode_str), "%llu",
                      static_cast<unsigned long long>(s.verify_limit));
    }

    mts::mts_json_appendf(
        buf, buf_cap, pos,
        "{"
        "\"enabled\": true, "
        "\"installed\": %s, "
        "\"hooks_ok\": %u, "
        "\"hooks_failed\": %u, "
        "\"target_rva\": \"0x%08x\", "
        "\"worker_threads\": %u, "
        "\"calls\": %llu, "
        "\"fast_calls\": %llu, "
        "\"fallback_calls\": %llu, "
        "\"total_ms\": %.3f, "
        "\"last_ms\": %.3f, "
        "\"last_num_systems\": %u, "
        "\"last_active_systems\": %u, "
        "\"last_num_edges\": %u, "
        "\"last_num_components\": %u, "
        "\"last_fallback_reason\": \"%s\", "
        "\"verify_mode\": \"%s\", "
        "\"verify_calls\": %llu, "
        "\"verify_total_pairs_checked\": %llu, "
        "\"verify_total_bypass_checked\": %llu, "
        "\"verify_dist_mismatches\": %llu, "
        "\"verify_hop_mismatches\": %llu, "
        "\"verify_bypass_mismatches\": %llu, "
        "\"verify_size_mismatches\": %llu, "
        "\"verify_row_offset_mismatches\": %llu, "
        "\"verify_vanilla_total_ms\": %.3f"
        "}",
        s.installed ? "true" : "false",
        s.hooks_ok,
        s.hooks_failed,
        distmatrix_rva::kRecalcGalacticDistanceMatrix,
        s.worker_threads,
        static_cast<unsigned long long>(s.calls),
        static_cast<unsigned long long>(s.fast_calls),
        static_cast<unsigned long long>(s.fallback_calls),
        s.total_ms,
        s.last_ms,
        s.last_num_systems,
        s.last_active_systems,
        s.last_num_edges,
        s.last_num_components,
        s.last_fallback_reason,
        verify_mode_str,
        static_cast<unsigned long long>(s.verify_calls),
        static_cast<unsigned long long>(s.verify_total_pairs_checked),
        static_cast<unsigned long long>(s.verify_total_bypass_checked),
        static_cast<unsigned long long>(s.verify_dist_mismatches),
        static_cast<unsigned long long>(s.verify_hop_mismatches),
        static_cast<unsigned long long>(s.verify_bypass_mismatches),
        static_cast<unsigned long long>(s.verify_size_mismatches),
        static_cast<unsigned long long>(s.verify_row_offset_mismatches),
        s.verify_vanilla_total_ms);
}

bool galactic_object_validity_for_test(void* obj) {
    return galactic_object_is_valid(obj);
}

void recalc_galactic_distance_matrix_for_test(
    uintptr_t fake_base,
    void (__fastcall* orig_fn)(void*, const PdxArrayRaw<uint32_t>*),
    void* self_rcx,
    const PdxArrayRaw<uint32_t>* system_ids_rdx,
    uint64_t* out_fast_calls,
    uint64_t* out_fallback_calls,
    char* out_reason,
    size_t out_reason_cap)
{
    const uintptr_t prev_base          = g_dm.exe_base;
    const RecalcDistMatrixFn prev_orig = g_dm.orig_recalc_fn;
    const uint32_t prev_threads        = g_dm.worker_threads;
    const uint64_t prev_verify         = g_dm.verify_limit;
    const uint64_t prev_calls          = g_dm.calls.load(std::memory_order_relaxed);
    const uint64_t prev_fast           = g_dm.fast_calls.load(std::memory_order_relaxed);
    const uint64_t prev_fb             = g_dm.fallback_calls.load(std::memory_order_relaxed);
    const uint64_t prev_total_us       = g_dm.total_us.load(std::memory_order_relaxed);
    const uint64_t prev_last_us        = g_dm.last_us.load(std::memory_order_relaxed);
    char prev_reason[64]{};
    AcquireSRWLockExclusive(&g_dm.reason_lock);
    std::memcpy(prev_reason, g_dm.last_fallback_reason, sizeof(prev_reason));
    g_dm.last_fallback_reason[0] = '\0';
    ReleaseSRWLockExclusive(&g_dm.reason_lock);

    g_dm.exe_base       = fake_base;
    g_dm.orig_recalc_fn = orig_fn;
    g_dm.worker_threads = 1;
    g_dm.verify_limit   = 0;
    const bool prev_strict = g_dm.strict;
    g_dm.strict = ::mts::distmatrix::strict_mode(0);

    detour_recalc_galactic_distance_matrix(self_rcx, system_ids_rdx);

    if (out_fast_calls) {
        *out_fast_calls = g_dm.fast_calls.load(std::memory_order_relaxed) - prev_fast;
    }
    if (out_fallback_calls) {
        *out_fallback_calls = g_dm.fallback_calls.load(std::memory_order_relaxed) - prev_fb;
    }
    AcquireSRWLockExclusive(&g_dm.reason_lock);
    if (out_reason && out_reason_cap > 0) {
        std::snprintf(out_reason, out_reason_cap, "%s", g_dm.last_fallback_reason);
    }
    std::memcpy(g_dm.last_fallback_reason, prev_reason, sizeof(prev_reason));
    ReleaseSRWLockExclusive(&g_dm.reason_lock);

    g_dm.calls.store(prev_calls, std::memory_order_relaxed);
    g_dm.fast_calls.store(prev_fast, std::memory_order_relaxed);
    g_dm.fallback_calls.store(prev_fb, std::memory_order_relaxed);
    g_dm.total_us.store(prev_total_us, std::memory_order_relaxed);
    g_dm.last_us.store(prev_last_us, std::memory_order_relaxed);
    g_dm.exe_base       = prev_base;
    g_dm.orig_recalc_fn = prev_orig;
    g_dm.worker_threads = prev_threads;
    g_dm.strict         = prev_strict;
    g_dm.verify_limit   = prev_verify;
}

} // namespace mts::v314
