#include "opt_ai.h"

#include <algorithm>
#include <atomic>
#include <cstdio>
#include <cstring>
#include <cwchar>
#include <intrin.h>
#include <memory>
#include <mutex>
#include <thread>
#include <vector>

namespace mts {

// ============================================================================
// Verified 12-Byte Function Prologues (Stellaris Corona Borealis v4.6.1 / 25d2)
// ============================================================================
namespace {

constexpr uint8_t kSigGetBypassDistWeighted[12] = {0x48,0x89,0x5c,0x24,0x10,0x48,0x89,0x74,0x24,0x18,0x48,0x89};
constexpr uint8_t kSigGetBypassDistHops[12]     = {0x48,0x89,0x5c,0x24,0x10,0x48,0x89,0x74,0x24,0x18,0x48,0x89};
constexpr uint8_t kSigGetBypassDistAlwaysBp[12] = {0x48,0x89,0x5c,0x24,0x10,0x48,0x89,0x74,0x24,0x18,0x48,0x89};
constexpr uint8_t kSigComputeNearestBypass[12]  = {0x4c,0x89,0x44,0x24,0x18,0x48,0x89,0x54,0x24,0x10,0x48,0x89};
constexpr uint8_t kSigAiParallelDispatchTptN[12]= {0x48,0x89,0x5c,0x24,0x10,0x48,0x89,0x6c,0x24,0x18,0x56,0x57};
constexpr uint8_t kSigAiParallelDispatchTpt1[12]= {0x48,0x89,0x5c,0x24,0x10,0x55,0x56,0x57,0x41,0x54,0x41,0x55};
constexpr uint8_t kSigDiploParallelChunk[12]    = {0x48,0x89,0x4c,0x24,0x08,0x53,0x55,0x56,0x57,0x41,0x54,0x41};

constexpr AiHookVerifyEntry kAiVerifyTable[] = {
    { "GetBypassDistWeighted",  ai_rva::kGetBypassDistWeighted,  kSigGetBypassDistWeighted,  sizeof(kSigGetBypassDistWeighted),  false },
    { "GetBypassDistHops",      ai_rva::kGetBypassDistHops,      kSigGetBypassDistHops,      sizeof(kSigGetBypassDistHops),      false },
    { "GetBypassDistAlwaysBp",  ai_rva::kGetBypassDistAlwaysBp,  kSigGetBypassDistAlwaysBp,  sizeof(kSigGetBypassDistAlwaysBp),  false },
    { "ComputeNearestBypass",   ai_rva::kComputeNearestBypass,   kSigComputeNearestBypass,   sizeof(kSigComputeNearestBypass),   false },
    { "AiParallelDispatchTptN", ai_rva::kAiParallelDispatchTptN, kSigAiParallelDispatchTptN, sizeof(kSigAiParallelDispatchTptN), false },
    { "AiParallelDispatchTpt1", ai_rva::kAiParallelDispatchTpt1, kSigAiParallelDispatchTpt1, sizeof(kSigAiParallelDispatchTpt1), false },
    { "DiploParallelChunk",     ai_rva::kDiploParallelChunk,     kSigDiploParallelChunk,     sizeof(kSigDiploParallelChunk),     false },
};

constexpr size_t   kTebTlsSlotsOffset = 0x1480u;
constexpr uint32_t kMaxAiThreads      = 256u;
constexpr uint32_t kMaxCountrySlots   = 2048u;

static bool probe_fast_teb_tls(DWORD idx) {
    if (idx == TLS_OUT_OF_INDEXES || idx >= 64u) {
        return false;
    }
    constexpr uintptr_t kSentinel = 0x5A5A13572468A5A5ULL;
    void* prev = TlsGetValue(idx);
    if (!TlsSetValue(idx, reinterpret_cast<void*>(kSentinel))) {
        return false;
    }
    const uintptr_t check = __readgsqword(static_cast<unsigned long>(kTebTlsSlotsOffset + idx * 8u));
    TlsSetValue(idx, prev);
    return check == kSentinel;
}

static inline uint64_t fnv1a_mix_u64(uint64_t h, uint64_t v) {
    h ^= v;
    h *= 1099511628211ULL;
    return h;
}

static inline bool lex_less(int64_t d1, uint32_t h1, int64_t d2, uint32_t h2) {
    return (d1 < d2) || (d1 == d2 && h1 < h2);
}

static inline double qpc_elapsed_ms(int64_t t0, int64_t t1, int64_t freq) {
    if (freq <= 0 || t1 <= t0) {
        return 0.0;
    }
    return static_cast<double>(t1 - t0) * 1000.0 / static_cast<double>(freq);
}

static inline int64_t read_qpc_i64() {
    LARGE_INTEGER li{};
    QueryPerformanceCounter(&li);
    return li.QuadPart;
}

} // namespace

// ============================================================================
// Pure, Unit-Testable Core Implementations
// ============================================================================

int64_t ai_calc_hyperlane_travel_cost(int64_t raw_weight, int64_t base_cost_global, int64_t base_speed_global) {
    const int64_t base_c = base_cost_global + ai_rva::kFixedOne;
    if (base_speed_global == 0) {
        // 0x008504e3: mov ecx, 0xffffffff (zero-extended 64-bit); lea rax, [rbx + rcx]
        return base_c + 0x00000000FFFFFFFFLL;
    }
    const uint64_t shifted = static_cast<uint64_t>(raw_weight) + 0x53e2d6238da3ULL;
    if (shifted <= 0xa7c5ac471b46ULL) {
        return base_c + (raw_weight * ai_rva::kFixedOne) / base_speed_global;
    }
    const int64_t abs_speed = (base_speed_global < 0) ? -base_speed_global : base_speed_global;
    if (abs_speed >= 10000000000LL) {
        return base_c + raw_weight / (base_speed_global / ai_rva::kFixedOne);
    }
    const int64_t q1        = raw_weight / ai_rva::kFixedOne;
    const int64_t q1_scaled = q1 * ai_rva::kFixedOne;
    const int64_t rem1      = raw_weight - q1_scaled;
    const int64_t d1        = q1_scaled / base_speed_global;
    const int64_t r1        = q1_scaled % base_speed_global;
    const int64_t part1     = (rem1 * ai_rva::kFixedOne) / base_speed_global;
    const int64_t part2     = (r1 * ai_rva::kFixedOne) / base_speed_global;
    return base_c + part1 + part2 + d1 * ai_rva::kFixedOne;
}

bool build_galaxy_portal_graph(
    const AiHyperlaneGraphInput& input,
    uint32_t                     requested_threads,
    GalaxyPortalGraph*           out_graph)
{
    if (!out_graph || !input.is_symmetric) {
        return false;
    }
    const int32_t n = input.num_nodes;
    if (n <= 0 || n > kAiMaxApspNodes) {
        return false;
    }
    if (input.row_ptr.size() != static_cast<size_t>(n) + 1u) {
        return false;
    }

    const size_t total_pairs = static_cast<size_t>(n) * static_cast<size_t>(n - 1) / 2u;

    out_graph->num_nodes = n;
    out_graph->row_offsets.resize(n > 1 ? static_cast<size_t>(n - 1) : 0u);
    uint32_t running = 0u;
    for (int32_t u = 0; u + 1 < n; ++u) {
        out_graph->row_offsets[static_cast<size_t>(u)] = running;
        running += static_cast<uint32_t>(n - 1 - u);
    }

    out_graph->h_time_dist.assign(total_pairs, ai_rva::kInfDist);
    out_graph->h_time_hops.assign(total_pairs, ai_rva::kUnreachableHops);
    out_graph->h_hop_dist.assign(total_pairs, ai_rva::kUnreachableHops);

    // Collect active sources (degree > 0) for upper-triangular APSP
    std::vector<int32_t> active_sources;
    active_sources.reserve(static_cast<size_t>(n));
    for (int32_t u = 0; u + 1 < n; ++u) {
        if (input.row_ptr[static_cast<size_t>(u)] < input.row_ptr[static_cast<size_t>(u) + 1u]) {
            active_sources.push_back(u);
        }
    }

    const uint32_t num_sources = static_cast<uint32_t>(active_sources.size());
    uint32_t num_threads = requested_threads;
    if (num_threads == 0u) {
        num_threads = 1u;
    }
    if (num_threads > 8u) {
        num_threads = 8u;
    }
    if (num_sources < 64u) {
        num_threads = 1u;
    } else if (num_threads > num_sources / 16u) {
        num_threads = (std::max)(1u, num_sources / 16u);
    }

    // Parallel All-Pairs: for each source u, run:
    //   1) Flat-CSR binary-heap Dijkstra for exact weighted travel-time (dist, hops)
    //   2) Flat-CSR BFS for exact unweighted hop count (H_hop)
    // Writing ONLY upper-triangular entries (u, v) with v > u (disjoint per row u!).
    struct HeapEntry {
        int64_t  dist;
        uint32_t node;
        uint16_t hops;
        uint16_t pad;
    };

    auto heap_less = [](const HeapEntry& a, const HeapEntry& b) -> bool {
        return (a.dist < b.dist) || (a.dist == b.dist && a.hops < b.hops);
    };

    const uint32_t*  row_ptr    = input.row_ptr.data();
    const AiCsrEdge* edges      = input.edges.data();
    const uint32_t*  row_offs   = out_graph->row_offsets.data();
    int64_t*         out_tdist  = out_graph->h_time_dist.data();
    uint16_t*        out_thops  = out_graph->h_time_hops.data();
    uint16_t*        out_uhops  = out_graph->h_hop_dist.data();

    std::atomic<uint32_t> next_idx{0u};

    auto worker_fn = [&]() {
        const size_t nu = static_cast<size_t>(n);
        std::vector<int64_t>   dist(nu, ai_rva::kInfDist);
        std::vector<uint16_t>  hops(nu, ai_rva::kUnreachableHops);
        std::vector<uint32_t>  seen_d(nu, 0u);
        std::vector<HeapEntry> heap;
        heap.reserve(nu * 2u);

        std::vector<uint16_t>  bfs_d(nu, ai_rva::kUnreachableHops);
        std::vector<uint32_t>  seen_b(nu, 0u);
        std::vector<int32_t>   bfs_q(nu);

        uint32_t gen = 0u;

        for (;;) {
            const uint32_t base_k = next_idx.fetch_add(8u, std::memory_order_relaxed);
            if (base_k >= num_sources) {
                break;
            }
            const uint32_t end_k = (base_k + 8u < num_sources) ? (base_k + 8u) : num_sources;

            for (uint32_t k = base_k; k < end_k; ++k) {
                const int32_t src = active_sources[k];
                const size_t  row_base = static_cast<size_t>(row_offs[static_cast<size_t>(src)]);

                ++gen;
                if (gen == 0u) {
                    std::fill(seen_d.begin(), seen_d.end(), 0u);
                    std::fill(seen_b.begin(), seen_b.end(), 0u);
                    gen = 1u;
                }

                // 1) Weighted Dijkstra from `src`
                seen_d[static_cast<size_t>(src)] = gen;
                dist[static_cast<size_t>(src)]   = 0LL;
                hops[static_cast<size_t>(src)]   = 0u;
                heap.clear();
                heap.push_back({ 0LL, static_cast<uint32_t>(src), 0u, 0u });

                while (!heap.empty()) {
                    const HeapEntry top = heap[0];
                    const HeapEntry last = heap.back();
                    heap.pop_back();
                    if (!heap.empty()) {
                        size_t pos = 0u;
                        const size_t sz = heap.size();
                        for (;;) {
                            size_t left = (pos << 1u) + 1u;
                            if (left >= sz) break;
                            size_t best_c = left;
                            const size_t right = left + 1u;
                            if (right < sz && heap_less(heap[right], heap[left])) {
                                best_c = right;
                            }
                            if (!heap_less(heap[best_c], last)) break;
                            heap[pos] = heap[best_c];
                            pos = best_c;
                        }
                        heap[pos] = last;
                    }

                    const uint32_t u = top.node;
                    if (top.dist != dist[u] || top.hops != hops[u]) {
                        continue;
                    }
                    if (static_cast<int32_t>(u) > src) {
                        const size_t idx = row_base + static_cast<size_t>(static_cast<int32_t>(u) - src - 1);
                        out_tdist[idx] = top.dist;
                        out_thops[idx] = top.hops;
                    }

                    const uint32_t e_begin = row_ptr[u];
                    const uint32_t e_end   = row_ptr[u + 1u];
                    const uint16_t nh = static_cast<uint16_t>(top.hops + 1u);
                    for (uint32_t ei = e_begin; ei < e_end; ++ei) {
                        const uint32_t v  = edges[ei].to;
                        const int64_t  nd = top.dist + edges[ei].cost;
                        if (seen_d[v] != gen) {
                            seen_d[v] = gen;
                            dist[v]   = nd;
                            hops[v]   = nh;
                        } else if (nd < dist[v] || (nd == dist[v] && nh < hops[v])) {
                            dist[v] = nd;
                            hops[v] = nh;
                        } else {
                            continue;
                        }

                        const HeapEntry ne{ nd, v, nh, 0u };
                        size_t pos = heap.size();
                        heap.push_back(ne);
                        while (pos > 0u) {
                            const size_t par = (pos - 1u) >> 1u;
                            if (!heap_less(ne, heap[par])) break;
                            heap[pos] = heap[par];
                            pos = par;
                        }
                        heap[pos] = ne;
                    }
                }

                // 2) Unweighted BFS from `src`
                seen_b[static_cast<size_t>(src)] = gen;
                bfs_d[static_cast<size_t>(src)]  = 0u;
                size_t qh = 0u;
                size_t qt = 0u;
                bfs_q[qt++] = src;

                while (qh < qt) {
                    const int32_t u = bfs_q[qh++];
                    const uint16_t ud = bfs_d[static_cast<size_t>(u)];
                    if (u > src) {
                        const size_t idx = row_base + static_cast<size_t>(u - src - 1);
                        out_uhops[idx] = ud;
                    }
                    const uint16_t nd = static_cast<uint16_t>(ud + 1u);
                    const uint32_t e_begin = row_ptr[static_cast<size_t>(u)];
                    const uint32_t e_end   = row_ptr[static_cast<size_t>(u) + 1u];
                    for (uint32_t ei = e_begin; ei < e_end; ++ei) {
                        const uint32_t v = edges[ei].to;
                        if (seen_b[v] != gen) {
                            seen_b[v] = gen;
                            bfs_d[v]  = nd;
                            bfs_q[qt++] = static_cast<int32_t>(v);
                        }
                    }
                }
            }
        }
    };

    if (num_threads <= 1u) {
        worker_fn();
    } else {
        std::vector<std::thread> threads;
        threads.reserve(num_threads - 1u);
        for (uint32_t t = 1u; t < num_threads; ++t) {
            threads.emplace_back(worker_fn);
        }
        worker_fn();
        for (auto& th : threads) {
            if (th.joinable()) {
                th.join();
            }
        }
    }

    // Build contiguous L3-resident SysToPortal tables (capped at kAiMaxPortalSystems)
    out_graph->sys_to_global_portal.assign(static_cast<size_t>(n), -1);
    out_graph->global_portal_to_sys.clear();
    for (int32_t psys : input.global_portal_sys) {
        if (psys >= 0 && psys < n && out_graph->sys_to_global_portal[static_cast<size_t>(psys)] < 0) {
            if (out_graph->global_portal_to_sys.size() >= kAiMaxPortalSystems) {
                break;
            }
            const int32_t gidx = static_cast<int32_t>(out_graph->global_portal_to_sys.size());
            out_graph->sys_to_global_portal[static_cast<size_t>(psys)] = gidx;
            out_graph->global_portal_to_sys.push_back(psys);
        }
    }

    const uint32_t g_cnt = static_cast<uint32_t>(out_graph->global_portal_to_sys.size());
    out_graph->num_global_portals = g_cnt;
    out_graph->sys_to_portal_time.resize(static_cast<size_t>(n) * static_cast<size_t>(g_cnt));
    out_graph->sys_to_portal_hop.resize(static_cast<size_t>(n) * static_cast<size_t>(g_cnt));

    if (g_cnt > 0u) {
        const int32_t* g2s = out_graph->global_portal_to_sys.data();
        for (int32_t u = 0; u < n; ++u) {
            AiPortalDist* row_t = &out_graph->sys_to_portal_time[static_cast<size_t>(u) * static_cast<size_t>(g_cnt)];
            uint16_t*     row_h = &out_graph->sys_to_portal_hop[static_cast<size_t>(u) * static_cast<size_t>(g_cnt)];
            for (uint32_t g = 0u; g < g_cnt; ++g) {
                const int32_t ps = g2s[g];
                row_t[g] = out_graph->hyperlane_time(u, ps);
                row_h[g] = out_graph->hyperlane_hop(u, ps);
            }
        }
    }

    return true;
}

bool build_country_portal_snapshot(
    const GalaxyPortalGraph&                 graph,
    const std::vector<AiDirectedBypassEdge>& bypass_edges,
    bool                                     build_weighted,
    CountryPortalSnapshot*                   out_snap)
{
    if (!out_snap) {
        return false;
    }

    const int32_t n = graph.num_nodes;
    out_snap->graph_epoch = graph.epoch;
    out_snap->has_time    = build_weighted;
    out_snap->portal_sys.clear();
    out_snap->portal_gidx.clear();
    out_snap->dp_time.clear();
    out_snap->dp_hop.clear();
    out_snap->k = 0u;

    if (bypass_edges.empty()) {
        return true;
    }

    // Collect unique active portal systems (only systems participating in >= 1 usable bypass edge!)
    std::vector<int32_t> portals;
    portals.reserve(bypass_edges.size() * 2u);
    for (const auto& e : bypass_edges) {
        if (e.src_sys >= 0 && e.src_sys < n && e.dst_sys >= 0 && e.dst_sys < n && e.src_sys != e.dst_sys) {
            if (e.weighted_cost <= 0) {
                return false;
            }
            portals.push_back(e.src_sys);
            portals.push_back(e.dst_sys);
        }
    }
    if (portals.empty()) {
        return true;
    }

    std::sort(portals.begin(), portals.end());
    portals.erase(std::unique(portals.begin(), portals.end()), portals.end());
    if (portals.size() > kAiMaxPortalSystems) {
        return false; // Exotic hyper-relay mega-graph -> safe fallback to orig_fn
    }

    const uint32_t k = static_cast<uint32_t>(portals.size());
    out_snap->k = k;
    out_snap->portal_sys = portals;
    out_snap->portal_gidx.resize(k);
    for (uint32_t i = 0u; i < k; ++i) {
        out_snap->portal_gidx[i] = graph.sys_to_global_portal[static_cast<size_t>(portals[i])];
    }

    auto find_pidx = [&](int32_t sys) -> int32_t {
        auto it = std::lower_bound(portals.begin(), portals.end(), sys);
        if (it == portals.end() || *it != sys) {
            return -1;
        }
        return static_cast<int32_t>(it - portals.begin());
    };

    const size_t kk = static_cast<size_t>(k) * static_cast<size_t>(k);

    // 1) Unweighted hop portal matrix dp_hop[k * k]
    out_snap->dp_hop.resize(kk);
    uint16_t* dp_h = out_snap->dp_hop.data();
    for (uint32_t i = 0u; i < k; ++i) {
        const int32_t pi = portals[i];
        uint16_t* row = &dp_h[static_cast<size_t>(i) * k];
        for (uint32_t j = 0u; j < k; ++j) {
            row[j] = graph.hyperlane_hop(pi, portals[j]);
        }
    }
    for (const auto& e : bypass_edges) {
        if (e.src_sys == e.dst_sys) continue;
        const int32_t si = find_pidx(e.src_sys);
        const int32_t di = find_pidx(e.dst_sys);
        if (si >= 0 && di >= 0) {
            uint16_t& cell = dp_h[static_cast<size_t>(si) * k + static_cast<size_t>(di)];
            if (1u < cell) {
                cell = 1u;
            }
        }
    }
    for (uint32_t m = 0u; m < k; ++m) {
        const uint16_t* row_m = &dp_h[static_cast<size_t>(m) * k];
        for (uint32_t i = 0u; i < k; ++i) {
            uint16_t* row_i = &dp_h[static_cast<size_t>(i) * k];
            const uint16_t dim = row_i[m];
            if (dim >= ai_rva::kUnreachableHops) continue;
            for (uint32_t j = 0u; j < k; ++j) {
                const uint16_t dmj = row_m[j];
                if (dmj >= ai_rva::kUnreachableHops) continue;
                const uint32_t cand = static_cast<uint32_t>(dim) + static_cast<uint32_t>(dmj);
                if (cand < row_i[j]) {
                    row_i[j] = static_cast<uint16_t>(cand);
                }
            }
        }
    }

    // 2) Weighted travel-time portal matrix dp_time[k * k] (exact lexicographic (dist, hops))
    if (build_weighted) {
        out_snap->dp_time.resize(kk);
        AiPortalDist* dp_t = out_snap->dp_time.data();
        for (uint32_t i = 0u; i < k; ++i) {
            const int32_t pi = portals[i];
            AiPortalDist* row = &dp_t[static_cast<size_t>(i) * k];
            for (uint32_t j = 0u; j < k; ++j) {
                row[j] = graph.hyperlane_time(pi, portals[j]);
            }
        }
        for (const auto& e : bypass_edges) {
            if (e.src_sys == e.dst_sys) continue;
            const int32_t si = find_pidx(e.src_sys);
            const int32_t di = find_pidx(e.dst_sys);
            if (si >= 0 && di >= 0) {
                AiPortalDist& cell = dp_t[static_cast<size_t>(si) * k + static_cast<size_t>(di)];
                if (lex_less(e.weighted_cost, 1u, cell.dist, cell.hops)) {
                    cell.dist = e.weighted_cost;
                    cell.hops = 1u;
                }
            }
        }
        for (uint32_t m = 0u; m < k; ++m) {
            const AiPortalDist* row_m = &dp_t[static_cast<size_t>(m) * k];
            for (uint32_t i = 0u; i < k; ++i) {
                AiPortalDist* row_i = &dp_t[static_cast<size_t>(i) * k];
                const int64_t  dim = row_i[m].dist;
                const uint32_t him = row_i[m].hops;
                if (dim >= ai_rva::kInfDist) continue;
                for (uint32_t j = 0u; j < k; ++j) {
                    const int64_t dmj = row_m[j].dist;
                    if (dmj >= ai_rva::kInfDist) continue;
                    const int64_t  cd = dim + dmj;
                    const uint32_t ch = him + row_m[j].hops;
                    if (lex_less(cd, ch, row_i[j].dist, row_i[j].hops)) {
                        row_i[j].dist = cd;
                        row_i[j].hops = ch;
                    }
                }
            }
        }
    }

    return true;
}

static inline AiPortalDist read_sys_to_portal_time(
    const GalaxyPortalGraph&     graph,
    const CountryPortalSnapshot& snap,
    int32_t                      sys,
    uint32_t                     pidx,
    const AiPortalDist*          sys_row_or_null)
{
    const int32_t gidx = snap.portal_gidx[pidx];
    if (gidx >= 0 && sys_row_or_null) {
        return sys_row_or_null[static_cast<size_t>(gidx)];
    }
    return graph.hyperlane_time(sys, snap.portal_sys[pidx]);
}

static inline uint16_t read_sys_to_portal_hop(
    const GalaxyPortalGraph&     graph,
    const CountryPortalSnapshot& snap,
    int32_t                      sys,
    uint32_t                     pidx,
    const uint16_t*              sys_row_or_null)
{
    const int32_t gidx = snap.portal_gidx[pidx];
    if (gidx >= 0 && sys_row_or_null) {
        return sys_row_or_null[static_cast<size_t>(gidx)];
    }
    return graph.hyperlane_hop(sys, snap.portal_sys[pidx]);
}

AiDistResult query_portal_weighted(
    const GalaxyPortalGraph&     graph,
    const CountryPortalSnapshot& snap,
    int32_t                      src_sys,
    int32_t                      dst_sys,
    AiThreadCache*               tls_cache,
    uint64_t                     tls_cache_gen)
{
    if (src_sys == dst_sys) {
        return { 0LL, 0u, 0u, 0u };
    }

    const AiPortalDist direct = graph.hyperlane_time(src_sys, dst_sys);
    int64_t  best_d = direct.dist;
    uint32_t best_h = direct.hops;

    const uint32_t k = snap.k;
    if (k == 0u || !snap.has_time) {
        if (best_d >= ai_rva::kInfDist || best_h >= ai_rva::kUnreachableHops) {
            return { ai_rva::kUnreachableDist, ai_rva::kUnreachableHops, 0u, 0u };
        }
        return { best_d, static_cast<uint16_t>(best_h), 0u, 0u };
    }

    const uint32_t g_cnt = graph.num_global_portals;
    const AiPortalDist* src_row = (g_cnt > 0u)
        ? &graph.sys_to_portal_time[static_cast<size_t>(src_sys) * static_cast<size_t>(g_cnt)]
        : nullptr;

    // Look up or populate per-thread `to_dst[0..k-1]` cache slot (zero locks!)
    AiDstCacheSlot* slot = nullptr;
    if (tls_cache) {
        for (size_t s = 0u; s < AiThreadCache::kSlots; ++s) {
            AiDstCacheSlot& cand = tls_cache->slots[s];
            if (cand.snap == &snap && cand.gen == tls_cache_gen && cand.dst == dst_sys && cand.mode == 0u) {
                slot = &cand;
                ++tls_cache->dst_cache_hits;
                break;
            }
        }
        if (!slot) {
            ++tls_cache->dst_cache_misses;
            slot = &tls_cache->slots[(tls_cache->next_evict++) & (AiThreadCache::kSlots - 1u)];
            const AiPortalDist* dst_row = (g_cnt > 0u)
                ? &graph.sys_to_portal_time[static_cast<size_t>(dst_sys) * static_cast<size_t>(g_cnt)]
                : nullptr;

            // Compact reachable exit portals j
            uint32_t act_j[kAiMaxPortalSystems];
            int64_t  act_d[kAiMaxPortalSystems];
            uint32_t act_h[kAiMaxPortalSystems];
            uint32_t m = 0u;
            for (uint32_t j = 0u; j < k; ++j) {
                const AiPortalDist dj = read_sys_to_portal_time(graph, snap, dst_sys, j, dst_row);
                if (dj.dist < ai_rva::kInfDist) {
                    act_j[m] = j;
                    act_d[m] = dj.dist;
                    act_h[m] = dj.hops;
                    ++m;
                }
            }

            const AiPortalDist* dp_t = snap.dp_time.data();
            for (uint32_t i = 0u; i < k; ++i) {
                int64_t  md = ai_rva::kInfDist;
                uint32_t mh = ai_rva::kUnreachableHops;
                const AiPortalDist* row_i = &dp_t[static_cast<size_t>(i) * k];
                for (uint32_t a = 0u; a < m; ++a) {
                    const uint32_t j = act_j[a];
                    const int64_t dij = row_i[j].dist;
                    if (dij >= ai_rva::kInfDist) continue;
                    const int64_t  cd = dij + act_d[a];
                    const uint32_t ch = row_i[j].hops + act_h[a];
                    if (lex_less(cd, ch, md, mh)) {
                        md = cd;
                        mh = ch;
                    }
                }
                slot->dist[i] = md;
                slot->hops[i] = (mh < ai_rva::kUnreachableHops) ? static_cast<uint16_t>(mh) : ai_rva::kUnreachableHops;
            }
            slot->snap = &snap;
            slot->gen  = tls_cache_gen;
            slot->dst  = dst_sys;
            slot->k    = k;
            slot->mode = 0u;
        }

        // O(k) contiguous scan combining src -> p_i + to_dst[i]
        const int64_t*  td = slot->dist;
        const uint16_t* th = slot->hops;
        for (uint32_t i = 0u; i < k; ++i) {
            const int64_t ti = td[i];
            if (ti >= ai_rva::kInfDist || ti > best_d) continue;
            const AiPortalDist si = read_sys_to_portal_time(graph, snap, src_sys, i, src_row);
            if (si.dist >= ai_rva::kInfDist || si.dist > best_d) continue;
            const int64_t  cd = si.dist + ti;
            const uint32_t ch = si.hops + static_cast<uint32_t>(th[i]);
            if (lex_less(cd, ch, best_d, best_h)) {
                best_d = cd;
                best_h = ch;
            }
        }
    } else {
        // Fallback path when TLS slot unavailable: direct stack O(k^2) with early pruning
        const AiPortalDist* dst_row = (g_cnt > 0u)
            ? &graph.sys_to_portal_time[static_cast<size_t>(dst_sys) * static_cast<size_t>(g_cnt)]
            : nullptr;
        uint32_t act_j[kAiMaxPortalSystems];
        int64_t  act_d[kAiMaxPortalSystems];
        uint32_t act_h[kAiMaxPortalSystems];
        uint32_t m = 0u;
        for (uint32_t j = 0u; j < k; ++j) {
            const AiPortalDist dj = read_sys_to_portal_time(graph, snap, dst_sys, j, dst_row);
            if (dj.dist < ai_rva::kInfDist && dj.dist <= best_d) {
                act_j[m] = j;
                act_d[m] = dj.dist;
                act_h[m] = dj.hops;
                ++m;
            }
        }
        const AiPortalDist* dp_t = snap.dp_time.data();
        for (uint32_t i = 0u; i < k; ++i) {
            const AiPortalDist si = read_sys_to_portal_time(graph, snap, src_sys, i, src_row);
            if (si.dist >= ai_rva::kInfDist || si.dist > best_d) continue;
            const AiPortalDist* row_i = &dp_t[static_cast<size_t>(i) * k];
            for (uint32_t a = 0u; a < m; ++a) {
                const uint32_t j = act_j[a];
                const int64_t dij = row_i[j].dist;
                if (dij >= ai_rva::kInfDist) continue;
                const int64_t  cd = si.dist + dij + act_d[a];
                const uint32_t ch = si.hops + row_i[j].hops + act_h[a];
                if (lex_less(cd, ch, best_d, best_h)) {
                    best_d = cd;
                    best_h = ch;
                }
            }
        }
    }

    if (best_d >= ai_rva::kInfDist || best_h >= ai_rva::kUnreachableHops) {
        return { ai_rva::kUnreachableDist, ai_rva::kUnreachableHops, 0u, 0u };
    }
    return { best_d, static_cast<uint16_t>(best_h), 0u, 0u };
}

AiDistResult query_portal_hops(
    const GalaxyPortalGraph&     graph,
    const CountryPortalSnapshot& snap,
    int32_t                      src_sys,
    int32_t                      dst_sys,
    AiThreadCache*               tls_cache,
    uint64_t                     tls_cache_gen)
{
    if (src_sys == dst_sys) {
        return { 0LL, 0u, 0u, 0u };
    }

    uint32_t best_h = static_cast<uint32_t>(graph.hyperlane_hop(src_sys, dst_sys));
    const uint32_t k = snap.k;
    if (k == 0u) {
        if (best_h >= ai_rva::kUnreachableHops) {
            return { ai_rva::kUnreachableDist, ai_rva::kUnreachableHops, 0u, 0u };
        }
        return { static_cast<int64_t>(best_h) * ai_rva::kFixedOne, static_cast<uint16_t>(best_h), 0u, 0u };
    }

    const uint32_t g_cnt = graph.num_global_portals;
    const uint16_t* src_row = (g_cnt > 0u)
        ? &graph.sys_to_portal_hop[static_cast<size_t>(src_sys) * static_cast<size_t>(g_cnt)]
        : nullptr;

    AiDstCacheSlot* slot = nullptr;
    if (tls_cache) {
        for (size_t s = 0u; s < AiThreadCache::kSlots; ++s) {
            AiDstCacheSlot& cand = tls_cache->slots[s];
            if (cand.snap == &snap && cand.gen == tls_cache_gen && cand.dst == dst_sys && cand.mode == 1u) {
                slot = &cand;
                ++tls_cache->dst_cache_hits;
                break;
            }
        }
        if (!slot) {
            ++tls_cache->dst_cache_misses;
            slot = &tls_cache->slots[(tls_cache->next_evict++) & (AiThreadCache::kSlots - 1u)];
            const uint16_t* dst_row = (g_cnt > 0u)
                ? &graph.sys_to_portal_hop[static_cast<size_t>(dst_sys) * static_cast<size_t>(g_cnt)]
                : nullptr;

            uint32_t act_j[kAiMaxPortalSystems];
            uint32_t act_h[kAiMaxPortalSystems];
            uint32_t m = 0u;
            for (uint32_t j = 0u; j < k; ++j) {
                const uint16_t hj = read_sys_to_portal_hop(graph, snap, dst_sys, j, dst_row);
                if (hj < ai_rva::kUnreachableHops) {
                    act_j[m] = j;
                    act_h[m] = hj;
                    ++m;
                }
            }

            const uint16_t* dp_h = snap.dp_hop.data();
            for (uint32_t i = 0u; i < k; ++i) {
                uint32_t mh = ai_rva::kUnreachableHops;
                const uint16_t* row_i = &dp_h[static_cast<size_t>(i) * k];
                for (uint32_t a = 0u; a < m; ++a) {
                    const uint16_t hij = row_i[act_j[a]];
                    if (hij >= ai_rva::kUnreachableHops) continue;
                    const uint32_t ch = static_cast<uint32_t>(hij) + act_h[a];
                    if (ch < mh) {
                        mh = ch;
                    }
                }
                slot->hops[i] = (mh < ai_rva::kUnreachableHops) ? static_cast<uint16_t>(mh) : ai_rva::kUnreachableHops;
            }
            slot->snap = &snap;
            slot->gen  = tls_cache_gen;
            slot->dst  = dst_sys;
            slot->k    = k;
            slot->mode = 1u;
        }

        const uint16_t* th = slot->hops;
        for (uint32_t i = 0u; i < k; ++i) {
            const uint32_t ti = static_cast<uint32_t>(th[i]);
            if (ti >= best_h) continue;
            const uint16_t si = read_sys_to_portal_hop(graph, snap, src_sys, i, src_row);
            if (si >= ai_rva::kUnreachableHops) continue;
            const uint32_t ch = static_cast<uint32_t>(si) + ti;
            if (ch < best_h) {
                best_h = ch;
            }
        }
    } else {
        const uint16_t* dst_row = (g_cnt > 0u)
            ? &graph.sys_to_portal_hop[static_cast<size_t>(dst_sys) * static_cast<size_t>(g_cnt)]
            : nullptr;
        uint32_t act_j[kAiMaxPortalSystems];
        uint32_t act_h[kAiMaxPortalSystems];
        uint32_t m = 0u;
        for (uint32_t j = 0u; j < k; ++j) {
            const uint16_t hj = read_sys_to_portal_hop(graph, snap, dst_sys, j, dst_row);
            if (hj < best_h) {
                act_j[m] = j;
                act_h[m] = hj;
                ++m;
            }
        }
        const uint16_t* dp_h = snap.dp_hop.data();
        for (uint32_t i = 0u; i < k; ++i) {
            const uint16_t si = read_sys_to_portal_hop(graph, snap, src_sys, i, src_row);
            if (si >= best_h) continue;
            const uint16_t* row_i = &dp_h[static_cast<size_t>(i) * k];
            for (uint32_t a = 0u; a < m; ++a) {
                const uint16_t hij = row_i[act_j[a]];
                if (hij >= ai_rva::kUnreachableHops) continue;
                const uint32_t ch = static_cast<uint32_t>(si) + static_cast<uint32_t>(hij) + act_h[a];
                if (ch < best_h) {
                    best_h = ch;
                }
            }
        }
    }

    if (best_h >= ai_rva::kUnreachableHops) {
        return { ai_rva::kUnreachableDist, ai_rva::kUnreachableHops, 0u, 0u };
    }
    return { static_cast<int64_t>(best_h) * ai_rva::kFixedOne, static_cast<uint16_t>(best_h), 0u, 0u };
}

void compute_lpt_order(const uint64_t* weights, int32_t count, int32_t* out_order) {
    if (!out_order || count <= 0) {
        return;
    }
    for (int32_t i = 0; i < count; ++i) {
        out_order[i] = i;
    }
    if (!weights || count < 2) {
        return;
    }
    std::sort(out_order, out_order + count, [weights](int32_t a, int32_t b) {
        if (weights[a] != weights[b]) {
            return weights[a] > weights[b];
        }
        return a < b;
    });
}

uint64_t parse_ai_verify_limit(const wchar_t* value) {
    if (!value || value[0] == L'\0') {
        return 0u;
    }
    if (_wcsicmp(value, L"0") == 0 || _wcsicmp(value, L"false") == 0 || _wcsicmp(value, L"off") == 0) {
        return 0u;
    }
    if (_wcsicmp(value, L"all") == 0) {
        return UINT64_MAX;
    }
    if (_wcsicmp(value, L"1") == 0 || _wcsicmp(value, L"true") == 0 || _wcsicmp(value, L"on") == 0) {
        return 256u;
    }
    wchar_t* endp = nullptr;
    unsigned long long parsed = std::wcstoull(value, &endp, 10);
    if (endp == value) {
        return 0u;
    }
    return static_cast<uint64_t>(parsed);
}

size_t get_ai_verify_table(const AiHookVerifyEntry** out_entries) {
    if (out_entries) {
        *out_entries = kAiVerifyTable;
    }
    return sizeof(kAiVerifyTable) / sizeof(kAiVerifyTable[0]);
}

// ============================================================================
// Production Runtime State & Detours
// ============================================================================
namespace {

using GetBypassDistFn        = AiDistResult*(__fastcall*)(void* country, AiDistResult* out, void* src, void* dst);
using ComputeNearestBypassFn = void(__fastcall*)(void*, void*, void*);
using AiParallelTptNFn       = void(__fastcall*)(void** arr_ptr, int32_t begin, int32_t end, int32_t mode);
using AiParallelTpt1Fn       = void(__fastcall*)(void* pfor_ctx, void** arr_ptr);
using DiploParallelChunkFn   = void(__fastcall*)(void* ctx, void* range);

#pragma warning(push)
#pragma warning(disable: 4324)
struct alignas(64) CountryPortalSlot {
    SRWLOCK                              lock           = SRWLOCK_INIT;
    std::atomic<CountryPortalSnapshot*>  snap_standard  { nullptr };
    std::atomic<CountryPortalSnapshot*>  snap_always_bp { nullptr };
};

struct AiRuntimeState {
    bool      enabled          = false;
    bool      installed        = false;
    bool      bypass_dist_on   = false;
    bool      lpt_on           = false;
    bool      opinion_tls_on   = false;
    uintptr_t exe_base         = 0;
    uint32_t  physical_cores   = 0;
    MtLogFn   log_fn           = nullptr;
    int64_t   qpc_freq         = 1;
    uint32_t  hooks_ok         = 0;
    uint32_t  hooks_failed     = 0;

    // Win32 TLS for zero-contention per-thread AiThreadCache (no C++ thread_local!)
    DWORD          tls_idx      = TLS_OUT_OF_INDEXES;
    bool           fast_teb_tls = false;
    volatile LONG  thread_count = 0;
    AiThreadCache* threads      = nullptr;

    // Topology & immutable snapshot lifecycle
    std::atomic<uint64_t>           topology_epoch   { 1u };
    std::atomic<uint64_t>           ai_tick_gen      { 0u };
    std::atomic<uint32_t>           in_update_ai     { 0u };
    std::atomic<uint64_t>           tls_cache_gen    { 1u };
    std::atomic<GalaxyPortalGraph*> active_graph     { nullptr };
    SRWLOCK                         graph_build_lock = SRWLOCK_INIT;

    // Retired immutable snapshots freed ONLY at single-threaded UpdateAI entry or shutdown (0 UAF!)
    SRWLOCK                             retire_lock = SRWLOCK_INIT;
    std::vector<GalaxyPortalGraph*>     retired_graphs;
    std::vector<CountryPortalSnapshot*> retired_country_snaps;

    CountryPortalSlot country_slots[kMaxCountrySlots];

    // Global telemetry (updated on rare slow paths)
    std::atomic<uint64_t> graph_builds            { 0u };
    std::atomic<int64_t>  graph_build_qpc_total   { 0 };
    std::atomic<uint32_t> last_num_nodes          { 0u };
    std::atomic<uint32_t> last_num_global_portals { 0u };
    std::atomic<uint64_t> country_matrix_builds   { 0u };
    std::atomic<uint64_t> lpt_dispatches          { 0u };
    std::atomic<uint64_t> lpt_countries_sorted    { 0u };

    // Shadow verification (MTS_AI_VERIFY)
    uint64_t              verify_limit      = 0u;
    std::atomic<uint64_t> verify_checked    { 0u };
    std::atomic<uint64_t> verify_mismatches { 0u };
    std::atomic<uint32_t> verify_logged     { 0u };

    // Original trampolines
    GetBypassDistFn        orig_dist_weighted  = nullptr;
    GetBypassDistFn        orig_dist_hops      = nullptr;
    GetBypassDistFn        orig_dist_alwaysbp  = nullptr;
    ComputeNearestBypassFn orig_nearest_bypass = nullptr;
    AiParallelTptNFn       orig_ai_tptn        = nullptr;
    AiParallelTpt1Fn       orig_ai_tpt1        = nullptr;
    DiploParallelChunkFn   orig_diplo_chunk    = nullptr;
};
#pragma warning(pop)

AiRuntimeState g_ai{};

static inline AiThreadCache* get_ai_tls_fast() {
    if (g_ai.fast_teb_tls) {
        return reinterpret_cast<AiThreadCache*>(
            __readgsqword(static_cast<unsigned long>(kTebTlsSlotsOffset + g_ai.tls_idx * 8u)));
    }
    if (g_ai.tls_idx == TLS_OUT_OF_INDEXES) {
        return nullptr;
    }
    const DWORD gle = GetLastError();
    auto* tc = static_cast<AiThreadCache*>(TlsGetValue(g_ai.tls_idx));
    SetLastError(gle);
    return tc;
}

static AiThreadCache* get_or_alloc_ai_tls() {
    AiThreadCache* tc = get_ai_tls_fast();
    if (tc) {
        return tc;
    }
    if (g_ai.tls_idx == TLS_OUT_OF_INDEXES || !g_ai.threads) {
        return nullptr;
    }
    const DWORD gle = GetLastError();
    const LONG idx = InterlockedIncrement(&g_ai.thread_count) - 1;
    if (idx < 0 || static_cast<uint32_t>(idx) >= kMaxAiThreads) {
        SetLastError(gle);
        return nullptr;
    }
    tc = &g_ai.threads[idx];
    TlsSetValue(g_ai.tls_idx, tc);
    SetLastError(gle);
    return tc;
}

static inline const uint8_t* lookup_pool_entity(
    const uint8_t* pool,
    uint32_t       handle,
    size_t         entity_handle_offset,
    const uint8_t* null_sentinel)
{
    if (!pool) {
        return nullptr;
    }
    const uint32_t idx = handle & 0x00FFFFFFu;
    const uint32_t cap = *reinterpret_cast<const uint32_t*>(pool + ai_rva::kPoolCapacityOffset);
    if (idx >= cap) {
        return nullptr;
    }
    const uint8_t* slots = *reinterpret_cast<const uint8_t* const*>(pool + ai_rva::kPoolSlotsOffset);
    if (!slots) {
        return nullptr;
    }
    const uint8_t* ent = *reinterpret_cast<const uint8_t* const*>(slots + static_cast<size_t>(idx) * 16u + 8u);
    if (!ent || ent == null_sentinel) {
        return nullptr;
    }
    if (*reinterpret_cast<const uint32_t*>(ent + entity_handle_offset) != handle) {
        return nullptr;
    }
    return ent;
}

static inline bool is_valid_gal_obj_ptr(
    const uint8_t* gal_pool,
    const uint8_t* null_gal,
    const uint8_t* sys_ptr,
    int32_t        num_nodes,
    int32_t*       out_idx)
{
    if (!gal_pool || !sys_ptr || sys_ptr == null_gal) {
        return false;
    }
    const uint32_t handle = *reinterpret_cast<const uint32_t*>(sys_ptr + ai_rva::kGalObjHandleOffset);
    const uint32_t idx    = handle & 0x00FFFFFFu;
    if (idx >= static_cast<uint32_t>(num_nodes)) {
        return false;
    }
    const uint8_t* resolved = lookup_pool_entity(gal_pool, handle, ai_rva::kGalObjHandleOffset, null_gal);
    if (resolved != sys_ptr) {
        return false;
    }
    *out_idx = static_cast<int32_t>(idx);
    return true;
}

static bool extract_stellaris_hyperlane_input(
    uintptr_t              exe_base,
    int64_t*               out_base_cost,
    int64_t*               out_base_speed,
    AiHyperlaneGraphInput* out_input)
{
    const uint8_t* gal_pool = *reinterpret_cast<const uint8_t* const*>(exe_base + ai_rva::kGalacticObjectPoolPtr);
    const uint8_t* null_gal = *reinterpret_cast<const uint8_t* const*>(exe_base + ai_rva::kNullGalacticObjectPtr);
    const uint8_t* bp_pool  = *reinterpret_cast<const uint8_t* const*>(exe_base + ai_rva::kBypassPoolPtr);
    const uint8_t* null_bp  = *reinterpret_cast<const uint8_t* const*>(exe_base + ai_rva::kNullBypassPtr);
    if (!gal_pool) {
        return false;
    }

    const uint32_t cap    = *reinterpret_cast<const uint32_t*>(gal_pool + ai_rva::kPoolCapacityOffset);
    const int32_t  max_id = *reinterpret_cast<const int32_t*>(gal_pool + ai_rva::kPoolMaxIdOffset);
    const int32_t  n      = max_id + 1;
    if (n <= 0 || n > kAiMaxApspNodes || static_cast<uint32_t>(n) > cap) {
        return false;
    }
    const uint8_t* slots = *reinterpret_cast<const uint8_t* const*>(gal_pool + ai_rva::kPoolSlotsOffset);
    if (!slots) {
        return false;
    }

    const int64_t base_cost  = *reinterpret_cast<const int64_t*>(exe_base + ai_rva::kHyperlaneBaseCostPtr);
    const int64_t base_speed = *reinterpret_cast<const int64_t*>(exe_base + ai_rva::kHyperlaneBaseSpeedPtr);
    *out_base_cost  = base_cost;
    *out_base_speed = base_speed;

    out_input->num_nodes = n;
    out_input->row_ptr.assign(static_cast<size_t>(n) + 1u, 0u);
    out_input->edges.clear();
    out_input->global_portal_sys.clear();
    out_input->is_symmetric = false;

    std::vector<uint8_t> has_portal(static_cast<size_t>(n), 0u);
    std::vector<AiCsrEdge> tmp_edges;
    tmp_edges.reserve(16u);

    for (int32_t u = 0; u < n; ++u) {
        out_input->row_ptr[static_cast<size_t>(u)] = static_cast<uint32_t>(out_input->edges.size());
        const uint8_t* sys = *reinterpret_cast<const uint8_t* const*>(slots + static_cast<size_t>(u) * 16u + 8u);
        if (!sys || sys == null_gal) {
            continue;
        }
        const uint32_t sys_handle = *reinterpret_cast<const uint32_t*>(sys + ai_rva::kGalObjHandleOffset);
        if ((sys_handle & 0x00FFFFFFu) != static_cast<uint32_t>(u)) {
            continue;
        }

        // Collect hyperlanes
        const int32_t hcnt = *reinterpret_cast<const int32_t*>(sys + ai_rva::kGalObjHyperCntOffset);
        if (hcnt > 0) {
            const uint8_t* hdata = *reinterpret_cast<const uint8_t* const*>(sys + ai_rva::kGalObjHyperDataOffset);
            if (!hdata) {
                return false;
            }
            tmp_edges.clear();
            for (int32_t i = 0; i < hcnt; ++i) {
                const uint8_t* eptr   = hdata + static_cast<size_t>(i) * ai_rva::kHyperlaneStride;
                const uint32_t th     = *reinterpret_cast<const uint32_t*>(eptr + ai_rva::kHyperlaneTargetOffset);
                const uint32_t tidx   = th & 0x00FFFFFFu;
                if (tidx >= static_cast<uint32_t>(n) || tidx == static_cast<uint32_t>(u)) {
                    continue;
                }
                const uint8_t* tsys = lookup_pool_entity(gal_pool, th, ai_rva::kGalObjHandleOffset, null_gal);
                if (!tsys) {
                    continue;
                }
                const int64_t raw_w = *reinterpret_cast<const int64_t*>(eptr + ai_rva::kHyperlaneWeightOffset);
                const int64_t cost  = ai_calc_hyperlane_travel_cost(raw_w, base_cost, base_speed);
                if (cost <= 0LL) {
                    return false;
                }
                tmp_edges.push_back({ cost, tidx, 0u });
            }
            if (!tmp_edges.empty()) {
                std::sort(tmp_edges.begin(), tmp_edges.end(), [](const AiCsrEdge& a, const AiCsrEdge& b) {
                    if (a.to != b.to) return a.to < b.to;
                    return a.cost < b.cost;
                });
                size_t wpos = 0u;
                for (size_t r = 0u; r < tmp_edges.size(); ++r) {
                    if (wpos == 0u || tmp_edges[r].to != tmp_edges[wpos - 1u].to) {
                        tmp_edges[wpos++] = tmp_edges[r];
                    }
                }
                out_input->edges.insert(out_input->edges.end(), tmp_edges.begin(), tmp_edges.begin() + static_cast<ptrdiff_t>(wpos));
            }
        }

        // Collect portal systems (any system with >= 1 bypass or connected bypass destination)
        const int32_t bcnt = *reinterpret_cast<const int32_t*>(sys + ai_rva::kGalObjBpCntOffset);
        if (bcnt > 0) {
            has_portal[static_cast<size_t>(u)] = 1u;
            const uint32_t* bdata = *reinterpret_cast<const uint32_t* const*>(sys + ai_rva::kGalObjBpDataOffset);
            if (bdata && bp_pool) {
                for (int32_t bi = 0; bi < bcnt; ++bi) {
                    const uint8_t* bp = lookup_pool_entity(bp_pool, bdata[bi], ai_rva::kBypassHandleOffset, null_bp);
                    if (!bp) continue;
                    const int32_t ccnt = *reinterpret_cast<const int32_t*>(bp + ai_rva::kBypassConnCntOffset);
                    const uint32_t* cdata = *reinterpret_cast<const uint32_t* const*>(bp + ai_rva::kBypassConnDataOffset);
                    if (ccnt > 0 && cdata) {
                        for (int32_t ci = 0; ci < ccnt; ++ci) {
                            const uint8_t* dbp = lookup_pool_entity(bp_pool, cdata[ci], ai_rva::kBypassHandleOffset, null_bp);
                            if (!dbp) continue;
                            const uint32_t dsh = *reinterpret_cast<const uint32_t*>(dbp + ai_rva::kBypassSystemOffset);
                            const uint32_t dsi = dsh & 0x00FFFFFFu;
                            if (dsi < static_cast<uint32_t>(n)) {
                                has_portal[dsi] = 1u;
                            }
                        }
                    }
                }
            }
        }
    }
    out_input->row_ptr[static_cast<size_t>(n)] = static_cast<uint32_t>(out_input->edges.size());

    // Verify exact hyperlane symmetry (required for upper-triangular H_time/H_hop storage)
    for (int32_t u = 0; u < n; ++u) {
        const uint32_t eb = out_input->row_ptr[static_cast<size_t>(u)];
        const uint32_t ee = out_input->row_ptr[static_cast<size_t>(u) + 1u];
        for (uint32_t ei = eb; ei < ee; ++ei) {
            const uint32_t v = out_input->edges[ei].to;
            const int64_t  c = out_input->edges[ei].cost;
            const uint32_t vb = out_input->row_ptr[v];
            const uint32_t ve = out_input->row_ptr[v + 1u];
            // Sorted by .to -> binary search for reverse edge (v -> u)
            uint32_t lo = vb;
            uint32_t hi = ve;
            bool found = false;
            while (lo < hi) {
                const uint32_t mid = lo + ((hi - lo) >> 1u);
                const uint32_t mt  = out_input->edges[mid].to;
                if (mt == static_cast<uint32_t>(u)) {
                    found = (out_input->edges[mid].cost == c);
                    break;
                }
                if (mt < static_cast<uint32_t>(u)) lo = mid + 1u;
                else hi = mid;
            }
            if (!found) {
                return false;
            }
        }
    }

    out_input->is_symmetric = true;
    for (int32_t u = 0; u < n; ++u) {
        if (has_portal[static_cast<size_t>(u)]) {
            out_input->global_portal_sys.push_back(u);
        }
    }
    return true;
}

static GalaxyPortalGraph* get_or_build_active_graph() {
    const uint64_t    cur_epoch   = g_ai.topology_epoch.load(std::memory_order_acquire);
    const auto*       dm_base     = reinterpret_cast<const uint8_t*>(g_ai.exe_base + ai_rva::kGlobalDistMatrix);
    const void*       cur_dm_data = *reinterpret_cast<const void* const*>(dm_base + 0x08u);
    const int32_t     cur_dm_size = *reinterpret_cast<const int32_t*>(dm_base + 0x14u);
    const int64_t     cur_bcost   = *reinterpret_cast<const int64_t*>(g_ai.exe_base + ai_rva::kHyperlaneBaseCostPtr);
    const int64_t     cur_bspeed  = *reinterpret_cast<const int64_t*>(g_ai.exe_base + ai_rva::kHyperlaneBaseSpeedPtr);

    GalaxyPortalGraph* g = g_ai.active_graph.load(std::memory_order_acquire);
    if (g && g->epoch == cur_epoch &&
        g->dist_mat_data == cur_dm_data &&
        g->dist_mat_size == cur_dm_size &&
        g->base_cost_global == cur_bcost &&
        g->base_speed_global == cur_bspeed) {
        return g;
    }

    AcquireSRWLockExclusive(&g_ai.graph_build_lock);
    const uint64_t locked_epoch   = g_ai.topology_epoch.load(std::memory_order_acquire);
    const void*    locked_dm_data = *reinterpret_cast<const void* const*>(dm_base + 0x08u);
    const int32_t  locked_dm_size = *reinterpret_cast<const int32_t*>(dm_base + 0x14u);
    const int64_t  locked_bcost   = *reinterpret_cast<const int64_t*>(g_ai.exe_base + ai_rva::kHyperlaneBaseCostPtr);
    const int64_t  locked_bspeed  = *reinterpret_cast<const int64_t*>(g_ai.exe_base + ai_rva::kHyperlaneBaseSpeedPtr);

    g = g_ai.active_graph.load(std::memory_order_acquire);
    if (g && g->epoch == locked_epoch &&
        g->dist_mat_data == locked_dm_data &&
        g->dist_mat_size == locked_dm_size &&
        g->base_cost_global == locked_bcost &&
        g->base_speed_global == locked_bspeed) {
        ReleaseSRWLockExclusive(&g_ai.graph_build_lock);
        return g;
    }

    const int64_t t0 = read_qpc_i64();
    AiHyperlaneGraphInput input{};
    int64_t extracted_cost  = 0;
    int64_t extracted_speed = 0;
    if (!extract_stellaris_hyperlane_input(g_ai.exe_base, &extracted_cost, &extracted_speed, &input)) {
        ReleaseSRWLockExclusive(&g_ai.graph_build_lock);
        return nullptr;
    }

    auto* fresh = new GalaxyPortalGraph();
    fresh->epoch             = locked_epoch;
    fresh->dist_mat_data     = locked_dm_data;
    fresh->dist_mat_size     = locked_dm_size;
    fresh->base_cost_global  = extracted_cost;
    fresh->base_speed_global = extracted_speed;

    const uint32_t build_threads = (g_ai.physical_cores >= 2u) ? (std::min)(g_ai.physical_cores, 8u) : 1u;
    if (!build_galaxy_portal_graph(input, build_threads, fresh)) {
        delete fresh;
        ReleaseSRWLockExclusive(&g_ai.graph_build_lock);
        return nullptr;
    }

    const int64_t t1 = read_qpc_i64();
    GalaxyPortalGraph* prev = g_ai.active_graph.exchange(fresh, std::memory_order_acq_rel);
    if (prev) {
        AcquireSRWLockExclusive(&g_ai.retire_lock);
        g_ai.retired_graphs.push_back(prev);
        ReleaseSRWLockExclusive(&g_ai.retire_lock);
    }

    g_ai.graph_builds.fetch_add(1u, std::memory_order_relaxed);
    g_ai.graph_build_qpc_total.fetch_add(t1 - t0, std::memory_order_relaxed);
    g_ai.last_num_nodes.store(static_cast<uint32_t>(fresh->num_nodes), std::memory_order_relaxed);
    g_ai.last_num_global_portals.store(fresh->num_global_portals, std::memory_order_relaxed);

    if (g_ai.log_fn) {
        g_ai.log_fn("OPT_AI: built GalaxyPortalGraph epoch=%llu N=%d G=%u in %.2f ms (%u threads)",
                    static_cast<unsigned long long>(locked_epoch),
                    fresh->num_nodes,
                    fresh->num_global_portals,
                    qpc_elapsed_ms(t0, t1, g_ai.qpc_freq),
                    build_threads);
    }

    ReleaseSRWLockExclusive(&g_ai.graph_build_lock);
    return fresh;
}

static inline bool sys_contains_bypass(const uint8_t* sys, uint32_t bp_handle) {
    const int32_t bcnt = *reinterpret_cast<const int32_t*>(sys + ai_rva::kGalObjBpCntOffset);
    if (bcnt <= 0) {
        return false;
    }
    const uint32_t* bdata = *reinterpret_cast<const uint32_t* const*>(sys + ai_rva::kGalObjBpDataOffset);
    if (!bdata) {
        return false;
    }
    for (int32_t i = 0; i < bcnt; ++i) {
        if (bdata[i] == bp_handle) {
            return true;
        }
    }
    return false;
}

static inline bool sorted_array_contains(const uint32_t* data, int32_t count, uint32_t val) {
    if (!data || count <= 0) {
        return false;
    }
    return std::binary_search(data, data + count, val);
}

// Compute fast structural hash of a country's usable bypass graph (plus always-usable bypasses if requested).
static uint64_t compute_country_bypass_hash(
    uintptr_t      exe_base,
    uint64_t       graph_epoch,
    const uint8_t* country,
    bool           allow_always_flag)
{
    const uint32_t* ub_data = *reinterpret_cast<const uint32_t* const*>(country + ai_rva::kCountryUsableBpData);
    const int32_t   ub_cnt  = *reinterpret_cast<const int32_t*>(country + ai_rva::kCountryUsableBpCnt);
    const uint8_t*  bp_pool = *reinterpret_cast<const uint8_t* const*>(exe_base + ai_rva::kBypassPoolPtr);
    const uint8_t*  null_bp = *reinterpret_cast<const uint8_t* const*>(exe_base + ai_rva::kNullBypassPtr);

    uint64_t h = 14695981039346656037ULL;
    h = fnv1a_mix_u64(h, graph_epoch);
    h = fnv1a_mix_u64(h, static_cast<uint64_t>(ub_cnt));
    h = fnv1a_mix_u64(h, allow_always_flag ? 1ULL : 0ULL);

    auto hash_bp = [&](uint32_t bph) {
        h = fnv1a_mix_u64(h, bph);
        const uint8_t* bp = lookup_pool_entity(bp_pool, bph, ai_rva::kBypassHandleOffset, null_bp);
        if (!bp) return;
        const uint32_t sh   = *reinterpret_cast<const uint32_t*>(bp + ai_rva::kBypassSystemOffset);
        const uint8_t* type = *reinterpret_cast<const uint8_t* const*>(bp + ai_rva::kBypassTypePtrOffset);
        const int32_t  ccnt = *reinterpret_cast<const int32_t*>(bp + ai_rva::kBypassConnCntOffset);
        h = fnv1a_mix_u64(h, sh);
        h = fnv1a_mix_u64(h, static_cast<uint64_t>(ccnt));
        if (type) {
            const uint64_t tinfo =
                static_cast<uint64_t>(*reinterpret_cast<const uint32_t*>(type + ai_rva::kBpTypeWindupOffset)) |
                (static_cast<uint64_t>(*reinterpret_cast<const uint32_t*>(type + ai_rva::kBpTypeWinddownOffset)) << 32u);
            h = fnv1a_mix_u64(h, tinfo);
            if (allow_always_flag) {
                h = fnv1a_mix_u64(h, *reinterpret_cast<const uint8_t*>(type + ai_rva::kBpTypeAlwaysFlagOff));
            }
        }
        if (ccnt > 0) {
            const uint32_t* cdata = *reinterpret_cast<const uint32_t* const*>(bp + ai_rva::kBypassConnDataOffset);
            if (cdata) {
                uint64_t cxor = 0u;
                uint64_t csum = 0u;
                for (int32_t ci = 0; ci < ccnt; ++ci) {
                    cxor ^= cdata[ci];
                    csum += cdata[ci];
                }
                h = fnv1a_mix_u64(h, cxor ^ (csum << 17u));
            }
        }
    };

    if (ub_data && ub_cnt > 0) {
        for (int32_t i = 0; i < ub_cnt; ++i) {
            hash_bp(ub_data[i]);
        }
    }

    if (allow_always_flag) {
        const uint8_t* gs = *reinterpret_cast<const uint8_t* const*>(exe_base + ai_rva::kGameStatePtr);
        if (gs) {
            const uint32_t* all_bp  = *reinterpret_cast<const uint32_t* const*>(gs + ai_rva::kGameStateAllBpDataOff);
            const int32_t   all_cnt = *reinterpret_cast<const int32_t*>(gs + ai_rva::kGameStateAllBpCntOff);
            h = fnv1a_mix_u64(h, static_cast<uint64_t>(all_cnt));
            if (all_bp && all_cnt > 0) {
                for (int32_t i = 0; i < all_cnt; ++i) {
                    const uint8_t* bp = lookup_pool_entity(bp_pool, all_bp[i], ai_rva::kBypassHandleOffset, null_bp);
                    if (!bp) continue;
                    const uint8_t* type = *reinterpret_cast<const uint8_t* const*>(bp + ai_rva::kBypassTypePtrOffset);
                    if (type && *reinterpret_cast<const uint8_t*>(type + ai_rva::kBpTypeAlwaysFlagOff) != 0u) {
                        hash_bp(all_bp[i]);
                    }
                }
            }
        }
    }

    return h;
}

static bool extract_country_bypass_edges(
    uintptr_t                          exe_base,
    const GalaxyPortalGraph&           graph,
    const uint8_t*                     country,
    bool                               allow_always_flag,
    std::vector<AiDirectedBypassEdge>* out_edges)
{
    out_edges->clear();

    const uint8_t* gal_pool = *reinterpret_cast<const uint8_t* const*>(exe_base + ai_rva::kGalacticObjectPoolPtr);
    const uint8_t* null_gal = *reinterpret_cast<const uint8_t* const*>(exe_base + ai_rva::kNullGalacticObjectPtr);
    const uint8_t* bp_pool  = *reinterpret_cast<const uint8_t* const*>(exe_base + ai_rva::kBypassPoolPtr);
    const uint8_t* null_bp  = *reinterpret_cast<const uint8_t* const*>(exe_base + ai_rva::kNullBypassPtr);
    if (!gal_pool || !bp_pool) {
        return false;
    }

    const uint32_t* ub_data = *reinterpret_cast<const uint32_t* const*>(country + ai_rva::kCountryUsableBpData);
    const int32_t   ub_cnt  = *reinterpret_cast<const int32_t*>(country + ai_rva::kCountryUsableBpCnt);
    if (!ub_data || ub_cnt <= 0) {
        return true;
    }

    // Confirm usable_bypasses is sorted (vanilla sorts in 0x00826c60); copy+sort only if somehow unsorted
    const uint32_t* sorted_ub = ub_data;
    std::vector<uint32_t> local_ub;
    if (!std::is_sorted(ub_data, ub_data + ub_cnt)) {
        local_ub.assign(ub_data, ub_data + ub_cnt);
        std::sort(local_ub.begin(), local_ub.end());
        sorted_ub = local_ub.data();
    }

    const int32_t n = graph.num_nodes;

    auto emit_from_src_bp = [&](uint32_t src_bph, bool force_always) {
        const uint8_t* src_bp = lookup_pool_entity(bp_pool, src_bph, ai_rva::kBypassHandleOffset, null_bp);
        if (!src_bp) return;

        const uint32_t src_sys_h = *reinterpret_cast<const uint32_t*>(src_bp + ai_rva::kBypassSystemOffset);
        const uint32_t src_idx   = src_sys_h & 0x00FFFFFFu;
        if (src_idx >= static_cast<uint32_t>(n)) return;
        const uint8_t* src_sys = lookup_pool_entity(gal_pool, src_sys_h, ai_rva::kGalObjHandleOffset, null_gal);
        if (!src_sys || !sys_contains_bypass(src_sys, src_bph)) return;

        const int32_t ccnt = *reinterpret_cast<const int32_t*>(src_bp + ai_rva::kBypassConnCntOffset);
        const uint32_t* cdata = *reinterpret_cast<const uint32_t* const*>(src_bp + ai_rva::kBypassConnDataOffset);
        if (ccnt <= 0 || !cdata) return;

        for (int32_t ci = 0; ci < ccnt; ++ci) {
            const uint32_t dst_bph = cdata[ci];
            if (!force_always && !sorted_array_contains(sorted_ub, ub_cnt, dst_bph)) {
                continue;
            }
            const uint8_t* dst_bp = lookup_pool_entity(bp_pool, dst_bph, ai_rva::kBypassHandleOffset, null_bp);
            if (!dst_bp) continue;

            const uint32_t dst_sys_h = *reinterpret_cast<const uint32_t*>(dst_bp + ai_rva::kBypassSystemOffset);
            const uint32_t dst_idx   = dst_sys_h & 0x00FFFFFFu;
            if (dst_idx >= static_cast<uint32_t>(n) || dst_idx == src_idx) continue;
            const uint8_t* dst_sys = lookup_pool_entity(gal_pool, dst_sys_h, ai_rva::kGalObjHandleOffset, null_gal);
            if (!dst_sys) continue;

            int64_t w_cost = ai_rva::kFixedOne;
            const uint8_t* dst_type = *reinterpret_cast<const uint8_t* const*>(dst_bp + ai_rva::kBypassTypePtrOffset);
            if (dst_type) {
                const int32_t windup   = *reinterpret_cast<const int32_t*>(dst_type + ai_rva::kBpTypeWindupOffset);
                const int32_t winddown = *reinterpret_cast<const int32_t*>(dst_type + ai_rva::kBpTypeWinddownOffset);
                w_cost = ai_calc_bypass_travel_cost(windup, winddown);
            }
            out_edges->push_back({ static_cast<int32_t>(src_idx), static_cast<int32_t>(dst_idx), w_cost });
        }
    };

    if (!allow_always_flag) {
        for (int32_t i = 0; i < ub_cnt; ++i) {
            emit_from_src_bp(sorted_ub[i], false);
        }
    } else {
        const uint8_t* gs = *reinterpret_cast<const uint8_t* const*>(exe_base + ai_rva::kGameStatePtr);
        if (!gs) {
            return false;
        }
        const uint32_t* all_bp  = *reinterpret_cast<const uint32_t* const*>(gs + ai_rva::kGameStateAllBpDataOff);
        const int32_t   all_cnt = *reinterpret_cast<const int32_t*>(gs + ai_rva::kGameStateAllBpCntOff);
        if (!all_bp || all_cnt <= 0) {
            return true;
        }
        for (int32_t i = 0; i < all_cnt; ++i) {
            const uint32_t bph = all_bp[i];
            const uint8_t* bp  = lookup_pool_entity(bp_pool, bph, ai_rva::kBypassHandleOffset, null_bp);
            if (!bp) continue;
            const uint8_t* type = *reinterpret_cast<const uint8_t* const*>(bp + ai_rva::kBypassTypePtrOffset);
            const bool is_always = (type != nullptr) &&
                                   (*reinterpret_cast<const uint8_t*>(type + ai_rva::kBpTypeAlwaysFlagOff) != 0u);
            if (is_always) {
                emit_from_src_bp(bph, true);
            } else if (sorted_array_contains(sorted_ub, ub_cnt, bph)) {
                emit_from_src_bp(bph, false);
            }
        }
    }

    return true;
}

static CountryPortalSnapshot* get_or_build_country_snapshot(
    const GalaxyPortalGraph& graph,
    const uint8_t*           country,
    bool                     allow_always_flag)
{
    const uint32_t cid = *reinterpret_cast<const uint32_t*>(country + ai_rva::kCountryHandleOffset) & 0x00FFFFFFu;
    if (cid >= kMaxCountrySlots) {
        return nullptr;
    }

    CountryPortalSlot& slot = g_ai.country_slots[cid];
    auto& atomic_ptr = allow_always_flag ? slot.snap_always_bp : slot.snap_standard;

    const bool     in_ai     = (g_ai.in_update_ai.load(std::memory_order_acquire) != 0u);
    const uint64_t cur_tgen  = in_ai ? g_ai.ai_tick_gen.load(std::memory_order_acquire) : 0u;

    // Ultra-fast path inside UpdateAI (game state frozen -> 0 locks, 0 hashing!)
    CountryPortalSnapshot* cur = atomic_ptr.load(std::memory_order_acquire);
    if (cur && cur->graph_epoch == graph.epoch && in_ai &&
        cur->ai_tick_gen.load(std::memory_order_relaxed) == cur_tgen) {
        return cur;
    }

    // Validate bypass hash (once per country per UpdateAI tick, or per call outside UpdateAI)
    const uint64_t bhash = compute_country_bypass_hash(g_ai.exe_base, graph.epoch, country, allow_always_flag);
    if (cur && cur->graph_epoch == graph.epoch && cur->bypass_hash == bhash) {
        if (in_ai) {
            cur->ai_tick_gen.store(cur_tgen, std::memory_order_relaxed);
        }
        return cur;
    }

    // Slow path (only when country's usable bypasses changed!): rebuild k x k portal matrix
    AcquireSRWLockExclusive(&slot.lock);
    cur = atomic_ptr.load(std::memory_order_acquire);
    if (cur && cur->graph_epoch == graph.epoch && cur->bypass_hash == bhash) {
        if (in_ai) {
            cur->ai_tick_gen.store(cur_tgen, std::memory_order_relaxed);
        }
        ReleaseSRWLockExclusive(&slot.lock);
        return cur;
    }

    std::vector<AiDirectedBypassEdge> edges;
    if (!extract_country_bypass_edges(g_ai.exe_base, graph, country, allow_always_flag, &edges)) {
        ReleaseSRWLockExclusive(&slot.lock);
        return nullptr;
    }

    auto* fresh = new CountryPortalSnapshot();
    const bool build_weighted = !allow_always_flag;
    if (!build_country_portal_snapshot(graph, edges, build_weighted, fresh)) {
        delete fresh;
        ReleaseSRWLockExclusive(&slot.lock);
        return nullptr;
    }
    fresh->bypass_hash = bhash;
    fresh->ai_tick_gen.store(in_ai ? cur_tgen : 0u, std::memory_order_relaxed);

    CountryPortalSnapshot* prev = atomic_ptr.exchange(fresh, std::memory_order_acq_rel);
    if (prev) {
        AcquireSRWLockExclusive(&g_ai.retire_lock);
        g_ai.retired_country_snaps.push_back(prev);
        ReleaseSRWLockExclusive(&g_ai.retire_lock);
    }

    g_ai.country_matrix_builds.fetch_add(1u, std::memory_order_relaxed);
    ReleaseSRWLockExclusive(&slot.lock);
    return fresh;
}

static void gc_retired_snapshots_single_threaded() {
    // Called ONLY on the single main thread at UpdateAI entry (zero workers inside 0x00838d70/9060/9640!)
    AcquireSRWLockExclusive(&g_ai.retire_lock);
    const bool had_any = !g_ai.retired_graphs.empty() || !g_ai.retired_country_snaps.empty();
    if (had_any) {
        // Bump TLS cache generation so no thread ever matches a recycled snapshot pointer (zero ABA)
        g_ai.tls_cache_gen.fetch_add(1u, std::memory_order_acq_rel);
        for (GalaxyPortalGraph* p : g_ai.retired_graphs) {
            delete p;
        }
        g_ai.retired_graphs.clear();
        for (CountryPortalSnapshot* p : g_ai.retired_country_snaps) {
            delete p;
        }
        g_ai.retired_country_snaps.clear();
    }
    ReleaseSRWLockExclusive(&g_ai.retire_lock);
}

enum class BypassQueryMode : uint8_t {
    Weighted = 0, // 0x00838d70
    Hops     = 1, // 0x00839060
    AlwaysBp = 2  // 0x00839640
};

static AiDistResult* handle_bypass_dist_query(
    BypassQueryMode mode,
    GetBypassDistFn orig_fn,
    void*           country_v,
    AiDistResult*   out,
    void*           src_v,
    void*           dst_v)
{
    if (!country_v || !out || !src_v || !dst_v) {
        return orig_fn(country_v, out, src_v, dst_v);
    }

    const auto* country = static_cast<const uint8_t*>(country_v);
    AiThreadCache* tc = get_or_alloc_ai_tls();

    // Exact vanilla guard (0x00838d9c / 0x0083908c / 0x0083966c):
    // If country->usable_bypasses.size == 0, immediately return {-100000, 0xFFFF}!
    if (*reinterpret_cast<const int32_t*>(country + ai_rva::kCountryUsableBpCnt) == 0) {
        out->dist = ai_rva::kUnreachableDist;
        out->hops = ai_rva::kUnreachableHops;
        if (tc) ++tc->queries_zero_bypasses;
        return out;
    }

    const GalaxyPortalGraph* graph = get_or_build_active_graph();
    if (!graph) {
        if (tc) ++tc->queries_fallback;
        return orig_fn(country_v, out, src_v, dst_v);
    }

    const uint8_t* gal_pool = *reinterpret_cast<const uint8_t* const*>(g_ai.exe_base + ai_rva::kGalacticObjectPoolPtr);
    const uint8_t* null_gal = *reinterpret_cast<const uint8_t* const*>(g_ai.exe_base + ai_rva::kNullGalacticObjectPtr);

    int32_t src_idx = -1;
    int32_t dst_idx = -1;
    if (!is_valid_gal_obj_ptr(gal_pool, null_gal, static_cast<const uint8_t*>(src_v), graph->num_nodes, &src_idx) ||
        !is_valid_gal_obj_ptr(gal_pool, null_gal, static_cast<const uint8_t*>(dst_v), graph->num_nodes, &dst_idx)) {
        if (tc) ++tc->queries_fallback;
        return orig_fn(country_v, out, src_v, dst_v);
    }

    if (src_idx == dst_idx) {
        out->dist = 0LL;
        out->hops = 0u;
        if (tc) {
            if (mode == BypassQueryMode::Weighted) ++tc->queries_weighted_fast;
            else if (mode == BypassQueryMode::Hops) ++tc->queries_hops_fast;
            else ++tc->queries_alwaysbp_fast;
        }
        return out;
    }

    const bool allow_always = (mode == BypassQueryMode::AlwaysBp);
    const CountryPortalSnapshot* snap = get_or_build_country_snapshot(*graph, country, allow_always);
    if (!snap) {
        if (tc) ++tc->queries_fallback;
        return orig_fn(country_v, out, src_v, dst_v);
    }

    const uint64_t tgen = g_ai.tls_cache_gen.load(std::memory_order_acquire);
    AiDistResult fast_res{};
    if (mode == BypassQueryMode::Weighted) {
        fast_res = query_portal_weighted(*graph, *snap, src_idx, dst_idx, tc, tgen);
        if (tc) ++tc->queries_weighted_fast;
    } else {
        fast_res = query_portal_hops(*graph, *snap, src_idx, dst_idx, tc, tgen);
        if (tc) {
            if (mode == BypassQueryMode::Hops) ++tc->queries_hops_fast;
            else ++tc->queries_alwaysbp_fast;
        }
    }

    // Optional live shadow verification against vanilla orig_fn (MTS_AI_VERIFY)
    if (g_ai.verify_limit > 0u) {
        const uint64_t slot_n = g_ai.verify_checked.load(std::memory_order_relaxed);
        if (slot_n < g_ai.verify_limit) {
            const uint64_t claimed = g_ai.verify_checked.fetch_add(1u, std::memory_order_relaxed);
            if (claimed < g_ai.verify_limit) {
                AiDistResult van_res{};
                orig_fn(country_v, &van_res, src_v, dst_v);
                if (fast_res.dist != van_res.dist || fast_res.hops != van_res.hops) {
                    g_ai.verify_mismatches.fetch_add(1u, std::memory_order_relaxed);
                    const uint32_t log_id = g_ai.verify_logged.fetch_add(1u, std::memory_order_relaxed);
                    if (log_id < 16u && g_ai.log_fn) {
                        const uint32_t cid = *reinterpret_cast<const uint32_t*>(country + ai_rva::kCountryHandleOffset) & 0x00FFFFFFu;
                        g_ai.log_fn("OPT_AI VERIFY MISMATCH #%u mode=%u cid=%u src=%d dst=%d k=%u fast=(%lld,%u) van=(%lld,%u)",
                                    log_id + 1u,
                                    static_cast<unsigned>(mode),
                                    cid,
                                    src_idx,
                                    dst_idx,
                                    snap->k,
                                    static_cast<long long>(fast_res.dist),
                                    static_cast<unsigned>(fast_res.hops),
                                    static_cast<long long>(van_res.dist),
                                    static_cast<unsigned>(van_res.hops));
                    }
                }
            } else {
                g_ai.verify_checked.fetch_sub(1u, std::memory_order_relaxed);
            }
        }
    }

    out->dist = fast_res.dist;
    out->hops = fast_res.hops;
    return out;
}

static AiDistResult* __fastcall detour_get_bypass_dist_weighted(void* country, AiDistResult* out, void* src, void* dst) {
    return handle_bypass_dist_query(BypassQueryMode::Weighted, g_ai.orig_dist_weighted, country, out, src, dst);
}

static AiDistResult* __fastcall detour_get_bypass_dist_hops(void* country, AiDistResult* out, void* src, void* dst) {
    return handle_bypass_dist_query(BypassQueryMode::Hops, g_ai.orig_dist_hops, country, out, src, dst);
}

static AiDistResult* __fastcall detour_get_bypass_dist_alwaysbp(void* country, AiDistResult* out, void* src, void* dst) {
    return handle_bypass_dist_query(BypassQueryMode::AlwaysBp, g_ai.orig_dist_alwaysbp, country, out, src, dst);
}

static void __fastcall detour_compute_nearest_bypass(void* a1, void* a2, void* a3) {
    g_ai.topology_epoch.fetch_add(1u, std::memory_order_acq_rel);
    g_ai.orig_nearest_bypass(a1, a2, a3);
}

static uint64_t compute_ai_country_weight(uintptr_t exe_base, const void* ai_country_v) {
    if (!ai_country_v) {
        return 0u;
    }
    const auto* ai_c = static_cast<const uint8_t*>(ai_country_v);
    const uint32_t c_handle = *reinterpret_cast<const uint32_t*>(ai_c + ai_rva::kAiCountryHandleOffset);
    const uint8_t* c_pool   = *reinterpret_cast<const uint8_t* const*>(exe_base + ai_rva::kCountryPoolPtr);
    const uint8_t* null_c   = *reinterpret_cast<const uint8_t* const*>(exe_base + ai_rva::kNullCountryPtr);
    const uint8_t* c        = lookup_pool_entity(c_pool, c_handle, ai_rva::kCountryHandleOffset, null_c);
    if (!c) {
        return 0u;
    }

    int32_t colonies = *reinterpret_cast<const int32_t*>(c + ai_rva::kCountryColoniesCntOff);
    int32_t wars     = *reinterpret_cast<const int32_t*>(c + ai_rva::kCountryWarsCntOffset);
    int32_t fleets   = *reinterpret_cast<const int32_t*>(c + ai_rva::kCountryFleetsCntOff);
    int32_t bypasses = *reinterpret_cast<const int32_t*>(c + ai_rva::kCountryUsableBpCnt);

    if (colonies < 0 || colonies > 100000) colonies = 0;
    if (wars < 0 || wars > 10000)          wars     = 0;
    if (fleets < 0 || fleets > 200000)     fleets   = 0;
    if (bypasses < 0 || bypasses > 100000) bypasses = 0;

    uint64_t w = static_cast<uint64_t>(colonies) * 8ULL + static_cast<uint64_t>(fleets) * 4ULL;
    if (wars > 0) {
        w += 128ULL + static_cast<uint64_t>(fleets) * 4ULL;
    }
    if (bypasses > 0) {
        w += 32ULL;
    }
    return w;
}

static void __fastcall detour_ai_parallel_tptn(void** arr_ptr, int32_t begin, int32_t end, int32_t mode) {
    // Only manage outer UpdateAI lifecycle on non-reentrant main dispatch
    const uint32_t prev_depth = g_ai.in_update_ai.fetch_add(1u, std::memory_order_acq_rel);
    if (prev_depth == 0u) {
        gc_retired_snapshots_single_threaded();
        g_ai.ai_tick_gen.fetch_add(1u, std::memory_order_acq_rel);
    }

    if (g_ai.lpt_on && arr_ptr && *arr_ptr && begin == 0 && end >= 2 && end <= 4096) {
        auto* orig_arr = static_cast<void**>(*arr_ptr);
        std::vector<uint64_t> weights(static_cast<size_t>(end));
        std::vector<int32_t>  order(static_cast<size_t>(end));
        std::vector<void*>    sorted_arr(static_cast<size_t>(end));

        for (int32_t i = 0; i < end; ++i) {
            weights[static_cast<size_t>(i)] = compute_ai_country_weight(g_ai.exe_base, orig_arr[i]);
        }
        compute_lpt_order(weights.data(), end, order.data());
        for (int32_t i = 0; i < end; ++i) {
            sorted_arr[static_cast<size_t>(i)] = orig_arr[order[static_cast<size_t>(i)]];
        }

        g_ai.lpt_dispatches.fetch_add(1u, std::memory_order_relaxed);
        g_ai.lpt_countries_sorted.fetch_add(static_cast<uint64_t>(end), std::memory_order_relaxed);

        void* sorted_data = sorted_arr.data();
        g_ai.orig_ai_tptn(&sorted_data, 0, end, mode);
    } else {
        g_ai.orig_ai_tptn(arr_ptr, begin, end, mode);
    }

    g_ai.in_update_ai.fetch_sub(1u, std::memory_order_acq_rel);
}

static void __fastcall detour_ai_parallel_tpt1(void* pfor_ctx, void** arr_ptr) {
    const uint32_t prev_depth = g_ai.in_update_ai.fetch_add(1u, std::memory_order_acq_rel);
    if (prev_depth == 0u) {
        gc_retired_snapshots_single_threaded();
        g_ai.ai_tick_gen.fetch_add(1u, std::memory_order_acq_rel);
    }

    int32_t begin = 0;
    int32_t end   = 0;
    if (pfor_ctx) {
        const auto* ctx_bytes = static_cast<const uint8_t*>(pfor_ctx);
        begin = *reinterpret_cast<const int32_t*>(ctx_bytes + 0x0cu);
        end   = *reinterpret_cast<const int32_t*>(ctx_bytes + 0x10u);
    }

    if (g_ai.lpt_on && arr_ptr && *arr_ptr && begin == 0 && end >= 2 && end <= 4096) {
        auto* orig_arr = static_cast<void**>(*arr_ptr);
        std::vector<uint64_t> weights(static_cast<size_t>(end));
        std::vector<int32_t>  order(static_cast<size_t>(end));
        std::vector<void*>    sorted_arr(static_cast<size_t>(end));

        for (int32_t i = 0; i < end; ++i) {
            weights[static_cast<size_t>(i)] = compute_ai_country_weight(g_ai.exe_base, orig_arr[i]);
        }
        compute_lpt_order(weights.data(), end, order.data());
        for (int32_t i = 0; i < end; ++i) {
            sorted_arr[static_cast<size_t>(i)] = orig_arr[order[static_cast<size_t>(i)]];
        }

        g_ai.lpt_dispatches.fetch_add(1u, std::memory_order_relaxed);
        g_ai.lpt_countries_sorted.fetch_add(static_cast<uint64_t>(end), std::memory_order_relaxed);

        void* sorted_data = sorted_arr.data();
        g_ai.orig_ai_tpt1(pfor_ctx, &sorted_data);
    } else {
        g_ai.orig_ai_tpt1(pfor_ctx, arr_ptr);
    }

    g_ai.in_update_ai.fetch_sub(1u, std::memory_order_acq_rel);
}

static void __fastcall detour_diplo_parallel_chunk(void* ctx, void* range) {
    AiThreadCache* tc = get_or_alloc_ai_tls();
    if (tc) {
        ++tc->diplo_chunks_total;
    }

    void* global_cache = *reinterpret_cast<void* const volatile*>(g_ai.exe_base + ai_rva::kGlobalAiOpinionCache);
    if (!global_cache) {
        g_ai.orig_diplo_chunk(ctx, range);
        return;
    }

    const uint32_t exe_tls_idx = *reinterpret_cast<const uint32_t*>(g_ai.exe_base + ai_rva::kExeTlsIndex);
    const auto*    tls_array   = reinterpret_cast<const uintptr_t*>(__readgsqword(0x58));
    if (!tls_array) {
        g_ai.orig_diplo_chunk(ctx, range);
        return;
    }
    const uintptr_t tls_block = tls_array[exe_tls_idx];
    if (!tls_block) {
        g_ai.orig_diplo_chunk(ctx, range);
        return;
    }

    auto* init_flags = reinterpret_cast<uint32_t*>(tls_block + ai_rva::kTlsOpinionInitFlag);
    auto* use_global = reinterpret_cast<uint8_t*>(tls_block + ai_rva::kTlsOpinionUseGlobal);

    if ((*init_flags & 1u) == 0u) {
        *use_global = 0u;
        *init_flags |= 1u;
    }

    const uint8_t prev = *use_global;
    if (prev == 0u) {
        *use_global = 1u;
        if (tc) {
            ++tc->diplo_tls_propagated;
        }
        g_ai.orig_diplo_chunk(ctx, range);
        *use_global = prev;
    } else {
        g_ai.orig_diplo_chunk(ctx, range);
    }
}

} // namespace

// ============================================================================
// Module Lifecycle & Telemetry
// ============================================================================

AiStatsSnapshot get_opt_ai_stats() {
    AiStatsSnapshot s{};
    s.enabled                 = g_ai.enabled;
    s.installed               = g_ai.installed;
    s.bypass_dist_on          = g_ai.bypass_dist_on;
    s.lpt_on                  = g_ai.lpt_on;
    s.opinion_tls_on          = g_ai.opinion_tls_on;
    s.hooks_ok                = g_ai.hooks_ok;
    s.hooks_failed            = g_ai.hooks_failed;

    s.graph_builds            = g_ai.graph_builds.load(std::memory_order_relaxed);
    s.graph_build_total_ms    = qpc_elapsed_ms(0, g_ai.graph_build_qpc_total.load(std::memory_order_relaxed), g_ai.qpc_freq);
    s.last_num_nodes          = g_ai.last_num_nodes.load(std::memory_order_relaxed);
    s.last_num_global_portals = g_ai.last_num_global_portals.load(std::memory_order_relaxed);
    s.country_matrix_builds   = g_ai.country_matrix_builds.load(std::memory_order_relaxed);

    s.lpt_dispatches          = g_ai.lpt_dispatches.load(std::memory_order_relaxed);
    s.lpt_countries_sorted    = g_ai.lpt_countries_sorted.load(std::memory_order_relaxed);

    s.verify_limit            = g_ai.verify_limit;
    s.verify_checked          = g_ai.verify_checked.load(std::memory_order_relaxed);
    s.verify_mismatches       = g_ai.verify_mismatches.load(std::memory_order_relaxed);

    if (g_ai.threads) {
        const uint32_t nt = (std::min<uint32_t>)(
            static_cast<uint32_t>(InterlockedCompareExchange(const_cast<volatile LONG*>(&g_ai.thread_count), 0, 0)),
            kMaxAiThreads);
        for (uint32_t i = 0u; i < nt; ++i) {
            const AiThreadCache& tc = g_ai.threads[i];
            s.queries_weighted_fast += tc.queries_weighted_fast;
            s.queries_hops_fast     += tc.queries_hops_fast;
            s.queries_alwaysbp_fast += tc.queries_alwaysbp_fast;
            s.queries_zero_bypasses += tc.queries_zero_bypasses;
            s.queries_fallback      += tc.queries_fallback;
            s.dst_cache_hits        += tc.dst_cache_hits;
            s.dst_cache_misses      += tc.dst_cache_misses;
            s.diplo_chunks_total    += tc.diplo_chunks_total;
            s.diplo_tls_propagated  += tc.diplo_tls_propagated;
        }
    }
    return s;
}

OptModuleResult init_opt_ai(const MtContext& ctx) {
    OptModuleResult res{};
    res.name = "opt_ai";

    const bool master = mts_env_bool(L"MTS_OPT_AI", false);
    const bool bypass_on  = mts_env_bool(L"MTS_OPT_AI_BYPASSDIST", master);
    const bool lpt_on     = mts_env_bool(L"MTS_OPT_AI_LPT", master);
    const bool opinion_on = mts_env_bool(L"MTS_OPT_AI_OPINIONTLS", master);

    if (!master && !bypass_on && !lpt_on && !opinion_on) {
        res.enabled   = false;
        res.installed = false;
        std::snprintf(res.summary, sizeof(res.summary), "disabled (MTS_OPT_AI=0)");
        return res;
    }

    res.enabled          = true;
    g_ai.enabled         = true;
    g_ai.bypass_dist_on  = bypass_on;
    g_ai.lpt_on          = lpt_on;
    g_ai.opinion_tls_on  = opinion_on;
    g_ai.exe_base        = ctx.exe_base;
    g_ai.physical_cores  = ctx.physical_cores;
    g_ai.log_fn          = ctx.log_fn;
    g_ai.hooks_ok        = 0u;
    g_ai.hooks_failed    = 0u;

    LARGE_INTEGER freq{};
    QueryPerformanceFrequency(&freq);
    g_ai.qpc_freq = (freq.QuadPart > 0) ? freq.QuadPart : 1;

    wchar_t vbuf[64] = {};
    const DWORD vlen = GetEnvironmentVariableW(L"MTS_AI_VERIFY", vbuf, _countof(vbuf));
    g_ai.verify_limit = (vlen > 0 && vlen < _countof(vbuf)) ? parse_ai_verify_limit(vbuf) : 0u;

    // Allocate per-thread TLS cache pool
    g_ai.threads = static_cast<AiThreadCache*>(
        VirtualAlloc(nullptr, sizeof(AiThreadCache) * kMaxAiThreads, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
    if (g_ai.threads) {
        g_ai.tls_idx = TlsAlloc();
        if (g_ai.tls_idx != TLS_OUT_OF_INDEXES) {
            g_ai.fast_teb_tls = probe_fast_teb_tls(g_ai.tls_idx);
        }
    }

    auto install = [&](const char* name, uint32_t rva, void* detour, void** orig, const uint8_t* sig, size_t sig_len) {
        if (mts_install_detour(name, ctx.exe_base + rva, detour, orig, sig, sig_len)) {
            ++g_ai.hooks_ok;
        } else {
            ++g_ai.hooks_failed;
        }
    };

    if (bypass_on) {
        install("GetBypassDistWeighted", ai_rva::kGetBypassDistWeighted,
                reinterpret_cast<void*>(&detour_get_bypass_dist_weighted),
                reinterpret_cast<void**>(&g_ai.orig_dist_weighted),
                kSigGetBypassDistWeighted, sizeof(kSigGetBypassDistWeighted));
        install("GetBypassDistHops", ai_rva::kGetBypassDistHops,
                reinterpret_cast<void*>(&detour_get_bypass_dist_hops),
                reinterpret_cast<void**>(&g_ai.orig_dist_hops),
                kSigGetBypassDistHops, sizeof(kSigGetBypassDistHops));
        install("GetBypassDistAlwaysBp", ai_rva::kGetBypassDistAlwaysBp,
                reinterpret_cast<void*>(&detour_get_bypass_dist_alwaysbp),
                reinterpret_cast<void**>(&g_ai.orig_dist_alwaysbp),
                kSigGetBypassDistAlwaysBp, sizeof(kSigGetBypassDistAlwaysBp));
        install("ComputeNearestBypass", ai_rva::kComputeNearestBypass,
                reinterpret_cast<void*>(&detour_compute_nearest_bypass),
                reinterpret_cast<void**>(&g_ai.orig_nearest_bypass),
                kSigComputeNearestBypass, sizeof(kSigComputeNearestBypass));
    }

    // Install dispatch hooks whenever bypass_on (for ai_tick_gen + single-threaded GC) OR lpt_on!
    if (bypass_on || lpt_on) {
        install("AiParallelDispatchTptN", ai_rva::kAiParallelDispatchTptN,
                reinterpret_cast<void*>(&detour_ai_parallel_tptn),
                reinterpret_cast<void**>(&g_ai.orig_ai_tptn),
                kSigAiParallelDispatchTptN, sizeof(kSigAiParallelDispatchTptN));
        install("AiParallelDispatchTpt1", ai_rva::kAiParallelDispatchTpt1,
                reinterpret_cast<void*>(&detour_ai_parallel_tpt1),
                reinterpret_cast<void**>(&g_ai.orig_ai_tpt1),
                kSigAiParallelDispatchTpt1, sizeof(kSigAiParallelDispatchTpt1));
    }

    if (opinion_on) {
        install("DiploParallelChunk", ai_rva::kDiploParallelChunk,
                reinterpret_cast<void*>(&detour_diplo_parallel_chunk),
                reinterpret_cast<void**>(&g_ai.orig_diplo_chunk),
                kSigDiploParallelChunk, sizeof(kSigDiploParallelChunk));
    }

    g_ai.installed   = (g_ai.hooks_ok > 0u && g_ai.hooks_failed == 0u);
    res.installed    = g_ai.installed;
    res.hooks_ok     = g_ai.hooks_ok;
    res.hooks_failed = g_ai.hooks_failed;

    std::snprintf(
        res.summary,
        sizeof(res.summary),
        "bypassdist=%d lpt=%d opiniontls=%d verify=%llu fast_tls=%d",
        bypass_on ? 1 : 0,
        lpt_on ? 1 : 0,
        opinion_on ? 1 : 0,
        static_cast<unsigned long long>(g_ai.verify_limit),
        g_ai.fast_teb_tls ? 1 : 0);

    return res;
}

void shutdown_opt_ai(bool process_terminating) {
    if (!g_ai.enabled) {
        return;
    }
    if (!process_terminating) {
        GalaxyPortalGraph* g = g_ai.active_graph.exchange(nullptr, std::memory_order_acq_rel);
        delete g;
        for (uint32_t i = 0u; i < kMaxCountrySlots; ++i) {
            delete g_ai.country_slots[i].snap_standard.exchange(nullptr, std::memory_order_acq_rel);
            delete g_ai.country_slots[i].snap_always_bp.exchange(nullptr, std::memory_order_acq_rel);
        }
        gc_retired_snapshots_single_threaded();

        if (g_ai.tls_idx != TLS_OUT_OF_INDEXES) {
            TlsFree(g_ai.tls_idx);
            g_ai.tls_idx = TLS_OUT_OF_INDEXES;
        }
        if (g_ai.threads) {
            VirtualFree(g_ai.threads, 0, MEM_RELEASE);
            g_ai.threads = nullptr;
        }
    }
    g_ai.installed = false;
}

void append_opt_ai_json(char* buf, size_t buf_cap, size_t* pos) {
    const AiStatsSnapshot s = get_opt_ai_stats();
    if (!s.enabled) {
        mts_json_appendf(buf, buf_cap, pos, "{\"enabled\": false}");
        return;
    }
    mts_json_appendf(
        buf, buf_cap, pos,
        "{\"enabled\": true, \"installed\": %s, \"hooks_ok\": %u, \"hooks_failed\": %u, "
        "\"bypass_dist\": %s, \"lpt\": %s, \"opinion_tls\": %s, "
        "\"graph_builds\": %llu, \"graph_build_ms\": %.2f, \"last_nodes\": %u, \"last_global_portals\": %u, "
        "\"country_matrix_builds\": %llu, "
        "\"queries_weighted_fast\": %llu, \"queries_hops_fast\": %llu, \"queries_alwaysbp_fast\": %llu, "
        "\"queries_zero_bypasses\": %llu, \"queries_fallback\": %llu, "
        "\"dst_cache_hits\": %llu, \"dst_cache_misses\": %llu, "
        "\"lpt_dispatches\": %llu, \"lpt_countries_sorted\": %llu, "
        "\"diplo_chunks_total\": %llu, \"diplo_tls_propagated\": %llu, "
        "\"verify_limit\": %llu, \"verify_checked\": %llu, \"verify_mismatches\": %llu}",
        s.installed ? "true" : "false",
        s.hooks_ok,
        s.hooks_failed,
        s.bypass_dist_on ? "true" : "false",
        s.lpt_on ? "true" : "false",
        s.opinion_tls_on ? "true" : "false",
        static_cast<unsigned long long>(s.graph_builds),
        s.graph_build_total_ms,
        s.last_num_nodes,
        s.last_num_global_portals,
        static_cast<unsigned long long>(s.country_matrix_builds),
        static_cast<unsigned long long>(s.queries_weighted_fast),
        static_cast<unsigned long long>(s.queries_hops_fast),
        static_cast<unsigned long long>(s.queries_alwaysbp_fast),
        static_cast<unsigned long long>(s.queries_zero_bypasses),
        static_cast<unsigned long long>(s.queries_fallback),
        static_cast<unsigned long long>(s.dst_cache_hits),
        static_cast<unsigned long long>(s.dst_cache_misses),
        static_cast<unsigned long long>(s.lpt_dispatches),
        static_cast<unsigned long long>(s.lpt_countries_sorted),
        static_cast<unsigned long long>(s.diplo_chunks_total),
        static_cast<unsigned long long>(s.diplo_tls_propagated),
        static_cast<unsigned long long>(s.verify_limit),
        static_cast<unsigned long long>(s.verify_checked),
        static_cast<unsigned long long>(s.verify_mismatches));
}

} // namespace mts
