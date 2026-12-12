#include "../src/opt_ai.h"

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <queue>
#include <random>
#include <thread>
#include <vector>
#include <windows.h>

namespace {

int g_pass = 0;
int g_fail = 0;

void check_cond(bool cond, const char* msg) {
    if (cond) {
        ++g_pass;
    } else {
        ++g_fail;
        std::printf("  [FAIL] %s\n", msg);
    }
}

static inline double now_ms() {
    static LARGE_INTEGER freq = []() {
        LARGE_INTEGER f{};
        QueryPerformanceFrequency(&f);
        return f;
    }();
    LARGE_INTEGER t{};
    QueryPerformanceCounter(&t);
    return static_cast<double>(t.QuadPart) * 1000.0 / static_cast<double>(freq.QuadPart);
}

// Reference single-pair Dijkstra matching vanilla 0x00841cf0 / 0x008427c0 exactly.
mts::AiDistResult reference_dijkstra(
    const mts::AiHyperlaneGraphInput&             hgraph,
    const std::vector<mts::AiDirectedBypassEdge>& bypasses,
    int32_t                                       src,
    int32_t                                       dst,
    bool                                          weighted)
{
    const int32_t n = hgraph.num_nodes;
    if (src == dst) {
        return { 0LL, 0u, 0u, 0u };
    }
    std::vector<std::vector<std::pair<int32_t, int64_t>>> bp_adj(static_cast<size_t>(n));
    for (const auto& e : bypasses) {
        if (e.src_sys != e.dst_sys) {
            bp_adj[static_cast<size_t>(e.src_sys)].push_back(
                { e.dst_sys, weighted ? e.weighted_cost : mts::ai_rva::kFixedOne });
        }
    }

    std::vector<int64_t>  dist(static_cast<size_t>(n), mts::ai_rva::kInfDist);
    std::vector<uint32_t> hops(static_cast<size_t>(n), mts::ai_rva::kUnreachableHops);

    struct Node {
        int64_t  d;
        uint32_t h;
        int32_t  u;
        bool operator>(const Node& o) const {
            if (d != o.d) return d > o.d;
            return h > o.h;
        }
    };
    std::priority_queue<Node, std::vector<Node>, std::greater<Node>> pq;
    dist[static_cast<size_t>(src)] = 0LL;
    hops[static_cast<size_t>(src)] = 0u;
    pq.push({ 0LL, 0u, src });

    while (!pq.empty()) {
        const Node cur = pq.top();
        pq.pop();
        if (cur.d != dist[static_cast<size_t>(cur.u)] || cur.h != hops[static_cast<size_t>(cur.u)]) {
            continue;
        }
        if (cur.u == dst) {
            return { cur.d, static_cast<uint16_t>(cur.h), 0u, 0u };
        }
        const uint32_t eb = hgraph.row_ptr[static_cast<size_t>(cur.u)];
        const uint32_t ee = hgraph.row_ptr[static_cast<size_t>(cur.u) + 1u];
        for (uint32_t ei = eb; ei < ee; ++ei) {
            const int32_t  v  = static_cast<int32_t>(hgraph.edges[ei].to);
            const int64_t  nd = cur.d + (weighted ? hgraph.edges[ei].cost : mts::ai_rva::kFixedOne);
            const uint32_t nh = cur.h + 1u;
            if (nd < dist[static_cast<size_t>(v)] || (nd == dist[static_cast<size_t>(v)] && nh < hops[static_cast<size_t>(v)])) {
                dist[static_cast<size_t>(v)] = nd;
                hops[static_cast<size_t>(v)] = nh;
                pq.push({ nd, nh, v });
            }
        }
        for (const auto& be : bp_adj[static_cast<size_t>(cur.u)]) {
            const int32_t  v  = be.first;
            const int64_t  nd = cur.d + be.second;
            const uint32_t nh = cur.h + 1u;
            if (nd < dist[static_cast<size_t>(v)] || (nd == dist[static_cast<size_t>(v)] && nh < hops[static_cast<size_t>(v)])) {
                dist[static_cast<size_t>(v)] = nd;
                hops[static_cast<size_t>(v)] = nh;
                pq.push({ nd, nh, v });
            }
        }
    }

    return { mts::ai_rva::kUnreachableDist, mts::ai_rva::kUnreachableHops, 0u, 0u };
}

// Convert RVA to file offset in PE64 binary
bool read_pe_rva(const char* exe_path, uint32_t rva, uint8_t* out_buf, size_t len) {
    std::ifstream f(exe_path, std::ios::binary);
    if (!f) return false;

    IMAGE_DOS_HEADER dos{};
    f.read(reinterpret_cast<char*>(&dos), sizeof(dos));
    if (dos.e_magic != IMAGE_DOS_SIGNATURE) return false;

    f.seekg(dos.e_lfanew, std::ios::beg);
    IMAGE_NT_HEADERS64 nt{};
    f.read(reinterpret_cast<char*>(&nt), sizeof(nt));
    if (nt.Signature != IMAGE_NT_SIGNATURE) return false;

    for (WORD i = 0; i < nt.FileHeader.NumberOfSections; ++i) {
        IMAGE_SECTION_HEADER sec{};
        f.read(reinterpret_cast<char*>(&sec), sizeof(sec));
        if (rva >= sec.VirtualAddress && rva + len <= sec.VirtualAddress + sec.SizeOfRawData) {
            const uint32_t file_off = sec.PointerToRawData + (rva - sec.VirtualAddress);
            f.seekg(file_off, std::ios::beg);
            f.read(reinterpret_cast<char*>(out_buf), static_cast<std::streamsize>(len));
            return static_cast<bool>(f);
        }
    }
    return false;
}

void test1_pe_signatures() {
    std::printf("[Test 1] Verifying 7 opt_ai 12-byte prologues against stellaris.exe...\n");
    const char* exe_path = "D:\\SteamLibrary\\steamapps\\common\\Stellaris_4.6.2\\stellaris.exe";
    const mts::AiHookVerifyEntry* entries = nullptr;
    const size_t count = mts::get_ai_verify_table(&entries);
    check_cond(count == 7u && entries != nullptr, "kAiVerifyTable has 7 entries");

    {
        std::ifstream f(exe_path, std::ios::binary);
        if (!f.good()) {
            exe_path = "D:\\SteamLibrary\\steamapps\\common\\Stellaris\\stellaris.exe";
            f.clear();
            f.open(exe_path, std::ios::binary);
        }
        if (!f.good()) {
            std::printf("  [SKIP] stellaris.exe not found at %s\n", exe_path);
            return;
        }
    }

    for (size_t i = 0; i < count; ++i) {
        uint8_t actual[32] = {};
        const bool ok_read = read_pe_rva(exe_path, entries[i].rva, actual, entries[i].len);
        const bool ok_cmp  = ok_read && (std::memcmp(actual, entries[i].expected_bytes, entries[i].len) == 0);
        if (!ok_cmp) {
            std::printf("  [FAIL] Sig mismatch for %s @ 0x%08x\n", entries[i].name, entries[i].rva);
        }
        check_cond(ok_cmp, entries[i].name);
    }
}

void test2_fixed_point_costs() {
    std::printf("[Test 2] Verifying exact 0x00854040 hyperlane & bypass cost arithmetic...\n");
    // Normal range: base_cost = 1500000 (15.0), speed = 100000 (1.0), raw_weight = 800000 (8.0)
    // cost = (1500000 + 100000) + (800000 * 100000) / 100000 = 2400000
    check_cond(mts::ai_calc_hyperlane_travel_cost(800000LL, 1500000LL, 100000LL) == 2400000LL, "normal hyperlane cost");
    // Fractional speed = 120000 (1.2), raw = 900000 (9.0): 1600000 + 750000 = 2350000
    check_cond(mts::ai_calc_hyperlane_travel_cost(900000LL, 1500000LL, 120000LL) == 2350000LL, "fractional speed cost");
    // Speed == 0 branch (0x00854093): base_c + 0xFFFFFFFF
    check_cond(mts::ai_calc_hyperlane_travel_cost(500000LL, 100000LL, 0LL) == 200000LL + 0xFFFFFFFFLL, "zero speed branch");
    // Bypass cost: windup=10, winddown=5 -> (15 + 1) * 100000 = 1600000
    check_cond(mts::ai_calc_bypass_travel_cost(10, 5) == 1600000LL, "bypass windup+winddown cost");
    check_cond(mts::ai_calc_bypass_travel_cost(0, 0) == 100000LL, "zero windup bypass cost");
}

// Helper to build symmetric CSR from edge list
mts::AiHyperlaneGraphInput make_csr(
    int32_t                                              n,
    const std::vector<std::tuple<int32_t, int32_t, int64_t>>& undirected_edges,
    const std::vector<int32_t>&                          global_portals)
{
    std::vector<std::vector<mts::AiCsrEdge>> adj(static_cast<size_t>(n));
    for (const auto& [u, v, c] : undirected_edges) {
        if (u == v) continue;
        adj[static_cast<size_t>(u)].push_back({ c, static_cast<uint32_t>(v), 0u });
        adj[static_cast<size_t>(v)].push_back({ c, static_cast<uint32_t>(u), 0u });
    }
    mts::AiHyperlaneGraphInput in{};
    in.num_nodes = n;
    in.row_ptr.resize(static_cast<size_t>(n) + 1u, 0u);
    for (int32_t u = 0; u < n; ++u) {
        in.row_ptr[static_cast<size_t>(u)] = static_cast<uint32_t>(in.edges.size());
        auto& row = adj[static_cast<size_t>(u)];
        std::sort(row.begin(), row.end(), [](const mts::AiCsrEdge& a, const mts::AiCsrEdge& b) {
            if (a.to != b.to) return a.to < b.to;
            return a.cost < b.cost;
        });
        for (size_t i = 0; i < row.size(); ++i) {
            if (i == 0u || row[i].to != row[i - 1u].to) {
                in.edges.push_back(row[i]);
            }
        }
    }
    in.row_ptr[static_cast<size_t>(n)] = static_cast<uint32_t>(in.edges.size());
    in.global_portal_sys = global_portals;
    in.is_symmetric = true;
    return in;
}

void test3_exhaustive_small_exactness() {
    std::printf("[Test 3] Exhaustive 120x120 all-pairs equivalence (disconnected + isolated + clique + one-way + ties + post-load portal)...\n");
    std::mt19937_64 rng(20261204ULL);
    const int32_t N = 120;
    std::vector<std::tuple<int32_t, int32_t, int64_t>> uedges;

    // Component A: nodes 0..79 (connected chain + random chords + deliberate tie-break diamonds)
    for (int32_t i = 0; i < 79; ++i) {
        const int64_t c = (1 + static_cast<int64_t>(rng() % 5)) * 100000LL;
        uedges.emplace_back(i, i + 1, c);
    }
    for (int i = 0; i < 90; ++i) {
        const int32_t a = static_cast<int32_t>(rng() % 80);
        const int32_t b = static_cast<int32_t>(rng() % 80);
        if (a != b) {
            const int64_t c = (1 + static_cast<int64_t>(rng() % 4)) * 100000LL;
            uedges.emplace_back(a, b, c);
        }
    }
    // Deliberate exact tie-break diamond: 0->1->2 (cost 2+2=4, 2 hops) vs 0->3->4->2 (cost 1+2+1=4, 3 hops)
    uedges.emplace_back(0, 1, 200000LL);
    uedges.emplace_back(1, 2, 200000LL);
    uedges.emplace_back(0, 3, 100000LL);
    uedges.emplace_back(3, 4, 200000LL);
    uedges.emplace_back(4, 2, 100000LL);

    // Component B: nodes 80..109 (L-Cluster reachable only via bypass!)
    for (int32_t i = 80; i < 109; ++i) {
        uedges.emplace_back(i, i + 1, 200000LL);
    }
    for (int i = 0; i < 20; ++i) {
        const int32_t a = 80 + static_cast<int32_t>(rng() % 30);
        const int32_t b = 80 + static_cast<int32_t>(rng() % 30);
        if (a != b) uedges.emplace_back(a, b, 200000LL);
    }

    // Component C: nodes 110..117 (completely unreachable component, no bypasses!)
    for (int32_t i = 110; i < 117; ++i) {
        uedges.emplace_back(i, i + 1, 300000LL);
    }

    // Node 118: completely isolated (0 hyperlanes!), connected ONLY via wormhole to node 5!
    // Node 119: completely isolated (0 hyperlanes, 0 bypasses!)

    // Global portals recorded at save-load (deliberately omit node 45 to test post-load mid-game gateway!)
    const std::vector<int32_t> gateways = { 5, 15, 25, 35, 55, 65, 75, 85, 95, 105 };
    std::vector<int32_t> global_portals = gateways;
    global_portals.push_back(118);
    global_portals.push_back(12);
    global_portals.push_back(68);

    const auto input = make_csr(N, uedges, global_portals);
    mts::GalaxyPortalGraph graph{};
    graph.epoch = 1u;
    check_cond(mts::build_galaxy_portal_graph(input, 4u, &graph), "build_galaxy_portal_graph(120)");

    // Build bypass edges:
    // - Gateway clique including post-load gateway at node 45 (not in global_portals -> gidx == -1!)
    std::vector<int32_t> all_gw = gateways;
    all_gw.push_back(45);
    std::vector<mts::AiDirectedBypassEdge> bypasses;
    for (int32_t a : all_gw) {
        for (int32_t b : all_gw) {
            if (a != b) {
                bypasses.push_back({ a, b, 150000LL }); // 1.5 cost
            }
        }
    }
    // - Wormhole pair (5 <-> 118, same system 5 as gateway, cheaper cost 100000!)
    bypasses.push_back({ 5, 118, 100000LL });
    bypasses.push_back({ 118, 5, 100000LL });
    // - Wormhole pair (12 <-> 68)
    bypasses.push_back({ 12, 68, 200000LL });
    bypasses.push_back({ 68, 12, 200000LL });
    // - Asymmetric one-way shortcut (3 -> 88, cost 100000)
    bypasses.push_back({ 3, 88, 100000LL });

    mts::CountryPortalSnapshot snap{};
    check_cond(mts::build_country_portal_snapshot(graph, bypasses, true, &snap), "build_country_portal_snapshot(120)");

    auto tls_cache = std::make_unique<mts::AiThreadCache>();
    std::memset(tls_cache.get(), 0, sizeof(mts::AiThreadCache));

    uint64_t w_mis = 0u;
    uint64_t h_mis = 0u;
    uint64_t no_tls_mis = 0u;

    for (int32_t dst = 0; dst < N; ++dst) {
        for (int32_t src = 0; src < N; ++src) {
            const auto ref_w = reference_dijkstra(input, bypasses, src, dst, true);
            const auto got_w = mts::query_portal_weighted(graph, snap, src, dst, tls_cache.get(), 1u);
            if (ref_w.dist != got_w.dist || ref_w.hops != got_w.hops) {
                if (w_mis < 5u) {
                    std::printf("  [MISMATCH W] (%d->%d) ref=(%lld,%u) got=(%lld,%u)\n",
                                src, dst, (long long)ref_w.dist, ref_w.hops, (long long)got_w.dist, got_w.hops);
                }
                ++w_mis;
            }
            const auto ref_h = reference_dijkstra(input, bypasses, src, dst, false);
            const auto got_h = mts::query_portal_hops(graph, snap, src, dst, tls_cache.get(), 1u);
            if (ref_h.dist != got_h.dist || ref_h.hops != got_h.hops) {
                if (h_mis < 5u) {
                    std::printf("  [MISMATCH H] (%d->%d) ref=(%lld,%u) got=(%lld,%u)\n",
                                src, dst, (long long)ref_h.dist, ref_h.hops, (long long)got_h.dist, got_h.hops);
                }
                ++h_mis;
            }
            if ((src + dst) % 17 == 0) {
                const auto got_w_notls = mts::query_portal_weighted(graph, snap, src, dst, nullptr, 1u);
                const auto got_h_notls = mts::query_portal_hops(graph, snap, src, dst, nullptr, 1u);
                if (ref_w.dist != got_w_notls.dist || ref_w.hops != got_w_notls.hops ||
                    ref_h.dist != got_h_notls.dist || ref_h.hops != got_h_notls.hops) {
                    ++no_tls_mis;
                }
            }
        }
    }

    std::printf("  Checked 14,400 weighted + 14,400 hop pairs: w_mis=%llu h_mis=%llu no_tls_mis=%llu (hits=%llu misses=%llu)\n",
                (unsigned long long)w_mis, (unsigned long long)h_mis, (unsigned long long)no_tls_mis,
                (unsigned long long)tls_cache->dst_cache_hits, (unsigned long long)tls_cache->dst_cache_misses);
    check_cond(w_mis == 0u, "0 weighted mismatches across all 14,400 pairs");
    check_cond(h_mis == 0u, "0 hop mismatches across all 14,400 pairs");
    check_cond(no_tls_mis == 0u, "0 no-TLS fallback mismatches");
    check_cond(tls_cache->dst_cache_hits > 20000u, "TLS to_dst cache hit rate high");
}

void test4_multithreaded_stress() {
    std::printf("[Test 4] 12-thread concurrent stress test (240,000 queries)...\n");
    std::mt19937_64 rng(777ULL);
    const int32_t N = 200;
    std::vector<std::tuple<int32_t, int32_t, int64_t>> uedges;
    for (int32_t i = 0; i + 1 < N; ++i) {
        uedges.emplace_back(i, i + 1, (2 + static_cast<int64_t>(rng() % 5)) * 100000LL);
    }
    for (int i = 0; i < 250; ++i) {
        const int32_t a = static_cast<int32_t>(rng() % N);
        const int32_t b = static_cast<int32_t>(rng() % N);
        if (a != b) uedges.emplace_back(a, b, (2 + static_cast<int64_t>(rng() % 6)) * 100000LL);
    }
    std::vector<int32_t> portals = { 10, 30, 50, 70, 90, 110, 130, 150, 170, 190 };
    std::vector<mts::AiDirectedBypassEdge> bypasses;
    for (int32_t a : portals) {
        for (int32_t b : portals) {
            if (a != b) bypasses.push_back({ a, b, 150000LL });
        }
    }

    const auto input = make_csr(N, uedges, portals);
    mts::GalaxyPortalGraph graph{};
    graph.epoch = 2u;
    mts::CountryPortalSnapshot snap{};
    check_cond(mts::build_galaxy_portal_graph(input, 4u, &graph), "MT graph build");
    check_cond(mts::build_country_portal_snapshot(graph, bypasses, true, &snap), "MT snap build");

    // Precompute 100 ground-truth pairs
    struct PairRef { int32_t u, v; mts::AiDistResult w, h; };
    std::vector<PairRef> refs;
    for (int i = 0; i < 100; ++i) {
        const int32_t u = static_cast<int32_t>(rng() % N);
        const int32_t v = static_cast<int32_t>(rng() % N);
        refs.push_back({ u, v, reference_dijkstra(input, bypasses, u, v, true), reference_dijkstra(input, bypasses, u, v, false) });
    }

    std::atomic<uint64_t> errors{ 0u };
    std::vector<std::thread> threads;
    for (int t = 0; t < 12; ++t) {
        threads.emplace_back([&, t]() {
            auto tc = std::make_unique<mts::AiThreadCache>();
            std::memset(tc.get(), 0, sizeof(mts::AiThreadCache));
            for (int iter = 0; iter < 20000; ++iter) {
                const auto& r = refs[static_cast<size_t>((iter + t * 7) % 100)];
                const auto gw = mts::query_portal_weighted(graph, snap, r.u, r.v, tc.get(), 1u);
                const auto gh = mts::query_portal_hops(graph, snap, r.u, r.v, tc.get(), 1u);
                if (gw.dist != r.w.dist || gw.hops != r.w.hops || gh.dist != r.h.dist || gh.hops != r.h.hops) {
                    errors.fetch_add(1u, std::memory_order_relaxed);
                }
            }
        });
    }
    for (auto& th : threads) th.join();
    check_cond(errors.load() == 0u, "0 errors across 12 threads x 20k iterations");
}

void test5_mega5000_benchmark_and_verify() {
    std::printf("[Test 5] Synthetic 5,000-star + 92-gateway + 12-wormhole benchmark & exactness check...\n");
    std::mt19937_64 rng(50002700ULL);
    const int32_t N = 4965;
    std::vector<std::tuple<int32_t, int32_t, int64_t>> uedges;
    uedges.reserve(N * 2);

    // Build a planar-like 2D grid + random local hyperlanes (avg degree ~3.4, matching Stellaris!)
    const int32_t side = 71;
    for (int32_t u = 0; u < N; ++u) {
        const int32_t r = u / side;
        const int32_t c = u % side;
        if (c + 1 < side && u + 1 < N) {
            const int64_t cost = mts::ai_calc_hyperlane_travel_cost(600000LL + static_cast<int64_t>(rng() % 900000), 1500000LL, 100000LL);
            uedges.emplace_back(u, u + 1, cost);
        }
        if (r + 1 < side && u + side < N && (rng() % 100) < 72) {
            const int64_t cost = mts::ai_calc_hyperlane_travel_cost(600000LL + static_cast<int64_t>(rng() % 900000), 1500000LL, 100000LL);
            uedges.emplace_back(u, u + side, cost);
        }
    }

    // 77 active gateways + 12 wormholes (6 pairs) = 89 active portals (matching mega_5000star_2700.sav!)
    std::vector<int32_t> gateways;
    for (int i = 0; i < 77; ++i) {
        gateways.push_back((i * 63 + 17) % N);
    }
    std::vector<std::pair<int32_t, int32_t>> wormholes;
    for (int i = 0; i < 6; ++i) {
        wormholes.emplace_back((i * 401 + 5) % N, (i * 719 + 2500) % N);
    }

    std::vector<int32_t> global_portals = gateways;
    for (auto [a, b] : wormholes) {
        global_portals.push_back(a);
        global_portals.push_back(b);
    }
    std::sort(global_portals.begin(), global_portals.end());
    global_portals.erase(std::unique(global_portals.begin(), global_portals.end()), global_portals.end());

    std::vector<mts::AiDirectedBypassEdge> bypasses;
    for (int32_t a : gateways) {
        for (int32_t b : gateways) {
            if (a != b) bypasses.push_back({ a, b, mts::ai_calc_bypass_travel_cost(5, 5) });
        }
    }
    for (auto [a, b] : wormholes) {
        bypasses.push_back({ a, b, mts::ai_calc_bypass_travel_cost(10, 5) });
        bypasses.push_back({ b, a, mts::ai_calc_bypass_travel_cost(10, 5) });
    }

    const auto input = make_csr(N, uedges, global_portals);

    mts::GalaxyPortalGraph graph{};
    graph.epoch = 1u;
    const double t0 = now_ms();
    const bool ok_g = mts::build_galaxy_portal_graph(input, 8u, &graph);
    const double t1 = now_ms();
    check_cond(ok_g, "build_galaxy_portal_graph(4965)");

    mts::CountryPortalSnapshot snap{};
    const double t2 = now_ms();
    const bool ok_s = mts::build_country_portal_snapshot(graph, bypasses, true, &snap);
    const double t3 = now_ms();
    check_cond(ok_s, "build_country_portal_snapshot(k=89)");

    auto tc = std::make_unique<mts::AiThreadCache>();
    std::memset(tc.get(), 0, sizeof(mts::AiThreadCache));

    // Verify 200 random pairs against reference full-galaxy Dijkstra and time both!
    std::vector<std::pair<int32_t, int32_t>> test_pairs;
    for (int i = 0; i < 200; ++i) {
        test_pairs.emplace_back(static_cast<int32_t>(rng() % N), static_cast<int32_t>(rng() % N));
    }

    uint64_t mis_w = 0u;
    uint64_t mis_h = 0u;
    const double tv0 = now_ms();
    std::vector<mts::AiDistResult> ref_w(test_pairs.size()), ref_h(test_pairs.size());
    for (size_t i = 0; i < test_pairs.size(); ++i) {
        ref_w[i] = reference_dijkstra(input, bypasses, test_pairs[i].first, test_pairs[i].second, true);
        ref_h[i] = reference_dijkstra(input, bypasses, test_pairs[i].first, test_pairs[i].second, false);
    }
    const double tv1 = now_ms();

    const double tf0 = now_ms();
    for (size_t i = 0; i < test_pairs.size(); ++i) {
        const auto gw = mts::query_portal_weighted(graph, snap, test_pairs[i].first, test_pairs[i].second, tc.get(), 1u);
        const auto gh = mts::query_portal_hops(graph, snap, test_pairs[i].first, test_pairs[i].second, tc.get(), 1u);
        if (gw.dist != ref_w[i].dist || gw.hops != ref_w[i].hops) ++mis_w;
        if (gh.dist != ref_h[i].dist || gh.hops != ref_h[i].hops) ++mis_h;
    }
    const double tf1 = now_ms();

    // Benchmark 0x00d1ed60 workload: 100 targets x 100 fleets = 10,000 weighted queries
    const double tw0 = now_ms();
    volatile int64_t sink = 0;
    for (int t = 0; t < 100; ++t) {
        const int32_t dst = static_cast<int32_t>((t * 47 + 13) % N);
        for (int f = 0; f < 100; ++f) {
            const int32_t src = static_cast<int32_t>((f * 53 + t * 11) % N);
            sink += mts::query_portal_weighted(graph, snap, src, dst, tc.get(), 1u).dist;
        }
    }
    const double tw1 = now_ms();
    (void)sink;

    std::printf("  5k-star GalaxyPortalGraph build (8T): %.2f ms (N=%d, G=%u)\n", t1 - t0, graph.num_nodes, graph.num_global_portals);
    std::printf("  CountryPortalSnapshot build (k=%u) : %.3f ms\n", snap.k, t3 - t2);
    std::printf("  200 cold pairs (W+H): ref_dijkstra=%.2f ms vs fast=%.3f ms (%.0fx speedup!), mis_w=%llu mis_h=%llu\n",
                tv1 - tv0, tf1 - tf0, (tv1 - tv0) / (std::max)(0.001, tf1 - tf0),
                (unsigned long long)mis_w, (unsigned long long)mis_h);
    std::printf("  10,000 fleet-sort queries (100 targets x 100 fleets): %.3f ms (%.1f ns/query!)\n",
                tw1 - tw0, (tw1 - tw0) * 1e6 / 10000.0);

    check_cond(mis_w == 0u, "0 weighted mismatches on 5,000-star graph");
    check_cond(mis_h == 0u, "0 hop mismatches on 5,000-star graph");
}

void test6_lpt_and_verify_parser() {
    std::printf("[Test 6] Verifying LPT ordering & MTS_AI_VERIFY parser...\n");
    const uint64_t w[] = { 10, 500, 10, 900, 500, 0 };
    int32_t ord[6] = {};
    mts::compute_lpt_order(w, 6, ord);
    check_cond(ord[0] == 3 && ord[1] == 1 && ord[2] == 4 && ord[3] == 0 && ord[4] == 2 && ord[5] == 5,
               "LPT descending with stable original-index tie-break");

    check_cond(mts::parse_ai_verify_limit(nullptr) == 0u, "verify nullptr");
    check_cond(mts::parse_ai_verify_limit(L"0") == 0u, "verify 0");
    check_cond(mts::parse_ai_verify_limit(L"false") == 0u, "verify false");
    check_cond(mts::parse_ai_verify_limit(L"1") == 256u, "verify 1 -> 256");
    check_cond(mts::parse_ai_verify_limit(L"true") == 256u, "verify true -> 256");
    check_cond(mts::parse_ai_verify_limit(L"all") == UINT64_MAX, "verify all");
    check_cond(mts::parse_ai_verify_limit(L"500") == 500u, "verify 500");
}

} // namespace

int main() {
    std::printf("=== MultiThreadStellaris Stage 3B opt_ai Standalone Unit & Perf Tests ===\n");
    test1_pe_signatures();
    test2_fixed_point_costs();
    test3_exhaustive_small_exactness();
    test4_multithreaded_stress();
    test5_mega5000_benchmark_and_verify();
    test6_lpt_and_verify_parser();
    std::printf("\n=== SUMMARY: %d PASS, %d FAIL ===\n", g_pass, g_fail);
    return (g_fail == 0) ? 0 : 1;
}
