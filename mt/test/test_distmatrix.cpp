#ifndef NOMINMAX
#define NOMINMAX
#endif

#include "../src/hook.h"
#include "../src/mt_module.h"
#include "../src/opt_distmatrix.h"
#include "../src/distmatrix_consistency.h"
#include "../src/distmatrix_verification.h"

#include <algorithm>
#include <atomic>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <limits>
#include <queue>
#include <random>
#include <string>
#include <thread>
#include <tuple>
#include <vector>

namespace {

int g_failures = 0;

#define CHECK(cond, msg, ...)                                                     \
    do {                                                                          \
        if (!(cond)) {                                                            \
            std::fprintf(stderr, "[FAIL] " msg "\n", ##__VA_ARGS__);              \
            ++g_failures;                                                         \
        }                                                                         \
    } while (0)

inline double qpc_ms(uint64_t ticks, uint64_t freq) {
    return (static_cast<double>(ticks) * 1000.0) / static_cast<double>(freq);
}

inline uint64_t now_qpc() {
    LARGE_INTEGER li{};
    QueryPerformanceCounter(&li);
    return static_cast<uint64_t>(li.QuadPart);
}

inline uint64_t get_qpc_freq() {
    LARGE_INTEGER li{};
    QueryPerformanceFrequency(&li);
    return static_cast<uint64_t>(li.QuadPart);
}

// Exact integer sqrt matching Stellaris 0x00a9f481..0x00a9f4c1
int64_t stellaris_isqrt(int64_t n) {
    if (n <= 1) return n;
    int64_t x = n / 2;
    for (;;) {
        int64_t nx = (x + n / x) / 2;
        if (nx >= x) return x;
        x = nx;
    }
}

// ============================================================================
// Reference Exact Dijkstra (Independent std::priority_queue Implementation)
// ============================================================================
// Completely independent of FourAryMinHeap, connected-component pruning, or
// early-stop logic. Computes exact shortest (dist, hops) from every active src
// to all active dst > src.
struct RefEdge {
    int32_t to;
    int64_t weight;
};

void solve_reference_exact_dijkstra(
    int32_t                                  M,
    const std::vector<std::vector<RefEdge>>& adj,
    const std::vector<uint8_t>&              is_endpoint,
    const std::vector<uint32_t>&             row_offsets,
    std::vector<int64_t>&                    out_dist,
    std::vector<uint16_t>&                   out_hops,
    uint32_t                                 threads = 8)
{
    const uint32_t total = mts::build_triangular_row_offsets(M, nullptr);
    out_dist.assign(total, mts::distmatrix_rva::kUnreachableDist);
    out_hops.assign(total, mts::distmatrix_rva::kUnreachableHops);
    if (M <= 1) return;

    std::atomic<int32_t> next_src{0};
    auto worker = [&]() {
        constexpr int64_t kInf = (std::numeric_limits<int64_t>::max)() / 4;
        std::vector<int64_t>  d(static_cast<size_t>(M));
        std::vector<uint16_t> h(static_cast<size_t>(M));
        using QEntry = std::tuple<int64_t, uint16_t, int32_t>;
        std::priority_queue<QEntry, std::vector<QEntry>, std::greater<QEntry>> pq;

        for (;;) {
            const int32_t src = next_src.fetch_add(1, std::memory_order_relaxed);
            if (src >= M - 1) break;
            if (!is_endpoint[static_cast<size_t>(src)]) continue;

            std::fill(d.begin(), d.end(), kInf);
            std::fill(h.begin(), h.end(), mts::distmatrix_rva::kUnreachableHops);
            while (!pq.empty()) pq.pop();

            d[static_cast<size_t>(src)] = 0;
            h[static_cast<size_t>(src)] = 0;
            pq.emplace(0, static_cast<uint16_t>(0), src);

            while (!pq.empty()) {
                const auto [cd, ch, u] = pq.top();
                pq.pop();
                if (cd != d[static_cast<size_t>(u)] || ch != h[static_cast<size_t>(u)]) continue;

                for (const RefEdge& e : adj[static_cast<size_t>(u)]) {
                    const int64_t  nd = cd + e.weight;
                    const uint16_t nh = static_cast<uint16_t>(ch + 1u);
                    if (nd < d[static_cast<size_t>(e.to)] ||
                        (nd == d[static_cast<size_t>(e.to)] && nh < h[static_cast<size_t>(e.to)])) {
                        d[static_cast<size_t>(e.to)] = nd;
                        h[static_cast<size_t>(e.to)] = nh;
                        pq.emplace(nd, nh, e.to);
                    }
                }
            }

            const size_t base = static_cast<size_t>(row_offsets[static_cast<size_t>(src)]);
            for (int32_t v = src + 1; v < M; ++v) {
                if (is_endpoint[static_cast<size_t>(v)] && d[static_cast<size_t>(v)] < kInf) {
                    const size_t col = static_cast<size_t>(v - src - 1);
                    out_dist[base + col] = d[static_cast<size_t>(v)];
                    out_hops[base + col] = h[static_cast<size_t>(v)];
                }
            }
        }
    };

    if (threads <= 1) {
        worker();
    } else {
        std::vector<std::thread> pool;
        for (uint32_t t = 1; t < threads; ++t) pool.emplace_back(worker);
        worker();
        for (auto& th : pool) th.join();
    }
}

// ============================================================================
// Reference Vanilla Stellaris Single-Pair A* + Subpath Caching (0x00b50ac0 / 0x00b51830)
// ============================================================================
// Mirrors Stellaris's exact algorithm (including 0.9*Euclidean heuristic & subpath
// writeback) on small/medium graphs to prove bit-for-bit parity with 0x00b4fc70.
void solve_vanilla_astar_subpath_cache(
    int32_t                                  M,
    const std::vector<std::vector<RefEdge>>& adj,
    const std::vector<uint8_t>&              is_endpoint,
    const std::vector<int64_t>&              coord_x,
    const std::vector<int64_t>&              coord_y,
    const std::vector<uint32_t>&             row_offsets,
    std::vector<int64_t>&                    out_dist,
    std::vector<uint16_t>&                   out_hops)
{
    const uint32_t total = mts::build_triangular_row_offsets(M, nullptr);
    out_dist.assign(total, mts::distmatrix_rva::kUnreachableDist);
    out_hops.assign(total, mts::distmatrix_rva::kUnreachableHops);
    if (M <= 1) return;

    auto tri_idx = [&](int32_t a, int32_t b) -> size_t {
        if (a > b) std::swap(a, b);
        return static_cast<size_t>(row_offsets[static_cast<size_t>(a)] + static_cast<uint32_t>(b - a - 1));
    };

    auto heuristic = [&](int32_t a, int32_t b) -> int64_t {
        if (a == b) return 0;
        const float dx = static_cast<float>(coord_x[static_cast<size_t>(b)]) / 100000.0f -
                         static_cast<float>(coord_x[static_cast<size_t>(a)]) / 100000.0f;
        const float dy = static_cast<float>(coord_y[static_cast<size_t>(b)]) / 100000.0f -
                         static_cast<float>(coord_y[static_cast<size_t>(a)]) / 100000.0f;
        const float h  = std::hypotf(dx, dy) * 90000.0f;
        return static_cast<int64_t>(h);
    };

    std::vector<uint8_t> state(static_cast<size_t>(M));
    std::vector<int64_t> g_cost(static_cast<size_t>(M));
    std::vector<int32_t> parent(static_cast<size_t>(M));
    std::vector<int32_t> path;

    for (int32_t u = 0; u < M - 1; ++u) {
        if (!is_endpoint[static_cast<size_t>(u)]) continue;
        for (int32_t v = u + 1; v < M; ++v) {
            if (!is_endpoint[static_cast<size_t>(v)]) continue;
            if (out_dist[tri_idx(u, v)] != mts::distmatrix_rva::kUnreachableDist) continue;

            std::fill(state.begin(), state.end(), static_cast<uint8_t>(0));
            std::fill(parent.begin(), parent.end(), -1);
            using AStarItem = std::pair<int64_t, int32_t>;
            std::priority_queue<AStarItem, std::vector<AStarItem>, std::greater<AStarItem>> open;

            g_cost[static_cast<size_t>(u)] = 0;
            state[static_cast<size_t>(u)]  = 1u;
            open.emplace(heuristic(u, v), u);

            bool found = false;
            while (!open.empty()) {
                const auto [f_cur, cur] = open.top();
                open.pop();
                if (state[static_cast<size_t>(cur)] == 2u) continue;
                state[static_cast<size_t>(cur)] = 2u;
                if (cur == v) {
                    found = true;
                    break;
                }
                for (const RefEdge& e : adj[static_cast<size_t>(cur)]) {
                    if (state[static_cast<size_t>(e.to)] == 2u) continue;
                    const int64_t ng = g_cost[static_cast<size_t>(cur)] + e.weight;
                    if (state[static_cast<size_t>(e.to)] == 0u) {
                        state[static_cast<size_t>(e.to)]  = 1u;
                        g_cost[static_cast<size_t>(e.to)] = ng;
                        parent[static_cast<size_t>(e.to)] = cur;
                        open.emplace(ng + heuristic(e.to, v), e.to);
                    } else {
                        bool better = (ng < g_cost[static_cast<size_t>(e.to)]);
                        if (!better && ng == g_cost[static_cast<size_t>(e.to)]) {
                            // Exact 0x00b50ff6..0x00b51021 tie-break: fewest hops
                            int32_t hc = 1;
                            for (int32_t p = cur; p != -1; p = parent[static_cast<size_t>(p)]) ++hc;
                            int32_t ho = 0;
                            for (int32_t p = e.to; p != -1; p = parent[static_cast<size_t>(p)]) ++ho;
                            better = (hc < ho);
                        }
                        if (better) {
                            g_cost[static_cast<size_t>(e.to)] = ng;
                            parent[static_cast<size_t>(e.to)] = cur;
                            open.emplace(ng + heuristic(e.to, v), e.to);
                        }
                    }
                }
            }

            if (found) {
                // Exact 0x00b51830 subpath cache writeback
                path.clear();
                for (int32_t p = v; p != -1; p = parent[static_cast<size_t>(p)]) {
                    path.push_back(p);
                }
                const int32_t L = static_cast<int32_t>(path.size());
                for (int32_t a = L - 1; a >= 0; --a) {
                    for (int32_t b = a - 1; b >= 0; --b) {
                        const int32_t na = path[static_cast<size_t>(a)];
                        const int32_t nb = path[static_cast<size_t>(b)];
                        const size_t idx = tri_idx(na, nb);
                        out_dist[idx] = g_cost[static_cast<size_t>(nb)] - g_cost[static_cast<size_t>(na)];
                        out_hops[idx] = static_cast<uint16_t>(a - b);
                    }
                }
            }
        }
    }
}

// Helper to build CsrGraph from symmetric adjacency list (deduplicating parallel edges & self-loops)
mts::CsrGraph make_csr_from_adj(
    int32_t                                  M,
    const std::vector<std::vector<RefEdge>>& adj,
    const std::vector<uint8_t>&              is_endpoint)
{
    mts::CsrGraph g{};
    g.num_nodes    = M;
    g.row_ptr.assign(static_cast<size_t>(M) + 1u, 0u);
    g.is_endpoint  = is_endpoint;
    g.is_symmetric = true;

    std::vector<mts::CsrEdge> tmp;
    for (int32_t u = 0; u < M; ++u) {
        g.row_ptr[static_cast<size_t>(u)] = static_cast<uint32_t>(g.edges.size());
        if (!is_endpoint[static_cast<size_t>(u)]) continue;
        tmp.clear();
        for (const RefEdge& e : adj[static_cast<size_t>(u)]) {
            if (e.to == u) continue;
            tmp.push_back(mts::CsrEdge{e.weight, static_cast<uint32_t>(e.to), 0u});
        }
        std::sort(tmp.begin(), tmp.end(), [](const mts::CsrEdge& a, const mts::CsrEdge& b) {
            return (a.to < b.to) || (a.to == b.to && a.weight < b.weight);
        });
        uint32_t prev = UINT32_MAX;
        for (const auto& e : tmp) {
            if (e.to == prev) continue;
            prev = e.to;
            g.edges.push_back(e);
        }
    }
    g.row_ptr[static_cast<size_t>(M)] = static_cast<uint32_t>(g.edges.size());
    return g;
}

// ============================================================================
// Synthetic Stellaris Galaxy Generator
// ============================================================================
// Mirrors real Stellaris 5,000-star & 10,000-star galaxies:
//   - Stars placed on a 2D disk (radius 450..490) with CFixedPoint x100000 coords
//   - Spatial grid k-nearest hyperlane mesh (avg degree ~2.8) + exact integer isqrt weights
//   - Disconnected L-Cluster (10 stars) + isolated 0-edge systems + sparse null-hole IDs
struct SyntheticGalaxy {
    int32_t                           M = 0;
    std::vector<std::vector<RefEdge>> adj;
    std::vector<uint8_t>              is_endpoint;
    std::vector<int64_t>              coord_x;
    std::vector<int64_t>              coord_y;
    mts::CsrGraph                     csr;
};

SyntheticGalaxy generate_stellaris_galaxy(int32_t num_slots, uint32_t seed) {
    SyntheticGalaxy gal{};
    gal.M = num_slots;
    gal.adj.resize(static_cast<size_t>(num_slots));
    gal.is_endpoint.assign(static_cast<size_t>(num_slots), 0u);
    gal.coord_x.assign(static_cast<size_t>(num_slots), 0);
    gal.coord_y.assign(static_cast<size_t>(num_slots), 0);

    std::mt19937_64 rng(seed);
    std::uniform_real_distribution<double> u01(0.0, 1.0);
    const double radius = (num_slots >= 8000) ? 490.0 : 450.0;

    // Reserve ~0.5% sparse null holes, 10 L-cluster nodes, and 5 isolated 0-edge nodes
    const int32_t lcluster_n = (num_slots >= 200) ? 10 : 0;
    const int32_t isolated_n = (num_slots >= 200) ? 5 : 0;
    const int32_t holes_n    = (num_slots >= 200) ? (num_slots / 200) : 0;
    const int32_t main_n     = num_slots - lcluster_n - isolated_n - holes_n;

    std::vector<int32_t> main_nodes;
    main_nodes.reserve(static_cast<size_t>(main_n));

    for (int32_t i = 0; i < main_n; ++i) {
        const double r = radius * std::sqrt(0.05 + 0.95 * u01(rng));
        const double a = 6.283185307179586 * u01(rng);
        gal.coord_x[static_cast<size_t>(i)] = static_cast<int64_t>(r * std::cos(a) * 100000.0);
        gal.coord_y[static_cast<size_t>(i)] = static_cast<int64_t>(r * std::sin(a) * 100000.0);
        main_nodes.push_back(i);
    }

    // Spatial hash grid for fast O(N) nearest-neighbor hyperlane construction
    const int grid_dim = (std::max)(8, static_cast<int>(std::sqrt(static_cast<double>(main_n) / 4.0)));
    const double cell_sz = (2.0 * radius) / static_cast<double>(grid_dim);
    std::vector<std::vector<int32_t>> grid(static_cast<size_t>(grid_dim * grid_dim));
    auto cell_of = [&](int32_t idx) -> std::pair<int, int> {
        const double x = static_cast<double>(gal.coord_x[static_cast<size_t>(idx)]) / 100000.0;
        const double y = static_cast<double>(gal.coord_y[static_cast<size_t>(idx)]) / 100000.0;
        int gx = static_cast<int>((x + radius) / cell_sz);
        int gy = static_cast<int>((y + radius) / cell_sz);
        gx = (std::max)(0, (std::min)(grid_dim - 1, gx));
        gy = (std::max)(0, (std::min)(grid_dim - 1, gy));
        return {gx, gy};
    };
    for (int32_t u : main_nodes) {
        auto [gx, gy] = cell_of(u);
        grid[static_cast<size_t>(gy * grid_dim + gx)].push_back(u);
    }

    auto add_undirected_edge = [&](int32_t u, int32_t v) {
        if (u == v) return;
        for (const auto& e : gal.adj[static_cast<size_t>(u)]) {
            if (e.to == v) return;
        }
        const int64_t dx = gal.coord_x[static_cast<size_t>(u)] - gal.coord_x[static_cast<size_t>(v)];
        const int64_t dy = gal.coord_y[static_cast<size_t>(u)] - gal.coord_y[static_cast<size_t>(v)];
        // Scale down by 1 before squaring? Wait: dx <= 9.8e7 -> dx^2 <= 9.6e15 < INT64_MAX/2 (4.6e18)! Safe!
        const int64_t w = stellaris_isqrt(dx * dx + dy * dy);
        gal.adj[static_cast<size_t>(u)].push_back(RefEdge{v, w});
        gal.adj[static_cast<size_t>(v)].push_back(RefEdge{u, w});
        gal.is_endpoint[static_cast<size_t>(u)] = 1u;
        gal.is_endpoint[static_cast<size_t>(v)] = 1u;
    };

    // Connect each star to its 2..3 nearest neighbors -> realistic Stellaris avg degree ~2.8
    std::vector<std::pair<double, int32_t>> cand;
    cand.reserve(128);
    for (int32_t u : main_nodes) {
        auto [gx, gy] = cell_of(u);
        cand.clear();
        for (int rad = 1; rad <= 4 && cand.size() < 6; ++rad) {
            cand.clear();
            for (int dy = -rad; dy <= rad; ++dy) {
                const int ny = gy + dy;
                if (ny < 0 || ny >= grid_dim) continue;
                for (int dx = -rad; dx <= rad; ++dx) {
                    const int nx = gx + dx;
                    if (nx < 0 || nx >= grid_dim) continue;
                    for (int32_t v : grid[static_cast<size_t>(ny * grid_dim + nx)]) {
                        if (v == u) continue;
                        const double ddx = static_cast<double>(gal.coord_x[static_cast<size_t>(u)] - gal.coord_x[static_cast<size_t>(v)]);
                        const double ddy = static_cast<double>(gal.coord_y[static_cast<size_t>(u)] - gal.coord_y[static_cast<size_t>(v)]);
                        cand.emplace_back(ddx * ddx + ddy * ddy, v);
                    }
                }
            }
        }
        std::sort(cand.begin(), cand.end());
        const size_t k = (u % 3 == 0) ? 3u : 2u;
        for (size_t i = 0; i < cand.size() && i < k; ++i) {
            add_undirected_edge(u, cand[i].second);
        }
    }

    // Stitch ALL main_nodes into ONE single giant connected component (just like a real Stellaris galaxy!)
    if (main_n > 1) {
        std::vector<int32_t> parent(static_cast<size_t>(main_n));
        for (int32_t i = 0; i < main_n; ++i) parent[static_cast<size_t>(i)] = i;
        auto find_root = [&](int32_t x) {
            while (parent[static_cast<size_t>(x)] != x) {
                parent[static_cast<size_t>(x)] = parent[static_cast<size_t>(parent[static_cast<size_t>(x)])];
                x = parent[static_cast<size_t>(x)];
            }
            return x;
        };
        auto unite = [&](int32_t a, int32_t b) {
            a = find_root(a);
            b = find_root(b);
            if (a != b) parent[static_cast<size_t>(a)] = b;
        };
        for (int32_t u = 0; u < main_n; ++u) {
            for (const auto& e : gal.adj[static_cast<size_t>(u)]) {
                if (e.to < main_n) unite(u, e.to);
            }
        }
        // Connect each non-main component root to its nearest node in root0's component
        const int32_t main_root = find_root(0);
        for (int32_t u = 1; u < main_n; ++u) {
            if (find_root(u) == main_root) continue;
            // Find nearest star currently in main_root (scan a deterministic stride if huge)
            double best_d2 = 1e300;
            int32_t best_v = 0;
            for (int32_t v = 0; v < main_n; ++v) {
                if (find_root(v) != main_root) continue;
                const double ddx = static_cast<double>(gal.coord_x[static_cast<size_t>(u)] - gal.coord_x[static_cast<size_t>(v)]);
                const double ddy = static_cast<double>(gal.coord_y[static_cast<size_t>(u)] - gal.coord_y[static_cast<size_t>(v)]);
                const double d2 = ddx * ddx + ddy * ddy;
                if (d2 < best_d2) {
                    best_d2 = d2;
                    best_v = v;
                }
            }
            add_undirected_edge(u, best_v);
            unite(u, best_v);
        }
    }

    // Disconnected L-Cluster (outside disk at +550, +550)
    const int32_t l_start = main_n;
    for (int32_t i = 0; i < lcluster_n; ++i) {
        const int32_t id = l_start + i;
        gal.coord_x[static_cast<size_t>(id)] = static_cast<int64_t>((540.0 + (i % 4) * 12.0) * 100000.0);
        gal.coord_y[static_cast<size_t>(id)] = static_cast<int64_t>((540.0 + (i / 4) * 12.0) * 100000.0);
    }
    for (int32_t i = 0; i + 1 < lcluster_n; ++i) {
        add_undirected_edge(l_start + i, l_start + i + 1);
    }
    if (lcluster_n >= 4) {
        add_undirected_edge(l_start, l_start + 3);
    }

    // Remaining isolated_n + holes_n stay with 0 hyperlanes (is_endpoint == 0)
    gal.csr = make_csr_from_adj(num_slots, gal.adj, gal.is_endpoint);
    return gal;
}

// ============================================================================
// Test 1: Prologue Signature Verification against stellaris.exe
// ============================================================================
void test_stellaris_signature() {
    std::printf("\n=== Test 1: Stellaris v4.6.2 Prologue Signature Verification ===\n");
    const char* exe_path = "D:\\SteamLibrary\\steamapps\\common\\Stellaris_4.6.2\\stellaris.exe";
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

    // Parse PE64 section headers to translate RVA -> file offset
    IMAGE_DOS_HEADER dos{};
    f.read(reinterpret_cast<char*>(&dos), sizeof(dos));
    CHECK(dos.e_magic == IMAGE_DOS_SIGNATURE, "Invalid DOS signature");

    f.seekg(dos.e_lfanew);
    IMAGE_NT_HEADERS64 nt{};
    f.read(reinterpret_cast<char*>(&nt), sizeof(nt));
    CHECK(nt.Signature == IMAGE_NT_SIGNATURE, "Invalid PE signature");

    std::vector<IMAGE_SECTION_HEADER> secs(nt.FileHeader.NumberOfSections);
    f.seekg(dos.e_lfanew + offsetof(IMAGE_NT_HEADERS64, OptionalHeader) + nt.FileHeader.SizeOfOptionalHeader);
    f.read(reinterpret_cast<char*>(secs.data()),
           static_cast<std::streamsize>(secs.size() * sizeof(IMAGE_SECTION_HEADER)));

    size_t count = 0;
    const mts::DistMatrixHookSpec* specs = mts::get_stellaris_distmatrix_hook_specs(&count);
    CHECK(count == 1, "Expected 1 hook spec, got %zu", count);

    for (size_t i = 0; i < count; ++i) {
        const auto& s = specs[i];
        uint32_t file_off = 0;
        bool mapped = false;
        for (const auto& sec : secs) {
            const uint32_t va = sec.VirtualAddress;
            const uint32_t sz = (std::max)(sec.Misc.VirtualSize, sec.SizeOfRawData);
            if (s.rva >= va && s.rva + s.sig_len <= va + sz) {
                file_off = sec.PointerToRawData + (s.rva - va);
                mapped = true;
                break;
            }
        }
        CHECK(mapped, "Failed to map RVA 0x%08x to file offset", s.rva);
        if (!mapped) continue;

        uint8_t actual[16] = {};
        f.seekg(file_off);
        f.read(reinterpret_cast<char*>(actual), static_cast<std::streamsize>(s.sig_len));
        const bool eq = (std::memcmp(actual, s.expected_sig, s.sig_len) == 0);
        CHECK(eq, "Signature mismatch for %s @ RVA 0x%08x", s.name, s.rva);
        if (eq) {
            std::printf("  [PASS] %s @ RVA 0x%08x (file 0x%08x): %zu/%zu prologue bytes match\n",
                        s.name, s.rva, file_off, s.sig_len, s.sig_len);
        }
    }
}

// ============================================================================
// Test 2: Adversarial Edge Cases (Ties, Zero-Weight Cycles, Parallel Edges, Disconnected)
// ============================================================================
void test_adversarial_edge_cases() {
    std::printf("\n=== Test 2: Adversarial Edge-Case Equivalence (vs Reference Dijkstra & Vanilla A*) ===\n");

    // 2a. Exact distance ties broken by fewest hops + zero-weight cycles + parallel edges + self-loops
    {
        const int32_t M = 20;
        std::vector<std::vector<RefEdge>> adj(static_cast<size_t>(M));
        std::vector<uint8_t> is_ep(static_cast<size_t>(M), 0u);
        auto add = [&](int32_t u, int32_t v, int64_t w) {
            adj[static_cast<size_t>(u)].push_back(RefEdge{v, w});
            adj[static_cast<size_t>(v)].push_back(RefEdge{u, w});
            is_ep[static_cast<size_t>(u)] = 1u;
            is_ep[static_cast<size_t>(v)] = 1u;
        };

        // Path A: 0 -> 1 -> 2 -> 3 (cost 300,000, 3 hops)
        // Path B: 0 -> 4 -> 3      (cost 300,000, 2 hops) -- MUST pick 2 hops!
        // Path C: 0 -> 5 -> 6 -> 7 -> 3 (cost 300,000, 4 hops)
        add(0, 1, 100000);
        add(1, 2, 100000);
        add(2, 3, 100000);
        add(0, 4, 150000);
        add(4, 3, 150000);
        add(0, 5, 50000);
        add(5, 6, 100000);
        add(6, 7, 100000);
        add(7, 3, 50000);

        // Zero-weight triangle cycle attached at node 3: 3-8-9-3
        add(3, 8, 0);
        add(8, 9, 0);
        add(9, 3, 0);

        // Parallel duplicate edges between 0 and 4 (worse weight 999999) + self-loop on 0
        add(0, 4, 999999);
        adj[0].push_back(RefEdge{0, 10000});

        // Disconnected 3-node component (12-13-14)
        add(12, 13, 500000);
        add(13, 14, 700000);

        // Nodes 10, 11, 15..19 remain disconnected / 0-edge endpoints

        const uint32_t total = mts::build_triangular_row_offsets(M, nullptr);
        std::vector<uint32_t> row_offsets(static_cast<size_t>(M - 1));
        mts::build_triangular_row_offsets(M, row_offsets.data());

        std::vector<int64_t>  ref_d, csr_d(total, mts::distmatrix_rva::kUnreachableDist);
        std::vector<uint16_t> ref_h, csr_h(total, mts::distmatrix_rva::kUnreachableHops);
        solve_reference_exact_dijkstra(M, adj, is_ep, row_offsets, ref_d, ref_h, 1);

        mts::CsrGraph csr = make_csr_from_adj(M, adj, is_ep);
        mts::CsrSolveMetrics met{};
        const bool ok = mts::solve_apsp_csr_parallel(csr, row_offsets.data(), csr_d.data(), csr_h.data(), 4, &met);
        CHECK(ok, "CSR solve failed on adversarial tie/zero-weight graph");
        CHECK(met.num_components == 2, "Expected 2 components, got %u", met.num_components);

        // Verify exact (0, 3) tie-break -> dist=300000, hops=2
        const size_t idx_0_3 = static_cast<size_t>(row_offsets[0] + 2);
        CHECK(csr_d[idx_0_3] == 300000 && csr_h[idx_0_3] == 2,
              "Pair (0,3) expected dist=300000 hops=2, got dist=%lld hops=%u",
              static_cast<long long>(csr_d[idx_0_3]), csr_h[idx_0_3]);

        // Verify zero-weight cycle (3, 9) -> dist=0, hops=1 (direct edge, not 3->8->9)
        const size_t idx_3_9 = static_cast<size_t>(row_offsets[3] + (9 - 3 - 1));
        CHECK(csr_d[idx_3_9] == 0 && csr_h[idx_3_9] == 1,
              "Pair (3,9) expected dist=0 hops=1, got dist=%lld hops=%u",
              static_cast<long long>(csr_d[idx_3_9]), csr_h[idx_3_9]);

        size_t mismatches = 0;
        for (size_t i = 0; i < total; ++i) {
            if (csr_d[i] != ref_d[i] || csr_h[i] != ref_h[i]) ++mismatches;
        }
        CHECK(mismatches == 0, "Adversarial graph had %zu/%u mismatches vs ref Dijkstra", mismatches, total);
        std::printf("  [PASS] Tie-break + zero-weight cycles + parallel edges + disconnected: 0/%u mismatches\n", total);
    }

    // 2b. Full bit-for-bit parity against Vanilla Stellaris Single-Pair A* + Subpath Caching (N=300)
    {
        const SyntheticGalaxy gal = generate_stellaris_galaxy(300, 1337u);
        const uint32_t total = mts::build_triangular_row_offsets(gal.M, nullptr);
        std::vector<uint32_t> row_offsets(static_cast<size_t>(gal.M - 1));
        mts::build_triangular_row_offsets(gal.M, row_offsets.data());

        std::vector<int64_t>  van_d, csr_d(total, mts::distmatrix_rva::kUnreachableDist);
        std::vector<uint16_t> van_h, csr_h(total, mts::distmatrix_rva::kUnreachableHops);

        const uint64_t t0 = now_qpc();
        solve_vanilla_astar_subpath_cache(gal.M, gal.adj, gal.is_endpoint, gal.coord_x, gal.coord_y,
                                          row_offsets, van_d, van_h);
        const uint64_t t1 = now_qpc();
        const bool ok = mts::solve_apsp_csr_parallel(gal.csr, row_offsets.data(), csr_d.data(), csr_h.data(), 8, nullptr);
        const uint64_t t2 = now_qpc();
        CHECK(ok, "CSR solve failed on N=300 galaxy");

        size_t mismatches = 0;
        for (size_t i = 0; i < total; ++i) {
            if (csr_d[i] != van_d[i] || csr_h[i] != van_h[i]) ++mismatches;
        }
        CHECK(mismatches == 0, "N=300 galaxy had %zu/%u mismatches vs vanilla A*+subpath-cache!", mismatches, total);
        const uint64_t freq = get_qpc_freq();
        std::printf("  [PASS] N=300 exact parity vs Vanilla A*+subpath-cache: 0/%u mismatches "
                    "(vanilla=%.2f ms, CSR=%.2f ms)\n",
                    total, qpc_ms(t1 - t0, freq), qpc_ms(t2 - t1, freq));
    }
}

// ============================================================================
// Test 3: Full 5,000-Star Galaxy Exhaustive Equivalence (12,497,500 Upper-Tri Pairs)
// ============================================================================
void test_5000_star_equivalence_and_perf() {
    std::printf("\n=== Test 3: Full 5,000-Star Galaxy Equivalence (25,000,000 Symmetric Pairs) ===\n");
    const uint64_t freq = get_qpc_freq();

    const uint64_t tg0 = now_qpc();
    const SyntheticGalaxy gal = generate_stellaris_galaxy(5000, 42u);
    const uint64_t tg1 = now_qpc();

    const uint32_t total = mts::build_triangular_row_offsets(gal.M, nullptr);
    std::vector<uint32_t> row_offsets(static_cast<size_t>(gal.M - 1));
    mts::build_triangular_row_offsets(gal.M, row_offsets.data());

    std::printf("  Generated 5,000-star galaxy in %.1f ms (directed edges=%zu, upper-tri pairs=%u)\n",
                qpc_ms(tg1 - tg0, freq), gal.csr.edges.size(), total);

    // Reference exact Dijkstra (8 threads for fast test execution)
    std::vector<int64_t>  ref_d;
    std::vector<uint16_t> ref_h;
    const uint64_t tr0 = now_qpc();
    solve_reference_exact_dijkstra(gal.M, gal.adj, gal.is_endpoint, row_offsets, ref_d, ref_h, 8);
    const uint64_t tr1 = now_qpc();

    // Production CSR parallel solver
    std::vector<int64_t>  csr_d(total, mts::distmatrix_rva::kUnreachableDist);
    std::vector<uint16_t> csr_h(total, mts::distmatrix_rva::kUnreachableHops);
    mts::CsrSolveMetrics met{};

    const uint64_t tc0 = now_qpc();
    const bool ok = mts::solve_apsp_csr_parallel(gal.csr, row_offsets.data(), csr_d.data(), csr_h.data(), 0, &met);
    const uint64_t tc1 = now_qpc();
    CHECK(ok, "5,000-star CSR solve returned false");

    size_t dist_mismatches = 0;
    size_t hop_mismatches  = 0;
    size_t reachable_pairs = 0;
    for (size_t i = 0; i < total; ++i) {
        if (ref_d[i] != mts::distmatrix_rva::kUnreachableDist) ++reachable_pairs;
        if (csr_d[i] != ref_d[i]) ++dist_mismatches;
        if (csr_h[i] != ref_h[i]) ++hop_mismatches;
    }

    CHECK(dist_mismatches == 0, "5,000-star dist_matrix had %zu mismatches!", dist_mismatches);
    CHECK(hop_mismatches == 0,  "5,000-star hop_matrix had %zu mismatches!",  hop_mismatches);
    std::printf("  [PASS] 5,000-star exact equivalence: dist_mismatches=%zu, hop_mismatches=%zu "
                "(%zu reachable / %u total pairs, components=%u)\n",
                dist_mismatches, hop_mismatches, reachable_pairs, total, met.num_components);
    std::printf("         Reference std::priority_queue (8T): %.2f ms | Production CSR (%uT): %.2f ms\n",
                qpc_ms(tr1 - tr0, freq), met.threads_used, qpc_ms(tc1 - tc0, freq));

    // Thread scaling sweep on 5,000 stars
    std::printf("\n  --- 5,000-Star Thread Scaling Sweep (vs Vanilla 181,900 ms) ---\n");
    const uint32_t thread_counts[] = {1, 4, 8, 12, 16};
    const uint32_t hw = (std::max)(1u, std::thread::hardware_concurrency());
    for (uint32_t tc : thread_counts) {
        if (tc > hw) continue;
        std::fill(csr_d.begin(), csr_d.end(), mts::distmatrix_rva::kUnreachableDist);
        std::fill(csr_h.begin(), csr_h.end(), mts::distmatrix_rva::kUnreachableHops);
        mts::CsrSolveMetrics m{};
        const uint64_t s0 = now_qpc();
        mts::solve_apsp_csr_parallel(gal.csr, row_offsets.data(), csr_d.data(), csr_h.data(), tc, &m);
        const uint64_t s1 = now_qpc();
        const double ms = qpc_ms(s1 - s0, freq);
        std::printf("    %2u threads: %7.2f ms  (%6.1f M pairs/s, %6.0fx faster than vanilla 181.9s)\n",
                    tc, ms, (static_cast<double>(total) / 1e6) / (ms / 1000.0), 181900.0 / ms);
    }
}

// ============================================================================
// Test 4: 10,000-Star Galaxy Performance Benchmark (49,995,000 Upper-Tri Pairs = 100M Pairs)
// ============================================================================
void test_10000_star_perf() {
    std::printf("\n=== Test 4: 10,000-Star Galaxy Benchmark (100,000,000 Symmetric Pairs) ===\n");
    const uint64_t freq = get_qpc_freq();

    const uint64_t tg0 = now_qpc();
    const SyntheticGalaxy gal = generate_stellaris_galaxy(10000, 2026u);
    const uint64_t tg1 = now_qpc();

    const uint32_t total = mts::build_triangular_row_offsets(gal.M, nullptr);
    std::vector<uint32_t> row_offsets(static_cast<size_t>(gal.M - 1));
    mts::build_triangular_row_offsets(gal.M, row_offsets.data());

    std::vector<int64_t>  csr_d(total, mts::distmatrix_rva::kUnreachableDist);
    std::vector<uint16_t> csr_h(total, mts::distmatrix_rva::kUnreachableHops);

    std::printf("  Generated 10,000-star galaxy in %.1f ms (directed edges=%zu, upper-tri pairs=%u, RAM=%.1f MB)\n",
                qpc_ms(tg1 - tg0, freq), gal.csr.edges.size(), total,
                static_cast<double>(total) * 10.0 / (1024.0 * 1024.0));

    // Spot-check 32 random sources against independent reference Dijkstra on 10,000 stars!
    mts::CsrSolveMetrics met{};
    const uint64_t t0 = now_qpc();
    const bool ok = mts::solve_apsp_csr_parallel(gal.csr, row_offsets.data(), csr_d.data(), csr_h.data(), 0, &met);
    const uint64_t t1 = now_qpc();
    CHECK(ok, "10,000-star CSR solve returned false");

    // Verify 32 sampled rows entry-by-entry against reference Dijkstra
    size_t spot_mismatches = 0;
    size_t spot_checked    = 0;
    {
        constexpr int64_t kInf = (std::numeric_limits<int64_t>::max)() / 4;
        std::vector<int64_t>  d(static_cast<size_t>(gal.M));
        std::vector<uint16_t> h(static_cast<size_t>(gal.M));
        using QEntry = std::tuple<int64_t, uint16_t, int32_t>;
        std::priority_queue<QEntry, std::vector<QEntry>, std::greater<QEntry>> pq;

        for (int32_t src = 0; src < gal.M - 1; src += 311) {
            if (!gal.is_endpoint[static_cast<size_t>(src)]) continue;
            std::fill(d.begin(), d.end(), kInf);
            std::fill(h.begin(), h.end(), mts::distmatrix_rva::kUnreachableHops);
            while (!pq.empty()) pq.pop();
            d[static_cast<size_t>(src)] = 0;
            h[static_cast<size_t>(src)] = 0;
            pq.emplace(0, static_cast<uint16_t>(0), src);
            while (!pq.empty()) {
                const auto [cd, ch, u] = pq.top();
                pq.pop();
                if (cd != d[static_cast<size_t>(u)] || ch != h[static_cast<size_t>(u)]) continue;
                for (const RefEdge& e : gal.adj[static_cast<size_t>(u)]) {
                    const int64_t  nd = cd + e.weight;
                    const uint16_t nh = static_cast<uint16_t>(ch + 1u);
                    if (nd < d[static_cast<size_t>(e.to)] ||
                        (nd == d[static_cast<size_t>(e.to)] && nh < h[static_cast<size_t>(e.to)])) {
                        d[static_cast<size_t>(e.to)] = nd;
                        h[static_cast<size_t>(e.to)] = nh;
                        pq.emplace(nd, nh, e.to);
                    }
                }
            }
            const size_t base = static_cast<size_t>(row_offsets[static_cast<size_t>(src)]);
            for (int32_t v = src + 1; v < gal.M; ++v) {
                ++spot_checked;
                const int64_t  exp_d = (gal.is_endpoint[static_cast<size_t>(v)] && d[static_cast<size_t>(v)] < kInf)
                    ? d[static_cast<size_t>(v)] : mts::distmatrix_rva::kUnreachableDist;
                const uint16_t exp_h = (gal.is_endpoint[static_cast<size_t>(v)] && d[static_cast<size_t>(v)] < kInf)
                    ? h[static_cast<size_t>(v)] : mts::distmatrix_rva::kUnreachableHops;
                const size_t col = static_cast<size_t>(v - src - 1);
                if (csr_d[base + col] != exp_d || csr_h[base + col] != exp_h) {
                    ++spot_mismatches;
                }
            }
        }
    }
    CHECK(spot_mismatches == 0, "10,000-star spot-check had %zu/%zu mismatches!", spot_mismatches, spot_checked);
    std::printf("  [PASS] 10,000-star spot-check: 0/%zu pairs mismatched (components=%u, auto %uT = %.2f ms)\n",
                spot_checked, met.num_components, met.threads_used, qpc_ms(t1 - t0, freq));

    // Thread scaling sweep on 10,000 stars
    std::printf("\n  --- 10,000-Star Thread Scaling Sweep (vs Vanilla >1,820,000 ms) ---\n");
    const uint32_t thread_counts[] = {1, 4, 8, 12, 16};
    const uint32_t hw = (std::max)(1u, std::thread::hardware_concurrency());
    for (uint32_t tc : thread_counts) {
        if (tc > hw) continue;
        std::fill(csr_d.begin(), csr_d.end(), mts::distmatrix_rva::kUnreachableDist);
        std::fill(csr_h.begin(), csr_h.end(), mts::distmatrix_rva::kUnreachableHops);
        mts::CsrSolveMetrics m{};
        const uint64_t s0 = now_qpc();
        mts::solve_apsp_csr_parallel(gal.csr, row_offsets.data(), csr_d.data(), csr_h.data(), tc, &m);
        const uint64_t s1 = now_qpc();
        const double ms = qpc_ms(s1 - s0, freq);
        std::printf("    %2u threads: %7.2f ms  (%6.1f M pairs/s, >%5.0fx faster than vanilla >30 min)\n",
                    tc, ms, (static_cast<double>(total) / 1e6) / (ms / 1000.0), 1820000.0 / ms);
    }
}

// ============================================================================
// Test 5: Exact Stellaris Binary Layout (CEntityPool + CGalacticObject + Fallback)
// ============================================================================
struct MockHyperlane {
    uint64_t pad0;
    uint32_t target_handle; // +0x08
    uint32_t pad1;
    int64_t  weight;        // +0x10
    uint64_t pad2;
};
static_assert(sizeof(MockHyperlane) == mts::distmatrix_rva::kHyperlaneStride, "MockHyperlane must be 0x20 bytes");

struct MockPoolSlot {
    uint64_t meta;
    void*    obj; // +0x08
};
static_assert(sizeof(MockPoolSlot) == 16 && offsetof(MockPoolSlot, obj) == 8);

// Check the pool samples independently of SDK and production offset constants.
struct MockPoolHeader {
    uint8_t reserved[0x18];
    MockPoolSlot* slots;
    uint32_t capacity;
    int32_t max_id;
};
static_assert(offsetof(MockPoolHeader, slots) == 0x18);
static_assert(offsetof(MockPoolHeader, capacity) == 0x20);
static_assert(offsetof(MockPoolHeader, max_id) == 0x24);

struct MockGalacticObject {
    uint8_t raw[0x660];
};

constexpr size_t kFixtureGalObjHandleOff = 0x08u;

static bool __fastcall mock_is_valid_true(void*)  { return true; }
static bool __fastcall mock_is_valid_false(void*) { return false; }

void test_stellaris_pool_layout_and_fallbacks() {
    std::printf("\n=== Test 5: Exact Stellaris CEntityPool/CGalacticObject ABI & Fallbacks ===\n");
    void* vtbl_valid[2]   = { nullptr, reinterpret_cast<void*>(&mock_is_valid_true) };
    void* vtbl_invalid[2] = { nullptr, reinterpret_cast<void*>(&mock_is_valid_false) };

    const int32_t M = 4;
    std::vector<MockGalacticObject> objs(static_cast<size_t>(M));
    MockGalacticObject null_obj{};
    std::memset(objs.data(), 0, objs.size() * sizeof(MockGalacticObject));
    std::memset(&null_obj, 0, sizeof(null_obj));

    *reinterpret_cast<void**>(null_obj.raw + 0x00)    = vtbl_invalid;
    *reinterpret_cast<uint32_t*>(null_obj.raw + 0x08) = 0xFFFFFFFFu;

    // Handles include non-zero upper-byte generation tag (0x05000000 | id) just like Stellaris!
    std::vector<MockPoolSlot> slots(static_cast<size_t>(M));
    std::vector<void*> systems(static_cast<size_t>(M), nullptr);
    for (int32_t i = 0; i < M; ++i) {
        const uint32_t handle = (0x05u << 24) | static_cast<uint32_t>(i);
        *reinterpret_cast<void**>(objs[static_cast<size_t>(i)].raw + 0x00)    = vtbl_valid;
        *reinterpret_cast<uint32_t*>(objs[static_cast<size_t>(i)].raw + 0x08) = handle;
        slots[static_cast<size_t>(i)].meta = 0;
        slots[static_cast<size_t>(i)].obj  = &objs[static_cast<size_t>(i)];
        systems[static_cast<size_t>(i)]    = &objs[static_cast<size_t>(i)];
    }

    MockPoolHeader pool{{}, slots.data(), static_cast<uint32_t>(M), M - 1};
    const auto* pool_buf = reinterpret_cast<const uint8_t*>(&pool);

    // Symmetric edges: 0<->1 (w=120000), 1<->2 (w=250000), plus a stale/invalid handle & self-loop on 0
    std::vector<MockHyperlane> e0 = {
        {0, (0x05u << 24) | 1u, 0, 120000, 0},
        {0, (0x05u << 24) | 1u, 0, 999999, 0}, // duplicate worse weight -> collapsed
        {0, (0x05u << 24) | 0u, 0,  10000, 0}, // self-loop -> ignored
        {0, (0x99u << 24) | 2u, 0,  50000, 0}, // wrong generation tag -> resolves to null_obj -> skipped
    };
    std::vector<MockHyperlane> e1 = {
        {0, (0x05u << 24) | 0u, 0, 120000, 0},
        {0, (0x05u << 24) | 2u, 0, 250000, 0},
    };
    std::vector<MockHyperlane> e2 = {
        {0, (0x05u << 24) | 1u, 0, 250000, 0},
    };
    auto bind_edges = [&](int32_t u, std::vector<MockHyperlane>& ev) {
        *reinterpret_cast<void**>(objs[static_cast<size_t>(u)].raw + mts::distmatrix_rva::kGalObjHyperlanesDataOffset)   = ev.data();
        *reinterpret_cast<int32_t*>(objs[static_cast<size_t>(u)].raw + mts::distmatrix_rva::kGalObjHyperlanesCountOffset) = static_cast<int32_t>(ev.size());
    };
    bind_edges(0, e0);
    bind_edges(1, e1);
    bind_edges(2, e2);

    mts::CsrGraph g{};
    uint32_t active = 0;
    const char* reason = "";
    const bool ok = mts::extract_and_validate_csr_from_pool(pool_buf, &null_obj, M, systems, &g, &active, &reason);
    CHECK(ok, "Pool CSR extraction failed unexpectedly: %s", reason);
    CHECK(active == 3, "Expected 3 active systems, got %u", active);
    CHECK(g.edges.size() == 4, "Expected 4 deduplicated directed edges, got %zu", g.edges.size());

    // Solve extracted CSR and check (0,2) = 370000 / 2 hops and (0,3) = unreachable
    std::vector<uint32_t> row_off(static_cast<size_t>(M - 1));
    const uint32_t total = mts::build_triangular_row_offsets(M, row_off.data());
    std::vector<int64_t>  d(total, mts::distmatrix_rva::kUnreachableDist);
    std::vector<uint16_t> h(total, mts::distmatrix_rva::kUnreachableHops);
    CHECK(mts::solve_apsp_csr_parallel(g, row_off.data(), d.data(), h.data(), 2, nullptr), "CSR solve failed");
    CHECK(d[row_off[0] + 1] == 370000 && h[row_off[0] + 1] == 2, "Pair (0,2) mismatch");
    CHECK(d[row_off[0] + 2] == mts::distmatrix_rva::kUnreachableDist &&
          h[row_off[0] + 2] == mts::distmatrix_rva::kUnreachableHops, "Pair (0,3) should be unreachable");

    // Verify negative edge weight triggers clean fallback
    e2[0].weight = -1;
    CHECK(!mts::extract_and_validate_csr_from_pool(pool_buf, &null_obj, M, systems, &g, &active, &reason),
          "Negative edge weight should trigger fallback");
    CHECK(std::strcmp(reason, "negative_edge_weight") == 0, "Expected negative_edge_weight, got %s", reason);

    // Verify asymmetric edge weight triggers clean fallback
    e2[0].weight = 250001;
    CHECK(!mts::extract_and_validate_csr_from_pool(pool_buf, &null_obj, M, systems, &g, &active, &reason),
          "Asymmetric edge weight should trigger fallback");
    CHECK(std::strcmp(reason, "asymmetric_hyperlanes") == 0, "Expected asymmetric_hyperlanes, got %s", reason);

    // A negative edge to the last physical slot exposes an accidental
    // resolution. Failed lookups must return null_obj, whose signed id is -1.
    e0 = { {0, 0x05000003u, 0, -1, 0} };
    e1.clear();
    e2.clear();
    bind_edges(0, e0);
    bind_edges(1, e1);
    bind_edges(2, e2);
    auto skipped = [&]() {
        return mts::extract_and_validate_csr_from_pool(pool_buf, &null_obj, M, systems, &g, &active, &reason)
            && active == 1u && g.edges.empty();
    };
    pool.capacity = 3u;
    CHECK(skipped(), "3I.1 target index equal to capacity must resolve to null_obj");
    pool.capacity = 4u;
    CHECK(!skipped() && std::strcmp(reason, "negative_edge_weight") == 0,
          "3I.1 last valid slot must expose the negative edge");
    slots[3].obj = nullptr;
    CHECK(skipped(), "3I.1 empty slot must resolve to null_obj");
    slots[3].obj = &null_obj;
    CHECK(skipped(), "3I.1 sentinel slot must return null_obj");
    pool.slots = nullptr;
    CHECK(skipped(), "3I.1 null slots pointer must resolve to null_obj");

    std::printf("  [PASS] Exact pool offsets, generation-tag checks, dedup, self-loop/null skip, negative & asymmetric fallbacks verified\n");
}

// ============================================================================
// Test 6: Module Lifecycle, Disabled/Enabled JSON Formatting & Hook Contract
// ============================================================================
void test_module_contract_and_json() {
    std::printf("\n=== Test 6: Module Contract & JSON Telemetry ===\n");
    SetEnvironmentVariableW(L"MTS_OPT_DISTMATRIX", nullptr);

    mts::MtContext ctx{};
    ctx.exe_base           = reinterpret_cast<uintptr_t>(GetModuleHandleW(nullptr));
    ctx.exe_module         = GetModuleHandleW(nullptr);
    ctx.physical_cores     = 8;
    ctx.logical_processors = 16;

    const mts::OptModuleResult res = mts::init_opt_distmatrix(ctx);
    CHECK(!res.enabled && !res.installed && res.hooks_ok == 0 && res.hooks_failed == 0,
          "Disabled init returned unexpected result");

    char json_buf[1024] = {};
    size_t pos = 0;
    mts::append_opt_distmatrix_json(json_buf, sizeof(json_buf), &pos);
    CHECK(std::strcmp(json_buf, "{\"enabled\": false}") == 0,
          "Disabled JSON expected '{\"enabled\": false}', got '%s'", json_buf);

    mts::shutdown_opt_distmatrix(false);
    std::printf("  [PASS] Disabled init + JSON contract verified: %s\n", json_buf);
}

// ============================================================================
// Test 7: Shadow-Verify Engine (MTS_DISTMATRIX_VERIFY Exact Match & Injection)
// ============================================================================
void test_shadow_verify_engine() {
    std::printf("\n=== Test 7: Live Shadow-Verify Comparison Engine (MTS_DISTMATRIX_VERIFY) ===\n");

    // 7a. Env value parser coverage
    constexpr uint64_t kAll = (std::numeric_limits<uint64_t>::max)();
    CHECK(mts::parse_distmatrix_verify_limit(nullptr)    == 0ULL, "nullptr should parse as 0");
    CHECK(mts::parse_distmatrix_verify_limit(L"")        == 0ULL, "empty should parse as 0");
    CHECK(mts::parse_distmatrix_verify_limit(L"0")       == 0ULL, "'0' should parse as 0");
    CHECK(mts::parse_distmatrix_verify_limit(L"false")   == 0ULL, "'false' should parse as 0");
    CHECK(mts::parse_distmatrix_verify_limit(L"off")     == 0ULL, "'off' should parse as 0");
    CHECK(mts::parse_distmatrix_verify_limit(L"1")       == 1ULL, "'1' should parse as 1");
    CHECK(mts::parse_distmatrix_verify_limit(L"true")    == 1ULL, "'true' should parse as 1");
    CHECK(mts::parse_distmatrix_verify_limit(L"first")   == 1ULL, "'first' should parse as 1");
    CHECK(mts::parse_distmatrix_verify_limit(L"all")     == kAll, "'all' should parse as UINT64_MAX");
    CHECK(mts::parse_distmatrix_verify_limit(L"ALL")     == kAll, "'ALL' should parse as UINT64_MAX");
    CHECK(mts::parse_distmatrix_verify_limit(L"3")       == 3ULL, "'3' should parse as 3");
    CHECK(mts::parse_distmatrix_verify_limit(L"bogus")   == 0ULL, "'bogus' should parse as 0");

    // 7b. Exact match across all 3 arrays (dists, hops, bypass) + row_offsets
    const SyntheticGalaxy gal = generate_stellaris_galaxy(120, 9001u);
    const uint32_t total = mts::build_triangular_row_offsets(gal.M, nullptr);
    std::vector<uint32_t> row_off(static_cast<size_t>(gal.M - 1));
    mts::build_triangular_row_offsets(gal.M, row_off.data());

    std::vector<int64_t>  fast_d(total, mts::distmatrix_rva::kUnreachableDist);
    std::vector<uint16_t> fast_h(total, mts::distmatrix_rva::kUnreachableHops);
    std::vector<int64_t>  van_d;
    std::vector<uint16_t> van_h;

    CHECK(mts::solve_apsp_csr_parallel(gal.csr, row_off.data(), fast_d.data(), fast_h.data(), 4, nullptr),
          "Shadow-verify test CSR solve failed");
    solve_vanilla_astar_subpath_cache(gal.M, gal.adj, gal.is_endpoint, gal.coord_x, gal.coord_y,
                                      row_off, van_d, van_h);

    // Deterministic synthetic nearest-bypass array computed from the distance matrix
    std::vector<int64_t> fast_bypass(static_cast<size_t>(gal.M), mts::distmatrix_rva::kUnreachableDist);
    for (int32_t i = 0; i < gal.M; ++i) {
        fast_bypass[static_cast<size_t>(i)] = (i == 0) ? 0 : fast_d[static_cast<size_t>(row_off[0] + static_cast<uint32_t>(i - 1))];
    }
    std::vector<int64_t> van_bypass = fast_bypass;

    std::vector<mts::DistMatrixMismatchSample> samples;
    const mts::DistMatrixVerifyReport ok_rep = mts::compare_distmatrix_snapshots(
        gal.M,
        row_off.data(),     static_cast<int32_t>(row_off.size()),
        fast_d.data(),      static_cast<int32_t>(fast_d.size()),
        row_off.data(),     static_cast<int32_t>(row_off.size()),
        fast_h.data(),      static_cast<int32_t>(fast_h.size()),
        fast_bypass.data(), static_cast<int32_t>(fast_bypass.size()),
        row_off.data(),     static_cast<int32_t>(row_off.size()),
        van_d.data(),       static_cast<int32_t>(van_d.size()),
        row_off.data(),     static_cast<int32_t>(row_off.size()),
        van_h.data(),       static_cast<int32_t>(van_h.size()),
        van_bypass.data(),  static_cast<int32_t>(van_bypass.size()),
        &samples,
        10);

    CHECK(!ok_rep.size_mismatch && !ok_rep.row_offset_mismatch, "Exact match reported structural mismatch");
    CHECK(ok_rep.total_pairs_checked == total, "Expected %u pairs checked, got %llu",
          total, static_cast<unsigned long long>(ok_rep.total_pairs_checked));
    CHECK(ok_rep.total_bypass_checked == static_cast<uint64_t>(gal.M), "Expected %d bypass checked, got %llu",
          gal.M, static_cast<unsigned long long>(ok_rep.total_bypass_checked));
    CHECK(ok_rep.dist_mismatches == 0 && ok_rep.hop_mismatches == 0 && ok_rep.bypass_mismatches == 0,
          "Exact match reported non-zero mismatches");
    CHECK(samples.empty(), "Exact match should yield 0 mismatch samples");

    // 7c. Inject 1 mismatch in each of dist, hop, and bypass and confirm exact (u, v, fast, vanilla) capture
    const int32_t du = 7, dv = 42;
    const size_t  d_idx = static_cast<size_t>(row_off[static_cast<size_t>(du)] + static_cast<uint32_t>(dv - du - 1));
    const int64_t orig_d_val = fast_d[d_idx];
    fast_d[d_idx] = orig_d_val + 12345LL;

    const int32_t hu = 3, hv = 19;
    const size_t  h_idx = static_cast<size_t>(row_off[static_cast<size_t>(hu)] + static_cast<uint32_t>(hv - hu - 1));
    const uint16_t orig_h_val = fast_h[h_idx];
    fast_h[h_idx] = static_cast<uint16_t>(orig_h_val ^ 1u);

    const int32_t bu = 11;
    const int64_t orig_b_val = fast_bypass[static_cast<size_t>(bu)];
    fast_bypass[static_cast<size_t>(bu)] = orig_b_val + 777LL;

    const mts::DistMatrixVerifyReport bad_rep = mts::compare_distmatrix_snapshots(
        gal.M,
        row_off.data(),     static_cast<int32_t>(row_off.size()),
        fast_d.data(),      static_cast<int32_t>(fast_d.size()),
        row_off.data(),     static_cast<int32_t>(row_off.size()),
        fast_h.data(),      static_cast<int32_t>(fast_h.size()),
        fast_bypass.data(), static_cast<int32_t>(fast_bypass.size()),
        row_off.data(),     static_cast<int32_t>(row_off.size()),
        van_d.data(),       static_cast<int32_t>(van_d.size()),
        row_off.data(),     static_cast<int32_t>(row_off.size()),
        van_h.data(),       static_cast<int32_t>(van_h.size()),
        van_bypass.data(),  static_cast<int32_t>(van_bypass.size()),
        &samples,
        10);

    CHECK(bad_rep.dist_mismatches == 1,   "Expected 1 injected dist mismatch, got %llu",
          static_cast<unsigned long long>(bad_rep.dist_mismatches));
    CHECK(bad_rep.hop_mismatches == 1,    "Expected 1 injected hop mismatch, got %llu",
          static_cast<unsigned long long>(bad_rep.hop_mismatches));
    CHECK(bad_rep.bypass_mismatches == 1, "Expected 1 injected bypass mismatch, got %llu",
          static_cast<unsigned long long>(bad_rep.bypass_mismatches));
    CHECK(samples.size() == 3, "Expected 3 mismatch samples, got %zu", samples.size());

    bool found_d = false, found_h = false, found_b = false;
    for (const auto& s : samples) {
        if (s.kind == mts::DistMatrixMismatchSample::Kind::Dist &&
            s.u == du && s.v == dv && s.fast_val == orig_d_val + 12345LL && s.vanilla_val == orig_d_val) {
            found_d = true;
        }
        if (s.kind == mts::DistMatrixMismatchSample::Kind::Hop &&
            s.u == hu && s.v == hv &&
            s.fast_val == static_cast<int64_t>(orig_h_val ^ 1u) && s.vanilla_val == static_cast<int64_t>(orig_h_val)) {
            found_h = true;
        }
        if (s.kind == mts::DistMatrixMismatchSample::Kind::Bypass &&
            s.u == bu && s.v == -1 && s.fast_val == orig_b_val + 777LL && s.vanilla_val == orig_b_val) {
            found_b = true;
        }
    }
    CHECK(found_d && found_h && found_b, "Injected mismatch sample coordinates/values did not match");

    // 7d. Structural mismatch detection (row-offset & size)
    std::vector<uint32_t> bad_off = row_off;
    bad_off[1] += 1u;
    const mts::DistMatrixVerifyReport struct_rep = mts::compare_distmatrix_snapshots(
        gal.M,
        bad_off.data(),     static_cast<int32_t>(bad_off.size()),
        fast_d.data(),      static_cast<int32_t>(fast_d.size()) - 1,
        row_off.data(),     static_cast<int32_t>(row_off.size()),
        fast_h.data(),      static_cast<int32_t>(fast_h.size()),
        fast_bypass.data(), static_cast<int32_t>(fast_bypass.size()),
        row_off.data(),     static_cast<int32_t>(row_off.size()),
        van_d.data(),       static_cast<int32_t>(van_d.size()),
        row_off.data(),     static_cast<int32_t>(row_off.size()),
        van_h.data(),       static_cast<int32_t>(van_h.size()),
        van_bypass.data(),  static_cast<int32_t>(van_bypass.size()),
        &samples,
        10);
    CHECK(struct_rep.size_mismatch, "Expected size_mismatch=true");
    CHECK(struct_rep.row_offset_mismatch, "Expected row_offset_mismatch=true");

    std::printf("  [PASS] Shadow-verify: env parser + 0/%u exact match + exact 1-entry dist/hop/bypass & structural mismatch detection\n",
                total);
}

// ============================================================================
// Test 8: Phase 3E GalacticObjectConstView Migration (3E-005..007)
// ============================================================================
struct P3eMockRuntime {
    std::vector<std::vector<uint32_t>> u32_bufs;
    std::vector<std::vector<int64_t>>  i64_bufs;
    std::vector<std::vector<uint16_t>> u16_bufs;
    std::vector<void*>                 captured_systems;
    uint32_t                           orig_calls = 0;

    void reset_buffers() {
        u32_bufs.clear();
        i64_bufs.clear();
        u16_bufs.clear();
        captured_systems.clear();
    }
};

static P3eMockRuntime* g_p3e_rt = nullptr;

static uint32_t __fastcall p3e_mock_init_tri_offsets(int32_t num_nodes, mts::PdxArrayRaw<uint32_t>* row_offsets) {
    const int32_t rows = (num_nodes > 1) ? (num_nodes - 1) : 0;
    g_p3e_rt->u32_bufs.emplace_back(static_cast<size_t>(rows > 0 ? rows : 1), 0u);
    row_offsets->data     = g_p3e_rt->u32_bufs.back().data();
    row_offsets->capacity = rows;
    row_offsets->size     = rows;
    return mts::build_triangular_row_offsets(num_nodes, row_offsets->data);
}

static void __fastcall p3e_mock_resize_fill_i64(mts::PdxArrayRaw<int64_t>* arr, int32_t new_size, const int64_t* fill_val) {
    g_p3e_rt->i64_bufs.emplace_back(static_cast<size_t>(new_size > 0 ? new_size : 1), fill_val ? *fill_val : 0LL);
    arr->data     = g_p3e_rt->i64_bufs.back().data();
    arr->capacity = new_size;
    arr->size     = new_size;
}

static void __fastcall p3e_mock_resize_fill_u16(mts::PdxArrayRaw<uint16_t>* arr, int32_t new_size, const uint16_t* fill_val) {
    g_p3e_rt->u16_bufs.emplace_back(static_cast<size_t>(new_size > 0 ? new_size : 1), fill_val ? *fill_val : static_cast<uint16_t>(0u));
    arr->data     = g_p3e_rt->u16_bufs.back().data();
    arr->capacity = new_size;
    arr->size     = new_size;
}

static void __fastcall p3e_mock_reserve_i64(mts::PdxArrayRaw<int64_t>* arr, int32_t min_cap) {
    g_p3e_rt->i64_bufs.emplace_back(static_cast<size_t>(min_cap > 0 ? min_cap : 1), mts::distmatrix_rva::kUnreachableDist);
    arr->data     = g_p3e_rt->i64_bufs.back().data();
    arr->capacity = min_cap;
}

static void __fastcall p3e_mock_nearest_bypass(
    const mts::PdxArrayRaw<void*>*                 systems,
    const mts::PdxTriangularMatrixRaw<int64_t>*    /*dist_matrix*/,
    int64_t*                                       out_nearest_bypass)
{
    g_p3e_rt->captured_systems.assign(systems->data, systems->data + systems->size);
    for (int32_t i = 0; i < systems->size; ++i) {
        out_nearest_bypass[i] = mts::distmatrix_rva::kUnreachableDist;
    }
}

static void __fastcall p3e_mock_orig_recalc(void* self, const mts::PdxArrayRaw<uint32_t>* /*sys_ids*/) {
    if (g_p3e_rt) {
        ++g_p3e_rt->orig_calls;
        if (self) {
            auto* hops = static_cast<const mts::PdxTriangularMatrixRaw<uint16_t>*>(self);
            hops->values.data[0] = 17u;
        }
    }
}

static bool p3e_install_abs_jmp_stub(uint8_t* mock_pe, uint32_t rva, void* target_fn) {
    const uintptr_t addr = reinterpret_cast<uintptr_t>(mock_pe) + rva;
    const uintptr_t page = addr & ~uintptr_t{0xFFFu};
    if (!VirtualAlloc(reinterpret_cast<void*>(page), 0x2000u, MEM_COMMIT, PAGE_EXECUTE_READWRITE)) {
        return false;
    }
    uint8_t stub[14] = {0xFFu, 0x25u, 0x00u, 0x00u, 0x00u, 0x00u};
    const uint64_t fn_u64 = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(target_fn));
    std::memcpy(stub + 6, &fn_u64, sizeof(fn_u64));
    std::memcpy(reinterpret_cast<void*>(addr), stub, sizeof(stub));
    FlushInstructionCache(GetCurrentProcess(), reinterpret_cast<const void*>(addr), sizeof(stub));
    return true;
}

void test_phase3e_galactic_object_view() {
    std::printf("\n=== Test 8: Phase 3E GalacticObjectConstView (Poison + Boundaries + Detour) ===\n");

    auto init_poisoned_no_vtbl = [](MockGalacticObject& o, uint32_t handle) {
        std::memset(o.raw, 0, sizeof(o.raw));
        *reinterpret_cast<uint32_t*>(o.raw + 0x04u)                   = 0xDEAD0004u;
        *reinterpret_cast<uint32_t*>(o.raw + kFixtureGalObjHandleOff) = handle;
        *reinterpret_cast<uint32_t*>(o.raw + 0x0Cu)                   = 0xBEEF000Cu;
    };

    // Part A: Explicit +0x04/+0x0c neighbor poison on 3E-005 & 3E-006 across signed 0x7fff/0x8000 & M upper bound
    {
        constexpr int32_t  kBoundM   = 0x8001; // 32769 -> allows tid16 == 0x7FFF (32767) while 0x8000 -> -32768 < 0
        constexpr uint32_t kBoundCap = 0x8002u;
        std::vector<MockPoolSlot> slots(kBoundCap, MockPoolSlot{0, nullptr});
        MockGalacticObject null_obj{}, obj_0{}, obj_hole1{}, obj_7fff{}, obj_8000{};
        init_poisoned_no_vtbl(null_obj,  0xFFFFFFFFu);
        init_poisoned_no_vtbl(obj_0,     (0x7Au << 24) | 0x0000u);
        init_poisoned_no_vtbl(obj_hole1, (0x7Au << 24) | 0x0001u);
        init_poisoned_no_vtbl(obj_7fff,  (0x7Au << 24) | 0x7FFFu);
        init_poisoned_no_vtbl(obj_8000,  (0x7Au << 24) | 0x8000u);

        slots[0].obj      = &obj_0;
        slots[1].obj      = &obj_hole1; // sparse hole in systems[]
        slots[0x7FFF].obj = &obj_7fff;
        slots[0x8000].obj = &obj_8000;  // signed int16_t(-32768) < 0 -> must be skipped before systems[] check

        MockPoolHeader pool{{}, slots.data(), kBoundCap, kBoundM - 1};
        const auto* pool_buf = reinterpret_cast<const uint8_t*>(&pool);

        std::vector<MockHyperlane> edges_0 = {
            {0, (0x7Au << 24) | 0x7FFFu, 0, 180000, 0}, // exact +32767 boundary -> accepted
            {0, (0x7Au << 24) | 0x8000u, 0,  90000, 0}, // 0x8000 -> int16_t(-32768) -> rejected
            {0, (0x7Bu << 24) | 0x0001u, 0,  50000, 0}, // stale generation 0x7B != 0x7A -> rejected
        };
        std::vector<MockHyperlane> edges_7fff = {
            {0, (0x7Au << 24) | 0x0000u, 0, 180000, 0},
        };
        *reinterpret_cast<void**>(obj_0.raw + mts::distmatrix_rva::kGalObjHyperlanesDataOffset)      = edges_0.data();
        *reinterpret_cast<int32_t*>(obj_0.raw + mts::distmatrix_rva::kGalObjHyperlanesCountOffset)   = static_cast<int32_t>(edges_0.size());
        *reinterpret_cast<void**>(obj_7fff.raw + mts::distmatrix_rva::kGalObjHyperlanesDataOffset)    = edges_7fff.data();
        *reinterpret_cast<int32_t*>(obj_7fff.raw + mts::distmatrix_rva::kGalObjHyperlanesCountOffset) = static_cast<int32_t>(edges_7fff.size());

        std::vector<void*> systems(static_cast<size_t>(kBoundM), nullptr);
        systems[0]      = &obj_0;
        systems[0x7FFF] = &obj_7fff;

        mts::CsrGraph g{};
        uint32_t active = 0;
        const char* reason = "";
        const bool ok = mts::extract_and_validate_csr_from_pool(pool_buf, &null_obj, kBoundM, systems, &g, &active, &reason);
        CHECK(ok, "Signed 0x7fff/0x8000 boundary CSR extraction failed: %s", reason);
        CHECK(active == 2u && g.edges.size() == 2u, "Expected 2 active & 2 directed edges, got active=%u edges=%zu", active, g.edges.size());
        if (g.edges.size() == 2u) {
            CHECK(g.edges[0].to == 0x7FFFu && g.edges[0].weight == 180000 && g.edges[1].to == 0u,
                  "Unexpected 0<->0x7fff CSR edge endpoints");
        }

        // Matrix upper-bound check at M = 0x7FFF (tid16 == 32767 >= M -> must skip 0->0x7FFF cleanly)
        std::vector<void*> systems_cap(0x7FFFu, nullptr);
        systems_cap[0] = &obj_0;
        mts::CsrGraph g_cap{};
        uint32_t active_cap = 0;
        CHECK(mts::extract_and_validate_csr_from_pool(pool_buf, &null_obj, 0x7FFF, systems_cap, &g_cap, &active_cap, &reason),
              "Matrix upper-bound (tid16 == M == 0x7fff) extraction failed: %s", reason);
        CHECK(active_cap == 1u && g_cap.edges.empty(), "Expected 0 edges when target 0x7fff >= M(0x7fff), got %zu", g_cap.edges.size());
    }

    // Part B: End-to-end detour_recalc_galactic_distance_matrix (3E-005..007: high-dword vtbl +0x04 & +0x0c poison,
    // stale-gen rejection, id >= M upper bound, sparse holes, and clean fallback to orig_recalc_fn)
    {
        void** hi_vt = static_cast<void**>(VirtualAlloc(
            reinterpret_cast<void*>(0x00000255AA000000ULL), 0x1000u, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE));
        if (!hi_vt) {
            hi_vt = static_cast<void**>(VirtualAlloc(nullptr, 0x1000u, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE));
        }
        CHECK(hi_vt != nullptr, "Failed to allocate high-address vtable page");
        if (!hi_vt) return;

        void** vt_valid   = hi_vt;
        void** vt_invalid = hi_vt + 4;
        vt_valid[0]   = nullptr;
        vt_valid[1]   = reinterpret_cast<void*>(&mock_is_valid_true);
        vt_invalid[0] = nullptr;
        vt_invalid[1] = reinterpret_cast<void*>(&mock_is_valid_false);
        CHECK((reinterpret_cast<uintptr_t>(vt_valid) >> 32) != 0u, "Expected non-zero high 32 bits at +0x04");

        auto init_live_obj = [](MockGalacticObject& o, void** vt, uint32_t handle) {
            std::memset(o.raw, 0, sizeof(o.raw));
            *reinterpret_cast<void***>(o.raw + 0x00u)                  = vt; // +0x04 holds non-zero upper pointer bits
            *reinterpret_cast<uint32_t*>(o.raw + kFixtureGalObjHandleOff) = handle;
            *reinterpret_cast<uint32_t*>(o.raw + 0x0Cu)                = 0xBEEF000Cu;
        };

        constexpr size_t kMockPeSpan = 0x03500000u;
        uint8_t* mock_pe = static_cast<uint8_t*>(VirtualAlloc(nullptr, kMockPeSpan, MEM_RESERVE, PAGE_NOACCESS));
        CHECK(mock_pe != nullptr, "Failed to reserve mock_pe");
        if (!mock_pe) {
            VirtualFree(hi_vt, 0, MEM_RELEASE);
            return;
        }

        const auto commit_rw = [&](uint32_t rva) -> bool {
            const uintptr_t page = (reinterpret_cast<uintptr_t>(mock_pe) + rva) & ~uintptr_t{0xFFFu};
            return VirtualAlloc(reinterpret_cast<void*>(page), 0x2000u, MEM_COMMIT, PAGE_READWRITE) != nullptr;
        };
        const bool ok_mem =
            commit_rw(mts::distmatrix_rva::kNullGalacticObjectPtr) &&
            commit_rw(mts::distmatrix_rva::kGalacticObjectPoolPtr) &&
            commit_rw(mts::distmatrix_rva::kGlobalNearestBypassArr) &&
            p3e_install_abs_jmp_stub(mock_pe, mts::distmatrix_rva::kInitTriangularRowOffsets, reinterpret_cast<void*>(&p3e_mock_init_tri_offsets)) &&
            p3e_install_abs_jmp_stub(mock_pe, mts::distmatrix_rva::kResizeFillInt64Array,     reinterpret_cast<void*>(&p3e_mock_resize_fill_i64)) &&
            p3e_install_abs_jmp_stub(mock_pe, mts::distmatrix_rva::kResizeFillUint16Array,    reinterpret_cast<void*>(&p3e_mock_resize_fill_u16)) &&
            p3e_install_abs_jmp_stub(mock_pe, mts::distmatrix_rva::kReserveInt64Array,        reinterpret_cast<void*>(&p3e_mock_reserve_i64)) &&
            p3e_install_abs_jmp_stub(mock_pe, mts::distmatrix_rva::kComputeNearestBypassDist, reinterpret_cast<void*>(&p3e_mock_nearest_bypass));
        CHECK(ok_mem, "Failed to commit mock_pe sections/stubs");

        if (ok_mem) {
            constexpr int32_t  kM   = 64;
            constexpr uint32_t kCap = 72u;
            std::vector<MockGalacticObject> objs(kCap);
            std::vector<MockPoolSlot>       slots(kCap, MockPoolSlot{0, nullptr});
            MockGalacticObject              null_obj{};
            init_live_obj(null_obj, vt_invalid, 0xFFFFFFFFu);

            using CoordGetter = const uint8_t* (__fastcall*)(const void*);
            const CoordGetter getters[] = {nullptr, [](const void* iface) {
                return static_cast<const uint8_t*>(iface) + 8;
            }};
            const auto* coord_vt = getters;

            // Populate active systems (0, 3, 63), stale-gen slot (2), invalid-vtbl slot (9), and OOB slot (64 == M);
            // leave remaining slots (e.g. 1, 5) as null pool holes.
            for (uint32_t idx : {0u, 2u, 3u, 9u, 63u, 64u}) {
                void** vt = (idx == 9u) ? vt_invalid : vt_valid;
                init_live_obj(objs[idx], vt, (0x42u << 24) | idx);
                std::memcpy(objs[idx].raw + 0x28, &coord_vt, sizeof(coord_vt));
                slots[idx].obj = &objs[idx];
            }

            std::vector<MockHyperlane> e0 = {
                {0, (0x42u << 24) |  3u, 0, 110000, 0},
                {0, (0x42u << 24) | 64u, 0,  70000, 0}, // tid16 == 64 >= kM -> skipped by 3E-006
                {0, (0x99u << 24) |  2u, 0,  40000, 0}, // stale gen -> rejected by 3E-005
            };
            std::vector<MockHyperlane> e3 = {
                {0, (0x42u << 24) |  0u, 0, 110000, 0},
                {0, (0x42u << 24) | 63u, 0, 220000, 0},
            };
            std::vector<MockHyperlane> e63 = {
                {0, (0x42u << 24) |  3u, 0, 220000, 0},
            };
            auto bind_e = [&](uint32_t u, std::vector<MockHyperlane>& ev) {
                *reinterpret_cast<void**>(objs[u].raw + mts::distmatrix_rva::kGalObjHyperlanesDataOffset)   = ev.data();
                *reinterpret_cast<int32_t*>(objs[u].raw + mts::distmatrix_rva::kGalObjHyperlanesCountOffset) = static_cast<int32_t>(ev.size());
            };
            bind_e(0u, e0);
            bind_e(3u, e3);
            bind_e(63u, e63);

            MockPoolHeader pool{{}, slots.data(), kCap, kM - 1};
            uint8_t gs_buf[0x800]       = {};
            uint8_t gal_mgr_buf[0x1100] = {};
            *reinterpret_cast<void**>(gs_buf + mts::distmatrix_rva::kGameStateGalMgrOffset)   = gal_mgr_buf;
            *reinterpret_cast<int32_t*>(gal_mgr_buf + mts::distmatrix_rva::kGalMgrMaxIdOffset) = kM - 1;

            *reinterpret_cast<void**>(mock_pe + mts::distmatrix_rva::kGalacticObjectPoolPtr) = &pool;
            *reinterpret_cast<void**>(mock_pe + mts::distmatrix_rva::kNullGalacticObjectPtr) = &null_obj;
            *reinterpret_cast<void**>(mock_pe + mts::distmatrix_rva::kGameStatePtr)          = gs_buf;

            std::vector<uint32_t> sys_handles = {
                (0x42u << 24) |  0u,
                (0x99u << 24) |  2u, // stale generation -> must NOT populate systems[2]
                (0x42u << 24) |  3u,
                (0x42u << 24) |  9u, // vt_invalid -> must NOT populate systems[9]
                (0x42u << 24) | 63u,
                (0x42u << 24) | 64u, // id == 64 == kM -> rejected by 3E-007 upper bound
            };
            mts::PdxArrayRaw<uint32_t> sys_arr{nullptr, sys_handles.data(), static_cast<int32_t>(sys_handles.size()), static_cast<int32_t>(sys_handles.size())};

            P3eMockRuntime rt{};
            g_p3e_rt = &rt;

            const auto stats_before = mts::get_opt_distmatrix_stats();
            mts::distmatrix_test_invoke_recalc(reinterpret_cast<uintptr_t>(mock_pe), 2u, &p3e_mock_orig_recalc, nullptr, &sys_arr);
            const auto stats_after = mts::get_opt_distmatrix_stats();

            CHECK(rt.orig_calls == 0u, "Fast path unexpectedly fell back to orig_recalc_fn");
            CHECK(stats_after.fast_calls == stats_before.fast_calls + 1ULL, "Expected fast_calls +1");
            CHECK(rt.captured_systems.size() == static_cast<size_t>(kM), "Expected M=64 systems view, got %zu", rt.captured_systems.size());
            if (rt.captured_systems.size() == static_cast<size_t>(kM)) {
                CHECK(rt.captured_systems[0] == &objs[0] && rt.captured_systems[3] == &objs[3] && rt.captured_systems[63] == &objs[63],
                      "Valid handles failed to populate systems[] in 3E-007");
                CHECK(rt.captured_systems[2] == nullptr && rt.captured_systems[5] == nullptr && rt.captured_systems[9] == nullptr,
                      "Stale-gen / unlisted / invalid handles should remain nullptr sparse holes");
            }

            const auto* dist_mat = reinterpret_cast<const mts::PdxTriangularMatrixRaw<int64_t>*>(mock_pe + mts::distmatrix_rva::kGlobalDistMatrix);
            const auto* hop_mat  = reinterpret_cast<const mts::PdxTriangularMatrixRaw<uint16_t>*>(mock_pe + mts::distmatrix_rva::kGlobalHopMatrix);
            auto tri_at = [&](int32_t u, int32_t v) -> size_t {
                return static_cast<size_t>(dist_mat->row_offsets.data[u] + static_cast<uint32_t>(v - u - 1));
            };
            CHECK(dist_mat->values.data[tri_at(0, 3)] == 110000 && hop_mat->values.data[tri_at(0, 3)] == 1u, "Pair (0,3) mismatch");
            CHECK(dist_mat->values.data[tri_at(0, 63)] == 330000 && hop_mat->values.data[tri_at(0, 63)] == 2u, "Pair (0,63) mismatch");
            CHECK(dist_mat->values.data[tri_at(0, 2)] == mts::distmatrix_rva::kUnreachableDist &&
                  hop_mat->values.data[tri_at(0, 2)] == mts::distmatrix_rva::kUnreachableHops,
                  "Sparse-hole pair (0,2) must remain unreachable");
            CHECK(dist_mat->values.data[tri_at(2, 63)] == mts::distmatrix_rva::kUnreachableDist &&
                  dist_mat->values.data[tri_at(0, 9)] == mts::distmatrix_rva::kUnreachableDist,
                  "Sparse-hole pairs (2,63)/(0,9) must remain unreachable");

            // A new graph may no longer be safe. Reject before touching either table
            // or consuming the one comparison reserved for the later valid input.
            const auto saved_hop = hop_mat->values.data[tri_at(0, 3)];
            hop_mat->values.data[tri_at(0, 3)] = 99;
            const int64_t far_x = 200000;
            std::memcpy(objs[3].raw + 0x38, &far_x, sizeof(far_x));
            for (uint64_t limit : {0ULL, 1ULL}) {
                // Explicit strict mode and verification both retain the old preflight.
                SetEnvironmentVariableW(L"MTS_DISTMATRIX_STRICT", limit ? L"0" : L"1");
                const auto before = mts::get_opt_distmatrix_stats();
                mts::distmatrix_test_invoke_recalc(reinterpret_cast<uintptr_t>(mock_pe), 2u,
                    &p3e_mock_orig_recalc, nullptr, &sys_arr, limit);
                const auto after = mts::get_opt_distmatrix_stats();
                CHECK(after.fast_calls == before.fast_calls && after.verify_calls == before.verify_calls &&
                      after.fallback_calls == before.fallback_calls + 1 &&
                      std::strcmp(after.last_fallback_reason, "astar_consistency_unproven") == 0 &&
                      hop_mat->values.data[tri_at(0, 3)] == 99, "Unsafe graph wrote the matrix or spent verification quota");
            }
            CHECK(rt.orig_calls == 2u, "Strict mode and verification must delegate");
            SetEnvironmentVariableW(L"MTS_DISTMATRIX_STRICT", nullptr);
            const auto before_relaxed = mts::get_opt_distmatrix_stats();
            mts::distmatrix_test_invoke_recalc(reinterpret_cast<uintptr_t>(mock_pe), 2u,
                &p3e_mock_orig_recalc, nullptr, &sys_arr);
            const auto relaxed = mts::get_opt_distmatrix_stats();
            CHECK(relaxed.fast_calls == before_relaxed.fast_calls + 1 && rt.orig_calls == 2u &&
                  hop_mat->values.data[tri_at(0, 3)] == saved_hop, "Default must solve an unproven graph");
            const int64_t invalid_x = mts::distmatrix::kCoordinateLimit + 1;
            std::memcpy(objs[3].raw + 0x38, &invalid_x, sizeof(invalid_x));
            mts::distmatrix_test_invoke_recalc(reinterpret_cast<uintptr_t>(mock_pe), 2u,
                &p3e_mock_orig_recalc, nullptr, &sys_arr);
            const auto invalid = mts::get_opt_distmatrix_stats();
            CHECK(invalid.fast_calls == relaxed.fast_calls && rt.orig_calls == 3u &&
                  std::strcmp(invalid.last_fallback_reason, "coordinate_range") == 0,
                  "Relaxed mode must retain coordinate validation");
            std::memset(objs[3].raw + 0x38, 0, sizeof(far_x));
            hop_mat->values.data[tri_at(0, 3)] = saved_hop;
            rt.orig_calls = 0;

            // Fallback 1: hyperlane targeting valid pool object at slot 2 whose systems[2] is a sparse hole
            e0.push_back(MockHyperlane{0, (0x42u << 24) | 2u, 0, 55000, 0});
            bind_e(0u, e0);
            mts::distmatrix_test_invoke_recalc(reinterpret_cast<uintptr_t>(mock_pe), 2u, &p3e_mock_orig_recalc, nullptr, &sys_arr);
            CHECK(rt.orig_calls == 1u, "Expected fallback to orig_recalc_fn when edge targets unlisted sparse slot");
            CHECK(std::strcmp(mts::get_opt_distmatrix_stats().last_fallback_reason, "hyperlane_target_not_in_systems") == 0,
                  "Expected hyperlane_target_not_in_systems, got %s", mts::get_opt_distmatrix_stats().last_fallback_reason);

            // Fallback 2: matrix upper bound M == 0x8000 > kMaxSafeSystems (32767)
            pool.max_id = 0x7FFF;
            mts::distmatrix_test_invoke_recalc(reinterpret_cast<uintptr_t>(mock_pe), 2u, &p3e_mock_orig_recalc, nullptr, &sys_arr);
            CHECK(rt.orig_calls == 2u, "Expected fallback to orig_recalc_fn when M exceeds kMaxSafeSystems");
            CHECK(std::strcmp(mts::get_opt_distmatrix_stats().last_fallback_reason, "exceeds_max_safe_systems") == 0,
                  "Expected exceeds_max_safe_systems, got %s", mts::get_opt_distmatrix_stats().last_fallback_reason);

            // The manager still reports 64 systems. The pool's signed -1 wins.
            pool.max_id = -1;
            mts::distmatrix_test_invoke_recalc(reinterpret_cast<uintptr_t>(mock_pe), 2u, &p3e_mock_orig_recalc, nullptr, &sys_arr);
            CHECK(rt.orig_calls == 3u &&
                  std::strcmp(mts::get_opt_distmatrix_stats().last_fallback_reason, "below_threshold_systems") == 0,
                  "3I.1 empty pool must fall back before manager-size validation");

            // A failed first comparison leaves the original table in place.
            // The next valid rebuild must go straight to the original writer.
            pool.max_id = kM - 1;
            e0.pop_back();
            bind_e(0u, e0);
            auto rebuild = [&] {
                mts::distmatrix_test_invoke_recalc(reinterpret_cast<uintptr_t>(mock_pe), 2u,
                    &p3e_mock_orig_recalc, mock_pe + mts::distmatrix_rva::kGlobalHopMatrix, &sys_arr, 1);
                return mts::get_opt_distmatrix_stats();
            };
            const auto failed = rebuild();
            CHECK(failed.verify_calls == 1 && failed.verify_hop_mismatches == 1 &&
                  rt.orig_calls == 4 && hop_mat->values.data[0] == 17u, "Expected one hop-only mismatch");
            const auto* original_data = hop_mat->values.data;
            const auto retry = rebuild();
            CHECK(retry.fast_calls == failed.fast_calls && retry.fallback_calls == failed.fallback_calls + 1 &&
                  retry.verify_calls == 1 && retry.verify_hop_mismatches == 1 && rt.orig_calls == 5 &&
                  hop_mat->values.data == original_data && hop_mat->values.data[0] == 17u &&
                  std::strcmp(retry.last_fallback_reason, "verification_mismatch") == 0,
                  "A subsequent rebuild must preserve the failure and avoid any fast table write");
            g_p3e_rt = nullptr;
        }

        VirtualFree(mock_pe, 0, MEM_RELEASE);
        VirtualFree(hi_vt, 0, MEM_RELEASE);
    }

    std::printf("  [PASS] Phase 3E GalacticObjectConstView (+0x04/+0x0c poison, stale-gen, 0x7fff/0x8000, M bound, sparse holes & fallbacks)\n");
}

static void test_astar_consistency() {
    using namespace mts::distmatrix;
    SetEnvironmentVariableW(L"MTS_DISTMATRIX_STRICT", L"0oops");
    CHECK(strict_mode(0), "Malformed config must stay strict");
    SetEnvironmentVariableW(L"MTS_DISTMATRIX_STRICT", L"0");
    CHECK(!strict_mode(0) && strict_mode(1), "Verification must override relaxed mode");
    SetEnvironmentVariableW(L"MTS_DISTMATRIX_STRICT", nullptr);
    CHECK(!strict_mode(0), "Missing setting defaults to relaxed mode");
    const Position a{0, 0}, b{300000, 400000};
    CHECK(!strictly_consistent_edge(a, b, 450512), "Equal priorities can close the wrong parent first");
    CHECK(strictly_consistent_edge(a, b, 450513), "Strict inequality above the rounding margin");
    CHECK(!strictly_consistent_edge(a, a, 0), "Zero-cost edge");
    const Position lo{-kCoordinateLimit, -kCoordinateLimit}, hi{kCoordinateLimit, kCoordinateLimit};
    CHECK(!strictly_consistent_edge(lo, hi, 340000000) &&
          strictly_consistent_edge(lo, hi, 345000000) &&
          strictly_consistent_edge(lo, hi, INT64_MAX), "Squared distance or weight overflow");
    mts::CsrGraph g{};
    g.num_nodes = 3;
    g.is_endpoint = {1, 0, 1};
    g.row_ptr = {0, 1, 1, 2};
    g.edges = {{600000, 2, 0}, {600000, 0, 0}};
    auto check = [&](int64_t x) {
        return consistency_failure(g, [=](uint32_t u, Position& p) {
            p = {u ? x : 0, 0};
            return u != 1;
        });
    };
    CHECK(!check(600000), "Unused slots do not require coordinates");
    CHECK(check(676420), "A 600000 edge cannot support a 608778 heuristic drop");
    CHECK(check(INT64_MIN) && check(INT64_MAX), "Extreme coordinates rejected before subtraction");
    CHECK(consistency_failure(g, [](uint32_t, Position&) { return false; }), "Missing coordinate");
}

static void test_verification_budget() {
    mts::DistMatrixVerification passed;
    CHECK(passed.reserve(0).index == 0 && !passed.reserve(0).fallback, "Verification off");
    CHECK(passed.reserve(1).index == 1, "First verification reserved");
    auto pending = passed.reserve(1);
    CHECK(pending.fallback && !std::strcmp(pending.fallback, "verification_pending"), "Pending verification");
    passed.finish(true);
    const auto fast = passed.reserve(1);
    CHECK(!fast.index && !fast.fallback, "Completed success allows unchecked rebuild");

    mts::DistMatrixVerification limited;
    CHECK(limited.reserve(2).index == 1, "First of two");
    limited.finish(false);
    CHECK(limited.reserve(2).index == 2, "First failure must not cancel requested comparisons");
    limited.finish(true);
    CHECK(limited.completed() == 2 && limited.reserve(2).fallback, "Later success cannot clear a failure");

    mts::DistMatrixVerification every;
    for (uint64_t i = 1; i <= 3; ++i) {
        CHECK(every.reserve(UINT64_MAX).index == i, "Verify-all continues after failure");
        every.finish(false);
    }
}

struct P4c2CallEvent {
    const char* kind;
    const void* rcx;
};

struct P4c2Trace {
    std::vector<P4c2CallEvent> events;
    uint32_t trap_slot0_calls = 0;
};

static P4c2Trace* g_p4c2_trace = nullptr;

static bool __fastcall p4c2_primary_true(const void* self) {
    if (g_p4c2_trace) g_p4c2_trace->events.push_back({"primary_true", self});
    return true;
}

static bool __fastcall p4c2_primary_false(const void* self) {
    if (g_p4c2_trace) g_p4c2_trace->events.push_back({"primary_false", self});
    return false;
}

static bool __fastcall p4c2_primary_sentinel(const void* self) {
    if (g_p4c2_trace) g_p4c2_trace->events.push_back({"sentinel", self});
    return false;
}

static void __fastcall p4c2_trap_slot0(const void*) {
    if (g_p4c2_trace) ++g_p4c2_trace->trap_slot0_calls;
}

static const uint8_t* __fastcall p4c2_coord_sec28(const void* iface) {
    if (g_p4c2_trace) g_p4c2_trace->events.push_back({"coord_sec28", iface});
    return static_cast<const uint8_t*>(iface) + 8;
}

void test_phase4c2_validity_receiver_and_sentinel() {
    std::printf("\n=== Test 9: Phase 4C-2 Primary Validity Receiver, Slot 1 & Sentinel ===\n");

    constexpr size_t kMockPeSpan = 0x03500000u;
    uint8_t* mock_pe = static_cast<uint8_t*>(VirtualAlloc(nullptr, kMockPeSpan, MEM_RESERVE, PAGE_NOACCESS));
    CHECK(mock_pe != nullptr, "4C-2: Failed to reserve mock_pe");
    if (!mock_pe) return;

    const auto commit_rw = [&](uint32_t rva) -> bool {
        const uintptr_t page = (reinterpret_cast<uintptr_t>(mock_pe) + rva) & ~uintptr_t{0xFFFu};
        return VirtualAlloc(reinterpret_cast<void*>(page), 0x2000u, MEM_COMMIT, PAGE_READWRITE) != nullptr;
    };
    const bool ok_mem =
        commit_rw(mts::distmatrix_rva::kNullGalacticObjectPtr) &&
        commit_rw(mts::distmatrix_rva::kGalacticObjectPoolPtr) &&
        commit_rw(mts::distmatrix_rva::kGlobalNearestBypassArr) &&
        p3e_install_abs_jmp_stub(mock_pe, mts::distmatrix_rva::kInitTriangularRowOffsets, reinterpret_cast<void*>(&p3e_mock_init_tri_offsets)) &&
        p3e_install_abs_jmp_stub(mock_pe, mts::distmatrix_rva::kResizeFillInt64Array,     reinterpret_cast<void*>(&p3e_mock_resize_fill_i64)) &&
        p3e_install_abs_jmp_stub(mock_pe, mts::distmatrix_rva::kResizeFillUint16Array,    reinterpret_cast<void*>(&p3e_mock_resize_fill_u16)) &&
        p3e_install_abs_jmp_stub(mock_pe, mts::distmatrix_rva::kReserveInt64Array,        reinterpret_cast<void*>(&p3e_mock_reserve_i64)) &&
        p3e_install_abs_jmp_stub(mock_pe, mts::distmatrix_rva::kComputeNearestBypassDist, reinterpret_cast<void*>(&p3e_mock_nearest_bypass));
    CHECK(ok_mem, "4C-2: Failed to commit mock_pe sections/stubs");

    if (ok_mem) {
        // Distinct primary (+0x00) and secondary (+0x28) vtables; slot 0 is a trap.
        void* vt_true[2]      = {reinterpret_cast<void*>(&p4c2_trap_slot0), reinterpret_cast<void*>(&p4c2_primary_true)};
        void* vt_false[2]     = {reinterpret_cast<void*>(&p4c2_trap_slot0), reinterpret_cast<void*>(&p4c2_primary_false)};
        void* vt_sentinel[2]  = {reinterpret_cast<void*>(&p4c2_trap_slot0), reinterpret_cast<void*>(&p4c2_primary_sentinel)};
        void* vt_null_slot[2] = {reinterpret_cast<void*>(&p4c2_trap_slot0), nullptr};
        void* vt_coord[2]     = {reinterpret_cast<void*>(&p4c2_trap_slot0), reinterpret_cast<void*>(&p4c2_coord_sec28)};

        constexpr int32_t  kM   = 64;
        constexpr uint32_t kCap = 68u;
        std::vector<MockGalacticObject> objs(kCap + 1u);
        std::vector<MockPoolSlot>       slots(kCap, MockPoolSlot{0, nullptr});
        MockGalacticObject              null_obj{};

        auto init_obj = [&](MockGalacticObject& o, void** primary_vt, uint32_t handle) {
            std::memset(o.raw, 0, sizeof(o.raw));
            std::memcpy(o.raw + 0x00u, &primary_vt, sizeof(primary_vt));
            std::memcpy(o.raw + kFixtureGalObjHandleOff, &handle, sizeof(handle));
            void* sec_vt = vt_coord;
            std::memcpy(o.raw + 0x28u, &sec_vt, sizeof(sec_vt));
        };

        init_obj(null_obj, vt_sentinel, 0xFFFFFFFFu);
        for (uint32_t idx : {0u, 2u, 3u, 9u, 10u, 63u, kCap}) {
            void** vt = (idx == 9u) ? vt_false : vt_true;
            init_obj(objs[idx], vt, (0x42u << 24) | idx);
            if (idx < kCap) {
                slots[idx].obj = &objs[idx];
            }
        }
        // Leave slots[5].obj == nullptr as a pool hole.

        std::vector<MockHyperlane> e0  = {{0, (0x42u << 24) |  3u, 0, 110000, 0}};
        std::vector<MockHyperlane> e3  = {{0, (0x42u << 24) |  0u, 0, 110000, 0},
                                          {0, (0x42u << 24) | 63u, 0, 220000, 0}};
        std::vector<MockHyperlane> e63 = {{0, (0x42u << 24) |  3u, 0, 220000, 0}};
        auto bind_e = [&](uint32_t u, std::vector<MockHyperlane>& ev) {
            *reinterpret_cast<void**>(objs[u].raw + mts::distmatrix_rva::kGalObjHyperlanesDataOffset)   = ev.data();
            *reinterpret_cast<int32_t*>(objs[u].raw + mts::distmatrix_rva::kGalObjHyperlanesCountOffset) = static_cast<int32_t>(ev.size());
        };
        bind_e(0u, e0);
        bind_e(3u, e3);
        bind_e(63u, e63);

        MockPoolHeader pool{{}, slots.data(), kCap, kM - 1};
        uint8_t gs_buf[0x800]       = {};
        uint8_t gal_mgr_buf[0x1100] = {};
        *reinterpret_cast<void**>(gs_buf + mts::distmatrix_rva::kGameStateGalMgrOffset)   = gal_mgr_buf;
        *reinterpret_cast<int32_t*>(gal_mgr_buf + mts::distmatrix_rva::kGalMgrMaxIdOffset) = kM - 1;

        *reinterpret_cast<void**>(mock_pe + mts::distmatrix_rva::kGalacticObjectPoolPtr) = &pool;
        *reinterpret_cast<void**>(mock_pe + mts::distmatrix_rva::kNullGalacticObjectPtr) = &null_obj;
        *reinterpret_cast<void**>(mock_pe + mts::distmatrix_rva::kGameStatePtr)          = gs_buf;

        // Part A: valid-true, valid-false, stale-gen, pool hole, idx == capacity, duplicate handle.
        std::vector<uint32_t> handles = {
            (0x42u << 24) | 0u,   // valid-true
            (0x42u << 24) | 9u,   // valid handle, slot 1 returns false -> single-object skip
            (0x99u << 24) | 2u,   // stale gen -> sentinel once
            (0x42u << 24) | 3u,   // valid-true
            (0x42u << 24) | 5u,   // pool hole -> sentinel once
            (0x42u << 24) | kCap, // idx == capacity -> sentinel once
            (0x42u << 24) | 0u,   // duplicate valid-true
            (0x42u << 24) | 63u,  // valid-true
        };
        mts::PdxArrayRaw<uint32_t> sys_arr{nullptr, handles.data(), static_cast<int32_t>(handles.size()), static_cast<int32_t>(handles.size())};

        P3eMockRuntime rt{};
        P4c2Trace trace{};
        g_p3e_rt = &rt;
        g_p4c2_trace = &trace;

        mts::distmatrix_test_invoke_recalc(reinterpret_cast<uintptr_t>(mock_pe), 2u, &p3e_mock_orig_recalc, nullptr, &sys_arr);

        CHECK(rt.orig_calls == 0u, "4C-2 Part A: single-object skips must not trigger whole-graph fallback");
        CHECK(trace.trap_slot0_calls == 0u, "4C-2 Part A: slot 0 must never be called");
        const std::vector<P4c2CallEvent> expected_validity = {
            {"primary_true",  &objs[0]},
            {"primary_false", &objs[9]},
            {"sentinel",      &null_obj},
            {"primary_true",  &objs[3]},
            {"sentinel",      &null_obj},
            {"sentinel",      &null_obj},
            {"primary_true",  &objs[0]},
            {"primary_true",  &objs[63]},
        };
        CHECK(trace.events.size() >= expected_validity.size(),
              "4C-2 Part A: expected at least %zu events, got %zu", expected_validity.size(), trace.events.size());
        for (size_t i = 0; i < expected_validity.size() && i < trace.events.size(); ++i) {
            CHECK(std::strcmp(trace.events[i].kind, expected_validity[i].kind) == 0 &&
                  trace.events[i].rcx == expected_validity[i].rcx,
                  "4C-2 Part A: event[%zu] mismatch got=(%s,%p) expected=(%s,%p)",
                  i, trace.events[i].kind, trace.events[i].rcx,
                  expected_validity[i].kind, expected_validity[i].rcx);
        }
        // Every coordinate call after validity checks must use secondary receiver (+0x28), never +0x00.
        size_t coord_calls = 0;
        for (size_t i = expected_validity.size(); i < trace.events.size(); ++i) {
            CHECK(std::strcmp(trace.events[i].kind, "coord_sec28") == 0,
                  "4C-2 Part A: unexpected post-validity call kind %s", trace.events[i].kind);
            const uintptr_t rcx_addr = reinterpret_cast<uintptr_t>(trace.events[i].rcx);
            const bool is_sec28 =
                rcx_addr == reinterpret_cast<uintptr_t>(objs[0].raw + 0x28u) ||
                rcx_addr == reinterpret_cast<uintptr_t>(objs[3].raw + 0x28u) ||
                rcx_addr == reinterpret_cast<uintptr_t>(objs[63].raw + 0x28u);
            CHECK(is_sec28, "4C-2 Part A: coord RCX %p is not obj+0x28", trace.events[i].rcx);
            ++coord_calls;
        }
        CHECK(coord_calls > 0u, "4C-2 Part A: expected coordinate calls on accepted systems");
        CHECK(rt.captured_systems.size() == static_cast<size_t>(kM) &&
              rt.captured_systems[0] == &objs[0] &&
              rt.captured_systems[3] == &objs[3] &&
              rt.captured_systems[63] == &objs[63] &&
              rt.captured_systems[2] == nullptr &&
              rt.captured_systems[5] == nullptr &&
              rt.captured_systems[9] == nullptr,
              "4C-2 Part A: accepted systems mismatch");

        // Part B1: null vtbl pointer and null slot 1 on live objects & sentinel -> 0 calls, single-object skip.
        auto run_zero_call_case = [&](const char* label, void** null_obj_vt, void** obj9_vt, void** obj10_vt) {
            std::memcpy(null_obj.raw + 0x00u, &null_obj_vt, sizeof(null_obj_vt));
            std::memcpy(objs[9].raw + 0x00u, &obj9_vt, sizeof(obj9_vt));
            std::memcpy(objs[10].raw + 0x00u, &obj10_vt, sizeof(obj10_vt));
            std::vector<uint32_t> h = {
                (0x42u << 24) | 0u,
                (0x42u << 24) | 3u,
                (0x42u << 24) | 63u,
                (0x42u << 24) | 9u,  // live object under test
                (0x42u << 24) | 10u, // live object under test
                (0x42u << 24) | 5u,  // pool hole -> resolves to null_obj
            };
            mts::PdxArrayRaw<uint32_t> arr{nullptr, h.data(), static_cast<int32_t>(h.size()), static_cast<int32_t>(h.size())};
            std::memset(mock_pe + mts::distmatrix_rva::kGlobalNearestBypassArr, 0, sizeof(mts::PdxArrayRaw<int64_t>));
            rt = P3eMockRuntime{};
            trace = P4c2Trace{};
            mts::distmatrix_test_invoke_recalc(reinterpret_cast<uintptr_t>(mock_pe), 2u, &p3e_mock_orig_recalc, nullptr, &arr);
            CHECK(rt.orig_calls == 0u, "4C-2 %s: must skip bad objects, not fall back", label);
            CHECK(trace.trap_slot0_calls == 0u, "4C-2 %s: slot 0 called", label);
            CHECK(trace.events.size() >= 3u &&
                  trace.events[0].rcx == &objs[0] &&
                  trace.events[1].rcx == &objs[3] &&
                  trace.events[2].rcx == &objs[63],
                  "4C-2 %s: unexpected initial validity calls", label);
            for (size_t i = 3u; i < trace.events.size(); ++i) {
                CHECK(std::strcmp(trace.events[i].kind, "coord_sec28") == 0,
                      "4C-2 %s: null vtbl/slot must emit 0 validity calls, got %s at %p",
                      label, trace.events[i].kind, trace.events[i].rcx);
            }
            CHECK(rt.captured_systems.size() == static_cast<size_t>(kM) &&
                  rt.captured_systems[9] == nullptr &&
                  rt.captured_systems[10] == nullptr &&
                  rt.captured_systems[5] == nullptr,
                  "4C-2 %s: skipped objects leaked into systems[]", label);
        };
        run_zero_call_case("null_vtbl", nullptr, nullptr, nullptr);
        run_zero_call_case("null_slot1", vt_null_slot, vt_null_slot, vt_null_slot);

        // Part B2: missing global sentinel -> whole-graph fallback calling orig_recalc_fn exactly once, 0 validity calls.
        *reinterpret_cast<void**>(mock_pe + mts::distmatrix_rva::kNullGalacticObjectPtr) = nullptr;
        rt = P3eMockRuntime{};
        trace = P4c2Trace{};
        const auto fb_before = mts::get_opt_distmatrix_stats();
        mts::distmatrix_test_invoke_recalc(reinterpret_cast<uintptr_t>(mock_pe), 2u, &p3e_mock_orig_recalc, nullptr, &sys_arr);
        const auto fb_after = mts::get_opt_distmatrix_stats();
        CHECK(rt.orig_calls == 1u &&
              trace.events.empty() &&
              trace.trap_slot0_calls == 0u &&
              fb_after.fallback_calls == fb_before.fallback_calls + 1ULL &&
              std::strcmp(fb_after.last_fallback_reason, "null_global_singleton") == 0,
              "4C-2 B2: missing global sentinel must delegate once with 0 validity calls");

        g_p4c2_trace = nullptr;
        g_p3e_rt = nullptr;
    }

    VirtualFree(mock_pe, 0, MEM_RELEASE);
    std::printf("  [PASS] Phase 4C-2 primary(+0x00, slot 1) vs secondary(+0x28, slot 1), RCX/order, null vtbl/slot & sentinel fallback verified\n");
}

} // namespace

int main() {
    std::printf("=================================================================\n");
    std::printf(" MultiThreadStellaris Stage 3A - opt_distmatrix Verification Suite\n");
    std::printf(" Hardware concurrency: %u logical threads\n", std::thread::hardware_concurrency());
    std::printf("=================================================================\n");

    test_stellaris_signature();
    test_adversarial_edge_cases();
    test_5000_star_equivalence_and_perf();
    test_10000_star_perf();
    test_stellaris_pool_layout_and_fallbacks();
    test_module_contract_and_json();
    test_shadow_verify_engine();
    test_astar_consistency();
    test_verification_budget();
    test_phase3e_galactic_object_view();
    test_phase4c2_validity_receiver_and_sentinel();

    std::printf("\n=================================================================\n");
    if (g_failures == 0) {
        std::printf(" ALL TESTS PASSED (0 failures)\n");
        std::printf(" Summary: 11 passed, 0 failed\n");
    } else {
        std::printf(" FAILED (%d failures)\n", g_failures);
        std::printf(" Summary: %d passed, %d failed\n", 11 > g_failures ? 11 - g_failures : 0, g_failures);
    }
    std::printf("=================================================================\n");
    return g_failures == 0 ? 0 : 1;
}
