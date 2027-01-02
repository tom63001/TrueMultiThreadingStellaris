#ifndef NOMINMAX
#define NOMINMAX
#endif

#include "hook.h"
#include "mt_module.h"
#include "opt_daily.h"
#include "mts_sdk/country_view.h"
#include "mts_sdk/galactic_object_view.h"
#include "mts_sdk/ref_database_view.h"
#include "mts_sdk/ship_view.h"
#include "win64_v462_9281/layouts.g.h"

#include <algorithm>
#include <atomic>
#include <bit>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <immintrin.h>
#include <intrin.h>
#include <limits>
#include <queue>
#include <random>
#include <set>
#include <type_traits>
#include <vector>
#include <windows.h>

namespace {

constexpr size_t kFixtureGalObjHandleOff  = 0x08u;
constexpr size_t kFixtureShipHandleOff    = 0x18u;
constexpr size_t kFixtureCountryHandleOff = 0x20u;

int g_pass = 0;
int g_fail = 0;

struct CheckSinkState {
    int*   pass_ptr       = &g_pass;
    int*   fail_ptr       = &g_fail;
    bool   emit_to_stdout = true;
    char*  capture_buf    = nullptr;
    size_t capture_cap    = 0u;
};

CheckSinkState g_check_sink{};

class ScopedCheckSandbox {
public:
    int  local_pass    = 0;
    int  local_fail    = 0;
    char fail_log[256] = {};

    ScopedCheckSandbox() noexcept : prev_(g_check_sink) {
        g_check_sink.pass_ptr       = &local_pass;
        g_check_sink.fail_ptr       = &local_fail;
        g_check_sink.emit_to_stdout = false;
        g_check_sink.capture_buf    = fail_log;
        g_check_sink.capture_cap    = sizeof(fail_log);
    }

    ~ScopedCheckSandbox() noexcept {
        g_check_sink = prev_;
    }

    ScopedCheckSandbox(const ScopedCheckSandbox&)            = delete;
    ScopedCheckSandbox& operator=(const ScopedCheckSandbox&) = delete;

private:
    CheckSinkState prev_;
};

void record_daily_check(bool cond, const char* msg, int line) {
    if (cond) {
        ++(*g_check_sink.pass_ptr);
    } else {
        ++(*g_check_sink.fail_ptr);
        if (g_check_sink.capture_buf != nullptr && g_check_sink.capture_cap > 0u) {
            std::snprintf(g_check_sink.capture_buf, g_check_sink.capture_cap,
                          "  [FAIL] %s (line %d)\n", msg, line);
        }
        if (g_check_sink.emit_to_stdout) {
            std::printf("  [FAIL] %s (line %d)\n", msg, line);
        }
    }
}

#define CHECK(cond, msg) record_daily_check(((cond) ? true : false), (msg), __LINE__)

// ============================================================================
// Mock Stellaris CEntityPool + CGalacticObject layout matching exact offsets
// ============================================================================
struct MockHyperlane {
    uint8_t  pad0[0x08];
    uint32_t target_handle;
    uint8_t  pad1[0x14];
};
static_assert(sizeof(MockHyperlane) == mts::daily_rva::kHyperlaneStride, "MockHyperlane stride must be 0x20");

struct MockGalObj {
    uint8_t bytes[0x1600];

    void init(uint32_t handle, uint32_t owner, uint32_t sector) {
        std::memset(bytes, 0, sizeof(bytes));
        *reinterpret_cast<uint32_t*>(bytes + kFixtureGalObjHandleOff)               = handle;
        *reinterpret_cast<uint32_t*>(bytes + mts::daily_rva::kGalObjSectorOff)      = sector;
        *reinterpret_cast<uint32_t*>(bytes + mts::daily_rva::kGalObjOwnerHandleOff) = owner;
    }

    void set_edges(const MockHyperlane* ptr, int32_t count) {
        *reinterpret_cast<const MockHyperlane**>(bytes + mts::daily_rva::kGalObjHyperlanesDataOff) = ptr;
        *reinterpret_cast<int32_t*>(bytes + mts::daily_rva::kGalObjHyperlanesCountOff)             = count;
    }
};

struct MockPoolSlot {
    uint64_t meta;
    void*    ptr;
};
static_assert(sizeof(MockPoolSlot) == 16, "Pool slot must be 16 bytes");

struct MockEntityPool {
    uint8_t bytes[0x40];

    void init(const MockPoolSlot* slots, uint32_t cap, int32_t max_id) {
        using Hdr = ::mts::sdk::gen::win64_v462_9281::CPdxRefDatabaseHeaderLayout;
        std::memset(bytes, 0, sizeof(bytes));
        *reinterpret_cast<const MockPoolSlot**>(bytes + Hdr::kSlotsOffset.bytes()) = slots;
        *reinterpret_cast<uint32_t*>(bytes + Hdr::kCapacityOffset.bytes())         = cap;
        *reinterpret_cast<int32_t*>(bytes + Hdr::kMaxIdOffset.bytes())             = max_id;
    }
};

// Literal reference translation of vanilla Stellaris 0x00a5be60 / 0x00a5b4c0 A*
uint16_t vanilla_sector_astar_ref(
    const mts::SectorBfsEnv& env,
    const void*              src,
    const void*              dst,
    uint16_t*                out_err,
    uint32_t                 country_id,
    uint32_t                 allowed_sector_id,
    uint16_t                 max_jumps,
    bool                     allow_unassigned)
{
    using Hdr = ::mts::sdk::gen::win64_v462_9281::CPdxRefDatabaseHeaderLayout;
    const int32_t num_sys = *reinterpret_cast<const int32_t*>(env.gal_pool + Hdr::kMaxIdOffset.bytes()) + 1;
    const uint32_t src_h  = *reinterpret_cast<const uint32_t*>(static_cast<const uint8_t*>(src) + kFixtureGalObjHandleOff);
    const uint32_t src_i  = src_h & 0x00FFFFFFu;
    if (static_cast<int32_t>(src_i) >= num_sys) {
        *out_err = 0xFFFFu;
        return 0xFFFFu;
    }

    auto get_h = [&](const void* a, const void* b) -> uint16_t {
        if (a == b) return 0u;
        if (!env.hop_values || !env.hop_row_offsets || env.hop_row_offsets_size <= 0) return 0u;
        const uint32_t ai = (*reinterpret_cast<const uint32_t*>(static_cast<const uint8_t*>(a) + 8)) & 0x00FFFFFFu;
        const uint32_t bi = (*reinterpret_cast<const uint32_t*>(static_cast<const uint8_t*>(b) + 8)) & 0x00FFFFFFu;
        const uint32_t dim = static_cast<uint32_t>(env.hop_row_offsets_size + 1);
        if (ai >= dim || bi >= dim) return 0u;
        const uint32_t u = (ai < bi) ? ai : bi;
        const uint32_t v = (ai < bi) ? bi : ai;
        return env.hop_values[env.hop_row_offsets[u] + (v - u - 1u)];
    };

    std::vector<uint8_t>  state(static_cast<size_t>(num_sys), 0u); // 0=unvisited, 1=open, 2=closed
    std::vector<uint16_t> g_val(static_cast<size_t>(num_sys), 0xFFFFu);
    std::vector<const void*> obj_at(static_cast<size_t>(num_sys), nullptr);

    using PQItem = std::pair<uint16_t, int16_t>;
    std::priority_queue<PQItem, std::vector<PQItem>, std::greater<PQItem>> pq;

    g_val[src_i]  = 0u;
    obj_at[src_i] = src;
    state[src_i]  = 1u;
    pq.push({get_h(src, dst), static_cast<int16_t>(src_i)});

    const uint32_t pool_cap = *reinterpret_cast<const uint32_t*>(env.gal_pool + Hdr::kCapacityOffset.bytes());
    const auto* slots = *reinterpret_cast<const uint8_t* const*>(env.gal_pool + Hdr::kSlotsOffset.bytes());

    while (!pq.empty()) {
        const auto [f_top, u_s16] = pq.top();
        pq.pop();
        (void)f_top;
        if (state[u_s16] == 2u) continue;
        state[u_s16] = 2u;

        const void* cur = obj_at[u_s16];
        if (cur == dst) {
            return g_val[u_s16];
        }

        const auto* cur_b = static_cast<const uint8_t*>(cur);
        const int32_t ecnt = *reinterpret_cast<const int32_t*>(cur_b + mts::daily_rva::kGalObjHyperlanesCountOff);
        const auto* ebase  = *reinterpret_cast<const uint8_t* const*>(cur_b + mts::daily_rva::kGalObjHyperlanesDataOff);
        const uint16_t cur_g = g_val[u_s16];

        for (int32_t e = 0; e < ecnt; ++e) {
            const uint32_t nb_h = *reinterpret_cast<const uint32_t*>(ebase + e * 0x20 + 8);
            const int16_t nb_s16 = static_cast<int16_t>(nb_h & 0xFFFFu);
            if (nb_s16 < 0 || static_cast<int32_t>(nb_s16) >= num_sys) continue;
            if (state[nb_s16] == 2u) continue;

            const void* nb = env.null_gal;
            const uint32_t pidx = nb_h & 0x00FFFFFFu;
            if (pidx < pool_cap && slots) {
                const void* cand = *reinterpret_cast<const void* const*>(slots + static_cast<size_t>(pidx) * 16u + 8u);
                if (cand && *reinterpret_cast<const uint32_t*>(static_cast<const uint8_t*>(cand) + 8) == nb_h) {
                    nb = cand;
                }
            }

            if (cur_g > max_jumps) continue;
            const auto* nb_b = static_cast<const uint8_t*>(nb);
            const uint32_t owner = *reinterpret_cast<const uint32_t*>(nb_b + mts::daily_rva::kGalObjOwnerHandleOff);
            const uint32_t sec   = *reinterpret_cast<const uint32_t*>(nb_b + mts::daily_rva::kGalObjSectorOff);
            if (owner != country_id || (sec != allowed_sector_id && !(allow_unassigned && sec == 0xFFFFFFFFu))) {
                state[nb_s16] = 2u;
                continue;
            }

            const uint16_t ng = static_cast<uint16_t>(cur_g + 1u);
            if (state[nb_s16] != 1u || ng < g_val[nb_s16]) {
                obj_at[nb_s16] = nb;
                g_val[nb_s16]  = ng;
                state[nb_s16]  = 1u;
                const uint16_t nf = static_cast<uint16_t>(ng + get_h(nb, dst));
                pq.push({nf, nb_s16});
            }
        }
    }

    *out_err = 0xFFFFu;
    return 0xFFFFu;
}

// ============================================================================
// Test 1: Hook Spec Table, Zero Duplicates, Zero-Overhead Disabled Path
// ============================================================================
void test_hook_specs_and_disabled() {
    std::printf("[Test 1] Hook spec table & disabled path...\n");
    size_t count = 0;
    const mts::DailyHookSpec* specs = mts::get_stellaris_daily_hook_specs(&count);
    CHECK(specs != nullptr, "hook specs non-null");
    CHECK(count == 10u, "exactly 10 hook specs");

    std::set<uint32_t> seen;
    for (size_t i = 0; i < count; ++i) {
        CHECK(specs[i].name != nullptr && specs[i].name[0] != '\0', "spec has name");
        CHECK(specs[i].sig_len == 12u, "spec has 12-byte prologue");
        CHECK(seen.insert(specs[i].rva).second, "unique RVA in opt_daily");
    }

    // Confirm zero collisions with all 23 probe hooks
    const uint32_t probe_rvas[] = {
        0x002ee290u, 0x002ef750u, 0x003015a0u, 0x002f9ac0u, 0x002fe420u, 0x002ffd60u,
        0x00c37d30u, 0x00edec10u, 0x017d78a0u, 0x002d26e0u, 0x00c9a3a0u, 0x007c6230u,
        0x00e97860u, 0x00dbcd00u, 0x008ebb90u, 0x00db8920u, 0x007c2070u, 0x00544ff0u,
        0x01d02d20u, 0x002e8420u, 0x00f831c0u, 0x00f86a50u, 0x0035c6f0u
    };
    for (uint32_t p : probe_rvas) {
        CHECK(seen.find(p) == seen.end(), "zero collision with probe hook table");
    }

    // Confirm disabled when MTS_OPT_DAILY unset/0
    SetEnvironmentVariableW(L"MTS_OPT_DAILY", L"0");
    mts::MtContext ctx{};
    mts::OptModuleResult res = mts::init_opt_daily(ctx);
    CHECK(!res.enabled && !res.installed && res.hooks_ok == 0u && res.hooks_failed == 0u,
          "MTS_OPT_DAILY=0 leaves module cleanly disabled");

    char jbuf[512] = {};
    size_t jpos = 0;
    mts::append_opt_daily_json(jbuf, sizeof(jbuf), &jpos);
    CHECK(std::strcmp(jbuf, "{\"enabled\": false}") == 0, "disabled JSON exact");
}

// ============================================================================
// Test 2: D1 Sector Hop BFS Exhaustive Parity + Inadmissible Hop Matrix Safety
// ============================================================================
void test_d1_sector_bfs() {
    std::printf("[Test 2] D1 sector_hop_bfs_core parity + inadmissible hop matrix...\n");

    // 2A: Craft explicit graph with inadmissible hop matrix (weighted shortest path has 6 hops,
    //     unweighted shortest path has 4 hops!) to prove BFS never falsely rejects.
    const int32_t N = 20;
    std::vector<MockGalObj> objs(N);
    MockGalObj null_obj{};
    null_obj.init(0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu);

    std::vector<MockPoolSlot> slots(N);
    std::vector<std::vector<MockHyperlane>> adj(N);

    auto add_edge = [&](int a, int b) {
        MockHyperlane e1{};
        e1.target_handle = static_cast<uint32_t>(b) | 0x01000000u;
        adj[a].push_back(e1);
        MockHyperlane e2{};
        e2.target_handle = static_cast<uint32_t>(a) | 0x01000000u;
        adj[b].push_back(e2);
    };

    const uint32_t kCountry = 7u;
    const uint32_t kSector  = 100u;
    for (int i = 0; i < N; ++i) {
        objs[i].init(static_cast<uint32_t>(i) | 0x01000000u, kCountry, (i == 0) ? kSector : 0xFFFFFFFFu);
        slots[i].meta = 0;
        slots[i].ptr  = &objs[i];
    }
    // Path 1: 0-1-2-3-4 (4 hops)
    add_edge(0, 1); add_edge(1, 2); add_edge(2, 3); add_edge(3, 4);
    // Disconnected node 15
    objs[15].init(15u | 0x01000000u, kCountry, 0xFFFFFFFFu);
    // Enemy-owned blocking node 5 between 4 and 6
    objs[5].init(5u | 0x01000000u, 99u, 0xFFFFFFFFu);
    add_edge(4, 5); add_edge(5, 6);
    // Other-sector node 7 between 0 and 8
    objs[7].init(7u | 0x01000000u, kCountry, 200u);
    add_edge(0, 7); add_edge(7, 8);

    for (int i = 0; i < N; ++i) {
        objs[i].set_edges(adj[i].empty() ? nullptr : adj[i].data(), static_cast<int32_t>(adj[i].size()));
    }

    MockEntityPool pool{};
    pool.init(slots.data(), static_cast<uint32_t>(N), N - 1);

    // Build triangular hop matrix where [0, 4] artificially has inadmissible hop=6 (not 0xFFFF!)
    // and [0, 15] has 0xFFFF (disconnected component).
    std::vector<uint32_t> row_off(N - 1);
    uint32_t acc = 0;
    for (int u = 0; u < N - 1; ++u) {
        row_off[u] = acc;
        acc += static_cast<uint32_t>(N - 1 - u);
    }
    std::vector<uint16_t> hop_mat(acc, 1u);
    hop_mat[row_off[0] + (4 - 0 - 1)]  = 6u;     // artificially > max_jumps + 1 (5)!
    hop_mat[row_off[0] + (15 - 0 - 1)] = 0xFFFFu; // truly disconnected

    mts::SectorBfsEnv env{pool.bytes, &null_obj, hop_mat.data(), row_off.data(), N - 1};

    // Inadmissible matrix case: must STILL find exact distance 4!
    uint16_t err_out = 1234u;
    uint16_t d = mts::sector_hop_bfs_core(env, &objs[0], &objs[4], &err_out, kCountry, kSector, 4u, true);
    CHECK(d == 4u && err_out == 1234u, "inadmissible hop matrix still returns exact 4 without modifying out_err");

    // Self-query src == dst -> returns 0 without touching out_err
    err_out = 5678u;
    d = mts::sector_hop_bfs_core(env, &objs[0], &objs[0], &err_out, kCountry, kSector, 4u, true);
    CHECK(d == 0u && err_out == 5678u, "src == dst returns 0 and leaves out_err untouched");

    // Exact max_jumps = 0 boundary (1-hop neighbor returns 1, 2-hop returns 0xFFFF)
    err_out = 999u;
    d = mts::sector_hop_bfs_core(env, &objs[0], &objs[1], &err_out, kCountry, kSector, 0u, true);
    CHECK(d == 1u && err_out == 999u, "max_jumps=0 finds 1-hop neighbor (matching vanilla 0x00a5c366)");
    err_out = 999u;
    d = mts::sector_hop_bfs_core(env, &objs[0], &objs[2], &err_out, kCountry, kSector, 0u, true);
    CHECK(d == 0xFFFFu && err_out == 0xFFFFu, "max_jumps=0 rejects 2-hop neighbor and writes 0xFFFF");

    // StrictSector (AllowUnassigned=false) rejects unassigned node 1
    err_out = 777u;
    d = mts::sector_hop_bfs_core(env, &objs[0], &objs[1], &err_out, kCountry, kSector, 4u, false);
    CHECK(d == 0xFFFFu && err_out == 0xFFFFu, "StrictSector rejects unassigned -1 neighbor");

    // Disconnected component reject
    uint64_t lb_rej = 0;
    err_out = 777u;
    d = mts::sector_hop_bfs_core(env, &objs[0], &objs[15], &err_out, kCountry, kSector, 4u, true,
                                 nullptr, nullptr, &lb_rej);
    CHECK(d == 0xFFFFu && err_out == 0xFFFFu && lb_rej == 1u, "disconnected component rejected in O(1)");

    // Enemy border blocks 0 -> 6
    err_out = 777u;
    d = mts::sector_hop_bfs_core(env, &objs[0], &objs[6], &err_out, kCountry, kSector, 6u, true);
    CHECK(d == 0xFFFFu && err_out == 0xFFFFu, "enemy-owned intermediate system blocks path");

    // Other-sector blocks 0 -> 8
    err_out = 777u;
    d = mts::sector_hop_bfs_core(env, &objs[0], &objs[8], &err_out, kCountry, kSector, 4u, true);
    CHECK(d == 0xFFFFu && err_out == 0xFFFFu, "other-sector intermediate system blocks path");

    // 2B: Exhaustive randomized 250-node galaxy: 2,000 queries vs literal vanilla A* reference
    const int32_t RN = 250;
    std::mt19937 rng(424242u);
    std::vector<MockGalObj> robjs(RN);
    std::vector<MockPoolSlot> rslots(RN);
    std::vector<std::vector<MockHyperlane>> radj(RN);

    for (int i = 0; i < RN; ++i) {
        const uint32_t own = (i % 5 == 0) ? 2u : 1u;
        const uint32_t sec = (i % 7 == 0) ? 10u : ((i % 7 == 1) ? 20u : 0xFFFFFFFFu);
        robjs[i].init(static_cast<uint32_t>(i) | 0x02000000u, own, sec);
        rslots[i].meta = 0;
        rslots[i].ptr  = &robjs[i];
    }
    for (int i = 0; i < RN; ++i) {
        int deg = 2 + static_cast<int>(rng() % 3);
        for (int k = 0; k < deg; ++k) {
            int j = (i + 1 + static_cast<int>(rng() % 18)) % RN;
            if (j == i) continue;
            MockHyperlane e1{}; e1.target_handle = static_cast<uint32_t>(j) | 0x02000000u;
            radj[i].push_back(e1);
            MockHyperlane e2{}; e2.target_handle = static_cast<uint32_t>(i) | 0x02000000u;
            radj[j].push_back(e2);
        }
    }
    for (int i = 0; i < RN; ++i) {
        robjs[i].set_edges(radj[i].empty() ? nullptr : radj[i].data(), static_cast<int32_t>(radj[i].size()));
    }
    MockEntityPool rpool{};
    rpool.init(rslots.data(), static_cast<uint32_t>(RN), RN - 1);

    // Build exact unweighted all-pairs hops for the reference heuristic
    std::vector<uint32_t> r_row_off(RN - 1);
    uint32_t racc = 0;
    for (int u = 0; u < RN - 1; ++u) {
        r_row_off[u] = racc;
        racc += static_cast<uint32_t>(RN - 1 - u);
    }
    std::vector<uint16_t> r_hops(racc, 0xFFFFu);
    for (int s = 0; s < RN; ++s) {
        std::vector<uint16_t> dist(RN, 0xFFFFu);
        std::queue<int> q;
        dist[s] = 0;
        q.push(s);
        while (!q.empty()) {
            int u = q.front(); q.pop();
            for (const auto& e : radj[u]) {
                int v = static_cast<int>(e.target_handle & 0xFFFFFFu);
                if (dist[v] == 0xFFFFu) {
                    dist[v] = static_cast<uint16_t>(dist[u] + 1u);
                    q.push(v);
                }
            }
        }
        for (int t = s + 1; t < RN; ++t) {
            r_hops[r_row_off[s] + (t - s - 1)] = dist[t];
        }
    }

    mts::SectorBfsEnv renv{rpool.bytes, &null_obj, r_hops.data(), r_row_off.data(), RN - 1};
    int mismatches = 0;
    for (int q = 0; q < 2000; ++q) {
        const int s = static_cast<int>(rng() % RN);
        const int t = static_cast<int>(rng() % RN);
        const uint16_t mj = static_cast<uint16_t>(rng() % 6);
        const bool allow_unassigned = (q & 1) == 0;
        const uint32_t cid = (q % 3 == 0) ? 2u : 1u;
        const uint32_t sid = (q % 4 == 0) ? 20u : 10u;

        uint16_t e_fast = 0x1234u, e_van = 0x1234u;
        const uint16_t r_fast = mts::sector_hop_bfs_core(renv, &robjs[s], &robjs[t], &e_fast, cid, sid, mj, allow_unassigned);
        const uint16_t r_van  = vanilla_sector_astar_ref(renv, &robjs[s], &robjs[t], &e_van, cid, sid, mj, allow_unassigned);
        if (r_fast != r_van || e_fast != e_van) {
            ++mismatches;
            if (mismatches <= 5) {
                std::printf("  [MISMATCH] q=%d s=%d t=%d mj=%u allow=%d fast=(%u,%u) van=(%u,%u)\n",
                            q, s, t, mj, allow_unassigned ? 1 : 0, r_fast, e_fast, r_van, e_van);
            }
        }
    }
    CHECK(mismatches == 0, "0/2000 mismatches between sector_hop_bfs_core and vanilla A* reference");

    // 2C: Quick 5,000-system speed sanity benchmark (10,000 queries)
    LARGE_INTEGER freq{}, t0{}, t1{};
    QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&t0);
    uint64_t sink = 0;
    for (int q = 0; q < 10000; ++q) {
        uint16_t e_out = 0;
        sink += mts::sector_hop_bfs_core(renv, &robjs[q % RN], &robjs[(q * 37) % RN], &e_out, 1u, 10u, 4u, true);
    }
    QueryPerformanceCounter(&t1);
    const double us_per_call = static_cast<double>(t1.QuadPart - t0.QuadPart) * 1e6 /
                               static_cast<double>(freq.QuadPart) / 10000.0;
    std::printf("  D1 throughput: %.3f us/call (sink=%llu)\n", us_per_call, static_cast<unsigned long long>(sink));
    CHECK(us_per_call < 20.0, "D1 BFS average < 20 us/call");
}

// ============================================================================
// Test 3: D3 AVX2 vs Scalar Modifier Scans (Single + Dual)
// ============================================================================
void test_d3_mod_avx2() {
    std::printf("[Test 3] D3 AVX2 vs scalar modifier scans (cpu_avx2=%d)...\n",
                mts::daily_cpu_supports_avx2() ? 1 : 0);

    // Build mock mod_defs table (512 entries * 0xb0 bytes): even IDs clamped (bit 5), odd unclamped
    constexpr int32_t kNumDefs = 512;
    std::vector<uint8_t> defs(static_cast<size_t>(kNumDefs) * mts::daily_rva::kModDefStride, 0u);
    for (int32_t id = 0; id < kNumDefs; ++id) {
        uint32_t flags = ((id & 1) == 0) ? (1u << 5) : 0u;
        *reinterpret_cast<uint32_t*>(defs.data() + static_cast<size_t>(id) * mts::daily_rva::kModDefStride +
                                     mts::daily_rva::kModDefFlagsOff) = flags;
    }

    const int32_t lens[] = {0, 1, 2, 7, 8, 9, 15, 16, 17, 31, 32, 33, 63, 64, 65, 129, 256};
    std::mt19937 rng(1337u);
    int mismatches = 0;

    for (int32_t len : lens) {
        std::vector<int32_t> ids(static_cast<size_t>(len));
        std::vector<int64_t> vals(static_cast<size_t>(len) * 2u, 0);
        for (int32_t i = 0; i < len; ++i) {
            ids[i] = static_cast<int32_t>((i * 3 + 5) % kNumDefs);
            // Mix negative, in-range, and >100000 values
            int64_t v = static_cast<int64_t>(static_cast<int32_t>(rng() % 400000u) - 100000);
            vals[static_cast<size_t>(i) * 2u]      = v;
            vals[static_cast<size_t>(i) * 2u + 1u] = 0xDEADBEEFull; // guard qword
        }
        // Duplicate ID test: verify first-match semantics!
        if (len >= 20) {
            ids[18] = ids[3];
            vals[18 * 2] = 999999LL;
        }

        const bool avx2_ok = mts::daily_cpu_supports_avx2();
        for (int trial = 0; trial < 40; ++trial) {
            const int32_t q1 = (trial < len) ? ids[trial] : static_cast<int32_t>(rng() % (kNumDefs + 50));
            const int32_t q2 = (trial % 5 == 0) ? q1 : static_cast<int32_t>(rng() % (kNumDefs + 50));

            const int64_t s_single = mts::mod_lookup_single_avx2(ids.data(), vals.data(), len, q1, defs.data(), false);
            const int64_t a_single = mts::mod_lookup_single_avx2(ids.data(), vals.data(), len, q1, defs.data(), avx2_ok);
            if (s_single != a_single) ++mismatches;

            const int64_t s_dual = mts::mod_lookup_dual_avx2(ids.data(), vals.data(), len, q1, q2, defs.data(), false);
            const int64_t a_dual = mts::mod_lookup_dual_avx2(ids.data(), vals.data(), len, q1, q2, defs.data(), avx2_ok);
            if (s_dual != a_dual) ++mismatches;

            // Cross-check dual == single(q1) + single(q2)
            const int64_t s2 = mts::mod_lookup_single_avx2(ids.data(), vals.data(), len, q2, defs.data(), false);
            if (a_dual != s_single + s2) ++mismatches;
        }
    }
    CHECK(mismatches == 0, "0 mismatches across all lengths/lanes/clamps/duplicates for AVX2 single & dual modifier scans");
}

// ============================================================================
// Test 4: D3 Hull Regen Early-Out Truth Table
// ============================================================================
void test_d3_hull_regen_quick() {
    std::printf("[Test 4] D3 ship_can_regen_hull_quick_check truth table...\n");
    CHECK(!mts::ship_can_regen_hull_quick_check(0, 1000000, 500000),      "rate=0 -> false");
    CHECK(!mts::ship_can_regen_hull_quick_check(50000, 0, 0),             "max_hull=0 -> false");
    CHECK(!mts::ship_can_regen_hull_quick_check(50000, 1000000, 1000000), "positive rate, cur==max -> false");
    CHECK(!mts::ship_can_regen_hull_quick_check(50000, 1000000, 1200000), "positive rate, cur>max -> false");
    CHECK( mts::ship_can_regen_hull_quick_check(50000, 1000000, 999999),  "positive rate, cur<max -> true");
    CHECK(!mts::ship_can_regen_hull_quick_check(-50000, 1000000, 100000), "negative rate, cur==1.0 -> false");
    CHECK(!mts::ship_can_regen_hull_quick_check(-50000, 1000000, 50000),  "negative rate, cur<1.0 -> false");
    CHECK( mts::ship_can_regen_hull_quick_check(-50000, 1000000, 100001), "negative rate, cur>1.0 -> true");
}

// ============================================================================
// Test 5: Persistent DailyWorkerPool Stress + Spin->Sleep->Wake + Clean Join
// ============================================================================
void test_worker_pool_stress() {
    std::printf("[Test 5] Persistent DailyWorkerPool stress (8T x 40 batches incl. CV sleep/wake)...\n");
    const bool ok = mts::run_daily_worker_pool_selftest(8u, 40u, 4096u);
    CHECK(ok, "DailyWorkerPool processes every item exactly once across 40 batches and shuts down cleanly");
}

// ============================================================================
// Test 6: 5,000-Star Galaxy D1 Parity & Speedup + D3 AVX2 Speedup Benchmark
// ============================================================================
void test_5k_galaxy_and_avx2_bench() {
    std::printf("[Test 6] 5,000-star D1 parity/speedup & D3 AVX2 speedup benchmark...\n");

    const int32_t N = 5000;
    std::mt19937 rng(2700u);
    std::vector<MockGalObj> objs(N);
    MockGalObj null_obj{};
    null_obj.init(0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu);

    std::vector<MockPoolSlot> slots(N);
    std::vector<std::vector<MockHyperlane>> adj(N);

    // 2D-grid-like 5,000-star hyperlane graph (avg degree ~3.5, 50 countries of ~100 systems each)
    constexpr int W = 71;
    for (int i = 0; i < N; ++i) {
        const uint32_t cid = static_cast<uint32_t>(i / 100);
        const uint32_t sec = ((i % 100) < 15) ? (cid * 10u + 1u) : 0xFFFFFFFFu;
        objs[i].init(static_cast<uint32_t>(i) | 0x01000000u, cid, sec);
        slots[i].meta = 0;
        slots[i].ptr  = &objs[i];
    }
    auto link = [&](int a, int b) {
        if (a < 0 || b < 0 || a >= N || b >= N || a == b) return;
        MockHyperlane e1{}; e1.target_handle = static_cast<uint32_t>(b) | 0x01000000u;
        adj[a].push_back(e1);
        MockHyperlane e2{}; e2.target_handle = static_cast<uint32_t>(a) | 0x01000000u;
        adj[b].push_back(e2);
    };
    for (int i = 0; i < N; ++i) {
        if ((i % W) + 1 < W && i + 1 < N) link(i, i + 1);
        if (i + W < N) link(i, i + W);
        if ((rng() % 5) == 0 && i + W + 1 < N && (i % W) + 1 < W) link(i, i + W + 1);
    }
    for (int i = 0; i < N; ++i) {
        objs[i].set_edges(adj[i].empty() ? nullptr : adj[i].data(), static_cast<int32_t>(adj[i].size()));
    }
    MockEntityPool pool{};
    pool.init(slots.data(), static_cast<uint32_t>(N), N - 1);

    // Zero hop table (so vanilla A* runs pure Dijkstra with O(5000) stack init, matching worst-case)
    mts::SectorBfsEnv env{pool.bytes, &null_obj, nullptr, nullptr, 0};

    // Spot-check 500 queries against vanilla reference on 5,000 stars
    int mismatches = 0;
    for (int q = 0; q < 500; ++q) {
        const int cid = static_cast<int>(rng() % 50);
        const int s = cid * 100 + static_cast<int>(rng() % 100);
        const int t = cid * 100 + static_cast<int>(rng() % 100);
        const uint32_t sec = static_cast<uint32_t>(cid * 10 + 1);
        uint16_t ef = 0x1111u, ev = 0x1111u;
        const uint16_t rf = mts::sector_hop_bfs_core(env, &objs[s], &objs[t], &ef, static_cast<uint32_t>(cid), sec, 4u, true);
        const uint16_t rv = vanilla_sector_astar_ref(env, &objs[s], &objs[t], &ev, static_cast<uint32_t>(cid), sec, 4u, true);
        if (rf != rv || ef != ev) ++mismatches;
    }
    CHECK(mismatches == 0, "0/500 mismatches on 5,000-star galaxy vs vanilla reference");

    // Measure 5,000-star D1 fast BFS vs vanilla O(N) init reference across 2,000 queries
    LARGE_INTEGER freq{}, t0{}, t1{}, t2{};
    QueryPerformanceFrequency(&freq);
    uint64_t sink_fast = 0, sink_van = 0;
    QueryPerformanceCounter(&t0);
    for (int q = 0; q < 2000; ++q) {
        const int cid = q % 50;
        const int s = cid * 100 + ((q * 7) % 100);
        const int t = cid * 100 + ((q * 29 + 13) % 100);
        uint16_t ef = 0;
        sink_fast += mts::sector_hop_bfs_core(env, &objs[s], &objs[t], &ef, static_cast<uint32_t>(cid), static_cast<uint32_t>(cid * 10 + 1), 4u, true);
    }
    QueryPerformanceCounter(&t1);
    for (int q = 0; q < 2000; ++q) {
        const int cid = q % 50;
        const int s = cid * 100 + ((q * 7) % 100);
        const int t = cid * 100 + ((q * 29 + 13) % 100);
        uint16_t ev = 0;
        sink_van += vanilla_sector_astar_ref(env, &objs[s], &objs[t], &ev, static_cast<uint32_t>(cid), static_cast<uint32_t>(cid * 10 + 1), 4u, true);
    }
    QueryPerformanceCounter(&t2);
    const double fast_ms = static_cast<double>(t1.QuadPart - t0.QuadPart) * 1000.0 / static_cast<double>(freq.QuadPart);
    const double van_ms  = static_cast<double>(t2.QuadPart - t1.QuadPart) * 1000.0 / static_cast<double>(freq.QuadPart);
    std::printf("  5k-star 2,000 sector queries: fast=%.3f ms vs van_ref=%.3f ms (%.1fx speedup, sink_match=%d)\n",
                fast_ms, van_ms, (fast_ms > 0.0 ? van_ms / fast_ms : 0.0), (sink_fast == sink_van ? 1 : 0));
    CHECK(sink_fast == sink_van, "5k-star fast vs vanilla aggregate checksum exact match");
    CHECK(fast_ms < van_ms, "5k-star D1 BFS faster than vanilla O(N) reference");

    // D3 AVX2 vs scalar micro-benchmark on 64-entry ship modifier array (500,000 dual lookups)
    std::vector<int32_t> mids(64);
    std::vector<int64_t> mvals(128, 12345LL);
    for (int i = 0; i < 64; ++i) mids[i] = i * 5 + 3;
    std::vector<uint8_t> mdefs(512 * mts::daily_rva::kModDefStride, 0u);
    const bool cpu_avx2 = mts::daily_cpu_supports_avx2();
    int64_t s_avx = 0, s_sca = 0;
    QueryPerformanceCounter(&t0);
    for (int k = 0; k < 500000; ++k) {
        s_avx += mts::mod_lookup_dual_avx2(mids.data(), mvals.data(), 64, (k & 63) * 5 + 3, 999, mdefs.data(), cpu_avx2);
    }
    QueryPerformanceCounter(&t1);
    for (int k = 0; k < 500000; ++k) {
        s_sca += mts::mod_lookup_dual_avx2(mids.data(), mvals.data(), 64, (k & 63) * 5 + 3, 999, mdefs.data(), false);
    }
    QueryPerformanceCounter(&t2);
    const double avx_ms = static_cast<double>(t1.QuadPart - t0.QuadPart) * 1000.0 / static_cast<double>(freq.QuadPart);
    const double sca_ms = static_cast<double>(t2.QuadPart - t1.QuadPart) * 1000.0 / static_cast<double>(freq.QuadPart);
    std::printf("  D3 500k dual mod lookups (len=64): avx2=%.3f ms vs scalar=%.3f ms (%.2fx speedup, exact=%d)\n",
                avx_ms, sca_ms, (avx_ms > 0.0 ? sca_ms / avx_ms : 0.0), (s_avx == s_sca ? 1 : 0));
    CHECK(s_avx == s_sca, "D3 AVX2 vs scalar 500k checksum exact match");
    CHECK(!cpu_avx2 || avx_ms < sca_ms, "D3 AVX2 faster than scalar on 64-entry modifier array");
}

// ============================================================================
// Test 7: Coupled D2 Bracket & Full-Module Atomic Rollback on Partial Failure
// ============================================================================
void test_daily_atomic_rollback() {
    std::printf("[Test 7] Coupled D2 bracket & full-module atomic rollback...\n");
    size_t count = 0;
    const mts::DailyHookSpec* specs = mts::get_stellaris_daily_hook_specs(&count);
    CHECK(count == 10u && specs != nullptr, "10 daily hook specs available");
    if (!specs || count != 10u) return;

    uint8_t* mock_pe = static_cast<uint8_t*>(
        VirtualAlloc(nullptr, 0x02400000u, MEM_RESERVE, PAGE_NOACCESS));
    CHECK(mock_pe != nullptr, "VirtualAlloc MEM_RESERVE mock_pe for opt_daily");
    if (!mock_pe) return;

    bool pages_ok = true;
    for (size_t i = 0; i < count; ++i) {
        const uintptr_t page = (reinterpret_cast<uintptr_t>(mock_pe) + specs[i].rva) & ~uintptr_t{0xFFFu};
        pages_ok = pages_ok && (VirtualAlloc(reinterpret_cast<void*>(page), 0x2000u,
                                             MEM_COMMIT, PAGE_EXECUTE_READWRITE) != nullptr);
    }
    CHECK(pages_ok, "Committed sparse pages for 10 opt_daily RVAs");

    auto populate_vanilla = [&]() {
        for (size_t i = 0; i < count; ++i) {
            std::memset(mock_pe + specs[i].rva, 0x90, 32);
            std::memcpy(mock_pe + specs[i].rva, specs[i].expected_sig, specs[i].sig_len);
        }
        FlushInstructionCache(GetCurrentProcess(), mock_pe, 0x02400000u);
    };

    CHECK(mts::hook_engine_init(reinterpret_cast<uintptr_t>(mock_pe)), "hook_engine_init near mock_pe");
    mts::mts_uninstall_all_detours();

    populate_vanilla();
    uint8_t snaps[10][24] = {};
    for (size_t i = 0; i < count; ++i) {
        std::memcpy(snaps[i], mock_pe + specs[i].rva, 24);
    }

    // Tamper 3rd D2 bracket hook (index 4: D2 post-flush) so D1(0,1) + D2(2,3) install first, then index 4 fails!
    mock_pe[specs[4].rva + 2] ^= 0xFFu;
    const uint8_t tampered_b = mock_pe[specs[4].rva + 2];

    SetEnvironmentVariableW(L"MTS_OPT_DAILY", L"1");
    mts::MtContext ctx{};
    ctx.exe_base       = reinterpret_cast<uintptr_t>(mock_pe);
    ctx.physical_cores = 8u;
    const mts::OptModuleResult r_fail = mts::init_opt_daily(ctx);
    CHECK(r_fail.enabled && !r_fail.installed && r_fail.hooks_ok == 0u && r_fail.hooks_failed == 1u,
          "Partial failure in D2 bracket rolls back entire opt_daily module & reports installed=false");

    bool all_restored = true;
    for (size_t i = 0; i < count; ++i) {
        if (mts::mts_is_target_detoured(ctx.exe_base + specs[i].rva)) all_restored = false;
        if (i == 4u) {
            if (mock_pe[specs[i].rva + 2] != tampered_b) all_restored = false;
        } else if (std::memcmp(mock_pe + specs[i].rva, snaps[i], 24) != 0) {
            all_restored = false;
        }
    }
    CHECK(all_restored, "All prior opt_daily detours restored 100% in .text after D2 partial failure");
    mts::shutdown_opt_daily(false);

    // Intact 10/10 install succeeds cleanly
    populate_vanilla();
    const mts::OptModuleResult r_ok = mts::init_opt_daily(ctx);
    CHECK(r_ok.enabled && r_ok.installed && r_ok.hooks_ok == 10u && r_ok.hooks_failed == 0u,
          "Intact 10/10 opt_daily install succeeds");
    mts::shutdown_opt_daily(false);
    mts::mts_uninstall_all_detours();
    SetEnvironmentVariableW(L"MTS_OPT_DAILY", nullptr);
    VirtualFree(mock_pe, 0, MEM_RELEASE);
}

// ============================================================================
// Test 8: Phase 2B mts::sdk::PdxRef<T> Invariants & Production D2 Queue Parity
// ============================================================================
struct MockD2Ship {
    uint8_t bytes[0x1400];

    void init(void* const* vtbl, uint32_t ship_handle, uint32_t fleet_handle) {
        std::memset(bytes, 0, sizeof(bytes));
        *reinterpret_cast<void* const**>(bytes)                                       = vtbl;
        *reinterpret_cast<uint32_t*>(bytes + kFixtureShipHandleOff)                   = ship_handle;
        *reinterpret_cast<uint32_t*>(bytes + mts::daily_rva::kShipFleetHandleOff)     = fleet_handle;
    }

    void set_vtable(void* const* vtbl) {
        *reinterpret_cast<void* const**>(bytes) = vtbl;
    }

    void set_handle(uint32_t ship_handle) {
        *reinterpret_cast<uint32_t*>(bytes + kFixtureShipHandleOff) = ship_handle;
    }
};

struct MockD2Fleet {
    uint8_t bytes[0x1380];

    void init(uint32_t fleet_handle, uint32_t flags) {
        std::memset(bytes, 0, sizeof(bytes));
        *reinterpret_cast<uint32_t*>(bytes + mts::daily_rva::kFleetHandleOff) = fleet_handle;
        *reinterpret_cast<uint32_t*>(bytes + mts::daily_rva::kFleetFlagsOff)  = flags;
    }
};

struct D2RecalcCallRecord {
    void*   ship;
    uint8_t autogen;
    DWORD   tid;
};

SRWLOCK                         g_d2_test_lock = SRWLOCK_INIT;
std::vector<D2RecalcCallRecord> g_d2_recalc_calls;
std::atomic<uint32_t>           g_d2_pfor_pre_calls{0};
std::atomic<size_t>             g_d2_recalc_count_at_pfor_pre{0};
std::atomic<uint32_t>           g_d2_post_flush_calls{0};
std::atomic<size_t>             g_d2_recalc_count_at_post_flush{0};
std::atomic<uint32_t>           g_d2_poison_vtbl_calls{0};

struct D2TwoWorkerBarrier {
    SRWLOCK            lock     = SRWLOCK_INIT;
    CONDITION_VARIABLE cv       = CONDITION_VARIABLE_INIT;
    std::atomic<int>   arrived_distinct_tids{0};
    bool               armed     = false;
    bool               released  = false;
    bool               timed_out = false;
    DWORD              first_tid  = 0u;
    DWORD              second_tid = 0u;
    LONGLONG           deadline_qpc = 0;
    LONGLONG           qpc_freq     = 10000000;

    void arm(uint32_t timeout_ms) noexcept {
        LARGE_INTEGER f{}, now{};
        QueryPerformanceFrequency(&f);
        QueryPerformanceCounter(&now);
        const LONGLONG safe_freq = (f.QuadPart > 0) ? f.QuadPart : 10000000LL;
        AcquireSRWLockExclusive(&lock);
        qpc_freq   = safe_freq;
        deadline_qpc = now.QuadPart + (safe_freq * static_cast<LONGLONG>(timeout_ms)) / 1000LL;
        arrived_distinct_tids.store(0, std::memory_order_relaxed);
        first_tid  = 0u;
        second_tid = 0u;
        timed_out  = false;
        released   = false;
        armed      = true;
        ReleaseSRWLockExclusive(&lock);
    }

    void disarm() noexcept {
        AcquireSRWLockExclusive(&lock);
        armed    = false;
        released = true;
        WakeAllConditionVariable(&cv);
        ReleaseSRWLockExclusive(&lock);
    }

    void arrive_and_wait_bounded() noexcept {
        const DWORD my_tid = GetCurrentThreadId();
        AcquireSRWLockExclusive(&lock);
        if (armed && !released) {
            const int cur = arrived_distinct_tids.load(std::memory_order_relaxed);
            if (cur == 0) {
                first_tid = my_tid;
                arrived_distinct_tids.store(1, std::memory_order_release);
            } else if (cur == 1 && my_tid != first_tid) {
                second_tid = my_tid;
                arrived_distinct_tids.store(2, std::memory_order_release);
                released = true;
                WakeAllConditionVariable(&cv);
            }

            while (!released) {
                LARGE_INTEGER now{};
                QueryPerformanceCounter(&now);
                const LONGLONG rem_ticks = deadline_qpc - now.QuadPart;
                if (rem_ticks <= 0) {
                    timed_out = true;
                    released  = true;
                    WakeAllConditionVariable(&cv);
                    break;
                }
                const LONGLONG rem_ms_ll = (rem_ticks * 1000LL + qpc_freq - 1LL) / qpc_freq;
                const DWORD wait_ms = (rem_ms_ll > 500LL) ? 500u : static_cast<DWORD>(rem_ms_ll);
                SleepConditionVariableSRW(&cv, &lock, wait_ms, 0);
            }
        }
        ReleaseSRWLockExclusive(&lock);
    }
};

struct ScopedD2BarrierArm {
    D2TwoWorkerBarrier& barrier;
    ScopedD2BarrierArm(D2TwoWorkerBarrier& b, uint32_t timeout_ms) noexcept : barrier(b) {
        barrier.arm(timeout_ms);
    }
    ~ScopedD2BarrierArm() {
        barrier.disarm();
    }
    ScopedD2BarrierArm(const ScopedD2BarrierArm&)            = delete;
    ScopedD2BarrierArm& operator=(const ScopedD2BarrierArm&) = delete;
};

D2TwoWorkerBarrier g_d2_barrier{};

struct ProcessAffinityInfo {
    DWORD_PTR proc_mask = 0;
    DWORD_PTR sys_mask  = 0;
    uint32_t  lp_count  = 1u;
    bool      queried   = false;
};

ProcessAffinityInfo query_process_affinity_info() noexcept {
    ProcessAffinityInfo info{};
    if (GetProcessAffinityMask(GetCurrentProcess(), &info.proc_mask, &info.sys_mask) &&
        info.proc_mask != 0)
    {
        info.queried  = true;
        info.lp_count = static_cast<uint32_t>(std::popcount(static_cast<uint64_t>(info.proc_mask)));
    }
    return info;
}

uint8_t __fastcall mock_d2_ship_valid_true(void* /*ship*/) {
    return 1u;
}

uint8_t __fastcall mock_d2_ship_valid_false(void* /*ship*/) {
    return 0u;
}

uint8_t __fastcall mock_d2_ship_valid_poison(void* /*ship*/) {
    g_d2_poison_vtbl_calls.fetch_add(1u, std::memory_order_relaxed);
    return 0u;
}

void* const kMockD2ValidShipVtbl[8] = {
    nullptr, nullptr, nullptr, nullptr,
    reinterpret_cast<void*>(&mock_d2_ship_valid_true),
    nullptr, nullptr, nullptr
};

void* const kMockD2InvalidShipVtbl[8] = {
    nullptr, nullptr, nullptr, nullptr,
    reinterpret_cast<void*>(&mock_d2_ship_valid_false),
    nullptr, nullptr, nullptr
};

void* const kMockD2PoisonShipVtbl[8] = {
    nullptr, nullptr, nullptr, nullptr,
    reinterpret_cast<void*>(&mock_d2_ship_valid_poison),
    nullptr, nullptr, nullptr
};

void reset_d2_call_log() {
    AcquireSRWLockExclusive(&g_d2_test_lock);
    g_d2_recalc_calls.clear();
    ReleaseSRWLockExclusive(&g_d2_test_lock);
    g_d2_pfor_pre_calls.store(0u, std::memory_order_relaxed);
    g_d2_recalc_count_at_pfor_pre.store(0u, std::memory_order_relaxed);
    g_d2_post_flush_calls.store(0u, std::memory_order_relaxed);
    g_d2_recalc_count_at_post_flush.store(0u, std::memory_order_relaxed);
    g_d2_poison_vtbl_calls.store(0u, std::memory_order_relaxed);
}

void __fastcall mock_orig_ship_pfor_pre(void* /*ctx*/, uint32_t /*edx_val*/, uint32_t /*count*/, uint32_t /*r9_val*/) {
    AcquireSRWLockExclusive(&g_d2_test_lock);
    const size_t cur_recalcs = g_d2_recalc_calls.size();
    ReleaseSRWLockExclusive(&g_d2_test_lock);
    g_d2_recalc_count_at_pfor_pre.store(cur_recalcs, std::memory_order_relaxed);
    g_d2_pfor_pre_calls.fetch_add(1u, std::memory_order_relaxed);
}

void __fastcall mock_orig_ship_recalc(void* ship, uint8_t autogen_design) {
    const DWORD tid = GetCurrentThreadId();
    AcquireSRWLockExclusive(&g_d2_test_lock);
    g_d2_recalc_calls.push_back(D2RecalcCallRecord{ship, autogen_design, tid});
    ReleaseSRWLockExclusive(&g_d2_test_lock);
}

void __fastcall mock_orig_ship_recalc_barrier(void* ship, uint8_t autogen_design) {
    g_d2_barrier.arrive_and_wait_bounded();
    const DWORD tid = GetCurrentThreadId();
    AcquireSRWLockExclusive(&g_d2_test_lock);
    g_d2_recalc_calls.push_back(D2RecalcCallRecord{ship, autogen_design, tid});
    ReleaseSRWLockExclusive(&g_d2_test_lock);
}

void __fastcall mock_orig_ship_post_flush(void* /*arr*/) {
    AcquireSRWLockExclusive(&g_d2_test_lock);
    const size_t cur_recalcs = g_d2_recalc_calls.size();
    ReleaseSRWLockExclusive(&g_d2_test_lock);
    g_d2_recalc_count_at_post_flush.store(cur_recalcs, std::memory_order_relaxed);
    g_d2_post_flush_calls.fetch_add(1u, std::memory_order_relaxed);
}

void test_phase2b_pdx_ref_and_d2_queue() {
    std::printf("[Test 8] Phase 2B mts::sdk::PdxRef<T> invariants & production D2 deferred ship queue...\n");

    using ShipRef    = ::mts::sdk::PdxRef<::mts::sdk::CShip>;
    using CountryRef = ::mts::sdk::PdxRef<::mts::sdk::CCountry>;

    // 8A: Layout, triviality & type-system invariants
    static_assert(sizeof(ShipRef) == 4u && alignof(ShipRef) == 4u);
    static_assert(sizeof(CountryRef) == 4u && alignof(CountryRef) == 4u);
    static_assert(std::is_trivially_copyable_v<ShipRef> && std::is_standard_layout_v<ShipRef>);
    static_assert(std::is_trivially_copyable_v<CountryRef> && std::is_standard_layout_v<CountryRef>);
    static_assert(std::is_same_v<ShipRef::entity_type, ::mts::sdk::CShip>);
    static_assert(std::is_same_v<CountryRef::entity_type, ::mts::sdk::CCountry>);
    static_assert(std::is_same_v<ShipRef::raw_type, uint32_t>);
    static_assert(!std::is_convertible_v<ShipRef, CountryRef>);
    static_assert(!std::is_convertible_v<CountryRef, ShipRef>);
    static_assert(!std::is_constructible_v<ShipRef, CountryRef>);
    static_assert(!std::is_constructible_v<CountryRef, ShipRef>);
    static_assert(!std::is_assignable_v<ShipRef&, CountryRef>);
    static_assert(!std::is_assignable_v<CountryRef&, ShipRef>);
    static_assert(!std::is_convertible_v<uint32_t, ShipRef>);
    static_assert(!std::is_convertible_v<ShipRef, uint32_t>);
    static_assert(!std::is_constructible_v<bool, ShipRef>);
    static_assert(ShipRef{}.raw() == 0u);
    static_assert(ShipRef::from_raw(0x80000005u).raw() == 0x80000005u);
    static_assert(ShipRef::from_raw(0xFFFFFFFFu) == ShipRef{0xFFFFFFFFu});
    static_assert(ShipRef::from_raw(0x0100002Au) != ShipRef::from_raw(0x0200002Au));

    volatile size_t ship_ref_sz      = sizeof(ShipRef);
    volatile size_t ship_ref_align   = alignof(ShipRef);
    volatile bool   ship_ref_trivial = std::is_trivially_copyable_v<ShipRef> && std::is_standard_layout_v<ShipRef>;
    CHECK(ship_ref_sz == 4u && ship_ref_align == 4u,
          "PdxRef<CShip> is exact 4-byte / 4-aligned 32-bit value");
    CHECK(ship_ref_trivial,
          "PdxRef<CShip> is trivially copyable and standard layout");

    // 8B: Exact raw 32-bit bit-pattern round-trip & 4-byte memcmp parity (zero normalization)
    const uint32_t kPatterns[] = {
        0x00000000u,
        0x80000000u,
        0x80000005u,
        0x0000002Au,
        0x0100002Au,
        0x7F00002Au,
        0x8000002Au,
        0xFF00002Au,
        0xFFFFFFFFu,
        0x00FFFFFFu,
        0xDEADBEEFu,
        0x7FFFFFFFu,
    };
    bool all_roundtrip_ok = true;
    for (uint32_t pat : kPatterns) {
        const ShipRef    sr_from = ShipRef::from_raw(pat);
        const ShipRef    sr_ctor{pat};
        const CountryRef cr_from = CountryRef::from_raw(pat);
        ShipRef          sr_copy{};
        std::memcpy(&sr_copy, &pat, sizeof(uint32_t));
        if (sr_from.raw() != pat || sr_ctor.raw() != pat || cr_from.raw() != pat ||
            !(sr_from == sr_ctor) || !(sr_copy == sr_from) ||
            std::memcmp(&sr_from, &pat, sizeof(uint32_t)) != 0 ||
            std::memcmp(&cr_from, &pat, sizeof(uint32_t)) != 0)
        {
            all_roundtrip_ok = false;
        }
    }
    CHECK(all_roundtrip_ok,
          "All 12 edge-case 32-bit bit patterns (0, MSB-set, same-low-24/distinct-high-8, 0xFFFFFFFF, 0x00FFFFFF, 0xDEADBEEF) round-trip bit-identically");

    const uint32_t kSameLow24[] = {
        0x0000002Au, 0x0100002Au, 0x7F00002Au, 0x8000002Au, 0xFF00002Au
    };
    bool distinct_hi_ok = true;
    for (size_t i = 0; i < _countof(kSameLow24); ++i) {
        for (size_t j = 0; j < _countof(kSameLow24); ++j) {
            const ShipRef a = ShipRef::from_raw(kSameLow24[i]);
            const ShipRef b = ShipRef::from_raw(kSameLow24[j]);
            if ((i == j) ? (a != b) : (a == b)) {
                distinct_hi_ok = false;
            }
        }
    }
    CHECK(distinct_hi_ok,
          "Same low 24-bit slot with distinct high 8-bit values remain strictly distinct in PdxRef<CShip>");

    // 8C: Sparse mock PE image + exact Win64 _ReturnAddress() callsite thunks for production D2 detours
    constexpr size_t kMockPeSpan = 0x03400000u;
    uint8_t* const mock_pe = static_cast<uint8_t*>(
        VirtualAlloc(nullptr, kMockPeSpan, MEM_RESERVE, PAGE_NOACCESS));
    CHECK(mock_pe != nullptr, "VirtualAlloc MEM_RESERVE mock_pe for D2 deferred ship tests");
    if (!mock_pe) return;

    auto commit_pages = [&](uint32_t rva, DWORD prot) -> bool {
        const uintptr_t page = (reinterpret_cast<uintptr_t>(mock_pe) + rva) & ~uintptr_t{0xFFFu};
        return VirtualAlloc(reinterpret_cast<void*>(page), 0x2000u, MEM_COMMIT, prot) != nullptr;
    };

    const bool commit_ok =
        commit_pages(mts::daily_rva::kRetAddrShipDailyRecalc - 0x20u, PAGE_EXECUTE_READWRITE) &&
        commit_pages(mts::daily_rva::kRetAddrShipLoopEnd     - 0x20u, PAGE_EXECUTE_READWRITE) &&
        commit_pages(mts::daily_rva::kFleetPoolPtr,                   PAGE_READWRITE) &&
        commit_pages(mts::daily_rva::kNullFleetPtr,                   PAGE_READWRITE) &&
        commit_pages(mts::daily_rva::kNullShipPtr,                    PAGE_READWRITE) &&
        commit_pages(mts::daily_rva::kShipPoolPtr,                    PAGE_READWRITE);
    CHECK(commit_ok, "Committed sparse code & global pages for D2 harness");
    if (!commit_ok) {
        VirtualFree(mock_pe, 0, MEM_RELEASE);
        return;
    }

    // Emit Win64 __fastcall call-at-exact-return-RVA thunks:
    //   RecalcStub(void* ship [rcx], uint8_t autogen [rdx], DailyShipRecalcStatsTestFn fn [r8]):
    //     [ret_rva - 7]: 48 83 EC 28   sub rsp, 28h
    //     [ret_rva - 3]: 41 FF D0      call r8        ; pushes RIP = mock_pe + ret_rva
    //     [ret_rva + 0]: 48 83 C4 28   add rsp, 28h
    //     [ret_rva + 4]: C3            ret
    using CallRecalcAtRvaFn    = void (__fastcall*)(void* ship, uint8_t autogen, mts::DailyShipRecalcStatsTestFn fn);
    using CallPostFlushAtRvaFn = void (__fastcall*)(void* arr, mts::DailyShipPostLoopFlushTestFn fn);

    auto emit_recalc_stub = [&](uint32_t ret_rva) -> CallRecalcAtRvaFn {
        uint8_t* const p = mock_pe + ret_rva - 7u;
        const uint8_t code[12] = {
            0x48, 0x83, 0xEC, 0x28,
            0x41, 0xFF, 0xD0,
            0x48, 0x83, 0xC4, 0x28,
            0xC3
        };
        std::memcpy(p, code, sizeof(code));
        return reinterpret_cast<CallRecalcAtRvaFn>(p);
    };

    //   PostFlushStub(void* arr [rcx], DailyShipPostLoopFlushTestFn fn [rdx]):
    //     [ret_rva - 6]: 48 83 EC 28   sub rsp, 28h
    //     [ret_rva - 2]: FF D2         call rdx       ; pushes RIP = mock_pe + ret_rva
    //     [ret_rva + 0]: 48 83 C4 28   add rsp, 28h
    //     [ret_rva + 4]: C3            ret
    auto emit_post_flush_stub = [&](uint32_t ret_rva) -> CallPostFlushAtRvaFn {
        uint8_t* const p = mock_pe + ret_rva - 6u;
        const uint8_t code[11] = {
            0x48, 0x83, 0xEC, 0x28,
            0xFF, 0xD2,
            0x48, 0x83, 0xC4, 0x28,
            0xC3
        };
        std::memcpy(p, code, sizeof(code));
        return reinterpret_cast<CallPostFlushAtRvaFn>(p);
    };

    const CallRecalcAtRvaFn    call_recalc_daily = emit_recalc_stub(mts::daily_rva::kRetAddrShipDailyRecalc);
    const CallRecalcAtRvaFn    call_recalc_other = emit_recalc_stub(mts::daily_rva::kRetAddrShipDailyRecalc + 0x40u);
    const CallPostFlushAtRvaFn call_flush_end    = emit_post_flush_stub(mts::daily_rva::kRetAddrShipLoopEnd);
    const CallPostFlushAtRvaFn call_flush_other  = emit_post_flush_stub(mts::daily_rva::kRetAddrShipLoopEnd + 0x40u);
    FlushInstructionCache(GetCurrentProcess(), mock_pe, kMockPeSpan);

    const mts::DailyShipRecalcStatsTestFn   detour_recalc     = mts::get_opt_daily_ship_recalc_detour_for_test();
    const mts::DailyShipPostLoopFlushTestFn detour_post_flush = mts::get_opt_daily_ship_post_flush_detour_for_test();

    // Shared mock pools & null sentinel objects wired into mock_pe globals
    MockD2Ship  null_ship_obj{};
    MockD2Fleet null_fleet_obj{};
    null_ship_obj.init(kMockD2ValidShipVtbl, 0xFFFFFFFFu, 0xFFFFFFFFu);
    null_fleet_obj.init(0xFFFFFFFFu, 0u);

    constexpr uint32_t kFleetCap = 8u;
    std::vector<MockPoolSlot> fleet_slots(kFleetCap, MockPoolSlot{0u, nullptr});
    MockD2Fleet fleet_normal{};
    MockD2Fleet fleet_repairing{};
    const uint32_t kFleetNormalH    = 0x01000001u;
    const uint32_t kFleetRepairingH = 0x01000002u;
    fleet_normal.init(kFleetNormalH, 0xFFFFFFFFu & ~(1u << 18)); // all bits EXCEPT bit 18 set
    fleet_repairing.init(kFleetRepairingH, (1u << 18));          // bit 18 set -> repairing fleet
    fleet_slots[1].ptr = &fleet_normal;
    fleet_slots[2].ptr = &fleet_repairing;

    MockEntityPool fleet_pool{};
    fleet_pool.init(fleet_slots.data(), kFleetCap, static_cast<int32_t>(kFleetCap - 1u));

    constexpr uint32_t kShipCap = 128u;
    std::vector<MockPoolSlot> ship_slots(kShipCap, MockPoolSlot{0u, nullptr});
    MockEntityPool ship_pool{};
    ship_pool.init(ship_slots.data(), kShipCap, static_cast<int32_t>(kShipCap - 1u));

    *reinterpret_cast<uint8_t**>(mock_pe + mts::daily_rva::kFleetPoolPtr) = fleet_pool.bytes;
    *reinterpret_cast<void**>(mock_pe + mts::daily_rva::kNullFleetPtr)    = &null_fleet_obj;
    *reinterpret_cast<uint8_t**>(mock_pe + mts::daily_rva::kShipPoolPtr)  = ship_pool.bytes;
    *reinterpret_cast<void**>(mock_pe + mts::daily_rva::kNullShipPtr)     = &null_ship_obj;

    const uintptr_t mock_base = reinterpret_cast<uintptr_t>(mock_pe);

    // ------------------------------------------------------------------------
    // 8.1: Enqueue order & duplicate preservation [H_A, H_B, H_A, H_C]
    // ------------------------------------------------------------------------
    {
        std::fill(ship_slots.begin(), ship_slots.end(), MockPoolSlot{0u, nullptr});
        MockD2Ship ship_a{}, ship_b{}, ship_c{};
        const uint32_t h_a = 0x01000005u;
        const uint32_t h_b = 0x03000009u;
        const uint32_t h_c = 0x07000012u;
        ship_a.init(kMockD2ValidShipVtbl, h_a, kFleetNormalH);
        ship_b.init(kMockD2ValidShipVtbl, h_b, kFleetNormalH);
        ship_c.init(kMockD2ValidShipVtbl, h_c, kFleetNormalH);
        ship_slots[5].ptr    = &ship_a;
        ship_slots[9].ptr    = &ship_b;
        ship_slots[0x12].ptr = &ship_c;

        reset_d2_call_log();
        mts::configure_opt_daily_d2_for_test(
            mock_base, &mock_orig_ship_pfor_pre, &mock_orig_ship_recalc, &mock_orig_ship_post_flush, 2u);

        mts::invoke_opt_daily_ship_pfor_pre_for_test(nullptr, 0u, 16u, 0u);
        CHECK(mts::is_opt_daily_ship_defer_active_for_test() && g_d2_pfor_pre_calls.load() == 1u,
              "detour_ship_pfor_pre invokes orig_ship_pfor_pre and opens D2 defer window");

        call_recalc_daily(&ship_a, 0u, detour_recalc);
        call_recalc_daily(&ship_b, 0u, detour_recalc);
        call_recalc_daily(&ship_a, 0u, detour_recalc);
        call_recalc_daily(&ship_c, 0u, detour_recalc);
        CHECK(g_d2_recalc_calls.empty(),
              "Deferred non-repairing ships do not run orig_ship_recalc before flush");

        ShipRef queued[8] = {};
        const size_t qn = mts::copy_opt_daily_deferred_ship_handles_for_test(queued, _countof(queued));
        CHECK(qn == 4u &&
              queued[0] == ShipRef::from_raw(h_a) &&
              queued[1] == ShipRef::from_raw(h_b) &&
              queued[2] == ShipRef::from_raw(h_a) &&
              queued[3] == ShipRef::from_raw(h_c),
              "g_daily.deferred_ship_handles stores exact [H_A, H_B, H_A, H_C] as PdxRef<CShip>");

        // Non-matching post-flush return address must NOT flush
        call_flush_other(nullptr, detour_post_flush);
        CHECK(mts::is_opt_daily_ship_defer_active_for_test() && g_d2_recalc_calls.empty() &&
              g_d2_post_flush_calls.load() == 1u,
              "detour_ship_post_flush ignores non-matching _ReturnAddress()");

        // Matching post-flush return address flushes BEFORE orig_ship_post_flush runs
        call_flush_end(nullptr, detour_post_flush);
        CHECK(!mts::is_opt_daily_ship_defer_active_for_test() &&
              mts::copy_opt_daily_deferred_ship_handles_for_test(nullptr, 0u) == 0u,
              "detour_ship_post_flush @ kRetAddrShipLoopEnd closes defer window and clears queue");
        CHECK(g_d2_recalc_count_at_post_flush.load() == 4u &&
              g_d2_recalc_calls.size() == 4u &&
              g_d2_recalc_calls[0].ship == &ship_a && g_d2_recalc_calls[0].autogen == 0u &&
              g_d2_recalc_calls[1].ship == &ship_b && g_d2_recalc_calls[1].autogen == 0u &&
              g_d2_recalc_calls[2].ship == &ship_a && g_d2_recalc_calls[2].autogen == 0u &&
              g_d2_recalc_calls[3].ship == &ship_c && g_d2_recalc_calls[3].autogen == 0u,
              "flush_deferred_ships preserves exact [A, B, A, C] order and duplicates prior to orig_ship_post_flush");

        const mts::DailyStatsSnapshot st = mts::get_opt_daily_stats();
        CHECK(st.ship_batches == 1u && st.ship_deferred == 4u && st.ship_inline_repairing == 0u,
              "D2 stats record 1 batch and 4 deferred ships");
    }

    // ------------------------------------------------------------------------
    // 8.2: Zero pointer caching & commit-time re-resolution across object relocation
    // ------------------------------------------------------------------------
    {
        std::fill(ship_slots.begin(), ship_slots.end(), MockPoolSlot{0u, nullptr});
        MockD2Ship ship_v1{}, ship_v2{};
        const uint32_t h_reloc = 0x0500000Bu;
        ship_v1.init(kMockD2ValidShipVtbl, h_reloc, kFleetNormalH);
        ship_v2.init(kMockD2ValidShipVtbl, h_reloc, kFleetNormalH);
        ship_slots[0x0B].ptr = &ship_v1;

        reset_d2_call_log();
        mts::configure_opt_daily_d2_for_test(
            mock_base, &mock_orig_ship_pfor_pre, &mock_orig_ship_recalc, &mock_orig_ship_post_flush, 1u);
        mts::invoke_opt_daily_ship_pfor_pre_for_test(nullptr, 0u, 4u, 0u);
        call_recalc_daily(&ship_v1, 0u, detour_recalc);

        // Relocate slot 0x0B to ship_v2 and poison ship_v1 before flush
        ship_slots[0x0B].ptr = &ship_v2;
        std::memset(&ship_v1, 0xCC, sizeof(ship_v1));
        ship_v1.set_vtable(kMockD2PoisonShipVtbl);
        ship_v1.set_handle(0xBAD0BAD0u);

        call_flush_end(nullptr, detour_post_flush);
        CHECK(g_d2_poison_vtbl_calls.load() == 0u &&
              g_d2_recalc_calls.size() == 1u &&
              g_d2_recalc_calls[0].ship == &ship_v2,
              "Commit-time re-resolution resolves relocated ship_v2 by handle and never touches ship_v1");
    }

    // ------------------------------------------------------------------------
    // 8.3: Zero handle (0x00000000u) & MSB-set handle (0x80000003u) parity
    // ------------------------------------------------------------------------
    {
        std::fill(ship_slots.begin(), ship_slots.end(), MockPoolSlot{0u, nullptr});
        MockD2Ship ship_zero{}, ship_msb{};
        ship_zero.init(kMockD2ValidShipVtbl, 0x00000000u, kFleetNormalH);
        ship_msb.init(kMockD2ValidShipVtbl,  0x80000003u, kFleetNormalH);
        ship_slots[0].ptr = &ship_zero;
        ship_slots[3].ptr = &ship_msb;

        reset_d2_call_log();
        mts::configure_opt_daily_d2_for_test(
            mock_base, &mock_orig_ship_pfor_pre, &mock_orig_ship_recalc, &mock_orig_ship_post_flush, 1u);
        mts::invoke_opt_daily_ship_pfor_pre_for_test(nullptr, 0u, 4u, 0u);
        call_recalc_daily(&ship_zero, 0u, detour_recalc);
        call_recalc_daily(&ship_msb,  0u, detour_recalc);

        ShipRef q[4] = {ShipRef::from_raw(0xAAAAAAAAu), ShipRef::from_raw(0xBBBBBBBBu)};
        const size_t qn = mts::copy_opt_daily_deferred_ship_handles_for_test(q, _countof(q));
        CHECK(qn == 2u && q[0].raw() == 0x00000000u && q[1].raw() == 0x80000003u,
              "Zero handle 0x00000000u and MSB-set handle 0x80000003u enqueue verbatim without sentinel rejection");

        call_flush_end(nullptr, detour_post_flush);
        CHECK(g_d2_recalc_calls.size() == 2u &&
              g_d2_recalc_calls[0].ship == &ship_zero &&
              g_d2_recalc_calls[1].ship == &ship_msb,
              "Zero handle 0x00000000u (slot 0) and MSB handle 0x80000003u (slot 3) both resolve and flush cleanly");
    }

    // ------------------------------------------------------------------------
    // 8.4: All invalidation & stale handle cases at flush
    // ------------------------------------------------------------------------
    {
        std::fill(ship_slots.begin(), ship_slots.end(), MockPoolSlot{0u, nullptr});
        MockD2Ship ship_sentinel_ff{};
        MockD2Ship ship_recycled{};
        MockD2Ship ship_freed_null{};
        MockD2Ship ship_became_nullobj{};
        MockD2Ship ship_null_vtbl{};
        MockD2Ship ship_vtbl4_false{};
        MockD2Ship ship_survivor{};

        ship_sentinel_ff.init(kMockD2ValidShipVtbl,   0xFFFFFFFFu, kFleetNormalH); // idx 0xFFFFFF >= cap
        ship_recycled.init(kMockD2ValidShipVtbl,      0x01000002u, kFleetNormalH); // slot 2 gen 1 -> gen 2
        ship_freed_null.init(kMockD2ValidShipVtbl,    0x01000004u, kFleetNormalH); // slot 4 -> nullptr
        ship_became_nullobj.init(kMockD2ValidShipVtbl,0x01000005u, kFleetNormalH); // slot 5 -> &null_ship_obj
        ship_null_vtbl.init(kMockD2ValidShipVtbl,     0x01000006u, kFleetNormalH); // slot 6 -> vtbl == nullptr
        ship_vtbl4_false.init(kMockD2ValidShipVtbl,   0x01000007u, kFleetNormalH); // slot 7 -> vtbl[4] == 0
        ship_survivor.init(kMockD2ValidShipVtbl,      0x04000008u, kFleetNormalH); // slot 8 -> valid survivor

        ship_slots[2].ptr = &ship_recycled;
        ship_slots[4].ptr = &ship_freed_null;
        ship_slots[5].ptr = &ship_became_nullobj;
        ship_slots[6].ptr = &ship_null_vtbl;
        ship_slots[7].ptr = &ship_vtbl4_false;
        ship_slots[8].ptr = &ship_survivor;

        reset_d2_call_log();
        mts::configure_opt_daily_d2_for_test(
            mock_base, &mock_orig_ship_pfor_pre, &mock_orig_ship_recalc, &mock_orig_ship_post_flush, 1u);
        mts::invoke_opt_daily_ship_pfor_pre_for_test(nullptr, 0u, 16u, 0u);

        call_recalc_daily(&ship_sentinel_ff,    0u, detour_recalc);
        call_recalc_daily(&ship_recycled,       0u, detour_recalc);
        call_recalc_daily(&ship_freed_null,     0u, detour_recalc);
        call_recalc_daily(&ship_became_nullobj, 0u, detour_recalc);
        call_recalc_daily(&ship_null_vtbl,      0u, detour_recalc);
        call_recalc_daily(&ship_vtbl4_false,    0u, detour_recalc);
        call_recalc_daily(&ship_survivor,       0u, detour_recalc);

        ShipRef q[8] = {};
        const size_t qn = mts::copy_opt_daily_deferred_ship_handles_for_test(q, _countof(q));
        CHECK(qn == 7u && q[0].raw() == 0xFFFFFFFFu && q[1].raw() == 0x01000002u,
              "0xFFFFFFFFu and soon-to-be-stale handles are stored verbatim in PdxRef<CShip> queue prior to flush");

        // Simulate mid-loop ship destruction / slot recycling before post-loop flush
        ship_recycled.set_handle(0x02000002u);       // recycled to generation 2 at same low-24 slot 2
        ship_slots[4].ptr = nullptr;                 // slot cleared to nullptr
        ship_slots[5].ptr = &null_ship_obj;          // slot points to null_ship sentinel
        ship_null_vtbl.set_vtable(nullptr);          // vtable zeroed
        ship_vtbl4_false.set_vtable(kMockD2InvalidShipVtbl); // IsValid() returns 0

        call_flush_end(nullptr, detour_post_flush);
        CHECK(g_d2_recalc_calls.size() == 1u && g_d2_recalc_calls[0].ship == &ship_survivor,
              "All 6 invalid/stale handle cases (0xFFFFFFFF, recycled gen, nullptr slot, null_ship slot, null vtbl, vtbl[4]==0) skipped cleanly; survivor runs");

        // Also verify all-invalid batch leaves ship_batches unchanged
        mts::invoke_opt_daily_ship_pfor_pre_for_test(nullptr, 0u, 4u, 0u);
        call_recalc_daily(&ship_sentinel_ff, 0u, detour_recalc);
        call_flush_end(nullptr, detour_post_flush);
        const mts::DailyStatsSnapshot st = mts::get_opt_daily_stats();
        CHECK(st.ship_batches == 1u && st.ship_deferred == 1u &&
              mts::copy_opt_daily_deferred_ship_handles_for_test(nullptr, 0u) == 0u,
              "All-invalid flush clears queue cleanly without recording an empty batch");
    }

    // ------------------------------------------------------------------------
    // 8.5: Repairing fleet ([fleet + 0x1268] bit 18) inline gate & non-defer gates
    // ------------------------------------------------------------------------
    {
        std::fill(ship_slots.begin(), ship_slots.end(), MockPoolSlot{0u, nullptr});
        MockD2Ship ship_rep{}, ship_norm{};
        ship_rep.init(kMockD2ValidShipVtbl,  0x01000010u, kFleetRepairingH);
        ship_norm.init(kMockD2ValidShipVtbl, 0x01000011u, kFleetNormalH);
        ship_slots[0x10].ptr = &ship_rep;
        ship_slots[0x11].ptr = &ship_norm;

        reset_d2_call_log();
        mts::configure_opt_daily_d2_for_test(
            mock_base, &mock_orig_ship_pfor_pre, &mock_orig_ship_recalc, &mock_orig_ship_post_flush, 1u);
        mts::invoke_opt_daily_ship_pfor_pre_for_test(nullptr, 0u, 8u, 0u);

        // Repairing fleet (bit 18 set) -> immediate inline execution, NOT queued!
        call_recalc_daily(&ship_rep, 0u, detour_recalc);
        CHECK(g_d2_recalc_calls.size() == 1u && g_d2_recalc_calls[0].ship == &ship_rep &&
              mts::copy_opt_daily_deferred_ship_handles_for_test(nullptr, 0u) == 0u,
              "Repairing-fleet ship (bit 18 set) runs inline immediately and does NOT enqueue");

        // autogen_design == 1 -> immediate inline execution, NOT queued!
        call_recalc_daily(&ship_norm, 1u, detour_recalc);
        // Non-matching _ReturnAddress() -> immediate inline execution, NOT queued!
        call_recalc_other(&ship_norm, 0u, detour_recalc);
        CHECK(g_d2_recalc_calls.size() == 3u && g_d2_recalc_calls[1].autogen == 1u &&
              mts::copy_opt_daily_deferred_ship_handles_for_test(nullptr, 0u) == 0u,
              "autogen_design!=0 and non-daily _ReturnAddress() bypass deferral immediately");

        // Normal fleet @ kRetAddrShipDailyRecalc -> deferred until flush
        call_recalc_daily(&ship_norm, 0u, detour_recalc);
        CHECK(mts::copy_opt_daily_deferred_ship_handles_for_test(nullptr, 0u) == 1u,
              "Non-repairing fleet ship defers cleanly");
        call_flush_end(nullptr, detour_post_flush);

        const mts::DailyStatsSnapshot st = mts::get_opt_daily_stats();
        CHECK(st.ship_inline_repairing == 1u && st.ship_deferred == 1u && g_d2_recalc_calls.size() == 4u,
              "ship_inline_repairing increments only for bit-18 repairing fleet");
    }

    // ------------------------------------------------------------------------
    // 8.6: Deterministic D2 dispatch thresholds (63 inline vs 64/96 worker-pool),
    //      exact-once execution, and abnormal re-entry self-healing flush
    // ------------------------------------------------------------------------
    {
        std::fill(ship_slots.begin(), ship_slots.end(), MockPoolSlot{0u, nullptr});
        constexpr size_t kInlineBoundaryCount   = 63u;
        constexpr size_t kPoolBoundaryCount     = 64u;
        constexpr size_t kMultiChunkPoolCount   = 96u;
        std::vector<MockD2Ship> batch_ships(kMultiChunkPoolCount);
        for (size_t i = 0; i < kMultiChunkPoolCount; ++i) {
            const uint32_t h = (static_cast<uint32_t>((i & 0xFFu) + 1u) << 24) | static_cast<uint32_t>(i);
            batch_ships[i].init(kMockD2ValidShipVtbl, h, kFleetNormalH);
            ship_slots[i].ptr = &batch_ships[i];
        }

        auto verify_exact_once = [&](size_t expected_count) -> bool {
            if (g_d2_recalc_calls.size() != expected_count) return false;
            std::vector<uint32_t> hits(expected_count, 0u);
            for (const auto& rec : g_d2_recalc_calls) {
                if (rec.autogen != 0u) return false;
                const ptrdiff_t idx = static_cast<MockD2Ship*>(rec.ship) - batch_ships.data();
                if (idx < 0 || static_cast<size_t>(idx) >= expected_count) return false;
                ++hits[static_cast<size_t>(idx)];
            }
            for (size_t i = 0; i < expected_count; ++i) {
                if (hits[i] != 1u) return false;
            }
            return true;
        };

        auto verify_inline_fifo = [&](size_t expected_count, DWORD expected_tid) -> bool {
            if (!verify_exact_once(expected_count)) return false;
            for (size_t i = 0; i < expected_count; ++i) {
                if (g_d2_recalc_calls[i].ship != &batch_ships[i] ||
                    g_d2_recalc_calls[i].tid  != expected_tid)
                {
                    return false;
                }
            }
            return true;
        };

        const DWORD caller_tid = GetCurrentThreadId();
        reset_d2_call_log();
        mts::configure_opt_daily_d2_for_test(
            mock_base, &mock_orig_ship_pfor_pre, &mock_orig_ship_recalc, &mock_orig_ship_post_flush, 4u);

        const mts::DailyD2DispatchSnapshotForTest d0 = mts::get_opt_daily_d2_dispatch_for_test();
        CHECK(d0.ship_batches == 0u && d0.d2_inline_flushes == 0u &&
              d0.d2_parallel_flushes == 0u && !d0.pool_started,
              "Fresh D2 test configuration starts with zero inline/parallel flushes and cold worker pool");

        // (a) 63 ships (< 64 threshold boundary): inline branch, exact FIFO [0..62], exact-once
        mts::invoke_opt_daily_ship_pfor_pre_for_test(nullptr, 0u, static_cast<uint32_t>(kInlineBoundaryCount), 0u);
        for (size_t i = 0; i < kInlineBoundaryCount; ++i) {
            call_recalc_daily(&batch_ships[i], 0u, detour_recalc);
        }
        call_flush_end(nullptr, detour_post_flush);
        const mts::DailyD2DispatchSnapshotForTest d63 = mts::get_opt_daily_d2_dispatch_for_test();
        CHECK(d63.d2_inline_flushes == d0.d2_inline_flushes + 1u &&
              d63.d2_parallel_flushes == d0.d2_parallel_flushes &&
              !d63.pool_started,
              "63-ship (< 64) D2 flush takes inline branch (d2_inline_flushes +1, d2_parallel_flushes +0)");
        CHECK(verify_inline_fifo(kInlineBoundaryCount, caller_tid),
              "63-ship (< 64) inline flush processes every ship exact-once in exact FIFO order [0..62]");

        // (b) 64 ships (>= 64 threshold boundary): worker-pool branch (want_workers == 2), exact-once
        reset_d2_call_log();
        mts::invoke_opt_daily_ship_pfor_pre_for_test(nullptr, 0u, static_cast<uint32_t>(kPoolBoundaryCount), 0u);
        for (size_t i = 0; i < kPoolBoundaryCount; ++i) {
            call_recalc_daily(&batch_ships[i], 0u, detour_recalc);
        }
        call_flush_end(nullptr, detour_post_flush);
        const mts::DailyD2DispatchSnapshotForTest d64 = mts::get_opt_daily_d2_dispatch_for_test();
        CHECK(d64.d2_parallel_flushes == d63.d2_parallel_flushes + 1u &&
              d64.d2_inline_flushes == d63.d2_inline_flushes &&
              d64.pool_started &&
              d64.pool_active_threads == 4u &&
              d64.last_pool_active_workers == 2u &&
              d64.last_job_was_ship_recalc,
              "64-ship (>= 64) D2 flush takes worker-pool branch (d2_parallel_flushes +1, want_workers == 2)");
        CHECK(verify_exact_once(kPoolBoundaryCount),
              "64-ship (>= 64) worker-pool flush processes every ship [0..63] exact-once");

        // (c) 96 ships (>= 64 multi-chunk batch): exact enqueue order, worker-pool branch (want_workers == 3), exact-once
        reset_d2_call_log();
        mts::invoke_opt_daily_ship_pfor_pre_for_test(nullptr, 0u, static_cast<uint32_t>(kMultiChunkPoolCount), 0u);
        for (size_t i = 0; i < kMultiChunkPoolCount; ++i) {
            call_recalc_daily(&batch_ships[i], 0u, detour_recalc);
        }
        std::vector<ShipRef> queued_96(kMultiChunkPoolCount);
        const size_t q96_n = mts::copy_opt_daily_deferred_ship_handles_for_test(queued_96.data(), queued_96.size());
        bool q96_exact_fifo = (q96_n == kMultiChunkPoolCount);
        for (size_t i = 0; q96_exact_fifo && i < kMultiChunkPoolCount; ++i) {
            const uint32_t expected_h = (static_cast<uint32_t>((i & 0xFFu) + 1u) << 24) | static_cast<uint32_t>(i);
            if (queued_96[i] != ShipRef::from_raw(expected_h)) q96_exact_fifo = false;
        }
        CHECK(q96_exact_fifo,
              "96 PdxRef<CShip> handles queued in exact enqueue order [0..95] prior to parallel flush");
        call_flush_end(nullptr, detour_post_flush);
        const mts::DailyD2DispatchSnapshotForTest d96 = mts::get_opt_daily_d2_dispatch_for_test();
        CHECK(d96.d2_parallel_flushes == d64.d2_parallel_flushes + 1u &&
              d96.d2_inline_flushes == d64.d2_inline_flushes &&
              d96.last_pool_active_workers == 3u &&
              d96.last_job_was_ship_recalc,
              "96-ship (>= 64) D2 flush takes worker-pool branch (d2_parallel_flushes +1, want_workers == 3)");
        CHECK(verify_exact_once(kMultiChunkPoolCount),
              "96-ship (>= 64) worker-pool flush processes every ship [0..95] exact-once");

        // (d) 63 ships (< 64) with warm worker pool: still takes inline branch without waking pool
        reset_d2_call_log();
        mts::invoke_opt_daily_ship_pfor_pre_for_test(nullptr, 0u, static_cast<uint32_t>(kInlineBoundaryCount), 0u);
        for (size_t i = 0; i < kInlineBoundaryCount; ++i) {
            call_recalc_daily(&batch_ships[i], 0u, detour_recalc);
        }
        call_flush_end(nullptr, detour_post_flush);
        const mts::DailyD2DispatchSnapshotForTest d63_warm = mts::get_opt_daily_d2_dispatch_for_test();
        CHECK(d63_warm.d2_inline_flushes == d96.d2_inline_flushes + 1u &&
              d63_warm.d2_parallel_flushes == d96.d2_parallel_flushes &&
              verify_inline_fifo(kInlineBoundaryCount, caller_tid),
              "Warm-pool 63-ship (< 64) flush still takes inline branch in exact FIFO order [0..62]");

        // (e) >= 64 duplicate preservation & invalid-handle filtering (66 raw -> 64 valid -> worker-pool branch)
        MockD2Ship stale_gen_ship7{}, sentinel_ff_ship{};
        stale_gen_ship7.init(kMockD2PoisonShipVtbl, 0xFF000007u, kFleetNormalH); // slot 7 has gen 0x08 in batch_ships[7]
        sentinel_ff_ship.init(kMockD2PoisonShipVtbl, 0xFFFFFFFFu, kFleetNormalH);
        reset_d2_call_log();
        mts::invoke_opt_daily_ship_pfor_pre_for_test(nullptr, 0u, 66u, 0u);
        call_recalc_daily(&batch_ships[0],   0u, detour_recalc); // ship 0 (#1)
        call_recalc_daily(&sentinel_ff_ship, 0u, detour_recalc); // invalid sentinel -> filtered out
        call_recalc_daily(&batch_ships[0],   0u, detour_recalc); // ship 0 (#2 duplicate)
        for (size_t i = 1; i <= 60u; ++i) {
            call_recalc_daily(&batch_ships[i], 0u, detour_recalc); // ships 1..60 (60 valid, incl. ship 7 #1)
        }
        call_recalc_daily(&stale_gen_ship7,  0u, detour_recalc); // stale gen on slot 7 -> filtered out
        call_recalc_daily(&batch_ships[7],   0u, detour_recalc); // ship 7 (#2 duplicate)
        call_recalc_daily(&batch_ships[7],   0u, detour_recalc); // ship 7 (#3 duplicate)

        std::vector<ShipRef> queued_66(66u);
        const size_t q66_n = mts::copy_opt_daily_deferred_ship_handles_for_test(queued_66.data(), queued_66.size());
        CHECK(q66_n == 66u &&
              queued_66[0].raw()  == 0x01000000u &&
              queued_66[1].raw()  == 0xFFFFFFFFu &&
              queued_66[2].raw()  == 0x01000000u &&
              queued_66[63].raw() == 0xFF000007u &&
              queued_66[64].raw() == 0x08000007u &&
              queued_66[65].raw() == 0x08000007u,
              "66-entry mixed duplicate + invalid/stale batch preserves exact enqueue sequence in deferred_ship_handles");

        call_flush_end(nullptr, detour_post_flush);
        const mts::DailyD2DispatchSnapshotForTest d64_dup = mts::get_opt_daily_d2_dispatch_for_test();
        std::vector<uint32_t> dup_hits(61u, 0u);
        bool dup_calls_clean = (g_d2_recalc_calls.size() == 64u && g_d2_poison_vtbl_calls.load() == 0u);
        for (const auto& rec : g_d2_recalc_calls) {
            const ptrdiff_t idx = static_cast<MockD2Ship*>(rec.ship) - batch_ships.data();
            if (rec.autogen != 0u || idx < 0 || static_cast<size_t>(idx) > 60u) {
                dup_calls_clean = false;
            } else {
                ++dup_hits[static_cast<size_t>(idx)];
            }
        }
        bool dup_mult_exact = dup_calls_clean && (dup_hits[0] == 2u) && (dup_hits[7] == 3u);
        for (size_t i = 1; dup_mult_exact && i <= 60u; ++i) {
            if (i != 7u && dup_hits[i] != 1u) dup_mult_exact = false;
        }
        CHECK(d64_dup.d2_parallel_flushes == d63_warm.d2_parallel_flushes + 1u &&
              d64_dup.d2_inline_flushes == d63_warm.d2_inline_flushes &&
              d64_dup.last_pool_active_workers == 2u &&
              dup_mult_exact,
              "66->64 post-filter batch takes >=64 worker-pool branch (want_workers == 2), skips 2 invalid handles, and preserves exact duplicate counts (ship0=2x, ship7=3x)");

        // (f) Abnormal re-entry self-healing guard in detour_ship_pfor_pre
        reset_d2_call_log();
        mts::invoke_opt_daily_ship_pfor_pre_for_test(nullptr, 0u, 8u, 0u);
        call_recalc_daily(&batch_ships[0], 0u, detour_recalc);
        call_recalc_daily(&batch_ships[1], 0u, detour_recalc);
        call_recalc_daily(&batch_ships[2], 0u, detour_recalc);
        CHECK(mts::is_opt_daily_ship_defer_active_for_test() &&
              mts::copy_opt_daily_deferred_ship_handles_for_test(nullptr, 0u) == 3u,
              "3 ships left pending before simulated abnormal re-entry");

        // Re-entering detour_ship_pfor_pre without hitting post-flush MUST flush the 3 pending ships BEFORE orig_ship_pfor_pre
        mts::invoke_opt_daily_ship_pfor_pre_for_test(nullptr, 0u, 8u, 0u);
        const mts::DailyD2DispatchSnapshotForTest d_heal = mts::get_opt_daily_d2_dispatch_for_test();
        CHECK(g_d2_recalc_count_at_pfor_pre.load() == 3u &&
              g_d2_recalc_calls.size() == 3u &&
              g_d2_recalc_calls[0].ship == &batch_ships[0] &&
              g_d2_recalc_calls[1].ship == &batch_ships[1] &&
              g_d2_recalc_calls[2].ship == &batch_ships[2] &&
              d_heal.d2_inline_flushes == d64_dup.d2_inline_flushes + 1u &&
              d_heal.d2_parallel_flushes == d64_dup.d2_parallel_flushes &&
              mts::is_opt_daily_ship_defer_active_for_test() &&
              mts::copy_opt_daily_deferred_ship_handles_for_test(nullptr, 0u) == 0u,
              "detour_ship_pfor_pre self-healing guard flushes pending ships inline prior to orig_ship_pfor_pre and opens fresh window");
    }

    // ------------------------------------------------------------------------
    // 8.7: Bounded-timeout (500 ms) multi-worker concurrent participation barrier
    //      (runs when process affinity has >= 2 logical processors; skips cleanly on 1 LP)
    // ------------------------------------------------------------------------
    {
        const ProcessAffinityInfo aff = query_process_affinity_info();
        if (aff.lp_count < 2u) {
            std::printf("  [INFO] Process affinity restricted to %u logical processor (mask=0x%llX); "
                        "skipping >=2 concurrent worker barrier sub-test.\n",
                        aff.lp_count, static_cast<unsigned long long>(aff.proc_mask));
        } else {
            std::fill(ship_slots.begin(), ship_slots.end(), MockPoolSlot{0u, nullptr});
            constexpr size_t kBarrierShips = 96u;
            std::vector<MockD2Ship> barrier_ships(kBarrierShips);
            for (size_t i = 0; i < kBarrierShips; ++i) {
                const uint32_t h = (static_cast<uint32_t>((i & 0xFFu) + 1u) << 24) | static_cast<uint32_t>(i);
                barrier_ships[i].init(kMockD2ValidShipVtbl, h, kFleetNormalH);
                ship_slots[i].ptr = &barrier_ships[i];
            }

            g_d2_barrier.disarm();
            reset_d2_call_log();
            mts::configure_opt_daily_d2_for_test(
                mock_base, &mock_orig_ship_pfor_pre, &mock_orig_ship_recalc_barrier, &mock_orig_ship_post_flush, 4u);

            // Warm up persistent worker threads once before arming the bounded-timeout arrival latch
            mts::invoke_opt_daily_ship_pfor_pre_for_test(nullptr, 0u, 64u, 0u);
            for (size_t i = 0; i < 64u; ++i) {
                call_recalc_daily(&barrier_ships[i], 0u, detour_recalc);
            }
            call_flush_end(nullptr, detour_post_flush);

            reset_d2_call_log();
            {
                ScopedD2BarrierArm barrier_guard(g_d2_barrier, 500u);
                mts::invoke_opt_daily_ship_pfor_pre_for_test(nullptr, 0u, static_cast<uint32_t>(kBarrierShips), 0u);
                for (size_t i = 0; i < kBarrierShips; ++i) {
                    call_recalc_daily(&barrier_ships[i], 0u, detour_recalc);
                }
                call_flush_end(nullptr, detour_post_flush);
            }

            std::vector<uint32_t> hits(kBarrierShips, 0u);
            std::set<DWORD>       worker_tids;
            for (const auto& rec : g_d2_recalc_calls) {
                worker_tids.insert(rec.tid);
                const ptrdiff_t idx = static_cast<MockD2Ship*>(rec.ship) - barrier_ships.data();
                if (idx >= 0 && static_cast<size_t>(idx) < kBarrierShips && rec.autogen == 0u) {
                    ++hits[static_cast<size_t>(idx)];
                }
            }
            bool all_96_exact_once = (g_d2_recalc_calls.size() == kBarrierShips);
            for (size_t i = 0; i < kBarrierShips; ++i) {
                if (hits[i] != 1u) all_96_exact_once = false;
            }

            CHECK(!g_d2_barrier.timed_out &&
                  g_d2_barrier.arrived_distinct_tids.load(std::memory_order_acquire) >= 2 &&
                  g_d2_barrier.first_tid != g_d2_barrier.second_tid &&
                  worker_tids.size() >= 2u,
                  "Bounded-timeout (500 ms) D2 barrier observes >= 2 distinct worker threads executing concurrently");
            CHECK(all_96_exact_once,
                  "Bounded-timeout D2 barrier flush executes all 96 ships exact-once with clean teardown");
        }
    }

    mts::reset_opt_daily_d2_for_test();
    VirtualFree(mock_pe, 0, MEM_RELEASE);
}

// ============================================================================
// [Test 9] Phase 2C PdxRefDatabaseView<T, Layout> Contracts, PAGE_NOACCESS
//          Short-Circuit Contrast, and Real D1 / D2 / D4 / D5 Pool Entrypoints
// ============================================================================
extern "C" ULONG _tls_index;

class ScopedVirtualAlloc {
public:
    explicit ScopedVirtualAlloc(void* ptr = nullptr, bool* out_freed = nullptr) noexcept
        : ptr_(static_cast<uint8_t*>(ptr)), out_freed_(out_freed) {}

    ~ScopedVirtualAlloc() noexcept {
        reset();
    }

    ScopedVirtualAlloc(const ScopedVirtualAlloc&)            = delete;
    ScopedVirtualAlloc& operator=(const ScopedVirtualAlloc&) = delete;

    uint8_t* get() const noexcept { return ptr_; }
    explicit operator bool() const noexcept { return ptr_ != nullptr; }

    void reset() noexcept {
        if (ptr_ != nullptr) {
            const BOOL ok = VirtualFree(ptr_, 0, MEM_RELEASE);
            if (out_freed_ != nullptr) {
                *out_freed_ = (ok != FALSE);
            }
            ptr_ = nullptr;
        }
    }

private:
    uint8_t* ptr_       = nullptr;
    bool*    out_freed_ = nullptr;
};

enum class MockPeTlsInstallMode : uint8_t {
    kNormal = 0,
    kForceFailNullTebArray,
    kForceFailTlsIndexOutOfRange,
};

class ScopedMockPeTlsSlotForDailyTest {
public:
    explicit ScopedMockPeTlsSlotForDailyTest(
        uint8_t*             mock_pe,
        uint32_t             pe_tls_rva,
        MockPeTlsInstallMode mode = MockPeTlsInstallMode::kNormal)
        : tls_block_(0x11000u, 0u)
    {
        void** const real_teb_arr = reinterpret_cast<void**>(__readgsqword(0x58));
        orig_arr_ = (mode == MockPeTlsInstallMode::kForceFailNullTebArray) ? nullptr : real_teb_arr;
        const ULONG eff_tls_index =
            (mode == MockPeTlsInstallMode::kForceFailTlsIndexOutOfRange) ? 64u : _tls_index;

        if (mock_pe != nullptr && orig_arr_ != nullptr && eff_tls_index < 6u) {
            for (ULONG i = 0; i <= eff_tls_index; ++i) {
                custom_arr_[i] = orig_arr_[i];
            }
            slot_idx_              = static_cast<uint32_t>(eff_tls_index + 1u);
            custom_arr_[slot_idx_] = tls_block_.data();
            *reinterpret_cast<uint32_t*>(mock_pe + pe_tls_rva) = slot_idx_;
            __writegsqword(0x58, reinterpret_cast<uintptr_t>(custom_arr_));
            installed_ = true;
        }
    }

    ~ScopedMockPeTlsSlotForDailyTest() noexcept {
        if (installed_) {
            __writegsqword(0x58, reinterpret_cast<uintptr_t>(orig_arr_));
        }
    }

    bool installed() const noexcept { return installed_; }
    uint8_t* tls_block_data() noexcept { return tls_block_.data(); }
    const uint8_t* tls_block_data() const noexcept { return tls_block_.data(); }

    ScopedMockPeTlsSlotForDailyTest(const ScopedMockPeTlsSlotForDailyTest&)            = delete;
    ScopedMockPeTlsSlotForDailyTest& operator=(const ScopedMockPeTlsSlotForDailyTest&) = delete;

private:
    void**               orig_arr_      = nullptr;
    void*                custom_arr_[8] = {};
    std::vector<uint8_t> tls_block_;
    uint32_t             slot_idx_      = 1u;
    bool                 installed_     = false;
};

using ScopedMockExePeTls = ScopedMockPeTlsSlotForDailyTest;

struct MockP2cDerivedPool {
    uint8_t bytes[0x80]; // >= 0x78 bytes (matching derived CCosmicStorm pool > 0x38 base sizeof)

    void init(const MockPoolSlot* slots, uint32_t cap, int32_t max_id) noexcept {
        using Hdr = ::mts::sdk::gen::win64_v462_9281::CPdxRefDatabaseHeaderLayout;
        std::memset(bytes, 0, sizeof(bytes));
        *reinterpret_cast<const MockPoolSlot**>(bytes + Hdr::kSlotsOffset.bytes()) = slots;
        *reinterpret_cast<uint32_t*>(bytes + Hdr::kCapacityOffset.bytes())         = cap;
        *reinterpret_cast<int32_t*>(bytes + Hdr::kMaxIdOffset.bytes())             = max_id;
        // Populate derived subobject tail (+0x38..+0x7F) to confirm zero interference with 40B header prefix
        for (size_t off = 0x38u; off < sizeof(bytes); off += 4u) {
            *reinterpret_cast<uint32_t*>(bytes + off) = 0xA5A50000u | static_cast<uint32_t>(off);
        }
    }
};

uint32_t g_p2c_d1_allow_fallbacks  = 0u;
uint32_t g_p2c_d1_strict_fallbacks = 0u;

uint16_t __fastcall mock_p2c_orig_sector_allow(
    void* /*src*/, void* /*dst*/, uint16_t* out_err,
    const uint32_t* /*p_country_id*/, void* const* /*pp_sector*/, const uint16_t* /*p_max_jumps*/)
{
    ++g_p2c_d1_allow_fallbacks;
    if (out_err) *out_err = 0xBEE1u;
    return 0xBEE1u;
}

uint16_t __fastcall mock_p2c_orig_sector_strict(
    void* /*src*/, void* /*dst*/, uint16_t* out_err,
    const uint32_t* /*p_country_id*/, void* const* /*pp_sector*/, const uint16_t* /*p_max_jumps*/)
{
    ++g_p2c_d1_strict_fallbacks;
    if (out_err) *out_err = 0xBEE2u;
    return 0xBEE2u;
}

// A weighted-route hop estimate can overestimate the remaining number of edges.
// The native search can therefore finish on a longer route than FIFO BFS.
static const mts::SectorBfsEnv* g_sector_astar_env = nullptr;
template <bool AllowUnassigned>
uint16_t __fastcall mock_sector_native_search(
    void* src, void* dst, uint16_t* out_err, const uint32_t* country_id,
    void* const* sector, const uint16_t* max_jumps)
{
    if constexpr (AllowUnassigned) ++g_p2c_d1_allow_fallbacks;
    else ++g_p2c_d1_strict_fallbacks;
    const auto* bytes = static_cast<const uint8_t*>(*sector);
    return vanilla_sector_astar_ref(*g_sector_astar_env, src, dst, out_err, *country_id,
        *reinterpret_cast<const uint32_t*>(bytes + 8), *max_jumps, AllowUnassigned);
}

uint8_t __fastcall mock_p2c_galobj_valid_true(void* /*sys*/) { return 1u; }
uint8_t __fastcall mock_p2c_galobj_valid_false(void* /*sys*/) { return 0u; }
uint8_t __fastcall mock_p2c_fleet_valid_true(void* /*iface*/) { return 1u; }
uint8_t __fastcall mock_p2c_fleet_valid_false(void* /*iface*/) { return 0u; }

void* const kMockP2cGalValidVtbl[4]   = { nullptr, reinterpret_cast<void*>(&mock_p2c_galobj_valid_true), nullptr, nullptr };
void* const kMockP2cGalInvalidVtbl[4] = { nullptr, reinterpret_cast<void*>(&mock_p2c_galobj_valid_false), nullptr, nullptr };
void* const kMockP2cFleetValidVtbl[8] = {
    nullptr, nullptr, nullptr, nullptr, reinterpret_cast<void*>(&mock_p2c_fleet_valid_true), nullptr, nullptr, nullptr
};
void* const kMockP2cFleetInvalidVtbl[8] = {
    nullptr, nullptr, nullptr, nullptr, reinterpret_cast<void*>(&mock_p2c_fleet_valid_false), nullptr, nullptr, nullptr
};

struct MockP2cU16Array {
    void*     vtable   = nullptr;
    uint16_t* data     = nullptr;
    int32_t   capacity = 0;
    int32_t   size     = 0;
};

std::vector<uint16_t> g_p2c_d4_u16_backing;
uint32_t              g_p2c_d4_orig_calls = 0u;
void*                 g_p2c_d4_hostile_country = nullptr;
void*                 g_p2c_d4_rel3_country    = nullptr;
void*                 g_p2c_d4_sys0            = nullptr;
void*                 g_p2c_d4_sys1            = nullptr;
void*                 g_p2c_d4_sys2            = nullptr;

void __fastcall mock_p2c_d4_orig_access(void* /*country*/) {
    ++g_p2c_d4_orig_calls;
}

void __fastcall mock_p2c_d4_reserve_u16(void* arr_raw, int32_t new_cap) {
    auto* arr = static_cast<MockP2cU16Array*>(arr_raw);
    if (new_cap > 0) {
        g_p2c_d4_u16_backing.assign(static_cast<size_t>(new_cap), 0xDEADu);
        arr->data     = g_p2c_d4_u16_backing.data();
        arr->capacity = new_cap;
    }
}

uint8_t __fastcall mock_p2c_d4_country_vis(void* /*country*/, void* sys) {
    if (sys == g_p2c_d4_sys0) return 3u;
    if (sys == g_p2c_d4_sys1) return 1u;
    if (sys == g_p2c_d4_sys2) return 0u;
    return 2u;
}

int32_t __fastcall mock_p2c_d4_cloak_det(void* /*cloak_mgr*/, uint32_t /*sys_h*/) {
    return 5;
}

uint8_t __fastcall mock_p2c_d4_fleet_cloaked(void* /*fleet*/, void* /*country*/) {
    return 0u;
}

uint8_t __fastcall mock_p2c_d4_country_hostile(void* a, void* /*b*/) {
    return (a == g_p2c_d4_hostile_country) ? 1u : 0u;
}

uint8_t __fastcall mock_p2c_d4_country_ally(void* /*a*/, void* /*b*/) {
    return 0u;
}

int32_t __fastcall mock_p2c_d4_country_rel_type(void* a, void* /*b*/) {
    return (a == g_p2c_d4_rel3_country) ? 3 : 0;
}

void* __fastcall mock_p2c_d4_galobj_owner(void* /*sys*/) {
    return g_p2c_d4_rel3_country;
}

void* __fastcall mock_p2c_d4_country_intel(void* /*country*/, void* /*sys*/) {
    return nullptr;
}

uint8_t __fastcall mock_p2c_d4_country_has_access(void* /*country*/, int32_t bit, void* owner, void* /*out_rsn*/) {
    if (owner == g_p2c_d4_rel3_country) {
        return ((bit == 1) || (bit == 3) || (bit == 5)) ? 1u : 0u; // mask = 0x2Au -> << 8 = 0x2A00u
    }
    return 0u;
}

struct MockP2cNativeOpinionCache {
    uint32_t dim;
    uint32_t pad;
    int32_t* matrix;
};

uint32_t       g_p2c_d5_orig_calls         = 0u;
uint32_t       g_p2c_d5_trigger_calls      = 0u;
uint8_t        g_p2c_d5_trigger_ret_val    = 0u;
uint32_t       g_p2c_d5_observed_cache_dim = 0xFFFFFFFFu;
uint32_t       g_p2c_d5_observed_scope_h   = 0u;
const uint8_t* g_p2c_d5_tls_block_ptr      = nullptr;
uint8_t        g_p2c_d5_empty_data_dummy[16] = {};

void __fastcall mock_p2c_d5_orig_focus(void* /*focus_mgr*/) {
    ++g_p2c_d5_orig_calls;
}

void __fastcall mock_p2c_d5_scope_vec_dtor(void* /*vec*/) {}
void* __fastcall mock_p2c_d5_scope_empty_data() { return g_p2c_d5_empty_data_dummy; }
void __fastcall mock_p2c_d5_scope_map_clear(void* /*map*/) {}
void __fastcall mock_p2c_d5_crt_free(void* /*ptr*/) {}

uint8_t __fastcall mock_p2c_d5_trigger_eval(void* /*trigger*/, void* scope_raw) {
    ++g_p2c_d5_trigger_calls;
    if (scope_raw) {
        g_p2c_d5_observed_scope_h = *reinterpret_cast<const uint32_t*>(static_cast<const uint8_t*>(scope_raw) + 0x10u);
    }
    if (g_p2c_d5_tls_block_ptr) {
        const auto* cache = *reinterpret_cast<const MockP2cNativeOpinionCache* const*>(
            g_p2c_d5_tls_block_ptr + mts::daily_rva::kPeTlsOpinionCachePtrOff);
        g_p2c_d5_observed_cache_dim = (cache != nullptr) ? cache->dim : 0u;
    }
    return g_p2c_d5_trigger_ret_val;
}

void* const kMockP2cD5TriggerVtbl[4] = {
    nullptr, nullptr, nullptr, reinterpret_cast<void*>(&mock_p2c_d5_trigger_eval)
};

struct ScopedDailyPhase2cReset {
    ScopedDailyPhase2cReset() noexcept = default;
    ~ScopedDailyPhase2cReset() noexcept {
        g_p2c_d5_tls_block_ptr = nullptr;
        mts::reset_opt_daily_phase2c_for_test();
    }
    ScopedDailyPhase2cReset(const ScopedDailyPhase2cReset&)            = delete;
    ScopedDailyPhase2cReset& operator=(const ScopedDailyPhase2cReset&) = delete;
};

void run_phase2c_d5_focus_pe_tls_test(
    MockPeTlsInstallMode tls_mode          = MockPeTlsInstallMode::kNormal,
    bool*                out_body_entered  = nullptr,
    uintptr_t*           out_alloc_addr    = nullptr,
    bool*                out_virtual_freed = nullptr)
{
    if (out_body_entered)  *out_body_entered  = false;
    if (out_alloc_addr)    *out_alloc_addr    = 0u;
    if (out_virtual_freed) *out_virtual_freed = false;

    constexpr size_t kMockPeSpan = 0x03500000u;
    ScopedVirtualAlloc mock_pe_alloc(
        VirtualAlloc(nullptr, kMockPeSpan, MEM_RESERVE, PAGE_NOACCESS),
        out_virtual_freed);
    uint8_t* const mock_pe = mock_pe_alloc.get();
    CHECK(mock_pe != nullptr, "Reserved sparse mock PE image for D5 PE TLS entrypoint verification");
    if (!mock_pe) {
        return;
    }
    if (out_alloc_addr) {
        *out_alloc_addr = reinterpret_cast<uintptr_t>(mock_pe);
    }

    auto commit_rva = [&](uint32_t rva) -> bool {
        const uintptr_t page = (reinterpret_cast<uintptr_t>(mock_pe) + rva) & ~uintptr_t{0xFFFu};
        return VirtualAlloc(reinterpret_cast<void*>(page), 0x2000u, MEM_COMMIT, PAGE_READWRITE) != nullptr;
    };

    const uint32_t kD5NeededRvas[] = {
        mts::daily_rva::kFocusCardPoolPtr,
        mts::daily_rva::kNullFocusCardPtr,
        mts::daily_rva::kCountryPoolPtr,
        mts::daily_rva::kScriptProfilerFlag,
        mts::daily_rva::kGlobalOpinionCachePtr,
        mts::daily_rva::kPeTlsIndex,
    };
    bool all_committed = true;
    for (uint32_t rva : kD5NeededRvas) {
        if (!commit_rva(rva)) all_committed = false;
    }
    CHECK(all_committed, "Committed all mock global RVA pages for D5 PE TLS entrypoint");
    if (!all_committed) {
        return;
    }

    ScopedMockExePeTls tls_guard(mock_pe, mts::daily_rva::kPeTlsIndex, tls_mode);
    CHECK(tls_guard.installed(), "Installed temporary mock PE TLS slot for D5 NativeOpinionCache verification");
    if (!tls_guard.installed()) {
        return;
    }

    // Declared after mock_pe_alloc and tls_guard so teardown resets opt_daily before releasing TLS/virtual memory.
    ScopedDailyPhase2cReset reset_guard;
    if (out_body_entered) {
        *out_body_entered = true;
    }
    g_p2c_d5_tls_block_ptr = tls_guard.tls_block_data();

    const uintptr_t mock_base     = reinterpret_cast<uintptr_t>(mock_pe);
    void* const* mock_trigger_obj = kMockP2cD5TriggerVtbl;
    std::vector<uint8_t> card_type_obj(0x200u, 0u);
    *reinterpret_cast<const void**>(card_type_obj.data() + mts::daily_rva::kFocusCardTypeTriggerOff) = &mock_trigger_obj;

    std::vector<uint8_t> null_card(0x40u, 0u); // card_type at +0x18 == nullptr -> fallback if resolved to null_card!
    *reinterpret_cast<uint32_t*>(null_card.data() + mts::daily_rva::kFocusCardHandleOff) = 0xFFFFFFFFu;

    constexpr uint32_t kActiveCardH    = 0x04000002u;
    constexpr uint32_t kCompletedCardH = 0x01000003u;
    std::vector<uint8_t> active_card(0x40u, 0u);
    *reinterpret_cast<uint32_t*>(active_card.data() + mts::daily_rva::kFocusCardHandleOff)    = kActiveCardH;
    *reinterpret_cast<uint8_t**>(active_card.data() + mts::daily_rva::kFocusCardTypePtrOff)   = card_type_obj.data();
    *reinterpret_cast<uint8_t*>(active_card.data()  + mts::daily_rva::kFocusCardCompletedOff) = 0u;

    std::vector<uint8_t> completed_card(0x40u, 0u);
    *reinterpret_cast<uint32_t*>(completed_card.data() + mts::daily_rva::kFocusCardHandleOff)    = kCompletedCardH;
    *reinterpret_cast<uint8_t*>(completed_card.data()  + mts::daily_rva::kFocusCardCompletedOff) = 1u;

    std::vector<MockPoolSlot> card_slots(8u, MockPoolSlot{0u, nullptr});
    card_slots[2].ptr = active_card.data();
    card_slots[3].ptr = completed_card.data();
    MockEntityPool card_pool{};
    card_pool.init(card_slots.data(), 8u, 3);

    std::vector<uint8_t> focus_country(0x40u, 0u);
    constexpr uint32_t kFocusCountryH = 0x07000005u;
    *reinterpret_cast<uint32_t*>(focus_country.data() + kFixtureCountryHandleOff) = kFocusCountryH;

    uint32_t active_handles[2] = { kCompletedCardH, kActiveCardH };
    std::vector<uint8_t> focus_mgr(0x60u, 0u);
    *reinterpret_cast<uint8_t**>(focus_mgr.data()  + mts::daily_rva::kFocusMgrCountryPtrOff)   = focus_country.data();
    *reinterpret_cast<uint32_t**>(focus_mgr.data() + mts::daily_rva::kFocusMgrActiveDataOff)   = active_handles;
    *reinterpret_cast<int32_t*>(focus_mgr.data()   + mts::daily_rva::kFocusMgrActiveCountOff)  = 2;
    *reinterpret_cast<int32_t*>(focus_mgr.data()   + mts::daily_rva::kFocusMgrDismissCountOff) = 0;

    MockEntityPool country_pool{};
    *reinterpret_cast<void**>(mock_pe + mts::daily_rva::kFocusCardPoolPtr)      = card_pool.bytes;
    *reinterpret_cast<void**>(mock_pe + mts::daily_rva::kNullFocusCardPtr)      = null_card.data();
    *reinterpret_cast<void**>(mock_pe + mts::daily_rva::kCountryPoolPtr)        = country_pool.bytes;
    *reinterpret_cast<uint8_t*>(mock_pe + mts::daily_rva::kScriptProfilerFlag)  = 0u;
    *reinterpret_cast<void**>(mock_pe + mts::daily_rva::kGlobalOpinionCachePtr) = nullptr;

    mts::DailyD5TestCallbacks d5_cb{};
    d5_cb.orig_focus_daily    = &mock_p2c_d5_orig_focus;
    d5_cb.fn_scope_vec_dtor   = &mock_p2c_d5_scope_vec_dtor;
    d5_cb.fn_scope_empty_data = &mock_p2c_d5_scope_empty_data;
    d5_cb.fn_scope_map_clear  = &mock_p2c_d5_scope_map_clear;
    d5_cb.fn_crt_free         = &mock_p2c_d5_crt_free;
    mts::configure_opt_daily_d5_for_test(mock_base, d5_cb, 1u);

    auto run_d5_for_max_c = [&](int32_t max_c) -> uint32_t {
        country_pool.init(nullptr, 0u, max_c);
        g_p2c_d5_orig_calls         = 0u;
        g_p2c_d5_trigger_calls      = 0u;
        g_p2c_d5_trigger_ret_val    = 0u;
        g_p2c_d5_observed_cache_dim = 0xFFFFFFFFu;
        g_p2c_d5_observed_scope_h   = 0u;
        mts::invoke_opt_daily_focus_daily_for_test(focus_mgr.data());
        return g_p2c_d5_observed_cache_dim;
    };

    // Signed max_id() boundaries in D5: -1 -> dim=0 (unbound), 0 -> dim=1, 510 -> dim=511, 511 -> dim=512, 512 -> dim=0
    CHECK(run_d5_for_max_c(-1) == 0u && g_p2c_d5_trigger_calls == 1u &&
          g_p2c_d5_orig_calls == 0u && g_p2c_d5_observed_scope_h == kFocusCountryH,
          "D5 detour_focus_daily: country_pool max_id == -1 keeps country_dim == 0 while evaluating active CCountryFocusCard");
    CHECK(run_d5_for_max_c(0)   == 1u   && g_p2c_d5_orig_calls == 0u &&
          run_d5_for_max_c(9)   == 10u  && g_p2c_d5_orig_calls == 0u &&
          run_d5_for_max_c(510) == 511u && g_p2c_d5_orig_calls == 0u &&
          run_d5_for_max_c(511) == 512u && g_p2c_d5_orig_calls == 0u &&
          run_d5_for_max_c(512) == 0u   && g_p2c_d5_orig_calls == 0u,
          "D5 detour_focus_daily: signed max_id() boundaries (0->1, 9->10, 510->511, 511->512, 512->0) exact");

    // Recycle slot 2 to generation 5 -> stale kActiveCardH (gen 4) resolves to null_card -> safe fallback to orig_focus_daily!
    *reinterpret_cast<uint32_t*>(active_card.data() + mts::daily_rva::kFocusCardHandleOff) = 0x05000002u;
    g_p2c_d5_orig_calls    = 0u;
    g_p2c_d5_trigger_calls = 0u;
    mts::invoke_opt_daily_focus_daily_for_test(focus_mgr.data());
    CHECK(g_p2c_d5_trigger_calls == 0u && g_p2c_d5_orig_calls == 1u,
          "D5 detour_focus_daily: recycled CCountryFocusCard slot invalidates stale handle and falls back cleanly");
}

void test_phase2c_d5_mock_pe_tls_install_failure_abort() {
    void** const orig_teb_arr = reinterpret_cast<void**>(__readgsqword(0x58));
    const ULONG  snap_count   = (orig_teb_arr != nullptr && _tls_index < 8u) ? (_tls_index + 1u) : 0u;
    void*        saved_slots[8] = {};
    for (ULONG i = 0; i < snap_count; ++i) {
        saved_slots[i] = orig_teb_arr[i];
    }

    const MockPeTlsInstallMode kFailureModes[2] = {
        MockPeTlsInstallMode::kForceFailTlsIndexOutOfRange,
        MockPeTlsInstallMode::kForceFailNullTebArray,
    };

    for (size_t m = 0; m < 2u; ++m) {
        mts::reset_opt_daily_phase2c_for_test();
        g_p2c_d5_tls_block_ptr = nullptr;
        g_p2c_d5_orig_calls    = 0u;
        g_p2c_d5_trigger_calls = 0u;

        bool      body_entered  = false;
        uintptr_t alloc_addr    = 0u;
        bool      virtual_freed = false;
        int       sandbox_pass  = 0;
        int       sandbox_fail  = 0;
        bool      has_fail_tag  = false;
        {
            ScopedCheckSandbox sandbox;
            run_phase2c_d5_focus_pe_tls_test(kFailureModes[m], &body_entered, &alloc_addr, &virtual_freed);
            sandbox_pass = sandbox.local_pass;
            sandbox_fail = sandbox.local_fail;
            has_fail_tag = (std::strstr(sandbox.fail_log, "[FAIL]") != nullptr);
        }

        MEMORY_BASIC_INFORMATION mbi{};
        const SIZE_T vq = (alloc_addr != 0u)
            ? VirtualQuery(reinterpret_cast<const void*>(alloc_addr), &mbi, sizeof(mbi))
            : 0u;

        void** const cur_teb_arr = reinterpret_cast<void**>(__readgsqword(0x58));
        bool teb_intact = (cur_teb_arr == orig_teb_arr);
        for (ULONG i = 0; teb_intact && i < snap_count; ++i) {
            if (cur_teb_arr[i] != saved_slots[i]) {
                teb_intact = false;
            }
        }

        CHECK(sandbox_fail == 1 && sandbox_pass == 2 && has_fail_tag,
              "D5 mock PE TLS failure self-test: failure counter increments by 1 and logs [FAIL] on forced TLS install failure");
        CHECK(!body_entered && g_p2c_d5_tls_block_ptr == nullptr &&
              g_p2c_d5_orig_calls == 0u && g_p2c_d5_trigger_calls == 0u &&
              !mts::get_opt_daily_stats().enabled,
              "D5 mock PE TLS failure self-test: aborts immediately before configure_opt_daily_d5_for_test or production detour entry");
        CHECK(alloc_addr != 0u && virtual_freed && vq != 0u && mbi.State == MEM_FREE && teb_intact,
              "D5 mock PE TLS failure self-test: releases mock VirtualAlloc pages cleanly and keeps real TEB TLS array 100% intact");
    }
}

void test_phase2c_ref_database_view_and_daily_pools() {
    std::printf("[Test 9] Phase 2C mts::sdk::PdxRefDatabaseView<T, Layout> & D1/D2/D4/D5 pool migrations...\n");

    namespace v462 = ::mts::sdk::gen::win64_v462_9281;
    using HeaderLayout    = v462::CPdxRefDatabaseHeaderLayout;
    using SlotLayout      = v462::CPdxRefDatabaseSlotLayout;
    using GalRef          = ::mts::sdk::PdxRef<::mts::sdk::CGalacticObject>;
    using ShipRef         = ::mts::sdk::PdxRef<::mts::sdk::CShip>;
    using FleetRef        = ::mts::sdk::PdxRef<::mts::sdk::CFleet>;
    using CountryRef      = ::mts::sdk::PdxRef<::mts::sdk::CCountry>;
    using CosmicStormRef  = ::mts::sdk::PdxRef<::mts::sdk::CCosmicStorm>;
    using FocusCardRef    = ::mts::sdk::PdxRef<::mts::sdk::CCountryFocusCard>;
    using ShipDbLayout    = ::mts::sdk::PdxRefDatabaseLayout<HeaderLayout, SlotLayout, v462::CShipLayout>;
    using CosmicStormDbLay = ::mts::sdk::PdxRefDatabaseLayout<HeaderLayout, SlotLayout, v462::CCosmicStormLayout>;
    using ShipDbView      = ::mts::sdk::PdxRefDatabaseView<::mts::sdk::CShip, ShipDbLayout>;
    using HeaderOnlyView  = ::mts::sdk::PdxRefDatabaseView<::mts::sdk::CShip, HeaderLayout>;
    using CosmicStormDbView = ::mts::sdk::PdxRefDatabaseView<::mts::sdk::CCosmicStorm, CosmicStormDbLay>;

    // Compile-time generated ABI manifest invariants
    static_assert(!HeaderLayout::kHasKnownExactSize, "CPdxRefDatabaseHeader must omit known_exact_size");
    static_assert(HeaderLayout::kMinReadableSize == 40u && HeaderLayout::kAlignment == 8u);
    static_assert(std::is_same_v<HeaderLayout::CapacityValueType, uint32_t>);
    static_assert(std::is_same_v<HeaderLayout::MaxIdValueType, int32_t>);
    static_assert(SlotLayout::kHasKnownExactSize && SlotLayout::kKnownExactSize == 16u);
    static_assert(sizeof(GalRef) == 4u && sizeof(FleetRef) == 4u && sizeof(CosmicStormRef) == 4u && sizeof(FocusCardRef) == 4u);
    static_assert(!std::is_convertible_v<ShipRef, FleetRef> && !std::is_convertible_v<CountryRef, CosmicStormRef>);

    // ------------------------------------------------------------------------
    // 9A: Side-by-side PdxRefDatabaseView contract matrix & PAGE_NOACCESS proofs
    // ------------------------------------------------------------------------
    ScopedVirtualAlloc noaccess_alloc(
        VirtualAlloc(nullptr, 0x1000u, MEM_RESERVE, PAGE_NOACCESS));
    uint8_t* const noaccess_page = noaccess_alloc.get();
    CHECK(noaccess_page != nullptr, "Allocated PAGE_NOACCESS page for short-circuit hardware verification");
    if (!noaccess_page) return;

    alignas(16) uint8_t readable_sentinel[64] = {};
    alignas(16) uint8_t ship_ent_0[64]        = {};
    alignas(16) uint8_t ship_ent_5_v1[64]     = {};
    alignas(16) uint8_t ship_ent_5_v2[64]     = {};
    alignas(16) uint8_t ship_ent_msb[64]      = {};
    *reinterpret_cast<uint32_t*>(ship_ent_0    + kFixtureShipHandleOff) = 0x00000000u;
    *reinterpret_cast<uint32_t*>(ship_ent_5_v1 + kFixtureShipHandleOff) = 0x01000005u;
    *reinterpret_cast<uint32_t*>(ship_ent_5_v2 + kFixtureShipHandleOff) = 0x02000005u;
    *reinterpret_cast<uint32_t*>(ship_ent_msb  + kFixtureShipHandleOff) = 0x80000005u;

    // 1. Null pool pointer (with non-null sentinel AND nullptr sentinel)
    {
        const auto null_view = ShipDbView::from_raw(nullptr);
        CHECK(null_view.is_null() && !static_cast<bool>(null_view), "from_raw(nullptr) yields null view");
        CHECK(null_view.resolve_or_null_object(ShipRef::from_raw(0x01000005u), readable_sentinel) == readable_sentinel &&
              null_view.resolve_or_null_object(ShipRef::from_raw(0x01000005u), nullptr) == nullptr &&
              null_view.try_resolve(ShipRef::from_raw(0x01000005u), readable_sentinel) == nullptr,
              "Null pool preserves resolve_or_null_object(null_obj / nullptr) vs try_resolve(nullptr)");
    }

    // 2. Null slot table pointer & cap == 0 with slots pointing to PAGE_NOACCESS
    {
        MockEntityPool null_slots_pool{};
        null_slots_pool.init(nullptr, 16u, 5);
        const auto ns_view = ShipDbView::from_raw(null_slots_pool.bytes);
        CHECK(!ns_view.is_null() && static_cast<bool>(ns_view) &&
              ns_view.resolve_or_null_object(ShipRef::from_raw(0x00000000u), readable_sentinel) == readable_sentinel &&
              ns_view.resolve_or_null_object(ShipRef::from_raw(0x00000000u), nullptr) == nullptr &&
              ns_view.try_resolve(ShipRef::from_raw(0x00000000u), readable_sentinel) == nullptr,
              "Null slots pointer safely returns fallback without dereferencing slots");

        MockEntityPool zero_cap_pool{};
        zero_cap_pool.init(reinterpret_cast<const MockPoolSlot*>(noaccess_page), 0u, -1);
        const auto zc_view = ShipDbView::from_raw(zero_cap_pool.bytes);
        CHECK(zc_view.capacity() == 0u && zc_view.max_id() == -1 &&
              zc_view.resolve_or_null_object(ShipRef::from_raw(0x00000000u), readable_sentinel) == readable_sentinel &&
              zc_view.try_resolve(ShipRef::from_raw(0x00000000u), readable_sentinel) == nullptr,
              "cap == 0 with PAGE_NOACCESS slots pointer performs zero slot dereference in both resolvers");
    }

    // 3. Unsigned capacity() vs signed max_id() & derived (>0x38B) pool compatibility
    {
        const struct { uint32_t cap; int32_t max_id; } kHeaderCases[] = {
            { 0u,          -1 },
            { 16u,          0 },
            { 512u,       510 },
            { 512u,       511 },
            { 32768u,   32767 },
            { 65536u,   32768 },
            { 0x80000000u, (std::numeric_limits<int32_t>::min)() },
            { 0xFFFFFFFFu, -1 },
        };
        bool hdr_types_ok = true;
        for (const auto& tc : kHeaderCases) {
            MockP2cDerivedPool dpool{};
            dpool.init(nullptr, tc.cap, tc.max_id);
            const auto hv = HeaderOnlyView::from_raw(dpool.bytes);
            const auto sv = CosmicStormDbView::from_raw(dpool.bytes);
            static_assert(std::is_same_v<decltype(hv.capacity()), uint32_t>);
            static_assert(std::is_same_v<decltype(hv.max_id()), int32_t>);
            if (hv.capacity() != tc.cap || hv.max_id() != tc.max_id ||
                sv.capacity() != tc.cap || sv.max_id() != tc.max_id)
            {
                hdr_types_ok = false;
            }
        }
        CHECK(hdr_types_ok,
              "Unsigned uint32_t capacity() (incl. >= 0x80000000u) and signed int32_t max_id() (-1, 0, 510, 511, 32767, 32768, INT32_MIN) preserved verbatim across 0x80B derived pool");
    }

    // 4. Low-24-bit OOB, empty slot, exact 32-bit match (0, 0x01000005, 0x80000005), high-byte mismatch, and slot reuse invalidation
    {
        std::vector<MockPoolSlot> slots(8u, MockPoolSlot{0u, nullptr});
        slots[0].ptr = ship_ent_0;
        slots[5].ptr = ship_ent_5_v1;
        MockEntityPool pool{};
        pool.init(slots.data(), 8u, 5);
        const auto view = ShipDbView::from_raw(pool.bytes);

        // Low-24 OOB: idx == cap (8), idx > cap (32), 0x00FFFFFF
        CHECK(view.resolve_or_null_object(ShipRef::from_raw(0x01000008u), readable_sentinel) == readable_sentinel &&
              view.resolve_or_null_object(ShipRef::from_raw(0x01000020u), readable_sentinel) == readable_sentinel &&
              view.resolve_or_null_object(ShipRef::from_raw(0x00FFFFFFu), readable_sentinel) == readable_sentinel &&
              view.try_resolve(ShipRef::from_raw(0x01000008u), readable_sentinel) == nullptr &&
              view.try_resolve(ShipRef::from_raw(0x01000020u), readable_sentinel) == nullptr &&
              view.try_resolve(ShipRef::from_raw(0x00FFFFFFu), readable_sentinel) == nullptr,
              "Low-24-bit OOB (idx==cap, idx>cap, 0x00FFFFFF) rejected cleanly by both resolvers");

        // Empty slot (slot 3 == nullptr)
        CHECK(view.resolve_or_null_object(ShipRef::from_raw(0x01000003u), readable_sentinel) == readable_sentinel &&
              view.resolve_or_null_object(ShipRef::from_raw(0x01000003u), nullptr) == nullptr &&
              view.try_resolve(ShipRef::from_raw(0x01000003u), readable_sentinel) == nullptr,
              "Empty slot (nullptr) rejected cleanly without dereference");

        // Exact 32-bit matches (0x00000000, 0x01000005, 0x80000005) & high-byte mismatches
        CHECK(view.resolve_or_null_object(ShipRef::from_raw(0x00000000u), readable_sentinel) == ship_ent_0 &&
              view.try_resolve(ShipRef::from_raw(0x00000000u), readable_sentinel) == ship_ent_0 &&
              view.resolve_or_null_object(ShipRef::from_raw(0x01000005u), readable_sentinel) == ship_ent_5_v1 &&
              view.try_resolve(ShipRef::from_raw(0x01000005u), readable_sentinel) == ship_ent_5_v1,
              "Exact 32-bit handle match succeeds for zero handle (0x00000000) and generational handle (0x01000005)");

        CHECK(view.resolve_or_null_object(ShipRef::from_raw(0x02000005u), readable_sentinel) == readable_sentinel &&
              view.resolve_or_null_object(ShipRef::from_raw(0x80000005u), readable_sentinel) == readable_sentinel &&
              view.try_resolve(ShipRef::from_raw(0x02000005u), readable_sentinel) == nullptr &&
              view.try_resolve(ShipRef::from_raw(0x80000005u), readable_sentinel) == nullptr,
              "High-8-bit generation mismatch (0x01000005 vs 0x02000005 / 0x80000005) rejected");

        // Slot 5 switched to MSB-set handle 0x80000005
        slots[5].ptr = ship_ent_msb;
        CHECK(view.resolve_or_null_object(ShipRef::from_raw(0x80000005u), readable_sentinel) == ship_ent_msb &&
              view.try_resolve(ShipRef::from_raw(0x80000005u), readable_sentinel) == ship_ent_msb &&
              view.resolve_or_null_object(ShipRef::from_raw(0x01000005u), readable_sentinel) == readable_sentinel &&
              view.try_resolve(ShipRef::from_raw(0x01000005u), readable_sentinel) == nullptr,
              "MSB-set handle 0x80000005 resolves verbatim while stale 0x01000005 fails");

        // Engine destruction & slot reuse invalidation (0x0033e811: handle |= 0x00FFFFFF, slot cleared, then reused by v2)
        *reinterpret_cast<uint32_t*>(ship_ent_5_v1 + kFixtureShipHandleOff) = 0x01FFFFFFu;
        slots[5].ptr = nullptr;
        CHECK(view.resolve_or_null_object(ShipRef::from_raw(0x01000005u), readable_sentinel) == readable_sentinel &&
              view.try_resolve(ShipRef::from_raw(0x01000005u), readable_sentinel) == nullptr,
              "Destroyed entity handle invalidated immediately upon slot clear");

        slots[5].ptr = ship_ent_5_v2; // reused by generation 2
        CHECK(view.resolve_or_null_object(ShipRef::from_raw(0x01000005u), readable_sentinel) == readable_sentinel &&
              view.try_resolve(ShipRef::from_raw(0x01000005u), readable_sentinel) == nullptr &&
              view.resolve_or_null_object(ShipRef::from_raw(0x02000005u), readable_sentinel) == ship_ent_5_v2 &&
              view.try_resolve(ShipRef::from_raw(0x02000005u), readable_sentinel) == ship_ent_5_v2,
              "Slot reuse invalidates old handle 0x01000005 and resolves new handle 0x02000005");
    }

    // 5. Explicit PAGE_NOACCESS short-circuit contrast between try_resolve() and resolve_or_null_object()
    {
        // (a) try_resolve(0xFFFFFFFFu) on a PAGE_NOACCESS pool base pointer MUST NOT read pool header!
        const auto noaccess_pool_view = ShipDbView::from_raw(noaccess_page);
        CHECK(noaccess_pool_view.try_resolve(ShipRef::from_raw(0xFFFFFFFFu), readable_sentinel) == nullptr,
              "try_resolve(0xFFFFFFFFu) short-circuits BEFORE reading PAGE_NOACCESS pool base pointer");

        // (b) Contrast 0xFFFFFFFFu on a synthetic sparse pool with capacity == 0x01000000u:
        //     resolve_or_null_object has NO upfront 0xFFFFFFFFu check and resolves slot 0x00FFFFFF if handle == 0xFFFFFFFFu,
        //     whereas try_resolve rejects 0xFFFFFFFFu upfront!
        constexpr size_t kBigSlotsBytes = 0x10000000ULL; // 16M slots * 16B = 256 MB virtual reserve, 4 KB physical commit
        ScopedVirtualAlloc sparse_slots_alloc(
            VirtualAlloc(nullptr, kBigSlotsBytes, MEM_RESERVE, PAGE_NOACCESS));
        uint8_t* const sparse_slots = sparse_slots_alloc.get();
        CHECK(sparse_slots != nullptr, "Reserved 256 MB virtual address window for slot 0x00FFFFFF contrast test");
        if (sparse_slots) {
            uint8_t* const tail_page = static_cast<uint8_t*>(
                VirtualAlloc(sparse_slots + kBigSlotsBytes - 0x1000u, 0x1000u, MEM_COMMIT, PAGE_READWRITE));
            CHECK(tail_page != nullptr, "Committed single 4 KB tail page covering slot 0x00FFFFFF");
            if (tail_page) {
                alignas(16) uint8_t ship_ff[64] = {};
                *reinterpret_cast<uint32_t*>(ship_ff + kFixtureShipHandleOff) = 0xFFFFFFFFu;
                auto* const slots_typed = reinterpret_cast<MockPoolSlot*>(sparse_slots);
                slots_typed[0x00FFFFFFu] = MockPoolSlot{0u, ship_ff};

                MockEntityPool big_pool{};
                big_pool.init(slots_typed, 0x01000000u, 0x00FFFFFF);
                const auto big_view = ShipDbView::from_raw(big_pool.bytes);
                CHECK(big_view.resolve_or_null_object(ShipRef::from_raw(0xFFFFFFFFu), readable_sentinel) == ship_ff &&
                      big_view.try_resolve(ShipRef::from_raw(0xFFFFFFFFu), readable_sentinel) == nullptr,
                      "0xFFFFFFFFu contract contrast: resolve_or_null_object checks slot[0x00FFFFFF] without upfront short-circuit; try_resolve rejects upfront");
            }
        }

        // (c) Non-null sentinel short-circuit contrast:
        //     try_resolve(h, noaccess_sentinel) when slot.object == noaccess_sentinel MUST NOT read [sentinel + kHandleOffset]!
        //     resolve_or_null_object(h, readable_sentinel) DOES compare [readable_sentinel + kHandleOffset] and returns null_obj (incl. nullptr).
        std::vector<MockPoolSlot> sent_slots(8u, MockPoolSlot{0u, nullptr});
        sent_slots[2].ptr = noaccess_page;     // non-null sentinel on PAGE_NOACCESS page!
        sent_slots[3].ptr = readable_sentinel; // readable zeroed sentinel (handle == 0x00000000u)
        MockEntityPool sent_pool{};
        sent_pool.init(sent_slots.data(), 8u, 3);
        const auto sent_view = ShipDbView::from_raw(sent_pool.bytes);

        CHECK(sent_view.try_resolve(ShipRef::from_raw(0x01000002u), noaccess_page) == nullptr,
              "try_resolve(h, sentinel) short-circuits when slot.object == sentinel on PAGE_NOACCESS page (zero handle read)");
        CHECK(sent_view.resolve_or_null_object(ShipRef::from_raw(0x01000003u), readable_sentinel) == readable_sentinel &&
              sent_view.resolve_or_null_object(ShipRef::from_raw(0x01000003u), nullptr) == nullptr,
              "resolve_or_null_object compares readable_sentinel->handle (0 != 0x01000003) and returns caller null_obj (or nullptr)");
        CHECK(sent_view.resolve_or_null_object(ShipRef::from_raw(0x00000003u), readable_sentinel) == readable_sentinel &&
              sent_view.try_resolve(ShipRef::from_raw(0x00000003u), readable_sentinel) == nullptr,
              "Even if readable_sentinel had matching handle, try_resolve still rejects obj == sentinel upfront");
    }

    noaccess_alloc.reset();

    // ------------------------------------------------------------------------
    // 9B: Real Production opt_daily Entrypoints (D1, D4, D5 + Pool Swap Re-Fetch)
    //     Covering all 6 Daily entity layouts + CPdxRefDatabaseHeader/Slot
    // ------------------------------------------------------------------------
    {
        constexpr size_t kMockPeSpan = 0x03500000u;
        ScopedVirtualAlloc mock_pe_alloc(
            VirtualAlloc(nullptr, kMockPeSpan, MEM_RESERVE, PAGE_NOACCESS));
        uint8_t* const mock_pe = mock_pe_alloc.get();
        CHECK(mock_pe != nullptr, "Reserved sparse mock PE image for D1/D4 production entrypoint verification");
        if (!mock_pe) return;

        auto commit_rva = [&](uint32_t rva) -> bool {
            const uintptr_t page = (reinterpret_cast<uintptr_t>(mock_pe) + rva) & ~uintptr_t{0xFFFu};
            return VirtualAlloc(reinterpret_cast<void*>(page), 0x2000u, MEM_COMMIT, PAGE_READWRITE) != nullptr;
        };

        const uint32_t kNeededRvas[] = {
            mts::daily_rva::kGameStatePtr,
            mts::daily_rva::kGalObjPoolPtr,
            mts::daily_rva::kNullGalObjPtr,
            mts::daily_rva::kFleetPoolPtr,
            mts::daily_rva::kNullFleetPtr,
            mts::daily_rva::kCountryPoolPtr,
            mts::daily_rva::kNullCountryPtr,
            mts::daily_rva::kStarbasePoolPtr,
            mts::daily_rva::kNullStarbasePtr,
            mts::daily_rva::kGlobalHopValuesPtr,
            mts::daily_rva::kGlobalHopRowOffPtr,
            mts::daily_rva::kGlobalHopRowOffSize,
            mts::daily_rva::kGlobalFowFlag,
            mts::daily_rva::kGlobalAiObserveFlag,
        };
        bool all_committed = true;
        for (uint32_t rva : kNeededRvas) {
            if (!commit_rva(rva)) all_committed = false;
        }
        CHECK(all_committed, "Committed all mock global RVA pages for D1/D4 entrypoints");
        if (!all_committed) {
            return;
        }

        ScopedDailyPhase2cReset reset_guard;
        const uintptr_t mock_base = reinterpret_cast<uintptr_t>(mock_pe);

    // 9B.1: Production D1 detour_sector_hop<true/false> signed max_id() boundary & fallback checks
    {
        MockGalObj sys_a{}, sys_b{};
        sys_a.init(0x01000000u, 0x01000001u, 0xFFFFFFFFu);
        sys_b.init(0x01000001u, 0x01000001u, 0xFFFFFFFFu);
        MockHyperlane edge_ab{};
        edge_ab.target_handle = 0x01000001u;
        sys_a.set_edges(&edge_ab, 1);

        std::vector<MockPoolSlot> gal_slots(4u, MockPoolSlot{0u, nullptr});
        gal_slots[0].ptr = &sys_a;
        gal_slots[1].ptr = &sys_b;

        MockGalObj null_gal{};
        null_gal.init(0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu);
        *reinterpret_cast<void**>(mock_pe + mts::daily_rva::kNullGalObjPtr) = &null_gal;

        MockEntityPool gal_pool{};
        *reinterpret_cast<void**>(mock_pe + mts::daily_rva::kGalObjPoolPtr) = gal_pool.bytes;
        mts::configure_opt_daily_d1_for_test(mock_base, &mock_p2c_orig_sector_allow, &mock_p2c_orig_sector_strict);

        const uint32_t country_id = 0x01000001u;
        void* const    sector_ptr = nullptr;
        const uint16_t max_jumps  = 4u;
        uint16_t       out_err    = 0u;

        // max_id == -1 -> num_sys == 0 <= 0 -> falls back to orig_sector_allow / orig_sector_strict
        gal_pool.init(gal_slots.data(), 4u, -1);
        g_p2c_d1_allow_fallbacks = g_p2c_d1_strict_fallbacks = 0u;
        CHECK(mts::invoke_opt_daily_sector_hop_allow_for_test(&sys_a, &sys_a, &out_err, &country_id, &sector_ptr, &max_jumps) == 0xBEE1u &&
              mts::invoke_opt_daily_sector_hop_strict_for_test(&sys_a, &sys_a, &out_err, &country_id, &sector_ptr, &max_jumps) == 0xBEE2u &&
              g_p2c_d1_allow_fallbacks == 1u && g_p2c_d1_strict_fallbacks == 1u,
              "D1 detour_sector_hop: signed max_id == -1 (empty pool) falls back cleanly instead of wrapping unsigned");

        // max_id == 0 -> num_sys == 1 -> runs D1 fast self-hit (returns 0 without calling orig)
        gal_pool.init(gal_slots.data(), 4u, 0);
        out_err = 0x7777u;
        CHECK(mts::invoke_opt_daily_sector_hop_allow_for_test(&sys_a, &sys_a, &out_err, &country_id, &sector_ptr, &max_jumps) == 0u &&
              out_err == 0x7777u && g_p2c_d1_allow_fallbacks == 1u,
              "D1 detour_sector_hop: max_id == 0 executes fast self-hit without calling fallback");

        // max_id == 32766 -> num_sys == 32767 (upper valid int16 boundary) -> runs 1-hop BFS
        gal_pool.init(gal_slots.data(), 4u, 32766);
        out_err = 0x7777u;
        CHECK(mts::invoke_opt_daily_sector_hop_allow_for_test(&sys_a, &sys_b, &out_err, &country_id, &sector_ptr, &max_jumps) == 1u &&
              g_p2c_d1_allow_fallbacks == 1u,
              "D1 detour_sector_hop: max_id == 32766 (num_sys == 32767) executes BFS cleanly (1 hop)");

        // max_id == 32767 -> num_sys == 32768 > 32767 -> falls back cleanly
        gal_pool.init(gal_slots.data(), 4u, 32767);
        CHECK(mts::invoke_opt_daily_sector_hop_allow_for_test(&sys_a, &sys_a, &out_err, &country_id, &sector_ptr, &max_jumps) == 0xBEE1u &&
              g_p2c_d1_allow_fallbacks == 2u,
              "D1 detour_sector_hop: max_id == 32767 (num_sys == 32768 > 32767) falls back cleanly");
        gal_pool.init(gal_slots.data(), 4u, INT32_MAX);
        CHECK(mts::invoke_opt_daily_sector_hop_strict_for_test(&sys_a, &sys_b, &out_err, &country_id, &sector_ptr, &max_jumps) == 0xBEE2u &&
              g_p2c_d1_strict_fallbacks == 2u, "D1 invalid pool high-water mark is checked before addition");
        gal_pool.init(gal_slots.data(), 4u, 1);
        *reinterpret_cast<void**>(mock_pe + mts::daily_rva::kNullGalObjPtr) = nullptr;
        CHECK(mts::invoke_opt_daily_sector_hop_strict_for_test(&sys_a, &sys_b, &out_err, &country_id, &sector_ptr, &max_jumps) == 0xBEE2u &&
              g_p2c_d1_strict_fallbacks == 3u, "D1 forwards if no invalid-system sentinel is available");
    }

    // D1 regression: paths of length four and five merge at node 3. A* sees
    // the five-edge path first because h(1,7) is larger than its hop distance.
    {
        constexpr uint32_t n = 9, owner = 0x01000035u, sector_id = 42u;
        std::vector<MockGalObj> sys(n);
        std::vector<MockPoolSlot> slots(n);
        std::vector<std::vector<MockHyperlane>> edges(n);
        auto link = [&](uint32_t a, uint32_t b) {
            MockHyperlane ab{}, ba{};
            ab.target_handle = 0x01000000u | b;
            ba.target_handle = 0x01000000u | a;
            edges[a].push_back(ab);
            edges[b].push_back(ba);
        };
        link(0, 1); link(1, 2); link(2, 3); link(3, 7);
        link(0, 4); link(4, 5); link(5, 6); link(6, 3);
        for (uint32_t i = 0; i < n; ++i) {
            sys[i].init(0x01000000u | i, owner, sector_id);
            sys[i].set_edges(edges[i].data(), static_cast<int32_t>(edges[i].size()));
            slots[i].ptr = &sys[i];
        }
        uint32_t sector[3] = {0, 0, sector_id};
        void* const sector_ptr = sector;
        MockGalObj null_sys{};
        null_sys.init(0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu);
        MockEntityPool pool{};
        pool.init(slots.data(), n, n - 1);
        *reinterpret_cast<void**>(mock_pe + mts::daily_rva::kGalObjPoolPtr) = pool.bytes;
        *reinterpret_cast<void**>(mock_pe + mts::daily_rva::kNullGalObjPtr) = &null_sys;
        std::vector<uint32_t> rows(n - 1);
        for (uint32_t i = 1; i < n - 1; ++i) rows[i] = rows[i - 1] + n - i;
        std::vector<uint16_t> hops(n * (n - 1) / 2, 1u);
        hops[rows[1] + 7 - 1 - 1] = 5;
        hops[rows[4] + 7 - 4 - 1] = 4;
        hops[rows[5] + 7 - 5 - 1] = 3;
        hops[rows[6] + 7 - 6 - 1] = 2;
        *reinterpret_cast<uint16_t**>(mock_pe + mts::daily_rva::kGlobalHopValuesPtr) = hops.data();
        *reinterpret_cast<uint32_t**>(mock_pe + mts::daily_rva::kGlobalHopRowOffPtr) = rows.data();
        *reinterpret_cast<int32_t*>(mock_pe + mts::daily_rva::kGlobalHopRowOffSize) = n - 1;
        const mts::SectorBfsEnv env{pool.bytes, &null_sys, hops.data(), rows.data(), n - 1};
        g_sector_astar_env = &env;
        mts::configure_opt_daily_d1_for_test(mock_base, &mock_sector_native_search<true>, &mock_sector_native_search<false>);
        g_p2c_d1_allow_fallbacks = g_p2c_d1_strict_fallbacks = 0;
        uint16_t limit = 4, err = 19;
        CHECK(mts::sector_hop_bfs_core(env, &sys[0], &sys[7], &err, owner, sector_id, limit, false) == 4 && err == 19,
              "D1 constructed shortest route has four hops");
        CHECK(vanilla_sector_astar_ref(env, &sys[0], &sys[7], &err, owner, sector_id, limit, false) == 5 && err == 19,
              "D1 native reference can choose five hops with limit four");
        CHECK(mts::invoke_opt_daily_sector_hop_strict_for_test(&sys[0], &sys[7], &err, &owner, &sector_ptr, &limit) == 5 &&
              err == 19 && g_p2c_d1_strict_fallbacks == 1, "D1 strict uses native multi-hop result and preserves output");
        CHECK(mts::invoke_opt_daily_sector_hop_allow_for_test(&sys[0], &sys[7], &err, &owner, &sector_ptr, &limit) == 5 &&
              err == 19 && g_p2c_d1_allow_fallbacks == 1, "D1 allow uses the correct native variant");
        limit = 3;
        CHECK(mts::invoke_opt_daily_sector_hop_strict_for_test(&sys[0], &sys[7], &err, &owner, &sector_ptr, &limit) == 0xFFFFu &&
              err == 0xFFFFu, "D1 closed intermediate node can prevent native reachability at a smaller bound");
        const auto routed = mts::get_opt_daily_stats();
        CHECK(routed.sector_native_calls == 3 && routed.sector_native_alternates == 3 && routed.sector_fast_verified == 0,
              "D1 reports the three routes decided by native search even with the shadow verifier off");
        limit = 4;
        err = 17;
        g_p2c_d1_allow_fallbacks = 0;
        CHECK(mts::invoke_opt_daily_sector_hop_allow_for_test(&sys[0], &sys[8], &err, &owner, &sector_ptr, &limit) == 0xFFFFu &&
              err == 0xFFFFu && g_p2c_d1_allow_fallbacks == 0, "D1 disconnected target stays on the fast path");
        err = 27;
        g_p2c_d1_allow_fallbacks = 0;
        limit = 0;
        CHECK(mts::invoke_opt_daily_sector_hop_allow_for_test(&sys[0], &sys[1], &err, &owner, &sector_ptr, &limit) == 1 &&
              err == 27 && g_p2c_d1_allow_fallbacks == 0, "D1 direct neighbor remains fast even at zero limit");
        // Check both wrappers for all ordered pairs, including a disconnected
        // system and routes with limits either side of the path length.
        uint32_t differences = 0;
        for (bool allow : {false, true}) {
            const auto call = allow ? &mts::invoke_opt_daily_sector_hop_allow_for_test
                                    : &mts::invoke_opt_daily_sector_hop_strict_for_test;
            for (limit = 0; limit <= 6; ++limit) {
                for (auto& from : sys) for (auto& to : sys) {
                    uint16_t expected_out = 27, actual_out = 27;
                    const auto expected = vanilla_sector_astar_ref(env, &from, &to, &expected_out, owner, sector_id, limit, allow);
                    const auto actual = call(&from, &to, &actual_out, &owner, &sector_ptr, &limit);
                    if (actual != expected || actual_out != expected_out) ++differences;
                }
            }
        }
        CHECK(differences == 0, "D1 both production entry points agree with A* for all 1134 bounded queries");
        hops[0] = 0xFFFFu; // Simulate a stale matrix during a topology change.
        err = 73;
        g_p2c_d1_strict_fallbacks = 0;
        CHECK(mts::invoke_opt_daily_sector_hop_strict_for_test(&sys[0], &sys[1], &err, &owner, &sector_ptr, &limit) == 1 &&
              err == 73 && g_p2c_d1_strict_fallbacks == 1, "D1 matrix alone cannot reject an existing route");
        g_sector_astar_env = nullptr;
        *reinterpret_cast<uint16_t**>(mock_pe + mts::daily_rva::kGlobalHopValuesPtr) = nullptr;
        *reinterpret_cast<uint32_t**>(mock_pe + mts::daily_rva::kGlobalHopRowOffPtr) = nullptr;
        *reinterpret_cast<int32_t*>(mock_pe + mts::daily_rva::kGlobalHopRowOffSize) = 0;
    }

    // 9B.2: Production D4 detour_country_sys_access covering CGalacticObject (+0x08),
    //       CFleet (+0x30), CCountry (+0x20), CCosmicStorm (+0x20) & derived CosmicStorm pool + pool swap
    {
        std::vector<uint8_t> gamestate(0x900u, 0u);
        std::vector<uint8_t> gal_mgr(0x1200u, 0u);
        *reinterpret_cast<uint8_t**>(gamestate.data() + 0x750u) = gal_mgr.data();
        *reinterpret_cast<int32_t*>(gal_mgr.data() + 0x10dcu)   = 3; // dim = 4 systems (indices 0..3)

        // Valid & null sentinels with real mock vtables (IsValid -> 0 on null sentinels, 1 on live entities)
        std::vector<uint8_t> null_gal(0x1600u, 0u);
        *reinterpret_cast<void* const**>(null_gal.data()) = kMockP2cGalInvalidVtbl;
        *reinterpret_cast<uint32_t*>(null_gal.data() + kFixtureGalObjHandleOff) = 0xFFFFFFFFu;

        std::vector<uint8_t> null_fleet(0x1400u, 0u);
        *reinterpret_cast<void* const**>(null_fleet.data() + 0x18u) = kMockP2cFleetInvalidVtbl;
        *reinterpret_cast<uint32_t*>(null_fleet.data() + mts::daily_rva::kFleetHandleOff) = 0xFFFFFFFFu;

        std::vector<uint8_t> null_country(0x3700u, 0u);
        *reinterpret_cast<uint32_t*>(null_country.data() + kFixtureCountryHandleOff) = 0xFFFFFFFFu;

        std::vector<uint8_t> null_sb(0x400u, 0u);
        *reinterpret_cast<uint32_t*>(null_sb.data() + 0x20u) = 0xFFFFFFFFu; // sb_type at +0x338 is nullptr

        // Live Countries: self (slot 1, gen 2), hostile_owner (slot 2, gen 3), rel3_owner (slot 3, gen 4)
        constexpr uint32_t kSelfCountryH    = 0x02000001u;
        constexpr uint32_t kHostileCountryH = 0x03000002u;
        constexpr uint32_t kRel3CountryH    = 0x04000003u;
        std::vector<uint8_t> self_country(0x3700u, 0u);
        std::vector<uint8_t> hostile_country(0x3700u, 0u);
        std::vector<uint8_t> rel3_country(0x3700u, 0u);
        *reinterpret_cast<uint32_t*>(self_country.data()    + kFixtureCountryHandleOff) = kSelfCountryH;
        *reinterpret_cast<uint32_t*>(hostile_country.data() + kFixtureCountryHandleOff) = kHostileCountryH;
        *reinterpret_cast<uint32_t*>(rel3_country.data()    + kFixtureCountryHandleOff) = kRel3CountryH;
        *reinterpret_cast<int32_t*>(self_country.data()     + mts::daily_rva::kCountrySensorCountOff) = 1;
        g_p2c_d4_hostile_country = hostile_country.data();
        g_p2c_d4_rel3_country    = rel3_country.data();

        // Live Starbase (slot 2, gen 5) in a 0x80B derived pool with sb_type bit 3 set -> flags |= 0x10u
        constexpr uint32_t kStarbaseH = 0x05000002u;
        std::vector<uint8_t> sb_type_obj(0x100u, 0u);
        *reinterpret_cast<uint32_t*>(sb_type_obj.data() + 0x80u) = (1u << 3);
        std::vector<uint8_t> live_sb(0x400u, 0u);
        *reinterpret_cast<uint32_t*>(live_sb.data() + 0x20u)     = kStarbaseH;
        *reinterpret_cast<uint8_t**>(live_sb.data() + 0x338u)    = sb_type_obj.data();

        // Live Fleets: hostile_fleet (slot 1, gen 6 -> owner kHostileCountryH), rel3_fleet (slot 2, gen 7 -> owner kRel3CountryH)
        constexpr uint32_t kHostileFleetH = 0x06000001u;
        constexpr uint32_t kRel3FleetH    = 0x07000002u;
        auto init_live_fleet = [](std::vector<uint8_t>& flt, uint32_t fh, uint32_t owner_h) {
            flt.assign(0x1400u, 0u);
            *reinterpret_cast<void* const**>(flt.data() + 0x18u)                           = kMockP2cFleetValidVtbl;
            *reinterpret_cast<uint32_t*>(flt.data() + mts::daily_rva::kFleetHandleOff)     = fh;
            *reinterpret_cast<int32_t*>(flt.data() + mts::daily_rva::kFleetShipCountOff)   = 5;
            *reinterpret_cast<int64_t*>(flt.data() + mts::daily_rva::kFleetPowerOff)       = 1000LL;
            *reinterpret_cast<uint32_t*>(flt.data() + mts::daily_rva::kFleetOwnerHandleOff)= owner_h;
        };
        std::vector<uint8_t> hostile_fleet, rel3_fleet;
        init_live_fleet(hostile_fleet, kHostileFleetH, kHostileCountryH);
        init_live_fleet(rel3_fleet,    kRel3FleetH,    kRel3CountryH);

        // Live Systems:
        //   sys0 (slot 0, gen 1, vis=3): owned by rel3_country (!= self) + blocked -> bit0 (0x01);
        //                                has hostile_fleet -> bit1 (0x02); restricted -> bit3 (0x08);
        //                                has live_sb -> bit4 (0x10); owner access 0x2A00 -> total 0x2A1Bu!
        //   sys1 (slot 1, gen 2, vis=1): owned by self_country + blocked -> bit0 NOT set (owner == self!);
        //                                has rel3_fleet at vis=1 -> bit1 (0x02); no sb -> bit4=0; total 0x2A02u!
        //   sys2 (slot 2, gen 3, vis=0): FOW unseen -> bit2 (0x04); total 0x2A04u!
        constexpr uint32_t kSys0H = 0x01000000u;
        constexpr uint32_t kSys1H = 0x02000001u;
        constexpr uint32_t kSys2H = 0x03000002u;
        uint32_t sys0_fleets[1] = { kHostileFleetH };
        uint32_t sys1_fleets[1] = { kRel3FleetH };
        auto init_live_sys = [](std::vector<uint8_t>& s, uint32_t sh, uint32_t owner_h, uint32_t sb_h,
                                const uint32_t* farr, int32_t fcnt) {
            s.assign(0x1600u, 0u);
            *reinterpret_cast<void* const**>(s.data())                                           = kMockP2cGalValidVtbl;
            *reinterpret_cast<uint32_t*>(s.data() + kFixtureGalObjHandleOff)                     = sh;
            *reinterpret_cast<uint32_t*>(s.data() + mts::daily_rva::kGalObjOwnerHandleOff)       = owner_h;
            *reinterpret_cast<uint32_t*>(s.data() + mts::daily_rva::kGalObjStarbaseHandleOff)    = sb_h;
            *reinterpret_cast<const uint32_t**>(s.data() + mts::daily_rva::kGalObjFleetsDataOff) = farr;
            *reinterpret_cast<int32_t*>(s.data() + mts::daily_rva::kGalObjFleetsCountOff)        = fcnt;
        };
        std::vector<uint8_t> sys0, sys1, sys2;
        init_live_sys(sys0, kSys0H, kRel3CountryH, kStarbaseH, sys0_fleets, 1);
        init_live_sys(sys1, kSys1H, kSelfCountryH, 0xFFFFFFFFu, sys1_fleets, 1);
        init_live_sys(sys2, kSys2H, kSelfCountryH, 0xFFFFFFFFu, nullptr, 0);
        g_p2c_d4_sys0 = sys0.data();
        g_p2c_d4_sys1 = sys1.data();
        g_p2c_d4_sys2 = sys2.data();

        // Blocked list contains kSys0H, kSys1H, plus a stale generation handle 0x99000002u for slot 2 (must NOT mark sys2!)
        uint32_t blocked_list[3]  = { kSys0H, kSys1H, 0x99000002u };
        uint32_t restrict_list[2] = { kSys0H, 0x88000001u }; // 0x88000001u is stale gen for slot 1 -> must NOT mark sys1!
        *reinterpret_cast<uint32_t**>(self_country.data() + mts::daily_rva::kCountryBlockedDataOff)  = blocked_list;
        *reinterpret_cast<int32_t*>(self_country.data()   + mts::daily_rva::kCountryBlockedCountOff) = 3;
        *reinterpret_cast<uint32_t**>(self_country.data() + mts::daily_rva::kCountryRestrictDataOff) = restrict_list;
        *reinterpret_cast<int32_t*>(self_country.data()   + mts::daily_rva::kCountryRestrictCountOff)= 2;

        // 6 sys_handles entries so prefetch (i + 4 < sys_count) also executes resolve_galobj_pool_obj!
        uint32_t sys_handles[6] = { kSys0H, kSys1H, kSys2H, 0xFFFFFFFFu, 0x99000000u, kSys2H };
        *reinterpret_cast<uint32_t**>(gamestate.data() + 0x380u) = sys_handles;
        *reinterpret_cast<int32_t*>(gamestate.data()   + 0x38cu) = 6;

        std::vector<MockPoolSlot> gal_slots(8u, MockPoolSlot{0u, nullptr});
        gal_slots[0].ptr = sys0.data();
        gal_slots[1].ptr = sys1.data();
        gal_slots[2].ptr = sys2.data();
        MockEntityPool gal_pool{};
        gal_pool.init(gal_slots.data(), 8u, 2);

        std::vector<MockPoolSlot> fleet_slots(8u, MockPoolSlot{0u, nullptr});
        fleet_slots[1].ptr = hostile_fleet.data();
        fleet_slots[2].ptr = rel3_fleet.data();
        MockEntityPool fleet_pool{};
        fleet_pool.init(fleet_slots.data(), 8u, 2);

        std::vector<MockPoolSlot> country_slots(8u, MockPoolSlot{0u, nullptr});
        country_slots[1].ptr = self_country.data();
        country_slots[2].ptr = hostile_country.data();
        country_slots[3].ptr = rel3_country.data();
        MockEntityPool country_pool{};
        country_pool.init(country_slots.data(), 8u, 3);

        std::vector<MockPoolSlot> sb_slots(8u, MockPoolSlot{0u, nullptr});
        sb_slots[2].ptr = live_sb.data();
        MockP2cDerivedPool sb_pool{};
        sb_pool.init(sb_slots.data(), 8u, 2);

        *reinterpret_cast<void**>(mock_pe + mts::daily_rva::kGameStatePtr)       = gamestate.data();
        *reinterpret_cast<void**>(mock_pe + mts::daily_rva::kGalObjPoolPtr)      = gal_pool.bytes;
        *reinterpret_cast<void**>(mock_pe + mts::daily_rva::kNullGalObjPtr)      = null_gal.data();
        *reinterpret_cast<void**>(mock_pe + mts::daily_rva::kFleetPoolPtr)       = fleet_pool.bytes;
        *reinterpret_cast<void**>(mock_pe + mts::daily_rva::kNullFleetPtr)       = null_fleet.data();
        *reinterpret_cast<void**>(mock_pe + mts::daily_rva::kCountryPoolPtr)     = country_pool.bytes;
        *reinterpret_cast<void**>(mock_pe + mts::daily_rva::kNullCountryPtr)     = null_country.data();
        *reinterpret_cast<void**>(mock_pe + mts::daily_rva::kStarbasePoolPtr)    = sb_pool.bytes;
        *reinterpret_cast<void**>(mock_pe + mts::daily_rva::kNullStarbasePtr)    = null_sb.data();
        *reinterpret_cast<int32_t*>(mock_pe + mts::daily_rva::kGlobalFowFlag)    = 1;
        *reinterpret_cast<uint8_t*>(mock_pe + mts::daily_rva::kGlobalAiObserveFlag) = 1u;

        mts::DailyD4TestCallbacks d4_cb{};
        d4_cb.orig_country_access   = &mock_p2c_d4_orig_access;
        d4_cb.fn_reserve_u16        = &mock_p2c_d4_reserve_u16;
        d4_cb.fn_country_vis        = &mock_p2c_d4_country_vis;
        d4_cb.fn_country_cloak_det  = &mock_p2c_d4_cloak_det;
        d4_cb.fn_fleet_cloaked      = &mock_p2c_d4_fleet_cloaked;
        d4_cb.fn_country_hostile    = &mock_p2c_d4_country_hostile;
        d4_cb.fn_country_ally       = &mock_p2c_d4_country_ally;
        d4_cb.fn_country_rel_type   = &mock_p2c_d4_country_rel_type;
        d4_cb.fn_galobj_owner       = &mock_p2c_d4_galobj_owner;
        d4_cb.fn_country_intel      = &mock_p2c_d4_country_intel;
        d4_cb.fn_country_has_access = &mock_p2c_d4_country_has_access;
        mts::configure_opt_daily_d4_for_test(mock_base, d4_cb);

        g_p2c_d4_orig_calls = 0u;
        mts::invoke_opt_daily_country_sys_access_for_test(self_country.data());

        const auto* out_arr = reinterpret_cast<const MockP2cU16Array*>(
            self_country.data() + mts::daily_rva::kCountrySysAccessArrOff);
        CHECK(g_p2c_d4_orig_calls == 0u && out_arr->size == 4 && out_arr->data != nullptr &&
              out_arr->data[0] == 0x2A1Bu &&
              out_arr->data[1] == 0x2A02u &&
              out_arr->data[2] == 0x2A04u &&
              out_arr->data[3] == 0x0000u,
              "D4 detour_country_sys_access resolves CGalacticObject, CFleet, CCountry, and derived-pool CCosmicStorm bit-exactly while rejecting stale generation handles");

        // Simulate save reload / pool swap + starbase destruction -> must re-fetch fresh pool without stale pointer cache!
        MockP2cDerivedPool swapped_empty_sb_pool{};
        swapped_empty_sb_pool.init(nullptr, 0u, -1);
        *reinterpret_cast<void**>(mock_pe + mts::daily_rva::kStarbasePoolPtr) = swapped_empty_sb_pool.bytes;
        mts::invoke_opt_daily_country_sys_access_for_test(self_country.data());
        CHECK(out_arr->data[0] == 0x2A0Bu, // bit 4 (0x10) cleared after starbase pool swap!
              "D4 detour_country_sys_access re-fetches swapped global starbase pool on next tick (bit 4 cleared)");
    }
    }

    // 9B.3-neg: Isolated negative self-test proving mock PE TLS install failure logs [FAIL],
    //           increments failure count, releases VirtualAlloc pages, never touches real thread TLS
    //           or production entrypoints, and leaves subsequent normal tests clean
    test_phase2c_d5_mock_pe_tls_install_failure_abort();

    // 9B.3: Production D5 detour_focus_daily covering CCountryFocusCard (+0x10)
    //       & CCountry pool signed max_id() (-1, 0, 511, 512) via PE TLS NativeOpinionCache
    bool normal_d5_entered = false;
    run_phase2c_d5_focus_pe_tls_test(MockPeTlsInstallMode::kNormal, &normal_d5_entered);
    CHECK(normal_d5_entered,
          "D5 detour_focus_daily normal PE TLS test executes and passes cleanly after isolated failure-abort self-test");
}

void test_phase2d_hoisted_sparse_bfs_and_slots_view() {
    std::printf("[Test 10] Phase 2D-1b Hoisted PdxRefDatabaseSlotsView & Sparse sector_hop_bfs_core...\n");

    // Sparse 64-slot pool with only 4 active stars at sparse slots {3, 19, 41, 61} (max_id == 61 >> 4 active stars!),
    // interior nullptr holes, an interior null_gal sentinel hole at slot 27, and slot recycling on slot 41!
    constexpr uint32_t kCountry = 0x02000007u;
    constexpr uint32_t kSector  = 0x01000001u;

    MockGalObj null_gal{}, s3{}, s19{}, s41_v1{}, s41_v2{}, s61{};
    null_gal.init(0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu);
    s3.init(0x01000003u,     kCountry, kSector);
    s19.init(0x03000013u,    kCountry, 0xFFFFFFFFu); // unassigned sector
    s41_v1.init(0x05000029u, kCountry, kSector);     // slot 41, gen 5
    s41_v2.init(0x06000029u, kCountry, kSector);     // slot 41, gen 6 (recycled!)
    s61.init(0x0800003Du,    kCountry, kSector);     // highest valid slot 61 >> 4 active stars!

    // s3 edges: [hole slot 10, sentinel hole slot 27, s19]
    MockHyperlane e_s3[3]{};
    e_s3[0].target_handle = 0x0100000Au; // nullptr hole
    e_s3[1].target_handle = 0x0100001Bu; // null_gal sentinel hole @ slot 27
    e_s3[2].target_handle = 0x03000013u; // s19
    s3.set_edges(e_s3, 3);

    // s19 -> s41 (using gen-5 handle 0x05000029u)
    MockHyperlane e_s19[1]{};
    e_s19[0].target_handle = 0x05000029u;
    s19.set_edges(e_s19, 1);

    // s41 (both v1 and v2) -> s61
    MockHyperlane e_s41[1]{};
    e_s41[0].target_handle = 0x0800003Du;
    s41_v1.set_edges(e_s41, 1);
    s41_v2.set_edges(e_s41, 1);

    std::vector<MockPoolSlot> slots(64u, MockPoolSlot{0u, nullptr});
    slots[3].ptr  = s3.bytes;
    slots[19].ptr = s19.bytes;
    slots[27].ptr = null_gal.bytes; // interior sentinel hole
    slots[41].ptr = s41_v1.bytes;
    slots[61].ptr = s61.bytes;

    MockEntityPool gal_pool{};
    gal_pool.init(slots.data(), 64u, 61);

    mts::SectorBfsEnv env{};
    env.gal_pool             = gal_pool.bytes;
    env.null_gal             = null_gal.bytes;
    env.hop_values           = nullptr;
    env.hop_row_offsets      = nullptr;
    env.hop_row_offsets_size = 0;

    uint16_t err_fast = 0u, err_ref = 0u;
    uint64_t vis_fast = 0u;
    const uint16_t d_allow = mts::sector_hop_bfs_core(
        env, s3.bytes, s61.bytes, &err_fast, kCountry, kSector, 4u, true,
        nullptr, nullptr, nullptr, nullptr, &vis_fast);
    const uint16_t d_ref = vanilla_sector_astar_ref(
        env, s3.bytes, s61.bytes, &err_ref, kCountry, kSector, 4u, true);
    // Exact visit count: src(s3) + hole(10) + sentinel(27) + s19 + s41 + s61 = 6 visited nodes -> 3 hops!
    CHECK(d_allow == 3u && d_allow == d_ref && vis_fast == 6u,
          "Phase 2D-1b D1: hoisted PdxRefDatabaseSlotsView traverses sparse pool (slot 61 >> 4 active stars) with exact 3-hop path & 6 visited nodes");

    // Slot reuse on slot 41 (gen 5 -> gen 6) without updating s19's hyperlane handle 0x05000029u -> must break path (0xFFFF)!
    slots[41].ptr = s41_v2.bytes;
    err_fast = err_ref = 0u;
    const uint16_t d_stale = mts::sector_hop_bfs_core(
        env, s3.bytes, s61.bytes, &err_fast, kCountry, kSector, 4u, true);
    const uint16_t d_stale_ref = vanilla_sector_astar_ref(
        env, s3.bytes, s61.bytes, &err_ref, kCountry, kSector, 4u, true);
    CHECK(d_stale == 0xFFFFu && d_stale == d_stale_ref && err_fast == 0xFFFFu,
          "Phase 2D-1b D1: slot 41 reuse (gen 5 -> gen 6) invalidates stale hyperlane handle identically to reference");

    // Update s19's hyperlane to fresh gen-6 handle 0x06000029u -> 3-hop path restored!
    e_s19[0].target_handle = 0x06000029u;
    CHECK(mts::sector_hop_bfs_core(env, s3.bytes, s61.bytes, &err_fast, kCountry, kSector, 4u, true) == 3u,
          "Phase 2D-1b D1: fresh gen-6 handle on recycled slot 41 restores 3-hop path");

    // Empty pool (max_id == -1, cap == 0) rejects src_idx >= 0 immediately with 0xFFFFu and 0 slot dereferences!
    MockEntityPool empty_pool{};
    empty_pool.init(nullptr, 0u, -1);
    env.gal_pool = empty_pool.bytes;
    err_fast = 0u;
    CHECK(mts::sector_hop_bfs_core(env, s3.bytes, s61.bytes, &err_fast, kCountry, kSector, 4u, true) == 0xFFFFu &&
          err_fast == 0xFFFFu,
          "Phase 2D-1b D1: empty pool (max_id==-1, cap==0) returns 0xFFFF without touching nullptr slots");
}

struct MockP3dTriggerObj {
    void* const* vtbl;
    uint32_t     tag;
};

enum P3dD5EventTag : uint32_t {
    kP3dEvTrig0        = 10u,
    kP3dEvTrig1        = 11u,
    kP3dEvTrig2        = 12u,
    kP3dEvScopeVecDtor = 20u,
    kP3dEvOrigFocus    = 30u,
};

uint32_t g_p3d_events[16]      = {};
uint32_t g_p3d_event_count     = 0u;
uint32_t g_p3d_scope_handles[8]= {};
uint32_t g_p3d_cache_dims[8]   = {};
uint32_t g_p3d_trig_call_count = 0u;
uint8_t  g_p3d_trig_ret        = 0u;

void p3d_push_event(uint32_t ev) noexcept {
    if (g_p3d_event_count < 16u) {
        g_p3d_events[g_p3d_event_count] = ev;
    }
    ++g_p3d_event_count;
}

void __fastcall mock_p3d_d5_orig_focus(void* /*focus_mgr*/) {
    p3d_push_event(kP3dEvOrigFocus);
}

void __fastcall mock_p3d_d5_scope_vec_dtor(void* /*vec*/) {
    p3d_push_event(kP3dEvScopeVecDtor);
}

uint8_t __fastcall mock_p3d_d5_trigger_eval(void* trigger_raw, void* scope_raw) {
    const auto* trig = static_cast<const MockP3dTriggerObj*>(trigger_raw);
    p3d_push_event(trig ? trig->tag : 0u);
    const uint32_t idx = g_p3d_trig_call_count++;
    if (idx < 8u) {
        g_p3d_scope_handles[idx] = scope_raw
            ? *reinterpret_cast<const uint32_t*>(static_cast<const uint8_t*>(scope_raw) + 0x10u)
            : 0u;
        if (g_p2c_d5_tls_block_ptr) {
            const auto* cache = *reinterpret_cast<const MockP2cNativeOpinionCache* const*>(
                g_p2c_d5_tls_block_ptr + mts::daily_rva::kPeTlsOpinionCachePtrOff);
            g_p3d_cache_dims[idx] = (cache != nullptr) ? cache->dim : 0u;
        }
    }
    return g_p3d_trig_ret;
}

void* const kMockP3dD5TriggerVtbl[4] = {
    nullptr, nullptr, nullptr, reinterpret_cast<void*>(&mock_p3d_d5_trigger_eval)
};

void test_phase3d_country_const_view_and_d5_focus_handle() {
    std::printf("[Test 11] Phase 3D CountryConstView<CCountryLayout> & D5 detour_focus_daily CCountry.handle...\n");

    using CountryLayout = ::mts::sdk::gen::win64_v462_9281::CCountryLayout;
    using CountryView   = ::mts::sdk::CountryConstView<CountryLayout>;
    using CountryRef    = ::mts::sdk::PdxRef<::mts::sdk::CCountry>;

    static_assert(CountryLayout::kHandleCanRead && !CountryLayout::kHandleCanWrite);
    static_assert(CountryLayout::kHandleOffset.bytes() == 0x20u && CountryLayout::kHandleSize == 4u);
    static_assert(std::is_same_v<CountryLayout::HandleValueType, uint32_t>);
    static_assert(std::is_same_v<decltype(std::declval<const CountryView&>().handle()), CountryRef>);
    static_assert(std::is_trivially_copyable_v<CountryView> && sizeof(CountryView) == sizeof(const void*));

    constexpr CountryView kDefaultNull{};
    static_assert(kDefaultNull.is_null() && !static_cast<bool>(kDefaultNull));
    const CountryView raw_null = CountryView::from_raw(nullptr);
    CHECK(kDefaultNull.is_null() && !static_cast<bool>(kDefaultNull) &&
          raw_null.is_null() && !static_cast<bool>(raw_null),
          "Phase 3D CountryConstView: default and from_raw(nullptr) yield null view");

    alignas(16) uint8_t raw_country[0x40];
    std::memset(raw_country, 0xAA, sizeof(raw_country));
    *reinterpret_cast<uint32_t*>(raw_country + 0x1cu) = 0xDEADBEEFu;
    *reinterpret_cast<uint32_t*>(raw_country + 0x24u) = 0xCAFEBABEu;

    const uint32_t kRoundTripHandles[] = { 0x00000000u, 0x02000005u, 0x80000005u, 0xFFFFFFFFu };
    bool round_trip_ok = true;
    for (uint32_t h : kRoundTripHandles) {
        std::memcpy(raw_country + kFixtureCountryHandleOff, &h, sizeof(h));
        const CountryView cv = CountryView::from_raw(raw_country);
        if (cv.is_null() || !static_cast<bool>(cv) ||
            cv.handle() != CountryRef::from_raw(h) || cv.handle().raw() != h ||
            *reinterpret_cast<const uint32_t*>(raw_country + 0x1cu) != 0xDEADBEEFu ||
            *reinterpret_cast<const uint32_t*>(raw_country + 0x24u) != 0xCAFEBABEu)
        {
            round_trip_ok = false;
        }
    }
    CHECK(round_trip_ok,
          "Phase 3D CountryConstView: verbatim 32-bit round-trip (0, 0x02000005, 0x80000005, 0xFFFFFFFF) isolated from +0x1c/+0x24 poison");

    constexpr size_t kMockPeSpan = 0x03500000u;
    ScopedVirtualAlloc mock_pe_alloc(
        VirtualAlloc(nullptr, kMockPeSpan, MEM_RESERVE, PAGE_NOACCESS));
    uint8_t* const mock_pe = mock_pe_alloc.get();
    CHECK(mock_pe != nullptr, "Phase 3D D5: reserved sparse mock PE image");
    if (!mock_pe) return;

    auto commit_rva = [&](uint32_t rva) -> bool {
        const uintptr_t page = (reinterpret_cast<uintptr_t>(mock_pe) + rva) & ~uintptr_t{0xFFFu};
        return VirtualAlloc(reinterpret_cast<void*>(page), 0x2000u, MEM_COMMIT, PAGE_READWRITE) != nullptr;
    };
    const uint32_t kD5Rvas[] = {
        mts::daily_rva::kFocusCardPoolPtr,
        mts::daily_rva::kNullFocusCardPtr,
        mts::daily_rva::kCountryPoolPtr,
        mts::daily_rva::kScriptProfilerFlag,
        mts::daily_rva::kGlobalOpinionCachePtr,
        mts::daily_rva::kPeTlsIndex,
    };
    for (uint32_t rva : kD5Rvas) {
        if (!commit_rva(rva)) {
            CHECK(false, "Phase 3D D5: failed to commit mock PE RVA page");
            return;
        }
    }

    ScopedMockExePeTls tls_guard(mock_pe, mts::daily_rva::kPeTlsIndex, MockPeTlsInstallMode::kNormal);
    CHECK(tls_guard.installed(), "Phase 3D D5: installed mock PE TLS slot");
    if (!tls_guard.installed()) return;

    ScopedDailyPhase2cReset reset_guard;
    g_p2c_d5_tls_block_ptr = tls_guard.tls_block_data();

    MockP3dTriggerObj trig_objs[3] = {
        { kMockP3dD5TriggerVtbl, kP3dEvTrig0 },
        { kMockP3dD5TriggerVtbl, kP3dEvTrig1 },
        { kMockP3dD5TriggerVtbl, kP3dEvTrig2 },
    };
    std::vector<uint8_t> card_types[3];
    std::vector<uint8_t> active_cards[3];
    constexpr uint32_t kCardHandles[3] = { 0x01000001u, 0x02000002u, 0x03000003u };
    for (int i = 0; i < 3; ++i) {
        card_types[i].assign(0x200u, 0u);
        *reinterpret_cast<void**>(card_types[i].data() + mts::daily_rva::kFocusCardTypeTriggerOff) = &trig_objs[i];
        active_cards[i].assign(0x40u, 0u);
        *reinterpret_cast<uint32_t*>(active_cards[i].data() + mts::daily_rva::kFocusCardHandleOff)    = kCardHandles[i];
        *reinterpret_cast<uint8_t**>(active_cards[i].data() + mts::daily_rva::kFocusCardTypePtrOff)   = card_types[i].data();
        *reinterpret_cast<uint8_t*>(active_cards[i].data()  + mts::daily_rva::kFocusCardCompletedOff) = 0u;
    }

    constexpr uint32_t kDoneCardH = 0x04000004u;
    std::vector<uint8_t> done_card(0x40u, 0u);
    *reinterpret_cast<uint32_t*>(done_card.data() + mts::daily_rva::kFocusCardHandleOff)    = kDoneCardH;
    *reinterpret_cast<uint8_t*>(done_card.data()  + mts::daily_rva::kFocusCardCompletedOff) = 1u;

    std::vector<uint8_t> null_card(0x40u, 0u);
    *reinterpret_cast<uint32_t*>(null_card.data() + mts::daily_rva::kFocusCardHandleOff) = 0xFFFFFFFFu;

    std::vector<MockPoolSlot> card_slots(8u, MockPoolSlot{0u, nullptr});
    card_slots[1].ptr = active_cards[0].data();
    card_slots[2].ptr = active_cards[1].data();
    card_slots[3].ptr = active_cards[2].data();
    card_slots[4].ptr = done_card.data();
    MockEntityPool card_pool{};
    card_pool.init(card_slots.data(), 8u, 4);

    MockEntityPool country_pool{};
    country_pool.init(nullptr, 0u, 7); // max_id=7 -> country_dim=8

    *reinterpret_cast<void**>(mock_pe + mts::daily_rva::kFocusCardPoolPtr)      = card_pool.bytes;
    *reinterpret_cast<void**>(mock_pe + mts::daily_rva::kNullFocusCardPtr)      = null_card.data();
    *reinterpret_cast<void**>(mock_pe + mts::daily_rva::kCountryPoolPtr)        = country_pool.bytes;
    *reinterpret_cast<uint8_t*>(mock_pe + mts::daily_rva::kScriptProfilerFlag)  = 0u;
    *reinterpret_cast<void**>(mock_pe + mts::daily_rva::kGlobalOpinionCachePtr) = nullptr;

    mts::DailyD5TestCallbacks d5_cb{};
    d5_cb.orig_focus_daily    = &mock_p3d_d5_orig_focus;
    d5_cb.fn_scope_vec_dtor   = &mock_p3d_d5_scope_vec_dtor;
    d5_cb.fn_scope_empty_data = &mock_p2c_d5_scope_empty_data;
    d5_cb.fn_scope_map_clear  = &mock_p2c_d5_scope_map_clear;
    d5_cb.fn_crt_free         = &mock_p2c_d5_crt_free;
    mts::configure_opt_daily_d5_for_test(reinterpret_cast<uintptr_t>(mock_pe), d5_cb, 1u);

    auto reset_trace = [](uint8_t trig_ret = 0u) noexcept {
        std::memset(g_p3d_events, 0, sizeof(g_p3d_events));
        std::memset(g_p3d_scope_handles, 0, sizeof(g_p3d_scope_handles));
        std::memset(g_p3d_cache_dims, 0, sizeof(g_p3d_cache_dims));
        g_p3d_event_count     = 0u;
        g_p3d_trig_call_count = 0u;
        g_p3d_trig_ret        = trig_ret;
    };

    std::vector<uint8_t> focus_mgr(0x60u, 0u);
    *reinterpret_cast<int32_t*>(focus_mgr.data() + mts::daily_rva::kFocusMgrDismissCountOff) = 0;

    // 1) Early-return when no triggers (only completed card) MUST NOT read [country + 0x20] (proven via PAGE_NOACCESS country ptr)
    ScopedVirtualAlloc noaccess_country(
        VirtualAlloc(nullptr, 0x1000u, MEM_RESERVE, PAGE_NOACCESS));
    CHECK(noaccess_country.get() != nullptr, "Phase 3D D5: allocated PAGE_NOACCESS page for no-trigger early-return check");
    if (noaccess_country.get()) {
        uint32_t only_done[1] = { kDoneCardH };
        *reinterpret_cast<uint8_t**>(focus_mgr.data()  + mts::daily_rva::kFocusMgrCountryPtrOff)  = noaccess_country.get();
        *reinterpret_cast<uint32_t**>(focus_mgr.data() + mts::daily_rva::kFocusMgrActiveDataOff)  = only_done;
        *reinterpret_cast<int32_t*>(focus_mgr.data()   + mts::daily_rva::kFocusMgrActiveCountOff) = 1;
        reset_trace(0u);
        mts::invoke_opt_daily_focus_daily_for_test(focus_mgr.data());
        CHECK(g_p3d_event_count == 1u && g_p3d_events[0] == kP3dEvOrigFocus && g_p3d_trig_call_count == 0u,
              "Phase 3D D5: no-trigger early-return falls back to orig_focus_daily before reading CCountry.handle");
    }

    // 2) Single card + neighbor poison at +0x1c/+0x24 + high-byte differing 32-bit handles on same slot 5
    std::vector<uint8_t> focus_country(0x40u, 0xCCu);
    *reinterpret_cast<uint32_t*>(focus_country.data() + 0x1cu) = 0xDEADBEEFu;
    *reinterpret_cast<uint32_t*>(focus_country.data() + 0x24u) = 0xCAFEBABEu;
    *reinterpret_cast<uint8_t**>(focus_mgr.data() + mts::daily_rva::kFocusMgrCountryPtrOff) = focus_country.data();

    uint32_t single_card[1] = { kCardHandles[0] };
    *reinterpret_cast<uint32_t**>(focus_mgr.data() + mts::daily_rva::kFocusMgrActiveDataOff)  = single_card;
    *reinterpret_cast<int32_t*>(focus_mgr.data()   + mts::daily_rva::kFocusMgrActiveCountOff) = 1;

    for (uint32_t ch : { 0x02000005u, 0x80000005u }) {
        *reinterpret_cast<uint32_t*>(focus_country.data() + kFixtureCountryHandleOff) = ch;
        reset_trace(0u);
        mts::invoke_opt_daily_focus_daily_for_test(focus_mgr.data());
        CHECK(g_p3d_trig_call_count == 1u &&
              g_p3d_scope_handles[0] == ch &&
              g_p3d_cache_dims[0] == 8u &&
              g_p3d_event_count == 2u &&
              g_p3d_events[0] == kP3dEvTrig0 &&
              g_p3d_events[1] == kP3dEvScopeVecDtor,
              "Phase 3D D5 single-card: forwards exact full 32-bit CCountry.handle (high-byte preserved, +0x1c poison ignored) & call order");
    }

    // 3) Multi-card (3 active + 1 completed skipped) with MSB-set handle 0x80000005u + fallback order when trigger returns true
    uint32_t multi_cards[4] = { kCardHandles[0], kDoneCardH, kCardHandles[1], kCardHandles[2] };
    *reinterpret_cast<uint32_t**>(focus_mgr.data() + mts::daily_rva::kFocusMgrActiveDataOff)  = multi_cards;
    *reinterpret_cast<int32_t*>(focus_mgr.data()   + mts::daily_rva::kFocusMgrActiveCountOff) = 4;
    *reinterpret_cast<uint32_t*>(focus_country.data() + kFixtureCountryHandleOff)             = 0x80000005u;

    reset_trace(0u);
    mts::invoke_opt_daily_focus_daily_for_test(focus_mgr.data());
    CHECK(g_p3d_trig_call_count == 3u &&
          g_p3d_scope_handles[0] == 0x80000005u &&
          g_p3d_scope_handles[1] == 0x80000005u &&
          g_p3d_scope_handles[2] == 0x80000005u &&
          g_p3d_cache_dims[0] == 8u && g_p3d_cache_dims[1] == 8u && g_p3d_cache_dims[2] == 8u &&
          g_p3d_event_count == 4u &&
          g_p3d_events[0] == kP3dEvTrig0 &&
          g_p3d_events[1] == kP3dEvTrig1 &&
          g_p3d_events[2] == kP3dEvTrig2 &&
          g_p3d_events[3] == kP3dEvScopeVecDtor,
          "Phase 3D D5 multi-card: forwards 0x80000005 across all active triggers after country_dim=8 in exact call order");

    reset_trace(1u);
    mts::invoke_opt_daily_focus_daily_for_test(focus_mgr.data());
    CHECK(g_p3d_trig_call_count == 3u &&
          g_p3d_event_count == 5u &&
          g_p3d_events[0] == kP3dEvTrig0 &&
          g_p3d_events[1] == kP3dEvTrig1 &&
          g_p3d_events[2] == kP3dEvTrig2 &&
          g_p3d_events[3] == kP3dEvScopeVecDtor &&
          g_p3d_events[4] == kP3dEvOrigFocus,
          "Phase 3D D5 multi-card finished: preserves trigger -> scope_vec_dtor -> orig_focus_daily call order");
}

uint32_t g_p3g_cloak_seen_handles[8] = {};
uint32_t g_p3g_cloak_seen_count      = 0u;
uint8_t* g_p3g_sys5_repair_ptr       = nullptr;

extern void* const kMockP3gGalValidVtbl[4];

uint8_t __fastcall mock_p3g_galobj_valid_true(void* sys) {
    if (g_p3g_sys5_repair_ptr != nullptr) {
        *reinterpret_cast<void* const**>(g_p3g_sys5_repair_ptr) = kMockP3gGalValidVtbl;
        g_p3g_sys5_repair_ptr = nullptr;
    }
    // Poison +0x04 right after vtable dispatch so 3G-040 (s_bytes handle read at +0x08) sees +0x04=0xDEADBEEF & +0x0c=0xCAFEBABE!
    *reinterpret_cast<uint32_t*>(static_cast<uint8_t*>(sys) + 0x04u) = 0xDEADBEEFu;
    return 1u;
}

void* const kMockP3gGalValidVtbl[4] = {
    nullptr, reinterpret_cast<void*>(&mock_p3g_galobj_valid_true), nullptr, nullptr
};

int32_t __fastcall mock_p3g_d4_cloak_det(void* /*cloak_mgr*/, uint32_t sys_h) {
    if (g_p3g_cloak_seen_count < 8u) {
        g_p3g_cloak_seen_handles[g_p3g_cloak_seen_count] = sys_h;
    }
    ++g_p3g_cloak_seen_count;
    return 0;
}

uint8_t __fastcall mock_p3g_d4_vis_all3(void* /*country*/, void* /*sys*/) {
    return 3u;
}

void test_phase3g_ship_and_galobj_handle_views() {
    std::printf("[Test 12] Phase 3G ShipConstView / GalacticObjectConstView & D1/D2/D4 handle reads...\n");

    using ShipLayout   = ::mts::sdk::gen::win64_v462_9281::CShipLayout;
    using ShipView     = ::mts::sdk::ShipConstView<ShipLayout>;
    using ShipRef      = ::mts::sdk::PdxRef<::mts::sdk::CShip>;
    using GalObjLayout = ::mts::sdk::gen::win64_v462_9281::CGalacticObjectLayout;
    using GalObjView   = ::mts::sdk::GalacticObjectConstView<GalObjLayout>;
    using GalObjRef    = ::mts::sdk::PdxRef<::mts::sdk::CGalacticObject>;

    // 12A: Shared ShipConstView<CShipLayout> & GalacticObjectConstView<CGalacticObjectLayout> traits + verbatim round-trip
    static_assert(ShipLayout::kHandleCanRead && !ShipLayout::kHandleCanWrite);
    static_assert(ShipLayout::kHandleOffset.bytes() == 0x18u && ShipLayout::kHandleSize == 4u);
    static_assert(std::is_same_v<ShipLayout::HandleValueType, uint32_t>);
    static_assert(std::is_same_v<decltype(std::declval<const ShipView&>().handle()), ShipRef>);
    static_assert(std::is_trivially_copyable_v<ShipView> && sizeof(ShipView) == sizeof(const void*));

    static_assert(GalObjLayout::kHandleCanRead && !GalObjLayout::kHandleCanWrite);
    static_assert(GalObjLayout::kHandleOffset.bytes() == 0x08u && GalObjLayout::kHandleSize == 4u);
    static_assert(std::is_same_v<GalObjLayout::HandleValueType, uint32_t>);
    static_assert(std::is_same_v<decltype(std::declval<const GalObjView&>().handle()), GalObjRef>);
    static_assert(std::is_trivially_copyable_v<GalObjView> && sizeof(GalObjView) == sizeof(const void*));

    constexpr ShipView   kNullShipView{};
    constexpr GalObjView kNullGalView{};
    static_assert(kNullShipView.is_null() && !static_cast<bool>(kNullShipView));
    static_assert(kNullGalView.is_null() && !static_cast<bool>(kNullGalView));
    CHECK(ShipView::from_raw(nullptr).is_null() && !static_cast<bool>(ShipView::from_raw(nullptr)) &&
          GalObjView::from_raw(nullptr).is_null() && !static_cast<bool>(GalObjView::from_raw(nullptr)),
          "Phase 3G ShipConstView & GalacticObjectConstView: default and from_raw(nullptr) yield null views");

    alignas(16) uint8_t raw_ship[0x40];
    alignas(16) uint8_t raw_gal[0x20];
    std::memset(raw_ship, 0xA5, sizeof(raw_ship));
    std::memset(raw_gal,  0x5A, sizeof(raw_gal));
    *reinterpret_cast<uint32_t*>(raw_ship + 0x14u) = 0xDEADBEEFu;
    *reinterpret_cast<uint32_t*>(raw_ship + 0x1cu) = 0xCAFEBABEu;
    *reinterpret_cast<uint32_t*>(raw_gal  + 0x04u) = 0xDEADBEEFu;
    *reinterpret_cast<uint32_t*>(raw_gal  + 0x0cu) = 0xCAFEBABEu;

    const uint32_t kPatterns[] = { 0x00000000u, 0x0100002Au, 0x7F007FFFu, 0x80008000u, 0xFFFFFFFFu };
    bool views_roundtrip_ok = true;
    for (uint32_t pat : kPatterns) {
        std::memcpy(raw_ship + kFixtureShipHandleOff,   &pat, sizeof(pat));
        std::memcpy(raw_gal  + kFixtureGalObjHandleOff, &pat, sizeof(pat));
        const ShipView   sv = ShipView::from_raw(raw_ship);
        const GalObjView gv = GalObjView::from_raw(raw_gal);
        if (sv.is_null() || !static_cast<bool>(sv) || sv.handle() != ShipRef::from_raw(pat) || sv.handle().raw() != pat ||
            gv.is_null() || !static_cast<bool>(gv) || gv.handle() != GalObjRef::from_raw(pat) || gv.handle().raw() != pat ||
            *reinterpret_cast<const uint32_t*>(raw_ship + 0x14u) != 0xDEADBEEFu ||
            *reinterpret_cast<const uint32_t*>(raw_ship + 0x1cu) != 0xCAFEBABEu ||
            *reinterpret_cast<const uint32_t*>(raw_gal  + 0x04u) != 0xDEADBEEFu ||
            *reinterpret_cast<const uint32_t*>(raw_gal  + 0x0cu) != 0xCAFEBABEu)
        {
            views_roundtrip_ok = false;
        }
    }
    CHECK(views_roundtrip_ok,
          "Phase 3G ShipConstView (+0x18) & GalacticObjectConstView (+0x08): verbatim 32-bit round-trip isolated from +0x14/+0x1c & +0x04/+0x0c poison");

    // 12B: D1 sector_hop_bfs_core (3G-041 src_b low-24 unsigned vs 3G-042 dst_b low-16 signed 0x7fff/0x8000 boundary + +0x04/+0x0c poison)
    {
        constexpr uint32_t kCountry  = 0x04000009u;
        constexpr uint32_t kSector   = 0x02000003u;
        constexpr uint32_t kPoolCap  = 0x8004u;
        constexpr int32_t  kMaxId    = 0x8001; // num_sys = 0x8002 (32770)

        auto poison_gal_neighbors = [](MockGalObj& g) noexcept {
            *reinterpret_cast<uint32_t*>(g.bytes + 0x04u) = 0xDEADBEEFu;
            *reinterpret_cast<uint32_t*>(g.bytes + 0x0cu) = 0xCAFEBABEu;
        };

        MockGalObj null_gal{}, src_3{}, sys_7fff{}, sys_8000{}, src_oob{};
        null_gal.init(0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu);
        src_3.init(0x11000003u,    kCountry, kSector);
        sys_7fff.init(0x22007FFFu, kCountry, kSector); // dst_s16 = +32767 (upper signed int16 valid boundary)
        sys_8000.init(0x33008000u, kCountry, kSector); // src_idx = 0x8000 (< num_sys), dst_s16 = -32768 (< 0 -> rejected as dst!)
        src_oob.init(0x44008002u,  kCountry, kSector); // src_idx = 0x8002 == num_sys -> rejected as src!
        poison_gal_neighbors(null_gal);
        poison_gal_neighbors(src_3);
        poison_gal_neighbors(sys_7fff);
        poison_gal_neighbors(sys_8000);
        poison_gal_neighbors(src_oob);

        MockHyperlane e_to_7fff{};
        e_to_7fff.target_handle = 0x22007FFFu;
        MockHyperlane e_3[2]{};
        e_3[0].target_handle = 0x33008000u;
        e_3[1].target_handle = 0x22007FFFu;
        src_3.set_edges(e_3, 2);
        sys_8000.set_edges(&e_to_7fff, 1);

        std::vector<MockPoolSlot> slots(kPoolCap, MockPoolSlot{0u, nullptr});
        slots[0x0003u].ptr = src_3.bytes;
        slots[0x7FFFu].ptr = sys_7fff.bytes;
        slots[0x8000u].ptr = sys_8000.bytes;
        MockEntityPool gal_pool{};
        gal_pool.init(slots.data(), kPoolCap, kMaxId);

        mts::SectorBfsEnv env{gal_pool.bytes, null_gal.bytes, nullptr, nullptr, 0};

        // src=0x0003 -> dst=0x7fff (+32767 signed dst boundary accepted, 1 hop)
        uint16_t err = 0x4321u;
        uint64_t pred_rej = 0u, bfs_runs = 0u;
        const uint16_t d_to_7fff = mts::sector_hop_bfs_core(
            env, src_3.bytes, sys_7fff.bytes, &err, kCountry, kSector, 2u, false,
            nullptr, &pred_rej, nullptr, &bfs_runs, nullptr);
        CHECK(d_to_7fff == 1u && err == 0x4321u && pred_rej == 0u && bfs_runs == 1u,
              "Phase 3G D1 (3G-041/042): dst at 0x7fff (+32767 signed boundary) accepted with +0x04/+0x0c poison (1 hop)");

        // src=0x8000 (low-24 unsigned 0x8000 < num_sys) -> dst=0x7fff (+32767): proves 3G-041 reads src_b with low-24 mask (not dst_b / signed-16)!
        err = 0x5432u;
        pred_rej = bfs_runs = 0u;
        const uint16_t d_from_8000 = mts::sector_hop_bfs_core(
            env, sys_8000.bytes, sys_7fff.bytes, &err, kCountry, kSector, 2u, false,
            nullptr, &pred_rej, nullptr, &bfs_runs, nullptr);
        CHECK(d_from_8000 == 1u && err == 0x5432u && pred_rej == 0u && bfs_runs == 1u,
              "Phase 3G D1 (3G-041/042): src at 0x8000 (unsigned low-24) -> dst at 0x7fff succeeds (proves distinct src_b vs dst_b)");

        // src=0x0003 -> dst=0x8000 (-32768 signed 16-bit dst boundary rejected in O(1) at 3G-042!)
        err = 0x1111u;
        pred_rej = bfs_runs = 0u;
        const uint16_t d_to_8000 = mts::sector_hop_bfs_core(
            env, src_3.bytes, sys_8000.bytes, &err, kCountry, kSector, 2u, false,
            nullptr, &pred_rej, nullptr, &bfs_runs, nullptr);
        CHECK(d_to_8000 == 0xFFFFu && err == 0xFFFFu && pred_rej == 1u && bfs_runs == 0u,
              "Phase 3G D1 (3G-042): dst at 0x8000 (int16_t -32768 < 0) rejected in O(1) before BFS");

        // src=0x8002 (src_idx == num_sys) -> dst=0x7fff: rejected at 3G-041 before pred_reject!
        err = 0x2222u;
        pred_rej = bfs_runs = 0u;
        const uint16_t d_src_oob = mts::sector_hop_bfs_core(
            env, src_oob.bytes, sys_7fff.bytes, &err, kCountry, kSector, 2u, false,
            nullptr, &pred_rej, nullptr, &bfs_runs, nullptr);
        CHECK(d_src_oob == 0xFFFFu && err == 0xFFFFu && pred_rej == 0u && bfs_runs == 0u,
              "Phase 3G D1 (3G-041): src_idx == num_sys rejected immediately at src_b bounds check");
    }

    // 12C & 12D: D2 queue order (3G-037 + +0x14/+0x1c poison) & D4 two access tables w/ distinct stale gens (3G-038..040 + +0x04/+0x0c poison)
    constexpr size_t kMockPeSpan = 0x03500000u;
    ScopedVirtualAlloc mock_pe_alloc(
        VirtualAlloc(nullptr, kMockPeSpan, MEM_RESERVE, PAGE_NOACCESS));
    uint8_t* const mock_pe = mock_pe_alloc.get();
    CHECK(mock_pe != nullptr, "Phase 3G D2/D4: reserved sparse mock PE image");
    if (!mock_pe) return;

    auto commit_page = [&](uint32_t rva, DWORD prot) -> bool {
        const uintptr_t page = (reinterpret_cast<uintptr_t>(mock_pe) + rva) & ~uintptr_t{0xFFFu};
        return VirtualAlloc(reinterpret_cast<void*>(page), 0x2000u, MEM_COMMIT, prot) != nullptr;
    };
    const bool code_ok =
        commit_page(mts::daily_rva::kRetAddrShipDailyRecalc - 0x20u, PAGE_EXECUTE_READWRITE) &&
        commit_page(mts::daily_rva::kRetAddrShipLoopEnd     - 0x20u, PAGE_EXECUTE_READWRITE);
    const uint32_t kDataRvas[] = {
        mts::daily_rva::kGameStatePtr,
        mts::daily_rva::kGalObjPoolPtr,
        mts::daily_rva::kNullGalObjPtr,
        mts::daily_rva::kFleetPoolPtr,
        mts::daily_rva::kNullFleetPtr,
        mts::daily_rva::kShipPoolPtr,
        mts::daily_rva::kNullShipPtr,
        mts::daily_rva::kCountryPoolPtr,
        mts::daily_rva::kNullCountryPtr,
        mts::daily_rva::kStarbasePoolPtr,
        mts::daily_rva::kNullStarbasePtr,
        mts::daily_rva::kGlobalFowFlag,
        mts::daily_rva::kGlobalAiObserveFlag,
    };
    bool pages_ok = code_ok;
    for (uint32_t rva : kDataRvas) {
        if (!commit_page(rva, PAGE_READWRITE)) pages_ok = false;
    }
    CHECK(pages_ok, "Phase 3G D2/D4: committed mock PE code & data pages");
    if (!pages_ok) return;

    const uintptr_t mock_base = reinterpret_cast<uintptr_t>(mock_pe);

    // 12C: D2 detour_ship_recalc (3G-037) full PdxRef<CShip> FIFO queue order & +0x14/+0x1c neighbor poison
    {
        using CallRecalcAtRvaFn    = void (__fastcall*)(void* ship, uint8_t autogen, mts::DailyShipRecalcStatsTestFn fn);
        using CallPostFlushAtRvaFn = void (__fastcall*)(void* arr, mts::DailyShipPostLoopFlushTestFn fn);

        uint8_t* const p_rec = mock_pe + mts::daily_rva::kRetAddrShipDailyRecalc - 7u;
        const uint8_t rec_code[12] = { 0x48, 0x83, 0xEC, 0x28, 0x41, 0xFF, 0xD0, 0x48, 0x83, 0xC4, 0x28, 0xC3 };
        std::memcpy(p_rec, rec_code, sizeof(rec_code));
        const auto call_recalc_daily = reinterpret_cast<CallRecalcAtRvaFn>(p_rec);

        uint8_t* const p_fl = mock_pe + mts::daily_rva::kRetAddrShipLoopEnd - 6u;
        const uint8_t fl_code[11] = { 0x48, 0x83, 0xEC, 0x28, 0xFF, 0xD2, 0x48, 0x83, 0xC4, 0x28, 0xC3 };
        std::memcpy(p_fl, fl_code, sizeof(fl_code));
        const auto call_flush_end = reinterpret_cast<CallPostFlushAtRvaFn>(p_fl);
        FlushInstructionCache(GetCurrentProcess(), mock_pe, kMockPeSpan);

        constexpr uint32_t kFleetH = 0x01000001u;
        MockD2Fleet null_flt{}, live_flt{};
        null_flt.init(0xFFFFFFFFu, 0u);
        live_flt.init(kFleetH, 0u);
        std::vector<MockPoolSlot> flt_slots(4u, MockPoolSlot{0u, nullptr});
        flt_slots[1].ptr = &live_flt;
        MockEntityPool flt_pool{};
        flt_pool.init(flt_slots.data(), 4u, 1);

        auto init_poisoned_ship = [&](MockD2Ship& s, uint32_t sh) {
            std::memset(s.bytes, 0xA5, sizeof(s.bytes));
            *reinterpret_cast<void* const**>(s.bytes)                                   = kMockD2ValidShipVtbl;
            *reinterpret_cast<uint32_t*>(s.bytes + 0x14u)                               = 0xDEADBEEFu;
            *reinterpret_cast<uint32_t*>(s.bytes + kFixtureShipHandleOff)               = sh;
            *reinterpret_cast<uint32_t*>(s.bytes + 0x1cu)                               = 0xCAFEBABEu;
            *reinterpret_cast<uint32_t*>(s.bytes + mts::daily_rva::kShipFleetHandleOff) = kFleetH;
        };

        MockD2Ship null_ship{}, ship_0{}, ship_5_live{}, ship_5_stale_msb{}, ship_ff{};
        init_poisoned_ship(null_ship,        0xFFFFFFFFu);
        init_poisoned_ship(ship_0,           0x00000000u);
        init_poisoned_ship(ship_5_live,      0x03000005u);
        init_poisoned_ship(ship_5_stale_msb, 0x80000005u); // same slot 5, distinct high-8 generation (0x80 != 0x03)
        init_poisoned_ship(ship_ff,          0xFFFFFFFFu);

        std::vector<MockPoolSlot> shp_slots(8u, MockPoolSlot{0u, nullptr});
        shp_slots[0].ptr = &ship_0;
        shp_slots[5].ptr = &ship_5_live;
        MockEntityPool shp_pool{};
        shp_pool.init(shp_slots.data(), 8u, 5);

        *reinterpret_cast<uint8_t**>(mock_pe + mts::daily_rva::kFleetPoolPtr) = flt_pool.bytes;
        *reinterpret_cast<void**>(mock_pe + mts::daily_rva::kNullFleetPtr)    = &null_flt;
        *reinterpret_cast<uint8_t**>(mock_pe + mts::daily_rva::kShipPoolPtr)  = shp_pool.bytes;
        *reinterpret_cast<void**>(mock_pe + mts::daily_rva::kNullShipPtr)     = &null_ship;

        reset_d2_call_log();
        mts::configure_opt_daily_d2_for_test(
            mock_base, &mock_orig_ship_pfor_pre, &mock_orig_ship_recalc, &mock_orig_ship_post_flush, 1u);
        const auto detour_recalc     = mts::get_opt_daily_ship_recalc_detour_for_test();
        const auto detour_post_flush = mts::get_opt_daily_ship_post_flush_detour_for_test();

        mts::invoke_opt_daily_ship_pfor_pre_for_test(nullptr, 0u, 8u, 0u);
        call_recalc_daily(&ship_5_live,      0u, detour_recalc);
        call_recalc_daily(&ship_0,           0u, detour_recalc);
        call_recalc_daily(&ship_5_stale_msb, 0u, detour_recalc);
        call_recalc_daily(&ship_ff,          0u, detour_recalc);
        call_recalc_daily(&ship_5_live,      0u, detour_recalc);

        ShipRef q[8] = {};
        const size_t qn = mts::copy_opt_daily_deferred_ship_handles_for_test(q, _countof(q));
        CHECK(qn == 5u &&
              q[0] == ShipRef::from_raw(0x03000005u) &&
              q[1] == ShipRef::from_raw(0x00000000u) &&
              q[2] == ShipRef::from_raw(0x80000005u) &&
              q[3] == ShipRef::from_raw(0xFFFFFFFFu) &&
              q[4] == ShipRef::from_raw(0x03000005u),
              "Phase 3G D2 (3G-037): detour_ship_recalc enqueues exact full PdxRef<CShip> FIFO sequence ignoring +0x14/+0x1c poison");

        call_flush_end(nullptr, detour_post_flush);
        CHECK(g_d2_recalc_calls.size() == 3u &&
              g_d2_recalc_calls[0].ship == &ship_5_live &&
              g_d2_recalc_calls[1].ship == &ship_0 &&
              g_d2_recalc_calls[2].ship == &ship_5_live &&
              *reinterpret_cast<const uint32_t*>(ship_5_live.bytes + 0x14u) == 0xDEADBEEFu &&
              *reinterpret_cast<const uint32_t*>(ship_5_live.bytes + 0x1cu) == 0xCAFEBABEu,
              "Phase 3G D2 (3G-037): flush preserves [ship5, ship0, ship5] FIFO order while filtering stale 0x80000005 & 0xFFFFFFFF");
        mts::reset_opt_daily_d2_for_test();
    }

    // 12D: D4 detour_country_sys_access (3G-038 blocked table, 3G-039 restricted table w/ distinct stale gens, 3G-040 s_bytes + +0x04/+0x0c poison)
    {
        ScopedDailyPhase2cReset reset_guard;

        std::vector<uint8_t> gamestate(0x900u, 0u);
        std::vector<uint8_t> gal_mgr(0x1200u, 0u);
        *reinterpret_cast<uint8_t**>(gamestate.data() + 0x750u) = gal_mgr.data();
        *reinterpret_cast<int32_t*>(gal_mgr.data() + 0x10dcu)   = 5; // dim = 6 (indices 0..5)

        // Slot 4 is empty -> resolves to null_gal; set null_gal handle to 0x99000004u and put 0x99000004u in both lists
        // to verify `obj != null_gal` short-circuits before matching handle!
        // Note: CGalacticObject +0x00..+0x07 is the 64-bit vtable pointer (whose high dword at +0x04 is non-zero on Win64);
        // slot 5 (`sys5_preidx_only`) is omitted from `sys_handles` so `galobj_is_valid` never dereferences its vtable,
        // allowing explicit `0xDEADBEEFu` at `+0x04` and `0xCAFEBABEu` at `+0x0c` in 3G-038/039 as well!
        constexpr uint32_t kNullGalMatchingH = 0x99000004u;
        std::vector<uint8_t> null_gal(0x1600u, 0xCCu);
        *reinterpret_cast<void* const**>(null_gal.data())                       = kMockP2cGalInvalidVtbl;
        *reinterpret_cast<uint32_t*>(null_gal.data() + kFixtureGalObjHandleOff) = kNullGalMatchingH;
        *reinterpret_cast<uint32_t*>(null_gal.data() + 0x0cu)                   = 0xCAFEBABEu;

        std::vector<uint8_t> null_fleet(0x1400u, 0u);
        *reinterpret_cast<void* const**>(null_fleet.data() + 0x18u) = kMockP2cFleetInvalidVtbl;
        *reinterpret_cast<uint32_t*>(null_fleet.data() + mts::daily_rva::kFleetHandleOff) = 0xFFFFFFFFu;

        std::vector<uint8_t> null_country(0x3700u, 0u);
        *reinterpret_cast<uint32_t*>(null_country.data() + kFixtureCountryHandleOff) = 0xFFFFFFFFu;

        std::vector<uint8_t> null_sb(0x400u, 0u);
        *reinterpret_cast<uint32_t*>(null_sb.data() + 0x20u) = 0xFFFFFFFFu;
        *reinterpret_cast<void**>(null_sb.data() + 0x338u)   = nullptr;

        constexpr uint32_t kSelfH    = 0x01000001u;
        constexpr uint32_t kForeignH = 0x02000002u;
        std::vector<uint8_t> self_country(0x3700u, 0u);
        std::vector<uint8_t> foreign_country(0x3700u, 0u);
        *reinterpret_cast<uint32_t*>(self_country.data()    + kFixtureCountryHandleOff) = kSelfH;
        *reinterpret_cast<uint32_t*>(foreign_country.data() + kFixtureCountryHandleOff) = kForeignH;
        *reinterpret_cast<int32_t*>(self_country.data()     + mts::daily_rva::kCountrySensorCountOff) = 1;
        g_p2c_d4_hostile_country = nullptr;
        g_p2c_d4_rel3_country    = foreign_country.data();

        constexpr uint32_t kSys0H = 0x11000000u; // blocked=match(0x11), restricted=stale(0x21) -> bit0=1, bit3=0
        constexpr uint32_t kSys1H = 0x33000001u; // blocked=stale(0x43), restricted=match(0x33) -> bit0=0, bit3=1
        constexpr uint32_t kSys2H = 0x85000002u; // blocked=stale(0x05), restricted=stale(0xF5) -> bit0=0, bit3=0 (MSB gen 0x85)
        constexpr uint32_t kSys3H = 0x77000003u; // blocked=match(0x77), restricted=match(0x77) -> bit0=1, bit3=1
        constexpr uint32_t kSys5H = 0x66000005u; // starts w/ +0x04=0xDEADBEEF & +0x0c=0xCAFEBABE during 3G-038/039, vtable repaired before i==5

        auto init_poisoned_sys = [](std::vector<uint8_t>& s, uint32_t sh, uint32_t owner_h) {
            s.assign(0x1600u, 0u);
            *reinterpret_cast<void* const**>(s.data())                                        = kMockP3gGalValidVtbl;
            *reinterpret_cast<uint32_t*>(s.data() + kFixtureGalObjHandleOff)                  = sh;
            *reinterpret_cast<uint32_t*>(s.data() + 0x0cu)                                    = 0xCAFEBABEu;
            *reinterpret_cast<uint32_t*>(s.data() + mts::daily_rva::kGalObjOwnerHandleOff)    = owner_h;
            *reinterpret_cast<uint32_t*>(s.data() + mts::daily_rva::kGalObjStarbaseHandleOff) = 0xFFFFFFFFu;
        };
        std::vector<uint8_t> sys0, sys1, sys2, sys3, sys5;
        init_poisoned_sys(sys0, kSys0H, kForeignH);
        init_poisoned_sys(sys1, kSys1H, kForeignH);
        init_poisoned_sys(sys2, kSys2H, kForeignH);
        init_poisoned_sys(sys3, kSys3H, kForeignH);
        init_poisoned_sys(sys5, kSys5H, kForeignH);
        *reinterpret_cast<uint32_t*>(sys5.data() + 0x04u) = 0xDEADBEEFu;
        g_p3g_sys5_repair_ptr = sys5.data();

        // Distinct stale generations in blocked vs restricted tables!
        uint32_t blocked_list[6]  = { kSys0H, 0x43000001u, 0x05000002u, kSys3H, kNullGalMatchingH, kSys5H };
        uint32_t restrict_list[6] = { 0x21000000u, kSys1H, 0xF5000002u, kSys3H, kNullGalMatchingH, 0x76000005u };
        *reinterpret_cast<uint32_t**>(self_country.data() + mts::daily_rva::kCountryBlockedDataOff)   = blocked_list;
        *reinterpret_cast<int32_t*>(self_country.data()   + mts::daily_rva::kCountryBlockedCountOff)  = 6;
        *reinterpret_cast<uint32_t**>(self_country.data() + mts::daily_rva::kCountryRestrictDataOff)  = restrict_list;
        *reinterpret_cast<int32_t*>(self_country.data()   + mts::daily_rva::kCountryRestrictCountOff) = 6;

        uint32_t sys_handles[6] = { kSys0H, kSys1H, kSys2H, kSys3H, kNullGalMatchingH, kSys5H };
        *reinterpret_cast<uint32_t**>(gamestate.data() + 0x380u) = sys_handles;
        *reinterpret_cast<int32_t*>(gamestate.data()   + 0x38cu) = 6;

        std::vector<MockPoolSlot> gal_slots(8u, MockPoolSlot{0u, nullptr});
        gal_slots[0].ptr = sys0.data();
        gal_slots[1].ptr = sys1.data();
        gal_slots[2].ptr = sys2.data();
        gal_slots[3].ptr = sys3.data(); // slot 4 intentionally nullptr -> resolves to null_gal
        gal_slots[5].ptr = sys5.data();
        MockEntityPool gal_pool{};
        gal_pool.init(gal_slots.data(), 8u, 5);

        MockEntityPool empty_fleet_pool{};
        empty_fleet_pool.init(nullptr, 0u, -1);
        MockP2cDerivedPool empty_sb_pool{};
        empty_sb_pool.init(nullptr, 0u, -1);

        std::vector<MockPoolSlot> country_slots(4u, MockPoolSlot{0u, nullptr});
        country_slots[1].ptr = self_country.data();
        country_slots[2].ptr = foreign_country.data();
        MockEntityPool country_pool{};
        country_pool.init(country_slots.data(), 4u, 2);

        *reinterpret_cast<void**>(mock_pe + mts::daily_rva::kGameStatePtr)          = gamestate.data();
        *reinterpret_cast<void**>(mock_pe + mts::daily_rva::kGalObjPoolPtr)         = gal_pool.bytes;
        *reinterpret_cast<void**>(mock_pe + mts::daily_rva::kNullGalObjPtr)         = null_gal.data();
        *reinterpret_cast<void**>(mock_pe + mts::daily_rva::kFleetPoolPtr)          = empty_fleet_pool.bytes;
        *reinterpret_cast<void**>(mock_pe + mts::daily_rva::kNullFleetPtr)          = null_fleet.data();
        *reinterpret_cast<void**>(mock_pe + mts::daily_rva::kCountryPoolPtr)        = country_pool.bytes;
        *reinterpret_cast<void**>(mock_pe + mts::daily_rva::kNullCountryPtr)        = null_country.data();
        *reinterpret_cast<void**>(mock_pe + mts::daily_rva::kStarbasePoolPtr)       = empty_sb_pool.bytes;
        *reinterpret_cast<void**>(mock_pe + mts::daily_rva::kNullStarbasePtr)       = null_sb.data();
        *reinterpret_cast<int32_t*>(mock_pe + mts::daily_rva::kGlobalFowFlag)       = 0;
        *reinterpret_cast<uint8_t*>(mock_pe + mts::daily_rva::kGlobalAiObserveFlag) = 1u;

        mts::DailyD4TestCallbacks d4_cb{};
        d4_cb.orig_country_access   = &mock_p2c_d4_orig_access;
        d4_cb.fn_reserve_u16        = &mock_p2c_d4_reserve_u16;
        d4_cb.fn_country_vis        = &mock_p3g_d4_vis_all3;
        d4_cb.fn_country_cloak_det  = &mock_p3g_d4_cloak_det;
        d4_cb.fn_fleet_cloaked      = &mock_p2c_d4_fleet_cloaked;
        d4_cb.fn_country_hostile    = &mock_p2c_d4_country_hostile;
        d4_cb.fn_country_ally       = &mock_p2c_d4_country_ally;
        d4_cb.fn_country_rel_type   = &mock_p2c_d4_country_rel_type;
        d4_cb.fn_galobj_owner       = &mock_p2c_d4_galobj_owner;
        d4_cb.fn_country_intel      = &mock_p2c_d4_country_intel;
        d4_cb.fn_country_has_access = &mock_p2c_d4_country_has_access;
        mts::configure_opt_daily_d4_for_test(mock_base, d4_cb);

        std::memset(g_p3g_cloak_seen_handles, 0, sizeof(g_p3g_cloak_seen_handles));
        g_p3g_cloak_seen_count = 0u;
        g_p2c_d4_orig_calls    = 0u;
        mts::invoke_opt_daily_country_sys_access_for_test(self_country.data());

        const auto* out_arr = reinterpret_cast<const MockP2cU16Array*>(
            self_country.data() + mts::daily_rva::kCountrySysAccessArrOff);
        CHECK(g_p2c_d4_orig_calls == 0u && out_arr->size == 6 && out_arr->data != nullptr &&
              out_arr->data[0] == 0x2A01u && // blocked only
              out_arr->data[1] == 0x2A08u && // restricted only
              out_arr->data[2] == 0x2A00u && // both stale (0x05 vs 0x85, 0xF5 vs 0x85) -> neither bit0 nor bit3
              out_arr->data[3] == 0x2A09u && // both matching -> bit0 | bit3
              out_arr->data[4] == 0x0000u && // obj == null_gal rejected even when handle matches
              out_arr->data[5] == 0x2A01u,   // sys5 had +0x04=0xDEADBEEF & +0x0c=0xCAFEBABE during 3G-038/039 + 3G-040
              "Phase 3G D4 (3G-038/039): blocked & restricted tables reject distinct stale generations & null_gal independently under +0x04/+0x0c poison");
        CHECK(g_p3g_cloak_seen_count == 5u &&
              g_p3g_cloak_seen_handles[0] == kSys0H &&
              g_p3g_cloak_seen_handles[1] == kSys1H &&
              g_p3g_cloak_seen_handles[2] == kSys2H &&
              g_p3g_cloak_seen_handles[3] == kSys3H &&
              g_p3g_cloak_seen_handles[4] == kSys5H,
              "Phase 3G D4 (3G-040): s_bytes handle read forwards exact full 32-bit CGalacticObject.handle (incl. MSB 0x85000002) under +0x04/+0x0c poison");
    }
}

// ============================================================================
// [Test 13] Phase 4C-2 daily SDK validity contract: exact RCX, slots, order,
//           true/false returns, short-circuits & poison-slot isolation
// ============================================================================
struct DailyValidityCallLog {
    enum Kind : uint8_t { kGalSlot1 = 1, kFleetSlot4 = 4, kPoison = 99 };
    Kind    kind;
    void*   rcx;
    uint8_t ret;
};

std::vector<DailyValidityCallLog> g_daily_val_log;
uint32_t g_daily_val_poison_calls = 0u;
void*    g_daily_val_vis_sys[16]  = {};
uint8_t  g_daily_val_vis_val[16]  = {};
size_t   g_daily_val_vis_cnt      = 0u;
void*    g_daily_val_owner_sys[16] = {};
void*    g_daily_val_owner_val[16] = {};
size_t   g_daily_val_owner_cnt     = 0u;
void*    g_daily_val_hostile_a     = nullptr;
void*    g_daily_val_hostile_b     = nullptr;
void*    g_daily_val_rel3_a        = nullptr;
void*    g_daily_val_intel_ptr     = nullptr;
uint32_t g_daily_val_orig_calls    = 0u;

uint8_t __fastcall mock_daily_val_gal_true(void* rcx) {
    g_daily_val_log.push_back({DailyValidityCallLog::kGalSlot1, rcx, 1u});
    return 1u;
}

uint8_t __fastcall mock_daily_val_gal_false(void* rcx) {
    g_daily_val_log.push_back({DailyValidityCallLog::kGalSlot1, rcx, 0u});
    return 0u;
}

uint8_t __fastcall mock_daily_val_fleet_true(void* rcx) {
    g_daily_val_log.push_back({DailyValidityCallLog::kFleetSlot4, rcx, 1u});
    return 1u;
}

uint8_t __fastcall mock_daily_val_fleet_false(void* rcx) {
    g_daily_val_log.push_back({DailyValidityCallLog::kFleetSlot4, rcx, 0u});
    return 0u;
}

uint8_t __fastcall mock_daily_val_poison(void* rcx) {
    ++g_daily_val_poison_calls;
    g_daily_val_log.push_back({DailyValidityCallLog::kPoison, rcx, 0u});
    return 0u;
}

// Primary vtable for CGalacticObject (+0x00): ONLY slot 1 is valid; all others poisoned.
void* const kMockDailyGalTrueVtbl[8] = {
    reinterpret_cast<void*>(&mock_daily_val_poison),
    reinterpret_cast<void*>(&mock_daily_val_gal_true),
    reinterpret_cast<void*>(&mock_daily_val_poison),
    reinterpret_cast<void*>(&mock_daily_val_poison),
    reinterpret_cast<void*>(&mock_daily_val_poison),
    reinterpret_cast<void*>(&mock_daily_val_poison),
    reinterpret_cast<void*>(&mock_daily_val_poison),
    reinterpret_cast<void*>(&mock_daily_val_poison),
};

void* const kMockDailyGalFalseVtbl[8] = {
    reinterpret_cast<void*>(&mock_daily_val_poison),
    reinterpret_cast<void*>(&mock_daily_val_gal_false),
    reinterpret_cast<void*>(&mock_daily_val_poison),
    reinterpret_cast<void*>(&mock_daily_val_poison),
    reinterpret_cast<void*>(&mock_daily_val_poison),
    reinterpret_cast<void*>(&mock_daily_val_poison),
    reinterpret_cast<void*>(&mock_daily_val_poison),
    reinterpret_cast<void*>(&mock_daily_val_poison),
};

// Secondary vtable for CFleet (+0x18): ONLY slot 4 is valid; all others poisoned.
void* const kMockDailyFleetTrueVtbl[8] = {
    reinterpret_cast<void*>(&mock_daily_val_poison),
    reinterpret_cast<void*>(&mock_daily_val_poison),
    reinterpret_cast<void*>(&mock_daily_val_poison),
    reinterpret_cast<void*>(&mock_daily_val_poison),
    reinterpret_cast<void*>(&mock_daily_val_fleet_true),
    reinterpret_cast<void*>(&mock_daily_val_poison),
    reinterpret_cast<void*>(&mock_daily_val_poison),
    reinterpret_cast<void*>(&mock_daily_val_poison),
};

void* const kMockDailyFleetFalseVtbl[8] = {
    reinterpret_cast<void*>(&mock_daily_val_poison),
    reinterpret_cast<void*>(&mock_daily_val_poison),
    reinterpret_cast<void*>(&mock_daily_val_poison),
    reinterpret_cast<void*>(&mock_daily_val_poison),
    reinterpret_cast<void*>(&mock_daily_val_fleet_false),
    reinterpret_cast<void*>(&mock_daily_val_poison),
    reinterpret_cast<void*>(&mock_daily_val_poison),
    reinterpret_cast<void*>(&mock_daily_val_poison),
};

// Poison vtable installed at CFleet primary (+0x00) to catch missing +0x18 offset.
void* const kMockDailyPoisonAllVtbl[8] = {
    reinterpret_cast<void*>(&mock_daily_val_poison),
    reinterpret_cast<void*>(&mock_daily_val_poison),
    reinterpret_cast<void*>(&mock_daily_val_poison),
    reinterpret_cast<void*>(&mock_daily_val_poison),
    reinterpret_cast<void*>(&mock_daily_val_poison),
    reinterpret_cast<void*>(&mock_daily_val_poison),
    reinterpret_cast<void*>(&mock_daily_val_poison),
    reinterpret_cast<void*>(&mock_daily_val_poison),
};

void __fastcall mock_daily_val_orig(void* /*c*/) { ++g_daily_val_orig_calls; }

uint8_t __fastcall mock_daily_val_vis(void* /*c*/, void* sys) {
    for (size_t i = 0; i < g_daily_val_vis_cnt; ++i) {
        if (g_daily_val_vis_sys[i] == sys) return g_daily_val_vis_val[i];
    }
    return 0u;
}

void* __fastcall mock_daily_val_owner(void* sys) {
    for (size_t i = 0; i < g_daily_val_owner_cnt; ++i) {
        if (g_daily_val_owner_sys[i] == sys) return g_daily_val_owner_val[i];
    }
    return nullptr;
}

uint8_t __fastcall mock_daily_val_hostile(void* a, void* /*b*/) {
    return (a != nullptr && (a == g_daily_val_hostile_a || a == g_daily_val_hostile_b)) ? 1u : 0u;
}

int32_t __fastcall mock_daily_val_rel(void* a, void* /*b*/) {
    return (a != nullptr && a == g_daily_val_rel3_a) ? 3 : 0;
}

void* __fastcall mock_daily_val_intel(void* /*c*/, void* /*sys*/) {
    return g_daily_val_intel_ptr;
}

uint8_t __fastcall mock_daily_val_has_access(void* /*c*/, int32_t /*b*/, void* /*o*/, void* /*r*/) {
    return 0u;
}

void test_phase4c2_daily_sdk_validity_contracts() {
    std::printf("[Test 13] Phase 4C-2 daily SDK validity contracts (RCX, slots, order, short-circuits)...\n");

    constexpr size_t kMockPeSpan = 0x03400000u;
    uint8_t* const mock_pe = static_cast<uint8_t*>(
        VirtualAlloc(nullptr, kMockPeSpan, MEM_RESERVE, PAGE_NOACCESS));
    CHECK(mock_pe != nullptr, "Test 13: VirtualAlloc MEM_RESERVE mock_pe");
    if (!mock_pe) return;

    auto commit_page = [&](uint32_t rva) -> bool {
        const uintptr_t page = (reinterpret_cast<uintptr_t>(mock_pe) + rva) & ~uintptr_t{0xFFFu};
        return VirtualAlloc(reinterpret_cast<void*>(page), 0x2000u, MEM_COMMIT, PAGE_READWRITE) != nullptr;
    };
    const bool ok =
        commit_page(mts::daily_rva::kGameStatePtr) &&
        commit_page(mts::daily_rva::kGalObjPoolPtr) &&
        commit_page(mts::daily_rva::kNullGalObjPtr) &&
        commit_page(mts::daily_rva::kFleetPoolPtr) &&
        commit_page(mts::daily_rva::kNullFleetPtr) &&
        commit_page(mts::daily_rva::kCountryPoolPtr) &&
        commit_page(mts::daily_rva::kNullCountryPtr) &&
        commit_page(mts::daily_rva::kStarbasePoolPtr) &&
        commit_page(mts::daily_rva::kNullStarbasePtr) &&
        commit_page(mts::daily_rva::kGlobalFowFlag) &&
        commit_page(mts::daily_rva::kGlobalAiObserveFlag);
    CHECK(ok, "Test 13: Committed sparse global pages");
    if (!ok) {
        VirtualFree(mock_pe, 0, MEM_RELEASE);
        return;
    }

    std::vector<uint8_t> gamestate(0x900u, 0u);
    std::vector<uint8_t> gal_mgr(0x1200u, 0u);
    *reinterpret_cast<uint8_t**>(gamestate.data() + 0x750u) = gal_mgr.data();
    *reinterpret_cast<int32_t*>(gal_mgr.data() + 0x10dcu)   = 9; // dim = 10

    std::vector<uint8_t> null_gal(0x1600u, 0u);
    *reinterpret_cast<void* const**>(null_gal.data()) = kMockDailyGalFalseVtbl;
    *reinterpret_cast<uint32_t*>(null_gal.data() + kFixtureGalObjHandleOff) = 0xFFFFFFFFu;

    std::vector<uint8_t> null_fleet(0x1400u, 0u);
    *reinterpret_cast<void* const**>(null_fleet.data())         = kMockDailyPoisonAllVtbl;
    *reinterpret_cast<void* const**>(null_fleet.data() + 0x18u) = kMockDailyFleetFalseVtbl;
    *reinterpret_cast<uint32_t*>(null_fleet.data() + mts::daily_rva::kFleetHandleOff) = 0xFFFFFFFFu;

    std::vector<uint8_t> null_country(0x3700u, 0u);
    *reinterpret_cast<uint32_t*>(null_country.data() + kFixtureCountryHandleOff) = 0xFFFFFFFFu;

    std::vector<uint8_t> null_sb(0x400u, 0u);
    *reinterpret_cast<uint32_t*>(null_sb.data() + 0x20u) = 0xFFFFFFFFu;

    constexpr uint32_t kSelfH    = 0x01000001u;
    constexpr uint32_t kHostileH = 0x02000002u;
    constexpr uint32_t kRel3H    = 0x03000003u;
    std::vector<uint8_t> self_c(0x3700u, 0u);
    std::vector<uint8_t> hostile_c(0x3700u, 0u);
    std::vector<uint8_t> rel3_c(0x3700u, 0u);
    *reinterpret_cast<uint32_t*>(self_c.data()    + kFixtureCountryHandleOff) = kSelfH;
    *reinterpret_cast<uint32_t*>(hostile_c.data() + kFixtureCountryHandleOff) = kHostileH;
    *reinterpret_cast<uint32_t*>(rel3_c.data()    + kFixtureCountryHandleOff) = kRel3H;
    *reinterpret_cast<int32_t*>(self_c.data()     + mts::daily_rva::kCountrySensorCountOff) = 1;
    g_daily_val_hostile_a = hostile_c.data();
    g_daily_val_hostile_b = nullptr;
    g_daily_val_rel3_a    = rel3_c.data();

    auto init_fleet = [](std::vector<uint8_t>& f, void* const* sec_vt, uint32_t fh, uint32_t oh) {
        f.assign(0x1400u, 0u);
        *reinterpret_cast<void* const**>(f.data())         = kMockDailyPoisonAllVtbl;
        *reinterpret_cast<void* const**>(f.data() + 0x18u) = sec_vt;
        *reinterpret_cast<uint32_t*>(f.data() + mts::daily_rva::kFleetHandleOff)      = fh;
        *reinterpret_cast<int32_t*>(f.data()  + mts::daily_rva::kFleetShipCountOff)   = 3;
        *reinterpret_cast<int64_t*>(f.data()  + mts::daily_rva::kFleetPowerOff)       = 500LL;
        *reinterpret_cast<uint32_t*>(f.data() + mts::daily_rva::kFleetOwnerHandleOff) = oh;
    };

    constexpr uint32_t kFHostTrueH  = 0x11000001u;
    constexpr uint32_t kFHostFalseH = 0x12000002u;
    constexpr uint32_t kFRelTrueH   = 0x13000003u;
    constexpr uint32_t kFRelFalseH  = 0x14000004u;
    std::vector<uint8_t> f_host_true, f_host_false, f_rel_true, f_rel_false;
    init_fleet(f_host_true,  kMockDailyFleetTrueVtbl,  kFHostTrueH,  kHostileH);
    init_fleet(f_host_false, kMockDailyFleetFalseVtbl, kFHostFalseH, kHostileH);
    init_fleet(f_rel_true,   kMockDailyFleetTrueVtbl,  kFRelTrueH,   kRel3H);
    init_fleet(f_rel_false,  kMockDailyFleetFalseVtbl, kFRelFalseH,  kRel3H);

    auto init_sys = [](std::vector<uint8_t>& s, void* const* vt, uint32_t sh,
                       const uint32_t* farr, int32_t fcnt) {
        s.assign(0x1600u, 0u);
        *reinterpret_cast<void* const**>(s.data())                                           = vt;
        *reinterpret_cast<uint32_t*>(s.data() + kFixtureGalObjHandleOff)                     = sh;
        *reinterpret_cast<uint32_t*>(s.data() + mts::daily_rva::kGalObjOwnerHandleOff)       = kSelfH;
        *reinterpret_cast<uint32_t*>(s.data() + mts::daily_rva::kGalObjStarbaseHandleOff)    = 0xFFFFFFFFu;
        *reinterpret_cast<const uint32_t**>(s.data() + mts::daily_rva::kGalObjFleetsDataOff) = farr;
        *reinterpret_cast<int32_t*>(s.data() + mts::daily_rva::kGalObjFleetsCountOff)        = fcnt;
    };

    uint32_t fa0[1] = { kFHostTrueH };
    uint32_t fa2[1] = { kFRelTrueH };
    uint32_t fa6[1] = { kFHostFalseH };
    uint32_t fa7[1] = { kFRelFalseH };

    std::vector<uint8_t> s0, s1, s2, s3, s4, s5, s6, s7;
    init_sys(s0, kMockDailyGalTrueVtbl,  0x20000000u, fa0,     1); // vis=3, hostile fleet valid=1 -> bit1=1
    init_sys(s1, kMockDailyGalTrueVtbl,  0x21000001u, nullptr, 0); // vis=3, empty -> null_fleet valid=0 -> bit1=0
    init_sys(s2, kMockDailyGalTrueVtbl,  0x22000002u, fa2,     1); // vis=1, rel3 fleet valid=1 -> bit1=1
    init_sys(s3, kMockDailyGalTrueVtbl,  0x23000003u, nullptr, 0); // vis=1, empty -> null_fleet valid=0 -> bit1=0
    init_sys(s4, kMockDailyGalTrueVtbl,  0x24000004u, fa2,     1); // vis=1, hostile owner -> short-circuit, NO fleet call
    init_sys(s5, kMockDailyGalTrueVtbl,  0x25000005u, fa0,     1); // vis=0 -> short-circuit, NO fleet call
    init_sys(s6, kMockDailyGalTrueVtbl,  0x26000006u, fa6,     1); // vis=3, hostile fleet valid=0 -> bit1=0
    init_sys(s7, kMockDailyGalTrueVtbl,  0x27000007u, fa7,     1); // vis=1, rel3 fleet valid=0 -> bit1=0

    g_daily_val_vis_cnt = 8u;
    g_daily_val_vis_sys[0] = s0.data(); g_daily_val_vis_val[0] = 3u;
    g_daily_val_vis_sys[1] = s1.data(); g_daily_val_vis_val[1] = 3u;
    g_daily_val_vis_sys[2] = s2.data(); g_daily_val_vis_val[2] = 1u;
    g_daily_val_vis_sys[3] = s3.data(); g_daily_val_vis_val[3] = 1u;
    g_daily_val_vis_sys[4] = s4.data(); g_daily_val_vis_val[4] = 1u;
    g_daily_val_vis_sys[5] = s5.data(); g_daily_val_vis_val[5] = 0u;
    g_daily_val_vis_sys[6] = s6.data(); g_daily_val_vis_val[6] = 3u;
    g_daily_val_vis_sys[7] = s7.data(); g_daily_val_vis_val[7] = 1u;

    g_daily_val_owner_cnt = 8u;
    for (size_t i = 0; i < 8u; ++i) g_daily_val_owner_val[i] = self_c.data();
    g_daily_val_owner_sys[0] = s0.data();
    g_daily_val_owner_sys[1] = s1.data();
    g_daily_val_owner_sys[2] = s2.data();
    g_daily_val_owner_sys[3] = s3.data();
    g_daily_val_owner_sys[4] = s4.data(); g_daily_val_owner_val[4] = hostile_c.data();
    g_daily_val_owner_sys[5] = s5.data();
    g_daily_val_owner_sys[6] = s6.data();
    g_daily_val_owner_sys[7] = s7.data();

    std::vector<MockPoolSlot> gal_slots(10u, MockPoolSlot{0u, nullptr});
    gal_slots[0].ptr = s0.data();
    gal_slots[1].ptr = s1.data();
    gal_slots[2].ptr = s2.data();
    gal_slots[3].ptr = s3.data();
    gal_slots[4].ptr = s4.data();
    gal_slots[5].ptr = s5.data();
    gal_slots[6].ptr = s6.data();
    gal_slots[7].ptr = s7.data();
    MockEntityPool gal_pool{};
    gal_pool.init(gal_slots.data(), 10u, 9);

    std::vector<MockPoolSlot> fleet_slots(8u, MockPoolSlot{0u, nullptr});
    fleet_slots[1].ptr = f_host_true.data();
    fleet_slots[2].ptr = f_host_false.data();
    fleet_slots[3].ptr = f_rel_true.data();
    fleet_slots[4].ptr = f_rel_false.data();
    MockEntityPool fleet_pool{};
    fleet_pool.init(fleet_slots.data(), 8u, 4);

    std::vector<MockPoolSlot> country_slots(8u, MockPoolSlot{0u, nullptr});
    country_slots[1].ptr = self_c.data();
    country_slots[2].ptr = hostile_c.data();
    country_slots[3].ptr = rel3_c.data();
    MockEntityPool country_pool{};
    country_pool.init(country_slots.data(), 8u, 3);

    MockP2cDerivedPool sb_pool{};
    sb_pool.init(nullptr, 0u, -1);

    *reinterpret_cast<void**>(mock_pe + mts::daily_rva::kGameStatePtr)       = gamestate.data();
    *reinterpret_cast<void**>(mock_pe + mts::daily_rva::kGalObjPoolPtr)      = gal_pool.bytes;
    *reinterpret_cast<void**>(mock_pe + mts::daily_rva::kNullGalObjPtr)      = null_gal.data();
    *reinterpret_cast<void**>(mock_pe + mts::daily_rva::kFleetPoolPtr)       = fleet_pool.bytes;
    *reinterpret_cast<void**>(mock_pe + mts::daily_rva::kNullFleetPtr)       = null_fleet.data();
    *reinterpret_cast<void**>(mock_pe + mts::daily_rva::kCountryPoolPtr)     = country_pool.bytes;
    *reinterpret_cast<void**>(mock_pe + mts::daily_rva::kNullCountryPtr)     = null_country.data();
    *reinterpret_cast<void**>(mock_pe + mts::daily_rva::kStarbasePoolPtr)    = sb_pool.bytes;
    *reinterpret_cast<void**>(mock_pe + mts::daily_rva::kNullStarbasePtr)    = null_sb.data();
    *reinterpret_cast<int32_t*>(mock_pe + mts::daily_rva::kGlobalFowFlag)    = 1;
    *reinterpret_cast<uint8_t*>(mock_pe + mts::daily_rva::kGlobalAiObserveFlag) = 1u;

    mts::DailyD4TestCallbacks cb{};
    cb.orig_country_access   = &mock_daily_val_orig;
    cb.fn_reserve_u16        = &mock_p2c_d4_reserve_u16;
    cb.fn_country_vis        = &mock_daily_val_vis;
    cb.fn_country_cloak_det  = &mock_p2c_d4_cloak_det;
    cb.fn_fleet_cloaked      = &mock_p2c_d4_fleet_cloaked;
    cb.fn_country_hostile    = &mock_daily_val_hostile;
    cb.fn_country_ally       = &mock_p2c_d4_country_ally;
    cb.fn_country_rel_type   = &mock_daily_val_rel;
    cb.fn_galobj_owner       = &mock_daily_val_owner;
    cb.fn_country_intel      = &mock_daily_val_intel;
    cb.fn_country_has_access = &mock_daily_val_has_access;
    mts::configure_opt_daily_d4_for_test(reinterpret_cast<uintptr_t>(mock_pe), cb);

    // Subcase A: Full matrix across s0..s7 plus invalid sentinel handle (0xFFFFFFFFu)
    uint32_t sys_handles_a[9] = {
        0x20000000u, 0x21000001u, 0x22000002u, 0x23000003u,
        0x24000004u, 0x25000005u, 0x26000006u, 0x27000007u, 0xFFFFFFFFu
    };
    *reinterpret_cast<uint32_t**>(gamestate.data() + 0x380u) = sys_handles_a;
    *reinterpret_cast<int32_t*>(gamestate.data()   + 0x38cu) = 9;
    g_daily_val_log.clear();
    g_daily_val_poison_calls = 0u;
    g_daily_val_orig_calls   = 0u;
    mts::invoke_opt_daily_country_sys_access_for_test(self_c.data());

    const auto* out_arr = reinterpret_cast<const MockP2cU16Array*>(
        self_c.data() + mts::daily_rva::kCountrySysAccessArrOff);
    CHECK(g_daily_val_orig_calls == 0u && g_daily_val_poison_calls == 0u,
          "Test 13A: zero fallback and zero poison-slot / wrong-offset (+0x00 fleet) calls");
    CHECK(out_arr->size == 10 && out_arr->data != nullptr &&
          out_arr->data[0] == 0x0002u &&
          out_arr->data[1] == 0x0000u &&
          out_arr->data[2] == 0x0002u &&
          out_arr->data[3] == 0x0000u &&
          out_arr->data[4] == 0x0002u &&
          out_arr->data[5] == 0x0004u &&
          out_arr->data[6] == 0x0000u &&
          out_arr->data[7] == 0x0000u,
          "Test 13A: exact bit1/bit2 outcomes across true/false/short-circuit cases");

    const DailyValidityCallLog expected_a[] = {
        {DailyValidityCallLog::kGalSlot1,   s0.data(),                   1u},
        {DailyValidityCallLog::kFleetSlot4, f_host_true.data()  + 0x18u, 1u},
        {DailyValidityCallLog::kGalSlot1,   s1.data(),                   1u},
        {DailyValidityCallLog::kFleetSlot4, null_fleet.data()   + 0x18u, 0u},
        {DailyValidityCallLog::kGalSlot1,   s2.data(),                   1u},
        {DailyValidityCallLog::kFleetSlot4, f_rel_true.data()   + 0x18u, 1u},
        {DailyValidityCallLog::kGalSlot1,   s3.data(),                   1u},
        {DailyValidityCallLog::kFleetSlot4, null_fleet.data()   + 0x18u, 0u},
        {DailyValidityCallLog::kGalSlot1,   s4.data(),                   1u}, // hostile owner short-circuits fleet loop 2
        {DailyValidityCallLog::kGalSlot1,   s5.data(),                   1u}, // vis=0 short-circuits fleet loops
        {DailyValidityCallLog::kGalSlot1,   s6.data(),                   1u},
        {DailyValidityCallLog::kFleetSlot4, f_host_false.data() + 0x18u, 0u},
        {DailyValidityCallLog::kGalSlot1,   s7.data(),                   1u},
        {DailyValidityCallLog::kFleetSlot4, f_rel_false.data()  + 0x18u, 0u},
        {DailyValidityCallLog::kGalSlot1,   null_gal.data(),             0u}, // invalid handle -> null_gal (+0x00)
    };
    bool order_a_ok = (g_daily_val_log.size() == _countof(expected_a));
    if (order_a_ok) {
        for (size_t i = 0; i < _countof(expected_a); ++i) {
            if (g_daily_val_log[i].kind != expected_a[i].kind ||
                g_daily_val_log[i].rcx  != expected_a[i].rcx  ||
                g_daily_val_log[i].ret  != expected_a[i].ret) {
                order_a_ok = false;
                break;
            }
        }
    }
    CHECK(order_a_ok,
          "Test 13A: exact call count (15), order, slot (1 vs 4), RCX (+0x00 vs +0x18), and return bits");

    // Subcase B: has_players=1 && ai_obs_flag=0 short-circuits loop 2 (intel path)
    *reinterpret_cast<int32_t*>(self_c.data() + mts::daily_rva::kCountryPlayerCountOff) = 1;
    *reinterpret_cast<uint8_t*>(mock_pe + mts::daily_rva::kGlobalAiObserveFlag) = 0u;
    g_daily_val_intel_ptr = nullptr;
    uint32_t sys_handles_b[1] = { 0x22000002u };
    *reinterpret_cast<uint32_t**>(gamestate.data() + 0x380u) = sys_handles_b;
    *reinterpret_cast<int32_t*>(gamestate.data()   + 0x38cu) = 1;
    g_daily_val_log.clear();
    g_daily_val_poison_calls = 0u;
    mts::invoke_opt_daily_country_sys_access_for_test(self_c.data());
    CHECK(g_daily_val_poison_calls == 0u &&
          g_daily_val_log.size() == 1u &&
          g_daily_val_log[0].kind == DailyValidityCallLog::kGalSlot1 &&
          g_daily_val_log[0].rcx  == s2.data() &&
          out_arr->data[2] == 0x0000u,
          "Test 13B: has_players && !ai_obs_flag intel path skips fleet_is_valid completely");

    // Subcase C: has_sensors=0 short-circuits both fleet loops even at vis=3
    *reinterpret_cast<int32_t*>(self_c.data() + mts::daily_rva::kCountryPlayerCountOff) = 0;
    *reinterpret_cast<int32_t*>(self_c.data() + mts::daily_rva::kCountrySensorCountOff) = 0;
    *reinterpret_cast<uint8_t*>(mock_pe + mts::daily_rva::kGlobalAiObserveFlag) = 1u;
    uint32_t sys_handles_c[1] = { 0x20000000u };
    *reinterpret_cast<uint32_t**>(gamestate.data() + 0x380u) = sys_handles_c;
    *reinterpret_cast<int32_t*>(gamestate.data()   + 0x38cu) = 1;
    g_daily_val_log.clear();
    g_daily_val_poison_calls = 0u;
    mts::invoke_opt_daily_country_sys_access_for_test(self_c.data());
    CHECK(g_daily_val_poison_calls == 0u &&
          g_daily_val_log.size() == 1u &&
          g_daily_val_log[0].kind == DailyValidityCallLog::kGalSlot1 &&
          g_daily_val_log[0].rcx  == s0.data() &&
          out_arr->data[0] == 0x0000u,
          "Test 13C: !has_sensors skips fleet_is_valid completely");

    mts::reset_opt_daily_phase2c_for_test();
    VirtualFree(mock_pe, 0, MEM_RELEASE);
}

} // namespace

int main() {
    std::printf("=== Stage 3B opt_daily Standalone Unit Tests ===\n");
    test_hook_specs_and_disabled();
    test_d1_sector_bfs();
    test_d3_mod_avx2();
    test_d3_hull_regen_quick();
    test_worker_pool_stress();
    test_5k_galaxy_and_avx2_bench();
    test_daily_atomic_rollback();
    test_phase2b_pdx_ref_and_d2_queue();
    test_phase2c_ref_database_view_and_daily_pools();
    test_phase2d_hoisted_sparse_bfs_and_slots_view();
    test_phase3d_country_const_view_and_d5_focus_handle();
    test_phase3g_ship_and_galobj_handle_views();
    test_phase4c2_daily_sdk_validity_contracts();

    std::printf("\n=== Summary: %d PASS, %d FAIL ===\n", g_pass, g_fail);
    return (g_fail == 0) ? 0 : 1;
}
