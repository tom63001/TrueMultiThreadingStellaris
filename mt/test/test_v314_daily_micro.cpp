#include "../src/hook.h"
#include "../src/mt_module.h"
#include "../src/v314/opt_v314_daily.h"
#include "../src/v314/opt_v314_micro.h"

#include "mts_sdk/pdx_ref.h"
#include "mts_sdk/ref_database_view.h"
#include "win64_v314_b9c5/layouts.g.h"

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <queue>
#include <set>
#include <vector>
#include <windows.h>

namespace {

int g_pass = 0;
int g_fail = 0;

#define CHECK(cond, msg)                                                           \
    do {                                                                           \
        if (cond) {                                                                \
            ++g_pass;                                                              \
        } else {                                                                   \
            ++g_fail;                                                              \
            std::printf("  [FAIL] %s (line %d)\n", (msg), __LINE__);               \
        }                                                                          \
    } while (0)

// ============================================================================
// Test 1: PE64 + .pdata + x64 Prologue Decode + 0 Internal & Sibling Collisions
// ============================================================================
static void test_pe_signatures_pdata_and_collisions() {
    std::printf("\n[TEST 1] v3.14 PE64 signatures, .pdata, x64 prologue decode, and 0 RVA collisions\n");

    const mts::v314::DailyHookVerifyEntry* daily_tbl = nullptr;
    const size_t daily_cnt = mts::v314::get_v314_daily_verify_table(&daily_tbl);
    const mts::v314::MicroHookVerifyEntry* micro_tbl = nullptr;
    const size_t micro_cnt = mts::v314::get_v314_micro_verify_table(&micro_tbl);

    CHECK(daily_tbl != nullptr && daily_cnt == 19u, "Daily verify table exposes 19 detour sites");
    CHECK(micro_tbl != nullptr && micro_cnt == 6u,  "Micro verify table exposes 6 detour sites");

    struct CombinedSite {
        const char*    mod;
        const char*    name;
        uint32_t       rva;
        const uint8_t* sig;
        size_t         len;
        bool           is_patch;
    };
    std::vector<CombinedSite> all;
    for (size_t i = 0; i < daily_cnt; ++i) {
        all.push_back({"daily", daily_tbl[i].name, daily_tbl[i].rva,
                       daily_tbl[i].expected_bytes, daily_tbl[i].len, daily_tbl[i].is_code_patch});
    }
    for (size_t i = 0; i < micro_cnt; ++i) {
        all.push_back({"micro", micro_tbl[i].name, micro_tbl[i].rva,
                       micro_tbl[i].expected_bytes, micro_tbl[i].len, micro_tbl[i].is_code_patch});
    }

    // 1A. Internal & Daily-vs-Micro overlap check (14B worst-case detour span)
    bool no_internal_overlap = true;
    for (size_t i = 0; i < all.size(); ++i) {
        const uint32_t a0 = all[i].rva;
        const uint32_t a1 = a0 + 14u;
        for (size_t j = i + 1; j < all.size(); ++j) {
            const uint32_t b0 = all[j].rva;
            const uint32_t b1 = b0 + 14u;
            if (a0 < b1 && b0 < a1) {
                std::printf("  [FAIL] Internal overlap: %s:%s (0x%08x) vs %s:%s (0x%08x)\n",
                            all[i].mod, all[i].name, a0, all[j].mod, all[j].name, b0);
                no_internal_overlap = false;
            }
        }
    }
    CHECK(no_internal_overlap, "0 internal RVA overlaps across all 25 Daily + Micro sites");

    // 1B. Cross-module collision check against all sibling v3.14 modules
    static constexpr uint32_t kForbiddenSiblingRvas[] = {
        // opt_v314_fastmath (@v314-alloc-math)
        0x0177cc60u, 0x0177cd90u, 0x0177ce40u, 0x00166f20u,
        // opt_v314_allocator (@v314-alloc-math)
        0x01c83a25u, 0x01c83b40u, 0x01c83a60u, 0x01c85d38u, 0x01c8a608u, 0x01c6d254u, 0x01c6d238u,
        // opt_v314_scheduler (@v314-sched)
        0x01773760u, 0x01773540u, 0x01773d30u, 0x01773250u, 0x01774c20u, 0x000a0540u,
        0x01c54c80u, 0x01774480u, 0x01773f50u, 0x01773240u, 0x01a10460u, 0x017743f0u,
        0x0016c338u, 0x00bab3a8u, 0x0057a72du, 0x0057ab3du, 0x0057af4du, 0x0057b35du, 0x018e2da4u,
        0x00161940u, 0x00161a20u,
        // opt_v314_distmatrix & graph-ai (@v314-graph-ai)
        0x00845ee0u, 0x001ea540u, 0x001eac80u,
        // opt_v314_pops_trade (@v314-pops-trade)
        0x00ac78a0u, 0x00ae8400u, 0x00ae0ac0u, 0x004cdcd0u, 0x01370050u, 0x0136f110u,
        // opt_v314_render (@v314-render)
        0x01669890u, 0x006f4bd0u, 0x006fd2f0u, 0x012b67f0u, 0x012b60e0u, 0x012b8580u,
        0x012ba250u, 0x01816f70u, 0x01819c20u, 0x0181a310u
    };

    bool no_sibling_overlap = true;
    for (const auto& s : all) {
        for (uint32_t sib : kForbiddenSiblingRvas) {
            if (s.rva < sib + 14u && sib < s.rva + 14u) {
                std::printf("  [FAIL] Sibling overlap: %s:%s (0x%08x) vs sibling 0x%08x\n",
                            s.mod, s.name, s.rva, sib);
                no_sibling_overlap = false;
            }
        }
    }
    CHECK(no_sibling_overlap, "0 RVA collisions with fastmath/allocator/scheduler/distmatrix/ai/pops_trade/render");

    // 1C. Live read-only PE64 verification against installed Stellaris v3.14 (Stellaris_3.14 first, CI skip-safe)
    auto try_open_v314_pe = [](const wchar_t* path, uint8_t (&hdr_out)[4096]) -> HANDLE {
        if (!path || !path[0]) return INVALID_HANDLE_VALUE;
        HANDLE h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                               nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (h == INVALID_HANDLE_VALUE) return INVALID_HANDLE_VALUE;
        DWORD nread = 0;
        if (!ReadFile(h, hdr_out, sizeof(hdr_out), &nread, nullptr) || nread < 1024) {
            CloseHandle(h);
            return INVALID_HANDLE_VALUE;
        }
        const auto* d = reinterpret_cast<const IMAGE_DOS_HEADER*>(hdr_out);
        if (d->e_magic != IMAGE_DOS_SIGNATURE || d->e_lfanew <= 0 ||
            static_cast<size_t>(d->e_lfanew) + sizeof(IMAGE_NT_HEADERS64) > nread) {
            CloseHandle(h);
            return INVALID_HANDLE_VALUE;
        }
        const auto* n = reinterpret_cast<const IMAGE_NT_HEADERS64*>(hdr_out + d->e_lfanew);
        if (n->Signature != IMAGE_NT_SIGNATURE ||
            n->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC ||
            n->FileHeader.TimeDateStamp != 0x67e6baf7u) {
            CloseHandle(h);
            return INVALID_HANDLE_VALUE;
        }
        return h;
    };

    uint8_t hdr[4096] = {};
    HANDLE hf = INVALID_HANDLE_VALUE;
    wchar_t env_path[1024] = {};
    const DWORD env_len = GetEnvironmentVariableW(L"STELLARIS_V314_EXE", env_path, 1024);
    if (env_len > 0 && env_len < 1024) {
        if (_wcsicmp(env_path, L"NONE") != 0 && _wcsicmp(env_path, L"0") != 0 && _wcsicmp(env_path, L"SKIP") != 0) {
            hf = try_open_v314_pe(env_path, hdr);
        }
    } else {
        hf = try_open_v314_pe(L"D:\\SteamLibrary\\steamapps\\common\\Stellaris_3.14\\stellaris.exe", hdr);
        if (hf == INVALID_HANDLE_VALUE) {
            hf = try_open_v314_pe(L"D:\\SteamLibrary\\steamapps\\common\\Stellaris\\stellaris.exe", hdr);
        }
    }
    if (hf == INVALID_HANDLE_VALUE) {
        std::printf("  [SKIP] v3.14 stellaris.exe not found; skipping live PE check\n");
        return;
    }

    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(hdr);
    const auto* nt  = reinterpret_cast<const IMAGE_NT_HEADERS64*>(hdr + dos->e_lfanew);
    CHECK(dos->e_magic == IMAGE_DOS_SIGNATURE && nt->Signature == IMAGE_NT_SIGNATURE, "Valid PE64 magic");
    CHECK(nt->FileHeader.TimeDateStamp == 0x67e6baf7u, "v3.14 TimeDateStamp == 0x67e6baf7");
    CHECK(nt->OptionalHeader.SizeOfImage == 0x03011000u, "v3.14 SizeOfImage == 0x03011000");

    const auto* secs = IMAGE_FIRST_SECTION(nt);
    const WORD  nsec = nt->FileHeader.NumberOfSections;

    auto rva_to_foff = [&](uint32_t rva, uint32_t* out_off) -> bool {
        for (WORD i = 0; i < nsec; ++i) {
            const uint32_t va = secs[i].VirtualAddress;
            const uint32_t sz = secs[i].SizeOfRawData;
            if (rva >= va && rva < va + sz) {
                *out_off = secs[i].PointerToRawData + (rva - va);
                return true;
            }
        }
        return false;
    };

    auto read_rva = [&](uint32_t rva, void* dst, size_t len) -> bool {
        uint32_t foff = 0;
        if (!rva_to_foff(rva, &foff)) return false;
        LARGE_INTEGER pos{};
        pos.QuadPart = foff;
        if (!SetFilePointerEx(hf, pos, nullptr, FILE_BEGIN)) return false;
        DWORD n = 0;
        return ReadFile(hf, dst, static_cast<DWORD>(len), &n, nullptr) && (n == len);
    };

    const auto& exc_dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
    std::vector<IMAGE_RUNTIME_FUNCTION_ENTRY> pdata(exc_dir.Size / sizeof(IMAGE_RUNTIME_FUNCTION_ENTRY));
    CHECK(!pdata.empty() &&
              read_rva(exc_dir.VirtualAddress, pdata.data(),
                       pdata.size() * sizeof(IMAGE_RUNTIME_FUNCTION_ENTRY)),
          "Loaded v3.14 .pdata RUNTIME_FUNCTION directory");

    auto is_in_pdata = [&](uint32_t rva) -> bool {
        size_t lo = 0, hi = pdata.size();
        while (lo < hi) {
            const size_t mid = lo + (hi - lo) / 2u;
            if (pdata[mid].BeginAddress < rva) lo = mid + 1u;
            else hi = mid;
        }
        return (lo < pdata.size()) && (pdata[lo].BeginAddress == rva);
    };

    // Also verify DailyUpdate (0x0016ffa0) and MicroUpdate (0x001671a0) entry points exist in .pdata
    CHECK(is_in_pdata(0x0016ffa0u), "DailyUpdate (0x0016ffa0) verified in .pdata");
    CHECK(is_in_pdata(0x001671a0u), "MicroUpdate (0x001671a0) verified in .pdata");

    for (const auto& s : all) {
        CHECK(s.len == 12u, s.name);
        uint8_t actual[32] = {};
        const bool ok_read = read_rva(s.rva, actual, sizeof(actual));
        CHECK(ok_read && std::memcmp(actual, s.sig, s.len) == 0, s.name);
        CHECK(!s.is_patch && is_in_pdata(s.rva), s.name);

        uint32_t stolen = 0;
        bool     dec_ok = true;
        while (stolen < 5u) {
            mts::DecodedInsn d = mts::decode_x64_insn(actual + stolen, sizeof(actual) - stolen);
            if (!d.valid || d.len == 0 || d.is_short_br || d.is_ret) {
                dec_ok = false;
                break;
            }
            stolen += d.len;
        }
        CHECK(dec_ok && stolen >= 5u, s.name);
    }

    std::printf("  Verified all %zu Daily + Micro detours against live stellaris.exe v3.14\n", all.size());
    CloseHandle(hf);
}

// ============================================================================
// Test 2: AVX2 vs Scalar Modifier Scan + 0x80-Stride Clamping + Fixed Scale
// ============================================================================
static void test_modifier_avx2_clamp_and_scale() {
    std::printf("\n[TEST 2] AVX2 vs scalar modifier lookup, 0x80-stride bit-5 clamping, and fixed-point scaling\n");

    // 2A. Exhaustive length + alignment + duplicate-ID first-match parity
    alignas(64) int32_t buf[300];
    bool all_lookup_ok = true;
    for (int offset = 0; offset < 7; ++offset) {
        int32_t* ids = buf + offset;
        for (int len = 0; len <= 135; ++len) {
            for (int i = 0; i < len; ++i) {
                ids[i] = (i * 17) - 500;
            }
            for (int q = -520; q <= 1800; q += 17) {
                const int32_t ref = mts::v314::mod_find_id_scalar(ids, len, q);
                const int32_t avx = mts::v314::mod_find_id_avx2(ids, len, q, true);
                const int32_t sca = mts::v314::mod_find_id_avx2(ids, len, q, false);
                if (ref != avx || ref != sca) {
                    all_lookup_ok = false;
                }
            }
            if (len >= 19) {
                // Duplicate ID at indices 9 and 17 -> MUST return index 9!
                ids[9]  = 777777;
                ids[17] = 777777;
                if (mts::v314::mod_find_id_avx2(ids, len, 777777, true) != 9) {
                    all_lookup_ok = false;
                }
            }
        }
    }
    CHECK(all_lookup_ok, "mod_find_id_avx2 matches mod_find_id_scalar across all lengths, alignments, and duplicates");

    // 2B. 0x80-stride CModDef bit-5 [0, 100000] clamping
    std::vector<uint8_t> fake_defs(8 * mts::v314::daily_rva::kModDefStride, 0u);
    // Mod ID 3: bit 5 set (0x20) at +0x78; Mod ID 4: bit 5 clear (bit 29 set)
    *reinterpret_cast<uint32_t*>(fake_defs.data() + 3u * 0x80u + 0x78u) = (1u << 5);
    *reinterpret_cast<uint32_t*>(fake_defs.data() + 4u * 0x80u + 0x78u) = (1u << 29);

    CHECK(mts::v314::mod_clamp_val_v314(-25000, 3, fake_defs.data()) == 0, "Bit-5 clamp < 0 -> 0");
    CHECK(mts::v314::mod_clamp_val_v314(42000,  3, fake_defs.data()) == 42000, "Bit-5 clamp in-range unchanged");
    CHECK(mts::v314::mod_clamp_val_v314(250000, 3, fake_defs.data()) == 100000, "Bit-5 clamp > 100000 -> 100000");
    CHECK(mts::v314::mod_clamp_val_v314(-25000, 4, fake_defs.data()) == -25000, "Non-bit-5 negative preserved");
    CHECK(mts::v314::mod_clamp_val_v314(250000, 4, fake_defs.data()) == 250000, "Non-bit-5 > 100000 preserved");

    // 2C. Exact fixed-point scaling `(val * scale) / 100000`
    static constexpr int64_t kVals[]   = {0, 1, -1, 50000, -50000, 100000, -100000, 1234567, -9876543, 33333};
    static constexpr int64_t kScales[] = {0, 1, -1, 25000, -25000, 100000, -100000, 250000, 99999, -175000};
    bool scale_ok = true;
    for (int64_t v : kVals) {
        for (int64_t sc : kScales) {
            const int64_t prod = static_cast<int64_t>(static_cast<uint64_t>(v) * static_cast<uint64_t>(sc));
            const int64_t ref  = prod / 100000LL;
            const int64_t got  = mts::v314::mod_scale_fixed_v314(v, sc);
            if (got != ref) {
                scale_ok = false;
            }
        }
    }
    CHECK(scale_ok, "mod_scale_fixed_v314 matches exact 64-bit signed truncating `/ 100000`");
}

// ============================================================================
// Test 3: Global Triangular Hop Matrix & Sector Hop BFS Parity
// ============================================================================
static uint16_t reference_sector_dijkstra(
    int32_t                                    src,
    int32_t                                    dst,
    uint16_t*                                  out_err,
    uint32_t                                   country_id,
    uint32_t                                   want_sector,
    uint16_t                                   max_jumps,
    bool                                       allow_unassigned,
    const mts::v314::SyntheticSectorGraphNode* nodes,
    int32_t                                    n)
{
    if (src == dst) return 0;
    std::vector<uint16_t> g(static_cast<size_t>(n), 0xFFFFu);
    using P = std::pair<uint16_t, int32_t>;
    std::priority_queue<P, std::vector<P>, std::greater<P>> pq;
    g[static_cast<size_t>(src)] = 0;
    pq.push({uint16_t(0), src});

    while (!pq.empty()) {
        auto [d, u] = pq.top();
        pq.pop();
        if (d > g[static_cast<size_t>(u)]) continue;
        if (u == dst) return d; // Note: vanilla does NOT touch *out_err on success!
        if (d > max_jumps) continue; // Vanilla `cmp r10w, [max_jumps]; ja skip`!

        for (int32_t e = 0; e < nodes[u].neighbor_count; ++e) {
            const int32_t v = nodes[u].neighbors[e];
            if (nodes[v].owner_id != country_id) continue;
            if (allow_unassigned) {
                if (nodes[v].sector_id != 0xFFFFFFFFu && nodes[v].sector_id != want_sector) continue;
            } else {
                if (nodes[v].sector_id != want_sector) continue;
            }
            const uint16_t nd = static_cast<uint16_t>(d + 1u);
            if (nd < g[static_cast<size_t>(v)]) {
                g[static_cast<size_t>(v)] = nd;
                pq.push({nd, v});
            }
        }
    }
    if (out_err) *out_err = 0xFFFFu;
    return 0xFFFFu;
}

static void test_global_hop_and_sector_bfs_parity() {
    std::printf("\n[TEST 3] Global triangular hop matrix & SectorHopBFS parity (incl. max_jumps+1 & out_err)\n");

    // Build a 24-node synthetic galaxy graph
    constexpr int32_t N = 24;
    std::vector<int32_t> adj[N];
    auto add_edge = [&](int32_t a, int32_t b) {
        adj[a].push_back(b);
        adj[b].push_back(a);
    };
    // Chain 0..10 + shortcuts + side branches
    for (int32_t i = 0; i < 10; ++i) add_edge(i, i + 1);
    add_edge(0, 11); add_edge(11, 12); add_edge(12, 5);   // unassigned shortcut
    add_edge(2, 13); add_edge(13, 14); add_edge(14, 8);   // foreign-owned shortcut
    add_edge(5, 15); add_edge(15, 16); add_edge(16, 17);  // strict sector branch
    add_edge(18, 19); add_edge(19, 20);                   // disconnected component

    mts::v314::SyntheticSectorGraphNode nodes[N];
    for (int32_t i = 0; i < N; ++i) {
        nodes[i].owner_id       = 1u;
        nodes[i].sector_id      = 100u;
        nodes[i].neighbors      = adj[i].data();
        nodes[i].neighbor_count = static_cast<int32_t>(adj[i].size());
    }
    // Unassigned systems on shortcut 11, 12 and chain node 4
    nodes[11].sector_id = 0xFFFFFFFFu;
    nodes[12].sector_id = 0xFFFFFFFFu;
    nodes[4].sector_id  = 0xFFFFFFFFu;
    // Different sector on node 7
    nodes[7].sector_id  = 200u;
    // Foreign country on 13, 14
    nodes[13].owner_id  = 2u;
    nodes[14].owner_id  = 2u;

    // Build exact upper-triangular global hop matrix matching 0x00846850 / 0x00845e70
    std::vector<uint32_t> row_offsets(N - 1);
    uint32_t acc = 0;
    for (int32_t i = 0; i < N - 1; ++i) {
        row_offsets[static_cast<size_t>(i)] = acc;
        acc += static_cast<uint32_t>(N - 1 - i);
    }
    std::vector<uint16_t> hop_values(acc, 0xFFFFu);

    // Compute all-pairs unrestricted BFS hops
    int32_t dist_mat[N][N];
    for (int32_t s = 0; s < N; ++s) {
        std::fill_n(dist_mat[s], N, 0xFFFF);
        dist_mat[s][s] = 0;
        std::queue<int32_t> q;
        q.push(s);
        while (!q.empty()) {
            int32_t u = q.front();
            q.pop();
            for (int32_t v : adj[u]) {
                if (dist_mat[s][v] == 0xFFFF) {
                    dist_mat[s][v] = dist_mat[s][u] + 1;
                    q.push(v);
                }
            }
        }
        for (int32_t t = s + 1; t < N; ++t) {
            hop_values[row_offsets[static_cast<size_t>(s)] + static_cast<uint32_t>(t - s - 1)] =
                static_cast<uint16_t>(dist_mat[s][t]);
        }
    }

    // Verify lookup_global_hop_v314 across all pairs
    bool hop_lookup_ok = true;
    for (int32_t i = 0; i < N; ++i) {
        for (int32_t j = 0; j < N; ++j) {
            const uint16_t got = mts::v314::lookup_global_hop_v314(
                i, j, hop_values.data(), row_offsets.data(), N - 1);
            if (got != static_cast<uint16_t>(dist_mat[i][j])) {
                hop_lookup_ok = false;
            }
        }
    }
    CHECK(hop_lookup_ok, "lookup_global_hop_v314 matches exact upper-triangular all-pairs hops");

    // Exhaustively compare solve_sector_bfs_v314 vs reference_sector_dijkstra across all (src, dst, max_jumps, mode)
    bool bfs_parity_ok = true;
    for (bool allow_unassigned : {false, true}) {
        for (uint16_t max_jmp : {uint16_t(0), uint16_t(1), uint16_t(2), uint16_t(3), uint16_t(4), uint16_t(8)}) {
            for (int32_t s = 0; s < N; ++s) {
                for (int32_t t = 0; t < N; ++t) {
                    uint16_t ref_err  = 0x4242u;
                    uint16_t fast_err = 0x4242u;
                    const uint16_t lb = mts::v314::lookup_global_hop_v314(
                        s, t, hop_values.data(), row_offsets.data(), N - 1);
                    const uint16_t ref_ret = reference_sector_dijkstra(
                        s, t, &ref_err, 1u, 100u, max_jmp, allow_unassigned, nodes, N);
                    const uint16_t fast_ret = mts::v314::solve_sector_bfs_v314(
                        s, t, &fast_err, 1u, 100u, max_jmp, allow_unassigned, nodes, N, lb);
                    if (ref_ret != fast_ret || ref_err != fast_err) {
                        bfs_parity_ok = false;
                    }
                }
            }
        }
    }
    CHECK(bfs_parity_ok, "solve_sector_bfs_v314 + O(1) lower-bound reject matches vanilla across 6,912 queries");
}

// ============================================================================
// Test 4: Non-Contiguous 11-Field CShip Kinematics Copy & Sync Parity
// ============================================================================
static void test_ship_kinematics_copy_and_sync() {
    std::printf("\n[TEST 4] Non-contiguous 11-field CShip kinematics copy (+0x138 <-> +0x9b0) & sync check\n");

    std::vector<uint8_t> ship(0xA20u, 0xCCu); // Fill entire struct with 0xCC canary
    uint8_t* sb = ship.data();

    // Populate primary kinematics (+0x100..+0x140) with distinct values
    *reinterpret_cast<int64_t*>(sb + 0x100u)  = 0x1111222233334444LL; // pos_x
    *reinterpret_cast<int64_t*>(sb + 0x108u)  = -0x555566667777888LL; // pos_y
    *reinterpret_cast<uint32_t*>(sb + 0x110u) = 0x030001A5u;          // sys_handle
    sb[0x114u]                                = 0x5Au;                // b0
    sb[0x115u]                                = 0xA5u;                // b1
    *reinterpret_cast<uint32_t*>(sb + 0x118u) = 0x3F800000u;          // float_bits
    *reinterpret_cast<int64_t*>(sb + 0x120u)  = 123456LL;             // speed
    *reinterpret_cast<int64_t*>(sb + 0x128u)  = -78901LL;             // vel_x (maps to +0x9b8!)
    *reinterpret_cast<int64_t*>(sb + 0x130u)  = 45678LL;              // vel_y (maps to +0x9c0!)
    *reinterpret_cast<int64_t*>(sb + 0x138u)  = -271828LL;            // heading (maps to +0x9b0!)
    *reinterpret_cast<int32_t*>(sb + 0x140u)  = 7;                    // combat_move_state

    CHECK(!mts::v314::is_ship_kinematics_synced_v314(sb), "Unsynced ship kinematics detected before forward copy");

    mts::v314::copy_ship_kinematics_forward_v314(sb);
    CHECK(mts::v314::is_ship_kinematics_synced_v314(sb), "Ship kinematics synced immediately after forward copy");

    // Verify non-contiguous transpose fields explicitly!
    CHECK(*reinterpret_cast<const int64_t*>(sb + 0x9B0u) == -271828LL, "heading +0x138 mapped to +0x9b0");
    CHECK(*reinterpret_cast<const int64_t*>(sb + 0x9B8u) == -78901LL,  "vel_x +0x128 mapped to +0x9b8");
    CHECK(*reinterpret_cast<const int64_t*>(sb + 0x9C0u) == 45678LL,   "vel_y +0x130 mapped to +0x9c0");
    // Verify uncopied padding canaries were NOT clobbered
    CHECK(sb[0x116u] == 0xCCu && sb[0x99Eu] == 0xCCu && sb[0x9CCu] == 0xCCu, "Canary padding bytes untouched");

    // Mutate next-buffer fields and copy backward
    *reinterpret_cast<int64_t*>(sb + 0x988u)  = 999888777LL;
    *reinterpret_cast<int64_t*>(sb + 0x9B0u)  = 157079LL;
    *reinterpret_cast<int64_t*>(sb + 0x9B8u)  = 33333LL;
    *reinterpret_cast<int32_t*>(sb + 0x9C8u)  = 2;
    CHECK(!mts::v314::is_ship_kinematics_synced_v314(sb), "Mutation in next-buffer breaks sync predicate");

    mts::v314::copy_ship_kinematics_backward_v314(sb);
    CHECK(mts::v314::is_ship_kinematics_synced_v314(sb), "Backward copy restores sync");
    CHECK(*reinterpret_cast<const int64_t*>(sb + 0x100u) == 999888777LL, "pos_x updated from +0x988");
    CHECK(*reinterpret_cast<const int64_t*>(sb + 0x138u) == 157079LL,    "heading +0x138 updated from +0x9b0");
    CHECK(*reinterpret_cast<const int64_t*>(sb + 0x128u) == 33333LL,     "vel_x +0x128 updated from +0x9b8");
    CHECK(*reinterpret_cast<const int32_t*>(sb + 0x140u) == 2,           "combat_move_state +0x140 updated from +0x9c8");
}

// ============================================================================
// Test 5: Exact Non-Combat Hangar Regeneration Math (0x004c65b0)
// ============================================================================
static void test_noncombat_hangar_regen() {
    std::printf("\n[TEST 5] Exact non-combat hangar regeneration math & overflow sentinels\n");

    // Normal regen: base_count=8 (max 800000), base_regen=50000 (+5000/tick), max_cd=40000
    int64_t craft = 792000;
    int64_t cd    = 25000;
    mts::v314::step_noncombat_hangar_regen_v314(8, 50000, 40000, &craft, &cd);
    CHECK(craft == 797000 && cd == 35000, "Tick 1 hangar regen +5000 craft, +10000 cooldown");

    mts::v314::step_noncombat_hangar_regen_v314(8, 50000, 40000, &craft, &cd);
    CHECK(craft == 800000 && cd == 40000, "Tick 2 clamps at base_count*100000 and max_cooldown");

    mts::v314::step_noncombat_hangar_regen_v314(8, 50000, 40000, &craft, &cd);
    CHECK(craft == 800000 && cd == 40000, "Tick 3 steady-state full hangar unchanged (zero-write eligible)");

    // Overflow sentinel check matching 0x004c66b3..0x004c66dd (`INT64_MAX` -> regen_step = -1)
    int64_t craft_ov = 100000;
    int64_t cd_ov    = 0;
    mts::v314::step_noncombat_hangar_regen_v314(8, std::numeric_limits<int64_t>::max(), 20000, &craft_ov, &cd_ov);
    CHECK(craft_ov == 99999 && cd_ov == 10000, "INT64_MAX base_regen hits exact -1 overflow sentinel");
}

// ============================================================================
// Test 6: Module Lifecycle, Disabled/JSON Contract & Live Near-Slab Detour
// ============================================================================
using DummyFn = int64_t (__fastcall*)(int64_t a, int64_t b);
static DummyFn g_orig_dummy = nullptr;

static int64_t __fastcall detour_dummy_fn(int64_t a, int64_t b) {
    return g_orig_dummy(a, b) + 1000LL;
}

static void test_module_contract_and_live_detour() {
    std::printf("\n[TEST 6] Module lifecycle, JSON contract, and live near-exec detour round-trip\n");

    SetEnvironmentVariableW(L"MTS_OPT_DAILY", nullptr);
    SetEnvironmentVariableW(L"MTS_OPT_S4_DAILY", nullptr);
    SetEnvironmentVariableW(L"MTS_OPT_S5_DAILY", nullptr);
    SetEnvironmentVariableW(L"MTS_OPT_MICRO", nullptr);
    SetEnvironmentVariableW(L"MTS_OPT_S4_MICRO", nullptr);

    mts::MtContext ctx{};
    mts::OptModuleResult rd = mts::v314::init_opt_daily(ctx);
    mts::OptModuleResult rm = mts::v314::init_opt_micro(ctx);
    CHECK(!rd.enabled && !rd.installed && rd.hooks_ok == 0 && rd.hooks_failed == 0,
          "init_opt_daily clean disabled result");
    CHECK(!rm.enabled && !rm.installed && rm.hooks_ok == 0 && rm.hooks_failed == 0,
          "init_opt_micro clean disabled result");

    char jbuf_d[1024] = {};
    size_t pos_d = 0;
    mts::v314::append_opt_daily_json(jbuf_d, sizeof(jbuf_d), &pos_d);
    CHECK(pos_d > 10 && std::strstr(jbuf_d, "\"enabled\": false") != nullptr,
          "append_opt_daily_json emits valid disabled JSON");

    char jbuf_m[1024] = {};
    size_t pos_m = 0;
    mts::v314::append_opt_micro_json(jbuf_m, sizeof(jbuf_m), &pos_m);
    CHECK(pos_m > 10 && std::strstr(jbuf_m, "\"enabled\": false") != nullptr,
          "append_opt_micro_json emits valid disabled JSON");

    // Enabled with exe_base == 0 safely aborts without installing hooks
    SetEnvironmentVariableW(L"MTS_OPT_DAILY", L"1");
    SetEnvironmentVariableW(L"MTS_OPT_MICRO", L"1");
    mts::OptModuleResult rd_null = mts::v314::init_opt_daily(ctx);
    mts::OptModuleResult rm_null = mts::v314::init_opt_micro(ctx);
    CHECK(rd_null.enabled && !rd_null.installed && rd_null.hooks_ok == 0, "init_opt_daily rejects exe_base==0 safely");
    CHECK(rm_null.enabled && !rm_null.installed && rm_null.hooks_ok == 0, "init_opt_micro rejects exe_base==0 safely");
    SetEnvironmentVariableW(L"MTS_OPT_DAILY", nullptr);
    SetEnvironmentVariableW(L"MTS_OPT_MICRO", nullptr);

    mts::v314::shutdown_opt_daily(false);
    mts::v314::shutdown_opt_micro(false);

    // Live machine-code stub detour & uninstall round-trip
    // `lea rax, [rcx + rdx*2]; nop dword ptr [rax + 0]; ret` (9 bytes, >=5B clean prologue)
    static constexpr uint8_t kStubCode[16] = {
        0x48, 0x8D, 0x04, 0x51,             // lea rax, [rcx + rdx*2] (4B)
        0x0F, 0x1F, 0x44, 0x00, 0x00,       // nop dword ptr [rax + rax + 0] (5B)
        0xC3,                               // ret
        0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC
    };
    void* exec_page = VirtualAlloc(nullptr, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    CHECK(exec_page != nullptr, "Allocated RWX test stub page");
    if (exec_page) {
        std::memcpy(exec_page, kStubCode, sizeof(kStubCode));
        FlushInstructionCache(GetCurrentProcess(), exec_page, sizeof(kStubCode));

        const uintptr_t target = reinterpret_cast<uintptr_t>(exec_page);
        CHECK(mts::hook_engine_init(target), "hook_engine_init near test page");

        auto fn = reinterpret_cast<DummyFn>(target);
        CHECK(fn(10, 20) == 50, "Unpatched stub returns 10 + 2*20 == 50");

        const bool hooked = mts::mts_install_detour(
            "TestStub", target, reinterpret_cast<void*>(&detour_dummy_fn),
            reinterpret_cast<void**>(&g_orig_dummy), kStubCode, 10);
        CHECK(hooked && g_orig_dummy != nullptr, "mts_install_detour succeeded on 9B prologue");
        CHECK(fn(10, 20) == 1050, "Detoured stub invokes trampoline +1000 -> 1050");

        mts::mts_uninstall_all_detours();
        CHECK(fn(10, 20) == 50, "mts_uninstall_all_detours restores exact original bytes");
        VirtualFree(exec_page, 0, MEM_RELEASE);
    }
}

// ============================================================================
// Test 7: Phase 2D-2 Win64 v3.14 SDK Entity Pool Layouts, Sparse Pool,
//         Slot Reuse, PAGE_NOACCESS Safety & Live Sector BFS Sparse Bounds
// ============================================================================
struct MockV314RefDbPool {
    alignas(16) uint8_t hdr[64] = {};
    std::vector<uint8_t> slots_buf;

    void init(uint32_t capacity, int32_t max_id, bool alloc_slots = true) {
        std::memset(hdr, 0, sizeof(hdr));
        if (alloc_slots && capacity > 0u) {
            slots_buf.assign(static_cast<size_t>(capacity) * 16u, 0u);
            *reinterpret_cast<uint8_t**>(hdr + 0x18u) = slots_buf.data();
        } else {
            slots_buf.clear();
            *reinterpret_cast<uint8_t**>(hdr + 0x18u) = nullptr;
        }
        *reinterpret_cast<uint32_t*>(hdr + 0x20u) = capacity;
        *reinterpret_cast<int32_t*>(hdr + 0x24u)  = max_id;
    }

    void put(uint32_t idx, void* obj) {
        *reinterpret_cast<void**>(slots_buf.data() + static_cast<size_t>(idx) * 16u + 0x08u) = obj;
    }
};

static void test_phase2d_v314_sdk_sparse_pools_and_live_bfs() {
    std::printf("\n[TEST 7] Phase 2D-2 win64_v314_b9c5 SDK layouts, shifted handle offsets, sparse pools & PAGE_NOACCESS\n");

    namespace v314_gen = ::mts::sdk::gen::win64_v314_b9c5;

    // 7A. Compile-time layout invariants & cross-version v3.14 vs v4.6.2 offset shift assertions
    static_assert(!v314_gen::CPdxRefDatabaseHeaderLayout::kHasKnownExactSize);
    static_assert(v314_gen::CPdxRefDatabaseHeaderLayout::kMinReadableSize == 40u);
    static_assert(v314_gen::CPdxRefDatabaseHeaderLayout::kSlotsOffset.bytes() == 0x18u);
    static_assert(v314_gen::CPdxRefDatabaseHeaderLayout::kCapacityOffset.bytes() == 0x20u);
    static_assert(v314_gen::CPdxRefDatabaseHeaderLayout::kMaxIdOffset.bytes() == 0x24u);

    static_assert(v314_gen::CPdxRefDatabaseSlotLayout::kHasKnownExactSize);
    static_assert(v314_gen::CPdxRefDatabaseSlotLayout::kKnownExactSize == 16u);
    static_assert(v314_gen::CPdxRefDatabaseSlotLayout::kObjectOffset.bytes() == 0x08u);

    static_assert(v314_gen::CGalacticObjectLayout::kHandleOffset.bytes() == 0x08u);
    static_assert(v314_gen::CShipLayout::kHandleOffset.bytes() == 0x20u);        // shifted +8 B vs v4.6.2 (+0x18)
    static_assert(v314_gen::CFleetLayout::kHandleOffset.bytes() == 0x20u);       // shifted -16 B vs v4.6.2 (+0x30)
    static_assert(v314_gen::CCountryLayout::kHandleOffset.bytes() == 0x10u);     // shifted -16 B vs v4.6.2 (+0x20)
    static_assert(v314_gen::CCosmicStormLayout::kHandleOffset.bytes() == 0x10u); // shifted -16 B vs v4.6.2 (+0x20)
    static_assert(v314_gen::CShipDesignLayout::kHandleOffset.bytes() == 0x10u);

    static_assert(sizeof(::mts::sdk::PdxRef<::mts::sdk::CShipDesign>) == sizeof(uint32_t));
    static_assert(!std::is_convertible_v<::mts::sdk::PdxRef<::mts::sdk::CShipDesign>,
                                         ::mts::sdk::PdxRef<::mts::sdk::CShip>>);
    static_assert(!std::is_convertible_v<::mts::sdk::PdxRef<::mts::sdk::CShipDesign>,
                                         ::mts::sdk::PdxRef<::mts::sdk::CFleet>>);

    // 7B. Production resolver parity across all 6 v3.14 entities (with wrong-version decoy canaries!)
    auto stamp_decoy_handles = [](uint8_t* buf, size_t len) {
        std::memset(buf, 0, len);
        for (size_t off : {size_t(0x04u), size_t(0x08u), size_t(0x10u), size_t(0x18u), size_t(0x20u), size_t(0x30u)}) {
            if (off + sizeof(uint32_t) <= len) {
                *reinterpret_cast<uint32_t*>(buf + off) = 0xDEAD4620u;
            }
        }
    };

    // 1) CGalacticObject (+0x08) — sparse pool with interior nullptr + sentinel holes & slot recycling
    alignas(16) uint8_t null_gal[64], gal_slot5_gen1[64], gal_slot5_gen2[64], gal_slot47[64];
    stamp_decoy_handles(null_gal, sizeof(null_gal));
    stamp_decoy_handles(gal_slot5_gen1, sizeof(gal_slot5_gen1));
    stamp_decoy_handles(gal_slot5_gen2, sizeof(gal_slot5_gen2));
    stamp_decoy_handles(gal_slot47, sizeof(gal_slot47));
    *reinterpret_cast<uint32_t*>(null_gal + 0x08u)       = 0xFFFFFFFFu;
    *reinterpret_cast<uint32_t*>(gal_slot5_gen1 + 0x08u) = 0x02000005u;
    *reinterpret_cast<uint32_t*>(gal_slot5_gen2 + 0x08u) = 0x03000005u;
    *reinterpret_cast<uint32_t*>(gal_slot47 + 0x08u)     = 0x0700002Fu;

    MockV314RefDbPool gal_pool;
    gal_pool.init(64u, 47);
    gal_pool.put(2u, null_gal);        // interior null_sentinel hole
    gal_pool.put(5u, gal_slot5_gen1);  // active entity (gen 2)
    gal_pool.put(47u, gal_slot47);     // highest valid slot >> active count (2 active vs max_id=47)

    CHECK(mts::v314::v314_daily_test_resolve_galobj(gal_pool.hdr, null_gal, 0x02000005u) == gal_slot5_gen1,
          "v314_daily CGalacticObject (+0x08) resolves slot 5 gen 2");
    CHECK(mts::v314::v314_daily_test_resolve_galobj(gal_pool.hdr, null_gal, 0x0700002Fu) == gal_slot47,
          "v314_daily CGalacticObject (+0x08) resolves sparse highest valid slot 47 (active=2)");
    CHECK(mts::v314::v314_daily_test_resolve_galobj(gal_pool.hdr, null_gal, 0x01000003u) == null_gal,
          "v314_daily CGalacticObject interior nullptr hole at slot 3 returns null_gal");
    CHECK(mts::v314::v314_daily_test_resolve_galobj(gal_pool.hdr, null_gal, 0x01000002u) == null_gal,
          "v314_daily CGalacticObject interior null_sentinel hole at slot 2 rejects mismatched handle");
    CHECK(mts::v314::v314_daily_test_resolve_galobj(gal_pool.hdr, nullptr, 0xFFFFFFFFu) == nullptr,
          "v314_daily CGalacticObject 0xFFFFFFFF handle returns caller nullptr when null_obj==nullptr");
    CHECK(mts::v314::v314_daily_test_resolve_galobj(nullptr, null_gal, 0x02000005u) == null_gal,
          "v314_daily CGalacticObject nullptr pool returns null_gal");

    // Slot 5 destruction -> interior hole -> slot 5 reuse with gen 3 invalidates stale gen 2 handle
    gal_pool.put(5u, nullptr);
    CHECK(mts::v314::v314_daily_test_resolve_galobj(gal_pool.hdr, null_gal, 0x02000005u) == null_gal,
          "v314_daily destroyed slot 5 rejects old gen 2 handle");
    gal_pool.put(5u, gal_slot5_gen2);
    CHECK(mts::v314::v314_daily_test_resolve_galobj(gal_pool.hdr, null_gal, 0x02000005u) == null_gal &&
          mts::v314::v314_daily_test_resolve_galobj(gal_pool.hdr, null_gal, 0x03000005u) == gal_slot5_gen2,
          "v314_daily recycled slot 5 invalidates stale gen 2 handle and resolves new gen 3 handle");

    // 2) CShip (+0x20 in v3.14 vs +0x18 decoy in v4.6.2)
    alignas(16) uint8_t null_ship[64], ship_33[64];
    stamp_decoy_handles(null_ship, sizeof(null_ship));
    stamp_decoy_handles(ship_33, sizeof(ship_33));
    *reinterpret_cast<uint32_t*>(null_ship + 0x20u) = 0xFFFFFFFFu;
    *reinterpret_cast<uint32_t*>(ship_33 + 0x20u)   = 0x0B000021u; // +0x18 still holds 0xDEAD4620u!
    MockV314RefDbPool ship_pool;
    ship_pool.init(48u, 33);
    ship_pool.put(33u, ship_33);
    CHECK(mts::v314::v314_daily_test_resolve_ship(ship_pool.hdr, null_ship, 0x0B000021u) == ship_33 &&
          mts::v314::v314_daily_test_resolve_ship(ship_pool.hdr, null_ship, 0x0C000021u) == null_ship &&
          mts::v314::v314_daily_test_resolve_ship(ship_pool.hdr, null_ship, 0xDEAD4620u) == null_ship,
          "v314_daily CShip (+0x20 shifted vs v4.6.2 +0x18) resolves slot 33 and ignores +0x18 decoy");

    // 3) CFleet (+0x20 in v3.14 vs +0x30 decoy in v4.6.2) — tested in BOTH opt_v314_daily AND opt_v314_micro!
    alignas(16) uint8_t null_fleet[64], fleet_19[64];
    stamp_decoy_handles(null_fleet, sizeof(null_fleet));
    stamp_decoy_handles(fleet_19, sizeof(fleet_19));
    *reinterpret_cast<uint32_t*>(null_fleet + 0x20u) = 0xFFFFFFFFu;
    *reinterpret_cast<uint32_t*>(fleet_19 + 0x20u)   = 0x04000013u; // +0x30 still holds 0xDEAD4620u!
    MockV314RefDbPool fleet_pool;
    fleet_pool.init(32u, 19);
    fleet_pool.put(19u, fleet_19);
    CHECK(mts::v314::v314_daily_test_resolve_fleet(fleet_pool.hdr, null_fleet, 0x04000013u) == fleet_19 &&
          mts::v314::v314_daily_test_resolve_fleet(fleet_pool.hdr, null_fleet, 0x05000013u) == null_fleet,
          "v314_daily CFleet (+0x20 shifted vs v4.6.2 +0x30) resolves slot 19 and ignores +0x30 decoy");
    CHECK(mts::v314::v314_micro_test_resolve_fleet(fleet_pool.hdr, null_fleet, 0x04000013u) == fleet_19 &&
          mts::v314::v314_micro_test_resolve_fleet(fleet_pool.hdr, null_fleet, 0x05000013u) == null_fleet,
          "v314_micro CFleet (+0x20 shifted vs v4.6.2 +0x30) resolves slot 19 and ignores +0x30 decoy");

    // 4) CCountry (+0x10 in v3.14 vs +0x20 decoy in v4.6.2)
    alignas(16) uint8_t null_country[64], country_14[64];
    stamp_decoy_handles(null_country, sizeof(null_country));
    stamp_decoy_handles(country_14, sizeof(country_14));
    *reinterpret_cast<uint32_t*>(null_country + 0x10u) = 0xFFFFFFFFu;
    *reinterpret_cast<uint32_t*>(country_14 + 0x10u)   = 0x0100000Eu; // +0x20 still holds 0xDEAD4620u!
    MockV314RefDbPool country_pool;
    country_pool.init(24u, 14);
    country_pool.put(14u, country_14);
    CHECK(mts::v314::v314_daily_test_resolve_country(country_pool.hdr, null_country, 0x0100000Eu) == country_14 &&
          mts::v314::v314_daily_test_resolve_country(country_pool.hdr, null_country, 0x0200000Eu) == null_country,
          "v314_daily CCountry (+0x10 shifted vs v4.6.2 +0x20) resolves slot 14 and ignores +0x20 decoy");

    // 5) CCosmicStorm (+0x10 in v3.14 vs +0x20 decoy in v4.6.2; pool 0x02c11850 aliased kStarbasePoolPtr)
    alignas(16) uint8_t null_storm[64], storm_9[64];
    stamp_decoy_handles(null_storm, sizeof(null_storm));
    stamp_decoy_handles(storm_9, sizeof(storm_9));
    *reinterpret_cast<uint32_t*>(null_storm + 0x10u) = 0xFFFFFFFFu;
    *reinterpret_cast<uint32_t*>(storm_9 + 0x10u)    = 0x06000009u; // +0x20 still holds 0xDEAD4620u!
    MockV314RefDbPool storm_pool;
    storm_pool.init(16u, 9);
    storm_pool.put(9u, storm_9);
    CHECK(mts::v314::v314_daily_test_resolve_cosmic_storm(storm_pool.hdr, null_storm, 0x06000009u) == storm_9 &&
          mts::v314::v314_daily_test_resolve_cosmic_storm(storm_pool.hdr, null_storm, 0x07000009u) == null_storm,
          "v314_daily CCosmicStorm (+0x10 shifted vs v4.6.2 +0x20) resolves slot 9 and ignores +0x20 decoy");

    // 6) CShipDesign (+0x10 in opt_v314_micro)
    alignas(16) uint8_t null_design[64], design_22[64];
    stamp_decoy_handles(null_design, sizeof(null_design));
    stamp_decoy_handles(design_22, sizeof(design_22));
    *reinterpret_cast<uint32_t*>(null_design + 0x10u) = 0xFFFFFFFFu;
    *reinterpret_cast<uint32_t*>(design_22 + 0x10u)   = 0x08000016u;
    MockV314RefDbPool design_pool;
    design_pool.init(32u, 22);
    design_pool.put(22u, design_22);
    CHECK(mts::v314::v314_micro_test_resolve_ship_design(design_pool.hdr, null_design, 0x08000016u) == design_22 &&
          mts::v314::v314_micro_test_resolve_ship_design(design_pool.hdr, null_design, 0x09000016u) == null_design,
          "v314_micro CShipDesign (+0x10) resolves slot 22 and rejects mismatched generation");

    // 7C. PAGE_NOACCESS OOB short-circuit & empty-pool (capacity=0, max_id=-1) safety
    //     Page 0 (RW): 2-slot table ending at +4096 -> Page 1 (+4096, PAGE_NOACCESS)
    //     Page 2 (RW): 20-byte CShipDesign prefix ending at +12288 -> Page 3 (+12288, PAGE_NOACCESS)
    uint8_t* guard_region = static_cast<uint8_t*>(VirtualAlloc(nullptr, 16384u, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
    CHECK(guard_region != nullptr, "Allocated 4-page VirtualAlloc region for PAGE_NOACCESS boundary checks");
    if (guard_region) {
        DWORD old_prot1 = 0, old_prot3 = 0;
        const bool prot_ok =
            (VirtualProtect(guard_region + 4096u,  4096u, PAGE_NOACCESS, &old_prot1) != 0) &&
            (VirtualProtect(guard_region + 12288u, 4096u, PAGE_NOACCESS, &old_prot3) != 0);
        CHECK(prot_ok, "Armed PAGE_NOACCESS guard pages at +4096 and +12288");
        if (prot_ok) {
            uint8_t* slots_at_edge  = guard_region + 4096u - 32u;
            uint8_t* design_at_edge = guard_region + 12288u - 20u;
            std::memset(slots_at_edge, 0, 32u);
            std::memset(design_at_edge, 0, 20u);
            *reinterpret_cast<uint32_t*>(design_at_edge + 0x10u) = 0x01000001u;
            *reinterpret_cast<void**>(slots_at_edge + 1u * 16u + 0x08u) = design_at_edge;

            alignas(16) uint8_t edge_hdr[64] = {};
            *reinterpret_cast<uint8_t**>(edge_hdr + 0x18u) = slots_at_edge;
            *reinterpret_cast<uint32_t*>(edge_hdr + 0x20u) = 2u;
            *reinterpret_cast<int32_t*>(edge_hdr + 0x24u)  = 1;

            CHECK(mts::v314::v314_micro_test_resolve_ship_design(edge_hdr, null_design, 0x01000001u) == design_at_edge,
                  "PAGE_NOACCESS edge: in-bounds slot 1 resolves 20B CShipDesign prefix without reading past +0x14");
            CHECK(mts::v314::v314_micro_test_resolve_ship_design(edge_hdr, null_design, 0x01000002u) == null_design,
                  "PAGE_NOACCESS edge: idx == capacity (2) short-circuits before touching unmapped slot 2");
            CHECK(mts::v314::v314_micro_test_resolve_ship_design(edge_hdr, null_design, 0xFFFFFFFFu) == null_design,
                  "PAGE_NOACCESS edge: 0xFFFFFFFFu short-circuits before touching unmapped memory");

            // Empty pool (capacity == 0, max_id == -1) with slots pointing directly at PAGE_NOACCESS!
            alignas(16) uint8_t empty_noaccess_hdr[64] = {};
            *reinterpret_cast<uint8_t**>(empty_noaccess_hdr + 0x18u) = guard_region + 4096u;
            *reinterpret_cast<uint32_t*>(empty_noaccess_hdr + 0x20u) = 0u;
            *reinterpret_cast<int32_t*>(empty_noaccess_hdr + 0x24u)  = -1;
            CHECK(mts::v314::v314_daily_test_resolve_galobj(empty_noaccess_hdr, null_gal, 0u) == null_gal &&
                  mts::v314::v314_micro_test_resolve_fleet(empty_noaccess_hdr, null_fleet, 0u) == null_fleet,
                  "PAGE_NOACCESS edge: empty pool (capacity=0, max_id=-1) never dereferences slots pointer");
        }
        VirtualFree(guard_region, 0, MEM_RELEASE);
    }

    // 7D. Production run_live_sector_bfs sparse pool (max_id=91 >> active num_sys=4) & empty pool (max_id=-1)
    constexpr size_t kMockV314ImageSize = 0x03011000u;
    uint8_t* mock_pe = static_cast<uint8_t*>(VirtualAlloc(nullptr, kMockV314ImageSize, MEM_RESERVE, PAGE_NOACCESS));
    CHECK(mock_pe != nullptr, "Reserved sparse 0x03011000-byte mock v3.14 PE image for run_live_sector_bfs");
    if (mock_pe) {
        auto commit_rva = [&](uint32_t rva) -> bool {
            const uintptr_t page = (reinterpret_cast<uintptr_t>(mock_pe) + rva) & ~uintptr_t{0xFFFu};
            return VirtualAlloc(reinterpret_cast<void*>(page), 0x2000u, MEM_COMMIT, PAGE_READWRITE) != nullptr;
        };
        const uint32_t rvas[] = {
            mts::v314::daily_rva::kGameStatePtr,
            mts::v314::daily_rva::kGalObjPoolPtr,
            mts::v314::daily_rva::kNullGalObjPtr,
            mts::v314::daily_rva::kGlobalHopValuesPtr,
            mts::v314::daily_rva::kGlobalHopRowOffPtr,
            mts::v314::daily_rva::kGlobalHopRowOffSize,
        };
        bool ok_commit = true;
        for (uint32_t r : rvas) {
            if (!commit_rva(r)) ok_commit = false;
        }
        CHECK(ok_commit, "Committed mock v3.14 PE globals for run_live_sector_bfs");
        if (ok_commit) {
            std::vector<uint8_t> gs(0x900u, 0u);
            std::vector<uint8_t> sys_src_85(0xD00u, 0u), sys_mid_1(0xD00u, 0u), sys_dst_3(0xD00u, 0u);
            std::vector<uint8_t> sys_oob_100(0xD00u, 0u), sys_null_sentinel(0xD00u, 0u);
            alignas(16) uint8_t  sector_obj[32] = {};

            constexpr uint32_t kCountryH = 0x01000007u;
            constexpr uint32_t kSectorH  = 0x01000002u;
            *reinterpret_cast<uint32_t*>(sector_obj + mts::v314::daily_rva::kSectorHandleOff) = kSectorH;

            auto init_sys = [&](std::vector<uint8_t>& s, uint32_t h, uint32_t owner_h, uint32_t sec_h) {
                std::memset(s.data(), 0, s.size());
                *reinterpret_cast<uint32_t*>(s.data() + mts::v314::daily_rva::kGalObjHandleOff)      = h;
                *reinterpret_cast<uint32_t*>(s.data() + mts::v314::daily_rva::kGalObjOwnerHandleOff) = owner_h;
                *reinterpret_cast<uint32_t*>(s.data() + mts::v314::daily_rva::kGalObjSectorOff)      = sec_h;
            };
            init_sys(sys_null_sentinel, 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu);
            init_sys(sys_src_85,        0x03000055u, kCountryH,   kSectorH); // slot 85 >> active num_sys=4!
            init_sys(sys_mid_1,         0x04000001u, kCountryH,   kSectorH); // slot 1
            init_sys(sys_dst_3,         0x09000003u, kCountryH,   kSectorH); // slot 3
            init_sys(sys_oob_100,       0x02000064u, kCountryH,   kSectorH); // slot 100 > max_id=91 (but < cap=128)

            // Hyperlane adjacency (0x20 stride, +0x08 uint32 target handle):
            // sys_src_85 has edge 0 -> stale handle 0x99000002u (interior hole slot 2 -> null_sentinel, skipped)
            // and edge 1 -> sys_mid_1 (0x04000001u); sys_mid_1 has edge 0 -> sys_dst_3 (0x09000003u).
            std::vector<uint8_t> hl_src(2u * mts::v314::daily_rva::kHyperlaneStride, 0u);
            *reinterpret_cast<uint32_t*>(hl_src.data() + 0u * 0x20u + 0x08u) = 0x99000002u;
            *reinterpret_cast<uint32_t*>(hl_src.data() + 1u * 0x20u + 0x08u) = 0x04000001u;
            *reinterpret_cast<uint8_t**>(sys_src_85.data() + mts::v314::daily_rva::kGalObjHyperlanesDataOff) = hl_src.data();
            *reinterpret_cast<int32_t*>(sys_src_85.data() + mts::v314::daily_rva::kGalObjHyperlanesCountOff) = 2;

            std::vector<uint8_t> hl_mid(1u * mts::v314::daily_rva::kHyperlaneStride, 0u);
            *reinterpret_cast<uint32_t*>(hl_mid.data() + 0u * 0x20u + 0x08u) = 0x09000003u;
            *reinterpret_cast<uint8_t**>(sys_mid_1.data() + mts::v314::daily_rva::kGalObjHyperlanesDataOff) = hl_mid.data();
            *reinterpret_cast<int32_t*>(sys_mid_1.data() + mts::v314::daily_rva::kGalObjHyperlanesCountOff) = 1;

            // Active num_sys = 4, while sparse gal_pool has capacity = 128, max_id = 91 (88 interior holes!)
            *reinterpret_cast<int32_t*>(gs.data() + mts::v314::daily_rva::kGameStateActGalCountOff) = 4;

            MockV314RefDbPool sparse_gal_pool;
            sparse_gal_pool.init(128u, 91);
            sparse_gal_pool.put(1u,  sys_mid_1.data());
            sparse_gal_pool.put(2u,  sys_null_sentinel.data()); // interior sentinel hole
            sparse_gal_pool.put(3u,  sys_dst_3.data());
            sparse_gal_pool.put(85u, sys_src_85.data());        // sparse high slot >> num_sys=4

            *reinterpret_cast<void**>(mock_pe + mts::v314::daily_rva::kGameStatePtr)          = gs.data();
            *reinterpret_cast<void**>(mock_pe + mts::v314::daily_rva::kGalObjPoolPtr)         = sparse_gal_pool.hdr;
            *reinterpret_cast<void**>(mock_pe + mts::v314::daily_rva::kNullGalObjPtr)         = sys_null_sentinel.data();
            *reinterpret_cast<void**>(mock_pe + mts::v314::daily_rva::kGlobalHopValuesPtr)    = nullptr;
            *reinterpret_cast<void**>(mock_pe + mts::v314::daily_rva::kGlobalHopRowOffPtr)    = nullptr;
            *reinterpret_cast<int32_t*>(mock_pe + mts::v314::daily_rva::kGlobalHopRowOffSize) = 0;

            void*    p_sec    = sector_obj;
            uint16_t max_jmp  = 8u;
            uint16_t err_out  = 0x4242u;
            const uint16_t hops_sparse = mts::v314::v314_daily_test_invoke_live_sector_bfs(
                reinterpret_cast<uintptr_t>(mock_pe),
                sys_src_85.data(), sys_dst_3.data(), &err_out,
                &kCountryH, &p_sec, &max_jmp, false);
            CHECK(hops_sparse == 2u && err_out == 0x4242u,
                  "run_live_sector_bfs: sparse src slot 85 >> active num_sys=4 traverses 85->1->3 in 2 hops via max_id+1=92");

            // Slot 100 >= max_id + 1 (92) despite < capacity (128) must be rejected by pool_bound = min(cap, max_id+1)
            uint16_t err_oob = 0u;
            const uint16_t hops_oob = mts::v314::v314_daily_test_invoke_live_sector_bfs(
                reinterpret_cast<uintptr_t>(mock_pe),
                sys_oob_100.data(), sys_dst_3.data(), &err_oob,
                &kCountryH, &p_sec, &max_jmp, false);
            CHECK(hops_oob == 0xFFFFu && err_oob == 0xFFFFu,
                  "run_live_sector_bfs: slot 100 >= max_id+1 (92) clamped by signed max_id despite capacity=128");

            // Empty pool (capacity == 0, max_id == -1, num_sys == 0) aborts cleanly
            MockV314RefDbPool empty_gal_pool;
            empty_gal_pool.init(0u, -1, false);
            *reinterpret_cast<int32_t*>(gs.data() + mts::v314::daily_rva::kGameStateActGalCountOff) = 0;
            *reinterpret_cast<void**>(mock_pe + mts::v314::daily_rva::kGalObjPoolPtr)               = empty_gal_pool.hdr;
            uint16_t err_empty = 0u;
            const uint16_t hops_empty = mts::v314::v314_daily_test_invoke_live_sector_bfs(
                reinterpret_cast<uintptr_t>(mock_pe),
                sys_mid_1.data(), sys_dst_3.data(), &err_empty,
                &kCountryH, &p_sec, &max_jmp, true);
            CHECK(hops_empty == 0xFFFFu && err_empty == 0xFFFFu,
                  "run_live_sector_bfs: empty pool (capacity=0, max_id=-1) returns 0xFFFF cleanly");
        }
        VirtualFree(mock_pe, 0, MEM_RELEASE);
    }
}

} // namespace

int main() {
    std::printf("=== MultiThreadStellaris v3.14 (b9c5) opt_v314_daily & opt_v314_micro Test Suite ===\n");
    test_pe_signatures_pdata_and_collisions();
    test_modifier_avx2_clamp_and_scale();
    test_global_hop_and_sector_bfs_parity();
    test_ship_kinematics_copy_and_sync();
    test_noncombat_hangar_regen();
    test_module_contract_and_live_detour();
    test_phase2d_v314_sdk_sparse_pools_and_live_bfs();

    std::printf("\n=== SUMMARY: %d passed, %d failed ===\n", g_pass, g_fail);
    return (g_fail == 0) ? 0 : 1;
}
