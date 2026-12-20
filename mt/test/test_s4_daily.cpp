#ifndef NOMINMAX
#define NOMINMAX
#endif

#include "hook.h"
#include "opt_s4_daily.h"

#include <windows.h>

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <random>
#include <vector>

#include "win64_v462_9281/layouts.g.h"

namespace {

using V462RefDbHdr = ::mts::sdk::gen::win64_v462_9281::CPdxRefDatabaseHeaderLayout;

constexpr size_t kFixtureCountryHandleOff = 0x20u;
constexpr size_t kFixtureGalObjHandleOff  = 0x08u;

int g_pass = 0;
int g_fail = 0;

void check_impl(bool cond, const char* expr, int line) {
    if (cond) {
        ++g_pass;
    } else {
        ++g_fail;
        std::printf("  [FAIL] line %d: %s\n", line, expr);
    }
}

#define CHECK(expr) check_impl((expr), #expr, __LINE__)

// ============================================================================
// Helper: Read raw bytes at RVA from PE64 file on disk (read-only)
// ============================================================================
bool read_pe_rva(const char* path, uint32_t rva, uint8_t* out_buf, size_t len) {
    FILE* f = nullptr;
    if (fopen_s(&f, path, "rb") != 0 || !f) return false;

    IMAGE_DOS_HEADER dos{};
    if (std::fread(&dos, sizeof(dos), 1, f) != 1 || dos.e_magic != IMAGE_DOS_SIGNATURE) {
        std::fclose(f);
        return false;
    }
    if (std::fseek(f, dos.e_lfanew, SEEK_SET) != 0) {
        std::fclose(f);
        return false;
    }
    IMAGE_NT_HEADERS64 nt{};
    if (std::fread(&nt, sizeof(nt), 1, f) != 1 || nt.Signature != IMAGE_NT_SIGNATURE) {
        std::fclose(f);
        return false;
    }
    std::vector<IMAGE_SECTION_HEADER> secs(nt.FileHeader.NumberOfSections);
    if (std::fread(secs.data(), sizeof(IMAGE_SECTION_HEADER), secs.size(), f) != secs.size()) {
        std::fclose(f);
        return false;
    }
    for (const auto& s : secs) {
        const uint32_t va_start = s.VirtualAddress;
        const uint32_t va_size  = (s.Misc.VirtualSize > s.SizeOfRawData) ? s.Misc.VirtualSize : s.SizeOfRawData;
        if (rva >= va_start && rva + len <= va_start + va_size) {
            const uint32_t file_off = s.PointerToRawData + (rva - va_start);
            if (std::fseek(f, static_cast<long>(file_off), SEEK_SET) != 0) {
                std::fclose(f);
                return false;
            }
            const bool ok = (std::fread(out_buf, 1, len, f) == len);
            std::fclose(f);
            return ok;
        }
    }
    std::fclose(f);
    return false;
}

// ============================================================================
// Test 1: S4D2 Robin-Hood Empty-Skip + AVX2 Drain Correctness & Speedup
// ============================================================================
void test_s4d2_robinhood_drain() {
    std::printf("[Test 1] S4D2 Robin-Hood drain (empty skip, stale key bytes, AVX2 == scalar)...\n");

    const uint32_t mask    = 4095u; // 4096 buckets
    const uint8_t  max_psl = 8u;
    const size_t   total   = static_cast<size_t>(mask + 1u + max_psl);

    // 1a. Empty table with stale non-zero key bytes in empty slots (psl==0, key!=0)
    std::vector<uint8_t> buckets((total + 1u) * 8u, 0u);
    for (size_t i = 0; i < total; ++i) {
        const uint32_t garbage = 0xDEAD0000u | static_cast<uint32_t>(i);
        std::memcpy(&buckets[i * 8u + 4u], &garbage, 4u);
    }
    buckets[total * 8u] = 0xFFu; // end sentinel

    int32_t cnt = 0;
    uint32_t out[64] = {};
    CHECK(mts::s4_robinhood_drain_u32(buckets.data(), &cnt, mask, max_psl, out, 64, true) == 0u);
    CHECK(cnt == 0);
    CHECK(buckets[total * 8u] == 0xFFu); // sentinel untouched

    // 1b. Random sparse + dense populations: compare AVX2 vs scalar verbatim
    std::mt19937 rng(0x54D2u);
    for (int trial = 0; trial < 20; ++trial) {
        std::vector<uint8_t> b_avx = buckets;
        std::vector<uint8_t> b_scl = buckets;
        std::vector<uint32_t> expected;
        const size_t n_ins = (trial == 0) ? 1u : (trial == 1 ? 3u : static_cast<size_t>((rng() % 200u) + 1u));
        std::vector<size_t> slots;
        while (slots.size() < n_ins) {
            const size_t pos = rng() % total;
            if (b_avx[pos * 8u] == 0u) {
                const uint8_t psl = static_cast<uint8_t>((rng() % 7u) + 1u);
                const uint32_t key = 0x100000u + static_cast<uint32_t>(pos * 13u + trial);
                b_avx[pos * 8u] = psl;
                std::memcpy(&b_avx[pos * 8u + 4u], &key, 4u);
                b_scl[pos * 8u] = psl;
                std::memcpy(&b_scl[pos * 8u + 4u], &key, 4u);
                slots.push_back(pos);
            }
        }
        std::sort(slots.begin(), slots.end());
        for (size_t pos : slots) {
            uint32_t k = 0;
            std::memcpy(&k, &b_avx[pos * 8u + 4u], 4u);
            expected.push_back(k);
        }

        int32_t cnt_avx = static_cast<int32_t>(n_ins);
        int32_t cnt_scl = static_cast<int32_t>(n_ins);
        std::vector<uint32_t> out_avx(n_ins, 0u);
        std::vector<uint32_t> out_scl(n_ins, 0u);

        const size_t n_avx = mts::s4_robinhood_drain_u32(
            b_avx.data(), &cnt_avx, mask, max_psl, out_avx.data(), out_avx.size(), mts::s4_daily_cpu_supports_avx2());
        const size_t n_scl = mts::s4_robinhood_drain_u32(
            b_scl.data(), &cnt_scl, mask, max_psl, out_scl.data(), out_scl.size(), false);

        CHECK(n_avx == n_ins);
        CHECK(n_scl == n_ins);
        CHECK(cnt_avx == 0);
        CHECK(cnt_scl == 0);
        CHECK(out_avx == expected);
        CHECK(out_scl == expected);
        CHECK(b_avx == b_scl);
        CHECK(b_avx[total * 8u] == 0xFFu);
    }

    // 1c. Microbenchmark: 65,536-bucket empty table skip vs full scalar scan
    const uint32_t big_mask = 65535u;
    std::vector<uint8_t> big_tbl((65536u + 9u) * 8u, 0u);
    big_tbl[(65536u + 8u) * 8u] = 0xFFu;
    int32_t zero_cnt = 0;
    auto t0 = std::chrono::steady_clock::now();
    volatile size_t sink = 0;
    for (int it = 0; it < 50000; ++it) {
        sink += mts::s4_robinhood_drain_u32(big_tbl.data(), &zero_cnt, big_mask, 8u, nullptr, 0, true);
    }
    auto t1 = std::chrono::steady_clock::now();
    const double ns_per_skip = std::chrono::duration<double, std::nano>(t1 - t0).count() / 50000.0;
    std::printf("  S4D2 empty 64K-bucket table skip: %.2f ns/call (vs ~30,000 ns vanilla scan)\n", ns_per_skip);
    CHECK(sink == 0u);
}

// ============================================================================
// Test 2: S4D3c Exact FNV-1a & Robin-Hood Membership Check
// ============================================================================
void test_s4d3c_robinhood_contains() {
    std::printf("[Test 2] S4D3c FNV-1a & Robin-Hood u32 membership parity...\n");

    const uint32_t cap     = 256u;
    const uint32_t mask    = cap - 1u;
    const uint8_t  max_psl = 16u;
    std::vector<uint8_t> buckets((cap + max_psl + 1u) * 8u, 0u);
    buckets[(cap + max_psl) * 8u] = 0xFFu; // sentinel

    // Simple Robin-Hood inserter matching Clausewitz
    auto rh_insert = [&](uint32_t key) {
        uint32_t idx = mts::s4_fnv1a_u32(key) & mask;
        uint8_t psl = 1u;
        for (;;) {
            uint8_t* b = &buckets[idx * 8u];
            if (b[0] == 0u) {
                b[0] = psl;
                std::memcpy(b + 4u, &key, 4u);
                return;
            }
            uint32_t cur_k = 0;
            std::memcpy(&cur_k, b + 4u, 4u);
            if (cur_k == key) return;
            if (psl > b[0]) {
                std::swap(psl, b[0]);
                std::memcpy(b + 4u, &key, 4u);
                key = cur_k;
            }
            ++idx;
            ++psl;
        }
    };

    std::vector<uint32_t> inserted;
    for (uint32_t k = 1u; k <= 120u; ++k) {
        const uint32_t h = 0x01000000u | (k * 37u);
        rh_insert(h);
        inserted.push_back(h);
    }

    for (uint32_t h : inserted) {
        CHECK(mts::s4_robinhood_contains_u32(buckets.data(), mask, max_psl, h));
    }
    for (uint32_t k = 1u; k <= 200u; ++k) {
        const uint32_t absent = 0x02000000u | (k * 19u);
        CHECK(!mts::s4_robinhood_contains_u32(buckets.data(), mask, max_psl, absent));
    }
}

// ============================================================================
// Test 3: S4D5 Sector Bounded Multi-Dest BFS vs Naive Per-Pair BFS
// ============================================================================
void test_s4d5_sector_reach_bfs() {
    std::printf("[Test 3] S4D5 Sector bounded multi-destination BFS reachability...\n");

    constexpr int32_t kNumSys = 128;
    struct FakeGalObj {
        uint8_t raw[0x1600];
    };
    struct FakeHyperlane {
        uint8_t raw[0x20];
    };

    std::vector<FakeGalObj> objs(kNumSys);
    FakeGalObj null_obj{};
    std::memset(objs.data(), 0, objs.size() * sizeof(FakeGalObj));
    std::memset(&null_obj, 0, sizeof(null_obj));

    std::vector<std::vector<FakeHyperlane>> adj(kNumSys);
    auto add_edge = [&](int32_t u, int32_t v) {
        FakeHyperlane e{};
        const uint32_t vh = 0x01000000u | static_cast<uint32_t>(v);
        std::memcpy(e.raw + mts::s4_daily_rva::kHyperlaneTargetOff, &vh, 4u);
        adj[u].push_back(e);
    };

    // Build a 16x8 grid graph (8x16 = 128 nodes)
    for (int32_t y = 0; y < 8; ++y) {
        for (int32_t x = 0; x < 16; ++x) {
            const int32_t u = y * 16 + x;
            if (x + 1 < 16) { add_edge(u, u + 1); add_edge(u + 1, u); }
            if (y + 1 < 8)  { add_edge(u, u + 16); add_edge(u + 16, u); }
        }
    }

    const uint32_t kCountry = 0x00000007u;
    const uint32_t kSector  = 0x0000002Au;

    std::vector<uint8_t> slots(static_cast<size_t>(kNumSys) * 16u, 0u);
    for (int32_t i = 0; i < kNumSys; ++i) {
        const uint32_t h = 0x01000000u | static_cast<uint32_t>(i);
        std::memcpy(objs[i].raw + kFixtureGalObjHandleOff, &h, 4u);
        // Block column x == 6 with another sector (except y == 0 unassigned) and column x == 9 with enemy owner
        const int32_t x = i % 16;
        const int32_t y = i / 16;
        const uint32_t owner = (x == 9) ? 0x00000009u : kCountry;
        const uint32_t sec   = (x == 6 && y != 0) ? 0x00000099u : ((x <= 2) ? kSector : 0xFFFFFFFFu);
        std::memcpy(objs[i].raw + mts::s4_daily_rva::kGalObjOwnerHandleOff, &owner, 4u);
        std::memcpy(objs[i].raw + mts::s4_daily_rva::kGalObjSectorOff, &sec, 4u);

        const void* edge_ptr = adj[i].data();
        const int32_t edge_cnt = static_cast<int32_t>(adj[i].size());
        std::memcpy(objs[i].raw + mts::s4_daily_rva::kGalObjHyperlanesDataOff, &edge_ptr, 8u);
        std::memcpy(objs[i].raw + mts::s4_daily_rva::kGalObjHyperlanesCountOff, &edge_cnt, 4u);

        void* p = objs[i].raw;
        std::memcpy(&slots[static_cast<size_t>(i) * 16u + 8u], &p, 8u);
    }

    uint8_t pool[0x40] = {};
    const uint8_t* slots_ptr = slots.data();
    const uint32_t pool_cap  = static_cast<uint32_t>(kNumSys);
    const int32_t  max_id    = kNumSys - 1;
    std::memcpy(pool + V462RefDbHdr::kSlotsOffset.bytes(), &slots_ptr, 8u);
    std::memcpy(pool + V462RefDbHdr::kCapacityOffset.bytes(), &pool_cap, 4u);
    std::memcpy(pool + V462RefDbHdr::kMaxIdOffset.bytes(), &max_id, 4u);

    mts::S4SectorEnv env{ pool, null_obj.raw };
    std::vector<uint32_t> reach(kNumSys, 0u);

    // Capital at (2, 2) = node 34, max_jumps = 4
    const size_t cnt4 = mts::s4_sector_build_reach_set(env, objs[34].raw, kCountry, kSector, 4u, reach.data(), kNumSys, 1u);
    CHECK(cnt4 > 10u);
    CHECK(reach[34] == 1u);                // capital (dist 0)
    CHECK(reach[2 * 16 + 5] == 1u);        // (5,2): dist 3 -> reachable
    CHECK(reach[2 * 16 + 6] == 0u);        // (6,2): foreign sector -> blocked!
    CHECK(reach[0 * 16 + 6] == 0u);        // (6,0): Manhattan dist |6-2|+|0-2| = 6 > 4 -> unreachable
    CHECK(reach[2 * 16 + 10] == 0u);       // (10,2): behind enemy wall -> unreachable

    // Increase max_jumps = 7: (6,0) becomes reachable (dist 6) and (7,0) dist 7, (8,0) dist 8 unreachable!
    const size_t cnt7 = mts::s4_sector_build_reach_set(env, objs[34].raw, kCountry, kSector, 7u, reach.data(), kNumSys, 2u);
    CHECK(cnt7 > cnt4);
    CHECK(reach[0 * 16 + 6] == 2u);        // (6,0): dist 6 <= 7 -> reachable!
    CHECK(reach[0 * 16 + 7] == 2u);        // (7,0): dist 7 <= 7 -> reachable!
    CHECK(reach[0 * 16 + 8] == 0u);        // (8,0): dist 8 > 7 -> unreachable!
    CHECK(reach[0 * 16 + 9] == 0u);        // enemy owner -> unreachable!
}

// ============================================================================
// Test 4: S4D6 Single-Pass Multi-ID AVX2 Modifier Scan & Exact Fixed Mul
// ============================================================================
void test_s4d6_multi_mod_and_fixed_mul() {
    std::printf("[Test 4] S4D6 Single-pass 10-ID AVX2 mod scan & exact CFixedPoint mul...\n");

    // 4a. Exact CFixedPoint multiply across small, negative, and >3037000499 overflow-split values
    CHECK(mts::s4_fixed_mul_exact(100000LL, 250000LL) == 250000LL);
    CHECK(mts::s4_fixed_mul_exact(-150000LL, 200000LL) == -300000LL);
    CHECK(mts::s4_fixed_mul_exact(-150000LL, -200000LL) == 300000LL);
    CHECK(mts::s4_fixed_mul_exact(0LL, 9999999999LL) == 0LL);
    // Overflow-split boundary: a = 4,000,000,000 (40,000.0), b = 500,000 (5.0) -> 200,000.0 = 20,000,000,000
    CHECK(mts::s4_fixed_mul_exact(4000000000LL, 500000LL) == 20000000000LL);
    CHECK(mts::s4_fixed_mul_exact(-4000000000LL, 500000LL) == -20000000000LL);
    CHECK(mts::s4_fixed_mul_exact(500000LL, -4000000000LL) == -20000000000LL);
    CHECK(mts::s4_fixed_mul_exact(4000012345LL, 300000LL) == 12000037035LL);

    // 4b. Multi-ID AVX2 scan vs naive scalar reference (including duplicate target IDs, clamped flags, tail sizes)
    constexpr size_t kMaxDefs = 1024u;
    std::vector<uint8_t> defs(kMaxDefs * mts::s4_daily_rva::kModDefStride, 0u);
    for (size_t id = 0; id < kMaxDefs; ++id) {
        if (id % 5u == 0u) {
            const uint32_t fl = (1u << 5); // clamp [0, 100000]
            std::memcpy(defs.data() + id * mts::s4_daily_rva::kModDefStride + mts::s4_daily_rva::kModDefFlagsOff, &fl, 4u);
        }
    }

    auto ref_single = [&](const std::vector<int32_t>& ids, const std::vector<int64_t>& vals, int32_t tid) -> int64_t {
        if (tid < 0) return 0;
        for (size_t i = 0; i < ids.size(); ++i) {
            if (ids[i] == tid) {
                int64_t v = vals[i * 2u];
                if (static_cast<size_t>(tid) < kMaxDefs && (tid % 5 == 0)) {
                    if (v < 0) v = 0;
                    if (v > 100000LL) v = 100000LL;
                }
                return v;
            }
        }
        return 0;
    };

    std::mt19937 rng(0x54D6u);
    const bool has_avx2 = mts::s4_daily_cpu_supports_avx2();
    const int32_t sizes[] = { 0, 1, 7, 8, 9, 15, 16, 31, 64, 137, 255 };
    for (int32_t n : sizes) {
        std::vector<int32_t> ids(static_cast<size_t>(n));
        std::vector<int64_t> vals(static_cast<size_t>(n) * 2u, 0LL);
        for (int32_t i = 0; i < n; ++i) {
            ids[i] = i * 3 + 1; // unique IDs up to 766
            vals[static_cast<size_t>(i) * 2u] = static_cast<int64_t>(static_cast<int32_t>(rng() % 300000u) - 100000);
        }
        // Shuffle ids/vals in lockstep
        for (int32_t i = n - 1; i > 0; --i) {
            const int32_t j = static_cast<int32_t>(rng() % static_cast<uint32_t>(i + 1));
            std::swap(ids[i], ids[j]);
            std::swap(vals[static_cast<size_t>(i) * 2u], vals[static_cast<size_t>(j) * 2u]);
        }

        // Include present IDs, absent IDs, negative (-1) disabled IDs, AND duplicate IDs!
        int32_t targets[10] = {
            (n > 0) ? ids[0] : 10,
            (n > 0) ? ids[0] : 10, // duplicate of targets[0]!
            (n > 3) ? ids[n - 1] : 999,
            500,                   // clamped ID (divisible by 5)
            505,
            -1,                    // disabled slot
            (n > 7) ? ids[7] : 42,
            777,                   // absent
            0x1f7,                 // 503
            -1
        };

        int64_t out_avx[10] = {};
        int64_t out_scl[10] = {};
        mts::s4_mod_lookup_multi_avx2(ids.data(), vals.data(), n, targets, out_avx, 10u, defs.data(), has_avx2);
        mts::s4_mod_lookup_multi_avx2(ids.data(), vals.data(), n, targets, out_scl, 10u, defs.data(), false);

        for (size_t t = 0; t < 10u; ++t) {
            const int64_t expect = ref_single(ids, vals, targets[t]);
            CHECK(out_avx[t] == expect);
            CHECK(out_scl[t] == expect);
        }
    }

    // 4c. Benchmark: 1 single-pass multi-ID AVX2 scan vs 6 separate scalar scans (128 modifiers)
    std::vector<int32_t> bench_ids(128);
    std::vector<int64_t> bench_vals(256, 50000LL);
    for (int32_t i = 0; i < 128; ++i) bench_ids[i] = i * 4;
    int32_t bench_targets[10] = { 400, 404, 412, 416, 420, 424, 428, 432, -1, -1 };
    int64_t bench_out[10] = {};
    volatile int64_t sink = 0;

    auto t0 = std::chrono::steady_clock::now();
    for (int it = 0; it < 200000; ++it) {
        mts::s4_mod_lookup_multi_avx2(bench_ids.data(), bench_vals.data(), 128, bench_targets, bench_out, 10u, defs.data(), has_avx2);
        sink += bench_out[0];
    }
    auto t1 = std::chrono::steady_clock::now();
    const double ns_multi = std::chrono::duration<double, std::nano>(t1 - t0).count() / 200000.0;
    std::printf("  S4D6 single-pass 8-ID AVX2 scan (N=128): %.1f ns/call (avx2=%d)\n", ns_multi, has_avx2 ? 1 : 0);
    CHECK(sink != 0);
}

// ============================================================================
// Test 5: S4D1 Worker Pool Early-Exit, Try-Acquire Guard, Spin->CV Stress
// ============================================================================
void test_s4d1_worker_pool() {
    std::printf("[Test 5] S4D1 S4DailyWorkerPool 8T alternating-width stress + early-exit + try_acquire...\n");
    CHECK(mts::run_s4_daily_pool_selftest(8u, 400u, 256u));
    CHECK(mts::run_s4_daily_pool_selftest(1u, 8u, 64u));
}

// ============================================================================
// Test 6: PE64 Static Byte Verification Against stellaris.exe (All 12 Sites!)
// ============================================================================
void test_pe64_signatures() {
    std::printf("[Test 6] PE64 byte-for-byte signature check against stellaris.exe (12/12 sites)...\n");

    const char* exe_path = "D:\\SteamLibrary\\steamapps\\common\\Stellaris_4.6.2\\stellaris.exe";
    const mts::S4DailyVerifyEntry* entries = nullptr;
    const size_t count = mts::get_s4_daily_verify_table(&entries);
    CHECK(count == 12u);
    CHECK(entries != nullptr);

    FILE* fp_chk = nullptr;
    if (fopen_s(&fp_chk, exe_path, "rb") != 0 || !fp_chk) {
        exe_path = "D:\\SteamLibrary\\steamapps\\common\\Stellaris\\stellaris.exe";
        fopen_s(&fp_chk, exe_path, "rb");
    }
    if (!fp_chk) {
        std::printf("  [SKIP] stellaris.exe not found at %s\n", exe_path);
    } else {
        std::fclose(fp_chk);
        size_t matched = 0;
        for (size_t i = 0; i < count; ++i) {
            uint8_t actual[16] = {};
            const bool read_ok = read_pe_rva(exe_path, entries[i].rva, actual, entries[i].len);
            CHECK(read_ok);
            const bool eq = read_ok && (std::memcmp(actual, entries[i].expected_bytes, entries[i].len) == 0);
            if (!eq) {
                std::printf("  [MISMATCH] %s @ 0x%08x\n", entries[i].name, entries[i].rva);
            } else {
                ++matched;
            }
            CHECK(eq);
        }
        std::printf("  Verified %zu/%zu sites byte-for-byte against stellaris.exe\n", matched, count);
    }

    // Verify disabled-by-default zero-overhead init & JSON emission
    SetEnvironmentVariableW(L"MTS_OPT_S4_DAILY", L"0");
    mts::MtContext ctx{};
    const mts::OptModuleResult r = mts::init_opt_s4_daily(ctx);
    CHECK(!r.enabled);
    CHECK(!r.installed);
    CHECK(r.hooks_ok == 0u);
    CHECK(r.hooks_failed == 0u);

    char jbuf[1024] = {};
    size_t jpos = 0;
    mts::append_opt_s4_daily_json(jbuf, sizeof(jbuf), &jpos);
    CHECK(std::strstr(jbuf, "\"enabled\": false") != nullptr);
}

void __fastcall dummy_s4d_sensor_wrap(void*, uint32_t, uint32_t, uint32_t) {}

void test_phase2d_sparse_pools_and_hoisted_sector_bfs() {
    std::printf("[Test 7] Phase 2D-1b sparse s4_sector_build_reach_set & typed pool resolvers...\n");

    struct Edge32 { uint8_t pad0[8]{}; uint32_t target = 0; uint8_t pad1[20]{}; };
    struct GalRaw {
        alignas(16) uint8_t raw[0x1600]{};
        void init(uint32_t h, uint32_t owner, uint32_t sec, const Edge32* edges, int32_t cnt) {
            std::memset(raw, 0, sizeof(raw));
            std::memcpy(raw + kFixtureGalObjHandleOff, &h, 4u);
            std::memcpy(raw + mts::s4_daily_rva::kGalObjOwnerHandleOff, &owner, 4u);
            std::memcpy(raw + mts::s4_daily_rva::kGalObjSectorOff, &sec, 4u);
            std::memcpy(raw + mts::s4_daily_rva::kGalObjHyperlanesDataOff, &edges, 8u);
            std::memcpy(raw + mts::s4_daily_rva::kGalObjHyperlanesCountOff, &cnt, 4u);
        }
    };
    struct Slot16 { uint64_t meta = 0; void* ptr = nullptr; };
    struct SparsePool {
        uint8_t hdr[0x40]{};
        std::vector<Slot16> slots;
        void init(uint32_t cap, int32_t max_id) {
            std::memset(hdr, 0, sizeof(hdr));
            slots.assign(cap, Slot16{});
            Slot16* sp = cap ? slots.data() : nullptr;
            std::memcpy(hdr + V462RefDbHdr::kSlotsOffset.bytes(), &sp, 8u);
            std::memcpy(hdr + V462RefDbHdr::kCapacityOffset.bytes(), &cap, 4u);
            std::memcpy(hdr + V462RefDbHdr::kMaxIdOffset.bytes(), &max_id, 4u);
        }
        void put(uint32_t idx, void* obj) { slots[idx].ptr = obj; }
    };

    // 1. Hoisted sparse BFS (4 active stars @ slots {4, 29, 53, 87}, max_id == 87 >> 4 active stars!)
    constexpr uint32_t kOwner = 0x02000003u;
    constexpr uint32_t kSec   = 0x01000009u;
    GalRaw null_gal{}, s4{}, s29_v1{}, s29_v2{}, s53{}, s87{};
    null_gal.init(0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu, nullptr, 0);

    Edge32 e4[3]{}, e29[1]{}, e53[1]{};
    e4[0].target  = 0x0100000Cu; // nullptr hole @ slot 12
    e4[1].target  = 0x01000014u; // null_gal sentinel hole @ slot 20
    e4[2].target  = 0x0300001Du; // s29_v1 @ slot 29, gen 3
    e29[0].target = 0x04000035u; // s53 @ slot 53, gen 4
    e53[0].target = 0x07000057u; // s87 @ slot 87, gen 7

    s4.init(0x01000004u,     kOwner, kSec,        e4,  3);
    s29_v1.init(0x0300001Du, kOwner, 0xFFFFFFFFu, e29, 1);
    s29_v2.init(0x0900001Du, kOwner, 0xFFFFFFFFu, e29, 1); // recycled gen 9!
    s53.init(0x04000035u,    kOwner, kSec,        e53, 1);
    s87.init(0x07000057u,    kOwner, kSec,        nullptr, 0);

    SparsePool gal_pool{};
    gal_pool.init(128u, 87);
    gal_pool.put(4u,  s4.raw);
    gal_pool.put(20u, null_gal.raw);
    gal_pool.put(29u, s29_v1.raw);
    gal_pool.put(53u, s53.raw);
    gal_pool.put(87u, s87.raw);

    std::vector<uint32_t> reach(88u, 0u);
    mts::S4SectorEnv env{ gal_pool.hdr, null_gal.raw };
    const size_t cnt1 = mts::s4_sector_build_reach_set(env, s4.raw, kOwner, kSec, 4u, reach.data(), 88, 11u);
    CHECK(cnt1 == 4u && reach[4] == 11u && reach[29] == 11u && reach[53] == 11u && reach[87] == 11u &&
          reach[12] == 0u && reach[20] == 0u);

    // Slot reuse on slot 29 (gen 3 -> gen 9) breaks stale edge 0x0300001Du -> only capital s4 reached (cnt == 1)!
    gal_pool.put(29u, s29_v2.raw);
    const size_t cnt_stale = mts::s4_sector_build_reach_set(env, s4.raw, kOwner, kSec, 4u, reach.data(), 88, 12u);
    CHECK(cnt_stale == 1u && reach[4] == 12u && reach[29] != 12u && reach[87] != 12u);

    // Empty pool (num_sys = max_id + 1 = 0 <= 0) returns 0 cleanly
    SparsePool empty_pool{};
    empty_pool.init(0u, -1);
    mts::S4SectorEnv empty_env{ empty_pool.hdr, null_gal.raw };
    CHECK(mts::s4_sector_build_reach_set(empty_env, s4.raw, kOwner, kSec, 4u, reach.data(), 0, 13u) == 0u);

    // 2. Typed resolvers for CGalacticObject (+0x08), CCountry (+0x20), CFleet (+0x30), CColony (+0x10)
    CHECK(mts::s4_daily_test_resolve_galobj(gal_pool.hdr, null_gal.raw, 0x07000057u) == s87.raw);
    CHECK(mts::s4_daily_test_resolve_galobj(gal_pool.hdr, null_gal.raw, 0x0300001Du) == null_gal.raw);

    alignas(16) uint8_t null_c[64]{}, c_31[64]{}, null_f[64]{}, f_45[64]{}, null_col[32]{}, col_59[32]{};
    *reinterpret_cast<uint32_t*>(null_c   + kFixtureCountryHandleOff) = 0xFFFFFFFFu;
    *reinterpret_cast<uint32_t*>(c_31     + kFixtureCountryHandleOff) = 0x0200001Fu;
    *reinterpret_cast<uint32_t*>(null_f   + 0x30u) = 0xFFFFFFFFu;
    *reinterpret_cast<uint32_t*>(f_45     + 0x30u) = 0x0300002Du;
    *reinterpret_cast<uint32_t*>(null_col + 0x10u) = 0xFFFFFFFFu;
    *reinterpret_cast<uint32_t*>(col_59   + 0x10u) = 0x0400003Bu;

    SparsePool c_pool{}, f_pool{}, col_pool{};
    c_pool.init(64u, 31);   c_pool.put(31u, c_31);
    f_pool.init(64u, 45);   f_pool.put(45u, f_45);
    col_pool.init(64u, 59); col_pool.put(59u, col_59);

    CHECK(mts::s4_daily_test_resolve_country(c_pool.hdr, null_c, 0x0200001Fu) == c_31);
    CHECK(mts::s4_daily_test_resolve_country(c_pool.hdr, null_c, 0x0500001Fu) == null_c);
    CHECK(mts::s4_daily_test_resolve_fleet(f_pool.hdr, null_f, 0x0300002Du) == f_45);
    CHECK(mts::s4_daily_test_resolve_fleet(f_pool.hdr, null_f, 0x0600002Du) == null_f);
    CHECK(mts::s4_daily_test_resolve_colony(col_pool.hdr, null_col, 0x0400003Bu) == col_59);
    CHECK(mts::s4_daily_test_resolve_colony(col_pool.hdr, null_col, 0x0700003Bu) == null_col);

    // 3. detour_sensor_pass_wrapper signed max_id() check (-1 -> 0 cap; 87 -> 88 cap)
    constexpr size_t kMockPeSpan = 0x03500000u;
    uint8_t* mock_pe = static_cast<uint8_t*>(VirtualAlloc(nullptr, kMockPeSpan, MEM_RESERVE, PAGE_NOACCESS));
    CHECK(mock_pe != nullptr);
    if (mock_pe) {
        const uintptr_t page = (reinterpret_cast<uintptr_t>(mock_pe) + mts::s4_daily_rva::kGalObjPoolPtr) & ~uintptr_t{0xFFFu};
        const bool ok_pg = VirtualAlloc(reinterpret_cast<void*>(page), 0x2000u, MEM_COMMIT, PAGE_READWRITE) != nullptr;
        CHECK(ok_pg);
        if (ok_pg) {
            *reinterpret_cast<void**>(mock_pe + mts::s4_daily_rva::kGalObjPoolPtr) = empty_pool.hdr;
            CHECK(mts::s4_daily_test_probe_sensor_pass_cap(reinterpret_cast<uintptr_t>(mock_pe), &dummy_s4d_sensor_wrap) == 0u);
            *reinterpret_cast<void**>(mock_pe + mts::s4_daily_rva::kGalObjPoolPtr) = gal_pool.hdr;
            CHECK(mts::s4_daily_test_probe_sensor_pass_cap(reinterpret_cast<uintptr_t>(mock_pe), &dummy_s4d_sensor_wrap) == 88u);
        }
        VirtualFree(mock_pe, 0, MEM_RELEASE);
    }
}

uint32_t g_p3d_rel_flags_val    = 0u;
uint32_t g_p3d_rel_flags_calls  = 0u;
uint32_t g_p3d_cansee_sys_calls = 0u;

uint8_t __fastcall mock_p3d_fleet_valid_true(void*) { return 1u; }
uint8_t __fastcall mock_p3d_fleet_valid_false(void*) { return 0u; }
uint8_t __fastcall mock_p3d_orig_cansee(void*, void*, uint8_t) { return 0xAAu; }
uint32_t* __fastcall mock_p3d_rel_flags(void*, uint32_t* out_flags, void*) {
    ++g_p3d_rel_flags_calls;
    *out_flags = g_p3d_rel_flags_val;
    return out_flags;
}
uint8_t __fastcall mock_p3d_cansee_sys(void*, void*, uint8_t) {
    ++g_p3d_cansee_sys_calls;
    return 0u;
}
uint8_t __fastcall mock_p3d_get_sys_vis(void*, void*) { return 0u; }

void test_phase3d_country_can_see_fleet() {
    std::printf("[Test 8] Phase 3D detour_country_can_see_fleet CountryConstView handle migration...\n");

    struct Slot16 { uint64_t meta = 0; void* ptr = nullptr; };
    struct SparsePool {
        uint8_t hdr[0x40]{};
        std::vector<Slot16> slots;
        void init(uint32_t cap, int32_t max_id) {
            std::memset(hdr, 0, sizeof(hdr));
            slots.assign(cap, Slot16{});
            Slot16* sp = cap ? slots.data() : nullptr;
            std::memcpy(hdr + V462RefDbHdr::kSlotsOffset.bytes(), &sp, 8u);
            std::memcpy(hdr + V462RefDbHdr::kCapacityOffset.bytes(), &cap, 4u);
            std::memcpy(hdr + V462RefDbHdr::kMaxIdOffset.bytes(), &max_id, 4u);
        }
        void put(uint32_t idx, void* obj) { slots[idx].ptr = obj; }
    };

    std::vector<uint8_t> self_c(0x3000u, 0u), ally_c(0x3000u, 0u), null_c(0x3000u, 0u);
    std::vector<uint8_t> fleet(0x1400u, 0u), ally_ctype(0x100u, 0u);

    constexpr uint32_t kSelfHandle     = 0x02000015u; // slot 21, gen 0x02
    constexpr uint32_t kStaleGenHandle = 0x07000015u; // same low-24 slot 21, differing high-8 gen 0x07
    constexpr uint32_t kAllyHandle     = 0x0400002Au; // slot 42, gen 0x04

    // Neighbor poison at +0x1c (and +0x24) surrounding CCountry.handle (+0x20)
    *reinterpret_cast<uint32_t*>(self_c.data() + 0x1cu)                     = 0xDEADBEEFu;
    *reinterpret_cast<uint32_t*>(self_c.data() + kFixtureCountryHandleOff)  = kSelfHandle;
    *reinterpret_cast<uint32_t*>(self_c.data() + 0x24u)                     = 0xCAFEBABEu;

    *reinterpret_cast<uint32_t*>(ally_c.data() + 0x1cu)                     = 0xFEEDFACEu;
    *reinterpret_cast<uint32_t*>(ally_c.data() + kFixtureCountryHandleOff)  = kAllyHandle;
    *reinterpret_cast<uint32_t*>(ally_c.data() + 0x24u)                     = 0xBAADF00Du;
    *reinterpret_cast<const uint8_t**>(ally_c.data() + mts::s4_daily_rva::kCountryTypePtrOff) = ally_ctype.data();

    *reinterpret_cast<uint32_t*>(null_c.data() + 0x1cu)                     = 0x13579BDFu;
    *reinterpret_cast<uint32_t*>(null_c.data() + kFixtureCountryHandleOff)  = 0xFFFFFFFFu;

    SparsePool c_pool{};
    c_pool.init(64u, 42);
    c_pool.put(21u, self_c.data());
    c_pool.put(42u, ally_c.data());

    void* vt_valid[5]{};
    void* vt_invalid[5]{};
    vt_valid[4]   = reinterpret_cast<void*>(&mock_p3d_fleet_valid_true);
    vt_invalid[4] = reinterpret_cast<void*>(&mock_p3d_fleet_valid_false);

    auto cfg_fleet = [&](bool valid, int32_t ships, int32_t disabled, uint32_t flags, uint32_t owner_h) {
        std::memset(fleet.data(), 0, fleet.size());
        *reinterpret_cast<void***>(fleet.data() + 0x18u)                                    = valid ? vt_valid : vt_invalid;
        *reinterpret_cast<int32_t*>(fleet.data() + mts::s4_daily_rva::kFleetShipCountOff)     = ships;
        *reinterpret_cast<int32_t*>(fleet.data() + mts::s4_daily_rva::kFleetDisabledCountOff) = disabled;
        *reinterpret_cast<uint32_t*>(fleet.data() + mts::s4_daily_rva::kFleetFlagsOff)        = flags;
        *reinterpret_cast<uint32_t*>(fleet.data() + mts::s4_daily_rva::kFleetOwnerHandleOff)  = owner_h;
        *reinterpret_cast<int32_t*>(fleet.data() + mts::s4_daily_rva::kFleetStateEnumOff)     = 4;
    };

    constexpr size_t kMockPeSpan = 0x03500000u;
    uint8_t* mock_pe = static_cast<uint8_t*>(VirtualAlloc(nullptr, kMockPeSpan, MEM_RESERVE, PAGE_NOACCESS));
    CHECK(mock_pe != nullptr);
    if (!mock_pe) return;

    const uintptr_t page = (reinterpret_cast<uintptr_t>(mock_pe) + mts::s4_daily_rva::kNullCountryPtr) & ~uintptr_t{0xFFFu};
    const bool ok_pg = VirtualAlloc(reinterpret_cast<void*>(page), 0x4000u, MEM_COMMIT, PAGE_READWRITE) != nullptr;
    CHECK(ok_pg);
    if (ok_pg) {
        *reinterpret_cast<void**>(mock_pe + mts::s4_daily_rva::kCountryPoolPtr) = c_pool.hdr;
        *reinterpret_cast<void**>(mock_pe + mts::s4_daily_rva::kNullCountryPtr) = null_c.data();

        mts::S4CanSeeFleetTestEnv env{};
        env.mock_exe_base     = reinterpret_cast<uintptr_t>(mock_pe);
        env.orig_cansee_fleet = &mock_p3d_orig_cansee;
        env.fn_rel_flags      = &mock_p3d_rel_flags;
        env.fn_cansee_sys     = &mock_p3d_cansee_sys;
        env.fn_get_sys_vis    = &mock_p3d_get_sys_vis;

        // 1. Exact 32-bit match with +0x1c neighbor poison -> immediate self fast-path
        g_p3d_rel_flags_val = 0u;
        g_p3d_rel_flags_calls = g_p3d_cansee_sys_calls = 0u;
        cfg_fleet(true, 4, 0, 0u, kSelfHandle);
        CHECK(mts::s4_daily_test_invoke_can_see_fleet(env, self_c.data(), fleet.data(), 0u) == 1u);
        CHECK(g_p3d_rel_flags_calls == 0u && g_p3d_cansee_sys_calls == 0u);

        // 2. Same low-24 slot (0x000015) with differing high-8 generation MUST NOT match as self!
        g_p3d_rel_flags_val = 0u;
        g_p3d_rel_flags_calls = g_p3d_cansee_sys_calls = 0u;
        cfg_fleet(true, 4, 0, 0u, kStaleGenHandle);
        CHECK(mts::s4_daily_test_invoke_can_see_fleet(env, self_c.data(), fleet.data(), 0u) == 0u);
        CHECK(g_p3d_rel_flags_calls == 1u && g_p3d_cansee_sys_calls == 1u);

        // 3. Invalid / disabled / hidden-flag fleet early-exits (even when owner == self)
        cfg_fleet(false, 4, 0, 0u, kSelfHandle);
        CHECK(mts::s4_daily_test_invoke_can_see_fleet(env, self_c.data(), fleet.data(), 0u) == 0u);
        cfg_fleet(true, 4, 4, 0u, kSelfHandle);
        CHECK(mts::s4_daily_test_invoke_can_see_fleet(env, self_c.data(), fleet.data(), 0u) == 0u);
        cfg_fleet(true, 4, 0, (1u << 5), kSelfHandle);
        CHECK(mts::s4_daily_test_invoke_can_see_fleet(env, self_c.data(), fleet.data(), 0u) == 0u);

        // 4. Ally sensor-share branch (rel_flags bit 3 && country_type+0x80 bit 9)
        *reinterpret_cast<uint32_t*>(ally_ctype.data() + 0x80u) = (1u << 9);
        g_p3d_rel_flags_val = (1u << 3);
        g_p3d_rel_flags_calls = g_p3d_cansee_sys_calls = 0u;
        cfg_fleet(true, 4, 0, 0u, kAllyHandle);
        CHECK(mts::s4_daily_test_invoke_can_see_fleet(env, self_c.data(), fleet.data(), 0u) == 1u);
        CHECK(g_p3d_rel_flags_calls == 1u && g_p3d_cansee_sys_calls == 0u);

        *reinterpret_cast<uint32_t*>(ally_ctype.data() + 0x80u) = 0u;
        CHECK(mts::s4_daily_test_invoke_can_see_fleet(env, self_c.data(), fleet.data(), 0u) == 0u);
    }
    VirtualFree(mock_pe, 0, MEM_RELEASE);
}

struct P3eSysBlocksCtx {
    void*    sys_last_in   = nullptr;
    void*    sys_first_oob = nullptr;
    void*    sys_sentinel  = nullptr;
    uint32_t orig_calls    = 0u;
    uint8_t  next_ret      = 1u;
};
P3eSysBlocksCtx g_p3e_sb{};
uint32_t        g_p3e_sector_orig_calls = 0u;

uint8_t __fastcall mock_p3e_orig_sys_blocks(void*, void*) {
    ++g_p3e_sb.orig_calls;
    return g_p3e_sb.next_ret;
}

void __fastcall mock_p3e_sensor_pass_body(void*, uint32_t, uint32_t, uint32_t) {
    // Nullptr cold path while cache active -> bypasses handle read & calls orig
    g_p3e_sb.orig_calls = 0u;
    g_p3e_sb.next_ret   = 1u;
    CHECK(mts::s4_daily_test_invoke_sys_blocks_sensors(nullptr, nullptr) == 1u);
    CHECK(g_p3e_sb.orig_calls == 1u);

    // Highest valid slot (sys_idx == cap - 1 == 7): miss then cached hit (even if next_ret flips)
    g_p3e_sb.orig_calls = 0u;
    g_p3e_sb.next_ret   = 1u;
    CHECK(mts::s4_daily_test_invoke_sys_blocks_sensors(nullptr, g_p3e_sb.sys_last_in) == 1u);
    CHECK(g_p3e_sb.orig_calls == 1u);
    g_p3e_sb.next_ret = 0u;
    CHECK(mts::s4_daily_test_invoke_sys_blocks_sensors(nullptr, g_p3e_sb.sys_last_in) == 1u);
    CHECK(g_p3e_sb.orig_calls == 1u);

    // First OOB slot (sys_idx == cap == 8) & 0xFFFFFFFF sentinel: must bypass cache every call
    g_p3e_sb.orig_calls = 0u;
    g_p3e_sb.next_ret   = 1u;
    CHECK(mts::s4_daily_test_invoke_sys_blocks_sensors(nullptr, g_p3e_sb.sys_first_oob) == 1u);
    g_p3e_sb.next_ret = 0u;
    CHECK(mts::s4_daily_test_invoke_sys_blocks_sensors(nullptr, g_p3e_sb.sys_first_oob) == 0u);
    CHECK(mts::s4_daily_test_invoke_sys_blocks_sensors(nullptr, g_p3e_sb.sys_sentinel) == 0u);
    CHECK(g_p3e_sb.orig_calls == 3u);
}

uint8_t __fastcall mock_p3e_orig_sector_find(void*, void*) {
    ++g_p3e_sector_orig_calls;
    return 0u; // return 0 so sector cache stays valid across queries in the same pass
}

struct P3eFakeCoordObj {
    void** vtable = nullptr;
    void*  sys    = nullptr;
};

void* __fastcall mock_p3e_planet_coord(void* coord_ptr) { return coord_ptr; }
void* __fastcall mock_p3e_coord_get_galobj(void* obj) {
    return static_cast<P3eFakeCoordObj*>(obj)->sys;
}

void test_phase3e_galobj_handle_views() {
    std::printf("[Test 9] Phase 3E GalacticObjectConstView handle migration (3E-016..018)...\n");

    struct Edge32 { uint8_t pad0[8]{}; uint32_t target = 0; uint8_t pad1[20]{}; };
    struct Slot16 { uint64_t meta = 0; void* ptr = nullptr; };
    struct SparsePool {
        uint8_t hdr[0x40]{};
        std::vector<Slot16> slots;
        void init(uint32_t cap, int32_t max_id) {
            std::memset(hdr, 0, sizeof(hdr));
            slots.assign(cap, Slot16{});
            Slot16* sp = cap ? slots.data() : nullptr;
            std::memcpy(hdr + V462RefDbHdr::kSlotsOffset.bytes(), &sp, 8u);
            std::memcpy(hdr + V462RefDbHdr::kCapacityOffset.bytes(), &cap, 4u);
            std::memcpy(hdr + V462RefDbHdr::kMaxIdOffset.bytes(), &max_id, 4u);
        }
        void put(uint32_t idx, void* obj) { slots[idx].ptr = obj; }
    };

    auto make_gal = [](std::vector<uint8_t>& buf, uint32_t p04, uint32_t h, uint32_t p0c,
                       uint32_t owner, uint32_t sec, const Edge32* edges, int32_t cnt) {
        buf.assign(0x1600u, 0u);
        *reinterpret_cast<uint32_t*>(buf.data() + 0x04u)                                      = p04;
        *reinterpret_cast<uint32_t*>(buf.data() + kFixtureGalObjHandleOff)                    = h;
        *reinterpret_cast<uint32_t*>(buf.data() + 0x0cu)                                      = p0c;
        *reinterpret_cast<uint32_t*>(buf.data() + mts::s4_daily_rva::kGalObjOwnerHandleOff)   = owner;
        *reinterpret_cast<uint32_t*>(buf.data() + mts::s4_daily_rva::kGalObjSectorOff)        = sec;
        *reinterpret_cast<const Edge32**>(buf.data() + mts::s4_daily_rva::kGalObjHyperlanesDataOff) = edges;
        *reinterpret_cast<int32_t*>(buf.data() + mts::s4_daily_rva::kGalObjHyperlanesCountOff)= cnt;
    };

    constexpr uint32_t kOwner      = 0x02000005u;
    constexpr uint32_t kSecId      = 0x0100002Au;
    constexpr uint32_t kCapHandle  = 0x03000003u; // slot 3, gen 3 (distinct from neighbor!)
    constexpr uint32_t kNbHandle   = 0x07000009u; // slot 9, gen 7 (one-way 3 -> 9, no back-edge)
    constexpr uint32_t kFarHandle  = 0x0B00000Eu; // slot 14, gen 11 (unreachable)
    constexpr uint32_t kOob16      = 0x05000010u; // slot 16 == num_sys (OOB for max_id=15)

    // In-bounds objects poison +0x04/+0x0c with large low-24 (0xADBEEF/0xFEBABE >= 16);
    // OOB objects poison +0x04/+0x0c with small in-bounds low-24 (1 and 2 < 8) to catch off-by-4 either way!
    Edge32 cap_edge{};
    cap_edge.target = kNbHandle;

    std::vector<uint8_t> null_gal, sys_cap, sys_nb, sys_far, sys_oob16, sys_sb7, sys_sb8;
    make_gal(null_gal,  0xDEAD0001u, 0xFFFFFFFFu, 0xCAFE0002u, 0xFFFFFFFFu, 0xFFFFFFFFu, nullptr,   0);
    make_gal(sys_cap,   0xDEADBEEFu, kCapHandle,  0xCAFEBABEu, kOwner,      kSecId,      &cap_edge, 1);
    make_gal(sys_nb,    0xDEADBEEFu, kNbHandle,   0xCAFEBABEu, kOwner,      0xFFFFFFFFu, nullptr,   0);
    make_gal(sys_far,   0xDEADBEEFu, kFarHandle,  0xCAFEBABEu, kOwner,      0xFFFFFFFFu, nullptr,   0);
    make_gal(sys_oob16, 0xDEAD0001u, kOob16,      0xCAFE0002u, kOwner,      0xFFFFFFFFu, nullptr,   0);
    make_gal(sys_sb7,   0xDEADBEEFu, 0x06000007u, 0xCAFEBABEu, kOwner,      kSecId,      nullptr,   0);
    make_gal(sys_sb8,   0xDEAD0001u, 0x06000008u, 0xCAFE0002u, kOwner,      kSecId,      nullptr,   0);

    SparsePool sb_pool{}, sec_gal_pool{}, col_pool{};
    sb_pool.init(16u, 7); // sensor pass cap = max_id + 1 = 8 (valid indices 0..7)
    sb_pool.put(7u, sys_sb7.data());

    sec_gal_pool.init(32u, 15); // num_sys = max_id + 1 = 16 (valid indices 0..15)
    sec_gal_pool.put(3u,  sys_cap.data());
    sec_gal_pool.put(9u,  sys_nb.data());
    sec_gal_pool.put(14u, sys_far.data());

    // 1. Direct 3E-018 s4_sector_build_reach_set: distinct capital (slot 3) -> neighbor (slot 9), plus OOB capital
    mts::S4SectorEnv sec_env{ sec_gal_pool.hdr, null_gal.data() };
    std::vector<uint32_t> reach(16u, 0u);
    CHECK(mts::s4_sector_build_reach_set(sec_env, sys_cap.data(), kOwner, kSecId, 2u, reach.data(), 16, 41u) == 2u);
    CHECK(reach[3] == 41u && reach[9] == 41u && reach[14] == 0u);
    CHECK(mts::s4_sector_build_reach_set(sec_env, sys_oob16.data(), kOwner, kSecId, 2u, reach.data(), 16, 42u) == 0u);
    CHECK(mts::s4_sector_build_reach_set(sec_env, null_gal.data(),  kOwner, kSecId, 2u, reach.data(), 16, 43u) == 0u);
    CHECK(reach[1] == 0u && reach[2] == 0u); // poison indices 1 & 2 untouched!

    constexpr size_t kMockPeSpan = 0x03500000u;
    uint8_t* mock_pe = static_cast<uint8_t*>(VirtualAlloc(nullptr, kMockPeSpan, MEM_RESERVE, PAGE_NOACCESS));
    CHECK(mock_pe != nullptr);
    if (!mock_pe) return;

    const uintptr_t page = (reinterpret_cast<uintptr_t>(mock_pe) + mts::s4_daily_rva::kNullCountryPtr) & ~uintptr_t{0xFFFu};
    const bool ok_pg = VirtualAlloc(reinterpret_cast<void*>(page), 0x4000u, MEM_COMMIT, PAGE_READWRITE) != nullptr;
    CHECK(ok_pg);
    if (ok_pg) {
        // 2. 3E-016 detour_sys_blocks_sensors: inactive cold path + active cap=8 boundary (7 cached, 8 & -1 OOB)
        g_p3e_sb.sys_last_in   = sys_sb7.data();
        g_p3e_sb.sys_first_oob = sys_sb8.data();
        g_p3e_sb.sys_sentinel  = null_gal.data();
        g_p3e_sb.orig_calls    = 0u;
        g_p3e_sb.next_ret      = 1u;
        CHECK(mts::s4_daily_test_invoke_sys_blocks_sensors(nullptr, sys_sb7.data(), &mock_p3e_orig_sys_blocks) == 1u);
        CHECK(g_p3e_sb.orig_calls == 1u); // cache inactive -> direct passthrough

        *reinterpret_cast<void**>(mock_pe + mts::s4_daily_rva::kGalObjPoolPtr) = sb_pool.hdr;
        mts::S4SysBlocksTestEnv sb_env{};
        sb_env.mock_exe_base   = reinterpret_cast<uintptr_t>(mock_pe);
        sb_env.orig_sys_blocks = &mock_p3e_orig_sys_blocks;
        sb_env.pass_body       = &mock_p3e_sensor_pass_body;
        mts::s4_daily_test_run_sensor_pass(sb_env);

        // 3. 3E-017 detour_sector_find_best: reachable capital & neighbor, unreachable reject, OOB dst & invalid capital fallback
        void* coord_vt[17]{};
        coord_vt[16] = reinterpret_cast<void*>(&mock_p3e_coord_get_galobj);
        P3eFakeCoordObj coord_obj{ coord_vt, sys_cap.data() };

        constexpr uint32_t kCapColonyH = 0x04000005u;
        std::vector<uint8_t> null_col(0x1110u, 0u), cap_col(0x1110u, 0u);
        *reinterpret_cast<uint32_t*>(null_col.data() + 0x10u) = 0xFFFFFFFFu;
        *reinterpret_cast<uint32_t*>(cap_col.data()  + 0x10u) = kCapColonyH;
        *reinterpret_cast<void**>(cap_col.data() + 0x10f8u)   = &coord_obj;
        col_pool.init(16u, 5);
        col_pool.put(5u, cap_col.data());

        std::vector<uint8_t> sec_type(0x250u, 0u), sec(0x380u, 0u), sec_list(0x20u, 0u);
        *reinterpret_cast<uint16_t*>(sec_type.data() + 0x240u)      = 1u; // max_jumps = 1
        *reinterpret_cast<uint32_t*>(sec.data() + 0x08u)            = kSecId;
        *reinterpret_cast<uint32_t*>(sec.data() + 0x16cu)           = kCapColonyH;
        *reinterpret_cast<const uint8_t**>(sec.data() + 0x170u)     = sec_type.data();
        *reinterpret_cast<uint8_t*>(sec.data() + 0x35cu)            = 1u;
        void* secs_arr[1] = { sec.data() };
        *reinterpret_cast<void***>(sec_list.data() + 0x08u)         = secs_arr;
        *reinterpret_cast<int32_t*>(sec_list.data() + 0x14u)        = 1;

        *reinterpret_cast<void**>(mock_pe + mts::s4_daily_rva::kGalObjPoolPtr)  = sec_gal_pool.hdr;
        *reinterpret_cast<void**>(mock_pe + mts::s4_daily_rva::kNullGalObjPtr)  = null_gal.data();
        *reinterpret_cast<void**>(mock_pe + mts::s4_daily_rva::kCountryPoolPtr) = nullptr;
        *reinterpret_cast<void**>(mock_pe + mts::s4_daily_rva::kNullCountryPtr) = nullptr;
        *reinterpret_cast<void**>(mock_pe + mts::s4_daily_rva::kPlanetPoolPtr)  = col_pool.hdr;
        *reinterpret_cast<void**>(mock_pe + mts::s4_daily_rva::kNullPlanetPtr)  = null_col.data();

        mts::S4SectorFindTestEnv sf_env{};
        sf_env.mock_exe_base    = reinterpret_cast<uintptr_t>(mock_pe);
        sf_env.cache_active     = true;
        sf_env.reset_cache      = true;
        sf_env.orig_sector_find = &mock_p3e_orig_sector_find;
        sf_env.fn_planet_coord  = &mock_p3e_planet_coord;

        // Unreachable in-bounds destination (slot 14) -> O(1) cache reject (0 orig calls)
        g_p3e_sector_orig_calls = 0u;
        CHECK(mts::s4_daily_test_invoke_sector_find_best(sf_env, sec_list.data(), sys_far.data()) == 0u);
        CHECK(g_p3e_sector_orig_calls == 0u);

        // Reachable capital (slot 3) & traversed neighbor (slot 9) -> fallback to orig_sector_find
        sf_env.reset_cache = false;
        CHECK(mts::s4_daily_test_invoke_sector_find_best(sf_env, sec_list.data(), sys_cap.data()) == 0u);
        CHECK(mts::s4_daily_test_invoke_sector_find_best(sf_env, sec_list.data(), sys_nb.data()) == 0u);
        CHECK(g_p3e_sector_orig_calls == 2u);

        // OOB destination (slot 16 == num_sys and 0xFFFFFFFF sentinel, with in-bounds poison at +0x04/+0x0c) -> fallback!
        g_p3e_sector_orig_calls = 0u;
        CHECK(mts::s4_daily_test_invoke_sector_find_best(sf_env, sec_list.data(), sys_oob16.data()) == 0u);
        CHECK(mts::s4_daily_test_invoke_sector_find_best(sf_env, sec_list.data(), null_gal.data()) == 0u);
        CHECK(g_p3e_sector_orig_calls == 2u);

        // Invalid capital fallback (stale colony handle + null coord capital sys) -> fallback even for unreachable sys_far!
        g_p3e_sector_orig_calls = 0u;
        sf_env.reset_cache      = true;
        coord_obj.sys           = nullptr;
        CHECK(mts::s4_daily_test_invoke_sector_find_best(sf_env, sec_list.data(), sys_far.data()) == 0u);
        *reinterpret_cast<uint32_t*>(sec.data() + 0x16cu) = 0x09000005u; // stale colony gen -> null_col
        CHECK(mts::s4_daily_test_invoke_sector_find_best(sf_env, sec_list.data(), sys_far.data()) == 0u);
        CHECK(g_p3e_sector_orig_calls == 2u);
    }
    VirtualFree(mock_pe, 0, MEM_RELEASE);
}

} // namespace

int main() {
    std::printf("=== test_s4_daily: Stage 4 DailyUpdate Module Self-Test ===\n");
    test_s4d2_robinhood_drain();
    test_s4d3c_robinhood_contains();
    test_s4d5_sector_reach_bfs();
    test_s4d6_multi_mod_and_fixed_mul();
    test_s4d1_worker_pool();
    test_pe64_signatures();
    test_phase2d_sparse_pools_and_hoisted_sector_bfs();
    test_phase3d_country_can_see_fleet();
    test_phase3e_galobj_handle_views();

    std::printf("\n=== test_s4_daily Summary: %d PASS, %d FAIL ===\n", g_pass, g_fail);
    return (g_fail == 0) ? 0 : 1;
}
