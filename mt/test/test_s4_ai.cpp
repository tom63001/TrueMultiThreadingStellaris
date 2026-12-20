#ifndef NOMINMAX
#define NOMINMAX
#endif

#include "../src/opt_s4_ai.h"

#include <intrin.h>
#include <windows.h>

#include <algorithm>
#include <atomic>
#include <cstdarg>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <thread>
#include <type_traits>
#include <utility>
#include <vector>

#include "mts_sdk/bypass_view.h"
#include "mts_sdk/galactic_object_view.h"
#include "win64_v462_9281/layouts.g.h"

namespace {

using V462RefDbHdr = ::mts::sdk::gen::win64_v462_9281::CPdxRefDatabaseHeaderLayout;
constexpr size_t kFixtureCountryHandleOff = 0x20u;
constexpr size_t kFixtureGalObjHandleOff  = 0x08u;
constexpr size_t kFixtureBypassHandleOff  = 0x08u;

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

uint64_t xorshift64(uint64_t& s) {
    s ^= s << 13;
    s ^= s >> 7;
    s ^= s << 17;
    return s;
}

// Exact 128-bit reference for (a * b) / 100000 (signed truncation toward zero)
int64_t ref_fixed_mul_128(int64_t a, int64_t b) {
    if (a == 0 || b == 0) return 0;
    const bool neg = (a < 0) != (b < 0);
    const uint64_t ua = (a < 0) ? (0ULL - static_cast<uint64_t>(a)) : static_cast<uint64_t>(a);
    const uint64_t ub = (b < 0) ? (0ULL - static_cast<uint64_t>(b)) : static_cast<uint64_t>(b);
    uint64_t hi = 0;
    const uint64_t lo = _umul128(ua, ub, &hi);
    // Divide 128-bit (hi:lo) by 100000 using _udiv128 (hi < 100000 for all inputs tested here)
    uint64_t rem = 0;
    const uint64_t q = _udiv128(hi, lo, 100000ULL, &rem);
    return neg ? (0LL - static_cast<int64_t>(q)) : static_cast<int64_t>(q);
}

// ============================================================================
// Test 1: S4A5 Exact CFixedPoint Multiply (fast path + overflow-split path)
// ============================================================================
void test_fixed_mul_exact() {
    std::printf("[Test 1] S4A5 s4_ai_fixed_mul_exact...\n");
    const int64_t edge_cases[] = {
        0LL, 1LL, -1LL, 100000LL, -100000LL, 99999LL, -99999LL,
        150000LL, -150000LL, 3037000499LL, -3037000499LL,
        3037000500LL, -3037000500LL, 10000000000LL, -10000000000LL,
        1234567890123LL, -1234567890123LL
    };

    bool all_ok = true;
    for (int64_t a : edge_cases) {
        for (int64_t b : edge_cases) {
            // Avoid 128-bit quotient overflow when |a*b| >= 100000 * 2^64 (not possible with <=1.2e12)
            // Keep |hi| < 100000 for _udiv128: |a|*|b| < 100000 * 2^64 (~1.8e24), safe for <=1.2e12^2=1.44e24!
            // Also check overflow-split doesn't overflow int64 in Stellaris itself (|a*b/100000| < 2^62):
            const double prod_d = static_cast<double>(a) * static_cast<double>(b) / 100000.0;
            if (prod_d > 4e18 || prod_d < -4e18) continue;
            const int64_t got = mts::s4_ai_fixed_mul_exact(a, b);
            const int64_t ref = ref_fixed_mul_128(a, b);
            if (got != ref) {
                std::printf("    mismatch a=%lld b=%lld got=%lld ref=%lld\n",
                            static_cast<long long>(a), static_cast<long long>(b),
                            static_cast<long long>(got), static_cast<long long>(ref));
                all_ok = false;
            }
        }
    }
    check_cond(all_ok, "fixed_mul edge-case matrix matches 128-bit exact reference");

    uint64_t rng = 0x123456789ABCDEF0ULL;
    bool rand_ok = true;
    for (int i = 0; i < 2000; ++i) {
        const int64_t a = static_cast<int64_t>(xorshift64(rng) % 200000000000ULL) - 100000000000LL;
        const int64_t b = static_cast<int64_t>(xorshift64(rng) % 40000000000ULL)  - 20000000000LL;
        const int64_t got = mts::s4_ai_fixed_mul_exact(a, b);
        const int64_t ref = ref_fixed_mul_128(a, b);
        if (got != ref) {
            rand_ok = false;
            break;
        }
    }
    check_cond(rand_ok, "fixed_mul 2000 random large-value trials match 128-bit exact reference");
}

// ============================================================================
// Test 2: S4A5 3-ID AVX2/Scalar Scan + Open-Addressed Planet Modifier Cache
// ============================================================================
void test_planet_mod_lookup_and_cache() {
    std::printf("[Test 2] S4A5 3-ID AVX2/scalar scan & S4AiPlanetModCache...\n");
    const bool has_avx2 = mts::s4_ai_cpu_supports_avx2();
    std::printf("  CPU AVX2 support: %s\n", has_avx2 ? "YES" : "NO");

    // Synthetic mod_defs table (512 entries, stride 0xb0, flags at +0xa8; every 5th mod has clamp bit 5 set)
    constexpr int32_t kNumDefs = 512;
    std::vector<uint8_t> mod_defs(static_cast<size_t>(kNumDefs) * mts::s4_ai_rva::kModDefStride, 0u);
    for (int32_t m = 0; m < kNumDefs; ++m) {
        if ((m % 5) == 0) {
            *reinterpret_cast<uint32_t*>(mod_defs.data() + static_cast<size_t>(m) * mts::s4_ai_rva::kModDefStride +
                                         mts::s4_ai_rva::kModDefFlagsOff) = (1u << 5);
        }
    }

    auto ref_lookup_one = [&](const std::vector<int32_t>& ids, const std::vector<int64_t>& vals2, int32_t target) -> int64_t {
        if (target == mts::S4AiPlanetModCache::kEmptyKey) return 0;
        for (size_t i = 0; i < ids.size(); ++i) {
            if (ids[i] == target) {
                int64_t v = vals2[i * 2u];
                if (target >= 0 && target < kNumDefs && ((target % 5) == 0)) {
                    if (v < 0) v = 0;
                    if (v > mts::s4_ai_rva::kFixedPointOne) v = mts::s4_ai_rva::kFixedPointOne;
                }
                return v;
            }
        }
        return 0;
    };

    const int32_t counts[] = { 0, 1, 3, 7, 8, 9, 15, 16, 17, 63, 64, 128, 300 };
    uint64_t rng = 0xCAFEBABE11223344ULL;
    mts::S4AiPlanetModCache cache{};

    bool all_match = true;
    for (int32_t cnt : counts) {
        std::vector<int32_t> ids(static_cast<size_t>(cnt));
        std::vector<int64_t> vals2(static_cast<size_t>(cnt) * 2u, 0LL);
        for (int32_t i = 0; i < cnt; ++i) {
            // Deliberately inject ~10% duplicate IDs to verify first-occurrence-wins semantics!
            ids[static_cast<size_t>(i)] = static_cast<int32_t>(xorshift64(rng) % static_cast<uint64_t>(kNumDefs));
            vals2[static_cast<size_t>(i) * 2u] = static_cast<int64_t>(xorshift64(rng) % 400000ULL) - 100000LL;
            vals2[static_cast<size_t>(i) * 2u + 1u] = 0x11111111LL; // canary second qword
        }

        cache.build(1u + static_cast<uint64_t>(cnt), &cnt, ids.data(), vals2.data(), cnt, mod_defs.data());
        if (cache.overflow) {
            all_match = false;
            break;
        }

        for (int trial = 0; trial < 40; ++trial) {
            int32_t q[3];
            for (int k = 0; k < 3; ++k) {
                const uint64_t r = xorshift64(rng) % 10u;
                if (r == 0u)      q[k] = mts::S4AiPlanetModCache::kEmptyKey;
                else if (r == 1u) q[k] = -1;
                else if (r < 6u && cnt > 0) q[k] = ids[static_cast<size_t>(xorshift64(rng) % static_cast<uint64_t>(cnt))];
                else              q[k] = static_cast<int32_t>(xorshift64(rng) % static_cast<uint64_t>(kNumDefs));
            }
            int64_t out_sc[3]  = {};
            int64_t out_avx[3] = {};
            mts::s4_ai_mod_lookup_3id(ids.data(), vals2.data(), cnt, q[0], q[1], q[2], out_sc, mod_defs.data(), false);
            mts::s4_ai_mod_lookup_3id(ids.data(), vals2.data(), cnt, q[0], q[1], q[2], out_avx, mod_defs.data(), has_avx2);

            for (int k = 0; k < 3; ++k) {
                const int64_t ref = ref_lookup_one(ids, vals2, q[k]);
                const int64_t hsh = cache.lookup(q[k]);
                if (out_sc[k] != ref || out_avx[k] != ref || hsh != ref) {
                    std::printf("    mod mismatch cnt=%d q=%d ref=%lld sc=%lld avx=%lld hash=%lld\n",
                                cnt, q[k],
                                static_cast<long long>(ref), static_cast<long long>(out_sc[k]),
                                static_cast<long long>(out_avx[k]), static_cast<long long>(hsh));
                    all_match = false;
                    break;
                }
            }
            if (!all_match) break;
        }
        if (!all_match) break;
    }
    check_cond(all_match, "AVX2 3-ID scan, scalar 3-ID scan, and S4AiPlanetModCache match 100% (incl. duplicates & clamping)");

    // Overflow guard check (>700 entries)
    std::vector<int32_t> big_ids(750, 1);
    std::vector<int64_t> big_vals(1500, 100);
    cache.build(999u, &big_ids, big_ids.data(), big_vals.data(), 750, mod_defs.data());
    check_cond(cache.overflow, "S4AiPlanetModCache safely sets overflow=true for count > 700");
}

// ============================================================================
// Test 3: S4A2/S4A3 Binary Min-Heap & Resumable Dijkstra Bit-Exactness
// ============================================================================
void test_heap_and_resumable_dijkstra() {
    std::printf("[Test 3] S4A2/S4A3 S4AiMinHeap & Resumable Dijkstra...\n");

    // Verify exact right-child preference on equal-cost tie (0x00cbd77e)
    mts::S4AiHeapEntry buf[16]{};
    int16_t pos[16]{};
    std::fill(std::begin(pos), std::end(pos), static_cast<int16_t>(-1));
    mts::S4AiMinHeap h{ buf, pos, 0, 16 };
    h.push(0, 10);
    h.push(1, 50); // left child of root
    h.push(2, 50); // right child of root
    h.push(3, 90);
    check_cond(h.pop_min() == 0, "min-heap pops minimum element 0");
    // After popping 0, last element (3, cost=90) moved to root; left=(1,50), right=(2,50).
    // Exact vanilla 0x00cbd77e picks RIGHT child (2) on tie!
    check_cond(h.data[0].idx == 2, "min-heap sift-down picks right child on exact tie (matches 0x00cbd77e)");
    check_cond(pos[2] == 0 && pos[3] == 2 && pos[1] == 1, "min-heap pos_map stays coherent after tie sift-down");

    // Random decrease_key + pop_min stress test
    constexpr int32_t kN = 64;
    std::vector<mts::S4AiHeapEntry> rbuf(kN);
    std::vector<int16_t> rpos(kN, -1);
    std::vector<int64_t> cur_cost(kN, 0);
    std::vector<bool> in_heap(kN, false);
    mts::S4AiMinHeap rh{ rbuf.data(), rpos.data(), 0, kN };

    uint64_t rng = 0x5555AAAA12349876ULL;
    for (int32_t i = 0; i < kN; ++i) {
        cur_cost[static_cast<size_t>(i)] = static_cast<int64_t>(100000ULL + (xorshift64(rng) % 500000ULL));
        rh.push(i, cur_cost[static_cast<size_t>(i)]);
        in_heap[static_cast<size_t>(i)] = true;
    }
    for (int step = 0; step < 300; ++step) {
        const int32_t idx = static_cast<int32_t>(xorshift64(rng) % static_cast<uint64_t>(kN));
        if (in_heap[static_cast<size_t>(idx)] && cur_cost[static_cast<size_t>(idx)] > 100) {
            cur_cost[static_cast<size_t>(idx)] -= static_cast<int64_t>(1ULL + (xorshift64(rng) % 100ULL));
            rh.decrease_key(idx, cur_cost[static_cast<size_t>(idx)]);
        }
    }
    int64_t prev = INT64_MIN;
    bool mono_ok = true;
    int popped = 0;
    while (rh.size > 0) {
        const int32_t u = rh.pop_min();
        if (cur_cost[static_cast<size_t>(u)] < prev) mono_ok = false;
        prev = cur_cost[static_cast<size_t>(u)];
        ++popped;
    }
    check_cond(mono_ok && popped == kN, "min-heap 300 decrease_key ops pop all 64 nodes in non-decreasing order");

    // 50 random graphs x 24 destinations = 1,200 resumable vs fresh bit-exact path comparisons
    const bool dijk_ok = mts::s4_ai_run_resumable_dijkstra_selftest(0x20261204u, 50u);
    check_cond(dijk_ok, "Resumable Dijkstra matches fresh Dijkstra 100% across 1,200 queries (zero-cost bypasses + impassable + ties)");
}

// ============================================================================
// Test 4: S4A4 O(N) Distance-Key Precompute Stable Fleet Sort
// ============================================================================
void test_fleet_stable_sort() {
    std::printf("[Test 4] S4A4 s4_ai_stable_sort_by_key...\n");
    struct FakeFleet {
        int64_t  dist;
        uint32_t id;
    };
    struct Ctx {
        uint64_t evals = 0;
    };
    auto key_fn = [](void* item, void* u) -> int64_t {
        ++static_cast<Ctx*>(u)->evals;
        return static_cast<FakeFleet*>(item)->dist;
    };

    const size_t sizes[] = { 0, 1, 2, 17, 32, 33, 128, 256, 300 };
    uint64_t rng = 0xDEADBEEF87654321ULL;
    bool all_ok = true;
    for (size_t n : sizes) {
        std::vector<FakeFleet> objs(n);
        std::vector<void*> fast_ptrs(n);
        std::vector<void*> ref_ptrs(n);
        for (size_t i = 0; i < n; ++i) {
            // Only 7 distinct distances -> heavy tie-breaking stress!
            objs[i] = { static_cast<int64_t>((xorshift64(rng) % 7u) * 100000LL), static_cast<uint32_t>(i) };
            fast_ptrs[i] = &objs[i];
            ref_ptrs[i]  = &objs[i];
        }

        Ctx ctx{};
        mts::s4_ai_stable_sort_by_key(fast_ptrs.data(), fast_ptrs.data() + n, key_fn, &ctx);
        std::stable_sort(ref_ptrs.begin(), ref_ptrs.end(), [](void* a, void* b) {
            return static_cast<FakeFleet*>(a)->dist < static_cast<FakeFleet*>(b)->dist;
        });

        const uint64_t expected_evals = (n <= 1u) ? 0u : static_cast<uint64_t>(n);
        if (ctx.evals != expected_evals || fast_ptrs != ref_ptrs) {
            all_ok = false;
            break;
        }
    }
    check_cond(all_ok, "s4_ai_stable_sort_by_key preserves exact stability & executes exactly N key evals (stack + vector paths)");
}

// ============================================================================
// Test 5: S4A6 Scope Mask Decoder Unit Tests
// ============================================================================
void test_scope_mask_decoder() {
    std::printf("[Test 5] S4A6 s4_ai_decode_scope_mask_stub...\n");
    uint64_t m = 0xDEAD;

    const uint8_t pat_xor33[] = { 0x33, 0xc0, 0xc3 };
    check_cond(mts::s4_ai_decode_scope_mask_stub(pat_xor33, sizeof(pat_xor33), &m) && m == 0ULL, "decode 33 c0 c3 -> 0");

    const uint8_t pat_xor31[] = { 0x31, 0xc0, 0xc3 };
    check_cond(mts::s4_ai_decode_scope_mask_stub(pat_xor31, sizeof(pat_xor31), &m) && m == 0ULL, "decode 31 c0 c3 -> 0");

    const uint8_t pat_imm32[] = { 0xb8, 0x04, 0x00, 0x01, 0x00, 0xc3 };
    check_cond(mts::s4_ai_decode_scope_mask_stub(pat_imm32, sizeof(pat_imm32), &m) && m == 0x00010004ULL, "decode b8 imm32 c3");

    const uint8_t pat_imm64[] = { 0x48, 0xb8, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0xc3 };
    check_cond(mts::s4_ai_decode_scope_mask_stub(pat_imm64, sizeof(pat_imm64), &m) && m == 0x0807060504030201ULL, "decode 48 b8 imm64 c3");

    const uint8_t pat_bad[] = { 0x48, 0x89, 0x5c, 0x24, 0x08, 0x57, 0x48, 0x83, 0xec, 0x20, 0xc3 };
    check_cond(!mts::s4_ai_decode_scope_mask_stub(pat_bad, sizeof(pat_bad), &m), "reject non-constant function prologue");
    check_cond(!mts::s4_ai_decode_scope_mask_stub(pat_imm64, 5, &m), "reject truncated buffer");

    check_cond(mts::s4_ai_run_trigger_dispatch_selftest(),
               "S4A6 iterative evaluator handles CScopeTrigger non-virtual base call (0x01aff860->0x003dc8a0) + AND/OR/Scripted with 0 recursion");
}

// ============================================================================
// Test 6: S4A2b Cross-Phase CBypass::CanCountryUse Cache + S4A3 Fleet Key
// ============================================================================
namespace {

uint8_t __fastcall mock_vt_ret1(const void*) noexcept { return 1u; }
uint8_t __fastcall mock_vt_ret0(const void*) noexcept { return 0u; }

#pragma warning(push)
#pragma warning(disable: 4324)

struct MockBpEnv {
    void* vt_valid[20]{};
    void* vt_null[20]{};

    struct alignas(64) GalObj {
        uint8_t data[0x1600]{};
        void* const* vt() const { return *reinterpret_cast<void* const* const*>(data); }
        void set_vt(void** v) { *reinterpret_cast<void***>(data) = v; }
        uint32_t handle() const     { return *reinterpret_cast<const uint32_t*>(data + kFixtureGalObjHandleOff); }
        void set_handle(uint32_t h) { *reinterpret_cast<uint32_t*>(data + kFixtureGalObjHandleOff) = h; }
        void set_owner(uint32_t h)  { *reinterpret_cast<uint32_t*>(data + mts::s4_ai_rva::kGalObjOwnerCountryOff) = h; }
        void set_ctrl(uint32_t h)   { *reinterpret_cast<uint32_t*>(data + mts::s4_ai_rva::kGalObjCtrlCountryOff) = h; }
    };
    struct alignas(64) MegaObj {
        uint8_t data[0x200]{};
        void set_handle(uint32_t h) { *reinterpret_cast<uint32_t*>(data + mts::s4_ai_rva::kMegaHandleOff) = h; }
        void set_owner(uint32_t h)  { *reinterpret_cast<uint32_t*>(data + mts::s4_ai_rva::kMegaOwnerCountryOff) = h; }
    };
    struct alignas(64) DiploObj {
        uint8_t data[0x40]{};
        void set_vt(void** v)      { *reinterpret_cast<void***>(data) = v; }
        void set_owner_ptr(void* p){ *reinterpret_cast<void**>(data + 0x10) = p; }
    };
    struct alignas(64) TechObj {
        uint8_t data[0x40]{};
        void set_vt(void** v)      { *reinterpret_cast<void***>(data) = v; }
        void set_owner_ptr(void* p){ *reinterpret_cast<void**>(data + 0x10) = p; }
    };
    struct alignas(64) RelObj {
        uint8_t data[0x140]{};
        void set_truce(int32_t t)   { *reinterpret_cast<int32_t*>(data + mts::s4_ai_rva::kRelTruceOff) = t; }
        void set_flags(uint32_t f)  { *reinterpret_cast<uint32_t*>(data + mts::s4_ai_rva::kRelFlagsOff) = f; }
        int32_t  truce() const      { return *reinterpret_cast<const int32_t*>(data + mts::s4_ai_rva::kRelTruceOff); }
        uint32_t flags() const      { return *reinterpret_cast<const uint32_t*>(data + mts::s4_ai_rva::kRelFlagsOff); }
    };
    struct alignas(64) CountryType {
        uint8_t data[0xa0]{};
        void set_flags(uint32_t f)  { *reinterpret_cast<uint32_t*>(data + mts::s4_ai_rva::kCountryTypeFlagsOff) = f; }
    };
    struct alignas(64) CountryObj {
        uint8_t data[0x3a00]{};
        void set_valid_vt(void** v) { *reinterpret_cast<void***>(data + mts::s4_ai_rva::kCountryValidIfaceOff) = v; }
        void set_handle(uint32_t h) { *reinterpret_cast<uint32_t*>(data + kFixtureCountryHandleOff) = h; }
        uint32_t handle() const     { return *reinterpret_cast<const uint32_t*>(data + kFixtureCountryHandleOff); }
        bool is_valid() const {
            const auto* vt = *reinterpret_cast<void* const* const*>(data + mts::s4_ai_rva::kCountryValidIfaceOff);
            return reinterpret_cast<uint8_t(__fastcall*)(const void*)>(vt[1])(data + mts::s4_ai_rva::kCountryValidIfaceOff) != 0u;
        }
        void set_access(const uint16_t* p, int32_t c) {
            *reinterpret_cast<const uint16_t**>(data + mts::s4_ai_rva::kCountryAccessDataOff) = p;
            *reinterpret_cast<int32_t*>(data + mts::s4_ai_rva::kCountryAccessCntOff) = c;
        }
        void set_hostile(const uint8_t* p, int32_t c) {
            *reinterpret_cast<const uint8_t**>(data + mts::s4_ai_rva::kCountryHostileDataOff) = p;
            *reinterpret_cast<int32_t*>(data + mts::s4_ai_rva::kCountryHostileCntOff) = c;
        }
        void set_type(const void* p)  { *reinterpret_cast<const void**>(data + mts::s4_ai_rva::kCountryTypePtrOff) = p; }
        void set_diplo(const void* p) { *reinterpret_cast<const void**>(data + mts::s4_ai_rva::kCountryDiploObjOff) = p; }
        void set_tech(const void* p)  { *reinterpret_cast<const void**>(data + mts::s4_ai_rva::kCountryTechObjOff) = p; }
        void set_tech_vecs(const void* vec, int32_t vcnt, const int32_t* map, int32_t mcnt) {
            *reinterpret_cast<const void**>(data + mts::s4_ai_rva::kCountryTechVecPtrOff) = vec;
            *reinterpret_cast<int32_t*>(data + mts::s4_ai_rva::kCountryTechVecCntOff) = vcnt;
            *reinterpret_cast<const int32_t**>(data + 0x1ad8u) = map;
            *reinterpret_cast<int32_t*>(data + mts::s4_ai_rva::kCountryTechMapCntOff) = mcnt;
        }
        void set_rel_map(const void* self, const uint32_t* keys, const void** vals, int32_t cnt) {
            uint8_t* m = data + mts::s4_ai_rva::kDiploMgrRelMapOff;
            *reinterpret_cast<const void**>(m + 0x08) = self;
            *reinterpret_cast<const void***>(m + mts::s4_ai_rva::kRelMapValsOff) = vals;
            *reinterpret_cast<const uint32_t**>(m + mts::s4_ai_rva::kRelMapKeysOff) = keys;
            *reinterpret_cast<int32_t*>(m + mts::s4_ai_rva::kRelMapCntOff) = cnt;
        }
        void set_usable(const void** p, uint32_t c) {
            *reinterpret_cast<const void***>(data + mts::s4_ai_rva::kCountryUsableBpPtrOff) = p;
            *reinterpret_cast<uint32_t*>(data + mts::s4_ai_rva::kCountryUsableBpCntOff) = c;
        }
        void set_explored(const uint32_t* p, uint32_t c) {
            *reinterpret_cast<const uint32_t**>(data + mts::s4_ai_rva::kCountryExpBpPtrOff) = p;
            *reinterpret_cast<uint32_t*>(data + mts::s4_ai_rva::kCountryExpBpCntOff) = c;
        }
    };
    struct alignas(64) BpType {
        uint8_t data[0x700]{};
        void set_enabled(uint8_t v)       { data[mts::s4_ai_rva::kBpTypeEnabledOff] = v; }
        void set_req_explored(uint8_t v)  { data[mts::s4_ai_rva::kBpTypeReqExploredOff] = v; }
        void set_chk_usable(uint8_t v)    { data[mts::s4_ai_rva::kBpTypeChkUsableOff] = v; }
        void set_chk_access(uint8_t v)    { data[mts::s4_ai_rva::kBpTypeCheckAccessOff] = v; }
        void set_chk_hostile(uint8_t v)   { data[mts::s4_ai_rva::kBpTypeCheckHostileOff] = v; }
        void set_trig1_cnt(int32_t c)     { *reinterpret_cast<int32_t*>(data + mts::s4_ai_rva::kBpTypeTrig1CntOff) = c; }
        void set_prereq_cnt(int32_t c)    { *reinterpret_cast<int32_t*>(data + mts::s4_ai_rva::kBpTypePrereqCntOff) = c; }
    };
    struct alignas(64) BypassObj {
        uint8_t data[0x90]{};
        void set_handle(uint32_t h)    { *reinterpret_cast<uint32_t*>(data + kFixtureBypassHandleOff) = h; }
        void set_sys18(uint32_t h)     { *reinterpret_cast<uint32_t*>(data + mts::s4_ai_rva::kBypassSys18Off) = h; }
        void set_type(const void* t)   { *reinterpret_cast<const void**>(data + mts::s4_ai_rva::kBypassTypePtrOff) = t; }
        void set_owner_type(int32_t t) { *reinterpret_cast<int32_t*>(data + mts::s4_ai_rva::kBypassOwnerTypeOff) = t; }
        void set_owner_h(uint32_t h)   { *reinterpret_cast<uint32_t*>(data + mts::s4_ai_rva::kBypassOwnerHandleOff) = h; }
        void set_active(uint8_t a)     { data[mts::s4_ai_rva::kBypassActiveOff] = a; }
        void set_ctrl_h(uint32_t h)    { *reinterpret_cast<uint32_t*>(data + mts::s4_ai_rva::kBypassCtrlCountryOff) = h; }
        void set_sys78(uint32_t h)     { *reinterpret_cast<uint32_t*>(data + mts::s4_ai_rva::kBypassSystemOff) = h; }
    };
    struct alignas(64) Pool {
        uint8_t  data[0x38]{};
        uint64_t slots[32]{};
        void init(uint32_t cap, int32_t max_id = 0) {
            std::memset(data, 0, sizeof(data));
            std::memset(slots, 0, sizeof(slots));
            *reinterpret_cast<uint64_t**>(data + V462RefDbHdr::kSlotsOffset.bytes())   = slots;
            *reinterpret_cast<uint32_t*>(data + V462RefDbHdr::kCapacityOffset.bytes()) = cap;
            *reinterpret_cast<int32_t*>(data + V462RefDbHdr::kMaxIdOffset.bytes())     = max_id;
        }
        void put(uint32_t idx, const void* obj) {
            slots[static_cast<size_t>(idx) * 2u + 1u] = reinterpret_cast<uintptr_t>(obj);
        }
    };

    static inline MockBpEnv* active = nullptr;

    Pool        gal_pool{}, country_pool{}, mega_pool{};
    GalObj      null_gal{}, sys[4]{};
    MegaObj     null_mega{}, mega0{};
    CountryObj  null_country{}, c[3]{};
    CountryType ctype_norm{}, ctype_fallen{};
    DiploObj    null_diplo{}, diplo[3]{};
    TechObj     tech[3]{};
    RelObj      null_rel{}, rel_01{}, rel_02{}, rel_12{};
    Pool        unused_dummy{};

    uint16_t    acc_buf[3][8]{};
    uint8_t     hos_buf[3][8]{};
    uint32_t    rel_keys[3][4]{};
    const void* rel_vals[3][4]{};
    const void* usable_buf[3][4]{};
    uint32_t    exp_buf[3][8]{};
    uint8_t     tech_vec_buf[3][2 * 40]{};
    int32_t     tech_map_buf[3][4]{};

    BpType      bpt_gw{}, bpt_wh{}, bpt_scripted{};
    BypassObj   bp_gw{}, bp_wh{}, bp_mega{}, bp_scripted{};
    uint8_t     scripted_global_allow = 1u;
    bool        unbuilt_acc_bitmap_allow = true;

    void init_all() {
        vt_valid[1]  = reinterpret_cast<void*>(&mock_vt_ret1);
        vt_valid[17] = reinterpret_cast<void*>(&mock_vt_ret1);
        vt_null[1]   = reinterpret_cast<void*>(&mock_vt_ret0);
        vt_null[17]  = reinterpret_cast<void*>(&mock_vt_ret0);

        gal_pool.init(8u);
        country_pool.init(8u);
        mega_pool.init(4u);

        null_gal.set_vt(vt_null);
        null_gal.set_handle(0xFFFFFFFFu);
        null_gal.set_owner(0xFFFFFFFFu);
        null_gal.set_ctrl(0xFFFFFFFFu);

        null_country.set_valid_vt(vt_null);
        null_country.set_handle(0xFFFFFFFFu);
        null_diplo.set_vt(vt_null);
        null_diplo.set_owner_ptr(&null_country);
        null_mega.set_handle(0xFFFFFFFFu);
        null_mega.set_owner(0xFFFFFFFFu);

        ctype_norm.set_flags(1u << 21);
        ctype_fallen.set_flags(0u);

        for (uint32_t i = 0u; i < 4u; ++i) {
            sys[i].set_vt(vt_valid);
            sys[i].set_handle(0x01000000u | i);
            sys[i].set_owner(0x01000001u); // owned by country 1
            sys[i].set_ctrl(0x01000001u);
            gal_pool.put(i, &sys[i]);
        }
        sys[2].set_owner(0xFFFFFFFFu); // sys[2] unowned
        sys[2].set_ctrl(0xFFFFFFFFu);

        for (uint32_t i = 0u; i < 3u; ++i) {
            c[i].set_valid_vt(vt_valid);
            c[i].set_handle(0x01000000u | i);
            c[i].set_type(&ctype_norm);
            diplo[i].set_vt(vt_valid);
            diplo[i].set_owner_ptr(&c[i]);
            tech[i].set_vt(vt_valid);
            tech[i].set_owner_ptr(&c[i]);
            c[i].set_diplo(&diplo[i]);
            c[i].set_tech(&tech[i]);
            for (int j = 0; j < 8; ++j) {
                acc_buf[i][j] = (1u << 11); // pass check_access bit
                hos_buf[i][j] = 0u;
            }
            c[i].set_access(acc_buf[i], 8);
            c[i].set_hostile(hos_buf[i], 8);
            std::memset(tech_map_buf[i], -1, sizeof(tech_map_buf[i]));
            c[i].set_tech_vecs(tech_vec_buf[i], 0, tech_map_buf[i], 4);
            c[i].set_usable(usable_buf[i], 0u);
            c[i].set_explored(exp_buf[i], 0u);
            country_pool.put(i, &c[i]);
        }

        // c[1] relation map contains c[0] (rel_01) and c[2] (rel_12); c[2] contains c[0] (rel_02)
        rel_keys[1][0] = c[0].handle(); rel_vals[1][0] = &rel_01;
        rel_keys[1][1] = c[2].handle(); rel_vals[1][1] = &rel_12;
        c[1].set_rel_map(&c[1], rel_keys[1], rel_vals[1], 2);

        rel_keys[2][0] = c[0].handle(); rel_vals[2][0] = &rel_02;
        c[2].set_rel_map(&c[2], rel_keys[2], rel_vals[2], 1);

        mega0.set_handle(0x02000001u);
        mega0.set_owner(c[1].handle());
        mega_pool.put(1u, &mega0);

        bpt_gw.set_enabled(1u);
        bpt_gw.set_chk_access(1u);
        bpt_gw.set_chk_hostile(1u);

        bpt_wh.set_enabled(1u);
        bpt_wh.set_req_explored(1u);
        bpt_wh.set_chk_usable(1u);
        bpt_wh.set_chk_access(0u);
        bpt_wh.set_chk_hostile(1u);

        bpt_scripted.set_enabled(1u);
        bpt_scripted.set_trig1_cnt(1);

        usable_buf[0][0] = &bpt_wh;
        usable_buf[1][0] = &bpt_wh;
        c[0].set_usable(usable_buf[0], 1u);
        c[1].set_usable(usable_buf[1], 1u);
        exp_buf[0][0] = 0x05000001u;
        c[0].set_explored(exp_buf[0], 1u);

        bp_gw.set_handle(0x05000000u);
        bp_gw.set_type(&bpt_gw);
        bp_gw.set_active(1u);
        bp_gw.set_sys78(sys[0].handle());
        bp_gw.set_sys18(sys[0].handle());
        bp_gw.set_ctrl_h(c[1].handle());

        bp_wh.set_handle(0x05000001u);
        bp_wh.set_type(&bpt_wh);
        bp_wh.set_active(1u);
        bp_wh.set_sys78(sys[2].handle()); // unowned sys[2]
        bp_wh.set_sys18(sys[2].handle());
        bp_wh.set_ctrl_h(0xFFFFFFFFu);

        bp_mega.set_handle(0x05000002u);
        bp_mega.set_type(&bpt_gw);
        bp_mega.set_active(1u);
        bp_mega.set_owner_type(6);
        bp_mega.set_owner_h(0x02000001u); // mega0
        bp_mega.set_sys78(sys[1].handle());
        bp_mega.set_sys18(sys[1].handle());
        bp_mega.set_ctrl_h(c[1].handle());

        bp_scripted.set_handle(0x05000003u);
        bp_scripted.set_type(&bpt_scripted);
        bp_scripted.set_active(1u);
        bp_scripted.set_sys78(sys[0].handle());
        bp_scripted.set_sys18(sys[0].handle());
        bp_scripted.set_ctrl_h(c[1].handle());
    }

    mts::S4AiBypassEnv make_env(uint32_t days, uint32_t ticks) const {
        mts::S4AiBypassEnv e{};
        e.date_days              = days;
        e.date_ticks             = ticks;
        e.gal_pool               = gal_pool.data;
        e.null_gal               = null_gal.data;
        e.country_pool           = country_pool.data;
        e.null_country           = null_country.data;
        e.mega_pool              = mega_pool.data;
        e.null_mega              = null_mega.data;
        e.null_relation          = null_rel.data;
        e.null_diplo_obj         = null_diplo.data;
        e.use_trig_table         = false;
        e.allow_mock_tech_prereq = true;
        return e;
    }

    const uint8_t* resolve_gal(uint32_t h) const {
        const uint32_t idx = h & 0x00FFFFFFu;
        const uint32_t cap = *reinterpret_cast<const uint32_t*>(gal_pool.data + V462RefDbHdr::kCapacityOffset.bytes());
        if (idx < cap) {
            const auto* obj = reinterpret_cast<const uint8_t*>(gal_pool.slots[static_cast<size_t>(idx) * 2u + 1u]);
            if (obj && *reinterpret_cast<const uint32_t*>(obj + kFixtureGalObjHandleOff) == h) return obj;
        }
        return null_gal.data;
    }
    const CountryObj* resolve_country(uint32_t h) const {
        const uint32_t idx = h & 0x00FFFFFFu;
        const uint32_t cap = *reinterpret_cast<const uint32_t*>(country_pool.data + V462RefDbHdr::kCapacityOffset.bytes());
        if (idx < cap) {
            const auto* obj = reinterpret_cast<const CountryObj*>(country_pool.slots[static_cast<size_t>(idx) * 2u + 1u]);
            if (obj && obj->handle() == h) return obj;
        }
        return &null_country;
    }
    const MegaObj* resolve_mega(uint32_t h) const {
        const uint32_t idx = h & 0x00FFFFFFu;
        const uint32_t cap = *reinterpret_cast<const uint32_t*>(mega_pool.data + V462RefDbHdr::kCapacityOffset.bytes());
        if (idx < cap) {
            const auto* raw = reinterpret_cast<const uint8_t*>(mega_pool.slots[static_cast<size_t>(idx) * 2u + 1u]);
            if (raw && *reinterpret_cast<const uint32_t*>(raw + mts::s4_ai_rva::kMegaHandleOff) == h) {
                return reinterpret_cast<const MegaObj*>(raw);
            }
        }
        return &null_mega;
    }

    static uint8_t __fastcall oracle_can_use(const void* bp_v, const void* country_v) {
        const MockBpEnv& m = *active;
        const auto* bp = static_cast<const BypassObj*>(bp_v);
        const auto* co = static_cast<const CountryObj*>(country_v);
        const auto* bpt = *reinterpret_cast<const BpType* const*>(bp->data + mts::s4_ai_rva::kBypassTypePtrOff);
        if (!bpt || bpt->data[mts::s4_ai_rva::kBpTypeEnabledOff] == 0u) return 0u;

        // 0x00823510 check_usable
        if (bpt->data[mts::s4_ai_rva::kBpTypeChkUsableOff] != 0u) {
            const auto* ct = *reinterpret_cast<const uint8_t* const*>(co->data + mts::s4_ai_rva::kCountryTypePtrOff);
            const uint32_t f = ct ? *reinterpret_cast<const uint32_t*>(ct + mts::s4_ai_rva::kCountryTypeFlagsOff) : 0u;
            if (((f >> 21) & 1u) != 0u) {
                const uint32_t uc = *reinterpret_cast<const uint32_t*>(co->data + mts::s4_ai_rva::kCountryUsableBpCntOff);
                const auto* up = *reinterpret_cast<const void* const* const*>(co->data + mts::s4_ai_rva::kCountryUsableBpPtrOff);
                bool found = false;
                for (uint32_t i = 0u; i < uc; ++i) {
                    if (up[i] == bpt) { found = true; break; }
                }
                if (!found) return 0u;
            }
        }
        if (bp->data[mts::s4_ai_rva::kBypassActiveOff] == 0u) return 0u;

        // Mock scripted trigger / tech prereq gate
        const int32_t trig1_cnt = *reinterpret_cast<const int32_t*>(bpt->data + mts::s4_ai_rva::kBpTypeTrig1CntOff);
        if (trig1_cnt > 0 && m.scripted_global_allow == 0u) return 0u;
        const int32_t prereq_cnt = *reinterpret_cast<const int32_t*>(bpt->data + mts::s4_ai_rva::kBpTypePrereqCntOff);
        if (prereq_cnt > 0) {
            const int32_t vcnt = *reinterpret_cast<const int32_t*>(co->data + mts::s4_ai_rva::kCountryTechVecCntOff);
            if (vcnt <= 0) return 0u;
            const auto* vptr = *reinterpret_cast<const uint8_t* const*>(co->data + mts::s4_ai_rva::kCountryTechVecPtrOff);
            const int32_t lv = *reinterpret_cast<const int32_t*>(vptr + static_cast<size_t>(vcnt - 1) * 40u + 8u);
            if (lv < 1) return 0u;
        }

        // 0x006f0c20 HasExploredBypass
        if (bpt->data[mts::s4_ai_rva::kBpTypeReqExploredOff] != 0u) {
            const auto* ct = *reinterpret_cast<const uint8_t* const*>(co->data + mts::s4_ai_rva::kCountryTypePtrOff);
            const uint32_t f = ct ? *reinterpret_cast<const uint32_t*>(ct + mts::s4_ai_rva::kCountryTypeFlagsOff) : 0u;
            if (((f >> 21) & 1u) != 0u) {
                const uint32_t bp_h = *reinterpret_cast<const uint32_t*>(bp->data + kFixtureBypassHandleOff);
                const uint32_t ec   = *reinterpret_cast<const uint32_t*>(co->data + mts::s4_ai_rva::kCountryExpBpCntOff);
                const auto* ep      = *reinterpret_cast<const uint32_t* const*>(co->data + mts::s4_ai_rva::kCountryExpBpPtrOff);
                bool found = false;
                for (uint32_t i = 0u; i < ec; ++i) {
                    if (ep[i] == bp_h) { found = true; break; }
                }
                if (!found) return 0u;
            }
        }

        // sys78 + owner
        const uint32_t sys78_h = *reinterpret_cast<const uint32_t*>(bp->data + mts::s4_ai_rva::kBypassSystemOff);
        const uint8_t* sys78   = m.resolve_gal(sys78_h);
        uint32_t owner_h       = *reinterpret_cast<const uint32_t*>(sys78 + mts::s4_ai_rva::kGalObjOwnerCountryOff);
        const int32_t otype    = *reinterpret_cast<const int32_t*>(bp->data + mts::s4_ai_rva::kBypassOwnerTypeOff);
        if (otype == 6) {
            const uint32_t oh = *reinterpret_cast<const uint32_t*>(bp->data + mts::s4_ai_rva::kBypassOwnerHandleOff);
            const MegaObj* mo = m.resolve_mega(oh);
            if (mo != &m.null_mega) {
                owner_h = *reinterpret_cast<const uint32_t*>(mo->data + mts::s4_ai_rva::kMegaOwnerCountryOff);
            }
        }
        const CountryObj* owner = m.resolve_country(owner_h);

        // 0x0049d260 access + owner hostility
        if (owner->is_valid() && owner != co) {
            if (bpt->data[mts::s4_ai_rva::kBpTypeCheckAccessOff] != 0u) {
                const uint32_t s_idx = sys78_h & 0x00FFFFFFu;
                const int32_t ac     = *reinterpret_cast<const int32_t*>(co->data + mts::s4_ai_rva::kCountryAccessCntOff);
                bool has_acc = false;
                if (static_cast<int32_t>(s_idx) < ac) {
                    const uint16_t* ap = *reinterpret_cast<const uint16_t* const*>(co->data + mts::s4_ai_rva::kCountryAccessDataOff);
                    const uint16_t bits = ap[s_idx];
                    has_acc = ((bits & ((1u << 11) | 0x10u)) != 0u);
                } else {
                    has_acc = m.unbuilt_acc_bitmap_allow;
                }
                if (!has_acc) {
                    if (bpt->data[mts::s4_ai_rva::kBpTypeCheckHostileOff] == 0u) return 0u;
                    const uint32_t co_idx = co->handle() & 0x00FFFFFFu;
                    const int32_t hc = *reinterpret_cast<const int32_t*>(owner->data + mts::s4_ai_rva::kCountryHostileCntOff);
                    const uint8_t* hp = *reinterpret_cast<const uint8_t* const*>(owner->data + mts::s4_ai_rva::kCountryHostileDataOff);
                    const bool is_hos = (static_cast<int32_t>(co_idx) < hc) ? (((hp[co_idx] >> 1) & 1u) != 0u) : false;
                    if (!is_hos) return 0u;
                }
            }
        }

        // 0x006f1ec0 -> 0x006f1e40 controller closed borders / hostile
        const uint32_t ctrl_h = *reinterpret_cast<const uint32_t*>(bp->data + mts::s4_ai_rva::kBypassCtrlCountryOff);
        const CountryObj* ctrl = m.resolve_country(ctrl_h);
        if (!ctrl->is_valid()) {
            const uint32_t sys18_h = *reinterpret_cast<const uint32_t*>(bp->data + mts::s4_ai_rva::kBypassSys18Off);
            const uint8_t* sys18   = m.resolve_gal(sys18_h);
            const uint8_t s18_ok   = reinterpret_cast<uint8_t(__fastcall*)(const void*)>(
                (*reinterpret_cast<void* const* const*>(sys18))[1])(sys18);
            if (s18_ok == 0u) return 1u;
            ctrl = m.resolve_country(*reinterpret_cast<const uint32_t*>(sys18 + mts::s4_ai_rva::kGalObjCtrlCountryOff));
            if (!ctrl->is_valid()) return 1u;
        }
        if (ctrl == co) return 1u;

        // lookup relation in ctrl->diplo_obj->mgr->rel_map for co->handle()
        const RelObj* rel = &m.null_rel;
        const auto* d_obj = *reinterpret_cast<const uint8_t* const*>(ctrl->data + mts::s4_ai_rva::kCountryDiploObjOff);
        const auto* mgr   = d_obj ? *reinterpret_cast<const uint8_t* const*>(d_obj + 0x10) : nullptr;
        if (mgr) {
            const auto* rm   = mgr + mts::s4_ai_rva::kDiploMgrRelMapOff;
            const auto* keys = *reinterpret_cast<const uint32_t* const*>(rm + mts::s4_ai_rva::kRelMapKeysOff);
            const auto* vals = *reinterpret_cast<const void* const* const*>(rm + mts::s4_ai_rva::kRelMapValsOff);
            const int32_t cnt = *reinterpret_cast<const int32_t*>(rm + mts::s4_ai_rva::kRelMapCntOff);
            for (int32_t i = 0; i < cnt; ++i) {
                if (keys[i] == co->handle()) { rel = static_cast<const RelObj*>(vals[i]); break; }
            }
        }
        if ((rel->flags() & 8u) != 0u && (rel->flags() & 0xC000u) == 0u && rel->truce() == 0) {
            const uint32_t ctrl_idx = ctrl->handle() & 0x00FFFFFFu;
            const int32_t hc        = *reinterpret_cast<const int32_t*>(co->data + mts::s4_ai_rva::kCountryHostileCntOff);
            const uint8_t* hp       = *reinterpret_cast<const uint8_t* const*>(co->data + mts::s4_ai_rva::kCountryHostileDataOff);
            const bool is_hos       = (static_cast<int32_t>(ctrl_idx) < hc) ? (((hp[ctrl_idx] >> 1) & 1u) != 0u) : false;
            if (!is_hos) return 0u;
        }
        return 1u;
    }
};

#pragma warning(pop)

} // namespace

void test_bypass_cross_phase_and_fleetpath() {
    std::printf("[Test 6] S4A2b cross-phase CBypass::CanCountryUse cache + S4A3 fleet key...\n");

    MockBpEnv m{};
    m.init_all();
    MockBpEnv::active = &m;

    mts::S4AiBypassCache cache{};
    check_cond(cache.init_heap(), "S4AiBypassCache::init_heap allocates 16K 64B-aligned table");

    uint64_t calls = 0, hits = 0, cross_hits = 0, scope_hits = 0;
    auto eval_and_shadow = [&](const void* bp, const void* co, const mts::S4AiBypassEnv& env,
                               bool in_ai, uint64_t ai_ep, uint32_t s_depth, uint64_t s_ep) -> uint8_t {
        const uint8_t got = mts::s4_ai_bypass_can_use_eval(
            bp, co, cache, env, in_ai, ai_ep, s_depth, s_ep,
            &MockBpEnv::oracle_can_use, &calls, &hits, &cross_hits, &scope_hits);
        const uint8_t ref = MockBpEnv::oracle_can_use(bp, co);
        if (got != ref) {
            std::printf("    [MISMATCH] got=%u ref=%u in_ai=%d s_depth=%u\n", got, ref, in_ai ? 1 : 0, s_depth);
        }
        return got == ref ? got : 0xFFu;
    };

    auto env = m.make_env(10u, 3u);

    // 6A: Multi-country interleaved cross-phase hits (in_ai=false, search_depth=0, DailyUpdate/MicroUpdate)
    const void* bps[3]  = { &m.bp_gw, &m.bp_wh, &m.bp_mega };
    const void* cos[3]  = { &m.c[0], &m.c[1], &m.c[2] };
    bool ok_interleaved = true;
    for (int iter = 0; iter < 60; ++iter) {
        for (int b = 0; b < 3; ++b) {
            for (int ci = 0; ci < 3; ++ci) {
                if (eval_and_shadow(bps[b], cos[ci], env, false, 0u, 0u, 0u) == 0xFFu) {
                    ok_interleaved = false;
                }
            }
        }
    }
    check_cond(ok_interleaved && cross_hits >= 500u && hits == cross_hits,
               "in_ai==false interleaved 3-country x 3-bypass achieves >90% cross-phase hits with 0 mismatches");

    // 6B: Mid-tick bypass activation & type disable (SAME date_days/date_ticks!)
    m.bp_gw.set_active(0u);
    const uint8_t r_deact = eval_and_shadow(&m.bp_gw, &m.c[0], env, false, 0u, 0u, 0u);
    m.bp_gw.set_active(1u);
    const uint8_t r_react = eval_and_shadow(&m.bp_gw, &m.c[0], env, false, 0u, 0u, 0u);
    m.bpt_gw.set_enabled(0u);
    const uint8_t r_tdis  = eval_and_shadow(&m.bp_gw, &m.c[0], env, false, 0u, 0u, 0u);
    m.bpt_gw.set_enabled(1u);
    const uint8_t r_tena  = eval_and_shadow(&m.bp_gw, &m.c[0], env, false, 0u, 0u, 0u);
    check_cond(r_deact == 0u && r_react == 1u && r_tdis == 0u && r_tena == 1u,
               "mid-tick bypass activation and bp_type disable immediately update with 0 stale hits");

    // 6C: Mid-tick system owner, controller fallback (sys18), and megastructure owner flips
    m.acc_buf[0][0] = 0u; // c[0] has no access bitmap permission for sys[0] -> allowed ONLY when sys[0] owner == c[0] or invalid
    const uint8_t r_noacc = eval_and_shadow(&m.bp_gw, &m.c[0], env, false, 0u, 0u, 0u);
    m.sys[0].set_owner(m.c[0].handle());
    const uint8_t r_own0  = eval_and_shadow(&m.bp_gw, &m.c[0], env, false, 0u, 0u, 0u);
    m.sys[0].set_owner(m.c[1].handle());
    m.acc_buf[0][0] = (1u << 11);

    // Controller fallback sys18 test: set ctrl_h invalid, then flip sys[0].ctrl_h to c[1] with closed borders!
    m.rel_01.set_flags(0x8u); // closed borders between c[1] and c[0]
    const uint8_t r_cb1 = eval_and_shadow(&m.bp_gw, &m.c[0], env, false, 0u, 0u, 0u);
    m.bp_gw.set_ctrl_h(0xFFFFFFFFu); // invalid -> falls back to sys[0].ctrl (c[1] -> still 0)
    const uint8_t r_fb0 = eval_and_shadow(&m.bp_gw, &m.c[0], env, false, 0u, 0u, 0u);
    m.sys[0].set_ctrl(m.c[0].handle()); // flip sys18 controller mid-tick -> allowed!
    const uint8_t r_fb1 = eval_and_shadow(&m.bp_gw, &m.c[0], env, false, 0u, 0u, 0u);
    m.bp_gw.set_ctrl_h(m.c[1].handle());
    m.sys[0].set_ctrl(m.c[1].handle());
    m.rel_01.set_flags(0u);

    // Megastructure owner flip mid-tick
    m.acc_buf[0][1] = 0u; // deny sys[1] access bitmap when owner != c[0]
    const uint8_t r_mega_deny = eval_and_shadow(&m.bp_mega, &m.c[0], env, false, 0u, 0u, 0u);
    m.mega0.set_owner(m.c[0].handle());
    const uint8_t r_mega_own0 = eval_and_shadow(&m.bp_mega, &m.c[0], env, false, 0u, 0u, 0u);
    m.mega0.set_owner(m.c[1].handle());
    m.acc_buf[0][1] = (1u << 11);

    // Destroyed/missing megastructure handle falls back cleanly without stale result
    m.bp_mega.set_owner_h(0x02000003u); // unpopulated slot 3 -> null_mega
    const uint8_t r_mega_null = eval_and_shadow(&m.bp_mega, &m.c[0], env, false, 0u, 0u, 0u);
    m.bp_mega.set_owner_h(0x02000001u);

    const bool sub6c_ok = (r_noacc == 0u && r_own0 == 1u && r_cb1 == 0u && r_fb0 == 0u && r_fb1 == 1u &&
                           r_mega_deny == 0u && r_mega_own0 == 1u && r_mega_null == 1u);
    if (!sub6c_ok) {
        std::printf("    [DEBUG 6C] noacc=%u own0=%u cb1=%u fb0=%u fb1=%u m_deny=%u m_own0=%u m_null=%u\n",
                    r_noacc, r_own0, r_cb1, r_fb0, r_fb1, r_mega_deny, r_mega_own0, r_mega_null);
    }
    check_cond(sub6c_ok,
               "mid-tick sys78 owner, sys18 controller fallback, and megastructure owner flips stay 100% bit-exact");

    // 6D: War / Closed Borders / Truce / Hostility / Explored / Usable / Tech / Unbuilt-bitmap fallback
    m.rel_01.set_flags(0x8u);
    const uint8_t w_closed = eval_and_shadow(&m.bp_gw, &m.c[0], env, false, 0u, 0u, 0u);
    m.rel_01.set_truce(30); // truce opens bypass!
    const uint8_t w_truce  = eval_and_shadow(&m.bp_gw, &m.c[0], env, false, 0u, 0u, 0u);
    m.rel_01.set_truce(0);
    m.hos_buf[0][1] = (1u << 1); // war / hostile to c[1] opens bypass!
    const uint8_t w_war    = eval_and_shadow(&m.bp_gw, &m.c[0], env, false, 0u, 0u, 0u);
    m.hos_buf[0][1] = 0u;
    m.rel_01.set_flags(0x4008u); // special 0x4000 diplomacy flag opens bypass!
    const uint8_t w_f4k    = eval_and_shadow(&m.bp_gw, &m.c[0], env, false, 0u, 0u, 0u);
    m.rel_01.set_flags(0u);

    // Wormhole exploration & usable bypass type flip mid-tick
    const uint8_t wh_c2_no = eval_and_shadow(&m.bp_wh, &m.c[2], env, false, 0u, 0u, 0u);
    m.usable_buf[2][0] = &m.bpt_wh;
    m.c[2].set_usable(m.usable_buf[2], 1u);
    const uint8_t wh_c2_u  = eval_and_shadow(&m.bp_wh, &m.c[2], env, false, 0u, 0u, 0u); // usable added, still unexplored -> 0
    m.exp_buf[2][0] = 0x05000001u;
    m.c[2].set_explored(m.exp_buf[2], 1u);
    const uint8_t wh_c2_ok = eval_and_shadow(&m.bp_wh, &m.c[2], env, false, 0u, 0u, 0u); // explored -> 1!

    // Country-type mutation + Tech prerequisite unlock & in-place level update
    m.bpt_gw.set_prereq_cnt(1);
    const uint8_t t_pre0 = eval_and_shadow(&m.bp_gw, &m.c[0], env, false, 0u, 0u, 0u);
    *reinterpret_cast<int32_t*>(m.tech_vec_buf[0] + 8) = 1;
    m.c[0].set_tech_vecs(m.tech_vec_buf[0], 1, m.tech_map_buf[0], 4);
    const uint8_t t_pre1 = eval_and_shadow(&m.bp_gw, &m.c[0], env, false, 0u, 0u, 0u);
    *reinterpret_cast<int32_t*>(m.tech_vec_buf[0] + 8) = 0; // in-place level flip with same vec ptr & count!
    const uint8_t t_pre_rev = eval_and_shadow(&m.bp_gw, &m.c[0], env, false, 0u, 0u, 0u);
    *reinterpret_cast<int32_t*>(m.tech_vec_buf[0] + 8) = 1;
    m.bpt_gw.set_prereq_cnt(0);

    m.c[2].set_type(&m.ctype_fallen); // fallen/special country_type ignores bit 21 explored/usable restrictions
    m.c[2].set_usable(m.usable_buf[2], 0u);
    const uint8_t wh_c2_fallen = eval_and_shadow(&m.bp_wh, &m.c[2], env, false, 0u, 0u, 0u);
    m.c[2].set_type(&m.ctype_norm);

    // Unbuilt access bitmap (access_cnt == 0): outside search_scope must NOT cache stale; inside search_scope MUST cache!
    m.c[0].set_access(m.acc_buf[0], 0);
    m.unbuilt_acc_bitmap_allow = true;
    const uint8_t ub0 = eval_and_shadow(&m.bp_gw, &m.c[0], env, false, 0u, 0u, 0u);
    m.unbuilt_acc_bitmap_allow = false;
    const uint8_t ub1 = eval_and_shadow(&m.bp_gw, &m.c[0], env, false, 0u, 0u, 0u);
    const uint64_t sh_before = scope_hits;
    const uint8_t ub_sc0 = eval_and_shadow(&m.bp_gw, &m.c[0], env, false, 0u, 1u, 55u);
    const uint8_t ub_sc1 = eval_and_shadow(&m.bp_gw, &m.c[0], env, false, 0u, 1u, 55u);
    check_cond(scope_hits == sh_before + 1u, "unbuilt access bitmap caches safely inside FleetFindPath search scope");
    m.c[0].set_access(m.acc_buf[0], 8);
    m.unbuilt_acc_bitmap_allow = true;

    check_cond(w_closed == 0u && w_truce == 1u && w_war == 1u && w_f4k == 1u &&
               wh_c2_no == 0u && wh_c2_u == 0u && wh_c2_ok == 1u && wh_c2_fallen == 1u &&
               t_pre0 == 0u && t_pre1 == 1u && t_pre_rev == 0u &&
               ub0 == 1u && ub1 == 0u && ub_sc0 == 0u && ub_sc1 == 0u,
               "war/closed-borders/truce/hostility/explored/usable/tech/unbuilt-bitmap flips stay 100% bit-exact");

    // 6E: Scripted bypass isolation + SearchScope epoch rollover + Date rollover
    m.scripted_global_allow = 1u;
    const uint8_t sc_out0 = eval_and_shadow(&m.bp_scripted, &m.c[0], env, false, 0u, 0u, 0u);
    m.scripted_global_allow = 0u; // mutated while search_depth == 0 -> must NOT be cached!
    const uint8_t sc_out1 = eval_and_shadow(&m.bp_scripted, &m.c[0], env, false, 0u, 0u, 0u);

    m.scripted_global_allow = 1u;
    const uint64_t sh_s0 = scope_hits;
    const uint8_t sc_in0 = eval_and_shadow(&m.bp_scripted, &m.c[0], env, false, 0u, 1u, 101u);
    const uint8_t sc_in1 = eval_and_shadow(&m.bp_scripted, &m.c[0], env, false, 0u, 1u, 101u); // hits SearchScope
    const uint8_t sc_in2 = eval_and_shadow(&m.bp_scripted, &m.c[0], env, false, 0u, 1u, 101u); // hits SearchScope
    m.scripted_global_allow = 0u;
    const uint8_t sc_in_next = eval_and_shadow(&m.bp_scripted, &m.c[0], env, false, 0u, 1u, 102u); // new FleetFindPath epoch!

    // Date tick advance + UpdateAI epoch isolation
    env.date_ticks = 4u;
    const uint8_t d_roll = eval_and_shadow(&m.bp_gw, &m.c[0], env, false, 0u, 0u, 0u);
    const uint8_t ai_ep1 = eval_and_shadow(&m.bp_scripted, &m.c[0], env, true, 0x0000000400000001ULL, 0u, 0u);
    const uint8_t ai_ep1b = eval_and_shadow(&m.bp_scripted, &m.c[0], env, true, 0x0000000400000001ULL, 0u, 0u);
    m.scripted_global_allow = 1u;
    const uint8_t ai_ep2 = eval_and_shadow(&m.bp_scripted, &m.c[0], env, true, 0x0000000400000002ULL, 0u, 0u);

    check_cond(sc_out0 == 1u && sc_out1 == 0u &&
               sc_in0 == 1u && sc_in1 == 1u && sc_in2 == 1u && scope_hits == sh_s0 + 2u &&
               sc_in_next == 0u && d_roll == 1u && ai_ep1 == 0u && ai_ep1b == 0u && ai_ep2 == 1u,
               "scripted bypass, FleetFindPath SearchScope epochs, date advance, and AiEpoch isolation have 0 stale hits");

    // 6F: S4A3 s4_ai_fleet_effective_key verification
    const uint64_t ctx_no_fleet_flag[4] = { 0x1111222233334444ULL, 0xAAAAULL, 0ULL, (0x08ULL << 32) };
    const uint64_t ctx_with_flag40[4]   = { 0x1111222233334444ULL, 0xAAAAULL, 0ULL, (0x48ULL << 32) };
    check_cond(mts::s4_ai_fleet_effective_key(0u, ctx_no_fleet_flag) == 0ULL,
               "S4A3 variant 0 ignores fleet* when ctx_flags bit 6 (0x40) is clear");
    check_cond(mts::s4_ai_fleet_effective_key(0u, ctx_with_flag40) == 0x1111222233334444ULL,
               "S4A3 variant 0 keys on fleet* when ctx_flags bit 6 (0x40) is set");
    check_cond(mts::s4_ai_fleet_effective_key(1u, ctx_with_flag40) == 0ULL,
               "S4A3 variant 1 (PassAlt) always ignores fleet* even when ctx_flags bit 6 is set");

    cache.free_heap();
    MockBpEnv::active = nullptr;
}

// ============================================================================
// Test 7: Multi-Threaded Concurrent Core Stress + Default-Off Contract
// ============================================================================
void test_multithreaded_and_contract() {
    std::printf("[Test 7] Concurrent 8-thread stress & default-off lifecycle contract...\n");

    // Verify MTS_OPT_S4_AI default-off contract
    SetEnvironmentVariableW(L"MTS_OPT_S4_AI", nullptr);
    mts::MtContext ctx{};
    const mts::OptModuleResult r = mts::init_opt_s4_ai(ctx);
    check_cond(!r.enabled && !r.installed && r.hooks_ok == 0u && r.hooks_failed == 0u,
               "init_opt_s4_ai returns disabled when MTS_OPT_S4_AI is unset");

    char jbuf[256]{};
    size_t jpos = 0;
    mts::append_opt_s4_ai_json(jbuf, sizeof(jbuf), &jpos);
    check_cond(std::strcmp(jbuf, "{\"enabled\": false}") == 0, "disabled JSON matches exact contract");

    // 8 threads concurrently exercising pure algorithms (incl. per-thread S4AiBypassCache)
    MockBpEnv shared_bp_env{};
    shared_bp_env.init_all();
    MockBpEnv::active = &shared_bp_env;
    const auto shared_env = shared_bp_env.make_env(22u, 7u);

    std::atomic<int> failures{0};
    std::vector<std::thread> threads;
    for (uint32_t tid = 0; tid < 8u; ++tid) {
        threads.emplace_back([tid, &failures, &shared_bp_env, &shared_env]() {
            if (!mts::s4_ai_run_resumable_dijkstra_selftest(0x1000u + tid * 97u, 15u)) {
                failures.fetch_add(1, std::memory_order_relaxed);
            }
            mts::S4AiPlanetModCache pmc{};
            int32_t ids[32];
            int64_t vals[64]{};
            for (int32_t i = 0; i < 32; ++i) {
                ids[i] = i * 3 + static_cast<int32_t>(tid);
                vals[i * 2] = static_cast<int64_t>(i + 1) * 100000LL;
            }
            pmc.build(tid + 1u, &pmc, ids, vals, 32, nullptr);
            for (int32_t i = 0; i < 32; ++i) {
                if (pmc.lookup(ids[i]) != vals[i * 2]) {
                    failures.fetch_add(1, std::memory_order_relaxed);
                }
            }

            mts::S4AiBypassCache bpc{};
            if (!bpc.init_heap()) {
                failures.fetch_add(1, std::memory_order_relaxed);
                return;
            }
            uint64_t bcalls = 0, bhits = 0, bcross = 0, bscope = 0;
            const void* bps[4] = { &shared_bp_env.bp_gw, &shared_bp_env.bp_wh, &shared_bp_env.bp_mega, &shared_bp_env.bp_scripted };
            for (uint32_t step = 0u; step < 120u; ++step) {
                const void* bp = bps[(step + tid) & 3u];
                const void* co = &shared_bp_env.c[(step + tid) % 3u];
                const bool  in_scope = ((step % 5u) == 4u);
                const uint8_t got = mts::s4_ai_bypass_can_use_eval(
                    bp, co, bpc, shared_env, false, 0u, in_scope ? 1u : 0u, in_scope ? (100u + tid) : 0u,
                    &MockBpEnv::oracle_can_use, &bcalls, &bhits, &bcross, &bscope);
                if (got != MockBpEnv::oracle_can_use(bp, co)) {
                    failures.fetch_add(1, std::memory_order_relaxed);
                }
            }
            if (bcross == 0u || bscope == 0u) {
                failures.fetch_add(1, std::memory_order_relaxed);
            }
            bpc.free_heap();
        });
    }
    for (auto& th : threads) th.join();
    MockBpEnv::active = nullptr;
    check_cond(failures.load() == 0, "8-thread concurrent stress test (incl. S4AiBypassCache) completed with 0 failures");
}

// ============================================================================
// Test 8: Live PE64 Signature, Patch & CTrigger Vtable Scan on stellaris.exe
// ============================================================================
bool rva_to_file_offset(const IMAGE_NT_HEADERS64* nt, uint32_t rva, size_t file_size, size_t* out_off) {
    const IMAGE_SECTION_HEADER* sec = IMAGE_FIRST_SECTION(nt);
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i, ++sec) {
        const uint32_t sec_va  = sec->VirtualAddress;
        const uint32_t sec_sz  = std::max(sec->Misc.VirtualSize, sec->SizeOfRawData);
        if (rva >= sec_va && rva < sec_va + sec_sz) {
            const uint32_t delta = rva - sec_va;
            if (delta < sec->SizeOfRawData) {
                const size_t off = static_cast<size_t>(sec->PointerToRawData) + delta;
                if (off < file_size) {
                    *out_off = off;
                    return true;
                }
            }
        }
    }
    return false;
}

void test_live_pe64_stellaris() {
    std::printf("[Test 8] Live PE64 signature, 29B patch & .rdata CTrigger scan on stellaris.exe...\n");
    const char* exe_path = "D:\\SteamLibrary\\steamapps\\common\\Stellaris_4.6.2\\stellaris.exe";
    FILE* fp = nullptr;
    if (fopen_s(&fp, exe_path, "rb") != 0 || !fp) {
        exe_path = "D:\\SteamLibrary\\steamapps\\common\\Stellaris\\stellaris.exe";
        fopen_s(&fp, exe_path, "rb");
    }
    if (!fp) {
        std::printf("  [SKIP] stellaris.exe not found at %s\n", exe_path);
        return;
    }
    std::fseek(fp, 0, SEEK_END);
    const long fsz_l = std::ftell(fp);
    std::fseek(fp, 0, SEEK_SET);
    check_cond(fsz_l > 0, "stellaris.exe opened cleanly (read-only)");
    const size_t fsz = static_cast<size_t>(fsz_l);
    std::vector<uint8_t> raw(fsz);
    const size_t nread = std::fread(raw.data(), 1, fsz, fp);
    std::fclose(fp);
    check_cond(nread == fsz, "stellaris.exe fully read");

    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(raw.data());
    const auto* nt  = reinterpret_cast<const IMAGE_NT_HEADERS64*>(raw.data() + dos->e_lfanew);
    check_cond(dos->e_magic == IMAGE_DOS_SIGNATURE && nt->Signature == IMAGE_NT_SIGNATURE, "valid PE64 headers");
    const uint64_t ib = nt->OptionalHeader.ImageBase;
    check_cond(ib == 0x140000000ULL, "ImageBase == 0x140000000");

    // Verify all 14/14 verify table sites byte-for-byte
    const mts::S4AiVerifyEntry* tbl = nullptr;
    const size_t tbl_cnt = mts::get_s4_ai_verify_table(&tbl);
    check_cond(tbl_cnt == 14u, "verify table has exact 14 sites");

    size_t matched = 0;
    for (size_t i = 0; i < tbl_cnt; ++i) {
        size_t off = 0;
        const bool ok_off = rva_to_file_offset(nt, tbl[i].rva, fsz, &off);
        const bool ok_cmp = ok_off && (off + tbl[i].len <= fsz) &&
                            (std::memcmp(raw.data() + off, tbl[i].expected_bytes, tbl[i].len) == 0);
        if (!ok_cmp) {
            std::printf("    [FAIL] Site %s @ 0x%08x mismatch!\n", tbl[i].name, tbl[i].rva);
        } else {
            ++matched;
        }
    }
    check_cond(matched == tbl_cnt, "all 14/14 S4A hook/patch expected byte signatures match stellaris.exe");

    // Verify untouched loop tail at 0x017d25dd..0x017d25e4 immediately after our 29B SumCountry patch
    const uint8_t* p_exp = nullptr;
    const uint8_t* p_pat = nullptr;
    size_t p_len = 0;
    mts::s4_ai_get_sum_country_patch(&p_exp, &p_pat, &p_len);
    check_cond(p_len == 29u, "SumCountry patch is exactly 29 bytes (<= 32B verify_all.py window)");
    size_t tail_off = 0;
    const uint8_t expected_tail[8] = { 0x48, 0xff, 0xc0, 0x49, 0x3b, 0xc3, 0x7c, 0xdb };
    const bool tail_ok = rva_to_file_offset(nt, mts::s4_ai_rva::kSumCountryLoopPatch + 29u, fsz, &tail_off) &&
                         (std::memcmp(raw.data() + tail_off, expected_tail, sizeof(expected_tail)) == 0);
    check_cond(tail_ok, "SumCountry untouched loop tail (0x017d25dd..0x017d25e4: inc rax; cmp rax, r11; jl 0x017d25c0) verified");

    // Run offline equivalent of S4A6 .rdata CTrigger vtable scanner on stellaris.exe
    const IMAGE_SECTION_HEADER* sec_text  = nullptr;
    const IMAGE_SECTION_HEADER* sec_rdata = nullptr;
    const IMAGE_SECTION_HEADER* sec = IMAGE_FIRST_SECTION(nt);
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i, ++sec) {
        if (std::memcmp(sec->Name, ".text", 5) == 0)  sec_text  = sec;
        if (std::memcmp(sec->Name, ".rdata", 6) == 0) sec_rdata = sec;
    }
    check_cond(sec_text != nullptr && sec_rdata != nullptr, "found .text and .rdata sections");

    if (sec_text && sec_rdata) {
        const uint64_t text_va_lo  = ib + sec_text->VirtualAddress;
        const uint64_t text_va_hi  = text_va_lo + sec_text->SizeOfRawData;
        const uint64_t va_eval     = ib + mts::s4_ai_rva::kTriggerEvaluate;
        const uint64_t va_chk      = ib + mts::s4_ai_rva::kTriggerCheckScope;
        const uint64_t va_and      = ib + mts::s4_ai_rva::kAndTriggerEvalImpl;
        const uint64_t va_or       = ib + mts::s4_ai_rva::kOrTriggerEvalImpl;
        const uint64_t va_scripted = ib + mts::s4_ai_rva::kScriptedTriggerEvalImpl;

        const auto* qwords = reinterpret_cast<const uint64_t*>(raw.data() + sec_rdata->PointerToRawData);
        const size_t total_q = sec_rdata->SizeOfRawData / sizeof(uint64_t);

        uint32_t total_vt = 0, cnt_and = 0, cnt_or = 0, cnt_scr = 0, cnt_leaf = 0, max_probe = 0;
        uint32_t cnt_always = 0, cnt_country_type = 0, cnt_nor = 0;
        std::vector<uint64_t> hash_tbl(4096u, 0ULL);
        uint32_t insert_fail = 0;

        for (size_t i = 0; i + 24u < total_q; ++i) {
            if (qwords[i + 2] != va_eval || qwords[i + 23] != va_chk) continue;
            const uint64_t fn_impl = qwords[i + 3];
            const uint64_t fn_mask = qwords[i + 14];
            if (fn_impl < text_va_lo || fn_impl >= text_va_hi) continue;
            if (fn_mask < text_va_lo || fn_mask + 16u > text_va_hi) continue;
            const size_t mask_off = static_cast<size_t>(sec_text->PointerToRawData) +
                                    static_cast<size_t>(fn_mask - text_va_lo);
            uint64_t mask = 0;
            if (!mts::s4_ai_decode_scope_mask_stub(raw.data() + mask_off, 16u, &mask)) continue;

            ++total_vt;
            if (fn_impl == va_and)           ++cnt_and;
            else if (fn_impl == va_or)       ++cnt_or;
            else if (fn_impl == va_scripted) ++cnt_scr;
            else                             ++cnt_leaf;

            if (fn_impl == ib + mts::s4_ai_rva::kAlwaysTriggerEvalImpl)      ++cnt_always;
            if (fn_impl == ib + mts::s4_ai_rva::kIsCountryTypeEvalImpl)      ++cnt_country_type;
            if (fn_impl == ib + mts::s4_ai_rva::kNorTriggerEvalImpl)         ++cnt_nor;

            const uint64_t vt_va = ib + sec_rdata->VirtualAddress + i * 8u;
            uint32_t slot = static_cast<uint32_t>(((vt_va >> 3) * 11400714819323198485ULL) >> 52) & 4095u;
            bool placed = false;
            for (uint32_t p = 0u; p < 32u; ++p) {
                if (hash_tbl[slot] == 0ULL) {
                    hash_tbl[slot] = vt_va;
                    if (p + 1u > max_probe) max_probe = p + 1u;
                    placed = true;
                    break;
                }
                slot = (slot + 1u) & 4095u;
            }
            if (!placed) ++insert_fail;
        }
        std::printf("  S4A6 live .rdata scan: %u vtables (And=%u Or=%u Scripted=%u Leaf=%u Always=%u CountryType=%u Nor=%u max_probe=%u fails=%u)\n",
                    total_vt, cnt_and, cnt_or, cnt_scr, cnt_leaf, cnt_always, cnt_country_type, cnt_nor, max_probe, insert_fail);
        check_cond(total_vt >= 1100u, "S4A6 .rdata scanner discovers >= 1,100 CTrigger vtables");
        check_cond(cnt_and >= 1u && cnt_or >= 1u && cnt_scr >= 1u && cnt_leaf >= 1000u,
                   "S4A6 discovers And, Or, Scripted, and >= 1,000 Leaf trigger vtables");
        check_cond(cnt_always >= 1u && cnt_country_type >= 1u && cnt_nor >= 1u,
                   "S4A6 discovers Always, IsCountryType, and Nor vtables used by pure bypass triggers");
        check_cond(insert_fail == 0u && max_probe <= 16u,
                   "S4A6 4096-entry immutable hash table inserts 100% of vtables with low probe length");

        // Verify Stage 7C bypass & prerequisite RVAs in stellaris.exe
        size_t off_pr = 0;
        const bool ok_pr_list = rva_to_file_offset(nt, mts::s4_ai_rva::kPrereqListVtRva, fsz, &off_pr) &&
                                (*reinterpret_cast<const uint64_t*>(raw.data() + off_pr + 8) == ib + 0x00b21530ULL);
        const bool ok_pr_or   = rva_to_file_offset(nt, mts::s4_ai_rva::kPrereqOrListVtRva, fsz, &off_pr) &&
                                (*reinterpret_cast<const uint64_t*>(raw.data() + off_pr + 8) == ib + 0x00b21ae0ULL);
        const bool ok_pr_tech = rva_to_file_offset(nt, mts::s4_ai_rva::kPrereqTechVtRva, fsz, &off_pr) &&
                                (*reinterpret_cast<const uint64_t*>(raw.data() + off_pr + 8) == ib + 0x00b20af0ULL);
        check_cond(ok_pr_list && ok_pr_or && ok_pr_tech,
                   "Stage 7C prerequisite vtables (kPrereqListVtRva, kPrereqOrListVtRva, kPrereqTechVtRva) match stellaris.exe");

        struct AuxSig { const char* name; uint32_t rva; uint8_t bytes[12]; };
        const AuxSig aux_sigs[] = {
            { "BypassRelCheck_0x006f1e40", 0x006f1e40u, { 0x48,0x89,0x5c,0x24,0x08,0x57,0x48,0x83,0xec,0x20,0x48,0x8b } },
            { "BypassUsable_0x00823510",   0x00823510u, { 0x48,0x8b,0x81,0x28,0x2f,0x00,0x00,0x4c,0x8b,0xca,0x4c,0x8b } },
            { "BypassExplored_0x00823570", 0x00823570u, { 0x48,0x8b,0x42,0x50,0x4c,0x8b,0xd1,0x80,0xb8,0x67,0x06,0x00 } },
            { "CountryAccess_0x00824440",  0x00824440u, { 0x48,0x89,0x5c,0x24,0x08,0x48,0x89,0x74,0x24,0x10,0x57,0x48 } },
            { "CountryHostile_0x008246d0", 0x008246d0u, { 0x48,0x89,0x5c,0x24,0x08,0x57,0x48,0x83,0xec,0x20,0x48,0x8b } },
            { "AlwaysEval_0x01b02a00",     0x01b02a00u, { 0x0f,0xb6,0x81,0x20,0x02,0x00,0x00,0xc3,0xcc,0xcc,0xcc,0xcc } },
            { "CountryTypeEval_0x01b400a0",0x01b400a0u, { 0x48,0x83,0xec,0x28,0x4c,0x8b,0xc1,0x48,0x8b,0xca,0xe8,0x01 } },
            { "FleetPassAlt_0x00f8a420",   0x00f8a420u, { 0x48,0x89,0x5c,0x24,0x08,0x48,0x89,0x74,0x24,0x10,0x57,0x48 } },
        };
        bool aux_ok = true;
        for (const auto& s : aux_sigs) {
            size_t o = 0;
            if (!rva_to_file_offset(nt, s.rva, fsz, &o) || o + 12u > fsz ||
                std::memcmp(raw.data() + o, s.bytes, 12u) != 0)
            {
                std::printf("    [FAIL] Aux RVA %s @ 0x%08x mismatch!\n", s.name, s.rva);
                aux_ok = false;
            }
        }
        check_cond(aux_ok, "all 8 Stage 7C audited bypass/trigger/fleetpath helper RVAs match stellaris.exe");
    }
}

void test_phase2d_sparse_pool_resolvers() {
    std::printf("\n[Test 9] Phase 2D-1a Sparse CEntityPool Resolvers & Signed max_id() Contracts\n");

    struct Slot16 {
        uint64_t meta = 0;
        const void* ptr = nullptr;
    };
    struct SparsePool {
        uint8_t             hdr[0x80]{}; // >= 0x78B derived pool header compatibility
        std::vector<Slot16> slots;

        void init(uint32_t cap, int32_t max_id) {
            std::memset(hdr, 0, sizeof(hdr));
            slots.assign(cap, Slot16{});
            *reinterpret_cast<Slot16**>(hdr + V462RefDbHdr::kSlotsOffset.bytes())    = cap ? slots.data() : nullptr;
            *reinterpret_cast<uint32_t*>(hdr + V462RefDbHdr::kCapacityOffset.bytes()) = cap;
            *reinterpret_cast<int32_t*>(hdr + V462RefDbHdr::kMaxIdOffset.bytes())     = max_id;
        }
        void put(uint32_t idx, const void* obj) { slots[idx].ptr = obj; }
    };

    // 1. Empty pool (max_id == -1, cap == 0) & highest valid slot (77) >> active count (2)
    SparsePool empty_gal{}, sparse_gal{}, sparse_bp{}, sparse_country{}, sparse_mega{}, sparse_storm{};
    empty_gal.init(0u, -1);
    check_cond(mts::s4_ai_test_read_galobj_max_id(empty_gal.hdr) == -1,
               "Phase 2D-1a: empty CGalacticObject pool reports signed max_id == -1 (num_sys == 0 fallback)");

    alignas(16) uint8_t null_gal[32]{}, gal_0[32]{}, gal_77_v1[32]{}, gal_77_v2[32]{};
    *reinterpret_cast<uint32_t*>(null_gal  + kFixtureGalObjHandleOff) = 0xFFFFFFFFu;
    *reinterpret_cast<uint32_t*>(gal_0     + kFixtureGalObjHandleOff) = 0x01000000u;
    *reinterpret_cast<uint32_t*>(gal_77_v1 + kFixtureGalObjHandleOff) = 0x0300004Du; // slot 77, gen 3
    *reinterpret_cast<uint32_t*>(gal_77_v2 + kFixtureGalObjHandleOff) = 0x0400004Du; // slot 77, gen 4

    sparse_gal.init(128u, 77); // only 2 active stars, slots 1..76 are nullptr / sentinel holes!
    sparse_gal.put(0u, gal_0);
    sparse_gal.put(35u, null_gal); // interior sentinel hole
    sparse_gal.put(77u, gal_77_v1);

    check_cond(mts::s4_ai_test_read_galobj_max_id(sparse_gal.hdr) == 77,
               "Phase 2D-1a: sparse CGalacticObject pool preserves max_id == 77 (>> 2 active stars)");
    check_cond(mts::s4_ai_test_resolve_galobj(empty_gal.hdr, null_gal, 0x01000000u) == null_gal &&
               mts::s4_ai_test_resolve_galobj(sparse_gal.hdr, null_gal, 0x01000010u) == null_gal &&
               mts::s4_ai_test_resolve_galobj(sparse_gal.hdr, null_gal, 0x01000023u) == null_gal &&
               mts::s4_ai_test_resolve_galobj(sparse_gal.hdr, null_gal, 0x0300004Du) == gal_77_v1,
               "Phase 2D-1a: CGalacticObject resolver skips empty/hole/sentinel slots and hits sparse slot 77");

    // Slot reuse: slot 77 recycled from gen 3 -> gen 4
    sparse_gal.put(77u, gal_77_v2);
    check_cond(mts::s4_ai_test_resolve_galobj(sparse_gal.hdr, null_gal, 0x0300004Du) == null_gal &&
               mts::s4_ai_test_resolve_galobj(sparse_gal.hdr, null_gal, 0x0400004Du) == gal_77_v2,
               "Phase 2D-1a: CGalacticObject slot reuse invalidates stale gen-3 handle and resolves gen-4");

    // 2. CBypass (+0x08), CCountry (+0x20), CMegastructure (+0x08), and CCosmicStorm (+0x20) sparse & recycling checks
    alignas(16) uint8_t null_bp[32]{}, bp_51_v1[32]{}, bp_51_v2[32]{};
    *reinterpret_cast<uint32_t*>(null_bp  + kFixtureBypassHandleOff) = 0xFFFFFFFFu;
    *reinterpret_cast<uint32_t*>(bp_51_v1 + kFixtureBypassHandleOff) = 0x02000033u;
    *reinterpret_cast<uint32_t*>(bp_51_v2 + kFixtureBypassHandleOff) = 0x09000033u;
    sparse_bp.init(64u, 51);
    sparse_bp.put(51u, bp_51_v1);
    check_cond(mts::s4_ai_test_resolve_bypass(sparse_bp.hdr, null_bp, 0x02000033u) == bp_51_v1 &&
               mts::s4_ai_test_resolve_bypass(sparse_bp.hdr, null_bp, 0x02000005u) == null_bp,
               "Phase 2D-1a: CBypass (+0x08) resolves high sparse slot 51 and skips interior hole 5");
    sparse_bp.put(51u, bp_51_v2);
    check_cond(mts::s4_ai_test_resolve_bypass(sparse_bp.hdr, null_bp, 0x02000033u) == null_bp &&
               mts::s4_ai_test_resolve_bypass(sparse_bp.hdr, null_bp, 0x09000033u) == bp_51_v2,
               "Phase 2D-1a: CBypass slot recycling invalidates old generation handle");

    alignas(16) uint8_t null_c[64]{}, c_44[64]{};
    *reinterpret_cast<uint32_t*>(null_c + kFixtureCountryHandleOff) = 0xFFFFFFFFu;
    *reinterpret_cast<uint32_t*>(c_44   + kFixtureCountryHandleOff) = 0x0500002Cu;
    sparse_country.init(64u, 44);
    sparse_country.put(44u, c_44);
    check_cond(mts::s4_ai_test_resolve_country(sparse_country.hdr, null_c, 0x0500002Cu) == c_44 &&
               mts::s4_ai_test_resolve_country(sparse_country.hdr, null_c, 0x0600002Cu) == null_c,
               "Phase 2D-1a: CCountry (+0x20) resolves sparse slot 44 and rejects wrong generation");

    alignas(16) uint8_t null_m[32]{}, m_29[32]{};
    *reinterpret_cast<uint32_t*>(null_m + mts::s4_ai_rva::kMegaHandleOff) = 0xFFFFFFFFu;
    *reinterpret_cast<uint32_t*>(m_29   + mts::s4_ai_rva::kMegaHandleOff) = 0x0700001Du;
    sparse_mega.init(64u, 29);
    sparse_mega.put(29u, m_29);
    check_cond(mts::s4_ai_test_resolve_megastructure(sparse_mega.hdr, null_m, 0x0700001Du) == m_29 &&
               mts::s4_ai_test_resolve_megastructure(sparse_mega.hdr, null_m, 0x0800001Du) == null_m,
               "Phase 2D-1a: CMegastructure (+0x08) resolves sparse slot 29 and rejects wrong generation");

    alignas(16) uint8_t null_st[64]{}, st_19_v1[64]{}, st_19_v2[64]{};
    *reinterpret_cast<uint32_t*>(null_st  + mts::s4_ai_rva::kStarbaseHandleOff) = 0xFFFFFFFFu;
    *reinterpret_cast<uint32_t*>(st_19_v1 + mts::s4_ai_rva::kStarbaseHandleOff) = 0x01000013u;
    *reinterpret_cast<uint32_t*>(st_19_v2 + mts::s4_ai_rva::kStarbaseHandleOff) = 0x80000013u;
    sparse_storm.init(32u, 19);
    sparse_storm.put(19u, st_19_v1);
    check_cond(mts::s4_ai_test_resolve_cosmic_storm(sparse_storm.hdr, null_st, 0x01000013u) == st_19_v1 &&
               mts::s4_ai_test_resolve_cosmic_storm(sparse_storm.hdr, null_st, 0x01000002u) == null_st,
               "Phase 2D-1a: CCosmicStorm (+0x20, derived 0x80B pool) resolves sparse slot 19");
    sparse_storm.put(19u, st_19_v2);
    check_cond(mts::s4_ai_test_resolve_cosmic_storm(sparse_storm.hdr, null_st, 0x01000013u) == null_st &&
               mts::s4_ai_test_resolve_cosmic_storm(sparse_storm.hdr, null_st, 0x80000013u) == st_19_v2,
               "Phase 2D-1a: CCosmicStorm slot reuse invalidates stale handle and resolves MSB-set handle");
}

// ============================================================================
// Test 10: Phase 3D CountryConstView Self vs Controlling Handle Stamps
// ============================================================================
void test_phase3d_country_handle_stamps() {
    std::printf("[Test 10] Phase 3D CountryConstView self vs controlling handle stamps...\n");

    MockBpEnv m{};
    m.init_all();
    MockBpEnv::active = &m;

    // High-VA vtable keeps +0x18..+0x1f valid on ctrl/owner while guaranteeing non-zero poison at +0x1c.
    void* hi_vt_mem = VirtualAlloc(
        reinterpret_cast<void*>(0x000002CC00000000ULL), 4096u, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    void** hi_vt = hi_vt_mem ? static_cast<void**>(hi_vt_mem) : m.vt_valid;
    if (hi_vt_mem) {
        std::memcpy(hi_vt, m.vt_valid, sizeof(m.vt_valid));
    }

    // Distinct sparse slots & generations: self=c[0]@3 (0x5A), ctrl=c[1]@6 (0xC7), owner=c[2]@5 (0x21).
    m.country_pool.init(16u, 6);
    m.c[0].set_handle(0x5A000003u);
    m.c[1].set_valid_vt(hi_vt);
    m.c[1].set_handle(0xC7000006u);
    m.c[2].set_valid_vt(hi_vt);
    m.c[2].set_handle(0x21000005u);
    m.country_pool.put(3u, &m.c[0]);
    m.country_pool.put(6u, &m.c[1]);
    m.country_pool.put(5u, &m.c[2]);

    // Neighbor poison at +0x1c (and +0x24) around +0x20 handle on self, ctrl, and owner.
    *reinterpret_cast<uint32_t*>(m.c[0].data + 0x1cu) = 0xDEAD0002u;
    *reinterpret_cast<uint32_t*>(m.c[0].data + 0x24u) = 0xCAFE0002u;
    *reinterpret_cast<uint32_t*>(m.c[1].data + 0x24u) = 0xCAFE0001u;
    *reinterpret_cast<uint32_t*>(m.c[2].data + 0x24u) = 0xCAFE0004u;
    const uint32_t ctrl_poison_1c = *reinterpret_cast<const uint32_t*>(m.c[1].data + 0x1cu);

    m.sys[0].set_owner(m.c[2].handle());
    m.bp_gw.set_ctrl_h(m.c[1].handle());
    m.rel_keys[1][0] = m.c[0].handle(); // full 32-bit 0x5A000003u required for relation lookup
    m.rel_vals[1][0] = &m.rel_01;
    m.c[1].set_rel_map(&m.c[1], m.rel_keys[1], m.rel_vals[1], 1);
    m.rel_01.set_flags(0x8u); // closed borders, truce == 0
    m.acc_buf[0][0] = 0u;     // deny access bitmap -> requires owner.hos[self_idx=3]
    std::memset(m.hos_buf, 0, sizeof(m.hos_buf));
    m.hos_buf[2][3] = 0x02u;  // owner hostile ONLY to self_idx=3 (not 2, not 6)

    mts::S4AiBypassCache cache{};
    const bool heap_ok = cache.init_heap();
    uint64_t calls = 0u, hits = 0u, cross_hits = 0u, scope_hits = 0u;
    auto env = m.make_env(22u, 1u);

    auto eval_once = [&](const mts::S4AiBypassEnv& e) -> uint8_t {
        return mts::s4_ai_bypass_can_use_eval(
            &m.bp_gw, &m.c[0], cache, e, false, 0u, 0u, 0u,
            &MockBpEnv::oracle_can_use, &calls, &hits, &cross_hits, &scope_hits);
    };

    // 1. Distinct self (idx 3) vs ctrl (idx 6) hostile bytes: catches accidental self-country reuse!
    const uint8_t r_closed_a = eval_once(env);
    const uint8_t r_closed_b = eval_once(env);
    const uint64_t ch_after_closed = cross_hits;
    m.hos_buf[0][6] = 0x02u; // mutate ONLY self.hos[ctrl_idx=6], leaving self.hos[self_idx=3] == 0!
    const uint8_t r_ctrl_hos_a = eval_once(env);
    const uint8_t r_ctrl_hos_b = eval_once(env);
    const uint64_t ch_after_ctrl = cross_hits;
    m.hos_buf[2][3] = 0x00u; // mutate owner.hos[self_idx=3] while setting owner.hos[ctrl_idx=6] = 2
    m.hos_buf[2][6] = 0x02u;
    const uint8_t r_self_nohos = eval_once(env);
    m.hos_buf[2][3] = 0x02u;

    check_cond(heap_ok && ctrl_poison_1c != 0u &&
               r_closed_a == 0u && r_closed_b == 0u && ch_after_closed == 1u &&
               r_ctrl_hos_a == 1u && r_ctrl_hos_b == 1u && ch_after_ctrl == 2u &&
               r_self_nohos == 0u,
               "Phase 3D: +0x1c poison & distinct self(3) vs ctrl(6) hostile indices/generations stay bit-exact");

    // 2. Out-of-bounds hostile index (ctrl_idx=6 >= hos_cnt=6, and self_idx=3 >= owner hos_cnt=3) -> diplo_ready=false
    m.c[0].set_hostile(m.hos_buf[0], 6);
    const uint64_t ch_oob0 = cross_hits;
    const uint8_t r_oob_ctrl0 = eval_once(env);
    const uint8_t r_oob_ctrl1 = eval_once(env);
    m.c[0].set_hostile(m.hos_buf[0], 8);
    m.c[2].set_hostile(m.hos_buf[2], 3);
    const uint8_t r_oob_self0 = eval_once(env);
    const uint8_t r_oob_self1 = eval_once(env);
    check_cond(r_oob_ctrl0 == 0u && r_oob_ctrl1 == 0u &&
               r_oob_self0 == 0u && r_oob_self1 == 0u && cross_hits == ch_oob0,
               "Phase 3D: out-of-bounds self/ctrl hostile index sets diplo_ready=false (0 cross-phase cache hits)");

    // 3. ctrl == country_b skip: even with self hos_cnt=2 (< self_idx=3) & null_relation=nullptr, ctrl block is skipped
    m.c[0].set_valid_vt(hi_vt);
    m.c[0].set_hostile(m.hos_buf[0], 2);
    m.bp_gw.set_sys78(m.sys[2].handle()); // unowned sys[2] -> owner_valid=false
    m.bp_gw.set_ctrl_h(m.c[0].handle());  // ctrl resolves to &m.c[0] == country_b
    auto env_self_ctrl = env;
    env_self_ctrl.null_relation = nullptr;
    const uint64_t ch_skip0 = cross_hits;
    const uint8_t r_skip_a = eval_once(env_self_ctrl);
    const uint8_t r_skip_b = eval_once(env_self_ctrl);
    check_cond(r_skip_a == 1u && r_skip_b == 1u && cross_hits == ch_skip0 + 1u,
               "Phase 3D: ctrl == country_b skips ctrl handle/hostile/relation reads and preserves diplo_ready=true");

    cache.free_heap();
    if (hi_vt_mem) {
        VirtualFree(hi_vt_mem, 0u, MEM_RELEASE);
    }
}

// ============================================================================
// Test 11: Phase 3E BypassConstView & GalacticObjectConstView (3E-008..015)
// ============================================================================
namespace p3e_s4ai {

struct SafePathArr {
    uint64_t pad0 = 0;
    void**   data = nullptr; // +0x08
    int32_t  cap  = 0;       // +0x10
    int32_t  size = 0;       // +0x14
    void*    storage[16]{};

    void reset() {
        data = storage;
        cap  = 16;
        size = 0;
        std::memset(storage, 0, sizeof(storage));
    }
};
static_assert(offsetof(SafePathArr, data) == 0x08u && offsetof(SafePathArr, size) == 0x14u);

struct FleetListNode {
    uint32_t       sys_h = 0;       // +0x00
    int32_t        is_bp = 0;       // +0x04
    FleetListNode* prev  = nullptr; // +0x08
    FleetListNode* next  = nullptr; // +0x10
};
static_assert(offsetof(FleetListNode, sys_h) == 0x00u &&
              offsetof(FleetListNode, is_bp) == 0x04u &&
              offsetof(FleetListNode, next)  == 0x10u);

struct FleetList {
    uint64_t       pad0  = 0;
    FleetListNode* head  = nullptr; // +0x08
    FleetListNode* tail  = nullptr; // +0x10
    int32_t        count = 0;       // +0x18
    int32_t        pad1c = 0;
    FleetListNode  storage[8]{};

    void reset() {
        head  = nullptr;
        tail  = nullptr;
        count = 0;
        std::memset(storage, 0, sizeof(storage));
    }
    void push_back(uint32_t h, int32_t bp) {
        FleetListNode* n = &storage[count];
        n->sys_h = h;
        n->is_bp = bp;
        n->prev  = tail;
        n->next  = nullptr;
        if (tail) tail->next = n;
        else      head = n;
        tail = n;
        ++count;
    }
    void push_front(uint32_t h, int32_t bp) {
        FleetListNode* n = &storage[count];
        n->sys_h = h;
        n->is_bp = bp;
        n->prev  = nullptr;
        n->next  = head;
        if (head) head->prev = n;
        else      tail = n;
        head = n;
        ++count;
    }
};
static_assert(offsetof(FleetList, head) == 0x08u && offsetof(FleetList, count) == 0x18u);

char        g_last_log[512]{};
uint8_t     g_verify_oracle_ret = 1u;
const void* g_allow_only_bp     = nullptr;
bool        g_allow_all_bps     = true;
uint32_t    g_expected_src_h    = 0u;
uint32_t    g_expected_mid_h    = 0u;
uint32_t    g_expected_dst_h    = 0u;
int64_t     g_expected_fl_cost  = 0;
uint32_t    g_orig_safe_calls   = 0u;

void capture_log(const char* fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    std::vsnprintf(g_last_log, sizeof(g_last_log), fmt, ap);
    va_end(ap);
}

uint8_t __fastcall mock_verify_bp_oracle(const void*, const void*) {
    return g_verify_oracle_ret;
}

uint8_t __fastcall mock_path_bp_can_use(const void* bp, const void*) {
    if (g_allow_all_bps) return 1u;
    return (bp == g_allow_only_bp) ? 1u : 0u;
}

uint8_t __fastcall mock_can_enter(const void*, const void*) { return 1u; }
int32_t __fastcall mock_safe_pass(const void*, const void*) { return 0; }

int64_t* __fastcall mock_safe_edge_cost(int64_t* out_cost, const void*, const void*, int32_t, const void*) {
    *out_cost = 150000LL;
    return out_cost;
}

void __fastcall mock_ptr_arr_insert(void* arr, int32_t idx, void** val_ptr) {
    auto* a = static_cast<SafePathArr*>(arr);
    if (idx >= 0 && idx < a->cap) {
        a->data[idx] = *val_ptr;
        a->size = idx + 1;
    }
}

int64_t* __fastcall mock_orig_safe_path(int64_t* out_cost, void*, void*, void*, const void*) {
    ++g_orig_safe_calls;
    *out_cost = -777777LL;
    return out_cost;
}

uint8_t __fastcall mock_fleet_hyper_allow(const void*, const void*, const void*) { return 1u; }
int32_t __fastcall mock_fleet_pass(const void*, const void*, const void*) { return 0; }

int64_t* __fastcall mock_fleet_edge_cost(int64_t* out_cost, const void*, const void*, int32_t, const void*) {
    *out_cost = 150000LL;
    return out_cost;
}

uint8_t __fastcall mock_hazard_false(const void*, const void*, int32_t) { return 0u; }

int64_t* __fastcall mock_fleet_emit_list(const mts::S4AiPathNode32* dst_node, void*, void* out_list) {
    auto* list = static_cast<FleetList*>(out_list);
    list->reset();
    for (const mts::S4AiPathNode32* cur = dst_node; cur != nullptr; cur = cur->parent) {
        const uint32_t sh = cur->sys_ptr
            ? *reinterpret_cast<const uint32_t*>(static_cast<const uint8_t*>(cur->sys_ptr) + kFixtureGalObjHandleOff)
            : 0xFFFFFFFFu;
        list->push_front(sh, cur->is_bypass);
    }
    return const_cast<int64_t*>(&dst_node->g_cost);
}

int64_t* __fastcall mock_orig_fleet_path(
    int64_t* out_cost, void*, void*, void* out_list, const void*, const void*)
{
    auto* list = static_cast<FleetList*>(out_list);
    list->reset();
    list->push_back(g_expected_src_h, 0);
    list->push_back(g_expected_mid_h, 0);
    list->push_back(g_expected_dst_h, 1);
    *out_cost = g_expected_fl_cost;
    return out_cost;
}

} // namespace p3e_s4ai

void test_phase3e_bypass_and_galobj_handle_views() {
    std::printf("[Test 11] Phase 3E BypassConstView & GalacticObjectConstView (3E-008..015)...\n");

    using BypassLayout = ::mts::sdk::gen::win64_v462_9281::CBypassLayout;
    using BypassView   = ::mts::sdk::BypassConstView<BypassLayout>;
    using BypassRef    = ::mts::sdk::PdxRef<::mts::sdk::CBypass>;
    using GalObjLayout = ::mts::sdk::gen::win64_v462_9281::CGalacticObjectLayout;
    using GalObjView   = ::mts::sdk::GalacticObjectConstView<GalObjLayout>;
    using GalObjRef    = ::mts::sdk::PdxRef<::mts::sdk::CGalacticObject>;

    static_assert(BypassLayout::kHandleCanRead && !BypassLayout::kHandleCanWrite);
    static_assert(BypassLayout::kHandleOffset.bytes() == 0x08u && BypassLayout::kHandleSize == 4u);
    static_assert(std::is_same_v<BypassLayout::HandleValueType, uint32_t>);
    static_assert(std::is_same_v<decltype(std::declval<const BypassView&>().handle()), BypassRef>);
    static_assert(std::is_trivially_copyable_v<BypassView> && sizeof(BypassView) == sizeof(const void*));

    static_assert(GalObjLayout::kHandleCanRead && !GalObjLayout::kHandleCanWrite);
    static_assert(GalObjLayout::kHandleOffset.bytes() == 0x08u && GalObjLayout::kHandleSize == 4u);
    static_assert(std::is_same_v<GalObjLayout::HandleValueType, uint32_t>);
    static_assert(std::is_same_v<decltype(std::declval<const GalObjView&>().handle()), GalObjRef>);
    static_assert(std::is_trivially_copyable_v<GalObjView> && sizeof(GalObjView) == sizeof(const void*));

    constexpr BypassView kDefaultNullBp{};
    constexpr GalObjView kDefaultNullGal{};
    static_assert(kDefaultNullBp.is_null() && !static_cast<bool>(kDefaultNullBp));
    static_assert(kDefaultNullGal.is_null() && !static_cast<bool>(kDefaultNullGal));
    const BypassView raw_null_bp  = BypassView::from_raw(nullptr);
    const GalObjView raw_null_gal = GalObjView::from_raw(nullptr);
    check_cond(raw_null_bp.is_null() && !static_cast<bool>(raw_null_bp) &&
               raw_null_gal.is_null() && !static_cast<bool>(raw_null_gal),
               "Phase 3E: BypassConstView & GalacticObjectConstView default/nullptr yield null views");

    alignas(16) uint8_t raw_bp[0x20]{}, raw_gal[0x20]{};
    std::memset(raw_bp, 0xAA, sizeof(raw_bp));
    std::memset(raw_gal, 0x55, sizeof(raw_gal));
    *reinterpret_cast<uint32_t*>(raw_bp  + 0x04u) = 0xDEADBEEFu;
    *reinterpret_cast<uint32_t*>(raw_bp  + 0x0cu) = 0xCAFEBABEu;
    *reinterpret_cast<uint32_t*>(raw_gal + 0x04u) = 0xFEEDFACEu;
    *reinterpret_cast<uint32_t*>(raw_gal + 0x0cu) = 0x8BADF00Du;

    const uint32_t kRoundTripHandles[] = { 0x00000000u, 0x02000005u, 0x80000005u, 0xFFFFFFFFu };
    bool rt_ok = true;
    for (uint32_t h : kRoundTripHandles) {
        std::memcpy(raw_bp  + kFixtureBypassHandleOff, &h, sizeof(h));
        std::memcpy(raw_gal + kFixtureGalObjHandleOff, &h, sizeof(h));
        const BypassView bv = BypassView::from_raw(raw_bp);
        const GalObjView gv = GalObjView::from_raw(raw_gal);
        if (bv.is_null() || !static_cast<bool>(bv) || bv.handle() != BypassRef::from_raw(h) || bv.handle().raw() != h ||
            gv.is_null() || !static_cast<bool>(gv) || gv.handle() != GalObjRef::from_raw(h) || gv.handle().raw() != h ||
            *reinterpret_cast<const uint32_t*>(raw_bp  + 0x04u) != 0xDEADBEEFu ||
            *reinterpret_cast<const uint32_t*>(raw_bp  + 0x0cu) != 0xCAFEBABEu ||
            *reinterpret_cast<const uint32_t*>(raw_gal + 0x04u) != 0xFEEDFACEu ||
            *reinterpret_cast<const uint32_t*>(raw_gal + 0x0cu) != 0x8BADF00Du)
        {
            rt_ok = false;
        }
    }
    check_cond(rt_ok,
               "Phase 3E: BypassConstView & GalacticObjectConstView verbatim 32-bit round-trip isolated from +0x04/+0x0c poison");

    // High-VA vtable guarantees non-zero +0x04 neighbor poison on live vtable-bearing CGalacticObject/CBypass fixtures.
    void* hi_vt_mem = VirtualAlloc(
        reinterpret_cast<void*>(0x000002DD00000000ULL), 4096u, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    MockBpEnv m{};
    m.init_all();
    MockBpEnv::active = &m;
    void** hi_vt = hi_vt_mem ? static_cast<void**>(hi_vt_mem) : m.vt_valid;
    if (hi_vt_mem) {
        std::memcpy(hi_vt, m.vt_valid, sizeof(m.vt_valid));
    }

    // 1. 3E-008 full 32-bit bypass fingerprint vs 3E-009 verify-log low-24 index masking
    *reinterpret_cast<void***>(m.bp_wh.data)          = hi_vt;
    *reinterpret_cast<uint32_t*>(m.bp_wh.data + 0x0cu) = 0xCAFE0044u;
    *reinterpret_cast<void***>(m.bp_gw.data)          = hi_vt;
    *reinterpret_cast<uint32_t*>(m.bp_gw.data + 0x0cu) = 0xCAFE0045u;
    for (uint32_t i = 0u; i < 4u; ++i) {
        m.sys[i].set_vt(hi_vt);
        *reinterpret_cast<uint32_t*>(m.sys[i].data + 0x0cu) = 0xCAFE0100u | i;
    }

    m.bp_wh.set_handle(0x5A000004u);
    m.exp_buf[0][0] = 0x5A000004u;
    m.c[0].set_explored(m.exp_buf[0], 1u);

    mts::S4AiBypassCache bp_cache{};
    const bool bp_heap_ok = bp_cache.init_heap();
    uint64_t calls = 0u, hits = 0u, cross_hits = 0u, scope_hits = 0u;
    const auto bp_env = m.make_env(33u, 2u);
    const uint8_t fp_a = mts::s4_ai_bypass_can_use_eval(
        &m.bp_wh, &m.c[0], bp_cache, bp_env, false, 0u, 0u, 0u,
        &MockBpEnv::oracle_can_use, &calls, &hits, &cross_hits, &scope_hits);
    const uint8_t fp_b = mts::s4_ai_bypass_can_use_eval(
        &m.bp_wh, &m.c[0], bp_cache, bp_env, false, 0u, 0u, 0u,
        &MockBpEnv::oracle_can_use, &calls, &hits, &cross_hits, &scope_hits);
    const uint64_t ch_before_gen_flip = cross_hits;

    // Same low-24 slot (4), different high-8 generation (0xC7 vs 0x5A) MUST invalidate cross-phase stamp & explored match!
    m.bp_wh.set_handle(0xC7000004u);
    const uint8_t fp_stale_gen = mts::s4_ai_bypass_can_use_eval(
        &m.bp_wh, &m.c[0], bp_cache, bp_env, false, 0u, 0u, 0u,
        &MockBpEnv::oracle_can_use, &calls, &hits, &cross_hits, &scope_hits);

    // Gateway (no explored list): generation change on bp_gw (0x5A000004 -> 0xC7000004) MUST also miss bp_sig0/bp_sig1!
    m.bp_gw.set_handle(0x5A000004u);
    (void)mts::s4_ai_bypass_can_use_eval(
        &m.bp_gw, &m.c[0], bp_cache, bp_env, false, 0u, 0u, 0u,
        &MockBpEnv::oracle_can_use, &calls, &hits, &cross_hits, &scope_hits);
    (void)mts::s4_ai_bypass_can_use_eval(
        &m.bp_gw, &m.c[0], bp_cache, bp_env, false, 0u, 0u, 0u,
        &MockBpEnv::oracle_can_use, &calls, &hits, &cross_hits, &scope_hits);
    const uint64_t ch_gw_seeded = cross_hits;
    m.bp_gw.set_handle(0xC7000004u);
    (void)mts::s4_ai_bypass_can_use_eval(
        &m.bp_gw, &m.c[0], bp_cache, bp_env, false, 0u, 0u, 0u,
        &MockBpEnv::oracle_can_use, &calls, &hits, &cross_hits, &scope_hits);

    // 3E-009: verify mismatch log masks high generation byte (0x7E000004 -> bp_idx=4)
    m.bp_gw.set_handle(0x7E000004u);
    p3e_s4ai::g_last_log[0] = '\0';
    p3e_s4ai::g_verify_oracle_ret = 1u;
    uint64_t v_chk0 = 0u, v_mis0 = 0u, v_chk1 = 0u, v_mis1 = 0u;
    (void)mts::s4_ai_test_bypass_can_use_verify_eval(
        &m.bp_gw, &m.c[0], bp_cache, bp_env, true, 77u,
        &p3e_s4ai::mock_verify_bp_oracle, &p3e_s4ai::capture_log, &v_chk0, &v_mis0);
    p3e_s4ai::g_verify_oracle_ret = 0u;
    const uint8_t v_ret = mts::s4_ai_test_bypass_can_use_verify_eval(
        &m.bp_gw, &m.c[0], bp_cache, bp_env, true, 77u,
        &p3e_s4ai::mock_verify_bp_oracle, &p3e_s4ai::capture_log, &v_chk1, &v_mis1);
    const uint32_t bp_gw_poison_04 = *reinterpret_cast<const uint32_t*>(m.bp_gw.data + 0x04u);
    check_cond(bp_heap_ok && bp_gw_poison_04 != 0u &&
               fp_a == 1u && fp_b == 1u && ch_before_gen_flip == 1u &&
               fp_stale_gen == 0u && cross_hits == ch_gw_seeded &&
               v_ret == 0u && v_chk1 == 1u && v_mis1 == 1u &&
               std::strstr(p3e_s4ai::g_last_log, "bp_idx=4 fast=1 van=0") != nullptr,
               "Phase 3E (3E-008/009): full 32-bit bypass stamp rejects same-slot generation flip while verify log masks bp_idx=4");
    bp_cache.free_heap();
    MockBpEnv::active = nullptr;

    // 2. 3E-010..015: Distinct src(slot 2)/mid(slot 5)/dst(slot 7) nodes, 3E-012 low-24 bp cache mask,
    //    path order & bypass flags, and 3E-015 null cur->sys_ptr -> 0xFFFFFFFFu
    constexpr size_t kMockPeSpan = 0x03500000u;
    uint8_t* const mock_pe = static_cast<uint8_t*>(VirtualAlloc(nullptr, kMockPeSpan, MEM_RESERVE, PAGE_NOACCESS));
    check_cond(mock_pe != nullptr, "Phase 3E: reserved sparse mock PE image for S4A2/S4A3 pathfinding");
    if (mock_pe) {
        auto commit_rva = [&](uint32_t rva) -> bool {
            const uintptr_t page = (reinterpret_cast<uintptr_t>(mock_pe) + rva) & ~uintptr_t{0xFFFu};
            return VirtualAlloc(reinterpret_cast<void*>(page), 0x2000u, MEM_COMMIT, PAGE_READWRITE) != nullptr;
        };
        const uint32_t kNeededRvas[] = {
            mts::s4_ai_rva::kInParallelUpdateAiFlag,
            mts::s4_ai_rva::kGameStatePtr,
            mts::s4_ai_rva::kGalObjPoolPtr,
            mts::s4_ai_rva::kNullGalObjPtr,
            mts::s4_ai_rva::kBypassPoolPtr,
            mts::s4_ai_rva::kNullBypassPtr,
            mts::s4_ai_rva::kCountryPoolPtr,
            mts::s4_ai_rva::kNullCountryPtr,
            mts::s4_ai_rva::kMegaPoolPtr,
            mts::s4_ai_rva::kNullMegaPtr,
            mts::s4_ai_rva::kNullRelationPtr,
            mts::s4_ai_rva::kNullCountryDiploPtr,
            mts::s4_ai_rva::kStarbasePoolPtr,
            mts::s4_ai_rva::kNullStarbasePtr,
            mts::s4_ai_rva::kFleetStarbaseCostGlobal,
            mts::s4_ai_rva::kGlobalAiOpinionCache,
            mts::s4_ai_rva::kAiGenCounter,
        };
        bool pages_ok = true;
        for (uint32_t rva : kNeededRvas) {
            if (!commit_rva(rva)) pages_ok = false;
        }
        check_cond(pages_ok, "Phase 3E: committed mock PE global RVA pages");

        if (pages_ok) {
            constexpr uint32_t kSrcH   = 0x31000002u; // slot 2 (start)
            constexpr uint32_t kMidH   = 0x42000005u; // slot 5 (reached via hyperlane from src)
            constexpr uint32_t kDstH   = 0x53000007u; // slot 7 (reached via bypass from mid)
            constexpr uint32_t kOobH   = 0x1100000Cu; // slot 12 >= num_sys (10)
            constexpr uint32_t kBpSrcH = 0x7E000004u; // slot 4 (< country bp_cache_sz 5)
            constexpr uint32_t kBpDstH = 0x9A000006u; // slot 6 (>= country bp_cache_sz 5 -> fallback)

            MockBpEnv::Pool gal_pool{}, bp_pool{}, sb_pool{};
            gal_pool.init(16u, 9); // num_sys == 10
            bp_pool.init(16u, 9);
            sb_pool.init(4u, -1);

            MockBpEnv::GalObj sys_null{}, sys_src{}, sys_mid{}, sys_dst{}, sys_oob{};
            auto init_sys = [&](MockBpEnv::GalObj& s, uint32_t h, uint32_t poison0c) {
                std::memset(s.data, 0, sizeof(s.data));
                s.set_vt(hi_vt);
                s.set_handle(h);
                *reinterpret_cast<uint32_t*>(s.data + 0x0cu) = poison0c;
                *reinterpret_cast<uint32_t*>(s.data + mts::s4_ai_rva::kGalObjStarbaseHandleOff) = 0xFFFFFFFFu;
            };
            init_sys(sys_null, 0xFFFFFFFFu, 0xCAFE1FFFu);
            init_sys(sys_src,  kSrcH,       0xCAFE1002u);
            init_sys(sys_mid,  kMidH,       0xCAFE1005u);
            init_sys(sys_dst,  kDstH,       0xCAFE1007u);
            init_sys(sys_oob,  kOobH,       0xCAFE100Cu);

            // Hyperlane edge: sys_src (2) -> sys_mid (5)
            alignas(16) uint8_t hlane_src[mts::s4_ai_rva::kHyperlaneStride]{};
            *reinterpret_cast<uint32_t*>(hlane_src + mts::s4_ai_rva::kHyperlaneTargetOff) = kMidH;
            *reinterpret_cast<uint8_t**>(sys_src.data + mts::s4_ai_rva::kGalObjHyperDataOff) = hlane_src;
            *reinterpret_cast<int32_t*>(sys_src.data  + mts::s4_ai_rva::kGalObjHyperCntOff)  = 1;

            // Bypass edge: sys_mid (5) has bp_src (slot 4) -> bp_dst (slot 6) in sys_dst (7)
            uint32_t mid_bp_list[1] = { kBpSrcH };
            uint32_t bp_conn_list[1] = { kBpDstH };
            *reinterpret_cast<uint32_t**>(sys_mid.data + mts::s4_ai_rva::kGalObjBpDataOff) = mid_bp_list;
            *reinterpret_cast<int32_t*>(sys_mid.data   + mts::s4_ai_rva::kGalObjBpCntOff)  = 1;

            MockBpEnv::BpType bpt{};
            bpt.set_enabled(1u);
            *reinterpret_cast<int32_t*>(bpt.data + mts::s4_ai_rva::kBpTypeWindupOff)   = 1;
            *reinterpret_cast<int32_t*>(bpt.data + mts::s4_ai_rva::kBpTypeWinddownOff) = 1; // cost = (1+1+1)*100000 = 300000

            MockBpEnv::BypassObj bp_null{}, bp_src{}, bp_dst{};
            auto init_bp = [&](MockBpEnv::BypassObj& b, uint32_t h, uint32_t sys_h, uint32_t poison0c) {
                std::memset(b.data, 0, sizeof(b.data));
                *reinterpret_cast<void***>(b.data)          = hi_vt;
                b.set_handle(h);
                *reinterpret_cast<uint32_t*>(b.data + 0x0cu) = poison0c;
                b.set_type(&bpt);
                b.set_active(1u);
                b.set_sys78(sys_h);
            };
            init_bp(bp_null, 0xFFFFFFFFu, 0xFFFFFFFFu, 0xCAFE2FFFu);
            init_bp(bp_src,  kBpSrcH,     kMidH,       0xCAFE2004u);
            init_bp(bp_dst,  kBpDstH,     kDstH,       0xCAFE2006u);
            *reinterpret_cast<uint32_t**>(bp_src.data + mts::s4_ai_rva::kBypassConnDataOff) = bp_conn_list;
            *reinterpret_cast<int32_t*>(bp_src.data   + mts::s4_ai_rva::kBypassConnCntOff)  = 1;

            gal_pool.put(2u, &sys_src);
            gal_pool.put(5u, &sys_mid);
            gal_pool.put(7u, &sys_dst);
            bp_pool.put(4u, &bp_src);
            bp_pool.put(6u, &bp_dst);

            alignas(64) uint8_t country[0x400]{};
            uint8_t country_bp_cache[5] = { 0u, 0u, 0u, 0u, 1u }; // only idx 4 == 1!
            *reinterpret_cast<uint8_t**>(country + mts::s4_ai_rva::kCountryBpCacheDataOff) = country_bp_cache;
            *reinterpret_cast<uint32_t*>(country + mts::s4_ai_rva::kCountryBpCacheCntOff)  = 5u;

            alignas(16) uint8_t game_state[0x100]{};
            alignas(16) uint8_t dummy_sb_null[0x40]{};
            *reinterpret_cast<void***>(dummy_sb_null + mts::s4_ai_rva::kStarbaseValidIfaceOff) = m.vt_null;
            *reinterpret_cast<uint32_t*>(dummy_sb_null + mts::s4_ai_rva::kStarbaseHandleOff)   = 0xFFFFFFFFu;
            *reinterpret_cast<uint32_t*>(game_state + mts::s4_ai_rva::kGameStateDateTicksOff) = 120u;
            *reinterpret_cast<uint32_t*>(game_state + mts::s4_ai_rva::kGameStateDateDaysOff)  = 12u;

            *reinterpret_cast<uint8_t*>(mock_pe  + mts::s4_ai_rva::kInParallelUpdateAiFlag)  = 1u;
            *reinterpret_cast<void**>(mock_pe    + mts::s4_ai_rva::kGlobalAiOpinionCache)    = game_state;
            *reinterpret_cast<uint32_t*>(mock_pe + mts::s4_ai_rva::kAiGenCounter)            = 9u;
            *reinterpret_cast<void**>(mock_pe    + mts::s4_ai_rva::kGameStatePtr)            = game_state;
            *reinterpret_cast<void**>(mock_pe    + mts::s4_ai_rva::kGalObjPoolPtr)           = gal_pool.data;
            *reinterpret_cast<void**>(mock_pe    + mts::s4_ai_rva::kNullGalObjPtr)           = sys_null.data;
            *reinterpret_cast<void**>(mock_pe    + mts::s4_ai_rva::kBypassPoolPtr)           = bp_pool.data;
            *reinterpret_cast<void**>(mock_pe    + mts::s4_ai_rva::kNullBypassPtr)           = bp_null.data;
            *reinterpret_cast<void**>(mock_pe    + mts::s4_ai_rva::kStarbasePoolPtr)         = sb_pool.data;
            *reinterpret_cast<void**>(mock_pe    + mts::s4_ai_rva::kNullStarbasePtr)         = dummy_sb_null;

            mts::S4AiPathTestEnv penv{};
            penv.exe_base                = reinterpret_cast<uintptr_t>(mock_pe);
            penv.verify_every            = 0u;
            penv.log_fn                  = &p3e_s4ai::capture_log;
            penv.orig_ai_find_safe_path  = &p3e_s4ai::mock_orig_safe_path;
            penv.orig_bypass_can_use     = &p3e_s4ai::mock_path_bp_can_use;
            penv.fn_country_can_enter    = &p3e_s4ai::mock_can_enter;
            penv.fn_ai_safe_pass_pred    = &p3e_s4ai::mock_safe_pass;
            penv.fn_ai_safe_edge_cost    = &p3e_s4ai::mock_safe_edge_cost;
            penv.fn_pdx_ptr_arr_insert   = &p3e_s4ai::mock_ptr_arr_insert;
            penv.orig_fleet_path_std     = &p3e_s4ai::mock_orig_fleet_path;
            penv.orig_fleet_path_alt     = &p3e_s4ai::mock_orig_fleet_path;
            penv.fn_fleet_hyper_allow    = &p3e_s4ai::mock_fleet_hyper_allow;
            penv.fn_fleet_pass_std       = &p3e_s4ai::mock_fleet_pass;
            penv.fn_fleet_pass_alt       = &p3e_s4ai::mock_fleet_pass;
            penv.fn_fleet_edge_cost      = &p3e_s4ai::mock_fleet_edge_cost;
            penv.fn_fleet_emit_list      = &p3e_s4ai::mock_fleet_emit_list;
            penv.fn_country_hazard_check = &p3e_s4ai::mock_hazard_false;

            // 2A: 3E-010 & 3E-011 detour_ai_find_safe_path (distinct src=2, mid=5, dst=7 + resumable cache hit + OOB src)
            p3e_s4ai::g_allow_all_bps   = true;
            p3e_s4ai::g_orig_safe_calls = 0u;
            const bool sess_safe_ok = mts::s4_ai_test_begin_path_session(penv);

            alignas(16) uint8_t safe_ctx[0x20]{};
            *reinterpret_cast<void**>(safe_ctx + 0x00u)   = country;
            *reinterpret_cast<int64_t*>(safe_ctx + 0x08u) = 5000LL;
            *reinterpret_cast<int32_t*>(safe_ctx + 0x10u) = 0;

            p3e_s4ai::SafePathArr out_safe{};
            out_safe.reset();
            int64_t safe_cost = -1LL;
            mts::s4_ai_test_invoke_ai_find_safe_path(&safe_cost, &sys_src, &sys_dst, &out_safe, safe_ctx);

            p3e_s4ai::SafePathArr out_safe_mid{};
            out_safe_mid.reset();
            int64_t safe_mid_cost = -1LL;
            mts::s4_ai_test_invoke_ai_find_safe_path(&safe_mid_cost, &sys_src, &sys_mid, &out_safe_mid, safe_ctx);

            p3e_s4ai::SafePathArr out_safe_oob{};
            out_safe_oob.reset();
            int64_t safe_oob_cost = 0LL;
            mts::s4_ai_test_invoke_ai_find_safe_path(&safe_oob_cost, &sys_oob, &sys_dst, &out_safe_oob, safe_ctx);

            const mts::S4AiStatsSnapshot st_safe = mts::get_opt_s4_ai_stats();
            check_cond(sess_safe_ok &&
                       *reinterpret_cast<const uint32_t*>(sys_src.data + 0x04u) != 0u &&
                       safe_cost == 150000LL && out_safe.size == 3 &&
                       out_safe.storage[0] == &sys_dst && out_safe.storage[1] == &sys_mid && out_safe.storage[2] == &sys_src &&
                       safe_mid_cost == 150000LL && out_safe_mid.size == 2 &&
                       out_safe_mid.storage[0] == &sys_mid && out_safe_mid.storage[1] == &sys_src &&
                       safe_oob_cost == mts::s4_ai_rva::kUnreachableCost && p3e_s4ai::g_orig_safe_calls == 0u &&
                       st_safe.safepath_fresh == 1u && st_safe.safepath_cache_hits == 1u,
                       "Phase 3E (3E-010/011): AiFindSafePath distinct src/mid/dst order, resumable hit & OOB handle stay bit-exact");

            // 2B: 3E-012..015 fleet_find_path_impl<0/1> (bp_idx mask, distinct src->mid->dst order & bypass flags, null cur->sys_ptr)
            // Disable g_allow_all_bps so bp_src (0x7E000004 -> idx 4 < 5) MUST succeed ONLY via country_bp_cache[4] mask!
            p3e_s4ai::g_allow_all_bps = false;
            p3e_s4ai::g_allow_only_bp = &bp_dst;
            const bool sess_fleet_ok = mts::s4_ai_test_begin_path_session(penv);

            uint64_t fleet_ctx[4]{};
            fleet_ctx[0] = 0x12345678ULL;
            fleet_ctx[1] = reinterpret_cast<uintptr_t>(country);
            fleet_ctx[2] = 0ULL;
            fleet_ctx[3] = (uint64_t{0x0Cu} << 32); // bit 3 = hyperlanes_on, bit 2 = skip hazard
            alignas(16) uint8_t fleet_extra[0x10]{};

            p3e_s4ai::FleetList fl_out{};
            fl_out.reset();
            int64_t fl_cost = 0LL;
            mts::s4_ai_test_invoke_fleet_path(0u, &fl_cost, &sys_src, &sys_dst, &fl_out, fleet_ctx, fleet_extra);

            const bool fl_order_ok =
                (fl_cost == 450000LL) && (fl_out.count == 3) &&
                (fl_out.head != nullptr) &&
                (fl_out.head->sys_h == kSrcH && fl_out.head->is_bp == 0) &&
                (fl_out.head->next != nullptr && fl_out.head->next->sys_h == kMidH && fl_out.head->next->is_bp == 0) &&
                (fl_out.head->next->next != nullptr && fl_out.head->next->next->sys_h == kDstH && fl_out.head->next->next->is_bp == 1);

            // Verify 3E-015 live under verify_every=1 on variant 1 (non-null cur->sys_ptr) and variant 0 (null cur->sys_ptr -> 0xFFFFFFFFu)
            p3e_s4ai::g_expected_src_h   = kSrcH;
            p3e_s4ai::g_expected_mid_h   = kMidH;
            p3e_s4ai::g_expected_dst_h   = kDstH;
            p3e_s4ai::g_expected_fl_cost = 450000LL;

            const bool cleared_mid = mts::s4_ai_test_clear_fleetpath_node_sys_ptr(5);
            mts::s4_ai_test_set_verify_every(1u);

            // Variant 0 resumes settled dst=7 and walks 7 -> 5 (null sys_ptr -> 0xFFFFFFFFu!) -> 2
            p3e_s4ai::g_expected_mid_h = 0xFFFFFFFFu;
            int64_t fl_null_ver_cost = 0LL;
            mts::s4_ai_test_invoke_fleet_path(0u, &fl_null_ver_cost, &sys_src, &sys_dst, &fl_out, fleet_ctx, fleet_extra);
            const mts::S4AiStatsSnapshot st_after_null_match = mts::get_opt_s4_ai_stats();

            // Negative control: if oracle expects kMidH instead of 0xFFFFFFFFu while node 5 sys_ptr is null, verify MUST flag mismatch!
            p3e_s4ai::g_expected_mid_h = kMidH;
            mts::s4_ai_test_invoke_fleet_path(0u, &fl_null_ver_cost, &sys_src, &sys_dst, &fl_out, fleet_ctx, fleet_extra);
            const mts::S4AiStatsSnapshot st_after_null_neg = mts::get_opt_s4_ai_stats();

            // Variant 1 fresh run with verify_every=1 exercises all 3 non-null distinct nodes (kSrcH, kMidH, kDstH)
            int64_t fl_alt_cost = 0LL;
            mts::s4_ai_test_invoke_fleet_path(1u, &fl_alt_cost, &sys_src, &sys_dst, &fl_out, fleet_ctx, fleet_extra);

            // Flipping country_bp_cache[4] = 0u blocks bp_src (proving 3E-012 masked 0x7E000004 -> idx 4)
            mts::s4_ai_test_set_verify_every(0u);
            country_bp_cache[4] = 0u;
            *reinterpret_cast<uint32_t*>(mock_pe + mts::s4_ai_rva::kAiGenCounter) = 10u; // new AI epoch
            int64_t fl_blocked_cost = 0LL;
            mts::s4_ai_test_invoke_fleet_path(0u, &fl_blocked_cost, &sys_src, &sys_dst, &fl_out, fleet_ctx, fleet_extra);

            const mts::S4AiStatsSnapshot st_final = mts::get_opt_s4_ai_stats();
            mts::s4_ai_test_end_path_session();

            check_cond(sess_fleet_ok && fl_order_ok && cleared_mid &&
                       st_after_null_match.verify_checks == 1u && st_after_null_match.verify_mismatches == 0u &&
                       st_after_null_neg.verify_checks == 2u && st_after_null_neg.verify_mismatches == 1u &&
                       fl_alt_cost == 450000LL && st_final.verify_checks >= 3u && st_final.verify_mismatches == 1u &&
                       fl_blocked_cost == mts::s4_ai_rva::kUnreachableCost,
                       "Phase 3E (3E-012..015): FleetFindPath bp_idx mask, src->mid->dst order/is_bypass flags & null cur->sys_ptr -> 0xFFFFFFFFu");
        }
        VirtualFree(mock_pe, 0u, MEM_RELEASE);
    }

    if (hi_vt_mem) {
        VirtualFree(hi_vt_mem, 0u, MEM_RELEASE);
    }
}

} // namespace

int main() {
    std::printf("=== Stage 4 opt_s4_ai Standalone Verification Suite ===\n");
    test_fixed_mul_exact();
    test_planet_mod_lookup_and_cache();
    test_heap_and_resumable_dijkstra();
    test_fleet_stable_sort();
    test_scope_mask_decoder();
    test_bypass_cross_phase_and_fleetpath();
    test_multithreaded_and_contract();
    test_live_pe64_stellaris();
    test_phase2d_sparse_pool_resolvers();
    test_phase3d_country_handle_stamps();
    test_phase3e_bypass_and_galobj_handle_views();

    std::printf("\n=== Summary: %d PASS, %d FAIL ===\n", g_pass, g_fail);
    return (g_fail == 0) ? 0 : 1;
}
