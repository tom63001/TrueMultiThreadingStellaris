#include "opt_s5_daily.h"

#include <algorithm>
#include <cstdio>
#include <cstdint>
#include <cstdlib>
#include <vector>

namespace {

int g_pass = 0;
int g_fail = 0;

void check(bool cond, const char* msg) {
    if (cond) {
        ++g_pass;
    } else {
        ++g_fail;
        std::printf("[FAIL] %s\n", msg);
    }
}

void test_verify_table() {
    const mts::S5DailyVerifyEntry* entries = nullptr;
    const size_t n = mts::get_s5_daily_verify_table(&entries);
    check(n == 28u && entries != nullptr, "verify_table has 28 entries");
    for (size_t i = 0; i < n; ++i) {
        check(entries[i].name != nullptr && entries[i].rva >= 0x1000u &&
              entries[i].expected_bytes != nullptr && entries[i].len == 12u,
              "verify_table entry valid");
        for (size_t j = i + 1; j < n; ++j) {
            check(entries[i].rva != entries[j].rva, "verify_table unique RVAs");
        }
    }
}

void test_fixed_mul_and_q7() {
    // Normal & extreme signed values for s5_fixed_mul_exact
    check(mts::s5_fixed_mul_exact(100000LL, 100000LL) == 100000LL, "fixed_mul 1.0*1.0");
    check(mts::s5_fixed_mul_exact(250000LL, -50000LL) == -125000LL, "fixed_mul 2.5*-0.5");
    check(mts::s5_fixed_mul_exact(0LL, 999999999LL) == 0LL, "fixed_mul zero");
    check(mts::s5_fixed_mul_exact(100000000000LL, 150000LL) == 150000000000LL, "fixed_mul large overflow-safe");
    check(mts::s5_fixed_mul_exact(-100000000000LL, 150000LL) == -150000000000LL, "fixed_mul large negative");

    // Exact Q7 conversion: ((v / 100000) << 7) + (((v % 100000) << 7) / 100000)
    const int64_t samples[] = {
        0LL, 1LL, -1LL, 99999LL, -99999LL, 100000LL, -100000LL,
        150000LL, -150000LL, 123456789LL, -123456789LL,
        50000000000LL, -50000000000LL
    };
    for (int64_t v : samples) {
        const int64_t q = v / 100000LL;
        const int64_t r = v - q * 100000LL;
        const int64_t ref = (q * 128LL) + ((r * 128LL) / 100000LL);
        check(mts::s5_to_q7_exact(v) == ref, "s5_to_q7_exact matches signed truncation");
    }
}

void test_mod_find_id_avx2() {
    const bool has_avx2 = mts::s5_daily_cpu_supports_avx2();
    std::vector<int32_t> ids;
    for (int32_t len = 0; len <= 65; ++len) {
        ids.resize(static_cast<size_t>(len));
        for (int32_t i = 0; i < len; ++i) ids[static_cast<size_t>(i)] = 100 + i * 7;
        for (int32_t i = 0; i < len; ++i) {
            const int32_t t = ids[static_cast<size_t>(i)];
            check(mts::s5_mod_find_id_avx2(ids.data(), len, t, false) == i, "find_id scalar hit");
            if (has_avx2) {
                check(mts::s5_mod_find_id_avx2(ids.data(), len, t, true) == i, "find_id avx2 hit");
            }
        }
        check(mts::s5_mod_find_id_avx2(ids.data(), len, -999, false) == -1, "find_id scalar miss");
        if (has_avx2) {
            check(mts::s5_mod_find_id_avx2(ids.data(), len, -999, true) == -1, "find_id avx2 miss");
        }
    }
}

void test_lpt_bucket_order() {
    const uint32_t weights[10] = { 1, 50, 12, 3, 100, 8, 2, 40, 15, 4 };
    std::vector<int32_t> order;
    size_t heavy_cnt = 0;
    mts::s5_build_lpt_bucket_order(weights, 10, 20, 40u, 8u, order, &heavy_cnt);
    check(order.size() == 10u, "lpt size == 10");
    check(heavy_cnt == 3u, "lpt heavy_cnt == 3");
    // Heavy: indices 11 (w=50), 14 (w=100), 17 (w=40)
    check(order[0] == 11 && order[1] == 14 && order[2] == 17, "lpt heavy bucket exact");
    // Medium: indices 12 (w=12), 15 (w=8), 18 (w=15)
    check(order[3] == 12 && order[4] == 15 && order[5] == 18, "lpt med bucket exact");
    // Light: indices 10, 13, 16, 19
    check(order[6] == 10 && order[7] == 13 && order[8] == 16 && order[9] == 19, "lpt light bucket exact");
}

void test_cloak_sparse_merge() {
    std::vector<mts::S5CloakEntry> a = { { 0x01000005u, 3 }, { 0x01000010u, 7 }, { 0x01000020u, 0 } };
    std::vector<mts::S5CloakEntry> b = { { 0x01000005u, 5 }, { 0x01000010u, 4 }, { 0x01000099u, 9 } };
    std::vector<const std::vector<mts::S5CloakEntry>*> srcs = { &a, &b };

    std::vector<uint32_t> stamp, best_h;
    std::vector<int32_t>  best_v;
    uint32_t gen = 0;
    std::vector<mts::S5CloakEntry> out;

    mts::s5_cloak_sparse_merge_pure(srcs, stamp, best_v, best_h, gen, out);
    check(out.size() == 3u, "cloak merge 3 unique nonzero systems");

    std::sort(out.begin(), out.end(), [](const auto& x, const auto& y) { return x.sys_h < y.sys_h; });
    check(out[0].sys_h == 0x01000005u && out[0].strength == 5, "cloak merge max(3,5)==5");
    check(out[1].sys_h == 0x01000010u && out[1].strength == 7, "cloak merge max(7,4)==7");
    check(out[2].sys_h == 0x01000099u && out[2].strength == 9, "cloak merge unique 9");

    // Second generation reuse (stamp bump)
    srcs = { &a };
    mts::s5_cloak_sparse_merge_pure(srcs, stamp, best_v, best_h, gen, out);
    check(out.size() == 2u, "cloak merge gen2 size==2");
}

void test_pool_stress() {
    check(mts::run_s5_daily_pool_selftest(8u, 400u, 257u), "S5DailyWorkerPool 8T x 400 alternating batches");
}

} // namespace

int main() {
    test_verify_table();
    test_fixed_mul_and_q7();
    test_mod_find_id_avx2();
    test_lpt_bucket_order();
    test_cloak_sparse_merge();
    test_pool_stress();

    std::printf("test_s5_daily: %d passed, %d failed\n", g_pass, g_fail);
    return (g_fail == 0) ? 0 : 1;
}
