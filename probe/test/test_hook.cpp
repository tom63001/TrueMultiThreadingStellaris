#include "../src/hook.h"
#include "../src/probe.h"
#include "../src/topology.h"

#include <atomic>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <emmintrin.h>
#include <thread>
#include <vector>
#include <windows.h>

// Prevent MSVC from inlining or folding our test target functions
#pragma optimize("", off)

static volatile uint64_t g_sink = 0;

__declspec(noinline) uint64_t fn_zero_arg() {
    volatile uint64_t acc = 0x123456789ABCDEF0ULL;
    for (int i = 0; i < 64; ++i) {
        acc ^= static_cast<uint64_t>(i) * 0x9E3779B97F4A7C15ULL;
    }
    g_sink = acc;
    return acc;
}

__declspec(noinline) uint64_t fn_eight_args(
    uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4,
    uint64_t a5, uint64_t a6, uint64_t a7, uint64_t a8)
{
    uint64_t r = a1 * 3ULL + a2 * 5ULL + a3 * 7ULL + a4 * 11ULL +
                 a5 * 13ULL + a6 * 17ULL + a7 * 19ULL + a8 * 23ULL;
    g_sink = r;
    return r;
}

__declspec(noinline) double fn_six_doubles(
    double d1, double d2, double d3, double d4, double d5, double d6)
{
    double r = d1 * 1.5 + d2 * 2.5 + d3 * 3.5 + d4 * 4.5 + d5 * 5.5 + d6 * 6.5;
    return r;
}

__declspec(noinline) __m128i fn_vec128_ret(__m128i a, __m128i b) {
    return _mm_add_epi32(a, b);
}

__declspec(noinline) uint64_t fn_recursive(int n) {
    if (n <= 0) {
        return 1;
    }
    return static_cast<uint64_t>(n) + fn_recursive(n - 1);
}

__declspec(noinline) uint64_t fn_nested_inner(uint64_t x, uint64_t y, uint64_t z, uint64_t w, uint64_t s5) {
    return x ^ (y * 3ULL) ^ (z * 5ULL) ^ (w * 7ULL) ^ (s5 * 11ULL);
}

__declspec(noinline) uint64_t fn_nested_middle(uint64_t x, uint64_t s5) {
    return fn_nested_inner(x + 1, x + 2, x + 3, x + 4, s5) + 100ULL;
}

__declspec(noinline) uint64_t fn_nested_outer(uint64_t x) {
    return fn_nested_middle(x, 0xDEAD0001ULL) + fn_nested_middle(x + 10, 0xBEEF0002ULL);
}

__declspec(noinline) uint64_t fn_mt_submit(uint64_t v) {
    return v * 0x10001ULL + 7ULL;
}

__declspec(noinline) uint64_t fn_stage2b_inner_work(uint64_t x) {
    volatile uint64_t v = x * 17ULL + 3ULL;
    g_sink = v;
    return v;
}

__declspec(noinline) uint64_t fn_stage2b_skipped_inner(uint64_t x) {
    volatile uint64_t v = x * 29ULL + 5ULL;
    g_sink = v;
    return v;
}

__declspec(noinline) void fn_stage2b_advance_tick(uint8_t* fake_gs, int work_calls, bool clear_perf_at_end) {
    uint64_t acc = 0;
    for (int i = 0; i < work_calls; ++i) {
        acc += fn_stage2b_inner_work(static_cast<uint64_t>(i));
    }
    g_sink = acc;
    if (clear_perf_at_end && fake_gs) {
        fake_gs[0x95c] = 0;
    }
}

#pragma optimize("", on)

static int g_failures = 0;

#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        std::fprintf(stderr, "[FAIL] %s (line %d)\n", (msg), __LINE__); \
        ++g_failures; \
    } else { \
        std::printf("[PASS] %s\n", (msg)); \
    } \
} while (0)

int main() {
    std::printf("=== stellaris_probe x64 Hook Engine & ABI Self-Test ===\n");

    // 1. Initialize probe core
    mts::ProbeConfig cfg{};
    cfg.exe_base         = reinterpret_cast<uintptr_t>(GetModuleHandleW(nullptr));
    cfg.is_stellaris_exe = false;
    cfg.enable_profiling = true;
    wcscpy_s(cfg.out_json_path, L"build\\selftest_probe.json");
    wcscpy_s(cfg.log_path,      L"build\\selftest_probe.log");

    CHECK(mts::probe_core_init(cfg), "probe_core_init succeeded");
    CHECK(mts::hook_engine_init(cfg.exe_base), "hook_engine_init near-base slab allocated");

    // Compute unhooked baselines first
    const uint64_t exp_zero   = fn_zero_arg();
    const uint64_t exp_8arg   = fn_eight_args(11, 22, 33, 44, 55, 66, 77, 88);
    const double   exp_6dbl   = fn_six_doubles(1.25, 2.5, 3.75, 4.125, 5.5, 6.25);
    const __m128i  v_a        = _mm_set_epi32(10, 20, 30, 40);
    const __m128i  v_b        = _mm_set_epi32(1, 2, 3, 4);
    const __m128i  exp_vec    = fn_vec128_ret(v_a, v_b);
    const uint64_t exp_rec    = fn_recursive(24);
    const uint64_t exp_nested = fn_nested_outer(42);

    // 2. Install timing hooks on all test functions
    mts::HookStatus st = mts::HookStatus::InvalidArg;
    int id_zero   = mts::probe_register_and_install_hook("fn_zero_arg",     0x1000, reinterpret_cast<uintptr_t>(&fn_zero_arg),     0, nullptr, 0, &st);
    CHECK(st == mts::HookStatus::Ok && id_zero >= 0, "Install hook: fn_zero_arg");

    int id_8arg   = mts::probe_register_and_install_hook("fn_eight_args",   0x2000, reinterpret_cast<uintptr_t>(&fn_eight_args),   0, nullptr, 0, &st);
    CHECK(st == mts::HookStatus::Ok && id_8arg >= 0, "Install hook: fn_eight_args");

    int id_6dbl   = mts::probe_register_and_install_hook("fn_six_doubles",  0x3000, reinterpret_cast<uintptr_t>(&fn_six_doubles),  0, nullptr, 0, &st);
    CHECK(st == mts::HookStatus::Ok && id_6dbl >= 0, "Install hook: fn_six_doubles");

    int id_vec    = mts::probe_register_and_install_hook("fn_vec128_ret",   0x4000, reinterpret_cast<uintptr_t>(&fn_vec128_ret),   0, nullptr, 0, &st);
    CHECK(st == mts::HookStatus::Ok && id_vec >= 0, "Install hook: fn_vec128_ret");

    int id_rec    = mts::probe_register_and_install_hook("fn_recursive",    0x5000, reinterpret_cast<uintptr_t>(&fn_recursive),    0, nullptr, 0, &st);
    CHECK(st == mts::HookStatus::Ok && id_rec >= 0, "Install hook: fn_recursive");

    int id_outer  = mts::probe_register_and_install_hook("fn_nested_outer", 0x6000, reinterpret_cast<uintptr_t>(&fn_nested_outer), 0, nullptr, 0, &st);
    int id_mid    = mts::probe_register_and_install_hook("fn_nested_mid",   0x6100, reinterpret_cast<uintptr_t>(&fn_nested_middle),0, nullptr, 0, &st);
    int id_inner  = mts::probe_register_and_install_hook("fn_nested_inner", 0x6200, reinterpret_cast<uintptr_t>(&fn_nested_inner), 0, nullptr, 0, &st);
    CHECK(id_outer >= 0 && id_mid >= 0 && id_inner >= 0 && st == mts::HookStatus::Ok, "Install hooks: nested outer/middle/inner");

    int id_mt     = mts::probe_register_and_install_hook("fn_mt_submit",    0x7000, reinterpret_cast<uintptr_t>(&fn_mt_submit), mts::kHookFlagSubmitBatchTask, nullptr, 0, &st);
    CHECK(st == mts::HookStatus::Ok && id_mt >= 0, "Install hook: fn_mt_submit");

    // 3. Test 0-arg, 8-arg (stack args!), 6-double (XMM + stack!), 128-bit XMM return
    CHECK(fn_zero_arg() == exp_zero, "0-arg hooked return matches baseline");
    CHECK(fn_eight_args(11, 22, 33, 44, 55, 66, 77, 88) == exp_8arg, "8-arg (4 reg + 4 stack) hooked return matches baseline");
    CHECK(std::fabs(fn_six_doubles(1.25, 2.5, 3.75, 4.125, 5.5, 6.25) - exp_6dbl) < 1e-12, "6-double (4 XMM + 2 stack, XMM0 ret) matches baseline");

    __m128i got_vec = fn_vec128_ret(v_a, v_b);
    CHECK(std::memcmp(&got_vec, &exp_vec, sizeof(__m128i)) == 0, "128-bit __m128i XMM0 return preserved");

    // 4. Test deep recursion (depth 25 -> 25 calls)
    CHECK(fn_recursive(24) == exp_rec, "Recursive depth-25 hooked return matches baseline");
    mts::HookRuntimeStats rec_stats{};
    mts::probe_get_hook_stats(static_cast<uint32_t>(id_rec), &rec_stats);
    CHECK(rec_stats.calls == 25, "Recursive depth-25 recorded exact 25 calls");

    // 5. Test nested cross-hooks (outer -> 2x middle -> 2x inner)
    CHECK(fn_nested_outer(42) == exp_nested, "Nested cross-hook return matches baseline");
    mts::HookRuntimeStats s_out{}, s_mid{}, s_in{};
    mts::probe_get_hook_stats(static_cast<uint32_t>(id_outer), &s_out);
    mts::probe_get_hook_stats(static_cast<uint32_t>(id_mid),   &s_mid);
    mts::probe_get_hook_stats(static_cast<uint32_t>(id_inner), &s_in);
    CHECK(s_out.calls == 1 && s_mid.calls == 2 && s_in.calls == 2, "Nested cross-hook exact call counts (1/2/2)");

    // 6. Test GetLastError() preservation across warm & cold threads
    SetLastError(0x1337CAFE);
    (void)fn_zero_arg();
    CHECK(GetLastError() == 0x1337CAFE, "GetLastError() preserved on warm thread");

    std::atomic<bool> cold_gle_ok{false};
    std::thread([&]() {
        SetLastError(0x0BADF00D);
        (void)fn_zero_arg();
        cold_gle_ok.store(GetLastError() == 0x0BADF00D);
    }).join();
    CHECK(cold_gle_ok.load(), "GetLastError() preserved on cold thread (first TLS alloc)");

    // 7. Multi-threaded lock-free stress test (8 workers x 20,000 calls + main 20,000 calls)
    constexpr uint64_t kPerThread = 20000;
    constexpr int      kWorkers   = 8;
    std::atomic<uint64_t> bad_results{0};
    std::vector<std::thread> threads;
    for (int t = 0; t < kWorkers; ++t) {
        threads.emplace_back([&, t]() {
            for (uint64_t i = 0; i < kPerThread; ++i) {
                uint64_t v = static_cast<uint64_t>(t) * 100000ULL + i;
                if (fn_mt_submit(v) != v * 0x10001ULL + 7ULL) {
                    bad_results.fetch_add(1);
                }
            }
        });
    }
    for (uint64_t i = 0; i < kPerThread; ++i) {
        if (fn_mt_submit(i) != i * 0x10001ULL + 7ULL) {
            bad_results.fetch_add(1);
        }
    }
    for (auto& th : threads) th.join();

    mts::HookRuntimeStats mt_stats{};
    mts::probe_get_hook_stats(static_cast<uint32_t>(id_mt), &mt_stats);
    uint64_t sub_main = 0, sub_worker = 0;
    mts::probe_get_submit_counts(&sub_main, &sub_worker);
    CHECK(bad_results.load() == 0, "MT stress: 180,000 concurrent calls all returned exact values");
    CHECK(mt_stats.main_thread_calls == kPerThread &&
          mt_stats.worker_thread_calls == kWorkers * kPerThread &&
          mt_stats.calls == (kWorkers + 1) * kPerThread,
          "MT stress: exact lock-free main vs worker call accounting");
    CHECK(sub_main == kPerThread && sub_worker == kWorkers * kPerThread,
          "MT stress: SubmitBatchTask main_submits vs worker_nested_submits exact");

    // 8. Test RIP-relative instruction relocation!
    // Build a synthetic executable page:
    //   +00: 48 8B 05 09 00 00 00   mov rax, qword ptr [rip + 9]  (next_ip = +7, target = +16 -> sentinel!)
    //   +07: 48 01 C8               add rax, rcx
    //   +10: C3                     ret
    //   +16: 8-byte sentinel 0xCAFEBABE11223344ULL
    {
        uint8_t* page = static_cast<uint8_t*>(VirtualAlloc(nullptr, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE));
        CHECK(page != nullptr, "Allocated RWX page for RIP-rel test");
        if (page) {
            uint8_t code[] = {
                0x48, 0x8B, 0x05, 0x09, 0x00, 0x00, 0x00, // mov rax, [rip + 9]
                0x48, 0x01, 0xC8,                         // add rax, rcx
                0xC3                                      // ret
            };
            std::memcpy(page, code, sizeof(code));
            uint64_t sentinel = 0xCAFEBABE11223344ULL;
            std::memcpy(page + 16, &sentinel, 8);
            FlushInstructionCache(GetCurrentProcess(), page, 32);

            using RipFn = uint64_t(*)(uint64_t);
            RipFn rip_fn = reinterpret_cast<RipFn>(page);
            CHECK(rip_fn(0x100) == sentinel + 0x100, "RIP-rel synthetic stub works before hook");

            mts::HookStatus rst = mts::HookStatus::InvalidArg;
            int id_rip = mts::probe_register_and_install_hook(
                "synthetic_rip_rel", 0x8000, reinterpret_cast<uintptr_t>(page), 0, code, 7, &rst);
            CHECK(rst == mts::HookStatus::Ok && id_rip >= 0, "RIP-rel hook installed & relocated cleanly");
            CHECK(rip_fn(0x234) == sentinel + 0x234, "RIP-rel hooked function reads relocated global accurately");
            mts::HookRuntimeStats rip_stats{};
            mts::probe_get_hook_stats(static_cast<uint32_t>(id_rip), &rip_stats);
            CHECK(rip_stats.calls == 1, "RIP-rel hook counted call");
        }
    }

    // 9. Test signature mismatch protection & short-branch rejection
    {
        uint8_t bad_sig[8] = {0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02, 0x03, 0x04};
        mts::HookRecord rec{};
        mts::HookStatus mst = mts::hook_install_timing(
            reinterpret_cast<uintptr_t>(&fn_zero_arg), 31, reinterpret_cast<uintptr_t>(&probe_enter_thunk),
            bad_sig, sizeof(bad_sig), &rec);
        CHECK(mst == mts::HookStatus::SignatureMismatch && !rec.installed, "SignatureMismatch safely skips hook without modifying target");

        uint8_t short_br_stub[16] = { 0x90, 0x90, 0xEB, 0x02, 0x90, 0x90, 0xC3 };
        mts::HookStatus sbst = mts::hook_install_timing(
            reinterpret_cast<uintptr_t>(short_br_stub), 31, reinterpret_cast<uintptr_t>(&probe_enter_thunk),
            nullptr, 0, &rec);
        CHECK(sbst == mts::HookStatus::ShortBranchInPrologue && !rec.installed, "ShortBranchInPrologue safely rejects hook");
    }

    // 10. Test CPU topology query & JSON flush
    mts::CpuTopologyInfo topo = mts::query_cpu_topology();
    std::printf("  Host Topology: %s (vendor=%s amd=%d) | phys=%u logical=%u l3_groups=%u cores_per_ccd=%u asym=%d vcache_mask=0x%llx other_mask=0x%llx\n",
                topo.cpu_brand, topo.cpu_vendor, topo.is_amd_cpu ? 1 : 0,
                topo.physical_cores, topo.logical_processors,
                topo.l3_group_count, topo.cores_per_ccd, topo.is_asymmetric_vcache ? 1 : 0,
                static_cast<unsigned long long>(topo.vcache_ccd_mask),
                static_cast<unsigned long long>(topo.other_ccd_mask));
    for (uint32_t i = 0; i < topo.l3_group_count; ++i) {
        std::printf("    L3[%u]: %.1f MB, phys=%u, logical=%u, mask=0x%llx\n",
                    i, static_cast<double>(topo.l3_groups[i].l3_size_bytes) / (1024.0 * 1024.0),
                    topo.l3_groups[i].physical_cores, topo.l3_groups[i].logical_count,
                    static_cast<unsigned long long>(topo.l3_groups[i].logical_mask));
    }
    CHECK(topo.physical_cores > 0 && topo.logical_processors >= topo.physical_cores &&
          topo.l3_group_count > 0 && topo.vcache_ccd_mask != 0 && topo.cpu_vendor[0] != '\0',
          "CPU topology query returned valid cores, L3 cache groups & vcache_ccd_mask");
    CHECK(mts::probe_flush_json("selftest", true), "probe_flush_json wrote build\\selftest_probe.json");
    {
        FILE* jf = nullptr;
        fopen_s(&jf, "build\\selftest_probe.json", "rb");
        std::vector<char> jbuf;
        if (jf) {
            std::fseek(jf, 0, SEEK_END);
            long jsz = std::ftell(jf);
            std::fseek(jf, 0, SEEK_SET);
            if (jsz > 0) {
                jbuf.resize(static_cast<size_t>(jsz) + 1, '\0');
                std::fread(jbuf.data(), 1, static_cast<size_t>(jsz), jf);
            }
            std::fclose(jf);
        }
        const char* js = jbuf.empty() ? "" : jbuf.data();
        CHECK(std::strstr(js, "\"schema_version\": 3") != nullptr &&
              std::strstr(js, "\"dll\": \"stellaris_probe\"") != nullptr &&
              std::strstr(js, "\"opt_modules\": {}") != nullptr &&
              std::strstr(js, "\"vcache_ccd_mask\":") != nullptr,
              "build\\selftest_probe.json contains schema_version 3, dll=stellaris_probe, opt_modules & vcache_ccd_mask");
    }

    // 10b. Verify C++ decode_x64_insn matches Capstone stolen lengths 23/23 on exact Stellaris v4.6.2 prologues
    {
        struct StellarisPrologCase {
            const char* name;
            uint32_t    expected_stolen;
            uint8_t     bytes[12];
        };
        static const StellarisPrologCase kCases[] = {
            { "AdvanceTick",                  5, {0x48,0x89,0x5c,0x24,0x10,0x55,0x56,0x57,0x41,0x54,0x41,0x55} },
            { "MicroUpdate",                  5, {0x48,0x89,0x4c,0x24,0x08,0x55,0x53,0x56,0x57,0x41,0x54,0x41} },
            { "UpdateAI",                     5, {0x48,0x89,0x5c,0x24,0x08,0x55,0x56,0x57,0x41,0x54,0x41,0x55} },
            { "DailyUpdate",                  5, {0x48,0x89,0x4c,0x24,0x08,0x55,0x53,0x56,0x57,0x41,0x54,0x41} },
            { "MonthlyUpdate",                6, {0x40,0x55,0x56,0x57,0x41,0x54,0x41,0x55,0x41,0x56,0x41,0x57} },
            { "YearlyUpdate",                 5, {0x40,0x55,0x53,0x56,0x57,0x41,0x54,0x41,0x55,0x41,0x56,0x41} },
            { "NPlanetJobs_Run",              5, {0x48,0x89,0x5c,0x24,0x10,0x48,0x89,0x6c,0x24,0x18,0x48,0x89} },
            { "ColonyMonthlyDemog",           7, {0x48,0x8b,0xc4,0x48,0x89,0x48,0x08,0x55,0x53,0x56,0x57,0x41} },
            { "CEconomicUnitManager::Update", 5, {0x48,0x89,0x5c,0x24,0x10,0x48,0x89,0x74,0x24,0x18,0x48,0x89} },
            { "CModifierNodeManager::Update", 5, {0x48,0x89,0x5c,0x24,0x08,0x57,0x48,0x83,0xec,0x30,0x48,0x8b} },
            { "CAICountry::UpdateParallel",   5, {0x48,0x89,0x5c,0x24,0x10,0x55,0x56,0x57,0x41,0x56,0x41,0x57} },
            { "CCountry::MonthlyUpdate",      5, {0x40,0x55,0x53,0x56,0x57,0x41,0x54,0x41,0x55,0x41,0x56,0x41} },
            { "CCombatSerial",                5, {0x48,0x89,0x5c,0x24,0x08,0x48,0x89,0x6c,0x24,0x18,0x48,0x89} },
            { "ShipMicroSerial",              8, {0x40,0x56,0x41,0x55,0x48,0x83,0xec,0x58,0x48,0x8b,0x15,0x91} },
            { "CMissile::MicroUpdateSerial",  7, {0x4c,0x8b,0xdc,0x49,0x89,0x53,0x10,0x55,0x57,0x48,0x83,0xec} },
            { "ShipDailyRegen",               5, {0x48,0x89,0x5c,0x24,0x10,0x57,0x48,0x83,0xec,0x20,0x48,0x8b} },
            { "CloakDetect",                  5, {0x48,0x89,0x5c,0x24,0x18,0x48,0x89,0x54,0x24,0x10,0x55,0x56} },
            { "COnAction::Fire",              6, {0x40,0x55,0x41,0x54,0x41,0x56,0x48,0x83,0xec,0x40,0x80,0x3d} },
            { "WaitGroup::Wait",              5, {0x48,0x89,0x5c,0x24,0x10,0x48,0x89,0x6c,0x24,0x18,0x56,0x57} },
            { "MidTickRender",                5, {0x48,0x89,0x5c,0x24,0x08,0x48,0x89,0x74,0x24,0x18,0x48,0x89} },
            { "PathfindGeneral",              5, {0x4c,0x89,0x4c,0x24,0x20,0x4c,0x89,0x44,0x24,0x18,0x48,0x89} },
            { "PathfindFleet",                5, {0x4c,0x89,0x4c,0x24,0x20,0x4c,0x89,0x44,0x24,0x18,0x48,0x89} },
            { "SubmitBatchTask",              5, {0x48,0x89,0x5c,0x24,0x10,0x48,0x89,0x74,0x24,0x18,0x48,0x89} },
        };
        bool all_match = true;
        for (const auto& c : kCases) {
            uint32_t stolen = 0;
            while (stolen < 5) {
                auto d = mts::decode_x64_insn(c.bytes + stolen, sizeof(c.bytes) - stolen);
                if (!d.valid || d.is_short_br || d.is_ret || d.is_rip_rel) {
                    all_match = false;
                    std::fprintf(stderr, "  decode mismatch on %s\n", c.name);
                    break;
                }
                stolen += d.len;
            }
            if (stolen != c.expected_stolen) {
                all_match = false;
                std::fprintf(stderr, "  stolen len mismatch on %s: got %u expected %u\n",
                             c.name, stolen, c.expected_stolen);
            }
        }
        CHECK(all_match, "C++ decode_x64_insn matches Capstone stolen lengths 23/23 on Stellaris prologues");
    }

    // 10c. Test IAT patching live (patch KERNEL32.dll!GetCurrentProcessId, verify, restore)
    {
        static DWORD g_iat_sentinel_pid = 0x77771234;
        struct LocalHook {
            static DWORD WINAPI fake_get_pid() { return g_iat_sentinel_pid; }
        };
        const DWORD real_pid = GetCurrentProcessId();
        void* orig_fn = nullptr;
        bool patched = mts::iat_patch(GetModuleHandleW(nullptr), "KERNEL32.dll", "GetCurrentProcessId",
                                      reinterpret_cast<void*>(&LocalHook::fake_get_pid), &orig_fn);
        const DWORD hooked_pid = GetCurrentProcessId();
        bool restored = patched && orig_fn &&
                        mts::iat_patch(GetModuleHandleW(nullptr), "KERNEL32.dll", "GetCurrentProcessId",
                                       orig_fn, nullptr);
        const DWORD after_pid = GetCurrentProcessId();
        CHECK(patched && hooked_pid == g_iat_sentinel_pid && restored && after_pid == real_pid,
              "IAT patch live intercept & restore succeeded");
    }

    // 11. Test compiled stellaris_probe.dll load + version.dll proxy forwarders LIVE!
    {
        HMODULE hDll = LoadLibraryW(L"build\\stellaris_probe.dll");
        CHECK(hDll != nullptr, "LoadLibraryW(build\\stellaris_probe.dll) succeeded");
        if (hDll) {
            using GetFileVersionInfoSizeWFn = DWORD(WINAPI*)(LPCWSTR, LPDWORD);
            using GetFileVersionInfoWFn     = BOOL(WINAPI*)(LPCWSTR, DWORD, DWORD, LPVOID);
            using VerQueryValueWFn          = BOOL(WINAPI*)(LPCVOID, LPCWSTR, LPVOID*, PUINT);

            auto pSize  = reinterpret_cast<GetFileVersionInfoSizeWFn>(GetProcAddress(hDll, "GetFileVersionInfoSizeW"));
            auto pInfo  = reinterpret_cast<GetFileVersionInfoWFn>(GetProcAddress(hDll, "GetFileVersionInfoW"));
            auto pQuery = reinterpret_cast<VerQueryValueWFn>(GetProcAddress(hDll, "VerQueryValueW"));
            CHECK(pSize && pInfo && pQuery, "Resolved version.dll proxy exports from stellaris_probe.dll");
            if (pSize && pInfo && pQuery) {
                DWORD dummy = 0;
                DWORD sz = pSize(L"C:\\Windows\\System32\\kernel32.dll", &dummy);
                CHECK(sz > 0, "Proxy GetFileVersionInfoSizeW(kernel32.dll) returned > 0 bytes");
                if (sz > 0) {
                    std::vector<uint8_t> vbuf(sz);
                    BOOL okInfo = pInfo(L"C:\\Windows\\System32\\kernel32.dll", 0, sz, vbuf.data());
                    VS_FIXEDFILEINFO* ffi = nullptr;
                    UINT ffi_len = 0;
                    BOOL okQ = okInfo && pQuery(vbuf.data(), L"\\", reinterpret_cast<LPVOID*>(&ffi), &ffi_len);
                    CHECK(okQ && ffi && ffi->dwSignature == 0xFEEF04BD,
                          "Proxy GetFileVersionInfoW + VerQueryValueW returned valid VS_FIXEDFILEINFO");
                }
            }
            FreeLibrary(hDll);
        }
    }

    // 12. Stage 2B live test: MTS_PROBE_ONLY_PERF_RUN + MTS_SKIP_INNER_HOOKS + CGameState entity snapshot!
    {
        mts::probe_test_clear_all();

        mts::ProbeConfig cfg2b{};
        cfg2b.exe_base             = reinterpret_cast<uintptr_t>(GetModuleHandleW(nullptr));
        cfg2b.is_stellaris_exe     = false;
        cfg2b.allow_gamestate_read = true;
        cfg2b.enable_profiling     = true;
        cfg2b.only_perf_run        = true;
        cfg2b.skip_inner_hooks     = true;
        wcscpy_s(cfg2b.out_json_path, L"build\\selftest_stage2b.json");
        wcscpy_s(cfg2b.log_path,      L"build\\selftest_stage2b.log");

        CHECK(mts::probe_core_init(cfg2b), "Stage 2B: probe_core_init(only_perf_run=1, skip_inner=1)");
        CHECK(!mts::probe_is_perf_window_active(), "Stage 2B: perf window initially CLOSED before 0->1");

        mts::HookStatus s1 = mts::HookStatus::InvalidArg;
        mts::HookStatus s2 = mts::HookStatus::InvalidArg;
        mts::HookStatus s3 = mts::HookStatus::InvalidArg;

        uint8_t skipped_orig[16] = {};
        std::memcpy(skipped_orig, reinterpret_cast<const void*>(&fn_stage2b_skipped_inner), sizeof(skipped_orig));

        int id_adv   = mts::probe_register_and_install_hook("AdvanceTick",       0x002ee290, reinterpret_cast<uintptr_t>(&fn_stage2b_advance_tick),  mts::kHookFlagAdvanceTick, nullptr, 0, &s1);
        int id_work  = mts::probe_register_and_install_hook("OuterStage",        0x002ef750, reinterpret_cast<uintptr_t>(&fn_stage2b_inner_work),    mts::kHookFlagNone,        nullptr, 0, &s2);
        int id_skip  = mts::probe_register_and_install_hook("ShipDailyRegen",    0x00db8920, reinterpret_cast<uintptr_t>(&fn_stage2b_skipped_inner), mts::kHookFlagInner,       nullptr, 0, &s3);

        CHECK(s1 == mts::HookStatus::Ok && id_adv >= 0,  "Stage 2B: AdvanceTick hook installed");
        CHECK(s2 == mts::HookStatus::Ok && id_work >= 0, "Stage 2B: OuterStage hook installed");
        CHECK(s3 == mts::HookStatus::SkippedInner && id_skip >= 0, "Stage 2B: Inner hook cleanly skipped (SkippedInner)");
        CHECK(std::memcmp(skipped_orig, reinterpret_cast<const void*>(&fn_stage2b_skipped_inner), sizeof(skipped_orig)) == 0,
              "Stage 2B: Skipped inner hook target bytes 100% untouched");

        // Prepare synthetic CGameState buffer at exact verified offsets (Year 2700.01.01)
        alignas(16) uint8_t fake_gs[0xA00] = {};
        const int32_t date_2700 = 0x029c55c0 + 2700 * 360 * 24; // exact 2700.01.01
        const int32_t v_fleets  = 2450;
        const int32_t v_ships   = 48900;
        const int32_t v_ctrys   = 42;
        const int32_t v_sys     = 5000;
        const int32_t v_cols    = 512;
        const int32_t v_pops    = 31400;
        const int32_t v_combats = 19;
        std::memcpy(fake_gs + 0x0c0, &date_2700, 4);
        std::memcpy(fake_gs + 0x2fc, &v_fleets,  4);
        std::memcpy(fake_gs + 0x344, &v_ships,   4);
        std::memcpy(fake_gs + 0x35c, &v_ctrys,   4);
        std::memcpy(fake_gs + 0x38c, &v_sys,     4);
        std::memcpy(fake_gs + 0x3ac, &v_cols,    4);
        std::memcpy(fake_gs + 0x43c, &v_pops,    4);
        std::memcpy(fake_gs + 0x514, &v_combats, 4);
        fake_gs[0x95c] = 0; // startup/galaxy-gen phase (not in perf run!)

        // Pre-window calls (galaxy-gen noise): MUST accumulate 0 calls!
        for (int i = 0; i < 10; ++i) (void)fn_stage2b_inner_work(static_cast<uint64_t>(i));
        fn_stage2b_advance_tick(fake_gs, 4, false);
        mts::HookRuntimeStats st_adv{}, st_work{}, st_skip{};
        mts::probe_get_hook_stats(static_cast<uint32_t>(id_adv),  &st_adv);
        mts::probe_get_hook_stats(static_cast<uint32_t>(id_work), &st_work);
        CHECK(st_adv.calls == 0 && st_work.calls == 0, "Stage 2B: Pre-perf-window calls gated out (0/0)");

        // Open perf window (0 -> 1): run 2 ticks inside window, closing on tick 2 (1 -> 0)
        fake_gs[0x95c] = 1;
        fn_stage2b_advance_tick(fake_gs, 5, false); // Tick 1 (opens window, resets stats, 5 OuterStage calls)
        CHECK(mts::probe_is_perf_window_active(), "Stage 2B: Perf window OPEN after 0->1 transition");
        fn_stage2b_advance_tick(fake_gs, 3, true);  // Tick 2 (3 OuterStage calls, clears +0x95c -> closes window!)
        CHECK(!mts::probe_is_perf_window_active(), "Stage 2B: Perf window CLOSED after 1->0 transition");

        // Post-window calls: MUST NOT accumulate!
        for (int i = 0; i < 10; ++i) (void)fn_stage2b_inner_work(static_cast<uint64_t>(i));
        fn_stage2b_advance_tick(fake_gs, 7, false);
        (void)fn_stage2b_skipped_inner(99);

        mts::probe_get_hook_stats(static_cast<uint32_t>(id_adv),  &st_adv);
        mts::probe_get_hook_stats(static_cast<uint32_t>(id_work), &st_work);
        mts::probe_get_hook_stats(static_cast<uint32_t>(id_skip), &st_skip);
        CHECK(st_adv.calls == 2 && st_work.calls == 8 && st_skip.calls == 0,
              "Stage 2B: Exact pure-window call counts (AdvanceTick=2, OuterStage=8, Skipped=0)");

        mts::GalaxyEntitySnapshot gsnap = mts::probe_get_galaxy_snapshot();
        CHECK(gsnap.valid && gsnap.game_year == 2700 && gsnap.game_month == 1 && gsnap.game_day == 1 &&
              gsnap.systems == 5000 && gsnap.countries == 42 && gsnap.colonies == 512 &&
              gsnap.pop_groups == 31400 && gsnap.fleets == 2450 && gsnap.ships == 48900 && gsnap.combats == 19,
              "Stage 2B: Live CGameState entity counts & Year 2700.01.01 decode exact");
        CHECK(mts::probe_flush_json("stage2b_selftest", true), "Stage 2B: Flushed build\\selftest_stage2b.json");
    }

    mts::probe_core_shutdown(false);

    std::printf("\n=== Self-Test Summary: %d failure(s) ===\n", g_failures);
    return g_failures == 0 ? 0 : 1;
}
