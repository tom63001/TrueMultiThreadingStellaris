#include "hook.h"
#include "mt_module.h"
#include "opt_micro.h"
#include "trace_contract_diag.h"

#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <emmintrin.h>
#include <fstream>
#include <random>
#include <vector>
#include <windows.h>

namespace {

int g_pass = 0;
int g_fail = 0;

void check(bool cond, const char* msg) {
    if (cond) {
        ++g_pass;
    } else {
        ++g_fail;
        std::printf("  [FAIL] %s\n", msg);
    }
}

// Reference vanilla Stellaris Newton-Raphson idiv integer square root (exact match to 0x00dc0901..0x00dc093e)
int64_t vanilla_isqrt64(int64_t n) {
    if (n <= 1) return n;
    int64_t x = n / 2;
    for (;;) {
        int64_t prev = x;
        x = (n / x + x) / 2;
        if (x >= prev) return prev;
    }
}

// Independent reference for 0x01d0cdc0 / 0x01d0ce70 using direct Taylor call
int64_t vanilla_sin(int64_t angle) {
    int64_t r = angle % 0x9965fLL;
    if (r < 0) r += 0x9965fLL;
    bool neg = false;
    if (r > 0x4cb2fLL) {
        r -= 0x4cb2fLL;
        neg = true;
    }
    if (r > 0x26598LL) {
        r = 0x4cb30LL - r;
    }
    int64_t v = mts::sin_quarter_taylor_exact(r);
    return neg ? -v : v;
}

int64_t vanilla_cos(int64_t angle) {
    return vanilla_sin(angle + 0x26598LL);
}

bool read_pe_rva_bytes(const char* exe_path, uint32_t rva, uint8_t* out, size_t len);

bool is_v462_stellaris_pe(const char* exe_path) {
    std::ifstream f(exe_path, std::ios::binary);
    if (!f) return false;
    IMAGE_DOS_HEADER dos{};
    f.read(reinterpret_cast<char*>(&dos), sizeof(dos));
    if (!f || dos.e_magic != IMAGE_DOS_SIGNATURE) return false;
    f.seekg(dos.e_lfanew, std::ios::beg);
    IMAGE_NT_HEADERS64 nt{};
    f.read(reinterpret_cast<char*>(&nt), sizeof(nt));
    return f && nt.Signature == IMAGE_NT_SIGNATURE && nt.FileHeader.TimeDateStamp == 0x6b12a621u;
}

const char* resolve_v462_stellaris_exe() {
    constexpr const char* kV462Exe = "D:\\SteamLibrary\\steamapps\\common\\Stellaris_4.6.2\\stellaris.exe";
    if (is_v462_stellaris_pe(kV462Exe)) return kV462Exe;
    constexpr const char* kDefaultExe = "D:\\SteamLibrary\\steamapps\\common\\Stellaris\\stellaris.exe";
    if (is_v462_stellaris_pe(kDefaultExe)) return kDefaultExe;
    return nullptr;
}

void test_sin_lut() {
    std::printf("[Test 1] Exhaustive Sin_QuarterTurn LUT (157,081 entries) + Sin/Cos parity & speed...\n");
    std::vector<int32_t> lut(mts::kSinLutSize, 0);
    mts::build_sin_quarter_lut(lut.data());

    // Exhaustive check across all 157,081 quarter-turn inputs
    int mismatches = 0;
    for (size_t i = 0; i < mts::kSinLutSize; ++i) {
        const int64_t ref = mts::sin_quarter_taylor_exact(static_cast<int64_t>(i));
        if (static_cast<int64_t>(lut[i]) != ref) {
            ++mismatches;
        }
    }
    check(mismatches == 0, "All 157,081 quarter-turn LUT entries match Taylor exact");
    check(lut[0] == 0, "sin(0) == 0");
    check(lut[157080] == 100451 || lut[157080] == 100452 || lut[157080] == 100453,
          "sin_quarter_taylor(157080) ~= 100452 (3-term Stellaris Taylor)");
    std::printf("  sin_quarter(157080) exact value = %d\n", lut[157080]);

    // Execute REAL stellaris.exe machine code for 0x01d0cbf0..0x01d0cf1b (0x32b bytes, 100% PIC, 0 external refs!)
    // and cross-verify EVERY SINGLE ONE of the 157,081 LUT entries + 50,022 full-domain Sin/Cos values!
    uint8_t* real_trig = static_cast<uint8_t*>(VirtualAlloc(nullptr, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE));
    check(real_trig != nullptr, "VirtualAlloc RWX for real stellaris.exe trig cross-check");
    if (real_trig) {
        const char* kExe = resolve_v462_stellaris_exe();
        if (!kExe) {
            std::printf("  [SKIP] v4.6.2 stellaris.exe not found; skipping live trig PE cross-check\n");
        } else {
            const bool loaded = read_pe_rva_bytes(kExe, 0x01d0cbf0u, real_trig, 0x32bu);
            check(loaded, "Loaded real stellaris.exe bytes 0x01d0cbf0..0x01d0cf1b");
            if (loaded) {
                FlushInstructionCache(GetCurrentProcess(), real_trig, 0x32bu);
                using TrigFn = int64_t* (__fastcall*)(int64_t*, const int64_t*);
                using SinCosFn = int64_t* (__fastcall*)(const int64_t*, int64_t*);
                auto real_qsin = reinterpret_cast<TrigFn>(real_trig + 0x000);
                auto real_sin  = reinterpret_cast<SinCosFn>(real_trig + (0x01d0cdc0u - 0x01d0cbf0u));
                auto real_cos  = reinterpret_cast<SinCosFn>(real_trig + (0x01d0ce70u - 0x01d0cbf0u));

                int real_q_mm = 0;
                for (size_t i = 0; i < mts::kSinLutSize; ++i) {
                    const int64_t in_v = static_cast<int64_t>(i);
                    int64_t out_v = 0;
                    real_qsin(&out_v, &in_v);
                    if (out_v != static_cast<int64_t>(lut[i])) ++real_q_mm;
                }
                check(real_q_mm == 0, "0 / 157,081 mismatches vs REAL stellaris.exe 0x01d0cbf0 machine code!");

                int real_sc_mm = 0;
                std::mt19937_64 r2(0x123456789ABCDEF0ULL);
                for (int i = 0; i < 20000; ++i) {
                    const int64_t a = static_cast<int64_t>(r2() % 4000000ULL) - 2000000LL;
                    int64_t s_real = 0, c_real = 0;
                    real_sin(&a, &s_real);
                    real_cos(&a, &c_real);
                    if (mts::fixed_sin_lut(a, lut.data()) != s_real) ++real_sc_mm;
                    if (mts::fixed_cos_lut(a, lut.data()) != c_real) ++real_sc_mm;
                }
                check(real_sc_mm == 0, "0 / 40,000 Sin/Cos mismatches vs REAL stellaris.exe 0x01d0cdc0 & 0x01d0ce70!");
            }
        }
        VirtualFree(real_trig, 0, MEM_RELEASE);
    }

    // Verify full-domain Sin & Cos wrapping across multi-turn negative & positive angles + boundaries
    int wrap_mm = 0;
    const int64_t special_angles[] = {
        0, 1, -1, 157079, 157080, 157081, -157080,
        314158, 314159, 314160, 314200, -314159, -314200,
        628318, 628319, 628320, -628319, -628320,
        10000000LL, -10000000LL, 123456789LL, -987654321LL
    };
    for (int64_t a : special_angles) {
        if (mts::fixed_sin_lut(a, lut.data()) != vanilla_sin(a)) ++wrap_mm;
        if (mts::fixed_cos_lut(a, lut.data()) != vanilla_cos(a)) ++wrap_mm;
    }
    std::mt19937_64 rng(0x4D4943524FULL);
    for (int i = 0; i < 50000; ++i) {
        const int64_t a = static_cast<int64_t>(rng() % 4000000ULL) - 2000000LL;
        if (mts::fixed_sin_lut(a, lut.data()) != vanilla_sin(a)) ++wrap_mm;
        if (mts::fixed_cos_lut(a, lut.data()) != vanilla_cos(a)) ++wrap_mm;
    }
    check(wrap_mm == 0, "Sin/Cos LUT matches vanilla across 50,022 full-domain angles");

    // Micro-benchmark LUT vs Taylor loop (2M calls)
    constexpr int kBenchN = 2000000;
    volatile int64_t sink = 0;
    auto t0 = std::chrono::steady_clock::now();
    int64_t acc_van = 0;
    for (int i = 0; i < kBenchN; ++i) {
        acc_van += mts::sin_quarter_taylor_exact(i % 157081);
    }
    auto t1 = std::chrono::steady_clock::now();
    int64_t acc_lut = 0;
    for (int i = 0; i < kBenchN; ++i) {
        acc_lut += lut[static_cast<size_t>(i % 157081)];
    }
    auto t2 = std::chrono::steady_clock::now();
    sink = acc_van ^ acc_lut;
    (void)sink;
    check(acc_van == acc_lut, "Benchmark checksum exact match");
    const double ms_van = std::chrono::duration<double, std::milli>(t1 - t0).count();
    const double ms_lut = std::chrono::duration<double, std::milli>(t2 - t1).count();
    std::printf("  Sin_QuarterTurn 2M calls: vanilla=%.2f ms, LUT=%.2f ms (%.1fx speedup)\n",
                ms_van, ms_lut, ms_van / (ms_lut > 0.001 ? ms_lut : 0.001));
}

void test_isqrt64() {
    std::printf("[Test 2] Exhaustive isqrt64_exact parity vs vanilla Newton-Raphson idiv loop...\n");
    int mm = 0;
    for (int64_t n = -10; n <= 100000; ++n) {
        if (mts::isqrt64_exact(n) != vanilla_isqrt64(n)) ++mm;
    }
    // Check near perfect squares up to max int64 root (3,037,000,499)
    const int64_t roots[] = {
        10000, 100000, 1000000, 10000000, 100000000,
        1000000000LL, 2147483647LL, 3037000498LL, 3037000499LL
    };
    for (int64_t r : roots) {
        const int64_t sq = r * r;
        if (mts::isqrt64_exact(sq - 1) != r - 1) ++mm;
        if (mts::isqrt64_exact(sq)     != r)     ++mm;
        if (sq < INT64_MAX && mts::isqrt64_exact(sq + 1) != r) ++mm;
    }
    if (mts::isqrt64_exact(INT64_MAX) != 3037000499LL) ++mm;

    // 50,000 random values in typical sin^2+cos^2 (~10^10) and 62-bit ranges
    std::mt19937_64 rng(0x53515254ULL);
    for (int i = 0; i < 25000; ++i) {
        const int64_t v1 = static_cast<int64_t>(rng() % 20000000000ULL);
        const int64_t v2 = static_cast<int64_t>(rng() & 0x3FFFFFFFFFFFFFFFULL);
        if (mts::isqrt64_exact(v1) != vanilla_isqrt64(v1)) ++mm;
        if (mts::isqrt64_exact(v2) != vanilla_isqrt64(v2)) ++mm;
    }
    check(mm == 0, "isqrt64_exact matches vanilla Newton loop on all 150k+ edge/random cases");

    // Speed benchmark on typical cos^2+sin^2 (~10^10) values
    constexpr int kBenchN = 500000;
    auto t0 = std::chrono::steady_clock::now();
    int64_t s1 = 0;
    for (int i = 0; i < kBenchN; ++i) {
        s1 += vanilla_isqrt64(10000000000LL + i * 37LL);
    }
    auto t1 = std::chrono::steady_clock::now();
    int64_t s2 = 0;
    for (int i = 0; i < kBenchN; ++i) {
        s2 += mts::isqrt64_exact(10000000000LL + i * 37LL);
    }
    auto t2 = std::chrono::steady_clock::now();
    check(s1 == s2, "isqrt64 benchmark checksum match");
    const double ms_van = std::chrono::duration<double, std::milli>(t1 - t0).count();
    const double ms_opt = std::chrono::duration<double, std::milli>(t2 - t1).count();
    std::printf("  isqrt64 500k calls (~10^10): vanilla idiv=%.2f ms, sqrtsd=%.2f ms (%.1fx speedup)\n",
                ms_van, ms_opt, ms_van / (ms_opt > 0.001 ? ms_opt : 0.001));
}

void test_fixed_math_and_angle_step() {
    std::printf("[Test 3] Fixed-point mul/div overflow splits & compute_angle_step_exact...\n");
    check(mts::fixed_mul_exact(100000, 100000) == 100000, "1.0 * 1.0 == 1.0");
    check(mts::fixed_mul_exact(-250000, 40000) == -100000, "-2.5 * 0.4 == -1.0");
    // Overflow split path: |a| > 0xb504f333 (3,037,000,499)
    check(mts::fixed_mul_exact(5000000000LL, 200000LL) == 10000000000LL, "overflow split mul positive");
    check(mts::fixed_mul_exact(-5000000000LL, 200000LL) == -10000000000LL, "overflow split mul negative");

    check(mts::fixed_div_exact(100000, 0) == 0xFFFFFFFFLL, "div by zero returns 0x00000000FFFFFFFF");
    check(mts::fixed_div_exact(500000, 200000) == 250000, "5.0 / 2.0 == 2.5");
    check(mts::fixed_div_exact(100000000000000LL, 100000LL) == 100000000000000LL, "overflow split div large num");
    check(mts::fixed_div_exact(100000000000000LL, 20000000000LL) == 500000000LL, "overflow split div large den");

    // Angle step tests
    constexpr int64_t kTwoPi = 628318LL;
    constexpr int64_t kTurnDiv = 100000LL;
    check(mts::compute_angle_step_exact(100000, 100000, 50000, kTwoPi, kTurnDiv) == 0, "equal angles -> 0 step");
    check(mts::compute_angle_step_exact(200000, 100000, 30000, kTwoPi, kTurnDiv) == 30000, "clamped positive turn");
    check(mts::compute_angle_step_exact(100000, 200000, 30000, kTwoPi, kTurnDiv) == -30000, "clamped negative turn");
    // Wrap across +pi / -pi boundary: from +300000 to -300000 is +28318 (short way around!)
    const int64_t wrap_step = mts::compute_angle_step_exact(-300000, 300000, 50000, kTwoPi, kTurnDiv);
    check(wrap_step > 0 && wrap_step <= 28318, "angle wrap takes shortest path across +-pi");

    // Cross-verify fixed_mul_exact & fixed_div_exact against REAL stellaris.exe 0x003e2220 & 0x003e2390 machine code!
    uint8_t* real_math = static_cast<uint8_t*>(VirtualAlloc(nullptr, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE));
    check(real_math != nullptr, "VirtualAlloc RWX for real stellaris.exe fixed math cross-check");
    if (real_math) {
        const char* kExe = resolve_v462_stellaris_exe();
        if (!kExe) {
            std::printf("  [SKIP] v4.6.2 stellaris.exe not found; skipping live fixed math PE cross-check\n");
        } else {
            // 0x003e2220..0x003e2562 covers both vec_mul (0x003e2220) and vec_div (0x003e2390), 0x342 bytes, 0 calls, 0 RIP refs!
            const bool ok = read_pe_rva_bytes(kExe, 0x003e2220u, real_math, 0x342u);
            check(ok, "Loaded real stellaris.exe 0x003e2220..0x003e2562");
            if (ok) {
                FlushInstructionCache(GetCurrentProcess(), real_math, 0x342u);
                using VecMulFn = int64_t* (__fastcall*)(const int64_t* v, int64_t* out, const int64_t* s);
                using VecDivFn = void     (__fastcall*)(int64_t* v_inout, const int64_t* d);
                auto real_vmul = reinterpret_cast<VecMulFn>(real_math + 0x000);
                auto real_vdiv = reinterpret_cast<VecDivFn>(real_math + (0x003e2390u - 0x003e2220u));

                int mul_mm = 0;
                int div_mm = 0;
                std::mt19937_64 r3(0xF1C5ED01ULL);
                for (int i = 0; i < 10000; ++i) {
                    int64_t v[2];
                    int64_t s;
                    if (i < 5000) {
                        v[0] = static_cast<int64_t>(r3() % 2000000000ULL) - 1000000000LL;
                        v[1] = static_cast<int64_t>(r3() % 2000000000ULL) - 1000000000LL;
                        s    = static_cast<int64_t>(r3() % 2000000000ULL) - 1000000000LL;
                    } else {
                        // Exercise overflow split branches!
                        v[0] = (static_cast<int64_t>(r3() % 200000000000ULL) - 100000000000LL);
                        v[1] = (static_cast<int64_t>(r3() % 200000000000000ULL) - 100000000000000LL);
                        s    = (i % 7 == 0) ? 0LL : (static_cast<int64_t>(r3() % 50000000000ULL) - 25000000000LL);
                    }
                    int64_t out_m[2] = {};
                    real_vmul(v, out_m, &s);
                    if (mts::fixed_mul_exact(v[0], s) != out_m[0]) ++mul_mm;
                    if (mts::fixed_mul_exact(v[1], s) != out_m[1]) ++mul_mm;

                    int64_t out_d[2] = { v[0], v[1] };
                    real_vdiv(out_d, &s);
                    if (mts::fixed_div_exact(v[0], s) != out_d[0]) ++div_mm;
                    if (mts::fixed_div_exact(v[1], s) != out_d[1]) ++div_mm;
                }
                check(mul_mm == 0, "0 / 20,000 fixed_mul_exact mismatches vs REAL stellaris.exe 0x003e2220!");
                check(div_mm == 0, "0 / 20,000 fixed_div_exact mismatches vs REAL stellaris.exe 0x003e2390!");
            }
        }
        VirtualFree(real_math, 0, MEM_RELEASE);
    }
}

void test_robin_hood_map_probe() {
    std::printf("[Test 4] FNV-1a & Robin-Hood g_FleetCombatBuffMap probe...\n");
    // Build a mock Robin-Hood map with mask = 127 (128 buckets + max_psl + 1 sentinel)
    constexpr int32_t kMask = 127;
    constexpr uint8_t kMaxPsl = 16;
    constexpr size_t  kTotalBuckets = static_cast<size_t>(kMask + 1 + kMaxPsl + 1);
    std::vector<uint8_t> buckets(kTotalBuckets * 0xC0u, 0);
    // End sentinel at index mask + 1 + max_psl
    buckets[static_cast<size_t>(kMask + 1 + kMaxPsl) * 0xC0u + 0x04u] = 0xFFu;

    uint8_t map_hdr[0x20] = {};
    *reinterpret_cast<uint8_t**>(map_hdr + 0x08) = buckets.data();
    *reinterpret_cast<int32_t*>(map_hdr + 0x10)  = 0;
    *reinterpret_cast<int32_t*>(map_hdr + 0x14)  = kMask;
    map_hdr[0x18]                                = kMaxPsl;

    // Empty map returns nullptr
    check(mts::probe_fleet_combat_map(map_hdr, 42u) == nullptr, "empty map returns nullptr");

    // Insert 40 keys using Robin-Hood linear probing
    std::vector<uint32_t> keys;
    int32_t count = 0;
    for (uint32_t k = 100u; k < 140u; ++k) {
        const uint32_t h = mts::fnv1a_u32(k);
        size_t idx = static_cast<size_t>(static_cast<int32_t>(h) & kMask);
        uint8_t psl = 1;
        uint32_t cur_key = k;
        uint16_t cur_tag = static_cast<uint16_t>(k ^ 0x5A5Au);
        for (;;) {
            uint8_t* b = buckets.data() + idx * 0xC0u;
            if (b[0x04] == 0) {
                b[0x04] = psl;
                *reinterpret_cast<uint32_t*>(b + 0x08) = cur_key;
                *reinterpret_cast<uint16_t*>(b + 0x10 + 0xa8) = cur_tag;
                break;
            }
            if (b[0x04] < psl) {
                std::swap(b[0x04], psl);
                std::swap(*reinterpret_cast<uint32_t*>(b + 0x08), cur_key);
                std::swap(*reinterpret_cast<uint16_t*>(b + 0x10 + 0xa8), cur_tag);
            }
            ++idx;
            ++psl;
        }
        keys.push_back(k);
        ++count;
    }
    *reinterpret_cast<int32_t*>(map_hdr + 0x10) = count;

    int hits_ok = 0;
    for (uint32_t k : keys) {
        const uint8_t* val = mts::probe_fleet_combat_map(map_hdr, k);
        if (val && *reinterpret_cast<const uint16_t*>(val + 0xa8) == static_cast<uint16_t>(k ^ 0x5A5Au)) {
            ++hits_ok;
        }
    }
    check(hits_ok == static_cast<int>(keys.size()), "All 40 Robin-Hood inserted keys found with exact values");

    int miss_ok = 0;
    for (uint32_t k = 5000u; k < 5500u; ++k) {
        if (mts::probe_fleet_combat_map(map_hdr, k) == nullptr) ++miss_ok;
    }
    check(miss_ok == 500, "All 500 absent keys cleanly return nullptr");
}

bool read_pe_rva_bytes(const char* exe_path, uint32_t rva, uint8_t* out, size_t len) {
    std::ifstream f(exe_path, std::ios::binary);
    if (!f) return false;
    IMAGE_DOS_HEADER dos{};
    f.read(reinterpret_cast<char*>(&dos), sizeof(dos));
    if (dos.e_magic != IMAGE_DOS_SIGNATURE) return false;
    f.seekg(dos.e_lfanew, std::ios::beg);
    IMAGE_NT_HEADERS64 nt{};
    f.read(reinterpret_cast<char*>(&nt), sizeof(nt));
    if (nt.Signature != IMAGE_NT_SIGNATURE) return false;
    std::vector<IMAGE_SECTION_HEADER> secs(nt.FileHeader.NumberOfSections);
    f.read(reinterpret_cast<char*>(secs.data()),
           static_cast<std::streamsize>(secs.size() * sizeof(IMAGE_SECTION_HEADER)));
    for (const auto& s : secs) {
        const uint32_t va = s.VirtualAddress;
        const uint32_t sz = (s.Misc.VirtualSize > s.SizeOfRawData) ? s.Misc.VirtualSize : s.SizeOfRawData;
        if (rva >= va && rva + len <= va + sz) {
            const uint32_t file_off = s.PointerToRawData + (rva - va);
            f.seekg(file_off, std::ios::beg);
            f.read(reinterpret_cast<char*>(out), static_cast<std::streamsize>(len));
            return f.good();
        }
    }
    return false;
}

void test_pe64_signatures() {
    std::printf("[Test 5] Byte-for-byte PE64 static audit of all 9 opt_micro RVAs against stellaris.exe...\n");
    const mts::MicroHookVerifyEntry* entries = nullptr;
    const size_t count = mts::get_micro_verify_table(&entries);
    check(count == 9u, "Expected exactly 9 opt_micro verification entries");

    const char* kExe = resolve_v462_stellaris_exe();
    if (!kExe) {
        std::printf("  [SKIP] v4.6.2 stellaris.exe not found; skipping live PE check\n");
        return;
    }

    for (size_t i = 0; i < count; ++i) {
        const auto& e = entries[i];
        uint8_t actual[32] = {};
        const bool read_ok = read_pe_rva_bytes(kExe, e.rva, actual, 32u);
        check(read_ok, e.name);
        if (!read_ok) continue;

        const bool bytes_ok = (std::memcmp(actual, e.expected_bytes, e.len) == 0);
        check(bytes_ok, e.name);
        if (!bytes_ok) {
            std::printf("    MISMATCH @ 0x%08x (%s)\n", e.rva, e.name);
        }

        if (!e.is_code_patch) {
            // Verify clean >=5B stealable prologue without short branches or rets
            uint32_t stolen = 0;
            bool bad = false;
            while (stolen < 5u) {
                const auto d = mts::decode_x64_insn(actual + stolen, 32u - stolen);
                if (!d.valid || d.is_short_br || d.is_ret) {
                    bad = true;
                    break;
                }
                stolen += d.len;
            }
            check(!bad && stolen >= 5u, e.name);
        }
    }
}

void test_disabled_mode_and_json() {
    std::printf("[Test 6] Zero-overhead disabled mode & JSON telemetry...\n");
    SetEnvironmentVariableW(L"MTS_OPT_MICRO", L"0");
    mts::MtContext ctx{};
    ctx.exe_base           = reinterpret_cast<uintptr_t>(GetModuleHandleW(nullptr));
    ctx.physical_cores     = 8;
    ctx.logical_processors = 16;

    const auto res = mts::init_opt_micro(ctx);
    check(!res.enabled && !res.installed && res.hooks_ok == 0 && res.hooks_failed == 0,
          "MTS_OPT_MICRO=0 installs 0 hooks with zero overhead");

    char jbuf[1024] = {};
    size_t jpos = 0;
    mts::append_opt_micro_json(jbuf, sizeof(jbuf), &jpos);
    check(std::strstr(jbuf, "\"enabled\": false") != nullptr, "Disabled JSON emits enabled:false");

    // Test near-exec stub & ABI stack alignment live on an RWX mock target
    mts::hook_engine_init(ctx.exe_base);
    uint8_t* mock_fn = static_cast<uint8_t*>(mts::mts_alloc_near_exec(ctx.exe_base, 64u));
    check(mock_fn != nullptr, "mts_alloc_near_exec succeeded");
    if (mock_fn) {
        // Simple 64-bit function: mov eax, ecx; add eax, edx; ret (padded with 12B clean prologue)
        // sub rsp, 0x28; mov eax, ecx; add eax, edx; add rsp, 0x28; ret
        static constexpr uint8_t kMockCode[] = {
            0x48, 0x83, 0xEC, 0x28,             // sub rsp, 0x28 (4B)
            0x89, 0xC8,                         // mov eax, ecx (2B) -> stolen >= 6B
            0x01, 0xD0,                         // add eax, edx (2B)
            0x48, 0x83, 0xC4, 0x28,             // add rsp, 0x28 (4B)
            0xC3                                // ret
        };
        std::memcpy(mock_fn, kMockCode, sizeof(kMockCode));
        FlushInstructionCache(GetCurrentProcess(), mock_fn, sizeof(kMockCode));

        using AddFn = int (__fastcall*)(int, int);
        static AddFn s_orig = nullptr;
        auto detour = +[](int a, int b) -> int {
            // Verify 16-byte stack alignment via aligned SSE write on stack
            alignas(16) __m128i aligned_tmp = _mm_set1_epi32(a + b);
            volatile int out = _mm_cvtsi128_si32(aligned_tmp);
            return s_orig(out, 100);
        };
        const bool det_ok = mts::mts_install_detour(
            "MockAdd", reinterpret_cast<uintptr_t>(mock_fn),
            reinterpret_cast<void*>(detour), reinterpret_cast<void**>(&s_orig),
            kMockCode, 12u);
        check(det_ok && s_orig != nullptr, "Live detour install on mock function succeeded");
        if (det_ok) {
            const int r = reinterpret_cast<AddFn>(mock_fn)(17, 25);
            check(r == 142, "Live detoured mock function returned exact expected value (17+25+100=142)");
        }
        mts::mts_uninstall_all_detours();
    }
    mts::shutdown_opt_micro(false);
}

} // namespace

#include <cstddef>
#include <limits>
#include <utility>

#include "mts_sdk/array_view.h"
#include "win64_v462_9281/layouts.g.h"

namespace mts {
void configure_opt_micro_m1_for_test(
    uintptr_t mock_exe_base,
    void (__fastcall* fn_ship_serial)(uint8_t*),
    void (__fastcall* fn_hangar)(uint8_t*, const void*),
    uint32_t worker_threads) noexcept;
void invoke_opt_micro_m1_for_test(uint8_t* game_state, int64_t r12_count) noexcept;
void configure_opt_micro_serial_post_for_test(
    uint8_t (__fastcall* fn_fleet_is_inactive)(uint8_t*),
    uint8_t* (__fastcall* fn_coord_get_gal_obj)(const uint8_t*),
    uint8_t (__fastcall* fn_fleet_has_arrived)(uint8_t*),
    void (__fastcall* fn_orig_serial_post)(uint8_t*)) noexcept;
void invoke_opt_micro_serial_post_for_test(uint8_t* fleet_move) noexcept;
} // namespace mts

namespace {

using TestMicroArrayLayout = ::mts::sdk::gen::win64_v462_9281::CPdxArrayHeaderLayout;
template <typename ElemT>
using TestMicroArrayConstView = ::mts::sdk::PdxArrayConstView<ElemT, TestMicroArrayLayout>;

// Independent ground-truth 24-byte CPdxArray<CShip*, int> header matching Stellaris v4.6.2 (9281)
// kStaticShipPtrArr (0x02a357f8, vtable 0x024e82c8, scalar deleting dtor edx=0x18).
struct alignas(8) IndependentRawShipArray24 {
    uint64_t vtable_slot; // +0x00
    uint8_t** data;       // +0x08
    int32_t  capacity;    // +0x10
    int32_t  size;        // +0x14
};
static_assert(sizeof(IndependentRawShipArray24) == 0x18);
static_assert(offsetof(IndependentRawShipArray24, data)     == 0x08);
static_assert(offsetof(IndependentRawShipArray24, capacity) == 0x10);
static_assert(offsetof(IndependentRawShipArray24, size)     == 0x14);

struct MicroHdrAccessEvent {
    char     op;
    uint32_t offset;

    bool operator==(const MicroHdrAccessEvent& rhs) const noexcept {
        return op == rhs.op && offset == rhs.offset;
    }
};

static DWORD                         g_micro_trace_tid     = 0;
static uintptr_t                     g_micro_hdr_page_base = 0;
static uintptr_t                     g_micro_hdr_rva_base  = 0;
static bool                          g_micro_trace_active  = false;
static bool                          g_micro_rearm_guard   = false;
static std::vector<MicroHdrAccessEvent> g_micro_hdr_trace;

static LONG CALLBACK micro_hdr_guard_veh(PEXCEPTION_POINTERS ep) {
    if (!g_micro_trace_active || GetCurrentThreadId() != g_micro_trace_tid) {
        return EXCEPTION_CONTINUE_SEARCH;
    }
    const DWORD code = ep->ExceptionRecord->ExceptionCode;
    if (code == STATUS_GUARD_PAGE_VIOLATION) {
        const ULONG_PTR is_write   = ep->ExceptionRecord->ExceptionInformation[0];
        const uintptr_t addr       = static_cast<uintptr_t>(ep->ExceptionRecord->ExceptionInformation[1]);
        const uintptr_t fault_page = addr & ~static_cast<uintptr_t>(0xFFFu);
        if (fault_page != g_micro_hdr_page_base) {
            return EXCEPTION_CONTINUE_SEARCH;
        }
        if (addr >= g_micro_hdr_rva_base && addr < g_micro_hdr_rva_base + 0x18u) {
            g_micro_hdr_trace.push_back(
                { is_write ? 'W' : 'R', static_cast<uint32_t>(addr - g_micro_hdr_rva_base) });
        }
        g_micro_rearm_guard = true;
        ep->ContextRecord->EFlags |= 0x100u; // x64 TF single-step to re-arm PAGE_GUARD
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    if (code == STATUS_SINGLE_STEP && g_micro_rearm_guard) {
        g_micro_rearm_guard = false;
        DWORD old_prot = 0;
        VirtualProtect(reinterpret_cast<void*>(g_micro_hdr_page_base), 0x1000u,
                       PAGE_READWRITE | PAGE_GUARD, &old_prot);
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static uint8_t __fastcall mock_micro_vtable_true(void*) { return 1u; }

static std::vector<int32_t> g_micro_serial_order;
static void __fastcall mock_micro_ship_serial(uint8_t* ship) {
    g_micro_serial_order.push_back(*reinterpret_cast<const int32_t*>(ship + 0x100u));
}
static void __fastcall mock_micro_hangar_noop(uint8_t*, const void*) {}

void test_phase2a_ship_array_header_migration() {
    std::printf("[Test 7] Phase 2A Micro M1 kStaticShipPtrArr SDK header view & hardware load-order parity...\n");

    // 1. Direct view signedness & non-clamping check on independent 24-byte header + canary surround
    {
        alignas(8) uint8_t raw_arena[64];
        std::memset(raw_arena, 0xA5, sizeof(raw_arena));
        auto* hdr = reinterpret_cast<IndependentRawShipArray24*>(raw_arena + 16);
        hdr->vtable_slot = 0x1424E82C8ULL;
        hdr->data        = nullptr;
        hdr->capacity    = -99;
        hdr->size        = -7;

        const auto v = TestMicroArrayConstView<uint8_t*>::from_raw(hdr);
        const bool direct_ok = (v.data() == nullptr && v.capacity() == -99 && v.size() == -7);
        check(direct_ok,
              "Phase 2A Micro view preserves null data and negative capacity/size verbatim without clamping");
        if (!direct_ok) {
            std::printf("  [FAIL] Aborting Micro M1 pointer-dispatch checks after foundational CPdxArrayHeaderLayout offset mismatch\n");
            return;
        }
    }

    // 2. Production micro_ship_serial_fast end-to-end & hardware load-order trace
    constexpr size_t kMockExeSpan = 0x03800000u;
    uint8_t* mock_exe = static_cast<uint8_t*>(VirtualAlloc(nullptr, kMockExeSpan, MEM_RESERVE, PAGE_NOACCESS));
    check(mock_exe != nullptr, "VirtualAlloc reserve 56 MiB sparse mock_exe for Micro M1");
    if (!mock_exe) return;

    auto commit_page = [&](uint32_t rva) -> bool {
        const uintptr_t pg = reinterpret_cast<uintptr_t>(mock_exe) + (rva & ~0xFFFu);
        return VirtualAlloc(reinterpret_cast<void*>(pg), 0x1000u, MEM_COMMIT, PAGE_READWRITE) != nullptr;
    };
    const bool pages_ok =
        commit_page(mts::micro_rva::kStaticShipPtrArr) &&
        commit_page(mts::micro_rva::kFleetPoolPtr) &&
        commit_page(mts::micro_rva::kNullFleetPtr);
    check(pages_ok, "Committed sparse pages for kStaticShipPtrArr, kFleetPoolPtr, and kNullFleetPtr");

    if (pages_ok) {
        // Build mock fleet + entity pool + in-combat section/hangar so every valid ship routes to ordered serial_vec!
        static void* s_vtable_true[16] = {};
        for (int i = 0; i < 16; ++i) s_vtable_true[i] = reinterpret_cast<void*>(&mock_micro_vtable_true);

        constexpr uint32_t kFleetHandle = 0x01000001u; // gen=1, idx=1
        std::vector<uint8_t> combat_obj(0x400, 0);
        *reinterpret_cast<int32_t*>(combat_obj.data() + 0x32cu) = 1;

        std::vector<uint8_t> fleet_obj(0x900, 0);
        *reinterpret_cast<void***>(fleet_obj.data() + 0x18u) = s_vtable_true; // fleet+0x18 vtbl[4] -> valid
        *reinterpret_cast<uint32_t*>(fleet_obj.data() + 0x30u) = kFleetHandle;
        *reinterpret_cast<int32_t*>(fleet_obj.data() + 0x7b4u) = 1;
        *reinterpret_cast<uint8_t**>(fleet_obj.data() + 0x810u) = combat_obj.data();

        uint64_t fleet_slots[4] = { 0, 0, kFleetHandle, reinterpret_cast<uint64_t>(fleet_obj.data()) };
        uint8_t fleet_pool[0x40] = {};
        *reinterpret_cast<uint64_t**>(fleet_pool + 0x18u) = fleet_slots;
        *reinterpret_cast<uint32_t*>(fleet_pool + 0x20u)  = 2u;

        *reinterpret_cast<uint8_t**>(mock_exe + mts::micro_rva::kFleetPoolPtr) = fleet_pool;
        *reinterpret_cast<uint8_t**>(mock_exe + mts::micro_rva::kNullFleetPtr) = fleet_obj.data();

        uint8_t section_obj[0x100] = {};
        *reinterpret_cast<int32_t*>(section_obj + 0x7cu) = 1; // nhangars = 1 -> needs_serial = true in combat!
        uint8_t* section_ptrs[1] = { section_obj };

        constexpr int kMaxShips = 540;
        std::vector<std::vector<uint8_t>> ship_storage(kMaxShips, std::vector<uint8_t>(0xc00, 0));
        std::vector<uint8_t*> ship_ptrs(kMaxShips, nullptr);
        auto reset_ships = [&]() {
            for (int i = 0; i < kMaxShips; ++i) {
                uint8_t* s = ship_storage[static_cast<size_t>(i)].data();
                std::memset(s, 0, 0xc00);
                *reinterpret_cast<void***>(s + 0x00u)    = s_vtable_true;
                *reinterpret_cast<void***>(s + 0x20u)    = s_vtable_true;
                *reinterpret_cast<int32_t*>(s + 0x100u)  = i;          // test ship ID
                *reinterpret_cast<uint32_t*>(s + 0x510u) = 0x04u;      // bit 2 set (must be cleared by M1!)
                *reinterpret_cast<uint32_t*>(s + 0xa58u) = kFleetHandle;
                *reinterpret_cast<uint8_t***>(s + 0xa70u) = section_ptrs;
                *reinterpret_cast<int32_t*>(s + 0xa7cu)  = 1;          // nsec = 1
                *reinterpret_cast<int32_t*>(s + 0xb1cu)  = 10;         // timer = 10 -> decremented to 9
                ship_ptrs[static_cast<size_t>(i)]        = s;
            }
        };
        reset_ships();

        const uintptr_t exe_b = reinterpret_cast<uintptr_t>(mock_exe);
        g_micro_trace_tid     = GetCurrentThreadId();
        g_micro_hdr_rva_base  = exe_b + mts::micro_rva::kStaticShipPtrArr;
        g_micro_hdr_page_base = g_micro_hdr_rva_base & ~static_cast<uintptr_t>(0xFFFu);

        auto write_raw_ship_hdr = [&](uint8_t** data_ptr, int32_t cap_val, int32_t sz_val) {
            uint8_t* hdr_p = reinterpret_cast<uint8_t*>(g_micro_hdr_rva_base);
            std::memset(hdr_p - 8, 0xCC, 48); // poison surrounding bytes!
            const uint64_t vt = 0x1424E82C8ULL;
            std::memcpy(hdr_p + 0x00u, &vt,       sizeof(vt));
            std::memcpy(hdr_p + 0x08u, &data_ptr, sizeof(data_ptr));
            std::memcpy(hdr_p + 0x10u, &cap_val,  sizeof(cap_val));
            std::memcpy(hdr_p + 0x14u, &sz_val,   sizeof(sz_val));
        };

        PVOID veh_handle = AddVectoredExceptionHandler(1, &micro_hdr_guard_veh);
        check(veh_handle != nullptr, "Registered Micro M1 PAGE_GUARD hardware load-order tracer");

        auto run_traced_m1 = [&](int64_t req_count, uint32_t nworkers) {
            g_micro_serial_order.clear();
            mts::configure_opt_micro_m1_for_test(exe_b, &mock_micro_ship_serial, &mock_micro_hangar_noop, nworkers);
            g_micro_hdr_trace.clear();
            g_micro_rearm_guard  = false;
            g_micro_trace_active = true;
            DWORD old_p = 0;
            VirtualProtect(reinterpret_cast<void*>(g_micro_hdr_page_base), 0x1000u,
                           PAGE_READWRITE | PAGE_GUARD, &old_p);
            mts::invoke_opt_micro_m1_for_test(nullptr, req_count);
            g_micro_trace_active = false;
            VirtualProtect(reinterpret_cast<void*>(g_micro_hdr_page_base), 0x1000u,
                           PAGE_READWRITE, &old_p);
        };

        const std::vector<MicroHdrAccessEvent> exp_data_then_size = {
            { 'R', 0x08u },
            { 'R', 0x14u },
        };

        // Case 2a: r12_count <= 0 returns BEFORE touching kStaticShipPtrArr (0 accesses under PAGE_GUARD & PAGE_NOACCESS!)
        {
            write_raw_ship_hdr(ship_ptrs.data(), 16, 4);
            bool zero_touches_traced = true;
            for (int64_t non_pos_req : { 0LL, -1LL, -500LL }) {
                run_traced_m1(non_pos_req, 1u);
                if (!g_micro_hdr_trace.empty() || !g_micro_serial_order.empty()) {
                    zero_touches_traced = false;
                }
            }
            mts::configure_opt_micro_m1_for_test(exe_b, &mock_micro_ship_serial, &mock_micro_hangar_noop, 1u);
            DWORD old_p = 0;
            VirtualProtect(reinterpret_cast<void*>(g_micro_hdr_page_base), 0x1000u, PAGE_NOACCESS, &old_p);
            mts::invoke_opt_micro_m1_for_test(nullptr, 0);
            mts::invoke_opt_micro_m1_for_test(nullptr, -1);
            mts::invoke_opt_micro_m1_for_test(nullptr, -500);
            VirtualProtect(reinterpret_cast<void*>(g_micro_hdr_page_base), 0x1000u, PAGE_READWRITE, &old_p);
            check(zero_touches_traced &&
                  mts::get_opt_micro_stats().m1_calls == 3u && g_micro_serial_order.empty(),
                  "Micro M1: r12_count <= 0 (0, -1, -500) records exact trace.size()==0 under PAGE_GUARD and survives PAGE_NOACCESS");
        }

        // Case 2b: data == nullptr (with positive size=4) -> must read data(+0x08), may read or elide
        // unused non-volatile size(+0x14) in either order (zero writes, zero +0x00/+0x10 touch), 0 ships run
        {
            write_raw_ship_hdr(nullptr, -777, 4);
            run_traced_m1(4, 1u);
            const bool func_ok = g_micro_serial_order.empty();
            if (!func_ok) {
                const std::string act_s = mts::test_trace::format_rw_trace(g_micro_hdr_trace);
                std::printf("  [FUNC-FAIL] Micro M1 Case 2b | input={r12_count=4, data=nullptr, cap=-777, size=4} | "
                            "actual_trace=%s | reason=expected 0 ships run, got %zu\n",
                            act_s.c_str(), g_micro_serial_order.size());
            }
            check(func_ok, "Micro M1: null data pointer (r12_count=4, size=4) runs 0 ships");

            const auto trace_verdict = mts::test_trace::eval_two_field_nonvolatile_read_phase(
                g_micro_hdr_trace,
                0x08u, "data(+0x08)", true,
                0x14u, "size(+0x14)", false);
            mts::test_trace::report_trace_contract_observation(
                "Micro M1 Case 2b",
                "r12_count=4, data=nullptr, cap=-777, size=4",
                g_micro_hdr_trace,
                exp_data_then_size,
                trace_verdict);
            check(trace_verdict.ok,
                  "Micro M1: null data pointer reads required +0x08 (optional non-volatile +0x14, zero +0x00/+0x10/writes)");

            auto eval_m1_null_case = [](const std::vector<MicroHdrAccessEvent>& tr) {
                return mts::test_trace::eval_two_field_nonvolatile_read_phase(
                    tr, 0x08u, "data(+0x08)", true, 0x14u, "size(+0x14)", false).ok;
            };
            const bool contract_selftest_ok =
                eval_m1_null_case({ { 'R', 0x08u } }) &&
                eval_m1_null_case({ { 'R', 0x08u }, { 'R', 0x14u } }) &&
                eval_m1_null_case({ { 'R', 0x14u }, { 'R', 0x08u } }) &&
                !eval_m1_null_case({}) &&
                !eval_m1_null_case({ { 'R', 0x14u } }) &&
                !eval_m1_null_case({ { 'R', 0x08u }, { 'R', 0x10u } }) &&
                !eval_m1_null_case({ { 'R', 0x00u }, { 'R', 0x08u } }) &&
                !eval_m1_null_case({ { 'W', 0x08u } }) &&
                !eval_m1_null_case({ { 'R', 0x08u }, { 'R', 0x08u } });
            check(contract_selftest_ok,
                  "Micro M1 Case 2b trace contract self-test accepts valid elision/reorder and rejects empty/write/+0x10/missing-+0x08");
        }

        // Case 2c: size == 0 and size < 0 (-5, INT32_MIN) with valid data -> exact [R:+0x08, R:+0x14] (size==2), returns 0 ships
        for (int32_t non_pos_sz : { 0, -5, std::numeric_limits<int32_t>::min() }) {
            write_raw_ship_hdr(ship_ptrs.data(), -999, non_pos_sz);
            run_traced_m1(4, 1u);
            check(g_micro_hdr_trace.size() == 2u &&
                  g_micro_hdr_trace == exp_data_then_size &&
                  g_micro_serial_order.empty(),
                  "Micro M1: non-positive size (0 / negative) traces exact [R:+0x08, R:+0x14] (size==2) and returns 0 ships");
        }

        // Case 2d: Normal request <= size (r12_count=3, size=5, poison cap=-12345) -> exact [R:+0x08, R:+0x14], runs [0, 1, 2]
        {
            reset_ships();
            write_raw_ship_hdr(ship_ptrs.data(), -12345, 5);
            run_traced_m1(3, 1u);
            const std::vector<int32_t> exp3 = { 0, 1, 2 };
            check(g_micro_hdr_trace.size() == 2u &&
                  g_micro_hdr_trace == exp_data_then_size &&
                  g_micro_serial_order == exp3 &&
                  *reinterpret_cast<const int32_t*>(ship_ptrs[2] + 0xb1cu) == 9 &&
                  *reinterpret_cast<const int32_t*>(ship_ptrs[3] + 0xb1cu) == 10,
                  "Micro M1: r12_count=3 <= size=5 traces exact [R:+0x08, R:+0x14] (never +0x10) and runs exact ships [0,1,2]");
        }

        // Case 2e: Request exceeds size (r12_count=9 > size=4) -> exact [R:+0x08, R:+0x14], clamps to 4, leaves header size=4
        {
            reset_ships();
            write_raw_ship_hdr(ship_ptrs.data(), 4, 4);
            run_traced_m1(9, 1u);
            const std::vector<int32_t> exp4 = { 0, 1, 2, 3 };
            const int32_t post_hdr_sz = *reinterpret_cast<const int32_t*>(g_micro_hdr_rva_base + 0x14u);
            check(g_micro_hdr_trace.size() == 2u &&
                  g_micro_hdr_trace == exp_data_then_size &&
                  g_micro_serial_order == exp4 && post_hdr_sz == 4 &&
                  *reinterpret_cast<const int32_t*>(ship_ptrs[4] + 0xb1cu) == 10,
                  "Micro M1: r12_count=9 > size=4 traces exact [R:+0x08, R:+0x14], shortens to 4, and does not mutate header");
        }

        // Case 2f: Multi-threaded 4-worker dispatch + shortening (r12_count=600 > size=520 >= 512) -> exact [R:+0x08, R:+0x14]
        {
            reset_ships();
            write_raw_ship_hdr(ship_ptrs.data(), 520, 520);
            run_traced_m1(600, 4u);
            bool asc_ok = (g_micro_serial_order.size() == 520u);
            for (int32_t i = 0; asc_ok && i < 520; ++i) {
                if (g_micro_serial_order[static_cast<size_t>(i)] != i ||
                    *reinterpret_cast<const int32_t*>(ship_ptrs[static_cast<size_t>(i)] + 0xb1cu) != 9 ||
                    (*reinterpret_cast<const uint32_t*>(ship_ptrs[static_cast<size_t>(i)] + 0x510u) & 4u) != 0u) {
                    asc_ok = false;
                }
            }
            check(g_micro_hdr_trace.size() == 2u &&
                  g_micro_hdr_trace == exp_data_then_size &&
                  asc_ok && *reinterpret_cast<const int32_t*>(ship_ptrs[520] + 0xb1cu) == 10,
                  "Micro M1 (4 threads): r12_count=600 > size=520 traces exact [R:+0x08, R:+0x14] and preserves 0..519 order");
        }

        if (veh_handle) {
            RemoveVectoredExceptionHandler(veh_handle);
        }
        mts::configure_opt_micro_m1_for_test(0, nullptr, nullptr, 1u);
    }

    VirtualFree(mock_exe, 0, MEM_RELEASE);
}

// Raw offsets are independent of the SDK. Reuse only the sparse EXE mapping.
void test_phase3i_micro_pools(uint8_t* exe) {
    using namespace mts::micro_rva;
    constexpr uint32_t live = 0xF1000002u;
    auto probe = [&](auto resolve, uint32_t pool_rva, uint32_t null_rva, size_t handle_off) {
        alignas(8) uint8_t hdr[0x30]{}, entity[0x40]{}, sentinel[0x40]{};
        uint64_t slots[6] = {0, 0, 0, 0, 0xBAD0BAD0BAD0BAD0ULL, reinterpret_cast<uint64_t>(entity)};
        auto& pool = *reinterpret_cast<uint8_t**>(exe + pool_rva);
        auto& fallback = *reinterpret_cast<uint8_t**>(exe + null_rva);
        auto* saved_pool = pool;
        auto* saved_null = fallback;
        fallback = sentinel;
        pool = nullptr;
        check(resolve(live) == sentinel, "3I Micro: absent pool uses entity sentinel");
        pool = hdr;
        auto& cap = *reinterpret_cast<uint32_t*>(hdr + 0x20);
        *reinterpret_cast<uint32_t*>(entity + handle_off) = live;
        *reinterpret_cast<int32_t*>(hdr + 0x24) = -1;
        *reinterpret_cast<uint64_t**>(hdr + 0x18) = slots;
        cap = 2;
        check(resolve(live) == sentinel, "3I Micro: idx == capacity rejects physically present object");
        cap = 3;
        check(resolve(live) == entity && resolve(0xF2000002u) == sentinel &&
              resolve(1u) == sentinel && resolve(0xFFFFFFFFu) == sentinel,
              "3I Micro: tail slot, stale generation, hole and invalid handle");
        *reinterpret_cast<uint64_t**>(hdr + 0x18) = reinterpret_cast<uint64_t*>(exe); // PAGE_NOACCESS
        cap = 0;
        check(resolve(0) == sentinel, "3I Micro: zero capacity skips inaccessible slot storage");
        pool = saved_pool;
        fallback = saved_null;
    };
    probe(mts::micro_test_resolve_fleet, kFleetPoolPtr, kNullFleetPtr, 0x30);
    probe(mts::micro_test_resolve_ship, kShipPoolPtr, kNullShipPtr, 0x18);
    probe(mts::micro_test_resolve_country, kCountryPoolPtr, kNullCountryPtr, 0x20);
    probe(mts::micro_test_resolve_gal_obj, kGalObjPoolPtr, kNullGalObjPtr, 0x08);
}

void test_phase3h_entity_handle_views() {
    std::printf("[Test 8] Phase 3H 3H-060..068 CFleet/CShip/CCountry/CGalacticObject handle views & neighbor poison...\n");

    constexpr size_t kMockExeSpan = 0x03800000u;
    uint8_t* mock_exe = static_cast<uint8_t*>(VirtualAlloc(nullptr, kMockExeSpan, MEM_RESERVE, PAGE_NOACCESS));
    check(mock_exe != nullptr, "Phase 3H: VirtualAlloc reserve sparse mock_exe");
    if (!mock_exe) return;

    auto commit_rva = [&](uint32_t rva) -> bool {
        const uintptr_t pg = reinterpret_cast<uintptr_t>(mock_exe) + (rva & ~0xFFFu);
        return VirtualAlloc(reinterpret_cast<void*>(pg), 0x2000u, MEM_COMMIT, PAGE_READWRITE) != nullptr;
    };
    const bool ok_pages =
        commit_rva(mts::micro_rva::kFleetPoolPtr) &&
        commit_rva(mts::micro_rva::kNullFleetPtr) &&
        commit_rva(mts::micro_rva::kShipPoolPtr) &&
        commit_rva(mts::micro_rva::kNullShipPtr) &&
        commit_rva(mts::micro_rva::kCountryPoolPtr) &&
        commit_rva(mts::micro_rva::kNullCountryPtr) &&
        commit_rva(mts::micro_rva::kGalObjPoolPtr) &&
        commit_rva(mts::micro_rva::kNullGalObjPtr) &&
        commit_rva(mts::micro_rva::kStaticFleetHandleArr) &&
        commit_rva(mts::micro_rva::kFleetCombatBuffMap) &&
        commit_rva(mts::micro_rva::kFixedTwoPiGlobal) &&
        commit_rva(mts::micro_rva::kTurnRateDivisorGlobal);
    check(ok_pages, "Phase 3H: committed sparse mock_exe global pages");
    if (!ok_pages) {
        VirtualFree(mock_exe, 0, MEM_RELEASE);
        return;
    }

    static void* s_vt_true[16]  = {};
    static void* s_vt_false[16] = {};
    const auto fn_false = +[](void*) -> uint8_t { return 0u; };
    for (int i = 0; i < 16; ++i) {
        s_vt_true[i]  = reinterpret_cast<void*>(&mock_micro_vtable_true);
        s_vt_false[i] = reinterpret_cast<void*>(fn_false);
    }

    struct MiniPool {
        uint8_t  hdr[0x40]{};
        uint64_t slots[32]{};
        void init(uint32_t cap) {
            std::memset(hdr, 0xCC, sizeof(hdr));
            std::memset(slots, 0, sizeof(slots));
            *reinterpret_cast<uint64_t**>(hdr + 0x18u) = slots;
            *reinterpret_cast<uint32_t*>(hdr + 0x20u)  = cap;
        }
        void put(uint32_t slot, void* ptr) {
            slots[static_cast<size_t>(slot) * 2u + 0u] = 0xDEADBEEFDEADBEEFULL;
            slots[static_cast<size_t>(slot) * 2u + 1u] = reinterpret_cast<uint64_t>(ptr);
        }
    };

    MiniPool fleet_pool{}, ship_pool{}, country_pool{}, gal_pool{};
    fleet_pool.init(8u);
    ship_pool.init(8u);
    country_pool.init(10u);
    gal_pool.init(12u);

    // Null sentinels & live entities with 32-bit neighbor poison around all 4 handle fields:
    // CFleet (+0x30: poison +0x2c/+0x34), CShip (+0x18: poison +0x14/+0x1c),
    // CCountry (+0x20: poison +0x1c/+0x24), CGalacticObject (+0x08: poison +0x04/+0x0c).
    std::vector<uint8_t> null_fleet(0xa00u, 0u), fleet_03(0xa00u, 0u), fleet_04(0xa00u, 0u), enemy_obj(0x1300u, 0u);
    std::vector<uint8_t> null_ship(0xb00u, 0u),  ship_05(0xb00u, 0u),  ship_06(0xb00u, 0u);
    std::vector<uint8_t> null_country(0x80u, 0u), country_07(0x80u, 0u);
    std::vector<uint8_t> null_gal(0x40u, 0u),     gal_09(0x40u, 0u),   gal_near(0x40u, 0u);

    auto poison_fleet = [](uint8_t* f, void** vt, uint32_t h) {
        *reinterpret_cast<void***>(f + 0x18u)   = vt;
        *reinterpret_cast<uint32_t*>(f + 0x2cu) = 0xDEAD2C2Cu;
        *reinterpret_cast<uint32_t*>(f + 0x30u) = h;
        *reinterpret_cast<uint32_t*>(f + 0x34u) = 0xBEEF3434u;
    };
    auto poison_ship = [](uint8_t* s, uint32_t h) {
        *reinterpret_cast<uint32_t*>(s + 0x14u) = 0xDEAD1414u;
        *reinterpret_cast<uint32_t*>(s + 0x18u) = h;
        *reinterpret_cast<uint32_t*>(s + 0x1cu) = 0xBEEF1C1Cu;
    };
    auto poison_country = [](uint8_t* c, uint32_t h) {
        *reinterpret_cast<uint32_t*>(c + 0x1cu) = 0xDEAD1C1Cu;
        *reinterpret_cast<uint32_t*>(c + 0x20u) = h;
        *reinterpret_cast<uint32_t*>(c + 0x24u) = 0xBEEF2424u;
    };
    auto poison_gal = [](uint8_t* g, uint32_t h) {
        *reinterpret_cast<uint32_t*>(g + 0x04u) = 0xDEAD0404u;
        *reinterpret_cast<uint32_t*>(g + 0x08u) = h;
        *reinterpret_cast<uint32_t*>(g + 0x0cu) = 0xBEEF0C0Cu;
    };

    constexpr uint32_t kFleet03H   = 0x85000003u; // MSB-set gen 0x85, slot 3
    constexpr uint32_t kFleet04H   = 0x04000004u; // gen 0x04, slot 4
    constexpr uint32_t kShip05H    = 0x93000005u; // MSB-set gen 0x93, slot 5
    constexpr uint32_t kShip06H    = 0x12000006u; // gen 0x12, slot 6
    constexpr uint32_t kCountry07H = 0xA7000007u; // MSB-set gen 0xA7, slot 7
    constexpr uint32_t kGal09H     = 0xB9000009u; // MSB-set gen 0xB9, slot 9
    constexpr uint32_t kGalNearH   = 0xCA00000Bu; // MSB-set gen 0xCA, near coord target

    poison_fleet(null_fleet.data(), s_vt_false, 0xFFFFFFFFu);
    poison_fleet(fleet_03.data(),   s_vt_true,  kFleet03H);
    poison_fleet(fleet_04.data(),   s_vt_true,  kFleet04H);
    poison_ship(null_ship.data(),   0xFFFFFFFFu);
    poison_ship(ship_05.data(),     kShip05H);
    poison_ship(ship_06.data(),     kShip06H);
    poison_country(null_country.data(), 0xFFFFFFFFu);
    poison_country(country_07.data(),   kCountry07H);
    poison_gal(null_gal.data(), 0xFFFFFFFFu);
    poison_gal(gal_09.data(),   kGal09H);
    poison_gal(gal_near.data(), kGalNearH);

    // Mark fleet_03 & fleet_04 in-combat with active missiles for M3/M4 Phase 4 & Phase 9
    *reinterpret_cast<int32_t*>(enemy_obj.data() + 0x32cu)  = 3;
    *reinterpret_cast<uint32_t*>(enemy_obj.data() + 0x1268u)= 0u; // bit 5 == 0
    for (uint8_t* flt : { fleet_03.data(), fleet_04.data() }) {
        *reinterpret_cast<int32_t*>(flt + 0x7b4u)        = 1;
        *reinterpret_cast<uint8_t**>(flt + 0x810u)       = enemy_obj.data();
        *reinterpret_cast<int32_t*>(flt + 0x910u + 0x1cu)= 2; // missiles > 0
        *reinterpret_cast<int32_t*>(flt + 0x930u + 0x1cu)= 0; // strikecraft == 0
    }
    *reinterpret_cast<uint32_t*>(ship_05.data() + 0xa58u) = kFleet03H;
    *reinterpret_cast<uint32_t*>(ship_06.data() + 0xa58u) = kFleet04H;

    fleet_pool.put(3u, fleet_03.data());
    fleet_pool.put(4u, fleet_04.data());
    ship_pool.put(5u,  ship_05.data());
    ship_pool.put(6u,  ship_06.data());
    country_pool.put(7u, country_07.data());
    gal_pool.put(9u,   gal_09.data());

    *reinterpret_cast<void**>(mock_exe + mts::micro_rva::kFleetPoolPtr)         = fleet_pool.hdr;
    *reinterpret_cast<void**>(mock_exe + mts::micro_rva::kNullFleetPtr)         = null_fleet.data();
    *reinterpret_cast<void**>(mock_exe + mts::micro_rva::kShipPoolPtr)          = ship_pool.hdr;
    *reinterpret_cast<void**>(mock_exe + mts::micro_rva::kNullShipPtr)          = null_ship.data();
    *reinterpret_cast<void**>(mock_exe + mts::micro_rva::kCountryPoolPtr)       = country_pool.hdr;
    *reinterpret_cast<void**>(mock_exe + mts::micro_rva::kNullCountryPtr)       = null_country.data();
    *reinterpret_cast<void**>(mock_exe + mts::micro_rva::kGalObjPoolPtr)        = gal_pool.hdr;
    *reinterpret_cast<void**>(mock_exe + mts::micro_rva::kNullGalObjPtr)        = null_gal.data();
    *reinterpret_cast<int64_t*>(mock_exe + mts::micro_rva::kFixedTwoPiGlobal)   = 628318LL;
    *reinterpret_cast<int64_t*>(mock_exe + mts::micro_rva::kTurnRateDivisorGlobal) = 100000LL;

    // Set up Robin-Hood combat map at kFleetCombatBuffMap
    constexpr int32_t kMask = 15;
    constexpr uint8_t kMaxPsl = 8;
    std::vector<uint8_t> rh_buckets(static_cast<size_t>(kMask + 1 + kMaxPsl + 1) * 0xC0u, 0u);
    rh_buckets[static_cast<size_t>(kMask + 1 + kMaxPsl) * 0xC0u + 0x04u] = 0xFFu;
    uint8_t* const map_hdr = mock_exe + mts::micro_rva::kFleetCombatBuffMap;
    *reinterpret_cast<uint8_t**>(map_hdr + 0x08u) = rh_buckets.data();
    *reinterpret_cast<int32_t*>(map_hdr + 0x10u)  = 0;
    *reinterpret_cast<int32_t*>(map_hdr + 0x14u)  = kMask;
    map_hdr[0x18u]                                = kMaxPsl;

    std::vector<int32_t> lut(mts::kSinLutSize, 0);
    mts::build_sin_quarter_lut(lut.data());

    static uint8_t  s_dbg_slot[0x20]{};
    static uint8_t* s_coord_gal_ret       = nullptr;
    static uint8_t* s_rh_map_hdr          = nullptr;
    static uint32_t s_insert_calls        = 0;
    static uint32_t s_last_insert_key     = 0;
    static uint32_t s_last_insert_hash    = 0;
    static std::vector<const mts::CombatTargetCacheRaw*> s_shippar_caches;
    static std::vector<const mts::CombatTargetCacheRaw*> s_phase9_caches;

    s_coord_gal_ret    = gal_near.data();
    s_rh_map_hdr       = map_hdr;
    s_insert_calls     = 0;
    s_last_insert_key  = 0;
    s_last_insert_hash = 0;
    s_shippar_caches.clear();
    s_phase9_caches.clear();

    mts::MicroPhase3HTestEnv env{};
    env.exe_base             = reinterpret_cast<uintptr_t>(mock_exe);
    env.sin_lut              = lut.data();
    env.fn_get_debug_tracker = +[]() -> void* { return nullptr; };
    env.fn_get_debug_slot    = +[](void*) -> uint8_t* { return s_dbg_slot; };
    env.fn_coord_get_gal_obj = +[](const uint8_t*) -> uint8_t* { return s_coord_gal_ret; };
    env.fn_coord_update_z    = +[](uint8_t*) {};
    env.fn_fixed_atan2       = +[](int64_t* out, const int64_t*, const int64_t*) -> int64_t* {
        *out = 0x265acLL;
        return out;
    };
    env.fn_build_target_cache = +[](mts::CombatTargetCacheRaw* out, uint8_t* flt) -> mts::CombatTargetCacheRaw* {
        std::memset(out->raw, 0, sizeof(out->raw));
        *reinterpret_cast<uint32_t*>(out->raw + 0xa8u) = 0xC0DEC033u;
        *reinterpret_cast<uintptr_t*>(out->raw + 0xa0u) = reinterpret_cast<uintptr_t>(flt);
        return out;
    };
    env.fn_fleet_micro_combat = +[](uint8_t*, const mts::CombatTargetCacheRaw*) {};
    env.fn_combat_map_insert  = +[](void*, void* out_iter, uint32_t hash, const uint32_t* key, const mts::CombatTargetCacheRaw*) -> void* {
        ++s_insert_calls;
        s_last_insert_key  = *key;
        s_last_insert_hash = hash;
        uint8_t* buckets = *reinterpret_cast<uint8_t**>(s_rh_map_hdr + 0x08u);
        const int32_t mask = *reinterpret_cast<const int32_t*>(s_rh_map_hdr + 0x14u);
        size_t idx = static_cast<size_t>(static_cast<int32_t>(hash) & mask);
        uint8_t psl = 1u;
        while (buckets[idx * 0xC0u + 0x04u] != 0u) {
            ++idx;
            ++psl;
        }
        uint8_t* b = buckets + idx * 0xC0u;
        b[0x04u] = psl;
        *reinterpret_cast<uint32_t*>(b + 0x08u) = *key;
        *reinterpret_cast<int32_t*>(s_rh_map_hdr + 0x10u) += 1;
        *reinterpret_cast<uint8_t**>(out_iter) = b;
        static_cast<uint8_t*>(out_iter)[8]     = 1u;
        return out_iter;
    };
    env.fn_combat_cache_move  = +[](void* dst, void* src) -> void* {
        std::memcpy(dst, src, sizeof(mts::CombatTargetCacheRaw));
        return dst;
    };
    env.fn_combat_cache_dtor  = +[](void*) {};
    env.fn_ship_micro_par_body= +[](uint8_t*, uint32_t, const mts::CombatTargetCacheRaw* cache) {
        s_shippar_caches.push_back(cache);
    };
    env.fn_strikecraft_micro  = +[](uint8_t*) {};
    env.fn_missile_micro      = +[](uint8_t*, const mts::CombatTargetCacheRaw* cache) {
        s_phase9_caches.push_back(cache);
    };
    mts::micro_test_configure_phase3h_env(&env);
    test_phase3i_micro_pools(mock_exe);

    // 1. 3H-060..063: exact 32-bit handle matching, neighbor poison isolation, same-slot different-gen rejection & sentinels
    check(mts::micro_test_resolve_fleet(kFleet03H)     == fleet_03.data() &&
          mts::micro_test_resolve_fleet(0x00000003u)   == null_fleet.data() &&
          mts::micro_test_resolve_fleet(0x05000003u)   == null_fleet.data() &&
          mts::micro_test_resolve_fleet(0xFF000003u)   == null_fleet.data() &&
          mts::micro_test_resolve_fleet(0x85000001u)   == null_fleet.data() &&
          mts::micro_test_resolve_fleet(0x85000099u)   == null_fleet.data(),
          "Phase 3H 3H-060: resolve_fleet_from_handle matches full 32-bit handle with +0x2c/+0x34 poison and rejects same-slot stale gens");

    check(mts::micro_test_resolve_ship(kShip05H)       == ship_05.data() &&
          mts::micro_test_resolve_ship(0x00000005u)    == null_ship.data() &&
          mts::micro_test_resolve_ship(0x13000005u)    == null_ship.data() &&
          mts::micro_test_resolve_ship(0xFF000005u)    == null_ship.data() &&
          mts::micro_test_resolve_ship(0x93000099u)    == null_ship.data(),
          "Phase 3H 3H-061: resolve_ship_from_handle matches full 32-bit handle with +0x14/+0x1c poison and rejects same-slot stale gens");

    // Same-slot CShip in-place regeneration (0x93 -> 0x94 on slot 5)
    *reinterpret_cast<uint32_t*>(ship_05.data() + 0x18u) = 0x94000005u;
    check(mts::micro_test_resolve_ship(kShip05H)       == null_ship.data() &&
          mts::micro_test_resolve_ship(0x94000005u)    == ship_05.data(),
          "Phase 3H 3H-061: same-slot CShip regeneration invalidates old gen and resolves new gen");
    *reinterpret_cast<uint32_t*>(ship_05.data() + 0x18u) = kShip05H;

    check(mts::micro_test_resolve_country(kCountry07H) == country_07.data() &&
          mts::micro_test_resolve_country(0x00000007u) == null_country.data() &&
          mts::micro_test_resolve_country(0x27000007u) == null_country.data() &&
          mts::micro_test_resolve_country(0xFF000007u) == null_country.data() &&
          mts::micro_test_resolve_country(0xA7000099u) == null_country.data(),
          "Phase 3H 3H-062: resolve_country_from_handle matches full 32-bit handle with +0x1c/+0x24 poison and rejects same-slot stale gens");

    check(mts::micro_test_resolve_gal_obj(kGal09H)     == gal_09.data() &&
          mts::micro_test_resolve_gal_obj(0x00000009u) == null_gal.data() &&
          mts::micro_test_resolve_gal_obj(0x39000009u) == null_gal.data() &&
          mts::micro_test_resolve_gal_obj(0xFF000009u) == null_gal.data() &&
          mts::micro_test_resolve_gal_obj(0xB9000099u) == null_gal.data(),
          "Phase 3H 3H-063: resolve_gal_obj_from_handle matches full 32-bit handle with +0x04/+0x0c poison and rejects same-slot stale gens");

    // 2. 3H-067 / 3H-066 / 3H-068: combat-table hash insertion + zero-copy full-key lookup in ShipParallel & Phase 9
    const uint32_t p4_handles[] = { 0x05000003u, 1u, 8u, 0xFFFFFFFFu, kFleet03H, 1u, 8u };
    *reinterpret_cast<const uint32_t**>(mock_exe + mts::micro_rva::kStaticFleetHandleArr + 0x08u) = p4_handles;
    mts::micro_test_phase4_fast(std::size(p4_handles));
    const uint8_t* probed_hit  = mts::probe_fleet_combat_map(map_hdr, kFleet03H);
    const uint8_t* probed_miss = mts::probe_fleet_combat_map(map_hdr, 0x05000003u);
    check(s_insert_calls == 1u &&
          s_last_insert_key == kFleet03H &&
          s_last_insert_hash == mts::fnv1a_u32(kFleet03H) &&
          probed_hit != nullptr &&
          *reinterpret_cast<const uint32_t*>(probed_hit + 0xa8u) == 0xC0DEC033u &&
          probed_miss == nullptr,
          "Phase 3H 3H-067: micro_phase4_fast hashes & inserts exact 32-bit CFleet.handle (0x85000003) ignoring +0x2c/+0x34 poison");

    uint8_t* par_ships[2]      = { ship_05.data(), ship_06.data() };
    const uint32_t par_rng[2]  = { 11u, 22u };
    uint8_t ship_arr_hdr[0x18] = {};
    uint8_t rand_arr_hdr[0x18] = {};
    *reinterpret_cast<uint8_t***>(ship_arr_hdr + 0x08u)      = par_ships;
    *reinterpret_cast<const uint32_t**>(rand_arr_hdr + 0x08u)= par_rng;
    void* par_ctx[3] = { ship_arr_hdr, rand_arr_hdr, map_hdr };
    const int32_t par_range[2] = { 0, 2 };
    mts::micro_test_update_ship_parallel_range(par_ctx, par_range);
    check(s_shippar_caches.size() == 2u &&
          s_shippar_caches[0] == reinterpret_cast<const mts::CombatTargetCacheRaw*>(probed_hit) &&
          s_shippar_caches[1] == mts::micro_test_get_empty_cache(),
          "Phase 3H 3H-066: detour_update_ship_parallel_range probes combat map with full 32-bit CFleet.handle and falls back on miss");

    const uint32_t p9_handles[] = { 0x05000003u, 1u, 8u, 0xFFFFFFFFu, kFleet03H, kFleet04H, 1u, 8u };
    *reinterpret_cast<const uint32_t**>(mock_exe + mts::micro_rva::kStaticFleetHandleArr + 0x08u) = p9_handles;
    mts::micro_test_phase9_fast(std::size(p9_handles));
    check(s_phase9_caches.size() == 2u &&
          s_phase9_caches[0] == reinterpret_cast<const mts::CombatTargetCacheRaw*>(probed_hit) &&
          s_phase9_caches[1] == mts::micro_test_get_empty_cache(),
          "Phase 3H 3H-068: micro_phase9_fast probes combat map with full 32-bit CFleet.handle and falls back on miss");

    // 3. 3H-064 & 3H-065: move_towards_formation_core near non-snap branch (dist_sq == 0x5f5e100, dist == 0x2710) & far branch
    std::vector<uint8_t> move_ship(0x1400u, 0u);
    *reinterpret_cast<int64_t*>(move_ship.data() + 0x8b0u)  = 5000LL;   // accel
    *reinterpret_cast<int64_t*>(move_ship.data() + 0x8b8u)  = 50000LL;  // max_turn
    *reinterpret_cast<int64_t*>(move_ship.data() + 0xae8u)  = 0LL;      // old angle
    *reinterpret_cast<int64_t*>(move_ship.data() + 0xaf8u)  = 0LL;      // target angle
    *reinterpret_cast<int64_t*>(move_ship.data() + 0x1010u) = 100000LL; // turn_div

    // 3a) Near moving branch (3H-064): dx=6000, dy=8000 -> dist_sq=100,000,000 == 0x5f5e100, dist=10,000 >= 0x2710
    {
        uint8_t pos_near[0x30]{};
        *reinterpret_cast<int64_t*>(pos_near + 0x08u)  = 1000LL;
        *reinterpret_cast<int64_t*>(pos_near + 0x10u)  = 2000LL;
        *reinterpret_cast<uint32_t*>(pos_near + 0x1cu) = 0x77777777u;
        *reinterpret_cast<uint32_t*>(pos_near + 0x20u) = 0x11111111u;
        pos_near[0x24u] = 0x55u;
        pos_near[0x25u] = 0x00u;

        *reinterpret_cast<int64_t*>(move_ship.data() + 0xa88u) = 1000LL + 6000LL;
        *reinterpret_cast<int64_t*>(move_ship.data() + 0xa90u) = 2000LL + 8000LL;
        int64_t ang = 0LL, dir[2] = { 0LL, 100000LL }, spd = 5000LL;
        mts::micro_test_move_towards_formation_core(move_ship.data(), pos_near, &ang, dir, &spd);

        check(*reinterpret_cast<const uint32_t*>(pos_near + 0x20u) == kGalNearH &&
              *reinterpret_cast<const uint32_t*>(pos_near + 0x1cu) == 0x77777777u &&
              pos_near[0x24u] == 0x55u &&
              *reinterpret_cast<const int64_t*>(pos_near + 0x08u) > 1000LL &&
              *reinterpret_cast<const int64_t*>(pos_near + 0x10u) > 2000LL,
              "Phase 3H 3H-064: near moving branch writes pos+0x20 from fn_coord_get_gal_obj CGalacticObject.handle with +0x04/+0x0c poison");
    }

    // 3b) Far moving branch (3H-065): dx=30000, dy=40000 -> dist_sq=2,500,000,000 > 0x5f5e100 (valid gen vs stale same-slot gen)
    {
        *reinterpret_cast<int64_t*>(move_ship.data() + 0xa88u) = 1000LL + 30000LL;
        *reinterpret_cast<int64_t*>(move_ship.data() + 0xa90u) = 2000LL + 40000LL;

        uint8_t pos_far_live[0x30]{};
        *reinterpret_cast<int64_t*>(pos_far_live + 0x08u)  = 1000LL;
        *reinterpret_cast<int64_t*>(pos_far_live + 0x10u)  = 2000LL;
        *reinterpret_cast<uint32_t*>(pos_far_live + 0x1cu) = 0x88888888u;
        *reinterpret_cast<uint32_t*>(pos_far_live + 0x20u) = kGal09H;
        pos_far_live[0x24u] = 0x66u;
        int64_t ang1 = 0LL, dir1[2] = { 0LL, 100000LL }, spd1 = 5000LL;
        mts::micro_test_move_towards_formation_core(move_ship.data(), pos_far_live, &ang1, dir1, &spd1);

        uint8_t pos_far_stale[0x30]{};
        *reinterpret_cast<int64_t*>(pos_far_stale + 0x08u)  = 1000LL;
        *reinterpret_cast<int64_t*>(pos_far_stale + 0x10u)  = 2000LL;
        *reinterpret_cast<uint32_t*>(pos_far_stale + 0x20u) = 0x01000009u; // stale gen on slot 9 -> null_gal (0xFFFFFFFFu)
        int64_t ang2 = 0LL, dir2[2] = { 0LL, 100000LL }, spd2 = 5000LL;
        mts::micro_test_move_towards_formation_core(move_ship.data(), pos_far_stale, &ang2, dir2, &spd2);

        check(*reinterpret_cast<const uint32_t*>(pos_far_live + 0x20u) == kGal09H &&
              *reinterpret_cast<const uint32_t*>(pos_far_live + 0x1cu) == 0x88888888u &&
              pos_far_live[0x24u] == 0x66u &&
              *reinterpret_cast<const int64_t*>(pos_far_live + 0x10u) > 2000LL &&
              *reinterpret_cast<const uint32_t*>(pos_far_stale + 0x20u) == 0xFFFFFFFFu,
              "Phase 3H 3H-065: far moving branch resolves pos+0x20 via pool, writes CGalacticObject.handle with +0x04/+0x0c poison, and maps stale gen to sentinel");
    }

    // 3I: Fleet and ship lookahead must tolerate holes, stale handles and idx == cap.
    uint32_t ids[] = {1u, 8u, 0xFFFFFFFFu, 0x01000005u, kShip05H, 1u, 8u};
    uint8_t aura[0x98]{};
    uint32_t hits[2]{};
    *reinterpret_cast<uint32_t**>(aura + 0x08) = hits;
    *reinterpret_cast<int32_t*>(aura + 0x10) = 2;
    *reinterpret_cast<int32_t*>(ship_05.data() + 0x9dc) = 7;
    *reinterpret_cast<uint32_t**>(fleet_03.data() + 0x320) = ids;
    *reinterpret_cast<int32_t*>(fleet_03.data() + 0x32c) = static_cast<int32_t>(std::size(ids));
    // The coordinate's system handle is zero, so the invalid-system sentinel stops the second scan.
    void* coord_vt[] = {nullptr, reinterpret_cast<void*>(+[](void* sub) { return static_cast<uint8_t*>(sub); })};
    *reinterpret_cast<void***>(fleet_03.data() + 0x38) = coord_vt;
    *reinterpret_cast<void***>(null_gal.data()) = s_vt_false;
    mts::micro_test_ship_aura_phase1(fleet_03.data(), aura);
    check(*reinterpret_cast<int32_t*>(aura + 0x90) == 7 &&
          *reinterpret_cast<int32_t*>(aura + 0x14) == 1 && hits[0] == kShip05H,
          "3I Micro: ship lookahead preserves the single live aura entry");

    mts::micro_test_configure_phase3h_env(nullptr);
    VirtualFree(mock_exe, 0, MEM_RELEASE);
}

void test_phase4c2_micro_validity_interfaces() {
    std::printf("[Test 9] Phase 4C-2 micro validity interfaces (RCX, slot separation, short-circuit, order)...\n");

    struct VCallEvent {
        const char* tag;
        uintptr_t   rcx;
        int         slot;
        uint8_t     ret;
    };

    static std::vector<VCallEvent> s_events;
    static uint32_t s_trap_hits = 0;
    static uint8_t  s_fleet_ret = 1u;
    static uint8_t  s_ship_ret  = 1u;
    static uint8_t  s_alive_ret = 1u;
    static uint8_t  s_gal_ret   = 1u;
    static uint8_t* s_gal_ptr   = nullptr;
    static uint32_t s_coord_get_calls = 0;
    static uint32_t s_arrived_calls   = 0;
    static uint32_t s_post_fallback   = 0;
    static uint32_t s_p4_combat_calls = 0;
    static uint8_t  s_inactive_ret    = 0u;
    static uint8_t  s_arrived_ret     = 1u;
    static uint8_t  s_dbg_slot[0x20]{};

    auto trap_fn = +[](void*) -> uint8_t {
        ++s_trap_hits;
        return 0u;
    };
    auto fleet_s4_fn = +[](void* self) -> uint8_t {
        s_events.push_back({ "fleet_s4", reinterpret_cast<uintptr_t>(self), 4, s_fleet_ret });
        return s_fleet_ret;
    };
    auto ship_s4_fn = +[](void* self) -> uint8_t {
        s_events.push_back({ "ship_s4", reinterpret_cast<uintptr_t>(self), 4, s_ship_ret });
        return s_ship_ret;
    };
    auto ship_s14_fn = +[](void* self) -> uint8_t {
        s_events.push_back({ "ship_s14", reinterpret_cast<uintptr_t>(self), 14, s_alive_ret });
        return s_alive_ret;
    };
    auto gal_s1_fn = +[](void* self) -> uint8_t {
        s_events.push_back({ "gal_s1", reinterpret_cast<uintptr_t>(self), 1, s_gal_ret });
        return s_gal_ret;
    };

    static void* vt_trap[16]     = {};
    static void* vt_fleet18[16]  = {};
    static void* vt_ship00[16]   = {};
    static void* vt_ship20[16]   = {};
    static void* vt_gal00[16]    = {};
    for (int i = 0; i < 16; ++i) {
        vt_trap[i]    = reinterpret_cast<void*>(trap_fn);
        vt_fleet18[i] = reinterpret_cast<void*>(trap_fn);
        vt_ship00[i]  = reinterpret_cast<void*>(trap_fn);
        vt_ship20[i]  = reinterpret_cast<void*>(trap_fn);
        vt_gal00[i]   = reinterpret_cast<void*>(trap_fn);
    }
    vt_fleet18[4] = reinterpret_cast<void*>(fleet_s4_fn);
    vt_ship00[4]  = reinterpret_cast<void*>(ship_s4_fn);
    vt_ship20[14] = reinterpret_cast<void*>(ship_s14_fn);
    vt_gal00[1]   = reinterpret_cast<void*>(gal_s1_fn);

    constexpr size_t kMockExeSpan = 0x03800000u;
    uint8_t* mock_exe = static_cast<uint8_t*>(VirtualAlloc(nullptr, kMockExeSpan, MEM_RESERVE, PAGE_NOACCESS));
    check(mock_exe != nullptr, "4C-2 micro: reserve sparse mock_exe");
    if (!mock_exe) return;

    auto commit_rva = [&](uint32_t rva) -> bool {
        const uintptr_t pg = reinterpret_cast<uintptr_t>(mock_exe) + (rva & ~0xFFFu);
        return VirtualAlloc(reinterpret_cast<void*>(pg), 0x2000u, MEM_COMMIT, PAGE_READWRITE) != nullptr;
    };
    const bool ok_pages =
        commit_rva(mts::micro_rva::kFleetPoolPtr) &&
        commit_rva(mts::micro_rva::kNullFleetPtr) &&
        commit_rva(mts::micro_rva::kShipPoolPtr) &&
        commit_rva(mts::micro_rva::kNullShipPtr) &&
        commit_rva(mts::micro_rva::kCountryPoolPtr) &&
        commit_rva(mts::micro_rva::kNullCountryPtr) &&
        commit_rva(mts::micro_rva::kGalObjPoolPtr) &&
        commit_rva(mts::micro_rva::kNullGalObjPtr) &&
        commit_rva(mts::micro_rva::kStaticShipPtrArr) &&
        commit_rva(mts::micro_rva::kStaticFleetHandleArr);
    check(ok_pages, "4C-2 micro: commit sparse global pages");
    if (!ok_pages) {
        VirtualFree(mock_exe, 0, MEM_RELEASE);
        return;
    }

    struct MiniPool {
        uint8_t  hdr[0x40]{};
        uint64_t slots[16]{};
        void init(uint32_t cap) {
            std::memset(hdr, 0, sizeof(hdr));
            std::memset(slots, 0, sizeof(slots));
            *reinterpret_cast<uint64_t**>(hdr + 0x18u) = slots;
            *reinterpret_cast<uint32_t*>(hdr + 0x20u)  = cap;
        }
        void put(uint32_t slot, void* ptr) {
            slots[static_cast<size_t>(slot) * 2u + 1u] = reinterpret_cast<uint64_t>(ptr);
        }
    };

    MiniPool fleet_pool{}, ship_pool{}, country_pool{}, gal_pool{};
    fleet_pool.init(4u);
    ship_pool.init(6u);
    country_pool.init(2u);
    gal_pool.init(4u);

    constexpr uint32_t kFleetH   = 0x11000001u;
    constexpr uint32_t kShipH    = 0x22000002u;
    constexpr uint32_t kShipBadH = 0x23000003u;
    constexpr uint32_t kGalH     = 0x33000001u;

    std::vector<uint8_t> fleet_obj(0x1400u, 0u), null_fleet(0x1400u, 0u);
    std::vector<uint8_t> ship_ok(0xc00u, 0u), ship_bad(0xc00u, 0u), null_ship(0xc00u, 0u);
    std::vector<uint8_t> country_null(0x80u, 0u);
    std::vector<uint8_t> gal_obj(0x1300u, 0u), null_gal(0x1300u, 0u);

    // Distinct primary (+0x00) and secondary (+0x18, +0x20) vtables; wrong tables hold trap_fn.
    *reinterpret_cast<void***>(fleet_obj.data() + 0x00u) = vt_trap;
    *reinterpret_cast<void***>(fleet_obj.data() + 0x18u) = vt_fleet18;
    *reinterpret_cast<uint32_t*>(fleet_obj.data() + 0x30u) = kFleetH;
    *reinterpret_cast<void***>(null_fleet.data() + 0x00u) = vt_trap;
    *reinterpret_cast<void***>(null_fleet.data() + 0x18u) = vt_fleet18;
    *reinterpret_cast<uint32_t*>(null_fleet.data() + 0x30u) = 0xFFFFFFFFu;

    *reinterpret_cast<void***>(ship_ok.data() + 0x00u) = vt_ship00;
    *reinterpret_cast<void***>(ship_ok.data() + 0x20u) = vt_ship20;
    *reinterpret_cast<uint32_t*>(ship_ok.data() + 0x18u) = kShipH;
    *reinterpret_cast<uint32_t*>(ship_ok.data() + 0xa58u) = kFleetH;
    *reinterpret_cast<uint32_t*>(ship_ok.data() + 0x510u) = 0x04u;
    *reinterpret_cast<int32_t*>(ship_ok.data() + 0xb1cu)  = 5;
    *reinterpret_cast<int32_t*>(ship_ok.data() + 0x9f4u)  = 3; // inserted into aura_out->arr1 (+0x30)

    *reinterpret_cast<void***>(ship_bad.data() + 0x00u) = vt_ship00;
    *reinterpret_cast<void***>(ship_bad.data() + 0x20u) = vt_ship20;
    *reinterpret_cast<uint32_t*>(ship_bad.data() + 0x18u) = kShipBadH;

    *reinterpret_cast<void***>(null_ship.data() + 0x00u) = vt_ship00;
    *reinterpret_cast<void***>(null_ship.data() + 0x20u) = vt_ship20;
    *reinterpret_cast<uint32_t*>(null_ship.data() + 0x18u) = 0xFFFFFFFFu;

    *reinterpret_cast<void***>(gal_obj.data() + 0x00u) = vt_gal00;
    *reinterpret_cast<void***>(gal_obj.data() + 0x28u) = vt_trap;
    *reinterpret_cast<uint32_t*>(gal_obj.data() + 0x08u) = kGalH;

    *reinterpret_cast<void***>(null_gal.data() + 0x00u) = vt_gal00;
    *reinterpret_cast<void***>(null_gal.data() + 0x28u) = vt_trap;
    *reinterpret_cast<uint32_t*>(null_gal.data() + 0x08u) = 0xFFFFFFFFu;

    fleet_pool.put(1u, fleet_obj.data());
    ship_pool.put(2u, ship_ok.data());
    ship_pool.put(3u, ship_bad.data());
    gal_pool.put(1u, gal_obj.data());

    *reinterpret_cast<void**>(mock_exe + mts::micro_rva::kFleetPoolPtr)   = fleet_pool.hdr;
    *reinterpret_cast<void**>(mock_exe + mts::micro_rva::kNullFleetPtr)   = null_fleet.data();
    *reinterpret_cast<void**>(mock_exe + mts::micro_rva::kShipPoolPtr)    = ship_pool.hdr;
    *reinterpret_cast<void**>(mock_exe + mts::micro_rva::kNullShipPtr)    = null_ship.data();
    *reinterpret_cast<void**>(mock_exe + mts::micro_rva::kCountryPoolPtr) = country_pool.hdr;
    *reinterpret_cast<void**>(mock_exe + mts::micro_rva::kNullCountryPtr) = country_null.data();
    *reinterpret_cast<void**>(mock_exe + mts::micro_rva::kGalObjPoolPtr)  = gal_pool.hdr;
    *reinterpret_cast<void**>(mock_exe + mts::micro_rva::kNullGalObjPtr)  = null_gal.data();

    mts::MicroPhase3HTestEnv env{};
    env.exe_base             = reinterpret_cast<uintptr_t>(mock_exe);
    env.fn_get_debug_tracker = +[]() -> void* { return nullptr; };
    env.fn_get_debug_slot    = +[](void*) -> uint8_t* { return s_dbg_slot; };
    env.fn_fleet_micro_combat = +[](uint8_t*, const mts::CombatTargetCacheRaw*) { ++s_p4_combat_calls; };
    mts::micro_test_configure_phase3h_env(&env);

    mts::configure_opt_micro_serial_post_for_test(
        +[](uint8_t*) -> uint8_t { return s_inactive_ret; },
        +[](const uint8_t*) -> uint8_t* { ++s_coord_get_calls; return s_gal_ptr; },
        +[](uint8_t*) -> uint8_t { ++s_arrived_calls; return s_arrived_ret; },
        +[](uint8_t*) { ++s_post_fallback; });

    // 1. M1 (L769): fleet_s4 true proceeds to ship_s14; false short-circuits ship_s14.
    uint8_t* m1_ships[1] = { ship_ok.data() };
    *reinterpret_cast<uint8_t***>(mock_exe + mts::micro_rva::kStaticShipPtrArr + 0x08u) = m1_ships;
    *reinterpret_cast<int32_t*>(mock_exe + mts::micro_rva::kStaticShipPtrArr + 0x10u)  = 1;
    *reinterpret_cast<int32_t*>(mock_exe + mts::micro_rva::kStaticShipPtrArr + 0x14u)  = 1;
    mts::configure_opt_micro_m1_for_test(reinterpret_cast<uintptr_t>(mock_exe), &mock_micro_ship_serial, &mock_micro_hangar_noop, 1u);

    s_events.clear();
    s_trap_hits = 0;
    s_fleet_ret = 0u;
    s_alive_ret = 1u;
    mts::invoke_opt_micro_m1_for_test(nullptr, 1);
    check(s_trap_hits == 0u && s_events.size() == 1u &&
          std::strcmp(s_events[0].tag, "fleet_s4") == 0 &&
          s_events[0].rcx == reinterpret_cast<uintptr_t>(fleet_obj.data() + 0x18u) &&
          s_events[0].slot == 4 &&
          *reinterpret_cast<const int32_t*>(ship_ok.data() + 0xb1cu) == 5 &&
          *reinterpret_cast<const uint32_t*>(ship_ok.data() + 0x510u) == 0x04u,
          "4C-2 micro M1: fleet_s4 false passes RCX=fleet+0x18, short-circuits ship_s14, leaves timer/flags untouched");

    s_events.clear();
    s_fleet_ret = 1u;
    s_alive_ret = 0u;
    mts::invoke_opt_micro_m1_for_test(nullptr, 1);
    check(s_trap_hits == 0u && s_events.size() == 2u &&
          std::strcmp(s_events[0].tag, "fleet_s4") == 0 &&
          s_events[0].rcx == reinterpret_cast<uintptr_t>(fleet_obj.data() + 0x18u) &&
          std::strcmp(s_events[1].tag, "ship_s14") == 0 &&
          s_events[1].rcx == reinterpret_cast<uintptr_t>(ship_ok.data() + 0x20u) &&
          *reinterpret_cast<const int32_t*>(ship_ok.data() + 0xb1cu) == 5,
          "4C-2 micro M1: fleet_s4 true calls ship_s14 with distinct RCX=ship+0x20 and preserves false short-circuit");

    // 2. M4 Phase 4 (L1291): fleet_s4 false skips fn_fleet_micro_combat; true calls it (non-combat path).
    uint32_t p4_ids[2] = { 0xFFFFFFFFu, kFleetH };
    *reinterpret_cast<uint32_t**>(mock_exe + mts::micro_rva::kStaticFleetHandleArr + 0x08u) = p4_ids;
    s_events.clear();
    s_p4_combat_calls = 0;
    s_fleet_ret = 0u;
    mts::micro_test_phase4_fast(1);
    check(s_events.size() == 1u &&
          s_events[0].rcx == reinterpret_cast<uintptr_t>(null_fleet.data() + 0x18u) &&
          s_p4_combat_calls == 0u,
          "4C-2 micro M4: invalid handle selects null_fleet+0x18 slot 4 and skips combat callback");

    s_events.clear();
    s_p4_combat_calls = 0;
    s_fleet_ret = 1u;
    mts::micro_test_phase4_fast(2);
    check(s_events.size() == 2u &&
          s_events[0].rcx == reinterpret_cast<uintptr_t>(null_fleet.data() + 0x18u) &&
          s_events[1].rcx == reinterpret_cast<uintptr_t>(fleet_obj.data() + 0x18u) &&
          s_p4_combat_calls == 2u,
          "4C-2 micro M4: valid fleet_s4 invokes fn_fleet_micro_combat with exact RCX order");

    // 3. M5 SerialPost (L1455): precondition fails skip gal_s1; gal_s1 false triggers fallback; true takes fast steady.
    std::vector<uint8_t> fleet_move(0x290u, 0u);
    *reinterpret_cast<uint8_t**>(fleet_move.data() + 0x08u) = fleet_obj.data();
    // Initialize SMoveTemp at +0x188 to exact default state so reset_move_temp_fast returns without CRT ctor.
    uint8_t* mt_def = fleet_move.data() + 0x188u;
    *reinterpret_cast<int32_t*>(mt_def + 0x00u) = -1; // orb_id == -1
    *reinterpret_cast<int32_t*>(mt_def + 0x38u) = -1;
    *reinterpret_cast<int32_t*>(mt_def + 0x68u) = -1;
    *reinterpret_cast<int32_t*>(mt_def + 0x78u) = 0xa;
    *reinterpret_cast<int32_t*>(mt_def + 0x7cu) = -1;
    *reinterpret_cast<int32_t*>(mt_def + 0xa0u) = -1;
    *reinterpret_cast<int32_t*>(mt_def + 0xc8u) = -1;
    *reinterpret_cast<int32_t*>(mt_def + 0xf0u) = -1;
    *reinterpret_cast<uint32_t*>(fleet_move.data() + 0x180u) = 2u; // (state & ~5) != 0
    *reinterpret_cast<uint32_t*>(fleet_obj.data() + 0x1268u) = (1u << 9); // moving, bit5==0
    s_gal_ptr = gal_obj.data();

    // 3a) Precondition fail: inactive
    s_events.clear(); s_coord_get_calls = 0; s_arrived_calls = 0; s_post_fallback = 0;
    s_inactive_ret = 1u;
    mts::invoke_opt_micro_serial_post_for_test(fleet_move.data());
    check(s_events.empty() && s_coord_get_calls == 0u && s_arrived_calls == 0u && s_post_fallback == 0u,
          "4C-2 micro SerialPost: inactive fleet takes idle path with 0 gal_s1 calls");

    // 3b) Precondition fail: bit 5 set (arrived=0 with orb_id=-1 takes fast steady)
    s_inactive_ret = 0u;
    *reinterpret_cast<uint32_t*>(fleet_obj.data() + 0x1268u) = (1u << 9) | (1u << 5);
    s_events.clear(); s_coord_get_calls = 0; s_arrived_calls = 0; s_post_fallback = 0;
    s_arrived_ret = 0u;
    mts::invoke_opt_micro_serial_post_for_test(fleet_move.data());
    check(s_events.empty() && s_coord_get_calls == 0u && s_arrived_calls == 1u && s_post_fallback == 0u,
          "4C-2 micro SerialPost: bit5 set skips coord lookup and gal_s1 call");

    // 3c) Precondition pass, gal_s1 == false -> fallback, 0 arrived calls
    *reinterpret_cast<uint32_t*>(fleet_obj.data() + 0x1268u) = (1u << 9);
    s_events.clear(); s_coord_get_calls = 0; s_arrived_calls = 0; s_post_fallback = 0;
    s_gal_ret = 0u;
    mts::invoke_opt_micro_serial_post_for_test(fleet_move.data());
    check(s_events.size() == 1u &&
          std::strcmp(s_events[0].tag, "gal_s1") == 0 &&
          s_events[0].rcx == reinterpret_cast<uintptr_t>(gal_obj.data()) &&
          s_events[0].slot == 1 &&
          s_coord_get_calls == 1u && s_arrived_calls == 0u && s_post_fallback == 1u,
          "4C-2 micro SerialPost: gal_s1 false passes RCX=gal+0x00 slot 1 and falls back with 0 arrived calls");

    // 3d) Precondition pass, gal_s1 == true -> fast steady, 0 fallback
    s_events.clear(); s_coord_get_calls = 0; s_arrived_calls = 0; s_post_fallback = 0;
    s_gal_ret = 1u;
    mts::invoke_opt_micro_serial_post_for_test(fleet_move.data());
    check(s_events.size() == 1u &&
          s_events[0].rcx == reinterpret_cast<uintptr_t>(gal_obj.data()) &&
          s_coord_get_calls == 1u && s_arrived_calls == 1u && s_post_fallback == 0u,
          "4C-2 micro SerialPost: gal_s1 true takes fast steady path with 0 fallbacks");

    // 4. M5 ShipAura Phase 1 (L1521 gal_s1, L1535 ship_s4): same-offset different-slot & same-slot different-receiver!
    static uint32_t s_coord_sys_h = kGalH;
    uint8_t aura_out[0x98]{};
    uint32_t own_ids[1] = { kShipH };
    uint32_t arr1_buf[4]{};
    *reinterpret_cast<uint32_t**>(aura_out + 0x38u) = arr1_buf;
    *reinterpret_cast<int32_t*>(aura_out + 0x40u)   = 4;
    *reinterpret_cast<uint32_t**>(fleet_obj.data() + 0x320u) = own_ids;
    *reinterpret_cast<int32_t*>(fleet_obj.data() + 0x32cu)   = 1;

    uint8_t coord_sub[0x28]{};
    *reinterpret_cast<uint32_t*>(coord_sub + 0x20u) = s_coord_sys_h;
    static uint8_t* s_coord_ret = coord_sub;
    void* coord_vt[2] = { nullptr, reinterpret_cast<void*>(+[](void*) -> uint8_t* { return s_coord_ret; }) };
    *reinterpret_cast<void***>(fleet_obj.data() + 0x38u) = coord_vt;

    // 4a) gal_s1 false short-circuits n_sys_emitters and ship_s4
    uint32_t sys_emitters[2] = { kShipBadH, kShipH };
    *reinterpret_cast<uint32_t**>(gal_obj.data() + 0x1280u) = sys_emitters;
    *reinterpret_cast<int32_t*>(gal_obj.data() + 0x128cu)   = 2;
    s_events.clear();
    s_gal_ret = 0u;
    mts::micro_test_ship_aura_phase1(fleet_obj.data(), aura_out);
    check(s_trap_hits == 0u && s_events.size() == 1u &&
          std::strcmp(s_events[0].tag, "gal_s1") == 0 &&
          s_events[0].rcx == reinterpret_cast<uintptr_t>(gal_obj.data()),
          "4C-2 micro AuraP1: gal_s1 false short-circuits all ship_s4 calls");

    // 4b) gal_s1 true, n_sys_emitters == 0 -> 0 ship_s4 calls
    *reinterpret_cast<int32_t*>(gal_obj.data() + 0x128cu) = 0;
    s_events.clear();
    s_gal_ret = 1u;
    mts::micro_test_ship_aura_phase1(fleet_obj.data(), aura_out);
    check(s_events.size() == 1u && std::strcmp(s_events[0].tag, "gal_s1") == 0,
          "4C-2 micro AuraP1: n_sys_emitters == 0 makes 0 ship_s4 calls");

    // 4c) gal_s1 true, 2 emitters (both call ship_s4 at +0x00, dup check avoids owner callbacks)
    *reinterpret_cast<int32_t*>(gal_obj.data() + 0x128cu) = 2;
    *reinterpret_cast<int32_t*>(aura_out + 0x44u) = 0;
    s_events.clear();
    s_gal_ret = 1u;
    s_ship_ret = 1u;
    // ship_bad is NOT in arr1, so pass kShipH twice to stay strictly inside dup=true branch for valid ship,
    // and first pass kShipBadH with ship_ret=0 vs kShipH with ship_ret=1 via a handle-keyed sequence!
    static uint32_t s_seq = 0;
    s_seq = 0;
    vt_ship00[4] = reinterpret_cast<void*>(+[](void* self) -> uint8_t {
        const uint8_t ret = (s_seq++ == 0u) ? 0u : 1u;
        s_events.push_back({ "ship_s4", reinterpret_cast<uintptr_t>(self), 4, ret });
        return ret;
    });
    mts::micro_test_ship_aura_phase1(fleet_obj.data(), aura_out);
    check(s_trap_hits == 0u && s_events.size() == 3u &&
          std::strcmp(s_events[0].tag, "gal_s1") == 0 &&
          s_events[0].rcx == reinterpret_cast<uintptr_t>(gal_obj.data()) &&
          s_events[0].slot == 1 &&
          std::strcmp(s_events[1].tag, "ship_s4") == 0 &&
          s_events[1].rcx == reinterpret_cast<uintptr_t>(ship_bad.data()) &&
          s_events[1].slot == 4 && s_events[1].ret == 0u &&
          std::strcmp(s_events[2].tag, "ship_s4") == 0 &&
          s_events[2].rcx == reinterpret_cast<uintptr_t>(ship_ok.data()) &&
          s_events[2].slot == 4 && s_events[2].ret == 1u &&
          *reinterpret_cast<const int32_t*>(aura_out + 0x90u) == 3,
          "4C-2 micro AuraP1: gal_s1 (+0x00 slot 1) then ship_s4 (+0x00 slot 4) order, false skip, valid dup, exact RCX");

    mts::configure_opt_micro_serial_post_for_test(nullptr, nullptr, nullptr, nullptr);
    mts::micro_test_configure_phase3h_env(nullptr);
    VirtualFree(mock_exe, 0, MEM_RELEASE);
}

} // namespace

int main() {
    std::printf("=== Stage 3B opt_micro Standalone Verification Suite ===\n");
    test_sin_lut();
    test_isqrt64();
    test_fixed_math_and_angle_step();
    test_robin_hood_map_probe();
    test_pe64_signatures();
    test_disabled_mode_and_json();
    test_phase2a_ship_array_header_migration();
    test_phase3h_entity_handle_views();
    test_phase4c2_micro_validity_interfaces();

    std::printf("\n=== test_micro Summary: %d passed, %d failed ===\n", g_pass, g_fail);
    return (g_fail == 0) ? 0 : 1;
}
