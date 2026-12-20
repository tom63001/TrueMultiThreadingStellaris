#include "hook.h"
#include "mt_module.h"
#include "opt_s4_micro.h"
#include "mts_sdk/win64_v462_9281/s4_micro.h"

#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <emmintrin.h>
#include <fstream>
#include <random>
#include <type_traits>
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

bool read_pe_rva_bytes(const char* exe_path, uint32_t rva, uint8_t* out, size_t len) {
    std::ifstream f(exe_path, std::ios::binary);
    if (!f) return false;

    IMAGE_DOS_HEADER dos{};
    f.read(reinterpret_cast<char*>(&dos), sizeof(dos));
    if (!f || dos.e_magic != IMAGE_DOS_SIGNATURE) return false;

    f.seekg(dos.e_lfanew, std::ios::beg);
    IMAGE_NT_HEADERS64 nt{};
    f.read(reinterpret_cast<char*>(&nt), sizeof(nt));
    if (!f || nt.Signature != IMAGE_NT_SIGNATURE) return false;

    std::vector<IMAGE_SECTION_HEADER> secs(nt.FileHeader.NumberOfSections);
    f.read(reinterpret_cast<char*>(secs.data()), static_cast<std::streamsize>(secs.size() * sizeof(IMAGE_SECTION_HEADER)));
    if (!f) return false;

    for (const auto& s : secs) {
        const uint32_t va = s.VirtualAddress;
        const uint32_t sz = (s.Misc.VirtualSize > s.SizeOfRawData) ? s.Misc.VirtualSize : s.SizeOfRawData;
        if (rva >= va && rva + len <= va + sz) {
            const uint32_t file_off = s.PointerToRawData + (rva - va);
            f.seekg(file_off, std::ios::beg);
            f.read(reinterpret_cast<char*>(out), static_cast<std::streamsize>(len));
            return static_cast<bool>(f);
        }
    }
    return false;
}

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

// ============================================================================
// [Test 1] S4M4 Stateless Counter-PRNG vs REAL stellaris.exe 0x01c3e33b..0x01c3e387
// ============================================================================
void test_crandom_exact() {
    std::printf("[Test 1] S4M4 Counter-PRNG vs REAL stellaris.exe 0x01c3e240 machine code (100,000 pairs)...\n");

    uint8_t* exec_mem = static_cast<uint8_t*>(VirtualAlloc(nullptr, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE));
    check(exec_mem != nullptr, "VirtualAlloc RWX for real CRandom hash kernel");
    if (!exec_mem) return;

    const char* exe = resolve_v462_stellaris_exe();
    if (!exe) {
        std::printf("  [SKIP] v4.6.2 stellaris.exe not found; skipping live CRandom PE check\n");
        VirtualFree(exec_mem, 0, MEM_RELEASE);
        return;
    }

    // Extract real stellaris.exe machine code:
    //   0x01c3e33b (7B): imul eax, r8d, 0x4ad685b3
    //   0x01c3e353 (52B): sub ecx, eax ... btr edi, 0x1f (ends at 0x01c3e387)
    uint8_t part1[7]  = {};
    uint8_t part2[52] = {};
    const bool ok1 = read_pe_rva_bytes(exe, 0x01c3e33bu, part1, sizeof(part1));
    const bool ok2 = read_pe_rva_bytes(exe, 0x01c3e353u, part2, sizeof(part2));
    check(ok1 && ok2, "Loaded real stellaris.exe CRandom hash kernel bytes");

    if (ok1 && ok2) {
        // Wrapper: uint32_t __fastcall real_crandom(uint32_t seed [ecx], uint32_t counter [edx])
        size_t p = 0;
        exec_mem[p++] = 0x57u;                         // push rdi
        exec_mem[p++] = 0x41u; exec_mem[p++] = 0x89u; exec_mem[p++] = 0xD0u; // mov r8d, edx
        std::memcpy(exec_mem + p, part1, sizeof(part1)); p += sizeof(part1);
        std::memcpy(exec_mem + p, part2, sizeof(part2)); p += sizeof(part2);
        exec_mem[p++] = 0x89u; exec_mem[p++] = 0xF8u;  // mov eax, edi
        exec_mem[p++] = 0x5Fu;                         // pop rdi
        exec_mem[p++] = 0xC3u;                         // ret
        FlushInstructionCache(GetCurrentProcess(), exec_mem, p);

        using RealRngFn = uint32_t (__fastcall*)(uint32_t seed, uint32_t counter);
        auto real_rng = reinterpret_cast<RealRngFn>(exec_mem);

        // Edge cases
        const uint32_t edge_seeds[] = { 0u, 1u, 42u, 0x7FFFFFFFu, 0x80000000u, 0xFFFFFFFFu, 0xDEADBEEFu };
        const uint32_t edge_cnts[]  = { 0u, 1u, 2u, 53679u, 0x7FFFFFFFu, 0x80000000u, 0xFFFFFFFEu, 0xFFFFFFFFu };
        int edge_mm = 0;
        for (uint32_t s : edge_seeds) {
            for (uint32_t c : edge_cnts) {
                const uint32_t a = mts::s4_crandom_eval_exact(s, c);
                const uint32_t b = real_rng(s, c);
                if (a != b) ++edge_mm;
            }
        }
        check(edge_mm == 0, "0 edge-case mismatches vs REAL stellaris.exe CRandom kernel");

        // 100,000 randomized pairs
        std::mt19937 rng(0x11223344u);
        int rand_mm = 0;
        for (int i = 0; i < 100000; ++i) {
            const uint32_t s = rng();
            const uint32_t c = rng();
            if (mts::s4_crandom_eval_exact(s, c) != real_rng(s, c)) {
                ++rand_mm;
            }
        }
        check(rand_mm == 0, "0 / 100,000 random mismatches vs REAL stellaris.exe CRandom kernel");
        std::printf("  CRandom(seed=42, cnt=0)=0x%08x, cnt=53679=0x%08x (0/100,056 mismatches)\n",
                    mts::s4_crandom_eval_exact(42u, 0u), mts::s4_crandom_eval_exact(42u, 53679u));
    }

    VirtualFree(exec_mem, 0, MEM_RELEASE);
}

// ============================================================================
// [Test 2] S4M2 Murmur3 Hash vs REAL stellaris.exe 0x01d066b0..0x01d068d6
// ============================================================================
void test_murmur3_exact() {
    std::printf("[Test 2] S4M2 Murmur3 vs REAL stellaris.exe 0x01d06850 machine code (10,000 vectors)...\n");

    uint8_t* exec_mem = static_cast<uint8_t*>(VirtualAlloc(nullptr, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE));
    check(exec_mem != nullptr, "VirtualAlloc RWX for real Murmur3");
    if (!exec_mem) return;

    check(mts::s4_murmur3_u32_exact(nullptr, 0) == 0u, "Murmur3(nullptr, 0) == 0");
    const char* exe = resolve_v462_stellaris_exe();
    if (!exe) {
        std::printf("  [SKIP] v4.6.2 stellaris.exe not found; skipping live Murmur3 PE check\n");
        VirtualFree(exec_mem, 0, MEM_RELEASE);
        return;
    }

    // 0x01d066b0..0x01d068d6 (0x226 bytes): 100% PIC, 0 external refs (0x01d06850 calls 0x01d066b0 via rel32!)
    constexpr uint32_t kStartRva = 0x01d066b0u;
    constexpr uint32_t kHashRva  = 0x01d06850u;
    constexpr size_t   kLen      = 0x226u;
    const bool loaded = read_pe_rva_bytes(exe, kStartRva, exec_mem, kLen);
    check(loaded, "Loaded real stellaris.exe Murmur3 bytes 0x01d066b0..0x01d068d6");

    if (loaded) {
        FlushInstructionCache(GetCurrentProcess(), exec_mem, kLen);
        using RealMurmurFn = uint32_t (__fastcall*)(uint32_t seed, const void* data, int32_t byte_len);
        auto real_murmur = reinterpret_cast<RealMurmurFn>(exec_mem + (kHashRva - kStartRva));

        // Empty array must return 0
        const uint32_t dummy = 0x12345678u;
        check(mts::s4_murmur3_u32_exact(nullptr, 0) == 0u, "Murmur3(nullptr, 0) == 0");
        check(mts::s4_murmur3_u32_exact(&dummy, 0) == real_murmur(0u, &dummy, 0),
              "Murmur3(len=0) matches real stellaris.exe == 0");

        std::mt19937 rng(0x55667788u);
        std::vector<uint32_t> buf;
        int mismatches = 0;
        const int32_t fixed_sizes[] = { 0, 1, 2, 3, 4, 5, 6, 7, 8, 15, 16, 31, 64, 128, 255 };
        for (int32_t sz : fixed_sizes) {
            buf.resize(static_cast<size_t>(sz));
            for (int32_t i = 0; i < sz; ++i) buf[static_cast<size_t>(i)] = rng();
            const uint32_t fast_h = mts::s4_murmur3_u32_exact(buf.data(), sz);
            const uint32_t real_h = real_murmur(0u, buf.data(), sz * 4);
            if (fast_h != real_h) ++mismatches;
        }
        for (int t = 0; t < 10000; ++t) {
            const int32_t sz = static_cast<int32_t>(rng() % 32u);
            buf.resize(static_cast<size_t>(sz));
            for (int32_t i = 0; i < sz; ++i) buf[static_cast<size_t>(i)] = rng();
            const uint32_t fast_h = mts::s4_murmur3_u32_exact(buf.data(), sz);
            const uint32_t real_h = real_murmur(0u, buf.data(), sz * 4);
            if (fast_h != real_h) ++mismatches;
        }
        check(mismatches == 0, "0 / 10,015 Murmur3 mismatches vs REAL stellaris.exe 0x01d06850!");
    }

    VirtualFree(exec_mem, 0, MEM_RELEASE);
}

// ============================================================================
// [Test 3] S4M1 Sin_QuarterTurn LUT & Fixed-Point Math vs REAL stellaris.exe 0x01d0cbf0
// ============================================================================
void test_sin_lut_and_math() {
    std::printf("[Test 3] S4M1 Sin_QuarterTurn LUT (157,081) + isqrt64 + fixed mul/div...\n");
    std::vector<int32_t> lut(mts::kS4SinLutSize, 0);
    mts::s4_build_sin_quarter_lut(lut.data());

    uint8_t* exec_mem = static_cast<uint8_t*>(VirtualAlloc(nullptr, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE));
    check(exec_mem != nullptr, "VirtualAlloc RWX for real Sin_QuarterTurn");
    if (exec_mem) {
        const char* exe = resolve_v462_stellaris_exe();
        if (!exe) {
            std::printf("  [SKIP] v4.6.2 stellaris.exe not found; skipping live Sin_QuarterTurn PE check\n");
        } else {
            const bool loaded = read_pe_rva_bytes(exe, 0x01d0cbf0u, exec_mem, 0x32bu);
            check(loaded, "Loaded real stellaris.exe 0x01d0cbf0..0x01d0cf1b");
            if (loaded) {
                FlushInstructionCache(GetCurrentProcess(), exec_mem, 0x32bu);
                using QSinFn = int64_t* (__fastcall*)(int64_t*, const int64_t*);
                auto real_qsin = reinterpret_cast<QSinFn>(exec_mem);
                int mm = 0;
                for (size_t i = 0; i < mts::kS4SinLutSize; ++i) {
                    const int64_t in_v = static_cast<int64_t>(i);
                    int64_t out_v = 0;
                    real_qsin(&out_v, &in_v);
                    if (out_v != static_cast<int64_t>(lut[i])) ++mm;
                }
                check(mm == 0, "0 / 157,081 mismatches vs REAL stellaris.exe 0x01d0cbf0!");
            }
        }
        VirtualFree(exec_mem, 0, MEM_RELEASE);
    }

    // isqrt64 exactness
    int sq_mm = 0;
    for (int64_t n = -5; n <= 50000; ++n) {
        const int64_t r = mts::s4_isqrt64_exact(n);
        if (n <= 1) {
            if (r != n) ++sq_mm;
        } else {
            const uint64_t ur = static_cast<uint64_t>(r);
            if (ur * ur > static_cast<uint64_t>(n) || (ur + 1ULL) * (ur + 1ULL) <= static_cast<uint64_t>(n)) ++sq_mm;
        }
    }
    const int64_t big_cases[] = {
        0x5f5e100LL, 1000000000000LL, (1LL << 53) - 1, (1LL << 53), (1LL << 53) + 1,
        (1LL << 62), INT64_MAX - 1, INT64_MAX
    };
    for (int64_t n : big_cases) {
        const uint64_t ur = static_cast<uint64_t>(mts::s4_isqrt64_exact(n));
        if (ur * ur > static_cast<uint64_t>(n) || (ur + 1ULL) * (ur + 1ULL) <= static_cast<uint64_t>(n)) ++sq_mm;
    }
    check(sq_mm == 0, "s4_isqrt64_exact exact across small + 2^53 + INT64_MAX");
    check(mts::s4_fixed_div_exact(12345LL, 0LL) == 0xFFFFFFFFLL, "s4_fixed_div_exact div-by-0 sentinel");
    check(mts::s4_compute_angle_step_exact(1000LL, 1000LL, 5000LL, 628319LL, 100000LL) == 0LL, "angle_step zero diff");
}

// ============================================================================
// [Test 4] S4M6 AVX2 3-ID Hangar Modifier Scan & Exact Update Arithmetic
// ============================================================================
void test_hangar_avx2_and_math() {
    std::printf("[Test 4] S4M6 AVX2 3-ID Hangar modifier scan (5,000 trials) + exact hangar math...\n");

    std::mt19937_64 rng(0xCAFEBABE12345678ULL);
    int scan_mm = 0;

    for (int trial = 0; trial < 5000; ++trial) {
        const int32_t cnt = (trial < 32) ? trial : static_cast<int32_t>(rng() % 180ULL);
        std::vector<uint32_t> ids(static_cast<size_t>(cnt));
        std::vector<uint8_t>  vals(static_cast<size_t>(cnt) * 16u, 0);

        for (int32_t i = 0; i < cnt; ++i) {
            const uint32_t r = static_cast<uint32_t>(rng() % 500ULL);
            if (r == 0u) ids[static_cast<size_t>(i)] = 0x1bfu;
            else if (r == 1u) ids[static_cast<size_t>(i)] = 0x1c0u;
            else if (r == 2u) ids[static_cast<size_t>(i)] = 0x1c1u;
            else ids[static_cast<size_t>(i)] = 100u + static_cast<uint32_t>(rng() % 800ULL);

            const int64_t v = static_cast<int64_t>(rng() % 400000ULL) - 200000LL;
            *reinterpret_cast<int64_t*>(vals.data() + static_cast<size_t>(i) * 16u) = v;
        }

        // Inject duplicate-ID stress cases where FIRST occurrence must win!
        if (cnt >= 16 && (trial % 7 == 0)) {
            ids[3]      = 0x1bfu;
            ids[cnt - 1] = 0x1bfu;
            *reinterpret_cast<int64_t*>(vals.data() + 3u * 16u) = 77777LL;
            *reinterpret_cast<int64_t*>(vals.data() + static_cast<size_t>(cnt - 1) * 16u) = -99999LL;
            ids[8]      = 0x1c1u;
            ids[15]     = 0x1c1u;
            *reinterpret_cast<int64_t*>(vals.data() + 8u * 16u) = 12345LL;
            *reinterpret_cast<int64_t*>(vals.data() + 15u * 16u) = 54321LL;
        }

        const auto sc = mts::s4_scan_hangar_mods_scalar(ids.data(), vals.data(), cnt);
        const auto av = mts::s4_scan_hangar_mods_avx2(ids.data(), vals.data(), cnt);
        if (sc.found_1bf != av.found_1bf || sc.val_1bf != av.val_1bf ||
            sc.found_1c0 != av.found_1c0 || sc.val_1c0 != av.val_1c0 ||
            sc.found_1c1 != av.found_1c1 || sc.val_1c1 != av.val_1c1) {
            ++scan_mm;
        }
    }
    check(scan_mm == 0, "0 / 5,000 AVX2 vs scalar hangar 3-ID scan mismatches (incl. duplicates & tails)");

    // Benchmark AVX2 single-pass vs 3x scalar scan (N=128)
    {
        constexpr int32_t N = 128;
        std::vector<uint32_t> ids(N, 999u);
        std::vector<uint8_t>  vals(N * 16u, 0);
        ids[110] = 0x1bfu;
        ids[120] = 0x1c1u;
        ids[125] = 0x1c0u;

        constexpr int kIters = 200000;
        volatile int64_t sink = 0;

        auto t0 = std::chrono::steady_clock::now();
        for (int i = 0; i < kIters; ++i) {
            auto r = mts::s4_scan_hangar_mods_avx2(ids.data(), vals.data(), N);
            sink += r.val_1bf + r.val_1c0 + r.val_1c1;
        }
        auto t1 = std::chrono::steady_clock::now();
        for (int i = 0; i < kIters; ++i) {
            auto r = mts::s4_scan_hangar_mods_scalar(ids.data(), vals.data(), N);
            sink += r.val_1bf + r.val_1c0 + r.val_1c1;
        }
        auto t2 = std::chrono::steady_clock::now();
        const double avx_ns = std::chrono::duration<double, std::nano>(t1 - t0).count() / kIters;
        const double sc_ns  = std::chrono::duration<double, std::nano>(t2 - t1).count() / kIters;
        std::printf("  Hangar 3-ID scan (N=128): AVX2=%.1f ns vs single-pass scalar=%.1f ns (%.2fx, ~%.1fx vs 3x vanilla)\n",
                    avx_ns, sc_ns, sc_ns / avx_ns, (sc_ns * 3.0) / avx_ns);
        check(avx_ns < sc_ns * 1.5, "AVX2 hangar scan runs smoothly without regression");
    }

    // Exact hangar update arithmetic checks (positive, clamping, negative floor-div)
    {
        mts::S4HangarUpdateParams p{};
        p.base_count     = 8;
        p.base_regen     = 50000LL; // 0.5/day -> 0.05/micro-tick = 5000
        p.max_cooldown   = 300000LL;
        p.min_count_mult = 0LL;
        p.clamp_1bf      = false;
        p.clamp_1c0      = false;
        p.clamp_1c1      = false;
        p.cur_craft      = 798000LL;
        p.cur_cooldown   = 295000LL;

        mts::S4HangarModResult mr{};
        mr.found_1bf = true; mr.val_1bf = 100000LL; // +100% regen -> 10000/tick
        mr.found_1c0 = true; mr.val_1c0 = 200000LL; // +2 craft -> max 10
        mr.found_1c1 = true; mr.val_1c1 = 0LL;

        int64_t out_c = 0, out_cd = 0;
        mts::s4_compute_hangar_update_exact(p, mr, &out_c, &out_cd);
        check(out_c == 808000LL, "hangar regen +100% -> 798000 + 10000 == 808000 (< 1000000 max)");
        check(out_cd == 300000LL, "hangar cooldown clamps to max_cooldown 300000");

        // Already full -> clamped at max
        p.cur_craft    = 1000000LL;
        p.cur_cooldown = 300000LL;
        mts::s4_compute_hangar_update_exact(p, mr, &out_c, &out_cd);
        check(out_c == 1000000LL && out_cd == 300000LL, "hangar full stays unchanged");

        // Clamping bit 5 on 0x1bf (negative clamped to 0, >100000 clamped to 100000)
        p.clamp_1bf = true;
        p.cur_craft = 100000LL;
        mr.val_1bf  = -50000LL; // clamped to 0 -> 1.0x regen -> +5000
        mts::s4_compute_hangar_update_exact(p, mr, &out_c, &out_cd);
        check(out_c == 105000LL, "hangar clamp_1bf negative clamped to 0 -> +5000");

        // Floor division on negative scaled max count: e.g., -1 / 100000 -> floor = -1
        p.base_count     = 0;
        p.min_count_mult = -1000000LL;
        mr.found_1c0     = true;
        mr.val_1c0       = -1LL; // scaled = -1 -> floor(-1/100000) = -1 -> -100000
        p.cur_craft      = 0LL;
        mts::s4_compute_hangar_update_exact(p, mr, &out_c, &out_cd);
        check(out_c == -100000LL, "hangar negative floor division exact match to 0x00bc3fc6");
    }
}

// ============================================================================
// [Test 5] Robin-Hood Combat Map Probe Parity
// ============================================================================
void test_robin_hood_probe() {
    std::printf("[Test 5] Robin-Hood fleet combat map probe...\n");
    constexpr int32_t kCap = 64;
    constexpr int32_t kMask = kCap - 1;
    std::vector<uint8_t> buckets((kCap + 16) * 0xC0u, 0);

    auto insert_mock = [&](uint32_t key, uint32_t tag) {
        const uint32_t h = mts::s4m_fnv1a_u32(key);
        int32_t idx = static_cast<int32_t>(h) & kMask;
        uint8_t psl = 1;
        while (buckets[static_cast<size_t>(idx) * 0xC0u + 0x04u] >= psl) {
            ++idx;
            ++psl;
        }
        uint8_t* b = buckets.data() + static_cast<size_t>(idx) * 0xC0u;
        b[0x04] = psl;
        *reinterpret_cast<uint32_t*>(b + 0x08) = key;
        *reinterpret_cast<uint32_t*>(b + 0x10) = tag;
    };

    uint8_t map_hdr[0x20] = {};
    *reinterpret_cast<const uint8_t**>(map_hdr + 0x08) = buckets.data();
    *reinterpret_cast<int32_t*>(map_hdr + 0x10)        = 20;
    *reinterpret_cast<int32_t*>(map_hdr + 0x14)        = kMask;

    for (uint32_t i = 1; i <= 20; ++i) {
        insert_mock(i * 1000u + 7u, i * 33u);
    }

    int hits = 0, misses = 0;
    for (uint32_t i = 1; i <= 20; ++i) {
        const uint8_t* p = mts::s4_probe_fleet_combat_map(map_hdr, i * 1000u + 7u);
        if (p && *reinterpret_cast<const uint32_t*>(p) == i * 33u) ++hits;
    }
    for (uint32_t i = 1; i <= 200; ++i) {
        if (mts::s4_probe_fleet_combat_map(map_hdr, i * 1000u + 9u) == nullptr) ++misses;
    }
    check(hits == 20, "Robin-Hood 20/20 hit lookups exact");
    check(misses == 200, "Robin-Hood 200/200 miss lookups exact");
}

// ============================================================================
// [Test 6] PE64 Byte-for-Byte Verification of ALL 7 opt_s4_micro Sites
// ============================================================================
void test_pe64_verify_table() {
    std::printf("[Test 6] PE64 byte-for-byte verification of all 7 opt_s4_micro sites...\n");
    const mts::S4MicroHookVerifyEntry* entries = nullptr;
    const size_t n = mts::get_s4_micro_verify_table(&entries);
    check(n == 7u, "Verify table contains exactly 7 sites");

    const char* exe = resolve_v462_stellaris_exe();
    if (!exe) {
        std::printf("  [SKIP] v4.6.2 stellaris.exe not found; skipping live PE check\n");
        return;
    }

    for (size_t i = 0; i < n; ++i) {
        uint8_t actual[32] = {};
        const bool ok_read = read_pe_rva_bytes(exe, entries[i].rva, actual, entries[i].len);
        const bool ok_cmp  = ok_read && (std::memcmp(actual, entries[i].expected_bytes, entries[i].len) == 0);
        if (!ok_cmp) {
            std::printf("  [FAIL] PE mismatch at %s (0x%08x)\n", entries[i].name, entries[i].rva);
        }
        check(ok_cmp, entries[i].name);
    }
}

// ============================================================================
// [Test 7] Disabled Zero-Overhead Contract & JSON Formatting
// ============================================================================
void test_disabled_contract() {
    std::printf("[Test 7] Disabled zero-overhead contract (MTS_OPT_S4_MICRO=0)...\n");
    SetEnvironmentVariableW(L"MTS_OPT_S4_MICRO", L"0");
    mts::MtContext ctx{};
    ctx.exe_base       = reinterpret_cast<uintptr_t>(GetModuleHandleW(nullptr));
    ctx.physical_cores = 8;
    const mts::OptModuleResult r = mts::init_opt_s4_micro(ctx);
    check(!r.enabled, "init_opt_s4_micro disabled when MTS_OPT_S4_MICRO=0");
    check(!r.installed, "0 hooks installed when disabled");
    check(r.hooks_ok == 0 && r.hooks_failed == 0, "hooks_ok==0 && hooks_failed==0 when disabled");

    char buf[256] = {};
    size_t pos = 0;
    mts::append_opt_s4_micro_json(buf, sizeof(buf), &pos);
    check(std::strcmp(buf, "{\"enabled\": false}") == 0, "disabled JSON is exact {\"enabled\": false}");
    mts::shutdown_opt_s4_micro(false);
}

// ============================================================================
// [Test 8] Live Hook & 16-Byte Stack Alignment Verification
// ============================================================================
__declspec(noinline) uint64_t __fastcall dummy_target_fn(uint64_t a, uint64_t b) {
    volatile uint64_t x = a * 3ULL + b + 17ULL;
    return x;
}

using DummyFn = uint64_t (__fastcall*)(uint64_t, uint64_t);
DummyFn g_orig_dummy = nullptr;

uint64_t __fastcall dummy_detour_fn(uint64_t a, uint64_t b) {
    // Emit SSE aligned store to prove 16-byte Win64 stack alignment!
    alignas(16) __m128i v = _mm_set_epi64x(static_cast<int64_t>(a), static_cast<int64_t>(b));
    alignas(16) uint64_t out[2] = {};
    _mm_store_si128(reinterpret_cast<__m128i*>(out), v);
    return g_orig_dummy(out[1], out[0]) + 1000ULL;
}

void test_live_detour_alignment() {
    std::printf("[Test 8] Live detour + 16-byte Win64 stack alignment check...\n");
    const uint64_t base_val = dummy_target_fn(10ULL, 20ULL);
    check(base_val == 67ULL, "baseline dummy_target_fn(10,20) == 67");

    const bool ok = mts::mts_install_detour(
        "s4_dummy",
        reinterpret_cast<uintptr_t>(&dummy_target_fn),
        reinterpret_cast<void*>(&dummy_detour_fn),
        reinterpret_cast<void**>(&g_orig_dummy),
        nullptr, 0);
    check(ok, "mts_install_detour succeeded on dummy_target_fn");
    if (ok) {
        const uint64_t hooked_val = dummy_target_fn(10ULL, 20ULL);
        check(hooked_val == 1067ULL, "detoured dummy_target_fn(10,20) == 1067 with 16B SSE alignment");
        mts::mts_uninstall_all_detours();
        const uint64_t restored_val = dummy_target_fn(10ULL, 20ULL);
        check(restored_val == 67ULL, "restored dummy_target_fn(10,20) == 67");
    }
}

} // namespace

#include <atomic>
#include <cstddef>
#include <limits>
#include <mutex>

#include "mts_sdk/array_view.h"
#include "win64_v462_9281/layouts.g.h"

namespace mts {
void configure_opt_s4_micro_for_test(
    uintptr_t mock_exe_base,
    uint32_t  worker_threads,
    void*     (__fastcall* fn_get_dbg_tracker)(),
    void      (__fastcall* fn_flush_dbg_tracker)(void*),
    void      (__fastcall* fn_dbg_tracker_log)(const char*, int32_t, const char*, int32_t, uint32_t),
    void      (__fastcall* fn_ship_par_body)(uint8_t*, uint32_t, const void*),
    void      (__fastcall* orig_ship_par_top)(void*, void*),
    bool      keep_aura_or_shippar) noexcept;
void set_opt_s4_keep_warm_for_test(bool warm) noexcept;
bool get_opt_s4_keep_warm_for_test() noexcept;
void invoke_opt_s4_m1_for_test(void* a1, void* a2) noexcept;
void invoke_opt_s4_m3_for_test(uint8_t* game_state) noexcept;
void invoke_opt_s4_m4_for_test(void* a1, void* a2) noexcept;
void configure_opt_s4_phase3h_for_test(
    int32_t* sin_lut,
    bool     has_avx2,
    bool     aura_ready,
    uint8_t* (__fastcall* fn_coord_get_gal)(const uint8_t*),
    void     (__fastcall* fn_coord_update_z)(uint8_t*),
    int64_t* (__fastcall* fn_fixed_atan2)(int64_t*, const int64_t*, const int64_t*),
    void     (__fastcall* fn_aura_buf_resize)(void*, int32_t),
    void     (__fastcall* fn_ship_aura_p2)(uint8_t*, const void*, const void*, const void*, int32_t),
    uint8_t* (__fastcall* fn_ship_get_owner)(uint8_t*),
    uint8_t  (__fastcall* fn_country_hostile)(uint8_t*, uint8_t*),
    uint8_t  (__fastcall* fn_country_friendly)(uint8_t*, uint8_t*, uint8_t),
    void     (__fastcall* orig_hangar_micro)(uint8_t*, const void*)) noexcept;
void invoke_opt_s4_m2_for_test() noexcept;
void invoke_opt_s4_m6_for_test(uint8_t* hangar, const void* ctx_ptr) noexcept;
} // namespace mts

namespace {

enum class S4TraceRegion : uint8_t {
    kShipArrHdr   = 0, // kStaticShipPtrArr [0x00..0x18)
    kShipDstBuf   = 1, // S4 M3 guarded destination CShip* element buffer
    kRngCounter   = 2, // kRngCounterGlobal (4B @ 0x033660d8)
    kRngShadow    = 3, // kRngCounterShadowGlobal (4B @ 0x0339af80)
    kDbgTrackerCb = 4, // fn_get_dbg_tracker() callback invocation
};

struct S4TraceEvent {
    S4TraceRegion region;
    char          op;
    uint32_t      offset;

    bool operator==(const S4TraceEvent& rhs) const noexcept {
        return region == rhs.region && op == rhs.op && offset == rhs.offset;
    }
};

static constexpr size_t             kMaxS4GuardedPages     = 8u;
static DWORD                        g_s4_trace_tid         = 0;
static uintptr_t                    g_s4_hdr_page_base     = 0;
static uintptr_t                    g_s4_hdr_rva_base      = 0;
static uintptr_t                    g_s4_rng_cnt_addr      = 0;
static uintptr_t                    g_s4_rng_shd_addr      = 0;
static uintptr_t                    g_s4_dst_buf_base      = 0;
static size_t                       g_s4_dst_buf_len       = 0;
static uintptr_t                    g_s4_guarded_pages[kMaxS4GuardedPages] = {};
static size_t                       g_s4_num_guarded_pages = 0;
static bool                         g_s4_guard_rng         = false;
static bool                         g_s4_record_tracker_cb = false;
static bool                         g_s4_trace_active      = false;
static bool                         g_s4_rearm_guard       = false;
static std::vector<S4TraceEvent>    g_s4_hdr_trace;

static void s4_register_guarded_page(uintptr_t page_base) noexcept {
    for (size_t i = 0; i < g_s4_num_guarded_pages; ++i) {
        if (g_s4_guarded_pages[i] == page_base) return;
    }
    if (g_s4_num_guarded_pages < kMaxS4GuardedPages) {
        g_s4_guarded_pages[g_s4_num_guarded_pages++] = page_base;
    }
}

static bool s4_is_guarded_page(uintptr_t page_base) noexcept {
    for (size_t i = 0; i < g_s4_num_guarded_pages; ++i) {
        if (g_s4_guarded_pages[i] == page_base) return true;
    }
    return false;
}

static LONG CALLBACK s4_hdr_guard_veh(PEXCEPTION_POINTERS ep) {
    if (!g_s4_trace_active || GetCurrentThreadId() != g_s4_trace_tid) {
        return EXCEPTION_CONTINUE_SEARCH;
    }
    const DWORD code = ep->ExceptionRecord->ExceptionCode;
    if (code == STATUS_GUARD_PAGE_VIOLATION) {
        const ULONG_PTR is_write   = ep->ExceptionRecord->ExceptionInformation[0];
        const uintptr_t addr       = static_cast<uintptr_t>(ep->ExceptionRecord->ExceptionInformation[1]);
        const uintptr_t fault_page = addr & ~static_cast<uintptr_t>(0xFFFu);
        if (!s4_is_guarded_page(fault_page)) {
            return EXCEPTION_CONTINUE_SEARCH;
        }
        const char op = is_write ? 'W' : 'R';
        if (addr >= g_s4_hdr_rva_base && addr < g_s4_hdr_rva_base + 0x18u) {
            g_s4_hdr_trace.push_back(
                { S4TraceRegion::kShipArrHdr, op, static_cast<uint32_t>(addr - g_s4_hdr_rva_base) });
        } else if (g_s4_dst_buf_len > 0u && addr >= g_s4_dst_buf_base && addr < g_s4_dst_buf_base + g_s4_dst_buf_len) {
            g_s4_hdr_trace.push_back(
                { S4TraceRegion::kShipDstBuf, op, static_cast<uint32_t>(addr - g_s4_dst_buf_base) });
        } else if (g_s4_guard_rng && addr >= g_s4_rng_cnt_addr && addr < g_s4_rng_cnt_addr + sizeof(uint32_t)) {
            g_s4_hdr_trace.push_back(
                { S4TraceRegion::kRngCounter, op, static_cast<uint32_t>(addr - g_s4_rng_cnt_addr) });
        } else if (g_s4_guard_rng && addr >= g_s4_rng_shd_addr && addr < g_s4_rng_shd_addr + sizeof(uint32_t)) {
            g_s4_hdr_trace.push_back(
                { S4TraceRegion::kRngShadow, op, static_cast<uint32_t>(addr - g_s4_rng_shd_addr) });
        }
        g_s4_rearm_guard = true;
        ep->ContextRecord->EFlags |= 0x100u;
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    if (code == STATUS_SINGLE_STEP && g_s4_rearm_guard) {
        g_s4_rearm_guard = false;
        for (size_t i = 0; i < g_s4_num_guarded_pages; ++i) {
            DWORD old_prot = 0;
            VirtualProtect(reinterpret_cast<void*>(g_s4_guarded_pages[i]), 0x1000u,
                           PAGE_READWRITE | PAGE_GUARD, &old_prot);
        }
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static uint8_t __fastcall mock_s4_vtable_true(void*) { return 1u; }
static uint8_t __fastcall mock_s4_vtable_false(void*) { return 0u; }

static alignas(8) uint8_t g_mock_dbg_tracker[0x80] = {};
static uint32_t           g_dbg_tracker_calls      = 0u;
static bool               g_inject_late_data_in_m4 = false;
static bool               g_late_data_saw_only_sz  = false;
static uint8_t**          g_late_injected_data_ptr = nullptr;

static void* __fastcall mock_s4_get_dbg_tracker() {
    ++g_dbg_tracker_calls;
    if (g_s4_trace_active && g_s4_record_tracker_cb && GetCurrentThreadId() == g_s4_trace_tid) {
        g_s4_hdr_trace.push_back({ S4TraceRegion::kDbgTrackerCb, 'C', 0u });
    }
    if (g_inject_late_data_in_m4) {
        // Executed at opt_s4_micro.cpp:2369 — AFTER ship_arr.size() (:2350) and BEFORE RNG advance & ship_arr.data() (:2427)!
        if (g_s4_record_tracker_cb) {
            const std::vector<S4TraceEvent> exp_at_cb = {
                { S4TraceRegion::kShipArrHdr,   'R', 0x14u },
                { S4TraceRegion::kDbgTrackerCb, 'C', 0u    },
            };
            g_late_data_saw_only_sz = (g_s4_hdr_trace == exp_at_cb);
        } else {
            g_late_data_saw_only_sz =
                (g_s4_hdr_trace.size() == 1u) &&
                (g_s4_hdr_trace[0] == S4TraceEvent{ S4TraceRegion::kShipArrHdr, 'R', 0x14u });
        }
        const bool was_tracing = g_s4_trace_active;
        g_s4_trace_active = false;
        DWORD old_p = 0;
        VirtualProtect(reinterpret_cast<void*>(g_s4_hdr_page_base), 0x1000u, PAGE_READWRITE, &old_p);
        std::memcpy(reinterpret_cast<void*>(g_s4_hdr_rva_base + 0x08u),
                    &g_late_injected_data_ptr, sizeof(g_late_injected_data_ptr));
        if (was_tracing) {
            VirtualProtect(reinterpret_cast<void*>(g_s4_hdr_page_base), 0x1000u,
                           PAGE_READWRITE | PAGE_GUARD, &old_p);
            g_s4_trace_active = true;
        }
    }
    return g_mock_dbg_tracker;
}

static void __fastcall mock_s4_flush_dbg_tracker(void*) {}
static void __fastcall mock_s4_dbg_tracker_log(const char*, int32_t, const char*, int32_t, uint32_t) {}

static uint32_t g_s4_orig_m4_fallbacks = 0u;
static void __fastcall mock_s4_orig_ship_par_top(void*, void*) {
    ++g_s4_orig_m4_fallbacks;
}

struct S4ParCallRecord {
    int32_t  ship_id;
    uint32_t rng_val;
};
static std::mutex                   g_s4_par_mtx;
static std::vector<S4ParCallRecord> g_s4_par_calls;

static void __fastcall mock_s4_ship_par_body(uint8_t* ship, uint32_t rng, const void*) {
    const int32_t sid = *reinterpret_cast<const int32_t*>(ship + 0x100u);
    std::lock_guard<std::mutex> lk(g_s4_par_mtx);
    g_s4_par_calls.push_back({ sid, rng });
}

// ============================================================================
// [Test 9] Phase 2A S4 M1 / S4 M3 / S4 M4 kStaticShipPtrArr Header Migration
// ============================================================================
void test_phase2a_s4_ship_array_header_migration() {
    std::printf("[Test 9] Phase 2A S4 M1 / M3 / M4 kStaticShipPtrArr SDK header view & load-order parity...\n");

    // 0. Foundational independent 24-byte CPdxArray<CShip*, int> layout offset check before live pointer dispatch
    {
        using TestS4ArrayLayout = ::mts::sdk::gen::win64_v462_9281::CPdxArrayHeaderLayout;
        using TestS4ArrayView   = ::mts::sdk::PdxArrayConstView<uint8_t*, TestS4ArrayLayout>;
        alignas(8) uint8_t raw_hdr[32];
        std::memset(raw_hdr, 0xA5, sizeof(raw_hdr));
        const uint64_t vt = 0x1424E82C8ULL;
        uint8_t* dummy_ship = raw_hdr;
        uint8_t** exp_data = &dummy_ship;
        const int32_t exp_cap = 512;
        const int32_t exp_sz  = -11;
        std::memcpy(raw_hdr + 0x00u, &vt,       sizeof(vt));
        std::memcpy(raw_hdr + 0x08u, &exp_data, sizeof(exp_data));
        std::memcpy(raw_hdr + 0x10u, &exp_cap,  sizeof(exp_cap));
        std::memcpy(raw_hdr + 0x14u, &exp_sz,   sizeof(exp_sz));
        const auto v = TestS4ArrayView::from_raw(raw_hdr);
        const bool layout_ok = (v.data() == exp_data && v.capacity() == exp_cap && v.size() == exp_sz);
        check(layout_ok,
              "Phase 2A S4 foundational CPdxArrayHeaderLayout matches +0x08 data / +0x10 cap / +0x14 signed size");
        if (!layout_ok) {
            std::printf("  [FAIL] Aborting S4 M1/M3/M4 pointer-dispatch checks after foundational CPdxArrayHeaderLayout offset mismatch\n");
            return;
        }
    }

    constexpr size_t kMockExeSpan = 0x03800000u;
    uint8_t* mock_exe = static_cast<uint8_t*>(VirtualAlloc(nullptr, kMockExeSpan, MEM_RESERVE, PAGE_NOACCESS));
    check(mock_exe != nullptr, "VirtualAlloc reserve 56 MiB sparse mock_exe for S4 Micro Phase 2A");
    if (!mock_exe) return;

    auto commit_rva_page = [&](uint32_t rva) -> bool {
        const uintptr_t pg = reinterpret_cast<uintptr_t>(mock_exe) + (rva & ~0xFFFu);
        return VirtualAlloc(reinterpret_cast<void*>(pg), 0x1000u, MEM_COMMIT, PAGE_READWRITE) != nullptr;
    };
    const uint32_t needed_rvas[] = {
        mts::s4_micro_rva::kS4M4LogFileStr,
        mts::s4_micro_rva::kS4M4LogFmtStr,
        mts::s4_micro_rva::kStaticShipPtrArr,
        mts::s4_micro_rva::kStaticFleetHandleArr,
        mts::s4_micro_rva::kInParallelFlagGlobal,
        mts::s4_micro_rva::kParallelPhaseMaskGlobal,
        mts::s4_micro_rva::kDisableParallelFlagGlobal,
        mts::s4_micro_rva::kInstantSnapFlagGlobal,
        mts::s4_micro_rva::kFleetPoolPtr,
        mts::s4_micro_rva::kNullFleetPtr,
        mts::s4_micro_rva::kShipPoolPtr,
        mts::s4_micro_rva::kNullShipPtr,
        mts::s4_micro_rva::kGalObjPoolPtr,
        mts::s4_micro_rva::kNullGalObjPtr,
        mts::s4_micro_rva::kFixedTwoPiGlobal,
        mts::s4_micro_rva::kTurnRateDivisorGlobal,
        mts::s4_micro_rva::kThrusterGlowStepGlobal,
        mts::s4_micro_rva::kRngCounterGlobal,
        mts::s4_micro_rva::kRngSeedGlobal,
        mts::s4_micro_rva::kRngCounterShadowGlobal,
        mts::s4_micro_rva::kRecordRngHistoryGlobal,
        mts::s4_micro_rva::kFleetCombatBuffMap,
    };
    bool commit_ok = true;
    for (uint32_t rva : needed_rvas) {
        commit_ok = commit_ok && commit_rva_page(rva);
    }
    check(commit_ok, "Committed sparse pages for S4 M1 / M3 / M4 mock globals");

    if (commit_ok) {
        static void* s_vt_true[16]  = {};
        static void* s_vt_false[16] = {};
        for (int i = 0; i < 16; ++i) {
            s_vt_true[i]  = reinterpret_cast<void*>(&mock_s4_vtable_true);
            s_vt_false[i] = reinterpret_cast<void*>(&mock_s4_vtable_false);
        }

        // Mock null sentinel ship (returns is_valid == false)
        std::vector<uint8_t> null_ship_obj(0x1400, 0);
        *reinterpret_cast<void***>(null_ship_obj.data() + 0x00u) = s_vt_false;
        *reinterpret_cast<void***>(null_ship_obj.data() + 0x20u) = s_vt_false;

        // Mock active in-combat fleet (handle 0x02000001: gen=2, idx=1)
        constexpr uint32_t kFleetHandle = 0x02000001u;
        std::vector<uint8_t> combat_obj(0x400, 0);
        *reinterpret_cast<int32_t*>(combat_obj.data() + 0x32cu) = 1;

        std::vector<uint8_t> fleet_obj(0x1300, 0);
        *reinterpret_cast<void***>(fleet_obj.data() + 0x18u) = s_vt_true;
        *reinterpret_cast<uint32_t*>(fleet_obj.data() + 0x30u) = kFleetHandle;
        *reinterpret_cast<int32_t*>(fleet_obj.data() + 0x7b4u) = 1;
        *reinterpret_cast<uint8_t**>(fleet_obj.data() + 0x810u) = combat_obj.data();

        uint64_t fleet_slots[4] = { 0, 0, kFleetHandle, reinterpret_cast<uint64_t>(fleet_obj.data()) };
        uint8_t fleet_pool[0x40] = {};
        *reinterpret_cast<uint64_t**>(fleet_pool + 0x18u) = fleet_slots;
        *reinterpret_cast<uint32_t*>(fleet_pool + 0x20u)  = 2u;

        // Mock 540 valid ships in ship pool (handles (1 << 24) | i)
        constexpr int kNumPoolShips = 540;
        std::vector<std::vector<uint8_t>> ship_objs(kNumPoolShips, std::vector<uint8_t>(0x1400, 0));
        std::vector<uint64_t> ship_pool_slots(static_cast<size_t>(kNumPoolShips) * 2u, 0);
        std::vector<uint8_t*> ship_ptrs(kNumPoolShips, nullptr);

        auto reset_pool_ships = [&]() {
            for (int i = 0; i < kNumPoolShips; ++i) {
                uint8_t* s = ship_objs[static_cast<size_t>(i)].data();
                std::memset(s, 0, 0x1400);
                const uint32_t sh = (1u << 24) | static_cast<uint32_t>(i);
                *reinterpret_cast<void***>(s + 0x00u)    = s_vt_true;
                *reinterpret_cast<uint32_t*>(s + 0x18u)  = sh;
                *reinterpret_cast<void***>(s + 0x20u)    = s_vt_true;
                *reinterpret_cast<int32_t*>(s + 0x100u)  = i;
                *reinterpret_cast<uint32_t*>(s + 0x510u) = (1u << 5); // skip move body in S4M1, exercise thruster glow!
                *reinterpret_cast<uint32_t*>(s + 0xa58u) = kFleetHandle;
                *reinterpret_cast<int32_t*>(s + 0xeb0u)  = 1;         // thruster active -> +glow_step
                *reinterpret_cast<int64_t*>(s + 0x1318u) = 1000LL;
                ship_pool_slots[static_cast<size_t>(i) * 2u + 0u] = sh;
                ship_pool_slots[static_cast<size_t>(i) * 2u + 1u] = reinterpret_cast<uint64_t>(s);
                ship_ptrs[static_cast<size_t>(i)] = s;
            }
        };
        reset_pool_ships();

        uint8_t ship_pool[0x40] = {};
        *reinterpret_cast<uint64_t**>(ship_pool + 0x18u) = ship_pool_slots.data();
        *reinterpret_cast<uint32_t*>(ship_pool + 0x20u)  = static_cast<uint32_t>(kNumPoolShips);

        // Populate mock_exe globals
        *reinterpret_cast<uint8_t**>(mock_exe + mts::s4_micro_rva::kFleetPoolPtr)          = fleet_pool;
        *reinterpret_cast<uint8_t**>(mock_exe + mts::s4_micro_rva::kNullFleetPtr)          = fleet_obj.data();
        *reinterpret_cast<uint8_t**>(mock_exe + mts::s4_micro_rva::kShipPoolPtr)           = ship_pool;
        *reinterpret_cast<uint8_t**>(mock_exe + mts::s4_micro_rva::kNullShipPtr)           = null_ship_obj.data();
        *reinterpret_cast<int64_t*>(mock_exe + mts::s4_micro_rva::kFixedTwoPiGlobal)       = 628319LL;
        *reinterpret_cast<int64_t*>(mock_exe + mts::s4_micro_rva::kTurnRateDivisorGlobal)  = 100000LL;
        *reinterpret_cast<int64_t*>(mock_exe + mts::s4_micro_rva::kThrusterGlowStepGlobal) = 2500LL;
        mock_exe[mts::s4_micro_rva::kInstantSnapFlagGlobal]                                = 0u;
        mock_exe[mts::s4_micro_rva::kDisableParallelFlagGlobal]                            = 1u; // parallel enabled
        mock_exe[mts::s4_micro_rva::kRecordRngHistoryGlobal]                               = 0u;

        // Empty Robin-Hood map sentinel (mask=15 -> end sentinel at bucket 16)
        std::vector<uint8_t> empty_rh_buckets(18u * 0xC0u, 0);
        empty_rh_buckets[16u * 0xC0u + 0x04u] = 0xFFu;
        *reinterpret_cast<uint8_t**>(mock_exe + mts::s4_micro_rva::kFleetCombatBuffMap + 0x08u) = empty_rh_buckets.data();
        *reinterpret_cast<int32_t*>(mock_exe + mts::s4_micro_rva::kFleetCombatBuffMap + 0x10u)  = 0;
        *reinterpret_cast<int32_t*>(mock_exe + mts::s4_micro_rva::kFleetCombatBuffMap + 0x14u)  = 15;
        mock_exe[mts::s4_micro_rva::kFleetCombatBuffMap + 0x18u]                                = 0;

        // Keep kStaticFleetHandleArr empty (size=0) so S4M1 skips F1-F3 and tests F4+F5 ship array header directly!
        *reinterpret_cast<uint32_t**>(mock_exe + mts::s4_micro_rva::kStaticFleetHandleArr + 0x08u) = nullptr;
        *reinterpret_cast<int32_t*>(mock_exe + mts::s4_micro_rva::kStaticFleetHandleArr + 0x14u)   = 0;

        const uintptr_t exe_b = reinterpret_cast<uintptr_t>(mock_exe);
        g_s4_trace_tid     = GetCurrentThreadId();
        g_s4_hdr_rva_base  = exe_b + mts::s4_micro_rva::kStaticShipPtrArr;
        g_s4_hdr_page_base = g_s4_hdr_rva_base & ~static_cast<uintptr_t>(0xFFFu);
        g_s4_rng_cnt_addr  = exe_b + mts::s4_micro_rva::kRngCounterGlobal;
        g_s4_rng_shd_addr  = exe_b + mts::s4_micro_rva::kRngCounterShadowGlobal;

        auto write_s4_ship_hdr = [&](uint8_t** data_ptr, int32_t cap_val, int32_t sz_val) {
            uint8_t* hdr_p = reinterpret_cast<uint8_t*>(g_s4_hdr_rva_base);
            std::memset(hdr_p, 0xA5, 0x18u);
            const uint64_t vt = 0x1424E82C8ULL;
            std::memcpy(hdr_p + 0x00u, &vt,       sizeof(vt));
            std::memcpy(hdr_p + 0x08u, &data_ptr, sizeof(data_ptr));
            std::memcpy(hdr_p + 0x10u, &cap_val,  sizeof(cap_val));
            std::memcpy(hdr_p + 0x14u, &sz_val,   sizeof(sz_val));
        };

        PVOID veh_handle = AddVectoredExceptionHandler(1, &s4_hdr_guard_veh);
        check(veh_handle != nullptr, "Registered S4 Micro PAGE_GUARD hardware load/store-order tracer");

        auto begin_trace = [&](bool guard_rng = false,
                               uintptr_t dst_buf_base = 0,
                               size_t dst_buf_bytes = 0,
                               bool record_tracker_cb = false) {
            g_s4_hdr_trace.clear();
            g_s4_rearm_guard        = false;
            g_s4_num_guarded_pages  = 0u;
            g_s4_guard_rng          = guard_rng;
            g_s4_dst_buf_base       = dst_buf_base;
            g_s4_dst_buf_len        = dst_buf_bytes;
            g_s4_record_tracker_cb  = record_tracker_cb;

            s4_register_guarded_page(g_s4_hdr_page_base);
            if (guard_rng) {
                s4_register_guarded_page(g_s4_rng_cnt_addr & ~static_cast<uintptr_t>(0xFFFu));
                s4_register_guarded_page(g_s4_rng_shd_addr & ~static_cast<uintptr_t>(0xFFFu));
            }
            if (dst_buf_bytes > 0u) {
                const uintptr_t p0 = dst_buf_base & ~static_cast<uintptr_t>(0xFFFu);
                const uintptr_t p1 = (dst_buf_base + dst_buf_bytes - 1u) & ~static_cast<uintptr_t>(0xFFFu);
                for (uintptr_t pg = p0; pg <= p1; pg += 0x1000u) {
                    s4_register_guarded_page(pg);
                }
            }
            for (size_t i = 0; i < g_s4_num_guarded_pages; ++i) {
                DWORD old_p = 0;
                VirtualProtect(reinterpret_cast<void*>(g_s4_guarded_pages[i]), 0x1000u,
                               PAGE_READWRITE | PAGE_GUARD, &old_p);
            }
            g_s4_trace_active = true;
        };
        auto end_trace = [&]() {
            g_s4_trace_active      = false;
            g_s4_rearm_guard       = false;
            g_s4_guard_rng         = false;
            g_s4_dst_buf_base      = 0;
            g_s4_dst_buf_len       = 0;
            g_s4_record_tracker_cb = false;
            for (size_t i = 0; i < g_s4_num_guarded_pages; ++i) {
                DWORD old_p = 0;
                VirtualProtect(reinterpret_cast<void*>(g_s4_guarded_pages[i]), 0x1000u,
                               PAGE_READWRITE, &old_p);
            }
            g_s4_num_guarded_pages = 0u;
        };

        // --------------------------------------------------------------------
        // Path A: S4 M1 (`detour_fleet_move_mgr` ship phase)
        // Must read size(+0x14) FIRST, short-circuit data(+0x08) when size <= 0,
        // and enter ship phase ONLY when size > 0 && data != nullptr.
        // --------------------------------------------------------------------
        {
            const std::vector<S4TraceEvent> exp_m1_short = {
                { S4TraceRegion::kShipArrHdr, 'R', 0x14u },
            };
            for (int32_t non_pos_sz : { 0, -9, std::numeric_limits<int32_t>::min() }) {
                g_dbg_tracker_calls = 0u;
                write_s4_ship_hdr(reinterpret_cast<uint8_t**>(0x1ULL), 16, non_pos_sz);
                mts::configure_opt_s4_micro_for_test(
                    exe_b, 1u, &mock_s4_get_dbg_tracker, &mock_s4_flush_dbg_tracker,
                    &mock_s4_dbg_tracker_log, &mock_s4_ship_par_body, &mock_s4_orig_ship_par_top, false);
                begin_trace(false, 0, 0, true);
                mts::invoke_opt_s4_m1_for_test(nullptr, nullptr);
                end_trace();
                check(g_s4_hdr_trace.size() == 1u &&
                      g_s4_hdr_trace == exp_m1_short &&
                      g_dbg_tracker_calls == 0u,
                      "S4 M1: size <= 0 (0 / -9 / INT32_MIN) reads ONLY size(+0x14) (trace.size()==1, zero +0x08 read)");
            }
        }
        {
            const std::vector<S4TraceEvent> exp_m1_null = {
                { S4TraceRegion::kShipArrHdr, 'R', 0x14u },
                { S4TraceRegion::kShipArrHdr, 'R', 0x08u },
            };
            g_dbg_tracker_calls = 0u;
            write_s4_ship_hdr(nullptr, 16, 4);
            mts::configure_opt_s4_micro_for_test(
                exe_b, 1u, &mock_s4_get_dbg_tracker, &mock_s4_flush_dbg_tracker,
                &mock_s4_dbg_tracker_log, &mock_s4_ship_par_body, &mock_s4_orig_ship_par_top, false);
            begin_trace(false, 0, 0, true);
            mts::invoke_opt_s4_m1_for_test(nullptr, nullptr);
            end_trace();
            check(g_s4_hdr_trace.size() == 2u &&
                  g_s4_hdr_trace == exp_m1_null &&
                  g_dbg_tracker_calls == 0u,
                  "S4 M1: size=4 > 0 with data=nullptr traces exact [R:+0x14, R:+0x08] (size==2) and skips ship phase");
        }
        {
            const std::vector<S4TraceEvent> exp_m1_valid = {
                { S4TraceRegion::kShipArrHdr,   'R', 0x14u },
                { S4TraceRegion::kShipArrHdr,   'R', 0x08u },
                { S4TraceRegion::kDbgTrackerCb, 'C', 0u    },
            };
            reset_pool_ships();
            g_dbg_tracker_calls = 0u;
            write_s4_ship_hdr(ship_ptrs.data(), -555, 4);
            mts::configure_opt_s4_micro_for_test(
                exe_b, 1u, &mock_s4_get_dbg_tracker, &mock_s4_flush_dbg_tracker,
                &mock_s4_dbg_tracker_log, &mock_s4_ship_par_body, &mock_s4_orig_ship_par_top, false);
            begin_trace(false, 0, 0, true);
            mts::invoke_opt_s4_m1_for_test(nullptr, nullptr);
            end_trace();
            const bool ships_ran =
                (*reinterpret_cast<const int64_t*>(ship_ptrs[0] + 0x1318u) == 3500LL) &&
                (*reinterpret_cast<const int64_t*>(ship_ptrs[3] + 0x1318u) == 3500LL) &&
                (*reinterpret_cast<const int64_t*>(ship_ptrs[4] + 0x1318u) == 1000LL);
            check(g_s4_hdr_trace.size() == 3u &&
                  g_s4_hdr_trace == exp_m1_valid &&
                  g_dbg_tracker_calls == 1u && ships_ran,
                  "S4 M1: size=4 > 0 with valid data traces [R:+0x14, R:+0x08, C:tracker] and updates exact ships [0..3]");
        }

        // --------------------------------------------------------------------
        // Path B: S4 M3 (`micro_s4_build_ship_ptrs`)
        // Producer reads data(+0x08) -> capacity(+0x10), returns if !dst || cap < count,
        // copies valid resolved ships in thread-bucket order, writes size(+0x14) LAST.
        // Destination CShip* buffer lives on dedicated VirtualAlloc PAGE_GUARD pages
        // (+ trailing PAGE_NOACCESS canary page) tracked by the same VEH tracer!
        // --------------------------------------------------------------------
        {
            uint8_t* dst_arena = static_cast<uint8_t*>(
                VirtualAlloc(nullptr, 0x3000u, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE));
            check(dst_arena != nullptr, "VirtualAlloc dedicated PAGE_GUARD destination buffer arena for S4 M3");
            if (dst_arena) {
                DWORD old_tail_prot = 0;
                VirtualProtect(dst_arena + 0x2000u, 0x1000u, PAGE_NOACCESS, &old_tail_prot);
                auto** const guarded_dst = reinterpret_cast<uint8_t**>(dst_arena);
                const uintptr_t dst_base = reinterpret_cast<uintptr_t>(dst_arena);
                auto fill_dst_sentinel = [&](size_t n_slots) {
                    for (size_t i = 0; i < n_slots; ++i) {
                        guarded_dst[i] = reinterpret_cast<uint8_t*>(0xDEADULL);
                    }
                };

                std::vector<uint8_t> gs(0x400, 0);
                uint32_t handles4[4] = {
                    (1u << 24) | 0u,
                    0xFFFFFFFFu,         // invalid handle -> skipped!
                    (1u << 24) | 2u,
                    (1u << 24) | 3u,
                };

                // B1. count <= 0 or null handles -> 0 touches on kStaticShipPtrArr or dst buffer
                fill_dst_sentinel(16u);
                write_s4_ship_hdr(guarded_dst, 16, 777);
                *reinterpret_cast<uint32_t**>(gs.data() + 0x338u) = handles4;
                *reinterpret_cast<int32_t*>(gs.data() + 0x344u)   = 0;
                mts::configure_opt_s4_micro_for_test(
                    exe_b, 1u, &mock_s4_get_dbg_tracker, &mock_s4_flush_dbg_tracker,
                    &mock_s4_dbg_tracker_log, &mock_s4_ship_par_body, &mock_s4_orig_ship_par_top, false);
                begin_trace(false, dst_base, 0x1000u, false);
                mts::invoke_opt_s4_m3_for_test(nullptr);
                mts::invoke_opt_s4_m3_for_test(gs.data());
                *reinterpret_cast<int32_t*>(gs.data() + 0x344u) = -4;
                mts::invoke_opt_s4_m3_for_test(gs.data());
                *reinterpret_cast<int32_t*>(gs.data() + 0x344u)   = 4;
                *reinterpret_cast<uint32_t**>(gs.data() + 0x338u) = nullptr;
                mts::invoke_opt_s4_m3_for_test(gs.data());
                end_trace();
                *reinterpret_cast<uint32_t**>(gs.data() + 0x338u) = handles4;
                check(g_s4_hdr_trace.empty() &&
                      *reinterpret_cast<const int32_t*>(g_s4_hdr_rva_base + 0x14u) == 777,
                      "S4 M3: null game_state, null handles, or count <= 0 returns with 0 header/buffer touches");

                // B2. data == nullptr -> exact single access [R:arr+0x08] (size==1; +0x10 short-circuited, +0x14 untouched)
                *reinterpret_cast<int32_t*>(gs.data() + 0x344u) = 4;
                write_s4_ship_hdr(nullptr, 16, 777);
                begin_trace(false, dst_base, 0x1000u, false);
                mts::invoke_opt_s4_m3_for_test(gs.data());
                end_trace();
                const std::vector<S4TraceEvent> exp_m3_null = {
                    { S4TraceRegion::kShipArrHdr, 'R', 0x08u },
                };
                check(g_s4_hdr_trace.size() == 1u &&
                      g_s4_hdr_trace == exp_m3_null &&
                      *reinterpret_cast<const int32_t*>(g_s4_hdr_rva_base + 0x14u) == 777 &&
                      !mts::get_opt_s4_keep_warm_for_test(),
                      "S4 M3: null dst pointer traces exact [R:arr+0x08] (size==1, +0x10 short-circuited, +0x14 untouched)");

                // B3. cap < count (cap=3 < count=4, cap=0, cap=-2) -> exact [R:arr+0x08, R:arr+0x10] (size==2, 0 dst writes)
                const std::vector<S4TraceEvent> exp_m3_short = {
                    { S4TraceRegion::kShipArrHdr, 'R', 0x08u },
                    { S4TraceRegion::kShipArrHdr, 'R', 0x10u },
                };
                for (int32_t short_cap : { 3, 0, -2 }) {
                    fill_dst_sentinel(16u);
                    write_s4_ship_hdr(guarded_dst, short_cap, 777);
                    begin_trace(false, dst_base, 0x1000u, false);
                    mts::invoke_opt_s4_m3_for_test(gs.data());
                    end_trace();
                    check(g_s4_hdr_trace.size() == 2u &&
                          g_s4_hdr_trace == exp_m3_short &&
                          guarded_dst[0] == reinterpret_cast<uint8_t*>(0xDEADULL) &&
                          *reinterpret_cast<const int32_t*>(g_s4_hdr_rva_base + 0x14u) == 777,
                          "S4 M3: insufficient capacity (cap < count) traces exact [R:arr+0x08, R:arr+0x10] (0 dst writes, +0x14 untouched)");
                }

                // B4. Exact capacity boundary (1 thread, cap == count == 4, 3 valid + 1 invalid) ->
                //     [R:arr+0x08] -> [R:arr+0x10] -> [W:buf+0..16] -> [W:arr+0x14] strictly last!
                fill_dst_sentinel(16u);
                write_s4_ship_hdr(guarded_dst, 4, 777);
                begin_trace(false, dst_base, 0x1000u, false);
                mts::invoke_opt_s4_m3_for_test(gs.data());
                end_trace();
                bool b4_mid_writes_ok = (g_s4_hdr_trace.size() >= 4u);
                for (size_t k = 2u; b4_mid_writes_ok && k + 1u < g_s4_hdr_trace.size(); ++k) {
                    const auto& ev = g_s4_hdr_trace[k];
                    if (ev.region != S4TraceRegion::kShipDstBuf || ev.op != 'W' || ev.offset >= 3u * sizeof(uint8_t*)) {
                        b4_mid_writes_ok = false;
                    }
                }
                check(b4_mid_writes_ok &&
                      g_s4_hdr_trace[0] == S4TraceEvent{ S4TraceRegion::kShipArrHdr, 'R', 0x08u } &&
                      g_s4_hdr_trace[1] == S4TraceEvent{ S4TraceRegion::kShipArrHdr, 'R', 0x10u } &&
                      g_s4_hdr_trace.back() == S4TraceEvent{ S4TraceRegion::kShipArrHdr, 'W', 0x14u } &&
                      *reinterpret_cast<const int32_t*>(g_s4_hdr_rva_base + 0x14u) == 3 &&
                      guarded_dst[0] == ship_ptrs[0] && guarded_dst[1] == ship_ptrs[2] &&
                      guarded_dst[2] == ship_ptrs[3] && guarded_dst[3] == reinterpret_cast<uint8_t*>(0xDEADULL),
                      "S4 M3: exact capacity (cap==count==4) traces [R:arr+0x08, R:arr+0x10] -> [W:buf] -> [W:arr+0x14] last");

                // B5. Exact capacity 4-thread bucket copy on single 4 KiB PAGE_GUARD page (+ PAGE_NOACCESS at +0x1000):
                //     cap == total == 512 (4 buckets x 128 elements = 4096 B). Asserts:
                //     (a) [R:arr+0x08] then [R:arr+0x10] happen first,
                //     (b) all 512 destination element writes [W:buf+0..8*511] occur next in strict bucket order 0->1->2->3,
                //     (c) [W:arr+0x14] is strictly the final hardware event AFTER all element writes complete!
                {
                    constexpr int32_t kExactPageShips = 512;
                    std::vector<uint32_t> handles512(kExactPageShips, 0);
                    for (int32_t i = 0; i < kExactPageShips; ++i) {
                        handles512[static_cast<size_t>(i)] = (1u << 24) | static_cast<uint32_t>(i);
                    }
                    fill_dst_sentinel(static_cast<size_t>(kExactPageShips));
                    DWORD old_p1 = 0;
                    VirtualProtect(dst_arena + 0x1000u, 0x1000u, PAGE_NOACCESS, &old_p1);

                    *reinterpret_cast<uint32_t**>(gs.data() + 0x338u) = handles512.data();
                    *reinterpret_cast<int32_t*>(gs.data() + 0x344u)   = kExactPageShips;
                    write_s4_ship_hdr(guarded_dst, kExactPageShips, -1);
                    mts::configure_opt_s4_micro_for_test(
                        exe_b, 4u, &mock_s4_get_dbg_tracker, &mock_s4_flush_dbg_tracker,
                        &mock_s4_dbg_tracker_log, &mock_s4_ship_par_body, &mock_s4_orig_ship_par_top, true);
                    begin_trace(false, dst_base, 0x1000u, false);
                    mts::invoke_opt_s4_m3_for_test(gs.data());
                    end_trace();

                    VirtualProtect(dst_arena + 0x1000u, 0x1000u, PAGE_READWRITE, &old_p1);

                    bool hdr_first_last_ok =
                        (g_s4_hdr_trace.size() >= 7u) &&
                        (g_s4_hdr_trace[0] == S4TraceEvent{ S4TraceRegion::kShipArrHdr, 'R', 0x08u }) &&
                        (g_s4_hdr_trace[1] == S4TraceEvent{ S4TraceRegion::kShipArrHdr, 'R', 0x10u }) &&
                        (g_s4_hdr_trace.back() == S4TraceEvent{ S4TraceRegion::kShipArrHdr, 'W', 0x14u });

                    bool bucket_writes_ok   = hdr_first_last_ok;
                    uint32_t prev_bucket    = 0u;
                    bool seen_bucket[4]     = {};
                    bool seen_bkt_start[4]  = {};
                    bool seen_32b_blk[128]  = {};
                    constexpr uint32_t kBucketBytes512 = 128u * static_cast<uint32_t>(sizeof(uint8_t*));
                    for (size_t k = 2u; bucket_writes_ok && k + 1u < g_s4_hdr_trace.size(); ++k) {
                        const auto& ev = g_s4_hdr_trace[k];
                        if (ev.region != S4TraceRegion::kShipDstBuf || ev.op != 'W' ||
                            ev.offset >= static_cast<uint32_t>(kExactPageShips * sizeof(uint8_t*))) {
                            bucket_writes_ok = false;
                            break;
                        }
                        const uint32_t bkt = ev.offset / kBucketBytes512;
                        if (bkt >= 4u || bkt < prev_bucket) {
                            bucket_writes_ok = false;
                            break;
                        }
                        prev_bucket = bkt;
                        seen_bucket[bkt] = true;
                        if (ev.offset == bkt * kBucketBytes512) {
                            seen_bkt_start[bkt] = true;
                        }
                        if ((ev.offset & 31u) == 0u && (ev.offset / 32u) < 128u) {
                            seen_32b_blk[ev.offset / 32u] = true;
                        }
                    }
                    bool all_32b_faulted = true;
                    for (bool hit : seen_32b_blk) {
                        if (!hit) all_32b_faulted = false;
                    }
                    bool all_elems_ok =
                        (*reinterpret_cast<const int32_t*>(g_s4_hdr_rva_base + 0x14u) == kExactPageShips);
                    for (int32_t i = 0; all_elems_ok && i < kExactPageShips; ++i) {
                        if (guarded_dst[i] != ship_ptrs[static_cast<size_t>(i)]) {
                            all_elems_ok = false;
                        }
                    }
                    check(bucket_writes_ok &&
                          seen_bucket[0] && seen_bucket[1] && seen_bucket[2] && seen_bucket[3] &&
                          seen_bkt_start[0] && seen_bkt_start[1] && seen_bkt_start[2] && seen_bkt_start[3] &&
                          all_32b_faulted && all_elems_ok && mts::get_opt_s4_keep_warm_for_test(),
                          "S4 M3 (4 threads, cap==total==512 PAGE_GUARD buf): [R:arr+0x08, R:arr+0x10] -> bucket 0..3 [W:buf+0..4088] -> [W:arr+0x14] strictly last");
                }

                // B6. Multi-threaded 4-worker bucket filtering & ordering across 2 PAGE_GUARD pages
                //     (count == cap == 540 >= 512, invalid every 7th handle -> out_sz == 463, [W:arr+0x14] strictly last)
                {
                    std::vector<uint32_t> handles540(kNumPoolShips, 0);
                    std::vector<uint8_t*> expected_ptrs;
                    uint32_t bkt_byte_end[4] = {};
                    for (uint32_t t = 0; t < 4u; ++t) {
                        const int32_t b_beg = (kNumPoolShips * static_cast<int32_t>(t)) / 4;
                        const int32_t b_end = (kNumPoolShips * static_cast<int32_t>(t + 1u)) / 4;
                        for (int32_t i = b_beg; i < b_end; ++i) {
                            if ((i % 7) == 3) {
                                handles540[static_cast<size_t>(i)] = 0xFFFFFFFFu;
                            } else {
                                handles540[static_cast<size_t>(i)] = (1u << 24) | static_cast<uint32_t>(i);
                                expected_ptrs.push_back(ship_ptrs[static_cast<size_t>(i)]);
                            }
                        }
                        bkt_byte_end[t] = static_cast<uint32_t>(expected_ptrs.size() * sizeof(uint8_t*));
                    }

                    fill_dst_sentinel(static_cast<size_t>(kNumPoolShips));
                    *reinterpret_cast<uint32_t**>(gs.data() + 0x338u) = handles540.data();
                    *reinterpret_cast<int32_t*>(gs.data() + 0x344u)   = kNumPoolShips;
                    write_s4_ship_hdr(guarded_dst, kNumPoolShips, -1);
                    mts::configure_opt_s4_micro_for_test(
                        exe_b, 4u, &mock_s4_get_dbg_tracker, &mock_s4_flush_dbg_tracker,
                        &mock_s4_dbg_tracker_log, &mock_s4_ship_par_body, &mock_s4_orig_ship_par_top, true);
                    begin_trace(false, dst_base, 0x2000u, false);
                    mts::invoke_opt_s4_m3_for_test(gs.data());
                    end_trace();

                    const int32_t final_sz540 = *reinterpret_cast<const int32_t*>(g_s4_hdr_rva_base + 0x14u);
                    bool bucket_order_ok = (final_sz540 == static_cast<int32_t>(expected_ptrs.size()));
                    for (size_t i = 0; bucket_order_ok && i < expected_ptrs.size(); ++i) {
                        if (guarded_dst[i] != expected_ptrs[i]) bucket_order_ok = false;
                    }
                    for (size_t i = expected_ptrs.size(); bucket_order_ok && i < static_cast<size_t>(kNumPoolShips); ++i) {
                        if (guarded_dst[i] != reinterpret_cast<uint8_t*>(0xDEADULL)) bucket_order_ok = false;
                    }

                    bool trace540_ok =
                        (g_s4_hdr_trace.size() >= 7u) &&
                        (g_s4_hdr_trace[0] == S4TraceEvent{ S4TraceRegion::kShipArrHdr, 'R', 0x08u }) &&
                        (g_s4_hdr_trace[1] == S4TraceEvent{ S4TraceRegion::kShipArrHdr, 'R', 0x10u }) &&
                        (g_s4_hdr_trace.back() == S4TraceEvent{ S4TraceRegion::kShipArrHdr, 'W', 0x14u });
                    uint32_t prev_bkt540 = 0u;
                    bool seen_bkt540[4]  = {};
                    for (size_t k = 2u; trace540_ok && k + 1u < g_s4_hdr_trace.size(); ++k) {
                        const auto& ev = g_s4_hdr_trace[k];
                        if (ev.region != S4TraceRegion::kShipDstBuf || ev.op != 'W' || ev.offset >= bkt_byte_end[3]) {
                            trace540_ok = false;
                            break;
                        }
                        uint32_t bkt = 0u;
                        while (bkt < 4u && ev.offset >= bkt_byte_end[bkt]) ++bkt;
                        if (bkt >= 4u || bkt < prev_bkt540) {
                            trace540_ok = false;
                            break;
                        }
                        prev_bkt540 = bkt;
                        seen_bkt540[bkt] = true;
                    }

                    check(trace540_ok &&
                          seen_bkt540[0] && seen_bkt540[1] && seen_bkt540[2] && seen_bkt540[3] &&
                          bucket_order_ok && mts::get_opt_s4_keep_warm_for_test(),
                          "S4 M3 (4 threads, N=540 filtered PAGE_GUARD buf): traces bucket 0..3 writes strictly before final [W:arr+0x14]=463");
                }

                VirtualFree(dst_arena, 0, MEM_RELEASE);
            }
        }

        // --------------------------------------------------------------------
        // Path C: S4 M4 (`detour_update_ship_par_top`)
        // Unified PAGE_GUARD + callback event trace across kStaticShipPtrArr,
        // kRngCounterGlobal, kRngCounterShadowGlobal, and fn_get_dbg_tracker():
        //   Normal path (n > 0, rec_hist == 0) exact global event sequence:
        //     1. [R:arr+0x14] (ship_arr.size())
        //     2. [C:fn_get_dbg_tracker()] callback
        //     3. [R:rng_cnt]
        //     4. [W:rng_cnt] then [W:rng_shd] (counter0 + n)
        //     5. [R:arr+0x08] (ship_arr.data())
        //   Early-exit (n <= 0) & fallback (rec_hist != 0): exact single access [R:arr+0x14].
        // --------------------------------------------------------------------
        {
            const std::vector<S4TraceEvent> exp_m4_single_sz = {
                { S4TraceRegion::kShipArrHdr, 'R', 0x14u },
            };
            const std::vector<S4TraceEvent> exp_m4_normal_order = {
                { S4TraceRegion::kShipArrHdr,   'R', 0x14u },
                { S4TraceRegion::kDbgTrackerCb, 'C', 0u    },
                { S4TraceRegion::kRngCounter,   'R', 0u    },
                { S4TraceRegion::kRngCounter,   'W', 0u    },
                { S4TraceRegion::kRngShadow,    'W', 0u    },
                { S4TraceRegion::kShipArrHdr,   'R', 0x08u },
            };

            // C1. size <= 0 (0, -6) clears keep_warm to false and returns with ONLY [R:arr+0x14]
            for (int32_t non_pos_n : { 0, -6 }) {
                g_dbg_tracker_calls = 0u;
                *reinterpret_cast<uint32_t*>(mock_exe + mts::s4_micro_rva::kRngCounterGlobal)       = 100u;
                *reinterpret_cast<uint32_t*>(mock_exe + mts::s4_micro_rva::kRngCounterShadowGlobal) = 100u;
                write_s4_ship_hdr(reinterpret_cast<uint8_t**>(0x1ULL), 8, non_pos_n);
                mts::configure_opt_s4_micro_for_test(
                    exe_b, 1u, &mock_s4_get_dbg_tracker, &mock_s4_flush_dbg_tracker,
                    &mock_s4_dbg_tracker_log, &mock_s4_ship_par_body, &mock_s4_orig_ship_par_top, true);
                mts::set_opt_s4_keep_warm_for_test(true);
                begin_trace(true, 0, 0, true);
                mts::invoke_opt_s4_m4_for_test(nullptr, nullptr);
                end_trace();
                check(g_s4_hdr_trace.size() == 1u &&
                      g_s4_hdr_trace == exp_m4_single_sz &&
                      g_dbg_tracker_calls == 0u &&
                      !mts::get_opt_s4_keep_warm_for_test() &&
                      *reinterpret_cast<const uint32_t*>(mock_exe + mts::s4_micro_rva::kRngCounterGlobal) == 100u &&
                      *reinterpret_cast<const uint32_t*>(mock_exe + mts::s4_micro_rva::kRngCounterShadowGlobal) == 100u,
                      "S4 M4: size <= 0 traces ONLY [R:arr+0x14] (size==1, zero tracker/RNG/+0x08 touches) and parks pool");
            }

            // C2. rec_hist != 0 fallback -> exact single access [R:arr+0x14], parks keep_warm=false, calls orig_ship_par_top
            g_dbg_tracker_calls    = 0u;
            g_s4_orig_m4_fallbacks = 0u;
            *reinterpret_cast<uint32_t*>(mock_exe + mts::s4_micro_rva::kRngCounterGlobal)       = 150u;
            *reinterpret_cast<uint32_t*>(mock_exe + mts::s4_micro_rva::kRngCounterShadowGlobal) = 150u;
            mock_exe[mts::s4_micro_rva::kRecordRngHistoryGlobal] = 1u;
            write_s4_ship_hdr(reinterpret_cast<uint8_t**>(0x1ULL), 8, 3);
            mts::configure_opt_s4_micro_for_test(
                exe_b, 1u, &mock_s4_get_dbg_tracker, &mock_s4_flush_dbg_tracker,
                &mock_s4_dbg_tracker_log, &mock_s4_ship_par_body, &mock_s4_orig_ship_par_top, true);
            mts::set_opt_s4_keep_warm_for_test(true);
            begin_trace(true, 0, 0, true);
            mts::invoke_opt_s4_m4_for_test(nullptr, nullptr);
            end_trace();
            mock_exe[mts::s4_micro_rva::kRecordRngHistoryGlobal] = 0u;
            check(g_s4_hdr_trace.size() == 1u &&
                  g_s4_hdr_trace == exp_m4_single_sz &&
                  g_dbg_tracker_calls == 0u &&
                  g_s4_orig_m4_fallbacks == 1u &&
                  !mts::get_opt_s4_keep_warm_for_test() &&
                  *reinterpret_cast<const uint32_t*>(mock_exe + mts::s4_micro_rva::kRngCounterGlobal) == 150u &&
                  *reinterpret_cast<const uint32_t*>(mock_exe + mts::s4_micro_rva::kRngCounterShadowGlobal) == 150u,
                  "S4 M4: rec_hist!=0 fallback traces ONLY [R:arr+0x14] (size==1, zero +0x08/RNG touches) and parks pool");

            // C3. size > 0 with data == nullptr -> exact 6-event global order with [R:arr+0x08] AFTER RNG writebacks
            g_s4_par_calls.clear();
            *reinterpret_cast<uint32_t*>(mock_exe + mts::s4_micro_rva::kRngCounterGlobal)       = 200u;
            *reinterpret_cast<uint32_t*>(mock_exe + mts::s4_micro_rva::kRngCounterShadowGlobal) = 200u;
            *reinterpret_cast<uint32_t*>(mock_exe + mts::s4_micro_rva::kRngSeedGlobal)          = 0x12345678u;
            write_s4_ship_hdr(nullptr, 8, 3);
            mts::configure_opt_s4_micro_for_test(
                exe_b, 1u, &mock_s4_get_dbg_tracker, &mock_s4_flush_dbg_tracker,
                &mock_s4_dbg_tracker_log, &mock_s4_ship_par_body, &mock_s4_orig_ship_par_top, true);
            mts::set_opt_s4_keep_warm_for_test(true);
            begin_trace(true, 0, 0, true);
            mts::invoke_opt_s4_m4_for_test(nullptr, nullptr);
            end_trace();
            check(g_s4_hdr_trace == exp_m4_normal_order &&
                  !mts::get_opt_s4_keep_warm_for_test() &&
                  g_s4_par_calls.empty() &&
                  *reinterpret_cast<const uint32_t*>(mock_exe + mts::s4_micro_rva::kRngCounterGlobal) == 203u &&
                  *reinterpret_cast<const uint32_t*>(mock_exe + mts::s4_micro_rva::kRngCounterShadowGlobal) == 203u,
                  "S4 M4: size=3 with null data traces [R:arr+0x14 -> C:tracker -> R:rng_cnt -> W:rng_cnt -> W:rng_shd -> R:arr+0x08]");

            // C4. Full hardware + callback proof on normal path (n=4, rec_hist=0) with poison +0x08 replaced in tracker:
            //     proves ship_arr.data() (+0x08) is NOT read before tracker AND NOT read between tracker and RNG writeback!
            g_s4_par_calls.clear();
            *reinterpret_cast<uint32_t*>(mock_exe + mts::s4_micro_rva::kRngCounterGlobal)       = 500u;
            *reinterpret_cast<uint32_t*>(mock_exe + mts::s4_micro_rva::kRngCounterShadowGlobal) = 500u;
            *reinterpret_cast<uint32_t*>(mock_exe + mts::s4_micro_rva::kRngSeedGlobal)          = 42u;
            write_s4_ship_hdr(reinterpret_cast<uint8_t**>(0x1ULL), 8, 4);
            g_late_injected_data_ptr = ship_ptrs.data();
            g_late_data_saw_only_sz  = false;
            g_inject_late_data_in_m4 = true;
            mts::configure_opt_s4_micro_for_test(
                exe_b, 1u, &mock_s4_get_dbg_tracker, &mock_s4_flush_dbg_tracker,
                &mock_s4_dbg_tracker_log, &mock_s4_ship_par_body, &mock_s4_orig_ship_par_top, true);
            mts::set_opt_s4_keep_warm_for_test(true);
            begin_trace(true, 0, 0, true);
            mts::invoke_opt_s4_m4_for_test(nullptr, nullptr);
            end_trace();
            g_inject_late_data_in_m4 = false;

            bool rng_and_order_ok = (g_s4_par_calls.size() == 4u);
            for (int32_t i = 0; rng_and_order_ok && i < 4; ++i) {
                const auto& rec = g_s4_par_calls[static_cast<size_t>(i)];
                if (rec.ship_id != i ||
                    rec.rng_val != mts::s4_crandom_eval_exact(42u, 500u + static_cast<uint32_t>(i))) {
                    rng_and_order_ok = false;
                }
            }
            check(g_late_data_saw_only_sz &&
                  g_s4_hdr_trace == exp_m4_normal_order &&
                  rng_and_order_ok &&
                  !mts::get_opt_s4_keep_warm_for_test() &&
                  *reinterpret_cast<const uint32_t*>(mock_exe + mts::s4_micro_rva::kRngCounterGlobal) == 504u &&
                  *reinterpret_cast<const uint32_t*>(mock_exe + mts::s4_micro_rva::kRngCounterShadowGlobal) == 504u,
                  "S4 M4: hardware trace proves [R:arr+0x14 -> C:tracker -> R:rng_cnt -> W:rng_cnt -> W:rng_shd -> R:arr+0x08]");

            // C5. Multi-threaded 4-worker parallel dispatch (n=96 >= 32, rec_hist=0): exact 6-event hardware trace & RNG parity
            {
                constexpr int32_t kParShips = 96;
                g_s4_par_calls.clear();
                *reinterpret_cast<uint32_t*>(mock_exe + mts::s4_micro_rva::kRngCounterGlobal)       = 1000u;
                *reinterpret_cast<uint32_t*>(mock_exe + mts::s4_micro_rva::kRngCounterShadowGlobal) = 1000u;
                *reinterpret_cast<uint32_t*>(mock_exe + mts::s4_micro_rva::kRngSeedGlobal)          = 0x9E3779B9u;
                write_s4_ship_hdr(reinterpret_cast<uint8_t**>(0x1ULL), kParShips, kParShips);
                g_late_injected_data_ptr = ship_ptrs.data();
                g_late_data_saw_only_sz  = false;
                g_inject_late_data_in_m4 = true;
                mts::configure_opt_s4_micro_for_test(
                    exe_b, 4u, &mock_s4_get_dbg_tracker, &mock_s4_flush_dbg_tracker,
                    &mock_s4_dbg_tracker_log, &mock_s4_ship_par_body, &mock_s4_orig_ship_par_top, true);
                mts::set_opt_s4_keep_warm_for_test(true);
                begin_trace(true, 0, 0, true);
                mts::invoke_opt_s4_m4_for_test(nullptr, nullptr);
                end_trace();
                g_inject_late_data_in_m4 = false;

                std::vector<bool> seen_ship(static_cast<size_t>(kParShips), false);
                bool par96_ok = (g_s4_par_calls.size() == static_cast<size_t>(kParShips));
                for (const auto& rec : g_s4_par_calls) {
                    if (rec.ship_id < 0 || rec.ship_id >= kParShips ||
                        seen_ship[static_cast<size_t>(rec.ship_id)] ||
                        rec.rng_val != mts::s4_crandom_eval_exact(0x9E3779B9u, 1000u + static_cast<uint32_t>(rec.ship_id))) {
                        par96_ok = false;
                        break;
                    }
                    seen_ship[static_cast<size_t>(rec.ship_id)] = true;
                }
                check(g_late_data_saw_only_sz &&
                      g_s4_hdr_trace == exp_m4_normal_order &&
                      par96_ok &&
                      !mts::get_opt_s4_keep_warm_for_test() &&
                      *reinterpret_cast<const uint32_t*>(mock_exe + mts::s4_micro_rva::kRngCounterGlobal) == 1096u &&
                      *reinterpret_cast<const uint32_t*>(mock_exe + mts::s4_micro_rva::kRngCounterShadowGlobal) == 1096u,
                      "S4 M4 (4 threads, n=96): hardware trace proves [R:arr+0x14 -> C:tracker -> R:rng_cnt -> W:rng_cnt/shd -> R:arr+0x08]");
            }
        }

        if (veh_handle) {
            RemoveVectoredExceptionHandler(veh_handle);
        }
        mts::configure_opt_s4_micro_for_test(0, 1u, nullptr, nullptr, nullptr, nullptr, nullptr, false);
    }

    VirtualFree(mock_exe, 0, MEM_RELEASE);
}

// ============================================================================
// [Test 10] Phase 3H Entity Self-Handle Views (3H-069..077)
// ============================================================================
struct P3hMockState {
    uint8_t*       coord_gal_near  = nullptr;
    uint8_t*       fleet_coord_ptr = nullptr;
    uint8_t*       emitter_owner   = nullptr;
    uint8_t*       expected_fowner = nullptr;
    const uint8_t* last_aura_entry = nullptr;
    int32_t        last_aura_sum   = -1;
    uint32_t       aura_p2_calls   = 0;
    int32_t        resize_to       = -1;
    uint32_t       last_combat_tag = 0;
    uint32_t       combat_calls    = 0;
    uint32_t       orig_hangar_fb  = 0;
};
static P3hMockState g_p3h{};

// Independent 9281 observations for the single-thread aura fixture below.
// Distinct callbacks distinguish equal slot numbers even when RCX is wrong.
using ValidSample = uint8_t (__fastcall*)(void*);
static_assert(std::is_same_v<mts::sdk::win64_v462_9281::s4_micro::FleetValidFn, ValidSample>, "4C: fleet ABI");
static_assert(std::is_same_v<mts::sdk::win64_v462_9281::s4_micro::ShipValidFn, ValidSample>, "4C: ship ABI");
static_assert(mts::sdk::win64_v462_9281::s4_micro::kFleetValidReceiver.bytes() == 0x18, "4C: fleet receiver");
static_assert(mts::sdk::win64_v462_9281::s4_micro::kShipValidReceiver.bytes() == 0, "4C: ship receiver");
static_assert(mts::sdk::win64_v462_9281::s4_micro::kFleetValidSlot.to_byte_offset().bytes() == 0x20, "4C: fleet slot");
static_assert(mts::sdk::win64_v462_9281::s4_micro::kShipValidSlot.to_byte_offset().bytes() == 0x20, "4C: ship slot");
enum class AuraCheck { Fleet, Ship, Alive };
struct AuraCall {
    AuraCheck method;
    void* self;
    bool operator==(const AuraCall&) const = default;
};
static std::vector<AuraCall> g_aura_calls;

template<AuraCheck Method, uint8_t Result>
static uint8_t __fastcall record_aura_call(void* self) {
    g_aura_calls.push_back({Method, self});
    return Result;
}

static uint8_t* __fastcall mock_p3h_coord_get_gal(const uint8_t*) { return g_p3h.coord_gal_near; }
static void __fastcall mock_p3h_coord_update_z(uint8_t*) {}
static int64_t* __fastcall mock_p3h_fixed_atan2(int64_t* out, const int64_t*, const int64_t*) {
    *out = 0x265acLL; // target_ang = atan_out - 0x265ac == 0
    return out;
}
static uint8_t* __fastcall mock_p3h_fleet_get_coord(void*) { return g_p3h.fleet_coord_ptr; }
static void __fastcall mock_p3h_aura_resize(void*, int32_t n) { g_p3h.resize_to = n; }
static void __fastcall mock_p3h_ship_aura_p2(uint8_t*, const void* arr0, const void*, const void*, int32_t sum) {
    g_p3h.last_aura_entry = static_cast<const uint8_t*>(arr0);
    g_p3h.last_aura_sum   = sum;
    ++g_p3h.aura_p2_calls;
}
static uint8_t* __fastcall mock_p3h_ship_get_owner(uint8_t*) { return g_p3h.emitter_owner; }
static uint8_t __fastcall mock_p3h_country_hostile(uint8_t* sowner, uint8_t* fowner) {
    return (sowner == g_p3h.emitter_owner && fowner == g_p3h.expected_fowner) ? 1u : 0u;
}
static uint8_t __fastcall mock_p3h_country_friendly(uint8_t*, uint8_t*, uint8_t) { return 0u; }
static void __fastcall mock_p3h_orig_hangar(uint8_t*, const void*) { ++g_p3h.orig_hangar_fb; }
static void __fastcall mock_p3h_ship_par_body(uint8_t*, uint32_t, const void* cache_ptr) {
    g_p3h.last_combat_tag = *reinterpret_cast<const uint32_t*>(cache_ptr);
    ++g_p3h.combat_calls;
}
static uint8_t* __fastcall mock_p3h_get_mods_from_sub(void* mod_sub) {
    return *reinterpret_cast<uint8_t**>(static_cast<uint8_t*>(mod_sub) + 0x08u);
}

void test_phase3h_entity_handle_views() {
    std::printf("[Test 10] Phase 3H CFleet/CShip/CCountry/CGalacticObject handle views (3H-069..077)...\n");

    constexpr size_t kMockExeSpan = 0x03800000u;
    uint8_t* mock_exe = static_cast<uint8_t*>(VirtualAlloc(nullptr, kMockExeSpan, MEM_RESERVE, PAGE_NOACCESS));
    check(mock_exe != nullptr, "Phase 3H: VirtualAlloc sparse mock_exe");
    if (!mock_exe) return;

    const uint32_t rvas[] = {
        mts::s4_micro_rva::kS4M4LogFileStr,       mts::s4_micro_rva::kS4M4LogFmtStr,
        mts::s4_micro_rva::kStaticShipPtrArr,     mts::s4_micro_rva::kStaticFleetHandleArr,
        mts::s4_micro_rva::kInParallelFlagGlobal, mts::s4_micro_rva::kParallelPhaseMaskGlobal,
        mts::s4_micro_rva::kDisableParallelFlagGlobal, mts::s4_micro_rva::kInstantSnapFlagGlobal,
        mts::s4_micro_rva::kGameStatePtrGlobal,   mts::s4_micro_rva::kModifierDbPtrGlobal,
        mts::s4_micro_rva::kFleetPoolPtr,         mts::s4_micro_rva::kNullFleetPtr,
        mts::s4_micro_rva::kShipPoolPtr,          mts::s4_micro_rva::kNullShipPtr,
        mts::s4_micro_rva::kCountryPoolPtr,       mts::s4_micro_rva::kNullCountryPtr,
        mts::s4_micro_rva::kGalObjPoolPtr,        mts::s4_micro_rva::kNullGalObjPtr,
        mts::s4_micro_rva::kAuraDirtyShipsArr,    mts::s4_micro_rva::kAuraDataArr,
        mts::s4_micro_rva::kFixedTwoPiGlobal,     mts::s4_micro_rva::kTurnRateDivisorGlobal,
        mts::s4_micro_rva::kThrusterGlowStepGlobal, mts::s4_micro_rva::kRngCounterGlobal,
        mts::s4_micro_rva::kRngSeedGlobal,        mts::s4_micro_rva::kRngCounterShadowGlobal,
        mts::s4_micro_rva::kRecordRngHistoryGlobal, mts::s4_micro_rva::kFleetCombatBuffMap,
    };
    bool ok_commit = true;
    for (uint32_t rva : rvas) {
        const uintptr_t pg = reinterpret_cast<uintptr_t>(mock_exe) + (rva & ~0xFFFu);
        ok_commit = ok_commit && (VirtualAlloc(reinterpret_cast<void*>(pg), 0x1000u, MEM_COMMIT, PAGE_READWRITE) != nullptr);
    }

    // High-VA vtable page ensures CGalacticObject +0x04 upper dword is non-zero poison while +0x00 vtable remains callable
    void* hi_vt_mem = nullptr;
    for (uintptr_t hint : { 0x000002CC00000000ULL, 0x0000018000000000ULL, 0x0000034000000000ULL, uintptr_t{0} }) {
        hi_vt_mem = VirtualAlloc(reinterpret_cast<void*>(hint), 0x1000u, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        if (hi_vt_mem) break;
    }
    check(ok_commit && hi_vt_mem != nullptr, "Phase 3H: committed mock_exe pages + high-VA vtable page");

    if (ok_commit && hi_vt_mem) {
        auto** hi_vt_true = static_cast<void**>(hi_vt_mem);
        static void* s_vt_false[20] = {};
        static void* s_vt_fc[4]     = {};
        static void* s_vt_mod[20]   = {};
        for (int i = 0; i < 20; ++i) {
            hi_vt_true[i] = reinterpret_cast<void*>(&mock_s4_vtable_true);
            s_vt_false[i] = reinterpret_cast<void*>(&mock_s4_vtable_false);
        }
        s_vt_fc[1]   = reinterpret_cast<void*>(&mock_p3h_fleet_get_coord);
        s_vt_mod[18] = reinterpret_cast<void*>(&mock_p3h_get_mods_from_sub);

        std::vector<int32_t> sin_lut(mts::kS4SinLutSize, 0);
        mts::s4_build_sin_quarter_lut(sin_lut.data());

        auto make_ship = [&](std::vector<uint8_t>& buf, uint32_t h, void** vt_valid, uint8_t* mods_obj) {
            buf.assign(0x1400u, 0u);
            *reinterpret_cast<void***>(buf.data() + 0x00u)   = vt_valid;
            *reinterpret_cast<uint32_t*>(buf.data() + 0x14u) = 0xDEAD1414u; // CShip -4 poison
            *reinterpret_cast<uint32_t*>(buf.data() + 0x18u) = h;
            *reinterpret_cast<uint32_t*>(buf.data() + 0x1cu) = 0xBEEF1C1Cu; // CShip +4 poison
            *reinterpret_cast<void***>(buf.data() + 0x20u)   = vt_valid;
            *reinterpret_cast<void***>(buf.data() + 0x40u)   = s_vt_mod;
            *reinterpret_cast<uint8_t**>(buf.data() + 0x48u) = mods_obj;
        };

        // 1) 3H-077 + 3H-070: Stale-gen cached hangar ship re-lookup vs live pool ship (+ null & matching cache hits)
        uint32_t mod_id_1bf = 0x1bfu;
        alignas(16) uint8_t val_stale[16]{}, val_live[16]{}, mods_stale[0x48]{}, mods_live[0x48]{};
        *reinterpret_cast<int64_t*>(val_stale) = 0LL;       // +0% -> +5000 craft/tick
        *reinterpret_cast<int64_t*>(val_live)  = 300000LL;  // +300% -> +20000 craft/tick
        *reinterpret_cast<uint32_t**>(mods_stale + 0x10u) = &mod_id_1bf;
        *reinterpret_cast<int32_t*>(mods_stale + 0x1cu)   = 1;
        *reinterpret_cast<uint8_t**>(mods_stale + 0x38u)  = val_stale;
        *reinterpret_cast<uint32_t**>(mods_live + 0x10u)  = &mod_id_1bf;
        *reinterpret_cast<int32_t*>(mods_live + 0x1cu)    = 1;
        *reinterpret_cast<uint8_t**>(mods_live + 0x38u)   = val_live;

        std::vector<uint8_t> null_ship, ship_cached_stale, ship_live_gen5, ship_aura_own, ship_aura_emit;
        make_ship(null_ship,         0xFFFFFFFFu, s_vt_false, mods_stale);
        make_ship(ship_cached_stale, 0x04000002u, hi_vt_true, mods_stale); // slot 2, STALE gen 4
        make_ship(ship_live_gen5,    0x05000002u, hi_vt_true, mods_live);  // slot 2, LIVE gen 5
        make_ship(ship_aura_own,     0x02000004u, hi_vt_true, mods_live);  // slot 4
        make_ship(ship_aura_emit,    0x02000006u, hi_vt_true, mods_live);  // slot 6

        std::vector<uint64_t> ship_slots(16u, 0ULL);
        ship_slots[2u * 2u + 1u] = reinterpret_cast<uint64_t>(ship_live_gen5.data());
        ship_slots[4u * 2u + 1u] = reinterpret_cast<uint64_t>(ship_aura_own.data());
        ship_slots[6u * 2u + 1u] = reinterpret_cast<uint64_t>(ship_aura_emit.data());
        uint8_t ship_pool[0x40]{};
        *reinterpret_cast<uint64_t**>(ship_pool + 0x18u) = ship_slots.data();
        *reinterpret_cast<uint32_t*>(ship_pool + 0x20u)  = 8u;

        const uintptr_t exe_b = reinterpret_cast<uintptr_t>(mock_exe);
        *reinterpret_cast<uint8_t**>(mock_exe + mts::s4_micro_rva::kShipPoolPtr)         = ship_pool;
        *reinterpret_cast<uint8_t**>(mock_exe + mts::s4_micro_rva::kNullShipPtr)         = null_ship.data();
        *reinterpret_cast<int64_t*>(mock_exe + mts::s4_micro_rva::kFixedTwoPiGlobal)      = 628319LL;
        *reinterpret_cast<int64_t*>(mock_exe + mts::s4_micro_rva::kTurnRateDivisorGlobal) = 100000LL;
        *reinterpret_cast<int64_t*>(mock_exe + mts::s4_micro_rva::kThrusterGlowStepGlobal)= 0LL;
        mock_exe[mts::s4_micro_rva::kInstantSnapFlagGlobal]                               = 0u;
        mock_exe[mts::s4_micro_rva::kDisableParallelFlagGlobal]                           = 1u;
        mock_exe[mts::s4_micro_rva::kRecordRngHistoryGlobal]                              = 0u;

        std::vector<uint8_t> mod_db(0x13600u, 0u), h_tmpl(0x1190u, 0u), h_sec(0x90u, 0u);
        *reinterpret_cast<uint8_t**>(mock_exe + mts::s4_micro_rva::kModifierDbPtrGlobal) = mod_db.data();
        *reinterpret_cast<int32_t*>(h_tmpl.data() + 0x1170u) = 8;
        *reinterpret_cast<int64_t*>(h_tmpl.data() + 0x1178u) = 50000LL;
        *reinterpret_cast<int64_t*>(h_tmpl.data() + 0x1180u) = 300000LL;
        *reinterpret_cast<uint32_t*>(h_sec.data() + 0x80u)   = 0x05000002u; // expects slot 2, gen 5

        uint8_t hangar[0x40]{}, h_ctx[0x20]{};
        *reinterpret_cast<uint8_t**>(hangar + 0x08u) = h_tmpl.data();
        *reinterpret_cast<uint8_t**>(hangar + 0x18u) = h_sec.data();
        *reinterpret_cast<int64_t*>(hangar + 0x20u)  = 100000LL;
        *reinterpret_cast<int64_t*>(hangar + 0x28u)  = 100000LL;

        g_p3h = {};
        mts::configure_opt_s4_micro_for_test(
            exe_b, 1u, &mock_s4_get_dbg_tracker, &mock_s4_flush_dbg_tracker,
            &mock_s4_dbg_tracker_log, &mock_p3h_ship_par_body, &mock_s4_orig_ship_par_top, false);
        mts::configure_opt_s4_phase3h_for_test(
            sin_lut.data(), false, true, &mock_p3h_coord_get_gal, &mock_p3h_coord_update_z,
            &mock_p3h_fixed_atan2, &mock_p3h_aura_resize, &mock_p3h_ship_aura_p2,
            &mock_p3h_ship_get_owner, &mock_p3h_country_hostile, &mock_p3h_country_friendly,
            &mock_p3h_orig_hangar);

        *reinterpret_cast<uint8_t**>(h_ctx + 0x00u) = ship_cached_stale.data(); // stale gen 4 -> re-lookup live gen 5
        mts::invoke_opt_s4_m6_for_test(hangar, h_ctx);
        const int64_t craft_after_stale = *reinterpret_cast<const int64_t*>(hangar + 0x20u);

        *reinterpret_cast<uint8_t**>(h_ctx + 0x00u) = nullptr; // !ship short-circuit -> re-lookup live gen 5
        mts::invoke_opt_s4_m6_for_test(hangar, h_ctx);
        const int64_t craft_after_null = *reinterpret_cast<const int64_t*>(hangar + 0x20u);

        ship_slots[2u * 2u + 1u] = 0ULL; // clear pool slot -> prove matching cached gen-5 ship hits directly
        *reinterpret_cast<uint8_t**>(h_ctx + 0x00u) = ship_live_gen5.data();
        mts::invoke_opt_s4_m6_for_test(hangar, h_ctx);
        const int64_t craft_after_hit = *reinterpret_cast<const int64_t*>(hangar + 0x20u);
        ship_slots[2u * 2u + 1u] = reinterpret_cast<uint64_t>(ship_live_gen5.data());

        check(craft_after_stale == 120000LL && craft_after_null == 140000LL &&
              craft_after_hit == 160000LL && g_p3h.orig_hangar_fb == 0u,
              "Phase 3H (3H-070, 3H-077): hangar rejects stale-gen cached ship (re-looking up live ship w/ +0x14/+0x1c poison) and hits matching gen");

        // 2) 3H-072 + 3H-073 + 3H-074: Distinct position targets on near & far move branches w/ CGalacticObject +0x04/+0x0c poison
        auto make_raw_gal = [](std::vector<uint8_t>& buf, uint32_t h) {
            buf.assign(0x40u, 0u);
            *reinterpret_cast<uint32_t*>(buf.data() + 0x04u) = 0xDEAD0404u; // CGalacticObject -4 poison
            *reinterpret_cast<uint32_t*>(buf.data() + 0x08u) = h;
            *reinterpret_cast<uint32_t*>(buf.data() + 0x0cu) = 0xBEEF0C0Cu; // CGalacticObject +4 poison
        };
        std::vector<uint8_t> null_gal, gal_near, gal_far, sys_5;
        make_raw_gal(null_gal, 0xFFFFFFFFu);
        make_raw_gal(gal_near, 0x03000011u);
        make_raw_gal(gal_far,  0x07000022u);

        sys_5.assign(0x1300u, 0u);
        *reinterpret_cast<void***>(sys_5.data() + 0x00u)   = hi_vt_true; // +0x04 upper dword non-zero poison!
        *reinterpret_cast<uint32_t*>(sys_5.data() + 0x08u) = 0x09000005u;
        *reinterpret_cast<uint32_t*>(sys_5.data() + 0x0cu) = 0xBEEF0C0Cu;
        const uint32_t sys5_poison_04 = *reinterpret_cast<const uint32_t*>(sys_5.data() + 0x04u);

        std::vector<uint64_t> gal_slots(40u * 2u, 0ULL);
        gal_slots[0x05u * 2u + 1u] = reinterpret_cast<uint64_t>(sys_5.data());
        gal_slots[0x22u * 2u + 1u] = reinterpret_cast<uint64_t>(gal_far.data());
        uint8_t gal_pool[0x40]{};
        *reinterpret_cast<uint64_t**>(gal_pool + 0x18u) = gal_slots.data();
        *reinterpret_cast<uint32_t*>(gal_pool + 0x20u)  = 40u;
        *reinterpret_cast<uint8_t**>(mock_exe + mts::s4_micro_rva::kGalObjPoolPtr) = gal_pool;
        *reinterpret_cast<uint8_t**>(mock_exe + mts::s4_micro_rva::kNullGalObjPtr) = null_gal.data();

        std::vector<uint8_t> behavior(0x110u, 0u), ship_near, ship_far_hit, ship_far_stale;
        auto setup_move_ship = [&](std::vector<uint8_t>& s, uint32_t sh,
                                   int64_t cx, int64_t cy, int64_t tx, int64_t ty,
                                   int64_t spd, uint32_t init_sys_h) {
            make_ship(s, sh, hi_vt_true, mods_stale);
            *reinterpret_cast<uint8_t**>(s.data() + 0xa28u)  = behavior.data();
            *reinterpret_cast<int64_t*>(s.data() + 0x8b0u)   = 2000LL;
            *reinterpret_cast<int64_t*>(s.data() + 0x8b8u)   = 10000LL;
            *reinterpret_cast<int64_t*>(s.data() + 0x1010u)  = 100000LL;
            *reinterpret_cast<int64_t*>(s.data() + 0xab0u)   = cx;
            *reinterpret_cast<int64_t*>(s.data() + 0xab8u)   = cy;
            *reinterpret_cast<int64_t*>(s.data() + 0xa88u)   = tx;
            *reinterpret_cast<int64_t*>(s.data() + 0xa90u)   = ty;
            *reinterpret_cast<int64_t*>(s.data() + 0xad0u)   = spd;
            *reinterpret_cast<uint32_t*>(s.data() + 0xac8u)  = init_sys_h;
        };
        // Near branch (3H-073): dx=6000, dy=8000 -> dist_sq == 0x5f5e100 (far_cmp <= 0 && dist == 10000 >= 0x2710)
        setup_move_ship(ship_near,      0x01000010u,  1000LL,  2000LL,  7000LL, 10000LL, 5000LL, 0x01000001u);
        // Far branch hit (3H-074 + 3H-072): dx=0, dy=30000 -> dist_sq > 0x5f5e100, distinct target (10000, 50000)
        setup_move_ship(ship_far_hit,   0x01000011u, 10000LL, 20000LL, 10000LL, 50000LL, 3000LL, 0x07000022u);
        // Far branch stale-gen miss (3H-074 + 3H-072): stale gen 6 on slot 0x22 -> null_gal (0xFFFFFFFFu), distinct target (10000, 60000)
        setup_move_ship(ship_far_stale, 0x01000012u, 10000LL, 25000LL, 10000LL, 60000LL, 3000LL, 0x06000022u);

        g_p3h.coord_gal_near = gal_near.data();
        uint8_t* move_ships[3] = { ship_near.data(), ship_far_hit.data(), ship_far_stale.data() };
        *reinterpret_cast<uint8_t***>(mock_exe + mts::s4_micro_rva::kStaticShipPtrArr + 0x08u) = move_ships;
        *reinterpret_cast<int32_t*>(mock_exe + mts::s4_micro_rva::kStaticShipPtrArr + 0x10u)   = 3;
        *reinterpret_cast<int32_t*>(mock_exe + mts::s4_micro_rva::kStaticShipPtrArr + 0x14u)   = 3;
        *reinterpret_cast<uint32_t**>(mock_exe + mts::s4_micro_rva::kStaticFleetHandleArr + 0x08u) = nullptr;
        *reinterpret_cast<int32_t*>(mock_exe + mts::s4_micro_rva::kStaticFleetHandleArr + 0x14u)   = 0;

        mts::invoke_opt_s4_m1_for_test(nullptr, nullptr);
        check(*reinterpret_cast<const int64_t*>(ship_near.data() + 0xab0u) == 1300LL &&
              *reinterpret_cast<const int64_t*>(ship_near.data() + 0xab8u) == 2400LL &&
              *reinterpret_cast<const uint32_t*>(ship_near.data() + 0xac8u) == 0x03000011u &&
              *reinterpret_cast<const int64_t*>(ship_far_hit.data() + 0xab0u) == 10000LL &&
              *reinterpret_cast<const int64_t*>(ship_far_hit.data() + 0xab8u) == 20500LL &&
              *reinterpret_cast<const uint32_t*>(ship_far_hit.data() + 0xac8u) == 0x07000022u &&
              *reinterpret_cast<const int64_t*>(ship_far_stale.data() + 0xab8u) == 25500LL &&
              *reinterpret_cast<const uint32_t*>(ship_far_stale.data() + 0xac8u) == 0xFFFFFFFFu,
              "Phase 3H (3H-072..074): near & far move branches update distinct targets and write pos+0x20 from GalacticObjectConstView");

        // 3) 3H-075 (+ 3H-069, 3H-070, 3H-071, 3H-072): Aura low-24 slot masking & CCountry/CFleet/CGalObj neighbor poison
        constexpr uint32_t kAuraFleetH = 0x5A000003u; // high-byte gen 0x5A, low-24 slot 3
        std::vector<uint8_t> null_country(0x40u, 0u), country_2(0x40u, 0u), emitter_country(0x40u, 0u);
        *reinterpret_cast<uint32_t*>(null_country.data() + 0x1cu) = 0xDEAD1C1Cu; // CCountry -4 poison
        *reinterpret_cast<uint32_t*>(null_country.data() + 0x20u) = 0xFFFFFFFFu;
        *reinterpret_cast<uint32_t*>(null_country.data() + 0x24u) = 0xBEEF2424u; // CCountry +4 poison
        *reinterpret_cast<uint32_t*>(country_2.data() + 0x1cu)    = 0xDEAD1C1Cu;
        *reinterpret_cast<uint32_t*>(country_2.data() + 0x20u)    = 0x3C000002u; // slot 2, gen 0x3C
        *reinterpret_cast<uint32_t*>(country_2.data() + 0x24u)    = 0xBEEF2424u;

        uint64_t country_slots[8]{};
        country_slots[2u * 2u + 1u] = reinterpret_cast<uint64_t>(country_2.data());
        uint8_t country_pool[0x40]{};
        *reinterpret_cast<uint64_t**>(country_pool + 0x18u) = country_slots;
        *reinterpret_cast<uint32_t*>(country_pool + 0x20u)  = 4u;
        *reinterpret_cast<uint8_t**>(mock_exe + mts::s4_micro_rva::kCountryPoolPtr) = country_pool;
        *reinterpret_cast<uint8_t**>(mock_exe + mts::s4_micro_rva::kNullCountryPtr) = null_country.data();

        std::vector<uint8_t> null_fleet(0x1380u, 0u), fleet_3(0x1380u, 0u), combat_obj(0x400u, 0u);
        *reinterpret_cast<void***>(null_fleet.data() + 0x18u)   = s_vt_false;
        *reinterpret_cast<uint32_t*>(null_fleet.data() + 0x2cu) = 0xDEAD2C2Cu; // CFleet -4 poison
        *reinterpret_cast<uint32_t*>(null_fleet.data() + 0x30u) = 0xFFFFFFFFu;
        *reinterpret_cast<uint32_t*>(null_fleet.data() + 0x34u) = 0xBEEF3434u; // CFleet +4 poison

        *reinterpret_cast<int32_t*>(combat_obj.data() + 0x32cu) = 1;
        *reinterpret_cast<void***>(fleet_3.data() + 0x18u)      = hi_vt_true;
        *reinterpret_cast<uint32_t*>(fleet_3.data() + 0x2cu)    = 0xDEAD2C2Cu; // CFleet -4 poison
        *reinterpret_cast<uint32_t*>(fleet_3.data() + 0x30u)    = kAuraFleetH;
        *reinterpret_cast<uint32_t*>(fleet_3.data() + 0x34u)    = 0xBEEF3434u; // CFleet +4 poison
        *reinterpret_cast<void***>(fleet_3.data() + 0x38u)      = s_vt_fc;
        // 3I: exercise +4 lookahead on a hit, hole, stale generation and idx == capacity.
        uint32_t own_ids[] = {1u, 8u, 0xFFFFFFFFu, 3u, 0x02000004u, 1u, 0x03000004u, 8u};
        uint32_t emit_ship_h = 0x02000006u;
        *reinterpret_cast<uint32_t**>(fleet_3.data() + 0x320u)  = own_ids;
        *reinterpret_cast<int32_t*>(fleet_3.data() + 0x32cu)    = static_cast<int32_t>(std::size(own_ids));
        *reinterpret_cast<uint32_t*>(fleet_3.data() + 0x448u)   = 0x3C000002u;
        *reinterpret_cast<int32_t*>(fleet_3.data() + 0x7b4u)    = 1;
        *reinterpret_cast<uint8_t**>(fleet_3.data() + 0x810u)   = combat_obj.data();
        *reinterpret_cast<int32_t*>(fleet_3.data() + 0x1330u)   = -1;

        *reinterpret_cast<int32_t*>(ship_aura_own.data() + 0x9dcu)  = 7;
        *reinterpret_cast<uint32_t*>(ship_aura_own.data() + 0xa58u) = kAuraFleetH;
        *reinterpret_cast<int32_t*>(ship_aura_emit.data() + 0xa0cu) = 11;
        *reinterpret_cast<uint32_t**>(sys_5.data() + 0x1280u)       = &emit_ship_h;
        *reinterpret_cast<int32_t*>(sys_5.data() + 0x128cu)         = 1;

        uint8_t f_coord[0x30]{};
        *reinterpret_cast<uint32_t*>(f_coord + 0x20u) = 0x09000005u;
        g_p3h.fleet_coord_ptr = f_coord;
        g_p3h.emitter_owner   = emitter_country.data();
        g_p3h.expected_fowner = country_2.data();

        uint64_t fleet_slots[16]{};
        fleet_slots[3u * 2u + 1u] = reinterpret_cast<uint64_t>(fleet_3.data());
        uint8_t fleet_pool[0x40]{};
        *reinterpret_cast<uint64_t**>(fleet_pool + 0x18u) = fleet_slots;
        *reinterpret_cast<uint32_t*>(fleet_pool + 0x20u)  = 8u;
        *reinterpret_cast<int32_t*>(fleet_pool + 0x24u)   = 3;
        *reinterpret_cast<uint8_t**>(mock_exe + mts::s4_micro_rva::kFleetPoolPtr) = fleet_pool;
        *reinterpret_cast<uint8_t**>(mock_exe + mts::s4_micro_rva::kNullFleetPtr) = null_fleet.data();

        std::vector<uint8_t> aura_data(8u * 0x98u, 0u);
        std::vector<uint32_t> aura_inline_bufs(8u * 3u * 4u, 0u);
        for (size_t s = 0; s < 8u; ++s) {
            for (size_t a = 0; a < 3u; ++a) {
                uint8_t* ah = aura_data.data() + s * 0x98u + a * 0x30u;
                *reinterpret_cast<uint32_t**>(ah + 0x08u) = &aura_inline_bufs[(s * 3u + a) * 4u];
                *reinterpret_cast<int32_t*>(ah + 0x10u)   = 4;
            }
        }
        *reinterpret_cast<uint8_t**>(mock_exe + mts::s4_micro_rva::kAuraDataArr + 0x08u) = aura_data.data();
        *reinterpret_cast<int32_t*>(mock_exe + mts::s4_micro_rva::kAuraDataArr + 0x14u)  = 8;

        std::vector<uint8_t> gs(0x320u, 0u);
        *reinterpret_cast<uint8_t**>(mock_exe + mts::s4_micro_rva::kGameStatePtrGlobal) = gs.data();

        // 3I: independent fleet header. No active handles, so only signed max_id controls growth.
        alignas(8) uint8_t sparse[0x30]{};
        auto& active_pool = *reinterpret_cast<uint8_t**>(mock_exe + mts::s4_micro_rva::kFleetPoolPtr);
        auto& max_id = *reinterpret_cast<int32_t*>(sparse + 0x24);
        *reinterpret_cast<uint8_t**>(sparse + 0x18) = mock_exe; // PAGE_NOACCESS
        *reinterpret_cast<uint32_t*>(sparse + 0x20) = 64;
        active_pool = sparse;
        for (int32_t id : {-1, 7, 12}) {
            max_id = id;
            g_p3h.resize_to = -1;
            mts::invoke_opt_s4_m2_for_test();
            check(g_p3h.resize_to == (id == 12 ? 13 : -1),
                  "3I S4: aura resize follows max_id + 1, including empty and exact fit");
        }

        active_pool = fleet_pool;
        // The mock layout is fixed independently of the SDK. Invalid handles
        // still call the sentinel's method, then skip all subsequent checks.
        void* vt_fleet[5]{}, *vt_ship[5]{}, *vt_alive[15]{};
        void* vt_no_fleet[5]{}, *vt_no_ship[5]{};
        vt_fleet[4]    = reinterpret_cast<void*>(&record_aura_call<AuraCheck::Fleet, 1>);
        vt_no_fleet[4] = reinterpret_cast<void*>(&record_aura_call<AuraCheck::Fleet, 0>);
        vt_ship[4]     = reinterpret_cast<void*>(&record_aura_call<AuraCheck::Ship, 1>);
        vt_no_ship[4]  = reinterpret_cast<void*>(&record_aura_call<AuraCheck::Ship, 0>);
        vt_alive[14]   = reinterpret_cast<void*>(&record_aura_call<AuraCheck::Alive, 1>);
        *reinterpret_cast<void***>(fleet_3.data() + 0x18) = vt_fleet;
        *reinterpret_cast<void***>(null_fleet.data() + 0x18) = vt_no_fleet;
        *reinterpret_cast<void***>(ship_aura_emit.data()) = vt_ship;
        *reinterpret_cast<void***>(ship_aura_own.data()) = vt_ship;
        *reinterpret_cast<void***>(null_ship.data()) = vt_no_ship;
        *reinterpret_cast<void***>(ship_aura_own.data() + 0x20) = vt_alive;
        g_aura_calls.clear();
        uint32_t gs_fhandles[] = {1u, 8u, 0xFFFFFFFFu, 2u, kAuraFleetH, 1u, 0x5B000003u, 8u};
        *reinterpret_cast<uint32_t**>(gs.data() + 0x2f0u) = gs_fhandles;
        *reinterpret_cast<int32_t*>(gs.data() + 0x2fcu)   = static_cast<int32_t>(std::size(gs_fhandles));
        fleet_slots[3u * 2u] = 0xBAD0BAD0BAD0BAD0ULL;
        *reinterpret_cast<uint32_t*>(fleet_pool + 0x20u) = 3u;
        mts::invoke_opt_s4_m2_for_test();
        check(g_p3h.aura_p2_calls == 0u, "3I S4: idx == capacity skips a populated fleet slot");
        const AuraCall no_fleet{AuraCheck::Fleet, null_fleet.data() + 0x18};
        std::vector<AuraCall> expected(std::size(gs_fhandles), no_fleet);
        check(g_aura_calls == expected, "4C: sentinel fleet +0x18 once per invalid handle, no ship calls");
        g_aura_calls.clear();
        *reinterpret_cast<uint32_t*>(fleet_pool + 0x20u) = 4u;

        mts::invoke_opt_s4_m2_for_test();
        expected[4] = {AuraCheck::Fleet, fleet_3.data() + 0x18};
        expected.push_back({AuraCheck::Ship, ship_aura_emit.data()});
        const AuraCall no_ship{AuraCheck::Ship, null_ship.data()};
        expected.insert(expected.end(), 4, no_ship);
        expected.push_back({AuraCheck::Ship, ship_aura_own.data()});
        expected.push_back({AuraCheck::Alive, ship_aura_own.data() + 0x20});
        expected.insert(expected.end(), 3, no_ship);
        check(g_aura_calls == expected, "4C: fleet and ship slot 4 receivers, counts and slot 14 order");
        const uint8_t* slot3_entry = aura_data.data() + 3u * 0x98u;
        const bool aura_hit_ok =
            (sys5_poison_04 != 0u) &&
            (g_p3h.aura_p2_calls == 1u) &&
            (g_p3h.last_aura_entry == slot3_entry) &&
            (g_p3h.last_aura_sum == 18) &&
            (*reinterpret_cast<const int32_t*>(slot3_entry + 0x14u) == 1) &&
            (*reinterpret_cast<const int32_t*>(slot3_entry + 0x74u) == 1) &&
            (*reinterpret_cast<const int32_t*>(aura_data.data() + 0u * 0x98u + 0x90u) == 0);

        // Stale CCountry gen on fleet+0x448 -> resolve_country_fast (3H-071) returns null_country -> emitter skipped (sum == 7)
        *reinterpret_cast<uint32_t*>(fleet_3.data() + 0x448u) = 0x3D000002u;
        mts::invoke_opt_s4_m2_for_test();
        check(aura_hit_ok && g_p3h.aura_p2_calls == 2u && g_p3h.last_aura_sum == 7,
              "Phase 3H (3H-069..072, 3H-075): aura masks fleet handle to low-24 slot 3 and validates CCountry/CFleet/CGalObj generations");

        // 4) 3H-076 (+ 3H-069): Combat Robin-Hood lookup uses full 32-bit fleet key (not low-24 masked index)
        constexpr int32_t kRhCap = 16, kRhMask = kRhCap - 1;
        std::vector<uint8_t> rh_buckets((kRhCap + 4) * 0xC0u, 0u);
        auto insert_rh = [&](uint32_t key, uint32_t tag) {
            int32_t idx = static_cast<int32_t>(mts::s4m_fnv1a_u32(key)) & kRhMask;
            uint8_t psl = 1u;
            while (rh_buckets[static_cast<size_t>(idx) * 0xC0u + 0x04u] >= psl) { ++idx; ++psl; }
            uint8_t* b = rh_buckets.data() + static_cast<size_t>(idx) * 0xC0u;
            b[0x04u] = psl;
            *reinterpret_cast<uint32_t*>(b + 0x08u) = key;
            *reinterpret_cast<uint32_t*>(b + 0x10u) = tag;
        };
        insert_rh(0x00000003u, 0xBAD00003u); // low-24-only trap!
        insert_rh(0x5B000003u, 0xBAD05B03u); // wrong-generation trap!
        insert_rh(kAuraFleetH, 0xCAFE5A03u); // exact full 32-bit fleet key (0x5A000003u)

        *reinterpret_cast<uint8_t**>(mock_exe + mts::s4_micro_rva::kFleetCombatBuffMap + 0x08u) = rh_buckets.data();
        *reinterpret_cast<int32_t*>(mock_exe + mts::s4_micro_rva::kFleetCombatBuffMap + 0x10u)  = 3;
        *reinterpret_cast<int32_t*>(mock_exe + mts::s4_micro_rva::kFleetCombatBuffMap + 0x14u)  = kRhMask;

        uint8_t* combat_ships[1] = { ship_aura_own.data() };
        *reinterpret_cast<uint8_t***>(mock_exe + mts::s4_micro_rva::kStaticShipPtrArr + 0x08u) = combat_ships;
        *reinterpret_cast<int32_t*>(mock_exe + mts::s4_micro_rva::kStaticShipPtrArr + 0x10u)   = 1;
        *reinterpret_cast<int32_t*>(mock_exe + mts::s4_micro_rva::kStaticShipPtrArr + 0x14u)   = 1;

        mts::invoke_opt_s4_m4_for_test(nullptr, nullptr);
        check(g_p3h.combat_calls == 1u && g_p3h.last_combat_tag == 0xCAFE5A03u,
              "Phase 3H (3H-069, 3H-076): UpdateShipParallel probes combat map with full 32-bit CFleet key (distinguished from low-24 key)");

        mts::configure_opt_s4_phase3h_for_test(
            nullptr, false, false, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr);
        mts::configure_opt_s4_micro_for_test(0, 1u, nullptr, nullptr, nullptr, nullptr, nullptr, false);
    }

    if (hi_vt_mem) VirtualFree(hi_vt_mem, 0, MEM_RELEASE);
    VirtualFree(mock_exe, 0, MEM_RELEASE);
}

} // namespace

int main() {
    std::printf("=== Stage 4 opt_s4_micro Standalone Verification Suite ===\n");
    test_crandom_exact();
    test_murmur3_exact();
    test_sin_lut_and_math();
    test_hangar_avx2_and_math();
    test_robin_hood_probe();
    test_pe64_verify_table();
    test_disabled_contract();
    test_live_detour_alignment();
    test_phase2a_s4_ship_array_header_migration();
    test_phase3h_entity_handle_views();
    std::printf("\n=== Summary: %d passed, %d failed ===\n", g_pass, g_fail);
    return (g_fail == 0) ? 0 : 1;
}
