#ifndef NOMINMAX
#define NOMINMAX
#endif

#include "../src/hook.h"
#include "../src/v314/opt_v314_pops_trade.h"

#include <windows.h>

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <utility>
#include <vector>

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

uint64_t xorshift64(uint64_t& s) {
    s ^= s << 13;
    s ^= s >> 7;
    s ^= s << 17;
    return s;
}

// ============================================================================
// Test 1: Read-Only PE64, .pdata, 12B Signature & Stolen-Prologue Safety Audit
// ============================================================================
void test_pe64_signatures_and_pdata() {
    std::printf("[Test 1] v3.14 stellaris.exe PE64 / .pdata / 12B signature & prologue safety...\n");

    struct HookAuditEntry {
        const char*    name;
        uint32_t       rva;
        const uint8_t* sig;
    };

    using namespace mts::v314::pops_trade_rva;
    const HookAuditEntry hooks[] = {
        { "V314Pops_CalcAvailableJobSlots",    kCalcAvailableJobSlots,   kSigCalcAvailableJobSlots },
        { "V314Pops_GetMaxJobSlots",           kGetMaxJobSlots,          kSigGetMaxJobSlots },
        { "V314Pops_UpdatePopJobWeights",      kUpdatePopJobWeights,     kSigUpdatePopJobWeights },
        { "V314Pops_PopCalcJobWeights",        kPopCalcJobWeights,       kSigPopCalcJobWeights },
        { "V314Pops_PopCalcHousingUsage",      kPopCalcHousingUsage,     kSigPopCalcHousingUsage },
        { "V314Pops_PopCalcPoliticalPower",    kPopCalcPoliticalPower,   kSigPopCalcPoliticalPower },
        { "V314Trade_StarbaseBoundedBfsVisit", kStarbaseBoundedBfsVisit, kSigStarbaseBoundedBfsVisit },
        { "V314Trade_RouteFindPath",           kTradeRouteFindPath,      kSigTradeRouteFindPath },
    };

    // Static RVA uniqueness & sibling non-overlap checks always run (even on headless CI)
    const uint32_t forbidden_rvas[] = {
        0x001ea540u, // CTrigger::Evaluate (@v314-graph-ai)
        0x00845ee0u, // RecalcGalacticDistanceMatrix (@v314-graph-ai)
        0x004cec10u, // CPop::DailyUpdate (probe table)
        0x01369050u, // CTradeRouteManager::Update (probe table)
    };
    for (size_t i = 0; i < std::size(hooks); ++i) {
        const auto& h = hooks[i];
        for (size_t j = i + 1; j < std::size(hooks); ++j) {
            check_cond(h.rva != hooks[j].rva, "unique hook RVA within opt_v314_pops_trade");
        }
        for (uint32_t fr : forbidden_rvas) {
            check_cond(h.rva != fr, "no overlap with forbidden sibling/probe RVAs");
        }
    }

    auto try_open_v314_pe = [](const wchar_t* path) -> HANDLE {
        if (!path || !path[0]) return INVALID_HANDLE_VALUE;
        HANDLE h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                               nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (h == INVALID_HANDLE_VALUE) return INVALID_HANDLE_VALUE;
        uint8_t hdr[4096] = {};
        DWORD nread = 0;
        if (!ReadFile(h, hdr, sizeof(hdr), &nread, nullptr) || nread < 1024) {
            CloseHandle(h);
            return INVALID_HANDLE_VALUE;
        }
        const auto* d = reinterpret_cast<const IMAGE_DOS_HEADER*>(hdr);
        if (d->e_magic != IMAGE_DOS_SIGNATURE || d->e_lfanew <= 0 ||
            static_cast<size_t>(d->e_lfanew) + sizeof(IMAGE_NT_HEADERS64) > nread) {
            CloseHandle(h);
            return INVALID_HANDLE_VALUE;
        }
        const auto* n = reinterpret_cast<const IMAGE_NT_HEADERS64*>(hdr + d->e_lfanew);
        if (n->Signature != IMAGE_NT_SIGNATURE ||
            n->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC ||
            n->FileHeader.TimeDateStamp != 0x67E6BAF7u) {
            CloseHandle(h);
            return INVALID_HANDLE_VALUE;
        }
        LARGE_INTEGER zero{};
        SetFilePointerEx(h, zero, nullptr, FILE_BEGIN);
        return h;
    };

    HANDLE hf = INVALID_HANDLE_VALUE;
    wchar_t env_path[1024] = {};
    const DWORD env_len = GetEnvironmentVariableW(L"STELLARIS_V314_EXE", env_path, 1024);
    if (env_len > 0 && env_len < 1024) {
        if (_wcsicmp(env_path, L"NONE") != 0 && _wcsicmp(env_path, L"0") != 0 && _wcsicmp(env_path, L"SKIP") != 0) {
            hf = try_open_v314_pe(env_path);
        }
    } else {
        hf = try_open_v314_pe(L"D:\\SteamLibrary\\steamapps\\common\\Stellaris_3.14\\stellaris.exe");
        if (hf == INVALID_HANDLE_VALUE) {
            hf = try_open_v314_pe(L"D:\\SteamLibrary\\steamapps\\common\\Stellaris\\stellaris.exe");
        }
    }
    if (hf == INVALID_HANDLE_VALUE) {
        std::printf("  [SKIP] v3.14 stellaris.exe not found; skipping live PE check\n");
        return;
    }

    LARGE_INTEGER fsz{};
    check_cond(GetFileSizeEx(hf, &fsz) != 0 && fsz.QuadPart > 0x100000, "stellaris.exe valid size");
    std::vector<uint8_t> file_buf(static_cast<size_t>(fsz.QuadPart));
    DWORD got = 0;
    const size_t total = file_buf.size();
    size_t off = 0;
    while (off < total) {
        const DWORD chunk = static_cast<DWORD>(std::min<size_t>(total - off, 1u << 24));
        if (!ReadFile(hf, file_buf.data() + off, chunk, &got, nullptr) || got == 0) break;
        off += got;
    }
    CloseHandle(hf);
    check_cond(off == total, "stellaris.exe read completely in read-only mode");

    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(file_buf.data());
    check_cond(dos->e_magic == IMAGE_DOS_SIGNATURE, "DOS MZ signature");
    const auto* nt  = reinterpret_cast<const IMAGE_NT_HEADERS64*>(file_buf.data() + dos->e_lfanew);
    check_cond(nt->Signature == IMAGE_NT_SIGNATURE, "PE NT64 signature");
    check_cond(nt->FileHeader.TimeDateStamp == 0x67E6BAF7u, "v3.14.1592653 TimeDateStamp == 0x67e6baf7");
    check_cond(nt->OptionalHeader.SizeOfImage == 0x03011000u, "v3.14.1592653 SizeOfImage == 0x03011000");

    const auto* secs = IMAGE_FIRST_SECTION(nt);
    const uint16_t num_secs = nt->FileHeader.NumberOfSections;

    auto rva_to_ptr = [&](uint32_t rva) -> const uint8_t* {
        for (uint16_t i = 0; i < num_secs; ++i) {
            const uint32_t va  = secs[i].VirtualAddress;
            const uint32_t raw = secs[i].SizeOfRawData;
            if (rva >= va && rva < va + raw) {
                return file_buf.data() + secs[i].PointerToRawData + (rva - va);
            }
        }
        return nullptr;
    };

    // Parse .pdata exception directory
    const auto& exc_dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
    const uint8_t* pdata_ptr = rva_to_ptr(exc_dir.VirtualAddress);
    check_cond(pdata_ptr != nullptr && exc_dir.Size >= 12, ".pdata directory resolved");
    std::vector<uint32_t> pdata_starts;
    if (pdata_ptr) {
        const size_t n_ent = exc_dir.Size / 12u;
        pdata_starts.reserve(n_ent);
        for (size_t i = 0; i < n_ent; ++i) {
            uint32_t b = 0;
            std::memcpy(&b, pdata_ptr + i * 12u, sizeof(uint32_t));
            if (b != 0) pdata_starts.push_back(b);
        }
        std::sort(pdata_starts.begin(), pdata_starts.end());
    }

    for (size_t i = 0; i < std::size(hooks); ++i) {
        const auto& h = hooks[i];

        const bool in_pdata = std::binary_search(pdata_starts.begin(), pdata_starts.end(), h.rva);
        check_cond(in_pdata, h.name);

        const uint8_t* code = rva_to_ptr(h.rva);
        check_cond(code != nullptr, "hook RVA mapped in .text");
        if (!code) continue;

        check_cond(std::memcmp(code, h.sig, 12) == 0, h.name);

        uint32_t stolen = 0;
        bool decode_ok  = true;
        bool no_shbr    = true;
        bool no_ret     = true;
        while (stolen < 5) {
            const mts::DecodedInsn ins = mts::decode_x64_insn(code + stolen, 32 - stolen);
            if (!ins.valid || ins.len == 0) {
                decode_ok = false;
                break;
            }
            if (ins.is_short_br) no_shbr = false;
            if (ins.is_ret)      no_ret  = false;
            stolen += ins.len;
        }
        check_cond(decode_ok && stolen >= 5 && no_shbr && no_ret, h.name);
    }

    // Verify all called engine helper RVAs are exact .pdata function entries (or E9 jmp thunk to .pdata)
    const uint32_t helper_rvas[] = {
        kPopPreCalcJobWeights,
        kPdxArrayReserveInt64,
        kPdxArrayCopyInt64,
        kTradeCanEnterSystem,
        kBypassCanCountryUse,
        kPdxArrayContainsHandle,
        kStellarisOperatorNew,
        kStellarisOperatorDelete,
    };
    for (uint32_t hr : helper_rvas) {
        bool ok = std::binary_search(pdata_starts.begin(), pdata_starts.end(), hr);
        if (!ok && hr == kStellarisOperatorDelete) {
            // Sized operator delete (0x01c57e68) is a frameless E9 jmp thunk -> 0x01796e80 -> free (0x01c5ee50) -> _free_base (0x01c83a20)
            const uint8_t* hc = rva_to_ptr(hr);
            if (hc && hc[0] == 0xE9u) {
                int32_t disp = 0;
                std::memcpy(&disp, hc + 1, sizeof(int32_t));
                const uint32_t jmp_tgt = static_cast<uint32_t>(static_cast<int64_t>(hr) + 5 + disp);
                ok = (jmp_tgt == 0x01796e80u) && std::binary_search(pdata_starts.begin(), pdata_starts.end(), 0x01c83a20u);
            }
        }
        check_cond(ok, "helper engine RVA verified in .pdata (or verified operator delete frameless thunk)");
    }
}

// ============================================================================
// Test 2: V314PlanetModCache + AVX2/Scalar Scan + v314_compute_max_job_slots_exact
// ============================================================================
void test_planet_max_job_slots_parity() {
    std::printf("[Test 2] V314PlanetModCache, 3-ID AVX2/scalar scan & GetMaxJobSlots exact math...\n");

    const bool has_avx2 = mts::v314::v314_cpu_supports_avx2();
    constexpr int32_t kNumDefs = 512;
    std::vector<uint8_t> mod_defs(static_cast<size_t>(kNumDefs) * mts::v314::pops_trade_rva::kModDefStride, 0u);
    for (int32_t m = 0; m < kNumDefs; ++m) {
        if ((m % 3) == 0) {
            *reinterpret_cast<uint32_t*>(
                mod_defs.data() + static_cast<size_t>(m) * mts::v314::pops_trade_rva::kModDefStride +
                mts::v314::pops_trade_rva::kModDefFlagsOff) = (1u << 5);
        }
    }

    // Exact instruction-level reference for 0x00ae8400..0x00ae8715
    auto ref_get_max_job_slots = [&](
        const std::vector<int32_t>& ids,
        const std::vector<int64_t>& vals16,
        int32_t scale_int,
        int64_t scale_fix,
        int32_t id0,
        int32_t id1,
        int32_t id2) -> int32_t
    {
        auto find_first = [&](int32_t target, int64_t* out_v) -> bool {
            for (size_t i = 0; i < ids.size(); ++i) {
                if (ids[i] == target) {
                    *out_v = vals16[i * 2u];
                    return true;
                }
            }
            return false;
        };
        auto clamp_v = [&](int32_t id, int64_t v) -> int64_t {
            const uint32_t fl = *reinterpret_cast<const uint32_t*>(
                mod_defs.data() + static_cast<size_t>(id) * 0x80u + 0x78u);
            if ((fl >> 5) & 1u) {
                if (v < 0) return 0;
                if (v > 100000LL) return 100000LL;
            }
            return v;
        };

        const int64_t r13 = 0x00000000ffffffffLL;
        const int64_t rdi = static_cast<int64_t>(scale_int) * 100000LL;
        int64_t rsi = 0;
        if (rdi > 0) {
            int64_t raw0 = 0;
            if (find_first(id0, &raw0)) {
                const int64_t rcx = clamp_v(id0, raw0);
                if (rcx > 0) {
                    const int64_t q     = 10000000000LL / rcx;
                    const int64_t denom = static_cast<int64_t>(static_cast<int32_t>(q / 100000LL)) * 100000LL;
                    if (denom > 0) {
                        rsi = (rdi >= 0x7fffffffffffffffLL) ? r13 : ((rdi * 100000LL) / denom);
                    }
                }
            }
        }

        const int64_t r8 = scale_fix;
        int64_t r9 = 0;
        if (r8 > 0) {
            int64_t rcx = r13;
            int64_t raw1 = 0;
            if (find_first(id1, &raw1)) {
                const int64_t v1 = clamp_v(id1, raw1);
                if (v1 != 0) {
                    rcx = 10000000000LL / v1;
                }
            }
            const int64_t denom = static_cast<int64_t>(static_cast<int32_t>(rcx / 100000LL)) * 100000LL;
            if (denom > 0) {
                r9 = (r8 >= 0x7fffffffffffffffLL) ? r13 : ((r8 * 100000LL) / denom);
            }
        }

        int64_t rbx = 0;
        int64_t raw2 = 0;
        if (find_first(id2, &raw2)) {
            rbx = clamp_v(id2, raw2);
        }

        return static_cast<int32_t>(rbx / 100000LL) +
               static_cast<int32_t>(r9  / 100000LL) +
               static_cast<int32_t>(rsi / 100000LL);
    };

    uint64_t rng = 0xCAFEBABE12345678ULL;
    mts::v314::V314PlanetModCache cache;
    bool all_match = true;

    for (int trial = 0; trial < 500; ++trial) {
        const int32_t cnt = static_cast<int32_t>(xorshift64(rng) % 180ULL);
        std::vector<int32_t> ids(static_cast<size_t>(cnt));
        std::vector<int64_t> vals16(static_cast<size_t>(cnt) * 2u, 0LL);
        for (int32_t i = 0; i < cnt; ++i) {
            ids[static_cast<size_t>(i)]          = static_cast<int32_t>(xorshift64(rng) % static_cast<uint64_t>(kNumDefs));
            vals16[static_cast<size_t>(i) * 2u]  = static_cast<int64_t>(xorshift64(rng) % 2000000ULL) - 400000LL;
            vals16[static_cast<size_t>(i) * 2u + 1u] = 0x77777777LL;
        }

        cache.build(&ids, &vals16, ids.data(), vals16.data(), cnt);

        for (int q = 0; q < 25; ++q) {
            const int32_t scale_int = static_cast<int32_t>(xorshift64(rng) % 150ULL) - 10;
            // Include occasional large scale_fix >= 4.3e9 to test the r13 = 0x00000000ffffffffLL sentinel path!
            const int64_t scale_fix = (q == 24)
                                          ? static_cast<int64_t>(xorshift64(rng) % 20000000000ULL)
                                          : (static_cast<int64_t>(xorshift64(rng) % 15000000ULL) - 500000LL);
            const int32_t id0 = static_cast<int32_t>(xorshift64(rng) % static_cast<uint64_t>(kNumDefs));
            const int32_t id1 = static_cast<int32_t>(xorshift64(rng) % static_cast<uint64_t>(kNumDefs));
            const int32_t id2 = static_cast<int32_t>(xorshift64(rng) % static_cast<uint64_t>(kNumDefs));

            const int32_t expected = ref_get_max_job_slots(ids, vals16, scale_int, scale_fix, id0, id1, id2);

            // 1) Cache path
            int64_t cr0 = 0, cr1 = 0, cr2 = 0;
            const bool cf0 = cache.lookup_raw(id0, &cr0);
            const bool cf1 = cache.lookup_raw(id1, &cr1);
            const bool cf2 = cache.lookup_raw(id2, &cr2);
            const int32_t got_cache = mts::v314::v314_compute_max_job_slots_exact(
                scale_int, scale_fix, id0, cf0, cr0, id1, cf1, cr1, id2, cf2, cr2, mod_defs.data());

            // 2) Scalar 3-ID scan path
            bool sf0 = false, sf1 = false, sf2 = false;
            int64_t sr0 = 0, sr1 = 0, sr2 = 0;
            mts::v314::v314_scan_planet_mods_3(
                ids.data(), vals16.data(), cnt, id0, id1, id2,
                &sf0, &sf1, &sf2, &sr0, &sr1, &sr2, false);
            const int32_t got_scalar = mts::v314::v314_compute_max_job_slots_exact(
                scale_int, scale_fix, id0, sf0, sr0, id1, sf1, sr1, id2, sf2, sr2, mod_defs.data());

            // 3) AVX2 3-ID scan path
            bool af0 = false, af1 = false, af2 = false;
            int64_t ar0 = 0, ar1 = 0, ar2 = 0;
            mts::v314::v314_scan_planet_mods_3(
                ids.data(), vals16.data(), cnt, id0, id1, id2,
                &af0, &af1, &af2, &ar0, &ar1, &ar2, has_avx2);
            const int32_t got_avx2 = mts::v314::v314_compute_max_job_slots_exact(
                scale_int, scale_fix, id0, af0, ar0, id1, af1, ar1, id2, af2, ar2, mod_defs.data());

            if (got_cache != expected || got_scalar != expected || got_avx2 != expected) {
                all_match = false;
                break;
            }
        }
        if (!all_match) break;
    }

    check_cond(all_match, "12,500 trials of GetMaxJobSlots cache/scalar/AVX2 match exact 0x00ae8400 reference");
}

// ============================================================================
// Test 3: Live X-Ray Hotspots — CalcHousingUsage (0x004d1160) & CalcPoliticalPower (0x004cb350)
// ============================================================================
void test_pop_housing_and_political_power_parity() {
    std::printf("[Test 3] CPop::CalcHousingUsage (7->1 AVX2) & CalcPoliticalPower (2->1 AVX2) parity...\n");

    const bool has_avx2 = mts::v314::v314_cpu_supports_avx2();
    constexpr int32_t kNumDefs = 64;
    std::vector<uint8_t> mod_defs(static_cast<size_t>(kNumDefs) * 0x80u, 0u);
    uint64_t rng = 0x9988776655443322ULL;

    for (int32_t m = 0; m < kNumDefs; ++m) {
        if ((m & 1) == 0) {
            *reinterpret_cast<uint32_t*>(mod_defs.data() + static_cast<size_t>(m) * 0x80u + 0x78u) = (1u << 5);
        }
        // Set min_floor (+0x70) to -90000 or 10000 randomly
        *reinterpret_cast<int64_t*>(mod_defs.data() + static_cast<size_t>(m) * 0x80u + 0x70u) =
            (m % 4 == 0) ? 10000LL : -90000LL;
    }

    auto ref_lookup_clamped = [&](const std::vector<int32_t>& ids, const std::vector<int64_t>& vals16, int32_t id) -> int64_t {
        for (size_t i = 0; i < ids.size(); ++i) {
            if (ids[i] == id) {
                return mts::v314::v314_clamp_planet_mod_val(id, vals16[i * 2u], mod_defs.data());
            }
        }
        return 0LL;
    };

    bool housing_ok = true;
    bool polpow_ok  = true;

    for (int trial = 0; trial < 1000; ++trial) {
        const int32_t cnt = static_cast<int32_t>(xorshift64(rng) % 96ULL);
        std::vector<int32_t> ids(static_cast<size_t>(cnt));
        std::vector<int64_t> vals16(static_cast<size_t>(cnt) * 2u, 0LL);
        for (int32_t i = 0; i < cnt; ++i) {
            ids[static_cast<size_t>(i)]         = static_cast<int32_t>(xorshift64(rng) % 32ULL);
            vals16[static_cast<size_t>(i) * 2u] = static_cast<int64_t>(xorshift64(rng) % 600000ULL) - 250000LL;
        }

        // Housing parity (both arch_use_id10 = false and true)
        for (int arch = 0; arch <= 1; ++arch) {
            const bool use10 = (arch != 0);
            const int64_t base_sum =
                ref_lookup_clamped(ids, vals16, 6) +
                ref_lookup_clamped(ids, vals16, 7) +
                ref_lookup_clamped(ids, vals16, 11) +
                ref_lookup_clamped(ids, vals16, 12);
            const int64_t mult_sum =
                100000LL +
                ref_lookup_clamped(ids, vals16, 8) +
                ref_lookup_clamped(ids, vals16, 13) +
                ref_lookup_clamped(ids, vals16, use10 ? 10 : 9);
            int64_t ref_h = (mult_sum * base_sum) / 100000LL;
            if (ref_h < 0) ref_h = 0LL;

            const int64_t got_sc = mts::v314::v314_compute_pop_housing_exact(
                ids.data(), vals16.data(), cnt, use10, mod_defs.data(), false);
            const int64_t got_av = mts::v314::v314_compute_pop_housing_exact(
                ids.data(), vals16.data(), cnt, use10, mod_defs.data(), has_avx2);
            if (got_sc != ref_h || got_av != ref_h) {
                housing_ok = false;
            }
        }

        // Political power parity
        const int64_t base_pp   = static_cast<int64_t>(xorshift64(rng) % 500000ULL) + 50000LL;
        const bool has_cat      = ((trial % 3) != 0);
        const int32_t cat_mod   = has_cat ? static_cast<int32_t>(2 + (xorshift64(rng) % 28ULL)) : 0x7fffffff;

        int64_t m1 = 100000LL + ref_lookup_clamped(ids, vals16, 1);
        const int64_t fl1 = *reinterpret_cast<const int64_t*>(mod_defs.data() + 1u * 0x80u + 0x70u);
        if (fl1 > m1) m1 = fl1;
        int64_t ref_pp = (m1 * base_pp) / 100000LL;
        if (has_cat) {
            int64_t m2 = 100000LL + ref_lookup_clamped(ids, vals16, cat_mod);
            const int64_t flc = *reinterpret_cast<const int64_t*>(mod_defs.data() + static_cast<size_t>(cat_mod) * 0x80u + 0x70u);
            if (flc > m2) m2 = flc;
            ref_pp = (m2 * ref_pp) / 100000LL;
        }

        const int64_t got_pp_sc = mts::v314::v314_compute_pop_political_power_exact(
            ids.data(), vals16.data(), cnt, base_pp, has_cat, cat_mod, mod_defs.data(), false);
        const int64_t got_pp_av = mts::v314::v314_compute_pop_political_power_exact(
            ids.data(), vals16.data(), cnt, base_pp, has_cat, cat_mod, mod_defs.data(), has_avx2);
        if (got_pp_sc != ref_pp || got_pp_av != ref_pp) {
            polpow_ok = false;
        }
    }

    check_cond(housing_ok, "2,000 CalcHousingUsage (7->1 AVX2/scalar) trials match 7-loop vanilla reference");
    check_cond(polpow_ok,  "1,000 CalcPoliticalPower (2->1 AVX2/scalar) trials match 2-loop vanilla reference");
}

// ============================================================================
// Test 4: V314PopEquivKey Sensitivity & 20,000-Pop Memoization Stress Test
// ============================================================================
void test_pop_equiv_key_and_cache() {
    std::printf("[Test 4] V314PopEquivKey 19-field sensitivity & 20,000-pop memoization parity...\n");

    constexpr int32_t kNumJobs = 68;
    mts::v314::V314PopEquivCache cache;
    cache.reset_for_epoch(2450 * 360, 882000, kNumJobs);

    mts::v314::V314PopEquivKey base_k{};
    base_k.planet_ptr          = 0x10002000ULL;
    base_k.planet_env_hash     = 0xAABBCCDDEEFF0011ULL;
    base_k.category_ptr        = 0x20003000ULL;
    base_k.current_job_ptr     = 0x30004000ULL;
    base_k.previous_job_ptr    = 0x30005000ULL;
    base_k.extra_410_ptr       = 0x40006000ULL;
    base_k.ethics_u64          = 0x0000000300000007ULL;
    base_k.traits_hash         = 0x778899AABBCCDDEEULL;
    base_k.prev_cur_job_weight = 1250000LL;
    base_k.happiness           = 75000LL;
    base_k.power_4f0           = 200000LL;
    base_k.crime_4f8           = 15000LL;
    base_k.timer_4d0           = 10LL;
    base_k.timer_4d8           = 20LL;
    base_k.timer_4e0           = 30LL;
    base_k.species_handle      = 0x0001002Au;
    base_k.faction_handle      = 0x00020005u;
    base_k.status_flags_500    = 0x00000700u;
    base_k.extra_flags_6e0     = 0x00000020u;

    std::vector<int64_t> base_w(kNumJobs);
    for (int32_t j = 0; j < kNumJobs; ++j) base_w[static_cast<size_t>(j)] = (j + 1) * 100000LL;

    cache.insert(base_k, base_k.hash64(), base_w.data(), kNumJobs);
    const int64_t* hit0 = cache.lookup(base_k, base_k.hash64());
    check_cond(hit0 != nullptr && std::memcmp(hit0, base_w.data(), kNumJobs * sizeof(int64_t)) == 0,
               "exact V314PopEquivKey match returns bit-identical job weights");

    // Verify mutating EVERY SINGLE ONE of the 19 fields causes a clean cache miss (0 false aliasing!)
    auto check_miss_on = [&](auto mutator, const char* field_msg) {
        mts::v314::V314PopEquivKey k2 = base_k;
        mutator(k2);
        check_cond(cache.lookup(k2, k2.hash64()) == nullptr, field_msg);
    };

    check_miss_on([](auto& k) { k.planet_ptr += 0x100; },          "miss on planet_ptr change");
    check_miss_on([](auto& k) { k.planet_env_hash ^= 1ULL; },      "miss on planet_env_hash (necro_apprentice) change");
    check_miss_on([](auto& k) { k.category_ptr += 0x80; },         "miss on category_ptr change");
    check_miss_on([](auto& k) { k.current_job_ptr += 0x80; },      "miss on current_job_ptr change");
    check_miss_on([](auto& k) { k.previous_job_ptr += 0x80; },     "miss on previous_job_ptr change");
    check_miss_on([](auto& k) { k.extra_410_ptr += 8; },           "miss on extra_410_ptr change");
    check_miss_on([](auto& k) { k.ethics_u64 ^= 1ULL; },           "miss on ethics_u64 change");
    check_miss_on([](auto& k) { k.traits_hash ^= 1ULL; },          "miss on traits_hash change");
    check_miss_on([](auto& k) { k.prev_cur_job_weight += 100; },   "miss on prev_cur_job_weight hysteresis change");
    check_miss_on([](auto& k) { k.happiness -= 5000; },            "miss on happiness change");
    check_miss_on([](auto& k) { k.power_4f0 += 1000; },            "miss on power_4f0 change");
    check_miss_on([](auto& k) { k.crime_4f8 += 500; },             "miss on crime_4f8 change");
    check_miss_on([](auto& k) { k.timer_4d0 += 1; },               "miss on timer_4d0 change");
    check_miss_on([](auto& k) { k.timer_4d8 += 1; },               "miss on timer_4d8 change");
    check_miss_on([](auto& k) { k.timer_4e0 += 1; },               "miss on timer_4e0 change");
    check_miss_on([](auto& k) { k.species_handle += 1; },          "miss on species_handle change");
    check_miss_on([](auto& k) { k.faction_handle += 1; },          "miss on faction_handle change");
    check_miss_on([](auto& k) { k.status_flags_500 ^= 0x100u; },   "miss on status_flags_500 change");
    check_miss_on([](auto& k) { k.extra_flags_6e0 ^= 0x20u; },     "miss on extra_flags_6e0 change");

    // Epoch advance invalidation
    cache.reset_for_epoch(2450 * 360 + 1, 882001, kNumJobs);
    check_cond(cache.lookup(base_k, base_k.hash64()) == nullptr, "epoch tick advance invalidates stale cache entries");

    // 20,000-pop galaxy simulation across 400 colonies (~50 pops/colony, ~6 archetypes/colony => >85% hit rate & 0 mismatches!)
    uint64_t hits   = 0;
    uint64_t misses = 0;
    bool parity_ok  = true;

    auto synth_eval_weights = [](const mts::v314::V314PopEquivKey& k, int64_t* out) {
        uint64_t seed = k.hash64();
        for (int32_t j = 0; j < kNumJobs; ++j) {
            seed = xorshift64(seed);
            out[j] = static_cast<int64_t>(seed % 10000000ULL);
        }
    };

    int64_t ref_buf[kNumJobs];
    for (uint32_t col = 0; col < 400; ++col) {
        for (uint32_t p = 0; p < 50; ++p) {
            const uint32_t arch = p % 5u;
            mts::v314::V314PopEquivKey pk = base_k;
            pk.planet_ptr      = 0x50000000ULL + col * 0x2000ULL;
            pk.planet_env_hash = 0x111100000000ULL + col * 97ULL;
            pk.species_handle  = (col % 12u) * 8u + (arch % 3u);
            pk.current_job_ptr = 0x70000000ULL + arch * 0x900ULL;
            pk.ethics_u64      = arch;

            synth_eval_weights(pk, ref_buf);
            const uint64_t h = pk.hash64();
            const int64_t* got = cache.lookup(pk, h);
            if (got != nullptr) {
                ++hits;
                if (std::memcmp(got, ref_buf, sizeof(ref_buf)) != 0) {
                    parity_ok = false;
                }
            } else {
                ++misses;
                cache.insert(pk, h, ref_buf, kNumJobs);
            }
        }
    }

    check_cond(parity_ok, "20,000-pop synthetic RecalcCachedData memoization is 100% bit-exact (incl. rollover)");
    check_cond(hits >= 15000 && (hits + misses) == 20000, "20,000-pop pass achieves >=75% cache hit rate");
}

// ============================================================================
// Test 5: StarbaseBoundedBfsVisit (0x01370050) Order-Exact & Distance-Exact Parity
// ============================================================================
void test_starbase_bounded_bfs_parity() {
    std::printf("[Test 5] StarbaseBoundedBfsVisit (0x01370050) 1,000-star order & distance parity...\n");

    constexpr int32_t kNumStars = 1000;
    uint64_t rng = 0x13579BDF2468ACE0ULL;

    std::vector<std::vector<int32_t>> adj(kNumStars);
    std::vector<int32_t> owner(kNumStars, 0);

    // Build connected hyperlane backbone + random chords + 25-gateway clique
    for (int32_t i = 1; i < kNumStars; ++i) {
        const int32_t p = static_cast<int32_t>(xorshift64(rng) % static_cast<uint64_t>(std::min(i, 15)));
        const int32_t u = i - 1 - p;
        adj[static_cast<size_t>(i)].push_back(u);
        adj[static_cast<size_t>(u)].push_back(i);
        owner[static_cast<size_t>(i)] = (i % 7 == 0) ? 1 : 0; // ~85% owned by empire 0, ~15% foreign border blocks
    }
    for (int32_t e = 0; e < 1200; ++e) {
        const int32_t u = static_cast<int32_t>(xorshift64(rng) % kNumStars);
        const int32_t v = static_cast<int32_t>(xorshift64(rng) % kNumStars);
        if (u != v) {
            adj[static_cast<size_t>(u)].push_back(v);
            adj[static_cast<size_t>(v)].push_back(u);
        }
    }
    // Add a 20-gateway clique among empire-0 systems
    std::vector<int32_t> gw;
    for (int32_t g = 0; g < 20; ++g) {
        const int32_t s = g * 43;
        owner[static_cast<size_t>(s)] = 0;
        gw.push_back(s);
    }
    for (int32_t u : gw) {
        for (int32_t v : gw) {
            if (u != v && std::find(adj[static_cast<size_t>(u)].begin(), adj[static_cast<size_t>(u)].end(), v) ==
                              adj[static_cast<size_t>(u)].end()) {
                adj[static_cast<size_t>(u)].push_back(v);
            }
        }
    }

    // Exact vanilla reference of 0x01370050 + 0x013706b0 + 0x01370850 (sorted vector + upper_bound + erase + pop_back)
    auto ref_vanilla_bfs = [&](int32_t start_sys, bool start_valid, int32_t max_r, int32_t country_id) {
        std::vector<std::pair<int32_t, int32_t>> visits;
        if (!start_valid) return visits;

        std::vector<int32_t> pos_map(kNumStars, -1);
        struct QItem { int32_t sys; int32_t rem; };
        std::vector<QItem> q;

        auto insert_or_improve = [&](int32_t sys, int32_t rem) {
            const int32_t pos = pos_map[static_cast<size_t>(sys)];
            if (pos == -2) return;
            if (pos >= 0) {
                if (q[static_cast<size_t>(pos)].rem >= rem) return;
                q.erase(q.begin() + pos);
            }
            // Exact upper_bound on ascending `rem` (0x013708d2..0x01370909: `cmp ebp, [mid].rem; jae right`)
            auto it = std::upper_bound(q.begin(), q.end(), rem, [](int32_t val, const QItem& item) {
                return val < item.rem;
            });
            q.insert(it, QItem{sys, rem});
            for (size_t idx = 0; idx < q.size(); ++idx) {
                pos_map[static_cast<size_t>(q[idx].sys)] = static_cast<int32_t>(idx);
            }
        };

        insert_or_improve(start_sys, max_r);
        while (!q.empty()) {
            const QItem cur = q.back();
            q.pop_back();
            pos_map[static_cast<size_t>(cur.sys)] = -2;
            visits.emplace_back(cur.sys, max_r - cur.rem);
            if (cur.rem != 0) {
                for (int32_t nb : adj[static_cast<size_t>(cur.sys)]) {
                    if (owner[static_cast<size_t>(nb)] == country_id) {
                        insert_or_improve(nb, cur.rem - 1);
                    }
                }
            }
        }
        return visits;
    };

    mts::v314::V314BoundedBfsScratch sc;
    bool all_ok = true;

    // Test invalid start_sys + range == 0 + ranges 1..16 across 300 random starbases
    for (int trial = 0; trial < 300; ++trial) {
        const int32_t start = static_cast<int32_t>(xorshift64(rng) % kNumStars);
        const bool valid    = (trial != 0);
        const int32_t max_r = (trial < 40) ? 0 : static_cast<int32_t>(1 + (xorshift64(rng) % 14ULL));
        const int32_t cid   = owner[static_cast<size_t>(start)];

        const auto expected = ref_vanilla_bfs(start, valid, max_r, cid);
        std::vector<std::pair<int32_t, int32_t>> got;
        mts::v314::v314_run_bounded_bfs_exact(
            sc, kNumStars, start, valid, max_r,
            [&](int32_t u, auto&& emit_nb) {
                for (int32_t nb : adj[static_cast<size_t>(u)]) {
                    if (owner[static_cast<size_t>(nb)] == cid) {
                        emit_nb(nb);
                    }
                }
            },
            [&](int32_t u, int32_t dist) {
                got.emplace_back(u, dist);
            });

        if (got != expected) {
            all_ok = false;
            std::printf("    BFS mismatch on trial=%d start=%d range=%d got_n=%zu exp_n=%zu\n",
                        trial, start, max_r, got.size(), expected.size());
            break;
        }
    }

    check_cond(all_ok, "300 1,000-star Bounded BFS trials (range 0..14 + gateways) match vanilla visit order & dist 100%");
}

// ============================================================================
// Test 6: TradeRouteFindPath (0x0136f110) Dijkstra + Hop Tie-Break + Gateway Parity
// ============================================================================
void test_trade_route_dijkstra_parity() {
    std::printf("[Test 6] TradeRouteFindPath (0x0136f110) 1,000-star Dijkstra & equal-cost tie-break parity...\n");

    constexpr int32_t kNumStars = 1000;
    uint64_t rng = 0xA5A5F0F012348765ULL;

    struct FakeSys {
        uint8_t pad[8];
        uint32_t handle;
    };
    std::vector<FakeSys> fake_sys(kNumStars);
    for (int32_t i = 0; i < kNumStars; ++i) {
        // Put generation bits in upper 16 bits and index in low 16 bits, matching Stellaris handles!
        fake_sys[static_cast<size_t>(i)].handle = (0x05000000u) | static_cast<uint32_t>(i);
    }

    struct Edge {
        int16_t dst;
        int32_t is_bypass;
    };
    std::vector<std::vector<Edge>> edges(kNumStars);
    std::vector<uint8_t> passable(kNumStars, 1u);

    // Hyperlanes (leave nodes 990..999 disconnected to test unreachable -100000 path!)
    constexpr int32_t kMainComponent = 990;
    for (int32_t i = 1; i < kMainComponent; ++i) {
        const int32_t p = static_cast<int32_t>(xorshift64(rng) % static_cast<uint64_t>(std::min(i, 10)));
        const int32_t u = i - 1 - p;
        edges[static_cast<size_t>(i)].push_back(Edge{static_cast<int16_t>(u), 0});
        edges[static_cast<size_t>(u)].push_back(Edge{static_cast<int16_t>(i), 0});
    }
    for (int32_t e = 0; e < 1400; ++e) {
        const int32_t u = static_cast<int32_t>(xorshift64(rng) % kMainComponent);
        const int32_t v = static_cast<int32_t>(xorshift64(rng) % kMainComponent);
        if (u != v) {
            edges[static_cast<size_t>(u)].push_back(Edge{static_cast<int16_t>(v), 0});
            edges[static_cast<size_t>(v)].push_back(Edge{static_cast<int16_t>(u), 0});
        }
    }
    // 10% forbidden/hostile systems
    for (int32_t i = 0; i < kMainComponent; ++i) {
        if ((i % 11) == 5) passable[static_cast<size_t>(i)] = 0u;
    }
    // 25-node 0-cost gateway clique + wormhole pairs (creates abundant equal-cost hop-count ties!)
    std::vector<int16_t> gw;
    for (int32_t g = 0; g < 25; ++g) {
        const int16_t s = static_cast<int16_t>(g * 37);
        passable[static_cast<size_t>(s)] = 1u;
        gw.push_back(s);
    }
    for (int16_t u : gw) {
        for (int16_t v : gw) {
            if (u != v) edges[static_cast<size_t>(u)].push_back(Edge{v, 1});
        }
    }

    // Exact instruction-level reference of vanilla 0x0136f110 (with MSVC std::pop_heap right-child tie-break)
    auto ref_vanilla_dijkstra = [&](int16_t src, int16_t dst, std::vector<mts::v314::V314TradePathHop>* out_path) -> int64_t {
        out_path->clear();
        std::vector<uint8_t> state(kNumStars, 0u);
        std::vector<int16_t> hpos(kNumStars, -1);
        std::vector<int16_t> parent(kNumStars, -1);
        std::vector<int64_t> cost(kNumStars, 0LL);
        std::vector<int32_t> via_byp(kNumStars, 0);
        std::vector<mts::v314::V314TradeHeapNode> hbuf(kNumStars);

        mts::v314::V314TradeMinHeap heap;
        heap.init(hbuf.data(), hpos.data());
        heap.push(src, 0LL);

        auto count_chain_hops = [&](int16_t node) -> int32_t {
            int32_t c = 0;
            for (int16_t cur = node; cur >= 0; cur = parent[static_cast<size_t>(cur)]) ++c;
            return c;
        };

        int16_t found = -1;
        while (!heap.empty()) {
            const auto top = heap.pop();
            const int16_t u = top.sys_idx;
            state[static_cast<size_t>(u)] = 2u;
            if (u == dst) {
                found = u;
                break;
            }
            for (const Edge& ed : edges[static_cast<size_t>(u)]) {
                const int16_t v = ed.dst;
                if (state[static_cast<size_t>(v)] == 2u || v == u) continue;
                if (!passable[static_cast<size_t>(v)]) {
                    state[static_cast<size_t>(v)] = 2u;
                    continue;
                }
                const int64_t nc = cost[static_cast<size_t>(u)] + (ed.is_bypass ? 0LL : 100000LL);
                if (state[static_cast<size_t>(v)] == 1u) {
                    const int64_t oc = cost[static_cast<size_t>(v)];
                    bool improve = (nc < oc);
                    if (!improve && nc == oc) {
                        const int32_t new_h = 1 + count_chain_hops(u);
                        const int32_t old_h = count_chain_hops(v);
                        improve = (new_h < old_h);
                    }
                    if (improve) {
                        parent[static_cast<size_t>(v)]  = u;
                        cost[static_cast<size_t>(v)]    = nc;
                        via_byp[static_cast<size_t>(v)] = ed.is_bypass;
                        heap.decrease_key(v, nc);
                    }
                } else {
                    state[static_cast<size_t>(v)]   = 1u;
                    parent[static_cast<size_t>(v)]  = u;
                    cost[static_cast<size_t>(v)]    = nc;
                    via_byp[static_cast<size_t>(v)] = ed.is_bypass;
                    heap.push(v, nc);
                }
            }
        }

        if (found < 0) return -100000LL;
        for (int16_t cur = found; cur >= 0; cur = parent[static_cast<size_t>(cur)]) {
            out_path->insert(out_path->begin(), mts::v314::V314TradePathHop{
                static_cast<int32_t>(fake_sys[static_cast<size_t>(cur)].handle),
                via_byp[static_cast<size_t>(cur)]});
        }
        return cost[static_cast<size_t>(found)];
    };

    mts::v314::V314TradeDijkstraScratch sc;
    bool all_ok = true;

    for (int trial = 0; trial < 300; ++trial) {
        int16_t src = static_cast<int16_t>(xorshift64(rng) % kMainComponent);
        int16_t dst = (trial == 0)
                          ? src // src == dst self-path
                          : ((trial < 15)
                                 ? static_cast<int16_t>(990 + (trial % 10)) // unreachable component
                                 : static_cast<int16_t>(xorshift64(rng) % kMainComponent));
        passable[static_cast<size_t>(src)] = 1u;

        std::vector<mts::v314::V314TradePathHop> exp_path;
        const int64_t exp_cost = ref_vanilla_dijkstra(src, dst, &exp_path);

        int32_t got_hops = 0;
        const int64_t got_cost = mts::v314::v314_run_trade_dijkstra_exact(
            sc,
            kNumStars,
            src,
            &fake_sys[static_cast<size_t>(src)],
            fake_sys[static_cast<size_t>(src)].handle,
            &fake_sys[static_cast<size_t>(dst)],
            [&](int16_t u, const void* /*u_ptr*/, auto&& emit_edge) {
                for (const Edge& ed : edges[static_cast<size_t>(u)]) {
                    const int16_t v = ed.dst;
                    emit_edge(v, &fake_sys[static_cast<size_t>(v)], ed.is_bypass, [&]() noexcept {
                        return passable[static_cast<size_t>(v)] != 0u;
                    });
                }
            },
            &got_hops);

        if (got_cost != exp_cost || static_cast<size_t>(got_hops) != exp_path.size()) {
            all_ok = false;
            std::printf("    Dijkstra cost/len mismatch trial=%d src=%d dst=%d got=(%lld,%d) exp=(%lld,%zu)\n",
                        trial, src, dst, static_cast<long long>(got_cost), got_hops,
                        static_cast<long long>(exp_cost), exp_path.size());
            break;
        }
        for (int32_t k = 0; k < got_hops; ++k) {
            if (sc.rev_hops[k].sys_handle != exp_path[static_cast<size_t>(k)].sys_handle ||
                sc.rev_hops[k].is_bypass  != exp_path[static_cast<size_t>(k)].is_bypass)
            {
                all_ok = false;
                break;
            }
        }
        if (!all_ok) break;
    }

    check_cond(all_ok, "300 1,000-star Dijkstra trials (gateways, blocked systems, hop tie-breaks, unreachable) match 100%");
}

// ============================================================================
// Test 7: Module Lifecycle, Config Fallback Keys & JSON Telemetry Contract
// ============================================================================
void test_lifecycle_config_and_json() {
    std::printf("[Test 7] Module config gating, fallback keys, JSON output & clean shutdown...\n");

    SetEnvironmentVariableW(L"MTS_OPT_V314_POPS",   nullptr);
    SetEnvironmentVariableW(L"MTS_OPT_V314_TRADE",  nullptr);
    SetEnvironmentVariableW(L"MTS_OPT_DAILY",       nullptr);
    SetEnvironmentVariableW(L"MTS_OPT_S4_AI",       nullptr);
    SetEnvironmentVariableW(L"MTS_OPT_AI",          nullptr);
    SetEnvironmentVariableW(L"MTS_OPT_S4_DAILY",    nullptr);
    SetEnvironmentVariableW(L"MTS_V314_POPS_VERIFY",nullptr);
    SetEnvironmentVariableW(L"MTS_V314_TRADE_VERIFY",nullptr);

    mts::MtContext ctx{};
    ctx.exe_base = 0;

    // 1. Default disabled when all flags unset
    const mts::OptModuleResult r_off = mts::v314::init_opt_pops_trade(ctx);
    check_cond(!r_off.enabled && !r_off.installed && r_off.hooks_failed == 0,
               "disabled cleanly when all MTS_OPT_* env vars unset");

    // 2. Fallback enable via MTS_OPT_DAILY=1 (Pops) and MTS_OPT_AI=1 (Trade), guarded on exe_base==0
    SetEnvironmentVariableW(L"MTS_OPT_DAILY", L"1");
    const mts::OptModuleResult r_fb_pops = mts::v314::init_opt_pops_trade(ctx);
    check_cond(r_fb_pops.enabled && r_fb_pops.hooks_failed == 1,
               "MTS_OPT_DAILY=1 enables Pops fallback & guards exe_base==0");
    SetEnvironmentVariableW(L"MTS_OPT_DAILY", nullptr);

    SetEnvironmentVariableW(L"MTS_OPT_S4_DAILY", L"1");
    const mts::OptModuleResult r_fb_trade = mts::v314::init_opt_pops_trade(ctx);
    check_cond(r_fb_trade.enabled && r_fb_trade.hooks_failed == 1,
               "MTS_OPT_S4_DAILY=1 enables Trade fallback & guards exe_base==0");
    SetEnvironmentVariableW(L"MTS_OPT_S4_DAILY", nullptr);

    // 3. Explicit MTS_OPT_V314_POPS=1 / MTS_OPT_V314_TRADE=1 + verify strides + JSON format
    SetEnvironmentVariableW(L"MTS_OPT_V314_POPS",    L"1");
    SetEnvironmentVariableW(L"MTS_OPT_V314_TRADE",   L"1");
    SetEnvironmentVariableW(L"MTS_V314_POPS_VERIFY", L"1");
    SetEnvironmentVariableW(L"MTS_V314_TRADE_VERIFY",L"8");
    const mts::OptModuleResult r_on = mts::v314::init_opt_pops_trade(ctx);
    check_cond(r_on.enabled, "explicit MTS_OPT_V314_POPS=1 & MTS_OPT_V314_TRADE=1 enable module");

    char json_buf[2048] = {};
    size_t pos = 0;
    mts::v314::append_opt_pops_trade_json(json_buf, sizeof(json_buf), &pos);
    check_cond(pos > 64 && json_buf[0] == '{' && json_buf[pos - 1] == '}',
               "append_opt_pops_trade_json emits well-formed JSON object");
    check_cond(std::strstr(json_buf, "\"pops_verify_stride\": 1") != nullptr &&
               std::strstr(json_buf, "\"trade_verify_stride\": 8") != nullptr &&
               std::strstr(json_buf, "\"pops_verify_fail\": 0") != nullptr &&
               std::strstr(json_buf, "\"trade_verify_fail\": 0") != nullptr,
               "JSON telemetry reports verify strides and 0 verify failures");

    mts::v314::shutdown_opt_pops_trade(false);
}

// ============================================================================
// Test 8: Live 8/8 Detour Installation & Shadow Verifier End-to-End Execution
// ============================================================================
namespace live_sim {

uint8_t* g_base = nullptr;

// Helper stubs placed inside synthetic exe image
void __fastcall stub_pop_precalc(void* pop_void) {
    auto* pop = static_cast<uint8_t*>(pop_void);
    *reinterpret_cast<uint32_t*>(pop + mts::v314::pops_trade_rva::kPopStatusFlagsOff) |= 0x0700u;
}

void __fastcall stub_pdx_reserve_i64(void* arr_void, int32_t new_cap) {
    auto* arr = static_cast<uint8_t*>(arr_void);
    const int32_t old_cap = *reinterpret_cast<const int32_t*>(arr + 0x10);
    if (new_cap <= old_cap) return;
    auto* nb = static_cast<int64_t*>(std::calloc(static_cast<size_t>(new_cap), sizeof(int64_t)));
    int64_t* old_p = *reinterpret_cast<int64_t**>(arr + 0x08);
    const int32_t sz = *reinterpret_cast<const int32_t*>(arr + 0x14);
    if (old_p && sz > 0) {
        std::memcpy(nb, old_p, static_cast<size_t>(sz) * sizeof(int64_t));
    }
    std::free(old_p);
    *reinterpret_cast<int64_t**>(arr + 0x08) = nb;
    *reinterpret_cast<int32_t*>(arr + 0x10)  = new_cap;
}

bool __fastcall stub_trade_can_enter(void* /*country*/, void* sys_void) {
    const auto* sys = static_cast<const uint8_t*>(sys_void);
    // Use byte at +0x10 of synthetic CGalacticObject as passable flag
    return sys[0x10] != 0u;
}

bool __fastcall stub_bypass_can_use(void* /*country*/, void* byp_void) {
    const auto* byp = static_cast<const uint8_t*>(byp_void);
    return byp[0x10] != 0u;
}

void* __fastcall stub_stellaris_new(size_t sz) {
    return std::calloc(1, sz);
}

void __fastcall stub_stellaris_delete(void* ptr, size_t /*sz*/) {
    std::free(ptr);
}

bool __fastcall stub_vtable_true(void*) { return true; }

const uint8_t* __fastcall stub_planet_get_mod_cont(void* sub_obj) {
    // Store mod_cont pointer right at [planet + 0x30] => [sub_obj + 0x08]
    return *reinterpret_cast<const uint8_t* const*>(static_cast<const uint8_t*>(sub_obj) + 0x08u);
}

// Reference original functions invoked via relocated trampolines!
void __fastcall ref_calc_avail_job_slots(void* planet, void* job_type_arg) {
    // Call detoured GetMaxJobSlots twice to exercise V314PlanetModCache O(1) hit path + shadow verify!
    using Fn = int32_t (__fastcall*)(void*, void*);
    auto fn = reinterpret_cast<Fn>(g_base + mts::v314::pops_trade_rva::kGetMaxJobSlots);
    int32_t* out = static_cast<int32_t*>(job_type_arg);
    void* job_ptr = *reinterpret_cast<void**>(static_cast<uint8_t*>(planet) + 0x38u);
    out[0] = fn(planet, job_ptr);
    out[1] = fn(planet, job_ptr);
}

int32_t __fastcall ref_get_max_job_slots(void* planet, void* job_void) {
    const auto* pl  = static_cast<const uint8_t*>(planet);
    const auto* job = static_cast<const uint8_t*>(job_void);
    const int32_t scale_int = *reinterpret_cast<const int32_t*>(pl + mts::v314::pops_trade_rva::kPlanetScaleIntOff);
    const int64_t scale_fix = *reinterpret_cast<const int64_t*>(pl + mts::v314::pops_trade_rva::kPlanetScaleFixOff);
    const auto* mc = *reinterpret_cast<const uint8_t* const*>(pl + 0x30u);
    const auto* ids = *reinterpret_cast<const int32_t* const*>(mc + 0x20u);
    const int32_t cnt = *reinterpret_cast<const int32_t*>(mc + 0x2cu);
    const auto* vals = *reinterpret_cast<const int64_t* const*>(mc + 0x48u);
    const auto* defs = *reinterpret_cast<const uint8_t* const*>(g_base + mts::v314::pops_trade_rva::kGlobalModDefsTablePtr);

    bool f0 = false, f1 = false, f2 = false;
    int64_t r0 = 0, r1 = 0, r2 = 0;
    const int32_t id0 = *reinterpret_cast<const int32_t*>(job + 0x3cu);
    const int32_t id1 = *reinterpret_cast<const int32_t*>(job + 0x40u);
    const int32_t id2 = *reinterpret_cast<const int32_t*>(job + 0x38u);
    mts::v314::v314_scan_planet_mods_3(ids, vals, cnt, id0, id1, id2, &f0, &f1, &f2, &r0, &r1, &r2, false);
    return mts::v314::v314_compute_max_job_slots_exact(scale_int, scale_fix, id0, f0, r0, id1, f1, r1, id2, f2, r2, defs);
}

void __fastcall ref_pop_calc_job_weights(void* pop_void, void* out_arr_void) {
    auto* pop = static_cast<const uint8_t*>(pop_void);
    auto* arr = static_cast<uint8_t*>(out_arr_void);
    stub_pdx_reserve_i64(arr, 4);
    int64_t* d = *reinterpret_cast<int64_t**>(arr + 0x08u);
    const uint32_t sp = *reinterpret_cast<const uint32_t*>(pop + mts::v314::pops_trade_rva::kPopSpeciesHandleOff);
    const int64_t hap = *reinterpret_cast<const int64_t*>(pop + mts::v314::pops_trade_rva::kPopHappinessOff);
    for (int i = 0; i < 4; ++i) {
        d[i] = static_cast<int64_t>(sp * 1000u + static_cast<uint32_t>(i) * 100u) + hap;
    }
    *reinterpret_cast<int32_t*>(arr + 0x14u) = 4;
}

void __fastcall ref_update_pop_job_weights(void* planet_void) {
    auto* pl = static_cast<uint8_t*>(planet_void);
    const uint32_t* ph = *reinterpret_cast<const uint32_t* const*>(pl + mts::v314::pops_trade_rva::kPlanetPopsPtrOff);
    const int32_t cnt  = *reinterpret_cast<const int32_t*>(pl + mts::v314::pops_trade_rva::kPlanetPopsCountOff);
    uint8_t* pool = *reinterpret_cast<uint8_t**>(g_base + mts::v314::pops_trade_rva::kPoolPop);
    uint8_t* slots= *reinterpret_cast<uint8_t**>(pool + 0x18u);

    // Exact vanilla 0x00ae0ac0 behavior: cache by (species_handle, cur_job_id, cat_id);
    // on cache hit (0x00ae0d42), copy cached weights without calling PreCalcJobWeights!
    struct Entry { uint32_t sp; int32_t job; int32_t cat; std::vector<int64_t> w; };
    std::vector<Entry> seen;

    for (int32_t i = 0; i < cnt; ++i) {
        uint8_t* p = *reinterpret_cast<uint8_t**>(slots + (ph[i] & 0xffffffu) * 16u + 8u);
        if ((*reinterpret_cast<uint32_t*>(p + mts::v314::pops_trade_rva::kPopStatusFlagsOff) & 1u) != 0u) continue;
        const uint32_t sp = *reinterpret_cast<const uint32_t*>(p + mts::v314::pops_trade_rva::kPopSpeciesHandleOff);
        const auto* cj    = *reinterpret_cast<const uint8_t* const*>(p + mts::v314::pops_trade_rva::kPopCurrentJobPtrOff);
        const auto* cc    = *reinterpret_cast<const uint8_t* const*>(p + mts::v314::pops_trade_rva::kPopCategoryPtrOff);
        const int32_t jid = *reinterpret_cast<const int32_t*>(cj + 0x08u);
        const int32_t cid = *reinterpret_cast<const int32_t*>(cc + 0x08u);

        bool hit = false;
        for (const auto& e : seen) {
            if (e.sp == sp && e.job == jid && e.cat == cid) {
                uint8_t* arr = p + mts::v314::pops_trade_rva::kPopJobWeightsOff;
                stub_pdx_reserve_i64(arr, static_cast<int32_t>(e.w.size()));
                std::memcpy(*reinterpret_cast<int64_t**>(arr + 0x08u), e.w.data(), e.w.size() * sizeof(int64_t));
                *reinterpret_cast<int32_t*>(arr + 0x14u) = static_cast<int32_t>(e.w.size());
                hit = true;
                break;
            }
        }
        if (!hit) {
            stub_pop_precalc(p);
            uint8_t* arr = p + mts::v314::pops_trade_rva::kPopJobWeightsOff;
            ref_pop_calc_job_weights(p, arr);
            const int64_t* wd = *reinterpret_cast<const int64_t* const*>(arr + 0x08u);
            const int32_t wsz = *reinterpret_cast<const int32_t*>(arr + 0x14u);
            seen.push_back(Entry{sp, jid, cid, std::vector<int64_t>(wd, wd + wsz)});
        }
    }
}

int64_t* __fastcall ref_pop_calc_housing(void* /*pop*/, int64_t* out_fp, const void* mod_void) {
    const auto* mv   = static_cast<const uint8_t*>(mod_void);
    const auto* ids  = *reinterpret_cast<const int32_t* const*>(mv + 0x10u);
    const int32_t c  = *reinterpret_cast<const int32_t*>(mv + 0x1cu);
    const auto* vals = *reinterpret_cast<const int64_t* const*>(mv + 0x38u);
    const auto* defs = *reinterpret_cast<const uint8_t* const*>(g_base + mts::v314::pops_trade_rva::kGlobalModDefsTablePtr);
    *out_fp = mts::v314::v314_compute_pop_housing_exact(ids, vals, c, true, defs, false);
    return out_fp;
}

int64_t* __fastcall ref_pop_calc_pol_power(void* /*pop*/, int64_t* out_fp, const void* mod_void, void* /*tt*/) {
    const auto* mv   = static_cast<const uint8_t*>(mod_void);
    const auto* ids  = *reinterpret_cast<const int32_t* const*>(mv + 0x10u);
    const int32_t c  = *reinterpret_cast<const int32_t*>(mv + 0x1cu);
    const auto* vals = *reinterpret_cast<const int64_t* const*>(mv + 0x38u);
    const auto* defs = *reinterpret_cast<const uint8_t* const*>(g_base + mts::v314::pops_trade_rva::kGlobalModDefsTablePtr);
    const int64_t bp = *reinterpret_cast<const int64_t*>(g_base + mts::v314::pops_trade_rva::kGlobalBasePolPowerFp);
    *out_fp = mts::v314::v314_compute_pop_political_power_exact(ids, vals, c, bp, true, 5, defs, false);
    return out_fp;
}

void __fastcall ref_starbase_bfs(void* visitor_void) {
    struct Vis { void** vtbl; uint8_t* start_sys; void* country; int32_t max_r; };
    auto* v = static_cast<Vis*>(visitor_void);
    using GetNode = void* (__fastcall*)(void*, void*);
    using OnVisit = void  (__fastcall*)(void*, void*, void*, int32_t);
    auto gn = reinterpret_cast<GetNode>(v->vtbl[0]);
    // Simple 2-node chain 0 -> 1 for live shadow verification test
    void* n0 = gn(visitor_void, v->start_sys);
    reinterpret_cast<OnVisit>((*reinterpret_cast<void***>(n0))[7])(n0, v->country, v->start_sys, 0);
    if (v->max_r >= 1) {
        uint8_t* pool  = *reinterpret_cast<uint8_t**>(g_base + mts::v314::pops_trade_rva::kPoolGalacticObject);
        uint8_t* slots = *reinterpret_cast<uint8_t**>(pool + 0x18u);
        uint8_t* sys1  = *reinterpret_cast<uint8_t**>(slots + 1u * 16u + 8u);
        void* n1 = gn(visitor_void, sys1);
        reinterpret_cast<OnVisit>((*reinterpret_cast<void***>(n1))[7])(n1, v->country, v->start_sys, 1);
    }
}

int64_t* __fastcall ref_trade_find_path(int64_t* out_cost, void* /*src*/, void* /*dst*/, void* list_void, void* /*country*/) {
    struct Node { int32_t h; int32_t byp; Node* prev; Node* next; uint8_t f; uint8_t pad[7]; };
    struct List { Node* head; Node* tail; int32_t size; int32_t pad; };
    auto* lst = static_cast<List*>(list_void);
    auto* n1  = static_cast<Node*>(stub_stellaris_new(0x20));
    auto* n0  = static_cast<Node*>(stub_stellaris_new(0x20));
    n0->h = 0x01000000; n0->byp = 0; n0->prev = nullptr; n0->next = n1;
    n1->h = 0x01000001; n1->byp = 0; n1->prev = n0;      n1->next = nullptr;
    lst->head = n0; lst->tail = n1; lst->size = 2;
    *out_cost = 100000LL;
    return out_cost;
}

int g_real_bfs_visits = 0;
void __fastcall real_bfs_on_visit(void*, void*, void*, int32_t) { ++g_real_bfs_visits; }
void* g_real_bfs_node_vtbl[8] = {
    nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr,
    reinterpret_cast<void*>(&real_bfs_on_visit)
};
void* g_real_bfs_node = &g_real_bfs_node_vtbl[0]; // pointer to vtable pointer!
struct RealNodeObj { void** vtbl; } g_real_node_obj{ g_real_bfs_node_vtbl };
void* __fastcall real_bfs_get_node(void*, void*) { return &g_real_node_obj; }
void* g_real_bfs_vis_vtbl[2] = { reinterpret_cast<void*>(&real_bfs_get_node), nullptr };

void emit_jmp_rax(uint8_t* p, void* fn) {
    p[0] = 0x48; p[1] = 0xB8;
    const uintptr_t addr = reinterpret_cast<uintptr_t>(fn);
    std::memcpy(p + 2, &addr, 8);
    p[10] = 0xFF; p[11] = 0xE0;
}

void write_stub_at(uint32_t rva, const uint8_t* prolog, size_t prolog_len,
                   const uint8_t* undo, size_t undo_len, void* target_fn) {
    uint8_t* dst = g_base + rva;
    std::memcpy(dst, prolog, prolog_len);
    if (undo_len > 0) std::memcpy(dst + prolog_len, undo, undo_len);
    emit_jmp_rax(dst + prolog_len + undo_len, target_fn);
}

} // namespace live_sim

void test_live_detours_and_shadow_verifiers() {
    std::printf("[Test 8] Live 8/8 detour installation & MTS_V314_{POPS,TRADE}_VERIFY=1 execution...\n");

    using namespace mts::v314::pops_trade_rva;
    uint8_t* slab = static_cast<uint8_t*>(
        VirtualAlloc(nullptr, 0x03011000u, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE));
    check_cond(slab != nullptr, "allocated 48 MB synthetic v3.14 image slab");
    if (!slab) return;
    live_sim::g_base = slab;

    // Install engine helper jump stubs
    live_sim::emit_jmp_rax(slab + kPopPreCalcJobWeights,    reinterpret_cast<void*>(&live_sim::stub_pop_precalc));
    live_sim::emit_jmp_rax(slab + kPdxArrayReserveInt64,    reinterpret_cast<void*>(&live_sim::stub_pdx_reserve_i64));
    live_sim::emit_jmp_rax(slab + kTradeCanEnterSystem,     reinterpret_cast<void*>(&live_sim::stub_trade_can_enter));
    live_sim::emit_jmp_rax(slab + kBypassCanCountryUse,     reinterpret_cast<void*>(&live_sim::stub_bypass_can_use));
    live_sim::emit_jmp_rax(slab + kStellarisOperatorNew,    reinterpret_cast<void*>(&live_sim::stub_stellaris_new));
    live_sim::emit_jmp_rax(slab + kStellarisOperatorDelete, reinterpret_cast<void*>(&live_sim::stub_stellaris_delete));

    // Install all 8 hooked target stubs with exact 12B v3.14 prologues + clean prologue undo -> ref_*
    {
        const uint8_t u1[] = { 0x48, 0x83, 0xC4, 0x20, 0x41, 0x5E, 0x41, 0x5D, 0x5F, 0x5E, 0x5B };
        live_sim::write_stub_at(kCalcAvailableJobSlots, kSigCalcAvailableJobSlots, 12, u1, sizeof(u1),
                                reinterpret_cast<void*>(&live_sim::ref_calc_avail_job_slots));
    }
    {
        const uint8_t p2[14] = { 0x40,0x55,0x41,0x56,0x48,0x83,0xec,0x38,0x48,0x8b,0x02,0x48,0x89,0xd0 };
        const uint8_t u2[]   = { 0x48, 0x83, 0xC4, 0x38, 0x41, 0x5E, 0x5D };
        live_sim::write_stub_at(kGetMaxJobSlots, p2, sizeof(p2), u2, sizeof(u2),
                                reinterpret_cast<void*>(&live_sim::ref_get_max_job_slots));
    }
    {
        const uint8_t p3[13] = { 0x48,0x89,0x4c,0x24,0x08,0x55,0x53,0x56,0x57,0x41,0x54,0x41,0x55 };
        const uint8_t u3[]   = { 0x41,0x5D, 0x41,0x5C, 0x5F, 0x5E, 0x5B, 0x5D };
        live_sim::write_stub_at(kUpdatePopJobWeights, p3, sizeof(p3), u3, sizeof(u3),
                                reinterpret_cast<void*>(&live_sim::ref_update_pop_job_weights));
    }
    {
        const uint8_t p4[13] = { 0x40,0x55,0x53,0x56,0x57,0x41,0x54,0x41,0x55,0x41,0x56,0x41,0x57 };
        const uint8_t u4[]   = { 0x41,0x5F, 0x41,0x5E, 0x41,0x5D, 0x41,0x5C, 0x5F, 0x5E, 0x5B, 0x5D };
        live_sim::write_stub_at(kPopCalcJobWeights, p4, sizeof(p4), u4, sizeof(u4),
                                reinterpret_cast<void*>(&live_sim::ref_pop_calc_job_weights));
    }
    {
        const uint8_t p5[15] = { 0x48,0x89,0x5c,0x24,0x08,0x48,0x89,0x6c,0x24,0x10,0x48,0x89,0x74,0x24,0x18 };
        live_sim::write_stub_at(kPopCalcHousingUsage, p5, sizeof(p5), nullptr, 0,
                                reinterpret_cast<void*>(&live_sim::ref_pop_calc_housing));
    }
    {
        const uint8_t u6[] = { 0x41,0x5D, 0x41,0x5C, 0x5F, 0x5E, 0x5D };
        live_sim::write_stub_at(kPopCalcPoliticalPower, kSigPopCalcPoliticalPower, 12, u6, sizeof(u6),
                                reinterpret_cast<void*>(&live_sim::ref_pop_calc_pol_power));
    }
    {
        const uint8_t p7[14] = { 0x40,0x55,0x48,0x81,0xec,0x80,0x00,0x00,0x00,0x48,0x8d,0x6c,0x24,0x20 };
        const uint8_t u7[]   = { 0x48, 0x81, 0xC4, 0x80, 0x00, 0x00, 0x00, 0x5D };
        live_sim::write_stub_at(kStarbaseBoundedBfsVisit, p7, sizeof(p7), u7, sizeof(u7),
                                reinterpret_cast<void*>(&live_sim::ref_starbase_bfs));
    }
    {
        const uint8_t p8[15] = { 0x4c,0x89,0x4c,0x24,0x20,0x4c,0x89,0x44,0x24,0x18,0x48,0x89,0x4c,0x24,0x08 };
        live_sim::write_stub_at(kTradeRouteFindPath, p8, sizeof(p8), nullptr, 0,
                                reinterpret_cast<void*>(&live_sim::ref_trade_find_path));
    }
    FlushInstructionCache(GetCurrentProcess(), slab, 0x03011000u);

    check_cond(mts::hook_engine_init(reinterpret_cast<uintptr_t>(slab)), "hook_engine_init near synthetic slab");

    SetEnvironmentVariableW(L"MTS_OPT_V314_POPS",         L"1");
    SetEnvironmentVariableW(L"MTS_OPT_V314_POPS_JOBMEMO", L"1");
    SetEnvironmentVariableW(L"MTS_OPT_V314_TRADE",        L"1");
    SetEnvironmentVariableW(L"MTS_V314_POPS_VERIFY",      L"1");
    SetEnvironmentVariableW(L"MTS_V314_TRADE_VERIFY",     L"1");

    mts::MtContext ctx{};
    ctx.exe_base = reinterpret_cast<uintptr_t>(slab);
    const mts::OptModuleResult res = mts::v314::init_opt_pops_trade(ctx);
    check_cond(res.enabled && res.installed && res.hooks_ok == 8u && res.hooks_failed == 0u,
               "all 8/8 hooks installed cleanly onto synthetic v3.14 image");

    // Set up minimal synthetic globals & entity pools inside slab/heap
    std::vector<uint8_t> gs(0x900, 0u);
    std::vector<uint8_t> gal_impl(0x200, 0u);
    *reinterpret_cast<int32_t*>(gs.data() + kGsDateTicksOff)       = 1000;
    *reinterpret_cast<int32_t*>(gs.data() + kGsTickCountOff)       = 1000;
    *reinterpret_cast<int32_t*>(gs.data() + kGsNumGalObjsOff)      = 4;
    *reinterpret_cast<uint8_t**>(gs.data() + kGsGalaxyImplOff)     = gal_impl.data();
    *reinterpret_cast<int32_t*>(gal_impl.data() + kGalaxyMaxObjIdOff) = 3;
    *reinterpret_cast<uint8_t**>(slab + kGlobalGameStatePtr)       = gs.data();

    std::vector<uint8_t> mod_defs(32 * 0x80u, 0u);
    *reinterpret_cast<int64_t*>(mod_defs.data() + 1u * 0x80u + 0x70u) = -90000LL;
    *reinterpret_cast<int64_t*>(mod_defs.data() + 5u * 0x80u + 0x70u) = -90000LL;
    *reinterpret_cast<uint32_t*>(mod_defs.data() + 6u * 0x80u + 0x78u)= (1u << 5);
    *reinterpret_cast<uint8_t**>(slab + kGlobalModDefsTablePtr)    = mod_defs.data();
    *reinterpret_cast<int64_t*>(slab + kGlobalBasePolPowerFp)      = 100000LL;

    std::vector<uint8_t> job_db(0x80, 0u);
    *reinterpret_cast<int32_t*>(job_db.data() + kJobDbArrayCountOff) = 4;
    *reinterpret_cast<uint8_t**>(slab + kGlobalJobTypeDbPtr)         = job_db.data();

    void* vtbl_valid[24] = {};
    vtbl_valid[1]  = reinterpret_cast<void*>(&live_sim::stub_vtable_true); // +0x08
    vtbl_valid[2]  = reinterpret_cast<void*>(&live_sim::stub_vtable_true); // +0x10
    vtbl_valid[17] = reinterpret_cast<void*>(&live_sim::stub_planet_get_mod_cont); // +0x88

    // Synthetic CJobType + CPlanet + ModContainer -> test CalcAvailableJobSlots + GetMaxJobSlots + verify!
    std::vector<uint8_t> job(0x900, 0u);
    *reinterpret_cast<void***>(job.data())           = vtbl_valid;
    *reinterpret_cast<int32_t*>(job.data() + 0x08u)  = 1;
    *reinterpret_cast<int32_t*>(job.data() + 0x38u)  = 14; // add
    *reinterpret_cast<int32_t*>(job.data() + 0x3cu)  = 15; // per_pop
    *reinterpret_cast<int32_t*>(job.data() + 0x40u)  = 16; // per_fix
    *reinterpret_cast<uint32_t*>(job.data() + 0x828u)= 1u;

    int32_t mod_ids[6]    = { 1, 5, 6, 8, 14, 15 };
    int64_t mod_vals16[12]= { 20000,0, 50000,0, 100000,0, -10000,0, 300000,0, 5000,0 };
    std::vector<uint8_t> mod_cont(0x60, 0u);
    *reinterpret_cast<int32_t**>(mod_cont.data() + 0x20u) = mod_ids;
    *reinterpret_cast<int32_t*>(mod_cont.data() + 0x2cu)  = 6;
    *reinterpret_cast<int64_t**>(mod_cont.data() + 0x48u) = mod_vals16;

    std::vector<uint8_t> planet(0x1500, 0u);
    *reinterpret_cast<void***>(planet.data() + 0x28u)   = vtbl_valid;
    *reinterpret_cast<uint8_t**>(planet.data() + 0x30u) = mod_cont.data();
    *reinterpret_cast<void**>(planet.data() + 0x38u)    = job.data();
    *reinterpret_cast<uint32_t*>(planet.data() + 0x20u) = 0x01000000u;
    *reinterpret_cast<int32_t*>(planet.data() + kPlanetScaleIntOff) = 40;
    *reinterpret_cast<int64_t*>(planet.data() + kPlanetScaleFixOff) = 0;

    int32_t slot_out[2] = {};
    reinterpret_cast<void (__fastcall*)(void*, void*)>(slab + kCalcAvailableJobSlots)(planet.data(), slot_out);
    check_cond(slot_out[0] == 5 && slot_out[1] == 5, "live detoured CalcAvailableJobSlots + GetMaxJobSlots == 5 (3 add + 2 per-pop)");

    // Set up CPlanet, CSpecies, CPop pools -> test UpdatePopJobWeights, PopCalcJobWeights, Housing & PolPower + verify!
    struct PoolMem { uint8_t hdr[0x30]{}; uint8_t slots[4 * 16]{}; };
    PoolMem pl_pool{}, sp_pool{}, pop_pool{}, go_pool{}, co_pool{};
    auto init_pool = [&](PoolMem& pm, uint32_t pool_rva, uint32_t null_rva, uint8_t* ent0, uint8_t* ent1 = nullptr) {
        *reinterpret_cast<uint8_t**>(pm.hdr + 0x18u) = pm.slots;
        *reinterpret_cast<uint32_t*>(pm.hdr + 0x20u) = 4u;
        *reinterpret_cast<uint8_t**>(pm.slots + 0u * 16u + 8u) = ent0;
        if (ent1) *reinterpret_cast<uint8_t**>(pm.slots + 1u * 16u + 8u) = ent1;
        *reinterpret_cast<uint8_t**>(slab + pool_rva) = pm.hdr;
        *reinterpret_cast<uint8_t**>(slab + null_rva) = ent0;
    };

    std::vector<uint8_t> arch(0x20, 0u), species(0x40, 0u), pop_cat(0xb00, 0u);
    *reinterpret_cast<void***>(arch.data())              = vtbl_valid;
    *reinterpret_cast<uint32_t*>(species.data() + 0x10u) = 0x01000000u;
    *reinterpret_cast<void**>(species.data() + 0x18u)    = arch.data();
    *reinterpret_cast<void***>(pop_cat.data())           = vtbl_valid;
    *reinterpret_cast<int32_t*>(pop_cat.data() + 0x08u)  = 2;
    *reinterpret_cast<int32_t*>(pop_cat.data() + 0xac4u) = 5;

    std::vector<uint8_t> pop0(0x700, 0u), pop1(0x700, 0u);
    auto setup_pop = [&](std::vector<uint8_t>& p, uint32_t h) {
        *reinterpret_cast<uint32_t*>(p.data() + kPopHandleOff)        = h;
        *reinterpret_cast<void**>(p.data() + kPopCategoryPtrOff)      = pop_cat.data();
        *reinterpret_cast<void**>(p.data() + kPopCurrentJobPtrOff)    = job.data();
        *reinterpret_cast<void**>(p.data() + kPopPreviousJobPtrOff)   = job.data();
        *reinterpret_cast<uint32_t*>(p.data() + kPopSpeciesHandleOff) = 0x01000000u;
        *reinterpret_cast<uint32_t*>(p.data() + kPopPlanetHandleOff)  = 0x01000000u;
        *reinterpret_cast<int64_t*>(p.data() + kPopHappinessOff)      = 80000LL;
    };
    setup_pop(pop0, 0x01000000u);
    setup_pop(pop1, 0x01000001u);

    const uint32_t planet_pops[2] = { 0x01000000u, 0x01000001u };
    *reinterpret_cast<const uint32_t**>(planet.data() + kPlanetPopsPtrOff) = planet_pops;
    *reinterpret_cast<int32_t*>(planet.data() + kPlanetPopsCountOff)       = 2;

    init_pool(pl_pool,  kPoolPlanet,  kNullPlanet,  planet.data());
    init_pool(sp_pool,  kPoolSpecies, kNullSpecies, species.data());
    init_pool(pop_pool, kPoolPop,     kNullPop,     pop0.data(), pop1.data());

    reinterpret_cast<void (__fastcall*)(void*)>(slab + kUpdatePopJobWeights)(planet.data());
    check_cond(*reinterpret_cast<int32_t*>(pop0.data() + kPopJobWeightsSizeOff) == 4 &&
               *reinterpret_cast<int32_t*>(pop1.data() + kPopJobWeightsSizeOff) == 4,
               "live detoured UpdatePopJobWeights + PopCalcJobWeights + shadow verify succeeded");

    // Also exercise direct CPop::CalcJobWeights (as in RecalcCachedDataImpl) for PopEquivKey cache-hit + shadow verify!
    *reinterpret_cast<uint32_t*>(pop1.data() + kPopStatusFlagsOff) =
        *reinterpret_cast<uint32_t*>(pop0.data() + kPopStatusFlagsOff);
    reinterpret_cast<void (__fastcall*)(void*, void*)>(slab + kPopCalcJobWeights)(
        pop0.data(), pop0.data() + kPopJobWeightsOff);
    reinterpret_cast<void (__fastcall*)(void*, void*)>(slab + kPopCalcJobWeights)(
        pop1.data(), pop1.data() + kPopJobWeightsOff);
    check_cond(std::memcmp(*reinterpret_cast<void**>(pop0.data() + kPopJobWeightsDataOff),
                           *reinterpret_cast<void**>(pop1.data() + kPopJobWeightsDataOff),
                           4 * sizeof(int64_t)) == 0,
               "direct CPop::CalcJobWeights PopEquivKey cache-hit + shadow verify bit-identical");

    int64_t h_out = 0, pp_out = 0;
    reinterpret_cast<int64_t* (__fastcall*)(void*, int64_t*, const void*)>(slab + kPopCalcHousingUsage)(
        pop0.data(), &h_out, mod_cont.data() + 0x10u);
    reinterpret_cast<int64_t* (__fastcall*)(void*, int64_t*, const void*, void*)>(slab + kPopCalcPoliticalPower)(
        pop0.data(), &pp_out, mod_cont.data() + 0x10u, nullptr);
    check_cond(h_out == 90000LL && pp_out == 180000LL,
               "live detoured CalcHousingUsage (90000) & CalcPoliticalPower (180000) + shadow verify");

    // Synthetic 2-system galaxy (sys0 <-> sys1) -> test StarbaseBoundedBfsVisit + TradeRouteFindPath + verify!
    std::vector<uint8_t> country(0x40, 0u), sys0(0xd00, 0u), sys1(0xd00, 0u);
    *reinterpret_cast<uint32_t*>(country.data() + 0x10u) = 0x01000000u;

    uint8_t hl0[0x20]{}, hl1[0x20]{};
    *reinterpret_cast<uint32_t*>(hl0 + 8u) = 0x01000001u;
    *reinterpret_cast<uint32_t*>(hl1 + 8u) = 0x01000000u;

    *reinterpret_cast<void***>(sys0.data())                              = vtbl_valid;
    *reinterpret_cast<uint32_t*>(sys0.data() + kGalObjHandleOff)         = 0x01000000u;
    sys0[0x10]                                                           = 1u;
    *reinterpret_cast<uint8_t**>(sys0.data() + kGalObjHyperlanesPtrOff)  = hl0;
    *reinterpret_cast<int32_t*>(sys0.data() + kGalObjHyperlanesCntOff)   = 1;
    *reinterpret_cast<uint32_t*>(sys0.data() + kGalObjOwnerHandleOff)    = 0x01000000u;

    *reinterpret_cast<void***>(sys1.data())                              = vtbl_valid;
    *reinterpret_cast<uint32_t*>(sys1.data() + kGalObjHandleOff)         = 0x01000001u;
    sys1[0x10]                                                           = 1u;
    *reinterpret_cast<uint8_t**>(sys1.data() + kGalObjHyperlanesPtrOff)  = hl1;
    *reinterpret_cast<int32_t*>(sys1.data() + kGalObjHyperlanesCntOff)   = 1;
    *reinterpret_cast<uint32_t*>(sys1.data() + kGalObjOwnerHandleOff)    = 0x01000000u;

    init_pool(go_pool, kPoolGalacticObject, kNullGalacticObject, sys0.data(), sys1.data());
    init_pool(co_pool, kPoolCountry,        kNullCountry,        country.data());

    struct VisRaw { void** vtbl; void* start_sys; void* country; int32_t max_r; };
    VisRaw vis{ live_sim::g_real_bfs_vis_vtbl, sys0.data(), country.data(), 1 };
    live_sim::g_real_bfs_visits = 0;
    reinterpret_cast<void (__fastcall*)(void*)>(slab + kStarbaseBoundedBfsVisit)(&vis);
    check_cond(live_sim::g_real_bfs_visits == 2,
               "live detoured StarbaseBoundedBfsVisit + proxy shadow verify visited 2 systems");

    struct PathList { void* head; void* tail; int32_t size; int32_t pad; } plist{nullptr, nullptr, 0, 0};
    int64_t path_cost = -1;
    int64_t* ret_ptr = reinterpret_cast<int64_t* (__fastcall*)(int64_t*, void*, void*, void*, void*)>(
        slab + kTradeRouteFindPath)(&path_cost, sys0.data(), sys1.data(), &plist, country.data());
    check_cond(ret_ptr == &path_cost && path_cost == 100000LL && plist.size == 2,
               "live detoured TradeRouteFindPath + shadow verify returned exact 2-hop path & cost 100000");

    // Verify 0 shadow failures in JSON telemetry!
    char jbuf[2048] = {};
    size_t jpos = 0;
    mts::v314::append_opt_pops_trade_json(jbuf, sizeof(jbuf), &jpos);
    check_cond(std::strstr(jbuf, "\"pops_verify_fail\": 0") != nullptr &&
               std::strstr(jbuf, "\"trade_verify_fail\": 0") != nullptr &&
               std::strstr(jbuf, "\"pops_verify_ok\": 0") == nullptr &&
               std::strstr(jbuf, "\"trade_verify_ok\": 0") == nullptr,
               "live shadow verifiers recorded >0 verified calls and 0 mismatches for both Pops and Trade");

    // Clean up
    std::free(*reinterpret_cast<void**>(pop0.data() + kPopJobWeightsDataOff));
    std::free(*reinterpret_cast<void**>(pop1.data() + kPopJobWeightsDataOff));
    mts::mts_uninstall_all_detours();
    mts::v314::shutdown_opt_pops_trade(false);
    VirtualFree(slab, 0, MEM_RELEASE);
}

} // namespace

int main() {
    std::printf("=== Stellaris v3.14.1592653 (b9c5) opt_v314_pops_trade Test Suite ===\n");
    test_pe64_signatures_and_pdata();
    test_planet_max_job_slots_parity();
    test_pop_housing_and_political_power_parity();
    test_pop_equiv_key_and_cache();
    test_starbase_bounded_bfs_parity();
    test_trade_route_dijkstra_parity();
    test_lifecycle_config_and_json();
    test_live_detours_and_shadow_verifiers();

    std::printf("\n=== Summary: %d passed, %d failed ===\n", g_pass, g_fail);
    return (g_fail == 0) ? 0 : 1;
}
