#include "hook.h"
#include "opt_s5_daily.h"

#include <algorithm>
#include <cstdio>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <type_traits>
#include <vector>
#include <windows.h>

#include "mts_sdk/fleet_view.h"
#include "mts_sdk/galactic_object_view.h"
#include "mts_sdk/render_pacing_view.h"
#include "mts_sdk/ship_view.h"
#include "win64_v462_9281/layouts.g.h"

namespace mts {
bool run_s5_pacing_fixes_selftest();
void s5_daily_test_set_pass4_vis12_callbacks(
    int32_t (__fastcall* fn_rel_type)(void* country_a, void* country_b),
    void*   (__fastcall* fn_get_intel)(void* country, void* sys)) noexcept;
}

namespace {

constexpr size_t kFixtureGalObjHandleOff  = 0x08u;
constexpr size_t kFixtureShipHandleOff    = 0x18u;
constexpr size_t kFixtureCountryHandleOff = 0x20u;
constexpr size_t kFixtureFleetHandleOff   = 0x30u;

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
    check(n == 29u && entries != nullptr, "verify_table has 29 entries (incl. S5A8_FleetDailyUpdateSerial)");
    bool found_s5a8 = false;
    for (size_t i = 0; i < n; ++i) {
        check(entries[i].name != nullptr && entries[i].rva >= 0x1000u &&
              entries[i].expected_bytes != nullptr && entries[i].len == 12u,
              "verify_table entry valid");
        if (entries[i].rva == 0x00d7f150u && !entries[i].is_code_patch) {
            found_s5a8 = true;
            // Verify zero overlap with S4D4a_FleetOriginPatch (0x00d7f180..0x00d7f188) & S5A3 (0x00d7f309..0x00d7f315)
            check(entries[i].rva + 14u <= 0x00d7f180u, "S5A8 prologue detour has zero byte overlap with S4D4a @ 0x00d7f180");
        }
        for (size_t j = i + 1; j < n; ++j) {
            check(entries[i].rva != entries[j].rva, "verify_table unique RVAs");
        }
    }
    check(found_s5a8, "verify_table contains S5A8_FleetDailyUpdateSerial @ 0x00d7f150");

    // Live PE64 byte-for-byte & x64 prologue relocation verification against Stellaris 4.6.2 binary
    const wchar_t* exe_path = L"D:\\SteamLibrary\\steamapps\\common\\Stellaris_4.6.2\\stellaris.exe";
    HANDLE hf = CreateFileW(exe_path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hf == INVALID_HANDLE_VALUE) {
        exe_path = L"D:\\SteamLibrary\\steamapps\\common\\Stellaris\\stellaris.exe";
        hf = CreateFileW(exe_path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                         nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    }
    if (hf != INVALID_HANDLE_VALUE) {
        uint8_t hdr[4096] = {};
        DWORD rd = 0;
        if (ReadFile(hf, hdr, sizeof(hdr), &rd, nullptr) && rd >= 1024) {
            auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(hdr);
            auto* nt  = reinterpret_cast<IMAGE_NT_HEADERS64*>(hdr + dos->e_lfanew);
            if (dos->e_magic == IMAGE_DOS_SIGNATURE && nt->Signature == IMAGE_NT_SIGNATURE &&
                nt->FileHeader.TimeDateStamp != 0x67E6BAF7u) {
                auto* secs = IMAGE_FIRST_SECTION(nt);
                const WORD nsec = nt->FileHeader.NumberOfSections;
                for (size_t i = 0; i < n; ++i) {
                    uint32_t foff = 0;
                    bool mapped = false;
                    for (WORD s = 0; s < nsec; ++s) {
                        const uint32_t va = secs[s].VirtualAddress;
                        const uint32_t sz = secs[s].SizeOfRawData;
                        if (entries[i].rva >= va && entries[i].rva < va + sz) {
                            foff = secs[s].PointerToRawData + (entries[i].rva - va);
                            mapped = true;
                            break;
                        }
                    }
                    uint8_t actual[32] = {};
                    LARGE_INTEGER pos{};
                    pos.QuadPart = foff;
                    DWORD nr = 0;
                    const bool ok_bytes = mapped &&
                        SetFilePointerEx(hf, pos, nullptr, FILE_BEGIN) &&
                        ReadFile(hf, actual, static_cast<DWORD>(entries[i].len), &nr, nullptr) &&
                        nr == entries[i].len &&
                        std::memcmp(actual, entries[i].expected_bytes, entries[i].len) == 0;
                    check(ok_bytes, entries[i].name);
                    if (ok_bytes && !entries[i].is_code_patch) {
                        uint32_t stolen = 0;
                        bool dec_ok = true;
                        while (stolen < 5u) {
                            mts::DecodedInsn d = mts::decode_x64_insn(actual + stolen, entries[i].len - stolen);
                            if (!d.valid || d.is_short_br || d.is_ret) {
                                dec_ok = false;
                                break;
                            }
                            stolen += d.len;
                        }
                        check(dec_ok, entries[i].name);
                    }
                }
            }
        }
        CloseHandle(hf);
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

void test_pacing_fixes() {
    check(mts::run_s5_pacing_fixes_selftest(),
          "S5A7 double ABI + 30/60/240Hz 20.5ms adaptive target + outer-render gate & S5A8 16-fleet TryMidTickRender checkpoint");
}

void test_phase2d_sparse_pools_and_pass2_bounds() {
    using Hdr = ::mts::sdk::gen::win64_v462_9281::CPdxRefDatabaseHeaderLayout;
    struct Slot16 {
        uint64_t meta = 0;
        void*    ptr  = nullptr;
    };
    struct SparsePool {
        uint8_t             hdr[0x80]{};
        std::vector<Slot16> slots;

        void init(uint32_t cap, int32_t max_id) {
            std::memset(hdr, 0, sizeof(hdr));
            slots.assign(cap, Slot16{});
            *reinterpret_cast<Slot16**>(hdr + Hdr::kSlotsOffset.bytes())    = cap ? slots.data() : nullptr;
            *reinterpret_cast<uint32_t*>(hdr + Hdr::kCapacityOffset.bytes()) = cap;
            *reinterpret_cast<int32_t*>(hdr + Hdr::kMaxIdOffset.bytes())     = max_id;
        }
        void put(uint32_t idx, void* obj) { slots[idx].ptr = obj; }
    };

    // 1. Sparse CGalacticObject (+0x08), CShip (+0x18), CFleet (+0x30), CCountry (+0x20), CCosmicStorm (+0x20)
    alignas(16) uint8_t null_gal[32]{}, gal_91_v1[32]{}, gal_91_v2[32]{};
    *reinterpret_cast<uint32_t*>(null_gal  + kFixtureGalObjHandleOff) = 0xFFFFFFFFu;
    *reinterpret_cast<uint32_t*>(gal_91_v1 + kFixtureGalObjHandleOff) = 0x0200005Bu;
    *reinterpret_cast<uint32_t*>(gal_91_v2 + kFixtureGalObjHandleOff) = 0x0300005Bu;

    SparsePool empty_pool{}, gal_pool{}, ship_pool{}, fleet_pool{}, country_pool{}, storm_pool{};
    empty_pool.init(0u, -1);
    gal_pool.init(128u, 91); // 1 active system at slot 91, slots 0..90 are empty/sentinel holes
    gal_pool.put(12u, null_gal);
    gal_pool.put(91u, gal_91_v1);
    check(mts::s5_daily_test_resolve_galobj(empty_pool.hdr, null_gal, 0x0200005Bu) == null_gal &&
          mts::s5_daily_test_resolve_galobj(gal_pool.hdr, null_gal, 0x02000004u) == null_gal &&
          mts::s5_daily_test_resolve_galobj(gal_pool.hdr, null_gal, 0x0200000Cu) == null_gal &&
          mts::s5_daily_test_resolve_galobj(gal_pool.hdr, null_gal, 0x0200005Bu) == gal_91_v1,
          "s5_daily sparse CGalacticObject resolves slot 91 >> active count and skips empty/sentinel holes");
    gal_pool.put(91u, gal_91_v2);
    check(mts::s5_daily_test_resolve_galobj(gal_pool.hdr, null_gal, 0x0200005Bu) == null_gal &&
          mts::s5_daily_test_resolve_galobj(gal_pool.hdr, null_gal, 0x0300005Bu) == gal_91_v2,
          "s5_daily CGalacticObject slot reuse invalidates stale generation handle");

    alignas(16) uint8_t null_ship[64]{}, ship_63_v1[64]{}, ship_63_v2[64]{};
    *reinterpret_cast<uint32_t*>(null_ship  + kFixtureShipHandleOff) = 0xFFFFFFFFu;
    *reinterpret_cast<uint32_t*>(ship_63_v1 + kFixtureShipHandleOff) = 0x0400003Fu;
    *reinterpret_cast<uint32_t*>(ship_63_v2 + kFixtureShipHandleOff) = 0x0500003Fu;
    ship_pool.init(64u, 63);
    ship_pool.put(63u, ship_63_v1);
    check(mts::s5_daily_test_resolve_ship(ship_pool.hdr, null_ship, 0x0400003Fu) == ship_63_v1 &&
          mts::s5_daily_test_resolve_ship(ship_pool.hdr, null_ship, 0x04000010u) == null_ship,
          "s5_daily sparse CShip (+0x18) resolves high slot 63 and skips interior hole");
    ship_pool.put(63u, ship_63_v2);
    check(mts::s5_daily_test_resolve_ship(ship_pool.hdr, null_ship, 0x0400003Fu) == null_ship &&
          mts::s5_daily_test_resolve_ship(ship_pool.hdr, null_ship, 0x0500003Fu) == ship_63_v2,
          "s5_daily CShip slot reuse invalidates stale handle");

    alignas(16) uint8_t null_fleet[64]{}, fleet_49[64]{};
    *reinterpret_cast<uint32_t*>(null_fleet + kFixtureFleetHandleOff) = 0xFFFFFFFFu;
    *reinterpret_cast<uint32_t*>(fleet_49   + kFixtureFleetHandleOff) = 0x06000031u;
    fleet_pool.init(64u, 49);
    fleet_pool.put(49u, fleet_49);
    check(mts::s5_daily_test_resolve_fleet(fleet_pool.hdr, null_fleet, 0x06000031u) == fleet_49 &&
          mts::s5_daily_test_resolve_fleet(fleet_pool.hdr, null_fleet, 0x07000031u) == null_fleet,
          "s5_daily sparse CFleet (+0x30) resolves slot 49 and rejects mismatched generation");

    alignas(16) uint8_t null_country[64]{}, country_37[64]{};
    *reinterpret_cast<uint32_t*>(null_country + kFixtureCountryHandleOff) = 0xFFFFFFFFu;
    *reinterpret_cast<uint32_t*>(country_37   + kFixtureCountryHandleOff) = 0x08000025u;
    country_pool.init(64u, 37);
    country_pool.put(37u, country_37);
    check(mts::s5_daily_test_resolve_country(country_pool.hdr, null_country, 0x08000025u) == country_37 &&
          mts::s5_daily_test_resolve_country(country_pool.hdr, null_country, 0x09000025u) == null_country,
          "s5_daily sparse CCountry (+0x20) resolves slot 37 and rejects mismatched generation");

    alignas(16) uint8_t null_storm[64]{}, storm_27[64]{};
    *reinterpret_cast<uint32_t*>(null_storm + 0x20u) = 0xFFFFFFFFu;
    *reinterpret_cast<uint32_t*>(storm_27   + 0x20u) = 0x0A00001Bu;
    storm_pool.init(32u, 27);
    storm_pool.put(27u, storm_27);
    check(mts::s5_daily_test_resolve_cosmic_storm(storm_pool.hdr, null_storm, 0x0A00001Bu) == storm_27 &&
          mts::s5_daily_test_resolve_cosmic_storm(storm_pool.hdr, null_storm, 0x0B00001Bu) == null_storm,
          "s5_daily sparse CCosmicStorm (+0x20) resolves slot 27 and rejects mismatched generation");

    // 2. Production build_pass2_snapshot() signed max_id() verification (-1 empty abort vs sparse 999 > active 0)
    constexpr size_t kMockPeSpan = 0x03500000u;
    uint8_t* mock_pe = static_cast<uint8_t*>(VirtualAlloc(nullptr, kMockPeSpan, MEM_RESERVE, PAGE_NOACCESS));
    check(mock_pe != nullptr, "Reserved sparse mock PE image for build_pass2_snapshot max_id test");
    if (mock_pe) {
        auto commit_rva = [&](uint32_t rva) -> bool {
            const uintptr_t page = (reinterpret_cast<uintptr_t>(mock_pe) + rva) & ~uintptr_t{0xFFFu};
            return VirtualAlloc(reinterpret_cast<void*>(page), 0x2000u, MEM_COMMIT, PAGE_READWRITE) != nullptr;
        };
        const uint32_t rvas[] = {
            mts::s5_daily_rva::kGameStatePtr,
            mts::s5_daily_rva::kGalObjPoolPtr,
            mts::s5_daily_rva::kNullGalObjPtr,
            mts::s5_daily_rva::kFleetPoolPtr,
            mts::s5_daily_rva::kNullFleetPtr,
            mts::s5_daily_rva::kCountryPoolPtr,
            mts::s5_daily_rva::kNullCountryPtr,
            mts::s5_daily_rva::kGameRuleManagerPtr,
        };
        bool ok_commit = true;
        for (uint32_t r : rvas) {
            if (!commit_rva(r)) ok_commit = false;
        }
        check(ok_commit, "Committed mock PE globals for build_pass2_snapshot");
        if (ok_commit) {
            std::vector<uint8_t> gs(0x800u, 0u), gal_mgr(0x1100u, 0u);
            uint8_t dummy_rmgr = 1u;
            *reinterpret_cast<uint8_t**>(gs.data() + 0x750u)      = gal_mgr.data();
            *reinterpret_cast<int32_t*>(gal_mgr.data() + 0x106cu) = 15; // max_flt

            *reinterpret_cast<void**>(mock_pe + mts::s5_daily_rva::kGameStatePtr)       = gs.data();
            *reinterpret_cast<void**>(mock_pe + mts::s5_daily_rva::kNullGalObjPtr)      = null_gal;
            *reinterpret_cast<void**>(mock_pe + mts::s5_daily_rva::kFleetPoolPtr)       = fleet_pool.hdr;
            *reinterpret_cast<void**>(mock_pe + mts::s5_daily_rva::kNullFleetPtr)       = null_fleet;
            *reinterpret_cast<void**>(mock_pe + mts::s5_daily_rva::kNullCountryPtr)     = null_country;
            *reinterpret_cast<void**>(mock_pe + mts::s5_daily_rva::kGameRuleManagerPtr) = &dummy_rmgr;

            // Empty pool (max_id == -1) must abort cleanly (max_sys_id remains sentinel -999)
            *reinterpret_cast<void**>(mock_pe + mts::s5_daily_rva::kGalObjPoolPtr)  = empty_pool.hdr;
            *reinterpret_cast<void**>(mock_pe + mts::s5_daily_rva::kCountryPoolPtr) = country_pool.hdr;
            int32_t obs_sys = 0, obs_cntry = 0;
            mts::s5_daily_test_invoke_pass2_snapshot(reinterpret_cast<uintptr_t>(mock_pe), &obs_sys, &obs_cntry);
            check(obs_sys == -999 && obs_cntry == -999,
                  "build_pass2_snapshot: signed max_id == -1 on empty gal_pool aborts snapshot cleanly");

            // Empty country pool (max_id == -1) also aborts cleanly
            *reinterpret_cast<void**>(mock_pe + mts::s5_daily_rva::kGalObjPoolPtr)  = gal_pool.hdr;
            *reinterpret_cast<void**>(mock_pe + mts::s5_daily_rva::kCountryPoolPtr) = empty_pool.hdr;
            mts::s5_daily_test_invoke_pass2_snapshot(reinterpret_cast<uintptr_t>(mock_pe), &obs_sys, &obs_cntry);
            check(obs_sys == -999 && obs_cntry == -999,
                  "build_pass2_snapshot: signed max_id == -1 on empty country_pool aborts snapshot cleanly");

            // Sparse gal_pool (max_id == 91, sys_count == 0 active) & sparse country_pool (max_id == 37) commit exact bounds!
            *reinterpret_cast<void**>(mock_pe + mts::s5_daily_rva::kGalObjPoolPtr)  = gal_pool.hdr;
            *reinterpret_cast<void**>(mock_pe + mts::s5_daily_rva::kCountryPoolPtr) = country_pool.hdr;
            mts::s5_daily_test_invoke_pass2_snapshot(reinterpret_cast<uintptr_t>(mock_pe), &obs_sys, &obs_cntry);
            check(obs_sys == 91 && obs_cntry == 37,
                  "build_pass2_snapshot: sparse max_id (91, 37) committed verbatim rather than active counts");
        }
        VirtualFree(mock_pe, 0, MEM_RELEASE);
    }
}

void test_phase3d_country_const_view_s5_daily() {
    using Hdr = ::mts::sdk::gen::win64_v462_9281::CPdxRefDatabaseHeaderLayout;
    struct Slot16 {
        uint64_t meta = 0;
        void*    ptr  = nullptr;
    };
    struct SparsePool {
        uint8_t             hdr[0x80]{};
        std::vector<Slot16> slots;

        void init(uint32_t cap, int32_t max_id) {
            std::memset(hdr, 0, sizeof(hdr));
            slots.assign(cap, Slot16{});
            *reinterpret_cast<Slot16**>(hdr + Hdr::kSlotsOffset.bytes())     = cap ? slots.data() : nullptr;
            *reinterpret_cast<uint32_t*>(hdr + Hdr::kCapacityOffset.bytes()) = cap;
            *reinterpret_cast<int32_t*>(hdr + Hdr::kMaxIdOffset.bytes())     = max_id;
        }
        void put(uint32_t idx, void* obj) { slots[idx].ptr = obj; }
    };
    struct MockPdxU32Arr {
        void*     vtable = nullptr;
        uint32_t* data   = nullptr;
        int32_t   cap    = 0;
        int32_t   size   = 0;
    };
    struct alignas(8) MockCloakAlliesArr {
        uintptr_t vtable;
        void**    data;
        int32_t   cap;
        int32_t   size;
        void**    sbo_ptr;
        uint8_t   has_sbo;
        uint8_t   pad[7];
    };
    struct MockCountry {
        std::vector<uint8_t> raw;
        std::vector<uint8_t> own_buckets;
        std::vector<uint8_t> ctype;
        std::vector<uint8_t> vis_bytes;
        uint32_t             vis_buf[16]{};
        uint32_t             new_buf[16]{};

        void init(uint32_t handle, const std::vector<mts::S5CloakEntry>& own_entries, uint32_t ctype_flags) {
            raw.assign(0x3B00u, 0u);
            ctype.assign(0x100u, 0u);
            vis_bytes.assign(128u, 0u);
            *reinterpret_cast<uint32_t*>(ctype.data() + 0x80u) = ctype_flags;

            // Neighbor poison flanking +0x20 (+0x1c and +0x24)
            *reinterpret_cast<uint32_t*>(raw.data() + 0x1cu)                     = 0xDEAD1C1Cu;
            *reinterpret_cast<uint32_t*>(raw.data() + kFixtureCountryHandleOff)  = handle;
            *reinterpret_cast<uint32_t*>(raw.data() + 0x24u)                     = 0xBEEF2424u;
            *reinterpret_cast<const uint8_t**>(raw.data() + mts::s5_daily_rva::kCountryVisDataOff) = vis_bytes.data();
            *reinterpret_cast<int32_t*>(raw.data() + mts::s5_daily_rva::kCountryVisLenOff)         = static_cast<int32_t>(vis_bytes.size());
            *reinterpret_cast<const uint8_t**>(raw.data() + mts::s5_daily_rva::kCountryTypePtrOff) = ctype.data();

            own_buckets.assign(own_entries.size() * 0xACu + 1u, 0u);
            for (size_t i = 0; i < own_entries.size(); ++i) {
                uint8_t* b = own_buckets.data() + i * 0xACu;
                b[0] = 1u;
                *reinterpret_cast<uint32_t*>(b + 4u)    = own_entries[i].sys_h;
                *reinterpret_cast<int32_t*>(b + 0xA8u)  = 2;
                *reinterpret_cast<int32_t*>(b + 8u + 2u * 8u) = own_entries[i].strength;
            }
            own_buckets[own_entries.size() * 0xACu] = 0xFFu;

            uint8_t* cd = raw.data() + mts::s5_daily_rva::kCountryCloakDetectOff;
            *reinterpret_cast<void**>(cd + 0x00u)    = raw.data();
            *reinterpret_cast<uint8_t**>(cd + 0x10u) = own_buckets.data();
            *reinterpret_cast<int32_t*>(cd + 0x18u)  = static_cast<int32_t>(own_entries.size());

            auto* va = reinterpret_cast<MockPdxU32Arr*>(raw.data() + mts::s5_daily_rva::kCountryVisFleetsOff);
            va->data = vis_buf;
            va->cap  = 16;
            auto* na = reinterpret_cast<MockPdxU32Arr*>(raw.data() + mts::s5_daily_rva::kCountryNewlyVisFleetsOff);
            na->data = new_buf;
            na->cap  = 16;
        }
    };

    // High-VA vtable page for country_is_valid(country) ([country+0x18..0x1f]) so +0x1c stays poisoned (>= 0x800)
    void* high_vt_page = nullptr;
    const uintptr_t vt_hints[] = { 0x0000099900990000ULL, 0x00000AAA00AA0000ULL, 0x00000BBB00BB0000ULL };
    for (uintptr_t h : vt_hints) {
        high_vt_page = VirtualAlloc(reinterpret_cast<void*>(h), 0x1000u, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        if (high_vt_page) break;
    }
    if (!high_vt_page) {
        high_vt_page = VirtualAlloc(nullptr, 0x1000u, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    }
    auto valid_vfn = +[](void*) -> uint8_t { return 1u; };
    void** high_country_vt = static_cast<void**>(high_vt_page);
    if (high_country_vt) {
        high_country_vt[1] = reinterpret_cast<void*>(valid_vfn);
    }

    constexpr size_t kMockPeSpan = 0x03500000u;
    uint8_t* mock_pe = static_cast<uint8_t*>(VirtualAlloc(nullptr, kMockPeSpan, MEM_RESERVE, PAGE_NOACCESS));
    check(mock_pe != nullptr && high_country_vt != nullptr, "Phase 3D S5 fixture: reserved mock PE & high-VA vtable");
    if (!mock_pe || !high_country_vt) {
        if (high_vt_page) VirtualFree(high_vt_page, 0, MEM_RELEASE);
        if (mock_pe) VirtualFree(mock_pe, 0, MEM_RELEASE);
        return;
    }

    auto commit_rva = [&](uint32_t rva) -> bool {
        const uintptr_t page = (reinterpret_cast<uintptr_t>(mock_pe) + rva) & ~uintptr_t{0xFFFu};
        return VirtualAlloc(reinterpret_cast<void*>(page), 0x2000u, MEM_COMMIT, PAGE_READWRITE) != nullptr;
    };
    const uint32_t rvas[] = {
        mts::s5_daily_rva::kGameStatePtr,      mts::s5_daily_rva::kGalObjPoolPtr,
        mts::s5_daily_rva::kNullGalObjPtr,     mts::s5_daily_rva::kFleetPoolPtr,
        mts::s5_daily_rva::kNullFleetPtr,      mts::s5_daily_rva::kCountryPoolPtr,
        mts::s5_daily_rva::kNullCountryPtr,    mts::s5_daily_rva::kGameRuleManagerPtr,
        mts::s5_daily_rva::kGlobalFowOffFlag,
    };
    bool ok_commit = true;
    for (uint32_t r : rvas) {
        if (!commit_rva(r)) ok_commit = false;
    }
    check(ok_commit, "Phase 3D S5 fixture: committed mock PE globals");

    if (ok_commit) {
        MockCountry self_37{}, ally_189{}, enemy_250{}, other_oob_300{}, ally_oob_2053{};
        self_37.init(0x08000025u,       { { 0x0200005Bu, 4 } },                       (1u << 9));
        ally_189.init(0x050000BDu,      { { 0x0200005Bu, 9 }, { 0x0200005Fu, 6 } },   (1u << 9));
        enemy_250.init(0x090000FAu,     { { 0x0200005Fu, 77 } },                      (1u << 9));
        other_oob_300.init(0x0400012Cu, {},                                           (1u << 9));
        ally_oob_2053.init(0x04000805u, {},                                           (1u << 9));
        self_37.vis_bytes[91] = 3u; // sys 91 visible; sys 95 dark (0)

        SparsePool gal_pool{}, fleet_pool{}, country_pool{};
        country_pool.init(512u, 260); // sparse slots 37, 189, 250 <= max_id 260; slot 300 > max_id (OOB for Pass2 CSR)
        country_pool.put(37u,  self_37.raw.data());
        country_pool.put(189u, ally_189.raw.data());
        country_pool.put(250u, enemy_250.raw.data());
        country_pool.put(300u, other_oob_300.raw.data());

        void* gal_vt[2]   = { nullptr, reinterpret_cast<void*>(valid_vfn) };
        void* fleet_vt[5] = { nullptr, nullptr, nullptr, nullptr, reinterpret_cast<void*>(valid_vfn) };
        alignas(16) uint8_t sys_91[0x40]{}, sys_95[0x40]{};
        *reinterpret_cast<void***>(sys_91) = gal_vt;
        *reinterpret_cast<void***>(sys_95) = gal_vt;
        *reinterpret_cast<uint32_t*>(sys_91 + kFixtureGalObjHandleOff) = 0x0200005Bu;
        *reinterpret_cast<uint32_t*>(sys_95 + kFixtureGalObjHandleOff) = 0x0200005Fu;
        gal_pool.init(128u, 95);
        gal_pool.put(91u, sys_91);
        gal_pool.put(95u, sys_95);

        auto make_fleet = [&](uint32_t fh, uint32_t owner_h, uint32_t sys_h) {
            std::vector<uint8_t> f(0x1400u, 0u);
            *reinterpret_cast<void***>(f.data() + 0x18u) = fleet_vt;
            *reinterpret_cast<uint32_t*>(f.data() + kFixtureFleetHandleOff)                     = fh;
            *reinterpret_cast<int32_t*>(f.data()  + mts::s5_daily_rva::kFleetShipCountOff)     = 4;
            *reinterpret_cast<int32_t*>(f.data()  + mts::s5_daily_rva::kFleetDisabledCountOff) = 0;
            *reinterpret_cast<uint32_t*>(f.data() + mts::s5_daily_rva::kFleetOwnerHandleOff)   = owner_h;
            *reinterpret_cast<uint32_t*>(f.data() + mts::s5_daily_rva::kFleetSysHandleOff)     = sys_h;
            return f;
        };
        auto flt_self    = make_fleet(0x0600000Cu, 0x08000025u, 0x0200005Fu);
        auto flt_ally    = make_fleet(0x0600001Du, 0x050000BDu, 0x0200005Fu);
        auto flt_enemy   = make_fleet(0x06000029u, 0x090000FAu, 0xFFFFFFFFu); // sys_valid==0: visible ONLY via Step 2a own-CSR
        auto flt_unowned = make_fleet(0x06000037u, 0xFFFFFFFFu, 0x0200005Bu); // null fowner -> 0xFFFFFFFFu
        fleet_pool.init(64u, 55);
        fleet_pool.put(12u, flt_self.data());
        fleet_pool.put(29u, flt_ally.data());
        fleet_pool.put(41u, flt_enemy.data());
        fleet_pool.put(55u, flt_unowned.data());

        std::vector<uint8_t> gs(0x800u, 0u), gal_mgr(0x1100u, 0u);
        uint8_t dummy_rmgr = 1u;
        const uint32_t active_countries[] = {
            0x01000005u, // sparse hole
            0x99000025u, // stale generation on slot 37
            0x08000025u, // self_37
            0x050000BDu, // ally_189
            0x090000FAu, // enemy_250
            0x0400012Cu, // other_oob_300 (> max_id 260)
        };
        const uint32_t active_systems[] = { 0x0200005Bu, 0x0200005Fu };
        const uint32_t active_fleets[]  = { 0x0600000Cu, 0x0600001Du, 0x06000029u, 0x06000037u };

        *reinterpret_cast<uint8_t**>(gs.data() + 0x750u)        = gal_mgr.data();
        *reinterpret_cast<int32_t*>(gal_mgr.data() + 0x106cu)   = 55;
        *reinterpret_cast<const uint32_t**>(gs.data() + 0x350u) = active_countries;
        *reinterpret_cast<int32_t*>(gs.data() + 0x35cu)         = 6;
        *reinterpret_cast<const uint32_t**>(gs.data() + 0x380u) = active_systems;
        *reinterpret_cast<int32_t*>(gs.data() + 0x38cu)         = 2;
        *reinterpret_cast<const uint32_t**>(gs.data() + 0x2f0u) = active_fleets;
        *reinterpret_cast<int32_t*>(gs.data() + 0x2fcu)         = 4;

        // kNullCountryPtr = nullptr so unresolved fleet owner yields fowner == nullptr -> : 0xFFFFFFFFu branch
        *reinterpret_cast<void**>(mock_pe + mts::s5_daily_rva::kGameStatePtr)       = gs.data();
        *reinterpret_cast<void**>(mock_pe + mts::s5_daily_rva::kGalObjPoolPtr)      = gal_pool.hdr;
        *reinterpret_cast<void**>(mock_pe + mts::s5_daily_rva::kNullGalObjPtr)      = nullptr;
        *reinterpret_cast<void**>(mock_pe + mts::s5_daily_rva::kFleetPoolPtr)       = fleet_pool.hdr;
        *reinterpret_cast<void**>(mock_pe + mts::s5_daily_rva::kNullFleetPtr)       = nullptr;
        *reinterpret_cast<void**>(mock_pe + mts::s5_daily_rva::kCountryPoolPtr)     = country_pool.hdr;
        *reinterpret_cast<void**>(mock_pe + mts::s5_daily_rva::kNullCountryPtr)     = nullptr;
        *reinterpret_cast<void**>(mock_pe + mts::s5_daily_rva::kGameRuleManagerPtr) = &dummy_rmgr;
        *reinterpret_cast<uint8_t*>(mock_pe + mts::s5_daily_rva::kGlobalFowOffFlag) = 0u;

        static void*                        s_self_ptr      = nullptr;
        static void*                        s_ally_ptr      = nullptr;
        static void*                        s_ally_oob_ptr  = nullptr;
        static void*                        s_heap_buf_1[4] = {};
        static void*                        s_heap_buf_2[4] = {};
        static int                          s_allies_mode   = 0;
        static uint32_t                     s_free_calls    = 0;
        static void*                        s_last_freed    = nullptr;
        static uint32_t                     s_cloak_fb      = 0;
        static uint32_t                     s_init_own_orig = 0;
        static uint32_t                     s_self_rel_reqs = 0;
        static std::vector<mts::S5CloakEntry> s_eff_writes;

        s_self_ptr      = self_37.raw.data();
        s_ally_ptr      = ally_189.raw.data();
        s_ally_oob_ptr  = ally_oob_2053.raw.data();
        s_free_calls    = 0;
        s_last_freed    = nullptr;
        s_cloak_fb      = 0;
        s_init_own_orig = 0;
        s_self_rel_reqs = 0;
        s_eff_writes.clear();

        mts::S5DailySensorTestEnv env{};
        env.exe_base            = reinterpret_cast<uintptr_t>(mock_pe);
        env.orig_cloak_det_upd  = +[](void*) { ++s_cloak_fb; };
        env.orig_cloak_init_own = +[](void*) { ++s_init_own_orig; };
        env.fn_crt_free         = +[](void* p) { ++s_free_calls; s_last_freed = p; };
        env.fn_sys_blocks       = +[](void*, void*) -> uint8_t { return 0u; };
        env.fn_cloak_eff_ins    = +[](void*, void* out_pair, uint32_t, const uint32_t* k, const int32_t* v) -> void* {
            static_cast<uint8_t*>(out_pair)[8] = 1u;
            s_eff_writes.push_back({ *k, *v });
            return nullptr;
        };
        env.fn_get_allies = +[](void*, void* raw_arr) {
            auto* arr = static_cast<MockCloakAlliesArr*>(raw_arr);
            if (s_allies_mode == 0) {
                s_heap_buf_1[0] = nullptr;
                s_heap_buf_1[1] = s_self_ptr; // self-skip
                s_heap_buf_1[2] = s_ally_ptr; // sparse ally 189
                arr->data    = s_heap_buf_1;
                arr->cap     = 4;
                arr->size    = 3;
                arr->has_sbo = 0u;
            } else {
                s_heap_buf_2[0] = s_self_ptr;
                s_heap_buf_2[1] = s_ally_ptr;
                s_heap_buf_2[2] = s_ally_oob_ptr; // aidx 2053 >= 2048 -> OOB cleanup + fallback
                arr->data    = s_heap_buf_2;
                arr->cap     = 4;
                arr->size    = 3;
                arr->has_sbo = 0u;
            }
        };
        env.fn_rel_flags = +[](void* other, uint32_t* out_flags, void* viewer) -> uint32_t* {
            if (other == viewer) ++s_self_rel_reqs;
            *out_flags = (other == s_ally_ptr && viewer == s_self_ptr) ? (1u << 3) : 0u;
            return out_flags;
        };
        env.orig_pass1_wrap = +[](void* cd_arg, uint32_t, uint32_t, uint32_t) {
            // 1) Distinct self (37) + ally (189) sparse merge with +0x1c=0xDEAD1C1C poison & self-skip
            s_allies_mode = 0;
            mts::s5_daily_test_invoke_cloak_detect_update(cd_arg);
            std::sort(s_eff_writes.begin(), s_eff_writes.end(),
                      [](const auto& a, const auto& b) { return a.sys_h < b.sys_h; });
            check(s_cloak_fb == 0u && s_free_calls == 1u && s_last_freed == s_heap_buf_1 &&
                  s_eff_writes.size() == 2u &&
                  s_eff_writes[0].sys_h == 0x0200005Bu && s_eff_writes[0].strength == 9 &&
                  s_eff_writes[1].sys_h == 0x0200005Fu && s_eff_writes[1].strength == 6,
                  "Phase 3D Cloak: Pass1 + CloakDetectUpdate merge distinct self vs sparse ally with +0x1c poison");

            // 2) Ally OOB (slot 2053 >= 2048) frees heap allies buffer before fallback
            s_allies_mode = 1;
            mts::s5_daily_test_invoke_cloak_detect_update(cd_arg);
            check(s_cloak_fb == 1u && s_free_calls == 2u && s_last_freed == s_heap_buf_2,
                  "Phase 3D Cloak: ally OOB (>= 2048) cleans up heap allies array and falls back cleanly");

            // 3) Unchanged O(1) skip, then mark_cloak_shadow_dirty via CloakInitOwn invalidates self shadow
            s_allies_mode = 0;
            const size_t writes_before = s_eff_writes.size();
            mts::s5_daily_test_invoke_cloak_detect_update(cd_arg);
            check(s_cloak_fb == 1u && s_eff_writes.size() == writes_before,
                  "Phase 3D Cloak: unchanged signature takes O(1) skip");
            mts::s5_daily_test_invoke_cloak_init_own(cd_arg);
            mts::s5_daily_test_invoke_cloak_detect_update(cd_arg);
            check(s_init_own_orig == 1u && s_cloak_fb == 2u,
                  "Phase 3D Cloak: mark_cloak_shadow_dirty marks owner shadow dirty with +0x1c poison");
        };
        env.orig_pass2_dispatch = +[](void* self_arg, void* enemy_arg, void*, void*) {
            mts::s5_daily_test_invoke_update_visible_fleets(self_arg);
            mts::s5_daily_test_invoke_update_visible_fleets(enemy_arg);
        };

        mts::s5_daily_test_configure_sensor_env(&env);

        // Execute Pass1 + CloakDetectUpdate + mark_cloak_shadow_dirty (all countries carry +0x1c = 0xDEAD1C1Cu)
        uint8_t* self_cd = self_37.raw.data() + mts::s5_daily_rva::kCountryCloakDetectOff;
        mts::s5_daily_test_invoke_pass1_wrapper(self_cd, 0u, 6u, 0u);

        // Execute Pass2 snapshot + UpdateVisibleFleets (fow_off == 0; high-VA vtable keeps +0x1c poisoned != handle)
        *reinterpret_cast<void***>(self_37.raw.data()   + 0x18u) = high_country_vt;
        *reinterpret_cast<void***>(enemy_250.raw.data() + 0x18u) = high_country_vt;
        check(*reinterpret_cast<const uint32_t*>(self_37.raw.data()   + 0x1cu) != 0x08000025u &&
              *reinterpret_cast<const uint32_t*>(ally_189.raw.data()  + 0x1cu) == 0xDEAD1C1Cu &&
              *reinterpret_cast<const uint32_t*>(other_oob_300.raw.data() + 0x1cu) == 0xDEAD1C1Cu,
              "Phase 3D Pass2: +0x1c neighbor word remains poisoned across self, ally, and OOB other");

        mts::s5_daily_test_invoke_pass2_dispatch(self_37.raw.data(), enemy_250.raw.data(), nullptr, nullptr);

        const auto* self_va  = reinterpret_cast<const MockPdxU32Arr*>(self_37.raw.data()   + mts::s5_daily_rva::kCountryVisFleetsOff);
        const auto* enemy_va = reinterpret_cast<const MockPdxU32Arr*>(enemy_250.raw.data() + mts::s5_daily_rva::kCountryVisFleetsOff);
        check(s_self_rel_reqs == 0u &&
              self_va->size == 3 &&
              self_va->data[0] == 0x0600000Cu &&
              self_va->data[1] == 0x0600001Du &&
              self_va->data[2] == 0x06000037u,
              "Phase 3D VisFleets: self + allied other + vis-system null-fowner fleet visible; enemy & OOB other skipped");
        check(enemy_va->size == 1 && enemy_va->data[0] == 0x06000029u,
              "Phase 3D Pass2: null fowner -> 0xFFFFFFFFu excluded from owner CSR; enemy sees only own fleet");

        // Also exercise UpdateVisibleFleets self-read with raw 0xDEAD1C1Cu at +0x1c under fow_off = 1
        *reinterpret_cast<uint32_t*>(enemy_250.raw.data() + 0x1cu) = 0xDEAD1C1Cu;
        *reinterpret_cast<uint8_t*>(mock_pe + mts::s5_daily_rva::kGlobalFowOffFlag) = 1u;
        mts::s5_daily_test_invoke_pass2_dispatch(self_37.raw.data(), enemy_250.raw.data(), nullptr, nullptr);
        check(enemy_va->size == 4 && enemy_va->data[0] == 0x0600000Cu && enemy_va->data[3] == 0x06000037u,
              "Phase 3D VisFleets: self handle read ignores raw 0xDEAD1C1C neighbor poison at +0x1c");

        mts::s5_daily_test_configure_sensor_env(nullptr);
    }

    VirtualFree(high_vt_page, 0, MEM_RELEASE);
    VirtualFree(mock_pe, 0, MEM_RELEASE);
}

void test_phase3g_entity_handle_views_s5_daily() {
    using ShipLayout   = ::mts::sdk::gen::win64_v462_9281::CShipLayout;
    using FleetLayout  = ::mts::sdk::gen::win64_v462_9281::CFleetLayout;
    using GalObjLayout = ::mts::sdk::gen::win64_v462_9281::CGalacticObjectLayout;
    using ShipView     = ::mts::sdk::ShipConstView<ShipLayout>;
    using FleetView    = ::mts::sdk::FleetConstView<FleetLayout>;
    using GalObjView   = ::mts::sdk::GalacticObjectConstView<GalObjLayout>;
    using Hdr          = ::mts::sdk::gen::win64_v462_9281::CPdxRefDatabaseHeaderLayout;

    static_assert(!ShipLayout::kHandleCanWrite && ShipLayout::kHandleOffset.bytes() == 0x18u);
    static_assert(!FleetLayout::kHandleCanWrite && FleetLayout::kHandleOffset.bytes() == 0x30u);
    static_assert(!GalObjLayout::kHandleCanWrite && GalObjLayout::kHandleOffset.bytes() == 0x08u);
    static_assert(std::is_trivially_copyable_v<ShipView> &&
                  std::is_same_v<decltype(std::declval<ShipView>().handle()), ::mts::sdk::PdxRef<::mts::sdk::CShip>>);
    static_assert(std::is_trivially_copyable_v<FleetView> &&
                  std::is_same_v<decltype(std::declval<FleetView>().handle()), ::mts::sdk::PdxRef<::mts::sdk::CFleet>>);
    static_assert(std::is_trivially_copyable_v<GalObjView> &&
                  std::is_same_v<decltype(std::declval<GalObjView>().handle()), ::mts::sdk::PdxRef<::mts::sdk::CGalacticObject>>);

    alignas(16) uint8_t raw_box[64]{};
    std::memset(raw_box, 0xA5, sizeof(raw_box));
    *reinterpret_cast<uint32_t*>(raw_box + 0x08u) = 0xAB000011u;
    *reinterpret_cast<uint32_t*>(raw_box + 0x18u) = 0xCD00003Fu;
    *reinterpret_cast<uint32_t*>(raw_box + 0x30u) = 0xFFFFFFFFu;
    check(ShipView::from_raw(nullptr).is_null() && FleetView::from_raw(nullptr).is_null() &&
          GalObjView::from_raw(nullptr).is_null() &&
          GalObjView::from_raw(raw_box).handle().raw() == 0xAB000011u &&
          ShipView::from_raw(raw_box).handle().raw()   == 0xCD00003Fu &&
          FleetView::from_raw(raw_box).handle().raw()  == 0xFFFFFFFFu,
          "Phase 3G views: read-only traits, null handling, and verbatim 32-bit handle/sentinel round-trip with neighbor poison");

    struct Slot16 { uint64_t meta = 0; void* ptr = nullptr; };
    struct SparsePool {
        uint8_t             hdr[0x80]{};
        std::vector<Slot16> slots;
        void init(uint32_t cap, int32_t max_id) {
            std::memset(hdr, 0, sizeof(hdr));
            slots.assign(cap, Slot16{});
            *reinterpret_cast<Slot16**>(hdr + Hdr::kSlotsOffset.bytes())     = cap ? slots.data() : nullptr;
            *reinterpret_cast<uint32_t*>(hdr + Hdr::kCapacityOffset.bytes()) = cap;
            *reinterpret_cast<int32_t*>(hdr + Hdr::kMaxIdOffset.bytes())     = max_id;
        }
        void put(uint32_t idx, void* obj) { slots[idx].ptr = obj; }
    };
    struct MockPdxU32Arr { void* vtable = nullptr; uint32_t* data = nullptr; int32_t cap = 0; int32_t size = 0; };
    struct MockPdxU16Arr { void* vtable = nullptr; uint16_t* data = nullptr; int32_t cap = 0; int32_t size = 0; };

    void* high_vt_page = nullptr;
    const uintptr_t vt_hints[] = { 0x0000099900990000ULL, 0x00000AAA00AA0000ULL, 0x00000BBB00BB0000ULL };
    for (uintptr_t h : vt_hints) {
        high_vt_page = VirtualAlloc(reinterpret_cast<void*>(h), 0x1000u, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        if (high_vt_page) break;
    }
    if (!high_vt_page) {
        high_vt_page = VirtualAlloc(nullptr, 0x1000u, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    }
    auto valid_vfn = +[](void*) -> uint8_t { return 1u; };
    void** high_vt = static_cast<void**>(high_vt_page);
    if (high_vt) high_vt[1] = reinterpret_cast<void*>(valid_vfn);

    constexpr size_t kMockPeSpan = 0x03500000u;
    uint8_t* mock_pe = static_cast<uint8_t*>(VirtualAlloc(nullptr, kMockPeSpan, MEM_RESERVE, PAGE_NOACCESS));
    check(mock_pe != nullptr && high_vt != nullptr, "Phase 3G S5 fixture: reserved mock PE and high-VA vtable");
    if (!mock_pe || !high_vt) {
        if (high_vt_page) VirtualFree(high_vt_page, 0, MEM_RELEASE);
        if (mock_pe) VirtualFree(mock_pe, 0, MEM_RELEASE);
        return;
    }

    auto commit_rva = [&](uint32_t rva, DWORD prot = PAGE_READWRITE) -> bool {
        const uintptr_t page = (reinterpret_cast<uintptr_t>(mock_pe) + rva) & ~uintptr_t{0xFFFu};
        return VirtualAlloc(reinterpret_cast<void*>(page), 0x2000u, MEM_COMMIT, prot) != nullptr;
    };
    const uint32_t data_rvas[] = {
        mts::s5_daily_rva::kGameStatePtr,       mts::s5_daily_rva::kGameRuleManagerPtr,
        mts::s5_daily_rva::kGalObjPoolPtr,      mts::s5_daily_rva::kNullGalObjPtr,
        mts::s5_daily_rva::kCountryPoolPtr,     mts::s5_daily_rva::kNullCountryPtr,
        mts::s5_daily_rva::kFleetPoolPtr,       mts::s5_daily_rva::kNullFleetPtr,
        mts::s5_daily_rva::kShipPoolPtr,        mts::s5_daily_rva::kNullShipPtr,
        mts::s5_daily_rva::kStarbasePoolPtr,    mts::s5_daily_rva::kNullStarbasePtr,
        mts::s5_daily_rva::kGlobalFowOffFlag,   mts::s5_daily_rva::kGlobalFowModeInt,
        mts::s5_daily_rva::kGlobalAiObserveFlag,
        mts::s5_daily_rva::kRoleHullModTable,   mts::s5_daily_rva::kRoleArmorModTable,
        mts::s5_daily_rva::kRoleShieldModTable,
    };
    bool ok_commit = commit_rva(mts::s5_daily_rva::kShipRecalcCalcPowerRet, PAGE_EXECUTE_READWRITE);
    for (uint32_t r : data_rvas) {
        if (!commit_rva(r)) ok_commit = false;
    }
    check(ok_commit, "Phase 3G S5 fixture: committed mock PE globals and recalc return-address thunk page");

    if (ok_commit) {
        SparsePool gal_pool{}, fleet_pool{}, ship_pool{}, country_pool{}, starbase_pool{};
        auto invalid_vfn = +[](void*) -> uint8_t { return 0u; };
        void* null_gal_vt[2] = { nullptr, reinterpret_cast<void*>(invalid_vfn) };
        alignas(16) uint8_t null_gal[64]{};
        *reinterpret_cast<void***>(null_gal)                             = null_gal_vt;
        *reinterpret_cast<uint32_t*>(null_gal + kFixtureGalObjHandleOff) = 0xFFFFFFFFu;
        *reinterpret_cast<uint32_t*>(null_gal + 0x0cu)                   = 0xBEEF0C0Cu;

        void* fleet_vt[5] = { nullptr, nullptr, nullptr, nullptr, reinterpret_cast<void*>(valid_vfn) };

        auto make_country = [&](uint32_t ch) {
            std::vector<uint8_t> c(0x3B00u, 0u);
            *reinterpret_cast<void***>(c.data() + 0x18u)                       = high_vt;
            *reinterpret_cast<uint32_t*>(c.data() + kFixtureCountryHandleOff)  = ch;
            *reinterpret_cast<uint32_t*>(c.data() + 0x24u)                     = 0xBEEF2424u;
            return c;
        };
        std::vector<uint8_t> ctype_strict_vis(0x100u, 0u);
        *reinterpret_cast<uint32_t*>(ctype_strict_vis.data() + 0x80u) = (1u << 21) | (1u << 9);

        auto viewer_a = make_country(0x02000005u);
        auto viewer_b = make_country(0x02000006u);
        auto viewer_c = make_country(0x02000007u);
        auto owner_foe = make_country(0x03000014u);

        std::vector<uint8_t> vis_a(64u, 0u), vis_b(64u, 0u), vis_c(64u, 0u);
        vis_a[17] = 3u;
        vis_c[17] = 3u;
        uint32_t vis_flts_a[8]{}, new_flts_a[8]{};
        uint16_t acc_a[64]{}, acc_b[64]{}, acc_c[64]{};

        auto wire_country = [&](std::vector<uint8_t>& c, std::vector<uint8_t>& vb, uint16_t* acc_buf) {
            *reinterpret_cast<const uint8_t**>(c.data() + mts::s5_daily_rva::kCountryTypePtrOff) = ctype_strict_vis.data();
            *reinterpret_cast<const uint8_t**>(c.data() + mts::s5_daily_rva::kCountryVisDataOff) = vb.data();
            *reinterpret_cast<int32_t*>(c.data() + mts::s5_daily_rva::kCountryVisLenOff)         = 64;
            auto* acc = reinterpret_cast<MockPdxU16Arr*>(c.data() + mts::s5_daily_rva::kCountrySysAccessArrOff);
            acc->data = acc_buf;
            acc->cap  = 64;
        };
        wire_country(viewer_a, vis_a, acc_a);
        wire_country(viewer_b, vis_b, acc_b);
        wire_country(viewer_c, vis_c, acc_c);
        auto* va_arr = reinterpret_cast<MockPdxU32Arr*>(viewer_a.data() + mts::s5_daily_rva::kCountryVisFleetsOff);
        va_arr->data = vis_flts_a; va_arr->cap = 8;
        auto* na_arr = reinterpret_cast<MockPdxU32Arr*>(viewer_a.data() + mts::s5_daily_rva::kCountryNewlyVisFleetsOff);
        na_arr->data = new_flts_a; na_arr->cap = 8;

        country_pool.init(64u, 20);
        country_pool.put(5u,  viewer_a.data());
        country_pool.put(6u,  viewer_b.data());
        country_pool.put(7u,  viewer_c.data());
        country_pool.put(20u, owner_foe.data());
        starbase_pool.init(16u, -1);

        auto make_sys = [&](uint32_t sh, uint32_t owner_h) {
            std::vector<uint8_t> s(0x1600u, 0u);
            *reinterpret_cast<void***>(s.data())                              = high_vt; // +0x04 poisoned w/ high-VA bits != handle
            *reinterpret_cast<uint32_t*>(s.data() + kFixtureGalObjHandleOff)  = sh;
            *reinterpret_cast<uint32_t*>(s.data() + 0x0cu)                    = 0xBEEF0C0Cu;
            *reinterpret_cast<uint32_t*>(s.data() + mts::s5_daily_rva::kGalObjOwnerHandleOff)    = owner_h;
            *reinterpret_cast<uint32_t*>(s.data() + mts::s5_daily_rva::kGalObjStarbaseHandleOff) = 0xFFFFFFFFu;
            return s;
        };
        auto sys_17    = make_sys(0x03000011u, 0x03000014u);
        auto sys_29    = make_sys(0x0400001Du, 0x03000014u);
        auto sys_43_v1 = make_sys(0x0500002Bu, 0x03000014u);
        auto sys_43_v2 = make_sys(0x0600002Bu, 0x03000014u); // regenerated on same slot 43!
        gal_pool.init(64u, 43);
        gal_pool.put(17u, sys_17.data());
        gal_pool.put(29u, sys_29.data());
        gal_pool.put(43u, sys_43_v1.data());

        // Fleet on slot 42 (0x2A) with neighbor poison at +0x2c and +0x34 + cloaked state for Pass4
        uint8_t cloak_obj[16]{};
        *reinterpret_cast<int32_t*>(cloak_obj + 0x08u) = 5;
        std::vector<uint8_t> flt_42(0x1400u, 0u);
        *reinterpret_cast<void***>(flt_42.data() + 0x18u)                                          = fleet_vt;
        *reinterpret_cast<uint32_t*>(flt_42.data() + 0x2cu)                                        = 0xDEAD2C2Cu;
        *reinterpret_cast<uint32_t*>(flt_42.data() + kFixtureFleetHandleOff)                       = 0x0700002Au;
        *reinterpret_cast<uint32_t*>(flt_42.data() + 0x34u)                                        = 0xBEEF3434u;
        *reinterpret_cast<int32_t*>(flt_42.data()  + mts::s5_daily_rva::kFleetShipCountOff)        = 1;
        *reinterpret_cast<uint32_t*>(flt_42.data() + mts::s5_daily_rva::kFleetOwnerHandleOff)      = 0x03000014u;
        *reinterpret_cast<uint32_t*>(flt_42.data() + mts::s5_daily_rva::kFleetSysHandleOff)        = 0x03000011u;
        *reinterpret_cast<uint32_t*>(flt_42.data() + mts::s5_daily_rva::kFleetFlagsOff)            = 0u;
        *reinterpret_cast<uint8_t**>(flt_42.data() + mts::s5_daily_rva::kFleetCloakPtrOff)         = cloak_obj;
        fleet_pool.init(64u, 42);
        fleet_pool.put(42u, flt_42.data());

        const uint32_t sys17_fleets[] = { 0x0600002Au /* stale gen 6 on slot 42 */, 0x0700002Au };
        *reinterpret_cast<const uint32_t**>(sys_17.data() + mts::s5_daily_rva::kGalObjFleetsDataOff) = sys17_fleets;
        *reinterpret_cast<int32_t*>(sys_17.data() + mts::s5_daily_rva::kGalObjFleetsCountOff)        = 2;

        std::vector<uint8_t> gs(0x800u, 0u), gal_mgr(0x1100u, 0u);
        uint8_t dummy_rmgr = 1u;
        const uint32_t active_systems[] = { 0x02000011u /* stale gen 2 on slot 17 */, 0x03000011u, 0x0400001Du, 0x0500002Bu };
        const uint32_t active_fleets[]  = { 0x0600002Au /* stale gen 6 on slot 42 */, 0x0700002Au };
        *reinterpret_cast<uint8_t**>(gs.data() + 0x750u)        = gal_mgr.data();
        *reinterpret_cast<int32_t*>(gal_mgr.data() + 0x106cu)   = 42;
        *reinterpret_cast<int32_t*>(gal_mgr.data() + 0x10dcu)   = 63; // dim = 64
        *reinterpret_cast<const uint32_t**>(gs.data() + 0x380u) = active_systems;
        *reinterpret_cast<int32_t*>(gs.data() + 0x38cu)         = 4;
        *reinterpret_cast<const uint32_t**>(gs.data() + 0x2f0u) = active_fleets;
        *reinterpret_cast<int32_t*>(gs.data() + 0x2fcu)         = 2;

        *reinterpret_cast<void**>(mock_pe + mts::s5_daily_rva::kGameStatePtr)         = gs.data();
        *reinterpret_cast<void**>(mock_pe + mts::s5_daily_rva::kGameRuleManagerPtr)   = &dummy_rmgr;
        *reinterpret_cast<void**>(mock_pe + mts::s5_daily_rva::kGalObjPoolPtr)        = gal_pool.hdr;
        *reinterpret_cast<void**>(mock_pe + mts::s5_daily_rva::kNullGalObjPtr)        = null_gal;
        *reinterpret_cast<void**>(mock_pe + mts::s5_daily_rva::kCountryPoolPtr)       = country_pool.hdr;
        *reinterpret_cast<void**>(mock_pe + mts::s5_daily_rva::kNullCountryPtr)       = nullptr;
        *reinterpret_cast<void**>(mock_pe + mts::s5_daily_rva::kFleetPoolPtr)         = fleet_pool.hdr;
        *reinterpret_cast<void**>(mock_pe + mts::s5_daily_rva::kNullFleetPtr)         = nullptr;
        *reinterpret_cast<void**>(mock_pe + mts::s5_daily_rva::kShipPoolPtr)          = ship_pool.hdr;
        *reinterpret_cast<void**>(mock_pe + mts::s5_daily_rva::kNullShipPtr)          = nullptr;
        *reinterpret_cast<void**>(mock_pe + mts::s5_daily_rva::kStarbasePoolPtr)      = starbase_pool.hdr;
        *reinterpret_cast<void**>(mock_pe + mts::s5_daily_rva::kNullStarbasePtr)      = nullptr;
        *reinterpret_cast<uint8_t*>(mock_pe + mts::s5_daily_rva::kGlobalFowOffFlag)   = 1u;
        *reinterpret_cast<int32_t*>(mock_pe + mts::s5_daily_rva::kGlobalFowModeInt)   = 0;
        *reinterpret_cast<uint8_t*>(mock_pe + mts::s5_daily_rva::kGlobalAiObserveFlag)= 0u;

        // 1) 3G-046: build_pass2_snapshot reads CFleet.handle (+0x30) ignoring +0x2c/+0x34 poison & skips stale slot-42 gen
        mts::S5DailySensorTestEnv s_env{};
        s_env.exe_base           = reinterpret_cast<uintptr_t>(mock_pe);
        s_env.fn_sys_blocks      = +[](void*, void*) -> uint8_t { return 0u; };
        s_env.fn_rel_flags       = +[](void*, uint32_t* out_f, void*) -> uint32_t* { *out_f = 0u; return out_f; };
        s_env.orig_pass2_dispatch= +[](void* v_arg, void*, void*, void*) {
            mts::s5_daily_test_invoke_update_visible_fleets(v_arg);
        };
        mts::s5_daily_test_configure_sensor_env(&s_env);
        mts::s5_daily_test_invoke_pass2_dispatch(viewer_a.data(), nullptr, nullptr, nullptr);
        check(va_arr->size == 1 && va_arr->data[0] == 0x0700002Au,
              "Phase 3G 3G-046: FleetConstView reads +0x30 with +0x2c/+0x34 poison and skips stale regenerated slot-42 handle");
        mts::s5_daily_test_configure_sensor_env(nullptr);
        *reinterpret_cast<uint8_t*>(mock_pe + mts::s5_daily_rva::kGlobalFowOffFlag) = 0u;

        // 2) 3G-043, 3G-044, 3G-045: CShip.handle (+0x18) w/ +0x14/+0x1c poison & same-slot regeneration invalidation
        static uint8_t s_mod_buf[0x80]{};
        static uint8_t s_ship_size_buf[0x700]{};
        static uint8_t s_sz_entry[0x110]{};
        static uint8_t s_des_tbl[0x40]{};
        *reinterpret_cast<int64_t*>(s_ship_size_buf + 0x6a8u) = 100000LL;
        *reinterpret_cast<void**>(s_sz_entry + 0x08u)         = s_ship_size_buf;
        *reinterpret_cast<uint8_t**>(s_des_tbl + 0x20u)       = s_sz_entry;
        *reinterpret_cast<int32_t*>(s_des_tbl + 0x2cu)        = 1;

        void* ship_vt20[16]{};
        ship_vt20[13] = reinterpret_cast<void*>(+[](void*, int64_t* out_ev, void*) -> int64_t* { *out_ev = 25000LL; return out_ev; });
        ship_vt20[14] = reinterpret_cast<void*>(valid_vfn);
        void* ship_mvt[20]{};
        ship_mvt[18] = reinterpret_cast<void*>(+[](void*) -> void* { return s_mod_buf; });
        void* ship_dvt[4]{};
        ship_dvt[2] = reinterpret_cast<void*>(+[](void*) -> void* { return s_des_tbl; });

        std::vector<uint8_t> ship_63(0x1400u, 0u);
        *reinterpret_cast<uint32_t*>(ship_63.data() + 0x14u)                  = 0xDEAD1414u;
        *reinterpret_cast<uint32_t*>(ship_63.data() + kFixtureShipHandleOff)  = 0x0400003Fu; // slot 63, gen 4
        *reinterpret_cast<uint32_t*>(ship_63.data() + 0x1cu)                  = 0xBEEF1C1Cu;
        *reinterpret_cast<void***>(ship_63.data() + 0x20u)                    = ship_vt20;
        *reinterpret_cast<void***>(ship_63.data() + 0x40u)                    = ship_mvt;
        *reinterpret_cast<void***>(ship_63.data() + mts::s5_daily_rva::kShipDesignOff) = ship_dvt;
        *reinterpret_cast<int64_t*>(ship_63.data() + mts::s5_daily_rva::kShipDesignOff + 0x10u)  = 100000000LL;
        *reinterpret_cast<int64_t*>(ship_63.data() + mts::s5_daily_rva::kShipDesignOff + 0x70u)  = 50000000LL;
        *reinterpret_cast<int64_t*>(ship_63.data() + mts::s5_daily_rva::kShipDesignOff + 0x130u) = 50000000LL;
        *reinterpret_cast<uint32_t*>(ship_63.data() + mts::s5_daily_rva::kShipFleetHandleOff)    = 0x0700002Au;
        *reinterpret_cast<int64_t*>(ship_63.data() + mts::s5_daily_rva::kShipCurHullOff)         = 50000000LL;
        *reinterpret_cast<int64_t*>(ship_63.data() + mts::s5_daily_rva::kShipMaxHullOff)         = 100000000LL;
        *reinterpret_cast<int64_t*>(ship_63.data() + mts::s5_daily_rva::kShipHullRegenOff)       = 500000LL;
        ship_pool.init(64u, 63);
        ship_pool.put(63u, ship_63.data());

        uint32_t flt_ship_h = 0x0400003Fu;
        *reinterpret_cast<uint32_t**>(flt_42.data() + mts::s5_daily_rva::kFleetShipDataOff) = &flt_ship_h;
        *reinterpret_cast<int32_t*>(flt_42.data()   + mts::s5_daily_rva::kFleetShipCountOff)= 1;

        static uint32_t s_recalc_calls     = 0;
        static uint32_t s_orig_regen_calls = 0;
        static uint32_t s_last_cloak_sys_h = 0;
        s_recalc_calls     = 0;
        s_orig_regen_calls = 0;
        s_last_cloak_sys_h = 0;

        mts::S5DailyPhase3GTestEnv p3g{};
        p3g.exe_base              = reinterpret_cast<uintptr_t>(mock_pe);
        p3g.mod_epoch             = 7u;
        p3g.in_daily_fleet_par    = true;
        p3g.orig_ship_daily_regen = +[](void*) { ++s_orig_regen_calls; };
        p3g.fn_ship_recalc        = +[](void*, uint8_t) { ++s_recalc_calls; };
        p3g.fn_fleet_home_dist    = +[](void*) -> uint32_t { return 3u; };
        p3g.fn_ship_calc_dps      = +[](int64_t* out_d, void*, const void*, void*, uint8_t, void*) -> int64_t* {
            *out_d = 100000LL; return out_d;
        };
        p3g.fn_size_power_flag    = +[](const void*) -> uint8_t { return 0u; };
        p3g.fn_combine_power      = +[](int64_t* out_p, const int64_t* q7, uint8_t) -> int64_t* {
            *out_p = q7[1] + q7[2] + q7[3] + q7[5]; return out_p;
        };
        p3g.fn_reserve_u16        = +[](void*, int32_t) {};
        p3g.fn_cloak_det          = +[](void*, uint32_t sys_h) -> int32_t { s_last_cloak_sys_h = sys_h; return 10; };
        p3g.fn_fleet_cloaked_to   = +[](void*, void*) -> uint8_t { return 1u; };
        p3g.fn_is_hostile         = +[](void*, void*) -> uint8_t { return 1u; };
        p3g.fn_is_ally            = +[](void*, void*) -> uint8_t { return 0u; };
        p3g.fn_has_access         = +[](void*, int32_t bit, void*, void*) -> uint8_t { return (bit == 0) ? 1u : 0u; };
        mts::s5_daily_test_configure_phase3g_env(&p3g);

        // Emit 21B Win64 call stub in mock_pe so `call rax` pushes exact return address `mock_pe + kShipRecalcCalcPowerRet`
        uint8_t* const stub = mock_pe + mts::s5_daily_rva::kShipRecalcCalcPowerRet - 16u;
        const uintptr_t target_fn = reinterpret_cast<uintptr_t>(mts::s5_daily_test_get_calc_power_detour());
        const uint8_t prolog[6] = { 0x48, 0x83, 0xEC, 0x28, 0x48, 0xB8 };
        const uint8_t epilog[7] = { 0xFF, 0xD0, 0x48, 0x83, 0xC4, 0x28, 0xC3 };
        std::memcpy(stub, prolog, 6u);
        std::memcpy(stub + 6u, &target_fn, 8u);
        std::memcpy(stub + 14u, epilog, 7u);
        FlushInstructionCache(GetCurrentProcess(), stub, 21u);
        auto call_calc_power_from_recalc = reinterpret_cast<mts::S5DailyCalcPowerDetourFn>(stub);

        int64_t pow_out = 0;
        call_calc_power_from_recalc(&pow_out, ship_63.data()); // 3G-044 stamps slot 63 @ gen 4
        mts::s5_daily_test_invoke_fleet_update_ship_stats(flt_42.data(), 0u, 1u); // 3G-045 dedup skip
        check(pow_out > 0 && s_recalc_calls == 0u,
              "Phase 3G 3G-044/045: CalcPower from RecalculateStats stamps ship epoch and UpdateShipStats skips with +0x14/+0x1c poison");

        // Same-slot regeneration on slot 63 (gen 4 -> gen 5) must invalidate stale gen-4 epoch tag
        *reinterpret_cast<uint32_t*>(ship_63.data() + kFixtureShipHandleOff) = 0x0500003Fu;
        flt_ship_h = 0x0500003Fu;
        mts::s5_daily_test_invoke_fleet_update_ship_stats(flt_42.data(), 0u, 1u);
        check(s_recalc_calls == 1u,
              "Phase 3G 3G-045: same-slot CShip regeneration (gen 4 -> gen 5) invalidates stale recalc epoch tag");

        // Re-stamp gen 5, confirm skip, then active DailyRegen (3G-043) invalidates slot 63 epoch entry
        call_calc_power_from_recalc(&pow_out, ship_63.data());
        mts::s5_daily_test_invoke_fleet_update_ship_stats(flt_42.data(), 0u, 1u);
        check(s_recalc_calls == 1u, "Phase 3G 3G-044/045: re-stamped gen-5 ship skips duplicate recalc");
        mts::s5_daily_test_invoke_ship_daily_regen(ship_63.data()); // 3G-043 active regen invalidation
        mts::s5_daily_test_invoke_fleet_update_ship_stats(flt_42.data(), 0u, 1u);
        check(s_orig_regen_calls == 1u && s_recalc_calls == 2u,
              "Phase 3G 3G-043: active DailyRegen invalidates ship recalc epoch ignoring +0x14/+0x1c poison");

        // 3) 3G-047, 3G-048, 3G-049: Pass4 snapshot + only one of the two access tables valid + same-slot regen invalidation
        *reinterpret_cast<uint32_t*>(flt_42.data() + mts::s5_daily_rva::kFleetFlagsOff) = (1u << 13);
        int32_t dim = 0;
        const bool snap4_ok = mts::s5_daily_test_invoke_build_pass4_snapshot(&dim); // 3G-047
        check(snap4_ok && dim == 64, "Phase 3G 3G-047: build_pass4_snapshot captures active systems with high-VA +0x04/+0x0c poison");

        // Regenerate slot 43 in-place (gen 5 -> gen 6) and poison raw +0x04 = 0xDEAD0404u & +0x0c = 0xBEEF0C0Cu on all systems
        gal_pool.put(43u, sys_43_v2.data());
        *reinterpret_cast<uint32_t*>(sys_17.data()    + 0x04u) = 0xDEAD0404u;
        *reinterpret_cast<uint32_t*>(sys_29.data()    + 0x04u) = 0xDEAD0404u;
        *reinterpret_cast<uint32_t*>(sys_43_v1.data() + 0x04u) = 0xDEAD0404u;
        *reinterpret_cast<uint32_t*>(sys_43_v2.data() + 0x04u) = 0xDEAD0404u;

        // Viewer A: ONLY blocked table valid (res_cnt == 0), plus stale regenerated 0x0500002Bu on slot 43
        const uint32_t blk_only[] = { 0x03000011u, 0x0500002Bu /* stale gen 5 on slot 43 */ };
        *reinterpret_cast<const uint32_t**>(viewer_a.data() + mts::s5_daily_rva::kCountryBlockedDataOff) = blk_only;
        *reinterpret_cast<int32_t*>(viewer_a.data() + mts::s5_daily_rva::kCountryBlockedCountOff)        = 2;
        *reinterpret_cast<int32_t*>(viewer_a.data() + mts::s5_daily_rva::kCountryRestrictCountOff)       = 0;
        mts::s5_daily_test_invoke_compute_sys_access(viewer_a.data(), dim);
        check(s_last_cloak_sys_h == 0x03000011u &&
              (acc_a[17] & 0x000Bu) == 0x0003u && // bit 0 blocked + bit 1 hostile detected, bit 3 restricted CLEAR
              (acc_a[29] & 0x0009u) == 0x0000u &&
              (acc_a[43] & 0x0009u) == 0x0000u,
              "Phase 3G 3G-047/048: only blocked table valid sets bit 0 (not bit 3) and rejects regenerated slot-43 stale handle");

        // Viewer B: ONLY restricted table valid (blk_cnt == 0), plus stale regenerated 0x0500002Bu on slot 43
        const uint32_t res_only[] = { 0x0400001Du, 0x0500002Bu /* stale gen 5 on slot 43 */ };
        *reinterpret_cast<int32_t*>(viewer_b.data() + mts::s5_daily_rva::kCountryBlockedCountOff)         = 0;
        *reinterpret_cast<const uint32_t**>(viewer_b.data() + mts::s5_daily_rva::kCountryRestrictDataOff) = res_only;
        *reinterpret_cast<int32_t*>(viewer_b.data() + mts::s5_daily_rva::kCountryRestrictCountOff)        = 2;
        mts::s5_daily_test_invoke_compute_sys_access(viewer_b.data(), dim);
        check((acc_b[29] & 0x0009u) == 0x0008u && // bit 3 restricted SET, bit 0 blocked CLEAR
              (acc_b[17] & 0x0009u) == 0x0000u &&
              (acc_b[43] & 0x0009u) == 0x0000u,
              "Phase 3G 3G-049: only restricted table valid sets bit 3 (not bit 0) and rejects regenerated slot-43 stale handle");

        // Viewer C: both tables populated, per-system only ONE table valid while the other holds a stale same-slot handle
        const uint32_t blk_mixed[] = { 0x03000011u /* valid slot 17 */, 0x0100001Du /* stale slot 29 */ };
        const uint32_t res_mixed[] = { 0x02000011u /* stale slot 17 */, 0x0400001Du /* valid slot 29 */ };
        *reinterpret_cast<const uint32_t**>(viewer_c.data() + mts::s5_daily_rva::kCountryBlockedDataOff)  = blk_mixed;
        *reinterpret_cast<int32_t*>(viewer_c.data() + mts::s5_daily_rva::kCountryBlockedCountOff)         = 2;
        *reinterpret_cast<const uint32_t**>(viewer_c.data() + mts::s5_daily_rva::kCountryRestrictDataOff) = res_mixed;
        *reinterpret_cast<int32_t*>(viewer_c.data() + mts::s5_daily_rva::kCountryRestrictCountOff)        = 2;
        mts::s5_daily_test_invoke_compute_sys_access(viewer_c.data(), dim);
        check((acc_c[17] & 0x0009u) == 0x0001u &&
              (acc_c[29] & 0x0009u) == 0x0008u &&
              (acc_c[43] & 0x0009u) == 0x0000u,
              "Phase 3G 3G-048/049: mixed valid/stale same-slot handles keep blocked and restricted bitmasks strictly independent");

        mts::s5_daily_test_configure_phase3g_env(nullptr);
    }

    VirtualFree(high_vt_page, 0, MEM_RELEASE);
    VirtualFree(mock_pe, 0, MEM_RELEASE);
}

void test_phase4c2_s5_daily_validity_contracts() {
    using Hdr = ::mts::sdk::gen::win64_v462_9281::CPdxRefDatabaseHeaderLayout;

    struct Slot16 { uint64_t meta = 0; void* ptr = nullptr; };
    struct SparsePool {
        uint8_t             hdr[0x80]{};
        std::vector<Slot16> slots;
        void init(uint32_t cap, int32_t max_id) {
            std::memset(hdr, 0, sizeof(hdr));
            slots.assign(cap, Slot16{});
            *reinterpret_cast<Slot16**>(hdr + Hdr::kSlotsOffset.bytes())     = cap ? slots.data() : nullptr;
            *reinterpret_cast<uint32_t*>(hdr + Hdr::kCapacityOffset.bytes()) = cap;
            *reinterpret_cast<int32_t*>(hdr + Hdr::kMaxIdOffset.bytes())     = max_id;
        }
        void put(uint32_t idx, void* obj) { slots[idx].ptr = obj; }
    };
    struct MockPdxU32Arr { void* vtable = nullptr; uint32_t* data = nullptr; int32_t cap = 0; int32_t size = 0; };
    struct MockPdxU16Arr { void* vtable = nullptr; uint16_t* data = nullptr; int32_t cap = 0; int32_t size = 0; };

    enum CallKind : uint8_t {
        kKindGalObjSlot1  = 1,
        kKindFleetSlot4   = 2,
        kKindCountrySlot1 = 3,
    };
    struct CallRec {
        CallKind kind;
        void*    rcx;
        uint8_t  ret;
    };

    static std::vector<CallRec> s_calls;
    static std::vector<void*>   s_sys_blocks_seen;
    static uint32_t             s_wrong_slot_calls      = 0;
    static uint32_t             s_home_dist_calls       = 0;
    static uint8_t              s_hostile_ret           = 1u;
    static uint32_t             s_rel_type_calls        = 0;
    static int32_t              s_rel_type_ret          = 0;
    static void*                s_rel_type_last_owner   = nullptr;
    static void*                s_rel_type_last_country = nullptr;
    static uint32_t             s_get_intel_calls       = 0;
    static uint8_t              s_intel_buf[0x40]{};
    static int32_t              s_cloak_det_ret         = 0;
    static uint8_t              s_fleet_cloaked_to_ret  = 0u;

    s_calls.clear();
    s_sys_blocks_seen.clear();
    s_wrong_slot_calls      = 0;
    s_home_dist_calls       = 0;
    s_hostile_ret           = 1u;
    s_rel_type_calls        = 0;
    s_rel_type_ret          = 0;
    s_rel_type_last_owner   = nullptr;
    s_rel_type_last_country = nullptr;
    s_get_intel_calls       = 0;
    std::memset(s_intel_buf, 0, sizeof(s_intel_buf));
    s_cloak_det_ret         = 0;
    s_fleet_cloaked_to_ret  = 0u;

    auto trap_wrong_slot = +[](void*) -> uint8_t { ++s_wrong_slot_calls; return 0u; };
    auto gal_true_fn     = +[](void* rcx) -> uint8_t { s_calls.push_back({ kKindGalObjSlot1,  rcx, 1u }); return 1u; };
    auto gal_false_fn    = +[](void* rcx) -> uint8_t { s_calls.push_back({ kKindGalObjSlot1,  rcx, 0u }); return 0u; };
    auto flt_true_fn     = +[](void* rcx) -> uint8_t { s_calls.push_back({ kKindFleetSlot4,   rcx, 1u }); return 1u; };
    auto flt_false_fn    = +[](void* rcx) -> uint8_t { s_calls.push_back({ kKindFleetSlot4,   rcx, 0u }); return 0u; };
    auto cty_true_fn     = +[](void* rcx) -> uint8_t { s_calls.push_back({ kKindCountrySlot1, rcx, 1u }); return 1u; };
    auto cty_false_fn    = +[](void* rcx) -> uint8_t { s_calls.push_back({ kKindCountrySlot1, rcx, 0u }); return 0u; };

    auto count_kind = [](CallKind k) -> size_t {
        size_t n = 0;
        for (const auto& c : s_calls) if (c.kind == k) ++n;
        return n;
    };

    // Distinct primary & secondary vtables with traps on every wrong slot/receiver combination:
    // - CGalacticObject: +0x00 slot 1 valid; +0x00 slot 4 and +0x18 slot 1 trapped
    // - CFleet:          +0x18 slot 4 valid; +0x00 slot 1 and +0x18 slot 1 trapped
    // - CCountry:        +0x18 slot 1 valid; +0x00 slot 1 and +0x18 slot 4 trapped
    void* trap_vt[6] = {
        reinterpret_cast<void*>(trap_wrong_slot), reinterpret_cast<void*>(trap_wrong_slot),
        reinterpret_cast<void*>(trap_wrong_slot), reinterpret_cast<void*>(trap_wrong_slot),
        reinterpret_cast<void*>(trap_wrong_slot), reinterpret_cast<void*>(trap_wrong_slot),
    };
    void* gal_vt_true[6]  = { nullptr, reinterpret_cast<void*>(gal_true_fn),  nullptr, nullptr, reinterpret_cast<void*>(trap_wrong_slot), nullptr };
    void* gal_vt_false[6] = { nullptr, reinterpret_cast<void*>(gal_false_fn), nullptr, nullptr, reinterpret_cast<void*>(trap_wrong_slot), nullptr };
    void* flt_vt_true[6]  = { nullptr, reinterpret_cast<void*>(trap_wrong_slot), nullptr, nullptr, reinterpret_cast<void*>(flt_true_fn),  nullptr };
    void* flt_vt_false[6] = { nullptr, reinterpret_cast<void*>(trap_wrong_slot), nullptr, nullptr, reinterpret_cast<void*>(flt_false_fn), nullptr };
    void* cty_vt_true[6]  = { nullptr, reinterpret_cast<void*>(cty_true_fn),  nullptr, nullptr, reinterpret_cast<void*>(trap_wrong_slot), nullptr };
    void* cty_vt_false[6] = { nullptr, reinterpret_cast<void*>(cty_false_fn), nullptr, nullptr, reinterpret_cast<void*>(trap_wrong_slot), nullptr };

    constexpr size_t kMockPeSpan = 0x03500000u;
    uint8_t* mock_pe = static_cast<uint8_t*>(VirtualAlloc(nullptr, kMockPeSpan, MEM_RESERVE, PAGE_NOACCESS));
    check(mock_pe != nullptr, "Phase 4C-2 s5_daily: reserved mock PE");
    if (!mock_pe) return;

    auto commit_rva = [&](uint32_t rva, DWORD prot = PAGE_READWRITE) -> bool {
        const uintptr_t page = (reinterpret_cast<uintptr_t>(mock_pe) + rva) & ~uintptr_t{0xFFFu};
        return VirtualAlloc(reinterpret_cast<void*>(page), 0x2000u, MEM_COMMIT, prot) != nullptr;
    };
    const uint32_t data_rvas[] = {
        mts::s5_daily_rva::kGameStatePtr,        mts::s5_daily_rva::kGameRuleManagerPtr,
        mts::s5_daily_rva::kGalObjPoolPtr,       mts::s5_daily_rva::kNullGalObjPtr,
        mts::s5_daily_rva::kCountryPoolPtr,      mts::s5_daily_rva::kNullCountryPtr,
        mts::s5_daily_rva::kFleetPoolPtr,        mts::s5_daily_rva::kNullFleetPtr,
        mts::s5_daily_rva::kShipPoolPtr,         mts::s5_daily_rva::kNullShipPtr,
        mts::s5_daily_rva::kStarbasePoolPtr,     mts::s5_daily_rva::kNullStarbasePtr,
        mts::s5_daily_rva::kGlobalFowOffFlag,    mts::s5_daily_rva::kGlobalFowModeInt,
        mts::s5_daily_rva::kGlobalAiObserveFlag,
        mts::s5_daily_rva::kRoleHullModTable,    mts::s5_daily_rva::kRoleArmorModTable,
        mts::s5_daily_rva::kRoleShieldModTable,
    };
    bool ok = commit_rva(mts::s5_daily_rva::kShipRecalcCalcPowerRet, PAGE_EXECUTE_READWRITE);
    for (uint32_t r : data_rvas) {
        if (!commit_rva(r)) ok = false;
    }
    check(ok, "Phase 4C-2 s5_daily: committed mock PE globals");
    if (!ok) {
        VirtualFree(mock_pe, 0, MEM_RELEASE);
        return;
    }

    auto make_sys = [&](uint32_t sh, uint32_t owner_h, void** prim_vt) {
        std::vector<uint8_t> s(0x1600u, 0u);
        *reinterpret_cast<void***>(s.data())                                               = prim_vt;
        *reinterpret_cast<void***>(s.data() + 0x18u)                                       = trap_vt;
        *reinterpret_cast<uint32_t*>(s.data() + kFixtureGalObjHandleOff)                   = sh;
        *reinterpret_cast<uint32_t*>(s.data() + mts::s5_daily_rva::kGalObjOwnerHandleOff)  = owner_h;
        *reinterpret_cast<uint32_t*>(s.data() + mts::s5_daily_rva::kGalObjStarbaseHandleOff) = 0xFFFFFFFFu;
        return s;
    };
    auto make_fleet = [&](uint32_t fh, uint32_t owner_h, uint32_t sys_h, void** sec18_vt) {
        std::vector<uint8_t> f(0x1400u, 0u);
        *reinterpret_cast<void***>(f.data())                                              = trap_vt;
        *reinterpret_cast<void***>(f.data() + 0x18u)                                      = sec18_vt;
        *reinterpret_cast<uint32_t*>(f.data() + kFixtureFleetHandleOff)                   = fh;
        *reinterpret_cast<int32_t*>(f.data() + mts::s5_daily_rva::kFleetShipCountOff)     = 1;
        *reinterpret_cast<uint32_t*>(f.data() + mts::s5_daily_rva::kFleetOwnerHandleOff)  = owner_h;
        *reinterpret_cast<uint32_t*>(f.data() + mts::s5_daily_rva::kFleetSysHandleOff)    = sys_h;
        return f;
    };
    std::vector<uint8_t> ctype_strict(0x100u, 0u);
    *reinterpret_cast<uint32_t*>(ctype_strict.data() + 0x80u) = (1u << 21) | (1u << 9); // strict vis, no full-vis bit 22
    auto make_country = [&](uint32_t ch, void** sec18_vt, uint8_t* vis_buf, uint32_t* vis_flts, uint32_t* new_flts, uint16_t* acc_buf) {
        std::vector<uint8_t> c(0x3B00u, 0u);
        *reinterpret_cast<void***>(c.data())                                                 = trap_vt;
        *reinterpret_cast<void***>(c.data() + 0x18u)                                         = sec18_vt;
        *reinterpret_cast<uint32_t*>(c.data() + kFixtureCountryHandleOff)                    = ch;
        *reinterpret_cast<const uint8_t**>(c.data() + mts::s5_daily_rva::kCountryTypePtrOff) = ctype_strict.data();
        *reinterpret_cast<uint8_t**>(c.data() + mts::s5_daily_rva::kCountryVisDataOff)       = vis_buf;
        *reinterpret_cast<int32_t*>(c.data() + mts::s5_daily_rva::kCountryVisLenOff)         = 32;
        auto* va = reinterpret_cast<MockPdxU32Arr*>(c.data() + mts::s5_daily_rva::kCountryVisFleetsOff);
        va->data = vis_flts; va->cap = 8;
        auto* na = reinterpret_cast<MockPdxU32Arr*>(c.data() + mts::s5_daily_rva::kCountryNewlyVisFleetsOff);
        na->data = new_flts; na->cap = 8;
        auto* acc = reinterpret_cast<MockPdxU16Arr*>(c.data() + mts::s5_daily_rva::kCountrySysAccessArrOff);
        acc->data = acc_buf; acc->cap = 32;
        return c;
    };

    std::vector<uint8_t> vis_zero(32u, 0u), vis_sys5(32u, 0u);
    vis_sys5[5] = 3u;
    uint32_t vf_valid[8]{}, nf_valid[8]{}, vf_invalid[8]{}, nf_invalid[8]{};
    uint16_t acc_valid[32]{}, acc_invalid[32]{};

    auto cty_valid   = make_country(0x01000001u, cty_vt_true,  vis_zero.data(), vf_valid,   nf_valid,   acc_valid);
    auto cty_invalid = make_country(0x01000002u, cty_vt_false, vis_zero.data(), vf_invalid, nf_invalid, acc_invalid);
    auto cty_owner   = make_country(0x01000003u, cty_vt_true,  vis_zero.data(), nullptr,    nullptr,    nullptr);

    auto sys_valid   = make_sys(0x02000005u, 0x01000003u, gal_vt_true);
    auto sys_invalid = make_sys(0x02000006u, 0x01000003u, gal_vt_false);

    auto flt_valid   = make_fleet(0x0300000Au, 0x01000003u, 0x02000005u, flt_vt_true);
    auto flt_invalid = make_fleet(0x0300000Bu, 0x01000003u, 0x02000005u, flt_vt_false);

    const uint32_t sys5_fleets[] = { 0x0300000Au };
    *reinterpret_cast<const uint32_t**>(sys_valid.data() + mts::s5_daily_rva::kGalObjFleetsDataOff) = sys5_fleets;
    *reinterpret_cast<int32_t*>(sys_valid.data() + mts::s5_daily_rva::kGalObjFleetsCountOff)        = 1;

    SparsePool gal_pool{}, fleet_pool{}, ship_pool{}, country_pool{}, starbase_pool{};
    gal_pool.init(32u, 6);
    gal_pool.put(5u, sys_valid.data());
    gal_pool.put(6u, sys_invalid.data());
    fleet_pool.init(32u, 11);
    fleet_pool.put(10u, flt_valid.data());
    fleet_pool.put(11u, flt_invalid.data());
    country_pool.init(32u, 3);
    country_pool.put(1u, cty_valid.data());
    country_pool.put(2u, cty_invalid.data());
    country_pool.put(3u, cty_owner.data());
    starbase_pool.init(8u, -1);
    ship_pool.init(8u, -1);

    std::vector<uint8_t> gs(0x800u, 0u), gal_mgr(0x1100u, 0u);
    uint8_t dummy_rmgr = 1u;
    const uint32_t active_systems[] = { 0x02000005u, 0x02000006u };
    const uint32_t active_fleets[]  = { 0x0300000Au, 0x0300000Bu };
    *reinterpret_cast<uint8_t**>(gs.data() + 0x750u)        = gal_mgr.data();
    *reinterpret_cast<int32_t*>(gal_mgr.data() + 0x106cu)   = 11;
    *reinterpret_cast<int32_t*>(gal_mgr.data() + 0x10dcu)   = 31; // dim = 32
    *reinterpret_cast<const uint32_t**>(gs.data() + 0x380u) = active_systems;
    *reinterpret_cast<int32_t*>(gs.data() + 0x38cu)         = 2;
    *reinterpret_cast<const uint32_t**>(gs.data() + 0x2f0u) = active_fleets;
    *reinterpret_cast<int32_t*>(gs.data() + 0x2fcu)         = 2;

    *reinterpret_cast<void**>(mock_pe + mts::s5_daily_rva::kGameStatePtr)          = gs.data();
    *reinterpret_cast<void**>(mock_pe + mts::s5_daily_rva::kGameRuleManagerPtr)    = &dummy_rmgr;
    *reinterpret_cast<void**>(mock_pe + mts::s5_daily_rva::kGalObjPoolPtr)         = gal_pool.hdr;
    *reinterpret_cast<void**>(mock_pe + mts::s5_daily_rva::kNullGalObjPtr)         = nullptr;
    *reinterpret_cast<void**>(mock_pe + mts::s5_daily_rva::kCountryPoolPtr)        = country_pool.hdr;
    *reinterpret_cast<void**>(mock_pe + mts::s5_daily_rva::kNullCountryPtr)        = nullptr;
    *reinterpret_cast<void**>(mock_pe + mts::s5_daily_rva::kFleetPoolPtr)          = fleet_pool.hdr;
    *reinterpret_cast<void**>(mock_pe + mts::s5_daily_rva::kNullFleetPtr)          = nullptr;
    *reinterpret_cast<void**>(mock_pe + mts::s5_daily_rva::kShipPoolPtr)           = ship_pool.hdr;
    *reinterpret_cast<void**>(mock_pe + mts::s5_daily_rva::kNullShipPtr)           = nullptr;
    *reinterpret_cast<void**>(mock_pe + mts::s5_daily_rva::kStarbasePoolPtr)       = starbase_pool.hdr;
    *reinterpret_cast<void**>(mock_pe + mts::s5_daily_rva::kNullStarbasePtr)       = nullptr;
    *reinterpret_cast<uint8_t*>(mock_pe + mts::s5_daily_rva::kGlobalFowOffFlag)    = 0u;
    *reinterpret_cast<int32_t*>(mock_pe + mts::s5_daily_rva::kGlobalFowModeInt)    = 0;
    *reinterpret_cast<uint8_t*>(mock_pe + mts::s5_daily_rva::kGlobalAiObserveFlag) = 0u;

    // (1) Pass2 snapshot + UpdateVisibleFleets: exact RCX, order, fog-of-war short-circuit (0 calls when fow_off == 1)
    mts::S5DailySensorTestEnv s_env{};
    s_env.exe_base      = reinterpret_cast<uintptr_t>(mock_pe);
    s_env.fn_sys_blocks = +[](void*, void* sys) -> uint8_t { s_sys_blocks_seen.push_back(sys); return 0u; };
    s_env.fn_rel_flags  = +[](void*, uint32_t* out_f, void*) -> uint32_t* { *out_f = 0u; return out_f; };
    s_env.orig_pass2_dispatch = +[](void* c1, void* c2, void*, void*) {
        mts::s5_daily_test_invoke_update_visible_fleets(c1);
        mts::s5_daily_test_invoke_update_visible_fleets(c2);
    };
    mts::s5_daily_test_configure_sensor_env(&s_env);

    // fow_off = 0: both countries call country+0x18 slot 1; cty_valid sees 0 fleets (vis==0), cty_invalid gets full vision (sees flt_valid)
    s_calls.clear();
    s_sys_blocks_seen.clear();
    mts::s5_daily_test_invoke_pass2_dispatch(cty_valid.data(), cty_invalid.data(), nullptr, nullptr);
    auto* va_valid   = reinterpret_cast<MockPdxU32Arr*>(cty_valid.data()   + mts::s5_daily_rva::kCountryVisFleetsOff);
    auto* va_invalid = reinterpret_cast<MockPdxU32Arr*>(cty_invalid.data() + mts::s5_daily_rva::kCountryVisFleetsOff);
    check(s_wrong_slot_calls == 0u &&
          s_sys_blocks_seen.size() == 1u && s_sys_blocks_seen[0] == sys_valid.data() &&
          s_calls.size() == 7u &&
          s_calls[0].kind == kKindGalObjSlot1  && s_calls[0].rcx == sys_valid.data()           && s_calls[0].ret == 1u &&
          s_calls[1].kind == kKindGalObjSlot1  && s_calls[1].rcx == sys_invalid.data()         && s_calls[1].ret == 0u &&
          s_calls[2].kind == kKindFleetSlot4   && s_calls[2].rcx == flt_valid.data() + 0x18u   && s_calls[2].ret == 1u &&
          s_calls[3].kind == kKindGalObjSlot1  && s_calls[3].rcx == sys_valid.data()           && s_calls[3].ret == 1u &&
          s_calls[4].kind == kKindFleetSlot4   && s_calls[4].rcx == flt_invalid.data() + 0x18u && s_calls[4].ret == 0u &&
          s_calls[5].kind == kKindCountrySlot1 && s_calls[5].rcx == cty_valid.data() + 0x18u   && s_calls[5].ret == 1u &&
          s_calls[6].kind == kKindCountrySlot1 && s_calls[6].rcx == cty_invalid.data() + 0x18u && s_calls[6].ret == 0u &&
          va_valid->size == 0 && va_invalid->size == 1 && va_invalid->data[0] == 0x0300000Au,
          "Phase 4C-2 s5_daily: Pass2 + UpdateVisibleFleets (fow_off=0) exact RCX, order, zero wrong-slot, and country validity branch");

    // fow_off = 1: country_is_valid MUST be short-circuited (0 calls); both countries get full vision
    *reinterpret_cast<uint8_t*>(mock_pe + mts::s5_daily_rva::kGlobalFowOffFlag) = 1u;
    s_calls.clear();
    mts::s5_daily_test_invoke_pass2_dispatch(cty_valid.data(), cty_invalid.data(), nullptr, nullptr);
    check(s_wrong_slot_calls == 0u &&
          count_kind(kKindCountrySlot1) == 0u &&
          count_kind(kKindGalObjSlot1) == 3u &&
          count_kind(kKindFleetSlot4) == 2u &&
          va_valid->size == 1 && va_invalid->size == 1,
          "Phase 4C-2 s5_daily: UpdateVisibleFleets (fow_off=1) short-circuits country_is_valid with 0 calls");
    mts::s5_daily_test_configure_sensor_env(nullptr);

    // (2) CalcPower fleet precondition-fail (null, invalid, valid) + Pass4 snapshot + compute_country_sys_access_from_snap
    static uint8_t s_mod_buf[0x80]{};
    static uint8_t s_ship_size_buf[0x700]{};
    static uint8_t s_sz_entry[0x110]{};
    static uint8_t s_des_tbl[0x40]{};
    *reinterpret_cast<int64_t*>(s_ship_size_buf + 0x6a8u) = 100000LL;
    *reinterpret_cast<void**>(s_sz_entry + 0x08u)         = s_ship_size_buf;
    *reinterpret_cast<uint8_t**>(s_des_tbl + 0x20u)       = s_sz_entry;
    *reinterpret_cast<int32_t*>(s_des_tbl + 0x2cu)        = 1;
    void* ship_vt20[16]{};
    ship_vt20[13] = reinterpret_cast<void*>(+[](void*, int64_t* out_ev, void*) -> int64_t* { *out_ev = 0LL; return out_ev; });
    ship_vt20[14] = reinterpret_cast<void*>(+[](void*) -> uint8_t { return 1u; });
    void* ship_mvt[20]{};
    ship_mvt[18] = reinterpret_cast<void*>(+[](void*) -> void* { return s_mod_buf; });
    void* ship_dvt[4]{};
    ship_dvt[2] = reinterpret_cast<void*>(+[](void*) -> void* { return s_des_tbl; });
    std::vector<uint8_t> ship_obj(0x1400u, 0u);
    *reinterpret_cast<void***>(ship_obj.data() + 0x20u) = ship_vt20;
    *reinterpret_cast<void***>(ship_obj.data() + 0x40u) = ship_mvt;
    *reinterpret_cast<void***>(ship_obj.data() + mts::s5_daily_rva::kShipDesignOff) = ship_dvt;

    mts::S5DailyPhase3GTestEnv p3g{};
    p3g.exe_base           = reinterpret_cast<uintptr_t>(mock_pe);
    p3g.mod_epoch          = 1u;
    p3g.fn_fleet_home_dist = +[](void*) -> uint32_t { ++s_home_dist_calls; return 2u; };
    p3g.fn_ship_calc_dps   = +[](int64_t* out_d, void*, const void*, void*, uint8_t, void*) -> int64_t* { *out_d = 0LL; return out_d; };
    p3g.fn_size_power_flag = +[](const void*) -> uint8_t { return 0u; };
    p3g.fn_combine_power   = +[](int64_t* out_p, const int64_t*, uint8_t) -> int64_t* { *out_p = 1LL; return out_p; };
    p3g.fn_reserve_u16     = +[](void*, int32_t) {};
    p3g.fn_cloak_det       = +[](void*, uint32_t) -> int32_t { return s_cloak_det_ret; };
    p3g.fn_fleet_cloaked_to= +[](void*, void*) -> uint8_t { return s_fleet_cloaked_to_ret; };
    p3g.fn_is_hostile      = +[](void*, void*) -> uint8_t { return s_hostile_ret; };
    p3g.fn_is_ally         = +[](void*, void*) -> uint8_t { return 0u; };
    p3g.fn_has_access      = +[](void*, int32_t, void*, void*) -> uint8_t { return 0u; };
    mts::s5_daily_test_configure_phase3g_env(&p3g);
    mts::s5_daily_test_set_pass4_vis12_callbacks(
        +[](void* f_owner, void* country) -> int32_t {
            ++s_rel_type_calls;
            s_rel_type_last_owner   = f_owner;
            s_rel_type_last_country = country;
            return s_rel_type_ret;
        },
        +[](void*, void*) -> void* {
            ++s_get_intel_calls;
            return s_intel_buf;
        });

    auto calc_pow = mts::s5_daily_test_get_calc_power_detour();
    int64_t out_p = 0;

    // Null fleet -> 0 calls to fleet_is_valid, 0 calls to fn_fleet_home_dist
    *reinterpret_cast<uint32_t*>(ship_obj.data() + mts::s5_daily_rva::kShipFleetHandleOff) = 0xFFFFFFFFu;
    s_calls.clear(); s_home_dist_calls = 0u;
    calc_pow(&out_p, ship_obj.data());
    check(s_wrong_slot_calls == 0u && count_kind(kKindFleetSlot4) == 0u && s_home_dist_calls == 0u,
          "Phase 4C-2 s5_daily: CalcPower with null fleet skips fleet_is_valid and home_dist (0 calls)");

    // Invalid fleet -> 1 call to fleet+0x18 slot 4, 0 calls to fn_fleet_home_dist
    *reinterpret_cast<uint32_t*>(ship_obj.data() + mts::s5_daily_rva::kShipFleetHandleOff) = 0x0300000Bu;
    s_calls.clear(); s_home_dist_calls = 0u;
    calc_pow(&out_p, ship_obj.data());
    check(s_wrong_slot_calls == 0u && s_calls.size() == 1u &&
          s_calls[0].kind == kKindFleetSlot4 && s_calls[0].rcx == flt_invalid.data() + 0x18u && s_calls[0].ret == 0u &&
          s_home_dist_calls == 0u,
          "Phase 4C-2 s5_daily: CalcPower with invalid fleet calls fleet+0x18 slot 4 once and short-circuits home_dist");

    // Valid fleet -> 1 call to fleet+0x18 slot 4, 1 call to fn_fleet_home_dist
    *reinterpret_cast<uint32_t*>(ship_obj.data() + mts::s5_daily_rva::kShipFleetHandleOff) = 0x0300000Au;
    s_calls.clear(); s_home_dist_calls = 0u;
    calc_pow(&out_p, ship_obj.data());
    check(s_wrong_slot_calls == 0u && s_calls.size() == 1u &&
          s_calls[0].kind == kKindFleetSlot4 && s_calls[0].rcx == flt_valid.data() + 0x18u && s_calls[0].ret == 1u &&
          s_home_dist_calls == 1u,
          "Phase 4C-2 s5_daily: CalcPower with valid fleet calls fleet+0x18 slot 4 once and calls home_dist once");

    // Pass4 snapshot: galobj valid vs invalid exact RCX & order
    s_calls.clear();
    int32_t dim = 0;
    const bool snap4_ok = mts::s5_daily_test_invoke_build_pass4_snapshot(&dim);
    check(snap4_ok && dim == 32 && s_wrong_slot_calls == 0u &&
          s_calls.size() == 2u &&
          s_calls[0].kind == kKindGalObjSlot1 && s_calls[0].rcx == sys_valid.data()   && s_calls[0].ret == 1u &&
          s_calls[1].kind == kKindGalObjSlot1 && s_calls[1].rcx == sys_invalid.data() && s_calls[1].ret == 0u,
          "Phase 4C-2 s5_daily: build_pass4_snapshot checks galobj+0x00 slot 1 in exact order with exact RCX");

    // compute_country_sys_access_from_snap: fow_off == 1 short-circuits country_is_valid (0 calls) and invokes fleet_is_valid
    *reinterpret_cast<uint8_t*>(mock_pe + mts::s5_daily_rva::kGlobalFowOffFlag) = 1u;
    s_calls.clear(); s_hostile_ret = 1u;
    mts::s5_daily_test_invoke_compute_sys_access(cty_valid.data(), dim);
    check(s_wrong_slot_calls == 0u &&
          count_kind(kKindCountrySlot1) == 0u &&
          s_calls.size() == 1u &&
          s_calls[0].kind == kKindFleetSlot4 && s_calls[0].rcx == flt_valid.data() + 0x18u &&
          (acc_valid[5] & 2u) == 2u,
          "Phase 4C-2 s5_daily: compute_country_sys_access (fow_off=1) short-circuits country_is_valid and sets bit 1 on valid hostile fleet");

    // fow_off == 0, valid country (vis==0) -> country_is_valid called once, fleet_is_valid 0 calls, bit 1 clear
    *reinterpret_cast<uint8_t*>(mock_pe + mts::s5_daily_rva::kGlobalFowOffFlag) = 0u;
    s_calls.clear(); s_hostile_ret = 1u;
    mts::s5_daily_test_invoke_compute_sys_access(cty_valid.data(), dim);
    check(s_wrong_slot_calls == 0u &&
          s_calls.size() == 1u &&
          s_calls[0].kind == kKindCountrySlot1 && s_calls[0].rcx == cty_valid.data() + 0x18u &&
          count_kind(kKindFleetSlot4) == 0u &&
          (acc_valid[5] & 2u) == 0u,
          "Phase 4C-2 s5_daily: compute_country_sys_access (fow_off=0, valid country, vis=0) calls country+0x18 slot 1 once and skips fleet_is_valid");

    // fow_off == 0, invalid country (vis==0) -> full_vis=true -> calls country+0x18 slot 1 then fleet+0x18 slot 4!
    s_calls.clear(); s_hostile_ret = 1u;
    mts::s5_daily_test_invoke_compute_sys_access(cty_invalid.data(), dim);
    check(s_wrong_slot_calls == 0u &&
          s_calls.size() == 2u &&
          s_calls[0].kind == kKindCountrySlot1 && s_calls[0].rcx == cty_invalid.data() + 0x18u && s_calls[0].ret == 0u &&
          s_calls[1].kind == kKindFleetSlot4   && s_calls[1].rcx == flt_valid.data() + 0x18u   && s_calls[1].ret == 1u &&
          (acc_invalid[5] & 2u) == 2u,
          "Phase 4C-2 s5_daily: compute_country_sys_access (fow_off=0, invalid country) grants full vision and checks fleet+0x18 slot 4");

    // Non-hostile fleet -> 0 calls to fleet_is_valid
    s_calls.clear(); s_hostile_ret = 0u;
    mts::s5_daily_test_invoke_compute_sys_access(cty_invalid.data(), dim);
    check(s_wrong_slot_calls == 0u &&
          s_calls.size() == 1u &&
          s_calls[0].kind == kKindCountrySlot1 &&
          count_kind(kKindFleetSlot4) == 0u &&
          (acc_invalid[5] & 2u) == 0u,
          "Phase 4C-2 s5_daily: compute_country_sys_access with non-hostile fleet skips fleet_is_valid (0 calls)");

    // Hostile but invalid fleet -> fleet_is_valid called once with exact RCX, bit 1 stays clear
    *reinterpret_cast<void***>(flt_valid.data() + 0x18u) = flt_vt_false;
    s_calls.clear(); s_hostile_ret = 1u;
    mts::s5_daily_test_invoke_compute_sys_access(cty_invalid.data(), dim);
    check(s_wrong_slot_calls == 0u &&
          s_calls.size() == 2u &&
          s_calls[0].kind == kKindCountrySlot1 && s_calls[0].rcx == cty_invalid.data() + 0x18u &&
          s_calls[1].kind == kKindFleetSlot4   && s_calls[1].rcx == flt_valid.data() + 0x18u   && s_calls[1].ret == 0u &&
          (acc_invalid[5] & 2u) == 0u,
          "Phase 4C-2 s5_daily: compute_country_sys_access with invalid hostile fleet leaves bit 1 clear");

    // (3) Pass4 1 <= vis < 3 branch (opt_s5_daily.cpp:3405-3441): fn_rel_type == 3 -> fleet_is_valid (L3434)
    *reinterpret_cast<void***>(flt_valid.data() + 0x18u) = flt_vt_true;
    *reinterpret_cast<uint8_t*>(mock_pe + mts::s5_daily_rva::kGlobalFowOffFlag)    = 0u;
    *reinterpret_cast<uint8_t*>(mock_pe + mts::s5_daily_rva::kGlobalAiObserveFlag) = 0u;
    *reinterpret_cast<int32_t*>(cty_valid.data() + mts::s5_daily_rva::kCountryPlayerCountOff) = 0;
    vis_zero[5] = 2u;

    // 3a. vis=2, non-hostile owner, AI, fn_rel_type==3, fleet_is_valid==true -> bit 1 set, exact RCX & rel_type args
    s_calls.clear(); s_hostile_ret = 0u; s_rel_type_calls = 0u; s_rel_type_ret = 3;
    s_rel_type_last_owner = nullptr; s_rel_type_last_country = nullptr; s_get_intel_calls = 0u;
    mts::s5_daily_test_invoke_compute_sys_access(cty_valid.data(), dim);
    check(s_wrong_slot_calls == 0u &&
          s_rel_type_calls == 1u &&
          s_rel_type_last_owner == cty_owner.data() &&
          s_rel_type_last_country == cty_valid.data() &&
          s_get_intel_calls == 0u &&
          s_calls.size() == 2u &&
          s_calls[0].kind == kKindCountrySlot1 && s_calls[0].rcx == cty_valid.data() + 0x18u && s_calls[0].ret == 1u &&
          s_calls[1].kind == kKindFleetSlot4   && s_calls[1].rcx == flt_valid.data() + 0x18u && s_calls[1].ret == 1u &&
          (acc_valid[5] & 2u) == 2u,
          "Phase 4C-2 s5_daily: Pass4 vis=2 rel_type==3 valid fleet calls fleet+0x18 slot 4 once and sets bit 1");

    // 3b. vis=2, fn_rel_type==3, fleet_is_valid==false -> calls fleet+0x18 slot 4 once, bit 1 clear
    *reinterpret_cast<void***>(flt_valid.data() + 0x18u) = flt_vt_false;
    s_calls.clear(); s_hostile_ret = 0u; s_rel_type_calls = 0u; s_rel_type_ret = 3; s_get_intel_calls = 0u;
    mts::s5_daily_test_invoke_compute_sys_access(cty_valid.data(), dim);
    check(s_wrong_slot_calls == 0u &&
          s_rel_type_calls == 1u && s_get_intel_calls == 0u &&
          s_calls.size() == 2u &&
          s_calls[0].kind == kKindCountrySlot1 && s_calls[0].rcx == cty_valid.data() + 0x18u &&
          s_calls[1].kind == kKindFleetSlot4   && s_calls[1].rcx == flt_valid.data() + 0x18u && s_calls[1].ret == 0u &&
          (acc_valid[5] & 2u) == 0u,
          "Phase 4C-2 s5_daily: Pass4 vis=2 rel_type==3 invalid fleet calls fleet+0x18 slot 4 once and leaves bit 1 clear");

    // 3c. vis=1, fn_rel_type!=3 -> short-circuits fleet_is_valid (0 calls), bit 1 clear
    *reinterpret_cast<void***>(flt_valid.data() + 0x18u) = flt_vt_true;
    vis_zero[5] = 1u;
    s_calls.clear(); s_hostile_ret = 0u; s_rel_type_calls = 0u; s_rel_type_ret = 2; s_get_intel_calls = 0u;
    mts::s5_daily_test_invoke_compute_sys_access(cty_valid.data(), dim);
    check(s_wrong_slot_calls == 0u &&
          s_rel_type_calls == 1u && s_get_intel_calls == 0u &&
          s_calls.size() == 1u && s_calls[0].kind == kKindCountrySlot1 &&
          count_kind(kKindFleetSlot4) == 0u &&
          (acc_valid[5] & 2u) == 0u,
          "Phase 4C-2 s5_daily: Pass4 vis=1 rel_type!=3 short-circuits fleet_is_valid with 0 calls");

    // 3d. vis=2, hostile system owner -> short-circuits fn_rel_type and fleet_is_valid (0 calls each), sets bit 1
    vis_zero[5] = 2u;
    s_calls.clear(); s_hostile_ret = 1u; s_rel_type_calls = 0u; s_rel_type_ret = 3; s_get_intel_calls = 0u;
    mts::s5_daily_test_invoke_compute_sys_access(cty_valid.data(), dim);
    check(s_wrong_slot_calls == 0u &&
          s_rel_type_calls == 0u && s_get_intel_calls == 0u &&
          s_calls.size() == 1u && s_calls[0].kind == kKindCountrySlot1 &&
          count_kind(kKindFleetSlot4) == 0u &&
          (acc_valid[5] & 2u) == 2u,
          "Phase 4C-2 s5_daily: Pass4 vis=2 hostile system owner short-circuits rel_type and fleet_is_valid (0 calls)");

    // 3e. vis=2, has_players && !ai_obs_flag -> intel branch short-circuits rel_type and fleet_is_valid (0 calls)
    *reinterpret_cast<int32_t*>(cty_valid.data() + mts::s5_daily_rva::kCountryPlayerCountOff) = 1;
    *reinterpret_cast<int32_t*>(s_intel_buf + 0x24u) = 1;
    *reinterpret_cast<uint8_t*>(mock_pe + mts::s5_daily_rva::kGlobalAiObserveFlag) = 0u;
    s_calls.clear(); s_hostile_ret = 0u; s_rel_type_calls = 0u; s_rel_type_ret = 3; s_get_intel_calls = 0u;
    mts::s5_daily_test_invoke_compute_sys_access(cty_valid.data(), dim);
    check(s_wrong_slot_calls == 0u &&
          s_get_intel_calls == 1u && s_rel_type_calls == 0u &&
          s_calls.size() == 1u && s_calls[0].kind == kKindCountrySlot1 &&
          count_kind(kKindFleetSlot4) == 0u &&
          (acc_valid[5] & 2u) == 2u,
          "Phase 4C-2 s5_daily: Pass4 vis=2 player country (ai_obs=0) takes intel branch and short-circuits fleet_is_valid (0 calls)");

    // 3f. vis=2, has_players && ai_obs_flag==1 -> bypasses intel and enters rel_type==3 -> fleet_is_valid once
    *reinterpret_cast<uint8_t*>(mock_pe + mts::s5_daily_rva::kGlobalAiObserveFlag) = 1u;
    s_calls.clear(); s_hostile_ret = 0u; s_rel_type_calls = 0u; s_rel_type_ret = 3; s_get_intel_calls = 0u;
    mts::s5_daily_test_invoke_compute_sys_access(cty_valid.data(), dim);
    check(s_wrong_slot_calls == 0u &&
          s_get_intel_calls == 0u && s_rel_type_calls == 1u &&
          s_calls.size() == 2u &&
          s_calls[0].kind == kKindCountrySlot1 &&
          s_calls[1].kind == kKindFleetSlot4 && s_calls[1].rcx == flt_valid.data() + 0x18u && s_calls[1].ret == 1u &&
          (acc_valid[5] & 2u) == 2u,
          "Phase 4C-2 s5_daily: Pass4 vis=2 player country (ai_obs=1) falls through to rel_type==3 and calls fleet_is_valid once");
    *reinterpret_cast<int32_t*>(cty_valid.data() + mts::s5_daily_rva::kCountryPlayerCountOff) = 0;
    *reinterpret_cast<uint8_t*>(mock_pe + mts::s5_daily_rva::kGlobalAiObserveFlag) = 0u;

    // 3g. vis=2, two fleets {flt_invalid, flt_valid}: first rel_type==3 with fleet_is_valid==false MUST break (0 calls to 2nd fleet)
    const uint32_t sys5_fleets_pair[] = { 0x0300000Bu, 0x0300000Au };
    *reinterpret_cast<const uint32_t**>(sys_valid.data() + mts::s5_daily_rva::kGalObjFleetsDataOff) = sys5_fleets_pair;
    *reinterpret_cast<int32_t*>(sys_valid.data() + mts::s5_daily_rva::kGalObjFleetsCountOff)        = 2;
    s_calls.clear();
    const bool snap4_pair_ok = mts::s5_daily_test_invoke_build_pass4_snapshot(&dim);
    s_calls.clear(); s_hostile_ret = 0u; s_rel_type_calls = 0u; s_rel_type_ret = 3; s_get_intel_calls = 0u;
    mts::s5_daily_test_invoke_compute_sys_access(cty_valid.data(), dim);
    check(snap4_pair_ok && s_wrong_slot_calls == 0u &&
          s_rel_type_calls == 1u && s_get_intel_calls == 0u &&
          s_calls.size() == 2u &&
          s_calls[0].kind == kKindCountrySlot1 &&
          s_calls[1].kind == kKindFleetSlot4 && s_calls[1].rcx == flt_invalid.data() + 0x18u && s_calls[1].ret == 0u &&
          (acc_valid[5] & 2u) == 0u,
          "Phase 4C-2 s5_daily: Pass4 vis=2 breaks on first rel_type==3 invalid fleet without probing second fleet");

    // 3h. vis=2, undetected cloaked first fleet skips rel_type & fleet_is_valid and reaches second valid fleet
    uint8_t cloak_obj_str5[0x10]{};
    *reinterpret_cast<int32_t*>(cloak_obj_str5 + 0x08u) = 5;
    *reinterpret_cast<uint32_t*>(flt_invalid.data() + mts::s5_daily_rva::kFleetFlagsOff) = (1u << 13);
    *reinterpret_cast<uint8_t**>(flt_invalid.data() + mts::s5_daily_rva::kFleetCloakPtrOff) = cloak_obj_str5;
    s_calls.clear();
    const bool snap4_cloak1_ok = mts::s5_daily_test_invoke_build_pass4_snapshot(&dim);
    s_calls.clear(); s_hostile_ret = 0u; s_rel_type_calls = 0u; s_rel_type_ret = 3;
    s_fleet_cloaked_to_ret = 1u; s_cloak_det_ret = 2;
    mts::s5_daily_test_invoke_compute_sys_access(cty_valid.data(), dim);
    check(snap4_cloak1_ok && s_wrong_slot_calls == 0u &&
          s_rel_type_calls == 1u &&
          s_calls.size() == 2u &&
          s_calls[0].kind == kKindCountrySlot1 &&
          s_calls[1].kind == kKindFleetSlot4 && s_calls[1].rcx == flt_valid.data() + 0x18u && s_calls[1].ret == 1u &&
          (acc_valid[5] & 2u) == 2u,
          "Phase 4C-2 s5_daily: Pass4 vis=2 skips undetected cloaked fleet and probes uncloaked rel_type==3 fleet");

    // 3i. vis=2, all fleets cloaked & undetected -> 0 rel_type calls, 0 fleet_is_valid calls, bit 1 clear
    *reinterpret_cast<uint32_t*>(flt_valid.data() + mts::s5_daily_rva::kFleetFlagsOff) = (1u << 13);
    *reinterpret_cast<uint8_t**>(flt_valid.data() + mts::s5_daily_rva::kFleetCloakPtrOff) = cloak_obj_str5;
    s_calls.clear();
    const bool snap4_cloak2_ok = mts::s5_daily_test_invoke_build_pass4_snapshot(&dim);
    s_calls.clear(); s_hostile_ret = 0u; s_rel_type_calls = 0u; s_rel_type_ret = 3;
    s_fleet_cloaked_to_ret = 1u; s_cloak_det_ret = 2;
    mts::s5_daily_test_invoke_compute_sys_access(cty_valid.data(), dim);
    check(snap4_cloak2_ok && s_wrong_slot_calls == 0u &&
          s_rel_type_calls == 0u &&
          s_calls.size() == 1u && s_calls[0].kind == kKindCountrySlot1 &&
          count_kind(kKindFleetSlot4) == 0u &&
          (acc_valid[5] & 2u) == 0u,
          "Phase 4C-2 s5_daily: Pass4 vis=2 all cloaked undetected fleets short-circuit rel_type and fleet_is_valid (0 calls)");

    // 3j. vis=2, empty system (fleet_cnt==0) -> 0 rel_type calls, 0 fleet_is_valid calls, bit 1 clear
    *reinterpret_cast<int32_t*>(sys_valid.data() + mts::s5_daily_rva::kGalObjFleetsCountOff) = 0;
    s_calls.clear();
    const bool snap4_empty_ok = mts::s5_daily_test_invoke_build_pass4_snapshot(&dim);
    s_calls.clear(); s_hostile_ret = 0u; s_rel_type_calls = 0u; s_rel_type_ret = 3;
    mts::s5_daily_test_invoke_compute_sys_access(cty_valid.data(), dim);
    check(snap4_empty_ok && s_wrong_slot_calls == 0u &&
          s_rel_type_calls == 0u &&
          s_calls.size() == 1u && s_calls[0].kind == kKindCountrySlot1 &&
          count_kind(kKindFleetSlot4) == 0u &&
          (acc_valid[5] & 2u) == 0u,
          "Phase 4C-2 s5_daily: Pass4 vis=2 empty fleet list short-circuits rel_type and fleet_is_valid (0 calls)");

    mts::s5_daily_test_configure_phase3g_env(nullptr);
    VirtualFree(mock_pe, 0, MEM_RELEASE);
}

static void test_rc11g_render_pacing_views_s5_daily() {
    namespace v462 = ::mts::sdk::gen::win64_v462_9281;
    using IdlerV   = ::mts::sdk::InGameIdlerView<v462::CInGameIdlerLayout>;
    using AppV     = ::mts::sdk::ApplicationView<v462::CApplicationLayout>;
    using GfxCfgV  = ::mts::sdk::GraphicsSettingsView<v462::CGraphicsSettingsLayout>;

    static_assert(v462::CInGameIdlerLayout::kApplicationOffset.bytes() == 0xe8u);
    static_assert(v462::CInGameIdlerLayout::kInMidtickOffset.bytes() == 0x5d0u);
    static_assert(v462::CApplicationLayout::kGfxSettingsOffset.bytes() == 0x70u);
    static_assert(v462::CGraphicsSettingsLayout::kRefreshRateAOffset.bytes() == 0x134u);
    static_assert(v462::CGraphicsSettingsLayout::kRefreshRateBOffset.bytes() == 0x138u);

    alignas(16) std::uint8_t idler_buf[v462::CInGameIdlerLayout::kMinReadableSize]{};
    alignas(16) std::uint8_t app_buf[v462::CApplicationLayout::kMinReadableSize]{};
    alignas(16) std::uint8_t cfg_buf[v462::CGraphicsSettingsLayout::kMinReadableSize]{};

    const auto idler = IdlerV::from_raw(idler_buf);
    const auto app   = AppV::from_raw(app_buf);
    const auto cfg   = GfxCfgV::from_raw(cfg_buf);

    idler.set_application_ptr(app_buf);
    idler.set_in_midtick(1u);
    app.set_gfx_settings_ptr(cfg_buf);
    cfg.set_refresh_rate_a(165);
    cfg.set_refresh_rate_b(-1);

    const auto cidler = IdlerV::from_const_raw(idler_buf);
    const auto capp   = AppV::from_const_raw(app_buf);
    const auto ccfg   = GfxCfgV::from_const_raw(cfg_buf);

    check(cidler.application_ptr() == app_buf && cidler.in_midtick() == 1u,
          "RC11-G SDK: InGameIdlerView round-trips application_ptr (+0xe8) and in_midtick (+0x5d0)");
    check(capp.gfx_settings_ptr() == cfg_buf,
          "RC11-G SDK: ApplicationView round-trips gfx_settings_ptr (+0x70)");
    check(ccfg.refresh_rate_a() == 165 && ccfg.refresh_rate_b() == -1,
          "RC11-G SDK: GraphicsSettingsView preserves signed int32 refresh_rate_a (+0x134) and refresh_rate_b (+0x138)");
}

} // namespace

int main() {
    test_verify_table();
    test_fixed_mul_and_q7();
    test_mod_find_id_avx2();
    test_lpt_bucket_order();
    test_cloak_sparse_merge();
    test_pool_stress();
    test_pacing_fixes();
    test_phase2d_sparse_pools_and_pass2_bounds();
    test_phase3d_country_const_view_s5_daily();
    test_phase3g_entity_handle_views_s5_daily();
    test_phase4c2_s5_daily_validity_contracts();
    test_rc11g_render_pacing_views_s5_daily();

    std::printf("test_s5_daily: %d passed, %d failed\n", g_pass, g_fail);
    return (g_fail == 0) ? 0 : 1;
}
