#include "hook.h"
#include "opt_s5_daily.h"

#include <algorithm>
#include <cstdio>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <vector>
#include <windows.h>

#include "win64_v462_9281/layouts.g.h"

namespace mts {
bool run_s5_pacing_fixes_selftest();
}

namespace {

constexpr size_t kFixtureCountryHandleOff = 0x20u;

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
          "S5A7 double ABI + outer-render gate & S5A8 64-fleet TryMidTickRender checkpoint");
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
    *reinterpret_cast<uint32_t*>(null_gal  + mts::s5_daily_rva::kGalObjHandleOff) = 0xFFFFFFFFu;
    *reinterpret_cast<uint32_t*>(gal_91_v1 + mts::s5_daily_rva::kGalObjHandleOff) = 0x0200005Bu;
    *reinterpret_cast<uint32_t*>(gal_91_v2 + mts::s5_daily_rva::kGalObjHandleOff) = 0x0300005Bu;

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
    *reinterpret_cast<uint32_t*>(null_ship  + mts::s5_daily_rva::kShipHandleOff) = 0xFFFFFFFFu;
    *reinterpret_cast<uint32_t*>(ship_63_v1 + mts::s5_daily_rva::kShipHandleOff) = 0x0400003Fu;
    *reinterpret_cast<uint32_t*>(ship_63_v2 + mts::s5_daily_rva::kShipHandleOff) = 0x0500003Fu;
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
    *reinterpret_cast<uint32_t*>(null_fleet + mts::s5_daily_rva::kFleetHandleOff) = 0xFFFFFFFFu;
    *reinterpret_cast<uint32_t*>(fleet_49   + mts::s5_daily_rva::kFleetHandleOff) = 0x06000031u;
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
        *reinterpret_cast<uint32_t*>(sys_91 + mts::s5_daily_rva::kGalObjHandleOff) = 0x0200005Bu;
        *reinterpret_cast<uint32_t*>(sys_95 + mts::s5_daily_rva::kGalObjHandleOff) = 0x0200005Fu;
        gal_pool.init(128u, 95);
        gal_pool.put(91u, sys_91);
        gal_pool.put(95u, sys_95);

        auto make_fleet = [&](uint32_t fh, uint32_t owner_h, uint32_t sys_h) {
            std::vector<uint8_t> f(0x1400u, 0u);
            *reinterpret_cast<void***>(f.data() + 0x18u) = fleet_vt;
            *reinterpret_cast<uint32_t*>(f.data() + mts::s5_daily_rva::kFleetHandleOff)        = fh;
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

    std::printf("test_s5_daily: %d passed, %d failed\n", g_pass, g_fail);
    return (g_fail == 0) ? 0 : 1;
}
