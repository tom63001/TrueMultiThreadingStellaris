#ifndef NOMINMAX
#define NOMINMAX
#endif

#include "hook.h"
#include "opt_s7m_species_ethic.h"
#include "trace_contract_diag.h"

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <thread>
#include <type_traits>
#include <vector>
#include <windows.h>

#include "mts_sdk/species_view.h"
#include "win64_v462_9281/layouts.g.h"

namespace {

using V462RefDbHdr = ::mts::sdk::gen::win64_v462_9281::CPdxRefDatabaseHeaderLayout;

// Independent raw Win64 v4.6.2 (9281) CColony fixture byte offsets
// (decoupled from both CColonyLayout and opt_s7m_species_ethic.h constants).
constexpr size_t kFixtureColonyPopGroupsDataOff  = 0x20u;
constexpr size_t kFixtureColonyPopGroupsCountOff = 0x2cu;

std::atomic<int> g_pass{0};
std::atomic<int> g_fail{0};

void check(bool cond, const char* msg) {
    if (cond) {
        g_pass.fetch_add(1, std::memory_order_relaxed);
    } else {
        g_fail.fetch_add(1, std::memory_order_relaxed);
        std::printf("[FAIL] %s\n", msg);
    }
}

// ============================================================================
// Mock Clausewitz Engine Structs (Exact v4.6.2 Field Offsets)
// ============================================================================
uint8_t __fastcall mock_is_valid_true(const void*)  { return 1u; }
uint8_t __fastcall mock_is_valid_false(const void*) { return 0u; }

void* g_vtable_valid[4]   = { nullptr, reinterpret_cast<void*>(&mock_is_valid_true),  nullptr, nullptr };
void* g_vtable_invalid[4] = { nullptr, reinterpret_cast<void*>(&mock_is_valid_false), nullptr, nullptr };

struct MockPoolSlot {
    uint64_t meta = 0;
    void*    ptr  = nullptr;
};
static_assert(sizeof(MockPoolSlot) == 16, "CEntityPool slot must be 16 bytes");

struct MockEntityPool {
    uint8_t                    raw[0x38]{};
    std::vector<MockPoolSlot> slots;

    void init(uint32_t cap, int32_t max_id) {
        slots.assign(cap, MockPoolSlot{});
        std::memset(raw, 0, sizeof(raw));
        *reinterpret_cast<MockPoolSlot**>(raw + V462RefDbHdr::kSlotsOffset.bytes())    = cap ? slots.data() : nullptr;
        *reinterpret_cast<uint32_t*>(raw + V462RefDbHdr::kCapacityOffset.bytes())      = cap;
        *reinterpret_cast<int32_t*>(raw + V462RefDbHdr::kMaxIdOffset.bytes())          = max_id;
    }

    void bind(uint32_t idx, void* ent) {
        if (idx < slots.size()) {
            slots[idx].ptr = ent;
        }
    }
};

struct MockSpecies {
    uint8_t raw[0x60]{};

    void init(uint32_t handle, bool valid, uint32_t base_handle = 0xFFFFFFFFu) {
        std::memset(raw, 0, sizeof(raw));
        *reinterpret_cast<void***>(raw + mts::s7m::rva::kEntityVtableSubObjOff) =
            valid ? g_vtable_valid : g_vtable_invalid;
        *reinterpret_cast<uint32_t*>(raw + mts::s7m::rva::kEntityHandleOff)      = handle;
        *reinterpret_cast<uint32_t*>(raw + mts::s7m::rva::kSpeciesBaseHandleOff) = base_handle;
    }

    void set_base_handle(uint32_t base_handle) {
        *reinterpret_cast<uint32_t*>(raw + mts::s7m::rva::kSpeciesBaseHandleOff) = base_handle;
    }
};

struct MockPopGroup {
    uint8_t raw[0x1c0]{};

    void init(uint32_t handle, uint32_t species_handle, uint64_t category_key) {
        std::memset(raw, 0, sizeof(raw));
        *reinterpret_cast<void***>(raw + mts::s7m::rva::kEntityVtableSubObjOff)        = g_vtable_valid;
        *reinterpret_cast<uint32_t*>(raw + mts::s7m::rva::kEntityHandleOff)            = handle;
        *reinterpret_cast<uint32_t*>(raw + mts::s7m::rva::kPopGroupSpeciesHandleOff)   = species_handle;
        *reinterpret_cast<uint64_t*>(raw + mts::s7m::rva::kPopGroupCategoryKeyOff)     = category_key;
    }

    void mutate_key_inplace(uint32_t new_species_h, uint64_t new_cat_key) {
        *reinterpret_cast<uint32_t*>(raw + mts::s7m::rva::kPopGroupSpeciesHandleOff) = new_species_h;
        *reinterpret_cast<uint64_t*>(raw + mts::s7m::rva::kPopGroupCategoryKeyOff)   = new_cat_key;
    }
};

struct MockPopGroupKeyReq {
    uint8_t raw[0x20]{};

    MockPopGroupKeyReq(uint32_t species_h, uint64_t cat_key) {
        std::memset(raw, 0, sizeof(raw));
        *reinterpret_cast<uint32_t*>(raw + mts::s7m::rva::kPopGroupReqSpeciesOff)  = species_h;
        *reinterpret_cast<uint64_t*>(raw + mts::s7m::rva::kPopGroupReqCategoryOff) = cat_key;
    }
};

struct MockColony {
    uint8_t               raw[0x1240]{};
    std::vector<uint32_t> pg_handles;

    void init(uint32_t handle) {
        std::memset(raw, 0, sizeof(raw));
        *reinterpret_cast<void***>(raw + mts::s7m::rva::kEntityVtableSubObjOff) = g_vtable_valid;
        *reinterpret_cast<uint32_t*>(raw + mts::s7m::rva::kEntityHandleOff)     = handle;
        sync_array();
    }

    void sync_array() {
        *reinterpret_cast<uint32_t**>(raw + kFixtureColonyPopGroupsDataOff) =
            pg_handles.empty() ? nullptr : pg_handles.data();
        *reinterpret_cast<int32_t*>(raw + kFixtureColonyPopGroupsCountOff) =
            static_cast<int32_t>(pg_handles.size());
    }
};

struct MockCountry {
    uint8_t               raw[0x2c00]{};
    std::vector<uint32_t> colony_handles;

    void init() {
        std::memset(raw, 0, sizeof(raw));
        sync_array();
    }

    void sync_array() {
        *reinterpret_cast<uint32_t**>(raw + mts::s7m::rva::kCountryColoniesDataOff) =
            colony_handles.empty() ? nullptr : colony_handles.data();
        *reinterpret_cast<int32_t*>(raw + mts::s7m::rva::kCountryColoniesCountOff) =
            static_cast<int32_t>(colony_handles.size());
    }
};

// ============================================================================
// Reference Vanilla Implementations for Shadow Verifier & Parity Cross-Check
// ============================================================================
struct RefWorld {
    MockEntityPool planet_pool;
    MockEntityPool pg_pool;
    MockEntityPool sp_pool;
    MockColony     null_planet;
    MockPopGroup   null_pg;
    MockSpecies    null_sp;
    bool           inject_species_mismatch = false;
};

RefWorld* g_ref_world = nullptr;

uint8_t* ref_resolve(const MockEntityPool& pool, uint8_t* null_ent, uint32_t h) {
    const uint32_t idx = h & 0x00FFFFFFu;
    const uint32_t cap = *reinterpret_cast<const uint32_t*>(pool.raw + V462RefDbHdr::kCapacityOffset.bytes());
    if (idx < cap) {
        const auto* slots = *reinterpret_cast<const MockPoolSlot* const*>(pool.raw + V462RefDbHdr::kSlotsOffset.bytes());
        auto* ent = slots ? static_cast<uint8_t*>(slots[idx].ptr) : nullptr;
        if (ent && *reinterpret_cast<const uint32_t*>(ent + mts::s7m::rva::kEntityHandleOff) == h) {
            return ent;
        }
    }
    return null_ent;
}

uint8_t* ref_get_base_species(uint8_t* sp) {
    const uint32_t bh = *reinterpret_cast<const uint32_t*>(sp + mts::s7m::rva::kSpeciesBaseHandleOff);
    uint8_t* cand = ref_resolve(g_ref_world->sp_pool, g_ref_world->null_sp.raw, bh);
    void* const* vt = *reinterpret_cast<void* const* const*>(cand + 8u);
    const bool ok = reinterpret_cast<uint8_t(__fastcall*)(const void*)>(vt[1])(cand + 8u) != 0u;
    return ok ? cand : sp;
}

int32_t __fastcall ref_get_unique_base_species(
    const void* country_ptr,
    int32_t     max_out,
    void**      out_buf,
    void*)
{
    if (g_ref_world->inject_species_mismatch) {
        return 999999;
    }
    const auto* c = static_cast<const uint8_t*>(country_ptr);
    const uint32_t* cols = *reinterpret_cast<const uint32_t* const*>(c + mts::s7m::rva::kCountryColoniesDataOff);
    const int32_t   ncol = *reinterpret_cast<const int32_t*>(c + mts::s7m::rva::kCountryColoniesCountOff);
    std::vector<uint8_t*> seen_base;
    for (int32_t ci = 0; ci < ncol; ++ci) {
        uint8_t* col = ref_resolve(g_ref_world->planet_pool, g_ref_world->null_planet.raw, cols[ci]);
        const uint32_t* pgs = *reinterpret_cast<const uint32_t* const*>(col + kFixtureColonyPopGroupsDataOff);
        const int32_t   npg = *reinterpret_cast<const int32_t*>(col + kFixtureColonyPopGroupsCountOff);
        for (int32_t pi = 0; pi < npg; ++pi) {
            uint8_t* pg = ref_resolve(g_ref_world->pg_pool, g_ref_world->null_pg.raw, pgs[pi]);
            const uint32_t sph = *reinterpret_cast<const uint32_t*>(pg + mts::s7m::rva::kPopGroupSpeciesHandleOff);
            uint8_t* sp = ref_resolve(g_ref_world->sp_pool, g_ref_world->null_sp.raw, sph);
            void* const* vt = *reinterpret_cast<void* const* const*>(sp + 8u);
            if (reinterpret_cast<uint8_t(__fastcall*)(const void*)>(vt[1])(sp + 8u) == 0u) continue;
            uint8_t* base_sp = ref_get_base_species(sp);
            if (std::find(seen_base.begin(), seen_base.end(), base_sp) != seen_base.end()) continue;
            const int32_t idx = static_cast<int32_t>(seen_base.size());
            seen_base.push_back(base_sp);
            if (out_buf && idx < max_out) {
                out_buf[idx] = sp; // exact rdi write!
            }
        }
    }
    return static_cast<int32_t>(seen_base.size());
}

void* __fastcall ref_colony_find_pop_group(const void* colony_ptr, const void* key_ptr) {
    const auto* col = static_cast<const uint8_t*>(colony_ptr);
    const auto* req = static_cast<const uint8_t*>(key_ptr);
    const uint32_t* pgs = *reinterpret_cast<const uint32_t* const*>(col + kFixtureColonyPopGroupsDataOff);
    const int32_t   npg = *reinterpret_cast<const int32_t*>(col + kFixtureColonyPopGroupsCountOff);
    const uint32_t req_sp  = *reinterpret_cast<const uint32_t*>(req + mts::s7m::rva::kPopGroupReqSpeciesOff);
    const uint64_t req_cat = *reinterpret_cast<const uint64_t*>(req + mts::s7m::rva::kPopGroupReqCategoryOff);
    for (int32_t i = 0; i < npg; ++i) {
        uint8_t* pg = ref_resolve(g_ref_world->pg_pool, g_ref_world->null_pg.raw, pgs[i]);
        if (*reinterpret_cast<const uint32_t*>(pg + mts::s7m::rva::kPopGroupSpeciesHandleOff) == req_sp &&
            *reinterpret_cast<const uint64_t*>(pg + mts::s7m::rva::kPopGroupCategoryKeyOff) == req_cat)
        {
            return pg;
        }
    }
    return g_ref_world->null_pg.raw;
}

// ============================================================================
// Test 1: Static Verify Table & Live PE64 Prologue / .pdata / Stolen-Byte Audit
// ============================================================================
void test_verify_table_and_live_pe64() {
    const mts::s7m::S7MSpeciesEthicVerifyEntry* entries = nullptr;
    const size_t n = mts::s7m::get_s7m_species_ethic_verify_table(&entries);
    check(n == 4u && entries != nullptr, "verify_table has 4 entries (S7M1 + S7M2a + S7M2b + S7M2c)");

    for (size_t i = 0; i < n; ++i) {
        check(entries[i].name != nullptr &&
              entries[i].rva >= 0x1000u &&
              entries[i].expected_bytes != nullptr &&
              entries[i].len == 12u &&
              !entries[i].is_code_patch,
              "verify_table entry well-formed");
        for (size_t j = i + 1; j < n; ++j) {
            check(entries[i].rva != entries[j].rva, "verify_table unique RVAs");
            check(entries[i].rva + 14u <= entries[j].rva || entries[j].rva + 14u <= entries[i].rva,
                  "verify_table zero 14B detour span overlap");
        }
    }

    // Resolve optional local Stellaris v4.6.2 binary (skip gracefully on CI)
    wchar_t env_exe[MAX_PATH] = {};
    const DWORD env_len = GetEnvironmentVariableW(L"STELLARIS_V462_EXE", env_exe, MAX_PATH);
    const wchar_t* candidates[] = {
        (env_len > 0 && env_len < MAX_PATH) ? env_exe : nullptr,
        L"D:\\SteamLibrary\\steamapps\\common\\Stellaris_4.6.2\\stellaris.exe",
        L"D:\\SteamLibrary\\steamapps\\common\\Stellaris\\stellaris.exe",
    };

    HANDLE hf = INVALID_HANDLE_VALUE;
    const wchar_t* opened_path = nullptr;
    for (const wchar_t* cand : candidates) {
        if (!cand) continue;
        hf = CreateFileW(cand, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                         nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (hf != INVALID_HANDLE_VALUE) {
            opened_path = cand;
            break;
        }
    }

    if (hf == INVALID_HANDLE_VALUE) {
        std::printf("[SKIP] Stellaris v4.6.2 binary not present on this machine; skipping live PE64 check.\n");
        return;
    }

    uint8_t hdr[4096] = {};
    DWORD rd = 0;
    if (ReadFile(hf, hdr, sizeof(hdr), &rd, nullptr) && rd >= 1024) {
        const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(hdr);
        if (dos->e_magic == IMAGE_DOS_SIGNATURE && dos->e_lfanew > 0 && dos->e_lfanew + sizeof(IMAGE_NT_HEADERS64) <= rd) {
            const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(hdr + dos->e_lfanew);
            if (nt->Signature == IMAGE_NT_SIGNATURE && nt->FileHeader.TimeDateStamp == 0x6b12a621u) {
                std::wprintf(L"[INFO] Verifying live v4.6.2 PE64 prologues & .pdata against %ls\n", opened_path);
                const auto* secs = IMAGE_FIRST_SECTION(nt);
                const WORD nsec  = nt->FileHeader.NumberOfSections;

                auto rva_to_foff = [&](uint32_t rva, uint32_t* out_foff) -> bool {
                    for (WORD s = 0; s < nsec; ++s) {
                        const uint32_t va = secs[s].VirtualAddress;
                        const uint32_t sz = secs[s].SizeOfRawData;
                        if (rva >= va && rva < va + sz) {
                            *out_foff = secs[s].PointerToRawData + (rva - va);
                            return true;
                        }
                    }
                    return false;
                };

                // Load .pdata table to confirm every detour sits at a valid RUNTIME_FUNCTION BeginAddress
                const auto& exc_dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
                std::vector<uint8_t> pdata_raw;
                uint32_t pdata_foff = 0;
                if (exc_dir.VirtualAddress != 0 && exc_dir.Size >= 12 && rva_to_foff(exc_dir.VirtualAddress, &pdata_foff)) {
                    pdata_raw.resize(exc_dir.Size);
                    LARGE_INTEGER ppos{};
                    ppos.QuadPart = pdata_foff;
                    DWORD prd = 0;
                    if (!SetFilePointerEx(hf, ppos, nullptr, FILE_BEGIN) ||
                        !ReadFile(hf, pdata_raw.data(), exc_dir.Size, &prd, nullptr) ||
                        prd != exc_dir.Size)
                    {
                        pdata_raw.clear();
                    }
                }
                check(!pdata_raw.empty(), "PE64 .pdata exception directory loaded");

                auto has_pdata_begin = [&](uint32_t target_rva) -> bool {
                    for (size_t off = 0; off + 12 <= pdata_raw.size(); off += 12) {
                        uint32_t b = 0;
                        std::memcpy(&b, pdata_raw.data() + off, sizeof(uint32_t));
                        if (b == target_rva) return true;
                    }
                    return false;
                };

                // Confirm 0x004966c0 is the .pdata entry and 0x004966d9 is its immediately chained .pdata chunk
                check(has_pdata_begin(mts::s7m::rva::kModNodeAddModifier),
                      "0x004966c0 is a .pdata BeginAddress");
                check(has_pdata_begin(mts::s7m::rva::kModNodeAddModifierLoopChunk),
                      "0x004966d9 chained .pdata chunk present right after 0x004966c0 prologue");

                for (size_t i = 0; i < n; ++i) {
                    check(has_pdata_begin(entries[i].rva), entries[i].name);

                    uint32_t foff = 0;
                    const bool mapped = rva_to_foff(entries[i].rva, &foff);
                    uint8_t actual[32] = {};
                    LARGE_INTEGER pos{};
                    pos.QuadPart = foff;
                    DWORD nr = 0;
                    const bool sig_ok = mapped &&
                        SetFilePointerEx(hf, pos, nullptr, FILE_BEGIN) &&
                        ReadFile(hf, actual, 32u, &nr, nullptr) &&
                        nr >= entries[i].len &&
                        std::memcmp(actual, entries[i].expected_bytes, entries[i].len) == 0;
                    check(sig_ok, entries[i].name);

                    if (sig_ok) {
                        uint32_t stolen_5 = 0;
                        bool ok_5 = true;
                        while (stolen_5 < 5u) {
                            const mts::DecodedInsn d = mts::decode_x64_insn(actual + stolen_5, nr - stolen_5);
                            if (!d.valid || d.is_short_br || d.is_ret) {
                                ok_5 = false;
                                break;
                            }
                            stolen_5 += d.len;
                        }
                        check(ok_5 && stolen_5 >= 5u, entries[i].name);
                    }
                }
            } else {
                std::printf("[SKIP] Local stellaris.exe TimeDateStamp != 0x6b12a621; skipping v4.6.2 prologue check.\n");
            }
        }
    }
    CloseHandle(hf);
}

// ============================================================================
// Test 2: S7M1 (CCountry::GetUniqueBaseSpecies) Parity and Sub-Species Order
// ============================================================================
void test_s7m1_species_dedup_and_order() {
    RefWorld world;
    g_ref_world = &world;

    // Sparse pool: active species at sparse indices up to 900 (cap=1024, max_id=950 -> Lesson #4!)
    world.planet_pool.init(128u, 110);
    world.pg_pool.init(512u, 450);
    world.sp_pool.init(1024u, 950);

    world.null_planet.init(0xFFFFFFFFu);
    world.null_pg.init(0xFFFFFFFFu, 0xFFFFFFFFu, 0xDEAD0000ULL);
    world.null_sp.init(0xFFFFFFFFu, /*valid=*/false, 0xFFFFFFFFu);

    // Create base species and sub-species:
    //   sp_human_base (slot 10, gen 2 -> handle 0x0200000A), base = invalid (-1)
    //   sp_human_sub1 (slot 500, gen 1 -> handle 0x010001F4), base = 0x0200000A (sp_human_base!)
    //   sp_human_sub2 (slot 890, gen 3 -> handle 0x0300037A), base = 0x0200000A (sp_human_base!)
    //   sp_xeno_base  (slot 777, gen 1 -> handle 0x01000309), base = invalid (-1)
    //   sp_robot_base (slot 940, gen 4 -> handle 0x040003AC), base = invalid (-1)
    //   sp_dead       (slot 42,  gen 5 -> handle 0x0500002A), valid = false!
    MockSpecies sp_human_base, sp_human_sub1, sp_human_sub2, sp_xeno_base, sp_robot_base, sp_dead;
    const uint32_t h_human_base = 0x0200000Au;
    const uint32_t h_human_sub1 = 0x010001F4u;
    const uint32_t h_human_sub2 = 0x0300037Au;
    const uint32_t h_xeno_base  = 0x01000309u;
    const uint32_t h_robot_base = 0x040003ACu;
    const uint32_t h_dead       = 0x0500002Au;

    sp_human_base.init(h_human_base, true);
    sp_human_sub1.init(h_human_sub1, true, h_human_base);
    sp_human_sub2.init(h_human_sub2, true, h_human_base);
    sp_xeno_base.init(h_xeno_base,   true);
    sp_robot_base.init(h_robot_base, true);
    sp_dead.init(h_dead,             false);

    world.sp_pool.bind(10u,  sp_human_base.raw);
    world.sp_pool.bind(500u, sp_human_sub1.raw);
    world.sp_pool.bind(890u, sp_human_sub2.raw);
    world.sp_pool.bind(777u, sp_xeno_base.raw);
    world.sp_pool.bind(940u, sp_robot_base.raw);
    world.sp_pool.bind(42u,  sp_dead.raw);

    // Build 12 colonies * 8 pop groups = 96 pop groups.
    std::vector<MockColony>   colonies(12);
    std::vector<MockPopGroup> pgs(120);
    for (uint32_t ci = 0; ci < 12u; ++ci) {
        const uint32_t ch = (1u << 24) | (ci + 1u);
        colonies[ci].init(ch);
        world.planet_pool.bind(ci + 1u, colonies[ci].raw);
        for (uint32_t k = 0; k < 8u; ++k) {
            const uint32_t pg_idx = ci * 8u + k + 1u;
            const uint32_t pgh    = (2u << 24) | pg_idx;
            // Notice: FIRST pop group on colony 0 is sp_human_sub1 (a SUB-SPECIES!),
            // followed later by sp_human_base, sp_human_sub2, sp_dead, stale handle, and sp_xeno_base!
            uint32_t sph = h_human_sub1;
            if (ci == 0 && k == 1) sph = h_dead;
            else if (ci == 0 && k == 2) sph = 0x9900000Au; // stale generation handle -> null_sp
            else if (ci == 0 && k == 3) sph = h_human_base;
            else if (ci == 1 && k == 0) sph = h_human_sub2;
            else if (ci == 3 && k == 5) sph = h_xeno_base;
            pgs[pg_idx].init(pgh, sph, 0x1000ULL + k);
            world.pg_pool.bind(pg_idx, pgs[pg_idx].raw);
            colonies[ci].pg_handles.push_back(pgh);
        }
        colonies[ci].sync_array();
    }

    MockCountry country;
    country.init();
    for (uint32_t ci = 0; ci < 12u; ++ci) {
        country.colony_handles.push_back((1u << 24) | (ci + 1u));
    }
    country.sync_array();

    mts::s7m::S7MTestEnv env{};
    env.planet_pool_ptr         = world.planet_pool.raw;
    env.null_planet_ptr         = world.null_planet.raw;
    env.pop_group_pool_ptr      = world.pg_pool.raw;
    env.null_pop_group_ptr      = world.null_pg.raw;
    env.species_pool_ptr        = world.sp_pool.raw;
    env.null_species_ptr        = world.null_sp.raw;
    env.verify_mode             = true;
    env.orig_get_unique_species = &ref_get_unique_base_species;
    env.orig_find_pop_group     = &ref_colony_find_pop_group;

    mts::s7m::configure_s7m_test_env(&env);
    mts::s7m::reset_s7m_species_ethic_stats_for_test();

    // 1. Test out_buf != nullptr: must return 2 unique base species AND write sp_human_sub1 (NOT sp_human_base!) at [0]!
    void* out_arr[8] = {};
    const int32_t cnt_buf = mts::s7m::test_invoke_get_unique_base_species(country.raw, 8, out_arr);
    check(cnt_buf == 2, "S7M1 unique base species count == 2 (Human family + Xeno)");
    check(out_arr[0] == sp_human_sub1.raw, "S7M1 out_buf[0] preserves first-encountered sub-species pointer (rdi parity)");
    check(out_arr[1] == sp_xeno_base.raw,  "S7M1 out_buf[1] == sp_xeno_base");

    // Test max_out == 1 truncation: must return full count 2 while writing only slot 0
    void* trunc_arr[2] = { nullptr, reinterpret_cast<void*>(uintptr_t(0xCAFEBABEULL)) };
    const int32_t cnt_trunc = mts::s7m::test_invoke_get_unique_base_species(country.raw, 1, trunc_arr);
    check(cnt_trunc == 2 && trunc_arr[0] == sp_human_sub1.raw &&
          trunc_arr[1] == reinterpret_cast<void*>(uintptr_t(0xCAFEBABEULL)),
          "S7M1 max_out==1 returns full count without overrunning out_buf[1]");

    // 2. Repeated count-only calls must each see current state (0x007c9580).
    const int32_t c1 = mts::s7m::test_invoke_get_unique_base_species(country.raw, 0, nullptr);
    const int32_t c2 = mts::s7m::test_invoke_get_unique_base_species(country.raw, 0, nullptr);
    const int32_t c3 = mts::s7m::test_invoke_get_unique_base_species(country.raw, 0, nullptr);
    const auto st1 = mts::s7m::get_s7m_species_ethic_stats();
    check(c1 == 2 && c2 == 2 && c3 == 2 && st1.species_cache_hits == 0u && st1.species_fast_scans == 5u,
          "S7M1 count-only queries scan even on steady empire state");

    // 3. Add a CPopGroup with sp_robot_base on colony 7.
    const uint32_t new_pg_idx = 105u;
    const uint32_t new_pgh    = (2u << 24) | new_pg_idx;
    pgs[new_pg_idx].init(new_pgh, h_robot_base, 0x2000ULL);
    world.pg_pool.bind(new_pg_idx, pgs[new_pg_idx].raw);
    colonies[7].pg_handles.push_back(new_pgh);
    colonies[7].sync_array();

    check(mts::s7m::test_invoke_get_unique_base_species(country.raw, 0, nullptr) == 3,
          "S7M1 counts newly created CPopGroup");
    check(mts::s7m::test_invoke_get_unique_base_species(country.raw, 0, nullptr) == 3,
          "S7M1 repeated count == 3");

    // 4. Exercise assimilation after a FindPopGroup miss (0x007485ba).
    // Remove robot popgroup first, then assimilate an interior popgroup to robot.
    colonies[7].pg_handles.pop_back();
    colonies[7].sync_array();
    check(mts::s7m::test_invoke_get_unique_base_species(country.raw, 0, nullptr) == 2,
          "S7M1 reflects CPopGroup removal");
    check(mts::s7m::test_invoke_get_unique_base_species(country.raw, 0, nullptr) == 2,
          "S7M1 repeated count == 2");

    MockPopGroupKeyReq assimilate_req(h_robot_base, 0x9999ULL);
    void* miss_res = mts::s7m::test_invoke_colony_find_pop_group(colonies[5].raw, assimilate_req.raw);
    check(miss_res == world.null_pg.raw, "FindPopGroup returns null_pg prior to 0x007485d5 assimilation");
    // Interior slot (k=3 on colony 5 -> not first, mid, or last colony/slot!) mutates in-place:
    pgs[5u * 8u + 3u + 1u].mutate_key_inplace(h_robot_base, 0x9999ULL);
    check(mts::s7m::test_invoke_get_unique_base_species(country.raw, 0, nullptr) == 3,
          "S7M1 reflects interior in-place assimilation following a miss");

    // 5. CSpecies::SetBaseSpecies without touching any popgroup.
    check(mts::s7m::test_invoke_get_unique_base_species(country.raw, 0, nullptr) == 3,
          "S7M1 count == 3 before SetBaseSpecies");
    sp_xeno_base.set_base_handle(h_human_base); // merge xeno into human base family!
    check(mts::s7m::test_invoke_get_unique_base_species(country.raw, 0, nullptr) == 2,
          "S7M1 reflects changes to CSpecies::m_BaseSpecies (+0x38)");

    // 6. Colony loss
    country.colony_handles.clear();
    country.sync_array();
    check(mts::s7m::test_invoke_get_unique_base_species(country.raw, 0, nullptr) == 0,
          "S7M1 returns 0 on 0-colony country");

    const auto st_ok = mts::s7m::get_s7m_species_ethic_stats();
    check(st_ok.verify_checks > 0u && st_ok.verify_mismatches == 0u,
          "S7M1 zero shadow-verifier mismatches across all mutations");

    // 7. Intentional mismatch injection test: verify clean fallback to orig_*
    country.colony_handles.push_back((1u << 24) | 1u);
    country.sync_array();
    world.inject_species_mismatch = true;
    const int32_t fb_val = mts::s7m::test_invoke_get_unique_base_species(country.raw, 0, nullptr);
    world.inject_species_mismatch = false;
    const auto st_fb = mts::s7m::get_s7m_species_ethic_stats();
    check(fb_val == 999999 && st_fb.verify_mismatches == 1u,
          "S7M1 shadow verifier detects injected mismatch and falls back cleanly to orig_*");

    mts::s7m::configure_s7m_test_env(nullptr);
    g_ref_world = nullptr;
}

// ============================================================================
// Test 3: S7M2a (CColony::FindPopGroup) Full Keys, First Match and Mutation
// ============================================================================
void test_s7m2a_colony_popgroup_lookup() {
    RefWorld world;
    g_ref_world = &world;

    world.pg_pool.init(512u, 400);
    world.null_pg.init(0xFFFFFFFFu, 0xFFFFFFFFu, 0xDEADDEADULL);

    MockColony small_col, big_col;
    small_col.init(0x01000001u);
    big_col.init(0x01000002u);

    std::vector<MockPopGroup> pgs(200);

    // Small colony with three pop groups.
    for (uint32_t i = 0; i < 3u; ++i) {
        const uint32_t h = (1u << 24) | (i + 1u);
        pgs[i].init(h, 100u + i, 0x5000ULL + i * 8u);
        world.pg_pool.bind(i + 1u, pgs[i].raw);
        small_col.pg_handles.push_back(h);
    }
    small_col.sync_array();

    // The two 64-bit categories share their low 16 bits. The complete key
    // (777, 0xCAFE00) also appears twice, at slots 15 and 60. Slot 15 wins.
    const uint64_t cat_collide_a = 0x0000000000000008ULL;
    const uint64_t cat_collide_b = 0x0008000000080008ULL;

    for (uint32_t i = 0; i < 90u; ++i) {
        const uint32_t pool_slot = 10u + i;
        const uint32_t h = (3u << 24) | pool_slot;
        uint32_t sp_h = 200u + i;
        uint64_t cat  = 0xA0000ULL + static_cast<uint64_t>(i) * 16ULL;
        if (i == 25u) { sp_h = 555u; cat = cat_collide_a; }
        if (i == 72u) { sp_h = 555u; cat = cat_collide_b; }
        if (i == 15u) { sp_h = 777u; cat = 0xCAFE00ULL; }
        if (i == 60u) { sp_h = 777u; cat = 0xCAFE00ULL; }

        pgs[pool_slot].init(h, sp_h, cat);
        world.pg_pool.bind(pool_slot, pgs[pool_slot].raw);
        big_col.pg_handles.push_back(h);
    }
    big_col.sync_array();

    mts::s7m::S7MTestEnv env{};
    env.pop_group_pool_ptr = world.pg_pool.raw;
    env.null_pop_group_ptr = world.null_pg.raw;
    env.verify_mode        = true;
    env.orig_find_pop_group= &ref_colony_find_pop_group;

    mts::s7m::configure_s7m_test_env(&env);
    mts::s7m::reset_s7m_species_ethic_stats_for_test();

    // Small colony queries
    MockPopGroupKeyReq s_hit(102u, 0x5010ULL);
    MockPopGroupKeyReq s_miss(999u, 0x5010ULL);
    check(mts::s7m::test_invoke_colony_find_pop_group(small_col.raw, s_hit.raw) == pgs[2].raw,
          "S7M2a small colony (<=4) finds exact pop group");
    check(mts::s7m::test_invoke_colony_find_pop_group(small_col.raw, s_miss.raw) == world.null_pg.raw,
          "S7M2a small colony (<=4) returns null_pg on miss");

    // Repeated lookups must distinguish full keys and preserve array order.
    for (int pass = 0; pass < 3; ++pass) {
        MockPopGroupKeyReq q_a(555u, cat_collide_a);
        MockPopGroupKeyReq q_b(555u, cat_collide_b);
        MockPopGroupKeyReq q_dup(777u, 0xCAFE00ULL);
        MockPopGroupKeyReq q_last(289u, 0xA0000ULL + 89ULL * 16ULL);

        check(mts::s7m::test_invoke_colony_find_pop_group(big_col.raw, q_a.raw) == pgs[10u + 25u].raw,
              "S7M2a identifies category A by its full key");
        check(mts::s7m::test_invoke_colony_find_pop_group(big_col.raw, q_b.raw) == pgs[10u + 72u].raw,
              "S7M2a identifies category B by its full key");
        check(mts::s7m::test_invoke_colony_find_pop_group(big_col.raw, q_dup.raw) == pgs[10u + 15u].raw,
              "S7M2a returns lowest-index slot (15 < 60) on duplicate key");
        check(mts::s7m::test_invoke_colony_find_pop_group(big_col.raw, q_last.raw) == pgs[10u + 89u].raw,
              "S7M2a resolves tail slot 89");
    }

    // In-place 0x007485d5 mutation test (WITHOUT changing pg_count or pg_handles!):
    // Mutate slot 40 from (240, 0xA0000 + 40*16) -> (8888, 0xBEEF8888)
    pgs[10u + 40u].mutate_key_inplace(8888u, 0xBEEF8888ULL);
    MockPopGroupKeyReq q_old40(240u, 0xA0000ULL + 40ULL * 16ULL);
    MockPopGroupKeyReq q_new40(8888u, 0xBEEF8888ULL);
    check(mts::s7m::test_invoke_colony_find_pop_group(big_col.raw, q_old40.raw) == world.null_pg.raw,
          "S7M2a rejects old key after in-place mutation");
    check(mts::s7m::test_invoke_colony_find_pop_group(big_col.raw, q_new40.raw) == pgs[10u + 40u].raw,
          "S7M2a resolves new key after in-place mutation");
    check(mts::s7m::test_invoke_colony_find_pop_group(big_col.raw, q_new40.raw) == pgs[10u + 40u].raw,
          "S7M2a resolves new key on subsequent query");

    // Mutate duplicate slot 15 away -> now slot 60 must be returned for (777, 0xCAFE00)!
    pgs[10u + 15u].mutate_key_inplace(9999u, 0x12345678ULL);
    MockPopGroupKeyReq q_dup2(777u, 0xCAFE00ULL);
    check(mts::s7m::test_invoke_colony_find_pop_group(big_col.raw, q_dup2.raw) == pgs[10u + 60u].raw,
          "S7M2a promotes second duplicate slot 60 after slot 15 mutates away");

    // Recycle/kill handle at slot 89 (UAF / generation bump protection)
    *reinterpret_cast<uint32_t*>(pgs[10u + 89u].raw + mts::s7m::rva::kEntityHandleOff) = (99u << 24) | 99u;
    MockPopGroupKeyReq q_dead89(289u, 0xA0000ULL + 89ULL * 16ULL);
    check(mts::s7m::test_invoke_colony_find_pop_group(big_col.raw, q_dead89.raw) == world.null_pg.raw,
          "S7M2a rejects recycled pool generation handle with 0 UAF");

    const auto st = mts::s7m::get_s7m_species_ethic_stats();
    check(st.popgroup_index_hits == 0 && st.popgroup_rebuilds == 0 && st.popgroup_misses == 3 &&
          st.verify_checks == st.popgroup_calls && st.verify_mismatches == 0u,
          "S7M2a verifies every lookup with three misses and no stale results");

    mts::s7m::configure_s7m_test_env(nullptr);
    g_ref_world = nullptr;
}

// Issue #24: repeat a query after an unannounced mutation, then reconfigure
// the hook and repeat on the same world. Check the reference even in normal mode.
void test_s7m_live_mutations() {
    using namespace mts::s7m;
    RefWorld world;
    g_ref_world = &world;
    world.planet_pool.init(2, 1);
    world.pg_pool.init(66, 65);
    world.sp_pool.init(5, 4);
    world.null_planet.init(~0u);
    world.null_pg.init(~0u, ~0u, 0xDEAD0000ULL);
    world.null_sp.init(~0u, false);

    constexpr uint32_t base_h = 0x02000001u, a_h = 0x01000002u, b_h = 0x03000003u, other_h = 0x01000004u;
    MockSpecies base, a, b, other;
    other.init(other_h, true);
    world.sp_pool.bind(2, a.raw);
    world.sp_pool.bind(3, b.raw);
    world.sp_pool.bind(4, other.raw);

    MockCountry country;
    MockColony col;
    col.init(1);
    world.planet_pool.bind(1, col.raw);
    country.colony_handles.push_back(1);
    country.sync_array();
    std::vector<MockPopGroup> groups(65);
    for (uint32_t i = 0; i < groups.size(); ++i) {
        const uint32_t handle = 0x02000001u + i;
        groups[i].init(handle, i % 2 ? b_h : a_h, 0x1000u + 16u * i);
        world.pg_pool.bind(i + 1, groups[i].raw);
        col.pg_handles.push_back(handle);
    }
    col.sync_array();

    S7MTestEnv env{};
    env.planet_pool_ptr = world.planet_pool.raw;
    env.null_planet_ptr = world.null_planet.raw;
    env.pop_group_pool_ptr = world.pg_pool.raw;
    env.null_pop_group_ptr = world.null_pg.raw;
    env.species_pool_ptr = world.sp_pool.raw;
    env.null_species_ptr = world.null_sp.raw;
    env.orig_get_unique_species = &ref_get_unique_base_species;
    env.orig_find_pop_group = &ref_colony_find_pop_group;

    for (bool verify : {false, true}) {
        env.verify_mode = verify;
        auto exercise = [&](const char* name, auto query, auto reference, auto before, auto after, auto mutate) {
            configure_s7m_test_env(&env);
            reset_s7m_species_ethic_stats_for_test();
            const auto warm = query();
            mutate();
            const auto hot = query();
            const auto expected = reference();
            configure_s7m_test_env(&env);
            const auto cold = query();
            const auto st = get_s7m_species_ethic_stats();
            check(warm == before && expected == after && hot == expected && cold == expected &&
                  st.verify_checks == (verify ? 3u : 0u) && st.verify_mismatches == 0,
                  (std::string(name) + (verify ? " (verify=1)" : " (verify=0)")).c_str());
        };

        auto count = [&] { return test_invoke_get_unique_base_species(country.raw, 0, nullptr); };
        auto ref_count = [&] { return ref_get_unique_base_species(country.raw, 0, nullptr, nullptr); };
        auto reset_species = [&] {
            world.sp_pool.bind(1, base.raw);
            base.init(base_h, true);
            a.init(a_h, true, base_h);
            b.init(b_h, true, base_h);
            groups[2].mutate_key_inplace(a_h, 0x1020);
        };
        reset_species();
        exercise("S7M1 unchanged family", count, ref_count, 1, 1, [] {});
        exercise("S7M1 unbind base", count, ref_count, 1, 2, [&] { world.sp_pool.bind(1, nullptr); });
        exercise("S7M1 restore base", count, ref_count, 2, 1, [&] { world.sp_pool.bind(1, base.raw); });
        exercise("S7M1 recycle base at same address", count, ref_count, 1, 2, [&] {
            base.init(base_h + 0x01000000u, true);
        });
        reset_species();
        exercise("S7M1 invalidate base in place", count, ref_count, 1, 2, [&] { base.init(base_h, false); });
        reset_species();
        exercise("S7M1 unbind base and clear links", count, ref_count, 1, 2, [&] {
            world.sp_pool.bind(1, nullptr);
            a.set_base_handle(~0u);
            b.set_base_handle(~0u);
        });
        reset_species();
        a.init(a_h, false, other_h);
        exercise("S7M1 reactivate child", count, ref_count, 1, 2, [&] { a.init(a_h, true, other_h); });
        reset_species();
        exercise("S7M1 change species without a miss", count, ref_count, 1, 2, [&] {
            groups[2].mutate_key_inplace(other_h, 0x1020);
        });

        reset_species();
        MockPopGroupKeyReq req(a_h, 0x1060);
        auto find = [&] { return test_invoke_colony_find_pop_group(col.raw, req.raw); };
        auto ref_find = [&] { return ref_colony_find_pop_group(col.raw, req.raw); };
        auto duplicate = [&] { groups[2].mutate_key_inplace(a_h, 0x1060); };
        exercise("S7M2a unique key", find, ref_find, groups[6].raw, groups[6].raw, [] {});
        exercise("S7M2a earlier category change", find, ref_find, groups[6].raw, groups[2].raw, duplicate);
        groups[2].mutate_key_inplace(b_h, 0x1060);
        exercise("S7M2a earlier species change", find, ref_find, groups[6].raw, groups[2].raw, duplicate);

        // Exercise both sides of the former count-cache and lookup thresholds.
        reset_species();
        const auto handles = col.pg_handles;
        col.pg_handles.pop_back();
        col.sync_array();
        exercise("S7M1 64 groups", count, ref_count, 1, 2, [&] { world.sp_pool.bind(1, nullptr); });
        reset_species();
        col.pg_handles = {handles[0], handles[2], handles[3], handles[6]};
        col.sync_array();
        exercise("S7M2a four groups", find, ref_find, groups[6].raw, groups[2].raw, duplicate);
        groups[2].mutate_key_inplace(a_h, 0x1020);
        col.pg_handles.push_back(handles[4]);
        col.sync_array();
        exercise("S7M2a five groups", find, ref_find, groups[6].raw, groups[2].raw, duplicate);
        col.pg_handles = handles;
        col.sync_array();
    }
    configure_s7m_test_env(nullptr);
    g_ref_world = nullptr;
}

// ============================================================================
// Test 4: S7M2b & S7M2c (EthicMask128, >128 Combo Interner, CalcPopAttraction, ModNode)
// ============================================================================
struct MockEthic {
    uint8_t            raw[0x500]{};
    std::string        heap_key;
    std::vector<void*> mod_ptrs;

    void init(int32_t id, const char* key, int64_t base_attr) {
        std::memset(raw, 0, sizeof(raw));
        *reinterpret_cast<int32_t*>(raw + mts::s7m::rva::kEthicIdOff) = id;
        heap_key = key;
        uint8_t* s = raw + mts::s7m::rva::kEthicKeyStrOff;
        const size_t len = heap_key.size();
        *reinterpret_cast<size_t*>(s + 0x10u) = len;
        if (len < 16u) {
            std::memcpy(s, heap_key.c_str(), len + 1u);
            *reinterpret_cast<size_t*>(s + 0x18u) = 15u;
        } else {
            *reinterpret_cast<const char**>(s)    = heap_key.c_str();
            *reinterpret_cast<size_t*>(s + 0x18u) = len;
        }
        *reinterpret_cast<int64_t*>(raw + mts::s7m::rva::kEthicBaseAttractionOff) = base_attr;
        sync_mods();
    }

    void sync_mods() {
        *reinterpret_cast<void***>(raw + mts::s7m::rva::kEthicAttractionModsDataOff) =
            mod_ptrs.empty() ? nullptr : mod_ptrs.data();
        *reinterpret_cast<int32_t*>(raw + mts::s7m::rva::kEthicAttractionModsCountOff) =
            static_cast<int32_t>(mod_ptrs.size());
    }
};

struct MockWeightMod {
    void**       vptr           = nullptr;
    int64_t      mult_num       = 100000; // 1.0x in fixed-point 100000
    int64_t      add_delta      = 0;
    const void*  expected_pg    = nullptr;
    uint32_t     expected_pl_h  = 0;
    bool         scope_ok       = false;
    bool         touch_dyn_slot = false;
    const void*  recurse_ethic  = nullptr;
};

std::atomic<uint32_t> g_mock_extra_frees{0};
std::atomic<uint32_t> g_mock_vec_dtors{0};
std::atomic<uint32_t> g_mock_prof_ctors{0};
std::atomic<uint32_t> g_mock_prof_ends{0};
std::string           g_last_prof_str;

void __fastcall mock_scope_vec_dtor(void*) {
    g_mock_vec_dtors.fetch_add(1, std::memory_order_relaxed);
}
void __fastcall mock_scope_extra_free(void*) {
    g_mock_extra_frees.fetch_add(1, std::memory_order_relaxed);
}
void* __fastcall mock_crt_malloc(size_t sz) {
    return std::malloc(sz);
}
void* __fastcall mock_prof_ctor(void* node, const void* ref_str, uint8_t, uint8_t) {
    g_mock_prof_ctors.fetch_add(1, std::memory_order_relaxed);
    const auto* b = static_cast<const uint8_t*>(ref_str);
    const uint64_t len = *reinterpret_cast<const uint64_t*>(b + 0x20u);
    const uint64_t cap = *reinterpret_cast<const uint64_t*>(b + 0x28u);
    const char* s = (cap >= 16u)
        ? *reinterpret_cast<const char* const*>(b + 0x10u)
        : reinterpret_cast<const char*>(b + 0x10u);
    g_last_prof_str.assign(s, static_cast<size_t>(len));
    return node;
}
void __fastcall mock_prof_end(void*, void* node) {
    g_mock_prof_ends.fetch_add(1, std::memory_order_relaxed);
    std::free(node);
}

void __fastcall mock_weight_mod_eval(void* self_ptr, int64_t* val_inout, void* scope_ptr) {
    auto* m = static_cast<MockWeightMod*>(self_ptr);
    auto* s_pop = static_cast<uint8_t*>(scope_ptr);
    const uint64_t pop_type = *reinterpret_cast<const uint64_t*>(s_pop + 0x08u);
    const void*    pg_ptr   = *reinterpret_cast<const void* const*>(s_pop + 0x1cu);
    const uint32_t pop_seed = *reinterpret_cast<const uint32_t*>(s_pop + 0x68u);
    const auto*    s_planet = *reinterpret_cast<const uint8_t* const*>(s_pop + 0x38u);

    if (s_planet != nullptr) {
        const uint64_t pl_type = *reinterpret_cast<const uint64_t*>(s_planet + 0x08u);
        const uint32_t pl_h    = *reinterpret_cast<const uint32_t*>(s_planet + 0x10u);
        const uint32_t pl_seed = *reinterpret_cast<const uint32_t*>(s_planet + 0x68u);
        m->scope_ok = (pop_type == 0x20ULL) &&
                      (pg_ptr == m->expected_pg) &&
                      (pop_seed == 0xede419c6u) &&
                      (pl_type == 0x0000010000000000ULL) &&
                      (pl_h == m->expected_pl_h) &&
                      (pl_seed == 0xede419c6u);
    }

    if (m->touch_dyn_slot) {
        *reinterpret_cast<void**>(s_pop + 0x48u)    = reinterpret_cast<void*>(uintptr_t(0x12340000ULL));
        *reinterpret_cast<uint32_t*>(s_pop + 0x84u) = 2u;
    }

    if (m->recurse_ethic != nullptr) {
        int64_t nested = 0;
        mts::s7m::test_invoke_ethic_calc_pop_attraction(m->recurse_ethic, &nested, m->expected_pg, m->expected_pl_h);
        *val_inout += nested;
    }

    *val_inout = ((*val_inout) * m->mult_num) / 100000LL + m->add_delta;
}

void* g_weight_mod_vt[8] = {
    nullptr, nullptr, nullptr, nullptr,
    reinterpret_cast<void*>(&mock_weight_mod_eval),
    nullptr, nullptr, nullptr
};

int64_t* __fastcall ref_ethic_calc_attr(const void* ethic_ptr, int64_t* out_fp, const void* pg, uint32_t pl_h) {
    const auto* e = static_cast<const uint8_t*>(ethic_ptr);
    int64_t v = *reinterpret_cast<const int64_t*>(e + mts::s7m::rva::kEthicBaseAttractionOff);
    const int32_t n = *reinterpret_cast<const int32_t*>(e + mts::s7m::rva::kEthicAttractionModsCountOff);
    void* const* mods = *reinterpret_cast<void* const* const*>(e + mts::s7m::rva::kEthicAttractionModsDataOff);
    if (n > 0 && mods) {
        uint8_t s_pl[0x180]{};
        uint8_t s_po[0x180]{};
        *reinterpret_cast<uint64_t*>(s_pl + 0x08u) = 0x0000010000000000ULL;
        *reinterpret_cast<uint32_t*>(s_pl + 0x10u) = pl_h;
        *reinterpret_cast<uint32_t*>(s_pl + 0x68u) = 0xede419c6u;
        *reinterpret_cast<uint64_t*>(s_po + 0x08u) = 0x20ULL;
        *reinterpret_cast<const void**>(s_po + 0x1cu) = pg;
        *reinterpret_cast<void**>(s_po + 0x38u) = s_pl;
        *reinterpret_cast<uint32_t*>(s_po + 0x68u) = 0xede419c6u;
        for (int32_t i = 0; i < n; ++i) {
            auto* m = static_cast<MockWeightMod*>(mods[i]);
            mock_weight_mod_eval(m, &v, s_po);
        }
    }
    *out_fp = (v > 0) ? v : 0;
    return out_fp;
}

// Mock CModifier & CModifierNode for S7M2c (0x004966c0)
struct MockModEntry16 {
    int64_t  val = 0;
    int32_t  id  = 0;
    uint32_t pad = 0;
};

struct MockCModifier {
    uint8_t                     raw[0xb8]{};
    std::vector<int32_t>        ids;
    std::vector<MockModEntry16> vals;

    void init(uint32_t accept_mask = 0xFFFFFFFFu) {
        std::memset(raw, 0, sizeof(raw));
        *reinterpret_cast<uint32_t*>(raw + 0xacu) = accept_mask;
        sync();
    }

    void set_entries(const std::vector<std::pair<int32_t, int64_t>>& entries) {
        ids.clear();
        vals.clear();
        for (const auto& kv : entries) {
            ids.push_back(kv.first);
            vals.push_back({ kv.second, kv.first, 0u });
        }
        sync();
    }

    void sync() {
        *reinterpret_cast<int32_t**>(raw + mts::s7m::rva::kModIdsDataOff) =
            ids.empty() ? nullptr : ids.data();
        *reinterpret_cast<int32_t*>(raw + mts::s7m::rva::kModIdsCountOff) =
            static_cast<int32_t>(ids.size());
        *reinterpret_cast<MockModEntry16**>(raw + mts::s7m::rva::kModValsDataOff) =
            vals.empty() ? nullptr : vals.data();
        *reinterpret_cast<int32_t*>(raw + mts::s7m::rva::kModValsCountOff) =
            static_cast<int32_t>(vals.size());
    }
};

struct MockModNode {
    uint8_t  raw[0x180]{};
    uint32_t last_dirty_mask = 0;
    uint32_t dirty_calls     = 0;
    int64_t  accum_sum       = 0;
    int32_t  added_entries   = 0;

    void init(uint32_t accept_mask) {
        std::memset(raw, 0, sizeof(raw));
        *reinterpret_cast<uint32_t*>(raw + mts::s7m::rva::kModNodeAcceptMaskOff) = accept_mask;
        last_dirty_mask = 0;
        dirty_calls     = 0;
        accum_sum       = 0;
        added_entries   = 0;
    }
};

uint8_t* g_mock_defs_base = nullptr;
uint8_t  g_mock_mod_mgr[0xa00]{};

void __fastcall mock_mod_add_modifier(
    void* dst_mod_ptr, const void* src_ptr, void*, int64_t scale,
    uint32_t inc_mask, uint32_t exc_mask, void* const*)
{
    auto* dst = static_cast<uint8_t*>(dst_mod_ptr);
    auto* node = reinterpret_cast<MockModNode*>(dst - mts::s7m::rva::kModNodeEmbeddedModOff);
    const auto* src = static_cast<const uint8_t*>(src_ptr);
    const uint32_t eff_inc = (*reinterpret_cast<const uint32_t*>(dst + 0xacu)) & inc_mask;
    const int32_t n = *reinterpret_cast<const int32_t*>(src + mts::s7m::rva::kModValsCountOff);
    const auto* vals = *reinterpret_cast<const MockModEntry16* const*>(src + mts::s7m::rva::kModValsDataOff);
    for (int32_t i = 0; i < n; ++i) {
        const uint32_t cat = *reinterpret_cast<const uint32_t*>(
            g_mock_defs_base + static_cast<size_t>(vals[i].id) * mts::s7m::rva::kModDefStride + mts::s7m::rva::kModDefCatMaskOff);
        if ((eff_inc & cat) == 0u || (exc_mask & cat) != 0u) continue;
        node->accum_sum += (vals[i].val * scale) / 100000LL;
        ++node->added_entries;
        *reinterpret_cast<int32_t*>(dst + mts::s7m::rva::kModIdsCountOff) = node->added_entries;
    }
}

void __fastcall mock_mod_node_mark_dirty(void* node_ptr, uint32_t dirty_mask) {
    if (dirty_mask == 0u) return; // exact 0x002d2d30 +0x00: test edx, edx; je ret
    auto* node = static_cast<MockModNode*>(node_ptr);
    node->last_dirty_mask |= dirty_mask;
    ++node->dirty_calls;
}

// Exact literal x86 translation of 0x004966c0..0x004967a3 for shadow verification
uint32_t vanilla_x86_dirty_mask_algebra(uint32_t rdi_fc, uint32_t ebx_cat, uint32_t esi_inc) {
    uint32_t ecx = rdi_fc;
    if (ebx_cat != 0xFFFFFFFFu) {
        if (ecx == 0xFFFFFFFFu) {
            ecx = ebx_cat;
        } else {
            ecx &= ebx_cat;
        }
    }
    if (ecx != 0xFFFFFFFFu) {
        uint32_t eax = ecx & esi_inc;
        if (esi_inc == 0xFFFFFFFFu) {
            eax = ecx;
        }
        esi_inc = eax;
    }
    return esi_inc;
}

void __fastcall ref_mod_node_add_modifier(void* node_ptr, const void* src_ptr, int64_t scale, uint32_t inc_mask) {
    auto* node = static_cast<uint8_t*>(node_ptr);
    const auto* src = static_cast<const uint8_t*>(src_ptr);
    const bool bpl = (g_mock_mod_mgr[mts::s7m::rva::kModNodeMgrTrackDirtyOff] != 0u);
    uint32_t ebx = 0xFFFFFFFFu;
    if (bpl) {
        ebx = 0u;
        const int32_t n = *reinterpret_cast<const int32_t*>(src + mts::s7m::rva::kModIdsCountOff);
        const int32_t* ids = *reinterpret_cast<const int32_t* const*>(src + mts::s7m::rva::kModIdsDataOff);
        for (int32_t i = 0; i < n; ++i) {
            ebx |= *reinterpret_cast<const uint32_t*>(
                g_mock_defs_base + static_cast<size_t>(ids[i]) * mts::s7m::rva::kModDefStride + mts::s7m::rva::kModDefCatMaskOff);
        }
    }
    mock_mod_add_modifier(node + mts::s7m::rva::kModNodeEmbeddedModOff, src_ptr,
                          node + mts::s7m::rva::kModNodeFreelistOff, scale, inc_mask, 0u, nullptr);
    if (bpl) {
        const uint32_t rdi_fc = *reinterpret_cast<const uint32_t*>(node + mts::s7m::rva::kModNodeAcceptMaskOff);
        const uint32_t esi = vanilla_x86_dirty_mask_algebra(rdi_fc, ebx, inc_mask);
        mock_mod_node_mark_dirty(node_ptr, esi);
    }
}

void test_s7m2bc_ethic_and_modnode() {
    // 1. Exhaustive boolean algebra proof of 0x00496763..0x0049678a
    const uint32_t mask_samples[] = {
        0u, 1u, 2u, 0x100u, 0x80000000u, 0x7FFFFFFFu, 0xA5A55A5Au, 0xFFFFFFFFu
    };
    bool algebra_exact = true;
    for (uint32_t a : mask_samples) {
        for (uint32_t b : mask_samples) {
            for (uint32_t c : mask_samples) {
                if (vanilla_x86_dirty_mask_algebra(a, b, c) != (a & b & c)) {
                    algebra_exact = false;
                }
            }
        }
    }
    check(algebra_exact, "0x00496763..0x0049678a dirty-mask branch tree == (dst_accept & cat_mask & inc_mask) bit-for-bit");

    // 2. EthicMask128 & EthicComboInterner (<64, 64..127, and >128 modded ethic IDs)
    auto& interner = mts::s7m::global_ethic_combo_interner();
    interner.reset();

    const int32_t vanilla_ids_a[] = { 0, 5, 10 };
    const int32_t vanilla_ids_b[] = { 10, 0, 5, 5 }; // permuted + duplicate
    const uint16_t cid_v1 = interner.intern_ethic_ids(vanilla_ids_a, 3);
    const uint16_t cid_v2 = interner.intern_ethic_ids(vanilla_ids_b, 4);
    check(cid_v1 != 0u && cid_v1 == cid_v2, "EthicComboInterner canonicalizes <64 ethic sets to identical combo_id");

    // >64 modded ethics (64..127 in EthicMask128.hi)
    const int32_t mod96_a[] = { 3, 64, 95, 127 };
    const int32_t mod96_b[] = { 127, 95, 3, 64 };
    const uint16_t cid_m1 = interner.intern_ethic_ids(mod96_a, 4);
    const uint16_t cid_m2 = interner.intern_ethic_ids(mod96_b, 4);
    check(cid_m1 != 0u && cid_m1 != cid_v1 && cid_m1 == cid_m2,
          "EthicComboInterner 128-bit hi-word canonicalizes 64..127 modded ethics");

    // >128 heavily modded ethics (dynamic sorted overflow pool)
    const int32_t mod300_a[] = { 310, 12, 128, 310, -1, 255 };
    const int32_t mod300_b[] = { 12, 128, 255, 310 };
    const uint16_t cid_o1 = interner.intern_ethic_ids(mod300_a, 6);
    const uint16_t cid_o2 = interner.intern_ethic_ids(mod300_b, 4);
    check(cid_o1 != 0u && cid_o1 != cid_m1 && cid_o1 == cid_o2,
          "EthicComboInterner dynamic overflow canonicalizes >=128 modded ethics");

    check(interner.bind_combo_masks(cid_o1, 0x00000104u, 0x80000200u), "bind_combo_masks succeeds");
    mts::s7m::EthicComboBoundMasks bound{};
    check(interner.query_combo_masks(cid_o1, &bound) &&
          bound.bound && bound.pop_cat_mask == 0x00000104u && bound.country_cat_mask == 0x80000200u,
          "query_combo_masks returns bound pre-OR'd pop & country category masks");

    // 3. SSO-free format_ethic_pop_attraction_key (>15B key formatting)
    char fmt_buf[128] = {};
    const char* long_key = "fanatic_authoritarian";
    const size_t flen = mts::s7m::format_ethic_pop_attraction_key(long_key, std::strlen(long_key), fmt_buf, sizeof(fmt_buf));
    check(flen == 42u && std::strcmp(fmt_buf, "ethic.fanatic_authoritarian.pop_attraction") == 0,
          "format_ethic_pop_attraction_key produces exact 42B string without heap churn");

    // 4. S7M2b (CEthic::CalcPopAttraction) scope reuse, recursion, dynamic scope cleanup & profiler interning
    MockEthic ethic_zero_neg, ethic_zero_pos, ethic_nested, ethic_main;
    ethic_zero_neg.init(0, "gestalt", -50000);
    ethic_zero_pos.init(1, "pacifist", 125000);
    ethic_nested.init(2, "egalitarian", 40000);
    ethic_main.init(3, "fanatic_egalitarian", 100000); // >15B key!

    MockPopGroup dummy_pg;
    dummy_pg.init(0x01000007u, 1u, 0x100ULL);
    const uint32_t test_planet_h = 0x02000033u;

    MockWeightMod wm_nested{ g_weight_mod_vt, 150000, 0, dummy_pg.raw, test_planet_h, false, false, nullptr };
    ethic_nested.mod_ptrs.push_back(&wm_nested);
    ethic_nested.sync_mods();

    MockWeightMod wm1{ g_weight_mod_vt, 200000, 10000, dummy_pg.raw, test_planet_h, false, /*touch_dyn_slot=*/true, ethic_nested.raw };
    MockWeightMod wm2{ g_weight_mod_vt, 50000,  0,     dummy_pg.raw, test_planet_h, false, false, nullptr };
    ethic_main.mod_ptrs.push_back(&wm1);
    ethic_main.mod_ptrs.push_back(&wm2);
    ethic_main.sync_mods();

    std::vector<uint8_t> defs_table(512u * mts::s7m::rva::kModDefStride, 0u);
    g_mock_defs_base = defs_table.data();
    auto set_def_cat = [&](int32_t id, uint32_t cat_mask) {
        *reinterpret_cast<uint32_t*>(
            defs_table.data() + static_cast<size_t>(id) * mts::s7m::rva::kModDefStride + mts::s7m::rva::kModDefCatMaskOff) = cat_mask;
    };
    set_def_cat(10, 0x00000004u); // POP category
    set_def_cat(20, 0x00000100u); // COUNTRY category
    set_def_cat(30, 0x80000000u); // Bit-31 high category (tests 32-bit preservation in dense table!)
    std::memset(g_mock_mod_mgr, 0, sizeof(g_mock_mod_mgr));
    g_mock_mod_mgr[mts::s7m::rva::kModNodeMgrTrackDirtyOff] = 1u;

    mts::s7m::S7MTestEnv env{};
    env.mod_node_mgr_ptr       = g_mock_mod_mgr;
    env.mod_defs_table_ptr     = g_mock_defs_base;
    env.script_profiler_on     = 0u;
    env.verify_mode            = true;
    env.orig_ethic_calc_attr   = &ref_ethic_calc_attr;
    env.fn_mod_add_modifier    = &mock_mod_add_modifier;
    env.fn_mod_node_mark_dirty = &mock_mod_node_mark_dirty;
    env.orig_mod_node_add      = &ref_mod_node_add_modifier;
    env.fn_scope_vec_dtor      = &mock_scope_vec_dtor;
    env.fn_scope_extra_free    = &mock_scope_extra_free;
    env.fn_crt_malloc          = &mock_crt_malloc;
    env.fn_script_prof_ctor    = &mock_prof_ctor;
    env.fn_script_prof_end     = &mock_prof_end;

    mts::s7m::configure_s7m_test_env(&env);
    mts::s7m::reset_s7m_species_ethic_stats_for_test();
    g_mock_extra_frees.store(0);
    g_mock_vec_dtors.store(0);
    g_mock_prof_ctors.store(0);
    g_mock_prof_ends.store(0);

    int64_t out_v = -1;
    check(mts::s7m::test_invoke_ethic_calc_pop_attraction(ethic_zero_neg.raw, &out_v, dummy_pg.raw, test_planet_h) == &out_v &&
          out_v == 0, "S7M2b clamps negative 0-modifier attraction to 0");
    check(mts::s7m::test_invoke_ethic_calc_pop_attraction(ethic_zero_pos.raw, &out_v, dummy_pg.raw, test_planet_h) == &out_v &&
          out_v == 125000, "S7M2b returns exact positive 0-modifier attraction");

    // Evaluate ethic_main (includes nested recursive call to ethic_nested AND dynamic scope cleanup!)
    // Math: base=100000 -> nested=(40000*1.5=60000) -> 160000*2.0 + 10000 = 330000 -> *0.5 = 165000
    mts::s7m::test_invoke_ethic_calc_pop_attraction(ethic_main.raw, &out_v, dummy_pg.raw, test_planet_h);
    check(out_v == 165000 && wm1.scope_ok && wm2.scope_ok && wm_nested.scope_ok,
          "S7M2b TLS scope reuse + nested recursion + planet/pop scope layout 100% exact");
    check(g_mock_extra_frees.load() >= 1u && g_mock_vec_dtors.load() >= 1u,
          "S7M2b cleans trigger-touched dynamic scope fields back to pure POD immediately");

    // Enable script_profiler_on = 1 and invoke 50 times: string must be interned ONCE, ctor/end 50 times!
    wm1.touch_dyn_slot = false;
    wm1.recurse_ethic  = nullptr;
    env.script_profiler_on = 1u;
    env.verify_mode        = false;
    mts::s7m::configure_s7m_test_env(&env);
    mts::s7m::reset_s7m_species_ethic_stats_for_test();
    g_mock_prof_ctors.store(0);
    g_mock_prof_ends.store(0);
    for (int i = 0; i < 50; ++i) {
        mts::s7m::test_invoke_ethic_calc_pop_attraction(ethic_main.raw, &out_v, dummy_pg.raw, test_planet_h);
    }
    const auto st_prof = mts::s7m::get_s7m_species_ethic_stats();
    check(st_prof.ethic_attr_prof_interns == 1u &&
          g_mock_prof_ctors.load() == 50u &&
          g_mock_prof_ends.load() == 50u &&
          g_last_prof_str == "ethic.fanatic_egalitarian.pop_attraction",
          "S7M2b interns >15B profiler ref-string once across 50 profiler-active evaluations");

    // 5. S7M2c (CModifierNode::AddModifier) empty skip, disjoint skip, bit-31 cat_mask, and stack-reused CModifier safety!
    env.script_profiler_on = 0u;
    env.verify_mode        = true;
    mts::s7m::configure_s7m_test_env(&env);
    mts::s7m::reset_s7m_species_ethic_stats_for_test();

    MockModNode pop_node;
    pop_node.init(0x80000004u); // accepts POP (0x4) and HIGH-BIT-31 (0x80000000), rejects COUNTRY (0x100)

    MockCModifier empty_mod, country_only_mod, mixed_static_mod, stack_temp_mod;
    empty_mod.init();
    country_only_mod.init();
    country_only_mod.set_entries({ { 20, 50000 } }); // cat = 0x100 (disjoint from pop_node 0x80000004!)

    mixed_static_mod.init();
    mixed_static_mod.set_entries({ { 10, 30000 }, { 20, 90000 }, { 30, 70000 } }); // cats 0x4 | 0x100 | 0x80000000

    // Empty skip
    mts::s7m::test_invoke_mod_node_add_modifier(&pop_node, empty_mod.raw, 100000LL, 0xFFFFFFFFu);
    check(pop_node.added_entries == 0 && pop_node.dirty_calls == 0, "S7M2c empty CModifier fast-skip");

    // Disjoint category no-op skip
    mts::s7m::test_invoke_mod_node_add_modifier(&pop_node, country_only_mod.raw, 100000LL, 0xFFFFFFFFu);
    check(pop_node.added_entries == 0 && pop_node.dirty_calls == 0, "S7M2c disjoint category no-op fast-skip");

    // Multi-entry static modifier + bit-31 preservation (twice to hit static_slots mask cache!)
    mts::s7m::test_invoke_mod_node_add_modifier(&pop_node, mixed_static_mod.raw, 100000LL, 0xFFFFFFFFu);
    mts::s7m::test_invoke_mod_node_add_modifier(&pop_node, mixed_static_mod.raw, 200000LL, 0xFFFFFFFFu);
    check(pop_node.added_entries == 4 &&
          pop_node.accum_sum == (30000 + 70000) + (60000 + 140000) &&
          pop_node.last_dirty_mask == 0x80000004u &&
          pop_node.dirty_calls == 2u,
          "S7M2c preserves bit-31 cat_mask and hits static modifier mask cache accurately");

    // Stack-reused CModifier address test: same `stack_temp_mod.raw` address mutated from country-only (skip) to pop (apply)!
    stack_temp_mod.init();
    stack_temp_mod.set_entries({ { 20, 50000 }, { 20, 10000 } }); // cat = 0x100 -> disjoint skip
    mts::s7m::test_invoke_mod_node_add_modifier(&pop_node, stack_temp_mod.raw, 100000LL, 0xFFFFFFFFu);
    check(pop_node.added_entries == 4, "S7M2c stack CModifier first content (disjoint) skipped");

    // Overwrite IDs in-place at the EXACT SAME stack_temp_mod.raw & ids.data() address!
    stack_temp_mod.ids[0] = 10;
    stack_temp_mod.vals[0].id = 10;
    mts::s7m::test_invoke_mod_node_add_modifier(&pop_node, stack_temp_mod.raw, 100000LL, 0xFFFFFFFFu);
    check(pop_node.added_entries == 5 && pop_node.accum_sum == 300000 + 50000,
          "S7M2c content-hash invalidates reused stack CModifier address immediately (0 stale hits)");

    const auto st_mod = mts::s7m::get_s7m_species_ethic_stats();
    check(st_mod.modnode_empty_skips >= 1u &&
          st_mod.modnode_cat_noop_skips >= 2u &&
          st_mod.modnode_mask_cache_hits >= 1u &&
          st_mod.verify_mismatches == 0u,
          "S7M2c stats and shadow verification 100% clean");

    mts::s7m::configure_s7m_test_env(nullptr);
}

// ============================================================================
// Test 5: 16-Thread Concurrent Stress + Module Lifecycle / JSON Telemetry
// ============================================================================
void test_multithreaded_stress_and_lifecycle() {
    RefWorld world;
    g_ref_world = &world;

    world.planet_pool.init(64u, 50);
    world.pg_pool.init(512u, 450);
    world.sp_pool.init(256u, 200);
    world.null_planet.init(0xFFFFFFFFu);
    world.null_pg.init(0xFFFFFFFFu, 0xFFFFFFFFu, 0xDEADULL);
    world.null_sp.init(0xFFFFFFFFu, false);

    std::vector<MockSpecies> species(20);
    for (uint32_t s = 0; s < 20u; ++s) {
        const uint32_t sh = (1u << 24) | (s + 1u);
        const uint32_t bh = (s >= 10u) ? ((1u << 24) | ((s - 10u) + 1u)) : 0xFFFFFFFFu;
        species[s].init(sh, true, bh);
        world.sp_pool.bind(s + 1u, species[s].raw);
    }

    std::vector<MockColony>   colonies(10);
    std::vector<MockPopGroup> pgs(220);
    for (uint32_t c = 0; c < 10u; ++c) {
        const uint32_t ch = (2u << 24) | (c + 1u);
        colonies[c].init(ch);
        world.planet_pool.bind(c + 1u, colonies[c].raw);
        for (uint32_t p = 0; p < 20u; ++p) {
            const uint32_t idx = c * 20u + p + 1u;
            const uint32_t pgh = (3u << 24) | idx;
            const uint32_t sph = (1u << 24) | ((p % 20u) + 1u);
            pgs[idx].init(pgh, sph, 0x4000ULL + (p / 5u) * 8ULL);
            world.pg_pool.bind(idx, pgs[idx].raw);
            colonies[c].pg_handles.push_back(pgh);
        }
        colonies[c].sync_array();
    }

    MockCountry country;
    country.init();
    for (uint32_t c = 0; c < 10u; ++c) {
        country.colony_handles.push_back((2u << 24) | (c + 1u));
    }
    country.sync_array();

    mts::s7m::S7MTestEnv env{};
    env.planet_pool_ptr         = world.planet_pool.raw;
    env.null_planet_ptr         = world.null_planet.raw;
    env.pop_group_pool_ptr      = world.pg_pool.raw;
    env.null_pop_group_ptr      = world.null_pg.raw;
    env.species_pool_ptr        = world.sp_pool.raw;
    env.null_species_ptr        = world.null_sp.raw;
    env.verify_mode             = true;
    env.orig_get_unique_species = &ref_get_unique_base_species;
    env.orig_find_pop_group     = &ref_colony_find_pop_group;

    mts::s7m::configure_s7m_test_env(&env);
    mts::s7m::reset_s7m_species_ethic_stats_for_test();
    mts::s7m::global_ethic_combo_interner().reset();

    std::atomic<bool> any_thread_err{false};
    std::vector<std::thread> workers;
    workers.reserve(16u);
    for (uint32_t tid = 0; tid < 16u; ++tid) {
        workers.emplace_back([&, tid]() {
            auto& interner = mts::s7m::global_ethic_combo_interner();
            for (uint32_t iter = 0; iter < 200u; ++iter) {
                const int32_t cnt = mts::s7m::test_invoke_get_unique_base_species(country.raw, 0, nullptr);
                if (cnt != 10) any_thread_err.store(true, std::memory_order_relaxed);

                const uint32_t ci = (tid + iter) % 10u;
                const uint32_t pi = (tid * 3u + iter) % 20u;
                MockPopGroupKeyReq req((1u << 24) | (pi + 1u), 0x4000ULL + (pi / 5u) * 8ULL);
                void* found = mts::s7m::test_invoke_colony_find_pop_group(colonies[ci].raw, req.raw);
                if (found != pgs[ci * 20u + pi + 1u].raw) {
                    any_thread_err.store(true, std::memory_order_relaxed);
                }

                const int32_t e_low[3]  = { static_cast<int32_t>(iter % 11u), static_cast<int32_t>((iter + 3u) % 90u), 127 };
                const int32_t e_high[3] = { 128 + static_cast<int32_t>(iter % 32u), 5, 299 };
                if (interner.intern_ethic_ids(e_low, 3) == 0u ||
                    interner.intern_ethic_ids(e_high, 3) == 0u)
                {
                    any_thread_err.store(true, std::memory_order_relaxed);
                }
            }
        });
    }
    for (auto& th : workers) th.join();

    const auto st = mts::s7m::get_s7m_species_ethic_stats();
    check(!any_thread_err.load() && st.verify_mismatches == 0u && st.species_calls == 3200u && st.popgroup_calls == 3200u,
          "16-thread concurrent stress test passed with 0 mismatches across 6,400 verified queries");

    // Test JSON serialization & lifecycle toggles
    char json_buf[2048] = {};
    size_t pos = 0;
    mts::s7m::append_s7m_species_ethic_json(json_buf, sizeof(json_buf), &pos);
    check(pos > 64u &&
          std::strstr(json_buf, "\"s7m_species_ethic\":{") != nullptr &&
          std::strstr(json_buf, "\"verify_mismatches\":0") != nullptr,
          "append_s7m_species_ethic_json emits valid JSON metrics");

    mts::s7m::configure_s7m_test_env(nullptr);
    SetEnvironmentVariableW(L"MTS_OPT_S7_MONTHLY", L"0");
    mts::MtContext dummy_ctx{};
    const mts::OptModuleResult off_res = mts::s7m::init_s7m_species_ethic(dummy_ctx);
    check(!off_res.enabled && !off_res.installed && off_res.hooks_ok == 0u,
          "init_s7m_species_ethic respects MTS_OPT_S7_MONTHLY=0");
    SetEnvironmentVariableW(L"MTS_OPT_S7_MONTHLY", nullptr);

    const mts::OptModuleResult zero_base_res = mts::s7m::init_s7m_species_ethic(dummy_ctx);
    check(zero_base_res.enabled && !zero_base_res.installed,
          "init_s7m_species_ethic defaults MTS_OPT_S7_MONTHLY=true and guards exe_base==0");

    mts::s7m::shutdown_s7m_species_ethic(false);
    g_ref_world = nullptr;
}

void test_phase2d_sparse_species_colony_popgroup_pools() {
    RefWorld world{};
    g_ref_world = &world;
    world.null_planet.init(0xFFFFFFFFu);
    *reinterpret_cast<void***>(world.null_planet.raw + mts::s7m::rva::kEntityVtableSubObjOff) = g_vtable_invalid;
    world.null_pg.init(0xFFFFFFFFu, 0xFFFFFFFFu, 0ULL);
    *reinterpret_cast<void***>(world.null_pg.raw + mts::s7m::rva::kEntityVtableSubObjOff) = g_vtable_invalid;
    world.null_sp.init(0xFFFFFFFFu, false, 0xFFFFFFFFu);

    // Sparse pools: only 2 active species at slots 7 and 509 (max_id == 509 >> 2 active species, > 256 default floor!),
    // 1 active colony at slot 93, 2 active pop groups at slots 11 and 311, with interior nullptr & sentinel holes.
    world.planet_pool.init(128u, 93);
    world.pg_pool.init(512u, 311);
    world.sp_pool.init(512u, 509);
    world.sp_pool.bind(100u, world.null_sp.raw); // interior sentinel hole

    MockSpecies sp_base_7{}, sp_sub_509_v1{}, sp_sub_509_v2{};
    sp_base_7.init(0x02000007u, true, 0xFFFFFFFFu);
    sp_sub_509_v1.init(0x030001FDu, true, 0x02000007u); // sub-species of sp_base_7!
    sp_sub_509_v2.init(0x040001FDu, true, 0xFFFFFFFFu); // distinct independent base species when slot 509 is reused!
    world.sp_pool.bind(7u, sp_base_7.raw);
    world.sp_pool.bind(509u, sp_sub_509_v1.raw);

    MockPopGroup pg_11{}, pg_311{};
    pg_11.init(0x0100000Bu, 0x02000007u, 0x1111ULL);
    pg_311.init(0x05000137u, 0x030001FDu, 0x2222ULL);
    world.pg_pool.bind(11u, pg_11.raw);
    world.pg_pool.bind(311u, pg_311.raw);

    MockColony col_93{};
    col_93.init(0x0600005Du);
    // Include interior empty hole handle 0x01000050u, sentinel hole, and both live pop groups
    col_93.pg_handles = { 0x01000050u, 0x0100000Bu, 0x05000137u, 0x01000099u, 0x010000AAu };
    col_93.sync_array();
    world.planet_pool.bind(93u, col_93.raw);

    MockCountry country{};
    country.init();
    country.colony_handles = { 0x01000002u /* hole */, 0x0600005Du };
    country.sync_array();

    mts::s7m::S7MTestEnv env{};
    env.planet_pool_ptr         = world.planet_pool.raw;
    env.null_planet_ptr         = world.null_planet.raw;
    env.pop_group_pool_ptr      = world.pg_pool.raw;
    env.null_pop_group_ptr      = world.null_pg.raw;
    env.species_pool_ptr        = world.sp_pool.raw;
    env.null_species_ptr        = world.null_sp.raw;
    env.verify_mode             = true;
    env.orig_get_unique_species = &ref_get_unique_base_species;
    env.orig_find_pop_group     = &ref_colony_find_pop_group;
    mts::s7m::configure_s7m_test_env(&env);
    mts::s7m::reset_s7m_species_ethic_stats_for_test();

    void* out_sp[4] = {};
    const int32_t ucnt1 = mts::s7m::test_invoke_get_unique_base_species(country.raw, 4, out_sp);
    check(ucnt1 == 1 && out_sp[0] == sp_base_7.raw,
          "Phase 2D-1a S7M1: sparse CSpecies @ slot 509 (>> 2 active species) resolves base species @ slot 7 and skips holes");

    MockPopGroupKeyReq req_311(0x030001FDu, 0x2222ULL);
    check(mts::s7m::test_invoke_colony_find_pop_group(col_93.raw, req_311.raw) == pg_311.raw,
          "Phase 2D-1a S7M2a: sparse CPopGroup @ slot 311 found across interior nullptr handles");

    // Slot reuse on CSpecies slot 509 (gen 3 -> gen 4): stale pg_311 species handle 0x030001FDu invalidated;
    // updating pg_311 to new handle 0x040001FDu yields 2 unique base species in exact visit order!
    world.sp_pool.bind(509u, sp_sub_509_v2.raw);
    void* out_sp_stale[4] = {};
    const int32_t ucnt_stale = mts::s7m::test_invoke_get_unique_base_species(country.raw, 4, out_sp_stale);
    check(ucnt_stale == 1 && out_sp_stale[0] == sp_base_7.raw,
          "Phase 2D-1a S7M1: recycled CSpecies slot 509 invalidates stale gen-3 species handle");

    pg_311.mutate_key_inplace(0x040001FDu, 0x2222ULL);
    void* out_sp2[4] = {};
    const int32_t ucnt2 = mts::s7m::test_invoke_get_unique_base_species(country.raw, 4, out_sp2);
    check(ucnt2 == 2 && out_sp2[0] == sp_base_7.raw && out_sp2[1] == sp_sub_509_v2.raw,
          "Phase 2D-1a S7M1: new gen-4 CSpecies handle @ slot 509 resolves in exact visit order");

    // Empty pools (cap == 0, max_id == -1) return 0 unique species and null_pg without dereferencing nullptr slots
    world.planet_pool.init(0u, -1);
    world.pg_pool.init(0u, -1);
    world.sp_pool.init(0u, -1);
    check(mts::s7m::test_invoke_get_unique_base_species(country.raw, 4, out_sp2) == 0 &&
          mts::s7m::test_invoke_colony_find_pop_group(col_93.raw, req_311.raw) == world.null_pg.raw &&
          mts::s7m::get_s7m_species_ethic_stats().verify_mismatches == 0u,
          "Phase 2D-1a S7M1/S7M2a: empty pools (cap==0, max_id==-1) match reference with 0 verify mismatches");

    mts::s7m::configure_s7m_test_env(nullptr);
    g_ref_world = nullptr;
}

// ============================================================================
// Test 8: Phase 3B ColonyConstView Access Trace & Null/Bounds Contract
// ============================================================================
struct P3bColonyAccess {
    char     op;
    uint32_t offset;
    bool operator==(const P3bColonyAccess& o) const noexcept { return op == o.op && offset == o.offset; }
};
DWORD                        g_p3b_tid = 0;
uintptr_t                    g_p3b_page = 0, g_p3b_base = 0;
bool                         g_p3b_active = false, g_p3b_rearm = false;
std::vector<P3bColonyAccess> g_p3b_trace;

LONG CALLBACK p3b_colony_guard_veh(PEXCEPTION_POINTERS ep) {
    if (!g_p3b_active || GetCurrentThreadId() != g_p3b_tid) return EXCEPTION_CONTINUE_SEARCH;
    const DWORD code = ep->ExceptionRecord->ExceptionCode;
    if (code == STATUS_GUARD_PAGE_VIOLATION) {
        const ULONG_PTR is_write = ep->ExceptionRecord->ExceptionInformation[0];
        const uintptr_t addr     = static_cast<uintptr_t>(ep->ExceptionRecord->ExceptionInformation[1]);
        if ((addr & ~static_cast<uintptr_t>(0xFFFu)) != g_p3b_page) return EXCEPTION_CONTINUE_SEARCH;
        if (addr >= g_p3b_base + kFixtureColonyPopGroupsDataOff &&
            addr <  g_p3b_base + kFixtureColonyPopGroupsCountOff + sizeof(int32_t)) {
            g_p3b_trace.push_back({ is_write ? 'W' : 'R', static_cast<uint32_t>(addr - g_p3b_base) });
        }
        g_p3b_rearm = true;
        ep->ContextRecord->EFlags |= 0x100u;
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    if (code == STATUS_SINGLE_STEP && g_p3b_rearm) {
        g_p3b_rearm = false;
        DWORD old_p = 0;
        VirtualProtect(reinterpret_cast<void*>(g_p3b_page), 0x1000u, PAGE_READWRITE | PAGE_GUARD, &old_p);
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

void test_phase3b_colony_const_view_contract() {
    auto* col_buf = static_cast<uint8_t*>(VirtualAlloc(nullptr, 0x2000u, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE));
    PVOID veh = AddVectoredExceptionHandler(1, &p3b_colony_guard_veh);
    check(col_buf != nullptr && veh != nullptr, "Phase 3B: allocated guarded CColony page & VEH");
    if (!col_buf || !veh) {
        if (veh) RemoveVectoredExceptionHandler(veh);
        if (col_buf) VirtualFree(col_buf, 0, MEM_RELEASE);
        return;
    }

    RefWorld world;
    world.planet_pool.init(4u, 3); world.pg_pool.init(4u, 3); world.sp_pool.init(4u, 3);
    world.null_planet.init(0xFFFFFFFFu);
    world.null_pg.init(0xFFFFFFFFu, 0xFFFFFFFFu, 0xDEAD0000ULL);
    world.null_sp.init(0xFFFFFFFFu, false, 0xFFFFFFFFu);

    constexpr uint32_t kColH = 0x01000001u, kPgH = 0x02000001u, kSpH = 0x03000001u;
    constexpr uint64_t kCat  = 0x7777ULL;
    MockSpecies  sp; sp.init(kSpH, true);
    MockPopGroup pg; pg.init(kPgH, kSpH, kCat);
    world.sp_pool.bind(1u, sp.raw); world.pg_pool.bind(1u, pg.raw); world.planet_pool.bind(1u, col_buf);

    std::memset(col_buf, 0, 0x1240u);
    *reinterpret_cast<void***>(col_buf + mts::s7m::rva::kEntityVtableSubObjOff) = g_vtable_valid;
    *reinterpret_cast<uint32_t*>(col_buf + mts::s7m::rva::kEntityHandleOff)     = kColH;
    const uint32_t cap_poison = 0xDEADBEEFu;
    std::memcpy(col_buf + 0x28u, &cap_poison, sizeof(cap_poison));

    uint32_t pg_arr[1] = { kPgH };
    MockCountry country; country.init();
    country.colony_handles = { kColH }; country.sync_array();
    MockPopGroupKeyReq req(kSpH, kCat);

    mts::s7m::S7MTestEnv env{};
    env.planet_pool_ptr = world.planet_pool.raw; env.null_planet_ptr    = world.null_planet.raw;
    env.pop_group_pool_ptr = world.pg_pool.raw;  env.null_pop_group_ptr = world.null_pg.raw;
    env.species_pool_ptr = world.sp_pool.raw;    env.null_species_ptr   = world.null_sp.raw;
    mts::s7m::configure_s7m_test_env(&env);

    g_p3b_tid = GetCurrentThreadId();
    g_p3b_base = reinterpret_cast<uintptr_t>(col_buf);
    g_p3b_page = g_p3b_base & ~static_cast<uintptr_t>(0xFFFu);

    auto run_traced = [&](const uint32_t* data, int32_t cnt, auto&& fn) {
        std::memcpy(col_buf + kFixtureColonyPopGroupsDataOff,  &data, sizeof(data));
        std::memcpy(col_buf + kFixtureColonyPopGroupsCountOff, &cnt,  sizeof(cnt));
        g_p3b_trace.clear(); g_p3b_rearm = false; g_p3b_active = true;
        DWORD old_p = 0;
        VirtualProtect(reinterpret_cast<void*>(g_p3b_page), 0x1000u, PAGE_READWRITE | PAGE_GUARD, &old_p);
        fn();
        g_p3b_active = false;
        VirtualProtect(reinterpret_cast<void*>(g_p3b_page), 0x1000u, PAGE_READWRITE, &old_p);
    };

    // Both S7M1 and S7M2a evaluate `pg_cnt <= 0 || pg_data == nullptr` over independent
    // non-volatile ColonyConstView fields (+0x20 data, +0x2c count). Depending on compiler
    // version (e.g. MSVC 14.33 vs 14.52 /O2), the optimizer may hoist both loads or sink/elide
    // the unused load after the first short-circuit branch, while strictly preserving required
    // data reads, zero +0x28 capacity touches, and zero writes.
    const std::vector<P3bColonyAccess> exp_data_cnt = { { 'R', 0x20u }, { 'R', 0x2cu } };
    const std::vector<P3bColonyAccess> exp_cnt_data = { { 'R', 0x2cu }, { 'R', 0x20u } };
    const std::vector<P3bColonyAccess> exp_cnt_only = { { 'R', 0x2cu } };
    struct Case { const uint32_t* data; int32_t cnt; bool hit; };
    const Case cases[] = {
        { pg_arr, 1, true }, { nullptr, 1, false }, { pg_arr, 0, false },
        { nullptr, 0, false }, { pg_arr, -1, false }, { nullptr, -1, false },
    };
    bool s7m1_func_ok = true, s7m1_trace_ok = true, s7m2a_ok = true;
    for (const Case& tc : cases) {
        char input_desc[96];
        std::snprintf(input_desc, sizeof(input_desc), "data=%s, cnt=%d, exp_hit=%d",
                      tc.data ? "pg_arr" : "nullptr", tc.cnt, tc.hit ? 1 : 0);

        void* out_sp[2] = {}; int32_t ucnt = -1;
        run_traced(tc.data, tc.cnt, [&] { ucnt = mts::s7m::test_invoke_get_unique_base_species(country.raw, 2, out_sp); });
        const bool cur_s7m1_func = (ucnt == (tc.hit ? 1 : 0)) && (!tc.hit || out_sp[0] == sp.raw);
        if (!cur_s7m1_func) {
            const std::string act_s = mts::test_trace::format_rw_trace(g_p3b_trace);
            std::printf("  [FUNC-FAIL] Phase 3B S7M1 | input={%s} | actual_trace=%s | "
                        "reason=ucnt=%d (exp %d), out_sp[0]=%p (exp %p)\n",
                        input_desc, act_s.c_str(), ucnt, tc.hit ? 1 : 0,
                        out_sp[0], tc.hit ? static_cast<void*>(sp.raw) : nullptr);
        }
        s7m1_func_ok &= cur_s7m1_func;

        const auto s7m1_verdict = mts::test_trace::eval_two_field_nonvolatile_read_phase(
            g_p3b_trace,
            0x20u, "pop_groups_data(+0x20)",  tc.cnt > 0,
            0x2cu, "pop_groups_count(+0x2c)", tc.data != nullptr);
        mts::test_trace::report_trace_contract_observation(
            "Phase 3B S7M1", input_desc, g_p3b_trace, exp_data_cnt, s7m1_verdict);
        s7m1_trace_ok &= s7m1_verdict.ok;

        void* found = nullptr;
        run_traced(tc.data, tc.cnt, [&] { found = mts::s7m::test_invoke_colony_find_pop_group(col_buf, req.raw); });
        const auto& exp2 = (tc.cnt > 0) ? exp_cnt_data : exp_cnt_only;
        s7m2a_ok &= (found == (tc.hit ? static_cast<void*>(pg.raw) : static_cast<void*>(world.null_pg.raw))) &&
                    (g_p3b_trace == exp2);
    }
    check(s7m1_func_ok,  "Phase 3B: S7M1 returns exact unique base species results and guards null/<=0");
    check(s7m1_trace_ok, "Phase 3B: S7M1 reads required +0x20/+0x2c fields (zero +0x28/writes, non-empty portable trace)");
    check(s7m2a_ok,      "Phase 3B: S7M2a reads only +0x20/+0x2c (zero +0x28/writes) and guards null/<=0");

    auto eval_s7m1_case = [](const std::vector<P3bColonyAccess>& tr, bool non_null_data, int32_t cnt) {
        return mts::test_trace::eval_two_field_nonvolatile_read_phase(
            tr, 0x20u, "pop_groups_data(+0x20)", cnt > 0,
            0x2cu, "pop_groups_count(+0x2c)", non_null_data).ok;
    };
    const bool s7m1_contract_selftest =
        eval_s7m1_case({ { 'R', 0x20u }, { 'R', 0x2cu } }, true,  1) &&
        eval_s7m1_case({ { 'R', 0x2cu }, { 'R', 0x20u } }, true,  1) &&
        eval_s7m1_case({ { 'R', 0x2cu } },                 true,  0) &&
        eval_s7m1_case({ { 'R', 0x20u } },                 false, 1) &&
        eval_s7m1_case({ { 'R', 0x2cu } },                 false, -1) &&
        !eval_s7m1_case({},                                false, 0) &&
        !eval_s7m1_case({ { 'R', 0x2cu } },                true,  1) &&
        !eval_s7m1_case({ { 'R', 0x20u } },                true,  1) &&
        !eval_s7m1_case({ { 'R', 0x2cu } },                false, 1) &&
        !eval_s7m1_case({ { 'R', 0x20u } },                true,  0) &&
        !eval_s7m1_case({ { 'R', 0x2cu }, { 'R', 0x28u } }, false, 0) &&
        !eval_s7m1_case({ { 'W', 0x2cu } },                false, 0);
    check(s7m1_contract_selftest,
          "Phase 3B: S7M1 trace contract self-test accepts valid non-volatile reorder/elision and rejects empty/write/+0x28/missing-read");

    mts::s7m::configure_s7m_test_env(nullptr);
    RemoveVectoredExceptionHandler(veh);
    VirtualFree(col_buf, 0, MEM_RELEASE);
}

// ============================================================================
// Test 9: Phase 3F SpeciesConstView<CSpeciesLayout> Contract & S7M1 Handle Sites
// ============================================================================
std::atomic<uint32_t> g_p3f_valid_calls{0};
uint8_t __fastcall p3f_counted_is_valid_true(const void*) {
    g_p3f_valid_calls.fetch_add(1u, std::memory_order_relaxed);
    return 1u;
}
void* g_p3f_vtable_counted_valid[4] = {
    nullptr, reinterpret_cast<void*>(&p3f_counted_is_valid_true), nullptr, nullptr
};

void test_phase3f_species_const_view_contract() {
    using SpeciesLayout = ::mts::sdk::gen::win64_v462_9281::CSpeciesLayout;
    using SpeciesView   = ::mts::sdk::SpeciesConstView<SpeciesLayout>;
    using SpeciesRef    = ::mts::sdk::PdxRef<::mts::sdk::CSpecies>;

    static_assert(SpeciesLayout::kHandleCanRead, "CSpeciesLayout::handle must be readable");
    static_assert(!SpeciesLayout::kHandleCanWrite, "CSpeciesLayout::handle must not be writable");
    static_assert(SpeciesLayout::kHandleOffset.bytes() == 0x10u, "CSpeciesLayout::kHandleOffset must be 0x10");
    static_assert(SpeciesLayout::kHandleSize == 4u, "CSpeciesLayout::kHandleSize must be 4");
    static_assert(std::is_same_v<typename SpeciesLayout::HandleValueType, std::uint32_t>,
                  "CSpeciesLayout::HandleValueType must be uint32_t");
    static_assert(std::is_same_v<decltype(std::declval<const SpeciesView&>().handle()), SpeciesRef>,
                  "SpeciesConstView::handle() must return PdxRef<CSpecies>");
    static_assert(std::is_trivially_copyable_v<SpeciesView>,
                  "SpeciesConstView<CSpeciesLayout> must be trivially copyable");
    static_assert(SpeciesView::from_raw(nullptr).is_null() && !static_cast<bool>(SpeciesView::from_raw(nullptr)),
                  "SpeciesConstView::from_raw(nullptr) must be null");

    // 1. Verbatim 32-bit round-trip & neighbor poison (+0x0c / +0x14) on raw SpeciesConstView
    alignas(8) uint8_t raw_sp[0x40];
    std::memset(raw_sp, 0xA5, sizeof(raw_sp));
    constexpr uint32_t kPoison0C = 0xDEAD000Cu;
    constexpr uint32_t kPoison14 = 0xBEEF0014u;
    std::memcpy(raw_sp + 0x0cu, &kPoison0C, sizeof(kPoison0C));
    std::memcpy(raw_sp + 0x14u, &kPoison14, sizeof(kPoison14));
    const uint32_t samples[] = { 0x00000000u, 0x00000001u, 0x07000005u, 0x80ABCDEFu, 0xFFFFFFFFu };
    bool roundtrip_ok = true;
    for (uint32_t expected : samples) {
        std::memcpy(raw_sp + 0x10u, &expected, sizeof(expected));
        const SpeciesView v = SpeciesView::from_raw(raw_sp);
        uint32_t c0 = 0, c14 = 0;
        std::memcpy(&c0,  raw_sp + 0x0cu, sizeof(c0));
        std::memcpy(&c14, raw_sp + 0x14u, sizeof(c14));
        roundtrip_ok &= (!v.is_null() && static_cast<bool>(v) &&
                         v.handle() == SpeciesRef::from_raw(expected) &&
                         v.handle().raw() == expected &&
                         c0 == kPoison0C && c14 == kPoison14);
    }
    check(roundtrip_ok, "Phase 3F: SpeciesConstView<CSpeciesLayout> verbatim 32-bit round-trip with +0x0c/+0x14 poison");

    // 2. S7M1 3F-024 & 3F-025: distinct sp vs base_sp, invalid sentinel, full 32-bit sp_h cache, neighbor poison
    RefWorld world;
    g_ref_world = &world;
    world.planet_pool.init(4u, 3);
    world.pg_pool.init(16u, 15);
    world.sp_pool.init(16u, 15);
    world.null_planet.init(0xFFFFFFFFu);
    world.null_pg.init(0xFFFFFFFFu, 0xFFFFFFFFu, 0xDEAD0000ULL);
    world.null_sp.init(0xFFFFFFFFu, false, 0xFFFFFFFFu);

    constexpr uint32_t kBaseH = 0x04000002u; // slot 2
    constexpr uint32_t kSubAH = 0x07000005u; // slot 5 -> base slot 2 (distinct sp vs base_sp)
    constexpr uint32_t kSubBH = 0x0B000009u; // slot 9 -> base slot 2
    constexpr uint32_t kDeadH = 0x03000006u; // slot 6, invalid
    MockSpecies sp_base, sp_sub_a, sp_sub_b, sp_dead;
    sp_base.init(kBaseH, true, 0xFFFFFFFFu);
    sp_sub_a.init(kSubAH, true, kBaseH);
    *reinterpret_cast<void***>(sp_sub_a.raw + mts::s7m::rva::kEntityVtableSubObjOff) = g_p3f_vtable_counted_valid;
    sp_sub_b.init(kSubBH, true, kBaseH);
    sp_dead.init(kDeadH, false, kBaseH);

    auto poison_sp14 = [&](MockSpecies& s) {
        std::memcpy(s.raw + 0x14u, &kPoison14, sizeof(kPoison14));
    };
    poison_sp14(world.null_sp);
    poison_sp14(sp_base);
    poison_sp14(sp_sub_a);
    poison_sp14(sp_sub_b);
    poison_sp14(sp_dead);
    uint32_t orig_sub_a_0c = 0;
    std::memcpy(&orig_sub_a_0c, sp_sub_a.raw + 0x0cu, sizeof(orig_sub_a_0c));

    world.sp_pool.bind(2u, sp_base.raw);
    world.sp_pool.bind(5u, sp_sub_a.raw);
    world.sp_pool.bind(9u, sp_sub_b.raw);
    world.sp_pool.bind(6u, sp_dead.raw);

    MockColony col;
    col.init(0x01000001u);
    world.planet_pool.bind(1u, col.raw);
    const uint32_t pg_sp_seq[] = {
        0xFFFFFFFFu, // invalid sentinel species handle
        0x99000005u, // stale gen tag on slot 5 (must not poison 3F-024 cache for kSubAH)
        kDeadH,      // invalid species object
        kSubAH,      // first live hit (sp=sp_sub_a != base_sp=sp_base)
        kSubAH,      // duplicate kSubAH -> skipped by 3F-024 exact 32-bit handle cache
        kSubBH,      // distinct sub-species sharing base_sp -> deduplicated by 3F-025 base_idx
    };
    std::vector<MockPopGroup> pgs(6);
    for (uint32_t i = 0; i < 6u; ++i) {
        const uint32_t pgh = (2u << 24) | (i + 1u);
        pgs[i].init(pgh, pg_sp_seq[i], 0x3000ULL + i);
        world.pg_pool.bind(i + 1u, pgs[i].raw);
        col.pg_handles.push_back(pgh);
    }
    col.sync_array();

    MockCountry country;
    country.init();
    country.colony_handles = { 0x01000001u };
    country.sync_array();

    mts::s7m::S7MTestEnv env{};
    env.planet_pool_ptr         = world.planet_pool.raw;
    env.null_planet_ptr         = world.null_planet.raw;
    env.pop_group_pool_ptr      = world.pg_pool.raw;
    env.null_pop_group_ptr      = world.null_pg.raw;
    env.species_pool_ptr        = world.sp_pool.raw;
    env.null_species_ptr        = world.null_sp.raw;
    env.orig_get_unique_species = &ref_get_unique_base_species;

    // Verify 3F-024 full 32-bit handle cache skips second kSubAH before IsValid() (verify_mode=false)
    env.verify_mode = false;
    mts::s7m::configure_s7m_test_env(&env);
    g_p3f_valid_calls.store(0u, std::memory_order_relaxed);
    void* out_sp[4] = {};
    const int32_t cnt_fast = mts::s7m::test_invoke_get_unique_base_species(country.raw, 4, out_sp);
    check(cnt_fast == 1 && out_sp[0] == sp_sub_a.raw && g_p3f_valid_calls.load() == 1u,
          "Phase 3F: 3F-024/3F-025 distinct sp vs base_sp, invalid sentinel & full 32-bit sp_h cache hit");

    // Cross-check against reference shadow verifier (verify_mode=true) and verify neighbor words untouched
    env.verify_mode = true;
    mts::s7m::configure_s7m_test_env(&env);
    mts::s7m::reset_s7m_species_ethic_stats_for_test();
    out_sp[0] = nullptr;
    const int32_t cnt_ver = mts::s7m::test_invoke_get_unique_base_species(country.raw, 4, out_sp);
    uint32_t after_0c = 0, after_sub_14 = 0, after_base_14 = 0;
    std::memcpy(&after_0c,      sp_sub_a.raw + 0x0cu, sizeof(after_0c));
    std::memcpy(&after_sub_14,  sp_sub_a.raw + 0x14u, sizeof(after_sub_14));
    std::memcpy(&after_base_14, sp_base.raw  + 0x14u, sizeof(after_base_14));
    check(cnt_ver == 1 && out_sp[0] == sp_sub_a.raw &&
          after_0c == orig_sub_a_0c && after_sub_14 == kPoison14 && after_base_14 == kPoison14 &&
          mts::s7m::get_s7m_species_ethic_stats().verify_mismatches == 0u,
          "Phase 3F: S7M1 shadow-verified parity with neighbor +0x0c/+0x14 untouched");

    // 3. Same-slot different-pointer overflow path in 3F-025 (two distinct base_sp* with base_idx == 2)
    sp_base.set_base_handle(kBaseH);
    world.null_sp.init(0xFE000002u, true, 0xFFFFFFFFu); // low-24 slot == 2, distinct pointer from sp_base.raw
    poison_sp14(world.null_sp);

    const uint32_t ov_sp_seq[] = {
        kBaseH,      // base_sp = sp_base.raw   (base_idx == 2 -> seen_base_ptr[2] = sp_base.raw)
        0x99000002u, // base_sp = world.null_sp (base_idx == 2, ptr != sp_base.raw -> overflow_base_ptrs insert!)
        0x88000002u, // base_sp = world.null_sp (base_idx == 2, ptr != sp_base.raw -> overflow_base_ptrs dedup!)
        kSubBH,      // base_sp = sp_base.raw   (base_idx == 2, ptr == sp_base.raw -> primary slot dedup!)
    };
    col.pg_handles.clear();
    for (uint32_t i = 0; i < 4u; ++i) {
        const uint32_t pgh = (2u << 24) | (10u + i);
        pgs[i].init(pgh, ov_sp_seq[i], 0x4000ULL + i);
        world.pg_pool.bind(10u + i, pgs[i].raw);
        col.pg_handles.push_back(pgh);
    }
    col.sync_array();
    mts::s7m::configure_s7m_test_env(&env);
    mts::s7m::reset_s7m_species_ethic_stats_for_test();

    void* ov_out[4] = {};
    const int32_t ov_cnt = mts::s7m::test_invoke_get_unique_base_species(country.raw, 4, ov_out);
    uint32_t ov_null_14 = 0;
    std::memcpy(&ov_null_14, world.null_sp.raw + 0x14u, sizeof(ov_null_14));
    check(ov_cnt == 2 && ov_out[0] == sp_base.raw && ov_out[1] == world.null_sp.raw &&
          ov_null_14 == kPoison14 &&
          mts::s7m::get_s7m_species_ethic_stats().verify_mismatches == 0u,
          "Phase 3F: 3F-025 same-slot different-pointer overflow path inserts once and deduplicates");

    mts::s7m::configure_s7m_test_env(nullptr);
    g_ref_world = nullptr;
}

} // namespace

int main() {
    std::printf("=== Stage 7A MonthlyUpdate Slice 1 (test_s7m_species_ethic) ===\n");
    test_verify_table_and_live_pe64();
    test_s7m1_species_dedup_and_order();
    test_s7m2a_colony_popgroup_lookup();
    test_s7m_live_mutations();
    test_s7m2bc_ethic_and_modnode();
    test_multithreaded_stress_and_lifecycle();
    test_phase2d_sparse_species_colony_popgroup_pools();
    test_phase3b_colony_const_view_contract();
    test_phase3f_species_const_view_contract();

    const int passed = g_pass.load();
    const int failed = g_fail.load();
    std::printf("=== Result: %d passed, %d failed ===\n", passed, failed);
    return (failed == 0) ? 0 : 1;
}
