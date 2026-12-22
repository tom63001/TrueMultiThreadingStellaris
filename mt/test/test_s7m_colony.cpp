#ifndef NOMINMAX
#define NOMINMAX
#endif

#include "hook.h"
#include "opt_s7m_colony.h"
#include "trace_contract_diag.h"
#include "mts_sdk/colony_view.h"
#include "mts_sdk/pop_group_view.h"
#include "mts_sdk/ref_database_view.h"
#include "win64_v462_9281/layouts.g.h"

#include <algorithm>
#include <atomic>
#include <cstdio>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <intrin.h>
#include <limits>
#include <type_traits>
#include <vector>
#include <windows.h>

namespace {

// Independent raw Win64 v4.6.2 (9281) CColony fixture byte offsets
// (deliberately decoupled from both CColonyLayout and opt_s7m_colony.h constants).
constexpr size_t kFixtureColonyHandleOff         = 0x10u;
constexpr size_t kFixtureColonyPopGroupsDataOff  = 0x20u;
constexpr size_t kFixtureColonyPopGroupsCountOff = 0x2cu;
constexpr size_t kFixturePopGroupColonyHandleOff = 0x1a8u;

int g_pass = 0;
int g_fail = 0;

struct CheckSinkState {
    int*   pass_ptr       = &g_pass;
    int*   fail_ptr       = &g_fail;
    bool   emit_to_stdout = true;
    char*  capture_buf    = nullptr;
    size_t capture_cap    = 0u;
};

CheckSinkState g_check_sink{};

class ScopedCheckSandbox {
public:
    int  local_pass    = 0;
    int  local_fail    = 0;
    char fail_log[256] = {};

    ScopedCheckSandbox() noexcept : prev_(g_check_sink) {
        g_check_sink.pass_ptr       = &local_pass;
        g_check_sink.fail_ptr       = &local_fail;
        g_check_sink.emit_to_stdout = false;
        g_check_sink.capture_buf    = fail_log;
        g_check_sink.capture_cap    = sizeof(fail_log);
    }

    ~ScopedCheckSandbox() noexcept {
        g_check_sink = prev_;
    }

    ScopedCheckSandbox(const ScopedCheckSandbox&)            = delete;
    ScopedCheckSandbox& operator=(const ScopedCheckSandbox&) = delete;

private:
    CheckSinkState prev_;
};

void check(bool cond, const char* msg) {
    if (cond) {
        ++(*g_check_sink.pass_ptr);
    } else {
        ++(*g_check_sink.fail_ptr);
        if (g_check_sink.capture_buf != nullptr && g_check_sink.capture_cap > 0u) {
            std::snprintf(g_check_sink.capture_buf, g_check_sink.capture_cap, "[FAIL] %s\n", msg);
        }
        if (g_check_sink.emit_to_stdout) {
            std::printf("[FAIL] %s\n", msg);
        }
    }
}

// ============================================================================
// 1. Verify Table, Forbidden-RVA Non-Overlap & Live PE64 Prologue Check
// ============================================================================
constexpr uint32_t kForbiddenRvas[] = {
    0x002fe420u, 0x00c37d30u, 0x00edec10u, 0x007c6230u,
    0x00544ff0u, 0x007cb990u, 0x007c9580u, 0x00ed7760u,
    0x00492290u, 0x004966d9u, 0x00a55c10u, 0x00306ce0u,
    0x0050dea0u, 0x003ebe80u, 0x00bbbb5au, 0x00bbb420u,
};

constexpr uint32_t kAllowedRvas[] = {
    0x00f6f850u, 0x00f70545u, 0x00eeb840u, 0x00ee8070u,
    0x00ee8ac0u, 0x00ee8f40u, 0x00ee38e0u, 0x007492a0u,
    0x007491b0u,
};

HANDLE open_local_v462_exe(wchar_t* out_path, size_t out_cap) {
    wchar_t env_buf[MAX_PATH] = {};
    const wchar_t* candidates[4] = {};
    size_t n_cand = 0;

    if (GetEnvironmentVariableW(L"STELLARIS_V462_EXE", env_buf, MAX_PATH) > 0) {
        candidates[n_cand++] = env_buf;
    }
    candidates[n_cand++] = L"D:\\SteamLibrary\\steamapps\\common\\Stellaris_4.6.2\\stellaris.exe";
    candidates[n_cand++] = L"D:\\SteamLibrary\\steamapps\\common\\Stellaris\\stellaris.exe";

    for (size_t i = 0; i < n_cand; ++i) {
        HANDLE hf = CreateFileW(
            candidates[i], GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
            nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (hf == INVALID_HANDLE_VALUE) continue;

        uint8_t hdr[4096] = {};
        DWORD rd = 0;
        bool is_v462 = false;
        if (ReadFile(hf, hdr, sizeof(hdr), &rd, nullptr) && rd >= 1024) {
            const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(hdr);
            if (dos->e_magic == IMAGE_DOS_SIGNATURE && dos->e_lfanew > 0 &&
                static_cast<size_t>(dos->e_lfanew) + sizeof(IMAGE_NT_HEADERS64) <= rd)
            {
                const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(hdr + dos->e_lfanew);
                if (nt->Signature == IMAGE_NT_SIGNATURE &&
                    nt->FileHeader.TimeDateStamp == 0x6B12A621u)
                {
                    is_v462 = true;
                }
            }
        }
        if (is_v462) {
            if (out_path && out_cap > 0) {
                wcsncpy_s(out_path, out_cap, candidates[i], _TRUNCATE);
            }
            return hf;
        }
        CloseHandle(hf);
    }
    return INVALID_HANDLE_VALUE;
}

bool rva_to_file_offset(const IMAGE_SECTION_HEADER* secs, WORD nsec, uint32_t rva, uint32_t len, uint32_t* out_foff) {
    for (WORD s = 0; s < nsec; ++s) {
        const uint32_t va = secs[s].VirtualAddress;
        const uint32_t sz = secs[s].SizeOfRawData;
        if (rva >= va && rva + len <= va + sz) {
            *out_foff = secs[s].PointerToRawData + (rva - va);
            return true;
        }
    }
    return false;
}

void test_verify_table_and_live_pe64() {
    const mts::s7m::S7ColonyVerifyEntry* entries = nullptr;
    const size_t n = mts::s7m::get_s7m_colony_verify_table(&entries);
    check(n == 7u && entries != nullptr, "S7M5 verify_table has 7 clean detour entries");

    for (size_t i = 0; i < n; ++i) {
        check(entries[i].name != nullptr && entries[i].expected_bytes != nullptr &&
              entries[i].len == 12u && !entries[i].is_code_patch,
              "verify_table entry well-formed");

        bool in_allowed = false;
        for (uint32_t a : kAllowedRvas) {
            if (entries[i].rva == a) {
                in_allowed = true;
                break;
            }
        }
        check(in_allowed, "hooked RVA strictly inside S7M5 exclusive allowlist");

        for (uint32_t f : kForbiddenRvas) {
            const bool overlaps = (entries[i].rva < f + 14u) && (f < entries[i].rva + 14u);
            check(!overlaps, "zero RVA or 14B window overlap with forbidden RVAs");
        }

        for (size_t j = i + 1; j < n; ++j) {
            const bool self_overlap = (entries[i].rva < entries[j].rva + 14u) &&
                                      (entries[j].rva < entries[i].rva + 14u);
            check(!self_overlap, "verify_table unique non-overlapping RVAs");
        }
    }

    wchar_t exe_path[MAX_PATH] = {};
    HANDLE hf = open_local_v462_exe(exe_path, MAX_PATH);
    if (hf == INVALID_HANDLE_VALUE) {
        std::printf("[SKIP] Local Stellaris v4.6.2 stellaris.exe not present; skipping live PE64 signature check.\n");
        return;
    }

    uint8_t hdr[4096] = {};
    DWORD rd = 0;
    LARGE_INTEGER zero_pos{};
    const bool hdr_ok = SetFilePointerEx(hf, zero_pos, nullptr, FILE_BEGIN) &&
                        ReadFile(hf, hdr, sizeof(hdr), &rd, nullptr) && rd >= 1024;
    check(hdr_ok, "read PE64 headers from local v4.6.2 stellaris.exe");

    if (hdr_ok) {
        const auto* dos  = reinterpret_cast<const IMAGE_DOS_HEADER*>(hdr);
        const auto* nt   = reinterpret_cast<const IMAGE_NT_HEADERS64*>(hdr + dos->e_lfanew);
        const auto* secs = IMAGE_FIRST_SECTION(nt);
        const WORD  nsec = nt->FileHeader.NumberOfSections;

        // Load .pdata directory to verify every detour lands on an exact RUNTIME_FUNCTION BeginAddress
        const auto& pdata_dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
        std::vector<uint8_t> pdata_raw;
        uint32_t pdata_foff = 0;
        if (pdata_dir.VirtualAddress != 0 && pdata_dir.Size >= 12u &&
            rva_to_file_offset(secs, nsec, pdata_dir.VirtualAddress, pdata_dir.Size, &pdata_foff))
        {
            pdata_raw.resize(pdata_dir.Size);
            LARGE_INTEGER ppos{};
            ppos.QuadPart = pdata_foff;
            DWORD prd = 0;
            if (!SetFilePointerEx(hf, ppos, nullptr, FILE_BEGIN) ||
                !ReadFile(hf, pdata_raw.data(), pdata_dir.Size, &prd, nullptr) ||
                prd != pdata_dir.Size)
            {
                pdata_raw.clear();
            }
        }
        check(!pdata_raw.empty(), "loaded PE64 .pdata exception directory");

        for (size_t i = 0; i < n; ++i) {
            uint32_t foff = 0;
            const bool mapped = rva_to_file_offset(secs, nsec, entries[i].rva, static_cast<uint32_t>(entries[i].len), &foff);
            uint8_t actual[32] = {};
            LARGE_INTEGER pos{};
            pos.QuadPart = foff;
            DWORD nr = 0;
            const bool bytes_ok = mapped &&
                                  SetFilePointerEx(hf, pos, nullptr, FILE_BEGIN) &&
                                  ReadFile(hf, actual, static_cast<DWORD>(entries[i].len), &nr, nullptr) &&
                                  nr == entries[i].len &&
                                  std::memcmp(actual, entries[i].expected_bytes, entries[i].len) == 0;
            check(bytes_ok, entries[i].name);

            // Stolen-byte instruction safety check (>=5B, zero short branches, zero rets)
            uint32_t stolen = 0;
            bool dec_ok = bytes_ok;
            while (dec_ok && stolen < 5u) {
                const mts::DecodedInsn d = mts::decode_x64_insn(actual + stolen, entries[i].len - stolen);
                if (!d.valid || d.is_short_br || d.is_ret) {
                    dec_ok = false;
                    break;
                }
                stolen += d.len;
            }
            check(dec_ok && stolen >= 5u, "stolen prologue >=5B with 0 short-br / 0 ret");

            // .pdata BeginAddress check
            if (!pdata_raw.empty()) {
                bool found_begin = false;
                for (size_t off = 0; off + 12u <= pdata_raw.size(); off += 12u) {
                    uint32_t begin_rva = 0;
                    std::memcpy(&begin_rva, pdata_raw.data() + off, sizeof(uint32_t));
                    if (begin_rva == entries[i].rva) {
                        found_begin = true;
                        break;
                    }
                }
                check(found_begin, "detour RVA matches exact .pdata RUNTIME_FUNCTION BeginAddress");
            }
        }
    }

    CloseHandle(hf);
}

// ============================================================================
// 2. Pure Zero-Rate Predicates, Sparse Packing & Threshold Filter Tests
// ============================================================================
void test_pure_predicates_and_sparse_weights() {
    using namespace mts::s7m;

    // Synthetic colony migration buffer
    std::vector<uint8_t> col(0x1220, 0u);
    *reinterpret_cast<int32_t*>(col.data() + colony_rva::kColonyMigrationCountOff) = 0;
    check(s7m_is_migration_zero_pure(col.data()), "migration_zero true when count == 0");
    *reinterpret_cast<int32_t*>(col.data() + colony_rva::kColonyMigrationCountOff) = 2;
    check(!s7m_is_migration_zero_pure(col.data()), "migration_zero false when count > 0");

    // Synthetic SColonyMonthlyScratch (0x78 bytes)
    std::vector<uint8_t> scr(colony_rva::kColonyScratchStride, 0u);
    struct SpeciesScratchEntry {
        uint32_t species_h;
        uint32_t pad;
        int64_t  grown_fp;
        int64_t  decline_fp;
    };
    static_assert(sizeof(SpeciesScratchEntry) == 0x18, "SpeciesScratchEntry stride must be 0x18");

    SpeciesScratchEntry entries[2] = {
        { 1u, 0u, 0LL,     0LL },
        { 2u, 0u, -5000LL, 99999LL }, // decline_fp = 99999 (< 1.0 pop => q = 0 => zero decline!)
    };
    *reinterpret_cast<SpeciesScratchEntry**>(scr.data() + colony_rva::kScratchSpeciesArrDataOff) = entries;
    *reinterpret_cast<int32_t*>(scr.data() + colony_rva::kScratchSpeciesArrCountOff) = 2;
    *reinterpret_cast<int32_t*>(scr.data() + colony_rva::kScratchAssemblySpeciesOff) = -1;
    *reinterpret_cast<int32_t*>(scr.data() + colony_rva::kScratchAssemblyCountOff)   = 5;

    check(s7m_is_pop_growth_zero_pure(scr.data()), "growth_zero true when all grown_fp <= 0");
    check(s7m_is_pop_assembly_zero_pure(scr.data()), "assembly_zero true when species_h == -1");
    check(s7m_is_pop_decline_zero_pure(scr.data()), "decline_zero true when decline_fp / 100000 == 0");

    // Sub-1.0 positive growth (0 < grown_fp < 100000) MUST NOT skip PopGrowth (Vanilla still fires 0x00ee875d)
    entries[0].grown_fp = 1LL;
    check(!s7m_is_pop_growth_zero_pure(scr.data()), "growth_zero false on any grown_fp > 0");
    entries[0].grown_fp = 0LL;

    // Assembly with valid species_h but assembled == 0 -> zero; assembled > 0 -> active
    *reinterpret_cast<int32_t*>(scr.data() + colony_rva::kScratchAssemblySpeciesOff) = 3;
    *reinterpret_cast<int32_t*>(scr.data() + colony_rva::kScratchAssemblyCountOff)   = 0;
    check(s7m_is_pop_assembly_zero_pure(scr.data()), "assembly_zero true when assembled == 0");
    *reinterpret_cast<int32_t*>(scr.data() + colony_rva::kScratchAssemblyCountOff)   = 1;
    check(!s7m_is_pop_assembly_zero_pure(scr.data()), "assembly_zero false when species_h != -1 && assembled != 0");

    // Decline >= 100000 -> active
    entries[1].decline_fp = 100000LL;
    check(!s7m_is_pop_decline_zero_pure(scr.data()), "decline_zero false when decline_fp >= 100000");

    // Ethic weights post-threshold filter (0x00749326..0x00749371)
    int64_t w1[6] = { 0, 4000, 120000, 0, 250000, 9999 };
    const int64_t tot1 = s7m_finalize_ethic_weights_pure(w1, 6, 10000);
    check(tot1 == 370000 && w1[1] == 0 && w1[5] == 0 && w1[2] == 120000 && w1[4] == 250000,
          "finalize_ethic_weights zeroes sub-threshold weights when filtered_total > 0");

    int64_t w2[4] = { 0, 3000, 4500, 0 };
    const int64_t tot2 = s7m_finalize_ethic_weights_pure(w2, 4, 10000);
    check(tot2 == 7500 && w2[1] == 3000 && w2[2] == 4500,
          "finalize_ethic_weights preserves raw_sum and sub-threshold weights when filtered_total <= 0");

    // Sparse ethic weights pack/unpack (25 ethics + 200 modded ethics + >12 non-zero overflow)
    int64_t w200[200] = {};
    w200[2]   = 150000;
    w200[17]  = 325000;
    w200[199] = 80000;
    const S7SparseEthicWeights sp = S7SparseEthicWeights::pack(w200, 200, 555000);
    check(sp.overflow == 0u && sp.ethics_count == 200u && sp.nz_count == 3u, "sparse pack 200 modded ethics OK");
    int64_t unpacked[200];
    std::fill_n(unpacked, 200, -1LL);
    sp.unpack_to(unpacked);
    check(std::memcmp(w200, unpacked, sizeof(w200)) == 0, "sparse unpack 200 modded ethics bit-exact");

    int64_t w_over[20] = {};
    for (int i = 0; i < 13; ++i) w_over[i] = 100000;
    const S7SparseEthicWeights sp_over = S7SparseEthicWeights::pack(w_over, 20, 1300000);
    check(sp_over.overflow == 1u, "sparse pack flags overflow cleanly when >12 non-zero ethics");
}

// ============================================================================
// 3. Topology, Multi-Stage ParallelTrackerGuard & Worker Pool Self-Tests
// ============================================================================
void test_topology_guard_and_pool() {
    using namespace mts::s7m;

    // (a) Single-CCD X3D (7800X3D / 9800X3D: 8C/16T)
    mts::MtContext ctx_single{};
    ctx_single.physical_cores       = 8;
    ctx_single.logical_processors   = 16;
    ctx_single.is_asymmetric_vcache = false;
    ctx_single.vcache_ccd_mask      = 0xFFFFULL;
    ctx_single.other_ccd_mask       = 0ULL;
    uint32_t thr = 0;
    uint64_t mask = 1ULL;
    s7m_compute_pool_topology(ctx_single, 0, &thr, &mask);
    check(thr == 8u && mask == 0ULL, "Single-CCD uses 8 workers unpinned");

    // (b) Asymmetric 3D V-Cache Dual-CCD (7950X3D / 9950X3D: CCD0 16 LP V-Cache + CCD1 16 LP)
    mts::MtContext ctx_asym{};
    ctx_asym.physical_cores       = 16;
    ctx_asym.logical_processors   = 32;
    ctx_asym.is_asymmetric_vcache = true;
    ctx_asym.vcache_ccd_mask      = 0x0000FFFFULL;
    ctx_asym.other_ccd_mask       = 0xFFFF0000ULL;
    s7m_compute_pool_topology(ctx_asym, 0, &thr, &mask);
    check(thr == 8u && mask == 0x0000FFFFULL, "Asymmetric X3D pins Stage-1 workers to CCD0 vcache_ccd_mask");

    // (c) Symmetric Non-X3D Dual-CCD (9900X 12C/24T: 2x6C) — MUST NOT starve to 1 CCD!
    mts::MtContext ctx_sym{};
    ctx_sym.physical_cores       = 12;
    ctx_sym.logical_processors   = 24;
    ctx_sym.is_asymmetric_vcache = false;
    ctx_sym.vcache_ccd_mask      = 0x000FFFULL;
    ctx_sym.other_ccd_mask       = 0xFFF000ULL;
    s7m_compute_pool_topology(ctx_sym, 0, &thr, &mask);
    check(thr == 8u && mask == 0ULL, "Symmetric Non-X3D Dual-CCD stays unpinned across both CCDs");

    // (d) Multi-stage ParallelTrackerGuard outer-only capture (Lessons_Learned Rule #8)
    uint8_t g_random_forbidden = 0u;
    {
        S7mParallelTrackerGuard guard(&g_random_forbidden);
        guard.enter();
        check(g_random_forbidden == 1u && guard.saved_value() == 0u, "Stage 1 sets g_bRandomForbidden=1, saves 0");
        guard.exit_stage(false);
        check(g_random_forbidden == 1u, "Inter-stage exit_stage(false) keeps parallel flag active");
        guard.enter();
        check(g_random_forbidden == 1u && guard.saved_value() == 0u, "Stage 2 enter() does NOT overwrite saved_in_par=0 with 1");
        guard.exit_stage(true);
        check(g_random_forbidden == 0u, "Final exit_stage(true) restores baseline 0u");
    }
    check(g_random_forbidden == 0u, "RAII destructor preserves restored baseline");

    // (e) Worker pool dynamic work-stealing stress across alternating thread widths
    check(run_s7m_colony_pool_selftest(8u, 32u, 257u), "S7mColonyWorkerPool 8-thread dynamic work-stealing self-test");
}

// ============================================================================
// 4. 16-Thread Concurrent SRWLOCK OCC Cache Stress Test
// ============================================================================
struct CacheStressCtx {
    mts::s7m::S7EthicWeightsCache* cache;
    std::atomic<uint32_t>          epoch{1};
    std::atomic<uint64_t>          bad_reads{0};
    std::atomic<uint64_t>          occ_invs{0};
    std::atomic<uint64_t>          hits{0};
};

DWORD WINAPI cache_stress_thread(LPVOID param) {
    using namespace mts::s7m;
    auto* ctx = static_cast<CacheStressCtx*>(param);

    for (uint32_t iter = 0; iter < 2000u; ++iter) {
        const uint32_t col_h = (iter * 13u) & 63u;
        const uint32_t sp_h  = (iter * 7u) & 7u;
        const uint32_t ep    = ctx->epoch.load(std::memory_order_relaxed);

        S7PopGroupEthicKey key{};
        key.colony_handle           = col_h;
        key.species_handle          = sp_h;
        key.category_ptr            = 0x1000u + (sp_h & 3u) * 0x100u;
        key.use_cached_country_attr = 1u;

        S7ColonyOccFingerprint fp{};
        fp.date_ticks           = 2400u;
        fp.colony_handle        = col_h;
        fp.owner_country_handle = col_h & 3u;
        fp.pop_groups_count     = 10u + (ep & 3u);
        fp.colony_state_hash    = 0xABC000ULL + col_h * 97ULL + ep;
        fp.country_state_hash   = 0xDEF000ULL + ep;

        const int64_t expected_w0 = static_cast<int64_t>(col_h * 1000u + sp_h * 100u + ep);
        const int64_t expected_w3 = expected_w0 * 2;
        const int64_t expected_tot = expected_w0 + expected_w3;

        S7SparseEthicWeights out{};
        bool occ_inv = false;
        if (ctx->cache->lookup(key, fp, &out, &occ_inv)) {
            ctx->hits.fetch_add(1u, std::memory_order_relaxed);
            int64_t unpacked[25] = {};
            out.unpack_to(unpacked);
            if (out.total_weight != expected_tot || unpacked[0] != expected_w0 || unpacked[3] != expected_w3) {
                ctx->bad_reads.fetch_add(1u, std::memory_order_relaxed);
            }
        } else {
            if (occ_inv) {
                ctx->occ_invs.fetch_add(1u, std::memory_order_relaxed);
            }
            int64_t raw[25] = {};
            raw[0] = expected_w0;
            raw[3] = expected_w3;
            ctx->cache->publish(key, fp, S7SparseEthicWeights::pack(raw, 25, expected_tot));
        }

        if ((iter & 255u) == 127u) {
            ctx->epoch.fetch_add(1u, std::memory_order_relaxed);
        }
    }
    return 0;
}

void test_concurrent_16thread_ethic_occ_cache() {
    mts::s7m::S7EthicWeightsCache cache;
    CacheStressCtx ctx{ &cache };

    constexpr uint32_t kThreads = 16u;
    HANDLE th[kThreads] = {};
    for (uint32_t i = 0; i < kThreads; ++i) {
        th[i] = CreateThread(nullptr, 0, &cache_stress_thread, &ctx, 0, nullptr);
    }
    for (uint32_t i = 0; i < kThreads; ++i) {
        if (th[i]) {
            WaitForSingleObject(th[i], 30000);
            CloseHandle(th[i]);
        }
    }

    check(ctx.bad_reads.load() == 0u, "16-thread SRWLOCK OCC cache stress: 0 torn/corrupted reads across 32,000 ops");
    check(ctx.hits.load() > 0u && ctx.occ_invs.load() > 0u, "16-thread SRWLOCK OCC cache stress: observed concurrent hits and OCC invalidations");
}

// ============================================================================
// 5. Full Synthetic Clausewitz World: 2-Stage Parallel Precompute, Exact-Order
//    Commit, Mid-Stage-2 OnAction OCC Invalidation, Zero-Rate PRNG Parity &
//    MTS_S7_MONTHLY_VERIFY=1 Shadow Verification
// ============================================================================
struct SyntheticWorld {
    struct PoolSlot {
        uint64_t meta = 0;
        void*    ptr  = nullptr;
    };

    struct SpeciesScratchEntry {
        uint32_t species_h;
        uint32_t pad;
        int64_t  grown_fp;
        int64_t  decline_fp;
    };

    struct MigrationEntry {
        uint32_t dst_col_h;
        uint32_t src_pg_h;
        int32_t  amount;
    };

    struct MockPlanet {
        const uintptr_t* vptr       = nullptr;
        uint32_t         owner_h    = 0;
        uint32_t         ctrl_h     = 0;
        uint8_t          leader_obj[16]{};
    };

    // Static vtables for entity validity & planet queries
    uintptr_t vt_valid[4]{};
    uintptr_t vt_invalid[4]{};
    uintptr_t vt_planet[20]{};

    std::vector<uint8_t> game_state;
    std::vector<uint8_t> ethic_db;
    std::vector<std::vector<uint8_t>> ethics;
    std::vector<uint8_t*> ethic_ptrs;

    // Sparse pools (max_id > active count to test sparse handle safety!)
    std::vector<uint8_t>  colony_pool;
    std::vector<PoolSlot> colony_slots;
    std::vector<uint8_t>  null_colony;

    std::vector<uint8_t>  pg_pool;
    std::vector<PoolSlot> pg_slots;
    std::vector<uint8_t>  null_pg;

    std::vector<uint8_t>  country_pool;
    std::vector<PoolSlot> country_slots;
    std::vector<uint8_t>  null_country;

    // Entities
    std::vector<std::vector<uint8_t>> countries;
    std::vector<std::vector<int64_t>> country_cached_attr;
    std::vector<std::vector<uintptr_t>> country_ethos;
    std::vector<std::vector<int32_t>> country_mod_ids;
    std::vector<std::vector<int64_t>> country_mod_vals;

    std::vector<MockPlanet>           planets;
    std::vector<std::vector<uint8_t>> colonies;
    std::vector<std::vector<uint32_t>> colony_pg_handles;
    std::vector<std::vector<MigrationEntry>> colony_migrations;
    std::vector<std::vector<SpeciesScratchEntry>> colony_scratch_entries;
    std::vector<uint8_t>              colony_scratch_flat;
    int32_t                           colony_scratch_cnt = 0;

    std::vector<std::vector<uint8_t>> pop_groups;
    std::vector<std::vector<int32_t>> pg_mod_ids;
    std::vector<std::vector<int64_t>> pg_mod_vals;

    std::vector<uint32_t>             mgr_handles;
    std::vector<uint8_t>              colony_mgr;
    uint32_t                          rand_arr_1000[1000]{};

    uint8_t                           par_guard_flag = 0;
    uint32_t                          rng_counter    = 100u;
    uint32_t                          rng_seed       = 0x12345678u;
    bool                              enable_mid_stage2_mutation = false;

    // Observable execution log for bit-exact parity comparison
    std::vector<uint32_t>             committed_colony_order;
    std::vector<int64_t>              recorded_pg_totals;
    std::vector<std::vector<int64_t>> recorded_pg_weights;

    static uint8_t __fastcall fn_ret_true(const void*) { return 1u; }
    static uint8_t __fastcall fn_ret_false(const void*) { return 0u; }

    static uint32_t* __fastcall fn_planet_get_owner(void* planet, uint32_t* out_h) {
        auto* p = static_cast<MockPlanet*>(planet);
        *out_h = p->owner_h;
        return out_h;
    }
    static uint32_t* __fastcall fn_planet_get_ctrl(void* planet, uint32_t* out_h) {
        auto* p = static_cast<MockPlanet*>(planet);
        *out_h = p->ctrl_h;
        return out_h;
    }
    static const uint8_t* __fastcall fn_planet_get_leader(void* planet) {
        auto* p = static_cast<MockPlanet*>(planet);
        return p->leader_obj;
    }
    static void* __fastcall fn_coord_to_planet(void* coord_ptr) {
        return coord_ptr;
    }
};

SyntheticWorld* g_active_world = nullptr;

uint32_t __fastcall mock_global_rng(const char* /*file_str*/, uint32_t line) {
    // Must NEVER be called while g_bRandomForbidden (par_guard_flag) == 1!
    if (g_active_world->par_guard_flag != 0u) {
        check(false, "GlobalRNG called inside parallel forbidden block!");
    }
    const uint32_t c = g_active_world->rng_counter++;
    return (c * 0x4ad685b3u) ^ g_active_world->rng_seed ^ line;
}

int64_t* __fastcall mock_pdx_i64_push_back(void* raw_arr, const int64_t* val_p) {
    struct RawArr {
        void*    vt;
        int64_t* data;
        int32_t  cap;
        int32_t  sz;
    };
    auto* a = static_cast<RawArr*>(raw_arr);
    if (a->sz >= a->cap) {
        const int32_t new_cap = (a->cap > 0) ? (a->cap * 2) : 32;
        auto* nb = static_cast<int64_t*>(std::malloc(static_cast<size_t>(new_cap) * sizeof(int64_t)));
        if (a->data && a->sz > 0) {
            std::memcpy(nb, a->data, static_cast<size_t>(a->sz) * sizeof(int64_t));
        }
        std::free(a->data);
        a->data = nb;
        a->cap  = new_cap;
    }
    a->data[a->sz] = *val_p;
    return &a->data[a->sz++];
}

void* __fastcall mock_get_pg_owner_country(void* pg_raw) {
    using namespace mts::s7m;
    const auto* pg = static_cast<const uint8_t*>(pg_raw);
    const uint32_t col_h = *reinterpret_cast<const uint32_t*>(pg + kFixturePopGroupColonyHandleOff);
    const uint32_t cslot = col_h & 0x00FFFFFFu;
    if (cslot >= g_active_world->colony_slots.size()) return g_active_world->null_country.data();
    const auto* col = static_cast<const uint8_t*>(g_active_world->colony_slots[cslot].ptr);
    if (!col) return g_active_world->null_country.data();
    auto* planet = *reinterpret_cast<SyntheticWorld::MockPlanet* const*>(col + colony_rva::kColonyCoordPtrOff);
    if (!planet) return g_active_world->null_country.data();
    const uint32_t own_slot = planet->owner_h & 0x00FFFFFFu;
    if (own_slot >= g_active_world->country_slots.size()) return g_active_world->null_country.data();
    void* cntry = g_active_world->country_slots[own_slot].ptr;
    return cntry ? cntry : g_active_world->null_country.data();
}

// Deterministic scripted pop_attraction simulator depending on:
//   - ethic index
//   - pop_group species, category_ptr (ruler vs worker, like stratified living standard!), flags, happiness
//   - colony pop_groups count & enslaved Xeno presence on the planet
//   - owner_country governing ethos & country modifier values & governor leader
int64_t* __fastcall mock_ethic_pop_attr(void* ethic_raw, int64_t* out_val, void* pg_raw, uint32_t colony_h) {
    using namespace mts::s7m;
    const auto* ethic = static_cast<const uint8_t*>(ethic_raw);
    const auto* pg    = static_cast<const uint8_t*>(pg_raw);
    const int32_t mod_cnt = *reinterpret_cast<const int32_t*>(ethic + colony_rva::kEthicPopModsCountOff);
    const int64_t base_v  = *reinterpret_cast<const int64_t*>(ethic + colony_rva::kEthicPopBaseAttrOff);
    if (mod_cnt == 0) {
        *out_val = (base_v > 0) ? base_v : 0;
        return out_val;
    }

    const int32_t  eidx     = *reinterpret_cast<const int32_t*>(ethic + colony_rva::kEthicIndexOff);
    const uint32_t sp_h     = *reinterpret_cast<const uint32_t*>(pg + colony_rva::kPopGroupSpeciesHandleOff);
    const uintptr_t cat_ptr = *reinterpret_cast<const uintptr_t*>(pg + colony_rva::kPopGroupCategoryPtrOff);
    const uint16_t pg_flags = *reinterpret_cast<const uint16_t*>(pg + colony_rva::kPopGroupFlagsOff);
    const int64_t  happy    = *reinterpret_cast<const int64_t*>(pg + colony_rva::kPopGroupHappinessOff);

    int64_t v = base_v + static_cast<int64_t>((sp_h & 7u) * 15000) + ((cat_ptr & 0xFFu) * 1200) + (happy / 10);
    if ((pg_flags & 0x10u) != 0u) {
        v += (eidx == 1) ? 50000 : -20000; // enslaved pop shifts egalitarian/authoritarian
    }

    const uint32_t cslot = colony_h & 0x00FFFFFFu;
    if (cslot < g_active_world->colony_slots.size()) {
        const auto* col = static_cast<const uint8_t*>(g_active_world->colony_slots[cslot].ptr);
        if (col) {
            const int32_t n_pg = *reinterpret_cast<const int32_t*>(col + kFixtureColonyPopGroupsCountOff);
            const uint32_t* pghs = *reinterpret_cast<const uint32_t* const*>(col + kFixtureColonyPopGroupsDataOff);
            // Xeno / slave presence on colony affects attraction (just like 00_ethics.txt!)
            for (int32_t i = 0; i < n_pg; ++i) {
                const uint32_t s = pghs[i] & 0x00FFFFFFu;
                if (s < g_active_world->pg_slots.size() && g_active_world->pg_slots[s].ptr) {
                    const auto* opg = static_cast<const uint8_t*>(g_active_world->pg_slots[s].ptr);
                    const uint32_t osp = *reinterpret_cast<const uint32_t*>(opg + colony_rva::kPopGroupSpeciesHandleOff);
                    const uint16_t ofl = *reinterpret_cast<const uint16_t*>(opg + colony_rva::kPopGroupFlagsOff);
                    const int32_t  oam = *reinterpret_cast<const int32_t*>(opg + colony_rva::kPopGroupPopAmountOff);
                    if (oam > 0 && osp != sp_h) {
                        v += ((ofl & 0x10u) != 0u) ? (eidx * 7000) : (eidx * 3000);
                    }
                }
            }
            const auto* planet = *reinterpret_cast<const SyntheticWorld::MockPlanet* const*>(col + colony_rva::kColonyCoordPtrOff);
            if (planet) {
                const uint32_t gov = *reinterpret_cast<const uint32_t*>(planet->leader_obj + 8);
                v += static_cast<int64_t>((gov & 0xFu) * 2500);
                const uint32_t oslot = planet->owner_h & 0x00FFFFFFu;
                if (oslot < g_active_world->country_slots.size() && g_active_world->country_slots[oslot].ptr) {
                    const auto* cntry = static_cast<const uint8_t*>(g_active_world->country_slots[oslot].ptr);
                    const int32_t mc  = *reinterpret_cast<const int32_t*>(cntry + colony_rva::kCountryModIdsCountOff);
                    const int64_t* mv = *reinterpret_cast<const int64_t* const*>(cntry + colony_rva::kCountryModValsDataOff);
                    for (int32_t m = 0; m < mc; ++m) {
                        v += mv[m] * (eidx + 1);
                    }
                }
            }
        }
    }

    *out_val = (v > 0) ? v : 0;
    return out_val;
}

int64_t* __fastcall mock_ethic_country_attr(void* ethic_raw, int64_t* out_val, void* country_raw, uint32_t seed) {
    using namespace mts::s7m;
    const auto* ethic   = static_cast<const uint8_t*>(ethic_raw);
    const auto* country = static_cast<const uint8_t*>(country_raw);
    const int32_t mod_cnt = *reinterpret_cast<const int32_t*>(ethic + colony_rva::kEthicCountryModsCountOff);
    const int64_t base_v  = *reinterpret_cast<const int64_t*>(ethic + colony_rva::kEthicCountryBaseAttrOff);
    if (mod_cnt == 0) {
        *out_val = (base_v > 0) ? base_v : 0;
        return out_val;
    }
    const int32_t eidx   = *reinterpret_cast<const int32_t*>(ethic + colony_rva::kEthicIndexOff);
    const int32_t ca_cnt = *reinterpret_cast<const int32_t*>(country + colony_rva::kCountryCachedAttrCountOff);
    const int64_t* ca    = *reinterpret_cast<const int64_t* const*>(country + colony_rva::kCountryCachedAttrDataOff);
    int64_t v = base_v + ((eidx >= 0 && eidx < ca_cnt && ca) ? ca[eidx] : 0) + static_cast<int64_t>((seed & 7u) * 1000);
    *out_val = (v > 0) ? v : 0;
    return out_val;
}

void __fastcall mock_ethic_apply_pop_mods(void* ethic_raw, void* pg_raw, void* /*country_raw*/, int64_t* in_out_val, void* /*desc*/) {
    using namespace mts::s7m;
    if (*in_out_val <= 0) {
        *in_out_val = 0;
        return;
    }
    const auto* ethic = static_cast<const uint8_t*>(ethic_raw);
    const auto* pg    = static_cast<const uint8_t*>(pg_raw);
    const int32_t eidx    = *reinterpret_cast<const int32_t*>(ethic + colony_rva::kEthicIndexOff);
    const int32_t mod_cnt = *reinterpret_cast<const int32_t*>(pg + colony_rva::kPopGroupModIdsCountOff);
    const int32_t* ids    = *reinterpret_cast<const int32_t* const*>(pg + colony_rva::kPopGroupModIdsDataOff);
    const int64_t* vals   = *reinterpret_cast<const int64_t* const*>(pg + colony_rva::kPopGroupModValsDataOff);

    int64_t mult = 100000LL;
    for (int32_t i = 0; i < mod_cnt; ++i) {
        if (ids[i] == 0x16 || ids[i] == (100 + eidx)) {
            mult += vals[i];
        }
    }
    if (mult < 0) mult = 0;
    *in_out_val = (*in_out_val * mult) / 100000LL;
}

// Authoritative reference implementation of Vanilla 0x007492a0 -> 0x007491b0
void __fastcall mock_orig_calc_ethic_weights(void* pg_raw, void* out_arr_raw, int64_t* out_total, uint8_t use_cached) {
    using namespace mts::s7m;
    struct RawArr {
        void*    vt;
        int64_t* data;
        int32_t  cap;
        int32_t  sz;
    };
    auto* out_arr = static_cast<RawArr*>(out_arr_raw);
    *out_total = 0;
    out_arr->sz = 0;

    auto* pg = static_cast<uint8_t*>(pg_raw);
    auto* owner_country = static_cast<uint8_t*>(mock_get_pg_owner_country(pg_raw));
    auto* const* ethics_arr = *reinterpret_cast<uint8_t* const* const*>(
        g_active_world->ethic_db.data() + colony_rva::kEthicDbDataOff);
    const int32_t ethics_cnt = *reinterpret_cast<const int32_t*>(
        g_active_world->ethic_db.data() + colony_rva::kEthicDbCountOff);
    const int64_t min_thresh = 10000LL;
    const uint32_t col_h = *reinterpret_cast<const uint32_t*>(pg + kFixturePopGroupColonyHandleOff);
    const uint32_t rand_c4 = *reinterpret_cast<const uint32_t*>(
        g_active_world->game_state.data() + colony_rva::kGameStateRandSeedC4Off);

    int64_t raw_sum = 0;
    for (int32_t i = 0; i < ethics_cnt; ++i) {
        uint8_t* ethic = ethics_arr[i];
        int64_t p_attr = 0;
        mock_ethic_pop_attr(ethic, &p_attr, pg, col_h);

        int64_t c_attr = 0;
        const int32_t eidx = *reinterpret_cast<const int32_t*>(ethic + colony_rva::kEthicIndexOff);
        if (use_cached != 0u) {
            const auto* evt = *reinterpret_cast<const uintptr_t* const*>(ethic);
            if (reinterpret_cast< uint8_t(__fastcall*)(const void*) >(evt[1])(ethic) != 0u) {
                const int32_t ca_cnt = *reinterpret_cast<const int32_t*>(owner_country + colony_rva::kCountryCachedAttrCountOff);
                const int64_t* ca = *reinterpret_cast<const int64_t* const*>(owner_country + colony_rva::kCountryCachedAttrDataOff);
                if (eidx > -1 && eidx < ca_cnt && ca) {
                    c_attr = ca[eidx];
                }
            }
        } else {
            mock_ethic_country_attr(ethic, &c_attr, owner_country, rand_c4 + static_cast<uint32_t>(eidx));
        }

        int64_t val = c_attr + p_attr;
        mock_ethic_apply_pop_mods(ethic, pg, owner_country, &val, nullptr);
        const int64_t w = (val > 0) ? val : 0;

        mock_pdx_i64_push_back(out_arr, &w);
        raw_sum += w;
        if (w >= min_thresh) {
            *out_total += w;
        }
    }

    if (*out_total <= 0) {
        *out_total = raw_sum;
    } else {
        for (int32_t i = 0; i < out_arr->sz; ++i) {
            if (out_arr->data[i] < min_thresh) {
                out_arr->data[i] = 0;
            }
        }
    }
}

void __fastcall mock_orig_migration(void* colony_raw) {
    using namespace mts::s7m;
    auto* col = static_cast<uint8_t*>(colony_raw);
    const int32_t cnt = *reinterpret_cast<const int32_t*>(col + colony_rva::kColonyMigrationCountOff);
    if (cnt > 0) {
        // Active migration draws 0 RNG in Vanilla, clears count, and evaluates ethic weights on target colony pop groups
        const auto* migs = *reinterpret_cast<const SyntheticWorld::MigrationEntry* const*>(
            col + colony_rva::kColonyMigrationDataOff);
        for (int32_t m = 0; m < cnt; ++m) {
            const uint32_t dst_slot = migs[m].dst_col_h & 0x00FFFFFFu;
            if (dst_slot < g_active_world->colony_slots.size() && g_active_world->colony_slots[dst_slot].ptr) {
                auto* dst_col = static_cast<uint8_t*>(g_active_world->colony_slots[dst_slot].ptr);
                const int32_t pgc = *reinterpret_cast<const int32_t*>(dst_col + kFixtureColonyPopGroupsCountOff);
                const uint32_t* pghs = *reinterpret_cast<const uint32_t* const*>(dst_col + kFixtureColonyPopGroupsDataOff);
                if (pgc > 0 && pghs) {
                    const uint32_t pgs = pghs[0] & 0x00FFFFFFu;
                    auto* pg = static_cast<uint8_t*>(g_active_world->pg_slots[pgs].ptr);
                    struct RawArr { void* vt; int64_t* data; int32_t cap; int32_t sz; } arr{};
                    int64_t tot = 0;
                    test_invoke_calc_pop_ethic_weights(pg, &arr, &tot, 1u);
                    g_active_world->recorded_pg_totals.push_back(tot);
                    g_active_world->recorded_pg_weights.emplace_back(arr.data, arr.data + arr.sz);
                    std::free(arr.data);
                }
            }
        }
    }
    *reinterpret_cast<int32_t*>(col + colony_rva::kColonyMigrationCountOff) = 0;
}

uint8_t __fastcall mock_orig_pop_growth(void* colony_raw, void* scratch_raw) {
    using namespace mts::s7m;
    // Vanilla 0x00ee8070 ALWAYS draws GlobalRNG once at entry (@ 0x00ee8109) before checking entries!
    mock_global_rng("colony.cpp", colony_rva::kPopGrowthRngLine);

    auto* col = static_cast<uint8_t*>(colony_raw);
    const auto* scr = static_cast<const uint8_t*>(scratch_raw);
    const int32_t cnt = *reinterpret_cast<const int32_t*>(scr + colony_rva::kScratchSpeciesArrCountOff);
    const auto* entries = *reinterpret_cast<const SyntheticWorld::SpeciesScratchEntry* const*>(
        scr + colony_rva::kScratchSpeciesArrDataOff);

    uint8_t grew = 0u;
    for (int32_t i = 0; i < cnt; ++i) {
        if (entries[i].grown_fp > 0) {
            grew = 1u;
            // Growing a pop evaluates CalcPopEthicAttractionWeights on the colony's pop groups
            const int32_t pgc = *reinterpret_cast<const int32_t*>(col + kFixtureColonyPopGroupsCountOff);
            const uint32_t* pghs = *reinterpret_cast<const uint32_t* const*>(col + kFixtureColonyPopGroupsDataOff);
            for (int32_t p = 0; p < pgc; ++p) {
                auto* pg = static_cast<uint8_t*>(g_active_world->pg_slots[pghs[p] & 0x00FFFFFFu].ptr);
                struct RawArr { void* vt; int64_t* data; int32_t cap; int32_t sz; } arr{};
                int64_t tot = 0;
                test_invoke_calc_pop_ethic_weights(pg, &arr, &tot, 1u);
                g_active_world->recorded_pg_totals.push_back(tot);
                g_active_world->recorded_pg_weights.emplace_back(arr.data, arr.data + arr.sz);
                std::free(arr.data);
            }

            // Scenario B: OnAction script on Colony #5 mutates Country #1 modifiers AND spawns an
            // enslaved Xeno pop group onto Colony #22 mid-way through Stage 2!
            const uint32_t col_h = *reinterpret_cast<const uint32_t*>(col + kFixtureColonyHandleOff);
            if (g_active_world->enable_mid_stage2_mutation && (col_h & 0xFFFFu) == 10u) {
                // 1) Mutate Country #1's modifier value (invalidating OCC on all Country #1 colonies!)
                g_active_world->country_mod_vals[1][0] += 35000LL;

                // 2) Activate previously-dormant enslaved Xeno pop group on Colony slot 44 (active colony #22)
                for (auto& pgb : g_active_world->pop_groups) {
                    const uint32_t pcol = *reinterpret_cast<const uint32_t*>(pgb.data() + kFixturePopGroupColonyHandleOff);
                    const uint16_t pflg = *reinterpret_cast<const uint16_t*>(pgb.data() + colony_rva::kPopGroupFlagsOff);
                    if ((pcol & 0xFFFFu) == 44u && (pflg & 0x10u) != 0u) {
                        *reinterpret_cast<int32_t*>(pgb.data() + colony_rva::kPopGroupPopAmountOff) = 200;
                    }
                }
            }
        }
    }
    return grew;
}

uint8_t __fastcall mock_orig_pop_assembly(void* colony_raw, void* scratch_raw) {
    using namespace mts::s7m;
    const auto* scr = static_cast<const uint8_t*>(scratch_raw);
    const int32_t sp_h = *reinterpret_cast<const int32_t*>(scr + colony_rva::kScratchAssemblySpeciesOff);
    const int32_t cnt  = *reinterpret_cast<const int32_t*>(scr + colony_rva::kScratchAssemblyCountOff);
    if (sp_h == -1 || cnt == 0) {
        return 0u; // Zero RNG draws when species_h == -1 or assembled == 0!
    }
    mock_global_rng("colony.cpp", 0x1905u);
    auto* col = static_cast<uint8_t*>(colony_raw);
    const int32_t pgc = *reinterpret_cast<const int32_t*>(col + kFixtureColonyPopGroupsCountOff);
    const uint32_t* pghs = *reinterpret_cast<const uint32_t* const*>(col + kFixtureColonyPopGroupsDataOff);
    if (pgc > 0 && pghs) {
        auto* pg = static_cast<uint8_t*>(g_active_world->pg_slots[pghs[0] & 0x00FFFFFFu].ptr);
        struct RawArr { void* vt; int64_t* data; int32_t cap; int32_t sz; } arr{};
        int64_t tot = 0;
        test_invoke_calc_pop_ethic_weights(pg, &arr, &tot, 0u); // exercise r9b == 0 branch too!
        g_active_world->recorded_pg_totals.push_back(tot);
        g_active_world->recorded_pg_weights.emplace_back(arr.data, arr.data + arr.sz);
        std::free(arr.data);
    }
    return 1u;
}

uint8_t __fastcall mock_orig_pop_decline(void* /*colony_raw*/, void* scratch_raw) {
    using namespace mts::s7m;
    // Vanilla 0x00ee8f40 ALWAYS draws GlobalRNG once at entry (@ 0x00ee8f71)!
    mock_global_rng("colony.cpp", colony_rva::kPopDeclineRngLine);

    const auto* scr = static_cast<const uint8_t*>(scratch_raw);
    const int32_t cnt = *reinterpret_cast<const int32_t*>(scr + colony_rva::kScratchSpeciesArrCountOff);
    const auto* entries = *reinterpret_cast<const SyntheticWorld::SpeciesScratchEntry* const*>(
        scr + colony_rva::kScratchSpeciesArrDataOff);

    uint8_t declined = 0u;
    for (int32_t i = 0; i < cnt; ++i) {
        if (entries[i].decline_fp > 0) {
            const int64_t q = entries[i].decline_fp / colony_rva::kFixedPointOne;
            if (static_cast<int32_t>(q) > 0) {
                mock_global_rng("colony.cpp", 0x1948u); // 2nd RNG draw @ 0x00ee9898 only on active decline!
                declined = 1u;
            }
        }
    }
    return declined;
}

void __fastcall mock_orig_colony_serial(void* colony_raw, void* scratch_raw, const uint32_t* /*rand_arr*/) {
    using namespace mts::s7m;
    auto* col = static_cast<uint8_t*>(colony_raw);
    const uint32_t col_h = *reinterpret_cast<const uint32_t*>(col + kFixtureColonyHandleOff);
    g_active_world->committed_colony_order.push_back(col_h);

    test_invoke_colony_migration(colony_raw);
    const uint8_t g = test_invoke_colony_pop_growth(colony_raw, scratch_raw);
    const uint8_t a = test_invoke_colony_pop_assembly(colony_raw, scratch_raw);
    const uint8_t d = test_invoke_colony_pop_decline(colony_raw, scratch_raw);
    (void)(g | a | d);
}

void __fastcall mock_orig_colony_mgr_monthly(void* mgr_raw, const uint32_t* /*p_date*/, const uint32_t* rand_arr) {
    using namespace mts::s7m;
    const auto* mgr = static_cast<const uint8_t*>(mgr_raw);
    const uint32_t* handles = *reinterpret_cast<const uint32_t* const*>(mgr + colony_rva::kColonyMgrDataOff);
    const int32_t   cnt     = *reinterpret_cast<const int32_t*>(mgr + colony_rva::kColonyMgrCountOff);

    // Exact match to 0x00f70510 / 0x00f70545 serial loop over colonies 0..cnt-1
    for (int32_t i = 0; i < cnt; ++i) {
        const uint32_t h    = handles[i];
        const uint32_t slot = h & 0x00FFFFFFu;
        if (slot >= g_active_world->colony_slots.size()) continue;
        auto* col = static_cast<uint8_t*>(g_active_world->colony_slots[slot].ptr);
        if (!col) continue;
        if (*reinterpret_cast<const uint32_t*>(col + kFixtureColonyHandleOff) != h) continue;
        const auto* vt = *reinterpret_cast<const uintptr_t* const*>(col + colony_rva::kColonyVtableSubObjOff);
        if (!vt || reinterpret_cast<uint8_t(__fastcall*)(const void*)>(vt[1])(col + colony_rva::kColonyVtableSubObjOff) == 0u) {
            continue;
        }
        const uint32_t flags = *reinterpret_cast<const uint32_t*>(col + colony_rva::kColonyFlagsOff);
        if (((flags >> 2) & 1u) != 0u) continue;

        uint8_t* scr = g_active_world->colony_scratch_flat.data() + static_cast<size_t>(i) * colony_rva::kColonyScratchStride;
        test_invoke_colony_monthly_serial(col, scr, rand_arr);
    }
}

void build_synthetic_world(SyntheticWorld& w, bool enable_mid_mutation) {
    using namespace mts::s7m;
    w = SyntheticWorld{};
    w.enable_mid_stage2_mutation = enable_mid_mutation;

    w.vt_valid[1]   = reinterpret_cast<uintptr_t>(&SyntheticWorld::fn_ret_true);
    w.vt_invalid[1] = reinterpret_cast<uintptr_t>(&SyntheticWorld::fn_ret_false);
    w.vt_planet[0x58u / 8u] = reinterpret_cast<uintptr_t>(&SyntheticWorld::fn_planet_get_owner);
    w.vt_planet[0x60u / 8u] = reinterpret_cast<uintptr_t>(&SyntheticWorld::fn_planet_get_ctrl);
    w.vt_planet[0x80u / 8u] = reinterpret_cast<uintptr_t>(&SyntheticWorld::fn_planet_get_leader);

    // GameState
    w.game_state.assign(0x200, 0u);
    *reinterpret_cast<uint32_t*>(w.game_state.data() + colony_rva::kGameStateDateTicksOff)  = 240000u;
    *reinterpret_cast<uint32_t*>(w.game_state.data() + colony_rva::kGameStateRandSeedC4Off) = 777u;

    // 25 CEthics (8 regular pop ethics with vt_valid & scripted pop_attraction; 17 non-pop fanatic/absolute/gestalt)
    constexpr int32_t kNumEthics = 25;
    w.ethics.resize(kNumEthics);
    w.ethic_ptrs.resize(kNumEthics);
    for (int32_t e = 0; e < kNumEthics; ++e) {
        w.ethics[e].assign(0x620, 0u);
        const bool is_pop_ethic = (e < 8);
        *reinterpret_cast<const uintptr_t**>(w.ethics[e].data()) = is_pop_ethic ? w.vt_valid : w.vt_invalid;
        *reinterpret_cast<int32_t*>(w.ethics[e].data() + colony_rva::kEthicIndexOff)            = e;
        *reinterpret_cast<int64_t*>(w.ethics[e].data() + colony_rva::kEthicPopBaseAttrOff)      = is_pop_ethic ? 100000LL : 0LL;
        *reinterpret_cast<int32_t*>(w.ethics[e].data() + colony_rva::kEthicPopModsCountOff)     = is_pop_ethic ? 2 : 0;
        *reinterpret_cast<int64_t*>(w.ethics[e].data() + colony_rva::kEthicCountryBaseAttrOff)  = is_pop_ethic ? 100000LL : 0LL;
        *reinterpret_cast<int32_t*>(w.ethics[e].data() + colony_rva::kEthicCountryModsCountOff) = is_pop_ethic ? 1 : 0;
        w.ethic_ptrs[e] = w.ethics[e].data();
    }
    w.ethic_db.assign(0x80, 0u);
    *reinterpret_cast<uint8_t***>(w.ethic_db.data() + colony_rva::kEthicDbDataOff) = w.ethic_ptrs.data();
    *reinterpret_cast<int32_t*>(w.ethic_db.data() + colony_rva::kEthicDbCountOff)  = kNumEthics;

    // 4 Countries in a sparse 16-slot pool
    constexpr int32_t kNumCountries = 4;
    w.null_country.assign(0x3700, 0u);
    w.country_slots.resize(16);
    w.countries.resize(kNumCountries);
    w.country_cached_attr.resize(kNumCountries);
    w.country_ethos.resize(kNumCountries);
    w.country_mod_ids.resize(kNumCountries);
    w.country_mod_vals.resize(kNumCountries);

    for (int32_t c = 0; c < kNumCountries; ++c) {
        w.countries[c].assign(0x3700, 0u);
        const uint32_t ch = (0x01000000u * static_cast<uint32_t>(c + 1)) | static_cast<uint32_t>(c * 3); // sparse slots 0, 3, 6, 9!
        *reinterpret_cast<const uintptr_t**>(w.countries[c].data() + colony_rva::kCountryVtableSubObjOff) = w.vt_valid;
        *reinterpret_cast<uint32_t*>(w.countries[c].data() + colony_rva::kCountryHandleOff) = ch;
        *reinterpret_cast<int32_t*>(w.countries[c].data() + colony_rva::kCountryColoniesCountOff) = 12;

        w.country_ethos[c] = { reinterpret_cast<uintptr_t>(w.ethic_ptrs[c % 8]),
                               reinterpret_cast<uintptr_t>(w.ethic_ptrs[(c + 2) % 8]) };
        *reinterpret_cast<uintptr_t**>(w.countries[c].data() + colony_rva::kCountryEthosDataOff) = w.country_ethos[c].data();
        *reinterpret_cast<int32_t*>(w.countries[c].data() + colony_rva::kCountryEthosCountOff)   = 2;

        w.country_cached_attr[c].assign(kNumEthics, 0LL);
        for (int32_t e = 0; e < 8; ++e) {
            w.country_cached_attr[c][e] = (e == (c % 8) || e == ((c + 2) % 8)) ? 200000LL : 50000LL;
        }
        *reinterpret_cast<int64_t**>(w.countries[c].data() + colony_rva::kCountryCachedAttrDataOff) = w.country_cached_attr[c].data();
        *reinterpret_cast<int32_t*>(w.countries[c].data() + colony_rva::kCountryCachedAttrCountOff) = kNumEthics;

        w.country_mod_ids[c]  = { 10, 20 };
        w.country_mod_vals[c] = { 5000LL * (c + 1), 2000LL };
        *reinterpret_cast<int32_t**>(w.countries[c].data() + colony_rva::kCountryModIdsDataOff)  = w.country_mod_ids[c].data();
        *reinterpret_cast<int32_t*>(w.countries[c].data() + colony_rva::kCountryModIdsCountOff)  = 2;
        *reinterpret_cast<int64_t**>(w.countries[c].data() + colony_rva::kCountryModValsDataOff) = w.country_mod_vals[c].data();

        w.country_slots[c * 3].ptr = w.countries[c].data();
    }
    w.country_pool.assign(0x40, 0u);
    {
        using HeaderLayout = ::mts::sdk::gen::win64_v462_9281::CPdxRefDatabaseHeaderLayout;
        SyntheticWorld::PoolSlot* const slots_ptr = w.country_slots.data();
        const uint32_t                  cap_val   = static_cast<uint32_t>(w.country_slots.size());
        const int32_t                   max_val   = 9;
        std::memcpy(w.country_pool.data() + HeaderLayout::kSlotsOffset.bytes(), &slots_ptr, sizeof(slots_ptr));
        std::memcpy(w.country_pool.data() + HeaderLayout::kCapacityOffset.bytes(), &cap_val, sizeof(cap_val));
        std::memcpy(w.country_pool.data() + HeaderLayout::kMaxIdOffset.bytes(), &max_val, sizeof(max_val));
    }

    // 48 Active Colonies placed sparsely at even pool slots 0, 2, 4, .. 94 (pool cap = 128)
    constexpr int32_t kNumColonies = 48;
    w.null_colony.assign(0x1220, 0u);
    w.colony_slots.resize(128);
    w.planets.resize(kNumColonies);
    w.colonies.resize(kNumColonies);
    w.colony_pg_handles.resize(kNumColonies);
    w.colony_migrations.resize(kNumColonies);
    w.colony_scratch_entries.resize(kNumColonies);
    w.colony_scratch_flat.assign(static_cast<size_t>(kNumColonies) * colony_rva::kColonyScratchStride, 0u);
    w.colony_scratch_cnt = kNumColonies;

    // Pre-size pop_groups vector so internal pointers stay stable (4 pop groups per colony = 192 pop groups)
    w.null_pg.assign(0x850, 0u);
    w.pg_slots.resize(512);
    w.pop_groups.resize(kNumColonies * 4);
    w.pg_mod_ids.resize(kNumColonies * 4);
    w.pg_mod_vals.resize(kNumColonies * 4);

    for (int32_t i = 0; i < kNumColonies; ++i) {
        const uint32_t cslot = static_cast<uint32_t>(i * 2); // sparse slot!
        const uint32_t col_h = (0x02000000u | cslot);
        const int32_t  owner_idx = i % kNumCountries;
        const uint32_t owner_h = *reinterpret_cast<const uint32_t*>(
            w.countries[owner_idx].data() + colony_rva::kCountryHandleOff);

        w.planets[i].vptr    = w.vt_planet;
        w.planets[i].owner_h = owner_h;
        w.planets[i].ctrl_h  = owner_h;
        *reinterpret_cast<uint32_t*>(w.planets[i].leader_obj + 8) = static_cast<uint32_t>(100 + owner_idx);

        w.colonies[i].assign(0x1220, 0u);
        *reinterpret_cast<const uintptr_t**>(w.colonies[i].data() + colony_rva::kColonyVtableSubObjOff) = w.vt_valid;
        *reinterpret_cast<uint32_t*>(w.colonies[i].data() + kFixtureColonyHandleOff) = col_h;
        *reinterpret_cast<SyntheticWorld::MockPlanet**>(w.colonies[i].data() + colony_rva::kColonyCoordPtrOff) = &w.planets[i];
        *reinterpret_cast<int32_t*>(w.colonies[i].data() + colony_rva::kColonyBuildingsCountOff) = 4 + (i % 5);
        *reinterpret_cast<int32_t*>(w.colonies[i].data() + colony_rva::kColonyDistrictsCountOff) = 8 + (i % 6);
        *reinterpret_cast<int32_t*>(w.colonies[i].data() + colony_rva::kColonyModNodeIdOff)      = 1000 + i;

        // Create 4 PopGroups per colony:
        //   pg 0 & pg 1: IDENTICAL (species, worker_cat, flags=0, happiness, empty mods) -> tests intra-colony memoization!
        //   pg 2:        DIFFERENT category (ruler_cat) + non-empty PopGroup CModifier   -> tests category & mod sensitivity!
        //   pg 3:        Dormant enslaved Xeno pop group (amount=0 initially; activated on slot 44 in Scenario B!)
        for (int32_t p = 0; p < 4; ++p) {
            const size_t   pg_idx  = static_cast<size_t>(i * 4 + p);
            const uint32_t pg_slot = static_cast<uint32_t>(pg_idx * 2 + 1);
            const uint32_t pg_h    = (0x03000000u | pg_slot);

            auto& pgb = w.pop_groups[pg_idx];
            pgb.assign(0x850, 0u);
            *reinterpret_cast<const uintptr_t**>(pgb.data() + colony_rva::kPopGroupVtableSubObjOff) = w.vt_valid;
            *reinterpret_cast<uint32_t*>(pgb.data() + colony_rva::kPopGroupHandleOff)        = pg_h;
            *reinterpret_cast<uint32_t*>(pgb.data() + kFixturePopGroupColonyHandleOff)  = col_h;
            *reinterpret_cast<uint32_t*>(pgb.data() + colony_rva::kPopGroupSpeciesHandleOff) =
                (p == 3) ? 99u : static_cast<uint32_t>(owner_idx + 1);
            *reinterpret_cast<uintptr_t*>(pgb.data() + colony_rva::kPopGroupCategoryPtrOff)  =
                (p == 2) ? 0x2200u : 0x1100u; // ruler vs worker!
            *reinterpret_cast<uint16_t*>(pgb.data() + colony_rva::kPopGroupFlagsOff)         =
                (p == 3) ? 0x10u : 0u;
            *reinterpret_cast<int32_t*>(pgb.data() + colony_rva::kPopGroupPopAmountOff)      =
                (p == 3) ? 0 : (300 + p * 100);
            *reinterpret_cast<int64_t*>(pgb.data() + colony_rva::kPopGroupHappinessOff)      = 60000LL;

            if (p == 2) {
                w.pg_mod_ids[pg_idx]  = { 0x16, 100 + (owner_idx % 8) };
                w.pg_mod_vals[pg_idx] = { 25000LL, 50000LL };
                *reinterpret_cast<int32_t**>(pgb.data() + colony_rva::kPopGroupModIdsDataOff)  = w.pg_mod_ids[pg_idx].data();
                *reinterpret_cast<int32_t*>(pgb.data() + colony_rva::kPopGroupModIdsCountOff)  = 2;
                *reinterpret_cast<int64_t**>(pgb.data() + colony_rva::kPopGroupModValsDataOff) = w.pg_mod_vals[pg_idx].data();
            }

            w.pg_slots[pg_slot].ptr = pgb.data();
            w.colony_pg_handles[i].push_back(pg_h);
        }

        *reinterpret_cast<uint32_t**>(w.colonies[i].data() + kFixtureColonyPopGroupsDataOff) = w.colony_pg_handles[i].data();
        *reinterpret_cast<int32_t*>(w.colonies[i].data() + kFixtureColonyPopGroupsCountOff)  = 4;

        // Mix zero-rate (peaceful/stagnant) and active demographic rates across the 48 colonies:
        //   - Migration active on i % 9 == 1 (migrating into colony i + 3)
        //   - PopGrowth active on i % 4 == 1 (incl. i == 5 -> slot 10 for Scenario B mutation!)
        //   - PopAssembly active on i % 7 == 2
        //   - PopDecline active on i % 11 == 3 (and sub-1.0 zero-decline 50000 on others!)
        if ((i % 9) == 1 && (i + 3) < kNumColonies) {
            const uint32_t dst_col_h = (0x02000000u | static_cast<uint32_t>((i + 3) * 2));
            w.colony_migrations[i].push_back({ dst_col_h, w.colony_pg_handles[i][0], 50 });
            *reinterpret_cast<SyntheticWorld::MigrationEntry**>(
                w.colonies[i].data() + colony_rva::kColonyMigrationDataOff) = w.colony_migrations[i].data();
            *reinterpret_cast<int32_t*>(
                w.colonies[i].data() + colony_rva::kColonyMigrationCountOff) = 1;
        }

        const int64_t grown_fp   = ((i % 4) == 1) ? 100000LL : 0LL;
        const int64_t decline_fp = ((i % 11) == 3) ? 150000LL : 45000LL; // 45000 < 100000 => zero integer decline!
        w.colony_scratch_entries[i].push_back({ static_cast<uint32_t>(owner_idx + 1), 0u, grown_fp, decline_fp });

        uint8_t* scr = w.colony_scratch_flat.data() + static_cast<size_t>(i) * colony_rva::kColonyScratchStride;
        *reinterpret_cast<SyntheticWorld::SpeciesScratchEntry**>(scr + colony_rva::kScratchSpeciesArrDataOff) =
            w.colony_scratch_entries[i].data();
        *reinterpret_cast<int32_t*>(scr + colony_rva::kScratchSpeciesArrCountOff) = 1;
        *reinterpret_cast<int32_t*>(scr + colony_rva::kScratchAssemblySpeciesOff) = ((i % 7) == 2) ? 1 : -1;
        *reinterpret_cast<int32_t*>(scr + colony_rva::kScratchAssemblyCountOff)   = ((i % 7) == 2) ? 1 : 0;

        w.colony_slots[cslot].ptr = w.colonies[i].data();
        w.mgr_handles.push_back(col_h);
    }

    w.colony_pool.assign(0x40, 0u);
    w.pg_pool.assign(0x40, 0u);
    {
        using HeaderLayout = ::mts::sdk::gen::win64_v462_9281::CPdxRefDatabaseHeaderLayout;

        SyntheticWorld::PoolSlot* const col_slots_ptr = w.colony_slots.data();
        const uint32_t                  col_cap_val   = static_cast<uint32_t>(w.colony_slots.size());
        const int32_t                   col_max_val   = 94;
        std::memcpy(w.colony_pool.data() + HeaderLayout::kSlotsOffset.bytes(), &col_slots_ptr, sizeof(col_slots_ptr));
        std::memcpy(w.colony_pool.data() + HeaderLayout::kCapacityOffset.bytes(), &col_cap_val, sizeof(col_cap_val));
        std::memcpy(w.colony_pool.data() + HeaderLayout::kMaxIdOffset.bytes(), &col_max_val, sizeof(col_max_val));

        SyntheticWorld::PoolSlot* const pg_slots_ptr = w.pg_slots.data();
        const uint32_t                  pg_cap_val   = static_cast<uint32_t>(w.pg_slots.size());
        const int32_t                   pg_max_val   = static_cast<int32_t>(kNumColonies * 8);
        std::memcpy(w.pg_pool.data() + HeaderLayout::kSlotsOffset.bytes(), &pg_slots_ptr, sizeof(pg_slots_ptr));
        std::memcpy(w.pg_pool.data() + HeaderLayout::kCapacityOffset.bytes(), &pg_cap_val, sizeof(pg_cap_val));
        std::memcpy(w.pg_pool.data() + HeaderLayout::kMaxIdOffset.bytes(), &pg_max_val, sizeof(pg_max_val));
    }

    w.colony_mgr.assign(0x28, 0u);
    *reinterpret_cast<uint32_t**>(w.colony_mgr.data() + colony_rva::kColonyMgrDataOff) = w.mgr_handles.data();
    *reinterpret_cast<int32_t*>(w.colony_mgr.data() + colony_rva::kColonyMgrCountOff)  = kNumColonies;
}

// Run pure unmodified Vanilla loop (no Stage-1, no OCC cache, no fast gates) to record ground-truth oracle
void run_pure_vanilla_oracle(SyntheticWorld& w) {
    using namespace mts::s7m;
    g_active_world = &w;
    const uint32_t* handles = *reinterpret_cast<const uint32_t* const*>(w.colony_mgr.data() + colony_rva::kColonyMgrDataOff);
    const int32_t   cnt     = *reinterpret_cast<const int32_t*>(w.colony_mgr.data() + colony_rva::kColonyMgrCountOff);

    for (int32_t i = 0; i < cnt; ++i) {
        const uint32_t h   = handles[i];
        auto*          col = static_cast<uint8_t*>(w.colony_slots[h & 0x00FFFFFFu].ptr);
        uint8_t*       scr = w.colony_scratch_flat.data() + static_cast<size_t>(i) * colony_rva::kColonyScratchStride;

        w.committed_colony_order.push_back(h);

        // 1. Migration
        const int32_t mcnt = *reinterpret_cast<const int32_t*>(col + colony_rva::kColonyMigrationCountOff);
        if (mcnt > 0) {
            const auto* migs = *reinterpret_cast<const SyntheticWorld::MigrationEntry* const*>(
                col + colony_rva::kColonyMigrationDataOff);
            for (int32_t m = 0; m < mcnt; ++m) {
                auto* dst_col = static_cast<uint8_t*>(w.colony_slots[migs[m].dst_col_h & 0x00FFFFFFu].ptr);
                const uint32_t* pghs = *reinterpret_cast<const uint32_t* const*>(dst_col + kFixtureColonyPopGroupsDataOff);
                auto* pg = static_cast<uint8_t*>(w.pg_slots[pghs[0] & 0x00FFFFFFu].ptr);
                struct RawArr { void* vt; int64_t* data; int32_t cap; int32_t sz; } arr{};
                int64_t tot = 0;
                mock_orig_calc_ethic_weights(pg, &arr, &tot, 1u);
                w.recorded_pg_totals.push_back(tot);
                w.recorded_pg_weights.emplace_back(arr.data, arr.data + arr.sz);
                std::free(arr.data);
            }
        }
        *reinterpret_cast<int32_t*>(col + colony_rva::kColonyMigrationCountOff) = 0;

        // 2. PopGrowth
        mock_global_rng("colony.cpp", colony_rva::kPopGrowthRngLine);
        const int32_t scnt = *reinterpret_cast<const int32_t*>(scr + colony_rva::kScratchSpeciesArrCountOff);
        const auto* sent = *reinterpret_cast<const SyntheticWorld::SpeciesScratchEntry* const*>(
            scr + colony_rva::kScratchSpeciesArrDataOff);
        for (int32_t s = 0; s < scnt; ++s) {
            if (sent[s].grown_fp > 0) {
                const int32_t pgc = *reinterpret_cast<const int32_t*>(col + kFixtureColonyPopGroupsCountOff);
                const uint32_t* pghs = *reinterpret_cast<const uint32_t* const*>(col + kFixtureColonyPopGroupsDataOff);
                for (int32_t p = 0; p < pgc; ++p) {
                    auto* pg = static_cast<uint8_t*>(w.pg_slots[pghs[p] & 0x00FFFFFFu].ptr);
                    struct RawArr { void* vt; int64_t* data; int32_t cap; int32_t sz; } arr{};
                    int64_t tot = 0;
                    mock_orig_calc_ethic_weights(pg, &arr, &tot, 1u);
                    w.recorded_pg_totals.push_back(tot);
                    w.recorded_pg_weights.emplace_back(arr.data, arr.data + arr.sz);
                    std::free(arr.data);
                }
                if (w.enable_mid_stage2_mutation && (h & 0xFFFFu) == 10u) {
                    w.country_mod_vals[1][0] += 35000LL;
                    for (auto& pgb : w.pop_groups) {
                        const uint32_t pcol = *reinterpret_cast<const uint32_t*>(pgb.data() + kFixturePopGroupColonyHandleOff);
                        const uint16_t pflg = *reinterpret_cast<const uint16_t*>(pgb.data() + colony_rva::kPopGroupFlagsOff);
                        if ((pcol & 0xFFFFu) == 44u && (pflg & 0x10u) != 0u) {
                            *reinterpret_cast<int32_t*>(pgb.data() + colony_rva::kPopGroupPopAmountOff) = 200;
                        }
                    }
                }
            }
        }

        // 3. PopAssembly
        const int32_t asp = *reinterpret_cast<const int32_t*>(scr + colony_rva::kScratchAssemblySpeciesOff);
        const int32_t acn = *reinterpret_cast<const int32_t*>(scr + colony_rva::kScratchAssemblyCountOff);
        if (asp != -1 && acn != 0) {
            mock_global_rng("colony.cpp", 0x1905u);
            const uint32_t* pghs = *reinterpret_cast<const uint32_t* const*>(col + kFixtureColonyPopGroupsDataOff);
            auto* pg = static_cast<uint8_t*>(w.pg_slots[pghs[0] & 0x00FFFFFFu].ptr);
            struct RawArr { void* vt; int64_t* data; int32_t cap; int32_t sz; } arr{};
            int64_t tot = 0;
            mock_orig_calc_ethic_weights(pg, &arr, &tot, 0u);
            w.recorded_pg_totals.push_back(tot);
            w.recorded_pg_weights.emplace_back(arr.data, arr.data + arr.sz);
            std::free(arr.data);
        }

        // 4. PopDecline
        mock_global_rng("colony.cpp", colony_rva::kPopDeclineRngLine);
        for (int32_t s = 0; s < scnt; ++s) {
            if (sent[s].decline_fp > 0 && static_cast<int32_t>(sent[s].decline_fp / colony_rva::kFixedPointOne) > 0) {
                mock_global_rng("colony.cpp", 0x1948u);
            }
        }
    }
}

mts::s7m::S7ColonyTestEnv make_test_env(SyntheticWorld& w, uint32_t workers, uint64_t verify_lim) {
    mts::s7m::S7ColonyTestEnv env{};
    env.game_state_ptr          = w.game_state.data();
    env.colony_pool_ptr         = w.colony_pool.data();
    env.null_colony_ptr         = w.null_colony.data();
    env.pop_group_pool_ptr      = w.pg_pool.data();
    env.null_pop_group_ptr      = w.null_pg.data();
    env.country_pool_ptr        = w.country_pool.data();
    env.null_country_ptr        = w.null_country.data();
    env.ethic_db_ptr            = w.ethic_db.data();
    env.colony_scratch_base     = w.colony_scratch_flat.data();
    env.colony_scratch_cnt_ptr  = &w.colony_scratch_cnt;
    env.parallel_guard_flag_ptr = &w.par_guard_flag;
    env.global_rng_cnt_ptr      = &w.rng_counter;
    env.ethic_min_threshold     = 10000LL;
    env.worker_threads          = workers;
    env.verify_limit            = verify_lim;

    env.orig_colony_mgr_monthly = &mock_orig_colony_mgr_monthly;
    env.orig_colony_serial      = &mock_orig_colony_serial;
    env.orig_migration          = &mock_orig_migration;
    env.orig_pop_growth         = &mock_orig_pop_growth;
    env.orig_pop_assembly       = &mock_orig_pop_assembly;
    env.orig_pop_decline        = &mock_orig_pop_decline;
    env.orig_calc_ethic_weights = &mock_orig_calc_ethic_weights;

    env.fn_get_pg_owner_country = &mock_get_pg_owner_country;
    env.fn_ethic_pop_attr       = &mock_ethic_pop_attr;
    env.fn_ethic_country_attr   = &mock_ethic_country_attr;
    env.fn_ethic_apply_pop_mods = &mock_ethic_apply_pop_mods;
    env.fn_pdx_i64_push_back    = &mock_pdx_i64_push_back;
    env.fn_planet_get_coord     = &SyntheticWorld::fn_coord_to_planet;
    env.fn_global_rng           = &mock_global_rng;
    return env;
}

void test_end_to_end_2stage_occ_prng_and_verify() {
    using namespace mts::s7m;

    // ------------------------------------------------------------------------
    // Scenario A: 48-Colony 6-Thread 2-Stage Parallel Precompute + Fast Gates
    //             vs Pure Vanilla Reference Oracle (0 PRNG / Weight / Order Drift)
    // ------------------------------------------------------------------------
    SyntheticWorld oracle_a;
    build_synthetic_world(oracle_a, false);
    run_pure_vanilla_oracle(oracle_a);

    SyntheticWorld fast_a;
    build_synthetic_world(fast_a, false);
    g_active_world = &fast_a;
    const S7ColonyTestEnv env_a = make_test_env(fast_a, 6u, 0u);
    configure_s7m_colony_test_env(&env_a);

    const uint32_t date_ticks = 240000u;
    test_invoke_colony_mgr_monthly(fast_a.colony_mgr.data(), &date_ticks, fast_a.rand_arr_1000);

    const S7ColonyStatsSnapshot st_a = get_s7m_colony_stats();
    check(fast_a.par_guard_flag == 0u, "Scenario A: parallel guard flag cleanly restored to 0 after Stage 1");
    check(fast_a.rng_counter == oracle_a.rng_counter, "Scenario A: 100% exact GlobalRNG draw count parity (0 PRNG drift)");
    check(fast_a.committed_colony_order == oracle_a.committed_colony_order, "Scenario A: 100% exact Vanilla colony commit order 0..N-1");
    check(fast_a.recorded_pg_totals == oracle_a.recorded_pg_totals &&
          fast_a.recorded_pg_weights == oracle_a.recorded_pg_weights,
          "Scenario A: 100% bit-identical PopEthicAttractionWeights arrays & sums across all pop groups");
    check(st_a.stage1_parallel_batches == 1u && st_a.stage1_colonies_inspected == 48u &&
          st_a.stage1_ethic_prewarmed > 0u && st_a.ethic_cache_hits > 0u,
          "Scenario A: Stage-1 parallel precompute populated OCC cache and Stage-2 hit O(1) cache");
    check(st_a.migration_fast_skips > 0u && st_a.growth_fast_skips > 0u &&
          st_a.assembly_fast_skips > 0u && st_a.decline_fast_skips > 0u,
          "Scenario A: all 4 zero-rate PRNG-exact fast gates fired");

    // ------------------------------------------------------------------------
    // Scenario B: Mid-Stage-2 OnAction Country & Target-Colony Mutation +
    //             Full MTS_S7_MONTHLY_VERIFY=1 Shadow Verification
    // ------------------------------------------------------------------------
    SyntheticWorld oracle_b;
    build_synthetic_world(oracle_b, true);
    run_pure_vanilla_oracle(oracle_b);

    SyntheticWorld fast_b;
    build_synthetic_world(fast_b, true);
    g_active_world = &fast_b;
    const S7ColonyTestEnv env_b = make_test_env(fast_b, 6u, (std::numeric_limits<uint64_t>::max)());
    configure_s7m_colony_test_env(&env_b);

    test_invoke_colony_mgr_monthly(fast_b.colony_mgr.data(), &date_ticks, fast_b.rand_arr_1000);

    const S7ColonyStatsSnapshot st_b = get_s7m_colony_stats();
    check(fast_b.rng_counter == oracle_b.rng_counter, "Scenario B (OCC + VERIFY=1): 0 GlobalRNG drift");
    check(fast_b.committed_colony_order == oracle_b.committed_colony_order, "Scenario B: exact Vanilla colony order");
    check(fast_b.recorded_pg_totals == oracle_b.recorded_pg_totals &&
          fast_b.recorded_pg_weights == oracle_b.recorded_pg_weights,
          "Scenario B: bit-exact post-mutation ethic weights after cross-colony OnAction invalidation");
    check(st_b.stage2_occ_invalidated_colonies >= 3u && st_b.ethic_occ_invalidations >= 3u,
          "Scenario B: OCC fingerprint detected mid-Stage-2 country modifier & target colony pop-group mutations");
    check(st_b.verify_checks > 50u && st_b.verify_mismatches == 0u,
          "Scenario B: MTS_S7_MONTHLY_VERIFY=1 executed >50 live checks with 0 mismatches");

    // ------------------------------------------------------------------------
    // Scenario C: Shadow Verifier Corruption Detection & Self-Healing Fallback
    //             + JSON Telemetry & Pass-Through Default-Off Check
    // ------------------------------------------------------------------------
    uint8_t* test_pg = fast_b.pop_groups[0].data();
    // Populate clean entry, then corrupt its total_weight
    {
        struct RawArr { void* vt; int64_t* data; int32_t cap; int32_t sz; } arr{};
        int64_t tot = 0;
        test_invoke_calc_pop_ethic_weights(test_pg, &arr, &tot, 1u);
        std::free(arr.data);
    }
    check(test_corrupt_cached_ethic_entry(test_pg, 1u, 999999999LL), "injected synthetic corrupted cache entry");

    {
        struct RawArr { void* vt; int64_t* data; int32_t cap; int32_t sz; } fast_out{}, ref_out{};
        int64_t fast_tot = 0;
        int64_t ref_tot  = 0;
        test_invoke_calc_pop_ethic_weights(test_pg, &fast_out, &fast_tot, 1u);
        mock_orig_calc_ethic_weights(test_pg, &ref_out, &ref_tot, 1u);

        const S7ColonyStatsSnapshot st_c1 = get_s7m_colony_stats();
        check(st_c1.verify_mismatches == 1u, "shadow verifier detected injected cache mismatch");
        check(fast_tot == ref_tot && fast_out.sz == ref_out.sz &&
              std::memcmp(fast_out.data, ref_out.data, static_cast<size_t>(ref_out.sz) * sizeof(int64_t)) == 0,
              "shadow verifier healed caller output bit-for-bit to orig_0x007492a0");

        // Next call must hit the self-healed cache entry with 0 additional mismatches!
        fast_out.sz = 0;
        test_invoke_calc_pop_ethic_weights(test_pg, &fast_out, &fast_tot, 1u);
        const S7ColonyStatsSnapshot st_c2 = get_s7m_colony_stats();
        check(st_c2.verify_mismatches == 1u && fast_tot == ref_tot,
              "self-healed OCC cache entry passes subsequent shadow verification with 0 new mismatches");

        std::free(fast_out.data);
        std::free(ref_out.data);
    }

    char json_buf[2048] = {};
    size_t json_pos = 0;
    append_s7m_colony_json(json_buf, sizeof(json_buf), &json_pos);
    check(json_pos > 64u && std::strstr(json_buf, "\"stage1_parallel_batches\"") != nullptr &&
          std::strstr(json_buf, "\"ethic_occ_invalidations\"") != nullptr,
          "append_s7m_colony_json emits structured telemetry JSON");

    // Clean shutdown + zero-hook pass-through check when MTS_OPT_S7_MONTHLY=0
    configure_s7m_colony_test_env(nullptr);
    shutdown_s7m_colony(false);
    g_active_world = nullptr;

    SetEnvironmentVariableW(L"MTS_OPT_S7_MONTHLY", L"0");
    SetEnvironmentVariableW(L"MTS_OPT_S7_MONTHLY_COLONY", nullptr);
    SetEnvironmentVariableW(L"MTS_OPT_S7M_COLONY", nullptr);
    mts::MtContext empty_ctx{};
    const mts::OptModuleResult off_res = init_s7m_colony(empty_ctx);
    check(!off_res.enabled && !off_res.installed && off_res.hooks_ok == 0u,
          "init_s7m_colony installs 0 hooks when MTS_OPT_S7_MONTHLY=0");
    SetEnvironmentVariableW(L"MTS_OPT_S7_MONTHLY", nullptr);
}

// ============================================================================
// 6. Phase 2C PdxRefDatabaseView<T, Layout> Contracts, PAGE_NOACCESS Proofs,
//    and Real Stage-1 / Ethic Pool Boundaries (capacity, max_id, try_resolve)
// ============================================================================
extern "C" ULONG _tls_index;

class ScopedVirtualAlloc {
public:
    explicit ScopedVirtualAlloc(void* ptr = nullptr, bool* out_freed = nullptr) noexcept
        : ptr_(static_cast<uint8_t*>(ptr)), out_freed_(out_freed) {}

    ~ScopedVirtualAlloc() noexcept {
        reset();
    }

    ScopedVirtualAlloc(const ScopedVirtualAlloc&)            = delete;
    ScopedVirtualAlloc& operator=(const ScopedVirtualAlloc&) = delete;

    uint8_t* get() const noexcept { return ptr_; }
    explicit operator bool() const noexcept { return ptr_ != nullptr; }

    void reset() noexcept {
        if (ptr_ != nullptr) {
            const BOOL ok = VirtualFree(ptr_, 0, MEM_RELEASE);
            if (out_freed_ != nullptr) {
                *out_freed_ = (ok != FALSE);
            }
            ptr_ = nullptr;
        }
    }

private:
    uint8_t* ptr_       = nullptr;
    bool*    out_freed_ = nullptr;
};

enum class MockPeTlsInstallMode : uint8_t {
    kNormal = 0,
    kForceFailNullTebArray,
    kForceFailTlsIndexOutOfRange,
};

class ScopedMockPeTlsSlotForColonyTest {
public:
    explicit ScopedMockPeTlsSlotForColonyTest(
        uint8_t*             mock_pe,
        uint32_t             pe_tls_rva,
        MockPeTlsInstallMode mode = MockPeTlsInstallMode::kNormal)
        : tls_block_(0x11000u, 0u)
    {
        void** const real_teb_arr = reinterpret_cast<void**>(__readgsqword(0x58));
        orig_arr_ = (mode == MockPeTlsInstallMode::kForceFailNullTebArray) ? nullptr : real_teb_arr;
        const ULONG eff_tls_index =
            (mode == MockPeTlsInstallMode::kForceFailTlsIndexOutOfRange) ? 64u : _tls_index;

        if (mock_pe != nullptr && orig_arr_ != nullptr && eff_tls_index < 6u) {
            for (ULONG i = 0; i <= eff_tls_index; ++i) {
                custom_arr_[i] = orig_arr_[i];
            }
            slot_idx_              = static_cast<uint32_t>(eff_tls_index + 1u);
            custom_arr_[slot_idx_] = tls_block_.data();
            *reinterpret_cast<uint32_t*>(mock_pe + pe_tls_rva) = slot_idx_;
            __writegsqword(0x58, reinterpret_cast<uintptr_t>(custom_arr_));
            installed_ = true;
        }
    }

    ~ScopedMockPeTlsSlotForColonyTest() noexcept {
        if (installed_) {
            __writegsqword(0x58, reinterpret_cast<uintptr_t>(orig_arr_));
        }
    }

    bool installed() const noexcept { return installed_; }
    uint8_t* tls_block_data() noexcept { return tls_block_.data(); }
    const uint8_t* tls_block_data() const noexcept { return tls_block_.data(); }

    ScopedMockPeTlsSlotForColonyTest(const ScopedMockPeTlsSlotForColonyTest&)            = delete;
    ScopedMockPeTlsSlotForColonyTest& operator=(const ScopedMockPeTlsSlotForColonyTest&) = delete;

private:
    void**               orig_arr_      = nullptr;
    void*                custom_arr_[8] = {};
    std::vector<uint8_t> tls_block_;
    uint32_t             slot_idx_      = 1u;
    bool                 installed_     = false;
};

using ScopedMockExePeTls = ScopedMockPeTlsSlotForColonyTest;

struct MockS7NativeOpinionCache {
    uint32_t dim;
    uint32_t pad;
    int32_t* matrix;
};

const uint8_t* g_p2c_s7_tls_block_ptr       = nullptr;
uint32_t       g_p2c_s7_observed_cache_dim  = 0u;
uint32_t       g_p2c_s7_probe_calls         = 0u;

void* __fastcall mock_p2c_coord_to_planet_with_tls_probe(void* coord_ptr) {
    ++g_p2c_s7_probe_calls;
    if (g_p2c_s7_tls_block_ptr) {
        const auto* cache = *reinterpret_cast<const MockS7NativeOpinionCache* const*>(
            g_p2c_s7_tls_block_ptr + mts::s7m::colony_rva::kPeTlsOpinionCachePtrOff);
        if (cache != nullptr) {
            g_p2c_s7_observed_cache_dim = cache->dim;
        }
    }
    return SyntheticWorld::fn_coord_to_planet(coord_ptr);
}

struct ScopedColonyPhase2cReset {
    ScopedColonyPhase2cReset() noexcept = default;
    ~ScopedColonyPhase2cReset() noexcept {
        g_p2c_s7_tls_block_ptr = nullptr;
        mts::s7m::configure_s7m_colony_test_env(nullptr);
        mts::s7m::shutdown_s7m_colony(false);
        g_active_world = nullptr;
    }
    ScopedColonyPhase2cReset(const ScopedColonyPhase2cReset&)            = delete;
    ScopedColonyPhase2cReset& operator=(const ScopedColonyPhase2cReset&) = delete;
};

void run_phase2c_stage1_pe_tls_test(
    MockPeTlsInstallMode tls_mode          = MockPeTlsInstallMode::kNormal,
    bool*                out_body_entered  = nullptr,
    uintptr_t*           out_alloc_addr    = nullptr,
    bool*                out_virtual_freed = nullptr)
{
    using namespace mts::s7m;
    using HeaderLayout = ::mts::sdk::gen::win64_v462_9281::CPdxRefDatabaseHeaderLayout;

    if (out_body_entered)  *out_body_entered  = false;
    if (out_alloc_addr)    *out_alloc_addr    = 0u;
    if (out_virtual_freed) *out_virtual_freed = false;

    constexpr size_t kMockPeSpan = 0x03500000u;
    ScopedVirtualAlloc mock_pe_alloc(
        VirtualAlloc(nullptr, kMockPeSpan, MEM_RESERVE, PAGE_NOACCESS),
        out_virtual_freed);
    uint8_t* const mock_pe = mock_pe_alloc.get();
    check(mock_pe != nullptr, "Phase 2C: reserved sparse mock PE image for Stage-1 TLS country_dim probe");
    if (!mock_pe) {
        return;
    }
    if (out_alloc_addr) {
        *out_alloc_addr = reinterpret_cast<uintptr_t>(mock_pe);
    }

    auto commit_rva = [&](uint32_t rva) -> bool {
        const uintptr_t page = (reinterpret_cast<uintptr_t>(mock_pe) + rva) & ~uintptr_t{0xFFFu};
        return VirtualAlloc(reinterpret_cast<void*>(page), 0x2000u, MEM_COMMIT, PAGE_READWRITE) != nullptr;
    };
    const bool pe_ok = commit_rva(colony_rva::kPeTlsIndex) && commit_rva(colony_rva::kGlobalAiOpinionCache);
    check(pe_ok, "Phase 2C: committed mock kPeTlsIndex & kGlobalAiOpinionCache pages");
    if (!pe_ok) {
        return;
    }

    ScopedMockExePeTls tls_guard(mock_pe, colony_rva::kPeTlsIndex, tls_mode);
    check(tls_guard.installed(), "Phase 2C: installed temporary mock PE TLS slot for S7ScopedWorkerTlsGuard");
    if (!tls_guard.installed()) {
        return;
    }

    // Declared after mock_pe_alloc and tls_guard so teardown resets s7m_colony before releasing TLS/virtual memory.
    ScopedColonyPhase2cReset reset_guard;
    if (out_body_entered) {
        *out_body_entered = true;
    }
    g_p2c_s7_tls_block_ptr = tls_guard.tls_block_data();

    auto probe_stage1_for_pool_hdr = [&](uint32_t col_cap_override, int32_t max_cid_override, bool null_cntry_pool,
                                         uint64_t* out_inspected) -> uint32_t {
        SyntheticWorld w;
        build_synthetic_world(w, false);
        std::memcpy(
            w.colony_pool.data() + HeaderLayout::kCapacityOffset.bytes(),
            &col_cap_override,
            sizeof(col_cap_override));
        std::memcpy(
            w.country_pool.data() + HeaderLayout::kMaxIdOffset.bytes(),
            &max_cid_override,
            sizeof(max_cid_override));
        g_active_world = &w;

        S7ColonyTestEnv env = make_test_env(w, 1u, 0u); // 1 thread -> stage1_worker_fn runs inline on current thread
        if (null_cntry_pool) {
            env.country_pool_ptr = nullptr;
        }
        env.fn_planet_get_coord = &mock_p2c_coord_to_planet_with_tls_probe;
        env.mock_exe_base       = reinterpret_cast<uintptr_t>(mock_pe);
        configure_s7m_colony_test_env(&env);

        g_p2c_s7_observed_cache_dim = 0u;
        const uint32_t date_ticks = 240000u;
        test_invoke_colony_mgr_monthly(w.colony_mgr.data(), &date_ticks, w.rand_arr_1000);
        if (out_inspected) {
            *out_inspected = get_s7m_colony_stats().stage1_colonies_inspected;
        }
        configure_s7m_colony_test_env(nullptr);
        g_active_world = nullptr;
        return g_p2c_s7_observed_cache_dim;
    };

    // col_pool_view.capacity() guard rails: 0 and (1u << 20) + 1 skip Stage 1 cleanly
    uint64_t inspected_0 = 999u, inspected_big = 999u, inspected_ok = 0u;
    probe_stage1_for_pool_hdr(0u, 9, false, &inspected_0);
    probe_stage1_for_pool_hdr((1u << 20) + 1u, 9, false, &inspected_big);
    const uint32_t dim_9 = probe_stage1_for_pool_hdr(128u, 9, false, &inspected_ok);
    check(inspected_0 == 0u && inspected_big == 0u && inspected_ok == 48u && dim_9 == 10u,
          "Phase 2C: Stage-1 col_pool_view.capacity() enforces [1, 1<<20] bounds and max_cid==9 sets country_dim==10");

    // cntry_pool_view.max_id() signed boundaries:
    //   -1 -> default 128; 0 -> 1; 510 -> 511; 511 -> default 128; 32767 -> 128; 32768 -> 128
    check(probe_stage1_for_pool_hdr(128u, -1,    false, nullptr) == 128u &&
          probe_stage1_for_pool_hdr(128u, 0,     false, nullptr) == 1u   &&
          probe_stage1_for_pool_hdr(128u, 510,   false, nullptr) == 511u &&
          probe_stage1_for_pool_hdr(128u, 511,   false, nullptr) == 128u &&
          probe_stage1_for_pool_hdr(128u, 32767, false, nullptr) == 128u &&
          probe_stage1_for_pool_hdr(128u, 32768, false, nullptr) == 128u,
          "Phase 2C: Stage-1 cntry_pool_view.max_id() signed boundaries (-1->128, 0->1, 510->511, 511->128, 32767->128, 32768->128) exact");

    uint64_t inspected_null_cntry = 0u;
    const uint32_t dim_null_cntry = probe_stage1_for_pool_hdr(128u, 9, true, &inspected_null_cntry);
    check(inspected_null_cntry == 48u && dim_null_cntry == 0u,
          "Phase 2C: Stage-1 null country_pool safely skips max_id() dereference and aborts OCC prewarm cleanly");
}

void test_phase2c_stage1_mock_pe_tls_install_failure_abort() {
    using namespace mts::s7m;

    void** const orig_teb_arr = reinterpret_cast<void**>(__readgsqword(0x58));
    const ULONG  snap_count   = (orig_teb_arr != nullptr && _tls_index < 8u) ? (_tls_index + 1u) : 0u;
    void*        saved_slots[8] = {};
    for (ULONG i = 0; i < snap_count; ++i) {
        saved_slots[i] = orig_teb_arr[i];
    }

    const MockPeTlsInstallMode kFailureModes[2] = {
        MockPeTlsInstallMode::kForceFailTlsIndexOutOfRange,
        MockPeTlsInstallMode::kForceFailNullTebArray,
    };

    for (size_t m = 0; m < 2u; ++m) {
        configure_s7m_colony_test_env(nullptr);
        shutdown_s7m_colony(false);
        g_active_world              = nullptr;
        g_p2c_s7_tls_block_ptr      = nullptr;
        g_p2c_s7_observed_cache_dim = 0u;
        g_p2c_s7_probe_calls        = 0u;

        bool      body_entered  = false;
        uintptr_t alloc_addr    = 0u;
        bool      virtual_freed = false;
        int       sandbox_pass  = 0;
        int       sandbox_fail  = 0;
        bool      has_fail_tag  = false;
        {
            ScopedCheckSandbox sandbox;
            run_phase2c_stage1_pe_tls_test(kFailureModes[m], &body_entered, &alloc_addr, &virtual_freed);
            sandbox_pass = sandbox.local_pass;
            sandbox_fail = sandbox.local_fail;
            has_fail_tag = (std::strstr(sandbox.fail_log, "[FAIL]") != nullptr);
        }

        MEMORY_BASIC_INFORMATION mbi{};
        const SIZE_T vq = (alloc_addr != 0u)
            ? VirtualQuery(reinterpret_cast<const void*>(alloc_addr), &mbi, sizeof(mbi))
            : 0u;

        void** const cur_teb_arr = reinterpret_cast<void**>(__readgsqword(0x58));
        bool teb_intact = (cur_teb_arr == orig_teb_arr);
        for (ULONG i = 0; teb_intact && i < snap_count; ++i) {
            if (cur_teb_arr[i] != saved_slots[i]) {
                teb_intact = false;
            }
        }

        check(sandbox_fail == 1 && sandbox_pass == 2 && has_fail_tag,
              "Phase 2C: Stage-1 mock PE TLS failure self-test increments failure counter by 1 and logs [FAIL]");
        check(!body_entered && g_p2c_s7_tls_block_ptr == nullptr &&
              g_p2c_s7_probe_calls == 0u && !get_s7m_colony_stats().enabled,
              "Phase 2C: Stage-1 mock PE TLS failure self-test aborts immediately before configure_s7m_colony_test_env or production entry");
        check(alloc_addr != 0u && virtual_freed && vq != 0u && mbi.State == MEM_FREE && teb_intact,
              "Phase 2C: Stage-1 mock PE TLS failure self-test releases VirtualAlloc pages cleanly and keeps real TEB TLS array 100% intact");
    }
}

void test_phase2c_ref_database_view_and_colony_pools() {
    using namespace mts::s7m;
    namespace v462 = ::mts::sdk::gen::win64_v462_9281;

    using HeaderLayout   = v462::CPdxRefDatabaseHeaderLayout;
    using SlotLayout     = v462::CPdxRefDatabaseSlotLayout;
    using ColonyRef      = ::mts::sdk::PdxRef<::mts::sdk::CColony>;
    using PopGroupRef    = ::mts::sdk::PdxRef<::mts::sdk::CPopGroup>;
    using CountryRef     = ::mts::sdk::PdxRef<::mts::sdk::CCountry>;
    using ColonyDbLay    = ::mts::sdk::PdxRefDatabaseLayout<HeaderLayout, SlotLayout, v462::CColonyLayout>;
    using PopGroupDbLay  = ::mts::sdk::PdxRefDatabaseLayout<HeaderLayout, SlotLayout, v462::CPopGroupLayout>;
    using CountryDbLay   = ::mts::sdk::PdxRefDatabaseLayout<HeaderLayout, SlotLayout, v462::CCountryLayout>;
    using ColonyDbView   = ::mts::sdk::PdxRefDatabaseView<::mts::sdk::CColony, ColonyDbLay>;
    using PopGroupDbView = ::mts::sdk::PdxRefDatabaseView<::mts::sdk::CPopGroup, PopGroupDbLay>;
    using CountryDbView  = ::mts::sdk::PdxRefDatabaseView<::mts::sdk::CCountry, CountryDbLay>;
    using HeaderOnlyView = ::mts::sdk::PdxRefDatabaseView<::mts::sdk::CColony, HeaderLayout>;

    static_assert(sizeof(ColonyRef) == 4u && sizeof(PopGroupRef) == 4u && sizeof(CountryRef) == 4u);
    static_assert(!std::is_convertible_v<ColonyRef, PopGroupRef> && !std::is_convertible_v<ColonyRef, CountryRef>);
    static_assert(!HeaderLayout::kHasKnownExactSize && SlotLayout::kKnownExactSize == 16u);

    // ------------------------------------------------------------------------
    // 6A: Side-by-side PdxRefDatabaseView contract matrix & PAGE_NOACCESS proofs
    // ------------------------------------------------------------------------
    ScopedVirtualAlloc noaccess_alloc(
        VirtualAlloc(nullptr, 0x1000u, MEM_RESERVE, PAGE_NOACCESS));
    uint8_t* const noaccess_page = noaccess_alloc.get();
    check(noaccess_page != nullptr, "Phase 2C: allocated PAGE_NOACCESS page for hardware short-circuit verification");
    if (!noaccess_page) return;

    alignas(16) uint8_t readable_sentinel[64] = {};
    alignas(16) uint8_t col_0[64]             = {};
    alignas(16) uint8_t col_5_v1[64]          = {};
    alignas(16) uint8_t col_5_v2[64]          = {};
    alignas(16) uint8_t col_msb[64]           = {};
    *reinterpret_cast<uint32_t*>(col_0    + kFixtureColonyHandleOff) = 0x00000000u;
    *reinterpret_cast<uint32_t*>(col_5_v1 + kFixtureColonyHandleOff) = 0x01000005u;
    *reinterpret_cast<uint32_t*>(col_5_v2 + kFixtureColonyHandleOff) = 0x02000005u;
    *reinterpret_cast<uint32_t*>(col_msb  + kFixtureColonyHandleOff) = 0x80000005u;

    auto make_pool_buf = [](const SyntheticWorld::PoolSlot* slots, uint32_t cap, int32_t max_id) {
        std::vector<uint8_t> buf(0x40u, 0u);
        std::memcpy(buf.data() + HeaderLayout::kSlotsOffset.bytes(), &slots, sizeof(slots));
        std::memcpy(buf.data() + HeaderLayout::kCapacityOffset.bytes(), &cap, sizeof(cap));
        std::memcpy(buf.data() + HeaderLayout::kMaxIdOffset.bytes(), &max_id, sizeof(max_id));
        return buf;
    };

    // Null pool, null slots, cap == 0 with PAGE_NOACCESS slots, unsigned capacity vs signed max_id
    {
        const auto null_v = ColonyDbView::from_raw(nullptr);
        check(null_v.is_null() && !static_cast<bool>(null_v) &&
              null_v.try_resolve(ColonyRef::from_raw(0x01000005u), readable_sentinel) == nullptr &&
              null_v.resolve_or_null_object(ColonyRef::from_raw(0x01000005u), readable_sentinel) == readable_sentinel &&
              null_v.resolve_or_null_object(ColonyRef::from_raw(0x01000005u), nullptr) == nullptr,
              "Phase 2C: null pool preserves try_resolve(nullptr) vs resolve_or_null_object(sentinel/nullptr)");

        const auto null_slots_buf = make_pool_buf(nullptr, 16u, 5);
        const auto ns_v = ColonyDbView::from_raw(null_slots_buf.data());
        check(ns_v.try_resolve(ColonyRef::from_raw(0x00000000u), readable_sentinel) == nullptr &&
              ns_v.resolve_or_null_object(ColonyRef::from_raw(0x00000000u), readable_sentinel) == readable_sentinel,
              "Phase 2C: null slots pointer rejected safely");

        const auto zcap_buf = make_pool_buf(reinterpret_cast<const SyntheticWorld::PoolSlot*>(noaccess_page), 0u, -1);
        const auto zcap_v   = ColonyDbView::from_raw(zcap_buf.data());
        check(zcap_v.capacity() == 0u && zcap_v.max_id() == -1 &&
              zcap_v.try_resolve(ColonyRef::from_raw(0x00000000u), readable_sentinel) == nullptr &&
              zcap_v.resolve_or_null_object(ColonyRef::from_raw(0x00000000u), readable_sentinel) == readable_sentinel,
              "Phase 2C: cap == 0 with PAGE_NOACCESS slots performs zero slot dereference");

        const auto hi_cap_buf = make_pool_buf(nullptr, 0x80000000u, -1);
        const auto hv = HeaderOnlyView::from_raw(hi_cap_buf.data());
        check(hv.capacity() == 0x80000000u && hv.max_id() == -1,
              "Phase 2C: bare HeaderLayout view preserves unsigned uint32_t capacity (0x80000000u) and signed int32_t max_id (-1)");
    }

    // PAGE_NOACCESS short-circuit contrast (0xFFFFFFFFu on PAGE_NOACCESS pool & non-null sentinel on PAGE_NOACCESS page)
    {
        const auto noaccess_pool_v = ColonyDbView::from_raw(noaccess_page);
        check(noaccess_pool_v.try_resolve(ColonyRef::from_raw(0xFFFFFFFFu), readable_sentinel) == nullptr,
              "Phase 2C: try_resolve(0xFFFFFFFFu) short-circuits BEFORE reading PAGE_NOACCESS pool base");

        std::vector<SyntheticWorld::PoolSlot> slots(8u);
        slots[0].ptr = col_0;
        slots[2].ptr = noaccess_page;     // PAGE_NOACCESS sentinel!
        slots[3].ptr = readable_sentinel; // readable zeroed sentinel
        slots[5].ptr = col_5_v1;
        const auto pool_buf = make_pool_buf(slots.data(), 8u, 5);
        const auto view     = ColonyDbView::from_raw(pool_buf.data());

        check(view.try_resolve(ColonyRef::from_raw(0x01000002u), noaccess_page) == nullptr,
              "Phase 2C: try_resolve(h, sentinel) short-circuits when slot.object == PAGE_NOACCESS sentinel without reading handle");
        check(view.resolve_or_null_object(ColonyRef::from_raw(0x01000003u), readable_sentinel) == readable_sentinel &&
              view.resolve_or_null_object(ColonyRef::from_raw(0x01000003u), nullptr) == nullptr &&
              view.try_resolve(ColonyRef::from_raw(0x00000003u), readable_sentinel) == nullptr,
              "Phase 2C: sentinel contrast between try_resolve and resolve_or_null_object verified");

        // OOB low-24 (idx == cap, idx > cap, 0x00FFFFFF), empty slot, exact 32-bit match, high-byte mismatch, slot reuse
        check(view.try_resolve(ColonyRef::from_raw(0x01000008u), readable_sentinel) == nullptr &&
              view.try_resolve(ColonyRef::from_raw(0x01000020u), readable_sentinel) == nullptr &&
              view.try_resolve(ColonyRef::from_raw(0x00FFFFFFu), readable_sentinel) == nullptr &&
              view.try_resolve(ColonyRef::from_raw(0x01000004u), readable_sentinel) == nullptr,
              "Phase 2C: OOB low-24-bit indices and empty nullptr slot rejected");

        check(view.try_resolve(ColonyRef::from_raw(0x00000000u), readable_sentinel) == col_0 &&
              view.try_resolve(ColonyRef::from_raw(0x01000005u), readable_sentinel) == col_5_v1 &&
              view.try_resolve(ColonyRef::from_raw(0x02000005u), readable_sentinel) == nullptr,
              "Phase 2C: exact 32-bit handle match (0x00000000, 0x01000005) and high-byte mismatch rejection");

        slots[5].ptr = col_msb;
        check(view.try_resolve(ColonyRef::from_raw(0x80000005u), readable_sentinel) == col_msb &&
              view.try_resolve(ColonyRef::from_raw(0x01000005u), readable_sentinel) == nullptr,
              "Phase 2C: MSB-set handle 0x80000005 resolves verbatim");

        slots[5].ptr = col_5_v2;
        check(view.try_resolve(ColonyRef::from_raw(0x01000005u), readable_sentinel) == nullptr &&
              view.try_resolve(ColonyRef::from_raw(0x02000005u), readable_sentinel) == col_5_v2,
              "Phase 2C: slot reuse invalidates stale handle 0x01000005 and resolves new handle 0x02000005");
    }

    // Verify PopGroupDbView & CountryDbView offsets (+0x10 and +0x20) directly too
    {
        alignas(16) uint8_t pg_obj[64] = {};
        alignas(16) uint8_t cn_obj[64] = {};
        *reinterpret_cast<uint32_t*>(pg_obj + colony_rva::kPopGroupHandleOff) = 0x03000001u;
        *reinterpret_cast<uint32_t*>(cn_obj + colony_rva::kCountryHandleOff)  = 0x04000001u;
        SyntheticWorld::PoolSlot pg_slots[2] = { {}, { 0u, pg_obj } };
        SyntheticWorld::PoolSlot cn_slots[2] = { {}, { 0u, cn_obj } };
        const auto pg_pool_b = make_pool_buf(pg_slots, 2u, 1);
        const auto cn_pool_b = make_pool_buf(cn_slots, 2u, 1);
        check(PopGroupDbView::from_raw(pg_pool_b.data()).try_resolve(PopGroupRef::from_raw(0x03000001u), nullptr) == pg_obj &&
              CountryDbView::from_raw(cn_pool_b.data()).try_resolve(CountryRef::from_raw(0x04000001u), nullptr) == cn_obj,
              "Phase 2C: PopGroup (+0x10) and Country (+0x20) layout views resolve exact handles");
    }

    noaccess_alloc.reset();

    // ------------------------------------------------------------------------
    // 6B-neg: Isolated negative self-test proving mock PE TLS install failure logs [FAIL],
    //         increments failure count, releases VirtualAlloc pages, never touches real thread TLS
    //         or production entrypoints, and leaves subsequent normal tests clean
    // ------------------------------------------------------------------------
    test_phase2c_stage1_mock_pe_tls_install_failure_abort();

    // ------------------------------------------------------------------------
    // 6B: Production run_stage1_parallel_precompute & detour_calc_pop_ethic_weights
    //     boundaries: col_pool.capacity(), cntry_pool.max_id() (-1, 0, 9, 510, 511, 32767, 32768),
    //     stale handle / destruction invalidation, and pool swap re-fetch
    // ------------------------------------------------------------------------
    bool normal_stage1_entered = false;
    run_phase2c_stage1_pe_tls_test(MockPeTlsInstallMode::kNormal, &normal_stage1_entered);
    check(normal_stage1_entered,
          "Phase 2C: Stage-1 normal PE TLS test executes and passes cleanly after isolated failure-abort self-test");

    // Colony destruction / slot reuse invalidation & pool swap re-fetch on detour_calc_pop_ethic_weights
    {
        SyntheticWorld w;
        build_synthetic_world(w, false);
        g_active_world = &w;
        ScopedColonyPhase2cReset ethic_reset_guard;
        S7ColonyTestEnv env = make_test_env(w, 2u, 0u);
        configure_s7m_colony_test_env(&env);

        uint8_t* pg0 = w.pop_groups[0].data();
        struct RawArr { void* vt; int64_t* data; int32_t cap; int32_t sz; } out1{}, out2{};
        int64_t tot1 = 0, tot2 = 0;
        test_invoke_calc_pop_ethic_weights(pg0, &out1, &tot1, 1u);
        const uint64_t fb_before = get_s7m_colony_stats().ethic_fallbacks;
        check(tot1 > 0 && fb_before == 0u, "Phase 2C: live colony handle resolves cleanly in detour_calc_pop_ethic_weights");

        // Recycle colony 0's slot (slot 0: 0x02000000 -> 0x05000000) without updating pg0->colony_handle -> must invalidate and fallback!
        *reinterpret_cast<uint32_t*>(w.colonies[0].data() + kFixtureColonyHandleOff) = 0x05000000u;
        test_invoke_calc_pop_ethic_weights(pg0, &out2, &tot2, 1u);
        const uint64_t fb_after = get_s7m_colony_stats().ethic_fallbacks;
        check(fb_after == fb_before + 1u,
              "Phase 2C: colony slot generation bump invalidates pg->colony_handle and triggers clean fallback");

        std::free(out1.data);
        std::free(out2.data);
    }
}

// ============================================================================
// 7. Phase 3A: ColonyConstView Read-Only Contract, Boundaries, Cap-64 & Trace
// ============================================================================
struct P3aColonyAccessEvent {
    char     op;
    uint32_t offset;

    bool operator==(const P3aColonyAccessEvent& rhs) const noexcept {
        return op == rhs.op && offset == rhs.offset;
    }
};

static DWORD                             g_p3a_trace_tid    = 0;
static uintptr_t                         g_p3a_col_page     = 0;
static uintptr_t                         g_p3a_col_base     = 0;
static bool                              g_p3a_trace_active = false;
static bool                              g_p3a_rearm_guard  = false;
static std::vector<P3aColonyAccessEvent> g_p3a_col_trace;

static LONG CALLBACK p3a_colony_guard_veh(PEXCEPTION_POINTERS ep) {
    if (!g_p3a_trace_active || GetCurrentThreadId() != g_p3a_trace_tid) {
        return EXCEPTION_CONTINUE_SEARCH;
    }
    const DWORD code = ep->ExceptionRecord->ExceptionCode;
    if (code == STATUS_GUARD_PAGE_VIOLATION) {
        const ULONG_PTR is_write   = ep->ExceptionRecord->ExceptionInformation[0];
        const uintptr_t addr       = static_cast<uintptr_t>(ep->ExceptionRecord->ExceptionInformation[1]);
        const uintptr_t fault_page = addr & ~static_cast<uintptr_t>(0xFFFu);
        if (fault_page != g_p3a_col_page) {
            return EXCEPTION_CONTINUE_SEARCH;
        }
        if (addr >= g_p3a_col_base + 0x20u && addr < g_p3a_col_base + 0x30u) {
            g_p3a_col_trace.push_back(
                { is_write ? 'W' : 'R', static_cast<uint32_t>(addr - g_p3a_col_base) });
        }
        g_p3a_rearm_guard = true;
        ep->ContextRecord->EFlags |= 0x100u; // x64 TF single-step to re-arm PAGE_GUARD
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    if (code == STATUS_SINGLE_STEP && g_p3a_rearm_guard) {
        g_p3a_rearm_guard = false;
        DWORD old_prot = 0;
        VirtualProtect(reinterpret_cast<void*>(g_p3a_col_page), 0x1000u,
                       PAGE_READWRITE | PAGE_GUARD, &old_prot);
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

class ScopedVehHandler {
public:
    explicit ScopedVehHandler(PVECTORED_EXCEPTION_HANDLER fn) noexcept
        : handle_(AddVectoredExceptionHandler(1, fn)) {}
    ~ScopedVehHandler() noexcept {
        if (handle_) {
            RemoveVectoredExceptionHandler(handle_);
        }
    }
    bool valid() const noexcept { return handle_ != nullptr; }

    ScopedVehHandler(const ScopedVehHandler&)            = delete;
    ScopedVehHandler& operator=(const ScopedVehHandler&) = delete;

private:
    PVOID handle_ = nullptr;
};

static uint8_t*             g_p3a_single_col   = nullptr;
static uint8_t*             g_p3a_single_scr   = nullptr;
static std::vector<uint32_t> g_p3a_prewarm_order;
static uint32_t             g_p3a_last_species = 0xFFFFFFFFu;
static uint32_t             g_p3a_ethic_fb_cnt = 0u;

static void __fastcall p3a_orig_colony_serial_noop(void*, void*, const uint32_t*) {}

static void __fastcall p3a_orig_colony_mgr_single_serial(void*, const uint32_t*, const uint32_t* rand_arr) {
    mts::s7m::test_invoke_colony_monthly_serial(g_p3a_single_col, g_p3a_single_scr, rand_arr);
}

static void __fastcall p3a_orig_calc_ethic_noop(void*, void*, int64_t*, uint8_t) {
    ++g_p3a_ethic_fb_cnt;
}

static int64_t* __fastcall p3a_ethic_pop_attr_record(void*, int64_t* out_val, void* pg_raw, uint32_t) {
    const uint32_t sp = *reinterpret_cast<const uint32_t*>(
        static_cast<const uint8_t*>(pg_raw) + mts::s7m::colony_rva::kPopGroupSpeciesHandleOff);
    if (sp != g_p3a_last_species) {
        g_p3a_last_species = sp;
        g_p3a_prewarm_order.push_back(sp);
    }
    *out_val = 100000LL;
    return out_val;
}

void test_phase3a_colony_pop_groups_view() {
    using namespace mts::s7m;
    namespace v462 = ::mts::sdk::gen::win64_v462_9281;
    using ColonyLay  = v462::CColonyLayout;
    using ColonyView = ::mts::sdk::ColonyConstView<ColonyLay>;

    // 1. Compile-time read-only contract & trivial-copyability checks
    static_assert(ColonyLay::kPopGroupsDataCanRead && !ColonyLay::kPopGroupsDataCanWrite);
    static_assert(ColonyLay::kPopGroupsCountCanRead && !ColonyLay::kPopGroupsCountCanWrite);
    static_assert(!ColonyLay::kHasKnownExactSize && ColonyLay::kMinReadableSize == 48u);
    static_assert(std::is_same_v<decltype(std::declval<ColonyView>().pop_groups_count()), std::int32_t>);
    static_assert(std::is_same_v<decltype(std::declval<ColonyView>().pop_groups_data()), const std::uint32_t*>);
    static_assert(std::is_trivially_copyable_v<ColonyView>);

    // 2. Direct view null & boundary preservation (written via independent fixture offsets)
    {
        const ColonyView null_v = ColonyView::from_raw(nullptr);
        check(null_v.is_null() && !static_cast<bool>(null_v),
              "Phase 3A: ColonyConstView::from_raw(nullptr) is null and evaluates false");

        alignas(16) uint8_t raw_col[64];
        std::memset(raw_col, 0xA5, sizeof(raw_col));
        constexpr uint32_t kCapPoison = 0xDEADBEEFu;
        std::memcpy(raw_col + 0x28u, &kCapPoison, sizeof(kCapPoison));

        uint32_t dummy_handles[2] = { 0x03000001u, 0x03000003u };
        const int32_t kBounds[] = {
            std::numeric_limits<int32_t>::min(), -1, 0, 11, 12, 63, 64, 65
        };
        bool direct_ok = true;
        for (int32_t cnt : kBounds) {
            const uint32_t* const ptr = (cnt == 0) ? nullptr : dummy_handles;
            std::memcpy(raw_col + kFixtureColonyPopGroupsDataOff, &ptr, sizeof(ptr));
            std::memcpy(raw_col + kFixtureColonyPopGroupsCountOff, &cnt, sizeof(cnt));
            const ColonyView v = ColonyView::from_raw(raw_col);
            if (v.is_null() || !static_cast<bool>(v) ||
                v.pop_groups_count() != cnt || v.pop_groups_data() != ptr) {
                direct_ok = false;
            }
        }
        check(direct_ok,
              "Phase 3A: ColonyConstView preserves INT32_MIN/-1/0/11/12/63/64/65 and null/non-null data pointer verbatim");
        if (!direct_ok) return;
    }

    // 3. Dedicated page-guarded colony for hardware load-order & zero-+0x28 tracing
    ScopedVirtualAlloc col_alloc(
        VirtualAlloc(nullptr, 0x2000u, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE));
    uint8_t* const col_buf = col_alloc.get();
    check(col_buf != nullptr, "Phase 3A: allocated dedicated 8 KiB guarded colony buffer");
    if (!col_buf) return;

    ScopedVehHandler veh_guard(&p3a_colony_guard_veh);
    check(veh_guard.valid(), "Phase 3A: registered PAGE_GUARD hardware load-order tracer");
    if (!veh_guard.valid()) return;

    g_p3a_trace_tid = GetCurrentThreadId();
    g_p3a_col_base  = reinterpret_cast<uintptr_t>(col_buf);
    g_p3a_col_page  = g_p3a_col_base & ~static_cast<uintptr_t>(0xFFFu);

    SyntheticWorld w;
    build_synthetic_world(w, false);
    g_active_world = &w;

    constexpr uint32_t kTracedColHandle = 0x02000000u;
    std::memset(col_buf, 0u, 0x1220u);
    *reinterpret_cast<const uintptr_t**>(col_buf + colony_rva::kColonyVtableSubObjOff) = w.vt_valid;
    *reinterpret_cast<uint32_t*>(col_buf + kFixtureColonyHandleOff) = kTracedColHandle;
    *reinterpret_cast<SyntheticWorld::MockPlanet**>(col_buf + colony_rva::kColonyCoordPtrOff) = &w.planets[0];
    *reinterpret_cast<int32_t*>(col_buf + colony_rva::kColonyBuildingsCountOff) = 3;
    *reinterpret_cast<int32_t*>(col_buf + colony_rva::kColonyDistrictsCountOff) = 5;
    *reinterpret_cast<int32_t*>(col_buf + colony_rva::kColonyModNodeIdOff)      = 42;
    constexpr uint32_t kCapPoison = 0xDEADBEEFu;
    std::memcpy(col_buf + 0x28u, &kCapPoison, sizeof(kCapPoison));

    w.colony_slots[0].ptr = col_buf;
    std::vector<uint32_t> single_mgr_handles = { kTracedColHandle };
    *reinterpret_cast<uint32_t**>(w.colony_mgr.data() + colony_rva::kColonyMgrDataOff) = single_mgr_handles.data();
    *reinterpret_cast<int32_t*>(w.colony_mgr.data() + colony_rva::kColonyMgrCountOff)  = 1;
    w.colony_scratch_cnt = 1;

    uint8_t* const scr0 = w.colony_scratch_flat.data();
    *reinterpret_cast<int32_t*>(scr0 + colony_rva::kScratchAssemblySpeciesOff) = 1;
    *reinterpret_cast<int32_t*>(scr0 + colony_rva::kScratchAssemblyCountOff)   = 1;

    g_p3a_single_col = col_buf;
    g_p3a_single_scr = scr0;

    // Sparse PopGroup pool with 65 handle entries:
    //   idx 0..63 contain valid unique PopGroups EXCEPT:
    //     idx 2:  0xFFFFFFFFu (invalid handle)
    //     idx 5:  0x03000999u (OOB low-24 index)
    //     idx 9:  empty pool slot (nullptr)
    //     idx 14: stale handle after slot reuse (generation mismatch)
    //   idx 63: valid unique PopGroup (must be prewarmed)
    //   idx 64: valid unique PopGroup (65th entry -> MUST NOT be prewarmed!)
    constexpr int32_t kTotalPgSlots = 65;
    std::vector<std::vector<uint8_t>> pg_storage(static_cast<size_t>(kTotalPgSlots));
    std::vector<SyntheticWorld::PoolSlot> pg_slots(160u);
    std::vector<uint32_t> pg_handles_65(static_cast<size_t>(kTotalPgSlots), 0xFFFFFFFFu);
    std::vector<uint32_t> expected_order_64;

    for (int32_t p = 0; p < kTotalPgSlots; ++p) {
        const uint32_t pool_idx = static_cast<uint32_t>(p * 2 + 1);
        const uint32_t handle   = 0x03000000u | pool_idx;
        const uint32_t species  = (p == 64) ? 9000u : static_cast<uint32_t>(500 + p);

        pg_storage[static_cast<size_t>(p)].assign(0x850u, 0u);
        uint8_t* pgb = pg_storage[static_cast<size_t>(p)].data();
        *reinterpret_cast<const uintptr_t**>(pgb + colony_rva::kPopGroupVtableSubObjOff) = w.vt_valid;
        *reinterpret_cast<uint32_t*>(pgb + colony_rva::kPopGroupHandleOff)        = handle;
        *reinterpret_cast<uint32_t*>(pgb + kFixturePopGroupColonyHandleOff)  = kTracedColHandle;
        *reinterpret_cast<uint32_t*>(pgb + colony_rva::kPopGroupSpeciesHandleOff) = species;
        *reinterpret_cast<uintptr_t*>(pgb + colony_rva::kPopGroupCategoryPtrOff)  = 0x1100u;
        *reinterpret_cast<uint16_t*>(pgb + colony_rva::kPopGroupFlagsOff)         = 0u;
        *reinterpret_cast<int32_t*>(pgb + colony_rva::kPopGroupPopAmountOff)      = 100;
        *reinterpret_cast<int64_t*>(pgb + colony_rva::kPopGroupHappinessOff)      = 60000LL;

        if (p == 2) {
            pg_handles_65[static_cast<size_t>(p)] = 0xFFFFFFFFu;
        } else if (p == 5) {
            pg_handles_65[static_cast<size_t>(p)] = 0x03000999u; // OOB
        } else if (p == 9) {
            pg_slots[pool_idx].ptr = nullptr; // empty slot
            pg_handles_65[static_cast<size_t>(p)] = handle;
        } else if (p == 14) {
            // Simulate slot reuse: stored object now carries generation 0x07 instead of 0x03
            *reinterpret_cast<uint32_t*>(pgb + colony_rva::kPopGroupHandleOff) = 0x07000000u | pool_idx;
            pg_slots[pool_idx].ptr = pgb;
            pg_handles_65[static_cast<size_t>(p)] = handle;
        } else {
            pg_slots[pool_idx].ptr = pgb;
            pg_handles_65[static_cast<size_t>(p)] = handle;
            if (p < 64) {
                expected_order_64.push_back(species);
            }
        }
    }
    {
        using HeaderLayout = v462::CPdxRefDatabaseHeaderLayout;
        SyntheticWorld::PoolSlot* const slots_p = pg_slots.data();
        const uint32_t cap_v   = static_cast<uint32_t>(pg_slots.size());
        const int32_t  max_v   = static_cast<int32_t>(pg_slots.size() - 1u);
        std::memcpy(w.pg_pool.data() + HeaderLayout::kSlotsOffset.bytes(), &slots_p, sizeof(slots_p));
        std::memcpy(w.pg_pool.data() + HeaderLayout::kCapacityOffset.bytes(), &cap_v, sizeof(cap_v));
        std::memcpy(w.pg_pool.data() + HeaderLayout::kMaxIdOffset.bytes(), &max_v, sizeof(max_v));
    }

    auto set_col_pg = [&](const uint32_t* data_ptr, int32_t cnt) {
        std::memcpy(col_buf + kFixtureColonyPopGroupsDataOff, &data_ptr, sizeof(data_ptr));
        std::memcpy(col_buf + kFixtureColonyPopGroupsCountOff, &cnt, sizeof(cnt));
    };

    auto run_traced = [&](auto&& fn) {
        g_p3a_col_trace.clear();
        g_p3a_rearm_guard  = false;
        g_p3a_trace_active = true;
        DWORD old_p = 0;
        VirtualProtect(reinterpret_cast<void*>(g_p3a_col_page), 0x1000u,
                       PAGE_READWRITE | PAGE_GUARD, &old_p);
        fn();
        g_p3a_trace_active = false;
        VirtualProtect(reinterpret_cast<void*>(g_p3a_col_page), 0x1000u,
                       PAGE_READWRITE, &old_p);
    };

    auto make_p3a_env = [&](bool allow_planet) -> S7ColonyTestEnv {
        S7ColonyTestEnv env = make_test_env(w, 1u, 0u);
        env.worker_threads          = 1u;
        env.orig_colony_mgr_monthly = &p3a_orig_colony_mgr_single_serial;
        env.orig_colony_serial      = &p3a_orig_colony_serial_noop;
        env.orig_calc_ethic_weights = &p3a_orig_calc_ethic_noop;
        env.fn_ethic_pop_attr       = &p3a_ethic_pop_attr_record;
        if (!allow_planet) {
            env.fn_planet_get_coord = nullptr;
        }
        return env;
    };

    const std::vector<P3aColonyAccessEvent> exp_count_only = { { 'R', 0x2cu } };
    const std::vector<P3aColonyAccessEvent> exp_cnt_then_data_once = {
        { 'R', 0x2cu }, { 'R', 0x20u }
    };
    const std::vector<P3aColonyAccessEvent> exp_cnt_then_data_x3 = {
        { 'R', 0x2cu }, { 'R', 0x20u },
        { 'R', 0x2cu }, { 'R', 0x20u },
        { 'R', 0x2cu }, { 'R', 0x20u },
    };

    // 3A. Direct ColonyConstView::pop_groups_count() trace proves exact [R:+0x2c] (zero +0x20/+0x28),
    //     and detour_calc_pop_ethic_weights (with fn_planet_get_coord == nullptr) never reads +0x20/+0x28.
    //     NOTE: Under configure_s7m_colony_test_env, g_s7c.test_mode is unconditionally true, so MSVC /O2
    //     legally sinks the pure pop_groups_count() load past `g_s7c.test_mode || g_s7c.enable_stage1`
    //     and emits `cmp dword ptr [rcx+44], 12; jge` only on the non-short-circuit branch.
    {
        const int32_t kBounds[] = {
            std::numeric_limits<int32_t>::min(), -1, 0, 11, 12, 63, 64, 65
        };
        bool count_view_trace_ok = true;
        bool ethic_short_circuit_ok = true;
        uint32_t fb_expected = 0u;
        for (int32_t cnt : kBounds) {
            set_col_pg((cnt == 0) ? nullptr : pg_handles_65.data(), cnt);

            int32_t observed_cnt = 0;
            run_traced([&]() {
                observed_cnt = ColonyView::from_raw(col_buf).pop_groups_count();
            });
            if (observed_cnt != cnt || g_p3a_col_trace != exp_count_only) {
                count_view_trace_ok = false;
            }

            ScopedColonyPhase2cReset reset_guard;
            g_p3a_ethic_fb_cnt = 0u;
            S7ColonyTestEnv env = make_p3a_env(false);
            configure_s7m_colony_test_env(&env);

            struct RawArr { void* vt; int64_t* data; int32_t cap; int32_t sz; } out{};
            int64_t tot = 0;
            run_traced([&]() {
                test_invoke_calc_pop_ethic_weights(pg_storage[0].data(), &out, &tot, 1u);
            });
            fb_expected = g_p3a_ethic_fb_cnt;
            if (!g_p3a_col_trace.empty() || fb_expected != 1u) {
                ethic_short_circuit_ok = false;
            }
            std::free(out.data);
        }
        check(count_view_trace_ok,
              "Phase 3A: ColonyConstView::pop_groups_count() traces exact [R:+0x2c] (zero +0x20/+0x28) across all boundary counts");
        check(ethic_short_circuit_ok,
              "Phase 3A: detour_calc_pop_ethic_weights under test_mode short-circuit + null planet records zero +0x20/+0x28/+0x2c touches and falls back cleanly");
    }

    // 3B. compute_colony_occ_fingerprint + stage1_worker_fn boundaries with null data pointer
    {
        const uint32_t date_ticks = 240000u;
        bool reject_func_ok  = true;
        bool reject_trace_ok = true;
        for (int32_t bad_cnt : { std::numeric_limits<int32_t>::min(), -1, 11, 12, 63, 64, 65 }) {
            ScopedColonyPhase2cReset reset_guard;
            set_col_pg(nullptr, bad_cnt);
            S7ColonyTestEnv env = make_p3a_env(true);
            configure_s7m_colony_test_env(&env);

            g_p3a_prewarm_order.clear();
            g_p3a_last_species = 0xFFFFFFFFu;
            run_traced([&]() {
                test_invoke_colony_mgr_monthly(w.colony_mgr.data(), &date_ticks, w.rand_arr_1000);
            });
            const auto st = get_s7m_colony_stats();
            char input_desc[80];
            std::snprintf(input_desc, sizeof(input_desc), "data=nullptr, cnt=%d", bad_cnt);

            const bool cur_func_ok =
                (st.stage2_occ_valid_colonies == 0u) &&
                (st.stage1_ethic_prewarmed == 0u) &&
                g_p3a_prewarm_order.empty();
            if (!cur_func_ok) {
                if (g_check_sink.emit_to_stdout) {
                    const std::string act_s = mts::test_trace::format_rw_trace(g_p3a_col_trace);
                    std::printf("  [FUNC-FAIL] Phase 3A null-data reject | input={%s} | actual_trace=%s | "
                                "reason=occ_valid=%llu, prewarmed=%llu, order_sz=%zu\n",
                                input_desc, act_s.c_str(),
                                static_cast<unsigned long long>(st.stage2_occ_valid_colonies),
                                static_cast<unsigned long long>(st.stage1_ethic_prewarmed),
                                g_p3a_prewarm_order.size());
                }
                reject_func_ok = false;
            }

            // In `compute_colony_occ_fingerprint`: `if (pg_cnt < 0 || (pg_cnt > 0 && !pg_handles)) return false;`.
            // +0x2c (`pg_cnt`) is always required (since cnt==0 returns true whereas cnt<0 and cnt>0 with
            // null data return false). +0x20 (`pg_handles`) is required when bad_cnt > 0, and unused/elidable
            // when bad_cnt < 0. Subsequent phases must not touch +0x20/+0x2c once fp_valid == false.
            const auto verdict = mts::test_trace::eval_two_field_nonvolatile_read_phase(
                g_p3a_col_trace,
                0x20u, "pop_groups_data(+0x20)",  bad_cnt > 0,
                0x2cu, "pop_groups_count(+0x2c)", true);
            mts::test_trace::report_trace_contract_observation(
                "Phase 3A null-data reject", input_desc,
                g_p3a_col_trace, exp_cnt_then_data_once, verdict, g_check_sink.emit_to_stdout);
            if (!verdict.ok) {
                reject_trace_ok = false;
            }
        }
        check(reject_func_ok,
              "Phase 3A: negative counts (INT32_MIN/-1) and positive counts (11/12/63/64/65) with null data fail fingerprint and skip prewarm safely");
        check(reject_trace_ok,
              "Phase 3A: negative/positive counts with null data read required +0x2c (and +0x20 when cnt>0) once with zero +0x28/writes");

        // Zero count with null data pointer: allowed by compute_colony_occ_fingerprint, skipped by stage1_worker_fn
        {
            ScopedColonyPhase2cReset reset_guard;
            set_col_pg(nullptr, 0);
            S7ColonyTestEnv env = make_p3a_env(true);
            configure_s7m_colony_test_env(&env);

            g_p3a_prewarm_order.clear();
            g_p3a_last_species = 0xFFFFFFFFu;
            run_traced([&]() {
                test_invoke_colony_mgr_monthly(w.colony_mgr.data(), &date_ticks, w.rand_arr_1000);
            });
            const auto st = get_s7m_colony_stats();
            const bool zero_func_ok =
                (st.stage2_occ_valid_colonies == 1u) &&
                (st.stage1_ethic_prewarmed == 0u) &&
                g_p3a_prewarm_order.empty();
            if (!zero_func_ok && g_check_sink.emit_to_stdout) {
                const std::string act_s = mts::test_trace::format_rw_trace(g_p3a_col_trace);
                std::printf("  [FUNC-FAIL] Phase 3A zero-count null-data | input={data=nullptr, cnt=0} | actual_trace=%s | "
                            "reason=occ_valid=%llu (exp 1), prewarmed=%llu (exp 0), order_sz=%zu\n",
                            act_s.c_str(),
                            static_cast<unsigned long long>(st.stage2_occ_valid_colonies),
                            static_cast<unsigned long long>(st.stage1_ethic_prewarmed),
                            g_p3a_prewarm_order.size());
            }
            check(zero_func_ok,
                  "Phase 3A: count==0 with null data passes Stage-1/Stage-2 OCC fingerprint and skips stage1 prewarm");

            const auto zero_verdict = mts::test_trace::eval_colony_zero_count_null_data_three_phase_trace(
                g_p3a_col_trace,
                0x20u, "pop_groups_data(+0x20)",
                0x2cu, "pop_groups_count(+0x2c)");
            mts::test_trace::report_trace_contract_observation(
                "Phase 3A zero-count null-data", "data=nullptr, cnt=0",
                g_p3a_col_trace, exp_cnt_then_data_x3, zero_verdict, g_check_sink.emit_to_stdout);
            check(zero_verdict.ok,
                  "Phase 3A: count==0 with null data traces valid Stage-1/Stage-2 +0x2c reads (optional unused +0x20, zero +0x28/writes)");
        }

        // Counterfactual contract self-test for 3B validators (verifying accept & reject rules)
        {
            auto eval_reject = [](const std::vector<P3aColonyAccessEvent>& tr, int32_t bad_cnt) {
                return mts::test_trace::eval_two_field_nonvolatile_read_phase(
                    tr, 0x20u, "pop_groups_data(+0x20)", bad_cnt > 0,
                    0x2cu, "pop_groups_count(+0x2c)", true).ok;
            };
            auto eval_zero3 = [](const std::vector<P3aColonyAccessEvent>& tr) {
                return mts::test_trace::eval_colony_zero_count_null_data_three_phase_trace(
                    tr, 0x20u, "pop_groups_data(+0x20)", 0x2cu, "pop_groups_count(+0x2c)").ok;
            };
            const bool selftest_ok =
                eval_reject({ { 'R', 0x2cu } }, -1) &&
                eval_reject({ { 'R', 0x2cu }, { 'R', 0x20u } }, -1) &&
                eval_reject({ { 'R', 0x20u }, { 'R', 0x2cu } }, 11) &&
                !eval_reject({}, -1) &&
                !eval_reject({ { 'R', 0x20u } }, -1) &&
                !eval_reject({ { 'R', 0x2cu } }, 11) &&
                !eval_reject({ { 'R', 0x2cu }, { 'R', 0x28u } }, -1) &&
                !eval_reject({ { 'W', 0x2cu } }, -1) &&
                eval_zero3({ { 'R', 0x2cu }, { 'R', 0x2cu }, { 'R', 0x2cu } }) &&
                eval_zero3(exp_cnt_then_data_x3) &&
                eval_zero3({ { 'R', 0x2cu }, { 'R', 0x2cu } }) &&
                !eval_zero3({}) &&
                !eval_zero3({ { 'R', 0x2cu } }) &&
                !eval_zero3({ { 'R', 0x2cu }, { 'R', 0x20u } }) &&
                !eval_zero3({ { 'R', 0x20u }, { 'R', 0x20u }, { 'R', 0x2cu }, { 'R', 0x2cu } }) &&
                !eval_zero3({ { 'R', 0x2cu }, { 'R', 0x28u }, { 'R', 0x2cu } }) &&
                !eval_zero3({ { 'R', 0x2cu }, { 'W', 0x2cu }, { 'R', 0x2cu } });
            check(selftest_ok,
                  "Phase 3A: 3B trace contract self-test accepts valid non-volatile elision/reorder and rejects empty/write/+0x28/missing-phase");
        }
    }

    // 3C. Sparse pool filtering, slot reuse rejection, exact order, and max-64 scan cap (65th NOT prewarmed)
    {
        const uint32_t date_ticks = 240000u;

        // pg_cnt == 64: valid slot 63 IS prewarmed
        {
            ScopedColonyPhase2cReset reset_guard;
            set_col_pg(pg_handles_65.data(), 64);
            S7ColonyTestEnv env = make_p3a_env(true);
            configure_s7m_colony_test_env(&env);

            g_p3a_prewarm_order.clear();
            g_p3a_last_species = 0xFFFFFFFFu;
            run_traced([&]() {
                test_invoke_colony_mgr_monthly(w.colony_mgr.data(), &date_ticks, w.rand_arr_1000);
            });
            const auto st = get_s7m_colony_stats();
            check(g_p3a_col_trace == exp_cnt_then_data_x3 &&
                  st.stage2_occ_valid_colonies == 1u &&
                  st.stage1_ethic_prewarmed == expected_order_64.size() &&
                  g_p3a_prewarm_order == expected_order_64,
                  "Phase 3A: count==64 filters invalid/OOB/empty/stale handles, preserves order, includes slot 63, and traces [R:+0x2c, R:+0x20]x3");
        }

        // pg_cnt == 65: even with 4 holes in 0..63, loop caps strictly at index 63 (species 9000 at index 64 NOT prewarmed!)
        {
            ScopedColonyPhase2cReset reset_guard;
            set_col_pg(pg_handles_65.data(), 65);
            S7ColonyTestEnv env = make_p3a_env(true);
            configure_s7m_colony_test_env(&env);

            g_p3a_prewarm_order.clear();
            g_p3a_last_species = 0xFFFFFFFFu;
            run_traced([&]() {
                test_invoke_colony_mgr_monthly(w.colony_mgr.data(), &date_ticks, w.rand_arr_1000);
            });
            const auto st = get_s7m_colony_stats();
            const bool no_65th = std::find(g_p3a_prewarm_order.begin(), g_p3a_prewarm_order.end(), 9000u) ==
                                 g_p3a_prewarm_order.end();
            check(g_p3a_col_trace == exp_cnt_then_data_x3 &&
                  st.stage2_occ_valid_colonies == 1u &&
                  st.stage1_ethic_prewarmed == expected_order_64.size() &&
                  g_p3a_prewarm_order == expected_order_64 &&
                  no_65th,
                  "Phase 3A: count==65 caps scan at 64 entries (65th pop group NOT prewarmed) and traces [R:+0x2c, R:+0x20]x3 (zero +0x28)");
        }
    }

    g_p3a_single_col = nullptr;
    g_p3a_single_scr = nullptr;
    g_active_world   = nullptr;
}

// ============================================================================
// 8. Phase 3C: PopGroupConstView Traits, Round-Trip & Ethic Handle Guards
// ============================================================================
static uint32_t g_p3c_ethic_fb_cnt      = 0u;
static uint32_t g_p3c_last_pop_attr_col = 0u;
static uint32_t g_p3c_pop_attr_calls    = 0u;

static void __fastcall p3c_orig_calc_ethic_noop(void*, void*, int64_t*, uint8_t) {
    ++g_p3c_ethic_fb_cnt;
}

static int64_t* __fastcall p3c_ethic_pop_attr_record(
    void* ethic, int64_t* out_val, void* pg, uint32_t colony_h)
{
    g_p3c_last_pop_attr_col = colony_h;
    ++g_p3c_pop_attr_calls;
    return mock_ethic_pop_attr(ethic, out_val, pg, colony_h);
}

void test_phase3c_pop_group_const_view() {
    using namespace mts::s7m;
    using PopGroupLayout = ::mts::sdk::gen::win64_v462_9281::CPopGroupLayout;
    using PopGroupView   = ::mts::sdk::PopGroupConstView<PopGroupLayout>;

    static_assert(!PopGroupLayout::kColonyHandleCanWrite,
                  "CPopGroupLayout::colony_handle must be read-only");
    static_assert(PopGroupLayout::kColonyHandleOffset.bytes() == kFixturePopGroupColonyHandleOff,
                  "CPopGroupLayout::kColonyHandleOffset must match Win64 v4.6.2 0x1a8");
    static_assert(std::is_same_v<decltype(std::declval<PopGroupView>().colony_handle()),
                                 ::mts::sdk::PdxRef<::mts::sdk::CColony>>,
                  "PopGroupConstView::colony_handle() must return PdxRef<CColony>");
    static_assert(std::is_trivially_copyable_v<PopGroupView>,
                  "PopGroupConstView must be trivially copyable");

    // Verbatim 32-bit raw round-trip (zero, normal gen, high-bit gen, sentinel)
    alignas(8) uint8_t pg_buf[0x200] = {};
    const uint32_t kSamples[] = { 0x00000000u, 0x02000005u, 0x80000005u, 0xFFFFFFFFu };
    bool rt_ok = true;
    for (uint32_t sample : kSamples) {
        std::memcpy(pg_buf + kFixturePopGroupColonyHandleOff, &sample, sizeof(sample));
        const auto ref = PopGroupView::from_raw(pg_buf).colony_handle();
        if (ref.raw() != sample) rt_ok = false;
    }
    check(rt_ok, "Phase 3C: PopGroupConstView::colony_handle() round-trips all 32 raw bits verbatim");
    check(!PopGroupView::from_raw(nullptr) && PopGroupView::from_raw(nullptr).is_null(),
          "Phase 3C: PopGroupConstView::from_raw(nullptr) preserves null state");

    // Integration: high-byte mismatch, slot reuse invalidation/keying, sentinel fallback,
    // and verbatim high-bit colony_h forwarding through detour_calc_pop_ethic_weights.
    SyntheticWorld w;
    build_synthetic_world(w, false);
    g_active_world = &w;
    ScopedColonyPhase2cReset reset_guard;
    S7ColonyTestEnv env = make_test_env(w, 1u, 0u);
    env.orig_calc_ethic_weights = &p3c_orig_calc_ethic_noop;
    env.fn_ethic_pop_attr       = &p3c_ethic_pop_attr_record;
    configure_s7m_colony_test_env(&env);

    uint8_t* const pg0  = w.pop_groups[0].data();
    uint8_t* const col0 = w.colonies[0].data();
    struct RawArr { void* vt; int64_t* data; int32_t cap; int32_t sz; } out{};
    int64_t tot = 0;

    auto call_pg0 = [&]() {
        tot = 0;
        test_invoke_calc_pop_ethic_weights(pg0, &out, &tot, 1u);
        std::free(out.data);
        out = {};
    };

    // 1. Live handle (0x02000000u) resolves, misses once, hits once on repeat
    g_p3c_ethic_fb_cnt = 0u;
    g_p3c_pop_attr_calls = 0u;
    g_p3c_last_pop_attr_col = 0u;
    call_pg0();
    call_pg0();
    auto st = get_s7m_colony_stats();
    check(g_p3c_ethic_fb_cnt == 0u && st.ethic_cache_misses == 1u && st.ethic_cache_hits == 1u &&
          g_p3c_pop_attr_calls > 0u && g_p3c_last_pop_attr_col == 0x02000000u,
          "Phase 3C: live handle 0x02000000u resolves, caches, hits, and forwards verbatim colony_h");

    // 2. High-byte mismatch (0x03000000u vs slot 0 holding 0x02000000u) -> fallback
    const uint32_t kMismatch = 0x03000000u;
    std::memcpy(pg0 + kFixturePopGroupColonyHandleOff, &kMismatch, sizeof(kMismatch));
    call_pg0();
    st = get_s7m_colony_stats();
    check(g_p3c_ethic_fb_cnt == 1u && st.ethic_fallbacks == 1u && st.ethic_cache_hits == 1u,
          "Phase 3C: high-byte mismatch triggers fallback without cache hit");

    // 3. Slot reuse: bump slot 0 to 0x80000000u; stale pg handle falls back, new handle misses (distinct key!)
    const uint32_t kReused = 0x80000000u;
    std::memcpy(col0 + kFixtureColonyHandleOff, &kReused, sizeof(kReused));
    const uint32_t kStale = 0x02000000u;
    std::memcpy(pg0 + kFixturePopGroupColonyHandleOff, &kStale, sizeof(kStale));
    call_pg0();
    st = get_s7m_colony_stats();
    const bool stale_fb_ok = (g_p3c_ethic_fb_cnt == 2u && st.ethic_fallbacks == 2u);

    std::memcpy(pg0 + kFixturePopGroupColonyHandleOff, &kReused, sizeof(kReused));
    call_pg0();
    st = get_s7m_colony_stats();
    check(stale_fb_ok && st.ethic_cache_misses == 2u && st.ethic_cache_hits == 1u &&
          g_p3c_last_pop_attr_col == kReused,
          "Phase 3C: reused slot invalidates stale handle and keys/forwards high-bit 0x80000000u verbatim");

    // 4. Sentinel 0xFFFFFFFFu -> clean fallback with zero pop_attr invocation
    const uint32_t kSentinel = 0xFFFFFFFFu;
    const uint32_t attr_calls_before = g_p3c_pop_attr_calls;
    std::memcpy(pg0 + kFixturePopGroupColonyHandleOff, &kSentinel, sizeof(kSentinel));
    call_pg0();
    st = get_s7m_colony_stats();
    check(g_p3c_ethic_fb_cnt == 3u && st.ethic_fallbacks == 3u &&
          g_p3c_pop_attr_calls == attr_calls_before,
          "Phase 3C: sentinel 0xFFFFFFFFu falls back cleanly with zero eval");

    g_active_world = nullptr;
}

// ============================================================================
// 9. Phase 3F: ColonyConstView::handle() Traits, Neighbor Poison, Prewarm
//    Toggle, Same-Slot Generation Change & Snapshot Invalidation Fallback
// ============================================================================
struct P3fBatchCtx {
    std::vector<uint8_t*> col_ptrs;
    uint8_t*              scr_base                         = nullptr;
    bool                  poison_col1_neighbors_stage2     = false;
    bool                  bump_col2_same_slot_gen_stage2   = false;
    bool                  invalidate_col4_snapshot_stage2  = false;
    bool                  col1_poison_preserved            = false;
};

static P3fBatchCtx* g_p3f_ctx            = nullptr;
static uint32_t     g_p3f_ethic_fb_calls = 0u;

static void __fastcall p3f_orig_colony_serial_noop(void*, void*, const uint32_t*) {}

static void __fastcall p3f_orig_calc_ethic_noop(void*, void*, int64_t* out_total, uint8_t) {
    if (out_total) *out_total = -777LL;
    ++g_p3f_ethic_fb_calls;
}

static void __fastcall p3f_orig_colony_mgr_batch(void*, const uint32_t*, const uint32_t* rand_arr) {
    using namespace mts::s7m;
    if (!g_p3f_ctx) return;
    constexpr uint32_t kPoison0c = 0xDEADBEEFu;
    constexpr uint32_t kPoison14 = 0xCAFEBABEu;

    const int32_t n = static_cast<int32_t>(g_p3f_ctx->col_ptrs.size());
    for (int32_t i = 0; i < n; ++i) {
        uint8_t* const col = g_p3f_ctx->col_ptrs[static_cast<size_t>(i)];
        uint8_t* const scr = g_p3f_ctx->scr_base + static_cast<size_t>(i) * colony_rva::kColonyScratchStride;

        if (i == 1 && g_p3f_ctx->poison_col1_neighbors_stage2) {
            uintptr_t saved_vt = 0u;
            std::memcpy(&saved_vt, col + colony_rva::kColonyVtableSubObjOff, sizeof(saved_vt));
            std::memcpy(col + 0x0cu, &kPoison0c, sizeof(kPoison0c));
            std::memcpy(col + 0x14u, &kPoison14, sizeof(kPoison14));
            test_invoke_colony_monthly_serial(col, scr, rand_arr);
            uint32_t after0c = 0u, after14 = 0u;
            std::memcpy(&after0c, col + 0x0cu, sizeof(after0c));
            std::memcpy(&after14, col + 0x14u, sizeof(after14));
            g_p3f_ctx->col1_poison_preserved = (after0c == kPoison0c && after14 == kPoison14);
            std::memcpy(col + colony_rva::kColonyVtableSubObjOff, &saved_vt, sizeof(saved_vt));
            continue;
        }

        if (i == 2 && g_p3f_ctx->bump_col2_same_slot_gen_stage2) {
            uintptr_t saved_vt = 0u;
            std::memcpy(&saved_vt, col + colony_rva::kColonyVtableSubObjOff, sizeof(saved_vt));
            std::memcpy(col + 0x0cu, &kPoison0c, sizeof(kPoison0c));
            std::memcpy(col + 0x14u, &kPoison14, sizeof(kPoison14));
            const uint32_t kNewGenSameSlot = 0x82000004u; // slot 4: 0x02000004 -> 0x82000004
            std::memcpy(col + kFixtureColonyHandleOff, &kNewGenSameSlot, sizeof(kNewGenSameSlot));
            test_invoke_colony_monthly_serial(col, scr, rand_arr);
            std::memcpy(col + colony_rva::kColonyVtableSubObjOff, &saved_vt, sizeof(saved_vt));
            continue;
        }

        if (i == 4 && g_p3f_ctx->invalidate_col4_snapshot_stage2) {
            void* const null_coord = nullptr;
            std::memcpy(col + colony_rva::kColonyCoordPtrOff, &null_coord, sizeof(null_coord));
        }

        test_invoke_colony_monthly_serial(col, scr, rand_arr);
    }
}

void test_phase3f_colony_handle_view() {
    using namespace mts::s7m;
    namespace v462   = ::mts::sdk::gen::win64_v462_9281;
    using ColonyLay  = v462::CColonyLayout;
    using ColonyView = ::mts::sdk::ColonyConstView<ColonyLay>;

    // 1. Compile-time ColonyConstView::handle() traits & direct neighbor-poisoned round-trip
    static_assert(ColonyLay::kHandleCanRead && !ColonyLay::kHandleCanWrite,
                  "CColonyLayout::handle must be strictly read-only");
    static_assert(ColonyLay::kHandleOffset.bytes() == 0x10u &&
                  ColonyLay::kHandleOffset.bytes() == kFixtureColonyHandleOff,
                  "CColonyLayout::kHandleOffset must equal 0x10");
    static_assert(std::is_same_v<decltype(std::declval<ColonyView>().handle()),
                                 ::mts::sdk::PdxRef<::mts::sdk::CColony>>,
                  "ColonyConstView::handle() must return PdxRef<CColony>");
    static_assert(std::is_trivially_copyable_v<ColonyView>,
                  "ColonyConstView must remain trivially copyable");

    {
        constexpr uint32_t kPoison0c = 0xDEADBEEFu;
        constexpr uint32_t kPoison14 = 0xCAFEBABEu;
        alignas(16) uint8_t raw_col[64];
        std::memset(raw_col, 0xA5, sizeof(raw_col));
        std::memcpy(raw_col + 0x0cu, &kPoison0c, sizeof(kPoison0c));
        std::memcpy(raw_col + 0x14u, &kPoison14, sizeof(kPoison14));

        const uint32_t kSamples[] = { 0x00000000u, 0x02000005u, 0x80000005u, 0xFFFFFFFFu };
        bool direct_ok = true;
        for (uint32_t sample : kSamples) {
            std::memcpy(raw_col + kFixtureColonyHandleOff, &sample, sizeof(sample));
            const auto ref = ColonyView::from_raw(raw_col).handle();
            uint32_t p0c = 0u, p14 = 0u;
            std::memcpy(&p0c, raw_col + 0x0cu, sizeof(p0c));
            std::memcpy(&p14, raw_col + 0x14u, sizeof(p14));
            if (ref.raw() != sample || p0c != kPoison0c || p14 != kPoison14) {
                direct_ok = false;
            }
        }
        check(direct_ok,
              "Phase 3F: ColonyConstView::handle() round-trips 32-bit handles verbatim with +0x0c/+0x14 poisoned");
    }

    // 2. Build 65-colony batch (n_active == 65 > 64 disables prewarm_all so prewarm toggles per colony)
    SyntheticWorld w;
    build_synthetic_world(w, false);
    g_active_world = &w;

    constexpr int32_t  kBatchCols = 65;
    constexpr int32_t  kExtraCols = kBatchCols - 48;
    constexpr uint32_t kPoison14  = 0xCAFEBABEu;

    std::vector<std::vector<uint8_t>> extra_cols(static_cast<size_t>(kExtraCols),
                                                 std::vector<uint8_t>(0x1220u, 0u));
    std::vector<SyntheticWorld::PoolSlot> slots256(256u);
    for (size_t s = 0; s < w.colony_slots.size(); ++s) {
        slots256[s] = w.colony_slots[s];
    }

    P3fBatchCtx batch_ctx{};
    batch_ctx.col_ptrs.reserve(static_cast<size_t>(kBatchCols));
    std::vector<uint32_t> handles65(static_cast<size_t>(kBatchCols), 0u);

    for (int32_t i = 0; i < 48; ++i) {
        uint8_t* const col = w.colonies[static_cast<size_t>(i)].data();
        *reinterpret_cast<int32_t*>(col + colony_rva::kColonyMigrationCountOff) = 0;
        std::memcpy(col + 0x14u, &kPoison14, sizeof(kPoison14));
        handles65[static_cast<size_t>(i)] = w.mgr_handles[static_cast<size_t>(i)];
        batch_ctx.col_ptrs.push_back(col);
    }
    for (int32_t k = 0; k < kExtraCols; ++k) {
        const int32_t  idx   = 48 + k;
        const uint32_t cslot = static_cast<uint32_t>(idx * 2);
        const uint32_t col_h = 0x02000000u | cslot;
        uint8_t* const col   = extra_cols[static_cast<size_t>(k)].data();
        *reinterpret_cast<const uintptr_t**>(col + colony_rva::kColonyVtableSubObjOff) = w.vt_valid;
        std::memcpy(col + kFixtureColonyHandleOff, &col_h, sizeof(col_h));
        std::memcpy(col + 0x14u, &kPoison14, sizeof(kPoison14));
        *reinterpret_cast<SyntheticWorld::MockPlanet**>(col + colony_rva::kColonyCoordPtrOff) =
            &w.planets[static_cast<size_t>(k)];
        slots256[cslot].ptr                 = col;
        handles65[static_cast<size_t>(idx)] = col_h;
        batch_ctx.col_ptrs.push_back(col);
    }

    {
        using HeaderLayout = v462::CPdxRefDatabaseHeaderLayout;
        SyntheticWorld::PoolSlot* const slots_ptr = slots256.data();
        const uint32_t                  cap_val   = static_cast<uint32_t>(slots256.size());
        const int32_t                   max_val   = 128;
        std::memcpy(w.colony_pool.data() + HeaderLayout::kSlotsOffset.bytes(), &slots_ptr, sizeof(slots_ptr));
        std::memcpy(w.colony_pool.data() + HeaderLayout::kCapacityOffset.bytes(), &cap_val, sizeof(cap_val));
        std::memcpy(w.colony_pool.data() + HeaderLayout::kMaxIdOffset.bytes(), &max_val, sizeof(max_val));
    }

    std::vector<uint8_t> scratch65(static_cast<size_t>(kBatchCols) * colony_rva::kColonyScratchStride, 0u);
    auto set_all_scratch_stagnant = [&]() {
        std::fill(scratch65.begin(), scratch65.end(), static_cast<uint8_t>(0u));
        for (int32_t i = 0; i < kBatchCols; ++i) {
            uint8_t* const scr = scratch65.data() + static_cast<size_t>(i) * colony_rva::kColonyScratchStride;
            *reinterpret_cast<int32_t*>(scr + colony_rva::kScratchAssemblySpeciesOff) = -1;
            *reinterpret_cast<int32_t*>(scr + colony_rva::kScratchAssemblyCountOff)   = 0;
        }
    };
    set_all_scratch_stagnant();
    int32_t scratch_cnt65 = kBatchCols;
    batch_ctx.scr_base    = scratch65.data();

    *reinterpret_cast<uint32_t**>(w.colony_mgr.data() + colony_rva::kColonyMgrDataOff) = handles65.data();
    *reinterpret_cast<int32_t*>(w.colony_mgr.data() + colony_rva::kColonyMgrCountOff)  = kBatchCols;

    ScopedColonyPhase2cReset reset_guard;
    g_p3f_ctx = &batch_ctx;

    S7ColonyTestEnv env = make_test_env(w, 1u, 0u);
    env.colony_scratch_base     = scratch65.data();
    env.colony_scratch_cnt_ptr  = &scratch_cnt65;
    env.orig_colony_mgr_monthly = &p3f_orig_colony_mgr_batch;
    env.orig_colony_serial      = &p3f_orig_colony_serial_noop;
    env.orig_calc_ethic_weights = &p3f_orig_calc_ethic_noop;
    configure_s7m_colony_test_env(&env);

    const uint32_t date_ticks = 240000u;

    // 2A. Prewarm OFF (all 65 stagnant) + Stage-2 neighbor poison (+0x0c/+0x14) on colony 1
    batch_ctx.poison_col1_neighbors_stage2 = true;
    test_invoke_colony_mgr_monthly(w.colony_mgr.data(), &date_ticks, w.rand_arr_1000);
    auto st = get_s7m_colony_stats();
    check(batch_ctx.col1_poison_preserved &&
          st.stage1_colonies_inspected == 65u &&
          st.stage1_ethic_prewarmed == 0u &&
          st.stage2_occ_valid_colonies == 65u &&
          st.stage2_occ_invalidated_colonies == 0u,
          "Phase 3F: 65-colony stagnant batch skips prewarm (0 prewarmed) and validates Stage-2 OCC with +0x0c/+0x14 poisoned");

    // 2B. Prewarm ON toggled for colonies 0, 2, 4 + mid-Stage-2 same-slot gen change (col2) + snapshot invalidation (col4)
    reset_s7m_colony_state_for_test();
    g_p3f_ethic_fb_calls = 0u;
    for (int32_t active_idx : { 0, 2, 4 }) {
        uint8_t* const scr = scratch65.data() + static_cast<size_t>(active_idx) * colony_rva::kColonyScratchStride;
        *reinterpret_cast<int32_t*>(scr + colony_rva::kScratchAssemblySpeciesOff) = 1;
        *reinterpret_cast<int32_t*>(scr + colony_rva::kScratchAssemblyCountOff)   = 1;
    }
    batch_ctx.col1_poison_preserved           = false;
    batch_ctx.poison_col1_neighbors_stage2    = true;
    batch_ctx.bump_col2_same_slot_gen_stage2  = true;
    batch_ctx.invalidate_col4_snapshot_stage2 = true;

    test_invoke_colony_mgr_monthly(w.colony_mgr.data(), &date_ticks, w.rand_arr_1000);
    st = get_s7m_colony_stats();
    check(batch_ctx.col1_poison_preserved &&
          st.stage1_colonies_inspected == 65u &&
          st.stage1_ethic_prewarmed == 9u &&
          st.stage2_occ_valid_colonies == 63u &&
          st.stage2_occ_invalidated_colonies == 2u,
          "Phase 3F: prewarm toggle prewarms 3 active colonies (9 classes), while same-slot gen change & snapshot invalidation trigger 2 Stage-2 OCC invalidations");

    auto eval_pg = [](uint8_t* pg, int64_t* out_tot) {
        struct RawArr { void* vt; int64_t* data; int32_t cap; int32_t sz; } arr{};
        *out_tot = 0;
        test_invoke_calc_pop_ethic_weights(pg, &arr, out_tot, 1u);
        std::free(arr.data);
    };

    // Colony 0 (valid snapshot, prewarmed): immediate O(1) cache hit, 0 misses, 0 fallbacks
    int64_t tot = 0;
    eval_pg(w.pop_groups[0].data(), &tot);
    st = get_s7m_colony_stats();
    check(tot > 0 && st.ethic_cache_hits == 1u && st.ethic_cache_misses == 0u && st.ethic_fallbacks == 0u,
          "Phase 3F: prewarmed colony 0 hits Stage-1 OCC cache with 0 misses");

    // Colony 2 (same-slot gen changed 0x02000004 -> 0x82000004):
    //   - stale pop group handle (0x02000004) triggers clean fallback (does NOT hit prewarmed 0x02000004 entry)
    //   - updated pop group handle (0x82000004) misses old generation, publishes new 0x82000004 entry, then hits
    uint8_t* const pg_col2 = w.pop_groups[2 * 4].data();
    eval_pg(pg_col2, &tot);
    st = get_s7m_colony_stats();
    const bool stale_gen_fb_ok = (tot == -777LL && g_p3f_ethic_fb_calls == 1u &&
                                  st.ethic_fallbacks == 1u && st.ethic_cache_hits == 1u);

    const uint32_t kCol2NewGen = 0x82000004u;
    std::memcpy(pg_col2 + kFixturePopGroupColonyHandleOff, &kCol2NewGen, sizeof(kCol2NewGen));
    eval_pg(pg_col2, &tot);
    const int64_t tot_new_gen = tot;
    eval_pg(pg_col2, &tot);
    st = get_s7m_colony_stats();
    check(stale_gen_fb_ok && tot_new_gen > 0 && tot == tot_new_gen &&
          st.ethic_cache_misses == 1u && st.ethic_cache_hits == 2u && st.ethic_fallbacks == 1u,
          "Phase 3F: same-slot generation bump rejects stale handle via fallback and isolates new generation cache key");

    // Colony 4 (snapshot invalidated mid-Stage-2 via nulled coord_ptr despite matching handle 0x02000008):
    //   must NOT serve stale Stage-1 prewarmed cache entry; must fall back cleanly to orig_calc_ethic_weights!
    uint8_t* const pg_col4 = w.pop_groups[4 * 4].data();
    eval_pg(pg_col4, &tot);
    st = get_s7m_colony_stats();
    check(tot == -777LL && g_p3f_ethic_fb_calls == 2u &&
          st.ethic_fallbacks == 2u && st.ethic_cache_hits == 2u,
          "Phase 3F: invalidated colony snapshot falls back cleanly without serving prewarmed cache entry");

    g_p3f_ctx      = nullptr;
    g_active_world = nullptr;
}

} // namespace

int main() {
    std::printf("=== test_s7m_colony (Stage 7A Slice 3: S7M5 2-Stage Colony & Ethic OCC) ===\n");
    std::fflush(stdout);

    std::printf("[1/6] test_verify_table_and_live_pe64...\n"); std::fflush(stdout);
    test_verify_table_and_live_pe64();
    std::printf("[2/6] test_pure_predicates_and_sparse_weights...\n"); std::fflush(stdout);
    test_pure_predicates_and_sparse_weights();
    std::printf("[3/6] test_topology_guard_and_pool...\n"); std::fflush(stdout);
    test_topology_guard_and_pool();
    std::printf("[4/6] test_concurrent_16thread_ethic_occ_cache...\n"); std::fflush(stdout);
    test_concurrent_16thread_ethic_occ_cache();
    std::printf("[5/6] test_end_to_end_2stage_occ_prng_and_verify...\n"); std::fflush(stdout);
    test_end_to_end_2stage_occ_prng_and_verify();
    std::printf("[6/6] test_phase2c_ref_database_view_and_colony_pools...\n"); std::fflush(stdout);
    test_phase2c_ref_database_view_and_colony_pools();
    std::printf("[7/9] test_phase3a_colony_pop_groups_view...\n"); std::fflush(stdout);
    test_phase3a_colony_pop_groups_view();
    std::printf("[8/9] test_phase3c_pop_group_const_view...\n"); std::fflush(stdout);
    test_phase3c_pop_group_const_view();
    std::printf("[9/9] test_phase3f_colony_handle_view...\n"); std::fflush(stdout);
    test_phase3f_colony_handle_view();

    std::printf("=== Summary: %d passed, %d failed ===\n", g_pass, g_fail);
    std::fflush(stdout);
    return (g_fail == 0) ? 0 : 1;
}
