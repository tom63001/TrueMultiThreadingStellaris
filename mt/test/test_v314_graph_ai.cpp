#ifndef NOMINMAX
#define NOMINMAX
#endif

#include "../src/hook.h"
#include "../src/mt_module.h"
#include "../src/v314/opt_v314_ai.h"
#include "../src/v314/opt_v314_distmatrix.h"
#include <mts_sdk/win64_v314_b9c5/distmatrix.h>

#include <type_traits>

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <limits>
#include <queue>
#include <random>
#include <string>
#include <thread>
#include <tuple>
#include <vector>

namespace {

int g_passes   = 0;
int g_failures = 0;

#define CHECK(cond, msg, ...)                                                     \
    do {                                                                          \
        if (cond) {                                                               \
            ++g_passes;                                                           \
        } else {                                                                  \
            std::fprintf(stderr, "[FAIL] (%s:%d) " msg "\n",                      \
                         __FILE__, __LINE__, ##__VA_ARGS__);                      \
            ++g_failures;                                                         \
        }                                                                         \
    } while (0)

constexpr const char* kStellarisV314DirExePath = "D:\\SteamLibrary\\steamapps\\common\\Stellaris_3.14\\stellaris.exe";
constexpr const char* kStellarisDefaultExePath = "D:\\SteamLibrary\\steamapps\\common\\Stellaris\\stellaris.exe";
constexpr uint32_t    kExpectedV314Timestamp   = 0x67e6baf7u;
constexpr uint32_t    kExpectedV314SizeOfImage = 0x03011000u;
constexpr uint64_t    kExpectedImageBase       = 0x140000000ULL;
constexpr uint32_t    kExpectedTlsIndexRva     = 0x02aefd20u;
constexpr size_t      kExpectedTlsSize         = 504u;
static_assert(mts::v314::ai_rva::kExeTlsIndex == kExpectedTlsIndexRva);
static_assert(mts::v314::ai_rva::kTlsOpinionInitFlag == 0x178u);
static_assert(mts::v314::ai_rva::kTlsOpinionUseGlobal == 0x17cu);

bool is_v314_pe_file(const char* path) {
    if (!path || !path[0]) return false;
    std::ifstream f(path, std::ios::binary);
    if (!f) return false;
    IMAGE_DOS_HEADER dos{};
    f.read(reinterpret_cast<char*>(&dos), sizeof(dos));
    if (!f || dos.e_magic != IMAGE_DOS_SIGNATURE || dos.e_lfanew <= 0) return false;
    f.seekg(dos.e_lfanew, std::ios::beg);
    IMAGE_NT_HEADERS64 nt{};
    f.read(reinterpret_cast<char*>(&nt), sizeof(nt));
    if (!f || nt.Signature != IMAGE_NT_SIGNATURE || nt.OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        return false;
    }
    return nt.FileHeader.TimeDateStamp == kExpectedV314Timestamp;
}

bool resolve_v314_stellaris_exe(std::string* out_path) {
    char env_buf[1024]{};
    const DWORD env_len = GetEnvironmentVariableA("STELLARIS_V314_EXE", env_buf, sizeof(env_buf));
    if (env_len > 0 && env_len < sizeof(env_buf)) {
        if (_stricmp(env_buf, "NONE") == 0 || _stricmp(env_buf, "0") == 0 || _stricmp(env_buf, "SKIP") == 0) {
            return false;
        }
        if (is_v314_pe_file(env_buf)) {
            if (out_path) *out_path = env_buf;
            return true;
        }
        return false;
    }
    if (is_v314_pe_file(kStellarisV314DirExePath)) {
        if (out_path) *out_path = kStellarisV314DirExePath;
        return true;
    }
    if (is_v314_pe_file(kStellarisDefaultExePath)) {
        if (out_path) *out_path = kStellarisDefaultExePath;
        return true;
    }
    return false;
}

struct PeImage {
    std::vector<uint8_t>              raw;
    const IMAGE_NT_HEADERS64*         nt       = nullptr;
    const IMAGE_SECTION_HEADER*       sections = nullptr;
    uint16_t                          num_sec  = 0;

    bool load(const char* path) {
        std::ifstream f(path, std::ios::binary | std::ios::ate);
        if (!f) return false;
        const std::streamsize sz = f.tellg();
        if (sz <= 4096) return false;
        raw.resize(static_cast<size_t>(sz));
        f.seekg(0, std::ios::beg);
        if (!f.read(reinterpret_cast<char*>(raw.data()), sz)) return false;

        const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(raw.data());
        if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0) return false;
        if (static_cast<size_t>(dos->e_lfanew) + sizeof(IMAGE_NT_HEADERS64) > raw.size()) return false;
        nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(raw.data() + dos->e_lfanew);
        if (nt->Signature != IMAGE_NT_SIGNATURE || nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
            return false;
        }
        sections = IMAGE_FIRST_SECTION(nt);
        num_sec  = nt->FileHeader.NumberOfSections;
        return true;
    }

    const uint8_t* rva_ptr(uint32_t rva, size_t len = 1) const {
        for (uint16_t i = 0; i < num_sec; ++i) {
            const auto& s = sections[i];
            const uint32_t va = s.VirtualAddress;
            const uint32_t vs = (std::max)(s.Misc.VirtualSize, s.SizeOfRawData);
            if (rva >= va && rva + len <= va + vs) {
                const uint32_t off = rva - va;
                if (off + len <= s.SizeOfRawData && s.PointerToRawData + off + len <= raw.size()) {
                    return raw.data() + s.PointerToRawData + off;
                }
                return nullptr;
            }
        }
        return nullptr;
    }

    const IMAGE_SECTION_HEADER* find_section(const char* name) const {
        for (uint16_t i = 0; i < num_sec; ++i) {
            char sname[9]{};
            std::memcpy(sname, sections[i].Name, 8);
            if (std::strcmp(sname, name) == 0) return &sections[i];
        }
        return nullptr;
    }

    bool has_pdata_begin(uint32_t fn_rva, uint32_t* out_end = nullptr) const {
        const auto& dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
        if (dir.VirtualAddress == 0 || dir.Size < 12) return false;
        const uint8_t* p = rva_ptr(dir.VirtualAddress, dir.Size);
        if (!p) return false;
        const size_t count = dir.Size / 12u;
        // Binary search sorted .pdata table
        size_t lo = 0, hi = count;
        while (lo < hi) {
            const size_t mid = lo + ((hi - lo) >> 1u);
            uint32_t b = 0, e = 0;
            std::memcpy(&b, p + mid * 12u, 4);
            std::memcpy(&e, p + mid * 12u + 4u, 4);
            if (b == fn_rva) {
                if (out_end) *out_end = e;
                return true;
            }
            if (b < fn_rva) lo = mid + 1u;
            else hi = mid;
        }
        return false;
    }

    bool pdata_encloses(uint32_t rva, size_t span) const {
        const auto& dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
        if (dir.VirtualAddress == 0 || dir.Size < 12) return false;
        const uint8_t* p = rva_ptr(dir.VirtualAddress, dir.Size);
        if (!p) return false;
        const size_t count = dir.Size / 12u;
        for (size_t i = 0; i < count; ++i) {
            uint32_t b = 0, e = 0;
            std::memcpy(&b, p + i * 12u, 4);
            std::memcpy(&e, p + i * 12u + 4u, 4);
            if (rva >= b && rva + span <= e) return true;
        }
        return false;
    }
};

// ============================================================================
// 1. Live Read-Only PE64, .pdata, 990-Vtable CTrigger & Relocator Safety Audit
// ============================================================================
void test_pe64_binary_audit() {
    std::printf("=== [1] PE64 Read-Only Binary, .pdata, 990-Vtable CTrigger & Relocator Audit ===\n");

    // Static verify-table & zero-overlap checks always run (even on headless CI without stellaris.exe)
    struct SiteCheck {
        const char*    name;
        uint32_t       rva;
        const uint8_t* sig;
        size_t         len;
        bool           is_patch;
    };
    std::vector<SiteCheck> sites;

    size_t dm_cnt = 0;
    const auto* dm_specs = mts::v314::get_stellaris_distmatrix_hook_specs(&dm_cnt);
    CHECK(dm_cnt == 1u && dm_specs != nullptr, "Expected 1 distmatrix hook spec");
    for (size_t i = 0; i < dm_cnt; ++i) {
        sites.push_back({ dm_specs[i].name, dm_specs[i].rva, dm_specs[i].expected_sig, dm_specs[i].sig_len, false });
    }

    const mts::v314::AiHookVerifyEntry* ai_entries = nullptr;
    const size_t ai_cnt = mts::v314::get_ai_verify_table(&ai_entries);
    CHECK(ai_cnt == 21u && ai_entries != nullptr, "Expected 21 AI verify entries, got %zu", ai_cnt);
    for (size_t i = 0; i < ai_cnt; ++i) {
        sites.push_back({ ai_entries[i].name, ai_entries[i].rva, ai_entries[i].expected_bytes,
                          ai_entries[i].len, ai_entries[i].is_code_patch });
    }

    for (size_t i = 0; i < sites.size(); ++i) {
        const auto& s = sites[i];
        CHECK(s.len >= 12u && s.len <= 32u, "Site %s invalid sig len %zu", s.name, s.len);
        for (size_t j = i + 1; j < sites.size(); ++j) {
            const auto& o = sites[j];
            const uint32_t s_end = s.rva + static_cast<uint32_t>(s.is_patch ? s.len : 12u);
            const uint32_t o_end = o.rva + static_cast<uint32_t>(o.is_patch ? o.len : 12u);
            const bool overlap = (s.rva < o_end) && (o.rva < s_end);
            CHECK(!overlap, "RVA overlap between %s (0x%08x) and %s (0x%08x)", s.name, s.rva, o.name, o.rva);
        }
    }

    std::string exe_path;
    if (!resolve_v314_stellaris_exe(&exe_path)) {
        std::printf("  [SKIP] v3.14 stellaris.exe not found; skipping live PE check\n");
        return;
    }

    PeImage pe;
    const bool loaded = pe.load(exe_path.c_str());
    CHECK(loaded, "Failed to open read-only %s", exe_path.c_str());
    if (!loaded) return;

    CHECK(pe.nt->FileHeader.TimeDateStamp == kExpectedV314Timestamp,
          "Unexpected TimeDateStamp: 0x%08x", pe.nt->FileHeader.TimeDateStamp);
    CHECK(pe.nt->OptionalHeader.SizeOfImage == kExpectedV314SizeOfImage,
          "Unexpected SizeOfImage: 0x%08x", pe.nt->OptionalHeader.SizeOfImage);
    CHECK(pe.nt->OptionalHeader.ImageBase == kExpectedImageBase,
          "Unexpected ImageBase: 0x%llx", static_cast<unsigned long long>(pe.nt->OptionalHeader.ImageBase));

    // Verify PE .tls directory (504B /GA slot-0 template @ 0x02aefd20)
    const auto& tls_dir = pe.nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS];
    CHECK(tls_dir.VirtualAddress != 0 && tls_dir.Size >= sizeof(IMAGE_TLS_DIRECTORY64), "Missing TLS dir");
    if (const uint8_t* tp = pe.rva_ptr(tls_dir.VirtualAddress, sizeof(IMAGE_TLS_DIRECTORY64))) {
        IMAGE_TLS_DIRECTORY64 tls{};
        std::memcpy(&tls, tp, sizeof(tls));
        const size_t   tls_sz      = static_cast<size_t>(tls.EndAddressOfRawData - tls.StartAddressOfRawData);
        CHECK(tls.AddressOfIndex == kExpectedImageBase + kExpectedTlsIndexRva,
              "b9c5 AddressOfIndex mismatch: 0x%llx", static_cast<unsigned long long>(tls.AddressOfIndex));
        CHECK(tls_sz == kExpectedTlsSize && tls.SizeOfZeroFill == 0u, "TLS block size mismatch: %zu", tls_sz);
    } else {
        CHECK(false, "b9c5 TLS directory has no file-backed bytes");
    }

    // Verify .rdata -100000LL sentinel @ 0x02068738
    if (const uint8_t* sp = pe.rva_ptr(0x02068738u, sizeof(int64_t))) {
        int64_t sent = 0;
        std::memcpy(&sent, sp, sizeof(sent));
        CHECK(sent == mts::v314::distmatrix_rva::kUnreachableDist,
              "Sentinel @ 0x02068738 mismatch: %lld", static_cast<long long>(sent));
    } else {
        CHECK(false, "Could not read sentinel @ 0x02068738");
    }

    // Verify .data global RVAs lie strictly inside .data
    const IMAGE_SECTION_HEADER* data_sec = pe.find_section(".data");
    CHECK(data_sec != nullptr, "Missing .data section");
    if (data_sec) {
        const uint32_t d_lo = data_sec->VirtualAddress;
        const uint32_t d_hi = d_lo + data_sec->Misc.VirtualSize;
        const uint32_t data_globals[] = {
            mts::v314::distmatrix_rva::kGalacticObjectPoolPtr,
            mts::v314::distmatrix_rva::kNullGalacticObjectPtr,
            mts::v314::distmatrix_rva::kGameStatePtr,
            mts::v314::distmatrix_rva::kGlobalNearestBypassArr,
            mts::v314::distmatrix_rva::kGlobalDistMatrix,
            mts::v314::distmatrix_rva::kGlobalHopMatrix,
            mts::v314::ai_rva::kBypassPoolPtr,
            mts::v314::ai_rva::kNullBypassPtr,
            mts::v314::ai_rva::kCountryPoolPtr,
            mts::v314::ai_rva::kNullCountryPtr,
            mts::v314::ai_rva::kStarbasePoolPtr,
            mts::v314::ai_rva::kNullStarbasePtr,
            mts::v314::ai_rva::kBypassDefinesPtr,
            mts::v314::ai_rva::kHyperlaneBaseCostPtr,
            mts::v314::ai_rva::kHyperlaneBaseSpeedPtr,
            mts::v314::ai_rva::kFleetStarbaseCostGlobal,
            mts::v314::ai_rva::kInParallelUpdateAiFlag,
            mts::v314::ai_rva::kGlobalAiOpinionCache,
            mts::v314::ai_rva::kAiGenCounter,
            mts::v314::ai_rva::kScriptProfilerFlag,
        };
        for (uint32_t g : data_globals) {
            CHECK(g >= d_lo && g + 8u <= d_hi, "Global RVA 0x%08x outside .data [0x%08x, 0x%08x)", g, d_lo, d_hi);
        }
    }

    // Verify all internal helper RVAs are .pdata-backed function entries in .text
    const uint32_t helper_rvas[] = {
        mts::v314::distmatrix_rva::kInitTriangularRowOffsets,
        mts::v314::distmatrix_rva::kResizeFillInt64Array,
        mts::v314::distmatrix_rva::kResizeFillUint16Array,
        mts::v314::distmatrix_rva::kReserveInt64Array,
        mts::v314::distmatrix_rva::kComputeNearestBypassDist,
        mts::v314::distmatrix_rva::kSinglePairAStar,
        mts::v314::ai_rva::kCountryCanEnterSys,
        mts::v314::ai_rva::kAiSafePathPassPred,
        mts::v314::ai_rva::kAiSafePathEdgeCost,
        mts::v314::ai_rva::kPdxPtrArrayInsert,
        mts::v314::ai_rva::kFleetHyperlaneAllowed,
        mts::v314::ai_rva::kFleetPassPredStd,
        mts::v314::ai_rva::kFleetPassPredAlt,
        mts::v314::ai_rva::kFleetEdgeCost,
        mts::v314::ai_rva::kFleetPathEmitList,
        mts::v314::ai_rva::kCountryHazardCheck,
        mts::v314::ai_rva::kTriggerCheckScope,
    };
    for (uint32_t hrva : helper_rvas) {
        CHECK(pe.has_pdata_begin(hrva) || pe.pdata_encloses(hrva, 5),
              "Helper RVA 0x%08x not covered by .pdata", hrva);
    }

    // Check exact binary bytes + .pdata + real hook.cpp relocator install/uninstall!
    uint8_t* rwx_arena = static_cast<uint8_t*>(
        VirtualAlloc(nullptr, 65536u, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE));
    CHECK(rwx_arena != nullptr, "VirtualAlloc RWX arena failed");

    for (size_t i = 0; i < sites.size(); ++i) {
        const auto& s = sites[i];
        const uint8_t* actual = pe.rva_ptr(s.rva, 64u);
        CHECK(actual != nullptr, "Site %s @ 0x%08x unreadable", s.name, s.rva);
        if (!actual) continue;

        CHECK(std::memcmp(actual, s.sig, s.len) == 0,
              "Signature mismatch for %s @ 0x%08x", s.name, s.rva);

        if (!s.is_patch) {
            uint32_t fn_end = 0;
            CHECK(pe.has_pdata_begin(s.rva, &fn_end) && fn_end >= s.rva + 16u,
                  "Detour %s @ 0x%08x missing .pdata entry", s.name, s.rva);

            if (rwx_arena) {
                uint8_t* slot = rwx_arena + i * 256u;
                std::memcpy(slot, actual, 64u);
                void* orig_tramp = nullptr;
                auto dummy_detour = +[](void* a) -> void* { return a; };
                const bool ok = mts::mts_install_detour(
                    s.name,
                    reinterpret_cast<uintptr_t>(slot),
                    reinterpret_cast<void*>(dummy_detour),
                    &orig_tramp,
                    s.sig,
                    s.len);
                CHECK(ok && orig_tramp != nullptr,
                      "hook.cpp relocator rejected %s @ 0x%08x", s.name, s.rva);
            }
        } else {
            CHECK(pe.pdata_encloses(s.rva, s.len),
                  "Patch %s @ 0x%08x (len=%zu) not enclosed in .pdata", s.name, s.rva, s.len);
        }
    }

    // Test applying & restoring all 4 SumCountry patches on RWX copies of real v3.14 bytes
    const mts::v314::SumCountryPatchSpec* sum_patches = nullptr;
    const size_t sum_cnt = mts::v314::get_sum_country_patches(&sum_patches);
    CHECK(sum_cnt == 4u && sum_patches != nullptr, "Expected 4 SumCountry patch specs");
    std::vector<uint8_t> orig_copies[4];
    for (size_t p = 0; p < sum_cnt && rwx_arena; ++p) {
        const uint8_t* actual = pe.rva_ptr(sum_patches[p].rva, 64u);
        CHECK(actual != nullptr, "SumCountry patch %s unreadable", sum_patches[p].name);
        if (!actual) continue;
        orig_copies[p].assign(actual, actual + 64u);
        uint8_t* slot = rwx_arena + (32u + p) * 256u;
        std::memcpy(slot, actual, 64u);
        const bool ok = mts::mts_apply_code_patch(
            sum_patches[p].name,
            reinterpret_cast<uintptr_t>(slot),
            sum_patches[p].expected,
            sum_patches[p].patched,
            sum_patches[p].len);
        CHECK(ok, "mts_apply_code_patch failed for %s", sum_patches[p].name);
        CHECK(std::memcmp(slot, sum_patches[p].patched, sum_patches[p].len) == 0,
              "Patched bytes mismatch for %s", sum_patches[p].name);
    }

    // Uninstall all test detours/patches and verify byte-exact restoration
    mts::mts_uninstall_all_detours();
    for (size_t p = 0; p < sum_cnt && rwx_arena; ++p) {
        if (orig_copies[p].empty()) continue;
        const uint8_t* slot = rwx_arena + (32u + p) * 256u;
        CHECK(std::memcmp(slot, orig_copies[p].data(), 64u) == 0,
              "Uninstalled SumCountry patch %s did not restore original bytes", sum_patches[p].name);
    }
    if (rwx_arena) {
        VirtualFree(rwx_arena, 0, MEM_RELEASE);
    }

    // Scan live .rdata for all 990 CTrigger vtables!
    mts::v314::TriggerVtableScanSummary vt_sum{};
    const bool scan_ok = mts::v314::scan_trigger_vtables_in_pe_buffer(pe.raw.data(), pe.raw.size(), &vt_sum);
    CHECK(scan_ok, "scan_trigger_vtables_in_pe_buffer failed");
    std::printf("  CTrigger .rdata scan: base_eval=%u scope_override=%u (total=%u) indexed=%u "
                "[and=%u or=%u nor=%u nand=%u scripted=%u leaf=%u]\n",
                vt_sum.total_base_eval_vtables,
                vt_sum.scope_override_vtables,
                vt_sum.total_base_eval_vtables + vt_sum.scope_override_vtables,
                vt_sum.indexed_vtables,
                vt_sum.and_vtables,
                vt_sum.or_vtables,
                vt_sum.nor_vtables,
                vt_sum.nand_vtables,
                vt_sum.scripted_vtables,
                vt_sum.leaf_vtables);
    CHECK(vt_sum.total_base_eval_vtables == 989u,
          "Expected 989 base CTrigger::Evaluate vtables, got %u", vt_sum.total_base_eval_vtables);
    CHECK(vt_sum.scope_override_vtables == 1u,
          "Expected 1 CScopeTrigger override vtable, got %u", vt_sum.scope_override_vtables);
    CHECK(vt_sum.total_base_eval_vtables + vt_sum.scope_override_vtables == 990u,
          "Expected 990 total CTrigger vtables");
    CHECK(vt_sum.indexed_vtables == 981u,
          "Expected 981 constant-mask indexed CTrigger vtables, got %u", vt_sum.indexed_vtables);
    CHECK(vt_sum.and_vtables == 10u && vt_sum.or_vtables == 1u &&
          vt_sum.nor_vtables == 2u && vt_sum.nand_vtables == 1u &&
          vt_sum.scripted_vtables == 1u,
          "Expected and=10/or=1/nor=2/nand=1/scripted=1 vtables");
    CHECK(vt_sum.leaf_vtables == 966u,
          "Expected 966 leaf vtables, got %u", vt_sum.leaf_vtables);
}

// ============================================================================
// 2. opt_v314_distmatrix: v3.14 Pool CSR Extraction & 16-Thread APSP Parity
// ============================================================================
struct RefEdge {
    int32_t to;
    int64_t weight;
};

void solve_reference_apsp(
    int32_t                                  M,
    const std::vector<std::vector<RefEdge>>& adj,
    const std::vector<uint8_t>&              is_endpoint,
    const std::vector<uint32_t>&             row_offsets,
    std::vector<int64_t>&                    out_dist,
    std::vector<uint16_t>&                   out_hops)
{
    const uint32_t total = mts::v314::build_triangular_row_offsets(M, nullptr);
    out_dist.assign(total, mts::v314::distmatrix_rva::kUnreachableDist);
    out_hops.assign(total, mts::v314::distmatrix_rva::kUnreachableHops);
    if (M <= 1) return;

    constexpr int64_t kInf = (std::numeric_limits<int64_t>::max)() / 4;
    std::vector<int64_t>  d(static_cast<size_t>(M));
    std::vector<uint16_t> h(static_cast<size_t>(M));
    using QEntry = std::tuple<int64_t, uint16_t, int32_t>;

    for (int32_t src = 0; src < M - 1; ++src) {
        if (!is_endpoint[static_cast<size_t>(src)]) continue;
        std::fill(d.begin(), d.end(), kInf);
        std::fill(h.begin(), h.end(), mts::v314::distmatrix_rva::kUnreachableHops);
        std::priority_queue<QEntry, std::vector<QEntry>, std::greater<QEntry>> pq;

        d[static_cast<size_t>(src)] = 0;
        h[static_cast<size_t>(src)] = 0;
        pq.emplace(0, static_cast<uint16_t>(0), src);

        while (!pq.empty()) {
            const auto [cd, ch, u] = pq.top();
            pq.pop();
            if (cd != d[static_cast<size_t>(u)] || ch != h[static_cast<size_t>(u)]) continue;
            for (const RefEdge& e : adj[static_cast<size_t>(u)]) {
                if (e.to == u) continue;
                const int64_t  nd = cd + e.weight;
                const uint16_t nh = static_cast<uint16_t>(ch + 1u);
                if (nd < d[static_cast<size_t>(e.to)] ||
                    (nd == d[static_cast<size_t>(e.to)] && nh < h[static_cast<size_t>(e.to)])) {
                    d[static_cast<size_t>(e.to)] = nd;
                    h[static_cast<size_t>(e.to)] = nh;
                    pq.emplace(nd, nh, e.to);
                }
            }
        }

        const uint32_t base = row_offsets[static_cast<size_t>(src)];
        for (int32_t v = src + 1; v < M; ++v) {
            if (is_endpoint[static_cast<size_t>(v)] && d[static_cast<size_t>(v)] < kInf) {
                const uint32_t idx = base + static_cast<uint32_t>(v - src - 1);
                out_dist[idx] = d[static_cast<size_t>(v)];
                out_hops[idx] = h[static_cast<size_t>(v)];
            }
        }
    }
}

void test_distmatrix_csr_and_apsp() {
    std::printf("=== [2] opt_v314_distmatrix Pool CSR (+0x338/+0x344) & 16T APSP Parity ===\n");
    using namespace mts::v314;

    // Build a synthetic v3.14 CEntityPool<CGalacticObject> with M = 220 nodes:
    // - 3 disconnected components + sparse null slots + isolated nodes + parallel edges + equal-dist hop ties!
    constexpr int32_t kM = 220;
    std::mt19937 rng(0x31415926u);

    std::vector<std::vector<RefEdge>> raw_adj(kM);
    auto add_undir = [&](int32_t u, int32_t v, int64_t w) {
        raw_adj[static_cast<size_t>(u)].push_back({ v, w });
        raw_adj[static_cast<size_t>(v)].push_back({ u, w });
    };

    // Component A: nodes 0..119 (sparse slot 17 is deleted/null, node 23 is isolated)
    for (int32_t u = 0; u < 119; ++u) {
        if (u == 17 || u == 23) continue;
        int32_t nxt = u + 1;
        while (nxt == 17 || nxt == 23) ++nxt;
        if (nxt < 120) {
            add_undir(u, nxt, 200000LL + static_cast<int64_t>((rng() % 5u) * 50000u));
        }
    }
    for (int k = 0; k < 180; ++k) {
        const int32_t u = static_cast<int32_t>(rng() % 120u);
        const int32_t v = static_cast<int32_t>(rng() % 120u);
        if (u == v || u == 17 || v == 17 || u == 23 || v == 23) continue;
        const int64_t w = 100000LL * static_cast<int64_t>(1u + (rng() % 6u));
        add_undir(u, v, w);
        if ((k % 9) == 0) {
            // Parallel heavier edge to verify min-weight deduplication
            add_undir(u, v, w + 350000LL);
        }
    }
    // Explicit equal-distance hop tie-break diamond: 0 -> 1 -> 2 (100k + 100k = 200k, 2 hops) vs 0 -> 2 (200k, 1 hop)
    add_undir(0, 1, 100000LL);
    add_undir(1, 2, 100000LL);
    add_undir(0, 2, 200000LL);

    // Component B: nodes 130..189
    for (int32_t u = 130; u < 189; ++u) {
        add_undir(u, u + 1, 150000LL + static_cast<int64_t>((rng() % 4u) * 25000u));
    }
    for (int k = 0; k < 70; ++k) {
        const int32_t u = 130 + static_cast<int32_t>(rng() % 60u);
        const int32_t v = 130 + static_cast<int32_t>(rng() % 60u);
        if (u != v) add_undir(u, v, 100000LL * static_cast<int64_t>(1u + (rng() % 5u)));
    }

    // Component C: nodes 200..219
    for (int32_t u = 200; u < 219; ++u) {
        add_undir(u, u + 1, 100000LL);
    }

    // Materialize exact v3.14 binary structs (+0x08 handle, +0x338 hyperlanes data, +0x344 count, stride 0x20)
    struct MockSlot16 {
        uint64_t meta;
        void*    ptr;
    };
    std::vector<std::vector<uint8_t>> gal_objs(kM);
    std::vector<std::vector<uint8_t>> edge_bufs(kM);
    std::vector<MockSlot16>           pool_slots(kM + 8);
    std::vector<uint8_t>              null_gal(0x380, 0);
    *reinterpret_cast<uint32_t*>(null_gal.data() + distmatrix_rva::kGalObjHandleOffset) = 0xFFFFFFFFu;

    std::vector<void*>   systems(kM, nullptr);
    std::vector<uint8_t> is_endpoint(kM, 0u);

    for (int32_t u = 0; u < kM; ++u) {
        if (u == 17) continue; // sparse deleted slot
        gal_objs[static_cast<size_t>(u)].assign(0x380, 0);
        uint8_t* obj = gal_objs[static_cast<size_t>(u)].data();
        const uint32_t handle = (0x05u << 24u) | static_cast<uint32_t>(u);
        *reinterpret_cast<uint32_t*>(obj + distmatrix_rva::kGalObjHandleOffset) = handle;

        const auto& edges = raw_adj[static_cast<size_t>(u)];
        const int32_t deg = static_cast<int32_t>(edges.size());
        *reinterpret_cast<int32_t*>(obj + distmatrix_rva::kGalObjHyperlanesCountOffset) = deg;
        if (deg > 0) {
            is_endpoint[static_cast<size_t>(u)] = 1u;
            edge_bufs[static_cast<size_t>(u)].assign(static_cast<size_t>(deg) * distmatrix_rva::kHyperlaneStride, 0);
            uint8_t* eb = edge_bufs[static_cast<size_t>(u)].data();
            for (int32_t k = 0; k < deg; ++k) {
                uint8_t* e = eb + static_cast<size_t>(k) * distmatrix_rva::kHyperlaneStride;
                const uint32_t th = (0x05u << 24u) | static_cast<uint32_t>(edges[static_cast<size_t>(k)].to);
                *reinterpret_cast<uint32_t*>(e + distmatrix_rva::kHyperlaneTargetHandleOffset) = th;
                *reinterpret_cast<int64_t*>(e + distmatrix_rva::kHyperlaneWeightOffset) = edges[static_cast<size_t>(k)].weight;
            }
            *reinterpret_cast<uint8_t**>(obj + distmatrix_rva::kGalObjHyperlanesDataOffset) = eb;
        }

        pool_slots[static_cast<size_t>(u)] = { 0ULL, obj };
        systems[static_cast<size_t>(u)]    = obj;
    }

    std::vector<uint8_t> pool_raw(0x40, 0);
    *reinterpret_cast<MockSlot16**>(pool_raw.data() + distmatrix_rva::kPoolSlotsOffset)   = pool_slots.data();
    *reinterpret_cast<uint32_t*>(pool_raw.data() + distmatrix_rva::kPoolCapacityOffset)   = static_cast<uint32_t>(pool_slots.size());
    *reinterpret_cast<int32_t*>(pool_raw.data() + distmatrix_rva::kPoolMaxIdOffset)       = kM - 1;

    CsrGraph graph{};
    uint32_t active_sys = 0;
    const char* fail_reason = nullptr;
    const bool ext_ok = extract_and_validate_csr_from_pool(
        pool_raw.data(), null_gal.data(), kM, systems, &graph, &active_sys, &fail_reason);
    CHECK(ext_ok, "extract_and_validate_csr_from_pool failed: %s", fail_reason ? fail_reason : "?");
    CHECK(graph.is_symmetric && graph.num_nodes == kM, "CSR graph symmetry/num_nodes check failed");

    std::vector<uint32_t> row_off(kM - 1);
    const uint32_t total_pairs = build_triangular_row_offsets(kM, row_off.data());
    CHECK(total_pairs == static_cast<uint32_t>(kM * (kM - 1) / 2), "Triangular total mismatch");

    std::vector<int64_t>  ref_dist;
    std::vector<uint16_t> ref_hops;
    solve_reference_apsp(kM, raw_adj, is_endpoint, row_off, ref_dist, ref_hops);

    for (uint32_t threads : { 1u, 4u, 16u }) {
        std::vector<int64_t>  fast_dist(total_pairs, distmatrix_rva::kUnreachableDist);
        std::vector<uint16_t> fast_hops(total_pairs, distmatrix_rva::kUnreachableHops);
        CsrSolveMetrics metrics{};
        const bool ok = solve_apsp_csr_parallel(
            graph, row_off.data(), fast_dist.data(), fast_hops.data(), threads, &metrics);
        CHECK(ok, "solve_apsp_csr_parallel(%uT) failed", threads);
        CHECK(metrics.num_components == 3u, "Expected 3 connected components, got %u", metrics.num_components);

        std::vector<int64_t> dummy_bp(kM, distmatrix_rva::kUnreachableDist);
        std::vector<DistMatrixMismatchSample> samples;
        const DistMatrixVerifyReport rep = compare_distmatrix_snapshots(
            kM,
            row_off.data(), static_cast<int32_t>(row_off.size()),
            fast_dist.data(), static_cast<int32_t>(fast_dist.size()),
            row_off.data(), static_cast<int32_t>(row_off.size()),
            fast_hops.data(), static_cast<int32_t>(fast_hops.size()),
            dummy_bp.data(), kM,
            row_off.data(), static_cast<int32_t>(row_off.size()),
            ref_dist.data(), static_cast<int32_t>(ref_dist.size()),
            row_off.data(), static_cast<int32_t>(row_off.size()),
            ref_hops.data(), static_cast<int32_t>(ref_hops.size()),
            dummy_bp.data(), kM,
            &samples);
        CHECK(!rep.size_mismatch && !rep.row_offset_mismatch &&
              rep.dist_mismatches == 0 && rep.hop_mismatches == 0 && rep.bypass_mismatches == 0,
              "APSP %uT mismatch: dist=%llu hop=%llu",
              threads,
              static_cast<unsigned long long>(rep.dist_mismatches),
              static_cast<unsigned long long>(rep.hop_mismatches));
    }

    // Verify asymmetric hyperlane detection triggers safe fallback
    *reinterpret_cast<int64_t*>(edge_bufs[0].data() + distmatrix_rva::kHyperlaneWeightOffset) = 5000LL;
    CsrGraph bad_graph{};
    const char* bad_reason = nullptr;
    const bool bad_ok = extract_and_validate_csr_from_pool(
        pool_raw.data(), null_gal.data(), kM, systems, &bad_graph, nullptr, &bad_reason);
    CHECK(!bad_ok && bad_reason && std::strcmp(bad_reason, "asymmetric_hyperlanes") == 0,
          "Expected asymmetric_hyperlanes rejection");

    CHECK(parse_distmatrix_verify_limit(nullptr) == 0ULL, "verify parse null");
    CHECK(parse_distmatrix_verify_limit(L"0") == 0ULL, "verify parse 0");
    CHECK(parse_distmatrix_verify_limit(L"1") == 1ULL, "verify parse 1");
    CHECK(parse_distmatrix_verify_limit(L"all") == (std::numeric_limits<uint64_t>::max)(), "verify parse all");
    CHECK(parse_distmatrix_verify_limit(L"7") == 7ULL, "verify parse 7");
}

// ============================================================================
// 3. opt_v314_ai Stage 3B: Sparse CSR, Bidirectional/Resumable & K>900 Relays
// ============================================================================
mts::v314::AiHyperlaneGraphInput make_v314_csr(
    int32_t                                                    n,
    const std::vector<std::tuple<int32_t, int32_t, int64_t>>&  undirected_edges,
    const std::vector<int32_t>&                                global_portals,
    const std::vector<std::tuple<int32_t, int32_t, int64_t>>&  directed_extra = {})
{
    std::vector<std::vector<mts::v314::AiCsrEdge>> adj(static_cast<size_t>(n));
    for (const auto& [u, v, c] : undirected_edges) {
        if (u == v) continue;
        adj[static_cast<size_t>(u)].push_back({ c, static_cast<uint32_t>(v), 0u });
        adj[static_cast<size_t>(v)].push_back({ c, static_cast<uint32_t>(u), 0u });
    }
    for (const auto& [u, v, c] : directed_extra) {
        if (u == v) continue;
        adj[static_cast<size_t>(u)].push_back({ c, static_cast<uint32_t>(v), 0u });
    }
    mts::v314::AiHyperlaneGraphInput in{};
    in.num_nodes = n;
    in.row_ptr.resize(static_cast<size_t>(n) + 1u, 0u);
    for (int32_t u = 0; u < n; ++u) {
        in.row_ptr[static_cast<size_t>(u)] = static_cast<uint32_t>(in.edges.size());
        auto& row = adj[static_cast<size_t>(u)];
        std::sort(row.begin(), row.end(), [](const mts::v314::AiCsrEdge& a, const mts::v314::AiCsrEdge& b) {
            if (a.to != b.to) return a.to < b.to;
            return a.cost < b.cost;
        });
        for (size_t i = 0; i < row.size(); ++i) {
            if (i == 0u || row[i].to != row[i - 1u].to) {
                in.edges.push_back(row[i]);
            }
        }
    }
    in.row_ptr[static_cast<size_t>(n)] = static_cast<uint32_t>(in.edges.size());
    in.global_portal_sys = global_portals;
    in.is_symmetric = directed_extra.empty();
    return in;
}

mts::v314::AiDistResult reference_v314_dijkstra(
    const mts::v314::AiHyperlaneGraphInput&             hgraph,
    const std::vector<mts::v314::AiDirectedBypassEdge>& bypasses,
    int32_t                                             src,
    int32_t                                             dst,
    bool                                                weighted)
{
    using namespace mts::v314;
    const int32_t n = hgraph.num_nodes;
    if (src < 0 || src >= n || dst < 0 || dst >= n) {
        return { ai_rva::kUnreachableDist, ai_rva::kUnreachableHops, 0u, 0u };
    }
    if (src == dst) {
        return { 0LL, 0u, 0u, 0u };
    }

    std::vector<std::vector<std::pair<int32_t, int64_t>>> bp_adj(static_cast<size_t>(n));
    for (const auto& e : bypasses) {
        if (e.src_sys != e.dst_sys) {
            bp_adj[static_cast<size_t>(e.src_sys)].push_back(
                { e.dst_sys, weighted ? e.weighted_cost : ai_rva::kFixedOne });
        }
    }

    using Q = std::tuple<int64_t, uint32_t, int32_t>;
    std::vector<int64_t>  d(static_cast<size_t>(n), ai_rva::kInfDist);
    std::vector<uint32_t> h(static_cast<size_t>(n), ai_rva::kUnreachableHops);
    std::priority_queue<Q, std::vector<Q>, std::greater<Q>> pq;
    d[static_cast<size_t>(src)] = 0LL;
    h[static_cast<size_t>(src)] = 0u;
    pq.emplace(0LL, 0u, src);

    while (!pq.empty()) {
        const auto [cd, ch, u] = pq.top();
        pq.pop();
        if (cd != d[static_cast<size_t>(u)] || ch != h[static_cast<size_t>(u)]) continue;
        if (u == dst) {
            return { cd, static_cast<uint16_t>(ch), 0u, 0u };
        }
        const uint32_t e0 = hgraph.row_ptr[static_cast<size_t>(u)];
        const uint32_t e1 = hgraph.row_ptr[static_cast<size_t>(u) + 1u];
        for (uint32_t ei = e0; ei < e1; ++ei) {
            const int32_t  v  = static_cast<int32_t>(hgraph.edges[ei].to);
            const int64_t  nd = cd + (weighted ? hgraph.edges[ei].cost : ai_rva::kFixedOne);
            const uint32_t nh = ch + 1u;
            if (nd < d[static_cast<size_t>(v)] || (nd == d[static_cast<size_t>(v)] && nh < h[static_cast<size_t>(v)])) {
                d[static_cast<size_t>(v)] = nd;
                h[static_cast<size_t>(v)] = nh;
                pq.emplace(nd, nh, v);
            }
        }
        for (const auto& be : bp_adj[static_cast<size_t>(u)]) {
            const int32_t  v  = be.first;
            const int64_t  nd = cd + be.second;
            const uint32_t nh = ch + 1u;
            if (nd < d[static_cast<size_t>(v)] || (nd == d[static_cast<size_t>(v)] && nh < h[static_cast<size_t>(v)])) {
                d[static_cast<size_t>(v)] = nd;
                h[static_cast<size_t>(v)] = nh;
                pq.emplace(nd, nh, v);
            }
        }
    }
    return { ai_rva::kUnreachableDist, ai_rva::kUnreachableHops, 0u, 0u };
}

void test_stage3b_portal_graph_and_lpt() {
    std::printf("=== [3] opt_v314_ai Stage 3B L2 Sparse CSR + Bidir/Resumable (4 Modes, K>900 Relays) & LPT ===\n");
    using namespace mts::v314;

    // 1) Verify v3.14 0x0058f880 hyperlane travel cost formula
    CHECK(ai_calc_hyperlane_travel_cost(500000LL, 0LL, 100000LL) == 100000LL + 500000LL, "travel cost normal");
    CHECK(ai_calc_hyperlane_travel_cost(333333LL, 50000LL, 200000LL) == 150000LL + (333333LL * 100000LL) / 200000LL,
          "travel cost fractional");
    CHECK(ai_calc_hyperlane_travel_cost(500000LL, 25000LL, 0LL) == 125000LL + 0x00000000FFFFFFFFLL,
          "travel cost zero speed");
    CHECK(ai_calc_hyperlane_travel_cost(std::numeric_limits<int64_t>::max(), 0LL, 100000LL) ==
          100000LL + 0x00000000FFFFFFFFLL,
          "travel cost int64_max sentinel");
    CHECK(ai_calc_bypass_travel_cost(3, 2) == 600000LL, "bypass cost (3+2+1)*100000");

    // 2) Build synthetic 140-node galaxy with 2 disconnected hyperlane islands bridged by portals
    constexpr int32_t kN = 140;
    std::mt19937 rng(0xB9C5314u);
    std::vector<std::vector<AiCsrEdge>> adj_list(kN);
    auto add_hl = [&](int32_t u, int32_t v, int64_t raw_len) {
        const int64_t c = ai_calc_hyperlane_travel_cost(raw_len, 20000LL, 150000LL);
        adj_list[static_cast<size_t>(u)].push_back({ c, static_cast<uint32_t>(v), 0u });
        adj_list[static_cast<size_t>(v)].push_back({ c, static_cast<uint32_t>(u), 0u });
    };

    for (int32_t u = 0; u < 79; ++u) add_hl(u, u + 1, 100000LL + static_cast<int64_t>((rng() % 8u) * 40000u));
    for (int32_t u = 80; u < 138; ++u) add_hl(u, u + 1, 120000LL + static_cast<int64_t>((rng() % 7u) * 350000u));
    // Node 139 stays completely disconnected!
    for (int k = 0; k < 160; ++k) {
        const bool second = (k >= 95);
        const int32_t base = second ? 80 : 0;
        const int32_t span = second ? 59 : 80;
        const int32_t u = base + static_cast<int32_t>(rng() % static_cast<uint32_t>(span));
        const int32_t v = base + static_cast<int32_t>(rng() % static_cast<uint32_t>(span));
        if (u != v) add_hl(u, v, 80000LL + static_cast<int64_t>((rng() % 10u) * 50000u));
    }

    AiHyperlaneGraphInput input{};
    input.num_nodes    = kN;
    input.is_symmetric = true;
    input.row_ptr.resize(kN + 1, 0u);
    for (int32_t u = 0; u < kN; ++u) {
        input.row_ptr[static_cast<size_t>(u)] = static_cast<uint32_t>(input.edges.size());
        auto& vec = adj_list[static_cast<size_t>(u)];
        std::sort(vec.begin(), vec.end(), [](const AiCsrEdge& a, const AiCsrEdge& b) {
            if (a.to != b.to) return a.to < b.to;
            return a.cost < b.cost;
        });
        uint32_t prev = UINT32_MAX;
        for (const auto& e : vec) {
            if (e.to != prev) {
                prev = e.to;
                input.edges.push_back(e);
            }
        }
    }
    input.row_ptr[kN] = static_cast<uint32_t>(input.edges.size());
    // Global portals (intentionally omit node 115 so post-load dynamic portal fallback is exercised too!)
    input.global_portal_sys = { 3, 18, 42, 67, 85, 102, 128 };

    GalaxyPortalGraph graph{};
    graph.epoch = 42u;
    CHECK(build_galaxy_portal_graph(input, 4u, &graph), "build_galaxy_portal_graph failed");

    // Define bypass sets for Standard (gateways + hyper-relays), NoRelay (gateways only), AlwaysBp (+ L-gate 67->115)
    std::vector<AiDirectedBypassEdge> edges_norelay = {
        { 3,  42,  ai_calc_bypass_travel_cost(0, 0) },
        { 42, 3,   ai_calc_bypass_travel_cost(0, 0) },
        { 42, 85,  ai_calc_bypass_travel_cost(2, 1) }, // bridges island 1 <-> island 2!
        { 85, 42,  ai_calc_bypass_travel_cost(2, 1) },
        { 85, 128, ai_calc_bypass_travel_cost(0, 0) },
    };
    std::vector<AiDirectedBypassEdge> edges_std = edges_norelay;
    edges_std.push_back({ 18, 102, ai_calc_bypass_travel_cost(1, 0) }); // hyper-relay chain
    edges_std.push_back({ 102, 18, ai_calc_bypass_travel_cost(1, 0) });

    std::vector<AiDirectedBypassEdge> edges_always = edges_std;
    edges_always.push_back({ 67, 115, ai_calc_bypass_travel_cost(0, 0) }); // post-load portal 115 (gidx == -1)!

    CountryPortalSnapshot snap_std{}, snap_norelay{}, snap_always{};
    CHECK(build_country_portal_snapshot(graph, edges_std,     true,  &snap_std),     "build snap_std");
    CHECK(build_country_portal_snapshot(graph, edges_norelay, false, &snap_norelay), "build snap_norelay");
    CHECK(build_country_portal_snapshot(graph, edges_always,  false, &snap_always),  "build snap_always");

    // Reference full-graph Dijkstra/BFS over hyperlanes + directed bypass edges
    auto ref_query = [&](const std::vector<AiDirectedBypassEdge>& bp_edges, bool weighted, int32_t s, int32_t t) -> AiDistResult {
        if (s == t) return { 0LL, 0u, 0u, 0u };
        using Q = std::tuple<int64_t, uint32_t, int32_t>;
        std::vector<int64_t>  d(kN, ai_rva::kInfDist);
        std::vector<uint32_t> h(kN, ai_rva::kUnreachableHops);
        std::priority_queue<Q, std::vector<Q>, std::greater<Q>> pq;
        d[static_cast<size_t>(s)] = 0LL;
        h[static_cast<size_t>(s)] = 0u;
        pq.emplace(0LL, 0u, s);

        while (!pq.empty()) {
            const auto [cd, ch, u] = pq.top();
            pq.pop();
            if (cd != d[static_cast<size_t>(u)] || ch != h[static_cast<size_t>(u)]) continue;
            if (u == t) break;
            const uint32_t e0 = input.row_ptr[static_cast<size_t>(u)];
            const uint32_t e1 = input.row_ptr[static_cast<size_t>(u) + 1u];
            for (uint32_t ei = e0; ei < e1; ++ei) {
                const int32_t  v  = static_cast<int32_t>(input.edges[ei].to);
                const int64_t  nd = cd + (weighted ? input.edges[ei].cost : ai_rva::kFixedOne);
                const uint32_t nh = ch + 1u;
                if (nd < d[static_cast<size_t>(v)] || (nd == d[static_cast<size_t>(v)] && nh < h[static_cast<size_t>(v)])) {
                    d[static_cast<size_t>(v)] = nd;
                    h[static_cast<size_t>(v)] = nh;
                    pq.emplace(nd, nh, v);
                }
            }
            for (const auto& be : bp_edges) {
                if (be.src_sys != u) continue;
                const int32_t  v  = be.dst_sys;
                const int64_t  nd = cd + (weighted ? be.weighted_cost : ai_rva::kFixedOne);
                const uint32_t nh = ch + 1u;
                if (nd < d[static_cast<size_t>(v)] || (nd == d[static_cast<size_t>(v)] && nh < h[static_cast<size_t>(v)])) {
                    d[static_cast<size_t>(v)] = nd;
                    h[static_cast<size_t>(v)] = nh;
                    pq.emplace(nd, nh, v);
                }
            }
        }
        if (d[static_cast<size_t>(t)] >= ai_rva::kInfDist || h[static_cast<size_t>(t)] >= ai_rva::kUnreachableHops) {
            return { ai_rva::kUnreachableDist, ai_rva::kUnreachableHops, 0u, 0u };
        }
        return { d[static_cast<size_t>(t)], static_cast<uint16_t>(h[static_cast<size_t>(t)]), 0u, 0u };
    };

    // Concurrent 8-thread parity check across ALL 140 x 140 pairs x 4 modes (78,400 queries!)
    std::atomic<uint64_t> mismatches{0};
    std::atomic<int32_t>  next_u{0};
    auto worker = [&]() {
        auto tc = std::make_unique<AiThreadCache>();
        for (;;) {
            const int32_t u = next_u.fetch_add(1, std::memory_order_relaxed);
            if (u >= kN) break;
            for (int32_t v = 0; v < kN; ++v) {
                const AiDistResult fw  = query_portal_weighted(graph, snap_std,     u, v, tc.get(), 1u);
                const AiDistResult rw  = ref_query(edges_std,     true,  u, v);
                const AiDistResult fh  = query_portal_hops(graph,     snap_std,     u, v, tc.get(), 1u);
                const AiDistResult rh  = ref_query(edges_std,     false, u, v);
                const AiDistResult fnr = query_portal_hops(graph,     snap_norelay, u, v, tc.get(), 1u);
                const AiDistResult rnr = ref_query(edges_norelay, false, u, v);
                const AiDistResult fa  = query_portal_hops(graph,     snap_always,  u, v, tc.get(), 1u);
                const AiDistResult ra  = ref_query(edges_always,  false, u, v);
                if (fw.dist != rw.dist || fw.hops != rw.hops ||
                    fh.dist != rh.dist || fh.hops != rh.hops ||
                    fnr.dist != rnr.dist || fnr.hops != rnr.hops ||
                    fa.dist != ra.dist || fa.hops != ra.hops) {
                    mismatches.fetch_add(1u, std::memory_order_relaxed);
                }
            }
        }
    };
    std::vector<std::thread> pool;
    for (int t = 0; t < 8; ++t) pool.emplace_back(worker);
    for (auto& th : pool) th.join();
    CHECK(mismatches.load() == 0ULL, "Portal-Decomposition 78,400-query parity failed (%llu mismatches)",
          static_cast<unsigned long long>(mismatches.load()));

    // Cold (nullptr TLS cache) parity check
    const AiDistResult cold_w = query_portal_weighted(graph, snap_std, 5, 130, nullptr, 1u);
    const AiDistResult ref_w  = ref_query(edges_std, true, 5, 130);
    CHECK(cold_w.dist == ref_w.dist && cold_w.hops == ref_w.hops, "Cold query_portal_weighted mismatch");

    // 3) Adversarial Equal-Distance Hop Tie-Break Diamond + Asymmetric Directed Bypasses & Hyperlanes
    {
        // 5-hop equal-dist path: 0 -1M-> 1 -1M-> 2 -1M-> 3 -1M-> 4 -1M-> 7 (cost 5,000,000, 5 hops; meets at 4M!)
        // 3-hop equal-dist path: 0 -2.5M-> 5 -0.1M-> 6 -2.4M-> 7            (cost 5,000,000, 3 hops -> MUST WIN!)
        // Plus asymmetric directed bypasses (12 -> 68 cost 200k vs 68 -> 12 cost 450k; one-way catapult 3 -> 88)
        // and modded asymmetric hyperlane (79 -> 80 cost 900k, no reverse hyperlane)!
        const int32_t DN = 120;
        std::mt19937_64 rng_d(2026314ULL);
        std::vector<std::tuple<int32_t, int32_t, int64_t>> uedges = {
            { 0, 1, 1000000LL }, { 1, 2, 1000000LL }, { 2, 3, 1000000LL }, { 3, 4, 1000000LL }, { 4, 7, 1000000LL },
            { 0, 5, 2500000LL }, { 5, 6,  100000LL }, { 6, 7, 2400000LL },
            { 8, 9, 1000000LL }, { 9, 10, 1000000LL }, { 10, 11, 3200000LL },
            { 8, 5, 2500000LL }, { 6, 11, 2500000LL }
        };
        for (int32_t i = 11; i < 79; ++i) {
            uedges.emplace_back(i, i + 1, (1 + static_cast<int64_t>(rng_d() % 4)) * 100000LL);
        }
        for (int32_t i = 80; i < 109; ++i) {
            uedges.emplace_back(i, i + 1, 200000LL);
        }
        for (int32_t i = 110; i < 118; ++i) {
            uedges.emplace_back(i, i + 1, 300000LL); // unreachable component
        }
        const std::vector<std::tuple<int32_t, int32_t, int64_t>> dir_hyper = {
            { 79, 80, 900000LL }
        };
        const std::vector<AiDirectedBypassEdge> asym_bp = {
            { 5,  6,  200000LL }, // parallel slower bypass on 5->6 (hyperlane 100k must win, or 520k on 8->11!)
            { 12, 68, 200000LL },
            { 68, 12, 450000LL }, // asymmetric reverse bypass weight
            { 3,  88, 100000LL }, // strictly one-way catapult into component 80..109
            { 95, 20, 300000LL }, // strictly one-way return from 95 -> 20
        };
        const auto d_in = make_v314_csr(DN, uedges, { 3, 5, 6, 12, 20, 68, 88, 95 }, dir_hyper);
        GalaxyHyperlaneGraph d_graph{};
        CountryBypassSnapshot d_snap{};
        CHECK(build_galaxy_hyperlane_graph(d_in, 1u, &d_graph), "asymmetric + tie-break diamond graph build");
        CHECK(!d_graph.is_symmetric, "asymmetric hyperlane detected & reverse CSR built");
        CHECK(build_country_bypass_snapshot(d_graph, asym_bp, true, &d_snap), "asymmetric + tie-break snapshot build");

        const AiDistResult d07 = query_portal_weighted(d_graph, d_snap, 0, 7, nullptr, 1u);
        CHECK(d07.dist == 5000000LL && d07.hops == 3u,
              "Adversarial 0->7 equal-distance tie-break must pick 3 hops over 5 hops (got dist=%lld hops=%u)",
              static_cast<long long>(d07.dist), static_cast<unsigned>(d07.hops));

        auto tc_fwd = std::make_unique<AiThreadCache>();
        auto tc_rev = std::make_unique<AiThreadCache>();
        uint64_t asym_mis = 0u;
        // Pass A: outer dst, inner src -> Reverse Resumable promotion
        for (int32_t dst = 0; dst < DN; ++dst) {
            for (int32_t src = 0; src < DN; ++src) {
                const auto rw = reference_v314_dijkstra(d_in, asym_bp, src, dst, true);
                const auto rh = reference_v314_dijkstra(d_in, asym_bp, src, dst, false);
                const auto gw = query_portal_weighted(d_graph, d_snap, src, dst, tc_rev.get(), 1u);
                const auto gh = query_portal_hops(d_graph, d_snap, src, dst, tc_rev.get(), 1u);
                if (gw.dist != rw.dist || gw.hops != rw.hops || gh.dist != rh.dist || gh.hops != rh.hops) {
                    ++asym_mis;
                }
                if (((src * 11 + dst * 7) % 5) == 0) {
                    const auto cw = query_portal_weighted(d_graph, d_snap, src, dst, nullptr, 1u);
                    const auto ch = query_portal_hops(d_graph, d_snap, src, dst, nullptr, 1u);
                    if (cw.dist != rw.dist || cw.hops != rw.hops || ch.dist != rh.dist || ch.hops != rh.hops) {
                        ++asym_mis;
                    }
                }
            }
        }
        // Pass B: outer src, inner dst -> Forward Resumable promotion
        for (int32_t src = 0; src < DN; ++src) {
            for (int32_t dst = 0; dst < DN; ++dst) {
                const auto gw = query_portal_weighted(d_graph, d_snap, src, dst, tc_fwd.get(), 1u);
                const auto gh = query_portal_hops(d_graph, d_snap, src, dst, tc_fwd.get(), 1u);
                const auto rw = query_portal_weighted(d_graph, d_snap, src, dst, tc_rev.get(), 1u);
                const auto rh = query_portal_hops(d_graph, d_snap, src, dst, tc_rev.get(), 1u);
                if (gw.dist != rw.dist || gw.hops != rw.hops || gh.dist != rh.dist || gh.hops != rh.hops) {
                    ++asym_mis;
                }
            }
        }
        CHECK(asym_mis == 0ULL, "Asymmetric bypass/hyperlane + tie-break Fwd/Rev/Bidir parity failed (%llu mismatches)",
              static_cast<unsigned long long>(asym_mis));
        CHECK(tc_fwd->dst_cache_hits > 25000ULL && tc_rev->dst_cache_hits > 25000ULL,
              "Expected >98%% Resumable cache hit rate in both Fwd & Rev passes");
    }

    // 4) Overlord Late-Game Scale (N = 1,000 stars, K = 920+ hyper-relays + gateways > 512!)
    //    + NoRelayHops exclusion + 2nd-touch promotion + 16-Thread Concurrent Stress Parity (>=64,000 queries)
    {
        constexpr int32_t kBigN = 1000;
        std::mt19937_64 rng_big(0x900314B9C5ULL);
        std::vector<std::tuple<int32_t, int32_t, int64_t>> big_uedges;
        big_uedges.reserve(2200);

        // 0..949: main galaxy 32x30 grid + chords; 950..959: relay-bridged subcluster;
        // 960..989: L-Cluster (L-Gate only); 990..999: unreachable cluster
        constexpr int32_t kCols = 32;
        for (int32_t u = 0; u < 950; ++u) {
            const int32_t r = u / kCols;
            const int32_t c = u % kCols;
            if (c + 1 < kCols && u + 1 < 950) {
                const int64_t cost = ai_calc_hyperlane_travel_cost(
                    500000LL + static_cast<int64_t>(rng_big() % 1000000ULL), 1500000LL, 100000LL);
                big_uedges.emplace_back(u, u + 1, cost);
            }
            if (r + 1 < 30 && u + kCols < 950 && (rng_big() % 100ULL) < 70ULL) {
                const int64_t cost = ai_calc_hyperlane_travel_cost(
                    500000LL + static_cast<int64_t>(rng_big() % 1000000ULL), 1500000LL, 100000LL);
                big_uedges.emplace_back(u, u + kCols, cost);
            }
        }
        // Subcluster 950..959 connected to main galaxy via long 8-hop hyperlane detour 949-950..959
        // AND a direct 1-hop hyper-relay shortcut 10 <-> 955 (excluded in NoRelayHops!)
        big_uedges.emplace_back(949, 950, 2200000LL);
        for (int32_t u = 950; u < 959; ++u) big_uedges.emplace_back(u, u + 1, 2200000LL);
        for (int32_t u = 960; u < 989; ++u) big_uedges.emplace_back(u, u + 1, 2100000LL);
        for (int32_t u = 990; u < 999; ++u) big_uedges.emplace_back(u, u + 1, 2200000LL);

        // 905 systems (0..904) + system 955 have Overlord Hyper-Relays (> 512 cap!)
        std::vector<uint8_t> has_relay(static_cast<size_t>(kBigN), 0u);
        std::vector<int32_t> big_portals;
        big_portals.reserve(940);
        for (int32_t u = 0; u < 905; ++u) {
            has_relay[static_cast<size_t>(u)] = 1u;
            big_portals.push_back(u);
        }
        has_relay[955] = 1u;
        big_portals.push_back(955);

        std::vector<AiDirectedBypassEdge> bp_norelay; // Gateways + wormholes ONLY (hyper_relay excluded!)
        std::vector<AiDirectedBypassEdge> bp_std;     // Gateways + wormholes + 906 hyper-relays!
        std::vector<AiDirectedBypassEdge> bp_always;  // Standard + unactivated always_active L-Gates!

        // 24 Gateways + L-Gate into 960 (clique of 25 gateways, cost 100,000)
        std::vector<int32_t> gateways;
        for (int i = 0; i < 24; ++i) {
            const int32_t s = (i * 39 + 7) % 950;
            gateways.push_back(s);
            big_portals.push_back(s);
        }
        gateways.push_back(960);
        big_portals.push_back(960);

        const int64_t gw_cost = ai_calc_bypass_travel_cost(0, 0);
        for (int32_t a : gateways) {
            for (int32_t b : gateways) {
                if (a != b) bp_norelay.push_back({ a, b, gw_cost });
            }
        }
        // 6 Wormhole pairs + asymmetric catapult shortcuts (non-relay bypasses)
        for (int i = 0; i < 6; ++i) {
            const int32_t a = 905 + (i * 7) % 44;
            const int32_t b = (i * 151 + 19) % 905;
            big_portals.push_back(a);
            big_portals.push_back(b);
            bp_norelay.push_back({ a, b, ai_calc_bypass_travel_cost(3, 2) });
            bp_norelay.push_back({ b, a, ai_calc_bypass_travel_cost(3, 2) });
        }
        bp_norelay.push_back({ 910, 975, 250000LL }); // one-way catapult into L-Cluster
        bp_norelay.push_back({ 42,  945, 180000LL });
        bp_norelay.push_back({ 945, 42,  450000LL }); // asymmetric reverse cost

        bp_std = bp_norelay;
        const int64_t relay_cost = ai_calc_bypass_travel_cost(1, 1); // 300,000 << hyperlane ~2,100,000
        for (const auto& [u, v, hc] : big_uedges) {
            (void)hc;
            if (has_relay[static_cast<size_t>(u)] && has_relay[static_cast<size_t>(v)]) {
                bp_std.push_back({ u, v, relay_cost });
                bp_std.push_back({ v, u, relay_cost });
            }
        }
        // Direct hyper-relay shortcut 10 <-> 955 (1 hop with relays, multi-hop without relays!)
        bp_std.push_back({ 10, 955, relay_cost });
        bp_std.push_back({ 955, 10, relay_cost });

        bp_always = bp_std;
        bp_always.push_back({ 920, 985, gw_cost }); // always_active bypass into 985
        bp_always.push_back({ 985, 920, gw_cost });

        std::sort(big_portals.begin(), big_portals.end());
        big_portals.erase(std::unique(big_portals.begin(), big_portals.end()), big_portals.end());

        const auto big_in = make_v314_csr(kBigN, big_uedges, big_portals);
        GalaxyHyperlaneGraph big_graph{};
        big_graph.epoch = 99u;
        CountryBypassSnapshot big_std{}, big_norelay{}, big_always{};

        CHECK(build_galaxy_hyperlane_graph(big_in, 8u, &big_graph), "1,000-star K>900 relay graph build");
        CHECK(build_country_bypass_snapshot(big_graph, bp_std,     true,  &big_std),     "K>900 Standard snapshot build");
        CHECK(build_country_bypass_snapshot(big_graph, bp_norelay, false, &big_norelay), "K>900 NoRelay snapshot build");
        CHECK(build_country_bypass_snapshot(big_graph, bp_always,  false, &big_always),  "K>900 AlwaysBp snapshot build");

        std::printf("  Overlord 1k-star CSR: N=%d G=%u graph_mem=%zu KB | K_std=%u (>512!) std_mem=%zu KB | K_norelay=%u norelay_mem=%zu KB\n",
                    big_graph.num_nodes, big_graph.num_global_portals, big_graph.memory_bytes() / 1024u,
                    big_std.k, big_std.memory_bytes() / 1024u,
                    big_norelay.k, big_norelay.memory_bytes() / 1024u);

        CHECK(big_std.k >= 906u, "Expected K_std >= 906 (> 512 portal cliff!), got %u", big_std.k);
        CHECK(big_norelay.k < 64u, "Expected NoRelay snapshot to exclude all 906 hyper-relays (got K=%u)", big_norelay.k);
        CHECK(big_graph.memory_bytes() < 100u * 1024u, "1k-star GalaxyHyperlaneGraph must fit in <100 KB");
        CHECK(big_std.memory_bytes() < 140u * 1024u, "1k-star + 906-relay CountryBypassSnapshot must fit in <140 KB");

        // Verify NoRelayHops explicitly excludes hyper-relay shortcut 10 -> 955 while Standard Hops uses it!
        const AiDistResult h_with_relay = query_portal_hops(big_graph, big_std,     10, 955, nullptr, 1u);
        const AiDistResult h_no_relay   = query_portal_hops(big_graph, big_norelay, 10, 955, nullptr, 1u);
        const AiDistResult r_no_relay   = reference_v314_dijkstra(big_in, bp_norelay, 10, 955, false);
        CHECK(h_with_relay.hops == 1u && h_no_relay.hops > 1u &&
              h_no_relay.dist == r_no_relay.dist && h_no_relay.hops == r_no_relay.hops,
              "NoRelayHops exclusion check failed: std_hops=%u norelay_hops=%u ref=%u",
              h_with_relay.hops, h_no_relay.hops, r_no_relay.hops);

        // Verify malformed edge rejection & negative unsupported sentinel
        CountryBypassSnapshot bad_snap{};
        const std::vector<AiDirectedBypassEdge> bad_edges = { { 0, 1, 0LL } };
        CHECK(!build_country_bypass_snapshot(big_graph, bad_edges, true, &bad_snap),
              "Zero/negative bypass cost must be rejected");
        bad_snap.unsupported = true;
        bad_snap.num_nodes   = kBigN;
        bad_snap.has_time    = true;
        const AiDistResult unsup_res = query_portal_weighted(big_graph, bad_snap, 0, 1, nullptr, 1u);
        CHECK(unsup_res.dist == ai_rva::kUnreachableDist && unsup_res.hops == ai_rva::kUnreachableHops,
              "Unsupported sentinel snapshot must return unreachable");

        // Precompute 256 ground-truth reference queries across all 4 v3.14 modes (1-to-many, many-to-1, L-Cluster, unreachable)
        struct QuadRef {
            int32_t      u;
            int32_t      v;
            AiDistResult w_std;
            AiDistResult h_std;
            AiDistResult h_norelay;
            AiDistResult h_always;
        };
        std::vector<QuadRef> refs;
        refs.reserve(256);
        auto push_ref = [&](int32_t u, int32_t v) {
            refs.push_back({
                u, v,
                reference_v314_dijkstra(big_in, bp_std,     u, v, true),
                reference_v314_dijkstra(big_in, bp_std,     u, v, false),
                reference_v314_dijkstra(big_in, bp_norelay, u, v, false),
                reference_v314_dijkstra(big_in, bp_always,  u, v, false),
            });
        };
        for (int s = 0; s < 8; ++s) {
            const int32_t u = static_cast<int32_t>(rng_big() % kBigN);
            for (int d = 0; d < 16; ++d) push_ref(u, static_cast<int32_t>(rng_big() % kBigN));
        }
        for (int d = 0; d < 4; ++d) {
            const int32_t v = static_cast<int32_t>(rng_big() % kBigN);
            for (int s = 0; s < 16; ++s) push_ref(static_cast<int32_t>(rng_big() % kBigN), v);
        }
        for (int i = 0; i < 64; ++i) {
            const int32_t u = (i < 8) ? (990 + i) : ((i == 16) ? 10 : static_cast<int32_t>(rng_big() % kBigN));
            const int32_t v = (i >= 8 && i < 16) ? (960 + i) : ((i == 16) ? 955 : static_cast<int32_t>(rng_big() % kBigN));
            push_ref(u, v);
        }

        // 16-thread concurrent stress parity across all 4 modes (>= 64,000 queries!)
        std::atomic<uint64_t> stress_errors{0};
        std::atomic<uint64_t> stress_queries{0};
        std::atomic<uint64_t> stress_promotions{0};
        std::vector<std::thread> stress_threads;
        for (int t = 0; t < 16; ++t) {
            stress_threads.emplace_back([&, t]() {
                auto tc = std::make_unique<AiThreadCache>();
                uint64_t local_q = 0;
                for (int iter = 0; iter < 1200; ++iter) {
                    const auto& r = refs[static_cast<size_t>((iter + t * 17) & 255)];
                    const uint64_t gen = (iter < 600) ? 1u : 2u; // exercise epoch bump mid-stream!
                    AiThreadCache* const use_tc = ((iter & 63) == 0) ? nullptr : tc.get();

                    const auto gw  = query_portal_weighted(big_graph, big_std,     r.u, r.v, use_tc, gen);
                    const auto gh  = query_portal_hops(big_graph,     big_std,     r.u, r.v, use_tc, gen);
                    const auto gnr = query_portal_hops(big_graph,     big_norelay, r.u, r.v, use_tc, gen);
                    const auto ga  = query_portal_hops(big_graph,     big_always,  r.u, r.v, use_tc, gen);
                    local_q += 4u;

                    if (gw.dist  != r.w_std.dist     || gw.hops  != r.w_std.hops     ||
                        gh.dist  != r.h_std.dist     || gh.hops  != r.h_std.hops     ||
                        gnr.dist != r.h_norelay.dist || gnr.hops != r.h_norelay.hops ||
                        ga.dist  != r.h_always.dist  || ga.hops  != r.h_always.hops)
                    {
                        stress_errors.fetch_add(1u, std::memory_order_relaxed);
                    }
                }
                stress_queries.fetch_add(local_q, std::memory_order_relaxed);
                stress_promotions.fetch_add(tc->queries_resumable_promoted, std::memory_order_relaxed);
            });
        }
        for (auto& th : stress_threads) th.join();

        std::printf("  16T K=%u 4-mode stress: %llu queries, promotions=%llu, mismatches=%llu\n",
                    big_std.k,
                    static_cast<unsigned long long>(stress_queries.load()),
                    static_cast<unsigned long long>(stress_promotions.load()),
                    static_cast<unsigned long long>(stress_errors.load()));
        CHECK(stress_queries.load() >= 64000ULL, "Expected >= 64,000 stress queries");
        CHECK(stress_promotions.load() > 0ULL, "Expected 2nd-touch Resumable promotions during stress");
        CHECK(stress_errors.load() == 0ULL, "16T K>900 4-mode stress failed (%llu mismatches)",
              static_cast<unsigned long long>(stress_errors.load()));
    }

    // 5) LPT scheduling deterministic order check
    const uint64_t weights[6] = { 40, 250, 100, 250, 10, 100 };
    int32_t order[6]{};
    compute_lpt_order(weights, 6, order);
    const int32_t expected_order[6] = { 1, 3, 2, 5, 0, 4 };
    CHECK(std::memcmp(order, expected_order, sizeof(order)) == 0, "compute_lpt_order tie-break mismatch");
}

// ============================================================================
// 4. opt_v314_ai Stage 4: Resumable Dijkstra, 990-Vtable Trigger AST & Lifecycle
// ============================================================================
void test_stage4_dijkstra_trigger_and_lifecycle() {
    std::printf("=== [4] opt_v314_ai Stage 4 Resumable Dijkstra, Trigger AST & Module Lifecycle ===\n");
    using namespace mts::v314;

    // 1) Binary min-heap right-child preference tie-break check
    S4AiHeapEntry hbuf[8]{};
    int16_t       hpos[8]{ -1, -1, -1, -1, -1, -1, -1, -1 };
    S4AiMinHeap   heap{ hbuf, hpos, 0, 8 };
    heap.push(0, 10);
    heap.push(1, 20);
    heap.push(2, 20);
    heap.push(3, 50);
    CHECK(heap.pop_min() == 0, "Heap pop 0");
    // Root was replaced by 3 (cost 50), children are left=1 (20) and right=2 (20): right child wins tie!
    CHECK(heap.pop_min() == 2, "Heap right-child equal-cost tie-break");
    CHECK(heap.pop_min() == 1, "Heap pop 1");
    CHECK(heap.pop_min() == 3, "Heap pop 3");

    // 2) 150 trials x 24 queries = 3,600 randomized multi-destination resumable vs fresh Dijkstra checks!
    CHECK(s4_ai_run_resumable_dijkstra_selftest(0x314B9C5u, 150u),
          "s4_ai_run_resumable_dijkstra_selftest failed");

    // 3) GetAllowedScopeMask constant machine-code stub decoder
    uint64_t mask = 999ULL;
    const uint8_t stub_zero[3]  = { 0x33, 0xc0, 0xc3 };
    const uint8_t stub_u32[6]   = { 0xb8, 0x78, 0x56, 0x34, 0x12, 0xc3 };
    const uint8_t stub_u64[11]  = { 0x48, 0xb8, 0xef, 0xcd, 0xab, 0x89, 0x67, 0x45, 0x23, 0x01, 0xc3 };
    const uint8_t stub_bad[4]   = { 0x48, 0x8b, 0x01, 0xc3 };
    CHECK(s4_ai_decode_scope_mask_stub(stub_zero, sizeof(stub_zero), &mask) && mask == 0ULL, "decode xor eax,eax");
    CHECK(s4_ai_decode_scope_mask_stub(stub_u32,  sizeof(stub_u32),  &mask) && mask == 0x12345678ULL, "decode mov eax,imm32");
    CHECK(s4_ai_decode_scope_mask_stub(stub_u64,  sizeof(stub_u64),  &mask) && mask == 0x0123456789abcdefULL, "decode movabs rax,imm64");
    CHECK(!s4_ai_decode_scope_mask_stub(stub_bad, sizeof(stub_bad),  &mask), "reject non-constant mask stub");

    // 4) Iterative Trigger AST Devirtualizer selftest (AND, OR, NOR/NOT, NAND, Scripted +0x230/+0x1e8, ScopeTrigger!)
    CHECK(s4_ai_run_trigger_dispatch_selftest(), "s4_ai_run_trigger_dispatch_selftest failed");

    // 5) Disabled-by-default contract + JSON serialization + live sparse-PE hook install/shutdown test
    SetEnvironmentVariableW(L"MTS_OPT_DISTMATRIX", nullptr);
    SetEnvironmentVariableW(L"MTS_OPT_AI", nullptr);
    SetEnvironmentVariableW(L"MTS_OPT_S4_AI", nullptr);

    mts::MtContext ctx{};
    ctx.exe_base           = 0;
    ctx.physical_cores     = 8;
    ctx.logical_processors = 16;

    const mts::OptModuleResult dm_off = mts::v314::init_opt_distmatrix(ctx);
    const mts::OptModuleResult ai_off = mts::v314::init_opt_ai(ctx);
    CHECK(!dm_off.enabled && !dm_off.installed, "distmatrix should be disabled by default");
    CHECK(!ai_off.enabled && !ai_off.installed, "ai should be disabled by default");

    char off_json[256]{};
    size_t off_pos = 0;
    append_opt_ai_json(off_json, sizeof(off_json), &off_pos);
    CHECK(std::strcmp(off_json, "{\"enabled\": false}") == 0, "disabled ai JSON mismatch: %s", off_json);

    // Build a sparse virtual-mapped v3.14 PE image from read-only stellaris.exe (when present) so init_opt_distmatrix
    // and init_opt_ai scan all 981 CTrigger vtables and install ALL 1 + 21 = 22 hooks/patches live!
    std::string exe_path;
    PeImage pe;
    if (resolve_v314_stellaris_exe(&exe_path) && pe.load(exe_path.c_str())) {
        const size_t img_sz = pe.nt->OptionalHeader.SizeOfImage;
        uint8_t* mapped = static_cast<uint8_t*>(
            VirtualAlloc(nullptr, img_sz, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE));
        CHECK(mapped != nullptr, "VirtualAlloc sparse PE failed");
        if (mapped) {
            const size_t hdr_sz = (std::min<size_t>)(pe.nt->OptionalHeader.SizeOfHeaders, pe.raw.size());
            std::memcpy(mapped, pe.raw.data(), hdr_sz);
            for (uint16_t i = 0; i < pe.num_sec; ++i) {
                const auto& s = pe.sections[i];
                if (s.SizeOfRawData == 0 || s.PointerToRawData >= pe.raw.size()) continue;
                const size_t copy_sz = (std::min<size_t>)(
                    s.SizeOfRawData,
                    (std::min<size_t>)(pe.raw.size() - s.PointerToRawData, img_sz - s.VirtualAddress));
                std::memcpy(mapped + s.VirtualAddress, pe.raw.data() + s.PointerToRawData, copy_sz);
            }
            // Relocate .rdata vtable pointers from ImageBase (0x140000000) -> mapped base so
            // build_trigger_vtable_index indexes all 981 CTrigger vtables identically to runtime!
            if (const IMAGE_SECTION_HEADER* rdata_s = pe.find_section(".rdata")) {
                auto* q = reinterpret_cast<uintptr_t*>(mapped + rdata_s->VirtualAddress);
                const size_t nq = rdata_s->Misc.VirtualSize / sizeof(uintptr_t);
                const uintptr_t old_lo = static_cast<uintptr_t>(kExpectedImageBase);
                const uintptr_t old_hi = old_lo + img_sz;
                const uintptr_t new_base = reinterpret_cast<uintptr_t>(mapped);
                for (size_t qi = 0; qi < nq; ++qi) {
                    if (q[qi] >= old_lo && q[qi] < old_hi) {
                        q[qi] = new_base + (q[qi] - old_lo);
                    }
                }
            }

            SetEnvironmentVariableW(L"MTS_OPT_DISTMATRIX", L"1");
            SetEnvironmentVariableW(L"MTS_OPT_AI",         L"1");
            SetEnvironmentVariableW(L"MTS_OPT_S4_AI",      L"1");

            ctx.exe_base = reinterpret_cast<uintptr_t>(mapped);
            const mts::OptModuleResult dm_on = mts::v314::init_opt_distmatrix(ctx);
            const mts::OptModuleResult ai_on = mts::v314::init_opt_ai(ctx);

            CHECK(dm_on.enabled && dm_on.installed && dm_on.hooks_ok == 1u && dm_on.hooks_failed == 0u,
                  "init_opt_distmatrix live install failed: ok=%u fail=%u (%s)",
                  dm_on.hooks_ok, dm_on.hooks_failed, dm_on.summary);
            CHECK(ai_on.enabled && ai_on.installed && ai_on.hooks_ok == 21u && ai_on.hooks_failed == 0u,
                  "init_opt_ai live install failed: ok=%u fail=%u (%s)",
                  ai_on.hooks_ok, ai_on.hooks_failed, ai_on.summary);

            const AiStatsSnapshot st = get_opt_ai_stats();
            CHECK(st.trig_vtables_indexed == 981u,
                  "Live init_opt_ai indexed %u trigger vtables (expected 981)", st.trig_vtables_indexed);

            char json_buf[4096]{};
            size_t jpos = 0;
            append_opt_distmatrix_json(json_buf, sizeof(json_buf), &jpos);
            CHECK(jpos > 32 && std::strstr(json_buf, "\"hooks_ok\": 1") != nullptr,
                  "distmatrix JSON check failed: %s", json_buf);

            jpos = 0;
            std::memset(json_buf, 0, sizeof(json_buf));
            append_opt_ai_json(json_buf, sizeof(json_buf), &jpos);
            CHECK(jpos > 64 && std::strstr(json_buf, "\"hooks_ok\": 21") != nullptr &&
                  std::strstr(json_buf, "\"trig_vtables_indexed\": 981") != nullptr,
                  "ai JSON check failed: %s", json_buf);

            shutdown_opt_ai(false);
            shutdown_opt_distmatrix(false);
            mts::mts_uninstall_all_detours();
            VirtualFree(mapped, 0, MEM_RELEASE);

            SetEnvironmentVariableW(L"MTS_OPT_DISTMATRIX", nullptr);
            SetEnvironmentVariableW(L"MTS_OPT_AI",         nullptr);
            SetEnvironmentVariableW(L"MTS_OPT_S4_AI",      nullptr);
        }
    }
}

} // namespace

namespace mts::v314 {
bool galactic_object_validity_for_test(void* obj);
void recalc_galactic_distance_matrix_for_test(
    uintptr_t fake_base,
    void (__fastcall* orig_fn)(void*, const PdxArrayRaw<uint32_t>*),
    void* self_rcx,
    const PdxArrayRaw<uint32_t>* system_ids_rdx,
    uint64_t* out_fast_calls,
    uint64_t* out_fallback_calls,
    char* out_reason,
    size_t out_reason_cap);
} // namespace mts::v314

namespace {

struct ValidityCallRec {
    const void* receiver;
    uint32_t    tag;
    bool        is_sentinel;
    bool        ret;
};

struct CoordCallRec {
    const void* receiver;
    uint32_t    tag;
};

struct ValidityTestEnv {
    std::vector<ValidityCallRec> validity_calls;
    std::vector<CoordCallRec>    coord_calls;
    std::vector<uint32_t>        row_offsets_store;
    std::vector<int64_t>         dist_values_store;
    std::vector<uint16_t>        hop_values_store;
    std::vector<int64_t>         nearest_bypass_store;
    std::vector<void*>           captured_systems_view;
    int32_t                      captured_systems_view_size = -1;
    std::vector<int64_t>         bypass_at_postpass;
    uint64_t                     orig_fn_calls              = 0;
    uint64_t                     trap_calls                 = 0;
    void*                        sentinel_ptr               = nullptr;
};

ValidityTestEnv* g_val_env = nullptr;

struct FakeCoordData {
    int64_t pad0;
    int64_t x;
    int64_t y;
};

struct FakeGalacticObject {
    void* const* primary_vtbl;    // +0x00
    uint32_t     handle;          // +0x08
    uint32_t     pad0c;           // +0x0c
    uint8_t      pad10[0x18];     // +0x10..+0x27
    void* const* secondary_vtbl;  // +0x28
    uint8_t      pad30[0x308];    // +0x30..+0x337
    void*        hyperlanes_data; // +0x338
    uint32_t     pad340;          // +0x340
    int32_t      hyperlanes_cnt;  // +0x344
    uint8_t      pad348[0x18];    // +0x348..+0x35f
    // Test metadata stored strictly past vanilla offsets used by distmatrix
    uint32_t     tag;
    bool         is_sentinel;
    bool         valid_ret;
    FakeCoordData coord;
};
static_assert(offsetof(FakeGalacticObject, primary_vtbl) == 0x00u);
static_assert(offsetof(FakeGalacticObject, handle) == 0x08u);
static_assert(offsetof(FakeGalacticObject, secondary_vtbl) == 0x28u);
static_assert(offsetof(FakeGalacticObject, hyperlanes_data) == 0x338u);
static_assert(offsetof(FakeGalacticObject, hyperlanes_cnt) == 0x344u);

struct FakePool {
    uint8_t  pad0[0x18];
    uint8_t* slots;     // +0x18
    uint32_t capacity;  // +0x20
    int32_t  max_id;    // +0x24
};
static_assert(offsetof(FakePool, slots) == 0x18u);
static_assert(offsetof(FakePool, capacity) == 0x20u);
static_assert(offsetof(FakePool, max_id) == 0x24u);

struct FakeHyperlane {
    uint8_t  pad0[0x08];
    uint32_t target_handle; // +0x08
    uint32_t pad0c;
    int64_t  weight;        // +0x10
    uint8_t  pad18[0x08];
};
static_assert(sizeof(FakeHyperlane) == 0x20u);

bool __fastcall spy_primary_slot0_trap(const void*) {
    if (g_val_env) ++g_val_env->trap_calls;
    return false;
}

bool __fastcall spy_primary_is_valid(const void* receiver) {
    const auto* obj = static_cast<const FakeGalacticObject*>(receiver);
    if (g_val_env) {
        g_val_env->validity_calls.push_back({receiver, obj->tag, obj->is_sentinel, obj->valid_ret});
    }
    return obj->valid_ret;
}

const uint8_t* __fastcall spy_secondary_get_coord(const void* receiver) {
    const auto* base = static_cast<const uint8_t*>(receiver) - 0x28u;
    const auto* obj = reinterpret_cast<const FakeGalacticObject*>(base);
    if (g_val_env) {
        g_val_env->coord_calls.push_back({receiver, obj->tag});
    }
    return reinterpret_cast<const uint8_t*>(&obj->coord);
}

const uint8_t* __fastcall spy_secondary_slot1_trap(const void*) {
    if (g_val_env) ++g_val_env->trap_calls;
    return nullptr;
}

void __fastcall spy_orig_recalc(void*, const mts::v314::PdxArrayRaw<uint32_t>*) {
    if (g_val_env) ++g_val_env->orig_fn_calls;
}

uint32_t __fastcall stub_init_offsets(int32_t num_nodes, mts::v314::PdxArrayRaw<uint32_t>* out) {
    g_val_env->row_offsets_store.assign(num_nodes > 1 ? static_cast<size_t>(num_nodes - 1) : 0u, 0u);
    const uint32_t total = mts::v314::build_triangular_row_offsets(num_nodes, g_val_env->row_offsets_store.data());
    out->data = g_val_env->row_offsets_store.data();
    out->capacity = static_cast<int32_t>(g_val_env->row_offsets_store.size());
    out->size = static_cast<int32_t>(g_val_env->row_offsets_store.size());
    return total;
}

void __fastcall stub_resize_fill_i64(mts::v314::PdxArrayRaw<int64_t>* arr, int32_t new_size, const int64_t* fill_val) {
    g_val_env->dist_values_store.assign(static_cast<size_t>(new_size), *fill_val);
    arr->data = g_val_env->dist_values_store.data();
    arr->capacity = new_size;
    arr->size = new_size;
}

void __fastcall stub_resize_fill_u16(mts::v314::PdxArrayRaw<uint16_t>* arr, int32_t new_size, const uint16_t* fill_val) {
    g_val_env->hop_values_store.assign(static_cast<size_t>(new_size), *fill_val);
    arr->data = g_val_env->hop_values_store.data();
    arr->capacity = new_size;
    arr->size = new_size;
}

void __fastcall stub_reserve_i64(mts::v314::PdxArrayRaw<int64_t>* arr, int32_t min_cap) {
    g_val_env->nearest_bypass_store.resize(static_cast<size_t>(min_cap), 0);
    arr->data = g_val_env->nearest_bypass_store.data();
    arr->capacity = min_cap;
}

void __fastcall stub_nearest_bypass(
    const mts::v314::PdxArrayRaw<void*>* systems,
    const mts::v314::PdxTriangularMatrixRaw<int64_t>*,
    int64_t* out_nearest_bypass)
{
    g_val_env->captured_systems_view_size = systems ? systems->size : -1;
    g_val_env->captured_systems_view.clear();
    if (systems && systems->data && systems->size > 0) {
        g_val_env->captured_systems_view.assign(systems->data, systems->data + systems->size);
    }
    if (out_nearest_bypass) {
        g_val_env->bypass_at_postpass = g_val_env->nearest_bypass_store;
    }
}

void commit_page(uint8_t* base, uint32_t rva, size_t len = 16u) {
    const uintptr_t addr = reinterpret_cast<uintptr_t>(base) + rva;
    const uintptr_t lo = addr & ~static_cast<uintptr_t>(0xFFFu);
    const uintptr_t hi = ((addr + len + 0xFFFu) & ~static_cast<uintptr_t>(0xFFFu));
    void* ok = VirtualAlloc(reinterpret_cast<void*>(lo), hi - lo, MEM_COMMIT, PAGE_EXECUTE_READWRITE);
    CHECK(ok != nullptr, "VirtualAlloc commit failed for RVA 0x%x", rva);
}

void write_abs_jmp(uint8_t* base, uint32_t rva, void* target) {
    commit_page(base, rva, 16u);
    uint8_t* p = base + rva;
    p[0] = 0xFF;
    p[1] = 0x25;
    p[2] = 0x00;
    p[3] = 0x00;
    p[4] = 0x00;
    p[5] = 0x00;
    const uint64_t addr = reinterpret_cast<uint64_t>(target);
    std::memcpy(p + 6, &addr, sizeof(addr));
}

void test_distmatrix_validity() {
    std::printf("=== [2b] opt_v314_distmatrix Primary Validity (+0x00 slot 1) vs Coordinate (+0x28 slot 0) ===\n");
    using namespace mts::v314;
    namespace sdk_dm = mts::sdk::win64_v314_b9c5::distmatrix;

    static_assert(std::is_same_v<sdk_dm::GalacticObjectIsValidFn, bool (__fastcall*)(const void*)>);
    static_assert(sdk_dm::kValidityReceiver.bytes() == 0x00u);
    static_assert(sdk_dm::kValiditySlot.slot() == 1u);
    static_assert(sdk_dm::kCoordinateReceiver.bytes() == 0x28u);
    static_assert(sdk_dm::kCoordinateSlot.slot() == 0u);

    void* const primary_vtbl[2] = {
        reinterpret_cast<void*>(&spy_primary_slot0_trap),
        reinterpret_cast<void*>(&spy_primary_is_valid),
    };
    void* const primary_vtbl_null_slot[2] = {
        reinterpret_cast<void*>(&spy_primary_slot0_trap),
        nullptr,
    };
    void* const secondary_vtbl[2] = {
        reinterpret_cast<void*>(&spy_secondary_get_coord),
        reinterpret_cast<void*>(&spy_secondary_slot1_trap),
    };

    ValidityTestEnv env{};
    g_val_env = &env;

    // 1) Direct null object / null vtbl / null slot checks on production galactic_object_is_valid
    CHECK(!galactic_object_validity_for_test(nullptr), "null object must return false");
    CHECK(env.validity_calls.empty() && env.trap_calls == 0u, "null object must make 0 calls");

    FakeGalacticObject obj_null_vtbl{};
    obj_null_vtbl.primary_vtbl = nullptr;
    obj_null_vtbl.secondary_vtbl = secondary_vtbl;
    CHECK(!galactic_object_validity_for_test(&obj_null_vtbl), "null vtbl must return false");
    CHECK(env.validity_calls.empty() && env.trap_calls == 0u, "null vtbl must make 0 calls");

    FakeGalacticObject obj_null_slot{};
    obj_null_slot.primary_vtbl = primary_vtbl_null_slot;
    obj_null_slot.secondary_vtbl = secondary_vtbl;
    CHECK(!galactic_object_validity_for_test(&obj_null_slot), "null slot must return false");
    CHECK(env.validity_calls.empty() && env.trap_calls == 0u, "null slot must make 0 calls");

    // 2) Sparse fake PE base exercising detour_recalc_galactic_distance_matrix end-to-end
    uint8_t* fake_base = static_cast<uint8_t*>(VirtualAlloc(nullptr, 0x03011000u, MEM_RESERVE, PAGE_NOACCESS));
    CHECK(fake_base != nullptr, "VirtualAlloc reserve fake_base failed");
    if (!fake_base) {
        g_val_env = nullptr;
        return;
    }
    commit_page(fake_base, distmatrix_rva::kGalacticObjectPoolPtr, 16u);
    commit_page(fake_base, distmatrix_rva::kNullGalacticObjectPtr, 16u);
    commit_page(fake_base, distmatrix_rva::kGameStatePtr, 16u);
    commit_page(fake_base, distmatrix_rva::kGlobalNearestBypassArr, sizeof(PdxArrayRaw<int64_t>));
    commit_page(fake_base, distmatrix_rva::kGlobalDistMatrix, sizeof(PdxTriangularMatrixRaw<int64_t>));
    commit_page(fake_base, distmatrix_rva::kGlobalHopMatrix, sizeof(PdxTriangularMatrixRaw<uint16_t>));

    write_abs_jmp(fake_base, distmatrix_rva::kInitTriangularRowOffsets, reinterpret_cast<void*>(&stub_init_offsets));
    write_abs_jmp(fake_base, distmatrix_rva::kResizeFillInt64Array, reinterpret_cast<void*>(&stub_resize_fill_i64));
    write_abs_jmp(fake_base, distmatrix_rva::kResizeFillUint16Array, reinterpret_cast<void*>(&stub_resize_fill_u16));
    write_abs_jmp(fake_base, distmatrix_rva::kReserveInt64Array, reinterpret_cast<void*>(&stub_reserve_i64));
    write_abs_jmp(fake_base, distmatrix_rva::kComputeNearestBypassDist, reinterpret_cast<void*>(&stub_nearest_bypass));

    constexpr uint32_t kM = 64u;
    std::vector<FakeGalacticObject> objs(kM);
    std::vector<uint8_t> slots(static_cast<size_t>(kM) * 16u, 0u);
    for (uint32_t i = 0; i < kM; ++i) {
        objs[i].primary_vtbl = primary_vtbl;
        objs[i].secondary_vtbl = secondary_vtbl;
        objs[i].handle = 0x01000000u | i;
        objs[i].tag = i;
        objs[i].is_sentinel = false;
        objs[i].valid_ret = (i != 2u); // slot 2: valid object that returns false
        objs[i].coord = FakeCoordData{0, static_cast<int64_t>(i) * 100000LL, 0};
        void* ptr = &objs[i];
        std::memcpy(slots.data() + static_cast<size_t>(i) * 16u + 8u, &ptr, sizeof(ptr));
    }
    // Slot 0 <-> Slot 1 symmetric hyperlane with exact Euclidean weight 100000
    FakeHyperlane edge01{};
    edge01.target_handle = 0x01000001u;
    edge01.weight = 100000LL;
    FakeHyperlane edge10{};
    edge10.target_handle = 0x01000000u;
    edge10.weight = 100000LL;
    objs[0].hyperlanes_data = &edge01;
    objs[0].hyperlanes_cnt = 1;
    objs[1].hyperlanes_data = &edge10;
    objs[1].hyperlanes_cnt = 1;

    // Slot 3: stale generation in pool
    objs[3].handle = 0x02000003u;
    // Slot 4: pool hole
    void* null_slot_ptr = nullptr;
    std::memcpy(slots.data() + 4u * 16u + 8u, &null_slot_ptr, sizeof(null_slot_ptr));

    FakeGalacticObject sentinel{};
    sentinel.primary_vtbl = primary_vtbl;
    sentinel.secondary_vtbl = secondary_vtbl;
    sentinel.handle = 0xFFFFFFFFu;
    sentinel.tag = 0xDEADu;
    sentinel.is_sentinel = true;
    sentinel.valid_ret = false;
    env.sentinel_ptr = &sentinel;

    FakePool pool{};
    pool.slots = slots.data();
    pool.capacity = kM;
    pool.max_id = static_cast<int32_t>(kM - 1u);

    std::vector<uint8_t> gal_mgr(0x140u, 0u);
    const int32_t gal_mgr_max_id = static_cast<int32_t>(kM - 1u);
    std::memcpy(gal_mgr.data() + distmatrix_rva::kGalMgrMaxIdOffset, &gal_mgr_max_id, sizeof(gal_mgr_max_id));

    std::vector<uint8_t> gs(0x840u, 0u);
    uint8_t* gal_mgr_ptr = gal_mgr.data();
    std::memcpy(gs.data() + distmatrix_rva::kGameStateGalMgrOffset, &gal_mgr_ptr, sizeof(gal_mgr_ptr));

    const uint8_t* pool_ptr = reinterpret_cast<const uint8_t*>(&pool);
    void* sentinel_ptr = &sentinel;
    const uint8_t* gs_ptr = gs.data();
    std::memcpy(fake_base + distmatrix_rva::kGalacticObjectPoolPtr, &pool_ptr, sizeof(pool_ptr));
    std::memcpy(fake_base + distmatrix_rva::kNullGalacticObjectPtr, &sentinel_ptr, sizeof(sentinel_ptr));
    std::memcpy(fake_base + distmatrix_rva::kGameStatePtr, &gs_ptr, sizeof(gs_ptr));

    std::vector<uint32_t> handles;
    handles.reserve(66u);
    handles.push_back(0x01000000u); // valid-true (id 0)
    handles.push_back(0x01000000u); // duplicate valid-true (id 0)
    handles.push_back(0x01000001u); // valid-true (id 1)
    handles.push_back(0x01000002u); // valid-but-returns-false (id 2)
    handles.push_back(0x01000003u); // stale generation -> sentinel
    handles.push_back(0x01000004u); // pool hole -> sentinel
    handles.push_back(0x01000040u); // idx == capacity (64) -> sentinel
    for (uint32_t i = 5u; i < kM; ++i) {
        handles.push_back(0x01000000u | i);
    }
    PdxArrayRaw<uint32_t> sys_ids{};
    sys_ids.data = handles.data();
    sys_ids.capacity = static_cast<int32_t>(handles.size());
    sys_ids.size = static_cast<int32_t>(handles.size());

    // Case A: mixed handles -> single-object skips, duplicate counted once, sparse compaction
    uint64_t fast_calls = 0, fb_calls = 0;
    char reason[64]{};
    recalc_galactic_distance_matrix_for_test(
        reinterpret_cast<uintptr_t>(fake_base), &spy_orig_recalc, nullptr, &sys_ids,
        &fast_calls, &fb_calls, reason, sizeof(reason));
    CHECK(fast_calls == 1u && fb_calls == 0u && env.orig_fn_calls == 0u,
          "mixed valid/invalid handles must take fast path with single-object skip (fast=%llu fb=%llu orig=%llu reason=%s)",
          static_cast<unsigned long long>(fast_calls),
          static_cast<unsigned long long>(fb_calls),
          static_cast<unsigned long long>(env.orig_fn_calls),
          reason);
    CHECK(env.trap_calls == 0u, "poison traps on primary slot 0 / secondary slot 1 must never fire");
    CHECK(env.validity_calls.size() == handles.size(),
          "expected %zu validity calls, got %zu", handles.size(), env.validity_calls.size());
    if (env.validity_calls.size() == handles.size()) {
        // Exact RCX, sequence, and sentinel count checks
        const struct { uint32_t tag; bool sent; bool ret; const void* rcx; } prefix[7] = {
            {0u,      false, true,  &objs[0]},
            {0u,      false, true,  &objs[0]},
            {1u,      false, true,  &objs[1]},
            {2u,      false, false, &objs[2]},
            {0xDEADu, true,  false, &sentinel},
            {0xDEADu, true,  false, &sentinel},
            {0xDEADu, true,  false, &sentinel},
        };
        for (size_t i = 0; i < 7u; ++i) {
            const auto& c = env.validity_calls[i];
            CHECK(c.tag == prefix[i].tag && c.is_sentinel == prefix[i].sent &&
                      c.ret == prefix[i].ret && c.receiver == prefix[i].rcx,
                  "validity call[%zu] mismatch: tag=0x%x sent=%d ret=%d rcx=%p",
                  i, c.tag, static_cast<int>(c.is_sentinel), static_cast<int>(c.ret), c.receiver);
        }
        for (uint32_t i = 5u; i < kM; ++i) {
            const auto& c = env.validity_calls[i + 2u];
            CHECK(c.tag == i && !c.is_sentinel && c.ret && c.receiver == &objs[i],
                  "validity call[%u] mismatch for id=%u", i + 2u, i);
        }
    }
    // 61 unique valid systems (ids 0, 1, 5..63); duplicate id 0 must not increment valid_slot_count twice
    CHECK(env.captured_systems_view_size == 61,
          "expected compact systems_view size 61, got %d", env.captured_systems_view_size);
    CHECK(env.captured_systems_view.size() == 61u,
          "expected 61 non-null entries in compact_systems");
    if (env.captured_systems_view.size() == 61u) {
        CHECK(env.captured_systems_view[0] == &objs[0] && env.captured_systems_view[1] == &objs[1] &&
                  env.captured_systems_view[2] == &objs[5],
              "compact_systems order/dedup mismatch");
        for (void* p : env.captured_systems_view) {
            CHECK(p != &objs[2] && p != &sentinel && p != nullptr,
                  "invalid/sentinel/null object leaked into compact_systems");
        }
    }
    CHECK(env.bypass_at_postpass.size() == kM &&
              env.bypass_at_postpass[2] == distmatrix_rva::kUnreachableDist &&
              env.bypass_at_postpass[3] == distmatrix_rva::kUnreachableDist &&
              env.bypass_at_postpass[4] == distmatrix_rva::kUnreachableDist,
          "sparse compaction must sentinel-fill skipped nearest_bypass slots");
    CHECK(env.coord_calls.size() == 2u,
          "expected 2 secondary coordinate calls for edge (0,1), got %zu", env.coord_calls.size());
    for (const auto& cc : env.coord_calls) {
        CHECK(cc.tag == 0u || cc.tag == 1u, "unexpected coord call tag=%u", cc.tag);
        const uint8_t* expected_sub = reinterpret_cast<const uint8_t*>(&objs[cc.tag]) + 0x28u;
        CHECK(cc.receiver == expected_sub, "coord RCX must be obj + 0x28");
    }

    // Case B: missing global sentinel -> delegate to orig_recalc_fn exactly once, 0 validity calls
    env.validity_calls.clear();
    env.coord_calls.clear();
    env.orig_fn_calls = 0;
    void* null_sentinel = nullptr;
    std::memcpy(fake_base + distmatrix_rva::kNullGalacticObjectPtr, &null_sentinel, sizeof(null_sentinel));
    recalc_galactic_distance_matrix_for_test(
        reinterpret_cast<uintptr_t>(fake_base), &spy_orig_recalc, nullptr, &sys_ids,
        &fast_calls, &fb_calls, reason, sizeof(reason));
    CHECK(fast_calls == 0u && fb_calls == 1u && env.orig_fn_calls == 1u &&
              std::strcmp(reason, "null_global_singleton") == 0 && env.validity_calls.empty(),
          "missing sentinel must fallback once with null_global_singleton (orig=%llu reason=%s calls=%zu)",
          static_cast<unsigned long long>(env.orig_fn_calls), reason, env.validity_calls.size());

    // Case C: sentinel with null vtbl / null slot -> 0 calls, skipped
    for (int mode = 0; mode < 2; ++mode) {
        env.validity_calls.clear();
        env.orig_fn_calls = 0;
        FakeGalacticObject bad_sent{};
        bad_sent.primary_vtbl = (mode == 0) ? nullptr : primary_vtbl_null_slot;
        bad_sent.secondary_vtbl = secondary_vtbl;
        void* bad_ptr = &bad_sent;
        std::memcpy(fake_base + distmatrix_rva::kNullGalacticObjectPtr, &bad_ptr, sizeof(bad_ptr));
        recalc_galactic_distance_matrix_for_test(
            reinterpret_cast<uintptr_t>(fake_base), &spy_orig_recalc, nullptr, &sys_ids,
            &fast_calls, &fb_calls, reason, sizeof(reason));
        // Only the 63 pooled objects invoke spy_primary_is_valid; the 3 sentinel lookups make 0 calls
        CHECK(fast_calls == 1u && fb_calls == 0u && env.orig_fn_calls == 0u &&
                  env.validity_calls.size() == 63u && env.trap_calls == 0u,
              "sentinel null %s must skip with 0 sentinel calls (got %zu)",
              mode == 0 ? "vtbl" : "slot", env.validity_calls.size());
    }

    // Case D: explicit strict mode falls back on an unproven edge.
    SetEnvironmentVariableW(L"MTS_DISTMATRIX_STRICT", L"1");
    env.validity_calls.clear();
    env.coord_calls.clear();
    env.orig_fn_calls = 0;
    std::memcpy(fake_base + distmatrix_rva::kNullGalacticObjectPtr, &sentinel_ptr, sizeof(sentinel_ptr));
    edge01.weight = 50000LL;
    edge10.weight = 50000LL;
    recalc_galactic_distance_matrix_for_test(
        reinterpret_cast<uintptr_t>(fake_base), &spy_orig_recalc, nullptr, &sys_ids,
        &fast_calls, &fb_calls, reason, sizeof(reason));
    CHECK(fast_calls == 0u && fb_calls == 1u && env.orig_fn_calls == 1u &&
              std::strcmp(reason, "astar_consistency_unproven") == 0,
          "inconsistent graph must trigger whole-graph fallback once (orig=%llu reason=%s)",
          static_cast<unsigned long long>(env.orig_fn_calls), reason);

    SetEnvironmentVariableW(L"MTS_DISTMATRIX_STRICT", L"0");
    recalc_galactic_distance_matrix_for_test(
        reinterpret_cast<uintptr_t>(fake_base), &spy_orig_recalc, nullptr, &sys_ids,
        &fast_calls, &fb_calls, reason, sizeof(reason));
    CHECK(fast_calls == 1u && fb_calls == 0u && env.orig_fn_calls == 1u,
          "Relaxed mode should solve the same graph without another fallback");
    SetEnvironmentVariableW(L"MTS_DISTMATRIX_STRICT", nullptr);

    VirtualFree(fake_base, 0, MEM_RELEASE);
    g_val_env = nullptr;
}

} // namespace

int main() {
    std::printf("=== MultiThreadStellaris v3.14 Graph & AI Test Suite ===\n");
    test_pe64_binary_audit();
    test_distmatrix_csr_and_apsp();
    test_distmatrix_validity();
    test_stage3b_portal_graph_and_lpt();
    test_stage4_dijkstra_trigger_and_lifecycle();

    std::printf("\n=== Summary: %d PASSED, %d FAILED ===\n", g_passes, g_failures);
    return (g_failures == 0) ? 0 : 1;
}
