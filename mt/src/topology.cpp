#include "topology.h"

#include <algorithm>
#include <cstring>
#include <cwchar>
#include <intrin.h>
#include <string_view>
#include <vector>
#include <windows.h>

namespace mts {

namespace {

static uint32_t popcount64(uint64_t v) noexcept {
    return static_cast<uint32_t>(__popcnt64(v));
}

static void query_cpu_vendor(char out[16], bool* out_is_amd) {
    std::memset(out, 0, 16);
    int regs[4] = {};
    __cpuid(regs, 0);
    // Vendor string order in CPUID leaf 0: EBX, EDX, ECX
    std::memcpy(out + 0, &regs[1], 4);
    std::memcpy(out + 4, &regs[3], 4);
    std::memcpy(out + 8, &regs[2], 4);
    out[12] = '\0';
    if (out_is_amd) {
        *out_is_amd = (std::strcmp(out, "AuthenticAMD") == 0);
    }
}

static void query_cpu_brand(char out[64]) {
    std::memset(out, 0, 64);
    int regs[4] = {};
    __cpuid(regs, static_cast<int>(0x80000000u));
    unsigned int max_ext = static_cast<unsigned int>(regs[0]);
    if (max_ext >= 0x80000004u) {
        for (unsigned int i = 0; i < 3; ++i) {
            __cpuid(regs, static_cast<int>(0x80000002u + i));
            std::memcpy(out + i * 16, regs, 16);
        }
        out[48] = '\0';
        char* p = out;
        while (*p == ' ') ++p;
        if (p != out) {
            std::memmove(out, p, std::strlen(p) + 1);
        }
        size_t len = std::strlen(out);
        while (len > 0 && out[len - 1] == ' ') {
            out[--len] = '\0';
        }
    }
}

struct CoreRecord {
    uint16_t group = 0;
    uint64_t mask  = 0;
};

struct AmdCcdProfile {
    std::string_view model;
    uint32_t cores_per_ccd;
    AmdCcdLayout layout;
};

constexpr AmdCcdProfile kAmdCcdProfiles[] = {
    {"5800X3D",  8, AmdCcdLayout::SingleVCache},
    {"7800X3D",  8, AmdCcdLayout::SingleVCache},
    {"9800X3D",  8, AmdCcdLayout::SingleVCache},
    {"5900X",    6, AmdCcdLayout::Symmetric},
    {"5950X",    8, AmdCcdLayout::Symmetric},
    {"7900X",    6, AmdCcdLayout::Symmetric},
    {"7950X",    8, AmdCcdLayout::Symmetric},
    {"9900X",    6, AmdCcdLayout::Symmetric},
    {"9950X",    8, AmdCcdLayout::Symmetric},
    {"7900X3D",  6, AmdCcdLayout::VCacheFirst},
    {"7950X3D",  8, AmdCcdLayout::VCacheFirst},
    {"9900X3D",  6, AmdCcdLayout::VCacheFirst},
    {"9950X3D",  8, AmdCcdLayout::VCacheFirst},
    {"9950X3D2", 8, AmdCcdLayout::DualVCache},
};

static const AmdCcdProfile* amd_ccd_profile(const CpuTopologyInfo& info) noexcept {
    if (!info.is_amd_cpu || info.is_hybrid_pe) return nullptr;

    // Compare complete CPUID brand tokens: 9950X, 9950X3D and 9950X3D2 overlap.
    const char* brand = info.cpu_brand;
    for (size_t i = 0; i < sizeof(info.cpu_brand) && brand[i];) {
        if (brand[i] == ' ') {
            ++i;
            continue;
        }
        const size_t first = i;
        while (i < sizeof(info.cpu_brand) && brand[i] && brand[i] != ' ') ++i;
        const size_t len = i - first;
        for (const auto& profile : kAmdCcdProfiles) {
            if (len == profile.model.size() &&
                _strnicmp(brand + first, profile.model.data(), len) == 0) {
                return &profile;
            }
        }
    }
    return nullptr;
}

static bool brand_contains_x3d_ci(const char (&brand)[64]) noexcept {
    for (size_t i = 0; i + 2u < 64u && brand[i] != '\0'; ++i) {
        const char c0 = brand[i];
        const char c1 = brand[i + 1u];
        const char c2 = brand[i + 2u];
        if (c1 == '\0') {
            break;
        }
        if ((c0 == 'x' || c0 == 'X') && c1 == '3' && (c2 == 'd' || c2 == 'D')) {
            return true;
        }
    }
    return false;
}

static inline uint64_t splitmix64_next(uint64_t* state) noexcept {
    uint64_t z = (*state += 0x9E3779B97F4A7C15ULL);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}

#pragma pack(push, 1)
struct RawSmbiosDataHeader {
    uint8_t  used_20_calling_method;
    uint8_t  smbios_major_version;
    uint8_t  smbios_minor_version;
    uint8_t  dmi_revision;
    uint32_t length;
};

struct SmbiosRecordHeader {
    uint8_t  type;
    uint8_t  length;
    uint16_t handle;
};

struct SmbiosType7CacheRecord {
    SmbiosRecordHeader hdr;
    uint8_t            socket_designation;
    uint16_t           cache_configuration;
    uint16_t           maximum_cache_size;
    uint16_t           installed_size;
    uint16_t           supported_sram_type;
    uint16_t           current_sram_type;
    uint8_t            cache_speed;
    uint8_t            error_correction_type;
    uint8_t            system_cache_type;
    uint8_t            associativity;
    uint32_t           maximum_cache_size_2;
    uint32_t           installed_cache_size_2;
};
#pragma pack(pop)

static_assert(sizeof(RawSmbiosDataHeader) == 8u, "DMTF RawSMBIOSData header must be 8 bytes");
static_assert(sizeof(SmbiosType7CacheRecord) == 27u, "DMTF SMBIOS 3.1+ Type 7 formatted record must be 27 bytes");

// Parse total enabled L3 cache size (in bytes) from raw Windows 'RSMB' SMBIOS firmware buffer
// (DMTF DSP0134 Type 7 Cache Information: Cache Configuration level bits[2:0] == 2 -> L3,
// enabled bit[7] == 1; prefers 32-bit Installed Cache Size 2 when formatted_len >= sizeof(SmbiosType7CacheRecord)).
static uint64_t parse_smbios_installed_l3_bytes_raw(const uint8_t* raw, size_t raw_len) noexcept {
    if (!raw || raw_len < sizeof(RawSmbiosDataHeader) + sizeof(SmbiosRecordHeader)) {
        return 0ULL;
    }
    RawSmbiosDataHeader rsmb_hdr{};
    std::memcpy(&rsmb_hdr, raw, sizeof(rsmb_hdr));
    size_t table_end = sizeof(RawSmbiosDataHeader) + static_cast<size_t>(rsmb_hdr.length);
    if (table_end > raw_len || table_end <= sizeof(RawSmbiosDataHeader)) {
        table_end = raw_len;
    }

    uint64_t total_l3_bytes = 0ULL;
    size_t pos = sizeof(RawSmbiosDataHeader);
    while (pos + sizeof(SmbiosRecordHeader) <= table_end) {
        SmbiosRecordHeader rec_hdr{};
        std::memcpy(&rec_hdr, &raw[pos], sizeof(rec_hdr));
        const uint8_t type = rec_hdr.type;
        const uint8_t flen = rec_hdr.length;
        if (flen < sizeof(SmbiosRecordHeader) || pos + static_cast<size_t>(flen) > table_end) {
            break;
        }
        if (type == 127u) { // End-of-Table
            break;
        }
        constexpr size_t kMinType7V21Bytes = 11u; // through installed_size
        if (type == 7u && flen >= kMinType7V21Bytes) {
            SmbiosType7CacheRecord t7{};
            const size_t copy_bytes =
                (static_cast<size_t>(flen) < sizeof(t7)) ? static_cast<size_t>(flen) : sizeof(t7);
            std::memcpy(&t7, &raw[pos], copy_bytes);
            const uint16_t cache_cfg  = t7.cache_configuration;
            const bool     is_l3      = ((cache_cfg & 0x0007u) == 2u);
            const bool     is_enabled = ((cache_cfg & 0x0080u) != 0u);
            if (is_l3 && is_enabled) {
                uint64_t entry_bytes = 0ULL;
                if (flen >= sizeof(SmbiosType7CacheRecord) && t7.installed_cache_size_2 != 0u) {
                    const uint32_t inst32 = t7.installed_cache_size_2;
                    const uint64_t gran   = ((inst32 & 0x80000000u) != 0u) ? 65536ULL : 1024ULL;
                    entry_bytes = static_cast<uint64_t>(inst32 & 0x7FFFFFFFu) * gran;
                }
                if (entry_bytes == 0ULL) {
                    const uint16_t inst16 = t7.installed_size;
                    if (inst16 != 0u && inst16 != 0xFFFFu) {
                        const uint64_t gran = ((inst16 & 0x8000u) != 0u) ? 65536ULL : 1024ULL;
                        entry_bytes = static_cast<uint64_t>(inst16 & 0x7FFFu) * gran;
                    }
                }
                total_l3_bytes += entry_bytes;
            }
        }

        // Advance past double-NUL-terminated unformatted string section
        size_t str_end = pos + static_cast<size_t>(flen);
        bool found_term = false;
        while (str_end + 1u < table_end) {
            if (raw[str_end] == 0u && raw[str_end + 1u] == 0u) {
                found_term = true;
                break;
            }
            ++str_end;
        }
        if (!found_term) {
            break;
        }
        pos = str_end + 2u;
    }
    return total_l3_bytes;
}

static uint64_t parse_smbios_installed_l3_bytes() noexcept {
    constexpr DWORD kRsmbSignature = 0x52534D42u; // 'RSMB'
    const UINT req_bytes = GetSystemFirmwareTable(kRsmbSignature, 0u, nullptr, 0u);
    if (req_bytes < 12u || req_bytes > (1024u * 1024u)) {
        return 0ULL;
    }
    auto* fw_buf = static_cast<uint8_t*>(
        VirtualAlloc(nullptr, req_bytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
    if (!fw_buf) {
        return 0ULL;
    }
    uint64_t total_l3 = 0ULL;
    const UINT got_bytes = GetSystemFirmwareTable(kRsmbSignature, 0u, fw_buf, req_bytes);
    if (got_bytes >= 12u && got_bytes <= req_bytes) {
        total_l3 = parse_smbios_installed_l3_bytes_raw(fw_buf, static_cast<size_t>(got_bytes));
    }
    VirtualFree(fw_buf, 0, MEM_RELEASE);
    return total_l3;
}

static void recompute_ccd_masks_from_l3_groups(CpuTopologyInfo* info) noexcept {
    if (!info || info->l3_group_count == 0u) {
        return;
    }
    const uint64_t first_sz = info->l3_groups[0].l3_size_bytes;
    uint32_t best_idx = 0u;
    uint64_t best_sz  = first_sz;
    bool asym = false;
    for (uint32_t i = 1u; i < info->l3_group_count; ++i) {
        if (info->l3_groups[i].l3_size_bytes != first_sz) {
            asym = true;
        }
        if (info->l3_groups[i].l3_size_bytes > best_sz) {
            best_sz  = info->l3_groups[i].l3_size_bytes;
            best_idx = i;
        }
    }
    info->is_asymmetric_vcache = asym;
    if (info->l3_groups[best_idx].physical_cores > 0u) {
        info->cores_per_ccd = info->l3_groups[best_idx].physical_cores;
    } else {
        info->cores_per_ccd = info->l3_groups[0].physical_cores;
    }
    info->vcache_ccd_mask = info->l3_groups[best_idx].logical_mask;
    info->other_ccd_mask  = 0ULL;
    for (uint32_t i = 0u; i < info->l3_group_count; ++i) {
        if (i != best_idx) {
            info->other_ccd_mask |= info->l3_groups[i].logical_mask;
        }
    }
}

// Run single-VirtualAlloc Sattolo single-cycle 64B cache-line pointer-chase probe across each
// L3 group's lowest allowed LP. Unconditionally restores thread affinity and frees memory.
static void measure_vcache_l3_groups_pointer_chase_ns(
    const CpuTopologyInfo& info,
    uint64_t               probe_bytes,
    double                 out_per_group_min_ns[kMaxL3Groups]) noexcept
{
    for (uint32_t i = 0u; i < kMaxL3Groups; ++i) {
        out_per_group_min_ns[i] = 0.0;
    }
    if (probe_bytes < 128ULL || (probe_bytes & 63ULL) != 0ULL ||
        info.l3_group_count < 2u || info.l3_group_count > kMaxL3Groups)
    {
        return;
    }

    LARGE_INTEGER qpc_freq{};
    if (!QueryPerformanceFrequency(&qpc_freq) || qpc_freq.QuadPart <= 0) {
        return;
    }
    const double ticks_to_ns = 1.0e9 / static_cast<double>(qpc_freq.QuadPart);

    const uint64_t lines64 = probe_bytes / 64ULL;
    if (lines64 < 2ULL || lines64 > 0x04000000ULL) {
        return;
    }
    const uint32_t lines = static_cast<uint32_t>(lines64);
    const size_t perm_bytes  = static_cast<size_t>(lines) * sizeof(uint32_t);
    const size_t alloc_bytes = static_cast<size_t>(probe_bytes) + perm_bytes;

    auto* raw_block = static_cast<uint8_t*>(
        VirtualAlloc(nullptr, alloc_bytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
    if (!raw_block) {
        return;
    }

    auto* ring = reinterpret_cast<uint32_t*>(raw_block);
    auto* perm = reinterpret_cast<uint32_t*>(raw_block + static_cast<size_t>(probe_bytes));

    // Deterministic splitmix64 Sattolo single-cycle permutation:
    // j is drawn strictly from [0, i - 1], guaranteeing i -> perm[i] is one cycle of length `lines`.
    for (uint32_t i = 0u; i < lines; ++i) {
        perm[i] = i;
    }
    uint64_t rng_state = 0x5354454C4C415249ULL;
    for (uint32_t i = lines - 1u; i > 0u; --i) {
        const uint32_t j = static_cast<uint32_t>(
            splitmix64_next(&rng_state) % static_cast<uint64_t>(i));
        const uint32_t tmp = perm[i];
        perm[i] = perm[j];
        perm[j] = tmp;
    }
    // Stream linearly across probe_bytes storing pre-scaled 64B-strided uint32_t indices (* 16u).
    for (uint32_t i = 0u; i < lines; ++i) {
        ring[static_cast<size_t>(i) * 16u] = perm[i] * 16u;
    }

    const HANDLE h_thread = GetCurrentThread();
    GROUP_AFFINITY orig_ga{};
    if (!GetThreadGroupAffinity(h_thread, &orig_ga)) {
        VirtualFree(raw_block, 0, MEM_RELEASE);
        return;
    }

    DWORD_PTR proc_mask = 0;
    DWORD_PTR sys_mask  = 0;
    const bool have_proc_mask =
        (GetProcessAffinityMask(GetCurrentProcess(), &proc_mask, &sys_mask) != FALSE);

    const uint32_t warmup_steps = lines + (lines / 4u);
    const uint32_t half_lines   = lines / 2u;
    const uint32_t slice_steps  = (half_lines > 262144u) ? half_lines : 262144u;
    volatile uint32_t chase_sink = 0u;

    for (uint32_t g = 0u; g < info.l3_group_count; ++g) {
        const L3GroupInfo& lg = info.l3_groups[g];
        uint64_t allowed = lg.logical_mask;
        if (lg.processor_group == 0u && have_proc_mask) {
            allowed &= static_cast<uint64_t>(proc_mask);
        }
        if (allowed == 0ULL) {
            out_per_group_min_ns[g] = 0.0;
            break;
        }

        const uint64_t lowest_lp_bit = allowed & (0ULL - allowed);
        GROUP_AFFINITY target_ga{};
        target_ga.Group = lg.processor_group;
        target_ga.Mask  = static_cast<KAFFINITY>(lowest_lp_bit);
        if (!SetThreadGroupAffinity(h_thread, &target_ga, nullptr)) {
            out_per_group_min_ns[g] = 0.0;
            break;
        }
        SwitchToThread();

        PROCESSOR_NUMBER cur_pn{};
        GetCurrentProcessorNumberEx(&cur_pn);
        uint64_t cur_bit = (cur_pn.Number < 64u) ? (1ULL << cur_pn.Number) : 0ULL;
        if (cur_pn.Group != lg.processor_group || (cur_bit & lg.logical_mask) == 0ULL) {
            Sleep(0);
            GetCurrentProcessorNumberEx(&cur_pn);
            cur_bit = (cur_pn.Number < 64u) ? (1ULL << cur_pn.Number) : 0ULL;
            if (cur_pn.Group != lg.processor_group || (cur_bit & lg.logical_mask) == 0ULL) {
                out_per_group_min_ns[g] = 0.0;
                break;
            }
        }

        uint32_t cur = ((g & 15u) < lines) ? ((g & 15u) * 16u) : 0u;
        uint32_t wrem = warmup_steps;
        while (wrem >= 8u) {
            cur = ring[cur]; cur = ring[cur]; cur = ring[cur]; cur = ring[cur];
            cur = ring[cur]; cur = ring[cur]; cur = ring[cur]; cur = ring[cur];
            wrem -= 8u;
        }
        while (wrem > 0u) {
            cur = ring[cur];
            --wrem;
        }
        chase_sink = cur;

        double best_ns = 0.0;
        for (uint32_t sl = 0u; sl < 3u; ++sl) {
            LARGE_INTEGER t0{}, t1{};
            QueryPerformanceCounter(&t0);
            uint32_t srem = slice_steps;
            while (srem >= 8u) {
                cur = ring[cur]; cur = ring[cur]; cur = ring[cur]; cur = ring[cur];
                cur = ring[cur]; cur = ring[cur]; cur = ring[cur]; cur = ring[cur];
                srem -= 8u;
            }
            while (srem > 0u) {
                cur = ring[cur];
                --srem;
            }
            chase_sink = cur;
            QueryPerformanceCounter(&t1);

            const int64_t dt = t1.QuadPart - t0.QuadPart;
            if (dt > 0) {
                const double ns_per_load =
                    (static_cast<double>(dt) * ticks_to_ns) / static_cast<double>(slice_steps);
                if (best_ns <= 0.0 || ns_per_load < best_ns) {
                    best_ns = ns_per_load;
                }
            }
        }
        out_per_group_min_ns[g] = best_ns;
    }

    (void)chase_sink;
    SetThreadGroupAffinity(h_thread, &orig_ga, nullptr);
    VirtualFree(raw_block, 0, MEM_RELEASE);
}

// DllMain-safe lock-free static topology cache:
//   0 = uninitialized, 1 = computing, 2 = ready
volatile LONG          g_topo_cache_state = 0;
CpuTopologyInfo        g_cached_topo      = {};
VCacheLatencyProbeDiag g_cached_diag      = {};

} // namespace

void classify_hybrid_efficiency_tiers(
    const CoreEfficiencyEntry* cores,
    size_t                     core_count,
    CpuTopologyInfo*           out_info) noexcept
{
    if (!out_info) {
        return;
    }
    out_info->is_hybrid_pe     = false;
    out_info->p_core_mask      = 0;
    out_info->e_core_mask      = 0;
    out_info->p_physical_cores = 0;
    out_info->e_physical_cores = 0;
    out_info->p_logical_count  = 0;
    out_info->e_logical_count  = 0;

    if (!cores || core_count == 0) {
        return;
    }

    uint8_t min_eff = cores[0].efficiency_class;
    uint8_t max_eff = cores[0].efficiency_class;
    for (size_t i = 1; i < core_count; ++i) {
        if (cores[i].efficiency_class < min_eff) min_eff = cores[i].efficiency_class;
        if (cores[i].efficiency_class > max_eff) max_eff = cores[i].efficiency_class;
    }

    if (min_eff == max_eff) {
        return;
    }

    out_info->is_hybrid_pe = true;
    for (size_t i = 0; i < core_count; ++i) {
        const uint32_t lps = (cores[i].logical_count > 0)
                                 ? cores[i].logical_count
                                 : popcount64(cores[i].logical_mask);
        const uint64_t g0_mask = (cores[i].processor_group == 0) ? cores[i].logical_mask : 0ULL;
        if (cores[i].efficiency_class == max_eff) {
            ++out_info->p_physical_cores;
            out_info->p_logical_count += lps;
            out_info->p_core_mask     |= g0_mask;
        } else {
            ++out_info->e_physical_cores;
            out_info->e_logical_count += lps;
            out_info->e_core_mask     |= g0_mask;
        }
    }
}

int32_t compute_auto_smt_threads(const CpuTopologyInfo& topo) noexcept {
    if (topo.physical_cores == 0 && topo.logical_processors == 0) {
        return 0;
    }
    const uint32_t phys = (topo.physical_cores > 0) ? topo.physical_cores : topo.logical_processors;
    const uint32_t logi = (topo.logical_processors >= phys) ? topo.logical_processors : phys;

    uint32_t target = phys;

    // 1. Hybrid Big.LITTLE / P+E CPUs (Intel 12th-15th Gen, Core Ultra, ARM64 Big.LITTLE)
    if (topo.is_hybrid_pe && topo.p_physical_cores > 0 && topo.p_logical_count > 0) {
        if (topo.p_logical_count > topo.p_physical_cores) {
            // SMT P-cores (e.g. 12th-14th Gen Alder/Raptor Lake):
            // - 8P/16T + 12..16E (i7-14700HX, i9-13900K/14900K): 16 threads fills 100% of P-core
            //   hardware threads with zero E-core straggler barrier drag.
            // - 6P/12T + 8E (i5-13600K/14600K, phys=14): 14 threads (12 on P-cores + 2 overflow
            //   unpinned via OS Thread Director, never dropping below physical_cores up to 16).
            if (topo.p_logical_count >= 16u) {
                target = (std::min)(topo.p_logical_count, 20u);
            } else {
                target = (std::min)(16u, (std::max)(topo.p_logical_count, phys));
            }
        } else {
            // Non-SMT Hybrid (e.g. Arrow Lake Core Ultra 7 265K 8P+12E -> 14,
            // Core Ultra 7 270K Plus / 9 285K 8P+16E -> 16, Core Ultra 5 245K 6P+8E -> 10):
            // Never starve 20..24-core non-SMT Hybrid down to 8 P-core threads; combine all
            // P-cores with half the high-IPC Skymont/E-core tier while leaving the remaining
            // E-cores headroom for BelowNormal/LongTaskPool offload.
            target = std::clamp(topo.p_logical_count + topo.e_physical_cores / 2u,
                                topo.p_logical_count, 20u);
        }
    }
    // 2. Asymmetric Dual-CCD AMD 3D V-Cache (7950X3D/9950X3D 8C V-Cache -> 16, 7900X3D 6C V-Cache -> 12)
    else if (topo.is_asymmetric_vcache && topo.vcache_ccd_mask != 0) {
        const uint32_t vcache_lps = popcount64(topo.vcache_ccd_mask);
        target = (vcache_lps >= 4u) ? vcache_lps : phys;
    }
    // 3. Symmetric Multi-CCD Non-X3D (9900X 12C -> 16, 9950X / 8945HX 16C -> 20; never < physical_cores)
    else if (topo.l3_group_count >= 2u && !topo.is_asymmetric_vcache) {
        target = std::clamp(phys + phys / 3u, 12u, 20u);
        if (target < phys && phys <= 20u) {
            target = phys;
        }
    }
    // 4. 8-Core Single-CCD AMD 3D V-Cache (5800X3D / 5700X3D / 7800X3D / 9800X3D, >= 64 MB L3)
    else if (topo.is_amd_cpu && topo.l3_group_count == 1u &&
             topo.l3_groups[0].l3_size_bytes >= (64ULL * 1024ULL * 1024ULL) &&
             phys == 8u)
    {
        target = 12u;
    }
    // 5. Homogeneous Single-L3 Non-X3D Intel/AMD (i5-10400F 6C/12T -> 9, 7700X 8C/16T -> 12)
    else {
        target = std::clamp(phys + phys / 2u, 6u, 16u);
    }

    if (target > logi) {
        target = logi;
    }
    if (target < 4u)  target = 4u;
    if (target > 60u) target = 60u;
    return static_cast<int32_t>(target);
}

int32_t parse_zen_spin_mode_env() noexcept {
    wchar_t val[32] = {};
    const DWORD saved_gle = GetLastError();
    SetLastError(ERROR_SUCCESS);
    const DWORD n = GetEnvironmentVariableW(L"MTS_OPT_ZEN_SPIN", val, static_cast<DWORD>(_countof(val)));
    SetLastError(saved_gle);
    if (n == 0 || n >= _countof(val)) {
        return 0;
    }
    const wchar_t* p = val;
    while (*p == L' ' || *p == L'\t') {
        ++p;
    }
    if (*p == L'\0') {
        return 0;
    }
    if (_wcsicmp(p, L"force") == 0 || _wcsicmp(p, L"always") == 0) {
        return 2;
    }
    if (_wcsicmp(p, L"auto") == 0 ||
        p[0] == L'y' || p[0] == L'Y' || p[0] == L't' || p[0] == L'T')
    {
        return 1;
    }
    if (_wcsicmp(p, L"off") == 0 ||
        p[0] == L'n' || p[0] == L'N' || p[0] == L'f' || p[0] == L'F')
    {
        return 0;
    }
    wchar_t* end = nullptr;
    const long parsed = std::wcstol(p, &end, 10);
    if (end == p) {
        return 0;
    }
    if (parsed >= 2) return 2;
    if (parsed == 1) return 1;
    return 0;
}

bool resolve_zen_spin_enabled(int32_t zen_spin_mode, bool is_amd_cpu) noexcept {
    if (zen_spin_mode >= 2) {
        return true;
    }
    if (zen_spin_mode == 1) {
        return is_amd_cpu;
    }
    return false;
}

bool is_smt_threads_env_present() noexcept {
    wchar_t val[64] = {};
    const DWORD saved_gle = GetLastError();
    SetLastError(ERROR_SUCCESS);
    const DWORD n = GetEnvironmentVariableW(L"MTS_SMT_THREADS", val, static_cast<DWORD>(_countof(val)));
    const DWORD err = GetLastError();
    SetLastError(saved_gle);
    return (n > 0) || (err != ERROR_ENVVAR_NOT_FOUND);
}

SchedulerTopologyPlan compute_scheduler_topology_plan(
    const CpuTopologyInfo& topo,
    bool                   affinity_on,
    bool                   smt_requested,
    int32_t                raw_smt_threads,
    int32_t                belownormal_max_env,
    int32_t                zen_spin_mode,
    bool                   symmetric_ccd_pin,
    bool                   belownormal_lowest) noexcept
{
    SchedulerTopologyPlan plan{};
    plan.is_hybrid_pe       = (topo.is_hybrid_pe && topo.p_core_mask != 0 && topo.e_core_mask != 0);
    plan.symmetric_dual_ccd = (!plan.is_hybrid_pe && !topo.is_asymmetric_vcache && topo.l3_group_count > 1u);

    if (plan.is_hybrid_pe) {
        plan.primary_core_mask = topo.p_core_mask;
        plan.offload_core_mask = topo.e_core_mask;
    } else {
        plan.primary_core_mask = topo.vcache_ccd_mask;
        plan.offload_core_mask = topo.other_ccd_mask;
    }

    if (smt_requested) {
        if (raw_smt_threads > 0) {
            int32_t clamped = raw_smt_threads;
            if (clamped < 4)  clamped = 4;
            if (clamped > 60) clamped = 60;
            plan.effective_smt_threads = clamped;
            plan.smt_is_auto           = false;
        } else {
            const int32_t auto_smt = compute_auto_smt_threads(topo);
            if (auto_smt > 0) {
                plan.effective_smt_threads = auto_smt;
                plan.smt_is_auto           = true;
            }
        }
    }

    if (affinity_on || plan.effective_smt_threads > 0) {
        if (belownormal_max_env > 0) {
            plan.bn_total_cap = (std::max<int32_t>)(2, belownormal_max_env);
        } else if (affinity_on && plan.is_hybrid_pe) {
            const uint32_t e_phys = (topo.e_physical_cores > 0)
                                        ? topo.e_physical_cores
                                        : popcount64(topo.e_core_mask);
            plan.bn_total_cap = static_cast<int32_t>(std::clamp(e_phys, 4u, 8u));
        } else if (affinity_on && plan.offload_core_mask != 0) {
            const uint32_t ccd1_lp = popcount64(plan.offload_core_mask);
            plan.bn_total_cap = (std::max<int32_t>)(2, static_cast<int32_t>(ccd1_lp / 2u));
        } else {
            plan.bn_total_cap = 4;
        }
    }

    if (affinity_on) {
        if (plan.is_hybrid_pe) {
            plan.pin_main_and_abovenormal = true;
            plan.pin_normal_to_primary    = true;
            const uint32_t p_lps = (topo.p_logical_count > 0)
                                       ? topo.p_logical_count
                                       : popcount64(topo.p_core_mask);
            const uint32_t total_threads = (plan.effective_smt_threads > 0)
                                               ? static_cast<uint32_t>(plan.effective_smt_threads)
                                               : ((topo.logical_processors > 0) ? topo.logical_processors : p_lps);
            if (p_lps > 0 && total_threads > p_lps) {
                plan.normal_primary_worker_cap = (p_lps > 1u) ? (p_lps - 1u) : 1u;
            } else {
                plan.normal_primary_worker_cap = 0xFFFFFFFFu;
            }
            plan.demote_excess_short_v314 = false;
            plan.bn_use_lowest_prio       = false;
        } else if (topo.is_asymmetric_vcache && plan.primary_core_mask != 0 && plan.offload_core_mask != 0) {
            const uint32_t vcache_lps      = popcount64(plan.primary_core_mask);
            plan.pin_main_and_abovenormal  = true;
            plan.pin_normal_to_primary     = true;
            plan.normal_primary_worker_cap = (vcache_lps > 1u) ? (vcache_lps - 1u) : 1u;
            plan.demote_excess_short_v314  = true;
            plan.bn_use_lowest_prio        = false;
        } else if (plan.symmetric_dual_ccd) {
            plan.pin_main_and_abovenormal  = symmetric_ccd_pin;
            plan.pin_normal_to_primary     = symmetric_ccd_pin;
            plan.normal_primary_worker_cap = 0xFFFFFFFFu;
            plan.demote_excess_short_v314  = false;
            plan.bn_use_lowest_prio        = false;
        } else {
            plan.pin_main_and_abovenormal  = (plan.primary_core_mask != 0);
            plan.pin_normal_to_primary     = (plan.primary_core_mask != 0);
            plan.normal_primary_worker_cap = 0xFFFFFFFFu;
            plan.demote_excess_short_v314  = false;
            plan.bn_use_lowest_prio        = (plan.offload_core_mask == 0) && belownormal_lowest;
        }
    }

    plan.zen_spin_mode           = zen_spin_mode;
    plan.zen_spin_on             = resolve_zen_spin_enabled(zen_spin_mode, topo.is_amd_cpu);
    plan.zen_spin_auto_gated_off = (zen_spin_mode == 1 && !topo.is_amd_cpu);

    return plan;
}

AmdCcdLayout apply_amd_ccd_profile(CpuTopologyInfo& info) noexcept {
    const auto* profile = amd_ccd_profile(info);
    if (!profile) return AmdCcdLayout::Unknown;

    const auto layout = profile->layout;
    const uint32_t count = layout == AmdCcdLayout::SingleVCache ? 1u : 2u;
    const uint32_t cores = profile->cores_per_ccd;
    if (info.l3_group_count != count || info.physical_cores != count * cores) {
        return AmdCcdLayout::Unknown;
    }
    uint64_t all = 0;
    for (uint32_t i = 0; i < count; ++i) {
        const auto& g = info.l3_groups[i];
        if (g.processor_group != 0 || g.physical_cores != cores ||
            (g.logical_count != cores && g.logical_count != 2u * cores) ||
            g.logical_count * count != info.logical_processors ||
            popcount64(g.logical_mask) != g.logical_count || (all & g.logical_mask)) {
            return AmdCcdLayout::Unknown;
        }
        all |= g.logical_mask;
    }

    // Desktop mapping assumption: CCD0 contains the lowest numbered LP.
    // Windows cache enumeration order may differ. Keep the OS masks intact.
    const uint64_t first_lp = all & (~all + 1ULL);
    for (uint32_t i = 0; i < count; ++i) {
        auto& g = info.l3_groups[i];
        const bool large = layout == AmdCcdLayout::SingleVCache || layout == AmdCcdLayout::DualVCache ||
                           (layout == AmdCcdLayout::VCacheFirst && (g.logical_mask & first_lp));
        g.l3_size_bytes = (large ? 96ULL : 32ULL) * 1024ULL * 1024ULL;
    }
    recompute_ccd_masks_from_l3_groups(&info);
    return layout;
}

uint64_t compute_vcache_probe_working_set_bytes(const CpuTopologyInfo& info) noexcept {
    if (!info.is_amd_cpu || info.is_hybrid_pe ||
        info.l3_group_count < 2u || info.l3_group_count > kMaxL3Groups ||
        info.is_asymmetric_vcache || amd_ccd_profile(info))
    {
        return 0ULL;
    }

    const uint64_t reported_l3 = info.l3_groups[0].l3_size_bytes;
    if (reported_l3 == 0ULL) {
        return 0ULL;
    }
    for (uint32_t i = 1u; i < info.l3_group_count; ++i) {
        if (info.l3_groups[i].l3_size_bytes != reported_l3) {
            return 0ULL;
        }
    }

    constexpr uint64_t kMiB    = 1024ULL * 1024ULL;
    constexpr uint64_t k16MiB  = 16ULL * kMiB;
    constexpr uint64_t k24MiB  = 24ULL * kMiB;
    constexpr uint64_t k64MiB  = 64ULL * kMiB;
    constexpr uint64_t k128MiB = 128ULL * kMiB;

    uint64_t probe_bytes = 0ULL;
    if (reported_l3 >= k64MiB) {
        probe_bytes = reported_l3 / 2ULL;
    } else if (reported_l3 >= k16MiB && brand_contains_x3d_ci(info.cpu_brand)) {
        probe_bytes = reported_l3 + (reported_l3 / 4ULL);
    } else {
        return 0ULL;
    }

    if (probe_bytes < k24MiB) {
        probe_bytes = k24MiB;
    } else if (probe_bytes > k128MiB) {
        probe_bytes = k128MiB;
    }
    probe_bytes &= ~63ULL;
    return probe_bytes;
}

bool reconcile_amd_dual_ccd_vcache_by_latency(
    CpuTopologyInfo* io_info,
    const double*    per_group_min_ns,
    uint64_t         smbios_total_l3_bytes) noexcept
{
    if (!io_info || !per_group_min_ns ||
        !io_info->is_amd_cpu || io_info->is_hybrid_pe ||
        io_info->l3_group_count < 2u || io_info->l3_group_count > kMaxL3Groups ||
        io_info->is_asymmetric_vcache || amd_ccd_profile(*io_info))
    {
        return false;
    }

    const uint32_t n           = io_info->l3_group_count;
    const uint64_t reported_l3 = io_info->l3_groups[0].l3_size_bytes;
    if (reported_l3 == 0ULL) {
        return false;
    }
    for (uint32_t i = 1u; i < n; ++i) {
        if (io_info->l3_groups[i].l3_size_bytes != reported_l3) {
            return false;
        }
    }

    double   min_ns   = per_group_min_ns[0];
    double   max_ns   = per_group_min_ns[0];
    uint32_t fast_idx = 0u;
    uint32_t slow_idx = 0u;
    for (uint32_t i = 0u; i < n; ++i) {
        const double v = per_group_min_ns[i];
        if (!(v > 0.0) || !(v < 1.0e7)) {
            return false;
        }
        if (v < min_ns) {
            min_ns   = v;
            fast_idx = i;
        }
        if (v > max_ns) {
            max_ns   = v;
            slow_idx = i;
        }
    }
    (void)fast_idx;
    (void)slow_idx;

    if (!(min_ns > 0.0 && min_ns < 45.0 && (max_ns / min_ns) >= 1.85)) {
        return false;
    }

    constexpr uint64_t kMiB    = 1024ULL * 1024ULL;
    constexpr uint64_t k16MiB  = 16ULL * kMiB;
    constexpr uint64_t k64MiB  = 64ULL * kMiB;
    constexpr uint64_t k256MiB = 256ULL * kMiB;

    uint64_t vcache_bytes = 0ULL;
    uint64_t base_bytes   = 0ULL;
    bool     have_smbios  = false;
    if (n == 2u && smbios_total_l3_bytes > reported_l3) {
        const uint64_t other_bytes = smbios_total_l3_bytes - reported_l3;
        if (other_bytes >= k16MiB && other_bytes <= k256MiB && other_bytes != reported_l3) {
            vcache_bytes = (std::max)(reported_l3, other_bytes);
            base_bytes   = (std::min)(reported_l3, other_bytes);
            have_smbios  = true;
        }
    }
    if (!have_smbios) {
        if (reported_l3 >= k64MiB) {
            vcache_bytes = reported_l3;
            base_bytes   = reported_l3 / 3ULL;
        } else {
            base_bytes   = reported_l3;
            vcache_bytes = reported_l3 * 3ULL;
        }
    }
    if (vcache_bytes == 0ULL || base_bytes == 0ULL || vcache_bytes == base_bytes) {
        return false;
    }

    const double vcache_cutoff_ns = min_ns * 1.45;
    for (uint32_t i = 0u; i < n; ++i) {
        io_info->l3_groups[i].l3_size_bytes =
            (per_group_min_ns[i] <= vcache_cutoff_ns) ? vcache_bytes : base_bytes;
    }

    recompute_ccd_masks_from_l3_groups(io_info);
    return io_info->is_asymmetric_vcache;
}

CpuTopologyInfo query_cpu_topology_uncached(VCacheLatencyProbeDiag* out_diag) {
    const DWORD saved_gle = GetLastError();

    LARGE_INTEGER qpc_freq{}, q_start{};
    const bool have_qpc =
        (QueryPerformanceFrequency(&qpc_freq) != FALSE) && (qpc_freq.QuadPart > 0);
    if (have_qpc) {
        QueryPerformanceCounter(&q_start);
    }

    VCacheLatencyProbeDiag diag{};
    CpuTopologyInfo info{};
    query_cpu_vendor(info.cpu_vendor, &info.is_amd_cpu);
    query_cpu_brand(info.cpu_brand);

    // 1. Enumerate physical cores & EfficiencyClass tiers (RelationProcessorCore)
    std::vector<CoreRecord> cores;
    std::vector<CoreEfficiencyEntry> eff_entries;
    {
        DWORD bytes = 0;
        GetLogicalProcessorInformationEx(RelationProcessorCore, nullptr, &bytes);
        if (bytes > 0) {
            std::vector<uint8_t> buf(bytes);
            if (GetLogicalProcessorInformationEx(
                    RelationProcessorCore,
                    reinterpret_cast<PSYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX>(buf.data()),
                    &bytes)) {
                size_t offset = 0;
                while (offset < bytes) {
                    auto* rec = reinterpret_cast<PSYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX>(buf.data() + offset);
                    if (rec->Size == 0) break;
                    if (rec->Relationship == RelationProcessorCore) {
                        ++info.physical_cores;
                        uint32_t core_lps   = 0;
                        uint64_t group0_msk = 0;
                        uint16_t primary_g  = (rec->Processor.GroupCount > 0)
                                                  ? rec->Processor.GroupMask[0].Group
                                                  : 0;
                        for (WORD g = 0; g < rec->Processor.GroupCount; ++g) {
                            const GROUP_AFFINITY& ga = rec->Processor.GroupMask[g];
                            const uint64_t m = static_cast<uint64_t>(ga.Mask);
                            const uint32_t c = popcount64(m);
                            info.logical_processors += c;
                            core_lps += c;
                            if (ga.Group == 0) {
                                group0_msk |= m;
                                primary_g   = 0;
                            }
                            cores.push_back(CoreRecord{ga.Group, m});
                        }
                        eff_entries.push_back(CoreEfficiencyEntry{
                            primary_g,
                            rec->Processor.EfficiencyClass,
                            core_lps,
                            (primary_g == 0) ? group0_msk
                                             : ((rec->Processor.GroupCount > 0)
                                                    ? static_cast<uint64_t>(rec->Processor.GroupMask[0].Mask)
                                                    : 0ULL)
                        });
                    }
                    offset += rec->Size;
                }
            }
        }
    }

    classify_hybrid_efficiency_tiers(eff_entries.data(), eff_entries.size(), &info);

    if (info.logical_processors == 0) {
        SYSTEM_INFO si = {};
        GetNativeSystemInfo(&si);
        info.logical_processors = si.dwNumberOfProcessors;
    }

    // 2. Enumerate L3 cache groups (RelationCache, Level == 3)
    {
        DWORD bytes = 0;
        GetLogicalProcessorInformationEx(RelationCache, nullptr, &bytes);
        if (bytes > 0) {
            std::vector<uint8_t> buf(bytes);
            if (GetLogicalProcessorInformationEx(
                    RelationCache,
                    reinterpret_cast<PSYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX>(buf.data()),
                    &bytes)) {
                size_t offset = 0;
                while (offset < bytes) {
                    auto* rec = reinterpret_cast<PSYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX>(buf.data() + offset);
                    if (rec->Size == 0) break;
                    if (rec->Relationship == RelationCache && rec->Cache.Level == 3 &&
                        info.l3_group_count < kMaxL3Groups) {
                        L3GroupInfo& lg    = info.l3_groups[info.l3_group_count];
                        lg.group_index     = info.l3_group_count;
                        lg.processor_group = rec->Cache.GroupMask.Group;
                        lg.logical_mask    = static_cast<uint64_t>(rec->Cache.GroupMask.Mask);
                        lg.logical_count   = popcount64(lg.logical_mask);
                        lg.l3_size_bytes   = rec->Cache.CacheSize;

                        uint32_t ccount = 0;
                        for (const auto& c : cores) {
                            if (c.group == lg.processor_group && (c.mask & lg.logical_mask) != 0) {
                                ++ccount;
                            }
                        }
                        lg.physical_cores = ccount;
                        ++info.l3_group_count;
                    }
                    offset += rec->Size;
                }
            }
        }
    }

    if (info.l3_group_count > 0) {
        diag.applied_layout = apply_amd_ccd_profile(info);
        if (diag.applied_layout == AmdCcdLayout::Unknown) {
            recompute_ccd_masks_from_l3_groups(&info);
        }
    } else {
        info.cores_per_ccd = info.physical_cores;
        if (info.logical_processors > 0 && info.logical_processors < 64) {
            info.vcache_ccd_mask = (1ULL << info.logical_processors) - 1ULL;
        } else {
            info.vcache_ccd_mask = ~0ULL;
        }
        info.other_ccd_mask = 0;
    }

    // 3. Only unlisted models may need a timing-based correction.
    const uint64_t probe_bytes = diag.applied_layout == AmdCcdLayout::Unknown
        ? compute_vcache_probe_working_set_bytes(info) : 0ULL;
    if (probe_bytes > 0ULL) {
        LARGE_INTEGER p0{}, p1{};
        if (have_qpc) {
            QueryPerformanceCounter(&p0);
        }
        diag.probe_attempted         = true;
        diag.probe_working_set_bytes = probe_bytes;
        measure_vcache_l3_groups_pointer_chase_ns(info, probe_bytes, diag.per_group_min_ns);
        diag.smbios_total_l3_bytes = parse_smbios_installed_l3_bytes();
        diag.reconciled_asymmetric = reconcile_amd_dual_ccd_vcache_by_latency(
            &info, diag.per_group_min_ns, diag.smbios_total_l3_bytes);
        if (have_qpc) {
            QueryPerformanceCounter(&p1);
            diag.probe_elapsed_ms =
                static_cast<double>(p1.QuadPart - p0.QuadPart) * 1000.0 /
                static_cast<double>(qpc_freq.QuadPart);
        }
    }

    if (have_qpc) {
        LARGE_INTEGER q_end{};
        QueryPerformanceCounter(&q_end);
        diag.total_query_ms =
            static_cast<double>(q_end.QuadPart - q_start.QuadPart) * 1000.0 /
            static_cast<double>(qpc_freq.QuadPart);
    }
    if (out_diag) {
        *out_diag = diag;
    }

    SetLastError(saved_gle);
    return info;
}

CpuTopologyInfo query_cpu_topology() {
    const LONG st = g_topo_cache_state;
    _ReadWriteBarrier();
    if (st == 2L) {
        return g_cached_topo;
    }
    if (InterlockedCompareExchange(&g_topo_cache_state, 1L, 0L) == 0L) {
        VCacheLatencyProbeDiag diag{};
        g_cached_topo = query_cpu_topology_uncached(&diag);
        g_cached_diag = diag;
        InterlockedExchange(&g_topo_cache_state, 2L);
        return g_cached_topo;
    }
    while (g_topo_cache_state != 2L) {
        _mm_pause();
    }
    _ReadWriteBarrier();
    return g_cached_topo;
}

const VCacheLatencyProbeDiag& get_cached_vcache_probe_diag() noexcept {
    (void)query_cpu_topology();
    return g_cached_diag;
}

// Verified RVAs for Stellaris v4.6.2 (9281):
//   0x0384a800 : CPdxTaskPool* g_TaskPool
//   0x02a42708 : uint8_t       g_EnableTaskThreads
//   CPdxTaskPool worker counts:
//     +0x3c8 : AboveNormal workers (prio 2)
//     +0x6c8 : Normal workers      (prio 1)
//     +0x9c8 : BelowNormal workers (prio 0)
StellarisPoolInfo query_stellaris_pool(uintptr_t exe_base) {
    StellarisPoolInfo out{};
    if (!exe_base) {
        return out;
    }

    const volatile uint8_t* enable_ptr = reinterpret_cast<const volatile uint8_t*>(exe_base + 0x02a42708ULL);
    out.enable_task_threads = (*enable_ptr != 0);

    const volatile uintptr_t* pool_slot = reinterpret_cast<const volatile uintptr_t*>(exe_base + 0x0384a800ULL);
    uintptr_t pool = *pool_slot;
    if (pool > 0x10000ULL) {
        out.pool_initialized         = true;
        out.abovenormal_workers      = *reinterpret_cast<const volatile int32_t*>(pool + 0x3c8ULL);
        out.normal_workers           = *reinterpret_cast<const volatile int32_t*>(pool + 0x6c8ULL);
        out.belownormal_workers      = *reinterpret_cast<const volatile int32_t*>(pool + 0x9c8ULL);
        out.parallelfor_participants = out.normal_workers + 1;
    }
    return out;
}

} // namespace mts
