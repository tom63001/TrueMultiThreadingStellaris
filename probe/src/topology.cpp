#include "topology.h"

#include <cstring>
#include <intrin.h>
#include <vector>
#include <windows.h>

namespace mts {

namespace {

static uint32_t popcount64(uint64_t v) {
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
        // Trim leading spaces
        char* p = out;
        while (*p == ' ') ++p;
        if (p != out) {
            std::memmove(out, p, std::strlen(p) + 1);
        }
        // Trim trailing spaces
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

} // namespace

CpuTopologyInfo query_cpu_topology() {
    CpuTopologyInfo info{};
    query_cpu_vendor(info.cpu_vendor, &info.is_amd_cpu);
    query_cpu_brand(info.cpu_brand);

    // 1. Enumerate physical cores (RelationProcessorCore)
    std::vector<CoreRecord> cores;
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
                        for (WORD g = 0; g < rec->Processor.GroupCount; ++g) {
                            const GROUP_AFFINITY& ga = rec->Processor.GroupMask[g];
                            info.logical_processors += popcount64(static_cast<uint64_t>(ga.Mask));
                            cores.push_back(CoreRecord{ga.Group, static_cast<uint64_t>(ga.Mask)});
                        }
                    }
                    offset += rec->Size;
                }
            }
        }
    }

    // Fallback if RelationProcessorCore failed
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

                        // Count physical cores belonging to this L3 cache domain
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
        info.cores_per_ccd = info.l3_groups[0].physical_cores;
        uint64_t first_sz  = info.l3_groups[0].l3_size_bytes;
        uint32_t best_idx  = 0;
        uint64_t best_sz   = first_sz;
        for (uint32_t i = 1; i < info.l3_group_count; ++i) {
            if (info.l3_groups[i].l3_size_bytes != first_sz) {
                info.is_asymmetric_vcache = true;
            }
            if (info.l3_groups[i].l3_size_bytes > best_sz) {
                best_sz  = info.l3_groups[i].l3_size_bytes;
                best_idx = i;
            }
        }
        info.vcache_ccd_mask = info.l3_groups[best_idx].logical_mask;
        info.other_ccd_mask  = 0;
        for (uint32_t i = 0; i < info.l3_group_count; ++i) {
            if (i != best_idx) {
                info.other_ccd_mask |= info.l3_groups[i].logical_mask;
            }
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

    return info;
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
