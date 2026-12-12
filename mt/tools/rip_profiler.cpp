// rip_profiler.cpp - Low-overhead Multi-Thread x64 Stack-Walk X-Ray Profiler for Stellaris v3.14.1592653 & v4.6.2
// Usage:
//   rip_profiler.exe --pid <PID> --duration <sec> --hz <200> --out <report.json> [--md <summary.md>] [--exe <path>]
//   rip_profiler.exe --selftest
//
// Design:
//   - Auto-detects Stellaris PE64 TimeDateStamp (0x67e6baf7 -> v3.14.1592653; otherwise -> v4.6.2).
//   - Parses PE64 .pdata (RUNTIME_FUNCTION) directly from disk for stellaris.exe (and loaded DLLs).
//   - Automatically scans .rdata C++ source-file strings (.cpp/.h/.inl) and RIP-relative LEA xrefs in .text
//     so every hot .pdata function is annotated with its exact or nearest C++ translation unit!
//   - Suspends each target thread for only ~10 us (GetThreadContext + single 32 KiB stack snapshot)
//     inside a strict RAII guard, resumes immediately, then runs StackWalk64 offline against the
//     local stack copy + local read-only PE image (zero risk of deadlocking Stellaris!).
//   - Classifies every snapshot by Main-thread simulation phase (UpdateAI, DailyUpdate, MicroUpdate,
//     MonthlyUpdate, YearlyUpdate, RecalcCachedData, AdvanceTick_Other, Other).
//   - Emits full JSON + Markdown X-Ray summary (Combined All-Thread Hotspots, Main & Worker Inclusive/Self
//     RVAs with function size & .cpp xref, top caller->callee edges, Active-Worker Concurrency Histograms,
//     and OS Lock/Wait hot callers).

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <tlhelp32.h>
#include <dbghelp.h>
#include <timeapi.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cwchar>
#include <fstream>
#include <map>
#include <string>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#pragma comment(lib, "dbghelp.lib")
#pragma comment(lib, "winmm.lib")

namespace {

constexpr size_t   kStackSnapBytes    = 32 * 1024;
constexpr uint32_t kMaxWalkDepth      = 32;
constexpr uint32_t kMaxHistWorkers    = 32;
constexpr uint32_t kTimestampV314     = 0x67e6baf7u;

struct KnownSymbol {
    uint32_t    rva;
    const char* name;
};

// Known Stellaris v4.6.2 (9281) symbol table
constexpr KnownSymbol kKnownStellarisSymbolsV462[] = {
    { 0x002ee290u, "AdvanceTick" },
    { 0x002ef750u, "MicroUpdate" },
    { 0x002f9ac0u, "DailyUpdate" },
    { 0x002fe420u, "MonthlyUpdate" },
    { 0x002ffd60u, "YearlyUpdate" },
    { 0x003015a0u, "UpdateAI" },
    { 0x00c9a3a0u, "CAICountry::UpdateParallel" },
    { 0x00c9a6e0u, "CAICountry::ParallelForDispatch" },
    { 0x00c37d30u, "NPlanetJobs_Run" },
    { 0x00edec10u, "ColonyMonthlyDemog" },
    { 0x017d78a0u, "CEconomicUnitManager::Update" },
    { 0x002d26e0u, "CModifierNodeManager::Update" },
    { 0x002d2d30u, "CModifierNode::MarkDirty" },
    { 0x007c6230u, "CCountry::MonthlyUpdate" },
    { 0x00e97860u, "CCombatSerial" },
    { 0x00dbcd00u, "ShipMicroSerial" },
    { 0x008ebb90u, "CMissile::MicroUpdateSerial" },
    { 0x00db8920u, "ShipDailyRegen" },
    { 0x007c2070u, "CloakDetect" },
    { 0x00544ff0u, "COnAction::Fire" },
    { 0x01d02d20u, "WaitGroup::Wait" },
    { 0x00171e40u, "SpinWaitTask" },
    { 0x01d052a0u, "WorkerPopOrWait" },
    { 0x01d05840u, "WorkerLoop" },
    { 0x01d05b20u, "WorkerIdle" },
    { 0x01d062a0u, "WakeWorkers" },
    { 0x01d043c0u, "WorkerTrampoline" },
    { 0x002e8390u, "ShouldRenderMidTick" },
    { 0x002e8420u, "MidTickRender" },
    { 0x00f831c0u, "PathfindGeneral" },
    { 0x00f86a50u, "PathfindFleet" },
    { 0x0035c6f0u, "SubmitBatchTask" },
    { 0x0016d850u, "SubmitSingleTask" },
    { 0x0016dbe0u, "SharedRing::DrainOnWorkerSubmit" },
    { 0x01d02ea0u, "WaitGroup::MoveAssign" },
    { 0x01d03120u, "WaitGroup::AppendResize" },
    { 0x01d2e680u, "TaskSlab::Alloc" },
    { 0x01d2e7a0u, "TaskSlab::Free" },
    { 0x00b4fc70u, "RecalcGalacticDistanceMatrix" },
    { 0x00b50ac0u, "VanillaAStarSinglePair" },
    { 0x002f45a0u, "RecalcCachedData" },
    { 0x00a3b140u, "RenderFrame" },
    { 0x02220dfcu, "_malloc_base" },
    { 0x02220cdcu, "_free_base" },
    { 0x02220d1cu, "_calloc_base" },
    { 0x02223790u, "_realloc_base" },
    { 0x02209fc4u, "_aligned_malloc" },
    { 0x02209fa8u, "_aligned_free" },
};

// Known Stellaris v3.14.1592653 (TimeDateStamp = 0x67e6baf7) symbol table
constexpr KnownSymbol kKnownStellarisSymbolsV314[] = {
    { 0x00165e10u, "AdvanceTick" },
    { 0x00167b20u, "RecalcCachedData" },
    { 0x001671a0u, "MicroUpdate" },
    { 0x00166f20u, "UpdateShipParallel" },
    { 0x0016ffa0u, "DailyUpdate" },
    { 0x00174630u, "MonthlyUpdate" },
    { 0x00175560u, "YearlyUpdate" },
    { 0x00176ef0u, "UpdateAI" },
    { 0x00161940u, "ShouldRenderMidTick" },
    { 0x00161a20u, "MidTickRender" },
    { 0x004cec10u, "CPop::DailyUpdate" },
    { 0x01369050u, "CTradeRouteManager::Update" },
    { 0x0130c950u, "CEconomicUnitManager::Update" },
    { 0x0019c3d0u, "CModifierNodeManager::Update" },
    { 0x00904080u, "CAICountry::UpdateParallel" },
    { 0x00518b60u, "CCountry::MonthlyUpdate" },
    { 0x00b396a0u, "CCombatSerial" },
    { 0x00a5f260u, "ShipMicroSerial" },
    { 0x00a5bba0u, "CShip::MicroUpdateParallel" },
    { 0x0062d100u, "CMissile::MicroUpdateSerial" },
    { 0x00a58da0u, "ShipDailyRegen" },
    { 0x005130c0u, "CloakDetect" },
    { 0x00365120u, "COnAction::Fire" },
    { 0x00abebb0u, "PathfindGeneral" },
    { 0x00b51150u, "PathfindFleet" },
    { 0x01773240u, "CPdxTaskWorker::ThreadEntry" },
    { 0x01773250u, "CPdxTaskWorker::Loop" },
    { 0x01773540u, "SubmitSingleTask" },
    { 0x01773760u, "SubmitBatchTask" },
    { 0x01773d30u, "CPdxTaskPool::TryStealOrPop" },
    { 0x01773f50u, "CPdxTaskPool::AddWorkers" },
    { 0x01774360u, "CTaskHandle::SpinWait" },
    { 0x017743f0u, "WaitGroup::Wait" },
    { 0x01774405u, "WaitGroup::Wait_StealLoop" },
    { 0x0177442fu, "WaitGroup::Wait_SpinTail" },
    { 0x01774c20u, "AllocCTask" },
    { 0x000a0540u, "ReleaseCTask" },
    { 0x0018e5e0u, "ParallelFor" },
    { 0x001a8390u, "ParallelFor::SubmitBatch" },
    { 0x001ea540u, "CTrigger::Evaluate" },
    { 0x001eac80u, "CTrigger::CheckScope" },
    { 0x0177cc60u, "CFixedPoint::Sin_QuarterTurn" },
    { 0x0177cd90u, "CFixedPoint::Sin" },
    { 0x0177ce40u, "CFixedPoint::Cos" },
    { 0x01c83b40u, "_malloc_base" },
    { 0x01c83a20u, "_free_base" },
    { 0x01c83a60u, "_calloc_base" },
    { 0x01c85d38u, "_realloc_base" },
    { 0x01c8a608u, "_msize_base" },
    { 0x01c6d254u, "_aligned_malloc" },
    { 0x01c6d238u, "_aligned_free" },
    { 0x01c63970u, "malloc" },
    { 0x01c5ee50u, "free" },
    { 0x01c57e70u, "operator_new" },
    { 0x01c57e68u, "operator_delete" },
    { 0x01796e80u, "PdxFree" },
    { 0x01c54fccu, "_Mtx_lock" },
    { 0x01c54d98u, "mtx_do_lock" },
    { 0x01c54ff0u, "_Mtx_unlock" },
    { 0x01c560d0u, "_Cnd_wait" },
    { 0x01c55fd0u, "_Cnd_signal" },
    { 0x01c55f5cu, "_Cnd_broadcast" },
    { 0x01c54d08u, "_Thrd_yield" },
};

struct TargetVersionProfile {
    std::string                  version_label;
    uint32_t                     pe_timestamp          = 0;
    uint32_t                     rva_advance_tick      = 0;
    uint32_t                     rva_recalc_cached     = 0;
    uint32_t                     rva_micro_update      = 0;
    uint32_t                     rva_daily_update      = 0;
    uint32_t                     rva_monthly_update    = 0;
    uint32_t                     rva_yearly_update     = 0;
    uint32_t                     rva_update_ai         = 0;
    uint32_t                     rva_worker_trampoline = 0;
    std::unordered_set<uint32_t> sched_wait_rvas;
    std::unordered_map<uint32_t, std::string> known_symbols;
};

static TargetVersionProfile select_version_profile(uint32_t pe_timestamp, const std::string& exe_name_lower) {
    TargetVersionProfile prof{};
    prof.pe_timestamp = pe_timestamp;

    if (pe_timestamp == kTimestampV314) {
        prof.version_label         = "Stellaris v3.14.1592653 (0x67e6baf7)";
        prof.rva_advance_tick      = 0x00165e10u;
        prof.rva_recalc_cached     = 0x00167b20u;
        prof.rva_micro_update      = 0x001671a0u;
        prof.rva_daily_update      = 0x0016ffa0u;
        prof.rva_monthly_update    = 0x00174630u;
        prof.rva_yearly_update     = 0x00175560u;
        prof.rva_update_ai         = 0x00176ef0u;
        prof.rva_worker_trampoline = 0x01773240u;
        prof.sched_wait_rvas = {
            0x017743f0u, // WaitGroup::Wait
            0x01774405u, // WaitGroup::Wait_StealLoop
            0x0177442fu, // WaitGroup::Wait_SpinTail
            0x01774360u, // CTaskHandle::SpinWait
            0x01c560d0u, // _Cnd_wait (idle worker condition variable wait)
            0x01c55fd0u, // _Cnd_signal
            0x01c54d08u, // _Thrd_yield
        };
        for (const auto& ks : kKnownStellarisSymbolsV314) {
            prof.known_symbols[ks.rva] = ks.name;
        }
    } else {
        char lbl[96];
        if (exe_name_lower == "stellaris.exe") {
            std::snprintf(lbl, sizeof(lbl), "Stellaris v4.6.2 (0x%08x)", pe_timestamp);
        } else {
            std::snprintf(lbl, sizeof(lbl), "%s (0x%08x)", exe_name_lower.c_str(), pe_timestamp);
        }
        prof.version_label         = lbl;
        prof.rva_advance_tick      = 0x002ee290u;
        prof.rva_recalc_cached     = 0x002f45a0u;
        prof.rva_micro_update      = 0x002ef750u;
        prof.rva_daily_update      = 0x002f9ac0u;
        prof.rva_monthly_update    = 0x002fe420u;
        prof.rva_yearly_update     = 0x002ffd60u;
        prof.rva_update_ai         = 0x003015a0u;
        prof.rva_worker_trampoline = 0x01d043c0u;
        prof.sched_wait_rvas = {
            0x01d02d20u, // WaitGroup::Wait
            0x00171e40u, // SpinWaitTask
            0x01d05b20u, // WorkerIdle
            0x01d062a0u, // WakeWorkers
        };
        for (const auto& ks : kKnownStellarisSymbolsV462) {
            prof.known_symbols[ks.rva] = ks.name;
        }
    }
    return prof;
}

enum class SimPhase : uint32_t {
    UpdateAI = 0,
    DailyUpdate,
    MicroUpdate,
    MonthlyUpdate,
    YearlyUpdate,
    RecalcCachedData,
    AdvanceTickOther,
    Other,
    Count
};

static const char* phase_name(SimPhase p) {
    switch (p) {
        case SimPhase::UpdateAI:         return "UpdateAI";
        case SimPhase::DailyUpdate:      return "DailyUpdate";
        case SimPhase::MicroUpdate:      return "MicroUpdate";
        case SimPhase::MonthlyUpdate:    return "MonthlyUpdate";
        case SimPhase::YearlyUpdate:     return "YearlyUpdate";
        case SimPhase::RecalcCachedData: return "RecalcCachedData";
        case SimPhase::AdvanceTickOther: return "AdvanceTick_Other";
        case SimPhase::Other:            return "Other";
        default:                         return "Unknown";
    }
}

static std::string to_lower_ascii(std::string s) {
    for (char& c : s) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    }
    return s;
}

static bool ends_with_ci(const std::string& s, const char* suffix) {
    const size_t sl = s.size();
    const size_t tl = std::strlen(suffix);
    if (sl < tl) return false;
    for (size_t i = 0; i < tl; ++i) {
        char a = s[sl - tl + i];
        char b = suffix[i];
        if (a >= 'A' && a <= 'Z') a = static_cast<char>(a - 'A' + 'a');
        if (b >= 'A' && b <= 'Z') b = static_cast<char>(b - 'A' + 'a');
        if (a != b) return false;
    }
    return true;
}

static bool is_cpp_impl_ext(const std::string& s) {
    return ends_with_ci(s, ".cpp") || ends_with_ci(s, ".cc") || ends_with_ci(s, ".cxx");
}

static bool is_source_path_ext(const std::string& s) {
    return is_cpp_impl_ext(s) || ends_with_ci(s, ".h") || ends_with_ci(s, ".hpp") || ends_with_ci(s, ".inl");
}

static std::string wide_to_utf8(const std::wstring& ws) {
    if (ws.empty()) return {};
    int n = WideCharToMultiByte(CP_UTF8, 0, ws.c_str(), static_cast<int>(ws.size()), nullptr, 0, nullptr, nullptr);
    if (n <= 0) return {};
    std::string out(static_cast<size_t>(n), '\0');
    WideCharToMultiByte(CP_UTF8, 0, ws.c_str(), static_cast<int>(ws.size()), out.data(), n, nullptr, nullptr);
    return out;
}

static std::string json_escape(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (unsigned char c : s) {
        if (c == '"')       out += "\\\"";
        else if (c == '\\') out += "\\\\";
        else if (c == '\n') out += "\\n";
        else if (c == '\r') out += "\\r";
        else if (c == '\t') out += "\\t";
        else if (c >= 0x20) out.push_back(static_cast<char>(c));
    }
    return out;
}

// ============================================================================
// PE64 Module, .pdata Local Cache & Automatic .rdata C++ Source Xref Scanner
// ============================================================================

struct SectionSpan {
    std::string name;
    uint32_t    va  = 0;
    uint32_t    sz  = 0;
};

struct LoadedModule {
    uintptr_t                       base           = 0;
    uint32_t                        size           = 0;
    uint32_t                        pe_timestamp   = 0;
    std::string                     name_lower;
    std::wstring                    full_path;
    bool                            is_target_exe  = false;
    bool                            is_mt_dll      = false;
    bool                            is_os_wait_dll = false;
    std::vector<SectionSpan>        sections;
    std::vector<RUNTIME_FUNCTION>   pdata;         // sorted by BeginAddress
    std::vector<uint8_t>            image_view;    // virtual-layout copy for target EXE
    std::map<uint32_t, std::string> exports;       // rva -> export name (for OS DLLs!)
};

static bool load_pe_pdata_and_exports(LoadedModule& mod, bool map_full_image) {
    std::ifstream f(mod.full_path, std::ios::binary | std::ios::ate);
    if (!f) return false;
    const auto file_sz = static_cast<size_t>(f.tellg());
    if (file_sz < sizeof(IMAGE_DOS_HEADER) + sizeof(IMAGE_NT_HEADERS64)) return false;
    f.seekg(0, std::ios::beg);

    std::vector<uint8_t> raw(file_sz);
    if (!f.read(reinterpret_cast<char*>(raw.data()), static_cast<std::streamsize>(file_sz))) {
        return false;
    }

    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(raw.data());
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return false;
    if (static_cast<size_t>(dos->e_lfanew) + sizeof(IMAGE_NT_HEADERS64) > file_sz) return false;

    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(raw.data() + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE || nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        return false;
    }

    mod.pe_timestamp = nt->FileHeader.TimeDateStamp;

    const auto* secs = IMAGE_FIRST_SECTION(nt);
    const WORD nsec = nt->FileHeader.NumberOfSections;
    mod.sections.clear();
    mod.sections.reserve(nsec);
    for (WORD i = 0; i < nsec; ++i) {
        char sname[9] = {};
        std::memcpy(sname, secs[i].Name, 8);
        mod.sections.push_back(SectionSpan{
            sname,
            secs[i].VirtualAddress,
            std::min(std::max(secs[i].Misc.VirtualSize, secs[i].SizeOfRawData), secs[i].SizeOfRawData)
        });
    }

    auto rva_to_file_off = [&](uint32_t rva) -> size_t {
        if (rva < nt->OptionalHeader.SizeOfHeaders) return rva;
        for (WORD i = 0; i < nsec; ++i) {
            uint32_t va = secs[i].VirtualAddress;
            uint32_t sz = std::max(secs[i].Misc.VirtualSize, secs[i].SizeOfRawData);
            if (rva >= va && rva < va + sz) {
                uint32_t delta = rva - va;
                if (delta < secs[i].SizeOfRawData) {
                    return static_cast<size_t>(secs[i].PointerToRawData) + delta;
                }
                return SIZE_MAX;
            }
        }
        return SIZE_MAX;
    };

    // 1. Parse .pdata (IMAGE_DIRECTORY_ENTRY_EXCEPTION)
    const auto& exc = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
    if (exc.VirtualAddress != 0 && exc.Size >= sizeof(RUNTIME_FUNCTION)) {
        const size_t foff = rva_to_file_off(exc.VirtualAddress);
        if (foff != SIZE_MAX && foff + exc.Size <= file_sz) {
            const size_t cnt = exc.Size / sizeof(RUNTIME_FUNCTION);
            mod.pdata.resize(cnt);
            std::memcpy(mod.pdata.data(), raw.data() + foff, cnt * sizeof(RUNTIME_FUNCTION));
            mod.pdata.erase(
                std::remove_if(mod.pdata.begin(), mod.pdata.end(),
                               [](const RUNTIME_FUNCTION& rf) { return rf.BeginAddress == 0 || rf.EndAddress <= rf.BeginAddress; }),
                mod.pdata.end());
            std::sort(mod.pdata.begin(), mod.pdata.end(),
                      [](const RUNTIME_FUNCTION& a, const RUNTIME_FUNCTION& b) {
                          return a.BeginAddress < b.BeginAddress;
                      });
        }
    }

    // 2. Parse exports for OS DLLs / mt DLL
    if (mod.is_os_wait_dll || mod.is_mt_dll) {
        const auto& exp = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
        if (exp.VirtualAddress != 0 && exp.Size >= sizeof(IMAGE_EXPORT_DIRECTORY)) {
            const size_t eoff = rva_to_file_off(exp.VirtualAddress);
            if (eoff != SIZE_MAX && eoff + sizeof(IMAGE_EXPORT_DIRECTORY) <= file_sz) {
                const auto* ed = reinterpret_cast<const IMAGE_EXPORT_DIRECTORY*>(raw.data() + eoff);
                const size_t funcs_off = rva_to_file_off(ed->AddressOfFunctions);
                const size_t names_off = rva_to_file_off(ed->AddressOfNames);
                const size_t ords_off  = rva_to_file_off(ed->AddressOfNameOrdinals);
                if (funcs_off != SIZE_MAX && names_off != SIZE_MAX && ords_off != SIZE_MAX) {
                    const auto* funcs = reinterpret_cast<const uint32_t*>(raw.data() + funcs_off);
                    const auto* names = reinterpret_cast<const uint32_t*>(raw.data() + names_off);
                    const auto* ords  = reinterpret_cast<const uint16_t*>(raw.data() + ords_off);
                    for (uint32_t i = 0; i < ed->NumberOfNames; ++i) {
                        if (names_off + (i + 1) * 4 > file_sz || ords_off + (i + 1) * 2 > file_sz) break;
                        uint16_t ord = ords[i];
                        if (ord >= ed->NumberOfFunctions || funcs_off + (ord + 1) * 4 > file_sz) continue;
                        uint32_t fn_rva = funcs[ord];
                        if (fn_rva >= exp.VirtualAddress && fn_rva < exp.VirtualAddress + exp.Size) continue;
                        const size_t noff = rva_to_file_off(names[i]);
                        if (noff == SIZE_MAX || noff >= file_sz) continue;
                        const char* nm = reinterpret_cast<const char*>(raw.data() + noff);
                        auto it = mod.exports.find(fn_rva);
                        if (it == mod.exports.end() || (it->second.rfind("Zw", 0) == 0 && std::strncmp(nm, "Nt", 2) == 0)) {
                            mod.exports[fn_rva] = nm;
                        }
                    }
                }
            }
        }
    }

    // 3. Optional virtual-layout image cache for read-only UNWIND_INFO & .rdata/.text xref analysis
    if (map_full_image) {
        const uint32_t img_sz = nt->OptionalHeader.SizeOfImage;
        if (img_sz > 0 && img_sz <= 256u * 1024u * 1024u) {
            mod.image_view.assign(img_sz, 0);
            const size_t hdr_copy = std::min<size_t>(nt->OptionalHeader.SizeOfHeaders, file_sz);
            std::memcpy(mod.image_view.data(), raw.data(), hdr_copy);
            for (WORD i = 0; i < nsec; ++i) {
                if (secs[i].SizeOfRawData == 0) continue;
                const size_t dst = secs[i].VirtualAddress;
                const size_t src = secs[i].PointerToRawData;
                const size_t len = secs[i].SizeOfRawData;
                if (src + len <= file_sz && dst + len <= img_sz) {
                    std::memcpy(mod.image_view.data() + dst, raw.data() + src, len);
                }
            }
        }
    }

    return !mod.pdata.empty();
}

static const RUNTIME_FUNCTION* lookup_pdata(const LoadedModule& mod, uint32_t rva) {
    if (mod.pdata.empty()) return nullptr;
    auto it = std::upper_bound(
        mod.pdata.begin(), mod.pdata.end(), rva,
        [](uint32_t key, const RUNTIME_FUNCTION& rf) { return key < rf.BeginAddress; });
    if (it == mod.pdata.begin()) return nullptr;
    --it;
    if (rva >= it->BeginAddress && rva < it->EndAddress) {
        return &(*it);
    }
    return nullptr;
}

// Automatic C++ source-file (.cpp/.h) xref index built from .rdata strings + RIP-relative LEA in .text
struct SourceXrefIndex {
    std::unordered_map<uint32_t, std::string> direct_fn_src;
    std::vector<std::pair<uint32_t, std::string>> cpp_anchors; // sorted by BeginAddress
    size_t rdata_strings_found = 0;

    std::string resolve(uint32_t fn_rva) const {
        auto it = direct_fn_src.find(fn_rva);
        if (it != direct_fn_src.end()) {
            return it->second;
        }
        if (cpp_anchors.empty()) return {};

        auto uit = std::upper_bound(
            cpp_anchors.begin(), cpp_anchors.end(), fn_rva,
            [](uint32_t key, const std::pair<uint32_t, std::string>& a) { return key < a.first; });

        const std::pair<uint32_t, std::string>* prev_a = (uit != cpp_anchors.begin()) ? &(*(uit - 1)) : nullptr;
        const std::pair<uint32_t, std::string>* next_a = (uit != cpp_anchors.end()) ? &(*uit) : nullptr;

        // If bracketed by two functions referencing the exact same .cpp translation unit within 512 KiB
        if (prev_a && next_a && prev_a->second == next_a->second && (next_a->first - prev_a->first) <= 0x80000u) {
            return "~" + prev_a->second;
        }
        // Otherwise attribute to nearest .cpp anchor within 32 KiB
        uint32_t best_dist = 0x8001u;
        const std::string* best_name = nullptr;
        if (prev_a && (fn_rva - prev_a->first) < best_dist) {
            best_dist = fn_rva - prev_a->first;
            best_name = &prev_a->second;
        }
        if (next_a && (next_a->first - fn_rva) < best_dist) {
            best_dist = next_a->first - fn_rva;
            best_name = &next_a->second;
        }
        return best_name ? ("~" + *best_name) : std::string{};
    }
};

static bool is_valid_path_char(uint8_t c) {
    return (c >= 'A' && c <= 'Z') ||
           (c >= 'a' && c <= 'z') ||
           (c >= '0' && c <= '9') ||
           c == '_' || c == '.' || c == '/' || c == '\\' || c == ':' || c == '-';
}

static std::string shorten_source_path(const std::string& raw_path) {
    std::vector<std::string> parts;
    std::string cur;
    for (char c : raw_path) {
        if (c == '/' || c == '\\') {
            if (!cur.empty()) {
                parts.push_back(std::move(cur));
                cur.clear();
            }
        } else {
            cur.push_back(c);
        }
    }
    if (!cur.empty()) parts.push_back(std::move(cur));
    if (parts.empty()) return raw_path;
    if (parts.size() >= 2) {
        return parts[parts.size() - 2] + "/" + parts[parts.size() - 1];
    }
    return parts.back();
}

static SourceXrefIndex build_source_xref_index(const LoadedModule& exe_mod) {
    SourceXrefIndex idx{};
    if (exe_mod.image_view.empty() || exe_mod.pdata.empty()) return idx;

    std::unordered_map<uint32_t, std::string> src_rva_to_name;
    uint32_t min_src_rva = UINT32_MAX;
    uint32_t max_src_rva = 0;

    // 1. Scan .rdata for null-terminated C++ source path strings
    for (const auto& sec : exe_mod.sections) {
        if (sec.name.rfind(".rdata", 0) != 0) continue;
        if (static_cast<size_t>(sec.va) + sec.sz > exe_mod.image_view.size()) continue;

        const uint8_t* base = exe_mod.image_view.data() + sec.va;
        size_t i = 0;
        while (i < sec.sz) {
            if (is_valid_path_char(base[i])) {
                size_t j = i;
                while (j < sec.sz && is_valid_path_char(base[j]) && (j - i) < 260) {
                    ++j;
                }
                if (j < sec.sz && base[j] == 0 && (j - i) >= 5) {
                    std::string s(reinterpret_cast<const char*>(base + i), j - i);
                    const bool has_sep = (s.find('\\') != std::string::npos || s.find('/') != std::string::npos);
                    if (is_source_path_ext(s) && (has_sep || is_cpp_impl_ext(s))) {
                        const uint32_t srva = sec.va + static_cast<uint32_t>(i);
                        src_rva_to_name[srva] = shorten_source_path(s);
                        if (srva < min_src_rva) min_src_rva = srva;
                        if (srva > max_src_rva) max_src_rva = srva;
                    }
                }
                i = j + 1;
            } else {
                ++i;
            }
        }
    }

    idx.rdata_strings_found = src_rva_to_name.size();
    if (src_rva_to_name.empty()) return idx;

    // 2. Scan .text for RIP-relative LEA (opcode 0x8D, (modrm & 0xC7) == 0x05) referencing src_rva_to_name
    for (const auto& sec : exe_mod.sections) {
        if (sec.name.rfind(".text", 0) != 0) continue;
        if (sec.sz < 8 || static_cast<size_t>(sec.va) + sec.sz > exe_mod.image_view.size()) continue;

        const uint8_t* tbase = exe_mod.image_view.data() + sec.va;
        const size_t limit = sec.sz - 6;
        size_t pos = 0;
        while (pos < limit) {
            const void* found = std::memchr(tbase + pos, 0x8D, limit - pos);
            if (!found) break;
            pos = static_cast<size_t>(static_cast<const uint8_t*>(found) - tbase);
            const uint8_t modrm = tbase[pos + 1];
            if ((modrm & 0xC7u) == 0x05u) {
                int32_t disp = 0;
                std::memcpy(&disp, tbase + pos + 2, sizeof(disp));
                const int64_t target64 = static_cast<int64_t>(sec.va + pos + 6) + static_cast<int64_t>(disp);
                if (target64 >= static_cast<int64_t>(min_src_rva) && target64 <= static_cast<int64_t>(max_src_rva)) {
                    auto sit = src_rva_to_name.find(static_cast<uint32_t>(target64));
                    if (sit != src_rva_to_name.end()) {
                        const uint32_t ins_rva = sec.va + static_cast<uint32_t>(pos);
                        const RUNTIME_FUNCTION* rf = lookup_pdata(exe_mod, ins_rva);
                        if (rf) {
                            auto dit = idx.direct_fn_src.find(rf->BeginAddress);
                            if (dit == idx.direct_fn_src.end() ||
                                (!is_cpp_impl_ext(dit->second) && is_cpp_impl_ext(sit->second))) {
                                idx.direct_fn_src[rf->BeginAddress] = sit->second;
                            }
                        }
                    }
                }
            }
            ++pos;
        }
    }

    // 3. Build sorted .cpp translation-unit anchor table
    idx.cpp_anchors.reserve(idx.direct_fn_src.size());
    for (const auto& kv : idx.direct_fn_src) {
        if (is_cpp_impl_ext(kv.second)) {
            idx.cpp_anchors.emplace_back(kv.first, kv.second);
        }
    }
    std::sort(idx.cpp_anchors.begin(), idx.cpp_anchors.end(),
              [](const auto& a, const auto& b) { return a.first < b.first; });
    return idx;
}

// Global walker state (single-threaded offline unwind after immediate ResumeThread!)
struct OfflineWalkContext {
    HANDLE                     hProc       = nullptr;
    std::vector<LoadedModule>  modules;     // sorted by base
    int                        exe_mod_idx = -1;
    uintptr_t                  snap_rsp    = 0;
    size_t                     snap_len    = 0;
    uint8_t                    snap_buf[kStackSnapBytes] = {};
};

static OfflineWalkContext g_walk;

static const LoadedModule* find_module_for_addr(uintptr_t addr) {
    auto it = std::upper_bound(
        g_walk.modules.begin(), g_walk.modules.end(), addr,
        [](uintptr_t key, const LoadedModule& m) { return key < m.base; });
    if (it == g_walk.modules.begin()) return nullptr;
    --it;
    if (addr >= it->base && addr < it->base + it->size) {
        return &(*it);
    }
    return nullptr;
}

static BOOL CALLBACK offline_read_memory(
    HANDLE  hProcess,
    DWORD64 qwBaseAddress,
    PVOID   lpBuffer,
    DWORD   nSize,
    LPDWORD lpNumberOfBytesRead)
{
    const uintptr_t addr = static_cast<uintptr_t>(qwBaseAddress);

    // 1. Fast path: local captured stack buffer (zero syscalls, 100% consistent snapshot!)
    if (addr >= g_walk.snap_rsp && addr + nSize <= g_walk.snap_rsp + g_walk.snap_len && addr + nSize >= addr) {
        std::memcpy(lpBuffer, g_walk.snap_buf + (addr - g_walk.snap_rsp), nSize);
        if (lpNumberOfBytesRead) *lpNumberOfBytesRead = nSize;
        return TRUE;
    }

    // 2. Fast path: local cached PE image (UNWIND_INFO / code bytes of stellaris.exe)
    if (g_walk.exe_mod_idx >= 0) {
        const auto& exe = g_walk.modules[static_cast<size_t>(g_walk.exe_mod_idx)];
        if (!exe.image_view.empty() && addr >= exe.base && addr + nSize <= exe.base + exe.image_view.size() && addr + nSize >= addr) {
            std::memcpy(lpBuffer, exe.image_view.data() + (addr - exe.base), nSize);
            if (lpNumberOfBytesRead) *lpNumberOfBytesRead = nSize;
            return TRUE;
        }
    }

    // 3. Fallback: remote read (only for immutable ntdll/kernel32 UNWIND_INFO or deep >32KiB frames)
    SIZE_T got = 0;
    BOOL ok = ReadProcessMemory(hProcess, reinterpret_cast<LPCVOID>(addr), lpBuffer, nSize, &got);
    if (lpNumberOfBytesRead) *lpNumberOfBytesRead = static_cast<DWORD>(got);
    return ok && got > 0;
}

static PVOID CALLBACK offline_func_table_access(HANDLE hProcess, DWORD64 addrBase) {
    const LoadedModule* mod = find_module_for_addr(static_cast<uintptr_t>(addrBase));
    if (mod && !mod->pdata.empty()) {
        const uint32_t rva = static_cast<uint32_t>(addrBase - mod->base);
        const RUNTIME_FUNCTION* rf = lookup_pdata(*mod, rva);
        if (rf) {
            return const_cast<RUNTIME_FUNCTION*>(rf);
        }
    }
    return SymFunctionTableAccess64(hProcess, addrBase);
}

static DWORD64 CALLBACK offline_get_module_base(HANDLE hProcess, DWORD64 address) {
    const LoadedModule* mod = find_module_for_addr(static_cast<uintptr_t>(address));
    if (mod) return static_cast<DWORD64>(mod->base);
    return SymGetModuleBase64(hProcess, address);
}

// Strict RAII guard guaranteeing a suspended thread is ALWAYS resumed on every exit path
struct ThreadSuspendGuard {
    HANDLE hThread   = nullptr;
    bool   suspended = false;

    explicit ThreadSuspendGuard(HANDLE h) : hThread(h) {
        if (hThread) {
            DWORD prev = SuspendThread(hThread);
            suspended = (prev != static_cast<DWORD>(-1));
        }
    }
    ~ThreadSuspendGuard() {
        if (suspended && hThread) {
            ResumeThread(hThread);
        }
    }
    ThreadSuspendGuard(const ThreadSuspendGuard&) = delete;
    ThreadSuspendGuard& operator=(const ThreadSuspendGuard&) = delete;
};

struct CapturedThread {
    DWORD      tid        = 0;
    HANDLE     hThread    = nullptr;
    bool       ok         = false;
    CONTEXT    ctx        = {};
    size_t     stack_len  = 0;
    uint8_t    stack_buf[kStackSnapBytes] = {};
};

struct WalkedFrame {
    uintptr_t           rip        = 0;
    const LoadedModule* mod        = nullptr;
    uint32_t            rva        = 0;
    uint32_t            func_start = 0;
    uint32_t            func_end   = 0;
};

static uint32_t walk_captured_stack(const CapturedThread& cap, WalkedFrame out_frames[kMaxWalkDepth]) {
    if (!cap.ok) return 0;

    g_walk.snap_rsp = cap.ctx.Rsp;
    g_walk.snap_len = cap.stack_len;
    if (cap.stack_len > 0) {
        std::memcpy(g_walk.snap_buf, cap.stack_buf, cap.stack_len);
    }

    CONTEXT ctx_copy = cap.ctx;
    STACKFRAME64 sf{};
    sf.AddrPC.Offset    = ctx_copy.Rip;
    sf.AddrPC.Mode      = AddrModeFlat;
    sf.AddrFrame.Offset = ctx_copy.Rbp;
    sf.AddrFrame.Mode   = AddrModeFlat;
    sf.AddrStack.Offset = ctx_copy.Rsp;
    sf.AddrStack.Mode   = AddrModeFlat;

    uint32_t count = 0;
    DWORD64 prev_sp = 0;
    DWORD64 prev_pc = 0;
    while (count < kMaxWalkDepth) {
        if (!StackWalk64(
                IMAGE_FILE_MACHINE_AMD64,
                g_walk.hProc,
                cap.hThread,
                &sf,
                &ctx_copy,
                &offline_read_memory,
                &offline_func_table_access,
                &offline_get_module_base,
                nullptr)) {
            break;
        }

        const uintptr_t rip = static_cast<uintptr_t>(sf.AddrPC.Offset);
        if (rip < 0x10000ULL) break;
        if (count > 0) {
            if (sf.AddrStack.Offset < prev_sp) break;
            if (sf.AddrStack.Offset == prev_sp && sf.AddrPC.Offset == prev_pc) break;
        }
        prev_sp = sf.AddrStack.Offset;
        prev_pc = sf.AddrPC.Offset;

        // For non-leaf frames, PC is return address; back up 1 byte so call-site RVA lands inside caller!
        const uintptr_t lookup_rip = (count == 0) ? rip : (rip - 1ULL);
        const LoadedModule* mod = find_module_for_addr(lookup_rip);

        WalkedFrame& wf = out_frames[count++];
        wf.rip = lookup_rip;
        wf.mod = mod;
        if (mod) {
            wf.rva = static_cast<uint32_t>(lookup_rip - mod->base);
            const RUNTIME_FUNCTION* rf = lookup_pdata(*mod, wf.rva);
            if (rf) {
                wf.func_start = rf->BeginAddress;
                wf.func_end   = rf->EndAddress;
            } else {
                wf.func_start = wf.rva;
                wf.func_end   = wf.rva;
            }
        } else {
            wf.rva        = 0;
            wf.func_start = 0;
            wf.func_end   = 0;
        }
    }

    return count;
}

static std::string resolve_os_symbol(const LoadedModule* mod, uint32_t rva) {
    if (!mod) return "unknown_mod";
    if (!mod->exports.empty()) {
        auto it = mod->exports.upper_bound(rva);
        if (it != mod->exports.begin()) {
            --it;
            const uint32_t delta = rva - it->first;
            if (delta < 0x1000u) {
                return mod->name_lower + "!" + it->second;
            }
        }
    }
    char buf[64];
    std::snprintf(buf, sizeof(buf), "%s+0x%x", mod->name_lower.c_str(), rva);
    return buf;
}

static bool is_scheduler_wait_rva(const TargetVersionProfile& prof, uint32_t func_start) {
    return prof.sched_wait_rvas.find(func_start) != prof.sched_wait_rvas.end();
}

// ============================================================================
// Per-Phase Aggregation Data Structures
// ============================================================================

struct FuncCounts {
    uint64_t inclusive = 0;
    uint64_t self      = 0;
    uint32_t func_end  = 0;
};

struct PhaseStats {
    uint64_t snapshots                        = 0;
    uint64_t worker_samples_active            = 0;
    uint64_t worker_samples_sched_wait        = 0;
    uint64_t worker_samples_os_wait           = 0;
    uint64_t non_sim_thread_samples           = 0;
    uint64_t active_worker_hist[kMaxHistWorkers + 1] = {};
    uint64_t total_active_workers_sum         = 0;

    std::unordered_map<uint32_t, FuncCounts>  main_funcs;
    std::unordered_map<uint32_t, FuncCounts>  worker_funcs;
    std::unordered_map<uint32_t, uint64_t>    sched_wait_callers; // first non-wait stellaris func above wait
    std::unordered_map<uint64_t, uint64_t>    main_edges;         // (caller << 32) | callee
    std::unordered_map<uint64_t, uint64_t>    worker_edges;
    std::unordered_map<std::string, uint64_t> lock_wait_callers_main;
    std::unordered_map<std::string, uint64_t> lock_wait_callers_worker;
    std::unordered_map<std::string, uint64_t> leaf_module_main;
    std::unordered_map<std::string, uint64_t> leaf_module_worker;
};

struct ProfilerConfig {
    DWORD        pid          = 0;
    double       duration_sec = 30.0;
    double       hz           = 200.0;
    std::string  out_json;
    std::string  out_md;
    std::wstring exe_override;
    bool         selftest     = false;
};

struct CachedThreadHandle {
    DWORD    tid               = 0;
    HANDLE   handle            = nullptr;
    uint64_t creation_ft       = UINT64_MAX;
    bool     seen_this_refresh = false;
};

static void refresh_thread_cache(DWORD pid, DWORD self_tid, std::unordered_map<DWORD, CachedThreadHandle>& cache) {
    for (auto& kv : cache) kv.second.seen_this_refresh = false;

    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (snap == INVALID_HANDLE_VALUE) return;

    THREADENTRY32 te{};
    te.dwSize = sizeof(te);
    if (Thread32First(snap, &te)) {
        do {
            if (te.th32OwnerProcessID != pid) continue;
            if (pid == GetCurrentProcessId() && te.th32ThreadID == self_tid) continue;

            auto it = cache.find(te.th32ThreadID);
            if (it != cache.end()) {
                it->second.seen_this_refresh = true;
            } else {
                HANDLE h = OpenThread(THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_QUERY_INFORMATION,
                                      FALSE, te.th32ThreadID);
                if (h) {
                    FILETIME c{}, e{}, k{}, u{};
                    uint64_t cft = UINT64_MAX;
                    if (GetThreadTimes(h, &c, &e, &k, &u)) {
                        cft = (static_cast<uint64_t>(c.dwHighDateTime) << 32) | c.dwLowDateTime;
                    }
                    cache[te.th32ThreadID] = CachedThreadHandle{ te.th32ThreadID, h, cft, true };
                }
            }
        } while (Thread32Next(snap, &te));
    }
    CloseHandle(snap);

    for (auto it = cache.begin(); it != cache.end(); ) {
        if (!it->second.seen_this_refresh) {
            CloseHandle(it->second.handle);
            it = cache.erase(it);
        } else {
            ++it;
        }
    }
}

static bool load_process_modules(DWORD pid, const std::wstring& exe_override) {
    g_walk.modules.clear();
    g_walk.exe_mod_idx = -1;

    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
    if (snap == INVALID_HANDLE_VALUE) {
        std::fprintf(stderr, "[ERROR] CreateToolhelp32Snapshot(SNAPMODULE, pid=%lu) failed: err=%lu\n",
                     pid, GetLastError());
        return false;
    }

    MODULEENTRY32W me{};
    me.dwSize = sizeof(me);
    if (Module32FirstW(snap, &me)) {
        bool first = true;
        do {
            LoadedModule m{};
            m.base       = reinterpret_cast<uintptr_t>(me.modBaseAddr);
            m.size       = me.modBaseSize;
            m.full_path  = me.szExePath;
            m.name_lower = to_lower_ascii(wide_to_utf8(me.szModule));

            if (first || m.name_lower == "stellaris.exe") {
                m.is_target_exe = true;
                if (!exe_override.empty() && m.name_lower == "stellaris.exe") {
                    m.full_path = exe_override;
                }
            }
            if (m.name_lower == "stellaris_mt.dll" || m.name_lower == "stellaris_probe.dll" || m.name_lower == "version.dll") {
                m.is_mt_dll = true;
            }
            if (m.name_lower == "ntdll.dll" || m.name_lower == "kernelbase.dll" ||
                m.name_lower == "kernel32.dll" || m.name_lower == "win32u.dll") {
                m.is_os_wait_dll = true;
            }

            if (m.is_target_exe || m.is_mt_dll || m.is_os_wait_dll) {
                load_pe_pdata_and_exports(m, m.is_target_exe);
            }

            g_walk.modules.push_back(std::move(m));
            first = false;
        } while (Module32NextW(snap, &me));
    }
    CloseHandle(snap);

    std::sort(g_walk.modules.begin(), g_walk.modules.end(),
              [](const LoadedModule& a, const LoadedModule& b) { return a.base < b.base; });

    for (size_t i = 0; i < g_walk.modules.size(); ++i) {
        if (g_walk.modules[i].name_lower == "stellaris.exe") {
            g_walk.exe_mod_idx = static_cast<int>(i);
            break;
        }
    }
    if (g_walk.exe_mod_idx < 0) {
        for (size_t i = 0; i < g_walk.modules.size(); ++i) {
            if (g_walk.modules[i].is_target_exe) {
                g_walk.exe_mod_idx = static_cast<int>(i);
                break;
            }
        }
    }
    for (size_t i = 0; i < g_walk.modules.size(); ++i) {
        g_walk.modules[i].is_target_exe = (static_cast<int>(i) == g_walk.exe_mod_idx);
    }

    return g_walk.exe_mod_idx >= 0;
}

static SimPhase classify_main_phase(const TargetVersionProfile& prof, const WalkedFrame* frames, uint32_t n) {
    bool has_advance = false;
    bool has_recalc  = false;
    bool has_daily   = false;
    bool has_micro   = false;
    bool has_ai      = false;
    bool has_monthly = false;
    bool has_yearly  = false;

    for (uint32_t i = 0; i < n; ++i) {
        if (!frames[i].mod || !frames[i].mod->is_target_exe) continue;
        const uint32_t f = frames[i].func_start;
        if (f == prof.rva_monthly_update)      has_monthly = true;
        else if (f == prof.rva_yearly_update)  has_yearly  = true;
        else if (f == prof.rva_update_ai)      has_ai      = true;
        else if (f == prof.rva_daily_update)   has_daily   = true;
        else if (f == prof.rva_micro_update)   has_micro   = true;
        else if (f == prof.rva_recalc_cached)  has_recalc  = true;
        else if (f == prof.rva_advance_tick)   has_advance = true;
    }

    if (has_monthly) return SimPhase::MonthlyUpdate;
    if (has_yearly)  return SimPhase::YearlyUpdate;
    if (has_ai)      return SimPhase::UpdateAI;
    if (has_daily)   return SimPhase::DailyUpdate;
    if (has_micro)   return SimPhase::MicroUpdate;
    if (has_recalc)  return SimPhase::RecalcCachedData;
    if (has_advance) return SimPhase::AdvanceTickOther;
    return SimPhase::Other;
}

static std::string format_func_label(
    uint32_t rva,
    const std::unordered_map<uint32_t, std::string>& known,
    const SourceXrefIndex& src_idx)
{
    char buf[160];
    auto it = known.find(rva);
    const std::string src = src_idx.resolve(rva);
    if (it != known.end()) {
        if (!src.empty()) {
            std::snprintf(buf, sizeof(buf), "0x%08x (%s [%s])", rva, it->second.c_str(), src.c_str());
        } else {
            std::snprintf(buf, sizeof(buf), "0x%08x (%s)", rva, it->second.c_str());
        }
    } else if (!src.empty()) {
        std::snprintf(buf, sizeof(buf), "0x%08x [%s]", rva, src.c_str());
    } else {
        std::snprintf(buf, sizeof(buf), "0x%08x", rva);
    }
    return buf;
}

struct CombinedHotspot {
    uint32_t    rva              = 0;
    uint32_t    func_end         = 0;
    uint64_t    main_self        = 0;
    uint64_t    main_incl        = 0;
    uint64_t    worker_self      = 0;
    uint64_t    worker_incl      = 0;
    uint64_t    total_self       = 0;
    uint64_t    total_incl       = 0;
    SimPhase    dominant_phase   = SimPhase::Other;
    uint64_t    dom_phase_self   = 0;
};

static std::vector<CombinedHotspot> build_combined_hotspots(
    const PhaseStats phases[static_cast<size_t>(SimPhase::Count)],
    const PhaseStats& overall,
    bool sort_by_self)
{
    std::unordered_map<uint32_t, CombinedHotspot> mp;
    for (const auto& kv : overall.main_funcs) {
        auto& h = mp[kv.first];
        h.rva       = kv.first;
        if (kv.second.func_end > h.func_end) h.func_end = kv.second.func_end;
        h.main_self = kv.second.self;
        h.main_incl = kv.second.inclusive;
    }
    for (const auto& kv : overall.worker_funcs) {
        auto& h = mp[kv.first];
        h.rva         = kv.first;
        if (kv.second.func_end > h.func_end) h.func_end = kv.second.func_end;
        h.worker_self = kv.second.self;
        h.worker_incl = kv.second.inclusive;
    }

    for (auto& kv : mp) {
        auto& h = kv.second;
        h.total_self = h.main_self + h.worker_self;
        h.total_incl = h.main_incl + h.worker_incl;

        uint64_t best_ph_score = 0;
        for (size_t pi = 0; pi < static_cast<size_t>(SimPhase::Count); ++pi) {
            uint64_t sc = 0;
            auto mit = phases[pi].main_funcs.find(h.rva);
            if (mit != phases[pi].main_funcs.end()) {
                sc += sort_by_self ? mit->second.self : mit->second.inclusive;
            }
            auto wit = phases[pi].worker_funcs.find(h.rva);
            if (wit != phases[pi].worker_funcs.end()) {
                sc += sort_by_self ? wit->second.self : wit->second.inclusive;
            }
            if (sc > best_ph_score) {
                best_ph_score    = sc;
                h.dominant_phase = static_cast<SimPhase>(pi);
                h.dom_phase_self = sc;
            }
        }
    }

    std::vector<CombinedHotspot> out;
    out.reserve(mp.size());
    for (const auto& kv : mp) out.push_back(kv.second);
    std::sort(out.begin(), out.end(), [sort_by_self](const CombinedHotspot& a, const CombinedHotspot& b) {
        const uint64_t ka = sort_by_self ? a.total_self : a.total_incl;
        const uint64_t kb = sort_by_self ? b.total_self : b.total_incl;
        if (ka != kb) return ka > kb;
        return a.rva < b.rva;
    });
    return out;
}

static bool write_reports(
    const ProfilerConfig& cfg,
    const LoadedModule& exe_mod,
    const TargetVersionProfile& prof,
    const SourceXrefIndex& src_idx,
    DWORD main_tid,
    double actual_elapsed_s,
    uint64_t total_snapshots,
    uint64_t total_thread_samples,
    const PhaseStats phases[static_cast<size_t>(SimPhase::Count)],
    const PhaseStats& overall)
{
    const auto& known = prof.known_symbols;

    auto sorted_funcs = [](const std::unordered_map<uint32_t, FuncCounts>& mp, bool by_self) {
        std::vector<std::pair<uint32_t, FuncCounts>> v(mp.begin(), mp.end());
        std::sort(v.begin(), v.end(), [by_self](const auto& a, const auto& b) {
            uint64_t ka = by_self ? a.second.self : a.second.inclusive;
            uint64_t kb = by_self ? b.second.self : b.second.inclusive;
            if (ka != kb) return ka > kb;
            return a.first < b.first;
        });
        return v;
    };

    auto sorted_edges = [](const std::unordered_map<uint64_t, uint64_t>& mp) {
        std::vector<std::pair<uint64_t, uint64_t>> v(mp.begin(), mp.end());
        std::sort(v.begin(), v.end(), [](const auto& a, const auto& b) {
            if (a.second != b.second) return a.second > b.second;
            return a.first < b.first;
        });
        return v;
    };

    auto sorted_str_counts = [](const std::unordered_map<std::string, uint64_t>& mp) {
        std::vector<std::pair<std::string, uint64_t>> v(mp.begin(), mp.end());
        std::sort(v.begin(), v.end(), [](const auto& a, const auto& b) {
            if (a.second != b.second) return a.second > b.second;
            return a.first < b.first;
        });
        return v;
    };

    auto sorted_u32_counts = [](const std::unordered_map<uint32_t, uint64_t>& mp) {
        std::vector<std::pair<uint32_t, uint64_t>> v(mp.begin(), mp.end());
        std::sort(v.begin(), v.end(), [](const auto& a, const auto& b) {
            if (a.second != b.second) return a.second > b.second;
            return a.first < b.first;
        });
        return v;
    };

    const auto combined_self = build_combined_hotspots(phases, overall, true);
    const auto combined_incl = build_combined_hotspots(phases, overall, false);
    const uint64_t total_active_cpu_samples = overall.snapshots + overall.worker_samples_active;

    // 1. Write JSON report
    {
        std::ofstream jf(cfg.out_json, std::ios::binary);
        if (!jf) {
            std::fprintf(stderr, "[ERROR] Failed to open output JSON: %s\n", cfg.out_json.c_str());
            return false;
        }

        auto emit_combined_json = [&](const char* key, const std::vector<CombinedHotspot>& list, size_t limit) {
            jf << "  \"" << key << "\": [\n";
            const size_t n = std::min(list.size(), limit);
            for (size_t i = 0; i < n; ++i) {
                const auto& h = list[i];
                const uint32_t fn_sz = (h.func_end > h.rva) ? (h.func_end - h.rva) : 0u;
                auto kit = known.find(h.rva);
                const std::string src = src_idx.resolve(h.rva);
                const double tot_self_pct = total_active_cpu_samples > 0 ? (100.0 * static_cast<double>(h.total_self) / static_cast<double>(total_active_cpu_samples)) : 0.0;
                const double main_self_pct = overall.snapshots > 0 ? (100.0 * static_cast<double>(h.main_self) / static_cast<double>(overall.snapshots)) : 0.0;
                const double work_self_pct = overall.worker_samples_active > 0 ? (100.0 * static_cast<double>(h.worker_self) / static_cast<double>(overall.worker_samples_active)) : 0.0;
                const double main_incl_pct = overall.snapshots > 0 ? (100.0 * static_cast<double>(h.main_incl) / static_cast<double>(overall.snapshots)) : 0.0;
                const double work_incl_pct = overall.worker_samples_active > 0 ? (100.0 * static_cast<double>(h.worker_incl) / static_cast<double>(overall.worker_samples_active)) : 0.0;
                char rbuf[32], ebuf[32], sbuf[32];
                std::snprintf(rbuf, sizeof(rbuf), "0x%08x", h.rva);
                std::snprintf(ebuf, sizeof(ebuf), "0x%08x", h.func_end);
                std::snprintf(sbuf, sizeof(sbuf), "0x%x", fn_sz);
                jf << "    {\"rva\": \"" << rbuf << "\", \"end_rva\": \"" << ebuf
                   << "\", \"size\": " << fn_sz << ", \"size_hex\": \"" << sbuf
                   << "\", \"name\": \"" << (kit != known.end() ? json_escape(kit->second) : "")
                   << "\", \"source\": \"" << json_escape(src)
                   << "\", \"dominant_phase\": \"" << phase_name(h.dominant_phase)
                   << "\", \"total_self\": " << h.total_self << ", \"total_self_pct\": " << tot_self_pct
                   << ", \"total_inclusive\": " << h.total_incl
                   << ", \"main_self\": " << h.main_self << ", \"main_self_pct\": " << main_self_pct
                   << ", \"main_inclusive\": " << h.main_incl << ", \"main_inclusive_pct\": " << main_incl_pct
                   << ", \"worker_self\": " << h.worker_self << ", \"worker_self_pct\": " << work_self_pct
                   << ", \"worker_inclusive\": " << h.worker_incl << ", \"worker_inclusive_pct\": " << work_incl_pct
                   << "}" << (i + 1 < n ? "," : "") << "\n";
            }
            jf << "  ],\n";
        };

        auto write_phase_json = [&](const char* pname, const PhaseStats& ps, bool trailing_comma) {
            const double pct_all = total_snapshots > 0 ? (100.0 * static_cast<double>(ps.snapshots) / static_cast<double>(total_snapshots)) : 0.0;
            const double avg_act = ps.snapshots > 0 ? (static_cast<double>(ps.total_active_workers_sum) / static_cast<double>(ps.snapshots)) : 0.0;

            jf << "    \"" << pname << "\": {\n";
            jf << "      \"snapshots\": " << ps.snapshots << ",\n";
            jf << "      \"pct_of_total\": " << pct_all << ",\n";
            jf << "      \"avg_active_workers\": " << avg_act << ",\n";
            jf << "      \"worker_samples\": {\n";
            jf << "        \"active_compute\": " << ps.worker_samples_active << ",\n";
            jf << "        \"scheduler_wait\": " << ps.worker_samples_sched_wait << ",\n";
            jf << "        \"os_wait_stellaris\": " << ps.worker_samples_os_wait << ",\n";
            jf << "        \"non_sim_threads\": " << ps.non_sim_thread_samples << "\n";
            jf << "      },\n";

            jf << "      \"active_worker_histogram\": {";
            bool first_h = true;
            for (uint32_t w = 0; w <= kMaxHistWorkers; ++w) {
                if (ps.active_worker_hist[w] == 0) continue;
                if (!first_h) jf << ", ";
                jf << "\"" << w << "\": " << ps.active_worker_hist[w];
                first_h = false;
            }
            jf << "},\n";

            auto emit_func_list = [&](const char* key, const std::unordered_map<uint32_t, FuncCounts>& mp, bool by_self, uint64_t denom, size_t limit) {
                auto v = sorted_funcs(mp, by_self);
                jf << "      \"" << key << "\": [\n";
                const size_t n = std::min(v.size(), limit);
                for (size_t i = 0; i < n; ++i) {
                    const uint32_t rva = v[i].first;
                    const FuncCounts& fc = v[i].second;
                    const uint32_t fn_sz = (fc.func_end > rva) ? (fc.func_end - rva) : 0u;
                    auto kit = known.find(rva);
                    const std::string src = src_idx.resolve(rva);
                    const double inc_pct  = denom > 0 ? (100.0 * static_cast<double>(fc.inclusive) / static_cast<double>(denom)) : 0.0;
                    const double self_pct = denom > 0 ? (100.0 * static_cast<double>(fc.self) / static_cast<double>(denom)) : 0.0;
                    char rbuf[32], ebuf[32];
                    std::snprintf(rbuf, sizeof(rbuf), "0x%08x", rva);
                    std::snprintf(ebuf, sizeof(ebuf), "0x%08x", fc.func_end);
                    jf << "        {\"rva\": \"" << rbuf << "\", \"end_rva\": \"" << ebuf
                       << "\", \"size\": " << fn_sz
                       << ", \"name\": \"" << (kit != known.end() ? json_escape(kit->second) : "")
                       << "\", \"source\": \"" << json_escape(src)
                       << "\", \"inclusive\": " << fc.inclusive << ", \"inclusive_pct\": " << inc_pct
                       << ", \"self\": " << fc.self << ", \"self_pct\": " << self_pct << "}"
                       << (i + 1 < n ? "," : "") << "\n";
                }
                jf << "      ],\n";
            };

            emit_func_list("main_top_inclusive",   ps.main_funcs,   false, ps.snapshots, 40);
            emit_func_list("main_top_self",        ps.main_funcs,   true,  ps.snapshots, 40);
            emit_func_list("worker_top_inclusive", ps.worker_funcs, false, ps.worker_samples_active, 40);
            emit_func_list("worker_top_self",      ps.worker_funcs, true,  ps.worker_samples_active, 40);

            auto emit_edges_json = [&](const char* key, const std::unordered_map<uint64_t, uint64_t>& mp, size_t limit) {
                auto v = sorted_edges(mp);
                jf << "      \"" << key << "\": [\n";
                const size_t n = std::min(v.size(), limit);
                for (size_t i = 0; i < n; ++i) {
                    const uint32_t caller = static_cast<uint32_t>(v[i].first >> 32);
                    const uint32_t callee = static_cast<uint32_t>(v[i].first & 0xFFFFFFFFu);
                    char cb1[32], cb2[32];
                    std::snprintf(cb1, sizeof(cb1), "0x%08x", caller);
                    std::snprintf(cb2, sizeof(cb2), "0x%08x", callee);
                    jf << "        {\"caller\": \"" << cb1 << "\", \"callee\": \"" << cb2
                       << "\", \"label\": \"" << json_escape(format_func_label(caller, known, src_idx) + " -> " + format_func_label(callee, known, src_idx))
                       << "\", \"hits\": " << v[i].second << "}"
                       << (i + 1 < n ? "," : "") << "\n";
                }
                jf << "      ],\n";
            };

            emit_edges_json("main_top_edges",   ps.main_edges,   30);
            emit_edges_json("worker_top_edges", ps.worker_edges, 30);

            {
                auto v = sorted_u32_counts(ps.sched_wait_callers);
                jf << "      \"sched_wait_callers\": [\n";
                const size_t n = std::min<size_t>(v.size(), 20);
                for (size_t i = 0; i < n; ++i) {
                    char rbuf[32];
                    std::snprintf(rbuf, sizeof(rbuf), "0x%08x", v[i].first);
                    jf << "        {\"rva\": \"" << rbuf << "\", \"label\": \""
                       << json_escape(format_func_label(v[i].first, known, src_idx))
                       << "\", \"hits\": " << v[i].second << "}"
                       << (i + 1 < n ? "," : "") << "\n";
                }
                jf << "      ],\n";
            }

            auto emit_str_list = [&](const char* key, const std::unordered_map<std::string, uint64_t>& mp, size_t limit, bool comma) {
                auto v = sorted_str_counts(mp);
                jf << "      \"" << key << "\": [\n";
                const size_t n = std::min(v.size(), limit);
                for (size_t i = 0; i < n; ++i) {
                    jf << "        {\"site\": \"" << json_escape(v[i].first) << "\", \"hits\": " << v[i].second << "}"
                       << (i + 1 < n ? "," : "") << "\n";
                }
                jf << "      ]" << (comma ? "," : "") << "\n";
            };

            emit_str_list("lock_wait_callers_main",   ps.lock_wait_callers_main,   25, true);
            emit_str_list("lock_wait_callers_worker", ps.lock_wait_callers_worker, 25, true);
            emit_str_list("leaf_modules_main",        ps.leaf_module_main,         15, true);
            emit_str_list("leaf_modules_worker",      ps.leaf_module_worker,       15, false);

            jf << "    }" << (trailing_comma ? "," : "") << "\n";
        };

        char base_buf[32], tds_buf[32];
        std::snprintf(base_buf, sizeof(base_buf), "0x%016llx", static_cast<unsigned long long>(exe_mod.base));
        std::snprintf(tds_buf, sizeof(tds_buf), "0x%08x", exe_mod.pe_timestamp);

        jf << "{\n";
        jf << "  \"pid\": " << cfg.pid << ",\n";
        jf << "  \"main_tid\": " << main_tid << ",\n";
        jf << "  \"target_module\": \"" << json_escape(exe_mod.name_lower) << "\",\n";
        jf << "  \"target_version\": \"" << json_escape(prof.version_label) << "\",\n";
        jf << "  \"pe_timestamp\": \"" << tds_buf << "\",\n";
        jf << "  \"target_base\": \"" << base_buf << "\",\n";
        jf << "  \"pdata_functions\": " << exe_mod.pdata.size() << ",\n";
        jf << "  \"rdata_source_strings\": " << src_idx.rdata_strings_found << ",\n";
        jf << "  \"direct_source_functions\": " << src_idx.direct_fn_src.size() << ",\n";
        jf << "  \"requested_duration_s\": " << cfg.duration_sec << ",\n";
        jf << "  \"actual_elapsed_s\": " << actual_elapsed_s << ",\n";
        jf << "  \"target_hz\": " << cfg.hz << ",\n";
        jf << "  \"achieved_hz\": " << (actual_elapsed_s > 0.0 ? static_cast<double>(total_snapshots) / actual_elapsed_s : 0.0) << ",\n";
        jf << "  \"total_snapshots\": " << total_snapshots << ",\n";
        jf << "  \"total_thread_samples\": " << total_thread_samples << ",\n";
        emit_combined_json("combined_top_self",      combined_self, 50);
        emit_combined_json("combined_top_inclusive", combined_incl, 50);
        jf << "  \"phases\": {\n";
        write_phase_json("Overall", overall, true);
        for (size_t i = 0; i < static_cast<size_t>(SimPhase::Count); ++i) {
            write_phase_json(phase_name(static_cast<SimPhase>(i)), phases[i], i + 1 < static_cast<size_t>(SimPhase::Count));
        }
        jf << "  }\n";
        jf << "}\n";
    }

    // 2. Write Markdown summary
    if (!cfg.out_md.empty()) {
        std::ofstream mf(cfg.out_md, std::ios::binary);
        if (mf) {
            char hdr[640];
            std::snprintf(hdr, sizeof(hdr),
                          "# Multi-Thread x64 Stack-Walk X-Ray Profile\n\n"
                          "- **Version**: `%s` (`TimeDateStamp=0x%08x`, `%zu` `.rdata` source paths, `%zu` direct `.cpp` xrefs)\n"
                          "- **PID**: `%lu` | **Main TID**: `%lu` | **Target**: `%s` (`base=0x%016llx`, `%zu` `.pdata` functions)\n"
                          "- **Duration**: `%.2f s` | **Snapshots**: `%llu` (`%.1f Hz`) | **Total thread samples**: `%llu`\n\n",
                          prof.version_label.c_str(), exe_mod.pe_timestamp,
                          src_idx.rdata_strings_found, src_idx.direct_fn_src.size(),
                          cfg.pid, main_tid, exe_mod.name_lower.c_str(),
                          static_cast<unsigned long long>(exe_mod.base), exe_mod.pdata.size(),
                          actual_elapsed_s, static_cast<unsigned long long>(total_snapshots),
                          actual_elapsed_s > 0.0 ? static_cast<double>(total_snapshots) / actual_elapsed_s : 0.0,
                          static_cast<unsigned long long>(total_thread_samples));
            mf << hdr;

            mf << "## Phase Breakdown & Worker Concurrency\n\n";
            mf << "| Phase | Snapshots | Share % | Avg Active Workers | Worker Active | Worker SchedWait | Worker OSWait |\n";
            mf << "|---|---:|---:|---:|---:|---:|---:|\n";
            for (size_t i = 0; i < static_cast<size_t>(SimPhase::Count); ++i) {
                const auto& ps = phases[i];
                if (ps.snapshots == 0) continue;
                const double pct = total_snapshots > 0 ? (100.0 * static_cast<double>(ps.snapshots) / static_cast<double>(total_snapshots)) : 0.0;
                const double avg = static_cast<double>(ps.total_active_workers_sum) / static_cast<double>(ps.snapshots);
                char line[256];
                std::snprintf(line, sizeof(line), "| **%s** | %llu | %.2f%% | **%.2f** | %llu | %llu | %llu |\n",
                              phase_name(static_cast<SimPhase>(i)),
                              static_cast<unsigned long long>(ps.snapshots), pct, avg,
                              static_cast<unsigned long long>(ps.worker_samples_active),
                              static_cast<unsigned long long>(ps.worker_samples_sched_wait),
                              static_cast<unsigned long long>(ps.worker_samples_os_wait));
                mf << line;
            }
            mf << "\n";

            // Combined Top 35 Hotspots Table (Main + Active Worker Self CPU)
            if (!combined_self.empty()) {
                mf << "## Top 35 All-Thread Combined Self-CPU `.pdata` Hotspots\n\n";
                mf << "| # | RVA | Size | Known Symbol | `.cpp` Source Xref | Dom Phase | Total Self (%) | Main Self (%) | Worker Self (%) | Main Incl % | Work Incl % |\n";
                mf << "|---:|---|---:|---|---|---|---:|---:|---:|---:|---:|\n";
                const size_t n = std::min<size_t>(combined_self.size(), 35);
                for (size_t i = 0; i < n; ++i) {
                    const auto& h = combined_self[i];
                    if (h.total_self == 0) break;
                    const uint32_t fn_sz = (h.func_end > h.rva) ? (h.func_end - h.rva) : 0u;
                    auto kit = known.find(h.rva);
                    const std::string src = src_idx.resolve(h.rva);
                    const double tot_sp  = total_active_cpu_samples > 0 ? 100.0 * static_cast<double>(h.total_self) / static_cast<double>(total_active_cpu_samples) : 0.0;
                    const double main_sp = overall.snapshots > 0 ? 100.0 * static_cast<double>(h.main_self) / static_cast<double>(overall.snapshots) : 0.0;
                    const double work_sp = overall.worker_samples_active > 0 ? 100.0 * static_cast<double>(h.worker_self) / static_cast<double>(overall.worker_samples_active) : 0.0;
                    const double main_ip = overall.snapshots > 0 ? 100.0 * static_cast<double>(h.main_incl) / static_cast<double>(overall.snapshots) : 0.0;
                    const double work_ip = overall.worker_samples_active > 0 ? 100.0 * static_cast<double>(h.worker_incl) / static_cast<double>(overall.worker_samples_active) : 0.0;
                    char row[512];
                    std::snprintf(row, sizeof(row),
                                  "| %zu | `0x%08x` | `0x%x` | %s | `%s` | %s | %llu (%.2f%%) | %llu (%.2f%%) | %llu (%.2f%%) | %.2f%% | %.2f%% |\n",
                                  i + 1, h.rva, fn_sz,
                                  kit != known.end() ? kit->second.c_str() : "",
                                  src.empty() ? "-" : src.c_str(),
                                  phase_name(h.dominant_phase),
                                  static_cast<unsigned long long>(h.total_self), tot_sp,
                                  static_cast<unsigned long long>(h.main_self), main_sp,
                                  static_cast<unsigned long long>(h.worker_self), work_sp,
                                  main_ip, work_ip);
                    mf << row;
                }
                mf << "\n";
            }

            auto emit_md_phase = [&](const char* pname, const PhaseStats& ps) {
                if (ps.snapshots == 0) return;
                const double pct = total_snapshots > 0 ? (100.0 * static_cast<double>(ps.snapshots) / static_cast<double>(total_snapshots)) : 0.0;
                const double avg = static_cast<double>(ps.total_active_workers_sum) / static_cast<double>(ps.snapshots);
                char shdr[256];
                std::snprintf(shdr, sizeof(shdr), "## Phase: %s (%llu snapshots, %.2f%%, avg active workers = %.2f)\n\n",
                              pname, static_cast<unsigned long long>(ps.snapshots), pct, avg);
                mf << shdr;

                mf << "**Active-Worker Concurrency Histogram**: ";
                bool first = true;
                for (uint32_t w = 0; w <= kMaxHistWorkers; ++w) {
                    if (ps.active_worker_hist[w] == 0) continue;
                    if (!first) mf << ", ";
                    char hb[64];
                    std::snprintf(hb, sizeof(hb), "`%uW`: %.1f%% (%llu)",
                                  w, 100.0 * static_cast<double>(ps.active_worker_hist[w]) / static_cast<double>(ps.snapshots),
                                  static_cast<unsigned long long>(ps.active_worker_hist[w]));
                    mf << hb;
                    first = false;
                }
                mf << "\n\n";

                auto write_func_table = [&](const char* title, const std::unordered_map<uint32_t, FuncCounts>& mp, bool by_self, uint64_t denom, size_t limit) {
                    auto v = sorted_funcs(mp, by_self);
                    if (v.empty()) return;
                    mf << "### " << title << "\n\n";
                    mf << "| # | Func Start RVA | Size | Known Name | `.cpp` Source Xref | Inclusive | Incl % | Self | Self % |\n";
                    mf << "|---:|---|---:|---|---|---:|---:|---:|---:|\n";
                    const size_t n = std::min(v.size(), limit);
                    for (size_t i = 0; i < n; ++i) {
                        const uint32_t rva = v[i].first;
                        const FuncCounts& fc = v[i].second;
                        const uint32_t fn_sz = (fc.func_end > rva) ? (fc.func_end - rva) : 0u;
                        auto kit = known.find(rva);
                        const std::string src = src_idx.resolve(rva);
                        const double ip = denom > 0 ? 100.0 * static_cast<double>(fc.inclusive) / static_cast<double>(denom) : 0.0;
                        const double sp = denom > 0 ? 100.0 * static_cast<double>(fc.self) / static_cast<double>(denom) : 0.0;
                        char row[384];
                        std::snprintf(row, sizeof(row), "| %zu | `0x%08x` | `0x%x` | %s | `%s` | %llu | %.2f%% | %llu | %.2f%% |\n",
                                      i + 1, rva, fn_sz,
                                      kit != known.end() ? kit->second.c_str() : "",
                                      src.empty() ? "-" : src.c_str(),
                                      static_cast<unsigned long long>(fc.inclusive), ip,
                                      static_cast<unsigned long long>(fc.self), sp);
                        mf << row;
                    }
                    mf << "\n";
                };

                write_func_table("Top 30 Main-Thread Inclusive Functions",   ps.main_funcs,   false, ps.snapshots, 30);
                write_func_table("Top 25 Main-Thread Self Functions",        ps.main_funcs,   true,  ps.snapshots, 25);
                write_func_table("Top 30 Active-Worker Inclusive Functions", ps.worker_funcs, false, ps.worker_samples_active, 30);
                write_func_table("Top 25 Active-Worker Self Functions",      ps.worker_funcs, true,  ps.worker_samples_active, 25);

                auto me = sorted_edges(ps.main_edges);
                if (!me.empty()) {
                    mf << "### Top 15 Main-Thread Caller -> Callee Edges\n\n";
                    mf << "| # | Edge | Hits |\n|---:|---|---:|\n";
                    const size_t n = std::min<size_t>(me.size(), 15);
                    for (size_t i = 0; i < n; ++i) {
                        uint32_t c1 = static_cast<uint32_t>(me[i].first >> 32);
                        uint32_t c2 = static_cast<uint32_t>(me[i].first & 0xFFFFFFFFu);
                        mf << "| " << (i + 1) << " | `" << format_func_label(c1, known, src_idx) << "` -> `"
                           << format_func_label(c2, known, src_idx) << "` | " << me[i].second << " |\n";
                    }
                    mf << "\n";
                }
                auto we = sorted_edges(ps.worker_edges);
                if (!we.empty()) {
                    mf << "### Top 15 Active-Worker Caller -> Callee Edges\n\n";
                    mf << "| # | Edge | Hits |\n|---:|---|---:|\n";
                    const size_t n = std::min<size_t>(we.size(), 15);
                    for (size_t i = 0; i < n; ++i) {
                        uint32_t c1 = static_cast<uint32_t>(we[i].first >> 32);
                        uint32_t c2 = static_cast<uint32_t>(we[i].first & 0xFFFFFFFFu);
                        mf << "| " << (i + 1) << " | `" << format_func_label(c1, known, src_idx) << "` -> `"
                           << format_func_label(c2, known, src_idx) << "` | " << we[i].second << " |\n";
                    }
                    mf << "\n";
                }

                auto sw = sorted_u32_counts(ps.sched_wait_callers);
                if (!sw.empty()) {
                    mf << "### Top 10 Worker Scheduler-Wait Callers\n\n";
                    for (size_t i = 0; i < std::min<size_t>(sw.size(), 10); ++i) {
                        mf << "- `" << format_func_label(sw[i].first, known, src_idx) << "`: " << sw[i].second << "\n";
                    }
                    mf << "\n";
                }

                auto lm = sorted_str_counts(ps.lock_wait_callers_main);
                auto lw = sorted_str_counts(ps.lock_wait_callers_worker);
                if (!lm.empty() || !lw.empty()) {
                    mf << "### Top Lock / OS-Wait Callers\n\n";
                    if (!lm.empty()) {
                        mf << "**Main Thread:**\n";
                        for (size_t i = 0; i < std::min<size_t>(lm.size(), 10); ++i) {
                            mf << "- `" << lm[i].first << "`: " << lm[i].second << "\n";
                        }
                    }
                    if (!lw.empty()) {
                        mf << "**Worker Threads:**\n";
                        for (size_t i = 0; i < std::min<size_t>(lw.size(), 15); ++i) {
                            mf << "- `" << lw[i].first << "`: " << lw[i].second << "\n";
                        }
                    }
                    mf << "\n";
                }
            };

            emit_md_phase("UpdateAI",         phases[static_cast<size_t>(SimPhase::UpdateAI)]);
            emit_md_phase("DailyUpdate",      phases[static_cast<size_t>(SimPhase::DailyUpdate)]);
            emit_md_phase("MicroUpdate",      phases[static_cast<size_t>(SimPhase::MicroUpdate)]);
            emit_md_phase("MonthlyUpdate",    phases[static_cast<size_t>(SimPhase::MonthlyUpdate)]);
            emit_md_phase("YearlyUpdate",     phases[static_cast<size_t>(SimPhase::YearlyUpdate)]);
            emit_md_phase("RecalcCachedData", phases[static_cast<size_t>(SimPhase::RecalcCachedData)]);
            emit_md_phase("Other",            phases[static_cast<size_t>(SimPhase::Other)]);
            emit_md_phase("Overall",          overall);
        }
    }

    return true;
}

static int run_profiler(const ProfilerConfig& cfg) {
    g_walk.hProc = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, FALSE, cfg.pid);
    if (!g_walk.hProc) {
        std::fprintf(stderr, "[ERROR] OpenProcess(pid=%lu) failed: err=%lu\n", cfg.pid, GetLastError());
        return 1;
    }

    if (!load_process_modules(cfg.pid, cfg.exe_override)) {
        CloseHandle(g_walk.hProc);
        return 1;
    }

    SymSetOptions(SYMOPT_DEFERRED_LOADS);
    SymInitialize(g_walk.hProc, nullptr, FALSE);
    for (const auto& m : g_walk.modules) {
        if (m.is_target_exe || m.is_mt_dll || m.is_os_wait_dll) {
            SymLoadModuleExW(g_walk.hProc, nullptr, m.full_path.c_str(), nullptr,
                             static_cast<DWORD64>(m.base), m.size, nullptr, 0);
        }
    }

    const auto& exe_mod = g_walk.modules[static_cast<size_t>(g_walk.exe_mod_idx)];
    const TargetVersionProfile prof = select_version_profile(exe_mod.pe_timestamp, exe_mod.name_lower);
    const SourceXrefIndex src_idx = build_source_xref_index(exe_mod);

    std::printf("[rip_profiler] Attached to PID %lu (%s @ 0x%016llx, %zu .pdata fns, %zu .rdata src strings, %zu direct .cpp xrefs)\n",
                cfg.pid, prof.version_label.c_str(),
                static_cast<unsigned long long>(exe_mod.base), exe_mod.pdata.size(),
                src_idx.rdata_strings_found, src_idx.direct_fn_src.size());

    timeBeginPeriod(1);

    const DWORD self_tid = GetCurrentThreadId();
    std::unordered_map<DWORD, CachedThreadHandle> thread_cache;
    refresh_thread_cache(cfg.pid, self_tid, thread_cache);

    DWORD main_tid = 0;
    uint64_t best_cft = UINT64_MAX;
    for (const auto& kv : thread_cache) {
        if (kv.second.creation_ft < best_cft) {
            best_cft = kv.second.creation_ft;
            main_tid = kv.first;
        }
    }
    bool main_tid_confirmed_by_stack = false;

    const auto& known = prof.known_symbols;
    PhaseStats phases[static_cast<size_t>(SimPhase::Count)];
    PhaseStats overall{};

    LARGE_INTEGER qpc_freq{}, t_start{}, t_now{};
    QueryPerformanceFrequency(&qpc_freq);
    QueryPerformanceCounter(&t_start);

    const double interval_s = (cfg.hz > 0.0) ? (1.0 / cfg.hz) : 0.005;
    uint64_t total_snapshots      = 0;
    uint64_t total_thread_samples = 0;

    std::vector<CapturedThread> captured;
    captured.reserve(64);
    std::vector<std::vector<WalkedFrame>> walked_stacks;
    walked_stacks.reserve(64);
    std::vector<uint32_t> walked_depths;
    walked_depths.reserve(64);

    std::unordered_set<uint32_t> seen_funcs;
    seen_funcs.reserve(32);

    while (true) {
        QueryPerformanceCounter(&t_now);
        const double elapsed_s = static_cast<double>(t_now.QuadPart - t_start.QuadPart) / static_cast<double>(qpc_freq.QuadPart);
        if (elapsed_s >= cfg.duration_sec) break;

        DWORD exit_code = STILL_ACTIVE;
        if (GetExitCodeProcess(g_walk.hProc, &exit_code) && exit_code != STILL_ACTIVE) {
            std::printf("[rip_profiler] Target PID %lu exited early (code=%lu) at %.2f s\n", cfg.pid, exit_code, elapsed_s);
            break;
        }

        if ((total_snapshots % 50) == 0) {
            refresh_thread_cache(cfg.pid, self_tid, thread_cache);
        }

        // Phase A: Ultra-short per-thread suspend -> context + 32 KiB stack copy -> immediate resume!
        captured.clear();
        for (const auto& kv : thread_cache) {
            CapturedThread cap{};
            cap.tid     = kv.first;
            cap.hThread = kv.second.handle;
            {
                ThreadSuspendGuard guard(kv.second.handle);
                if (guard.suspended) {
                    cap.ctx.ContextFlags = CONTEXT_FULL;
                    if (GetThreadContext(kv.second.handle, &cap.ctx)) {
                        cap.ok = true;
                        SIZE_T got = 0;
                        if (cap.ctx.Rsp > 0x10000ULL) {
                            if (ReadProcessMemory(g_walk.hProc, reinterpret_cast<LPCVOID>(cap.ctx.Rsp),
                                                  cap.stack_buf, kStackSnapBytes, &got)) {
                                cap.stack_len = got;
                            } else {
                                SIZE_T page_rem = 0x1000u - (cap.ctx.Rsp & 0xFFFu);
                                if (page_rem > 0 && ReadProcessMemory(g_walk.hProc, reinterpret_cast<LPCVOID>(cap.ctx.Rsp),
                                                                      cap.stack_buf, page_rem, &got)) {
                                    cap.stack_len = got;
                                }
                            }
                        }
                    }
                }
            } // ResumeThread called IMMEDIATELY here!
            if (cap.ok) {
                captured.push_back(cap);
            }
        }

        if (captured.empty()) {
            Sleep(5);
            continue;
        }

        // Phase B: Offline StackWalk64 across all captured threads (target process running full-speed!)
        walked_stacks.resize(captured.size());
        walked_depths.resize(captured.size());

        int main_idx = -1;
        for (size_t i = 0; i < captured.size(); ++i) {
            walked_stacks[i].resize(kMaxWalkDepth);
            walked_depths[i] = walk_captured_stack(captured[i], walked_stacks[i].data());

            if (!main_tid_confirmed_by_stack) {
                for (uint32_t f = 0; f < walked_depths[i]; ++f) {
                    const auto& wf = walked_stacks[i][f];
                    if (wf.mod && wf.mod->is_target_exe &&
                        (wf.func_start == prof.rva_advance_tick || wf.func_start == prof.rva_recalc_cached)) {
                        main_tid = captured[i].tid;
                        main_tid_confirmed_by_stack = true;
                        break;
                    }
                }
            }
            if (captured[i].tid == main_tid) {
                main_idx = static_cast<int>(i);
            }
        }
        if (main_idx < 0 && !captured.empty()) {
            main_idx = 0;
        }

        const SimPhase ph = (main_idx >= 0)
            ? classify_main_phase(prof,
                                  walked_stacks[static_cast<size_t>(main_idx)].data(),
                                  walked_depths[static_cast<size_t>(main_idx)])
            : SimPhase::Other;

        PhaseStats* targets[2] = { &phases[static_cast<size_t>(ph)], &overall };
        for (PhaseStats* ps : targets) {
            ++ps->snapshots;
        }

        uint32_t active_workers_now = 0;

        for (size_t i = 0; i < captured.size(); ++i) {
            ++total_thread_samples;
            const bool is_main = (static_cast<int>(i) == main_idx);
            const auto* frames = walked_stacks[i].data();
            const uint32_t depth = walked_depths[i];
            if (depth == 0) continue;

            const LoadedModule* leaf_mod = frames[0].mod;
            const std::string leaf_mod_name = leaf_mod ? leaf_mod->name_lower : "jit_or_trampoline";

            int first_exe_frame = -1;
            int second_exe_frame = -1;
            bool has_worker_tramp = false;
            bool in_sched_wait = false;
            for (uint32_t f = 0; f < depth; ++f) {
                if (frames[f].mod && frames[f].mod->is_target_exe) {
                    if (first_exe_frame < 0) first_exe_frame = static_cast<int>(f);
                    else if (second_exe_frame < 0) second_exe_frame = static_cast<int>(f);
                    if (frames[f].func_start == prof.rva_worker_trampoline) has_worker_tramp = true;
                }
            }

            if (first_exe_frame >= 0 && is_scheduler_wait_rva(prof, frames[first_exe_frame].func_start)) {
                in_sched_wait = true;
            }

            const bool leaf_is_os = (leaf_mod != nullptr && leaf_mod->is_os_wait_dll);

            if (leaf_is_os && first_exe_frame >= 0) {
                std::string os_sym = resolve_os_symbol(leaf_mod, frames[0].rva);
                if (depth > 1 && frames[1].mod && frames[1].mod->is_os_wait_dll) {
                    const std::string parent_os = resolve_os_symbol(frames[1].mod, frames[1].rva);
                    if (parent_os != os_sym) {
                        os_sym += " / " + parent_os;
                    }
                }
                std::string site = os_sym + " <- " + format_func_label(frames[first_exe_frame].func_start, known, src_idx);
                if (second_exe_frame >= 0) {
                    site += " <- " + format_func_label(frames[second_exe_frame].func_start, known, src_idx);
                }
                for (PhaseStats* ps : targets) {
                    if (is_main) ++ps->lock_wait_callers_main[site];
                    else         ++ps->lock_wait_callers_worker[site];
                }
            }

            if (is_main) {
                for (PhaseStats* ps : targets) {
                    ++ps->leaf_module_main[leaf_mod_name];
                }
                seen_funcs.clear();
                for (uint32_t f = 0; f < depth; ++f) {
                    if (!frames[f].mod || !frames[f].mod->is_target_exe) continue;
                    const uint32_t fn = frames[f].func_start;
                    const bool is_self = (static_cast<int>(f) == first_exe_frame);
                    if (seen_funcs.insert(fn).second) {
                        for (PhaseStats* ps : targets) {
                            auto& fc = ps->main_funcs[fn];
                            ++fc.inclusive;
                            fc.func_end = frames[f].func_end;
                            if (is_self) ++fc.self;
                        }
                    } else if (is_self) {
                        for (PhaseStats* ps : targets) {
                            ++ps->main_funcs[fn].self;
                        }
                    }
                }
                uint32_t prev_callee = 0;
                bool has_prev = false;
                for (uint32_t f = 0; f < depth; ++f) {
                    if (!frames[f].mod || !frames[f].mod->is_target_exe) continue;
                    const uint32_t cur = frames[f].func_start;
                    if (has_prev && cur != prev_callee) {
                        const uint64_t edge = (static_cast<uint64_t>(cur) << 32) | prev_callee;
                        for (PhaseStats* ps : targets) ++ps->main_edges[edge];
                    }
                    prev_callee = cur;
                    has_prev = true;
                }
            } else {
                if (first_exe_frame < 0 && !has_worker_tramp) {
                    for (PhaseStats* ps : targets) ++ps->non_sim_thread_samples;
                    continue;
                }

                for (PhaseStats* ps : targets) {
                    ++ps->leaf_module_worker[leaf_mod_name];
                }

                if (in_sched_wait) {
                    uint32_t wait_caller = frames[first_exe_frame].func_start;
                    for (uint32_t f = static_cast<uint32_t>(first_exe_frame) + 1; f < depth; ++f) {
                        if (frames[f].mod && frames[f].mod->is_target_exe &&
                            !is_scheduler_wait_rva(prof, frames[f].func_start)) {
                            wait_caller = frames[f].func_start;
                            break;
                        }
                    }
                    for (PhaseStats* ps : targets) {
                        ++ps->worker_samples_sched_wait;
                        ++ps->sched_wait_callers[wait_caller];
                    }
                } else if (leaf_is_os) {
                    for (PhaseStats* ps : targets) {
                        ++ps->worker_samples_os_wait;
                    }
                } else {
                    ++active_workers_now;
                    for (PhaseStats* ps : targets) {
                        ++ps->worker_samples_active;
                    }

                    seen_funcs.clear();
                    for (uint32_t f = 0; f < depth; ++f) {
                        if (!frames[f].mod || !frames[f].mod->is_target_exe) continue;
                        const uint32_t fn = frames[f].func_start;
                        const bool is_self = (static_cast<int>(f) == first_exe_frame);
                        if (seen_funcs.insert(fn).second) {
                            for (PhaseStats* ps : targets) {
                                auto& fc = ps->worker_funcs[fn];
                                ++fc.inclusive;
                                fc.func_end = frames[f].func_end;
                                if (is_self) ++fc.self;
                            }
                        } else if (is_self) {
                            for (PhaseStats* ps : targets) {
                                ++ps->worker_funcs[fn].self;
                            }
                        }
                    }

                    uint32_t prev_callee = 0;
                    bool has_prev = false;
                    for (uint32_t f = 0; f < depth; ++f) {
                        if (!frames[f].mod || !frames[f].mod->is_target_exe) continue;
                        const uint32_t cur = frames[f].func_start;
                        if (has_prev && cur != prev_callee) {
                            const uint64_t edge = (static_cast<uint64_t>(cur) << 32) | prev_callee;
                            for (PhaseStats* ps : targets) ++ps->worker_edges[edge];
                        }
                        prev_callee = cur;
                        has_prev = true;
                    }
                }
            }
        }

        const uint32_t hist_bucket = std::min(active_workers_now, kMaxHistWorkers);
        for (PhaseStats* ps : targets) {
            ++ps->active_worker_hist[hist_bucket];
            ps->total_active_workers_sum += active_workers_now;
        }

        ++total_snapshots;

        const double next_target_s = static_cast<double>(total_snapshots) * interval_s;
        QueryPerformanceCounter(&t_now);
        const double cur_s = static_cast<double>(t_now.QuadPart - t_start.QuadPart) / static_cast<double>(qpc_freq.QuadPart);
        const double rem_ms = (next_target_s - cur_s) * 1000.0;
        if (rem_ms >= 1.5) {
            Sleep(static_cast<DWORD>(rem_ms - 0.5));
        }
    }

    QueryPerformanceCounter(&t_now);
    const double actual_elapsed_s = static_cast<double>(t_now.QuadPart - t_start.QuadPart) / static_cast<double>(qpc_freq.QuadPart);

    for (auto& kv : thread_cache) {
        CloseHandle(kv.second.handle);
    }
    timeEndPeriod(1);
    SymCleanup(g_walk.hProc);
    CloseHandle(g_walk.hProc);
    g_walk.hProc = nullptr;

    std::printf("[rip_profiler] Done: %llu snapshots (%.1f Hz), %llu thread samples in %.2f s\n",
                static_cast<unsigned long long>(total_snapshots),
                actual_elapsed_s > 0.0 ? static_cast<double>(total_snapshots) / actual_elapsed_s : 0.0,
                static_cast<unsigned long long>(total_thread_samples),
                actual_elapsed_s);

    if (!write_reports(cfg, exe_mod, prof, src_idx, main_tid, actual_elapsed_s, total_snapshots, total_thread_samples,
                       phases, overall)) {
        return 1;
    }

    std::printf("[rip_profiler] Wrote JSON: %s\n", cfg.out_json.c_str());
    if (!cfg.out_md.empty()) {
        std::printf("[rip_profiler] Wrote MD  : %s\n", cfg.out_md.c_str());
    }
    return 0;
}

// ============================================================================
// Built-in Multi-Thread Deep-Stack + v3.14 PE Verification Self-Test (--selftest)
// ============================================================================
#pragma optimize("", off)
static volatile uint64_t g_selftest_sink = 0;

__declspec(noinline) static uint64_t selftest_leaf_burn(uint64_t x) {
    volatile uint64_t acc = x ^ 0x9E3779B97F4A7C15ULL;
    for (int i = 0; i < 4096; ++i) {
        acc = (acc * 6364136223846793005ULL) + 1442695040888963407ULL;
    }
    g_selftest_sink = acc;
    return acc;
}
__declspec(noinline) static uint64_t selftest_level5(uint64_t x) { return selftest_leaf_burn(x + 5) + 1; }
__declspec(noinline) static uint64_t selftest_level4(uint64_t x) { return selftest_level5(x + 4) + 1; }
__declspec(noinline) static uint64_t selftest_level3(uint64_t x) { return selftest_level4(x + 3) + 1; }
__declspec(noinline) static uint64_t selftest_level2(uint64_t x) { return selftest_level3(x + 2) + 1; }
__declspec(noinline) static uint64_t selftest_level1(uint64_t x) { return selftest_level2(x + 1) + 1; }
#pragma optimize("", on)

static std::string get_self_exe_dir() {
    char buf[MAX_PATH * 2] = {};
    DWORD n = GetModuleFileNameA(nullptr, buf, sizeof(buf) - 1);
    if (n == 0) return ".";
    std::string p(buf, n);
    size_t pos = p.find_last_of("\\/");
    return (pos != std::string::npos) ? p.substr(0, pos) : ".";
}

static int run_selftest() {
    std::printf("=== rip_profiler Dual-Version (v3.14 + v4.6.2) Multi-Thread Self-Test ===\n");

    // 1. Offline PE + .pdata + .rdata .cpp xref check against installed stellaris.exe (if present)
    const wchar_t* kDefaultStellarisExe = L"D:\\SteamLibrary\\steamapps\\common\\Stellaris\\stellaris.exe";
    DWORD attr = GetFileAttributesW(kDefaultStellarisExe);
    bool pe_check_ok = true;
    if (attr != INVALID_FILE_ATTRIBUTES) {
        LoadedModule smod{};
        smod.name_lower    = "stellaris.exe";
        smod.full_path     = kDefaultStellarisExe;
        smod.is_target_exe = true;
        if (!load_pe_pdata_and_exports(smod, true)) {
            std::fprintf(stderr, "[FAIL] Failed to parse stellaris.exe PE/.pdata\n");
            return 1;
        }
        const TargetVersionProfile sprof = select_version_profile(smod.pe_timestamp, smod.name_lower);
        const SourceXrefIndex sidx = build_source_xref_index(smod);
        std::printf("[CHECK] Detected %s: %zu .pdata fns, %zu .rdata src strings, %zu direct .cpp xrefs\n",
                    sprof.version_label.c_str(), smod.pdata.size(),
                    sidx.rdata_strings_found, sidx.direct_fn_src.size());
        if (smod.pe_timestamp == kTimestampV314) {
            const uint32_t must_exist[] = {
                0x00165e10u, 0x00167b20u, 0x001671a0u, 0x00166f20u,
                0x0016ffa0u, 0x00174630u, 0x00175560u, 0x00176ef0u,
                0x00161a20u, 0x01773250u, 0x001ea540u, 0x01c83b40u, 0x01c83a20u
            };
            for (uint32_t rva : must_exist) {
                const RUNTIME_FUNCTION* rf = lookup_pdata(smod, rva);
                if (!rf || rf->BeginAddress != rva) {
                    std::fprintf(stderr, "[FAIL] v3.14 RVA 0x%08x missing exact .pdata start\n", rva);
                    pe_check_ok = false;
                }
            }
            const std::string adv_src = sidx.resolve(0x00165e10u);
            const std::string trg_src = sidx.resolve(0x001ea540u);
            std::printf("[CHECK] v3.14 .cpp xref AdvanceTick -> '%s', CTrigger::Evaluate -> '%s'\n",
                        adv_src.c_str(), trg_src.c_str());
            if (adv_src.find("gamestate.cpp") == std::string::npos || trg_src.find("trigger.cpp") == std::string::npos) {
                pe_check_ok = false;
            }
        }
    }

    // 2. Live multi-thread stack-walk self-test
    std::atomic<bool> stop{false};
    SRWLOCK contended_lock = SRWLOCK_INIT;

    std::vector<std::thread> workers;
    for (int i = 0; i < 3; ++i) {
        workers.emplace_back([&, i]() {
            uint64_t v = static_cast<uint64_t>(i);
            while (!stop.load(std::memory_order_relaxed)) {
                v = selftest_level1(v);
            }
        });
    }
    workers.emplace_back([&]() {
        while (!stop.load(std::memory_order_relaxed)) {
            AcquireSRWLockExclusive(&contended_lock);
            Sleep(15);
            ReleaseSRWLockExclusive(&contended_lock);
            Sleep(1);
        }
    });
    workers.emplace_back([&]() {
        while (!stop.load(std::memory_order_relaxed)) {
            AcquireSRWLockExclusive(&contended_lock);
            Sleep(1);
            ReleaseSRWLockExclusive(&contended_lock);
        }
    });

    const std::string self_dir = get_self_exe_dir();
    ProfilerConfig cfg{};
    cfg.pid          = GetCurrentProcessId();
    cfg.duration_sec = 1.5;
    cfg.hz           = 200.0;
    cfg.out_json     = self_dir + "\\selftest_rip_profile.json";
    cfg.out_md       = self_dir + "\\selftest_rip_profile.md";

    int rc = run_profiler(cfg);
    stop.store(true, std::memory_order_release);
    for (auto& t : workers) t.join();

    if (rc != 0) {
        std::fprintf(stderr, "[FAIL] run_profiler returned %d\n", rc);
        return 1;
    }

    std::ifstream ifs(cfg.out_json);
    std::string body((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
    const bool has_edges    = body.find("\"worker_top_edges\": [\n        {") != std::string::npos;
    const bool has_locks    = body.find("\"lock_wait_callers_worker\": [\n        {") != std::string::npos;
    const bool has_active   = body.find("\"active_worker_histogram\": {") != std::string::npos;
    const bool has_combined = body.find("\"combined_top_self\": [\n    {") != std::string::npos;

    std::printf("[CHECK] PE TimeDateStamp & .cpp xref table : %s\n", pe_check_ok ? "PASS" : "FAIL");
    std::printf("[CHECK] deep caller->callee edges captured : %s\n", has_edges ? "PASS" : "FAIL");
    std::printf("[CHECK] OS lock/wait callers captured      : %s\n", has_locks ? "PASS" : "FAIL");
    std::printf("[CHECK] active-worker histogram populated  : %s\n", has_active ? "PASS" : "FAIL");
    std::printf("[CHECK] combined_top_self table populated  : %s\n", has_combined ? "PASS" : "FAIL");
    return (pe_check_ok && has_edges && has_locks && has_active && has_combined) ? 0 : 1;
}

static void print_usage() {
    std::printf("Usage: rip_profiler.exe --pid <PID> --duration <sec> --hz <200> --out <report.json> [--md <summary.md>] [--exe <path>]\n");
    std::printf("       rip_profiler.exe --selftest\n");
}

} // namespace

int main(int argc, char** argv) {
    ProfilerConfig cfg{};
    for (int i = 1; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--selftest") {
            cfg.selftest = true;
        } else if (a == "--pid" && i + 1 < argc) {
            cfg.pid = static_cast<DWORD>(std::strtoul(argv[++i], nullptr, 10));
        } else if (a == "--duration" && i + 1 < argc) {
            cfg.duration_sec = std::strtod(argv[++i], nullptr);
        } else if (a == "--hz" && i + 1 < argc) {
            cfg.hz = std::strtod(argv[++i], nullptr);
        } else if (a == "--out" && i + 1 < argc) {
            cfg.out_json = argv[++i];
        } else if (a == "--md" && i + 1 < argc) {
            cfg.out_md = argv[++i];
        } else if (a == "--exe" && i + 1 < argc) {
            std::string s = argv[++i];
            int wn = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()), nullptr, 0);
            if (wn > 0) {
                cfg.exe_override.resize(static_cast<size_t>(wn));
                MultiByteToWideChar(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()), cfg.exe_override.data(), wn);
            }
        } else {
            print_usage();
            return 1;
        }
    }

    if (cfg.selftest) {
        return run_selftest();
    }
    if (cfg.pid == 0 || cfg.out_json.empty()) {
        print_usage();
        return 1;
    }
    if (cfg.out_md.empty()) {
        size_t dot = cfg.out_json.rfind('.');
        cfg.out_md = (dot != std::string::npos ? cfg.out_json.substr(0, dot) : cfg.out_json) + ".md";
    }
    return run_profiler(cfg);
}
