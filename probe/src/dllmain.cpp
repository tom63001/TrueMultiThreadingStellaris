#include "hook.h"
#include "probe.h"

#include <cstdlib>
#include <cstring>
#include <cwchar>
#include <iterator>
#include <windows.h>

namespace {

// All 23 verified Stellaris Corona Borealis v4.6.1 (25d2) profiling targets.
// Each expected_sig is the exact first 12 bytes at ImageBase + RVA verified via Capstone.
// The 4 high-frequency per-entity inner hooks carry kHookFlagInner and are skipped when MTS_SKIP_INNER_HOOKS=1.
constexpr mts::HookSpec kStellarisHooks[] = {
    // Top-level simulation loop
    { "AdvanceTick",                  0x002ed5d0, mts::kHookFlagAdvanceTick,     {0x48,0x89,0x5c,0x24,0x10,0x55,0x56,0x57,0x41,0x54,0x41,0x55}, 12 },
    { "MicroUpdate",                  0x002eea90, mts::kHookFlagNone,            {0x48,0x89,0x4c,0x24,0x08,0x55,0x53,0x56,0x57,0x41,0x54,0x41}, 12 },
    { "UpdateAI",                     0x00300820, mts::kHookFlagNone,            {0x48,0x89,0x5c,0x24,0x08,0x55,0x56,0x57,0x41,0x54,0x41,0x55}, 12 },
    { "DailyUpdate",                  0x002f8e00, mts::kHookFlagNone,            {0x48,0x89,0x4c,0x24,0x08,0x55,0x53,0x56,0x57,0x41,0x54,0x41}, 12 },
    { "MonthlyUpdate",                0x002fd760, mts::kHookFlagMonthlyUpdate,   {0x40,0x55,0x56,0x57,0x41,0x54,0x41,0x55,0x41,0x56,0x41,0x57}, 12 },
    { "YearlyUpdate",                 0x002ff0a0, mts::kHookFlagNone,            {0x40,0x55,0x53,0x56,0x57,0x41,0x54,0x41,0x55,0x41,0x56,0x41}, 12 },

    // Core sub-stages
    { "NPlanetJobs_Run",              0x00c311e0, mts::kHookFlagNone,            {0x48,0x89,0x5c,0x24,0x10,0x48,0x89,0x6c,0x24,0x18,0x48,0x89}, 12 },
    { "ColonyMonthlyDemog",           0x00ed78e0, mts::kHookFlagNone,            {0x48,0x8b,0xc4,0x48,0x89,0x48,0x08,0x55,0x53,0x56,0x57,0x41}, 12 },
    { "CEconomicUnitManager::Update", 0x017d0660, mts::kHookFlagNone,            {0x48,0x89,0x5c,0x24,0x10,0x48,0x89,0x74,0x24,0x18,0x55,0x57}, 12 },
    { "CModifierNodeManager::Update", 0x002d1a20, mts::kHookFlagInner,           {0x48,0x89,0x5c,0x24,0x08,0x57,0x48,0x83,0xec,0x30,0x48,0x8b}, 12 },
    { "CAICountry::UpdateParallel",   0x00c93650, mts::kHookFlagNone,            {0x48,0x89,0x5c,0x24,0x10,0x55,0x56,0x57,0x41,0x56,0x41,0x57}, 12 },
    { "CCountry::MonthlyUpdate",      0x007c3620, mts::kHookFlagNone,            {0x40,0x55,0x53,0x56,0x57,0x41,0x54,0x41,0x55,0x41,0x56,0x41}, 12 },
    { "CCombatSerial",                0x00e905c0, mts::kHookFlagInner,           {0x48,0x89,0x5c,0x24,0x08,0x48,0x89,0x6c,0x24,0x18,0x48,0x89}, 12 },
    { "ShipMicroSerial",              0x00db5700, mts::kHookFlagInner,           {0x40,0x56,0x41,0x55,0x48,0x83,0xec,0x58,0x48,0x8b,0x15,0x91}, 12 },
    { "CMissile::MicroUpdateSerial",  0x008e7e20, mts::kHookFlagInner,           {0x4c,0x8b,0xdc,0x49,0x89,0x53,0x10,0x55,0x57,0x48,0x83,0xec}, 12 },
    { "ShipDailyRegen",               0x00db1310, mts::kHookFlagNone,            {0x48,0x89,0x5c,0x24,0x10,0x57,0x48,0x83,0xec,0x20,0x48,0x8b}, 12 },
    { "CloakDetect",                  0x007bf460, mts::kHookFlagNone,            {0x48,0x89,0x5c,0x24,0x18,0x48,0x89,0x54,0x24,0x10,0x55,0x56}, 12 },
    { "COnAction::Fire",              0x00543ad0, mts::kHookFlagNone,            {0x40,0x55,0x41,0x54,0x41,0x56,0x48,0x83,0xec,0x40,0x80,0x3d}, 12 },
    { "WaitGroup::Wait",              0x01cf9f80, mts::kHookFlagNone,            {0x48,0x89,0x5c,0x24,0x10,0x48,0x89,0x6c,0x24,0x18,0x56,0x57}, 12 },
    { "MidTickRender",                0x002e7760, mts::kHookFlagNone,            {0x48,0x89,0x5c,0x24,0x08,0x48,0x89,0x74,0x24,0x18,0x48,0x89}, 12 },
    { "PathfindGeneral",              0x00f7c030, mts::kHookFlagNone,            {0x4c,0x89,0x4c,0x24,0x20,0x4c,0x89,0x44,0x24,0x18,0x48,0x89}, 12 },
    { "PathfindFleet",                0x00f7f8c0, mts::kHookFlagNone,            {0x4c,0x89,0x4c,0x24,0x20,0x4c,0x89,0x44,0x24,0x18,0x48,0x89}, 12 },
    { "SubmitBatchTask",              0x0035b740, mts::kHookFlagSubmitBatchTask, {0x48,0x89,0x5c,0x24,0x10,0x48,0x89,0x74,0x24,0x18,0x48,0x89}, 12 },
};

static bool is_env_truthy(const wchar_t* name) {
    wchar_t val[32] = {};
    DWORD n = GetEnvironmentVariableW(name, val, static_cast<DWORD>(_countof(val)));
    if (n == 0 || n >= _countof(val)) return false;
    return (val[0] == L'1' || val[0] == L'y' || val[0] == L'Y' || val[0] == L't' || val[0] == L'T');
}

static bool is_current_exe_stellaris() {
    wchar_t path[MAX_PATH] = {};
    DWORD len = GetModuleFileNameW(nullptr, path, MAX_PATH);
    if (len == 0 || len >= MAX_PATH) return false;
    const wchar_t* slash = std::wcsrchr(path, L'\\');
    const wchar_t* base  = slash ? (slash + 1) : path;
    return _wcsicmp(base, L"stellaris.exe") == 0;
}

static bool g_probe_active = false;

static void init_for_stellaris() {
    HMODULE exe_mod = GetModuleHandleW(nullptr);
    if (!exe_mod) return;

    mts::ProbeConfig cfg{};
    cfg.exe_base         = reinterpret_cast<uintptr_t>(exe_mod);
    cfg.is_stellaris_exe = true;
    cfg.bg_silent        = is_env_truthy(L"MTS_BG_SILENT");
    cfg.stop_after_bench = is_env_truthy(L"MTS_STOP_AFTER_BENCH");
    cfg.only_perf_run    = is_env_truthy(L"MTS_PROBE_ONLY_PERF_RUN");
    cfg.skip_inner_hooks = is_env_truthy(L"MTS_SKIP_INNER_HOOKS");

    DWORD out_len = GetEnvironmentVariableW(L"MTS_PROBE_OUT", cfg.out_json_path, MAX_PATH);
    if (out_len > 0 && out_len < MAX_PATH) {
        cfg.enable_profiling = true;
    } else {
        cfg.out_json_path[0] = L'\0';
    }

    DWORD log_len = GetEnvironmentVariableW(L"MTS_PROBE_LOG", cfg.log_path, MAX_PATH);
    if (log_len == 0 || log_len >= MAX_PATH) {
        cfg.log_path[0] = L'\0';
    }

    // If no MTS_* feature is enabled, act purely as a zero-overhead pass-through proxy
    if (!cfg.enable_profiling && !cfg.bg_silent && !cfg.stop_after_bench && cfg.log_path[0] == L'\0') {
        return;
    }

    g_probe_active = true;
    mts::probe_core_init(cfg);

    if (cfg.bg_silent) {
        mts::probe_install_bg_silent_guards(exe_mod);
    }

    if (cfg.enable_profiling || cfg.stop_after_bench) {
        mts::hook_engine_init(cfg.exe_base);
        const size_t count = cfg.enable_profiling ? _countof(kStellarisHooks) : 1; // AdvanceTick only if stop-only
        for (size_t i = 0; i < count; ++i) {
            const auto& h = kStellarisHooks[i];
            mts::HookStatus st = mts::HookStatus::Ok;
            mts::probe_register_and_install_hook(
                h.name,
                h.rva,
                cfg.exe_base + h.rva,
                h.flags,
                h.expected_sig,
                h.expected_sig_len,
                &st);
        }

        if (cfg.enable_profiling) {
            // Emit initial startup snapshot (with topology + hook install table) and start 5s flush thread
            mts::probe_flush_json("init", true);
            mts::probe_start_flush_thread();
        }
    }
}

} // namespace

BOOL APIENTRY DllMain(HMODULE hModule, DWORD ul_reason_for_call, LPVOID lpReserved) {
    switch (ul_reason_for_call) {
        case DLL_PROCESS_ATTACH:
            DisableThreadLibraryCalls(hModule);
            if (is_current_exe_stellaris()) {
                init_for_stellaris();
            }
            break;

        case DLL_PROCESS_DETACH:
            if (g_probe_active) {
                mts::probe_core_shutdown(lpReserved != nullptr);
            }
            break;

        default:
            break;
    }
    return TRUE;
}
