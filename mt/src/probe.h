#pragma once

#include "hook.h"
#include "target_detect.h"
#include "topology.h"

#include <cstdint>
#include <windows.h>

extern "C" {
void probe_enter_thunk();
void probe_exit_thunk();
uintptr_t probe_on_enter(uint32_t hook_id, uintptr_t orig_ret_addr, uintptr_t orig_rcx, uintptr_t* ret_addr_slot);
uintptr_t probe_on_exit(uintptr_t entry_rsp);
}

namespace mts {

constexpr uint32_t kMaxHooks       = 32;
constexpr uint32_t kMaxThreads     = 128;
constexpr uint32_t kMaxShadowDepth = 64;

enum HookFlags : uint32_t {
    kHookFlagNone            = 0,
    kHookFlagAdvanceTick     = 1u << 0, // Checks CGameState perf-run window (+0x95c v4.6.2 / +0xa24 v3.14), snapshots entities & sets main TID
    kHookFlagMonthlyUpdate   = 1u << 1, // Triggers periodic JSON flush & planet pool snapshot on exit
    kHookFlagSubmitBatchTask = 1u << 2, // Counts main_submits vs worker_nested_submits
    kHookFlagInner           = 1u << 3, // High-frequency per-entity inner hook (skipped when MTS_SKIP_INNER_HOOKS=1)
};

struct HookSpec {
    const char* name;
    uint32_t    rva;
    uint32_t    flags;
    uint8_t     expected_sig[12];
    uint8_t     expected_sig_len;
};

struct HookRuntimeStats {
    uint64_t calls               = 0;
    uint64_t total_qpc           = 0;
    uint64_t max_qpc             = 0;
    uint64_t main_thread_calls   = 0;
    uint64_t main_thread_qpc     = 0;
    uint64_t worker_thread_calls = 0;
    uint64_t worker_thread_qpc   = 0;
};

struct GalaxyEntitySnapshot {
    bool     valid        = false;
    int32_t  date_ticks   = 0;
    int32_t  game_year    = 0;
    int32_t  game_month   = 0;
    int32_t  game_day     = 0;
    int32_t  systems      = -1; // CGameState+0x38c (CGalacticObject active array)
    int32_t  countries    = -1; // CGameState+0x35c (CCountry active array)
    int32_t  planets      = -1; // CPlanet CEntityPool (0x0335a388) active non-null slots
    int32_t  colonies     = -1; // CGameState+0x3ac (CPlanetManager+0x14 active colonies)
    int32_t  pop_groups   = -1; // CGameState+0x43c (CPopGroup active array)
    int32_t  fleets       = -1; // CGameState+0x2fc (CFleet active array)
    int32_t  ships        = -1; // CGameState+0x344 (CShip active array)
    int32_t  combats      = -1; // CGameState+0x514 (CCombat active array)
};

struct ProbeConfig {
    uintptr_t       exe_base              = 0;
    bool            is_stellaris_exe      = false;
    StellarisTarget target_build          = StellarisTarget::V462_9281;
    bool            enable_profiling      = false;
    bool            bg_silent             = false;
    bool            stop_after_bench      = false;
    bool            only_perf_run         = false; // MTS_PROBE_ONLY_PERF_RUN=1: gate & reset on CGameState perf_active
    bool            skip_inner_hooks      = false; // MTS_SKIP_INNER_HOOKS=1: skip 5 per-entity inner hooks
    bool            allow_gamestate_read  = false; // Internal/test override for CGameState perf_active/entity reads
    wchar_t         out_json_path[MAX_PATH] = {};
    wchar_t         log_path[MAX_PATH]      = {};
};

using OptModulesJsonCallback = void (*)(char* buf, size_t buf_cap, size_t* pos);

// Initialize probe core (TLS slot, QPC frequency, log file, topology snapshot).
bool probe_core_init(const ProbeConfig& cfg);

// Access cached CPU topology populated by probe_core_init.
const CpuTopologyInfo& probe_get_topology();

// Register optional callback that appends the JSON object for `"opt_modules": { ... }`.
void probe_set_opt_modules_json_cb(OptModulesJsonCallback cb);

// Register and install a single timing hook at `target_addr`. Returns assigned hook_id (< kMaxHooks) or -1.
// Automatically skips if `mts_is_target_detoured(target_addr)` is true (prevents double-hooking).
int probe_register_and_install_hook(
    const char*    name,
    uint32_t       rva,
    uintptr_t      target_addr,
    uint32_t       flags,
    const uint8_t* expected_sig,
    size_t         expected_sig_len,
    HookStatus*    out_status);

// Install silent-background USER32 IAT guards on `exe_module`.
void probe_install_bg_silent_guards(HMODULE exe_module);

// Request a report every five seconds. On 4.6.2 the worker starts on the first AdvanceTick.
void probe_start_flush_thread();

// Write aggregated profiling JSON report atomically.
bool probe_flush_json(const char* reason, bool allow_lock = true);

// Append a timestamped line to MTS_PROBE_LOG / MTS_MT_LOG if configured.
void probe_logf(const char* fmt, ...);

// Read aggregated stats for a registered hook.
bool probe_get_hook_stats(uint32_t hook_id, HookRuntimeStats* out_stats);

// Read SubmitBatchTask main vs worker_nested counts.
void probe_get_submit_counts(uint64_t* out_main, uint64_t* out_worker_nested);

// Read latest live galaxy entity counts snapshot.
GalaxyEntitySnapshot probe_get_galaxy_snapshot();

// Check whether perf-window accumulation is currently active.
bool probe_is_perf_window_active();

// Shutdown / final flush during DLL_PROCESS_DETACH.
void probe_core_shutdown(bool process_terminating);

// Reset all runtime stats (for perf-window 0->1 open and standalone tests).
void probe_reset_stats();

// Fully clear registered hook table (for standalone tests).
void probe_test_clear_all();

} // namespace mts
