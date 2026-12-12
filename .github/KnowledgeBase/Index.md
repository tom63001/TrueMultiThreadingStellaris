# Knowledge Base Index (`TrueMultiThreadingStellaris`)

## Guidance

Keep Knowledge Base documents focused on reusable binary contracts, Clausewitz engine invariants, internal `mts::` / `mts::v314::` APIs, and distilled production post-mortems. Operational build commands, CI rules, and release checklists live in `../Guidelines/`.

Preferred types and conventions across `mt/src/`:
- Use explicit fixed-width integers (`uint8_t`, `uint16_t`, `int32_t`, `uint32_t`, `int64_t`, `uint64_t`) and `uintptr_t` for virtual addresses and RVAs (`exe_base + rva`).
- Verify struct layouts bridging `stellaris.exe` memory with `static_assert(sizeof(...) == ...)` and explicit byte-offset comments.
- Use Win32 primitives (`SRWLOCK`, `INIT_ONCE`, `CONDITION_VARIABLE`, `SLIST_HEADER`, `VirtualAlloc`, `VirtualProtect`, `CreateThread`, `SetThreadGroupAffinity`) directly on hot or loader-sensitive paths to maintain static `/MT` purity and zero extra DLL imports.

---

## Choosing Internal APIs (`mt/src/mt_module.h` & Core Headers)

### Binary Hooking, Code Patching & Executable Memory (`mt/src/hook.h`, `mt/src/mt_module.h`)
Select the lowest-overhead, signature-verified patching primitive for each target site:
- Use `mts::mts_install_detour` (`mt/src/mt_module.h`) to install a signature-verified C/C++ `__fastcall` detour (`5B E9 rel32` via `±1.5 GiB` near-slab, automatic RIP-relative relocation, double-hook rejection, and callable `*out_orig_trampoline`).
- Use `mts::mts_apply_code_patch` (`mt/src/mt_module.h`) to apply an in-place verified machine-code patch (`<= 64` bytes, e.g., TTAS spinlock loops, dead-code jumps, or mid-function call-out trampolines) with automatic restore tracking.
- Use `mts::mts_alloc_near_exec` (`mt/src/mt_module.h`) to allocate `16`-byte-aligned `PAGE_EXECUTE_READWRITE` stub memory within `±1.5 GiB` of `exe_base` for custom mid-function assembly thunks.
- Use `mts::iat_patch` (`mt/src/hook.h`) to redirect an imported Win32 API in `stellaris.exe`'s Import Address Table (e.g., `USER32.dll!GetDoubleClickTime` in `opt_s6_render.cpp`).
- Use `mts::mts_is_target_detoured` (`mt/src/mt_module.h`) before installing optional telemetry hooks so probe instrumentation never double-hooks an active optimization site.

### Target Detection, Configuration & CPU Topology (`mt/src/target_detect.h`, `mt/src/config.h`, `mt/src/topology.h`)
Classify the host binary, environment settings, and cache/CCD layout at startup:
- Use `mts::detect_stellaris_target` (`mt/src/target_detect.h`) to classify a mapped PE64 image into `StellarisTarget::V462_9281`, `StellarisTarget::V314_B9C5`, or `StellarisTarget::Unsupported` without throwing or touching unmapped pages.
- Use `mts::config_load_ini_for_module` (`mt/src/config.h`) once at `DllMain` startup to load `<dll_dir>\stellaris_mt.ini` with strict **environment-variable-wins** precedence, then read runtime toggles via `mts::mts_env_bool` and `mts::mts_env_int` (`mt/src/mt_module.h`).
- Use `mts::query_cpu_topology` (`mt/src/topology.h`) / `mts::probe_get_topology` (`mt/src/probe.h`) to inspect physical/logical core counts, L3 cache groups, `is_asymmetric_vcache`, `vcache_ccd_mask`, and `other_ccd_mask`.

### Telemetry, Cross-Module Pre-Gates & Profiling (`mt/src/probe.h`, `mt/src/mt_module.h`, `mt/tools/rip_profiler.cpp`)
Emit structured diagnostics and profile live multi-thread execution:
- Use `mts::probe_logf` (`mt/src/probe.h`, passed via `MtContext::log_fn`) for timestamped, thread-tagged lines in `stellaris_mt.log`, and `mts::mts_json_appendf` (`mt/src/mt_module.h`) inside `append_opt_*_json` callbacks for bounded JSON telemetry.
- Use `mts::mts_set_midtick_pregate` and `mts::mts_check_midtick_pregate` (`mt/src/mt_module.h`) for zero-hook coordination between Stage 6 render pacing and scheduler/daily `MidTickRender` gates without cross-module link coupling.
- Use `rip_profiler.exe` (`mt/tools/rip_profiler.cpp`) externally (`--pid <PID> --duration <sec> --hz 200`) for ~10 $\mu$s offline-unwound PE `.pdata` X-Ray stack-walk profiling across all main and worker threads.

---

## Design & Architecture Documents

### Universal Dual-Version Architecture & Complete Module Map
Covers the single-DLL `version.dll` proxy lifecycle, `V462_9281` (`0x6b12a621`) vs `V314_B9C5` (`0x67e6baf7`) target detection and safe pass-through gate, core infrastructure files, all **11 v4.6.2 optimization modules**, all **9 v3.14.1592653 optimization modules**, initialization/shutdown ordering, and unit test suite mapping.
- [Design Explanation](./KB_Architecture_UniversalDualTarget.md)

### Clausewitz Tick Loop, Sparse `CEntityPool` Handles, PE TLS & `MidTickRender` Model
Covers Stellaris's simulation tick hierarchy (`1 day = 10 ticks` vs `CDate` 24-hour units), `CEntityPool` sparse handle slot bounds (`max_id + 1` vs `num_sys`), `v4.6.2` dynamic PE TLS (`0x0334f560`) vs `v3.14` MSVC `/GA` 504-byte slot-0 PE TLS (`0x02aefd20`), `CPdxDebugTracker` / `g_bRandomForbidden` parallel guards, and `MidTickRender` / D3D11 command-queue drain pacing.
- [Design Explanation](./KB_Clausewitz_TickAndTlsModel.md)

---

## Production Experiences & Post-Mortems

### Distilled Lessons Learned & Bug Post-Mortem Catalog
Frequency-ranked `# Orders` and detailed `# Refinements` capturing every major ABI, vtable, concurrency, cache-hierarchy, render-pacing, and build/release pitfall solved in production. Read this before modifying detours, vtables, pathfinding caches, or thread scheduling.
- [Lessons Learned Catalog](./Lessons_Learned.md)
