# Universal Dual-Version Architecture & Complete Module Map

`stellaris_mt.dll` (deployed next to `stellaris.exe` as `version.dll`) is a **universal dual-target Windows x64 runtime optimizer** supporting two landmark Stellaris builds from a single compiled DLL while acting as a zero-overhead pass-through proxy on any other executable or game patch.

---

## 1. Supported Target Binaries & Hard PE Gate (`mt/src/target_detect.*`)

Before allocating executable memory or installing any hook, `init_for_stellaris` (`mt/src/dllmain.cpp`) calls `mts::detect_stellaris_target(exe_base)` (`mt/src/target_detect.cpp`), which safely validates memory readability via `VirtualQuery` and classifies `IMAGE_NT_HEADERS64`:

| Enum (`mts::StellarisTarget`) | Game Version & Checksum | PE `TimeDateStamp` | PE `SizeOfImage` | `AdvanceTick` RVA | PE TLS `AddressOfIndex` RVA | Active Modules |
|---|---|---|---|---|---|---|
| `V462_9281` | Corona Borealis **v4.6.2 (`9281`)** | `0x6b12a621` | `> 0x03500000` (+ 12B `AdvanceTick` sig match) | `0x002ee290` | `0x0334f560` (Dynamic PE `.tls`) | **11 modules** (`mt/src/opt_*.cpp`) + 23 probe hooks |
| `V314_B9C5` | Circinus **v3.14.1592653 (`b9c5`)** | `0x67e6baf7` | `0x03011000` (exact) | `0x00165e10` | `0x02aefd20` (`504 B` `/GA` slot-0 `.tls`) | **9 modules** (`mt/src/v314/opt_v314_*.cpp`) + 23 probe hooks |
| `Unsupported` | Any other Stellaris patch / mod tool | Any other | Any other | N/A | N/A | **0 hooks** (logs 1 line if `MTS_MT_LOG` set, pure `version.dll` proxy) |

### Startup & Shutdown Lifecycle (`mt/src/dllmain.cpp`)
1. **Process Guard**: `DllMain(DLL_PROCESS_ATTACH)` calls `DisableThreadLibraryCalls(hModule)` and checks `is_current_exe_stellaris()` (`_wcsicmp(base, L"stellaris.exe") == 0`). Non-Stellaris processes immediately return `TRUE` with zero side effects.
2. **INI Configuration**: `mts::config_load_ini_for_module(dll_mod)` loads `<dll_dir>\stellaris_mt.ini` into process environment variables using **strict env-var-wins precedence** (existing `MTS_*` environment variables are never overwritten; later duplicate keys within the same `.ini` override earlier lines, enabling bottom-of-file CPU presets).
3. **Zero-Feature Fast Exit**: If no `MTS_*` optimization, profiling, or log variable is active, returns immediately.
4. **PE Target Gate**: Calls `mts::detect_stellaris_target(exe_base)`. If `Unsupported`, writes a single pass-through notice to `MTS_MT_LOG` (if configured) and returns.
5. **Core & Module Initialization**: Initializes `probe_core_init`, `hook_engine_init(exe_base)`, queries `CpuTopologyInfo`, and dispatches either the v4.6.2 module chain (`dllmain.cpp`) or `mts::v314::init_all(ctx, cfg)` (`mt/src/v314/v314_dispatch.cpp`), followed by optional probe timing hooks.
6. **Reverse-Order Teardown**: On `DLL_PROCESS_DETACH`, flushes final probe JSON *before* shutting down modules in strict **reverse initialization order**, and restores code bytes via `mts::mts_uninstall_all_detours()` only on dynamic unload (`lpReserved == nullptr`, never during `ExitProcess`).

---

## 2. Core Infrastructure (`mt/src/` & `mt/tools/`)

| File(s) | Responsibility | Stand-Alone Test / Tool |
|---|---|---|
| `mt/src/version_proxy.def`<br>`mt/src/sys_version_stub.def` | Forwards all `17/17` Windows `version.dll` exports to `C:\Windows\System32\version.*` without runtime `LoadLibrary` recursion. | `mt/verify_all.py`, `test_hook.cpp` |
| `mt/src/hook.h`, `mt/src/hook.cpp` | `±1.5 GiB` `64 KiB` RWX trampoline slab allocator, x86-64 length/ModRM/RIP-relative decoder, atomic 8-byte `volatile uint64_t` prologue patcher (when `stolen <= 8` and within 4 KiB page), `mts_install_detour`, `mts_apply_code_patch`, `iat_patch`. | `mt/test/test_hook.cpp` |
| `mt/src/trampoline.asm` | MASM64 `probe_enter_thunk` & `probe_exit_thunk`: preserves all volatile integer (`RAX, RCX..R11`) and XMM (`XMM0..XMM5`) entry regs + exit return regs (`RAX, RDX, XMM0, XMM1`) with zero stack displacement for `>=5`th arguments. | `mt/test/test_hook.cpp` |
| `mt/src/topology.h`, `mt/src/topology.cpp` | `GetLogicalProcessorInformationEx` + `CPUID` topology discovery: physical cores, L3 cache groups, asymmetric 3D V-Cache CCD detection (`is_asymmetric_vcache`, `vcache_ccd_mask`, `other_ccd_mask`), live `CPdxTaskPool` reader. | `mt/test/test_hook.cpp`, `test_scheduler.cpp` |
| `mt/src/config.h`, `mt/src/config.cpp` | UTF-8 BOM-safe, quote-aware `stellaris_mt.ini` parser enforcing env-var-wins precedence and `MTS_*`-only prefix filtering. | `mt/test/test_hook.cpp` |
| `mt/src/target_detect.h`, `mt/src/target_detect.cpp` | `VirtualQuery`-guarded PE64 header & prologue classifier (`V462_9281`, `V314_B9C5`, `Unsupported`). | `mt/test/test_target_detect.cpp` |
| `mt/src/probe.h`, `mt/src/probe.cpp` | Per-thread shadow return-stack QPC profiler, `CGameState` perf-window & entity-count snapshotter, periodic JSON reporter (`MTS_PROBE_OUT`), timestamped logger (`MTS_MT_LOG` / `MTS_PROBE_LOG`), silent background IAT guards. | `mt/test/test_hook.cpp`, `test_target_detect.cpp` |
| `mt/tools/rip_profiler.cpp` | External 200 Hz multi-thread PE64 `.pdata` stack-walk X-Ray profiler (`~10 us` thread suspend + offline unwind + `.rdata` `.cpp` source-string xref attribution) for both v4.6.2 and v3.14.1592653. | `rip_profiler.exe --selftest` |
| `mt/verify_all.py` | Dual-target static PE64, `.tls`, `.pdata`, 12B signature, Capstone stolen-byte, cross-module RVA overlap, and `17/17` export / 3-DLL import verifier. | `& .github/Scripts/verify_static.ps1` |

---

## 3. Stellaris v4.6.2 "Corona Borealis" (`9281`) — 11 Optimization Modules

Initialized in `mt/src/dllmain.cpp` in strict dependency order while the main thread is suspended inside `DllMain`:

| Order | Module (`mt/src/`) | Primary Toggle (`stellaris_mt.ini`) | Shadow Verifier | Core Optimizations & Architectural Role | Unit Test (`mt/test/`) |
|---:|---|---|---|---|---|
| 1 | `opt_allocator.*` | `MTS_OPT_ALLOCATOR` | — | Redirects all 5 static UCRT base heap entry points (`_malloc_base`, `_calloc_base`, `_realloc_base`, `_free_base+5`, `_msize_base`) + 2 aligned functions to L3-preserving `mimalloc` (`MI_WIN_USE_FLS`) with foreign-pointer fallback to `__acrt_heap` (`0x03350250`). | `test_allocator.cpp` |
| 2 | `opt_distmatrix.*` | `MTS_OPT_DISTMATRIX` | `MTS_DISTMATRIX_VERIFY` | Replaces `0x00b4fc70` `O(N^2)` single-pair A* + 100 MB transient heuristic matrix with parallel CSR all-pairs shortest-path / BFS writing exact upper-triangular `int64_t` distances (`0x02a7da98`) and `uint16_t` hops (`0x02a7dac8`) (`11.6x` faster 5k-star save load). | `test_distmatrix.cpp` |
| 3 | `opt_scheduler.*` | `MTS_OPT_WAKEFIX`, `MTS_OPT_TASKSLAB`, `MTS_OPT_AFFINITY`, `MTS_SMT_THREADS`, `MTS_OPT_ZEN_SPIN`, `MTS_OPT_TTAS`, `MTS_MIDTICK_RENDER_HZ` | — | Fixes nested `ParallelFor` wakeup & `WaitGroup` contention, replaces locked `TaskSlab` with lock-free per-thread slabs, applies 3D V-Cache / Dual-CCD thread affinity, Zen `PAUSE` spin cadence, TTAS `CModifierNode` RW-spinlock patches, and `MidTickRender` Hz pacing. | `test_scheduler.cpp` |
| 4 | `opt_ai.*` | `MTS_OPT_AI` | `MTS_AI_VERIFY` | Sparse L1/L2-resident Forward/Reverse CSR (`<250 KB`, zero 512-portal cap) + Bidirectional 4-ary Heap Dijkstra / Level-BFS + per-thread 8-slot Resumable SSSP cache (with cached negative sentinels), LPT country dispatch, and worker PE TLS opinion-cache propagation. | `test_ai.cpp` |
| 5 | `opt_daily.*` | `MTS_OPT_DAILY` | `MTS_DAILY_VERIFY` | `D1` `O(1)` hop-matrix reject + gen-stamped sector BFS, `D2` parallel `CShip::RecalculateStats` deferred flush, `D3` 8-wide AVX2 dual-ID modifier lookup + hull-regen early-out, `D4` `UpdateSystemAccessCache` memoization, `D5` parallel focus-card trigger eval. | `test_daily.cpp` |
| 6 | `opt_micro.*` | `MTS_OPT_MICRO` | `MTS_MICRO_VERIFY` | `M1` parallel prefetched `ShipMicroSerial`, `M2` `CFixedPoint::Sin_QuarterTurn` LUT + `sqrtsd` formation move, `M3` zero-copy `UpdateShipParallel_Range`, `M4` sparse `g_FleetCombatBuffMap` + zero-copy missile/strike-craft phase, `M5` fast `FleetMove_SerialPost` + `ShipAura`. | `test_micro.cpp` |
| 7 | `opt_s4_daily.*` | `MTS_OPT_S4_DAILY` | `MTS_S4_DAILY_VERIFY` | `S4D1` parallel `CAnyRelationTrigger::Evaluate`, `S4D2` `O(1)` empty Robin-Hood dirty-modifier skip + AVX2 scan, `S4D3` galaxy-once `SystemBlocksSensors` + non-cloaked `CanSeeFleet` + `O(1)` explored-system table, `S4D4..S4D6` fleet/sector/AVX2 ship regen. | `test_s4_daily.cpp` |
| 8 | `opt_s4_micro.*` | `MTS_OPT_S4_MICRO` | `MTS_S4_MICRO_VERIFY` | `S4M1` persistent 8T `CFleetMoveManager::MicroUpdate` + zero-write stationary skip, `S4M2` parallel `CShipAuraManager` + fused Murmur3 diff, `S4M3` parallel ship pointer table, `S4M4` `O(1)` counter-PRNG `UpdateShipParallel`, `S4M5` parallel combat, `S4M6` AVX2 `CHangar`. | `test_s4_micro.cpp` |
| 9 | `opt_s4_ai.*` | `MTS_OPT_S4_AI` | `MTS_S4_AI_VERIFY` | `S4A1` `WorkerPopOrWait` sentinel spin-storm fix, `S4A2` resumable `AiFindSafePath` + `CBypass::CanCountryUse` cache, `S4A3` resumable `FleetFindPath`, `S4A4` `O(N)` AI fleet-sort distance precompute, `S4A5` monthly `NPlanetJobs` fast paths, `S4A6` iterative `CTrigger` AST + `.rdata` `CCompositeTrigger::CheckSynchronized` UAF child sanitizer. | `test_s4_ai.cpp` |
| 10 | `opt_s5_daily.*` | `MTS_OPT_S5_DAILY` | `MTS_S5_DAILY_VERIFY` | `S5A` empty `CDelayedEvents` skip, dead-code removal, RDTSC `ShouldRenderMidTickQpc` (`double` XMM1 ABI!) + sub-16ms fleet checkpoint, `S5B` fused `CalcRegenAll` / `CalcPower` TLS carry-over, `S5C` LPT `CFleet::DailyPar` + duplicate recalc dedup, `S5D` zero-RFO `CModifier`, `S5E` cloak/sensor pass overhaul. | `test_s5_daily.cpp` |
| 11 | `opt_s6_render.*` | `MTS_OPT_S6_RENDER`, `MTS_RENDER_FAST_HZ`, `MTS_RENDER_SMOOTH_INTERACT` | — | Strictly visual/UI/input (zero gamestate mutation): `S6R1` 8T Per-Parent Direct-Sibling GUI Mirror (`CollectRenderObjects`), `S6R2` zero-alloc `CullIcons` + `MapIcons`, `S6R3` 8T `CGui::HandleInput` filter (preserving hover/focus!), `S6R4` IAT cached `GetDoubleClickTime`, `S6R5/S6R5b` smart fast-forward pacing + 4 Hz/2 Hz D3D11 drain floor, `S6R6` `O(N)` `GalIcons`, `S6R7` smooth camera-zoom/system-switch 16 ms frame budget. | `test_s6_render.cpp` |

---

## 4. Stellaris v3.14.1592653 "Circinus" (`b9c5`) — 9 Optimization Modules (`mt/src/v314/`)

Dispatched by `mts::v314::init_all` (`mt/src/v314/v314_dispatch.cpp`). Because pre-4.0 Stellaris has major architectural differences from v4.6.2 (individual `CPop` $\times$ `CJobType` evaluation instead of 4.0 `CPopGroup`/`NPlanetJobs`, physical starbase `CTradeRouteManager` & piracy BFS, dual-mutex `Short`/`Long` `CPdxTaskPool` instead of 4.0 subqueue rings, and MSVC `/GA` 504-byte slot-0 PE `.tls`), v3.14 uses dedicated, binary-audited modules under `mt/src/v314/`:

| Order | Module (`mt/src/v314/`) | Primary Toggle(s) | Shadow Verifier(s) | Core Optimizations & Key v3.14 Differences | Unit Test (`mt/test/`) |
|---:|---|---|---|---|---|
| 1 | `opt_v314_allocator.*` | `MTS_OPT_ALLOCATOR` | — | Hooks v3.14 static UCRT heap base (`_malloc_base` `0x01c83b40`, `_free_base+5` `0x01c83a25`, etc.) into `mimalloc` (`MI_WIN_USE_FLS`) with foreign fallback to `__acrt_heap` (`0x02af0a78`). | `test_v314_alloc_math.cpp` |
| 2 | `opt_v314_distmatrix.*` | `MTS_OPT_DISTMATRIX` | `MTS_DISTMATRIX_VERIFY` | Parallel CSR all-pairs replacement for `0x00845ee0`, populating `0x0229c1c0` (nearest bypass), `0x0229c1d8` (`int64_t` dists), and `0x0229c208` (`uint16_t` hops). | `test_v314_graph_ai.cpp` |
| 3 | `opt_v314_scheduler.*` | `MTS_OPT_WAKEFIX`, `MTS_OPT_TASKSLAB`, `MTS_OPT_AFFINITY`, `MTS_SMT_THREADS`, `MTS_OPT_ZEN_SPIN`, `MTS_OPT_TTAS`, `MTS_MIDTICK_RENDER_HZ` | — | Lock-free MPMC `ShortTask` queue + `O(1)` CAS steal replacing pre-4.0 dual-mutex `CPdxTaskPool`, lock-free TLS+SLIST `CTask` recycler (replacing 64-cap mutex pool `0x02c18980`), asymmetric X3D vs symmetric Dual-CCD (`THREAD_PRIORITY_BELOW_NORMAL` LongPool) scheduling, Zen `WaitGroup::Wait`, 7 TTAS `CRWSpinLock` patches, and 44-site `MidTickRender` limiter. | `test_v314_scheduler.cpp` |
| 4 | `opt_v314_fastmath.*` | `MTS_OPT_MICRO`, `MTS_OPT_S4_MICRO` | — | Bit-exact `CFixedPoint::Sin_QuarterTurn` / `Sin` / `Cos` LUTs (`0x0177cc60..0x0177ce40`) + `O(1)` stateless counter-PRNG `CGameState::UpdateShipParallel` (`0x00166f20`). | `test_v314_alloc_math.cpp` |
| 5 | `opt_v314_ai.*` | `MTS_OPT_AI`, `MTS_OPT_S4_AI` | `MTS_AI_VERIFY`, `MTS_S4_AI_VERIFY` | Unifies Stage 3B + Stage 4 AI for v3.14: all 4 bypass-distance queries (incl. `GetBypassDistNoRelayHops` `0x0057add0`!), LPT `CAICountry::UpdateParallel`, `/GA` slot-0 TLS (`+0x178/+0x17c`) opinion-cache propagation, resumable `FleetFindPath` & `AiFindSafePath`, zero-delta `CEconomicUnit::SumCountry` skip, and 990-vtable iterative `CTrigger` AST evaluator. | `test_v314_graph_ai.cpp` |
| 6 | `opt_v314_daily.*` | `MTS_OPT_DAILY`, `MTS_OPT_S4_DAILY`, `MTS_OPT_S5_DAILY` | `MTS_DAILY_VERIFY`, `MTS_S4_DAILY_VERIFY`, `MTS_S5_DAILY_VERIFY` | Unified Stage 3B+4+5 `DailyUpdate` (`0x0016ffa0`): sparse-handle-safe `SectorHopBFS` (`0x00713a40`/`0x007130d0`), parallel 1-arg `CShip::RecalculateStats`, AVX2 modifier lookup/mult, `UpdateSystemAccessCache` memoization, parallel `CAnyRelationTrigger` (`0x90B` `CEventScope`), galaxy-once `CanSeeFleetsInSystem`, epoch-deduped `CFleet::UpdateShipStats`, and zero-RFO `CModifier::AddEntry*`. | `test_v314_daily_micro.cpp` |
| 7 | `opt_v314_micro.*` | `MTS_OPT_MICRO`, `MTS_OPT_S4_MICRO` | `MTS_MICRO_VERIFY`, `MTS_S4_MICRO_VERIFY` | Unified Stage 3B+4 `MicroUpdate` (`0x001671a0`): single-lookup zero-write `CShip::MicroUpdateSerial`, zero-`idiv` snap-to-formation `MoveTowardsFormationPosition`, zero-write idle `CFleetMove::SerialPost`, persistent 8T 5-stage `CFleetMoveManager::MicroUpdate` (multi-stage-safe `ParallelTrackerGuard`), 8T `CShipAuraManager`, and `CShipSection::MicroUpdate` hangar fast-skip. | `test_v314_daily_micro.cpp` |
| 8 | `opt_v314_pops_trade.*` | `MTS_OPT_V314_POPS`, `MTS_OPT_V314_TRADE` | `MTS_V314_POPS_VERIFY`, `MTS_V314_TRADE_VERIFY` | **v3.14-Exclusive**: Accelerates pre-4.0 individual `CPop`/`CJobType` colony job-slot & weight evaluation (`CalcAvailableJobSlots`, `GetMaxJobSlots`, `UpdatePopJobWeights`, `CPop::CalcJobWeights`, single-pass AVX2 `CalcHousingUsage` & `CalcPoliticalPower`) plus physical starbase `CTradeRouteManager` bounded BFS (`0x01370050`) and trade pathfinding (`0x0136f110`). | `test_v314_pops_trade.cpp` |
| 9 | `opt_v314_render.*` | `MTS_OPT_S6_RENDER`, `MTS_RENDER_FAST_HZ`, `MTS_RENDER_SMOOTH_INTERACT` | — | Stage 6+6.5 visual/UI/input pipeline ported to v3.14: Adaptive Per-Parent Giant-Container GUI Mirror (`0x01816f70`), 4-group `CullIcons`, `(void*, float)` `CMapIconManager::Update`, 8T `CGui::HandleInput` pre-filter (preserving hover/focus), IAT `GetDoubleClickTime`, 4 Hz/2 Hz D3D11 drain-floor pacing, and `O(N)` `UpdateGalacticObjIcons`. | `test_v314_render.cpp` |
