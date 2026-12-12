# Clausewitz Simulation Tick Model, Sparse `CEntityPool` Handles, PE TLS & `MidTickRender`

Understanding how Stellaris's Clausewitz engine advances simulation ticks, indexes entities in memory pools, manages Thread-Local Storage across versions, and interleaves UI frames inside heavy ticks is essential before writing any simulation or rendering hook.

---

## 1. Clausewitz Simulation Tick Hierarchy (`1 Day = 10 Ticks`) vs `CDate` Hours

Do not confuse **simulation loop sub-ticks** with **`CDate` calendar storage units**:

1. **Simulation Tick Cadence (`AdvanceTick`, `1 day = 10 ticks`)**:
   - In Stellaris, **1 game day consists of 10 simulation sub-ticks** (`0..9`).
   - `CGameState::AdvanceTick` (`0x002ee290` in v4.6.2; `0x00165e10` in v3.14) executes once per sub-tick:
     - **`MicroUpdate`** (`0x002ef750` v4.6.2 / `0x001671a0` v3.14): Executes on **all 10 sub-ticks per day** (`3,600` times per game year!) — fleet kinematics, ship rotation/formation, combat, projectiles/missiles, hangars, and ship auras. Even a `50 us` overhead in `MicroUpdate` costs `180 ms/year`!
     - **`DailyUpdate`** (`0x002f9ac0` v4.6.2 / `0x0016ffa0` v3.14) & **`UpdateAI`** (`0x003015a0` v4.6.2 / `0x00176ef0` v3.14): Execute **once per game day** (`360` times per game year).
     - **`MonthlyUpdate`** (`0x002fe420` v4.6.2 / `0x00174630` v3.14): Executes **once every 30 days** (`12` times per game year; economy, demographics/jobs, diplomacy).
     - **`YearlyUpdate`** (`0x002ffd60` v4.6.2 / `0x00175560` v3.14): Executes **once every 360 days**.
   - **`ticks_per_turn` (`tpt`)**:
     - Interactive normal play runs `tpt=1` (`CInGameIdler::Update` advances 1 sub-tick per outer loop iteration, rendering between sub-ticks or via `MidTickRender`).
     - Console `ticks_per_turn 10` advances all 10 sub-ticks of a day per outer frame (used for pure-simulation throughput isolates).
2. **`CDate` Internal Integer Representation (`24` Hour-Units/Day, `360` Days/Year)**:
   - `CGameState` stores the current calendar date (`+0x0c0` in v4.6.2; `+0x0a8` in v3.14) in 24-hour units offset from epoch `0x029c55c0` (`raw_days = (date_ticks - 0x029c55c0) / 24`, `12` months $\times$ `30` days = `360` days/year; see `decode_stellaris_date` in `mt/src/probe.cpp`).

---

## 2. `CEntityPool` Sparse Handle Bounds vs `CGameState` Active Counts

Clausewitz manages core entities (`CGalacticObject`, `CFleet`, `CShip`, `CPlanet`) via generation-tagged handles indexing into a `CEntityPool`:
- A 32-bit handle packs a **pool slot index** in the low bits (e.g., `handle & 0xFFFFu` or `handle & 0x00FFFFFFu`) and a **generation tag** in the upper bits.
- **CRITICAL INVARIANT (`max_id + 1` vs `num_sys`)**:
  - `CGameState`'s active array size (e.g., `num_sys` at `[gs + 0x38c]` in v4.6.2 or `[gs + 0x544]` in v3.14) counts **currently alive/placed entities** — it is **NOT** the upper bound of valid pool slot indices!
  - During galaxy generation or mid/late-game system spawning/destruction, entity pool slots become **sparse**: e.g., a 1,000-star save may have `num_sys == 980` active stars while valid `CGalacticObject` handles occupy slots `0 .. 999` (`gal_pool->max_id == 999`, triangular distance-matrix dimension `M = max_id + 1 = 1000`).
  - **Rule**: Whenever indexing any flat lookup table, BFS `visited_gen` array, epoch dedup array, or CSR vertex array by **entity handle slot index**, ALWAYS size and range-check against the pool's true slot upper bound (`pool->max_id + 1` / `pool->capacity`, or triangular matrix dimension `row_offsets.size + 1`), **never** against `num_sys`! Always pair index range checks with generation-tag verification in the pool slot.

---

## 3. PE Thread-Local Storage (`.tls`): `v4.6.2` Dynamic TLS vs `v3.14` `/GA` Slot-0 TLS

`stellaris.exe` stores critical per-thread engine state in native Windows PE Thread-Local Storage (`TEB->ThreadLocalStoragePointer` at `gs:[0x58]`, read via `__readgsqword(0x58)`). However, the two target binaries were compiled with different MSVC TLS models:

1. **Stellaris v4.6.2 (`9281`) — Multi-Slot Dynamic/Static PE TLS (`AddressOfIndex` RVA `0x0334f560`)**:
   - Large (>67 KiB) TLS block containing AI bypass scratch (`+0x378`), `NativeOpinionCache*` (`+0x10628`), `SThreadInfo` init/main flags (`+0x10630`, `+0x10648`), and worker thread markers (`+0x10650`, `+0x10658`).
   - Always read `uint32_t idx = *(const uint32_t*)(exe_base + 0x0334f560)` and index `((uintptr_t*)__readgsqword(0x58))[idx]`.
2. **Stellaris v3.14.1592653 (`b9c5`) — MSVC `/GA` Direct Slot-0 PE TLS (`AddressOfIndex` RVA `0x02aefd20`, `504` Bytes)**:
   - Compiled with `/GA` (Optimize for Windows Application), where `*AddressOfIndex` is `0` (`504`-byte TLS template) and hot instructions in `stellaris.exe` directly dereference slot 0 (`mov rax, gs:[58h]; mov rcx, [rax]`) for state such as AI diplomacy opinion-cache flags (`+0x178` init bitmask, `+0x17c` `use_global` byte).
   - Still read `uint32_t idx = *(const uint32_t*)(exe_base + 0x02aefd20)` (`0` in live `stellaris.exe`) and check `tls_array != nullptr && tls_array[idx] != 0` before touching offsets.
3. **Custom Helper Worker Thread Rules (`CreateThread` + FLS)**:
   - Whenever an optimization module spawns persistent `CreateThread` workers (outside `DllMain`), Windows `ntdll!LdrpCallTlsInitializers` automatically allocates and initializes `stellaris.exe`'s PE `.tls` block for every worker thread before its thread entry runs.
   - If a worker calls game functions that consult thread-scoped caches (such as `opinion_level` triggers reading `NativeOpinionCache*` in TLS, or `CPdxDebugTracker`), the worker must bind/initialize its thread-local cache pointer before invoking the game routine and restore/clean it up afterward.
   - `mimalloc` in `stellaris_mt.dll` is compiled with `/DMI_WIN_USE_FLS` so its per-thread heap destructor uses Win32 Fiber-Local Storage (`FlsAlloc`) and never touches PE `.tls` slot `0`.

---

## 4. `g_bInParallelBlock` / `CPdxDebugTracker` Multi-Stage Guard Invariant

Clausewitz enforces thread-safety assertions around unsynchronized global RNG calls via a global parallel-block flag (e.g., `g_bInParallelBlock` / `g_bRandomForbidden` at `[0x0228fa64]` in v3.14, paired with `CPdxDebugTracker` phase bitmasks):
- If a parallel stage sets `*in_par_ptr = 1` and fails to restore `*in_par_ptr = 0` when returning to serial execution, every subsequent serial `CRandom` call spams `"Calling random inside forbidden area!"` into Paradox's `error.log`.
- **Multi-Stage RAII Guard Rule**: When a custom multi-stage parallel pipeline (such as 5-stage `CFleetMoveManager::MicroUpdate`) enters multiple back-to-back parallel stages using a single `ParallelTrackerGuard` instance (`enter(stage1_mask)` $\rightarrow$ `exit_stage(false)` $\rightarrow$ `enter(stage2_mask)` $\rightarrow$ `exit_stage(true)`), **`saved_in_par` and `saved_phase_mask` MUST be captured ONLY on the initial transition from inactive to active (`!saved_valid_`)**! Overwriting `saved_in_par` on Stage 2 captures `1` instead of `0` and leaks `g_bRandomForbidden == 1` into serial execution.

---

## 5. `MidTickRender`, Hover/Focus State & the D3D11 Command-Queue Drain Floor

To keep the UI responsive during heavy late-game days, Stellaris calls `MidTickRender` (`0x002e8420` in v4.6.2; `0x00161a20` in v3.14) from dozens of checkpoints inside `AdvanceTick`, `DailyUpdate`, and `UpdateAI`, in addition to outer frame rendering in `CInGameIdler::Render` (`0x00a3b140` v4.6.2 / `0x006f4bd0` v3.14).

When modifying render pacing (`opt_s6_render.cpp` / `opt_v314_render.cpp`), `ShouldRenderMidTickQpc` (`0x00a44970` in `opt_s5_daily.cpp`), or `MidTickRender` Hz limiters:

1. **Distinguish `MidTickRender` from Outer `CInGameIdler::Render`**:
   - `ShouldRenderMidTickQpc` (`0x00a44970`) is called **both** during mid-tick checkpoints (`in_midtick != 0`) **and** during outer `CInGameIdler::Render` (`in_midtick == 0`). Never let a mid-tick pre-gate abort a scheduled outer render frame!
2. **Preserve `CGui` Hover & Focus Pointers on Skipped Visible Frames (`Issue #3`)**:
   - When skipping `CGui::HandleInput` on an idle `MidTickRender` or fast-forward paced frame while the game window is **visible**, **NEVER** zero `CGui::m_pTopHoveredElement` (`+0x180`), `m_HoveredElements.m_nSize` (`+0x19c`), or `m_pFocusedElement` (`+0x1f8`)! Clearing them causes active hover tooltips, nested lockable popups, and focused text boxes to strobe/flicker on every skipped frame. Only clear hover state when the window is genuinely minimized.
3. **Mandatory Periodic D3D11 / Gfx Drain Floor (`S6R5b`)**:
   - `CInGameIdler::Update` queues per-tick graphics/staging updates even when the game window is minimized or `MTS_RENDER_FAST_HZ=0` is set.
   - Starving `CInGameIdler::Render` 100% prevents `GfxNewFrame` and D3D11 `EndFrame` from draining those staging buffers, leaking `~180 MB/s` (`52+ GB` WorkingSet in 6 minutes on a 5,000-star galaxy).
   - **Rule**: Always enforce a periodic outer-render drain floor (**`4 Hz` / `250 ms` when minimized; `2 Hz` / `500 ms` when `fast_hz == 0`**) with mid-tick throttling bypassed on that drain frame so D3D11/Gfx queues stay flat indefinitely.
4. **Smooth Interactive Frame Budget (`S6R7`, `Issue #1`)**:
   - Trigger smooth-interaction tick budgeting (`16 ms` / ~60 Hz) **only** on active camera zoom/pan (`cam_diff` while focused/cursor inside) or Galaxy $\leftrightarrow$ Solar-System view switches (`sys_diff`) — never on a 1-pixel stationary cursor wiggle or pressing Spacebar to unpause, while still waking full native render FPS immediately on any queued OS input event (`events->count > 0`).
