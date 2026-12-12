# C++20, Win64 ABI, Detour & Multi-Threading Safety Guidelines

Every hook, in-place code patch, vtable guard, and parallel fast path in `stellaris_mt.dll` operates directly inside live `stellaris.exe` x64 process memory. A single register mismatch, misclassified vtable pointer, or L3-thrashing scratch table can cause silent gamestate divergence or crashes hours into a campaign. Follow every rule below without exception.

---

## 1. Prologue Verification, Stolen Bytes & RVA Non-Overlap

All hooks and patches go through `mts::mts_install_detour` and `mts::mts_apply_code_patch` (`mt/src/hook.cpp`, declared in `mt/src/mt_module.h`).

1. **Mandatory 12-Byte Prologue Signatures**:
   - Every detour site must declare an exact 12-byte `expected_sig[12]` array verified against the target binary (`V462_9281` or `V314_B9C5`) before writing any bytes.
   - Use `py -3 .github/Scripts/inspect_rva.py --target <4.6.2|3.14> --rva 0x...` to extract verified bytes and `.pdata` bounds directly from the PE image; never transcribe hex bytes by hand.
2. **`.pdata` Function Boundary & `+5` Null-Check Offset Rule**:
   - Standard function-entry detours must land on a valid `.pdata` (`IMAGE_DIRECTORY_ENTRY_EXCEPTION` `RUNTIME_FUNCTION`) `BeginAddress`.
   - **Exception for Short-Branch Null Guards**: If a function begins with `test rcx, rcx; je short +0x37` (`48 85 C9 74 37`, as in UCRT `_free_base` at `0x02220cdc` in v4.6.2 and `0x01c83a20` in v3.14), hooking byte `+0` is rejected (`HookStatus::ShortBranchInPrologue`). Verify the 5-byte prefix at `+0` and place the detour at **`+5`** (`0x02220ce1` / `0x01c83a25`), provided `+5` remains enclosed inside the same `.pdata` `RUNTIME_FUNCTION`, preserves exact Win64 entry `RSP` alignment (`RSP % 16 == 8`), and has `>= 5` branch-free stolen bytes.
3. **Capstone & `mts::decode_x64_insn` Stolen-Byte Rules**:
   - `mts::hook_engine_init` allocates `64 KiB` executable trampoline slabs within `±1.5 GiB` of `exe_base` so hooks use a 5-byte `E9 rel32` jump (falling back to 14-byte `FF 25 00 00 00 00 <abs64>` only if near-slab allocation is unavailable).
   - Stolen instructions spanning the patch window (`>= 5` bytes) must contain:
     - **Zero short branches** (`70..7F` `Jcc rel8`, `EB` `JMP rel8`, `E0..E3` `LOOP*`).
     - **Zero returns** (`C2`, `C3`, `CA`, `CB`).
   - RIP-relative memory operands (`ModRM mod == 00 && rm == 5`) and 32-bit relative branches (`E8`, `E9`, `0F 80..8F`) inside stolen bytes are automatically relocated by `hook.cpp` and checked for `int32_t` displacement range (`HookStatus::RelocationOutOfRange`).
   - Never jump from outside into the middle of the `[target, target + stolen_len)` window. When writing an in-place code patch (`mts::mts_apply_code_patch`, such as TTAS spinlock patches in `opt_scheduler.cpp` / `opt_v314_scheduler.cpp`), verify every backward/forward branch target inside the enclosing function so internal loop labels remain intact.
4. **Zero Cross-Module RVA & Byte-Range Overlap**:
   - No two optimization modules within the same target version (`v4.6.2` or `v3.14`) may detour or patch overlapping byte ranges `[rva, rva + span)`.
   - `mt/verify_all.py` statically enforces zero cross-module RVA collisions and zero byte-range overlaps. Probe timing hooks (`dllmain.cpp` / `v314_dispatch.cpp`) run *after* optimization modules and automatically skip already-detoured targets via `mts::mts_is_target_detoured`.

---

## 2. Windows x64 ABI & Floating-Point / Struct Return Exactness

1. **Positional Register Slots & Shadow Space**:
   - Microsoft x64 passes the first 4 arguments positionally:
     - Slot 0: `RCX` (integer/pointer) or `XMM0` (floating-point)
     - Slot 1: `RDX` or `XMM1`
     - Slot 2: `R8`  or `XMM2`
     - Slot 3: `R9`  or `XMM3`
   - Arguments 5+ live on the stack starting at `[RSP + 0x28]` upon function entry (`[RSP + 0x00]` holds the return address; `[RSP + 0x08 .. 0x27]` is the mandatory 32-byte home/shadow space). Before any `CALL`, `RSP` must be 16-byte aligned.
2. **Volatile Register Preservation in Assembly Thunks**:
   - In Win64 ABI, **`RAX, RCX, RDX, R8, R9, R10, R11`** AND **`XMM0, XMM1, XMM2, XMM3, XMM4, XMM5`** are volatile (`XMM6..XMM15` are non-volatile!).
   - Any transparent wrapper or MASM64 thunk (see `probe_enter_thunk` / `probe_exit_thunk` in `mt/src/trampoline.asm`) must save and restore `RAX..R11` and **`XMM0..XMM5`** on entry, save and restore `RAX, RDX, XMM0, XMM1` on exit, and restore `RSP` with **zero stack displacement** before transferring to the original trampoline so 5th+ stack arguments stay at their exact `[RSP + 0x28 + ...]` offsets.
3. **The `double` (`movsd`) vs `float` (`movss`) XMM ABI Trap**:
   - **NEVER guess whether a floating-point parameter or return value is `float` or `double`!**
   - In C++ `__fastcall` detours, declaring `float` instead of `double` generates 32-bit `movss` instead of 64-bit `movsd`, zeroing or corrupting the upper 32 bits of the IEEE-754 `double` in `XMM0..XMM3` when forwarding to `orig_fn` (or reading garbage as a `float` mantissa).
   - Always verify caller and callee disassembly:
     - `F2 0F 10` (`movsd`), `F2 0F 5C` (`subsd`), `66 0F 2F` (`comisd`) $\implies$ **64-bit `double`** (e.g., `ShouldRenderMidTickQpc` `0x00a44970` in `mt/src/opt_s5_daily.cpp`, where callers pass `0.001` via `movsd xmm1, [0x027a31f8]`).
     - `F3 0F 10` (`movss`), `F3 0F 5C` (`subss`), `0F 2F` (`comiss`) $\implies$ **32-bit `float`** (e.g., `CMapIconManager::Update(void*, float)` `0x012b60e0` in `mt/src/v314/opt_v314_render.cpp`).
4. **Hidden Return-Buffer (`sret`) Pointer Shifts**:
   - Under MSVC x64, returning any struct whose size is not in `{1, 2, 4, 8}` bytes — **or** any C++ class/struct of *any* size (including 8-byte `CFixedPoint` / `CString` wrappers!) that has a non-trivial copy constructor or destructor — passes a hidden return-buffer pointer:
     - For **free/static functions**, hidden `out_ptr` takes **`RCX`**, shifting explicit arguments right (`arg0 -> RDX`, `arg1 -> R8`, ...).
     - For **C++ non-static member functions**, MSVC x64 keeps `this` in **`RCX`** and passes hidden `out_ptr` in **`RDX`** (`arg0 -> R8`, ...)!
   - Always check whether the function returns `RAX` as an address written via `[rcx]` or `[rdx]` before writing its C++ function-pointer typedef.

---

## 3. `.rdata` Vtable Patching & Cross-Module Vtable Validation

1. **`VirtualProtect` Hygiene on `.rdata`**:
   - When patching a virtual method slot inside `stellaris.exe`'s read-only `.rdata` section, lock patch installation, call `VirtualProtect(slot_addr, sizeof(void*), PAGE_READWRITE, &old_prot)`, write the replacement pointer atomically, immediately restore `old_prot`, and call `FlushInstructionCache`. Record the original function pointer so dynamic unload can restore it.
2. **Allowing DLL Guard Addresses Alongside `[text_lo, text_hi)`**:
   - When sanitizing or validating polymorphic C++ objects (e.g., `seh_probe_live_trigger_ptr` for `CCompositeTrigger::CheckSynchronized` in `mt/src/opt_s4_ai.cpp`) against dangling/UAF pointers:
     - Checking `vptr in [rdata_lo, rdata_hi)` and `vptr[slot] in [text_lo, text_hi)` is **not enough** once our plugin patches a vtable slot in `.rdata`!
     - Any nested child object sharing or inheriting that patched vtable (such as a nested `AND`/`OR`/`NAND` `CCompositeTrigger` inside an outer composite trigger) now has `vptr[patched_slot] == &our_dll_hook_fn`, which resides in `version.dll`'s `.text` segment **outside** `stellaris.exe`'s `[text_lo, text_hi)`.
     - **Rule**: Every vtable validator that checks `[text_lo, text_hi)` on a slot we may patch **MUST explicitly whitelist our DLL hook/guard function VA(s)** (`vq[slot] == va_our_guard || (vq[slot] >= text_lo && vq[slot] < text_hi)`), and unit tests must include a cross-segment regression test placing the guard VA outside the simulated `[text_lo, text_hi)` range.

---

## 4. Concurrency, Thread Lifecycle, Scratch Memory & `SRWLock` Rules

1. **Never Spawn Threads in `DllMain`**:
   - Calling `CreateThread` inside `DllMain` (`DLL_PROCESS_ATTACH`) risks Windows loader-lock deadlock and prevents `ntdll!LdrpCallTlsInitializers` from initializing `stellaris.exe`'s PE `.tls` template on the worker thread before execution.
   - Always **lazy-initialize** persistent helper thread pools on their first simulation-phase invocation, and join/signal them cleanly in `shutdown_opt_*` only when `!process_terminating` (`lpReserved == nullptr`).
2. **Generation-Stamped Scratch Over Per-Call `_alloca` / `memset`**:
   - Vanilla Clausewitz pathfinders and BFS routines routinely allocate and zero 150–260 KiB on the stack per query.
   - Replace per-call clearing with `thread_local` (or per-worker) **generation-stamped flat vectors**: increment `uint32_t cur_gen` on each query (with a full `std::fill(..., 0)` wrap-around only when `cur_gen == 0`), treating a slot `u` as visited iff `visited_gen[u] == cur_gen`.
3. **`SRWLock` & Cached Negative-Sentinel Rule**:
   - Shared read-mostly caches (e.g., `CountryBypassSnapshot` in `mt/src/opt_ai.cpp`) must use `SRWLOCK` (`AcquireSRWLockShared` fast path, `AcquireSRWLockExclusive` build/publish path) or atomic epoch-stamped `std::shared_ptr` snapshots.
   - **Negative-Sentinel Invariant**: If building a snapshot encounters malformed, uninitialized, or out-of-range modded game data that forces a fallback to the vanilla trampoline, **do NOT return early without recording the failure**! Publish a cached **negative sentinel** for that `(epoch, key)` under the lock so subsequent queries on the same tick detect the sentinel under shared/lock-free read in `O(1)` instead of hammering `AcquireSRWLockExclusive` and repeating the failed build thousands of times per tick.
4. **Zero-RFO (Request For Ownership) Read-Before-Write Discipline**:
   - On multi-core Zen / Intel systems, blind atomic writes (`_InterlockedOr`, `LOCK XADD`) or unconditional writes of unchanged struct fields invalidate shared L3 cache lines across all cores (`RFO` coherence traffic).
   - Always read-test before writing: e.g., test whether dirty bit 29 is already set before `_InterlockedOr`, skip `SumCountry` `LOCK XADD` when delta is `0`, and skip writing back kinematics fields for stationary ships.

---

## 5. Cache-Hierarchy Law: L1/L2-Resident Sparse CSR vs Giant `O(N^2)` Tables

1. **Never Allocate Multi-Megabyte `O(N^2)` APSP or `O(K^3)` Portal Tables for Per-Country Queries**:
   - A dense `5,000 x 5,000` `int64_t` distance matrix takes `~196 MB`, and dense `O(K^3)` Floyd-Warshall portal tables blow up when late-game Overlord galaxies exceed `900+` hyper-relays (breaking any fixed `512`-portal cap and evicting the entire `32 MB` L3 cache on non-X3D CPUs such as Ryzen 5 7600X, Ryzen 7 9700X, Ryzen 9 9900X, and Intel Core CPUs).
2. **Use Compact L1/L2-Resident Sparse Forward & Reverse CSRs (`< 200 KB`)**:
   - Represent galaxy hyperlanes + country-usable bypasses as deduplicated **Forward + Reverse Compressed Sparse Row (CSR)** graphs (`< 50 KB` at 1,000 stars, `< 110 KB` at 1,000 stars + 920 relays, `< 250 KB` at 5,000 stars — fitting entirely inside a single Zen core's `512 KB–1 MB` L2 cache!).
   - Pair CSRs with a two-tier query strategy:
     - **1st touch of a cold source anchor**: Generation-stamped Bidirectional 4-ary Min-Heap Dijkstra (for weighted queries, terminating strictly at `top_fwd + top_bwd > best_dist` so equal-distance fewer-hop paths are never missed!) or Bidirectional Level-BFS (for hop-count queries).
     - **2nd+ touch of a hot source anchor**: Promote the source into a bounded per-thread (e.g., 8-slot LRU) **Resumable Single-Source Dijkstra/BFS** cache so multi-target AI evaluations from the same capital/fleet anchor amortize to `O(1)` lookups.

---

## 6. CPU Topology & Dual-CCD Scheduling Rules

`mts::query_cpu_topology` (`mt/src/topology.cpp`) populates `MtContext` (`is_amd_cpu`, `l3_group_count`, `is_asymmetric_vcache`, `vcache_ccd_mask`, `other_ccd_mask`). Scheduler and helper-pool code must distinguish **three** hardware classes:

1. **Single-CCD / Uniform Single-L3 CPUs** (`other_ccd_mask == 0`, e.g. `5800X3D`, `7800X3D`, `9800X3D`, `7700X`):
   - Keep simulation workers on `vcache_ccd_mask` with `MTS_SMT_THREADS` capped below full SMT saturation (default `12` on 8C/16T) to prevent L1/L2/L3 SMT thrashing.
2. **Asymmetric Dual-CCD 3D V-Cache CPUs** (`is_asymmetric_vcache == true && other_ccd_mask != 0`, e.g. `7950X3D`, `9950X3D`):
   - Pin the main simulation thread, `Normal`/`Short` `CPdxTaskPool` workers, and latency-critical simulation helper pools onto the **96 MB 3D V-Cache CCD (`vcache_ccd_mask`, CCD0)** to eliminate `~75 ns` cross-CCD Infinity Fabric latency.
   - Offload `BelowNormal` / `Long` background tasks onto **`other_ccd_mask` (CCD1)**.
3. **Symmetric Non-X3D Dual-CCD CPUs** (`!is_asymmetric_vcache && other_ccd_mask != 0`, e.g. Ryzen 9 `5900X`, `5950X`, `7900X`, `7950X`, `9900X`, `9950X`):
   - Both CCDs have identical 32 MB L3 caches (`2x6C` or `2x8C`). **Do NOT** artificially restrict `Short`/`Normal` simulation workers or `S6Render` UI helper workers to `vcache_lp_count - 1` (single CCD0) by default! Let short/UI pools utilize physical cores across both CCDs unless the user explicitly configures single-CCD affinity, while routing `BelowNormal`/`Long` background tasks to `other_ccd_mask` (CCD1).
   - **Priority Floor Law**: Always keep background `BelowNormal` / `Long` workers at **`THREAD_PRIORITY_BELOW_NORMAL`** — **never** demote them to `THREAD_PRIORITY_LOWEST`, which can starve async border/mesh tasks on which `CInGameIdler` eventually waits!
