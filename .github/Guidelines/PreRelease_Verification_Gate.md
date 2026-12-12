# Mandatory Pre-Release Verification Gate

> **Golden Rule**: **NEVER** tag or publish a release (`v*`) from offline unit tests or static signature checks alone. Every release candidate must pass all **5 stages** below — culminating in a clean-room `git worktree` build of `HEAD` and live downstream execution inside `stellaris.exe`.

---

## Why Offline Unit Tests Alone Are Never Enough

Several of the highest-impact bugs caught in this project passed 100% of synthetic C++ unit tests before failing or regressing inside a real `stellaris.exe` session:
- **Cross-Segment Vtable Rejection (`bc2d804`)**: Patching `CCompositeTrigger::CheckSynchronized` in `.rdata` caused nested composite triggers (`AND` inside `OR`) to hold `version.dll`'s guard VA in slot `25`, outside `stellaris.exe`'s `[text_lo, text_hi)` — only visible when loading real complex nested triggers or via an explicit cross-segment test.
- **Minimized / `fast_hz=0` D3D11 Command-Queue Leak (`b05e2f8`)**: Skipping `CInGameIdler::Render` 100% passed unit pacing logic tests while starving `GfxNewFrame` / D3D11 staging buffer reclamation in live 5,000-star runs (`~180 MB/s` WorkingSet climb).
- **Hover Tooltip Flicker on `MidTickRender` (`bb42c12`, Issue `#3`)**: Clearing `CGui::m_pTopHoveredElement` during skipped `MidTickRender` frames caused visible tooltip strobing during live unpaused hover.
- **Sparse `CEntityPool` Handle Indices vs `num_sys`**: Late-game saves where `num_sys == 980` placed stars still have active star handles in slots `980..999` (`max_id == 999`), caught immediately by live shadow verification (`MTS_DAILY_VERIFY=1`).

---

## Stage 1 — Clean-Room `git worktree` Build of Committed `HEAD`

Never package or test a release candidate from a dirty working copy that may rely on uncommitted headers, stale `.obj` files, or local untracked files.

1. Confirm `git status` is clean on the release commit and `mts::kMtsPluginVersion` in `mt/src/version_info.h` matches the target tag (`vX.Y.Z`).
2. Build `HEAD` in an isolated temporary `git worktree` (automated via `& "$PWD\.github\Scripts\verify_static.ps1" -CleanWorktreeBuild`):
   ```powershell
   $wt = Join-Path $env:TEMP ("mts_cleanroom_" + [guid]::NewGuid().ToString("N").Substring(0,8))
   git worktree add --detach $wt HEAD
   try {
       Push-Location $wt
       cmd.exe /c build.bat
       if ($LASTEXITCODE -ne 0) { throw "Clean-room build.bat failed!" }
   } finally {
       Pop-Location
       git worktree remove --force $wt
   }
   ```
3. Verify zero compiler errors, zero linker warnings, and clean generation of both `mt\build\stellaris_mt.dll` and `<worktree>\build\version.dll` + `<worktree>\build\stellaris_mt.ini`.

---

## Stage 2 — Dual-Target Static Disassembly & PE Audit (`verify_all.py`)

Run `mt/verify_all.py` (or `& "$PWD\.github\Scripts\verify_static.ps1"`) against the clean-room `stellaris_mt.dll` and all available local target binaries:

```powershell
python mt\verify_all.py --target 4.6.2 --exe "<path-to-Stellaris_4.6.2>\stellaris.exe"
python mt\verify_all.py --target 3.14  --exe "<path-to-Stellaris_3.14>\stellaris.exe"
```

Every item below must pass with **`0 error(s)`**:
- **PE Header & `.tls` Invariants**:
  - `v4.6.2 (9281)`: `TimeDateStamp == 0x6b12a621`, `SizeOfImage > 0x03500000`, PE TLS `AddressOfIndex` RVA `== 0x0334f560`.
  - `v3.14.1592653 (b9c5)`: `TimeDateStamp == 0x67e6baf7`, `SizeOfImage == 0x03011000`, PE TLS `AddressOfIndex` RVA `== 0x02aefd20` (`504 B` `/GA` slot-0 template).
- **Probe & Optimization Module Disassembly Audit**:
  - `5` inner / `18` outer probe hook partition (`AdvanceTick` at index `0`).
  - **100%** of detour and patch sites across all 11 v4.6.2 modules and all 9 v3.14 modules match expected bytes, have `stolen >= 5B` with `0` short branches and `0` `ret` instructions, and have **`0` cross-module RVA collisions or byte-range overlaps**.
- **Built DLL PE Contract**:
  - Machine `0x8664` (`AMD64`), `IsDLL == True`.
  - Imports strictly within `{'KERNEL32.DLL', 'USER32.DLL', 'ADVAPI32.DLL'}`.
  - All **`17/17`** `System32\version.dll` forwarder exports verified.
- **Batch Script Hygiene**:
  - `build.bat` and `mt\build.bat` are strictly 7-bit ASCII + `CRLF`, and `mt\build\stellaris_mt.ini` does not exist.

---

## Stage 3 — Complete Standalone Unit Test Matrix (`19/19` Suites)

Run every compiled `mt\build\test_*.exe` suite (`0` failures across all assertions):
- **Core (`2`)**: `test_hook.exe`, `test_target_detect.exe`
- **v4.6.2 (`11`)**: `test_distmatrix.exe`, `test_allocator.exe`, `test_scheduler.exe`, `test_ai.exe`, `test_daily.exe`, `test_micro.exe`, `test_s4_daily.exe`, `test_s4_micro.exe`, `test_s4_ai.exe`, `test_s5_daily.exe`, `test_s6_render.exe`
- **v3.14 (`6`)**: `test_v314_alloc_math.exe`, `test_v314_scheduler.exe`, `test_v314_graph_ai.exe`, `test_v314_daily_micro.exe`, `test_v314_pops_trade.exe`, `test_v314_render.exe`

---

## Stage 4 — Live `stellaris.exe` Downstream Consumer Validation

Deploy the newly built `version.dll` + `stellaris_mt.ini` into the local test installation(s) (`v4.6.2` and, whenever shared core or `v314/*` changed, `v3.14.1592653`) and execute all three live checks:

1. **Live New-Game Boot & Early Tick Check**:
   - Start a fresh galaxy, unpause on Fastest speed, pan/zoom the camera, enter/exit Solar System View, and hover UI tooltips (top bar resources, technology, fleet outliner).
   - Confirm `stellaris_mt.log` prints the exact `TARGET: ...`, `ver=vX.Y.Z`, and `installed=1 hooks_failed=0` for every enabled module.
   - Confirm **`0` tooltip flicker**, **`0` camera stutter**, and **`0` false-positive trigger sanitizations** (`uaf_children_sanitized=0` on clean saves).
2. **Live Late-Game Save Load & Multi-Month Simulation**:
   - Load a heavy mid/late-game save (e.g. 1,000–5,000 stars) and simulate at least 60–360 days.
   - Confirm save-load acceleration (`distmatrix`), flat physical memory (`WorkingSet` does not climb unboundedly while visible or minimized), and `0` crashes on clean exit.
3. **Live Shadow Verifier Sweep (`MTS_*_VERIFY=1`) & Engine `error.log` Audit**:
   - Enable the runtime shadow verifiers corresponding to every modified subsystem (e.g. `MTS_AI_VERIFY=1`, `MTS_DAILY_VERIFY=1`, `MTS_MICRO_VERIFY=1`, `MTS_S4_DAILY_VERIFY=1`, `MTS_S4_MICRO_VERIFY=1`, `MTS_S4_AI_VERIFY=1`, `MTS_S5_DAILY_VERIFY=1`, `MTS_V314_POPS_VERIFY=1`, `MTS_V314_TRADE_VERIFY=1`).
   - Run through multiple daily/monthly boundaries on a populated save and verify:
     - **`0` shadow mismatches** in `stellaris_mt.log` / `MTS_PROBE_OUT` JSON.
     - **`0` new engine thread-safety warnings** in Paradox's `logs\error.log` (specifically `0` `"Calling random inside forbidden area!"` lines).

---

## Stage 5 — Release Packaging & Checksum Sanity

Before pushing a `v*` tag to trigger `.github/workflows/release.yml`:
1. Confirm `mt/dist/stellaris_mt.ini.example`, `mt/dist/README.md`, `README.md`, `README.zh-CN.md`, and `.github/workflows/release.yml` release notes match the new tag's feature set and target game build(s).
2. Confirm the flat archive contract (`7` root entries: `version.dll`, `stellaris_mt.ini`, `stellaris_mt.ini.example`, `INSTALL.md`, `LICENSE`, `THIRD_PARTY_NOTICES.md`, `SHA256SUMS.txt` — never nested inside a subfolder).
