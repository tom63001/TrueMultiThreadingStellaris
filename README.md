# Stellaris Multi-Thread Optimizer (`stellaris_mt`)

[![Build & Test](https://github.com/tom63001/TrueMultiThreadingStellaris/actions/workflows/ci.yml/badge.svg)](https://github.com/tom63001/TrueMultiThreadingStellaris/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/tom63001/TrueMultiThreadingStellaris?label=Release&color=brightgreen)](https://github.com/tom63001/TrueMultiThreadingStellaris/releases/latest)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**English** | [简体中文](README.zh-CN.md)

Plug-and-play native C++20 runtime performance & multi-threading optimizer for **Stellaris v4.6.2 "Corona Borealis" (checksum `9281`)** on Windows x64 — zero gameplay rule cuts, **bit-exact operator equivalence verified by 150M+ live shadow checks & 30-day SHA-256 gamestate parity**, and plug-and-play 2-file deployment (`version.dll` + `stellaris_mt.ini`).

> [!NOTE]
> **Disclaimer**: This is an **unofficial, free, non-commercial, open-source** research & performance optimization project. It is **not affiliated with, endorsed by, or supported by Paradox Interactive**. It contains **zero** Paradox game assets, does not unlock DLCs, does not bypass DRM, and modifies no game files on disk. Every hook enforces strict x64 machine-code signature checks and safely refuses to patch on unsupported game versions.

---

## Verified A/B Benchmark Highlights

Measured on **AMD Ryzen 7 5800X3D (8C/16T, 96 MB 3D V-Cache)** + **RTX 4080**:

### 1. Live 5,000-Star Galaxy A/B — Stellaris v4.6.2 (`9281`, Year 2300)

Native Stellaris **v4.6.2 (`9281`)**, 5,000-star galaxy (`4,971` star systems, `53,296` planets, `35` starting empires / `177` countries, `596` colonies, `15,090` fleets, `21,494` ships, `95` megastructures), naturally evolved `2200 -> 2300`, tested `2300.01.01 -> 2301.01.02` (`360d`) with `ticks_per_turn=1` and real visible D3D11 rendering (`1260×1080`):

| Metric (`2300.01.01 -> 2301.01.02`, `360d`, `tpt=1`) | Vanilla v4.6.2 | Full MT (Stage 3A–6.5, Smart 30Hz) | Speedup |
|---|---:|---:|---:|
| **Save Load** | `483.42 s` (`8m 03s`) | **`41.61 s`** | **`11.62×` faster** |
| **1-Year Live Sim (`360d`, `tpt=1`)** | `371.70 s` (`6m 11.7s`) | **`111.68 s` (`1m 51.7s`)** | **`3.33×` faster** |
| **Average Sim Speed** | `1,032.5 ms/day` | **`310.2 ms/day`** | **`3.33×` throughput** |

- **Long-Run Stability (v4.6.2)**: Continuous 80-year 5,000-star galaxy evolution (`2220 -> 2300`, `65 min`, `5.05B` `mimalloc` allocations) completed with **`0` crashes** and flat physical memory (**`PeakWS = 5,268 MB`**), including the Stage 6 `S6R5b` periodic D3D11/Gfx drain-floor fix.

### 2. Late-Game 5,000-Star Galaxy — Stellaris v4.6.1 (`25d2`, Year 2700)

Stellaris **v4.6.1 (`25d2`)**, `-rng_seed=42`, 5,000-star late-game galaxy (Year 2700, `53,678` ships, `7,282` fleets, `36` active wars):

| Configuration | Save Load | 1-Year Sim (`360d`) | Speedup vs Vanilla `tpt=1` |
|---|---:|---:|---:|
| Vanilla (`tpt=1`, live render) | `492.2 s` | `547.11 s` | `1.00×` |
| Vanilla (`tpt=10`, pure sim) | `520.5 s` | `394.38 s` | `1.39×` |
| **Full MT Stage 3A–5 (`tpt=10`, pure sim)** | **`52.4 s` (`9.9×`)** | **`120.65 s`** | **`4.53×`** (`3.27×` vs `tpt=10`) |
| **Full MT Stage 3A–6.5 (`tpt=1`, live D3D11 + Smart 30Hz)** | **`~50 s` (`~10×`)** | **`~126 s`** *(40d rate)* | **`~4.34×`** (live playable!) |
| **Full MT Stage 3A–6.5 (`tpt=1`, live D3D11 + Smart 15Hz)** | **`~50 s` (`~10×`)** | **`~118 s`** *(40d rate)* | **`~4.63×`** (live playable!) |

- **Sub-phase speedups (5,000-star Y2700)**: Save-load distance matrix **`~10×`**, `UpdateAI` **`10.61×`**, `WaitGroup::Wait` **`4.32×`**, `DailyUpdate` **`2.89×`**, OS page faults **`-12.7×`**, unthrottled pure 2D/UI render **`-17.7%`** (`10.19 s -> 8.38 s`), Smart 30Hz render **`-51.7%`** (`10.19 s -> 4.93 s`).

### 3. Real-World 100-Year Modded Playthrough — Stellaris v4.6.1 (`25d2`, 10 Mods)

Stellaris **v4.6.1 (`25d2`)**, `-rng_seed=42`, `2200 -> 2300`, 1080p visible window, `tpt=1`, with 10 heavy v4.6+ Steam Workshop mods active simultaneously (**Gigastructural Engineering 4.6**, **NSC3**, **UI Overhaul Dynamic**, **Dark Blue UI Remake + Patch**, **Core Framework of Kasako**, **Better Performance & Utilities**, **31 Tradition + 32 AP Slots**, **Universal Game Rules Patch**, **Beautiful Universe v2.0**; `medium` 600-star galaxy, 12 empires):

| Metric (`2200.01.01 -> 2300.01.02`, 36,000 days) | Vanilla + 10 Mods | Full MT (Stage 3A–6.5, 30Hz) + 10 Mods | Improvement |
|---|---:|---:|---:|
| **100-Year Sim Wall Time** | `49.03 min` (`2,941.8 s`) | **`30.75 min` (`1,845.1 s`)** | **`1.59×` (`-18.3 min` saved)** |
| **Average Throughput** | `81.72 ms/day` (`2.04 yr/min`) | **`51.25 ms/day` (`3.25 yr/min`)** | **`+59.4%`** |
| **Sim Effective CPU Cores** | `2.93 cores` | **`4.55 cores`** | **`+55.1%` multi-core scaling** |
| **Peak Physical RAM (`PeakWS`)** | `8,384 MB` | **`6,195 MB`** | **`-2.19 GB` (`-26.1%`)** |
| **OS Page Faults** | `4,542,792` | **`2,579,394`** | **`-43.2%`** |
| **Stability & Errors** | `0` crashes (`12,267` mod log lines) | **`0` crashes** (1.83B allocs, 11.2B triggers) | **100% crash-free** |

### 4. Hard Correctness & Determinism Verification

- **Bit-exact SHA-256 parity**: 30-day short-window test saves match Vanilla **byte-for-byte** in uncompressed `debug_dumpgamestate` (v4.6.2: `9,529,518 bytes`, `0` diffs, `3,846,550` live shadow checks `0` mismatches; v4.6.1: `9,660,596 bytes`, `674,562 / 674,562` lines, `0` diffs). *(Note: over long multi-year runs or different frame-rate cadences, Stellaris's stock wall-clock AI budget naturally diverges even between consecutive Vanilla runs.)*
- **Live Modded Shadow Verification**: **`149,704,259` live shadow checks** across all 8 runtime verifiers (`MTS_*_VERIFY=1`) with all 10 v4.6+ mods enabled -> **`0` mismatches**.
- **Static & Unit Tests**: All **153 verified hook/patch sites** pass Capstone x64 disassembly & signature audit on v4.6.2 (`mt/verify_all.py`: `0 error(s)`), **12/12 C++ unit test suites PASS**, DLL imports strictly within `KERNEL32 / USER32 / ADVAPI32` with 17/17 `version.dll` proxy exports.

---

## Quick Install & How to Use (No Mod Activation, Zero Launch Options)

### Step 1: Open Your Stellaris Game Folder
In your **Steam Library**, right-click **Stellaris** → **Manage** → **Browse local files** to open the root installation folder containing `stellaris.exe` (e.g. `...\SteamLibrary\steamapps\common\Stellaris\`).

### Step 2: Extract Directly Next to `stellaris.exe`
Download **`stellaris_mt_v4.6.2_win64.zip`** from [**GitHub Releases**](https://github.com/tom63001/TrueMultiThreadingStellaris/releases/latest) and extract its contents **directly into the folder containing `stellaris.exe`** (do **not** place them inside a nested `stellaris_mt_v4.6.2_win64\` subfolder):

```text
Stellaris/
├── stellaris.exe              <-- Vanilla game executable (untouched)
├── version.dll                <-- Multi-thread optimizer DLL (auto-loaded on game launch)
├── stellaris_mt.ini           <-- Ready-to-use configuration file (edit in Notepad if needed)
└── stellaris_mt.ini.example   <-- Backup reference template
```

> *(Note: If you built from source or only extracted `stellaris_mt.ini.example`, rename/copy it to `stellaris_mt.ini`. If Windows File Explorer hides known file extensions, make sure the filename is `stellaris_mt.ini` and not `stellaris_mt.ini.txt` or `stellaris_mt.ini.example`.)*

### Step 3: (Optional) Tune `stellaris_mt.ini` for Your CPU
The included `stellaris_mt.ini` works **out of the box**, or you can open it in Notepad to pick a hardware preset:
- **Single-CCD AMD 3D V-Cache (`5800X3D` / `5700X3D` / `7800X3D` / `9800X3D`) or standard 6–8 core CPUs** — **active by default; no edits needed**.
- **Dual-CCD AMD 3D V-Cache (`7950X3D` / `9950X3D`)** — scroll down to `[preset_dual_ccd_x3d]`, delete the leading `# ` on each line in that block, and save (pins simulation to the 96 MB V-Cache CCD0 and routes background jobs to CCD1).
- **Intel 12th/13th/14th-Gen Hybrid / Core Ultra / Other Multi-Core CPUs** — scroll down to `[preset_intel_hybrid]`, delete the leading `# ` on each line in that block, and save.
- *(Recommended optional boost)* Delete the leading `# ` on `# MTS_RENDER_FAST_HZ = 30` under `[render_stage6]` for even faster hands-off Fastest-speed Galaxy-Map simulation (instantly restores full native 60–240 FPS on any mouse move, wheel zoom, click, pause, or solar-system view).

### Step 4: Launch Stellaris Normally & Verify It Is Active
1. **Just click Play**: Launch Stellaris normally from Steam or the Paradox Launcher — **you do NOT need to enable any mod in the Paradox Launcher, and you do NOT need any Steam launch options** (Ironman, checksum `9281`, existing saves, and mods all work seamlessly).
2. **Verify it is working**: Once the game starts, **`stellaris_mt.log`** is created automatically next to `stellaris.exe`. Open it in Notepad and confirm:
   - `CONFIG: loaded ... keys from ...\stellaris_mt.ini`
   - Every enabled module reports `OPT MODULE ... enabled=1 installed=1 ... hooks_failed=0`

> **Troubleshooting**: If **`stellaris_mt.log` does not appear** after launching Stellaris, verify that `version.dll` and `stellaris_mt.ini` sit directly next to `stellaris.exe` (not inside a subfolder).
>
> Prefer compiling `version.dll` yourself? See [Build From Source](#build-from-source-windows-x64) below.

### Uninstall
Close Stellaris and delete `version.dll`, `stellaris_mt.ini`, and `stellaris_mt.log` (plus `stellaris_mt.ini.example`) from the Stellaris folder. Zero game files or saves are modified.

*(See [mt/dist/README.md](mt/dist/README.md) and [mt/dist/stellaris_mt.ini.example](mt/dist/stellaris_mt.ini.example) for all 42 fine-grained module toggles and troubleshooting options.)*

---

## Architecture Overview (11 Modules · 153 Verified Sites)

| Stage | Modules | Key Optimizations |
|---|---|---|
| **Stage 3A — Core Runtime** | `opt_distmatrix`, `opt_allocator`, `opt_scheduler` | 16T parallel CSR Dijkstra galactic distance matrix (`10×+` save load); Microsoft `mimalloc` thread-local allocator (`250×` multi-thread alloc throughput, `-2.2 GB` RAM); Clausewitz `WakeFix` + lock-free `TaskSlab` + 5 in-place TTAS spinlock patches + Zen PAUSE tuning + X3D V-Cache CCD pinning & BelowNormal worker capping. |
| **Stage 3B — Simulation Overhaul** | `opt_ai`, `opt_daily`, `opt_micro` | `GalaxyPortalGraph` O(1) bypass/wormhole/gateway distance table + LPT country dispatch + diplo TLS fix; sector BFS & parallel ship recalc + AVX2 modifier scan + system access cache + parallel `CountryFocus`; parallel `ShipMicroSerial` + exact 157,081-entry `Sin` LUT + zero-copy ship batches. |
| **Stage 4 — Deep Parallelism** | `opt_s4_daily`, `opt_s4_micro`, `opt_s4_ai` | Parallel `any_relation`, empty-bucket modifier skip, sensor/visibility & sector caches, AVX2 ship regen; 8T CCD0 `FleetMove` (zero-write stationary skip), parallel `Aura` + Murmur3 diff, O(1) counter-PRNG, Combat/Hangar fast paths; worker sentinel spin-storm fix, resumable Dijkstra + bypass cache (`8192` slots), fleet sort dedup, `NPlanetJobs` hash cache, iterative `CTrigger` AST evaluator. |
| **Stage 5 — Daily Fusion & Zero-RFO** | `opt_s5_daily` | Empty `DelayedEvents` O(1) skip & dead-code removal; fused 3-in-1 `CalcRegenAll` & `CalcPower` + HSA carry-over cache (`16384`-slot TLS LUT for heavy modpacks); `FleetPar` LPT + `ShipRecalc` epoch dedup; zero-RFO `CModifier` merge/clone + leaf `MarkDirty` skip; sparse incremental `CloakDetect` + Pass2/Pass4 overhaul. |
| **Stage 6 & 6.5 — 2D GUI & Interactive Smoothness** | `opt_s6_render` | `S6R1v4` Adaptive Per-Parent Giant-Container Mirror (8T parallel visibility pre-scan, 99.6–99.99% hit rate, immune to HUD churn); zero-alloc `CullIcons`; `S6R3b-v2` 8T parallel 176k-widget `HandleInput` pre-filter; `S6R6` `O(N)` solar-system-entry icon compaction (`~80 ms -> ~15 µs` freeze fix) + 67% off-screen viewport gating; `S6R4` cached `GetDoubleClickTime`; `S6R7` smooth zoom/pan/system-entry frame budget; `S6R5` lock-step Smart 30Hz Galaxy FF pacing (with `S6R5b` periodic D3D11/Gfx drain floor) + zero-syscall minimized skip. |

---

## Build From Source (Windows x64)

Requirements: **Visual Studio 2022** (C++ Desktop / MSVC x64 + MASM64 `ml64.exe`).

Run `build.bat` in the repository root:

```bat
build.bat
```

Outputs:
- `build\version.dll` & `build\stellaris_mt.ini` (ready to copy directly next to `stellaris.exe`)
- `mt\build\stellaris_mt.dll` & `mt\build\version.dll`
- `mt\build\rip_profiler.exe` (multi-thread x64 stack-walk sampling profiler)
- `mt\build\test_*.exe` (12 standalone C++ unit test suites)

To run all unit tests & static binary verification (when Stellaris v4.6.2 is installed):

```powershell
cd mt
.\build\test_hook.exe
.\build\test_s6_render.exe
python verify_all.py
```

---

## License

Released under the [MIT License](LICENSE). Third-party notices (Microsoft `mimalloc`, MIT) are documented in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
