# Stellaris Multi-Thread Optimizer (`stellaris_mt.dll` / `version.dll`, `v1.2.1`)

Plug-and-play universal single-binary C++20 runtime performance module for **Stellaris v4.6.2 "Corona Borealis" (`9281`)** and **Stellaris v3.14.1592653 "Circinus" (`b9c5`)** on Windows x64, plus a native **macOS Apple Silicon (`arm64`)** release for **Stellaris v4.6.2 (`9281`)**.

> **Platform & Target Scope**:
> - **Windows x64 (`stellaris_mt_universal_win64.zip` -> `version.dll` + `stellaris_mt.ini`, 7 flat archive entries)**: Universal dual-target support for **Stellaris v4.6.2 (`9281`)** (**27 top-level modules** [255 verified sites]) and legacy **Stellaris v3.14.1592653 (`b9c5`)** (**10 modules** [103 verified sites]).
> - **macOS Apple Silicon `arm64` (`stellaris_mt_v462_macos_arm64.zip` -> `libstellaris_mt.dylib`)**: Prebuilt release archive available directly on GitHub Releases (and buildable from source via CMake `cmake --preset macos-arm64-release` or `bash mt/build_macos.sh`). **Exclusively targets Stellaris v4.6.2 (`9281`)** (`LC_UUID = 7187791D-5227-3B7C-A4D1-E39760ED1DA2`, **6 modules** [75 verified sites]; v3.14 and Intel Macs are **not** supported on macOS).
> - **Unsupported versions (including Stellaris v4.2)**: Stellaris **v4.2** and any other game patch or executable outside `v4.6.2` (`9281`) and `v3.14.1592653` (`b9c5`) are **unsupported** and safely pass through with **`0` hooks installed**.

---

## Quick Install & How to Use (No Mod Activation, Zero Launch Options)

> **Distance matrix strict setting, upgrades & multiplayer caveats**
> - The packaged Windows **`stellaris_mt.ini`** in `v1.2.1` sets **`MTS_DISTMATRIX_STRICT = 1`** out of the box (strict fallback to the vanilla solver whenever equivalence with vanilla A* is unproven).
> - When `MTS_DISTMATRIX_STRICT` is omitted (for example when upgrading with an older `stellaris_mt.ini`) or set to `0` (as in **`stellaris_mt.ini.example`** and the macOS `stellaris_mt.ini`), the plugin defaults to **relaxed mode (`0`)**, which allows the parallel solver on graphs where vanilla A* may give different hop counts or distances (affecting expansion costs, claim costs, and AI decisions). Enabling `MTS_DISTMATRIX_VERIFY` forces strict mode for the session; setting `MTS_OPT_DISTMATRIX = 0` always uses the vanilla solver.
> - **Multiplayer caveats**: The plugin does **not** detect multiplayer lobbies automatically, and matching checksums (`9281` / `b9c5`) do **not** guarantee sync. Render Pipeline V2 (`[render_v2]`) is single-player only (`num_players <= 1`), and the new `v1.2.1` Windows profile was live-verified only in single-player. **Before multiplayer**, every player using the plugin must ensure `MTS_DISTMATRIX_STRICT = 1` in `stellaris_mt.ini` (or copy `stellaris_mt.ini.example` to `stellaris_mt.ini` and set `MTS_DISTMATRIX_STRICT = 1`, or set `MTS_OPT_DISTMATRIX = 0`) and restart the game.

1. **Open your Stellaris game folder**: In Steam, right-click **Stellaris** → **Manage** → **Browse local files** (the folder containing `stellaris.exe`, e.g. `...\SteamLibrary\steamapps\common\Stellaris\`).
2. **Place `version.dll` and `stellaris_mt.ini` directly next to `stellaris.exe`** (do not leave them inside a subfolder):
   - From a **GitHub Release zip** (`stellaris_mt_universal_win64.zip`): extract `version.dll` and `stellaris_mt.ini` (plus optional `stellaris_mt.ini.example`) directly into the `Stellaris\` folder. `stellaris_mt.ini` is the verified `v1.2.1` Windows release profile (built from `mt/dist/stellaris_mt.ini.release`) and works out of the box on both v4.6.2 (`9281`) and legacy v3.14.1592653 (`b9c5`), while `stellaris_mt.ini.example` is retained as the conservative reference template.
   - From **source build**: run `cmake --preset windows-release && cmake --build --preset windows-release --parallel && cmake --install build/cmake/windows-release --prefix build/cmake/windows-release/stage` (copying from `build\cmake\windows-release\stage\`), or run `build.bat` and copy `version.dll` + `stellaris_mt.ini` from `build\`.
   - *(macOS Apple Silicon `arm64`, v4.6.2 `9281` only)*: unzip `stellaris_mt_v462_macos_arm64.zip` and run `xattr -cr . && bash ./install_macos.sh` in Terminal.
3. **(Optional) Tune `stellaris_mt.ini` in Notepad for your CPU**:
   - **Auto-Tuned Out of the Box (`MTS_SMT_THREADS = 0`)**: Automatically detects and configures Single-CCD AMD 3D V-Cache (`5800X3D` / `7800X3D` / `9800X3D`), Dual-CCD Asymmetric 3D V-Cache (`7950X3D` / `9950X3D`), Symmetric Dual-CCD Non-X3D Ryzen 9 (`5900X`–`9950X`), Intel 12th–15th Gen / Core Ultra Hybrid P+E (`CpuSets` P/E routing + non-AMD Zen-spin gating), and standard multi-core CPUs with zero manual editing.
   - Optional manual override blocks (`[preset_dual_ccd_x3d]`, `[preset_dual_ccd_non_x3d]`, `[preset_intel_hybrid]`, `[preset_low_memory_16gb]`) and `[render_stage6]` `MTS_RENDER_FAST_HZ = 30` remain available in `stellaris_mt.ini`.
4. **Launch Stellaris normally** from Steam or the Paradox Launcher (**no mod activation in Launcher and no launch options needed**). Open `stellaris_mt.log` beside `stellaris.exe` to confirm:
   - Look for `stellaris_mt v1.2.1 initialized` and either `target=Corona Borealis v4.6.2 (9281)` or `target=Circinus v3.14.1592653 (b9c5)`.
   - `CONFIG: loaded N keys from ...\stellaris_mt.ini`
   - Every enabled `OPT MODULE` reports `installed=1 hooks_failed=0`.

### Windows 4.6.2 combat compatibility

Leave `MTS_OPT_MICRO_SHIPSERIAL` at its default of `0` (already `0` in `stellaris_mt.ini`). The older parallel pass can change combat outcomes and random number consumption in large battles. If an existing INI or environment variable explicitly enables it, remove that override or set it to `0` and restart. Check for `shipserial=0` in the `micro` startup log when `MTS_OPT_MICRO` is enabled. Other micro-update optimizations keep their own settings.

### Windows 4.6.2 out-of-the-box profile, `900`-ship Render Pipeline V2 gate, overrides & rollback

In `v1.2.1`, the packaged Windows **`stellaris_mt.ini`** enables the verified single-player profile out of the box, while **`stellaris_mt.ini.example`** keeps these newer v4.6.2 modules and Render Pipeline V2 off (`0`). Restart Stellaris after editing `stellaris_mt.ini`. On **Stellaris v3.14.1592653 (`b9c5`)**, all v4.6.2-only options below are safely ignored (`0` v4.6.2 render/camera hooks installed).

- **Render Pipeline V2 & Viewed-System `900`-Ship Threshold (`[render_v2]`, Windows v4.6.2 `9281` single-player only)**:
  - **System ship-count gate (`<= 900` off, `>= 901` eligible)**: At safe main-thread boundaries, RV2 sums the live SDK-validated fleet ship counts inside the **currently viewed solar system** (excluding ships in other systems, dying visuals, and raw GPU scene node counts). At **`<= 900` ships** (or in Galaxy View), RV2 remains **off** (`active=0`) and Stellaris uses its **original draw path** (`0` RV2 GPU ship draws, `0` interpolated lead frames, `0` parallel ship render passes). At **`>= 901` ships**, the viewed system becomes **eligible** (`active=1`), subject to single-player (`num_players <= 1`), v4.6.2 (`9281`), scene validity, and D3D11 resource checks. When combat losses drop the system back to `<= 900`, RV2 drains cached draw queues, repays any deferred time to the native update, and returns to the original renderer. Check `RV2 FLEET sys=... ships=... cutoff=900 active=0|1` in `stellaris_mt.log` for active status (`OPT MODULE` startup lines only reflect hook installation; `900` is a policy cutoff and does not guarantee a fixed speedup right at `901` ships).
  - **Original visual effects preserved**: `MTS_RV2_GPUFX = 0` and `MTS_OPT_TRAIL_FRUSTUM_CULL = 0` (with `MTS_RV2_NATIVE_HITS = 1`, `MTS_RV2_PARTICLE_STEP_MS = 160`, and `MTS_RV2_PARTICLE_REUSE = 1`) preserve native weapon effects, lasers, shield hits, particle textures, lighting, and all ship trails.
  - **Threshold override**: Set **`MTS_RV2_SHIP_THRESHOLD`** in `stellaris_mt.ini` or as an environment variable (`900` default; `0` removes only the ship-count gate while retaining single-player, v4.6.2 `9281`, and resource safety guards).
  - **RV2 rollback**: Set **`MTS_RV2_ENABLE = 0`** in `stellaris_mt.ini` and restart to disable Render Pipeline V2 completely *(note: if an inline INI comment mentions `stellaris_mt_off.ini`, use the packaged `stellaris_mt.ini.example` in this archive or set `MTS_RV2_ENABLE = 0`)*.
- **Additional Windows v4.6.2 paths enabled in `stellaris_mt.ini` (and individual rollback keys)**:
  - With `MTS_OPT_DYNFLAG_SHORTSTR = 1`, `MTS_OPT_DYNFLAG_KEY_REUSE = 1` reuses the formatted name and its hash on the main thread (reading the current flag table on each query), and `MTS_OPT_DYNFLAG_SAVED_SPECIES = 1` handles a verified terminal saved-species target (requires key reuse). Set both sub-options to `0` to restore the earlier dynamic flag path (`MTS_OPT_DYNFLAG_SHORTSTR_VERIFY = 1` is a slow diagnostic check).
  - `MTS_OPT_J6_B38030 = 1` reads faction demand modifiers without copying the modifier array. Set it to `0` to return to the game evaluator.
  - `MTS_OPT_MESH_DYN_CB = 1`, `MTS_OPT_MESH_PIPELINE = 1` (`inorder`, `MTS_OPT_MESH_PIPELINE_ALLOW_Z_EQUAL_REORDER = 0`), and `MTS_OPT_MESH_INSTANCE = 1` group consecutive compatible opaque draws and fall back for unsupported materials. Disable both `MTS_OPT_MESH_PIPELINE` and `MTS_OPT_MESH_INSTANCE` to restore the earlier draw path.
  - `MTS_OPT_PARTICLE_VB_STREAM = 1` and `MTS_OPT_TRAIL_VB = 1` enable streaming buffers (`MTS_OPT_PARTICLE_SEG_SUBMIT = 1`, `MTS_OPT_TRAIL_SEG_SUBMIT = 1`, `MTS_OPT_PARTICLE_FAST_PREP = 1`, `MTS_OPT_PARTICLE_FAST_APPEND = 1`), and `MTS_OPT_PARTICLE_UPDATE = 1` + `MTS_OPT_PARTICLE_UPDATE_V2 = 1` accelerate CPU particle sorting/updates. Set those keys to `0` to restore the original particle and trail paths.
  - `MTS_OPT_S9A_P4_CRITICAL = 1` and `MTS_OPT_S9A_P4_SCORE_CACHE = 1` enable the Phase-4 target scoring worker pool and intra-pass pre-jitter score reuse. Set both to `0` to revert.
  - `MTS_AI_ORDERED_ECONOMY = 1`, `MTS_AI_ORDERED_DISPATCH = 1`, and `MTS_AI_FLEET_CLOAK_CONTEXT = 1` preserve ordered inline economic AI RNG streams, original country-list order at `tpt=1`, and source fleet cloak context in fallback pathing.
- **Full profile rollback**: Copy **`stellaris_mt.ini.example`** over **`stellaris_mt.ini`** (and set `MTS_DISTMATRIX_STRICT = 1` if you want strict A* fallback or multiplayer compatibility) and restart Stellaris.

### Uninstall

Delete `version.dll` and `stellaris_mt.ini` (and optional `stellaris_mt.log` / `stellaris_mt.ini.example`) from your Stellaris directory. Zero game files are modified on disk.

---

## Configuration Precedence & Safety

- **Environment variables ALWAYS win over `stellaris_mt.ini`.** Any `MTS_*` variable already present in the process environment is never overwritten by `stellaris_mt.ini`.
- **Zero-overhead pass-through default:** If `stellaris_mt.ini` is not present beside `version.dll` and no `MTS_*` environment variables are set, no hooks or patches are installed.
- **Strict version guard:** Every hook and in-place patch verifies exact machine-code signatures against **Stellaris v4.6.2 (`9281`)** (27 top-level modules and 255 verified sites on Windows x64; 6 modules and 75 verified sites on macOS arm64) or **Stellaris v3.14.1592653 (`b9c5`)** (10 modules and 103 verified sites on Windows x64) before patching. On **Stellaris v4.2** or any other unrecognized game version or executable, it acts as a zero-hook pass-through proxy instead of crashing.
- **Parity, live shadow checks & multiplayer scope** (relaxed mode `MTS_DISTMATRIX_STRICT = 0` is outside strict parity):
  - **Stellaris v4.6.2 (`9281`)**: `v1.2.1` single-player verification confirmed byte-identical end-of-window saves across paired 20-day runs, `0` new normalized engine `error.log` entries, and `0` mismatches across `2.32B+` combat target-score, `58.5M+` weapon-target, `48.0M+` particle-append, `6.45M+` particle-buffer, `4.18M+` ship-pose, and `2.92M+` parallel-ship live shadow checks (building on historical `v1.2.0` 30-day `debug_dumpgamestate` SHA-256 bit-identity [`9,529,518 bytes`, `0` diffs] and 80-year 5,000-star stability runs).
  - **Stellaris v3.14.1592653 (`b9c5`)**: `v1.2.1` 90-day live compatibility & legacy shadow-verifier run completed with `10` v3.14 modules active, `0` v4.6.2 render/camera hooks loaded, and `0` mismatches (building on historical 30-day `debug_dumpgamestate` SHA-256 parity [`11,859,109 bytes`, `random_count` delta `0`]).
  - Earlier `v1.2.0` Windows x64 and macOS arm64 sessions with `-deepsyncscan` recorded zero desyncs over multiple game months; `v1.2.1` was verified only in single-player. Always confirm `MTS_DISTMATRIX_STRICT = 1` before multiplayer.
- **Supply-Chain Provenance & SBOM Verification:** Official GitHub Releases publish CycloneDX 1.5 SBOMs (`sbom-*.cdx.json`), Microsoft Defender (`MpCmdRun.exe -Scan -ScanType 3 -File <Target> -DisableRemediation` with per-file clean output confirmation across ZIP and both DLLs) + ClamAV + Grype scan reports (`security-report-*.json`), and SLSA build-provenance attestations for both the `.zip` archives and standalone binaries (`gh attestation verify version.dll --repo tom63001/TrueMultiThreadingStellaris` / `gh attestation verify libstellaris_mt.dylib --repo tom63001/TrueMultiThreadingStellaris`).
- **Code Signing & Privacy Policy:** See [CODE_SIGNING_POLICY.md](../../CODE_SIGNING_POLICY.md) (`https://github.com/tom63001/TrueMultiThreadingStellaris/blob/main/CODE_SIGNING_POLICY.md`) for SignPath Foundation Windows Authenticode signing governance, PE64 post-signing byte-equivalence verification, and our strict zero-network, zero-telemetry offline privacy policy.

---

## Verified Performance Highlights

### `v1.2.1` Windows x64 Single-Player Render Pipeline V2 Observations (Stellaris v4.6.2 `9281`, 20-Day Paired Toggle Checks)

Single-player observer verification on a Windows x64 test host (`1920×1080`, `8× MSAA`, `2048` shadows, fixed camera & seed, `tpt=1`, original weapon/particle effects preserved, `20` days timed via PresentMon main swap-chain; **RV2 off -> RV2 on** on the same binary):

| Game Speed | Initial Viewed-System Ships | Displayed FPS | Display Interval P95 (ms) | Display Interval P99 (ms) | 20-Day Wall Time (s) | Wall-Time Saved |
|---:|---:|---:|---:|---:|---:|---:|
| **Speed 3** | `1,024` | `65.2 -> 105.6` | `54.17 -> 41.04` | `62.48 -> 54.16` | `5.293 -> 4.592` | `13.24%` |
| **Speed 2** | `1,024` | `82.5 -> 127.5` | `18.76 -> 12.51` | `58.35 -> 50.00` | `7.422 -> 7.415` | `0.10%` *(pace-capped / tied)* |
| **Speed 3** | `6,302` | `10.9 -> 37.6` | `112.53 -> 41.70` | `120.84 -> 50.01` | `77.869 -> 64.177` | `17.58%` |
| **Speed 2** | `6,302` | `10.9 -> 37.3` | `112.52 -> 41.70` | `120.83 -> 54.17` | `77.460 -> 65.050` | `16.02%` |

*(Across 3 post-SDK Speed 2 runs at `6,302` ships with the packaged Windows `stellaris_mt.ini`, median FPS was `38.25` and median P95 was `41.73 ms`. Results are 20-day single-machine single-player observations; occasional long frames can still occur, and `<= 900`-ship systems retain native rendering behavior.)*

### Historical `v1.2.0` Benchmarks — Stellaris v4.6.2 (`9281`, Ryzen 7 5800X3D + RTX 4080, `1920×1080` Foreground, `tpt=1`, `v1.2.0` Out-of-the-Box `.ini`)

> The 60-day / 90-day / 10-day tables below are historical `v1.0.0` and `v1.2.0` measurements recorded prior to the `v1.2.1` Windows release profile.

| Regime, Scenario & Metric (`1920×1080` Foreground, `tpt=1`) | Vanilla v4.6.2 | `stellaris_mt` v1.0.0 | `stellaris_mt` v1.2.0 | Speedup / Delta |
|---|---:|---:|---:|---:|
| **[Std `1.0×`] 800-Star Player Save (`9,624` PopGroups, `8,365` Fleets) — Pure Load** | `16.31 s` | `20.08 s` *(G=608>512)* | **`8.86 s`** | **`1.84×` vs Vanilla / `2.27×` vs `v1.0.0`** |
| **[Std `1.0×`] 800-Star Player Save — `90d` Live Sim (`PeakPagefileUsage`)** | `78.34 s` (`7,914 MB`) | **`60.99 s`** (`12,314 MB`) | **`51.25 s` (`8,102 MB`)** | **`v1.0.0` `1.28×` / `v1.2.0` `1.53×` (`-4.11 GB` Commit)** |
| **[Std `1.0×`] 5,000-Star Mega (`17,764` Edges, `25` Portals `<512`) — Pure Load** | `456.10 s` | **`18.68 s`** | **`20.88 s`** | **`v1.0.0` `24.42×` / `v1.2.0` `21.84×` vs Vanilla** |
| **[Std `1.0×`] 5,000-Star Mega — `60d` Live Sim *(Default / `Fast 30Hz`)*** | `72.26 s` | **`34.83 s`** *(no `S5A8` UI)* | **`53.38 s` / `17.64 s`** | **`v1.0.0` `2.07×` / `v1.2.0` `1.35×` (`4.10×` @ `30Hz`)** |
| **[Std `1.0×`] 5,000-Star Mega — Peak Physical RAM / Virtual Commit** | `4,462` / `8,166 MB` | `6,569` / `12,719 MB` | **`6,361` / `8,727 MB`** | **`-3.90 GB` Commit vs `v1.0.0` (`36.9×` fewer sim PFs)** |
| **[Extreme `2.5×`] 1,000-Star `Huge` (`3,822` Edges, `695` Portals) — `RecalcCachedData`** | `6.12 s` | `31.70 s` *(G=512 cap)* | **`2.18 s`** | **`2.81×` vs Vanilla / `14.54×` vs `v1.0.0`** |
| **[Extreme `2.5×`] 1,000-Star `Huge` (`695` Portals) — `90d` Live Sim (`Commit`)** | `43.66 s` (`6,644 MB`) | `58.47 s` (`10,983 MB`) | **`29.58 s` (`7,172 MB`)** | **`1.48×` vs Vanilla / `1.98×` (`-3.81 GB` Commit) vs `v1.0.0`** |
| **[Extreme `2.5×`] 5,000-Star Mega (`25,644` Edges, `1,257` Portals) — `RecalcCachedData`** | `219.34 s` | `1,123.36 s` | **`5.47 s`** | **`40.10×` vs Vanilla / `205.37×` vs `v1.0.0`** |
| **[Extreme `2.5×`] 5,000-Star Mega (`1,257` Portals) — Pure Save Load** | `376.00 s` | `1,141.65 s` | **`23.33 s`** | **`16.12×` load (`8.49×` boot) vs Vanilla** |
| **[Extreme `2.5×`] 5,000-Star Mega (`1,257` Portals) — `60d` Live Sim (`Commit`)** | `169.20 s` (`8,613 MB`) | `> 279.14 s` (`13,057 MB`) | **`83.39 s` (`9,111 MB`)** | **`2.03×` vs Vanilla (`-3.95 GB` Commit vs `v1.0.0`)** |
| **[Doomstack] 6,302-Ship Single-System Battle (`96` Fleets, `10d`) — Galaxy View** | `73.53 s` | `222.70 s` *(`<128` fleet cliff)* | **`16.30 s`** | **`4.51×` vs Vanilla / `13.66×` vs `v1.0.0`** |
| **[Doomstack] 6,302-Ship Single-System Battle (`96` Fleets, `10d`) — 3D Battle View** | `131.08 s` | `253.65 s` | **`58.59 s`** | **`2.24×` vs Vanilla / `4.33×` vs `v1.0.0`** |

> *Why `v1.0.0` vs `v1.2.0` differs across regimes*: `v1.0.0` already delivered **`1.28×–2.07×` faster live simulation** and **`24.42×` faster 5,000-star loading** on standard `1.0×` hyperlane galaxies with `<512` portals and distributed fleets, but hit three early architectural limits on extreme stress saves — (1) a hard `G=512` dense portal matrix cap (`695–1,257` portals in `2.5×` relay networks), (2) a `fleet_count >= 128` parallelism gate that fell back to 1 thread when `6,302` ships converged into `96 < 128` fleets in one solar system, and (3) `mimalloc` `eager_commit=1` (`+3.9–4.1 GB` virtual commit). `v1.2.0` eliminates all three via `<320 KB` zero-cap Sparse CSR, ship-weighted dynamic work-stealing + Stage 9 (`S9A`–`S9D`) combat kernels, and demand-committed 64 KiB slices + `MEM_DECOMMIT`.

- **v1.2.0 features used for the historical v4.6.2 benchmarks**
  - **Stage 3A–5 (`opt_distmatrix`, `opt_allocator`, `opt_scheduler`, `opt_ai`, `opt_daily`, `opt_micro`, `opt_s4_daily`, `opt_s4_micro`, `opt_s4_ai`, `opt_s5_daily`)**: 16T CSR galactic distance matrix; `mimalloc` v2.2.7 demand-commit + `MEM_DECOMMIT` allocator; Clausewitz `WakeFix` + lock-free `TaskSlab` + TTAS + auto X3D / Dual-CCD / Intel P+E topology placement; `<320 KB` L1/L2-resident Forward/Reverse Sparse CSR + Bidirectional/Resumable Dijkstra (zero portal cap); iterative `CTrigger` AST + `.rdata` UAF sanitizer; zero-RFO `CModifier` fusion & sparse incremental `CloakDetect`.
  - **Stage 6 & 6.5 (`opt_s6_render`)**: `S6R1v4` 8T adaptive giant-container GUI mirror (`99.6%+` hit rate), zero-alloc `CullIcons`, `O(N)` solar-system-entry icon compaction (`~80 ms -> ~15 µs`), 8T hover-safe `HandleInput` pre-filter, smooth interactive zoom/system-entry frame budget (`MTS_RENDER_SMOOTH_INTERACT=1`), and optional Smart 30Hz Galaxy FF pacing (`MTS_RENDER_FAST_HZ=30`) + minimized skip.
  - **Stage 7–9 & Wave 1.5 (`opt_s7_monthly` [4 submodules], `opt_s7_interior`, `opt_s7_popmod`, `opt_s8_daily` [4 submodules], `opt_s9_combat` [4 submodules], `opt_e11_dynflag_shortstr`, `opt_mesh_dyn_cb`)**: Monthly species/ethic/army/colony/border CSR accelerators, O(N+E) interior civilian BFS, AVX2 `CModifier` clone, demand-driven lazy `CPopGroup` tooltip trees & daily fast-gates, Stage 9 Phase-4 `SCombatTargetCache` + `<512 KB` 64B `ShipTargetHotEntry` + `_mul128` damage math + frozen-subtick `MidTickRender` dedup & `O(N)` trail/shield compaction, stack `char[256]` dynamic flag fast path (`MTS_OPT_DYNFLAG_SHORTSTR`), and pure-COM 32 MiB D3D11.1 Mesh `b1` dynamic CB ring (`MTS_OPT_MESH_DYN_CB`).

### Historical `v1.2.0` Benchmarks — Stellaris v3.14.1592653 (`b9c5`, 2,500-Star & 1,000-Star Late-Game Galaxies, `2450 -> 2451`)

| Scenario (`360d` / Save Load) | Vanilla v3.14 | `stellaris_mt` v1.2.0 (9 Modules) | Improvement |
|---|---:|---:|---:|
| **2,500-Star Pure Save Load** | `77.61 s` | **`37.80 s`** (`DistMatrix 41.60 ms`) | **`2.05×` faster load** |
| **2,500-Star 1-Yr Sim (`tpt=1`, Smart 30Hz)** | `265.44 s` | **`165.03 s`** (`458.4 ms/day`) | **`1.61×` faster** (**`-930 MB` RAM**, **`3.90×` less kernel CPU**) |
| **2,500-Star 1-Yr Pure Sim (`tpt=10`)** | `216.95 s` | **`119.15 s`** (`331.0 ms/day`) | **`1.82×` faster** (**`4.54×` less kernel CPU**, **`11.1×` fewer page faults**) |
| **1,000-Star DistMatrix / 1-Yr `tpt=1`** | `602.4 ms` / `145.94 s` | **`6.82 ms`** / **`113.76 s`** | **`88.3×` DistMatrix** / **`1.28×` sim** (`-26.5×` `CModifierNode` stalls) |

---

## Build From Source (CMake + Ninja or Standalone Scripts)

- **Windows x64 (VS 2022 MSVC x64 + MASM64, 47 C++20 unit test suites)**:
  - **CMake + Ninja + CTest**:
    ```powershell
    cmake --preset windows-release
    cmake --build --preset windows-release --parallel
    ctest --preset windows-release --output-on-failure --no-tests=error
    cmake --install build/cmake/windows-release --prefix build/cmake/windows-release/stage
    ```
  - **One-click batch script**: run `build.bat` from the repository root (`build\version.dll` + `build\stellaris_mt.ini`).
- **macOS Apple Silicon `arm64` (Stellaris v4.6.2 `9281` only, 6 C++20 unit test suites)**:
  - **CMake + Ninja + CTest**: `cmake --preset macos-arm64-release && cmake --build --preset macos-arm64-release --parallel && ctest --preset macos-arm64-release --output-on-failure --no-tests=error`
  - **Standalone script**: `bash mt/build_macos.sh --test && bash mt/dist/install_macos.sh`

---

## Troubleshooting

- **Nothing happened / no `stellaris_mt.log`:** Ensure the DLL is named `version.dll` (not `stellaris_mt.dll`) in the exact same folder as `stellaris.exe`, and `stellaris_mt.ini` (not `.ini.example`) is in that same folder with `MTS_MT_LOG = stellaris_mt.log`.
- **Want faster Galaxy-Map fast-forwarding without losing combat FPS?** Uncomment `MTS_RENDER_FAST_HZ = 30` (or `15`) in `[render_stage6]` — solar-system view, pause, camera movement, and mouse/keyboard input automatically run at full native 60–240 FPS!
- **16 GB RAM + Heavy Modpacks (`40+ Mods / 4+ GB Texture Packs + 600+ Stars`, Windows Event 2004 / `0xE0D11001` D3D11 OOM):** Demand-committed `mimalloc` slices save `4–6 GB` of Commit Charge relative to `v1.1.x`'s eager 32 MiB pre-commit policy and early/mid-game commit baselines, **however** heavy modpacks (`40+ mods / 4+ GB texture packs + 600+ stars`) push **even pure vanilla Stellaris (without any plugin)** to `20–22 GB` of system-wide Commit Charge within 10 minutes. On **16 GB RAM** PCs, you **must**: (1) set Windows system Pagefile max size to **`>= 24–32 GB`**, (2) close background commit consumers (`wsl --shutdown` for `WSL2` and browser tabs) before launching, and (3) uncomment **`[preset_low_memory_16gb]` (`MTS_LOW_MEM_MODE = 1`)** in `stellaris_mt.ini`. Set **`MTS_MEM_DIAG = 1`** to log exact `mi_arenas`, `gpu_wc` driver write-combine buffers, `HIGH_COMMIT_GUARD` pre/post purge deltas, and `large16m_by_dll` caller-DLL `VirtualAlloc >= 16 MiB` attribution to `stellaris_mt.log`.
- **Bisecting a mod conflict, Render Pipeline V2, or v3.14 behavior:** Set `MTS_RV2_ENABLE = 0` to turn off Render Pipeline V2, copy `stellaris_mt.ini.example` over `stellaris_mt.ini` to return to the conservative baseline, or set any individual module (`MTS_OPT_AI`, `MTS_OPT_DAILY`, `MTS_OPT_MICRO`, `MTS_OPT_S4_DAILY`, `MTS_OPT_S4_MICRO`, `MTS_OPT_S4_AI`, `MTS_OPT_S5_DAILY`, `MTS_OPT_S6_RENDER`, `MTS_OPT_S7_MONTHLY`, `MTS_OPT_S7_INTERIOR`, `MTS_OPT_S7_POPMOD`, `MTS_OPT_S8_DAILY`, `MTS_OPT_S9_COMBAT`, `MTS_OPT_DYNFLAG_SHORTSTR`, `MTS_OPT_J6_B38030`, `MTS_OPT_MESH_DYN_CB`, `MTS_OPT_MESH_PIPELINE`, `MTS_OPT_MESH_INSTANCE`, `MTS_OPT_TRAIL_VB`, `MTS_OPT_PARTICLE_VB_STREAM`, `MTS_OPT_PARTICLE_UPDATE`, `MTS_OPT_PARTICLE_UPDATE_V2`, `MTS_OPT_V314_POPS`, `MTS_OPT_V314_TRADE`, `MTS_OPT_ALLOCATOR`, `MTS_OPT_DISTMATRIX`, or any sub-toggle listed in `stellaris_mt.ini.example`) to `0` in `stellaris_mt.ini` and relaunch.
