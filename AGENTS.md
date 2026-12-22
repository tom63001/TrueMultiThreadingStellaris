# AGENTS.md — Coding Agent Entry & Progressive Context Router

Welcome to **TrueMultiThreadingStellaris** (`stellaris_mt`), a native Windows x64 C++20 + MASM64 runtime performance and multi-threading optimizer (`version.dll` proxy) supporting **Stellaris v4.6.2 "Corona Borealis" (`9281`)** and **Stellaris v3.14.1592653 "Circinus" (`b9c5`)** from a single universal binary.

To maximize signal and keep context lean, **do not read the entire codebase upfront**. Use the progressive routing table below to load only the exact guideline, knowledge-base design doc, or helper script required for your task.

---

## 1. Core Invariants (Non-Negotiable)

1. **Zero Gameplay Rule Cuts & Bit-Exact Parity**: Preserve bit-exact game semantics, with one documented exception. The default single-player distance matrix mode (`MTS_DISTMATRIX_STRICT=0`) may produce different distances and hop counts on graphs flagged `astar_consistency_unproven`. Retain all other fallback checks. Multiplayer requires strict mode or the original solver. Enabling `MTS_DISTMATRIX_VERIFY` forces strict mode. Keep zero shadow-verifier mismatches, no pop culling, no AI disabling and no checksum alteration.
2. **12-Byte Signature & Stolen-Byte Safety**: Every detour (`mts::mts_install_detour` in `mt/src/hook.cpp`) and code patch (`mts::mts_apply_code_patch`) must verify its expected machine-code bytes, avoid short branches (`70..7F`, `EB`, `E0..E3`) and `ret` (`C2/C3/CA/CB`) in stolen bytes, and have **zero** RVA or byte-range overlap across modules.
3. **Safe Pass-Through on Unknown Binaries**: `mts::detect_stellaris_target` (`mt/src/target_detect.cpp`) gates `DllMain` (`mt/src/dllmain.cpp`) before allocating near-executable slabs or touching `.text`. Unrecognized binaries run with `0` hooks installed.
4. **Parallel-Agent Build Isolation**: Before editing any file, re-read it to respect concurrent edits. When compiling or running a unit test while other agents or builds may be active, **never** compile directly into `mt\build\obj\` (causes `vc140.pdb` `C1041` collisions) and **never** place `stellaris_mt.ini` inside `mt\build\`. Always use `.github/Scripts/build_isolated_test.ps1`.
5. **No Release Without Live Game Verification**: Offline unit tests and static checks are necessary but **never sufficient** to tag a release. Every release must pass the full clean-room + live `stellaris.exe` verification gate.
6. **Written acceptance reports.** Every agent assigned an acceptance review or recheck must deliver a Markdown report, including for a pass, partial result, or blocked review. Use the requested location or default to `local_docs/<scope>_ACCEPTANCE.zh-CN.md`. For a repeat review, use `<scope>_RECHECK.zh-CN.md` or a dated follow-up and preserve the earlier evidence. Record the date, scope, baseline and candidate, verdict, checks personally run, evidence reused, findings with file and line references, untested paths, and what would resolve each blocker. Return the report path and verdict. The coordinator assigns a distinct report path to each reviewer, verifies the report, and updates affected status documents. If the reviewer cannot write files, return the full report to the coordinator to save.

---

## 2. Progressive Context Routing Table

Read `.github/copilot-instructions.md` for workspace conventions, then load the specific document(s) matching your task:

| Task / Domain | Read First | Helper Script / Tool |
|---|---|---|
| **Hook, Detour, Vtable Patch, Win64 ABI & Lock-Free/CSR Rules** | `.github/Guidelines/Win64_ABI_And_Detours.md` | `py -3 .github/Scripts/inspect_rva.py --target 4.6.2 --rva 0x...` |
| **Universal v4.6.2 (`9281`) vs v3.14 (`b9c5`) Architecture & Module Map** | `.github/KnowledgeBase/Index.md`<br>`.github/KnowledgeBase/KB_Architecture_UniversalDualTarget.md` | `& .github/Scripts/verify_static.ps1` |
| **Clausewitz Tick Loop (`1 day = 10 ticks`), Sparse `CEntityPool`, `/GA` vs Dynamic PE TLS & `MidTickRender` Pacing** | `.github/KnowledgeBase/KB_Clausewitz_TickAndTlsModel.md` | `mt/tools/rip_profiler.cpp` (`rip_profiler.exe`) |
| **CPU Topology, L1/L2 Sparse CSR (`<200 KB`), 3D V-Cache vs Symmetric Dual-CCD Scheduling** | `.github/Guidelines/Win64_ABI_And_Detours.md` (§5–§6)<br>`.github/KnowledgeBase/KB_Architecture_UniversalDualTarget.md` (§3–§4) | `& .github/Scripts/build_isolated_test.ps1 -Test test_scheduler` |
| **Isolated C++20 Compilation, Parallel Agent Testing & `.bat` / Git SHA-256 Rules** | `.github/Guidelines/Building_And_Parallel_Testing.md` | `& .github/Scripts/build_isolated_test.ps1 -Test <test_name>` |
| **Pre-Release Clean-Room Build, `verify_all.py` & Live `stellaris.exe` Gate** | `.github/Guidelines/PreRelease_Verification_Gate.md` | `& .github/Scripts/verify_static.ps1` |
| **Production Bug Post-Mortems & Frequency-Ranked Pitfalls** | `.github/KnowledgeBase/Lessons_Learned.md` | Review **before** modifying triggers, ABI thunks, TLS, or render pacing |

---

## 3. Quick Command Cheat Sheet (Windows PowerShell)

- **Compile & run a single test suite in a hermetic temp `/Fo`+`/Fd` scratch folder (safe for parallel agents)**:
  ```powershell
  & "$PWD\.github\Scripts\build_isolated_test.ps1" -Test test_hook
  ```
- **Inspect an RVA's `.pdata` bounds, Capstone disassembly, stolen-byte safety & 12-byte C++ signature**:
  ```powershell
  py -3 .\.github\Scripts\inspect_rva.py --target 4.6.2 --rva 0x002ee290
  py -3 .\.github\Scripts\inspect_rva.py --target 3.14  --rva 0x00165e10
  ```
- **Run static binary, `.bat` ASCII/CRLF, PE import/export & dual-target RVA collision verification**:
  ```powershell
  & "$PWD\.github\Scripts\verify_static.ps1"
  ```
- **Full single-owner plugin & 19-suite build (ONLY when no sibling worker is compiling in `mt\build\`)**:
  ```powershell
  cmd.exe /c build.bat
  ```
