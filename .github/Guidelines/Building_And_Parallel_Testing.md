# Build System, Parallel Agent Isolation & Windows Batch Guidelines

This repository compiles `stellaris_mt.dll` (`version.dll`), `rip_profiler.exe`, and the standalone C++20 test suites in `mt/test/windows_test_suites.txt` directly with MSVC `cl.exe`, `ml64.exe`, and `link.exe` (`mt/build.bat` and root `build.bat`). Follow these operational rules to avoid `.pdb`/`.obj` races, `CP936` batch corruption, and CI failures.

---

## 1. Parallel Agent Build Isolation (Eliminating `vc140.pdb` / `.obj` Collisions)

`mt/build.bat` compiles all translation units and all 19 unit test executables into a single shared object directory (`mt\build\obj\`). When two agents (or a developer and an agent) invoke `cl.exe` into `mt\build\obj\` at the same time:
- Concurrent `cl.exe` instances collide on `mt\build\obj\vc140.pdb` (`fatal error C1041: cannot open program database`) or overwrite shared `.obj` files (`hook.obj`, `opt_*.obj`) mid-link.

### Mandatory Rule for Agents Running Unit Tests
- Always compile and run individual unit tests via **`REPO-ROOT/.github/Scripts/build_isolated_test.ps1`**:
  ```powershell
  & "$PWD\.github\Scripts\build_isolated_test.ps1" -Test test_hook
  & "$PWD\.github\Scripts\build_isolated_test.ps1" -Test test_ai
  & "$PWD\.github\Scripts\build_isolated_test.ps1" -Test test_v314_daily_micro
  ```
- How `build_isolated_test.ps1` isolates parallel workers:
  1. Auto-discovers `vcvars64.bat` (`vswhere.exe` + multi-drive VS 2019/2022/2026 fallback).
  2. Allocates a unique per-run temporary directory `%TEMP%\mts_test_<suite>_<pid>_<guid>\` **completely outside `mt\build\`** (unless a dedicated custom `-ScratchDir` is explicitly supplied).
  3. Compiles only the exact `.cpp` / `.c` / `.asm` dependencies required by that suite using `/Fo"<scratch>\obj\\"` and `/Fd"<scratch>\obj\vc.pdb"` with canonical release flags (`/O2 /Oi /EHsc /MT /W4 /std:c++20 /DNDEBUG`).
  4. Runs `<scratch>\<suite>.exe` inside `<scratch>` (with `<scratch>\build\w_scaffold\` pre-created and **zero** `stellaris_mt.ini` present) under a watchdog timeout so crashed Win32 modal dialogs or deadlocks never hang an agent indefinitely.
  5. Writes atomic `Execute.log.unfinished` $\rightarrow$ `Execute.log` output when `-LogPath` is requested and deletes `<scratch>` automatically on success.
- Only run full `cmd.exe /c build.bat` or `cmd.exe /c mt\build.bat` when you are the **sole builder** (no sibling workers compiling in `mt/`) or inside an isolated `git worktree`.

---

## 2. The `test_hook.exe` Directory Contract (`NEVER` Put `stellaris_mt.ini` in `mt\build\`)

- `mt/test/test_hook.cpp` validates module-relative INI lookup by calling:
  ```cpp
  mts::IniLoadResult mod_res = mts::config_load_ini_for_module(GetModuleHandleW(nullptr));
  ```
  and asserts **`!mod_res.found`**.
- Because `mt\build\test_hook.exe` lives in `mt\build\`, **placing a `stellaris_mt.ini` file inside `mt\build\` causes `test_hook.exe` to fail!**
- Notice the strict separation between the two build directories:
  - `mt\build\` (internal developer/CI output of `mt\build.bat`): contains `stellaris_mt.dll`, `version.dll`, `rip_profiler.exe`, and `test_*.exe`. `mt\build.bat` explicitly deletes `%BUILD%\stellaris_mt.ini`.
  - `<repo>\build\` (end-user staging output of root `build.bat`): contains ready-to-copy `version.dll` + `stellaris_mt.ini` (copied from `mt\dist\stellaris_mt.ini.release`).

---

## 3. Windows `.bat` File Encoding Law (Pure 7-Bit ASCII + `CRLF` Only)

- **NEVER place UTF-8 Chinese characters, smart quotes, em-dashes (`—`), multiplication signs (`×`), or any byte `>= 0x80` inside `.bat` or `.cmd` files!**
- **Why**: On Simplified Chinese Windows (`CP936` / GBK active console codepage), `cmd.exe` parses `.bat` files byte-by-byte in the local ANSI/OEM DBCS codepage before any `chcp 65001` command executes. Certain 3-byte UTF-8 sequences end in trail bytes that `CP936` pairs with the following ASCII `"` quote, `)` parenthesis, or `\r` (`0x0D`), silently swallowing line breaks or closing parentheses inside `if (...)` blocks and breaking `build.bat` for Chinese users!
- **Enforced Standard**:
  - Every `.bat` file in the repository must contain **100% 7-bit ASCII (`0x09`, `0x0A`, `0x0D`, `0x20..0x7E`)** and **`CRLF` (`\r\n`)** line endings.
  - Put bilingual English + Simplified Chinese text in UTF-8 Markdown/YAML files (`README.md`, `README.zh-CN.md`, `.github/workflows/release.yml`, `.github/ISSUE_TEMPLATE/*.yml`), never in `.bat`.
  - Verify with `& "$PWD\.github\Scripts\verify_static.ps1"` after touching any `.bat` file.

---

## 4. Compiler Flags, Static `/MT` CRT & PE Import/Export Law

1. **Canonical Compiler & Linker Flags**:
   - C++20 modules & tests: `/nologo /O2 /Oi /EHsc /MT /W4 /std:c++20 /DNDEBUG /DWIN32_LEAN_AND_MEAN /DNOMINMAX`
   - `mimalloc` (`mt/third_party/mimalloc/src/static.c`): `/nologo /c /O2 /Oi /MT /W3 /DNDEBUG /DMI_STATIC_LIB /DMI_BUILD_RELEASE /DMI_DEBUG=0 /DMI_WIN_USE_FLS /DMI_SKIP_COLLECT_ON_EXIT /DMI_USE_RTLGENRANDOM`
     - **`/DMI_WIN_USE_FLS` is critical**: Fiber-Local Storage callbacks guarantee thread-heap cleanup when Stellaris or OS worker threads exit without interfering with `stellaris.exe`'s PE `.tls` slot `0`!
2. **Strict PE Import Allowlist & `17/17` Proxy Exports**:
   - `stellaris_mt.dll` (`version.dll`) is loaded early by Windows image loader for `stellaris.exe` (and potentially child helper processes if placed in a shared folder).
   - **Allowed DLL Imports**: Strictly a subset of **`{'KERNEL32.dll', 'USER32.dll', 'ADVAPI32.dll'}`**. Never introduce `VCRUNTIME140.dll`, `MSVCP140.dll`, `api-ms-win-crt-*.dll` (caused by `/MD`), `SHELL32.dll`, `DBGHELP.dll` (only allowed in standalone `rip_profiler.exe`), or `BCRYPT.dll` direct import entries that break the CI PE check (`.github/workflows/ci.yml` and `mt/verify_all.py`).
   - **Required DLL Exports**: Exactly **`17/17`** forwarded `version.dll` exports (`GetFileVersionInfoA/W`, `VerQueryValueA/W`, etc.) defined in `mt/src/version_proxy.def` and backed by `mt/src/sys_version_stub.def`.

---

## 5. Unit Test Suite Classification (Hermetic CI vs Local Binary Cross-Checks)

| Category | Test Suites (`mt/test/*.cpp`) | Behavior Without Local `stellaris.exe` |
|---|---|---|
| **Core Infrastructure** | `test_hook`, `test_target_detect` | 100% self-contained synthetic PE & live thunk/detour/INI self-tests (runs on CI & locally). |
| **v4.6.2 (`9281`) CI-Safe Suites** | `test_distmatrix`, `test_allocator`, `test_scheduler`, `test_ai`, `test_daily`, `test_s4_daily`, `test_s4_ai`, `test_s5_daily`, `test_s6_render` | Synthetic parity & concurrency tests always run; PE prologue checks `[SKIP]` gracefully on CI and run automatically when local v4.6.2 `stellaris.exe` is present. |
| **v4.6.2 (`9281`) Real-Code PIC Cross-Check Suites** | `test_micro`, `test_s4_micro` | Map & execute position-independent fixed-point math/trig slices directly from local v4.6.2 `stellaris.exe` (`197,000+` real-instruction cross-checks); run locally whenever v4.6.2 `stellaris.exe` is installed. |
| **v3.14.1592653 (`b9c5`) Suites** | `test_v314_alloc_math`, `test_v314_scheduler`, `test_v314_graph_ai`, `test_v314_daily_micro`, `test_v314_pops_trade`, `test_v314_render` | Synthetic algorithmic, concurrency & ABI tests always run; PE64 `.pdata`/prologue/PIC checks `[SKIP]`/`[WARN]` gracefully when v3.14 `stellaris.exe` is absent and run automatically when local `Stellaris_3.14` is installed. |

---

## 6. Git SHA-256 Repository & Workspace Hygiene

1. **Git SHA-256 Object Format**:
   - This repository uses **SHA-256** Git object hashes (`git rev-parse --show-object-format` $\rightarrow$ `sha256`).
   - Requires **Git 2.42+** locally and **`actions/checkout@v6`** in all GitHub Actions workflows (older checkout actions fail on SHA-256 refs).
2. **Optional Local Developer Environments & Untracked Assets**:
   - Local developer workstations may keep side-by-side game installations (e.g. `Stellaris` / `Stellaris_4.6.2` and `Stellaris_3.14`, overrideable via `--exe` or `STELLARIS_V462_EXE` / `STELLARIS_V314_EXE`) and an untracked local `bench/` folder for live game benchmarking and save-load testing.
   - Never hardcode machine-private paths as required CI dependencies, and never commit gitignored files (`*.sav`, `*.log`, `*.mp4`, `version.dll`, `stellaris_mt.ini`, `/build/`, `mt/build/`, or local benchmark scripts).
