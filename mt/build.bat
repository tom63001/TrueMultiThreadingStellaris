@echo off
setlocal enabledelayedexpansion

where cl >nul 2>&1
if not errorlevel 1 goto :msvc_ready

set "VCVARS="
if exist "%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe" (
    for /f "usebackq tokens=*" %%i in (`"%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do (
        if exist "%%i\VC\Auxiliary\Build\vcvars64.bat" set "VCVARS=%%i\VC\Auxiliary\Build\vcvars64.bat"
    )
)
if not defined VCVARS (
    for %%D in (C D E F) do (
        for %%Y in (2026 18 2022 2019) do (
            for %%E in (Community Professional Enterprise BuildTools Preview) do (
                if not defined VCVARS if exist "%%D:\Program Files\Microsoft Visual Studio\%%Y\%%E\VC\Auxiliary\Build\vcvars64.bat" set "VCVARS=%%D:\Program Files\Microsoft Visual Studio\%%Y\%%E\VC\Auxiliary\Build\vcvars64.bat"
                if not defined VCVARS if exist "%%D:\Program Files (x86)\Microsoft Visual Studio\%%Y\%%E\VC\Auxiliary\Build\vcvars64.bat" set "VCVARS=%%D:\Program Files (x86)\Microsoft Visual Studio\%%Y\%%E\VC\Auxiliary\Build\vcvars64.bat"
                if not defined VCVARS if exist "%%D:\VisualStudio\%%Y\%%E\VC\Auxiliary\Build\vcvars64.bat" set "VCVARS=%%D:\VisualStudio\%%Y\%%E\VC\Auxiliary\Build\vcvars64.bat"
            )
        )
        if not defined VCVARS if exist "%%D:\VisualStudio\VC\Auxiliary\Build\vcvars64.bat" set "VCVARS=%%D:\VisualStudio\VC\Auxiliary\Build\vcvars64.bat"
    )
)
if not defined VCVARS (
    echo [ERROR] Could not locate Visual Studio C++ x64 build tools ^(vcvars64.bat^).
    echo         Install "Desktop development with C++" ^(MSVC v143 x64^) in Visual Studio 2022 / Build Tools,
    echo         or download prebuilt version.dll directly from GitHub Releases.
    exit /b 1
)
echo [0/7] Initializing MSVC x64 toolchain: "%VCVARS%"
call "%VCVARS%" >nul
if errorlevel 1 (
    echo [ERROR] Failed to initialize "%VCVARS%".
    exit /b 1
)

:msvc_ready

set "ROOT=%~dp0"
set "BUILD=%ROOT%build"
set "OBJ=%BUILD%\obj"
if not exist "%BUILD%" mkdir "%BUILD%"
if not exist "%OBJ%" mkdir "%OBJ%"

echo [1/7] Generating version.dll forwarder stub import lib...
lib /nologo /MACHINE:X64 /DEF:"%ROOT%src\sys_version_stub.def" /OUT:"%OBJ%\sys_version_stub.lib"
if errorlevel 1 exit /b 1

echo [2/7] Assembling trampoline.asm with ml64...
ml64 /nologo /c /Fo"%OBJ%\trampoline.obj" "%ROOT%src\trampoline.asm"
if errorlevel 1 exit /b 1

set "MIMALLOC_INC="
set "MIMALLOC_OBJ="
if exist "%ROOT%third_party\mimalloc\src\static.c" (
    echo [3/7] Compiling Microsoft mimalloc static.c [/O2 /MT /DNDEBUG /DMI_STATIC_LIB /DMI_BUILD_RELEASE /DMI_DEBUG=0 /DMI_WIN_USE_FLS]...
    cl /nologo /c /O2 /Oi /MT /W3 /DNDEBUG /DWIN32_LEAN_AND_MEAN /DNOMINMAX ^
        /DMI_STATIC_LIB /DMI_BUILD_RELEASE /DMI_DEBUG=0 ^
        /DMI_WIN_USE_FLS /DMI_SKIP_COLLECT_ON_EXIT /DMI_USE_RTLGENRANDOM ^
        /I"%ROOT%third_party\mimalloc\include" ^
        /Fo"%OBJ%\mimalloc_static.obj" ^
        "%ROOT%third_party\mimalloc\src\static.c"
    if errorlevel 1 exit /b 1
    set "MIMALLOC_INC=/I"%ROOT%third_party\mimalloc\include""
    set "MIMALLOC_OBJ="%OBJ%\mimalloc_static.obj""
) else (
    echo [3/7] WARNING: third_party\mimalloc\src\static.c not found yet
)

echo [4/7] Compiling stellaris_mt C++20 core and all 11 Stage 3A+3B+4+5+6 optimization modules (/O2 /MT /W4 /std:c++20)...
cl /nologo /c /O2 /Oi /EHsc /MT /W4 /std:c++20 /DNDEBUG /DWIN32_LEAN_AND_MEAN /DNOMINMAX ^
    /DMI_STATIC_LIB /DMI_BUILD_RELEASE /DMI_DEBUG=0 ^
    /DMTS_ENABLE_OPT_AI /DMTS_ENABLE_OPT_DAILY /DMTS_ENABLE_OPT_MICRO ^
    /DMTS_ENABLE_OPT_S4_DAILY /DMTS_ENABLE_OPT_S4_MICRO /DMTS_ENABLE_OPT_S4_AI ^
    /DMTS_ENABLE_OPT_S5_DAILY /DMTS_ENABLE_OPT_S6_RENDER ^
    /I"%ROOT%src" !MIMALLOC_INC! /Fo"%OBJ%\\" ^
    "%ROOT%src\config.cpp" ^
    "%ROOT%src\hook.cpp" ^
    "%ROOT%src\topology.cpp" ^
    "%ROOT%src\probe.cpp" ^
    "%ROOT%src\opt_distmatrix.cpp" ^
    "%ROOT%src\opt_allocator.cpp" ^
    "%ROOT%src\opt_scheduler.cpp" ^
    "%ROOT%src\opt_ai.cpp" ^
    "%ROOT%src\opt_daily.cpp" ^
    "%ROOT%src\opt_micro.cpp" ^
    "%ROOT%src\opt_s4_daily.cpp" ^
    "%ROOT%src\opt_s4_micro.cpp" ^
    "%ROOT%src\opt_s4_ai.cpp" ^
    "%ROOT%src\opt_s5_daily.cpp" ^
    "%ROOT%src\opt_s6_render.cpp" ^
    "%ROOT%src\dllmain.cpp"
if errorlevel 1 exit /b 1

echo [5/7] Linking stellaris_mt.dll (with all 17 version.dll proxy forwards)...
link /nologo /DLL /OPT:REF /OPT:ICF /PDBALTPATH:%%_PDB%% ^
    /DEF:"%ROOT%src\version_proxy.def" ^
    /OUT:"%BUILD%\stellaris_mt.dll" ^
    /IMPLIB:"%OBJ%\stellaris_mt.lib" ^
    "%OBJ%\trampoline.obj" ^
    "%OBJ%\config.obj" ^
    "%OBJ%\hook.obj" ^
    "%OBJ%\topology.obj" ^
    "%OBJ%\probe.obj" ^
    "%OBJ%\opt_distmatrix.obj" ^
    "%OBJ%\opt_allocator.obj" ^
    "%OBJ%\opt_scheduler.obj" ^
    "%OBJ%\opt_ai.obj" ^
    "%OBJ%\opt_daily.obj" ^
    "%OBJ%\opt_micro.obj" ^
    "%OBJ%\opt_s4_daily.obj" ^
    "%OBJ%\opt_s4_micro.obj" ^
    "%OBJ%\opt_s4_ai.obj" ^
    "%OBJ%\opt_s5_daily.obj" ^
    "%OBJ%\opt_s6_render.obj" ^
    "%OBJ%\dllmain.obj" ^
    !MIMALLOC_OBJ! ^
    "%OBJ%\sys_version_stub.lib" ^
    kernel32.lib user32.lib advapi32.lib bcrypt.lib
if errorlevel 1 exit /b 1

copy /Y "%BUILD%\stellaris_mt.dll" "%BUILD%\version.dll" >nul
if exist "%BUILD%\stellaris_mt.ini" del /Q "%BUILD%\stellaris_mt.ini" >nul 2>&1

echo [6/7] Building standalone self-test executables (12 suites)...
cl /nologo /O2 /EHsc /MT /W4 /std:c++20 /DNDEBUG /DWIN32_LEAN_AND_MEAN /DNOMINMAX ^
    /I"%ROOT%src" /Fo"%OBJ%\\" /Fe"%BUILD%\test_hook.exe" ^
    "%ROOT%test\test_hook.cpp" ^
    "%OBJ%\trampoline.obj" ^
    "%OBJ%\config.obj" ^
    "%OBJ%\hook.obj" ^
    "%OBJ%\topology.obj" ^
    "%OBJ%\probe.obj" ^
    /link kernel32.lib user32.lib
if errorlevel 1 exit /b 1

if exist "%ROOT%test\test_distmatrix.cpp" (
    cl /nologo /O2 /EHsc /MT /W4 /std:c++20 /DNDEBUG /DWIN32_LEAN_AND_MEAN /DNOMINMAX ^
        /I"%ROOT%src" /Fo"%OBJ%\\" /Fe"%BUILD%\test_distmatrix.exe" ^
        "%ROOT%test\test_distmatrix.cpp" ^
        "%OBJ%\hook.obj" ^
        "%OBJ%\opt_distmatrix.obj" ^
        /link kernel32.lib user32.lib
    if errorlevel 1 exit /b 1
)

if exist "%ROOT%test\test_allocator.cpp" (
    cl /nologo /O2 /EHsc /MT /W4 /std:c++20 /DNDEBUG /DWIN32_LEAN_AND_MEAN /DNOMINMAX ^
        /DMI_STATIC_LIB /DMI_BUILD_RELEASE /DMI_DEBUG=0 ^
        /I"%ROOT%src" !MIMALLOC_INC! /Fo"%OBJ%\\" /Fe"%BUILD%\test_allocator.exe" ^
        "%ROOT%test\test_allocator.cpp" ^
        "%OBJ%\hook.obj" ^
        "%OBJ%\opt_allocator.obj" ^
        !MIMALLOC_OBJ! ^
        /link kernel32.lib user32.lib advapi32.lib bcrypt.lib
    if errorlevel 1 exit /b 1
)

if exist "%ROOT%test\test_scheduler.cpp" (
    cl /nologo /O2 /EHsc /MT /W4 /std:c++20 /DNDEBUG /DWIN32_LEAN_AND_MEAN /DNOMINMAX ^
        /I"%ROOT%src" /Fo"%OBJ%\\" /Fe"%BUILD%\test_scheduler.exe" ^
        "%ROOT%test\test_scheduler.cpp" ^
        "%OBJ%\hook.obj" ^
        "%OBJ%\topology.obj" ^
        "%OBJ%\opt_scheduler.obj" ^
        /link kernel32.lib user32.lib
    if errorlevel 1 exit /b 1
)

if exist "%ROOT%test\test_ai.cpp" (
    cl /nologo /O2 /EHsc /MT /W4 /std:c++20 /DNDEBUG /DWIN32_LEAN_AND_MEAN /DNOMINMAX ^
        /I"%ROOT%src" /Fo"%OBJ%\\" /Fe"%BUILD%\test_ai.exe" ^
        "%ROOT%test\test_ai.cpp" ^
        "%OBJ%\hook.obj" ^
        "%OBJ%\opt_ai.obj" ^
        /link kernel32.lib user32.lib
    if errorlevel 1 exit /b 1
)

if exist "%ROOT%test\test_daily.cpp" (
    cl /nologo /O2 /EHsc /MT /W4 /std:c++20 /DNDEBUG /DWIN32_LEAN_AND_MEAN /DNOMINMAX ^
        /I"%ROOT%src" /Fo"%OBJ%\\" /Fe"%BUILD%\test_daily.exe" ^
        "%ROOT%test\test_daily.cpp" ^
        "%OBJ%\hook.obj" ^
        "%OBJ%\opt_daily.obj" ^
        /link kernel32.lib user32.lib
    if errorlevel 1 exit /b 1
)

if exist "%ROOT%test\test_micro.cpp" (
    cl /nologo /O2 /EHsc /MT /W4 /std:c++20 /DNDEBUG /DWIN32_LEAN_AND_MEAN /DNOMINMAX ^
        /I"%ROOT%src" /Fo"%OBJ%\\" /Fe"%BUILD%\test_micro.exe" ^
        "%ROOT%test\test_micro.cpp" ^
        "%OBJ%\hook.obj" ^
        "%OBJ%\opt_micro.obj" ^
        /link kernel32.lib user32.lib
    if errorlevel 1 exit /b 1
)

if exist "%ROOT%test\test_s4_daily.cpp" (
    cl /nologo /O2 /EHsc /MT /W4 /std:c++20 /DNDEBUG /DWIN32_LEAN_AND_MEAN /DNOMINMAX ^
        /I"%ROOT%src" /Fo"%OBJ%\\" /Fe"%BUILD%\test_s4_daily.exe" ^
        "%ROOT%test\test_s4_daily.cpp" ^
        "%OBJ%\hook.obj" ^
        "%OBJ%\opt_s4_daily.obj" ^
        /link kernel32.lib user32.lib
    if errorlevel 1 exit /b 1
)

if exist "%ROOT%test\test_s4_micro.cpp" (
    cl /nologo /O2 /EHsc /MT /W4 /std:c++20 /DNDEBUG /DWIN32_LEAN_AND_MEAN /DNOMINMAX ^
        /I"%ROOT%src" /Fo"%OBJ%\\" /Fe"%BUILD%\test_s4_micro.exe" ^
        "%ROOT%test\test_s4_micro.cpp" ^
        "%OBJ%\hook.obj" ^
        "%OBJ%\opt_s4_micro.obj" ^
        /link kernel32.lib user32.lib
    if errorlevel 1 exit /b 1
)

if exist "%ROOT%test\test_s4_ai.cpp" (
    cl /nologo /O2 /EHsc /MT /W4 /std:c++20 /DNDEBUG /DWIN32_LEAN_AND_MEAN /DNOMINMAX ^
        /I"%ROOT%src" /Fo"%OBJ%\\" /Fe"%BUILD%\test_s4_ai.exe" ^
        "%ROOT%test\test_s4_ai.cpp" ^
        "%OBJ%\hook.obj" ^
        "%OBJ%\opt_s4_ai.obj" ^
        /link kernel32.lib user32.lib
    if errorlevel 1 exit /b 1
)

if exist "%ROOT%test\test_s5_daily.cpp" (
    cl /nologo /O2 /EHsc /MT /W4 /std:c++20 /DNDEBUG /DWIN32_LEAN_AND_MEAN /DNOMINMAX ^
        /I"%ROOT%src" /Fo"%OBJ%\\" /Fe"%BUILD%\test_s5_daily.exe" ^
        "%ROOT%test\test_s5_daily.cpp" ^
        "%OBJ%\hook.obj" ^
        "%OBJ%\opt_s5_daily.obj" ^
        /link kernel32.lib user32.lib
    if errorlevel 1 exit /b 1
)

if exist "%ROOT%test\test_s6_render.cpp" (
    cl /nologo /O2 /EHsc /MT /W4 /std:c++20 /DNDEBUG /DWIN32_LEAN_AND_MEAN /DNOMINMAX ^
        /I"%ROOT%src" /Fo"%OBJ%\\" /Fe"%BUILD%\test_s6_render.exe" ^
        "%ROOT%test\test_s6_render.cpp" ^
        "%OBJ%\hook.obj" ^
        "%OBJ%\opt_s6_render.obj" ^
        /link kernel32.lib user32.lib
    if errorlevel 1 exit /b 1
)

if exist "%ROOT%tools\rip_profiler.cpp" (
    echo [7/7] Building multi-thread x64 stack-walk profiler rip_profiler.exe...
    cl /nologo /O2 /EHsc /MT /W4 /std:c++20 /DNDEBUG ^
        /Fo"%OBJ%\\" /Fe"%BUILD%\rip_profiler.exe" ^
        "%ROOT%tools\rip_profiler.cpp" ^
        /link dbghelp.lib winmm.lib kernel32.lib
    if errorlevel 1 exit /b 1
)

echo.
echo [OK] Stage 3A+3B+4+5+6 Build Succeeded:
echo   DLL  : %BUILD%\version.dll (and %BUILD%\stellaris_mt.dll)
echo   TOOL : %BUILD%\rip_profiler.exe
echo   TESTS: test_hook, test_distmatrix, test_allocator, test_scheduler, test_ai, test_daily, test_micro, test_s4_daily, test_s4_micro, test_s4_ai, test_s5_daily, test_s6_render
endlocal
exit /b 0
