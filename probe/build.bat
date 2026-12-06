@echo off
setlocal enabledelayedexpansion

where cl >nul 2>&1
if errorlevel 1 (
    set "VCVARS="
    if exist "%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe" (
        for /f "usebackq tokens=*" %%i in (`"%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do (
            if exist "%%i\VC\Auxiliary\Build\vcvars64.bat" set "VCVARS=%%i\VC\Auxiliary\Build\vcvars64.bat"
        )
    )
    if not defined VCVARS if exist "D:\VisualStudio\VC\Auxiliary\Build\vcvars64.bat" set "VCVARS=D:\VisualStudio\VC\Auxiliary\Build\vcvars64.bat"
    if not defined VCVARS (
        echo [ERROR] Could not locate Visual Studio vcvars64.bat.
        exit /b 1
    )
    call "!VCVARS!" >nul
    if errorlevel 1 (
        echo [ERROR] Failed to initialize !VCVARS!
        exit /b 1
    )
)

set "ROOT=%~dp0"
set "BUILD=%ROOT%build"
set "OBJ=%BUILD%\obj"
if not exist "%BUILD%" mkdir "%BUILD%"
if not exist "%OBJ%" mkdir "%OBJ%"

echo [1/5] Generating version.dll forwarder stub import lib...
lib /nologo /MACHINE:X64 /DEF:"%ROOT%src\sys_version_stub.def" /OUT:"%OBJ%\sys_version_stub.lib"
if errorlevel 1 exit /b 1

echo [2/5] Assembling trampoline.asm with ml64...
ml64 /nologo /c /Fo"%OBJ%\trampoline.obj" "%ROOT%src\trampoline.asm"
if errorlevel 1 exit /b 1

echo [3/5] Compiling probe sources with cl.exe (/O2 /MT /W4)...
cl /nologo /c /O2 /Oi /GS- /EHsc /MT /W4 /std:c++17 /DWIN32_LEAN_AND_MEAN /DNOMINMAX /Fo"%OBJ%\\" ^
    "%ROOT%src\hook.cpp" ^
    "%ROOT%src\topology.cpp" ^
    "%ROOT%src\probe.cpp" ^
    "%ROOT%src\dllmain.cpp"
if errorlevel 1 exit /b 1

echo [4/5] Linking stellaris_probe.dll (with all 17 version.dll proxy forwards)...
link /nologo /DLL /OPT:REF /OPT:ICF ^
    /DEF:"%ROOT%src\version_proxy.def" ^
    /OUT:"%BUILD%\stellaris_probe.dll" ^
    /IMPLIB:"%OBJ%\stellaris_probe.lib" ^
    "%OBJ%\trampoline.obj" ^
    "%OBJ%\hook.obj" ^
    "%OBJ%\topology.obj" ^
    "%OBJ%\probe.obj" ^
    "%OBJ%\dllmain.obj" ^
    "%OBJ%\sys_version_stub.lib" ^
    kernel32.lib user32.lib
if errorlevel 1 exit /b 1

echo [5/5] Building standalone self-test test_hook.exe...
cl /nologo /O2 /EHsc /MT /W4 /std:c++17 /DWIN32_LEAN_AND_MEAN /DNOMINMAX ^
    /Fo"%OBJ%\\" /Fe"%BUILD%\test_hook.exe" ^
    "%ROOT%test\test_hook.cpp" ^
    "%OBJ%\trampoline.obj" ^
    "%OBJ%\hook.obj" ^
    "%OBJ%\topology.obj" ^
    "%OBJ%\probe.obj" ^
    /link kernel32.lib user32.lib
if errorlevel 1 exit /b 1

echo [OK] Build succeeded:
echo   DLL : %BUILD%\stellaris_probe.dll
echo   TEST: %BUILD%\test_hook.exe
endlocal
exit /b 0
