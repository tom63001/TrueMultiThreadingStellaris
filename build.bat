@echo off
setlocal

set "INTERACTIVE_PAUSE=0"
if not defined CI (
    echo %CMDCMDLINE% | findstr /i /c:"/c" >nul 2>&1 && set "INTERACTIVE_PAUSE=1"
)

echo ============================================================================
echo [Stellaris Multi-Thread Optimizer] Building Windows x64 plugin from source...
echo ============================================================================

call "%~dp0mt\build.bat"
if errorlevel 1 (
    echo.
    echo [BUILD FAILED]
    echo   - To compile from source, install Visual Studio 2022 ^(or C++ Build Tools^)
    echo     with the "Desktop development with C++" ^(MSVC x64^) workload.
    echo   - Regular players do NOT need to run build.bat! Download the prebuilt
    echo     release zip ^(version.dll + stellaris_mt.ini^) directly from:
    echo     https://github.com/tom63001/TrueMultiThreadingStellaris/releases/latest
    if "%INTERACTIVE_PAUSE%"=="1" pause
    endlocal
    exit /b 1
)

set "OUT=%~dp0build"
if not exist "%OUT%" mkdir "%OUT%"

copy /Y "%~dp0mt\build\stellaris_mt.dll" "%OUT%\version.dll" >nul
if errorlevel 1 (
    echo [ERROR] Failed to copy version.dll to "%OUT%\version.dll"
    if "%INTERACTIVE_PAUSE%"=="1" pause
    endlocal
    exit /b 1
)

copy /Y "%~dp0mt\dist\stellaris_mt.ini.example" "%OUT%\stellaris_mt.ini" >nul
if errorlevel 1 (
    echo [ERROR] Failed to copy stellaris_mt.ini to "%OUT%\stellaris_mt.ini"
    if "%INTERACTIVE_PAUSE%"=="1" pause
    endlocal
    exit /b 1
)

echo.
echo ============================================================================
echo [OK] Ready-to-install plugin files generated in:
echo   %OUT%\version.dll
echo   %OUT%\stellaris_mt.ini
echo   ^(Copy both files directly next to stellaris.exe^)
echo ============================================================================
if "%INTERACTIVE_PAUSE%"=="1" pause
endlocal
exit /b 0
