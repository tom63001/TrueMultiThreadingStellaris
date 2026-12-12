@echo off
setlocal

call "%~dp0mt\build.bat"
if errorlevel 1 exit /b 1

set "OUT=%~dp0build"
if not exist "%OUT%" mkdir "%OUT%"

copy /Y "%~dp0mt\build\stellaris_mt.dll" "%OUT%\version.dll" >nul
if errorlevel 1 exit /b 1

copy /Y "%~dp0mt\dist\stellaris_mt.ini.example" "%OUT%\stellaris_mt.ini" >nul
if errorlevel 1 exit /b 1

echo.
echo [OK] Ready-to-install plugin files copied to:
echo   %OUT%\version.dll
echo   %OUT%\stellaris_mt.ini
echo   (Copy both files directly next to stellaris.exe)
endlocal
exit /b 0
