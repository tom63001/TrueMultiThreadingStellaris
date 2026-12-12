<#
.SYNOPSIS
    Static repository, PE export/import, dual-target RVA collision, and clean-room verifier.

.DESCRIPTION
    Performs read-only static verification gates for TrueMultiThreadingStellaris:
      1. Pure 7-bit ASCII + CRLF verification across tracked `.bat` scripts (CP936 safety).
      2. `mt\build\stellaris_mt.ini` absence check (`test_hook.exe` contract).
      3. Built DLL PE64 verification (17/17 `version.dll` proxy exports + 3-DLL import allowlist)
         and dual-target `mt/verify_all.py` audit whenever local v4.6.2 (`9281`) and/or
         v3.14.1592653 (`b9c5`) `stellaris.exe` binaries are installed.
      4. Optional `-CleanWorktreeBuild`: exports committed `HEAD` into a temporary `git worktree`
         in `%TEMP%`, runs `build.bat`, executes every built `test_*.exe`, runs `verify_all.py`,
         and cleans up the temporary worktree (Stage 1-3 of PreRelease_Verification_Gate.md).

.EXAMPLE
    & "$PWD\.github\Scripts\verify_static.ps1"
    & "$PWD\.github\Scripts\verify_static.ps1" -AsciiCheckOnly
    & "$PWD\.github\Scripts\verify_static.ps1" -CleanWorktreeBuild
#>
[CmdletBinding()]
param(
    [string]$DllPath = "",

    [string]$V462Exe = "",

    [string]$V314Exe = "",

    [switch]$AsciiCheckOnly,

    [switch]$CleanWorktreeBuild
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
$mtRoot   = Join-Path $repoRoot "mt"
$failures = 0

function Find-PythonCommand {
    $exeList = New-Object System.Collections.Generic.List[string]
    if (Get-Command py.exe -ErrorAction SilentlyContinue) {
        $pyLines = & py.exe -0p 2>$null
        foreach ($ln in $pyLines) {
            if ($ln -match '([A-Za-z]:\\[^\r\n]+python\.exe)') {
                $p = $Matches[1].Trim()
                if ((Test-Path -LiteralPath $p) -and -not $exeList.Contains($p)) {
                    $exeList.Add($p)
                }
            }
        }
    }
    $candidates = @(Get-Command python.exe -All -ErrorAction SilentlyContinue)
    foreach ($c in $candidates) {
        if ($c.Source -and ($c.Source -notmatch '\\WindowsApps\\') -and -not $exeList.Contains($c.Source)) {
            $exeList.Add($c.Source)
        }
    }
    foreach ($p in $exeList) {
        & cmd.exe /d /c "`"$p`" -c `"import pefile, capstone`" >nul 2>nul"
        if ($LASTEXITCODE -eq 0) { return $p }
    }
    foreach ($p in $exeList) {
        & cmd.exe /d /c "`"$p`" -c `"import pefile`" >nul 2>nul"
        if ($LASTEXITCODE -eq 0) { return $p }
    }
    if ($exeList.Count -gt 0) { return $exeList[0] }
    return "python"
}

$pythonExe = Find-PythonCommand

function Resolve-OptionalStellarisExe([string]$Explicit, [string]$EnvVarName, [string[]]$FolderNames) {
    if (-not [string]::IsNullOrWhiteSpace($Explicit) -and (Test-Path -LiteralPath $Explicit)) {
        return (Resolve-Path -LiteralPath $Explicit).Path
    }
    $envVal = [Environment]::GetEnvironmentVariable($EnvVarName)
    if (-not [string]::IsNullOrWhiteSpace($envVal) -and (Test-Path -LiteralPath $envVal)) {
        return (Resolve-Path -LiteralPath $envVal).Path
    }
    foreach ($drv in @("C", "D", "E", "F", "G", "H")) {
        foreach ($rootRel in @(
            "SteamLibrary\steamapps\common",
            "Program Files (x86)\Steam\steamapps\common",
            "Program Files\Steam\steamapps\common",
            "Games\Steam\steamapps\common"
        )) {
            foreach ($fn in $FolderNames) {
                $cand = "${drv}:\${rootRel}\${fn}\stellaris.exe"
                if (Test-Path -LiteralPath $cand) {
                    return $cand
                }
            }
        }
    }
    return ""
}

function Test-BatAsciiAndCrlf([string]$Path) {
    $bytes = [System.IO.File]::ReadAllBytes($Path)
    for ($i = 0; $i -lt $bytes.Length; $i++) {
        $b = $bytes[$i]
        if ($b -ge 0x80) {
            Write-Host "  [FAIL] Non-ASCII byte 0x$($b.ToString('X2')) at offset $i in $Path (breaks CP936 cmd.exe!)"
            return $false
        }
        if ($b -eq 0x0A -and ($i -eq 0 -or $bytes[$i - 1] -ne 0x0D)) {
            Write-Host "  [FAIL] Lone LF (missing CRLF) at offset $i in $Path"
            return $false
        }
    }
    Write-Host "  [PASS] Pure 7-bit ASCII + CRLF: $Path ($($bytes.Length) bytes)"
    return $true
}

Write-Host "=== [1] Windows Batch ASCII + CRLF & Directory Contract Audit ==="
foreach ($relBat in @("build.bat", "mt\build.bat")) {
    $batPath = Join-Path $repoRoot $relBat
    if (Test-Path -LiteralPath $batPath) {
        if (-not (Test-BatAsciiAndCrlf $batPath)) {
            $failures++
        }
    } else {
        Write-Host "  [FAIL] Expected batch file missing: $batPath"
        $failures++
    }
}

$strayIni = Join-Path $mtRoot "build\stellaris_mt.ini"
if (Test-Path -LiteralPath $strayIni) {
    Write-Host "  [FAIL] Stray stellaris_mt.ini found in mt\build\ ($strayIni) - breaks test_hook.exe!"
    $failures++
} else {
    Write-Host "  [PASS] No stray stellaris_mt.ini inside mt\build\"
}

if ($AsciiCheckOnly) {
    if ($failures -gt 0) { exit 1 }
    Write-Host "=== Static ASCII/Contract Check PASSED (0 errors) ==="
    exit 0
}

$workRoot = $repoRoot
$tempWorktree = ""
try {
    if ($CleanWorktreeBuild) {
        $uid = [guid]::NewGuid().ToString("N").Substring(0, 8)
        $tempWorktree = Join-Path ([System.IO.Path]::GetTempPath()) "mts_cleanroom_${PID}_${uid}"
        Write-Host "`n=== [2] Clean-Room git worktree Build of HEAD ($tempWorktree) ==="
        & git -C $repoRoot worktree add --detach $tempWorktree HEAD
        if ($LASTEXITCODE -ne 0) { throw "git worktree add failed" }

        Push-Location $tempWorktree
        try {
            & cmd.exe /c build.bat
            if ($LASTEXITCODE -ne 0) {
                Write-Host "  [FAIL] Clean-room build.bat exited with $LASTEXITCODE"
                $failures++
            } else {
                Write-Host "  [PASS] Clean-room build.bat succeeded"
                Push-Location (Join-Path $tempWorktree "mt")
                try {
                    $builtTests = Get-ChildItem -LiteralPath (Join-Path $tempWorktree "mt\build") -Filter "test_*.exe" | Sort-Object Name
                    foreach ($exe in $builtTests) {
                        Write-Host "  --> Running $($exe.Name) ..."
                        & $exe.FullName
                        if ($LASTEXITCODE -ne 0) {
                            Write-Host "  [FAIL] $($exe.Name) failed with exit code $LASTEXITCODE"
                            $failures++
                        }
                    }
                } finally {
                    Pop-Location
                }
            }
        } finally {
            Pop-Location
        }
        $workRoot = $tempWorktree
    }

    $activeMtRoot = Join-Path $workRoot "mt"
    $targetDll = if (-not [string]::IsNullOrWhiteSpace($DllPath)) {
        $DllPath
    } else {
        Join-Path $activeMtRoot "build\stellaris_mt.dll"
    }

    Write-Host "`n=== [3] Static Disassembly & PE Export/Import Verification ==="
    $resolvedV462 = Resolve-OptionalStellarisExe $V462Exe "STELLARIS_V462_EXE" @("Stellaris_4.6.2", "Stellaris")
    $resolvedV314 = Resolve-OptionalStellarisExe $V314Exe "STELLARIS_V314_EXE" @("Stellaris_3.14", "Stellaris")

    $verifyPy = Join-Path $activeMtRoot "verify_all.py"
    $ranVerifyAll = $false

    if (Test-Path -LiteralPath $targetDll) {
        foreach ($pair in @(
            @{ Target = "4.6.2"; Exe = $resolvedV462 },
            @{ Target = "3.14";  Exe = $resolvedV314 }
        )) {
            if (-not [string]::IsNullOrWhiteSpace($pair.Exe)) {
                # Check if candidate exe actually matches target TimeDateStamp before asserting target
                $prevEap = $ErrorActionPreference
                $ErrorActionPreference = "Continue"
                $tsCheck = & $pythonExe -c "import pefile, sys; pe=pefile.PE(sys.argv[1], fast_load=True); print('3.14' if (pe.FILE_HEADER.TimeDateStamp==0x67E6BAF7 and pe.OPTIONAL_HEADER.SizeOfImage==0x03011000) else '4.6.2')" $pair.Exe 2>$null
                $tsExit = $LASTEXITCODE
                $ErrorActionPreference = $prevEap
                if ($tsExit -eq 0 -and $tsCheck -and ("$tsCheck").Trim() -eq $pair.Target) {
                    Write-Host "  --> Running verify_all.py --target $($pair.Target) --exe `"$($pair.Exe)`""
                    & $pythonExe $verifyPy --target $pair.Target --exe $pair.Exe
                    if ($LASTEXITCODE -ne 0) {
                        Write-Host "  [FAIL] verify_all.py failed for target $($pair.Target)"
                        $failures++
                    }
                    $ranVerifyAll = $true
                }
            }
        }

        if (-not $ranVerifyAll) {
            Write-Host "  [INFO] No local stellaris.exe binary detected; running standalone PE export/import audit on $targetDll"
            $pyCheck = @"
import pefile, sys
pe = pefile.PE(sys.argv[1])
imports = [e.dll.decode().upper() for e in getattr(pe, 'DIRECTORY_ENTRY_IMPORT', [])]
allowed = {'KERNEL32.DLL', 'USER32.DLL', 'ADVAPI32.DLL'}
assert set(imports).issubset(allowed), f'Disallowed imports: {imports}'
exports = [e.name.decode() for e in pe.DIRECTORY_ENTRY_EXPORT.symbols if e.name]
assert len(exports) == 17, f'Expected 17 version.dll proxy exports, got {len(exports)}'
print(f'  [PASS] PE64 standalone check: imports={imports}, proxy_exports={len(exports)}/17')
"@
            & $pythonExe -c $pyCheck $targetDll
            if ($LASTEXITCODE -ne 0) {
                $failures++
            }
        }
    } else {
        Write-Host "  [SKIP] Built DLL not present at $targetDll (skipping built-DLL PE check)"
    }
} finally {
    if (-not [string]::IsNullOrWhiteSpace($tempWorktree) -and (Test-Path -LiteralPath $tempWorktree)) {
        & git -C $repoRoot worktree remove --force $tempWorktree 2>$null
    }
}

Write-Host "`n=== Static Verification Summary: $failures failure(s) ==="
exit $(if ($failures -eq 0) { 0 } else { 1 })
