# AFL++ (unicornafl) coverage-guided fuzzing for iOS SPTM (Secure Page Table
# Monitor / Secure Processor Task Manager) logic bugs.
#
# BLOCKED until the real SPTM binary is extracted from firmware: as of this
# writing, Parsed Targets/SPTM/ is empty -- only the encrypted/undecoded
# sptm.t8150.release.im4p exists under Firmware/. This script will fail its
# target-file check until that extraction is done (needs img4/pyimg4
# tooling, not currently installed). Until then, use the SPTM C harness via
# the GUI (scripts/fuzzing_campaigns/sptm_afl_harness.c) -- that one is
# verified working end-to-end.
#
# Env overrides:
#   FUZZ_AFL_DURATION_S   hard duration cap (default 300s)
#   FUZZ_SPTM_OFFSET      hex offset override (default: first elite target,
#                         0x1f8f4 -- domain dispatch)

param()

$TargetPath = $args[0]
if (-not $TargetPath) { $TargetPath = $env:FUZZ_TARGET_PATH }
if (-not $TargetPath) {
    Write-Output "ERROR: no target path given"
    exit 1
}

$DurationS = if ($env:FUZZ_AFL_DURATION_S) { $env:FUZZ_AFL_DURATION_S } else { "300" }
$SptmOffset = if ($env:FUZZ_SPTM_OFFSET) { $env:FUZZ_SPTM_OFFSET } else { "" }

if (Test-Path $TargetPath -PathType Container) {
    $candidate = Join-Path $TargetPath "SPTM"
    if (-not (Test-Path $candidate)) {
        Write-Output "ERROR: SPTM binary not found under $TargetPath"
        Write-Output "NOTE: Parsed Targets/SPTM/ is empty until the real binary is"
        Write-Output "extracted from Firmware/sptm.t8150.release.im4p (needs img4/pyimg4)."
        exit 1
    }
    $TargetPath = $candidate
}

$RepoRoot = Split-Path -Parent $PSScriptRoot
$WinCrashDir = Join-Path $RepoRoot "crashes\sptm_fuzz_afl"
New-Item -ItemType Directory -Force -Path $WinCrashDir | Out-Null

function ConvertTo-WslPath($winPath) {
    $full = (Resolve-Path $winPath).Path
    $drive = $full.Substring(0, 1).ToLower()
    $rest = $full.Substring(2) -replace '\\', '/'
    "/mnt/$drive$rest"
}

$WslSptmPath = ConvertTo-WslPath $TargetPath
$WslHarnessPath = ConvertTo-WslPath (Join-Path $PSScriptRoot "sptm\sptm_fuzz_afl.py")
$WslLoaderPath = ConvertTo-WslPath (Join-Path $PSScriptRoot "core\unicorn_fuzz.py")
$WslSharedCachePath = ConvertTo-WslPath (Join-Path $PSScriptRoot "core\shared_cache.py")
$WslPacStripPath = ConvertTo-WslPath (Join-Path $PSScriptRoot "core\pac_strip.py")
$WslSysregStubPath = ConvertTo-WslPath (Join-Path $PSScriptRoot "core\sysreg_stub.py")
$WslSeedsPath = ConvertTo-WslPath (Join-Path $PSScriptRoot "sptm\sptm_seeds")
$WslCrashDir = ConvertTo-WslPath $WinCrashDir

Write-Output "Target SPTM binary: $TargetPath"
Write-Output "Duration cap: ${DurationS}s (afl-fuzz -V)"
if ($SptmOffset) { Write-Output "Offset override: $SptmOffset" }

$harnessArgs = if ($SptmOffset) { "'$WslSptmPath' @@ $SptmOffset" } else { "'$WslSptmPath' @@" }

$scriptLines = @(
    'set -e'
    'WORKDIR=/root/fuzzer2_afl/sptm_fuzz'
    'mkdir -p "$WORKDIR/seeds" "$WORKDIR/out"'
    "cp -f '$WslHarnessPath' `"`$WORKDIR/`""
    "cp -f '$WslLoaderPath' `"`$WORKDIR/`""
    "cp -f '$WslSharedCachePath' `"`$WORKDIR/`""
    "cp -f '$WslPacStripPath' `"`$WORKDIR/`""
    "cp -f '$WslSysregStubPath' `"`$WORKDIR/`""
    'rm -f "$WORKDIR/seeds/"*'
    "cp -f '$WslSeedsPath'/* `"`$WORKDIR/seeds/`" 2>/dev/null || true"
    'if [ ! -f "$WORKDIR/seeds/seed1.bin" ]; then'
    '    head -c 32 /dev/zero > "$WORKDIR/seeds/seed1.bin"'
    'fi'
    'source /root/AFLplusplus/unicorn_mode/.venv/bin/activate'
    'cd "$WORKDIR"'
    # Run against the SPTM binary's original on-disk location, not a flat
    # copy -- sptm_fuzz_afl.py resolves dyld_shared_cache relative to it
    # (see the NOTE in that file about the exact parent depth).
    "/root/AFLplusplus/afl-fuzz -U -m none -i ./seeds -o ./out -V $DurationS -- python3 sptm_fuzz_afl.py $harnessArgs"
    'echo "--- afl-fuzz exited, copying any crashes back to Windows ---"'
    'if ls ./out/default/crashes/id:* >/dev/null 2>&1; then'
    "    cp -f ./out/default/crashes/id:* '$WslCrashDir'/"
    '    echo "copied $(ls ./out/default/crashes/id:* | wc -l) crash file(s)"'
    'else'
    '    echo "no crashes found this run"'
    'fi'
)

$tmpScript = [System.IO.Path]::GetTempFileName()
($scriptLines -join "`n") | Out-File -FilePath $tmpScript -Encoding ascii -NoNewline
$wslTmpScript = ConvertTo-WslPath $tmpScript

Write-Output "--- launching afl-fuzz under WSL ---"
wsl.exe -d Ubuntu -- bash "$wslTmpScript"
$code = $LASTEXITCODE
Remove-Item -Force $tmpScript -ErrorAction SilentlyContinue
Write-Output "=== afl-fuzz wrapper exit code: $code ==="
exit $code
