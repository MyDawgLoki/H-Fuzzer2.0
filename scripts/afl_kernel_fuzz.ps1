# AFL++ (unicornafl) coverage-guided fuzzing for iOS kernelcache.
#
# Wraps the WSL-side AFL++ setup for kernel fuzzing, targeting syscall handlers,
# exception vectors, and internal kernel functions.
#
# Env overrides:
#   FUZZ_AFL_DURATION_S   hard duration cap (default 300s)

param()

$TargetPath = $args[0]
if (-not $TargetPath) { $TargetPath = $env:FUZZ_TARGET_PATH }
if (-not $TargetPath) {
    Write-Output "ERROR: no target path given"
    exit 1
}

$DurationS = if ($env:FUZZ_AFL_DURATION_S) { $env:FUZZ_AFL_DURATION_S } else { "300" }

# If given a directory, look for kernelcache file
if (Test-Path $TargetPath -PathType Container) {
    $candidates = @(
        "kernelcache.release.v53",
        "kernelcache",
        "kernel",
        (Get-ChildItem $TargetPath -Filter "kernelcache*" | Select-Object -First 1 | ForEach-Object { $_.FullName })
    )
    $found = $false
    foreach ($cand in $candidates) {
        if ($cand -and (Test-Path $cand)) {
            $TargetPath = $cand
            $found = $true
            break
        }
    }
    if (-not $found) {
        Write-Output "ERROR: kernelcache not found under $TargetPath"
        exit 1
    }
}

$RepoRoot = Split-Path -Parent $PSScriptRoot
$WinCrashDir = Join-Path $RepoRoot "crashes\kernel_fuzz_afl"
New-Item -ItemType Directory -Force -Path $WinCrashDir | Out-Null

function ConvertTo-WslPath($winPath) {
    $full = (Resolve-Path $winPath).Path
    $drive = $full.Substring(0, 1).ToLower()
    $rest = $full.Substring(2) -replace '\\', '/'
    "/mnt/$drive$rest"
}

$WslKernelPath = ConvertTo-WslPath $TargetPath
$WslHarnessPath = ConvertTo-WslPath (Join-Path $PSScriptRoot "kernelcache\kernel_fuzz_afl.py")
$WslLoaderPath = ConvertTo-WslPath (Join-Path $PSScriptRoot "core\unicorn_fuzz.py")
$WslSharedCachePath = ConvertTo-WslPath (Join-Path $PSScriptRoot "core\shared_cache.py")
$WslPacStripPath = ConvertTo-WslPath (Join-Path $PSScriptRoot "core\pac_strip.py")
$WslSeedsPath = ConvertTo-WslPath (Join-Path $PSScriptRoot "kernelcache\kernel_afl_seeds")
$WslCrashDir = ConvertTo-WslPath $WinCrashDir

Write-Output "Target kernel: $TargetPath"
Write-Output "Duration cap: ${DurationS}s (afl-fuzz -V)"

$scriptLines = @(
    'set -e'
    'WORKDIR=/root/fuzzer2_afl/kernel_fuzz'
    'mkdir -p "$WORKDIR/seeds" "$WORKDIR/out"'
    "cp -f '$WslHarnessPath' `"`$WORKDIR/`""
    "cp -f '$WslLoaderPath' `"`$WORKDIR/`""
    "cp -f '$WslSharedCachePath' `"`$WORKDIR/`""
    "cp -f '$WslPacStripPath' `"`$WORKDIR/`""
    'rm -f "$WORKDIR/seeds/"*'
    "cp -f '$WslSeedsPath'/* `"`$WORKDIR/seeds/`" 2>/dev/null || true"
    'if [ ! -f "$WORKDIR/seeds/seed1.bin" ]; then'
    '    head -c 64 /dev/zero > "$WORKDIR/seeds/seed1.bin"'
    'fi'
    'source /root/AFLplusplus/unicorn_mode/.venv/bin/activate'
    'cd "$WORKDIR"'
    # Run against the kernelcache's original on-disk location, not a flat
    # copy -- kernel_fuzz_afl.py resolves dyld_shared_cache relative to it.
    "/root/AFLplusplus/afl-fuzz -U -m none -i ./seeds -o ./out -V $DurationS -- python3 kernel_fuzz_afl.py '$WslKernelPath' @@"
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
