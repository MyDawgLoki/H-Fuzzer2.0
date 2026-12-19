# Export a target binary's fully-analyzed, chained-pointer-fixed-up
# memory image via Ghidra's headless analyzer, for use with
# scripts/core/ghidra_memory_loader.py instead of unicorn_fuzz.py's
# hand-rolled Mach-O segment parser (which never applies any pointer
# fixup at all).
#
# Confirmed Nov 2026: this project's SPTM target binary uses kernel-style
# chained pointer fixups (a __TEXT,__chain_starts section) covering 1018
# pointers -- Ghidra's Mach-O loader resolves all of them on import.
# Ghidra's own fixed-up value for one such table (verified by hand over
# an entire session, see relofs_fixup.py) matched exactly.
#
# Usage:
#   .\export_ghidra_memory.ps1 <path to target binary> [output dir]
#
# Requires: $env:GHIDRA_INSTALL_DIR set to a Ghidra install (the
# directory containing support\analyzeHeadless.bat), e.g.
#   $env:GHIDRA_INSTALL_DIR = "C:\Tools\ghidra"

param(
    [Parameter(Mandatory=$true)][string]$TargetBinary,
    [string]$OutDir
)

$GhidraDir = $env:GHIDRA_INSTALL_DIR
if (-not $GhidraDir) {
    Write-Output "ERROR: set `$env:GHIDRA_INSTALL_DIR to your Ghidra install (the dir containing support\analyzeHeadless.bat)"
    exit 1
}
$AnalyzeHeadless = Join-Path $GhidraDir "support\analyzeHeadless.bat"
if (-not (Test-Path $AnalyzeHeadless)) {
    Write-Output "ERROR: $AnalyzeHeadless not found -- check `$env:GHIDRA_INSTALL_DIR"
    exit 1
}

if (-not (Test-Path $TargetBinary)) {
    Write-Output "ERROR: target binary not found: $TargetBinary"
    exit 1
}

if (-not $OutDir) {
    $OutDir = Join-Path (Split-Path -Parent $TargetBinary) "ghidra_memory_export"
}
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

$ScriptDir = Join-Path $PSScriptRoot "ghidra_scripts"
$ProjectDir = Join-Path $env:TEMP "ghidra_export_project_$(Get-Random)"
New-Item -ItemType Directory -Force -Path $ProjectDir | Out-Null

Write-Output "Target: $TargetBinary"
Write-Output "Output: $OutDir"
Write-Output "--- running Ghidra headless (this does a full auto-analysis pass first) ---"

& $AnalyzeHeadless $ProjectDir "ExportProj" -import $TargetBinary `
    -scriptPath $ScriptDir -postScript ExportFixedMemory.java $OutDir `
    -deleteProject
$code = $LASTEXITCODE

Remove-Item -Recurse -Force $ProjectDir -ErrorAction SilentlyContinue

if ($code -eq 0 -and (Test-Path (Join-Path $OutDir "manifest.txt"))) {
    Write-Output "=== export succeeded: $OutDir ==="
} else {
    Write-Output "=== export FAILED (exit code $code) -- check the Ghidra output above ==="
}
exit $code
