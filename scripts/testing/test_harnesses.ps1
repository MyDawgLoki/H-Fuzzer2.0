# Quick harness validation test
# Tests kernelcache and SPTM harnesses with one seed each

$project = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
$python = "python3"

Write-Host "=== HARNESS VALIDATION TEST ===" -ForegroundColor Cyan

# Generate test seed (32 bytes: 4x64-bit values)
$testSeedPath = "$project\test_seed.bin"
$bytes = @(
    0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41,  # X0
    0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42,  # X1
    0x43, 0x43, 0x43, 0x43, 0x43, 0x43, 0x43, 0x43,  # X2
    0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44   # X3
)
[System.IO.File]::WriteAllBytes($testSeedPath, [byte[]]$bytes)
Write-Host "✓ Created test seed: $testSeedPath" -ForegroundColor Green

# Test 1: KernelCache harness
Write-Host "`n[1/2] Testing KernelCache harness..." -ForegroundColor Yellow
$kernelHarness = "$project\scripts\kernelcache\kernel_fuzz_afl.py"
$kernelBinary = "$project\targets\kernelcache"

$output = & $python $kernelHarness $kernelBinary $testSeedPath 2>&1
if ($LASTEXITCODE -eq 0) {
    Write-Host "✅ KernelCache harness: SUCCESS" -ForegroundColor Green
    if ($output -match "fork server") {
        Write-Host "   Fork server initialized correctly" -ForegroundColor Green
    }
} else {
    Write-Host "❌ KernelCache harness: FAILED (exit code $LASTEXITCODE)" -ForegroundColor Red
    Write-Host $output
}

# Test 2: SPTM harness
Write-Host "`n[2/2] Testing SPTM harness..." -ForegroundColor Yellow
$sptmHarness = "$project\scripts\sptm\sptm_fuzz_afl.py"
$sptmBinary = "$project\targets\sptm.bin"

$output = & $python $sptmHarness $sptmBinary $testSeedPath 2>&1
if ($LASTEXITCODE -eq 0) {
    Write-Host "✅ SPTM harness: SUCCESS" -ForegroundColor Green
    if ($output -match "fork server") {
        Write-Host "   Fork server initialized correctly" -ForegroundColor Green
    }
} else {
    Write-Host "❌ SPTM harness: FAILED (exit code $LASTEXITCODE)" -ForegroundColor Red
    Write-Host $output
}

Write-Host "`n=== VALIDATION COMPLETE ===" -ForegroundColor Cyan
