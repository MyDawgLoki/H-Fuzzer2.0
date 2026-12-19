# PowerShell script to extract SPTM and run Ghidra analysis on both targets

param(
    [switch]$KernelOnly,
    [switch]$SPTMOnly,
    [string]$GhidraPath = $(if ($env:GHIDRA_INSTALL_DIR) { $env:GHIDRA_INSTALL_DIR } else { "C:\Tools\ghidra" })  # Your installation
)

$ErrorActionPreference = "Stop"

Write-Host "`n$('='*70)" -ForegroundColor Cyan
Write-Host "GHIDRA OFFSET DISCOVERY - Kernelcache & SPTM" -ForegroundColor Cyan
Write-Host "$('='*70)`n" -ForegroundColor Cyan

# Paths
$fuzzerRoot = (Resolve-Path (Join-Path (Split-Path -Parent $PSCommandPath) "..\..")).Path
$kernelBinary = "$fuzzerRoot\targets\kernelcache"
$sptmSource = "$fuzzerRoot\targets\firmware\sptm.im4p"
$sptmExtracted = "$fuzzerRoot\sptm_extracted\sptm.bin"
$ghidraScript = "$fuzzerRoot\scripts\ghidra_offset_discovery.py"
$ghidraHome = $GhidraPath

# Verify Ghidra
if (!(Test-Path "$ghidraHome\support\analyzeHeadless.bat")) {
    Write-Host "❌ Ghidra not found at: $ghidraHome" -ForegroundColor Red
    Write-Host "   Please install Ghidra or set -GhidraPath parameter" -ForegroundColor Yellow
    exit 1
}

Write-Host "✅ Ghidra found: $ghidraHome`n" -ForegroundColor Green

# Step 1: Extract SPTM if needed
if (!$KernelOnly) {
    Write-Host "$('='*70)" -ForegroundColor Cyan
    Write-Host "STEP 1: Extract SPTM Binary" -ForegroundColor Cyan
    Write-Host "$('='*70)`n" -ForegroundColor Cyan

    if (Test-Path $sptmExtracted) {
        Write-Host "✅ SPTM already extracted at: $sptmExtracted`n" -ForegroundColor Green
    } else {
        if (!(Test-Path $sptmSource)) {
            Write-Host "❌ SPTM source not found: $sptmSource" -ForegroundColor Red
            exit 1
        }

        Write-Host "📦 Extracting SPTM from im4p container..." -ForegroundColor Yellow
        Write-Host "   Source: $sptmSource" -ForegroundColor Gray
        Write-Host "   Target: $sptmExtracted" -ForegroundColor Gray

        # Create extraction directory
        New-Item -ItemType Directory -Path (Split-Path $sptmExtracted) -Force | Out-Null

        # Run ipsw blacktop extraction
        try {
            ipsw blacktop extract-im4p $sptmSource $sptmExtracted | Out-Host
            Write-Host "✅ SPTM extracted successfully`n" -ForegroundColor Green
        } catch {
            Write-Host "❌ SPTM extraction failed: $_" -ForegroundColor Red
            Write-Host "   Make sure 'ipsw' tool is in PATH" -ForegroundColor Yellow
            exit 1
        }
    }
}

# Step 2: Analyze Kernelcache
if (!$SPTMOnly) {
    Write-Host "$('='*70)" -ForegroundColor Cyan
    Write-Host "STEP 2: Analyze Kernelcache" -ForegroundColor Cyan
    Write-Host "$('='*70)`n" -ForegroundColor Cyan

    if (!(Test-Path $kernelBinary)) {
        Write-Host "❌ Kernelcache binary not found: $kernelBinary" -ForegroundColor Red
        exit 1
    }

    Write-Host "🔍 Running Ghidra analysis on Kernelcache..." -ForegroundColor Yellow
    Write-Host "   Binary: $kernelBinary`n" -ForegroundColor Gray

    try {
        $projectDir = "$fuzzerRoot\ghidra_projects"
        New-Item -ItemType Directory -Path $projectDir -Force | Out-Null

        & "$ghidraHome\support\analyzeHeadless.bat" "$projectDir" "kernel_project" `
            -import "$kernelBinary" `
            -preScript "$ghidraScript" `
            2>&1 | Tee-Object -Variable kernelOutput | Out-Host

        Write-Host "`n✅ Kernelcache analysis complete`n" -ForegroundColor Green
    } catch {
        Write-Host "❌ Kernelcache analysis failed: $_" -ForegroundColor Red
        exit 1
    }
}

# Step 3: Analyze SPTM
if (!$KernelOnly) {
    Write-Host "$('='*70)" -ForegroundColor Cyan
    Write-Host "STEP 3: Analyze SPTM" -ForegroundColor Cyan
    Write-Host "$('='*70)`n" -ForegroundColor Cyan

    if (!(Test-Path $sptmExtracted)) {
        Write-Host "❌ SPTM binary not found: $sptmExtracted" -ForegroundColor Red
        exit 1
    }

    Write-Host "🔍 Running Ghidra analysis on SPTM..." -ForegroundColor Yellow
    Write-Host "   Binary: $sptmExtracted`n" -ForegroundColor Gray

    try {
        $projectDir = "$fuzzerRoot\ghidra_projects"

        & "$ghidraHome\support\analyzeHeadless.bat" "$projectDir" "sptm_project" `
            -import "$sptmExtracted" `
            -preScript "$ghidraScript" `
            2>&1 | Tee-Object -Variable sptmOutput | Out-Host

        Write-Host "`n✅ SPTM analysis complete`n" -ForegroundColor Green
    } catch {
        Write-Host "❌ SPTM analysis failed: $_" -ForegroundColor Red
        exit 1
    }
}

Write-Host "$('='*70)" -ForegroundColor Cyan
Write-Host "✅ ALL ANALYSIS COMPLETE" -ForegroundColor Green
Write-Host "$('='*70)" -ForegroundColor Cyan

Write-Host "`n📋 NEXT STEPS:`n" -ForegroundColor Cyan
if (!$SPTMOnly) {
    Write-Host "1. Kernelcache offsets shown above" -ForegroundColor Gray
    Write-Host "   Update: $fuzzerRoot\scripts\kernelcache\kernel_fuzz_afl.py (line 90)" -ForegroundColor Gray
}
if (!$KernelOnly) {
    Write-Host "2. SPTM offsets shown above" -ForegroundColor Gray
    Write-Host "   Update: $fuzzerRoot\scripts\sptm\sptm_fuzz_afl.py (lines 89-95)" -ForegroundColor Gray
}
Write-Host "`n"
