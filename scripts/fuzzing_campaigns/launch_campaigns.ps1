# iOS 27.0.0 Fuzzing Campaigns - AFL++ Launcher
# Targets: KernelCache (ptrace, IPC, kernel targets), SPTM (domain dispatch, hibernation, MTE, MIE)
# Kernel data-only corruption vectors (Sandbox, Locks, Mach, VM memory)

$project = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
$afl = "afl-fuzz"
$timestamp = Get-Date -Format "yyyyMMdd_HHmmss"

Write-Host "================================================" -ForegroundColor Cyan
Write-Host "iOS 27.0.0 (xnu-13432.2.10) AFL++ Campaigns" -ForegroundColor Cyan
Write-Host "================================================" -ForegroundColor Cyan

# Configuration
$campaigns = @(
    @{
        Name = "KernelCache - ptrace + IPC Registry (400 + 71 seeds)"
        Harness = "$project\scripts\kernelcache\kernel_fuzz_afl.py"
        Binary = "$project\targets\kernelcache"
        Seeds = "$project\scripts\kernelcache\kernel_afl_seeds,$project\scripts\kernelcache\ipc_registry_seeds"
        Output = "C:\tmp\afl_kernel_${timestamp}"
        Timeout = 300  # 5 min timeout for syscall handlers
    },
    @{
        Name = "Kernel - Sandbox/MACF Policy Bypass (PENDING SEEDS)"
        Harness = "$project\scripts\kernelcache\kernel_fuzz_afl.py"
        Binary = "$project\targets\kernelcache"
        Seeds = "$project\scripts\kernelcache\sandbox_policy_seeds,$project\scripts\kernelcache\kernel_afl_seeds"
        Output = "C:\tmp\afl_kernel_sandbox_${timestamp}"
        Timeout = 300
        Warning = "sandbox_policy_seeds not found; using kernel_afl_seeds as fallback"
    },
    @{
        Name = "Kernel - Lock Corruption (_duplicate_lock, PENDING SEEDS)"
        Harness = "$project\scripts\kernelcache\kernel_fuzz_afl.py"
        Binary = "$project\targets\kernelcache"
        Seeds = "$project\scripts\kernelcache\lock_corruption_seeds,$project\scripts\kernelcache\kernel_afl_seeds"
        Output = "C:\tmp\afl_kernel_locks_${timestamp}"
        Timeout = 300
        Warning = "lock_corruption_seeds not found; using kernel_afl_seeds as fallback"
    },
    @{
        Name = "Kernel - Mach Task/Thread Exploitation (PENDING SEEDS)"
        Harness = "$project\scripts\kernelcache\kernel_fuzz_afl.py"
        Binary = "$project\targets\kernelcache"
        Seeds = "$project\scripts\kernelcache\mach_task_thread_seeds,$project\scripts\kernelcache\ipc_registry_seeds"
        Output = "C:\tmp\afl_kernel_mach_${timestamp}"
        Timeout = 300
        Warning = "mach_task_thread_seeds not found; using ipc_registry_seeds as fallback (Mach messages relevant)"
    },
    @{
        Name = "Kernel - VM Memory Mapping (Red-Black Tree, PENDING SEEDS)"
        Harness = "$project\scripts\kernelcache\kernel_fuzz_afl.py"
        Binary = "$project\targets\kernelcache"
        Seeds = "$project\scripts\kernelcache\vm_memory_seeds,$project\scripts\kernelcache\kernel_afl_seeds"
        Output = "C:\tmp\afl_kernel_vmmem_${timestamp}"
        Timeout = 300
        Warning = "vm_memory_seeds not found; using kernel_afl_seeds as fallback"
    },
    @{
        Name = "SPTM - Domain Dispatch (46 seeds, HIGHEST BOUNTY)"
        Harness = "$project\scripts\sptm\sptm_fuzz_afl.py"
        Binary = "$project\targets\sptm.bin"
        Seeds = "$project\scripts\sptm\domain_dispatch_seeds"
        Output = "C:\tmp\afl_sptm_domain_${timestamp}"
        Timeout = 300
        Target = "0x1f8f4"
    },
    @{
        Name = "SPTM - Hibernation Memory (70 seeds)"
        Harness = "$project\scripts\sptm\sptm_fuzz_afl.py"
        Binary = "$project\targets\sptm.bin"
        Seeds = "$project\scripts\sptm\hibernation_seeds"
        Output = "C:\tmp\afl_sptm_hib_${timestamp}"
        Timeout = 300
        Target = "0x1b7ac"
    },
    @{
        Name = "SPTM - MTE Tag Validation (65 seeds)"
        Harness = "$project\scripts\sptm\sptm_fuzz_afl.py"
        Binary = "$project\targets\sptm.bin"
        Seeds = "$project\scripts\sptm\mte_tag_seeds"
        Output = "C:\tmp\afl_sptm_mte_${timestamp}"
        Timeout = 300
        Target = "0x2b028"
    },
    @{
        Name = "SPTM - MIE Region Integrity (64 seeds)"
        Harness = "$project\scripts\sptm\sptm_fuzz_afl.py"
        Binary = "$project\targets\sptm.bin"
        Seeds = "$project\scripts\sptm\mie_region_seeds"
        Output = "C:\tmp\afl_sptm_mie_${timestamp}"
        Timeout = 300
        Target = "0x2d920"
    },
    @{
        Name = "SPTM - MIE Tag Permissions (35 seeds, MTE variant)"
        Harness = "$project\scripts\sptm\sptm_fuzz_afl.py"
        Binary = "$project\targets\sptm.bin"
        Seeds = "$project\scripts\sptm\mie_tag_perm_seeds"
        Output = "C:\tmp\afl_sptm_mie_perm_${timestamp}"
        Timeout = 300
        Target = "0x1d87c"
    }
)

Write-Host "`nAvailable campaigns:" -ForegroundColor Yellow
Write-Host "`n[SPTM Targets - Logic Bugs]" -ForegroundColor Magenta
for ($i = 0; $i -lt $campaigns.Count; $i++) {
    if ($campaigns[$i].Name -like "SPTM*") {
        Write-Host "[$($i+1)] $($campaigns[$i].Name)" -ForegroundColor White
    }
}
Write-Host "`n[Kernel Targets - Data-Only Corruption (kernel attack surfaces)]" -ForegroundColor Magenta
for ($i = 0; $i -lt $campaigns.Count; $i++) {
    if ($campaigns[$i].Name -like "Kernel*") {
        Write-Host "[$($i+1)] $($campaigns[$i].Name)" -ForegroundColor White
    }
}
Write-Host "`n[System Targets - Foundational]" -ForegroundColor Magenta
for ($i = 0; $i -lt $campaigns.Count; $i++) {
    if ($campaigns[$i].Name -like "KernelCache*") {
        Write-Host "[$($i+1)] $($campaigns[$i].Name)" -ForegroundColor White
    }
}
Write-Host "`n[A] Launch ALL $($campaigns.Count) campaigns" -ForegroundColor Green
Write-Host "[Q] Quit" -ForegroundColor Red

$choice = Read-Host "`nSelect campaign to launch (1-$($campaigns.Count), A for all, Q to quit)"

$toRun = @()
if ($choice -eq "A" -or $choice -eq "a") {
    $toRun = $campaigns
    Write-Host "`n[WARNING] Launching all $($campaigns.Count) campaigns at once!" -ForegroundColor Yellow
    Write-Host "    Ensure your system has sufficient resources (CPU, memory, disk I/O)" -ForegroundColor Yellow
} elseif ($choice -match "^\d+$" -and [int]$choice -ge 1 -and [int]$choice -le $campaigns.Count) {
    $toRun = @($campaigns[[int]$choice - 1])
} else {
    Write-Host "Exiting." -ForegroundColor Yellow
    exit
}

Write-Host "`n================================================" -ForegroundColor Cyan
Write-Host "Launching $($toRun.Count) campaign(s)..." -ForegroundColor Cyan
Write-Host "================================================" -ForegroundColor Cyan

foreach ($campaign in $toRun) {
    Write-Host "`n[*] $($campaign.Name)" -ForegroundColor Green
    if ($campaign.Warning) {
        Write-Host "    [!] $($campaign.Warning)" -ForegroundColor Yellow
    }
    Write-Host "    Seeds: $($campaign.Seeds)" -ForegroundColor Gray
    Write-Host "    Output: $($campaign.Output)" -ForegroundColor Gray

    # Create output directory
    if (-not (Test-Path $campaign.Output)) {
        New-Item -ItemType Directory -Path $campaign.Output | Out-Null
    }

    # Handle multiple seed directories (comma-separated)
    $seedPaths = $campaign.Seeds -split ','
    $activeSeedDir = $seedPaths[0].Trim()

    if ($seedPaths.Count -gt 1) {
        # Multiple seed directories: combine them
        Write-Host "    Combining $($seedPaths.Count) seed directories..." -ForegroundColor Yellow
        $combinedDir = "$project\scripts\combined_seeds_$(Get-Date -Format 'HHmmss')"
        New-Item -ItemType Directory -Path $combinedDir -Force | Out-Null

        foreach ($seedPath in $seedPaths) {
            $seedPath = $seedPath.Trim()
            if (Test-Path $seedPath) {
                Copy-Item "$seedPath\*" -Destination $combinedDir -Force -ErrorAction SilentlyContinue | Out-Null
            } else {
                Write-Host "    [!] Seed directory not found: $seedPath" -ForegroundColor Yellow
            }
        }
        $activeSeedDir = $combinedDir
        $finalCount = (Get-ChildItem $combinedDir -File 2>$null | Measure-Object).Count
        Write-Host "    Combined directory: $finalCount seeds" -ForegroundColor Green
    } else {
        # Single seed directory
        if (-not (Test-Path $activeSeedDir)) {
            Write-Host "    [!] Seed directory not found: $activeSeedDir" -ForegroundColor Yellow
            continue
        }
    }

    # Build AFL++ command
    $aflCmd = @(
        $afl,
        "-U",                           # Unicorn mode
        "-m", "none",                   # Unlimited memory
        "-i", $activeSeedDir,           # Input seeds
        "-o", $campaign.Output,         # Output directory
        "-V", $campaign.Timeout,        # Timeout
        "-t", "5000",                   # Individual test timeout (5s)
        "--",                           # Separator
        "python3",
        $campaign.Harness,
        $campaign.Binary,
        "@@"                            # Input placeholder
    )

    # Add target offset for SPTM campaigns
    if ($campaign.Target) {
        $aflCmd += $campaign.Target
    }

    # Write campaign metadata file for crash identification
    $metadata = @{
        campaign_name = $campaign.Name
        campaign_harness = $campaign.Harness
        campaign_binary = $campaign.Binary
        campaign_target = $campaign.Target
        campaign_timeout = $campaign.Timeout
        started_at = (Get-Date -Format "o")
        output_directory = $campaign.Output
    } | ConvertTo-Json

    $metadataFile = Join-Path $campaign.Output "campaign_metadata.json"
    $metadata | Out-File -FilePath $metadataFile -Encoding UTF8

    Write-Host "    Cmd: $($aflCmd -join ' ')" -ForegroundColor DarkGray
    Write-Host "    Status: Starting..." -ForegroundColor Yellow

    & @aflCmd
    if ($LASTEXITCODE -eq 0) {
        Write-Host "    [OK] Campaign started" -ForegroundColor Green
    } else {
        Write-Host "    [FAIL] Campaign failed (exit code $LASTEXITCODE)" -ForegroundColor Red
    }
}

Write-Host "`n================================================" -ForegroundColor Cyan
Write-Host "Campaign(s) in progress. Output: C:\tmp\" -ForegroundColor Cyan
Write-Host "Monitor crashes: python3 $project\monitor_crashes.py" -ForegroundColor Green
Write-Host "================================================" -ForegroundColor Cyan
