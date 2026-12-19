# AFL++ Fuzzing Campaigns

Launch, manage, and monitor AFL++ fuzzing campaigns targeting iOS kernelcache and SPTM functions.

## Scripts

### Campaign launchers
- **launch_campaigns.ps1**: PowerShell menu for launching kernelcache and SPTM campaigns
- **launch_all_campaigns.sh**: Bash: launch all campaigns in tmux
- **launch_all_campaigns_bg.sh**: Bash: launch all campaigns in the background
- **afl_fuzz_wrapper.ps1**: run AFL++ inside WSL from Windows

### Harnesses
- **sptm_afl_harness.c**: native, afl-cc instrumented SPTM logic-bug harness
- **sptm_afl_harness.py**: Python version of the SPTM logic-bug harness

### Monitoring and analysis
- **monitor_crashes.py**: monitor crash results, categorize by target, attribute to a specific function
- **extract_and_analyze.ps1**: extract crashes and run Ghidra analysis

## Quick start

```bash
./launch_all_campaigns_bg.sh
python monitor_crashes.py
```

```powershell
.\launch_campaigns.ps1
.\extract_and_analyze.ps1
```

## SPTM targets

1. **Domain Dispatch** (0x1f8f4)
2. **Hibernation Memory** (0x1b7ac)
3. **MTE Validation** (0x2b028)
4. **MIE Region Integrity** (0x2d920)
5. **MIE Tag Permissions** (0x1d87c)
6. **GMMU TLB** (0x1c5f8)

Kernel campaigns use the kernelcache harness in `scripts/kernelcache/`.

## Output (relative to the repo root)

- Crashes: `./crash_results/`, `./results/`
- Campaign logs: `./logs/`
