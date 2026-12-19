# H-Fuzzer2.0 Scripts

Scripts for the H-Fuzzer2.0 kernelcache/SPTM kernel-address fuzzer (AFL++ with Unicorn ARM64e emulation).

## Folder organization

```
scripts/
├── core/                   Unicorn engine and Mach-O helper modules
├── kernelcache/            Kernelcache AFL++ harness, grammar, analysis, seeds
├── sptm/                   SPTM AFL++ harness, seed generators, seeds, Ghidra helpers
├── fuzzing_campaigns/      AFL++ campaign management and crash monitoring
├── software/               H-Fuzzer2.0 GUI application and monitor server
├── testing/                Harness validation and kernel testing
├── utilities/              IM4P firmware extraction
├── afl_kernel_fuzz.ps1     Windows/WSL launcher for the kernelcache harness
└── afl_sptm_fuzz.ps1       Windows/WSL launcher for the SPTM harness
```

## Quick start by task

### Run fuzzing campaigns
Go to `fuzzing_campaigns/`:
- Start: `launch_campaigns.ps1`
- Monitor: `python monitor_crashes.py`
- Analyze: `extract_and_analyze.ps1`

### Use the GUI
- Run `run.bat` from the repo root, or `python scripts/software/fuzzer_gui.py`
- Choose a target and duration, then click **RUN FUZZING**

### Test the harnesses
Go to `testing/`:
- `.\test_harnesses.ps1`
- `python test_kernel_harness.py ./targets/kernelcache`

### Extract firmware data
Go to `utilities/`:
- `python advanced_im4p_extract.py --ipsw file.ipsw`
- `python lzfse_im4p_extract.py --input kernel.im4p`

## Script list

| Script | Category | Purpose |
|--------|----------|---------|
| `afl_kernel_fuzz.ps1` | scripts | Kernelcache AFL++ launcher (Windows/WSL) |
| `afl_sptm_fuzz.ps1` | scripts | SPTM AFL++ launcher (Windows/WSL) |
| `launch_campaigns.ps1` | fuzzing_campaigns | PowerShell campaign launcher |
| `launch_all_campaigns.sh` | fuzzing_campaigns | Run all campaigns in tmux |
| `launch_all_campaigns_bg.sh` | fuzzing_campaigns | Run all campaigns in the background |
| `monitor_crashes.py` | fuzzing_campaigns | Crash monitoring and attribution |
| `extract_and_analyze.ps1` | fuzzing_campaigns | Results extraction and Ghidra analysis |
| `sptm_afl_harness.c` / `.py` | fuzzing_campaigns | Native and Python SPTM logic-bug harnesses |
| `fuzzer_gui.py` | software | H-Fuzzer2.0 interactive GUI |
| `monitor_server.py` | software | Backend crash database server |
| `test_harnesses.ps1` | testing | Harness test suite |
| `test_kernel_harness.py` | testing | Kernel harness validation |
| `advanced_im4p_extract.py` | utilities | IM4P firmware extraction |
| `lzfse_im4p_extract.py` | utilities | LZFSE decompression |

## Workflow

1. Put your extracted kernelcache and SPTM binaries under `./targets/`.
2. Validate: `testing/test_harnesses.ps1`.
3. Fuzz: `fuzzing_campaigns/launch_campaigns.ps1`, a launcher `.ps1`, or the GUI.
4. Monitor: `fuzzing_campaigns/monitor_crashes.py`.
5. Triage: `fuzzing_campaigns/extract_and_analyze.ps1`.

## Dependencies

- Fuzzing: AFL++ with Unicorn mode, Python `unicorn` and `unicornafl`
- GUI/server: Python 3.8+, tkinter, Flask
- Utilities: Python 3.8+, lzfse

## Output locations (relative to the repo root)

| Output | Location |
|--------|----------|
| Crash results | `./results/`, `./crashes/` |
| Crash database | `./crash_results/` |
| Fuzzing logs | `./logs/` |
| Extracted firmware | `./targets/` |

## Notes

- Apple firmware binaries are not included and should not be committed.
- For authorized security research only.
