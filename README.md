# H-Fuzzer2.0

H-Fuzzer2.0 is a coverage-guided fuzzer for iOS **kernelcache** and **SPTM** (Secure Page Table Monitor) kernel addresses. It runs target code under the Unicorn ARM64e emulator with AFL++ (`unicornafl`) and records crashing inputs for triage.

No Apple firmware is included. Supply your own extracted kernelcache and SPTM binaries (see [Targets](#targets)).

## Layout

```
.
├── run.bat                          Start the GUI (Windows)
├── config/
│   ├── targets.json                 Kernel/SPTM target list (paths under ./targets)
│   ├── sptm_targets.json            The 6 SPTM fuzzing targets (offsets)
│   └── requirements.txt             Python dependencies
├── scripts/
│   ├── core/                        Unicorn engine and Mach-O helpers (loader, PAC strip, sysreg stubs, ...)
│   ├── kernelcache/                 Kernelcache AFL++ harness, grammar, analysis, kernel/IPC seeds
│   ├── sptm/                        SPTM AFL++ harness, seed generators, SPTM seeds, Ghidra analysis helpers
│   ├── fuzzing_campaigns/           Campaign launchers, crash monitor, native SPTM logic-bug harness (.c/.py)
│   ├── software/                    Tkinter GUI (fuzzer_gui.py) and Flask monitor server
│   ├── testing/                     Harness validation scripts
│   ├── utilities/                   IM4P firmware extractors
│   ├── afl_kernel_fuzz.ps1          Windows/WSL launcher for the kernelcache harness
│   └── afl_sptm_fuzz.ps1            Windows/WSL launcher for the SPTM harness
├── seeds/kernel_afl_seeds/          Kernel AFL++ seed corpus (1,000 inputs)
└── tools/
    ├── extract_sptm.py              Extract the SPTM image from firmware
    └── ipsw_extract/                IPSW reader, IM4P/LZFSE decode, kext extraction and diff helpers
```

## Requirements

- Python 3.8+ with `unicorn` (`pip install -r config/requirements.txt`) and `unicornafl`
- AFL++ with Unicorn mode
- Windows: WSL (Ubuntu) for the PowerShell launchers; tkinter for the GUI; Flask for the monitor server
- Firmware extraction: `lzfse`, `macholib`

## Targets

Place your own extracted binaries here (this folder is git-ignored):

```
targets/
├── kernelcache        decoded kernelcache
├── sptm.bin           decoded SPTM image
└── firmware/          optional IM4P inputs for the extractors
```

## Quick start

Kernelcache:

```powershell
.\scripts\afl_kernel_fuzz.ps1 .\targets\kernelcache
```

SPTM:

```powershell
.\scripts\afl_sptm_fuzz.ps1 .\targets\sptm.bin
```

Directly under AFL++ (Linux/WSL):

```bash
afl-fuzz -U -m none -i scripts/kernelcache/kernel_afl_seeds -o out/kernel -V 600 -- \
    python3 scripts/kernelcache/kernel_fuzz_afl.py ./targets/kernelcache @@

afl-fuzz -U -m none -i scripts/sptm/domain_dispatch_seeds -o out/sptm -V 600 -- \
    python3 scripts/sptm/sptm_fuzz_afl.py ./targets/sptm.bin @@
```

GUI: run `run.bat` from the repo root, or `python scripts/software/fuzzer_gui.py`.

Campaign menu: `scripts/fuzzing_campaigns/launch_campaigns.ps1`.

Validate harnesses: `scripts/testing/test_harnesses.ps1` and `python scripts/testing/test_kernel_harness.py ./targets/kernelcache`.

## Firmware extraction

- `scripts/utilities/advanced_im4p_extract.py` and `scripts/utilities/lzfse_im4p_extract.py` decode IM4P/LZFSE firmware images.
- `tools/extract_sptm.py` extracts the SPTM image.
- `tools/ipsw_extract/` reads IPSW archives and extracts or diffs kernel components.

## Output

Crash inputs and logs are written under `results/`, `crashes/`, `logs/` and `crash_results/` in the repo root. These folders are git-ignored.

## Responsible use

For authorized security research and defensive analysis only.
