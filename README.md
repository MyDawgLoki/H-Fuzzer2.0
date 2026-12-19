<h1 align="center">H-Fuzzer2.0</h1>

<p align="center">
  A coverage-guided fuzzer for iOS kernelcache and SPTM (Secure Page Table Monitor) kernel addresses,
  running target code under the Unicorn ARM64e emulator with AFL++, with a GUI, campaign launchers and firmware extraction helpers.
</p>

<p align="center">
  <img alt="Language" src="https://img.shields.io/badge/language-Python%20%7C%20C%20%7C%20PowerShell-3776ab">
  <img alt="Engine" src="https://img.shields.io/badge/engine-AFL%2B%2B%20%2B%20Unicorn-7c5cff">
  <img alt="Target" src="https://img.shields.io/badge/target-ARM64e-0a66c2">
</p>

---

## What it is

H-Fuzzer2.0 fuzzes functions inside an iOS **kernelcache** and inside **SPTM** by loading the decoded binary into the Unicorn ARM64e emulator and letting AFL++ (through `unicornafl`) mutate inputs based on code coverage. Crashing inputs are saved for triage.

No Apple firmware is included. You supply your own extracted kernelcache and SPTM binaries (see [Targets](#targets)).

## How it works

- **Emulation instead of a device.** The target binary is mapped into Unicorn. Helper modules in `scripts/core/` load Mach-O images, strip pointer authentication bits, apply relocation fix-ups, stub system registers and skip `WFE` waits so kernel code can run under emulation.
- **Coverage-guided mutation.** AFL++ runs in Unicorn mode (`-U`) and feeds inputs to the harness through a file (`@@`). The harnesses set up registers and memory for the chosen function and report crashes.
- **Seed corpora.** Kernel and SPTM seed sets (including grammar-generated kernel and IPC seeds and per-target SPTM seeds) give AFL++ useful starting inputs.
- **Launchers wrap WSL.** On Windows, the PowerShell launchers run AFL++ inside WSL.

## Features

### Kernelcache fuzzing
- `scripts/kernelcache/kernel_fuzz_afl.py`: the AFL++ harness for kernelcache code.
- `kernel_grammar.py` and `generate_ipc_seeds.py`: generate structured kernel and IPC registry seeds.
- `analyze_kernel.py`: kernelcache analysis helper.
- Seed sets in `scripts/kernelcache/kernel_afl_seeds/`, `scripts/kernelcache/ipc_registry_seeds/` and `seeds/kernel_afl_seeds/`.

### SPTM fuzzing
- `scripts/sptm/sptm_fuzz_afl.py`: the AFL++ harness for SPTM.
- Six SPTM targets are listed in `config/sptm_targets.json`: Domain Dispatch, Hibernation Memory, MTE Validation, MIE Region Integrity, MIE Tag Permissions and GMMU TLB.
- Per-target seed generators (`generate_*_seeds.py`) and seed folders for each SPTM target.
- Native and Python SPTM logic-bug harnesses: `scripts/fuzzing_campaigns/sptm_afl_harness.c` and `.py`.
- Ghidra helper scripts in `scripts/sptm/ghidra_scripts/` and `export_ghidra_memory.ps1` for analyzing SPTM code.

### GUI and monitor
- `run.bat` starts the Tkinter GUI (`scripts/software/fuzzer_gui.py`). Choose a target, set the duration and memory limit, and use **RUN FUZZING**, **STOP** and **Results**.
- A **Script Runner** picks any script, passes arguments and streams its output.
- **Crash Results by Target** lists crashes per SPTM target with a refresh button.
- `scripts/software/monitor_server.py`: a Flask monitor server with a crash database.

### Campaigns and triage
- `launch_campaigns.ps1`: a menu for kernelcache and SPTM campaigns.
- `launch_all_campaigns.sh` and `launch_all_campaigns_bg.sh`: run all campaigns in tmux or in the background.
- `afl_fuzz_wrapper.ps1`: run AFL++ inside WSL from Windows.
- `monitor_crashes.py`: monitor crash results, categorize by target and attribute to a function.
- `extract_and_analyze.ps1`: extract crashes and run Ghidra analysis.

### Firmware extraction helpers
- `scripts/utilities/advanced_im4p_extract.py` and `lzfse_im4p_extract.py`: decode IM4P/LZFSE firmware images.
- `tools/extract_sptm.py`: extract the SPTM image.
- `tools/ipsw_extract/`: read-only IPSW helpers to list or extract an IPSW member over HTTP range requests, decode IM4P/LZFSE, dump a fileset entry as a standalone Mach-O, diff kexts and map an advisory CVE list to components.

### Validation
- `scripts/testing/test_harnesses.ps1` and `scripts/testing/test_kernel_harness.py`: harness validation scripts.

## Targets

Place your own extracted binaries here (this folder is git-ignored):

```text
targets/
├── kernelcache        decoded kernelcache
├── sptm.bin           decoded SPTM image
└── firmware/          optional IM4P inputs for the extractors
```

## Requirements

- Python 3.8 or newer with `unicorn` (`pip install -r config/requirements.txt`) and `unicornafl`.
- AFL++ with Unicorn mode.
- Windows: WSL (Ubuntu) for the PowerShell launchers; tkinter for the GUI; Flask for the monitor server.
- Firmware extraction and diffing: `lzfse`, `macholib`, and `llvm-objdump` for disassembly diffs.

## How to use

Install the Python dependencies:

```powershell
git clone https://github.com/MyDawgLoki/H-Fuzzer2.0.git
cd H-Fuzzer2.0
pip install -r config/requirements.txt
```

Kernelcache, from Windows through WSL (`FUZZ_AFL_DURATION_S` sets the duration cap, default 300 s):

```powershell
.\scripts\afl_kernel_fuzz.ps1 .\targets\kernelcache
```

SPTM (`FUZZ_SPTM_OFFSET` overrides the target offset; the default is the first target, Domain Dispatch):

```powershell
.\scripts\afl_sptm_fuzz.ps1 .\targets\sptm.bin
```

Directly under AFL++ (Linux or WSL):

```bash
afl-fuzz -U -m none -i scripts/kernelcache/kernel_afl_seeds -o out/kernel -V 600 -- \
    python3 scripts/kernelcache/kernel_fuzz_afl.py ./targets/kernelcache @@

afl-fuzz -U -m none -i scripts/sptm/domain_dispatch_seeds -o out/sptm -V 600 -- \
    python3 scripts/sptm/sptm_fuzz_afl.py ./targets/sptm.bin @@
```

GUI: run `run.bat` from the repository root, or `python scripts/software/fuzzer_gui.py`.

Typical workflow:

1. Extract your kernelcache and SPTM binaries into `targets/`.
2. Validate the harnesses with `scripts/testing/test_harnesses.ps1`.
3. Fuzz with a launcher, the campaign menu or the GUI.
4. Monitor with `scripts/fuzzing_campaigns/monitor_crashes.py`.
5. Triage with `scripts/fuzzing_campaigns/extract_and_analyze.ps1`.

## Output

Crash inputs and logs are written under `results/`, `crashes/`, `logs/` and `crash_results/` in the repository root. These folders are git-ignored.

## Project layout

| Path | Contents |
| --- | --- |
| `run.bat` | Starts the GUI on Windows |
| `config/` | Target lists and Python requirements |
| `scripts/core/` | Unicorn engine and Mach-O helpers |
| `scripts/kernelcache/` | Kernelcache harness, grammar, analysis and seeds |
| `scripts/sptm/` | SPTM harness, seed generators, seeds and Ghidra helpers |
| `scripts/fuzzing_campaigns/` | Campaign launchers, crash monitor and SPTM logic-bug harnesses |
| `scripts/software/` | GUI and monitor server |
| `scripts/testing/` | Harness validation scripts |
| `scripts/utilities/`, `tools/` | IM4P and IPSW firmware extraction helpers |
| `seeds/kernel_afl_seeds/` | Kernel AFL++ seed corpus |

## Responsible use

For authorized security research and defensive analysis only. Apple firmware binaries are not included and should not be committed.

## Contributing

H-Fuzzer2.0 is open source, and you are welcome to fork it and create your own branches. Only the maintainer can commit to this repository directly. If you want a change included, open a pull request from your fork; nothing is merged without the maintainer's approval.
