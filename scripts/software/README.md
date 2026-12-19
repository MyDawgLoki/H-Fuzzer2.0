# H-Fuzzer2.0 Software & GUI

**Purpose:** H-Fuzzer2.0 GUI application and supporting server infrastructure

## Scripts

### GUI Application
- **fuzzer_gui.py** — Python: Main GUI for H-Fuzzer2.0 AFL++ fuzzing framework
  - SPTM target selection (Domain Dispatch, Hibernation Memory, etc.)
  - Campaign configuration (duration, memory limit)
  - Fuzzing control (start/stop)
  - Results visualization

### Server
- **monitor_server.py** — Python: Backend server for campaign monitoring and data collection
  - Tracks crash statistics
  - Maintains crash database
  - Serves data to GUI and analytics tools

### Bootstrap
- **run.bat** (repo root) — Windows Batch: starts the GUI application

## Quick Start

### Option 1: GUI Application
```batch
run.bat        (from the repo root)
```

### Option 2: Direct Python
```bash
python fuzzer_gui.py
```

### Server (Background)
```bash
python monitor_server.py
```

## Configuration

Target selection via GUI dropdown:
- Domain Dispatch (0x1f8f4)
- Hibernation (0x1b7ac)
- MTE Validation (0x2b028)
- MIE Region (0x2d920)
- MIE Pmap (0x1d87c)
- GMMU (0x1c5f8)

## Output

- **UI:** Interactive fuzzing dashboard
- **Logs:** Fuzzing output + crash events
- **Data:** Server maintains JSON crash database

## Dependencies

- Python 3.8+
- tkinter (GUI)
- AFL++ (fuzzing backend)
