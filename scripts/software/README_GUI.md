# H-Fuzzer2.0 GUI - iOS 27.0 SPTM Kernel Fuzzing

Updated GUI for targeting iOS 27.0 SPTM (Secure Processing and Trust Management) logic bugs with real-time crash tracking.

## Updated Features

### 1. SPTM Target Selection
The GUI now displays 6 SPTM targets with bounty prioritization:

| Target | Offset | Bounty | Priority |
|--------|--------|--------|----------|
| **Domain Dispatch** | 0x1f8f4 | ⭐⭐⭐⭐⭐ HIGHEST | 1 |
| **Hibernation Memory** | 0x1b7ac | ⭐⭐⭐⭐⭐ HIGHEST | 2 |
| MTE Validation | 0x2b028 | ⭐⭐⭐⭐ | 3 |
| MIE Region | 0x2d920 | ⭐⭐⭐⭐ | 4 |
| MIE Pmap | 0x1d87c | ⭐⭐⭐⭐ | 5 |
| GMMU TLB | 0x1c5f8 | ⭐⭐⭐⭐ | 6 |

### 2. Left Panel: Fuzzing Configuration
- **Target Selection Dropdown** — Choose from 6 SPTM targets
- **Target Information Display** — Shows:
  - Selected target name and offset
  - Bounty level (⭐ rating)
  - Detailed vulnerability description
  - Status indicator
- **Fuzzing Configuration** — Duration and memory limits
- **Control Buttons** — Run/Stop fuzzing, open results
- **Status Bar** — Real-time fuzzing status
- **Fuzzing Output Log** — Live AFL++ output streaming

### 3. Right Panel: Crash Results Tracking
- **Crash Results Table** — Shows per-target statistics:
  - Target name
  - Number of crashes found
  - Status indicator (No crashes / Few crashes / Found crashes)
- **Refresh Button** — Manually update crash statistics
- **Real-time Updates** — Automatically refreshed when crashes detected

## GUI Layout

```
┌─────────────────────────────────────────────────────────────────────┐
│                    H-Fuzzer2.0 iOS 27.0 SPTM Kernel Fuzzing   │
├─────────────────────────────────────────────────────┬───────────────┤
│ LEFT PANEL (900px)                                  │ RIGHT PANEL   │
│                                                     │ (350px)       │
│ ┌─────────────────────────────────────────────┐    │               │
│ │ SPTM Target Selection                        │    │ ┌───────────┐│
│ │ [Domain Dispatch (0x1f8f4)          ▼]       │    │ │  Crash    ││
│ └─────────────────────────────────────────────┘    │ │ Results   ││
│                                                     │ │ by Target ││
│ ┌─────────────────────────────────────────────┐    │ │           ││
│ │ Target Information                           │    │ │ Domain    ││
│ │ ─────────────────────────────────────────    │    │ │ Dispatch  ││
│ │ Target: Domain Dispatch (0x1f8f4)           │    │ │ 12  ✅    ││
│ │ Bounty: ⭐⭐⭐⭐⭐ HIGHEST                      │    │ │           ││
│ │ Description: Domain Dispatch logic bug...   │    │ │ Hibernat. ││
│ │ Status: Ready to fuzz                       │    │ │ 8   ✅    ││
│ └─────────────────────────────────────────────┘    │ │           ││
│                                                     │ │ MTE Val.  ││
│ ┌─────────────────────────────────────────────┐    │ │ 0   ⚠️    ││
│ │ Fuzzing Configuration                        │    │ │           ││
│ │ Duration: 60 ▬  Memory: none                 │    │ │ ...       ││
│ └─────────────────────────────────────────────┘    │ │           ││
│                                                     │ │ [🔄 Ref.] ││
│ [▶ RUN FUZZING] [⏹ STOP] [📂 Results]             │ └───────────┘│
│                                                     │               │
│ Status: 🟢 Ready                                   │               │
│                                                     │               │
│ ┌─────────────────────────────────────────────┐    │               │
│ │ Fuzzing Output                               │    │               │
│ │                                              │    │               │
│ │ [AFL++ output stream...]                    │    │               │
│ │                                              │    │               │
│ └─────────────────────────────────────────────┘    │               │
└─────────────────────────────────────────────────────┴───────────────┘
```

## Usage

### 1. Select SPTM Target
- Click the dropdown in "SPTM Target Selection"
- Choose target from 6 priority-ordered options
- Target info panel updates automatically

### 2. Configure Fuzzing
- Set Duration (1-3600 seconds, default 60)
- Set Memory Limit (MB, or "none" for unlimited)
- Leave defaults for quick testing

### 3. Run Fuzzing
- Click **▶ RUN FUZZING** button
- Status bar shows 🔴 (Fuzzing in progress)
- Fuzzing output displays in real-time
- Crashes automatically tracked and displayed

### 4. Monitor Crashes
- Right panel shows crash count per target
- Status updates:
  - "No crashes" — no crashes yet
  - "⚠️ Few crashes" — 1-4 crashes found
  - "✅ Found crashes" — 5+ crashes found
- Click **🔄 Refresh Crashes** to update manually

### 5. Stop Fuzzing
- Click **⏹ STOP** button while fuzzing
- Status bar shows ⚫ (Stopped)
- Crashes from this session saved

### 6. View Results
- Click **📂 Results** button to open results folder
- Each target has subdirectory: `domain_dispatch_0x1f8f4`, etc.
- Crashing inputs saved for triage

## Crash Data Storage

Crashes are stored in: `./results/crashes/crashes.json`

Format:
```json
{
  "Domain Dispatch (0x1f8f4)": [
    {
      "crash_id": "crash_1731012345",
      "timestamp": "2026-11-20T15:32:45",
      "type": "afl_crash"
    }
  ]
}
```

## Configuration Files

- **`config/sptm_targets.json`** — SPTM target definitions with offsets and priority levels
- **`scripts/software/fuzzer_gui.py`** — GUI application (this file)

## Status Indicators

| Indicator | Meaning |
|-----------|---------|
| 🟢 | Ready / Complete |
| 🔴 | Fuzzing in progress |
| ⚫ | Stopped |
| 💥 | Crash detected |
| ⚠️ | Few crashes (1-4) |
| ✅ | Multiple crashes (5+) |

## Next Steps

1. Run fuzzing campaigns on the SPTM targets
2. Monitor crash results in the right panel
3. Triage crashing inputs saved under `./results/`

---

**Last Updated:** 2026-11-20  
**iOS Version:** 27.0 (xnu-13432.2.10)  
**Framework:** AFL++ Unicorn ARM64e Emulation
