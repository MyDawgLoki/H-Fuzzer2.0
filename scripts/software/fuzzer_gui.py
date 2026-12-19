#!/usr/bin/env python3
"""H-Fuzzer2.0 GUI - iOS 27.0 SPTM Kernel Fuzzing Framework

AFL++ fuzzing campaigns targeting SPTM logic bugs with real-time crash tracking.
"""
import json
import os
import queue
import subprocess
import sys
import threading
import time
import tkinter as tk
from datetime import datetime
from pathlib import Path
from tkinter import filedialog, messagebox, ttk, scrolledtext

ROOT = Path(__file__).resolve().parent.parent.parent  # repo root (up from scripts/software)
SCRIPTS_DIR = ROOT / "scripts"
CONFIG_DIR = ROOT / "config"
LOGS_DIR = ROOT / "logs"

# SPTM Target configuration: iOS 27.0 (xnu-13432.2.10) kernel-address fuzzing
# Prioritized by page overflow vulnerability
SPTM_TARGETS = {
    "🔴 MIE Pmap (0x1d87c) [PAGE OVERFLOW]": {
        "offset": "0x1d87c",
        "bounty": "⭐⭐⭐⭐⭐ CRITICAL",
        "harness": "scripts/fuzzing_campaigns/sptm_afl_harness",
        "description": "PAGE OVERFLOW BUG in Pmap permission validation. Buffer overflow in verify_pmap_permission() → SPTM bypass",
        "vulnerability_type": "Page Overflow / Buffer Overflow",
    },
    "Domain Dispatch (0x4e540)": {
        "offset": "0x4e540",  # corrected Nov 2026 from 0x1f8f4 -- see sptm_elite_targets.py
        "bounty": "⭐⭐⭐⭐⭐ HIGHEST",
        "harness": "scripts/fuzzing_campaigns/sptm_afl_harness",
        "description": "Domain Dispatch logic bug - SPTM policy enforcement bypass",
    },
    "Hibernation Memory (0x1b7ac)": {
        "offset": "0x1b7ac",
        "bounty": "⭐⭐⭐⭐⭐ HIGHEST",
        "harness": "scripts/fuzzing_campaigns/sptm_afl_harness",
        "description": "Hibernation memory management bypass - critical for kernel R/W",
    },
    "⚠️ MIE Region (0x2d920) [UNVERIFIED]": {
        "offset": "0x2d920",
        "bounty": "⭐⭐⭐⭐",
        "harness": "scripts/fuzzing_campaigns/sptm_afl_harness",
        "description": "UNVERIFIED Nov 2026: this offset is actually validate_t8110dart_dart_id "
                        "(DART/IOMMU validation), not MIE region logic. No real MIE-region "
                        "location has been found yet -- see sptm_elite_targets.py.",
    },
    "MTE Init-Boundaries (0x1a5ac)": {
        "offset": "0x1a5ac",  # corrected Nov 2026 from 0x2b028 -- see sptm_elite_targets.py
        "bounty": "⭐⭐⭐⭐",
        "harness": "scripts/fuzzing_campaigns/sptm_afl_harness",
        "description": "Memory Tagging Extension validation bypass - ARM64e security "
                        "(note: this is sptm_init_mte_boundaries, a one-time boot-init guard, "
                        "possibly not attacker-reachable per-request)",
    },
    "GMMU TLBI (0x55890)": {
        "offset": "0x55890",  # corrected Nov 2026 from 0x1c5f8 -- see sptm_elite_targets.py
        "bounty": "⭐⭐⭐⭐",
        "harness": "scripts/fuzzing_campaigns/sptm_afl_harness",
        "description": "GPU Memory Management Unit TLB management - GPU memory paging",
    },
}

LOGS_DIR.mkdir(exist_ok=True)
CONFIG_DIR.mkdir(exist_ok=True)


class CrashTracker:
    """Track crashes per SPTM target."""
    def __init__(self, storage_path):
        self.storage_path = Path(storage_path)
        self.storage_path.mkdir(parents=True, exist_ok=True)
        self.crashes = {}
        self.load()

    def load(self):
        """Load crash data from disk."""
        crash_file = self.storage_path / "crashes.json"
        if crash_file.exists():
            try:
                with open(crash_file) as f:
                    self.crashes = json.load(f)
            except:
                self.crashes = {}

    def save(self):
        """Save crash data to disk."""
        crash_file = self.storage_path / "crashes.json"
        with open(crash_file, 'w') as f:
            json.dump(self.crashes, f, indent=2)

    def record_crash(self, target, crash_id, timestamp, crash_type="unknown"):
        """Record a crash for a target."""
        if target not in self.crashes:
            self.crashes[target] = []
        self.crashes[target].append({
            "crash_id": crash_id,
            "timestamp": timestamp,
            "type": crash_type,
        })
        self.save()

    def reset(self):
        """Back up the saved crash data to a timestamped file, then clear the counts."""
        crash_file = self.storage_path / "crashes.json"
        if crash_file.exists():
            backup = self.storage_path / f"crashes_{datetime.now():%Y%m%d_%H%M%S}.json.bak"
            crash_file.replace(backup)
        self.crashes = {}
        self.save()

    def get_crashes(self, target):
        """Get crashes for a target."""
        return self.crashes.get(target, [])

    def get_stats(self, target):
        """Get crash statistics for a target."""
        crashes = self.get_crashes(target)
        return {
            "total": len(crashes),
            "types": {},
        }


class FuzzerGUI(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("H-Fuzzer2.0 — iOS 27.0 SPTM Kernel Fuzzing")
        self.geometry("1200x900")
        self.minsize(1000, 700)

        self.proc = None
        self.running = False
        self.q = queue.Queue()
        self.crash_tracker = CrashTracker(ROOT / "results" / "crashes")
        self.current_target = None
        self.script_status = {}
        self.selected_script = None

        self.setup_ui()

    def setup_ui(self):
        """Create GUI layout with SPTM targets and crash tracking."""

        # Header
        header = ttk.Frame(self)
        header.pack(fill=tk.X, padx=10, pady=10)
        ttk.Label(header, text="H-Fuzzer2.0", font=("Arial", 16, "bold")).pack(side=tk.LEFT)
        ttk.Label(header, text="iOS 27.0 (xnu-13432.2.10) SPTM Exploitation Fuzzing", font=("Arial", 10)).pack(side=tk.LEFT, padx=20)

        # Main vertical split: Top (running script) + Bottom (crashes)
        main_frame = ttk.Frame(self)
        main_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)

        # TOP SECTION: Configuration + Running Script Output
        top_section = ttk.Frame(main_frame)
        top_section.pack(fill=tk.BOTH, expand=True, pady=(0, 10))

        # Target Selection
        target_frame = ttk.LabelFrame(top_section, text="SPTM Target Selection & Configuration", padding=10)
        target_frame.pack(fill=tk.X, pady=(0, 10))

        ttk.Label(target_frame, text="Target:").pack(side=tk.LEFT, padx=5)
        self.target_var = tk.StringVar(value=list(SPTM_TARGETS.keys())[0])
        target_dropdown = ttk.Combobox(
            target_frame,
            textvariable=self.target_var,
            values=list(SPTM_TARGETS.keys()),
            state="readonly",
            width=35
        )
        target_dropdown.pack(side=tk.LEFT, padx=5)
        target_dropdown.bind("<<ComboboxSelected>>", self.on_target_selected)

        ttk.Label(target_frame, text="Duration (s):").pack(side=tk.LEFT, padx=20)
        self.duration_var = tk.StringVar(value="60")
        duration_spin = ttk.Spinbox(target_frame, from_=1, to=3600, textvariable=self.duration_var, width=8)
        duration_spin.pack(side=tk.LEFT, padx=5)

        ttk.Label(target_frame, text="Memory (MB):").pack(side=tk.LEFT, padx=20)
        self.memory_var = tk.StringVar(value="none")
        memory_spin = ttk.Entry(target_frame, textvariable=self.memory_var, width=8)
        memory_spin.pack(side=tk.LEFT, padx=5)

        # Control Buttons
        self.run_btn = ttk.Button(target_frame, text="▶ RUN FUZZING", command=self.start_fuzzing)
        self.run_btn.pack(side=tk.LEFT, padx=20)

        self.stop_btn = ttk.Button(target_frame, text="⏹ STOP", command=self.stop_fuzzing, state=tk.DISABLED)
        self.stop_btn.pack(side=tk.LEFT, padx=5)

        ttk.Button(target_frame, text="📂 Results", command=self.open_results).pack(side=tk.LEFT, padx=5)

        # Script Runner
        script_frame = ttk.LabelFrame(top_section, text="Script Runner", padding=10)
        script_frame.pack(fill=tk.X, pady=(0, 10))

        self.select_btn = ttk.Button(script_frame, text="📜 Select Script", command=self.select_script)
        self.select_btn.pack(side=tk.LEFT, padx=5)

        self.script_label_var = tk.StringVar(value="No script selected")
        ttk.Label(script_frame, textvariable=self.script_label_var, width=28).pack(side=tk.LEFT, padx=5)

        ttk.Label(script_frame, text="Args:").pack(side=tk.LEFT, padx=(20, 5))
        self.script_args_var = tk.StringVar(value="")
        ttk.Entry(script_frame, textvariable=self.script_args_var, width=50).pack(side=tk.LEFT, padx=5)

        self.script_run_btn = ttk.Button(script_frame, text="▶ Run Script", command=self.run_script)
        self.script_run_btn.pack(side=tk.LEFT, padx=(20, 5))

        ttk.Button(script_frame, text="🧹 Clear Windows", command=self.clear_windows).pack(side=tk.LEFT, padx=(20, 5))

        # Target Info (compact)
        self.info_frame = ttk.LabelFrame(top_section, text="Target Info", padding=10)
        self.info_frame.pack(fill=tk.X, pady=(0, 10))
        self.info_text = tk.Text(self.info_frame, height=4, width=120, state=tk.DISABLED)
        self.info_text.pack(fill=tk.BOTH, expand=True)

        # Status Bar
        self.status_var = tk.StringVar(value="Ready")
        status_bar = ttk.Label(top_section, textvariable=self.status_var, relief=tk.SUNKEN, font=("Arial", 9, "bold"))
        status_bar.pack(fill=tk.X, pady=(0, 10))

        # Fuzzing Output Window (larger, scrollable)
        log_frame = ttk.LabelFrame(top_section, text="🔴 Running Script Output", padding=5)
        log_frame.pack(fill=tk.BOTH, expand=True)

        self.log = scrolledtext.ScrolledText(log_frame, height=20, width=120, state=tk.DISABLED, font=("Courier", 9))
        self.log.pack(fill=tk.BOTH, expand=True)

        # BOTTOM SECTION: Crash Results Window
        bottom_section = ttk.LabelFrame(main_frame, text="💥 Crash Results by Target", padding=10)
        bottom_section.pack(fill=tk.BOTH, expand=False, pady=(0, 0), ipady=5)

        # Crash results tree
        columns = ("Target", "Crashes", "Status")
        self.crash_tree = ttk.Treeview(bottom_section, columns=columns, height=8, show="headings")
        self.crash_tree.heading("Target", text="SPTM Target")
        self.crash_tree.heading("Crashes", text="Crashes")
        self.crash_tree.heading("Status", text="Status")
        self.crash_tree.column("Target", width=400)
        self.crash_tree.column("Crashes", width=100)
        self.crash_tree.column("Status", width=200)
        self.crash_tree.pack(fill=tk.BOTH, expand=True)

        # Refresh crashes button
        refresh_btn = ttk.Button(bottom_section, text="🔄 Refresh Crashes", command=self.refresh_crashes)
        refresh_btn.pack(fill=tk.X, pady=(10, 0))

        # Initial display
        self.on_target_selected()
        self.refresh_crashes()

    def on_target_selected(self, event=None):
        """Update target info when selection changes."""
        target_name = self.target_var.get()
        target = SPTM_TARGETS[target_name]

        self.info_text.config(state=tk.NORMAL)
        self.info_text.delete("1.0", tk.END)

        info = f"""Target: {target_name}
Offset: {target['offset']}
Bounty: {target['bounty']}

Description:
{target['description']}

Status: Ready to fuzz"""

        self.info_text.insert("1.0", info)
        self.info_text.config(state=tk.DISABLED)
        self.current_target = target_name

    def refresh_crashes(self):
        """Refresh crash results display."""
        # Clear tree
        for item in self.crash_tree.get_children():
            self.crash_tree.delete(item)

        # Load crash data for each target
        for target_name in SPTM_TARGETS.keys():
            crashes = self.crash_tracker.get_crashes(target_name)
            crash_count = len(crashes)

            # Determine status
            if crash_count == 0:
                status = "No crashes"
            elif crash_count < 5:
                status = "⚠️ Few crashes"
            else:
                status = "✅ Found crashes"

            # Insert row
            self.crash_tree.insert("", tk.END, values=(target_name, crash_count, status))

        for script_name, script_state in self.script_status.items():
            self.crash_tree.insert("", tk.END, values=(f"📜 {script_name}", "-", script_state))

    def log_message(self, msg):
        """Add message to log."""
        self.log.config(state=tk.NORMAL)
        self.log.insert(tk.END, msg + "\n")
        self.log.see(tk.END)
        self.log.config(state=tk.DISABLED)
        self.update()

    def start_fuzzing(self):
        """Start AFL++ fuzzing campaign on selected SPTM target."""
        target_name = self.target_var.get()
        target_info = SPTM_TARGETS[target_name]

        # Prepare command
        duration = self.duration_var.get()
        memory = self.memory_var.get()

        import re

        harness = str(ROOT / target_info["harness"])
        seeds = str(ROOT / "scripts" / "fuzzing_campaigns" / "seeds")

        # Sanitize target name for filesystem: keep only alphanumeric, underscore, hyphen
        safe_target_name = re.sub(r'[^a-z0-9_-]', '', target_name.replace(" ", "_").lower())
        output = str(ROOT / "results" / safe_target_name)

        # Create output directory
        Path(output).parent.mkdir(parents=True, exist_ok=True)

        # Create seeds directory if it doesn't exist
        Path(seeds).mkdir(parents=True, exist_ok=True)

        # Convert Windows paths to WSL paths for AFL++
        def to_wsl_path(win_path):
            r"""Convert Windows path to WSL path (C:\path -> /mnt/c/path)"""
            import re
            if re.match(r'^[A-Z]:', win_path):
                drive = win_path[0].lower()
                rest = win_path[2:].replace('\\', '/')
                return f"/mnt/{drive}/{rest}"
            return win_path

        wsl_seeds = to_wsl_path(seeds)
        wsl_output = to_wsl_path(output)
        wsl_harness = to_wsl_path(harness)
        wsl_harness_src = to_wsl_path(harness + ".c")

        # Build (or rebuild if stale) the afl-cc instrumented native harness
        # inside WSL. A plain python3 script has no AFL instrumentation, so
        # afl-fuzz's fork-server handshake has nothing to shake hands with -
        # the native binary gives real coverage-guided fuzzing + real
        # crash signals (SIGSEGV/SIGABRT) instead of a fake exit(1).
        build_cmd = (
            f'test -x "{wsl_harness}" && '
            f'[ "{wsl_harness}" -nt "{wsl_harness_src}" ] || '
            f'afl-cc -O2 -o "{wsl_harness}" "{wsl_harness_src}"'
        )

        # AFL++ env vars go inside the WSL bash -c invocation - env vars set
        # on the Windows subprocess do NOT propagate into WSL's Linux env.
        afl_env = (
            "AFL_SKIP_CPUFREQ=1 "
            "AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1 "
        )
        fuzz_cmd = (
            f'{afl_env}afl-fuzz -m {memory} -i "{wsl_seeds}" -o "{wsl_output}" '
            f'-V {duration} -- "{wsl_harness}"'
        )

        cmd = [
            "wsl", "-d", "Ubuntu", "bash", "-c",
            f'{build_cmd} && {fuzz_cmd}',
        ]

        self.log_message(f"\n{'='*70}")
        self.log_message(f"🎯 Starting SPTM Fuzzing Campaign")
        self.log_message(f"{'='*70}")
        self.log_message(f"Target: {target_name}")
        self.log_message(f"Offset: {target_info['offset']}")
        self.log_message(f"Duration: {duration}s")
        self.log_message(f"Memory: {memory} MB")
        self.log_message(f"Output: {output}")
        self.log_message(f"Command: {' '.join(cmd)}\n")

        self.running = True
        self.run_btn.config(state=tk.DISABLED)
        self.set_script_controls(tk.DISABLED)
        self.stop_btn.config(state=tk.NORMAL)
        self.status_var.set(f"🔴 Fuzzing {target_name}...")

        # Start fuzzing in background thread
        thread = threading.Thread(target=self.run_fuzzing_thread, args=(cmd, target_name), daemon=True)
        thread.start()

    def run_fuzzing_thread(self, cmd, target_name):
        """Run AFL++ in background thread."""
        try:
            self.proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                bufsize=1,
            )

            # Stream output
            for line in self.proc.stdout:
                # Check for crash patterns in output
                if "crash" in line.lower() or "crit" in line.lower():
                    crash_id = f"crash_{int(time.time())}"
                    self.crash_tracker.record_crash(target_name, crash_id, datetime.now().isoformat(), "afl_crash")
                    self.q.put(("crash", target_name))

                self.q.put(("log", line.rstrip()))

            ret = self.proc.wait()
            self.q.put(("done", ret))

        except Exception as e:
            self.q.put(("error", str(e)))

    def stop_fuzzing(self):
        """Stop fuzzing campaign."""
        if self.proc:
            try:
                self.proc.terminate()
                self.proc.wait(timeout=5)
            except:
                self.proc.kill()
            self.log_message("\n⏹ [STOPPED] Fuzzing campaign terminated by user")

        self.running = False
        self.run_btn.config(state=tk.NORMAL)
        self.set_script_controls(tk.NORMAL)
        self.stop_btn.config(state=tk.DISABLED)
        self.status_var.set("⚫ Stopped")
        self.refresh_crashes()

    def clear_windows(self):
        """Clear the script output, script rows and crash counts (saved crash data is backed up first)."""
        self.log.config(state=tk.NORMAL)
        self.log.delete("1.0", tk.END)
        self.log.config(state=tk.DISABLED)
        self.script_status.clear()
        self.crash_tracker.reset()
        self.refresh_crashes()

    def set_script_controls(self, state):
        """Enable or disable the script picker and runner together."""
        self.select_btn.config(state=state)
        self.script_run_btn.config(state=state)

    def select_script(self):
        """Choose the Python script that Run Script will execute."""
        path = filedialog.askopenfilename(
            initialdir=str(ROOT), title="Select script to run",
            filetypes=[("Python scripts", "*.py")],
        )
        if path:
            self.selected_script = path
            self.script_label_var.set(Path(path).name)

    def run_script(self):
        """Run the selected Python script in the background and stream its output."""
        if self.running:
            messagebox.showinfo("Busy", "A fuzzing campaign or script is already running.")
            return
        if not self.selected_script:
            messagebox.showinfo("No script", "Select a script first.")
            return
        path = self.selected_script
        name = Path(path).name
        cmd = [sys.executable, "-u", path, *self.script_args_var.get().split()]

        self.log_message(f"\n{'='*70}")
        self.log_message(f"📜 Running script: {path}")
        self.log_message(f"Command: {' '.join(cmd)}")
        self.log_message(f"{'='*70}")

        self.running = True
        self.run_btn.config(state=tk.DISABLED)
        self.set_script_controls(tk.DISABLED)
        self.stop_btn.config(state=tk.NORMAL)
        self.status_var.set(f"🔴 Running {name}...")
        self.script_status[name] = "🔴 Running"
        self.refresh_crashes()

        threading.Thread(target=self.run_script_thread, args=(cmd, name), daemon=True).start()

    def run_script_thread(self, cmd, name):
        """Run a script subprocess in a background thread."""
        try:
            self.proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                bufsize=1,
            )
            for line in self.proc.stdout:
                self.q.put(("log", line.rstrip()))

            ret = self.proc.wait()
            self.q.put(("script_done", (name, ret)))

        except Exception as e:
            self.q.put(("error", str(e)))

    def open_results(self):
        """Open results folder."""
        results_dir = ROOT / "results"
        if results_dir.exists():
            os.startfile(str(results_dir))
        else:
            messagebox.showinfo("No Results", "Results folder not yet created.")

    def update_ui(self):
        """Check queue for messages from fuzzing thread."""
        try:
            while True:
                msg_type, msg = self.q.get_nowait()
                if msg_type == "log":
                    self.log_message(msg)
                elif msg_type == "crash":
                    self.log_message(f"💥 [CRASH FOUND] on {msg}")
                    self.refresh_crashes()
                elif msg_type == "error":
                    self.log_message(f"❌ ERROR: {msg}")
                    self.running = False
                    self.run_btn.config(state=tk.NORMAL)
                    self.set_script_controls(tk.NORMAL)
                    self.stop_btn.config(state=tk.DISABLED)
                elif msg_type == "script_done":
                    script_name, ret = msg
                    self.script_status[script_name] = "✅ Done (exit 0)" if ret == 0 else f"❌ Failed (exit {ret})"
                    self.log_message(f"\n✅ [SCRIPT COMPLETE] {script_name} exited with code {ret}")
                    self.running = False
                    self.proc = None
                    self.run_btn.config(state=tk.NORMAL)
                    self.set_script_controls(tk.NORMAL)
                    self.stop_btn.config(state=tk.DISABLED)
                    self.status_var.set(f"🟢 Script complete: {script_name}")
                    self.refresh_crashes()
                elif msg_type == "done":
                    self.log_message(f"\n✅ [COMPLETE] Fuzzing finished with exit code {msg}")
                    self.running = False
                    self.run_btn.config(state=tk.NORMAL)
                    self.set_script_controls(tk.NORMAL)
                    self.stop_btn.config(state=tk.DISABLED)
                    self.status_var.set("🟢 Complete")
                    self.refresh_crashes()
        except queue.Empty:
            pass

        self.after(100, self.update_ui)


if __name__ == "__main__":
    app = FuzzerGUI()
    app.after(100, app.update_ui)
    app.mainloop()
