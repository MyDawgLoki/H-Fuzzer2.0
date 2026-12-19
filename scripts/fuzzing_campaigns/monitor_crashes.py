#!/usr/bin/env python3
"""
Crash Monitoring & Reproducibility Testing System

Watches all 7 fuzzing campaigns in real-time:
- Detects new crashes
- Tests reproducibility (25+ retries)
- Generates detailed crash reports
- Creates results dashboard
"""

import os
import subprocess
import json
import time
from pathlib import Path
from datetime import datetime
import hashlib

class CrashMonitor:
    def __init__(self):
        self.project_root = Path(__file__).resolve().parents[2]
        self.afl_base_dir = self.project_root / "results"
        self.results_dir = self.afl_base_dir / "crashes"
        self.results_dir.mkdir(parents=True, exist_ok=True)
        self.crashes_found = {}
        self.reproducibility_results = {}
        self.campaign_cache = {}
        self._discover_campaigns()

    def _discover_campaigns(self):
        r"""Discover active AFL campaigns by scanning C:\tmp\ for afl_sptm_* directories"""
        if not self.afl_base_dir.exists():
            print(f"[!] AFL base directory not found: {self.afl_base_dir}")
            return

        # Scan for afl_sptm_* directories (and others)
        campaign_dirs = list(self.afl_base_dir.glob("afl_sptm_*")) + \
                       list(self.afl_base_dir.glob("afl_kernel_*"))

        for campaign_dir in campaign_dirs:
            if campaign_dir.is_dir():
                metadata_file = campaign_dir / "campaign_metadata.json"

                if metadata_file.exists():
                    try:
                        with open(metadata_file) as f:
                            metadata = json.load(f)

                        campaign_id = campaign_dir.name
                        self.campaign_cache[campaign_id] = {
                            "name": metadata.get("campaign_name", campaign_dir.name),
                            "output_dir": str(campaign_dir),
                            "harness": metadata.get("campaign_harness", "unknown"),
                            "binary": metadata.get("campaign_binary", "unknown"),
                            "target": metadata.get("campaign_target", ""),
                            "priority": self._get_priority_for_campaign(metadata.get("campaign_name", "")),
                            "started_at": metadata.get("started_at", "")
                        }
                        print(f"[+] Discovered campaign: {campaign_id}")
                        print(f"    Name: {self.campaign_cache[campaign_id]['name']}")
                        if self.campaign_cache[campaign_id]['target']:
                            print(f"    Target: {self.campaign_cache[campaign_id]['target']}")
                    except Exception as e:
                        print(f"[!] Failed to read metadata from {metadata_file}: {e}")
                else:
                    # No metadata, but still try to infer from directory name
                    campaign_id = campaign_dir.name
                    self.campaign_cache[campaign_id] = {
                        "name": campaign_dir.name,
                        "output_dir": str(campaign_dir),
                        "harness": "unknown",
                        "binary": "unknown",
                        "target": "",
                        "priority": "UNKNOWN",
                        "started_at": ""
                    }
                    print(f"[!] No metadata for {campaign_id} (consider updating your launcher)")

    def _get_priority_for_campaign(self, campaign_name):
        """Determine priority based on campaign name"""
        if "Domain" in campaign_name or "MTE" in campaign_name:
            return "CRITICAL"
        elif "SPTM" in campaign_name:
            return "HIGH"
        else:
            return "MEDIUM"

    @property
    def campaigns(self):
        """Return discovered campaigns as a dict"""
        return self.campaign_cache

    def get_new_crashes(self):
        """Find newly discovered crashes in all campaigns"""
        new_crashes = {}

        for campaign_id, campaign_info in self.campaigns.items():
            crashes_dir = Path(campaign_info["output_dir"]) / "crashes"

            if not crashes_dir.exists():
                continue

            crash_files = list(crashes_dir.glob("*"))

            if crash_files:
                for crash_file in crash_files:
                    if crash_file.is_file() and not crash_file.name.startswith("."):
                        crash_hash = self._get_file_hash(crash_file)
                        crash_key = f"{campaign_id}_{crash_hash}"

                        if crash_key not in self.crashes_found:
                            new_crashes[crash_key] = {
                                "campaign": campaign_id,
                                "campaign_id_long": campaign_id,
                                "campaign_name": campaign_info["name"],
                                "crash_file": str(crash_file),
                                "discovered_at": datetime.now().isoformat(),
                                "file_size": crash_file.stat().st_size,
                                "hash": crash_hash,
                                "priority": campaign_info["priority"],
                                "target_offset": campaign_info.get("target", ""),
                                "output_directory": campaign_info["output_dir"],
                                "started_at": campaign_info.get("started_at", "unknown")
                            }
                            self.crashes_found[crash_key] = new_crashes[crash_key]

        return new_crashes

    def test_reproducibility(self, crash_info, num_attempts=25):
        """Test if crash can be reproduced consistently"""
        campaign_id = crash_info["campaign_id_long"]
        campaign = self.campaigns[campaign_id]
        crash_file = crash_info["crash_file"]
        target_offset = crash_info.get("target_offset", "")

        print(f"\n{'='*80}")
        print(f"REPRODUCIBILITY TEST: {campaign['name']}")
        if target_offset:
            print(f"TARGET OFFSET: {target_offset}")
        print(f"{'='*80}")
        print(f"Crash file: {crash_file}")
        print(f"Campaign directory: {campaign['output_dir']}")
        print(f"Testing {num_attempts} attempts...")
        print()

        successful_reproduces = 0
        failed_reproduces = 0

        for attempt in range(1, num_attempts + 1):
            try:
                # Build command
                cmd = [
                    "python3",
                    campaign["harness"],
                    campaign["binary"],
                    crash_file
                ]

                if target_offset:
                    cmd.append(target_offset)

                # Run with timeout
                result = subprocess.run(
                    cmd,
                    timeout=10,
                    capture_output=True,
                    text=True,
                    cwd=str(self.project_root)
                )

                # Check if crashed
                if result.returncode != 0:
                    successful_reproduces += 1
                    status = "CRASH"
                else:
                    failed_reproduces += 1
                    status = "NO CRASH"

            except subprocess.TimeoutExpired:
                successful_reproduces += 1
                status = "TIMEOUT (likely crash)"
            except Exception as e:
                failed_reproduces += 1
                status = f"ERROR: {str(e)[:30]}"

            progress = (attempt / num_attempts) * 100
            print(f"[{attempt:2d}/{num_attempts}] {status:30s} ({progress:.0f}%)")

        reproduce_rate = (successful_reproduces / num_attempts) * 100

        result = {
            "total_attempts": num_attempts,
            "successful_reproduces": successful_reproduces,
            "failed_reproduces": failed_reproduces,
            "reproducibility_rate": reproduce_rate,
            "verdict": "FLUKE" if reproduce_rate < 50 else ("INCONSISTENT" if reproduce_rate < 90 else "RELIABLE"),
            "tested_at": datetime.now().isoformat()
        }

        print()
        print(f"RESULTS:")
        print(f"  Reproduced: {successful_reproduces}/{num_attempts} ({reproduce_rate:.1f}%)")
        print(f"  Verdict: {result['verdict']}")
        print(f"  Action: {'SKIP - Fluke' if reproduce_rate < 50 else 'INVESTIGATE' if reproduce_rate < 90 else 'BOUNTY CANDIDATE'}")
        print()

        return result

    def generate_crash_report(self, crash_info, repro_result):
        """Generate detailed crash report"""
        campaign_id = crash_info["campaign_id_long"]
        campaign = self.campaigns[campaign_id]
        target_offset = crash_info.get("target_offset", "")

        # Create a detailed crash ID with target info
        target_suffix = f"_{target_offset.replace('0x', '')}" if target_offset else ""
        crash_id = f"{campaign_id}_{crash_info['hash'][:8]}{target_suffix}"

        # Build reproduction command
        repro_cmd = f"python3 {campaign['harness']} {campaign['binary']} {crash_info['crash_file']}"
        if target_offset:
            repro_cmd += f" {target_offset}"

        report = {
            "crash_id": crash_id,
            "campaign": campaign["name"],
            "campaign_directory": campaign["output_dir"],
            "campaign_started": crash_info.get("started_at", "unknown"),
            "priority": campaign["priority"],
            "target_offset": target_offset,
            "discovered": crash_info["discovered_at"],
            "crash_file": crash_info["crash_file"],
            "file_size": crash_info["file_size"],
            "hash": crash_info["hash"],
            "reproducibility": repro_result,
            "verdict": repro_result["verdict"],
            "bounty_candidate": repro_result["reproducibility_rate"] >= 90,
            "harness": campaign["harness"],
            "binary": campaign["binary"],
            "reproduction_command": repro_cmd,
            "notes": f"Crash identified for target {target_offset} in {campaign['name']}"
        }

        return report

    def save_crash_report(self, report):
        """Save crash report to JSON"""
        crash_id = report["crash_id"]
        report_file = self.results_dir / f"{crash_id}_report.json"

        with open(report_file, "w") as f:
            json.dump(report, f, indent=2)

        print(f"Report saved: {report_file}")
        return report_file

    def generate_dashboard(self):
        """Generate HTML dashboard of all crashes"""
        # Read all reports
        reports = []
        for report_file in self.results_dir.glob("*_report.json"):
            with open(report_file) as f:
                reports.append(json.load(f))

        # Sort by priority and reproducibility
        reports.sort(key=lambda x: (
            x["priority"] != "CRITICAL",
            -x["reproducibility"]["reproducibility_rate"]
        ))

        html = self._generate_html(reports)
        dashboard_file = self.results_dir / "dashboard.html"

        with open(dashboard_file, "w") as f:
            f.write(html)

        print(f"Dashboard saved: {dashboard_file}")
        return dashboard_file

    def _generate_html(self, reports):
        """Generate HTML dashboard"""
        bounty_candidates = [r for r in reports if r["bounty_candidate"]]
        flukes = [r for r in reports if r["verdict"] == "FLUKE"]
        inconsistent = [r for r in reports if r["verdict"] == "INCONSISTENT"]

        # Build HTML sections separately to avoid nested f-string issues
        bounty_html = ""
        for r in bounty_candidates:
            target_div = f'<div class="metadata">Target Offset: <span class="target-offset">{r["target_offset"]}</span></div>' if r.get("target_offset") else ""
            bounty_html += f'''
        <div class="bounty">
            <div><span class="crash-id">{r["crash_id"]}</span></div>
            <div>Campaign: {r["campaign"]}</div>
            {target_div}
            <div class="rate high">Reproducibility: {r["reproducibility"]["reproducibility_rate"]:.1f}% ({r["reproducibility"]["successful_reproduces"]}/{r["reproducibility"]["total_attempts"]} attempts)</div>
            <div class="metadata">File: {r["crash_file"]}</div>
            <div class="metadata">Campaign Dir: {r.get("campaign_directory", "unknown")}</div>
            <div>Reproduction Command:</div>
            <div class="command">{r["reproduction_command"]}</div>
            <div class="metadata">Test Result: {r["reproducibility"]["verdict"]} - Ready for bounty report</div>
        </div>
'''

        bounty_section = bounty_html if bounty_html else '<p>None yet - keep fuzzing!</p>'

        inconsistent_html = ""
        for r in inconsistent:
            target_div = f'<div class="metadata">Target Offset: <span class="target-offset">{r["target_offset"]}</span></div>' if r.get("target_offset") else ""
            inconsistent_html += f'''
        <div class="inconsistent">
            <div><span class="crash-id">{r["crash_id"]}</span></div>
            <div>Campaign: {r["campaign"]}</div>
            {target_div}
            <div class="rate medium">Reproducibility: {r["reproducibility"]["reproducibility_rate"]:.1f}% ({r["reproducibility"]["successful_reproduces"]}/{r["reproducibility"]["total_attempts"]} attempts)</div>
            <div class="metadata">Action: Retest with more attempts or different conditions</div>
            <div class="command">{r["reproduction_command"]}</div>
        </div>
'''

        inconsistent_section = inconsistent_html if inconsistent_html else '<p>None - all crashes are either reliable or flukes</p>'

        fluke_html = ""
        for r in flukes:
            target_div = f'<div class="metadata">Target Offset: <span class="target-offset">{r["target_offset"]}</span></div>' if r.get("target_offset") else ""
            fluke_html += f'''
        <div class="fluke">
            <div><span class="crash-id">{r["crash_id"]}</span></div>
            <div>Campaign: {r["campaign"]}</div>
            {target_div}
            <div class="rate low">Reproducibility: {r["reproducibility"]["reproducibility_rate"]:.1f}% ({r["reproducibility"]["successful_reproduces"]}/{r["reproducibility"]["total_attempts"]} attempts)</div>
            <div class="metadata">Status: One-off event, not viable for bounty</div>
        </div>
'''

        fluke_section = fluke_html if fluke_html else '<p>None - no one-off crashes</p>'

        html = f"""
<!DOCTYPE html>
<html>
<head>
    <title>iOS 27.0.0 SPTM Fuzzing Results - Crash Report</title>
    <style>
        body {{ font-family: Consolas, monospace; background: #0d1117; color: #e6edf3; margin: 0; padding: 20px; }}
        .container {{ max-width: 1400px; margin: 0 auto; }}
        h1 {{ color: #58a6ff; border-bottom: 2px solid #30363d; padding-bottom: 10px; }}
        h2 {{ color: #79c0ff; margin-top: 30px; }}
        .summary {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 15px; margin: 20px 0; }}
        .stat {{ background: #161b22; padding: 15px; border-left: 4px solid #58a6ff; }}
        .stat-value {{ font-size: 24px; font-weight: bold; color: #58a6ff; }}
        .stat-label {{ font-size: 12px; color: #8b949e; margin-top: 5px; }}
        .bounty {{ background: #0d3920; border: 1px solid #3fb950; padding: 15px; margin: 10px 0; }}
        .fluke {{ background: #3d1f1a; border: 1px solid #da3633; padding: 15px; margin: 10px 0; }}
        .inconsistent {{ background: #3d2817; border: 1px solid #d29922; padding: 15px; margin: 10px 0; }}
        .crash-id {{ font-weight: bold; color: #58a6ff; }}
        .target-offset {{ font-weight: bold; color: #79c0ff; padding: 2px 6px; background: #0d2438; border-radius: 3px; }}
        .rate {{ font-size: 14px; margin: 5px 0; }}
        .rate.high {{ color: #3fb950; }}
        .rate.medium {{ color: #d29922; }}
        .rate.low {{ color: #da3633; }}
        code {{ background: #0d1117; padding: 2px 6px; border-radius: 3px; border: 1px solid #30363d; }}
        .command {{ background: #161b22; padding: 10px; margin: 10px 0; border-radius: 3px; word-break: break-all; font-size: 12px; }}
        .metadata {{ background: #161b22; padding: 10px; margin: 5px 0; border-radius: 3px; border-left: 2px solid #79c0ff; font-size: 12px; }}
    </style>
</head>
<body>
    <div class="container">
        <h1>iOS 27.0.0 SPTM Fuzzing Campaign Results</h1>
        <p>Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S UTC')}</p>

        <div class="summary">
            <div class="stat">
                <div class="stat-value">{len(reports)}</div>
                <div class="stat-label">Total Crashes</div>
            </div>
            <div class="stat" style="border-left-color: #3fb950;">
                <div class="stat-value" style="color: #3fb950;">{len(bounty_candidates)}</div>
                <div class="stat-label">Bounty Candidates (90%+ reproducible)</div>
            </div>
            <div class="stat" style="border-left-color: #d29922;">
                <div class="stat-value" style="color: #d29922;">{len(inconsistent)}</div>
                <div class="stat-label">Inconsistent (50-89% reproducible)</div>
            </div>
            <div class="stat" style="border-left-color: #da3633;">
                <div class="stat-value" style="color: #da3633;">{len(flukes)}</div>
                <div class="stat-label">Flukes (<50% reproducible)</div>
            </div>
        </div>

        <h2>Bounty Candidates ({len(bounty_candidates)})</h2>
        {bounty_section}

        <h2>Inconsistent Results ({len(inconsistent)})</h2>
        {inconsistent_section}

        <h2>Flukes ({len(flukes)})</h2>
        {fluke_section}

    </div>
</body>
</html>
"""
        return html

    def _get_file_hash(self, filepath):
        """Get SHA256 hash of file"""
        sha256 = hashlib.sha256()
        with open(filepath, "rb") as f:
            sha256.update(f.read())
        return sha256.hexdigest()

    def run_monitoring_loop(self, check_interval=30):
        """Main monitoring loop"""
        print("Starting crash monitoring loop...")
        print(f"Checking every {check_interval} seconds")
        print("Ctrl+C to stop\n")

        try:
            while True:
                new_crashes = self.get_new_crashes()

                if new_crashes:
                    print(f"\n{'='*80}")
                    print(f"ALERT: {len(new_crashes)} new crash(es) detected!")
                    print(f"{'='*80}\n")

                    for crash_key, crash_info in new_crashes.items():
                        print(f"Testing reproducibility: {crash_info['campaign_name']}")
                        if crash_info.get('target_offset'):
                            print(f"  Target: {crash_info['target_offset']}")
                        print(f"  Crash file: {crash_info['crash_file']}")

                        repro_result = self.test_reproducibility(crash_info, num_attempts=25)
                        crash_report = self.generate_crash_report(crash_info, repro_result)
                        self.save_crash_report(crash_report)

                        # Update dashboard
                        self.generate_dashboard()

                        if crash_report["bounty_candidate"]:
                            print(f"\n*** BOUNTY CANDIDATE FOUND ***")
                            print(f"Campaign: {crash_report['campaign']}")
                            if crash_report.get('target_offset'):
                                print(f"Target Offset: {crash_report['target_offset']}")
                            print(f"Reproducibility: {repro_result['reproducibility_rate']:.1f}%")
                            print(f"Command: {crash_report['reproduction_command']}\n")

                time.sleep(check_interval)

        except KeyboardInterrupt:
            print("\n\nMonitoring stopped.")
            self.generate_dashboard()
            print(f"Final dashboard: {self.results_dir}/dashboard.html")

if __name__ == "__main__":
    monitor = CrashMonitor()
    monitor.run_monitoring_loop(check_interval=30)
