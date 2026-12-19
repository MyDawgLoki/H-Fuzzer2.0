#!/usr/bin/env python3
"""
Interactive Web Dashboard for iOS 27.0.1 Fuzzing Campaign
Control panel with buttons to launch campaigns, monitor progress, and view results
"""

from flask import Flask, render_template_string, jsonify, request
import subprocess
import json
import os
from pathlib import Path
from datetime import datetime
import threading
import psutil

app = Flask(__name__)
app.config['JSON_SORT_KEYS'] = False

FUZZ_DIR = Path(__file__).resolve().parents[2]
RESULTS_DIR = FUZZ_DIR / "crash_results"
RESULTS_DIR.mkdir(parents=True, exist_ok=True)

# Track active processes
active_processes = {}
monitor_thread = None
monitoring = False

class CampaignManager:
    def __init__(self):
        self.campaigns = {
            "txm": {
                "name": "TXM Code-Signing",
                "output": "/tmp/txm_out",
                "seeds": "scripts/sptm/txm_codesign_seeds",
                "harness": "scripts/sptm/sptm_fuzz_afl.py",
                "binary": "sptm.bin",
                "args": "",
                "priority": "CRITICAL"
            },
            "domain": {
                "name": "SPTM Domain Dispatch",
                "output": "/tmp/domain_out",
                "seeds": "scripts/sptm/domain_dispatch_seeds",
                "harness": "scripts/sptm/sptm_fuzz_afl.py",
                "binary": "sptm.bin",
                "args": "",
                "priority": "CRITICAL"
            },
            "hibernation": {
                "name": "Hibernation Memory",
                "output": "/tmp/hib_out",
                "seeds": "scripts/sptm/hibernation_seeds",
                "harness": "scripts/sptm/sptm_fuzz_afl.py",
                "binary": "sptm.bin",
                "args": "0x1b7ac",
                "priority": "CRITICAL"
            },
            "mte": {
                "name": "MTE Tag Validation",
                "output": "/tmp/mte_out",
                "seeds": "scripts/sptm/mte_tag_seeds",
                "harness": "scripts/sptm/sptm_fuzz_afl.py",
                "binary": "sptm.bin",
                "args": "0x2b028",
                "priority": "HIGH"
            },
            "mie": {
                "name": "MIE Region Integrity",
                "output": "/tmp/mie_out",
                "seeds": "scripts/sptm/mie_region_seeds",
                "harness": "scripts/sptm/sptm_fuzz_afl.py",
                "binary": "sptm.bin",
                "args": "",
                "priority": "HIGH"
            },
            "perm": {
                "name": "Tag Permissions",
                "output": "/tmp/perm_out",
                "seeds": "scripts/sptm/mie_tag_perm_seeds",
                "harness": "scripts/sptm/sptm_fuzz_afl.py",
                "binary": "sptm.bin",
                "args": "0x2b028",
                "priority": "HIGH"
            },
            "ipc": {
                "name": "IPC/Mach Registry",
                "output": "/tmp/ipc_out",
                "seeds": "scripts/kernelcache/ipc_registry_seeds",
                "harness": "scripts/kernelcache/kernel_fuzz_afl.py",
                "binary": "kernelcache.bin",
                "args": "",
                "priority": "HIGH"
            }
        }

    def launch_campaign(self, campaign_id):
        campaign = self.campaigns.get(campaign_id)
        if not campaign:
            return {"error": f"Campaign {campaign_id} not found"}

        cmd = [
            "afl-fuzz", "-U", "-m", "none",
            "-i", campaign["seeds"],
            "-o", campaign["output"],
            "-V", "600" if campaign_id != "ipc" else "1200",
            "--",
            "python3", campaign["harness"], campaign["binary"]
        ]

        if campaign["args"]:
            cmd.append(campaign["args"])

        cmd.append("@@")

        try:
            proc = subprocess.Popen(cmd, cwd=str(FUZZ_DIR))
            active_processes[campaign_id] = {
                "pid": proc.pid,
                "name": campaign["name"],
                "started": datetime.now().isoformat()
            }
            return {"status": "started", "pid": proc.pid, "campaign": campaign["name"]}
        except Exception as e:
            return {"error": str(e)}

    def launch_all(self):
        results = {}
        for campaign_id in self.campaigns:
            results[campaign_id] = self.launch_campaign(campaign_id)
        return results

    def stop_campaign(self, campaign_id):
        if campaign_id in active_processes:
            try:
                proc = psutil.Process(active_processes[campaign_id]["pid"])
                proc.terminate()
                proc.wait(timeout=5)
                del active_processes[campaign_id]
                return {"status": "stopped", "campaign": campaign_id}
            except Exception as e:
                return {"error": str(e)}
        return {"error": f"Campaign {campaign_id} not running"}

    def get_status(self):
        status = {
            "monitoring": monitoring,
            "active_campaigns": {},
            "crashes": {"total": 0, "bounty": 0, "inconsistent": 0, "fluke": 0}
        }

        # Get active campaigns
        for cid, info in active_processes.items():
            try:
                psutil.Process(info["pid"])
                status["active_campaigns"][cid] = info
            except:
                del active_processes[cid]

        # Get crash summary
        for report_file in RESULTS_DIR.glob("*_report.json"):
            with open(report_file) as f:
                report = json.load(f)
                status["crashes"]["total"] += 1
                if report["bounty_candidate"]:
                    status["crashes"]["bounty"] += 1
                elif report["verdict"] == "INCONSISTENT":
                    status["crashes"]["inconsistent"] += 1
                else:
                    status["crashes"]["fluke"] += 1

        return status

    def get_crashes(self):
        crashes = []
        for report_file in RESULTS_DIR.glob("*_report.json"):
            with open(report_file) as f:
                crashes.append(json.load(f))

        crashes.sort(key=lambda x: (
            x["priority"] != "CRITICAL",
            -x["reproducibility"]["reproducibility_rate"]
        ))
        return crashes

manager = CampaignManager()

@app.route('/')
def dashboard():
    return render_template_string(HTML_TEMPLATE)

@app.route('/api/status')
def api_status():
    return jsonify(manager.get_status())

@app.route('/api/crashes')
def api_crashes():
    return jsonify(manager.get_crashes())

@app.route('/api/campaign/launch/<campaign_id>', methods=['POST'])
def api_launch_campaign(campaign_id):
    result = manager.launch_campaign(campaign_id)
    return jsonify(result)

@app.route('/api/campaign/launch-all', methods=['POST'])
def api_launch_all():
    results = manager.launch_all()
    return jsonify(results)

@app.route('/api/campaign/stop/<campaign_id>', methods=['POST'])
def api_stop_campaign(campaign_id):
    result = manager.stop_campaign(campaign_id)
    return jsonify(result)

@app.route('/api/monitor/start', methods=['POST'])
def api_start_monitor():
    global monitoring, monitor_thread
    if not monitoring:
        monitoring = True
        monitor_thread = threading.Thread(target=run_monitor, daemon=True)
        monitor_thread.start()
        return jsonify({"status": "monitor started"})
    return jsonify({"status": "monitor already running"})

@app.route('/api/monitor/stop', methods=['POST'])
def api_stop_monitor():
    global monitoring
    monitoring = False
    return jsonify({"status": "monitor stopped"})

def run_monitor():
    global monitoring
    from monitor_crashes import CrashMonitor
    monitor = CrashMonitor()
    while monitoring:
        try:
            new_crashes = monitor.get_new_crashes()
            if new_crashes:
                for crash_key, crash_info in new_crashes.items():
                    repro_result = monitor.test_reproducibility(crash_info, num_attempts=25)
                    crash_report = monitor.generate_crash_report(crash_info, repro_result)
                    monitor.save_crash_report(crash_report)
                    monitor.generate_dashboard()
            monitor_thread.sleep(30)
        except Exception as e:
            print(f"Monitor error: {e}")
            break

HTML_TEMPLATE = """
<!DOCTYPE html>
<html>
<head>
    <title>iOS 27.0.1 Fuzzing Control Panel</title>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body {
            font-family: 'Courier New', monospace;
            background: linear-gradient(135deg, #0d1117 0%, #161b22 100%);
            color: #e6edf3;
            padding: 20px;
            min-height: 100vh;
        }
        .container { max-width: 1600px; margin: 0 auto; }
        h1 { color: #58a6ff; border-bottom: 3px solid #30363d; padding-bottom: 15px; margin-bottom: 30px; }
        h2 { color: #79c0ff; margin-top: 30px; margin-bottom: 15px; }

        .status-panel {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(250px, 1fr));
            gap: 15px;
            margin-bottom: 30px;
        }
        .stat-box {
            background: #0d1117;
            border: 2px solid #30363d;
            padding: 20px;
            border-radius: 8px;
            text-align: center;
        }
        .stat-value { font-size: 32px; font-weight: bold; color: #58a6ff; }
        .stat-label { font-size: 12px; color: #8b949e; margin-top: 10px; }

        .control-panel {
            background: #0d1117;
            border: 2px solid #30363d;
            padding: 20px;
            border-radius: 8px;
            margin-bottom: 30px;
        }

        .button-grid {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 10px;
            margin: 15px 0;
        }

        button {
            padding: 12px 20px;
            border: none;
            border-radius: 6px;
            font-family: 'Courier New', monospace;
            font-weight: bold;
            cursor: pointer;
            transition: all 0.3s;
            font-size: 14px;
        }

        .btn-launch { background: #238636; color: white; }
        .btn-launch:hover { background: #2ea043; }
        .btn-stop { background: #da3633; color: white; }
        .btn-stop:hover { background: #f85149; }
        .btn-monitor { background: #1f6feb; color: white; }
        .btn-monitor:hover { background: #388bfd; }
        .btn-export { background: #d29922; color: white; }
        .btn-export:hover { background: #e3b341; }

        .campaigns-grid {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(300px, 1fr));
            gap: 15px;
            margin: 20px 0;
        }

        .campaign-card {
            background: #161b22;
            border: 1px solid #30363d;
            padding: 15px;
            border-radius: 6px;
        }

        .campaign-card h3 { color: #58a6ff; margin-bottom: 10px; }
        .campaign-card .priority {
            display: inline-block;
            padding: 4px 8px;
            border-radius: 4px;
            font-size: 11px;
            margin-bottom: 10px;
        }
        .priority.critical { background: #da3633; color: white; }
        .priority.high { background: #d29922; color: white; }

        .campaign-actions {
            display: flex;
            gap: 10px;
            margin-top: 10px;
        }

        .campaign-actions button {
            flex: 1;
            padding: 8px 12px;
            font-size: 12px;
        }

        .crashes-list {
            background: #0d1117;
            border: 1px solid #30363d;
            border-radius: 8px;
            padding: 20px;
            max-height: 600px;
            overflow-y: auto;
        }

        .crash-item {
            background: #161b22;
            border-left: 4px solid #58a6ff;
            padding: 15px;
            margin: 10px 0;
            border-radius: 4px;
        }

        .crash-item.bounty { border-left-color: #3fb950; }
        .crash-item.inconsistent { border-left-color: #d29922; }
        .crash-item.fluke { border-left-color: #da3633; }

        .crash-id { font-weight: bold; color: #58a6ff; }
        .crash-rate { margin: 5px 0; }
        .crash-rate.high { color: #3fb950; }
        .crash-rate.medium { color: #d29922; }
        .crash-rate.low { color: #da3633; }

        .refresh-btn {
            position: fixed;
            bottom: 30px;
            right: 30px;
            width: 60px;
            height: 60px;
            border-radius: 50%;
            background: #238636;
            color: white;
            border: none;
            font-size: 24px;
            cursor: pointer;
            box-shadow: 0 8px 16px rgba(0,0,0,0.3);
            transition: all 0.3s;
        }

        .refresh-btn:hover {
            background: #2ea043;
            transform: scale(1.1);
        }

        .refresh-btn.spinning { animation: spin 1s linear infinite; }

        @keyframes spin {
            0% { transform: rotate(0deg); }
            100% { transform: rotate(360deg); }
        }

        .log-output {
            background: #0d1117;
            border: 1px solid #30363d;
            padding: 15px;
            border-radius: 6px;
            font-size: 12px;
            max-height: 300px;
            overflow-y: auto;
            margin-top: 15px;
        }

        .success { color: #3fb950; }
        .error { color: #da3633; }
        .warning { color: #d29922; }
        .info { color: #58a6ff; }
    </style>
</head>
<body>
    <div class="container">
        <h1>iOS 27.0.1 Fuzzing Campaign Control Panel</h1>

        <div class="status-panel">
            <div class="stat-box">
                <div class="stat-value" id="status-active">0</div>
                <div class="stat-label">Active Campaigns</div>
            </div>
            <div class="stat-box">
                <div class="stat-value" id="status-crashes">0</div>
                <div class="stat-label">Total Crashes</div>
            </div>
            <div class="stat-box">
                <div class="stat-value" id="status-bounty" style="color: #3fb950;">0</div>
                <div class="stat-label">Bounty Candidates</div>
            </div>
            <div class="stat-box">
                <div class="stat-value" id="status-monitor">OFF</div>
                <div class="stat-label">Monitor Status</div>
            </div>
        </div>

        <div class="control-panel">
            <h2>Campaign Control</h2>
            <div class="button-grid">
                <button class="btn-launch" onclick="launchAllCampaigns()">Launch All (7 Campaigns)</button>
                <button class="btn-stop" onclick="stopAllCampaigns()">Stop All</button>
                <button class="btn-monitor" id="monitor-btn" onclick="toggleMonitor()">Start Monitor</button>
                <button class="btn-export" onclick="downloadDashboard()">Download Dashboard</button>
            </div>
        </div>

        <h2>Individual Campaigns</h2>
        <div class="campaigns-grid" id="campaigns-grid"></div>

        <h2>Latest Crashes</h2>
        <div class="crashes-list" id="crashes-list"></div>

        <button class="refresh-btn" onclick="refreshDashboard()">↻</button>
    </div>

    <script>
        let monitorActive = false;
        const campaigns = {
            "txm": "TXM Code-Signing",
            "domain": "SPTM Domain Dispatch",
            "hibernation": "Hibernation Memory",
            "mte": "MTE Tags",
            "mie": "MIE Regions",
            "perm": "Tag Permissions",
            "ipc": "IPC/Mach Registry"
        };

        async function fetchStatus() {
            const res = await fetch('/api/status');
            const data = await res.json();

            document.getElementById('status-active').textContent = Object.keys(data.active_campaigns).length;
            document.getElementById('status-crashes').textContent = data.crashes.total;
            document.getElementById('status-bounty').textContent = data.crashes.bounty;
            document.getElementById('status-monitor').textContent = data.monitoring ? 'RUNNING' : 'OFF';

            if (data.monitoring) {
                document.getElementById('status-monitor').style.color = '#3fb950';
            } else {
                document.getElementById('status-monitor').style.color = '#58a6ff';
            }

            renderCampaigns(data.active_campaigns);
        }

        async function fetchCrashes() {
            const res = await fetch('/api/crashes');
            const crashes = await res.json();
            renderCrashes(crashes);
        }

        function renderCampaigns(active) {
            const grid = document.getElementById('campaigns-grid');
            grid.innerHTML = '';

            for (const [id, name] of Object.entries(campaigns)) {
                const isActive = id in active;
                const card = document.createElement('div');
                card.className = 'campaign-card';

                const priority = id === 'txm' || id === 'domain' || id === 'hibernation' ? 'critical' : 'high';

                card.innerHTML = `
                    <h3>${name}</h3>
                    <span class="priority ${priority}">${priority.toUpperCase()}</span>
                    <div style="margin: 10px 0;">
                        Status: <span class="${isActive ? 'success' : 'error'}">${isActive ? 'RUNNING' : 'IDLE'}</span>
                    </div>
                    <div class="campaign-actions">
                        <button class="btn-launch" onclick="launchCampaign('${id}')">Launch</button>
                        ${isActive ? `<button class="btn-stop" onclick="stopCampaign('${id}')">Stop</button>` : ''}
                    </div>
                `;
                grid.appendChild(card);
            }
        }

        function renderCrashes(crashes) {
            const list = document.getElementById('crashes-list');
            if (crashes.length === 0) {
                list.innerHTML = '<p>No crashes found yet. Keep fuzzing!</p>';
                return;
            }

            list.innerHTML = crashes.map(c => {
                const className = c.bounty_candidate ? 'bounty' : c.verdict === 'INCONSISTENT' ? 'inconsistent' : 'fluke';
                const rateClass = c.reproducibility.reproducibility_rate >= 90 ? 'high' : c.reproducibility.reproducibility_rate >= 50 ? 'medium' : 'low';

                return `
                    <div class="crash-item ${className}">
                        <div><span class="crash-id">${c.crash_id}</span> - ${c.campaign}</div>
                        <div class="crash-rate ${rateClass}">Reproducibility: ${c.reproducibility.reproducibility_rate.toFixed(1)}% (${c.reproducibility.successful_reproduces}/${c.reproducibility.total_attempts})</div>
                        <div>Verdict: <strong>${c.verdict}</strong></div>
                        <div style="font-size: 11px; margin-top: 8px; color: #8b949e;">${c.reproduction_command}</div>
                    </div>
                `;
            }).join('');
        }

        async function launchCampaign(id) {
            const res = await fetch(`/api/campaign/launch/${id}`, { method: 'POST' });
            const data = await res.json();
            alert(data.status || data.error);
            fetchStatus();
        }

        async function launchAllCampaigns() {
            if (!confirm('Launch all 7 campaigns? This will start parallel fuzzing.')) return;
            const res = await fetch('/api/campaign/launch-all', { method: 'POST' });
            const data = await res.json();
            alert('All campaigns launching...');
            fetchStatus();
        }

        async function stopCampaign(id) {
            const res = await fetch(`/api/campaign/stop/${id}`, { method: 'POST' });
            const data = await res.json();
            alert(data.status || data.error);
            fetchStatus();
        }

        async function stopAllCampaigns() {
            if (!confirm('Stop all campaigns?')) return;
            for (const id of Object.keys(campaigns)) {
                await fetch(`/api/campaign/stop/${id}`, { method: 'POST' });
            }
            alert('All campaigns stopped');
            fetchStatus();
        }

        async function toggleMonitor() {
            const btn = document.getElementById('monitor-btn');
            if (monitorActive) {
                await fetch('/api/monitor/stop', { method: 'POST' });
                btn.textContent = 'Start Monitor';
                monitorActive = false;
            } else {
                await fetch('/api/monitor/start', { method: 'POST' });
                btn.textContent = 'Stop Monitor';
                btn.style.background = '#da3633';
                monitorActive = true;
            }
            fetchStatus();
        }

        function downloadDashboard() {
            window.open('/api/crashes');
        }

        async function refreshDashboard() {
            const btn = document.querySelector('.refresh-btn');
            btn.classList.add('spinning');
            await fetchStatus();
            await fetchCrashes();
            setTimeout(() => btn.classList.remove('spinning'), 1000);
        }

        // Auto-refresh every 5 seconds
        setInterval(() => {
            fetchStatus();
            fetchCrashes();
        }, 5000);

        // Initial load
        refreshDashboard();
    </script>
</body>
</html>
"""

if __name__ == '__main__':
    print("iOS 27.0.1 Fuzzing Control Panel")
    print("================================")
    print("Starting server on http://localhost:5000")
    print("Press Ctrl+C to stop")
    print()
    app.run(debug=False, host='0.0.0.0', port=5000, threaded=True)
