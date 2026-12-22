from flask import Flask, jsonify, render_template
from pathlib import Path
import atexit, json, subprocess, sys, threading

import collect                      # same folder

ROOT = Path(__file__).resolve().parent.parent
REPORTS = ROOT / "reports"

app = Flask(__name__)


def load(name):
    p = REPORTS / name
    try:
        return json.loads(p.read_text())
    except Exception:
        return {"error": f"{name} not found. Run collect.py first."}


@app.route("/")
def index():
    return render_template("index.html")

@app.route("/api/monitor")
def api_monitor():    return jsonify(load("monitor.json"))

@app.route("/api/syscalls")
def api_syscalls():   return jsonify(load("syscalls.json"))

@app.route("/api/scheduling")
def api_scheduling(): return jsonify(load("scheduling.json"))

@app.route("/api/network")
def api_network():    return jsonify(load("network.json"))


def start_detector():
    """Keep the live anomaly detector (Module E) running while the dashboard is open."""
    if not collect.BIN.exists():
        print("[dashboard] ./aos-analyzer not built. Run 'make' first.")
        return
    REPORTS.mkdir(exist_ok=True)
    proc = subprocess.Popen([str(collect.BIN), "anomaly"], cwd=ROOT,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    atexit.register(proc.terminate)
    print("[dashboard] live anomaly detector started (pid %d)" % proc.pid)


def refresh_static_data():
    """Collect Modules B, C and D in the background; charts fill in when done."""
    try:
        collect.collect_static()
    except Exception as e:
        print("[dashboard] collector error:", e)


if __name__ == "__main__":
    if "--no-detector" not in sys.argv:
        start_detector()
    threading.Thread(target=refresh_static_data, daemon=True).start()
    app.run(host="127.0.0.1", port=5000, debug=False)

