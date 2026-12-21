from flask import Flask, jsonify, render_template
from pathlib import Path
import json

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

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
