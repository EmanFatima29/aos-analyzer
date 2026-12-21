#!/usr/bin/env python3
"""
Runs the existing aos-analyzer commands, parses their text output,
and writes JSON files into ../reports/ for the dashboard to display.
"""
import subprocess, json, re, os, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BIN  = ROOT / "aos-analyzer"
OUT  = ROOT / "reports"
OUT.mkdir(exist_ok=True)

def run(cmd):
    """Run a command, return stdout as text."""
    try:
        r = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, timeout=30)
        return r.stdout + r.stderr
    except Exception as e:
        return f"ERROR: {e}"

# ---------- Module A: monitor ----------
def collect_monitor():
    # Runs ./aos-analyzer anomaly 4 (exits on its own after 4s)
    run([str(BIN), "anomaly", "4"])
    print("[monitor]   monitor.json refreshed by anomaly detector")

# ---------- Module B: tracer ----------
def collect_syscalls():
    # Find your existing test binary
    candidates = list((ROOT / "test").glob("*"))
    target = None
    for c in candidates:
        if c.is_file() and os.access(c, os.X_OK) and c.name != "Makefile":
            target = c; break
    if not target:
        print("[tracer]    no test binary found, skipping")
        return

    text = run([str(BIN), "trace", str(target)])
    # Try to read a log file your tracer may have written
    log_files = list((ROOT / "logs").glob("*.log")) if (ROOT / "logs").exists() else []
    extra = ""
    for lf in log_files:
        try: extra += lf.read_text(errors="ignore")
        except: pass
    combined = text + "\n" + extra

    # Parse category counts. Adjust keywords to match your actual labels.
    cats = {"File": 0, "Process": 0, "Network": 0, "Memory": 0, "Signals": 0}
    for line in combined.splitlines():
        low = line.lower()
        for cat in cats:
            if cat.lower() in low:
                # Look for a number on the same line
                nums = re.findall(r"\d+", line)
                if nums:
                    cats[cat] += int(nums[-1])
    (OUT / "syscalls.json").write_text(json.dumps({
        "target": target.name,
        "categories": cats,
        "raw": text[:2000],
    }, indent=2))
    print(f"[tracer]    categories: {cats}")

# ---------- Module C: bench ----------
def collect_scheduling():
    text = run([str(BIN), "bench"])
    algos = []
    # Look for lines mentioning FCFS, SJF, or Round Robin with numbers.
    for line in text.splitlines():
        m = re.search(r"(FCFS|SJF|Round[\s-]*Robin|RR).*?([\d.]+).*?([\d.]+)", line, re.I)
        if m:
            algos.append({
                "name": m.group(1),
                "avg_wait": float(m.group(2)),
                "avg_turnaround": float(m.group(3)),
            })
    (OUT / "scheduling.json").write_text(json.dumps({
        "algorithms": algos,
        "raw": text,
    }, indent=2))
    print(f"[bench]     found {len(algos)} algorithms")

# ---------- Module D: netdemo ----------
def collect_network():
    text = run([str(BIN), "netdemo"])
    findings = []
    # Look for keywords your netdemo prints about security issues.
    for line in text.splitlines():
        low = line.lower()
        if any(k in low for k in ["plaintext", "no authentication", "unencrypted",
                                   "vulnerab", "risk", "insecure"]):
            findings.append({"issue": line.strip(), "severity": "HIGH"})
    (OUT / "network.json").write_text(json.dumps({
        "findings": findings,
        "raw": text,
    }, indent=2))
    print(f"[netdemo]   {len(findings)} findings")

if __name__ == "__main__":
    print("=== Collecting data from existing modules ===")
    collect_monitor()
    collect_syscalls()
    collect_scheduling()
    collect_network()
    print("=== Done. JSON files written to reports/ ===")
