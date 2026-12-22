#!/usr/bin/env python3
"""
Runs the aos-analyzer modules, parses their output, and writes JSON files
into ../reports/ for the dashboard.

  python3 collect.py            # collect everything (includes a 4 s monitor run)
  python3 collect.py --static   # only syscalls, scheduling and network
"""
import subprocess, json, re, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BIN  = ROOT / "aos-analyzer"
OUT  = ROOT / "reports"
OUT.mkdir(exist_ok=True)

WORKLOADS = ["file_heavy", "fork_heavy", "exec_heavy", "mem_heavy"]
CATS = {"file": "File", "process": "Process", "network": "Network",
        "memory": "Memory", "signal": "Signals", "other": "Other"}
# matches tracer rows such as:   "  file          30014  ( 99.9%)"
CAT_ROW = re.compile(r"^\s+(file|process|network|memory|signal|other)\s+(\d+)\s+\(", re.I)


def run(cmd, timeout=120):
    try:
        r = subprocess.run([str(c) for c in cmd], cwd=ROOT, capture_output=True,
                           text=True, timeout=timeout)
        return r.stdout + r.stderr
    except Exception as e:
        return f"ERROR: {e}"


def write(name, data):
    tmp = OUT / (name + ".tmp")
    tmp.write_text(json.dumps(data, indent=2))
    tmp.replace(OUT / name)          # atomic: the dashboard never reads half a file


# ---------- Module A: monitor (standalone use only) ----------
def collect_monitor(seconds=4):
    run([BIN, "anomaly", str(seconds)], timeout=seconds + 15)
    print("[monitor]   monitor.json refreshed by anomaly detector")


# ---------- Module B: tracer ----------
def collect_syscalls():
    """Trace each sample workload and average their category mix (in %)."""
    per_workload, shares = {}, {}
    for name in WORKLOADS:
        exe = ROOT / "test" / name
        if not exe.is_file():
            continue
        text = run([BIN, "trace", exe])
        counts = {}
        for line in text.splitlines():
            m = CAT_ROW.match(line)
            if m:
                counts[CATS[m.group(1).lower()]] = int(m.group(2))
        total = sum(counts.values())
        if total == 0:
            print(f"[tracer]    {name}: no syscalls parsed "
                  f"(is strace installed?  sudo apt install strace)")
            continue
        per_workload[name] = counts
        for k, v in counts.items():
            shares.setdefault(k, []).append(100.0 * v / total)
    n = len(per_workload)
    categories = {k: round(sum(v) / n, 1) for k, v in shares.items()} if n else {}
    write("syscalls.json", {
        "target": f"average mix of {n} sample workloads (%)",
        "categories": categories,
        "workloads": per_workload,
    })
    print(f"[tracer]    {n} workloads traced, mix: {categories}")


# ---------- Module C: scheduling + threads ----------
def collect_scheduling():
    text = run([BIN, "bench"])
    algos, cur = [], None
    for line in text.splitlines():
        h = re.match(r"^---\s*(FCFS|SJF|Round Robin)", line)
        if h:
            cur = h.group(1)
            continue
        m = re.search(r"Avg wait\s*=\s*([\d.]+),\s*Avg turnaround\s*=\s*([\d.]+)", line)
        if m and cur:
            algos.append({"name": cur, "avg_wait": float(m.group(1)),
                          "avg_turnaround": float(m.group(2))})
            cur = None
    t1 = re.search(r"\[1 Thread\].*?([\d.]+) seconds", text)
    t2 = re.search(r"\[2 Threads\].*?([\d.]+) seconds", text)
    write("scheduling.json", {
        "algorithms": algos,
        "threads": {"one_thread_s": float(t1.group(1)) if t1 else None,
                    "two_threads_s": float(t2.group(1)) if t2 else None},
        "raw": text,
    })
    print(f"[bench]     {len(algos)} algorithms: "
          + ", ".join(f"{a['name']} wait={a['avg_wait']}" for a in algos))


# ---------- Module D: network + security ----------
SEVERITY = [("authentication", "HIGH"), ("plaintext", "HIGH"), ("encryption", "HIGH"),
            ("privilege", "MEDIUM"), ("race", "LOW")]

def collect_network():
    text = run([BIN, "netdemo"])
    items, cur = [], None
    in_analysis = False
    for line in text.splitlines():
        if "SECURITY ANALYSIS" in line:
            in_analysis = True
            continue
        if not in_analysis:
            continue
        m = re.match(r"^\d+\.\s+(.*)", line)
        if m:                                   # a new numbered finding
            cur = m.group(1).strip()
            items.append(cur)
        elif cur is not None and line.startswith(" ") and line.strip():
            items[-1] += " " + line.strip()     # continuation of the same finding
    findings = []
    for it in items:
        sev = next((s for k, s in SEVERITY if k in it.lower()), "INFO")
        findings.append({"issue": it, "severity": sev})
    write("network.json", {"findings": findings, "raw": text})
    print(f"[netdemo]   {len(findings)} findings")


def collect_static():
    collect_syscalls()
    collect_scheduling()
    collect_network()


if __name__ == "__main__":
    print("=== Collecting data from aos-analyzer modules ===")
    if "--static" not in sys.argv:
        collect_monitor()
    collect_static()
    print("=== Done. JSON files written to reports/ ===")

