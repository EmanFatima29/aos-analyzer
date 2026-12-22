# AOS-Analyzer: Advanced Operating Systems Project
**Author:** Eman
**Environment:** Ubuntu 20.04 (VMware)

## Overview
AOS-Analyzer is a Linux process, scheduling, and system call intelligence toolkit written in C. Instead of relying on simulations, this tool directly inspects the Linux kernel via the `/proc` filesystem and `strace` to demonstrate core OS concepts in a real environment.

## Modules Built:
1. **Module A (Process Monitor):** Reads `/proc/[pid]/stat` to calculate live CPU and memory usage. Maps kernel process states (R, S, D, Z) to human-readable labels. Includes a "Safe Kill" feature that checks User IDs before sending signals.
2. **Module B (Syscall Tracer):** Executes programs under `strace`, parses the log files, and categorizes syscalls into File, Process, Network, Memory, and Signals. Proves that `fork()` uses the `clone` syscall.
3. **Module C (Threads & Scheduling):** Demonstrates real `pthread` creation with an I/O-bound workload, proving concurrent execution. Includes a pure algorithm simulator for FCFS, SJF, and Round Robin scheduling.
4. **Module D (Network & Security):** Creates a local TCP client/server, traces the network syscalls (`socket`, `bind`, `connect`, `send`), and outputs a security analysis on distributed system vulnerabilities (plaintext data, no authentication).
5. ## New: Live Anomaly Detection + Telemetry Dashboard

### Module E — Resource Anomaly Detection
Reads `/proc/[pid]/stat` and `/proc/meminfo`, computes per-process CPU%
(via sampling deltas) and memory% (RSS / total RAM), and detects:
- High CPU (>80% for 3 consecutive samples)
- High memory (>20% of system RAM)
- Zombie processes (state `Z`)
- Processes stuck in uninterruptible sleep (state `D` for ≥5s)

### Dashboard
```bash
<<<<<<< HEAD
# 1. Install Flask in a venv
python3 -m venv .venv && source .venv/bin/activate
pip install flask

# 2. Refresh data
python3 dashboard/collect.py

# 3. Start Flask
cd dashboard && python3 app.py
# Open http://127.0.0.1:5000
=======
# 1. Build the C tool and install strace (needed by the syscall tracer)
make
sudo apt install strace

# 2. Install Flask in a venv
python3 -m venv .venv && source .venv/bin/activate
pip install flask

# 3. Start the dashboard (starts the live detector and collects Modules B, C, D)
cd dashboard && python3 app.py
# Open http://127.0.0.1:5000  (charts fill in about 20 seconds after start)
```
- The anomaly detector runs continuously while the dashboard is open.
  The status pill turns amber ("DETECTOR OFFLINE") if it stops.
- CPU and memory gauges show real system-wide figures from `/proc/stat` and `/proc/meminfo`.
- Syscall chart: average category mix across the four sample workloads in `test/`.
- `python3 dashboard/collect.py` refreshes all data once without starting the web server.
>>>>>>> Add live anomaly detection module and modern telemetry dashboard

## How to Build and Run
```bash
make
./aos-analyzer monitor        # Run Process Monitor
./aos-analyzer trace ./test/file_heavy  # Run Syscall Tracer
./aos-analyzer bench          # Run Thread & Scheduler Bench
./aos-analyzer netdemo        # Run Network & Security Demo

