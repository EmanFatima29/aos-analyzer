async function fetchJson(url) {
  try { const r = await fetch(url); return await r.json(); }
  catch (e) { return {}; }
}

// Helper to create radial gauge doughnut
function makeGauge(canvasId, color) {
  return new Chart(document.getElementById(canvasId), {
    type: "doughnut",
    data: {
      labels: ["Used", "Free"],
      datasets: [{
        data: [0, 100],
        backgroundColor: [color, "#1b2432"],
        borderWidth: 0,
        cutout: "78%"
      }]
    },
    options: {
      responsive: true,
      animation: { duration: 400 },
      plugins: { legend: { display: false }, tooltip: { enabled: false } }
    }
  });
}

const cpuGauge  = makeGauge("cpuGauge",  "#3b82f6");
const memGauge  = makeGauge("memGauge",  "#10b981");
const procGauge = makeGauge("procGauge", "#8b5cf6");

// 1. CPU History Line Chart
const cpuLine = new Chart(document.getElementById("cpuLineChart"), {
  type: "line",
  data: {
    labels: [],
    datasets: [{
      label: "System CPU %",
      data: [],
      borderColor: "#3b82f6",
      backgroundColor: "rgba(59,130,246,0.15)",
      fill: true,
      tension: 0.35,
      pointRadius: 2
    }]
  },
  options: {
    animation: false,
    scales: {
      y: { min: 0, max: 100, grid: { color: "#1e2633" }, ticks: { color: "#64748b" } },
      x: { grid: { display: false }, ticks: { color: "#64748b" } }
    },
    plugins: { legend: { labels: { color: "#cbd5e1" } } }
  }
});

// 2. Syscall Doughnut
const syscallChart = new Chart(document.getElementById("syscallChart"), {
  type: "doughnut",
  data: {
    labels: [],
    datasets: [{
      data: [],
      backgroundColor: ["#3b82f6","#ef4444","#f59e0b","#10b981","#8b5cf6","#64748b"],
      borderWidth: 0
    }]
  },
  options: {
    animation: { duration: 300 },
    cutout: "65%",
    plugins: { legend: { labels: { color: "#cbd5e1" } } }
  }
});

// 3. Top Processes Bar
const procChart = new Chart(document.getElementById("procChart"), {
  type: "bar",
  data: {
    labels: [],
    datasets: [
      { label: "CPU %", data: [], backgroundColor: "#3b82f6", borderRadius: 4 },
      { label: "Mem %", data: [], backgroundColor: "#ef4444", borderRadius: 4 }
    ]
  },
  options: {
    animation: false,
    scales: {
      y: { beginAtZero: true, max: 100, grid: { color: "#1e2633" }, ticks: { color: "#64748b" } },
      x: { ticks: { color: "#64748b", maxRotation: 30, minRotation: 30 } }
    },
    plugins: { legend: { labels: { color: "#cbd5e1" } } }
  }
});

// 4. Scheduling Comparison Bar
const schedChart = new Chart(document.getElementById("schedChart"), {
  type: "bar",
  data: {
    labels: [],
    datasets: [
      { label: "Avg Wait", data: [], backgroundColor: "#3b82f6", borderRadius: 4 },
      { label: "Avg Turnaround", data: [], backgroundColor: "#f59e0b", borderRadius: 4 }
    ]
  },
  options: {
    animation: false,
    scales: {
      y: { beginAtZero: true, grid: { color: "#1e2633" }, ticks: { color: "#64748b" } },
      x: { ticks: { color: "#64748b" } }
    },
    plugins: { legend: { labels: { color: "#cbd5e1" } } }
  }
});

const badgeClass = s => ({HIGH:"high", WARNING:"warn", MEDIUM:"warn"}[s] || "info");

function updateGauge(gauge, val, centerEl, max = 100) {
  const v = Math.max(0, Math.min(max, val));
  const pct = (v / max) * 100;
  gauge.data.datasets[0].data = [pct, 100 - pct];
  gauge.update();
  centerEl.textContent = Math.round(v) + (max === 100 ? "%" : "");
}

async function refresh() {
  // --- Module A + Anomalies ---
  const mon = await fetchJson("/api/monitor");
  const procs = mon.processes || [];
 
   // ---- System gauges ----
  // CPU: sum of all processes' CPU% (each process CPU% is already per-core percent;
  // summing approximates overall system load; cap at 100 for the gauge)
  // Prefer the real system-wide figures written by the detector (/proc/stat and
  // /proc/meminfo); fall back to summing per-process values for older JSON.
  const sysStats = mon.system || {};
  const avgCpu = Math.min(100, sysStats.cpu !== undefined ? sysStats.cpu
                 : procs.reduce((s, p) => s + (p.cpu || 0), 0));
  const avgMem = Math.min(100, sysStats.mem !== undefined ? sysStats.mem
                 : procs.reduce((s, p) => s + (p.mem || 0), 0));

  // Status pill: show OFFLINE if the detector has stopped writing data
  const age = mon.timestamp ? (Date.now() / 1000 - mon.timestamp) : Infinity;
  const pill = document.getElementById("sysStatus");
  const online = age < 6;
  pill.classList.toggle("offline", !online);
  pill.innerHTML = '<span class="dot"></span> ' + (online ? "SYSTEM ACTIVE" : "DETECTOR OFFLINE");

  document.getElementById("cpuBig").textContent = avgCpu.toFixed(1) + "%";
  document.getElementById("memBig").textContent = avgMem.toFixed(1) + "%";
  document.getElementById("procBig").textContent = procs.length;

  updateGauge(cpuGauge, avgCpu, document.getElementById("cpuCenter"));
  updateGauge(memGauge, avgMem, document.getElementById("memCenter"));
  updateGauge(procGauge, procs.length, document.getElementById("procCenter"), 300);

  // CPU History push
  const now = new Date().toLocaleTimeString().slice(0,8);
  cpuLine.data.labels.push(now);
  cpuLine.data.datasets[0].data.push(avgCpu);
  if (cpuLine.data.labels.length > 20) {
    cpuLine.data.labels.shift();
    cpuLine.data.datasets[0].data.shift();
  }
  cpuLine.update();

  // Top 10 procs
  if (procs.length) {
    const top = [...procs].sort((a,b) => b.cpu - a.cpu).slice(0, 10);
    procChart.data.labels = top.map(p => p.name);
    procChart.data.datasets[0].data = top.map(p => p.cpu);
    procChart.data.datasets[1].data = top.map(p => p.mem);
    procChart.update();
  }

  // Alerts panel
  const anomalies = mon.anomalies || [];
  const alertList = document.getElementById("alertList");
  const alertSummary = document.getElementById("alertSummary");
  const alertCard = document.getElementById("alertCard");
  const alertCount = document.getElementById("alertCount");
  alertList.innerHTML = "";
  alertCount.textContent = anomalies.length;

  if (anomalies.length === 0) {
    alertSummary.textContent = "✅ System nominal. No anomalies detected.";
    alertCard.classList.remove("has-alerts");
  } else {
    alertSummary.textContent = `🚨 ${anomalies.length} active anomaly(ies) detected`;
    alertCard.classList.add("has-alerts");
    anomalies.forEach(a => {
      const li = document.createElement("li");
      li.innerHTML =
        `<span class="badge ${badgeClass(a.severity)}">${a.severity}</span>` +
        `<b>${a.label}</b> — ${a.name} (PID ${a.pid}) — ` +
        `${(a.value||0).toFixed(1)}% (threshold ${a.threshold||0}%)` +
        `<div class="rec">↳ ${a.recommendation || ""}</div>`;
      alertList.appendChild(li);
    });
  }

  // --- Module B Syscalls ---
  const sys = await fetchJson("/api/syscalls");
  if (sys.categories) {
    const entries = Object.entries(sys.categories).filter(([,v]) => v > 0);
    if (entries.length) {
      syscallChart.data.labels = entries.map(([k]) => k);
      syscallChart.data.datasets[0].data = entries.map(([,v]) => v);
      syscallChart.update();
    }
  }

  // --- Module C Scheduling ---
  const sc = await fetchJson("/api/scheduling");
  if (sc.algorithms && sc.algorithms.length) {
    schedChart.data.labels = sc.algorithms.map(a => a.name);
    schedChart.data.datasets[0].data = sc.algorithms.map(a => a.avg_wait);
    schedChart.data.datasets[1].data = sc.algorithms.map(a => a.avg_turnaround);
    schedChart.update();
  }

  // --- Module D Network ---
  const net = await fetchJson("/api/network");
  const netList = document.getElementById("netList");
  netList.innerHTML = "";
  (net.findings || []).forEach(f => {
    const li = document.createElement("li");
    li.innerHTML = `<span class="badge ${badgeClass(f.severity)}">${f.severity}</span> ${f.issue}`;
    netList.appendChild(li);
  });
}

refresh();
setInterval(refresh, 2000);

