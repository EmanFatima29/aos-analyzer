#define _GNU_SOURCE
#include "anomaly_detector.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <dirent.h>
#include <unistd.h>

static long g_clk_tck = 0;

/* Tracking between samples (for streak counting & PID reuse) */
typedef struct {
    pid_t   pid;
    unsigned long long starttime;
    unsigned long long last_utime, last_stime;
    int     high_cpu_streak;
    int     d_state_streak;
    double  last_cpu;
    time_t  d_since;
} track_t;

static track_t g_tracks[MAX_PROCS];
static int     g_track_count = 0;

static track_t *track_find_or_add(pid_t pid, unsigned long long starttime) {
    for (int i = 0; i < g_track_count; i++) {
        if (g_tracks[i].pid == pid && g_tracks[i].starttime == starttime)
            return &g_tracks[i];
    }
    if (g_track_count >= MAX_PROCS) return NULL;
    track_t *t = &g_tracks[g_track_count++];
    memset(t, 0, sizeof(*t));
    t->pid = pid;
    t->starttime = starttime;
    t->d_since = 0;
    return t;
}

static double read_total_mem_kb(void) {
    FILE *f = fopen("/proc/meminfo", "r");
    if (!f) return 0;
    char line[256]; double total = 0;
    while (fgets(line, sizeof(line), f)) {
        if (strncmp(line, "MemTotal:", 9) == 0) {
            sscanf(line + 9, "%lf", &total);
            break;
        }
    }
    fclose(f);
    return total;
}

int read_proc_info(pid_t pid, proc_info_t *out) {
    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/stat", pid);
    FILE *f = fopen(path, "r");
    if (!f) return -1;

    char buf[4096];
    if (!fgets(buf, sizeof(buf), f)) { fclose(f); return -1; }
    fclose(f);

    char *lp = strchr(buf, '(');
    char *rp = strrchr(buf, ')');
    if (!lp || !rp) return -1;

    char comm[NAME_LEN];
    size_t n = rp - lp - 1;
    if (n >= NAME_LEN) n = NAME_LEN - 1;
    memcpy(comm, lp + 1, n);
    comm[n] = '\0';

    char state;
    unsigned long ppid, pgrp, session, tty_nr, tpgid, flags;
    unsigned long minflt, cminflt, majflt, cmajflt;
    unsigned long long utime, stime;
    long cutime, cstime, priority, nice, num_threads, itrealvalue;
    unsigned long long starttime;
    unsigned long vsize;
    long rss;

    int scanned = sscanf(rp + 2,
        "%c %lu %lu %lu %lu %lu %lu "
        "%lu %lu %lu %lu "
        "%llu %llu %ld %ld %ld %ld %ld "
        "%llu %lu %ld",
        &state, &ppid, &pgrp, &session, &tty_nr, &tpgid, &flags,
        &minflt, &cminflt, &majflt, &cmajflt,
        &utime, &stime, &cutime, &cstime, &priority, &nice, &num_threads,
        &starttime, &vsize, &rss);
    if (scanned < 20) return -1;

    /* Read /proc/[pid]/statm for reliable resident page count:
       statm fields: size resident shared text lib data dt
       (all in pages). 2nd field = resident pages. */
    char smpath[64];
    snprintf(smpath, sizeof(smpath), "/proc/%d/statm", pid);
    FILE *sm = fopen(smpath, "r");
    long resident_pages = 0;
    if (sm) {
        long size = 0, resident = 0;
        if (fscanf(sm, "%ld %ld", &size, &resident) == 2)
            resident_pages = resident;
        fclose(sm);
    }

    memset(out, 0, sizeof(*out));
    out->pid = pid;
    strncpy(out->name, comm, NAME_LEN - 1);
    out->state = state;
    out->utime = utime;
    out->stime = stime;
    out->starttime = starttime;
    out->rss_pages = resident_pages;
    out->first_seen = time(NULL);
    return 0;
}

int detect_anomalies(anomaly_t *anoms, int max_anoms,
                     proc_info_t *procs_out, int max_procs,
                     int *n_procs_out) {
    if (g_clk_tck == 0) g_clk_tck = sysconf(_SC_CLK_TCK);
    double total_mem_kb = read_total_mem_kb();
    long page_kb = sysconf(_SC_PAGESIZE) / 1024;

    int n_anoms = 0, n_procs = 0;
    DIR *d = opendir("/proc");
    if (!d) return 0;

    struct dirent *ent;
    while ((ent = readdir(d)) && n_procs < max_procs) {
        if (ent->d_name[0] < '0' || ent->d_name[0] > '9') continue;
        pid_t pid = atoi(ent->d_name);

        proc_info_t p;
        if (read_proc_info(pid, &p) != 0) continue;

        /* CPU delta since last sample for this PID */
        track_t *t = track_find_or_add(pid, p.starttime);
        double cpu_pct = 0;
        if (t && t->last_utime != 0) {
            unsigned long long dticks =
                (p.utime + p.stime) - (t->last_utime + t->last_stime);
            /* 1-second sampling window */
            cpu_pct = 100.0 * (double)dticks / (double)g_clk_tck;
            if (cpu_pct > CPU_THRESHOLD)
                t->high_cpu_streak++;
            else
                t->high_cpu_streak = 0;

            if (p.state == 'D') {
                if (t->d_since == 0) t->d_since = time(NULL);
                t->d_state_streak = (int)(time(NULL) - t->d_since);
            } else {
                t->d_since = 0;
                t->d_state_streak = 0;
            }
        }
        if (t) {
            t->last_utime = p.utime;
            t->last_stime = p.stime;
            t->last_cpu = cpu_pct;
        }

        p.cpu_percent = cpu_pct;
        double rss_kb = (double)p.rss_pages * page_kb;
        p.mem_percent = (total_mem_kb > 0) ? 100.0 * rss_kb / total_mem_kb : 0;
        p.high_cpu_streak = t ? t->high_cpu_streak : 0;
        p.d_state_streak  = t ? t->d_state_streak  : 0;

        /* ---- RULES ---- */
        /* A. High CPU sustained */
        if (p.high_cpu_streak >= CPU_STREAK_REQ && n_anoms < max_anoms) {
            anomaly_t a = { ANOM_HIGH_CPU, p.pid, "", p.cpu_percent,
                            CPU_THRESHOLD, "WARNING",
                            "Investigate this process before terminating it." };
            strncpy(a.name, p.name, NAME_LEN - 1);
            anoms[n_anoms++] = a;
        }

        /* B. High memory */
        if (p.mem_percent > MEM_THRESHOLD && n_anoms < max_anoms) {
            anomaly_t a = { ANOM_HIGH_MEM, p.pid, "", p.mem_percent,
                            MEM_THRESHOLD, "WARNING",
                            "High resident memory usage. Check for growth over time." };
            strncpy(a.name, p.name, NAME_LEN - 1);
            anoms[n_anoms++] = a;
        }

        /* C. Zombie */
        if (p.state == 'Z' && n_anoms < max_anoms) {
            anomaly_t a = { ANOM_ZOMBIE, p.pid, "", 0, 0, "INFO",
                            "Zombie process. Investigate the parent process." };
            strncpy(a.name, p.name, NAME_LEN - 1);
            anoms[n_anoms++] = a;
        }

        /* D. Stuck in D */
        if (p.state == 'D' && p.d_state_streak >= D_STATE_SEC_REQ &&
            n_anoms < max_anoms) {
            anomaly_t a = { ANOM_D_STATE, p.pid, "", (double)p.d_state_streak,
                            (double)D_STATE_SEC_REQ, "WARNING",
                            "Process stuck in uninterruptible sleep (I/O wait?)." };
            strncpy(a.name, p.name, NAME_LEN - 1);
            anoms[n_anoms++] = a;
        }

        if (n_procs < max_procs) procs_out[n_procs++] = p;
    }
    closedir(d);
    if (n_procs_out) *n_procs_out = n_procs;
    return n_anoms;
}

const char *anomaly_label(anomaly_type_t t) {
    switch (t) {
        case ANOM_HIGH_CPU: return "HIGH CPU USAGE";
        case ANOM_HIGH_MEM: return "HIGH MEMORY USAGE";
        case ANOM_ZOMBIE:   return "ZOMBIE PROCESS";
        case ANOM_D_STATE:  return "UNINTERRUPTIBLE SLEEP";
        default:            return "NONE";
    }
}
