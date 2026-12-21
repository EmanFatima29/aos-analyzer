#include "anomaly_detector.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <signal.h>
#include <time.h>

static volatile int g_running = 1;
static void on_sigint(int s) { (void)s; g_running = 0; }

static void write_monitor_json(proc_info_t *procs, int n_procs,
                                anomaly_t *anoms, int n_anoms) {
    FILE *f = fopen("reports/monitor.json.tmp", "w");
    if (!f) return;

    fprintf(f, "{\n  \"timestamp\": %ld,\n", (long)time(NULL));
    fprintf(f, "  \"anomaly_count\": %d,\n", n_anoms);
    fprintf(f, "  \"processes\": [\n");
    for (int i = 0; i < n_procs; i++) {
        proc_info_t *p = &procs[i];
        const char *state_label =
            p->state == 'R' ? "Running"  :
            p->state == 'S' ? "Sleeping" :
            p->state == 'D' ? "DiskWait" :
            p->state == 'Z' ? "Zombie"   : "Other";
        fprintf(f,
            "    {\"pid\":%d,\"name\":\"%s\",\"cpu\":%.2f,\"mem\":%.2f,"
            "\"state\":\"%c\",\"state_label\":\"%s\"}%s\n",
            p->pid, p->name, p->cpu_percent, p->mem_percent,
            p->state, state_label,
            (i < n_procs - 1) ? "," : "");
    }
    fprintf(f, "  ],\n  \"anomalies\": [\n");
    for (int i = 0; i < n_anoms; i++) {
        anomaly_t *a = &anoms[i];
        fprintf(f,
            "    {\"pid\":%d,\"name\":\"%s\",\"type\":\"%s\",\"label\":\"%s\","
            "\"value\":%.1f,\"threshold\":%.1f,\"severity\":\"%s\","
            "\"recommendation\":\"%s\"}%s\n",
            a->pid, a->name, anomaly_label(a->type), anomaly_label(a->type),
            a->value, a->threshold, a->severity,
            a->recommendation ? a->recommendation : "",
            (i < n_anoms - 1) ? "," : "");
    }
    fprintf(f, "  ]\n}\n");
    fclose(f);
    rename("reports/monitor.json.tmp", "reports/monitor.json");
}

int g_max_seconds = 0;   /* 0 = run forever (Ctrl+C to stop) */

int cmd_anomaly(int argc, char **argv) {
    /* optional: ./aos-analyzer anomaly 4   -> run 4 seconds then exit */
    if (argc >= 3) g_max_seconds = atoi(argv[2]);

    signal(SIGINT, on_sigint);
    signal(SIGTERM, on_sigint);   /* also stop on kill */
    system("mkdir -p reports logs");

    proc_info_t procs[MAX_PROCS];
    anomaly_t   anoms[256];
    int n_procs = 0;

    detect_anomalies(anoms, 256, procs, MAX_PROCS, &n_procs);
    sleep(1);

    time_t start = time(NULL);

    while (g_running) {
        if (g_max_seconds > 0 && (time(NULL) - start) >= g_max_seconds)
            break;

        int n_anoms = detect_anomalies(anoms, 256, procs, MAX_PROCS, &n_procs);

        printf("\033[2J\033[H");
        printf("========== AOS ANOMALY DETECTOR ==========\n\n");
        printf("%-8s %-15s %-8s %-10s %-10s\n",
               "PID", "PROCESS", "CPU%", "MEMORY%", "STATE");
        for (int i = 0; i < n_procs && i < 20; i++) {
            proc_info_t *p = &procs[i];
            const char *st =
                p->state == 'R' ? "Running"  :
                p->state == 'S' ? "Sleeping" :
                p->state == 'D' ? "DiskWait" :
                p->state == 'Z' ? "Zombie"   : "Other";
            printf("%-8d %-15.15s %-8.1f %-10.1f %-10s\n",
                   p->pid, p->name, p->cpu_percent, p->mem_percent, st);
        }

        printf("\n");
        if (n_anoms == 0) {
            printf("[OK] No anomalies detected in this sample.\n");
        } else {
            for (int i = 0; i < n_anoms; i++) {
                anomaly_t *a = &anoms[i];
                printf("==========================================\n");
                printf("[%s] %s\n", a->severity, anomaly_label(a->type));
                printf("Process Name : %s\n", a->name);
                printf("PID          : %d\n", a->pid);
                printf("Value        : %.1f%%\n", a->value);
                printf("Threshold    : %.1f%%\n", a->threshold);
                printf("Status       : ANOMALY DETECTED\n");
                printf("Recommendation:\n  %s\n",
                       a->recommendation ? a->recommendation : "");
                printf("==========================================\n");
            }
        }
        printf("\nMonitoring: ACTIVE   Refresh: 1 second   (Ctrl+C to stop)\n");

        write_monitor_json(procs, n_procs, anoms, n_anoms);

        FILE *lf = fopen("logs/anomalies.log", "a");
        if (lf && n_anoms > 0) {
            time_t t = time(NULL);
            struct tm tm; localtime_r(&t, &tm);
            char ts[16]; strftime(ts, sizeof(ts), "%H:%M:%S", &tm);
            for (int i = 0; i < n_anoms; i++)
                fprintf(lf, "[%s] PID %d %s %s value=%.1f%%\n",
                        ts, anoms[i].pid, anoms[i].name,
                        anomaly_label(anoms[i].type), anoms[i].value);
            fclose(lf);
        }

        sleep(1);
    }
    return 0;
}
