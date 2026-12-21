#ifndef ANOMALY_DETECTOR_H
#define ANOMALY_DETECTOR_H

#include <sys/types.h>
#include <time.h>

#define MAX_PROCS         2048
#define NAME_LEN          128
#define CPU_THRESHOLD     80.0   /* % */
#define MEM_THRESHOLD     20.0   /* % of system RAM */
#define CPU_STREAK_REQ    3      /* consecutive samples */
#define D_STATE_SEC_REQ   5      /* seconds stuck in D */

typedef enum {
    ANOM_NONE = 0,
    ANOM_HIGH_CPU,
    ANOM_HIGH_MEM,
    ANOM_ZOMBIE,
    ANOM_D_STATE
} anomaly_type_t;

typedef struct {
    pid_t   pid;
    char    name[NAME_LEN];
    char    state;
    unsigned long long utime;
    unsigned long long stime;
    unsigned long long starttime;   /* field 22 of /proc/pid/stat */
    long    rss_pages;
    double  cpu_percent;
    double  mem_percent;
    int     high_cpu_streak;
    int     d_state_streak;
    time_t  first_seen;
} proc_info_t;

typedef struct {
    anomaly_type_t type;
    pid_t          pid;
    char           name[NAME_LEN];
    double         value;
    double         threshold;
    const char    *severity;
    const char    *recommendation;
} anomaly_t;

/* Read one process; returns 0 on success. */
int read_proc_info(pid_t pid, proc_info_t *out);

/* Snapshot all processes and evaluate rules.
   Returns number of anomalies written to `anoms`. */
int detect_anomalies(anomaly_t *anoms, int max_anoms,
                     proc_info_t *procs_out, int max_procs,
                     int *n_procs_out);

/* Human-readable label. */
const char *anomaly_label(anomaly_type_t t);

#endif
