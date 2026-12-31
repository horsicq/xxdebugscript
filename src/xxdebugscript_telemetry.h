/* Private counters shared by the script driver and the direct emulator adapter. */
#ifndef XXDEBUGSCRIPT_TELEMETRY_H
#define XXDEBUGSCRIPT_TELEMETRY_H

#include "xxdebugscript/xxdebugscript_xxemul.h"

typedef struct {
    FILE *stream;
    uint64_t stage, start_ns, callback_ns, instructions;
    uint64_t hardware_breakpoints, watchpoints;
    uint64_t loop_limit, loop_steps, loop_peak;
    int watchdog_tripped;
    xxemul_memory_metrics memory;
} xxds_telemetry;

uint64_t xxds_now_ns(void);
uint64_t xxds_elapsed_ns(uint64_t start);
xxds_telemetry *xxds_emul_telemetry(const xxdebugscript_target *target);
void xxds_begin_stage(xxds_telemetry *t);
void xxds_end_stage(xxds_telemetry *t, const xxdebugscript_event *ev);
void xxds_report_progress(const xxds_telemetry *t);

#endif
