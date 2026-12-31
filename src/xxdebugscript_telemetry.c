/* JSON Lines for the direct emulator. No guest-controlled strings are logged. */
#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif
#include "xxdebugscript_telemetry.h"
#include <inttypes.h>
#include <string.h>
#ifdef _WIN32
#include <windows.h>
#else
#include <time.h>
#endif

uint64_t xxds_now_ns(void)
{
#ifdef _WIN32
    LARGE_INTEGER tick, frequency;
    if (!QueryPerformanceFrequency(&frequency) || !QueryPerformanceCounter(&tick)) return 0;
    return tick.QuadPart / frequency.QuadPart * UINT64_C(1000000000) +
           tick.QuadPart % frequency.QuadPart * UINT64_C(1000000000) / frequency.QuadPart;
#else
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) return 0;
    return (uint64_t)now.tv_sec * UINT64_C(1000000000) + (uint64_t)now.tv_nsec;
#endif
}

uint64_t xxds_elapsed_ns(uint64_t start)
{
    uint64_t end = xxds_now_ns();
    return start && end >= start ? end - start : 0;
}

void xxds_begin_stage(xxds_telemetry *t)
{
    ++t->stage;
    t->instructions = t->callback_ns = t->hardware_breakpoints = t->watchpoints = 0;
    t->loop_peak = t->loop_steps;
    t->watchdog_tripped = 0;
    memset(&t->memory, 0, sizeof(t->memory));
    t->start_ns = xxds_now_ns();
}

void xxds_report_progress(const xxds_telemetry *t)
{
    fprintf(t->stream, "{\"kind\":\"progress\",\"stage\":%" PRIu64 ",\"instructions\":%" PRIu64
            ",\"elapsed_ns\":%" PRIu64 ",\"loop_steps\":%" PRIu64 ",\"loop_limit\":%" PRIu64 "}\n",
            t->stage, t->instructions, xxds_elapsed_ns(t->start_ns), t->loop_steps, t->loop_limit);
    fflush(t->stream);
}

void xxds_end_stage(xxds_telemetry *t, const xxdebugscript_event *ev)
{
    static const char *const events[] = {"none", "created", "exit", "breakpoint", "step", "watchpoint", "output", "exception", "input"};
    const char *event = "error";
    if (ev) event = (unsigned)ev->kind < sizeof(events) / sizeof(*events) ? events[ev->kind] : "unknown";
    fprintf(t->stream, "{\"kind\":\"stage\",\"stage\":%" PRIu64 ",\"event\":\"%s\",\"breakpoint_id\":%" PRIu32
            ",\"instructions\":%" PRIu64 ",\"elapsed_ns\":%" PRIu64 ",\"callback_ns\":%" PRIu64
            ",\"reads\":%" PRIu64 ",\"read_ns\":%" PRIu64 ",\"writes\":%" PRIu64 ",\"write_ns\":%" PRIu64
            ",\"validation_count\":%" PRIu64 ",\"validation_ns\":%" PRIu64
            ",\"hardware_breakpoints\":%" PRIu64 ",\"watchpoints\":%" PRIu64
            ",\"loop_steps\":%" PRIu64 ",\"loop_peak\":%" PRIu64 ",\"loop_limit\":%" PRIu64 ",\"watchdog_tripped\":%s}\n",
            t->stage, event, ev ? ev->breakpoint_id : 0u, t->instructions, xxds_elapsed_ns(t->start_ns), t->callback_ns,
            t->memory.read_count, t->memory.read_ns, t->memory.write_count, t->memory.write_ns,
            t->memory.validation_count, t->memory.validation_ns, t->hardware_breakpoints, t->watchpoints,
            t->loop_steps, t->loop_peak, t->loop_limit, t->watchdog_tripped ? "true" : "false");
    fflush(t->stream);
}
