/* Copyright (c) 2026 hors<horsicq@gmail.com> */

/* Independent second-stage verifier: execute a rebuilt PE through xxdebug.
 * Arguments are oracle values from the original PE, supplied by Python.
 * IMAGE LOAD_BASE ENTRY_RVA POINTER_WIDTH [FIXUP_RVA:EXPECTED_VALUE ...]
 */
#include <xxdebug/xxdebug.h>

#include <errno.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct expected_fixup {
    uint64_t rva, value;
} expected_fixup;

static int number(const char *text, uint64_t *value, char **tail)
{
    char *end;
    unsigned long long parsed;
    if (!text || !text[0] || text[0] == '-') return 0;
    errno = 0;
    parsed = strtoull(text, &end, 0);
    if (errno || end == text) return 0;
    if (tail) *tail = end;
    else if (*end) return 0;
    *value = (uint64_t)parsed;
    return 1;
}

int main(int argc, char **argv)
{
    static const char expected_output[] = "trace sample: 5\r\n";
    xxdebug *debugger = NULL;
    xxdebug_launch_options options = {0};
    xxdebug_event event;
    xxdebug_status status;
    expected_fixup *fixups = NULL;
    uint64_t base, entry, width;
    const char *arguments[1];
    unsigned char memory[8];
    char output[4096] = {0};
    size_t used = 0;
    int created = 0, entered = 0, exited = 0, exit_code = -1, result = 1;
    unsigned events = 0;
    int i;

    if (argc < 5 || !number(argv[2], &base, NULL) || !number(argv[3], &entry, NULL) ||
        !number(argv[4], &width, NULL) || (width != 4 && width != 8) || entry > UINT64_MAX - base) {
        fprintf(stderr, "usage: %s IMAGE LOAD_BASE ENTRY_RVA POINTER_WIDTH [RVA:EXPECTED ...]\n", argv[0]);
        return 2;
    }
    fixups = (expected_fixup *)calloc((size_t)argc, sizeof(*fixups));
    if (!fixups) return 2;
    for (i = 5; i < argc; ++i) {
        char *separator;
        if (!number(argv[i], &fixups[i - 5].rva, &separator) || *separator != ':' ||
            !number(separator + 1, &fixups[i - 5].value, NULL) || fixups[i - 5].rva > UINT64_MAX - base) {
            fputs("invalid fixup oracle argument\n", stderr);
            free(fixups);
            return 2;
        }
    }
    status = xxdebug_create(xxdebug_backend_emul(), NULL, &debugger);
    if (status != XXDEBUG_OK) {
        fprintf(stderr, "xxdebug create: %s\n", xxdebug_status_string(status));
        goto done;
    }
    arguments[0] = argv[1];
    options.path = argv[1];
    options.argc = 1;
    options.argv = arguments;
    options.flags = XXDEBUG_LAUNCH_BREAK_ON_ENTRY | XXDEBUG_LAUNCH_CAPTURE_OUTPUT;
    options.image_base = base;
    status = xxdebug_launch(debugger, &options);
    if (status != XXDEBUG_OK) {
        fprintf(stderr, "xxdebug launch: %s\n", xxdebug_status_string(status));
        goto done;
    }
    while (++events < 10000) {
        status = xxdebug_wait_event(debugger, &event, 20000);
        if (status != XXDEBUG_OK) {
            fprintf(stderr, "xxdebug wait: %s\n", xxdebug_status_string(status));
            goto done;
        }
        switch (event.kind) {
            case XXDEBUG_EVENT_PROCESS_CREATED:
                if (++created != 1 || event.u.module.base != base || event.u.module.entry != base + entry) {
                    fprintf(stderr, "loaded base/entry mismatch: base=0x%" PRIx64 " entry=0x%" PRIx64 "\n",
                            event.u.module.base, event.u.module.entry);
                    goto done;
                }
                break;
            case XXDEBUG_EVENT_ENTRY_POINT:
                if (++entered != 1 || event.address != base + entry) {
                    fputs("entry breakpoint mismatch\n", stderr);
                    goto done;
                }
                for (i = 5; i < argc; ++i) {
                    uint64_t actual = 0;
                    size_t read = 0, j;
                    expected_fixup *fixup = &fixups[i - 5];
                    status = xxdebug_read_memory(debugger, base + fixup->rva, memory, (size_t)width, &read);
                    if (status != XXDEBUG_OK || read != width) {
                        fprintf(stderr, "fixup RVA 0x%" PRIx64 " is unreadable\n", fixup->rva);
                        goto done;
                    }
                    for (j = 0; j < (size_t)width; ++j) actual |= (uint64_t)memory[j] << (j * 8);
                    if (actual != fixup->value) {
                        fprintf(stderr, "fixup RVA 0x%" PRIx64 ": actual=0x%" PRIx64 " expected=0x%" PRIx64 "\n",
                                fixup->rva, actual, fixup->value);
                        goto done;
                    }
                }
                break;
            case XXDEBUG_EVENT_OUTPUT:
                if (event.u.output.stream != 1 || event.u.output.size > sizeof(output) - 1 - used) {
                    fputs("unexpected target output stream or length\n", stderr);
                    goto done;
                }
                memcpy(output + used, event.u.output.text, event.u.output.size);
                used += event.u.output.size;
                output[used] = 0;
                break;
            case XXDEBUG_EVENT_PROCESS_EXITED:
                exited = 1;
                exit_code = (int)event.u.exit.exit_code;
                goto verify;
            case XXDEBUG_EVENT_EXCEPTION:
                fprintf(stderr, "target exception %s at 0x%" PRIx64 "\n",
                        xxdebug_exception_name(event.u.exception.code), event.address);
                goto done;
            case XXDEBUG_EVENT_INPUT_REQUIRED:
                fputs("unexpected target input request\n", stderr);
                goto done;
            default: break;
        }
        status = xxdebug_continue(debugger, 0);
        if (status != XXDEBUG_OK) {
            fprintf(stderr, "xxdebug continue: %s\n", xxdebug_status_string(status));
            goto done;
        }
    }
verify:
    if (created != 1 || entered != 1 || !exited || exit_code != 5 ||
        used != sizeof(expected_output) - 1 || memcmp(output, expected_output, sizeof(expected_output) - 1)) {
        fprintf(stderr, "execution mismatch: created=%d entered=%d exited=%d exit=%d output-bytes=%zu output=[%s]\n",
                created, entered, exited, exit_code, used, output);
        goto done;
    }
    printf("PASS xxdebug base=0x%" PRIx64 " entry=0x%" PRIx64 " checked-fixups=%d output=trace-sample-5 exit=5\n",
           base, base + entry, argc - 5);
    result = 0;
done:
    xxdebug_destroy(debugger);
    free(fixups);
    return result;
}
