/* Copyright (c) 2026 hors<horsicq@gmail.com> */

/* Fresh DOS debugger execution; this verifier does not link xxdebugscript.
 * IMAGE FORMAT CS IP SS SP DATA_SEG EXIT_SEG [SITE:RAW ...]
 *       [--load-base ADDRESS] [--execute-only]
 */
#include <xxdebug/xxdebug.h>

#include <errno.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int number(const char *text, uint64_t *value)
{
    char *end;
    unsigned long long parsed;
    if (!text || !*text || *text == '-') return 0;
    errno = 0;
    parsed = strtoull(text, &end, 0);
    if (errno || end == text || *end) return 0;
    *value = (uint64_t)parsed;
    return 1;
}

static int fixups(xxdebug *debugger, uint16_t load, int count, char **arguments)
{
    int i;
    for (i = 0; i < count; ++i) {
        char *colon = strchr(arguments[i], ':');
        uint64_t site, raw;
        unsigned char bytes[2];
        uint16_t actual, expected;
        size_t got = 0;
        if (!colon) return 0;
        *colon = 0;
        if (!number(arguments[i], &site) || !number(colon + 1, &raw) || site >= 0x100000u || raw > 0xffffu) {
            *colon = ':';
            return 0;
        }
        *colon = ':';
        if (xxdebug_read_memory(debugger, ((uint64_t)load << 4) + site, bytes, 2, &got) != XXDEBUG_OK || got != 2)
            return 0;
        actual = (uint16_t)(bytes[0] | ((uint16_t)bytes[1] << 8));
        expected = (uint16_t)(raw + load);
        if (actual != expected) {
            fprintf(stderr, "DOS consumed fixup at 0x%" PRIx64 " is %04x, expected %04x\n", site, actual, expected);
            return 0;
        }
    }
    return 1;
}

int main(int argc, char **argv)
{
    static const char expected_output[] = "dos upx sample: 7\r\n";
    xxdebug *debugger = NULL;
    xxdebug_launch_options options = {0};
    xxdebug_event event;
    xxdebug_status status;
    uint64_t cs, ip, ss, sp, ds, es, requested_base = 0, module_base;
    uint16_t load = 0, expected_load;
    uint32_t proof_breakpoint = 0;
    uint64_t proof_address = 0;
    const char *arguments[1];
    char output[4096] = {0};
    size_t used = 0;
    int is_mz, created = 0, entered = 0, setup = 0, exited = 0, exit_code = -1;
    int result = 1, execute_only = 0, relocation_count, i;
    unsigned events = 0;

    if (argc < 9 || (strcmp(argv[2], "com") && strcmp(argv[2], "mz")) ||
        !number(argv[3], &cs) || !number(argv[4], &ip) || !number(argv[5], &ss) ||
        !number(argv[6], &sp) || !number(argv[7], &ds) || !number(argv[8], &es) ||
        cs > 0xffffu || ip > 0xffffu || ss > 0xffffu || sp > 0xffffu || ds > 0xffffu || es > 0xffffu) {
        fprintf(stderr, "usage: %s IMAGE FORMAT CS IP SS SP DATA_SEG EXIT_SEG [SITE:RAW ...] [--load-base ADDRESS] [--execute-only]\n", argv[0]);
        return 2;
    }
    is_mz = !strcmp(argv[2], "mz");
    relocation_count = 0;
    for (i = 9; i < argc && strncmp(argv[i], "--", 2); ++i) ++relocation_count;
    for (; i < argc; ++i) {
        if (!strcmp(argv[i], "--execute-only")) {
            execute_only = 1;
        } else if (!strcmp(argv[i], "--load-base")) {
            if (++i >= argc || !number(argv[i], &requested_base)) return 2;
        } else return 2;
    }
    module_base = requested_base ? requested_base : UINT64_C(0x8240);
    if ((module_base & 15u) || module_base < 0x8240u || module_base >= 0xa0000u) return 2;
    expected_load = (uint16_t)((module_base >> 4) - (is_mz ? 0u : 0x10u));
    if (is_mz && relocation_count < 2) {
        fputs("DOS MZ proof requires at least two expected consumed fixups\n", stderr);
        return 2;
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
    options.format = is_mz ? XXDEBUG_FORMAT_MZ : XXDEBUG_FORMAT_COM;
    options.flags = XXDEBUG_LAUNCH_BREAK_ON_ENTRY | XXDEBUG_LAUNCH_CAPTURE_OUTPUT;
    options.image_base = requested_base;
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
                if (++created != 1 || event.u.module.mode != XXDEBUG_MODE_X86_16 || event.u.module.base != 0 ||
                    event.u.module.entry != (((uint64_t)(uint16_t)(expected_load + cs) << 4) + ip)) {
                    fputs("DOS process-created mode/base/requested entry mismatch\n", stderr);
                    goto done;
                }
                break;
            case XXDEBUG_EVENT_ENTRY_POINT: {
                xxdebug_x86_regs registers;
                uint16_t psp;
                if (++entered != 1 || xxdebug_get_regs(debugger, 0, &registers) != XXDEBUG_OK ||
                    registers.mode != XXDEBUG_MODE_X86_16 || registers.ip != ip || registers.seg[XXDEBUG_X86_CS] < cs) {
                    fputs("DOS entry register mismatch\n", stderr);
                    goto done;
                }
                load = (uint16_t)(registers.seg[XXDEBUG_X86_CS] - cs);
                psp = (uint16_t)(load - (is_mz ? 0x10u : 0u));
                if (load != expected_load || registers.seg[XXDEBUG_X86_CS] != (uint16_t)(expected_load + cs) ||
                    registers.seg[XXDEBUG_X86_SS] != (uint16_t)(expected_load + ss) ||
                    (registers.gpr[XXDEBUG_X86_RSP] & 0xffffu) != sp ||
                    registers.seg[XXDEBUG_X86_DS] != psp || registers.seg[XXDEBUG_X86_ES] != psp ||
                    registers.pc != (((uint64_t)registers.seg[XXDEBUG_X86_CS] << 4) + ip) || event.address != registers.pc) {
                    fputs("DOS CS:IP/SS:SP/PSP/linear entry mismatch\n", stderr);
                    goto done;
                }
                if (!execute_only && !fixups(debugger, load, relocation_count, argv + 9)) goto done;
                proof_address = ((uint64_t)registers.seg[XXDEBUG_X86_CS] << 4) + ip + (is_mz ? 10u : 2u);
                status = xxdebug_set_breakpoint(debugger, XXDEBUG_BP_HW_EXECUTE, proof_address, 1, 0, &proof_breakpoint);
                if (status != XXDEBUG_OK) {
                    fprintf(stderr, "DOS setup proof breakpoint: %s\n", xxdebug_status_string(status));
                    goto done;
                }
                break;
            }
            case XXDEBUG_EVENT_BREAKPOINT: {
                xxdebug_x86_regs registers;
                if (event.u.breakpoint.id != proof_breakpoint || ++setup != 1 || event.address != proof_address ||
                    xxdebug_get_regs(debugger, 0, &registers) != XXDEBUG_OK ||
                    (!execute_only && (registers.seg[XXDEBUG_X86_DS] != (uint16_t)(load + ds) ||
                        registers.seg[XXDEBUG_X86_ES] != (uint16_t)(load + es))) ||
                    xxdebug_remove_breakpoint(debugger, proof_breakpoint) != XXDEBUG_OK) {
                    fputs("DOS relocated DS/ES setup proof failed\n", stderr);
                    goto done;
                }
                break;
            }
            case XXDEBUG_EVENT_OUTPUT:
                if (event.u.output.stream != 1 || event.u.output.size > sizeof(output) - 1 - used) {
                    fputs("unexpected DOS output stream/length\n", stderr);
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
                fprintf(stderr, "DOS target exception %s at 0x%" PRIx64 "\n",
                        xxdebug_exception_name(event.u.exception.code), event.address);
                goto done;
            case XXDEBUG_EVENT_INPUT_REQUIRED:
                fputs("unexpected DOS input request\n", stderr);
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
    if (created != 1 || entered != 1 || setup != 1 || !exited || exit_code != 7 ||
        used != sizeof(expected_output) - 1 || memcmp(output, expected_output, sizeof(expected_output) - 1)) {
        fprintf(stderr, "DOS execution mismatch: created=%d entered=%d setup=%d exited=%d exit=%d stdout=[%s]\n",
                created, entered, setup, exited, exit_code, output);
        goto done;
    }
    printf("PASS xxdebug DOS %s load=%04x CS:IP=%04x:%04x SS:SP=%04x:%04x fixups=%d stdout=dos-upx-sample-7 exit=7\n",
           argv[2], load, (unsigned)(load + cs), (unsigned)ip, (unsigned)(load + ss), (unsigned)sp, relocation_count);
    result = 0;
done:
    xxdebug_destroy(debugger);
    return result;
}
