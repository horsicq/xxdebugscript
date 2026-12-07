/* Copyright (c) 2026 hors<horsicq@gmail.com> */

/* Independent ARM/MIPS debugger execution of original/rebuilt Linux ELF inputs.
 * IMAGE BASE ENTRY POINTER_WIDTH MODE BSS_ADDRESS BSS_SIZE AFTER_BSS_WRITE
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

static int verify_bss(xxdebug *debugger, uint64_t address, size_t size, int written)
{
    unsigned char bytes[4096];
    size_t got = 0, i;
    if (size > sizeof(bytes) || xxdebug_read_memory(debugger, address, bytes, size, &got) != XXDEBUG_OK || got != size)
        return 0;
    for (i = 0; i < size; ++i)
        if (bytes[i] != (unsigned char)(written && i == 1 ? 0x42 : 0)) return 0;
    return 1;
}

static int verify_registers(xxdebug *debugger, xxdebug_mode mode, uint64_t entry)
{
    xxdebug_mode reported = XXDEBUG_MODE_UNKNOWN;
    if (xxdebug_get_mode(debugger, 0, &reported) != XXDEBUG_OK || reported != mode) return 0;
    {
        char instruction[128];
        uint32_t length = 0;
        if (xxdebug_disassemble(debugger, entry, mode, instruction, sizeof(instruction), &length) != XXDEBUG_OK ||
            length != 4 || !instruction[0] || !strcmp(instruction, "(bad)")) return 0;
    }
    if (mode == XXDEBUG_MODE_ARM_A32) {
        xxdebug_arm32_regs registers;
        return xxdebug_get_arm32_regs(debugger, 0, &registers) == XXDEBUG_OK &&
            registers.mode == mode && registers.r[15] == entry && registers.r[13] != 0 &&
            !(registers.r[13] & 7u) && !(registers.cpsr & 0x20u);
    }
    if (mode == XXDEBUG_MODE_ARM64) {
        xxdebug_arm64_regs registers;
        return xxdebug_get_arm64_regs(debugger, 0, &registers) == XXDEBUG_OK &&
            registers.mode == mode && registers.pc == entry && registers.sp != 0 && !(registers.sp & 15u);
    }
    if (mode == XXDEBUG_MODE_MIPS32 || mode == XXDEBUG_MODE_MIPS32_BE) {
        xxdebug_mips_regs registers, changed, observed;
        if (xxdebug_get_mips_regs(debugger, 0, &registers) != XXDEBUG_OK ||
            registers.mode != mode || registers.pc != entry || registers.gpr[0] != 0 ||
            !registers.gpr[29] || (registers.gpr[29] & 7u)) return 0;
        changed = registers;
        changed.gpr[0] = 0x1234; /* The architectural zero register ignores writes. */
        changed.gpr[31] = 0x12345678;
        changed.hi = 0x89abcdef; changed.lo = 0x76543210;
        if (xxdebug_set_mips_regs(debugger, 0, &changed) != XXDEBUG_OK ||
            xxdebug_get_mips_regs(debugger, 0, &observed) != XXDEBUG_OK || observed.gpr[0] != 0 ||
            observed.gpr[31] != changed.gpr[31] || observed.hi != changed.hi || observed.lo != changed.lo ||
            observed.pc != registers.pc || observed.mode != mode) return 0;
        return xxdebug_set_mips_regs(debugger, 0, &registers) == XXDEBUG_OK;
    }
    return 0;
}

int main(int argc, char **argv)
{
    static const char expected_output[] = "linux upx sample: 7\n";
    xxdebug *debugger = NULL;
    xxdebug_launch_options options = {0};
    xxdebug_event event;
    xxdebug_status status;
    uint64_t base, entry, width, mode, bss, bss_size, after_write;
    xxdebug_mode expected_mode;
    uint32_t proof_breakpoint = 0;
    const char *arguments[1];
    char output[4096] = {0};
    size_t used = 0;
    int created = 0, entered = 0, written = 0, exited = 0, exit_code = -1, result = 1;
    unsigned events = 0;

    if (argc != 9 || !number(argv[2], &base) || !number(argv[3], &entry) || !number(argv[4], &width) ||
        !number(argv[5], &mode) || !number(argv[6], &bss) || !number(argv[7], &bss_size) || !number(argv[8], &after_write) ||
        (width != 4 && width != 8) || bss_size != 4096) {
        fprintf(stderr, "usage: %s IMAGE BASE ENTRY POINTER_WIDTH MODE BSS_ADDRESS BSS_SIZE AFTER_BSS_WRITE\n", argv[0]);
        return 2;
    }
    expected_mode = (xxdebug_mode)mode;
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
                if (++created != 1 || event.u.module.base != base || event.u.module.entry != entry || event.u.module.mode != expected_mode) {
                    fputs("ELF load base/entry/machine mismatch\n", stderr);
                    goto done;
                }
                break;
            case XXDEBUG_EVENT_ENTRY_POINT: {
                if (++entered != 1 || event.address != entry || !verify_registers(debugger, expected_mode, entry)) {
                    fputs("ELF entry breakpoint/register mismatch\n", stderr);
                    goto done;
                }
                if (!verify_bss(debugger, bss, (size_t)bss_size, 0)) {
                    fputs("ELF BSS is not mapped and entirely zero at entry\n", stderr);
                    goto done;
                }
                status = xxdebug_set_breakpoint(debugger, XXDEBUG_BP_SOFTWARE, after_write, 1, 0, &proof_breakpoint);
                if (status != XXDEBUG_OK) {
                    fprintf(stderr, "BSS proof breakpoint: %s\n", xxdebug_status_string(status));
                    goto done;
                }
                break;
            }
            case XXDEBUG_EVENT_BREAKPOINT:
                if (event.u.breakpoint.id != proof_breakpoint || ++written != 1 || event.address != after_write ||
                    !verify_bss(debugger, bss, (size_t)bss_size, 1)) {
                    fputs("ELF BSS write proof failed\n", stderr);
                    goto done;
                }
                if (xxdebug_remove_breakpoint(debugger, proof_breakpoint) != XXDEBUG_OK) {
                    fputs("cannot remove BSS proof breakpoint\n", stderr);
                    goto done;
                }
                break;
            case XXDEBUG_EVENT_OUTPUT:
                if (event.u.output.stream != 1 || event.u.output.size > sizeof(output) - 1 - used) {
                    fputs("unexpected ELF output stream/length\n", stderr);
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
                fprintf(stderr, "ELF target exception %s at 0x%" PRIx64 "\n",
                        xxdebug_exception_name(event.u.exception.code), event.address);
                goto done;
            case XXDEBUG_EVENT_INPUT_REQUIRED:
                fputs("unexpected ELF input request\n", stderr);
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
    if (created != 1 || entered != 1 || written != 1 || !exited || exit_code != 7 ||
        used != sizeof(expected_output) - 1 || memcmp(output, expected_output, sizeof(expected_output) - 1)) {
        fprintf(stderr, "ELF execution mismatch: created=%d entered=%d BSS-written=%d exited=%d exit=%d stdout=[%s]\n",
                created, entered, written, exited, exit_code, output);
        goto done;
    }
    printf("PASS xxdebug ELF%u mode=0x%x base=0x%" PRIx64 " entry=0x%" PRIx64 " zero-BSS=4096 writable-BSS=0x42 stdout=linux-upx-sample-7 exit=7\n",
           (unsigned)(width * 8), (unsigned)mode, base, entry);
    result = 0;
done:
    xxdebug_destroy(debugger);
    return result;
}
