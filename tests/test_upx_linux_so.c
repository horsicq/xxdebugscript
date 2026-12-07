/* Copyright (c) 2026 hors<horsicq@gmail.com> */

/* Execute an owned ELF shared object entirely inside xxemul, including its
 * initializers and SysV/AAPCS/o32/n64 exports. No host dlopen or native guest execution. */
#include <xxemul/xxemul_elf.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>

typedef struct {
    xxemul *cpu;
    const xxemul_elf_shared_info *info;
    unsigned width, calls;
} probe;

static void require(int condition, const char *message)
{
    if (!condition) { fprintf(stderr, "FAIL: %s\n", message); exit(1); }
}

static uint64_t read_word(probe *p, uint64_t address, unsigned width)
{
    unsigned char bytes[8]; unsigned i; uint64_t value = 0;
    require(xxemul_read_memory(p->cpu, address, bytes, width) == XXEMUL_STATUS_OK, "read guest memory");
    for (i = 0; i < width; ++i)
        value |= (uint64_t)bytes[i] << (8u * ((p->info->mode == XXEMUL_MODE_MIPS32_BE || p->info->mode == XXEMUL_MODE_MIPS64_BE) ? width - 1u - i : i));
    return value;
}

static void write_word(probe *p, uint64_t address, uint64_t value)
{
    unsigned char bytes[8]; unsigned i;
    for (i = 0; i < p->width; ++i)
        bytes[i] = (unsigned char)(value >> (8u * ((p->info->mode == XXEMUL_MODE_MIPS32_BE || p->info->mode == XXEMUL_MODE_MIPS64_BE) ? p->width - 1u - i : i)));
    require(xxemul_write_memory(p->cpu, address, bytes, p->width) == XXEMUL_STATUS_OK, "write guest ABI word");
}

static uint64_t symbol(probe *p, const char *name)
{
    uint64_t address = 0;
    require(xxemul_elf_primary_find_export(p->cpu, name, &address) == XXEMUL_STATUS_OK && address != 0,
            "resolve actual dynamic export");
    return address;
}

static uint32_t call(probe *p, const char *name, unsigned count, uint64_t a, uint64_t b)
{
    xxemul_x86_state state; xxemul_step_info info; unsigned i;
    uint64_t target = symbol(p, name), sentinel = p->info->auxiliary_address + 0x100u;
    uint64_t sp = ((p->info->stack_address + p->info->stack_size - 0x1000u) & ~UINT64_C(15)) - p->width;
    require(xxemul_get_x86_state(p->cpu, &state) == XXEMUL_STATUS_OK, "read SysV registers");
    write_word(p, sp, sentinel);
    if (p->width == 8u) { state.gpr[XXEMUL_X86_RDI] = a; state.gpr[XXEMUL_X86_RSI] = b; }
    else {
        if (count > 0u) write_word(p, sp + 4u, a);
        if (count > 1u) write_word(p, sp + 8u, b);
    }
    state.ip = target; state.gpr[XXEMUL_X86_RSP] = sp;
    require(xxemul_set_x86_state(p->cpu, &state) == XXEMUL_STATUS_OK, "install guest export call");
    for (i = 0; i < 0x100000u; ++i) {
        xxemul_status status = xxemul_step(p->cpu, &info);
        require(status == XXEMUL_STATUS_OK, "execute guest export");
        require(xxemul_get_x86_state(p->cpu, &state) == XXEMUL_STATUS_OK, "read guest export result");
        if (state.ip == sentinel) {
            require(state.gpr[XXEMUL_X86_RSP] == sp + p->width, "SysV caller owns argument cleanup");
            ++p->calls;
            return (uint32_t)state.gpr[XXEMUL_X86_RAX];
        }
    }
    require(0, "guest export instruction bound"); return 0;
}

static uint32_t call_arm(probe *p, const char *name, uint64_t a, uint64_t b)
{
    xxemul_arm_state state;
    xxemul_step_info info;
    uint64_t target = symbol(p, name), sentinel = p->info->auxiliary_address + 0x100u;
    uint64_t sp = (p->info->stack_address + p->info->stack_size - 0x1000u) & ~UINT64_C(15);
    xxemul_mode mode = xxemul_get_mode(p->cpu);
    unsigned i;
    require(xxemul_get_arm_state(p->cpu, &state) == XXEMUL_STATUS_OK, "read AAPCS registers");
    state.gpr[0] = a; state.gpr[1] = b; state.sp = sp;
    if (p->width == 8u) {
        require(!(target & 3u), "aligned AArch64 export");
        state.pc = target; state.gpr[30] = sentinel;
    } else {
        /* Public state writes retain the current instruction set. Execute a
         * real BX r12 in that state to enter a tagged ARM/Thumb export. */
        static const unsigned char arm_bx[] = {0x1c, 0xff, 0x2f, 0xe1};
        static const unsigned char thumb_bx[] = {0x60, 0x47};
        uint64_t trampoline = p->info->auxiliary_address + 0x180u;
        int thumb = mode == XXEMUL_MODE_ARM_T32;
        require(mode == XXEMUL_MODE_ARM_A32 || thumb, "ARM32 call mode");
        require(xxemul_write_memory(p->cpu, trampoline, thumb ? thumb_bx : arm_bx, thumb ? 2u : 4u) == 0,
                "install guest ARM interworking trampoline");
        state.pc = trampoline; state.gpr[12] = target; state.gpr[14] = sentinel | (thumb ? 1u : 0u);
    }
    require(xxemul_set_arm_state(p->cpu, &state) == 0, "install AAPCS guest export call");
    for (i = 0; i < 0x100000u; ++i) {
        xxemul_status status = xxemul_step(p->cpu, &info);
        if (status != XXEMUL_STATUS_OK)
            fprintf(stderr, "ARM export %s failed: %s at 0x%" PRIx64 "\n", name, xxemul_status_string(status), info.address);
        require(status == XXEMUL_STATUS_OK, "execute AAPCS guest export");
        require(xxemul_get_arm_state(p->cpu, &state) == 0, "read AAPCS export result");
        if (state.pc == sentinel) {
            require(state.sp == sp, "AAPCS export restores SP");
            ++p->calls;
            return (uint32_t)state.gpr[0];
        }
    }
    require(0, "AAPCS export instruction bound"); return 0;
}

static uint32_t call_export(probe *p, const char *name, unsigned count, uint64_t a, uint64_t b)
{
    if (p->info->arch == XXEMUL_ARCH_MIPS && p->width == 8u) {
        xxemul_mips64_state state;
        xxemul_step_info info;
        uint64_t target = symbol(p, name), sentinel = p->info->auxiliary_address + 0x100u;
        uint64_t sp = (p->info->stack_address + p->info->stack_size - 0x1000u) & ~UINT64_C(15);
        unsigned i;
        require(!(target & 3u), "aligned MIPS64 export");
        require(xxemul_get_mips64_state(p->cpu, &state) == 0, "read n64 registers");
        /* n64 PIC entry requires t9, a 16-byte aligned SP and full-width RA. */
        state.pc = target;
        state.gpr[4] = a; state.gpr[5] = b;
        state.gpr[25] = target; state.gpr[29] = sp;
        state.gpr[31] = sentinel;
        require(xxemul_set_mips64_state(p->cpu, &state) == 0, "install n64 PIC export call");
        for (i = 0; i < 0x100000u; ++i) {
            xxemul_status status = xxemul_step(p->cpu, &info);
            if (status != XXEMUL_STATUS_OK)
                fprintf(stderr, "MIPS export %s failed: %s at 0x%" PRIx64 "\n", name, xxemul_status_string(status), info.address);
            require(status == XXEMUL_STATUS_OK, "execute n64 guest export including delay slot");
            require(xxemul_get_mips64_state(p->cpu, &state) == 0, "read n64 export result");
            if (state.pc == sentinel) {
                require(state.gpr[29] == sp, "n64 export restores SP");
                ++p->calls;
                return state.gpr[2];
            }
        }
        require(0, "n64 export instruction bound"); return 0;
    }
    if (p->info->arch == XXEMUL_ARCH_MIPS) {
        xxemul_mips_state state;
        xxemul_step_info info;
        uint64_t target = symbol(p, name), sentinel = p->info->auxiliary_address + 0x100u;
        uint64_t sp = (p->info->stack_address + p->info->stack_size - 0x1000u) & ~UINT64_C(15);
        unsigned i;
        require(!(target & 3u) && target <= UINT32_MAX, "aligned MIPS32 export");
        require(xxemul_get_mips_state(p->cpu, &state) == 0, "read o32 registers");
        /* Reserve the caller's argument home area and enter PIC functions
         * through t9. The callee derives its own gp from that entry address. */
        for (i = 0; i < 4u; ++i) write_word(p, sp + i * 4u, 0);
        state.pc = (uint32_t)target;
        state.gpr[4] = (uint32_t)a; state.gpr[5] = (uint32_t)b;
        state.gpr[25] = (uint32_t)target; state.gpr[29] = (uint32_t)sp;
        state.gpr[31] = (uint32_t)sentinel;
        require(xxemul_set_mips_state(p->cpu, &state) == 0, "install o32 PIC export call");
        for (i = 0; i < 0x100000u; ++i) {
            xxemul_status status = xxemul_step(p->cpu, &info);
            if (status != XXEMUL_STATUS_OK)
                fprintf(stderr, "MIPS export %s failed: %s at 0x%" PRIx64 "\n", name, xxemul_status_string(status), info.address);
            require(status == XXEMUL_STATUS_OK, "execute o32 guest export including delay slot");
            require(xxemul_get_mips_state(p->cpu, &state) == 0, "read o32 export result");
            if (state.pc == sentinel) {
                require(state.gpr[29] == sp, "o32 export restores SP");
                ++p->calls;
                return state.gpr[2];
            }
        }
        require(0, "o32 export instruction bound"); return 0;
    }
    return p->info->arch == XXEMUL_ARCH_ARM ? call_arm(p, name, a, b) : call(p, name, count, a, b);
}

int main(int argc, char **argv)
{
    probe p = {0}; xxemul_status status; uint64_t steps = 0, base; unsigned bits;
    const char *arguments[1];
    if (argc != 4) { fprintf(stderr, "usage: %s IMAGE BASE BITS\n", argv[0]); return 2; }
    base = strtoull(argv[2], NULL, 0); bits = (unsigned)strtoul(argv[3], NULL, 0);
    require(bits == 32u || bits == 64u, "fixture architecture");
    p.cpu = xxemul_create_image_file_at(bits == 64u ? XXEMUL_IMAGE_ELF64 : XXEMUL_IMAGE_ELF32,
                                       argv[1], base, &status);
    if (!p.cpu) { fprintf(stderr, "primary load: %s\n", xxemul_status_string(status)); return 1; }
    p.info = xxemul_elf_primary_get_info(p.cpu); p.width = bits / 8u;
    require(p.info && p.info->image_address == base, "primary shared-object load base");
    require(read_word(&p, symbol(&p, "owned_init_count"), 4) == 0u, "constructors have not run during mapping");
    require(read_word(&p, symbol(&p, "owned_state"), 4) == 0x0badf00du, "pristine file-backed initial state");
    arguments[0] = argv[1];
    require(xxemul_start_process(p.cpu, bits == 64u ? XXEMUL_IMAGE_ELF64 : XXEMUL_IMAGE_ELF32,
                                argv[1], ".", 1, arguments) == XXEMUL_STATUS_OK, "start primary shared object");
    status = xxemul_run(p.cpu, UINT64_C(0x2000000), &steps);
    if (status != XXEMUL_STATUS_HALTED) fprintf(stderr, "run: %s error=%s steps=%" PRIu64 "\n",
        xxemul_status_string(status), xxemul_process_error(p.cpu), steps);
    require(status == XXEMUL_STATUS_HALTED && xxemul_process_exit_code(p.cpu) == 0, "complete shared-object initialization");
    require(read_word(&p, symbol(&p, "owned_init_count"), 4) == 2u, "DT_INIT and INIT_ARRAY run once each");
    require(read_word(&p, symbol(&p, "owned_state_ptr"), p.width) == symbol(&p, "owned_state"), "relative data pointer");
    require(call_export(&p, "owned_get_state", 0, 0, 0) == 0x11223366u, "initialized data export");
    require(call_export(&p, "owned_get_bss", 1, 0, 0) == 0x51a7c0deu, "DT_INIT BSS write");
    require(call_export(&p, "owned_get_bss", 1, 1, 0) == 0x02468aceu, "INIT_ARRAY BSS write");
    require(call_export(&p, "owned_get_bss", 1, 2, 0) == 0u, "untouched BSS is zero");
    require(call_export(&p, "owned_add", 2, 7, 11) == 0x11223378u, "two-argument guest export");
    require(call_export(&p, "owned_bump", 1, 5, 0) == 0x1122336bu, "mutable guest export");
    require(read_word(&p, symbol(&p, "owned_state"), 4) == 0x1122336bu, "export updates actual guest memory");
    printf("{\"bits\":%u,\"machine\":%u,\"base\":%" PRIu64 ",\"steps\":%" PRIu64 ",\"guest_calls\":%u,\"passed\":true}\n",
           bits, p.info->machine, base, steps, p.calls);
    xxemul_destroy(p.cpu); return 0;
}
